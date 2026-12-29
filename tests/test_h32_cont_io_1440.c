/* Regression + multi-threaded contention/correctness tests for Bug Hunt 32 I/O & VM wave (w1440-h32-cont-io):
 *   1. H32-CONT-01 (src/uring.cpp): 4-ring sharded pending_lock/map/by_obj + padded polls[256]
 *   2. H32-CONT-03 + LPF-10p2 (src/share.cpp): padded shards[32] + 32-way sharded id_shards
 *   3. H32-CONT-05 (src/util/sd_tail.h): 64-stripe rwlock + shared OFD reader refcount for >4 KiB SD tails
 *   4. H32-CONT-06 (src/ntdll_vm.cpp): off-lock AWE grow/remap + O(1) PFN->VA reverse map + VirtualFree race
 *   5. LONG-12 (src/writewatch.cpp): off-ww_lock PAGEMAP_SCAN / copy_no_trigger / ResetWriteWatch with per-region stripes
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>
#include <ntstatus.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

static void make_temp_dir(char *out, size_t cap)
{
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    CHECK(n > 0 && n < sizeof(tmp), "GetTempPathA");
    snprintf(out, cap, "%stt_h32_cont_io_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(out, NULL);
}

/* ============================================================================
 * 1. H32-CONT-01: 4-ring io_uring overlapped file I/O + cancel + pipe poll
 * ============================================================================ */
typedef struct {
    int tid;
    char dir[MAX_PATH];
    HANDLE file;
} UringWorkerArg;

static DWORD WINAPI uring_file_worker(void *arg)
{
    UringWorkerArg *a = (UringWorkerArg *)arg;
    const DWORD chunk = 4096;
    const int nchunks = 16;
    unsigned char *bufs[16];
    OVERLAPPED ovs[16];
    HANDLE evs[16];
    for (int i = 0; i < nchunks; i++) {
        bufs[i] = (unsigned char *)VirtualAlloc(NULL, chunk, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(bufs[i] && evs[i], "uring worker alloc/event");
    }

    for (int iter = 0; iter < 6; iter++) {
        for (int i = 0; i < nchunks; i++) {
            memset(&ovs[i], 0, sizeof(ovs[i]));
            DWORD off = (DWORD)((a->tid * nchunks + i) * chunk);
            ovs[i].Offset = off;
            ovs[i].hEvent = evs[i];
            ResetEvent(evs[i]);
            unsigned char pat = (unsigned char)((a->tid * 31 + i * 7 + iter) & 0xFF);
            memset(bufs[i], pat, chunk);
            DWORD nw = 0;
            BOOL ok = WriteFile(a->file, bufs[i], chunk, &nw, &ovs[i]);
            if (!ok) {
                DWORD err = GetLastError();
                CHECK(err == ERROR_IO_PENDING, "WriteFile tid=%d i=%d err=%lu", a->tid, i, err);
            }
        }
        for (int i = 0; i < nchunks; i++) {
            DWORD nw = 0;
            CHECK(GetOverlappedResult(a->file, &ovs[i], &nw, TRUE) && nw == chunk,
                  "WriteFile GOR tid=%d i=%d nw=%lu", a->tid, i, nw);
        }

        /* Issue overlapped reads across all chunks, cancel every 4th on odd iters, verify others. */
        for (int i = 0; i < nchunks; i++) {
            memset(bufs[i], 0xEE, chunk);
            memset(&ovs[i], 0, sizeof(ovs[i]));
            DWORD off = (DWORD)((a->tid * nchunks + i) * chunk);
            ovs[i].Offset = off;
            ovs[i].hEvent = evs[i];
            ResetEvent(evs[i]);
            DWORD nr = 0;
            BOOL ok = ReadFile(a->file, bufs[i], chunk, &nr, &ovs[i]);
            if (!ok) {
                DWORD err = GetLastError();
                CHECK(err == ERROR_IO_PENDING, "ReadFile tid=%d i=%d err=%lu", a->tid, i, err);
            }
            if ((iter & 1) && (i & 3) == 3) {
                (void)CancelIoEx(a->file, &ovs[i]);
            }
        }
        for (int i = 0; i < nchunks; i++) {
            DWORD nr = 0;
            BOOL ok = GetOverlappedResult(a->file, &ovs[i], &nr, TRUE);
            if ((iter & 1) && (i & 3) == 3) {
                if (!ok) {
                    DWORD err = GetLastError();
                    CHECK(err == ERROR_OPERATION_ABORTED, "CancelIoEx err=%lu", err);
                } else {
                    CHECK(nr == chunk, "cancelled-late ReadFile nr=%lu", nr);
                }
            } else {
                CHECK(ok && nr == chunk, "ReadFile GOR tid=%d i=%d nr=%lu", a->tid, i, nr);
                unsigned char pat = (unsigned char)((a->tid * 31 + i * 7 + iter) & 0xFF);
                CHECK(bufs[i][0] == pat && bufs[i][chunk - 1] == pat,
                      "ReadFile data mismatch tid=%d i=%d got=%02x/%02x want=%02x",
                      a->tid, i, bufs[i][0], bufs[i][chunk - 1], pat);
            }
        }
    }

    for (int i = 0; i < nchunks; i++) {
        CloseHandle(evs[i]);
        VirtualFree(bufs[i], 0, MEM_RELEASE);
    }
    return 0;
}

typedef struct {
    int id;
} PipePollArg;

static DWORD WINAPI uring_pipe_worker(void *arg)
{
    PipePollArg *a = (PipePollArg *)arg;
    char pname[96];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h32_cont_p_%lu_%d", GetCurrentProcessId(), a->id);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe %s", pname);
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile pipe %s", pname);
    if (srv == INVALID_HANDLE_VALUE || cli == INVALID_HANDLE_VALUE) return 0;

    OVERLAPPED ov[3];
    HANDLE ev[3];
    DWORD rx[3];
    for (int i = 0; i < 3; i++) ev[i] = CreateEventA(NULL, TRUE, FALSE, NULL);

    for (int iter = 0; iter < 15; iter++) {
        /* Queue 3 reads on the same pipe: verify FIFO ordering and mid-queue CancelIoEx. */
        for (int i = 0; i < 3; i++) {
            memset(&ov[i], 0, sizeof(ov[i]));
            ov[i].hEvent = ev[i];
            ResetEvent(ev[i]);
            rx[i] = 0;
            DWORD nr = 0;
            BOOL ok = ReadFile(srv, &rx[i], sizeof(rx[i]), &nr, &ov[i]);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "pipe pending read %d", i);
        }
        /* Cancel the middle queued poll (x->ahead != nullptr path in tt_uring_cancel). */
        CHECK(CancelIoEx(srv, &ov[1]), "CancelIoEx mid queued poll");
        DWORD cn = 0;
        CHECK(!GetOverlappedResult(srv, &ov[1], &cn, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
              "mid queued poll aborted");

        DWORD m0 = (DWORD)(0x10000 + a->id * 100 + iter * 2);
        DWORD m2 = m0 + 1;
        DWORD nw = 0;
        OVERLAPPED wov = { 0 };
        wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(WriteFile(cli, &m0, sizeof(m0), &nw, &wov) || GetLastError() == ERROR_IO_PENDING, "pipe write 0");
        CHECK(GetOverlappedResult(cli, &wov, &nw, TRUE) && nw == sizeof(m0), "pipe write 0 gor");
        ResetEvent(wov.hEvent);
        CHECK(WriteFile(cli, &m2, sizeof(m2), &nw, &wov) || GetLastError() == ERROR_IO_PENDING, "pipe write 2");
        CHECK(GetOverlappedResult(cli, &wov, &nw, TRUE) && nw == sizeof(m2), "pipe write 2 gor");
        CloseHandle(wov.hEvent);

        DWORD r0 = 0, r2 = 0;
        CHECK(GetOverlappedResult(srv, &ov[0], &r0, TRUE) && r0 == sizeof(DWORD), "pipe read 0 gor");
        CHECK(GetOverlappedResult(srv, &ov[2], &r2, TRUE) && r2 == sizeof(DWORD), "pipe read 2 gor");
        CHECK(rx[0] == m0 && rx[2] == m2, "pipe FIFO order got %lx/%lx want %lx/%lx", rx[0], rx[2], m0, m2);
    }

    for (int i = 0; i < 3; i++) CloseHandle(ev[i]);
    CloseHandle(cli);
    CloseHandle(srv);
    return 0;
}

static void test_uring_sharded(const char *dir)
{
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\uring_mt.bin", dir);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile uring_mt.bin");
    if (f == INVALID_HANDLE_VALUE) return;

    /* Pre-size to 8 * 16 * 4096 = 512 KiB. */
    LARGE_INTEGER sz;
    sz.QuadPart = 8 * 16 * 4096;
    CHECK(SetFilePointerEx(f, sz, NULL, FILE_BEGIN) && SetEndOfFile(f), "pre-size uring_mt.bin");

    HANDLE ths[8];
    UringWorkerArg args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tid = i;
        snprintf(args[i].dir, sizeof(args[i].dir), "%s", dir);
        args[i].file = f;
        ths[i] = CreateThread(NULL, 0, uring_file_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread uring %d", i);
    }
    HANDLE pths[4];
    PipePollArg pargs[4];
    for (int i = 0; i < 4; i++) {
        pargs[i].id = i;
        pths[i] = CreateThread(NULL, 0, uring_pipe_worker, &pargs[i], 0, NULL);
        CHECK(pths[i] != NULL, "CreateThread pipe %d", i);
    }
    CHECK(WaitForMultipleObjects(8, ths, TRUE, 30000) == WAIT_OBJECT_0, "uring file workers timeout");
    CHECK(WaitForMultipleObjects(4, pths, TRUE, 30000) == WAIT_OBJECT_0, "uring pipe workers timeout");
    for (int i = 0; i < 8; i++) CloseHandle(ths[i]);
    for (int i = 0; i < 4; i++) CloseHandle(pths[i]);
    CloseHandle(f);
    DeleteFileA(path);
}

/* ============================================================================
 * 2. H32-CONT-03 + LPF-10p2: share.cpp padded shards + sharded id_shards
 * ============================================================================ */
typedef struct {
    int tid;
    char dir[MAX_PATH];
} ShareWorkerArg;

static DWORD WINAPI share_worker(void *arg)
{
    ShareWorkerArg *a = (ShareWorkerArg *)arg;
    char p1[MAX_PATH], p2[MAX_PATH], pdoc[MAX_PATH];
    for (int i = 0; i < 40; i++) {
        /* Contend across 32 distinct files (hitting all 32 padded shards). */
        snprintf(p1, sizeof(p1), "%s\\sh_%d.bin", a->dir, (a->tid * 7 + i) & 31);
        HANDLE h = CreateFileA(p1, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "shared CreateFile %s", p1);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

        /* Exercise FILE_FLAG_DELETE_ON_CLOSE (id_in/id_out on OBJ_DEV). */
        snprintf(pdoc, sizeof(pdoc), "%s\\doc_%d_%d.tmp", a->dir, a->tid, i);
        HANDLE d1 = CreateFileA(pdoc, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(d1 != INVALID_HANDLE_VALUE, "DOC CreateFile %s", pdoc);
        if (d1 != INVALID_HANDLE_VALUE) {
            HANDLE d2 = CreateFileA(pdoc, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, 0, NULL);
            CHECK(d2 != INVALID_HANDLE_VALUE, "DOC second open %s", pdoc);
            CloseHandle(d1);
            /* File must still exist while d2 is open (DOC triggers when last handle closes). */
            if (d2 != INVALID_HANDLE_VALUE) CloseHandle(d2);
            CHECK(GetFileAttributesA(pdoc) == INVALID_FILE_ATTRIBUTES, "DOC file survived close: %s", pdoc);
        }

        /* Exercise hard-link opens (id_in/id_out on LNK_DEV). */
        snprintf(p1, sizeof(p1), "%s\\hl_%d_%d_a.tmp", a->dir, a->tid, i);
        snprintf(p2, sizeof(p2), "%s\\hl_%d_%d_b.tmp", a->dir, a->tid, i);
        HANDLE ha = CreateFileA(p1, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(ha != INVALID_HANDLE_VALUE, "hardlink base %s", p1);
        if (ha != INVALID_HANDLE_VALUE) {
            BOOL linked = CreateHardLinkA(p2, p1, NULL);
            if (linked) {
                HANDLE hb = CreateFileA(p2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hb != INVALID_HANDLE_VALUE, "hardlink open %s", p2);
                if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
                DeleteFileA(p2);
            }
            CloseHandle(ha);
            DeleteFileA(p1);
        }
    }
    return 0;
}

static void test_share_mt(const char *dir)
{
    /* Verify exclusive share-mode conflict still works strictly. */
    char ex[MAX_PATH];
    snprintf(ex, sizeof(ex), "%s\\excl.bin", dir);
    HANDLE h1 = CreateFileA(ex, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE, "excl open 1");
    HANDLE h2 = CreateFileA(ex, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION, "excl conflict");
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    DeleteFileA(ex);

    HANDLE ths[8];
    ShareWorkerArg args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tid = i;
        snprintf(args[i].dir, sizeof(args[i].dir), "%s", dir);
        ths[i] = CreateThread(NULL, 0, share_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread share %d", i);
    }
    CHECK(WaitForMultipleObjects(8, ths, TRUE, 30000) == WAIT_OBJECT_0, "share workers timeout");
    for (int i = 0; i < 8; i++) CloseHandle(ths[i]);
    for (int i = 0; i < 32; i++) {
        char p[MAX_PATH];
        snprintf(p, sizeof(p), "%s\\sh_%d.bin", dir, i);
        DeleteFileA(p);
    }
}

/* ============================================================================
 * 3. H32-CONT-05: sd_tail.h 64-stripe rwlock + shared OFD reader refcount
 * ============================================================================ */
static PSECURITY_DESCRIPTOR make_large_sd(DWORD tag_mask, DWORD *out_len)
{
    /* Build a >4 KiB self-relative SD with 150 ACEs so it goes into sd_tail (not inline 2044B page slot). */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "InitSid");
    DWORD acl_size = sizeof(ACL) + 150 * (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(world_sid));
    PACL acl = (PACL)calloc(1, acl_size);
    CHECK(acl && InitializeAcl(acl, acl_size, ACL_REVISION), "InitializeAcl");
    for (int i = 0; i < 150; i++) {
        DWORD mask = (i == 0) ? (GENERIC_ALL | JOB_OBJECT_ALL_ACCESS | EVENT_ALL_ACCESS | READ_CONTROL | WRITE_DAC | STANDARD_RIGHTS_ALL | tag_mask)
                              : (SYNCHRONIZE | READ_CONTROL | (tag_mask & 1u));
        CHECK(AddAccessAllowedAce(acl, ACL_REVISION, mask, world_sid), "AddAccessAllowedAce %d", i);
    }
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, acl, FALSE), "SetSDDacl");
    DWORD sr_len = 0;
    MakeSelfRelativeSD(&abs_sd, NULL, &sr_len);
    CHECK(sr_len > 3000, "expected large SD > 3000B, got %lu", sr_len);
    PSECURITY_DESCRIPTOR sr = calloc(1, sr_len);
    CHECK(sr && MakeSelfRelativeSD(&abs_sd, sr, &sr_len), "MakeSelfRelativeSD");
    *out_len = sr_len;
    free(acl);
    FreeSid(world_sid);
    return sr;
}

typedef struct {
    HANDLE shared_job;
    HANDLE shared_pipe;
    HANDLE own_job;
    PSECURITY_DESCRIPTOR sd_a;
    PSECURITY_DESCRIPTOR sd_b;
    DWORD len_a;
    DWORD len_b;
    int writer;
} SdTailArg;

static void check_sd_read(HANDLE h, BYTE *buf, DWORD len_a, DWORD len_b, const char *what, int iter)
{
    DWORD need = 0;
    CHECK(GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, 16384, &need),
          "GetKernelObjectSecurity %s iter=%d need=%lu", what, iter, need);
    CHECK(need == len_a || need == len_b,
          "%s SD size mismatch: got %lu (want %lu or %lu)", what, need, len_a, len_b);
    CHECK(IsValidSecurityDescriptor(buf), "%s SD invalid", what);
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = NULL;
    CHECK(GetSecurityDescriptorDacl(buf, &present, &dacl, &defaulted) && present && dacl && dacl->AceCount == 150,
          "%s SD DACL corrupt: present=%d aces=%u", what, (int)present, dacl ? dacl->AceCount : 0u);
}

static DWORD WINAPI sd_tail_worker(void *arg)
{
    SdTailArg *a = (SdTailArg *)arg;
    BYTE *buf = (BYTE *)malloc(16384);
    CHECK(buf != NULL, "sd_tail buf");
    if (!buf) return 0;

    for (int i = 0; i < 80; i++) {
        if (a->writer) {
            PSECURITY_DESCRIPTOR sd = (i & 1) ? a->sd_b : a->sd_a;
            /* Named Job and Named Pipe bypass tt_obj_lock and contend directly on tt_sd_tail_lock! */
            CHECK(SetKernelObjectSecurity(a->shared_job, DACL_SECURITY_INFORMATION, sd),
                  "SetKernelObjectSecurity shared_job iter=%d", i);
            CHECK(SetKernelObjectSecurity(a->shared_pipe, DACL_SECURITY_INFORMATION, sd),
                  "SetKernelObjectSecurity shared_pipe iter=%d", i);
        } else {
            check_sd_read(a->shared_job, buf, a->len_a, a->len_b, "shared_job", i);
            check_sd_read(a->shared_pipe, buf, a->len_a, a->len_b, "shared_pipe", i);
        }
        /* Also read/write per-thread distinct named Job (distinct stripe). */
        if ((i & 7) == 0) {
            CHECK(SetKernelObjectSecurity(a->own_job, DACL_SECURITY_INFORMATION, (i & 8) ? a->sd_b : a->sd_a),
                  "SetKernelObjectSecurity own_job iter=%d", i);
        }
        check_sd_read(a->own_job, buf, a->len_a, a->len_b, "own_job", i);
    }
    free(buf);
    return 0;
}

static void test_sd_tail_mt(void)
{
    DWORD len_a = 0, len_b = 0;
    PSECURITY_DESCRIPTOR sd_a = make_large_sd(0, &len_a);
    PSECURITY_DESCRIPTOR sd_b = make_large_sd(1, &len_b);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), sd_a, FALSE };
    WCHAR name[96];
    swprintf(name, 96, L"Local\\tt_h32_sd_job_%lu", GetCurrentProcessId());
    HANDLE shared_job = CreateJobObjectW(&sa, name);
    CHECK(shared_job != NULL, "CreateJobObjectW shared large SD");

    WCHAR pname[96];
    swprintf(pname, 96, L"\\\\.\\pipe\\tt_h32_sd_pipe_%lu", GetCurrentProcessId());
    HANDLE shared_pipe = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | WRITE_DAC,
                                          PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, &sa);
    CHECK(shared_pipe != INVALID_HANDLE_VALUE, "CreateNamedPipeW shared large SD");
    if (!shared_job || shared_pipe == INVALID_HANDLE_VALUE) {
        if (shared_job) CloseHandle(shared_job);
        if (shared_pipe != INVALID_HANDLE_VALUE) CloseHandle(shared_pipe);
        free(sd_a); free(sd_b); return;
    }

    HANDLE ths[8];
    SdTailArg args[8];
    for (int i = 0; i < 8; i++) {
        swprintf(name, 96, L"Local\\tt_h32_sd_ownjob_%lu_%d", GetCurrentProcessId(), i);
        args[i].shared_job = shared_job;
        args[i].shared_pipe = shared_pipe;
        args[i].own_job = CreateJobObjectW(&sa, name);
        args[i].sd_a = sd_a;
        args[i].sd_b = sd_b;
        args[i].len_a = len_a;
        args[i].len_b = len_b;
        args[i].writer = (i < 2);
        CHECK(args[i].own_job != NULL, "CreateJobObjectW own %d", i);
        ths[i] = CreateThread(NULL, 0, sd_tail_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread sd_tail %d", i);
    }
    CHECK(WaitForMultipleObjects(8, ths, TRUE, 30000) == WAIT_OBJECT_0, "sd_tail workers timeout");
    for (int i = 0; i < 8; i++) {
        CloseHandle(ths[i]);
        if (args[i].own_job) CloseHandle(args[i].own_job);
    }
    CloseHandle(shared_pipe);
    CloseHandle(shared_job);
    free(sd_a);
    free(sd_b);
}

/* ============================================================================
 * 4. H32-CONT-06: AWE off-lock grow/remap + O(1) PFN->VA reverse map
 * ============================================================================ */
typedef NTSTATUS (NTAPI *pNtAllocateUserPhysicalPages)(HANDLE, ULONG_PTR *, ULONG_PTR *);
typedef NTSTATUS (NTAPI *pNtFreeUserPhysicalPages)(HANDLE, ULONG_PTR *, const ULONG_PTR *);
typedef NTSTATUS (NTAPI *pNtMapUserPhysicalPages)(void *, ULONG_PTR, const ULONG_PTR *);
typedef NTSTATUS (NTAPI *pNtMapUserPhysicalPagesScatter)(void *const *, ULONG_PTR, const ULONG_PTR *);

static pNtAllocateUserPhysicalPages fn_NtAllocAwe;
static pNtFreeUserPhysicalPages fn_NtFreeAwe;
static pNtMapUserPhysicalPages fn_NtMapAwe;
static pNtMapUserPhysicalPagesScatter fn_NtMapScatterAwe;

typedef struct {
    int tid;
} AweWorkerArg;

static DWORD WINAPI awe_worker(void *arg)
{
    AweWorkerArg *a = (AweWorkerArg *)arg;
    const ULONG_PTR npages = 256; /* 1 MiB per thread -> triggers off-lock tt_file_grow */
    ULONG_PTR *pfns = (ULONG_PTR *)calloc(npages, sizeof(ULONG_PTR));
    void **vas = (void **)calloc(npages, sizeof(void *));
    void *win = VirtualAlloc(NULL, npages * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(pfns && vas && win, "awe worker setup tid=%d", a->tid);
    if (!pfns || !vas || !win) { free(pfns); free(vas); if (win) VirtualFree(win, 0, MEM_RELEASE); return 0; }

    for (int iter = 0; iter < 5; iter++) {
        ULONG_PTR got = npages;
        NTSTATUS st = fn_NtAllocAwe(GetCurrentProcess(), &got, pfns);
        CHECK(st == STATUS_SUCCESS && got == npages, "NtAllocateUserPhysicalPages tid=%d iter=%d st=%lx got=%llu",
              a->tid, iter, (unsigned long)st, (unsigned long long)got);

        /* Map contiguous, verify freshly allocated pages are 100% zeroed, then write pattern. */
        st = fn_NtMapAwe(win, npages, pfns);
        CHECK(st == STATUS_SUCCESS, "NtMapUserPhysicalPages tid=%d st=%lx", a->tid, (unsigned long)st);
        for (ULONG_PTR p = 0; p < npages; p++) {
            volatile DWORD *d = (volatile DWORD *)((BYTE *)win + p * 4096);
            CHECK(d[0] == 0 && d[1023] == 0, "AWE page not zeroed tid=%d iter=%d p=%llu val=%lx/%lx",
                  a->tid, iter, (unsigned long long)p, d[0], d[1023]);
            d[0] = (DWORD)(0xA0000000u | (a->tid << 16) | (iter << 12) | p);
            d[1023] = ~d[0];
        }

        /* Unmap, then scatter-map in reverse order and verify pattern followed PFNs. */
        st = fn_NtMapAwe(win, npages, NULL);
        CHECK(st == STATUS_SUCCESS, "NtMapUserPhysicalPages unmap tid=%d st=%lx", a->tid, (unsigned long)st);

        for (ULONG_PTR p = 0; p < npages; p++) vas[p] = (BYTE *)win + (npages - 1 - p) * 4096;
        st = fn_NtMapScatterAwe(vas, npages, pfns);
        CHECK(st == STATUS_SUCCESS, "NtMapUserPhysicalPagesScatter tid=%d st=%lx", a->tid, (unsigned long)st);
        for (ULONG_PTR p = 0; p < npages; p++) {
            volatile DWORD *d = (volatile DWORD *)vas[p];
            DWORD want = (DWORD)(0xA0000000u | (a->tid << 16) | (iter << 12) | p);
            CHECK(d[0] == want && d[1023] == ~want, "AWE scatter data mismatch tid=%d p=%llu",
                  a->tid, (unsigned long long)p);
        }

        /* Free PFNs while still mapped (exercises reverse map p2v + off-lock unmap + off-lock zeroing). */
        ULONG_PTR fcnt = npages;
        st = fn_NtFreeAwe(GetCurrentProcess(), &fcnt, pfns);
        CHECK(st == STATUS_SUCCESS && fcnt == npages, "NtFreeUserPhysicalPages tid=%d st=%lx", a->tid, (unsigned long)st);
    }

    VirtualFree(win, 0, MEM_RELEASE);
    free(vas);
    free(pfns);
    return 0;
}

typedef struct {
    volatile LONG *stop;
    void *shared_win;
    ULONG_PTR npages;
} AweSuspendArg;

static DWORD WINAPI awe_suspend_target(void *arg)
{
    AweSuspendArg *a = (AweSuspendArg *)arg;
    ULONG_PTR pfns[64];
    for (int iter = 0; iter < 40 && !*a->stop; iter++) {
        ULONG_PTR got = 64;
        if (fn_NtAllocAwe(GetCurrentProcess(), &got, pfns) == STATUS_SUCCESS && got == 64) {
            (void)fn_NtMapAwe(a->shared_win, 64, pfns);
            (void)fn_NtMapAwe(a->shared_win, 64, NULL);
            ULONG_PTR fc = 64;
            CHECK(fn_NtFreeAwe(GetCurrentProcess(), &fc, pfns) == STATUS_SUCCESS && fc == 64,
                  "awe_suspend_target free iter=%d", iter);
        }
    }
    return 0;
}

static DWORD WINAPI awe_suspend_contender(void *arg)
{
    AweSuspendArg *a = (AweSuspendArg *)arg;
    ULONG_PTR pfns[32];
    void *own = VirtualAlloc(NULL, 32 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(own != NULL, "awe_suspend_contender VirtualAlloc");
    if (!own) return 0;
    while (!*a->stop) {
        ULONG_PTR got = 32;
        if (fn_NtAllocAwe(GetCurrentProcess(), &got, pfns) == STATUS_SUCCESS && got == 32) {
            CHECK(fn_NtMapAwe(own, 32, pfns) == STATUS_SUCCESS, "awe_suspend_contender map");
            (void)fn_NtMapAwe(a->shared_win, 32, NULL);
            ULONG_PTR fc = 32;
            CHECK(fn_NtFreeAwe(GetCurrentProcess(), &fc, pfns) == STATUS_SUCCESS && fc == 32,
                  "awe_suspend_contender free");
        }
    }
    VirtualFree(own, 0, MEM_RELEASE);
    return 0;
}

static void test_awe_mt(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_NtAllocAwe = (pNtAllocateUserPhysicalPages)GetProcAddress(ntdll, "NtAllocateUserPhysicalPages");
    fn_NtFreeAwe = (pNtFreeUserPhysicalPages)GetProcAddress(ntdll, "NtFreeUserPhysicalPages");
    fn_NtMapAwe = (pNtMapUserPhysicalPages)GetProcAddress(ntdll, "NtMapUserPhysicalPages");
    fn_NtMapScatterAwe = (pNtMapUserPhysicalPagesScatter)GetProcAddress(ntdll, "NtMapUserPhysicalPagesScatter");
    CHECK(fn_NtAllocAwe && fn_NtFreeAwe && fn_NtMapAwe && fn_NtMapScatterAwe, "resolve AWE exports");
    if (!fn_NtAllocAwe || !fn_NtFreeAwe || !fn_NtMapAwe || !fn_NtMapScatterAwe) return;

    /* Verify error precedence: invalid address returns STATUS_INVALID_ADDRESS before duplicate PFN check. */
    void *non_awe = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    ULONG_PTR dup[2] = { 0x1000, 0x1000 };
    NTSTATUS st = fn_NtMapAwe(non_awe, 2, dup);
    CHECK(st == STATUS_INVALID_ADDRESS, "AWE non-MEM_PHYSICAL + dup PFN precedence: got %lx", (unsigned long)st);
    VirtualFree(non_awe, 0, MEM_RELEASE);

    /* Verify multi-VA reverse map: one PFN mapped into two AWE windows, then freed while mapped. */
    ULONG_PTR one = 1, pfn = 0;
    st = fn_NtAllocAwe(GetCurrentProcess(), &one, &pfn);
    CHECK(st == STATUS_SUCCESS && one == 1, "AWE alloc 1");
    void *w1 = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    void *w2 = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(w1 && w2, "AWE dual windows");
    CHECK(fn_NtMapAwe(w1, 1, &pfn) == STATUS_SUCCESS, "AWE map w1");
    CHECK(fn_NtMapAwe(w2, 1, &pfn) == STATUS_SUCCESS, "AWE map w2");
    *(volatile DWORD *)w1 = 0x55AA1234u;
    CHECK(*(volatile DWORD *)w2 == 0x55AA1234u, "AWE shared PFN across two windows");
    one = 1;
    CHECK(fn_NtFreeAwe(GetCurrentProcess(), &one, &pfn) == STATUS_SUCCESS && one == 1, "AWE free dual-mapped PFN");
    VirtualFree(w1, 0, MEM_RELEASE);
    VirtualFree(w2, 0, MEM_RELEASE);

    /* Regression (#5): fault on read-only pfn_array returns STATUS_ACCESS_VIOLATION and never leaks/dirties slots. */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro_page != NULL, "AWE ro_page alloc");
    if (ro_page) {
        ULONG_PTR want_ro = 16;
        st = fn_NtAllocAwe(GetCurrentProcess(), &want_ro, (ULONG_PTR *)ro_page);
        CHECK(st == STATUS_ACCESS_VIOLATION, "AWE ro pfn_array got %lx want STATUS_ACCESS_VIOLATION", (unsigned long)st);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* 4-thread concurrent large AWE grow/map/scatter/free stress. */
    HANDLE ths[4];
    AweWorkerArg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        ths[i] = CreateThread(NULL, 0, awe_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread awe %d", i);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 30000) == WAIT_OBJECT_0, "awe workers timeout");
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);

    /* Regression (#4): SuspendThread during AWE remap/free/grow must never deadlock contending threads. */
    volatile LONG stop_susp = 0;
    void *shared_win = VirtualAlloc(NULL, 64 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(shared_win != NULL, "AWE shared_win");
    if (shared_win) {
        AweSuspendArg sarg = { &stop_susp, shared_win, 64 };
        HANDLE target = CreateThread(NULL, 0, awe_suspend_target, &sarg, 0, NULL);
        HANDLE cont = CreateThread(NULL, 0, awe_suspend_contender, &sarg, 0, NULL);
        CHECK(target && cont, "AWE suspend threads");
        if (target && cont) {
            for (int i = 0; i < 30; i++) {
                if (SuspendThread(target) != (DWORD)-1) {
                    /* While target is suspended, contender must still complete AWE ops without hanging! */
                    Sleep(2);
                    ResumeThread(target);
                }
                Sleep(1);
            }
            CHECK(WaitForSingleObject(target, 20000) == WAIT_OBJECT_0, "awe_suspend_target deadlock");
            InterlockedExchange(&stop_susp, 1);
            CHECK(WaitForSingleObject(cont, 20000) == WAIT_OBJECT_0, "awe_suspend_contender deadlock");
            CloseHandle(target);
            CloseHandle(cont);
        }
        VirtualFree(shared_win, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. LONG-12: writewatch.cpp off-ww_lock PAGEMAP_SCAN + copy_no_trigger
 * ============================================================================ */
typedef struct {
    int tid;
    volatile LONG *stop;
} WwWorkerArg;

static DWORD WINAPI ww_scan_worker(void *arg)
{
    WwWorkerArg *a = (WwWorkerArg *)arg;
    const size_t npages = 256; /* 1 MiB */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, npages * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(mem != NULL, "ww_scan_worker VirtualAlloc tid=%d", a->tid);
    if (!mem) return 0;

    void *addrs[256];
    for (int iter = 0; iter < 12; iter++) {
        CHECK(ResetWriteWatch(mem, npages * 4096) == 0, "ResetWriteWatch tid=%d", a->tid);
        /* Dirty 16 stride pages. */
        for (size_t k = 0; k < 16; k++) mem[(k * 16 + (iter & 15)) * 4096] = (BYTE)(iter + k + 1);

        /* Test overflow latching on even iterations: request 5, then drain remaining 11. */
        if ((iter & 1) == 0) {
            ULONG_PTR c1 = 5, c2 = 256;
            ULONG gran = 0;
            CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, mem, npages * 4096, addrs, &c1, &gran) == 0, "GWW part1");
            CHECK(c1 == 5 && gran == 4096, "GWW part1 c1=%llu", (unsigned long long)c1);
            CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, mem, npages * 4096, addrs + 5, &c2, &gran) == 0, "GWW part2");
            CHECK(c2 == 11, "GWW part2 latched overflow c2=%llu want 11", (unsigned long long)c2);
            for (size_t k = 0; k < 16; k++) {
                void *want = mem + (k * 16 + (iter & 15)) * 4096;
                CHECK(addrs[k] == want, "GWW order k=%zu got=%p want=%p", k, addrs[k], want);
            }
        } else {
            ULONG_PTR cnt = 256;
            ULONG gran = 0;
            CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, mem, npages * 4096, addrs, &cnt, &gran) == 0, "GWW full");
            CHECK(cnt == 16 && gran == 4096, "GWW full cnt=%llu want 16", (unsigned long long)cnt);
        }
        ULONG_PTR zero = 256;
        ULONG gran = 0;
        CHECK(GetWriteWatch(0, mem, npages * 4096, addrs, &zero, &gran) == 0 && zero == 0,
              "GWW after reset zero=%llu", (unsigned long long)zero);
    }
    VirtualFree(mem, 0, MEM_RELEASE);
    return 0;
}

static DWORD WINAPI ww_churn_worker(void *arg)
{
    WwWorkerArg *a = (WwWorkerArg *)arg;
    for (int i = 0; i < 60 && !*a->stop; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, 64 * 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        if (p) {
            p[0] = 1;
            DWORD old = 0;
            VirtualProtect(p, 4096, PAGE_READONLY, &old);
            VirtualProtect(p, 4096, PAGE_READWRITE, &old);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }
    return 0;
}

typedef struct {
    BYTE *buf;
    size_t size;
    volatile LONG *stop;
} WwRecvRaceArg;

static DWORD WINAPI ww_recv_observer(void *arg)
{
    WwRecvRaceArg *a = (WwRecvRaceArg *)arg;
    void *addrs[16];
    while (!*a->stop) {
        ULONG_PTR cnt = 16;
        ULONG gran = 0;
        if (GetWriteWatch(0, a->buf, a->size, addrs, &cnt, &gran) == 0) {
            /* Page 0 is pre-dirtied; pages 1..3 are ONLY written via recv() and must NEVER appear dirty! */
            for (ULONG_PTR i = 0; i < cnt; i++) {
                CHECK(addrs[i] == a->buf, "copy_no_trigger leaked transient dirty page %p (base=%p)", addrs[i], a->buf);
            }
        }
        Sleep(0);
    }
    return 0;
}

static DWORD WINAPI ww_protect_racer(void *arg)
{
    WwRecvRaceArg *a = (WwRecvRaceArg *)arg;
    while (!*a->stop) {
        DWORD old = 0;
        /* Exercises tt_write_watch_on_protect racing copy_no_trigger on pages 1..3 (#2). */
        (void)VirtualProtect(a->buf + 4096, a->size - 4096, PAGE_READWRITE, &old);
        Sleep(0);
    }
    return 0;
}

typedef struct {
    void *base;
    size_t size;
    volatile LONG *stop;
} WwAbaArg;

static DWORD WINAPI ww_aba_racer(void *arg)
{
    WwAbaArg *a = (WwAbaArg *)arg;
    void *addrs[16];
    while (!*a->stop) {
        ULONG_PTR cnt = 16;
        ULONG gran = 0;
        UINT r1 = GetWriteWatch(WRITE_WATCH_FLAG_RESET, a->base, a->size, addrs, &cnt, &gran);
        if (r1 != 0) CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "ww_aba GWW err=%lu", GetLastError());
        UINT r2 = ResetWriteWatch(a->base, a->size);
        if (r2 != 0) CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "ww_aba RWW err=%lu", GetLastError());
    }
    return 0;
}

static void test_writewatch_mt(void)
{
    void *probe = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!probe && GetLastError() == ERROR_NOT_SUPPORTED) {
        printf("NOTE: MEM_WRITE_WATCH not supported on this kernel, skipping writewatch section\n");
        return;
    }
    CHECK(probe != NULL, "VirtualAlloc MEM_WRITE_WATCH probe");
    if (!probe) return;
    VirtualFree(probe, 0, MEM_RELEASE);

    /* Regression (#1): GetWriteWatch / ResetWriteWatch on freed region must return ERROR_INVALID_PARAMETER. */
    {
        void *addrs[4];
        ULONG_PTR cnt = 4;
        ULONG gran = 0;
        CHECK(GetWriteWatch(0, probe, 4096, addrs, &cnt, &gran) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER,
              "GWW on freed region");
        CHECK(ResetWriteWatch(probe, 4096) == ~0u && GetLastError() == ERROR_INVALID_PARAMETER,
              "RWW on freed region");
    }

    /* Regression (#1): VirtualFree + realloc ABA race vs concurrent GetWriteWatch(RESET) / ResetWriteWatch. */
    {
        const size_t sz = 64 * 4096;
        void *hint = VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        CHECK(hint != NULL, "ww_aba hint alloc");
        if (hint) {
            volatile LONG stop_aba = 0;
            WwAbaArg aarg = { hint, sz, &stop_aba };
            HANDLE racer = CreateThread(NULL, 0, ww_aba_racer, &aarg, 0, NULL);
            CHECK(racer != NULL, "CreateThread ww_aba_racer");
            for (int iter = 0; iter < 50; iter++) {
                VirtualFree(hint, 0, MEM_RELEASE);
                void *p = VirtualAlloc(hint, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
                if (!p) {
                    p = VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
                    CHECK(p != NULL, "ww_aba fallback alloc");
                    if (!p) break;
                    hint = p;
                    aarg.base = p;
                }
                ((volatile BYTE *)p)[0] = (BYTE)(iter + 1);
            }
            InterlockedExchange(&stop_aba, 1);
            if (racer) {
                CHECK(WaitForSingleObject(racer, 15000) == WAIT_OBJECT_0, "ww_aba_racer join");
                CloseHandle(racer);
            }
            /* Once racer has stopped, a write to the live region must be tracked cleanly (no stale wipe). */
            CHECK(ResetWriteWatch(hint, sz) == 0, "ww_aba final ResetWriteWatch");
            ((volatile BYTE *)hint)[4096] = 0x77;
            void *addrs[4]; ULONG_PTR cnt = 4; ULONG gran = 0;
            CHECK(GetWriteWatch(0, hint, sz, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == (BYTE *)hint + 4096,
                  "ww_aba post-race dirty check cnt=%llu", (unsigned long long)cnt);
            VirtualFree(hint, 0, MEM_RELEASE);
        }
    }

    /* Concurrent scan workers + VirtualAlloc/VirtualProtect/VirtualFree churn workers. */
    volatile LONG stop_churn = 0;
    HANDLE ths[6];
    WwWorkerArg args[6];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i; args[i].stop = &stop_churn;
        ths[i] = CreateThread(NULL, 0, ww_scan_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread ww_scan %d", i);
    }
    for (int i = 4; i < 6; i++) {
        args[i].tid = i; args[i].stop = &stop_churn;
        ths[i] = CreateThread(NULL, 0, ww_churn_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread ww_churn %d", i);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 30000) == WAIT_OBJECT_0, "ww_scan timeout");
    InterlockedExchange(&stop_churn, 1);
    CHECK(WaitForMultipleObjects(2, ths + 4, TRUE, 30000) == WAIT_OBJECT_0, "ww_churn timeout");
    for (int i = 0; i < 6; i++) CloseHandle(ths[i]);

    /* Test tt_write_watch_copy_no_trigger vs concurrent GetWriteWatch AND VirtualProtect (#2) on SAME region. */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(ls, 1) == 0, "listen");
    int slen = sizeof(sin);
    CHECK(getsockname(ls, (struct sockaddr *)&sin, &slen) == 0, "getsockname");
    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sin, sizeof(sin)) == 0, "connect");
    SOCKET as = accept(ls, NULL, NULL);
    CHECK(as != INVALID_SOCKET, "accept");

    const size_t bufsz = 4 * 4096;
    BYTE *wbuf = (BYTE *)VirtualAlloc(NULL, bufsz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    BYTE *sbuf = (BYTE *)malloc(3 * 4096);
    CHECK(wbuf && sbuf, "ww recv alloc");
    if (wbuf && sbuf && as != INVALID_SOCKET && cs != INVALID_SOCKET) {
        CHECK(ResetWriteWatch(wbuf, bufsz) == 0, "ResetWriteWatch wbuf");
        wbuf[0] = 0x42; /* Pre-dirty page 0 only; pages 1..3 remain clean. */
        volatile LONG stop_obs = 0;
        WwRecvRaceArg rarg = { wbuf, bufsz, &stop_obs };
        HANDLE obs = CreateThread(NULL, 0, ww_recv_observer, &rarg, 0, NULL);
        HANDLE prt = CreateThread(NULL, 0, ww_protect_racer, &rarg, 0, NULL);
        CHECK(obs != NULL && prt != NULL, "CreateThread ww_recv_observer + ww_protect_racer");

        WSAEVENT rev = WSACreateEvent();
        CHECK(rev != WSA_INVALID_EVENT, "WSACreateEvent");
        for (int iter = 0; iter < 30; iter++) {
            memset(sbuf, (BYTE)(iter + 0x20), 3 * 4096);
            int recvd = 0;
            while (recvd < 3 * 4096) {
                /* Post pending WSARecv BEFORE send() so data arrives async via tt_write_watch_copy_no_trigger. */
                WSAOVERLAPPED rov;
                memset(&rov, 0, sizeof(rov));
                WSAResetEvent(rev);
                rov.hEvent = rev;
                WSABUF wb = { (ULONG)(3 * 4096 - recvd), (char *)(wbuf + 4096) + recvd };
                DWORD got_bytes = 0, rflags = 0;
                int rr = WSARecv(cs, &wb, 1, &got_bytes, &rflags, &rov, NULL);
                CHECK(rr == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
                      "WSARecv expected WSA_IO_PENDING iter=%d rr=%d err=%d", iter, rr, WSAGetLastError());
                int sent = send(as, (const char *)sbuf + recvd, 3 * 4096 - recvd, 0);
                CHECK(sent > 0, "send iter=%d", iter);
                if (sent <= 0) break;
                CHECK(WSAGetOverlappedResult(cs, &rov, &got_bytes, TRUE, &rflags) && got_bytes > 0,
                      "WSAGetOverlappedResult iter=%d got=%lu", iter, got_bytes);
                if (got_bytes == 0) break;
                recvd += (int)got_bytes;
            }
            CHECK(wbuf[4096] == (BYTE)(iter + 0x20) && wbuf[4 * 4096 - 1] == (BYTE)(iter + 0x20),
                  "recv payload mismatch iter=%d", iter);
        }
        WSACloseEvent(rev);
        InterlockedExchange(&stop_obs, 1);
        if (obs) { CHECK(WaitForSingleObject(obs, 10000) == WAIT_OBJECT_0, "ww_recv_observer join"); CloseHandle(obs); }
        if (prt) { CHECK(WaitForSingleObject(prt, 10000) == WAIT_OBJECT_0, "ww_protect_racer join"); CloseHandle(prt); }

        void *addrs[16];
        ULONG_PTR cnt = 16;
        ULONG gran = 0;
        CHECK(GetWriteWatch(0, wbuf, bufsz, addrs, &cnt, &gran) == 0, "final GWW wbuf");
        CHECK(cnt == 1 && addrs[0] == wbuf, "expected only page 0 dirty (no VirtualProtect/copy_no_trigger leak), got cnt=%llu first=%p",
              (unsigned long long)cnt, cnt ? addrs[0] : NULL);
    }
    if (wbuf) VirtualFree(wbuf, 0, MEM_RELEASE);
    free(sbuf);

    /* Regression (#3): >8 watched regions (12 adjacent 64 KiB regions) in a single copy_no_trigger call. */
    if (as != INVALID_SOCKET && cs != INVALID_SOCKET) {
        const size_t nregs = 12;
        const size_t reg_sz = 64 * 1024;
        const size_t span_sz = nregs * reg_sz;
        BYTE *span = (BYTE *)VirtualAlloc(NULL, span_sz, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(span != NULL, "12-region span reserve");
        if (span) {
            VirtualFree(span, 0, MEM_RELEASE);
            BYTE *regs[12] = { 0 };
            size_t ok_regs = 0;
            for (size_t i = 0; i < nregs; i++) {
                regs[i] = (BYTE *)VirtualAlloc(span + i * reg_sz, reg_sz,
                                               MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
                if (regs[i] == span + i * reg_sz) ok_regs++;
            }
            CHECK(ok_regs == nregs, "12 contiguous MEM_WRITE_WATCH regions: got %zu", ok_regs);
            if (ok_regs == nregs) {
                BYTE *big_send = (BYTE *)malloc(span_sz);
                CHECK(big_send != NULL, "12-region send buf");
                if (big_send) {
                    for (size_t i = 0; i < nregs; i++) {
                        CHECK(ResetWriteWatch(regs[i], reg_sz) == 0, "ResetWriteWatch reg %zu", i);
                        memset(big_send + i * reg_sz, (BYTE)(0x50 + i), reg_sz);
                    }
                    WSAEVENT rev = WSACreateEvent();
                    WSAOVERLAPPED rov;
                    memset(&rov, 0, sizeof(rov));
                    rov.hEvent = rev;
                    /* Single WSARecv spanning all 12 watched regions (MSG_WAITALL or full pending chunk)! */
                    WSABUF wb = { (ULONG)span_sz, (char *)span };
                    DWORD got_bytes = 0, rflags = MSG_WAITALL;
                    int rr = WSARecv(cs, &wb, 1, &got_bytes, &rflags, &rov, NULL);
                    CHECK(rr == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
                          "12-region WSARecv pending rr=%d err=%d", rr, WSAGetLastError());
                    size_t sent = 0;
                    while (sent < span_sz) {
                        int chunk = (int)((span_sz - sent) > 65536 ? 65536 : (span_sz - sent));
                        int sr = send(as, (const char *)big_send + sent, chunk, 0);
                        CHECK(sr > 0, "12-region send off=%zu", sent);
                        if (sr <= 0) break;
                        sent += (size_t)sr;
                    }
                    CHECK(WSAGetOverlappedResult(cs, &rov, &got_bytes, TRUE, &rflags) && got_bytes == span_sz,
                          "12-region WSAGetOverlappedResult got=%lu want=%zu", got_bytes, span_sz);
                    WSACloseEvent(rev);

                    for (size_t i = 0; i < nregs; i++) {
                        CHECK(regs[i][0] == (BYTE)(0x50 + i) && regs[i][reg_sz - 1] == (BYTE)(0x50 + i),
                              "12-region payload mismatch reg=%zu", i);
                        void *addrs[16];
                        ULONG_PTR cnt = 16;
                        ULONG gran = 0;
                        CHECK(GetWriteWatch(0, regs[i], reg_sz, addrs, &cnt, &gran) == 0 && cnt == 0,
                              "12-region reg=%zu dirty cnt=%llu want 0", i, (unsigned long long)cnt);
                    }
                    free(big_send);
                }
            }
            for (size_t i = 0; i < nregs; i++) if (regs[i]) VirtualFree(regs[i], 0, MEM_RELEASE);
        }
    }

    if (as != INVALID_SOCKET) closesocket(as);
    if (cs != INVALID_SOCKET) closesocket(cs);
    if (ls != INVALID_SOCKET) closesocket(ls);
    WSACleanup();
}

int main(void)
{
    char dir[MAX_PATH];
    make_temp_dir(dir, sizeof(dir));

    test_uring_sharded(dir);
    test_share_mt(dir);
    test_sd_tail_mt();
    test_awe_mt();
    test_writewatch_mt();

    RemoveDirectoryA(dir);
    if (g_fails == 0) {
        printf("TEST_H32_CONT_IO_1440 OK\n");
        return 0;
    }
    printf("TEST_H32_CONT_IO_1440 FAILED (%ld)\n", g_fails);
    return 1;
}
