/*
 * Wave 1380 regression test (Pass-4 Core Pipe, File, Sync, Process, Shobj,
 * IOCP, Broker, Spawn, Console, Comm & WS2 Siblings):
 *  1. Console init_title: live TEB->Peb + probed WindowTitle off-lock
 *  2. One-way pipe MAXIMUM_ALLOWED empty intersection -> ERROR_ACCESS_DENIED +
 *     ACCESS_SYSTEM_SECURITY gating & preservation on pipe client & pipe dir
 *  3. Existing named pipe cur_sd check: WRITE_OWNER + data rights in NtCreateNamedPipeFile
 *  4. In-process pipe_conn flush_pipe_done completion barrier (CancelIoEx/Disconnect/Close + VirtualFree)
 *  5. Read-only file MAXIMUM_ALLOWED empty intersection -> ERROR_ACCESS_DENIED + \\.\NUL tracked access
 *  6. GetStdHandle unmodified PEB fast path + live TEB->Peb fallback when PEB/PP mutated
 *  7. TlsAlloc / PEB->TlsBitmap / PEB->FastPebLock probe safety + concurrent thread/TlsAlloc
 *  8. Boundary descriptor probe safety & overflow/bounds validation (shobj.cpp)
 *  9. NtCreateWaitCompletionPacket & NtCreateIoCompletion SD/OBJ_OPENIF DACL + ACCESS_SYSTEM_SECURITY
 * 10. Ungated ACCESS_SYSTEM_SECURITY on NtCreateEvent/Mutant/Semaphore/Section/JobObject
 * 11. Cross-process DUPLICATE_CLOSE_SOURCE on HANDLE_FLAG_PROTECT_FROM_CLOSE -> STATUS_HANDLE_NOT_CLOSABLE
 * 12. Spawn live TEB->Peb DesktopInfo probe safety
 * 13. main_thread_exit teardown parity (ExitThread on main thread while worker runs)
 * 14. GetCommConfig unwritable size pointer probe
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, msg) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    ULONG Attributes, GrantedAccess, HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize, TypeInfoSize, SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;

typedef NTSTATUS_ (WINAPI *pNtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateEvent)(HANDLE *, ACCESS_MASK, OA_ *, ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtCreateMutant)(HANDLE *, ACCESS_MASK, OA_ *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtCreateSemaphore)(HANDLE *, ACCESS_MASK, OA_ *, LONG, LONG);
typedef NTSTATUS_ (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, OA_ *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *pNtCreateJobObject)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateNamedPipeFile)(HANDLE *, ULONG, OA_ *, IOSB_ *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreatePrivateNamespace)(HANDLE *, ACCESS_MASK, OA_ *, void *);
typedef void (WINAPI *pRtlAcquirePebLock)(void);
typedef void (WINAPI *pRtlReleasePebLock)(void);

static pNtQueryObject fnNtQueryObject;
static pNtCreateIoCompletion fnNtCreateIoCompletion;
static pNtCreateWaitCompletionPacket fnNtCreateWaitCompletionPacket;
static pNtCreateEvent fnNtCreateEvent;
static pNtCreateMutant fnNtCreateMutant;
static pNtCreateSemaphore fnNtCreateSemaphore;
static pNtCreateSection fnNtCreateSection;
static pNtCreateJobObject fnNtCreateJobObject;
static pNtCreateNamedPipeFile fnNtCreateNamedPipeFile;
static pNtDuplicateObject fnNtDuplicateObject;
static pNtCreatePrivateNamespace fnNtCreatePrivateNamespace;
static pRtlAcquirePebLock fnRtlAcquirePebLock;
static pRtlReleasePebLock fnRtlReleasePebLock;

static uint8_t *get_teb(void)
{
#ifdef _WIN64
    uint8_t *p;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(p));
    return p;
#else
    uint8_t *p;
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(p));
    return p;
#endif
}

static uint8_t *get_peb(void)
{
#ifdef _WIN64
    return *(uint8_t **)(get_teb() + 0x60);
#else
    return *(uint8_t **)(get_teb() + 0x30);
#endif
}

static void set_teb_peb(void *p)
{
#ifdef _WIN64
    *(void **)(get_teb() + 0x60) = p;
#else
    *(void **)(get_teb() + 0x30) = p;
#endif
}

static DWORD query_granted(HANDLE h)
{
    OBJ_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof bi);
    if (!fnNtQueryObject || fnNtQueryObject(h, 0, &bi, sizeof bi, NULL) != 0) return 0;
    return bi.GrantedAccess;
}

static BOOL set_se_security_priv(BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = 8; /* SeSecurityPrivilege */
    tp.Privileges[0].Luid.HighPart = 0;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static BOOL build_everyone_dacl_sd(DWORD mask, SECURITY_DESCRIPTOR *sd, BYTE *acl_buf, DWORD acl_size, BOOL restrict_owner)
{
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    BOOL ok = InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
              InitializeAcl((PACL)acl_buf, acl_size, ACL_REVISION) &&
              AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, mask, sid);
    FreeSid(sid);
    if (ok && restrict_owner) {
        /* S-1-3-4 (OWNER RIGHTS): replaces implicit owner READ_CONTROL|WRITE_DAC with mask only */
        SID_IDENTIFIER_AUTHORITY creator = SECURITY_CREATOR_SID_AUTHORITY;
        PSID ownr = NULL;
        if (!AllocateAndInitializeSid(&creator, 1, 4, 0, 0, 0, 0, 0, 0, 0, &ownr)) return FALSE;
        ok = AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, mask, ownr);
        FreeSid(ownr);
    }
    if (ok) ok = SetSecurityDescriptorDacl(sd, TRUE, (PACL)acl_buf, FALSE);
    return ok;
}

/* 1. Console init_title: live TEB->Peb + probed WindowTitle off-lock */
static void test_console_init_title_probe(void)
{
    uint8_t *real_peb = get_peb();
    uint8_t fake_peb[0x200];
    uint8_t fake_pp[0x200];
    memset(fake_peb, 0, sizeof fake_peb);
    memset(fake_pp, 0, sizeof fake_pp);
#ifdef _WIN64
    *(void **)(fake_peb + 0x20) = fake_pp;
    /* WindowTitle UNICODE_STRING at offset 0xB0 in RTL_USER_PROCESS_PARAMETERS (x64) */
    US_ *wt = (US_ *)(fake_pp + 0xB0);
#else
    *(void **)(fake_peb + 0x10) = fake_pp;
    /* WindowTitle UNICODE_STRING at offset 0x70 in RTL_USER_PROCESS_PARAMETERS (x86) */
    US_ *wt = (US_ *)(fake_pp + 0x70);
#endif
    void *bad_wt = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_wt != NULL, "VirtualAlloc bad_wt");
    if (bad_wt) {
        wt->Length = 16;
        wt->MaximumLength = 16;
        wt->Buffer = (WCHAR *)bad_wt; /* unmapped */

        set_teb_peb(fake_peb);
        WCHAR title[256] = {0};
        GetConsoleTitleW(title, 256); /* must not crash even with unmapped WindowTitle.Buffer */
        set_teb_peb(real_peb);
        VirtualFree(bad_wt, 0, MEM_RELEASE);
    }

    /* Normal title set/get round-trip (if console attached) */
    if (SetConsoleTitleW(L"Wave1380Title")) {
        WCHAR got[256] = {0};
        DWORD n = GetConsoleTitleW(got, 256);
        CHECK(n > 0 && wcscmp(got, L"Wave1380Title") == 0, "console title round-trip");
    }
}

/* 2. One-way pipe MAXIMUM_ALLOWED empty intersection + ACCESS_SYSTEM_SECURITY */
static void test_pipe_max_allowed_and_sacl(void)
{
    SECURITY_DESCRIPTOR sd;
    BYTE acl_buf[256];
    /* Grant ONLY FILE_WRITE_DATA (0x2) with OWNER RIGHTS (S-1-3-4) on an OUTBOUND-only pipe (intersection == 0!) */
    CHECK(build_everyone_dacl_sd(0x00000002u, &sd, acl_buf, sizeof acl_buf, TRUE), "build pipe dacl");
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };

    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\w1380_oneway_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_OUTBOUND, PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, &sa);
    CHECK(srv != INVALID_HANDLE_VALUE, "create one-way pipe with write-only dacl");
    if (srv != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HANDLE cli = CreateFileW(pname, MAXIMUM_ALLOWED, 0, NULL, OPEN_EXISTING, 0, NULL);
        DWORD gle = GetLastError();
        CHECK(cli == INVALID_HANDLE_VALUE && gle == ERROR_ACCESS_DENIED,
              "one-way pipe MAXIMUM_ALLOWED empty intersection must fail ERROR_ACCESS_DENIED");
        if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
        CloseHandle(srv);
    }

    /* ACCESS_SYSTEM_SECURITY gating & preservation on pipe client and \\.\pipe\ dir */
    set_se_security_priv(FALSE);
    SetLastError(0);
    HANDLE pdir_fail = CreateFileW(L"\\\\.\\pipe\\", ACCESS_SYSTEM_SECURITY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(pdir_fail == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "pipe dir ACCESS_SYSTEM_SECURITY without priv must fail ERROR_PRIVILEGE_NOT_HELD");
    if (pdir_fail != INVALID_HANDLE_VALUE) CloseHandle(pdir_fail);

    swprintf(pname, 128, L"\\\\.\\pipe\\w1380_sacl_%lu", (unsigned long)GetCurrentProcessId());
    srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "create duplex pipe for sacl test");
    if (srv != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HANDLE cli_fail = CreateFileW(pname, GENERIC_READ | ACCESS_SYSTEM_SECURITY, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli_fail == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
              "pipe client ACCESS_SYSTEM_SECURITY without priv must fail ERROR_PRIVILEGE_NOT_HELD");
        if (cli_fail != INVALID_HANDLE_VALUE) CloseHandle(cli_fail);

        if (set_se_security_priv(TRUE)) {
            HANDLE pdir_ok = CreateFileW(L"\\\\.\\pipe\\", ACCESS_SYSTEM_SECURITY, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(pdir_ok != INVALID_HANDLE_VALUE, "pipe dir ACCESS_SYSTEM_SECURITY with priv");
            if (pdir_ok != INVALID_HANDLE_VALUE) {
                CHECK((query_granted(pdir_ok) & ACCESS_SYSTEM_SECURITY) != 0, "pipe dir preserves ACCESS_SYSTEM_SECURITY");
                CloseHandle(pdir_ok);
            }
            HANDLE cli_ok = CreateFileW(pname, GENERIC_READ | ACCESS_SYSTEM_SECURITY, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(cli_ok != INVALID_HANDLE_VALUE, "pipe client ACCESS_SYSTEM_SECURITY with priv");
            if (cli_ok != INVALID_HANDLE_VALUE) {
                CHECK((query_granted(cli_ok) & ACCESS_SYSTEM_SECURITY) != 0, "pipe client preserves ACCESS_SYSTEM_SECURITY");
                CloseHandle(cli_ok);
            }
            set_se_security_priv(FALSE);
        }
        CloseHandle(srv);
    }
}

/* 3. Existing named pipe cur_sd check: WRITE_OWNER + data rights */
static void test_pipe_nt_create_cur_sd(void)
{
    if (!fnNtCreateNamedPipeFile) return;
    SECURITY_DESCRIPTOR sd;
    BYTE acl_buf[256];
    /* Allow FILE_CREATE_PIPE_INSTANCE (0x4) | FILE_READ_DATA (0x1) | SYNCHRONIZE (0x100000); deny WRITE_OWNER & FILE_WRITE_DATA */
    CHECK(build_everyone_dacl_sd(0x00100005u, &sd, acl_buf, sizeof acl_buf, FALSE), "build nt pipe dacl");

    WCHAR ntname[128];
    swprintf(ntname, 128, L"\\Device\\NamedPipe\\w1380_ntsd_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(wcslen(ntname) * 2), (USHORT)(wcslen(ntname) * 2 + 2), ntname };
    OA_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, &sd, NULL };
    IOSB_ iosb = {0};
    LARGE_INTEGER to;
    to.QuadPart = -500000LL;
    HANDLE h1 = NULL;
    NTSTATUS_ st = fnNtCreateNamedPipeFile(&h1, 0x00100003u /* READ|WRITE|SYNC */, &oa, &iosb,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, 2 /* FILE_CREATE */, 0,
                                           0, 0, 0, 4, 4096, 4096, &to);
    CHECK(st == 0 && h1 != NULL, "first NtCreateNamedPipeFile instance");
    if (st == 0 && h1) {
        oa.SecurityDescriptor = NULL;
        HANDLE h2 = NULL;
        /* WRITE_OWNER requested -> must be denied by cur_sd */
        st = fnNtCreateNamedPipeFile(&h2, 0x00100001u | WRITE_OWNER, &oa, &iosb,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, 3 /* FILE_OPEN_IF */, 0,
                                     0, 0, 0, 4, 4096, 4096, &to);
        CHECK(st == (NTSTATUS_)0xC0000022, "existing pipe NtCreateNamedPipeFile WRITE_OWNER denied");
        if (h2) CloseHandle(h2);

        /* FILE_WRITE_DATA requested -> must be denied by cur_sd */
        h2 = NULL;
        st = fnNtCreateNamedPipeFile(&h2, 0x00100002u, &oa, &iosb,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, 3 /* FILE_OPEN_IF */, 0,
                                     0, 0, 0, 4, 4096, 4096, &to);
        CHECK(st == (NTSTATUS_)0xC0000022, "existing pipe NtCreateNamedPipeFile FILE_WRITE_DATA denied");
        if (h2) CloseHandle(h2);

        /* FILE_READ_DATA only -> allowed by cur_sd */
        h2 = NULL;
        st = fnNtCreateNamedPipeFile(&h2, 0x00100001u, &oa, &iosb,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, 3 /* FILE_OPEN_IF */, 0,
                                     0, 0, 0, 4, 4096, 4096, &to);
        CHECK(st == 0 && h2 != NULL, "existing pipe NtCreateNamedPipeFile FILE_READ_DATA allowed");
        if (h2) CloseHandle(h2);
        CloseHandle(h1);
    }
}

/* 4. In-process pipe_conn flush_pipe_done completion barrier */
typedef struct {
    HANDLE cli;
    volatile LONG stop;
} PipeStressCtx;

static DWORD WINAPI pipe_writer_thread(void *arg)
{
    PipeStressCtx *ctx = (PipeStressCtx *)arg;
    char msg[32] = "hello_pipe_barrier";
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD w = 0;
        if (!WriteFile(ctx->cli, msg, sizeof msg, &w, NULL)) break;
    }
    return 0;
}

static void test_pipe_conn_completion_barrier(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\w1380_bar_%lu", (unsigned long)GetCurrentProcessId());
    for (int iter = 0; iter < 30; iter++) {
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "barrier pipe server");
        if (srv == INVALID_HANDLE_VALUE) break;
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "barrier pipe client");
        if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); break; }

        PipeStressCtx ctx = { cli, 0 };
        HANDLE th = CreateThread(NULL, 0, pipe_writer_thread, &ctx, 0, NULL);
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "barrier VirtualAlloc");
        if (page) {
            OVERLAPPED *ov = (OVERLAPPED *)page;
            memset(ov, 0, sizeof *ov);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            ov->hEvent = ev;
            DWORD got = 0;
            BOOL ok = ReadFile(srv, page + 4096, 32, &got, ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) {
                if ((iter % 3) == 0) CancelIoEx(srv, ov);
                else if ((iter % 3) == 1) DisconnectNamedPipe(srv);
                else { CloseHandle(srv); srv = INVALID_HANDLE_VALUE; }
            }
            /* Immediately unmap OVERLAPPED + buffer page: barrier must have drained flush_pipe_done */
            VirtualFree(page, 0, MEM_RELEASE);
            CloseHandle(ev);
        }
        InterlockedExchange(&ctx.stop, 1);
        if (srv != INVALID_HANDLE_VALUE) DisconnectNamedPipe(srv);
        CloseHandle(cli);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    }
    CHECK(1, "pipe_conn completion barrier stress survived");
}

/* 5. Read-only file MAXIMUM_ALLOWED empty intersection + \\.\NUL tracked access */
static void test_file_max_allowed_and_nul(void)
{
    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(fpath, MAX_PATH, L"%sw1380_ro_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(fpath);

    SECURITY_DESCRIPTOR sd;
    BYTE acl_buf[256];
    /* Grant ONLY FILE_WRITE_DATA (0x2) with OWNER RIGHTS (S-1-3-4) */
    CHECK(build_everyone_dacl_sd(0x00000002u, &sd, acl_buf, sizeof acl_buf, TRUE), "build file dacl");
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };

    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE | WRITE_DAC, 0, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file with write-only dacl");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "abc", 3, &w, NULL);
        CloseHandle(hf);

        CHECK(SetFileAttributesW(fpath, FILE_ATTRIBUTE_READONLY), "set FILE_ATTRIBUTE_READONLY");
        SetLastError(0);
        HANDLE hro = CreateFileW(fpath, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD gle = GetLastError();
        CHECK(hro == INVALID_HANDLE_VALUE && gle == ERROR_ACCESS_DENIED,
              "read-only file MAXIMUM_ALLOWED empty intersection must fail ERROR_ACCESS_DENIED");
        if (hro != INVALID_HANDLE_VALUE) CloseHandle(hro);

        SetFileAttributesW(fpath, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(fpath);
    }

    HANDLE hnul = CreateFileW(L"\\\\.\\NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hnul != INVALID_HANDLE_VALUE, "open \\\\.\\NUL");
    if (hnul != INVALID_HANDLE_VALUE) {
        DWORD ga = query_granted(hnul);
        CHECK((ga & 0x00000002u) != 0 && (ga & 0x00000001u) == 0, "\\\\.\\NUL handle has tracked write-only access");
        CloseHandle(hnul);
    }
}

/* 6. GetStdHandle unmodified PEB fast path + live TEB->Peb probe fallback */
static void test_get_std_handle(void)
{
    HANDLE out1 = GetStdHandle(STD_OUTPUT_HANDLE);
    CHECK(out1 != INVALID_HANDLE_VALUE, "GetStdHandle normal");
    HANDLE out2 = GetStdHandle(STD_OUTPUT_HANDLE);
    CHECK(out1 == out2, "GetStdHandle fast path consistent");

    void *bad_peb = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_peb != NULL, "VirtualAlloc bad_peb");
    if (bad_peb) {
        uint8_t *real_peb = get_peb();
        set_teb_peb(bad_peb); /* unmapped */
        HANDLE out_bad = GetStdHandle(STD_OUTPUT_HANDLE);
        set_teb_peb(real_peb);
        VirtualFree(bad_peb, 0, MEM_RELEASE);
        CHECK(out_bad == out1, "GetStdHandle falls back safely on bad TEB->Peb");
    }
}

/* 7. TlsAlloc / PEB->TlsBitmap / PEB->FastPebLock probe safety */
static DWORD WINAPI tls_churn_thread(void *arg)
{
    (void)arg;
    DWORD s = TlsAlloc();
    if (s != TLS_OUT_OF_INDEXES) {
        TlsSetValue(s, (void *)(uintptr_t)0x55AA);
        TlsFree(s);
    }
    return 0;
}

static void test_tls_and_peb_lock_probes(void)
{
    uint8_t *real_peb = get_peb();
    uint8_t fake_peb[0x300];
    memset(fake_peb, 0, sizeof fake_peb);
    void *bad_tls = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_tls != NULL, "VirtualAlloc bad_tls");
    if (bad_tls) {
#ifdef _WIN64
        *(void **)(fake_peb + 0x038) = bad_tls; /* PEB_FastPebLock (x64) */
        *(void **)(fake_peb + 0x078) = bad_tls; /* PEB_TlsBitmap (x64) */
        *(void **)(fake_peb + 0x238) = bad_tls; /* PEB_TlsExpansionBitmap (x64) */
#else
        *(void **)(fake_peb + 0x01C) = bad_tls; /* PEB_FastPebLock (x86) */
        *(void **)(fake_peb + 0x040) = bad_tls; /* PEB_TlsBitmap (x86) */
        *(void **)(fake_peb + 0x150) = bad_tls; /* PEB_TlsExpansionBitmap (x86) */
#endif
        set_teb_peb(fake_peb);
        DWORD bad_slot = TlsAlloc();
        CHECK(bad_slot == TLS_OUT_OF_INDEXES, "TlsAlloc on unmapped PEB->TlsBitmap returns TLS_OUT_OF_INDEXES safely");
        if (fnRtlAcquirePebLock && fnRtlReleasePebLock) {
            fnRtlAcquirePebLock();
            fnRtlReleasePebLock();
        }
        set_teb_peb(bad_tls);
        bad_slot = TlsAlloc();
        CHECK(bad_slot == TLS_OUT_OF_INDEXES, "TlsAlloc on unmapped TEB->Peb returns TLS_OUT_OF_INDEXES safely");
        if (fnRtlAcquirePebLock && fnRtlReleasePebLock) {
            fnRtlAcquirePebLock();
            fnRtlReleasePebLock();
        }
        set_teb_peb(real_peb);
        VirtualFree(bad_tls, 0, MEM_RELEASE);
    }

    /* Concurrent CreateThread + TlsAlloc stress */
    HANDLE ths[8];
    for (int i = 0; i < 8; i++) ths[i] = CreateThread(NULL, 0, tls_churn_thread, NULL, 0, NULL);
    for (int i = 0; i < 16; i++) {
        DWORD s = TlsAlloc();
        CHECK(s != TLS_OUT_OF_INDEXES, "TlsAlloc after probe test");
        if (s != TLS_OUT_OF_INDEXES) TlsFree(s);
    }
    WaitForMultipleObjects(8, ths, TRUE, 5000);
    for (int i = 0; i < 8; i++) if (ths[i]) CloseHandle(ths[i]);
}

/* 8. Boundary descriptor validation & probe safety (shobj.cpp) */
static void test_boundary_descriptor_safety(void)
{
    HANDLE bd = CreateBoundaryDescriptorW(L"W1380Bound", 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW");
    if (!bd) return;

    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    PSID sid = NULL;
    CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid), "alloc world sid");

    /* Read-only pointer for HANDLE* bd parameter must fail cleanly without crashing */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "alloc ro page for bd");
    if (ro && sid) {
        *(HANDLE *)ro = bd;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        BOOL ok = AddSIDToBoundaryDescriptor((HANDLE *)ro, sid);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "AddSIDToBoundaryDescriptor on read-only HANDLE* fails cleanly");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Unmapped SID pointer must fail cleanly */
    void *bad_sid = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_sid != NULL, "VirtualAlloc bad_sid");
    if (bad_sid) {
        SetLastError(0);
        CHECK(!AddSIDToBoundaryDescriptor(&bd, bad_sid), "AddSIDToBoundaryDescriptor on unmapped SID fails cleanly");
        VirtualFree(bad_sid, 0, MEM_RELEASE);
    }

    /* Valid add + create/open private namespace */
    if (sid) {
        CHECK(AddSIDToBoundaryDescriptor(&bd, sid), "AddSIDToBoundaryDescriptor valid");
        WCHAR alias[64], alias2[64];
        swprintf(alias, 64, L"W1380Ns_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(alias2, 64, L"W1380Ns2_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE ns = CreatePrivateNamespaceW(NULL, bd, alias);
        CHECK(ns != NULL, "CreatePrivateNamespaceW valid");
        if (ns) {
            /* Win11 26100: reusing an already-open alias in the same process fails ERROR_ALREADY_EXISTS. */
            SetLastError(0);
            HANDLE ns_dup = OpenPrivateNamespaceW(bd, alias);
            CHECK(ns_dup == NULL && GetLastError() == ERROR_ALREADY_EXISTS, "OpenPrivateNamespaceW dup alias rejected");
            if (ns_dup) ClosePrivateNamespace(ns_dup, 0);
            HANDLE ns2 = OpenPrivateNamespaceW(bd, alias2);
            CHECK(ns2 != NULL, "OpenPrivateNamespaceW valid");
            if (ns2) ClosePrivateNamespace(ns2, 0);
            ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
        }
        FreeSid(sid);
    }
    DeleteBoundaryDescriptor(bd);

    /* Crafted malformed boundary descriptor via NtCreatePrivateNamespace */
    if (fnNtCreatePrivateNamespace) {
        struct { uint32_t magic, items, total, flags, etype, esize; } bad_bd = {
            0x444E4254u, 1, 24, 0, 1, 0xFFFFFFFCu /* 32-bit overflow if unchecked */
        };
        HANDLE hns = NULL;
        NTSTATUS_ st = fnNtCreatePrivateNamespace(&hns, 0x000F000Fu, NULL, &bad_bd);
        CHECK(st != 0 && hns == NULL, "NtCreatePrivateNamespace rejects overflowing bd entry size");
        if (hns) CloseHandle(hns);
    }
}

/* 9 & 10. NtCreateWaitCompletionPacket / NtCreateIoCompletion / Sync / Section / Job ACCESS_SYSTEM_SECURITY + WCP DACL */
static void test_sacl_and_wcp_dacl(void)
{
    set_se_security_priv(FALSE);
    HANDLE h = NULL;
    if (fnNtCreateIoCompletion) {
        NTSTATUS_ st = fnNtCreateIoCompletion(&h, ACCESS_SYSTEM_SECURITY, NULL, 0);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateIoCompletion ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }
    if (fnNtCreateWaitCompletionPacket) {
        NTSTATUS_ st = fnNtCreateWaitCompletionPacket(&h, ACCESS_SYSTEM_SECURITY, NULL);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateWaitCompletionPacket ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }
    if (fnNtCreateEvent) {
        NTSTATUS_ st = fnNtCreateEvent(&h, ACCESS_SYSTEM_SECURITY, NULL, 0, FALSE);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateEvent ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }
    if (fnNtCreateMutant) {
        NTSTATUS_ st = fnNtCreateMutant(&h, ACCESS_SYSTEM_SECURITY, NULL, FALSE);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateMutant ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }
    if (fnNtCreateSemaphore) {
        NTSTATUS_ st = fnNtCreateSemaphore(&h, ACCESS_SYSTEM_SECURITY, NULL, 0, 1);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateSemaphore ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }
    if (fnNtCreateSection) {
        LARGE_INTEGER sz; sz.QuadPart = 4096;
        NTSTATUS_ st = fnNtCreateSection(&h, ACCESS_SYSTEM_SECURITY | SECTION_QUERY, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateSection ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }
    if (fnNtCreateJobObject) {
        NTSTATUS_ st = fnNtCreateJobObject(&h, ACCESS_SYSTEM_SECURITY, NULL);
        CHECK(st == (NTSTATUS_)0xC0000061 && h == NULL, "NtCreateJobObject ungated ACCESS_SYSTEM_SECURITY -> STATUS_PRIVILEGE_NOT_HELD");
        if (h) { CloseHandle(h); h = NULL; }
    }

    /* With SeSecurityPrivilege enabled: all succeed and preserve ACCESS_SYSTEM_SECURITY */
    if (set_se_security_priv(TRUE)) {
        if (fnNtCreateIoCompletion) {
            NTSTATUS_ st = fnNtCreateIoCompletion(&h, IO_COMPLETION_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL, 0);
            CHECK(st == 0 && (query_granted(h) & ACCESS_SYSTEM_SECURITY) != 0, "NtCreateIoCompletion preserves ACCESS_SYSTEM_SECURITY");
            if (h) { CloseHandle(h); h = NULL; }
        }
        if (fnNtCreateWaitCompletionPacket) {
            NTSTATUS_ st = fnNtCreateWaitCompletionPacket(&h, 0x000F0001u | ACCESS_SYSTEM_SECURITY, NULL);
            CHECK(st == 0 && (query_granted(h) & ACCESS_SYSTEM_SECURITY) != 0, "NtCreateWaitCompletionPacket preserves ACCESS_SYSTEM_SECURITY");
            if (h) { CloseHandle(h); h = NULL; }
        }
        if (fnNtCreateEvent) {
            NTSTATUS_ st = fnNtCreateEvent(&h, EVENT_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL, 0, FALSE);
            CHECK(st == 0 && (query_granted(h) & ACCESS_SYSTEM_SECURITY) != 0, "NtCreateEvent preserves ACCESS_SYSTEM_SECURITY");
            if (h) { CloseHandle(h); h = NULL; }
        }
        if (fnNtCreateSection) {
            LARGE_INTEGER sz; sz.QuadPart = 4096;
            NTSTATUS_ st = fnNtCreateSection(&h, SECTION_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
            CHECK(st == 0 && (query_granted(h) & ACCESS_SYSTEM_SECURITY) != 0, "NtCreateSection preserves ACCESS_SYSTEM_SECURITY");
            if (h) { CloseHandle(h); h = NULL; }
        }
        if (fnNtCreateJobObject) {
            NTSTATUS_ st = fnNtCreateJobObject(&h, JOB_OBJECT_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL);
            CHECK(st == 0 && (query_granted(h) & ACCESS_SYSTEM_SECURITY) != 0, "NtCreateJobObject preserves ACCESS_SYSTEM_SECURITY");
            if (h) { CloseHandle(h); h = NULL; }
        }
        set_se_security_priv(FALSE);
    }

    /* Named NtCreateWaitCompletionPacket SD capture + OBJ_OPENIF DACL enforcement */
    if (fnNtCreateWaitCompletionPacket) {
        SECURITY_DESCRIPTOR sd;
        BYTE acl_buf[256];
        /* Allow READ_CONTROL (0x20000) only; deny WAIT_COMPLETION_PACKET_MODIFY_STATE (0x1) */
        CHECK(build_everyone_dacl_sd(READ_CONTROL, &sd, acl_buf, sizeof acl_buf, FALSE), "build wcp dacl");
        WCHAR wname[128];
        swprintf(wname, 128, L"\\BaseNamedObjects\\W1380Wcp_%lu", (unsigned long)GetCurrentProcessId());
        US_ us = { (USHORT)(wcslen(wname) * 2), (USHORT)(wcslen(wname) * 2 + 2), wname };
        OA_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, &sd, NULL };
        HANDLE w1 = NULL;
        NTSTATUS_ st = fnNtCreateWaitCompletionPacket(&w1, 0x000F0001u, &oa);
        CHECK(st == 0 && w1 != NULL, "create named WCP with SD");
        if (st == 0 && w1) {
            oa.Attributes = 0x40 | 0x80 /* OBJ_OPENIF */;
            oa.SecurityDescriptor = NULL;
            HANDLE w2 = NULL;
            st = fnNtCreateWaitCompletionPacket(&w2, 0x1 /* MODIFY_STATE */, &oa);
            CHECK(st == (NTSTATUS_)0xC0000022 && w2 == NULL, "WCP OBJ_OPENIF enforces DACL (denies MODIFY_STATE)");
            if (w2) CloseHandle(w2);

            w2 = NULL;
            st = fnNtCreateWaitCompletionPacket(&w2, READ_CONTROL, &oa);
            CHECK(st == (NTSTATUS_)0x40000000 && w2 != NULL, "WCP OBJ_OPENIF allows READ_CONTROL -> STATUS_OBJECT_NAME_EXISTS");
            if (w2) CloseHandle(w2);
            CloseHandle(w1);
        }
    }
}

/* 11. Cross-process DUPLICATE_CLOSE_SOURCE on HANDLE_FLAG_PROTECT_FROM_CLOSE -> STATUS_HANDLE_NOT_CLOSABLE */
static void test_xproc_dup_close_protected(const WCHAR *self_exe)
{
    if (!fnNtDuplicateObject) return;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rpipe = NULL, wpipe = NULL;
    CHECK(CreatePipe(&rpipe, &wpipe, &sa, 0), "xproc pipe");
    SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

    WCHAR evt_name[64];
    swprintf(evt_name, 64, L"W1380DoneEvt_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE done_ev = CreateEventW(NULL, TRUE, FALSE, evt_name);

    WCHAR cmd[MAX_PATH + 128];
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" --child-protected %ls", self_exe, evt_name);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wpipe;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wpipe);
    CHECK(ok, "spawn --child-protected");
    if (ok) {
        char buf[64] = {0};
        DWORD got = 0;
        ReadFile(rpipe, buf, sizeof buf - 1, &got, NULL);
        unsigned long long hval = strtoull(buf, NULL, 16);
        CHECK(hval != 0, "received child protected handle");
        if (hval) {
            HANDLE rh = (HANDLE)(uintptr_t)hval;
            /* HB_CLOSE path: TargetProcess = NULL, DUPLICATE_CLOSE_SOURCE */
            NTSTATUS_ st = fnNtDuplicateObject(pi.hProcess, rh, NULL, NULL, 0, 0, DUPLICATE_CLOSE_SOURCE);
            CHECK(st == (NTSTATUS_)0xC0000235, "xproc NtDuplicateObject(HB_CLOSE) on protected handle -> STATUS_HANDLE_NOT_CLOSABLE");
            /* HB_GET path: TargetProcess = self, DUPLICATE_CLOSE_SOURCE */
            HANDLE dup = NULL;
            st = fnNtDuplicateObject(pi.hProcess, rh, GetCurrentProcess(), &dup, 0, 0, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
            CHECK(st == (NTSTATUS_)0xC0000235 && dup == NULL, "xproc NtDuplicateObject(HB_GET) on protected handle -> STATUS_HANDLE_NOT_CLOSABLE");
            if (dup) CloseHandle(dup);
        }
        SetEvent(done_ev);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rpipe);
    if (done_ev) CloseHandle(done_ev);
}

/* 12. Spawn with live TEB->Peb bad DesktopInfo.Buffer */
static void test_spawn_live_peb_desktop_probe(const WCHAR *self_exe)
{
    uint8_t *real_peb = get_peb();
    uint8_t fake_peb[0x200];
    uint8_t fake_pp[0x200];
    memset(fake_peb, 0, sizeof fake_peb);
    memset(fake_pp, 0, sizeof fake_pp);
#ifdef _WIN64
    *(void **)(fake_peb + 0x20) = fake_pp;
    /* DesktopInfo UNICODE_STRING at offset 0xC0 (x64) */
    US_ *di = (US_ *)(fake_pp + 0xC0);
#else
    *(void **)(fake_peb + 0x10) = fake_pp;
    /* DesktopInfo UNICODE_STRING at offset 0x78 (x86) */
    US_ *di = (US_ *)(fake_pp + 0x78);
#endif
    void *bad_di = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_di != NULL, "VirtualAlloc bad_di");
    if (!bad_di) return;
    di->Length = 16;
    di->MaximumLength = 16;
    di->Buffer = (WCHAR *)bad_di; /* unmapped */

    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-noop", self_exe);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);

    set_teb_peb(fake_peb);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    set_teb_peb(real_peb);
    VirtualFree(bad_di, 0, MEM_RELEASE);

    CHECK(ok, "CreateProcessW survives bad live TEB->Peb DesktopInfo.Buffer");
    if (ok) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 7, "noop child exited 7");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* 13. main_thread_exit teardown parity */
static void test_main_thread_exit_child(const WCHAR *self_exe)
{
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-main-exit", self_exe);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn --child-main-exit");
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 42, "main_thread_exit child exits cleanly with worker code 42");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* 14. GetCommConfig unwritable size pointer probe */
static void test_comm_config_probe(void)
{
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "alloc ro page for GetCommConfig");
    if (ro) {
        *(DWORD *)ro = sizeof(COMMCONFIG);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        COMMCONFIG cc;
        memset(&cc, 0, sizeof cc);
        SetLastError(0);
        BOOL ok = GetCommConfig(INVALID_HANDLE_VALUE, &cc, (DWORD *)ro);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetCommConfig with read-only size ptr fails cleanly");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

static DWORD WINAPI child_main_exit_worker(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 2000);
    Sleep(20);
    ExitProcess(42);
    return 42;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-noop") == 0) return 7;
    if (argc >= 3 && strcmp(argv[1], "--child-protected") == 0) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
        char msg[64];
        int n = snprintf(msg, sizeof msg, "%llx\n", (unsigned long long)(uintptr_t)ev);
        DWORD w = 0;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), msg, (DWORD)n, &w, NULL);
        WCHAR wname[64];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, wname, 64);
        HANDLE done_ev = OpenEventW(SYNCHRONIZE, FALSE, wname);
        if (done_ev) { WaitForSingleObject(done_ev, 5000); CloseHandle(done_ev); }
        SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CloseHandle(ev);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-main-exit") == 0) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, child_main_exit_worker, ev, 0, NULL);
        SetEvent(ev);
        (void)th;
        ExitThread(0);
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    fnNtQueryObject = (pNtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    fnNtCreateIoCompletion = (pNtCreateIoCompletion)GetProcAddress(ntdll, "NtCreateIoCompletion");
    fnNtCreateWaitCompletionPacket = (pNtCreateWaitCompletionPacket)GetProcAddress(ntdll, "NtCreateWaitCompletionPacket");
    fnNtCreateEvent = (pNtCreateEvent)GetProcAddress(ntdll, "NtCreateEvent");
    fnNtCreateMutant = (pNtCreateMutant)GetProcAddress(ntdll, "NtCreateMutant");
    fnNtCreateSemaphore = (pNtCreateSemaphore)GetProcAddress(ntdll, "NtCreateSemaphore");
    fnNtCreateSection = (pNtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    fnNtCreateJobObject = (pNtCreateJobObject)GetProcAddress(ntdll, "NtCreateJobObject");
    fnNtCreateNamedPipeFile = (pNtCreateNamedPipeFile)GetProcAddress(ntdll, "NtCreateNamedPipeFile");
    fnNtDuplicateObject = (pNtDuplicateObject)GetProcAddress(ntdll, "NtDuplicateObject");
    fnNtCreatePrivateNamespace = (pNtCreatePrivateNamespace)GetProcAddress(ntdll, "NtCreatePrivateNamespace");
    fnRtlAcquirePebLock = (pRtlAcquirePebLock)GetProcAddress(ntdll, "RtlAcquirePebLock");
    fnRtlReleasePebLock = (pRtlReleasePebLock)GetProcAddress(ntdll, "RtlReleasePebLock");

    WCHAR self_exe[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    test_console_init_title_probe();
    test_pipe_max_allowed_and_sacl();
    test_pipe_nt_create_cur_sd();
    test_pipe_conn_completion_barrier();
    test_file_max_allowed_and_nul();
    test_get_std_handle();
    test_tls_and_peb_lock_probes();
    test_boundary_descriptor_safety();
    test_sacl_and_wcp_dacl();
    test_xproc_dup_close_protected(self_exe);
    test_spawn_live_peb_desktop_probe(self_exe);
    test_main_thread_exit_child(self_exe);
    test_comm_config_probe();

    if (fails) {
        printf("WAVE_1380_P4_SEC_PIPE_SYNC FAILED (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1380_P4_SEC_PIPE_SYNC OK\n");
    return 0;
}
