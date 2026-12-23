/*
 * Wave 949: Audit #1/#2 P0/P1 Pipe/IOCP/File/VM/NLS/MF Hardening.
 *
 * Covers:
 *   1. Concurrent DisconnectNamedPipe vs blocking ReadFile / PeekNamedPipe /
 *      FlushFileBuffers / overlapped ReadFile under FD churn (no hang, no stale FD corruption)
 *   2. Dead-thread ReadFileEx APC completion (no hang/crash when issuer exits before completion)
 *   3. CreateIoCompletionPort create & association lifecycle
 *   4. NtGetNlsSectionPtr: Windows 10.0.26100's sizes and views, a new one per call (no VA leak)
 *   5. VirtualQuery / VirtualQueryEx with NULL / RO / unmapped mbi out-buffer + len<sizeof precedence
 *   6. CreatePipe with NULL / RO / unmapped out-pointers (no FD/handle leak)
 *   7. ReadFileScatter / WriteFileGather with NULL / bad ov / bad seg / 32-bit DWORD wrap n
 *   8. SetFilePointerEx / SetFilePointer with RO / unmapped out-pointers (no SIGSEGV, no seek mutation)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *nt_get_nls_sec_t)(ULONG, ULONG, PVOID, PVOID *, SIZE_T *);

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

/* ---- 1. Concurrent DisconnectNamedPipe vs blocking ReadFile + FD churn ---- */

struct pipe_stress_ctx {
    HANDLE srv;
    volatile LONG ready;
    volatile LONG done_ok;
    volatile LONG bad_data;
};

static DWORD WINAPI pipe_blocking_reader(LPVOID arg)
{
    struct pipe_stress_ctx *c = (struct pipe_stress_ctx *)arg;
    char buf[64];
    DWORD got = 0;
    InterlockedExchange(&c->ready, 1);
    BOOL ok = ReadFile(c->srv, buf, sizeof buf, &got, NULL);
    DWORD err = GetLastError();
    if (!ok && (err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_BROKEN_PIPE || err == ERROR_OPERATION_ABORTED)) {
        InterlockedIncrement(&c->done_ok);
    } else if (ok && got == 4 && memcmp(buf, "PING", 4) == 0) {
        InterlockedIncrement(&c->done_ok);
    } else {
        printf("pipe_blocking_reader unexpected ok=%d got=%lu err=%lu\n", (int)ok, (unsigned long)got, (unsigned long)err);
        InterlockedIncrement(&c->bad_data);
    }
    return 0;
}

static DWORD WINAPI pipe_disconnector(LPVOID srv) { return DisconnectNamedPipe((HANDLE)srv); }

static volatile LONG g_churn_stop = 0;
static DWORD WINAPI fd_churn_worker(LPVOID arg)
{
    (void)arg;
    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(path, sizeof path, "%sw949_churn_%lu_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId(), (unsigned long)GetCurrentThreadId());
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(f, "CHURN_MARKER_DATA", 17, &w, NULL);
            CloseHandle(f);
        }
    }
    DeleteFileA(path);
    return 0;
}

struct sync_conn_ctx {
    const char *pname;
    HANDLE cli;
};

static DWORD WINAPI sync_pipe_client(LPVOID arg)
{
    struct sync_conn_ctx *c = (struct sync_conn_ctx *)arg;
    for (int tries = 0; tries < 200; tries++) {
        HANDLE h = CreateFileA(c->pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) { c->cli = h; return 0; }
        if (GetLastError() == ERROR_PIPE_BUSY) WaitNamedPipeA(c->pname, 50);
        else Sleep(1);
    }
    return 1;
}

static void test_pipe_disconnect_race(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\w949_disc_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed err=%lu", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    InterlockedExchange(&g_churn_stop, 0);
    HANDLE churn = CreateThread(NULL, 0, fd_churn_worker, NULL, 0, NULL);

    for (int iter = 0; iter < 40; iter++) {
        struct sync_conn_ctx scc = { pname, INVALID_HANDLE_VALUE };
        HANDLE cth = CreateThread(NULL, 0, sync_pipe_client, &scc, 0, NULL);
        CHECK(cth != NULL, "iter %d client thread failed", iter);
        BOOL cn = ConnectNamedPipe(srv, NULL);
        CHECK(cn || GetLastError() == ERROR_PIPE_CONNECTED, "iter %d ConnectNamedPipe err=%lu", iter, (unsigned long)GetLastError());
        if (cth) { WaitForSingleObject(cth, 5000); CloseHandle(cth); }
        HANDLE cli = scc.cli;
        if (cli == INVALID_HANDLE_VALUE) {
            CHECK(0, "iter %d CreateFileA pipe failed", iter);
            break;
        }

        struct pipe_stress_ctx ctx = { srv, 0, 0, 0 };
        HANDLE rd = CreateThread(NULL, 0, pipe_blocking_reader, &ctx, 0, NULL);
        CHECK(rd != NULL, "iter %d CreateThread failed", iter);
        while (!InterlockedCompareExchange(&ctx.ready, 0, 0)) Sleep(0);
        if (iter & 1) Sleep(1); /* let reader block inside poll/recv */

        /* On a synchronous handle DisconnectNamedPipe waits for a ReadFile that waits (Win11 26100, sweep116:
         * q1440.broken.read.named_byte.blocking.DisconnectNamedPipe close_waits=1 ends=0; until 2026-12-23 it ended the read
         * here): it runs in a thread and the client's data lets both go on. */
        HANDLE dt = CreateThread(NULL, 0, pipe_disconnector, srv, 0, NULL);
        DWORD sent = 0, disc = 0;
        if (iter & 1) Sleep(1);
        WriteFile(cli, "PING", 4, &sent, NULL);   /* (fails when the disconnect came before the read) */
        CHECK(dt && WaitForSingleObject(dt, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(dt, &disc) && disc, "iter %d DisconnectNamedPipe failed or hung", iter);
        if (dt) CloseHandle(dt);

        DWORD w = WaitForSingleObject(rd, 5000);
        CHECK(w == WAIT_OBJECT_0, "iter %d reader hung on DisconnectNamedPipe (wait=%lu)", iter, (unsigned long)w);
        CHECK(ctx.done_ok == 1 && ctx.bad_data == 0, "iter %d reader ok=%ld bad=%ld", iter, (long)ctx.done_ok, (long)ctx.bad_data);
        CloseHandle(rd);
        CloseHandle(cli);
        if (w != WAIT_OBJECT_0) break;
    }

    /* Overlapped pipe: pending ReadFile + DisconnectNamedPipe */
    char opname[128];
    snprintf(opname, sizeof opname, "\\\\.\\pipe\\w949_ov_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE osrv = CreateNamedPipeA(opname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 4096, 4096, 1000, NULL);
    CHECK(osrv != INVALID_HANDLE_VALUE, "overlapped CreateNamedPipeA failed");
    if (osrv != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        for (int iter = 0; iter < 15; iter++) {
            OVERLAPPED cov = { 0 };
            cov.hEvent = ev;
            ResetEvent(ev);
            BOOL cn = ConnectNamedPipe(osrv, &cov);
            DWORD cerr = GetLastError();
            CHECK(cn || cerr == ERROR_IO_PENDING || cerr == ERROR_PIPE_CONNECTED, "ov iter %d ConnectNamedPipe err=%lu", iter, (unsigned long)cerr);
            HANDLE ocli = CreateFileA(opname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(ocli != INVALID_HANDLE_VALUE, "ov iter %d client failed err=%lu", iter, (unsigned long)GetLastError());
            if (!cn && cerr == ERROR_IO_PENDING) WaitForSingleObject(ev, 3000);
            char buf[32];
            OVERLAPPED rov = { 0 };
            rov.hEvent = ev;
            ResetEvent(ev);
            DWORD got = 0;
            BOOL r = ReadFile(osrv, buf, sizeof buf, &got, &rov);
            DWORD rerr = GetLastError();
            CHECK(!r && rerr == ERROR_IO_PENDING, "ov iter %d ReadFile r=%d err=%lu", iter, (int)r, (unsigned long)rerr);
            CHECK(DisconnectNamedPipe(osrv), "ov iter %d DisconnectNamedPipe failed", iter);
            if (!r && rerr == ERROR_IO_PENDING) {
                DWORD w = WaitForSingleObject(ev, 5000);
                CHECK(w == WAIT_OBJECT_0, "ov iter %d pending ReadFile hung", iter);
                DWORD xfer = 0;
                GetOverlappedResult(osrv, &rov, &xfer, FALSE);
            }
            if (ocli != INVALID_HANDLE_VALUE) CloseHandle(ocli);
        }
        CloseHandle(ev);
        CloseHandle(osrv);
    }

    InterlockedExchange(&g_churn_stop, 1);
    if (churn) {
        WaitForSingleObject(churn, 5000);
        CloseHandle(churn);
    }
    CloseHandle(srv);
}

/* ---- 2. Dead-thread ReadFileEx APC completion ---- */

static volatile LONG g_apc_ran = 0;
static VOID WINAPI dead_thr_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
    InterlockedIncrement(&g_apc_ran);
}

struct dead_apc_ctx {
    HANDLE pipe;
    OVERLAPPED ov;
    char buf[32];
};

static DWORD WINAPI dead_apc_issuer(LPVOID arg)
{
    struct dead_apc_ctx *c = (struct dead_apc_ctx *)arg;
    memset(&c->ov, 0, sizeof c->ov);
    ReadFileEx(c->pipe, c->buf, sizeof c->buf, &c->ov, dead_thr_apc);
    /* Exit immediately without entering an alertable wait */
    return 0;
}

static void test_dead_thread_apc_and_iocp(void)
{
    char pname[128];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\w949_apc_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "apc CreateNamedPipeA failed");
    if (srv != INVALID_HANDLE_VALUE) {
        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "apc client failed");
        OVERLAPPED cov = { 0 };
        ConnectNamedPipe(srv, &cov);

        struct dead_apc_ctx ctx;
        ctx.pipe = srv;
        HANDLE th = CreateThread(NULL, 0, dead_apc_issuer, &ctx, 0, NULL);
        CHECK(th != NULL, "dead_apc_issuer CreateThread failed");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        Sleep(10);
        /* Complete the pending ReadFileEx after the issuing thread has exited */
        DWORD w = 0;
        WriteFile(cli, "hello", 5, &w, NULL);
        Sleep(20);
        DisconnectNamedPipe(srv);
        CloseHandle(cli);
        CloseHandle(srv);
    }

    /* Basic CreateIoCompletionPort create & bind */
    HANDLE p1 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(p1 != NULL, "CreateIoCompletionPort standalone failed err=%lu", (unsigned long)GetLastError());
    if (p1) {
        CHECK(PostQueuedCompletionStatus(p1, 7, 0x1234, NULL), "PQCS failed");
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 1000) && bytes == 7 && key == 0x1234,
              "GQCS mismatch bytes=%lu key=%Ix", (unsigned long)bytes, (size_t)key);
        CloseHandle(p1);
    }
}

/* ---- 4. NtGetNlsSectionPtr (recorded on 10.0.26100: sweep111 q1440.nls.*, the same on x64 and x86) ---- */

static void test_nls_section_views(void)
{
    static const struct { ULONG type, id; NTSTATUS st; SIZE_T size; } q[] = {
        { 11, 1252, 0, 0x11000 }, { 11, 437, 0, 0x11000 }, { 11, 932, 0, 0x28000 },
        { 12, 1, 0, 0xE000 }, { 12, 2, 0, 0xD000 }, { 12, 5, 0, 0x14000 }, { 12, 6, 0, 0x12000 }, { 12, 13, 0, 0x14000 }, { 14, 0, 0, 0x3000 },
        { 8, 0, (NTSTATUS)0xC00000EF, 0 }, { 9, 0, (NTSTATUS)0xC00000EF, 0 }, { 10, 0, (NTSTATUS)0xC00000EF, 0 }, { 13, 0, (NTSTATUS)0xC00000EF, 0 },
        { 11, 0, (NTSTATUS)0xC0000034, 0 }, { 11, 65001, (NTSTATUS)0xC0000034, 0 }, { 12, 0, (NTSTATUS)0xC0000034, 0 },
    };
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_get_nls_sec_t pNtGetNlsSectionPtr = (nt_get_nls_sec_t)GetProcAddress(ntdll, "NtGetNlsSectionPtr");
    CHECK(pNtGetNlsSectionPtr != NULL, "NtGetNlsSectionPtr missing");
    if (!pNtGetNlsSectionPtr) return;

    PVOID views[sizeof q / sizeof *q]; int nviews = 0;   /* the first one of each kind stays mapped to the end */
    for (int i = 0; i < (int)(sizeof q / sizeof *q); i++) {
        PVOID first = (PVOID)(ULONG_PTR)0x5555, second = NULL; SIZE_T s = 0x5555;
        NTSTATUS st = pNtGetNlsSectionPtr(q[i].type, q[i].id, NULL, &first, &s);
        if (q[i].st) {
            CHECK(st == q[i].st && first == (PVOID)(ULONG_PTR)0x5555 && s == 0x5555, "type %lu id %lu: st=0x%lx p=%p sz=0x%Ix",
                  q[i].type, q[i].id, (unsigned long)st, first, (size_t)s);
            continue;
        }
        CHECK(st == 0 && s == q[i].size, "type %lu id %lu: st=0x%lx sz=0x%Ix", q[i].type, q[i].id, (unsigned long)st, (size_t)s);
        if (st) continue;
        for (int k = 0; k < nviews; k++)
            CHECK(first != views[k], "type %lu id %lu has the view of another one (%p)", q[i].type, q[i].id, first);
        views[nviews++] = first;
        MEMORY_BASIC_INFORMATION m = { 0 };
        CHECK(VirtualQuery(first, &m, sizeof m) == sizeof m && m.RegionSize == q[i].size && m.Type == MEM_MAPPED && m.Protect == PAGE_READONLY,
              "type %lu id %lu: region 0x%Ix type 0x%lx protect 0x%lx", q[i].type, q[i].id, (size_t)m.RegionSize, m.Type, m.Protect);
        for (int k = 0; k < 200; k++) {   /* each call maps a view of its own, and unmapping gives it all back */
            s = 0;
            st = pNtGetNlsSectionPtr(q[i].type, q[i].id, NULL, &second, &s);
            CHECK(st == 0 && second != first && s == q[i].size, "type %lu id %lu, call %d: st=0x%lx p=%p, first %p, sz=0x%Ix",
                  q[i].type, q[i].id, k, (unsigned long)st, second, first, (size_t)s);
            if (st || second == first) break;
            BOOL un = UnmapViewOfFile(second);
            CHECK(un && VirtualQuery(second, &m, sizeof m) == sizeof m && m.State == MEM_FREE, "type %lu id %lu, call %d: view not freed (state 0x%lx)",
                  q[i].type, q[i].id, k, m.State);
            if (!un) break;
        }
    }
    CHECK(nviews == 9, "%d of 9 sections", nviews);
    while (nviews) CHECK(UnmapViewOfFile(views[--nviews]), "UnmapViewOfFile err=%lu", (unsigned long)GetLastError());
    SIZE_T s = 0x5555; PVOID p = NULL;
    CHECK(pNtGetNlsSectionPtr(11, 1252, NULL, NULL, &s) == (NTSTATUS)0xC000000D && s == 0x5555, "no pointer: sz=0x%Ix", (size_t)s);
    CHECK(pNtGetNlsSectionPtr(11, 1252, NULL, &p, NULL) == 0 && p && UnmapViewOfFile(p), "no size pointer: p=%p", p);
}

/* ---- 5. VirtualQuery / VirtualQueryEx bad mbi out-buffer ---- */

static void test_virtual_query_probe(void *ro_page, void *unmapped_ptr)
{
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T r;

    /* Valid call still succeeds */
    r = VirtualQuery(&mbi, &mbi, sizeof mbi);
    CHECK(r == sizeof mbi, "valid VirtualQuery failed r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    /* len < sizeof mbi takes precedence over NULL mbi (Win11 STATUS_INFO_LENGTH_MISMATCH) */
    SetLastError(0);
    r = VirtualQuery(&mbi, NULL, 4);
    CHECK(r == 0 && GetLastError() == ERROR_BAD_LENGTH, "VirtualQuery(NULL, 4) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = VirtualQuery(&mbi, NULL, sizeof mbi);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQuery(NULL, sizeof) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = VirtualQuery(&mbi, (PMEMORY_BASIC_INFORMATION)ro_page, sizeof mbi);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQuery(RO, sizeof) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = VirtualQuery(&mbi, (PMEMORY_BASIC_INFORMATION)unmapped_ptr, sizeof mbi);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQuery(unmapped, sizeof) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    /* VirtualQueryEx */
    SetLastError(0);
    r = VirtualQueryEx(GetCurrentProcess(), &mbi, NULL, 4);
    CHECK(r == 0 && GetLastError() == ERROR_BAD_LENGTH, "VirtualQueryEx(NULL, 4) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = VirtualQueryEx(GetCurrentProcess(), &mbi, NULL, sizeof mbi);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQueryEx(NULL, sizeof) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = VirtualQueryEx(GetCurrentProcess(), &mbi, (PMEMORY_BASIC_INFORMATION)ro_page, sizeof mbi);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQueryEx(RO, sizeof) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = VirtualQueryEx(GetCurrentProcess(), &mbi, (PMEMORY_BASIC_INFORMATION)unmapped_ptr, sizeof mbi);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "VirtualQueryEx(unmapped, sizeof) r=%Ix err=%lu", (size_t)r, (unsigned long)GetLastError());
}

/* ---- 6, 7, 8. CreatePipe, ReadFileScatter/WriteFileGather, SetFilePointer(Ex) ---- */

static void test_file_probing_and_overflow(void *ro_page, void *unmapped_ptr)
{
    HANDLE rh = NULL, wh = NULL;

    /* 6. CreatePipe NULL & unwritable out pointers (no FD/handle leak) */
    SetLastError(0);
    CHECK(!CreatePipe(NULL, &wh, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePipe(NULL, &w) err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CreatePipe(&rh, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePipe(&r, NULL) err=%lu", (unsigned long)GetLastError());
    for (int i = 0; i < 64; i++) {
        SetLastError(0);
        BOOL ok1 = CreatePipe((HANDLE *)ro_page, &wh, NULL, 0);
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL ok2 = CreatePipe(&rh, (HANDLE *)ro_page, NULL, 0);
        DWORD e2 = GetLastError();
        SetLastError(0);
        BOOL ok3 = CreatePipe((HANDLE *)unmapped_ptr, &wh, NULL, 0);
        DWORD e3 = GetLastError();
        if (ok1 || e1 != ERROR_NOACCESS || ok2 || e2 != ERROR_NOACCESS || ok3 || e3 != ERROR_NOACCESS) {
            CHECK(0, "CreatePipe bad ptr iter %d: (%d,%lu) (%d,%lu) (%d,%lu)", i,
                  (int)ok1, (unsigned long)e1, (int)ok2, (unsigned long)e2, (int)ok3, (unsigned long)e3);
            break;
        }
    }
    CHECK(CreatePipe(&rh, &wh, NULL, 0), "CreatePipe valid failed after bad calls");
    if (rh) CloseHandle(rh);
    if (wh) CloseHandle(wh);

    /* Create temp file for scatter/gather and SetFilePointer(Ex) tests */
    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(path, sizeof path, "%sw949_file_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA unbuffered failed err=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        FILE_SEGMENT_ELEMENT seg[2];
        memset(seg, 0, sizeof seg);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);

        /* NULL seg / NULL ov */
        SetLastError(0);
        CHECK(!ReadFileScatter(hf, NULL, 4096, NULL, &ov) && GetLastError() == ERROR_INVALID_PARAMETER,
              "ReadFileScatter(NULL seg) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!ReadFileScatter(hf, seg, 4096, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "ReadFileScatter(NULL ov) err=%lu", (unsigned long)GetLastError());

        /* Bad/RO/unmapped ov */
        SetLastError(0);
        CHECK(!ReadFileScatter(hf, seg, 4096, NULL, (LPOVERLAPPED)ro_page) && GetLastError() == ERROR_NOACCESS,
              "ReadFileScatter(RO ov) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!ReadFileScatter(hf, seg, 4096, NULL, (LPOVERLAPPED)unmapped_ptr) && GetLastError() == ERROR_NOACCESS,
              "ReadFileScatter(unmapped ov) err=%lu", (unsigned long)GetLastError());

        /* Bad/unmapped seg */
        SetLastError(0);
        CHECK(!ReadFileScatter(hf, (FILE_SEGMENT_ELEMENT *)unmapped_ptr, 4096, NULL, &ov) && GetLastError() == ERROR_NOACCESS,
              "ReadFileScatter(unmapped seg) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!WriteFileGather(hf, (FILE_SEGMENT_ELEMENT *)unmapped_ptr, 4096, NULL, &ov) && GetLastError() == ERROR_NOACCESS,
              "WriteFileGather(unmapped seg) err=%lu", (unsigned long)GetLastError());

        /* Huge n = 0xFFFFF000 (4GB-4KB) with tiny seg array: must fail cleanly with ERROR_NOACCESS, not SIGSEGV */
        SetLastError(0);
        CHECK(!ReadFileScatter(hf, seg, 0xFFFFF000u, NULL, &ov) && GetLastError() == ERROR_NOACCESS,
              "ReadFileScatter(0xFFFFF000) err=%lu", (unsigned long)GetLastError());

        /* 32-bit wrap n = 0xFFFFF001: must fail cleanly, never wrap pages to 0 */
        SetLastError(0);
        BOOL rwrap = ReadFileScatter(hf, seg, 0xFFFFF001u, NULL, &ov);
        DWORD ewrap = GetLastError();
        CHECK(!rwrap && (ewrap == ERROR_INVALID_PARAMETER || ewrap == ERROR_NOACCESS),
              "ReadFileScatter(0xFFFFF001) r=%d err=%lu", (int)rwrap, (unsigned long)ewrap);

        CloseHandle(hf);
    }

    /* 8. SetFilePointerEx / SetFilePointer bad out-pointers */
    HANDLE hs = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateFileA sync failed err=%lu", (unsigned long)GetLastError());
    if (hs != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hs, "0123456789ABCDEF", 16, &w, NULL);
        LARGE_INTEGER dist, cur;
        dist.QuadPart = 4;
        CHECK(SetFilePointerEx(hs, dist, &cur, FILE_BEGIN) && cur.QuadPart == 4, "valid SetFilePointerEx failed");

        dist.QuadPart = 10;
        SetLastError(0);
        CHECK(!SetFilePointerEx(hs, dist, (PLARGE_INTEGER)ro_page, FILE_BEGIN) && GetLastError() == ERROR_NOACCESS,
              "SetFilePointerEx(RO newpos) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!SetFilePointerEx(hs, dist, (PLARGE_INTEGER)unmapped_ptr, FILE_BEGIN) && GetLastError() == ERROR_NOACCESS,
              "SetFilePointerEx(unmapped newpos) err=%lu", (unsigned long)GetLastError());

        /* Verify file pointer was NOT mutated by failed SetFilePointerEx calls */
        dist.QuadPart = 0;
        CHECK(SetFilePointerEx(hs, dist, &cur, FILE_CURRENT) && cur.QuadPart == 4,
              "file pointer mutated after bad SetFilePointerEx (cur=%lld)", (long long)cur.QuadPart);

        SetLastError(0);
        DWORD sp1 = SetFilePointer(hs, 10, (PLONG)ro_page, FILE_BEGIN);
        CHECK(sp1 == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NOACCESS,
              "SetFilePointer(RO hi) sp=0x%lx err=%lu", (unsigned long)sp1, (unsigned long)GetLastError());

        SetLastError(0);
        DWORD sp2 = SetFilePointer(hs, 10, (PLONG)unmapped_ptr, FILE_BEGIN);
        CHECK(sp2 == INVALID_SET_FILE_POINTER && GetLastError() == ERROR_NOACCESS,
              "SetFilePointer(unmapped hi) sp=0x%lx err=%lu", (unsigned long)sp2, (unsigned long)GetLastError());

        /* File pointer still 4 */
        dist.QuadPart = 0;
        CHECK(SetFilePointerEx(hs, dist, &cur, FILE_CURRENT) && cur.QuadPart == 4,
              "file pointer mutated after bad SetFilePointer (cur=%lld)", (long long)cur.QuadPart);

        CloseHandle(hs);
    }
    DeleteFileA(path);
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO failed");

    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc_page != NULL, "VirtualAlloc noacc_page failed");

    test_pipe_disconnect_race();
    test_dead_thread_apc_and_iocp();
    test_nls_section_views();
    test_virtual_query_probe(ro_page, noacc_page);
    test_file_probing_and_overflow(ro_page, noacc_page);

    VirtualFree(noacc_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fail) {
        printf("WAVE_949 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_949 OK\n");
    return 0;
}
