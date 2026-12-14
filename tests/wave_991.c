/*
 * Wave 991 regression test (Deep Audit #13 Part 1: Heap / Suspend / Spawn / AWE VM / SEH P0/P1 Hardening):
 * 1. Concurrent HeapDestroy on a private heap: exactly one winner, zero double-free/crash/list corruption.
 * 2. GetProcessHeaps & HeapWalk on bad/RO guest pointers: clean ERROR_NOACCESS, zero heaps_lock / h->lock deadlock.
 * 3. CREATE_SUSPENDED Get/SetThreadContext & Wow64Get/SetThreadContext bad ptrs: clean error, zero suspend_lock deadlock.
 * 4. CreateProcess when parent stdin/stdout/stderr are closed (mfd < 3 & O_CLOEXEC on std_fd[i] == i).
 * 5. AWE NtMapUserPhysicalPages / Scatter vs VirtualFree(MEM_RELEASE) concurrent remap race: zero VA clobber.
 * 6. SuspendThread vs exiting thread race: clean ERROR_ACCESS_DENIED, no uninitialized susp_ctx leak.
 * 7. RtlVirtualUnwind2 with unmapped/RO ctx_ptr (x64): clean STATUS_ACCESS_VIOLATION.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [line %d]: %s (err=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifndef MEM_PHYSICAL
#define MEM_PHYSICAL 0x00400000
#endif

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *fn_NtAllocateUserPhysicalPages)(HANDLE, ULONG_PTR *, ULONG_PTR *);
typedef NTSTATUS (WINAPI *fn_NtFreeUserPhysicalPages)(HANDLE, ULONG_PTR *, const ULONG_PTR *);
typedef NTSTATUS (WINAPI *fn_NtMapUserPhysicalPages)(void *, ULONG_PTR, const ULONG_PTR *);
typedef NTSTATUS (WINAPI *fn_NtMapUserPhysicalPagesScatter)(void *const *, ULONG_PTR, const ULONG_PTR *);
typedef BOOL (WINAPI *fn_Wow64GetThreadContext)(HANDLE, void *);
typedef BOOL (WINAPI *fn_Wow64SetThreadContext)(HANDLE, const void *);

/* ---- Test 1: Concurrent HeapDestroy ---- */
struct hd_ctx {
    HANDLE go;
    HANDLE heap;
    volatile LONG wins;
    volatile LONG bad_err;
};

static DWORD WINAPI hd_worker(LPVOID arg)
{
    struct hd_ctx *c = (struct hd_ctx *)arg;
    WaitForSingleObject(c->go, INFINITE);
    SetLastError(0);
    BOOL ok = HeapDestroy(c->heap);
    if (ok) {
        InterlockedIncrement(&c->wins);
    } else if (GetLastError() != ERROR_INVALID_HANDLE) {
        InterlockedIncrement(&c->bad_err);
    }
    return 0;
}

static void test_concurrent_heap_destroy(void)
{
    HANDLE ph = GetProcessHeap();
    SetLastError(0);
    CHECK(!HeapDestroy(ph) && GetLastError() == ERROR_INVALID_HANDLE, "HeapDestroy(process heap) fails with ERROR_INVALID_HANDLE");

    DWORD n_before = GetProcessHeaps(0, NULL);
    for (int r = 0; r < 32; r++) {
        HANDLE h = HeapCreate(0, 0, 0);
        CHECK(h != NULL, "HeapCreate for concurrent destroy");
        if (!h) break;
        void *p = HeapAlloc(h, 0, 64);
        CHECK(p != NULL, "HeapAlloc in private heap");

        struct hd_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.go = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx.heap = h;

        HANDLE th[4];
        for (int i = 0; i < 4; i++)
            th[i] = CreateThread(NULL, 0, hd_worker, &ctx, 0, NULL);
        SetEvent(ctx.go);
        WaitForMultipleObjects(4, th, TRUE, 10000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(ctx.go);

        CHECK(ctx.wins == 1, "exactly one thread wins concurrent HeapDestroy");
        CHECK(ctx.bad_err == 0, "losing HeapDestroy threads get ERROR_INVALID_HANDLE");
        SetLastError(0);
        CHECK(!HeapDestroy(h) && GetLastError() == ERROR_INVALID_HANDLE, "second HeapDestroy after race fails cleanly");
    }
    DWORD n_after = GetProcessHeaps(0, NULL);
    CHECK(n_after == n_before, "GetProcessHeaps count intact after concurrent HeapDestroy stress");
}

/* ---- Test 2: GetProcessHeaps & HeapWalk bad ptr + post-fault liveness ---- */
static DWORD WINAPI heap_liveness_worker(LPVOID arg)
{
    HANDLE target = (HANDLE)arg;
    HANDLE hs[64];
    DWORD n = GetProcessHeaps(64, hs);
    if (n == 0) return 1;
    HANDLE tmp = HeapCreate(0, 0, 0);
    if (!tmp) return 2;
    if (!HeapDestroy(tmp)) return 3;
    void *p = HeapAlloc(target, 0, 128);
    if (!p) return 4;
    if (!HeapFree(target, 0, p)) return 5;
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    if (!HeapWalk(target, &e)) return 6;
    return 0;
}

static void test_heap_probe_and_liveness(void *noaccess, void *readonly)
{
    HANDLE ph = GetProcessHeap();
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "HeapCreate for walk probe test");

    SetLastError(0);
    CHECK(GetProcessHeaps(64, (HANDLE *)noaccess) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetProcessHeaps(noaccess) fails with ERROR_NOACCESS");
    SetLastError(0);
    CHECK(GetProcessHeaps(64, (HANDLE *)readonly) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetProcessHeaps(readonly) fails with ERROR_NOACCESS");

    SetLastError(0);
    CHECK(!HeapWalk(ph, (PROCESS_HEAP_ENTRY *)noaccess) && GetLastError() == ERROR_NOACCESS,
          "HeapWalk(process, noaccess) fails with ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!HeapWalk(ph, (PROCESS_HEAP_ENTRY *)readonly) && GetLastError() == ERROR_NOACCESS,
          "HeapWalk(process, readonly) fails with ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!HeapWalk(priv, (PROCESS_HEAP_ENTRY *)noaccess) && GetLastError() == ERROR_NOACCESS,
          "HeapWalk(private, noaccess) fails with ERROR_NOACCESS");

    /* Verify neither heaps_lock nor h->lock is deadlocked from a second thread */
    HANDLE t1 = CreateThread(NULL, 0, heap_liveness_worker, ph, 0, NULL);
    CHECK(t1 != NULL && WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "process heap + heaps_lock live after bad-ptr calls");
    DWORD ec1 = 99;
    if (t1) { GetExitCodeThread(t1, &ec1); CloseHandle(t1); }
    CHECK(ec1 == 0, "process heap liveness worker returned 0");

    HANDLE t2 = CreateThread(NULL, 0, heap_liveness_worker, priv, 0, NULL);
    CHECK(t2 != NULL && WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "private heap lock live after bad-ptr HeapWalk");
    DWORD ec2 = 99;
    if (t2) { GetExitCodeThread(t2, &ec2); CloseHandle(t2); }
    CHECK(ec2 == 0, "private heap liveness worker returned 0");

    CHECK(HeapDestroy(priv), "HeapDestroy(priv) after liveness check");
}

/* ---- Test 3: CREATE_SUSPENDED Get/SetThreadContext & Wow64 bad ptr + suspend_lock liveness ---- */
static DWORD WINAPI dummy_thread(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    if (ev) WaitForSingleObject(ev, 5000);
    return 0;
}

static DWORD WINAPI suspend_liveness_worker(LPVOID arg)
{
    HANDLE target = (HANDLE)arg;
    if (SuspendThread(target) == (DWORD)-1) return 1;
    if (ResumeThread(target) == (DWORD)-1) return 2;
    return 0;
}

static void test_suspend_ctx_probe_and_liveness(void *noaccess, void *readonly)
{
    HANDLE stop_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE h_susp = CreateThread(NULL, 0, dummy_thread, stop_ev, CREATE_SUSPENDED, NULL);
    HANDLE h_live = CreateThread(NULL, 0, dummy_thread, stop_ev, 0, NULL);
    CHECK(h_susp != NULL && h_live != NULL, "created suspended and live threads");

    SetLastError(0);
    CHECK(!GetThreadContext(h_susp, (CONTEXT *)noaccess) && GetLastError() == ERROR_NOACCESS,
          "GetThreadContext(CREATE_SUSPENDED, noaccess) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!GetThreadContext(h_susp, (CONTEXT *)readonly) && GetLastError() == ERROR_NOACCESS,
          "GetThreadContext(CREATE_SUSPENDED, readonly) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!SetThreadContext(h_susp, (const CONTEXT *)noaccess) && GetLastError() == ERROR_NOACCESS,
          "SetThreadContext(CREATE_SUSPENDED, noaccess) -> ERROR_NOACCESS");

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_Wow64GetThreadContext pWGet = k32 ? (fn_Wow64GetThreadContext)(void *)GetProcAddress(k32, "Wow64GetThreadContext") : NULL;
    fn_Wow64SetThreadContext pWSet = k32 ? (fn_Wow64SetThreadContext)(void *)GetProcAddress(k32, "Wow64SetThreadContext") : NULL;
    if (pWGet && pWSet) {
        SetLastError(0);
        BOOL g = pWGet(h_susp, noaccess);
        DWORD ge = GetLastError();
        SetLastError(0);
        BOOL s = pWSet(h_susp, noaccess);
        DWORD se = GetLastError();
#ifdef __x86_64__
        CHECK(!g && ge == ERROR_INVALID_PARAMETER, "x64 Wow64GetThreadContext on local thread -> ERROR_INVALID_PARAMETER");
        CHECK(!s && se == ERROR_INVALID_PARAMETER, "x64 Wow64SetThreadContext on local thread -> ERROR_INVALID_PARAMETER");
#else
        CHECK(!g && ge == ERROR_NOACCESS, "x86 Wow64GetThreadContext(noaccess) -> ERROR_NOACCESS");
        CHECK(!s && se == ERROR_NOACCESS, "x86 Wow64SetThreadContext(noaccess) -> ERROR_NOACCESS");
        SetLastError(0);
        CHECK(!pWGet(h_susp, readonly) && GetLastError() == ERROR_NOACCESS,
              "x86 Wow64GetThreadContext(readonly) -> ERROR_NOACCESS");
#endif
    }

    /* Verify valid Get/SetThreadContext on CREATE_SUSPENDED still works */
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
    CHECK(GetThreadContext(h_susp, &ctx), "valid GetThreadContext on CREATE_SUSPENDED");
    CHECK(SetThreadContext(h_susp, &ctx), "valid SetThreadContext on CREATE_SUSPENDED");

    /* Verify suspend_lock is completely live from another thread */
    HANDLE t = CreateThread(NULL, 0, suspend_liveness_worker, h_live, 0, NULL);
    CHECK(t != NULL && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "suspend_lock live after bad-ptr context calls");
    DWORD ec = 99;
    if (t) { GetExitCodeThread(t, &ec); CloseHandle(t); }
    CHECK(ec == 0, "suspend liveness worker returned 0");

    SetEvent(stop_ev);
    ResumeThread(h_susp);
    CHECK(WaitForSingleObject(h_susp, 5000) == WAIT_OBJECT_0, "resumed CREATE_SUSPENDED thread exits");
    CHECK(WaitForSingleObject(h_live, 5000) == WAIT_OBJECT_0, "live thread exits");
    CloseHandle(h_susp);
    CloseHandle(h_live);
    CloseHandle(stop_ev);
}

/* ---- Test 4: CreateProcess when stdin/stdout/stderr are closed (mfd < 3 & O_CLOEXEC on std_fd[i] == i) ---- */
static int run_spawn_child_file(const char *path)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 2;
    DWORD wr = 0;
    WriteFile(f, "CHILD_OK", 8, &wr, NULL);
    CloseHandle(f);
    return 42;
}

static int run_spawn_child_pipe(void)
{
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!hin || hin == INVALID_HANDLE_VALUE || !hout || hout == INVALID_HANDLE_VALUE) return 10;
    char buf[16];
    DWORD rd = 0;
    if (!ReadFile(hin, buf, 4, &rd, NULL) || rd != 4 || memcmp(buf, "PING", 4) != 0) return 11;
    DWORD wr = 0;
    if (!WriteFile(hout, "PONG", 4, &wr, NULL) || wr != 4) return 12;
    return 43;
}

static int run_spawn_parent(const char *self_exe, const char *flag_path)
{
    /* Close all three standard handles so host fds 0, 1, 2 become free! */
    HANDLE h0 = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE h1 = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE h2 = GetStdHandle(STD_ERROR_HANDLE);
    if (h0 && h0 != INVALID_HANDLE_VALUE) CloseHandle(h0);
    if (h1 && h1 != INVALID_HANDLE_VALUE && h1 != h0) CloseHandle(h1);
    if (h2 && h2 != INVALID_HANDLE_VALUE && h2 != h0 && h2 != h1) CloseHandle(h2);
    SetStdHandle(STD_INPUT_HANDLE, NULL);
    SetStdHandle(STD_OUTPUT_HANDLE, NULL);
    SetStdHandle(STD_ERROR_HANDLE, NULL);

    /* 4a: Spawn with fds 0, 1, 2 free -> memfd_create would get fd 0 without fd_at_least! */
    char cmd[MAX_PATH * 2 + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --spawn-child-file \"%s\"", self_exe, flag_path);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 21;
    if (WaitForSingleObject(pi.hProcess, 10000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 22;
    }
    DWORD ec = 0;
    GetExitCodeThread(pi.hThread, &ec);
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (ec != 42) return 23;

    /* 4b: Create inheritable pipes while fds 0, 1, 2 are free -> pipe ends land on 0/1/2 with O_CLOEXEC! */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    if (!CreatePipe(&in_r, &in_w, &sa, 0)) return 31;
    if (!CreatePipe(&out_r, &out_w, &sa, 0)) return 32;
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    DWORD wr = 0;
    if (!WriteFile(in_w, "PING", 4, &wr, NULL) || wr != 4) return 33;
    CloseHandle(in_w);

    snprintf(cmd, sizeof(cmd), "\"%s\" --spawn-child-pipe", self_exe);
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = out_w;
    if (!CreateProcessA(self_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi))
        return 34;
    CloseHandle(in_r);
    CloseHandle(out_w);

    char reply[16];
    memset(reply, 0, sizeof(reply));
    DWORD rd = 0;
    BOOL rok = ReadFile(out_r, reply, 4, &rd, NULL);
    CloseHandle(out_r);
    if (WaitForSingleObject(pi.hProcess, 10000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 35;
    }
    ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (!rok || rd != 4 || memcmp(reply, "PONG", 4) != 0 || ec != 43) return 36;
    return 0;
}

static void test_spawn_closed_std_fds(void)
{
    char self_exe[MAX_PATH];
    DWORD len = GetModuleFileNameA(NULL, self_exe, MAX_PATH);
    CHECK(len > 0 && len < MAX_PATH, "GetModuleFileNameA");

    char tmp_dir[MAX_PATH], flag_path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp_dir);
    snprintf(flag_path, sizeof(flag_path), "%swave991_spawn_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(flag_path);

    /* Give --spawn-parent real pipe handles for 0, 1, 2 so closing them frees host fds 0, 1, 2 */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE p0r, p0w, p1r, p1w, p2r, p2w;
    CHECK(CreatePipe(&p0r, &p0w, &sa, 0), "pipe0");
    CHECK(CreatePipe(&p1r, &p1w, &sa, 0), "pipe1");
    CHECK(CreatePipe(&p2r, &p2w, &sa, 0), "pipe2");

    char cmd[MAX_PATH * 2 + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --spawn-parent \"%s\"", self_exe, flag_path);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = p0r;
    si.hStdOutput = p1w;
    si.hStdError = p2w;
    BOOL ok = CreateProcessA(self_exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(p0r); CloseHandle(p0w);
    CloseHandle(p1r); CloseHandle(p1w);
    CloseHandle(p2r); CloseHandle(p2w);
    CHECK(ok, "CreateProcess(--spawn-parent)");
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "--spawn-parent exits promptly");
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "--spawn-parent closed-std-fd + O_CLOEXEC subtests all passed");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    HANDLE f = CreateFileA(flag_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "grandchild wrote flag file");
    if (f != INVALID_HANDLE_VALUE) {
        char buf[16];
        DWORD rd = 0;
        memset(buf, 0, sizeof(buf));
        CHECK(ReadFile(f, buf, 8, &rd, NULL) && rd == 8 && memcmp(buf, "CHILD_OK", 8) == 0,
              "grandchild flag file contents match CHILD_OK");
        CloseHandle(f);
    }
    DeleteFileA(flag_path);
}

/* ---- Test 5: AWE MAP_FIXED vs VirtualFree(MEM_RELEASE) race ---- */
struct awe_race_ctx {
    fn_NtMapUserPhysicalPages pMap;
    fn_NtMapUserPhysicalPagesScatter pScatter;
    void *volatile va;
    ULONG_PTR pfns[4];
    volatile LONG stop;
};

static DWORD WINAPI awe_mapper_worker(LPVOID arg)
{
    struct awe_race_ctx *c = (struct awe_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *v = c->va;
        if (!v) { SwitchToThread(); continue; }
        c->pMap(v, 4, c->pfns);
        void *vas[4] = {
            (char *)v,
            (char *)v + 4096,
            (char *)v + 8192,
            (char *)v + 12288
        };
        c->pScatter(vas, 4, c->pfns);
        c->pMap(v, 4, NULL);
    }
    return 0;
}

static void test_awe_remap_race(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtAllocateUserPhysicalPages pAlloc = nt ? (fn_NtAllocateUserPhysicalPages)(void *)GetProcAddress(nt, "NtAllocateUserPhysicalPages") : NULL;
    fn_NtFreeUserPhysicalPages pFree = nt ? (fn_NtFreeUserPhysicalPages)(void *)GetProcAddress(nt, "NtFreeUserPhysicalPages") : NULL;
    fn_NtMapUserPhysicalPages pMap = nt ? (fn_NtMapUserPhysicalPages)(void *)GetProcAddress(nt, "NtMapUserPhysicalPages") : NULL;
    fn_NtMapUserPhysicalPagesScatter pScatter = nt ? (fn_NtMapUserPhysicalPagesScatter)(void *)GetProcAddress(nt, "NtMapUserPhysicalPagesScatter") : NULL;
    CHECK(pAlloc && pFree && pMap && pScatter, "resolved ntdll AWE exports");
    if (!pAlloc || !pFree || !pMap || !pScatter) return;

    struct awe_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pMap = pMap;
    ctx.pScatter = pScatter;
    ULONG_PTR npages = 4;
    NTSTATUS st = pAlloc(GetCurrentProcess(), &npages, ctx.pfns);
    CHECK(st == 0 && npages == 4, "NtAllocateUserPhysicalPages(4)");
    if (st != 0 || npages != 4) return;

    HANDLE th = CreateThread(NULL, 0, awe_mapper_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "started AWE mapper worker");

    int corrupt = 0;
    for (int r = 0; r < 150; r++) {
        void *awe = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        if (!awe) { corrupt++; break; }
        ctx.va = awe;
        /* Let mapper race a bit, then release and immediately reclaim with normal RW pages */
        for (volatile int k = 0; k < 200; k++) {}
        VirtualFree(awe, 0, MEM_RELEASE);
        void *normal = VirtualAlloc(awe, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!normal) normal = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (normal) {
            memset(normal, 0x5A, 16384);
            for (volatile int k = 0; k < 200; k++) {}
            unsigned char *b = (unsigned char *)normal;
            for (int i = 0; i < 16384; i += 256) {
                if (b[i] != 0x5A) { corrupt++; break; }
            }
            ctx.va = NULL;
            VirtualFree(normal, 0, MEM_RELEASE);
        } else {
            ctx.va = NULL;
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "AWE mapper worker exited cleanly");
        CloseHandle(th);
    }
    CHECK(corrupt == 0, "zero VA clobbering during AWE MAP_FIXED vs VirtualFree(MEM_RELEASE) race");

    ULONG_PTR fpages = 4;
    CHECK(pFree(GetCurrentProcess(), &fpages, ctx.pfns) == 0 && fpages == 4, "NtFreeUserPhysicalPages(4)");
}

/* ---- Test 6: SuspendThread vs exiting thread race ---- */
static DWORD WINAPI short_lived_worker(LPVOID arg)
{
    volatile int n = (int)(INT_PTR)arg;
    for (volatile int i = 0; i < n; i++) {}
    return 7;
}

static void test_suspend_exit_race(void)
{
    int bad_susp_err = 0, bad_ctx = 0, bad_post_exit = 0;
    for (int r = 0; r < 100; r++) {
        HANDLE h = CreateThread(NULL, 0, short_lived_worker, (LPVOID)(INT_PTR)((r % 5) * 200), 0, NULL);
        if (!h) { bad_susp_err++; break; }
        SetLastError(0);
        DWORD prev = SuspendThread(h);
        if (prev == (DWORD)-1) {
            if (GetLastError() != ERROR_ACCESS_DENIED) bad_susp_err++;
        } else {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            SetLastError(0);
            BOOL gok = GetThreadContext(h, &ctx);
            if (gok) {
#ifdef __x86_64__
                if (ctx.Rip == 0) bad_ctx++;
#else
                if (ctx.Eip == 0) bad_ctx++;
#endif
            } else if (GetLastError() != ERROR_ACCESS_DENIED) {
                bad_ctx++;
            }
            ResumeThread(h);
        }
        WaitForSingleObject(h, 5000);
        /* Once exited, both SuspendThread and GetThreadContext MUST fail with ERROR_ACCESS_DENIED */
        SetLastError(0);
        if (SuspendThread(h) != (DWORD)-1 || GetLastError() != ERROR_ACCESS_DENIED) bad_post_exit++;
        CONTEXT ctx2;
        memset(&ctx2, 0, sizeof(ctx2));
        ctx2.ContextFlags = CONTEXT_CONTROL;
        SetLastError(0);
        if (GetThreadContext(h, &ctx2) || GetLastError() != ERROR_ACCESS_DENIED) bad_post_exit++;
        CloseHandle(h);
    }
    CHECK(bad_susp_err == 0, "SuspendThread vs exit fails with ERROR_ACCESS_DENIED");
    CHECK(bad_ctx == 0, "GetThreadContext never returns uninitialized zero PC on suspended/exiting thread");
    CHECK(bad_post_exit == 0, "post-exit SuspendThread and GetThreadContext fail with ERROR_ACCESS_DENIED");
}

/* ---- Test 7: RtlVirtualUnwind2 bad ctx_ptr (x64) ---- */
#ifdef __x86_64__
typedef NTSTATUS (WINAPI *fn_RtlVirtualUnwind2)(
    ULONG type, ULONG_PTR base, ULONG_PTR pc,
    PRUNTIME_FUNCTION fe, CONTEXT *ctx, BOOLEAN *mach_frame, void **data,
    ULONG_PTR *frame_ret, void *ctx_ptr, ULONG_PTR *limit_low, ULONG_PTR *limit_high,
    PEXCEPTION_ROUTINE *handler_ret, ULONG flags);

static __attribute__((noinline)) void unwind2_probe_target(fn_RtlVirtualUnwind2 pUnw2, void *noaccess, void *readonly)
{
    /* Force a real non-leaf frame with saved non-volatile registers */
    volatile ULONG64 guard = 0x123456789ABCDEF0ULL;
    CONTEXT captured;
    memset(&captured, 0, sizeof(captured));
    RtlCaptureContext(&captured);

    ULONG64 base = 0;
    PRUNTIME_FUNCTION fe = RtlLookupFunctionEntry(captured.Rip, &base, NULL);
    CHECK(fe != NULL, "RtlLookupFunctionEntry found non-leaf entry for unwind2_probe_target");
    if (!fe) return;

    CONTEXT c1 = captured;
    BOOLEAN mf = FALSE;
    void *hdata = NULL;
    ULONG_PTR frame = 0;
    PEXCEPTION_ROUTINE h = NULL;
    NTSTATUS st = pUnw2(0, base, c1.Rip, fe, &c1, &mf, &hdata, &frame, noaccess, NULL, NULL, &h, 0);
    CHECK(st == (NTSTATUS)0xC0000005, "RtlVirtualUnwind2(noaccess ctx_ptr) -> STATUS_ACCESS_VIOLATION");

    CONTEXT c2 = captured;
    st = pUnw2(0, base, c2.Rip, fe, &c2, &mf, &hdata, &frame, readonly, NULL, NULL, &h, 0);
    CHECK(st == (NTSTATUS)0xC0000005, "RtlVirtualUnwind2(readonly ctx_ptr) -> STATUS_ACCESS_VIOLATION");

    CONTEXT c3 = captured;
    KNONVOLATILE_CONTEXT_POINTERS ptrs;
    memset(&ptrs, 0, sizeof(ptrs));
    st = pUnw2(0, base, c3.Rip, fe, &c3, &mf, &hdata, &frame, &ptrs, NULL, NULL, &h, 0);
    CHECK(st == 0 && frame != 0, "RtlVirtualUnwind2(valid ctx_ptr) succeeds");
    (void)guard;
}

static void test_rtl_virtual_unwind2_probe(void *noaccess, void *readonly)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlVirtualUnwind2 pUnw2 = nt ? (fn_RtlVirtualUnwind2)(void *)GetProcAddress(nt, "RtlVirtualUnwind2") : NULL;
    CHECK(pUnw2 != NULL, "resolved ntdll!RtlVirtualUnwind2");
    if (pUnw2) unwind2_probe_target(pUnw2, noaccess, readonly);
}
#endif

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--spawn-parent") == 0) {
        char self_exe[MAX_PATH];
        GetModuleFileNameA(NULL, self_exe, MAX_PATH);
        return run_spawn_parent(self_exe, argv[2]);
    }
    if (argc >= 3 && strcmp(argv[1], "--spawn-child-file") == 0) {
        return run_spawn_child_file(argv[2]);
    }
    if (argc >= 2 && strcmp(argv[1], "--spawn-child-pipe") == 0) {
        return run_spawn_child_pipe();
    }

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(noaccess != NULL && readonly != NULL, "allocated PAGE_NOACCESS and PAGE_READONLY test pages");

    test_concurrent_heap_destroy();
    test_heap_probe_and_liveness(noaccess, readonly);
    test_suspend_ctx_probe_and_liveness(noaccess, readonly);
    test_spawn_closed_std_fds();
    test_awe_remap_race();
    test_suspend_exit_race();
#ifdef __x86_64__
    test_rtl_virtual_unwind2_probe(noaccess, readonly);
#endif

    VirtualFree(noaccess, 0, MEM_RELEASE);
    VirtualFree(readonly, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_991 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_991 OK\n");
    return 0;
}
