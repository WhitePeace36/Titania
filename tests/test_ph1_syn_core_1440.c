/*
 * Dual-arch regression test for PerfHunt 1 Sync / Process / Suspend / Handle Table /
 * Shobj / HBroker / WorkerFactory / KeyedEvent / FLS / APC / Env fixes (PH1-SYN-01..05, 07..11).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef NTSTATUS (NTAPI *PFN_NtCreateWorkerFactory)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (NTAPI *PFN_NtWaitForWorkViaWorkerFactory)(HANDLE, PVOID, ULONG, PULONG, PVOID);
typedef NTSTATUS (NTAPI *PFN_NtShutdownWorkerFactory)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *PFN_NtCreateKeyedEvent)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtWaitForKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *PFN_NtReleaseKeyedEvent)(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
typedef LONG (WINAPI *PFN_TitaniaTestNoSuspend)(int op, int arg);

typedef struct WF_IOSB_ {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} WF_IOSB_;

typedef struct WF_FIOCI_ {
    ULONG_PTR KeyContext;
    ULONG_PTR ApcContext;
    WF_IOSB_ IoStatusBlock;
} WF_FIOCI_;

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

/* ---- PH1-SYN-01: suspend_lock dropped across suspend_wait + futex GetThreadContext ---- */
typedef struct {
    PFN_TitaniaTestNoSuspend hook;
    HANDLE ready_ev;
    HANDLE done_ev;
    volatile LONG entered;
    volatile LONG ran;
} Syn01State;

static DWORD WINAPI syn01_busy_thread(LPVOID p)
{
    Syn01State *s = (Syn01State *)p;
    SetEvent(s->ready_ev);
    if (s->hook) {
        InterlockedExchange(&s->entered, 1);
        s->hook(0, 120); /* stay inside tt_nosuspend region for 120 ms */
    } else {
        InterlockedExchange(&s->entered, 1);
        Sleep(40);
    }
    SetEvent(s->done_ev);
    return 0;
}

static DWORD WINAPI syn01_other_thread(LPVOID p)
{
    Syn01State *s = (Syn01State *)p;
    SetEvent(s->ready_ev);
    while (!InterlockedCompareExchange(&s->ran, 0, 0)) {
        Sleep(1);
    }
    SetEvent(s->done_ev);
    return 0;
}

static DWORD WINAPI syn01_suspender_thread(LPVOID p)
{
    HANDLE h = (HANDLE)p;
    DWORD prev = SuspendThread(h);
    return prev == (DWORD)-1 ? 1 : 0;
}

typedef struct {
    PFN_TitaniaTestNoSuspend hook;
    HANDLE ready_ev;
    int ms;
} Syn01LongState;

static DWORD WINAPI syn01_long_busy_thread(LPVOID p)
{
    Syn01LongState *s = (Syn01LongState *)p;
    SetEvent(s->ready_ev);
    if (s->hook) s->hook(0, s->ms);
    else Sleep((DWORD)s->ms);
    return 0;
}

static DWORD WINAPI syn01_delayed_kill_thread(LPVOID p)
{
    HANDLE target = (HANDLE)p;
    Sleep(25);
    TerminateThread(target, 0x5678);
    return 0;
}

static DWORD WINAPI syn01_stress_worker(LPVOID p)
{
    volatile LONG *stop = (volatile LONG *)p;
    volatile uint64_t acc = 0;
    while (!InterlockedCompareExchange((volatile LONG *)stop, 0, 0)) {
        acc += 3;
        if ((acc & 0x3FFF) == 0) Sleep(0);
    }
    return (DWORD)(acc & 0xFF);
}

static void test_ph1_syn_01(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_TitaniaTestNoSuspend hook = (PFN_TitaniaTestNoSuspend)GetProcAddress(k32, "TitaniaTestNoSuspend");
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);

    Syn01State sb = { hook, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0 };
    Syn01State sd = { NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0 };

    HANDLE tb = CreateThread(NULL, 0, syn01_busy_thread, &sb, 0, NULL);
    HANDLE td = CreateThread(NULL, 0, syn01_other_thread, &sd, 0, NULL);
    CHECK(tb != NULL && td != NULL, "PH1-SYN-01: create tb/td");
    WaitForSingleObject(sd.ready_ev, 5000);
    CHECK(SuspendThread(td) == 0, "PH1-SYN-01: initial SuspendThread(td)");

    WaitForSingleObject(sb.ready_ev, 5000);
    Sleep(15); /* let tb enter its 120 ms no-suspend region */

    HANDLE ta = CreateThread(NULL, 0, syn01_suspender_thread, tb, 0, NULL);
    CHECK(ta != NULL, "PH1-SYN-01: create ta");
    Sleep(15); /* ta is now inside suspend_wait(tb) */

    /* ResumeThread(td) MUST NOT block behind ta's suspend_wait(tb) */
    QueryPerformanceCounter(&t0);
    DWORD prev_d = ResumeThread(td);
    QueryPerformanceCounter(&t1);
    double resume_ms = qpc_ms(t0, t1, freq);
    CHECK(prev_d == 1, "PH1-SYN-01: ResumeThread(td) prev=%lu", (unsigned long)prev_d);
    if (hook && hook(0, 0) >= 0) {
        CHECK(resume_ms < 80.0, "PH1-SYN-01: ResumeThread(td) stalled %.2f ms behind suspend_wait", resume_ms);
    }
    InterlockedExchange(&sd.ran, 1);
    CHECK(WaitForSingleObject(sd.done_ev, 5000) == WAIT_OBJECT_0, "PH1-SYN-01: td resumed & finished");

    /* GetThreadContext on tb while tb is leaving its region must wake via susp_in futex cleanly */
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    WaitForSingleObject(ta, 5000);
    CHECK(GetThreadContext(tb, &ctx), "PH1-SYN-01: GetThreadContext(tb) err=%lu", (unsigned long)GetLastError());
    CHECK(ResumeThread(tb) == 1, "PH1-SYN-01: ResumeThread(tb)");
    CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0, "PH1-SYN-01: tb exit");
    CHECK(WaitForSingleObject(td, 5000) == WAIT_OBJECT_0, "PH1-SYN-01: td exit");
    CloseHandle(ta); CloseHandle(tb); CloseHandle(td);
    CloseHandle(sb.ready_ev); CloseHandle(sb.done_ev);
    CloseHandle(sd.ready_ev); CloseHandle(sd.done_ev);

    /* Concurrent SuspendThread / GetThreadContext / ResumeThread across 6 workers */
    volatile LONG stop = 0;
    HANDLE ws[6];
    for (int i = 0; i < 6; i++) ws[i] = CreateThread(NULL, 0, syn01_stress_worker, (LPVOID)&stop, 0, NULL);
    for (int r = 0; r < 25; r++) {
        for (int i = 0; i < 6; i++) {
            DWORD p = SuspendThread(ws[i]);
            CHECK(p == 0, "PH1-SYN-01 stress SuspendThread[%d] prev=%lu", i, (unsigned long)p);
            CONTEXT c2;
            memset(&c2, 0, sizeof(c2));
            c2.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(ws[i], &c2), "PH1-SYN-01 stress GetThreadContext[%d]", i);
            DWORD pr = ResumeThread(ws[i]);
            CHECK(pr == 1, "PH1-SYN-01 stress ResumeThread[%d] prev=%lu", i, (unsigned long)pr);
        }
    }
    InterlockedExchange(&stop, 1);
    CHECK(WaitForMultipleObjects(6, ws, TRUE, 5000) < WAIT_OBJECT_0 + 6, "PH1-SYN-01 stress join");
    for (int i = 0; i < 6; i++) CloseHandle(ws[i]);

    /* Review #5438 pin (a): concurrent SuspendThread (in nosuspend region) + TerminateThread must not
     * tear down or unmap the live stack while the prior suspension is still in flight. */
    for (int r = 0; r < 6; r++) {
        Syn01State st = { hook, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0 };
        HANDLE tt = CreateThread(NULL, 0, syn01_busy_thread, &st, 0, NULL);
        CHECK(tt != NULL, "PH1-SYN-01 pin(a): create tt[%d]", r);
        WaitForSingleObject(st.ready_ev, 5000);
        Sleep(10); /* tt enters nosuspend region */
        HANDLE ts = CreateThread(NULL, 0, syn01_suspender_thread, tt, 0, NULL);
        CHECK(ts != NULL, "PH1-SYN-01 pin(a): create ts[%d]", r);
        Sleep(5);  /* ts is in flight inside suspend_wait(tt) with susp_count==1, susp_ack<susp_req */
        CHECK(TerminateThread(tt, 0x1234), "PH1-SYN-01 pin(a): TerminateThread[%d] err=%lu", r, (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(tt, 5000) == WAIT_OBJECT_0, "PH1-SYN-01 pin(a): tt terminated[%d]", r);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(tt, &ec) && ec == 0x1234, "PH1-SYN-01 pin(a): exit code[%d]=0x%lx", r, (unsigned long)ec);
        CHECK(WaitForSingleObject(ts, 5000) == WAIT_OBJECT_0, "PH1-SYN-01 pin(a): ts joined[%d]", r);
        CloseHandle(ts); CloseHandle(tt);
        CloseHandle(st.ready_ev); CloseHandle(st.done_ev);
    }

    /* Review #5438 pin (b): GetThreadContext waiting on a nosuspend-blocked suspended thread wakes
     * promptly via tt_susp_in_wake when TerminateThread terminates the target (no 250 ms stall). */
    if (hook && hook(0, 0) >= 0) {
        Syn01LongState sl = { hook, CreateEventA(NULL, TRUE, FALSE, NULL), 400 };
        HANDLE tg = CreateThread(NULL, 0, syn01_long_busy_thread, &sl, 0, NULL);
        CHECK(tg != NULL, "PH1-SYN-01 pin(b): create tg");
        WaitForSingleObject(sl.ready_ev, 5000);
        Sleep(15); /* tg enters 400 ms nosuspend region */
        /* Spawn killer that terminates tg in 25 ms while GetThreadContext waits on tg's susp_in futex */
        HANDLE killer = CreateThread(NULL, 0, syn01_delayed_kill_thread, tg, 0, NULL);
        CHECK(killer != NULL, "PH1-SYN-01 pin(b): create killer");
        CONTEXT gctx;
        memset(&gctx, 0, sizeof(gctx));
        gctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        QueryPerformanceCounter(&t0);
        BOOL gok = GetThreadContext(tg, &gctx);
        DWORD gerr = GetLastError();
        QueryPerformanceCounter(&t1);
        double gms = qpc_ms(t0, t1, freq);
        CHECK(!gok && gerr == ERROR_ACCESS_DENIED,
              "PH1-SYN-01 pin(b): GetThreadContext on terminated nosuspend thread ok=%d err=%lu", (int)gok, (unsigned long)gerr);
        CHECK(gms < 200.0, "PH1-SYN-01 pin(b): GetThreadContext stalled %.2f ms (missed tt_susp_in_wake)", gms);
        CHECK(WaitForSingleObject(killer, 5000) == WAIT_OBJECT_0, "PH1-SYN-01 pin(b): killer joined");
        CHECK(WaitForSingleObject(tg, 5000) == WAIT_OBJECT_0, "PH1-SYN-01 pin(b): tg terminated");
        CloseHandle(killer); CloseHandle(tg); CloseHandle(sl.ready_ev);
    }
}

/* ---- PH1-SYN-02: per-stripe tt_handle_enum + inherit_count ---- */
static DWORD WINAPI syn02_churn_thread(LPVOID p)
{
    volatile LONG *stop = (volatile LONG *)p;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    while (!InterlockedCompareExchange((volatile LONG *)stop, 0, 0)) {
        HANDLE hs[16];
        for (int i = 0; i < 16; i++) {
            hs[i] = CreateEventA((i & 1) ? &sa : NULL, TRUE, FALSE, NULL);
            if (hs[i] && (i % 4 == 0)) SetHandleInformation(hs[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        }
        for (int i = 0; i < 16; i++) if (hs[i]) CloseHandle(hs[i]);
    }
    return 0;
}

static void test_ph1_syn_02_and_04(const char *self_exe)
{
    SECURITY_ATTRIBUTES sa_inh = { sizeof(sa_inh), NULL, TRUE };
    HANDLE ev_inh = CreateEventA(&sa_inh, TRUE, FALSE, NULL);
    HANDLE ev_flip = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ev_noinh = CreateEventA(&sa_inh, TRUE, FALSE, NULL);
    HANDLE ev_dup_inh = NULL;
    CHECK(ev_inh && ev_flip && ev_noinh, "PH1-SYN-02: create events");
    CHECK(SetHandleInformation(ev_flip, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "PH1-SYN-02: flip inherit on");
    CHECK(SetHandleInformation(ev_noinh, HANDLE_FLAG_INHERIT, 0), "PH1-SYN-02: flip inherit off");
    CHECK(DuplicateHandle(GetCurrentProcess(), ev_noinh, GetCurrentProcess(), &ev_dup_inh, 0, TRUE, DUPLICATE_SAME_ACCESS),
          "PH1-SYN-02: dup inherit");

    volatile LONG stop_churn = 0;
    HANDLE churn[2];
    for (int i = 0; i < 2; i++) churn[i] = CreateThread(NULL, 0, syn02_churn_thread, (LPVOID)&stop_churn, 0, NULL);

    /* Query handle count & spawn child inheriting ev_inh, ev_flip, ev_dup_inh (NOT ev_noinh) */
    DWORD hc = 0;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &hc) && hc > 0, "PH1-SYN-02: GetProcessHandleCount=%lu", (unsigned long)hc);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child %llu %llu %llu %llu",
             self_exe,
             (unsigned long long)(uintptr_t)ev_inh,
             (unsigned long long)(uintptr_t)ev_flip,
             (unsigned long long)(uintptr_t)ev_dup_inh,
             (unsigned long long)(uintptr_t)ev_noinh);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "PH1-SYN-02/04: CreateProcessA err=%lu", (unsigned long)GetLastError());

    if (ok) {
        /* Wait for child to signal ev_flip (ready after verifying inherited handles) */
        CHECK(WaitForSingleObject(ev_flip, 10000) == WAIT_OBJECT_0, "PH1-SYN-02: child ready signal");

        /* PH1-SYN-04: burst VirtualQueryEx (HB_KEEP peer cache + pc_lock off-lock poll) */
        for (int i = 0; i < 40; i++) {
            MEMORY_BASIC_INFORMATION mbi;
            SIZE_T got = VirtualQueryEx(pi.hProcess, (LPCVOID)(uintptr_t)GetModuleHandleA(NULL), &mbi, sizeof(mbi));
            CHECK(got == sizeof(mbi), "PH1-SYN-04: VirtualQueryEx[%d] got=%u err=%lu",
                  i, (unsigned)got, (unsigned long)GetLastError());
        }

        /* PH1-SYN-04: burst remote thread ops on child (HB_KEEP + TT_MT_INFO inline + thread worker pool reuse) */
        for (int i = 0; i < 16; i++) {
            DWORD ec = 0;
            CHECK(GetExitCodeThread(pi.hThread, &ec) && ec == STILL_ACTIVE, "PH1-SYN-04: remote GetExitCodeThread[%d]", i);
            DWORD sp = SuspendThread(pi.hThread);
            CHECK(sp == 0, "PH1-SYN-04: remote SuspendThread[%d] prev=%lu", i, (unsigned long)sp);
            CONTEXT rctx;
            memset(&rctx, 0, sizeof(rctx));
            rctx.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(pi.hThread, &rctx), "PH1-SYN-04: remote GetThreadContext[%d]", i);
            DWORD rp = ResumeThread(pi.hThread);
            CHECK(rp == 1, "PH1-SYN-04: remote ResumeThread[%d] prev=%lu", i, (unsigned long)rp);
        }

        /* Tell child to exit and immediately verify live exit detection (no stale pcache) */
        SetEvent(ev_inh);
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "PH1-SYN-04: child exit wait");
        DWORD pec = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &pec) && pec == 0, "PH1-SYN-04: child exit code=%lu", (unsigned long)pec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    InterlockedExchange(&stop_churn, 1);
    WaitForMultipleObjects(2, churn, TRUE, 5000);
    CloseHandle(churn[0]); CloseHandle(churn[1]);
    CloseHandle(ev_inh); CloseHandle(ev_flip); CloseHandle(ev_noinh); CloseHandle(ev_dup_inh);
}

/* ---- PH1-SYN-03: cached ns_dir(), fast-fail ENOENT, transparent named_index ---- */
static void test_ph1_syn_03(void)
{
    for (int i = 0; i < 1000; i++) {
        HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\PH1_SYN_03_NONEXISTENT_LONG_NAME_OVER_16_CHARS");
        CHECK(h == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "PH1-SYN-03: miss OpenMutexW[%d] err=%lu", i, (unsigned long)GetLastError());
    }

    /* Section name collision must still return ERROR_INVALID_HANDLE */
    HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"Global\\PH1_SYN_03_SECTION_COLLISION_NAME");
    CHECK(hsec != NULL, "PH1-SYN-03: CreateFileMappingW");
    HANDLE hbad = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\PH1_SYN_03_SECTION_COLLISION_NAME");
    CHECK(hbad == NULL && GetLastError() == ERROR_INVALID_HANDLE,
          "PH1-SYN-03: section collision OpenMutexW err=%lu", (unsigned long)GetLastError());
    CloseHandle(hsec);

    /* >200-char hashed ns_leaf parity */
    WCHAR long_name[260];
    wcscpy(long_name, L"Global\\PH1_SYN_03_LONG_");
    size_t pos = wcslen(long_name);
    while (pos < 230) long_name[pos++] = (WCHAR)(L'A' + (pos % 26));
    long_name[pos] = 0;
    HANDLE hm = CreateMutexW(NULL, FALSE, long_name);
    CHECK(hm != NULL, "PH1-SYN-03: CreateMutexW >200 chars err=%lu", (unsigned long)GetLastError());
    HANDLE hm2 = OpenMutexW(SYNCHRONIZE, FALSE, long_name);
    CHECK(hm2 != NULL, "PH1-SYN-03: OpenMutexW >200 chars err=%lu", (unsigned long)GetLastError());
    CloseHandle(hm2);
    CloseHandle(hm);
    HANDLE hm3 = OpenMutexW(SYNCHRONIZE, FALSE, long_name);
    CHECK(hm3 == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "PH1-SYN-03: closed >200-char mutex still found");
}

/* ---- PH1-SYN-05: WorkerFactory TLS guard cache & O(1) tt_io_threads::leave ---- */
typedef struct {
    PFN_NtWaitForWorkViaWorkerFactory wait_fn;
    HANDLE wf;
    volatile LONG got_count;
} Syn05State;

static DWORD WINAPI syn05_worker(LPVOID p)
{
    Syn05State *s = (Syn05State *)p;
    for (;;) {
        WF_FIOCI_ pkt;
        ULONG n = 0;
        NTSTATUS st = s->wait_fn(s->wf, &pkt, 1, &n, NULL);
        if (st == 0 && n == 1) {
            InterlockedIncrement(&s->got_count);
        } else {
            break;
        }
    }
    return 0;
}

static void test_ph1_syn_05(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_NtCreateWorkerFactory create_fn = (PFN_NtCreateWorkerFactory)GetProcAddress(nt, "NtCreateWorkerFactory");
    PFN_NtWaitForWorkViaWorkerFactory wait_fn = (PFN_NtWaitForWorkViaWorkerFactory)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    PFN_NtShutdownWorkerFactory shut_fn = (PFN_NtShutdownWorkerFactory)GetProcAddress(nt, "NtShutdownWorkerFactory");
    CHECK(create_fn && wait_fn && shut_fn, "PH1-SYN-05: resolve WorkerFactory APIs");
    if (!create_fn || !wait_fn || !shut_fn) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 4);
    HANDLE wf = NULL;
    NTSTATUS st = create_fn(&wf, 0x000F003Fu, NULL, iocp, GetCurrentProcess(), (PVOID)syn05_worker, NULL, 4, 0, 0);
    CHECK(st == 0 && wf != NULL, "PH1-SYN-05: NtCreateWorkerFactory st=0x%lx", (unsigned long)st);

    Syn05State s = { wait_fn, wf, 0 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, syn05_worker, &s, 0, NULL);
    for (int i = 0; i < 400; i++) {
        CHECK(PostQueuedCompletionStatus(iocp, (DWORD)i, 0x1234, NULL), "PH1-SYN-05: PQCS[%d]", i);
    }
    for (int w = 0; w < 500 && InterlockedCompareExchange(&s.got_count, 0, 0) < 400; w++) Sleep(5);
    CHECK(s.got_count == 400, "PH1-SYN-05: got_count=%ld (expected 400)", (long)s.got_count);

    LONG pend = -1;
    CHECK(shut_fn(wf, &pend) == 0, "PH1-SYN-05: NtShutdownWorkerFactory");
    CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) < WAIT_OBJECT_0 + 4, "PH1-SYN-05: workers exited on shutdown");
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(wf);
    CloseHandle(iocp);
}

/* ---- PH1-SYN-07: reap_threads off dead_lock / no 800 us nanosleep ---- */
static DWORD WINAPI syn07_tiny(LPVOID p) { return (DWORD)(uintptr_t)p; }

static DWORD WINAPI syn07_spawner(LPVOID p)
{
    int base = (int)(uintptr_t)p;
    for (int i = 0; i < 16; i++) {
        HANDLE h = CreateThread(NULL, 0, syn07_tiny, (LPVOID)(uintptr_t)(base + i), 0, NULL);
        if (!h) return 1;
        WaitForSingleObject(h, 5000);
        DWORD ec = 0;
        GetExitCodeThread(h, &ec);
        CloseHandle(h);
        if (ec != (DWORD)(base + i)) return 2;
    }
    return 0;
}

static void test_ph1_syn_07(void)
{
    HANDLE sp[4];
    for (int i = 0; i < 4; i++) sp[i] = CreateThread(NULL, 0, syn07_spawner, (LPVOID)(uintptr_t)(i * 100 + 1), 0, NULL);
    CHECK(WaitForMultipleObjects(4, sp, TRUE, 10000) < WAIT_OBJECT_0 + 4, "PH1-SYN-07: burst spawn join");
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(sp[i], &ec);
        CHECK(ec == 0, "PH1-SYN-07: spawner[%d] ec=%lu", i, (unsigned long)ec);
        CloseHandle(sp[i]);
    }
}

/* ---- PH1-SYN-08: KeyedEvent TLS entry & single-lock slow path ---- */
typedef struct {
    PFN_NtWaitForKeyedEvent wait_fn;
    PFN_NtReleaseKeyedEvent rel_fn;
    HANDLE ke;
} Syn08State;

static void CALLBACK syn08_apc(ULONG_PTR p) { InterlockedIncrement((volatile LONG *)p); }

static DWORD WINAPI syn08_peer(LPVOID p)
{
    Syn08State *s = (Syn08State *)p;
    for (int i = 0; i < 200; i++) {
        PVOID k1 = (PVOID)(uintptr_t)(0x2000 + (i & 3) * 8);
        PVOID k2 = (PVOID)(uintptr_t)(0x4000 + (i & 3) * 8);
        if (s->wait_fn(s->ke, k1, FALSE, NULL) != 0) return 1;
        if (s->rel_fn(s->ke, k2, FALSE, NULL) != 0) return 2;
    }
    return 0;
}

static void test_ph1_syn_08(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_NtCreateKeyedEvent create_fn = (PFN_NtCreateKeyedEvent)GetProcAddress(nt, "NtCreateKeyedEvent");
    PFN_NtWaitForKeyedEvent wait_fn = (PFN_NtWaitForKeyedEvent)GetProcAddress(nt, "NtWaitForKeyedEvent");
    PFN_NtReleaseKeyedEvent rel_fn = (PFN_NtReleaseKeyedEvent)GetProcAddress(nt, "NtReleaseKeyedEvent");
    CHECK(create_fn && wait_fn && rel_fn, "PH1-SYN-08: resolve KeyedEvent APIs");
    if (!create_fn || !wait_fn || !rel_fn) return;

    HANDLE ke = NULL;
    CHECK(create_fn(&ke, 0x000F0003u, NULL, 0) == 0 && ke != NULL, "PH1-SYN-08: NtCreateKeyedEvent");

    /* tv == 0 immediate timeout */
    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(wait_fn(ke, (PVOID)0x8000, FALSE, &z) == (NTSTATUS)0x00000102, "PH1-SYN-08: tv==0 STATUS_TIMEOUT");

    /* Alertable APC wakeup */
    volatile LONG apc_ran = 0;
    CHECK(QueueUserAPC(syn08_apc, GetCurrentThread(), (ULONG_PTR)&apc_ran) != 0, "PH1-SYN-08: QueueUserAPC");
    LARGE_INTEGER t100 = { { -1000000, -1 } };
    NTSTATUS ast = wait_fn(ke, (PVOID)0x8008, TRUE, &t100);
    CHECK(ast == (NTSTATUS)0x000000C0 && apc_ran == 1, "PH1-SYN-08: alertable APC st=0x%lx ran=%ld", (unsigned long)ast, (long)apc_ran);

    /* 200 ping-pong blocking rounds (1 cold + 199 TLS single-lock fast path) */
    Syn08State s = { wait_fn, rel_fn, ke };
    HANDLE peer = CreateThread(NULL, 0, syn08_peer, &s, 0, NULL);
    CHECK(peer != NULL, "PH1-SYN-08: create peer");
    for (int i = 0; i < 200; i++) {
        PVOID k1 = (PVOID)(uintptr_t)(0x2000 + (i & 3) * 8);
        PVOID k2 = (PVOID)(uintptr_t)(0x4000 + (i & 3) * 8);
        CHECK(rel_fn(ke, k1, FALSE, NULL) == 0, "PH1-SYN-08: release[%d]", i);
        CHECK(wait_fn(ke, k2, FALSE, NULL) == 0, "PH1-SYN-08: wait[%d]", i);
    }
    CHECK(WaitForSingleObject(peer, 5000) == WAIT_OBJECT_0, "PH1-SYN-08: peer join");
    DWORD pec = 99;
    GetExitCodeThread(peer, &pec);
    CHECK(pec == 0, "PH1-SYN-08: peer ec=%lu", (unsigned long)pec);
    CloseHandle(peer);
    CloseHandle(ke);
}

/* ---- PH1-SYN-09: O(1) fls_unlink_locked across 400 fibers ---- */
static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g_fls_cb_count = 0;
static LPVOID g_main_fiber = NULL;

static void WINAPI syn09_fls_cb(PVOID v)
{
    if (v) InterlockedIncrement(&g_fls_cb_count);
}

static void WINAPI syn09_fiber_fn(PVOID p)
{
    FlsSetValue(g_fls_slot, p);
    SwitchToFiber(g_main_fiber);
}

static void test_ph1_syn_09(void)
{
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "PH1-SYN-09: ConvertThreadToFiber");
    g_fls_slot = FlsAlloc(syn09_fls_cb);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "PH1-SYN-09: FlsAlloc");
    InterlockedExchange(&g_fls_cb_count, 0);

    enum { NFIB = 400 };
    LPVOID fibs[NFIB];
    for (int i = 0; i < NFIB; i++) {
        fibs[i] = CreateFiber(65536, syn09_fiber_fn, (PVOID)(uintptr_t)(i + 1));
        CHECK(fibs[i] != NULL, "PH1-SYN-09: CreateFiber[%d]", i);
        if (fibs[i]) SwitchToFiber(fibs[i]);
    }
    for (int i = 0; i < NFIB; i++) {
        if (fibs[i]) DeleteFiber(fibs[i]);
    }
    CHECK(g_fls_cb_count == NFIB, "PH1-SYN-09: fls callbacks=%ld (expected %d)", (long)g_fls_cb_count, NFIB);
    CHECK(FlsFree(g_fls_slot), "PH1-SYN-09: FlsFree");
    CHECK(ConvertFiberToThread(), "PH1-SYN-09: ConvertFiberToThread");
}

/* ---- PH1-SYN-10: APC pool TLS cache & aligned global pool ---- */
static volatile LONG g_apc_total = 0;
static void CALLBACK syn10_apc(ULONG_PTR p)
{
    InterlockedAdd(&g_apc_total, (LONG)p);
}

static DWORD WINAPI syn10_worker(LPVOID p)
{
    HANDLE ready = (HANDLE)p;
    SetEvent(ready);
    for (int i = 0; i < 100; ) {
        DWORD r = SleepEx(5000, TRUE);
        if (r == WAIT_IO_COMPLETION) i++;
        else break;
    }
    return 0;
}

static void test_ph1_syn_10(void)
{
    InterlockedExchange(&g_apc_total, 0);
    HANDLE ready[4], th[4];
    for (int i = 0; i < 4; i++) {
        ready[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        th[i] = CreateThread(NULL, 0, syn10_worker, ready[i], 0, NULL);
        WaitForSingleObject(ready[i], 5000);
    }
    for (int n = 0; n < 100; n++) {
        for (int i = 0; i < 4; i++) {
            CHECK(QueueUserAPC(syn10_apc, th[i], 1) != 0, "PH1-SYN-10: QueueUserAPC[%d,%d]", i, n);
        }
    }
    CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) < WAIT_OBJECT_0 + 4, "PH1-SYN-10: workers join");
    CHECK(g_apc_total == 400, "PH1-SYN-10: g_apc_total=%ld (expected 400)", (long)g_apc_total);
    for (int i = 0; i < 4; i++) { CloseHandle(th[i]); CloseHandle(ready[i]); }
}

/* ---- PH1-SYN-11: PEB env hash index + SBO + live in-place PEB edits ---- */
static WCHAR *read_peb_env(void)
{
#if defined(__x86_64__)
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    BYTE *pp = *(BYTE **)(peb + 0x20);
    return *(WCHAR **)(pp + 0x80);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30);
    BYTE *pp = *(BYTE **)(peb + 0x10);
    return *(WCHAR **)(pp + 0x48);
#endif
}

static void test_ph1_syn_11(void)
{
    WCHAR k[64], v[64], out[512];
    for (int i = 0; i < 150; i++) {
        swprintf(k, 64, L"PH1_ENV_KEY_%03d", i);
        swprintf(v, 64, L"VAL_%03d_OK", i);
        CHECK(SetEnvironmentVariableW(k, v), "PH1-SYN-11: set[%d]", i);
    }
    /* Case-insensitive hits and misses */
    for (int i = 0; i < 150; i++) {
        swprintf(k, 64, L"ph1_env_key_%03d", i);
        swprintf(v, 64, L"VAL_%03d_OK", i);
        DWORD n = GetEnvironmentVariableW(k, out, 512);
        CHECK(n == wcslen(v) && wcscmp(out, v) == 0, "PH1-SYN-11: get[%d] got=%lu", i, (unsigned long)n);
    }
    CHECK(GetEnvironmentVariableW(L"PH1_ENV_NONEXISTENT_XYZ", out, 512) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "PH1-SYN-11: miss");

    /* Update & delete */
    CHECK(SetEnvironmentVariableW(L"PH1_ENV_KEY_010", L"UPDATED_010"), "PH1-SYN-11: update");
    CHECK(GetEnvironmentVariableW(L"PH1_ENV_KEY_010", out, 512) == 11 && wcscmp(out, L"UPDATED_010") == 0, "PH1-SYN-11: get updated");
    CHECK(SetEnvironmentVariableW(L"PH1_ENV_KEY_011", NULL), "PH1-SYN-11: delete");
    CHECK(GetEnvironmentVariableW(L"PH1_ENV_KEY_011", out, 512) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "PH1-SYN-11: get deleted");

    /* Live in-place PEB value mutation AND key rename must be observed immediately */
    WCHAR *peb_env = read_peb_env();
    CHECK(peb_env != NULL, "PH1-SYN-11: peb_env");
    if (peb_env) {
        int found50 = 0, found51 = 0;
        for (WCHAR *p = peb_env; *p; p += wcslen(p) + 1) {
            if (wcsncmp(p, L"PH1_ENV_KEY_050=VAL_050_OK", 26) == 0) {
                memcpy(p + 16, L"CAN_050_OK", 10 * sizeof(WCHAR));
                found50 = 1;
            } else if (wcsncmp(p, L"PH1_ENV_KEY_051=VAL_051_OK", 26) == 0) {
                memcpy(p, L"PH1_REN_KEY_051=", 16 * sizeof(WCHAR));
                found51 = 1;
            }
        }
        CHECK(found50 && found51, "PH1-SYN-11: located live PEB entries (%d,%d)", found50, found51);
        DWORD n50 = GetEnvironmentVariableW(L"PH1_ENV_KEY_050", out, 512);
        CHECK(n50 == 10 && wcscmp(out, L"CAN_050_OK") == 0, "PH1-SYN-11: live PEB value edit not observed");
        CHECK(GetEnvironmentVariableW(L"PH1_ENV_KEY_051", out, 512) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
              "PH1-SYN-11: live PEB key rename old key still matched");
        DWORD n51 = GetEnvironmentVariableW(L"PH1_REN_KEY_051", out, 512);
        CHECK(n51 == 10 && wcscmp(out, L"VAL_051_OK") == 0, "PH1-SYN-11: live PEB key rename new key missed");
    }

    /* Review #5438 pin (c): live in-place PEB earlier-key shadowing (AAA=1\0BBB=2\0\0 -> BBB=9\0BBB=2\0\0)
     * and in-place PEB truncation (peb_env[0] = 0) must be observed immediately. */
    CHECK(SetEnvironmentVariableW(L"PH1_SHAD_AAA", L"111111"), "PH1-SYN-11 pin(c): set AAA");
    CHECK(SetEnvironmentVariableW(L"PH1_SHAD_BBB", L"222222"), "PH1-SYN-11 pin(c): set BBB");
    peb_env = read_peb_env();
    CHECK(peb_env != NULL, "PH1-SYN-11 pin(c): peb_env");
    if (peb_env) {
        WCHAR *p_aaa = NULL, *p_bbb = NULL;
        for (WCHAR *p = peb_env; *p; p += wcslen(p) + 1) {
            if (wcsncmp(p, L"PH1_SHAD_AAA=111111", 19) == 0) p_aaa = p;
            else if (wcsncmp(p, L"PH1_SHAD_BBB=222222", 19) == 0) p_bbb = p;
        }
        CHECK(p_aaa != NULL && p_bbb != NULL && p_aaa < p_bbb, "PH1-SYN-11 pin(c): found AAA before BBB");
        if (p_aaa && p_bbb && p_aaa < p_bbb) {
            /* Shadow BBB by overwriting earlier AAA=111111 in-place with BBB=999999 */
            memcpy(p_aaa, L"PH1_SHAD_BBB=999999", 19 * sizeof(WCHAR));
            DWORD nb = GetEnvironmentVariableW(L"PH1_SHAD_BBB", out, 512);
            CHECK(nb == 6 && wcscmp(out, L"999999") == 0,
                  "PH1-SYN-11 pin(c): earlier-key shadowing got='%ls' (expected 999999)", out);
            /* Restore AAA=111111 and test in-place truncation peb_env[0] = 0 */
            memcpy(p_aaa, L"PH1_SHAD_AAA=111111", 19 * sizeof(WCHAR));
            WCHAR saved0 = peb_env[0];
            peb_env[0] = 0;
            DWORD nt = GetEnvironmentVariableW(L"PH1_SHAD_BBB", out, 512);
            DWORD terr = GetLastError();
            peb_env[0] = saved0; /* restore immediately */
            CHECK(nt == 0 && terr == ERROR_ENVVAR_NOT_FOUND,
                  "PH1-SYN-11 pin(c): peb_env[0]=0 truncation still returned n=%lu err=%lu", (unsigned long)nt, (unsigned long)terr);
            /* Confirm normal lookup works again after restore */
            nb = GetEnvironmentVariableW(L"PH1_SHAD_BBB", out, 512);
            CHECK(nb == 6 && wcscmp(out, L"222222") == 0, "PH1-SYN-11 pin(c): post-restore BBB");
        }
    }
    SetEnvironmentVariableW(L"PH1_SHAD_AAA", NULL);
    SetEnvironmentVariableW(L"PH1_SHAD_BBB", NULL);

    /* Clean up */
    for (int i = 0; i < 150; i++) {
        swprintf(k, 64, L"PH1_ENV_KEY_%03d", i);
        SetEnvironmentVariableW(k, NULL);
    }
    SetEnvironmentVariableW(L"PH1_REN_KEY_051", NULL);
}

static int run_child(int argc, char **argv)
{
    if (argc < 6) return 10;
    HANDLE ev_inh = (HANDLE)(uintptr_t)strtoull(argv[2], NULL, 10);
    HANDLE ev_flip = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 10);
    HANDLE ev_dup_inh = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 10);
    HANDLE ev_noinh = (HANDLE)(uintptr_t)strtoull(argv[5], NULL, 10);
    DWORD fl = 0;
    if (!GetHandleInformation(ev_inh, &fl)) return 11;
    if (!GetHandleInformation(ev_flip, &fl)) return 12;
    if (!GetHandleInformation(ev_dup_inh, &fl)) return 13;
    if (GetHandleInformation(ev_noinh, &fl)) return 14; /* non-inheritable handle must NOT be inherited */
    if (!SetEvent(ev_flip)) return 15;
    if (WaitForSingleObject(ev_inh, 15000) != WAIT_OBJECT_0) return 16;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0) {
        return run_child(argc, argv);
    }
    test_ph1_syn_01();
    test_ph1_syn_02_and_04(argv[0]);
    test_ph1_syn_03();
    test_ph1_syn_05();
    test_ph1_syn_07();
    test_ph1_syn_08();
    test_ph1_syn_09();
    test_ph1_syn_10();
    test_ph1_syn_11();

    if (g_fail) {
        fprintf(stderr, "TEST_PH1_SYN_CORE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_PH1_SYN_CORE_1440 OK\n");
    return 0;
}
