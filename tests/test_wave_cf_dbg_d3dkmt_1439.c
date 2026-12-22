/*
 * Wave CF (1439) regression test: pthread_rwlock_t suspend-safety (src/util/rwlock.h).
 *
 * Pins the root cause of the kernel32:debugger fail->timeout regression:
 * ScopedRdLock / tt_rwlock_wrlock_ns previously incremented tt_ns_blocked++ while
 * tt_nosuspend == 1, allowing suspend_handler to park a thread inside glibc's
 * pthread_rwlock_{rd,wr}lock futex AFTER glibc already mutated __readers/WRLOCKED,
 * permanently deadlocking tt_threads_lock during tt_freeze_others() / SuspendThread.
 *
 * Part 1: Direct SuspendThread hammer against concurrent tt_threads_lock writers
 *         (CreateThread/exit churn) and readers (CreateToolhelp32Snapshot/OpenThread),
 *         probing both write and read acquisitions while a target stays suspended.
 * Part 2: Debugger + CreateRemoteThread while the debuggee is frozen in
 *         CREATE_THREAD_DEBUG_EVENT with concurrent exiting threads contending on
 *         tt_threads_lock (exact kernel32:debugger:1740-1788 reproducer).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Part 1: SuspendThread + tt_threads_lock rwlock contention ---- */

static volatile LONG g_stop = 0;
static volatile LONG g_writer_iters = 0;
static volatile LONG g_reader_iters = 0;
static volatile LONG g_probe_ok = 0;
static volatile LONG g_probe_err = 0;

static DWORD WINAPI tiny_noop_proc(LPVOID arg)
{
    (void)arg;
    return 0;
}

static DWORD WINAPI rwlock_writer_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        HANDLE h = CreateThread(NULL, 0, tiny_noop_proc, NULL, 0, NULL);
        if (h) {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
            InterlockedIncrement(&g_writer_iters);
        }
    }
    return 0;
}

static DWORD WINAPI rwlock_reader_proc(LPVOID arg)
{
    DWORD self_tid = GetCurrentThreadId();
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te;
            te.dwSize = sizeof(te);
            if (Thread32First(snap, &te)) {
                (void)te.th32ThreadID;
            }
            CloseHandle(snap);
        }
        HANDLE ht = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, self_tid);
        if (ht) CloseHandle(ht);
        InterlockedIncrement(&g_reader_iters);
    }
    return 0;
}

static void test_suspend_rwlock_contention(void)
{
    enum { NWR = 3, NRD = 3, NTOT = NWR + NRD };
    HANDLE workers[NTOT];
    InterlockedExchange(&g_stop, 0);
    InterlockedExchange(&g_writer_iters, 0);
    InterlockedExchange(&g_reader_iters, 0);
    InterlockedExchange(&g_probe_ok, 0);
    InterlockedExchange(&g_probe_err, 0);

    for (int i = 0; i < NWR; i++) {
        workers[i] = CreateThread(NULL, 0, rwlock_writer_proc, NULL, 0, NULL);
        CHECK(workers[i] != NULL, "writer CreateThread %d failed: %lu", i, GetLastError());
    }
    for (int i = 0; i < NRD; i++) {
        workers[NWR + i] = CreateThread(NULL, 0, rwlock_reader_proc, NULL, 0, NULL);
        CHECK(workers[NWR + i] != NULL, "reader CreateThread %d failed: %lu", i, GetLastError());
    }

    /* Hammer SuspendThread/ResumeThread on both writers and readers; while each
     * target is suspended, verify both a writer (CreateThread) and a reader
     * (CreateToolhelp32Snapshot) acquire tt_threads_lock without deadlocking. */
    for (int round = 0; round < 60; round++) {
        HANDLE target = workers[round % NTOT];
        if (!target) continue;
        DWORD sc = SuspendThread(target);
        if (sc == (DWORD)-1) {
            InterlockedIncrement(&g_probe_err);
            continue;
        }
        HANDLE ph = CreateThread(NULL, 0, tiny_noop_proc, NULL, 0, NULL);
        if (ph) {
            if (WaitForSingleObject(ph, 5000) == WAIT_OBJECT_0)
                InterlockedIncrement(&g_probe_ok);
            else
                InterlockedIncrement(&g_probe_err);
            CloseHandle(ph);
        } else {
            InterlockedIncrement(&g_probe_err);
        }
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE)
            CloseHandle(snap);
        else
            InterlockedIncrement(&g_probe_err);
        DWORD rc = ResumeThread(target);
        if (rc == (DWORD)-1)
            InterlockedIncrement(&g_probe_err);
    }

    InterlockedExchange(&g_stop, 1);
    DWORD wr = WaitForMultipleObjects(NTOT, workers, TRUE, 10000);
    CHECK(wr < WAIT_OBJECT_0 + NTOT, "workers join failed/timed out: %lu", wr);
    for (int i = 0; i < NTOT; i++)
        if (workers[i]) CloseHandle(workers[i]);

    CHECK(g_probe_ok >= 50 && g_probe_err == 0,
          "suspend+rwlock probes: ok=%ld err=%ld writers=%ld readers=%ld",
          (long)g_probe_ok, (long)g_probe_err, (long)g_writer_iters, (long)g_reader_iters);
}

/* ---- Part 2: Debugger + CreateRemoteThread while frozen under churn ---- */

static DWORD WINAPI remote_nop_proc(LPVOID arg)
{
    return (DWORD)(uintptr_t)arg + 1u;
}

static volatile LONG g_child_stop = 0;

static DWORD WINAPI child_churn_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_child_stop, 0, 0)) {
        HANDLE h = CreateThread(NULL, 0, tiny_noop_proc, NULL, 0, NULL);
        if (h) {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
    }
    return 0;
}

static int run_debuggee(const char *ev_name)
{
    HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    if (!ev) return 2;

    HANDLE churn[2];
    churn[0] = CreateThread(NULL, 0, child_churn_proc, NULL, 0, NULL);
    churn[1] = CreateThread(NULL, 0, child_churn_proc, NULL, 0, NULL);

    char msg[64];
    int n = snprintf(msg, sizeof(msg), "%llx\n", (unsigned long long)(uintptr_t)&remote_nop_proc);
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), msg, (DWORD)n, &written, NULL);

    WaitForSingleObject(ev, 30000);
    InterlockedExchange(&g_child_stop, 1);
    for (int i = 0; i < 2; i++) {
        if (churn[i]) {
            WaitForSingleObject(churn[i], 5000);
            CloseHandle(churn[i]);
        }
    }
    CloseHandle(ev);
    return 0;
}

static void close_event_file(const DEBUG_EVENT *ev)
{
    if (ev->dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev->u.CreateProcessInfo.hFile)
        CloseHandle(ev->u.CreateProcessInfo.hFile);
    else if (ev->dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev->u.LoadDll.hFile)
        CloseHandle(ev->u.LoadDll.hFile);
}

static void test_debugger_frozen_create_remote_thread(void)
{
    char ev_name[96];
    snprintf(ev_name, sizeof(ev_name), "Local\\tt_wave_cf_dbg_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE stop_ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(stop_ev != NULL, "CreateEventA failed: %lu", GetLastError());
    if (!stop_ev) return;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe failed: %lu", GetLastError());
    if (!rd || !wr) { CloseHandle(stop_ev); return; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char exe[MAX_PATH];
    DWORD elen = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameA failed");

    char cmd[MAX_PATH + 160];
    snprintf(cmd, sizeof(cmd), "\"%s\" --debuggee %s", exe, ev_name);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    CHECK(ok, "CreateProcessA(DEBUG_ONLY_THIS_PROCESS) failed: %lu", GetLastError());
    if (!ok) { CloseHandle(rd); CloseHandle(stop_ev); return; }

    /* Pump debug events while waiting for child to print remote_nop_proc address. */
    uintptr_t remote_addr = 0;
    char pbuf[64];
    DWORD pused = 0;
    DWORD start_ms = GetTickCount();
    BOOL child_exited = FALSE;
    while (!remote_addr && !child_exited && (GetTickCount() - start_ms) < 15000) {
        DEBUG_EVENT ev;
        if (WaitForDebugEvent(&ev, 20)) {
            close_event_file(&ev);
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
                child_exited = TRUE;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        DWORD avail = 0;
        if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            DWORD got = 0;
            DWORD want = sizeof(pbuf) - 1 - pused;
            if (want > avail) want = avail;
            if (want > 0 && ReadFile(rd, pbuf + pused, want, &got, NULL) && got > 0) {
                pused += got;
                pbuf[pused] = '\0';
                if (strchr(pbuf, '\n'))
                    remote_addr = (uintptr_t)_strtoui64(pbuf, NULL, 16);
            }
        }
    }
    CloseHandle(rd);
    CHECK(remote_addr != 0 && !child_exited, "child failed to report remote proc (addr=%p exited=%d)",
          (void *)remote_addr, (int)child_exited);

    if (remote_addr && !child_exited) {
        /* 12 rounds: create thread_a, stop on its CREATE_THREAD_DEBUG_EVENT WITHOUT
         * calling ContinueDebugEvent (debuggee is frozen in tt_freeze_others while
         * child_churn_proc threads contend on tt_threads_lock), then call
         * CreateRemoteThread for thread_b while frozen. */
        for (int round = 0; round < 12; round++) {
            DWORD tid_a = 0, tid_b = 0;
            HANDLE ta = CreateRemoteThread(pi.hProcess, NULL, 0,
                                           (LPTHREAD_START_ROUTINE)remote_addr,
                                           (LPVOID)(uintptr_t)round, 0, &tid_a);
            CHECK(ta != NULL && tid_a != 0, "round %d CreateRemoteThread(a) failed: %lu", round, GetLastError());
            if (!ta) break;

            /* Wait for CREATE_THREAD_DEBUG_EVENT for tid_a; leave it un-continued! */
            DEBUG_EVENT held_ev;
            BOOL got_a = FALSE;
            DWORD t0 = GetTickCount();
            while (!got_a && (GetTickCount() - t0) < 10000) {
                if (!WaitForDebugEvent(&held_ev, 200)) continue;
                close_event_file(&held_ev);
                if (held_ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && held_ev.dwThreadId == tid_a) {
                    got_a = TRUE;
                    break;
                }
                if (held_ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                    child_exited = TRUE;
                    ContinueDebugEvent(held_ev.dwProcessId, held_ev.dwThreadId, DBG_CONTINUE);
                    break;
                }
                ContinueDebugEvent(held_ev.dwProcessId, held_ev.dwThreadId, DBG_CONTINUE);
            }
            CHECK(got_a, "round %d did not receive CREATE_THREAD_DEBUG_EVENT for tid_a=%lu", round, (unsigned long)tid_a);
            if (!got_a) { CloseHandle(ta); break; }

            /* Critical step: debuggee is FROZEN right now! CreateRemoteThread(b) must
             * NOT deadlock on tt_threads_lock or fail with ERROR_ACCESS_DENIED (5). */
            HANDLE tb = CreateRemoteThread(pi.hProcess, NULL, 0,
                                           (LPTHREAD_START_ROUTINE)remote_addr,
                                           (LPVOID)(uintptr_t)(round + 100), 0, &tid_b);
            DWORD err_b = GetLastError();
            CHECK(tb != NULL && tid_b != 0,
                  "round %d CreateRemoteThread(b) while frozen failed: %lu", round, (unsigned long)err_b);

            /* Now resume from held CREATE_THREAD_DEBUG_EVENT (tt_unfreeze must not deadlock!). */
            BOOL cont_ok = ContinueDebugEvent(held_ev.dwProcessId, held_ev.dwThreadId, DBG_CONTINUE);
            CHECK(cont_ok, "round %d ContinueDebugEvent(a) failed: %lu", round, GetLastError());

            /* Drain until both thread_a and thread_b emit EXIT_THREAD_DEBUG_EVENT and
             * become signalled (must keep pumping debug events while child_churn_proc runs,
             * since an un-continued churn event freezes the debuggee). */
            BOOL a_ev = FALSE, b_ev = (tb == NULL);
            BOOL a_sig = FALSE, b_sig = (tb == NULL);
            DWORD a_ev_code = 0, b_ev_code = 0;
            DWORD t1 = GetTickCount();
            while ((!a_ev || !b_ev || !a_sig || !b_sig) && !child_exited && (GetTickCount() - t1) < 10000) {
                DEBUG_EVENT ev;
                if (WaitForDebugEvent(&ev, 10)) {
                    close_event_file(&ev);
                    if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) {
                        if (ev.dwThreadId == tid_a) { a_ev = TRUE; a_ev_code = ev.u.ExitThread.dwExitCode; }
                        if (ev.dwThreadId == tid_b) { b_ev = TRUE; b_ev_code = ev.u.ExitThread.dwExitCode; }
                    } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                        child_exited = TRUE;
                    }
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
                if (a_ev && !a_sig && WaitForSingleObject(ta, 0) == WAIT_OBJECT_0) a_sig = TRUE;
                if (tb && b_ev && !b_sig && WaitForSingleObject(tb, 0) == WAIT_OBJECT_0) b_sig = TRUE;
            }
            CHECK(a_ev && b_ev && a_sig && b_sig,
                  "round %d thread drain timed out (a_ev=%d b_ev=%d a_sig=%d b_sig=%d)",
                  round, (int)a_ev, (int)b_ev, (int)a_sig, (int)b_sig);

            DWORD ec_a = 0, ec_b = 0;
            if (a_sig) {
                GetExitCodeThread(ta, &ec_a);
                CHECK(a_ev_code == (DWORD)round + 1u && ec_a == (DWORD)round + 1u,
                      "round %d tid_a ev=%lu exit=%lu want=%lu",
                      round, (unsigned long)a_ev_code, (unsigned long)ec_a, (unsigned long)round + 1u);
            }
            if (tb && b_sig) {
                GetExitCodeThread(tb, &ec_b);
                CHECK(b_ev_code == (DWORD)round + 101u && ec_b == (DWORD)round + 101u,
                      "round %d tid_b ev=%lu exit=%lu want=%lu",
                      round, (unsigned long)b_ev_code, (unsigned long)ec_b, (unsigned long)round + 101u);
            }
            CloseHandle(ta);
            if (tb) CloseHandle(tb);
        }
    }

    SetEvent(stop_ev);
    DWORD t_end = GetTickCount();
    while (!child_exited && (GetTickCount() - t_end) < 10000) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 200)) continue;
        close_event_file(&ev);
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            child_exited = TRUE;
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    CHECK(child_exited, "debuggee did not emit EXIT_PROCESS_DEBUG_EVENT");
    if (!child_exited) TerminateProcess(pi.hProcess, 99);

    DWORD wait_p = WaitForSingleObject(pi.hProcess, 5000);
    DWORD exit_p = 99;
    GetExitCodeProcess(pi.hProcess, &exit_p);
    CHECK(wait_p == WAIT_OBJECT_0 && exit_p == 0, "debuggee exit wait=%lu code=%lu",
          (unsigned long)wait_p, (unsigned long)exit_p);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(stop_ev);
}

/* ---- Part 3: SuspendThread + named Job OFD lock & D3DKMT KmtRegDirLock flock ---- */

static char g_job_name[96];
static char g_job_name_miss[96];
static volatile LONG g_job_stop = 0;
static volatile LONG g_job_iters = 0;

static DWORD WINAPI job_ofd_worker_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_job_stop, 0, 0)) {
        /* g_job_name_miss has a .job file on disk but is never open in tt_named,
         * so OpenJobObjectA always enters job_shm_open() -> job_ofd_lk(F_OFD_SETLKW). */
        HANDLE hm = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, g_job_name_miss);
        if (hm) CloseHandle(hm);
        /* Create+Close cycle on g_job_name hits job_shm_open() create + F_OFD_SETLKW. */
        HANDLE hc = CreateJobObjectA(NULL, g_job_name);
        if (hc) CloseHandle(hc);
        InterlockedIncrement(&g_job_iters);
    }
    return 0;
}

typedef struct {
    UINT64 InitialValue;
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT Flags;
} CF_KMT_CREATEKM2;
typedef struct {
    UINT hSharedHandle;
    UINT hKeyedMutex;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
} CF_KMT_OPENKM2;
typedef struct { UINT hKeyedMutex; } CF_KMT_DESTROYKM;
typedef LONG (WINAPI *PFN_D3DKMTCreateKeyedMutex2)(CF_KMT_CREATEKM2 *);
typedef LONG (WINAPI *PFN_D3DKMTOpenKeyedMutex2)(CF_KMT_OPENKM2 *);
typedef LONG (WINAPI *PFN_D3DKMTDestroyKeyedMutex)(CF_KMT_DESTROYKM *);

static PFN_D3DKMTCreateKeyedMutex2 g_pCreateKm2 = NULL;
static PFN_D3DKMTOpenKeyedMutex2 g_pOpenKm2 = NULL;
static PFN_D3DKMTDestroyKeyedMutex g_pDestroyKm = NULL;

static int run_kmt_stale_child(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) return 2;
    PFN_D3DKMTCreateKeyedMutex2 pCreate = (PFN_D3DKMTCreateKeyedMutex2)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
    if (!pCreate) return 3;
    CF_KMT_CREATEKM2 c;
    memset(&c, 0, sizeof(c));
    if (pCreate(&c) != 0 || !c.hSharedHandle) return 4;
    char msg[32];
    int n = snprintf(msg, sizeof(msg), "%x\n", c.hSharedHandle);
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), msg, (DWORD)n, &written, NULL);
    /* Hard-exit without destroying the keyed mutex so g-<handle> stays on disk as a stale entry. */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
static volatile LONG g_kmt_stop = 0;
static volatile LONG g_kmt_iters = 0;

static DWORD WINAPI kmt_flock_worker_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_kmt_stop, 0, 0)) {
        CF_KMT_CREATEKM2 c;
        memset(&c, 0, sizeof(c));
        if (g_pCreateKm2(&c) == 0 && c.hKeyedMutex) {
            CF_KMT_DESTROYKM d;
            d.hKeyedMutex = c.hKeyedMutex;
            g_pDestroyKm(&d);
            InterlockedIncrement(&g_kmt_iters);
        }
    }
    return 0;
}

static void test_suspend_job_ofd_and_kmt_flock(void)
{
    /* 3a: spawn.cpp job_shm_open F_OFD_SETLKW suspend-safety.
     * Create and immediately close both seed jobs so their .job files exist on disk
     * while neither stays pinned in tt_named (forcing every Open/Create into job_shm_open). */
    snprintf(g_job_name, sizeof(g_job_name), "Local\\tt_wave_cf_job_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    snprintf(g_job_name_miss, sizeof(g_job_name_miss), "Local\\tt_wave_cf_jobm_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE seed1 = CreateJobObjectA(NULL, g_job_name);
    HANDLE seed2 = CreateJobObjectA(NULL, g_job_name_miss);
    CHECK(seed1 != NULL && seed2 != NULL, "seed CreateJobObjectA failed: %lu", GetLastError());
    if (seed1) CloseHandle(seed1);
    if (seed2) CloseHandle(seed2);
    if (seed1 && seed2) {
        InterlockedExchange(&g_job_stop, 0);
        InterlockedExchange(&g_job_iters, 0);
        HANDLE w[2];
        w[0] = CreateThread(NULL, 0, job_ofd_worker_proc, NULL, 0, NULL);
        w[1] = CreateThread(NULL, 0, job_ofd_worker_proc, NULL, 0, NULL);
        CHECK(w[0] != NULL && w[1] != NULL, "job worker CreateThread failed");
        int job_ok = 0;
        for (int i = 0; i < 40; i++) {
            HANDLE t = w[i & 1];
            if (!t) continue;
            if (SuspendThread(t) == (DWORD)-1) continue;
            /* While worker is suspended, both miss-Open (guaranteed job_shm_open F_OFD_SETLKW)
             * and Create must complete without deadlocking on .job F_WRLCK. */
            HANDLE hm = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, g_job_name_miss);
            DWORD em = GetLastError();
            HANDLE hc = CreateJobObjectA(NULL, g_job_name);
            if (!hm && em == ERROR_FILE_NOT_FOUND && hc) job_ok++;
            if (hm) CloseHandle(hm);
            if (hc) CloseHandle(hc);
            ResumeThread(t);
        }
        InterlockedExchange(&g_job_stop, 1);
        DWORD wr = WaitForMultipleObjects(2, w, TRUE, 10000);
        CHECK(wr < WAIT_OBJECT_0 + 2, "job workers join failed: %lu", wr);
        for (int i = 0; i < 2; i++) if (w[i]) CloseHandle(w[i]);
        CHECK(job_ok == 40, "job OFD suspend probes: ok=%d/40 iters=%ld", job_ok, (long)g_job_iters);
    }

    /* 3b: d3dkmt.cpp KmtRegDirLock tt_flock_lock_ns suspend-safety */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (gdi) {
        g_pCreateKm2 = (PFN_D3DKMTCreateKeyedMutex2)GetProcAddress(gdi, "D3DKMTCreateKeyedMutex2");
        g_pOpenKm2 = (PFN_D3DKMTOpenKeyedMutex2)GetProcAddress(gdi, "D3DKMTOpenKeyedMutex2");
        g_pDestroyKm = (PFN_D3DKMTDestroyKeyedMutex)GetProcAddress(gdi, "D3DKMTDestroyKeyedMutex");
    }
    CHECK(g_pCreateKm2 != NULL && g_pOpenKm2 != NULL && g_pDestroyKm != NULL,
          "gdi32 D3DKMTCreateKeyedMutex2/OpenKeyedMutex2/DestroyKeyedMutex missing");
    if (g_pCreateKm2 && g_pOpenKm2 && g_pDestroyKm) {
        InterlockedExchange(&g_kmt_stop, 0);
        InterlockedExchange(&g_kmt_iters, 0);
        HANDLE w[2];
        w[0] = CreateThread(NULL, 0, kmt_flock_worker_proc, NULL, 0, NULL);
        w[1] = CreateThread(NULL, 0, kmt_flock_worker_proc, NULL, 0, NULL);
        CHECK(w[0] != NULL && w[1] != NULL, "kmt worker CreateThread failed");
        int kmt_ok = 0;
        for (int i = 0; i < 40; i++) {
            HANDLE t = w[i & 1];
            if (!t) continue;
            if (SuspendThread(t) == (DWORD)-1) continue;
            /* While worker is suspended, KmtRegDirLock must NOT deadlock on dirfd flock. */
            CF_KMT_CREATEKM2 c;
            memset(&c, 0, sizeof(c));
            if (g_pCreateKm2(&c) == 0 && c.hKeyedMutex) {
                CF_KMT_DESTROYKM d;
                d.hKeyedMutex = c.hKeyedMutex;
                g_pDestroyKm(&d);
                kmt_ok++;
            }
            ResumeThread(t);
        }
        InterlockedExchange(&g_kmt_stop, 1);
        DWORD wr = WaitForMultipleObjects(2, w, TRUE, 10000);
        CHECK(wr < WAIT_OBJECT_0 + 2, "kmt workers join failed: %lu", wr);
        for (int i = 0; i < 2; i++) if (w[i]) CloseHandle(w[i]);
        CHECK(kmt_ok == 40, "kmt flock suspend probes: ok=%d/40 iters=%ld", kmt_ok, (long)g_kmt_iters);

        /* 3c: kmt_reg_lookup_file() stale-entry unlink must unlock KmtRegDirLock before close(dirfd). */
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE rd = NULL, wrp = NULL;
        CHECK(CreatePipe(&rd, &wrp, &sa, 0), "stale-kmt CreatePipe failed");
        if (rd && wrp) {
            SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
            char exe[MAX_PATH], cmd[MAX_PATH + 32];
            GetModuleFileNameA(NULL, exe, MAX_PATH);
            snprintf(cmd, sizeof(cmd), "\"%s\" --kmt-stale", exe);
            STARTUPINFOA si;
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
            si.hStdOutput = wrp;
            si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
            PROCESS_INFORMATION pi;
            memset(&pi, 0, sizeof(pi));
            BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
            CloseHandle(wrp);
            CHECK(ok, "stale-kmt CreateProcessA failed: %lu", GetLastError());
            UINT stale_h = 0;
            if (ok) {
                char buf[32];
                DWORD got = 0;
                if (ReadFile(rd, buf, sizeof(buf) - 1, &got, NULL) && got > 0) {
                    buf[got] = '\0';
                    stale_h = (UINT)strtoul(buf, NULL, 16);
                }
                WaitForSingleObject(pi.hProcess, 5000);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            CloseHandle(rd);
            CHECK(stale_h != 0, "stale-kmt child did not report handle");
            if (stale_h) {
                CF_KMT_OPENKM2 om;
                memset(&om, 0, sizeof(om));
                om.hSharedHandle = stale_h;
                LONG st1 = g_pOpenKm2(&om);
                CHECK(st1 != 0, "stale-kmt open unexpectedly succeeded: %#lx", (unsigned long)st1);
                LONG st2 = g_pOpenKm2(&om);
                CHECK(st2 != 0, "stale-kmt second open unexpectedly succeeded: %#lx", (unsigned long)st2);
            }
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--debuggee") == 0)
        return run_debuggee(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "--kmt-stale") == 0)
        return run_kmt_stale_child();

    test_suspend_rwlock_contention();
    test_debugger_frozen_create_remote_thread();
    test_suspend_job_ofd_and_kmt_flock();

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_CF_DBG_D3DKMT_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_CF_DBG_D3DKMT_1439 OK\n");
    return 0;
}
