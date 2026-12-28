/*
 * Regression test for SUSP-FUTEX-1 Wave A (stranded FUTEX_WAKE(1) locks + pre-wait tt_stop_due() drains):
 *   1. user32 msgq_lock_slow / msgq_unlock_wake (PostThreadMessageA + PeekMessageA under Suspend/Resume & TerminateThread)
 *   2. gdi gdi_lock_slow / gdi_let_late_first / gdi_wake (CreateSolidBrush/DeleteObject under Suspend/Resume & TerminateThread)
 *   3. msvcrt crt_lock_slow / crt_unlock_wake (_lock/_unlock under Suspend/Resume)
 *   4. ntdll RtlRcuSynchronize / rcu_sync_unlock (under Suspend/Resume & TerminateThread)
 *   5. debugapi ev_lock / ev_unlock (contended OutputDebugStringA in debuggee under Suspend/Resume)
 *   6. registry RegRwLock::let_late_readers (contended RegQueryValueExA + RegSetValueExA under Suspend/Resume & TerminateThread)
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fflush(stdout); g_fails++; } } while (0)

static BOOL wait_progress(volatile LONG *cnt, LONG prev, DWORD ms)
{
    DWORD deadline = GetTickCount() + ms;
    while (InterlockedCompareExchange(cnt, 0, 0) == prev) {
        if ((int)(deadline - GetTickCount()) <= 0) return FALSE;
        SwitchToThread();
    }
    return TRUE;
}

/* ---- 1. user32 msgq_lock_slow / msgq_unlock_wake ---- */
typedef struct {
    DWORD target_tid;
    volatile LONG stop;
    volatile LONG iters;
} MsgqCtx;

static DWORD WINAPI msgq_pump_thread(LPVOID arg)
{
    HANDLE ready = (HANDLE)arg;
    MSG msg;
    PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(ready);
    for (;;) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return 0;
        }
        if (WaitMessage() == 0) break;
    }
    return 0;
}

static DWORD WINAPI msgq_poster(LPVOID arg)
{
    MsgqCtx *ctx = (MsgqCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        PostThreadMessageA(ctx->target_tid, WM_APP + 1, 0, 0);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_user32_msgq_suspend(void)
{
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD target_tid = 0;
    HANDLE pump = CreateThread(NULL, 0, msgq_pump_thread, ready, 0, &target_tid);
    CHECK(ready && pump);
    if (!ready || !pump) return;
    CHECK(WaitForSingleObject(ready, 2000) == WAIT_OBJECT_0);
    CloseHandle(ready);

    MsgqCtx c0 = { target_tid, 0, 0 }, c1 = { target_tid, 0, 0 }, c2 = { target_tid, 0, 0 }, ct = { target_tid, 0, 0 };
    HANDLE t0 = CreateThread(NULL, 0, msgq_poster, &c0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, msgq_poster, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, msgq_poster, &c2, 0, NULL);
    CHECK(t0 && t1 && t2);
    if (t0 && t1 && t2) {
        CHECK(wait_progress(&c0.iters, 0, 1000) && wait_progress(&c1.iters, 0, 1000) && wait_progress(&c2.iters, 0, 1000));
        for (int i = 0; i < 25; i++) {
            CHECK(SuspendThread(t0) != (DWORD)-1);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            LONG b2 = InterlockedCompareExchange(&c2.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
            CHECK(wait_progress(&c2.iters, b2, 1000));
            CHECK(ResumeThread(t0) != (DWORD)-1);
            SwitchToThread();
        }
        for (int i = 0; i < 8; i++) {
            HANDLE tmp = CreateThread(NULL, 0, msgq_poster, &ct, 0, NULL);
            CHECK(tmp != NULL);
            if (!tmp) break;
            LONG bt = InterlockedCompareExchange(&ct.iters, 0, 0);
            wait_progress(&ct.iters, bt, 500);
            TerminateThread(tmp, 1);
            CHECK(WaitForSingleObject(tmp, 2000) == WAIT_OBJECT_0);
            CloseHandle(tmp);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
        }
        InterlockedExchange(&c0.stop, 1);
        InterlockedExchange(&c1.stop, 1);
        InterlockedExchange(&c2.stop, 1);
        CHECK(WaitForSingleObject(t0, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0);
        CloseHandle(t0);
        CloseHandle(t1);
        CloseHandle(t2);
    }
    PostThreadMessageA(target_tid, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(pump, 2000) == WAIT_OBJECT_0);
    CloseHandle(pump);
}

/* ---- 2. gdi gdi_lock_slow / gdi_let_late_first / gdi_wake ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG iters;
} SimpleCtx;

static DWORD WINAPI gdi_worker(LPVOID arg)
{
    SimpleCtx *ctx = (SimpleCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HBRUSH b = CreateSolidBrush(RGB(12, 34, 56));
        if (b) DeleteObject(b);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_gdi_lock_suspend(void)
{
    SimpleCtx c0 = { 0, 0 }, c1 = { 0, 0 }, c2 = { 0, 0 }, ct = { 0, 0 };
    HANDLE t0 = CreateThread(NULL, 0, gdi_worker, &c0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, gdi_worker, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, gdi_worker, &c2, 0, NULL);
    CHECK(t0 && t1 && t2);
    if (t0 && t1 && t2) {
        CHECK(wait_progress(&c0.iters, 0, 1000) && wait_progress(&c1.iters, 0, 1000) && wait_progress(&c2.iters, 0, 1000));
        for (int i = 0; i < 25; i++) {
            CHECK(SuspendThread(t0) != (DWORD)-1);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            LONG b2 = InterlockedCompareExchange(&c2.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
            CHECK(wait_progress(&c2.iters, b2, 1000));
            CHECK(ResumeThread(t0) != (DWORD)-1);
            SwitchToThread();
        }
        for (int i = 0; i < 8; i++) {
            HANDLE tmp = CreateThread(NULL, 0, gdi_worker, &ct, 0, NULL);
            CHECK(tmp != NULL);
            if (!tmp) break;
            LONG bt = InterlockedCompareExchange(&ct.iters, 0, 0);
            wait_progress(&ct.iters, bt, 500);
            TerminateThread(tmp, 1);
            CHECK(WaitForSingleObject(tmp, 2000) == WAIT_OBJECT_0);
            CloseHandle(tmp);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
        }
        InterlockedExchange(&c0.stop, 1);
        InterlockedExchange(&c1.stop, 1);
        InterlockedExchange(&c2.stop, 1);
        CHECK(WaitForSingleObject(t0, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0);
        CloseHandle(t0);
        CloseHandle(t1);
        CloseHandle(t2);
    }
}

/* ---- 3. msvcrt crt_lock_slow / crt_unlock_wake ---- */
typedef void (__cdecl *p_crt_lock_t)(int);
static p_crt_lock_t g_crt_lock, g_crt_unlock;

static DWORD WINAPI crt_worker(LPVOID arg)
{
    SimpleCtx *ctx = (SimpleCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        g_crt_lock(20);
        g_crt_unlock(20);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_msvcrt_lock_suspend(void)
{
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(msvcrt != NULL);
    if (!msvcrt) return;
    g_crt_lock = (p_crt_lock_t)(void *)GetProcAddress(msvcrt, "_lock");
    g_crt_unlock = (p_crt_lock_t)(void *)GetProcAddress(msvcrt, "_unlock");
    CHECK(g_crt_lock && g_crt_unlock);
    if (!g_crt_lock || !g_crt_unlock) { FreeLibrary(msvcrt); return; }

    SimpleCtx c0 = { 0, 0 }, c1 = { 0, 0 }, c2 = { 0, 0 };
    HANDLE t0 = CreateThread(NULL, 0, crt_worker, &c0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, crt_worker, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, crt_worker, &c2, 0, NULL);
    CHECK(t0 && t1 && t2);
    if (t0 && t1 && t2) {
        CHECK(wait_progress(&c0.iters, 0, 1000) && wait_progress(&c1.iters, 0, 1000) && wait_progress(&c2.iters, 0, 1000));
        for (int i = 0; i < 30; i++) {
            CHECK(SuspendThread(t0) != (DWORD)-1);
            SwitchToThread();
            CHECK(ResumeThread(t0) != (DWORD)-1);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            LONG b2 = InterlockedCompareExchange(&c2.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
            CHECK(wait_progress(&c2.iters, b2, 1000));
        }
        InterlockedExchange(&c0.stop, 1);
        InterlockedExchange(&c1.stop, 1);
        InterlockedExchange(&c2.stop, 1);
        CHECK(WaitForSingleObject(t0, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0);
        CloseHandle(t0);
        CloseHandle(t1);
        CloseHandle(t2);
    }
    FreeLibrary(msvcrt);
}

/* ---- 4. ntdll RtlRcuSynchronize / rcu_sync_unlock ---- */
typedef void *(WINAPI *p_rcu_rlock_t)(void *);
typedef void  (WINAPI *p_rcu_runlock_t)(void *, void *);
typedef void  (WINAPI *p_rcu_sync_t)(void *);
static p_rcu_rlock_t g_rcu_rlock;
static p_rcu_runlock_t g_rcu_runlock;
static p_rcu_sync_t g_rcu_sync;
static int g_rcu_domain;

static DWORD WINAPI rcu_reader(LPVOID arg)
{
    SimpleCtx *ctx = (SimpleCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        void *tok = g_rcu_rlock(&g_rcu_domain);
        g_rcu_runlock(&g_rcu_domain, tok);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static DWORD WINAPI rcu_sync_worker(LPVOID arg)
{
    SimpleCtx *ctx = (SimpleCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        g_rcu_sync(&g_rcu_domain);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_ntdll_rcu_suspend(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    if (!ntdll) return;
    g_rcu_rlock = (p_rcu_rlock_t)(void *)GetProcAddress(ntdll, "RtlRcuReadLock");
    g_rcu_runlock = (p_rcu_runlock_t)(void *)GetProcAddress(ntdll, "RtlRcuReadUnlock");
    g_rcu_sync = (p_rcu_sync_t)(void *)GetProcAddress(ntdll, "RtlRcuSynchronize");
    CHECK(g_rcu_rlock && g_rcu_runlock && g_rcu_sync);
    if (!g_rcu_rlock || !g_rcu_runlock || !g_rcu_sync) return;

    /* Create domain before spawning workers */
    void *tok = g_rcu_rlock(&g_rcu_domain);
    g_rcu_runlock(&g_rcu_domain, tok);

    SimpleCtx cr = { 0, 0 }, c0 = { 0, 0 }, c1 = { 0, 0 }, c2 = { 0, 0 }, ct = { 0, 0 };
    HANDLE tr = CreateThread(NULL, 0, rcu_reader, &cr, 0, NULL);
    HANDLE t0 = CreateThread(NULL, 0, rcu_sync_worker, &c0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, rcu_sync_worker, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, rcu_sync_worker, &c2, 0, NULL);
    CHECK(tr && t0 && t1 && t2);
    if (tr && t0 && t1 && t2) {
        CHECK(wait_progress(&c0.iters, 0, 1000) && wait_progress(&c1.iters, 0, 1000) && wait_progress(&c2.iters, 0, 1000));
        for (int i = 0; i < 20; i++) {
            CHECK(SuspendThread(t0) != (DWORD)-1);
            SwitchToThread();
            CHECK(ResumeThread(t0) != (DWORD)-1);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            LONG b2 = InterlockedCompareExchange(&c2.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
            CHECK(wait_progress(&c2.iters, b2, 1000));
        }
        for (int i = 0; i < 8; i++) {
            HANDLE tmp = CreateThread(NULL, 0, rcu_sync_worker, &ct, 0, NULL);
            CHECK(tmp != NULL);
            if (!tmp) break;
            LONG bt = InterlockedCompareExchange(&ct.iters, 0, 0);
            wait_progress(&ct.iters, bt, 500);
            TerminateThread(tmp, 1);
            CHECK(WaitForSingleObject(tmp, 2000) == WAIT_OBJECT_0);
            CloseHandle(tmp);
            LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
            CHECK(wait_progress(&c1.iters, b1, 1000));
        }
        InterlockedExchange(&c0.stop, 1);
        InterlockedExchange(&c1.stop, 1);
        InterlockedExchange(&c2.stop, 1);
        InterlockedExchange(&cr.stop, 1);
        CHECK(WaitForSingleObject(t0, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(tr, 2000) == WAIT_OBJECT_0);
        CloseHandle(t0);
        CloseHandle(t1);
        CloseHandle(t2);
        CloseHandle(tr);
    }
}

/* ---- 5. debugapi ev_lock / ev_unlock ---- */
static DWORD WINAPI dbg_ods_worker(LPVOID arg)
{
    SimpleCtx *ctx = (SimpleCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        OutputDebugStringA("h24");
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static int run_child_dbg(void)
{
    SimpleCtx c0 = { 0, 0 }, c1 = { 0, 0 }, c2 = { 0, 0 };
    HANDLE t0 = CreateThread(NULL, 0, dbg_ods_worker, &c0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, dbg_ods_worker, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, dbg_ods_worker, &c2, 0, NULL);
    if (!t0 || !t1 || !t2) return 2;
    if (!wait_progress(&c0.iters, 0, 1500) || !wait_progress(&c1.iters, 0, 1500) || !wait_progress(&c2.iters, 0, 1500))
        return 3;
    for (int i = 0; i < 15; i++) {
        if (SuspendThread(t0) == (DWORD)-1) return 4;
        SwitchToThread();
        if (ResumeThread(t0) == (DWORD)-1) return 5;
        LONG b1 = InterlockedCompareExchange(&c1.iters, 0, 0);
        LONG b2 = InterlockedCompareExchange(&c2.iters, 0, 0);
        if (!wait_progress(&c1.iters, b1, 1500) || !wait_progress(&c2.iters, b2, 1500)) return 6;
    }
    InterlockedExchange(&c0.stop, 1);
    InterlockedExchange(&c1.stop, 1);
    InterlockedExchange(&c2.stop, 1);
    if (WaitForSingleObject(t0, 2000) != WAIT_OBJECT_0) return 7;
    if (WaitForSingleObject(t1, 2000) != WAIT_OBJECT_0) return 8;
    if (WaitForSingleObject(t2, 2000) != WAIT_OBJECT_0) return 9;
    CloseHandle(t0);
    CloseHandle(t1);
    CloseHandle(t2);
    return 0;
}

static void test_debugapi_ev_lock_suspend(void)
{
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, sizeof self);
    CHECK(n > 0 && n < sizeof self);
    if (!n || n >= sizeof self) return;

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child_dbg", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(self, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (!ok) return;

    DWORD deadline = GetTickCount() + 4000;
    BOOL exited = FALSE;
    DEBUG_EVENT ev;
    while ((int)(deadline - GetTickCount()) > 0) {
        if (!WaitForDebugEvent(&ev, 100)) continue;
        DWORD st = DBG_CONTINUE;
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && !ev.u.Exception.dwFirstChance)
            st = DBG_EXCEPTION_NOT_HANDLED;
        else if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
            CloseHandle(ev.u.CreateProcessInfo.hFile);
        else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
            CloseHandle(ev.u.LoadDll.hFile);
        else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            exited = TRUE;
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, st);
        if (exited) break;
    }
    CHECK(exited);
    if (!exited) TerminateProcess(pi.hProcess, 99);
    CHECK(WaitForSingleObject(pi.hProcess, 2000) == WAIT_OBJECT_0);
    DWORD code = 99;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- 6. registry RegRwLock::let_late_readers ---- */
typedef struct {
    HKEY key;
    volatile LONG stop;
    volatile LONG iters;
} RegCtx;

static DWORD WINAPI reg_reader(LPVOID arg)
{
    RegCtx *ctx = (RegCtx *)arg;
    DWORD val = 0, sz = sizeof val, type = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        sz = sizeof val;
        RegQueryValueExA(ctx->key, "v", NULL, &type, (LPBYTE)&val, &sz);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static DWORD WINAPI reg_writer(LPVOID arg)
{
    RegCtx *ctx = (RegCtx *)arg;
    DWORD val = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        val++;
        RegSetValueExA(ctx->key, "v", 0, REG_DWORD, (const BYTE *)&val, sizeof val);
        InterlockedIncrement(&ctx->iters);
    }
    return 0;
}

static void test_registry_rwlock_suspend(void)
{
    static const char *const ksub = "Software\\TitaniaTest_h24_futex_a";
    HKEY hk = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, ksub, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk);
    if (!hk) return;
    DWORD init = 1;
    CHECK(RegSetValueExA(hk, "v", 0, REG_DWORD, (const BYTE *)&init, sizeof init) == ERROR_SUCCESS);

    RegCtx cr0 = { hk, 0, 0 }, cr1 = { hk, 0, 0 }, cw0 = { hk, 0, 0 }, cw1 = { hk, 0, 0 }, cwt = { hk, 0, 0 };
    HANDLE r0 = CreateThread(NULL, 0, reg_reader, &cr0, 0, NULL);
    HANDLE r1 = CreateThread(NULL, 0, reg_reader, &cr1, 0, NULL);
    HANDLE w0 = CreateThread(NULL, 0, reg_writer, &cw0, 0, NULL);
    HANDLE w1 = CreateThread(NULL, 0, reg_writer, &cw1, 0, NULL);
    CHECK(r0 && r1 && w0 && w1);
    if (r0 && r1 && w0 && w1) {
        CHECK(wait_progress(&cr0.iters, 0, 1000) && wait_progress(&cw0.iters, 0, 1000) && wait_progress(&cw1.iters, 0, 1000));
        for (int i = 0; i < 15; i++) {
            CHECK(SuspendThread(w0) != (DWORD)-1);
            LONG br = InterlockedCompareExchange(&cr0.iters, 0, 0);
            LONG bw = InterlockedCompareExchange(&cw1.iters, 0, 0);
            CHECK(wait_progress(&cr0.iters, br, 1000));
            CHECK(wait_progress(&cw1.iters, bw, 1000));
            CHECK(ResumeThread(w0) != (DWORD)-1);
            SwitchToThread();
        }
        for (int i = 0; i < 6; i++) {
            HANDLE tmp = CreateThread(NULL, 0, reg_writer, &cwt, 0, NULL);
            CHECK(tmp != NULL);
            if (!tmp) break;
            LONG bt = InterlockedCompareExchange(&cwt.iters, 0, 0);
            wait_progress(&cwt.iters, bt, 500);
            TerminateThread(tmp, 1);
            CHECK(WaitForSingleObject(tmp, 2000) == WAIT_OBJECT_0);
            CloseHandle(tmp);
            LONG br = InterlockedCompareExchange(&cr0.iters, 0, 0);
            CHECK(wait_progress(&cr0.iters, br, 1000));
        }
        InterlockedExchange(&cr0.stop, 1);
        InterlockedExchange(&cr1.stop, 1);
        InterlockedExchange(&cw0.stop, 1);
        InterlockedExchange(&cw1.stop, 1);
        CHECK(WaitForSingleObject(r0, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(r1, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(w0, 2000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(w1, 2000) == WAIT_OBJECT_0);
        CloseHandle(r0);
        CloseHandle(r1);
        CloseHandle(w0);
        CloseHandle(w1);
    }
    RegCloseKey(hk);
    RegDeleteKeyA(HKEY_CURRENT_USER, ksub);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child_dbg") == 0)
        return run_child_dbg();

    test_user32_msgq_suspend();
    test_gdi_lock_suspend();
    test_msvcrt_lock_suspend();
    test_ntdll_rcu_suspend();
    test_debugapi_ev_lock_suspend();
    test_registry_rwlock_suspend();

    if (g_fails) {
        printf("TEST_H24_FUTEX_A_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H24_FUTEX_A_1440 OK\n");
    return 0;
}
