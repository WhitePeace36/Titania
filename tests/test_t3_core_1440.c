/*
 * Focused regression tests for Tier 3 core review follow-ups (w1440-t3-core):
 *   1. Review #1 (src/seh.cpp & src/seh32.cpp): fiber pending STATUS_STACK_OVERFLOW
 *      return opens the full stack room so a VEH with a >4 KiB stack frame handles
 *      STATUS_STACK_OVERFLOW cleanly on both x64 and i386 (no 0xC0000005).
 *   2. Review #2 (src/debugapi.cpp): when WaitForDebugEvent(NULL) drains a live
 *      event from t->fd into t->attach_q and fails guest probing, dbg_wake(d)
 *      wakes a concurrent NtWaitForDebugEvent waiter on the same debug object.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* ---- 1. Fiber pending STATUS_STACK_OVERFLOW with >4 KiB VEH stack frame ---- */
static __thread jmp_buf g_jb;
static __thread volatile int g_expect_so;
static __thread int g_left_bytes;
static __thread int g_veh_ok;

static inline ULONG_PTR teb_dealloc_stack(void)
{
#ifdef _WIN64
    return (ULONG_PTR)__readgsqword(0x1478);
#else
    return (ULONG_PTR)__readfsdword(0xE0C);
#endif
}

static LONG CALLBACK veh_big_frame(EXCEPTION_POINTERS *ep)
{
    if (!g_expect_so) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_STACK_OVERFLOW) {
        /* Touch >6 KiB on the handler's stack so a closed room below DeallocationStack faults. */
        volatile char pad[6144];
        for (size_t i = 0; i < sizeof pad; i += 512) pad[i] = (char)i;
        g_veh_ok = (pad[0] == 0 && pad[5632] == 0);
        g_expect_so = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void call_va_near_end(void)
{
    ULONG_PTR fp = (ULONG_PTR)__builtin_frame_address(0);
    ULONG_PTR lo = teb_dealloc_stack();
    g_expect_so = 1;
    if (fp > lo + 0x1000 + (ULONG_PTR)g_left_bytes) {
        volatile char *p = (volatile char *)__builtin_alloca(fp - lo - 0x1000 - (ULONG_PTR)g_left_bytes);
        p[0] = 1;
    }
    void *m = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (m) VirtualFree(m, 0, MEM_RELEASE);
    g_expect_so = 0;
}

static void CALLBACK big_veh_fiber(void *home)
{
    g_veh_ok = 0;
    if (setjmp(g_jb) == 0) call_va_near_end();
    g_expect_so = 0;
    SwitchToFiber(home);
}

static DWORD WINAPI fiber_room_thread(void *arg)
{
    (void)arg;
    void *home = ConvertThreadToFiber(NULL);
    CHECK(home != NULL, "ConvertThreadToFiber");
    if (!home) return 1;
    int total = 0, handled = 0;
    for (g_left_bytes = 208; g_left_bytes < 0x1400; g_left_bytes += 64) {
        void *f = CreateFiber(0x40000, big_veh_fiber, home);
        CHECK(f != NULL, "CreateFiber");
        if (!f) break;
        total++;
        SwitchToFiber(f);
        if (g_veh_ok) handled++;
        DeleteFiber(f);
    }
    CHECK(total > 0 && handled > 0, "fiber_veh_room handled=%d of %d", handled, total);
    ConvertFiberToThread();
    return 0;
}

static void test_fiber_veh_room(void)
{
    void *veh = AddVectoredExceptionHandler(1, veh_big_frame);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");
    HANDLE th = CreateThread(NULL, 0x100000, fiber_room_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "fiber_room_thread");
    if (th) CloseHandle(th);
    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ---- 2. Concurrent NtWaitForDebugEvent wakeup after WaitForDebugEvent(NULL) ---- */
typedef LONG (WINAPI *pfn_NtWaitForDebugEvent)(HANDLE, BOOLEAN, PLARGE_INTEGER, void *);
typedef HANDLE (WINAPI *pfn_DbgUiGetThreadDebugObject)(void);

#define EXC_PING 0xE0001440u

struct dbg_wait_ctx {
    pfn_NtWaitForDebugEvent fn;
    HANDLE hdbg;
    LONG st;
    DWORD code;
    DWORD pid, tid;
};

static DWORD WINAPI dbg_waiter_thread(void *arg)
{
    struct dbg_wait_ctx *c = (struct dbg_wait_ctx *)arg;
    BYTE state[256];
    memset(state, 0, sizeof state);
    LARGE_INTEGER to;
    to.QuadPart = -15000000LL; /* 1.5 s */
    c->st = c->fn(c->hdbg, FALSE, &to, state);
    c->code = *(DWORD *)state; /* NewState */
    if (sizeof(void *) == 8) {
        c->pid = (DWORD)*(ULONG_PTR *)(state + 8);
        c->tid = (DWORD)*(ULONG_PTR *)(state + 16);
    } else {
        c->pid = *(DWORD *)(state + 4);
        c->tid = *(DWORD *)(state + 8);
    }
    return 0;
}

static void test_dbg_concurrent_waiter(const char *self_exe)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtWaitForDebugEvent pNtWait = (pfn_NtWaitForDebugEvent)(void *)GetProcAddress(nt, "NtWaitForDebugEvent");
    pfn_DbgUiGetThreadDebugObject pGetDbg = (pfn_DbgUiGetThreadDebugObject)(void *)GetProcAddress(nt, "DbgUiGetThreadDebugObject");
    CHECK(pNtWait && pGetDbg, "ntdll debug exports");
    if (!pNtWait || !pGetDbg) return;

    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\tt_t3_dbg_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ping_ev = CreateEventA(NULL, FALSE, FALSE, ev_name);
    CHECK(ping_ev != NULL, "CreateEvent");

    char cmd[MAX_PATH + 96];
    snprintf(cmd, sizeof cmd, "\"%s\" child_ping %s", self_exe, ev_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess debuggee gle=%lu", (unsigned long)GetLastError());
    if (!ok) { CloseHandle(ping_ev); return; }

    /* Drain initial startup events until the initial breakpoint */
    DEBUG_EVENT ev;
    int got_init_bp = 0;
    for (int i = 0; i < 200; i++) {
        memset(&ev, 0, sizeof ev);
        if (!WaitForDebugEvent(&ev, 2000)) break;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
            CloseHandle(ev.u.CreateProcessInfo.hFile);
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
            CloseHandle(ev.u.LoadDll.hFile);
        int is_bp = (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                     (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT ||
                      ev.u.Exception.ExceptionRecord.ExceptionCode == 0x4000001Fu));
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        if (is_bp) { got_init_bp = 1; break; }
    }
    CHECK(got_init_bp, "reached initial debuggee breakpoint");

    HANDLE hdbg = pGetDbg();
    CHECK(hdbg != NULL, "DbgUiGetThreadDebugObject");
    if (got_init_bp && hdbg) {
        int woke_ok = 0, null_failed = 0;
        for (int r = 0; r < 6; r++) {
            struct dbg_wait_ctx wc = { pNtWait, hdbg, -1, 0, 0, 0 };
            HANDLE wt = CreateThread(NULL, 0, dbg_waiter_thread, &wc, 0, NULL);
            CHECK(wt != NULL, "CreateThread waiter");
            Sleep(20); /* let waiter enter poll() on t->fd + d->wake_fd */
            SetEvent(ping_ev);
            /* Race a failing WaitForDebugEvent(NULL) against the sleeping waiter */
            SetLastError(0);
            BOOL b = WaitForDebugEvent(NULL, 150);
            if (!b && GetLastError() == ERROR_NOACCESS) null_failed++;
            DWORD w = WaitForSingleObject(wt, 2000);
            CloseHandle(wt);
            CHECK(w == WAIT_OBJECT_0 && wc.st == 0,
                  "round %d waiter woke st=0x%lx (w=%lu)", r, (unsigned long)wc.st, (unsigned long)w);
            if (w == WAIT_OBJECT_0 && wc.st == 0) {
                woke_ok++;
                ContinueDebugEvent(wc.pid, wc.tid, DBG_CONTINUE);
            }
        }
        CHECK(woke_ok == 6, "all 6 concurrent waiters woke (%d/6, null_failed=%d)", woke_ok, null_failed);
    }

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ping_ev);
}

static LONG CALLBACK child_ignore_ping(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_PING) return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child_ping")) {
        AddVectoredExceptionHandler(1, child_ignore_ping);
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (!ev) return 2;
        for (int i = 0; i < 6; i++) {
            if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) break;
            RaiseException(EXC_PING, 0, 0, NULL);
        }
        CloseHandle(ev);
        return 0;
    }

    test_fiber_veh_room();
    test_dbg_concurrent_waiter(argv[0]);

    if (fails) {
        printf("TEST_T3_CORE_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_T3_CORE_1440 OK\n");
    return 0;
}
