/*
 * sweep197_oracle.c - suite "q1440left": question 217, what a thread leaves behind.
 *   pool     a pool worker that ends (ExitThread, TerminateThread) inside a callback or while idle: what runs afterwards, what returns
 *   waits    the thread that runs WT_EXECUTEINWAITTHREAD callbacks ends: do other waits still fire
 *   mm       the multimedia timer thread ends in a callback
 *   state    a callback leaves its worker changed in one way: what the next callback sees, or how the process ends
 *   back     a callback changes MXCSR and the x87 control word: what the callback finds and what its caller sees afterwards
 *   hook     the thread of a low-level hook ends in the hook: how long the next keybd_event takes
 *   ended    ClipCursor, LockWindowUpdate and others after the end of the thread that called them
 *   buffer   write watch and guard pages as buffers of system calls
 *   nowait   waiting for keys, tokens, directories and links that have SYNCHRONIZE (lines of ac_nt_parity_526.c)
 * Every case of the first four groups is a process of its own, this program with "role". Frame and output: see q1440.h.
 */
#define Q_PART
#include "sweep191_oracle.c"
#include <winsock2.h>
#include <mmsystem.h>
#include <float.h>
#include <intrin.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")

#define P_(...) ((void)printf(__VA_ARGS__), (void)fflush(stdout))
#ifdef _MSC_VER
#define FXSR
#else
#define FXSR __attribute__((target("fxsr")))
#endif
static FXSR unsigned mx(void) { BYTE b[544], *p = (BYTE *)(((ULONG_PTR)b + 15) & ~(ULONG_PTR)15); _fxsave(p); return *(unsigned *)(p + 24); }
static FXSR unsigned cw(void) { BYTE b[544], *p = (BYTE *)(((ULONG_PTR)b + 15) & ~(ULONG_PTR)15); _fxsave(p); return *(WORD *)p; }
static FXSR void set_fp(int m, unsigned v, int c, unsigned w) { BYTE b[544], *p = (BYTE *)(((ULONG_PTR)b + 15) & ~(ULONG_PTR)15); _fxsave(p); if (m) *(unsigned *)(p + 24) = v; if (c) *(WORD *)p = (WORD)w; _fxrstor(p); }
static HANDLE g_ev, g_thr; static volatile LONG g_ran, g_way; static DWORD g_tid;
static DWORD WINAPI th_sleep(void *a) { Sleep((DWORD)(ULONG_PTR)a); return 0; }
/* the first exceptions of the process with their thread, printed as they come */
static LONG CALLBACK show_exc(EXCEPTION_POINTERS *e) { static volatile LONG n; if (InterlockedIncrement(&n) < 4 && e->ExceptionRecord->ExceptionCode != 0x40010006) { DWORD i; P_("raised=%08lX%s", (unsigned long)e->ExceptionRecord->ExceptionCode, GetCurrentThreadId() == g_tid ? "(worker)" : ""); for (i = 0; i < e->ExceptionRecord->NumberParameters && i < 4; i++) P_(",%s", e->ExceptionRecord->ExceptionInformation[i] < 0x10000 ? "small" : "pointer"); P_(" "); } return EXCEPTION_CONTINUE_SEARCH; }
static HANDLE own_thread(void) { HANDLE h = NULL; DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS); return h; }
static void die(void) { g_tid = GetCurrentThreadId(); g_thr = own_thread(); InterlockedIncrement(&g_ran); if (g_way == 0) ExitThread(7); else if (g_way == 1) TerminateThread(GetCurrentThread(), 7); else if (g_way == 2) { SetEvent(g_ev); Sleep(20000); } else SetEvent(g_ev); }
static void die_from_outside(void)      /* ways 2 to 6 end the thread from the main thread */
{
    static const char *const n[] = { "", "", "TerminateThread", "TerminateThread_idle", "QueueUserAPC", "QueueUserAPC2_special" }; BOOL (WINAPI *q2)(PAPCFUNC, HANDLE, ULONG_PTR, int) = GET(GetModuleHandleW(L"kernelbase.dll"), "QueueUserAPC2"); int r = -1;
    if (g_way < 2) return; WaitForSingleObject(g_ev, 1000); Sleep(100); if (g_way < 4) r = TerminateThread(g_thr, 7); else if (g_way == 4) r = !!QueueUserAPC((PAPCFUNC)(void *)ExitThread, g_thr, 7); else if (q2) r = q2((PAPCFUNC)(void *)ExitThread, g_thr, 7, 1); P_("%s=%d ", n[g_way], r);
}
static void ended(void) { DWORD x = 0, r = WaitForSingleObject(g_thr, 500); GetExitCodeThread(g_thr, &x); if (r) P_("the thread lives on "); else P_("thread ended with %lX ", (unsigned long)x); }
static int fired(const char *what, DWORD ms) { DWORD t = GetTickCount(), r = WaitForSingleObject(g_ev, ms), d = GetTickCount() - t; P_("%s=%s ", what, r ? "never" : d < 60 ? "runs" : d < 400 ? "runs_late" : "runs_after_0.4_s_or_more"); return !r; }
static void returns(const char *what, LPTHREAD_START_ROUTINE f, void *a) { HANDLE h = CreateThread(NULL, 0, f, a, 0, NULL); DWORD r = WaitForSingleObject(h, 500); P_("%s=%s ", what, r ? "hangs" : "returns"); }

/* ==== 217, 1: pool workers ==== */
static VOID CALLBACK w_die(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; die(); }
static VOID CALLBACK w_ok(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; SetEvent(g_ev); }
static VOID CALLBACK t_die(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER w) { (void)i; (void)c; (void)w; die(); }
static VOID CALLBACK a_die(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; die(); }
static DWORD WINAPI q_die(void *a) { (void)a; die(); return 0; }
static DWORD WINAPI q_ok(void *a) { (void)a; SetEvent(g_ev); return 0; }
static DWORD WINAPI f_waitwork(void *a) { WaitForThreadpoolWorkCallbacks((PTP_WORK)a, FALSE); return 0; }
static DWORD WINAPI f_waittimer(void *a) { WaitForThreadpoolTimerCallbacks((PTP_TIMER)a, FALSE); return 0; }
static DWORD WINAPI f_waitwait(void *a) { WaitForThreadpoolWaitCallbacks((PTP_WAIT)a, FALSE); return 0; }
static DWORD WINAPI f_group(void *a) { CloseThreadpoolCleanupGroupMembers((PTP_CLEANUP_GROUP)a, FALSE, NULL); return 0; }
static DWORD WINAPI f_pool(void *a) { CloseThreadpool((PTP_POOL)a); return 0; }
static DWORD WINAPI f_unreg(void *a) { UnregisterWaitEx((HANDLE)a, INVALID_HANDLE_VALUE); return 0; }
static DWORD WINAPI f_deltimer(void *a) { DeleteTimerQueueTimer(NULL, (HANDLE)a, INVALID_HANDLE_VALUE); return 0; }
static int role_pool(int kind, int max)
{
    TP_CALLBACK_ENVIRON e; PTP_POOL p = NULL; PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup(); PTP_WORK a = NULL, b; PTP_TIMER t = NULL; PTP_WAIT w = NULL; HANDLE sg = CreateEventW(NULL, FALSE, TRUE, NULL); FILETIME now = { 0, 0 }; int i;
    InitializeThreadpoolEnvironment(&e); SetThreadpoolCallbackCleanupGroup(&e, cg, NULL); if (max) { p = CreateThreadpool(NULL); SetThreadpoolThreadMaximum(p, (DWORD)max); SetThreadpoolCallbackPool(&e, p); }
    b = CreateThreadpoolWork(w_ok, NULL, &e); if (kind == 0) { a = CreateThreadpoolWork(w_die, NULL, &e); SubmitThreadpoolWork(a); } else if (kind == 1) { t = CreateThreadpoolTimer(t_die, NULL, &e); SetThreadpoolTimer(t, &now, 0, 0); } else if (kind == 2) { w = CreateThreadpoolWait(a_die, NULL, &e); SetThreadpoolWait(w, sg, NULL); } else QueueUserWorkItem(q_die, NULL, 0);
    for (i = 0; i < 100 && !g_ran; i++) Sleep(10); die_from_outside(); Sleep(100); if (g_thr) ended(); else P_("the callback did not run ");
    ResetEvent(g_ev); SubmitThreadpoolWork(b); if (!fired("next_item", 1500)) { SubmitThreadpoolWork(b); fired("submitted_again", 400); } SubmitThreadpoolWork(b); fired("one_more", 400); QueueUserWorkItem(q_ok, NULL, 0); fired("QueueUserWorkItem", 400);
    if (a) returns("WaitForThreadpoolWorkCallbacks", f_waitwork, a); if (t) returns("WaitForThreadpoolTimerCallbacks", f_waittimer, t); if (w) returns("WaitForThreadpoolWaitCallbacks", f_waitwait, w); returns("CloseThreadpoolCleanupGroupMembers", f_group, cg); if (p) returns("CloseThreadpool", f_pool, p); return 11;
}
/* ==== 217, 2: the thread of the registered waits ==== */
static VOID CALLBACK r_die(void *c, BOOLEAN t) { (void)c; (void)t; die(); }
static VOID CALLBACK r_ok(void *c, BOOLEAN t) { if (c) P_("[%s_thread%s] ", g_tid == GetCurrentThreadId() ? "the_same" : "another", t ? ",timeout" : ""); SetEvent(g_ev); }
static VOID CALLBACK a_ok(PTP_CALLBACK_INSTANCE i, void *c, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)c; (void)w; (void)r; SetEvent(g_ev); }
static int role_waits(ULONG fl)
{
    HANDLE e[5], w1 = NULL, w2 = NULL, w3 = NULL, w4 = NULL; PTP_WAIT pw = CreateThreadpoolWait(a_ok, NULL, NULL); HANDLE se = CreateEventW(NULL, TRUE, TRUE, NULL); int i; for (i = 0; i < 5; i++) e[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
    RegisterWaitForSingleObject(&w2, e[1], r_ok, NULL, INFINITE, WT_EXECUTEDEFAULT); RegisterWaitForSingleObject(&w3, e[2], r_ok, (void *)1, INFINITE, WT_EXECUTEINWAITTHREAD); RegisterWaitForSingleObject(&w1, e[0], r_die, NULL, INFINITE, fl | WT_EXECUTEONLYONCE); Sleep(50); SetEvent(e[0]);
    for (i = 0; i < 100 && !g_ran; i++) Sleep(10); die_from_outside(); Sleep(100); if (g_thr) ended(); else P_("the callback did not run "); ResetEvent(g_ev);
    SetEvent(e[1]); fired("another_wait", 500); SetEvent(e[2]); fired("another_wait_in_the_wait_thread", 500); RegisterWaitForSingleObject(&w4, e[3], r_ok, NULL, INFINITE, WT_EXECUTEDEFAULT); SetEvent(e[3]); fired("a_new_wait", 500); RegisterWaitForSingleObject(&w4, e[4], r_ok, (void *)1, INFINITE, WT_EXECUTEINWAITTHREAD); SetEvent(e[4]); fired("a_new_wait_in_the_wait_thread", 500);
    SetThreadpoolWait(pw, se, NULL); fired("SetThreadpoolWait", 500); returns("UnregisterWaitEx_of_the_ended", f_unreg, w1); returns("UnregisterWaitEx_of_another", f_unreg, w2); return 11;
}
static int role_timerq(ULONG fl)
{
    HANDLE t1 = NULL, t2 = NULL, t3 = NULL; int i; CreateTimerQueueTimer(&t2, NULL, r_ok, NULL, 400, 0, fl); CreateTimerQueueTimer(&t1, NULL, r_die, NULL, 10, 0, fl); for (i = 0; i < 100 && !g_ran; i++) Sleep(10); die_from_outside(); Sleep(50); if (g_thr) ended(); else P_("the callback did not run "); ResetEvent(g_ev);
    WaitForSingleObject(g_ev, 1200) ? P_("another_timer=never ") : P_("another_timer=runs "); CreateTimerQueueTimer(&t3, NULL, r_ok, NULL, 10, 0, fl); fired("a_new_timer", 500); returns("DeleteTimerQueueTimer_of_the_ended", f_deltimer, t1); returns("DeleteTimerQueueTimer_of_another", f_deltimer, t2); return 11;
}
/* ==== 217, 3: multimedia timers ==== */
static void CALLBACK mm_die(UINT i, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)i; (void)m; (void)u; (void)a; (void)b; if (!g_ran) die(); }
static void CALLBACK mm_ok(UINT i, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)i; (void)m; (void)u; (void)a; (void)b; SetEvent(g_ev); }
static volatile LONG g_per; static void CALLBACK mm_count(UINT i, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)i; (void)m; (void)u; (void)a; (void)b; g_per++; }
static volatile LONG g_kill = -1; static DWORD WINAPI f_kill(void *a) { g_kill = (LONG)timeKillEvent((UINT)(ULONG_PTR)a); return 0; }
static int role_mm(int sync, int periodic)
{
    UINT f = sync ? TIME_KILL_SYNCHRONOUS : 0, per = timeSetEvent(20, 0, mm_count, 0, TIME_PERIODIC | f), id = timeSetEvent(5, 0, mm_die, 0, (periodic ? TIME_PERIODIC : TIME_ONESHOT) | f), id2; int i; LONG n; for (i = 0; i < 100 && !g_ran; i++) Sleep(10); die_from_outside(); Sleep(100); if (g_thr) ended(); else P_("the callback did not run "); ResetEvent(g_ev);
    n = g_per; Sleep(300); P_("periodic_timer=%s ", g_per > n + 3 ? "goes_on" : "stopped"); id2 = timeSetEvent(5, 0, mm_ok, 0, TIME_ONESHOT | f); P_("timeSetEvent=%s ", id2 ? "id" : "0"); fired("a_new_timer", 500); returns("timeKillEvent_of_the_ended", f_kill, (void *)(ULONG_PTR)id); P_("(%ld) ", g_kill); g_kill = -1; returns("timeKillEvent_of_the_periodic", f_kill, (void *)(ULONG_PTR)per); P_("(%ld) ", g_kill);
    timeSetEvent(5, 0, mm_ok, 0, TIME_ONESHOT); fired("after_the_kills", 500); return 11;
}

/* ==== 217, 4: what a callback leaves on its worker ==== */
static const char *const s_n[] = { "nothing", "mxcsr", "x87", "priority_highest", "priority_lowest", "priority_background_begin", "affinity", "ideal_processor", "priority_boost_off", "error_mode", "impersonation", "fiber", "ui_language", "locale", "transaction", "loader_lock", "critical_section", "CoInitialize_STA", "CoInitialize_MTA", "memory_priority", "tls_value", "dpi_context", "description", "last_error", "guard_free_stack", "pending_apc", "window", "mutex_owned" };
static DWORD g_tls; static CRITICAL_SECTION g_cs; static HANDLE g_mu; static BOOL (WINAPI *p_setdpi)(HANDLE); static HANDLE (WINAPI *p_getdpi)(void); static HRESULT (WINAPI *p_gettype)(int *, int *);
static HRESULT (WINAPI *p_getdesc)(HANDLE, WCHAR **), (WINAPI *p_setdesc)(HANDLE, const WCHAR *);
static void see(const char *w)
{
    GROUP_AFFINITY ga; PROCESSOR_NUMBER pn; BOOL bo = 0; HANDLE tk = NULL; MEMORY_PRIORITY_INFORMATION mp = { 0 }; WCHAR lang[60] = L"", *ds = NULL; ULONG n = 0, cb = 60; int at = -1, aq = -1; DWORD le = GetLastError(); DWORD_PTR pa = 0, sa = 0; void *tr = NULL; void *(WINAPI *cur)(void) = GET(GetModuleHandleW(L"ntdll.dll"), "RtlGetCurrentTransaction"); memset(&ga, 0, sizeof ga);
    memset(&pn, 0, sizeof pn); GetThreadGroupAffinity(GetCurrentThread(), &ga); GetProcessAffinityMask(GetCurrentProcess(), &pa, &sa); GetThreadIdealProcessorEx(GetCurrentThread(), &pn); GetThreadPriorityBoost(GetCurrentThread(), &bo); OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tk); GetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &mp, sizeof mp); GetThreadPreferredUILanguages(MUI_THREAD_LANGUAGES | MUI_LANGUAGE_NAME, &n, lang, &cb); if (p_getdesc) p_getdesc(GetCurrentThread(), &ds); if (cur) tr = cur(); if (p_gettype) p_gettype(&at, &aq);
    P_("%s: %smxcsr=%04X x87=%04X priority=%d affinity=%s boost_off=%d error_mode=%lX token=%d fiber=%d languages=%lu lcid=%lX transaction=%d apartment=%d memory_priority=%lu tls=%d dpi=%d description=%d last_error=%lX; ", w, g_tid ? GetCurrentThreadId() == g_tid ? "same_thread " : "ANOTHER_THREAD " : "", mx() & 0xFFC0, cw(), GetThreadPriority(GetCurrentThread()), ga.Mask == pa ? "all" : ga.Mask == 1 ? "1" : "other", bo, (unsigned long)GetThreadErrorMode(), !!tk, IsThreadAFiber(), (unsigned long)n, (unsigned long)GetThreadLocale(), !!tr && tr != INVALID_HANDLE_VALUE, at, (unsigned long)mp.MemoryPriority, !!TlsGetValue(g_tls), p_getdpi ? (int)(ULONG_PTR)p_getdpi() & 0xFF : 0, ds && ds[0], (unsigned long)le); if (tk) CloseHandle(tk);
}
static VOID CALLBACK apc_say(ULONG_PTR a) { (void)a; P_("(apc runs) "); }
static void change(int k)
{
    WCHAR l[8] = L"de-DE\0"; ULONG n = 1; HANDLE t; LONG (WINAPI *lk)(ULONG, ULONG *, ULONG_PTR *) = GET(GetModuleHandleW(L"ntdll.dll"), "LdrLockLoaderLock"); BOOL (WINAPI *st)(HANDLE) = GET(GetModuleHandleW(L"ntdll.dll"), "RtlSetCurrentTransaction"); ULONG d; ULONG_PTR ck; MEMORY_PRIORITY_INFORMATION mp = { MEMORY_PRIORITY_VERY_LOW }; ULONG g = 0x8000; HANDLE (WINAPI *ct)(void *, void *, DWORD, DWORD, DWORD, DWORD, WCHAR *) = GET(LoadLibraryW(L"ktmw32.dll"), "CreateTransaction");
    if (k == 1) set_fp(1, 0xFFC0 | 0x1F80, 0, 0); if (k == 2) set_fp(0, 0, 1, 0x0C7F); if (k == 3) SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST); if (k == 4) SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST); if (k == 5) SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN); if (k == 6) SetThreadAffinityMask(GetCurrentThread(), 1); if (k == 7) SetThreadIdealProcessor(GetCurrentThread(), 1); if (k == 8) SetThreadPriorityBoost(GetCurrentThread(), TRUE); if (k == 9) SetThreadErrorMode(3, NULL);
    if (k == 10) ImpersonateSelf(SecurityImpersonation); if (k == 11) ConvertThreadToFiber(NULL); if (k == 12) SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, l, &n); if (k == 13) SetThreadLocale(0x407); if (k == 14 && ct && st) { t = ct(NULL, NULL, 0, 0, 0, 0, NULL); P_("(set=%d) ", st(t)); } if (k == 15 && lk) lk(0, &d, &ck); if (k == 16) EnterCriticalSection(&g_cs); if (k == 17) CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); if (k == 18) CoInitializeEx(NULL, COINIT_MULTITHREADED); if (k == 19) SetThreadInformation(GetCurrentThread(), ThreadMemoryPriority, &mp, sizeof mp);
    if (k == 20) TlsSetValue(g_tls, (void *)1); if (k == 21 && p_setdpi) p_setdpi((HANDLE)(LONG_PTR)-4); if (k == 22 && p_setdesc) p_setdesc(GetCurrentThread(), L"q1440"); if (k == 24) SetThreadStackGuarantee(&g); if (k == 25) QueueUserAPC(apc_say, GetCurrentThread(), 0); if (k == 26) CreateWindowExW(0, L"static", L"x", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL); if (k == 27) WaitForSingleObject(g_mu, 0); if (k == 23) SetLastError(0x1234);
}
static int g_k; static VOID CALLBACK w_chg(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)w; if (c) { see("first"); g_tid = GetCurrentThreadId(); g_thr = own_thread(); change(g_k); P_("[returns] "); } else see("next"); SetEvent(g_ev); }
static VOID CALLBACK s_chg(PTP_CALLBACK_INSTANCE i, void *c) { w_chg(i, c, NULL); }
static VOID CALLBACK t_chg(PTP_CALLBACK_INSTANCE i, void *c, PTP_TIMER t) { (void)t; w_chg(i, c, NULL); }
static DWORD WINAPI q_chg(void *c) { w_chg(NULL, c, NULL); return 0; }
static VOID CALLBACK r_chg(void *c, BOOLEAN t) { (void)t; w_chg(NULL, c, NULL); }
static int role_state(int k, int kind)
{
    TP_CALLBACK_ENVIRON e; PTP_POOL p = CreateThreadpool(NULL); int i; PTP_WORK a, b; FILETIME now = { 0, 0 }; HMODULE u = LoadLibraryW(L"user32.dll"), kb = GetModuleHandleW(L"kernelbase.dll"), o = LoadLibraryW(L"ole32.dll"); InitializeThreadpoolEnvironment(&e); SetThreadpoolThreadMaximum(p, 1); SetThreadpoolCallbackPool(&e, p); g_k = k; g_tls = TlsAlloc(); InitializeCriticalSection(&g_cs); g_mu = CreateMutexW(NULL, FALSE, NULL);
    p_setdpi = GET(u, "SetThreadDpiAwarenessContext"); p_getdpi = GET(u, "GetThreadDpiAwarenessContext"); p_gettype = GET(o, "CoGetApartmentType"); p_getdesc = GET(kb, "GetThreadDescription"); p_setdesc = GET(kb, "SetThreadDescription"); a = CreateThreadpoolWork(w_chg, (void *)1, &e); b = CreateThreadpoolWork(w_chg, NULL, &e);
    for (i = 0; i < 2; i++) {
        void *c = (void *)(ULONG_PTR)!i; HANDLE w, sg; if (kind == 0) SubmitThreadpoolWork(i ? b : a); else if (kind == 1) TrySubmitThreadpoolCallback(s_chg, c, &e); else if (kind == 2) SetThreadpoolTimer(CreateThreadpoolTimer(t_chg, c, &e), &now, 0, 0); else if (kind == 3) QueueUserWorkItem(q_chg, c, 0); else if (kind == 4) QueueUserWorkItem(q_chg, c, WT_EXECUTEINPERSISTENTTHREAD); else { sg = CreateEventW(NULL, TRUE, TRUE, NULL); RegisterWaitForSingleObject(&w, sg, r_chg, c, INFINITE, WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE); }
        if (WaitForSingleObject(g_ev, 1500)) P_("%s never ran ", i ? "next" : "first"); Sleep(100);
    }
    if (k == 15) { HANDLE h = CreateThread(NULL, 0, th_sleep, 0, 0, NULL); P_("a new thread %s; ", WaitForSingleObject(h, 700) ? "cannot run" : "runs"); } if (k == 16) P_("critical section %s; ", TryEnterCriticalSection(&g_cs) ? "free" : "taken"); if (k == 27) P_("mutex: wait=%lX; ", (unsigned long)WaitForSingleObject(g_mu, 0)); return 11;
}
static int role_main(void)
{
    int n; WCHAR **v = CommandLineToArgvW(GetCommandLineW(), &n); const WCHAR *w = v[2]; int a = _wtoi(v[3]), b = _wtoi(v[4]); g_way = _wtoi(v[5]); g_ev = CreateEventW(NULL, FALSE, FALSE, NULL); setvbuf(stdout, NULL, _IONBF, 0); AddVectoredExceptionHandler(1, show_exc); SetErrorMode(3);
    if (!wcscmp(w, L"pool")) a = role_pool(a, b); else if (!wcscmp(w, L"waits")) a = role_waits((ULONG)a); else if (!wcscmp(w, L"timerq")) a = role_timerq((ULONG)a); else if (!wcscmp(w, L"mm")) a = role_mm(a, b); else a = role_state(a, b); P_("end"); TerminateProcess(GetCurrentProcess(), (UINT)a); return 0;
}
static void run_role(const WCHAR *w, int a, int b, int way) { static char out[4000]; WCHAR me[MAX_PATH], q[600]; DWORD c; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(q, 600, L"\"%ls\" role %ls %d %d %d", me, w, a, b, way); c = run_tool(q, out, 2600); g_ret = c; g_exc = 0; ROWST("%s", c == 0xFFFD ? strcat(out, " (still running after 8 s)") : out); }
static const char *const wayn[] = { "ExitThread", "TerminateThread_itself", "TerminateThread_from_outside", "idle.TerminateThread", "idle.QueueUserAPC", "idle.QueueUserAPC2_special" };
static void grp_pool(int arg)     /* 0 the default pool, 1 private pools */
{
    static const char *const kn[] = { "work", "timer", "wait", "QueueUserWorkItem" }, *const mn[] = { "default_pool", "maximum_1", "maximum_2" }; int k, m, w;
    for (m = arg ? 1 : 0; m < (arg ? 3 : 1); m++) for (k = 0; k < 4; k++) for (w = 0; w < 6; w++) { if ((k == 3 && m) || (k && k < 3 && (m == 2 || w > 2))) continue; if (CASE("%s.%s.%s", mn[m], kn[k], wayn[w])) run_role(L"pool", k, m, w); }
}
static void grp_waits(int arg)
{
    int w, f; (void)arg; for (f = 0; f < 2; f++) for (w = 0; w < (f ? 3 : 6); w++) if (CASE("RegisterWaitForSingleObject.%s.%s", f ? "DEFAULT" : "INWAITTHREAD", wayn[w])) run_role(L"waits", f ? 0 : WT_EXECUTEINWAITTHREAD, 0, w);
    for (f = 0; f < 2; f++) for (w = 0; w < (f ? 2 : 6); w++) if (CASE("CreateTimerQueueTimer.%s.%s", f ? "DEFAULT" : "INTIMERTHREAD", wayn[w])) run_role(L"timerq", f ? 0 : WT_EXECUTEINTIMERTHREAD, 0, w);
}
static void grp_mm(int arg) { int s, p, w; (void)arg; for (s = 0; s < 2; s++) for (p = 0; p < 2; p++) for (w = 0; w < (p ? 2 : 4); w++) if (CASE("timeSetEvent.%s%s.%s", p ? "periodic" : "oneshot", s ? ".KILL_SYNCHRONOUS" : "", wayn[w])) run_role(L"mm", s, p, w); }
static void grp_state(int arg)
{
    static const char *const kn[] = { "work", "simple", "timer", "QueueUserWorkItem", "persistent", "registered_wait_in_the_wait_thread" }; int k, s, a = arg / 10, b = arg % 10;
    for (k = a; k < b; k++) for (s = 0; s < (int)(sizeof s_n / sizeof *s_n); s++) if (CASE("%s.%s", kn[k], s_n[s])) run_role(L"state", s, k, 0);
}

/* ==== 217, 6: floating point words over a callback ==== */
static unsigned g_in_m, g_in_c; static int g_cb;
static void fp_cb(void) { if (g_cb) return; g_cb = 1; g_in_m = mx(); g_in_c = cw(); set_fp(1, 0xFFC0 | 0x1F80, 1, 0x0C7F); }
static LRESULT CALLBACK fp_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_USER + 7 || (m == WM_WINDOWPOSCHANGING && l) || m == WM_NCCREATE) fp_cb(); return DefWindowProcW(h, m, w, l); }
static BOOL CALLBACK fp_enum(HWND h, LPARAM l) { (void)h; (void)l; fp_cb(); return FALSE; }
static int __cdecl fp_cmp(const void *a, const void *b) { (void)a; (void)b; fp_cb(); return 0; }
static VOID CALLBACK fp_apc(ULONG_PTR a) { (void)a; fp_cb(); }
static VOID CALLBACK fp_timer(HWND h, UINT m, UINT_PTR i, DWORD t) { (void)h; (void)m; (void)i; (void)t; fp_cb(); }
static LRESULT CALLBACK fp_hook(int c, WPARAM w, LPARAM l) { fp_cb(); return CallNextHookEx(NULL, c, w, l); }
static VOID CALLBACK fp_dda(int x, int y, LPARAM l) { (void)x; (void)y; (void)l; fp_cb(); }
static BOOL CALLBACK fp_mon(HMONITOR m, HDC d, RECT *r, LPARAM l) { (void)m; (void)d; (void)r; (void)l; fp_cb(); return FALSE; }
static int CALLBACK fp_font(const LOGFONTW *f, const TEXTMETRICW *t, DWORD y, LPARAM l) { (void)f; (void)t; (void)y; (void)l; fp_cb(); return 0; }
static BOOL CALLBACK fp_once(INIT_ONCE *o, void *p, void **c) { (void)o; (void)p; (void)c; fp_cb(); return TRUE; }
static BOOL CALLBACK fp_loc(WCHAR *n, DWORD f, LPARAM l) { (void)n; (void)f; (void)l; fp_cb(); return FALSE; }
static BOOL CALLBACK fp_res(HMODULE m, const WCHAR *t, LONG_PTR l) { (void)m; (void)t; (void)l; fp_cb(); return FALSE; }
static LONG CALLBACK fp_veh(EXCEPTION_POINTERS *e) { if (e->ExceptionRecord->ExceptionCode != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH; fp_cb(); return EXCEPTION_CONTINUE_EXECUTION; }
static void *g_main; static VOID CALLBACK fp_fiber(void *a) { (void)a; fp_cb(); SwitchToFiber(g_main); }
static DWORD WINAPI fp_thread(void *a) { (void)a; fp_cb(); return 0; }
static VOID CALLBACK fp_work(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; fp_cb(); SetEvent(g_ev); }
static void grp_back(int arg)
{
    static const char *const n[] = { "SendMessageW", "DispatchMessageW", "SetWindowPos", "CreateWindowExW", "CallWindowProcW", "SendMessage_from_another_thread", "EnumThreadWindows", "EnumWindows", "EnumDisplayMonitors", "msvcrt_qsort", "ucrtbase_qsort", "APC_in_SleepEx", "APC_in_WaitForSingleObjectEx", "SetTimer_TIMERPROC", "WH_CALLWNDPROC_hook", "LineDDA", "EnumFontFamiliesExW", "InitOnceExecuteOnce", "EnumSystemLocalesEx", "EnumResourceTypesW", "vectored_handler", "SwitchToFiber", "SwitchToFiber.FLOAT_SWITCH", "CreateThread", "pool_callback", "CreateProcess_none" };
    int i, v; HWND w; WNDCLASSW wc; HMODULE m1 = LoadLibraryW(L"msvcrt.dll"), m2 = LoadLibraryW(L"ucrtbase.dll"); PF(void, (__cdecl *qs))(void *, size_t, size_t, int (__cdecl *)(const void *, const void *)); (void)arg; memset(&wc, 0, sizeof wc); wc.lpfnWndProc = fp_proc; wc.lpszClassName = L"q1440fp"; RegisterClassW(&wc); g_cb = 1; w = CreateWindowExW(0, L"q1440fp", L"x", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL); if (!g_ev) g_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (v = 0; v < 2; v++) for (i = 0; i < 25; i++) {
        int two[4] = { 4, 3, 2, 1 }; MSG m; HHOOK hk; HANDLE t; LOGFONTW lf; void *vh; unsigned am, ac; INIT_ONCE once = INIT_ONCE_STATIC_INIT; const unsigned bm = v ? 0x9FC0 : 0x1F80, bc = v ? 0x007F : 0x027F; if (!CASE("%s.%s", n[i], v ? "caller_changed_too" : "caller_normal")) continue; g_cb = 0; g_in_m = g_in_c = 0; memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET;
        g_err = SEED; g_exc = 0; set_fp(1, bm, 1, bc);
        switch (i) {
        case 0: SendMessageW(w, WM_USER + 7, 0, 0); break; case 1: PostMessageW(w, WM_USER + 7, 0, 0); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); break; case 2: SetWindowPos(w, NULL, 1, 1, 60, 60, SWP_NOZORDER | SWP_NOACTIVATE); break; case 3: DestroyWindow(CreateWindowExW(0, L"q1440fp", L"y", 0, 0, 0, 9, 9, HWND_MESSAGE, NULL, NULL, NULL)); break; case 4: CallWindowProcW(fp_proc, w, WM_USER + 7, 0, 0); break;
        case 5: { DWORD_PTR r; t = CreateThread(NULL, 0, th_sleep, (void *)(ULONG_PTR)1, 0, NULL); (void)t; SendNotifyMessageW(w, WM_USER + 7, 0, 0); SendMessageTimeoutW(w, WM_NULL, 0, 0, 0, 100, &r); break; }
        case 6: EnumThreadWindows(GetCurrentThreadId(), fp_enum, 0); break; case 7: EnumWindows(fp_enum, 0); break; case 8: EnumDisplayMonitors(NULL, NULL, fp_mon, 0); break; case 9: qs = GET(m1, "qsort"); if (qs) qs(two, 4, 4, fp_cmp); break; case 10: qs = GET(m2, "qsort"); if (qs) qs(two, 4, 4, fp_cmp); break; case 11: QueueUserAPC(fp_apc, GetCurrentThread(), 0); SleepEx(0, TRUE); break; case 12: QueueUserAPC(fp_apc, GetCurrentThread(), 0); WaitForSingleObjectEx(g_ev, 50, TRUE); break;
        case 13: SetTimer(w, 5, 10, fp_timer); while (!g_cb && GetMessageW(&m, NULL, 0, 0)) DispatchMessageW(&m); break; case 14: hk = SetWindowsHookExW(WH_CALLWNDPROC, fp_hook, NULL, GetCurrentThreadId()); SendMessageW(w, WM_NULL, 0, 0); UnhookWindowsHookEx(hk); break; case 15: LineDDA(0, 0, 3, 3, fp_dda, 0); break; case 16: { HDC d = GetDC(NULL); EnumFontFamiliesExW(d, &lf, fp_font, 0, 0); ReleaseDC(NULL, d); break; } case 17: InitOnceExecuteOnce(&once, fp_once, NULL, NULL); break; case 18: EnumSystemLocalesEx(fp_loc, LOCALE_ALL, 0, NULL); break; case 19: EnumResourceTypesW(GetModuleHandleW(L"user32.dll"), (ENUMRESTYPEPROCW)(void *)fp_res, 0); break;
        case 20: vh = AddVectoredExceptionHandler(1, fp_veh); RaiseException(0xE0001440, 0, 0, NULL); RemoveVectoredExceptionHandler(vh); break; case 21: case 22: g_main = ConvertThreadToFiberEx(NULL, i == 22 ? FIBER_FLAG_FLOAT_SWITCH : 0); SwitchToFiber(CreateFiberEx(0, 0, i == 22 ? FIBER_FLAG_FLOAT_SWITCH : 0, fp_fiber, NULL)); break; case 23: t = CreateThread(NULL, 0, fp_thread, NULL, 0, NULL); WaitForSingleObject(t, 1000); break; case 24: TrySubmitThreadpoolCallback(fp_work, NULL, NULL); WaitForSingleObject(g_ev, 1000); break;
        }
        am = mx(); ac = cw(); set_fp(1, 0x1F80, 1, 0x027F); if (i == 21 || i == 22) ConvertFiberToThread(); if (i == 13) KillTimer(w, 5); g_ret = g_cb;
        if (!g_cb) ROW("the callback did not run"); else ROW("callback finds mxcsr=%s x87=%s; caller afterwards mxcsr=%s x87=%s", (g_in_m & 0xFFC0) == bm ? "the_caller's" : (g_in_m & 0xFFC0) == 0x1F80 ? "1F80" : "other", g_in_c == bc ? "the_caller's" : g_in_c == 0x27F ? "027F" : "other", (am & 0xFFC0) == bm ? "its_own" : (am & 0xFFC0) == 0xFF80 || (am & 0xFFC0) == 0xFFC0 ? "the_callback's" : (am & 0xFFC0) == 0x1F80 ? "1F80" : "other", ac == bc ? "its_own" : ac == 0x0C7F ? "the_callback's" : ac == 0x27F ? "027F" : "other");
    }
}

/* ==== 217, 5: low-level hooks ==== */
static HHOOK g_hh; static volatile LONG g_hits; static int g_hway;
static LRESULT CALLBACK ll_hook(int c, WPARAM w, LPARAM l) { InterlockedIncrement(&g_hits); if (g_hway == 1) ExitThread(7); if (g_hway == 2) TerminateThread(GetCurrentThread(), 7); if (g_hway == 3) Sleep(3000); return CallNextHookEx(NULL, c, w, l); }
static DWORD WINAPI ll_thread(void *a) { MSG m; g_hh = SetWindowsHookExW(a ? WH_MOUSE_LL : WH_KEYBOARD_LL, ll_hook, GetModuleHandleW(NULL), 0); SetEvent(g_ev); if (g_hway == 4) return 0; while (GetMessageW(&m, NULL, 0, 0) > 0) { } return 0; }
static void grp_hook(int arg)
{
    static const char *const n[] = { "normal", "ExitThread_in_the_hook", "TerminateThread_in_the_hook", "Sleep_3000_in_the_hook", "thread_ended_before", "terminated_while_idle" }; int i, ms, k; (void)arg; if (!g_ev) g_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (ms = 0; ms < 2; ms++) for (i = 0; i < 6; i++) {
        HANDLE t; DWORD d[4]; LARGE_INTEGER f, a, b; if (!CASE("%s.%s", ms ? "WH_MOUSE_LL" : "WH_KEYBOARD_LL", n[i])) continue; g_hway = i; g_hits = 0; ResetEvent(g_ev); t = CreateThread(NULL, 0, ll_thread, (void *)(ULONG_PTR)ms, 0, NULL); WaitForSingleObject(g_ev, 1000); Sleep(50); if (i == 5) TerminateThread(t, 7); if (i > 3) WaitForSingleObject(t, 1000); QueryPerformanceFrequency(&f);
        for (k = 0; k < 4; k++) { QueryPerformanceCounter(&a); if (ms) mouse_event(MOUSEEVENTF_MOVE, k & 1 ? 1 : (DWORD)-1, 0, 0, 0); else keybd_event(VK_F24, 0, k & 1 ? KEYEVENTF_KEYUP : 0, 0); QueryPerformanceCounter(&b); d[k] = (DWORD)((b.QuadPart - a.QuadPart) * 1000 / f.QuadPart); }
        g_tl = 0; g_t[0] = 0; for (k = 0; k < 4; k++) T_("%s%s", k ? " " : "calls: ", d[k] < 40 ? "at_once" : d[k] < 150 ? "40_to_150_ms" : d[k] < 260 ? "150_to_260_ms" : d[k] < 450 ? "260_to_450_ms" : d[k] < 1200 ? "0.45_to_1.2_s" : "longer"); T_("; hook calls=%ld", g_hits); Sleep(20); k = WaitForSingleObject(t, 0) == 0; CALL(UnhookWindowsHookEx(g_hh)); ROW("%s; thread %s; UnhookWindowsHookEx is the result", g_t, k ? "ended" : "lives"); NEXT_PROCESS();
    }
}

/* ==== 217, 7: after the end of a thread ==== */
static HWND g_w; static int g_what;
static DWORD WINAPI e_thread(void *a)
{
    RECT r = { 10, 20, 110, 120 }; HWND w = g_w; (void)a; if (g_what > 7) w = CreateWindowExW(0, L"static", L"x", WS_POPUP | WS_VISIBLE, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
    if (g_what == 0) ClipCursor(&r); if (g_what == 1) LockWindowUpdate(g_w); if (g_what == 2) LockWindowUpdate(GetDesktopWindow()); if (g_what == 3) { ShowCursor(FALSE); ShowCursor(FALSE); } if (g_what == 4) SetDoubleClickTime(777); if (g_what == 5) { OpenClipboard(g_w); } if (g_what == 6) OpenClipboard(NULL); if (g_what == 7) BlockInput(TRUE); if (g_what == 8) { ClipCursor(&r); SetCapture(w); } if (g_what == 9) SetTimer(g_w, 9, 10, NULL); if (g_what == 10) RegisterHotKey(NULL, 5, 0, VK_F23); if (g_what == 11) AttachThreadInput(GetCurrentThreadId(), *(DWORD *)a, TRUE); return 0;
}
static void grp_ended(int arg)
{
    static const char *const n[] = { "ClipCursor", "LockWindowUpdate", "LockWindowUpdate.desktop", "ShowCursor_twice", "SetDoubleClickTime", "OpenClipboard.window_of_another_thread", "OpenClipboard.NULL", "BlockInput", "ClipCursor.with_a_window_of_its_own", "SetTimer_on_a_window_of_another_thread", "RegisterHotKey", "AttachThreadInput" }; int i, e; DWORD me = GetCurrentThreadId(); (void)arg; g_w = CreateWindowExW(0, L"static", L"x", WS_POPUP | WS_VISIBLE, 0, 0, 90, 90, NULL, NULL, NULL, NULL);
    for (i = 0; i < 12; i++) for (e = 0; e < 2; e++) {
        HANDLE t; RECT o, r; if (!CASE("%s.%s", n[i], e ? "TerminateThread" : "thread_ends")) continue; g_what = i; ClipCursor(NULL); GetClipCursor(&o); t = CreateThread(NULL, 0, e_thread, &me, 0, NULL); if (e) { Sleep(100); TerminateThread(t, 7); } WaitForSingleObject(t, 1000); Sleep(50); g_tl = 0; g_t[0] = 0; GetClipCursor(&r); T_("clip=%s", !memcmp(&o, &r, sizeof r) ? "whole_screen" : r.right - r.left == 100 && r.left == 10 ? "still_clipped" : "other");
        if (i == 1 || i == 2) { CALL(LockWindowUpdate(g_w)); T_(" LockWindowUpdate_by_another=%lld", (long long)g_ret); CALL(LockWindowUpdate(NULL)); T_(" unlock=%lld", (long long)g_ret); CALL(LockWindowUpdate(g_w)); T_(" again=%lld", (long long)g_ret); LockWindowUpdate(NULL); } if (i == 3) T_(" ShowCursor(TRUE)=%d", ShowCursor(TRUE)); if (i == 5 || i == 6) { CALL(OpenClipboard(g_w)); T_(" OpenClipboard=%lld error=%lu owner_window=%s", (long long)g_ret, g_err == SEED ? 0UL : (unsigned long)g_err, GetOpenClipboardWindow() == g_w ? "the_window" : GetOpenClipboardWindow() ? "other" : "NULL"); CloseClipboard(); }
        if (i == 7) { CALL(BlockInput(FALSE)); T_(" BlockInput(FALSE)=%lld error=%lu", (long long)g_ret, g_err == SEED ? 0UL : (unsigned long)g_err); } if (i == 9) { MSG m; int c = 0, j; for (j = 0; j < 20; j++) { while (PeekMessageW(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE)) c++; Sleep(5); } T_(" WM_TIMER=%d", c > 0); KillTimer(g_w, 9); } if (i == 10) { CALL(RegisterHotKey(NULL, 5, 0, VK_F23)); T_(" RegisterHotKey_again=%lld error=%lu", (long long)g_ret, g_err == SEED ? 0UL : (unsigned long)g_err); UnregisterHotKey(NULL, 5); }
        g_ret = 0; g_err = SEED; g_exc = 0; ROW("%s", g_t); ClipCursor(NULL);
    }
}

/* ==== 217, 8: write watch and guard pages ==== */
static void grp_buffer(int arg)
{
    static const char *const wn[] = { "store", "ReadFile", "ReadFile.pipe", "ReadFile.overlapped", "recv", "ReadProcessMemory", "WriteProcessMemory", "NtQuerySystemInformation", "GetModuleFileNameW", "GetSystemTime", "NtReadFile", "DeviceIoControl" }, *const mn[] = { "write_watch", "guard_page", "stack_guard_page" }; int m, i; WSADATA wd; SOCKET s[2] = { INVALID_SOCKET, INVALID_SOCKET }, l; WCHAR f[MAX_PATH]; static BYTE src[0x3000]; NTS (WINAPI *qs)(int, void *, ULONG, ULONG *) = GET(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"); (void)arg; WSAStartup(0x202, &wd); path_in(f, L"b.bin"); spit(f, src, sizeof src);
    for (m = 0; m < 3; m++) for (i = 0; i < 11; i++) {
        BYTE *b, *q; struct sockaddr_in a; int al = sizeof a; DWORD n = 0, want = 0x1800, g = 0, old; HANDLE h, r = NULL, w = NULL; ULONG_PTR cnt = 16; void *pg[16]; OVERLAPPED o; MEMORY_BASIC_INFORMATION mi; SIZE_T z = 0; ULONG_PTR sl0, sl1; if (!CASE("%s.%s", mn[m], wn[i])) continue; g_tl = 0; g_t[0] = 0; memset(&o, 0, sizeof o);
        l = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 1); getsockname(l, (struct sockaddr *)&a, &al); s[0] = socket(AF_INET, SOCK_STREAM, 0); connect(s[0], (struct sockaddr *)&a, sizeof a); s[1] = accept(l, NULL, NULL); send(s[0], (char *)src, (int)want, 0); Sleep(20); CreatePipe(&r, &w, NULL, 0x4000); WriteFile(w, src, want, &n, NULL); n = 0;
        if (m < 2) { b = VirtualAlloc(NULL, 0x8000, MEM_RESERVE | MEM_COMMIT | (m ? 0 : MEM_WRITE_WATCH), PAGE_READWRITE); q = b + 0x2000; if (m) { memset(b, 1, 0x8000); VirtualProtect(q, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old); } }
        else { NT_TIB *t = (NT_TIB *)NtCurrentTeb(); b = (BYTE *)t->StackLimit; q = b - 0x1000; }
        sl0 = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit; h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, i == 3 ? FILE_FLAG_OVERLAPPED : 0, NULL); o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); if (m == 2) want = 0x800;
        switch (i) {
        case 0: CALL((memset(q, 1, 16), q[5])); break; case 1: CALL(ReadFile(h, q, want, &n, NULL)); break; case 2: CALL(ReadFile(r, q, want, &n, NULL)); break; case 3: CALL(ReadFile(h, q, want, &n, &o)); if (!g_ret && g_err == ERROR_IO_PENDING) CALL(GetOverlappedResult(h, &o, &n, TRUE)); break; case 4: CALL(recv(s[1], (char *)q, (int)want, 0)); if (g_ret < 0) g_err = (DWORD)WSAGetLastError(); break; case 5: CALL(ReadProcessMemory(GetCurrentProcess(), src, q, want, &z)); break; case 6: CALL(WriteProcessMemory(GetCurrentProcess(), q, src, want, &z)); break;
        case 7: CALL(qs(3, q, 48, &g)); break; case 8: CALL(GetModuleFileNameW(NULL, (WCHAR *)q, 200)); break; case 9: CALL((GetSystemTime((SYSTEMTIME *)q), 1)); break; case 10: { NTS (WINAPI *rf)(HANDLE, HANDLE, void *, void *, void *, void *, ULONG, LARGE_INTEGER *, ULONG *) = GET(GetModuleHandleW(L"ntdll.dll"), "NtReadFile"); struct { void *p; ULONG_PTR x; } io = { 0, 0 }; LARGE_INTEGER at; at.QuadPart = 0; CALL(rf(h, NULL, NULL, NULL, &io, q, want, &at, NULL)); n = (DWORD)io.x; break; }
        }
        sl1 = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit; { LONGLONG rr = g_ret; DWORD e = g_err, x = g_exc; T_("bytes=%lX ", (unsigned long)(z ? z : n)); VirtualQuery(q, &mi, sizeof mi); T_("protection afterwards=%lX", (unsigned long)mi.Protect); if (m == 2) T_(" StackLimit %s", sl0 == sl1 ? "as before" : sl1 < sl0 ? "lower" : "higher"); if (!m) { UINT u; ULONG ps = 0; u = GetWriteWatch(0, b, 0x8000, pg, &cnt, &ps); T_(" GetWriteWatch=%u pages=", u); for (n = 0; n < cnt; n++) T_("%s%d", n ? "," : "", (int)(((BYTE *)pg[n] - b) / 0x1000)); } g_ret = rr; g_err = e; g_exc = x; }
        if (i == 7 || i == 10) ROWST("%s", g_t); else ROW("%s", g_t); closesocket(l); closesocket(s[0]); closesocket(s[1]); CloseHandle(r); CloseHandle(w); CloseHandle(h); if (m == 2) NEXT_PROCESS();
    }
}

/* ==== lines 455 to 494 of ac_nt_parity_526.c ==== */
static void grp_nowait(int arg)
{
    static const char *const n[] = { "RegCreateKeyExW.with_SYNCHRONIZE", "RegOpenKeyExW.with_SYNCHRONIZE", "NtOpenKey.with_SYNCHRONIZE", "token.with_SYNCHRONIZE", "OpenProcessToken.with_SYNCHRONIZE", "pseudo_token_-4", "directory_object", "symbolic_link_object", "NtCreateSection.with_SYNCHRONIZE", "desktop", "window_station", "io_completion", "wait_completion_packet", "worker_factory", "keyed_event", "profile" }; int i; HMODULE nt = GetModuleHandleW(L"ntdll.dll"); LARGE_INTEGER z; NTS (WINAPI *w1)(HANDLE, BOOLEAN, LARGE_INTEGER *) = GET(nt, "NtWaitForSingleObject"); (void)arg; z.QuadPart = 0;
    for (i = 0; i < 15; i++) {
        HANDLE h = NULL, t = NULL; HKEY k = NULL; LONGLONG made = 0; UStr u; OAttr oa; if (!CASE("%s", n[i])) continue; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; memset(&u, 0, sizeof u);
        if (i == 0) { made = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440w", 0, NULL, 0, KEY_ALL_ACCESS | SYNCHRONIZE, NULL, &k, NULL); h = (HANDLE)k; } if (i == 1) { made = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ | SYNCHRONIZE, &k); h = (HANDLE)k; } if (i == 2) { NTS (WINAPI *ok)(HANDLE *, ACCESS_MASK, OAttr *) = GET(nt, "NtOpenKey"); static const WCHAR kn[] = L"\\Registry\\Machine\\Software"; u.Buffer = (WCHAR *)kn; u.Length = u.MaximumLength = (USHORT)(wcslen(kn) * 2); oa.ObjectName = &u; made = (ULONG)ok(&h, KEY_READ | SYNCHRONIZE, &oa); }
        if (i == 3) { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t); made = DuplicateHandle(GetCurrentProcess(), t, GetCurrentProcess(), &h, TOKEN_QUERY | SYNCHRONIZE, FALSE, 0) ? 0 : (LONGLONG)GetLastError(); } if (i == 4) made = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | SYNCHRONIZE, &h) ? 0 : (LONGLONG)GetLastError(); if (i == 5) h = (HANDLE)(LONG_PTR)-4;
        if (i == 6 || i == 11 || i == 14) { void *f = GET(nt, i == 6 ? "NtCreateDirectoryObject" : i == 11 ? "NtCreateIoCompletion" : "NtCreateKeyedEvent"); if (i == 6) made = (ULONG)((NTS (WINAPI *)(HANDLE *, ACCESS_MASK, OAttr *))f)(&h, 1 | SYNCHRONIZE, &oa); else made = (ULONG)((NTS (WINAPI *)(HANDLE *, ACCESS_MASK, OAttr *, ULONG))f)(&h, 3 | SYNCHRONIZE, &oa, 0); }
        if (i == 7) { static const WCHAR tn[] = L"\\BaseNamedObjects"; u.Buffer = (WCHAR *)tn; u.Length = u.MaximumLength = (USHORT)(wcslen(tn) * 2); made = (ULONG)((NTS (WINAPI *)(HANDLE *, ACCESS_MASK, OAttr *, UStr *))GET(nt, "NtCreateSymbolicLinkObject"))(&h, 1 | SYNCHRONIZE, &oa, &u); } if (i == 8) { LARGE_INTEGER s; s.QuadPart = 4096; made = (ULONG)((NTS (WINAPI *)(HANDLE *, ACCESS_MASK, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE))GET(nt, "NtCreateSection"))(&h, 4 | SYNCHRONIZE, &oa, &s, PAGE_READWRITE, SEC_COMMIT, NULL); }
        if (i == 9) { h = (HANDLE)OpenDesktopW(L"Default", 0, FALSE, SYNCHRONIZE | DESKTOP_READOBJECTS); made = h ? 0 : (LONGLONG)GetLastError(); } if (i == 10) { h = (HANDLE)OpenWindowStationW(L"WinSta0", FALSE, SYNCHRONIZE | WINSTA_ENUMDESKTOPS); made = h ? 0 : (LONGLONG)GetLastError(); } if (i == 12) { void *f = GET(nt, "NtCreateWaitCompletionPacket"); if (f) made = (ULONG)((NTS (WINAPI *)(HANDLE *, ACCESS_MASK, OAttr *))f)(&h, 1 | SYNCHRONIZE, &oa); }
        if (i == 13) { HANDLE c = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); void *f = GET(nt, "NtCreateWorkerFactory"); if (f) made = (ULONG)((NTS (WINAPI *)(HANDLE *, ACCESS_MASK, OAttr *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T))f)(&h, 0xF00FF | SYNCHRONIZE, NULL, c, GetCurrentProcess(), (void *)(ULONG_PTR)th_sleep, NULL, 1, 0, 0); }
        if (!h) { g_ret = made; g_exc = 0; ROWST("no handle: this is the error of making it"); continue; } CALL(w1(h, FALSE, &z)); { LONGLONG r = g_ret; CALL(WaitForSingleObject(h, 0)); g_tl = 0; g_t[0] = 0; T_("made=%lX WaitForSingleObject=%lX error=%lu", (unsigned long)made, (unsigned long)g_ret, g_err == SEED ? 0UL : (unsigned long)g_err); g_ret = r; g_exc = 0; } ROWST("%s", g_t);
    }
}

static const Group groups197[] = {
#ifndef PART
    { "pool", grp_pool, 0, 0, 84000 },
#elif PART == 1
    { "pool", grp_pool, 1, 0, 84000 },
#elif PART == 2
    { "state", grp_state, 3, 0, 84000 },
#elif PART == 3
    { "state", grp_state, 36, 0, 84000 },
#elif PART == 4
    { "waits", grp_waits, 0, 0, 50000 }, { "mm", grp_mm, 0, 0, 34000 },
#else
    { "back", grp_back, 0, 0, 10000 }, { "ended", grp_ended, 0, 0, 10000 }, { "buffer", grp_buffer, 0, 0, 15000 }, { "nowait", grp_nowait, 0, 0, 4000 }, { "hook", grp_hook, 0, 0, 44000 },
#endif
};
int main(int argc, char **argv)
{
    (void)grp_pool; (void)grp_waits; (void)grp_mm; (void)grp_state; (void)grp_back; (void)grp_hook; (void)grp_ended; (void)grp_buffer; (void)grp_nowait; (void)guarded; (void)grp_cell; (void)grp_begin; (void)grp_patch; (void)grp_front; (void)grp_import; (void)grp_root;
    if (argc > 5 && !strcmp(argv[1], "role")) return role_main(); return frame_main(argc, argv, groups197, sizeof groups197 / sizeof *groups197, "q1440left");
}
