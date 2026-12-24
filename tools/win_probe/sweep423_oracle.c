/*
 * sweep423_oracle.c - suite "q1440pool27": activation contexts and the thread pool (PLD-4). A, B and C are three contexts from three files with identities of their own, new files for every case.
 *   which  the context of a callback: made while .., started while ..      environment  A in the environment, B active      left  a callback leaves C active: what the next ones on that thread see
 * T1, T2 .. are the threads in the order in which they were seen (T0: the thread that made the objects); one process for each case.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static HANDLE cx[3]; static DWORD ids[40]; static volatile LONG nids, seen, leave_; static CRITICAL_SECTION cs; static char log_[2000];
static int label(void) { DWORD id = GetCurrentThreadId(); int i; for (i = 0; i < nids; i++) if (ids[i] == id) return i; if (nids < 40) ids[nids++] = id; return i; }
static HANDLE mkc(char c, int id) { char x[500]; WCHAR f[MAX_PATH], leaf[60]; DWORD w; HANDLE h; ACTCTXW a; snprintf(x, 500, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><assemblyIdentity type=\"win32\" name=\"Q27.Pool%c\" version=\"1.0.0.%d\"/></assembly>", c, id); _snwprintf(leaf, 60, L"pool27_%hc_%lu_%d.manifest", c, GetCurrentProcessId(), id); path_in(f, leaf); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); WriteFile(h, x, (DWORD)strlen(x), &w, NULL); CloseHandle(h); memset(&a, 0, sizeof a); a.cbSize = sizeof a; a.lpSource = f; return CreateActCtxW(&a); }
/* the active context by its handle and by the identity of its root */
static const char *now(char *b) { HANDLE h = NULL; ULONG_PTR k[300]; SIZE_T n; ULONG ix = 1; ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *d = (void *)k; const char *s; WCHAR *p; if (!GetCurrentActCtx(&h)) return "GetCurrentActCtx_failed"; s = !h ? "none" : h == cx[0] ? "A" : h == cx[1] ? "B" : h == cx[2] ? "C" : "another"; strcpy(b, s); if (h && QueryActCtxW(QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, NULL, &ix, 3, k, sizeof k, &n) && d->lpAssemblyEncodedAssemblyIdentity && (p = wcsstr(d->lpAssemblyEncodedAssemblyIdentity, L"Q27.Pool")) != NULL) snprintf(b + strlen(b), 20, "(name_%lc)", p[8]); if (h) ReleaseActCtx(h); return b; }
static void see(void) { char b[60]; const char *s = now(b); int t; EnterCriticalSection(&cs); t = label(); snprintf(log_ + strlen(log_), 60, " [T%d]%s", t, s); LeaveCriticalSection(&cs); if (InterlockedExchange(&leave_, 0)) { ULONG_PTR k; ActivateActCtx(cx[2], &k); } InterlockedIncrement(&seen); }
static void CALLBACK c_simple(PTP_CALLBACK_INSTANCE i, void *x) { (void)i; (void)x; see(); } static void CALLBACK c_work(PTP_CALLBACK_INSTANCE i, void *x, PTP_WORK w) { (void)i; (void)x; (void)w; see(); } static void CALLBACK c_timer(PTP_CALLBACK_INSTANCE i, void *x, PTP_TIMER w) { (void)i; (void)x; (void)w; see(); } static void CALLBACK c_wait(PTP_CALLBACK_INSTANCE i, void *x, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)x; (void)w; (void)r; see(); }
static void CALLBACK c_io(PTP_CALLBACK_INSTANCE i, void *x, void *o, ULONG r, ULONG_PTR n, PTP_IO io) { (void)i; (void)x; (void)o; (void)r; (void)n; (void)io; see(); } static void CALLBACK c_old(void *x, BOOLEAN t) { (void)x; (void)t; see(); } static DWORD WINAPI c_item(void *x) { (void)x; see(); return 0; } static void CALLBACK c_bind(DWORD e, DWORD n, OVERLAPPED *o) { (void)e; (void)n; (void)o; see(); }
enum { SIMPLE, WORK, TIMER, WAIT, IO, TQ, TQ_TIMER, RW, RW_WAIT, RW_IO, RW_PERSIST, RW_LONG, ITEM, BIND, NKIND };
static const char *const kn[] = { "TrySubmitThreadpoolCallback", "ThreadpoolWork", "ThreadpoolTimer", "ThreadpoolWait", "ThreadpoolIo", "CreateTimerQueueTimer", "CreateTimerQueueTimer.EXECUTEINTIMERTHREAD", "RegisterWait", "RegisterWait.EXECUTEINWAITTHREAD", "RegisterWait.EXECUTEINIOTHREAD", "RegisterWait.EXECUTEINPERSISTENTTHREAD", "RegisterWait.EXECUTELONGFUNCTION", "QueueUserWorkItem", "BindIoCompletionCallback" };
typedef struct { int k; void *o; HANDLE e, f, t; OVERLAPPED ov; } Obj;
static int wait_for(int n) { int i; for (i = 0; i < 1500 && seen < n; i++) Sleep(1); return seen >= n; }
static void make(Obj *o, int k, PTP_CALLBACK_ENVIRON e, int again)
{
    static int no; memset(o, 0, sizeof *o); o->k = k; if (k == WAIT || (k >= RW && k <= RW_LONG)) o->e = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (k == IO || k == BIND) { WCHAR f[MAX_PATH], l[40]; _snwprintf(l, 40, L"io27_%lu_%d.bin", GetCurrentProcessId(), no++); path_in(f, l); o->f = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL); }
    switch (k) { case WORK: o->o = CreateThreadpoolWork(c_work, NULL, e); break; case TIMER: o->o = CreateThreadpoolTimer(c_timer, NULL, e); break; case WAIT: o->o = CreateThreadpoolWait(c_wait, NULL, e); break; case IO: o->o = CreateThreadpoolIo(o->f, c_io, NULL, e); break; case BIND: o->o = (void *)(ULONG_PTR)BindIoCompletionCallback(o->f, c_bind, 0); break;
    case TQ: case TQ_TIMER: CreateTimerQueueTimer(&o->t, NULL, c_old, NULL, 40, again ? 40 : 0, k == TQ ? 0 : WT_EXECUTEINTIMERTHREAD); break; case RW: case RW_WAIT: case RW_IO: case RW_PERSIST: case RW_LONG: RegisterWaitForSingleObject(&o->t, o->e, c_old, NULL, INFINITE, (again ? 0 : WT_EXECUTEONLYONCE) | (k == RW_WAIT ? WT_EXECUTEINWAITTHREAD : k == RW_IO ? WT_EXECUTEINIOTHREAD : k == RW_PERSIST ? WT_EXECUTEINPERSISTENTTHREAD : k == RW_LONG ? WT_EXECUTELONGFUNCTION : 0)); break; }
}
static void go(Obj *o, PTP_CALLBACK_ENVIRON e, int again)
{
    FILETIME ft = { (DWORD)-200000, (DWORD)-1 }; static BYTE b[512]; switch (o->k) { case SIMPLE: TrySubmitThreadpoolCallback(c_simple, NULL, e); break; case ITEM: QueueUserWorkItem(c_item, NULL, 0); break; case WORK: SubmitThreadpoolWork(o->o); break; case TIMER: SetThreadpoolTimer(o->o, &ft, again ? 30 : 0, 0); break; case WAIT: SetThreadpoolWait(o->o, o->e, NULL); SetEvent(o->e); break;
    case IO: StartThreadpoolIo(o->o); if (!WriteFile(o->f, b, 512, NULL, &o->ov) && GetLastError() != ERROR_IO_PENDING) SAY(" write/%lu", GetLastError()); break; case BIND: if (!WriteFile(o->f, b, 512, NULL, &o->ov) && GetLastError() != ERROR_IO_PENDING) SAY(" write/%lu", GetLastError()); break; case RW: case RW_WAIT: case RW_IO: case RW_PERSIST: case RW_LONG: SetEvent(o->e); break; }
}
static void on(int c, ULONG_PTR *k) { if (c) ActivateActCtx(cx[c - 1], k); } static void off(int c, ULONG_PTR k) { if (c) DeactivateActCtx(0, k); }
static void init(int id) { int i; o_[0] = 0; log_[0] = 0; InitializeCriticalSection(&cs); label(); for (i = 0; i < 3; i++) { cx[i] = mkc((char)('A' + i), id); if (cx[i] == INVALID_HANDLE_VALUE) SAY(" context_%c=no", 'A' + i); } }
static PTP_CALLBACK_ENVIRON envi(TP_CALLBACK_ENVIRON *e, int c, int one) { PTP_POOL p; InitializeThreadpoolEnvironment(e); if (c) e->ActivationContext = (void *)cx[c - 1]; if (one) { p = CreateThreadpool(NULL); SetThreadpoolThreadMaximum(p, 1); SetThreadpoolThreadMinimum(p, 1); SetThreadpoolCallbackPool(e, p); } return e; }
static const char *const cn[] = { "none", "A", "B" };
static void grp_which(int arg)
{
    static const struct { int m, s; } q[] = { { 0, 0 }, { 1, 0 }, { 0, 2 }, { 1, 2 }, { 1, 1 } }; int k, v, p; (void)arg;
    for (p = 0; p < 2; p++) for (k = 0; k < NKIND; k++) for (v = 0; v < 5; v++) { if (p && k > IO) continue; if (CASE("%s.made_while_%s.started_while_%s%s", kn[k], cn[q[v].m], cn[q[v].s], p ? ".own_pool_of_one_thread" : "")) { Obj o; ULONG_PTR c = 0; TP_CALLBACK_ENVIRON env, *e; init(g_cur); e = p ? envi(&env, 0, 1) : NULL; on(q[v].m, &c); make(&o, k, e, 0); off(q[v].m, c); on(q[v].s, &c); go(&o, e, 0); off(q[v].s, c); if (!wait_for(1)) SAY(" DID_NOT_RUN"); SAY("%s", log_); put_row(); NEXT_PROCESS(); } }
}
static void grp_env2(int arg)
{
    static const struct { const char *n; int e, m, s; } q[] = { { "environment_A.B_active_at_both", 1, 2, 2 }, { "environment_A.B_active_when_made", 1, 2, 0 }, { "environment_A.B_active_when_started", 1, 0, 2 }, { "environment_A.nothing_active", 1, 0, 0 }, { "environment_without.B_active_at_both", 0, 2, 2 }, { "environment_without.nothing_active", 0, 0, 0 }, { "environment_A.A_active_at_both", 1, 1, 1 } }; int k, v; (void)arg;
    for (k = 0; k <= IO; k++) for (v = 0; v < 7; v++) if (CASE("%s.%s", kn[k], q[v].n)) { Obj o; ULONG_PTR c = 0; TP_CALLBACK_ENVIRON env, *e; char b[60]; int i; init(g_cur); e = envi(&env, q[v].e, 1); on(q[v].m, &c); make(&o, k, e, 0); off(q[v].m, c); on(q[v].s, &c); go(&o, e, 0); off(q[v].s, c); if (!wait_for(1)) SAY(" DID_NOT_RUN"); for (i = 0; i < 2; i++) { env.ActivationContext = NULL; TrySubmitThreadpoolCallback(c_simple, NULL, &env); wait_for(2 + i); } SAY("%s | the_caller=%s (the last two: a callback without a context in the same pool)", log_, now(b)); put_row(); NEXT_PROCESS(); }
}
/* the first callback leaves C active */
static void grp_left(int arg)
{
    int k, m, r; (void)arg;
    for (r = 0; r < 2; r++) for (m = 0; m < 2; m++) for (k = 0; k < NKIND; k++) { int own = k <= IO; if (r && (k == SIMPLE || k == ITEM || k == BIND)) continue; if (!CASE("%s.made_while_%s.%s", kn[k], cn[m], r ? "the_same_object_again" : "other_callbacks_afterwards")) continue; { Obj o, o2[60]; ULONG_PTR c = 0; TP_CALLBACK_ENVIRON env, *e; int i, n = 1; char first[80]; init(g_cur); e = own ? envi(&env, 0, 1) : NULL; leave_ = 1;
        on(m, &c); make(&o, k, e, r); off(m, c); go(&o, e, r); if (!wait_for(1)) SAY(" DID_NOT_RUN"); Sleep(15);
        if (r) for (i = 0; i < 3; i++) { if (k == WORK || k == WAIT || k == IO || k >= RW) go(&o, e, r); wait_for(++n); Sleep(5); }
        else { DWORD t1 = nids > 1 ? ids[1] : 0; int got = 0; snprintf(first, 80, "%s", log_); log_[0] = 0; for (i = 0; i < (own ? 3 : 60) && got < 2; i++) { LONG was = nids; (void)was; log_[0] = 0; make(&o2[i], k, e, 0); go(&o2[i], e, 0); if (!wait_for(++n)) { SAY(" next_DID_NOT_RUN"); break; } Sleep(3); if (!own && t1 && strstr(log_, "[T1]")) got++; if (own || strstr(log_, "[T1]")) snprintf(first + strlen(first), sizeof first - strlen(first), "%s", log_); } snprintf(log_, sizeof log_, "%s%s", first, !own && !got ? " the_thread_was_not_used_again" : ""); log_[sizeof log_ - 1] = 0; }
        SAY("%s", log_); put_row(); NEXT_PROCESS(); } }
}
static const Group groups[] = { { "which", grp_which, 0, 0, 34000 }, { "environment", grp_env2, 0, 0, 20000 }, { "left", grp_left, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; return frame_main(argc, argv, groups, 3, "q1440pool27"); }
