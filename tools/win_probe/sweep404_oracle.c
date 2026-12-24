/*
 * sweep404_oracle.c - suite "q1440pt": thread pool timers and three questions about NT objects.
 *   cancel  two threads cancel one timer with SetThreadpoolTimerEx(NULL) (SHE-2)      fired   what SetThreadpoolTimerEx and IsThreadpoolTimerSet say before, during and after a callback (SHE-3)
 *   race    a timer that is due just when it is cancelled: TRUE and a callback?       objs    NtCreateWaitCompletionPacket(MAXIMUM_ALLOWED), high resolution NtCreateTimer2 (TIM2-1)
 *   notify  NtNotifyChangeKey, thread agnostic, with an event and an APC (THE-2)
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static BOOL (WINAPI *p_ex)(PTP_TIMER, FILETIME *, DWORD, DWORD);
static FILETIME *rel(FILETIME *f, int ms) { LONGLONG t = -10000LL * ms; if (!ms) t = 0; f->dwLowDateTime = (DWORD)t; f->dwHighDateTime = (DWORD)(t >> 32); return f; }
/* ==== cancel ==== */
static PTP_TIMER tm; static volatile LONG turn, ready, calls; static volatile BOOL res[2]; static int kind; static HANDLE gate, inside, done_;
static BOOL once(int me) { FILETIME f; if (me && kind == 1) return p_ex(tm, rel(&f, 60000), 0, 0); if (kind == 2) { SetThreadpoolTimer(tm, NULL, 0, 0); return 0; } return p_ex(tm, NULL, 0, 0); }
enum { ROUNDS = 100000 };
static DWORD WINAPI second(void *x) { LONG i; (void)x; for (i = 1; i <= ROUNDS; i++) { while (turn < i) YieldProcessor(); res[1] = once(1); InterlockedIncrement(&ready); } return 0; }
static void CALLBACK cb_count(PTP_CALLBACK_INSTANCE i, void *x, PTP_TIMER t) { (void)i; (void)x; (void)t; InterlockedIncrement(&calls); }
static void grp_cancel(int arg)
{
    static const char *const n[] = { "both_cancel", "one_cancels_one_sets_anew" }; static const char *const pn[] = { "one_shot", "periodic" }; int k, p, i; (void)arg;
    for (k = 0; k < 2; k++) for (p = 0; p < 2; p++) if (CASE("%s.%s.100000_rounds", n[k], pn[p])) {
        int c[2][2] = { { 0, 0 }, { 0, 0 } }, again = 0, set = 0; FILETIME f; HANDLE t; DWORD t0 = GetTickCount(); o_[0] = 0; kind = k; turn = 0; ready = 0; calls = 0; tm = CreateThreadpoolTimer(cb_count, NULL, NULL); t = CreateThread(NULL, 0, second, NULL, 0, NULL);
        for (i = 1; i <= ROUNDS && GetTickCount() - t0 < 12000; i++) { BOOL a; SetThreadpoolTimer(tm, rel(&f, 60000), p ? 60000 : 0, 0); turn = i; a = once(0); while (ready < i) YieldProcessor(); c[!!a][!!res[1]]++; set += !!IsThreadpoolTimerSet(tm); again += !!p_ex(tm, NULL, 0, 0); }
        i--; if (i < ROUNDS) TerminateThread(t, 0); CloseHandle(t);
        SAY("rounds=%s both TRUE=%s none=%s exactly one=%s", i == ROUNDS ? "all" : "not all", !c[1][1] ? "never" : c[1][1] == i ? "always" : "sometimes", !c[0][0] ? "never" : "sometimes", c[0][1] + c[1][0] == i ? "always" : c[0][1] + c[1][0] ? "sometimes" : "never");
        SAY("; afterwards IsThreadpoolTimerSet %s, one more cancel TRUE %s; callbacks=%ld", !set ? "never" : set == i ? "always" : "sometimes", !again ? "never" : again == i ? "always" : "sometimes", calls); put_row();
        { char q[60]; snprintf(q, 60, "numbers.%s.%s", n[k], pn[p]); INFO(q, "both=%d none=%d first=%d second=%d still set=%d again=%d", c[1][1], c[0][0], c[1][0], c[0][1], set, again); }
    }
}
/* ==== race ==== every TRUE should stand for one callback that does not come */
static void grp_race(int arg)
{
    int p, i; (void)arg;
    for (p = 0; p < 3; p++) if (CASE("%s.cancelled_when_due", p == 0 ? "one_shot_1_ms" : p == 1 ? "one_shot_at_once" : "one_shot_1_ms.Wait_with_cancel_after")) {
        int both = 0, none = 0, t_only = 0, c_only = 0, n; DWORD t0 = GetTickCount(); o_[0] = 0; tm = CreateThreadpoolTimer(cb_count, NULL, NULL);
        for (n = 0; GetTickCount() - t0 < 3000; n++) { FILETIME f; BOOL a; LONGLONG q, e, fr; calls = 0; QueryPerformanceFrequency((LARGE_INTEGER *)&fr); SetThreadpoolTimer(tm, rel(&f, p == 1 ? 0 : 1), 0, 0); QueryPerformanceCounter((LARGE_INTEGER *)&q); e = q + (p == 1 ? n % 40 : 300 + (n * 37) % 1500) * fr / 1000000; while (q < e) QueryPerformanceCounter((LARGE_INTEGER *)&q); a = p_ex(tm, NULL, 0, 0); WaitForThreadpoolTimerCallbacks(tm, p == 2); i = calls; if (a && i) both++; else if (!a && !i) none++; else if (a) t_only++; else c_only++; }
        SAY("TRUE and the callback ran: %s; FALSE and no callback: %s; TRUE without a callback: %s; FALSE with a callback: %s", both ? "seen" : "never", none ? "seen" : "never", t_only ? "seen" : "never", c_only ? "seen" : "never"); put_row();
        { char q[60]; snprintf(q, 60, "numbers.%d", p); INFO(q, "n=%d TRUE+run=%d FALSE+none=%d TRUE+none=%d FALSE+run=%d", n, both, none, t_only, c_only); }
    }
}
/* ==== fired ==== */
static volatile LONG runs; static volatile int in_cb; static char cbsay[400];
static void CALLBACK cb(PTP_CALLBACK_INSTANCE i, void *x, PTP_TIMER t)
{
    FILETIME f; (void)i; (void)x; if (InterlockedIncrement(&runs) != 1) return;
    if (in_cb == 1) { int a = IsThreadpoolTimerSet(t), b = p_ex(t, NULL, 0, 0), c = p_ex(t, NULL, 0, 0), d = IsThreadpoolTimerSet(t); snprintf(cbsay, 400, "in the callback: set=%d cancel=%d again=%d set=%d", a, b, c, d); }
    if (in_cb == 2) { int a = p_ex(t, rel(&f, 60000), 0, 0), b = IsThreadpoolTimerSet(t), c = p_ex(t, NULL, 0, 0); snprintf(cbsay, 400, "in the callback: set anew=%d set=%d cancel=%d", a, b, c); }
    SetEvent(inside); if (in_cb == 3 || in_cb == 4) WaitForSingleObject(gate, 3000); SetEvent(done_);
}
static void ask4(const char *when) { int a = IsThreadpoolTimerSet(tm), b = p_ex(tm, NULL, 0, 0), c = p_ex(tm, NULL, 0, 0), d = IsThreadpoolTimerSet(tm); SAY(" %s: set=%d cancel=%d again=%d set=%d;", when, a, b, c, d); }
static void CALLBACK hog(PTP_CALLBACK_INSTANCE i, void *x) { (void)i; (void)x; SetEvent(inside); WaitForSingleObject(gate, 3000); }
static void grp_fired(int arg)
{
    static const char *const n[] = { "never_set", "set_60_s", "one_shot.callback_over_and_waited_for", "one_shot.callback_over_not_waited_for", "one_shot.asked_in_the_callback", "one_shot.set_anew_in_the_callback", "one_shot.asked_while_the_callback_runs", "one_shot.set_anew_while_the_callback_runs", "one_shot.over_then_set_anew", "queued_behind_a_busy_pool", "queued_behind_a_busy_pool.Wait_with_cancel", "due_0_queued_behind_a_busy_pool", "SetThreadpoolTimer_NULL_before", "one_shot.over_then_SetThreadpoolTimer_NULL", "one_shot_with_window_60_s.not_due" }; static const char *const pn[] = { "", ".periodic_60_s", ".periodic_50_ms" }; int i, p; FILETIME f; (void)arg;
    for (i = 0; i < 15; i++) for (p = 0; p < 3; p++) { if (p == 2 && i > 5 && i < 9) continue; if (p && (i == 0 || i == 14)) continue; if (!CASE("%s%s", n[i], pn[p])) continue; {
        DWORD per = p == 1 ? 60000 : p == 2 ? 50 : 0; TP_CALLBACK_ENVIRON e; PTP_POOL pool = NULL; BOOL r; o_[0] = 0; cbsay[0] = 0; runs = 0; in_cb = i == 4 ? 1 : i == 5 ? 2 : i == 6 || i == 7 ? 3 : 0; gate = CreateEventW(NULL, 1, 0, NULL); inside = CreateEventW(NULL, 1, 0, NULL); done_ = CreateEventW(NULL, 1, 0, NULL); InitializeThreadpoolEnvironment(&e);
        if (i >= 9 && i <= 11) { pool = CreateThreadpool(NULL); SetThreadpoolThreadMaximum(pool, 1); SetThreadpoolThreadMinimum(pool, 1); SetThreadpoolCallbackPool(&e, pool); TrySubmitThreadpoolCallback(hog, NULL, &e); WaitForSingleObject(inside, 2000); ResetEvent(inside); }
        tm = CreateThreadpoolTimer(cb, NULL, &e);
        if (i == 0) ask4("at once");
        else if (i == 1 || i == 12 || i == 14) { r = p_ex(tm, rel(&f, 60000), per, i == 14 ? 60000 : 0); SAY(" the first set=%d;", r); if (i == 12) { SetThreadpoolTimer(tm, NULL, 0, 0); SAY(" SetThreadpoolTimer(NULL);"); } ask4("then"); }
        else {
            r = p_ex(tm, rel(&f, i == 11 ? 0 : 5), per, 0); SAY(" the first set=%d;", r);
            if (i >= 9 && i <= 11) Sleep(80); else if (WaitForSingleObject(inside, 2000)) SAY(" NO CALLBACK;"); if (i != 6 && i != 7 && i < 9) WaitForSingleObject(done_, 2000);
            if (i == 2) { if (p == 2) SetThreadpoolTimer(tm, rel(&f, 60000), 60000, 0); WaitForThreadpoolTimerCallbacks(tm, FALSE); if (p == 2) SAY(" (set to 60 s before the wait)"); } if (i == 3) Sleep(20);
            if (i == 8) { WaitForThreadpoolTimerCallbacks(tm, FALSE); r = p_ex(tm, rel(&f, 60000), 0, 0); SAY(" set anew=%d;", r); }
            if (i == 7) { r = p_ex(tm, rel(&f, 60000), 0, 0); SAY(" set anew while it runs=%d;", r); }
            if (i == 13) { WaitForThreadpoolTimerCallbacks(tm, FALSE); SetThreadpoolTimer(tm, NULL, 0, 0); SAY(" SetThreadpoolTimer(NULL);"); }
            if (cbsay[0]) SAY(" %s;", cbsay);
            if (i == 10) { r = 9; SetEvent(gate); WaitForThreadpoolTimerCallbacks(tm, TRUE); SAY(" [the pool was let go, then Wait(cancel)]"); } ask4(i == 6 ? "while it runs" : i == 7 ? "then, it still runs" : i >= 9 && i <= 11 ? "due 75 ms ago, not started" : "then"); SetEvent(gate);
        }
        SetEvent(gate); if (i != 0 && i != 1) { WaitForThreadpoolTimerCallbacks(tm, FALSE); Sleep(p == 2 ? 130 : 30); } SAY(" callbacks in all: %s", !runs ? "0" : runs == 1 ? "1" : "more"); put_row(); if (pool) CloseThreadpool(pool); NEXT_PROCESS(); } }
}
/* ==== objs ==== */
static void grp_objs(int arg)
{
    static const ACCESS_MASK am[] = { MAXIMUM_ALLOWED | SYNCHRONIZE, MAXIMUM_ALLOWED, SYNCHRONIZE, 1, 0x1F0001, GENERIC_ALL, GENERIC_ALL | SYNCHRONIZE, 0x1F0000, 2, 0 }; static const ULONG at[] = { 0, 4, 8, 0x80000000u, 0x80000004u, 0x80000008u, 1, 2, 12 }; int i, j; (void)arg;
    for (i = 0; i < 10; i++) if (CASE("NtCreateWaitCompletionPacket.%lX", am[i])) { HANDLE h = NULL; LARGE_INTEGER z; LONG s; o_[0] = 0; z.QuadPart = 0; s = NT(LONG, "NtCreateWaitCompletionPacket", HANDLE *, ACCESS_MASK, OAttr *)(&h, am[i], NULL); SAY("create=%08lX", (unsigned long)s); if (!s) { SAY(" granted=%lX", granted(h)); s = NT(LONG, "NtWaitForSingleObject", HANDLE, BOOLEAN, LARGE_INTEGER *)(h, 0, &z); SAY(" NtWaitForSingleObject=%08lX", (unsigned long)s); { HANDLE io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1), ev = CreateEventW(NULL, 1, 0, NULL); BOOLEAN b = 9; s = NT(LONG, "NtAssociateWaitCompletionPacket", HANDLE, HANDLE, HANDLE, void *, void *, LONG, ULONG_PTR, BOOLEAN *)(h, io, ev, NULL, NULL, 0, 0, &b); SAY(" NtAssociateWaitCompletionPacket=%08lX already=%d", (unsigned long)s, b); s = NT(LONG, "NtCancelWaitCompletionPacket", HANDLE, BOOLEAN)(h, 1); SAY(" NtCancelWaitCompletionPacket=%08lX", (unsigned long)s); } } put_row(); }
    for (i = 0; i < 9; i++) for (j = 0; j < 2; j++) if (CASE("NtCreateTimer2.attributes_%lX.access_%s", at[i], j ? "1F0003" : "MAXIMUM_ALLOWED_SYNCHRONIZE")) { HANDLE h = NULL; LARGE_INTEGER d; BOOLEAN b = 9; LONG s; DWORD w; o_[0] = 0; d.QuadPart = -20000; s = NT(LONG, "NtCreateTimer2", HANDLE *, void *, void *, ULONG, ACCESS_MASK)(&h, NULL, NULL, at[i], j ? 0x1F0003 : MAXIMUM_ALLOWED | SYNCHRONIZE); SAY("create=%08lX", (unsigned long)s);
        if (!s) { SAY(" granted=%lX", granted(h)); s = NT(LONG, "NtSetTimer", HANDLE, LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *)(h, &d, NULL, NULL, 0, 0, &b); SAY(" NtSetTimer=%08lX previous=%d", (unsigned long)s, b); w = WaitForSingleObject(h, 60); SAY(" wait=%lX", w); b = 9; s = NT(LONG, "NtCancelTimer", HANDLE, BOOLEAN *)(h, &b); SAY(" NtCancelTimer=%08lX state=%d", (unsigned long)s, b); b = 9; s = NT(LONG, "NtSetTimer2", HANDLE, LARGE_INTEGER *, LARGE_INTEGER *, void *)(h, &d, NULL, NULL); SAY(" NtSetTimer2=%08lX", (unsigned long)s); w = WaitForSingleObject(h, 60); SAY(" wait=%lX", w); s = NT(LONG, "NtCancelTimer2", HANDLE, void *)(h, NULL); SAY(" NtCancelTimer2=%08lX", (unsigned long)s); { DWORD q[4] = { 0 }; s = NT(LONG, "NtQueryTimer", HANDLE, int, void *, ULONG, ULONG *)(h, 0, q, 16, NULL); SAY(" NtQueryTimer=%08lX", (unsigned long)s); } } put_row(); }
}
/* ==== notify ==== */
static HKEY key, key2; static volatile LONG apcs; static volatile LONG apc_st; static volatile int apc_arg; static Iosb *blk; static HANDLE nev; static volatile LONG nst; static int nk, nagn; static OAttr sub; static UStr subn;
static void WINAPI apc(void *x, Iosb *i, ULONG r) { (void)r; apc_arg = x == (void *)0x55; apc_st = i ? i->Status : -1; InterlockedIncrement(&apcs); }
static LONG watch(int with_apc, int with_ev)
{
    ULONG fl = 4 | (nagn ? 0x10000000 : 0); void *a = with_apc ? (void *)apc : NULL, *c = with_apc ? (void *)0x55 : NULL; HANDLE e = with_ev ? nev : NULL;
    if (nk == 0) return NT(LONG, "NtNotifyChangeKey", HANDLE, HANDLE, void *, void *, Iosb *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN)(key, e, a, c, blk, fl, 0, NULL, 0, 1);
    return NT(LONG, "NtNotifyChangeMultipleKeys", HANDLE, ULONG, OAttr *, HANDLE, void *, void *, Iosb *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN)(key, nk == 2 ? 1 : 0, nk == 2 ? &sub : NULL, e, a, c, blk, fl, 0, NULL, 0, 1);
}
static int nm_; static DWORD WINAPI watcher(void *x) { (void)x; nst = watch(nm_ & 1, nm_ & 2); return 0; }
static void bs(const char *w) { SAY(" %s: block=%08lX/%lX event=%d APC=%ld", w, (unsigned long)blk->Status, (unsigned long)blk->Information, !WaitForSingleObject(nev, 0), apcs); if (apcs) SAY("(status %08lX, argument %s)", (unsigned long)apc_st, apc_arg ? "kept" : "other"); SAY(";"); }
static void grp_notify(int arg)
{
    static const char *const kn[] = { "NtNotifyChangeKey", "NtNotifyChangeMultipleKeys", "NtNotifyChangeMultipleKeys.second_key" }, *const an[] = { "nothing", "APC", "event", "event_and_APC" }; int g, m, th; (void)arg;
    for (nk = 0; nk < 3; nk++) for (g = 0; g < 2; g++) for (m = 0; m < 4; m++) for (th = 0; th < 3; th++) if (CASE("%s.%s.%s.%s", kn[nk], g ? "thread_agnostic" : "plain", an[m], th == 0 ? "same_thread" : th == 1 ? "the_thread_ends" : "key_closed")) {
        DWORD v = 1; LONG s; static Iosb b; HANDLE t; o_[0] = 0; RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440pt", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL); RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440pt2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key2, NULL); { HANDLE hu = NULL; RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, (HKEY *)&hu); oattr(&sub, &subn, L"q1440pt2", hu, 0x40, NULL); }
        blk = &b; b.Status = 0x55555555; b.Information = 0x77; apcs = 0; nev = CreateEventW(NULL, 1, 0, NULL); nagn = g; nm_ = m;
        if (th == 1) { t = CreateThread(NULL, 0, watcher, NULL, 0, NULL); WaitForSingleObject(t, 2000); CloseHandle(t); Sleep(20); s = nst; } else s = watch(m & 1, m & 2);
        SAY("%08lX", (unsigned long)s); SleepEx(0, TRUE); bs(th == 1 ? "thread gone" : "at once"); if (th == 2) { RegCloseKey(key); key = NULL; } else RegSetValueExW(nk == 2 ? key2 : key, L"v", 0, REG_DWORD, (BYTE *)&v, 4); Sleep(20); bs(th == 2 ? "key closed" : "changed"); SleepEx(0, TRUE); bs("alertable wait"); put_row();
        if (key) RegCloseKey(key); RegCloseKey(key2); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440pt"); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440pt2"); NEXT_PROCESS(); }
}
static const Group groups[] = { { "cancel", grp_cancel, 0, 0, 30000 }, { "race", grp_race, 0, 0, 12000 }, { "fired", grp_fired, 0, 0, 25000 }, { "objs", grp_objs, 0, 0, 8000 }, { "notify", grp_notify, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; *(void **)&p_ex = GET(GetModuleHandleW(L"kernel32.dll"), "SetThreadpoolTimerEx"); return frame_main(argc, argv, groups, 5, "q1440pt"); }
