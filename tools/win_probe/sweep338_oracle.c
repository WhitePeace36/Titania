/*
 * sweep338_oracle.c - suite "q1440fair": scans/wave4-stale-unfair.md, questions 1 to 3.
 *   suspended  a lock whose waiter is suspended: can other threads take it;  order  in which order single wakes release four waiters;  env  40 variables of 32,000 characters
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "synchronization.lib")
#endif
static void sv_work(int m) { (void)m; }
/* ==== suspended ==== */
static SRWLOCK srw; static CRITICAL_SECTION cs; static HANDLE mx; static volatile LONG w_has;
enum { SRW_X, SRW_S, CS_, MX_ }; enum { TRY_S, TRY_X, ACQ_S, ACQ_X };
static void take(int k) { if (k == SRW_X) AcquireSRWLockExclusive(&srw); else if (k == SRW_S) AcquireSRWLockShared(&srw); else if (k == CS_) EnterCriticalSection(&cs); else WaitForSingleObject(mx, INFINITE); }
static void drop_(int k) { if (k == SRW_X) ReleaseSRWLockExclusive(&srw); else if (k == SRW_S) ReleaseSRWLockShared(&srw); else if (k == CS_) LeaveCriticalSection(&cs); else ReleaseMutex(mx); }
static DWORD WINAPI waiter(void *a) { int k = (int)(INT_PTR)a; take(k); w_has = 1; Sleep(20); drop_(k); return 0; }
static volatile LONG t_got; static DWORD WINAPI taker(void *a)
{
    int k = (int)(INT_PTR)a & 15, op = (int)(INT_PTR)a >> 4; if (k >= CS_) { if (op == TRY_X) { if (k == CS_ ? TryEnterCriticalSection(&cs) : WaitForSingleObject(mx, 0) == 0) { t_got = 1; drop_(k); } else t_got = -1; } else { take(k); t_got = 1; drop_(k); } return 0; }
    if (op == TRY_S) { if (TryAcquireSRWLockShared(&srw)) { t_got = 1; ReleaseSRWLockShared(&srw); } else t_got = -1; } else if (op == TRY_X) { if (TryAcquireSRWLockExclusive(&srw)) { t_got = 1; ReleaseSRWLockExclusive(&srw); } else t_got = -1; } else if (op == ACQ_S) { AcquireSRWLockShared(&srw); t_got = 1; ReleaseSRWLockShared(&srw); } else { AcquireSRWLockExclusive(&srw); t_got = 1; ReleaseSRWLockExclusive(&srw); } return 0;
}
static void grp_suspended(int arg)
{
    static const struct { const char *n; int h, w, rel; } x[] = { { "SRW.held_shared.writer_waits", SRW_S, SRW_X, 0 }, { "SRW.held_shared.writer_waits.released", SRW_S, SRW_X, 1 }, { "SRW.held_exclusive.writer_waits.released", SRW_X, SRW_X, 1 }, { "SRW.held_exclusive.reader_waits.released", SRW_X, SRW_S, 1 }, { "SRW.held_exclusive.writer_waits", SRW_X, SRW_X, 0 }, { "SRW.held_shared.reader_waits_behind_a_writer.released", SRW_S, SRW_S, 2 }, { "critical_section.released", CS_, CS_, 1 }, { "critical_section.spin_4000.released", CS_, CS_, 3 }, { "mutex.released", MX_, MX_, 1 } }; static const char *const on[] = { "try_shared", "try_exclusive", "acquire_shared", "acquire_exclusive" }; int i, op, moment; (void)arg;
    for (i = 0; i < 9; i++) for (moment = 0; moment < 2; moment++) if (CASE("%s%s", x[i].n, moment ? ".suspended_at_the_same_moment" : "")) { o_[0] = 0; if (moment && !x[i].rel) { SAY("not asked"); put_row(); continue; }
        for (op = 0; op < 4; op++) { HANDLE w, t, w2 = NULL; int kt = x[i].h; if (x[i].h >= CS_ && !(op & 1)) continue; InitializeSRWLock(&srw); if (x[i].rel == 3) InitializeCriticalSectionAndSpinCount(&cs, 4000); else InitializeCriticalSection(&cs); mx = CreateMutexW(NULL, 0, NULL); w_has = 0; t_got = 0; take(x[i].h);
            if (x[i].rel == 2) { w2 = CreateThread(NULL, 0, waiter, (void *)(INT_PTR)SRW_X, 0, NULL); Sleep(40); SuspendThread(w2); } w = CreateThread(NULL, 0, waiter, (void *)(INT_PTR)x[i].w, 0, NULL); Sleep(40); if (!moment) { CONTEXT c; SuspendThread(w); c.ContextFlags = CONTEXT_INTEGER; GetThreadContext(w, &c); } if (x[i].rel) drop_(x[i].h); if (moment) { CONTEXT c; SuspendThread(w); c.ContextFlags = CONTEXT_INTEGER; GetThreadContext(w, &c); }
            t = CreateThread(NULL, 0, taker, (void *)(INT_PTR)(kt | op << 4), 0, NULL); WaitForSingleObject(t, 400); SAY(" %s=%s", on[op], moment && w_has ? "the waiter was quicker" : t_got > 0 ? "yes" : t_got < 0 ? "no" : "waits"); if (!x[i].rel) drop_(x[i].h); { WaitForSingleObject(t, 150); if (!t_got) SAY("(still after the release)"); }
            ResumeThread(w); if (w2) ResumeThread(w2); if (WaitForSingleObject(w, 1500)) SAY("(THE WAITER NEVER GETS IT)"); if (w2) WaitForSingleObject(w2, 1500); WaitForSingleObject(t, 1500); if (!t_got) SAY("(NOT EVEN AT THE END)"); CloseHandle(w); CloseHandle(t); CloseHandle(mx); DeleteCriticalSection(&cs); } put_row(); }
}
/* ==== order ==== */
static volatile LONG od_val, od_n, od_quit; static char od_t[6]; static CONDITION_VARIABLE od_cv; static HANDLE od_h; static int od_k;
static DWORD WINAPI od_w(void *a)
{
    char me = (char)('1' + (INT_PTR)a); LONG zero = 0;
    switch (od_k) { case 0: WaitOnAddress(&od_val, &zero, 4, INFINITE); od_t[InterlockedIncrement(&od_n) - 1] = me; break; case 1: AcquireSRWLockExclusive(&srw); SleepConditionVariableSRW(&od_cv, &srw, INFINITE, 0); od_t[od_n++] = me; ReleaseSRWLockExclusive(&srw); break; case 2: AcquireSRWLockShared(&srw); SleepConditionVariableSRW(&od_cv, &srw, INFINITE, CONDITION_VARIABLE_LOCKMODE_SHARED); od_t[InterlockedIncrement(&od_n) - 1] = me; ReleaseSRWLockShared(&srw); break; case 3: EnterCriticalSection(&cs); SleepConditionVariableCS(&od_cv, &cs, INFINITE); od_t[od_n++] = me; LeaveCriticalSection(&cs); break;
        case 4: AcquireSRWLockExclusive(&srw); od_t[od_n++] = me; Sleep(2); ReleaseSRWLockExclusive(&srw); break; case 5: EnterCriticalSection(&cs); od_t[od_n++] = me; Sleep(2); LeaveCriticalSection(&cs); break; case 6: case 7: WaitForSingleObject(od_h, INFINITE); od_t[InterlockedIncrement(&od_n) - 1] = me; break; case 8: WaitForSingleObject(od_h, INFINITE); od_t[od_n++] = me; Sleep(2); ReleaseMutex(od_h); break; default: { HANDLE two[2]; two[0] = od_h; two[1] = mx; WaitForMultipleObjects(2, two, FALSE, INFINITE); od_t[InterlockedIncrement(&od_n) - 1] = me; } } return 0;
}
static void grp_order(int arg)
{
    static const char *const n[] = { "WakeByAddressSingle", "WakeConditionVariable.SRW", "WakeConditionVariable.SRW_shared", "WakeConditionVariable.CS", "ReleaseSRWLockExclusive", "LeaveCriticalSection", "SetEvent.auto_reset", "ReleaseSemaphore_1", "ReleaseMutex", "SetEvent.auto_reset.WaitForMultipleObjects" }; int fast, r, i, j; (void)arg;
    for (fast = 0; fast < 2; fast++) for (i = 0; i < 10; i++) if ((!fast || (i != 4 && i != 5 && i != 8)) && CASE("%s%s", n[i], fast ? ".in_a_row" : "")) { o_[0] = 0; for (r = 0; r < 10; r++) { HANDLE t[4]; od_k = i; od_n = 0; memset(od_t, 0, sizeof od_t); InitializeSRWLock(&srw); InitializeCriticalSection(&cs); InitializeConditionVariable(&od_cv); mx = CreateEventW(NULL, 1, 0, NULL); od_h = i == 7 ? CreateSemaphoreW(NULL, 0, 9, NULL) : i == 8 ? CreateMutexW(NULL, 1, NULL) : CreateEventW(NULL, 0, 0, NULL); if (i == 4) AcquireSRWLockExclusive(&srw); if (i == 5) EnterCriticalSection(&cs);
        for (j = 0; j < 4; j++) { t[j] = CreateThread(NULL, 0, od_w, (void *)(INT_PTR)j, 0, NULL); Sleep(16); } if (i == 4) ReleaseSRWLockExclusive(&srw); else if (i == 5) LeaveCriticalSection(&cs); else if (i == 8) ReleaseMutex(od_h); else for (j = 0; j < 4; j++) { if (i == 0) WakeByAddressSingle((void *)&od_val); else if (i < 4) WakeConditionVariable(&od_cv); else if (i == 7) ReleaseSemaphore(od_h, 1, NULL); else SetEvent(od_h); if (!fast) Sleep(5); }
        if (WaitForMultipleObjects(4, t, TRUE, 1000)) { SAY(" %s+not_all", od_t); for (j = 0; j < 4; j++) { od_val = 1; WakeByAddressAll((void *)&od_val); WakeAllConditionVariable(&od_cv); SetEvent(od_h); if (i == 7) ReleaseSemaphore(od_h, 1, NULL); Sleep(5); } WaitForMultipleObjects(4, t, TRUE, 500); od_val = 0; } else SAY(" %s", od_t); for (j = 0; j < 4; j++) CloseHandle(t[j]); CloseHandle(od_h); CloseHandle(mx); DeleteCriticalSection(&cs); } put_row(); }
}
/* ==== env ==== */
static int env_count(const char *how)
{
    WCHAR *e = GetEnvironmentStringsW(), *p; SIZE_T total = 0; int n = 0, whole = 0; char *a, *q; int na = 0; SIZE_T ta = 0; if (!e) { printf("%s=GetEnvironmentStringsW NULL/%lu\n", how, GetLastError()); return 0; } for (p = e; *p; p += wcslen(p) + 1) { total += wcslen(p) + 1; if (!wcsncmp(p, L"Q1440_", 6)) { n++; if (wcslen(p) == 32009) whole++; } } a = GetEnvironmentStringsA(); if (a) for (q = a; *q; q += strlen(q) + 1) { ta += strlen(q) + 1; if (!strncmp(q, "Q1440_", 6)) na++; } printf("%s=W: %d of ours, %d whole, total %s; A: %d of ours, total %s\n", how, n, whole, total > 1280000 ? "more than 1,280,000" : "less", na, ta > 1280000 ? "more than 1,280,000" : a ? "less" : "NULL"); fflush(stdout); return n;
}
static void grp_env40(int arg)
{
    static WCHAR v[70000]; WCHAR n[20], me[MAX_PATH]; int i, k; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (k = 0; k < 2; k++) if (CASE("%s", k ? "set_in_lengths" : "40_variables")) { o_[0] = 0; if (!k) { int ok = 0, back = 0; DWORD e = 0; for (i = 0; i < 32000; i++) v[i] = L'x'; v[32000] = 0; for (i = 0; i < 40; i++) { _snwprintf(n, 20, L"Q1440_%02d", i); SetLastError(0); if (SetEnvironmentVariableW(n, v)) ok++; else if (!e) e = GetLastError(); } for (i = 0; i < 40; i++) { _snwprintf(n, 20, L"Q1440_%02d", i); if (GetEnvironmentVariableW(n, NULL, 0) == 32001) back++; } SAY("SetEnvironmentVariableW: %d of 40 (error %lu), read back %d;", ok, e, back); { WCHAR *s = GetEnvironmentStringsW(), *p; int c = 0; for (p = s; p && *p; p += wcslen(p) + 1) if (!wcsncmp(p, L"Q1440_", 6) && wcslen(p) == 32009) c++; SAY(" GetEnvironmentStringsW: %d", c); if (s) FreeEnvironmentStringsW(s); } put_row();
            run_lines("child_that_inherits", me, L" envcount", NULL, 5000); }
        else { static const DWORD l[] = { 32000, 32760, 32765, 32766, 32767, 32768, 40000, 65535, 65536 }; for (i = 0; i < 9; i++) { DWORD j; BOOL b; for (j = 0; j < l[i]; j++) v[j] = L'y'; v[j] = 0; SetLastError(0); b = SetEnvironmentVariableW(L"Q1440L", v); SAY(" %lu=%d/%lu read back %lu;", l[i], b, b ? 0 : GetLastError(), GetEnvironmentVariableW(L"Q1440L", NULL, 0)); SetEnvironmentVariableW(L"Q1440L", NULL); } put_row(); } }
}
static const Group groups[] = { { "suspended", grp_suspended, 0, 0, 40000 }, { "order", grp_order, 0, 0, 40000 }, { "env", grp_env40, 0, 0, 8000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; if (argc > 1 && !strcmp(argv[1], "envcount")) { env_count("sees"); return 0; } return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440fair"); }
