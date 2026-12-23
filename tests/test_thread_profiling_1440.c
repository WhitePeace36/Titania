/*
 * EnableThreadProfiling, DisableThreadProfiling, QueryThreadProfiling, ReadThreadProfilingData and ntdll's Rtl* versions.
 * recorded(): the answers of Windows 11 26100 without a counter driver (rows q1440.profile.* of sweep189, part AJ of
 * RUN16-ANSWERS.md, and the lines of kernel32_win10_txf_543.c that ran there). The rest: CycleTime against
 * QueryThreadCycleTime, real context switches, threads that end while profiled, handles used by other threads, one state for
 * kernel32 and ntdll. NTSTATUS values: rows q1440.rtlprofile.* and q1440.proflines.* of sweep192, part AO.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"

static LONG g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); InterlockedIncrement(&g_fail); } } while (0)
#define SENT ((HANDLE)(ULONG_PTR)0x5E475E47)
#define LE 0x13572468u

typedef struct {
    WORD Size; BYTE Version, HwCountersCount; DWORD ContextSwitchCount; DWORD64 WaitReasonBitMap, CycleTime; DWORD RetryCount, Reserved;
    struct { DWORD Type, Reserved; DWORD64 Value; } Hw[16];
} Perf;
_Static_assert(sizeof(Perf) == 288, "PERFORMANCE_DATA");
static DWORD (WINAPI *pEnable)(HANDLE, DWORD, DWORD64, HANDLE *), (WINAPI *pDisable)(HANDLE), (WINAPI *pQuery)(HANDLE, BOOLEAN *), (WINAPI *pRead)(HANDLE, DWORD, Perf *);
static LONG (WINAPI *rEnable)(HANDLE, ULONG, DWORD64, HANDLE *), (WINAPI *rDisable)(HANDLE), (WINAPI *rQuery)(HANDLE, BOOLEAN *), (WINAPI *rRead)(HANDLE, ULONG, Perf *);

static __thread void *jb[5];
static __thread volatile BOOL armed;
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && armed) { armed = FALSE; __builtin_longjmp(jb, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}
/* did the call raise C0000005? */
#define RAISES(call) ({ volatile BOOL r_ = FALSE; armed = TRUE; if (!__builtin_setjmp(jb)) { (void)(call); armed = FALSE; } else r_ = TRUE; r_; })

static void fresh(Perf *p) { memset(p, 0xCC, sizeof *p); p->Size = sizeof *p; p->Version = 1; }
/* bytes from..end of p are as fresh() left them */
static BOOL untouched(const Perf *p, size_t from, size_t end)
{
    for (; from < end; from++) if (((const BYTE *)p)[from] != 0xCC) return FALSE;
    return TRUE;
}
static int query(HANDLE t) { BOOLEAN b = 0xCC; DWORD e = pQuery(t, &b); return e ? (b == 0xCC ? -(int)e : 9999) : b; }   /* FALSE, TRUE, or minus the error */

static void reads(HANDLE h, BOOL dispatch, const char *what)
{
    Perf p; DWORD fl;
    for (fl = 0; fl < 4; fl++) {
        fresh(&p);
        CHECK(pRead(h, fl, &p) == 0 && p.Size == sizeof p && p.Version == 1, "%s, read flags %lu", what, (unsigned long)fl);
        CHECK(fl & 2 ? p.HwCountersCount == 0 : p.HwCountersCount == 0xCC, "%s, read flags %lu: %u", what, (unsigned long)fl, p.HwCountersCount);
        if (!(fl & 1)) CHECK(p.ContextSwitchCount == 0xCCCCCCCC, "%s, read flags %lu", what, (unsigned long)fl);
        else CHECK(dispatch ? p.ContextSwitchCount >= 1 && p.ContextSwitchCount < 100000 : p.ContextSwitchCount == 0, "%s: %lu switches", what, (unsigned long)p.ContextSwitchCount);
        /* recorded: 0, but 10h (a Sleep since the last such read) for read flags 1 of a dispatch handle, which Titania does not track */
        if (dispatch && fl == 1) CHECK(p.WaitReasonBitMap != 0xCCCCCCCCCCCCCCCCull, "%s", what);
        else CHECK(p.WaitReasonBitMap == 0, "%s, read flags %lu: %llX", what, (unsigned long)fl, (unsigned long long)p.WaitReasonBitMap);
        CHECK(p.CycleTime && p.CycleTime < 1ull << 48 && p.RetryCount == 0, "%s, read flags %lu", what, (unsigned long)fl);
        CHECK(untouched(&p, 28, sizeof p), "%s, read flags %lu: more than 28 bytes written", what, (unsigned long)fl);
    }
    memset(&p, 0xCC, sizeof p);
    CHECK(pRead(h, 3, &p) == 1784 && untouched(&p, 0, sizeof p), "%s: Size and Version not set", what);
}
static DWORD WINAPI sleeps(void *p) { (void)p; Sleep(200); return 0; }
static DWORD WINAPI raise_enable(void *unused)
{
    HANDLE h = SENT; (void)unused;
    CHECK(RAISES(pEnable(GetCurrentThread(), 0, 0, NULL)));
    /* it was on by then */
    CHECK(query(GetCurrentThread()) == TRUE && pEnable(GetCurrentThread(), 0, 0, &h) == 4206 && h == SENT);
    CHECK(pEnable(GetCurrentThread(), 1, 1, &h) == 4206 && h == SENT);
    return 0;
}
static void recorded(void)
{
    static const DWORD64 good[] = { 0, 1, 0xF, 0xFFFF }, bad[] = { 0x10000, 1ull << 63 };
    HANDLE real, h, ev = CreateEventW(NULL, TRUE, FALSE, NULL), run, susp, lim, t; DWORD id, f; int i, k; char what[80]; Perf p;
    PROCESS_INFORMATION pi = { 0 }; STARTUPINFOW si = { sizeof si }; WCHAR cmd[MAX_PATH + 16];
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &real, 0, FALSE, DUPLICATE_SAME_ACCESS);
    SetLastError(LE);
    for (k = 0; k < 2; k++) for (f = 0; f < 2; f++) for (i = 0; i < 4; i++) {
        t = k ? real : GetCurrentThread(); h = SENT;
        snprintf(what, sizeof what, "own thread%s, flags %lu, counters %llX", k ? " (real handle)" : "", (unsigned long)f, (unsigned long long)good[i]);
        CHECK(query(t) == FALSE, "%s", what);
        CHECK(pEnable(t, f, good[i], &h) == 0 && h != SENT && h, "%s", what);
        CHECK(query(t) == TRUE, "%s", what);
        Sleep(1);
        reads(h, f == 1, what);
        { HANDLE h2 = SENT; CHECK(pEnable(t, f, good[i], &h2) == 4206 && h2 == SENT, "%s: enabled again", what); }
        CHECK(pDisable(h) == 0 && query(t) == FALSE, "%s", what);
        CHECK(pDisable(h) == 4212 && query(t) == FALSE, "%s: disabled again", what);
    }
    run = CreateThread(NULL, 0, sleeps, NULL, 0, NULL);
    susp = CreateThread(NULL, 0, sleeps, NULL, CREATE_SUSPENDED, &id);
    lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, id);
    GetModuleFileNameW(NULL, cmd + 1, MAX_PATH); cmd[0] = '"'; wcscat(cmd, L"\" child");
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "error %lu", GetLastError());
    SetLastError(LE);
    {
        const struct { const char *name; HANDLE h; DWORD enable; int query; } o[] = {
            { "another thread", run, 50, FALSE }, { "a suspended thread", susp, 50, FALSE }, { "a limited handle", lim, 5, -5 },
            { "a thread of another process", pi.hThread, 50, FALSE }, { "NULL", NULL, 6, -6 }, { "an event", ev, 6, -6 }, { "own thread", GetCurrentThread(), 0, FALSE } };
        for (k = 0; k < 7; k++) {
            CHECK(query(o[k].h) == o[k].query, "%s: %d", o[k].name, query(o[k].h));
            h = SENT;
            if (o[k].enable) for (f = 0; f < 2; f++) for (i = 0; i < 3; i++) CHECK(pEnable(o[k].h, f, good[i], &h) == o[k].enable && h == SENT, "%s, flags %lu", o[k].name, (unsigned long)f);
            /* the flags and counters are looked at first */
            for (f = 0; f < 2; f++) for (i = 0; i < 2; i++) CHECK(pEnable(o[k].h, f, bad[i], &h) == 87 && h == SENT, "%s", o[k].name);
            CHECK(pEnable(o[k].h, 2, 0, &h) == 87 && pEnable(o[k].h, 0xFFFFFFFF, 0, &h) == 87 && h == SENT, "%s", o[k].name);
            CHECK(query(o[k].h) == o[k].query, "%s", o[k].name);
        }
    }
    CHECK(pDisable(NULL) == 998);
    fresh(&p);   /* the bitmap is written before the handle is used */
    CHECK(RAISES(pRead(NULL, 1, &p)) && p.WaitReasonBitMap == 0 && untouched(&p, 3, 8) && untouched(&p, 16, sizeof p));
    CHECK(pQuery(GetCurrentThread(), NULL) == 998 && pQuery(GetCurrentThread(), (BOOLEAN *)0x1234) == 998);
    fresh(&p); p.Version = 2; CHECK(pRead(NULL, 1, &p) == 87 && untouched(&p, 3, sizeof p));
    fresh(&p); p.Size = 16; CHECK(pRead(NULL, 1, &p) == 1784 && untouched(&p, 3, sizeof p));
    fresh(&p); CHECK(pRead(NULL, 8, &p) == 87 && untouched(&p, 3, sizeof p));
    CHECK(RAISES(pRead(NULL, 3, (Perf *)0x1234)));
    CHECK(GetLastError() == LE, "the last error changed: %lu", GetLastError());
    t = CreateThread(NULL, 0, raise_enable, NULL, 0, NULL); WaitForSingleObject(t, 20000); CloseHandle(t);
    TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    ResumeThread(susp); WaitForSingleObject(susp, 20000); WaitForSingleObject(run, 20000);
    CloseHandle(run); CloseHandle(susp); CloseHandle(lim); CloseHandle(ev); CloseHandle(real);
}

static volatile unsigned g_sink;
static void burn(void) { unsigned i, x = 1; for (i = 0; i < 3000000; i++) x = x * 1103515245u + 12345u; g_sink = x; }
static ULONG64 cycles(HANDLE t) { ULONG64 c = 0; CHECK(QueryThreadCycleTime(t, &c)); return c; }

static HANDLE g_step[2], g_prof;
static ULONG64 g_q[2];
static DWORD WINAPI profiled(void *unused)
{
    int i; (void)unused;
    g_q[0] = cycles(GetCurrentThread());
    CHECK(pEnable(GetCurrentThread(), 1, 0, &g_prof) == 0);
    g_q[1] = cycles(GetCurrentThread());
    for (i = 0; i < 20; i++) Sleep(1);
    burn();
    SignalObjectAndWait(g_step[0], g_step[1], 20000, FALSE);
    return 0;
}
/* CycleTime counts what QueryThreadCycleTime counts, from the start of the profiling; the switches are real */
static void counts(void)
{
    ULONG64 q0 = cycles(GetCurrentThread()), q1, q2, q3, last = 0; HANDLE h = NULL, t; Perf p; int i;
    CHECK(pEnable(GetCurrentThread(), 1, 0, &h) == 0);
    q1 = cycles(GetCurrentThread());
    for (i = 0; i < 6; i++) {
        if (i % 2) burn(); else Sleep(10);
        q2 = cycles(GetCurrentThread()); fresh(&p);
        CHECK(pRead(h, i % 2, &p) == 0);
        q3 = cycles(GetCurrentThread());
        CHECK(p.CycleTime >= q2 - q1 && p.CycleTime <= q3 - q0 && p.CycleTime > last, "own thread, read %d: %llu, QueryThreadCycleTime %llu to %llu, before %llu",
              i, (unsigned long long)p.CycleTime, (unsigned long long)(q2 - q1), (unsigned long long)(q3 - q0), (unsigned long long)last);
        last = p.CycleTime;
    }
    for (i = 0; i < 20; i++) Sleep(1);
    fresh(&p);
    CHECK(pRead(h, 1, &p) == 0 && p.ContextSwitchCount >= 23 && p.ContextSwitchCount < 100000, "%lu switches in 23 sleeps", (unsigned long)p.ContextSwitchCount);
    CHECK(pDisable(h) == 0);
    /* another thread's handle (not recorded on Windows) */
    g_step[0] = CreateEventW(NULL, FALSE, FALSE, NULL); g_step[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
    t = CreateThread(NULL, 0, profiled, NULL, 0, NULL);
    CHECK(WaitForSingleObject(g_step[0], 20000) == WAIT_OBJECT_0);
    CHECK(query(t) == TRUE && query(GetCurrentThread()) == FALSE);
    q2 = cycles(t); fresh(&p);
    CHECK(pRead(g_prof, 3, &p) == 0);
    q3 = cycles(t);
    CHECK(p.CycleTime >= q2 - g_q[1] && p.CycleTime <= q3 - g_q[0], "another thread: %llu, QueryThreadCycleTime %llu to %llu",
          (unsigned long long)p.CycleTime, (unsigned long long)(q2 - g_q[1]), (unsigned long long)(q3 - g_q[0]));
    CHECK(p.ContextSwitchCount >= 20 && p.ContextSwitchCount < 100000, "another thread: %lu switches in 20 sleeps", (unsigned long)p.ContextSwitchCount);
    last = p.CycleTime; i = (int)p.ContextSwitchCount;
    SetEvent(g_step[1]); WaitForSingleObject(t, 20000);
    fresh(&p);   /* ended, still profiled: what it used stays */
    CHECK(pRead(g_prof, 1, &p) == 0 && p.CycleTime >= last && p.ContextSwitchCount >= (DWORD)i, "an ended thread: %llu after %llu", (unsigned long long)p.CycleTime, (unsigned long long)last);
    CHECK(pDisable(g_prof) == 0);
    CloseHandle(t); CloseHandle(g_step[0]); CloseHandle(g_step[1]);
}

/* Programs read these per frame and thread: one system call each, as GetThreadTimes is. Bug: the x64 thread clock came back
 * from the vDSO as a signal, three to five times that. In cycles of this thread, the least of 100 short stretches. */
static void cheap(void)
{
    HANDLE h = NULL, me = GetCurrentThread(); ULONG64 best[3] = { ~0ull, ~0ull, ~0ull }; int i, j, k; FILETIME f[4]; Perf p;
    CHECK(pEnable(me, 0, 0, &h) == 0);
    fresh(&p);
    for (i = 0; i < 100; i++) for (k = 0; k < 3; k++) {
        ULONG64 a = cycles(me), b, x = 0;
        for (j = 0; j < 100; j++) if (k == 0) GetThreadTimes(me, &f[0], &f[1], &f[2], &f[3]); else if (k == 1) QueryThreadCycleTime(me, &x); else pRead(h, 0, &p);
        b = cycles(me) - a;
        if (b < best[k]) best[k] = b;
    }
    CHECK(best[1] * 2 < best[0] * 5 && best[2] * 2 < best[0] * 5, "cycles a call: GetThreadTimes %llu, QueryThreadCycleTime %llu, ReadThreadProfilingData %llu",
          (unsigned long long)best[0] / 100, (unsigned long long)best[1] / 100, (unsigned long long)best[2] / 100);
    CHECK(pDisable(h) == 0);
}

static DWORD WINAPI ends_enabled(void *unused)
{
    HANDLE h = NULL; Perf p; (void)unused;
    CHECK(query(GetCurrentThread()) == FALSE, "a new thread is profiled");
    CHECK(pEnable(GetCurrentThread(), 1, 1, &h) == 0);
    fresh(&p); CHECK(pRead(h, 3, &p) == 0);
    return 0;
}
static DWORD WINAPI waits_enabled(void *unused)
{
    (void)unused;
    CHECK(pEnable(GetCurrentThread(), 1, 1, &g_prof) == 0);
    SetEvent(g_step[0]); Sleep(INFINITE);
    return 0;
}
static void ending(void)
{
    DWORD before = 0, after = 0; int i, k; HANDLE t[8]; Perf p;
    g_step[0] = CreateEventW(NULL, FALSE, FALSE, NULL);   /* ended by another thread: its handle still works */
    t[0] = CreateThread(NULL, 0, waits_enabled, NULL, 0, NULL); WaitForSingleObject(g_step[0], 20000);
    CHECK(TerminateThread(t[0], 1) && WaitForSingleObject(t[0], 20000) == WAIT_OBJECT_0);
    fresh(&p); CHECK(pRead(g_prof, 3, &p) == 0 && p.CycleTime && p.CycleTime < 1ull << 48 && p.ContextSwitchCount < 100000, "%llu, %lu", (unsigned long long)p.CycleTime, (unsigned long)p.ContextSwitchCount);
    CHECK(pDisable(g_prof) == 0 && query(GetCurrentThread()) == FALSE);
    CloseHandle(t[0]); CloseHandle(g_step[0]);
    GetProcessHandleCount(GetCurrentProcess(), &before);
    for (i = 0; i < 100; i++) {
        for (k = 0; k < 8; k++) CHECK((t[k] = CreateThread(NULL, 0, ends_enabled, NULL, 0, NULL)) != NULL);
        WaitForMultipleObjects(8, t, TRUE, 20000);
        for (k = 0; k < 8; k++) CloseHandle(t[k]);
    }
    GetProcessHandleCount(GetCurrentProcess(), &after);
    CHECK(after < before + 300, "800 threads that ended while profiled left %lu handles", (unsigned long)(after - before));
}

/* another thread gets the value of a handle this one has disabled: disabling it again is not the other's affair */
static DWORD WINAPI holds(void *unused)
{
    (void)unused;
    CHECK(pEnable(GetCurrentThread(), 0, 0, &g_prof) == 0);
    SignalObjectAndWait(g_step[0], g_step[1], 20000, FALSE);
    CHECK(query(GetCurrentThread()) == TRUE, "disabled by another thread's second DisableThreadProfiling");
    CHECK(pDisable(g_prof) == 0);
    return 0;
}
/* another thread disables this one twice, and the second handle has the value of the first: both times it is off (what
 * Windows answers to another thread is not recorded) */
static DWORD WINAPI held_twice(void *unused)
{
    static HANDLE e[1100];
    HANDLE first;
    int i, n = 0;
    (void)unused;
    CHECK(pEnable(GetCurrentThread(), 0, 0, &g_prof) == 0);
    first = g_prof;
    SignalObjectAndWait(g_step[0], g_step[1], 20000, FALSE);
    CHECK(query(GetCurrentThread()) == FALSE);
    /* Titania hands a thread every 64th value and the closed ones in turn: take all, until one is of the next row, and give
     * back the one that is wanted */
    do e[n] = CreateEventW(NULL, FALSE, FALSE, NULL); while (!(((ULONG_PTR)e[n++] ^ (ULONG_PTR)first) & 0xFC) && n < 1100);
    for (i = 0; i < n; i++) if (e[i] == first) { CloseHandle(e[i]); e[i] = NULL; }
    CHECK(pEnable(GetCurrentThread(), 0, 0, &g_prof) == 0 && g_prof == first, "%p, not %p again after %d events", g_prof, first, n);
    SignalObjectAndWait(g_step[0], g_step[1], 20000, FALSE);
    CHECK(query(GetCurrentThread()) == FALSE, "still profiled");
    for (i = 0; i < n; i++) if (e[i]) CloseHandle(e[i]);
    return 0;
}
static void reused(void)
{
    HANDLE h = NULL, t;
    int i;
    g_step[0] = CreateEventW(NULL, FALSE, FALSE, NULL); g_step[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
    t = CreateThread(NULL, 0, holds, NULL, CREATE_SUSPENDED, NULL);
    CHECK(pEnable(GetCurrentThread(), 0, 0, &h) == 0 && pDisable(h) == 0);
    ResumeThread(t); WaitForSingleObject(g_step[0], 20000);
    CHECK(pDisable(h) == 4212, "%s", h == g_prof ? "the value names another thread's now" : "");
    SetEvent(g_step[1]); WaitForSingleObject(t, 20000); CloseHandle(t);
    t = CreateThread(NULL, 0, held_twice, NULL, 0, NULL);
    for (i = 0; i < 2; i++) {
        WaitForSingleObject(g_step[0], 20000);
        CHECK(pDisable(g_prof) == 0, "another thread's handle, time %d", i + 1);
        SetEvent(g_step[1]);
    }
    WaitForSingleObject(t, 20000);
    CloseHandle(t); CloseHandle(g_step[0]); CloseHandle(g_step[1]);
}

/* reads by two threads while the owner disables and enables, and ends */
static HANDLE volatile g_shared;
static volatile LONG g_stop, g_reads;
static DWORD WINAPI reader(void *arg)
{
    Perf p;
    while (!g_stop) {
        fresh(&p);
        DWORD e = pRead(g_shared, 3, &p);
        CHECK(e == 0 || e == 6, "%lu", (unsigned long)e);
        if (!e) { InterlockedIncrement(&g_reads); CHECK(p.CycleTime < 1ull << 48 && untouched(&p, 28, sizeof p), "%llu", (unsigned long long)p.CycleTime); }
        if (arg) SwitchToThread();
    }
    return 0;
}
static DWORD WINAPI switcher(void *arg)
{
    int i, n = arg ? 40 : 400;
    for (i = 0; i < n; i++) {
        HANDLE h = NULL;
        CHECK(pEnable(GetCurrentThread(), 1, 0, &h) == 0);
        g_shared = h;
        if (i % 16 == 0) Sleep(1);
        if (!arg || i + 1 < n) CHECK(pDisable(h) == 0);
    }
    return 0;
}
static void race(void)
{
    HANDLE r[2], w; int i;
    g_shared = SENT;
    for (i = 0; i < 2; i++) r[i] = CreateThread(NULL, 0, reader, (void *)(ULONG_PTR)i, 0, NULL);
    for (i = 0; i < 20; i++) { w = CreateThread(NULL, 0, switcher, (void *)(ULONG_PTR)(i % 4 != 0), 0, NULL); WaitForSingleObject(w, 20000); CloseHandle(w); }
    g_stop = 1;
    WaitForMultipleObjects(2, r, TRUE, 20000); CloseHandle(r[0]); CloseHandle(r[1]);
    CHECK(g_reads > 0);
}

/* kernel32 and ntdll share one state */
static void ntdll(void)
{
    HANDLE h = SENT, h2 = SENT; BOOLEAN b = 0xCC; Perf p;
    CHECK(rEnable(GetCurrentThread(), 1, 1, &h) >= 0 && h != SENT);
    CHECK(rQuery(GetCurrentThread(), &b) >= 0 && b == TRUE && query(GetCurrentThread()) == TRUE);
    CHECK(pEnable(GetCurrentThread(), 1, 1, &h2) == 4206 && rEnable(GetCurrentThread(), 1, 1, &h2) < 0 && h2 == SENT);
    fresh(&p); CHECK(rRead(h, 3, &p) >= 0 && p.CycleTime && p.CycleTime < 1ull << 48 && p.HwCountersCount == 0 && untouched(&p, 28, sizeof p));
    fresh(&p); CHECK(pRead(h, 3, &p) == 0 && p.CycleTime);
    memset(&p, 0xCC, sizeof p); CHECK(rRead(h, 3, &p) < 0 && untouched(&p, 0, sizeof p));
    CHECK(rDisable(h) >= 0 && rQuery(GetCurrentThread(), &b) >= 0 && b == FALSE && query(GetCurrentThread()) == FALSE);
    CHECK(rDisable(h) < 0 && rDisable(NULL) < 0);
    CHECK(rEnable(GetCurrentThread(), 2, 0, &h2) < 0 && rEnable(NULL, 0, 0, &h2) < 0 && h2 == SENT);
    CHECK(rDisable(NULL) == (LONG)0xC0000005);   /* returned, not raised */
    /* the flags are looked at first, then the counters, then the thread */
    CHECK(rEnable(GetCurrentThread(), 2, 0, &h2) == (LONG)0xC00000F0 && rEnable(GetCurrentThread(), 0xFFFFFFFF, 0x10000, &h2) == (LONG)0xC00000F0 && h2 == SENT);
    CHECK(rEnable(GetCurrentThread(), 1, 0x10000, &h2) == (LONG)0xC00000F1 && rEnable(NULL, 0, 0x10000, &h2) == (LONG)0xC00000F1 && h2 == SENT);
    h = OpenThread(0x400 /* THREAD_SET_LIMITED_INFORMATION */, FALSE, GetCurrentThreadId());
    CHECK(h && rEnable(h, 0, 0, &h2) == (LONG)0xC0000022 && pEnable(h, 0, 0, &h2) == 5 && h2 == SENT);
    CloseHandle(h);
    h = OpenThread(THREAD_SET_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(h && rEnable(h, 0, 0, &h2) == 0 && rDisable(h2) == 0);
    CloseHandle(h);
}
#ifdef __i386__
static void arity(void)
{
    unsigned z[5] = { 0, 2, 0, 0, 0 }, eax; Perf p; unsigned rd[3] = { 0, 8, (unsigned)(uintptr_t)&p };
    fresh(&p);
    CHECK(abi32_esp_drift(pEnable, z, 5, 0, &eax) == 0 && abi32_esp_drift(rEnable, z, 5, 0, &eax) == 0);
    CHECK(abi32_esp_drift(pDisable, z, 1, 0, &eax) == 0 && abi32_esp_drift(rDisable, z, 1, 0, &eax) == 0);
    CHECK(abi32_esp_drift(pQuery, z, 2, 0, &eax) == 0 && abi32_esp_drift(rQuery, z, 2, 0, &eax) == 0);
    CHECK(abi32_esp_drift(pRead, rd, 3, 0, &eax) == 0 && abi32_esp_drift(rRead, rd, 3, 0, &eax) == 0);
}
#endif

int main(int argc, char **argv)
{
    HMODULE k = GetModuleHandleW(L"kernel32.dll"), n = GetModuleHandleW(L"ntdll.dll"); (void)argv;
    if (argc > 1) return 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    *(FARPROC *)&pEnable = GetProcAddress(k, "EnableThreadProfiling"); *(FARPROC *)&pDisable = GetProcAddress(k, "DisableThreadProfiling");
    *(FARPROC *)&pQuery = GetProcAddress(k, "QueryThreadProfiling"); *(FARPROC *)&pRead = GetProcAddress(k, "ReadThreadProfilingData");
    *(FARPROC *)&rEnable = GetProcAddress(n, "RtlEnableThreadProfiling"); *(FARPROC *)&rDisable = GetProcAddress(n, "RtlDisableThreadProfiling");
    *(FARPROC *)&rQuery = GetProcAddress(n, "RtlQueryThreadProfiling"); *(FARPROC *)&rRead = GetProcAddress(n, "RtlReadThreadProfilingData");
    if (!pEnable || !pDisable || !pQuery || !pRead || !rEnable || !rDisable || !rQuery || !rRead) { printf("FAIL: missing export\n"); return 1; }
    AddVectoredExceptionHandler(1, on_av);
    recorded(); counts(); cheap(); ending(); reused(); race(); ntdll();
#ifdef __i386__
    arity();
#endif
    if (g_fail) { printf("TEST_THREAD_PROFILING_1440 FAILED (%ld)\n", (long)g_fail); return 1; }
    printf("TEST_THREAD_PROFILING_1440 OK\n");
    return 0;
}
