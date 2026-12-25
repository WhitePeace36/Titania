/*
 * Regression test for T-L-MFCLOCK:
 *   src/mfsession.cpp PresentationClock::poll_proc must not poll every 15.625 ms when running
 *   with a non-system time source (empty timers_, rate == 0, or sleeping toward a future timer),
 *   and must wake immediately on timer add/cancel, rate change, pause/resume, stop, and shutdown.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include "thread_wakes.h"

#ifndef PRESENTATION_CURRENT_POSITION
#define PRESENTATION_CURRENT_POSITION ((LONGLONG)0x7fffffffffffffffLL)
#endif

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

static LONGLONG qpc_100ns(void)
{
    static LARGE_INTEGER freq;
    LARGE_INTEGER now;
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return (LONGLONG)(((double)now.QuadPart * 10000000.0) / (double)freq.QuadPart);
}

static ULONGLONG now_ms(void) { return GetTickCount64(); }

/* ---- Real-time non-system IMFPresentationTimeSource + IMFClockStateSink ---- */
typedef struct {
    IMFPresentationTimeSource ts;
    IMFClockStateSink cs;
    LONG ref;
    CRITICAL_SECTION lock;
    MFCLOCK_STATE state;
    LONGLONG start_sys;
    LONGLONG start_time;
    LONGLONG paused_time;
    float rate;
    volatile LONG corr_calls;
    HANDLE corr_ev;
} RealCustomTS;

static RealCustomTS *rts_from_ts(IMFPresentationTimeSource *i)
{ return (RealCustomTS *)((char *)i - offsetof(RealCustomTS, ts)); }
static RealCustomTS *rts_from_cs(IMFClockStateSink *i)
{ return (RealCustomTS *)((char *)i - offsetof(RealCustomTS, cs)); }

static LONGLONG rts_time_locked(RealCustomTS *c, LONGLONG sys)
{
    if (c->state == MFCLOCK_STATE_RUNNING)
        return c->start_time + (LONGLONG)((double)(sys - c->start_sys) * (double)c->rate);
    if (c->state == MFCLOCK_STATE_PAUSED)
        return c->paused_time;
    return 0;
}

static HRESULT WINAPI rts_qi(IMFPresentationTimeSource *i, REFIID riid, void **out)
{
    RealCustomTS *c = rts_from_ts(i);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClock) ||
        IsEqualIID(riid, &IID_IMFPresentationTimeSource)) {
        *out = &c->ts;
        InterlockedIncrement(&c->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFClockStateSink)) {
        *out = &c->cs;
        InterlockedIncrement(&c->ref);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI rts_addref(IMFPresentationTimeSource *i) { return (ULONG)InterlockedIncrement(&rts_from_ts(i)->ref); }
static ULONG WINAPI rts_rel(IMFPresentationTimeSource *i) { return (ULONG)InterlockedDecrement(&rts_from_ts(i)->ref); }
static HRESULT WINAPI rts_get_chars(IMFPresentationTimeSource *i, DWORD *caps)
{
    (void)i;
    *caps = MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ; /* non-system time source */
    return S_OK;
}
static HRESULT WINAPI rts_get_corr(IMFPresentationTimeSource *i, DWORD r, LONGLONG *clk, MFTIME *sys)
{
    RealCustomTS *c = rts_from_ts(i);
    LONGLONG s = qpc_100ns();
    (void)r;
    InterlockedIncrement(&c->corr_calls);
    EnterCriticalSection(&c->lock);
    *clk = rts_time_locked(c, s);
    *sys = s;
    LeaveCriticalSection(&c->lock);
    if (c->corr_ev) SetEvent(c->corr_ev);
    return S_OK;
}
static HRESULT WINAPI rts_get_ck(IMFPresentationTimeSource *i, DWORD *k) { (void)i; *k = 0; return S_OK; }
static HRESULT WINAPI rts_get_state(IMFPresentationTimeSource *i, DWORD r, MFCLOCK_STATE *s)
{
    RealCustomTS *c = rts_from_ts(i);
    (void)r;
    EnterCriticalSection(&c->lock);
    *s = c->state;
    LeaveCriticalSection(&c->lock);
    return S_OK;
}
static HRESULT WINAPI rts_get_props(IMFPresentationTimeSource *i, MFCLOCK_PROPERTIES *p)
{
    (void)i;
    memset(p, 0, sizeof *p);
    p->qwClockFrequency = 10000000;
    return S_OK;
}
static HRESULT WINAPI rts_get_under(IMFPresentationTimeSource *i, IMFClock **out)
{ (void)i; *out = NULL; return E_NOINTERFACE; }

static IMFPresentationTimeSourceVtbl g_rts_ts_vtbl = {
    rts_qi, rts_addref, rts_rel,
    rts_get_chars, rts_get_corr, rts_get_ck, rts_get_state, rts_get_props, rts_get_under
};

static HRESULT WINAPI rts_cs_qi(IMFClockStateSink *i, REFIID riid, void **out)
{ return rts_qi(&rts_from_cs(i)->ts, riid, out); }
static ULONG WINAPI rts_cs_addref(IMFClockStateSink *i) { return (ULONG)InterlockedIncrement(&rts_from_cs(i)->ref); }
static ULONG WINAPI rts_cs_rel(IMFClockStateSink *i) { return (ULONG)InterlockedDecrement(&rts_from_cs(i)->ref); }
static HRESULT WINAPI rts_on_start(IMFClockStateSink *i, MFTIME sys, LONGLONG off)
{
    RealCustomTS *c = rts_from_cs(i);
    LONGLONG s = sys ? sys : qpc_100ns();
    EnterCriticalSection(&c->lock);
    if (off == PRESENTATION_CURRENT_POSITION)
        off = (c->state == MFCLOCK_STATE_PAUSED) ? c->paused_time : rts_time_locked(c, s);
    c->state = MFCLOCK_STATE_RUNNING;
    c->start_sys = s;
    c->start_time = off;
    LeaveCriticalSection(&c->lock);
    return S_OK;
}
static HRESULT WINAPI rts_on_stop(IMFClockStateSink *i, MFTIME sys)
{
    RealCustomTS *c = rts_from_cs(i);
    (void)sys;
    EnterCriticalSection(&c->lock);
    c->state = MFCLOCK_STATE_STOPPED;
    LeaveCriticalSection(&c->lock);
    return S_OK;
}
static HRESULT WINAPI rts_on_pause(IMFClockStateSink *i, MFTIME sys)
{
    RealCustomTS *c = rts_from_cs(i);
    LONGLONG s = sys ? sys : qpc_100ns();
    EnterCriticalSection(&c->lock);
    c->paused_time = rts_time_locked(c, s);
    c->state = MFCLOCK_STATE_PAUSED;
    LeaveCriticalSection(&c->lock);
    return S_OK;
}
static HRESULT WINAPI rts_on_restart(IMFClockStateSink *i, MFTIME sys)
{
    RealCustomTS *c = rts_from_cs(i);
    LONGLONG s = sys ? sys : qpc_100ns();
    EnterCriticalSection(&c->lock);
    c->start_time = c->paused_time;
    c->start_sys = s;
    c->state = MFCLOCK_STATE_RUNNING;
    LeaveCriticalSection(&c->lock);
    return S_OK;
}
static HRESULT WINAPI rts_on_rate(IMFClockStateSink *i, MFTIME sys, float rate)
{
    RealCustomTS *c = rts_from_cs(i);
    LONGLONG s = sys ? sys : qpc_100ns();
    EnterCriticalSection(&c->lock);
    if (c->state == MFCLOCK_STATE_RUNNING) {
        c->start_time = rts_time_locked(c, s);
        c->start_sys = s;
    }
    c->rate = rate;
    LeaveCriticalSection(&c->lock);
    return S_OK;
}
static IMFClockStateSinkVtbl g_rts_cs_vtbl = {
    rts_cs_qi, rts_cs_addref, rts_cs_rel,
    rts_on_start, rts_on_stop, rts_on_pause, rts_on_restart, rts_on_rate
};

static void rts_init(RealCustomTS *c)
{
    memset(c, 0, sizeof *c);
    c->ts.lpVtbl = &g_rts_ts_vtbl;
    c->cs.lpVtbl = &g_rts_cs_vtbl;
    c->ref = 1;
    c->state = MFCLOCK_STATE_INVALID;
    c->rate = 1.0f;
    c->corr_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    InitializeCriticalSection(&c->lock);
}

static void rts_destroy(RealCustomTS *c)
{
    if (c->corr_ev) CloseHandle(c->corr_ev);
    DeleteCriticalSection(&c->lock);
}

/* ---- Simple timer callback ---- */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    volatile LONG fired;
    HANDLE ev;
    int id;
    CRITICAL_SECTION *order_cs;
    int *order_buf;
    int *order_cnt;
    int order_target;
    HANDLE order_ev;
    /* Optional re-entrant action inside Invoke */
    IMFPresentationClock *reent_clk;
    IMFTimer *reent_timer;
    IUnknown *reent_cancel_key;
    /* Optional state verification inside Invoke */
    IUnknown *expect_state;
    volatile LONG state_matched;
} SimpleTimerCb;

static HRESULT WINAPI stc_qi(IMFAsyncCallback *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        *out = i;
        InterlockedIncrement(&((SimpleTimerCb *)i)->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stc_addref(IMFAsyncCallback *i) { return (ULONG)InterlockedIncrement(&((SimpleTimerCb *)i)->ref); }
static ULONG WINAPI stc_rel(IMFAsyncCallback *i) { return (ULONG)InterlockedDecrement(&((SimpleTimerCb *)i)->ref); }
static HRESULT WINAPI stc_gp(IMFAsyncCallback *i, DWORD *f, DWORD *q)
{ (void)i; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD; return S_OK; }
static HRESULT WINAPI stc_invoke(IMFAsyncCallback *i, IMFAsyncResult *res)
{
    SimpleTimerCb *cb = (SimpleTimerCb *)i;
    if (cb->expect_state && res) {
        IUnknown *st = NULL;
        if (SUCCEEDED(IMFAsyncResult_GetState(res, &st)) && st) {
            if (st == cb->expect_state) InterlockedIncrement(&cb->state_matched);
            IUnknown_Release(st);
        }
    }
    InterlockedIncrement(&cb->fired);
    if (cb->order_cs) {
        EnterCriticalSection(cb->order_cs);
        if (*cb->order_cnt < 4) cb->order_buf[(*cb->order_cnt)++] = cb->id;
        if (*cb->order_cnt >= cb->order_target && cb->order_ev) SetEvent(cb->order_ev);
        LeaveCriticalSection(cb->order_cs);
    }
    if (cb->reent_timer && cb->reent_cancel_key)
        IMFTimer_CancelTimer(cb->reent_timer, cb->reent_cancel_key);
    if (cb->reent_clk)
        IMFPresentationClock_Stop(cb->reent_clk);
    if (cb->ev) SetEvent(cb->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_stc_vtbl = { stc_qi, stc_addref, stc_rel, stc_gp, stc_invoke };

static void stc_init(SimpleTimerCb *cb, HANDLE ev, int id)
{
    memset(cb, 0, sizeof *cb);
    cb->iface.lpVtbl = &g_stc_vtbl;
    cb->ref = 1;
    cb->ev = ev;
    cb->id = id;
}

/* ---- Tracked guest IUnknown state for SetTimer AddRef/Release parity ---- */
typedef struct {
    IUnknown iface;
    LONG ref;
    volatile LONG addrefs;
    volatile LONG releases;
} TrackedState;

static HRESULT WINAPI tst_qi(IUnknown *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        TrackedState *s = (TrackedState *)i;
        InterlockedIncrement(&s->addrefs);
        InterlockedIncrement(&s->ref);
        *out = i;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tst_addref(IUnknown *i)
{
    TrackedState *s = (TrackedState *)i;
    InterlockedIncrement(&s->addrefs);
    return (ULONG)InterlockedIncrement(&s->ref);
}
static ULONG WINAPI tst_rel(IUnknown *i)
{
    TrackedState *s = (TrackedState *)i;
    InterlockedIncrement(&s->releases);
    return (ULONG)InterlockedDecrement(&s->ref);
}
static IUnknownVtbl g_tst_vtbl = { tst_qi, tst_addref, tst_rel };

typedef struct {
    IMFPresentationClock *clk;
    IMFPresentationTimeSource *src_a;
    IMFPresentationTimeSource *src_b;
    volatile LONG stop;
} SwitchArgs;

static DWORD WINAPI switch_ts_thread(void *arg)
{
    SwitchArgs *a = (SwitchArgs *)arg;
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        IMFPresentationClock_SetTimeSource(a->clk, (i & 1) ? a->src_a : a->src_b);
        Sleep(1);
    }
    return 0;
}

int main(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return 1;

    IMFPresentationClock *clk = NULL;
    IMFTimer *timer = NULL;
    IMFRateControl *rc = NULL;
    IMFShutdown *sd = NULL;
    RealCustomTS rts;
    rts_init(&rts);

    CHECK(MFCreatePresentationClock(&clk) == S_OK && clk != NULL, "MFCreatePresentationClock");
    CHECK(IMFPresentationClock_QueryInterface(clk, &IID_IMFTimer, (void **)&timer) == S_OK && timer != NULL, "QI IMFTimer");
    CHECK(IMFPresentationClock_QueryInterface(clk, &IID_IMFRateControl, (void **)&rc) == S_OK && rc != NULL, "QI IMFRateControl");
    CHECK(IMFPresentationClock_QueryInterface(clk, &IID_IMFShutdown, (void **)&sd) == S_OK && sd != NULL, "QI IMFShutdown");
    CHECK(IMFPresentationClock_SetTimeSource(clk, &rts.ts) == S_OK, "SetTimeSource(custom)");

    /* 1. Running with custom time source and NO timers: zero idle polling / zero GetCorrelatedTime */
    CHECK(IMFPresentationClock_Start(clk, 0) == S_OK, "Start(0) empty timers");
    InterlockedExchange(&rts.corr_calls, 0);
    {
        int w = thread_wakes_most(220);
        LONG calls = InterlockedCompareExchange(&rts.corr_calls, 0, 0);
        CHECK(w >= 0 && w <= 2, "Empty timers idle wakes=%d (expected <=2)", w);
        CHECK(calls == 0, "Empty timers GetCorrelatedTime calls=%ld (expected 0)", (long)calls);
    }

    /* 2. Pending timer with rate == 0.0f: zero idle polling / zero GetCorrelatedTime */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb;
        IUnknown *key = NULL;
        LONGLONG now = 0;
        stc_init(&cb, ev, 1);
        IMFPresentationClock_GetTime(clk, &now);
        ResetEvent(rts.corr_ev);
        CHECK(IMFTimer_SetTimer(timer, 0, now + 5000000LL, &cb.iface, NULL, &key) == S_OK, "SetTimer for rate=0");
        CHECK(WaitForSingleObject(rts.corr_ev, 500) == WAIT_OBJECT_0, "poll_proc sampled for rate=0 test");
        CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "SetRate(0.0)");
        Sleep(15);
        InterlockedExchange(&rts.corr_calls, 0);
        int w = thread_wakes_most(220);
        LONG calls = InterlockedCompareExchange(&rts.corr_calls, 0, 0);
        CHECK(w >= 0 && w <= 2, "rate=0 idle wakes=%d (expected <=2)", w);
        CHECK(calls == 0, "rate=0 GetCorrelatedTime calls=%ld (expected 0)", (long)calls);
        CHECK(cb.fired == 0, "rate=0 timer did not fire (fired=%ld)", (long)cb.fired);
        CHECK(IMFTimer_CancelTimer(timer, key) == S_OK, "CancelTimer after rate=0");
        IUnknown_Release(key);
        CloseHandle(ev);
        CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == S_OK, "SetRate(1.0) restore");
    }

    /* 3. Far-future timer sleeps directly without 15.625 ms ticks; wakes immediately on earlier timer, cancel, rate change */
    {
        HANDLE ev_far = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev_near = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb_far, cb_near;
        IUnknown *k_far = NULL, *k_near = NULL;
        LONGLONG now = 0;
        stc_init(&cb_far, ev_far, 10);
        stc_init(&cb_near, ev_near, 11);

        IMFPresentationClock_GetTime(clk, &now);
        ResetEvent(rts.corr_ev);
        CHECK(IMFTimer_SetTimer(timer, 0, now + 50000000LL, &cb_far.iface, NULL, &k_far) == S_OK, "SetTimer(+5s)");
        CHECK(WaitForSingleObject(rts.corr_ev, 500) == WAIT_OBJECT_0, "poll_proc sampled +5s timer");
        InterlockedExchange(&rts.corr_calls, 0);
        int w = thread_wakes_most(220);
        LONG calls = InterlockedCompareExchange(&rts.corr_calls, 0, 0);
        CHECK(w >= 0 && w <= 2, "Far +5s timer intermediate wakes=%d (expected <=2)", w);
        CHECK(calls == 0, "Far +5s timer intermediate GetCorrelatedTime=%ld (expected 0)", (long)calls);
        CHECK(cb_far.fired == 0, "Far +5s timer did not fire early");

        /* Add an earlier +40 ms timer while sleeping on +5s timer */
        IMFPresentationClock_GetTime(clk, &now);
        ULONGLONG t0 = now_ms();
        CHECK(IMFTimer_SetTimer(timer, 0, now + 400000LL, &cb_near.iface, NULL, &k_near) == S_OK, "SetTimer(+40ms)");
        DWORD wr = WaitForSingleObject(ev_near, 300);
        ULONGLONG dt = now_ms() - t0;
        CHECK(wr == WAIT_OBJECT_0, "Earlier +40ms timer fired while +5s timer pending (wr=%lu, dt=%llu)",
              (unsigned long)wr, (unsigned long long)dt);
        CHECK(dt >= 25 && dt <= 250, "Earlier +40ms timer latency reasonable (dt=%llums)", (unsigned long long)dt);
        CHECK(cb_far.fired == 0, "Far +5s timer still unfired after near timer");

        /* Cancel +5s timer: immediate return + parks with 0 wakeups */
        t0 = now_ms();
        CHECK(IMFTimer_CancelTimer(timer, k_far) == S_OK, "CancelTimer(+5s)");
        dt = now_ms() - t0;
        CHECK(dt < 50, "CancelTimer(+5s) returned promptly (dt=%llums)", (unsigned long long)dt);
        Sleep(15);
        InterlockedExchange(&rts.corr_calls, 0);
        w = thread_wakes_most(200);
        calls = InterlockedCompareExchange(&rts.corr_calls, 0, 0);
        CHECK(w >= 0 && w <= 2, "After cancel empty wakes=%d (expected <=2)", w);
        CHECK(calls == 0, "After cancel GetCorrelatedTime=%ld (expected 0)", (long)calls);

        IUnknown_Release(k_near);
        IUnknown_Release(k_far);
        CloseHandle(ev_near);
        CloseHandle(ev_far);
    }

    /* 3d. Rate acceleration wakes sleeping timer immediately (500ms at 1x -> ~48ms at 10x) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb;
        IUnknown *key = NULL;
        LONGLONG now = 0;
        stc_init(&cb, ev, 20);
        IMFPresentationClock_GetTime(clk, &now);
        ResetEvent(rts.corr_ev);
        CHECK(IMFTimer_SetTimer(timer, 0, now + 5000000LL, &cb.iface, NULL, &key) == S_OK, "SetTimer(+500ms)");
        CHECK(WaitForSingleObject(rts.corr_ev, 500) == WAIT_OBJECT_0, "poll_proc sampled +500ms timer");
        ULONGLONG t0 = now_ms();
        CHECK(IMFRateControl_SetRate(rc, FALSE, 10.0f) == S_OK, "SetRate(10.0)");
        DWORD wr = WaitForSingleObject(ev, 300);
        ULONGLONG dt = now_ms() - t0;
        CHECK(wr == WAIT_OBJECT_0 && dt < 220, "Rate 10x woke sleeping timer promptly (wr=%lu, dt=%llums)",
              (unsigned long)wr, (unsigned long long)dt);
        IUnknown_Release(key);
        CloseHandle(ev);
    }

    /* 3e. Reverse rate (-2.0x) fires descending in order */
    {
        CHECK(IMFPresentationClock_Stop(clk) == S_OK, "Stop before reverse");
        CHECK(IMFRateControl_SetRate(rc, FALSE, -2.0f) == S_OK, "SetRate(-2.0)");
        CHECK(IMFPresentationClock_Start(clk, 2000000LL) == S_OK, "Start(200ms) reverse");
        CRITICAL_SECTION ocs;
        InitializeCriticalSection(&ocs);
        int obuf[4] = {0}, ocnt = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb c1, c2;
        IUnknown *k1 = NULL, *k2 = NULL;
        stc_init(&c1, NULL, 1);
        stc_init(&c2, NULL, 2);
        c1.order_cs = c2.order_cs = &ocs;
        c1.order_buf = c2.order_buf = obuf;
        c1.order_cnt = c2.order_cnt = &ocnt;
        c1.order_target = c2.order_target = 2;
        c1.order_ev = c2.order_ev = ev;

        CHECK(IMFTimer_SetTimer(timer, 0, 1000000LL, &c1.iface, NULL, &k1) == S_OK, "SetTimer(100ms rev)");
        CHECK(IMFTimer_SetTimer(timer, 0, 1500000LL, &c2.iface, NULL, &k2) == S_OK, "SetTimer(150ms rev)");
        DWORD wr = WaitForSingleObject(ev, 400);
        EnterCriticalSection(&ocs);
        CHECK(wr == WAIT_OBJECT_0 && ocnt == 2 && obuf[0] == 2 && obuf[1] == 1,
              "Reverse -2x timers fired descending (wr=%lu, cnt=%d, [%d,%d])",
              (unsigned long)wr, ocnt, obuf[0], obuf[1]);
        LeaveCriticalSection(&ocs);
        IUnknown_Release(k1);
        IUnknown_Release(k2);
        CloseHandle(ev);
        DeleteCriticalSection(&ocs);
    }

    /* 4a. Pause freezes timer with 0 polling; Resume delivers it */
    {
        CHECK(IMFPresentationClock_Stop(clk) == S_OK, "Stop before pause/resume");
        CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == S_OK, "SetRate(1.0)");
        CHECK(IMFPresentationClock_Start(clk, 0) == S_OK, "Start(0) pause/resume");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb;
        IUnknown *key = NULL;
        stc_init(&cb, ev, 30);
        CHECK(IMFTimer_SetTimer(timer, 0, 600000LL, &cb.iface, NULL, &key) == S_OK, "SetTimer(+60ms)");
        Sleep(10);
        ULONGLONG t0 = now_ms();
        CHECK(IMFPresentationClock_Pause(clk) == S_OK, "Pause()");
        ULONGLONG dt = now_ms() - t0;
        CHECK(dt < 50, "Pause() returned promptly (dt=%llums)", (unsigned long long)dt);
        InterlockedExchange(&rts.corr_calls, 0);
        Sleep(100);
        LONG calls = InterlockedCompareExchange(&rts.corr_calls, 0, 0);
        CHECK(cb.fired == 0 && calls == 0, "Paused timer silent (fired=%ld, calls=%ld)", (long)cb.fired, (long)calls);

        CHECK(IMFPresentationClock_Start(clk, PRESENTATION_CURRENT_POSITION) == S_OK, "Resume()");
        CHECK(WaitForSingleObject(ev, 300) == WAIT_OBJECT_0, "Resumed timer fired");
        IUnknown_Release(key);
        CloseHandle(ev);
    }

    /* 4b. Stop under active +10s timer wakes immediately (< 50 ms) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb;
        IUnknown *key = NULL;
        LONGLONG now = 0;
        stc_init(&cb, ev, 40);
        IMFPresentationClock_GetTime(clk, &now);
        ResetEvent(rts.corr_ev);
        CHECK(IMFTimer_SetTimer(timer, 0, now + 100000000LL, &cb.iface, NULL, &key) == S_OK, "SetTimer(+10s) for Stop");
        CHECK(WaitForSingleObject(rts.corr_ev, 500) == WAIT_OBJECT_0, "poll_proc sampled +10s timer for Stop");
        ULONGLONG t0 = now_ms();
        CHECK(IMFPresentationClock_Stop(clk) == S_OK, "Stop() under +10s timer");
        ULONGLONG dt = now_ms() - t0;
        CHECK(dt < 50 && cb.fired == 0, "Stop() woke immediately without firing (dt=%llums, fired=%ld)",
              (unsigned long long)dt, (long)cb.fired);
        IUnknown_Release(key);
        CloseHandle(ev);
    }

    /* 4c. Shutdown under active +10s timer wakes immediately (< 50 ms) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb;
        IUnknown *key = NULL;
        MFSHUTDOWN_STATUS st = MFSHUTDOWN_INITIATED;
        stc_init(&cb, ev, 41);
        CHECK(IMFPresentationClock_Start(clk, 0) == S_OK, "Start(0) for Shutdown");
        ResetEvent(rts.corr_ev);
        CHECK(IMFTimer_SetTimer(timer, 0, 100000000LL, &cb.iface, NULL, &key) == S_OK, "SetTimer(+10s) for Shutdown");
        CHECK(WaitForSingleObject(rts.corr_ev, 500) == WAIT_OBJECT_0, "poll_proc sampled +10s timer for Shutdown");
        ULONGLONG t0 = now_ms();
        CHECK(IMFShutdown_Shutdown(sd) == S_OK, "Shutdown() under +10s timer");
        ULONGLONG dt = now_ms() - t0;
        CHECK(dt < 50 && cb.fired == 0, "Shutdown() woke immediately (dt=%llums, fired=%ld)",
              (unsigned long long)dt, (long)cb.fired);
        CHECK(IMFShutdown_GetShutdownStatus(sd, &st) == S_OK && st == MFSHUTDOWN_COMPLETED,
              "GetShutdownStatus == MFSHUTDOWN_COMPLETED (%d)", (int)st);
        IUnknown_Release(key);
        CloseHandle(ev);
    }

    IMFShutdown_Release(sd);
    IMFRateControl_Release(rc);
    IMFTimer_Release(timer);
    IMFPresentationClock_Release(clk);
    rts_destroy(&rts);

    /* 5. Re-entrant callback calling CancelTimer(sibling) + Stop() without deadlock */
    {
        IMFPresentationClock *clk2 = NULL;
        IMFTimer *tmr2 = NULL;
        RealCustomTS rts2;
        rts_init(&rts2);
        CHECK(MFCreatePresentationClock(&clk2) == S_OK && clk2, "MFCreatePresentationClock #2");
        CHECK(IMFPresentationClock_QueryInterface(clk2, &IID_IMFTimer, (void **)&tmr2) == S_OK && tmr2, "QI IMFTimer #2");
        CHECK(IMFPresentationClock_SetTimeSource(clk2, &rts2.ts) == S_OK, "SetTimeSource #2");
        CHECK(IMFPresentationClock_Start(clk2, 0) == S_OK, "Start #2");

        HANDLE ev_a = CreateEventW(NULL, TRUE, FALSE, NULL);
        SimpleTimerCb cb_a, cb_b;
        IUnknown *ka = NULL, *kb = NULL;
        stc_init(&cb_a, ev_a, 50);
        stc_init(&cb_b, NULL, 51);

        CHECK(IMFTimer_SetTimer(tmr2, 0, 150000LL, &cb_a.iface, NULL, &ka) == S_OK, "SetTimer reent A");
        CHECK(IMFTimer_SetTimer(tmr2, 0, 150000LL, &cb_b.iface, NULL, &kb) == S_OK, "SetTimer reent B");
        cb_a.reent_clk = clk2;
        cb_a.reent_timer = tmr2;
        cb_a.reent_cancel_key = kb;

        CHECK(WaitForSingleObject(ev_a, 300) == WAIT_OBJECT_0, "Re-entrant timer A fired");
        Sleep(25);
        CHECK(cb_a.fired == 1 && cb_b.fired == 0,
              "Re-entrant CancelTimer+Stop prevented B (a=%ld, b=%ld)", (long)cb_a.fired, (long)cb_b.fired);
        IUnknown_Release(ka);
        IUnknown_Release(kb);
        CloseHandle(ev_a);
        IMFTimer_Release(tmr2);
        IMFPresentationClock_Release(clk2);
        rts_destroy(&rts2);
    }

    /* 6. Review regression: SetTimeSource(srcB) after parked poll thread + concurrent SetTimeSource/SetTimer + non-null state AddRef/Release */
    {
        IMFPresentationClock *clk3 = NULL;
        IMFTimer *tmr3 = NULL;
        RealCustomTS rts_a, rts_b;
        rts_init(&rts_a);
        rts_init(&rts_b);
        CHECK(MFCreatePresentationClock(&clk3) == S_OK && clk3, "MFCreatePresentationClock #3");
        CHECK(IMFPresentationClock_QueryInterface(clk3, &IID_IMFTimer, (void **)&tmr3) == S_OK && tmr3, "QI IMFTimer #3");
        CHECK(IMFPresentationClock_SetTimeSource(clk3, &rts_a.ts) == S_OK, "SetTimeSource(srcA)");
        CHECK(IMFPresentationClock_Start(clk3, 0) == S_OK, "Start(srcA)");

        /* Park poll_proc on srcA by adding and cancelling a timer */
        {
            HANDLE ev0 = CreateEventW(NULL, TRUE, FALSE, NULL);
            SimpleTimerCb cb0;
            IUnknown *k0 = NULL;
            stc_init(&cb0, ev0, 60);
            ResetEvent(rts_a.corr_ev);
            CHECK(IMFTimer_SetTimer(tmr3, 0, 50000000LL, &cb0.iface, NULL, &k0) == S_OK, "SetTimer park srcA");
            CHECK(WaitForSingleObject(rts_a.corr_ev, 500) == WAIT_OBJECT_0, "poll_proc running on srcA");
            CHECK(IMFTimer_CancelTimer(tmr3, k0) == S_OK, "CancelTimer park srcA");
            IUnknown_Release(k0);
            CloseHandle(ev0);
        }

        /* Start rts_b running too so switching to it advances time */
        rts_on_start(&rts_b.cs, qpc_100ns(), 0);

        /* Concurrent SetTimeSource(srcA <-> srcB) racing SetTimer must never strand a timer */
        SwitchArgs sw = { clk3, &rts_a.ts, &rts_b.ts, 0 };
        HANDLE th = CreateThread(NULL, 0, switch_ts_thread, &sw, 0, NULL);
        CHECK(th != NULL, "CreateThread switch_ts_thread");
        int delivered = 0;
        for (int i = 0; i < 6; i++) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            SimpleTimerCb cb;
            TrackedState st = { { &g_tst_vtbl }, 1, 0, 0 };
            IUnknown *k = NULL;
            LONGLONG now = 0;
            stc_init(&cb, ev, 70 + i);
            cb.expect_state = &st.iface;
            IMFPresentationClock_GetTime(clk3, &now);
            CHECK(IMFTimer_SetTimer(tmr3, 0, now + 150000LL, &cb.iface, &st.iface, &k) == S_OK, "Race SetTimer #%d", i);
            if (WaitForSingleObject(ev, 500) == WAIT_OBJECT_0) delivered++;
            if (k) IUnknown_Release(k);
            for (int w = 0; w < 200 && (InterlockedCompareExchange(&st.ref, 0, 0) != 1 || InterlockedCompareExchange(&cb.ref, 0, 0) != 1); w++)
                Sleep(1);
            CloseHandle(ev);
            CHECK(cb.state_matched == 1 && st.addrefs >= 2 && st.ref == 1 && cb.ref == 1,
                  "State AddRef/Release balanced #%d (matched=%ld, add=%ld, rel=%ld, ref=%ld, cbref=%ld)",
                  i, (long)cb.state_matched, (long)st.addrefs, (long)st.releases, (long)st.ref, (long)cb.ref);
        }
        InterlockedExchange(&sw.stop, 1);
        if (th) {
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "switch_ts_thread exited");
            CloseHandle(th);
        }
        CHECK(delivered == 6, "All 6 timers delivered across concurrent SetTimeSource switches (got %d)", delivered);

        IMFPresentationClock_Stop(clk3);
        IMFTimer_Release(tmr3);
        IMFPresentationClock_Release(clk3);
        rts_destroy(&rts_a);
        rts_destroy(&rts_b);
    }

    MFShutdown();
    printf("test_tl_mfclock_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("TEST_TL_MFCLOCK_1440 OK");
    return g_fail ? 1 : 0;
}
