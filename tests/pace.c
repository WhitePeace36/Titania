/* Commit pacing of GDI frames (src/pace.cpp, src/wayland.cpp): wp_fifo_v1 barriers and
 * wp_commit_timer_v1 timestamps on the frames Titania commits itself.
 *
 *   pace.exe                    headless: the pacing logic on synthetic times (TitaniaWlTestPace
 *                               with a NULL window), the hook's misuse, a window without a compositor
 *   pace.exe wayland HZ MODES   a GDI animation on a compositor whose output runs at HZ. MODES is
 *                               what TITANIA_COMMIT_PACING asks for: "fifo", "time", "both",
 *                               "none" (track) or "off" (unset); in use is what of it the compositor has. Frames that
 *                               fall into one refresh cycle are both shown, one refresh apart
 *                               (unpaced the first of the two is dropped, as before); also hide,
 *                               resize and destroy while a frame waits in the compositor
 *   pace.exe measure HZ         prints frame-time and latency figures for a jittered animation at
 *                               the refresh rate (docs/ARCHITECTURE.md quotes them)
 *
 * The hook only exists with TITANIA_TEST_HOOKS=1. */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <dwmapi.h>
#include <GL/gl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int (WINAPI *p_pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
static LONGLONG qpc(void) { LARGE_INTEGER c; QueryPerformanceCounter(&c); return c.QuadPart; }   /* 100 ns */
static void spin_until(LONGLONG t) { while (qpc() < t) { if (t - qpc() > 30000) Sleep(1); else YieldProcessor(); } }

enum { FIFO = 1, TIME = 2 };
#define P 10000000LL   /* a 100 Hz grid for the logic tests, ns */

/* one commit through the logic: returns wait, *ts the timestamp */
static int commit(LONGLONG *st, LONGLONG now, LONGLONG period, LONGLONG next, int anchored, int modes, LONGLONG *out)
{
    LONGLONG in[5] = { now, period, next, anchored, modes };
    CHECK(p_pace(NULL, 0, out, 6, st, in) == 6);
    return (int)out[0];
}
static void resolve(LONGLONG *st, LONGLONG epoch, int presented, LONGLONG *out)
{
    LONGLONG in[2] = { epoch, presented };
    CHECK(p_pace(NULL, 1, out, 6, st, in) == 6);
}

static void test_logic(void)
{
    LONGLONG st[8], out[6], t0 = 1000 * P;

    /* tt_pace_commit: the first commit is never constrained */
    memset(st, 0, sizeof st);
    CHECK(commit(st, t0 + 1000000, P, t0 + P, 1, FIFO | TIME, out) == 0 && out[1] == 0 && out[2] == 1 && out[3] == 1 && out[4] == 1 && out[5] == 0);
    /* a frame 0.6 periods later, the first not presented yet: it queues behind it, with a
     * timestamp half a period before the vblank after the first one's */
    CHECK(commit(st, t0 + 7000000, P, t0 + P, 1, FIFO | TIME, out) == 1);
    CHECK(out[1] == t0 + 2 * P - P / 2 && out[2] == 1 && out[3] == 2 && out[5] == 1);
    /* a third while two are outstanding (one latched, one queued: the usual state at the refresh
     * rate) queues too, one more refresh on */
    CHECK(commit(st, t0 + 13000000, P, t0 + 2 * P, 1, FIFO | TIME, out) == 1 && out[1] == t0 + 3 * P - P / 2 && out[3] == 3);
    /* a fourth while three are outstanding: the application is faster than the display, the
     * queue does not grow */
    CHECK(commit(st, t0 + 19000000, P, t0 + 2 * P, 1, FIFO | TIME, out) == 0 && out[1] == 0 && out[3] == 4 && out[5] == 2);
    /* all presented: the next frame has nothing to wait for */
    resolve(st, 1, 1, out); resolve(st, 1, 0, out); resolve(st, 1, 1, out); resolve(st, 1, 1, out);
    CHECK(out[3] == 0);
    CHECK(commit(st, t0 + 26000000, P, t0 + 3 * P, 1, FIFO | TIME, out) == 0 && out[3] == 1);

    /* fifo only: waits, no timestamp; time only on an unanchored grid: the same (the plan still
     * says wait: the caller has no fifo object then and commits unconstrained) */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO, out);
    CHECK(commit(st, t0 + 6000000, P, t0 + P, 1, FIFO, out) == 1 && out[1] == 0);
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 0, TIME, out);
    CHECK(commit(st, t0 + 6000000, P, t0 + P, 0, TIME, out) == 1 && out[1] == 0);
    /* time only, anchored: the timestamp */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, TIME, out);
    CHECK(commit(st, t0 + 6000000, P, t0 + P, 1, TIME, out) == 1 && out[1] == t0 + 2 * P - P / 2);
    /* no protocol in use (TITANIA_COMMIT_PACING=0): counted, never constrained */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, 0, out);
    CHECK(commit(st, t0 + 6000000, P, t0 + P, 1, 0, out) == 0 && out[1] == 0 && out[3] == 2 && out[5] == 0);
    /* unknown mode bits alone are no protocol */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, 0x70, out);
    CHECK(commit(st, t0 + 6000000, P, t0 + P, 1, 0x70, out) == 0);

    /* a flush right after the one before (less than half a period) is the same frame: mailbox;
     * exactly half a period is a new frame */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO | TIME, out);
    CHECK(commit(st, t0 + P / 2 - 1, P, t0 + P, 1, FIFO | TIME, out) == 0);
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO | TIME, out);
    CHECK(commit(st, t0 + P / 2, P, t0 + P, 1, FIFO | TIME, out) == 1);

    /* the predecessor's vblank passed without feedback (it missed the deadline): it shows at the
     * next vblank at the earliest, this frame one after, never more than one period past the
     * next vblank */
    memset(st, 0, sizeof st);
    commit(st, t0 + 9900000, P, t0 + P, 1, TIME, out);                 /* expected at t0 + P */
    CHECK(commit(st, t0 + P + 6000000, P, t0 + 2 * P, 1, TIME, out) == 1);
    CHECK(out[1] == t0 + 2 * P - P / 2);                               /* optimistic: the vblank after the expected one */
    /* a commit queued behind a waiting frame keeps the queue's target: the frame after it is not
     * stamped beyond next vblank + one period */
    resolve(st, 1, 1, out);
    CHECK(commit(st, t0 + 2 * P + 1000000, P, t0 + 3 * P, 1, TIME, out) == 1 && out[1] <= t0 + 4 * P - P / 2);

    /* four periods without a commit: the bookkeeping starts over (a new epoch, nothing
     * outstanding); feedback of the old epoch no longer counts, the new one's does */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO, out);
    CHECK(commit(st, t0 + 4 * P, P, t0 + 5 * P, 1, FIFO, out) == 0 && out[2] == 2 && out[3] == 1);
    resolve(st, 1, 1, out);
    CHECK(out[3] == 1 && out[2] == 2);
    resolve(st, 2, 1, out);
    CHECK(out[3] == 0);
    /* one nanosecond less than four periods: still the same epoch, and a frame */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO, out);
    CHECK(commit(st, t0 + 4 * P - 1, P, t0 + 4 * P, 1, FIFO, out) == 1 && out[2] == 1);

    /* feedback for more commits than were made (a stale or doubled event): never below zero */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO, out);
    resolve(st, 1, 1, out); resolve(st, 1, 1, out); resolve(st, 1, 0, out);
    CHECK(out[3] == 0);
    CHECK(commit(st, t0 + 6000000, P, t0 + P, 1, FIFO, out) == 0 && out[3] == 1);
    /* feedback of an epoch that never was */
    resolve(st, 77, 1, out);
    CHECK(out[3] == 1);

    /* periods no display has (0, negative, 1 ns, 2 s): nothing is constrained, nothing divides
     * by them, and the bookkeeping starts over each time */
    static const LONGLONG bad[] = { 0, -P, 1, 499999, 1000000001, 2000000000, (LONGLONG)1 << 62 };
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        memset(st, 0, sizeof st);
        commit(st, t0, bad[i], t0 + P, 1, FIFO | TIME, out);
        CHECK(commit(st, t0 + 6000000, bad[i], t0 + P, 1, FIFO | TIME, out) == 0 && out[1] == 0 && out[2] == 2 && out[3] == 1);
    }
    /* the bounds themselves are periods: 500 us and 1 s */
    memset(st, 0, sizeof st);
    commit(st, t0, 500000, t0 + 500000, 1, FIFO | TIME, out);
    CHECK(commit(st, t0 + 300000, 500000, t0 + 500000, 1, FIFO | TIME, out) == 1 && out[1] == t0 + 1000000 - 250000);
    memset(st, 0, sizeof st);
    commit(st, t0, 1000000000, t0 + 1000000000, 1, FIFO, out);
    CHECK(commit(st, t0 + 600000000, 1000000000, t0 + 1000000000, 1, FIFO, out) == 1);

    /* a clock that went back: start over instead of a negative gap */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + P, 1, FIFO | TIME, out);
    CHECK(commit(st, t0 - 5 * P, P, t0 - 4 * P, 1, FIFO | TIME, out) == 0 && out[2] == 2 && out[3] == 1);

    /* a "next vblank" that is not ahead of now (a stale grid, a caller's mistake): moved onto
     * the grid ahead of now, so the timestamp is never in the past by more than half a period */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 - 20 * P, 1, TIME, out);
    CHECK(commit(st, t0 + 6000000, P, t0 - 20 * P, 1, TIME, out) == 1);
    CHECK(out[1] == t0 + 2 * P - P / 2);
    /* next vblank == now is not ahead either */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0, 1, TIME, out);
    CHECK(commit(st, t0 + 6000000, P, t0, 1, TIME, out) == 1 && out[1] == t0 + 2 * P - P / 2);
    /* far ahead of now (a grid of another clock): clamped to one period past ... the value given;
     * the queue is never deeper than one frame behind it */
    memset(st, 0, sizeof st);
    commit(st, t0, P, t0 + 50 * P, 1, TIME, out);
    CHECK(commit(st, t0 + 6000000, P, t0 + 50 * P, 1, TIME, out) == 1 && out[1] == t0 + 51 * P - P / 2);

    /* times near zero and near the end of the range do not overflow into a wait or a bogus stamp */
    memset(st, 0, sizeof st);
    commit(st, 0, P, P, 1, FIFO | TIME, out);
    CHECK(commit(st, 6000000, P, P, 1, FIFO | TIME, out) == 1 && out[1] == 2 * P - P / 2);

    /* an animation at the refresh rate that lost one deadline stays one frame behind instead of
     * dropping a frame: every later frame waits for its predecessor */
    memset(st, 0, sizeof st);
    LONGLONG waits = 0;
    commit(st, t0 + 500000, P, t0 + P, 1, FIFO | TIME, out);
    commit(st, t0 + 9500000, P, t0 + P, 1, FIFO | TIME, out);         /* both before the first vblank */
    waits += out[0];
    for (int k = 2; k < 40; k++) {
        resolve(st, 1, 1, out);                                        /* frame k-2 shown at vblank k-1 */
        waits += commit(st, t0 + k * P - 500000, P, t0 + k * P, 1, FIFO | TIME, out);
        CHECK(out[3] == 2 && out[1] == t0 + (k + 1) * P - P / 2);
    }
    CHECK(waits == 39);
}

/* tt_pace_restart: the surface the commits were made on is gone (hide with a queued frame):
 * nothing is outstanding any more, their late feedback is counted but holds nobody up */
static void test_restart(void)
{
    LONGLONG st[8], out[6], t0 = 1000 * P, in[1] = { 0 };
    memset(st, 0, sizeof st);
    commit(st, t0 + 1000000, P, t0 + P, 1, FIFO, out);
    CHECK(commit(st, t0 + 7000000, P, t0 + P, 1, FIFO, out) == 1 && out[3] == 2);
    LONGLONG old_epoch = out[2];
    CHECK(p_pace(NULL, 2, out, 6, st, in) == 6);
    CHECK(out[2] == old_epoch + 1 && out[3] == 0 && out[4] == 2);
    /* the old commits' feedback: no underflow, no effect on the new epoch */
    resolve(st, old_epoch, 1, out);
    CHECK(out[3] == 0);
    /* the next frame 0.6 periods on finds nothing outstanding: not queued */
    CHECK(commit(st, t0 + 13000000, P, t0 + 2 * P, 1, FIFO, out) == 0 && out[2] == old_epoch + 1 && out[3] == 1);
    resolve(st, old_epoch, 0, out);
    CHECK(out[3] == 1);
    /* restart twice in a row, and on a fresh state */
    CHECK(p_pace(NULL, 2, out, 6, st, in) == 6 && p_pace(NULL, 2, out, 6, st, in) == 6 && out[2] == old_epoch + 3 && out[3] == 0);
    memset(st, 0, sizeof st);
    CHECK(p_pace(NULL, 2, out, 6, st, in) == 6 && out[2] == 1 && out[3] == 0 && out[4] == 0);
    /* misuse: no state, a short output */
    CHECK(p_pace(NULL, 2, out, 6, NULL, in) == -1);
    CHECK(p_pace(NULL, 2, out, 5, st, in) == -1);
}

static void test_hook_misuse(void)
{
    LONGLONG st[8] = { 0 }, out[8] = { 0 }, in[5] = { 1, P, 2, 1, 3 };
    /* the logic hook: missing state, input or output, a short output, an unknown op */
    CHECK(p_pace(NULL, 0, out, 6, NULL, in) == -1);
    CHECK(p_pace(NULL, 0, out, 6, st, NULL) == -1);
    CHECK(p_pace(NULL, 0, NULL, 6, st, in) == -1);
    CHECK(p_pace(NULL, 0, out, 5, st, in) == -1);
    CHECK(p_pace(NULL, 0, out, -1, st, in) == -1);
    CHECK(p_pace(NULL, 3, out, 6, st, in) == -1);
    CHECK(p_pace(NULL, -1, out, 6, st, in) == -1);
    for (int i = 0; i < 8; i++) CHECK(st[i] == 0 && out[i] == 0);   /* nothing touched */
    /* the window hook: no window, a destroyed one */
    CHECK(p_pace((HWND)(ULONG_PTR)0xdead, 0, out, 7, NULL, NULL) == -1);
    HWND h = CreateWindowA("static", "x", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL);
    DestroyWindow(h);
    CHECK(p_pace(h, 0, out, 7, NULL, NULL) == -1);
}

/* without a compositor a window has no surface: nothing is paced, the hook says so */
static void test_headless_window(void)
{
    LONGLONG out[8];
    memset(out, 0x55, sizeof out);
    HWND h = CreateWindowA("static", "x", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL);
    HDC dc = GetDC(h);
    RECT r = { 0, 0, 50, 50 };
    FillRect(dc, &r, (HBRUSH)GetStockObject(BLACK_BRUSH));
    ReleaseDC(h, dc);
    int n = p_pace(h, 0, out, 7, NULL, NULL);
    CHECK(n == -1 || (n == 7 && out[0] == 0 && out[1] == 0 && out[2] == 0));
    CHECK(p_pace(h, 1, out, 8, NULL, NULL) <= 0);
    DestroyWindow(h);
}

/* ------------------------------------------------------------------ on a compositor */

static COLORREF frame_color;
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush(frame_color);
        FillRect(dc, &r, b);
        DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_ERASEBKGND) return 1;
    return DefWindowProcA(h, m, w, l);
}
static void pump(void) { MSG msg; while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg); }
static void pump_for(int ms) { LONGLONG end = qpc() + ms * 10000LL; while (qpc() < end) { pump(); Sleep(1); } }
static int frame_no;
/* one GDI frame: exactly one commit */
static void draw(HWND h)
{
    frame_no++;
    frame_color = RGB(frame_no * 37 & 255, frame_no * 91 & 255, frame_no * 53 & 255);
    InvalidateRect(h, NULL, FALSE);
    UpdateWindow(h);
}
static void counters(HWND h, LONGLONG *c) { memset(c, 0, 7 * sizeof *c); CHECK(p_pace(h, 0, c, 7, NULL, NULL) == 7); }
static LONGLONG period_100ns(void)
{
    DWM_TIMING_INFO ti = { sizeof ti };
    CHECK(DwmGetCompositionTimingInfo(NULL, &ti) == S_OK);
    return (LONGLONG)ti.qpcRefreshPeriod;
}
/* wait until every commit so far is presented or discarded (at most a second) */
static void settle(HWND h)
{
    LONGLONG c[7];
    for (int i = 0; i < 200; i++) { pump(); counters(h, c); if (c[4] + c[5] >= c[1]) return; Sleep(5); }
}
static HWND make_window(void)
{
    static int reg;
    if (!reg++) {
        WNDCLASSA wc = { 0 };
        wc.lpfnWndProc = paint_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "pacetest";
        RegisterClassA(&wc);
    }
    HWND h = CreateWindowA("pacetest", "pace", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    CHECK(h != NULL);
    /* mapped, on an output, the vblank grid anchored by real feedback */
    for (int i = 0; i < 40; i++) { draw(h); pump_for(25); }
    settle(h);
    LONGLONG log[768];
    p_pace(h, 1, log, 768, NULL, NULL);   /* forget the warm-up frames */
    return h;
}

struct stats { int frames, shown, dropped, waited, stamped; double lat_avg, lat_max, iv_dev, iv_max; int repeats; };
/* the frames resolved since the last call. Latency: commit to light, in periods. Intervals
 * between consecutive shown frames in periods: iv_dev their standard deviation, repeats the
 * intervals of two or more periods (a refresh that showed the frame before again). */
static void take(HWND h, LONGLONG period_ns, struct stats *s)
{
    static LONGLONG log[768];
    memset(s, 0, sizeof *s);
    int n = p_pace(h, 1, log, 768, NULL, NULL);
    CHECK(n >= 0 && n % 3 == 0);
    double sum = 0, sum2 = 0, lat = 0; int niv = 0; LONGLONG prev = 0;
    for (int i = 0; i + 2 < n; i += 3) {
        s->frames++;
        if (log[i + 2] & 1) s->waited++;
        if (log[i + 2] & 2) s->stamped++;
        if (!log[i + 1]) { s->dropped++; continue; }
        s->shown++;
        double l = (double)(log[i + 1] - log[i]) / period_ns;
        lat += l; if (l > s->lat_max) s->lat_max = l;
        if (prev) {
            double iv = (double)(log[i + 1] - prev) / period_ns;
            sum += iv; sum2 += iv * iv; niv++;
            if (iv > s->iv_max) s->iv_max = iv;
            if (iv > 1.5) s->repeats++;
        }
        prev = log[i + 1];
    }
    if (s->shown) s->lat_avg = lat / s->shown;
    if (niv > 1) { double mean = sum / niv, var = sum2 / niv - mean * mean; s->iv_dev = var > 0 ? __builtin_sqrt(var) : 0; }
}

/* pairs of frames 0.6 periods apart, a pair every three periods, at drifting phases: whenever a
 * pair falls into one refresh cycle the first frame is lost without pacing */
static void run_pairs(HWND h, LONGLONG p100, int pairs)
{
    LONGLONG t = qpc() + p100;
    for (int k = 0; k < pairs; k++) {
        spin_until(t); draw(h);
        spin_until(t + p100 * 6 / 10); draw(h);
        t += p100 * 3 + p100 * 7 / 100;   /* the phase moves through the cycle */
        pump();
    }
    settle(h);
}
/* an animation at the refresh rate whose timer is early or late by up to 0.4 periods */
static void run_jitter(HWND h, LONGLONG p100, int frames)
{
    LONGLONG t0 = qpc() + p100;
    unsigned seed = 12345;
    for (int k = 0; k < frames; k++) {
        seed = seed * 1103515245 + 12345;
        LONGLONG jit = (LONGLONG)((seed >> 16) % 801) - 400;   /* -0.4 .. +0.4 periods, in 1/1000 */
        spin_until(t0 + k * p100 + p100 * jit / 1000);
        draw(h);
        if ((k & 7) == 0) pump();
    }
    settle(h);
}

static void test_hide_minimised(UINT hz, int modes);
static LONGLONG wl_replaced(HWND h);
static void test_show_hide_race(UINT hz, int modes);
static void test_hide_with_content(UINT hz, int modes);
static void test_wayland(UINT hz, const char *want)
{
    int modes = !strcmp(want, "fifo") ? FIFO : !strcmp(want, "time") ? TIME : !strcmp(want, "both") ? FIFO | TIME : 0;
    int off = !strcmp(want, "off");   /* TITANIA_COMMIT_PACING unset: not even the bookkeeping ("none": track) */
    HWND h = make_window();
    LONGLONG c[7], c2[7], p100 = period_100ns(), pns = p100 * 100;
    CHECK(p100 > 10000000 / hz * 9 / 10 && p100 < 10000000 / hz * 11 / 10);
    LONGLONG c8[8] = { 0 };
    CHECK(p_pace(h, 0, c8, 8, NULL, NULL) == 8);
    printf("compositor has %lld, asked for %d, in use %lld; %lld commits so far\n", c8[7], modes, c8[0], c8[1]);
    CHECK(c8[0] == (modes & c8[7]));
    modes = (int)c8[0];
    counters(h, c);
    /* off (the default): no protocol object (not even the managers), no feedback per commit,
     * nothing counted */
    LONGLONG st[11] = { 0 };
    CHECK(p_pace(h, 0, st, 11, NULL, NULL) == 11);
    printf("managers bound %lld, state %lld\n", st[8], st[10]);
    CHECK(st[10] == 7);
    if (off) CHECK(c[0] == 0 && c[1] == 0 && c[4] == 0 && c[5] == 0 && st[8] == 0);
    /* only the managers asked for are bound ("none": both, for the bookkeeping); with one of them
     * the frames are counted */
    LONGLONG bound = off ? 0 : !strcmp(want, "none") ? c8[7] : c8[0];
    CHECK(st[8] == bound);
    if (bound) CHECK(c[1] > 0);
    /* every frame is one commit, and each is presented or discarded in the end */
    draw(h); settle(h);
    counters(h, c2);
    if (modes || c2[1]) CHECK(c2[1] == c[1] + 1 && c2[4] + c2[5] == c2[1] && c2[6] == 0);

    struct stats s;
    take(h, pns, &s);
    run_pairs(h, p100, 60);
    counters(h, c);
    take(h, pns, &s);
    printf("pairs: %d frames, %d shown, %d dropped, %d waited, %d stamped, latency avg %.2f max %.2f periods\n", s.frames, s.shown, s.dropped, s.waited, s.stamped, s.lat_avg, s.lat_max);
    if (modes) {
        /* (a frame that finds all three buffers with the compositor goes out with the next
         * release: fewer commits than frames then) */
        CHECK(s.frames >= 100 && s.frames <= 120);
        /* two frames in one refresh cycle cost the first one; paced, the second queues behind
         * it. How many are dropped all the same depends on the compositor and the machine's
         * load (printed above, not asserted): what is checked is that frames were queued */
        if (modes & FIFO) CHECK(s.waited >= 10); else CHECK(s.waited == 0);
        if (modes & TIME) CHECK(s.stamped >= 10); else CHECK(s.stamped == 0);
        /* a queued frame is shown one refresh after its predecessor: never later than ~2 periods
         * (+1 for a missed deadline) after its commit */
        CHECK(s.lat_avg < 3.5);
    } else if (c[1]) {
        /* tracking without constraints (TITANIA_COMMIT_PACING=0): the compositor drops them */
        CHECK(s.waited == 0 && s.stamped == 0);
    }

    /* a frame drawn in several flushes (commits less than half a period apart) is not queued */
    counters(h, c);
    for (int k = 0; k < 20; k++) { draw(h); draw(h); draw(h); pump_for(1000 / hz * 5 + 5); }
    settle(h);
    counters(h, c2);
    printf("bursts: %lld commits, %lld queued\n", c2[1] - c[1], c2[2] - c[2]);
    if (modes) CHECK(c2[1] > c[1] + 20 && c2[1] <= c[1] + 60 && c2[2] - c[2] <= 20);   /* at most the first flush of each frame */

    /* faster than the display (a frame every 0.6 periods): the queue stays one deep, so latency
     * stays bounded and frames are dropped instead */
    take(h, pns, &s);
    LONGLONG t = qpc() + p100;
    for (int k = 0; k < 150; k++) { spin_until(t + k * p100 * 6 / 10); draw(h); if ((k & 7) == 0) pump(); }
    settle(h);
    take(h, pns, &s);
    printf("overproducer: %d frames, %d shown, %d dropped, %d waited, latency avg %.2f max %.2f periods\n", s.frames, s.shown, s.dropped, s.waited, s.lat_avg, s.lat_max);
    if (modes) { CHECK(s.frames >= 100 && s.frames <= 150 && s.dropped >= 10 && s.lat_avg < 4.0); }

    /* hide, show, resize and move while a frame waits in the compositor: the queued commit must
     * not meet new role objects it was not made for (a protocol error ends the process). The
     * hides come right after a queued frame: the window gets a fresh surface instead of waiting */
    LONGLONG rep0 = wl_replaced(h);
    for (int k = 0; k < 12; k++) {
        draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
        if (k % 3 == 0) { ShowWindow(h, SW_HIDE); pump_for(k % 2 ? 0 : 30); ShowWindow(h, SW_SHOW); }
        else if (k % 3 == 1) SetWindowPos(h, NULL, 0, 0, 300 + k * 7, 220 + k * 5, SWP_NOMOVE | SWP_NOZORDER);
        else SetWindowPos(h, NULL, 10 + k, 20 + k, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
        pump_for(60);
        draw(h);
    }
    pump_for(200);
    printf("hide with a queued frame: %lld of 4 surfaces replaced\n", wl_replaced(h) - rep0);
    /* (how many hides still find their frame queued depends on the compositor's timing: printed;
     * the minimised test below has frames that stay queued) */
    if (!modes) CHECK(wl_replaced(h) == rep0);
    /* still alive and presenting */
    counters(h, c);
    for (int k = 0; k < 10; k++) { draw(h); pump_for(30); }
    settle(h);
    counters(h, c2);
    if (modes) CHECK(c2[1] >= c[1] + 10 && c2[4] > c[4]);
    /* the log hook: a buffer for less than one entry takes nothing, misuse is refused */
    LONGLONG small[2];
    CHECK(p_pace(h, 1, small, 2, NULL, NULL) == 0);
    CHECK(p_pace(h, 1, NULL, 9, NULL, NULL) == -1);
    CHECK(p_pace(h, 1, small, -3, NULL, NULL) == -1);
    CHECK(p_pace(h, 5, small, 2, NULL, NULL) == -1);
    LONGLONG one[3];
    int n1 = p_pace(h, 1, one, 3, NULL, NULL);
    CHECK(n1 == 3 || (!modes && n1 == 0));
    if (n1 == 3) CHECK(one[0] > 0 && one[1] >= 0 && one[2] >= 0 && one[2] <= 3);

    /* destroy while a frame waits; then two windows at once, each with its own queue */
    draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
    DestroyWindow(h);
    CHECK(p_pace(h, 0, c, 7, NULL, NULL) == -1);
    HWND a = make_window(), b = make_window();
    for (int k = 0; k < 20; k++) { draw(a); draw(b); spin_until(qpc() + p100 * 6 / 10); draw(a); draw(b); pump_for(1000 / hz * 3 + 3); }
    settle(a); settle(b);
    counters(a, c); counters(b, c2);
    if (modes) CHECK(c[4] + c[5] == c[1] && c2[4] + c2[5] == c2[1]);
    DestroyWindow(b);
    /* a window the compositor does not show (minimised: no refresh ever takes its frames): an
     * animation goes on committing, nothing piles up, and each frame is still answered (discarded
     * by its successor) instead of waiting for a barrier nobody lifts */
    ShowWindow(a, SW_MINIMIZE);
    pump_for(100);
    counters(a, c);
    for (int k = 0; k < 60; k++) { spin_until(qpc() + p100); draw(a); if ((k & 7) == 0) pump(); }
    pump_for(300);
    counters(a, c2);
    printf("minimised: %lld commits, %lld presented, %lld discarded, %lld waited, %lld outstanding\n", c2[1] - c[1], c2[4] - c[4], c2[5] - c[5], c2[2] - c[2], c2[6]);
    /* (KWin keeps a minimised window on its output and lifts barriers at its own slow pace: fewer
     * commits, as frames wait for a free buffer, but they keep coming) */
    if (modes) CHECK(c2[1] > c[1] + 10 && (c2[4] - c[4]) + (c2[5] - c[5]) >= c2[1] - c[1] - 5);
    DestroyWindow(a);
    pump_for(100);
    test_hide_minimised(hz, modes);
    test_show_hide_race(hz, modes);
    test_hide_with_content(hz, modes);
}

/* the window state the hook reports: 1 shown, 2 configured, 4 role objects */
static LONGLONG wl_state(HWND h) { LONGLONG v[11] = { 0 }; CHECK(p_pace(h, 0, v, 11, NULL, NULL) == 11); return v[10]; }
static LONGLONG wl_replaced(HWND h) { LONGLONG v[11] = { 0 }; CHECK(p_pace(h, 0, v, 11, NULL, NULL) == 11); return v[9]; }
/* shown and configured within a second, and presenting again (a toplevel under an opaque content
 * subsurface has its frames discarded: then only that they are committed and answered) */
static void check_mapped_ex(HWND h, int modes, int covered)
{
    LONGLONG st = 0, c[7], c2[7];
    for (int i = 0; i < 100 && (st = wl_state(h)) != 7; i++) pump_for(10);
    CHECK(st == 7);
    counters(h, c);
    for (int k = 0; k < 10; k++) { draw(h); pump_for(30); }
    settle(h);
    counters(h, c2);
    /* (KWin holds buffers longer: a frame that finds all three busy goes out with a later one) */
    int ok = c2[1] >= c[1] + 5 && (covered ? c2[4] + c2[5] > c[4] + c[5] : c2[4] > c[4]);
    if (modes && !ok) printf("check_mapped: commits %lld -> %lld, presented %lld -> %lld, discarded %lld -> %lld\n", c[1], c2[1], c[4], c2[4], c[5], c2[5]);
    if (modes) CHECK(ok);
}
static void check_mapped(HWND h, int modes) { check_mapped_ex(h, modes, 0); }
/* a minimised window that keeps animating and is then hidden (minimise to tray): its frames may
 * wait in the compositor for a refresh that never takes them (KWin keeps a minimised window on its
 * output and lifts its barriers at its own slow pace). The hide must neither wait for them (it
 * took 100-125 ms, the drain's timeout, on KWin) nor give the queued commit new role objects on
 * the same surface (a protocol error on Weston: "xdg_surface must not have a buffer at creation").
 * This is also the hide whose queue never drains in time. */
static void test_hide_minimised(UINT hz, int modes)
{
    HWND h = make_window();
    LONGLONG p100 = period_100ns();
    double worst = 0;
    LONGLONG rep0 = wl_replaced(h);
    for (int it = 0; it < 8; it++) {
        ShowWindow(h, SW_MINIMIZE);
        pump_for(100);
        for (int k = 0; k < 3; k++) { draw(h); spin_until(qpc() + p100 * 6 / 10); }
        LONGLONG t = qpc();
        ShowWindow(h, SW_HIDE);
        double ms = (double)(qpc() - t) / 10000;
        if (ms > worst) worst = ms;
        CHECK(wl_state(h) == 4);   /* hidden, waiting for a show, role objects ready */
        pump_for(it % 2 ? 0 : 40);
        ShowWindow(h, SW_SHOWNORMAL);
        check_mapped(h, modes);
    }
    printf("hide while minimised: worst %.1f ms, %lld surfaces replaced\n", worst, wl_replaced(h) - rep0);
    CHECK(worst < 30);
    DestroyWindow(h);
    pump_for(50);
}
/* ShowWindow from two threads at once: one hides, one shows. Whatever the order, the window ends
 * up shown and gets its configure (a show that slipped into a hide in progress was left without
 * an initial commit on the new role objects: shown, never configured, invisible) */
struct race { HWND h; int delay_ms; int cmd; };
static DWORD WINAPI race_thread(void *p)
{
    struct race *r = p;
    Sleep(r->delay_ms);
    ShowWindow(r->h, r->cmd);
    return 0;
}
static void test_show_hide_race(UINT hz, int modes)
{
    HWND h = make_window();
    LONGLONG p100 = period_100ns();
    for (int it = 0; it < 6; it++) {
        ShowWindow(h, SW_MINIMIZE);
        pump_for(100);
        for (int k = 0; k < 3; k++) { draw(h); spin_until(qpc() + p100 * 6 / 10); }
        struct race r = { h, 2 + it * 5, SW_SHOWNORMAL };
        HANDLE t = CreateThread(NULL, 0, race_thread, &r, 0, NULL);
        CHECK(t != NULL);
        ShowWindow(h, SW_HIDE);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
        pump_for(50);
        if (!IsWindowVisible(h)) ShowWindow(h, SW_SHOWNORMAL);   /* the show came first: show it now */
        check_mapped(h, modes);
    }
    DestroyWindow(h);
    pump_for(50);
}

/* the same with a content subsurface (OpenGL): a replaced toplevel surface takes the content
 * subsurface along, which keeps presenting after the show */
static void test_hide_with_content(UINT hz, int modes)
{
    HWND h = make_window();
    HDC dc = GetDC(h);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    HGLRC rc = pf && SetPixelFormat(dc, pf, &pfd) ? wglCreateContext(dc) : NULL;
    if (!rc || !wglMakeCurrent(dc, rc)) { printf("hide with content: no OpenGL here, skipped\n"); if (rc) wglDeleteContext(rc); ReleaseDC(h, dc); DestroyWindow(h); return; }
    LONGLONG p100 = period_100ns(), rep0 = wl_replaced(h);
    for (int it = 0; it < 6; it++) {
        for (int k = 0; k < 5; k++) { glClearColor(k / 5.0f, 0, it / 6.0f, 1); glClear(GL_COLOR_BUFFER_BIT); CHECK(SwapBuffers(dc)); pump(); }
        draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
        ShowWindow(h, SW_HIDE);
        pump_for(it % 2 ? 0 : 30);
        ShowWindow(h, SW_SHOWNORMAL);
        check_mapped_ex(h, modes, 1);
        for (int k = 0; k < 5; k++) { glClear(GL_COLOR_BUFFER_BIT); CHECK(SwapBuffers(dc)); pump(); }
    }
    printf("hide with content: %lld of 6 surfaces replaced\n", wl_replaced(h) - rep0);
    if (!modes) CHECK(wl_replaced(h) == rep0);
    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
    ReleaseDC(h, dc);
    DestroyWindow(h);
    pump_for(50);
}

static void test_measure(UINT hz)
{
    HWND h = make_window();
    LONGLONG c[7], p100 = period_100ns(), pns = p100 * 100;
    counters(h, c);
    struct stats s;
    take(h, pns, &s);
    run_jitter(h, p100, 600);
    take(h, pns, &s);
    printf("MEASURE hz=%u modes=%lld jitter: frames %d shown %d dropped %d waited %d stamped %d | latency avg %.3f max %.3f periods | frame interval stddev %.3f max %.2f periods, repeated refreshes %d\n",
           hz, c[0], s.frames, s.shown, s.dropped, s.waited, s.stamped, s.lat_avg, s.lat_max, s.iv_dev, s.iv_max, s.repeats);
    run_pairs(h, p100, 100);
    take(h, pns, &s);
    printf("MEASURE hz=%u modes=%lld pairs: frames %d shown %d dropped %d waited %d | latency avg %.3f max %.3f periods\n",
           hz, c[0], s.frames, s.shown, s.dropped, s.waited, s.lat_avg, s.lat_max);
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    p_pace = (void *)GetProcAddress(LoadLibraryA("user32.dll"), "TitaniaWlTestPace");
    if (!p_pace) { printf("FAIL: no TitaniaWlTestPace (TITANIA_TEST_HOOKS=1?)\n"); return 1; }
    UINT hz = argc > 2 ? (UINT)atoi(argv[2]) : 60;
    if (!hz) hz = 60;
    if (argc > 1 && !strcmp(argv[1], "wayland")) {
        test_wayland(hz, argc > 3 ? argv[3] : "none");
        if (!fails) printf("PACE WAYLAND OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "measure")) { test_measure(hz); return fails; }
    test_logic();
    test_restart();
    test_hook_misuse();
    test_headless_window();
    if (!fails) printf("PACE OK\n");
    return fails;
}
