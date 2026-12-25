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
 *                               the refresh rate (docs/arch/graphics.md quotes them)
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
static int blue_frames;
/* one GDI frame: exactly one commit */
static void draw(HWND h)
{
    frame_no++;
    frame_color = blue_frames ? RGB(0, 0, 255) : RGB(frame_no * 37 & 255, frame_no * 91 & 255, frame_no * 53 & 255);
    if (IsIconic(h)) {
        /* Win11 26100 (wave_1132:328): minimized windows have a 0x0 client rect, so paint the
         * non-zero iconic window surface via GetWindowDC to exercise minimized Wayland commits. */
        HDC dc = GetWindowDC(h);
        RECT wr; GetWindowRect(h, &wr);
        RECT r = { 0, 0, wr.right - wr.left, wr.bottom - wr.top };
        HBRUSH b = CreateSolidBrush(frame_color);
        FillRect(dc, &r, b);
        DeleteObject(b);
        ReleaseDC(h, dc);
        return;
    }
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
static LONGLONG wl_state(HWND h);
struct hid { int replaced; LONGLONG waiting, stale0, deco, wait_sent; };
static void hide_checked(HWND h, int modes, struct hid *r);
static void show_checked(HWND h, int modes, const struct hid *r, int covered);
static void test_show_hide_race(UINT hz, int modes);
static void test_hide_with_content(UINT hz, int modes);
static void test_constraints(int modes);
static void hook(HWND h, LONGLONG *v);
static int presenting(HWND h, int frames, int shown, int covered, LONGLONG *c, LONGLONG *c2);
static void test_sticky_wait(UINT hz, int modes);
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
    CHECK((st[10] & 7) == 7);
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
        if (k % 3 == 0) {
            struct hid r;
            hide_checked(h, modes, &r);
            pump_for(k % 2 ? 0 : 30);
            ShowWindow(h, SW_SHOW);
            show_checked(h, modes, &r, 0);
        }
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
    if (modes) CHECK(presenting(h, 10, 3, 0, c, c2));   /* (3 presented, as check_mapped_ex: not one and stalled) */
    /* a hide, a show and a queued frame pair at once, then the next hide: the old surface's
     * feedback may come while the new frames wait, and must not count for them (the second hide
     * then took the plain path with a frame queued: protocol error on Weston) */
    for (int k = 0; k < 6; k++) {
        struct hid r, r2;
        draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
        hide_checked(h, modes, &r);
        ShowWindow(h, SW_SHOW);
        for (int i = 0; i < 100 && (wl_state(h) & 7) != 7; i++) pump_for(2);
        draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
        hide_checked(h, modes, &r2);
        ShowWindow(h, SW_SHOW);
        show_checked(h, modes, &r2, 0);
        /* every constrained commit of both old surfaces, as stale (once all their feedback is in) */
        LONGLONG v[17];
        hook(h, v);
        for (LONGLONG t0 = qpc(); v[15] - r.stale0 < r.waiting + r2.waiting && qpc() - t0 < 10 * 10000000LL; ) { pump_for(10); hook(h, v); }
        pump_for(50); hook(h, v);   /* (a surplus that comes late is still seen) */
        CHECK(v[15] - r.stale0 == r.waiting + r2.waiting);
    }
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
    test_constraints(modes);
    test_sticky_wait(hz, modes);
}

/* the window state the hook reports: 1 shown, 2 configured, 4 role objects, 8 content subsurface,
 * 16 decoration object, 32/64 pointer/keyboard focus */
static void hook(HWND h, LONGLONG *v) { memset(v, 0, 17 * sizeof *v); CHECK(p_pace(h, 0, v, 17, NULL, NULL) == 17); }
static LONGLONG wl_state(HWND h) { LONGLONG v[17]; hook(h, v); return v[10]; }
static LONGLONG wl_replaced(HWND h) { LONGLONG v[17]; hook(h, v); return v[9]; }
/* Waiting for the compositor: for the event itself, with a timeout far beyond any round trip (a
 * loaded machine delays them by seconds; a lost event still fails). Shown and configured: */
static LONGLONG wait_mapped(HWND h)
{
    LONGLONG t0 = qpc(), st = 0;
    while (((st = wl_state(h)) & 7) != 7 && qpc() - t0 < 10 * 10000000LL) pump_for(5);
    return st;
}
/* draw a frame every 30 ms until at least `frames` commits and `shown` more presented (or, covered,
 * answered) frames: a window that presents a frame and then stalls fails. Gives up after 10 s or
 * 300 frames. (Under load the compositor hands buffers back late and frames are merged: how many
 * draws that takes is not what is tested.) */
static int presenting(HWND h, int frames, int shown, int covered, LONGLONG *c, LONGLONG *c2)
{
    counters(h, c);
    LONGLONG t0 = qpc();
    for (int k = 0; k < 300 && qpc() - t0 < 10 * 10000000LL; k++) {
        draw(h); pump_for(30);
        counters(h, c2);
        LONGLONG got = covered ? c2[4] + c2[5] - c[4] - c[5] : c2[4] - c[4];
        if (c2[1] >= c[1] + frames && got >= shown) break;
    }
    settle(h);
    counters(h, c2);
    return c2[1] >= c[1] + frames && (covered ? c2[4] + c2[5] >= c[4] + c[5] + shown : c2[4] >= c[4] + shown);
}
/* ShowWindow(SW_HIDE) and what it did: the window gets a fresh surface exactly when paced commits
 * still waited (without the knob never), and then it has lost pointer and keyboard focus at once
 * (not by leave events that may come later) and the new surface has nothing queued and no opaque
 * region yet */
static void hide_checked(HWND h, int modes, struct hid *r)
{
    LONGLONG a[17], b[17];
    hook(h, a);
    ShowWindow(h, SW_HIDE);
    hook(h, b);
    r->replaced = (int)(b[9] - a[9]);
    r->waiting = b[14];
    r->wait_sent = b[16];
    r->stale0 = a[15];
    r->deco = a[10] & 16;
    /* (or a wait_barrier went out on that surface at all: Weston keeps it, see test_sticky_wait) */
    CHECK(r->replaced == (b[14] > 0 || b[16]));
    if (!modes) CHECK(r->replaced == 0 && b[14] == 0);
    CHECK((b[10] & 7) == 4);
    if (r->replaced) CHECK((b[10] & 96) == 0 && b[11] == 0 && b[12] == 0);
}
/* after the show: mapped and presenting; for a replaced surface the old one's constrained
 * feedback came in as stale (counted for nobody), nothing waits, and the XRGB frames declared the
 * opaque region on the new surface */
static void check_mapped_ex(HWND h, int modes, int covered);
static void show_checked(HWND h, int modes, const struct hid *r, int covered)
{
    check_mapped_ex(h, modes, covered);
    /* shown again as before, whichever way the hide went: the decoration object (with app_id,
     * title, size limits: one helper makes all role objects) */
    CHECK((wl_state(h) & 16) == r->deco);
    if (!r->replaced) return;
    LONGLONG v[17];
    hook(h, v);
    for (LONGLONG t0 = qpc(); v[15] - r->stale0 < r->waiting && qpc() - t0 < 10 * 10000000LL; ) { pump_for(10); hook(h, v); }
    CHECK(v[15] - r->stale0 >= r->waiting);   /* (an earlier replacement's may come in too) */
    CHECK(v[11] == 0);
    CHECK(v[12] >= 1);
}
/* shown and configured within a second, and presenting again (a toplevel under an opaque content
 * subsurface has its frames discarded: then only that they are committed and answered) */
static void check_mapped_ex(HWND h, int modes, int covered)
{
    LONGLONG st = wait_mapped(h), c[7], c2[7];
    CHECK((st & 7) == 7);
    if (!modes) { for (int k = 0; k < 5; k++) { draw(h); pump_for(20); } return; }   /* (nothing is counted) */
    int ok = presenting(h, 5, 3, covered, c, c2);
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
    int queued = 0;
    LONGLONG rep0 = wl_replaced(h);
    for (int it = 0; it < 8; it++) {
        ShowWindow(h, SW_MINIMIZE);
        pump_for(100);
        for (int k = 0; k < 3; k++) { draw(h); spin_until(qpc() + p100 * 6 / 10); }
        LONGLONG t = qpc();
        struct hid r;
        hide_checked(h, modes, &r);   /* hidden, waiting for a show, role objects ready */
        double ms = (double)(qpc() - t) / 10000;
        if (ms > worst) worst = ms;
        if (r.waiting || r.wait_sent) queued++;
        pump_for(it % 2 ? 0 : 40);
        ShowWindow(h, SW_SHOWNORMAL);
        show_checked(h, modes, &r, 0);
    }
    printf("hide while minimised: worst %.1f ms, %d hides found frames queued (or a wait sent), %lld surfaces replaced\n", worst, queued, wl_replaced(h) - rep0);
    CHECK(worst < 30);
    /* KWin keeps a minimised window's frames waiting: every such hide found them and replaced */
    CHECK(wl_replaced(h) - rep0 == queued);
    DestroyWindow(h);
    pump_for(50);
}
/* ShowWindow from two threads at once, released together: one hides, one shows, with a frame
 * pair queued. Whatever the order, the Wayland side is consistent: shown and then configured, or
 * hidden with role objects ready (a show that slipped into a hide in progress was left without an
 * initial commit on the new role objects: shown, never configured, invisible). (user32's own
 * visible flag may end up either way: it is not what is tested.) */
struct race { HWND h; volatile LONG ready, go; int cmd; };
static DWORD WINAPI race_thread(void *p)
{
    struct race *r = p;
    InterlockedExchange(&r->ready, 1);
    while (!r->go) YieldProcessor();
    ShowWindow(r->h, r->cmd);
    return 0;
}
/* The end of the other thread. When its ShowWindow comes second it sends this thread's window messages and waits for the
 * answers, as on Windows: a plain wait here hangs both. At most 10 s for the round; TRUE: messages were taken meanwhile */
static BOOL join_sender(HANDLE t)
{
    BOOL sent = FALSE;
    LONGLONG end = qpc() + 10 * 10000000LL;
    for (;;) {
        LONGLONG left = end - qpc();
        DWORD r = MsgWaitForMultipleObjects(1, &t, FALSE, left > 0 ? (DWORD)(left / 10000) : 0, QS_SENDMESSAGE);
        if (r == WAIT_OBJECT_0) return sent;
        if (r != WAIT_OBJECT_0 + 1 || left <= 0) {   /* (it still uses the caller's struct race: no way on) */
            printf("FAIL line %d: show/hide race: the other thread's ShowWindow does not return (wait %#lx, error %lu)\n", __LINE__, r, GetLastError());
            exit(1);
        }
        MSG m;
        PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE | PM_QS_SENDMESSAGE);
        sent = TRUE;
    }
}
static void test_show_hide_race(UINT hz, int modes)
{
    HWND h = make_window();
    LONGLONG p100 = period_100ns();
    int shown_end = 0, hidden_end = 0, second = 0;
    for (int it = 0; it < 100; it++) {
        int main_hides = !(it & 1);
        /* start state: shown and configured (main hides) or hidden (main shows) */
        ShowWindow(h, SW_HIDE); ShowWindow(h, SW_SHOWNORMAL);
        CHECK((wait_mapped(h) & 7) == 7);
        if (it % 10 == 5) { ShowWindow(h, SW_MINIMIZE); pump_for(50); }
        draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
        if (!main_hides) ShowWindow(h, SW_HIDE);
        struct race r = { h, 0, 0, main_hides ? SW_SHOWNORMAL : SW_HIDE };
        HANDLE t = CreateThread(NULL, 0, race_thread, &r, 0, NULL);
        CHECK(t != NULL);
        while (!r.ready) YieldProcessor();
        InterlockedExchange(&r.go, 1);
        ShowWindow(h, main_hides ? SW_HIDE : SW_SHOWNORMAL);
        second += join_sender(t);
        CloseHandle(t);
        LONGLONG st = wl_state(h);
        if (st & 1) {
            st = wait_mapped(h);
            CHECK((st & 7) == 7);
            shown_end++;
        } else { CHECK((st & 7) == 4); hidden_end++; }
        pump();
    }
    printf("show/hide race: %d ended shown, %d hidden; %d times the other thread came second\n", shown_end, hidden_end, second);
    ShowWindow(h, SW_HIDE); ShowWindow(h, SW_SHOWNORMAL);
    check_mapped(h, modes);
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
        struct hid r;
        hide_checked(h, modes, &r);
        CHECK(wl_state(h) & 8);   /* the content subsurface is on the (new) surface */
        pump_for(it % 2 ? 0 : 30);
        ShowWindow(h, SW_SHOWNORMAL);
        show_checked(h, modes, &r, 1);
        CHECK(wl_state(h) & 8);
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

/* a confinement (ClipCursor) and an idle inhibitor (SetThreadExecutionState) made for a window
 * that is destroyed without releasing them end with it: the next window gets its own (the stale
 * ones blocked new ones, and could be moved onto a later surface at the same address); a replacing
 * hide moves them to the new surface */
static void test_constraints(int modes)
{
    SetCursor(LoadCursorA(NULL, (LPCSTR)IDC_ARROW));
    RECT clip = { 10, 10, 200, 150 };
    HWND a = make_window();
    SetForegroundWindow(a);
    ClipCursor(&clip);
    SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED);
    LONGLONG v[17];
    hook(a, v);
    for (LONGLONG t0 = qpc(); !(v[13] & 3) && qpc() - t0 < 3 * 10000000LL; ) { pump_for(10); hook(a, v); }   /* (focus first) */
    LONGLONG have = v[13] & 3;
    printf("constraints: window has %lld (1 confinement, 2 idle inhibitor)\n", have);
    if (have && modes) {
        LONGLONG p100 = period_100ns();
        draw(a); spin_until(qpc() + p100 * 6 / 10); draw(a);
        struct hid r;
        hide_checked(a, modes, &r);
        if (r.replaced) { hook(a, v); CHECK((v[13] & 3) == have); }   /* moved to the new surface */
        ShowWindow(a, SW_SHOWNORMAL);
        check_mapped(a, modes);
        hook(a, v);
        CHECK((v[13] & 3) == have);
    }
    /* (b exists before a goes, so its surface cannot reuse a's address and match by accident) */
    HWND b = make_window();
    SetForegroundWindow(a);
    DestroyWindow(a);   /* without ClipCursor(NULL) or ending the execution state */
    pump_for(50);
    SetForegroundWindow(b);
    ClipCursor(&clip);
    SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED);
    hook(b, v);
    for (LONGLONG t0 = qpc(); (v[13] & 3) != have && qpc() - t0 < 10 * 10000000LL; ) { pump_for(10); SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED); hook(b, v); }
    CHECK((v[13] & 3) == have);   /* a's ended with it: b got its own */
    ClipCursor(NULL);
    SetThreadExecutionState(ES_CONTINUOUS);
    pump_for(20);
    hook(b, v);
    CHECK((v[13] & 3) == 0);
    DestroyWindow(b);
    pump_for(50);
}

/* Weston 15 keeps a wait_barrier for every later commit of a surface once a commit carrying it was
 * applied at once (its barrier already clear): weston_surface_apply_state resets fifo_barrier but
 * not fifo_wait. A hide shortly after a frame (which sets a barrier) then had its unmapping commit
 * queued behind that barrier although Titania counted nothing waiting, and the new xdg_surface met
 * the surface's buffer: "xdg_surface must not have a buffer at creation", the connection ended (or
 * a show's first commit sat behind a barrier no repaint cleared: shown, never configured). Seen
 * under load only, as timing decides whether a waited frame finds its barrier clear; here waited
 * frames are sent until some surely did (frames 0.6 periods apart, many of them), the queue is
 * left to drain completely (nothing counted as waiting), then one frame and the hide at once. */
static void test_sticky_wait(UINT hz, int modes)
{
    if (!(modes & FIFO)) return;
    HWND h = make_window();
    LONGLONG p100 = period_100ns(), c[7], c2[7];
    int sticky = 0, rounds = 0;
    for (int it = 0; it < 10; it++) {
        counters(h, c);
        for (int k = 0; k < 30; k++) { spin_until(qpc() + p100 * 6 / 10); draw(h); if ((k & 7) == 0) pump(); }
        settle(h);
        pump_for(1000 / hz * 4 + 20);   /* every barrier cleared, every frame resolved */
        counters(h, c2);
        CHECK(c2[6] == 0);
        int waited = c2[2] > c[2];   /* (under load a round may find nothing to queue behind) */
        draw(h);               /* a frame that sets a barrier, waits for nothing */
        struct hid r;
        hide_checked(h, modes, &r);
        if (waited) { CHECK(r.replaced == 1); rounds++; }   /* a wait_barrier went out on this surface */
        if (r.replaced) sticky++;
        ShowWindow(h, SW_SHOWNORMAL);
        show_checked(h, modes, &r, 0);
    }
    printf("sticky wait: %d of 10 hides replaced the surface, %d rounds with waited frames\n", sticky, rounds);
    CHECK(rounds >= 1);
    DestroyWindow(h);
    pump_for(50);
}

/* pace.exe protoerr: a protocol error on purpose; the process must end (rc 1 from the event thread)
 * instead of spinning on the dead connection with windows that never get a configure */
static void test_protocol_error(void)
{
    HWND h = make_window();
    CHECK(p_pace(h, 2, (LONGLONG[1]){ 0 }, 1, NULL, NULL) == 0);
    pump_for(10000);
    printf("FAIL: still running 10 s after a protocol error\n");
    fails++;
}

/* pace.exe content MS: for a compositor screenshot (tests/run_tests.sh). OpenGL clears the content
 * subsurface to red once; then a GDI frame pair, a hide (replacing the surface when the pair is
 * still queued), a show and blue GDI frames, and no further swap: the red content must be on
 * screen, i.e. the content subsurface went along with the new surface. Held for MS ms. */
static void test_content_shot(int ms)
{
    HWND h = make_window();
    HDC dc = GetDC(h);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    HGLRC rc = pf && SetPixelFormat(dc, pf, &pfd) ? wglCreateContext(dc) : NULL;
    if (!rc || !wglMakeCurrent(dc, rc)) { printf("FAIL: no OpenGL\n"); fails++; return; }
    glClearColor(1, 0, 0, 1); glClear(GL_COLOR_BUFFER_BIT); CHECK(SwapBuffers(dc));
    pump_for(100);
    blue_frames = 1;
    LONGLONG p100 = period_100ns(), rep0 = wl_replaced(h);
    draw(h); spin_until(qpc() + p100 * 6 / 10); draw(h);
    ShowWindow(h, SW_HIDE);
    ShowWindow(h, SW_SHOWNORMAL);
    for (int k = 0; k < 10; k++) { draw(h); pump_for(20); }
    printf("content shot: %lld surface replaced, state %lld\n", wl_replaced(h) - rep0, wl_state(h));
    CHECK((wl_state(h) & 15) == 15);
    pump_for(ms);
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); ReleaseDC(h, dc); DestroyWindow(h);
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
    setvbuf(stdout, NULL, _IONBF, 0);   /* what was printed survives a timeout or a lost connection */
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
    if (argc > 1 && !strcmp(argv[1], "protoerr")) { test_protocol_error(); return fails ? 3 : 0; }
    if (argc > 1 && !strcmp(argv[1], "content")) {
        test_content_shot(argc > 2 ? atoi(argv[2]) : 3000);
        if (!fails) printf("PACE CONTENT OK\n");
        return fails;
    }
    test_logic();
    test_restart();
    test_hook_misuse();
    test_headless_window();
    if (!fails) printf("PACE OK\n");
    return fails;
}
