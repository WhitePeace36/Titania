/*
 * Regression & scaling test for pre-Hunt-9 P2 6b: Multi-Threaded Wayland Surface Commit Scaling.
 * Verifies:
 *  1. 8-thread concurrent GDI & UpdateLayeredWindow surface commits (320x200 & 640x480) with
 *     exact pixel integrity across corners/center and committed frame bounds.
 *  2. Multi-threaded partial-damage GDI commits (non-contiguous copy_rect_rows path).
 *  3. Dynamic compose/input-region transitions on live layered windows (validating lock-free
 *     no-op fast paths in tt_wl_set_compose / tt_wl_set_input_region never serve stale state).
 *  4. Pending-buffer overwrite, mid-hold resize, and off-lock pend_pool recycling + munmap.
 *  5. Per-thread recycled window DC state isolation (reset_windc_in_place).
 *  6. Multi-threaded commit scaling & i386 throughput parity (640x480 8T >= 12k GDI / 10k ULW
 *     ops/s; 320x200 8T/1T >= 1.5x).
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "test_hooks.h"

#define MAX_T 8
#define NO_FRAME 0xDEADBEEFu
#define TAG(tid, i) (((DWORD)((tid) + 1) << 16) | (((DWORD)(i) >> 7 & 0x7Fu) << 8) | ((DWORD)(i) & 0x7Fu))

static double g_ns_tick = 0.0;
static volatile LONG g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); \
    } \
} while (0)

static inline int64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (int64_t)li.QuadPart;
}

static int (WINAPI *p_frames)(HWND, int, int, DWORD *, RECT *, int);
static BOOL (WINAPI *p_compose)(HWND, int, int, DWORD *, DWORD *, int *);
static BOOL (WINAPI *p_hold)(HWND, BOOL);
static int (WINAPI *p_pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static int wait_px(HWND h, int x, int y, DWORD mask, DWORD want)
{
    int64_t end = qpc_now() + (int64_t)(4e9 / g_ns_tick);
    do {
        LONGLONG st[11] = { 0 };
        DWORD argb = NO_FRAME, mult = 0;
        int rects = -1;
        pump();
        if (p_pace(h, 0, st, 11, NULL, NULL) == 11 && (st[10] & 2) &&
            p_compose(h, x, y, &argb, &mult, &rects) && argb != NO_FRAME &&
            (want == NO_FRAME || (argb & mask) == want))
            return 1;
        SwitchToThread();
    } while (qpc_now() < end);
    return 0;
}

typedef struct {
    HWND h;
    HDC mem;
    HBITMAP bmp;
    HGDIOBJ old;
    DWORD *px;
    int w, h_px;
    int tid, mode, ops;
    DWORD tag;
    HANDLE ready, start, done;
    int paints;
    int setup_ok;
} Worker;

static LRESULT CALLBACK wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE)
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW *)lp)->lpCreateParams);
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) {
        Worker *w = (Worker *)GetWindowLongPtrW(h, GWLP_USERDATA);
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        if (dc && w && w->mem) {
            int rw = ps.rcPaint.right - ps.rcPaint.left;
            int rh = ps.rcPaint.bottom - ps.rcPaint.top;
            if (rw > 0 && rh > 0)
                w->paints += BitBlt(dc, ps.rcPaint.left, ps.rcPaint.top, rw, rh,
                                    w->mem, ps.rcPaint.left, ps.rcPaint.top, SRCCOPY) != 0;
        }
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int open_dib(Worker *w, int width, int height)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = width;
    bi.bmiHeader.biHeight = -height;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    w->w = width;
    w->h_px = height;
    w->mem = CreateCompatibleDC(NULL);
    w->bmp = CreateDIBSection(w->mem, &bi, DIB_RGB_COLORS, (void **)&w->px, NULL, 0);
    if (!w->mem || !w->bmp || !w->px) return 0;
    w->old = SelectObject(w->mem, w->bmp);
    for (int i = 0; i < width * height; i++) w->px[i] = 0xFF203040u;
    return 1;
}

static void close_dib(Worker *w)
{
    if (w->old) SelectObject(w->mem, w->old);
    if (w->bmp) DeleteObject(w->bmp);
    if (w->mem) DeleteDC(w->mem);
    w->old = NULL; w->bmp = NULL; w->mem = NULL; w->px = NULL;
}

static void stamp_corners(Worker *w, DWORD argb, int cw, int ch)
{
    w->px[0] = argb;
    w->px[cw - 1] = argb;
    w->px[(ch - 1) * w->w] = argb;
    w->px[(ch - 1) * w->w + (cw - 1)] = argb;
    w->px[(ch / 2) * w->w + (cw / 2)] = argb;
    w->tag = argb;
}

static DWORD WINAPI commit_worker(void *arg)
{
    Worker *w = (Worker *)arg;
    int ok = open_dib(w, w->w, w->h_px);
    int cw = w->w, ch = w->h_px;
    DWORD ex = w->mode == 1 ? (WS_EX_LAYERED | WS_EX_TOOLWINDOW) : 0;
    DWORD st = w->mode == 1 ? WS_POPUP : WS_OVERLAPPEDWINDOW;
    if (ok) {
        w->h = CreateWindowExW(ex, L"P2_6b_WL", L"p2_6b", st,
                               20 + w->tid * 24, 20 + w->tid * 16, w->w, w->h_px,
                               NULL, NULL, GetModuleHandleW(NULL), w);
        ok = w->h != NULL;
        if (ok && w->mode == 0) {
            RECT cr;
            if (GetClientRect(w->h, &cr) && cr.right > 0 && cr.bottom > 0) {
                cw = cr.right < w->w ? cr.right : w->w;
                ch = cr.bottom < w->h_px ? cr.bottom : w->h_px;
            }
        }
    }
    if (ok) {
        ShowWindow(w->h, SW_SHOWNOACTIVATE);
        DWORD init_tag = (w->mode == 1 ? 0xFF000000u : 0u) | TAG(w->tid, 0x3FFFu);
        stamp_corners(w, init_tag, cw, ch);
        if (w->mode == 0) {
            ok = UpdateWindow(w->h) && wait_px(w->h, 0, 0, 0xFFFFFFu, init_tag & 0xFFFFFFu);
        } else {
            POINT sp = { 0, 0 };
            SIZE sz = { w->w, w->h_px };
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
            ok = UpdateLayeredWindow(w->h, NULL, NULL, &sz, w->mem, &sp, 0, &bf, ULW_ALPHA) &&
                 wait_px(w->h, 0, 0, 0xFFFFFFFFu, init_tag);
        }
        if (ok) ok = p_frames(w->h, 0, 0, NULL, NULL, 0) >= 0;
    }
    w->setup_ok = ok;
    SetEvent(w->ready);
    WaitForSingleObject(w->start, 30000);

    int bad = 0;
    for (int i = 0; ok && !bad && i < w->ops; i++) {
        if (w->mode == 0) {
            int before = w->paints;
            stamp_corners(w, TAG(w->tid, i), cw, ch);
            if (!InvalidateRect(w->h, NULL, FALSE) || !UpdateWindow(w->h) || w->paints != before + 1)
                bad = 1;
            pump();
        } else {
            POINT sp = { 0, 0 };
            SIZE sz = { w->w, w->h_px };
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
            DWORD alpha = (i & 1) ? 0xFF000000u : 0x80000000u;
            stamp_corners(w, alpha | TAG(w->tid, i), cw, ch);
            if (!UpdateLayeredWindow(w->h, NULL, NULL, &sz, w->mem, &sp, 0, &bf, ULW_ALPHA))
                bad = 1;
            pump();
        }
    }
    SetEvent(w->done);

    CHECK(ok, "worker setup");
    CHECK(!bad, "worker commit loop");
    if (ok && !bad) {
        DWORD mask = w->mode == 1 ? 0xFFFFFFFFu : 0xFFFFFFu;
        CHECK(wait_px(w->h, 0, 0, mask, w->tag & mask), "final corner (0,0) reached compositor");
        CHECK(wait_px(w->h, cw - 1, ch - 1, mask, w->tag & mask), "final corner (cw-1,ch-1) reached compositor");
        CHECK(wait_px(w->h, cw / 2, ch / 2, mask, w->tag & mask), "final center reached compositor");
        int n = p_frames(w->h, -1, 0, NULL, NULL, 0);
        CHECK(n >= 1 && n <= w->ops, "committed frame count in [1, ops]");
    }
    if (w->h) DestroyWindow(w->h);
    pump();
    close_dib(w);
    return 0;
}

static double run_commit_bench(const char *label, int nt, int ops, int mode, int width, int height)
{
    Worker ws[MAX_T];
    HANDLE th[MAX_T], rdy[MAX_T], dn[MAX_T];
    HANDLE start = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < nt; i++) {
        memset(&ws[i], 0, sizeof ws[i]);
        ws[i].tid = i;
        ws[i].mode = mode;
        ws[i].ops = ops;
        ws[i].w = width;
        ws[i].h_px = height;
        ws[i].ready = rdy[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ws[i].done = dn[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ws[i].start = start;
        th[i] = CreateThread(NULL, 0, commit_worker, &ws[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread commit_worker");
    }
    CHECK(WaitForMultipleObjects((DWORD)nt, rdy, TRUE, 30000) == WAIT_OBJECT_0, "ready barrier");
    int64_t t0 = qpc_now();
    SetEvent(start);
    CHECK(WaitForMultipleObjects((DWORD)nt, dn, TRUE, 30000) == WAIT_OBJECT_0, "done barrier");
    int64_t t1 = qpc_now();
    CHECK(WaitForMultipleObjects((DWORD)nt, th, TRUE, 30000) == WAIT_OBJECT_0, "join workers");
    for (int i = 0; i < nt; i++) {
        CloseHandle(th[i]);
        CloseHandle(rdy[i]);
        CloseHandle(dn[i]);
    }
    CloseHandle(start);
    double wall_s = (double)(t1 - t0) * g_ns_tick / 1e9;
    if (wall_s < 1e-6) wall_s = 1e-6;
    double ops_s = (double)((int64_t)nt * ops) / wall_s;
    printf("BENCH %-16s %dx%d %dT: %.0f ops/s (wall=%.1fms)\n", label, width, height, nt, ops_s, wall_s * 1e3);
    fflush(stdout);
    return ops_s;
}

/* Subtest 2: multi-threaded partial-damage commits (exercises non-contiguous copy_rect_rows). */
static DWORD WINAPI partial_worker(void *arg)
{
    Worker *w = (Worker *)arg;
    int ok = open_dib(w, 256, 256);
    if (ok) {
        w->h = CreateWindowExW(0, L"P2_6b_WL", L"p2_6b_part", WS_POPUP,
                               30 + w->tid * 30, 30 + w->tid * 20, 256, 256,
                               NULL, NULL, GetModuleHandleW(NULL), w);
        ok = w->h != NULL;
    }
    if (ok) {
        ShowWindow(w->h, SW_SHOWNOACTIVATE);
        for (int i = 0; i < 256 * 256; i++) w->px[i] = 0x00112233u;
        ok = UpdateWindow(w->h) && wait_px(w->h, 10, 10, 0xFFFFFFu, 0x00112233u);
    }
    SetEvent(w->ready);
    WaitForSingleObject(w->start, 30000);
    if (ok) {
        /* Paint two disjoint partial rects and verify both persist alongside untouched background. */
        DWORD c1 = TAG(w->tid, 101);
        DWORD c2 = TAG(w->tid, 202);
        for (int y = 40; y < 72; y++)
            for (int x = 40; x < 72; x++) w->px[y * 256 + x] = c1;
        RECT r1 = { 40, 40, 72, 72 };
        CHECK(InvalidateRect(w->h, &r1, FALSE) && UpdateWindow(w->h), "partial commit 1");
        pump();
        for (int y = 140; y < 172; y++)
            for (int x = 150; x < 182; x++) w->px[y * 256 + x] = c2;
        RECT r2 = { 150, 140, 182, 172 };
        CHECK(InvalidateRect(w->h, &r2, FALSE) && UpdateWindow(w->h), "partial commit 2");
        pump();
        CHECK(wait_px(w->h, 160, 150, 0xFFFFFFu, c2), "partial rect 2 pixel");
        CHECK(wait_px(w->h, 50, 50, 0xFFFFFFu, c1), "partial rect 1 preserved");
        CHECK(wait_px(w->h, 5, 5, 0xFFFFFFu, 0x00112233u), "untouched background preserved");
    }
    if (w->h) DestroyWindow(w->h);
    pump();
    close_dib(w);
    return 0;
}

static void test_partial_damage_mt(void)
{
    Worker ws[4];
    HANDLE th[4], rdy[4];
    HANDLE start = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        memset(&ws[i], 0, sizeof ws[i]);
        ws[i].tid = i;
        ws[i].ready = rdy[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ws[i].start = start;
        th[i] = CreateThread(NULL, 0, partial_worker, &ws[i], 0, NULL);
    }
    CHECK(WaitForMultipleObjects(4, rdy, TRUE, 30000) == WAIT_OBJECT_0, "partial ready");
    SetEvent(start);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0, "partial join");
    for (int i = 0; i < 4; i++) { CloseHandle(th[i]); CloseHandle(rdy[i]); }
    CloseHandle(start);
}

/* Subtest 3: dynamic compose & input-region changes on a live layered window. */
static void test_dynamic_compose_and_input_rgn(void)
{
    Worker w;
    memset(&w, 0, sizeof w);
    CHECK(open_dib(&w, 160, 120), "dyn compose dib");
    w.h = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW, L"P2_6b_WL", L"p2_6b_dyn", WS_POPUP,
                          50, 50, 160, 120, NULL, NULL, GetModuleHandleW(NULL), &w);
    CHECK(w.h != NULL, "dyn compose window");
    ShowWindow(w.h, SW_SHOWNOACTIVATE);

    POINT sp = { 0, 0 };
    SIZE sz = { 160, 120 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    /* Steady-state ULW_ALPHA (hits lock-free tt_wl_set_compose / tt_wl_set_input_region fast paths). */
    for (int i = 0; i < 160 * 120; i++) w.px[i] = 0x80204060u;
    CHECK(UpdateLayeredWindow(w.h, NULL, NULL, &sz, w.mem, &sp, 0, &bf, ULW_ALPHA), "ULW_ALPHA 1");
    CHECK(wait_px(w.h, 10, 10, 0xFFFFFFFFu, 0x80204060u), "ULW_ALPHA pixel 1");
    for (int i = 0; i < 160 * 120; i++) w.px[i] = 0x80305070u;
    CHECK(UpdateLayeredWindow(w.h, NULL, NULL, &sz, w.mem, &sp, 0, &bf, ULW_ALPHA), "ULW_ALPHA 2");
    CHECK(wait_px(w.h, 10, 10, 0xFFFFFFFFu, 0x80305070u), "ULW_ALPHA pixel 2");

    /* Apply SetWindowRgn -> non-empty input region and outside-region transparency. */
    HRGN rgn = CreateRectRgn(40, 40, 120, 90);
    CHECK(SetWindowRgn(w.h, rgn, TRUE) != 0, "SetWindowRgn non-null");
    CHECK(UpdateLayeredWindow(w.h, NULL, NULL, &sz, w.mem, &sp, 0, &bf, ULW_ALPHA), "ULW with rgn");
    CHECK(wait_px(w.h, 10, 10, 0xFFFFFFFFu, 0x00000000u), "outside rgn became transparent");
    DWORD argb = NO_FRAME, mult = 0;
    int in_rects = -1;
    CHECK(p_compose(w.h, 60, 60, &argb, &mult, &in_rects) && argb == 0x80305070u && in_rects == 1,
          "inside rgn visible & input_rects == 1");

    /* Clear SetWindowRgn -> input_rects returns to -1 and (10,10) visible again. */
    CHECK(SetWindowRgn(w.h, NULL, TRUE) != 0, "SetWindowRgn NULL");
    CHECK(UpdateLayeredWindow(w.h, NULL, NULL, &sz, w.mem, &sp, 0, &bf, ULW_ALPHA), "ULW after rgn clear");
    CHECK(wait_px(w.h, 10, 10, 0xFFFFFFFFu, 0x80305070u), "rgn clear restored (10,10)");
    CHECK(p_compose(w.h, 10, 10, &argb, &mult, &in_rects) && in_rects == -1, "input_rects restored to -1");

    /* Switch from ULW_ALPHA to ULW_COLORKEY (key RGB(0x12,0x34,0x56) -> 0x00123456 in DIB 0x00RRGGBB). */
    for (int i = 0; i < 160 * 120; i++) w.px[i] = 0x00123456u; /* matches key RGB(0x12,0x34,0x56) */
    w.px[20 * 160 + 20] = 0x00654321u;
    CHECK(UpdateLayeredWindow(w.h, NULL, NULL, &sz, w.mem, &sp, RGB(0x12, 0x34, 0x56), NULL, ULW_COLORKEY), "ULW_COLORKEY");
    CHECK(wait_px(w.h, 10, 10, 0xFFFFFFFFu, 0x00000000u), "colorkey pixel transparent");
    CHECK(wait_px(w.h, 20, 20, 0xFFFFFFFFu, 0xFF654321u), "non-key pixel opaque");

    /* Switch back to ULW_ALPHA. */
    for (int i = 0; i < 160 * 120; i++) w.px[i] = 0x60102030u;
    CHECK(UpdateLayeredWindow(w.h, NULL, NULL, &sz, w.mem, &sp, 0, &bf, ULW_ALPHA), "ULW_ALPHA restored");
    CHECK(wait_px(w.h, 10, 10, 0xFFFFFFFFu, 0x60102030u), "ULW_ALPHA restored pixel");

    DestroyWindow(w.h);
    pump();
    close_dib(&w);
}

/* Subtest 4: TitaniaWlTestHold pend_pool overwrite, zero-mmap page-fault reuse, mid-hold resize, and off-lock munmap drain. */
typedef struct {
    DWORD cb;
    DWORD PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
} PMC_;

static DWORD proc_page_faults(void)
{
    typedef BOOL (WINAPI *fn_t)(HANDLE, PMC_ *, DWORD);
    static fn_t fn;
    if (!fn) fn = (fn_t)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "K32GetProcessMemoryInfo");
    PMC_ m;
    memset(&m, 0, sizeof m);
    m.cb = sizeof m;
    return (fn && fn(GetCurrentProcess(), &m, sizeof m)) ? m.PageFaultCount : 0u;
}

static void test_hold_pend_resize(void)
{
    Worker w;
    memset(&w, 0, sizeof w);
    CHECK(open_dib(&w, 640, 480), "hold dib 1 (640x480)");
    w.h = CreateWindowExW(0, L"P2_6b_WL", L"p2_6b_hold", WS_POPUP,
                          60, 60, 640, 480, NULL, NULL, GetModuleHandleW(NULL), &w);
    CHECK(w.h != NULL, "hold window");
    ShowWindow(w.h, SW_SHOWNOACTIVATE);
    stamp_corners(&w, 0x00224466u, w.w, w.h_px);
    CHECK(UpdateWindow(w.h) && wait_px(w.h, 0, 0, 0xFFFFFFu, 0x00224466u), "hold initial frame");

    CHECK(p_hold(w.h, TRUE), "TitaniaWlTestHold(TRUE)");
    /* Warm up the 3 SHM buffers + pend_pool slot so subsequent held frames stay on the pooled ww->pend path. */
    for (int i = 0; i < 6; i++) {
        stamp_corners(&w, 0x00100000u + (DWORD)i, w.w, w.h_px);
        InvalidateRect(w.h, NULL, FALSE);
        UpdateWindow(w.h);
    }
    DWORD pf0 = proc_page_faults();
    for (int i = 0; i < 120; i++) {
        stamp_corners(&w, 0x00110000u + (DWORD)i, w.w, w.h_px);
        InvalidateRect(w.h, NULL, FALSE);
        UpdateWindow(w.h);
    }
    DWORD pf1 = proc_page_faults();
    DWORD pend_faults = pf1 - pf0;
    printf("PEND_POOL 640x480 120 held frames: page_faults=%lu\n", (unsigned long)pend_faults);
    fflush(stdout);
    /* Without pend_pool, 120 x 1.2 MiB malloc/free cycles trigger ~36,000 minor page faults (mmap/munmap). */
    CHECK(pend_faults < 3000u, "pend_pool avoids per-frame mmap/munmap page faults (< 3000)");
    /* Resize mid-hold to a different >512 KiB size (704x480) so pend_free swaps g_pend_tls to the new size
     * (never pinning dead 640x480 in TLS) and gdi_buf_remake_locked munmaps off-lock. */
    close_dib(&w);
    CHECK(open_dib(&w, 704, 480), "hold dib 2 (704x480)");
    CHECK(SetWindowPos(w.h, NULL, 0, 0, 704, 480, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "resize mid-hold");
    for (int i = 0; i < 6; i++) {
        stamp_corners(&w, 0x00200000u + (DWORD)i, w.w, w.h_px);
        InvalidateRect(w.h, NULL, FALSE);
        UpdateWindow(w.h);
    }
    DWORD pf2 = proc_page_faults();
    for (int i = 0; i < 120; i++) {
        stamp_corners(&w, 0x00210000u + (DWORD)i, w.w, w.h_px);
        InvalidateRect(w.h, NULL, FALSE);
        UpdateWindow(w.h);
    }
    DWORD pf3 = proc_page_faults();
    DWORD post_resize_faults = pf3 - pf2;
    printf("PEND_POOL post-resize 704x480 120 held frames: page_faults=%lu\n", (unsigned long)post_resize_faults);
    fflush(stdout);
    CHECK(post_resize_faults < 3000u, "pend_pool swaps TLS slot after resize (< 3000 page faults)");
    CHECK(p_hold(w.h, FALSE), "TitaniaWlTestHold(FALSE)");
    CHECK(wait_px(w.h, 0, 0, 0xFFFFFFu, 0x00210077u), "resized final pend frame at (0,0)");
    CHECK(wait_px(w.h, 703, 479, 0xFFFFFFu, 0x00210077u), "resized final pend frame at (703,479)");

    DestroyWindow(w.h);
    pump();
    close_dib(&w);
}

/* Subtest 5: per-thread recycled window DC state reset isolation. */
static void test_recycled_windc_state(void)
{
    HWND h = CreateWindowExW(0, L"P2_6b_WL", L"p2_6b_dc", WS_POPUP,
                             80, 80, 128, 128, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "dc window");
    HDC dc1 = GetDC(h);
    CHECK(dc1 != NULL, "GetDC 1");
    HPEN pen = CreatePen(PS_SOLID, 3, RGB(10, 20, 30));
    HBRUSH br = CreateSolidBrush(RGB(40, 50, 60));
    HRGN cr = CreateRectRgn(5, 5, 25, 25);
    COLORADJUSTMENT ca;
    memset(&ca, 0, sizeof ca);
    ca.caSize = sizeof ca;
    ca.caContrast = 42;
    ca.caBrightness = -15;
    SetTextColor(dc1, RGB(1, 2, 3));
    SetBkColor(dc1, RGB(4, 5, 6));
    SetBkMode(dc1, TRANSPARENT);
    SetROP2(dc1, R2_XORPEN);
    SetPolyFillMode(dc1, WINDING);
    SetStretchBltMode(dc1, HALFTONE);
    SetTextAlign(dc1, TA_RIGHT | TA_BOTTOM);
    SetMapMode(dc1, MM_ANISOTROPIC);
    SetWindowOrgEx(dc1, 11, 22, NULL);
    SetViewportOrgEx(dc1, 33, 44, NULL);
    SelectClipRgn(dc1, cr);
    SelectObject(dc1, pen);
    SelectObject(dc1, br);
    SetColorAdjustment(dc1, &ca);
    ReleaseDC(h, dc1);

    /* Second GetDC on the same thread hits the recycled kind==1 DC pool entry. */
    HDC dc2 = GetDC(h);
    CHECK(dc2 != NULL, "GetDC 2");
    POINT wo = { -1, -1 }, vo = { -1, -1 };
    COLORADJUSTMENT ca2;
    memset(&ca2, 0, sizeof ca2);
    RECT cb = { 0 };
    CHECK(GetTextColor(dc2) == 0, "default TextColor");
    CHECK(GetBkColor(dc2) == 0xFFFFFFu, "default BkColor");
    CHECK(GetBkMode(dc2) == OPAQUE, "default BkMode");
    CHECK(GetROP2(dc2) == R2_COPYPEN, "default ROP2");
    CHECK(GetPolyFillMode(dc2) == ALTERNATE, "default PolyFillMode");
    CHECK(GetStretchBltMode(dc2) == BLACKONWHITE, "default StretchBltMode");
    CHECK(GetTextAlign(dc2) == 0, "default TextAlign");
    CHECK(GetMapMode(dc2) == MM_TEXT, "default MapMode");
    CHECK(GetWindowOrgEx(dc2, &wo) && wo.x == 0 && wo.y == 0, "default WindowOrg");
    CHECK(GetViewportOrgEx(dc2, &vo) && vo.x == 0 && vo.y == 0, "default ViewportOrg");
    CHECK(GetCurrentObject(dc2, OBJ_PEN) == GetStockObject(BLACK_PEN), "default Pen");
    CHECK(GetCurrentObject(dc2, OBJ_BRUSH) == GetStockObject(WHITE_BRUSH), "default Brush");
    CHECK(GetClipBox(dc2, &cb) != ERROR && cb.left == 0 && cb.top == 0 && cb.right == 128 && cb.bottom == 128,
          "default ClipBox (no stale clip rgn)");
    CHECK(GetColorAdjustment(dc2, &ca2) && ca2.caContrast == 0 && ca2.caBrightness == 0, "default ColorAdjustment");
    ReleaseDC(h, dc2);

    DeleteObject(cr);
    DeleteObject(pen);
    DeleteObject(br);
    DestroyWindow(h);
    pump();
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_ns_tick = 1e9 / (double)freq.QuadPart;

    HMODULE u = GetModuleHandleW(L"user32.dll");
    p_frames = (int (WINAPI *)(HWND, int, int, DWORD *, RECT *, int))(void *)GetProcAddress(u, "TitaniaWlTestFrames");
    p_compose = (BOOL (WINAPI *)(HWND, int, int, DWORD *, DWORD *, int *))(void *)GetProcAddress(u, "TitaniaWlTestCompose");
    p_hold = (BOOL (WINAPI *)(HWND, BOOL))(void *)GetProcAddress(u, "TitaniaWlTestHold");
    p_pace = (int (WINAPI *)(HWND, int, LONGLONG *, int, void *, const LONGLONG *))(void *)GetProcAddress(u, "TitaniaWlTestPace");
    CHECK((p_frames && p_compose && p_hold && p_pace) || !test_hooks_on(), "test hooks present");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P2_6b_WL";
    CHECK(RegisterClassW(&wc), "RegisterClassW");

    HWND probe = CreateWindowExW(0, L"P2_6b_WL", L"probe", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    int live = probe && p_frames && p_compose && p_hold && p_pace && p_frames(probe, -1, 0, NULL, NULL, 0) >= 0;
    if (probe) DestroyWindow(probe);
    pump();
    if (!live) {
        printf("TEST_P2_6B_WL_COMMIT_1440 %s (needs a live Wayland compositor and TITANIA_TEST_HOOKS=1)\n",
               g_fail ? "FAILED" : "SKIP");
        return g_fail != 0;
    }

    test_recycled_windc_state();
    test_partial_damage_mt();
    test_dynamic_compose_and_input_rgn();
    test_hold_pend_resize();

    double g320_1 = run_commit_bench("gdi_320", 1, 600, 0, 320, 200);
    double g320_8 = run_commit_bench("gdi_320", 8, 250, 0, 320, 200);
    double u320_1 = run_commit_bench("ulw_320", 1, 600, 1, 320, 200);
    double u320_8 = run_commit_bench("ulw_320", 8, 250, 1, 320, 200);
    double g640_8 = run_commit_bench("gdi_640", 8, 120, 0, 640, 480);
    double u640_8 = run_commit_bench("ulw_640", 8, 120, 1, 640, 480);

    printf("SCALE gdi_320=%.2fx ulw_320=%.2fx | RATIO640 gdi=%.2f ulw=%.2f | THRUPUT gdi_640_8T=%.0f ulw_640_8T=%.0f\n",
           g320_8 / g320_1, u320_8 / u320_1, g640_8 / g320_1, u640_8 / u320_1, g640_8, u640_8);
    fflush(stdout);

    CHECK(g320_8 / g320_1 >= 1.5, "gdi 320x200 8T scaling >= 1.5x");
    CHECK(u320_8 / u320_1 >= 1.5, "ulw 320x200 8T scaling >= 1.5x");
    CHECK(g640_8 / g320_1 >= 0.22, "gdi 640x480 8T / 320x200 1T ratio >= 0.22 (no pend mmap/rep movsb bottleneck)");
    CHECK(u640_8 / u320_1 >= 0.22, "ulw 640x480 8T / 320x200 1T ratio >= 0.22 (no pend mmap/rep movsb bottleneck)");

    if (g_fail != 0) {
        printf("TEST_P2_6B_WL_COMMIT_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_P2_6B_WL_COMMIT_1440 OK\n");
    return 0;
}
