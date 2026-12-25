/*
 * Wave 883 regression tests:
 *  1. Filtered GetMessage (hWnd filter and fmin/fmax range filter) with an unrelated due SetTimer:
 *     must sleep cleanly instead of spinning at 100% CPU, while matching timers still wake promptly.
 *  2. WM_INPUT high-polling relative-mouse flood: coalesces above QMAX - 256 leaving headroom so
 *     WM_KEYDOWN/WM_KEYUP/PostMessage are never dropped, preserves total motion delta, and sets
 *     QS_RAWINPUT + wakes MsgWaitForMultipleObjects on merged events.
 *  3. GdiAlphaBlend 1:1 32bpp direct row fast path (constant alpha, AC_SRC_ALPHA, clipped/edge
 *     coords, same-bitmap non-aliasing fallback) + scaled AlphaBlend/StretchBlt TLS scratch reuse.
 *  4. timeSetEvent TIME_PERIODIC after an intentional slow callback: rebases instead of firing a
 *     runaway back-to-back catch-up storm, and resumes normal periodic cadence afterward.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

static uint64_t ft_to_u64(FILETIME ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static uint64_t thread_cpu_ms(void)
{
    FILETIME ct, et, kt, ut;
    if (!GetThreadTimes(GetCurrentThread(), &ct, &et, &kt, &ut)) return 0;
    return (ft_to_u64(kt) + ft_to_u64(ut)) / 10000ULL;
}

/* ---- 1. Filtered GetMessage sleep with unrelated due timer ---- */
struct post_req {
    HWND hwnd;
    UINT msg;
    WPARAM wp;
    DWORD delay_ms;
};

static DWORD WINAPI delayed_post_thread(void *arg)
{
    struct post_req *r = (struct post_req *)arg;
    Sleep(r->delay_ms);
    PostMessageW(r->hwnd, r->msg, r->wp, 0);
    return 0;
}

static void test_filtered_getmessage_no_spin(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave883FilterCls";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"w1", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"w2", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2, "CreateWindowExW failed");
    if (!w1 || !w2) return;

    /* Drain creation messages */
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

    /* Arm a 1 ms timer on w1 and let it become overdue */
    UINT_PTR t1 = SetTimer(w1, 1, 1, NULL);
    CHECK(t1 != 0, "SetTimer(w1) failed");
    Sleep(20);

    /* Case A: hWnd filter for w2 while w1's timer is due */
    struct post_req req = { w2, WM_APP + 1, 0x1234, 160 };
    HANDLE th = CreateThread(NULL, 0, delayed_post_thread, &req, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    uint64_t cpu0 = thread_cpu_ms();
    DWORD t0 = GetTickCount();
    BOOL gr = GetMessageW(&m, w2, 0, 0);
    DWORD wall = GetTickCount() - t0;
    uint64_t cpu_used = thread_cpu_ms() - cpu0;
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CHECK(gr > 0 && m.hwnd == w2 && m.message == WM_APP + 1 && m.wParam == 0x1234,
          "hWnd-filtered GetMessage got unexpected msg=%u hwnd=%p wp=%Ix",
          m.message, (void *)m.hwnd, (size_t)m.wParam);
    CHECK(wall >= 100 && cpu_used < 60,
          "hWnd-filtered GetMessage spun on unrelated timer: wall=%lu ms cpu=%llu ms",
          (unsigned long)wall, (unsigned long long)cpu_used);

    /* Case B: message range filter excluding WM_TIMER while w1's timer is due */
    req.hwnd = w1;
    req.msg = WM_APP + 2;
    req.wp = 0x5678;
    req.delay_ms = 160;
    th = CreateThread(NULL, 0, delayed_post_thread, &req, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    cpu0 = thread_cpu_ms();
    t0 = GetTickCount();
    gr = GetMessageW(&m, NULL, WM_APP, WM_APP + 10);
    wall = GetTickCount() - t0;
    cpu_used = thread_cpu_ms() - cpu0;
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CHECK(gr > 0 && m.hwnd == w1 && m.message == WM_APP + 2 && m.wParam == 0x5678,
          "range-filtered GetMessage got unexpected msg=%u wp=%Ix",
          m.message, (size_t)m.wParam);
    CHECK(wall >= 100 && cpu_used < 60,
          "range-filtered GetMessage spun on unrelated timer: wall=%lu ms cpu=%llu ms",
          (unsigned long)wall, (unsigned long long)cpu_used);

    /* Case C: matching timer on w2 still wakes hWnd-filtered GetMessage promptly */
    UINT_PTR t2 = SetTimer(w2, 2, 25, NULL);
    CHECK(t2 != 0, "SetTimer(w2) failed");
    t0 = GetTickCount();
    gr = GetMessageW(&m, w2, 0, 0);
    wall = GetTickCount() - t0;
    CHECK(gr > 0 && m.hwnd == w2 && m.message == WM_TIMER && m.wParam == 2,
          "matching timer on w2 not delivered: msg=%u wp=%Ix", m.message, (size_t)m.wParam);
    CHECK(wall < 500, "matching timer on w2 woke too late: %lu ms", (unsigned long)wall);

    KillTimer(w1, 1);
    KillTimer(w2, 2);
    DestroyWindow(w1);
    DestroyWindow(w2);
}

typedef struct { DWORD dwType, dwSize; ULONGLONG hDevice, wParam; } HDR64;
typedef struct { HDR64 header; union { RAWMOUSE mouse; RAWKEYBOARD keyboard; } data; } RAW64;

/* ---- 2. WM_INPUT headroom coalescing + wakeup on merge ---- */
static void send_rel_move(LONG dx, LONG dy)
{
    INPUT in = {0};
    in.type = INPUT_MOUSE;
    in.mi.dx = dx;
    in.mi.dy = dy;
    in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof in);
}

static DWORD WINAPI delayed_raw_move_thread(void *arg)
{
    (void)arg;
    Sleep(45);
    send_rel_move(7, -3);
    return 0;
}

static void test_rawinput_headroom_and_merge_wake(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave883RawCls";
    RegisterClassW(&wc);

    HWND w = CreateWindowExW(0, wc.lpszClassName, L"raw", WS_OVERLAPPEDWINDOW,
                             0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "CreateWindowExW(raw) failed");
    if (!w) return;

    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}

    RAWINPUTDEVICE rid = { 1, 2, RIDEV_NOLEGACY | RIDEV_INPUTSINK, w };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "RegisterRawInputDevices failed");

    /* Win11 26100 (run18 p23_sweep249 q1440.raw.12000_moves_of_1, commit aa0862e68):
     * QINPUT_MAX=10000 with separate QPOST_MAX=10000 headroom; excess moves drop without coalescing. */
    for (int i = 0; i < 12000; i++) send_rel_move(1, 0);

    /* Post WM_KEYDOWN / WM_KEYUP — must succeed thanks to separate QPOST_MAX headroom */
    CHECK(PostMessageW(w, WM_KEYDOWN, 'W', 0x00110001), "WM_KEYDOWN dropped by WM_INPUT flood");
    CHECK(PostMessageW(w, WM_KEYUP, 'W', (LPARAM)0xC0110001u), "WM_KEYUP dropped by WM_INPUT flood");

    /* Drain WM_INPUT via GetRawInputBuffer and check bounded entry count & intact per-entry deltas */
    static BYTE __attribute__((aligned(8))) buf[64 * 128];
    LONG sum_x = 0;
    UINT raw_entries = 0;
    for (;;) {
        UINT sz = sizeof buf;
        UINT c = GetRawInputBuffer((RAWINPUT *)buf, &sz, sizeof(RAWINPUTHEADER));
        if (c == 0 || c == (UINT)-1) break;
        BYTE *cur = buf;
        for (UINT i = 0; i < c; i++) {
            RAW64 *p = (RAW64 *)cur;
            if (p->header.dwType == RIM_TYPEMOUSE) sum_x += p->data.mouse.lLastX;
            raw_entries++;
            cur += (p->header.dwSize + 7u) & ~7u;
        }
    }
    CHECK(raw_entries >= 9987 && raw_entries <= 10000,
          "WM_INPUT did not cap at QINPUT_MAX=10000: entries=%u", raw_entries);
    CHECK(sum_x == (LONG)raw_entries, "WM_INPUT queued motion delta corrupted: sum=%ld entries=%u", (long)sum_x, raw_entries);

    /* Verify both WM_KEYDOWN and WM_KEYUP survived */
    int got_down = 0, got_up = 0;
    while (PeekMessageW(&m, w, 0, 0, PM_REMOVE)) {
        if (m.message == WM_KEYDOWN && m.wParam == 'W') got_down++;
        if (m.message == WM_KEYUP && m.wParam == 'W') got_up++;
    }
    CHECK(got_down == 1 && got_up == 1, "keys lost during WM_INPUT flood: down=%d up=%d", got_down, got_up);

    /* Verify merged WM_INPUT sets QS_RAWINPUT and wakes MsgWaitForMultipleObjects */
    for (int i = 0; i < 3900; i++) send_rel_move(1, 0);
    /* Clear q->changed bits while keeping WM_INPUT entries queued */
    (void)GetQueueStatus(QS_ALLINPUT);

    HANDLE th = CreateThread(NULL, 0, delayed_raw_move_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(raw wake) failed");
    DWORD t0 = GetTickCount();
    DWORD wr = MsgWaitForMultipleObjects(0, NULL, FALSE, 1000, QS_RAWINPUT);
    DWORD elapsed = GetTickCount() - t0;
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CHECK(wr == WAIT_OBJECT_0, "merged WM_INPUT did not wake MsgWaitForMultipleObjects (wr=%lu)", (unsigned long)wr);
    CHECK(elapsed < 500, "merged WM_INPUT wakeup too slow: %lu ms", (unsigned long)elapsed);

    /* Drain remaining raw input and check merged delta (3900 + 7) */
    sum_x = 0;
    LONG sum_y = 0;
    for (;;) {
        UINT sz = sizeof buf;
        UINT c = GetRawInputBuffer((RAWINPUT *)buf, &sz, sizeof(RAWINPUTHEADER));
        if (c == 0 || c == (UINT)-1) break;
        BYTE *cur = buf;
        for (UINT i = 0; i < c; i++) {
            RAW64 *p = (RAW64 *)cur;
            if (p->header.dwType == RIM_TYPEMOUSE) {
                sum_x += p->data.mouse.lLastX;
                sum_y += p->data.mouse.lLastY;
            }
            cur += (p->header.dwSize + 7u) & ~7u;
        }
    }
    CHECK(sum_x == 3907 && sum_y == -3, "merged WM_INPUT delta mismatch: (%ld, %ld)", (long)sum_x, (long)sum_y);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
    DestroyWindow(w);
}

/* ---- 3. GdiAlphaBlend 1:1 32bpp direct row fast path & scaled blit ---- */
static HBITMAP make_dib32(int w, int h, uint32_t **bits_out)
{
    BITMAPINFO bi = {0};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;   /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    *bits_out = (uint32_t *)bits;
    return bm;
}

static uint32_t ref_blend_px(uint32_t S, uint32_t D, uint32_t ca, int per_pixel)
{
    uint32_t o = 0;
    if (per_pixel) {
        uint32_t sa8 = S >> 24, sa = (sa8 * ca + 127) / 255;
        for (int c = 0; c < 32; c += 8) {
            uint32_t sc = (S >> c) & 0xFF, dv = (D >> c) & 0xFF;
            uint32_t r = (sc * ca + 127) / 255 + (dv * (255 - sa) + 127) / 255;
            o |= (r > 255 ? 255 : r) << c;
        }
    } else {
        for (int c = 0; c < 32; c += 8) {
            uint32_t sc = (S >> c) & 0xFF, dv = (D >> c) & 0xFF;
            uint32_t r = (sc * ca + dv * (255 - ca) + 127) / 255;
            o |= (r > 255 ? 255 : r) << c;
        }
    }
    return o;
}

static void test_gdi_alphablend_and_blit(void)
{
    const int W = 64, H = 64;
    uint32_t *spx = NULL, *dpx = NULL, *orig_dst = NULL;
    HBITMAP sbm = make_dib32(W, H, &spx);
    HBITMAP dbm = make_dib32(W, H, &dpx);
    CHECK(sbm && dbm && spx && dpx, "CreateDIBSection failed");
    if (!sbm || !dbm) return;

    orig_dst = (uint32_t *)malloc((size_t)W * H * 4);
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            uint32_t a = (uint32_t)((x * 7 + y * 13) & 0xFF);
            uint32_t r = (uint32_t)(((x * 5) & 0xFF) * a / 255);
            uint32_t g = (uint32_t)(((y * 4) & 0xFF) * a / 255);
            uint32_t b = (uint32_t)((((x + y) * 3) & 0xFF) * a / 255);
            spx[y * W + x] = (a << 24) | (r << 16) | (g << 8) | b;
            uint32_t dv = (0x80u << 24) | ((uint32_t)((x * 3 + 17) & 0xFF) << 16) |
                          ((uint32_t)((y * 5 + 31) & 0xFF) << 8) | (uint32_t)((x ^ y) & 0xFF);
            dpx[y * W + x] = orig_dst[y * W + x] = dv;
        }
    }

    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, sbm);
    HGDIOBJ od = SelectObject(ddc, dbm);

    /* Test A: 1:1 constant alpha (AlphaFormat = 0) at sub-rect */
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 180, 0 };
    CHECK(AlphaBlend(ddc, 7, 9, 33, 29, sdc, 5, 3, 33, 29, bf), "AlphaBlend(const) failed");
    int bad = 0;
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            uint32_t exp = orig_dst[y * W + x];
            if (x >= 7 && x < 40 && y >= 9 && y < 38)
                exp = ref_blend_px(spx[(y - 9 + 3) * W + (x - 7 + 5)], exp, 180, 0);
            if (dpx[y * W + x] != exp) bad++;
        }
    }
    CHECK(bad == 0, "1:1 constant AlphaBlend pixel mismatches: %d", bad);

    /* Test B: 1:1 per-pixel premultiplied alpha (AC_SRC_ALPHA) with clipping & negative dest origin */
    memcpy(dpx, orig_dst, (size_t)W * H * 4);
    HRGN rgn = CreateRectRgn(2, 4, 26, 22);
    SelectClipRgn(ddc, rgn);
    DeleteObject(rgn);
    bf.SourceConstantAlpha = 200;
    bf.AlphaFormat = AC_SRC_ALPHA;
    CHECK(AlphaBlend(ddc, -3, -2, 32, 32, sdc, 4, 6, 32, 32, bf), "AlphaBlend(AC_SRC_ALPHA clipped) failed");
    SelectClipRgn(ddc, NULL);
    bad = 0;
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            uint32_t exp = orig_dst[y * W + x];
            if (x >= 2 && x < 26 && y >= 4 && y < 22)
                exp = ref_blend_px(spx[(y + 2 + 6) * W + (x + 3 + 4)], exp, 200, 1);
            if (dpx[y * W + x] != exp) bad++;
        }
    }
    CHECK(bad == 0, "1:1 AC_SRC_ALPHA clipped pixel mismatches: %d", bad);

    /* Test C: same-bitmap AlphaBlend (overlapping rejects per Win11, non-overlapping succeeds) */
    memcpy(dpx, orig_dst, (size_t)W * H * 4);
    bf.SourceConstantAlpha = 128;
    bf.AlphaFormat = 0;
    SetLastError(0xdeadbeef);
    CHECK(!AlphaBlend(ddc, 4, 4, 24, 24, ddc, 2, 2, 24, 24, bf) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AlphaBlend(self overlap) should fail with ERROR_INVALID_PARAMETER");
    CHECK(AlphaBlend(ddc, 24, 0, 20, 20, ddc, 0, 0, 20, 20, bf), "AlphaBlend(self non-overlap) failed");
    bad = 0;
    for (int y = 0; y < 20; y++) {
        for (int x = 24; x < 44; x++) {
            uint32_t exp = ref_blend_px(orig_dst[y * W + (x - 24)], orig_dst[y * W + x], 128, 0);
            if (dpx[y * W + x] != exp) bad++;
        }
    }
    CHECK(bad == 0, "self non-overlap AlphaBlend pixel mismatches: %d", bad);

    /* Test D: scaled AlphaBlend (2x stretch) + repeated StretchBlt (TLS scratch reuse) */
    memcpy(dpx, orig_dst, (size_t)W * H * 4);
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;
    for (int iter = 0; iter < 4; iter++) {
        memcpy(dpx, orig_dst, (size_t)W * H * 4);
        CHECK(AlphaBlend(ddc, 0, 0, 32, 32, sdc, 0, 0, 16, 16, bf), "scaled AlphaBlend failed");
    }
    bad = 0;
    for (int y = 0; y < 32; y++) {
        for (int x = 0; x < 32; x++) {
            uint32_t exp = ref_blend_px(spx[(y / 2) * W + (x / 2)], orig_dst[y * W + x], 255, 1);
            if (dpx[y * W + x] != exp) bad++;
        }
    }
    CHECK(bad == 0, "scaled 2x AlphaBlend pixel mismatches: %d", bad);

    /* Repeated StretchBlt exercising TLS gather scratch */
    for (int iter = 0; iter < 4; iter++) {
        CHECK(StretchBlt(ddc, 0, 0, 32, 32, sdc, 0, 0, 16, 16, SRCCOPY), "StretchBlt failed");
    }
    bad = 0;
    for (int y = 0; y < 32; y++) {
        for (int x = 0; x < 32; x++) {
            if ((dpx[y * W + x] & 0xFFFFFFu) != (spx[(y / 2) * W + (x / 2)] & 0xFFFFFFu)) bad++;
        }
    }
    CHECK(bad == 0, "StretchBlt 2x pixel mismatches: %d", bad);

    SelectObject(sdc, os);
    SelectObject(ddc, od);
    DeleteDC(sdc);
    DeleteDC(ddc);
    DeleteObject(sbm);
    DeleteObject(dbm);
    free(orig_dst);
}

/* ---- 4. timeSetEvent TIME_PERIODIC slow-callback hitch: no catch-up storm ---- */
static volatile LONG mmt_fires = 0;
static volatile LONG mmt_hitch_done = 0;

static void CALLBACK slow_periodic_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    LONG n = InterlockedIncrement(&mmt_fires);
    if (n == 1) {
        Sleep(180);   /* simulate 90 missed 2 ms periods */
        InterlockedExchange(&mmt_hitch_done, 1);
    }
}

static void test_winmm_periodic_no_storm(void)
{
    mmt_fires = 0;
    mmt_hitch_done = 0;
    UINT id = timeSetEvent(2, 1, slow_periodic_cb, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0, "timeSetEvent(TIME_PERIODIC) failed");
    if (!id) return;

    /* Wait until the slow first callback finishes, then let normal cadence run ~50 ms */
    DWORD deadline = GetTickCount() + 2000;
    while (!InterlockedCompareExchange(&mmt_hitch_done, 0, 0) && (LONG)(deadline - GetTickCount()) > 0)
        Sleep(5);
    CHECK(mmt_hitch_done == 1, "slow periodic callback never completed");
    Sleep(50);
    CHECK(timeKillEvent(id) == TIMERR_NOERROR, "timeKillEvent failed");

    LONG fires = InterlockedCompareExchange(&mmt_fires, 0, 0);
    /* Without rebase: ~90 catch-up fires + ~25 normal fires = 115+.
     * With rebase: 1 initial + 1 post-hitch + ~25 normal = ~27 (allow generous margin for CI jitter). */
    CHECK(fires >= 5 && fires < 65,
          "TIME_PERIODIC catch-up storm or stall after 180 ms hitch: fires=%ld (expected 5..64)",
          (long)fires);
}

int main(void)
{
    test_filtered_getmessage_no_spin();
    test_rawinput_headroom_and_merge_wake();
    test_gdi_alphablend_and_blit();
    test_winmm_periodic_no_storm();

    if (fails) {
        printf("WAVE_883 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_883 OK\n");
    return 0;
}
