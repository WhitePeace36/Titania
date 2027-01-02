/*
 * Bug Hunt 89 WSI/Input/Audio Batch (P2-1, P2-2, P2-3, P3-1):
 *  1. P2-1: Wayland reg_remove scrubs unplugged wl_output* from wl.toplevels (toplevels, popups,
 *           layers) and fscale_outs before output_release(), promoting outs[0]/NULL and dropping
 *           stale fractional scale so output_scale_locked/tt_wl_window_monitor/tt_wl_focus_monitor
 *           stay valid with zero pointer-ABA hazards.
 *  2. P2-2: Negative-coordinate cursor floor() parity on left/top secondary monitors — eliminates
 *           ClipCursor right/bottom <= 0 escape (-0.3 -> -1, not 0) and eliminates the 2 px
 *           deadzone around x=0/y=0 across pointer_motion, locked_motion, SetCursorPos, ClipCursor,
 *           and WH_MOUSE_LL.
 *  3. P2-3: PipeWire capture PwStream::process() guards quantum_ and clock_.got()/w_ on n > 0 so
 *           capture ring overruns preserve QPC timestamps for buffered frames and 0-frame chunks
 *           never zero quantum_.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef DWORD (WINAPI *hotplug_fn)(int op, int x, int y);
static hotplug_fn hotplug;

static POINT ll_last_pt;
static int ll_count;

static LRESULT CALLBACK ll_mouse_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == WM_MOUSEMOVE) {
        MSLLHOOKSTRUCT *ms = (MSLLHOOKSTRUCT *)lp;
        ll_last_pt = ms->pt;
        ll_count++;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void test_p2_1_hotplug_scrub(void)
{
    DWORD bits = hotplug(92, 0, 0);
    CHECK(bits == 0x0Fu, "P2-1 bits=0x%lx want 0x0f", (unsigned long)bits);
}

static void test_p2_2_negative_cursor(void)
{
    /* Build 2-monitor desktop: primary [0,0..1920,1080] + secondary [-1920,-1080..0,0]. */
    CHECK(hotplug(0, 0, 0) != 0, "remove all");
    CHECK(hotplug(1, 0, 0) != 0 && hotplug(2, 1920, 1080) != 0 && hotplug(3, 0, 0) != 0, "primary");
    CHECK(hotplug(1, 0, 0) != 0 && hotplug(93, -1920, -1080) != 0, "secondary");

    CHECK(GetSystemMetrics(SM_XVIRTUALSCREEN) == -1920, "xv=%d", GetSystemMetrics(SM_XVIRTUALSCREEN));
    CHECK(GetSystemMetrics(SM_YVIRTUALSCREEN) == -1080, "yv=%d", GetSystemMetrics(SM_YVIRTUALSCREEN));
    CHECK(GetSystemMetrics(SM_CXVIRTUALSCREEN) == 3840, "cxv=%d", GetSystemMetrics(SM_CXVIRTUALSCREEN));
    CHECK(GetSystemMetrics(SM_CYVIRTUALSCREEN) == 2160, "cyv=%d", GetSystemMetrics(SM_CYVIRTUALSCREEN));

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H89P2Wsi1Cls";
    RegisterClassW(&wc);

    /* Borderless window spanning (-100, -100) .. (+100, +100) across the origin. */
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"h89", WS_POPUP | WS_VISIBLE,
                                -100, -100, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW gle=%lu", GetLastError());
    SetForegroundWindow(hwnd);
    SetActiveWindow(hwnd);
    pump_msgs();

    HHOOK hk = SetWindowsHookExW(WH_MOUSE_LL, ll_mouse_proc, wc.hInstance, 0);
    CHECK(hk != NULL, "SetWindowsHookExW gle=%lu", GetLastError());

    /* 1. ClipCursor on left/top secondary monitor: right == 0, bottom == 0. */
    RECT clip = { -1920, -1080, 0, 0 }, got = { 0 };
    CHECK(ClipCursor(&clip) && GetClipCursor(&got) && EqualRect(&got, &clip),
          "clip=%ld,%ld-%ld,%ld", got.left, got.top, got.right, got.bottom);

    /* Fractional motion ox+sx = -100 + 99.70 = -0.30, oy+sy = -0.30: must floor to (-1, -1), NOT truncate to (0, 0). */
    ll_count = 0;
    CHECK(hotplug(94, 9970, 9970) != 0, "motion -0.30");
    pump_msgs();
    POINT p = { 999, 999 };
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "got (%ld,%ld) want (-1,-1)", p.x, p.y);
    CHECK(ll_count > 0 && ll_last_pt.x == -1 && ll_last_pt.y == -1, "ll (%ld,%ld) cnt=%d", ll_last_pt.x, ll_last_pt.y, ll_count);

    /* Edge -0.01 must also stay (-1, -1), inside clip. */
    CHECK(hotplug(94, 9999, 9999) != 0, "motion -0.01");
    pump_msgs();
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "got (%ld,%ld) want (-1,-1)", p.x, p.y);

    /* Re-applying ClipCursor while vcur_x == -0.01 (skip_mode/slow clamp_clip) must keep (-1, -1). */
    CHECK(ClipCursor(&clip), "re-clip");
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "after re-clip (%ld,%ld) want (-1,-1)", p.x, p.y);

    /* Exact boundary 0.0 and past boundary +5.50 must clamp to (-1, -1). */
    CHECK(hotplug(94, 10000, 10000) != 0, "motion 0.00");
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "got (%ld,%ld) want (-1,-1)", p.x, p.y);
    CHECK(hotplug(94, 10550, 10550) != 0, "motion +5.50");
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "got (%ld,%ld) want (-1,-1)", p.x, p.y);

    /* Strictly negative clip rect: right = -100, bottom = -50. */
    RECT clip2 = { -500, -400, -100, -50 };
    CHECK(ClipCursor(&clip2), "clip2");
    CHECK(hotplug(94, -30, 4970) != 0, "motion -100.30, -50.30");
    CHECK(GetCursorPos(&p) && p.x == -101 && p.y == -51, "clip2 got (%ld,%ld) want (-101,-51)", p.x, p.y);
    CHECK(SetCursorPos(-100, -50) && GetCursorPos(&p) && p.x == -101 && p.y == -51,
          "SetCursorPos clip2 (%ld,%ld) want (-101,-51)", p.x, p.y);

    /* 2. Locked relative motion under ClipCursor(right=0, bottom=0). */
    CHECK(ClipCursor(&clip), "clip for locked");
    ShowCursor(FALSE);
    CHECK(SetCursorPos(-2, -2) && GetCursorPos(&p) && p.x == -2 && p.y == -2, "start (-2,-2)");
    ll_count = 0;
    CHECK(hotplug(95, 170, 170) != 0, "rel +1.70 -> -0.30");
    pump_msgs();
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "locked -0.30 got (%ld,%ld) want (-1,-1)", p.x, p.y);
    CHECK(ll_count > 0 && ll_last_pt.x == -1 && ll_last_pt.y == -1, "locked ll (%ld,%ld)", ll_last_pt.x, ll_last_pt.y);
    CHECK(hotplug(95, 50, 50) != 0, "rel +0.50 -> +0.20 clamped");
    CHECK(GetCursorPos(&p) && p.x == -1 && p.y == -1, "locked clamped got (%ld,%ld) want (-1,-1)", p.x, p.y);

    /* 3. Unclipped 0.25 px steps across origin: exact 1.0 px per integer cell, zero 2 px deadzone at 0. */
    CHECK(ClipCursor(NULL), "unclip");
    CHECK(SetCursorPos(-2, -2) && GetCursorPos(&p) && p.x == -2 && p.y == -2, "reset (-2,-2)");
    static const LONG want_seq[16] = {
        -2, -2, -2,
        -1, -1, -1, -1,
         0,  0,  0,  0,
         1,  1,  1,  1,
         2
    };
    for (int k = 0; k < 16; k++) {
        CHECK(hotplug(95, 25, 25) != 0, "step %d", k);
        CHECK(GetCursorPos(&p) && p.x == want_seq[k] && p.y == want_seq[k],
              "step %d: got (%ld,%ld) want (%ld,%ld)", k, p.x, p.y, want_seq[k], want_seq[k]);
    }

    /* 4. Unclipped negative-space fractional absolute motion: -10.10 -> -11, -0.50 -> -1, +0.50 -> 0. */
    ShowCursor(TRUE);
    CHECK(hotplug(94, 8990, 8990) != 0 && GetCursorPos(&p) && p.x == -11 && p.y == -11,
          "-10.10 got (%ld,%ld) want (-11,-11)", p.x, p.y);
    CHECK(hotplug(94, 9950, 9950) != 0 && GetCursorPos(&p) && p.x == -1 && p.y == -1,
          "-0.50 got (%ld,%ld) want (-1,-1)", p.x, p.y);
    CHECK(hotplug(94, 10050, 10050) != 0 && GetCursorPos(&p) && p.x == 0 && p.y == 0,
          "+0.50 got (%ld,%ld) want (0,0)", p.x, p.y);

    UnhookWindowsHookEx(hk);
    DestroyWindow(hwnd);
    CHECK(hotplug(0, 0, 0) != 0, "cleanup monitors");
}

static void test_p2_3_audio_pw_capture(void)
{
    DWORD bits = hotplug(96, 0, 0);
    CHECK(bits == 0x0Fu, "P2-3 bits=0x%lx want 0x0f", (unsigned long)bits);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    hotplug = u32 ? (hotplug_fn)GetProcAddress(u32, "TitaniaWlTestHotplug") : NULL;
    CHECK(hotplug != NULL, "TitaniaWlTestHotplug missing");
    if (hotplug) {
        test_p2_1_hotplug_scrub();
        test_p2_2_negative_cursor();
        test_p2_3_audio_pw_capture();
    }
    if (fails) {
        printf("TEST_H89_P2_WSI1_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_H89_P2_WSI1_1440 OK\n");
    return 0;
}
