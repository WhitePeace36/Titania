/* Wave AC (1439): Win11 10.0.26100 user32 input/misc/rawinput conformance regression test.
 * Pins:
 *  1. VkKeyScanExW/A('<', US 0x0409) == 0x01BC (Shift+VK_OEM_COMMA, not pc105 VK_OEM_102)
 *     and Ctrl+Shift+VK_OEM_COMMA ToUnicodeEx == 0 (input.c:3506,3507)
 *  2. GetCurrentInputMessageSource returns IMDT_UNAVAILABLE/IMO_UNAVAILABLE during
 *     WM_NCHITTEST and WM_SETCURSOR, while preserving IMDT_MOUSE/IMO_INJECTED in WH_MOUSE
 *     (uncaptured & captured) and WM_LBUTTONDOWN (input.c:5472,5474)
 *  3. PeekMessage(WM_MOUSEMOVE, PM_NOREMOVE) before RegisterRawInputDevices(RIDEV_NOLEGACY)
 *     preserves WM_MOUSEMOVE and keeps QS_MOUSEMOVE wakeable (input.c:6750), while unpeeked
 *     SetCursorPos WM_MOUSEMOVE is discarded (input.c:6732)
 *  4. Multi-hop AttachThreadInput({main,t1} -> {t2,t3}) propagates t3's active/focus window
 *     to main and preserves already-attached refcount semantics (input.c:4962,5073,5078)
 *  5. Cross-process ClipCursor persistence, SwitchDesktop reset, and cross-process
 *     SetCursorPos/mouse_event/GetCursorPos via session shm (input.c:3221,6186,6232,6240,6326,6351)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD deviceType;
    DWORD originId;
} TT_INPUT_MESSAGE_SOURCE;

typedef BOOL (WINAPI *pGetCurrentInputMessageSource_t)(TT_INPUT_MESSAGE_SOURCE *);

static pGetCurrentInputMessageSource_t g_get_ims;
static int g_seen_ht, g_bad_ht;
static int g_seen_sc, g_bad_sc;
static int g_seen_lbd;
static TT_INPUT_MESSAGE_SOURCE g_lbd_src;
static int g_seen_hook;
static TT_INPUT_MESSAGE_SOURCE g_hook_src;

static LRESULT CALLBACK ims_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    TT_INPUT_MESSAGE_SOURCE s = { 0xdeadbeefu, 0xdeadbeefu };
    if (g_get_ims && g_get_ims(&s)) {
        if (m == WM_NCHITTEST) {
            g_seen_ht++;
            if (s.deviceType != 0 || s.originId != 0) g_bad_ht++;
        } else if (m == WM_SETCURSOR) {
            g_seen_sc++;
            if (s.deviceType != 0 || s.originId != 0) g_bad_sc++;
        } else if (m == WM_LBUTTONDOWN) {
            g_seen_lbd++;
            g_lbd_src = s;
        }
    }
    return DefWindowProcA(h, m, wp, lp);
}

static LRESULT CALLBACK ims_mouse_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && wp == WM_LBUTTONDOWN && g_get_ims) {
        TT_INPUT_MESSAGE_SOURCE s = { 0xdeadbeefu, 0xdeadbeefu };
        if (g_get_ims(&s)) {
            g_seen_hook++;
            g_hook_src = s;
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void drain_msgs(void)
{
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
}

static void test_vkkeyscan_us_less(void)
{
    HKL us = LoadKeyboardLayoutA("00000409", 0);
    SHORT sw, sa, bad;
    BYTE st[256];
    WCHAR buf[4] = { 0xcd, 0, 0, 0 };
    UINT scan;
    int r;

    CHECK(us != NULL);
    sw = VkKeyScanExW(L'<', us);
    sa = VkKeyScanExA('<', us);
    bad = VkKeyScanExW(L'<', (HKL)(ULONG_PTR)0x04099999);

    CHECK(sw == 0x01BC);
    CHECK(sa == 0x01BC);
    CHECK(bad == -1);

    memset(st, 0, sizeof(st));
    st[VK_SHIFT] = st[VK_LSHIFT] = 0x80;
    st[VK_CONTROL] = st[VK_LCONTROL] = 0x80;
    scan = MapVirtualKeyExW((UINT)(sw & 0xFF), MAPVK_VK_TO_VSC, us);
    r = ToUnicodeEx((UINT)(sw & 0xFF), scan, st, buf, 4, 0, us);
    CHECK(r == 0);
    CHECK(buf[0] == 0);
}

static void send_click_at(int x, int y)
{
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    INPUT in[3];
    memset(in, 0, sizeof(in));
    in[0].type = in[1].type = in[2].type = INPUT_MOUSE;
    in[0].mi.dx = in[1].mi.dx = in[2].mi.dx = (x * 65535) / (sw > 0 ? sw : 1280);
    in[0].mi.dy = in[1].mi.dy = in[2].mi.dy = (y * 65535) / (sh > 0 ? sh : 720);
    in[0].mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
    in[1].mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTDOWN;
    in[2].mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTUP;
    CHECK(SendInput(3, in, sizeof(INPUT)) == 3);
}

static void test_input_msg_source_hittest(void)
{
    HWND hwnd;
    HHOOK hook;

    g_get_ims = (pGetCurrentInputMessageSource_t)GetProcAddress(
        GetModuleHandleA("user32.dll"), "GetCurrentInputMessageSource");
    CHECK(g_get_ims != NULL);
    if (!g_get_ims) return;

    hwnd = CreateWindowA("static", "ims_test", WS_VISIBLE | WS_POPUP,
                         10, 10, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);
    SetWindowLongPtrA(hwnd, GWLP_WNDPROC, (LONG_PTR)ims_wndproc);
    SetForegroundWindow(hwnd);
    drain_msgs();

    hook = SetWindowsHookExA(WH_MOUSE, ims_mouse_hook, NULL, GetCurrentThreadId());
    CHECK(hook != NULL);

    g_seen_ht = g_bad_ht = g_seen_sc = g_bad_sc = g_seen_lbd = g_seen_hook = 0;
    memset(&g_lbd_src, 0, sizeof(g_lbd_src));
    memset(&g_hook_src, 0, sizeof(g_hook_src));
    send_click_at(50, 50);
    drain_msgs();

    CHECK(g_seen_ht > 0);
    CHECK(g_bad_ht == 0);
    CHECK(g_seen_sc > 0);
    CHECK(g_bad_sc == 0);
    CHECK(g_seen_hook > 0);
    CHECK(g_hook_src.deviceType == 2 /* IMDT_MOUSE */);
    CHECK(g_hook_src.originId == 2 /* IMO_INJECTED */);
    CHECK(g_seen_lbd > 0);
    CHECK(g_lbd_src.deviceType == 2 /* IMDT_MOUSE */);
    CHECK(g_lbd_src.originId == 2 /* IMO_INJECTED */);

    /* Also verify WH_MOUSE hook sees input source while window holds capture */
    g_seen_hook = 0;
    memset(&g_hook_src, 0, sizeof(g_hook_src));
    SetCapture(hwnd);
    send_click_at(55, 55);
    drain_msgs();
    ReleaseCapture();
    CHECK(g_seen_hook > 0);
    CHECK(g_hook_src.deviceType == 2);
    CHECK(g_hook_src.originId == 2);

    UnhookWindowsHookEx(hook);
    DestroyWindow(hwnd);
    drain_msgs();
}

static int g_mm_count;
static LRESULT CALLBACK mm_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MOUSEMOVE) g_mm_count++;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_peek_noremove_nolegacy(void)
{
    HWND hwnd;
    RAWINPUTDEVICE rid;
    MSG msg;

    hwnd = CreateWindowA("static", "mm_test", WS_VISIBLE | WS_POPUP,
                         0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);
    SetWindowLongPtrA(hwnd, GWLP_WNDPROC, (LONG_PTR)mm_wndproc);
    SetForegroundWindow(hwnd);
    SetCursorPos(50, 50);
    drain_msgs();

    /* Case A: unpeeked SetCursorPos WM_MOUSEMOVE is discarded by RIDEV_NOLEGACY */
    g_mm_count = 0;
    SetCursorPos(51, 51);
    rid.usUsagePage = 0x01;
    rid.usUsage = 0x02;
    rid.dwFlags = RIDEV_NOLEGACY;
    rid.hwndTarget = hwnd;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)));
    drain_msgs();
    CHECK(g_mm_count == 0);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)));
    drain_msgs();

    /* Case B: PeekMessage(PM_NOREMOVE) before RIDEV_NOLEGACY preserves WM_MOUSEMOVE */
    g_mm_count = 0;
    SetCursorPos(52, 52);
    CHECK(PeekMessageA(&msg, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_NOREMOVE));
    rid.dwFlags = RIDEV_NOLEGACY;
    rid.hwndTarget = hwnd;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)));
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 50, QS_ALLINPUT) == WAIT_OBJECT_0);
    drain_msgs();
    CHECK(g_mm_count >= 1);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)));
    DestroyWindow(hwnd);
    drain_msgs();
}

struct attach_args {
    HWND hwnd;
    HANDLE ready;
    DWORD attach_from;
    BOOL activate;
};

static DWORD WINAPI attach_worker(LPVOID arg)
{
    struct attach_args *a = (struct attach_args *)arg;
    MSG msg;
    a->hwnd = CreateWindowA("static", "att", WS_OVERLAPPEDWINDOW,
                            0, 0, 50, 50, NULL, NULL, NULL, NULL);
    if (a->attach_from)
        AttachThreadInput(a->attach_from, GetCurrentThreadId(), TRUE);
    if (a->activate) {
        SetFocus(a->hwnd);
        SetActiveWindow(a->hwnd);
    }
    SetEvent(a->ready);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    DestroyWindow(a->hwnd);
    return 0;
}

static void test_attach_thread_input_multihop(void)
{
    struct attach_args a1 = {0}, a2 = {0}, a3 = {0};
    DWORD tid1 = 0, tid2 = 0, tid3 = 0;
    HANDLE th1, th2, th3;

    a1.ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    th1 = CreateThread(NULL, 0, attach_worker, &a1, 0, &tid1);
    CHECK(WaitForSingleObject(a1.ready, 5000) == WAIT_OBJECT_0);

    a2.ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    th2 = CreateThread(NULL, 0, attach_worker, &a2, 0, &tid2);
    CHECK(WaitForSingleObject(a2.ready, 5000) == WAIT_OBJECT_0);

    a3.ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    a3.attach_from = tid2;
    a3.activate = TRUE;
    th3 = CreateThread(NULL, 0, attach_worker, &a3, 0, &tid3);
    CHECK(WaitForSingleObject(a3.ready, 5000) == WAIT_OBJECT_0);

    /* Attach main -> tid1 and activate/focus a1.hwnd */
    CHECK(AttachThreadInput(GetCurrentThreadId(), tid1, TRUE));
    SetFocus(a1.hwnd);
    SetActiveWindow(a1.hwnd);
    CHECK(GetActiveWindow() == a1.hwnd);
    CHECK(GetFocus() == a1.hwnd);

    /* Attach tid1 -> tid2: main must adopt {tid2, tid3}'s active/focus window (a3.hwnd) */
    CHECK(AttachThreadInput(tid1, tid2, TRUE));
    CHECK(GetActiveWindow() == a3.hwnd);
    CHECK(GetFocus() == a3.hwnd);

    /* Cyclic attach tid3 -> tid1 (already in same component): must preserve a3.hwnd */
    CHECK(AttachThreadInput(tid3, tid1, TRUE));
    CHECK(GetActiveWindow() == a3.hwnd);
    CHECK(GetFocus() == a3.hwnd);

    /* Detach all edges cleanly and verify refcounted focus cleanup */
    CHECK(AttachThreadInput(tid3, tid1, FALSE));
    CHECK(AttachThreadInput(tid1, tid2, FALSE));
    CHECK(AttachThreadInput(GetCurrentThreadId(), tid1, FALSE));
    CHECK(GetActiveWindow() == NULL);
    CHECK(GetFocus() == NULL);

    PostThreadMessageA(tid1, WM_QUIT, 0, 0);
    PostThreadMessageA(tid2, WM_QUIT, 0, 0);
    PostThreadMessageA(tid3, WM_QUIT, 0, 0);
    WaitForSingleObject(th1, 5000);
    WaitForSingleObject(th2, 5000);
    WaitForSingleObject(th3, 5000);
    CloseHandle(th1); CloseHandle(th2); CloseHandle(th3);
    CloseHandle(a1.ready); CloseHandle(a2.ready); CloseHandle(a3.ready);
}

static DWORD run_self_child(const char *arg)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, arg);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 98;
    WaitForSingleObject(pi.hProcess, 10000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

static void test_cross_process_clip_and_cursor(void)
{
    RECT clip1 = { 10, 20, 30, 40 };
    RECT clip2 = { 12, 22, 32, 42 };
    RECT got, vrect;
    POINT pt;
    HDESK orig_desk, new_desk;

    vrect.left = GetSystemMetrics(SM_XVIRTUALSCREEN);
    vrect.top = GetSystemMetrics(SM_YVIRTUALSCREEN);
    vrect.right = vrect.left + GetSystemMetrics(SM_CXVIRTUALSCREEN);
    vrect.bottom = vrect.top + GetSystemMetrics(SM_CYVIRTUALSCREEN);

    CHECK(ClipCursor(&clip1));
    CHECK(SetCursorPos(25, 35));
    CHECK(run_self_child("--child-clip") == 0);

    /* Child updated clip rect to clip2 and exited: parent must see clip2 */
    CHECK(GetClipCursor(&got));
    CHECK(EqualRect(&got, &clip2));

    /* SwitchDesktop must reset ClipCursor back to virtual desktop rect */
    orig_desk = GetThreadDesktop(GetCurrentThreadId());
    new_desk = CreateDesktopA("wave_ac_clip_desk", NULL, NULL, 0,
                              DESKTOP_SWITCHDESKTOP | DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS, NULL);
    CHECK(new_desk != NULL);
    if (new_desk) {
        CHECK(SwitchDesktop(new_desk));
        CHECK(GetClipCursor(&got));
        CHECK(EqualRect(&got, &vrect));
        CHECK(SwitchDesktop(orig_desk));
        CloseDesktop(new_desk);
    }

    /* Cross-process mouse_event cursor position sync */
    CHECK(ClipCursor(NULL));
    CHECK(SetCursorPos(100, 100));
    CHECK(run_self_child("--child-move") == 0);
    CHECK(GetCursorPos(&pt));
    CHECK(pt.x == 105 && pt.y == 100);

    /* Cross-process ClipCursor in a child that has NOT called GetCursorPos must preserve parent's in-bounds cursor */
    CHECK(ClipCursor(NULL));
    CHECK(SetCursorPos(20, 30));
    CHECK(run_self_child("--child-clip-no-getpos") == 0);
    CHECK(GetCursorPos(&pt));
    CHECK(pt.x == 20 && pt.y == 30);

    /* Cross-process mouse_event must respect parent's active ClipCursor rect */
    CHECK(ClipCursor(&clip1));
    CHECK(SetCursorPos(20, 25));
    CHECK(run_self_child("--child-move-clipped") == 0);
    CHECK(GetCursorPos(&pt));
    CHECK(pt.x == 29 && pt.y == 39);

    /* Cross-process GetPhysicalCursorPos reflects parent's SetCursorPos */
    CHECK(ClipCursor(NULL));
    CHECK(SetCursorPos(25, 35));
    CHECK(run_self_child("--child-phys") == 0);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-clip") == 0) {
        RECT expect = { 10, 20, 30, 40 };
        RECT next = { 12, 22, 32, 42 };
        RECT got;
        POINT pt;
        HWND inv;
        CHECK(GetClipCursor(&got));
        CHECK(EqualRect(&got, &expect));
        CHECK(GetCursorPos(&pt));
        CHECK(pt.x == 25 && pt.y == 35);
        inv = CreateWindowA("static", NULL, WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
        CHECK(inv != NULL);
        DestroyWindow(inv);
        CHECK(GetClipCursor(&got));
        CHECK(EqualRect(&got, &expect));
        CHECK(ClipCursor(&next));
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-move") == 0) {
        mouse_event(MOUSEEVENTF_MOVE, 5, 0, 0, 0);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-clip-no-getpos") == 0) {
        RECT r = { 10, 20, 30, 40 };
        CHECK(ClipCursor(&r));
        return g_fail ? 1 : 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-move-clipped") == 0) {
        mouse_event(MOUSEEVENTF_MOVE, 200, 200, 0, 0);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--child-phys") == 0) {
        typedef BOOL (WINAPI *pGetPhysicalCursorPos_t)(LPPOINT);
        pGetPhysicalCursorPos_t fn = (pGetPhysicalCursorPos_t)GetProcAddress(
            GetModuleHandleA("user32.dll"), "GetPhysicalCursorPos");
        POINT pt = { -1, -1 };
        CHECK(fn != NULL);
        if (fn) {
            CHECK(fn(&pt));
            CHECK(pt.x == 25 && pt.y == 35);
        }
        return g_fail ? 1 : 0;
    }

    test_vkkeyscan_us_less();
    test_input_msg_source_hittest();
    test_peek_noremove_nolegacy();
    test_attach_thread_input_multihop();
    test_cross_process_clip_and_cursor();

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_AC_U32_MENU_SYS_1439 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AC_U32_MENU_SYS_1439 OK\n");
    return 0;
}
