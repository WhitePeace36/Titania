/* user32: string/menu/accelerator resources, menus, the clipboard, message time and position. */
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#include <windows.h>
#include <ddeml.h>
#include <shlobj.h>
#include <shlwapi.h>
#include "abi32.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static WPARAM last_command; static int clip_updates;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COMMAND) last_command = w;
    if (m == WM_CLIPBOARDUPDATE) clip_updates++;
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* ---- SendNotifyMessage / SendMessageCallback to another thread's window: the sender does not wait;
 * the receiver handles the messages in the order sent; the callback runs on the sender's thread when
 * it next retrieves messages ---- */
static HWND an_wnd; static HANDLE an_ready, an_go, an_done; static DWORD an_tid;
static volatile LONG an_seen[8], an_count; static volatile LONG an_cb_count; static DWORD an_cb_thread; static LRESULT an_cb_result;
static LRESULT CALLBACK an_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 7) { LONG i = InterlockedIncrement(&an_count) - 1; if (i < 8) an_seen[i] = (LONG)w; return w * 10; }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI an_thread(void *p)
{
    (void)p;
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = an_proc; wc.lpszClassName = L"TTAsyncNotify"; RegisterClassW(&wc);
    an_wnd = CreateWindowW(L"TTAsyncNotify", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    SetEvent(an_ready);
    WaitForSingleObject(an_go, 5000);            /* not pumping until the sender says so */
    MSG msg; DWORD t0 = GetTickCount();
    while (an_count < 3 && GetTickCount() - t0 < 3000) { if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg); else Sleep(1); }
    SetEvent(an_done);
    WaitForSingleObject(an_go, 5000);
    DestroyWindow(an_wnd);
    return 0;
}
static void CALLBACK an_callback(HWND h, UINT m, ULONG_PTR data, LRESULT r)
{
    if (h == an_wnd && m == WM_APP + 7 && data == 0x55) { an_cb_thread = GetCurrentThreadId(); an_cb_result = r; InterlockedIncrement(&an_cb_count); }
}
static void test_async_send(void)
{
    an_ready = CreateEventW(NULL, FALSE, FALSE, NULL); an_go = CreateEventW(NULL, FALSE, FALSE, NULL); an_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, an_thread, NULL, 0, &an_tid);
    CHECK(WaitForSingleObject(an_ready, 5000) == WAIT_OBJECT_0);
    /* the receiver is not pumping: these must not block */
    DWORD t0 = GetTickCount();
    CHECK(SendNotifyMessageW(an_wnd, WM_APP + 7, 1, 0));
    CHECK(SendNotifyMessageW(an_wnd, WM_APP + 7, 2, 0));
    CHECK(SendMessageCallbackW(an_wnd, WM_APP + 7, 3, 0, an_callback, 0x55));
    CHECK(GetTickCount() - t0 < 1000 && an_count == 0);   /* bug: SendNotifyMessage waited for the other thread */
    SetLastError(0xdeadbeef);
    CHECK(!SendNotifyMessageW(an_wnd, WM_SETTEXT, 0, (LPARAM)L"x") && GetLastError() == ERROR_MESSAGE_SYNC_ONLY);
    /* posting a pointer message fails even to the own thread (Windows 10.0.26100: WM_COPYDATA) */
    COPYDATASTRUCT cds = { 1, 2, (void *)"x" };
    SetLastError(0xdeadbeef);
    CHECK(!PostMessageW(an_wnd, WM_COPYDATA, 0, (LPARAM)&cds) && GetLastError() == ERROR_MESSAGE_SYNC_ONLY);
    SetLastError(0xdeadbeef);
    CHECK(!PostMessageW(NULL, WM_COPYDATA, 0, (LPARAM)&cds) && GetLastError() == ERROR_MESSAGE_SYNC_ONLY);
    SetLastError(0xdeadbeef);
    CHECK(!PostThreadMessageW(GetCurrentThreadId(), WM_COPYDATA, 0, (LPARAM)&cds) && GetLastError() == ERROR_MESSAGE_SYNC_ONLY);
    SetLastError(0xdeadbeef);
    CHECK(!SendMessageCallbackW((HWND)(ULONG_PTR)0xDEAD0, WM_APP + 7, 0, 0, an_callback, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetEvent(an_go);
    CHECK(WaitForSingleObject(an_done, 5000) == WAIT_OBJECT_0);
    CHECK(an_count == 3 && an_seen[0] == 1 && an_seen[1] == 2 && an_seen[2] == 3);   /* bug: sent messages ran last-in first-out */
    CHECK(an_cb_count == 0);                       /* the reply waits for this thread to look at its queue */
    MSG msg; DWORD t1 = GetTickCount();
    while (!an_cb_count && GetTickCount() - t1 < 2000) { PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); Sleep(1); }
    CHECK(an_cb_count == 1 && an_cb_thread == GetCurrentThreadId() && an_cb_result == 30);
    SetEvent(an_go);
    WaitForSingleObject(th, 5000); CloseHandle(th);
    /* own thread: at once, callback included */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = an_proc; wc.lpszClassName = L"TTAsyncLocal"; RegisterClassW(&wc);
    an_wnd = CreateWindowW(L"TTAsyncLocal", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    an_count = 0; an_cb_count = 0;
    CHECK(SendMessageCallbackW(an_wnd, WM_APP + 7, 4, 0, an_callback, 0x55) && an_count == 1 && an_cb_count == 1 && an_cb_result == 40);
    DestroyWindow(an_wnd);
}
/* ---- SendMessageCallback from a thread that ends before the reply: the callback is never called, and never on
 * another thread. Review 100 F2: the sender was not pinned; once it ended and was reaped, its tt_thread went to the
 * next new thread, and the reply (with the callback) was queued to that unrelated thread. ---- */
static HWND dc_wnd; static volatile LONG dc_cb_count; static volatile DWORD dc_cb_thread; static HANDLE dc_b_ready, dc_b_stop;
static void CALLBACK dc_callback(HWND h, UINT m, ULONG_PTR data, LRESULT r)
{
    (void)h; (void)m; (void)data; (void)r; dc_cb_thread = GetCurrentThreadId(); InterlockedIncrement(&dc_cb_count);
}
static DWORD WINAPI dc_sender(void *p) { (void)p; return SendMessageCallbackW(dc_wnd, WM_APP + 9, 1, 0, dc_callback, 7) ? 0 : 1; }
static DWORD WINAPI dc_noop(void *p) { (void)p; return 0; }
static DWORD WINAPI dc_other(void *p)
{
    (void)p; MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);   /* a message queue */
    SetEvent(dc_b_ready);
    while (WaitForSingleObject(dc_b_stop, 0) != WAIT_OBJECT_0) { while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg); Sleep(1); }
    return 0;
}
static void test_callback_dead_sender(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"TTDeadSender"; RegisterClassW(&wc);
    dc_wnd = CreateWindowW(L"TTDeadSender", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    dc_b_ready = CreateEventW(NULL, TRUE, FALSE, NULL); dc_b_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int round = 0; round < 4; round++) {
        HANDLE a = CreateThread(NULL, 0, dc_sender, NULL, 0, NULL);
        DWORD code = 1;
        CHECK(WaitForSingleObject(a, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(a, &code) && code == 0);
        CloseHandle(a);
        Sleep(20);   /* its host thread is gone: the next thread start reaps it */
        HANDLE n = CreateThread(NULL, 0, dc_noop, NULL, 0, NULL);
        WaitForSingleObject(n, 5000); CloseHandle(n);
        Sleep(20);
        ResetEvent(dc_b_ready); ResetEvent(dc_b_stop);
        DWORD btid = 0;
        HANDLE b = CreateThread(NULL, 0, dc_other, NULL, 0, &btid);
        CHECK(WaitForSingleObject(dc_b_ready, 5000) == WAIT_OBJECT_0);
        pump();   /* handles the sent message: the reply goes to the ended sender */
        Sleep(50);
        SetEvent(dc_b_stop); WaitForSingleObject(b, 5000); CloseHandle(b);
        CHECK(dc_cb_count == 0);   /* review 100 F2: the callback ran on the thread that reused the sender's memory */
        if (dc_cb_count) { printf("  callback ran on thread %lu (other thread %lu)\n", dc_cb_thread, btid); break; }
    }
    DestroyWindow(dc_wnd);
    CloseHandle(dc_b_ready); CloseHandle(dc_b_stop);
}
/* ---- GetLastInputInfo: the time of the last input, not of the call (bug: dwTime was GetTickCount()) ---- */
/* a process started long after the last input reports its start as the last input (bug: hours of idle at once) */
static DWORD idle_of_child(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 32]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" lastinput-child", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFF;
    WaitForSingleObject(pi.hProcess, 20000);
    DWORD code = 0xFFFFFFFE; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static void test_last_input(void)
{
    /* first, before this process raises the word: 1.5 s without input, then a new process */
    Sleep(1500);
    DWORD child_idle = idle_of_child();
    CHECK(child_idle < 1000);
    LASTINPUTINFO li = { sizeof li }, li2 = { sizeof li };
    CHECK(GetLastInputInfo(&li) && li.dwTime <= GetTickCount());
    int same = 0;   /* other processes of the session may inject input meanwhile: one quiet try is enough */
    for (int i = 0; i < 5 && !same; i++) {
        CHECK(GetLastInputInfo(&li));
        Sleep(30);
        CHECK(GetLastInputInfo(&li2));
        same = li2.dwTime == li.dwTime;
    }
    CHECK(same);
    INPUT in = { 0 };
    in.type = INPUT_MOUSE; in.mi.dwFlags = MOUSEEVENTF_MOVE;                  /* a move by 0, 0 */
    DWORD t0 = GetTickCount();
    CHECK(SendInput(1, &in, sizeof in) == 1);
    CHECK(GetLastInputInfo(&li));
    DWORD t1 = GetTickCount();
    CHECK(li.dwTime >= t0 && li.dwTime <= t1);
    /* misuse: a wrong size, NULL */
    LASTINPUTINFO bad = { 0, 0x1234 };
    SetLastError(0);
    CHECK(!GetLastInputInfo(&bad) && GetLastError() == ERROR_INVALID_PARAMETER && bad.dwTime == 0x1234);
    bad.cbSize = sizeof bad + 4;
    SetLastError(0);
    CHECK(!GetLastInputInfo(&bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetLastInputInfo(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* CloseWindow, DragDetect, SetDoubleClickTime, SetLastErrorEx, OpenDesktopA, EnumDesktopWindows,
 * ShutdownBlockReason*: they were unresolved (0 returned, nothing done) */
static int enum_count;
static HWND enum_seen;
static BOOL CALLBACK count_proc(HWND h, LPARAM lp) { enum_count++; if (h == (HWND)lp) enum_seen = h; return TRUE; }
static void test_more_user32(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"TitaniaUser32More"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"TitaniaUser32More", L"more", WS_OVERLAPPEDWINDOW, 10, 10, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    ShowWindow(w, SW_SHOWNORMAL);
    /* CloseWindow minimizes, the window stays */
    CHECK(CloseWindow(w) && IsWindow(w) && IsIconic(w));
    ShowWindow(w, SW_RESTORE);
    SetLastError(0);
    CHECK(!CloseWindow((HWND)(ULONG_PTR)0xdead0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* DragDetect: a move beyond SM_CXDRAG is a drag, a button release first is not */
    POINT org = { 50, 40 }, scr = org;
    ClientToScreen(w, &scr);
    int dx = GetSystemMetrics(SM_CXDRAG);
    CHECK(dx == 4 && GetSystemMetrics(SM_CYDRAG) == 4);   /* bug: 0 */
    SetCursorPos(scr.x, scr.y);   /* where the button went down: a move the capture change makes is inside the box */
    MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    CHECK(DragDetect(w, org) == FALSE && GetCapture() != w);   /* the button is up: FALSE at once (Win11: user32:win test_DragDetect) */
    BYTE ks[256]; GetKeyboardState(ks); ks[VK_LBUTTON] = 0x80; SetKeyboardState(ks);   /* held from here on */
    PostMessageW(w, WM_MOUSEMOVE, 0, MAKELPARAM(org.x + 1, org.y));                  /* inside the box */
    PostMessageW(w, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(org.x + dx + 2, org.y));     /* out */
    CHECK(DragDetect(w, org) == TRUE && GetCapture() != w);
    PostMessageW(w, WM_MOUSEMOVE, 0, MAKELPARAM(org.x + 1, org.y + 1));
    PostMessageW(w, WM_LBUTTONUP, 0, MAKELPARAM(org.x + 1, org.y + 1));
    PostMessageW(w, WM_MOUSEMOVE, 0, MAKELPARAM(org.x + dx + 20, org.y));             /* after the release: not looked at */
    CHECK(DragDetect(w, org) == FALSE && GetCapture() != w);
    CHECK(PeekMessageW(&m, w, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE) && m.message == WM_MOUSEMOVE);   /* left in the queue */
    ks[VK_LBUTTON] = 0; SetKeyboardState(ks);
    SetLastError(0);
    CHECK(!DragDetect((HWND)(ULONG_PTR)0xdead0, scr) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* SetDoubleClickTime: 0 is the default 500 ms */
    UINT dc = GetDoubleClickTime();
    CHECK(SetDoubleClickTime(321) && GetDoubleClickTime() == 321);
    CHECK(SetDoubleClickTime(0) && GetDoubleClickTime() == 500);
    CHECK(SetDoubleClickTime(dc));
    /* SetLastErrorEx: the error, whatever the type */
    SetLastErrorEx(ERROR_FILE_NOT_FOUND, SLE_WARNING);
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastErrorEx(0, 0);
    CHECK(GetLastError() == 0);
    /* OpenDesktopA, EnumDesktopWindows */
    HDESK d = OpenDesktopA("Default", 0, FALSE, DESKTOP_ENUMERATE);
    CHECK(d != NULL);
    SetLastError(0);
    CHECK(OpenDesktopA("NoSuchDesktopTitania", 0, FALSE, DESKTOP_ENUMERATE) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    enum_count = 0; enum_seen = NULL;
    CHECK(EnumDesktopWindows(d, count_proc, (LPARAM)w) && enum_seen == w && enum_count >= 1);
    int with_d = enum_count;
    enum_count = 0; enum_seen = NULL;
    CHECK(EnumDesktopWindows(NULL, count_proc, (LPARAM)w) && enum_seen == w && enum_count == with_d);   /* NULL: this thread's desktop */
    HDESK other = CreateDesktopW(L"TitaniaOtherDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    enum_count = 0;
    CHECK(other && EnumDesktopWindows(other, count_proc, 0) && enum_count == 0);   /* nothing on it */
    SetLastError(0);
    CHECK(!EnumDesktopWindows((HDESK)(ULONG_PTR)0xdead0, count_proc, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!EnumDesktopWindows(GetProcessWindowStation() ? (HDESK)GetProcessWindowStation() : NULL, count_proc, 0) && GetLastError() == ERROR_INVALID_HANDLE);   /* a window station is no desktop */
    CloseDesktop(d);
    /* ShutdownBlockReason*: one reason per window */
    WCHAR buf[64]; DWORD len = 0;
    CHECK(!ShutdownBlockReasonQuery(w, NULL, &len));                                 /* none yet */
    CHECK(ShutdownBlockReasonCreate(w, L"Saving"));
    CHECK(ShutdownBlockReasonQuery(w, NULL, &len) && len == 7);
    len = 3;
    SetLastError(0);
    CHECK(!ShutdownBlockReasonQuery(w, buf, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 7);
    len = 64;
    CHECK(ShutdownBlockReasonQuery(w, buf, &len) && len == 7 && !wcscmp(buf, L"Saving"));
    CHECK(ShutdownBlockReasonCreate(w, L"Busy"));                                      /* replaced */
    len = 64;
    CHECK(ShutdownBlockReasonQuery(w, buf, &len) && !wcscmp(buf, L"Busy"));
    CHECK(ShutdownBlockReasonDestroy(w));
    CHECK(!ShutdownBlockReasonDestroy(w));                                             /* twice */
    CHECK(!ShutdownBlockReasonQuery(w, NULL, &len));
    SetLastError(0);
    CHECK(!ShutdownBlockReasonCreate((HWND)(ULONG_PTR)0xdead0, L"x") && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0);
    CHECK(!ShutdownBlockReasonCreate(w, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ShutdownBlockReasonCreate(w, L"gone"));
    DestroyWindow(w);
    SetLastError(0);
    CHECK(!ShutdownBlockReasonQuery(w, NULL, &len) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* a destroyed window */
}

/* ---- RegisterHotKey / UnregisterHotKey / WM_HOTKEY (bug: RegisterHotKey always failed with
 * ERROR_HOTKEY_ALREADY_REGISTERED and no WM_HOTKEY ever came) ---- */
static struct { int hotkeys, keydown, keyup, sysup, altup_keyup; HWND hk_hwnd; WPARAM hk_id; LPARAM hk_lp; UINT vk_down; } hk;
static void hk_drain(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_HOTKEY) { hk.hotkeys++; hk.hk_hwnd = m.hwnd; hk.hk_id = m.wParam; hk.hk_lp = m.lParam; }
        if ((m.message == WM_KEYDOWN || m.message == WM_SYSKEYDOWN) && m.wParam != VK_CONTROL && m.wParam != VK_SHIFT && m.wParam != VK_MENU) { hk.keydown++; hk.vk_down = (UINT)m.wParam; }
        if ((m.message == WM_KEYUP || m.message == WM_SYSKEYUP) && m.wParam != VK_CONTROL && m.wParam != VK_SHIFT && m.wParam != VK_MENU) hk.keyup++;
        if (m.message == WM_SYSKEYUP && m.wParam == VK_MENU) hk.sysup++;
        if (m.message == WM_KEYUP && m.wParam == VK_MENU) hk.altup_keyup++;
        DispatchMessageW(&m);
    }
}
static void key(BYTE vk, BOOL up) { keybd_event(vk, 0, up ? KEYEVENTF_KEYUP : 0, 0); }
static HWND other_wnd; static HANDLE other_ready, other_go;
static DWORD WINAPI other_thread(void *p)
{
    other_wnd = CreateWindowExW(0, L"STATIC", L"other", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetEvent(other_ready);
    WaitForSingleObject(other_go, 10000);
    DestroyWindow(other_wnd);
    return 0;
}
static DWORD WINAPI hotkey_thread(void *p) { (void)p; return RegisterHotKey(NULL, 3, MOD_CONTROL | MOD_ALT, 'Y') ? 1 : 0; }
static void test_hotkeys(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"hotkeys", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    SetFocus(w);
    pump();
    SetLastError(0xdead);
    CHECK(!UnregisterHotKey(NULL, 0) && GetLastError() == ERROR_HOTKEY_NOT_REGISTERED);
    SetLastError(0xdead);
    CHECK(!UnregisterHotKey(w, 0) && GetLastError() == ERROR_HOTKEY_NOT_REGISTERED);
    CHECK(RegisterHotKey(w, 5, MOD_CONTROL | MOD_SHIFT, 'K'));
    /* the combination belongs to one registration: another id, the thread, the same one again */
    SetLastError(0xdead);
    CHECK(!RegisterHotKey(w, 4, MOD_CONTROL | MOD_SHIFT, 'K') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED);
    SetLastError(0xdead);
    CHECK(!RegisterHotKey(NULL, 5, MOD_CONTROL | MOD_SHIFT, 'K') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED);
    SetLastError(0xdead);
    CHECK(!RegisterHotKey(w, 5, MOD_CONTROL | MOD_SHIFT, 'K') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED);
    /* no window, another thread's window */
    SetLastError(0xdead);
    CHECK(!RegisterHotKey((HWND)(ULONG_PTR)0xdead0, 1, MOD_ALT, 'Q') && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead);
    CHECK(!UnregisterHotKey((HWND)(ULONG_PTR)0xdead0, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    other_ready = CreateEventW(NULL, TRUE, FALSE, NULL); other_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    WaitForSingleObject(other_ready, 10000);
    SetLastError(0xdead);
    CHECK(!RegisterHotKey(other_wnd, 1, MOD_ALT, 'Q') && GetLastError() == ERROR_WINDOW_OF_OTHER_THREAD);
    SetEvent(other_go); WaitForSingleObject(th, 10000); CloseHandle(th);

    /* Ctrl+Shift+K: WM_HOTKEY to the window, the key-down eaten, the key-up delivered, the key down */
    memset(&hk, 0, sizeof hk);
    key(VK_CONTROL, FALSE); key(VK_SHIFT, FALSE); key('K', FALSE);
    CHECK(HIWORD(GetQueueStatus(QS_HOTKEY)) & QS_HOTKEY);
    CHECK(GetAsyncKeyState('K') & 0x8000);
    hk_drain();
    CHECK(hk.hotkeys == 1 && hk.hk_hwnd == w && hk.hk_id == 5 && hk.hk_lp == MAKELPARAM(MOD_CONTROL | MOD_SHIFT, 'K') && hk.keydown == 0);
    key('K', TRUE); hk_drain();
    CHECK(hk.keyup == 1);
    /* other modifiers: no hot key (exact match), the key arrives */
    memset(&hk, 0, sizeof hk);
    key(VK_SHIFT, TRUE); key('K', FALSE); key('K', TRUE); key(VK_CONTROL, TRUE); hk_drain();
    CHECK(hk.hotkeys == 0 && hk.keydown == 1 && hk.vk_down == 'K');
    /* GetAsyncKeyState bit 0: a tap between two calls is seen once (taken atomically), then cleared */
    CHECK(GetAsyncKeyState('K') == 1 && GetAsyncKeyState('K') == 0);
    /* auto-repeat fires again, unless MOD_NOREPEAT */
    CHECK(RegisterHotKey(w, 6, MOD_CONTROL | MOD_NOREPEAT, 'L'));
    memset(&hk, 0, sizeof hk);
    key(VK_CONTROL, FALSE); key('L', FALSE); key('L', FALSE); key('L', TRUE); hk_drain();
    CHECK(hk.hotkeys == 1 && hk.hk_id == 6 && hk.hk_lp == MAKELPARAM(MOD_CONTROL, 'L') && hk.keydown == 0);
    memset(&hk, 0, sizeof hk);
    key(VK_SHIFT, FALSE); key('K', FALSE); key('K', FALSE); key('K', TRUE); key(VK_SHIFT, TRUE); key(VK_CONTROL, TRUE); hk_drain();
    CHECK(hk.hotkeys == 2 && hk.hk_id == 5);
    /* a posted WM_HOTKEY sets QS_HOTKEY as well */
    pump();
    PostMessageW(w, WM_HOTKEY, 0, 0);
    CHECK(HIWORD(GetQueueStatus(QS_HOTKEY)) & QS_HOTKEY);
    pump();
    /* the same window and id with another combination: replaced, the old one is free */
    CHECK(RegisterHotKey(w, 5, MOD_CONTROL | MOD_ALT, 'K'));
    memset(&hk, 0, sizeof hk);
    key(VK_CONTROL, FALSE); key(VK_SHIFT, FALSE); key('K', FALSE); key('K', TRUE); key(VK_SHIFT, TRUE); key(VK_CONTROL, TRUE); hk_drain();
    CHECK(hk.hotkeys == 0 && hk.keydown == 1);
    CHECK(RegisterHotKey(w, 9, MOD_CONTROL | MOD_SHIFT, 'K') && UnregisterHotKey(w, 9));
    CHECK(UnregisterHotKey(w, 5));
    SetLastError(0xdead);
    CHECK(!UnregisterHotKey(w, 5) && GetLastError() == ERROR_HOTKEY_NOT_REGISTERED);
    /* a thread hot key: WM_HOTKEY without a window; Alt released after it is WM_KEYUP, not the
     * WM_SYSKEYUP of an Alt pressed alone (which would open the menu) */
    CHECK(RegisterHotKey(NULL, 7, MOD_ALT, 'J'));
    memset(&hk, 0, sizeof hk);
    key(VK_MENU, FALSE); key('J', FALSE); key('J', TRUE); key(VK_MENU, TRUE); hk_drain();
    CHECK(hk.hotkeys == 1 && hk.hk_hwnd == NULL && hk.hk_id == 7 && hk.hk_lp == MAKELPARAM(MOD_ALT, 'J'));
    CHECK(hk.altup_keyup == 1 && hk.sysup == 0);
    SetLastError(0xdead);
    CHECK(!UnregisterHotKey(w, 7) && GetLastError() == ERROR_HOTKEY_NOT_REGISTERED);   /* the thread's, not the window's */
    CHECK(UnregisterHotKey(NULL, 7));
    /* unknown modifier bits */
    SetLastError(0xdead);
    CHECK(!RegisterHotKey(w, 8, 0x100, 'M') && GetLastError() == ERROR_INVALID_FLAGS);
    /* a destroyed window's hot keys go with it */
    CHECK(RegisterHotKey(w, 6 + 100, MOD_SHIFT | MOD_ALT, 'P'));
    DestroyWindow(w);
    CHECK(RegisterHotKey(NULL, 8, MOD_SHIFT | MOD_ALT, 'P') && UnregisterHotKey(NULL, 8));
    CHECK(RegisterHotKey(NULL, 9, MOD_CONTROL | MOD_NOREPEAT, 'L'));   /* id 6's too */
    UnregisterHotKey(NULL, 9);
    /* review F3: a thread's hot keys go when it ends (they stayed: the combination taken for good, the key
     * eaten, WM_HOTKEY piling up in the dead thread's queue) */
    {
        HANDLE t = CreateThread(NULL, 0, hotkey_thread, NULL, 0, NULL);
        DWORD code = 0;
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 1);
        CloseHandle(t);
        CHECK(RegisterHotKey(NULL, 3, MOD_CONTROL | MOD_ALT, 'Y'));
        memset(&hk, 0, sizeof hk);
        key(VK_CONTROL, FALSE); key(VK_MENU, FALSE); key('Y', FALSE); key('Y', TRUE); key(VK_MENU, TRUE); key(VK_CONTROL, TRUE); hk_drain();
        CHECK(hk.hotkeys == 1 && hk.hk_id == 3 && hk.hk_hwnd == NULL);   /* ours now, not the dead thread's */
        CHECK(UnregisterHotKey(NULL, 3));
    }
    pump();
}

/* ---- WaitForInputIdle, GetGuiResources. Audit 5.5: both returned 0 for any handle and flags ---- */
/* ---- power notifications: the handles were fixed values and Unregister accepted anything; nothing was sent.
 * A window gets the setting's current value at registration (PBT_POWERSETTINGCHANGE) ---- */
static const GUID pw_display = { 0x6fe69556, 0x704a, 0x47a0, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };   /* CONSOLE_DISPLAY_STATE */
static const GUID pw_acdc = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 } };
static const GUID pw_scheme = { 0x245d8541, 0x3943, 0x4422, { 0xb0, 0x25, 0x13, 0xa7, 0x84, 0xf6, 0x79, 0xb7 } };   /* POWERSCHEME_PERSONALITY */
static const GUID pw_unknown = { 0x12345678, 0x1234, 0x1234, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static int pw_count, pw_display_on = -1, pw_acdc_val = -1, pw_scheme_ok, pw_unknown_seen;
static LRESULT CALLBACK pw_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_POWERBROADCAST && w == PBT_POWERSETTINGCHANGE) {
        const POWERBROADCAST_SETTING *s = (const POWERBROADCAST_SETTING *)l;
        pw_count++;
        if (IsEqualGUID(&s->PowerSetting, &pw_display) && s->DataLength == 4) pw_display_on = *(const DWORD *)s->Data;
        if (IsEqualGUID(&s->PowerSetting, &pw_acdc) && s->DataLength == 4) pw_acdc_val = *(const DWORD *)s->Data;
        if (IsEqualGUID(&s->PowerSetting, &pw_scheme) && s->DataLength == sizeof(GUID)) pw_scheme_ok = ((const GUID *)s->Data)->Data1 == 0x381b4222;
        if (IsEqualGUID(&s->PowerSetting, &pw_unknown)) pw_unknown_seen = 1;
        return TRUE;
    }
    return DefWindowProcW(h, m, w, l);
}
static void test_power_notifications(HINSTANCE inst)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = pw_proc; wc.hInstance = inst; wc.lpszClassName = L"TTPowerNotify";
    RegisterClassW(&wc);
    HWND w = CreateWindowW(L"TTPowerNotify", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, inst, NULL);
    CHECK(w != NULL);
    HPOWERNOTIFY a = RegisterPowerSettingNotification(w, &pw_display, DEVICE_NOTIFY_WINDOW_HANDLE);
    HPOWERNOTIFY b = RegisterPowerSettingNotification(w, &pw_acdc, DEVICE_NOTIFY_WINDOW_HANDLE);
    HPOWERNOTIFY c = RegisterPowerSettingNotification(w, &pw_scheme, DEVICE_NOTIFY_WINDOW_HANDLE);
    HPOWERNOTIFY d = RegisterPowerSettingNotification(w, &pw_unknown, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(a && b && c && d && a != b && b != c && c != d);
    pump();
    CHECK(pw_count == 3 && pw_display_on == 1 && (pw_acdc_val == 0 || pw_acdc_val == 1) && pw_scheme_ok && !pw_unknown_seen);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterPowerSettingNotification(w, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterPowerSettingNotification(w, &pw_acdc, 2) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(UnregisterPowerSettingNotification(a) && UnregisterPowerSettingNotification(b));
    CHECK(UnregisterPowerSettingNotification(c) && UnregisterPowerSettingNotification(d));
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterPowerSettingNotification(a) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterPowerSettingNotification((HPOWERNOTIFY)(ULONG_PTR)0x4D01) && GetLastError() == ERROR_INVALID_HANDLE);
    /* suspend/resume: its own handles */
    HPOWERNOTIFY s = RegisterSuspendResumeNotification(w, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(s != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterPowerSettingNotification(s) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterSuspendResumeNotification(NULL, 2 /* DEVICE_NOTIFY_CALLBACK */) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterSuspendResumeNotification(w, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(UnregisterSuspendResumeNotification(s));
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterSuspendResumeNotification(s) && GetLastError() == ERROR_INVALID_HANDLE);
    DestroyWindow(w);
}

static void test_gui_resources(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    CHECK(WaitForInputIdle(NULL, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(WaitForInputIdle((HANDLE)(ULONG_PTR)0xdead0, INFINITE) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(WaitForInputIdle(ev, 0) == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE);   /* not a process */
    SetLastError(0);
    CHECK(WaitForInputIdle(GetCurrentProcess(), 0) == WAIT_FAILED && GetLastError() == ERROR_NOT_GUI_PROCESS);

    HANDLE me = GetCurrentProcess();
    DWORD g0 = GetGuiResources(me, GR_GDIOBJECTS), u0 = GetGuiResources(me, GR_USEROBJECTS);
    HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
    CHECK(br && GetGuiResources(me, GR_GDIOBJECTS) == g0 + 1);
    CHECK(GetGuiResources(me, GR_GDIOBJECTS_PEAK) >= g0 + 1);
    CHECK(GetGuiResources((HANDLE)(LONG_PTR)-2 /* GR_GLOBAL */, GR_GDIOBJECTS) >= g0 + 1);
    GetStockObject(BLACK_BRUSH);
    CHECK(GetGuiResources(me, GR_GDIOBJECTS) == g0 + 1);   /* stock objects are not the process's */
    DeleteObject(br);
    CHECK(GetGuiResources(me, GR_GDIOBJECTS) == g0 && GetGuiResources(me, GR_GDIOBJECTS_PEAK) >= g0 + 1);
    /* First window on a thread also creates the thread's Default IME window on Win11; a second window adds +1. */
    HWND w = CreateWindowA("static", "gr", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    DWORD u1 = GetGuiResources(me, GR_USEROBJECTS);
    CHECK(w && u1 >= u0 + 1 && GetGuiResources(me, GR_USEROBJECTS_PEAK) >= u1);
    HWND w2 = CreateWindowA("static", "gr2", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w2 && GetGuiResources(me, GR_USEROBJECTS) == u1 + 1 && GetGuiResources(me, GR_USEROBJECTS_PEAK) >= u1 + 1);
    DestroyWindow(w2);
    DestroyWindow(w);
    CHECK(GetGuiResources(me, GR_USEROBJECTS) == u0 && GetGuiResources(me, GR_USEROBJECTS_PEAK) >= u1 + 1);
    /* a real handle to this process counts the same */
    HANDLE self = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(self && GetGuiResources(self, GR_GDIOBJECTS) == g0);
    if (self) CloseHandle(self);
    SetLastError(0);
    CHECK(GetGuiResources(me, 3) == 0 && GetLastError() == 0);   /* Win11 26100 accepts flag 3 -> 0, gle=0 */
    DWORD bad_flags[] = { 5, 8, 0x10000, 0xFFFFFFFF };
    for (int i = 0; i < 4; i++) {
        SetLastError(0);
        CHECK(GetGuiResources(me, bad_flags[i]) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    SetLastError(0);
    CHECK(GetGuiResources(NULL, GR_GDIOBJECTS) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetGuiResources(ev, GR_USEROBJECTS) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(ev);
}

/* pointer, touch and gestures: no pointer device, pointer id, touch input or gesture handle exists, so each query
 * fails as Windows does for an unknown one; the touch window registration is kept */
/* ---- CallMsgFilter(A/W) and win32u's NtUserCallMsgFilter: WH_SYSMSGFILTER first, then WH_MSGFILTER; TRUE when a
 * hook returned non-zero (bug: missing, CEF's delay-load import of CallMsgFilterW raised 0xC06D007F) ---- */
static int mf_order[16], mf_n; static LRESULT mf_sys_ret, mf_ret, mf_ret2; static HHOOK mf_hook_sys, mf_hook, mf_hook2;
static UINT mf_seen_msg; static int mf_seen_code; static LPARAM mf_lp;
typedef BOOL (WINAPI *msgfilter_fn)(MSG *, int);
static msgfilter_fn mf_reenter; static int mf_reenter_left;
static LRESULT CALLBACK mf_sys_proc(int c, WPARAM w, LPARAM l)
{
    if (mf_n < 16) mf_order[mf_n++] = 1;
    mf_seen_code = c; mf_seen_msg = ((MSG *)l)->message; mf_lp = l;
    ((MSG *)l)->message = 0x1234;   /* CallMsgFilter keeps caller's MSG untouched; NtUserCallMsgFilter writes back */
    return mf_sys_ret ? mf_sys_ret : CallNextHookEx(mf_hook_sys, c, w, l);
}
static LRESULT CALLBACK mf_proc(int c, WPARAM w, LPARAM l)
{
    if (mf_n < 16) mf_order[mf_n++] = 2;
    if (mf_reenter && mf_reenter_left > 0) {
        mf_reenter_left--;
        BOOL r = mf_reenter((MSG *)l, c);
        if (mf_n < 16) mf_order[mf_n++] = r ? 8 : 9;
    }
    return mf_ret ? mf_ret : CallNextHookEx(mf_hook, c, w, l);
}
static LRESULT CALLBACK mf_proc2(int c, WPARAM w, LPARAM l)
{
    if (mf_n < 16) mf_order[mf_n++] = 3;
    return mf_ret2 ? mf_ret2 : CallNextHookEx(mf_hook2, c, w, l);
}
static void test_msg_filter(void)
{
    HMODULE u = GetModuleHandleA("user32.dll"), w32u = LoadLibraryA("win32u.dll");
    msgfilter_fn fw = (msgfilter_fn)GetProcAddress(u, "CallMsgFilterW"), fa = (msgfilter_fn)GetProcAddress(u, "CallMsgFilterA"),
                 f0 = (msgfilter_fn)GetProcAddress(u, "CallMsgFilter"), fnt = w32u ? (msgfilter_fn)GetProcAddress(w32u, "NtUserCallMsgFilter") : NULL;
    CHECK(fw && fa && f0 && fnt);
    if (!fw || !fa || !f0 || !fnt) return;
    MSG m = { NULL, WM_KEYDOWN, 'A', 0, 0, { 0, 0 } };
    /* no hooks: FALSE, the message is not read (NULL and bad pointers too) */
    CHECK(!fw(&m, MSGF_DIALOGBOX) && !fw(NULL, 0) && !fw((MSG *)(ULONG_PTR)0x1234, 0));
    mf_hook = SetWindowsHookExW(WH_MSGFILTER, mf_proc, NULL, GetCurrentThreadId());
    mf_hook2 = SetWindowsHookExW(WH_MSGFILTER, mf_proc2, NULL, GetCurrentThreadId());   /* newest first: runs first */
    mf_hook_sys = SetWindowsHookExW(WH_SYSMSGFILTER, mf_sys_proc, GetModuleHandleW(NULL), 0);
    CHECK(mf_hook && mf_hook2 && mf_hook_sys);
    /* multi-hook WH_MSGFILTER chaining via CallNextHookEx: mf_proc2 short-circuits when non-zero, chains when 0 */
    mf_n = 0; mf_sys_ret = 0; mf_ret = 0; mf_ret2 = 7;
    CHECK(fw(&m, MSGF_MENU) == TRUE && mf_n == 2 && mf_order[0] == 1 && mf_order[1] == 3);
    mf_n = 0; mf_ret2 = 0;
    CHECK(!fw(&m, MSGF_MENU) && mf_n == 3 && mf_order[0] == 1 && mf_order[1] == 3 && mf_order[2] == 2);
    CHECK(UnhookWindowsHookEx(mf_hook2));
    /* both return 0: SYSMSGFILTER, then MSGFILTER, FALSE; user32 leaves caller's MSG unchanged */
    mf_n = 0; mf_sys_ret = 0; mf_ret = 0;
    CHECK(!fw(&m, MSGF_MENU) && mf_n == 2 && mf_order[0] == 1 && mf_order[1] == 2);
    CHECK(mf_seen_code == MSGF_MENU && mf_seen_msg == WM_KEYDOWN && m.message == WM_KEYDOWN && mf_lp != (LPARAM)&m);
    /* a WH_MSGFILTER hook answering: TRUE */
    mf_n = 0; mf_ret = 1;
    CHECK(fa(&m, MSGF_DIALOGBOX) == TRUE && mf_n == 2);
    /* the WH_SYSMSGFILTER hook answering: TRUE, WH_MSGFILTER is not called */
    mf_n = 0; mf_sys_ret = 5; mf_ret = 0;
    CHECK(f0(&m, MSGF_DIALOGBOX) == TRUE && mf_n == 1 && mf_order[0] == 1);
    /* L2: win32u!NtUserCallMsgFilter writes hook modifications back to *msg (hooks still get a copy) */
    MSG m2 = m;
    mf_n = 0; mf_sys_ret = 0; mf_ret = 0;
    CHECK(fnt(&m2, MSGF_SCROLLBAR) == FALSE && mf_n == 2 && mf_seen_code == MSGF_SCROLLBAR && mf_lp != (LPARAM)&m2 && m2.message == 0x1234);
    /* L3: WM_MAXIMUM is 0x1FFFF (accepted); 0x20000 is rejected with ERROR_INVALID_PARAMETER */
    MSG edge = m; edge.message = 0x1FFFF;
    mf_n = 0; CHECK(!fw(&edge, 0) && mf_n == 2 && mf_seen_msg == 0x1FFFF);
    MSG bad = m; bad.message = 0x20000;
    mf_n = 0; SetLastError(0);
    CHECK(!fw(&bad, 0) && GetLastError() == ERROR_INVALID_PARAMETER && mf_n == 0);
    SetLastError(0);
    CHECK(!fw(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER && mf_n == 0);
    /* M3: non-NULL bad/unmapped/noaccess/readonly/unaligned msg pointers fail cleanly without faulting */
    mf_n = 0; SetLastError(0);
    CHECK(!fw((MSG *)(ULONG_PTR)0x1234, 0) && GetLastError() == ERROR_NOACCESS && mf_n == 0);
    SetLastError(0);
    CHECK(!fnt((MSG *)(ULONG_PTR)0x1234, 0) && GetLastError() == ERROR_NOACCESS && mf_n == 0);
    MSG *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL);
    if (ro) {
        *ro = m;
        DWORD oldp;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));
        mf_n = 0; CHECK(!fw(ro, 0) && mf_n == 2);          /* CallMsgFilter only reads *msg */
        mf_n = 0; SetLastError(0);
        CHECK(!fnt(ro, 0) && GetLastError() == ERROR_NOACCESS && mf_n == 0);   /* NtUserCallMsgFilter writes back */
        CHECK(VirtualProtect(ro, 4096, PAGE_NOACCESS, &oldp));
        mf_n = 0; SetLastError(0);
        CHECK(!fw(ro, 0) && GetLastError() == ERROR_NOACCESS && mf_n == 0);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    char unaligned[sizeof(MSG) + 4];
    memcpy(unaligned + 1, &m, sizeof m);
    mf_n = 0; CHECK(!fw((MSG *)(unaligned + 1), MSGF_MENU) && mf_n == 2 && mf_seen_msg == WM_KEYDOWN);
    /* L4: nested reentrancy works up to depth cap (~25) instead of blocking depth 1 */
    mf_n = 0; mf_reenter = fw; mf_reenter_left = 1;
    CHECK(!fw(&m, 0) && mf_n == 5 && mf_order[0] == 1 && mf_order[1] == 2 && mf_order[2] == 1 && mf_order[3] == 2 && mf_order[4] == 9);
    mf_n = 0; mf_reenter = fw; mf_reenter_left = 40;   /* exceeds depth cap: terminates cleanly without stack overflow */
    CHECK(!fw(&m, 0) && mf_reenter_left > 0);
    mf_reenter = NULL; mf_reenter_left = 0;
    /* unhooked: FALSE again without a hook */
    CHECK(UnhookWindowsHookEx(mf_hook_sys) && UnhookWindowsHookEx(mf_hook));
    mf_n = 0;
    CHECK(!fw(&m, 0) && mf_n == 0);
}

/* ---- small exports Chromium/CEF probe: IsImmersiveProcess, GdiInitializeLanguagePack, ImmDisableTextFrameService ---- */
static void test_cef_probes(void)
{
    BOOL (WINAPI *imm)(HANDLE) = (BOOL (WINAPI *)(HANDLE))GetProcAddress(GetModuleHandleA("user32.dll"), "IsImmersiveProcess");
    CHECK(imm != NULL);
    if (imm) {
        SetLastError(0xdead); CHECK(!imm(GetCurrentProcess()) && GetLastError() == 0);
        HANDLE qp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        SetLastError(0xdead); CHECK(qp && !imm(qp) && GetLastError() == 0);
        if (qp) CloseHandle(qp);
        qp = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        SetLastError(0); CHECK(qp && !imm(qp) && GetLastError() == ERROR_ACCESS_DENIED);
        if (qp) CloseHandle(qp);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SetLastError(0); CHECK(!imm(ev) && GetLastError() == ERROR_INVALID_HANDLE);
        CloseHandle(ev);
        SetLastError(0); CHECK(!imm(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    }
    DWORD (WINAPI *lp)(DWORD) = (DWORD (WINAPI *)(DWORD))GetProcAddress(LoadLibraryA("gdi32.dll"), "GdiInitializeLanguagePack");
    CHECK(lp && lp(0) && lp(0));
    BOOL (WINAPI *tfs)(DWORD) = (BOOL (WINAPI *)(DWORD))GetProcAddress(LoadLibraryA("imm32.dll"), "ImmDisableTextFrameService");
    CHECK(tfs && tfs(0) && tfs(GetCurrentThreadId()) && tfs((DWORD)-1));
}

static void test_touch_pointer(void)
{
    HWND h = CreateWindowW(L"STATIC", L"touch", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    ULONG f = 77;
    CHECK(h != NULL);
    CHECK(!IsTouchWindow(h, &f) && f == 0);
    CHECK(RegisterTouchWindow(h, TWF_WANTPALM));
    CHECK(IsTouchWindow(h, &f) && f == TWF_WANTPALM && IsTouchWindow(h, NULL));
    CHECK(RegisterTouchWindow(h, TWF_FINETOUCH | TWF_WANTPALM));
    CHECK(IsTouchWindow(h, &f) && f == (TWF_FINETOUCH | TWF_WANTPALM));
    SetLastError(0xdeadbeef);
    CHECK(!RegisterTouchWindow(h, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(IsTouchWindow(h, &f) && f == (TWF_FINETOUCH | TWF_WANTPALM));   /* unchanged */
    CHECK(UnregisterTouchWindow(h));
    CHECK(!IsTouchWindow(h, &f) && f == 0);
    CHECK(UnregisterTouchWindow(h));   /* not registered: still fine */
    SetLastError(0xdeadbeef);
    CHECK(!RegisterTouchWindow((HWND)(ULONG_PTR)0xdead0, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterTouchWindow(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(!IsTouchWindow(NULL, NULL));
    DestroyWindow(h);

    TOUCHINPUT ti[2]; GESTUREINFO gi = { sizeof gi }; BYTE args[8];
    SetLastError(0xdeadbeef);
    CHECK(!GetTouchInputInfo((HTOUCHINPUT)(ULONG_PTR)0x1234, 2, ti, sizeof *ti) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!CloseTouchInputHandle((HTOUCHINPUT)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetGestureInfo((HGESTUREINFO)(ULONG_PTR)0x1234, &gi) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetGestureExtraArgs((HGESTUREINFO)(ULONG_PTR)0x1234, sizeof args, args) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!CloseGestureInfoHandle((HGESTUREINFO)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);

    UINT32 n = 5;
    POINTER_INPUT_TYPE type = 99;
    POINTER_INFO pi[2]; POINTER_TOUCH_INFO pt[2]; POINTER_PEN_INFO pp[4]; POINTER_DEVICE_INFO di; POINTER_DEVICE_PROPERTY dp[2]; RECT r1, r2;
    CHECK(GetPointerDevices(&n, NULL) && n == 0);
    BOOL rs[20]; DWORD es[20]; int k = 0;
#define FAILS(call) (SetLastError(0xdeadbeef), rs[k] = call, es[k++] = GetLastError())
    FAILS(GetPointerDevices(NULL, NULL));
    FAILS(GetPointerType(1, NULL));
    FAILS(GetPointerType(0xdead, &type));
    FAILS(GetPointerInfo(1, pi));
    FAILS(GetPointerTouchInfo(1, pt));
    FAILS(GetPointerPenInfo(1, pp));
    n = 2; FAILS(GetPointerInfoHistory(1, &n, pi));
    n = 2; FAILS(GetPointerTouchInfoHistory(1, &n, pt));
    n = 2; FAILS(GetPointerPenInfoHistory(1, &n, pp));
    n = 2; FAILS(GetPointerFrameInfo(1, &n, pi));
    n = 2; FAILS(GetPointerFrameTouchInfo(1, &n, pt));
    n = 2; FAILS(GetPointerFramePenInfo(1, &n, pp));
    { UINT32 e = 1; n = 2; FAILS(GetPointerFrameInfoHistory(1, &e, &n, pi)); }
    { UINT32 e = 1; n = 2; FAILS(GetPointerFrameTouchInfoHistory(1, &e, &n, pt)); }
    { UINT32 e = 1; n = 2; FAILS(GetPointerFramePenInfoHistory(1, &e, &n, pp)); }
    FAILS(SkipPointerFrameMessages(1));
    FAILS(GetPointerDevice((HANDLE)(ULONG_PTR)0x1234, &di));
    FAILS(GetPointerDeviceRects((HANDLE)(ULONG_PTR)0x1234, &r1, &r2));
#undef FAILS
    for (int i = 0; i < k; i++) if (rs[i] || es[i] != ERROR_INVALID_PARAMETER) { printf("FAIL: pointer call %d: %d err %lu\n", i, rs[i], es[i]); fails++; }
    /* Win11 10.0.26100: GetPointerDeviceProperties returns ERROR_INVALID_HANDLE on bad device with non-NULL count */
    n = 2; SetLastError(0);
    CHECK(!GetPointerDeviceProperties((HANDLE)(ULONG_PTR)0x1234, &n, dp) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(type == 99);
    CHECK(GetPointerType(1, &type) && type == PT_MOUSE); /* pointer id 1 is always the mouse */

    /* ---- EnableMouseInPointer / IsMouseInPointerEnabled ---- */
    {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        HMODULE w32u = LoadLibraryA("win32u.dll");
        BOOL (WINAPI *pEnableMIP)(BOOL) = (void *)GetProcAddress(u32, "EnableMouseInPointer");
        BOOL (WINAPI *pIsMIPEnabled)(void) = (void *)GetProcAddress(u32, "IsMouseInPointerEnabled");
        CHECK(pEnableMIP && pIsMIPEnabled);
        if (pEnableMIP && pIsMIPEnabled) {
            CHECK(!pIsMIPEnabled());
            CHECK(pEnableMIP(TRUE));
            CHECK(pIsMIPEnabled());
            CHECK(pEnableMIP(TRUE)); /* idempotent when unchanged */
            SetLastError(0xdeadbeef);
            CHECK(!pEnableMIP(FALSE) && GetLastError() == ERROR_ACCESS_DENIED);
            CHECK(pIsMIPEnabled());
        }
        if (w32u) {
            BOOL (WINAPI *ntIsMIP)(void) = (void *)GetProcAddress(w32u, "NtUserIsMouseInPointerEnabled");
            BOOL (WINAPI *ntEnMIP)(BOOL) = (void *)GetProcAddress(w32u, "NtUserEnableMouseInPointer");
            BOOL (WINAPI *ntInitTI)(UINT32, DWORD) = (void *)GetProcAddress(w32u, "NtUserInitializeTouchInjection");
            CHECK(ntIsMIP && ntEnMIP && ntInitTI);
            if (ntIsMIP && ntEnMIP) {
                CHECK(ntIsMIP());
                CHECK(ntEnMIP(TRUE));
                SetLastError(0xdeadbeef);
                CHECK(!ntEnMIP(FALSE) && GetLastError() == ERROR_ACCESS_DENIED);
            }
            if (ntInitTI) {
                SetLastError(0xdeadbeef);
                CHECK(!ntInitTI(0, TOUCH_FEEDBACK_DEFAULT) && GetLastError() == ERROR_INVALID_PARAMETER);
            }
            FreeLibrary(w32u);
        }
    }

    /* ---- Pointer, Touch Injection, Synthetic Pointer Devices, and WindowFromPhysicalPoint ---- */
    {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        BOOL (WINAPI *pInitTouchInj)(UINT32, DWORD) = (void *)GetProcAddress(u32, "InitializeTouchInjection");
        BOOL (WINAPI *pInjectTouch)(UINT32, const POINTER_TOUCH_INFO *) = (void *)GetProcAddress(u32, "InjectTouchInput");
        HANDLE (WINAPI *pCreateSynth)(POINTER_INPUT_TYPE, ULONG, POINTER_FEEDBACK_MODE) = (void *)GetProcAddress(u32, "CreateSyntheticPointerDevice");
        HANDLE (WINAPI *pCreateSynth2)(const void *) = (void *)GetProcAddress(u32, "CreateSyntheticPointerDevice2");
        BOOL (WINAPI *pInjectSynth)(HANDLE, const POINTER_TYPE_INFO *, UINT32) = (void *)GetProcAddress(u32, "InjectSyntheticPointerInput");
        void (WINAPI *pDestroySynth)(HANDLE) = (void *)GetProcAddress(u32, "DestroySyntheticPointerDevice");
        BOOL (WINAPI *pGetCursorId)(UINT32, UINT32 *) = (void *)GetProcAddress(u32, "GetPointerCursorId");
        BOOL (WINAPI *pGetDevCursors)(HANDLE, UINT32 *, POINTER_DEVICE_CURSOR_INFO *) = (void *)GetProcAddress(u32, "GetPointerDeviceCursors");
        BOOL (WINAPI *pGetTransform)(UINT32, UINT32, INPUT_TRANSFORM *) = (void *)GetProcAddress(u32, "GetPointerInputTransform");
        BOOL (WINAPI *pGetRawData)(UINT32, UINT32, UINT32, POINTER_DEVICE_PROPERTY *, LONG *) = (void *)GetProcAddress(u32, "GetRawPointerDeviceData");
        HWND (WINAPI *pWinFromPhys)(POINT) = (void *)GetProcAddress(u32, "WindowFromPhysicalPoint");
        CHECK(pInitTouchInj && pInjectTouch && pCreateSynth && pCreateSynth2 && pInjectSynth &&
              pDestroySynth && pGetCursorId && pGetDevCursors && pGetTransform && pGetRawData && pWinFromPhys);
        if (!pInitTouchInj || !pInjectTouch || !pCreateSynth || !pCreateSynth2 || !pInjectSynth ||
            !pDestroySynth || !pGetCursorId || !pGetDevCursors || !pGetTransform || !pGetRawData || !pWinFromPhys)
            return;

        /* Verify Windows ABI struct sizes on both x64 and i386 */
        CHECK(sizeof(POINTER_INFO) == (sizeof(void *) == 8 ? 96 : 88));
        CHECK(sizeof(POINTER_TOUCH_INFO) == (sizeof(void *) == 8 ? 144 : 136));
        CHECK(sizeof(POINTER_PEN_INFO) == (sizeof(void *) == 8 ? 120 : 112));
        CHECK(sizeof(POINTER_TYPE_INFO) == (sizeof(void *) == 8 ? 152 : 144));
        CHECK(sizeof(POINTER_DEVICE_INFO) == (sizeof(void *) == 8 ? 1080 : 1064));
        CHECK(sizeof(POINTER_DEVICE_PROPERTY) == 28);
        CHECK(sizeof(POINTER_DEVICE_CURSOR_INFO) == 8);
        CHECK(sizeof(INPUT_TRANSFORM) == 64);
        CHECK(sizeof(TOUCHINPUT) == (sizeof(void *) == 8 ? 48 : 40));

        /* InjectTouchInput before InitializeTouchInjection fails */
        {
            POINTER_TOUCH_INFO c0;
            memset(&c0, 0, sizeof c0);
            c0.pointerInfo.pointerType = PT_TOUCH;
            c0.pointerInfo.pointerId = 10;
            c0.pointerInfo.pointerFlags = POINTER_FLAG_DOWN | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT;
            SetLastError(0xdeadbeef);
            CHECK(!pInjectTouch(1, &c0) && GetLastError() == ERROR_NOT_READY);
        }

        /* InitializeTouchInjection validation */
        SetLastError(0xdeadbeef);
        CHECK(!pInitTouchInj(0, TOUCH_FEEDBACK_DEFAULT) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!pInitTouchInj(257, TOUCH_FEEDBACK_DEFAULT) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!pInitTouchInj(4, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!pInitTouchInj(4, 99) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pInitTouchInj(10, TOUCH_FEEDBACK_DEFAULT));
        {
            HMODULE w32u2 = LoadLibraryA("win32u.dll");
            if (w32u2) {
                BOOL (WINAPI *ntInitTI)(UINT32, DWORD) = (void *)GetProcAddress(w32u2, "NtUserInitializeTouchInjection");
                CHECK(ntInitTI && ntInitTI(10, TOUCH_FEEDBACK_DEFAULT));
                FreeLibrary(w32u2);
            }
        }

        /* Create target windows for touch & pointer dispatch */
        WNDCLASSW pwc = { 0 };
        pwc.lpfnWndProc = DefWindowProcW;
        pwc.hInstance = GetModuleHandleW(NULL);
        pwc.lpszClassName = L"TitaniaPtrTestWnd";
        RegisterClassW(&pwc);
        HWND tw = CreateWindowW(L"TitaniaPtrTestWnd", L"ptr", WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL, NULL, pwc.hInstance, NULL);
        HWND tw_def = CreateWindowW(L"TitaniaPtrTestWnd", L"ptrdef", WS_POPUP | WS_VISIBLE, 350, 100, 100, 100, NULL, NULL, pwc.hInstance, NULL);
        CHECK(tw != NULL && tw_def != NULL);
        CHECK(RegisterTouchWindow(tw, TWF_FINETOUCH));
        CHECK(RegisterTouchWindow(tw_def, 0));
        CHECK(RegisterPointerDeviceNotifications(tw, TRUE));
        SetLastError(0xdeadbeef);
        CHECK(!RegisterPointerDeviceNotifications((HWND)(ULONG_PTR)0xdead0, FALSE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

        /* WindowFromPhysicalPoint + i386 8-byte POINT value-passing ABI check */
        {
            POINT p_in = { 150, 150 };
            CHECK(pWinFromPhys(p_in) == tw);
            POINT p_def = { 380, 150 };
            CHECK(pWinFromPhys(p_def) == tw_def);
#ifdef __i386__
            unsigned a[2] = { 150, 150 }, eax = 0;
            CHECK(abi32_esp_drift((const void *)pWinFromPhys, a, 2, 0, &eax) == 0);
            CHECK((HWND)(uintptr_t)eax == tw);
#endif
        }

        /* Drain any initial window creation messages */
        { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

        /* Inject 2-contact touch DOWN frame */
        POINTER_TOUCH_INFO tc[2];
        memset(tc, 0, sizeof tc);
        tc[0].pointerInfo.pointerType = PT_TOUCH;
        tc[0].pointerInfo.pointerId = 10;
        tc[0].pointerInfo.pointerFlags = POINTER_FLAG_NEW | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_PRIMARY | POINTER_FLAG_DOWN;
        tc[0].pointerInfo.ptPixelLocation.x = 150;
        tc[0].pointerInfo.ptPixelLocation.y = 150;
        tc[0].touchMask = TOUCH_MASK_CONTACTAREA | TOUCH_MASK_ORIENTATION | TOUCH_MASK_PRESSURE;
        tc[0].rcContact.left = 145; tc[0].rcContact.top = 145; tc[0].rcContact.right = 155; tc[0].rcContact.bottom = 155;
        tc[0].orientation = 90;
        tc[0].pressure = 512;

        tc[1].pointerInfo.pointerType = PT_TOUCH;
        tc[1].pointerInfo.pointerId = 11;
        tc[1].pointerInfo.pointerFlags = POINTER_FLAG_NEW | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
        tc[1].pointerInfo.ptPixelLocation.x = 180;
        tc[1].pointerInfo.ptPixelLocation.y = 160;
        tc[1].touchMask = TOUCH_MASK_PRESSURE;
        tc[1].pressure = 400;

        CHECK(pInjectTouch(2, tc));

        /* Invalid InjectTouchInput cases: wrong type, duplicate pointerId, count > maxCount, conflicting action flags */
        {
            POINTER_TOUCH_INFO bad[2] = { tc[0], tc[0] };
            SetLastError(0xdeadbeef);
            CHECK(!pInjectTouch(2, bad) && GetLastError() == ERROR_INVALID_PARAMETER);
            bad[0].pointerInfo.pointerType = PT_PEN;
            SetLastError(0xdeadbeef);
            CHECK(!pInjectTouch(1, bad) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!pInjectTouch(11, tc) && GetLastError() == ERROR_INVALID_PARAMETER);
            bad[0] = tc[0];
            bad[0].pointerInfo.pointerFlags = POINTER_FLAG_DOWN | POINTER_FLAG_UPDATE;
            SetLastError(0xdeadbeef);
            CHECK(!pInjectTouch(1, bad) && GetLastError() == ERROR_INVALID_PARAMETER);
            bad[0].pointerInfo.pointerFlags = POINTER_FLAG_UP | POINTER_FLAG_UPDATE;
            SetLastError(0xdeadbeef);
            CHECK(!pInjectTouch(1, bad) && GetLastError() == ERROR_INVALID_PARAMETER);
        }

        /* Inspect queued WM_POINTERDOWN and WM_TOUCH messages */
        int ptr_downs = 0, touch_msgs = 0;
        HTOUCHINPUT got_htouch = NULL;
        MSG m;
        while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
            if (m.message == WM_POINTERDOWN) {
                ptr_downs++;
                UINT32 pid = GET_POINTERID_WPARAM(m.wParam);
                if (pid == 10) {
                    CHECK(IS_POINTER_PRIMARY_WPARAM(m.wParam));
                    CHECK(IS_POINTER_INCONTACT_WPARAM(m.wParam));
                    CHECK((short)LOWORD(m.lParam) == 150 && (short)HIWORD(m.lParam) == 150);
                } else {
                    CHECK(pid == 11 && (short)LOWORD(m.lParam) == 180 && (short)HIWORD(m.lParam) == 160);
                }
            } else if (m.message == WM_TOUCH) {
                touch_msgs++;
                CHECK(LOWORD(m.wParam) == 2);
                got_htouch = (HTOUCHINPUT)m.lParam;
                TOUCHINPUT tis[2];
                memset(tis, 0, sizeof tis);
                SetLastError(0xdeadbeef);
                CHECK(!GetTouchInputInfo(got_htouch, 2, tis, sizeof(TOUCHINPUT) - 1) && GetLastError() == ERROR_INVALID_PARAMETER);
                CHECK(GetTouchInputInfo(got_htouch, 2, tis, sizeof(TOUCHINPUT)));
                CHECK(tis[0].dwID == 10 && TOUCH_COORD_TO_PIXEL(tis[0].x) == 150 && TOUCH_COORD_TO_PIXEL(tis[0].y) == 150);
                CHECK((tis[0].dwFlags & (TOUCHEVENTF_DOWN | TOUCHEVENTF_PRIMARY)) == (TOUCHEVENTF_DOWN | TOUCHEVENTF_PRIMARY));
                CHECK((tis[0].dwMask & TOUCHINPUTMASKF_CONTACTAREA) && tis[0].cxContact == 1000 && tis[0].cyContact == 1000);
                CHECK(tis[1].dwID == 11 && TOUCH_COORD_TO_PIXEL(tis[1].x) == 180 && TOUCH_COORD_TO_PIXEL(tis[1].y) == 160);
                CHECK(CloseTouchInputHandle(got_htouch));
                SetLastError(0xdeadbeef);
                CHECK(!CloseTouchInputHandle(got_htouch) && GetLastError() == ERROR_INVALID_HANDLE);
            }
        }
        CHECK(ptr_downs == 2 && touch_msgs == 1 && got_htouch != NULL);

        /* Query GetPointerType / Info / TouchInfo / Frame / CursorId / InputTransform / RawData */
        type = 0;
        CHECK(GetPointerType(10, &type) && type == PT_TOUCH);
        POINTER_INFO pi10;
        memset(&pi10, 0, sizeof pi10);
        CHECK(GetPointerInfo(10, &pi10));
        CHECK(pi10.pointerType == PT_TOUCH && pi10.pointerId == 10 && pi10.hwndTarget == tw);
        CHECK(pi10.ptPixelLocation.x == 150 && pi10.ptPixelLocation.y == 150 && pi10.historyCount == 1 && pi10.sourceDevice != NULL);

        POINTER_TOUCH_INFO pti10;
        memset(&pti10, 0, sizeof pti10);
        CHECK(GetPointerTouchInfo(10, &pti10));
        CHECK(pti10.pressure == 512 && pti10.orientation == 90 && pti10.rcContact.left == 145 && pti10.rcContact.right == 155);
        SetLastError(0xdeadbeef);
        CHECK(!GetPointerPenInfo(10, &pp[0]) && GetLastError() == ERROR_INVALID_PARAMETER);

        UINT32 fc = 0;
        CHECK(GetPointerFrameTouchInfo(10, &fc, NULL) && fc == 2);
        fc = 1;
        SetLastError(0xdeadbeef);
        CHECK(!GetPointerFrameTouchInfo(10, &fc, pt) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && fc == 2);
        CHECK(GetPointerFrameTouchInfo(10, &fc, pt) && fc == 2 && pt[0].pointerInfo.pointerId == 10 && pt[1].pointerInfo.pointerId == 11);

        UINT32 cid = 0;
        CHECK(pGetCursorId(10, &cid) && cid > 0);
        SetLastError(0xdeadbeef);
        CHECK(!pGetCursorId(0xdead, &cid) && GetLastError() == ERROR_INVALID_PARAMETER);

        INPUT_TRANSFORM xform;
        memset(&xform, 0, sizeof xform);
        CHECK(pGetTransform(10, 1, &xform) && xform._11 == 1.0f && xform._22 == 1.0f && xform._33 == 1.0f && xform._44 == 1.0f && xform._12 == 0.0f);
        SetLastError(0xdeadbeef);
        CHECK(!pGetTransform(10, 5, &xform) && GetLastError() == ERROR_INVALID_PARAMETER);

        POINTER_DEVICE_PROPERTY rprops[3];
        memset(rprops, 0, sizeof rprops);
        rprops[0].usagePageId = 0x01; rprops[0].usageId = 0x30; /* X */
        rprops[1].usagePageId = 0x01; rprops[1].usageId = 0x31; /* Y */
        rprops[2].usagePageId = 0x0D; rprops[2].usageId = 0x30; /* Pressure */
        LONG rvals[3] = { 0 };
        CHECK(pGetRawData(10, 1, 3, rprops, rvals) && rvals[0] == 150 && rvals[1] == 150 && rvals[2] == 512);
        SetLastError(0xdeadbeef);
        CHECK(!pGetRawData(0xdead, 1, 3, rprops, rvals) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Inject UPDATE and UP for contact 10, verify history ordering (newest first) */
        tc[0].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_PRIMARY | POINTER_FLAG_UPDATE;
        tc[0].pointerInfo.ptPixelLocation.x = 160; tc[0].pointerInfo.ptPixelLocation.y = 165;
        tc[0].pressure = 700;
        CHECK(pInjectTouch(1, &tc[0]));

        tc[0].pointerInfo.pointerFlags = POINTER_FLAG_PRIMARY | POINTER_FLAG_UP;
        tc[0].pointerInfo.ptPixelLocation.x = 165; tc[0].pointerInfo.ptPixelLocation.y = 170;
        tc[0].pressure = 0;
        CHECK(pInjectTouch(1, &tc[0]));

        int ptr_upd = 0, ptr_up = 0;
        while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
            if (m.message == WM_POINTERUPDATE) ptr_upd++;
            else if (m.message == WM_POINTERUP) ptr_up++;
            else if (m.message == WM_TOUCH) CloseTouchInputHandle((HTOUCHINPUT)m.lParam);
        }
        CHECK(ptr_upd == 1 && ptr_up == 1);

        UINT32 hcnt = 0;
        CHECK(GetPointerInfoHistory(10, &hcnt, NULL) && hcnt == 3);
        POINTER_INFO hist3[3];
        memset(hist3, 0, sizeof hist3);
        CHECK(GetPointerInfoHistory(10, &hcnt, hist3) && hcnt == 3);
        CHECK(hist3[0].ptPixelLocation.x == 165 && hist3[1].ptPixelLocation.x == 160 && hist3[2].ptPixelLocation.x == 150);

        POINTER_TOUCH_INFO thist3[3];
        hcnt = 3;
        CHECK(GetPointerTouchInfoHistory(10, &hcnt, thist3) && hcnt == 3);
        CHECK(thist3[0].pressure == 0 && thist3[1].pressure == 700 && thist3[2].pressure == 512);

        /* DefWindowProc frees unclosed WM_TOUCH HTOUCHINPUT handle */
        {
            POINTER_TOUCH_INFO td;
            memset(&td, 0, sizeof td);
            td.pointerInfo.pointerType = PT_TOUCH;
            td.pointerInfo.pointerId = 15;
            td.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            td.pointerInfo.ptPixelLocation.x = 380; td.pointerInfo.ptPixelLocation.y = 150;
            CHECK(pInjectTouch(1, &td));
            HTOUCHINPUT def_ht = NULL;
            while (PeekMessageW(&m, tw_def, 0, 0, PM_REMOVE)) {
                if (m.message == WM_TOUCH) def_ht = (HTOUCHINPUT)m.lParam;
                DispatchMessageW(&m);
            }
            CHECK(def_ht != NULL);
            SetLastError(0xdeadbeef);
            CHECK(!CloseTouchInputHandle(def_ht) && GetLastError() == ERROR_INVALID_HANDLE);

            /* M1 regression: GetPointerFrameTouchInfoHistory(15) must NOT include prior pointerId 10 frames */
            UINT32 fe = 0, fp = 0;
            CHECK(GetPointerFrameTouchInfoHistory(15, &fe, &fp, NULL) && fe == 1 && fp == 1);
            POINTER_TOUCH_INFO fh15[4];
            fe = 4; fp = 1;
            CHECK(GetPointerFrameTouchInfoHistory(15, &fe, &fp, fh15) && fe == 1 && fp == 1 && fh15[0].pointerInfo.pointerId == 15);
            /* Low 8b: NULL buffer requires BOTH *entriesCount == 0 and *pointerCount == 0 */
            fe = 1; fp = 0; SetLastError(0xdeadbeef);
            CHECK(!GetPointerFrameTouchInfoHistory(15, &fe, &fp, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
            fe = 0; fp = 1; SetLastError(0xdeadbeef);
            CHECK(!GetPointerFrameTouchInfoHistory(15, &fe, &fp, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        }

        /* M1 regression: multi-contact frame history preserves column-to-pointerId alignment even when input order swaps */
        {
            POINTER_TOUCH_INFO mc[2];
            memset(mc, 0, sizeof mc);
            mc[0].pointerInfo.pointerType = PT_TOUCH; mc[0].pointerInfo.pointerId = 40;
            mc[0].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            mc[0].pointerInfo.ptPixelLocation.x = 145; mc[0].pointerInfo.ptPixelLocation.y = 145;
            mc[0].pressure = 300;
            mc[1].pointerInfo.pointerType = PT_TOUCH; mc[1].pointerInfo.pointerId = 41;
            mc[1].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            mc[1].pointerInfo.ptPixelLocation.x = 175; mc[1].pointerInfo.ptPixelLocation.y = 145;
            mc[1].pressure = 400;
            CHECK(pInjectTouch(2, mc));

            /* Frame 2: same 2 contacts in reversed order {41, 40} */
            POINTER_TOUCH_INFO mc2[2] = { mc[1], mc[0] };
            mc2[0].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_UPDATE;
            mc2[0].pressure = 450;
            mc2[1].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_UPDATE;
            mc2[1].pressure = 350;
            CHECK(pInjectTouch(2, mc2));

            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_TOUCH) CloseTouchInputHandle((HTOUCHINPUT)m.lParam);
            }
            UINT32 fe = 4, fp = 2;
            POINTER_TOUCH_INFO fhb[8];
            memset(fhb, 0, sizeof fhb);
            CHECK(GetPointerFrameTouchInfoHistory(40, &fe, &fp, fhb) && fe == 2 && fp == 2);
            /* Row 0 (newest) has {41, 40}; row 1 (older) must also be aligned as {41, 40} */
            CHECK(fhb[0].pointerInfo.pointerId == 41 && fhb[0].pressure == 450);
            CHECK(fhb[1].pointerInfo.pointerId == 40 && fhb[1].pressure == 350);
            CHECK(fhb[2].pointerInfo.pointerId == 41 && fhb[2].pressure == 400);
            CHECK(fhb[3].pointerInfo.pointerId == 40 && fhb[3].pressure == 300);
        }

        /* H1 regression: SkipPointerFrameMessages tags exact frames so back-to-back DOWN+UP at identical coordinates NEVER drops WM_POINTERUP */
        {
            POINTER_TOUCH_INFO sc[2];
            memset(sc, 0, sizeof sc);
            sc[0].pointerInfo.pointerType = PT_TOUCH; sc[0].pointerInfo.pointerId = 20;
            sc[0].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            sc[0].pointerInfo.ptPixelLocation.x = 140; sc[0].pointerInfo.ptPixelLocation.y = 140;
            sc[1].pointerInfo.pointerType = PT_TOUCH; sc[1].pointerInfo.pointerId = 21;
            sc[1].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            sc[1].pointerInfo.ptPixelLocation.x = 170; sc[1].pointerInfo.ptPixelLocation.y = 140;
            CHECK(pInjectTouch(2, sc));

            /* Queue Frame 2 (UP at identical coordinates) BEFORE draining Frame 1 */
            sc[0].pointerInfo.pointerFlags = POINTER_FLAG_UP;
            sc[1].pointerInfo.pointerFlags = POINTER_FLAG_UP;
            CHECK(pInjectTouch(2, sc));

            int seen_down = 0, seen_up20 = 0, seen_up21 = 0;
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_POINTERDOWN) {
                    seen_down++;
                    CHECK(SkipPointerFrameMessages(GET_POINTERID_WPARAM(m.wParam)));
                } else if (m.message == WM_POINTERUP) {
                    UINT32 pid = GET_POINTERID_WPARAM(m.wParam);
                    if (pid == 20) seen_up20++;
                    else if (pid == 21) seen_up21++;
                } else if (m.message == WM_TOUCH) CloseTouchInputHandle((HTOUCHINPUT)m.lParam);
            }
            CHECK(seen_down == 1);      /* second contact of Frame 1 was skipped */
            CHECK(seen_up20 == 1 && seen_up21 == 1); /* Frame 2's WM_POINTERUPs were preserved */

            /* Variant 2: Frame 1 = 2-finger DOWN (22, 23), Frame 2 = 1-finger UP (22) queued before draining */
            sc[0].pointerInfo.pointerId = 22; sc[0].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            sc[1].pointerInfo.pointerId = 23; sc[1].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            CHECK(pInjectTouch(2, sc));
            sc[0].pointerInfo.pointerFlags = POINTER_FLAG_UP;
            CHECK(pInjectTouch(1, &sc[0]));
            int d2 = 0, u22 = 0;
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_POINTERDOWN) {
                    d2++;
                    CHECK(SkipPointerFrameMessages(GET_POINTERID_WPARAM(m.wParam)));
                } else if (m.message == WM_POINTERUP && GET_POINTERID_WPARAM(m.wParam) == 22) {
                    u22++;
                } else if (m.message == WM_TOUCH) CloseTouchInputHandle((HTOUCHINPUT)m.lParam);
            }
            CHECK(d2 == 1 && u22 == 1);
        }

        /* M3 regression: injecting pointerId 0/1/0x8000 preserves GetPointerType(1) == PT_MOUSE and avoids collisions */
        {
            POINTER_TOUCH_INFO r3[3];
            memset(r3, 0, sizeof r3);
            UINT32 raw_ids[3] = { 0, 1, 0x8000u };
            for (int i = 0; i < 3; i++) {
                r3[i].pointerInfo.pointerType = PT_TOUCH;
                r3[i].pointerInfo.pointerId = raw_ids[i];
                r3[i].pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
                r3[i].pointerInfo.ptPixelLocation.x = 140 + i * 10;
                r3[i].pointerInfo.ptPixelLocation.y = 140;
            }
            CHECK(pInjectTouch(3, r3));
            type = 0;
            CHECK(GetPointerType(1, &type) && type == PT_MOUSE);
            SetLastError(0xdeadbeef);
            CHECK(!GetPointerInfo(1, &pi10) && GetLastError() == ERROR_INVALID_PARAMETER);

            UINT32 got_ids[3] = { 0, 0, 0 };
            int ngot = 0;
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_POINTERDOWN && ngot < 3) {
                    got_ids[ngot++] = GET_POINTERID_WPARAM(m.wParam);
                } else if (m.message == WM_TOUCH) CloseTouchInputHandle((HTOUCHINPUT)m.lParam);
            }
            CHECK(ngot == 3);
            for (int i = 0; i < 3; i++) {
                CHECK(got_ids[i] >= 2);
                type = 0;
                CHECK(GetPointerType(got_ids[i], &type) && type == PT_TOUCH);
                for (int j = 0; j < i; j++) CHECK(got_ids[i] != got_ids[j]);
            }
        }

        /* M2 regression: failed WM_TOUCH queue_post frees HTOUCHINPUT instead of leaking/evicting live handles */
        {
            POINTER_TOUCH_INFO tl;
            memset(&tl, 0, sizeof tl);
            tl.pointerInfo.pointerType = PT_TOUCH;
            tl.pointerInfo.pointerId = 45;
            tl.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            tl.pointerInfo.ptPixelLocation.x = 150; tl.pointerInfo.ptPixelLocation.y = 150;
            CHECK(pInjectTouch(1, &tl));
            HTOUCHINPUT ht_live = NULL;
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_TOUCH) ht_live = (HTOUCHINPUT)m.lParam;
            }
            CHECK(ht_live != NULL);

            /* Fill queue to QMAX so subsequent WM_TOUCH posts fail */
            int flooded = 0;
            while (flooded < 5000 && PostMessageW(tw, WM_USER + 77, 0, 0)) flooded++;
            CHECK(flooded > 100);
            for (int i = 0; i < 70; i++) {
                tl.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_UPDATE;
                CHECK(pInjectTouch(1, &tl));
            }
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_TOUCH) CloseTouchInputHandle((HTOUCHINPUT)m.lParam);
            }
            /* ht_live must still be valid (not evicted by 70 failed WM_TOUCH posts) */
            TOUCHINPUT ti_check;
            memset(&ti_check, 0, sizeof ti_check);
            CHECK(GetTouchInputInfo(ht_live, 1, &ti_check, sizeof ti_check) && ti_check.dwID == 45);
            /* Posted messages take no place of the input: fill that part, too. Every WM_TOUCH that waits keeps its handle (bug: all
             * but the last 64 were closed), and the posts that fail (more than handles are kept) push none out */
            int refused = 0, waiting = 0, dead = 0;
            for (int i = 0; i < 20000; i++) if (!pInjectTouch(1, &tl)) refused++;
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_TOUCH) { waiting++; if (!CloseTouchInputHandle((HTOUCHINPUT)m.lParam)) dead++; }
            }
            CHECK(refused == 0 && waiting == 5000 && dead == 0);   /* 10000 places for input (question 260); a touch takes two, WM_POINTERUPDATE and WM_TOUCH */
            memset(&ti_check, 0, sizeof ti_check);
            CHECK(GetTouchInputInfo(ht_live, 1, &ti_check, sizeof ti_check) && ti_check.dwID == 45);
            CHECK(CloseTouchInputHandle(ht_live));

            /* A program that closes none: the oldest handles go, never one just made (bug: after 65536 touches the numbers came
             * again, and the newest handle was taken for the oldest) */
            HTOUCHINPUT newest = NULL;
            int touches = 0, lost = 0;
            for (int i = 0; i < 70000; i++) {
                pInjectTouch(1, &tl);
                while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) if (m.message == WM_TOUCH) { newest = (HTOUCHINPUT)m.lParam; touches++; }
                if (!GetTouchInputInfo(newest, 1, &ti_check, sizeof ti_check)) lost++;
            }
            if (lost) printf("  %d of %d touches without data\n", lost, touches);
            CHECK(touches == 70000 && lost == 0);

            /* Injecting toward a destroyed touch window also does not leak or crash */
            HWND tw_gone = CreateWindowW(L"TitaniaPtrTestWnd", L"gone", WS_POPUP | WS_VISIBLE, 600, 100, 50, 50, NULL, NULL, pwc.hInstance, NULL);
            CHECK(tw_gone != NULL && RegisterTouchWindow(tw_gone, 0));
            DestroyWindow(tw_gone);
            tl.pointerInfo.hwndTarget = tw_gone;
            tl.pointerInfo.ptPixelLocation.x = 620; tl.pointerInfo.ptPixelLocation.y = 120;
            CHECK(pInjectTouch(1, &tl));
        }

        /* Low 6 regression: extreme caller coordinates clamp cleanly without signed 32-bit overflow UB */
        {
            POINTER_TOUCH_INFO ext;
            memset(&ext, 0, sizeof ext);
            ext.pointerInfo.pointerType = PT_TOUCH;
            ext.pointerInfo.pointerId = 46;
            ext.pointerInfo.hwndTarget = tw;
            ext.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            ext.pointerInfo.ptPixelLocation.x = INT_MAX;
            ext.pointerInfo.ptPixelLocation.y = INT_MIN;
            ext.touchMask = TOUCH_MASK_CONTACTAREA;
            ext.rcContact.left = INT_MIN; ext.rcContact.right = INT_MAX;
            ext.rcContact.top = INT_MIN; ext.rcContact.bottom = INT_MAX;
            CHECK(pInjectTouch(1, &ext));
            HTOUCHINPUT ht_ext = NULL;
            while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
                if (m.message == WM_TOUCH) ht_ext = (HTOUCHINPUT)m.lParam;
            }
            CHECK(ht_ext != NULL);
            if (ht_ext) {
                TOUCHINPUT ti_ext;
                memset(&ti_ext, 0, sizeof ti_ext);
                CHECK(GetTouchInputInfo(ht_ext, 1, &ti_ext, sizeof ti_ext));
                CHECK(ti_ext.x == INT_MAX && ti_ext.y == INT_MIN && ti_ext.cxContact == UINT_MAX && ti_ext.cyContact == UINT_MAX);
                CHECK(CloseTouchInputHandle(ht_ext));
            }
            POINTER_DEVICE_PROPERTY whp[2];
            memset(whp, 0, sizeof whp);
            whp[0].usagePageId = 0x0D; whp[0].usageId = 0x48;
            whp[1].usagePageId = 0x0D; whp[1].usageId = 0x49;
            LONG whv[2] = { 0, 0 };
            CHECK(pGetRawData(46, 1, 2, whp, whv) && whv[0] == INT_MAX && whv[1] == INT_MAX);
        }

        /* ---- Synthetic Pointer Device (Pen) + Device Queries + Destruction ---- */
        SetLastError(0xdeadbeef);
        CHECK(pCreateSynth(PT_MOUSE, 1, POINTER_FEEDBACK_DEFAULT) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pCreateSynth(PT_TOUCH, 0, POINTER_FEEDBACK_DEFAULT) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pCreateSynth(PT_TOUCH, 257, POINTER_FEEDBACK_DEFAULT) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pCreateSynth(PT_PEN, 2, POINTER_FEEDBACK_DEFAULT) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pCreateSynth(PT_PEN, 1, (POINTER_FEEDBACK_MODE)99) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);

        HANDLE hpen = pCreateSynth(PT_PEN, 1, POINTER_FEEDBACK_DEFAULT);
        CHECK(hpen != NULL);

        /* Verify arrival notification WM_POINTERDEVICECHANGE */
        int saw_arrival = 0;
        while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
            if (m.message == WM_POINTERDEVICECHANGE && m.wParam == PDC_ARRIVAL && (HANDLE)m.lParam == hpen)
                saw_arrival++;
        }
        CHECK(saw_arrival == 1);

        /* Query GetPointerDevices / GetPointerDevice / Rects / Properties / Cursors (including ERROR_INSUFFICIENT_BUFFER) */
        UINT32 dcnt = 0;
        CHECK(GetPointerDevices(&dcnt, NULL) && dcnt == 1);
        POINTER_DEVICE_INFO dinfo;
        memset(&dinfo, 0, sizeof dinfo);
        dcnt = 0; SetLastError(0xdeadbeef);
        CHECK(!GetPointerDevices(&dcnt, &dinfo) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dcnt == 1);
        CHECK(GetPointerDevices(&dcnt, &dinfo) && dcnt == 1 && dinfo.device == hpen &&
              dinfo.pointerDeviceType == POINTER_DEVICE_TYPE_EXTERNAL_PEN && dinfo.maxActiveContacts == 1);
        POINTER_DEVICE_INFO dinfo2;
        memset(&dinfo2, 0, sizeof dinfo2);
        CHECK(GetPointerDevice(hpen, &dinfo2) && dinfo2.device == hpen && dinfo2.startingCursorId == dinfo.startingCursorId);

        RECT dev_r = { 0 }, disp_r = { 0 };
        CHECK(GetPointerDeviceRects(hpen, &dev_r, &disp_r) && dev_r.right > 0 && dev_r.bottom > 0 && disp_r.right > disp_r.left);

        UINT32 pcnt = 0;
        CHECK(GetPointerDeviceProperties(hpen, &pcnt, NULL) && pcnt >= 4);
        POINTER_DEVICE_PROPERTY dprops[8];
        UINT32 psmall = 1; SetLastError(0xdeadbeef);
        CHECK(!GetPointerDeviceProperties(hpen, &psmall, dprops) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && psmall == pcnt);
        CHECK(pcnt <= 8 && GetPointerDeviceProperties(hpen, &pcnt, dprops) &&
              dprops[0].usagePageId == 0x01 && dprops[0].usageId == 0x30 &&
              dprops[0].unit == 0x11 && dprops[0].unitExponent == 0x0D);

        UINT32 ccnt = 0;
        CHECK(pGetDevCursors(hpen, &ccnt, NULL) && ccnt == 2);
        POINTER_DEVICE_CURSOR_INFO cursors[2];
        UINT32 csmall = 1; SetLastError(0xdeadbeef);
        CHECK(!pGetDevCursors(hpen, &csmall, cursors) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && csmall == 2);
        CHECK(pGetDevCursors(hpen, &ccnt, cursors) && ccnt == 2 &&
              cursors[0].cursor == POINTER_DEVICE_CURSOR_TYPE_TIP &&
              cursors[1].cursor == POINTER_DEVICE_CURSOR_TYPE_ERASER);

        /* Inject synthetic pen DOWN + UPDATE */
        POINTER_TYPE_INFO pti_in;
        memset(&pti_in, 0, sizeof pti_in);
        pti_in.type = PT_PEN;
        pti_in.penInfo.pointerInfo.pointerType = PT_PEN;
        pti_in.penInfo.pointerInfo.pointerId = 30;
        pti_in.penInfo.pointerInfo.pointerFlags = POINTER_FLAG_NEW | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
        pti_in.penInfo.pointerInfo.ptPixelLocation.x = 155;
        pti_in.penInfo.pointerInfo.ptPixelLocation.y = 155;
        pti_in.penInfo.penFlags = PEN_FLAG_ERASER;
        pti_in.penInfo.penMask = PEN_MASK_PRESSURE | PEN_MASK_ROTATION | PEN_MASK_TILT_X | PEN_MASK_TILT_Y;
        pti_in.penInfo.pressure = 800;
        pti_in.penInfo.rotation = 45;
        pti_in.penInfo.tiltX = 15;
        pti_in.penInfo.tiltY = -20;
        CHECK(pInjectSynth(hpen, &pti_in, 1));

        pti_in.penInfo.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_UPDATE;
        pti_in.penInfo.pointerInfo.ptPixelLocation.x = 165;
        pti_in.penInfo.pressure = 900;
        CHECK(pInjectSynth(hpen, &pti_in, 1));

        /* Type mismatch rejected */
        {
            POINTER_TYPE_INFO bad_type;
            memset(&bad_type, 0, sizeof bad_type);
            bad_type.type = PT_TOUCH;
            bad_type.touchInfo.pointerInfo.pointerId = 31;
            bad_type.touchInfo.pointerInfo.pointerFlags = POINTER_FLAG_DOWN;
            SetLastError(0xdeadbeef);
            CHECK(!pInjectSynth(hpen, &bad_type, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
        }

        type = 0;
        CHECK(GetPointerType(30, &type) && type == PT_PEN);
        POINTER_PEN_INFO pen_out;
        memset(&pen_out, 0, sizeof pen_out);
        CHECK(GetPointerPenInfo(30, &pen_out));
        CHECK(pen_out.pressure == 900 && pen_out.rotation == 45 && pen_out.tiltX == 15 && pen_out.tiltY == -20 &&
              pen_out.penFlags == PEN_FLAG_ERASER && pen_out.pointerInfo.sourceDevice == hpen);
        CHECK(pGetCursorId(30, &cid) && cid == cursors[1].cursorId); /* eraser cursor */
        SetLastError(0xdeadbeef);
        CHECK(!GetPointerTouchInfo(30, &pti10) && GetLastError() == ERROR_INVALID_PARAMETER);

        UINT32 fpc = 2;
        CHECK(GetPointerFramePenInfo(30, &fpc, pp) && fpc == 1 && pp[0].pressure == 900);
        UINT32 phc = 2;
        CHECK(GetPointerPenInfoHistory(30, &phc, pp) && phc == 2 && pp[0].pressure == 900 && pp[1].pressure == 800);
        UINT32 fhe = 2, fhp = 2;
        CHECK(GetPointerFramePenInfoHistory(30, &fhe, &fhp, pp) && fhe == 2 && fhp == 1 && pp[0].pressure == 900 && pp[1].pressure == 800);

        /* M3 + Low 8a regression: synthetic pen with pointerId == 1 preserves PT_MOUSE; cross-type history stays isolated */
        {
            POINTER_TYPE_INFO pen1 = pti_in;
            pen1.penInfo.pointerInfo.pointerId = 1;
            pen1.penInfo.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            CHECK(pInjectSynth(hpen, &pen1, 1));
            type = 0;
            CHECK(GetPointerType(1, &type) && type == PT_MOUSE);

            POINTER_TOUCH_INFO t50;
            memset(&t50, 0, sizeof t50);
            t50.pointerInfo.pointerType = PT_TOUCH; t50.pointerInfo.pointerId = 50;
            t50.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            t50.pointerInfo.ptPixelLocation.x = 150; t50.pointerInfo.ptPixelLocation.y = 150;
            CHECK(pInjectTouch(1, &t50));

            POINTER_TYPE_INFO p50 = pti_in;
            p50.penInfo.pointerInfo.pointerId = 50;
            p50.penInfo.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT | POINTER_FLAG_DOWN;
            CHECK(pInjectSynth(hpen, &p50, 1));
            UINT32 ch = 0;
            CHECK(GetPointerInfoHistory(50, &ch, NULL) && ch == 1);
            POINTER_INFO pi50;
            memset(&pi50, 0, sizeof pi50);
            CHECK(GetPointerInfoHistory(50, &ch, &pi50) && ch == 1 && pi50.pointerType == PT_PEN);
        }

        /* CreateSyntheticPointerDevice2 with PT_TOUCHPAD + physical size + Low 5 validation checks */
        {
            struct {
                POINTER_INPUT_TYPE pointerType;
                ULONG maxCount;
                POINTER_FEEDBACK_MODE feedbackMode;
                HMONITOR hMonitor;
                ULONG deviceWidth;
                ULONG deviceHeight;
                DWORD options;
            } tp = { PT_TOUCHPAD, 2, POINTER_FEEDBACK_NONE, NULL, 10000, 6000, 1 /* SDCO_PHYSICAL_SIZE */ }, bad;
            HANDLE htp = pCreateSynth2(&tp);
            CHECK(htp != NULL);
            dcnt = 0;
            CHECK(GetPointerDevices(&dcnt, NULL) && dcnt == 2);
            RECT tpr = { 0 }, tpdr = { 0 };
            CHECK(GetPointerDeviceRects(htp, &tpr, &tpdr) && tpr.right == 10000 && tpr.bottom == 6000);
            pDestroySynth(htp);
            dcnt = 5;
            CHECK(GetPointerDevices(&dcnt, NULL) && dcnt == 1);
            SetLastError(0xdeadbeef);
            CHECK(pCreateSynth2(NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);

            /* Low 5: PT_TOUCHPAD maxCount > 5, missing SDCO_PHYSICAL_SIZE, invalid HMONITOR, wrong option on PT_TOUCH, > INT32_MAX dim */
            bad = tp; bad.maxCount = 6;
            SetLastError(0xdeadbeef);
            CHECK(pCreateSynth2(&bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            bad = tp; bad.options = 0;
            SetLastError(0xdeadbeef);
            CHECK(pCreateSynth2(&bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            bad = tp; bad.deviceWidth = 0x80000001u;
            SetLastError(0xdeadbeef);
            CHECK(pCreateSynth2(&bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            bad = tp; bad.pointerType = PT_TOUCH; bad.options = 2 /* SDCO_TOUCHPAD_GESTURE_ONLY */;
            SetLastError(0xdeadbeef);
            CHECK(pCreateSynth2(&bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
            bad = tp; bad.pointerType = PT_TOUCH; bad.options = 0; bad.hMonitor = (HMONITOR)(ULONG_PTR)(0x6D000 + 15);
            SetLastError(0xdeadbeef);
            CHECK(pCreateSynth2(&bad) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        }

        /* DestroySyntheticPointerDevice removes pen device and sends removal notification */
        { MSG dm; while (PeekMessageW(&dm, tw, 0, 0, PM_REMOVE)) {} }
        pDestroySynth(hpen);
        dcnt = 5;
        CHECK(GetPointerDevices(&dcnt, NULL) && dcnt == 0);
        SetLastError(0xdeadbeef);
        CHECK(!GetPointerDevice(hpen, &dinfo) && GetLastError() == ERROR_INVALID_PARAMETER);
        int saw_removal = 0;
        while (PeekMessageW(&m, tw, 0, 0, PM_REMOVE)) {
            if (m.message == WM_POINTERDEVICECHANGE && m.wParam == PDC_REMOVAL && (HANDLE)m.lParam == hpen)
                saw_removal++;
        }
        CHECK(saw_removal == 1);
        pDestroySynth(hpen); /* idempotent double-destroy */
        pDestroySynth(NULL);

        /* Destroy windows and verify dead notification entries don't crash on subsequent device creation */
        DestroyWindow(tw);
        DestroyWindow(tw_def);
        HANDLE htmp = pCreateSynth(PT_TOUCH, 2, POINTER_FEEDBACK_NONE);
        CHECK(htmp != NULL);
        pDestroySynth(htmp);
    }
}

static volatile LONG coal_cb_hits;
static UINT_PTR coal_cb_id;
static void CALLBACK coal_timer_proc(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)t;
    if (m == WM_TIMER) { coal_cb_id = id; InterlockedIncrement(&coal_cb_hits); }
}

struct gui_thr_res {
    BOOL before;
    DWORD err_after_false;
    BOOL convert_ret;
    BOOL after;
    LPARAM extra_initial;
    LPARAM extra_prev;
    LPARAM extra_cur;
};
static DWORD WINAPI gui_check_thread(void *p)
{
    struct gui_thr_res *r = (struct gui_thr_res *)p;
    SetLastError(0x13572468);
    r->before = IsGUIThread(FALSE);
    r->err_after_false = GetLastError();
    r->extra_initial = GetMessageExtraInfo();
    r->extra_prev = SetMessageExtraInfo((LPARAM)0x2468ACE0);
    r->extra_cur = GetMessageExtraInfo();
    r->convert_ret = IsGUIThread(TRUE);
    r->after = IsGUIThread(FALSE);
    return 0;
}
static DWORD WINAPI gui_win_thread(void *p)
{
    BOOL *res = (BOOL *)p;
    HWND w = CreateWindowExW(0, L"STATIC", L"g", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    *res = w && IsGUIThread(FALSE);
    if (w) DestroyWindow(w);
    return 0;
}

static void test_game_core_user32(HINSTANCE inst)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE w32u = LoadLibraryA("win32u.dll");

    /* 1. GetWindowModuleFileNameA / W / un-suffixed alias */
    {
        typedef UINT (WINAPI *gwmfn_a_t)(HWND, LPSTR, UINT);
        gwmfn_a_t pAlias = (gwmfn_a_t)GetProcAddress(u32, "GetWindowModuleFileName");
        CHECK(pAlias != NULL);

        char exe_a[MAX_PATH] = ""; WCHAR exe_w[MAX_PATH] = L"";
        DWORD len_a = GetModuleFileNameA(NULL, exe_a, MAX_PATH);
        DWORD len_w = GetModuleFileNameW(NULL, exe_w, MAX_PATH);
        CHECK(len_a > 0 && len_w > 0);

        HWND w = CreateWindowExW(0, L"STATIC", L"mod", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w != NULL);
        char ba[MAX_PATH] = ""; WCHAR bw[MAX_PATH] = L"";
        CHECK(GetWindowModuleFileNameA(w, ba, MAX_PATH) == len_a && !strcmp(ba, exe_a));
        CHECK(GetWindowModuleFileNameW(w, bw, MAX_PATH) == len_w && !wcscmp(bw, exe_w));
        if (pAlias) {
            ba[0] = 0;
            CHECK(pAlias(w, ba, MAX_PATH) == len_a && !strcmp(ba, exe_a));
        }

        /* Truncation semantics: returns cap, NUL-terminates at cap-1, sets ERROR_INSUFFICIENT_BUFFER */
        if (len_a > 4 && len_w > 4) {
            UINT cut_a = len_a - 2, cut_w = len_w - 2;
            memset(ba, 0x55, sizeof ba);
            SetLastError(0xdeadbeef);
            CHECK(GetWindowModuleFileNameA(w, ba, cut_a) == cut_a && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
            CHECK(ba[cut_a - 1] == '\0' && !strncmp(ba, exe_a, cut_a - 1));
            memset(bw, 0x55, sizeof bw);
            SetLastError(0xdeadbeef);
            CHECK(GetWindowModuleFileNameW(w, bw, cut_w) == cut_w && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
            CHECK(bw[cut_w - 1] == 0 && !wcsncmp(bw, exe_w, cut_w - 1));
        }
        /* cchFileNameMax == 1, 0, and NULL buffer */
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameA(w, ba, 1) == 1 && ba[0] == '\0' && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameW(w, bw, 1) == 1 && bw[0] == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameA(w, ba, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameW(w, NULL, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameA(w, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameW(w, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Invalid non-NULL GWLP_HINSTANCE fails with ERROR_MOD_NOT_FOUND; valid DLL module returns that DLL */
        SetWindowLongPtrW(w, GWLP_HINSTANCE, (LONG_PTR)0x12345);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameA(w, ba, MAX_PATH) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameW(w, bw, MAX_PATH) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND);

        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        WCHAR k32_path[MAX_PATH] = L"";
        DWORD k32_len = k32 ? GetModuleFileNameW(k32, k32_path, MAX_PATH) : 0;
        if (k32_len > 0) {
            SetWindowLongPtrW(w, GWLP_HINSTANCE, (LONG_PTR)k32);
            bw[0] = 0;
            CHECK(GetWindowModuleFileNameW(w, bw, MAX_PATH) == k32_len && !wcscmp(bw, k32_path));
        }

        DestroyWindow(w);
        /* Invalid / destroyed / desktop handles fail with ERROR_INVALID_WINDOW_HANDLE */
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameA(w, ba, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameW((HWND)(ULONG_PTR)0xdeadbeef, bw, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameA(NULL, ba, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(GetWindowModuleFileNameW(GetDesktopWindow(), bw, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    }

    /* 2. IsGUIThread & SetMessageExtraInfo (per-thread + win32u forwarder) */
    {
        CHECK(IsGUIThread(FALSE) == TRUE);   /* main thread already created windows / pumped messages */
        CHECK(IsGUIThread(TRUE) == TRUE);

        LPARAM big = (LPARAM)(LONG_PTR)-0x1234567;
        LPARAM prev0 = SetMessageExtraInfo(big);
        (void)prev0;
        CHECK(GetMessageExtraInfo() == big);
        LPARAM prev1 = SetMessageExtraInfo((LPARAM)0x55AA);
        CHECK(prev1 == big && GetMessageExtraInfo() == (LPARAM)0x55AA);

        struct gui_thr_res r = { 0 };
        HANDLE th = CreateThread(NULL, 0, gui_check_thread, &r, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        if (th) CloseHandle(th);
        CHECK(r.before == FALSE && r.err_after_false == 0x13572468);
        CHECK(r.convert_ret == TRUE && r.after == TRUE);
        CHECK(r.extra_initial == 0 && r.extra_prev == 0 && r.extra_cur == (LPARAM)0x2468ACE0);
        /* main thread's extra info was untouched by worker thread */
        CHECK(GetMessageExtraInfo() == (LPARAM)0x55AA);

        BOOL win_gui = FALSE;
        th = CreateThread(NULL, 0, gui_win_thread, &win_gui, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && win_gui == TRUE);
        if (th) CloseHandle(th);

        /* Retrieving a posted message resets GetMessageExtraInfo to 0 */
        PostThreadMessageW(GetCurrentThreadId(), WM_USER + 41, 0, 0);
        MSG m;
        CHECK(PeekMessageW(&m, NULL, WM_USER + 41, WM_USER + 41, PM_REMOVE));
        CHECK(GetMessageExtraInfo() == 0);

        /* win32u!NtUserSetMessageExtraInfo forwards cleanly */
        if (w32u) {
            LPARAM (WINAPI *pNtSetExtra)(LPARAM) = (LPARAM (WINAPI *)(LPARAM))GetProcAddress(w32u, "NtUserSetMessageExtraInfo");
            CHECK(pNtSetExtra != NULL);
            if (pNtSetExtra) {
                CHECK(pNtSetExtra((LPARAM)0x7788) == 0 && GetMessageExtraInfo() == (LPARAM)0x7788);
                CHECK(SetMessageExtraInfo(0) == (LPARAM)0x7788 && GetMessageExtraInfo() == 0);
            }
        }

        /* M6 & H2: SendInput must not clobber calling thread's extra info before PeekMessage,
         * and GetRawInputBuffer queue compaction must keep extra[] synchronized with remaining messages. */
        {
            HWND ew = CreateWindowExW(0, L"STATIC", L"extra", WS_POPUP | WS_VISIBLE | SS_NOTIFY, 40, 40, 200, 200, NULL, NULL, inst, NULL);
            CHECK(ew != NULL);
            if (ew) {
                SetFocus(ew);
                SetCursorPos(100, 100);
                pump();
                RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, ew };   /* mouse raw input */
                CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
                SetMessageExtraInfo((LPARAM)0x4321);
                INPUT in[2];
                memset(in, 0, sizeof in);
                in[0].type = INPUT_MOUSE;
                in[0].mi.dx = 5; in[0].mi.dy = 3; in[0].mi.dwFlags = MOUSEEVENTF_MOVE;
                in[0].mi.dwExtraInfo = 0x1111;
                in[1].type = INPUT_KEYBOARD;
                in[1].ki.wVk = VK_F9; in[1].ki.dwExtraInfo = 0x2222;
                CHECK(SendInput(2, in, sizeof in[0]) == 2);
                /* SendInput must not overwrite calling thread's SetMessageExtraInfo before PeekMessage */
                CHECK(GetMessageExtraInfo() == (LPARAM)0x4321);
                /* Drain WM_INPUT via GetRawInputBuffer (compacts queue ahead of WM_KEYDOWN) */
                BYTE rbuf[1024]; UINT rsz = sizeof rbuf;
                UINT rcnt = GetRawInputBuffer((PRAWINPUT)rbuf, &rsz, sizeof(RAWINPUTHEADER));
                CHECK(rcnt >= 1);
                /* Now retrieve WM_MOUSEMOVE (extra 0x1111) and WM_KEYDOWN (extra 0x2222) */
                MSG rm;
                CHECK(PeekMessageW(&rm, ew, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE));
                CHECK(GetMessageExtraInfo() == (LPARAM)0x1111);
                CHECK(PeekMessageW(&rm, ew, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE));
                CHECK(GetMessageExtraInfo() == (LPARAM)0x2222);
                /* Clean up key state & raw input registration */
                in[1].ki.dwFlags = KEYEVENTF_KEYUP;
                SendInput(1, &in[1], sizeof in[0]);
                rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
                RegisterRawInputDevices(&rid, 1, sizeof rid);
                pump();
                DestroyWindow(ew);
                SetMessageExtraInfo(0);
            }
        }
    }

    /* 3. SetCoalescableTimer (+ win32u!NtUserSetTimer) */
    {
        typedef UINT_PTR (WINAPI *sct_t)(HWND, UINT_PTR, UINT, TIMERPROC, ULONG);
        sct_t pSCT = (sct_t)GetProcAddress(u32, "SetCoalescableTimer");
        CHECK(pSCT != NULL);
        if (pSCT) {
            HWND tw = CreateWindowExW(0, L"STATIC", L"tmr", WS_POPUP, 0, 0, 10, 10, NULL, NULL, inst, NULL);
            CHECK(tw != NULL);
            /* Invalid tolerance delays */
            SetLastError(0xdeadbeef);
            CHECK(pSCT(tw, 1, 20, NULL, 0x7FFFFFF6u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(pSCT(tw, 1, 20, NULL, 0x80000000u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(pSCT(tw, 1, 20, NULL, 0xFFFFFFFEu) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            /* Invalid HWND */
            SetLastError(0xdeadbeef);
            CHECK(pSCT((HWND)(ULONG_PTR)0xdeadbeef, 1, 20, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

            /* Valid tolerance bounds: clamped_ms + tol <= USER_TIMER_MAXIMUM (0x7FFFFFFF) */
            UINT_PTR id_max = pSCT(tw, 77, 10, NULL, 0x7FFFFFF5u);
            CHECK(id_max == 77);
            KillTimer(tw, 77);
            SetLastError(0xdeadbeef);
            CHECK(pSCT(tw, 78, 11, NULL, 0x7FFFFFF5u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(pSCT(tw, 79, 0x7FFFFFFFu, NULL, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(pSCT(tw, 80, 0x7FFFFFFFu, NULL, 0) == 80);
            KillTimer(tw, 80);
            CHECK(pSCT(tw, 81, 0x7FFFFFFFu, NULL, 0xFFFFFFFFu) == 81);
            KillTimer(tw, 81);

            /* Window timer fires with TIMERV_NO_COALESCING */
            UINT_PTR wid = pSCT(tw, 42, 15, NULL, 0xFFFFFFFFu);
            CHECK(wid == 42);
            MSG m; BOOL got_wm_timer = FALSE;
            DWORD t0 = GetTickCount();
            while (!got_wm_timer && GetTickCount() - t0 < 2000) {
                if (PeekMessageW(&m, tw, WM_TIMER, WM_TIMER, PM_REMOVE)) {
                    if (m.wParam == 42) got_wm_timer = TRUE;
                } else Sleep(5);
            }
            CHECK(got_wm_timer);
            KillTimer(tw, 42);

            /* NULL-hwnd callback timer fires with explicit tolerance delay */
            coal_cb_hits = 0; coal_cb_id = 0;
            UINT_PTR cid = pSCT(NULL, 0, 15, coal_timer_proc, 10);
            CHECK(cid != 0);
            t0 = GetTickCount();
            while (!coal_cb_hits && GetTickCount() - t0 < 2000) {
                if (PeekMessageW(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE)) DispatchMessageW(&m);
                else Sleep(5);
            }
            CHECK(coal_cb_hits > 0 && coal_cb_id == cid);
            KillTimer(NULL, cid);

            /* win32u!NtUserSetTimer forwards cleanly */
            if (w32u) {
                sct_t pNtSetTimer = (sct_t)GetProcAddress(w32u, "NtUserSetTimer");
                CHECK(pNtSetTimer != NULL);
                if (pNtSetTimer) {
                    SetLastError(0xdeadbeef);
                    CHECK(pNtSetTimer(tw, 9, 20, NULL, 0x7FFFFFF6u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
                    CHECK(pNtSetTimer(tw, 9, 5000, NULL, 0) == 9);
                    KillTimer(tw, 9);
                }
            }
            DestroyWindow(tw);
        }
    }

    /* 4. SwitchToThisWindow */
    {
        /* Invalid / NULL handles must not crash */
        SwitchToThisWindow(NULL, FALSE);
        SwitchToThisWindow((HWND)(ULONG_PTR)0xdeadbeef, TRUE);

        HWND w1 = CreateWindowExW(0, L"STATIC", L"sw1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 80, NULL, NULL, inst, NULL);
        HWND w2 = CreateWindowExW(0, L"STATIC", L"sw2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 30, 30, 120, 80, NULL, NULL, inst, NULL);
        CHECK(w1 && w2);
        pump();
        SwitchToThisWindow(w1, FALSE);
        CHECK(GetForegroundWindow() == w1);
        SwitchToThisWindow(w2, TRUE);
        CHECK(GetForegroundWindow() == w2);

        /* Minimized window: fUnknown=FALSE keeps iconic and does not activate; fUnknown=TRUE restores & activates */
        ShowWindow(w1, SW_MINIMIZE);
        SwitchToThisWindow(w2, FALSE);
        CHECK(IsIconic(w1) && GetForegroundWindow() == w2);
        SwitchToThisWindow(w1, FALSE);
        CHECK(IsIconic(w1) && GetForegroundWindow() == w2);
        SwitchToThisWindow(w1, TRUE);
        CHECK(!IsIconic(w1) && GetForegroundWindow() == w1);

        /* Hidden windows (normal or minimized) must not be shown or activated */
        HWND wh = CreateWindowExW(0, L"STATIC", L"swh", WS_OVERLAPPEDWINDOW, 50, 50, 100, 60, NULL, NULL, inst, NULL);
        HWND whm = CreateWindowExW(0, L"STATIC", L"swhm", WS_OVERLAPPEDWINDOW | WS_MINIMIZE, 50, 50, 100, 60, NULL, NULL, inst, NULL);
        CHECK(wh && whm && !IsWindowVisible(wh) && !IsWindowVisible(whm));
        SwitchToThisWindow(wh, TRUE);
        CHECK(!IsWindowVisible(wh) && GetForegroundWindow() == w1);
        SwitchToThisWindow(whm, TRUE);
        CHECK(!IsWindowVisible(whm) && GetForegroundWindow() == w1);

        DestroyWindow(whm);
        DestroyWindow(wh);
        DestroyWindow(w2);
        DestroyWindow(w1);
    }
}

static int h3_size_n;
static WPARAM h3_size_wp;
static int h3_size_w, h3_size_h;
static LRESULT CALLBACK h3_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SIZE) {
        h3_size_n++;
        h3_size_wp = wp;
        h3_size_w = LOWORD(lp);
        h3_size_h = HIWORD(lp);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_wmsize_state_machine(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = h3_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaH3SizeTest";
    CHECK(RegisterClassW(&wc));

    /* 1. GWL_EXSTYLE frame change updates GetClientRect immediately and does not suppress WM_SIZE
     *    on a subsequent SetWindowPos with the same outer rect and without SWP_FRAMECHANGED. */
    HWND h = CreateWindowExW(0, L"TitaniaH3SizeTest", L"h3", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                             40, 50, 300, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    RECT cr0, cr1, cr2, wr0, wr1;
    CHECK(GetClientRect(h, &cr0));
    CHECK(GetWindowRect(h, &wr0));
    h3_size_n = 0; h3_size_wp = (WPARAM)-1; h3_size_w = h3_size_h = -1;
    SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) | WS_EX_CLIENTEDGE);
    CHECK(GetClientRect(h, &cr1));
    CHECK(cr1.right == cr0.right - 4 && cr1.bottom == cr0.bottom - 4);
    CHECK(SetWindowPos(h, NULL, wr0.left, wr0.top, wr0.right - wr0.left, wr0.bottom - wr0.top, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(h3_size_n >= 1 && h3_size_wp == SIZE_RESTORED && h3_size_w == cr1.right && h3_size_h == cr1.bottom);

    h3_size_n = 0; h3_size_wp = (WPARAM)-1; h3_size_w = h3_size_h = -1;
    SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) & ~WS_EX_CLIENTEDGE);
    CHECK(GetClientRect(h, &cr2));
    CHECK(cr2.right == cr0.right && cr2.bottom == cr0.bottom);
    CHECK(SetWindowPos(h, NULL, wr0.left, wr0.top, wr0.right - wr0.left, wr0.bottom - wr0.top, SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(h3_size_n >= 1 && h3_size_wp == SIZE_RESTORED && h3_size_w == cr0.right && h3_size_h == cr0.bottom);

    /* Toggling a frame exstyle bit that does not change a top-level client rect (WS_EX_TOOLWINDOW)
     * must not trigger a spurious WM_SIZE on a subsequent no-move/no-size SetWindowPos. */
    h3_size_n = 0;
    SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) | WS_EX_TOOLWINDOW);
    CHECK(SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE));
    CHECK(h3_size_n == 0);
    SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) & ~WS_EX_TOOLWINDOW);

    /* 2. Non-resizable window maximize -> restore saves/restores normal_rect and emits WM_SIZE(SIZE_RESTORED). */
    h3_size_n = 0; h3_size_wp = (WPARAM)-1; h3_size_w = h3_size_h = -1;
    ShowWindow(h, SW_SHOWMAXIMIZED);
    CHECK(IsZoomed(h));
    WINDOWPLACEMENT wp = { sizeof wp };
    CHECK(GetWindowPlacement(h, &wp) && wp.showCmd == SW_SHOWMAXIMIZED &&
          wp.rcNormalPosition.left == wr0.left && wp.rcNormalPosition.top == wr0.top &&
          wp.rcNormalPosition.right == wr0.right && wp.rcNormalPosition.bottom == wr0.bottom);
    h3_size_n = 0; h3_size_wp = (WPARAM)-1; h3_size_w = h3_size_h = -1;
    ShowWindow(h, SW_RESTORE);
    CHECK(!IsZoomed(h));
    CHECK(GetWindowRect(h, &wr1));
    CHECK(wr1.left == wr0.left && wr1.top == wr0.top && wr1.right == wr0.right && wr1.bottom == wr0.bottom);
    CHECK(h3_size_n >= 1 && h3_size_wp == SIZE_RESTORED && h3_size_w == cr0.right && h3_size_h == cr0.bottom);
    DestroyWindow(h);

    /* 3. SetWindowPos(SWP_SHOWWINDOW) on a hidden monitor-sized WS_POPUP|WS_BORDER window keeps
     *    WM_SIZE in sync with client-rect changes if fullscreen flips on show. */
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    HWND f = CreateWindowExW(0, L"TitaniaH3SizeTest", L"h3fs", WS_POPUP | WS_BORDER,
                             0, 0, sw, sh, NULL, NULL, wc.hInstance, NULL);
    CHECK(f != NULL);
    RECT fc0, fc1;
    CHECK(GetClientRect(f, &fc0));
    h3_size_n = 0; h3_size_wp = (WPARAM)-1; h3_size_w = h3_size_h = -1;
    CHECK(SetWindowPos(f, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW));
    CHECK(GetClientRect(f, &fc1));
    if (fc1.right != fc0.right || fc1.bottom != fc0.bottom) {
        CHECK(h3_size_n >= 1 && h3_size_w == fc1.right && h3_size_h == fc1.bottom);
    }
    DestroyWindow(f);
}

/* Topic 390: GetKeyboardLayout per-thread, GetThreadDesktop/OpenInputDesktop, IsHungAppWindow, GetCurrentMonitorTopologyId */
struct kbd_desk_arg {
    HANDLE ready, go_exit;
    HKL init_hkl, after_hkl, target_hkl;
    WCHAR kbd_name[KL_NAMELENGTH];
    UINT map_z_vsc;
    SHORT vk_at;
    HDESK assign_desk, seen_desk;
    DWORD tid;
};
static DWORD WINAPI kbd_desk_worker(void *p)
{
    struct kbd_desk_arg *a = (struct kbd_desk_arg *)p;
    a->tid = GetCurrentThreadId();
    a->init_hkl = GetKeyboardLayout(0);
    if (a->target_hkl) ActivateKeyboardLayout(a->target_hkl, 0);
    a->after_hkl = GetKeyboardLayout(0);
    GetKeyboardLayoutNameW(a->kbd_name);
    a->map_z_vsc = MapVirtualKeyW('Z', MAPVK_VK_TO_VSC);
    a->vk_at = VkKeyScanW('@');
    if (a->assign_desk) SetThreadDesktop(a->assign_desk);
    a->seen_desk = GetThreadDesktop(GetCurrentThreadId());
    SetEvent(a->ready);
    WaitForSingleObject(a->go_exit, 5000);
    return 0;
}
struct hung_arg {
    HWND hwnd;
    HANDLE ready, go_pump, pumped, go_exit;
};
static DWORD WINAPI hung_worker(void *p)
{
    struct hung_arg *a = (struct hung_arg *)p;
    a->hwnd = CreateWindowExW(0, L"STATIC", L"hung", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    SetEvent(a->ready);
    /* Sit un-pumped until main thread observes IsHungAppWindow == TRUE (>5s) */
    WaitForSingleObject(a->go_pump, 10000);
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(a->pumped);
    WaitForSingleObject(a->go_exit, 5000);
    DestroyWindow(a->hwnd);
    return 0;
}
struct waitmsg_arg {
    HWND hwnd;
    HANDLE ready;
};
static DWORD WINAPI waitmsg_worker(void *p)
{
    struct waitmsg_arg *a = (struct waitmsg_arg *)p;
    a->hwnd = CreateWindowExW(0, L"STATIC", L"idle", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    SetEvent(a->ready);
    /* H3: idle in WaitMessage() for >5s must NEVER be flagged as hung */
    for (;;) {
        WaitMessage();
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) { DestroyWindow(a->hwnd); return 0; }
            DispatchMessageW(&m);
        }
    }
}
static void test_topic_390_user32(void)
{
    /* 1. Per-thread GetKeyboardLayout + invalid thread ID */
    HKL orig = GetKeyboardLayout(0);
    CHECK(orig != NULL && GetKeyboardLayout(GetCurrentThreadId()) == orig);
    SetLastError(0xdeadbeef);
    CHECK(GetKeyboardLayout(0x7FFFFFFF) == NULL && GetLastError() == 0xdeadbeef);   /* last error untouched (Windows 10.0.26100) */

    HKL hkl_de = LoadKeyboardLayoutW(L"00000407", 0);
    HKL hkl_us = LoadKeyboardLayoutW(L"00000409", 0);
    CHECK(hkl_de != NULL && hkl_us != NULL);
    ActivateKeyboardLayout(hkl_de, 0);
    CHECK(GetKeyboardLayout(0) == hkl_de);

    /* 2. GetThreadDesktop / OpenInputDesktop / SwitchDesktop / CloseDesktop */
    SetLastError(0xdeadbeef);
    CHECK(GetThreadDesktop(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetThreadDesktop(0x7FFFFFFF) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    HDESK main_desk = GetThreadDesktop(GetCurrentThreadId());
    CHECK(main_desk != NULL);
    SetLastError(0xdeadbeef);
    CHECK(OpenInputDesktop(0x80, FALSE, DESKTOP_READOBJECTS) == NULL && GetLastError() == ERROR_INVALID_FLAGS);
    HDESK inp = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    CHECK(inp != NULL);
    DWORD io = 0, need = 0;
    CHECK(GetUserObjectInformationW(inp, UOI_IO, &io, sizeof io, &need) && io == 1);
    CHECK(CloseDesktop(inp));
    SetLastError(0xdeadbeef);
    CHECK(!CloseDesktop((HDESK)GetProcessWindowStation()) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!CloseWindowStation((HWINSTA)main_desk) && GetLastError() == ERROR_INVALID_HANDLE);

    HDESK alt = CreateDesktopW(L"Topic390AltDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(alt != NULL && alt != main_desk);

    struct kbd_desk_arg ka;
    memset(&ka, 0, sizeof ka);
    ka.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ka.go_exit = CreateEventW(NULL, TRUE, FALSE, NULL);
    ka.target_hkl = hkl_us;
    ka.assign_desk = alt;
    HANDLE kth = CreateThread(NULL, 0, kbd_desk_worker, &ka, 0, NULL);
    CHECK(WaitForSingleObject(ka.ready, 5000) == WAIT_OBJECT_0);
    CHECK(ka.after_hkl == hkl_us);
    CHECK(GetKeyboardLayout(ka.tid) == hkl_us);
    CHECK(GetKeyboardLayout(GetCurrentThreadId()) == hkl_de);
    /* M1: sibling keyboard APIs reflect each thread's own HKL (worker=US, main=DE) */
    CHECK(!wcscmp(ka.kbd_name, L"00000409") && ka.map_z_vsc == 0x2C && ka.vk_at == 0x0132);
    WCHAR main_kname[KL_NAMELENGTH] = { 0 };
    CHECK(GetKeyboardLayoutNameW(main_kname) && !wcscmp(main_kname, L"00000407"));
    CHECK(MapVirtualKeyW('Z', MAPVK_VK_TO_VSC) == 0x15);
    CHECK(GetThreadDesktop(ka.tid) == alt && ka.seen_desk == alt);
    CHECK(GetThreadDesktop(GetCurrentThreadId()) == main_desk);

    /* H4: CloseDesktop(alt) MUST fail with ERROR_BUSY while worker thread is alive on alt! */
    SetLastError(0xdeadbeef);
    CHECK(!CloseDesktop(alt) && GetLastError() == ERROR_BUSY);
    CHECK(GetThreadDesktop(ka.tid) == alt);
    /* Default desktop at refcount 1 also fails CloseDesktop with ERROR_BUSY */
    SetLastError(0xdeadbeef);
    CHECK(!CloseDesktop(main_desk) && GetLastError() == ERROR_BUSY);

    /* Win11 26100 (Wine user32:winstation): OpenInputDesktop allocates a fresh handle to the active input desktop */
    CHECK(SwitchDesktop(alt));
    HDESK inp2 = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    WCHAR alt_name[64] = { 0 }, inp2_name[64] = { 0 };
    CHECK(inp2 && inp2 != alt);
    CHECK(GetUserObjectInformationW(alt, UOI_NAME, alt_name, sizeof alt_name, &need) &&
          GetUserObjectInformationW(inp2, UOI_NAME, inp2_name, sizeof inp2_name, &need) &&
          wcscmp(alt_name, inp2_name) == 0);
    io = 0;
    CHECK(GetUserObjectInformationW(inp2, UOI_IO, &io, sizeof io, &need) && io == 1);
    CHECK(CloseDesktop(inp2));
    CHECK(SwitchDesktop(main_desk));

    SetEvent(ka.go_exit);
    CHECK(WaitForSingleObject(kth, 5000) == WAIT_OBJECT_0);
    CloseHandle(kth); CloseHandle(ka.ready); CloseHandle(ka.go_exit);
    /* Exited thread ID is now rejected by both GetKeyboardLayout and GetThreadDesktop */
    CHECK(GetKeyboardLayout(ka.tid) == NULL);
    CHECK(GetThreadDesktop(ka.tid) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(CloseDesktop(alt));
    SetLastError(0xdeadbeef);
    CHECK(!CloseDesktop(alt) && GetLastError() == ERROR_INVALID_HANDLE);
    ActivateKeyboardLayout(orig, 0);

    /* 3. IsHungAppWindow: invalid HWND, desktop, active vs hung (>5s) vs freshly pumped */
    SetLastError(0xdeadbeef);
    CHECK(!IsHungAppWindow(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!IsHungAppWindow((HWND)(ULONG_PTR)0xdeadbeef) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(!IsHungAppWindow(GetDesktopWindow()));

    struct hung_arg ha;
    memset(&ha, 0, sizeof ha);
    ha.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ha.go_pump = CreateEventW(NULL, TRUE, FALSE, NULL);
    ha.pumped = CreateEventW(NULL, TRUE, FALSE, NULL);
    ha.go_exit = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct waitmsg_arg wa;
    memset(&wa, 0, sizeof wa);
    wa.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wth = CreateThread(NULL, 0, waitmsg_worker, &wa, 0, NULL);
    HANDLE hth = CreateThread(NULL, 0, hung_worker, &ha, 0, NULL);
    CHECK(WaitForSingleObject(ha.ready, 5000) == WAIT_OBJECT_0 && ha.hwnd != NULL);
    CHECK(WaitForSingleObject(wa.ready, 5000) == WAIT_OBJECT_0 && wa.hwnd != NULL);
    CHECK(!IsHungAppWindow(ha.hwnd));
    CHECK(!IsHungAppWindow(wa.hwnd));
    Sleep(5200);
    CHECK(IsHungAppWindow(ha.hwnd));
    CHECK(!IsHungAppWindow(wa.hwnd));   /* H3: idle in WaitMessage() for >5s is NOT hung! */
    SetEvent(ha.go_pump);
    CHECK(WaitForSingleObject(ha.pumped, 5000) == WAIT_OBJECT_0);
    CHECK(!IsHungAppWindow(ha.hwnd));
    SetEvent(ha.go_exit);
    PostMessageW(wa.hwnd, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(hth, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(wth, 5000) == WAIT_OBJECT_0);
    CloseHandle(hth); CloseHandle(wth); CloseHandle(wa.ready);
    CloseHandle(ha.ready); CloseHandle(ha.go_pump); CloseHandle(ha.pumped); CloseHandle(ha.go_exit);

    /* 4. GetCurrentMonitorTopologyId */
    typedef UINT (WINAPI *topo_fn)(void);
    topo_fn pGetTopo = (topo_fn)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetCurrentMonitorTopologyId");
    CHECK(pGetTopo != NULL);
    if (pGetTopo) {
        UINT id1 = pGetTopo(), id2 = pGetTopo();
        CHECK(id1 != 0 && id2 == id1);
    }
}

typedef struct {
    DWORD deviceType;
    DWORD originId;
} T402_INPUT_MESSAGE_SOURCE;

typedef struct {
    UINT32 pointerId;
    POINT point;
    RECT boundingBox;
    RECT nonOccludedBoundingBox;
    UINT32 orientation;
} T402_TOUCH_HIT_TESTING_INPUT;

typedef struct {
    UINT16 score;
    POINT adjustedPoint;
} T402_TOUCH_HIT_TESTING_PROXIMITY_EVALUATION;

typedef BOOL (WINAPI *pGetCurrentInputMessageSource_t)(T402_INPUT_MESSAGE_SOURCE *);
typedef int (WINAPI *pGetMouseMovePointsEx_t)(UINT, LPMOUSEMOVEPOINT, LPMOUSEMOVEPOINT, int, DWORD);
typedef BOOL (WINAPI *pRegisterTouchHitTestingWindow_t)(HWND, ULONG);
typedef BOOL (WINAPI *pEvaluateProximityToRect_t)(const RECT *, const T402_TOUCH_HIT_TESTING_INPUT *, T402_TOUCH_HIT_TESTING_PROXIMITY_EVALUATION *);
typedef LRESULT (WINAPI *pPackTouchHitTestingProximityEvaluation_t)(const T402_TOUCH_HIT_TESTING_INPUT *, const T402_TOUCH_HIT_TESTING_PROXIMITY_EVALUATION *);

static pGetCurrentInputMessageSource_t t402_gcims;
static T402_INPUT_MESSAGE_SOURCE t402_seen_move, t402_seen_btn, t402_seen_key, t402_seen_posted, t402_seen_posted_key;
static T402_INPUT_MESSAGE_SOURCE t402_seen_unicode_key, t402_seen_browser_key;
static int t402_move_cnt, t402_btn_cnt, t402_key_cnt, t402_posted_cnt, t402_posted_key_cnt;
static int t402_unicode_key_cnt, t402_browser_key_cnt, t402_ht_nowhere;

static LRESULT CALLBACK t402_input_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCHITTEST && t402_ht_nowhere) return HTNOWHERE;
    if (t402_gcims) {
        if (m == WM_MOUSEMOVE) {
            if (w == 0x5555) {
                t402_gcims(&t402_seen_posted);
                t402_posted_cnt++;
            } else {
                t402_gcims(&t402_seen_move);
                t402_move_cnt++;
            }
        } else if (m == WM_LBUTTONDOWN) {
            t402_gcims(&t402_seen_btn);
            t402_btn_cnt++;
        } else if (m == WM_KEYDOWN && w == 'A') {
            t402_gcims(&t402_seen_key);
            t402_key_cnt++;
        } else if (m == WM_KEYDOWN && w == 'B') {
            t402_gcims(&t402_seen_posted_key);
            t402_posted_key_cnt++;
        } else if (m == WM_KEYDOWN && w == VK_PACKET) {
            t402_gcims(&t402_seen_unicode_key);
            t402_unicode_key_cnt++;
        } else if (m == WM_KEYDOWN && w == VK_BROWSER_BACK) {
            t402_gcims(&t402_seen_browser_key);
            t402_browser_key_cnt++;
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_topic_402_input(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pGetMouseMovePointsEx_t pGMMP = (pGetMouseMovePointsEx_t)(void *)GetProcAddress(u32, "GetMouseMovePointsEx");
    pGetCurrentInputMessageSource_t pGCIMS = (pGetCurrentInputMessageSource_t)(void *)GetProcAddress(u32, "GetCurrentInputMessageSource");
    pRegisterTouchHitTestingWindow_t pRTHTW = (pRegisterTouchHitTestingWindow_t)(void *)GetProcAddress(u32, "RegisterTouchHitTestingWindow");
    pEvaluateProximityToRect_t pEPTR = (pEvaluateProximityToRect_t)(void *)GetProcAddress(u32, "EvaluateProximityToRect");
    pPackTouchHitTestingProximityEvaluation_t pPTHPE = (pPackTouchHitTestingProximityEvaluation_t)(void *)GetProcAddress(u32, "PackTouchHitTestingProximityEvaluation");
    CHECK(pGMMP && pGCIMS && pRTHTW && pEPTR && pPTHPE);
    if (!pGMMP || !pGCIMS || !pRTHTW || !pEPTR || !pPTHPE) return;

    /* 1. GetMouseMovePointsEx */
    {
        MOUSEMOVEPOINT in = { 0 }, out[64];
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(0, &in, out, 64, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT) - 1, &in, out, 64, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 65, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, -1, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), NULL, out, 64, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, NULL, 64, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 64, 99) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Push >64 distinct points via SetCursorPos to test wraparound & reverse chronological order */
        for (int i = 0; i < 67; i++) SetCursorPos(10 + i, 20 + i * 2);
        memset(&in, 0, sizeof in);
        in.x = 10 + 66; in.y = 20 + 66 * 2;
        SetLastError(0x12345678);
        int n = pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 64, GMMP_USE_DISPLAY_POINTS);
        CHECK(n == 64 && GetLastError() == 0x12345678);
        CHECK(out[0].x == 76 && out[0].y == 152 && out[1].x == 75 && out[1].y == 150 && out[63].x == 13 && out[63].y == 26);

        /* Win11 26100 (Wine user32:input:1755): nBufPoints == 0 does a lookup and returns 0 when found; <0 or >64 fails */
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 0, GMMP_USE_DISPLAY_POINTS) == 0 && GetLastError() == 0xdeadbeef);
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, -1, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);

        /* H4: multi-monitor negative coordinates wrap to 16-bit unsigned [0..65535] in GMMP_USE_DISPLAY_POINTS */
        SetCursorPos(10, 10);
        {
            INPUT neg = { 0 };
            neg.type = INPUT_MOUSE;
            neg.mi.dwFlags = MOUSEEVENTF_MOVE;
            neg.mi.dx = -60; neg.mi.dy = -30;   /* lands at (-50, -20) */
            neg.mi.dwExtraInfo = (ULONG_PTR)0x11223344;
            CHECK(SendInput(1, &neg, sizeof neg) == 1);
            MOUSEMOVEPOINT nin = { 0 };
            nin.x = (-50) & 0xFFFF;
            nin.y = (-20) & 0xFFFF;
            int nn = pGMMP(sizeof(MOUSEMOVEPOINT), &nin, out, 4, GMMP_USE_DISPLAY_POINTS);
            CHECK(nn == 4 && out[0].x == ((-50) & 0xFFFF) && out[0].y == ((-20) & 0xFFFF) && out[0].dwExtraInfo == (ULONG_PTR)0x11223344);
            /* Raw negative coordinates without 16-bit masking fail with ERROR_POINT_NOT_FOUND */
            nin.x = -50; nin.y = -20;
            SetLastError(0xdeadbeef);
            CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &nin, out, 4, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_POINT_NOT_FOUND);
            SetCursorPos(50, 50);
        }

        /* Unmatched point -> -1 with ERROR_POINT_NOT_FOUND (1171) */
        in.x = 9999; in.y = 9999;
        SetLastError(0xdeadbeef);
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 64, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_POINT_NOT_FOUND);

        /* SendInput mouse move records point with dwExtraInfo */
        INPUT inp = { 0 };
        inp.type = INPUT_MOUSE;
        inp.mi.dwFlags = MOUSEEVENTF_MOVE;
        inp.mi.dx = 5; inp.mi.dy = 7;
        inp.mi.dwExtraInfo = (ULONG_PTR)0xCAFEBABE;
        CHECK(SendInput(1, &inp, sizeof inp) == 1);
        POINT pt = { 0 };
        CHECK(GetCursorPos(&pt));
        memset(&in, 0, sizeof in);
        in.x = pt.x; in.y = pt.y;
        n = pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 64, GMMP_USE_DISPLAY_POINTS);
        CHECK(n == 64 && out[0].x == pt.x && out[0].y == pt.y && out[0].dwExtraInfo == (ULONG_PTR)0xCAFEBABE);

        /* GMMP_USE_HIGH_RESOLUTION_POINTS returns normalized 0..65535 coords */
        n = pGMMP(sizeof(MOUSEMOVEPOINT), &in, out, 16, GMMP_USE_HIGH_RESOLUTION_POINTS);
        CHECK(n == 16 && out[0].x >= 0 && out[0].x <= 65535 && out[0].y >= 0 && out[0].y <= 65535 && out[0].dwExtraInfo == (ULONG_PTR)0xCAFEBABE);
        /* Chaining a query using returned high-res coordinates also matches */
        MOUSEMOVEPOINT hrin = out[0];
        hrin.time = 0;
        CHECK(pGMMP(sizeof(MOUSEMOVEPOINT), &hrin, out, 4, GMMP_USE_HIGH_RESOLUTION_POINTS) == 4);
    }

    /* 2. GetCurrentInputMessageSource */
    {
        SetLastError(0xdeadbeef);
        CHECK(!pGCIMS(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        T402_INPUT_MESSAGE_SOURCE src = { 99, 99 };
        CHECK(pGCIMS(&src) && src.deviceType == 0 && src.originId == 0);

        WNDCLASSW wc = { 0, t402_input_wndproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"T402InputSrcWnd" };
        RegisterClassW(&wc);
        HWND w = CreateWindowExW(0, L"T402InputSrcWnd", L"t402", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(w != NULL);
        SetActiveWindow(w);
        SetFocus(w);
        SetCapture(w);
        t402_gcims = pGCIMS;
        t402_move_cnt = t402_btn_cnt = t402_key_cnt = t402_posted_cnt = 0;
        memset(&t402_seen_move, 0, sizeof t402_seen_move);
        memset(&t402_seen_btn, 0, sizeof t402_seen_btn);
        memset(&t402_seen_key, 0, sizeof t402_seen_key);
        t402_seen_posted.deviceType = 99; t402_seen_posted.originId = 99;

        INPUT in[4];
        memset(in, 0, sizeof in);
        in[0].type = INPUT_MOUSE; in[0].mi.dwFlags = MOUSEEVENTF_MOVE; in[0].mi.dx = 3; in[0].mi.dy = 4;
        in[1].type = INPUT_MOUSE; in[1].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
        in[2].type = INPUT_MOUSE; in[2].mi.dwFlags = MOUSEEVENTF_LEFTUP;
        in[3].type = INPUT_KEYBOARD; in[3].ki.wVk = 'A';
        CHECK(SendInput(4, in, sizeof(INPUT)) == 4);
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        CHECK(t402_move_cnt >= 1 && t402_seen_move.deviceType == 0x02 /* IMDT_MOUSE */ && t402_seen_move.originId == 0x02 /* IMO_INJECTED */);
        CHECK(t402_btn_cnt == 1 && t402_seen_btn.deviceType == 0x02 && t402_seen_btn.originId == 0x02);
        CHECK(t402_key_cnt == 1 && t402_seen_key.deviceType == 0x01 /* IMDT_KEYBOARD */ && t402_seen_key.originId == 0x02 /* IMO_INJECTED */);

        /* H3: PostMessage interleaved BEFORE draining SendInput must NEVER steal SendInput's source */
        t402_move_cnt = t402_key_cnt = t402_posted_cnt = t402_posted_key_cnt = 0;
        t402_unicode_key_cnt = t402_browser_key_cnt = 0;
        t402_seen_posted.deviceType = 99; t402_seen_posted.originId = 99;
        t402_seen_posted_key.deviceType = 99; t402_seen_posted_key.originId = 99;
        memset(&t402_seen_move, 0, sizeof t402_seen_move);
        memset(&t402_seen_key, 0, sizeof t402_seen_key);
        memset(&t402_seen_unicode_key, 0, sizeof t402_seen_unicode_key);
        memset(&t402_seen_browser_key, 0, sizeof t402_seen_browser_key);

        INPUT in2[4];
        memset(in2, 0, sizeof in2);
        in2[0].type = INPUT_MOUSE; in2[0].mi.dwFlags = MOUSEEVENTF_MOVE; in2[0].mi.dx = 2; in2[0].mi.dy = 2;
        in2[1].type = INPUT_KEYBOARD; in2[1].ki.wVk = 'A';
        in2[2].type = INPUT_KEYBOARD; in2[2].ki.dwFlags = KEYEVENTF_UNICODE; in2[2].ki.wScan = L'Z';
        in2[3].type = INPUT_KEYBOARD; in2[3].ki.wVk = VK_BROWSER_BACK;
        CHECK(SendInput(4, in2, sizeof(INPUT)) == 4);
        PostMessageW(w, WM_MOUSEMOVE, 0x5555, 0);
        PostMessageW(w, WM_KEYDOWN, 'B', 1);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        CHECK(t402_posted_cnt == 1 && t402_seen_posted.deviceType == 0 && t402_seen_posted.originId == 0);
        CHECK(t402_posted_key_cnt == 1 && t402_seen_posted_key.deviceType == 0 && t402_seen_posted_key.originId == 0);
        CHECK(t402_move_cnt >= 1 && t402_seen_move.deviceType == 0x02 && t402_seen_move.originId == 0x02);
        CHECK(t402_key_cnt == 1 && t402_seen_key.deviceType == 0x01 && t402_seen_key.originId == 0x02);
        CHECK(t402_unicode_key_cnt == 1 && t402_seen_unicode_key.deviceType == 0x01 && t402_seen_unicode_key.originId == 0x02);
        CHECK(t402_browser_key_cnt == 1 && t402_seen_browser_key.deviceType == 0x01 && t402_seen_browser_key.originId == 0x02);

        /* H3: PM_NOREMOVE hit-test drop must not leak or shift subsequent mouse sources */
        ReleaseCapture();
        t402_ht_nowhere = 1;
        SetCursorPos(50, 50);
        INPUT dm = { 0 }; dm.type = INPUT_MOUSE; dm.mi.dwFlags = MOUSEEVENTF_MOVE; dm.mi.dx = 1; dm.mi.dy = 1;
        CHECK(SendInput(1, &dm, sizeof dm) == 1);
        PeekMessageW(&msg, w, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_NOREMOVE);
        t402_ht_nowhere = 0;
        SetCapture(w);
        t402_move_cnt = 0; memset(&t402_seen_move, 0, sizeof t402_seen_move);
        CHECK(SendInput(1, &dm, sizeof dm) == 1);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        CHECK(t402_move_cnt >= 1 && t402_seen_move.deviceType == 0x02 && t402_seen_move.originId == 0x02);

        /* Outside DispatchMessage, source is back to unavailable */
        src.deviceType = 99; src.originId = 99;
        CHECK(pGCIMS(&src) && src.deviceType == 0 && src.originId == 0);

        /* Release keys so global key state stays clean */
        INPUT ku[2];
        memset(ku, 0, sizeof ku);
        ku[0].type = INPUT_KEYBOARD; ku[0].ki.wVk = 'A'; ku[0].ki.dwFlags = KEYEVENTF_KEYUP;
        ku[1].type = INPUT_KEYBOARD; ku[1].ki.wVk = VK_BROWSER_BACK; ku[1].ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(2, ku, sizeof(INPUT));
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }

        ReleaseCapture();
        t402_gcims = NULL;

        /* 3. RegisterTouchHitTestingWindow (including L1 win32u NtUserRegisterTouchHitTestingWindow forward) */
        SetLastError(0xdeadbeef);
        CHECK(!pRTHTW(NULL, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(!pRTHTW(w, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pRTHTW(w, 0 /* TOUCH_HIT_TESTING_DEFAULT */));
        CHECK(pRTHTW(w, 1 /* TOUCH_HIT_TESTING_CLIENT */));
        CHECK(pRTHTW(w, 2 /* TOUCH_HIT_TESTING_NONE */));
        HMODULE w32u = LoadLibraryW(L"win32u.dll");
        if (w32u) {
            pRegisterTouchHitTestingWindow_t pNtRTHTW =
                (pRegisterTouchHitTestingWindow_t)(void *)GetProcAddress(w32u, "NtUserRegisterTouchHitTestingWindow");
            CHECK(pNtRTHTW && pNtRTHTW(w, 1));
            FreeLibrary(w32u);
        }
        DestroyWindow(w);
    }

    /* 4. EvaluateProximityToRect & 5. PackTouchHitTestingProximityEvaluation */
    {
        RECT box = { 100, 100, 200, 200 };
        T402_TOUCH_HIT_TESTING_INPUT ti = { 0 };
        T402_TOUCH_HIT_TESTING_PROXIMITY_EVALUATION ev = { 0 };

        SetLastError(0xdeadbeef);
        CHECK(!pEPTR(NULL, &ti, &ev) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!pEPTR(&box, NULL, &ev) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!pEPTR(&box, &ti, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        RECT inv = { 200, 100, 100, 200 };
        SetLastError(0xdeadbeef);
        CHECK(!pEPTR(&inv, &ti, &ev) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Inside rect -> score 0, unchanged point */
        ti.pointerId = 1;
        ti.point.x = 150; ti.point.y = 160;
        ti.boundingBox = (RECT){ 130, 140, 170, 180 };
        CHECK(pEPTR(&box, &ti, &ev) && ev.score == 0 && ev.adjustedPoint.x == 150 && ev.adjustedPoint.y == 160);
        CHECK(pPTHPE(&ti, &ev) == 0);

        /* Outside rect, overlapping touch box -> 0 < score < 4095, adjustedPoint clamped into rect */
        ti.point.x = 95; ti.point.y = 150;
        ti.boundingBox = (RECT){ 75, 130, 115, 170 };
        T402_TOUCH_HIT_TESTING_PROXIMITY_EVALUATION ev_near = { 0 }, ev_far = { 0 };
        CHECK(pEPTR(&box, &ti, &ev_near));
        CHECK(ev_near.score > 0 && ev_near.score < 4095 && ev_near.adjustedPoint.x == 100 && ev_near.adjustedPoint.y == 150);

        ti.point.x = 85; ti.point.y = 150;
        ti.boundingBox = (RECT){ 65, 130, 105, 170 };
        CHECK(pEPTR(&box, &ti, &ev_far));
        CHECK(ev_far.score > ev_near.score && ev_far.score < 4095 && ev_far.adjustedPoint.x == 100 && ev_far.adjustedPoint.y == 150);

        /* Disjoint touch box -> score == 4095 */
        ti.point.x = 20; ti.point.y = 20;
        ti.boundingBox = (RECT){ 10, 10, 30, 30 };
        CHECK(pEPTR(&box, &ti, &ev) && ev.score == 4095);

        /* H5: Large valid RECT coordinates whose span > INT32_MAX must not trigger signed overflow */
        {
            RECT big_ctl = { 1000000000, -1000000000, 2000000000, 1000000000 };
            T402_TOUCH_HIT_TESTING_INPUT big_ti = { 0 };
            T402_TOUCH_HIT_TESTING_PROXIMITY_EVALUATION big_ev = { 0 };
            big_ti.pointerId = 2;
            big_ti.point.x = 500000000; big_ti.point.y = 0;
            big_ti.boundingBox = (RECT){ -2000000000, -2000000000, 2000000000, 2000000000 };
            CHECK(pEPTR(&big_ctl, &big_ti, &big_ev));
            CHECK(big_ev.score > 0 && big_ev.score < 4095 && big_ev.adjustedPoint.x == 1000000000 && big_ev.adjustedPoint.y == 0);
        }

        /* PackTouchHitTestingProximityEvaluation: exact 12-bit score + signed 10-bit dx/dy + clamping */
        SetLastError(0xdeadbeef);
        CHECK(pPTHPE(NULL, &ev) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(pPTHPE(&ti, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

        ti.point.x = 100; ti.point.y = 200;
        ev.score = 0x123; ev.adjustedPoint.x = 115; ev.adjustedPoint.y = 190; /* dx = +15, dy = -10 */
        LRESULT pk = pPTHPE(&ti, &ev);
        DWORD pk32 = (DWORD)pk;
        CHECK((pk32 & 0xFFFu) == 0x123u);
        int dx = (int)((pk32 >> 12) & 0x3FFu); if (dx >= 512) dx -= 1024;
        int dy = (int)((pk32 >> 22) & 0x3FFu); if (dy >= 512) dy -= 1024;
        CHECK(dx == 15 && dy == -10);

        /* Out-of-range deltas & score clamp to [-512, 511] and 4095 */
        ev.score = 9999; ev.adjustedPoint.x = 100 + 2000; ev.adjustedPoint.y = 200 - 2000;
        pk32 = (DWORD)pPTHPE(&ti, &ev);
        CHECK((pk32 & 0xFFFu) == 0xFFFu);
        dx = (int)((pk32 >> 12) & 0x3FFu); if (dx >= 512) dx -= 1024;
        dy = (int)((pk32 >> 22) & 0x3FFu); if (dy >= 512) dy -= 1024;
        CHECK(dx == 511 && dy == -512);
    }
}

/* ---- Topic 422: Real DDEML engine + P1-8 / P1-1 stub burn-down ---- */
static DWORD dde422_srv_inst, dde422_cli_inst;
static HSZ dde422_hsz_svc, dde422_hsz_topic, dde422_hsz_item, dde422_hsz_appowned;
static HDDEDATA dde422_appowned_data;
static int dde422_connect_cnt, dde422_confirm_cnt, dde422_disconnect_cnt;
static int dde422_register_cnt, dde422_unregister_cnt;
static int dde422_advreq_cnt, dde422_advdata_cnt, dde422_advstop_cnt;
static char dde422_poked[64], dde422_executed[64], dde422_adv_got[64];
static HCONVLIST dde422_kill_list_on_connect;

static HDDEDATA CALLBACK dde422_server_cb(UINT wType, UINT wFmt, HCONV hConv, HSZ hsz1, HSZ hsz2,
                                          HDDEDATA hData, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)hConv; (void)dwData1; (void)dwData2;
    switch (wType) {
    case XTYP_CONNECT:
        if (dde422_kill_list_on_connect) {
            HCONVLIST kl = dde422_kill_list_on_connect;
            dde422_kill_list_on_connect = NULL;
            DdeDisconnectList(kl);
            return (HDDEDATA)TRUE;
        }
        if (DdeCmpStringHandles(hsz2, dde422_hsz_svc) == 0 && DdeCmpStringHandles(hsz1, dde422_hsz_topic) == 0) {
            dde422_connect_cnt++;
            return (HDDEDATA)TRUE;
        }
        return (HDDEDATA)FALSE;
    case XTYP_CONNECT_CONFIRM:
        dde422_confirm_cnt++;
        return NULL;
    case XTYP_DISCONNECT:
        dde422_disconnect_cnt++;
        return NULL;
    case XTYP_REQUEST:
        if (wFmt == CF_TEXT && DdeCmpStringHandles(hsz2, dde422_hsz_item) == 0) {
            HDDEDATA d = DdeCreateDataHandle(dde422_srv_inst, (LPBYTE)"HELLO-", 6, 0, hsz2, CF_TEXT, 0);
            if (d) d = DdeAddData(d, (LPBYTE)"DDEML", 6, 6);
            return d;
        }
        if (wFmt == CF_TEXT && DdeCmpStringHandles(hsz2, dde422_hsz_appowned) == 0) {
            return dde422_appowned_data;
        }
        return NULL;
    case XTYP_POKE:
        if (hData) {
            memset(dde422_poked, 0, sizeof dde422_poked);
            DdeGetData(hData, (LPBYTE)dde422_poked, sizeof(dde422_poked) - 1, 0);
            return (HDDEDATA)DDE_FACK;
        }
        return (HDDEDATA)DDE_FNOTPROCESSED;
    case XTYP_EXECUTE:
        if (hData) {
            memset(dde422_executed, 0, sizeof dde422_executed);
            DdeGetData(hData, (LPBYTE)dde422_executed, sizeof(dde422_executed) - 1, 0);
            return (HDDEDATA)DDE_FACK;
        }
        return (HDDEDATA)DDE_FNOTPROCESSED;
    case XTYP_ADVSTART:
        if (wFmt == CF_TEXT && DdeCmpStringHandles(hsz2, dde422_hsz_item) == 0) return (HDDEDATA)TRUE;
        return (HDDEDATA)FALSE;
    case XTYP_ADVREQ:
        dde422_advreq_cnt++;
        return DdeCreateDataHandle(dde422_srv_inst, (LPBYTE)"ADV-UPDATE", 11, 0, hsz2, CF_TEXT, 0);
    case XTYP_ADVSTOP:
        dde422_advstop_cnt++;
        return NULL;
    default:
        return NULL;
    }
}

static int dde422_xact_cnt;
static HDDEDATA dde422_xact_data;
static ULONG_PTR dde422_xact_id, dde422_xact_flags;
static DWORD dde422_h2_c1_inst, dde422_h2_c2_inst;
static int dde422_h2_c2_unreg_cnt, dde422_h2_c2_reg_cnt;
static int dde422_h2_disable_on_disc, dde422_h2_uninit_on_reg;

static HDDEDATA CALLBACK dde422_h2_c1_cb(UINT wType, UINT wFmt, HCONV hConv, HSZ hsz1, HSZ hsz2,
                                         HDDEDATA hData, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)wFmt; (void)hConv; (void)hsz1; (void)hsz2; (void)hData; (void)dwData1; (void)dwData2;
    if (wType == XTYP_DISCONNECT && dde422_h2_disable_on_disc && dde422_h2_c2_inst) {
        DdeEnableCallback(dde422_h2_c2_inst, NULL, EC_DISABLE);
    }
    if (wType == XTYP_REGISTER && dde422_h2_uninit_on_reg && dde422_h2_c2_inst) {
        DdeUninitialize(dde422_h2_c2_inst);
        dde422_h2_c2_inst = 0;
    }
    return NULL;
}

static HDDEDATA CALLBACK dde422_h2_c2_cb(UINT wType, UINT wFmt, HCONV hConv, HSZ hsz1, HSZ hsz2,
                                         HDDEDATA hData, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)wFmt; (void)hConv; (void)hsz1; (void)hsz2; (void)hData; (void)dwData1; (void)dwData2;
    if (wType == XTYP_UNREGISTER) dde422_h2_c2_unreg_cnt++;
    if (wType == XTYP_REGISTER) dde422_h2_c2_reg_cnt++;
    return NULL;
}

static HDDEDATA CALLBACK dde422_client_cb(UINT wType, UINT wFmt, HCONV hConv, HSZ hsz1, HSZ hsz2,
                                          HDDEDATA hData, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)wFmt; (void)hConv; (void)hsz1; (void)hsz2;
    switch (wType) {
    case XTYP_REGISTER:
        dde422_register_cnt++;
        return NULL;
    case XTYP_UNREGISTER:
        dde422_unregister_cnt++;
        return NULL;
    case XTYP_XACT_COMPLETE:
        dde422_xact_cnt++;
        dde422_xact_data = hData;
        dde422_xact_id = dwData1;
        dde422_xact_flags = dwData2;
        return NULL;
    case XTYP_ADVDATA:
        dde422_advdata_cnt++;
        if (hData) {
            memset(dde422_adv_got, 0, sizeof dde422_adv_got);
            DdeGetData(hData, (LPBYTE)dde422_adv_got, sizeof(dde422_adv_got) - 1, 0);
        }
        return (HDDEDATA)DDE_FACK;
    default:
        return NULL;
    }
}

static volatile LONG bi422_unblock_ok, bi422_unblock_err;
static volatile LONG bi422_reblock_ok, bi422_reblock_err;
static DWORD WINAPI bi422_other_thread(void *p)
{
    (void)p;
    SetLastError(0);
    bi422_unblock_ok = BlockInput(FALSE) ? 1 : 0;
    bi422_unblock_err = (LONG)GetLastError();
    SetLastError(0);
    bi422_reblock_ok = BlockInput(TRUE) ? 1 : 0;
    bi422_reblock_err = (LONG)GetLastError();
    return 0;
}

static volatile LONG bi422_exit_blocked;
static DWORD WINAPI bi422_block_and_exit_thread(void *p)
{
    (void)p;
    bi422_exit_blocked = BlockInput(TRUE) ? 1 : 0;
    /* Intentionally exit while still holding BlockInput(TRUE) */
    return 0;
}

static HWND mdi422_active_child;
static int mdi422_sysclose_cnt, mdi422_next_cnt, mdi422_prev_cnt;
static LRESULT CALLBACK mdi422_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_MDIGETACTIVE) return (LRESULT)mdi422_active_child;
    if (m == WM_SYSCOMMAND && w == SC_CLOSE) { mdi422_sysclose_cnt++; return 0; }
    if (m == WM_MDINEXT) { if (l) mdi422_prev_cnt++; else mdi422_next_cnt++; return 0; }
    return DefWindowProcW(h, m, w, l);
}

static void test_topic_422_dde_and_stubs(void)
{
    /* 1. DDEML ABI & full round-trip */
    CHECK(sizeof(CONVCONTEXT) == 36);
    CHECK(sizeof(CONVINFO) == (sizeof(void *) == 8 ? 144 : 96));
    CHECK(sizeof(HSZPAIR) == (sizeof(void *) == 8 ? 16 : 8));

    CHECK(DdeInitializeW(NULL, dde422_server_cb, APPCLASS_STANDARD, 0) == DMLERR_INVALIDPARAMETER);
    {
        DWORD bad_inst = 0;
        CHECK(DdeInitializeW(&bad_inst, dde422_server_cb, APPCLASS_STANDARD, 1) == DMLERR_INVALIDPARAMETER);
    }

    dde422_srv_inst = 0;
    dde422_cli_inst = 0;
    CHECK(DdeInitializeW(&dde422_srv_inst, dde422_server_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR && dde422_srv_inst != 0);
    CHECK(DdeInitializeW(&dde422_cli_inst, dde422_client_cb, APPCLASS_STANDARD | APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR &&
          dde422_cli_inst != 0 && dde422_cli_inst != dde422_srv_inst);

    /* String handles: W & A, case-insensitive compare, keep/free, empty -> NULL */
    CHECK(DdeCreateStringHandleW(dde422_srv_inst, L"", CP_WINUNICODE) == NULL);
    dde422_hsz_svc = DdeCreateStringHandleW(dde422_srv_inst, L"TitaniaSvc422", CP_WINUNICODE);
    HSZ hsz_svc_lower = DdeCreateStringHandleA(dde422_cli_inst, "titaniasvc422", CP_WINANSI);
    dde422_hsz_topic = DdeCreateStringHandleW(dde422_srv_inst, L"MainTopic", CP_WINUNICODE);
    dde422_hsz_item = DdeCreateStringHandleW(dde422_srv_inst, L"ItemOne", CP_WINUNICODE);
    dde422_hsz_appowned = DdeCreateStringHandleW(dde422_srv_inst, L"AppOwnedItem", CP_WINUNICODE);
    CHECK(dde422_hsz_svc && hsz_svc_lower && dde422_hsz_topic && dde422_hsz_item && dde422_hsz_appowned);
    CHECK(DdeCmpStringHandles(dde422_hsz_svc, hsz_svc_lower) == 0);
    CHECK(DdeCmpStringHandles(dde422_hsz_item, dde422_hsz_topic) < 0);
    CHECK(DdeCmpStringHandles(dde422_hsz_topic, dde422_hsz_item) > 0);
    CHECK(DdeKeepStringHandle(dde422_cli_inst, hsz_svc_lower));
    CHECK(DdeFreeStringHandle(dde422_cli_inst, hsz_svc_lower));

    WCHAR qbuf_w[64] = { 0 };
    char qbuf_a[64] = { 0 };
    CHECK(DdeQueryStringW(dde422_srv_inst, dde422_hsz_svc, NULL, 0, CP_WINUNICODE) == 13);
    CHECK(DdeQueryStringW(dde422_srv_inst, dde422_hsz_svc, qbuf_w, 64, CP_WINUNICODE) == 13 && wcscmp(qbuf_w, L"TitaniaSvc422") == 0);
    CHECK(DdeQueryStringA(dde422_cli_inst, hsz_svc_lower, NULL, 0, CP_WINANSI) == 13);
    CHECK(DdeQueryStringA(dde422_cli_inst, hsz_svc_lower, qbuf_a, 64, CP_WINANSI) == 13 && strcmp(qbuf_a, "TitaniaSvc422") == 0);

    /* Service registration -> XTYP_REGISTER delivered to client */
    dde422_register_cnt = dde422_unregister_cnt = 0;
    CHECK(DdeNameService(dde422_srv_inst, dde422_hsz_svc, NULL, DNS_REGISTER) != NULL);
    CHECK(dde422_register_cnt == 1);

    /* App-owned data handle for reuse test */
    dde422_appowned_data = DdeCreateDataHandle(dde422_srv_inst, (LPBYTE)"PERSIST422", 11, 0, dde422_hsz_appowned, CF_TEXT, HDATA_APPOWNED);
    CHECK(dde422_appowned_data != NULL);

    /* Connect -> XTYP_CONNECT + XTYP_CONNECT_CONFIRM */
    dde422_connect_cnt = dde422_confirm_cnt = dde422_disconnect_cnt = 0;
    HCONV hConv = DdeConnect(dde422_cli_inst, hsz_svc_lower, dde422_hsz_topic, NULL);
    CHECK(hConv != NULL && dde422_connect_cnt == 1 && dde422_confirm_cnt == 1);

    /* DdeSetUserHandle + DdeQueryConvInfo */
    CHECK(DdeSetUserHandle(hConv, QID_SYNC, (DWORD_PTR)0x422CAFEu));
    CONVINFO ci;
    memset(&ci, 0, sizeof ci);
    ci.cb = sizeof ci;
    CHECK(DdeQueryConvInfo(hConv, QID_SYNC, &ci) == sizeof ci);
    CHECK(ci.hUser == (DWORD_PTR)0x422CAFEu);
    CHECK((ci.wStatus & (ST_CONNECTED | ST_CLIENT | ST_ISLOCAL)) == (ST_CONNECTED | ST_CLIENT | ST_ISLOCAL));
    CHECK(ci.wConvst == XST_CONNECTED);
    CHECK(ci.hConvPartner != NULL);
    CHECK(DdeCmpStringHandles(ci.hszServiceReq, dde422_hsz_svc) == 0);
    CHECK(DdeCmpStringHandles(ci.hszTopic, dde422_hsz_topic) == 0);

    /* XTYP_REQUEST with DdeAccessData/DdeUnaccessData + DdeGetData offset */
    DWORD xres = 0;
    HDDEDATA hReq = DdeClientTransaction(NULL, 0, hConv, dde422_hsz_item, CF_TEXT, XTYP_REQUEST, 5000, &xres);
    CHECK(hReq != NULL && (xres & DDE_FACK));
    if (hReq) {
        DWORD dsz = 0;
        LPBYTE ptr = DdeAccessData(hReq, &dsz);
        CHECK(ptr != NULL && dsz == 12 && memcmp(ptr, "HELLO-DDEML", 12) == 0);
        CHECK(DdeUnaccessData(hReq));
        char sub[16] = { 0 };
        CHECK(DdeGetData(hReq, (LPBYTE)sub, 6, 6) == 6 && strcmp(sub, "DDEML") == 0);
        CHECK(DdeFreeDataHandle(hReq));
    }

    /* XTYP_REQUEST returning HDATA_APPOWNED: client free does not destroy server handle */
    HDDEDATA hOwn1 = DdeClientTransaction(NULL, 0, hConv, dde422_hsz_appowned, CF_TEXT, XTYP_REQUEST, 5000, &xres);
    CHECK(hOwn1 != NULL);
    if (hOwn1) {
        char buf[16] = { 0 };
        CHECK(DdeGetData(hOwn1, (LPBYTE)buf, sizeof buf, 0) == 11 && strcmp(buf, "PERSIST422") == 0);
        CHECK(DdeFreeDataHandle(hOwn1));
    }
    {
        char verify_srv[16] = { 0 };
        CHECK(DdeGetData(dde422_appowned_data, (LPBYTE)verify_srv, sizeof verify_srv, 0) == 11 && strcmp(verify_srv, "PERSIST422") == 0);
    }

    /* XTYP_POKE */
    xres = 0;
    CHECK(DdeClientTransaction((LPBYTE)"POKE-422", 9, hConv, dde422_hsz_item, CF_TEXT, XTYP_POKE, 5000, &xres) != NULL);
    CHECK((xres & DDE_FACK) && strcmp(dde422_poked, "POKE-422") == 0);

    /* XTYP_EXECUTE */
    xres = 0;
    CHECK(DdeClientTransaction((LPBYTE)"[Open(\"test\")]", 15, hConv, NULL, 0, XTYP_EXECUTE, 5000, &xres) != NULL);
    CHECK((xres & DDE_FACK) && strcmp(dde422_executed, "[Open(\"test\")]") == 0);

    /* XTYP_ADVSTART -> DdePostAdvise -> XTYP_ADVSTOP */
    dde422_advreq_cnt = dde422_advdata_cnt = dde422_advstop_cnt = 0;
    CHECK(DdeClientTransaction(NULL, 0, hConv, dde422_hsz_item, CF_TEXT, XTYP_ADVSTART, 5000, &xres) != NULL);
    CHECK(DdePostAdvise(dde422_srv_inst, dde422_hsz_topic, dde422_hsz_item));
    CHECK(dde422_advreq_cnt == 1 && dde422_advdata_cnt == 1 && strcmp(dde422_adv_got, "ADV-UPDATE") == 0);
    CHECK(DdeClientTransaction(NULL, 0, hConv, dde422_hsz_item, CF_TEXT, XTYP_ADVSTOP, 5000, &xres) != NULL);
    CHECK(dde422_advstop_cnt == 1);

    /* H1 regression: TIMEOUT_ASYNC XTYP_XACT_COMPLETE receives (HDDEDATA)TRUE for POKE/EXECUTE/ADVSTART/ADVSTOP */
    {
        DWORD txid = 0;
        dde422_xact_cnt = 0; dde422_xact_data = NULL; dde422_xact_id = 0; dde422_xact_flags = 0;
        CHECK(DdeClientTransaction((LPBYTE)"ASYNC-POKE", 11, hConv, dde422_hsz_item, CF_TEXT, XTYP_POKE, TIMEOUT_ASYNC, &txid) != NULL);
        CHECK(dde422_xact_cnt == 1 && dde422_xact_data == (HDDEDATA)TRUE && dde422_xact_id == txid && (dde422_xact_flags & DDE_FACK));
        CHECK(strcmp(dde422_poked, "ASYNC-POKE") == 0);

        txid = 0; dde422_xact_cnt = 0; dde422_xact_data = NULL;
        CHECK(DdeClientTransaction((LPBYTE)"[AsyncExec]", 12, hConv, NULL, 0, XTYP_EXECUTE, TIMEOUT_ASYNC, &txid) != NULL);
        CHECK(dde422_xact_cnt == 1 && dde422_xact_data == (HDDEDATA)TRUE && dde422_xact_id == txid && (dde422_xact_flags & DDE_FACK));

        txid = 0; dde422_xact_cnt = 0; dde422_xact_data = NULL;
        CHECK(DdeClientTransaction(NULL, 0, hConv, dde422_hsz_item, CF_TEXT, XTYP_ADVSTART, TIMEOUT_ASYNC, &txid) != NULL);
        CHECK(dde422_xact_cnt == 1 && dde422_xact_data == (HDDEDATA)TRUE && dde422_xact_id == txid && (dde422_xact_flags & DDE_FACK));

        txid = 0; dde422_xact_cnt = 0; dde422_xact_data = NULL;
        CHECK(DdeClientTransaction(NULL, 0, hConv, dde422_hsz_item, CF_TEXT, XTYP_ADVSTOP, TIMEOUT_ASYNC, &txid) != NULL);
        CHECK(dde422_xact_cnt == 1 && dde422_xact_data == (HDDEDATA)TRUE && dde422_xact_id == txid && (dde422_xact_flags & DDE_FACK));
    }

    /* M2 regression: EC_ENABLEONE must NOT be consumed when DdeClientTransaction fails on invalid HDDEDATA */
    {
        void *bad_dde = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_dde != NULL);
        if (bad_dde) {
            CHECK(DdeEnableCallback(dde422_srv_inst, NULL, EC_ENABLEONE));
            xres = 0;
            CHECK(DdeClientTransaction((LPBYTE)bad_dde, 0xFFFFFFFFu, hConv, dde422_hsz_item, CF_TEXT, XTYP_POKE, 5000, &xres) == NULL);
            CHECK(DdeGetLastError(dde422_cli_inst) == DMLERR_INVALIDPARAMETER);
            VirtualFree(bad_dde, 0, MEM_RELEASE);
        }
        /* One-shot allowance must still be intact for the valid POKE right after */
        xres = 0;
        CHECK(DdeClientTransaction((LPBYTE)"ONE-SHOT", 9, hConv, dde422_hsz_item, CF_TEXT, XTYP_POKE, 5000, &xres) != NULL);
        CHECK((xres & DDE_FACK) && strcmp(dde422_poked, "ONE-SHOT") == 0);
        /* Now that EC_ENABLEONE was actually consumed, a second POKE must fail with DMLERR_BUSY */
        CHECK(DdeClientTransaction((LPBYTE)"BLOCKED", 8, hConv, dde422_hsz_item, CF_TEXT, XTYP_POKE, 5000, &xres) == NULL);
        CHECK(DdeGetLastError(dde422_cli_inst) == DMLERR_BUSY);
        CHECK(DdeEnableCallback(dde422_srv_inst, NULL, EC_ENABLEALL));
    }

    /* DdeConnectList / DdeQueryNextServer / DdeDisconnectList + M1 regressions (dedup & reentrant DdeDisconnectList) */
    HCONVLIST hList = DdeConnectList(dde422_cli_inst, hsz_svc_lower, dde422_hsz_topic, NULL, NULL);
    CHECK(hList != NULL);
    if (hList) {
        HCONV c1 = DdeQueryNextServer(hList, NULL);
        CHECK(c1 != NULL && DdeQueryNextServer(hList, c1) == NULL);
        /* Passing non-NULL hList again preserves c1 without duplicating it */
        HCONVLIST hList2 = DdeConnectList(dde422_cli_inst, hsz_svc_lower, dde422_hsz_topic, hList, NULL);
        CHECK(hList2 == hList);
        HCONV c1_again = DdeQueryNextServer(hList, NULL);
        CHECK(c1_again == c1 && DdeQueryNextServer(hList, c1_again) == NULL);
        /* Reentrant DdeDisconnectList inside XTYP_CONNECT must not leak or return dangling list */
        CHECK(DdeDisconnect(c1));
        dde422_kill_list_on_connect = hList;
        CHECK(DdeConnectList(dde422_cli_inst, hsz_svc_lower, dde422_hsz_topic, hList, NULL) == NULL);
        CHECK(dde422_kill_list_on_connect == NULL);
    }

    /* DdeEnableCallback / DdeImpersonateClient / DdeAbandonTransaction */
    CHECK(DdeEnableCallback(dde422_cli_inst, hConv, EC_DISABLE));
    CHECK(!DdeEnableCallback(dde422_cli_inst, hConv, EC_QUERYWAITING));
    CHECK(DdeEnableCallback(dde422_cli_inst, hConv, EC_ENABLEALL));
    CHECK(DdeImpersonateClient(hConv));
    RevertToSelf();
    CHECK(DdeAbandonTransaction(dde422_cli_inst, hConv, 0));

    /* DdeDisconnect + DdeNameService(DNS_UNREGISTER) + DdeUninitialize */
    CHECK(DdeDisconnect(hConv));
    CHECK(dde422_disconnect_cnt >= 1);
    CHECK(DdeFreeDataHandle(dde422_appowned_data));
    CHECK(DdeNameService(dde422_srv_inst, dde422_hsz_svc, NULL, DNS_UNREGISTER) != NULL);
    CHECK(dde422_unregister_cnt == 1);
    CHECK(DdeFreeStringHandle(dde422_cli_inst, hsz_svc_lower));
    CHECK(DdeFreeStringHandle(dde422_srv_inst, dde422_hsz_svc));
    CHECK(DdeFreeStringHandle(dde422_srv_inst, dde422_hsz_topic));
    CHECK(DdeFreeStringHandle(dde422_srv_inst, dde422_hsz_item));
    CHECK(DdeFreeStringHandle(dde422_srv_inst, dde422_hsz_appowned));
    CHECK(DdeUninitialize(dde422_cli_inst));
    CHECK(DdeUninitialize(dde422_srv_inst));

    /* H2 regression: reentrant DdeEnableCallback(EC_DISABLE) during XTYP_DISCONNECT & DdeUninitialize during XTYP_REGISTER */
    {
        DWORD s_inst = 0;
        dde422_h2_c1_inst = 0; dde422_h2_c2_inst = 0;
        dde422_h2_c2_unreg_cnt = 0; dde422_h2_c2_reg_cnt = 0;
        dde422_h2_disable_on_disc = 1; dde422_h2_uninit_on_reg = 0;
        CHECK(DdeInitializeW(&s_inst, dde422_server_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR);
        CHECK(DdeInitializeW(&dde422_h2_c1_inst, dde422_h2_c1_cb, APPCLASS_STANDARD | APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR);
        CHECK(DdeInitializeW(&dde422_h2_c2_inst, dde422_h2_c2_cb, APPCLASS_STANDARD | APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR);
        dde422_hsz_svc = DdeCreateStringHandleW(s_inst, L"H2Svc422", CP_WINUNICODE);
        dde422_hsz_topic = DdeCreateStringHandleW(s_inst, L"H2Topic", CP_WINUNICODE);
        CHECK(DdeNameService(s_inst, dde422_hsz_svc, NULL, DNS_REGISTER) != NULL);
        HCONV hc = DdeConnect(dde422_h2_c1_inst, dde422_hsz_svc, dde422_hsz_topic, NULL);
        CHECK(hc != NULL);
        /* Uninitializing s_inst fires XTYP_DISCONNECT on c1, which disables c2 -> c2 must NOT get XTYP_UNREGISTER */
        CHECK(DdeUninitialize(s_inst));
        CHECK(dde422_h2_c2_unreg_cnt == 0);
        CHECK(DdeUninitialize(dde422_h2_c1_inst));
        CHECK(DdeUninitialize(dde422_h2_c2_inst));

        /* Second half of H2: reentrant DdeUninitialize of another instance during XTYP_REGISTER */
        s_inst = 0; dde422_h2_c1_inst = 0; dde422_h2_c2_inst = 0;
        dde422_h2_c2_reg_cnt = 0; dde422_h2_disable_on_disc = 0; dde422_h2_uninit_on_reg = 1;
        CHECK(DdeInitializeW(&s_inst, dde422_server_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR);
        CHECK(DdeInitializeW(&dde422_h2_c1_inst, dde422_h2_c1_cb, APPCLASS_STANDARD | APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR);
        CHECK(DdeInitializeW(&dde422_h2_c2_inst, dde422_h2_c2_cb, APPCLASS_STANDARD | APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR);
        HSZ svc2 = DdeCreateStringHandleW(s_inst, L"H2SvcReg422", CP_WINUNICODE);
        CHECK(DdeNameService(s_inst, svc2, NULL, DNS_REGISTER) != NULL);
        /* c1 has lower id than c2 so c1 always runs first and uninitializes c2 -> c2 must NOT get XTYP_REGISTER */
        CHECK(dde422_h2_c2_inst == 0 && dde422_h2_c2_reg_cnt == 0);
        if (dde422_h2_c2_inst) CHECK(DdeUninitialize(dde422_h2_c2_inst));
        CHECK(DdeUninitialize(dde422_h2_c1_inst));
        CHECK(DdeUninitialize(s_inst));
        dde422_h2_uninit_on_reg = 0;
    }

    /* 2. SwapMouseButton + GetSystemMetrics(SM_SWAPBUTTON) */
    {
        BOOL orig = SwapMouseButton(TRUE);
        CHECK(GetSystemMetrics(SM_SWAPBUTTON) == 1);
        CHECK(SwapMouseButton(TRUE) == TRUE);
        CHECK(SwapMouseButton(FALSE) == TRUE);
        CHECK(GetSystemMetrics(SM_SWAPBUTTON) == 0);
        SwapMouseButton(orig);
    }

    /* 3. BlockInput */
    {
        CHECK(BlockInput(FALSE) == TRUE);
        CHECK(BlockInput(TRUE) == TRUE);
        CHECK(BlockInput(TRUE) == FALSE);
        HANDLE th = CreateThread(NULL, 0, bi422_other_thread, NULL, 0, NULL);
        CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        if (th) CloseHandle(th);
        CHECK(bi422_unblock_ok == 0 && bi422_unblock_err == ERROR_ACCESS_DENIED);
        CHECK(bi422_reblock_ok == 0 && bi422_reblock_err == ERROR_ACCESS_DENIED);
        CHECK(BlockInput(FALSE) == TRUE);
        CHECK(BlockInput(FALSE) == TRUE);

        /* M3 regression: exiting thread holding BlockInput(TRUE) releases block via tt_user_thread_exit */
        bi422_exit_blocked = 0;
        HANDLE th2 = CreateThread(NULL, 0, bi422_block_and_exit_thread, NULL, 0, NULL);
        CHECK(th2 != NULL && WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0);
        if (th2) CloseHandle(th2);
        CHECK(bi422_exit_blocked == 1);
        CHECK(BlockInput(TRUE) == TRUE);
        CHECK(BlockInput(FALSE) == TRUE);
    }

    /* 4. IsWindowArranged */
    {
        BOOL (WINAPI *pIsArranged)(HWND) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "IsWindowArranged");
        CHECK(pIsArranged != NULL);
        if (pIsArranged) {
            SetLastError(0);
            CHECK(!pIsArranged((HWND)(ULONG_PTR)0xDEAD422u) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
            HWND w = CreateWindowExW(0, L"STATIC", L"arr", WS_OVERLAPPEDWINDOW, 10, 10, 120, 80, NULL, NULL, NULL, NULL);
            CHECK(w != NULL && !pIsArranged(w));
            if (w) DestroyWindow(w);
        }
    }

    /* 5. TranslateMDISysAccel */
    {
        WNDCLASSW wc = { 0 };
        wc.lpfnWndProc = mdi422_proc;
        wc.lpszClassName = L"TTMdi422Client";
        RegisterClassW(&wc);
        HWND mc = CreateWindowExW(0, L"TTMdi422Client", L"mdi", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        HWND mc_child = CreateWindowExW(0, L"TTMdi422Client", L"child", WS_CHILD, 0, 0, 50, 50, mc, NULL, NULL, NULL);
        CHECK(mc != NULL && mc_child != NULL);

        MSG m = { 0 };
        SetLastError(0);
        CHECK(!TranslateMDISysAccel((HWND)(ULONG_PTR)0xDEAD422u, &m) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0);
        CHECK(!TranslateMDISysAccel(mc, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* only a real MDICLIENT translates (Windows); the keys themselves: wave_1084_user32_mdi_menu */
        INPUT k = { 0 };
        k.type = INPUT_KEYBOARD; k.ki.wVk = VK_CONTROL;
        SendInput(1, &k, sizeof k);
        mdi422_active_child = mc_child;
        mdi422_sysclose_cnt = mdi422_next_cnt = mdi422_prev_cnt = 0;
        m.hwnd = mc; m.message = WM_KEYDOWN; m.wParam = VK_F4;
        CHECK(!TranslateMDISysAccel(mc, &m) && mdi422_sysclose_cnt == 0);
        m.wParam = VK_F6;
        CHECK(!TranslateMDISysAccel(mc, &m) && mdi422_next_cnt == 0);
        k.ki.dwFlags = KEYEVENTF_KEYUP; SendInput(1, &k, sizeof k);
        DestroyWindow(mc_child);
        DestroyWindow(mc);
    }

    /* 6. AttachConsole / AllocConsole / FreeConsole */
    {
        CHECK(FreeConsole());
        SetLastError(0);
        CHECK(!AttachConsole(0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!AttachConsole(0x7FFFFF00u) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!AttachConsole(GetCurrentProcessId()) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(AllocConsole());
        SetLastError(0);
        CHECK(!AttachConsole(ATTACH_PARENT_PROCESS) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(FreeConsole());
    }

    /* 7. RegisterGPNotification / UnregisterGPNotification */
    {
        HMODULE ue = LoadLibraryW(L"userenv.dll");
        BOOL (WINAPI *pRegGP)(HANDLE, BOOL) = ue ? (void *)GetProcAddress(ue, "RegisterGPNotification") : NULL;
        BOOL (WINAPI *pUnregGP)(HANDLE) = ue ? (void *)GetProcAddress(ue, "UnregisterGPNotification") : NULL;
        CHECK(pRegGP != NULL && pUnregGP != NULL);
        if (pRegGP && pUnregGP) {
            SetLastError(0);
            CHECK(!pRegGP((HANDLE)(ULONG_PTR)0xDEAD422u, FALSE) && GetLastError() == ERROR_INVALID_HANDLE);
            HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
            SetLastError(0);
            CHECK(!pRegGP(mx, FALSE) && GetLastError() == ERROR_INVALID_HANDLE);
            CloseHandle(mx);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL && pRegGP(ev, FALSE));
            CHECK(pUnregGP(ev));
            SetLastError(0);
            CHECK(!pUnregGP(ev) && GetLastError() == ERROR_FILE_NOT_FOUND);
            CloseHandle(ev);
        }
    }

    /* 8. LogonUserW / LogonUserA */
    {
        HANDLE tok = (HANDLE)(ULONG_PTR)0x1;
        WCHAR uname[128] = { 0 };
        DWORD ulen = 128;
        CHECK(GetUserNameW(uname, &ulen) && uname[0]);
        SetLastError(0);
        CHECK(!LogonUserW(uname, L".", L"", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!LogonUserW(L"NoSuchTitaniaUser422", L".", L"secret", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok) &&
              GetLastError() == ERROR_LOGON_FAILURE && tok == NULL);
        CHECK(LogonUserW(uname, L".", L"pw", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok) && tok != NULL);
        if (tok) {
            TOKEN_TYPE tt = 0; DWORD rlen = 0;
            CHECK(GetTokenInformation(tok, TokenType, &tt, sizeof tt, &rlen) && tt == TokenPrimary);
            CloseHandle(tok);
        }
        tok = NULL;
        CHECK(LogonUserW(uname, L".", L"pw", LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &tok) && tok != NULL);
        if (tok) {
            TOKEN_TYPE tt = 0; DWORD rlen = 0;
            CHECK(GetTokenInformation(tok, TokenType, &tt, sizeof tt, &rlen) && tt == TokenImpersonation);
            CloseHandle(tok);
        }
        char uname_a[128] = { 0 };
        DWORD ulen_a = 128;
        CHECK(GetUserNameA(uname_a, &ulen_a) && uname_a[0]);
        tok = NULL;
        CHECK(LogonUserA(uname_a, ".", "pw422", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok) && tok != NULL);
        if (tok) CloseHandle(tok);
    }

    /* 9. SHAddToRecentDocs */
    {
        WCHAR recent_dir[MAX_PATH] = { 0 };
        CHECK(SHGetFolderPathW(NULL, CSIDL_RECENT | CSIDL_FLAG_CREATE, NULL, 0, recent_dir) == S_OK && recent_dir[0]);
        SHAddToRecentDocs(0, NULL); /* clear first */
        SHAddToRecentDocs(SHARD_PATHW, L"C:\\temp\\doc422_w.txt");
        SHAddToRecentDocs(SHARD_PATHA, "C:\\temp\\doc422_a.txt");
        WCHAR lnk_w[MAX_PATH], lnk_a[MAX_PATH];
        _snwprintf(lnk_w, MAX_PATH, L"%ls\\doc422_w.txt.lnk", recent_dir);
        _snwprintf(lnk_a, MAX_PATH, L"%ls\\doc422_a.txt.lnk", recent_dir);
        CHECK(GetFileAttributesW(lnk_w) != INVALID_FILE_ATTRIBUTES);
        CHECK(GetFileAttributesW(lnk_a) != INVALID_FILE_ATTRIBUTES);
        SHAddToRecentDocs(0, NULL); /* clear all */
        CHECK(GetFileAttributesW(lnk_w) == INVALID_FILE_ATTRIBUTES);
        CHECK(GetFileAttributesW(lnk_a) == INVALID_FILE_ATTRIBUTES);
    }

    /* 10. SHAutoComplete */
    {
        CHECK(SHAutoComplete(NULL, SHACF_DEFAULT) == E_INVALIDARG);
        CHECK(SHAutoComplete((HWND)(ULONG_PTR)0xDEAD422u, SHACF_DEFAULT) == E_INVALIDARG);
        HWND ed = CreateWindowExW(0, L"EDIT", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 24, NULL, NULL, NULL, NULL);
        CHECK(ed != NULL);
        if (ed) {
            CHECK(SHAutoComplete(ed, SHACF_AUTOSUGGEST_FORCE_ON | SHACF_AUTOSUGGEST_FORCE_OFF) == E_INVALIDARG);
            CHECK(SHAutoComplete(ed, SHACF_FILESYSTEM | SHACF_AUTOSUGGEST_FORCE_ON) == S_OK);
            HANDLE prop = GetPropW(ed, L"TitaniaAutoCompleteFlags");
            CHECK((DWORD)(ULONG_PTR)prop == (SHACF_FILESYSTEM | SHACF_AUTOSUGGEST_FORCE_ON));
            DestroyWindow(ed);
        }
    }

    /* 11. wglGetDefaultProcAddress & wglCopyContext */
    {
        HMODULE ogl = LoadLibraryW(L"opengl32.dll");
        void *(WINAPI *pWglDef)(LPCSTR) = ogl ? (void *)GetProcAddress(ogl, "wglGetDefaultProcAddress") : NULL;
        CHECK(pWglDef != NULL);
        if (pWglDef) {
            CHECK(pWglDef(NULL) == NULL);
            CHECK(pWglDef("") == NULL);
            CHECK(pWglDef("glNoSuchProc422") == NULL);
            void *pClear = pWglDef("glClear");
            void *pSwap = pWglDef("wglSwapIntervalEXT");
            /* When EGL/Mesa is available, both resolve to real thunks */
            HWND gw = CreateWindowExW(0, L"STATIC", L"gl", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
            HDC dc = gw ? GetDC(gw) : NULL;
            PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
            int pf = dc ? ChoosePixelFormat(dc, &pfd) : 0;
            if (pf && SetPixelFormat(dc, pf, &pfd)) {
                CHECK(pClear != NULL && pSwap != NULL);
                SetLastError(0);
                CHECK(!wglCopyContext(NULL, NULL, 0xFFFFFFFFu) && GetLastError() == ERROR_INVALID_HANDLE);
                HGLRC c1 = wglCreateContext(dc), c2 = wglCreateContext(dc);
                CHECK(c1 != NULL && c2 != NULL);
                if (c1 && c2) {
                    SetLastError(0);
                    CHECK(!wglCopyContext(c1, c2, 0x00800000u) && GetLastError() == ERROR_INVALID_PARAMETER);
                    CHECK(wglCopyContext(c1, c2, 0xFFFFFFFFu));
                    CHECK(wglMakeCurrent(dc, c2));
                    SetLastError(0);
                    /* Win11 26100 (Wine opengl32:opengl:5090): dst current fails wglCopyContext with ERROR_INVALID_HANDLE */
                    CHECK(!wglCopyContext(c1, c2, 0xFFFFFFFFu) && GetLastError() == ERROR_INVALID_HANDLE);
                    wglMakeCurrent(NULL, NULL);
                    wglDeleteContext(c2);
                    wglDeleteContext(c1);
                }
            }
            if (dc) ReleaseDC(gw, dc);
            if (gw) DestroyWindow(gw);
        }
    }
}

static int g_ewx_query_cnt, g_ewx_end_cnt;
static WPARAM g_ewx_end_wp;
static LPARAM g_ewx_end_lp;
static BOOL g_ewx_allow = TRUE;
static LRESULT CALLBACK ewx_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_QUERYENDSESSION) { g_ewx_query_cnt++; return g_ewx_allow; }
    if (m == WM_ENDSESSION) { g_ewx_end_cnt++; g_ewx_end_wp = wp; g_ewx_end_lp = lp; return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_topic_432_p18_stubs(void)
{
    /* 1. ExitWindowsEx: flag validation + WM_QUERYENDSESSION / WM_ENDSESSION broadcast */
    SetLastError(0);
    CHECK(!ExitWindowsEx(0x80000000u, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ewx_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtEwxTest432";
    RegisterClassW(&wc);
    HWND hw = CreateWindowW(L"TtEwxTest432", L"ewx", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    if (hw) {
        g_ewx_query_cnt = g_ewx_end_cnt = 0; g_ewx_allow = FALSE;
        SetLastError(0);
        CHECK(!ExitWindowsEx(EWX_LOGOFF, 0) && GetLastError() == ERROR_CANCELLED);
        CHECK(g_ewx_query_cnt == 1 && g_ewx_end_cnt == 1 && g_ewx_end_wp == FALSE && (g_ewx_end_lp & ENDSESSION_LOGOFF));

        g_ewx_query_cnt = g_ewx_end_cnt = 0; g_ewx_allow = TRUE;
        CHECK(ExitWindowsEx(EWX_LOGOFF, 0));
        CHECK(g_ewx_query_cnt == 1 && g_ewx_end_cnt == 1 && g_ewx_end_wp == TRUE && (g_ewx_end_lp & ENDSESSION_LOGOFF));

        g_ewx_query_cnt = g_ewx_end_cnt = 0; g_ewx_allow = FALSE;
        CHECK(ExitWindowsEx(EWX_LOGOFF | EWX_FORCE, 0));
        CHECK(g_ewx_query_cnt == 0 && g_ewx_end_cnt == 1 && g_ewx_end_wp == TRUE);

        DestroyWindow(hw);
    }

    /* H4 regression: default DefWindowProcW top-level window returns TRUE on WM_QUERYENDSESSION */
    {
        HWND defw = CreateWindowW(L"STATIC", L"defewx", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
        CHECK(defw != NULL);
        if (defw) {
            CHECK(ExitWindowsEx(EWX_LOGOFF, 0));
            DestroyWindow(defw);
        }
    }

    /* 2. MessageBeep + SPI_GETBEEP / SPI_SETBEEP */
    BOOL orig_beep = TRUE, got_beep = FALSE;
    CHECK(SystemParametersInfoW(SPI_GETBEEP, 0, &orig_beep, 0));
    CHECK(MessageBeep(0xFFFFFFFFu));
    CHECK(MessageBeep(MB_OK));
    CHECK(MessageBeep(MB_ICONHAND));
    CHECK(MessageBeep(MB_ICONQUESTION));
    CHECK(MessageBeep(MB_ICONEXCLAMATION));
    CHECK(MessageBeep(MB_ICONASTERISK));
    CHECK(MessageBeep(MB_YESNO | MB_ICONQUESTION));
    CHECK(MessageBeep(0x1234u));
    CHECK(SystemParametersInfoW(SPI_SETBEEP, FALSE, NULL, 0));
    CHECK(SystemParametersInfoW(SPI_GETBEEP, 0, &got_beep, 0) && got_beep == FALSE);
    CHECK(MessageBeep(MB_OK));
    CHECK(SystemParametersInfoW(SPI_SETBEEP, (UINT)orig_beep, NULL, 0));

    /* 3. GdiInitializeLanguagePack */
    DWORD (WINAPI *pLpk)(DWORD) = (DWORD (WINAPI *)(DWORD))GetProcAddress(GetModuleHandleA("gdi32.dll"), "GdiInitializeLanguagePack");
    CHECK(pLpk != NULL);
    if (pLpk) {
        CHECK(pLpk(0) != 0 && pLpk(0) != 0);
        SetLastError(0);
        CHECK(pLpk(0x80000000u) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* 4. ImmDisableTextFrameService + ImmIsIME */
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL);
    if (himm) {
        BOOL (WINAPI *pTfs)(DWORD) = (BOOL (WINAPI *)(DWORD))GetProcAddress(himm, "ImmDisableTextFrameService");
        BOOL (WINAPI *pIsIme)(HKL) = (BOOL (WINAPI *)(HKL))GetProcAddress(himm, "ImmIsIME");
        CHECK(pTfs && pTfs(0) && pTfs(GetCurrentThreadId()) && pTfs((DWORD)-1));
        CHECK(pIsIme != NULL);
        if (pIsIme) {
            CHECK(!pIsIme(NULL));
            CHECK(!pIsIme((HKL)(ULONG_PTR)0x04090409u));
            CHECK(pIsIme((HKL)(ULONG_PTR)0xE0010411u));
            CHECK(pIsIme((HKL)(ULONG_PTR)0xE0200804u));
        }
        FreeLibrary(himm);
    }

    /* 5. CLIPFORMAT_UserFree (ole32 + combase) */
    const char *cf_dlls[2] = { "ole32.dll", "combase.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE hm = LoadLibraryA(cf_dlls[i]);
        CHECK(hm != NULL);
        if (hm) {
            void (WINAPI *pFree)(ULONG *, CLIPFORMAT *) = (void (WINAPI *)(ULONG *, CLIPFORMAT *))GetProcAddress(hm, "CLIPFORMAT_UserFree");
            ULONG (WINAPI *pSize)(ULONG *, ULONG, CLIPFORMAT *) = (ULONG (WINAPI *)(ULONG *, ULONG, CLIPFORMAT *))GetProcAddress(hm, "CLIPFORMAT_UserSize");
            CHECK(pFree != NULL && pSize != NULL);
            if (pFree && pSize) {
                ULONG fl = 3 /* MSHCTX_INPROC */;
                CLIPFORMAT cf = CF_TEXT;
                CHECK(pSize(&fl, 0, &cf) >= 8);
                pFree(&fl, &cf);
                pFree(&fl, NULL);
                pFree(NULL, &cf);
                pFree(NULL, NULL);
            }
            FreeLibrary(hm);
        }
    }
}

int main(void)
{
    if (strstr(GetCommandLineA(), " lastinput-child")) {   /* how long since the last input, at the first call */
        LASTINPUTINFO li = { sizeof li };
        if (!GetLastInputInfo(&li)) return 0xFFFFFFF0;
        return (int)(GetTickCount() - li.dwTime);
    }
    HINSTANCE inst = GetModuleHandleW(NULL);
    test_last_input();
    test_gui_resources();
    test_power_notifications(inst);
    test_callback_dead_sender();
    test_hotkeys();
    test_touch_pointer();
    test_msg_filter();
    test_cef_probes();
    test_game_core_user32(inst);
    /* strings */
    WCHAR buf[64];
    CHECK(LoadStringW(inst, 1, buf, 64) == 5 && !wcscmp(buf, L"Hello"));
    CHECK(LoadStringW(inst, 17, buf, 64) == 9 && !wcscmp(buf, L"Seventeen"));   /* the second bundle */
    CHECK(LoadStringW(inst, 2, buf, 4) == 3 && !wcscmp(buf, L"Wor"));
    CHECK(LoadStringW(inst, 3, buf, 64) == 0 && buf[0] == 0);
    const WCHAR *raw = NULL;
    CHECK(LoadStringW(inst, 2, (LPWSTR)&raw, 0) == 12 && raw && !wcsncmp(raw, L"World string", 12));
    char abuf[64];
    CHECK(LoadStringA(inst, 1, abuf, 64) == 5 && !strcmp(abuf, "Hello"));

    /* menus from resources */
    HMENU m = LoadMenuW(inst, MAKEINTRESOURCEW(100));
    CHECK(m && IsMenu(m) && GetMenuItemCount(m) == 2);
    /* a window without a menu gets its class's, and takes it along when it goes; a child has none */
    WNDCLASSW mc = { 0 }; mc.lpfnWndProc = DefWindowProcW; mc.hInstance = inst; mc.lpszClassName = L"classmenu585"; mc.lpszMenuName = MAKEINTRESOURCEW(100);
    CHECK(RegisterClassW(&mc));
    HWND mw = CreateWindowW(L"classmenu585", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, inst, NULL);
    HMENU wm = GetMenu(mw);
    CHECK(mw && wm && GetMenuItemCount(wm) == 2 && GetMenuItemID(wm, 1) == 1003);
    HWND mk = CreateWindowW(L"classmenu585", L"", WS_CHILD, 0, 0, 20, 10, mw, NULL, inst, NULL);
    CHECK(mk && !GetMenu(mk));
    DestroyWindow(mw);
    CHECK(!IsMenu(wm) && UnregisterClassW(L"classmenu585", inst));
    HMENU file = GetSubMenu(m, 0);
    CHECK(file && GetMenuItemCount(file) == 3 && GetMenuItemID(m, 0) == (UINT)-1 && GetMenuItemID(m, 1) == 1003);
    CHECK(GetMenuItemID(file, 0) == 1001 && GetMenuStringW(m, 1001, buf, 64, MF_BYCOMMAND) == 12 && !wcscmp(buf, L"&Open\tCtrl+O"));
    CHECK(GetMenuState(file, 1, MF_BYPOSITION) & MF_SEPARATOR);
    CHECK(GetMenuState(m, 1002, MF_BYCOMMAND) & MF_GRAYED);
    HMENU ex = LoadMenuW(inst, MAKEINTRESOURCEW(101));
    HMENU edit = ex ? GetSubMenu(ex, 0) : NULL;
    CHECK(edit && GetMenuItemCount(edit) == 2 && (GetMenuState(ex, 2001, MF_BYCOMMAND) & MF_CHECKED) && !(GetMenuState(ex, 2002, MF_BYCOMMAND) & MF_CHECKED));
    MENUITEMINFOW mi = { sizeof mi }; mi.fMask = MIIM_ID | MIIM_SUBMENU;
    CHECK(GetMenuItemInfoW(ex, 0, TRUE, &mi) && mi.wID == 200 && mi.hSubMenu == edit);

    /* menus built at run time */
    HMENU p = CreatePopupMenu();
    CHECK(AppendMenuW(p, MF_STRING, 10, L"Ten") && AppendMenuW(p, MF_STRING, 30, L"Thirty"));
    memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_ID | MIIM_STRING | MIIM_DATA; mi.wID = 20; mi.dwTypeData = (LPWSTR)L"Twenty"; mi.dwItemData = 0x1234;
    CHECK(InsertMenuItemW(p, 1, TRUE, &mi));
    CHECK(GetMenuItemCount(p) == 3 && GetMenuItemID(p, 1) == 20);
    memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_STRING | MIIM_DATA;
    CHECK(GetMenuItemInfoW(p, 20, FALSE, &mi) && mi.cch == 6 && mi.dwItemData == 0x1234);   /* length query */
    mi.dwTypeData = buf; mi.cch = 64;
    CHECK(GetMenuItemInfoW(p, 20, FALSE, &mi) && !wcscmp(buf, L"Twenty"));
    CHECK(CheckMenuRadioItem(p, 0, 2, 1, MF_BYPOSITION) && (GetMenuState(p, 20, MF_BYCOMMAND) & MF_CHECKED) && !(GetMenuState(p, 10, MF_BYCOMMAND) & MF_CHECKED));
    CHECK(EnableMenuItem(p, 30, MF_GRAYED) == MF_ENABLED && EnableMenuItem(p, 30, MF_ENABLED) == MF_GRAYED);
    CHECK(SetMenuDefaultItem(p, 30, FALSE) && GetMenuDefaultItem(p, FALSE, 0) == 30 && GetMenuDefaultItem(p, TRUE, 0) == 2);
    MENUINFO inf = { sizeof inf }; inf.fMask = MIM_MENUDATA; inf.dwMenuData = 77;
    CHECK(SetMenuInfo(p, &inf));
    inf.dwMenuData = 0;
    CHECK(GetMenuInfo(p, &inf) && inf.dwMenuData == 77);
    CHECK(DeleteMenu(p, 10, MF_BYCOMMAND) && GetMenuItemCount(p) == 2 && !DeleteMenu(p, 10, MF_BYCOMMAND));
    CHECK(DestroyMenu(p) && !IsMenu(p));

    /* a window with a menu, accelerators */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = proc; wc.lpszClassName = L"TitaniaUser32Ext"; wc.hInstance = inst;
    CHECK(RegisterClassW(&wc));
    WNDCLASSW got = { 0 };
    CHECK(GetClassInfoW(inst, L"TitaniaUser32Ext", &got) && got.lpfnWndProc == proc);
    HWND w = CreateWindowExW(0, L"TitaniaUser32Ext", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    CHECK(w && SetMenu(w, m) && GetMenu(w) == m);
    HMENU sys = GetSystemMenu(w, FALSE);
    CHECK(sys && GetMenuState(sys, SC_CLOSE, MF_BYCOMMAND) != (UINT)-1 && GetSystemMenu(w, FALSE) == sys);
    HACCEL acc = LoadAcceleratorsW(inst, MAKEINTRESOURCEW(102));
    ACCEL ae[4];
    CHECK(acc && CopyAcceleratorTableW(acc, NULL, 0) == 2 && CopyAcceleratorTableW(acc, ae, 4) == 2 && ae[0].cmd == 1001 && (ae[0].fVirt & FVIRTKEY) && (ae[0].fVirt & FCONTROL));
    CHECK(ae[1].cmd == 1002);   /* "^Q": windres stores VIRTKEY|CONTROL 'Q', Microsoft's rc the character 0x11 */
    ACCEL chars[1] = { { 0, 'q', 1004 } };   /* an ASCII accelerator: matched on WM_CHAR */
    HACCEL acc2 = CreateAcceleratorTableW(chars, 1);
    MSG msg = { w, WM_CHAR, 'q', 0 };
    CHECK(acc2 && TranslateAcceleratorW(w, acc2, &msg) == 1 && LOWORD(last_command) == 1004 && HIWORD(last_command) == 1);
    msg.wParam = 'x';
    CHECK(TranslateAcceleratorW(w, acc2, &msg) == 0);
    msg.message = WM_KEYDOWN; msg.wParam = 'O';   /* Ctrl is not held: the Ctrl+O entry does not fire */
    CHECK(TranslateAcceleratorW(w, acc, &msg) == 0);
    CHECK(DestroyAcceleratorTable(acc) && DestroyAcceleratorTable(acc2));

    /* clipboard */
    CHECK(AddClipboardFormatListener(w));
    DWORD seq = GetClipboardSequenceNumber();
    CHECK(OpenClipboard(w) && EmptyClipboard());
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 16);
    memcpy(GlobalLock(g), L"Titania", 16); GlobalUnlock(g);
    CHECK(SetClipboardData(CF_UNICODETEXT, g) == g);
    CHECK(CloseClipboard() && !CloseClipboard());
    CHECK(GetClipboardSequenceNumber() != seq && GetClipboardOwner() == w);
    pump();
    CHECK(clip_updates == 1);
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) && IsClipboardFormatAvailable(CF_TEXT));
    CHECK(OpenClipboard(NULL));
    HANDLE t = GetClipboardData(CF_TEXT);
    CHECK(t && !strcmp((const char *)GlobalLock(t), "Titania"));
    if (t) GlobalUnlock(t);
    UINT f = EnumClipboardFormats(0); int nf = 0;
    while (f) { nf++; f = EnumClipboardFormats(f); }
    CHECK(nf == CountClipboardFormats() && nf >= 1);
    CHECK(CloseClipboard());
    UINT cf = RegisterClipboardFormatW(L"Titania Format");
    CHECK(cf >= 0xC000 && RegisterClipboardFormatW(L"TITANIA format") == cf && RegisterClipboardFormatA("Other") != cf);
    CHECK(GetClipboardFormatNameW(cf, buf, 64) == 14 && !wcscmp(buf, L"Titania Format"));
    CHECK(RemoveClipboardFormatListener(w));

    /* message time and position follow the last retrieved message */
    PostMessageW(w, WM_USER, 0, 0);
    Sleep(5);
    MSG pm;
    CHECK(PeekMessageW(&pm, w, WM_USER, WM_USER, PM_REMOVE) && GetMessageTime() == (LONG)pm.time && pm.time != 0);
    DWORD pos = GetMessagePos();
    CHECK((short)LOWORD(pos) == pm.pt.x && (short)HIWORD(pos) == pm.pt.y);

    /* version resources: our own (RT_VERSION in the file) and a builtin DLL's (synthesised) */
    WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    DWORD vh, vs = GetFileVersionInfoSizeW(self, &vh);
    CHECK(vs > 0);
    void *vb = malloc(vs);
    CHECK(GetFileVersionInfoW(self, 0, vs, vb));
    VS_FIXEDFILEINFO *ffi = NULL; UINT fl = 0;
    CHECK(VerQueryValueW(vb, L"\\", (void **)&ffi, &fl) && fl == sizeof *ffi && ffi->dwSignature == 0xFEEF04BD && ffi->dwFileVersionMS == 0x10002 && ffi->dwFileVersionLS == 0x30004);
    WCHAR *pn = NULL; UINT pl = 0;
    CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\ProductName", (void **)&pn, &pl) && !wcscmp(pn, L"Titania Test"));
    char *pa = NULL;
    CHECK(VerQueryValueA(vb, "\\StringFileInfo\\040904b0\\FileVersion", (void **)&pa, &pl) && !strcmp(pa, "1.2.3.4"));
    WORD *tr = NULL;
    CHECK(VerQueryValueW(vb, L"\\VarFileInfo\\Translation", (void **)&tr, &pl) && pl == 4 && tr[0] == 0x409 && tr[1] == 1200);
    CHECK(!VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\Missing", (void **)&pn, &pl));
    /* regression: VerQueryValueA must not write past the buffer when FE2X scratch tail is absent or undersized */
    {
        unsigned short raw_len = *(unsigned short *)vb;
        BYTE *raw = malloc((size_t)raw_len + 64);
        CHECK(raw != NULL);
        if (raw) {
            memcpy(raw, vb, raw_len);
            memset(raw + raw_len, 0xCC, 64);
            char *pa2 = NULL; UINT pl2 = 0;
            CHECK(VerQueryValueA(raw, "\\StringFileInfo\\040904b0\\ProductName", (void **)&pa2, &pl2) && pa2 && pl2 == 13 && !strcmp(pa2, "Titania Test"));
            int intact = 1;
            for (int i = 0; i < 64; i++) if (raw[raw_len + i] != 0xCC) intact = 0;
            CHECK(intact);
            free(raw);
        }
        /* undersized GetFileVersionInfoA buffer: canary bytes past supplied size must remain untouched */
        DWORD small_sz = (DWORD)raw_len + 12; /* fits raw block + 8-byte FE2X header + only 4 bytes scratch */
        BYTE *small_buf = malloc(small_sz + 64);
        CHECK(small_buf != NULL);
        if (small_buf) {
            memset(small_buf, 0xCC, small_sz + 64);
            CHECK(GetFileVersionInfoW(self, 0, small_sz, small_buf));
            char *pa2 = NULL; UINT pl2 = 0;
            if (VerQueryValueA(small_buf, "\\StringFileInfo\\040904b0\\ProductName", (void **)&pa2, &pl2)) {
                CHECK(pa2 && pl2 >= 1 && pa2[pl2 - 1] == '\0' && !strcmp(pa2, "Titania Test"));
            }
            int intact = 1;
            for (int i = 0; i < 64; i++) if (small_buf[small_sz + i] != 0xCC) intact = 0;
            CHECK(intact);
            free(small_buf);
        }
        /* a buffer smaller than the block: ERROR_INSUFFICIENT_BUFFER (Windows 26100) with the truncated part copied,
         * and VerQueryValue stays inside it (the block's wLength said
         * more than was copied: the walk ran past the caller's buffer, here into a no-access page) */
        BYTE *pg = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp;
        CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp));
        if (pg) {
            static const DWORD cut[] = { 2, 6, 40, 92 };   /* the header, into the root's key, into its value */
            for (int i = 0; i < 4; i++) {
                BYTE *tb = pg + 0x1000 - cut[i];
                void *tv = (void *)1; UINT tl = 99;
                SetLastError(0xdeadbeef);
                CHECK(cut[i] < raw_len && !GetFileVersionInfoW(self, 0, cut[i], tb) &&
                      GetLastError() == (cut[i] < 92 ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_DATA) && *(WORD *)tb <= cut[i]);
                CHECK(!VerQueryValueW(tb, L"\\StringFileInfo\\040904b0\\ProductName", &tv, &tl) && tv == (void *)1 && !tl);
                if (VerQueryValueW(tb, L"\\", &tv, &tl)) CHECK((BYTE *)tv >= tb && (BYTE *)tv + tl <= pg + 0x1000);
            }
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }
    free(vb);
    vs = GetFileVersionInfoSizeW(L"kernel32.dll", &vh);
    CHECK(vs > 0);
    vb = malloc(vs);
    CHECK(GetFileVersionInfoW(L"kernel32.dll", 0, vs, vb) && VerQueryValueW(vb, L"\\", (void **)&ffi, &fl) &&
          ffi->dwFileVersionMS == MAKELONG(0, 10) && ffi->dwProductVersionMS == MAKELONG(0, 10));   /* a bare name: q1440vers no_manifest.kernel32.by_name */
    free(vb);
    {   /* the system32 files of the base DLLs by full path (review 216 L2: answered without reading the 2 MB file), and
         * one of a header page: the same block as by name, but this program without a manifest is told 6.2 as the file version (q1440vers
         * no_manifest.kernel32.dll.full_path) */
        static const WCHAR *const names[] = { L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"wtsapi32.dll" };
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
            WCHAR full[MAX_PATH];
            UINT l = GetSystemDirectoryW(full, MAX_PATH);
            swprintf(full + l, MAX_PATH - l, L"\\%ls", names[i]);
            DWORD h2 = 1, n1 = GetFileVersionInfoSizeW(full, &h2), n2 = GetFileVersionInfoSizeW(names[i], NULL);
            CHECK(n1 > 0 && n1 == n2 && h2 == 0);
            void *b1 = n1 ? malloc(n1) : NULL, *b2 = n2 ? malloc(n2) : NULL;
            CHECK(b1 && b2 && GetFileVersionInfoW(full, 0, n1, b1) && GetFileVersionInfoW(names[i], 0, n2, b2));
            VS_FIXEDFILEINFO *f1 = NULL;
            CHECK(VerQueryValueW(b1, L"\\", (void **)&f1, &fl) && f1 && f1->dwFileVersionMS == MAKELONG(2, 6));
            if (f1) f1->dwFileVersionMS = MAKELONG(0, 10);
            CHECK(!memcmp(b1, b2, n1));
            free(b1); free(b2);
        }
    }
    /* a builtin's block is a system32 file's: Microsoft's strings, the reported build's file version, no "Titania"
     * anywhere (bug: CompanyName/ProductName "Titania", FileVersion "10.0.19041.3636 (Titania)") */
    {
        static const struct { const WCHAR *file, *desc; } sys[] = {
            { L"kernel32.dll", L"Windows NT BASE API Client DLL" }, { L"user32.dll", L"Multi-User Windows USER API Client DLL" },
            { L"gdi32.dll", L"GDI Client DLL" }, { L"ntdll.dll", L"NT Layer DLL" } };
        OSVERSIONINFOW ov = { sizeof ov };
        LONG (NTAPI *rgv)(OSVERSIONINFOW *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
        CHECK(rgv && !rgv(&ov) && ov.dwMajorVersion == 10);
        for (int i = 0; i < 4; i++) {
            vs = GetFileVersionInfoSizeW(sys[i].file, &vh);
            CHECK(vs > 0);
            vb = calloc(1, vs);
            CHECK(GetFileVersionInfoW(sys[i].file, 0, vs, vb) && VerQueryValueW(vb, L"\\", (void **)&ffi, &fl));
            /* (a bare name: the real file version, also without a manifest: q1440vers no_manifest.kernel32.by_name) */
            CHECK(ffi->dwFileVersionMS == MAKELONG(ov.dwMinorVersion, ov.dwMajorVersion) && HIWORD(ffi->dwFileVersionLS) == ov.dwBuildNumber &&
                  ffi->dwProductVersionMS == MAKELONG(ov.dwMinorVersion, ov.dwMajorVersion) && ffi->dwProductVersionLS == ffi->dwFileVersionLS && ffi->dwFileType == VFT_DLL);
            WCHAR want[64]; swprintf(want, 64, L"%lu.%lu.%lu.%u", (unsigned long)ov.dwMajorVersion, (unsigned long)ov.dwMinorVersion,
                                     (unsigned long)ov.dwBuildNumber, LOWORD(ffi->dwFileVersionLS));
            WCHAR *v = NULL;
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\CompanyName", (void **)&v, &pl) && !wcscmp(v, L"Microsoft Corporation"));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\ProductName", (void **)&v, &pl) &&
                  !wcscmp(v, L"Microsoft\x00AE Windows\x00AE Operating System"));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\FileDescription", (void **)&v, &pl) && !wcscmp(v, sys[i].desc));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\ProductVersion", (void **)&v, &pl) && !wcscmp(v, want));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\FileVersion", (void **)&v, &pl) && !wcsncmp(v, want, wcslen(want)) &&
                  !wcsstr(v, L"Titania"));
            /* kernel32's says "kernel32" (Windows 26100, oracle p13.res.ver.query_original_filename) */
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\OriginalFilename", (void **)&v, &pl) &&
                  !_wcsicmp(v, i ? sys[i].file : L"kernel32"));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\LegalCopyright", (void **)&v, &pl) && wcsstr(v, L"Microsoft Corporation"));
            const char *raw = vb;   /* no "Titania" in the block, in any key */
            int bad = 0;
            for (DWORD j = 0; j + 14 <= vs; j += 2) if (!memcmp(raw + j, L"Titania", 14)) bad = 1;
            CHECK(!bad);
            free(vb);
        }
    }
    /* the stub of a builtin program has the system32 file's block (review 170 L3: none, error 1813) */
    {
        WCHAR f[MAX_PATH], *v = NULL;
        GetSystemDirectoryW(f, MAX_PATH); wcscat(f, L"\\msiexec.exe");
        vs = GetFileVersionInfoSizeW(f, &vh);
        CHECK(vs > 0);
        vb = calloc(1, vs ? vs : 1);
        CHECK(GetFileVersionInfoW(f, 0, vs, vb) && VerQueryValueW(vb, L"\\", (void **)&ffi, &fl) && ffi->dwFileType == VFT_APP);
        CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\OriginalFilename", (void **)&v, &pl) && !_wcsicmp(v, L"msiexec.exe"));
        CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\FileDescription", (void **)&v, &pl) && !wcscmp(v, L"Windows\x00AE installer"));
        free(vb);
        /* and no marker: the DOS header's reserved words are zero, as a linker leaves them (review 170 L1: a tag there) */
        static const WCHAR *const stubs[] = { L"\\msiexec.exe", L"\\mscoree.dll" };
        for (int i = 0; i < 2; i++) {
            GetSystemDirectoryW(f, MAX_PATH); wcscat(f, stubs[i]);
            HANDLE h = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            unsigned char hdr[0x40] = { 0 }; DWORD got = 0;
            CHECK(h != INVALID_HANDLE_VALUE && ReadFile(h, hdr, sizeof hdr, &got, NULL) && got == sizeof hdr && hdr[0] == 'M');
            int zero = 1;
            for (int j = 0x1C; j < 0x3C; j++) if (hdr[j]) zero = 0;   /* e_oemid .. e_res2 */
            CHECK(zero);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        /* the stub DLL is still recognised: the builtin is served, never the stub's (no export at all) */
        HMODULE ms = LoadLibraryW(L"mscoree.dll");
        CHECK(!ms || GetProcAddress(ms, "CorBindToRuntimeEx"));
        if (ms) FreeLibrary(ms);
    }
    CHECK(!GetFileVersionInfoSizeW(L"C:\\no\\such\\file.dll", &vh));
    /* Topic 363 L2: version.cpp pread resource reader must handle >2 GiB sparse PE files without full-file allocation */
    {
        WCHAR tmpdir[MAX_PATH], bigpe[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tmpdir)) {
            swprintf(bigpe, MAX_PATH, L"%ls\\tt_big_ver_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
            if (CopyFileW(self, bigpe, FALSE)) {
                HANDLE hf = CreateFileW(bigpe, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    LARGE_INTEGER sz; sz.QuadPart = 0x81000000LL;   /* > 2 GiB sparse file */
                    BOOL grown = SetFilePointerEx(hf, sz, NULL, FILE_BEGIN) && SetEndOfFile(hf);
                    CloseHandle(hf);
                    if (grown) {
                        DWORD bh = 0, bs = GetFileVersionInfoSizeW(bigpe, &bh);
                        CHECK(bs > 0);
                        void *bb = bs ? malloc(bs) : NULL;
                        VS_FIXEDFILEINFO *bffi = NULL; UINT bfl = 0;
                        WCHAR *bpn = NULL; UINT bpl = 0;
                        CHECK(bb && GetFileVersionInfoW(bigpe, 0, bs, bb) &&
                              VerQueryValueW(bb, L"\\", (void **)&bffi, &bfl) &&
                              bffi->dwFileVersionMS == 0x10002 && bffi->dwFileVersionLS == 0x30004 &&
                              VerQueryValueW(bb, L"\\StringFileInfo\\040904B0\\ProductName", (void **)&bpn, &bpl) &&
                              !wcscmp(bpn, L"Titania Test"));
                        free(bb);
                    }
                }
                DeleteFileW(bigpe);
            }
        }
    }

    DestroyWindow(w);
    DestroyMenu(m); DestroyMenu(ex);
    /* ---- DeferWindowPos, GUI thread info, rectangles, keyboard, clipboard viewer chain ---- */
    {
        HWND d1 = CreateWindowExA(0, "static", "d1", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        HWND d2 = CreateWindowExA(0, "static", "d2", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        HDWP dw = BeginDeferWindowPos(2);
        CHECK(dw != NULL);
        dw = DeferWindowPos(dw, d1, NULL, 10, 20, 30, 40, SWP_NOZORDER);
        dw = DeferWindowPos(dw, d2, NULL, 50, 60, 70, 80, SWP_NOZORDER);
        dw = DeferWindowPos(dw, d1, NULL, 11, 21, 0, 0, SWP_NOZORDER | SWP_NOSIZE);   /* d1 again: the move wins, the size stays */
        CHECK(dw != NULL && EndDeferWindowPos(dw));
        RECT r;
        GetWindowRect(d1, &r); CHECK(r.left == 11 && r.top == 21 && r.right - r.left == 30 && r.bottom - r.top == 40);
        GetWindowRect(d2, &r); CHECK(r.left == 50 && r.top == 60 && r.right - r.left == 70);
        SetLastError(0xdeadbeef);
        CHECK(BeginDeferWindowPos(-1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        dw = BeginDeferWindowPos(1);
        SetLastError(0xdeadbeef);
        CHECK(DeferWindowPos(dw, (HWND)0x7654, NULL, 0, 0, 0, 0, 0) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* frees the set */
        SetLastError(0xdeadbeef);
        CHECK(!EndDeferWindowPos((HDWP)0x1234) && GetLastError() == ERROR_INVALID_DWP_HANDLE);

        WINDOWPLACEMENT wp = { sizeof wp };
        CHECK(GetWindowPlacement(d1, &wp) && wp.showCmd == SW_SHOWNORMAL && wp.rcNormalPosition.left == 11);
        wp.rcNormalPosition = (RECT){ 5, 6, 105, 106 }; wp.showCmd = SW_SHOWNOACTIVATE;
        CHECK(SetWindowPlacement(d1, &wp));
        GetWindowRect(d1, &r); CHECK(r.left == 5 && r.top == 6 && r.right == 105 && IsWindowVisible(d1));
        wp.length = 8;
        SetLastError(0xdeadbeef);
        CHECK(!SetWindowPlacement(d1, &wp) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!GetWindowPlacement((HWND)0x7654, &wp));

        GUITHREADINFO gi = { sizeof gi };
        SetFocus(d1);
        CreateCaret(d1, NULL, 2, 12); SetCaretPos(3, 4); ShowCaret(d1);
        CHECK(GetGUIThreadInfo(GetCurrentThreadId(), &gi));
        CHECK(gi.hwndCaret == d1 && gi.rcCaret.left == 3 && gi.rcCaret.top == 4 && gi.rcCaret.right == 5 && gi.rcCaret.bottom == 16);
        DestroyCaret();
        gi.cbSize = 8;
        SetLastError(0xdeadbeef);
        CHECK(!GetGUIThreadInfo(GetCurrentThreadId(), &gi) && GetLastError() == ERROR_INVALID_PARAMETER);
        gi.cbSize = sizeof gi;
        CHECK(!GetGUIThreadInfo(0x7FFFFFF0, &gi));
        CHECK(!AttachThreadInput(GetCurrentThreadId(), GetCurrentThreadId(), TRUE));
        CHECK(!AttachThreadInput(GetCurrentThreadId(), 0x7FFFFFF0, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);

        HRGN rgn = CreateRectRgn(0, 0, 5, 5);
        CHECK(InvalidateRgn(d1, rgn, TRUE) && InvalidateRgn(d1, NULL, FALSE) && ValidateRgn(d1, NULL));
        SetLastError(0xdeadbeef);
        CHECK(!InvalidateRgn((HWND)0x7654, rgn, TRUE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        DeleteObject(rgn);

        RECT a = { 0, 0, 10, 10 }, b = { 0, 0, 10, 4 }, out;
        CHECK(SubtractRect(&out, &a, &b) && out.top == 4 && out.bottom == 10 && out.left == 0 && out.right == 10);   /* a band */
        RECT mid = { 3, 3, 6, 6 };
        CHECK(SubtractRect(&out, &a, &mid) && EqualRect(&out, &a));                /* a hole: a stays */
        RECT all = { -1, -1, 20, 20 };
        CHECK(!SubtractRect(&out, &a, &all) && IsRectEmpty(&out));                 /* nothing left */
        CHECK(GetKeyboardType(0) == 4 && GetKeyboardType(2) == 12 && GetKeyboardType(7) == 0);
        char cls[32];
        CHECK(RealGetWindowClassA(d1, cls, sizeof cls) == 6 && !lstrcmpiA(cls, "static"));
        CHECK(RealGetWindowClassA((HWND)0x7654, cls, sizeof cls) == 0);
        BYTE ks[256] = { 0 }; WORD ch = 0;
        CHECK(ToAscii('A', 0x1E, ks, &ch, 0) == 1 && ch == 'a');
        ks[VK_SHIFT] = 0x80;
        CHECK(ToAsciiEx('A', 0x1E, ks, &ch, 0, NULL) == 1 && ch == 'A');
        CHECK(ToAscii(VK_F5, 0x3F, ks, &ch, 0) == 0);                              /* no character */

        CHECK(GetClipboardViewer() == NULL);
        CHECK(SetClipboardViewer(d1) == NULL && GetClipboardViewer() == d1);
        CHECK(SetClipboardViewer(d2) == d1 && GetClipboardViewer() == d2);
        ChangeClipboardChain(d2, d1);
        CHECK(GetClipboardViewer() == d1);
        ChangeClipboardChain(d1, NULL);
        CHECK(GetClipboardViewer() == NULL);
        SetLastError(0xdeadbeef);
        CHECK(SetClipboardViewer((HWND)0x7654) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        DestroyWindow(d1); DestroyWindow(d2);
    }

    /* LockWindowUpdate (Notepad++): one window at a time */
    {
        WNDCLASSW lc = { 0 };
        lc.lpfnWndProc = DefWindowProcW; lc.hInstance = inst; lc.lpszClassName = L"lockupd";
        RegisterClassW(&lc);
        HWND a = CreateWindowW(L"lockupd", L"a", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
        HWND b = CreateWindowW(L"lockupd", L"b", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
        CHECK(LockWindowUpdate(a));
        CHECK(!LockWindowUpdate(b));   /* a is locked */
        CHECK(LockWindowUpdate(NULL));
        CHECK(LockWindowUpdate(b) && LockWindowUpdate(NULL));
        SetLastError(0);
        CHECK(!LockWindowUpdate((HWND)(ULONG_PTR)0xdead) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0);
        CHECK(!LockWindowUpdate(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);   /* nothing locked (Win11 26100 p8r5) */
        DestroyWindow(a); DestroyWindow(b);
    }
    DisableProcessWindowsGhosting();   /* Godot: no return value, nothing to break */
    /* UiaLookupId (uiautomationcore): Godot's accessibility layer */
    {
        HMODULE uia = LoadLibraryW(L"uiautomationcore.dll");
        int (WINAPI *lookup)(int, const GUID *) = uia ? (void *)GetProcAddress(uia, "UiaLookupId") : NULL;
        static const GUID name_prop = { 0xc3a6921b, 0x4a99, 0x44f1, { 0xbc, 0xa6, 0x61, 0x18, 0x70, 0x52, 0xc4, 0x31 } };    /* Name_Property_GUID */
        static const GUID invoke_pat = { 0xd976c2fc, 0x66ea, 0x4a6e, { 0xb2, 0x8f, 0xc2, 0x4c, 0x75, 0x46, 0xad, 0x37 } };   /* Invoke_Pattern_GUID */
        static const GUID button_ct = { 0x5a78e369, 0xc6a1, 0x4f33, { 0xa9, 0xd7, 0x79, 0xf2, 0x0d, 0x0c, 0x78, 0x8e } };    /* Button_Control_GUID */
        static const GUID bogus = { 0x12345678 };
        CHECK(lookup != NULL);
        if (lookup) {
            CHECK(lookup(0, &name_prop) == 30005);    /* UIA_NamePropertyId */
            CHECK(lookup(1, &invoke_pat) == 10000);   /* UIA_InvokePatternId */
            CHECK(lookup(3, &button_ct) == 50000);    /* UIA_ButtonControlTypeId */
            CHECK(lookup(0, &bogus) == 0);
            CHECK(lookup(1, &name_prop) == 0);        /* a property GUID is no pattern */
            CHECK(lookup(0, NULL) == 0);
        }
#ifdef __i386__
        /* UiaRaiseAutomationPropertyChangedEvent(provider, id, VARIANT old, VARIANT new): both VARIANTs by value, 40
         * bytes of arguments. Bug: declared with VARIANT pointers it popped 16 and moved the caller's esp */
        const void *raise = uia ? (void *)GetProcAddress(uia, "UiaRaiseAutomationPropertyChangedEvent") : NULL;
        CHECK(raise != NULL);
        if (raise) {
            unsigned a[10] = { 0, 30005 /* UIA_NamePropertyId */, VT_EMPTY, 0, 0, 0, VT_I4, 0, 7, 0 }, eax = 1;
            CHECK(abi32_esp_drift(raise, a, 10, 0, &eax) == 0);
        }
#endif
        /* the reserved text attribute values: one object each, the same on every call, IUnknown only. Bug: E_NOTIMPL,
         * and every WPF window failed at its first focus change (TextPatternIdentifiers' static constructor). */
        HRESULT (WINAPI *mixed)(IUnknown **) = uia ? (void *)GetProcAddress(uia, "UiaGetReservedMixedAttributeValue") : NULL;
        HRESULT (WINAPI *notsup)(IUnknown **) = uia ? (void *)GetProcAddress(uia, "UiaGetReservedNotSupportedValue") : NULL;
        CHECK(mixed && notsup);
        if (mixed && notsup) {
            IUnknown *m1 = NULL, *m2 = NULL, *n1 = NULL, *q = NULL;
            CHECK(mixed(&m1) == S_OK && m1 && mixed(&m2) == S_OK && m2 == m1);
            CHECK(notsup(&n1) == S_OK && n1 && n1 != m1);
            if (m1 && n1) {
                CHECK(m1->lpVtbl->QueryInterface(m1, &IID_IUnknown, (void **)&q) == S_OK && q == m1);
                q = (IUnknown *)1;
                CHECK(m1->lpVtbl->QueryInterface(m1, &IID_IDispatch, (void **)&q) == E_NOINTERFACE && q == NULL);
                CHECK(m1->lpVtbl->QueryInterface(m1, &IID_IUnknown, NULL) == E_POINTER);
                for (int i = 0; i < 5; i++) m1->lpVtbl->Release(m1);   /* never freed: still the same usable object */
                CHECK(mixed(&m2) == S_OK && m2 == m1 && m1->lpVtbl->QueryInterface(m1, &IID_IUnknown, (void **)&q) == S_OK);
            }
            CHECK(mixed(NULL) == E_INVALIDARG && notsup(NULL) == E_INVALIDARG);
        }
    }
    test_async_send();
    test_more_user32();
    /* SetGestureConfig / GetGestureConfig (including M5 GCF_INCLUDE_ANCESTORS and L7 validation) */
    {
        HWND gw = CreateWindowExW(0, L"STATIC", L"g", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
        HWND child = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 10, 10, gw, NULL, NULL, NULL);
        CHECK(gw != NULL && child != NULL);
        GESTURECONFIG gc[2] = { { GID_PAN, GC_PAN_WITH_GUTTER, GC_PAN_WITH_INERTIA }, { GID_ZOOM, GC_ZOOM, 0 } };
        SetLastError(0xdead);
        CHECK(!SetGestureConfig(NULL, 0, 1, gc, sizeof(GESTURECONFIG)) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0xdead);
        CHECK(!SetGestureConfig(gw, 1, 1, gc, sizeof(GESTURECONFIG)) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdead);
        CHECK(!SetGestureConfig(gw, 0, 0, gc, sizeof(GESTURECONFIG)) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdead);
        CHECK(!SetGestureConfig(gw, 0, 1, gc, sizeof(GESTURECONFIG) - 1) && GetLastError() == ERROR_INVALID_PARAMETER);
        GESTURECONFIG bad = { GID_PAN, GC_PAN, GC_PAN };
        SetLastError(0xdead);
        CHECK(!SetGestureConfig(gw, 0, 1, &bad, sizeof(GESTURECONFIG)) && GetLastError() == ERROR_INVALID_PARAMETER);
        GESTURECONFIG mixed[2] = { { 0, GC_ALLGESTURES, 0 }, { GID_PAN, GC_PAN, 0 } };
        SetLastError(0xdead);
        CHECK(!SetGestureConfig(gw, 0, 2, mixed, sizeof(GESTURECONFIG)) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(SetGestureConfig(gw, 0, 2, gc, sizeof(GESTURECONFIG)));
        GESTURECONFIG out[2] = { { GID_PAN, 0, 0 }, { GID_ZOOM, 0, 0 } };
        UINT n = 2;
        CHECK(GetGestureConfig(gw, 0, 0, &n, out, sizeof(GESTURECONFIG)) && n == 2);
        CHECK(out[0].dwWant == GC_PAN_WITH_GUTTER && out[0].dwBlock == GC_PAN_WITH_INERTIA);
        CHECK(out[1].dwWant == GC_ZOOM && out[1].dwBlock == 0);
        /* Child without GCF_INCLUDE_ANCESTORS sees 0; with GCF_INCLUDE_ANCESTORS inherits parent */
        GESTURECONFIG cout[1] = { { GID_PAN, 0, 0 } };
        n = 1;
        CHECK(GetGestureConfig(child, 0, 0, &n, cout, sizeof(GESTURECONFIG)) && cout[0].dwWant == 0 && cout[0].dwBlock == 0);
        n = 1;
        CHECK(GetGestureConfig(child, 0, GCF_INCLUDE_ANCESTORS, &n, cout, sizeof(GESTURECONFIG)) &&
              cout[0].dwWant == GC_PAN_WITH_GUTTER && cout[0].dwBlock == GC_PAN_WITH_INERTIA);
        SetLastError(0xdead);
        CHECK(!GetGestureConfig(gw, 0, 0, NULL, out, sizeof(GESTURECONFIG)) && GetLastError() == ERROR_INVALID_PARAMETER);
        DestroyWindow(child);
        DestroyWindow(gw);
    }
    test_wmsize_state_machine();
    test_topic_390_user32();
    test_topic_402_input();
    test_topic_422_dde_and_stubs();
    test_topic_432_p18_stubs();
    if (!fails) printf("USER32EXT OK\n");
    return fails;
}
