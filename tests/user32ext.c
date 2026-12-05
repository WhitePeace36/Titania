/* user32: string/menu/accelerator resources, menus, the clipboard, message time and position. */
#include <windows.h>
#include "abi32.h"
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
    PostMessageW(w, WM_MOUSEMOVE, 0, MAKELPARAM(org.x + 1, org.y));                  /* inside the box */
    PostMessageW(w, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(org.x + dx + 2, org.y));     /* out */
    CHECK(DragDetect(w, scr) == TRUE && GetCapture() != w);
    PostMessageW(w, WM_MOUSEMOVE, 0, MAKELPARAM(org.x + 1, org.y + 1));
    PostMessageW(w, WM_LBUTTONUP, 0, MAKELPARAM(org.x + 1, org.y + 1));
    PostMessageW(w, WM_MOUSEMOVE, 0, MAKELPARAM(org.x + dx + 20, org.y));             /* after the release: not looked at */
    CHECK(DragDetect(w, scr) == FALSE && GetCapture() != w);
    CHECK(PeekMessageW(&m, w, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE) && m.message == WM_MOUSEMOVE);   /* left in the queue */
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
    CHECK(WaitForInputIdle(GetCurrentProcess(), 0) == 0);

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
    HWND w = CreateWindowA("static", "gr", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w && GetGuiResources(me, GR_USEROBJECTS) == u0 + 1 && GetGuiResources(me, GR_USEROBJECTS_PEAK) >= u0 + 1);
    DestroyWindow(w);
    CHECK(GetGuiResources(me, GR_USEROBJECTS) == u0);
    /* a real handle to this process counts the same */
    HANDLE self = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(self && GetGuiResources(self, GR_GDIOBJECTS) == g0);
    if (self) CloseHandle(self);
    DWORD bad_flags[] = { 3, 5, 8, 0x10000, 0xFFFFFFFF };
    for (int i = 0; i < 5; i++) {
        SetLastError(0);
        CHECK(GetGuiResources(me, bad_flags[i]) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    SetLastError(0);
    CHECK(GetGuiResources(NULL, GR_GDIOBJECTS) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(GetGuiResources(ev, GR_USEROBJECTS) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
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
    mf_hook_sys = SetWindowsHookExW(WH_SYSMSGFILTER, mf_sys_proc, NULL, 0);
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
    POINTER_INFO pi[2]; POINTER_TOUCH_INFO pt[2]; POINTER_PEN_INFO pp[2]; POINTER_DEVICE_INFO di; POINTER_DEVICE_PROPERTY dp[2]; RECT r1, r2;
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
    n = 2; FAILS(GetPointerDeviceProperties((HANDLE)(ULONG_PTR)0x1234, &n, dp));
    FAILS(GetPointerDeviceRects((HANDLE)(ULONG_PTR)0x1234, &r1, &r2));
#undef FAILS
    for (int i = 0; i < k; i++) if (rs[i] || es[i] != ERROR_INVALID_PARAMETER) { printf("FAIL: pointer call %d: %d err %lu\n", i, rs[i], es[i]); fails++; }
    CHECK(type == 99);
    CHECK(GetPointerType(1, &type) && type == PT_MOUSE); /* pointer id 1 is always the mouse */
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
    free(vb);
    vs = GetFileVersionInfoSizeW(L"kernel32.dll", &vh);
    CHECK(vs > 0);
    vb = malloc(vs);
    CHECK(GetFileVersionInfoW(L"kernel32.dll", 0, vs, vb) && VerQueryValueW(vb, L"\\", (void **)&ffi, &fl) && HIWORD(ffi->dwFileVersionMS) == 10);
    free(vb);
    {   /* the system32 files of the base DLLs by full path (review 216 L2: answered without reading the 2 MB file), and
         * one of a header page: the same block as by name */
        static const WCHAR *const names[] = { L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"wtsapi32.dll" };
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
            WCHAR full[MAX_PATH];
            UINT l = GetSystemDirectoryW(full, MAX_PATH);
            swprintf(full + l, MAX_PATH - l, L"\\%ls", names[i]);
            DWORD h2 = 1, n1 = GetFileVersionInfoSizeW(full, &h2), n2 = GetFileVersionInfoSizeW(names[i], NULL);
            CHECK(n1 > 0 && n1 == n2 && h2 == 0);
            void *b1 = n1 ? malloc(n1) : NULL, *b2 = n2 ? malloc(n2) : NULL;
            CHECK(b1 && b2 && GetFileVersionInfoW(full, 0, n1, b1) && GetFileVersionInfoW(names[i], 0, n2, b2) && !memcmp(b1, b2, n1));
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
        GetVersionExW(&ov);
        for (int i = 0; i < 4; i++) {
            vs = GetFileVersionInfoSizeW(sys[i].file, &vh);
            CHECK(vs > 0);
            vb = calloc(1, vs);
            CHECK(GetFileVersionInfoW(sys[i].file, 0, vs, vb) && VerQueryValueW(vb, L"\\", (void **)&ffi, &fl));
            CHECK(ffi->dwFileVersionMS == MAKELONG(ov.dwMinorVersion, ov.dwMajorVersion) && HIWORD(ffi->dwFileVersionLS) == 19041 &&
                  ffi->dwProductVersionMS == ffi->dwFileVersionMS && ffi->dwProductVersionLS == ffi->dwFileVersionLS && ffi->dwFileType == VFT_DLL);
            WCHAR want[64]; swprintf(want, 64, L"10.0.19041.%u", LOWORD(ffi->dwFileVersionLS));
            WCHAR *v = NULL;
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\CompanyName", (void **)&v, &pl) && !wcscmp(v, L"Microsoft Corporation"));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\ProductName", (void **)&v, &pl) &&
                  !wcscmp(v, L"Microsoft\x00AE Windows\x00AE Operating System"));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\FileDescription", (void **)&v, &pl) && !wcscmp(v, sys[i].desc));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\ProductVersion", (void **)&v, &pl) && !wcscmp(v, want));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\FileVersion", (void **)&v, &pl) && !wcsncmp(v, want, wcslen(want)) &&
                  !wcsstr(v, L"Titania"));
            CHECK(VerQueryValueW(vb, L"\\StringFileInfo\\040904B0\\OriginalFilename", (void **)&v, &pl) && !_wcsicmp(v, sys[i].file));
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
        CHECK(LockWindowUpdate(NULL));   /* nothing locked */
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
    if (!fails) printf("USER32EXT OK\n");
    return fails;
}
