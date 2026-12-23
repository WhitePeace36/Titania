/* the cases of sweep143_oracle.c, group cb; boom(), window(), g_bm: sweep138_oracle.c */
#include <commctrl.h>
#include <wininet.h>
#ifdef _MSC_VER
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "wininet.lib")
#endif
/* ==== a callback that calls a second API whose callback raises ==== */
static LONGLONG second(int which) { return which == 0 ? a_once() : which == 1 ? a_locales() : which == 2 ? a_enum_windows() : a_sort3(); }
static int g_second;
static volatile LONG g_only_first = 1;
static BOOL CALLBACK name_then_second(HMODULE m, LPCWSTR t, LPWSTR s, LONG_PTR l) { (void)m; (void)t; (void)s; second(g_second); return ++*(int *)l < 2; }
static LONGLONG names_with(int k) { int n = 0; HMODULE m = LoadLibraryW(L"shell32.dll"); g_second = k; SetLastError(SEED); return EnumResourceNamesW(m, (LPCWSTR)MAKEINTRESOURCEW(16), name_then_second, (LONG_PTR)&n); }
static LONGLONG b_names_once(void) { return names_with(0); }
static LONGLONG b_names_locales(void) { return names_with(1); }
static LONGLONG b_names_windows(void) { return names_with(2); }
static LONGLONG b_names_sort(void) { return names_with(3); }
static BOOL CALLBACK on_lang(HMODULE m, LPCWSTR t, LPCWSTR n, WORD g, LONG_PTR l) { (void)m; (void)t; (void)n; (void)g; boom(); return ++*(int *)l < 2; }
static LONGLONG b_langs(void) { int n = 0; HMODULE m = LoadLibraryW(L"shell32.dll"); SetLastError(SEED); return EnumResourceLanguagesW(m, (LPCWSTR)MAKEINTRESOURCEW(16), MAKEINTRESOURCEW(1), on_lang, (LONG_PTR)&n); }
static BOOL WINAPI output_then_once(const void *a, BYTE *p, DWORD n, BOOL f) { (void)a; (void)p; (void)n; (void)f; a_once(); return TRUE; }
static LONGLONG b_encode_once(void) { HCRYPTMSG m = open_msg(0, output_then_once); SetLastError(SEED); return feed(m, 0); }
static void CALLBACK timer_then_once(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; a_once(); }
static void CALLBACK timer_then_send(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; a_send(); }
static LONGLONG timer_with(TIMERPROC f) { MSG m; UINT_PTR t = SetTimer(NULL, 0, 10, f); LONGLONG r; GetMessageW(&m, NULL, WM_TIMER, WM_TIMER); SetLastError(SEED); r = DispatchMessageW(&m); KillTimer(NULL, t); return r; }
static LONGLONG b_timer_once(void) { return timer_with(timer_then_once); }
static LONGLONG b_timer_send(void) { return timer_with(timer_then_send); }
/* DllMain (a copy of this file, no C runtime): calls an API whose callback raises. Q98 = X<kind>, Y<kind> with a program __try that declines */
static LONGLONG b_dll_once(void) { return load(L'X'); }
static LONGLONG b_dll_try(void) { return load(L'Y'); }
static LONGLONG b_dll_locales(void) { return load(L'Z'); }
/* ==== windows: messages the system sends ==== */
static LONGLONG sent(UINT msg, DWORD style, HWND *out)
{
    WNDCLASSW wc;
    HWND h;
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = wnd; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q143"; wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassW(&wc);
    g_bm = 0;
    h = CreateWindowExW(WS_EX_TOOLWINDOW, L"q143", L"q143", style | WS_POPUP, 0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
    g_bm = msg; *out = h;
    SetLastError(SEED);
    return h != NULL;
}
static LONGLONG b_paint_update(void) { HWND h; sent(0, WS_VISIBLE, &h); UpdateWindow(h); InvalidateRect(h, NULL, TRUE); g_bm = WM_PAINT; return UpdateWindow(h); }
static LONGLONG b_paint_dispatch(void) { HWND h; MSG m; sent(0, WS_VISIBLE, &h); UpdateWindow(h); InvalidateRect(h, NULL, TRUE); g_bm = WM_PAINT; GetMessageW(&m, h, WM_PAINT, WM_PAINT); SetLastError(SEED); DispatchMessageW(&m); g_bm = 0; UpdateWindow(h); return 1; }
static LONGLONG b_erase(void) { HWND h; sent(0, WS_VISIBLE, &h); UpdateWindow(h); g_bm = WM_ERASEBKGND; return RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ERASENOW); }
static LONGLONG b_size(void) { HWND h; sent(WM_SIZE, 0, &h); return SetWindowPos(h, NULL, 0, 0, 90, 90, SWP_NOZORDER | SWP_NOACTIVATE); }
static LONGLONG b_poschanging(void) { HWND h; sent(WM_WINDOWPOSCHANGING, 0, &h); return SetWindowPos(h, NULL, 0, 0, 90, 90, SWP_NOZORDER | SWP_NOACTIVATE); }
static LONGLONG b_show(void) { HWND h; sent(WM_SHOWWINDOW, 0, &h); return ShowWindow(h, SW_SHOWNA); }
static LONGLONG b_settext(void) { HWND h; sent(WM_SETTEXT, 0, &h); return SetWindowTextW(h, L"x"); }
static LONGLONG b_gettext(void) { HWND h; WCHAR b[9]; sent(WM_GETTEXT, 0, &h); return GetWindowTextW(h, b, 9); }
static LONGLONG b_stylechanged(void) { HWND h; sent(WM_STYLECHANGED, 0, &h); return SetWindowLongW(h, GWL_STYLE, WS_POPUP | WS_BORDER); }
static LONGLONG b_ctlcolor(void) { HWND h, e; sent(0, WS_VISIBLE, &h); e = CreateWindowExW(0, L"EDIT", L"t", WS_CHILD | WS_VISIBLE, 0, 0, 50, 20, h, NULL, NULL, NULL); UpdateWindow(e); g_bm = WM_CTLCOLOREDIT; return RedrawWindow(e, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW); }
static LONGLONG b_command(void) { HWND h, e; sent(0, WS_VISIBLE, &h); e = CreateWindowExW(0, L"EDIT", L"t", WS_CHILD | WS_VISIBLE, 0, 0, 50, 20, h, (HMENU)5, NULL, NULL); g_bm = WM_COMMAND; SetLastError(SEED); return SetWindowTextW(e, L"new"); }
static LONGLONG b_renderformat(void)
{
    HWND h; HANDLE d;
    sent(0, 0, &h);
    if (!OpenClipboard(h)) return -1;
    EmptyClipboard(); SetClipboardData(CF_UNICODETEXT, NULL);
    CloseClipboard(); OpenClipboard(h);
    g_bm = WM_RENDERFORMAT; SetLastError(SEED);
    d = GetClipboardData(CF_UNICODETEXT);
    g_bm = 0; EmptyClipboard(); CloseClipboard();
    return d != NULL;
}
static LONGLONG b_timer_msg(void) { HWND h; MSG m; LONGLONG r; sent(WM_TIMER, 0, &h); SetTimer(h, 1, 10, NULL); GetMessageW(&m, h, WM_TIMER, WM_TIMER); SetLastError(SEED); r = DispatchMessageW(&m); KillTimer(h, 1); return r; }
static LONGLONG b_notify_msg(void) { HWND h; sent(WM_APP, 0, &h); return SendNotifyMessageW(h, WM_APP, 0, 0); }
static LONGLONG b_send_timeout(void) { HWND h; DWORD_PTR r = 0; sent(WM_APP, 0, &h); SendMessageTimeoutW(h, WM_APP, 0, 0, SMTO_NORMAL, 1000, &r); return (LONGLONG)r; }
static void CALLBACK on_sent(HWND h, UINT m, ULONG_PTR d, LRESULT r) { (void)h; (void)m; (void)d; (void)r; boom(); }
static LONGLONG b_send_callback(void) { HWND h; sent(0, 0, &h); return SendMessageCallbackW(h, WM_APP, 0, 0, on_sent, 0); }
/* hooks */
static LRESULT CALLBACK quiet_hook(int c, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, c, w, l); }
static LONGLONG hooked(int id, HOOKPROC f, int what)
{
    HWND h;
    HHOOK k;
    LONGLONG r;
    MSG m;
    sent(what == 1 ? WM_APP : 0, 0, &h);
    k = SetWindowsHookExW(id, f, NULL, GetCurrentThreadId());
    SetLastError(SEED);
    memset(&m, 0, sizeof m); m.hwnd = h; m.message = WM_APP;
    r = what == 2 ? CallMsgFilterW(&m, 3) : what == 3 ? (LONGLONG)DestroyWindow(h) : (LONGLONG)SendMessageW(h, WM_APP, 0, 0);
    UnhookWindowsHookEx(k);
    return r;
}
static LONGLONG b_send_under_hook(void) { return hooked(WH_CALLWNDPROC, quiet_hook, 1); }
static LONGLONG b_send_under_rethook(void) { return hooked(WH_CALLWNDPROCRET, quiet_hook, 1); }
static LONGLONG b_hook_call(void) { return hooked(WH_CALLWNDPROC, on_hook, 0); }
static LONGLONG b_hook_ret(void) { return hooked(WH_CALLWNDPROCRET, on_hook, 0); }
static LONGLONG b_hook_filter(void) { return hooked(WH_MSGFILTER, on_hook, 2); }
static LONGLONG b_hook_cbt(void) { return hooked(WH_CBT, on_hook, 3); }
static void CALLBACK on_event(HWINEVENTHOOK k, DWORD e, HWND h, LONG o, LONG c, DWORD t, DWORD ms) { (void)k; (void)e; (void)h; (void)o; (void)c; (void)t; (void)ms; boom(); }
static LONGLONG b_winevent(void)
{
    HWND h;
    MSG m;
    HWINEVENTHOOK k = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE, NULL, on_event, GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    DWORD t0 = GetTickCount();
    sent(0, 0, &h);
    SetWindowTextW(h, L"name");
    SetLastError(SEED);
    while (GetTickCount() - t0 < 300) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); }
    UnhookWinEvent(k);
    return 1;
}
static LRESULT CALLBACK on_sub(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR d) { (void)id; (void)d; if (m == WM_APP) boom(); return DefSubclassProc(h, m, w, l); }
static LONGLONG b_subclass(void) { HWND h; LONGLONG r; sent(0, 0, &h); SetWindowSubclass(h, on_sub, 1, 0); SetLastError(SEED); r = SendMessageW(h, WM_APP, 0, 0); RemoveWindowSubclass(h, on_sub, 1); return r; }
static LONGLONG b_menu_notify(void) { HWND h; HMENU m = CreatePopupMenu(); sent(WM_INITMENUPOPUP, WS_VISIBLE, &h); AppendMenuW(m, MF_STRING, 1, L"a"); if (R->stage > 1) return -1; SetForegroundWindow(h); return TrackPopupMenu(m, TPM_RETURNCMD, 0, 0, 0, h, NULL); }
/* ==== other modules ==== */
static void CALLBACK on_work(PTP_CALLBACK_INSTANCE i, void *p) { (void)i; boom(); SetEvent(p); }
static LONGLONG b_pool(void) { HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL); TrySubmitThreadpoolCallback(on_work, e, NULL); return WaitForSingleObject(e, 1200); }
static DWORD WINAPI on_item(void *p) { boom(); SetEvent(p); return 0; }
static LONGLONG b_workitem(void) { HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL); QueueUserWorkItem(on_item, e, 0); return WaitForSingleObject(e, 1200); }
static void CALLBACK on_tq(void *p, BOOLEAN f) { (void)f; boom(); SetEvent(p); }
static LONGLONG b_timerqueue(void) { HANDLE t, e = CreateEventW(NULL, FALSE, FALSE, NULL); CreateTimerQueueTimer(&t, NULL, on_tq, e, 10, 0, WT_EXECUTEINTIMERTHREAD); return WaitForSingleObject(e, 1200); }
static LONGLONG b_regwait(void) { HANDLE w, s = CreateEventW(NULL, TRUE, TRUE, NULL), e = CreateEventW(NULL, FALSE, FALSE, NULL); RegisterWaitForSingleObject(&w, s, on_tq, e, INFINITE, WT_EXECUTEONLYONCE); return WaitForSingleObject(e, 1200); }
static int CALLBACK on_dpa(void *a, void *b, LPARAM l) { (void)l; boom(); return (int)((ULONG_PTR)a - (ULONG_PTR)b); }
static LONGLONG b_dpa(void)
{
    HMODULE c = LoadLibraryW(L"comctl32.dll");
    PF(void *, (WINAPI *mk))(int) = GET(c, "DPA_Create"); PF(int, (WINAPI *ins))(void *, int, void *) = GET(c, "DPA_InsertPtr"); PF(BOOL, (WINAPI *srt))(void *, void *, LPARAM) = GET(c, "DPA_Sort");
    void *d;
    int i;
    if (!mk || !ins || !srt) return -1;
    d = mk(4);
    for (i = 0; i < 4; i++) ins(d, i, (void *)(ULONG_PTR)(9 - i));
    SetLastError(SEED);
    return srt(d, (void *)on_dpa, 0);
}
static void CALLBACK on_dll_note(ULONG why, const void *d, void *c) { (void)why; (void)d; (void)c; boom(); }
static LONGLONG b_dllnote(void)
{
    PF(LONG, (NTAPI *reg))(ULONG, void *, void *, void **) = GET(g_nt, "LdrRegisterDllNotification"); PF(LONG, (NTAPI *un))(void *) = GET(g_nt, "LdrUnregisterDllNotification");
    void *ck = NULL;
    HMODULE m;
    DWORD e;
    reg(0, (void *)on_dll_note, NULL, &ck);
    SetLastError(SEED);
    m = LoadLibraryW(L"cabinet.dll"); e = GetLastError();
    if (m) FreeLibrary(m);
    un(ck);
    SetLastError(e);
    return m != NULL;
}
static void CALLBACK on_inet(HINTERNET h, DWORD_PTR c, DWORD s, void *i, DWORD n) { (void)h; (void)c; (void)i; (void)n; if (s == INTERNET_STATUS_HANDLE_CREATED) boom(); }
static LONGLONG b_wininet(void)
{
    HINTERNET s = InternetOpenW(L"q1440", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0), c;
    InternetSetStatusCallbackW(s, on_inet);
    SetLastError(SEED);
    c = InternetConnectW(s, L"127.0.0.1", 9, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1);
    { DWORD e = GetLastError(); InternetCloseHandle(c); InternetCloseHandle(s); SetLastError(e); }
    return c != NULL;
}
static void CALLBACK on_http(void *h, DWORD_PTR c, DWORD s, void *i, DWORD n) { (void)h; (void)c; (void)i; (void)n; if (s == 0x800 /* HANDLE_CLOSING */) boom(); }
static LONGLONG b_winhttp(void)
{
    HMODULE m = LoadLibraryW(L"winhttp.dll");
    PF(void *, (WINAPI *op))(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD) = GET(m, "WinHttpOpen"); PF(void *, (WINAPI *con))(void *, const WCHAR *, WORD, DWORD) = GET(m, "WinHttpConnect");
    PF(void *, (WINAPI *cb))(void *, void *, DWORD, DWORD_PTR) = GET(m, "WinHttpSetStatusCallback"); PF(BOOL, (WINAPI *cl))(void *) = GET(m, "WinHttpCloseHandle");
    void *s = op(L"q1440", 1, NULL, NULL, 0), *c = con(s, L"127.0.0.1", 9, 0);
    LONGLONG r;
    cb(c, (void *)on_http, 0xFFFFFFFF, 0);
    { DWORD_PTR ctx = 1; PF(BOOL, (WINAPI *so))(void *, DWORD, void *, DWORD) = GET(m, "WinHttpSetOption"); so(c, 45, &ctx, sizeof ctx); }
    SetLastError(SEED);
    r = cl(c);
    return r;
}
static void NTAPI on_ipif(void *c, void *r, int t) { (void)r; (void)t; boom(); SetEvent(c); }
static LONGLONG b_ipif(void)
{
    HMODULE m = LoadLibraryW(L"iphlpapi.dll");
    PF(DWORD, (WINAPI *f))(int, void *, void *, BOOLEAN, HANDLE *) = GET(m, "NotifyIpInterfaceChange"); PF(DWORD, (WINAPI *c))(HANDLE) = GET(m, "CancelMibChangeNotify2");
    HANDLE n = NULL, e = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD r = f(0, (void *)on_ipif, e, TRUE, &n);
    WaitForSingleObject(e, 500);
    if (n) c(n);
    return r;
}
/* a jump instead of an exception */
static jmp_buf g_away;
static LRESULT CALLBACK jump_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_CREATE) { count(); if (InterlockedExchange(&g_raise, 0)) longjmp(g_away, 1); } return DefWindowProcW(h, m, w, l); }
static LONGLONG b_longjmp(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = jump_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q143j";
    RegisterClassW(&wc);
    SetLastError(SEED);
    if (setjmp(g_away)) return 4711;
    return CreateWindowExW(0, L"q143j", L"", WS_POPUP, 0, 0, 9, 9, NULL, NULL, wc.hInstance, NULL) != NULL;
}

static const struct { const char *name; LONGLONG (*fn)(void); int gui; } apis[] = {
    { "LoadLibraryW.DllMain.InitOnceExecuteOnce", b_dll_once, 0 }, { "LoadLibraryW.DllMain.program_try_that_declines.InitOnceExecuteOnce", b_dll_try, 0 }, { "LoadLibraryW.DllMain.EnumSystemLocalesEx", b_dll_locales, 0 },
    { "EnumResourceNamesW.InitOnceExecuteOnce", b_names_once, 0 }, { "EnumResourceNamesW.EnumSystemLocalesEx", b_names_locales, 0 }, { "EnumResourceNamesW.EnumWindows", b_names_windows, 0 }, { "EnumResourceNamesW.qsort", b_names_sort, 0 },
    { "EnumResourceLanguagesW", b_langs, 0 }, { "CryptMsgUpdate.InitOnceExecuteOnce", b_encode_once, 0 }, { "DispatchMessageW.TimerProc.InitOnceExecuteOnce", b_timer_once, 0 }, { "DispatchMessageW.TimerProc.SendMessageW", b_timer_send, 0 },
    { "UpdateWindow.WM_PAINT", b_paint_update, 1 }, { "DispatchMessageW.WM_PAINT", b_paint_dispatch, 1 }, { "RedrawWindow.WM_ERASEBKGND", b_erase, 1 }, { "SetWindowPos.WM_SIZE", b_size, 1 }, { "SetWindowPos.WM_WINDOWPOSCHANGING", b_poschanging, 1 },
    { "ShowWindow.WM_SHOWWINDOW", b_show, 1 }, { "SetWindowTextW.WM_SETTEXT", b_settext, 1 }, { "GetWindowTextW.WM_GETTEXT", b_gettext, 1 }, { "SetWindowLongW.WM_STYLECHANGED", b_stylechanged, 1 }, { "RedrawWindow_of_an_edit.WM_CTLCOLOREDIT", b_ctlcolor, 1 },
    { "SetWindowTextW_of_an_edit.WM_COMMAND", b_command, 1 }, { "GetClipboardData.WM_RENDERFORMAT", b_renderformat, 1 }, { "DispatchMessageW.WM_TIMER", b_timer_msg, 1 }, { "SendNotifyMessageW.same_thread", b_notify_msg, 1 }, { "SendMessageTimeoutW.same_thread", b_send_timeout, 1 },
    { "SendMessageCallbackW.the_callback", b_send_callback, 1 }, { "SendMessageW.same_thread.under_WH_CALLWNDPROC", b_send_under_hook, 1 }, { "SendMessageW.same_thread.under_WH_CALLWNDPROCRET", b_send_under_rethook, 1 },
    { "SendMessageW.WH_CALLWNDPROC_hook", b_hook_call, 1 }, { "SendMessageW.WH_CALLWNDPROCRET_hook", b_hook_ret, 1 }, { "CallMsgFilterW.WH_MSGFILTER_hook", b_hook_filter, 1 }, { "DestroyWindow.WH_CBT_hook", b_hook_cbt, 1 },
    { "PeekMessageW.SetWinEventHook", b_winevent, 1 }, { "SendMessageW.SetWindowSubclass", b_subclass, 1 }, { "TrackPopupMenu.WM_INITMENUPOPUP", b_menu_notify, 1 },
    { "TrySubmitThreadpoolCallback", b_pool, 0 }, { "QueueUserWorkItem", b_workitem, 0 }, { "CreateTimerQueueTimer.WT_EXECUTEINTIMERTHREAD", b_timerqueue, 0 }, { "RegisterWaitForSingleObject", b_regwait, 0 }, { "DPA_Sort", b_dpa, 0 },
    { "LoadLibraryW.LdrRegisterDllNotification", b_dllnote, 0 }, { "InternetConnectW.HANDLE_CREATED", b_wininet, 0 }, { "WinHttpCloseHandle.HANDLE_CLOSING", b_winhttp, 0 }, { "NotifyIpInterfaceChange.initial", b_ipif, 0 },
    { "CreateWindowExW.WM_CREATE.longjmp", b_longjmp, 1 },
};
