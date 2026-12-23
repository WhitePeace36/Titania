/*
 * sweep227_oracle.c - suite "q1440msgs": questions 260, 261 and 294.
 *   numbers  261  message numbers above C000 and above FFFF for PostMessage, PostThreadMessage, SendMessage and DispatchMessage
 *   unread   260  mouse, wheel, timer and 10000 posted messages for a focused window whose thread does not read, and what still arrives at a full queue
 *   keys     260  how many of 12000 key-downs an unread queue keeps
 *   zones    294  urlmon's zones while the Zones key is missing, closed to the user, or a link to itself
 * Zone helpers: sweep219_oracle.c. Frame and output: see q1440.h.
 */
#define groups groups219
#define main main219
#include "sweep219_oracle.c"
#undef groups
#undef main
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#endif
#undef SAY
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)

/* ==== 261 ==== */
static char n_log[600]; static int n_on;
static LRESULT CALLBACK n_proc(HWND w, UINT m, WPARAM a, LPARAM b) { if (n_on && a == 0x1440) { sprintf(n_log + strlen(n_log), " procedure:%08X(%llX,%llX)", m, (unsigned long long)a, (unsigned long long)b); return 0x77; } return DefWindowProcW(w, m, a, b); }
static HWND n_window(void) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = n_proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440num"; RegisterClassW(&c); return CreateWindowExW(0, L"q1440num", L"", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, c.hInstance, NULL); }
static HWND n_w; static UINT n_m; static volatile LONG n_done; static LRESULT n_r; static DWORD n_e; static int n_how;
static DWORD WINAPI n_other(void *p) { (void)p; SetLastError(SEED); if (n_how == 4) n_r = SendMessageW(n_w, n_m, 0x1440, 0x99); else if (n_how == 5) n_r = SendNotifyMessageW(n_w, n_m, 0x1440, 0x99); else { DWORD_PTR r = 0x55; n_r = SendMessageTimeoutW(n_w, n_m, 0x1440, 0x99, SMTO_NORMAL, 500, &r); } n_e = GetLastError(); InterlockedExchange(&n_done, 1); return 0; }
static void grp_numbers(int arg)
{
    static const UINT mn[] = { 0x400, 0x7F01, 0x7F02, 0x7FFF, 0xBFFF, 0xC000, 0xFFFF, 0x10000, 0x10400, 0x1FFFF, 0x20000, 0x7FFFFFFF, 0x80000000, 0x80000400, 0xFFFFFFFF }; static const char *const fn[] = { "PostMessageW", "PostMessageA", "PostThreadMessageW", "SendMessageW", "SendMessageW_from_another_thread", "SendNotifyMessageW_from_another_thread", "SendMessageTimeoutW_from_another_thread", "SendMessageA", "DispatchMessageW", "CallWindowProcW", "PostMessageW_to_another_process" }; int f, i; MSG m; (void)arg; n_w = n_window();
    for (f = 0; f < 11; f++) for (i = 0; i < 15; i++) if (CASE("%s.%08X", fn[f], mn[i])) {
        int k = 0; LONGLONG r; DWORD e, x; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {} n_log[0] = 0; n_on = 1; n_m = mn[i]; n_how = f; n_done = 0; if (f == 10) { HWND d = GetDesktopWindow(); if (mn[i] < 0x10000) { SKIPROW("not_to_a_foreign_window"); continue; } CALL(PostMessageW(d, mn[i], 0, 0)); ROW("(the desktop window)"); continue; }
        if (f == 0) CALL(PostMessageW(n_w, mn[i], 0x1440, 0x99)); else if (f == 1) CALL(PostMessageA(n_w, mn[i], 0x1440, 0x99)); else if (f == 2) CALL(PostThreadMessageW(GetCurrentThreadId(), mn[i], 0x1440, 0x99)); else if (f == 3) CALL(SendMessageW(n_w, mn[i], 0x1440, 0x99)); else if (f == 7) CALL(SendMessageA(n_w, mn[i], 0x1440, 0x99)); else if (f == 8) { memset(&m, 0, sizeof m); m.hwnd = n_w; m.message = mn[i]; m.wParam = 0x1440; m.lParam = 0x99; CALL(DispatchMessageW(&m)); } else if (f == 9) CALL(CallWindowProcW(n_proc, n_w, mn[i], 0x1440, 0x99));
        else { HANDLE t = CreateThread(NULL, 0, n_other, NULL, 0, NULL); DWORD t0 = GetTickCount(); while (!n_done && GetTickCount() - t0 < 2000) { MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) if (m.wParam == 0x1440) { sprintf(n_log + strlen(n_log), " queue:%08X", m.message); DispatchMessageW(&m); } } WaitForSingleObject(t, 1000); CloseHandle(t); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {} g_ret = n_done ? n_r : -1; g_err = n_e; g_exc = 0; }
        r = g_ret; e = g_err; x = g_exc; for (k = 0; k < 20 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); k++) if (m.wParam == 0x1440) { sprintf(n_log + strlen(n_log), " queue:%08X(%s)", m.message, m.hwnd == n_w ? "window" : m.hwnd ? "other" : "thread"); if (f < 2) DispatchMessageW(&m); } n_on = 0; g_ret = r; g_err = e; g_exc = x; ROW("arrived:%s", n_log[0] ? n_log : " nothing");
    }
}

/* ==== 260 ==== */
static HANDLE q_ready, q_go, q_step; static HWND q_w; static DWORD q_tid; static int q_fg, q_timer, q_order; static char q_out[2500]; static LONG q_focus; static int q_phase;
static LRESULT CALLBACK q_proc(HWND w, UINT m, WPARAM a, LPARAM b) { if (q_phase && (m == WM_SETFOCUS || m == WM_KILLFOCUS)) q_focus++; return DefWindowProcW(w, m, a, b); }
static void q_say(const char *f, ...) { va_list a; size_t n = strlen(q_out); va_start(a, f); vsnprintf(q_out + n, sizeof q_out - n, f, a); va_end(a); }
static int q_take(UINT lo, UINT hi) { MSG m; int n = 0; while (PeekMessageW(&m, NULL, lo, hi, PM_REMOVE)) { if (m.message == WM_QUIT) { q_say(" WM_QUIT_among_them"); break; } if (++n > 60000) break; if (m.message == WM_TIMER && n > 20) break; } return n; }
static void q_order_now(void)                  /* everything in the order in which it comes */
{
    MSG m; UINT last = 0; int run = 0, n = 0; q_say(" order:"); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_QUIT) { m.message = WM_QUIT; } if (++n > 60000) break; if (m.message == last) run++; else { if (last) q_say(" %04X*%d", last, run); last = m.message; run = 1; } if (m.message == WM_QUIT) break; if (m.message == WM_TIMER) { KillTimer(q_w, 1); KillTimer(q_w, 2); } if (m.message == WM_PAINT) ValidateRect(q_w, NULL); } if (last) q_say(" %04X*%d", last, run);
}
#ifdef Q227_PART
static void q_more(int what);
#else
#define q_more(what) (void)0
#endif
static DWORD WINAPI q_owner(void *p)
{
    WNDCLASSW c; MSG m; int i; (void)p; memset(&c, 0, sizeof c); c.lpfnWndProc = q_proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440unread"; RegisterClassW(&c); q_w = CreateWindowExW(WS_EX_TOPMOST, L"q1440unread", L"", WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL, NULL, c.hInstance, NULL); SetForegroundWindow(q_w); SetFocus(q_w); SetCursorPos(150, 150); for (i = 0; i < 20; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); } q_fg = GetForegroundWindow() == q_w && GetFocus() == q_w; q_phase = 1; if (q_timer) SetTimer(q_w, 1, 10, NULL); SetEvent(q_ready);
    for (;;) { WaitForSingleObject(q_go, INFINITE); if (!q_order) break; if (q_order == 1) { q_say(" moves=%d", q_take(WM_MOUSEMOVE, WM_MOUSEMOVE)); q_say(" buttons=%d", q_take(WM_LBUTTONDOWN, WM_MBUTTONDBLCLK)); q_say(" wheel=%d", q_take(WM_MOUSEWHEEL, WM_MOUSEWHEEL)); q_say(" keys=%d", q_take(WM_KEYFIRST, WM_KEYLAST)); q_say(" timers=%s", q_take(WM_TIMER, WM_TIMER) ? "some" : "none"); KillTimer(q_w, 1); q_say(" posted=%d", q_take(WM_APP, WM_APP)); q_say(" hotkeys=%d", q_take(WM_HOTKEY, WM_HOTKEY)); q_order_now(); }
        else if (q_order == 2) q_order_now(); else if (q_order == 7) { int d = 0, u = 0, x = 0; UINT last = 0; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_KEYDOWN) d++; else if (m.message == WM_KEYUP) u++; else x++; last = m.message; } q_say(" downs=%d ups=%d others=%d last=%04X", d, u, x, last); } else if (q_order == 3) { SetLastError(0); i = RegisterHotKey(q_w, 5, MOD_CONTROL, VK_F13); q_say(" RegisterHotKey=%d/%lu", i, GetLastError()); } else if (q_order == 4) { memset(&m, 0, sizeof m); m.hwnd = q_w; m.message = WM_KEYDOWN; m.wParam = 'A'; m.lParam = 0x1E0001; SetLastError(0); i = TranslateMessage(&m); q_say(" TranslateMessage=%d/%lu", i, GetLastError()); } else if (q_order == 5) { SetLastError(0); PostQuitMessage(9); q_say(" PostQuitMessage/%lu", GetLastError()); } else if (q_order == 6) { InvalidateRect(q_w, NULL, TRUE); SetTimer(q_w, 2, 10, NULL); Sleep(40); q_say(" invalidated,timer_set"); } else if (q_order >= 8) q_more(q_order);
        SetEvent(q_step); }
    DestroyWindow(q_w); SetEvent(q_step); return 0;
}
static void q_do(int what) { q_order = what; SetEvent(q_go); WaitForSingleObject(q_step, 6000); }
static void q_start(int timer) { q_out[0] = 0; q_timer = timer; q_focus = 0; q_phase = 0; q_ready = CreateEventW(NULL, 0, 0, NULL); q_go = CreateEventW(NULL, 0, 0, NULL); q_step = CreateEventW(NULL, 0, 0, NULL); CloseHandle(CreateThread(NULL, 0, q_owner, NULL, 0, &q_tid)); WaitForSingleObject(q_ready, 5000); }
static UINT q_mouse(int dx, int dy, DWORD fl, DWORD data) { INPUT in; memset(&in, 0, sizeof in); in.type = INPUT_MOUSE; in.mi.dx = dx; in.mi.dy = dy; in.mi.dwFlags = fl; in.mi.mouseData = data; return SendInput(1, &in, sizeof in); }
static UINT q_key(WORD vk, DWORD fl) { INPUT in; memset(&in, 0, sizeof in); in.type = INPUT_KEYBOARD; in.ki.wVk = vk; in.ki.dwFlags = fl; return SendInput(1, &in, sizeof in); }
static void q_fill(int most) { int i; DWORD e = 0; for (i = 0; i < most; i++) { SetLastError(0); if (!PostMessageW(q_w, WM_APP, (WPARAM)i, 0)) { e = GetLastError(); break; } } q_say(" posts_taken=%d", i); if (e) q_say("(then %lu)", e); }
static void grp_unread(int arg)
{
    static const char *const cn[] = { "the_question.taken_by_range", "the_question.taken_in_order", "the_question.no_timer.taken_in_order", "RegisterHotKey_and_its_key", "RegisterHotKey_before_the_filling", "TranslateMessage", "PostQuitMessage", "SetFocus_from_outside", "timer_and_paint", "input_only.two_moves_a_button_two_moves", "key_at_a_full_queue", "input_only.move_down_up_wheel_move", "input_only.move_down_up_wheel_move.30_ms_between", "input_only.wheel_move_wheel" }; int k; (void)arg;
    for (k = 0; k < 14; k++) if (k > 0 && k != 2 && (k < 3 || k > 9) && CASE("%s", cn[k])) {
        DWORD e; int r; q_start(k < 2);
        if (k < 3) { Sleep(30); q_say(" move=%u", q_mouse(5, 0, MOUSEEVENTF_MOVE, 0)); Sleep(30); q_fill(10000); q_say(" move=%u", q_mouse(0, 5, MOUSEEVENTF_MOVE, 0)); q_say(" down=%u", q_mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0)); q_say(" up=%u", q_mouse(0, 0, MOUSEEVENTF_LEFTUP, 0)); q_say(" wheel=%u", q_mouse(0, 0, MOUSEEVENTF_WHEEL, 120)); Sleep(50); SetLastError(0); r = PostMessageW(q_w, WM_APP, 1, 1); e = GetLastError(); q_say(" post_10001=%d/%lu;", r, e); q_do(k == 0 ? 1 : 2); }
        else if (k == 11 || k == 12) { int w = k == 12 ? 30 : 0; q_mouse(3, 0, MOUSEEVENTF_MOVE, 0); Sleep(w); q_mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0); Sleep(w); q_mouse(0, 0, MOUSEEVENTF_LEFTUP, 0); Sleep(w); q_mouse(0, 0, MOUSEEVENTF_WHEEL, 120); Sleep(w); q_mouse(0, 3, MOUSEEVENTF_MOVE, 0); Sleep(50); q_do(2); }
        else if (k == 13) { q_mouse(0, 0, MOUSEEVENTF_WHEEL, 120); q_mouse(3, 0, MOUSEEVENTF_MOVE, 0); q_mouse(0, 0, MOUSEEVENTF_WHEEL, 120); Sleep(50); q_do(2); }
        else if (k == 9) { q_mouse(3, 0, MOUSEEVENTF_MOVE, 0); q_mouse(3, 0, MOUSEEVENTF_MOVE, 0); q_mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0); q_mouse(0, 0, MOUSEEVENTF_LEFTUP, 0); q_mouse(0, 3, MOUSEEVENTF_MOVE, 0); q_mouse(0, 3, MOUSEEVENTF_MOVE, 0); Sleep(50); q_do(2); }
        else { if (k == 4) q_do(3); q_fill(20000); if (k == 3) q_do(3); if (k == 3 || k == 4) { q_key(VK_CONTROL, 0); q_key(VK_F13, 0); q_key(VK_F13, KEYEVENTF_KEYUP); q_key(VK_CONTROL, KEYEVENTF_KEYUP); Sleep(50); } if (k == 5) q_do(4); if (k == 6) q_do(5); if (k == 7) { AttachThreadInput(GetCurrentThreadId(), q_tid, TRUE); SetLastError(0); { HWND o_ = SetFocus(NULL), n_ = NULL; e = GetLastError(); (void)n_; q_say(" SetFocus(NULL)_returned=%s/%lu", o_ == q_w ? "the_window" : o_ ? "other" : "NULL", e); } AttachThreadInput(GetCurrentThreadId(), q_tid, FALSE); q_say(" focus_messages_so_far=%ld", q_focus); } if (k == 8) q_do(6); if (k == 10) { q_key('B', 0); q_key('B', KEYEVENTF_KEYUP); Sleep(50); } q_say(";"); if (k == 6) { q_do(2); q_say("; and again"); } q_do(2); q_say(" focus_messages=%ld", q_focus); }
        q_order = 0; SetEvent(q_go); WaitForSingleObject(q_step, 3000); g_ret = 0; g_exc = 0; g_err = SEED; ROW("focused=%d%s", q_fg, q_out); NEXT_PROCESS();
    }
}
static void grp_keys(int arg)
{
    static INPUT in[12000]; static const char *const kn[] = { "one_call_with_12000", "12000_calls", "12000_downs_and_ups_in_turn.one_call", "12000_moves.12000_calls", "one_call_with_12000.after_9000_posts" }; int k, i; (void)arg;
    for (k = 0; k < 5; k++) if (CASE("%s", kn[k])) {
        UINT s = 0; DWORD e; q_start(0); if (k == 4) q_fill(9000); memset(in, 0, sizeof in); for (i = 0; i < 12000; i++) { in[i].type = INPUT_KEYBOARD; in[i].ki.wVk = 'A'; if (k == 2 && (i & 1)) in[i].ki.dwFlags = KEYEVENTF_KEYUP; if (k == 3) { memset(&in[i], 0, sizeof *in); in[i].type = INPUT_MOUSE; in[i].mi.dwFlags = MOUSEEVENTF_MOVE; in[i].mi.dx = i & 1 ? 1 : -1; } } SetLastError(0); if (k == 1 || k == 3) for (i = 0; i < 12000; i++) s += SendInput(1, in + i, sizeof *in); else s = SendInput(12000, in, sizeof *in); e = GetLastError(); Sleep(200); q_say(" SendInput=%u/%lu GetAsyncKeyState_down=%d", s, e, GetAsyncKeyState('A') < 0); q_key('A', KEYEVENTF_KEYUP); Sleep(50); q_do(k == 2 ? 7 : 2); q_order = 0; SetEvent(q_go); WaitForSingleObject(q_step, 3000); g_ret = 0; g_exc = 0; g_err = SEED; ROW("focused=%d%s", q_fg, q_out); NEXT_PROCESS();
    }
}

/* ==== 294 ==== */
static LONG rn(HKEY k, const WCHAR *from, const WCHAR *to) { PF(LONG, (WINAPI *f))(HKEY, const WCHAR *, const WCHAR *) = GET(GetModuleHandleW(L"advapi32.dll"), "RegRenameKey"); return f ? f(k, from, to) : 9999; }
static LONG z_shut_key(int shut) { HKEY k; LONG e; SECURITY_DESCRIPTOR sd; static union { ACL l; BYTE room[200]; } u_a; static BYTE old[2000]; static int have; DWORD n = sizeof old; if (shut) { e = RegOpenKeyExW(HKEY_CURRENT_USER, ZIS L"\\Zones", 0, READ_CONTROL | WRITE_DAC, &k); if (e) return e; have = !RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, (SECURITY_DESCRIPTOR *)old, &n); { static SID ev = { 1, 1, { { 0, 0, 0, 0, 0, 1 } }, { 0 } }; InitializeAcl(&u_a.l, sizeof u_a, ACL_REVISION); AddAccessAllowedAce(&u_a.l, ACL_REVISION, READ_CONTROL | WRITE_DAC | DELETE, &ev); } InitializeSecurityDescriptor(&sd, 1); SetSecurityDescriptorDacl(&sd, TRUE, &u_a.l, FALSE); e = have ? RegSetKeySecurity(k, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, &sd) : 1; RegCloseKey(k); return e; } e = RegOpenKeyExW(HKEY_CURRENT_USER, ZIS L"\\Zones", 0, WRITE_DAC, &k); if (e) return e; e = have ? RegSetKeySecurity(k, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, (SECURITY_DESCRIPTOR *)old) : 1; RegCloseKey(k); return e; }
static void grp_zones(int arg)
{
    static const char *const sn[] = { "as_it_is", "Zones_missing", "Zones_closed_to_the_user", "Zones_is_a_link_to_itself", "ZoneMap_missing" }, *const fn[] = { "MapUrlToZone", "GetSecurityId", "ProcessUrlAction_1400" }, *const un[] = { "mapped", "not_mapped", "file", "file_UNC" }; static const WCHAR *const u[] = { L"http://zone1440c.example/", L"http://other1440.example/", L"file:///C:/x.htm", L"file://server1440/share/x.htm" }; int s, f, j; (void)arg; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; }
    for (s = 0; s < 5; s++) for (f = 0; f < 3; f++) for (j = 0; j < 4; j++) if (CASE("%s.%s.%s", sn[s], fn[f], un[j])) {
        IInternetSecurityManager *m = NULL; HRESULT hc; LONG le = 0, oe; HKEY k; DWORD zone = 2, q = 0x55555555, cb = 400; BYTE id[400]; char o[300] = ""; if (s != 4) { RegCreateKeyExW(HKEY_CURRENT_USER, ZDOM, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL); RegSetValueExW(k, L"http", 0, REG_DWORD, (BYTE *)&zone, 4); RegCloseKey(k); } CoInitialize(NULL); link_away();
        if (s == 1 || s == 4) { if (!RegOpenKeyExW(HKEY_CURRENT_USER, ZIS, 0, KEY_ALL_ACCESS, &k)) { le = s == 1 ? rn(k, L"Zones", L"Zones_q1440") : rn(k, L"ZoneMap", L"ZoneMap_q1440"); RegCloseKey(k); } } else if (s == 2) le = z_shut_key(1); else if (s == 3) le = link_to_itself(); oe = RegOpenKeyExW(HKEY_CURRENT_USER, s == 4 ? ZIS L"\\ZoneMap" : ZIS L"\\Zones", 0, KEY_READ, &k); if (!oe) RegCloseKey(k);
        hc = CoInternetCreateSecurityManager(NULL, &m, 0); memset(id, 0, sizeof id); if (FAILED(hc) || !m) CALL(hc); else if (f == 0) CALL(m->lpVtbl->MapUrlToZone(m, u[j], &q, 0)); else if (f == 1) CALL(m->lpVtbl->GetSecurityId(m, u[j], id, (void *)&cb, 0)); else CALL(m->lpVtbl->ProcessUrlAction(m, u[j], 0x1400, (BYTE *)&q, 4, NULL, 0, PUAF_NOUI, 0));
        { LONGLONG r = g_ret; DWORD x = g_exc; if (f == 1) { if (!r) { memcpy(&q, id + (cb >= 4 && cb <= 400 ? cb - 4 : 0), 4); SAY("size=%lu zone=%lX", cb, q); } else SAY("size=%lu", cb); } else SAY("%s=%lX", f ? "policy" : "zone", q); if (s == 1 && !le && !RegOpenKeyExW(HKEY_CURRENT_USER, ZIS, 0, KEY_ALL_ACCESS, &k)) { HKEY z; LONG ze = RegOpenKeyExW(k, L"Zones", 0, KEY_READ, &z); if (!ze) RegCloseKey(z); SAY(" made_again=%s", ze ? "no" : "yes"); if (!ze) RegDeleteTreeW(k, L"Zones"); RegCloseKey(k); } if (s == 1 || s == 3) link_away(); if (s == 4 && !RegOpenKeyExW(HKEY_CURRENT_USER, ZIS, 0, KEY_ALL_ACCESS, &k)) { if (!le) RegDeleteTreeW(k, L"ZoneMap"); rn(k, L"ZoneMap_q1440", L"ZoneMap"); RegCloseKey(k); } if (s == 2) SAY(" put_back=%ld", z_shut_key(0)); g_ret = r; g_exc = x; } ROWST("%s set=%ld opening_the_key=%ld create=%08lX", o, le, oe, (unsigned long)hc); NEXT_PROCESS();
    }
}
/* ---- timers of one thread: which of several that are due comes first, and when does the tick after a late one come ---- */
static HWND t_win(void) { return CreateWindowExW(0, L"STATIC", L"q", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL); }
static int t_take(HWND a, char *o, int most) { MSG m; int n = 0; while (n < most && PeekMessageW(&m, NULL, WM_TIMER, WM_TIMER, PM_REMOVE)) { sprintf(o + strlen(o), "%s%s%lu", n ? "," : "", !m.hwnd ? "thread:" : m.hwnd == a ? "" : "B", m.hwnd ? (unsigned long)m.wParam : 0); n++; } if (!n) strcat(o, "none"); return n; }
static void grp_timers(int arg)
{
    static const struct { const char *n; int id[4], ms[4], again, wait, two; } c[] = {
        { "1_100ms,2_50ms,3_200ms.taken_after_450", { 1, 2, 3 }, { 100, 50, 200 }, 0, 450, 0 }, { "1,2,3_50ms.taken_after_200", { 1, 2, 3 }, { 50, 50, 50 }, 0, 200, 0 }, { "3,2,1_50ms.taken_after_200", { 3, 2, 1 }, { 50, 50, 50 }, 0, 200, 0 },
        { "1_200ms,2_100ms.taken_after_250", { 1, 2 }, { 200, 100 }, 0, 250, 0 }, { "1_100ms,2_200ms.taken_after_250", { 1, 2 }, { 100, 200 }, 0, 250, 0 }, { "1,2_100ms.1_set_again_after_50.taken_after_250", { 1, 2 }, { 100, 100 }, 1, 200, 0 }, { "1,2,3_100ms.2_set_again_after_50.taken_after_250", { 1, 2, 3 }, { 100, 100, 100 }, 2, 200, 0 },
        { "A1_100ms,B2_50ms.taken_after_250", { 1, 2 }, { 100, 50 }, 0, 250, 1 }, { "A1_50ms,B2_100ms.taken_after_250", { 1, 2 }, { 50, 100 }, 0, 250, 1 }, { "1_200ms_due,2_100ms_due_just_now.taken_after_310", { 1, 2 }, { 200, 300 }, 0, 310, 0 } };
    static const int late[][2] = { { 300, 0 }, { 300, 400 }, { 300, 550 }, { 300, 650 }, { 300, 1000 }, { 100, 150 }, { 100, 950 } }; int i, k; HWND a = t_win(), b = t_win(); (void)arg;
    for (k = 0; k < 10; k++) { char o[300] = ""; if (!CASE("order.%s", c[k].n)) continue; for (i = 0; i < 4 && c[k].id[i]; i++) SetTimer(c[k].two && i ? b : a, (UINT_PTR)c[k].id[i], (UINT)c[k].ms[i], NULL); if (c[k].again) { Sleep(50); SetTimer(a, (UINT_PTR)c[k].again, 100, NULL); } Sleep((DWORD)c[k].wait); t_take(a, o, 12); strcat(o, " then_after_the_wait_again:"); Sleep((DWORD)c[k].wait); t_take(a, o, 12); for (i = 1; i < 4; i++) { KillTimer(a, (UINT_PTR)i); KillTimer(b, (UINT_PTR)i); } g_ret = 0; g_err = SEED; ROW("%s", o); }
    for (k = 0; k < 7; k++) { MSG m; LARGE_INTEGER f, t0, t; int ms[5], n; char o[200] = ""; if (!CASE("late.%d_ms.first_asked_after_%d", late[k][0], late[k][1])) continue; QueryPerformanceFrequency(&f); Sleep(20); QueryPerformanceCounter(&t0); SetTimer(a, 1, (UINT)late[k][0], NULL); Sleep((DWORD)late[k][1]); for (n = 0; n < 5 && GetMessageW(&m, NULL, WM_TIMER, WM_TIMER) > 0; n++) { QueryPerformanceCounter(&t); ms[n] = (int)((t.QuadPart - t0.QuadPart) * 1000 / f.QuadPart); } KillTimer(a, 1); for (i = 0; i < n; i++) sprintf(o + strlen(o), "%d ", (ms[i] + 25) / 50 * 50); strcat(o, "(in ms:"); for (i = 0; i < n; i++) sprintf(o + strlen(o), " %d", ms[i]); g_ret = n; g_err = SEED; ROW("%s)", o); }
}
#ifndef Q227_PART
static const Group groups[] = { { "unread2", grp_unread, 0, 0, 25000 }, { "timers", grp_timers, 0, 0, 30000 }, { "zones2", grp_zones, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)main219; (void)grp_env; (void)grp_numbers; (void)grp_keys; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440msgs"); }
#endif
