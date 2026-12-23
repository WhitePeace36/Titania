/*
 * sweep249_oracle.c - suite "q1440queue": question 301 (message queue): a focused window whose thread does not read, and message numbers above FFFF.
 *   repeat  (a) five downs of one key: how many WM_KEYDOWN with which lParam, and what TranslateMessage makes of them
 *   raw     (b) 9000 to 25000 moves for a window that asked for WM_INPUT
 *   lost    (c) (d) one move, then 10000 key events; and a key held down while another one goes up and down 12000 times
 *   high    (e) number 20000h for the calls that sweep227 did not ask
 *   filter  (f) GetMessage for WM_TIMER only while 10000 posted messages wait
 *   wheel   several wheel events before the window reads: wParam of each WM_MOUSEWHEEL
 * Window and thread: sweep227_oracle.c. Frame and output: see q1440.h.
 */
#define Q227_PART
#include "sweep227_oracle.c"
static HWND m_other;
static int raw(USHORT usage) { RAWINPUTDEVICE d; d.usUsagePage = 1; d.usUsage = usage; d.dwFlags = 0; d.hwndTarget = q_w; return RegisterRawInputDevices(&d, 1, sizeof d); }
static void q_more(int what)
{
    MSG m; int i, n = 0;
    if (what == 8) {                                    /* every message, keys through TranslateMessage */
        while (n < 45 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { n++; if (m.message == WM_INPUT) { q_say(" WM_INPUT"); continue; } q_say(" %04X(%llX,%08lX)", m.message, (unsigned long long)m.wParam, m.message >= WM_MOUSEFIRST && m.message <= WM_MOUSELAST ? 0ul : (DWORD)m.lParam); if (m.message == WM_KEYDOWN || m.message == WM_KEYUP) TranslateMessage(&m); }
        if (n == 45) q_say(" ...");
    } else if (what == 9) q_say(" RegisterRawInputDevices(keyboard)=%d", raw(6)); else if (what == 10) q_say(" RegisterRawInputDevices(mouse)=%d", raw(2));
    else if (what == 11) {                              /* WM_INPUT of the mouse: number and sums */
        int bad = 0, moves = 0, big = 0; LONGLONG sum = 0; LONG first = 0, last = 0, most = 0; RAWINPUT ri; UINT cb; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_MOUSEMOVE) { moves++; continue; } if (m.message != WM_INPUT) continue; cb = sizeof ri; if ((int)GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, &cb, sizeof(RAWINPUTHEADER)) <= 0) { bad++; continue; } last = ri.data.mouse.lLastX; if (!n++) first = last; if (last > most) most = last; if (last != 1) big++; sum += last; } q_say(" WM_INPUT=%d without_data=%d sum_of_lLastX=%lld first=%ld last=%ld largest=%ld not_1=%d WM_MOUSEMOVE=%d", n, bad, sum, first, last, most, big, moves);
    } else if (what == 12) {                            /* what is there, and what is at both ends */
        int moves = 0, downs = 0, ups = 0, x = 0; MSG f, l; memset(&f, 0, sizeof f); memset(&l, 0, sizeof l); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (!n++) f = m; l = m; if (m.message == WM_MOUSEMOVE) moves++; else if (m.message == WM_KEYDOWN) downs++; else if (m.message == WM_KEYUP) ups++; else x++; } q_say(" moves=%d downs=%d ups=%d others=%d first=%04X(%llX) last=%04X(%llX)", moves, downs, ups, x, f.message, (unsigned long long)(f.message == WM_MOUSEMOVE ? 0 : f.wParam), l.message, (unsigned long long)l.wParam);
    } else if (what == 13) {
        int b[3] = { 0, 0, 0 }, a = 0; q_say(" GetKeyState(B)_before_reading=%04X", (WORD)GetKeyState('B')); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (m.wParam == 'B' && m.message == WM_KEYDOWN) b[0]++; else if (m.wParam == 'B' && m.message == WM_KEYUP) b[1]++; else if (m.wParam == 'A') a++; else b[2]++; } q_say(" B_down=%d B_up=%d A=%d others=%d GetKeyState(B)=%04X GetKeyState(A)=%04X", b[0], b[1], a, b[2], (WORD)GetKeyState('B'), (WORD)GetKeyState('A'));
    } else if (what == 14 || what == 15) { SetTimer(q_w, 7, 10, NULL); if (what == 14) Sleep(60); q_say(" asking"); i = GetMessageW(&m, NULL, WM_TIMER, WM_TIMER); q_say(" GetMessage=%d message=%04X id=%llu", i, m.message, (unsigned long long)m.wParam); KillTimer(q_w, 7);
    } else if (what == 16) { i = GetMessageW(&m, q_w, WM_PAINT, WM_PAINT); q_say(" GetMessage=%d message=%04X", i, m.message); ValidateRect(q_w, NULL); }
    (void)m_other;
}
static void q_end(int wait) { q_order = 0; SetEvent(q_go); if (wait) WaitForSingleObject(q_step, 3000); g_ret = 0; g_exc = 0; g_err = SEED; ROW("focused=%d%s", q_fg, q_out); NEXT_PROCESS(); }
static void q_downs(int n, int up) { int i; for (i = 0; i < n; i++) { q_key('A', 0); if (up) q_key('A', KEYEVENTF_KEYUP); } }
static void grp_repeat(int arg)
{
    static const char *const cn[] = { "5_downs", "5_downs.one_call", "5_downs.30_ms_between", "5_downs_and_an_up", "2_downs.another_key.3_downs", "2_downs.mouse_button.3_downs", "2_downs.mouse_move.3_downs", "2_downs.posted_message.3_downs", "2_downs.posted_WM_KEYDOWN.3_downs", "5_downs.WM_INPUT_asked_for", "3_downs_with_ups", "2_downs.read.3_downs", "5_downs.scan_code_set", "5_downs_of_an_extended_key", "5_downs_with_ALT", "3_downs.PM_NOREMOVE.2_downs" }; int k, i; (void)arg;
    for (k = 0; k < 16; k++) if (CASE("%s", cn[k])) {
        q_start(0); if (k == 9) q_do(9);
        if (k == 1) { INPUT in[5]; memset(in, 0, sizeof in); for (i = 0; i < 5; i++) { in[i].type = INPUT_KEYBOARD; in[i].ki.wVk = 'A'; } SendInput(5, in, sizeof *in); } else if (k == 2) for (i = 0; i < 5; i++) { q_key('A', 0); Sleep(30); } else if (k == 10) q_downs(3, 1); else if (k >= 12 && k <= 14) { INPUT in; if (k == 14) q_key(VK_MENU, 0); memset(&in, 0, sizeof in); in.type = INPUT_KEYBOARD; in.ki.wVk = k == 13 ? VK_RIGHT : 'A'; in.ki.wScan = k == 13 ? 0x4D : 0x1E; in.ki.dwFlags = k == 13 ? KEYEVENTF_EXTENDEDKEY : 0; for (i = 0; i < 5; i++) SendInput(1, &in, sizeof in); if (k == 14) { q_key('A', KEYEVENTF_KEYUP); q_key(VK_MENU, KEYEVENTF_KEYUP); } }
        else if (k == 0 || k == 3 || k == 9) q_downs(5, 0); else if (k == 15) { MSG m; (void)m; q_downs(3, 0); Sleep(30); q_downs(2, 0); } else { q_downs(2, 0); if (k == 4) { q_key('B', 0); q_key('B', KEYEVENTF_KEYUP); } else if (k == 5) { q_mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0); q_mouse(0, 0, MOUSEEVENTF_LEFTUP, 0); } else if (k == 6) q_mouse(3, 0, MOUSEEVENTF_MOVE, 0); else if (k == 7) PostMessageW(q_w, WM_APP, 7, 7); else if (k == 8) PostMessageW(q_w, WM_KEYDOWN, 'A', 0x1E0001); else if (k == 11) { Sleep(50); q_do(8); q_say(" |"); } q_downs(3, 0); }
        if (k == 3) q_key('A', KEYEVENTF_KEYUP); Sleep(50); q_do(8); q_key('A', KEYEVENTF_KEYUP); q_key(VK_RIGHT, KEYEVENTF_KEYUP); q_end(1);
    }
}
static void grp_raw(int arg)
{
    static const int n[] = { 100, 9000, 10000, 10001, 12000, 25000 }; int k, i, w; (void)arg;
    for (w = 0; w < 2; w++) for (k = 0; k < 6; k++) if (CASE("%d_moves_of_1.%s", n[k], w ? "one_call" : "a_call_for_each")) { UINT s = 0; q_start(0); q_do(10); if (w) { INPUT *in = calloc(n[k], sizeof *in); for (i = 0; i < n[k]; i++) { in[i].type = INPUT_MOUSE; in[i].mi.dwFlags = MOUSEEVENTF_MOVE; in[i].mi.dx = 1; } s = SendInput(n[k], in, sizeof *in); } else for (i = 0; i < n[k]; i++) s += q_mouse(1, 0, MOUSEEVENTF_MOVE, 0); q_say(" sent=%u", s); Sleep(300); q_do(11); q_end(1); }
}
static void grp_lost(int arg)
{
    static const char *const cn[] = { "a_move_then_10000_key_events", "a_move_then_9998_key_events", "a_move_then_12000_key_events", "a_button_then_12000_key_events", "B_held_while_A_goes_down_and_up_12000_times", "B_held_while_A_goes_down_and_up_4000_times", "12000_events_of_A_then_Z" }; int k, i; (void)arg;
    for (k = 0; k < 7; k++) if (CASE("%s", cn[k])) {
        static const int ev[] = { 10000, 9998, 12000, 12000, 24000, 8000, 12000 }; UINT s = 0; q_start(0); if (k < 3) q_mouse(5, 0, MOUSEEVENTF_MOVE, 0); if (k == 3) { q_mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0); q_mouse(0, 0, MOUSEEVENTF_LEFTUP, 0); } if (k == 4 || k == 5) q_key('B', 0);
        for (i = 0; i < ev[k]; i++) s += q_key('A', i & 1 ? KEYEVENTF_KEYUP : 0); if (k == 4 || k == 5) q_key('B', KEYEVENTF_KEYUP); if (k == 6) q_key('Z', 0); q_say(" sent=%u GetAsyncKeyState(B)=%04X", s, GetAsyncKeyState('B') & 0x8000); Sleep(300); q_do(k == 4 || k == 5 ? 13 : 12); if (k == 6) q_key('Z', KEYEVENTF_KEYUP); q_end(1);
    }
}
static volatile LONG h_back; static void CALLBACK h_cb(HWND w, UINT m, ULONG_PTR d, LRESULT r) { (void)w; (void)m; (void)d; (void)r; h_back++; }
static DWORD WINAPI h_thread(void *p)
{
    int f = (int)(ULONG_PTR)p; DWORD_PTR r = 0x55; DWORD to = BSM_APPLICATIONS; HWND w = f >= 20 ? HWND_BROADCAST : n_w; SetLastError(SEED);
    switch (f % 20) { case 0: n_r = SendMessageCallbackW(w, n_m, 0x1440, 0x99, h_cb, 1); break; case 1: n_r = SendMessageCallbackA(w, n_m, 0x1440, 0x99, h_cb, 1); break; case 2: n_r = SendMessageTimeoutW(w, n_m, 0x1440, 0x99, SMTO_NORMAL, 500, &r); break; case 3: n_r = SendMessageTimeoutA(w, n_m, 0x1440, 0x99, SMTO_NORMAL, 500, &r); break; case 4: n_r = SendNotifyMessageA(w, n_m, 0x1440, 0x99); break; case 5: n_r = BroadcastSystemMessageW(BSF_POSTMESSAGE, &to, n_m, 0x1440, 0x99); break; case 6: n_r = BroadcastSystemMessageA(BSF_POSTMESSAGE, &to, n_m, 0x1440, 0x99); break; case 7: n_r = BroadcastSystemMessageW(BSF_FORCEIFHUNG | BSF_NOHANG, &to, n_m, 0x1440, 0x99); break; case 8: n_r = PostMessageW(w, n_m, 0x1440, 0x99); break; default: n_r = SendMessageW(w, n_m, 0x1440, 0x99); }
    n_e = GetLastError(); if (r != 0x55) q_say(" result=%llX", (unsigned long long)r); { MSG m; DWORD t0 = GetTickCount(); if (f % 20 < 2) while (GetTickCount() - t0 < 200) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {} Sleep(5); } } InterlockedExchange(&n_done, 1); return 0;
}
static void grp_high(int arg)
{
    static const char *const fn[] = { "SendMessageCallbackW", "SendMessageCallbackA", "SendMessageTimeoutW", "SendMessageTimeoutA", "SendNotifyMessageA", "BroadcastSystemMessageW.POSTMESSAGE", "BroadcastSystemMessageA.POSTMESSAGE", "BroadcastSystemMessageW.sent", "PostMessageW", "SendMessageW" }; static const UINT mn[] = { 0x1FFFF, 0x20000, 0x80000400 }; int f, i, k; MSG m; (void)arg; n_w = n_window();
    for (f = 0; f < 30; f++) for (i = 0; i < 3; i++) if (f < 10 || (f >= 20 && i < 2 /* not 400h to every window of the machine, should the upper half be dropped */)) if (CASE("%s%s.%X", fn[f % 10], f < 10 ? "" : ".HWND_BROADCAST", mn[i])) { HANDLE t; DWORD t0 = GetTickCount(); if (f >= 25 && f <= 27) { SKIPROW("has_no_window"); continue; } q_out[0] = n_log[0] = 0; n_on = 1; n_m = mn[i]; n_done = 0; h_back = 0; n_r = -1; t = CreateThread(NULL, 0, h_thread, (void *)(ULONG_PTR)f, 0, NULL); while (!n_done && GetTickCount() - t0 < 4000) { MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT); for (k = 0; k < 20 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); k++) if (m.wParam == 0x1440) { sprintf(n_log + strlen(n_log), " queue:%08X", m.message); DispatchMessageW(&m); } } WaitForSingleObject(t, 500); CloseHandle(t); Sleep(20); for (k = 0; k < 20 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); k++) if (m.wParam == 0x1440) { sprintf(n_log + strlen(n_log), " queue:%08X", m.message); DispatchMessageW(&m); } n_on = 0; g_ret = n_done ? n_r : -1; g_err = n_e; g_exc = 0; ROW("came_back=%ld callback=%ld%s arrived:%s", n_done, h_back, q_out, n_log[0] ? n_log : " nothing"); if (!n_done) NEXT_PROCESS(); }
    for (i = 0; i < 3; i++) for (f = 0; f < 3; f++) if (CASE("%s.%X", f == 0 ? "DispatchMessageA" : f == 1 ? "DispatchMessageW" : "PostThreadMessageA", mn[i])) { LONGLONG r; DWORD e, x; n_log[0] = 0; n_on = 1; memset(&m, 0, sizeof m); m.hwnd = n_w; m.message = mn[i]; m.wParam = 0x1440; m.lParam = 0x99; if (f == 0) CALL(DispatchMessageA(&m)); else if (f == 1) CALL(DispatchMessageW(&m)); else CALL(PostThreadMessageA(GetCurrentThreadId(), mn[i], 0x1440, 0x99)); r = g_ret; e = g_err; x = g_exc; for (k = 0; k < 20 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); k++) if (m.wParam == 0x1440) sprintf(n_log + strlen(n_log), " queue:%08X", m.message); n_on = 0; g_ret = r; g_err = e; g_exc = x; ROW("arrived:%s", n_log[0] ? n_log : " nothing"); }
}
static DWORD WINAPI f_do(void *p) { q_do((int)(ULONG_PTR)p); return 0; }
static void grp_filter(int arg)
{
    static const char *const cn[] = { "timer_due.nothing_waits", "timer_due.100_posted", "timer_due.10000_posted", "timer_not_due_yet.10000_posted", "paint.10000_posted", "timer_due.10000_posted.and_one_more_try" }; int k; (void)arg;
    for (k = 0; k < 6; k++) if (CASE("%s", cn[k])) { HANDLE t; DWORD w, e = 0; int r = -1; q_start(0); if (k == 1) q_fill(100); else if (k) q_fill(10000); if (k == 5) { SetLastError(0); r = PostMessageW(q_w, WM_APP, 1, 1); e = GetLastError(); q_say(" post_10001=%d/%lu", r, e); } if (k == 4) InvalidateRect(q_w, NULL, TRUE); t = CreateThread(NULL, 0, f_do, (void *)(ULONG_PTR)(k == 4 ? 16 : k == 3 ? 15 : 14), 0, NULL); w = WaitForSingleObject(t, 2500); q_say(w ? " DID_NOT_COME_BACK_in_2.5_s" : " came_back"); if (!w) q_do(2); q_end(!w); }
}
static void grp_wheel(int arg)
{
    enum { M = 1000, L, P, H, S };      /* a move, a button, a posted message, a step of the horizontal wheel, a pause */
    static const struct { const char *n; int e[9]; } c[] = { { "120", { 120 } }, { "120,120", { 120, 120 } }, { "120_five_times", { 120, 120, 120, 120, 120 } }, { "120,-120", { 120, -120 } }, { "120,-120,120", { 120, -120, 120 } }, { "40,40,40", { 40, 40, 40 } }, { "120,move,120", { 120, M, 120 } }, { "120,move,-120", { 120, M, -120 } }, { "120,button,120", { 120, L, 120 } }, { "120,posted_message,120", { 120, P, 120 } }, { "120,horizontal,120", { 120, H, 120 } }, { "horizontal,horizontal", { H, H } }, { "120,30_ms,120", { 120, S, 120 } }, { "move,120,move,120,move", { M, 120, M, 120, M } } }; int k, i; (void)arg;
    for (k = 0; k < 14; k++) if (CASE("%s", c[k].n)) { q_start(0); for (i = 0; i < 9 && c[k].e[i]; i++) switch (c[k].e[i]) { case M: q_mouse(3, 0, MOUSEEVENTF_MOVE, 0); break; case L: q_mouse(0, 0, MOUSEEVENTF_LEFTDOWN, 0); q_mouse(0, 0, MOUSEEVENTF_LEFTUP, 0); break; case P: PostMessageW(q_w, WM_APP, 7, 7); break; case H: q_mouse(0, 0, 0x1000 /* HWHEEL */, 120); break; case S: Sleep(30); break; default: q_mouse(0, 0, MOUSEEVENTF_WHEEL, c[k].e[i]); } Sleep(60); q_do(8); q_end(1); }
    if (CASE("120_400_times")) { q_start(0); for (i = 0; i < 400; i++) q_mouse(0, 0, MOUSEEVENTF_WHEEL, 120); Sleep(60); q_do(8); q_end(1); }
}
static const Group groups[] = { { "wheel", grp_wheel, 0, 0, 14000 }, { "repeat", grp_repeat, 0, 0, 20000 }, { "raw", grp_raw, 0, 0, 22000 }, { "lost", grp_lost, 0, 0, 14000 }, { "high", grp_high, 0, 0, 14000 }, { "filter", grp_filter, 0, 0, 13000 } };
int main(int argc, char **argv) { (void)main219; (void)grp_env; (void)grp_numbers; (void)grp_unread; (void)grp_keys; (void)grp_zones; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440queue"); }
