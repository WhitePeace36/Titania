/*
 * sweep234_oracle.c - suite "q1440layer2": questions 290, 291 and 292, windows of UpdateLayeredWindow.
 *   kids     a plain or a layered child, of this or of another process, in a window of UpdateLayeredWindow and in a plain one, step by step
 *   kept     the picture of UpdateLayeredWindow over minimize, hide and a change of size
 * Pixels are read from the screen: "back" is the window behind, "parent" the window's own picture, "first" what the child drew.
 * ".aware": a copy of this program with a Windows 10 manifest. Helpers: sweep121_oracle.c. Frame and output: see q1440.h.
 */
#define Q121_PART
#include "sweep121_oracle.c"
static COLORREF dot(HWND h, int x, int y) { POINT o; HDC s = GetDC(NULL), dc; HBITMAP bm; DWORD *px; COLORREF c; o.x = o.y = 0; ClientToScreen(h, &o); dc = dib(RGB(1, 2, 3), &bm, &px); BitBlt(dc, 0, 0, 1, 1, s, o.x + x, o.y + y, SRCCOPY); GdiFlush(); c = PX(px, 0, 0); ReleaseDC(NULL, s); DeleteDC(dc); DeleteObject(bm); return c; }
static void settle(void) { pump(60); if (g_flush) { g_flush(); g_flush(); } pump(15); }
static void look(const char *l, HWND h) { settle(); LOG("%s=%s ", l, colour(dot(h, 40, 40))); }
static long k_err;
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    PAINTSTRUCT ps; HDC d; long e = -1; BOOL r;
    switch (m) {
    case WM_ERASEBKGND: return 1; case WM_PAINT: BeginPaint(h, &ps); EndPaint(h, &ps); return 0;
    case WM_APP + 2: d = GetDC(h); ReleaseDC(h, d); GdiFlush(); return 1; case WM_APP + 3: paint(h, GREEN); return 1;
    case WM_APP + 4: r = ulw(h, GREEN, 60, 40, 0, &e); return r ? 1 : 1000 + e; case WM_APP + 5: SetLastError(SEED); r = SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA); return r ? 1 : 1000 + last(); case WM_APP + 1: DestroyWindow(h); PostQuitMessage(0); return 1;
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND kid_window(HWND top, DWORD ex) { WNDCLASSW c; HWND h; memset(&c, 0, sizeof c); c.hInstance = GetModuleHandleW(NULL); c.lpfnWndProc = kid_proc; c.lpszClassName = L"q1440kid"; RegisterClassW(&c); SetLastError(SEED); h = CreateWindowExW(ex, L"q1440kid", L"", WS_CHILD | WS_VISIBLE, 20, 20, 60, 40, top, NULL, c.hInstance, NULL); k_err = h ? 0 : last(); return h; }
static int kid_main(char **argv) { HWND top = (HWND)(ULONG_PTR)strtoull(argv[2], NULL, 10), h; MSG m; h = kid_window(top, strtoul(argv[3], NULL, 10)); if (!h) return 1000 + (int)k_err; while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m); return 0; }
static LRESULT tell(HWND h, UINT m) { DWORD_PTR r = 0; if (!SendMessageTimeoutW(h, m, 0, 0, SMTO_NORMAL, 2000, &r)) return -1; return (LRESULT)r; }
/* what happens: g GetDC and ReleaseDC of the child, f FillRect in its DC, u UpdateLayeredWindow of the child, a its SetLayeredWindowAttributes,
   h the top-level is hidden and shown again, A SetLayeredWindowAttributes of the top-level, L its style off, on and UpdateLayeredWindow again */
static void grp_kids(int arg)
{
    static const struct { const char *n; DWORD ex; const char *steps; } t[] = { { "plain_child.GetDC_only", 0, "ghg" }, { "plain_child.FillRect", 0, "fhf" }, { "plain_child.FillRect.attributes_of_the_top", 0, "fAfh" }, { "plain_child.FillRect.style_off_and_on", 0, "fLfh" }, { "plain_child.FillRect.attributes_then_style_off_and_on", 0, "fAfLf" }, { "plain_child.nothing_drawn.attributes_of_the_top", 0, "AfL" },
        { "layered_child.never_set_up", WS_EX_LAYERED, "gfh" }, { "layered_child.SetLayeredWindowAttributes", WS_EX_LAYERED, "afhf" }, { "layered_child.SetLayeredWindowAttributes_after_FillRect", WS_EX_LAYERED, "fah" }, { "layered_child.UpdateLayeredWindow", WS_EX_LAYERED, "uhu" }, { "layered_child.UpdateLayeredWindow.attributes_of_the_top", WS_EX_LAYERED, "uAuh" } };
    int host, other, k; (void)arg; gui_init();
    for (host = 0; host < 2; host++) for (other = 0; other < 2; other++) for (k = 0; k < 11; k++) {
        HWND h, c = NULL; PROCESS_INFORMATION pi; const char *s; memset(&pi, 0, sizeof pi); if (!CASE("%s.%s.%s", host ? "plain_top" : "UpdateLayeredWindow_top", other ? "child_of_another_process" : "own_child", t[k].n)) continue; g_log[0] = 0;
        back(); h = CreateWindowExW((host ? 0 : WS_EX_LAYERED) | WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440quiet", L"", WS_POPUP, 150, 150, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL); ShowWindow(h, SW_SHOWNOACTIVATE); pump(20); if (!host) ulw(h, YELLOW, 200, 120, 0, NULL); else paint(h, YELLOW); look("before", h);
        if (!other) { c = kid_window(h, t[k].ex); if (!c) LOG("no_child(%ld) ", k_err); }
        else { WCHAR me[MAX_PATH], cmd[MAX_PATH + 60]; STARTUPINFOW si; DWORD t0; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(cmd, MAX_PATH + 60, L"\"%ls\" kid %lu %lu", me, (DWORD)(ULONG_PTR)h, t[k].ex); if (!CreateProcessW(me, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) LOG("no_process(%lu) ", GetLastError()); else { DWORD code = 0; for (t0 = GetTickCount(); GetTickCount() - t0 < 4000 && !(c = FindWindowExW(h, NULL, L"q1440kid", NULL)) && WaitForSingleObject(pi.hProcess, 0);) pump(20); if (!c) { GetExitCodeProcess(pi.hProcess, &code); LOG("no_child(%ld) ", (long)code - 1000); } } }
        if (c) look("child_there", h);
        for (s = t[k].steps; c && *s; s++) {
            LRESULT r = 1; const char *n = "?"; switch (*s) { case 'g': r = tell(c, WM_APP + 2); n = "GetDC_ReleaseDC"; break; case 'f': r = tell(c, WM_APP + 3); n = "FillRect"; break; case 'u': r = tell(c, WM_APP + 4); n = "its_UpdateLayeredWindow"; break; case 'a': r = tell(c, WM_APP + 5); n = "its_SetLayeredWindowAttributes"; break;
            case 'h': ShowWindow(h, SW_HIDE); pump(60); ShowWindow(h, SW_SHOWNA); n = "top_hidden_and_shown"; break; case 'A': slwa(h); n = "attributes_of_the_top"; break; case 'L': change_ex(h, 0, WS_EX_LAYERED); look("style_off", h); change_ex(h, WS_EX_LAYERED, 0); look("style_on", h); ulw(h, YELLOW, 200, 120, 0, NULL); n = "UpdateLayeredWindow_again"; break; }
            if (r != 1) LOG("(result %ld) ", (long)r); look(n, h);
        }
        if (c) { LOG("child_is_visible=%d", IsWindowVisible(c)); tell(c, WM_APP + 1); if (!other) { MSG m; while (PeekMessageW(&m, NULL, WM_QUIT, WM_QUIT, PM_REMOVE)) ; } } if (pi.hProcess) { if (WaitForSingleObject(pi.hProcess, 2000)) TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        DestroyWindow(h); DestroyWindow(g_back); pump(20); g_ret = 0; g_exc = 0; ROWST("%s", g_log);
    }
}
static void three(const char *l, HWND h) { settle(); LOG("%s=%s,%s,%s ", l, colour(dot(h, 10, 10)), colour(dot(h, 190, 110)), colour(dot(h, 215, 130))); }
static void grp_kept(int arg)
{
    static const char *const n[] = { "minimize", "minimize.GetDC_while_minimized", "minimize.hide_while_minimized", "minimize.GetDC_and_hide", "hide_and_show", "hide_and_show.GetDC_while_hidden", "larger_and_back", "larger_and_back.while_hidden", "larger_while_hidden", "smaller_and_back", "attributes_afterwards" }; int k, up; (void)arg; gui_init();
    for (up = 0; up < 2; up++) for (k = 0; k < 11; k++) if (CASE("%s.%s", up ? "with_a_caption" : "popup", n[k])) {
        HWND h; HDC d; RECT r; g_log[0] = 0; back(); h = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440quiet", L"", up ? WS_OVERLAPPEDWINDOW & ~WS_CAPTION : WS_POPUP, 150, 150, 200, 120, NULL, NULL, GetModuleHandleW(NULL), NULL); ShowWindow(h, SW_SHOWNOACTIVATE); pump(20); ulw(h, YELLOW, 200, 120, 0, NULL); three("before(10,10;190,110;215,130)", h);
        if (k < 4) { ShowWindow(h, SW_MINIMIZE); pump(120); LOG("minimized=%d ", IsIconic(h)); if (k & 1) { d = GetDC(h); ReleaseDC(h, d); } if (k & 2) { ShowWindow(h, SW_HIDE); pump(60); } ShowWindow(h, SW_RESTORE); pump(200); GetWindowRect(h, &r); LOG("restored=%d size=%ldx%ld ", !IsIconic(h), r.right - r.left, r.bottom - r.top); three("after", h); }
        else if (k < 6) { ShowWindow(h, SW_HIDE); pump(60); if (k == 5) { d = GetDC(h); ReleaseDC(h, d); } ShowWindow(h, SW_SHOWNA); three("after", h); }
        else if (k < 10) { int hid = k == 7 || k == 8, sm = k == 9; if (hid) { ShowWindow(h, SW_HIDE); pump(60); } SetWindowPos(h, NULL, 0, 0, sm ? 100 : 230, sm ? 60 : 140, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); if (!hid) three(sm ? "at_100x60" : "at_230x140", h); if (k != 8) SetWindowPos(h, NULL, 0, 0, 200, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); if (hid) ShowWindow(h, SW_SHOWNA); three(k == 8 ? "shown_at_230x140" : "back_at_200x120", h); }
        else { slwa(h); three("SetLayeredWindowAttributes", h); paint(h, GREEN); three("FillRect", h); }
        GetWindowRect(h, &r); LOG("size=%ldx%ld", r.right - r.left, r.bottom - r.top); DestroyWindow(h); DestroyWindow(g_back); pump(20); g_ret = 0; g_exc = 0; ROWST("%s", g_log);
    }
}
#ifdef Q234_UNAWARE
static const Group groups[] = { { "layer3_env", grp_env, 0, 0, 5000 }, { "kids.unaware", grp_kids, 0, 1, 70000 } };
#define SUITE "q1440layer3"
#else
static const Group groups[] = { { "layer2_env", grp_env, 0, 0, 5000 }, { "manifest", grp_manifest, 0, 0, 5000 }, { "kids.aware", grp_kids, 0, 2, 52000 }, { "kept.aware", grp_kept, 0, 2, 22000 } };
#define SUITE "q1440layer2"
#endif
int main(int argc, char **argv) { if (argc == 4 && !strcmp(argv[1], "kid")) return kid_main(argv); (void)helper_main; (void)grp_top; (void)grp_meta; (void)grp_audio; (void)grp_child; (void)grp_kept; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, SUITE); }
