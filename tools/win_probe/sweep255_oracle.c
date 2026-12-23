/*
 * sweep255_oracle.c - suite "q1440child2": the addition to question 299, and question 321: a child window E of another thread or process.
 *   busy     the thread of E's parent P does not answer for 400 ms; meanwhile E is hidden, shown and given the focus
 *   ends     the thread or process of P ends, or P's top-level window T is destroyed, while E lives in it
 *   layered  T is a layered window shown by UpdateLayeredWindow: what E gets when T's attributes are set, when T is shown and hidden
 * Two helpers, "role N NAME": the host (T, P) and the kid (E), each one thread that polls a command in shared memory. The log has the
 * messages of T, P and E in the order they came. Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#endif
enum { KIN_PROCESS, KIN_THREAD, KIN_SAME };                   /* E belongs to another process, another thread, the thread of P */
enum { C_NONE, H_CREATE, H_BUSY, H_RETURN, H_EXITPROCESS, H_SLWA, H_SHOW, H_HIDE, H_ULW, H_FOCUS, H_DESTROY, H_SHOWNA, H_REDRAW, K_CREATE = 30, K_HIDE, K_SHOW, K_FOCUS, K_THREE, K_INVALIDATE, K_DRAW, X_STATE = 60, X_END };
typedef struct { volatile LONG cmd[2], done[2], n, clear; LONG kin, layered, clip; ULONG_PTR t, p, e; char st[2][300]; char log[6000]; } Pool;
static Pool *w_;
static void note(const char *f, ...) { char b[120]; va_list a; int n; LONG at; va_start(a, f); n = vsnprintf(b, sizeof b, f, a); va_end(a); if (n < 0 || n >= (int)sizeof b) n = (int)sizeof b - 1; at = InterlockedExchangeAdd(&w_->n, n); if (at + n < (LONG)sizeof w_->log - 1) memcpy(w_->log + at, b, (size_t)n); }
static LRESULT CALLBACK r_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    ULONG_PTR u = (ULONG_PTR)h; const char *who = u == w_->e ? "E" : u == w_->p ? "P" : u == w_->t ? "T" : GetWindowLongW(h, GWL_ID) == 5 ? "E" : "?"; switch (m) {
    case WM_SHOWWINDOW: note(" %s:show%d,%d", who, (int)w, (int)l); break; case WM_WINDOWPOSCHANGING: case WM_WINDOWPOSCHANGED: note(" %s:%s%X", who, m == WM_WINDOWPOSCHANGED ? "changed" : "changing", ((WINDOWPOS *)l)->flags); break;
    case WM_SETFOCUS: case WM_KILLFOCUS: { ULONG_PTR o = (ULONG_PTR)(HWND)w; note(" %s:%s(%s)", who, m == WM_SETFOCUS ? "focus" : "unfocus", !o ? "none" : o == w_->e ? "E" : o == w_->p ? "P" : o == w_->t ? "T" : "other"); break; } case WM_ACTIVATE: note(" %s:activate%X", who, (int)LOWORD(w)); break; case WM_CHILDACTIVATE: note(" %s:childactivate", who); break;
    case WM_NCPAINT: note(" %s:ncpaint", who); break; case WM_ERASEBKGND: note(" %s:erase", who); break; case WM_PARENTNOTIFY: note(" %s:notify%X", who, (int)LOWORD(w)); break; case WM_CREATE: note(" %s:create", who); break; case WM_DESTROY: note(" %s:destroy", who); break; case WM_NCDESTROY: note(" %s:ncdestroy", who); break; case WM_QUIT: note(" %s:quit", who); break; case WM_CLOSE: note(" %s:close", who); return 0; case WM_ENABLE: note(" %s:enable%d", who, (int)w); break; case WM_SIZE: note(" %s:size", who); break;
    case WM_PAINT: { PAINTSTRUCT ps; HDC d = BeginPaint(h, &ps); HBRUSH b = CreateSolidBrush(*who == 'E' ? RGB(0, 200, 0) : RGB(200, 200, 200)); FillRect(d, &ps.rcPaint, b); DeleteObject(b); EndPaint(h, &ps); note(" %s:paint%ld,%ld-%ld,%ld", who, ps.rcPaint.left, ps.rcPaint.top, ps.rcPaint.right, ps.rcPaint.bottom); return 0; } }
    return DefWindowProcW(h, m, w, l);
}
static void r_picture(HWND t) { HDC s = GetDC(NULL), m = CreateCompatibleDC(s); BITMAPINFO bi; DWORD *px = NULL; HBITMAP b; POINT z = { 0, 0 }; SIZE sz = { 200, 120 }; BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA }; int i; BOOL r; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -120; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; b = CreateDIBSection(m, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0); if (px) for (i = 0; i < 200 * 120; i++) px[i] = 0xFF808080; SelectObject(m, b); SetLastError(0); r = UpdateLayeredWindow(t, s, NULL, &sz, m, &z, 0, &bf, ULW_ALPHA); if (!r) note(" UpdateLayeredWindow=0/%lu", GetLastError()); DeleteDC(m); DeleteObject(b); ReleaseDC(NULL, s); }
#define HW(x) ((HWND)(x))
static DWORD WINAPI r_kid(void *p);
static int r_do(int c, int role_)      /* 1: this thread ends */
{
    DWORD t0 = GetTickCount(), t; switch (c) {
    case H_CREATE: { HWND t_ = CreateWindowExW((w_->layered ? WS_EX_LAYERED : 0) | WS_EX_TOPMOST, L"q1440c2", L"t", (w_->layered ? WS_POPUP : WS_OVERLAPPEDWINDOW) | (w_->clip ? WS_CLIPCHILDREN : 0), 60, 60, w_->layered ? 200 : 300, w_->layered ? 120 : 220, NULL, NULL, GetModuleHandleW(NULL), NULL); w_->t = (ULONG_PTR)t_; if (w_->layered) { r_picture(t_); w_->p = w_->t; } else w_->p = (ULONG_PTR)CreateWindowExW(0, L"q1440c2", L"p", WS_CHILD | WS_VISIBLE | (w_->clip ? WS_CLIPCHILDREN : 0), 10, 10, 200, 120, t_, (HMENU)4, GetModuleHandleW(NULL), NULL); ShowWindow(t_, SW_SHOW); SetForegroundWindow(t_); UpdateWindow(t_); if (w_->kin == KIN_THREAD) CloseHandle(CreateThread(NULL, 0, r_kid, NULL, 0, NULL)); break; }
    case H_BUSY: Sleep(400); note(" |P_answers_again|"); break; case H_RETURN: return 1; case H_EXITPROCESS: InterlockedExchange(&w_->done[0], 1); TerminateProcess(GetCurrentProcess(), 7); break; case H_SLWA: if (!SetLayeredWindowAttributes(HW(w_->t), 0, 255, LWA_ALPHA)) note(" SetLayeredWindowAttributes=0/%lu", GetLastError()); break; case H_SHOW: ShowWindow(HW(w_->t), SW_SHOW); break; case H_SHOWNA: ShowWindow(HW(w_->t), SW_SHOWNA); break; case H_HIDE: ShowWindow(HW(w_->t), SW_HIDE); break; case H_ULW: r_picture(HW(w_->t)); break; case H_FOCUS: SetFocus(HW(w_->t)); break; case H_DESTROY: DestroyWindow(HW(w_->t)); break; case H_REDRAW: RedrawWindow(HW(w_->t), NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN); break;
    case K_CREATE: w_->e = (ULONG_PTR)CreateWindowExW(0, L"q1440c2", L"e", WS_CHILD | WS_VISIBLE, 20, 20, 60, 40, HW(w_->p), (HMENU)5, GetModuleHandleW(NULL), NULL); if (!w_->e) note(" CreateWindow=0/%lu", GetLastError()); break; case K_HIDE: ShowWindow(HW(w_->e), SW_HIDE); break; case K_SHOW: ShowWindow(HW(w_->e), SW_SHOW); break; case K_FOCUS: SetFocus(HW(w_->e)); break; case K_INVALIDATE: InvalidateRect(HW(w_->e), NULL, TRUE); break; case K_DRAW: { HDC d = GetDC(HW(w_->e)); RECT r = { 0, 0, 60, 40 }; HBRUSH b = CreateSolidBrush(RGB(200, 0, 0)); FillRect(d, &r, b); DeleteObject(b); ReleaseDC(HW(w_->e), d); break; }
    case K_THREE: { HWND f; note(" |hide|"); ShowWindow(HW(w_->e), SW_HIDE); t = GetTickCount(); note(" |%s,show|", t - t0 > 150 ? "waited" : "back_at_once"); t0 = t; ShowWindow(HW(w_->e), SW_SHOW); t = GetTickCount(); note(" |%s,SetFocus|", t - t0 > 150 ? "waited" : "back_at_once"); t0 = t; f = SetFocus(HW(w_->e)); t = GetTickCount(); note(" |%s,it_gave_%s|", t - t0 > 150 ? "waited" : "back_at_once", !f ? "NULL" : (ULONG_PTR)f == w_->e ? "E" : (ULONG_PTR)f == w_->p ? "P" : (ULONG_PTR)f == w_->t ? "T" : "other"); break; }
    case X_STATE: { HWND f = GetFocus(), e = HW(w_->e), a = GetForegroundWindow(); RECT u = { 0, 0, 0, 0 }; int o; char *s = w_->st[role_]; o = sprintf(s, "%s:focus=%s", role_ ? "kid" : "host", !f ? "none" : (ULONG_PTR)f == w_->e ? "E" : (ULONG_PTR)f == w_->p ? "P" : (ULONG_PTR)f == w_->t ? "T" : "other"); if (!role_) sprintf(s + o, ",foreground=%s", (ULONG_PTR)a == w_->t ? "T" : "other"); else { BOOL is = IsWindow(e), up = is && GetUpdateRect(e, &u, FALSE); HWND pa = is ? GetAncestor(e, GA_PARENT) : NULL; sprintf(s + o, ",IsWindow(E)=%d,visible=%d,update=%d,parent=%s", is, is && IsWindowVisible(e), up, !pa ? "none" : (ULONG_PTR)pa == w_->p ? "P" : pa == GetDesktopWindow() ? "desktop" : "other"); } break; } }
    return 0;
}
/* the message loop of one role (KIN_SAME: the host does the kid's commands too) */
static DWORD r_loop(int role)
{
    WNDCLASSW c; MSG m; DWORD t0 = GetTickCount(); memset(&c, 0, sizeof c); c.lpfnWndProc = r_proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440c2"; c.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); c.hCursor = LoadCursorW(NULL, (WCHAR *)IDC_ARROW); RegisterClassW(&c); PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); InterlockedExchange(&w_->done[role], -1);
    while (GetTickCount() - t0 < 14000) { int i, r; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); for (i = role; i < (w_->kin == KIN_SAME && !role ? 2 : role + 1); i++) if (w_->cmd[i] && !w_->done[i]) { int cmd = w_->cmd[i]; if (cmd == X_END) { InterlockedExchange(&w_->done[i], 1); return 0; } r = r_do(cmd, i); InterlockedExchange(&w_->done[i], 1); if (r) return 0; } MsgWaitForMultipleObjects(0, NULL, FALSE, 2, QS_ALLINPUT); } return 1;
}
static DWORD WINAPI r_kid(void *p) { (void)p; return r_loop(1); }
static DWORD WINAPI r_host(void *p) { (void)p; return r_loop(0); }
static int role_main(char **v) { HANDLE h = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, v[3]), t; w_ = h ? MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *w_) : NULL; if (!w_) return 3; if (atoi(v[2])) return (int)r_loop(1); t = CreateThread(NULL, 0, r_host, NULL, 0, NULL); WaitForSingleObject(t, 15000); Sleep(w_->kin == KIN_THREAD ? 2500 : 1500); return 0; }

/* ---- the group's side ---- */
static HANDLE m_map, m_pr[2]; static char m_name[40], m_row[5000];
static void SAY(const char *f, ...) { va_list a; size_t n = strlen(m_row); va_start(a, f); vsnprintf(m_row + n, sizeof m_row - n, f, a); va_end(a); }
static void order(int role, int c) { InterlockedExchange(&w_->done[role], 0); InterlockedExchange(&w_->cmd[role], c); }
static int ready(int role, DWORD ms) { DWORD t0 = GetTickCount(); while (!w_->done[role]) { if (GetTickCount() - t0 > ms) return 0; Sleep(1); } InterlockedExchange(&w_->cmd[role], 0); return 1; }
static void give(int role, int c) { order(role, c); if (!ready(role, 3000)) SAY(" [%s_does_not_answer]", role ? "kid" : "host"); }
static void rows(const char *what, DWORD ms) { Sleep(ms); SAY(" || %s:%.*s", what, (int)(w_->n < 3500 ? w_->n : 3500), w_->log); w_->n = 0; memset(w_->log, 0, sizeof w_->log); }
static void states(int host) { if (host) { give(0, X_STATE); SAY(" [%s]", w_->st[0]); } give(1, X_STATE); SAY(" [%s]", w_->st[1]); }
static int m_up(int kin, int layered, int clip)
{
    static int k; WCHAR me[MAX_PATH], cmd[MAX_PATH + 60]; STARTUPINFOW si; PROCESS_INFORMATION pi; int i; m_row[0] = 0; sprintf(m_name, "Local\\q1440c%lu_%d", GetCurrentProcessId(), ++k); m_map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof *w_, m_name); w_ = MapViewOfFile(m_map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *w_); w_->kin = kin; w_->layered = layered; w_->clip = clip; GetModuleFileNameW(NULL, me, MAX_PATH); m_pr[0] = m_pr[1] = NULL;
    for (i = 0; i < (kin == KIN_PROCESS ? 2 : 1); i++) { memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 60, L"\"%ls\" role %d %hs", me, i, m_name); if (!CreateProcessW(me, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0; AllowSetForegroundWindow(pi.dwProcessId); m_pr[i] = pi.hProcess; CloseHandle(pi.hThread); }
    if (!ready(0, 5000)) return 0; give(0, H_CREATE); if (kin != KIN_SAME && !ready(1, 5000)) return 0; rows("made", 120); m_row[0] = 0; return 1;
}
static void m_down(void) { int i; order(1, X_END); order(0, X_END); for (i = 0; i < 2; i++) if (m_pr[i]) { if (WaitForSingleObject(m_pr[i], 100)) TerminateProcess(m_pr[i], 0); WaitForSingleObject(m_pr[i], 1000); CloseHandle(m_pr[i]); } UnmapViewOfFile(w_); CloseHandle(m_map); }
static const char *const kin_n[] = { "another_process", "another_thread", "the_same_thread" };
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", m_row); }
static void grp_busy(int arg)
{
    static const char *const cn[] = { "hide_show_focus.E_has_the_focus", "hide_show_focus.T_has_the_focus", "hide_show_focus.nobody_busy.E_has_the_focus", "hide_show_focus.nobody_busy.T_has_the_focus", "hide.E_has_the_focus", "focus.T_has_the_focus" }; int kin, k; (void)arg;
    for (kin = 0; kin < 2; kin++) for (k = 0; k < 6; k++) if (CASE("%s.%s", kin_n[kin], cn[k])) { if (!m_up(kin, 0, 0)) { SKIPROW("no_helper"); m_down(); continue; } give(1, K_CREATE); rows("E_made", 100); if (k == 0 || k == 2 || k == 4) give(1, K_FOCUS); else give(0, H_FOCUS); rows("focus", 60); states(1); if (k != 2 && k != 3) order(0, H_BUSY); Sleep(20); give(1, k < 4 ? K_THREE : k == 4 ? K_HIDE : K_FOCUS); if (k != 2 && k != 3) ready(0, 2000); rows("the_calls", 100); states(1); m_down(); put_row(); }
}
static void grp_ends(int arg)
{
    static const char *const cn[] = { "thread_of_P_returns", "process_of_P_is_terminated", "DestroyWindow(T)" }; static const int c[] = { H_RETURN, H_EXITPROCESS, H_DESTROY }; int kin, k, f; (void)arg;
    for (kin = 0; kin < 2; kin++) for (k = 0; k < 3; k++) for (f = 0; f < 2; f++) if ((kin == 0 || k != 1) && CASE("%s.%s.%s", kin_n[kin], cn[k], f ? "E_has_the_focus" : "T_has_the_focus")) { if (!m_up(kin, 0, 0)) { SKIPROW("no_helper"); m_down(); continue; } give(1, K_CREATE); if (f) give(1, K_FOCUS); rows("E_made", 100); states(1); give(0, c[k]); rows("the_end", 400); states(k == 2); give(1, K_INVALIDATE); rows("InvalidateRect(E)", 60); give(1, K_SHOW); rows("ShowWindow(E)", 60); states(0); m_down(); put_row(); }
}
static void px(const char *w) { HDC s = GetDC(NULL); int l; COLORREF c; Sleep(40); l = 60 + 20 + 30; c = GetPixel(s, l, 60 + 20 + 20); ReleaseDC(NULL, s); SAY(" %s=%06lX", w, c); }
static void grp_layered(int arg)
{
    static const struct { int role, c; const char *n; } st[] = { { 1, K_CREATE, "E_made" }, { 1, K_INVALIDATE, "InvalidateRect(E)" }, { 0, H_SHOW, "SW_SHOW_while_shown" }, { 0, H_SLWA, "SetLayeredWindowAttributes" }, { 0, H_SHOW, "SW_SHOW_after_it" }, { 1, K_INVALIDATE, "InvalidateRect(E)" }, { 0, H_HIDE, "SW_HIDE" }, { 0, H_SHOW, "SW_SHOW" }, { 0, H_HIDE, "SW_HIDE" }, { 0, H_SLWA, "SetLayeredWindowAttributes_while_hidden" }, { 0, H_SHOWNA, "SW_SHOWNA" }, { 0, H_ULW, "UpdateLayeredWindow" }, { 0, H_REDRAW, "RedrawWindow(T,ALLCHILDREN)" } }, s2[] = { { 1, K_CREATE, "E_made" }, { 0, H_HIDE, "SW_HIDE" }, { 0, H_SHOW, "SW_SHOW" }, { 0, H_HIDE, "SW_HIDE" }, { 0, H_SLWA, "SetLayeredWindowAttributes_while_hidden" }, { 0, H_SHOW, "SW_SHOW" }, { 1, K_DRAW, "E_draws_without_WM_PAINT" }, { 0, H_HIDE, "SW_HIDE" }, { 0, H_ULW, "UpdateLayeredWindow_while_hidden" }, { 0, H_SHOWNA, "SW_SHOWNA" } }; int kin, k, i, clip; (void)arg;
    for (clip = 0; clip < 2; clip++) for (kin = 0; kin < 3; kin++) for (k = 0; k < 2; k++) if (CASE("%s.%s%s", kin_n[kin], k ? "attributes_only_while_hidden" : "attributes_while_shown", clip ? ".T_has_CLIPCHILDREN" : "")) { if (!m_up(kin, 1, clip)) { SKIPROW("no_helper"); m_down(); continue; } for (i = 0; i < (k ? 10 : 13); i++) { give(k ? s2[i].role : st[i].role, k ? s2[i].c : st[i].c); rows(k ? s2[i].n : st[i].n, 70); px("pixel"); give(1, X_STATE); if (strstr(w_->st[1], "update=1")) SAY(" update_waits"); w_->n = 0; memset(w_->log, 0, sizeof w_->log); } m_down(); put_row(); }
}
static const Group groups[] = { { "busy", grp_busy, 0, 0, 30000 }, { "ends", grp_ends, 0, 0, 25000 }, { "layered", grp_layered, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; if (argc == 4 && !strcmp(argv[1], "role")) return role_main(argv); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440child2"); }
