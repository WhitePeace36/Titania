/*
 * sweep381_oracle.c - suite "q1440fg": another process takes the foreground.
 *   clip     ClipCursor of a program whose window loses the foreground and gets it back: the rectangle seen by both programs
 *   capture  order of WM_CAPTURECHANGED and WM_ACTIVATEAPP when the capture belongs to the active window, to another top-level window, to a child, to a window of another thread's queue
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef struct { volatile LONG at, go; RECT clip; LONG fg; } Mem;
static Mem *mem; static HANDLE pr_h; static DWORD pr_id; static HWND wa, wp; static char lg[900]; static int on_;
static const char *who(HWND h) { return !h ? "0" : h == wa ? "A" : h == wp ? "P" : "other"; }
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    const char *n = m == WM_CAPTURECHANGED ? "CAPTURECHANGED" : m == WM_ACTIVATEAPP ? "ACTIVATEAPP" : m == WM_ACTIVATE ? "ACTIVATE" : m == WM_NCACTIVATE ? "NCACTIVATE" : m == WM_KILLFOCUS ? "KILLFOCUS" : m == WM_SETFOCUS ? "SETFOCUS" : m == WM_CANCELMODE ? "CANCELMODE" : NULL;
    if (n && on_) snprintf(lg + strlen(lg), sizeof lg - strlen(lg), " %s:%s(%d,%s)[capture %s]", who(h), n, m == WM_CAPTURECHANGED || m == WM_KILLFOCUS || m == WM_SETFOCUS ? 0 : (int)LOWORD(w), m == WM_CAPTURECHANGED ? who((HWND)l) : "-", who(GetCapture()));
    return DefWindowProcW(h, m, w, l);
}
static HWND mkw(const WCHAR *cl, DWORD st, DWORD ex, HWND par, int x) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = proc; c.lpszClassName = cl; c.hInstance = GetModuleHandleW(NULL); RegisterClassW(&c); return CreateWindowExW(ex, cl, L"q1440", st, x, 100, 200, 150, par, NULL, c.hInstance, NULL); }
static void pump(int ms) { DWORD t = GetTickCount(); MSG g; do { while (PeekMessageW(&g, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&g); Sleep(5); } while (GetTickCount() - t < (DWORD)ms); }
static void until(volatile LONG *p, LONG v, int ms) { DWORD t = GetTickCount(); while (*p != v && GetTickCount() - t < (DWORD)ms) pump(5); }
static const WCHAR mn_[] = L"q1440fg_mem";
static int fg_child(int clip) { HANDLE m = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, mn_); HWND w; RECT r = { 520, 140, 600, 200 }; LONG last = 0; DWORD t0 = GetTickCount(); mem = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0); if (!mem) return 1;
    w = mkw(L"q1440fgb", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, NULL, 500); SetForegroundWindow(w); pump(300); mem->fg = GetForegroundWindow() == w; if (clip) ClipCursor(&r); GetClipCursor(&mem->clip); mem->at = 1;
    while (GetTickCount() - t0 < 12000) { pump(5); if (mem->go != last) { last = mem->go; if (last == 9) return 0; GetClipCursor(&mem->clip); mem->fg = GetForegroundWindow() == w; mem->at = last; } } return 0; }
static void other(int clip) { WCHAR me[MAX_PATH], c[MAX_PATH + 20]; STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, MAX_PATH + 20, L"\"%ls\" fgchild %d", me, clip); memset((void *)mem, 0, sizeof *mem); if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { SAY("[no child %lu]", GetLastError()); return; } pr_h = pi.hProcess; pr_id = pi.dwProcessId; CloseHandle(pi.hThread); AllowSetForegroundWindow(pr_id); until(&mem->at, 1, 5000); }
static const char *rc(const RECT *r) { static char b[4][60]; static int n; RECT s, m = { 110, 140, 190, 200 }, o = { 520, 140, 600, 200 }; n = (n + 1) % 4; SetRect(&s, GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN), GetSystemMetrics(SM_XVIRTUALSCREEN) + GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN) + GetSystemMetrics(SM_CYVIRTUALSCREEN)); if (EqualRect(r, &s)) return "screen"; if (EqualRect(r, &m)) return "A's"; if (EqualRect(r, &o)) return "B's"; snprintf(b[n], 60, "%ld,%ld,%ld,%ld", r->left, r->top, r->right, r->bottom); return b[n]; }
static const char *mine(void) { RECT r; GetClipCursor(&r); return rc(&r); }
static const char *theirs(int step) { mem->go = step; until(&mem->at, step, 2000); return rc((RECT *)&mem->clip); }
static void setup(void) { HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, mn_); mem = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0); }
static void done(void) { mem->go = 9; if (WaitForSingleObject(pr_h, 2000)) TerminateProcess(pr_h, 0); CloseHandle(pr_h); put_row(); NEXT_PROCESS(); }
static void grp_clip(int arg)
{
    static const char *const n[] = { "B_takes_the_foreground", "B_takes_it_and_clips", "A_minimizes_itself", "A_opens_another_window", "A_destroys_its_window", "A_has_no_foreground_and_clips" }; int i; (void)arg; setup();
    for (i = 0; i < 6; i++) if (CASE("%s", n[i])) { RECT r = { 110, 140, 190, 200 }; POINT p; o_[0] = 0; wa = mkw(L"q1440fga", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, NULL, 100); SetForegroundWindow(wa); pump(200); SAY("foreground=%s", who(GetForegroundWindow())); if (i == 5) { other(0); SAY(" B has it=%ld;", mem->fg); YES("ClipCursor", ClipCursor(&r)); pump(100); SAY(" seen A=%s", mine()); SAY(" B=%s", theirs(2)); done(); }
        YES("ClipCursor", ClipCursor(&r)); SetCursorPos(400, 300); GetCursorPos(&p); SAY(" cursor inside=%d seen=%s;", !!PtInRect(&r, p), mine());
        if (i < 2) { other(i); SAY(" B has it=%ld: A sees %s", mem->fg, mine()); SAY(" B sees %s;", theirs(2)); YES("SetForegroundWindow(A)", SetForegroundWindow(wa)); pump(200); SAY(" foreground=%s A sees %s", who(GetForegroundWindow()), mine()); SAY(" B sees %s;", theirs(3)); SetCursorPos(400, 300); GetCursorPos(&p); SAY(" cursor inside A's=%d", !!PtInRect(&r, p)); done(); }
        if (i == 2) { ShowWindow(wa, SW_MINIMIZE); pump(300); SAY(" minimized: %s", mine()); ShowWindow(wa, SW_RESTORE); pump(300); SAY(" restored: foreground=%s %s", who(GetForegroundWindow()), mine()); } else if (i == 3) { wp = mkw(L"q1440fga", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, NULL, 350); pump(200); SAY(" foreground=%s %s", who(GetForegroundWindow()), mine()); } else { DestroyWindow(wa); pump(200); SAY(" destroyed: %s", mine()); }
        put_row(); NEXT_PROCESS(); }
}
static DWORD WINAPI thp(void *x) { (void)x; wp = mkw(L"q1440fga", WS_POPUP | WS_VISIBLE, WS_EX_NOACTIVATE, NULL, 350); SetCapture(wp); *(volatile LONG *)x = 1; pump(8000); return 0; }
static void grp_capture(int arg)
{
    static const char *const n[] = { "active_window", "other_window_NOACTIVATE", "other_window_owned", "child", "window_of_another_thread", "nobody" }; int i; (void)arg; setup();
    for (i = 0; i < 6; i++) if (CASE("%s", n[i])) { static LONG rdy; o_[0] = lg[0] = 0; rdy = 0; wa = mkw(L"q1440fga", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, NULL, 100);
        if (i == 1 || i == 2) wp = mkw(L"q1440fga", WS_POPUP | WS_VISIBLE, WS_EX_NOACTIVATE, i == 2 ? wa : NULL, 350); if (i == 3) wp = mkw(L"q1440fga", WS_CHILD | WS_VISIBLE, 0, wa, 5); if (i == 4) { CloseHandle(CreateThread(NULL, 0, thp, &rdy, 0, NULL)); until(&rdy, 1, 2000); }
        SetForegroundWindow(wa); pump(200); if (i == 0) SetCapture(wa); else if (i < 4) SetCapture(wp); SAY("foreground=%s capture=%s;", who(GetForegroundWindow()), who(GetCapture())); on_ = 1; other(0); pump(200); on_ = 0; SAY(" B has it=%ld:%s;", mem->fg, lg); SAY(" capture then=%s", who(GetCapture())); lg[0] = 0; on_ = 1; SetForegroundWindow(wa); pump(200); on_ = 0; SAY("; A back:%s; capture=%s", lg, who(GetCapture())); done(); }
}
static const Group groups[] = { { "clip", grp_clip, 0, 0, 40000 }, { "capture", grp_capture, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; if (argc == 3 && !strcmp(argv[1], "fgchild")) return fg_child(atoi(argv[2])); return frame_main(argc, argv, groups, 2, "q1440fg"); }
