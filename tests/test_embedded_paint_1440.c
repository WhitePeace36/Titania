/*
 * Child windows in another process's window (a launcher and the browser inside it): they get the messages, the update
 * region and the state a child of the same process gets. Bug: such a window, created visible, shown or moved there with
 * SetParent, got no update region and no WM_PAINT; what a browser paints in WM_PAINT never showed.
 *
 * Every step runs twice, on a child of another thread of this process and on one of another process: Windows keeps
 * windows outside of the processes, so the two logs must be the same. That and the texts in recs are recorded on
 * Windows 11 26100 (win-26100-q1440/RUN18-ANSWERS.md part AJ; run18/p20_sweep244_*, x64 and x86 alike).
 *
 * Then a third process gets a window in the child of the second one. EMBPAINT_LOG=1 prints the logs.
 * argv[1]: this program of the other word size, for the other processes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fflush(stdout); fails++; } } while (0)

enum { K_CREATE, K_CREATE_HIDDEN, K_STATE, K_HIDE, K_SHOW, K_RESIZE, K_MOVE, K_GRANDCHILD, K_INVALIDATE, K_DESTROY, K_TOPLEVEL, K_SETPARENT, K_FOCUS, K_SWP_SHOW, K_MAXIMIZE, K_MINIMIZE, K_RESTORE, K_NUDGE, K_VISIBLE, K_END };
typedef struct {
    LONG cmd, parent, e, g;          /* window handles have 32 significant bits */
    LONG want_ms;                    /* not 0: the log is known, wait this long for it (another process learns of the host's changes later) */
    char log[4096], want[4096];      /* what the windows of the other side got */
    char third[4096];                /* what the window of the third process got */
} shared;
static shared *sh;
static HANDLE ev_go, ev_done;
#define H(x) ((HWND)(LONG_PTR)(x))
#define N(h) ((LONG)(LONG_PTR)(h))

static void say(char *log, const char *fmt, ...)
{
    size_t n = strlen(log);
    va_list ap; va_start(ap, fmt);
    if (n < 3900) vsnprintf(log + n, 4096 - n, fmt, ap);
    va_end(ap);
}

/* ---- the child's side */
static HWND kid_e;
static char *out;                    /* the log of this side's windows */
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    const char *n = (GetWindowLongW(h, GWL_ID) == 7) ? "G" : "E";
    switch (m) {
    case WM_CREATE: say(out, "%s:create ", n); break;
    case WM_DESTROY: say(out, "%s:destroy ", n); if (out == sh->third) PostQuitMessage(0); break;
    case WM_SHOWWINDOW: say(out, "%s:show%d,%d ", n, (int)wp, (int)lp); break;
    case WM_WINDOWPOSCHANGING: say(out, "%s:changing%x ", n, ((WINDOWPOS *)lp)->flags); break;
    case WM_WINDOWPOSCHANGED: say(out, "%s:changed%x ", n, ((WINDOWPOS *)lp)->flags); break;
    case WM_SIZE: say(out, "%s:size%d,%d ", n, LOWORD(lp), HIWORD(lp)); break;
    case WM_MOVE: say(out, "%s:move%d,%d ", n, (short)LOWORD(lp), (short)HIWORD(lp)); break;
    case WM_NCPAINT: say(out, "%s:ncpaint ", n); break;
    case WM_ERASEBKGND: say(out, "%s:erase ", n); break;
    case WM_SETFOCUS: say(out, "%s:focus ", n); break;
    case WM_KILLFOCUS: say(out, "%s:unfocus%s ", n, H(sh->parent) == (HWND)wp ? "(parent)" : ""); break;
    case WM_MOUSEMOVE: {   /* the one that SetWindowPos makes, with the new place */
        POINT c; GetCursorPos(&c); ScreenToClient(h, &c);
        if (sh->cmd == K_NUDGE && c.x == (short)LOWORD(lp) && c.y == (short)HIWORD(lp) && !strstr(out, ":mouse")) say(out, "%s:mouse%ld,%ld ", n, c.x, c.y);
        break;
    }
    case WM_LBUTTONDOWN: say(out, "%s:down%d,%d ", n, LOWORD(lp), HIWORD(lp)); break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        say(out, "%s:paint%ld,%ld-%ld,%ld ", n, ps.rcPaint.left, ps.rcPaint.top, ps.rcPaint.right, ps.rcPaint.bottom);
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush(*n == 'G' ? RGB(0, 0, 255) : RGB(255, 0, 0));
        FillRect(dc, &r, b); DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
}
/* everything painted: a child's WM_PAINT waits for that of its parent, which is another thread's */
static BOOL owes_paint(HWND h) { return h && IsWindowVisible(h) && GetUpdateRect(h, NULL, FALSE); }
static void settle(void)
{
    pump();
    for (int i = 0; i < 2000 && (owes_paint(H(sh->e)) || owes_paint(H(sh->g))); i++) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
}
static void kid_state(void)
{
    RECT r = { 0 };
    BOOL u = GetUpdateRect(H(sh->e), &r, FALSE);
    say(sh->log, "[visible%d update%d:%ld,%ld-%ld,%ld", IsWindowVisible(H(sh->e)), u, r.left, r.top, r.right, r.bottom);
    if (sh->g) { u = GetUpdateRect(H(sh->g), &r, FALSE); say(sh->log, " G visible%d update%d", IsWindowVisible(H(sh->g)), u); }
    say(sh->log, "] ");
}
static void kid_loop(void)
{
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, (HBRUSH)(COLOR_WINDOW + 1), NULL, L"embpaintkid" };
    RegisterClassW(&wc);
    for (;;) {
        DWORD r;
        while ((r = MsgWaitForMultipleObjects(1, &ev_go, FALSE, 60000, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
        if (r != WAIT_OBJECT_0) return;   /* the host is gone */
        LONG c = sh->cmd;
        HWND p = H(sh->parent), e = H(sh->e);
        if (c == K_END) { SetEvent(ev_done); return; }
        switch (c) {
        case K_CREATE: case K_CREATE_HIDDEN:
            e = kid_e = CreateWindowExW(0, L"embpaintkid", L"e", WS_CHILD | WS_BORDER | WS_CLIPCHILDREN | (c == K_CREATE ? WS_VISIBLE : 0), 10, 20, 102, 82, p, (HMENU)5, NULL, NULL);
            sh->e = N(e);
            break;
        case K_TOPLEVEL:
            e = kid_e = CreateWindowExW(0, L"embpaintkid", L"e", WS_POPUP, 10, 20, 100, 80, NULL, NULL, NULL, NULL);
            ShowWindow(e, SW_SHOWNOACTIVATE);   /* (which process is in the foreground is not the question) */
            sh->e = N(e);
            pump(); sh->log[0] = 0;
            break;
        case K_SETPARENT:
            if (!(GetWindowLongW(e, GWL_STYLE) & WS_CHILD)) SetWindowLongW(e, GWL_STYLE, (GetWindowLongW(e, GWL_STYLE) & ~WS_POPUP) | WS_CHILD);
            sh->log[0] = 0;   /* (the frame of the style change is another matter) */
            SetParent(e, p);
            break;
        case K_HIDE: ShowWindow(e, SW_HIDE); break;
        case K_SHOW: ShowWindow(e, SW_SHOW); break;
        case K_SWP_SHOW: SetWindowPos(e, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW); break;
        case K_RESIZE: SetWindowPos(e, NULL, 0, 0, 122, 92, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); break;
        case K_MOVE: SetWindowPos(e, NULL, 30, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); break;
        case K_NUDGE: SetWindowPos(e, NULL, 13, 23, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); break;
        case K_VISIBLE: {   /* every repaint asks this: bug: 4500 ns for a child of another process; the best of 20 rounds, so load does not matter */
            LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
            double best = 1e9;
            for (int i = 0; i < 20; i++) {
                QueryPerformanceCounter(&a);
                for (int k = 0; k < 50; k++) IsWindowVisible(e);
                QueryPerformanceCounter(&b);
                double ns = 1e9 * (double)(b.QuadPart - a.QuadPart) / (double)f.QuadPart / 50;
                if (ns < best) best = ns;
            }
            if (best < 500) say(sh->log, "E:fast "); else say(sh->log, "E:slow%d ", (int)best);
            break;
        }
        case K_GRANDCHILD: sh->g = N(CreateWindowExW(0, L"embpaintkid", L"g", WS_CHILD | WS_VISIBLE, 5, 6, 40, 30, e, (HMENU)7, NULL, NULL)); break;
        case K_INVALIDATE: InvalidateRect(e, NULL, TRUE); break;
        case K_FOCUS: SetFocus(e); break;
        case K_MAXIMIZE: ShowWindow(e, SW_MAXIMIZE); break;
        case K_MINIMIZE: ShowWindow(e, SW_MINIMIZE); break;
        case K_RESTORE: ShowWindow(e, SW_RESTORE); break;
        case K_DESTROY: DestroyWindow(e); sh->e = sh->g = 0; break;
        }
        if (sh->e && c != K_STATE) kid_state();
        settle();
        if (c == K_NUDGE)   /* Windows sends this one a moment later */
            for (DWORD t = GetTickCount(); !strstr(sh->log, ":mouse") && GetTickCount() - t < 10000; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
        /* what the host did reaches another process a moment later; then nothing more may come */
        if (sh->want_ms) {
            for (DWORD t = GetTickCount(); strncmp(sh->log, sh->want, strlen(sh->want)) && GetTickCount() - t < (DWORD)sh->want_ms; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
            MsgWaitForMultipleObjects(0, NULL, FALSE, 15, QS_ALLINPUT); settle();
        }
        if (IsWindow(H(sh->e)) && c == K_STATE) kid_state();
        SetEvent(ev_done);
    }
}
/* the third process: a window in E, until it is destroyed with it */
static void third_loop(void)
{
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, (HBRUSH)(COLOR_WINDOW + 1), NULL, L"embpaintkid" };
    RegisterClassW(&wc);
    sh->g = N(CreateWindowExW(0, L"embpaintkid", L"g", WS_CHILD | WS_VISIBLE, 5, 6, 40, 30, H(sh->e), (HMENU)7, NULL, NULL));
    if (!sh->g) return;
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
}
static DWORD WINAPI kid_thread(void *a) { (void)a; kid_loop(); return 0; }

/* ---- the host's side */
static char host_log[4096];
static HWND top, par;
static LRESULT CALLBACK host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PARENTNOTIFY) {
        HWND c = (HWND)lp;
        if (LOWORD(wp) == WM_LBUTTONDOWN) say(host_log, "%s:notify%x,%d,%d ", h == top ? "top" : "parent", LOWORD(wp), (short)LOWORD(lp), (short)HIWORD(lp));
        else if (h == par) say(host_log, "notify%x,%d%s ", LOWORD(wp), HIWORD(wp), LOWORD(wp) != WM_CREATE || GetWindow(h, GW_CHILD) == c ? "" : "(not its child)");
    }
    if (m == WM_SETFOCUS || m == WM_KILLFOCUS || (m == WM_DESTROY && h == par)) say(host_log, "%s:%s ", h == top ? "top" : "parent", m == WM_SETFOCUS ? "focus" : m == WM_KILLFOCUS ? "unfocus" : "destroy");
    if (m == WM_PAINT) { PAINTSTRUCT ps; BeginPaint(h, &ps); EndPaint(h, &ps); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
#define STEPS 100
static char logs[2][STEPS][4096], hosts[2][STEPS][512], names[STEPS][40];
static int nstep, mode, asleep, clipped;
/* what the parent got, and who has the focus of the shared input queue */
static void host_line(char *out, size_t n)
{
    pump();
    HWND f = GetFocus();
    snprintf(out, n, "%sfocus:%s", host_log, !f ? "none" : f == par ? "parent" : f == top ? "top" : f == H(sh->e) ? "child" : "other");
}
static void kid_do(const char *name, int cmd)
{
    sh->cmd = cmd;
    SetEvent(ev_go);
    DWORD t = GetTickCount();
    for (;;) {
        DWORD r = MsgWaitForMultipleObjects(1, &ev_done, FALSE, 40000, QS_ALLINPUT);
        if (r == WAIT_OBJECT_0) break;
        pump();
        if (r == WAIT_TIMEOUT || GetTickCount() - t > 40000) { CHECK(0, "%s: the child's side does not answer", name); exit(1); }
    }
}
#define ROW "W19-19"   /* scans/bugs.tsv: Titania's texts below go when it is repaired */
/* What Windows sends (win, with WS_CLIPCHILDREN on the parent win_clip, NULL: the same); t, t_clip: what Titania is known to
 * send instead, for a child of this process as well: printed, not failed; anything else fails. Not in here, only compared
 * between the two kinds: steps recorded with the focus in the child (WWC2-18), and steps Windows was not asked about. */
typedef struct { const char *name, *win, *win_clip, *t, *t_clip; } recorded;
static const recorded recs[] = {
    { "create visible", "E:create E:size100,80 E:move11,21 E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 ", "E:create E:size100,80 E:move11,21 E:show1,0 E:changing57 E:ncpaint E:erase E:changed1857 [visible1 update1:0,0-100,80] E:paint0,0-100,80 ",
      NULL, "E:create E:size100,80 E:move11,21 E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 " },
    { "IsWindowVisible", "E:fast [visible1 update0:0,0-0,0] ", NULL, NULL, NULL },   /* (ours, not recorded) */
    { "hide", "E:show0,0 E:changing97 E:changed1897 [visible0 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "show", "E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 ", "E:show1,0 E:changing57 E:ncpaint E:erase E:changed1857 [visible1 update1:0,0-100,80] E:paint0,0-100,80 ",
      NULL, "E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 " },
    { "resize", "E:changing16 E:changed1016 E:size120,90 [visible1 update1:0,0-120,90] E:ncpaint E:erase E:paint0,0-120,90 ", "E:changing16 E:ncpaint E:erase E:changed1016 E:size120,90 [visible1 update1:0,0-120,90] E:paint0,0-120,90 ",
      NULL, "E:changing16 E:changed1016 E:size120,90 [visible1 update1:0,0-120,90] E:ncpaint E:erase E:paint0,0-120,90 " },
    { "move", "E:changing15 E:changed815 E:move31,41 [visible1 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "maximise", "E:changing8020 E:changed8024 E:move0,0 E:size300,200 [visible1 update1:0,0-300,200] E:ncpaint E:erase E:paint0,0-300,200 ", "E:changing8020 E:ncpaint E:erase E:changed8024 E:move0,0 E:size300,200 [visible1 update1:0,0-300,200] E:paint0,0-300,200 ",
      NULL, "E:changing8020 E:changed8024 E:move0,0 E:size300,200 [visible1 update1:0,0-300,200] E:ncpaint E:erase E:paint0,0-300,200 " },
    { "restore from maximised", "E:changing8020 E:changed8024 E:move31,41 E:size120,90 [visible1 update1:0,0-120,90] E:ncpaint E:paint0,0-0,0 ", "E:changing8020 E:ncpaint E:erase E:changed8024 E:move31,41 E:size120,90 [visible1 update0:0,0-0,0] ",
      "E:changing8020 E:changed8024 E:move31,41 E:size120,90 [visible1 update0:0,0-0,0] ", NULL },
    { "minimise", "E:changing8174 E:changed8134 E:move0,172 E:size0,0 [visible1 update1:0,0-0,0] E:ncpaint E:paint0,0-0,0 ", "E:changing8174 E:ncpaint E:changed8134 E:move0,172 E:size0,0 [visible1 update1:0,0-0,0] E:paint0,0-0,0 ",
      NULL, "E:changing8174 E:changed8134 E:move0,172 E:size0,0 [visible1 update1:0,0-0,0] E:ncpaint E:paint0,0-0,0 " },
    { "restore from minimised", "E:changing8120 E:changed8124 E:move31,41 E:size120,90 E:focus [visible1 update1:0,0-120,90] E:ncpaint E:erase E:paint0,0-120,90 ", "E:changing8120 E:ncpaint E:erase E:changed8124 E:move31,41 E:size120,90 E:focus [visible1 update1:0,0-120,90] E:paint0,0-120,90 ",
      "E:changing8120 E:changed8124 E:move31,41 E:size120,90 [visible1 update1:0,0-120,90] E:ncpaint E:erase E:paint0,0-120,90 ", NULL },
    { "focus", "E:unfocus E:focus [visible1 update0:0,0-0,0] ", NULL,
      "E:focus [visible1 update0:0,0-0,0] ", NULL },
    { "grandchild", "G:create G:size40,30 G:move5,6 G:show1,0 G:changing57 E:erase G:ncpaint G:erase G:changed1857 [visible1 update1:5,6-45,36 G visible1 update1] E:paint0,0-0,0 G:paint0,0-40,30 ", NULL,
      "G:create G:size40,30 G:move5,6 G:show1,0 G:changing57 G:changed1857 [visible1 update0:0,0-0,0 G visible1 update1] G:ncpaint G:erase G:paint0,0-40,30 ", NULL },
    { "parent hidden", "[visible0 update0:0,0-0,0 G visible0 update0] ", NULL, NULL, NULL },
    { "invalidated, parent hidden", "[visible0 update0:0,0-0,0 G visible0 update0] ", NULL,
      "[visible0 update1:0,0-120,90 G visible0 update0] ", NULL },
    { "show, parent hidden", "E:show1,0 [visible0 update0:0,0-0,0 G visible0 update0] ", NULL,
      "E:show1,0 [visible0 update1:0,0-120,90 G visible0 update0] ", NULL },
    { "parent shown", "E:ncpaint E:erase E:paint0,0-120,90 G:ncpaint G:erase G:paint0,0-40,30 [visible1 update0:0,0-0,0 G visible1 update0] ", NULL, NULL, NULL },
    { "top-level hidden", "[visible0 update0:0,0-0,0 G visible0 update0] ", NULL, NULL, NULL },
    { "top-level shown", "E:ncpaint E:erase E:paint0,0-120,90 G:ncpaint G:erase G:paint0,0-40,30 [visible1 update0:0,0-0,0 G visible1 update0] ", NULL, NULL, NULL },
    { "minimised", "[visible1 update0:0,0-0,0 G visible1 update0] ", NULL, NULL, NULL },
    { "restored", "E:ncpaint E:erase E:paint0,0-120,90 G:ncpaint G:erase G:paint0,0-40,30 [visible1 update0:0,0-0,0 G visible1 update0] ", NULL,
      "[visible1 update0:0,0-0,0 G visible1 update0] ", NULL },
    { "parent moved", "[visible1 update0:0,0-0,0 G visible1 update0] ", NULL, NULL, NULL },
    { "parent resized", "[visible1 update0:0,0-0,0 G visible1 update0] ", NULL, NULL, NULL },
    { "click", "E:down60,50 [visible1 update0:0,0-0,0 G visible1 update0] ", NULL, NULL, NULL },
    { "create hidden", "E:create E:size100,80 E:move11,21 [visible0 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "SetWindowPos shows it", "E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 ", "E:changing57 E:ncpaint E:erase E:changed1857 [visible1 update1:0,0-100,80] E:paint0,0-100,80 ",
      NULL, "E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 " },
    { "cursor over it", "[visible1 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "moved under the cursor", "E:changing15 E:changed815 E:move14,24 [visible1 update0:0,0-0,0] E:mouse57,47 ", NULL, NULL, NULL },
    { "destroy", "E:show0,0 E:changing97 E:changed1897 E:destroy ", NULL, NULL, NULL },
    { "top-level window", "[visible1 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "SetParent", "E:show0,0 E:changing97 E:changed20001897 E:changing5 E:changed80d E:move10,20 E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 ", "E:show0,0 E:changing97 E:changed20001897 E:changing5 E:changed80d E:move10,20 E:show1,0 E:changing57 E:ncpaint E:erase E:changed1857 [visible1 update1:0,0-100,80] E:paint0,0-100,80 ",
      "E:show0,0 E:changing1 E:changed80d E:move10,20 E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 ", NULL },
    { "top-level window 2", "[visible1 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "SetParent, parent hidden", "E:show0,0 E:changing97 E:changed20001897 E:changing5 E:changed80d E:move10,20 E:show1,0 [visible0 update0:0,0-0,0] ", NULL,
      "E:show0,0 E:changing1 E:changed80d E:move10,20 E:show1,0 [visible0 update0:0,0-0,0] ", NULL },
    { "parent shown 2", "E:ncpaint E:erase E:paint0,0-100,80 [visible1 update0:0,0-0,0] ", NULL, NULL, NULL },
    { "parent destroyed", "E:destroy ", NULL, NULL, NULL },
    { "create in another parent", "E:create E:size100,80 E:move11,21 E:show1,0 E:changing57 E:changed1857 [visible1 update1:0,0-100,80] E:ncpaint E:erase E:paint0,0-100,80 ", NULL, NULL, NULL },
    { NULL, NULL, NULL, NULL, NULL }
};
/* the child's side runs cmd (after the host did its part) */
static void step(const char *name, int cmd)
{
    int i = nstep++;
    if (i >= STEPS) { CHECK(0, "STEPS"); exit(1); }
    snprintf(names[i], sizeof names[i], "%s", name);
    DWORD limit = fails > 4 ? 60 : 10000;   /* (when all is wrong already, the rest need not take minutes) */
    sh->want_ms = mode ? (LONG)limit : 0;
    if (mode) { strcpy(sh->want, logs[0][i]); if (cmd == K_STATE) { char *b = strrchr(sh->want, '['); if (b) *b = 0; } }
    if (asleep) {   /* the child's thread sleeps in a message wait: the host's change alone wakes it */
        DWORD t0 = GetTickCount();
        while (!strstr(sh->log, "E:paint") && GetTickCount() - t0 < limit) { pump(); Sleep(1); }
        CHECK(strstr(sh->log, "E:paint"), "%s, %s: the sleeping thread of the child is not woken to paint", name, mode ? "other process" : "other thread");
    }
    asleep = 0;
    kid_do(name, cmd);
    DWORD t;
    host_line(hosts[mode][i], sizeof hosts[mode][i]);
    for (t = GetTickCount(); mode && strcmp(hosts[1][i], hosts[0][i]) && GetTickCount() - t < limit; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); host_line(hosts[1][i], sizeof hosts[1][i]); }
    strcpy(logs[mode][i], sh->log);
    if (getenv("EMBPAINT_LOG")) printf("%d %-28s %s| %s\n", mode, name, sh->log, hosts[mode][i]);
    for (const recorded *w = recs; w->name; w++) {
        if (strcmp(w->name, name)) continue;
        const char *want = clipped && w->win_clip ? w->win_clip : w->win, *t = clipped && w->t_clip ? w->t_clip : w->t;
        if (!strcmp(sh->log, want)) break;
        if (t && !strcmp(sh->log, t)) { if (!mode) printf("KNOWN DIFFERENCE " ROW ", %s%s:\n   got     %s\n   Windows %s\n", name, clipped ? ", parent with WS_CLIPCHILDREN" : "", sh->log, want); }
        else CHECK(0, "%s, %s:\n   got     %s\n   Windows %s", name, mode ? "other process" : "other thread", sh->log, want);
        break;
    }
    if (mode) {
        CHECK(!strcmp(logs[1][i], logs[0][i]), "%s: a child of another process differs from one of this process:\n   got  %s\n   want %s", name, logs[1][i], logs[0][i]);
        CHECK(!strcmp(hosts[1][i], hosts[0][i]), "%s: the parent of a child of another process:\n   got  %s\n   want %s", name, hosts[1][i], hosts[0][i]);
    }
    sh->log[0] = host_log[0] = 0;
}
static void run_all(void)
{
    for (int clip = 0; clip < 2; clip++) {
        top = CreateWindowExW(0, L"embpainthost", L"t", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 400, 300, NULL, NULL, NULL, NULL);
        par = CreateWindowExW(0, L"embpainthost", L"p", WS_CHILD | WS_VISIBLE | (clip ? WS_CLIPCHILDREN : 0), 20, 30, 300, 200, top, NULL, NULL, NULL);
        CHECK(top && par, "host windows");
        pump();
        host_log[0] = 0; clipped = clip;
        sh->parent = N(par); sh->e = sh->g = 0;
        step("create visible", K_CREATE);
        step("IsWindowVisible", K_VISIBLE);
        step("hide", K_HIDE);
        step("show", K_SHOW);
        step("resize", K_RESIZE);
        step("move", K_MOVE);
        step("maximise", K_MAXIMIZE);
        step("restore from maximised", K_RESTORE);
        step("minimise", K_MINIMIZE);
        step("restore from minimised", K_RESTORE);
        SetForegroundWindow(top); SetFocus(top);
        step("focus", K_FOCUS);
        SetFocus(top); step("focus taken back", K_STATE);
        step("grandchild", K_GRANDCHILD);
        ShowWindow(par, SW_HIDE); step("parent hidden", K_STATE);
        step("invalidated, parent hidden", K_INVALIDATE);
        step("hide, parent hidden", K_HIDE);
        step("show, parent hidden", K_SHOW);
        asleep = 1; ShowWindow(par, SW_SHOW); step("parent shown", K_STATE);
        ShowWindow(top, SW_HIDE); step("top-level hidden", K_STATE);
        asleep = 1; ShowWindow(top, SW_SHOW); step("top-level shown", K_STATE);
        ShowWindow(top, SW_MINIMIZE); step("minimised", K_STATE);
        ShowWindow(top, SW_RESTORE); step("restored", K_STATE);
        MoveWindow(par, 10, 15, 300, 200, TRUE); step("parent moved", K_STATE);
        MoveWindow(par, 10, 15, 320, 220, TRUE); step("parent resized", K_STATE);
        {
            POINT at = { 30 + 1 + 60, 40 + 1 + 50 }; ClientToScreen(par, &at); SetCursorPos(at.x, at.y);
            INPUT c[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
            c[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; c[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
            CHECK(SendInput(2, c, sizeof c[0]) == 2, "SendInput");
        }
        step("click", K_STATE);
        step("destroy with a grandchild", K_DESTROY);
        step("create hidden", K_CREATE_HIDDEN);
        step("SetWindowPos shows it", K_SWP_SHOW);
        {
            POINT at = { 10 + 1 + 60, 20 + 1 + 50 }; ClientToScreen(par, &at); SetCursorPos(at.x, at.y);
        }
        step("cursor over it", K_STATE);
        step("moved under the cursor", K_NUDGE);
        step("destroy", K_DESTROY);
        step("top-level window", K_TOPLEVEL);
        step("SetParent", K_SETPARENT);
        step("destroy", K_DESTROY);
        ShowWindow(par, SW_HIDE);
        step("top-level window 2", K_TOPLEVEL);
        step("SetParent, parent hidden", K_SETPARENT);
        ShowWindow(par, SW_SHOW); step("parent shown 2", K_STATE);
        DestroyWindow(par); step("parent destroyed", K_STATE);
        par = CreateWindowExW(0, L"embpainthost", L"p", WS_CHILD | WS_VISIBLE, 20, 30, 300, 200, top, NULL, NULL, NULL);
        sh->parent = N(par); clipped = 0;
        step("create in another parent", K_CREATE);
        step("focus in another parent", K_FOCUS);
        DestroyWindow(top); step("top-level destroyed with the focus in the child", K_STATE);
        pump();
    }
}
/* E of the second process and G of a third one in it: both paint again whenever something above them is shown again */
static void third_does(const char *name, BOOL seen)
{
    DWORD t = GetTickCount();
    BOOL ok;
    while (!(ok = seen ? strstr(sh->third, "G:paint0,0-40,30") && strstr(sh->log, "E:paint0,0-100,80") : !IsWindowVisible(H(sh->g)) && !IsWindowVisible(H(sh->e))) && GetTickCount() - t < 10000) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
    CHECK(ok, "third process, %s: %s; they got %s| %s", name, seen ? "no WM_PAINT" : "still visible", sh->log, sh->third);
    CHECK(IsWindowVisible(H(sh->g)) == seen && IsWindowVisible(H(sh->e)) == seen, "third process, %s: IsWindowVisible", name);
    if (!seen) { Sleep(30); CHECK(!strstr(sh->third, "paint") && !strstr(sh->log, "paint"), "third process, %s: painted while hidden: %s| %s", name, sh->log, sh->third); }
    if (getenv("EMBPAINT_LOG")) printf("3 %-28s %s| %s\n", name, sh->log, sh->third);
    sh->log[0] = sh->third[0] = 0;
}
static void run_third(const char *exe, const char *name)
{
    char cmd[1024];
    top = CreateWindowExW(0, L"embpainthost", L"t", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 400, 300, NULL, NULL, NULL, NULL);
    par = CreateWindowExW(0, L"embpainthost", L"p", WS_CHILD | WS_VISIBLE, 20, 30, 300, 200, top, NULL, NULL, NULL);
    sh->parent = N(par); sh->e = sh->g = 0;
    pump();
    kid_do("third process", K_CREATE);
    snprintf(cmd, sizeof cmd, "\"%s\" third %s", exe, name);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %s", cmd); return; }
    third_does("create", TRUE);
    ShowWindow(par, SW_HIDE); third_does("parent hidden", FALSE);
    ShowWindow(par, SW_SHOW); third_does("parent shown", TRUE);
    ShowWindow(top, SW_HIDE); third_does("top-level hidden", FALSE);
    ShowWindow(top, SW_SHOW); third_does("top-level shown", TRUE);
    /* WS_VISIBLE without ShowWindow. Bug: told that the parent is hidden, the child never heard that it shows again */
    SendMessageW(par, WM_SETREDRAW, FALSE, 0); SetWindowPos(top, NULL, 41, 50, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    third_does("parent without redraw, a window moved", FALSE);
    SendMessageW(par, WM_SETREDRAW, TRUE, 0); third_does("parent with redraw", TRUE);
    LONG st = GetWindowLongW(par, GWL_STYLE);
    SetWindowLongW(par, GWL_STYLE, st & ~WS_VISIBLE); third_does("parent's style hidden", FALSE);
    SetWindowLongW(par, GWL_STYLE, st); third_does("parent's style visible", TRUE);
    kid_do("third process", K_HIDE); third_does("child hidden", FALSE);
    kid_do("third process", K_SHOW); third_does("child shown", TRUE);
    kid_do("third process", K_DESTROY);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "the third process ends with its window");
    CHECK(!strcmp(sh->third, "G:destroy "), "third process, child destroyed: %s", sh->third);
    DestroyWindow(top);
    pump();
}
int main(int argc, char **argv)
{
    char name[64];
    if (argc > 2) snprintf(name, sizeof name, "%s", argv[2]);
    else snprintf(name, sizeof name, "embpaint-%lu", GetCurrentProcessId());
    char ev[80];
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(shared), name);
    sh = (shared *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(shared));
    snprintf(ev, sizeof ev, "%s-go", name); ev_go = CreateEventA(NULL, FALSE, FALSE, ev);
    snprintf(ev, sizeof ev, "%s-done", name); ev_done = CreateEventA(NULL, FALSE, FALSE, ev);
    if (!sh || !ev_go || !ev_done) { printf("no shared memory\n"); return 1; }
    out = sh->log;
    if (argc > 2 && !strcmp(argv[1], "kid")) { kid_loop(); return 0; }
    if (argc > 2) { out = sh->third; third_loop(); return 0; }

    WNDCLASSW wc = { 0, host_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, (HBRUSH)(COLOR_BTNFACE + 1), NULL, L"embpainthost" };
    RegisterClassW(&wc);
    HANDLE kid = CreateThread(NULL, 0, kid_thread, NULL, 0, NULL);
    run_all();
    sh->cmd = K_END; SetEvent(ev_go);
    CHECK(WaitForSingleObject(kid, 5000) == WAIT_OBJECT_0, "the child's thread ends");
    WaitForSingleObject(ev_done, 1000);

    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" kid %s", argc > 1 ? argv[1] : exe, name);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %s", cmd); return 1; }
    mode = 1; nstep = 0;
    run_all();
    sh->want_ms = 0;
    run_third(argc > 1 ? argv[1] : exe, name);
    sh->cmd = K_END; SetEvent(ev_go);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "the child's process ends");
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0, "exit code of the child's process: %lx", code);
    if (fails) printf("%d failures\n", fails);
    else printf("TEST_EMBEDDED_PAINT_1440 OK\n");
    return fails != 0;
}
