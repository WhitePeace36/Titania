/*
 * Wave 1076: Wine conformance burn-down (advapi32:registry/security, user32:msg/win, shell32:shlfileop),
 * Windows 11 26100 behaviour of the window manager:
 *
 *   1. CreateWindowEx of a window that is no child with a menu that is none: NULL, ERROR_INVALID_MENU_HANDLE
 *      (WS_CHILD | WS_POPUP too); a child's id is no menu.
 *   2. WS_EX_MDICHILD needs an MDIClient parent: any other parent (the desktop too) fails.
 *   3. Get/SetProcessDefaultLayout: NULL is ERROR_NOACCESS, any value is kept; LAYOUT_RTL mirrors new windows of
 *      no parent; a child inherits WS_EX_LAYOUTRTL from its parent unless that one has WS_EX_NOINHERITLAYOUT.
 *   4. Message-only windows: the root's class is "Message"; FindWindowEx(NULL, NULL) finds them after the
 *      top-level ones, the root as parent equals HWND_MESSAGE, the desktop as parent does not; they are never
 *      visible; GetWindowLong/GetWindowText of the root and the desktop answer without an error.
 *   5. SetWindowPos/DeferWindowPos of a message-only window to HWND_(NO)TOPMOST does nothing (TRUE);
 *      with SWP_NOZORDER it moves.
 *   6. WM_WINDOWPOSCHANGED: SWP_NOSIZE/NOMOVE say whether the window rectangle changed, SWP_NOCLIENTSIZE/
 *      NOCLIENTMOVE whether the client area did; DefWindowProc's WM_SIZE and WM_MOVE follow the client flags.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)
#ifndef SWP_NOCLIENTSIZE
#define SWP_NOCLIENTSIZE 0x0800
#define SWP_NOCLIENTMOVE 0x1000
#endif
#define SENTINEL 0xdeadbeefu

static UINT g_wpc_flags, g_wpc_count, g_moves, g_sizes;
static LRESULT CALLBACK rec_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGED) { g_wpc_flags = ((WINDOWPOS *)lp)->flags; g_wpc_count++; }
    if (m == WM_MOVE) g_moves++;
    if (m == WM_SIZE) g_sizes++;
    return DefWindowProcA(h, m, wp, lp);
}
static void reset_rec(void) { g_wpc_flags = 0; g_wpc_count = g_moves = g_sizes = 0; }

static HWND popup(DWORD ex, DWORD style, HWND parent, HMENU menu)
{
    return CreateWindowExA(ex, "w1076", "w1076", style, 10, 10, 100, 80, parent, menu, GetModuleHandleA(NULL), NULL);
}

/* ------------------------------------------------------------------ 1. invalid menu handle */
static void test_invalid_menu(void)
{
    HWND h;
    SetLastError(SENTINEL);
    h = popup(0, WS_POPUP, NULL, (HMENU)1);
    CHECK(!h && GetLastError() == ERROR_INVALID_MENU_HANDLE, "popup bad menu h=%p gle=%lu", h, GetLastError());
    if (h) DestroyWindow(h);
    SetLastError(SENTINEL);
    h = popup(0, WS_OVERLAPPEDWINDOW, NULL, (HMENU)(ULONG_PTR)0x7777);
    CHECK(!h && GetLastError() == ERROR_INVALID_MENU_HANDLE, "overlapped bad menu h=%p gle=%lu", h, GetLastError());
    if (h) DestroyWindow(h);

    HWND parent = popup(0, WS_POPUP, NULL, NULL);
    CHECK(parent != NULL, "parent gle=%lu", GetLastError());
    SetLastError(SENTINEL);
    h = popup(0, WS_CHILD | WS_POPUP, parent, (HMENU)1);   /* not a child: the menu counts */
    CHECK(!h && GetLastError() == ERROR_INVALID_MENU_HANDLE, "child|popup bad menu h=%p gle=%lu", h, GetLastError());
    if (h) DestroyWindow(h);
    h = popup(0, WS_CHILD, parent, (HMENU)1);   /* a child: the id */
    CHECK(h != NULL && GetDlgCtrlID(h) == 1, "child id h=%p", h);
    if (h) DestroyWindow(h);

    HMENU m = CreateMenu();
    h = popup(0, WS_OVERLAPPEDWINDOW, NULL, m);
    CHECK(h != NULL && GetMenu(h) == m, "real menu h=%p", h);
    if (h) DestroyWindow(h);   /* takes the menu with it */
    else DestroyMenu(m);
    DestroyWindow(parent);
}

/* ------------------------------------------------------------------ 2. WS_EX_MDICHILD */
static void test_mdichild(void)
{
    HWND frame = popup(0, WS_OVERLAPPEDWINDOW, NULL, NULL);
    CHECK(frame != NULL, "frame");
    HWND plain = CreateWindowExA(0, "static", "", WS_CHILD, 0, 0, 50, 50, frame, NULL, NULL, NULL);
    HWND h = CreateWindowExA(WS_EX_MDICHILD, "w1076", "mdi", WS_CHILD, 0, 0, 50, 50, plain, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(!h, "MDI child of a static h=%p", h);
    if (h) DestroyWindow(h);
    h = CreateWindowExA(WS_EX_MDICHILD, "w1076", "mdi", WS_CHILD, 0, 0, 50, 50, GetDesktopWindow(), NULL, GetModuleHandleA(NULL), NULL);
    CHECK(!h, "MDI child of the desktop h=%p", h);
    if (h) DestroyWindow(h);
    SetLastError(SENTINEL);
    h = CreateWindowExA(WS_EX_MDICHILD, "w1076", "mdi", WS_CHILD, 0, 0, 50, 50, (HWND)(ULONG_PTR)0xdead0, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(!h && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "MDI child of no window gle=%lu", GetLastError());

    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    HWND client = CreateWindowExA(0, "MDICLIENT", NULL, WS_CHILD | MDIS_ALLCHILDSTYLES, 0, 0, 200, 200, frame, NULL, NULL, &ccs);
    CHECK(client != NULL, "MDICLIENT gle=%lu", GetLastError());
    h = CreateWindowExA(WS_EX_MDICHILD, "w1076", "mdi", WS_CHILD, 0, 0, 50, 50, client, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(h != NULL && GetParent(h) == client, "MDI child of the client h=%p", h);
    if (h) DestroyWindow(h);
    DestroyWindow(frame);
}

/* ------------------------------------------------------------------ 3. process default layout */
static void test_layout(void)
{
    DWORD lay = SENTINEL;
    SetLastError(SENTINEL);
    CHECK(!GetProcessDefaultLayout(NULL) && GetLastError() == ERROR_NOACCESS, "Get(NULL) gle=%lu", GetLastError());
    CHECK(GetProcessDefaultLayout(&lay) && lay == 0, "default %lx", lay);
    CHECK(SetProcessDefaultLayout(7), "Set(7) gle=%lu", GetLastError());
    CHECK(GetProcessDefaultLayout(&lay) && lay == 7, "kept %lx", lay);
    CHECK(SetProcessDefaultLayout(LAYOUT_RTL), "Set(RTL)");

    HWND top = popup(WS_EX_APPWINDOW, WS_POPUP, NULL, NULL);
    CHECK(top && GetWindowLongA(top, GWL_EXSTYLE) == (WS_EX_APPWINDOW | WS_EX_LAYOUTRTL), "top ex %lx", GetWindowLongA(top, GWL_EXSTYLE));
    HWND owned = popup(WS_EX_APPWINDOW, WS_POPUP, top, NULL);   /* owned: not the process default */
    CHECK(owned && GetWindowLongA(owned, GWL_EXSTYLE) == WS_EX_APPWINDOW, "owned ex %lx", GetWindowLongA(owned, GWL_EXSTYLE));
    if (owned) DestroyWindow(owned);
    CHECK(SetProcessDefaultLayout(0), "Set(0)");
    HWND child = CreateWindowExA(0, "static", NULL, WS_CHILD, 0, 0, 20, 20, top, NULL, NULL, NULL);
    CHECK(child && (GetWindowLongA(child, GWL_EXSTYLE) & WS_EX_LAYOUTRTL), "child inherits ex %lx", GetWindowLongA(child, GWL_EXSTYLE));
    if (child) DestroyWindow(child);
    SetWindowLongA(top, GWL_EXSTYLE, WS_EX_LAYOUTRTL | WS_EX_NOINHERITLAYOUT);
    child = CreateWindowExA(0, "static", NULL, WS_CHILD, 0, 0, 20, 20, top, NULL, NULL, NULL);
    CHECK(child && !(GetWindowLongA(child, GWL_EXSTYLE) & WS_EX_LAYOUTRTL), "NOINHERITLAYOUT ex %lx", GetWindowLongA(child, GWL_EXSTYLE));
    if (child) DestroyWindow(child);
    if (top) DestroyWindow(top);
    top = popup(0, WS_POPUP, NULL, NULL);
    CHECK(top && !(GetWindowLongA(top, GWL_EXSTYLE) & WS_EX_LAYOUTRTL), "after reset ex %lx", GetWindowLongA(top, GWL_EXSTYLE));
    if (top) DestroyWindow(top);
}

/* ------------------------------------------------------------------ 4./5. message-only windows */
static void test_message_windows(void)
{
    HWND top = popup(0, WS_POPUP, NULL, NULL);
    HWND msg = CreateWindowExA(0, "w1076", "w1076 message window", WS_CAPTION | WS_VISIBLE, 100, 100, 200, 200,
                               HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(msg != NULL, "message window gle=%lu", GetLastError());
    HWND root = GetAncestor(msg, GA_PARENT);
    CHECK(root && root != GetDesktopWindow() && !GetParent(msg), "root %p", root);
    char cls[32] = "x"; WCHAR wcls[32] = L"x";
    CHECK(GetClassNameA(root, cls, sizeof cls) == 7 && !strcmp(cls, "Message"), "class '%s'", cls);
    CHECK(GetClassNameW(root, wcls, 32) == 7 && !wcscmp(wcls, L"Message"), "class W");
    CHECK(GetClassNameA(root, cls, 4) == 3 && !strcmp(cls, "Mes"), "class cut '%s'", cls);
    CHECK(GetClassNameA(GetDesktopWindow(), cls, sizeof cls) == 6 && !strcmp(cls, "#32769"), "desktop class '%s'", cls);

    CHECK(FindWindowExA(NULL, NULL, NULL, "w1076 message window") == msg, "FindWindowEx(NULL) finds it");
    CHECK(FindWindowA(NULL, "w1076 message window") == msg, "FindWindow finds it");
    CHECK(FindWindowExA(HWND_MESSAGE, NULL, NULL, "w1076 message window") == msg, "HWND_MESSAGE");
    CHECK(FindWindowExA(root, NULL, NULL, "w1076 message window") == msg, "root as parent");
    SetLastError(SENTINEL);
    CHECK(!FindWindowExA(GetDesktopWindow(), NULL, NULL, "w1076 message window") && GetLastError() == SENTINEL,
          "desktop as parent gle=%lu", GetLastError());
    CHECK(FindWindowExA(NULL, NULL, "w1076", "w1076") == top, "a top-level window first");
    CHECK(!FindWindowExA(NULL, top, NULL, "w1076 message window"), "after a window: top-level ones only");

    CHECK(GetWindowLongA(msg, GWL_STYLE) & WS_VISIBLE, "WS_VISIBLE kept");
    CHECK(!IsWindowVisible(msg), "message window not visible");
    SetLastError(SENTINEL);
    CHECK(!IsWindowVisible(root) && GetLastError() == SENTINEL, "root not visible gle=%lu", GetLastError());
    CHECK(IsWindowEnabled(root), "root enabled");
    HWND mchild = CreateWindowExA(0, "w1076", "w1076 message child", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10,
                                  HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(mchild && !IsWindowVisible(mchild), "WS_CHILD message window not visible %p", mchild);
    if (mchild) DestroyWindow(mchild);
    UINT rl = RealGetWindowClassA(root, cls, sizeof cls);
    CHECK(rl == 7 && !strcmp(cls, "Message"), "RealGetWindowClassA root %u '%s' gle=%lu", rl, cls, GetLastError());
    rl = RealGetWindowClassW(root, wcls, 32);
    CHECK(rl == 7 && !wcscmp(wcls, L"Message"), "RealGetWindowClassW root %u gle=%lu", rl, GetLastError());

    static const struct { int off; LONG_PTR want; DWORD err; } t[] = {
        { GWLP_USERDATA, 0, 0 }, { GWL_STYLE, WS_POPUP | WS_CLIPSIBLINGS | WS_CLIPCHILDREN, 0 }, { GWL_EXSTYLE, 0, 0 },
        { GWLP_ID, 0, 0 }, { GWLP_WNDPROC, 0, ERROR_ACCESS_DENIED }, { 0, 0, ERROR_INVALID_INDEX },
    };
    for (int i = 0; i < (int)(sizeof t / sizeof t[0]); i++) {
        SetLastError(SENTINEL);
        LONG_PTR v = GetWindowLongPtrW(root, t[i].off);
        CHECK(v == t[i].want && GetLastError() == (t[i].err ? t[i].err : SENTINEL), "root off %d v=%llx gle=%lu", t[i].off, (unsigned long long)v, GetLastError());
    }
    SetLastError(SENTINEL);
    LONG ds = GetWindowLongA(GetDesktopWindow(), GWL_STYLE);
    CHECK(ds == (LONG)(WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN) && GetLastError() == SENTINEL, "desktop style %lx", ds);
    SetLastError(SENTINEL);
    CHECK(!GetWindowLongPtrW(GetDesktopWindow(), GWLP_WNDPROC) && GetLastError() == ERROR_ACCESS_DENIED, "desktop wndproc gle=%lu", GetLastError());
    /* GWL_STYLE through GetWindowLongPtr is zero-extended on x64 (WS_POPUP is bit 31) */
    CHECK((ULONG_PTR)GetWindowLongPtrW(top, GWL_STYLE) == (DWORD)GetWindowLongW(top, GWL_STYLE), "popup style zero-extended");
    CHECK((ULONG_PTR)GetWindowLongPtrA(GetDesktopWindow(), GWL_STYLE) == (DWORD)ds, "desktop style zero-extended");
#ifdef _WIN64
    SetLastError(SENTINEL);
    CHECK(!GetWindowLongA(root, GWLP_HINSTANCE) && GetLastError() == ERROR_INVALID_INDEX, "32-bit GWLP_HINSTANCE gle=%lu", GetLastError());
#endif
    char txt[8] = "x";
    SetLastError(SENTINEL);
    CHECK(!GetWindowTextA(root, txt, sizeof txt) && !txt[0] && GetLastError() == SENTINEL, "root text gle=%lu", GetLastError());
    SetLastError(SENTINEL);
    CHECK(!GetWindowTextLengthW(GetDesktopWindow()) && GetLastError() == SENTINEL, "desktop text length gle=%lu", GetLastError());
    SetLastError(SENTINEL);
    CHECK(!GetWindowLongA((HWND)(ULONG_PTR)0xdead0, GWL_STYLE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "bad hwnd");

    /* 5. HWND_TOPMOST/NOTOPMOST on a message-only window: nothing happens */
    RECT r;
    SetLastError(SENTINEL);
    CHECK(SetWindowPos(msg, HWND_TOPMOST, 230, 231, 232, 233, 0), "TOPMOST");
    CHECK(SetWindowPos(msg, HWND_NOTOPMOST, 240, 241, 242, 243, SWP_NOACTIVATE), "NOTOPMOST");
    HDWP d = BeginDeferWindowPos(2);
    d = DeferWindowPos(d, msg, HWND_TOPMOST, 250, 251, 252, 253, 0);
    CHECK(d && EndDeferWindowPos(d), "deferred TOPMOST");
    CHECK(GetLastError() == SENTINEL, "no error %lu", GetLastError());
    GetWindowRect(msg, &r);
    CHECK(r.left == 100 && r.top == 100 && r.right == 300 && r.bottom == 300, "unmoved (%ld,%ld)-(%ld,%ld)", r.left, r.top, r.right, r.bottom);
    CHECK(SetWindowPos(msg, HWND_TOPMOST, 230, 231, 232, 233, SWP_NOZORDER | SWP_NOACTIVATE), "NOZORDER");
    GetWindowRect(msg, &r);
    CHECK(r.left == 230 && r.top == 231 && r.right == 462 && r.bottom == 464, "moved (%ld,%ld)-(%ld,%ld)", r.left, r.top, r.right, r.bottom);
    CHECK(SetWindowPos(msg, HWND_TOP, 10, 11, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE), "HWND_TOP still moves");
    GetWindowRect(msg, &r);
    CHECK(r.left == 10 && r.top == 11, "HWND_TOP moved (%ld,%ld)", r.left, r.top);

    DestroyWindow(msg);
    DestroyWindow(top);
}

/* ------------------------------------------------------------------ 6. WM_WINDOWPOSCHANGED client flags */
static void test_poschanged_flags(void)
{
    HWND h = popup(0, WS_POPUP, NULL, NULL);
    CHECK(h != NULL, "popup");
    const UINT q = SWP_NOZORDER | SWP_NOACTIVATE;

    reset_rec();   /* a move: the client moves along */
    SetWindowPos(h, NULL, 20, 30, 0, 0, SWP_NOSIZE | q);
    CHECK(g_wpc_count == 1 && !(g_wpc_flags & (SWP_NOMOVE | SWP_NOCLIENTMOVE)) && (g_wpc_flags & SWP_NOSIZE) && (g_wpc_flags & SWP_NOCLIENTSIZE),
          "move flags %x", g_wpc_flags);
    CHECK(g_moves == 1 && g_sizes == 0, "move: WM_MOVE %u WM_SIZE %u", g_moves, g_sizes);

    reset_rec();   /* a resize */
    SetWindowPos(h, NULL, 0, 0, 150, 90, SWP_NOMOVE | q);
    CHECK(g_wpc_count == 1 && (g_wpc_flags & (SWP_NOMOVE | SWP_NOCLIENTMOVE)) == (SWP_NOMOVE | SWP_NOCLIENTMOVE) &&
          !(g_wpc_flags & (SWP_NOSIZE | SWP_NOCLIENTSIZE)), "size flags %x", g_wpc_flags);
    CHECK(g_moves == 0 && g_sizes == 1, "size: WM_MOVE %u WM_SIZE %u", g_moves, g_sizes);

    reset_rec();   /* a new frame: same window rectangle, a smaller client area that moved */
    SetWindowLongA(h, GWL_STYLE, WS_POPUP | WS_CAPTION);
    SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED | q);
    CHECK(g_wpc_count == 1 && (g_wpc_flags & (SWP_NOMOVE | SWP_NOSIZE)) == (SWP_NOMOVE | SWP_NOSIZE) &&
          !(g_wpc_flags & (SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE)), "frame flags %x", g_wpc_flags);
    CHECK(g_moves == 1 && g_sizes == 1, "frame: WM_MOVE %u WM_SIZE %u", g_moves, g_sizes);
    RECT c; GetClientRect(h, &c);
    CHECK(c.right == 150 - 2 * GetSystemMetrics(SM_CXFIXEDFRAME) || c.bottom < 90, "client %ldx%ld", c.right, c.bottom);

    reset_rec();   /* nothing changes */
    SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED | q);
    CHECK(g_wpc_count == 1 && (g_wpc_flags & (SWP_NOMOVE | SWP_NOSIZE | SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE)) ==
          (SWP_NOMOVE | SWP_NOSIZE | SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE), "same flags %x", g_wpc_flags);
    CHECK(g_moves == 0 && g_sizes == 0, "same: WM_MOVE %u WM_SIZE %u", g_moves, g_sizes);

    /* DefWindowProc follows the client flags of a WINDOWPOS a program passes (Windows) */
    WINDOWPOS wp = { h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE };
    reset_rec();
    DefWindowProcA(h, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
    CHECK(g_moves == 1 && g_sizes == 1, "DefWindowProc NOMOVE|NOSIZE: WM_MOVE %u WM_SIZE %u", g_moves, g_sizes);
    wp.flags = SWP_NOCLIENTMOVE | SWP_NOCLIENTSIZE;
    reset_rec();
    DefWindowProcA(h, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
    CHECK(g_moves == 0 && g_sizes == 0, "DefWindowProc NOCLIENT*: WM_MOVE %u WM_SIZE %u", g_moves, g_sizes);
    reset_rec();
    CHECK(DefWindowProcA(h, WM_WINDOWPOSCHANGED, 0, 0) == 0 && g_moves == 0 && g_sizes == 0, "NULL WINDOWPOS");
    DestroyWindow(h);
}

int main(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = rec_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "w1076";
    if (!RegisterClassA(&wc)) { printf("RegisterClass failed %lu\n", GetLastError()); return 1; }
    test_invalid_menu();
    test_mdichild();
    test_layout();
    test_message_windows();
    test_poschanged_flags();
    printf("wave_1076: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("WAVE_1076 OK\n");
    return g_fail != 0;
}
