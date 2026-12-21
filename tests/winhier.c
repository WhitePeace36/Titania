/* Window hierarchy and hit-testing (src/user32.cpp): EnumWindows/EnumChildWindows/EnumThreadWindows in
 * z-order, FindWindow(Ex) with parents, HWND_MESSAGE and "after", WindowFromPoint and
 * ChildWindowFromPoint(Ex)/RealChildWindowFromPoint, GetLastActivePopup, TrackMouseEvent (leave and
 * hover) and SendInput routing to the window under the cursor. Headless: rectangles are virtual. */
#include <stdio.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HWND A, B, M, C1, C2, G, D, GB, P;
static HWND seen[64]; static int nseen;
static BOOL CALLBACK collect(HWND h, LPARAM lp) { if (nseen < 64) seen[nseen++] = h; return lp ? (nseen < (int)lp) : TRUE; }
static int pos(HWND h) { for (int i = 0; i < nseen; i++) if (seen[i] == h) return i; return -1; }

static int msg_waiting(HWND h, UINT msg, int ms, MSG *out)
{
    DWORD end = GetTickCount() + (DWORD)ms;
    MSG m;
    do {
        while (PeekMessageA(&m, h, 0, 0, PM_REMOVE)) { if (m.message == msg) { if (out) *out = m; return 1; } DispatchMessageA(&m); }
        Sleep(10);
    } while ((int)(end - GetTickCount()) > 0);
    return 0;
}
static void flush(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }   /* dispatching validates WM_PAINT */
static DWORD WINAPI no_windows(void *arg) { (void)arg; return 0; }

static void create(void)
{
    WNDCLASSA wc = { 0, DefWindowProcA, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierTest" };
    RegisterClassA(&wc);
    WNDCLASSA mc = wc; mc.lpszClassName = "WinHierMsgOnly";
    RegisterClassA(&mc);
    A = CreateWindowExA(0, "WinHierTest", "A", WS_POPUP | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
    B = CreateWindowExA(0, "WinHierTest", "B", WS_POPUP | WS_VISIBLE, 350, 250, 200, 200, NULL, NULL, NULL, NULL);   /* overlaps A's corner, on top */
    M = CreateWindowExA(0, "WinHierMsgOnly", "M", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    C1 = CreateWindowExA(0, "static", "c1", WS_CHILD | WS_VISIBLE | SS_NOTIFY, 10, 10, 100, 80, A, (HMENU)1, NULL, NULL);
    G = CreateWindowExA(0, "static", "g", WS_CHILD | WS_VISIBLE | SS_NOTIFY, 5, 5, 20, 20, C1, (HMENU)2, NULL, NULL);
    C2 = CreateWindowExA(0, "static", "c2", WS_CHILD | WS_VISIBLE | SS_NOTIFY, 150, 10, 100, 80, A, (HMENU)3, NULL, NULL);
    D = CreateWindowExA(0, "static", "d", WS_CHILD | WS_VISIBLE | WS_DISABLED | SS_NOTIFY, 10, 100, 50, 50, A, (HMENU)4, NULL, NULL);
    GB = CreateWindowExA(0, "button", "group", WS_CHILD | WS_VISIBLE | BS_GROUPBOX, 100, 100, 80, 60, A, (HMENU)5, NULL, NULL);
    CHECK(A && B && M && C1 && G && C2 && D && GB);
    EnableWindow(D, FALSE);
}

static void test_enum(void)
{
    nseen = 0;
    CHECK(EnumWindows(collect, 0));
    CHECK(pos(A) >= 0 && pos(B) >= 0 && pos(B) < pos(A));          /* the newer window is on top */
    CHECK(pos(M) < 0 && pos(C1) < 0);                               /* no message-only or child windows */
    nseen = 0;
    CHECK(!EnumWindows(collect, 1) && nseen == 1);                  /* the callback stops it */
    nseen = 0;
    CHECK(EnumChildWindows(A, collect, 0));
    CHECK(nseen == 5 && seen[0] == C1 && seen[1] == G && seen[2] == C2 && seen[3] == D && seen[4] == GB);   /* depth-first */
    nseen = 0;
    CHECK(EnumChildWindows(C1, collect, 0) && nseen == 1 && seen[0] == G);
    SetLastError(0xdeadbeef);
    CHECK(!EnumChildWindows((HWND)0x7654, collect, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    nseen = 0;
    CHECK(EnumThreadWindows(GetCurrentThreadId(), collect, 0));
    CHECK(pos(A) >= 0 && pos(B) >= 0 && pos(M) >= 0 && pos(C1) < 0);
    DWORD tid; HANDLE t = CreateThread(NULL, 0, no_windows, NULL, 0, &tid);
    nseen = 0;
    CHECK(!EnumThreadWindows(tid, collect, 0) && nseen == 0);       /* no windows: FALSE */
    WaitForSingleObject(t, INFINITE); CloseHandle(t);

    CHECK(FindWindowExA(A, NULL, "static", NULL) == C1);
    CHECK(FindWindowExA(A, C1, "static", NULL) == C2);
    CHECK(FindWindowExA(A, C2, "static", NULL) == D);
    CHECK(FindWindowExA(A, NULL, NULL, "group") == GB);
    CHECK(FindWindowExW(A, NULL, L"static", L"c2") == C2);
    CHECK(FindWindowExA(A, D, "static", NULL) == NULL);
    CHECK(FindWindowExA(HWND_MESSAGE, NULL, "WinHierMsgOnly", NULL) == M);
    CHECK(FindWindowA("WinHierMsgOnly", NULL) == M);                /* after the top-level ones (Win11 26100) */
    CHECK(FindWindowExA(GetDesktopWindow(), NULL, "WinHierMsgOnly", NULL) == NULL);   /* desktop children only */
    CHECK(FindWindowA("WinHierTest", "A") == A);
    CHECK(FindWindowExA(NULL, B, "WinHierTest", NULL) == A);        /* after B in z-order */
    CHECK(FindWindowExA(GetDesktopWindow(), NULL, "WinHierTest", "B") == B);
    CHECK(FindWindowA("NoSuchClassAnywhere", NULL) == NULL);
    SetLastError(0xdeadbeef);
    CHECK(FindWindowExA((HWND)0x7654, NULL, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}

static void test_points(void)
{
    POINT p;
    p.x = 390; p.y = 280; CHECK(WindowFromPoint(p) == B);           /* overlapping: the top one */
    p.x = 105; p.y = 105; CHECK(WindowFromPoint(p) == A);
    p.x = 100 + 10 + 50; p.y = 100 + 10 + 50; CHECK(WindowFromPoint(p) == C1);
    p.x = 100 + 10 + 5 + 3; p.y = 100 + 10 + 5 + 3; CHECK(WindowFromPoint(p) == G);   /* the deepest child */
    p.x = 100 + 10 + 20; p.y = 100 + 100 + 20; CHECK(WindowFromPoint(p) == A);        /* a disabled child is skipped */
    p.x = 50; p.y = 50; CHECK(WindowFromPoint(p) == NULL);
    ShowWindow(B, SW_HIDE);
    p.x = 390; p.y = 280; CHECK(WindowFromPoint(p) == A);           /* hidden windows are skipped (A spans x 100..399) */
    ShowWindow(B, SW_SHOWNA);

    p.x = 20; p.y = 110; CHECK(ChildWindowFromPoint(A, p) == D);    /* client coordinates, no skipping */
    CHECK(ChildWindowFromPointEx(A, p, CWP_SKIPDISABLED) == A);
    CHECK(ChildWindowFromPointEx(A, p, CWP_ALL) == D);
    p.x = 120; p.y = 120;
    CHECK(ChildWindowFromPoint(A, p) == GB);
    CHECK(RealChildWindowFromPoint(A, p) == GB);                    /* Win11: lone group box is returned as fallback */
    {
        HWND behind = CreateWindowExA(0, "button", "ok", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 100, 100, 80, 60, A, (HMENU)6, NULL, NULL);
        SetWindowPos(behind, GB, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        CHECK(RealChildWindowFromPoint(A, p) == behind);            /* Win11: group box looks through to child behind it */
        DestroyWindow(behind);
        CHECK(RealChildWindowFromPoint(A, p) == GB);
    }
    p.x = 280; p.y = 150; CHECK(ChildWindowFromPoint(A, p) == A);   /* client area, no child */
    p.x = 400; p.y = 10; CHECK(ChildWindowFromPoint(A, p) == NULL); /* outside the client area */
    ShowWindow(C2, SW_HIDE);
    p.x = 160; p.y = 20;
    CHECK(ChildWindowFromPoint(A, p) == C2 && ChildWindowFromPointEx(A, p, CWP_SKIPINVISIBLE) == A);
    ShowWindow(C2, SW_SHOWNA);
    SetLastError(0xdeadbeef);
    CHECK(ChildWindowFromPoint((HWND)0x7654, p) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    CHECK(GetLastActivePopup(A) == A);
    P = CreateWindowExA(0, "WinHierTest", "owned", WS_POPUP | WS_VISIBLE, 600, 600, 50, 50, A, NULL, NULL, NULL);
    CHECK(GetLastActivePopup(A) == P);
    SetLastError(0xdeadbeef);
    CHECK(GetLastActivePopup((HWND)0x7654) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* ShowOwnedPopups (did nothing): hides the visible owned windows, shows again only those it hid */
    HWND Q = CreateWindowExA(0, "WinHierTest", "owned hidden", WS_POPUP, 600, 700, 50, 50, A, NULL, NULL, NULL);
    CHECK(Q && IsWindowVisible(P) && !IsWindowVisible(Q));
    CHECK(ShowOwnedPopups(A, FALSE) && !IsWindowVisible(P) && !IsWindowVisible(Q) && IsWindowVisible(A));
    CHECK(ShowOwnedPopups(A, TRUE) && IsWindowVisible(P) && !IsWindowVisible(Q));
    CHECK(ShowOwnedPopups(A, TRUE) && IsWindowVisible(P));                  /* nothing hidden by it any more */
    CHECK(ShowOwnedPopups(B, FALSE) && IsWindowVisible(P));                 /* B owns nothing */
    SetLastError(0xdeadbeef);
    CHECK(!ShowOwnedPopups((HWND)0x7654, FALSE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    DestroyWindow(Q);
    DestroyWindow(P);
}

static void test_track(void)
{
    TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, A, 0 };
    MSG m;
    SetCursorPos(380, 120);                                         /* inside A, nothing above */
    flush();
    TRACKMOUSEEVENT bad = t; bad.cbSize = 8;
    SetLastError(0xdeadbeef);
    CHECK(!TrackMouseEvent(&bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    bad = t; bad.hwndTrack = (HWND)0x7654;
    SetLastError(0xdeadbeef);
    CHECK(!TrackMouseEvent(&bad) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(TrackMouseEvent(&t));
    CHECK(!msg_waiting(A, WM_MOUSELEAVE, 100, NULL));               /* still inside */
    TRACKMOUSEEVENT q = { sizeof q, TME_QUERY };
    CHECK(TrackMouseEvent(&q) && q.dwFlags == TME_LEAVE && q.hwndTrack == A);
    SetCursorPos(20, 20);                                           /* outside every window */
    CHECK(msg_waiting(A, WM_MOUSELEAVE, 500, NULL));
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwFlags == 0);
    CHECK(TrackMouseEvent(&t));                                     /* asked while outside: posted at once */
    CHECK(msg_waiting(A, WM_MOUSELEAVE, 200, NULL));
    /* moving onto a child counts as leaving the parent */
    SetCursorPos(380, 120);
    CHECK(TrackMouseEvent(&t));
    SetCursorPos(160, 160);                                         /* over C1 */
    CHECK(msg_waiting(A, WM_MOUSELEAVE, 500, NULL));

    /* hover */
    SetCursorPos(380, 120);
    flush();
    TRACKMOUSEEVENT h = { sizeof h, TME_HOVER, A, 50 };
    CHECK(TrackMouseEvent(&h));
    CHECK(msg_waiting(A, WM_MOUSEHOVER, 1000, &m));
    CHECK(LOWORD(m.lParam) == 380 - 100 && HIWORD(m.lParam) == 20);  /* client coordinates */
    h.dwHoverTime = 300;
    CHECK(TrackMouseEvent(&h));
    TRACKMOUSEEVENT c = { sizeof c, TME_HOVER | TME_CANCEL, A, 0 };
    CHECK(TrackMouseEvent(&c));
    CHECK(!msg_waiting(A, WM_MOUSEHOVER, 500, NULL));               /* cancelled */

    /* injected motion goes to the window under the cursor and leaves A */
    flush();
    CHECK(TrackMouseEvent(&t));
    INPUT in = { 0 };
    in.type = INPUT_MOUSE; in.mi.dx = 40; in.mi.dy = 150; in.mi.dwFlags = MOUSEEVENTF_MOVE;   /* (420, 270): over B */
    CHECK(SendInput(1, &in, sizeof in) == 1);
    CHECK(msg_waiting(B, WM_MOUSEMOVE, 500, &m));
    CHECK(LOWORD(m.lParam) == 420 - 350 && HIWORD(m.lParam) == 270 - 250);
    CHECK(msg_waiting(A, WM_MOUSELEAVE, 500, NULL));
}

/* EnableWindow: WM_CANCELMODE when disabling, WM_ENABLE on a change (none was sent, so controls kept
 * their enabled look), the previous state as the result */
static int n_enable, n_cancel; static WPARAM last_enable;
static LRESULT CALLBACK enable_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ENABLE) { n_enable++; last_enable = w; }
    if (m == WM_CANCELMODE) n_cancel++;
    return DefWindowProcA(h, m, w, l);
}
static void test_enable(void)
{
    WNDCLASSA wc = { 0, enable_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierEnable" };
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "WinHierEnable", "e", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(IsWindowEnabled(w));
    CHECK(EnableWindow(w, FALSE) == FALSE && !IsWindowEnabled(w) && n_enable == 1 && last_enable == FALSE && n_cancel == 1);
    CHECK(EnableWindow(w, FALSE) != FALSE && n_enable == 1 && n_cancel == 2);   /* Win11 26100: WM_CANCELMODE still sent when already disabled (user32:msg WmEnableWindowSeq_2) */
    CHECK(EnableWindow(w, TRUE) != FALSE && IsWindowEnabled(w) && n_enable == 2 && last_enable == TRUE && n_cancel == 2);
    CHECK(EnableWindow(w, TRUE) == FALSE && n_enable == 2);
    DestroyWindow(w);
    SetLastError(0xdeadbeef);
    CHECK(EnableWindow((HWND)(ULONG_PTR)0x1234, TRUE) == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}

/* DestroyWindow of the capture window releases the capture (Windows clears it with the window; Wine's
 * server too). Bug: GetCapture kept returning the dead handle, and mouse input went to it */
static void test_capture_destroyed(void)
{
    WNDCLASSA wc = { 0, DefWindowProcA, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierCapture" };
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "WinHierCapture", "cap", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    HWND c = CreateWindowExA(0, "WinHierCapture", "child", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, w, NULL, NULL, NULL);
    SetCapture(w);
    CHECK(GetCapture() == w);
    CHECK(DestroyWindow(w) && GetCapture() == NULL);
    w = CreateWindowExA(0, "WinHierCapture", "cap", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    c = CreateWindowExA(0, "WinHierCapture", "child", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, w, NULL, NULL, NULL);
    SetCapture(c);   /* a child holding it: destroyed with its parent */
    CHECK(GetCapture() == c);
    CHECK(DestroyWindow(w) && GetCapture() == NULL);
    w = CreateWindowExA(0, "WinHierCapture", "cap", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    c = CreateWindowExA(0, "WinHierCapture", "child", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, w, NULL, NULL, NULL);
    SetCapture(w);   /* another window going away leaves it alone */
    CHECK(DestroyWindow(c) && GetCapture() == w);
    ReleaseCapture();
    DestroyWindow(w);
}

/* The window table: handles found through their index and generation, walks over this process's live
 * windows only. Bugs: a creation refused by WM_NCCREATE or WM_CREATE kept its handle slot, so after
 * 16384 refusals CreateWindow failed for good; and GetWindow / WindowFromPoint / SetCursorPos walked
 * every slot of the session's 16384-entry table (GetWindow ~8 us, SetCursorPos ~24 us per call). */
static HWND refused_hwnd; static int refuse_how;
static LRESULT CALLBACK refuse_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCREATE) { refused_hwnd = h; if (refuse_how == 0) return FALSE; }
    if (m == WM_CREATE && refuse_how == 1) return -1;
    return DefWindowProcA(h, m, w, l);
}
static double now_us(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e6 / f.QuadPart; }
static void test_window_table(void)
{
    WNDCLASSA wc = { 0, refuse_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierRefuse" };
    RegisterClassA(&wc);
    int created = 0, valid = 0;
    for (int i = 0; i < 17000; i++) {
        refuse_how = i & 1; refused_hwnd = NULL;
        if (CreateWindowExA(0, "WinHierRefuse", "r", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL)) created++;
        if (refused_hwnd && IsWindow(refused_hwnd)) valid++;
    }
    CHECK(created == 0 && valid == 0);
    refuse_how = 2;
    HWND ok = CreateWindowExA(0, "WinHierRefuse", "ok", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(ok != NULL);   /* the refused ones gave their handles back */
    DestroyWindow(ok);

    /* a stale handle never reaches the window that reuses its slot */
    HWND old = CreateWindowExA(0, "static", "old", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(DestroyWindow(old));
    HWND neu = CreateWindowExA(0, "static", "new", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(neu && neu != old && IsWindow(neu) && !IsWindow(old));
    SetLastError(0xdead);
    CHECK(GetWindowLongPtrA(old, GWL_STYLE) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead);
    CHECK(DestroyWindow(old) == FALSE && GetLastError() == ERROR_INVALID_WINDOW_HANDLE && IsWindow(neu));
    DestroyWindow(neu);

    /* 64 children: GW_HWNDNEXT visits them all in z-order (new children go to the bottom), and the walks
     * cost per window of the process, not per slot of the table */
    HWND top = CreateWindowExA(0, "static", "top", WS_POPUP | WS_VISIBLE, 0, 0, 640, 480, NULL, NULL, NULL, NULL), kids[64];
    for (int i = 0; i < 64; i++) kids[i] = CreateWindowExA(0, "static", "", WS_CHILD | WS_VISIBLE | SS_NOTIFY, i * 8, 0, 8, 8, top, NULL, NULL, NULL);
    int n = 0, inorder = 1;
    for (HWND c = GetWindow(top, GW_CHILD); c && n < 70; c = GetWindow(c, GW_HWNDNEXT), n++) if (n < 64 && c != kids[n]) inorder = 0;
    CHECK(n == 64 && inorder);
    POINT p0 = { 0 }; GetCursorPos(&p0);
    double t = now_us();
    for (int i = 0; i < 2000; i++) GetWindow(kids[i & 63], (i & 1) ? GW_HWNDNEXT : GW_HWNDPREV);
    double gw = (now_us() - t) / 2000;
    t = now_us();
    for (int i = 0; i < 2000; i++) SetCursorPos(4 + (i & 255), 4);
    double sc = (now_us() - t) / 2000;
    POINT pt = { 4 + 8 * 10, 4 };
    CHECK(WindowFromPoint(pt) == kids[10]);
    printf("GetWindow %.2f us, SetCursorPos %.2f us\n", gw, sc);
    CHECK(gw < 3.0 && sc < 6.0);
    SetCursorPos(p0.x, p0.y);
    flush();
    CHECK(DestroyWindow(top));
    int alive = 0; for (int i = 0; i < 64; i++) alive += IsWindow(kids[i]) != 0;
    CHECK(alive == 0);   /* the children went with it, while the walk removed them from the list */
    flush();
}

/* The styles Windows corrects at creation and on SetWindowLong, and GetParent's rules (Wine's
 * Windows-verified test_parent_owner / msgbox exstyle checks). Bugs: no WS_EX_WINDOWEDGE on overlapped
 * windows (nor WS_CAPTION/WS_CLIPSIBLINGS), WS_CHILD without a parent created, GetParent returning the
 * owner of an owned overlapped window and not of a WS_CHILD | WS_POPUP one. */
static void test_styles_parents(void)
{
    HWND main = CreateWindowExA(0, "static", "main", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND ov = CreateWindowExA(0, "static", "ov", 0, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK((GetWindowLongA(ov, GWL_STYLE) & (WS_CAPTION | WS_CLIPSIBLINGS)) == (WS_CAPTION | WS_CLIPSIBLINGS));
    CHECK(GetWindowLongA(ov, GWL_EXSTYLE) & WS_EX_WINDOWEDGE);
    CHECK(GetWindowLongA(main, GWL_EXSTYLE) & WS_EX_WINDOWEDGE);
    SetWindowLongA(ov, GWL_EXSTYLE, 0);
    CHECK(GetWindowLongA(ov, GWL_EXSTYLE) == WS_EX_WINDOWEDGE);   /* it follows the dialog frame of the caption */
    SetWindowLongA(ov, GWL_STYLE, WS_POPUP);
    CHECK(!(GetWindowLongA(ov, GWL_EXSTYLE) & WS_EX_WINDOWEDGE));
    DestroyWindow(ov);
    HWND pop = CreateWindowExA(WS_EX_WINDOWEDGE, "static", "pop", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(GetWindowLongA(pop, GWL_STYLE) == (LONG)(WS_POPUP | WS_CLIPSIBLINGS) && !(GetWindowLongA(pop, GWL_EXSTYLE) & WS_EX_WINDOWEDGE));
    DestroyWindow(pop);
    pop = CreateWindowExA(0, "static", "pop", WS_POPUP | WS_DLGFRAME, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(GetWindowLongA(pop, GWL_EXSTYLE) & WS_EX_WINDOWEDGE);
    DestroyWindow(pop);
    pop = CreateWindowExA(WS_EX_STATICEDGE, "static", "pop", WS_POPUP | WS_THICKFRAME, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(!(GetWindowLongA(pop, GWL_EXSTYLE) & WS_EX_WINDOWEDGE));
    DestroyWindow(pop);
    pop = CreateWindowExA(WS_EX_DLGMODALFRAME, "static", "pop", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(GetWindowLongA(pop, GWL_EXSTYLE) & WS_EX_WINDOWEDGE);
    DestroyWindow(pop);
    HWND ch = CreateWindowExA(0, "static", "ch", WS_CHILD, 0, 0, 10, 10, main, NULL, NULL, NULL);
    CHECK(GetWindowLongA(ch, GWL_STYLE) == WS_CHILD && !(GetWindowLongA(ch, GWL_EXSTYLE) & WS_EX_WINDOWEDGE));
    CHECK(GetParent(ch) == main);
    SetWindowLongA(ch, GWL_STYLE, 0);
    CHECK(GetParent(ch) == NULL);
    SetWindowLongA(ch, GWL_STYLE, WS_POPUP | WS_CHILD);
    CHECK(GetParent(ch) == NULL);   /* a popup: its owner, and it has none */
    SetWindowLongA(ch, GWL_STYLE, WS_CHILD);
    CHECK(GetParent(ch) == main);
    DestroyWindow(ch);
    SetLastError(0xdead);
    CHECK(!CreateWindowExA(0, "static", "orphan", WS_CHILD, 0, 0, 10, 10, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_TLW_WITH_WSCHILD);
    /* owned overlapped: no parent, an owner */
    HWND own = CreateWindowExA(0, "static", "owned", 0, 0, 0, 10, 10, main, NULL, NULL, NULL);
    CHECK(GetParent(own) == NULL && GetWindow(own, GW_OWNER) == main && (HWND)GetWindowLongPtrA(own, GWLP_HWNDPARENT) == main);
    SetWindowLongA(own, GWL_STYLE, WS_POPUP);
    CHECK(GetParent(own) == main);
    SetWindowLongA(own, GWL_STYLE, WS_CHILD);
    CHECK(GetParent(own) == GetDesktopWindow());
    DestroyWindow(own);
    own = CreateWindowExA(0, "static", "owned popup", WS_POPUP, 0, 0, 10, 10, main, NULL, NULL, NULL);
    CHECK(GetParent(own) == main && GetWindow(own, GW_OWNER) == main);
    DestroyWindow(own);
    own = CreateWindowExA(0, "static", "child popup", WS_POPUP | WS_CHILD, 0, 0, 10, 10, main, NULL, NULL, NULL);
    CHECK(own && GetParent(own) == main && GetWindow(own, GW_OWNER) == main);
    DestroyWindow(own);
    /* review F5: WS_CHILD | WS_POPUP is a top-level window owned by the given window's top-level window, as is
     * a popup given a child as its owner (it was a child of the given window, inside its clipping) */
    {
        HWND kid = CreateWindowExA(0, "static", "kid", WS_CHILD, 0, 0, 10, 10, main, NULL, NULL, NULL);
        own = CreateWindowExA(0, "static", "child popup 2", WS_POPUP | WS_CHILD, 0, 0, 10, 10, kid, NULL, NULL, NULL);
        CHECK(own && GetWindow(own, GW_OWNER) == main && GetParent(own) == main);
        CHECK(GetAncestor(own, GA_ROOT) == own && !IsChild(main, own) && !IsChild(kid, own));
        CHECK(GetWindowLongA(own, GWL_STYLE) & WS_CLIPSIBLINGS);
        nseen = 0; EnumChildWindows(main, collect, 0);
        CHECK(pos(kid) >= 0 && pos(own) < 0);
        nseen = 0; EnumWindows(collect, 0);
        CHECK(pos(own) >= 0);
        DestroyWindow(own);
        own = CreateWindowExA(0, "static", "popup of a child", WS_POPUP, 0, 0, 10, 10, kid, NULL, NULL, NULL);
        CHECK(own && GetWindow(own, GW_OWNER) == main && GetParent(own) == main);
        DestroyWindow(kid);
        CHECK(IsWindow(own));   /* owned by main, not by the child */
        DestroyWindow(own);
    }
    /* review F4: a top-level window keeps WS_CLIPSIBLINGS through SetWindowLong(GWL_STYLE); a child does not */
    pop = CreateWindowExA(0, "static", "pop", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    SetWindowLongA(pop, GWL_STYLE, WS_POPUP);
    CHECK(GetWindowLongA(pop, GWL_STYLE) == (LONG)(WS_POPUP | WS_CLIPSIBLINGS));
    SetWindowLongA(pop, GWL_STYLE, 0);
    CHECK(GetWindowLongA(pop, GWL_STYLE) == WS_CLIPSIBLINGS);   /* WS_CAPTION is not forced here */
    DestroyWindow(pop);
    ch = CreateWindowExA(0, "static", "ch", WS_CHILD | WS_CLIPSIBLINGS, 0, 0, 10, 10, main, NULL, NULL, NULL);
    SetWindowLongA(ch, GWL_STYLE, WS_CHILD);
    CHECK(GetWindowLongA(ch, GWL_STYLE) == WS_CHILD);
    DestroyWindow(ch);
    /* review R1: a popup embedded at run time (WS_CHILD added, WS_POPUP left set, then SetParent) is a child of
     * its new parent: placed in its client area, IsChild, GA_PARENT/GA_ROOT through it; GetParent still goes by
     * WS_POPUP (the owner: none), as Windows does (Wine's test_parent_owner). The style-only child test made
     * it a top-level window that had a parent (screen coordinates, not IsChild). */
    {
        HWND host = CreateWindowExA(0, "static", "host", WS_CHILD | WS_VISIBLE | SS_NOTIFY, 10, 20, 60, 60, main, NULL, NULL, NULL);
        HWND emb = CreateWindowExA(0, "static", "emb", WS_POPUP | SS_NOTIFY, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
        POINT po = { 0, 0 }, ph = { 0, 0 };
        RECT r;
        SetWindowLongA(emb, GWL_STYLE, GetWindowLongA(emb, GWL_STYLE) | WS_CHILD);
        CHECK(SetParent(emb, host) == GetDesktopWindow());
        CHECK(GetAncestor(emb, GA_PARENT) == host && GetAncestor(emb, GA_ROOT) == main);
        CHECK(GetParent(emb) == NULL && GetWindow(emb, GW_OWNER) == NULL);
        CHECK(IsChild(host, emb) && IsChild(main, emb));
        SetWindowPos(emb, NULL, 5, 7, 20, 20, SWP_NOZORDER | SWP_NOACTIVATE);
        ClientToScreen(host, &ph); ClientToScreen(emb, &po);
        CHECK(GetWindowRect(emb, &r) && r.left == ph.x + 5 && r.top == ph.y + 7);
        CHECK(po.x == ph.x + 5 && po.y == ph.y + 7);
        po.x = po.y = 0; MapWindowPoints(emb, host, &po, 1);
        CHECK(po.x == 5 && po.y == 7);
        /* a child's frame: WS_BORDER is one pixel inside the window (a top-level frame is the compositor's) */
        SetWindowLongA(emb, GWL_STYLE, GetWindowLongA(emb, GWL_STYLE) | WS_BORDER);
        SetWindowPos(emb, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        CHECK(GetClientRect(emb, &r) && r.right == 18 && r.bottom == 18);
        /* hit-testing goes through the host to the embedded window */
        ShowWindow(main, SW_SHOWNA); ShowWindow(emb, SW_SHOWNA);
        po.x = ph.x + 5 + 9; po.y = ph.y + 7 + 9;
        CHECK(WindowFromPoint(po) == emb);
        po.x = 5 + 9; po.y = 7 + 9;
        CHECK(ChildWindowFromPoint(host, po) == emb);
        nseen = 0; EnumWindows(collect, 0);
        CHECK(pos(emb) < 0);
        nseen = 0; EnumChildWindows(main, collect, 0);
        CHECK(pos(host) >= 0 && pos(emb) >= 0);
        DestroyWindow(host);
        CHECK(!IsWindow(emb));   /* destroyed with its parent */
    }
    /* GetAncestor (bug: GA_PARENT returned the root window; GA_ROOTOWNER walked the window's own owners before its
     * parents, so a child of an owned popup ended at the popup). Values as in Wine's test_parent_owner. */
    {
        HWND popo = CreateWindowExA(0, "static", "owned", WS_POPUP, 0, 0, 40, 40, main, NULL, NULL, NULL);
        HWND kid = CreateWindowExA(0, "static", "kid", WS_CHILD, 0, 0, 10, 10, popo, NULL, NULL, NULL);
        HWND gkid = CreateWindowExA(0, "static", "gkid", WS_CHILD, 0, 0, 5, 5, kid, NULL, NULL, NULL);
        CHECK(GetAncestor(main, GA_PARENT) == GetDesktopWindow() && GetAncestor(popo, GA_PARENT) == GetDesktopWindow());
        CHECK(GetAncestor(kid, GA_PARENT) == popo && GetAncestor(gkid, GA_PARENT) == kid);
        CHECK(GetAncestor(gkid, GA_ROOT) == popo && GetAncestor(popo, GA_ROOT) == popo);
        CHECK(GetAncestor(gkid, GA_ROOTOWNER) == main && GetAncestor(popo, GA_ROOTOWNER) == main);
        CHECK(GetAncestor(main, GA_ROOTOWNER) == main);
        CHECK(GetAncestor(GetDesktopWindow(), GA_PARENT) == NULL && GetAncestor(GetDesktopWindow(), GA_ROOT) == NULL);
        CHECK(GetAncestor(gkid, 0) == NULL && GetAncestor(gkid, 4) == NULL);   /* unknown flags */
        SetLastError(0xdeadbeef);
        CHECK(GetAncestor((HWND)(ULONG_PTR)0xdead0, GA_PARENT) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(GetAncestor(NULL, GA_ROOT) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        DestroyWindow(popo);
    }
    DestroyWindow(main);
}

/* Review F2: a creation refused by WM_CREATE (-1) or WM_NCCREATE (FALSE) is a destruction, as on Windows:
 * WM_DESTROY + WM_NCDESTROY (WM_NCDESTROY only for WM_NCCREATE), children created in WM_CREATE destroyed,
 * hot keys, properties freed. Before, the handle was only given back: the children stayed alive with a dead
 * parent (adopted by the next window that got the handle), the hot key stayed taken, no message was sent. */
static HWND fc_child; static int fc_destroy, fc_ncdestroy, fc_how, fc_child_destroyed;
static LRESULT CALLBACK fc_child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) fc_child_destroyed++;
    return DefWindowProcA(h, m, w, l);
}
static LRESULT CALLBACK failcreate_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) fc_destroy++;
    if (m == WM_NCDESTROY) fc_ncdestroy++;
    if (m == WM_NCCREATE && fc_how == 0) return FALSE;
    if (m == WM_CREATE) {
        fc_child = CreateWindowExA(0, "WinHierFcChild", "kid", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, h, NULL, NULL, NULL);
        RegisterHotKey(h, 1, MOD_CONTROL | MOD_ALT | MOD_SHIFT, 'Z');
        SetPropA(h, "fc", (HANDLE)1);
        return -1;
    }
    return DefWindowProcA(h, m, w, l);
}
/* Review F7: a child created by the parent's WM_DESTROY handler went on living after its parent */
static HWND wd_late;
static LRESULT CALLBACK late_child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DESTROY) wd_late = CreateWindowExA(0, "static", "late", WS_CHILD, 0, 0, 5, 5, h, NULL, NULL, NULL);
    return DefWindowProcA(h, m, w, l);
}
static void test_refused_creation(void)
{
    WNDCLASSA wc = { 0, failcreate_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierFailCreate" };
    RegisterClassA(&wc);
    WNDCLASSA kc = { 0, fc_child_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierFcChild" };
    RegisterClassA(&kc);
    fc_how = 1; fc_child = NULL; fc_destroy = fc_ncdestroy = fc_child_destroyed = 0;
    CHECK(CreateWindowExA(0, "WinHierFailCreate", "f", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL) == NULL);
    CHECK(fc_child != NULL && !IsWindow(fc_child) && fc_child_destroyed == 1);
    CHECK(fc_destroy == 1 && fc_ncdestroy == 1);
    CHECK(RegisterHotKey(NULL, 2, MOD_CONTROL | MOD_ALT | MOD_SHIFT, 'Z'));   /* the refused window's went with it */
    UnregisterHotKey(NULL, 2);
    fc_how = 0; fc_child = NULL; fc_destroy = fc_ncdestroy = 0;
    CHECK(CreateWindowExA(0, "WinHierFailCreate", "f", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL) == NULL);
    CHECK(fc_destroy == 0 && fc_ncdestroy == 1 && fc_child == NULL);

    WNDCLASSA lc = { 0, late_child_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "WinHierLateChild" };
    RegisterClassA(&lc);
    wd_late = NULL;
    HWND p = CreateWindowExA(0, "WinHierLateChild", "p", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(p && DestroyWindow(p));
    CHECK((!wd_late || !IsWindow(wd_late)) && !IsWindow(p));   /* (whether Windows lets it be created at all is unverified; it must not outlive p) */
}

int main(void)
{
    create();
    test_enum();
    test_points();
    test_track();
    test_enable();
    test_capture_destroyed();
    test_window_table();
    test_styles_parents();
    test_refused_creation();
    DestroyWindow(A); DestroyWindow(B); DestroyWindow(M);
    if (!fails) printf("WINHIER OK\n");
    return fails;
}
