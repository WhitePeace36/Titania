/*
 * test_wave_br_mdi_scroll_1439.c — Wave BR (1439) Win11 26100 regression tests:
 *   1. ScrollBar (`src/scrollbar.cpp`):
 *      - GetScrollRange/GetScrollInfo(SB_CTL) on non-scrollbar windows return TRUE and send SBM_*;
 *        invalid HWND -> FALSE + ERROR_INVALID_WINDOW_HANDLE; NULL SCROLLINFO -> FALSE + ERROR_INVALID_PARAMETER.
 *      - SetScrollInfo EVENT_OBJECT_VALUECHANGE fires iff redraw==TRUE and bar is present in style
 *        (fires on unchanged range when redraw==TRUE, suppressed on pos change when redraw==FALSE,
 *        suppressed when bar hidden).
 *      - ListBox LB_SETCOUNT emits EVENT_OBJECT_VALUECHANGE(OBJID_VSCROLL) before EVENT_OBJECT_LOCATIONCHANGE.
 *      - ScrollDC clips WS_CLIPSIBLINGS siblings (including CS_PARENTDC "static") and APIRGN clip region.
 *      - ScrollWindowEx clips visible children when WS_CLIPCHILDREN && !SW_SCROLLCHILDREN (unclipped with SW_SCROLLCHILDREN).
 *   2. MDI (`src/controls.cpp`):
 *      - ShowWindow(SW_MINIMIZE) demotes active MDI child to HWND_BOTTOM while keeping it WM_MDIGETACTIVE.
 *      - Moving an MDI child posts WM_MDICALCCHILDSCROLL (0x003F) to MDICLIENT; dispatching updates
 *        SB_HORZ/SB_VERT (nMin < 0, nPage > 0, nPos == 0) iff created with scroll styles.
 *      - Creating a visible MDI child sends WM_MDIREFRESHMENU and activates outside DefMDIChildProc.
 *      - Raw DestroyWindow keeps stale WM_MDIGETACTIVE; WM_MDIDESTROY clears WM_MDIGETACTIVE to NULL
 *        and restores frame menu bar height for subsequent maximized children.
 *      - Maximizing/restoring updates DefFrameProc(WM_GETTEXT/WM_GETTEXTLENGTH) A/W without emitting
 *        EVENT_OBJECT_NAMECHANGE (0x800C), sends SWP_FRAMECHANGED to WS_SYSMENU child before frame,
 *        and maximizes incoming child before restoring outgoing child on switch.
 *   3. ComboBox (`src/combobox.cpp`):
 *      - CB_SETCURSEL on CBS_DROPDOWN updates edit text without leaking CBN_EDITUPDATE/CBN_EDITCHANGE
 *        to parent, while WM_CHAR typing in the edit still delivers CBN_EDITUPDATE + CBN_EDITCHANGE.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

#ifndef OBJID_HSCROLL
#define OBJID_HSCROLL ((LONG)0xFFFFFFFA)
#endif
#ifndef OBJID_VSCROLL
#define OBJID_VSCROLL ((LONG)0xFFFFFFFB)
#endif
#ifndef OBJID_WINDOW
#define OBJID_WINDOW  ((LONG)0x00000000)
#endif
#ifndef EVENT_OBJECT_LOCATIONCHANGE
#define EVENT_OBJECT_LOCATIONCHANGE 0x800B
#endif
#ifndef EVENT_OBJECT_NAMECHANGE
#define EVENT_OBJECT_NAMECHANGE     0x800C
#endif
#ifndef EVENT_OBJECT_VALUECHANGE
#define EVENT_OBJECT_VALUECHANGE    0x800E
#endif
#ifndef WM_MDICALCCHILDSCROLL
#define WM_MDICALCCHILDSCROLL 0x003F
#endif

static void drain_msgs(void)
{
    MSG m;
    int n = 0;
    while (n++ < 200 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* ---- Shared WinEvent log (WINEVENT_OUTOFCONTEXT + pump) ---- */
struct wev_rec { DWORD ev; HWND hwnd; LONG idObj; };
static struct wev_rec g_wev[128];
static int g_nwev;
static HWND g_wev_filter;

static void CALLBACK wev_cb(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG idObj, LONG idChild, DWORD tid, DWORD ms)
{
    (void)h; (void)idChild; (void)tid; (void)ms;
    if (g_wev_filter && hwnd != g_wev_filter) return;
    if (g_nwev < 128) {
        g_wev[g_nwev].ev = ev;
        g_wev[g_nwev].hwnd = hwnd;
        g_wev[g_nwev].idObj = idObj;
        g_nwev++;
    }
}

/* ---- 1. ScrollBar + ListBox tests ---- */
static UINT g_last_sbm;
static LRESULT CALLBACK sb_host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == SBM_GETRANGE || m == SBM_GETSCROLLINFO) g_last_sbm = m;
    return DefWindowProcW(h, m, wp, lp);
}

static void test_scrollbar_and_listbox(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = sb_host_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveBRScrollHost";
    RegisterClassW(&wc);

    HWND host = CreateWindowExW(0, L"WaveBRScrollHost", L"host",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                60, 60, 260, 260, NULL, NULL, inst, NULL);
    CHECK(host != NULL, "host create failed");
    drain_msgs();

    /* 1a. GetScrollRange/GetScrollInfo(SB_CTL) on non-scrollbar returns TRUE and sends SBM_* */
    int lo = 123, hi = 456;
    g_last_sbm = 0;
    CHECK(GetScrollRange(host, SB_CTL, &lo, &hi) == TRUE && g_last_sbm == SBM_GETRANGE,
          "GetScrollRange(SB_CTL) on regular window failed (sbm=%#x)", g_last_sbm);
    SCROLLINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.fMask = SIF_RANGE;
    g_last_sbm = 0;
    CHECK(GetScrollInfo(host, SB_CTL, &si) == TRUE && g_last_sbm == SBM_GETSCROLLINFO,
          "GetScrollInfo(SB_CTL) on regular window failed (sbm=%#x)", g_last_sbm);
    SetLastError(0);
    CHECK(!GetScrollInfo(host, SB_CTL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetScrollInfo(SB_CTL, NULL) should fail with ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!GetScrollRange((HWND)(ULONG_PTR)0xDEAD1439, SB_CTL, &lo, &hi) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetScrollRange invalid HWND should fail with ERROR_INVALID_WINDOW_HANDLE");
    SetLastError(0);
    CHECK(!GetScrollInfo((HWND)(ULONG_PTR)0xDEAD1439, SB_CTL, &si) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetScrollInfo invalid HWND should fail with ERROR_INVALID_WINDOW_HANDLE");

    /* Review #157-3: GetScrollRange probes guest lo/hi pointers on both window bars and SB_CTL ScrollBar */
    int *ro = (int *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY failed");
    if (ro) {
        SetLastError(0);
        CHECK(!GetScrollRange(host, SB_VERT, ro, &hi) && GetLastError() == ERROR_NOACCESS,
              "GetScrollRange(SB_VERT, ro lo) should fail with ERROR_NOACCESS (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(!GetScrollRange(host, SB_VERT, &lo, ro) && GetLastError() == ERROR_NOACCESS,
              "GetScrollRange(SB_VERT, ro hi) should fail with ERROR_NOACCESS (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(!GetScrollRange(host, SB_VERT, (int *)(ULONG_PTR)1, &hi) && GetLastError() == ERROR_NOACCESS,
              "GetScrollRange(SB_VERT, bad lo) should fail with ERROR_NOACCESS (err=%lu)", GetLastError());
        HWND sb_ctl = CreateWindowExW(0, L"ScrollBar", NULL, WS_CHILD | WS_VISIBLE,
                                      0, 0, 100, 20, host, NULL, inst, NULL);
        CHECK(sb_ctl != NULL, "ScrollBar create failed");
        SetLastError(0);
        CHECK(!SendMessageW(sb_ctl, SBM_GETRANGE, (WPARAM)ro, (LPARAM)&hi) && GetLastError() == ERROR_NOACCESS,
              "SBM_GETRANGE(ro lo) should fail with ERROR_NOACCESS (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(!SendMessageW(sb_ctl, SBM_GETRANGE, (WPARAM)&lo, (LPARAM)ro) && GetLastError() == ERROR_NOACCESS,
              "SBM_GETRANGE(ro hi) should fail with ERROR_NOACCESS (err=%lu)", GetLastError());
        DestroyWindow(sb_ctl);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 1b. SetScrollInfo EVENT_OBJECT_VALUECHANGE gating (redraw flag + bar presence) */
    HWINEVENTHOOK hook = SetWinEventHook(EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_VALUECHANGE,
                                         NULL, wev_cb, GetCurrentProcessId(), GetCurrentThreadId(),
                                         WINEVENT_OUTOFCONTEXT);
    CHECK(hook != NULL, "SetWinEventHook failed");

    g_wev_filter = host;
    si.fMask = SIF_RANGE; si.nMin = 10; si.nMax = 150;
    SetScrollInfo(host, SB_HORZ, &si, TRUE);
    drain_msgs();

    /* Unchanged range with redraw=TRUE and WS_HSCROLL set -> emits EVENT_OBJECT_VALUECHANGE(OBJID_HSCROLL) */
    g_nwev = 0;
    SetScrollInfo(host, SB_HORZ, &si, TRUE);
    drain_msgs();
    CHECK(g_nwev == 1 && g_wev[0].ev == EVENT_OBJECT_VALUECHANGE && g_wev[0].idObj == OBJID_HSCROLL,
          "SetScrollInfo(redraw=TRUE, unchanged) expected VALUECHANGE(HSCROLL), got n=%d ev=%#lx obj=%ld",
          g_nwev, g_nwev ? (unsigned long)g_wev[0].ev : 0UL, g_nwev ? g_wev[0].idObj : 0L);

    /* Changed pos with redraw=FALSE -> MUST NOT emit EVENT_OBJECT_VALUECHANGE */
    g_nwev = 0;
    si.fMask = SIF_POS; si.nPos = 80;
    SetScrollInfo(host, SB_HORZ, &si, FALSE);
    drain_msgs();
    CHECK(g_nwev == 0, "SetScrollInfo(redraw=FALSE, pos changed) emitted unexpected events (n=%d)", g_nwev);

    /* Hide bar (0..0), then redraw=TRUE -> MUST NOT emit EVENT_OBJECT_VALUECHANGE */
    si.fMask = SIF_RANGE; si.nMin = 0; si.nMax = 0;
    SetScrollInfo(host, SB_HORZ, &si, TRUE);
    drain_msgs();
    g_nwev = 0;
    SetScrollInfo(host, SB_HORZ, &si, TRUE);
    drain_msgs();
    CHECK(g_nwev == 0, "SetScrollInfo(redraw=TRUE, bar hidden) emitted unexpected events (n=%d)", g_nwev);

    /* 1c. ListBox LB_SETCOUNT emits EVENT_OBJECT_VALUECHANGE(OBJID_VSCROLL) before LOCATIONCHANGE */
    HWND lb = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"ListBox", NULL,
                              LBS_OWNERDRAWFIXED | LBS_NODATA | WS_CHILD | WS_VSCROLL | WS_VISIBLE,
                              10, 10, 80, 80, host, (HMENU)200, inst, NULL);
    CHECK(lb != NULL, "listbox create failed");
    UpdateWindow(lb);
    drain_msgs();
    g_wev_filter = lb;
    g_nwev = 0;
    CHECK(SendMessageW(lb, LB_SETCOUNT, 100, 0) == 0, "LB_SETCOUNT failed");
    drain_msgs();
    int first_val = -1, first_loc = -1;
    for (int i = 0; i < g_nwev; i++) {
        if (first_val < 0 && g_wev[i].ev == EVENT_OBJECT_VALUECHANGE && g_wev[i].idObj == OBJID_VSCROLL) first_val = i;
        if (first_loc < 0 && g_wev[i].ev == EVENT_OBJECT_LOCATIONCHANGE && g_wev[i].idObj == OBJID_WINDOW) first_loc = i;
    }
    CHECK(first_val >= 0 && first_loc >= 0 && first_val < first_loc,
          "LB_SETCOUNT event order: val=%d loc=%d (n=%d)", first_val, first_loc, g_nwev);
    DestroyWindow(lb);
    UnhookWinEvent(hook);
    g_wev_filter = NULL;

    /* 1d. ScrollDC with WS_CLIPSIBLINGS overlapping "static" (CS_PARENTDC) sibling + SelectClipRgn */
    HWND s2 = CreateWindowExW(0, L"static", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_BORDER,
                              75, 30, 100, 100, host, NULL, inst, NULL);
    HWND s1 = CreateWindowExW(0, L"static", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_BORDER,
                              25, 50, 100, 100, host, NULL, inst, NULL);
    UpdateWindow(host);
    RECT rc, cliprc, rcu;
    GetClientRect(s1, &rc);
    cliprc = rc;
    HRGN hrgn = CreateRectRgn(0, 0, 0, 0);
    HRGN exprgn = CreateRectRgn(0, 0, 0, 0);
    HRGN tmprgn = CreateRectRgn(0, 0, 0, 0);
    HRGN clip = CreateRectRgn(10, 10, 90, 90);
    HDC hdc = GetDC(s1);
    CHECK(ScrollDC(hdc, -10, -5, &rc, &cliprc, hrgn, &rcu), "ScrollDC 1 failed");
    SetRectRgn(exprgn, 39, 0, 49, 74);
    SetRectRgn(tmprgn, 88, 79, 98, 93); CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    SetRectRgn(tmprgn, 0, 93, 98, 98);  CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollDC WS_CLIPSIBLINGS update region mismatch");

    SelectClipRgn(hdc, clip);
    CHECK(ScrollDC(hdc, -10, -5, &rc, &cliprc, hrgn, &rcu), "ScrollDC 2 failed");
    SetRectRgn(exprgn, 39, 10, 49, 74);
    SetRectRgn(tmprgn, 80, 79, 90, 85); CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    SetRectRgn(tmprgn, 10, 85, 90, 90); CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollDC WS_CLIPSIBLINGS + SelectClipRgn update region mismatch");
    ReleaseDC(s1, hdc);
    DestroyWindow(s2);

    /* 1e. ScrollWindowEx with WS_CLIPCHILDREN + !SW_SCROLLCHILDREN vs SW_SCROLLCHILDREN */
    HWND c2 = CreateWindowExW(0, L"static", NULL, WS_CHILD | WS_VISIBLE | WS_BORDER,
                              30, 30, 100, 100, s1, NULL, inst, NULL);
    SetWindowLongW(s1, GWL_STYLE, (GetWindowLongW(s1, GWL_STYLE) & ~WS_CLIPSIBLINGS) | WS_CLIPCHILDREN);
    ValidateRect(s1, NULL); ValidateRect(c2, NULL);
    ScrollWindowEx(s1, -10, -10, &rc, &cliprc, hrgn, &rcu, SW_INVALIDATE);
    SetRectRgn(exprgn, 88, 0, 98, 20);
    SetRectRgn(tmprgn, 20, 20, 98, 30); CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    SetRectRgn(tmprgn, 20, 30, 30, 88); CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    SetRectRgn(tmprgn, 0, 88, 30, 98);  CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollWindowEx WS_CLIPCHILDREN (!SW_SCROLLCHILDREN) region mismatch");

    ValidateRect(s1, NULL); ValidateRect(c2, NULL);
    ScrollWindowEx(s1, -10, -10, &rc, &cliprc, hrgn, &rcu, SW_SCROLLCHILDREN | SW_INVALIDATE);
    SetRectRgn(exprgn, 88, 0, 98, 88);
    SetRectRgn(tmprgn, 0, 88, 98, 98); CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollWindowEx WS_CLIPCHILDREN + SW_SCROLLCHILDREN region mismatch");

    DeleteObject(hrgn); DeleteObject(exprgn); DeleteObject(tmprgn); DeleteObject(clip);
    DestroyWindow(c2);
    DestroyWindow(s1);

    /* Review #157-1 & #157-2: ScrollDC SYSRGN uses surface rect (no frame-inset shift on decorated
     * WS_OVERLAPPEDWINDOW or small non-CS_PARENTDC child at (0,0)), and GetWindowDC on WS_CLIPCHILDREN
     * does not carve out children at client offsets. */
    hrgn = CreateRectRgn(0, 0, 0, 0);
    exprgn = CreateRectRgn(0, 0, 0, 0);
    tmprgn = CreateRectRgn(0, 0, 0, 0);
    HWND framed = CreateWindowExW(0, L"WaveBRScrollHost", L"framed",
                                  WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                                  80, 80, 300, 240, NULL, NULL, inst, NULL);
    CHECK(framed != NULL, "framed window create failed");
    RECT frc;
    GetClientRect(framed, &frc);
    HDC fdc = GetDC(framed);
    CHECK(ScrollDC(fdc, -10, -5, &frc, &frc, hrgn, &rcu), "ScrollDC on framed client DC failed");
    SetRectRgn(exprgn, frc.right - 10, 0, frc.right, frc.bottom - 5);
    SetRectRgn(tmprgn, 0, frc.bottom - 5, frc.right, frc.bottom);
    CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollDC on decorated WS_OVERLAPPEDWINDOW client DC shifted by frame insets");
    ReleaseDC(framed, fdc);

    /* Small non-CS_PARENTDC child at (0,0) inside framed window */
    HWND small_c = CreateWindowExW(0, L"WaveBRScrollHost", NULL, WS_CHILD | WS_VISIBLE,
                                   0, 0, 40, 40, framed, NULL, inst, NULL);
    CHECK(small_c != NULL, "small non-CS_PARENTDC child create failed");
    RECT crc; GetClientRect(small_c, &crc);
    HDC cdc = GetDC(small_c);
    CHECK(ScrollDC(cdc, -5, -5, &crc, &crc, hrgn, &rcu), "ScrollDC on small child failed");
    SetRectRgn(exprgn, crc.right - 5, 0, crc.right, crc.bottom - 5);
    SetRectRgn(tmprgn, 0, crc.bottom - 5, crc.right, crc.bottom);
    CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollDC on small non-CS_PARENTDC child at (0,0) returned wrong/empty region");
    ReleaseDC(small_c, cdc);

    /* GetWindowDC on framed WS_CLIPCHILDREN window with visible child at (0,0): must not carve client-offset rect */
    RECT wrc; GetWindowRect(framed, &wrc);
    RECT wlocal = { 0, 0, wrc.right - wrc.left, wrc.bottom - wrc.top };
    HDC wdc = GetWindowDC(framed);
    CHECK(ScrollDC(wdc, -10, -10, &wlocal, &wlocal, hrgn, &rcu), "ScrollDC on GetWindowDC failed");
    SetRectRgn(exprgn, wlocal.right - 10, 0, wlocal.right, wlocal.bottom - 10);
    SetRectRgn(tmprgn, 0, wlocal.bottom - 10, wlocal.right, wlocal.bottom);
    CombineRgn(exprgn, exprgn, tmprgn, RGN_OR);
    CHECK(EqualRgn(exprgn, hrgn), "ScrollDC on GetWindowDC erroneously clipped child rect at client offset");
    ReleaseDC(framed, wdc);

    DeleteObject(hrgn); DeleteObject(exprgn); DeleteObject(tmprgn);
    DestroyWindow(small_c);
    DestroyWindow(framed);
    DestroyWindow(host);
}

/* ---- 2. MDI tests ---- */
static HWND g_mdi_client;
static int g_mdi_refresh_sent, g_in_child_defproc, g_child_act_in_defproc;
static WNDPROC g_orig_client_proc;
static int g_swp_order[16], g_nswp_order; /* 1 = child SWP_FRAMECHANGED, 2 = frame SWP_FRAMECHANGED */
static HWND g_track_frame, g_track_child;
static HWND g_reent_prev_child, g_reent_third_child;
static int g_reent_triggered;

static LRESULT CALLBACK mdi_frame_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (h == g_track_frame && m == WM_WINDOWPOSCHANGING && lp) {
        const WINDOWPOS *p = (const WINDOWPOS *)lp;
        if ((p->flags & SWP_FRAMECHANGED) && g_nswp_order < 16) g_swp_order[g_nswp_order++] = 2;
    }
    return DefFrameProcW(h, g_mdi_client, m, wp, lp);
}

static LRESULT CALLBACK mdi_client_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MDIREFRESHMENU) g_mdi_refresh_sent++;
    return CallWindowProcW(g_orig_client_proc, h, m, wp, lp);
}

static LRESULT CALLBACK mdi_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CHILDACTIVATE && g_in_child_defproc) g_child_act_in_defproc++;
    if (h == g_track_child && m == WM_WINDOWPOSCHANGING && lp) {
        const WINDOWPOS *p = (const WINDOWPOS *)lp;
        UINT want = SWP_FRAMECHANGED | SWP_NOACTIVATE | SWP_NOSIZE | SWP_NOMOVE;
        if ((p->flags & want) == want && g_nswp_order < 16) g_swp_order[g_nswp_order++] = 1;
    }
    if (h == g_reent_prev_child && m == WM_SIZE && wp == SIZE_RESTORED && g_reent_third_child && !g_reent_triggered) {
        g_reent_triggered = 1;
        ShowWindow(g_reent_third_child, SW_MAXIMIZE);
    }
    g_in_child_defproc++;
    LRESULT r = DefMDIChildProcW(h, m, wp, lp);
    g_in_child_defproc--;
    return r;
}

static void test_mdi(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = mdi_frame_proc; wc.hInstance = inst; wc.lpszClassName = L"WaveBRMDIFrame";
    RegisterClassW(&wc);
    wc.lpfnWndProc = mdi_child_proc; wc.lpszClassName = L"WaveBRMDIChild";
    RegisterClassW(&wc);

    HMENU fmenu = CreateMenu();
    HWND frame = CreateWindowExW(0, L"WaveBRMDIFrame", L"MainFrame",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 50, 50, 640, 480, NULL, fmenu, inst, NULL);
    CHECK(frame != NULL, "MDI frame create failed");

    CLIENTCREATESTRUCT ccs = { NULL, 500 };
    g_mdi_client = CreateWindowExW(0, L"MDICLIENT", NULL,
                                   WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_HSCROLL | WS_VSCROLL,
                                   0, 0, 600, 400, frame, (HMENU)1, inst, &ccs);
    CHECK(g_mdi_client != NULL, "MDICLIENT create failed");
    g_orig_client_proc = (WNDPROC)SetWindowLongPtrW(g_mdi_client, GWLP_WNDPROC, (LONG_PTR)mdi_client_sub);

    /* 2a. Visible child creation sends WM_MDIREFRESHMENU and activates outside DefMDIChildProc */
    g_mdi_refresh_sent = 0;
    g_child_act_in_defproc = 0;
    HWND c1 = CreateMDIWindowW(L"WaveBRMDIChild", L"Doc1", 0, 10, 10, 200, 150, g_mdi_client, inst, 0);
    CHECK(c1 != NULL && g_mdi_refresh_sent >= 1 && g_child_act_in_defproc == 0,
          "visible MDI child create: refresh=%d act_in_def=%d", g_mdi_refresh_sent, g_child_act_in_defproc);

    /* 2b. Moving child posts WM_MDICALCCHILDSCROLL (0x003F) and updates scrollbars when client has scroll styles */
    drain_msgs();
    SetWindowPos(c1, NULL, -100, -100, 0, 0, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSIZE);
    MSG m;
    BOOL saw_calc = FALSE;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_MDICALCCHILDSCROLL && m.hwnd == g_mdi_client) saw_calc = TRUE;
        DispatchMessageW(&m);
    }
    CHECK(saw_calc, "moving MDI child did not post WM_MDICALCCHILDSCROLL (0x003F)");
    SCROLLINFO si;
    memset(&si, 0, sizeof si); si.cbSize = sizeof si; si.fMask = SIF_ALL;
    CHECK(GetScrollInfo(g_mdi_client, SB_HORZ, &si) && si.nMin == -100 && si.nPage > 0 && si.nPos == 0 && si.nMax != 100,
          "MDICLIENT SB_HORZ after 0x003F: min=%d max=%d page=%u pos=%d", si.nMin, si.nMax, si.nPage, si.nPos);
    CHECK(GetScrollInfo(g_mdi_client, SB_VERT, &si) && si.nMin == -100 && si.nPage > 0 && si.nPos == 0 && si.nMax != 100,
          "MDICLIENT SB_VERT after 0x003F: min=%d max=%d page=%u pos=%d", si.nMin, si.nMax, si.nPage, si.nPos);

    /* 2c. ShowWindow(SW_MINIMIZE) demotes active child to HWND_BOTTOM while keeping it active */
    HWND c2 = CreateMDIWindowW(L"WaveBRMDIChild", L"Doc2", 0, 20, 20, 200, 150, g_mdi_client, inst, 0);
    HWND c3 = CreateMDIWindowW(L"WaveBRMDIChild", L"Doc3", 0, 30, 30, 200, 150, g_mdi_client, inst, 0);
    CHECK((HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, 0) == c3, "c3 should be active");
    ShowWindow(c3, SW_MINIMIZE);
    HWND act = (HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, 0);
    CHECK(act == c3 && GetWindow(c3, GW_HWNDNEXT) == NULL,
          "SW_MINIMIZE active=%p (want %p) next=%p (want NULL)", (void *)act, (void *)c3, (void *)GetWindow(c3, GW_HWNDNEXT));

    /* 2d. Raw DestroyWindow preserves stale WM_MDIGETACTIVE; WM_MDIDESTROY clears it */
    SendMessageW(g_mdi_client, WM_MDIDESTROY, (WPARAM)c1, 0);
    SendMessageW(g_mdi_client, WM_MDIDESTROY, (WPARAM)c2, 0);
    DestroyWindow(c3);
    CHECK((HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, 0) == c3,
          "raw DestroyWindow should leave stale active handle %p", (void *)c3);

    /* 2e. Maximize/restore: DefFrameProc WM_GETTEXT/LENGTH (W & A) without EVENT_OBJECT_NAMECHANGE,
     *     child SWP_FRAMECHANGED before frame on WS_SYSMENU augment/unaugment, and WM_MDIDESTROY clears active + menu rows */
    HWINEVENTHOOK hook = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                         NULL, wev_cb, GetCurrentProcessId(), GetCurrentThreadId(),
                                         WINEVENT_OUTOFCONTEXT);
    g_wev_filter = frame;
    g_nwev = 0;

    HWND cm = CreateMDIWindowW(L"WaveBRMDIChild", L"MaxDoc", WS_MAXIMIZE | WS_SYSMENU | WS_MAXIMIZEBOX,
                               0, 0, 200, 150, g_mdi_client, inst, 0);
    drain_msgs();
    CHECK(cm != NULL && IsZoomed(cm), "maximized child create failed");
    CHECK(g_nwev == 0, "maximizing MDI child must not emit EVENT_OBJECT_NAMECHANGE on frame (n=%d)", g_nwev);

    WCHAR wbuf[128] = {0};
    char abuf[128] = {0};
    CHECK(GetWindowTextLengthW(frame) == 20 && GetWindowTextW(frame, wbuf, 128) == 20 &&
          wcscmp(wbuf, L"MainFrame - [MaxDoc]") == 0,
          "frame W caption mismatch: '%ls'", wbuf);
    CHECK(GetWindowTextLengthA(frame) == 20 && GetWindowTextA(frame, abuf, 128) == 20 &&
          strcmp(abuf, "MainFrame - [MaxDoc]") == 0,
          "frame A caption mismatch: '%s'", abuf);

    /* Review #157-4: DefFrameProcW/A(WM_GETTEXT) rejects negative (int)wp without overflowing buffer */
    WCHAR wguard[8] = { 'X', 'X', 'X', 'X', 'X', 'X', 'X', 0 };
    char aguard[8] = "XXXXXXX";
    CHECK(SendMessageW(frame, WM_GETTEXT, (WPARAM)-1, (LPARAM)wguard) == 0 && wguard[0] == 'X',
          "SendMessageW(WM_GETTEXT, -1) did not return 0 or corrupted buffer");
    CHECK(DefFrameProcW(frame, g_mdi_client, WM_GETTEXT, (WPARAM)-1, (LPARAM)wguard) == 0 && wguard[0] == 'X',
          "DefFrameProcW(WM_GETTEXT, -1) did not return 0 or corrupted buffer");
    CHECK(DefFrameProcA(frame, g_mdi_client, WM_GETTEXT, (WPARAM)-1, (LPARAM)aguard) == 0 && aguard[0] == 'X',
          "DefFrameProcA(WM_GETTEXT, -1) did not return 0 or corrupted buffer");
    CHECK(SendMessageW(frame, WM_GETTEXT, 0, (LPARAM)wguard) == 0 && wguard[0] == 'X',
          "DefFrameProcW(WM_GETTEXT, 0) did not return 0");

    CHECK(GetMenuItemCount(fmenu) == 4 && GetMenuItemID(fmenu, 3) == SC_CLOSE,
          "augmented frame menu count=%d", GetMenuItemCount(fmenu));

    /* Track child SWP_FRAMECHANGED before frame on restore & re-maximize */
    g_track_frame = frame; g_track_child = cm; g_nswp_order = 0;
    ShowWindow(cm, SW_RESTORE);
    drain_msgs();
    CHECK(g_nswp_order >= 2 && g_swp_order[0] == 1 && g_swp_order[1] == 2,
          "restore SWP_FRAMECHANGED order: n=%d (%d,%d)", g_nswp_order,
          g_nswp_order > 0 ? g_swp_order[0] : 0, g_nswp_order > 1 ? g_swp_order[1] : 0);
    CHECK(GetWindowTextW(frame, wbuf, 128) == 9 && wcscmp(wbuf, L"MainFrame") == 0,
          "restored frame caption mismatch: '%ls'", wbuf);
    CHECK(g_nwev == 0, "restoring MDI child must not emit EVENT_OBJECT_NAMECHANGE (n=%d)", g_nwev);

    g_nswp_order = 0;
    ShowWindow(cm, SW_MAXIMIZE);
    drain_msgs();
    CHECK(g_nswp_order >= 2 && g_swp_order[0] == 1 && g_swp_order[1] == 2,
          "maximize SWP_FRAMECHANGED order: n=%d (%d,%d)", g_nswp_order,
          g_nswp_order > 0 ? g_swp_order[0] : 0, g_nswp_order > 1 ? g_swp_order[1] : 0);
    g_track_frame = NULL; g_track_child = NULL;

    /* WM_MDIDESTROY on sole maximized child clears active to NULL and shrinks menu bar back to 0 items */
    RECT cr_max; GetClientRect(frame, &cr_max);
    BOOL zoomed = TRUE;
    SendMessageW(g_mdi_client, WM_MDIDESTROY, (WPARAM)cm, 0);
    CHECK(!IsWindow(cm), "WM_MDIDESTROY failed");
    act = (HWND)SendMessageW(g_mdi_client, WM_MDIGETACTIVE, 0, (LPARAM)&zoomed);
    CHECK(act == NULL && !zoomed, "after WM_MDIDESTROY sole maxed child: act=%p zoomed=%d", (void *)act, zoomed);
    CHECK(GetMenuItemCount(fmenu) == 0, "frame menu not unaugmented after WM_MDIDESTROY (cnt=%d)", GetMenuItemCount(fmenu));
    RECT cr_after; GetClientRect(frame, &cr_after);
    CHECK(cr_after.bottom > cr_max.bottom, "frame client height did not grow back after removing menu bar (%ld vs %ld)",
          cr_after.bottom, cr_max.bottom);

    /* Review #157-5: Reentrant maximize of a 3rd child during prev_max restore must not corrupt frame bar */
    HWND r1 = CreateMDIWindowW(L"WaveBRMDIChild", L"R1", WS_MAXIMIZE | WS_SYSMENU | WS_MAXIMIZEBOX,
                               0, 0, 180, 140, g_mdi_client, inst, 0);
    HWND r2 = CreateMDIWindowW(L"WaveBRMDIChild", L"R2", WS_SYSMENU | WS_MAXIMIZEBOX,
                               10, 10, 180, 140, g_mdi_client, inst, 0);
    HWND r3 = CreateMDIWindowW(L"WaveBRMDIChild", L"R3", WS_SYSMENU | WS_MAXIMIZEBOX,
                               20, 20, 180, 140, g_mdi_client, inst, 0);
    ShowWindow(r1, SW_MAXIMIZE);
    drain_msgs();
    g_reent_prev_child = r1;
    g_reent_third_child = r3;
    g_reent_triggered = 0;
    ShowWindow(r2, SW_MAXIMIZE);
    g_reent_prev_child = NULL;
    g_reent_third_child = NULL;
    drain_msgs();
    CHECK(g_reent_triggered == 1 && IsZoomed(r3) && !IsZoomed(r1) && !IsZoomed(r2),
          "reentrant maximize states: trig=%d z1=%d z2=%d z3=%d", g_reent_triggered, IsZoomed(r1), IsZoomed(r2), IsZoomed(r3));
    CHECK(GetMenuItemCount(fmenu) == 4 && GetSubMenu(fmenu, 0) == GetSystemMenu(r3, FALSE) &&
          GetMenuItemID(fmenu, 3) == SC_CLOSE,
          "reentrant maximize corrupted frame menu: cnt=%d sub0=%p r3sys=%p",
          GetMenuItemCount(fmenu), (void *)GetSubMenu(fmenu, 0), (void *)GetSystemMenu(r3, FALSE));
    wbuf[0] = 0;
    GetWindowTextW(frame, wbuf, 128);
    CHECK(wcscmp(wbuf, L"MainFrame - [R3]") == 0, "reentrant maximize frame caption='%ls' want 'MainFrame - [R3]'", wbuf);
    SendMessageW(g_mdi_client, WM_MDIDESTROY, (WPARAM)r3, 0);
    SendMessageW(g_mdi_client, WM_MDIDESTROY, (WPARAM)r2, 0);
    SendMessageW(g_mdi_client, WM_MDIDESTROY, (WPARAM)r1, 0);

    /* 2f. MDICLIENT without scroll styles still posts 0x003F but GetScrollInfo keeps failing */
    DestroyWindow(g_mdi_client);
    g_mdi_client = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
                                   0, 0, 600, 400, frame, (HMENU)2, inst, &ccs);
    HWND cn = CreateMDIWindowW(L"WaveBRMDIChild", L"NoScroll", 0, 10, 10, 100, 100, g_mdi_client, inst, 0);
    drain_msgs();
    SetWindowPos(cn, NULL, -80, -80, 0, 0, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSIZE);
    saw_calc = FALSE;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_MDICALCCHILDSCROLL && m.hwnd == g_mdi_client) saw_calc = TRUE;
        DispatchMessageW(&m);
    }
    CHECK(saw_calc, "no-scroll MDICLIENT did not receive 0x003F");
    memset(&si, 0, sizeof si); si.cbSize = sizeof si; si.fMask = SIF_ALL;
    CHECK(!GetScrollInfo(g_mdi_client, SB_HORZ, &si) && !GetScrollInfo(g_mdi_client, SB_VERT, &si),
          "no-scroll MDICLIENT should keep failing GetScrollInfo after 0x003F");

    UnhookWinEvent(hook);
    g_wev_filter = NULL;
    DestroyWindow(frame);
    g_mdi_client = NULL;
}

/* ---- 3. ComboBox in_sync notification suppression ---- */
static int g_cb_editupdate, g_cb_editchange;
static HWND g_cb_reent_combo;
static WNDPROC g_cb_orig_edit_proc;
static int g_cb_reent_done;

static LRESULT CALLBACK cb_reent_edit_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETTEXT && g_cb_reent_combo && !g_cb_reent_done) {
        g_cb_reent_done = 1;
        SendMessageW(g_cb_reent_combo, CB_SETCURSEL, 0, 0);
    }
    return CallWindowProcW(g_cb_orig_edit_proc, h, m, wp, lp);
}

static LRESULT CALLBACK cb_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND && LOWORD(wp) == 301) {
        if (HIWORD(wp) == CBN_EDITUPDATE) g_cb_editupdate++;
        else if (HIWORD(wp) == CBN_EDITCHANGE) g_cb_editchange++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_combobox_sync_notifications(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = cb_parent_proc; wc.hInstance = inst; wc.lpszClassName = L"WaveBRComboParent";
    RegisterClassW(&wc);

    HWND p = CreateWindowExW(0, L"WaveBRComboParent", L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 260, 200, NULL, NULL, inst, NULL);
    HWND cb = CreateWindowExW(0, L"ComboBox", L"initial", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                              10, 10, 160, 120, p, (HMENU)301, inst, NULL);
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"alpha");
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"beta");

    g_cb_editupdate = g_cb_editchange = 0;
    SendMessageW(cb, CB_SETCURSEL, 1, 0);
    WCHAR buf[64] = {0};
    GetWindowTextW(cb, buf, 64);
    CHECK(wcscmp(buf, L"beta") == 0 && g_cb_editupdate == 0 && g_cb_editchange == 0,
          "CB_SETCURSEL(1) leaked edit notifications: text='%ls' upd=%d chg=%d", buf, g_cb_editupdate, g_cb_editchange);

    g_cb_editupdate = g_cb_editchange = 0;
    SendMessageW(cb, CB_SETCURSEL, (WPARAM)-1, 0);
    GetWindowTextW(cb, buf, 64);
    CHECK(buf[0] == 0 && g_cb_editupdate == 0 && g_cb_editchange == 0,
          "CB_SETCURSEL(-1) leaked edit notifications: text='%ls' upd=%d chg=%d", buf, g_cb_editupdate, g_cb_editchange);

    /* Real typing in the edit child must still deliver CBN_EDITUPDATE + CBN_EDITCHANGE */
    COMBOBOXINFO ci;
    memset(&ci, 0, sizeof ci); ci.cbSize = sizeof ci;
    CHECK(GetComboBoxInfo(cb, &ci) && ci.hwndItem != NULL, "GetComboBoxInfo failed");
    g_cb_editupdate = g_cb_editchange = 0;
    SendMessageW(ci.hwndItem, WM_CHAR, 'z', 0);
    CHECK(g_cb_editupdate == 1 && g_cb_editchange == 1,
          "user WM_CHAR typing notifications missing: upd=%d chg=%d", g_cb_editupdate, g_cb_editchange);

    /* Review #157-6: Nested CB_SETCURSEL inside edit WM_SETTEXT must preserve outer in_sync guard */
    g_cb_reent_combo = cb;
    g_cb_reent_done = 0;
    g_cb_orig_edit_proc = (WNDPROC)SetWindowLongPtrW(ci.hwndItem, GWLP_WNDPROC, (LONG_PTR)cb_reent_edit_proc);
    g_cb_editupdate = g_cb_editchange = 0;
    SendMessageW(cb, CB_SETCURSEL, 1, 0);
    SetWindowLongPtrW(ci.hwndItem, GWLP_WNDPROC, (LONG_PTR)g_cb_orig_edit_proc);
    g_cb_reent_combo = NULL;
    CHECK(g_cb_reent_done == 1 && g_cb_editupdate == 0 && g_cb_editchange == 0,
          "nested CB_SETCURSEL leaked edit notifications: reent=%d upd=%d chg=%d",
          g_cb_reent_done, g_cb_editupdate, g_cb_editchange);

    DestroyWindow(p);
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    test_scrollbar_and_listbox(inst);
    test_mdi(inst);
    test_combobox_sync_notifications(inst);
    if (g_fails) {
        printf("TEST_WAVE_BR_MDI_SCROLL_1439 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_WAVE_BR_MDI_SCROLL_1439 OK (%d checks)\n", g_checks);
    return 0;
}
