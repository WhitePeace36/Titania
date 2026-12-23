/*
 * The scroll bars of a list box, a list view and a tree view while items are added: a bar is drawn when its thumb, its
 * arrows or its place changed and not for every item (PERF-10: nine tenths of the work per item was drawing the same
 * bar again), and it always shows what a complete repaint of the frame shows.
 * Draws are counted with a pixel: one of a colour no bar has is set in an arrow and is gone when somebody drew there.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(c, ...) do { if (c) g_pass++; else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define MARK RGB(255, 0, 255)

static HWND g_top;
static const char *g_name;
static void add_lb(HWND h, int i) { (void)i; SendMessageW(h, LB_ADDSTRING, 0, (LPARAM)L"item"); }
static void add_lv(HWND h, int i) { LVITEMW it = { LVIF_TEXT, i }; it.pszText = L"item"; SendMessageW(h, LVM_INSERTITEMW, 0, (LPARAM)&it); }
static void add_tv(HWND h, int i)
{
    TVINSERTSTRUCTW ti = { TVI_ROOT, TVI_LAST };
    (void)i; ti.item.mask = TVIF_TEXT; ti.item.pszText = L"item";
    SendMessageW(h, TVM_INSERTITEMW, 0, (LPARAM)&ti);
}
static void (*g_add)(HWND, int);

typedef struct { RECT r; int top, bottom; DWORD arrow1, arrow2, thumb; } Bar;   /* r: window coordinates */
static Bar bar_of(HWND h)
{
    SCROLLBARINFO si = { sizeof si };
    RECT w;
    Bar b;
    memset(&b, 0, sizeof b);
    CHECK(GetScrollBarInfo(h, OBJID_VSCROLL, &si), "%s: GetScrollBarInfo %lu", g_name, GetLastError());
    GetWindowRect(h, &w);
    b.r = si.rcScrollBar; OffsetRect(&b.r, -w.left, -w.top);
    b.top = si.xyThumbTop; b.bottom = si.xyThumbBottom;
    b.arrow1 = si.rgstate[1]; b.arrow2 = si.rgstate[5]; b.thumb = si.rgstate[3];
    return b;
}
static void mark(HWND h, const Bar *b)
{
    HDC dc = GetWindowDC(h);
    SetPixel(dc, b->r.left + 2, b->r.top + 2, MARK);
    CHECK(GetPixel(dc, b->r.left + 2, b->r.top + 2) == MARK, "%s: the pixel is not there", g_name);
    ReleaseDC(h, dc);
}
static BOOL drawn(HWND h, const Bar *b)
{
    HDC dc = GetWindowDC(h);
    BOOL r = GetPixel(dc, b->r.left + 2, b->r.top + 2) != MARK;
    ReleaseDC(h, dc);
    return r;
}
static DWORD *picture(HWND h, const RECT *r)
{
    int w = r->right - r->left, hh = r->bottom - r->top;
    BITMAPINFO bi = { { sizeof bi.bmiHeader, w, -hh, 1, 32 } };
    void *bits = NULL;
    HDC dc = GetWindowDC(h), m = CreateCompatibleDC(dc);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ old = SelectObject(m, bm);
    BitBlt(m, 0, 0, w, hh, dc, r->left, r->top, SRCCOPY);
    GdiFlush();
    DWORD *p = malloc((size_t)w * hh * 4);
    for (int i = 0; i < w * hh; i++) p[i] = ((DWORD *)bits)[i] & 0xFFFFFF;
    SelectObject(m, old); DeleteObject(bm); DeleteDC(m); ReleaseDC(h, dc);
    return p;
}
static void frame(HWND h) { RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_FRAME | RDW_ERASE | RDW_UPDATENOW); }
/* the bar on the screen is the one a complete repaint draws */
static void same_as_repainted(HWND h, const char *when)
{
    Bar b = bar_of(h);
    size_t n = (size_t)(b.r.right - b.r.left) * (b.r.bottom - b.r.top), bad = 0;
    CHECK(n > 0, "%s, %s: no bar", g_name, when);
    DWORD *a = picture(h, &b.r);
    frame(h);
    DWORD *c = picture(h, &b.r);
    for (size_t i = 0; i < n; i++) bad += a[i] != c[i];
    CHECK(!bad, "%s, %s: %zu of %zu pixels of the bar are not those of a repaint", g_name, when, bad, n);
    free(a); free(c);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

static void test(const char *name, const WCHAR *cls, DWORD style, void (*add)(HWND, int))
{
    HWND page = CreateWindowExW(0, L"w1440page", L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 380, 280, g_top, NULL, NULL, NULL);
    HWND h = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | style, 10, 10, 200, 200, page, (HMENU)7, NULL, NULL);
    int n = 0, draws = 0, changes = 0, wrong = 0;
    g_name = name; g_add = add;
    CHECK(h != NULL, "%s: %lu", name, GetLastError());
    if (cls[0] == 'S') { LVCOLUMNW c = { LVCF_WIDTH }; c.cx = 100; SendMessageW(h, LVM_INSERTCOLUMNW, 0, (LPARAM)&c); }
    while (n < 40) add(h, n++);
    pump(); UpdateWindow(h);
    /* drawn when it looks different, and only then */
    for (int i = 0; i < 400; i++) {
        Bar a = bar_of(h);
        mark(h, &a);
        add(h, n++);
        Bar b = bar_of(h);
        BOOL d = drawn(h, &b), diff = memcmp(&a, &b, sizeof a) != 0;
        draws += d; changes += diff; wrong += diff && !d;
        if (!d) frame(h);   /* the pixel goes */
    }
    CHECK(changes > 10 && changes < 200, "%s: %d changes, no measure", name, changes);
    CHECK(wrong == 0, "%s: %d changes of the thumb were not drawn", name, wrong);
    CHECK(draws == changes, "%s: 400 items, %d changes of the thumb, %d draws of the bar", name, changes, draws);
    for (int i = 0; i < 100; i++) add(h, n++);
    same_as_repainted(h, "after 100 items");
    SCROLLINFO si = { sizeof si, SIF_POS };
    si.nPos = 50; SetScrollInfo(h, SB_VERT, &si, TRUE);
    same_as_repainted(h, "another position");
    si.nPos = 90; SetScrollInfo(h, SB_VERT, &si, FALSE);
    same_as_repainted(h, "another position, redraw FALSE");
    /* the arrows */
    Bar b = bar_of(h);
    EnableScrollBar(h, SB_VERT, ESB_DISABLE_UP);
    same_as_repainted(h, "arrow off");
    mark(h, &b);
    EnableScrollBar(h, SB_VERT, ESB_ENABLE_BOTH);
    CHECK(drawn(h, &b), "%s: the arrow is on again, not drawn", name);
    same_as_repainted(h, "arrow on");
    /* items while nothing is drawn */
    SendMessageW(h, WM_SETREDRAW, FALSE, 0);
    for (int i = 0; i < 300; i++) add(h, n++);
    SendMessageW(h, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(h, NULL, TRUE); UpdateWindow(h);
    same_as_repainted(h, "WM_SETREDRAW");
    /* hidden, the parent paints over it, shown; the same for the page around it */
    for (int k = 0; k < 2; k++) {
        HWND w = k ? page : h;
        ShowWindow(w, SW_HIDE); UpdateWindow(g_top);
        for (int i = 0; i < 3; i++) add(h, n++);
        ShowWindow(w, SW_SHOW); pump(); RedrawWindow(g_top, NULL, NULL, RDW_UPDATENOW | RDW_ALLCHILDREN);
        same_as_repainted(h, k ? "the page was hidden" : "it was hidden");
    }
    /* another size and another place, not repainted by the call: the next item draws the bar where it is now */
    SetWindowPos(h, NULL, 0, 0, 180, 160, SWP_NOMOVE | SWP_NOZORDER | SWP_NOREDRAW);
    add(h, n++); add(h, n++);
    same_as_repainted(h, "another size");
    SetWindowPos(h, NULL, 60, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOREDRAW);
    b = bar_of(h);
    mark(h, &b);
    add(h, n++);
    CHECK(drawn(h, &b), "%s: moved without a repaint, the next item does not draw the bar", name);
    same_as_repainted(h, "another place");
    /* covered by another window and uncovered */
    HWND over = CreateWindowExW(0, L"w1440page", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 60, 60, 300, 50, page, NULL, NULL, NULL);
    SetWindowPos(over, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE); pump(); UpdateWindow(over);
    add(h, n++);
    DestroyWindow(over); pump(); RedrawWindow(g_top, NULL, NULL, RDW_UPDATENOW | RDW_ALLCHILDREN);
    same_as_repainted(h, "uncovered");
    /* gone and there again */
    ShowScrollBar(h, SB_VERT, FALSE); ShowScrollBar(h, SB_VERT, TRUE); pump(); UpdateWindow(h);
    same_as_repainted(h, "the bar was off");
    DestroyWindow(h); DestroyWindow(page);
}

int main(void)
{
    INITCOMMONCONTROLSEX ic = { sizeof ic, 0xFFFF };
    WNDCLASSW wc = { 0 };
    InitCommonControlsEx(&ic);
    wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"w1440page"; wc.hbrBackground = (HBRUSH)(COLOR_HIGHLIGHT + 1); RegisterClassW(&wc);
    g_top = CreateWindowExW(0, L"w1440page", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 420, 340, NULL, NULL, NULL, NULL);
    pump();
    test("list box", L"ListBox", LBS_HASSTRINGS, add_lb);
    test("list view", WC_LISTVIEWW, LVS_REPORT, add_lv);
    test("tree view", WC_TREEVIEWW, 0, add_tv);
    DestroyWindow(g_top);
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("test_list_bars_1440 OK\n");
    fflush(stdout);
    return g_fail != 0;
}
