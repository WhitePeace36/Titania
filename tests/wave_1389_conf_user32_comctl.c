/* Wave 1389: Win11 10.0.26100 conformance (user32 parent/owner, Tile/Cascade/ArrangeIconicWindows, SendInput,
 * GetMouseMovePointsEx, WM_WINDOWPOSCHANGED on DestroyWindow, SetWindowLong(WS_VISIBLE); comctl32 ImageList
 * color table, tab/trackbar painting; imm32 IMCC). Headless, dual-arch (x86_64 & i386). */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <commctrl.h>
#include <imm.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void pump(void) { MSG m; while (PeekMessageW(&m, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* ---- comctl32: ImageList_SetColorTable updates the hbmImage GetImageInfo handed out, in place ---- */
static void test_imagelist_color_table(void)
{
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR8, 0, 3);
    struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } bi = { { sizeof(BITMAPINFOHEADER), 16, 16, 1, 8, BI_RGB } };
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, NULL, NULL, 0);
    CHECK(il && b && ImageList_Add(il, b, NULL) == 0);
    IMAGEINFO info = { 0 };
    CHECK(ImageList_GetImageInfo(il, 0, &info) && info.hbmImage);
    RGBQUAD rgb[2] = { { 0, 0, 0xCC, 0 }, { 0xCC, 0, 0, 0 } };
    typedef UINT (WINAPI *sct_t)(HIMAGELIST, UINT, UINT, const RGBQUAD *);
    sct_t sct = (sct_t)GetProcAddress(GetModuleHandleA("comctl32.dll"), "ImageList_SetColorTable");
    CHECK(sct && sct(il, 0, 2, rgb) == 2);
    memset(&bi, 0, sizeof bi); bi.h.biSize = sizeof(BITMAPINFOHEADER);
    GetDIBits(dc, info.hbmImage, 0, 0, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS);
    CHECK(GetDIBits(dc, info.hbmImage, 0, 0, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS));
    CHECK(bi.c[0].rgbRed == 0xCC && bi.c[0].rgbBlue == 0 && bi.c[1].rgbBlue == 0xCC && bi.c[1].rgbRed == 0);
    IMAGEINFO again = { 0 };
    CHECK(ImageList_GetImageInfo(il, 0, &again) && again.hbmImage == info.hbmImage);   /* same handle */
    DeleteObject(b); DeleteDC(dc); ImageList_Destroy(il);
}

/* ---- comctl32: painting messages tab/trackbar send their parent ---- */
static int n_ctlcolor, n_printclient, n_parent_erase;
static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORSTATIC) n_ctlcolor++;
    if (m == WM_PRINTCLIENT) n_printclient++;
    if (m == WM_ERASEBKGND) n_parent_erase++;
    return DefWindowProcW(h, m, wp, lp);
}
static WNDPROC tb_old;
static int tb_depth, tb_nested_paint, tb_paint, tb_erase;
static LRESULT CALLBACK tb_sub(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) { tb_paint++; if (tb_depth) tb_nested_paint++; }
    if (m == WM_ERASEBKGND) tb_erase++;
    tb_depth++;
    LRESULT r = CallWindowProcW(tb_old, h, m, wp, lp);
    tb_depth--;
    return r;
}
static void test_comctl32_painting(void)
{
    WNDCLASSW wc = { 0, parent_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, (HBRUSH)GetStockObject(WHITE_BRUSH), NULL, L"W1389Parent" };
    RegisterClassW(&wc);
    HWND p = CreateWindowW(L"W1389Parent", L"p", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
    typedef BOOL (WINAPI *ita_t)(void);
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    ita_t ita = ux ? (ita_t)GetProcAddress(ux, "IsThemeActive") : NULL;
    HWND tab = CreateWindowW(WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 50, 100, p, NULL, NULL, NULL);
    CHECK(tab != NULL);
    pump();
    n_ctlcolor = n_printclient = n_parent_erase = 0;
    RedrawWindow(tab, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    if (ita && ita()) CHECK(n_printclient >= 1 && n_parent_erase >= 1 && n_ctlcolor == 0);   /* DrawThemeParentBackground */
    DestroyWindow(tab);

    HWND tb = CreateWindowW(TRACKBAR_CLASSW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 50, 100, p, NULL, NULL, NULL);
    CHECK(tb != NULL);
    pump();
    n_ctlcolor = 0;
    RedrawWindow(tb, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    CHECK(n_ctlcolor == 1);   /* WM_ERASEBKGND paints nothing, WM_PAINT asks once */
    tb_old = (WNDPROC)SetWindowLongPtrW(tb, GWLP_WNDPROC, (LONG_PTR)tb_sub);
    pump();
    tb_paint = tb_nested_paint = tb_erase = 0;
    STYLESTRUCT ss = { (DWORD)GetWindowLongW(tb, GWL_STYLE), (DWORD)GetWindowLongW(tb, GWL_STYLE) | WS_TABSTOP };
    SendMessageW(tb, WM_STYLECHANGED, GWL_STYLE, (LPARAM)&ss);
    CHECK(tb_nested_paint == 1);   /* painted at once from inside WM_STYLECHANGED */
    pump();
    CHECK(tb_paint == 2 && tb_erase == 0);   /* then again, without an erase */
    DestroyWindow(tb);
    DestroyWindow(p);
}

/* ---- user32: SetWindowLong(GWL_STYLE, WS_VISIBLE) invalidates nothing ---- */
static int k_paint, k_ncpaint, k_erase;
static RECT k_destroy_wp;
static BOOL k_destroy_seen;
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) k_paint++;
    if (m == WM_NCPAINT) k_ncpaint++;
    if (m == WM_ERASEBKGND) k_erase++;
    if (m == WM_WINDOWPOSCHANGED && (((WINDOWPOS *)lp)->flags & SWP_HIDEWINDOW)) {
        const WINDOWPOS *p = (const WINDOWPOS *)lp;
        SetRect(&k_destroy_wp, p->x, p->y, p->x + p->cx, p->y + p->cy);
        k_destroy_seen = TRUE;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_visible_style_and_destroy_pos(void)
{
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"W1389Kid" };
    RegisterClassW(&wc);
    HWND p = CreateWindowW(L"W1389Parent", L"p", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND k = CreateWindowW(L"W1389Kid", L"k", WS_CHILD, 10, 20, 50, 40, p, NULL, NULL, NULL);
    pump();
    SetWindowLongW(k, GWL_STYLE, GetWindowLongW(k, GWL_STYLE) | WS_VISIBLE);
    RedrawWindow(k, NULL, NULL, RDW_INVALIDATE);
    k_paint = k_ncpaint = k_erase = 0;
    pump();
    CHECK(k_paint == 1 && k_ncpaint == 0 && k_erase == 0);
    /* DestroyWindow's hide: WM_WINDOWPOSCHANGED carries the window's place (SWP_NOMOVE | SWP_NOSIZE notwithstanding) */
    k_destroy_seen = FALSE;
    DestroyWindow(k);
    CHECK(k_destroy_seen && k_destroy_wp.left == 10 && k_destroy_wp.top == 20 && k_destroy_wp.right == 60 && k_destroy_wp.bottom == 60);
    DestroyWindow(p);
}

/* ---- user32: parents and owners ---- */
static void test_parent_owner(void)
{
    HWND desk = GetDesktopWindow();
    HWND main_ = CreateWindowW(L"W1389Parent", L"m", WS_POPUP | WS_CAPTION, 100, 100, 200, 200, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowW(L"W1389Parent", L"c", WS_CHILD, 0, 0, 50, 50, main_, NULL, NULL, NULL);
    HWND t = CreateWindowW(L"W1389Parent", L"t", WS_CHILD, 0, 0, 50, 50, desk, NULL, NULL, NULL);
    CHECK((HWND)GetWindowLongPtrW(t, GWLP_HWNDPARENT) == NULL);   /* a child of the desktop: its owner */
    CHECK(GetAncestor(t, GA_ROOTOWNER) == desk && GetParent(t) == desk);
    CHECK((HWND)SetWindowLongPtrW(t, GWLP_HWNDPARENT, (LONG_PTR)child) == NULL);   /* changes the owner */
    CHECK(GetWindow(t, GW_OWNER) == child && GetAncestor(t, GA_PARENT) == desk && (HWND)GetWindowLongPtrW(t, GWLP_HWNDPARENT) == child);
    DestroyWindow(t);
    t = CreateWindowW(L"W1389Parent", L"t", WS_POPUP, 0, 0, 50, 50, desk, NULL, NULL, NULL);
    CHECK(GetWindow(t, GW_OWNER) == NULL && GetParent(t) == NULL && GetAncestor(t, GA_ROOTOWNER) == t);   /* owned by the desktop: not owned */
    DestroyWindow(t);
    /* an owned popup given a parent: GWLP_HWNDPARENT is SetParent for it, and it outlives its owner */
    HWND owner = CreateWindowW(L"W1389Parent", L"o", 0, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    t = CreateWindowW(L"W1389Parent", L"t", WS_POPUP, 0, 0, 50, 50, owner, NULL, NULL, NULL);
    CHECK(SetParent(t, child) == desk);
    CHECK((HWND)SetWindowLongPtrW(t, GWLP_HWNDPARENT, (LONG_PTR)main_) == child);
    CHECK(GetAncestor(t, GA_PARENT) == main_ && GetWindow(t, GW_OWNER) == owner && GetParent(t) == owner);
    DestroyWindow(owner);
    CHECK(IsWindow(t));
    DestroyWindow(t);
    /* no children: EnumChildWindows says FALSE */
    owner = CreateWindowW(L"W1389Parent", L"o", 0, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(!EnumChildWindows(owner, (WNDENUMPROC)DefWindowProcW, 0));
    DestroyWindow(owner);
    DestroyWindow(main_);
}

/* ---- user32: TileWindows, CascadeWindows, ArrangeIconicWindows layouts ---- */
static void rect_in_parent(HWND h, RECT *r) { GetWindowRect(h, r); MapWindowPoints(NULL, GetParent(h), (POINT *)r, 2); }
static void test_arrange(void)
{
    HWND p = CreateWindowW(L"W1389Parent", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 600, 300, NULL, NULL, NULL, NULL);
    RECT pc, r; GetClientRect(p, &pc);
    HWND k[5];
    for (int i = 0; i < 5; i++)
        k[i] = CreateWindowW(L"W1389Parent", L"k", WS_CHILD | WS_CAPTION | WS_THICKFRAME | (i == 1 ? WS_DISABLED : 0) | (i == 2 ? 0 : WS_VISIBLE),
                             100, 200, 200, 200, p, NULL, NULL, NULL);
    HWND noborder = CreateWindowW(L"W1389Parent", L"k", WS_CHILD | WS_VISIBLE | WS_DLGFRAME | WS_THICKFRAME, 100, 200, 200, 200, p, NULL, NULL, NULL);
    /* eligible: visible, whole caption, enabled (MDITILE_SKIPDISABLED): k[0], k[3], k[4]; top of the Z order
     * first (new children go to the bottom: k[0] is on top) */
    CHECK(TileWindows(p, MDITILE_SKIPDISABLED, NULL, 0, NULL) == 3);
    int w = (pc.right - pc.left) / 3;   /* 3 kids, vertical: floor(sqrt(3)) = 1 row each in 3 columns */
    rect_in_parent(k[0], &r); CHECK(r.left == 0 && r.top == 0 && r.right == w && r.bottom == pc.bottom);
    rect_in_parent(k[3], &r); CHECK(r.left == w && r.right == 2 * w);
    rect_in_parent(k[4], &r); CHECK(r.left == 2 * w && r.right == 3 * w);
    rect_in_parent(noborder, &r); CHECK(r.left == 100 && r.top == 200);   /* untouched */
    rect_in_parent(k[1], &r); CHECK(r.left == 100 && r.top == 200);
    /* MDITILE_HORIZONTAL: floor(sqrt(3)) = 1 column of 3 */
    CHECK(TileWindows(p, MDITILE_SKIPDISABLED | MDITILE_HORIZONTAL, NULL, 0, NULL) == 3);
    int h = (pc.bottom - pc.top) / 3;
    rect_in_parent(k[3], &r); CHECK(r.left == 0 && r.top == h && r.right == pc.right && r.bottom == 2 * h);
    /* cascade: bottom of the Z order at the corner, a caption plus a dialog frame apart */
    int step = GetSystemMetrics(SM_CYCAPTION) + GetSystemMetrics(SM_CYDLGFRAME);
    CHECK(CascadeWindows(p, 0, NULL, 0, NULL) == 4);   /* k[1] too without MDITILE_SKIPDISABLED */
    RECT r0, r1; rect_in_parent(k[4], &r0); rect_in_parent(k[3], &r1);
    CHECK(r0.left == 0 && r0.top == 0 && r1.left == step && r1.top == step);
    CHECK(r1.right - r1.left == r0.right - r0.left);
    /* ArrangeIconicWindows: minimized children from the corner MINIMIZEDMETRICS names; returns how many */
    MINIMIZEDMETRICS mm = { sizeof mm }, old = { sizeof old };
    SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof old, &old, 0);
    mm.iWidth = 100; mm.iHorzGap = 40; mm.iVertGap = 3; mm.iArrange = ARW_TOPLEFT | ARW_RIGHT;
    CHECK(SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof mm, &mm, 0));
    CHECK(ArrangeIconicWindows(p) == 0);
    ShowWindow(k[0], SW_MINIMIZE);
    CHECK(ArrangeIconicWindows(p) == 1);
    rect_in_parent(k[0], &r);
    CHECK(r.left == 40 && r.top == 3 && r.right - r.left == GetSystemMetrics(SM_CXMINIMIZED) && r.bottom - r.top == GetSystemMetrics(SM_CYMINIMIZED));
    SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof old, &old, 0);
    DestroyWindow(p);
    /* the desktop's children are the top-level windows (review: a NULL/desktop parent matched none) */
    HWND top = CreateWindowW(L"W1389Parent", L"t", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 300, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(TileWindows(NULL, 0, NULL, 1, &top) == 1);
    CHECK(CascadeWindows(GetDesktopWindow(), 0, NULL, 1, &top) == 1);
    ShowWindow(top, SW_MINIMIZE);
    CHECK(ArrangeIconicWindows(GetDesktopWindow()) >= 1);
    DestroyWindow(top);
}

/* ---- user32: a reparented owned window outlives its owner's thread ---- */
static HWND thr_owner;
static HANDLE thr_ready, thr_go;
static DWORD WINAPI owner_thread(void *arg)
{
    (void)arg;
    thr_owner = CreateWindowW(L"W1389Parent", L"o", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    SetEvent(thr_ready);
    WaitForSingleObject(thr_go, INFINITE);
    return 0;   /* exits without destroying its window */
}
static void test_owner_thread_exit(void)
{
    HWND main_ = CreateWindowW(L"W1389Parent", L"m", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowW(L"W1389Parent", L"c", WS_CHILD, 0, 0, 50, 50, main_, NULL, NULL, NULL);
    thr_ready = CreateEventW(NULL, FALSE, FALSE, NULL); thr_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, owner_thread, NULL, 0, NULL);
    WaitForSingleObject(thr_ready, 5000);
    HWND popup = CreateWindowW(L"W1389Parent", L"p", WS_POPUP, 0, 0, 50, 50, thr_owner, NULL, NULL, NULL);
    HWND owned = CreateWindowW(L"W1389Parent", L"q", WS_POPUP, 0, 0, 50, 50, thr_owner, NULL, NULL, NULL);
    CHECK(popup && owned && GetWindow(popup, GW_OWNER) == thr_owner);
    CHECK(SetParent(popup, child) != NULL);
    SetEvent(thr_go);
    WaitForSingleObject(t, 5000);
    for (int i = 0; i < 50 && IsWindow(thr_owner); i++) { pump(); Sleep(10); }
    for (int i = 0; i < 20; i++) { pump(); Sleep(10); }
    CHECK(!IsWindow(thr_owner));
    CHECK(IsWindow(popup));    /* has a parent now: not destroyed with its owner */
    CHECK(!IsWindow(owned));   /* a plain owned popup goes with it */
    CloseHandle(t); CloseHandle(thr_ready); CloseHandle(thr_go);
    DestroyWindow(main_);
}

/* ---- user32: SendInput with INPUT_HARDWARE, GetMouseMovePointsEx with no buffer ---- */
static void test_input(void)
{
    INPUT in[2]; memset(in, 0, sizeof in);
    in[0].type = INPUT_HARDWARE;
    in[1].type = INPUT_KEYBOARD; in[1].ki.wVk = 'Q'; in[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SetLastError(0xdeadbeef);
    CHECK(SendInput(2, in, sizeof *in) == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);
    in[0].type = INPUT_HARDWARE + 1;   /* unknown types: ignored */
    CHECK(SendInput(1, in, sizeof *in) == 1);
    MOUSEMOVEPOINT pt = { 0x7ff0, 0x7ff0, 0, 0 };
    SetLastError(0xdeadbeef);
    int r = GetMouseMovePointsEx(sizeof pt, &pt, NULL, 0, GMMP_USE_DISPLAY_POINTS);
    CHECK(r == 0 || (r == -1 && GetLastError() == ERROR_POINT_NOT_FOUND));
    SetLastError(0xdeadbeef);
    CHECK(GetMouseMovePointsEx(sizeof pt, &pt, NULL, -1, GMMP_USE_DISPLAY_POINTS) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* ---- imm32: a destroyed IMCC does not unlock ---- */
static void test_imcc(void)
{
    HMODULE m = LoadLibraryA("imm32.dll");
    HIMCC (WINAPI *create)(DWORD) = (void *)GetProcAddress(m, "ImmCreateIMCC");
    void *(WINAPI *lock)(HIMCC) = (void *)GetProcAddress(m, "ImmLockIMCC");
    HIMCC (WINAPI *destroy)(HIMCC) = (void *)GetProcAddress(m, "ImmDestroyIMCC");
    BOOL (WINAPI *unlock)(HIMCC) = (void *)GetProcAddress(m, "ImmUnlockIMCC");
    DWORD (WINAPI *count)(HIMCC) = (void *)GetProcAddress(m, "ImmGetIMCCLockCount");
    CHECK(create && lock && destroy && unlock && count);
    if (!create || !lock || !destroy || !unlock || !count) return;
    HIMCC c = create(16);
    CHECK(c && lock(c));
    CHECK(destroy(c) == NULL);
    CHECK(!unlock(c));
    CHECK(count(c) == 0);
}

int main(void)
{
    test_imagelist_color_table();
    test_comctl32_painting();
    test_visible_style_and_destroy_pos();
    test_parent_owner();
    test_arrange();
    test_owner_thread_exit();
    test_input();
    test_imcc();
    if (fails) { printf("WAVE_1389_CONF_USER32_COMCTL FAIL (%d/%d failed)\n", fails, checks); return 1; }
    printf("WAVE_1389_CONF_USER32_COMCTL OK (%d checks)\n", checks);
    return 0;
}
