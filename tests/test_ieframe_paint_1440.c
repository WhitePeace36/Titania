/*
 * test_ieframe_paint_1440.c: the WebBrowser control paints its window (Where Winds Meet: NetEase's agreement dialog
 * showed a black rectangle).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <exdisp.h>
#include <mshtml.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static const GUID kCLSID_WebBrowser = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };

/* ---- the host: a popup that gets a DC while it is 0x0 and grows later, with a child that paints nothing ---- */
static HWND g_popup, g_host;
static RECT g_rc = { 0, 0, 720, 450 };

static LRESULT WINAPI popup_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CREATE) { GetDC(h); return 0; }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT WINAPI host_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) { PAINTSTRUCT ps; BeginPaint(h, &ps); EndPaint(h, &ps); return 0; }
    if (m == WM_ERASEBKGND) return 1;
    return DefWindowProcW(h, m, w, l);
}

static HRESULT WINAPI cs_QI(IOleClientSite *i, REFIID r, void **p);
static ULONG WINAPI cs_AddRef(IOleClientSite *i) { (void)i; return 2; }
static ULONG WINAPI cs_Release(IOleClientSite *i) { (void)i; return 1; }
static HRESULT WINAPI cs_Save(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI cs_Moniker(IOleClientSite *i, DWORD a, DWORD b, IMoniker **p) { (void)i; (void)a; (void)b; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cs_Container(IOleClientSite *i, IOleContainer **p) { (void)i; *p = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI cs_Show(IOleClientSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI cs_OnShow(IOleClientSite *i, BOOL f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI cs_Layout(IOleClientSite *i) { (void)i; return E_NOTIMPL; }
static IOleClientSiteVtbl cs_vtbl = { cs_QI, cs_AddRef, cs_Release, cs_Save, cs_Moniker, cs_Container, cs_Show, cs_OnShow, cs_Layout };
static IOleClientSite g_site = { &cs_vtbl };

static HRESULT WINAPI ip_QI(IOleInPlaceSite *i, REFIID r, void **p) { (void)i; return cs_QI(&g_site, r, p); }
static ULONG WINAPI ip_AddRef(IOleInPlaceSite *i) { (void)i; return 2; }
static ULONG WINAPI ip_Release(IOleInPlaceSite *i) { (void)i; return 1; }
static HRESULT WINAPI ip_GetWindow(IOleInPlaceSite *i, HWND *h) { (void)i; *h = g_host; return S_OK; }
static HRESULT WINAPI ip_Help(IOleInPlaceSite *i, BOOL b) { (void)i; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ip_ok(IOleInPlaceSite *i) { (void)i; return S_OK; }
static HRESULT WINAPI ip_Context(IOleInPlaceSite *i, IOleInPlaceFrame **f, IOleInPlaceUIWindow **d, RECT *pos, RECT *clip, OLEINPLACEFRAMEINFO *fi)
{
    (void)i; (void)fi;
    *f = NULL; *d = NULL; *pos = g_rc; *clip = g_rc;
    return S_OK;
}
static HRESULT WINAPI ip_Scroll(IOleInPlaceSite *i, SIZE s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ip_UIDeact(IOleInPlaceSite *i, BOOL b) { (void)i; (void)b; return S_OK; }
static HRESULT WINAPI ip_PosRect(IOleInPlaceSite *i, const RECT *r) { (void)i; (void)r; return S_OK; }
static IOleInPlaceSiteVtbl ip_vtbl = { ip_QI, ip_AddRef, ip_Release, ip_GetWindow, ip_Help, ip_ok, ip_ok, ip_ok, ip_Context, ip_Scroll, ip_UIDeact, ip_ok, ip_ok, ip_ok, ip_PosRect };
static IOleInPlaceSite g_ips = { &ip_vtbl };

static HRESULT WINAPI cs_QI(IOleClientSite *i, REFIID r, void **p)
{
    (void)i;
    *p = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IOleClientSite)) *p = &g_site;
    else if (IsEqualGUID(r, &IID_IOleInPlaceSite) || IsEqualGUID(r, &IID_IOleWindow)) *p = &g_ips;
    return *p ? S_OK : E_NOINTERFACE;
}

static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    MSG m;
    do {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(1);
    } while ((LONG)(end - GetTickCount()) > 0);
}

/* ---- the control's picture, through its own DC (the host's DC is clipped there) ---- */
#define PW 720
#define PH 450
static DWORD g_px[PH][PW];

static void grab(HWND h, DWORD (*px)[PW])
{
    BITMAPINFO bi;
    HDC dc, mem;
    HBITMAP bmp;
    HGDIOBJ old;
    void *bits = NULL;
    RedrawWindow(h, NULL, NULL, RDW_UPDATENOW);
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = PW; bi.bmiHeader.biHeight = -PH;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    dc = GetDC(h);
    mem = CreateCompatibleDC(dc);
    bmp = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    old = SelectObject(mem, bmp);
    CHECK(bits && BitBlt(mem, 0, 0, PW, PH, dc, 0, 0, SRCCOPY), "read the control's pixels");
    GdiFlush();
    if (bits) memcpy(px, bits, sizeof g_px);
    SelectObject(mem, old); DeleteObject(bmp); DeleteDC(mem);
    ReleaseDC(h, dc);
}
/* pixels that are not white in [y0, y1) */
static int ink(DWORD (*px)[PW], int y0, int y1)
{
    int n = 0;
    for (int y = y0; y < y1; y++)
        for (int x = 0; x < PW; x++) n += (px[y][x] & 0xFFFFFF) != 0xFFFFFF;
    return n;
}

static void test_class_background(void)
{
    BOOL (WINAPI *reg)(const void *) = (BOOL (WINAPI *)(const void *))(void *)GetProcAddress(LoadLibraryW(L"shdocvw.dll"), "DllRegisterWindowClasses");
    WNDCLASSW wc;
    CHECK(reg != NULL, "shdocvw!DllRegisterWindowClasses");
    if (reg) reg(NULL);
    memset(&wc, 0, sizeof wc);
    CHECK(GetClassInfoW(NULL, L"Shell DocObject View", &wc) && wc.hbrBackground == (HBRUSH)(COLOR_WINDOW + 1), "Shell DocObject View brush %p", (void *)wc.hbrBackground);
    memset(&wc, 0, sizeof wc);
    CHECK(GetClassInfoW(NULL, L"Shell Embedding", &wc) && wc.hbrBackground == (HBRUSH)(COLOR_WINDOW + 1), "Shell Embedding brush %p", (void *)wc.hbrBackground);

    /* the ATL window programs put the control into */
    BOOL (WINAPI *ax)(void) = (BOOL (WINAPI *)(void))(void *)GetProcAddress(LoadLibraryW(L"atl.dll"), "AtlAxWinInit");
    CHECK(ax != NULL, "atl!AtlAxWinInit");
    if (ax) ax();
    memset(&wc, 0, sizeof wc);
    CHECK(GetClassInfoW(NULL, L"AtlAxWin", &wc) && wc.hbrBackground == (HBRUSH)(COLOR_WINDOW + 1), "AtlAxWin brush %p", (void *)wc.hbrBackground);
    memset(&wc, 0, sizeof wc);
    CHECK(GetClassInfoW(NULL, L"AtlAxWinLic", &wc) && wc.hbrBackground == (HBRUSH)(COLOR_WINDOW + 1), "AtlAxWinLic brush %p", (void *)wc.hbrBackground);
}

int main(void)
{
    WNDCLASSW wc;
    IWebBrowser2 *wb = NULL;
    IOleObject *oo = NULL;
    IOleInPlaceObject *ipo = NULL;
    HWND ctl = NULL;

    OleInitialize(NULL);
    test_class_background();   /* before the control: its own class must still win */
    memset(&wc, 0, sizeof wc);
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpfnWndProc = popup_proc; wc.lpszClassName = L"PaintPopup"; RegisterClassW(&wc);
    wc.lpfnWndProc = host_proc; wc.lpszClassName = L"PaintHost"; RegisterClassW(&wc);
    g_popup = CreateWindowExW(0, L"PaintPopup", L"", WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    SetWindowPos(g_popup, NULL, 0, 0, 720, 500, SWP_NOZORDER | SWP_NOMOVE);
    g_host = CreateWindowExW(0, L"PaintHost", L"", WS_CHILD | WS_VISIBLE, 0, 0, 720, 450, g_popup, NULL, wc.hInstance, NULL);

    CHECK(CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb) == S_OK && wb, "WebBrowser");
    if (!wb) return 1;
    IWebBrowser2_QueryInterface(wb, &IID_IOleObject, (void **)&oo);
    CHECK(IOleObject_SetClientSite(oo, &g_site) == S_OK, "SetClientSite");
    CHECK(IOleObject_DoVerb(oo, OLEIVERB_INPLACEACTIVATE, NULL, &g_site, 0, g_host, &g_rc) == S_OK, "DoVerb");
    IWebBrowser2_QueryInterface(wb, &IID_IOleInPlaceObject, (void **)&ipo);
    CHECK(IOleInPlaceObject_GetWindow(ipo, &ctl) == S_OK && IsWindowVisible(ctl), "control window %p", (void *)ctl);
    pump(50);

    grab(ctl, g_px);
    CHECK(ink(g_px, 0, PH) == 0, "an empty control in a window that grew from 0x0 is white (%d other pixels, first %06lx)", ink(g_px, 0, PH), (unsigned long)g_px[0][0]);

    IOleInPlaceObject_Release(ipo);
    IOleObject_Close(oo, OLECLOSE_NOSAVE);
    IOleObject_SetClientSite(oo, NULL);
    IOleObject_Release(oo);
    CHECK(IWebBrowser2_Release(wb) == 0, "final ref");
    DestroyWindow(g_popup);
    OleUninitialize();
    if (g_fail) { fprintf(stderr, "%d failures\n", g_fail); return 1; }
    puts("TEST_IEFRAME_PAINT_1440 OK");
    return 0;
}
