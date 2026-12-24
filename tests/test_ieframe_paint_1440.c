/*
 * test_ieframe_paint_1440.c: the WebBrowser control paints its window (Where Winds Meet: NetEase's agreement dialog
 * showed a black rectangle): white where there is nothing, and its page as readable text. No check depends on a font's
 * glyph widths. With an argument (a directory) it writes the pictures there as .bmp files; -framesets, -attributes,
 * -grown and -random SEED COUNT run that one part, which the test itself does in processes of their own.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <exdisp.h>
#include <ocidl.h>
#include <mshtml.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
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
static DWORD g_px[PH][PW], g_ref[PH][PW];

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

static const char *g_dump;
static void dump(const char *name, DWORD (*px)[PW])
{
    char path[MAX_PATH];
    BITMAPFILEHEADER fh = { 0x4D42, sizeof fh + sizeof(BITMAPINFOHEADER) + sizeof g_px, 0, 0, sizeof fh + sizeof(BITMAPINFOHEADER) };
    BITMAPINFOHEADER ih = { sizeof ih, PW, -PH, 1, 32, 0, 0, 0, 0, 0, 0 };
    FILE *f;
    if (!g_dump) return;
    snprintf(path, sizeof path, "%s\\%s%d.bmp", g_dump, name, (int)sizeof(void *) * 8);
    if (!(f = fopen(path, "wb"))) return;
    fwrite(&fh, sizeof fh, 1, f); fwrite(&ih, sizeof ih, 1, f); fwrite(px, sizeof g_px, 1, f);
    fclose(f);
}

static HWND g_ctl;
static IWebBrowser2 *g_wb;
static IHTMLDocument2 *g_doc;

static void doc_write(const WCHAR *text, BOOL newline)
{
    SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
    VARIANT *v;
    SafeArrayAccessData(sa, (void **)&v);
    V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocString(text);
    SafeArrayUnaccessData(sa);
    CHECK((newline ? IHTMLDocument2_writeln(g_doc, sa) : IHTMLDocument2_write(g_doc, sa)) == S_OK, "document.write");
    SafeArrayDestroy(sa);
}
/* a whole page through document.write, and its picture */
static void show(const WCHAR *html, DWORD (*px)[PW])
{
    doc_write(html, FALSE);
    CHECK(IHTMLDocument2_close(g_doc) == S_OK, "document.close");
    grab(g_ctl, px);
}
/* a whole page through a persist interface's Load */
static HRESULT load(IUnknown *from, const void *bytes, int n)
{
    IPersistStreamInit *ps = NULL;
    IStream *st = NULL;
    HRESULT hr;
    IUnknown_QueryInterface(from, &IID_IPersistStreamInit, (void **)&ps);
    CHECK(ps != NULL, "IPersistStreamInit");
    if (!ps) return E_NOINTERFACE;
    CreateStreamOnHGlobal(NULL, TRUE, &st);
    IStream_Write(st, bytes, (ULONG)n, NULL);
    IStream_Seek(st, (LARGE_INTEGER){ .QuadPart = 0 }, STREAM_SEEK_SET, NULL);
    IPersistStreamInit_InitNew(ps);
    hr = IPersistStreamInit_Load(ps, st);
    IStream_Release(st);
    IPersistStreamInit_Release(ps);
    return hr;
}
/* the persist interface's Save, as the bytes it wrote */
static int save(IUnknown *from, char *out, int cap, HRESULT want)
{
    IPersistStreamInit *ps = NULL;
    IStream *st = NULL;
    ULONG n = 0;
    ULARGE_INTEGER size = { .QuadPart = 12345 };
    HRESULT hr;
    IUnknown_QueryInterface(from, &IID_IPersistStreamInit, (void **)&ps);
    if (!ps) return -1;
    CreateStreamOnHGlobal(NULL, TRUE, &st);
    hr = IPersistStreamInit_Save(ps, st, FALSE);
    CHECK(hr == want, "Save %08lx, not %08lx", (unsigned long)hr, (unsigned long)want);
    IStream_Seek(st, (LARGE_INTEGER){ .QuadPart = 0 }, STREAM_SEEK_SET, NULL);
    IStream_Read(st, out, (ULONG)cap, &n);
    hr = IPersistStreamInit_GetSizeMax(ps, &size);
    /* Win11 26100 (run3 q1440.browser.persist_hosted.stream.GetSizeMax.0): control returns 8224, document returns exact saved size */
    CHECK(hr == want && (hr != S_OK || size.QuadPart == (from == (IUnknown *)g_wb ? 8224ULL : (ULONGLONG)n)),
          "GetSizeMax %08lx, %lu of %lu bytes", (unsigned long)hr, (unsigned long)size.QuadPart, (unsigned long)n);
    IStream_Release(st);
    IPersistStreamInit_Release(ps);
    return (int)n;
}
/* %ls prints nothing for characters the C library's code page lacks */
static const char *hex(const WCHAR *s)
{
    static char b[256];
    int n = 0;
    if (!s) return "(null)";
    b[0] = 0;
    for (; *s && n < 240; s++) n += snprintf(b + n, sizeof b - n, "%04X ", *s);
    return b;
}
static BOOL same(DWORD (*a)[PW], DWORD (*b)[PW]) { return !memcmp(a, b, sizeof g_px); }
static int scroll_pos(SCROLLINFO *si)
{
    memset(si, 0, sizeof *si);
    si->cbSize = sizeof *si; si->fMask = SIF_ALL;
    GetScrollInfo(g_ctl, SB_VERT, si);
    return si->nPos;
}
static BOOL navigate(const WCHAR *url)
{
    BSTR b = SysAllocString(url);
    HRESULT hr = IWebBrowser2_Navigate(g_wb, b, NULL, NULL, NULL, NULL);
    SysFreeString(b);
    pump(100);
    return hr == S_OK;
}

/* U+4F7F U+7528 U+534F U+8BAE U+3002, the user agreement's own words, in the charsets of Chinese pages */
#define ZH_UTF8 "\xE4\xBD\xBF\xE7\x94\xA8\xE5\x8D\x8F\xE8\xAE\xAE\xE3\x80\x82"
#define ZH_GBK  "\xCA\xB9\xD3\xC3\xD0\xAD\xD2\xE9\xA1\xA3"
#define ZH_WIDE L"\x4F7F\x7528\x534F\x8BAE\x3002"

/* the first (step 1) or last (step -1) row with text, left of a scroll bar */
static int ink_row(DWORD (*px)[PW], int step)
{
    for (int y = step > 0 ? 0 : PH - 1; y >= 0 && y < PH; y += step)
        for (int x = 0; x < PW / 2; x++) if ((px[y][x] & 0xFFFFFF) != 0xFFFFFF) return y;
    return -1;
}
/* a DC with a picture of the control's size, and the picture */
static HDC picture_dc(void)
{
    BITMAPINFO bi;
    void *bits = NULL;
    static HDC dc;
    if (dc) return dc;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = PW; bi.bmiHeader.biHeight = -PH; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    dc = CreateCompatibleDC(NULL);
    SelectObject(dc, CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0));
    return dc;
}
static DWORD (*picture(void))[PW]
{
    DIBSECTION ds;
    GdiFlush();
    GetObjectW(GetCurrentObject(picture_dc(), OBJ_BITMAP), sizeof ds, &ds);
    return ds.dsBm.bmBits;
}
static HRESULT draw_to(IUnknown *from, HDC dc, LONG left, LONG top, LONG right, LONG bottom)
{
    IViewObject *vo = NULL;
    RECTL rc = { left, top, right, bottom };
    HRESULT hr;
    IUnknown_QueryInterface(from, &IID_IViewObject, (void **)&vo);
    if (!vo) return E_NOINTERFACE;
    hr = IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0);
    IViewObject_Release(vo);
    return hr;
}
/* IViewObject::Draw into the picture, black before */
static HRESULT draw_page(IUnknown *from, LONG right, LONG bottom)
{
    memset(picture(), 0, sizeof g_px);
    return draw_to(from, picture_dc(), 0, 0, right, bottom);
}
/* bounds whose y points up give the same picture, in the program's units */
static void draw_view_up(IUnknown *from, const char *what)
{
    static DWORD down[PH][PW];
    HDC dc = picture_dc();
    int n, all;
    CHECK(draw_page(from, PW, PH) == S_OK, "Draw, %s", what);
    memcpy(down, picture(), sizeof down);
    all = ink(down, 0, PH);
    CHECK(all > 0 && all < PW * PH / 4, "Draw, %s: %d", what, all);

    SaveDC(dc);
    SetMapMode(dc, MM_ANISOTROPIC); SetWindowExtEx(dc, 1, 1, NULL); SetViewportExtEx(dc, 1, -1, NULL);
    CHECK(draw_page(from, PW, -PH) == S_OK && same(picture(), down), "Draw, %s, y points up: %d and %d", what, ink(picture(), 0, PH), all);
    RestoreDC(dc, -1);

    SaveDC(dc);
    SetMapMode(dc, MM_LOMETRIC);   /* 2000 x 1200 are 756 x 454 pixels: the whole picture */
    CHECK(draw_page(from, 2000, -1200) == S_OK, "Draw, %s, MM_LOMETRIC", what);
    n = ink(picture(), 0, PH);
    CHECK(n > all / 2 && n < all * 2, "Draw, %s, MM_LOMETRIC: %d and %d", what, n, all);
    CHECK(abs(ink_row(picture(), 1) - ink_row(down, 1)) <= 4 && abs(ink_row(picture(), -1) - ink_row(down, -1)) <= 12, "Draw, %s, MM_LOMETRIC, lines from %d to %d, not %d to %d",
          what, ink_row(picture(), 1), ink_row(picture(), -1), ink_row(down, 1), ink_row(down, -1));
    RestoreDC(dc, -1);

    /* a Windows metafile (its text is ANSI: other glyphs) plays back the same picture whichever way its y points */
    for (int sign = 1; sign >= -1; sign -= 2) {
        HDC mdc = CreateMetaFileW(NULL);
        HMETAFILE mf;
        SetMapMode(mdc, MM_ANISOTROPIC); SetWindowOrgEx(mdc, 0, 0, NULL); SetWindowExtEx(mdc, PW, PH * sign, NULL);
        CHECK(draw_to(from, mdc, 0, 0, PW, PH * sign) == S_OK, "Draw, %s, metafile", what);
        mf = CloseMetaFile(mdc);
        memset(picture(), 0, sizeof g_px);
        SaveDC(dc);
        SetMapMode(dc, MM_ANISOTROPIC); SetViewportExtEx(dc, PW, PH, NULL);
        PlayMetaFile(dc, mf);
        RestoreDC(dc, -1);
        DeleteMetaFile(mf);
        n = ink(picture(), 0, PH);
        if (sign > 0) { CHECK(n > 0 && n < PW * PH / 4, "Draw, %s, metafile: %d", what, n); memcpy(down, picture(), sizeof down); }
        else CHECK(same(picture(), down), "Draw, %s, metafile, y points up: %d and %d", what, n, ink(down, 0, PH));
    }

    /* the largest bounds: the page's text is far off, its white is not */
    memset(picture(), 0, sizeof g_px);
    CHECK(draw_to(from, dc, LONG_MIN, LONG_MIN, LONG_MAX, LONG_MAX) == S_OK && ink(picture(), 0, PH) == 0, "Draw, %s, huge bounds: %d", what, ink(picture(), 0, PH));
}
/* IViewObject::Draw gives the picture in g_ref, and an error where it draws nothing */
static void draw_view(IUnknown *from, const char *what)
{
    IViewObject *vo = NULL;
    BITMAPINFO bi;
    void *bits = NULL;
    RECTL rc = { 0, 0, PW, PH };
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp;
    HGDIOBJ old;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = PW; bi.bmiHeader.biHeight = -PH; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    old = SelectObject(dc, bmp);
    IUnknown_QueryInterface(from, &IID_IViewObject, (void **)&vo);
    CHECK(vo && IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == S_OK, "Draw, %s", what);
    GdiFlush();
    CHECK(ink(bits, 0, PH) == ink(g_ref, 0, PH), "Draw, %s, shows the page: %d and %d", what, ink(bits, 0, PH), ink(g_ref, 0, PH));
    if (vo) {
        if (!strcmp(what, "control")) {
            /* Win11 26100 (run3 q1440.browser.draw.control_blank.*) */
            CHECK(IViewObject_Draw(vo, DVASPECT_ICON, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == S_OK, "Draw, %s, icon", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, NULL, &rc, NULL, NULL, 0) == S_OK, "Draw, %s, without a DC", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, NULL, NULL, NULL, 0) == S_OK, "Draw, %s, without bounds", what);
        } else if (!strcmp(what, "the control's document")) {
            /* Win11 26100 (run3 q1440.browser.draw.document.*) */
            CHECK(IViewObject_Draw(vo, DVASPECT_THUMBNAIL, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == DV_E_DVASPECT, "Draw, %s, thumbnail", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_ICON, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == E_FAIL, "Draw, %s, icon", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, NULL, &rc, NULL, NULL, 0) == (HRESULT)0x80070006u, "Draw, %s, without a DC", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, NULL, NULL, NULL, 0) == S_OK, "Draw, %s, without bounds", what);
        } else {
            CHECK(IViewObject_Draw(vo, DVASPECT_ICON, -1, NULL, NULL, NULL, dc, &rc, NULL, NULL, 0) == DV_E_DVASPECT, "Draw, %s, another aspect", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, NULL, &rc, NULL, NULL, 0) == E_INVALIDARG, "Draw, %s, without a DC", what);
            CHECK(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, dc, NULL, NULL, NULL, 0) == E_INVALIDARG, "Draw, %s, without bounds", what);
        }
        HDC gone = CreateCompatibleDC(NULL);
        DeleteDC(gone);
        CHECK(FAILED(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, gone, &rc, NULL, NULL, 0)), "Draw, %s, a deleted DC", what);
        CHECK(FAILED(IViewObject_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, (HDC)bmp, &rc, NULL, NULL, 0)), "Draw, %s, a bitmap for a DC", what);
    }
    draw_view_up(from, what);
    SelectObject(dc, old); DeleteObject(bmp); DeleteDC(dc);
    if (vo) IViewObject_Release(vo);
}

static IHTMLDocument2 *new_document(void)
{
    static const GUID clsid = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
    IHTMLDocument2 *d = NULL;
    CHECK(CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&d) == S_OK && d, "HTMLDocument");
    return d;
}
static void test_text(void)
{
    static const WCHAR kZhPage[] = L"<p>" ZH_WIDE L"ABC</p>";
    WCHAR *big = malloc(600000 * sizeof *big);
    int top;

    /* the text goes to the top, under the page's margin */
    show(L"<h1>Agreement</h1><p>Please read this.</p>", g_px);
    dump("write", g_px);
    CHECK(ink(g_px, 0, 150) > 100 && ink(g_px, 0, 4) == 0 && ink(g_px, 200, PH) == 0, "text at the top only: %d, %d, %d", ink(g_px, 0, 150), ink(g_px, 0, 4), ink(g_px, 200, PH));

    /* a closed page is replaced, an open one goes on */
    show(L"<p>one<br>two</p>", g_ref);
    CHECK(!same(g_ref, g_px), "a new page replaces the old one");
    doc_write(L"<p>one", FALSE); doc_write(L"<br>tw", FALSE); show(L"o</p>", g_px);
    CHECK(same(g_ref, g_px), "a page written in parts is the same page");
    doc_write(L"<p>one", TRUE); show(L"<br>two</p>", g_px);
    CHECK(same(g_ref, g_px), "writeln's line end is only white space");
    show(L"<div>one</div>\n <div>two</div>", g_px);
    CHECK(same(g_ref, g_px), "blocks are lines of their own");
    show(L"<p>one</p><p>two</p>", g_px);
    CHECK(!same(g_ref, g_px), "paragraphs have space between them");
    show(L"<p>one two</p>", g_ref); show(L"<p>  one\r\n\t two  </p>", g_px);
    CHECK(same(g_ref, g_px), "white space collapses");
    show(L"<p><b>one two</b></p>", g_px);
    CHECK(!same(g_ref, g_px), "bold");
    show(L"<p>one <a href='http://x/'>two</a><!-- three --></p>", g_px);
    CHECK(same(g_ref, g_px), "a link shows its text, a comment nothing");

    {   /* document.open starts a new page */
        BSTR type = SysAllocString(L"text/html");
        IDispatch *win = NULL;
        VARIANT none;
        VariantInit(&none);
        show(L"<p>one<br>two</p>", g_ref);
        CHECK(IHTMLDocument2_open(g_doc, type, none, none, none, &win) == S_OK && win, "document.open");
        if (win) IDispatch_Release(win);
        SysFreeString(type);
        grab(g_ctl, g_px);
        CHECK(ink(g_px, 0, PH) == 0, "an opened page is empty: %d", ink(g_px, 0, PH));
        doc_write(L"<p>one", FALSE); show(L"<br>two</p>", g_px);
        CHECK(same(g_ref, g_px), "and takes what is written");
    }

    {   /* a string over the size limit is cut there, not left out */
        const int n = (1 << 21) + 100;
        WCHAR *w = malloc((n + 1) * sizeof *w);
        for (int i = 0; i < n; i++) w[i] = L' ';
        w[n] = 0;
        memcpy(w, L"<p>one</p>", 10 * sizeof *w);
        show(L"<p>one</p>", g_ref);
        show(L"<p>old</p>", g_px);
        show(w, g_px);
        CHECK(ink(g_px, 0, PH) > 0 && same(g_ref, g_px), "a page of %d characters: %d and %d", n, ink(g_px, 0, PH), ink(g_ref, 0, PH));
        free(w);
    }

    show(L"<title>t</title><style>p { color: red }</style><script>document.write('x')</script><!-- c --><p></p>", g_px);
    CHECK(ink(g_px, 0, PH) == 0, "nothing to read: %d", ink(g_px, 0, PH));

    show(L"<p>&#x4F7F;&#29992;\x201C&amp;\x201D\x2014</p>", g_ref); show(L"<p>\x4F7F\x7528&ldquo;&amp;&rdquo;&mdash;</p>", g_px);
    CHECK(ink(g_px, 0, 60) > 0 && same(g_ref, g_px), "entities");

    show(L"<ul><li>one</li><li>two</li></ul>", g_ref); show(L"<ol><li>one</li><li>two</li></ol>", g_px);
    dump("list", g_px);
    CHECK(ink(g_ref, 0, 100) > 0 && !same(g_ref, g_px), "numbers and bullets");

    /* long lines wrap, with spaces and without (Chinese) */
    for (int zh = 0; zh < 2; zh++) {
        wcscpy(big, L"<p>");
        for (int i = 0; i < 60; i++) wcscat(big, zh ? L"\x4F7F\x7528\x534F\x8BAE" : L"agreement ");
        show(big, g_px);
        dump(zh ? "wrap_zh" : "wrap", g_px);
        int right = 0;
        for (int y = 0; y < PH; y++) for (int x = PW - 4; x < PW; x++) right += (g_px[y][x] & 0xFFFFFF) != 0xFFFFFF;
        CHECK(ink(g_px, 45, 100) > 0 && right == 0, "wrapped text %d: %d below the first lines, %d at the edge", zh, ink(g_px, 45, 100), right);
    }

    /* the same text, whatever the way it comes in and its charset */
    show(kZhPage, g_ref);
    dump("zh", g_ref);
    CHECK(ink(g_ref, 0, 60) > 0, "Chinese text");
#define SAME_PAGE(from, page, what) do { \
        show(L"", g_px); \
        CHECK(load((IUnknown *)(from), page, (int)sizeof(page) - 1) == S_OK, "Load, " what); \
        grab(g_ctl, g_px); \
        CHECK(same(g_ref, g_px), what " shows the same text"); } while (0)
    static const char kUtf8[] = "<html><head><meta charset=\"utf-8\"></head><body><p>" ZH_UTF8 "ABC</p></body></html>";
    static const char kGbk[] = "<html><head><meta http-equiv='Content-Type' content='text/html; charset=gbk'></head><body><p>" ZH_GBK "ABC</p></body></html>";
    static const char kGb2312[] = "<html><head><META charset=GB2312></head><body><p>" ZH_GBK "ABC</p></body></html>";
    static const char kBom[] = "\xEF\xBB\xBF<p>" ZH_UTF8 "ABC</p>";
    static const char kPlain8[] = "<p>" ZH_UTF8 "ABC</p>";
    SAME_PAGE(g_doc, kUtf8, "UTF-8");
    SAME_PAGE(g_doc, kGbk, "GBK");
    SAME_PAGE(g_doc, kGb2312, "GB2312");
    SAME_PAGE(g_doc, kBom, "UTF-8 with a byte order mark");
    SAME_PAGE(g_doc, kPlain8, "undeclared UTF-8");
    show(L"", g_px);
    CHECK(load((IUnknown *)g_doc, kZhPage, sizeof kZhPage - 2) == S_OK, "Load, UTF-16");
    grab(g_ctl, g_px);
    CHECK(same(g_ref, g_px), "UTF-16 shows the same text");
    SAME_PAGE(g_wb, kGbk, "GBK through the control");
    {   /* a container's saved properties are not a page; Win11 26100 (run3 q1440.browser.persist_hosted): no IPersistMemory */
        static const char props[] = "\x4C\0\0\0\x21\x4E\0\0ABCDEFGH";
        IPersistMemory *pm = NULL;
        CHECK(load((IUnknown *)g_wb, props, sizeof props) == S_OK, "Load, properties");
        grab(g_ctl, g_px);
        CHECK(same(g_ref, g_px), "saved properties leave the page alone");
        CHECK(IWebBrowser2_QueryInterface(g_wb, &IID_IPersistMemory, (void **)&pm) == E_NOINTERFACE && !pm,
              "WebBrowser does not expose IPersistMemory (Win11 26100)");
    }

    {   /* Save gives the page back (WinForms' WebBrowser.DocumentText reads it so), InitNew clears it */
        static const char ascii[] = "<h1>Agreement</h1><p>Please read this.</p>";
        IPersistStreamInit *ps = NULL;
        char saved[512];
        int n;
        load((IUnknown *)g_doc, ascii, sizeof ascii - 1);
        n = save((IUnknown *)g_doc, saved, sizeof saved, S_OK);
        CHECK(n == sizeof ascii - 1 && !memcmp(saved, ascii, n), "an ASCII page is saved as it was loaded: %d bytes", n);
        load((IUnknown *)g_doc, kGbk, sizeof kGbk - 1);
        n = save((IUnknown *)g_doc, saved, sizeof saved, S_OK);
        show(L"", g_px);
        CHECK(n > 0 && load((IUnknown *)g_doc, saved, n) == S_OK, "Load, saved page of %d bytes", n);
        grab(g_ctl, g_px);
        CHECK(same(g_ref, g_px), "a saved GBK page shows the same text");
        IHTMLDocument2_QueryInterface(g_doc, &IID_IPersistStreamInit, (void **)&ps);
        CHECK(ps && IPersistStreamInit_InitNew(ps) == S_OK, "InitNew");
        if (ps) IPersistStreamInit_Release(ps);
        grab(g_ctl, g_px);
        CHECK(ink(g_px, 0, PH) == 0, "InitNew clears the page: %d", ink(g_px, 0, PH));
        /* Win11 26100 (run3 q1440.browser.persist_hosted.stream.Save.0): 214 bytes */
        CHECK(save((IUnknown *)g_wb, saved, sizeof saved, S_OK) == 214, "the control's own properties save 214 bytes");
        load((IUnknown *)g_doc, kGbk, sizeof kGbk - 1);
    }

    {   /* the document object on its own (CLSID_HTMLDocument) reads the page's charset too */
        static const GUID clsid = { 0x25336920, 0x03f9, 0x11cf, { 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13 } };
        static const char page[] = "<html><head><meta charset=gbk><title>" ZH_GBK "</title></head><body></body></html>";
        IHTMLDocument2 *d = NULL;
        BSTR t = NULL;
        CHECK(CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&d) == S_OK && d, "HTMLDocument");
        if (d) {
            CHECK(load((IUnknown *)d, page, sizeof page - 1) == S_OK, "Load, HTMLDocument");
            IHTMLDocument2_get_title(d, &t);
            CHECK(t && !wcscmp(t, ZH_WIDE), "its title: %s", hex(t));
            SysFreeString(t);
            /* what it saves, it can load */
            char saved[512];
            int n = save((IUnknown *)d, saved, sizeof saved, S_OK);
            CHECK(load((IUnknown *)d, saved, n) == S_OK, "Load, saved HTMLDocument");
            t = NULL;
            IHTMLDocument2_get_title(d, &t);
            CHECK(t && !wcscmp(t, ZH_WIDE), "its title after Save and Load: %s", hex(t));
            SysFreeString(t);
            IHTMLDocument2_Release(d);
        }
    }

    /* IViewObject::Draw of the control, of its document and of a document on its own */
    draw_view((IUnknown *)g_wb, "control");
    draw_view((IUnknown *)g_doc, "the control's document");
    {
        IHTMLDocument2 *d = new_document();
        if (d) {
            CHECK(load((IUnknown *)d, kUtf8, sizeof kUtf8 - 1) == S_OK, "Load, HTMLDocument");
            draw_view((IUnknown *)d, "HTMLDocument");
            IHTMLDocument2_Release(d);
        }
    }

    {   /* Win11 26100 (run3 q1440.browser.persist_hosted.storage.Save): S_OK */
        IPersistStorage *pst = NULL;
        IStorage *stg = NULL;
        CHECK(StgCreateDocfile(NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE | STGM_DELETEONRELEASE, 0, &stg) == S_OK && stg, "storage");
        IWebBrowser2_QueryInterface(g_wb, &IID_IPersistStorage, (void **)&pst);
        CHECK(pst != NULL, "IPersistStorage");
        if (pst && stg) {
            HRESULT hr;
            CHECK(IPersistStorage_InitNew(pst, stg) == S_OK, "IPersistStorage::InitNew");
            hr = OleSave(pst, stg, FALSE);
            CHECK(hr == S_OK, "OleSave %08lx", (unsigned long)hr);
            CHECK(IPersistStorage_Load(pst, stg) == S_OK, "IPersistStorage::Load");
        }
        if (pst) IPersistStorage_Release(pst);
        if (stg) IStorage_Release(stg);
    }

    /* a long agreement can be read to its end */
    SCROLLINFO si;
    WCHAR *p = big;
    CHECK(!(GetWindowLongW(g_ctl, GWL_STYLE) & WS_VSCROLL), "a short page has no scroll bar");
    for (int i = 0; i < 300; i++) p += swprintf(p, 64, L"<p>%d. ", i) , p = wcscpy(p, ZH_WIDE) + 5;
    wcscpy(p, L"<h1>The end</h1>");
    show(big, g_ref);
    dump("long", g_ref);
    CHECK(scroll_pos(&si) == 0 && si.nMax > PH * 5 && si.nPage == PH && (GetWindowLongW(g_ctl, GWL_STYLE) & WS_VSCROLL), "scroll range %d, page %u", si.nMax, si.nPage);
    SendMessageW(g_ctl, WM_MOUSEWHEEL, MAKEWPARAM(0, (WORD)-WHEEL_DELTA), 0);
    CHECK((top = scroll_pos(&si)) > 0 && top < PH / 2, "the wheel scrolls: %d", top);
    grab(g_ctl, g_px);
    CHECK(!same(g_ref, g_px), "the picture scrolls");
    SendMessageW(g_ctl, WM_MOUSEWHEEL, MAKEWPARAM(0, WHEEL_DELTA), 0);
    grab(g_ctl, g_px);
    CHECK(scroll_pos(&si) == 0 && same(g_ref, g_px), "and back");
    SendMessageW(g_ctl, WM_VSCROLL, SB_PAGEDOWN, 0);
    CHECK(scroll_pos(&si) > PH / 2, "the scroll bar's page: %d", scroll_pos(&si));
    SendMessageW(g_ctl, WM_VSCROLL, SB_LINEUP, 0);
    SendMessageW(g_ctl, WM_KEYDOWN, VK_END, 0);
    CHECK(scroll_pos(&si) == si.nMax + 1 - (int)si.nPage, "End: %d of %d", scroll_pos(&si), si.nMax);
    grab(g_ctl, g_px);
    dump("end", g_px);
    CHECK(ink(g_px, PH - 80, PH) > 0, "the last lines are there");
    SendMessageW(g_ctl, WM_KEYDOWN, VK_HOME, 0);
    SendMessageW(g_ctl, WM_KEYDOWN, VK_NEXT, 0);
    CHECK(scroll_pos(&si) > PH / 2, "Page Down");
    /* another size while scrolled to the end: still at the end, and nothing past it */
    SendMessageW(g_ctl, WM_KEYDOWN, VK_END, 0);
    grab(g_ctl, g_ref);
    SetWindowPos(g_ctl, NULL, 0, 0, 300, 700, SWP_NOMOVE | SWP_NOZORDER);
    grab(g_ctl, g_px);
    CHECK(scroll_pos(&si) == si.nMax + 1 - (int)si.nPage && si.nPage == 700, "after growing: %d of %d, page %u", scroll_pos(&si), si.nMax, si.nPage);
    CHECK(ink(g_px, 0, PH) > 100, "the text is there after growing");
    SetWindowPos(g_ctl, NULL, 0, 0, PW, PH, SWP_NOMOVE | SWP_NOZORDER);
    SendMessageW(g_ctl, WM_KEYDOWN, VK_END, 0);
    grab(g_ctl, g_px);
    CHECK(scroll_pos(&si) == si.nMax + 1 - PH && si.nPage == PH && same(g_ref, g_px), "End in the old size shows the old picture: %d of %d, page %u", scroll_pos(&si), si.nMax, si.nPage);

    /* in a dialog the arrow keys are the page's; a click takes the focus for them */
    CHECK((SendMessageW(g_ctl, WM_GETDLGCODE, 0, 0) & (DLGC_WANTARROWS | DLGC_WANTCHARS)) == (DLGC_WANTARROWS | DLGC_WANTCHARS), "WM_GETDLGCODE");
    SetFocus(g_host);
    CHECK(GetFocus() == g_host, "the host has the focus");
    SendMessageW(g_ctl, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 10));
    CHECK(GetFocus() == g_ctl, "a click takes the focus");

    /* Draw starts where the control is scrolled to, also in units that are not pixels */
    p = big;
    for (int i = 0; i < 80; i++) p = wcscpy(p, i == 12 ? L"<br>here" : L"<br>") + (i == 12 ? 8 : 4);
    wcscpy(p, L"end");
    show(big, g_px);
    top = ink_row(g_px, 1);
    for (int i = 0; i < 8; i++) SendMessageW(g_ctl, WM_VSCROLL, SB_LINEDOWN, 0);
    grab(g_ctl, g_px);
    CHECK(ink_row(g_px, 1) < top - 100, "scrolled from row %d to %d", top, ink_row(g_px, 1));
    CHECK(draw_page((IUnknown *)g_wb, PW, PH) == S_OK && ink_row(picture(), 1) == ink_row(g_px, 1), "Draw, scrolled: row %d, not %d", ink_row(picture(), 1), ink_row(g_px, 1));
    SetMapMode(picture_dc(), MM_LOMETRIC);
    CHECK(draw_page((IUnknown *)g_wb, 2000, -1200) == S_OK && abs(ink_row(picture(), 1) - ink_row(g_px, 1)) <= 8, "Draw, scrolled, MM_LOMETRIC: row %d, not %d", ink_row(picture(), 1), ink_row(g_px, 1));
    SetMapMode(picture_dc(), MM_TEXT);

    show(L"<p>short</p>", g_px);
    CHECK(scroll_pos(&si) == 0 && !(GetWindowLongW(g_ctl, GWL_STYLE) & WS_VSCROLL) && ink(g_px, 0, 60) > 0, "a new page starts at its top");
    free(big);
}

/* pages made to break a parser or a layout: no crash, no overflow of the stack, no quadratic work */
static void test_hostile(void)
{
    static const struct { const WCHAR *what, *unit; int count; const WCHAR *tail; } k[] = {
        { L"nesting", L"<div>", 100000, L"deep" }, { L"lists", L"<ul><li>", 50000, L"deep" }, { L"bold", L"<b>", 100000, L"deep" },
        { L"quotes", L"<blockquote>", 40000, L"deep" }, { L"entities", L"&", 500000, L";" }, { L"open tags", L"<p", 200000, L"" },
        { L"one word", L"a", 1000000, L"" }, { L"Chinese", L"\x4F7F", 500000, L"" }, { L"closing marks", L"\x3002", 300000, L"" },
        { L"lines", L"<br>", 200000, L"end" }, { L"attributes", L" a='1'", 100000, L">x" }, { L"end tags", L"</p>", 200000, L"x" },
        { L"half pairs", L"\xD83D", 200000, L"\xDE00" }, { L"comment", L"<!--", 200000, L"" }, { L"script", L"<script>", 100000, L"" },
    };
    WCHAR *b = malloc(1100000 * sizeof *b), attr[16];
    for (int i = 0; i < (int)(sizeof k / sizeof *k); i++) {
        WCHAR *p = b;
        DWORD t = GetTickCount();
        if (!wcscmp(k[i].what, L"attributes")) p = wcscpy(p, L"<p") + 2;
        for (int j = 0; j < k[i].count && p - b < 1000000; j++) {
            const WCHAR *u = k[i].unit;
            if (u[0] == L' ') { swprintf(attr, 16, L" a%d", j); u = attr; }
            p = wcscpy(p, u) + wcslen(u);
        }
        wcscpy(p, k[i].tail);
        show(b, g_px);
        SendMessageW(g_ctl, WM_KEYDOWN, VK_END, 0);
        grab(g_ctl, g_px);
        t = GetTickCount() - t;
        if (g_dump) printf("%ls: %lu ms\n", k[i].what, (unsigned long)t);
        CHECK(t < 5000, "%ls took %lu ms", k[i].what, (unsigned long)t);
    }
    free(b);
}

/* one answer from a local web server: GBK, declared only in the header */
static SOCKET g_listen;
static const char *g_answer;
static HANDLE g_go;       /* not null: after the answer, more of the body comes only when this is set */
static DWORD g_waited;    /* what the wait for it returned */
static DWORD WINAPI serve(void *arg)
{
    char buf[4096];
    SOCKET c = accept(g_listen, NULL, NULL);
    (void)arg;
    if (c == INVALID_SOCKET) return 1;
    recv(c, buf, sizeof buf, 0);
    send(c, g_answer, (int)strlen(g_answer), 0);
    if (g_go) g_waited = WaitForSingleObject(g_go, 2000);
    shutdown(c, SD_SEND);
    while (recv(c, buf, sizeof buf, 0) > 0) {}
    closesocket(c);
    return 0;
}
static void web_page(const char *answer)
{
    struct sockaddr_in a;
    int n = sizeof a;
    WCHAR url[64];
    HANDLE th;
    g_answer = answer;
    g_listen = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(g_listen, (struct sockaddr *)&a, sizeof a) && !listen(g_listen, 1), "listen");
    getsockname(g_listen, (struct sockaddr *)&a, &n);
    th = CreateThread(NULL, 0, serve, NULL, 0, NULL);
    swprintf(url, 64, L"http://127.0.0.1:%d/a.html", ntohs(a.sin_port));
    CHECK(navigate(url), "Navigate %ls", url);
    if (g_go) SetEvent(g_go);
    closesocket(g_listen);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "the page was asked for");
    CloseHandle(th);
    grab(g_ctl, g_px);
}
static void test_navigation(void)
{
    WCHAR path[MAX_PATH], url[MAX_PATH + 8];
    char page[256];
    HANDLE f;
    DWORD n;
    WSADATA wd;

    show(L"<p>" ZH_WIDE L"ABC</p>", g_ref);
    CHECK(navigate(L"about:blank"), "about:blank");
    grab(g_ctl, g_px);
    CHECK(ink(g_px, 0, PH) == 0, "about:blank is empty");

    /* written before the program lets about:blank finish */
    {
        BSTR b = SysAllocString(L"about:blank");
        IWebBrowser2_Navigate(g_wb, b, NULL, NULL, NULL, NULL);
        SysFreeString(b);
        doc_write(L"<p>" ZH_WIDE L"ABC</p>", FALSE);
        IHTMLDocument2_close(g_doc);
        pump(50);
        grab(g_ctl, g_px);
        CHECK(same(g_ref, g_px), "about:blank does not wipe what was written meanwhile");
    }

    GetTempPathW(MAX_PATH, path);
    wcscat(path, L"agreement 1.html");
    f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    strcpy(page, "<meta charset=gb2312><p>" ZH_GBK "ABC</p>");
    WriteFile(f, page, (DWORD)strlen(page), &n, NULL);
    CloseHandle(f);
    navigate(L"about:blank");
    navigate(path);
    grab(g_ctl, g_px);
    CHECK(same(g_ref, g_px), "a file's page");
    swprintf(url, MAX_PATH + 8, L"file:///%ls", path);
    for (WCHAR *c = url; *c; c++) if (*c == L'\\') *c = L'/';
    navigate(L"about:blank");
    navigate(url);
    grab(g_ctl, g_px);
    CHECK(same(g_ref, g_px), "a file: address's page");
    DeleteFileW(path);

    /* a file that is no text */
    static const char kPng[] = "\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10\x08\x02\0\0\0 some readable text";
    wcscpy(wcsrchr(path, L'\\'), L"\\picture.png");
    f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, kPng, sizeof kPng - 1, &n, NULL);
    CloseHandle(f);
    navigate(path);
    grab(g_ctl, g_px);
    CHECK(ink(g_px, 0, PH) == 0, "a picture's file is not text: %d", ink(g_px, 0, PH));
    DeleteFileW(path);

    /* addresses that open no page leave the one that is shown */
    static const WCHAR *const kNoPage[] = { L"javascript:setLang('en')", L"JavaScript:void(0)", L"vbscript:x", L"mailto:a@example.com" };
    show(L"<p>" ZH_WIDE L"ABC</p>", g_ref);
    for (int i = 0; i < 4; i++) {
        navigate(kNoPage[i]);
        grab(g_ctl, g_px);
        CHECK(same(g_ref, g_px), "%ls keeps the page: %d and %d", kNoPage[i], ink(g_px, 0, PH), ink(g_ref, 0, PH));
    }

    WSAStartup(MAKEWORD(2, 2), &wd);
    web_page("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=GBK\r\nConnection: close\r\n\r\n<title>" ZH_GBK "</title><p>" ZH_GBK "ABC</p>");
    CHECK(same(g_ref, g_px), "a web page in the header's charset");
    {
        BSTR name = NULL;
        IWebBrowser2_get_LocationName(g_wb, &name);
        CHECK(name && !wcscmp(name, ZH_WIDE), "its title: %s", hex(name));
        SysFreeString(name);
    }
    show(L"<p>one<br>&lt;b&gt;</p>", g_ref);
    web_page("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\none\r\n<b>");
    CHECK(same(g_ref, g_px), "plain text keeps its lines and signs");
    web_page("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nConnection: close\r\n\r\n\x89PNG");
    CHECK(ink(g_px, 0, PH) == 0, "a picture is not text");
    /* a body that is not shown is not waited for */
    static const char *const kUnused[] = {
        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 1000\r\n\r\n\x89PNG",
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 1000\r\n\r\n<p>gone",
    };
    g_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 2; i++) {
        g_waited = ~0u;
        ResetEvent(g_go);
        web_page(kUnused[i]);
        CHECK(g_waited == WAIT_OBJECT_0, "%.12s: Navigate waited for an unused body", kUnused[i] + 9);
    }
    CloseHandle(g_go);
    g_go = NULL;
    WSACleanup();
}

/* ---- parts that run in a process of their own ---- */
/* one page through the control and through a document object; everything here may only not crash */
static void use_page(IHTMLDocument2 *d, const char *page, int n)
{
    WCHAR *w = calloc(n + 1, sizeof *w);
    IHTMLElement *body = NULL;
    BSTR text = NULL;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
    VARIANT *v;
    MultiByteToWideChar(CP_UTF8, 0, page, n, w, n);
    CHECK(load((IUnknown *)g_doc, page, n) == S_OK, "Load");
    RedrawWindow(g_ctl, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
    show(w, g_px);

    CHECK(load((IUnknown *)d, page, n) == S_OK, "Load, HTMLDocument");
    CHECK(draw_page((IUnknown *)d, PW, PH) == S_OK, "Draw, HTMLDocument");
    IHTMLDocument2_get_body(d, &body);
    if (body) {
        IHTMLElement_get_innerText(body, &text); SysFreeString(text); text = NULL;
        IHTMLElement_get_innerHTML(body, &text); IHTMLElement_put_innerHTML(body, text); SysFreeString(text); text = NULL;
        IHTMLElement_Release(body);
    }
    SafeArrayAccessData(sa, (void **)&v);
    V_VT(v) = VT_BSTR; V_BSTR(v) = SysAllocString(w);
    SafeArrayUnaccessData(sa);
    IHTMLDocument2_write(d, sa); IHTMLDocument2_close(d);
    CHECK(draw_page((IUnknown *)d, PW, PH) == S_OK, "Draw, written HTMLDocument");
    IHTMLDocument2_get_title(d, &text); SysFreeString(text);
    SafeArrayDestroy(sa);
    free(w);
}
static void part_framesets(void)
{
    static const char *const k[] = {
        "<html><head><title>t</title></head>\n<frameset cols=50%,*>\n<frame src=a.htm>\n</frameset>\n</html>\n",
        "<frameset><noframes><body><p>No frames here.</p></body></noframes></frameset>\n",
        "<frameset><head></head>text", "<frameset><head></head><p>x", "<frameset><head>", "<frameset>", "<frameset>\n", "<frameset></frameset> ",
        "<frameset><body>x</body> ", "<frameset><frameset></frameset></frameset>\n", "<head><frameset></head>\n<p>x\n", "<body><frameset>x</frameset>\n",
        "<frameset><html><head><body><head> \n", "<p>x<frameset></p>y\n", "<frameset><title>t</title><meta charset=gbk>\n",
    };
    IHTMLDocument2 *d = new_document();
    for (int i = 0; d && i < (int)(sizeof k / sizeof *k); i++) {
        use_page(d, k[i], (int)strlen(k[i]));
        if (i < 2) CHECK(ink(g_px, 0, PH) == 0, "a page of frames has no text of its own: %d", ink(g_px, 0, PH));
    }
    if (d) IHTMLDocument2_Release(d);
}
static void part_random(unsigned seed, int count)
{
    static const char *const k[] = {
        "<html>", "</html>", "<head>", "</head>", "<body>", "</body>", "<frameset cols=1,2>", "</frameset>", "<frame src=a>", "<noframes>", "</noframes>",
        "<table>", "</table>", "<tr>", "</tr>", "<td>", "</td>", "<th>", "<tbody>", "</tbody>", "<caption>", "<select>", "</select>", "<option>", "</option>",
        "<template>", "</template>", "<ul>", "<ol>", "<li>", "</ul>", "</ol>", "</li>", "<p>", "</p>", "<div", "<p ", "a='1' ", "<b>", "</b>", "<h1>", "</h1>",
        "<blockquote>", "</blockquote>", "<pre>", "</pre>", "<textarea>", "</textarea>", "<title>", "</title>", "<script>", "</script>", "<style>", "</style>",
        "<plaintext>", "<xmp>", "</xmp>", "<!--", "-->", "<!doctype html>", "<?x", "<!", "</", "<", ">", "'", "\"", "=", "/>", "<br>", "<hr>", "<meta charset=gbk>",
        "<meta http-equiv=x-ua-compatible content=ie=7>", "<iframe>", "<object>", "<form>", "<input>", "<a href=x>", "</a>", "&amp;", "&#x1F600;", "&#xD800;", "&", ";",
        " ", "\n", "\t", "text", ZH_UTF8, "\x80", "\xF0\x9F", "e\xCC\x81",
    };
    IHTMLDocument2 *d = NULL;
    char page[4096];
    for (int i = 0; i < count; i++) {
        int n = 0;
        if (i % 20 == 0) { if (d) IHTMLDocument2_Release(d); d = new_document(); if (!d) return; }
        for (int m = 1 + (seed >> 16) % 60; m > 0; m--) {
            const char *t;
            seed = seed * 1103515245u + 12345u;
            t = k[(seed >> 16) % (sizeof k / sizeof *k)];
            memcpy(page + n, t, strlen(t)); n += (int)strlen(t);
        }
        if (g_dump) { printf("%d: %.*s\n", i, n, page); fflush(stdout); }
        use_page(d, page, n);
    }
    if (d) IHTMLDocument2_Release(d);
}
/* 2 MiB of elements with 256 attributes each: the text needs none of them */
static void part_attributes(void)
{
    PROCESS_MEMORY_COUNTERS a = { sizeof a }, b = { sizeof b };
    WCHAR *w = malloc((1 << 21) * sizeof *w), *p = w;
    while (p - w < (1 << 20) - 4096) {
        p = wcscpy(p, L"<p") + 2;
        for (int i = 0; i < 256; i++) { *p++ = L' '; *p++ = (WCHAR)(0x4E00 + i); }   /* names, no values: the most in the least text */
        p = wcscpy(p, L">x") + 2;
    }
    doc_write(L"<p>x</p>", FALSE); grab(g_ctl, g_px);
    GetProcessMemoryInfo(GetCurrentProcess(), &a, sizeof a);
    doc_write(w, FALSE); show(w, g_px);
    GetProcessMemoryInfo(GetCurrentProcess(), &b, sizeof b);
    CHECK(ink(g_px, 0, PH) > 0, "its text");
    unsigned grown = (unsigned)((b.PeakWorkingSetSize - a.WorkingSetSize) >> 20);
    if (g_dump) printf("attributes: %u MiB\n", grown);
    CHECK(grown < 64, "the page's attributes took %u MiB", grown);
    free(w);
}
/* a document that grew past the size of any page, in many texts and in two: Draw needs no copy of it all */
static void part_grown(void)
{
    enum { ALL = 24 << 20 };
    WCHAR *w = malloc(ALL * sizeof *w);
    for (int i = 0; i < ALL; i++) w[i] = i % 8 ? L'x' : L' ';
    for (int parts = 24; parts; parts = parts == 24 ? 2 : 0) {
        PROCESS_MEMORY_COUNTERS a = { sizeof a }, b = { sizeof b };
        IHTMLDocument2 *d = new_document();
        IHTMLElement *body = NULL;
        BSTR where = SysAllocString(L"beforeEnd"), text = SysAllocStringLen(w, ALL / parts);
        if (!d) return;
        CHECK(load((IUnknown *)d, "<p>one</p>", 10) == S_OK, "Load, HTMLDocument");
        IHTMLDocument2_get_body(d, &body);
        CHECK(body != NULL, "body");
        for (int i = 0; body && i < parts; i++) CHECK(IHTMLElement_insertAdjacentText(body, where, text) == S_OK, "insertAdjacentText");
        SysFreeString(where); SysFreeString(text);
        picture();
        GetProcessMemoryInfo(GetCurrentProcess(), &a, sizeof a);
        DWORD t = GetTickCount();
        CHECK(draw_page((IUnknown *)d, PW, PH) == S_OK && ink(picture(), PH / 2, PH) > 0, "Draw of a big document");
        t = GetTickCount() - t;
        GetProcessMemoryInfo(GetCurrentProcess(), &b, sizeof b);
        unsigned grown = (unsigned)((b.PeakWorkingSetSize - a.WorkingSetSize) >> 20);
        if (g_dump) printf("grown, %d parts: %u MiB, %lu ms\n", parts, grown, (unsigned long)t);
        CHECK(grown < 64, "Draw of %d million characters in %d parts took %u MiB", ALL >> 20, parts, grown);
        if (body) IHTMLElement_Release(body);
        IHTMLDocument2_Release(d);
    }
    free(w);
}
static void run_part(const char *args)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = ~0u;
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        if (WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
        else TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(code == 0, "%s ended with %08lx", args, (unsigned long)code);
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

int main(int argc, char **argv)
{
    WNDCLASSW wc;
    IWebBrowser2 *wb = NULL;
    IOleObject *oo = NULL;
    IOleInPlaceObject *ipo = NULL;
    IDispatch *disp = NULL;
    HWND ctl = NULL;

    const char *part = argc > 1 && argv[1][0] == '-' ? argv[1] : NULL;
    if (argc > 1 && !part) g_dump = argv[1];
    if (part && argc > 2 && !strcmp(argv[argc - 1], "v")) g_dump = ".";   /* print the pages, the memory */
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

    g_wb = wb; g_ctl = ctl;
    CHECK(navigate(L"about:blank"), "Navigate");
    CHECK(IWebBrowser2_get_Document(wb, &disp) == S_OK && disp, "get_Document");
    if (disp) IDispatch_QueryInterface(disp, &IID_IHTMLDocument2, (void **)&g_doc);
    CHECK(g_doc != NULL, "IHTMLDocument2");
    if (g_doc && part) {
        if (!strcmp(part, "-framesets")) part_framesets();
        else if (!strcmp(part, "-attributes")) part_attributes();
        else if (!strcmp(part, "-grown")) part_grown();
        else if (!strcmp(part, "-random") && argc > 3) part_random((unsigned)atoi(argv[2]), atoi(argv[3]));
        else CHECK(0, "no such part: %s", part);
        IHTMLDocument2_Release(g_doc);
    } else if (g_doc) {
        run_part("-framesets");
        run_part("-attributes");
        run_part("-grown");
        run_part("-random 1 200");
        test_text();
        test_navigation();
        test_hostile();
        IHTMLDocument2_Release(g_doc);
    }
    if (disp) IDispatch_Release(disp);

    IOleInPlaceObject_Release(ipo);
    IOleObject_Close(oo, OLECLOSE_NOSAVE);
    IOleObject_SetClientSite(oo, NULL);
    IOleObject_Release(oo);
    CHECK(IWebBrowser2_Release(wb) == 0, "final ref");
    DestroyWindow(g_popup);
    OleUninitialize();
    if (g_fail) { fprintf(stderr, "%d failures\n", g_fail); return 1; }
    if (!part) puts("TEST_IEFRAME_PAINT_1440 OK");
    return 0;
}
