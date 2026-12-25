/* Wave 1041: Win11 26100 parity tails of Sweep Packs 75/76/79 (tools/win_probe/sweep7{5,6,9}_oracle.c):
 *   GDI (Rectangle brush inside a one-pixel pen, Polygon fill on the CreatePolygonRgn lattice, SetPixel through
 *   the ROP2), file moniker composed with an empty path, WinHttpCreateUrl (ICU_REJECT_USERPWD drops http(s) user
 *   info, port 0 by nScheme), partial HTTP dates ("06 Nov 1994" fills and fails), DWrite AnalyzeBidi with a
 *   BOTTOM_TO_TOP paragraph.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <winhttp.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ GDI */
#define W 16
static HDC g_dc; static uint32_t *g_px;
static void clear(uint32_t v) { for (int i = 0; i < W * W; i++) g_px[i] = v; }
static uint32_t px(int x, int y) { GdiFlush(); return g_px[y * W + x]; }

static void test_gdi(void)
{
    BITMAPINFO bi; memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = W; bi.bmiHeader.biHeight = -W;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    g_dc = CreateCompatibleDC(NULL);
    CHECK(bm && bits && g_dc, "DIB section");
    if (!bm || !bits || !g_dc) return;
    g_px = bits;
    HGDIOBJ old = SelectObject(g_dc, bm);

    /* Rectangle: each pixel painted once, the brush stays inside a one-pixel pen (visible under R2_XORPEN) */
    clear(0x112233);
    SetROP2(g_dc, R2_XORPEN);
    SelectObject(g_dc, GetStockObject(BLACK_PEN)); SelectObject(g_dc, GetStockObject(WHITE_BRUSH));
    CHECK(Rectangle(g_dc, 2, 2, 10, 10), "Rectangle");
    CHECK(px(2, 2) == 0x112233 && px(2, 5) == 0x112233 && px(9, 9) == 0x112233, "outline XOR black only: %08x %08x %08x",
          px(2, 2), px(2, 5), px(9, 9));
    CHECK(px(5, 5) == 0xEEDDCC && px(3, 3) == 0xEEDDCC && px(8, 8) == 0xEEDDCC, "inside XOR white: %08x %08x %08x",
          px(5, 5), px(3, 3), px(8, 8));
    clear(0x112233);
    SelectObject(g_dc, GetStockObject(NULL_PEN));
    CHECK(Rectangle(g_dc, 2, 2, 10, 10), "Rectangle null pen");
    CHECK(px(2, 2) == 0xEEDDCC && px(8, 8) == 0xEEDDCC && px(9, 9) == 0x112233, "null pen fill: %08x %08x %08x",
          px(2, 2), px(8, 8), px(9, 9));

    /* SetPixel goes through the ROP2 and returns the colour asked for */
    clear(0x112233);
    CHECK(SetPixel(g_dc, 4, 4, RGB(255, 0, 0)) == RGB(255, 0, 0) && px(4, 4) == 0xEE2233, "SetPixel XOR: %08x", px(4, 4));
    SetROP2(g_dc, R2_NOP);
    CHECK(SetPixel(g_dc, 5, 5, RGB(255, 0, 0)) == RGB(255, 0, 0) && px(5, 5) == 0x112233, "SetPixel NOP: %08x", px(5, 5));

    /* Polygon fill covers what CreatePolygonRgn covers (integer lattice), not pixel centres */
    clear(0);
    SetROP2(g_dc, R2_COPYPEN);
    SelectObject(g_dc, GetStockObject(WHITE_BRUSH));
    POINT tri[3] = { { 0, 0 }, { 8, 0 }, { 0, 8 } };
    CHECK(Polygon(g_dc, tri, 3), "Polygon");
    CHECK(px(7, 0) && px(0, 7) && px(3, 4) && !px(8, 0), "lattice fill: %08x %08x %08x %08x", px(7, 0), px(0, 7), px(3, 4), px(8, 0));
    HRGN rg = CreatePolygonRgn(tri, 3, ALTERNATE);
    int bad = 0;
    for (int y = 0; y < 10; y++)
        for (int x = 0; x < 10; x++) bad += !PtInRegion(rg, x, y) != !px(x, y);
    CHECK(rg && !bad, "Polygon fill == polygon region (%d pixels differ)", bad);
    DeleteObject(rg);
    CHECK(!Polygon(g_dc, NULL, 3) && !Polygon(g_dc, tri, 1), "Polygon misuse");

    SelectObject(g_dc, old);
    DeleteDC(g_dc); DeleteObject(bm);
}

/* ------------------------------------------------------------------ file moniker */
static void compose_empty(const WCHAR *left)
{
    IMoniker *a = NULL, *b = NULL, *c = NULL; IBindCtx *bc = NULL; WCHAR *dn = NULL;
    CHECK(CreateFileMoniker(left, &a) == S_OK && CreateFileMoniker(L"", &b) == S_OK, "file monikers");
    if (!a || !b) return;
    CHECK(IMoniker_ComposeWith(a, b, FALSE, &c) == S_OK && c, "compose %ls + empty", left);
    if (c && CreateBindCtx(0, &bc) == S_OK) {
        CHECK(IMoniker_GetDisplayName(c, bc, NULL, &dn) == S_OK && dn && !wcscmp(dn, left), "%ls + empty: %ls", left, dn ? dn : L"(null)");
        CoTaskMemFree(dn); IBindCtx_Release(bc);
    }
    if (c) IMoniker_Release(c);
    IMoniker_Release(b); IMoniker_Release(a);
}
static void test_moniker(void)
{
    compose_empty(L"..\\rel\\a.txt");
    compose_empty(L"C:\\dir");
    compose_empty(L"C:\\dir\\");
}

/* ------------------------------------------------------------------ WinHTTP / WinINet */
static void create_url(const WCHAR *sch, INTERNET_SCHEME ns, INTERNET_PORT port, const WCHAR *user, const WCHAR *pass,
                       DWORD fl, const WCHAR *want)
{
    URL_COMPONENTS u; memset(&u, 0, sizeof u);
    u.dwStructSize = sizeof u;
    u.lpszScheme = (WCHAR *)sch; u.nScheme = ns; u.lpszHostName = (WCHAR *)L"h"; u.nPort = port;
    u.lpszUserName = (WCHAR *)user; u.lpszPassword = (WCHAR *)pass; u.lpszUrlPath = (WCHAR *)L"/x";
    WCHAR b[256] = { 0 }; DWORD n = 256;
    CHECK(WinHttpCreateUrl(&u, fl, b, &n) && !wcscmp(b, want), "CreateUrl %ls, want %ls", b, want);
}
typedef BOOL (WINAPI *ittst_t)(const WCHAR *, SYSTEMTIME *, DWORD);
static int near_now(const SYSTEMTIME *o)
{
    SYSTEMTIME now; GetSystemTime(&now);
    int a = o->wHour * 3600 + o->wMinute * 60 + o->wSecond, b = now.wHour * 3600 + now.wMinute * 60 + now.wSecond;
    int d = a > b ? a - b : b - a;
    return d <= 2 || d >= 86400 - 2;
}
static int partial(const SYSTEMTIME *o)
{
    return o->wYear == 2000 && o->wMonth == 11 && o->wDayOfWeek == 6 && o->wDay == 1994 && o->wMilliseconds == 0 && near_now(o);
}
static void test_http(void)
{
    create_url(L"https", INTERNET_SCHEME_HTTPS, 443, L"u", L"p", ICU_REJECT_USERPWD, L"https://h/x");
    create_url(L"http", INTERNET_SCHEME_HTTP, 80, L"u", NULL, ICU_REJECT_USERPWD, L"http://h/x");
    create_url(L"https", INTERNET_SCHEME_HTTPS, 443, L"u", L"p", 0, L"https://u:p@h/x");
    create_url(L"ftp", INTERNET_SCHEME_FTP, 21, L"u", L"p", ICU_REJECT_USERPWD, L"ftp://u:p@h:21/x");   /* Win11 26100 (wave_1041:134) */
    create_url(L"http", INTERNET_SCHEME_HTTP, 0, NULL, NULL, 0, L"http://h:0/x");
    create_url(L"ftp", INTERNET_SCHEME_FTP, 0, NULL, NULL, 0, L"ftp://h/x");
    create_url(NULL, INTERNET_SCHEME_FTP, 0, NULL, NULL, 0, L"ftp://h/x");   /* Win11 26100 (sweep162 nScheme_3, wave_1041:137) */
    {
        URL_COMPONENTS u; memset(&u, 0, sizeof u);
        u.dwStructSize = sizeof u; u.lpszScheme = (WCHAR *)L"https"; u.nScheme = INTERNET_SCHEME_HTTPS;
        u.lpszHostName = (WCHAR *)L"h"; u.lpszPassword = (WCHAR *)L"p";
        WCHAR b[64]; DWORD n = 64;
        SetLastError(0);
        CHECK(!WinHttpCreateUrl(&u, ICU_REJECT_USERPWD, b, &n) && GetLastError() == ERROR_INVALID_PARAMETER, "password without user");
    }

    SYSTEMTIME o;
    memset(&o, 0xCC, sizeof o); SetLastError(0);
    CHECK(!WinHttpTimeToSystemTime(L"06 Nov 1994", &o) && GetLastError() == ERROR_INVALID_PARAMETER, "WinHttp partial date fails");
    CHECK(partial(&o), "WinHttp partial date fields %u-%u dow %u day %u %02u:%02u:%02u.%u", o.wYear, o.wMonth, o.wDayOfWeek,
          o.wDay, o.wHour, o.wMinute, o.wSecond, o.wMilliseconds);
    CHECK(WinHttpTimeToSystemTime(L"Sun, 06 Nov 1994 08:49:37 GMT", &o) && o.wYear == 1994 && o.wMonth == 11 && o.wDay == 6 &&
          o.wHour == 8 && o.wMinute == 49 && o.wSecond == 37 && o.wDayOfWeek == 0, "RFC 1123 date");
    CHECK(!WinHttpTimeToSystemTime(NULL, &o) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL string");
    ittst_t tt = (ittst_t)(void *)GetProcAddress(LoadLibraryA("wininet.dll"), "InternetTimeToSystemTimeW");
    CHECK(tt != NULL, "InternetTimeToSystemTimeW");
    if (tt) {
        memset(&o, 0xCC, sizeof o); SetLastError(0);
        CHECK(!tt(L"06 Nov 1994", &o, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "WinINet partial date fails");
        CHECK(partial(&o), "WinINet partial date fields %u-%u dow %u day %u", o.wYear, o.wMonth, o.wDayOfWeek, o.wDay);
    }
}

/* ------------------------------------------------------------------ DirectWrite bidi */
static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const WCHAR *src_text = L"abc"; static DWRITE_READING_DIRECTION src_dir;
static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE src_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE src_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (pos >= 3) { *t = NULL; *n = 0; } else { *t = src_text + pos; *n = 3 - pos; } return S_OK; }
static HRESULT STDMETHODCALLTYPE src_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (!pos || pos > 3) { *t = NULL; *n = 0; } else { *t = src_text; *n = pos; } return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dirf(IDWriteTextAnalysisSource *s) { (void)s; return src_dir; }
static HRESULT STDMETHODCALLTYPE src_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{ (void)s; *n = 3 - pos; *l = L"en-us"; return S_OK; }
static HRESULT STDMETHODCALLTYPE src_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **ns)
{ (void)s; *n = 3 - pos; *ns = NULL; return S_OK; }
static IDWriteTextAnalysisSourceVtbl src_vtbl = { src_qi, src_ref, src_ref, src_at, src_before, src_dirf, src_loc, src_num };
static IDWriteTextAnalysisSource source = { &src_vtbl };
static int nb; static UINT8 b_expl, b_res;
static HRESULT STDMETHODCALLTYPE snk_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE snk_ref(IDWriteTextAnalysisSink *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE snk_script(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_SCRIPT_ANALYSIS *a)
{ (void)s; (void)p; (void)l; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_breaks(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_LINE_BREAKPOINT *b)
{ (void)s; (void)p; (void)l; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_bidi(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r)
{ (void)s; (void)p; (void)l; nb++; b_expl = e; b_res = r; return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_subst(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, IDWriteNumberSubstitution *n)
{ (void)s; (void)p; (void)l; (void)n; return S_OK; }
static IDWriteTextAnalysisSinkVtbl snk_vtbl = { snk_qi, snk_ref, snk_ref, snk_script, snk_breaks, snk_bidi, snk_subst };
static IDWriteTextAnalysisSink sink = { &snk_vtbl };

static void bidi(IDWriteTextAnalyzer *a, int dir, UINT8 expl, UINT8 res)
{
    src_dir = (DWRITE_READING_DIRECTION)dir; nb = 0; b_expl = b_res = 0xFF;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, 3, &sink) == S_OK && nb == 1 && b_expl == expl && b_res == res,
          "bidi dir %d: %d runs, explicit %u resolved %u", dir, nb, b_expl, b_res);
}
static void test_dwrite(void)
{
    IDWriteFactory *f = NULL; IDWriteTextAnalyzer *a = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&f) == S_OK && f, "factory");
    if (!f) return;
    CHECK(IDWriteFactory_CreateTextAnalyzer(f, &a) == S_OK && a, "analyzer");
    if (a) {
        bidi(a, 0, 0, 0);   /* LEFT_TO_RIGHT */
        bidi(a, 1, 1, 2);   /* RIGHT_TO_LEFT */
        bidi(a, 2, 0, 0);   /* TOP_TO_BOTTOM */
        bidi(a, 3, 1, 2);   /* BOTTOM_TO_TOP: an RTL paragraph */
        IDWriteTextAnalyzer_Release(a);
    }
    IDWriteFactory_Release(f);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_gdi();
    test_moniker();
    test_http();
    test_dwrite();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1041 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1041 OK\n");
    return 0;
}
