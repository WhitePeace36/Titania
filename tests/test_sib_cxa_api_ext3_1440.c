/*
 * Regression test for cached tt_builtin_lookup / gp_api wrappers across:
 *   - src/p2_web_script_classes.cpp (SC_API + split dynamic/ternary slots)
 *   - src/urlmon.cpp (UM_API)
 *   - src/p123_com_classes.cpp (P123_API)
 *   - src/comdlg.cpp (CDLG_API + split W/A ternary slots)
 *   - src/gdiplus_{draw,image,text,brush,region}.cpp (GP_API + split W/I ternary slots)
 *
 * Exercises each migrated lookup path across repeated calls, distinct split-slot
 * branches (proving zero slot aliasing), and multi-threaded concurrent first/cached hits.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commdlg.h>
#include <shlobj.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <math.h>

static volatile LONG g_fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); InterlockedIncrement(&g_fails); } } while (0)

#define DEF_GUID(n, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID n = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

DEF_GUID(CLSID_VBScript_,         0xB54F3741, 0x5B07, 0x11CF, 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8);
DEF_GUID(IID_IActiveScript_,      0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#ifdef _WIN64
DEF_GUID(IID_IActiveScriptParse_, 0xC7EF7658, 0xE1EE, 0x480E, 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17);
#else
DEF_GUID(IID_IActiveScriptParse_, 0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#endif
DEF_GUID(CLSID_Pathname_,         0x080D0D78, 0xF421, 0x11D0, 0xA3, 0x6E, 0x00, 0xC0, 0x4F, 0xB9, 0x50, 0xDC);
DEF_GUID(CLSID_DispenserManager_, 0xECABB0C0, 0x7F19, 0x11D2, 0x97, 0x8E, 0x00, 0x00, 0xF8, 0x75, 0x7E, 0x2A);

typedef struct IActiveScript_c IActiveScript_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_c *);
    ULONG   (WINAPI *Release)(IActiveScript_c *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_c *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_c *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_c *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_c *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_c *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_c *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_c *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_c *, LPCOLESTR, IDispatch **);
} IActiveScriptVtbl_c;
struct IActiveScript_c { const IActiveScriptVtbl_c *lpVtbl; };

typedef struct IActiveScriptParse_c IActiveScriptParse_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_c *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_c *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_c *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_c;
struct IActiveScriptParse_c { const IActiveScriptParseVtbl_c *lpVtbl; };

static double eval_vbs_num(IActiveScriptParse_c *asp, const WCHAR *expr)
{
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = asp->lpVtbl->ParseScriptText(asp, expr, NULL, NULL, NULL, 0, 0, 0x20 /* ISEXPRESSION */, &v, NULL);
    CHECK(hr == S_OK);
    VARIANT d;
    VariantInit(&d);
    double out = -999999.0;
    if (hr == S_OK && SUCCEEDED(VariantChangeType(&d, &v, 0, VT_R8))) out = d.dblVal;
    VariantClear(&d);
    VariantClear(&v);
    return out;
}

static void eval_vbs_str(IActiveScriptParse_c *asp, const WCHAR *expr, WCHAR *buf, size_t cap)
{
    buf[0] = 0;
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = asp->lpVtbl->ParseScriptText(asp, expr, NULL, NULL, NULL, 0, 0, 0x20, &v, NULL);
    CHECK(hr == S_OK);
    if (hr == S_OK && v.vt == VT_BSTR && v.bstrVal) {
        wcsncpy(buf, v.bstrVal, cap - 1);
        buf[cap - 1] = 0;
    }
    VariantClear(&v);
}

/* 1. p2_web_script_classes.cpp: verify split dynamic/ternary slots never alias */
static void test_script_cached_slots(void)
{
    IActiveScript_c *as = NULL;
    IActiveScriptParse_c *asp = NULL;
    CHECK(CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&as) == S_OK && as);
    if (!as) return;
    CHECK(as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp) == S_OK && asp);
    if (!asp) { as->lpVtbl->Release(as); return; }
    CHECK(asp->lpVtbl->InitNew(asp) == S_OK);

    /* Repeatedly exercise every split slot branch to ensure distinct cached slots */
    for (int iter = 0; iter < 3; iter++) {
        /* VarAdd vs VarSub */
        CHECK(fabs(eval_vbs_num(asp, L"10 + 3") - 13.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"10 - 3") - 7.0) < 1e-6);
        /* VarMul / VarDiv / VarMod / VarIdiv */
        CHECK(fabs(eval_vbs_num(asp, L"6 * 7") - 42.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"20 / 4") - 5.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"17 Mod 5") - 2.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"17 \\ 5") - 3.0) < 1e-6);
        /* VarImp / VarEqv / VarXor / VarOr / VarAnd / VarNot */
        CHECK(fabs(eval_vbs_num(asp, L"3 And 5") - 1.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"3 Or 5") - 7.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"3 Xor 5") - 6.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"3 Eqv 5") - (-7.0)) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"3 Imp 5") - (-3.0)) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"Not 0") - (-1.0)) < 1e-6);
        /* VarAbs / VarInt / VarFix (distinct results for -5.7) */
        CHECK(fabs(eval_vbs_num(asp, L"Abs(-5.7)") - 5.7) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"Int(-5.7)") - (-6.0)) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"Fix(-5.7)") - (-5.0)) < 1e-6);
        /* VarFormatNumber / VarFormatPercent / VarFormatCurrency */
        WCHAR s_num[64], s_pct[64], s_cur[64];
        eval_vbs_str(asp, L"FormatNumber(1.25, 2)", s_num, 64);
        eval_vbs_str(asp, L"FormatPercent(0.25, 0)", s_pct, 64);
        eval_vbs_str(asp, L"FormatCurrency(1.5, 2)", s_cur, 64);
        CHECK(wcsstr(s_num, L"1.25") != NULL);
        CHECK(wcsstr(s_pct, L"25") != NULL && wcschr(s_pct, L'%') != NULL);
        CHECK(wcsstr(s_cur, L"1.50") != NULL && wcscmp(s_cur, s_num) != 0);
        /* SafeArrayGetLBound vs SafeArrayGetUBound */
        CHECK(fabs(eval_vbs_num(asp, L"LBound(Array(10, 20, 30, 40))") - 0.0) < 1e-6);
        CHECK(fabs(eval_vbs_num(asp, L"UBound(Array(10, 20, 30, 40))") - 3.0) < 1e-6);
    }

    asp->lpVtbl->Release(asp);
    as->lpVtbl->Close(as);
    as->lpVtbl->Release(as);
}

/* 2. urlmon.cpp: repeated calls hitting cached UM_API slots */
static void test_urlmon_cached_slots(void)
{
    for (int iter = 0; iter < 3; iter++) {
        WCHAR combined[256];
        DWORD clen = 256;
        HRESULT hr = CoInternetCombineUrl(L"https://example.com/a/b/", L"../c.txt", 0, combined, clen, &clen, 0);
        CHECK(hr == S_OK && wcscmp(combined, L"https://example.com/a/c.txt") == 0);

        WCHAR host[128];
        DWORD hlen = 128;
        hr = CoInternetParseUrl(L"https://xn--bcher-kva.example/test", PARSE_DOMAIN, 0, host, hlen, &hlen, 0);
        CHECK(hr == S_OK && host[0] != 0);

        IMoniker *mk = NULL;
        hr = CreateURLMonikerEx(NULL, L"https://example.com/index.html", &mk, URL_MK_UNIFORM);
        CHECK(hr == S_OK && mk != NULL);
        if (mk) IMoniker_Release(mk);

        IUri *uri = NULL;
        hr = CreateUri(L"https://xn--bcher-kva.example/path?q=1", Uri_CREATE_CANONICALIZE, 0, &uri);
        CHECK(hr == S_OK && uri != NULL);
        if (uri) {
            BSTR h = NULL;
            CHECK(IUri_GetHost(uri, &h) == S_OK && h != NULL);
            if (h) SysFreeString(h);
            IUri_Release(uri);
        }

        hr = CoInternetSetFeatureEnabled(FEATURE_LOCALMACHINE_LOCKDOWN, SET_FEATURE_ON_PROCESS, TRUE);
        CHECK(SUCCEEDED(hr));
        CHECK(CoInternetIsFeatureEnabled(FEATURE_LOCALMACHINE_LOCKDOWN, GET_FEATURE_FROM_PROCESS) == S_OK);
    }
}

/* 3. p123_com_classes.cpp: repeated CoCreateInstance & methods hitting P123_API */
static void test_p123_cached_slots(void)
{
    for (int iter = 0; iter < 3; iter++) {
        IDispatch *pn = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_Pathname_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&pn);
        CHECK(hr == S_OK && pn != NULL);
        if (pn) {
            DISPID did = DISPID_UNKNOWN;
            LPOLESTR name = (LPOLESTR)L"Set";
            CHECK(IDispatch_GetIDsOfNames(pn, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &did) == S_OK);
            IDispatch_Release(pn);
        }

        IUnknown *dm = NULL;
        hr = CoCreateInstance(&CLSID_DispenserManager_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dm);
        CHECK(hr == S_OK && dm != NULL);
        if (dm) IUnknown_Release(dm);
    }
}

/* 4. comdlg.cpp: repeated calls + W/A headless OFN hook hitting split CDLG_API slots */
static UINT_PTR CALLBACK ofn_cancel_hook_w(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        PostMessageW(GetParent(hdlg), WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
        return 1;
    }
    return 0;
}

static UINT_PTR CALLBACK ofn_cancel_hook_a(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        PostMessageA(GetParent(hdlg), WM_COMMAND, MAKEWPARAM(IDCANCEL, BN_CLICKED), 0);
        return 1;
    }
    return 0;
}

static void test_comdlg_cached_slots(void)
{
    for (int iter = 0; iter < 3; iter++) {
        WCHAR title_w[64] = {0};
        CHECK(GetFileTitleW(L"C:\\Windows\\notepad.exe", title_w, 64) == 0);
        CHECK(wcscmp(title_w, L"notepad") == 0);

        char title_a[64] = {0};
        CHECK(GetFileTitleA("C:\\Windows\\notepad.exe", title_a, 64) == 0);
        CHECK(strcmp(title_a, "notepad") == 0);

        PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(L"C:\\Windows");
        CHECK(pidl != NULL);
        if (pidl) {
            WCHAR path[MAX_PATH] = {0};
            CHECK(SHGetPathFromIDListW(pidl, path));
            CHECK(_wcsicmp(path, L"C:\\Windows") == 0);
            ILFree(pidl);
        }

        /* Exercise both wide and ANSI OFN headless paths (split SendMessageW/A & CreateDialogIndirectParamW/A) */
        WCHAR fw[MAX_PATH] = {0};
        OPENFILENAMEW ofnw;
        memset(&ofnw, 0, sizeof(ofnw));
        ofnw.lStructSize = sizeof(ofnw);
        ofnw.lpstrFile = fw;
        ofnw.nMaxFile = MAX_PATH;
        ofnw.Flags = OFN_EXPLORER | OFN_ENABLEHOOK;
        ofnw.lpfnHook = ofn_cancel_hook_w;
        CHECK(!GetOpenFileNameW(&ofnw));
        CHECK(CommDlgExtendedError() == 0);

        char fa[MAX_PATH] = {0};
        OPENFILENAMEA ofna;
        memset(&ofna, 0, sizeof(ofna));
        ofna.lStructSize = sizeof(ofna);
        ofna.lpstrFile = fa;
        ofna.nMaxFile = MAX_PATH;
        ofna.Flags = OFN_EXPLORER | OFN_ENABLEHOOK;
        ofna.lpfnHook = ofn_cancel_hook_a;
        CHECK(!GetOpenFileNameA(&ofna));
        CHECK(CommDlgExtendedError() == 0);
    }
}

/* 5. gdiplus_*.cpp: exercise GP_API across draw, image, text, brush, region */
typedef struct { UINT32 ver; void *cb; BOOL sup_bg; BOOL sup_ext; } GpStartupIn;
typedef struct { float X, Y, Width, Height; } GpRectF_;
typedef struct { float X, Y; } GpPointF_;

static void test_gdiplus_cached_slots(void)
{
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    CHECK(gp != NULL);
    if (!gp) return;

#define GPFN(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(gp, #name); CHECK(p_##name != NULL)
    GPFN(int, GdiplusStartup, (ULONG_PTR *, const GpStartupIn *, void *));
    GPFN(void, GdiplusShutdown, (ULONG_PTR));
    GPFN(int, GdipCreateBitmapFromScan0, (INT, INT, INT, INT, BYTE *, void **));
    GPFN(int, GdipGetImageThumbnail, (void *, UINT, UINT, void **, void *, void *));
    GPFN(int, GdipDisposeImage, (void *));
    GPFN(int, GdipGetImageGraphicsContext, (void *, void **));
    GPFN(int, GdipDeleteGraphics, (void *));
    GPFN(int, GdipCreateCachedBitmap, (void *, void *, void **));
    GPFN(int, GdipDrawCachedBitmap, (void *, void *, INT, INT));
    GPFN(int, GdipDeleteCachedBitmap, (void *));
    GPFN(HPALETTE, GdipCreateHalftonePalette, (void));
    GPFN(int, GdipGetGenericFontFamilySansSerif, (void **));
    GPFN(int, GdipDeleteFontFamily, (void *));
    GPFN(int, GdipCreateFont, (void *, float, INT, INT, void **));
    GPFN(int, GdipDeleteFont, (void *));
    GPFN(int, GdipGetLogFontA, (void *, void *, LOGFONTA *));
    GPFN(int, GdipCreateSolidFill, (DWORD, void **));
    GPFN(int, GdipDeleteBrush, (void *));
    GPFN(int, GdipRotateWorldTransform, (void *, float, INT));
    GPFN(int, GdipResetWorldTransform, (void *));
    GPFN(int, GdipDrawString, (void *, const WCHAR *, INT, void *, const GpRectF_ *, void *, void *));
    GPFN(int, GdipDrawDriverString, (void *, const WORD *, INT, void *, void *, const GpPointF_ *, INT, void *));
    GPFN(int, GdipCreateFromHDC, (HDC, void **));
    GPFN(int, GdipGetNearestColor, (void *, DWORD *));
    GPFN(int, GdipCreateImageAttributes, (void **));
    GPFN(int, GdipDisposeImageAttributes, (void *));
    GPFN(int, GdipSetImageAttributesOutputChannelColorProfile, (void *, INT, BOOL, const WCHAR *));
    GPFN(int, GdipCreateRegion, (void **));
    GPFN(int, GdipDeleteRegion, (void *));
    GPFN(int, GdipGetRegionHRgn, (void *, void *, HRGN *));
#undef GPFN

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(p_GdiplusStartup(&tok, &in, NULL) == 0);

    for (int iter = 0; iter < 3; iter++) {
        void *bmp = NULL, *thumb = NULL, *g = NULL, *cb = NULL;
        CHECK(p_GdipCreateBitmapFromScan0(32, 32, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp);
        CHECK(p_GdipGetImageThumbnail(bmp, 16, 16, &thumb, NULL, NULL) == 0 && thumb);
        CHECK(p_GdipGetImageGraphicsContext(bmp, &g) == 0 && g);
        CHECK(p_GdipCreateCachedBitmap(thumb, g, &cb) == 0 && cb);
        CHECK(p_GdipDrawCachedBitmap(g, cb, 0, 0) == 0);
        CHECK(p_GdipDeleteCachedBitmap(cb) == 0);
        CHECK(p_GdipDisposeImage(thumb) == 0);

        HPALETTE hpal = p_GdipCreateHalftonePalette();
        CHECK(hpal != NULL);
        if (hpal) CHECK(DeleteObject(hpal));

        void *fam = NULL, *font = NULL, *brush = NULL;
        CHECK(p_GdipGetGenericFontFamilySansSerif(&fam) == 0 && fam);
        CHECK(p_GdipCreateFont(fam, 12.0f, 0, 2 /* UnitPixel */, &font) == 0 && font);
        CHECK(p_GdipCreateSolidFill(0xFF00FF00u, &brush) == 0 && brush);

        /* gdiplus_text.cpp: GdipGetLogFontA -> cached GdipGetLogFontW */
        LOGFONTA lfa;
        memset(&lfa, 0, sizeof(lfa));
        CHECK(p_GdipGetLogFontA(font, g, &lfa) == 0);
        CHECK(lfa.lfFaceName[0] != 0);

        /* gdiplus_draw.cpp: rotated DrawString -> cached GdipAddPathString */
        GpRectF_ rc = { 2.0f, 2.0f, 28.0f, 20.0f };
        CHECK(p_GdipRotateWorldTransform(g, 15.0f, 0) == 0);
        CHECK(p_GdipDrawString(g, L"Hi", 2, font, &rc, NULL, brush) == 0);
        /* Split GetTextExtentExPointW (flags=1) vs GetTextExtentExPointI (flags=0) under rotation & axis-aligned */
        WORD chars[2] = { L'A', L'B' };
        WORD glyphs[2] = { 1, 2 };
        GpPointF_ pts[2] = { { 2.0f, 16.0f }, { 14.0f, 16.0f } };
        CHECK(p_GdipDrawDriverString(g, chars, 2, font, brush, pts, 1 | 4, NULL) == 0);
        CHECK(p_GdipDrawDriverString(g, glyphs, 2, font, brush, pts, 0 | 4, NULL) == 0);
        CHECK(p_GdipResetWorldTransform(g) == 0);
        CHECK(p_GdipDrawDriverString(g, chars, 2, font, brush, pts, 1, NULL) == 0);
        CHECK(p_GdipDrawDriverString(g, glyphs, 2, font, brush, pts, 0, NULL) == 0);

        /* gdiplus_brush.cpp: GdipGetNearestColor on HDC + OutputChannelColorProfile */
        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(hdc != NULL);
        if (hdc) {
            void *gdc = NULL;
            CHECK(p_GdipCreateFromHDC(hdc, &gdc) == 0 && gdc);
            if (gdc) {
                DWORD argb = 0xFF112233u;
                CHECK(p_GdipGetNearestColor(gdc, &argb) == 0);
                CHECK(p_GdipDeleteGraphics(gdc) == 0);
            }
            DeleteDC(hdc);
        }
        void *ia = NULL;
        CHECK(p_GdipCreateImageAttributes(&ia) == 0 && ia);
        if (ia) {
            CHECK(p_GdipSetImageAttributesOutputChannelColorProfile(ia, 0, TRUE, L"C:\\no_such_icc_profile_1440.icc") == 7 /* Win32Error */);
            CHECK(p_GdipDisposeImageAttributes(ia) == 0);
        }

        /* gdiplus_region.cpp: GdipGetRegionHRgn valid + unwritable output error path */
        void *rgn = NULL;
        CHECK(p_GdipCreateRegion(&rgn) == 0 && rgn);
        if (rgn) {
            HRGN hrgn = NULL;
            CHECK(p_GdipGetRegionHRgn(rgn, g, &hrgn) == 0);
            if (hrgn) DeleteObject(hrgn);
            CHECK(p_GdipGetRegionHRgn(rgn, g, (HRGN *)(ULONG_PTR)0x1000) == 2 /* InvalidParameter */);
            CHECK(p_GdipDeleteRegion(rgn) == 0);
        }

        p_GdipDeleteBrush(brush);
        p_GdipDeleteFont(font);
        p_GdipDeleteFontFamily(fam);
        p_GdipDeleteGraphics(g);
        p_GdipDisposeImage(bmp);
    }

    p_GdiplusShutdown(tok);
    FreeLibrary(gp);
}

/* 6. Concurrent access across threads exercising lock-free cached builtin slots */
static DWORD WINAPI worker_thread(LPVOID param)
{
    (void)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 8; i++) {
        WCHAR t[64] = {0};
        CHECK(GetFileTitleW(L"C:\\Windows\\system32\\cmd.exe", t, 64) == 0 && wcscmp(t, L"cmd") == 0);
        WCHAR out[256];
        DWORD n = 256;
        CHECK(CoInternetCombineUrl(L"https://example.com/x/", L"y", 0, out, n, &n, 0) == S_OK);
    }
    CoUninitialize();
    return 0;
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));
    test_script_cached_slots();
    test_urlmon_cached_slots();
    test_p123_cached_slots();
    test_comdlg_cached_slots();
    test_gdiplus_cached_slots();

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, worker_thread, NULL, 0, NULL);
        CHECK(th[i] != NULL);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0);
            CloseHandle(th[i]);
        }
    }

    CoUninitialize();
    if (g_fails != 0) {
        printf("TEST_SIB_CXA_API_EXT3_1440 FAIL (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_EXT3_1440 OK\n");
    return 0;
}
