/*
 * Regression test for Hunt-16 sibling wave (w1440-h16-sib-rodata):
 *  1. H16K-17: gdiplus_draw.cpp & gdiplus_text.cpp float-to-int UB clamping (NaN/Inf/huge).
 *  2. SIB-H16CB-19: netprofm.cpp NetListConnPoint::Advise SelfPin UAF + guest-staged IID.
 *  3. SIB-H16IO-19 & SIB-H16CB2-14: ole32_ole1.cpp host .rodata ole_name & post-AppCall raw writes.
 *  4. SIB-H16CB2-15: shlwapi_ext.cpp, shell32_folder.cpp, ieframe_webbrowser.cpp host .rodata/buffer args.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

static int g_fail = 0;

static void check(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail++;
    }
}

static int is_guest_heap(const void *p)
{
    if (!p) return 0;
    SIZE_T sz = HeapSize(GetProcessHeap(), 0, p);
    return sz != (SIZE_T)-1;
}

static int guid_eq(const GUID *a, const GUID *b)
{
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClassFactory = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersist = { 0x0000010c, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPersistStreamInit = { 0x7fd52380, 0x4e07, 0x101b, { 0xae,0x2d,0x08,0x00,0x2b,0x2e,0xc7,0x13 } };
static const GUID kIID_IPersistStorage = { 0x0000010a, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleObject = { 0x00000112, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleClientSite = { 0x00000118, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleInPlaceSite = { 0x00000119, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleInPlaceFrame = { 0x00000116, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDocHostUIHandler = { 0xbd3f23c0, 0xd43e, 0x11cf, { 0x89,0x3b,0x00,0xaa,0x00,0xbd,0xce,0x1a } };
static const GUID kIID_IWebBrowser2 = { 0xd30c1661, 0xcdaf, 0x11d0, { 0x8a,0x3e,0x00,0xc0,0x4f,0xc9,0xe2,0x6e } };
static const GUID kIID_IHTMLDocument2 = { 0x332c4425, 0x26cb, 0x11d0, { 0xb4,0x83,0x00,0xc0,0x4f,0xd9,0x01,0x19 } };
static const GUID kIID_IHTMLLocation = { 0x163bb1e0, 0x6e00, 0x11cf, { 0x83,0x7a,0x48,0xdc,0x04,0xc1,0x00,0x00 } };
static const GUID kCLSID_WebBrowser = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };

static const GUID kCLSID_NetworkListManager = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const GUID kIID_IConnectionPointContainer = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_INetworkListManagerEvents = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };

static const GUID kIID_IFileSystemBindData = { 0x01e18d10, 0x4d8b, 0x11d2, { 0x85,0x5d,0x00,0x60,0x08,0x05,0x93,0x67 } };
static const GUID kIID_IPersistFolder = { 0x000214EA, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IShellFolder = { 0x000214E6, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleCache = { 0x0000011e, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataObject = { 0x0000010e, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IViewObject = { 0x0000010d, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_TestOleEx = { 0x77161441, 0x1234, 0x4567, { 0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67 } };
static const GUID kCLSID_TestShellExt = { 0x77161440, 0x1234, 0x4567, { 0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67 } };

typedef HRESULT (WINAPI *pCoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pCoUninitialize)(void);
typedef HRESULT (WINAPI *pCoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pCoRegisterClassObject)(const GUID *, void *, DWORD, DWORD, DWORD *);
typedef HRESULT (WINAPI *pCoRevokeClassObject)(DWORD);
typedef void    (WINAPI *pCoTaskMemFree)(void *);
typedef BSTR    (WINAPI *pSysAllocString)(const WCHAR *);
typedef void    (WINAPI *pSysFreeString)(BSTR);

static pCoCreateInstance fnCoCreateInstance;
static pCoRegisterClassObject fnCoRegisterClassObject;
static pCoRevokeClassObject fnCoRevokeClassObject;
static pCoTaskMemFree fnCoTaskMemFree;
static pSysAllocString fnSysAllocString;
static pSysFreeString fnSysFreeString;

/* ================================================================== 1. H16K-17 GDI+ float-to-int */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { float X, Y, Width, Height; } RectF_;
typedef struct { float X, Y; } PointF_;
typedef struct { int First, Length; } CharacterRange_;

static void test_gdiplus_float_clamp(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    check(hgp != NULL, "load gdiplus.dll");
    if (!hgp) return;

    typedef int (WINAPI *pStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef int (WINAPI *pCreateBmp)(int, int, int, void **);
    typedef int (WINAPI *pGetImgGfx)(void *, void **);
    typedef int (WINAPI *pDelGfx)(void *);
    typedef int (WINAPI *pDisposeImg)(void *);
    typedef int (WINAPI *pGenFam)(void **);
    typedef int (WINAPI *pDelFam)(void *);
    typedef int (WINAPI *pCreateFont)(void *, float, int, int, void **);
    typedef int (WINAPI *pDelFont)(void *);
    typedef int (WINAPI *pCreateMat2)(float, float, float, float, float, float, void **);
    typedef int (WINAPI *pDelMat)(void *);
    typedef int (WINAPI *pSetWorld)(void *, void *);
    typedef int (WINAPI *pGetLogFontW)(void *, void *, LOGFONTW *);
    typedef int (WINAPI *pCreateBrush)(DWORD, void **);
    typedef int (WINAPI *pDelBrush)(void *);
    typedef int (WINAPI *pCreateStrFmt)(int, WORD, void **);
    typedef int (WINAPI *pDelStrFmt)(void *);
    typedef int (WINAPI *pSetRanges)(void *, int, const CharacterRange_ *);
    typedef int (WINAPI *pCreateRgn)(void **);
    typedef int (WINAPI *pDelRgn)(void *);
    typedef int (WINAPI *pDrawString)(void *, const WCHAR *, int, void *, const RectF_ *, void *, void *);
    typedef int (WINAPI *pMeasureString)(void *, const WCHAR *, int, void *, const RectF_ *, void *, RectF_ *, int *, int *);
    typedef int (WINAPI *pMeasureRanges)(void *, const WCHAR *, int, void *, const RectF_ *, void *, int, void **);
    typedef int (WINAPI *pMeasureDrv)(void *, const WORD *, int, void *, const PointF_ *, int, void *, RectF_ *);
    typedef int (WINAPI *pCreateLineBrush)(const PointF_ *, const PointF_ *, DWORD, DWORD, int, void **);
    typedef int (WINAPI *pFillRect)(void *, void *, float, float, float, float);

    pStartup fnStartup = (pStartup)GetProcAddress(hgp, "GdiplusStartup");
    pShutdown fnShutdown = (pShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    pCreateBmp fnCreateBmp = (pCreateBmp)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    pGetImgGfx fnGetImgGfx = (pGetImgGfx)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    pDelGfx fnDelGfx = (pDelGfx)GetProcAddress(hgp, "GdipDeleteGraphics");
    pDisposeImg fnDisposeImg = (pDisposeImg)GetProcAddress(hgp, "GdipDisposeImage");
    pGenFam fnGenFam = (pGenFam)GetProcAddress(hgp, "GdipGetGenericFontFamilySansSerif");
    pDelFam fnDelFam = (pDelFam)GetProcAddress(hgp, "GdipDeleteFontFamily");
    pCreateFont fnCreateFont = (pCreateFont)GetProcAddress(hgp, "GdipCreateFont");
    pDelFont fnDelFont = (pDelFont)GetProcAddress(hgp, "GdipDeleteFont");
    pCreateMat2 fnCreateMat2 = (pCreateMat2)GetProcAddress(hgp, "GdipCreateMatrix2");
    pDelMat fnDelMat = (pDelMat)GetProcAddress(hgp, "GdipDeleteMatrix");
    pSetWorld fnSetWorld = (pSetWorld)GetProcAddress(hgp, "GdipSetWorldTransform");
    pGetLogFontW fnGetLogFontW = (pGetLogFontW)GetProcAddress(hgp, "GdipGetLogFontW");
    pCreateBrush fnCreateBrush = (pCreateBrush)GetProcAddress(hgp, "GdipCreateSolidFill");
    pDelBrush fnDelBrush = (pDelBrush)GetProcAddress(hgp, "GdipDeleteBrush");
    pCreateStrFmt fnCreateStrFmt = (pCreateStrFmt)GetProcAddress(hgp, "GdipCreateStringFormat");
    pDelStrFmt fnDelStrFmt = (pDelStrFmt)GetProcAddress(hgp, "GdipDeleteStringFormat");
    pSetRanges fnSetRanges = (pSetRanges)GetProcAddress(hgp, "GdipSetStringFormatMeasurableCharacterRanges");
    pCreateRgn fnCreateRgn = (pCreateRgn)GetProcAddress(hgp, "GdipCreateRegion");
    pDelRgn fnDelRgn = (pDelRgn)GetProcAddress(hgp, "GdipDeleteRegion");
    pDrawString fnDrawString = (pDrawString)GetProcAddress(hgp, "GdipDrawString");
    pMeasureString fnMeasureString = (pMeasureString)GetProcAddress(hgp, "GdipMeasureString");
    pMeasureRanges fnMeasureRanges = (pMeasureRanges)GetProcAddress(hgp, "GdipMeasureCharacterRanges");
    pMeasureDrv fnMeasureDrv = (pMeasureDrv)GetProcAddress(hgp, "GdipMeasureDriverString");
    pCreateLineBrush fnCreateLineBrush = (pCreateLineBrush)GetProcAddress(hgp, "GdipCreateLineBrush");
    pFillRect fnFillRect = (pFillRect)GetProcAddress(hgp, "GdipFillRectangle");

    typedef int (WINAPI *pCreateBmpScan0)(int, int, int, int, void *, void **);
    pCreateBmpScan0 fnCreateBmp0 = (pCreateBmpScan0)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    (void)fnCreateBmp;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    check(fnStartup && fnStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *bmp = NULL, *gfx = NULL, *fam = NULL, *huge_font = NULL, *norm_font = NULL, *brush = NULL;
    check(fnCreateBmp0(32, 32, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0, "CreateBitmap");
    check(fnGetImgGfx(bmp, &gfx) == 0, "GetImageGraphicsContext");
    check(fnGenFam(&fam) == 0, "GetGenericFontFamilySansSerif");
    check(fnCreateFont(fam, 1e38f, 0, 2 /* UnitPixel */, &huge_font) == 0, "CreateFont 1e38f");
    check(fnCreateFont(fam, 12.0f, 0, 2 /* UnitPixel */, &norm_font) == 0, "CreateFont 12");
    check(fnCreateBrush(0xFF000000u, &brush) == 0, "CreateSolidFill");

    /* 1a. GdipGetLogFontW with huge +em (1e38f): must clamp to -2147483647 (never 0 or INT_MIN) */
    LOGFONTW lf;
    memset(&lf, 0x55, sizeof(lf));
    check(fnGetLogFontW(huge_font, gfx, &lf) == 0, "GdipGetLogFontW huge_font");
    check(lf.lfHeight == -2147483647L, "GdipGetLogFontW huge_font clamps lfHeight to -INT32_MAX");

    /* 1b. GdipGetLogFontW with huge negative scale matrix (-1e30f): em_signed -> -Inf -> +2147483647 */
    void *mneg = NULL;
    check(fnCreateMat2(1.0f, 0.0f, 0.0f, -1e30f, 0.0f, 0.0f, &mneg) == 0, "CreateMatrix2 neg huge");
    check(fnSetWorld(gfx, mneg) == 0, "SetWorldTransform neg huge");
    memset(&lf, 0x55, sizeof(lf));
    check(fnGetLogFontW(huge_font, gfx, &lf) == 0, "GdipGetLogFontW neg huge");
    check(lf.lfHeight == 2147483647L, "GdipGetLogFontW neg huge clamps lfHeight to +INT32_MAX");
    fnDelMat(mneg);

    /* 1c. GdipGetLogFontW with NaN matrices:
     *  - (1, 0, 0, NaN): bx=1 > 0, det=NaN -> em_signed=NaN -> lfHeight == 0
     *  - (NaN, NaN, 0, 1): atan2(NaN, NaN)=NaN -> lfEscapement == 0 && lfOrientation == 0 */
    volatile float zero = 0.0f;
    float nanv = zero / zero;
    void *mnan = NULL;
    if (fnCreateMat2(1.0f, 0.0f, 0.0f, nanv, 0.0f, 0.0f, &mnan) == 0 && mnan) {
        if (fnSetWorld(gfx, mnan) == 0) {
            memset(&lf, 0x55, sizeof(lf));
            check(fnGetLogFontW(norm_font, gfx, &lf) == 0, "GdipGetLogFontW NaN det matrix");
            check(lf.lfHeight == 0, "GdipGetLogFontW NaN em_signed lfHeight == 0");
        }
        fnDelMat(mnan);
    }
    mnan = NULL;
    if (fnCreateMat2(nanv, nanv, 0.0f, 1.0f, 0.0f, 0.0f, &mnan) == 0 && mnan) {
        if (fnSetWorld(gfx, mnan) == 0) {
            memset(&lf, 0x55, sizeof(lf));
            check(fnGetLogFontW(norm_font, gfx, &lf) == 0, "GdipGetLogFontW NaN angle matrix");
            check(lf.lfEscapement == 0 && lf.lfOrientation == 0, "GdipGetLogFontW NaN angle esc == 0");
        }
        fnDelMat(mnan);
    }

    /* 1d. GdipDrawString + GdipMeasureString with huge scale so em=+Inf, lw=+Inf -> lw - 2*pad = NaN in layout_text */
    void *mbig = NULL;
    check(fnCreateMat2(1e20f, 0.0f, 0.0f, 1e20f, 0.0f, 0.0f, &mbig) == 0, "CreateMatrix2 1e20");
    check(fnSetWorld(gfx, mbig) == 0, "SetWorldTransform 1e20");
    RectF_ rbig = { 0.0f, 0.0f, 1e30f, 1e30f };
    RectF_ bounds = { 0 };
    check(fnMeasureString(gfx, L"Hi", 2, huge_font, &rbig, NULL, &bounds, NULL, NULL) == 0, "GdipMeasureString Inf/NaN");
    check(fnDrawString(gfx, L"Hi", 2, huge_font, &rbig, NULL, brush) == 0, "GdipDrawString Inf/NaN");

    /* 1e. gdiplus_text.cpp FontDC with huge em (GdipMeasureCharacterRanges & GdipMeasureDriverString) */
    void *fmt = NULL, *rgn = NULL;
    check(fnCreateStrFmt(0, 0, &fmt) == 0 && fnCreateRgn(&rgn) == 0, "CreateStringFormat/Region");
    CharacterRange_ cr = { 0, 2 };
    check(fnSetRanges(fmt, 1, &cr) == 0, "SetMeasurableCharacterRanges");
    check(fnMeasureRanges(gfx, L"Hi", 2, huge_font, &rbig, fmt, 1, &rgn) == 0, "GdipMeasureCharacterRanges huge em");
    PointF_ pts[2] = { { 0.0f, 0.0f }, { 10.0f, 0.0f } };
    WORD drv_txt[2] = { 'H', 'i' };
    check(fnMeasureDrv(gfx, drv_txt, 2, huge_font, pts, 1 /* CmapLookup */, NULL, &bounds) == 0, "GdipMeasureDriverString huge em");

    /* 1f. TileFlip gradient brush under huge scale (gdiplus_draw.cpp:665) */
    void *lbr = NULL;
    PointF_ p1 = { 0.0f, 0.0f }, p2 = { 1e-30f, 0.0f };
    if (fnCreateLineBrush(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 1 /* WrapModeTileFlipX */, &lbr) == 0 && lbr) {
        void *mid = NULL;
        fnCreateMat2(1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, &mid);
        fnSetWorld(gfx, mid);
        check(fnFillRect(gfx, lbr, 0.0f, 0.0f, 8.0f, 8.0f) == 0, "GdipFillRectangle TileFlip extreme");
        fnDelMat(mid);
        fnDelBrush(lbr);
    }

    fnDelRgn(rgn);
    fnDelStrFmt(fmt);
    fnDelMat(mbig);
    fnDelBrush(brush);
    fnDelFont(huge_font);
    fnDelFont(norm_font);
    fnDelFam(fam);
    fnDelGfx(gfx);
    fnDisposeImg(bmp);
    fnShutdown(tok);
    FreeLibrary(hgp);
}

/* ================================================================== 2. SIB-H16CB-19 netprofm SelfPin */
typedef struct IUnkVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl;

typedef struct ICPC_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *EnumCP)(void *, void **);
    HRESULT (WINAPI *FindCP)(void *, const GUID *, void **);
} ICPC_Vtbl;

typedef struct ICP_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetConnIface)(void *, GUID *);
    HRESULT (WINAPI *GetCPC)(void *, void **);
    HRESULT (WINAPI *Advise)(void *, void *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
    HRESULT (WINAPI *EnumConnections)(void *, void **);
} ICP_Vtbl;

typedef struct { void *pUnk; DWORD dwCookie; } CONNECTDATA_;
typedef struct IEnumConn_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *Next)(void *, ULONG, CONNECTDATA_ *, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} IEnumConn_Vtbl;

typedef struct {
    IUnkVtbl *vtbl;
    LONG refs;
    void *cp_to_release;
    int qi_iid_guest;
    int qi_called;
} NlmReentSink;

static HRESULT WINAPI nlm_sink_qi(void *self_, const GUID *riid, void **out)
{
    NlmReentSink *s = (NlmReentSink *)self_;
    s->qi_called = 1;
    s->qi_iid_guest = is_guest_heap(riid);
    if (s->cp_to_release) {
        void *cp = s->cp_to_release;
        s->cp_to_release = NULL;
        /* Drop the caller's ONLY reference to NetListManager / Point mid-Advise! */
        (*(ICP_Vtbl **)cp)->base.Release(cp);
        /* Spray process heap to expose UAF on freed Manager/Point */
        void *spray[64];
        for (int i = 0; i < 64; i++) {
            spray[i] = HeapAlloc(GetProcessHeap(), 0, 256);
            if (spray[i]) memset(spray[i], 0xDD, 256);
        }
        for (int i = 0; i < 64; i++) if (spray[i]) HeapFree(GetProcessHeap(), 0, spray[i]);
    }
    if (guid_eq(riid, &kIID_IUnknown) || guid_eq(riid, &kIID_INetworkListManagerEvents)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nlm_sink_addref(void *self_) { return (ULONG)InterlockedIncrement(&((NlmReentSink *)self_)->refs); }
static ULONG WINAPI nlm_sink_release(void *self_) { return (ULONG)InterlockedDecrement(&((NlmReentSink *)self_)->refs); }
static IUnkVtbl g_nlm_sink_vtbl = { nlm_sink_qi, nlm_sink_addref, nlm_sink_release };

static void test_netprofm_selfpin(void)
{
    void *cpc = NULL, *cp = NULL;
    HRESULT hr = fnCoCreateInstance(&kCLSID_NetworkListManager, NULL, 1 /* CLSCTX_INPROC_SERVER */,
                                    &kIID_IConnectionPointContainer, &cpc);
    check(SUCCEEDED(hr) && cpc, "CoCreateInstance NetworkListManager");
    if (FAILED(hr) || !cpc) return;

    hr = (*(ICPC_Vtbl **)cpc)->FindCP(cpc, &kIID_INetworkListManagerEvents, &cp);
    (*(ICPC_Vtbl **)cpc)->base.Release(cpc);
    check(SUCCEEDED(hr) && cp, "FindConnectionPoint NLM events");
    if (FAILED(hr) || !cp) return;

    /* cp now holds the sole refcount (1) on Manager! */
    NlmReentSink sink = { &g_nlm_sink_vtbl, 1, cp, 0, 0 };
    DWORD cookie = 0;
    hr = (*(ICP_Vtbl **)cp)->Advise(cp, &sink, &cookie);
    check(SUCCEEDED(hr) && cookie != 0, "netprofm Advise survives re-entrant Release");
    check(sink.qi_called, "netprofm sink QI called");
    check(sink.qi_iid_guest, "netprofm Advise passes guest-heap IID to sink->QI");

    /* Verify via a fresh NLM instance that kind_ was NOT corrupted and our cookie is registered & unadviseable */
    void *cpc2 = NULL, *cp2 = NULL;
    hr = fnCoCreateInstance(&kCLSID_NetworkListManager, NULL, 1, &kIID_IConnectionPointContainer, &cpc2);
    check(SUCCEEDED(hr) && cpc2, "CoCreateInstance NLM #2");
    if (SUCCEEDED(hr) && cpc2) {
        hr = (*(ICPC_Vtbl **)cpc2)->FindCP(cpc2, &kIID_INetworkListManagerEvents, &cp2);
        (*(ICPC_Vtbl **)cpc2)->base.Release(cpc2);
        if (SUCCEEDED(hr) && cp2) {
            void *en = NULL;
            int found = 0;
            if (SUCCEEDED((*(ICP_Vtbl **)cp2)->EnumConnections(cp2, &en)) && en) {
                CONNECTDATA_ cd[16];
                ULONG got = 0;
                if (SUCCEEDED((*(IEnumConn_Vtbl **)en)->Next(en, 16, cd, &got))) {
                    for (ULONG i = 0; i < got; i++) {
                        if (cd[i].dwCookie == cookie) found = 1;
                        if (cd[i].pUnk) (*(IUnkVtbl **)cd[i].pUnk)->Release(cd[i].pUnk);
                    }
                }
                (*(IUnkVtbl **)en)->Release(en);
            }
            check(found, "netprofm Advise preserved kind_ under re-entrant Release");
            check(SUCCEEDED((*(ICP_Vtbl **)cp2)->Unadvise(cp2, cookie)), "netprofm Unadvise cleans up");
            (*(ICP_Vtbl **)cp2)->base.Release(cp2);
        }
    }
    check(sink.refs == 1, "netprofm sink refcount balanced");
}

/* ================================================================== 3. ole32_ole1.cpp (SIB-H16IO-19 & SIB-H16CB2-14) */
typedef struct IStream_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, void *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} IStream_Vtbl;

typedef struct IStorage_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *CreateStream)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
    HRESULT (WINAPI *OpenStream)(void *, const WCHAR *, void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *CreateStorage)(void *, const WCHAR *, DWORD, DWORD, DWORD, void **);
    HRESULT (WINAPI *OpenStorage)(void *, const WCHAR *, void *, DWORD, void *, DWORD, void **);
    HRESULT (WINAPI *CopyTo)(void *, DWORD, const GUID *, void *, void *);
    HRESULT (WINAPI *MoveElementTo)(void *, const WCHAR *, void *, const WCHAR *, DWORD);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *EnumElements)(void *, DWORD, void *, DWORD, void **);
    HRESULT (WINAPI *DestroyElement)(void *, const WCHAR *);
    HRESULT (WINAPI *RenameElement)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetElementTimes)(void *, const WCHAR *, const void *, const void *, const void *);
    HRESULT (WINAPI *SetClass)(void *, const GUID *);
    HRESULT (WINAPI *SetStateBits)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Stat)(void *, void *, DWORD);
} IStorage_Vtbl;

typedef struct {
    IStream_Vtbl *vtbl;
    LONG refs;
    BYTE data[64];
    ULONG len;
    ULONG pos;
    int write_buf_guest;
    int write_called;
    void *unmap_on_write;
} MemStream;

static HRESULT WINAPI ms_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MemStream *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI ms_addref(void *s) { return (ULONG)InterlockedIncrement(&((MemStream *)s)->refs); }
static ULONG WINAPI ms_release(void *s) { return (ULONG)InterlockedDecrement(&((MemStream *)s)->refs); }
static HRESULT WINAPI ms_read(void *s_, void *pv, ULONG cb, ULONG *got)
{
    MemStream *s = (MemStream *)s_;
    ULONG avail = s->pos < s->len ? s->len - s->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) { memcpy(pv, s->data + s->pos, take); s->pos += take; }
    if (got) *got = take;
    return S_OK;
}
static HRESULT WINAPI ms_write(void *s_, const void *pv, ULONG cb, ULONG *put)
{
    MemStream *s = (MemStream *)s_;
    s->write_called++;
    if (cb > 0 && !is_guest_heap(pv)) s->write_buf_guest = 0;
    if (s->unmap_on_write) {
        DWORD oldp = 0;
        VirtualProtect(s->unmap_on_write, 4096, PAGE_NOACCESS, &oldp);
        s->unmap_on_write = NULL;
    }
    ULONG space = s->pos < sizeof(s->data) ? (ULONG)sizeof(s->data) - s->pos : 0;
    ULONG take = cb < space ? cb : space;
    if (take) {
        memcpy(s->data + s->pos, pv, take);
        s->pos += take;
        if (s->pos > s->len) s->len = s->pos;
    }
    if (put) *put = cb;
    return S_OK;
}
static HRESULT WINAPI ms_seek(void *s_, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *np)
{
    MemStream *s = (MemStream *)s_;
    int64_t base = org == 0 ? 0 : org == 1 ? (int64_t)s->pos : (int64_t)s->len;
    int64_t target = base + move.QuadPart;
    if (target < 0) target = 0;
    s->pos = (ULONG)target;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI ms_notimpl_u(void *s, ULARGE_INTEGER a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI ms_notimpl_cp(void *s, void *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ms_notimpl_d(void *s, DWORD a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI ms_notimpl_0(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_notimpl_lk(void *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_notimpl_st(void *s, void *a, DWORD b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_notimpl_cl(void *s, void **a) { (void)s;(void)a; return E_NOTIMPL; }

static IStream_Vtbl g_ms_vtbl = {
    { ms_qi, ms_addref, ms_release },
    ms_read, ms_write, ms_seek, ms_notimpl_u, ms_notimpl_cp, ms_notimpl_d,
    ms_notimpl_0, ms_notimpl_lk, ms_notimpl_lk, ms_notimpl_st, ms_notimpl_cl
};

typedef struct {
    IStorage_Vtbl *vtbl;
    LONG refs;
    MemStream *stm;
    int open_name_guest;
    int create_name_guest;
    int name_match;
    void *unmap_on_open;
    void *unmap_on_create;
    WCHAR expect_name[16];
} MockStorage;

static HRESULT WINAPI stg_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockStorage *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI stg_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockStorage *)s)->refs); }
static ULONG WINAPI stg_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStorage *)s)->refs); }
static HRESULT WINAPI stg_create_stream(void *s_, const WCHAR *name, DWORD m, DWORD r1, DWORD r2, void **out)
{
    (void)m; (void)r1; (void)r2;
    MockStorage *s = (MockStorage *)s_;
    s->create_name_guest = is_guest_heap(name);
    s->name_match = (name && wcscmp(name, s->expect_name) == 0);
    if (s->unmap_on_create) {
        DWORD oldp = 0;
        VirtualProtect(s->unmap_on_create, 4096, PAGE_NOACCESS, &oldp);
        s->unmap_on_create = NULL;
    }
    s->stm->pos = 0;
    s->stm->len = 0;
    InterlockedIncrement(&s->stm->refs);
    *out = s->stm;
    return S_OK;
}
static HRESULT WINAPI stg_open_stream(void *s_, const WCHAR *name, void *r1, DWORD m, DWORD r2, void **out)
{
    (void)r1; (void)m; (void)r2;
    MockStorage *s = (MockStorage *)s_;
    s->open_name_guest = is_guest_heap(name);
    s->name_match = (name && wcscmp(name, s->expect_name) == 0);
    if (s->unmap_on_open) {
        DWORD oldp = 0;
        VirtualProtect(s->unmap_on_open, 4096, PAGE_NOACCESS, &oldp);
        s->unmap_on_open = NULL;
    }
    s->stm->pos = 0;
    InterlockedIncrement(&s->stm->refs);
    *out = s->stm;
    return S_OK;
}
static HRESULT WINAPI stg_setclass(void *s, const GUID *g) { (void)s; (void)g; return S_OK; }
static IStorage_Vtbl g_stg_vtbl = {
    { stg_qi, stg_addref, stg_release },
    stg_create_stream, stg_open_stream, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, stg_setclass, NULL, NULL
};

/* Mock object + class factory for OleCreateEx R1 regression tests (guest-staged REFIID + unmapped out peek) */
typedef struct { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; } FORMATETC_t;
typedef struct MockOleExVtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *Slot3)(void *, void *, DWORD, DWORD *);
    void *s4;
    HRESULT (WINAPI *InitNew)(void *, void *);
    void *s6;
    HRESULT (WINAPI *SetAdvise)(void *, DWORD, DWORD, void *);
    void *s8;
    HRESULT (WINAPI *DAdvise)(void *, void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *DUnadvise)(void *, DWORD);
} MockOleExVtbl;
typedef struct {
    MockOleExVtbl *vtbl;
    LONG refs;
    int qi_cache_guest;
    int qi_data_guest;
    int qi_view_guest;
    void *unmap_on_unk_qi;
} MockOleExObj;
static MockOleExObj g_oleex_obj;

static HRESULT WINAPI oex_qi(void *s_, const GUID *iid, void **out)
{
    MockOleExObj *o = (MockOleExObj *)s_;
    if (guid_eq(iid, &kIID_IOleCache)) { o->qi_cache_guest = is_guest_heap(iid); InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    if (guid_eq(iid, &kIID_IDataObject)) { o->qi_data_guest = is_guest_heap(iid); InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    if (guid_eq(iid, &kIID_IViewObject)) { o->qi_view_guest = is_guest_heap(iid); InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    if (guid_eq(iid, &kIID_IPersistStorage)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    if (guid_eq(iid, &kIID_IUnknown)) {
        if (o->unmap_on_unk_qi && (void *)out == o->unmap_on_unk_qi) {
            DWORD oldp = 0;
            VirtualProtect(o->unmap_on_unk_qi, 4096, PAGE_NOACCESS, &oldp);
            o->unmap_on_unk_qi = NULL;
            return S_OK;
        }
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI oex_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockOleExObj *)s)->refs); }
static ULONG WINAPI oex_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockOleExObj *)s)->refs); }
static HRESULT WINAPI oex_cache(void *s, void *f, DWORD a, DWORD *c) { (void)s;(void)f;(void)a; if (c) *c = 1; return S_OK; }
static HRESULT WINAPI oex_initnew(void *s, void *stg) { (void)s;(void)stg; return S_OK; }
static HRESULT WINAPI oex_setadv(void *s, DWORD a, DWORD b, void *k) { (void)s;(void)a;(void)b;(void)k; return S_OK; }
static HRESULT WINAPI oex_dadv(void *s, void *f, DWORD a, void *k, DWORD *c) { (void)s;(void)f;(void)a;(void)k; if (c) *c = 2; return S_OK; }
static HRESULT WINAPI oex_dunadv(void *s, DWORD c) { (void)s;(void)c; return S_OK; }
static MockOleExVtbl g_oex_vtbl = {
    { oex_qi, oex_ar, oex_rl },
    oex_cache, NULL, oex_initnew, NULL, oex_setadv, NULL, oex_dadv, oex_dunadv
};

typedef struct OexCF_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
} OexCF_Vtbl;
typedef struct { OexCF_Vtbl *vtbl; LONG refs; } MockOexCF;
static HRESULT WINAPI ocf_qi(void *s, const GUID *iid, void **out)
{
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IClassFactory)) { InterlockedIncrement(&((MockOexCF *)s)->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ocf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockOexCF *)s)->refs); }
static ULONG WINAPI ocf_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockOexCF *)s)->refs); }
static HRESULT WINAPI ocf_create(void *s, void *outer, const GUID *iid, void **out) { (void)s;(void)outer; return oex_qi(&g_oleex_obj, iid, out); }
static HRESULT WINAPI ocf_lock(void *s, BOOL f) { (void)s;(void)f; return S_OK; }
static OexCF_Vtbl g_ocf_vtbl = { { ocf_qi, ocf_ar, ocf_rl }, ocf_create, ocf_lock };

/* Minimal IMoniker + IEnumMoniker for MonikerRelativePathTo unmap test */
typedef struct IEnumMk_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *Next)(void *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} IEnumMk_Vtbl;

typedef struct IMk_Vtbl {
    IUnkVtbl base;
    void *s3, *s4, *s5, *s6, *s7, *s8, *s9, *s10, *s11;
    HRESULT (WINAPI *Enum)(void *, BOOL, void **);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    void *s14, *s15, *s16, *s17, *s18, *s19, *s20, *s21;
    HRESULT (WINAPI *IsSystemMoniker)(void *, DWORD *);
} IMk_Vtbl;

typedef struct {
    IMk_Vtbl *vtbl;
    LONG refs;
    DWORD sys;
    void *enum_obj;
    void *unmap_on_isequal;
} MockMk;

typedef struct {
    IEnumMk_Vtbl *vtbl;
    LONG refs;
    MockMk *items[2];
    int pos;
} MockEnumMk;

static HRESULT WINAPI emk_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockEnumMk *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI emk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockEnumMk *)s)->refs); }
static ULONG WINAPI emk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockEnumMk *)s)->refs); }
static HRESULT WINAPI emk_next(void *s_, ULONG celt, void **rgelt, ULONG *got)
{
    MockEnumMk *e = (MockEnumMk *)s_;
    if (celt == 0 || e->pos >= 2) { if (got) *got = 0; return S_FALSE; }
    MockMk *m = e->items[e->pos++];
    InterlockedIncrement(&m->refs);
    rgelt[0] = m;
    if (got) *got = 1;
    return S_OK;
}
static IEnumMk_Vtbl g_emk_vtbl = { { emk_qi, emk_addref, emk_release }, emk_next, NULL, NULL, NULL };

static HRESULT WINAPI mk_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockMk *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI mk_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockMk *)s)->refs); }
static ULONG WINAPI mk_release(void *s) { return (ULONG)InterlockedDecrement(&((MockMk *)s)->refs); }
static HRESULT WINAPI mk_enum(void *s_, BOOL fwd, void **out)
{
    (void)fwd;
    MockMk *m = (MockMk *)s_;
    MockEnumMk *e = (MockEnumMk *)m->enum_obj;
    e->pos = 0;
    InterlockedIncrement(&e->refs);
    *out = e;
    return S_OK;
}
static HRESULT WINAPI mk_isequal(void *s_, void *other)
{
    (void)other;
    MockMk *m = (MockMk *)s_;
    if (m->unmap_on_isequal) {
        DWORD oldp = 0;
        VirtualProtect(m->unmap_on_isequal, 4096, PAGE_NOACCESS, &oldp);
        m->unmap_on_isequal = NULL;
    }
    return S_OK;
}
static HRESULT WINAPI mk_issys(void *s_, DWORD *sys) { *sys = ((MockMk *)s_)->sys; return S_OK; }
static IMk_Vtbl g_mk_vtbl = {
    { mk_qi, mk_addref, mk_release },
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    mk_enum, mk_isequal,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    mk_issys
};

static void test_ole32_ole1(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    check(hole != NULL, "load ole32.dll");
    if (!hole) return;

    typedef HRESULT (WINAPI *pGetDocBit)(void *);
    typedef HRESULT (WINAPI *pSetDocBit)(void *, BOOL);
    typedef HRESULT (WINAPI *pReadOleStg)(void *, DWORD *, DWORD *, DWORD *, void **, void **);
    typedef HRESULT (WINAPI *pWriteOleStg)(void *, void *, DWORD, void **);
    typedef HRESULT (WINAPI *pMkRel)(void *, void *, void **, BOOL);
    typedef HRESULT (WINAPI *pOleCreateEx)(const GUID *, const GUID *, DWORD, DWORD, ULONG, DWORD *, FORMATETC_t *, void *, DWORD *, void *, void *, void **);

    pGetDocBit fnGetDocBit = (pGetDocBit)GetProcAddress(hole, "GetDocumentBitStg");
    pSetDocBit fnSetDocBit = (pSetDocBit)GetProcAddress(hole, "SetDocumentBitStg");
    pReadOleStg fnReadOleStg = (pReadOleStg)GetProcAddress(hole, "ReadOleStg");
    pWriteOleStg fnWriteOleStg = (pWriteOleStg)GetProcAddress(hole, "WriteOleStg");
    pMkRel fnMkRel = (pMkRel)GetProcAddress(hole, "MonikerRelativePathTo");
    pOleCreateEx fnOleCreateEx = (pOleCreateEx)GetProcAddress(hole, "OleCreateEx");

    MemStream stm = { &g_ms_vtbl, 1, {0}, 0, 0, 1, 0, NULL };
    MockStorage stg = { &g_stg_vtbl, 1, &stm, 0, 0, 0, NULL, NULL, { 1, 'O', 'l', 'e', 0 } };

    /* 3a. SetDocumentBitStg + GetDocumentBitStg: ole_name must be guest-heap */
    check(fnSetDocBit(&stg, TRUE) == S_OK, "SetDocumentBitStg TRUE");
    check(stg.create_name_guest && stg.name_match, "SetDocumentBitStg passes guest-heap ole_name");
    stg.open_name_guest = 0; stg.name_match = 0;
    check(fnGetDocBit(&stg) == S_OK, "GetDocumentBitStg S_OK");
    check(stg.open_name_guest && stg.name_match, "GetDocumentBitStg passes guest-heap ole_name");

    /* 3b. ReadOleStg normal + guest-heap ole_name */
    stg.open_name_guest = 0; stg.name_match = 0;
    DWORD fl = 0, upd = 0, res = 0;
    void *out_stm = NULL;
    check(fnReadOleStg(&stg, &fl, &upd, &res, NULL, &out_stm) == S_OK, "ReadOleStg normal");
    check(stg.open_name_guest && stg.name_match, "ReadOleStg passes guest-heap ole_name");
    check((fl & 2) != 0 && out_stm == &stm, "ReadOleStg returns flags & stream");
    if (out_stm) (*(IUnkVtbl **)out_stm)->Release(out_stm);
    check(stm.refs == 1, "ReadOleStg normal refcount");

    /* 3c. WriteOleStg normal + guest-heap ole_name */
    stg.open_name_guest = 0; stg.create_name_guest = 0; stg.name_match = 0;
    out_stm = NULL;
    check(fnWriteOleStg(&stg, NULL, 7, &out_stm) == S_OK, "WriteOleStg normal");
    check(stg.open_name_guest && stg.create_name_guest && stg.name_match, "WriteOleStg passes guest-heap ole_name");
    if (out_stm) (*(IUnkVtbl **)out_stm)->Release(out_stm);
    check(stm.refs == 1, "WriteOleStg normal refcount");

    /* 3d. SIB-H16IO-19: ReadOleStg post-AppCall unmapped out-pointer returns E_POINTER & releases stream */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    check(page != NULL, "VirtualAlloc ReadOleStg out page");
    if (page) {
        stg.unmap_on_open = page;
        HRESULT hr = fnReadOleStg(&stg, (DWORD *)page, NULL, NULL, NULL, (void **)((char *)page + 16));
        check(hr == E_POINTER, "ReadOleStg returns E_POINTER on post-AppCall unmapped out");
        check(stm.refs == 1, "ReadOleStg releases stream on poke failure");
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* 3e. SIB-H16IO-19: WriteOleStg post-AppCall unmapped stm_out returns E_POINTER & releases stream */
    page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    check(page != NULL, "VirtualAlloc WriteOleStg out page");
    if (page) {
        stg.unmap_on_create = page;
        HRESULT hr = fnWriteOleStg(&stg, NULL, 0, (void **)page);
        check(hr == E_POINTER, "WriteOleStg returns E_POINTER on post-AppCall unmapped stm_out");
        check(stm.refs == 1, "WriteOleStg releases stream on poke failure");
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* 3f. SIB-H16IO-19: MonikerRelativePathTo post-AppCall unmapped out returns E_POINTER & releases rest */
    page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    check(page != NULL, "VirtualAlloc MonikerRelativePathTo out page");
    if (page) {
        MockMk m1 = { &g_mk_vtbl, 1, 0, NULL, NULL };
        MockMk m2 = { &g_mk_vtbl, 1, 0, NULL, NULL };
        MockEnumMk emk = { &g_emk_vtbl, 1, { &m1, &m2 }, 0 };
        MockMk dst = { &g_mk_vtbl, 1, 1 /* MKSYS_GENERICCOMPOSITE */, &emk, NULL };
        MockMk src = { &g_mk_vtbl, 1, 0, NULL, page };
        HRESULT hr = fnMkRel(&src, &dst, (void **)page, TRUE);
        check(hr == E_POINTER, "MonikerRelativePathTo returns E_POINTER on post-AppCall unmapped out");
        check(m2.refs == 1 && m1.refs == 1 && emk.refs == 1, "MonikerRelativePathTo releases rest on poke failure");
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* 3g. R1 review findings 1 & 2: OleCreateEx guest-heap REFIIDs (IOleCache/IDataObject/IViewObject) + E_POINTER when out is unmapped */
    if (fnOleCreateEx) {
        g_oleex_obj.vtbl = &g_oex_vtbl;
        g_oleex_obj.refs = 1;
        g_oleex_obj.qi_cache_guest = 0;
        g_oleex_obj.qi_data_guest = 0;
        g_oleex_obj.qi_view_guest = 0;
        g_oleex_obj.unmap_on_unk_qi = NULL;
        MockOexCF ocf = { &g_ocf_vtbl, 1 };
        DWORD reg = 0;
        if (SUCCEEDED(fnCoRegisterClassObject(&kCLSID_TestOleEx, &ocf, 1, 1, &reg))) {
            FORMATETC_t fe = { 1, NULL, 1, -1, 1 };
            DWORD advf = 0, conn = 0;
            void *created = NULL;
            /* OLERENDER_FORMAT without sink -> QI(IID_IOleCache) */
            HRESULT hr = fnOleCreateEx(&kCLSID_TestOleEx, &kIID_IUnknown, 0, 2 /* OLERENDER_FORMAT */, 1, &advf, &fe, NULL, NULL, NULL, &stg, &created);
            check(SUCCEEDED(hr) && created, "OleCreateEx OLERENDER_FORMAT (cache)");
            check(g_oleex_obj.qi_cache_guest, "OleCreateEx passes guest-heap IID_IOleCache to QI");
            if (created) (*(IUnkVtbl **)created)->Release(created);

            /* OLERENDER_FORMAT with sink -> QI(IID_IDataObject) */
            created = NULL;
            hr = fnOleCreateEx(&kCLSID_TestOleEx, &kIID_IUnknown, 0, 2 /* OLERENDER_FORMAT */, 1, &advf, &fe, &stm, &conn, NULL, &stg, &created);
            check(SUCCEEDED(hr) && created, "OleCreateEx OLERENDER_FORMAT (data)");
            check(g_oleex_obj.qi_data_guest, "OleCreateEx passes guest-heap IID_IDataObject to QI");
            if (created) (*(IUnkVtbl **)created)->Release(created);

            /* OLERENDER_DRAW with sink -> QI(IID_IViewObject) */
            created = NULL;
            hr = fnOleCreateEx(&kCLSID_TestOleEx, &kIID_IUnknown, 0, 1 /* OLERENDER_DRAW */, 0, NULL, NULL, &stm, NULL, NULL, &stg, &created);
            check(SUCCEEDED(hr) && created, "OleCreateEx OLERENDER_DRAW (view)");
            check(g_oleex_obj.qi_view_guest, "OleCreateEx passes guest-heap IID_IViewObject to QI");
            if (created) (*(IUnkVtbl **)created)->Release(created);

            /* Unmapped out before create_ex peeks *out -> must return E_POINTER (not S_OK) */
            page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            check(page != NULL, "VirtualAlloc OleCreateEx out page");
            if (page) {
                g_oleex_obj.unmap_on_unk_qi = page;
                hr = fnOleCreateEx(&kCLSID_TestOleEx, &kIID_IUnknown, 0, 2 /* OLERENDER_FORMAT */, 1, &advf, &fe, NULL, NULL, NULL, &stg, (void **)page);
                check(hr == E_POINTER, "OleCreateEx returns E_POINTER when out is unmapped post-base");
                VirtualFree(page, 0, MEM_RELEASE);
            }
            fnCoRevokeClassObject(reg);
        } else check(0, "CoRegisterClassObject TestOleEx");
    }
}

/* ================================================================== 4. shlwapi_ext.cpp (SIB-H16CB2-15) */
typedef struct IPersist_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
} IPersist_Vtbl;

typedef struct IBindCtx_Vtbl {
    IUnkVtbl base;
    void *s3, *s4, *s5, *s6, *s7, *s8, *s9;
    HRESULT (WINAPI *GetObjectParam)(void *, WCHAR *, void **);
} IBindCtx_Vtbl;

typedef struct {
    IPersist_Vtbl *vtbl;
    LONG refs;
    GUID clsid;
    int qi_iid_guest;
} MockPersist;

static HRESULT WINAPI mp_qi(void *s_, const GUID *iid, void **out)
{
    MockPersist *s = (MockPersist *)s_;
    s->qi_iid_guest = is_guest_heap(iid);
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IPersist)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockPersist *)s)->refs); }
static ULONG WINAPI mp_release(void *s) { return (ULONG)InterlockedDecrement(&((MockPersist *)s)->refs); }
static HRESULT WINAPI mp_getclsid(void *s, GUID *out) { *out = ((MockPersist *)s)->clsid; return S_OK; }
static IPersist_Vtbl g_mp_vtbl = { { mp_qi, mp_addref, mp_release }, mp_getclsid };

typedef struct {
    IBindCtx_Vtbl *vtbl;
    LONG refs;
    void *obj;
    WCHAR expect_key[32];
    int key_guest;
    int key_match;
} MockBindCtx;

static HRESULT WINAPI bc_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockBindCtx *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI bc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockBindCtx *)s)->refs); }
static ULONG WINAPI bc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockBindCtx *)s)->refs); }
static HRESULT WINAPI bc_getparam(void *s_, WCHAR *key, void **out)
{
    MockBindCtx *b = (MockBindCtx *)s_;
    b->key_guest = is_guest_heap(key);
    b->key_match = (key && wcscmp(key, b->expect_key) == 0);
    if (!b->obj) { *out = NULL; return E_FAIL; }
    (*(IUnkVtbl **)b->obj)->AddRef(b->obj);
    *out = b->obj;
    return S_OK;
}
static IBindCtx_Vtbl g_bc_vtbl = { { bc_qi, bc_addref, bc_release }, NULL, NULL, NULL, NULL, NULL, NULL, NULL, bc_getparam };

static void test_shlwapi_ext(void)
{
    HMODULE hsh = LoadLibraryA("shlwapi.dll");
    check(hsh != NULL, "load shlwapi.dll");
    if (!hsh) return;

    typedef BOOL (WINAPI *pSHSkipJunction)(void *, const GUID *);
    typedef HRESULT (WINAPI *pSHCreateStreamWrapper)(BYTE *, DWORD, DWORD, void **);
    pSHSkipJunction fnSkip = (pSHSkipJunction)GetProcAddress(hsh, "SHSkipJunction");
    pSHCreateStreamWrapper fnWrap = (pSHCreateStreamWrapper)GetProcAddress(hsh, "SHCreateStreamWrapper");

    MockPersist mp = { &g_mp_vtbl, 1, kCLSID_TestShellExt, 0 };
    MockBindCtx bc = { &g_bc_vtbl, 1, &mp, L"Skip Binding CLSID", 0, 0 };
    check(fnSkip && fnSkip(&bc, &kCLSID_TestShellExt) == TRUE, "SHSkipJunction returns TRUE");
    check(bc.key_guest && bc.key_match, "SHSkipJunction passes guest-heap key");
    check(mp.qi_iid_guest, "SHSkipJunction passes guest-heap IID_IPersist");
    check(mp.refs == 1, "SHSkipJunction balances refcount");

    /* WrapperStream::CopyTo (> 4096 bytes) must use guest-heap buffer, not host malloc */
    static BYTE payload[8192];
    memset(payload, 0x42, sizeof(payload));
    void *wrap_stm = NULL;
    if (fnWrap && SUCCEEDED(fnWrap(payload, sizeof(payload), 0, &wrap_stm)) && wrap_stm) {
        MemStream dst = { &g_ms_vtbl, 1, {0}, 0, 0, 1, 0, NULL };
        ULARGE_INTEGER cb, rd, wr;
        cb.QuadPart = sizeof(payload);
        rd.QuadPart = wr.QuadPart = 0;
        HRESULT hr = (*(IStream_Vtbl **)wrap_stm)->CopyTo(wrap_stm, &dst, cb, &rd, &wr);
        check(SUCCEEDED(hr) && dst.write_called > 0 && dst.write_buf_guest, "WrapperStream::CopyTo passes guest-heap buf");
        (*(IUnkVtbl **)wrap_stm)->Release(wrap_stm);
    }
}

/* ================================================================== 5. shell32_folder.cpp (SIB-H16CB2-15) */
typedef struct IFsBind_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *SetFindData)(void *, const WIN32_FIND_DATAW *);
    HRESULT (WINAPI *GetFindData)(void *, WIN32_FIND_DATAW *);
} IFsBind_Vtbl;

typedef struct {
    IFsBind_Vtbl *vtbl;
    LONG refs;
    int qi_iid_guest;
    int fd_guest;
} MockFsBind;

static HRESULT WINAPI fsb_qi(void *s_, const GUID *iid, void **out)
{
    MockFsBind *s = (MockFsBind *)s_;
    s->qi_iid_guest = is_guest_heap(iid);
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IFileSystemBindData)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsb_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockFsBind *)s)->refs); }
static ULONG WINAPI fsb_release(void *s) { return (ULONG)InterlockedDecrement(&((MockFsBind *)s)->refs); }
static HRESULT WINAPI fsb_set(void *s, const WIN32_FIND_DATAW *fd) { (void)s;(void)fd; return S_OK; }
static HRESULT WINAPI fsb_get(void *s_, WIN32_FIND_DATAW *fd)
{
    MockFsBind *s = (MockFsBind *)s_;
    s->fd_guest = is_guest_heap(fd);
    memset(fd, 0, sizeof(*fd));
    fd->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    return S_OK;
}
static IFsBind_Vtbl g_fsb_vtbl = { { fsb_qi, fsb_addref, fsb_release }, fsb_set, fsb_get };

typedef struct IShellFolder_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *ParseDisplayName)(void *, HWND, void *, WCHAR *, ULONG *, void **, ULONG *);
    HRESULT (WINAPI *EnumObjects)(void *, HWND, DWORD, void **);
    HRESULT (WINAPI *BindToObject)(void *, const void *, void *, const GUID *, void **);
    HRESULT (WINAPI *BindToStorage)(void *, const void *, void *, const GUID *, void **);
    HRESULT (WINAPI *CompareIDs)(void *, LPARAM, const void *, const void *);
    HRESULT (WINAPI *CreateViewObject)(void *, HWND, const GUID *, void **);
    HRESULT (WINAPI *GetAttributesOf)(void *, UINT, const void **, ULONG *);
    HRESULT (WINAPI *GetUIObjectOf)(void *, HWND, UINT, const void **, const GUID *, UINT *, void **);
    HRESULT (WINAPI *GetDisplayNameOf)(void *, const void *, DWORD, void *);
    HRESULT (WINAPI *SetNameOf)(void *, HWND, const void *, const WCHAR *, DWORD, void **);
} IShellFolder_Vtbl;

typedef struct IPersistFolder_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *Initialize)(void *, const void *);
} IPersistFolder_Vtbl;

typedef struct MockExtFolder {
    IPersistFolder_Vtbl *pf_vtbl;
    IShellFolder_Vtbl *sf_vtbl;
    LONG refs;
    int init_pidl_guest;
    int pf_qi_iid_guest;
    int bind_pidl_guest;
    int bind_iid_guest;
} MockExtFolder;

static MockExtFolder g_ext_folder;

static HRESULT WINAPI ext_pf_qi(void *s_, const GUID *iid, void **out)
{
    MockExtFolder *f = (MockExtFolder *)s_;
    if (guid_eq(iid, &kIID_IShellFolder)) {
        f->pf_qi_iid_guest = is_guest_heap(iid);
        InterlockedIncrement(&f->refs);
        *out = &f->sf_vtbl;
        return S_OK;
    }
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IPersistFolder)) {
        InterlockedIncrement(&f->refs);
        *out = f;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ext_pf_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockExtFolder *)s)->refs); }
static ULONG WINAPI ext_pf_release(void *s) { return (ULONG)InterlockedDecrement(&((MockExtFolder *)s)->refs); }
static HRESULT WINAPI ext_pf_getclsid(void *s, GUID *g) { (void)s; *g = kCLSID_TestShellExt; return S_OK; }
static HRESULT WINAPI ext_pf_init(void *s_, const void *pidl)
{
    MockExtFolder *f = (MockExtFolder *)s_;
    f->init_pidl_guest = is_guest_heap(pidl);
    return S_OK;
}
static IPersistFolder_Vtbl g_ext_pf_vtbl = { { ext_pf_qi, ext_pf_addref, ext_pf_release }, ext_pf_getclsid, ext_pf_init };

static HRESULT WINAPI ext_sf_qi(void *s_, const GUID *iid, void **out)
{
    MockExtFolder *f = (MockExtFolder *)((char *)s_ - offsetof(MockExtFolder, sf_vtbl));
    return ext_pf_qi(f, iid, out);
}
static ULONG WINAPI ext_sf_addref(void *s_)
{
    MockExtFolder *f = (MockExtFolder *)((char *)s_ - offsetof(MockExtFolder, sf_vtbl));
    return ext_pf_addref(f);
}
static ULONG WINAPI ext_sf_release(void *s_)
{
    MockExtFolder *f = (MockExtFolder *)((char *)s_ - offsetof(MockExtFolder, sf_vtbl));
    return ext_pf_release(f);
}
static HRESULT WINAPI ext_sf_bind(void *s_, const void *pidl, void *pbc, const GUID *iid, void **out)
{
    (void)pbc;
    MockExtFolder *f = (MockExtFolder *)((char *)s_ - offsetof(MockExtFolder, sf_vtbl));
    f->bind_pidl_guest = is_guest_heap(pidl);
    f->bind_iid_guest = is_guest_heap(iid);
    InterlockedIncrement(&f->refs);
    *out = f;
    return S_OK;
}
static IShellFolder_Vtbl g_ext_sf_vtbl = {
    { ext_sf_qi, ext_sf_addref, ext_sf_release },
    NULL, NULL, ext_sf_bind, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct ICF_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *LockServer)(void *, BOOL);
} ICF_Vtbl;
typedef struct { ICF_Vtbl *vtbl; LONG refs; } MockExtCF;

static HRESULT WINAPI ecf_qi(void *s, const GUID *iid, void **out)
{
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IClassFactory)) { InterlockedIncrement(&((MockExtCF *)s)->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ecf_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockExtCF *)s)->refs); }
static ULONG WINAPI ecf_release(void *s) { return (ULONG)InterlockedDecrement(&((MockExtCF *)s)->refs); }
static HRESULT WINAPI ecf_create(void *s, void *outer, const GUID *iid, void **out)
{
    (void)s; (void)outer;
    return ext_pf_qi(&g_ext_folder, iid, out);
}
static HRESULT WINAPI ecf_lock(void *s, BOOL f) { (void)s;(void)f; return S_OK; }
static ICF_Vtbl g_ecf_vtbl = { { ecf_qi, ecf_addref, ecf_release }, ecf_create, ecf_lock };

static void test_shell32_folder(void)
{
    HMODULE hsh32 = LoadLibraryA("shell32.dll");
    check(hsh32 != NULL, "load shell32.dll");
    if (!hsh32) return;

    typedef HRESULT (WINAPI *pSHGetDesktopFolder)(void **);
    pSHGetDesktopFolder fnDesktop = (pSHGetDesktopFolder)GetProcAddress(hsh32, "SHGetDesktopFolder");
    void *desk = NULL;
    check(fnDesktop && SUCCEEDED(fnDesktop(&desk)) && desk, "SHGetDesktopFolder");
    if (!desk) return;

    /* 5a. ParseDisplayName with custom IBindCtx -> bind_find_data (line 696) */
    MockFsBind fsb = { &g_fsb_vtbl, 1, 0, 0 };
    MockBindCtx bc = { &g_bc_vtbl, 1, &fsb, L"File System Bind Data", 0, 0 };
    void *pidl = NULL;
    WCHAR path[] = L"C:\\nonexistent_h16_rodata_1440.txt";
    HRESULT hr = (*(IShellFolder_Vtbl **)desk)->ParseDisplayName(desk, NULL, &bc, path, NULL, &pidl, NULL);
    check(SUCCEEDED(hr) && pidl, "ParseDisplayName with bind context");
    check(bc.key_guest && bc.key_match, "shell32 bind_find_data passes guest-heap key");
    check(fsb.qi_iid_guest && fsb.fd_guest, "shell32 bind_find_data passes guest-heap IID & fd");
    if (pidl && fnCoTaskMemFree) fnCoTaskMemFree(pidl);

    /* 5b. BindToObject -> bind_registered (line 1453) & ext->BindToObject (line 1208) */
    g_ext_folder.pf_vtbl = &g_ext_pf_vtbl;
    g_ext_folder.sf_vtbl = &g_ext_sf_vtbl;
    g_ext_folder.refs = 1;
    g_ext_folder.init_pidl_guest = 0;
    g_ext_folder.pf_qi_iid_guest = 0;
    g_ext_folder.bind_pidl_guest = 0;
    g_ext_folder.bind_iid_guest = 0;
    MockExtCF cf = { &g_ecf_vtbl, 1 };
    DWORD reg = 0;
    hr = fnCoRegisterClassObject(&kCLSID_TestShellExt, &cf, 1 /* CLSCTX_INPROC_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &reg);
    check(SUCCEEDED(hr), "CoRegisterClassObject TestShellExt");
    if (SUCCEEDED(hr)) {
        /* 2-item PIDL: [cb=20, type=0x1F, order=0x50, CLSID (16B)] [cb=8, type=0x32, dummy (5B)] [cb=0] */
        BYTE raw_pidl[20 + 8 + 2];
        memset(raw_pidl, 0, sizeof(raw_pidl));
        uint16_t cb1 = 20, cb2 = 8;
        memcpy(raw_pidl, &cb1, 2);
        raw_pidl[2] = 0x1F;
        raw_pidl[3] = 0x50;
        memcpy(raw_pidl + 4, &kCLSID_TestShellExt, 16);
        memcpy(raw_pidl + 20, &cb2, 2);
        raw_pidl[22] = 0x32;
        void *bound = NULL;
        hr = (*(IShellFolder_Vtbl **)desk)->BindToObject(desk, raw_pidl, NULL, &kIID_IUnknown, &bound);
        check(SUCCEEDED(hr) && bound, "ShellFolder::BindToObject custom ext");
        check(g_ext_folder.init_pidl_guest, "shell32 bind_registered passes guest-heap PIDL to Initialize");
        check(g_ext_folder.pf_qi_iid_guest, "shell32 bind_registered passes guest-heap IID to QI");
        check(g_ext_folder.bind_pidl_guest && g_ext_folder.bind_iid_guest, "shell32 BindToObject passes guest-heap tail PIDL & IID");
        if (bound) (*(IUnkVtbl **)bound)->Release(bound);
        fnCoRevokeClassObject(reg);
    }

    (*(IUnkVtbl **)desk)->Release(desk);
}

/* ================================================================== 6. ieframe_webbrowser.cpp (SIB-H16CB2-15) */
typedef struct IPersistStreamInit_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(void *);
} IPersistStreamInit_Vtbl;

typedef struct IPersistStorage_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *InitNew)(void *, void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *SaveCompleted)(void *, void *);
    HRESULT (WINAPI *HandsOffStorage)(void *);
} IPersistStorage_Vtbl;

typedef struct IOleObject_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *SetClientSite)(void *, void *);
    HRESULT (WINAPI *GetClientSite)(void *, void **);
    HRESULT (WINAPI *SetHostNames)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *Close)(void *, DWORD);
    void *s7, *s8, *s9, *s10;
    HRESULT (WINAPI *DoVerb)(void *, LONG, void *, void *, LONG, HWND, const RECT *);
} IOleObject_Vtbl;

typedef struct IWebBrowser2_Vtbl {
    IUnkVtbl base;
    void *d3, *d4, *d5, *d6;
    void *w7, *w8, *w9, *w10;
    HRESULT (WINAPI *Navigate)(void *, BSTR, void *, void *, void *, void *);
    void *w12, *w13, *w14, *w15, *w16, *w17;
    HRESULT (WINAPI *get_Document)(void *, void **);
} IWebBrowser2_Vtbl;

typedef struct IHTMLDoc2_Vtbl {
    IUnkVtbl base;
    void *d3, *d4, *d5, *d6;
    void *m[30]; /* slots 7..36: get_Script .. get_referrer */
    HRESULT (WINAPI *get_location)(void *, void **); /* slot 37 */
} IHTMLDoc2_Vtbl;

typedef struct IHTMLLoc_Vtbl {
    IUnkVtbl base;
    void *d3, *d4, *d5, *d6;
    HRESULT (WINAPI *put_href)(void *, BSTR);
} IHTMLLoc_Vtbl;

typedef struct IOleInPlaceFrame_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
    HRESULT (WINAPI *GetBorder)(void *, RECT *);
    HRESULT (WINAPI *RequestBorderSpace)(void *, const RECT *);
    HRESULT (WINAPI *SetBorderSpace)(void *, const RECT *);
    HRESULT (WINAPI *SetActiveObject)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *InsertMenus)(void *, HMENU, void *);
    HRESULT (WINAPI *SetMenu)(void *, HMENU, HANDLE, HWND);
    HRESULT (WINAPI *RemoveMenus)(void *, HMENU);
    HRESULT (WINAPI *SetStatusText)(void *, LPCWSTR);
    HRESULT (WINAPI *EnableModeless)(void *, BOOL);
    HRESULT (WINAPI *TranslateAccelerator)(void *, MSG *, WORD);
} IOleInPlaceFrame_Vtbl;

typedef struct IOleInPlaceSite_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *GetWindow)(void *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(void *, BOOL);
    HRESULT (WINAPI *CanInPlaceActivate)(void *);
    HRESULT (WINAPI *OnInPlaceActivate)(void *);
    HRESULT (WINAPI *OnUIActivate)(void *);
    HRESULT (WINAPI *GetWindowContext)(void *, void **, void **, RECT *, RECT *, void *);
    HRESULT (WINAPI *Scroll)(void *, SIZE);
    HRESULT (WINAPI *OnUIDeactivate)(void *, BOOL);
    HRESULT (WINAPI *OnInPlaceDeactivate)(void *);
    HRESULT (WINAPI *DiscardUndoState)(void *);
    HRESULT (WINAPI *DeactivateAndUndo)(void *);
    HRESULT (WINAPI *OnPosRectChange)(void *, const RECT *);
} IOleInPlaceSite_Vtbl;

typedef struct IDocHostUI_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *ShowContextMenu)(void *, DWORD, POINT *, void *, void *);
    HRESULT (WINAPI *GetHostInfo)(void *, void *);
    HRESULT (WINAPI *ShowUI)(void *, DWORD, void *, void *, void *, void *);
    HRESULT (WINAPI *HideUI)(void *);
    HRESULT (WINAPI *UpdateUI)(void *);
    HRESULT (WINAPI *EnableModeless)(void *, BOOL);
    HRESULT (WINAPI *OnDocWindowActivate)(void *, BOOL);
    HRESULT (WINAPI *OnFrameWindowActivate)(void *, BOOL);
    HRESULT (WINAPI *ResizeBorder)(void *, const RECT *, void *, BOOL);
    HRESULT (WINAPI *TranslateAccelerator)(void *, MSG *, const GUID *, DWORD);
    HRESULT (WINAPI *GetOptionKeyPath)(void *, WCHAR **, DWORD);
    HRESULT (WINAPI *GetDropTarget)(void *, void *, void **);
    HRESULT (WINAPI *GetExternal)(void *, void **);
    HRESULT (WINAPI *TranslateUrl)(void *, DWORD, WCHAR *, WCHAR **);
    HRESULT (WINAPI *FilterDataObject)(void *, void *, void **);
} IDocHostUI_Vtbl;

typedef struct IOleClientSite_Vtbl {
    IUnkVtbl base;
    HRESULT (WINAPI *SaveObject)(void *);
    HRESULT (WINAPI *GetMoniker)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetContainer)(void *, void **);
    HRESULT (WINAPI *ShowObject)(void *);
    HRESULT (WINAPI *OnShowWindow)(void *, BOOL);
    HRESULT (WINAPI *RequestNewObjectLayout)(void *);
} IOleClientSite_Vtbl;

typedef struct MockWbHost {
    IOleClientSite_Vtbl *cs_vtbl;
    IOleInPlaceSite_Vtbl *ips_vtbl;
    IOleInPlaceFrame_Vtbl *fr_vtbl;
    IDocHostUI_Vtbl *hui_vtbl;
    LONG refs;
    int set_active_guest;
    int set_active_match;
    int set_status_guest;
    int set_status_called;
    int translate_url_guest;
    int translate_url_called;
} MockWbHost;

static MockWbHost *wb_from_ips(void *p) { return (MockWbHost *)((char *)p - offsetof(MockWbHost, ips_vtbl)); }
static MockWbHost *wb_from_fr(void *p)  { return (MockWbHost *)((char *)p - offsetof(MockWbHost, fr_vtbl)); }
static MockWbHost *wb_from_hui(void *p) { return (MockWbHost *)((char *)p - offsetof(MockWbHost, hui_vtbl)); }

static HRESULT WINAPI wbh_qi_root(MockWbHost *h, const GUID *iid, void **out)
{
    if (guid_eq(iid, &kIID_IUnknown) || guid_eq(iid, &kIID_IOleClientSite)) { InterlockedIncrement(&h->refs); *out = &h->cs_vtbl; return S_OK; }
    if (guid_eq(iid, &kIID_IOleInPlaceSite)) { InterlockedIncrement(&h->refs); *out = &h->ips_vtbl; return S_OK; }
    if (guid_eq(iid, &kIID_IOleInPlaceFrame)) { InterlockedIncrement(&h->refs); *out = &h->fr_vtbl; return S_OK; }
    if (guid_eq(iid, &kIID_IDocHostUIHandler)) { InterlockedIncrement(&h->refs); *out = &h->hui_vtbl; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI wbh_cs_qi(void *p, const GUID *i, void **o) { return wbh_qi_root((MockWbHost *)p, i, o); }
static ULONG   WINAPI wbh_cs_ar(void *p) { return (ULONG)InterlockedIncrement(&((MockWbHost *)p)->refs); }
static ULONG   WINAPI wbh_cs_rl(void *p) { return (ULONG)InterlockedDecrement(&((MockWbHost *)p)->refs); }
static HRESULT WINAPI wbh_ok0(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI wbh_ok1(void *p, BOOL a) { (void)p;(void)a; return S_OK; }
static HRESULT WINAPI wbh_ok_p(void *p, void **o) { (void)p; if (o) *o = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI wbh_moniker(void *p, DWORD a, DWORD b, void **o) { (void)p;(void)a;(void)b; if (o) *o = NULL; return E_NOTIMPL; }

static IOleClientSite_Vtbl g_wbh_cs = {
    { wbh_cs_qi, wbh_cs_ar, wbh_cs_rl },
    wbh_ok0, wbh_moniker, wbh_ok_p, wbh_ok0, wbh_ok1, wbh_ok0
};

static HRESULT WINAPI wbh_ips_qi(void *p, const GUID *i, void **o) { return wbh_qi_root(wb_from_ips(p), i, o); }
static ULONG   WINAPI wbh_ips_ar(void *p) { return (ULONG)InterlockedIncrement(&wb_from_ips(p)->refs); }
static ULONG   WINAPI wbh_ips_rl(void *p) { return (ULONG)InterlockedDecrement(&wb_from_ips(p)->refs); }
static HRESULT WINAPI wbh_getwin(void *p, HWND *h) { (void)p; *h = NULL; return S_OK; }
static HRESULT WINAPI wbh_getctx(void *p, void **ppFr, void **ppDoc, RECT *pos, RECT *clip, void *fi)
{
    (void)fi;
    MockWbHost *h = wb_from_ips(p);
    InterlockedIncrement(&h->refs);
    *ppFr = &h->fr_vtbl;
    *ppDoc = NULL;
    if (pos) { pos->left = 0; pos->top = 0; pos->right = 100; pos->bottom = 100; }
    if (clip) { clip->left = 0; clip->top = 0; clip->right = 100; clip->bottom = 100; }
    return S_OK;
}
static HRESULT WINAPI wbh_scroll(void *p, SIZE sz) { (void)p;(void)sz; return S_OK; }
static HRESULT WINAPI wbh_posrc(void *p, const RECT *r) { (void)p;(void)r; return S_OK; }

static IOleInPlaceSite_Vtbl g_wbh_ips = {
    { wbh_ips_qi, wbh_ips_ar, wbh_ips_rl },
    wbh_getwin, wbh_ok1, wbh_ok0, wbh_ok0, wbh_ok0, wbh_getctx,
    wbh_scroll, wbh_ok1, wbh_ok0, wbh_ok0, wbh_ok0, wbh_posrc
};

static HRESULT WINAPI wbh_fr_qi(void *p, const GUID *i, void **o) { return wbh_qi_root(wb_from_fr(p), i, o); }
static ULONG   WINAPI wbh_fr_ar(void *p) { return (ULONG)InterlockedIncrement(&wb_from_fr(p)->refs); }
static ULONG   WINAPI wbh_fr_rl(void *p) { return (ULONG)InterlockedDecrement(&wb_from_fr(p)->refs); }
static HRESULT WINAPI wbh_border(void *p, RECT *r) { (void)p;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI wbh_cborder(void *p, const RECT *r) { (void)p;(void)r; return S_OK; }
static HRESULT WINAPI wbh_setactive(void *p, void *act, LPCWSTR name)
{
    MockWbHost *h = wb_from_fr(p);
    if (act && name) {
        h->set_active_guest = is_guest_heap(name);
        h->set_active_match = (wcscmp(name, L"item") == 0);
    }
    return S_OK;
}
static HRESULT WINAPI wbh_insmenu(void *p, HMENU m, void *w) { (void)p;(void)m;(void)w; return S_OK; }
static HRESULT WINAPI wbh_setmenu(void *p, HMENU m, HANDLE hm, HWND hw) { (void)p;(void)m;(void)hm;(void)hw; return S_OK; }
static HRESULT WINAPI wbh_rmmenu(void *p, HMENU m) { (void)p;(void)m; return S_OK; }
static HRESULT WINAPI wbh_setstatus(void *p, LPCWSTR txt)
{
    MockWbHost *h = wb_from_fr(p);
    h->set_status_called++;
    if (txt) h->set_status_guest = is_guest_heap(txt);
    return S_OK;
}
static HRESULT WINAPI wbh_fr_xlat(void *p, MSG *m, WORD id) { (void)p;(void)m;(void)id; return S_FALSE; }

static IOleInPlaceFrame_Vtbl g_wbh_fr = {
    { wbh_fr_qi, wbh_fr_ar, wbh_fr_rl },
    wbh_getwin, wbh_ok1, wbh_border, wbh_cborder, wbh_cborder, wbh_setactive,
    wbh_insmenu, wbh_setmenu, wbh_rmmenu, wbh_setstatus, wbh_ok1, wbh_fr_xlat
};

static HRESULT WINAPI wbh_hui_qi(void *p, const GUID *i, void **o) { return wbh_qi_root(wb_from_hui(p), i, o); }
static ULONG   WINAPI wbh_hui_ar(void *p) { return (ULONG)InterlockedIncrement(&wb_from_hui(p)->refs); }
static ULONG   WINAPI wbh_hui_rl(void *p) { return (ULONG)InterlockedDecrement(&wb_from_hui(p)->refs); }
static HRESULT WINAPI wbh_showctx(void *p, DWORD a, POINT *b, void *c, void *d) { (void)p;(void)a;(void)b;(void)c;(void)d; return S_FALSE; }
static HRESULT WINAPI wbh_hostinfo(void *p, void *info) { (void)p;(void)info; return S_OK; }
static HRESULT WINAPI wbh_showui(void *p, DWORD a, void *b, void *c, void *d, void *e) { (void)p;(void)a;(void)b;(void)c;(void)d;(void)e; return S_FALSE; }
static HRESULT WINAPI wbh_resize(void *p, const RECT *a, void *b, BOOL c) { (void)p;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI wbh_hui_xlat(void *p, MSG *a, const GUID *g, DWORD c) { (void)p;(void)a;(void)g;(void)c; return S_FALSE; }
static HRESULT WINAPI wbh_optkey(void *p, WCHAR **k, DWORD d) { (void)p;(void)d; if (k) *k = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wbh_drop(void *p, void *a, void **b) { (void)p;(void)a; if (b) *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wbh_xlat_url(void *p, DWORD dw, WCHAR *in, WCHAR **out)
{
    (void)dw;
    MockWbHost *h = wb_from_hui(p);
    h->translate_url_called++;
    h->translate_url_guest = is_guest_heap(in);
    if (out) *out = NULL;
    return S_FALSE;
}
static HRESULT WINAPI wbh_filter(void *p, void *a, void **b) { (void)p;(void)a; if (b) *b = NULL; return S_FALSE; }

static IDocHostUI_Vtbl g_wbh_hui = {
    { wbh_hui_qi, wbh_hui_ar, wbh_hui_rl },
    wbh_showctx, wbh_hostinfo, wbh_showui, wbh_ok0, wbh_ok0, wbh_ok1, wbh_ok1, wbh_ok1,
    wbh_resize, wbh_hui_xlat, wbh_optkey, wbh_drop, wbh_ok_p, wbh_xlat_url, wbh_filter
};

static void test_ieframe_webbrowser(void)
{
    void *wb = NULL;
    HRESULT hr = fnCoCreateInstance(&kCLSID_WebBrowser, NULL, 1, &kIID_IWebBrowser2, &wb);
    check(SUCCEEDED(hr) && wb, "CoCreateInstance WebBrowser");
    if (FAILED(hr) || !wb) return;

    /* 6a. save_control_stream (IPersistStreamInit::Save) */
    void *psi = NULL;
    if (SUCCEEDED((*(IUnkVtbl **)wb)->QI(wb, &kIID_IPersistStreamInit, &psi)) && psi) {
        MemStream stm = { &g_ms_vtbl, 1, {0}, 0, 0, 1, 0, NULL };
        hr = (*(IPersistStreamInit_Vtbl **)psi)->Save(psi, &stm, TRUE);
        check(SUCCEEDED(hr) && stm.write_called > 0 && stm.write_buf_guest, "ieframe save_control_stream passes guest-heap buf");
        (*(IUnkVtbl **)psi)->Release(psi);
    } else check(0, "QI IPersistStreamInit");

    /* 6b. save_control_storage (IPersistStorage::Save) */
    void *pstg = NULL;
    if (SUCCEEDED((*(IUnkVtbl **)wb)->QI(wb, &kIID_IPersistStorage, &pstg)) && pstg) {
        MemStream stm = { &g_ms_vtbl, 1, {0}, 0, 0, 1, 0, NULL };
        MockStorage stg = { &g_stg_vtbl, 1, &stm, 0, 0, 0, NULL, NULL, L"Contents" };
        hr = (*(IPersistStorage_Vtbl **)pstg)->Save(pstg, &stg, FALSE);
        check(SUCCEEDED(hr) && stg.create_name_guest && stg.name_match && stm.write_buf_guest,
              "ieframe save_control_storage passes guest-heap Contents & buf");
        (*(IUnkVtbl **)pstg)->Release(pstg);
    } else check(0, "QI IPersistStorage");

    /* 6c. SetClientSite + DoVerb(OLEIVERB_UIACTIVATE) -> SetActiveObject("item") + Navigate -> SetStatusText("") */
    MockWbHost host = { &g_wbh_cs, &g_wbh_ips, &g_wbh_fr, &g_wbh_hui, 1, 0, 0, 0, 0, 0, 0 };
    void *ole = NULL;
    if (SUCCEEDED((*(IUnkVtbl **)wb)->QI(wb, &kIID_IOleObject, &ole)) && ole) {
        check(SUCCEEDED((*(IOleObject_Vtbl **)ole)->SetClientSite(ole, &host.cs_vtbl)), "SetClientSite");
        RECT rc = { 0, 0, 100, 100 };
        check(SUCCEEDED((*(IOleObject_Vtbl **)ole)->DoVerb(ole, -4 /* OLEIVERB_UIACTIVATE */, NULL, &host.cs_vtbl, 0, NULL, &rc)),
              "DoVerb UIACTIVATE");
        check(host.set_active_guest && host.set_active_match, "ieframe activate_ui passes guest-heap kItem");

        BSTR b_blank = fnSysAllocString(L"about:blank");
        check(SUCCEEDED((*(IWebBrowser2_Vtbl **)wb)->Navigate(wb, b_blank, NULL, NULL, NULL, NULL)), "Navigate about:blank");
        fnSysFreeString(b_blank);
        check(host.set_status_called > 0 && host.set_status_guest, "ieframe start_navigate passes guest-heap kEmpty");

        /* 6d. Document save_page + IHTMLLocation::put_href -> TranslateUrl */
        void *doc = NULL;
        if (SUCCEEDED((*(IWebBrowser2_Vtbl **)wb)->get_Document(wb, &doc)) && doc) {
            void *dpsi = NULL;
            if (SUCCEEDED((*(IUnkVtbl **)doc)->QI(doc, &kIID_IPersistStreamInit, &dpsi)) && dpsi) {
                MemStream dstm = { &g_ms_vtbl, 1, {0}, 0, 0, 1, 0, NULL };
                hr = (*(IPersistStreamInit_Vtbl **)dpsi)->Save(dpsi, &dstm, TRUE);
                check(SUCCEEDED(hr) && dstm.write_called > 0 && dstm.write_buf_guest, "ieframe save_page passes guest-heap buf");
                (*(IUnkVtbl **)dpsi)->Release(dpsi);
            } else check(0, "doc QI IPersistStreamInit");

            void *doc2 = NULL;
            if (SUCCEEDED((*(IUnkVtbl **)doc)->QI(doc, &kIID_IHTMLDocument2, &doc2)) && doc2) {
                void *loc = NULL;
                if (SUCCEEDED((*(IHTMLDoc2_Vtbl **)doc2)->get_location(doc2, &loc)) && loc) {
                    BSTR b_url = fnSysAllocString(L"about:blank#2");
                    hr = (*(IHTMLLoc_Vtbl **)loc)->put_href(loc, b_url);
                    fnSysFreeString(b_url);
                    check(SUCCEEDED(hr), "location put_href");
                    check(host.translate_url_called > 0 && host.translate_url_guest, "ieframe navigate_from_put_href passes guest-heap url");
                    (*(IUnkVtbl **)loc)->Release(loc);
                } else check(0, "doc2 get_location");
                (*(IUnkVtbl **)doc2)->Release(doc2);
            } else check(0, "doc QI IHTMLDocument2");
            (*(IUnkVtbl **)doc)->Release(doc);
        } else check(0, "get_Document");

        (*(IOleObject_Vtbl **)ole)->Close(ole, 1 /* OLECLOSE_NOSAVE */);
        (*(IOleObject_Vtbl **)ole)->SetClientSite(ole, NULL);
        (*(IUnkVtbl **)ole)->Release(ole);
    } else check(0, "QI IOleObject");

    (*(IUnkVtbl **)wb)->Release(wb);
}

int main(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    HMODULE hoaut = LoadLibraryA("oleaut32.dll");
    pCoInitializeEx fnCoInit = (pCoInitializeEx)GetProcAddress(hole, "CoInitializeEx");
    pCoUninitialize fnCoUninit = (pCoUninitialize)GetProcAddress(hole, "CoUninitialize");
    fnCoCreateInstance = (pCoCreateInstance)GetProcAddress(hole, "CoCreateInstance");
    fnCoRegisterClassObject = (pCoRegisterClassObject)GetProcAddress(hole, "CoRegisterClassObject");
    fnCoRevokeClassObject = (pCoRevokeClassObject)GetProcAddress(hole, "CoRevokeClassObject");
    fnCoTaskMemFree = (pCoTaskMemFree)GetProcAddress(hole, "CoTaskMemFree");
    fnSysAllocString = (pSysAllocString)GetProcAddress(hoaut, "SysAllocString");
    fnSysFreeString = (pSysFreeString)GetProcAddress(hoaut, "SysFreeString");

    check(fnCoInit && SUCCEEDED(fnCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */)), "CoInitializeEx");

    test_gdiplus_float_clamp();
    test_netprofm_selfpin();
    test_ole32_ole1();
    test_shlwapi_ext();
    test_shell32_folder();
    test_ieframe_webbrowser();

    if (fnCoUninit) fnCoUninit();

    if (g_fail) {
        fprintf(stderr, "TEST_H16_RODATA_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H16_RODATA_1440 OK\n");
    return 0;
}
