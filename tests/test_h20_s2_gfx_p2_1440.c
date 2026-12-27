/*
 * Regression tests for Bug Hunt 20 Slice 2 Remaining GFX/Font/WIC/D3D P2 fixes (H20-S2-27..41):
 *   1.  src/gdiplus.cpp        (H20-S2-27): EncoderParameters::Count > 1024 (Quality & SaveFlag at idx 1024)
 *   2.  src/gdiplus_text.cpp   (H20-S2-28): GdipMeasureDriverString n > 65536 (explicit & n == -1), installed font collection
 *   3.  src/d2d1_svg.cpp       (H20-S2-29): SVG stream read > 4 KiB (guest-heap chunk, < 4 KiB stack frame)
 *   4.  src/dwrite.cpp         (H20-S2-30): LocalLoader & custom loader keys > 65536 B; dwrite_face_identity > 256 files
 *   5.  src/dwrite_fontset.cpp (H20-S2-31): >4096 axes/ranges/faces/localized strings, >65536 string len & external FontSet count
 *   6.  src/dwrite_tables.cpp  (H20-S2-32): ConvertWeightStretchStyleToFontAxisValues in_count > 4096
 *   7.  src/wic.cpp            (H20-S2-33): wic_palette_get custom IWICPalette > 65536 colors
 *   8.  src/wic_codecs.cpp     (H20-S2-34): PNG iCCP inflate + TIFF 24bpp BGR encode (< 4 KiB stack)
 *   9.  src/wic_meta.cpp       (H20-S2-35): WIC metadata stream read (< 4 KiB stack)
 *   10. src/xps.cpp            (H20-S2-36): XpsPrintJobStreamObj::Write (< 4 KiB stack)
 *   11. src/d3dkmt.cpp         (H20-S2-37): D3DKMT state nothrow init smoke
 *   12. src/d3dcompiler.cpp    (H20-S2-38): D3DDisassemble11Trace > 262144 steps
 *   13. src/d3d10.cpp          (H20-S2-39): Effect SRV array > 4096 elements & FXLC r[5000] register
 *   14. src/d3drm.cpp          (H20-S2-40): GetCaps > 4096, GetStats > 1024, CreateExecuteBuffer > 16 MiB + OOM safety
 *   15. src/directml.cpp       (H20-S2-41): parse_tensor_desc > 64M elements (and > UINT32_MAX stride safety)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <ole2.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <ddraw.h>
#include <d3d10_1.h>
#include <dwrite_3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1 & 2. GDI+ (H20-S2-27, H20-S2-28) */
typedef int GpStatus;
typedef struct GpStartupInput_ { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } GpStartupInput_;
typedef struct GpPointF_ { float X, Y; } GpPointF_;
typedef struct GpRectF_ { float X, Y, Width, Height; } GpRectF_;
typedef struct GpEncParam_ { GUID Guid; ULONG NumberOfValues; ULONG Type; void *Value; } GpEncParam_;
typedef struct GpEncParams_ { UINT Count; GpEncParam_ Parameter[1]; } GpEncParams_;

static const GUID kClsidJpeg = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID kClsidTiff = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID kEncQuality = { 0x1d5be4b5, 0xfa4a, 0x452d, { 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb } };
static const GUID kEncSaveFlag = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };

static void test_gdiplus_caps(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "gdiplus load");
    if (!hgp) return;
    typedef GpStatus (WINAPI *pStartup)(ULONG_PTR *, const GpStartupInput_ *, void *);
    typedef void     (WINAPI *pShutdown)(ULONG_PTR);
    typedef GpStatus (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef GpStatus (WINAPI *pDisposeImg)(void *);
    typedef GpStatus (WINAPI *pSaveStream)(void *, IStream *, const GUID *, const GpEncParams_ *);
    typedef GpStatus (WINAPI *pSaveAdd)(void *, const GpEncParams_ *);
    typedef GpStatus (WINAPI *pNewInstColl)(void **);
    typedef GpStatus (WINAPI *pCreateFam)(const WCHAR *, void *, void **);
    typedef GpStatus (WINAPI *pCreateFont)(void *, float, INT, INT, void **);
    typedef GpStatus (WINAPI *pDelFont)(void *);
    typedef GpStatus (WINAPI *pDelFam)(void *);
    typedef GpStatus (WINAPI *pFromImg)(void *, void **);
    typedef GpStatus (WINAPI *pDelGfx)(void *);
    typedef GpStatus (WINAPI *pMeasDrv)(void *, const WORD *, INT, const void *, const GpPointF_ *, INT, const void *, GpRectF_ *);

    pStartup      fnStart = (pStartup)GetProcAddress(hgp, "GdiplusStartup");
    pShutdown     fnStop  = (pShutdown)GetProcAddress(hgp, "GdiplusShutdown");
    pCreateBmp    fnBmp   = (pCreateBmp)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    pDisposeImg   fnDisp  = (pDisposeImg)GetProcAddress(hgp, "GdipDisposeImage");
    pSaveStream   fnSave  = (pSaveStream)GetProcAddress(hgp, "GdipSaveImageToStream");
    pSaveAdd      fnAdd   = (pSaveAdd)GetProcAddress(hgp, "GdipSaveAdd");
    pNewInstColl  fnInst  = (pNewInstColl)GetProcAddress(hgp, "GdipNewInstalledFontCollection");
    pCreateFam    fnFam   = (pCreateFam)GetProcAddress(hgp, "GdipCreateFontFamilyFromName");
    pCreateFont   fnFont  = (pCreateFont)GetProcAddress(hgp, "GdipCreateFont");
    pDelFont      fnDFont = (pDelFont)GetProcAddress(hgp, "GdipDeleteFont");
    pDelFam       fnDFam  = (pDelFam)GetProcAddress(hgp, "GdipDeleteFontFamily");
    pFromImg      fnGfx   = (pFromImg)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    pDelGfx       fnDGfx  = (pDelGfx)GetProcAddress(hgp, "GdipDeleteGraphics");
    pMeasDrv      fnMeas  = (pMeasDrv)GetProcAddress(hgp, "GdipMeasureDriverString");
    CHECK(fnStart && fnStop && fnBmp && fnDisp && fnSave && fnAdd && fnInst && fnFam && fnFont && fnGfx && fnMeas, "gdiplus exports");
    if (!fnStart || !fnBmp || !fnSave || !fnMeas) return;

    ULONG_PTR tok = 0;
    GpStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(fnStart(&tok, &si, NULL) == 0, "GdiplusStartup");

    /* Create a 64x64 non-uniform RGBA bitmap so JPEG quality 1 vs 100 produces very different sizes */
    const int W = 64, H = 64;
    BYTE *px = (BYTE *)malloc((size_t)W * H * 4);
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            size_t o = ((size_t)y * W + x) * 4;
            px[o + 0] = (BYTE)((x * 37 + y * 13) ^ (x * y));
            px[o + 1] = (BYTE)((x * 19 + y * 53) & 0xFF);
            px[o + 2] = (BYTE)((x * 7 ^ (y * 29)) & 0xFF);
            px[o + 3] = 255;
        }
    }
    void *bmp = NULL;
    CHECK(fnBmp(W, H, W * 4, 0x0026200A /* PixelFormat32bppARGB */, px, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");

    /* S127-OPEN-6 (Win11 26100 S127-WO-58): GdipCreateBitmapFromScan0 accepts PixelFormatUndefined (0) */
    {
        BYTE buf0[64];
        memset(buf0, 0x33, sizeof buf0);
        void *bmp0 = NULL, *bmp0_null = NULL, *bmp_bad = NULL;
        CHECK(fnBmp(4, 4, 16, 0, buf0, &bmp0) == 0 && bmp0 != NULL,
              "S127-OPEN-6: GdipCreateBitmapFromScan0(fmt=0, scan0) -> Ok");
        if (bmp0) fnDisp(bmp0);
        CHECK(fnBmp(4, 4, 0, 0, NULL, &bmp0_null) == 2 /* InvalidParameter */ && bmp0_null == NULL,
              "S127-OPEN-6: GdipCreateBitmapFromScan0(fmt=0, NULL) -> InvalidParameter");
        if (bmp0_null) fnDisp(bmp0_null);
        CHECK(fnBmp(4, 4, 16, 0xdead, buf0, &bmp_bad) == 2 /* InvalidParameter */ && bmp_bad == NULL,
              "S127-OPEN-6: GdipCreateBitmapFromScan0(fmt=0xdead) -> InvalidParameter");
        if (bmp_bad) fnDisp(bmp_bad);
    }

    /* H20-S2-27a: EncoderParameters::Count = 1025 (> 1024 cap) with EncoderQuality at index 1024 */
    size_t ep_sz = sizeof(GpEncParams_) + 1024 * sizeof(GpEncParam_);
    GpEncParams_ *ep = (GpEncParams_ *)calloc(1, ep_sz);
    ep->Count = 1025;
    ULONG q_low = 1, q_high = 100;
    ep->Parameter[1024].Guid = kEncQuality;
    ep->Parameter[1024].NumberOfValues = 1;
    ep->Parameter[1024].Type = 4; /* Long */

    ULONGLONG sz_low = 0, sz_high = 0;
    for (int pass = 0; pass < 2; pass++) {
        ep->Parameter[1024].Value = pass == 0 ? &q_low : &q_high;
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal jpeg %d", pass);
        if (stm && bmp) {
            CHECK(fnSave(bmp, stm, &kClsidJpeg, ep) == 0, "GdipSaveImageToStream jpeg count=1025 pass=%d", pass);
            STATSTG st = {};
            if (IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK) {
                if (pass == 0) sz_low = st.cbSize.QuadPart;
                else sz_high = st.cbSize.QuadPart;
            }
            IStream_Release(stm);
        }
    }
    CHECK(sz_low > 0 && sz_high > sz_low,
          "H20-S2-27a: JPEG quality at EncoderParameters[1024] must be honored (low=%llu high=%llu)",
          (unsigned long long)sz_low, (unsigned long long)sz_high);

    /* H20-S2-27b: find_save_flag with EncoderParameters::Count = 1025 (MultiFrame + Flush at index 1024) */
    {
        ULONG v_multi = 18 /* MultiFrame */, v_flush = 20 /* Flush */;
        ep->Parameter[1024].Guid = kEncSaveFlag;
        ep->Parameter[1024].NumberOfValues = 1;
        ep->Parameter[1024].Type = 4;
        ep->Parameter[1024].Value = &v_multi;
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal tiff");
        if (stm && bmp) {
            GpStatus s1 = fnSave(bmp, stm, &kClsidTiff, ep);
            ep->Parameter[1024].Value = &v_flush;
            GpStatus s2 = fnAdd(bmp, ep);
            CHECK(s1 == 0 && s2 == 0, "H20-S2-27b: TIFF SaveFlag at [1024] MultiFrame+Flush s1=%d s2=%d", s1, s2);
            IStream_Release(stm);
        }
    }
    free(ep);

    /* H20-S2-28: GdipNewInstalledFontCollection & GdipMeasureDriverString with n = 70000 and n = -1 (> 65536) */
    void *icoll = NULL;
    CHECK(fnInst(&icoll) == 0 && icoll != NULL, "H20-S2-28: GdipNewInstalledFontCollection");
    void *fam = NULL, *font = NULL, *gfx = NULL;
    if (fnFam(L"Arial", NULL, &fam) != 0) fnFam(L"DejaVu Sans", NULL, &fam);
    if (fam) fnFont(fam, 12.0f, 0, 2 /* UnitPixel */, &font);
    if (bmp) fnGfx(bmp, &gfx);
    CHECK(fam && font && gfx, "H20-S2-28: setup font & graphics");
    if (font && gfx) {
        const INT BIG_N = 70000;
        WORD *txt = (WORD *)malloc(((size_t)BIG_N + 1) * sizeof(WORD));
        for (INT i = 0; i < BIG_N; i++) txt[i] = L'A';
        txt[BIG_N] = 0;
        GpPointF_ pos = { 0.0f, 12.0f };
        GpRectF_ box1 = { 0 }, box2 = { 0 };
        GpStatus st1 = fnMeas(gfx, txt, BIG_N, font, &pos, 1 /* CmapLookup */ | 4 /* RealizedAdvance */, NULL, &box1);
        GpStatus st2 = fnMeas(gfx, txt, -1, font, &pos, 1 | 4, NULL, &box2);
        CHECK(st1 == 0 && box1.Width > 0.0f, "H20-S2-28: GdipMeasureDriverString(n=70000) st=%d w=%.1f", st1, box1.Width);
        CHECK(st2 == 0 && box2.Width > 0.0f, "H20-S2-28: GdipMeasureDriverString(n=-1, len=70000) st=%d w=%.1f", st2, box2.Width);
        free(txt);
    }
    if (gfx) fnDGfx(gfx);
    if (font) fnDFont(font);
    if (fam) fnDFam(fam);
    if (bmp) fnDisp(bmp);
    free(px);
    fnStop(tok);
}

/* ================================================================== 3. D2D1 SVG (H20-S2-29) */
static void test_d2d1_svg_stream(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "d2d1 load");
    if (!hd2d) return;
    /* Build > 6 KiB SVG document in an IStream and parse via WIC bitmap RT -> DC5::CreateSvgDocument */
    char *svg = (char *)malloc(8192);
    int n = snprintf(svg, 8192, "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"64\" height=\"64\"><!-- ");
    memset(svg + n, 'x', 6000);
    n += 6000;
    n += snprintf(svg + n, 8192 - n, " --><rect width=\"32\" height=\"32\" fill=\"red\"/></svg>");

    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
        ULONG wr = 0;
        IStream_Write(stm, svg, (ULONG)n, &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

        typedef HRESULT (WINAPI *pD2DCreateFactory)(int, REFIID, const void *, void **);
        pD2DCreateFactory fnFac = (pD2DCreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory");
        static const GUID kIID_Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
        static const GUID kIID_DC5 = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
        IUnknown *fac = NULL;
        IWICImagingFactory *wic = NULL;
        if (fnFac && fnFac(0, &kIID_Factory, NULL, (void **)&fac) == S_OK && fac &&
            CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic) == S_OK && wic) {
            IWICBitmap *wb = NULL;
            if (IWICImagingFactory_CreateBitmap(wic, 64, 64, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb) == S_OK && wb) {
                /* ID2D1Factory::CreateWicBitmapRenderTarget is slot 13 */
                typedef HRESULT (WINAPI *pCreateWicRT)(void *, IWICBitmap *, const void *, void **);
                struct { UINT32 type; UINT32 fmt; UINT32 alpha; float dx, dy; UINT32 usage; UINT32 minlvl; } props = { 0, 87, 1, 96.f, 96.f, 0, 0 };
                IUnknown *rt = NULL;
                if (((pCreateWicRT)(*(void ***)fac)[13])(fac, wb, &props, (void **)&rt) == S_OK && rt) {
                    IUnknown *dc5 = NULL;
                    if (IUnknown_QueryInterface(rt, &kIID_DC5, (void **)&dc5) == S_OK && dc5) {
                        /* ID2D1DeviceContext5::CreateSvgDocument is slot 115 */
                        typedef struct { float w, h; } D2DSizeF_;
                        typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2DSizeF_, IUnknown **);
                        IUnknown *svgdoc = NULL;
                        D2DSizeF_ vp = { 64.f, 64.f };
                        HRESULT hr = ((pCreateSvg)(*(void ***)dc5)[115])(dc5, stm, vp, &svgdoc);
                        CHECK(hr == S_OK && svgdoc != NULL, "H20-S2-29: CreateSvgDocument(>6KiB stream) hr=%#lx", (unsigned long)hr);
                        if (svgdoc) IUnknown_Release(svgdoc);
                        IUnknown_Release(dc5);
                    }
                    IUnknown_Release(rt);
                }
                IWICBitmap_Release(wb);
            }
            IWICImagingFactory_Release(wic);
        }
        if (fac) IUnknown_Release(fac);
        IStream_Release(stm);
    }
    free(svg);
}

/* ================================================================== 4, 5, 6. DirectWrite (H20-S2-30, 31, 32) */
static const BYTE *g_font_bytes = NULL;
static UINT64 g_font_size = 0;

typedef struct MockDwStream { const IDWriteFontFileStreamVtbl *lpVtbl; LONG refs; } MockDwStream;
static HRESULT WINAPI mdws_qi(IDWriteFontFileStream *s, REFIID riid, void **out) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontFileStream)) { *out = s; InterlockedIncrement(&((MockDwStream *)s)->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdws_ar(IDWriteFontFileStream *s) { return InterlockedIncrement(&((MockDwStream *)s)->refs); }
static ULONG WINAPI mdws_rl(IDWriteFontFileStream *s) { LONG r = InterlockedDecrement(&((MockDwStream *)s)->refs); if (!r) free(s); return r; }
static HRESULT WINAPI mdws_read(IDWriteFontFileStream *s, const void **frag, UINT64 off, UINT64 sz, void **ctx) {
    (void)s;
    if (off + sz > g_font_size) return E_FAIL;
    *frag = g_font_bytes + off; *ctx = (void *)1; return S_OK;
}
static void WINAPI mdws_relfrag(IDWriteFontFileStream *s, void *ctx) { (void)s; (void)ctx; }
static HRESULT WINAPI mdws_fsize(IDWriteFontFileStream *s, UINT64 *sz) { (void)s; *sz = g_font_size; return S_OK; }
static HRESULT WINAPI mdws_mtime(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static const IDWriteFontFileStreamVtbl g_mdws_vtbl = { mdws_qi, mdws_ar, mdws_rl, mdws_read, mdws_relfrag, mdws_fsize, mdws_mtime };

typedef struct MockDwLoader { const IDWriteFontFileLoaderVtbl *lpVtbl; LONG refs; UINT32 last_key_size; } MockDwLoader;
static HRESULT WINAPI mdwl_qi(IDWriteFontFileLoader *l, REFIID riid, void **out) {
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDWriteFontFileLoader)) { *out = l; InterlockedIncrement(&((MockDwLoader *)l)->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdwl_ar(IDWriteFontFileLoader *l) { return InterlockedIncrement(&((MockDwLoader *)l)->refs); }
static ULONG WINAPI mdwl_rl(IDWriteFontFileLoader *l) { return InterlockedDecrement(&((MockDwLoader *)l)->refs); }
static HRESULT WINAPI mdwl_create(IDWriteFontFileLoader *l, const void *key, UINT32 sz, IDWriteFontFileStream **out) {
    (void)key;
    ((MockDwLoader *)l)->last_key_size = sz;
    MockDwStream *st = (MockDwStream *)calloc(1, sizeof(*st));
    st->lpVtbl = &g_mdws_vtbl; st->refs = 1;
    *out = (IDWriteFontFileStream *)st;
    return S_OK;
}
static const IDWriteFontFileLoaderVtbl g_mdwl_vtbl = { mdwl_qi, mdwl_ar, mdwl_rl, mdwl_create };

/* Mock IDWriteFontFace returning n = 260 files from GetFiles */
typedef struct MockManyFilesFace { void **lpVtbl; LONG refs; IDWriteFontFile *real_file; UINT32 idx; } MockManyFilesFace;
static HRESULT WINAPI mmff_qi(void *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmff_ar(void *p) { return InterlockedIncrement(&((MockManyFilesFace *)p)->refs); }
static ULONG WINAPI mmff_rl(void *p) { return InterlockedDecrement(&((MockManyFilesFace *)p)->refs); }
static int WINAPI mmff_type(void *p) { (void)p; return DWRITE_FONT_FACE_TYPE_TRUETYPE; }
static HRESULT WINAPI mmff_getfiles(void *p, UINT32 *n, IDWriteFontFile **files) {
    MockManyFilesFace *m = (MockManyFilesFace *)p;
    if (!files) { *n = 260; return S_OK; }
    UINT32 want = *n < 260 ? *n : 260;
    for (UINT32 i = 0; i < want; i++) {
        IDWriteFontFile_AddRef(m->real_file);
        files[i] = m->real_file;
    }
    *n = want;
    return S_OK;
}
static UINT32 WINAPI mmff_getidx(void *p) { return ((MockManyFilesFace *)p)->idx; }
static int WINAPI mmff_getsims(void *p) { (void)p; return 0; }
static void *g_mmff_vtbl[7] = { (void *)mmff_qi, (void *)mmff_ar, (void *)mmff_rl, (void *)mmff_type, (void *)mmff_getfiles, (void *)mmff_getidx, (void *)mmff_getsims };

/* Mock IDWriteLocalizedStrings returning n = 4100 entries with a 70000-char value at index 4099 */
static WCHAR g_big_ls_str[70001];
typedef struct MockBigLS { const IDWriteLocalizedStringsVtbl *lpVtbl; LONG refs; } MockBigLS;
static HRESULT WINAPI mbls_qi(IDWriteLocalizedStrings *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbls_ar(IDWriteLocalizedStrings *s) { return InterlockedIncrement(&((MockBigLS *)s)->refs); }
static ULONG WINAPI mbls_rl(IDWriteLocalizedStrings *s) { return InterlockedDecrement(&((MockBigLS *)s)->refs); }
static UINT32 WINAPI mbls_cnt(IDWriteLocalizedStrings *s) { (void)s; return 4100; }
static HRESULT WINAPI mbls_find(IDWriteLocalizedStrings *s, const WCHAR *l, UINT32 *i, BOOL *e) { (void)s; (void)l; *i = 0; *e = FALSE; return S_OK; }
static HRESULT WINAPI mbls_llen(IDWriteLocalizedStrings *s, UINT32 i, UINT32 *l) { (void)s; if (i != 4099) return E_FAIL; *l = 5; return S_OK; }
static HRESULT WINAPI mbls_lname(IDWriteLocalizedStrings *s, UINT32 i, WCHAR *b, UINT32 sz) { (void)s; if (i != 4099 || sz < 6) return E_FAIL; wcscpy(b, L"en-us"); return S_OK; }
static HRESULT WINAPI mbls_slen(IDWriteLocalizedStrings *s, UINT32 i, UINT32 *l) { (void)s; if (i != 4099) return E_FAIL; *l = 70000; return S_OK; }
static HRESULT WINAPI mbls_sname(IDWriteLocalizedStrings *s, UINT32 i, WCHAR *b, UINT32 sz) { (void)s; if (i != 4099 || sz < 70001) return E_FAIL; memcpy(b, g_big_ls_str, 70001 * sizeof(WCHAR)); return S_OK; }
static const IDWriteLocalizedStringsVtbl g_mbls_vtbl = { mbls_qi, mbls_ar, mbls_rl, mbls_cnt, mbls_find, mbls_llen, mbls_lname, mbls_slen, mbls_sname };
static MockBigLS g_big_ls = { &g_mbls_vtbl, 1 };

/* Mock external IDWriteFontSet returning count = 65540, with only index 65539 valid */
typedef struct MockExtFontSet { void **lpVtbl; LONG refs; IDWriteFontFaceReference *ref; } MockExtFontSet;
static HRESULT WINAPI mefs_qi(void *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mefs_ar(void *p) { return InterlockedIncrement(&((MockExtFontSet *)p)->refs); }
static ULONG WINAPI mefs_rl(void *p) { return InterlockedDecrement(&((MockExtFontSet *)p)->refs); }
static UINT32 WINAPI mefs_cnt(void *p) { (void)p; return 65540; }
static HRESULT WINAPI mefs_getref(void *p, UINT32 idx, IDWriteFontFaceReference **out) {
    MockExtFontSet *m = (MockExtFontSet *)p;
    if (idx != 65539) { *out = NULL; return E_FAIL; }
    IDWriteFontFaceReference_AddRef(m->ref);
    *out = m->ref;
    return S_OK;
}
static HRESULT WINAPI mefs_stub(void *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mefs_getprop(void *p, UINT32 idx, int pid, BOOL *exists, IDWriteLocalizedStrings **vals) {
    (void)p;
    if (idx == 65539 && pid == DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME) {
        *exists = TRUE;
        InterlockedIncrement(&g_big_ls.refs);
        *vals = (IDWriteLocalizedStrings *)&g_big_ls;
        return S_OK;
    }
    *exists = FALSE; *vals = NULL; return S_OK;
}
static void *g_mefs_vtbl[12] = {
    (void *)mefs_qi, (void *)mefs_ar, (void *)mefs_rl, (void *)mefs_cnt,
    (void *)mefs_getref, (void *)mefs_stub, (void *)mefs_stub, (void *)mefs_stub,
    (void *)mefs_stub, (void *)mefs_getprop, (void *)mefs_stub, (void *)mefs_stub
};

/* Mock IDWriteFontFile reporting num_faces = 4097 in Analyze (> 4096 cap) */
typedef struct MockManyFaceFile { void **lpVtbl; LONG refs; } MockManyFaceFile;
static HRESULT WINAPI mmf_qi(void *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mmf_ar(void *p) { return InterlockedIncrement(&((MockManyFaceFile *)p)->refs); }
static ULONG WINAPI mmf_rl(void *p) { return InterlockedDecrement(&((MockManyFaceFile *)p)->refs); }
static HRESULT WINAPI mmf_getkey(void *p, const void **k, UINT32 *s) { (void)p; *k = NULL; *s = 0; return E_FAIL; }
static HRESULT WINAPI mmf_getldr(void *p, IDWriteFontFileLoader **l) { (void)p; *l = NULL; return E_FAIL; }
static HRESULT WINAPI mmf_analyze(void *p, BOOL *sup, int *ft, int *facet, UINT32 *nfaces) {
    (void)p; *sup = TRUE; *ft = 2; *facet = 1; *nfaces = 4097; return S_OK;
}
static void *g_mmf_vtbl[6] = { (void *)mmf_qi, (void *)mmf_ar, (void *)mmf_rl, (void *)mmf_getkey, (void *)mmf_getldr, (void *)mmf_analyze };

static void test_dwrite_caps(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "dwrite load");
    if (!hdw) return;
    typedef HRESULT (WINAPI *pDWCreate)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pDWCreate fnDW = (pDWCreate)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(fnDW != NULL, "DWriteCreateFactory");
    if (!fnDW) return;

    IDWriteFactory6 *f6 = NULL;
    CHECK(fnDW(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory6, (IUnknown **)&f6) == S_OK && f6, "DWriteCreateFactory6");
    if (!f6) return;

    IDWriteFontSet1 *sys1 = NULL;
    CHECK(IDWriteFactory6_GetSystemFontSet(f6, FALSE, &sys1) == S_OK && sys1, "GetSystemFontSet");
    IDWriteFontFaceReference1 *sys_ref1 = NULL;
    IDWriteFontFile *sys_file = NULL;
    if (sys1) {
        CHECK(IDWriteFontSet1_GetFontFaceReference(sys1, 0, &sys_ref1) == S_OK && sys_ref1, "GetFontFaceReference(0)");
        if (sys_ref1) CHECK(IDWriteFontFaceReference1_GetFontFile(sys_ref1, &sys_file) == S_OK && sys_file, "GetFontFile");
    }

    /* H20-S2-30a: LocalLoader::CreateStreamFromKey with key > 65536 B */
    if (sys_file) {
        const void *orig_key = NULL; UINT32 orig_ks = 0;
        IDWriteFontFileLoader *ldr = NULL;
        if (IDWriteFontFile_GetReferenceKey(sys_file, &orig_key, &orig_ks) == S_OK &&
            IDWriteFontFile_GetLoader(sys_file, &ldr) == S_OK && ldr) {
            BYTE *big_key = (BYTE *)calloc(1, 70000);
            memcpy(big_key, orig_key, orig_ks < 70000 ? orig_ks : 70000);
            IDWriteFontFileStream *st = NULL;
            HRESULT hr = IDWriteFontFileLoader_CreateStreamFromKey(ldr, big_key, 70000, &st);
            CHECK(hr == S_OK && st != NULL, "H20-S2-30a: LocalLoader::CreateStreamFromKey(70000 B) hr=%#lx", (unsigned long)hr);
            if (st) {
                /* Also read real font bytes for H20-S2-30b custom loader test */
                UINT64 fsz = 0;
                if (IDWriteFontFileStream_GetFileSize(st, &fsz) == S_OK && fsz > 0 && fsz < 32 * 1024 * 1024) {
                    const void *frag = NULL; void *ctx = NULL;
                    if (IDWriteFontFileStream_ReadFileFragment(st, &frag, 0, fsz, &ctx) == S_OK && frag) {
                        BYTE *copy = (BYTE *)malloc((size_t)fsz);
                        memcpy(copy, frag, (size_t)fsz);
                        g_font_bytes = copy; g_font_size = fsz;
                        IDWriteFontFileStream_ReleaseFileFragment(st, ctx);
                    }
                }
                IDWriteFontFileStream_Release(st);
            }
            free(big_key);
            IDWriteFontFileLoader_Release(ldr);
        }
    }

    /* H20-S2-30b: Custom IDWriteFontFileLoader with 70000 B key (> 65536 cap in open_custom_stream_face & FontFaceReference) */
    if (g_font_bytes && g_font_size > 0) {
        MockDwLoader mldr = { &g_mdwl_vtbl, 1, 0 };
        CHECK(IDWriteFactory6_RegisterFontFileLoader(f6, (IDWriteFontFileLoader *)&mldr) == S_OK, "RegisterFontFileLoader");
        BYTE *ckey = (BYTE *)calloc(1, 70000);
        ckey[0] = 0x42; ckey[69999] = 0x24;
        IDWriteFontFile *cfile = NULL;
        HRESULT hr = IDWriteFactory6_CreateCustomFontFileReference(f6, ckey, 70000, (IDWriteFontFileLoader *)&mldr, &cfile);
        CHECK(hr == S_OK && cfile != NULL, "CreateCustomFontFileReference(70000 B) hr=%#lx", (unsigned long)hr);
        if (cfile) {
            IDWriteFontFace *cface = NULL;
            hr = IDWriteFactory6_CreateFontFace(f6, DWRITE_FONT_FACE_TYPE_UNKNOWN, 1, &cfile, 0, DWRITE_FONT_SIMULATIONS_NONE, &cface);
            CHECK(hr == S_OK && cface != NULL && mldr.last_key_size == 70000,
                  "H20-S2-30b: open_custom_stream_face(70000 B key) hr=%#lx got_sz=%u", (unsigned long)hr, mldr.last_key_size);
            if (cface) IDWriteFontFace_Release(cface);

            /* Also verify FontFaceReference::GetFileSize uses create_stream_from_key_guest (>65536 B, H20-S2-31) */
            IDWriteFontFaceReference *cref = NULL;
            if (IDWriteFactory6_CreateFontFaceReference(f6, cfile, 0, DWRITE_FONT_SIMULATIONS_NONE, NULL, 0, (IDWriteFontFaceReference1 **)&cref) == S_OK && cref) {
                UINT64 rsz = IDWriteFontFaceReference_GetFileSize(cref);
                CHECK(rsz == g_font_size, "H20-S2-31a: FontFaceReference::GetFileSize(70000 B key) got=%llu want=%llu",
                      (unsigned long long)rsz, (unsigned long long)g_font_size);
                IDWriteFontFaceReference_Release(cref);
            }
            IDWriteFontFile_Release(cfile);
        }
        IDWriteFactory6_UnregisterFontFileLoader(f6, (IDWriteFontFileLoader *)&mldr);
        free(ckey);
        free((void *)g_font_bytes); g_font_bytes = NULL; g_font_size = 0;
    }

    /* H20-S2-30c: dwrite_face_identity with GetFiles returning n = 260 (> 256 cap) */
    if (sys1 && sys_file && sys_ref1) {
        MockManyFilesFace mf = { g_mmff_vtbl, 1, sys_file, IDWriteFontFaceReference1_GetFontFaceIndex(sys_ref1) };
        UINT32 found_idx = 0xFFFFFFFFu;
        BOOL exists = FALSE;
        HRESULT hr = IDWriteFontSet_FindFontFace((IDWriteFontSet *)sys1, (IDWriteFontFace *)&mf, &found_idx, &exists);
        CHECK(hr == S_OK && exists == TRUE, "H20-S2-30c: FindFontFace(GetFiles n=260) hr=%#lx exists=%d", (unsigned long)hr, (int)exists);
    }

    /* H20-S2-31 & H20-S2-32: > 4096 axes/ranges/faces, > 65536 external FontSet & localized string */
    if (sys1 && sys_file && sys_ref1) {
        const UINT32 N4100 = 4100;
        DWRITE_FONT_AXIS_VALUE *axes = (DWRITE_FONT_AXIS_VALUE *)malloc(N4100 * sizeof(*axes));
        DWRITE_FONT_AXIS_RANGE *rngs = (DWRITE_FONT_AXIS_RANGE *)malloc(N4100 * sizeof(*rngs));
        for (UINT32 i = 0; i < N4100; i++) {
            axes[i].axisTag = DWRITE_FONT_AXIS_TAG_WEIGHT;
            axes[i].value = 400.0f;
            rngs[i].axisTag = DWRITE_FONT_AXIS_TAG_WEIGHT;
            rngs[i].minValue = 100.0f;
            rngs[i].maxValue = 900.0f;
        }

        /* dwrite_create_font_face_ref1 > 4096 axes */
        IDWriteFontFaceReference1 *axref = NULL;
        HRESULT hr = IDWriteFactory6_CreateFontFaceReference(f6, sys_file, 0, DWRITE_FONT_SIMULATIONS_NONE, axes, N4100, &axref);
        CHECK(hr == S_OK && axref && IDWriteFontFaceReference1_GetFontAxisValueCount(axref) == N4100,
              "H20-S2-31b: CreateFontFaceReference(4100 axes) hr=%#lx", (unsigned long)hr);
        if (axref) IDWriteFontFaceReference1_Release(axref);

        /* FontSet1::GetMatchingFonts, GetFilteredFonts(ranges), GetFilteredFontIndices(ranges) > 4096 */
        IDWriteFontSet1 *sub = NULL;
        hr = IDWriteFontSet1_GetMatchingFonts(sys1, NULL, axes, N4100, &sub);
        CHECK(hr == S_OK && sub != NULL, "H20-S2-31c: FontSet1::GetMatchingFonts(4100) hr=%#lx", (unsigned long)hr);
        if (sub) { IDWriteFontSet1_Release(sub); sub = NULL; }

        hr = IDWriteFontSet1_GetFilteredFonts_(sys1, rngs, N4100, TRUE, &sub);
        CHECK(hr == S_OK && sub != NULL, "H20-S2-31d: FontSet1::GetFilteredFonts(4100 ranges) hr=%#lx", (unsigned long)hr);
        if (sub) { IDWriteFontSet1_Release(sub); sub = NULL; }

        UINT32 act = 0;
        hr = IDWriteFontSet1_GetFilteredFontIndices_(sys1, rngs, N4100, TRUE, NULL, 0, &act);
        CHECK((hr == S_OK || hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)) && act > 0,
              "H20-S2-31e: FontSet1::GetFilteredFontIndices(4100 ranges) hr=%#lx act=%u", (unsigned long)hr, act);

        /* FontSet4::GetMatchingFonts & ConvertWeightStretchStyleToFontAxisValues > 4096 (H20-S2-32) */
        IDWriteFontSet4 *fs4 = NULL;
        if (IDWriteFontSet1_QueryInterface(sys1, &IID_IDWriteFontSet4, (void **)&fs4) == S_OK && fs4) {
            DWRITE_FONT_AXIS_VALUE out_ax[5] = {};
            UINT32 nconv = IDWriteFontSet4_ConvertWeightStretchStyleToFontAxisValues(fs4, axes, N4100,
                DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_ITALIC, 14.0f, out_ax);
            CHECK(nconv == 3, "H20-S2-32: ConvertWeightStretchStyleToFontAxisValues(4100) got=%u want=3", nconv);

            IDWriteFontSet4 *m4 = NULL;
            hr = IDWriteFontSet4_GetMatchingFonts(fs4, L"Arial", axes, N4100, DWRITE_FONT_SIMULATIONS_NONE, &m4);
            CHECK(hr == S_OK && m4 != NULL, "H20-S2-31f: FontSet4::GetMatchingFonts(4100) hr=%#lx", (unsigned long)hr);
            if (m4) IDWriteFontSet4_Release(m4);
            IDWriteFontSet4_Release(fs4);
        }

        /* FontSetBuilder2::AddFont (>4096 axes & ranges), AddFontFile (>4096 num_faces), AddFontSet (>65536 count + >4096/>65536 localized string) */
        IDWriteFontSetBuilder2 *b2 = NULL;
        CHECK(IDWriteFactory6_CreateFontSetBuilder(f6, &b2) == S_OK && b2, "CreateFontSetBuilder2");
        if (b2) {
            hr = IDWriteFontSetBuilder2_AddFont(b2, sys_file, 0, DWRITE_FONT_SIMULATIONS_NONE, axes, N4100, rngs, N4100, NULL, 0);
            CHECK(hr == S_OK, "H20-S2-31g: FontSetBuilder2::AddFont(4100 axes/ranges) hr=%#lx", (unsigned long)hr);

            /* AddFont with num_properties = 4100 (> 4096 cap) + IDWriteFontSet::GetMatchingFonts with > 4096-char family name */
            WCHAR *long_fam = (WCHAR *)malloc(4201 * sizeof(WCHAR));
            for (int i = 0; i < 4200; i++) long_fam[i] = L'F';
            long_fam[4200] = 0;
            DWRITE_FONT_PROPERTY *props = (DWRITE_FONT_PROPERTY *)malloc(N4100 * sizeof(*props));
            for (UINT32 i = 0; i < N4100; i++) {
                props[i].propertyId = DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME;
                props[i].propertyValue = (i == N4100 - 1) ? long_fam : L"P2PropFam";
                props[i].localeName = L"en-us";
            }
            hr = IDWriteFontSetBuilder2_AddFont(b2, sys_file, 0, DWRITE_FONT_SIMULATIONS_NONE, NULL, 0, NULL, 0, props, N4100);
            CHECK(hr == S_OK, "H20-S2-31g2: FontSetBuilder2::AddFont(4100 props) hr=%#lx", (unsigned long)hr);
            IDWriteFontSet *built_p = NULL;
            if (hr == S_OK && IDWriteFontSetBuilder_CreateFontSet((IDWriteFontSetBuilder *)b2, &built_p) == S_OK && built_p) {
                IDWriteFontSet *matched = NULL;
                hr = IDWriteFontSet_GetMatchingFonts_(built_p, long_fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &matched);
                CHECK(hr == S_OK && matched && IDWriteFontSet_GetFontCount(matched) == 1,
                      "H20-S2-31l: IDWriteFontSet::GetMatchingFonts(>4096-char family) hr=%#lx cnt=%u",
                      (unsigned long)hr, matched ? IDWriteFontSet_GetFontCount(matched) : 0u);
                if (matched) IDWriteFontSet_Release(matched);
                IDWriteFontSet_Release(built_p);
            }
            free(props);
            free(long_fam);

            /* AddFontFile with Analyze returning num_faces = 4097 -> must NOT fail with E_OUTOFMEMORY from 4096 cap */
            MockManyFaceFile mmf = { g_mmf_vtbl, 1 };
            hr = IDWriteFontSetBuilder1_AddFontFile((IDWriteFontSetBuilder1 *)b2, (IDWriteFontFile *)&mmf);
            CHECK(hr != E_OUTOFMEMORY, "H20-S2-31h: AddFontFile(num_faces=4097) must not hit 4096 OOM cap (hr=%#lx)", (unsigned long)hr);
            IDWriteFontSetBuilder2_Release(b2);
        }

        /* External FontSet with count = 65540 & localized string at idx 4099 with len 70000 */
        for (int i = 0; i < 70000; i++) g_big_ls_str[i] = L'Z';
        g_big_ls_str[70000] = 0;
        MockExtFontSet extfs = { g_mefs_vtbl, 1, (IDWriteFontFaceReference *)sys_ref1 };
        IDWriteFontSetBuilder2 *bext = NULL;
        if (IDWriteFactory6_CreateFontSetBuilder(f6, &bext) == S_OK && bext) {
            hr = IDWriteFontSetBuilder_AddFontSet((IDWriteFontSetBuilder *)bext, (IDWriteFontSet *)&extfs);
            IDWriteFontSet *built = NULL;
            if (hr == S_OK) hr = IDWriteFontSetBuilder_CreateFontSet((IDWriteFontSetBuilder *)bext, &built);
            CHECK(hr == S_OK && built && IDWriteFontSet_GetFontCount(built) == 1,
                  "H20-S2-31i: AddFontSet(ext count=65540) hr=%#lx cnt=%u", (unsigned long)hr, built ? IDWriteFontSet_GetFontCount(built) : 0u);
            if (built) {
                BOOL ex = FALSE; IDWriteLocalizedStrings *out_ls = NULL;
                UINT32 slen = 0;
                if (IDWriteFontSet_GetPropertyValues(built, 0, DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, &ex, &out_ls) == S_OK && ex && out_ls) {
                    IDWriteLocalizedStrings_GetStringLength(out_ls, 0, &slen);
                    IDWriteLocalizedStrings_Release(out_ls);
                }
                CHECK(slen == 70000, "H20-S2-31j: read_localized_strings(idx 4099, len 70000) got len=%u", slen);
                IDWriteFontSet_Release(built);
            }
            IDWriteFontSetBuilder2_Release(bext);
        }

        /* CreateFontCollectionFromFontSet on external FontSet with count = 65540 */
        IDWriteFontCollection2 *fc2 = NULL;
        hr = IDWriteFactory6_CreateFontCollectionFromFontSet(f6, (IDWriteFontSet *)&extfs, DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE, &fc2);
        CHECK(hr == S_OK && fc2 && IDWriteFontCollection2_GetFontFamilyCount(fc2) >= 1,
              "H20-S2-31k: CreateFontCollectionFromFontSet(ext count=65540) hr=%#lx fams=%u",
              (unsigned long)hr, fc2 ? IDWriteFontCollection2_GetFontFamilyCount(fc2) : 0u);
        if (fc2) IDWriteFontCollection2_Release(fc2);

        free(axes);
        free(rngs);
    }
    if (sys_file) IDWriteFontFile_Release(sys_file);
    if (sys_ref1) IDWriteFontFaceReference1_Release(sys_ref1);
    if (sys1) IDWriteFontSet1_Release(sys1);
    IDWriteFactory6_Release(f6);
}

/* ================================================================== 7, 8, 9. WIC (H20-S2-33, 34, 35) */
typedef struct MockBigPal { const IWICPaletteVtbl *lpVtbl; LONG refs; UINT count; } MockBigPal;
static HRESULT WINAPI mbp_qi(IWICPalette *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbp_ar(IWICPalette *p) { return InterlockedIncrement(&((MockBigPal *)p)->refs); }
static ULONG WINAPI mbp_rl(IWICPalette *p) { return InterlockedDecrement(&((MockBigPal *)p)->refs); }
static HRESULT WINAPI mbp_ipre(IWICPalette *p, WICBitmapPaletteType t, BOOL a) { (void)p; (void)t; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mbp_icus(IWICPalette *p, WICColor *c, UINT n) { (void)p; (void)c; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mbp_ibmp(IWICPalette *p, IWICBitmapSource *s, UINT n, BOOL a) { (void)p; (void)s; (void)n; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mbp_ipal(IWICPalette *p, IWICPalette *s) { (void)p; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mbp_gtype(IWICPalette *p, WICBitmapPaletteType *t) { (void)p; *t = WICBitmapPaletteTypeCustom; return S_OK; }
static HRESULT WINAPI mbp_gcnt(IWICPalette *p, UINT *c) { *c = ((MockBigPal *)p)->count; return S_OK; }
static HRESULT WINAPI mbp_gcols(IWICPalette *p, UINT n, WICColor *cols, UINT *got) {
    UINT cnt = ((MockBigPal *)p)->count;
    UINT k = n < cnt ? n : cnt;
    for (UINT i = 0; i < k; i++) cols[i] = 0xFF000000u | (i & 0xFFFFFFu);
    *got = k;
    return S_OK;
}
static HRESULT WINAPI mbp_bw(IWICPalette *p, BOOL *b) { (void)p; *b = FALSE; return S_OK; }
static const IWICPaletteVtbl g_mbp_vtbl = { mbp_qi, mbp_ar, mbp_rl, mbp_ipre, mbp_icus, mbp_ibmp, mbp_ipal, mbp_gtype, mbp_gcnt, mbp_gcols, mbp_bw, mbp_bw, mbp_bw };

static void test_wic_caps(void)
{
    IWICImagingFactory *fac = NULL;
    CHECK(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac) == S_OK && fac, "WIC factory");
    if (!fac) return;

    /* H20-S2-33: wic_palette_get with > 65536 colors (70000) */
    IWICPalette *dst = NULL;
    CHECK(IWICImagingFactory_CreatePalette(fac, &dst) == S_OK && dst, "CreatePalette");
    if (dst) {
        MockBigPal src = { &g_mbp_vtbl, 1, 70000u };
        HRESULT hr = IWICPalette_InitializeFromPalette(dst, (IWICPalette *)&src);
        UINT got_cnt = 0;
        if (hr == S_OK) IWICPalette_GetColorCount(dst, &got_cnt);
        CHECK(hr == S_OK && got_cnt == 70000u, "H20-S2-33: InitializeFromPalette(70000) hr=%#lx cnt=%u", (unsigned long)hr, got_cnt);
        IWICPalette_Release(dst);
    }

    /* H20-S2-34: TIFF 24bppBGR encode (hits swap_bgr stack buffer) */
    {
        IWICBitmapEncoder *enc = NULL;
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm &&
            IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatTiff, NULL, &enc) == S_OK && enc) {
            IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
            IWICBitmapFrameEncode *fr = NULL;
            if (IWICBitmapEncoder_CreateNewFrame(enc, &fr, NULL) == S_OK && fr) {
                IWICBitmapFrameEncode_Initialize(fr, NULL);
                IWICBitmapFrameEncode_SetSize(fr, 16, 16);
                GUID pf = GUID_WICPixelFormat24bppBGR;
                IWICBitmapFrameEncode_SetPixelFormat(fr, &pf);
                BYTE px[16 * 16 * 3];
                memset(px, 0x5A, sizeof px);
                HRESULT hr = IWICBitmapFrameEncode_WritePixels(fr, 16, 16 * 3, sizeof px, px);
                if (hr == S_OK) hr = IWICBitmapFrameEncode_Commit(fr);
                if (hr == S_OK) hr = IWICBitmapEncoder_Commit(enc);
                CHECK(hr == S_OK, "H20-S2-34: TIFF 24bppBGR encode hr=%#lx", (unsigned long)hr);
                IWICBitmapFrameEncode_Release(fr);
            }
            IWICBitmapEncoder_Release(enc);
            IStream_Release(stm);
        }
    }

    /* H20-S2-35: WIC metadata reader IPersistStream::Load (hits heap-staged tmp buffer) */
    {
        IWICComponentFactory *cf = NULL;
        if (IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cf) == S_OK && cf) {
            IWICMetadataReader *mr = NULL;
            static const GUID kFmtIfd = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
            /* Create a minimal IFD stream (count=0, next=0) */
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                BYTE ifd[6] = { 0, 0, 0, 0, 0, 0 };
                ULONG wr = 0;
                IStream_Write(stm, ifd, sizeof ifd, &wr);
                LARGE_INTEGER z = { { 0, 0 } };
                IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                HRESULT hr = IWICComponentFactory_CreateMetadataReader(cf, &kFmtIfd, NULL, 0, stm, &mr);
                CHECK(hr == S_OK && mr != NULL, "H20-S2-35: CreateMetadataReader(IFD stream) hr=%#lx", (unsigned long)hr);
                if (mr) IWICMetadataReader_Release(mr);
                IStream_Release(stm);
            }
            IWICComponentFactory_Release(cf);
        }
    }
    IWICImagingFactory_Release(fac);
}

/* ================================================================== 10. XPS (H20-S2-36) */
static void test_xps_stream(void)
{
    HMODULE hxps = LoadLibraryA("xpsprint.dll");
    if (!hxps) return;
    typedef HRESULT (WINAPI *pStartXps)(const WCHAR *, const WCHAR *, const WCHAR *, HANDLE, HANDLE, void *, UINT32, void **, void **, void **);
    pStartXps fnStart = (pStartXps)GetProcAddress(hxps, "StartXpsPrintJob");
    CHECK(fnStart != NULL, "H20-S2-36: StartXpsPrintJob export");
    if (!fnStart) return;
    char tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    WCHAR wpath[MAX_PATH];
    if (GetTempPathA(MAX_PATH, tmp_dir) && GetTempFileNameA(tmp_dir, "xps", 0, tmp_file)) {
        MultiByteToWideChar(CP_ACP, 0, tmp_file, -1, wpath, MAX_PATH);
        IUnknown *job = NULL, *doc = NULL;
        HRESULT hr = fnStart(L"Microsoft XPS Document Writer", L"h20", wpath, NULL, NULL, NULL, 0, (void **)&job, (void **)&doc, NULL);
        if (hr == S_OK && doc) {
            /* IXpsPrintJobStream::Write is slot 4, Close is slot 5 */
            typedef HRESULT (WINAPI *pWrite)(void *, const void *, ULONG, ULONG *);
            typedef HRESULT (WINAPI *pClose)(void *);
            BYTE data[4096];
            memset(data, 0x41, sizeof data);
            ULONG wr = 0;
            HRESULT whr = ((pWrite)(*(void ***)doc)[4])(doc, data, sizeof data, &wr);
            CHECK(whr == S_OK && wr == sizeof data, "H20-S2-36: XpsPrintJobStream::Write(4096) hr=%#lx wr=%lu", (unsigned long)whr, (unsigned long)wr);
            ((pClose)(*(void ***)doc)[5])(doc);
            IUnknown_Release(doc);
        }
        if (job) IUnknown_Release(job);
        DeleteFileA(tmp_file);
    }
}

/* ================================================================== 11. D3DKMT (H20-S2-37) */
static void test_d3dkmt_smoke(void)
{
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    if (!hgdi) return;
    typedef LONG (WINAPI *pEnum2)(void *);
    pEnum2 fnEnum2 = (pEnum2)GetProcAddress(hgdi, "D3DKMTEnumAdapters2");
    if (fnEnum2) {
        struct { ULONG NumAdapters; void *pAdapters; } a = { 0, NULL };
        LONG st = fnEnum2(&a);
        CHECK(st == 0, "H20-S2-37: D3DKMTEnumAdapters2 status=%#lx", (unsigned long)st);
    }
}

/* ================================================================== 12. D3DCompiler (H20-S2-38) */
static const BYTE g_min_ps[] = {
    0x44,0x58,0x42,0x43, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    1,0,0,0, 52,0,0,0, 1,0,0,0, 36,0,0,0,
    'S','H','D','R', 8,0,0,0,
    0x40,0x00,0x00,0x00, 0x02,0x00,0x00,0x00
};
typedef struct { UINT32 ID; BOOL Active; UINT8 NumRead; UINT8 NumWritten; UINT8 NumIndex; UINT8 Pad; UINT64 Cycle; } TRACE_STEP_;
typedef struct MockTrace { void **lpVtbl; UINT calls; } MockTrace;
static HRESULT WINAPI mt_qi(void *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mt_ar(void *p) { (void)p; return 1; }
static ULONG WINAPI mt_rl(void *p) { (void)p; return 1; }
static HRESULT WINAPI mt_ready(void *p, UINT64 *c) { (void)p; if (c) *c = 262200; return S_OK; }
static HRESULT WINAPI mt_step(void *p, UINT i, TRACE_STEP_ *s) {
    (void)i;
    ((MockTrace *)p)->calls++;
    memset(s, 0, sizeof *s);
    s->Active = TRUE;
    return S_OK;
}
static HRESULT WINAPI mt_reg(void *p, UINT i, UINT r, void *rg, void *vl) { (void)p; (void)i; (void)r; (void)rg; (void)vl; return E_FAIL; }
static void *g_mt_vtbl[16];

static void test_d3dcompiler_trace(void)
{
    HMODULE h47 = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h47 != NULL, "d3dcompiler_47 load");
    if (!h47) return;
    typedef HRESULT (WINAPI *pDis11Trace)(const void *, SIZE_T, void *, UINT, UINT, UINT, ID3D10Blob **);
    pDis11Trace fnTrace = (pDis11Trace)GetProcAddress(h47, "D3DDisassemble11Trace");
    CHECK(fnTrace != NULL, "D3DDisassemble11Trace export");
    if (!fnTrace) return;
    g_mt_vtbl[0] = (void *)mt_qi; g_mt_vtbl[1] = (void *)mt_ar; g_mt_vtbl[2] = (void *)mt_rl;
    g_mt_vtbl[3] = (void *)mt_ready; g_mt_vtbl[8] = (void *)mt_step;
    g_mt_vtbl[9] = (void *)mt_reg; g_mt_vtbl[10] = (void *)mt_reg;
    MockTrace mt = { g_mt_vtbl, 0 };
    ID3D10Blob *out = NULL;
    HRESULT hr = fnTrace(g_min_ps, sizeof g_min_ps, &mt, 0, 262200u, 0, &out);
    CHECK(hr == S_OK && out != NULL && mt.calls == 262200u,
          "H20-S2-38: D3DDisassemble11Trace(262200 steps > 262144 cap) hr=%#lx calls=%u", (unsigned long)hr, mt.calls);
    if (out) ID3D10Blob_Release(out);
}

/* ================================================================== 13. D3D10 Effects (H20-S2-39) */
typedef struct { BYTE buf[4096]; UINT len; } FxBuf;
static void fx_u32(FxBuf *b, UINT v) { memcpy(b->buf + b->len, &v, 4); b->len += 4; }
static void fx_bytes(FxBuf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static UINT fx_str(FxBuf *b, const char *s) {
    UINT off = b->len, n = (UINT)strlen(s) + 1;
    fx_bytes(b, s, n);
    while (b->len & 3u) b->buf[b->len++] = 0;
    return off;
}
typedef struct MockD10Obj { void **lpVtbl; LONG refs; } MockD10Obj;
static HRESULT WINAPI md10_qi(void *p, REFIID r, void **o) { (void)p; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI md10_ar(void *p) { return InterlockedIncrement(&((MockD10Obj *)p)->refs); }
static ULONG WINAPI md10_rl(void *p) { return InterlockedDecrement(&((MockD10Obj *)p)->refs); }
static HRESULT WINAPI md10_noop(void *p) { (void)p; return S_OK; }
static void *g_md10_obj_vtbl[4] = { (void *)md10_qi, (void *)md10_ar, (void *)md10_rl, (void *)md10_noop };
static void *g_md10_dev_vtbl[102];

static void test_d3d10_caps(void)
{
    HMODULE h10 = LoadLibraryA("d3d10.dll");
    CHECK(h10 != NULL, "d3d10 load");
    if (!h10) return;
    typedef HRESULT (WINAPI *pCreateFx)(void *, SIZE_T, UINT, void *, void *, void **);
    pCreateFx fnFx = (pCreateFx)GetProcAddress(h10, "D3D10CreateEffectFromMemory");
    CHECK(fnFx != NULL, "D3D10CreateEffectFromMemory");
    if (!fnFx) return;

    /* Build FXLC blob: mov r[5000], l[0] (=5); mov o[0], r[5000] */
    FxBuf c4 = { {0}, 0 }, fxlc = { {0}, 0 }, expr = { {0}, 0 };
    fx_u32(&c4, 1); fx_u32(&c4, 5u /* D3D10_BLEND_SRC_ALPHA */);
    UINT ins[] = {
        0x10000001u, 1, 0, 1, 0,    0, 7, 5000, /* mov r[5000], l[0] */
        0x10000001u, 1, 0, 7, 5000, 0, 4, 0,    /* mov o[0], r[5000] */
    };
    fx_u32(&fxlc, 2);
    for (size_t i = 0; i < sizeof(ins) / 4; i++) fx_u32(&fxlc, ins[i]);
    fx_u32(&fxlc, 0xf0f0f0f0u); fx_u32(&fxlc, 0x0f0f0f0fu); fx_u32(&fxlc, 0xffffu);

    UINT e_off0 = 32 + 8;
    UINT e_off1 = e_off0 + 8 + c4.len;
    UINT e_tot = e_off1 + 8 + fxlc.len;
    fx_bytes(&expr, "DXBC", 4);
    UINT z4[4] = { 0 };
    fx_bytes(&expr, z4, 16);
    fx_u32(&expr, 1); fx_u32(&expr, e_tot); fx_u32(&expr, 2);
    fx_u32(&expr, e_off0); fx_u32(&expr, e_off1);
    fx_bytes(&expr, "CLI4", 4); fx_u32(&expr, c4.len); fx_bytes(&expr, c4.buf, c4.len);
    fx_bytes(&expr, "FXLC", 4); fx_u32(&expr, fxlc.len); fx_bytes(&expr, fxlc.buf, fxlc.len);

    /* Build FX10 with Texture2D tex_big[5000] + BlendState bs_r5000 { SrcBlend = expr; } */
    FxBuf u = { {0}, 0 }, s = { {0}, 0 }, fx10 = { {0}, 0 }, dxbc = { {0}, 0 };
    fx_u32(&u, 0);
    UINT n_t2d = fx_str(&u, "Texture2D");
    UINT n_tex = fx_str(&u, "tex_big");
    UINT n_bs  = fx_str(&u, "BlendState");
    UINT n_bs0 = fx_str(&u, "bs_r5000");

    UINT ty_tex = u.len;
    fx_u32(&u, n_t2d); fx_u32(&u, 2); fx_u32(&u, 5000u); fx_u32(&u, 0); fx_u32(&u, 0); fx_u32(&u, 0); fx_u32(&u, 12);
    UINT ty_bs = u.len;
    fx_u32(&u, n_bs);  fx_u32(&u, 2); fx_u32(&u, 0);     fx_u32(&u, 0); fx_u32(&u, 0); fx_u32(&u, 0); fx_u32(&u, 2);
    UINT off_expr = u.len;
    fx_u32(&u, expr.len); fx_bytes(&u, expr.buf, expr.len);

    /* obj 0: tex_big[5000] */
    fx_u32(&s, n_tex); fx_u32(&s, ty_tex); fx_u32(&s, 0); fx_u32(&s, 0xffffffffu);
    fx_u32(&s, 0); /* 0 annotations */
    /* obj 1: bs_r5000 */
    fx_u32(&s, n_bs0); fx_u32(&s, ty_bs); fx_u32(&s, 0); fx_u32(&s, 0xffffffffu);
    fx_u32(&s, 1); /* 1 assignment: SrcBlend (0x26), aty=6 (FXLC expr) */
    fx_u32(&s, 0x26); fx_u32(&s, 0); fx_u32(&s, 6); fx_u32(&s, off_expr);
    fx_u32(&s, 0); /* 0 annotations */

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[3] = 2; /* obj_count */
    hdr[8] = u.len;
    fx_bytes(&fx10, hdr, sizeof hdr);
    fx_bytes(&fx10, u.buf, u.len);
    fx_bytes(&fx10, s.buf, s.len);

    fx_bytes(&dxbc, "DXBC", 4); fx_bytes(&dxbc, z4, 16);
    fx_u32(&dxbc, 1); fx_u32(&dxbc, 36 + 8 + fx10.len); fx_u32(&dxbc, 1); fx_u32(&dxbc, 36);
    fx_bytes(&dxbc, "FX10", 4); fx_u32(&dxbc, fx10.len); fx_bytes(&dxbc, fx10.buf, fx10.len);

    for (int i = 0; i < 102; i++) g_md10_dev_vtbl[i] = (void *)md10_noop;
    g_md10_dev_vtbl[0] = (void *)md10_qi; g_md10_dev_vtbl[1] = (void *)md10_ar; g_md10_dev_vtbl[2] = (void *)md10_rl;
    MockD10Obj dev = { g_md10_dev_vtbl, 1 };

    ID3D10Effect *fx = NULL;
    HRESULT hr = fnFx(dxbc.buf, dxbc.len, 0, &dev, NULL, (void **)&fx);
    CHECK(hr == S_OK && fx != NULL, "H20-S2-39: CreateEffectFromMemory hr=%#lx", (unsigned long)hr);
    if (fx) {
        /* 1. SRV array > 4096 elements */
        ID3D10EffectVariable *vt = ID3D10Effect_GetVariableByName(fx, "tex_big");
        ID3D10EffectShaderResourceVariable *srvv = ID3D10EffectVariable_AsShaderResource(vt);
        MockD10Obj srv = { g_md10_obj_vtbl, 1 };
        ID3D10ShaderResourceView *in_p = (ID3D10ShaderResourceView *)&srv;
        ID3D10ShaderResourceView *out_p = NULL;
        hr = ID3D10EffectShaderResourceVariable_SetResourceArray(srvv, &in_p, 4500, 1);
        CHECK(hr == S_OK, "H20-S2-39a: SetResourceArray(idx=4500 > 4096) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK) {
            hr = ID3D10EffectShaderResourceVariable_GetResourceArray(srvv, &out_p, 4500, 1);
            CHECK(hr == S_OK && out_p == in_p, "H20-S2-39a: GetResourceArray(idx=4500) hr=%#lx match=%d", (unsigned long)hr, out_p == in_p);
            if (out_p) IUnknown_Release((IUnknown *)out_p);
        }

        /* 2. FXLC r[5000] register write & read */
        ID3D10EffectVariable *vb = ID3D10Effect_GetVariableByName(fx, "bs_r5000");
        ID3D10EffectBlendVariable *bsv = ID3D10EffectVariable_AsBlend(vb);
        D3D10_BLEND_DESC bd = {};
        hr = ID3D10EffectBlendVariable_GetBackingStore(bsv, 0, &bd);
        CHECK(hr == S_OK && bd.SrcBlend == D3D10_BLEND_SRC_ALPHA,
              "H20-S2-39b: FXLC r[5000] SrcBlend hr=%#lx got=%u want=5", (unsigned long)hr, (unsigned)bd.SrcBlend);

        ID3D10Effect_Release(fx);
    }
}

/* ================================================================== 14. D3DRM (H20-S2-40) */
static void test_d3drm_caps(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hrm = LoadLibraryA("d3drm.dll");
    CHECK(hdd && hrm, "ddraw & d3drm load");
    if (!hdd || !hrm) return;
    typedef HRESULT (WINAPI *pDDCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);
    typedef HRESULT (WINAPI *pRMCreate)(void **);
    pDDCreate fnDD = (pDDCreate)GetProcAddress(hdd, "DirectDrawCreate");
    pRMCreate fnRM = (pRMCreate)GetProcAddress(hrm, "Direct3DRMCreate");
    if (!fnDD || !fnRM) return;

    LPDIRECTDRAW dd = NULL;
    void *rm = NULL;
    if (fnDD(NULL, &dd, NULL) != DD_OK || !dd) return;
    IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
    DDSURFACEDESC sd = {};
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY | DDSCAPS_3DDEVICE;
    sd.dwWidth = 16; sd.dwHeight = 16;
    LPDIRECTDRAWSURFACE surf = NULL;
    if (IDirectDraw_CreateSurface(dd, &sd, &surf, NULL) == DD_OK && surf && fnRM(&rm) == S_OK && rm) {
        typedef HRESULT (WINAPI *fn_cdfs)(void *, GUID *, void *, void *, void **);
        typedef HRESULT (WINAPI *fn_hr_1p)(void *, void **);
        typedef HRESULT (WINAPI *fn_caps)(void *, void *, void *);
        typedef HRESULT (WINAPI *fn_stats)(void *, void *);
        typedef HRESULT (WINAPI *fn_create_eb)(void *, void *, void **, void *);
        typedef HRESULT (WINAPI *fn_lock_eb)(void *, void *);
        void *rmdev = NULL, *d3d1 = NULL;
        /* IDirect3DRM::CreateDeviceFromSurface is slot 15; IDirect3DRMDevice::GetDirect3DDevice is slot 33 */
        if (((fn_cdfs)(*(void ***)rm)[15])(rm, NULL, dd, surf, &rmdev) == S_OK && rmdev) {
            if (((fn_hr_1p)(*(void ***)rmdev)[33])(rmdev, &d3d1) == S_OK && d3d1) {
                /* IDirect3DDevice (V1): slot 4=GetCaps, slot 6=CreateExecuteBuffer, slot 7=GetStats */
                BYTE *caps_buf = (BYTE *)calloc(1, 8192);
                DWORD sz_c = 8192;
                memcpy(caps_buf, &sz_c, 4);
                HRESULT hr = ((fn_caps)(*(void ***)d3d1)[4])(d3d1, caps_buf, NULL);
                CHECK(hr == S_OK, "H20-S2-40a: IDirect3DDevice::GetCaps(sz=8192 > 4096) hr=%#lx", (unsigned long)hr);
                free(caps_buf);

                BYTE *stats_buf = (BYTE *)calloc(1, 2048);
                DWORD sz_s = 2048;
                memcpy(stats_buf, &sz_s, 4);
                hr = ((fn_stats)(*(void ***)d3d1)[7])(d3d1, stats_buf);
                CHECK(hr == S_OK, "H20-S2-40b: IDirect3DDevice::GetStats(sz=2048 > 1024) hr=%#lx", (unsigned long)hr);
                free(stats_buf);

                struct { DWORD dwSize, dwFlags, dwCaps, dwBufferSize; void *lpData; } ebd = {};
                ebd.dwSize = sizeof ebd;
                ebd.dwBufferSize = 17u * 1024u * 1024u;
                void *eb = NULL;
                hr = ((fn_create_eb)(*(void ***)d3d1)[6])(d3d1, &ebd, &eb, NULL);
                CHECK(hr == S_OK && eb != NULL, "H20-S2-40c: CreateExecuteBuffer(17 MiB > 16 MiB) hr=%#lx", (unsigned long)hr);
                if (eb) {
                    struct { DWORD dwSize, dwFlags, dwCaps, dwBufferSize; void *lpData; } lkd = {};
                    lkd.dwSize = sizeof lkd;
                    CHECK(((fn_lock_eb)(*(void ***)eb)[4])(eb, &lkd) == S_OK && lkd.dwBufferSize == 17u * 1024u * 1024u && lkd.lpData != NULL,
                          "H20-S2-40c: ExecBuf::Lock sz=%lu ptr=%p", (unsigned long)lkd.dwBufferSize, lkd.lpData);
                    IUnknown_Release((IUnknown *)eb);
                }

                /* Unsatisfiable 32-bit OOM check on i386 (and no abort on x64) */
#ifndef __x86_64__
                ebd.dwBufferSize = 0xFFFFFFFFu;
                eb = NULL;
                hr = ((fn_create_eb)(*(void ***)d3d1)[6])(d3d1, &ebd, &eb, NULL);
                CHECK(hr == E_OUTOFMEMORY && eb == NULL, "H20-S2-40d: CreateExecuteBuffer(4 GiB i386) -> E_OUTOFMEMORY got=%#lx", (unsigned long)hr);
#endif
                IUnknown_Release((IUnknown *)d3d1);
            }
            IUnknown_Release((IUnknown *)rmdev);
        }
        IUnknown_Release((IUnknown *)rm);
    }
    if (surf) IDirectDrawSurface_Release(surf);
    IDirectDraw_Release(dd);
}

/* ================================================================== 15. DirectML (H20-S2-41) */
static const GUID kIID_D3D12Dev = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_DMLDev   = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID kIID_DMLOp    = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };

typedef struct MockD12Dev { void **lpVtbl; } MockD12Dev;
static HRESULT WINAPI md12_qi(void *p, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_D3D12Dev)) { *o = p; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md12_ar(void *p) { (void)p; return 1; }
static ULONG WINAPI md12_rl(void *p) { (void)p; return 1; }
static void *g_md12_vtbl[3] = { (void *)md12_qi, (void *)md12_ar, (void *)md12_rl };

static void test_directml_caps(void)
{
    HMODULE hdml = LoadLibraryA("DirectML.dll");
    CHECK(hdml != NULL, "DirectML load");
    if (!hdml) return;
    typedef HRESULT (WINAPI *pDMLCreate)(void *, UINT32, REFIID, void **);
    pDMLCreate fnCreate = (pDMLCreate)GetProcAddress(hdml, "DMLCreateDevice");
    CHECK(fnCreate != NULL, "DMLCreateDevice");
    if (!fnCreate) return;

    MockD12Dev d12 = { g_md12_vtbl };
    void *dev = NULL;
    CHECK(fnCreate(&d12, 0, &kIID_DMLDev, &dev) == S_OK && dev, "DMLCreateDevice");
    if (!dev) return;

    /* Tensor with 1024 * 65537 = 67,109,888 elements (> old 64M = 67,108,864 cap), UINT8 (1 B/elem -> ~64 MiB fits i386 & x64) */
    struct { UINT32 dt, fl, nd; const UINT32 *sz, *st; UINT64 tot; UINT32 base_align; } btd = {};
    UINT32 sizes[4] = { 1, 1, 1024, 65537 };
    btd.dt = 5 /* DML_TENSOR_DATA_TYPE_UINT8 */;
    btd.nd = 4;
    btd.sz = sizes;
    btd.tot = 67109888ULL;
    struct { UINT32 Type; const void *Desc; } td = { 1 /* BUFFER */, &btd };
    struct { const void *In; const void *Out; const void *ScaleBias; } id_desc = { &td, &td, NULL };
    struct { UINT32 Type; const void *Desc; } op_desc = { 1 /* DML_OP_ELEMENT_WISE_IDENTITY */, &id_desc };

    typedef HRESULT (WINAPI *pCreateOp)(void *, const void *, REFIID, void **);
    /* IDMLDevice::CreateOperator is slot 8 */
    void *op = NULL;
    HRESULT hr = ((pCreateOp)(*(void ***)dev)[8])(dev, &op_desc, &kIID_DMLOp, &op);
    CHECK(hr == S_OK && op != NULL, "H20-S2-41: CreateOperator(67,109,888 elems > 64M cap) hr=%#lx", (unsigned long)hr);
    if (op) IUnknown_Release((IUnknown *)op);

#ifdef __x86_64__
    /* Also verify > UINT32_MAX elements (5,000,000,000 UINT8 elems) parses cleanly without 32-bit stride overflow on x64 */
    UINT32 sizes64[4] = { 2, 1, 50000, 50000 }; /* 5,000,000,000 > 2^32 */
    btd.sz = sizes64;
    btd.tot = 5000000000ULL;
    op = NULL;
    hr = ((pCreateOp)(*(void ***)dev)[8])(dev, &op_desc, &kIID_DMLOp, &op);
    CHECK(hr == S_OK && op != NULL, "H20-S2-41: CreateOperator(5B elems > UINT32_MAX stride) hr=%#lx", (unsigned long)hr);
    if (op) IUnknown_Release((IUnknown *)op);
#endif

    /* Group S1 regression: DML_OP_VALUE_SCALE_2D ChannelCount vs input channel dim with Bias == NULL */
    {
        UINT32 vs_sizes[4] = { 1, 2, 1, 2 };
        struct { UINT32 dt, fl, nd; const UINT32 *sz, *st; UINT64 tot; UINT32 base_align; } vs_btd = {};
        vs_btd.dt = 1 /* FLOAT32 */; vs_btd.nd = 4; vs_btd.sz = vs_sizes; vs_btd.tot = 16;
        struct { UINT32 Type; const void *Desc; } vs_td = { 1 /* BUFFER */, &vs_btd };
        struct { const void *In; const void *Out; float Scale; UINT32 ChannelCount; const float *Bias; } vs_d = { &vs_td, &vs_td, 1.0f, 0u, NULL };
        struct { UINT32 Type; const void *Desc; } vs_od = { 65 /* DML_OP_VALUE_SCALE_2D */, &vs_d };

        op = NULL;
        hr = ((pCreateOp)(*(void ***)dev)[8])(dev, &vs_od, &kIID_DMLOp, &op);
        CHECK(hr == S_OK && op != NULL, "S1: VALUE_SCALE_2D(ChannelCount=0, Bias=NULL) hr=%#lx", (unsigned long)hr);
        if (op) IUnknown_Release((IUnknown *)op);

        vs_d.ChannelCount = 2u; op = NULL;
        hr = ((pCreateOp)(*(void ***)dev)[8])(dev, &vs_od, &kIID_DMLOp, &op);
        CHECK(hr == S_OK && op != NULL, "S1: VALUE_SCALE_2D(ChannelCount=2, Bias=NULL) hr=%#lx", (unsigned long)hr);
        if (op) IUnknown_Release((IUnknown *)op);

        vs_d.ChannelCount = 3u; op = NULL;
        hr = ((pCreateOp)(*(void ***)dev)[8])(dev, &vs_od, &kIID_DMLOp, &op);
        CHECK(hr == E_INVALIDARG && op == NULL, "S1: VALUE_SCALE_2D(ChannelCount=3 > sizes[1]=2, Bias=NULL) hr=%#lx", (unsigned long)hr);
        if (op) IUnknown_Release((IUnknown *)op);

        UINT32 vs_big[4] = { 1, 70000, 1, 1 };
        vs_btd.sz = vs_big; vs_btd.tot = 70000ULL * 4ULL;
        vs_d.ChannelCount = 70000u; op = NULL;
        hr = ((pCreateOp)(*(void ***)dev)[8])(dev, &vs_od, &kIID_DMLOp, &op);
        CHECK(hr == S_OK && op != NULL, "S1: VALUE_SCALE_2D(ChannelCount=70000 == sizes[1], Bias=NULL) hr=%#lx", (unsigned long)hr);
        if (op) IUnknown_Release((IUnknown *)op);
    }

    IUnknown_Release((IUnknown *)dev);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_gdiplus_caps();
    test_d2d1_svg_stream();
    test_dwrite_caps();
    test_wic_caps();
    test_xps_stream();
    test_d3dkmt_smoke();
    test_d3dcompiler_trace();
    test_d3d10_caps();
    test_d3drm_caps();
    test_directml_caps();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H20_S2_GFX_P2_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H20_S2_GFX_P2_1440 OK\n");
    return 0;
}
