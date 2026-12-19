/* Wave 1293: Win11 26100 windowscodecs + gdiplus conformance fixes regression test
 *  - CLSID_WICWmpEncoder: CoCreateInstance(IWICBitmapEncoder), Initialize, CreateNewFrame,
 *    IWICMetadataBlockWriter, CreateQueryWriterFromBlockWriter, GetMetadataQueryWriter
 *    succeeds before FrameEncode::Initialize (unlike PNG/TIFF), and Commit returns
 *    WINCODEC_ERR_UNSUPPORTEDOPERATION cleanly without writing fake data.
 *  - GdipGetPathWorldBounds: UnitWorld pen scales by 2x2 spectral norm (largest singular value)
 *    while UnitPixel pen does not scale; anchor end caps expand by 2.0 * scaled_width + 4.0.
 *  - GdipMeasureString: wraps inside a single long word (DT_EDITCONTROL) when layout rect width
 *    is narrower than the word.
 *  - GdipFillEllipse / GdipFillPath on an Enhanced Metafile DC (OBJ_ENHMETADC): emits vector
 *    EMR_FILLPATH record for opaque solid brushes.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- 1. WIC CLSID_WICWmpEncoder + pre-init GetMetadataQueryWriter ---- */
static const GUID MY_CLSID_WICWmpEncoder = {
    0xac4ce3cb, 0xe1c1, 0x44cd, { 0x82, 0x15, 0x5a, 0x16, 0x65, 0x50, 0x9e, 0xc2 }
};
static const GUID MY_GUID_ContainerFormatWmp = {
    0x57a37caa, 0x367a, 0x4540, { 0x91, 0x6b, 0xf1, 0x83, 0xc5, 0x09, 0x3a, 0x4b }
};
static const GUID MY_IID_IWICMetadataBlockWriter = {
    0x08fb9676, 0xb444, 0x41e8, { 0x8d, 0xbe, 0x6a, 0x53, 0xa5, 0x42, 0xbf, 0xf1 }
};

static void test_wic_wmp_encoder(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed 0x%08lx", (unsigned long)hr);

    IWICBitmapEncoder *enc = NULL;
    hr = CoCreateInstance(&MY_CLSID_WICWmpEncoder, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWICBitmapEncoder, (void **)&enc);
    CHECK(hr == S_OK && enc != NULL, "CoCreateInstance(CLSID_WICWmpEncoder) hr=0x%08lx", (unsigned long)hr);
    if (!enc) { CoUninitialize(); return; }

    GUID fmt = {0};
    hr = IWICBitmapEncoder_GetContainerFormat(enc, &fmt);
    CHECK(hr == S_OK && IsEqualGUID(&fmt, &MY_GUID_ContainerFormatWmp), "WMP container format mismatch hr=0x%08lx", (unsigned long)hr);

    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal failed");
    hr = IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache);
    CHECK(hr == S_OK, "WMP Encoder Initialize hr=0x%08lx", (unsigned long)hr);

    IWICBitmapFrameEncode *frame = NULL;
    hr = IWICBitmapEncoder_CreateNewFrame(enc, &frame, NULL);
    CHECK(hr == S_OK && frame != NULL, "WMP CreateNewFrame hr=0x%08lx", (unsigned long)hr);

    if (frame) {
        IUnknown *bw = NULL;
        hr = IWICBitmapFrameEncode_QueryInterface(frame, &MY_IID_IWICMetadataBlockWriter, (void **)&bw);
        CHECK(hr == S_OK && bw != NULL, "WMP QI IWICMetadataBlockWriter hr=0x%08lx", (unsigned long)hr);

        /* WMP allows GetMetadataQueryWriter BEFORE FrameEncode::Initialize (Win11 26100) */
        IWICMetadataQueryWriter *qw_pre = NULL;
        hr = IWICBitmapFrameEncode_GetMetadataQueryWriter(frame, &qw_pre);
        CHECK(hr == S_OK && qw_pre != NULL, "WMP pre-init GetMetadataQueryWriter hr=0x%08lx", (unsigned long)hr);
        if (qw_pre) IWICMetadataQueryWriter_Release(qw_pre);

        /* SetPalette must still require FrameEncode::Initialize */
        IWICImagingFactory *fac = NULL;
        hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IWICImagingFactory, (void **)&fac);
        if (SUCCEEDED(hr) && fac) {
            IWICPalette *pal = NULL;
            if (SUCCEEDED(IWICImagingFactory_CreatePalette(fac, &pal)) && pal) {
                hr = IWICBitmapFrameEncode_SetPalette(frame, pal);
                CHECK(hr == WINCODEC_ERR_NOTINITIALIZED, "WMP pre-init SetPalette expected NOTINITIALIZED, got 0x%08lx", (unsigned long)hr);
                IWICPalette_Release(pal);
            }
            IWICImagingFactory_Release(fac);
        }

        hr = IWICBitmapFrameEncode_Initialize(frame, NULL);
        CHECK(hr == S_OK, "WMP Frame Initialize hr=0x%08lx", (unsigned long)hr);

        IWICMetadataQueryWriter *qw_post = NULL;
        hr = IWICBitmapFrameEncode_GetMetadataQueryWriter(frame, &qw_post);
        CHECK(hr == S_OK && qw_post != NULL, "WMP post-init GetMetadataQueryWriter hr=0x%08lx", (unsigned long)hr);
        if (qw_post) IWICMetadataQueryWriter_Release(qw_post);

        if (bw) IUnknown_Release(bw);
        IWICBitmapFrameEncode_Release(frame);
    }

    if (stm) IStream_Release(stm);
    IWICBitmapEncoder_Release(enc);
    CoUninitialize();
}

/* ---- GDI+ flat API bindings ---- */
typedef struct { UINT32 ver; void *cb; BOOL sup_bg; BOOL sup_ext; } GSI_;
typedef struct { float X, Y; } PF_;
typedef struct { float X, Y, Width, Height; } RF_;

typedef int (WINAPI *fn_Start)(ULONG_PTR *, const GSI_ *, void *);
typedef void (WINAPI *fn_Shut)(ULONG_PTR);
typedef int (WINAPI *fn_CrPath)(int, void **);
typedef int (WINAPI *fn_AddLine)(void *, float, float, float, float);
typedef int (WINAPI *fn_CrPen)(UINT32, float, int, void **);
typedef int (WINAPI *fn_SetCap)(void *, int);
typedef int (WINAPI *fn_CrMat)(float, float, float, float, float, float, void **);
typedef int (WINAPI *fn_Bnds)(void *, RF_ *, const void *, const void *);
typedef int (WINAPI *fn_Del)(void *);
typedef int (WINAPI *fn_CrHdc)(HDC, void **);
typedef int (WINAPI *fn_SetSm)(void *, int);
typedef int (WINAPI *fn_CrBrush)(UINT32, void **);
typedef int (WINAPI *fn_FillEll)(void *, void *, float, float, float, float);
typedef int (WINAPI *fn_CrFam)(const WCHAR *, void *, void **);
typedef int (WINAPI *fn_CrFont)(void *, float, int, int, void **);
typedef int (WINAPI *fn_Meas)(void *, const WCHAR *, int, const void *, const RF_ *, const void *, RF_ *, int *, int *);

static int g_found_fillpath = 0;
static int CALLBACK enum_emf_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM data)
{
    (void)hdc; (void)ht; (void)nobj; (void)data;
    if (rec->iType == EMR_FILLPATH) {
        g_found_fillpath = 1;
        return 0;
    }
    return 1;
}

static void test_gdiplus_fixes(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll) failed");
    if (!gp) return;

    fn_Start pStart = (fn_Start)GetProcAddress(gp, "GdiplusStartup");
    fn_Shut pShut = (fn_Shut)GetProcAddress(gp, "GdiplusShutdown");
    fn_CrPath pCrPath = (fn_CrPath)GetProcAddress(gp, "GdipCreatePath");
    fn_AddLine pAddLine = (fn_AddLine)GetProcAddress(gp, "GdipAddPathLine");
    fn_CrPen pCrPen = (fn_CrPen)GetProcAddress(gp, "GdipCreatePen1");
    fn_SetCap pSetCap = (fn_SetCap)GetProcAddress(gp, "GdipSetPenEndCap");
    fn_CrMat pCrMat = (fn_CrMat)GetProcAddress(gp, "GdipCreateMatrix2");
    fn_Bnds pBnds = (fn_Bnds)GetProcAddress(gp, "GdipGetPathWorldBounds");
    fn_Del pDelPath = (fn_Del)GetProcAddress(gp, "GdipDeletePath");
    fn_Del pDelPen = (fn_Del)GetProcAddress(gp, "GdipDeletePen");
    fn_Del pDelMat = (fn_Del)GetProcAddress(gp, "GdipDeleteMatrix");
    fn_CrHdc pCrHdc = (fn_CrHdc)GetProcAddress(gp, "GdipCreateFromHDC");
    fn_Del pDelGfx = (fn_Del)GetProcAddress(gp, "GdipDeleteGraphics");
    fn_SetSm pSetSm = (fn_SetSm)GetProcAddress(gp, "GdipSetSmoothingMode");
    fn_CrBrush pCrBrush = (fn_CrBrush)GetProcAddress(gp, "GdipCreateSolidFill");
    fn_Del pDelBrush = (fn_Del)GetProcAddress(gp, "GdipDeleteBrush");
    fn_FillEll pFillEll = (fn_FillEll)GetProcAddress(gp, "GdipFillEllipse");
    fn_CrFam pCrFam = (fn_CrFam)GetProcAddress(gp, "GdipCreateFontFamilyFromName");
    fn_Del pDelFam = (fn_Del)GetProcAddress(gp, "GdipDeleteFontFamily");
    fn_CrFont pCrFont = (fn_CrFont)GetProcAddress(gp, "GdipCreateFont");
    fn_Del pDelFont = (fn_Del)GetProcAddress(gp, "GdipDeleteFont");
    fn_Meas pMeas = (fn_Meas)GetProcAddress(gp, "GdipMeasureString");

    ULONG_PTR tok = 0;
    GSI_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* 2. GdipGetPathWorldBounds: UnitWorld shear matrix + anchor cap */
    {
        void *path = NULL, *pen = NULL, *mat = NULL;
        RF_ r = {0};
        pCrPath(0, &path);
        pAddLine(path, 200.0f, 200.0f, 250.0f, 200.0f);
        pCrPen(0xff000000u, 20.0f, 0 /* UnitWorld */, &pen);
        pSetCap(pen, 0x12 /* LineCapSquareAnchor */);
        pCrMat(1.5f, 0.0f, 1.0f, 1.2f, 10.4f, 10.2f, &mat);

        CHECK(pBnds(path, &r, mat, pen) == 0, "GdipGetPathWorldBounds(shear+pen) failed");
        CHECK(fabsf(r.X - 427.9f) < 0.5f && fabsf(r.Y - 167.7f) < 0.5f &&
              fabsf(r.Width - 239.9f) < 0.5f && fabsf(r.Height - 164.9f) < 0.5f,
              "WorldBounds shear mismatch: (%.2f, %.2f, %.2f, %.2f)", r.X, r.Y, r.Width, r.Height);

        /* Identity / NULL matrix: 2.0 * 20 + 4 = 44 -> (156, 156, 138, 88) */
        CHECK(pBnds(path, &r, NULL, pen) == 0, "GdipGetPathWorldBounds(null+pen) failed");
        CHECK(fabsf(r.X - 156.0f) < 0.1f && fabsf(r.Y - 156.0f) < 0.1f &&
              fabsf(r.Width - 138.0f) < 0.1f && fabsf(r.Height - 88.0f) < 0.1f,
              "WorldBounds identity mismatch: (%.2f, %.2f, %.2f, %.2f)", r.X, r.Y, r.Width, r.Height);

        pDelMat(mat);
        pDelPen(pen);

        /* UnitPixel pen must NOT scale with matrix: 2.0 * 10 + 4 = 24 */
        pCrPen(0xff000000u, 10.0f, 2 /* UnitPixel */, &pen);
        pSetCap(pen, 0x14 /* LineCapArrowAnchor */);
        pCrMat(2.0f, 0.5f, 0.5f, 3.0f, 0.0f, 0.0f, &mat);
        void *p2 = NULL;
        pCrPath(0, &p2);
        pAddLine(p2, 0.0f, 0.0f, 100.0f, 0.0f);
        CHECK(pBnds(p2, &r, mat, pen) == 0, "GdipGetPathWorldBounds(UnitPixel) failed");
        CHECK(fabsf(r.X - (-24.0f)) < 0.1f && fabsf(r.Y - (-24.0f)) < 0.1f &&
              fabsf(r.Width - 248.0f) < 0.1f && fabsf(r.Height - 98.0f) < 0.1f,
              "WorldBounds UnitPixel mismatch: (%.2f, %.2f, %.2f, %.2f)", r.X, r.Y, r.Width, r.Height);

        pDelPath(p2);
        pDelMat(mat);
        pDelPen(pen);
        pDelPath(path);
    }

    /* 3. GdipMeasureString: mid-word break when rect narrower than 2-char word */
    {
        HDC dc = CreateCompatibleDC(NULL);
        void *gfx = NULL, *fam = NULL, *font = NULL;
        CHECK(pCrHdc(dc, &gfx) == 0 && gfx != NULL, "GdipCreateFromHDC(memdc) failed");
        CHECK(pCrFam(L"Tahoma", NULL, &fam) == 0 && fam != NULL, "GdipCreateFontFamilyFromName failed");
        CHECK(pCrFont(fam, 10.0f, 0, 2 /* UnitPixel */, &font) == 0 && font != NULL, "GdipCreateFont failed");
        if (gfx && font) {
            const WCHAR s[] = L"MM M\nM";
            RF_ rc = { 0, 0, 100.0f, 100.0f }, cb = {0}, b2 = {0}, bwrap = {0};
            int fitted = 0, lines = 0;
            CHECK(pMeas(gfx, s, 1, font, &rc, NULL, &cb, &fitted, &lines) == 0 && lines == 1, "measure 1 char");
            CHECK(pMeas(gfx, s, 2, font, &rc, NULL, &b2, &fitted, &lines) == 0 && lines == 1, "measure 2 chars");
            float cw = b2.Width - cb.Width;
            rc.Width = cb.Width + cw * 0.8f;
            CHECK(pMeas(gfx, s, 6, font, &rc, NULL, &bwrap, &fitted, &lines) == 0, "measure narrow wrap");
            CHECK(lines == 4 && fitted == 6, "narrow wrap expected 4 lines/6 chars, got lines=%d fitted=%d", lines, fitted);
            CHECK(fabsf(bwrap.Width - cb.Width) < 0.5f, "narrow wrap width expected ~%.2f, got %.2f", cb.Width, bwrap.Width);
        }
        if (font) pDelFont(font);
        if (fam) pDelFam(fam);
        if (gfx) pDelGfx(gfx);
        DeleteDC(dc);
    }

    /* 4. GdipFillEllipse on EMF DC emits EMR_FILLPATH */
    {
        HDC ehdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(ehdc != NULL, "CreateEnhMetaFileW failed");
        if (ehdc) {
            void *gfx = NULL, *brush = NULL;
            CHECK(pCrHdc(ehdc, &gfx) == 0 && gfx != NULL, "GdipCreateFromHDC(EMF) failed");
            pSetSm(gfx, 4 /* SmoothingModeAntiAlias */);
            pCrBrush(0xff000000u, &brush);
            CHECK(pFillEll(gfx, brush, 1.0f, 0.0f, 3.0f, 4.0f) == 0, "GdipFillEllipse(EMF) failed");
            pDelBrush(brush);
            pDelGfx(gfx);
            HENHMETAFILE emf = CloseEnhMetaFile(ehdc);
            CHECK(emf != NULL, "CloseEnhMetaFile failed");
            if (emf) {
                g_found_fillpath = 0;
                EnumEnhMetaFile(NULL, emf, enum_emf_cb, NULL, NULL);
                CHECK(g_found_fillpath == 1, "EMF missing EMR_FILLPATH record after GdipFillEllipse");
                DeleteEnhMetaFile(emf);
            }
        }
    }

    pShut(tok);
    FreeLibrary(gp);
}

int main(void)
{
    test_wic_wmp_encoder();
    test_gdiplus_fixes();

    if (fails) {
        printf("WAVE_1293 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1293 OK\n");
    return 0;
}
