/*
 * Wave 1332 regression test: gdi32 (metafile + font) & gdiplus (metafile + font)
 * Win11 10.0.26100 closure + Pass-4 gdi_text guest-pointer probing.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- GDI+ minimal flat API declarations ---- */
typedef int GpStatus;
typedef struct GpGraphics GpGraphics;
typedef struct GpPen GpPen;
typedef struct GpBrush GpBrush;
typedef struct GpSolidFill GpSolidFill;
typedef struct GpLineGradient GpLineGradient;
typedef struct GpImage GpImage;
typedef struct GpBitmap GpBitmap;
typedef struct GpMetafile GpMetafile;
typedef struct GpFontFamily GpFontFamily;
typedef struct GpFont GpFont;
typedef struct GpMatrix GpMatrix;
typedef struct { float X, Y; } GpPointF;
typedef struct { float X, Y, Width, Height; } GpRectF;
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GpStartupInput;
typedef struct {
    int Type;
    UINT Size;
    UINT Version;
    UINT EmfPlusFlags;
    float DpiX;
    float DpiY;
    INT X, Y, Width, Height;
    union {
        METAHEADER WmfHeader;
        ENHMETAHEADER EmfHeader;
    };
    INT EmfPlusHeaderSize;
    INT LogicalDpiX;
    INT LogicalDpiY;
} GpMetafileHeader;

typedef GpStatus (WINAPI *pGdiplusStartup_t)(ULONG_PTR *, const GpStartupInput *, void *);
typedef void     (WINAPI *pGdiplusShutdown_t)(ULONG_PTR);
typedef GpStatus (WINAPI *pGdipCreateFontFamilyFromName_t)(const WCHAR *, void *, GpFontFamily **);
typedef GpStatus (WINAPI *pGdipDeleteFontFamily_t)(GpFontFamily *);
typedef GpStatus (WINAPI *pGdipGetCellAscent_t)(const GpFontFamily *, INT, UINT16 *);
typedef GpStatus (WINAPI *pGdipGetCellDescent_t)(const GpFontFamily *, INT, UINT16 *);
typedef GpStatus (WINAPI *pGdipGetEmHeight_t)(const GpFontFamily *, INT, UINT16 *);
typedef GpStatus (WINAPI *pGdipGetLineSpacing_t)(const GpFontFamily *, INT, UINT16 *);
typedef GpStatus (WINAPI *pGdipCreateFont_t)(const GpFontFamily *, float, INT, INT, GpFont **);
typedef GpStatus (WINAPI *pGdipDeleteFont_t)(GpFont *);
typedef GpStatus (WINAPI *pGdipCreateBitmapFromScan0_t)(INT, INT, INT, INT, BYTE *, GpBitmap **);
typedef GpStatus (WINAPI *pGdipGetImageGraphicsContext_t)(GpImage *, GpGraphics **);
typedef GpStatus (WINAPI *pGdipDeleteGraphics_t)(GpGraphics *);
typedef GpStatus (WINAPI *pGdipDisposeImage_t)(GpImage *);
typedef GpStatus (WINAPI *pGdipCreateMatrix2_t)(float, float, float, float, float, float, GpMatrix **);
typedef GpStatus (WINAPI *pGdipDeleteMatrix_t)(GpMatrix *);
typedef GpStatus (WINAPI *pGdipMeasureDriverString_t)(GpGraphics *, const UINT16 *, INT, const GpFont *, const GpPointF *, INT, const GpMatrix *, GpRectF *);
typedef GpStatus (WINAPI *pGdipRecordMetafile_t)(HDC, INT, const GpRectF *, INT, const WCHAR *, GpMetafile **);
typedef GpStatus (WINAPI *pGdipGetMetafileHeaderFromMetafile_t)(GpMetafile *, GpMetafileHeader *);
typedef GpStatus (WINAPI *pGdipGetDC_t)(GpGraphics *, HDC *);
typedef GpStatus (WINAPI *pGdipReleaseDC_t)(GpGraphics *, HDC);
typedef GpStatus (WINAPI *pGdipGraphicsClear_t)(GpGraphics *, DWORD);
typedef GpStatus (WINAPI *pGdipCreateSolidFill_t)(DWORD, GpSolidFill **);
typedef GpStatus (WINAPI *pGdipCreateLineBrush_t)(const GpPointF *, const GpPointF *, DWORD, DWORD, INT, GpLineGradient **);
typedef GpStatus (WINAPI *pGdipDeleteBrush_t)(GpBrush *);
typedef GpStatus (WINAPI *pGdipFillRectangle_t)(GpGraphics *, GpBrush *, float, float, float, float);
typedef GpStatus (WINAPI *pGdipCreatePen1_t)(DWORD, float, INT, GpPen **);
typedef GpStatus (WINAPI *pGdipDeletePen_t)(GpPen *);
typedef GpStatus (WINAPI *pGdipDrawLines_t)(GpGraphics *, GpPen *, const GpPointF *, INT);
typedef GpStatus (WINAPI *pGdipSaveGraphics_t)(GpGraphics *, UINT *);
typedef GpStatus (WINAPI *pGdipRestoreGraphics_t)(GpGraphics *, UINT);
typedef GpStatus (WINAPI *pGdipSetClipRect_t)(GpGraphics *, float, float, float, float, INT);
typedef GpStatus (WINAPI *pGdipResetClip_t)(GpGraphics *);
typedef GpStatus (WINAPI *pGdipDrawImageRect_t)(GpGraphics *, GpImage *, float, float, float, float);
typedef GpStatus (WINAPI *pGdipBitmapGetPixel_t)(GpBitmap *, INT, INT, DWORD *);
typedef BOOL (CALLBACK *EnumMetafileProc_t)(INT, UINT, UINT, const BYTE *, void *);
typedef GpStatus (WINAPI *pGdipEnumerateMetafileDestPoint_t)(GpGraphics *, const GpMetafile *, const GpPointF *, EnumMetafileProc_t, void *, const void *);
typedef GpStatus (WINAPI *pGdipPlayMetafileRecord_t)(const GpMetafile *, INT, UINT, UINT, const BYTE *);
typedef GpStatus (WINAPI *pGdipGetHemfFromMetafile_t)(GpMetafile *, HENHMETAFILE *);
typedef GpStatus (WINAPI *pGdipConvertToEmfPlus_t)(const GpGraphics *, GpMetafile *, INT *, INT, const WCHAR *, GpMetafile **);

/* ---- 1. gdi32:metafile regression checks ---- */
static jmp_buf bad_ptr_jb;
static volatile LONG bad_ptr_armed;
static LONG CALLBACK bad_ptr_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !InterlockedExchange(&bad_ptr_armed, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(bad_ptr_jb, 1);
}
static void test_gdi32_metafile(void)
{
    /* WMF write-only DC semantics */
    HDC wdc = CreateMetaFileA(NULL);
    CHECK(wdc != NULL, "CreateMetaFileA failed");
    if (wdc) {
        CHECK(GetBkMode(wdc) == 0, "WMF GetBkMode got %d", GetBkMode(wdc));
        CHECK(GetTextColor(wdc) == CLR_INVALID, "WMF GetTextColor got 0x%lx", (unsigned long)GetTextColor(wdc));
        CHECK(GetCurrentObject(wdc, OBJ_PEN) == NULL, "WMF GetCurrentObject should be NULL");
        CHECK(SaveDC(wdc) == 1, "WMF SaveDC should return 1");
        CHECK(RestoreDC(wdc, -1) == TRUE, "WMF RestoreDC should succeed");
        CHECK(SetDCBrushColor(wdc, RGB(1, 2, 3)) == CLR_INVALID, "WMF SetDCBrushColor should return CLR_INVALID");
        HPALETTE hpal = (HPALETTE)GetStockObject(DEFAULT_PALETTE);
        CHECK(SelectPalette(wdc, hpal, FALSE) == (HPALETTE)(uintptr_t)1, "WMF SelectPalette should return 1");
        CHECK(RealizePalette(wdc) == 1, "WMF RealizePalette should return 1");
        HMETAFILE hmf = CloseMetaFile(wdc);
        CHECK(hmf != NULL, "CloseMetaFile failed");
        if (hmf) {
            UINT sz = GetMetaFileBitsEx(hmf, 0, NULL);
            CHECK(sz > 0, "GetMetaFileBitsEx size 0");
            BYTE *bits = (BYTE *)malloc(sz);
            if (bits) {
                GetMetaFileBitsEx(hmf, sz, bits);
                HENHMETAFILE hemf = SetWinMetaFileBits(sz, bits, NULL, NULL);
                CHECK(hemf != NULL, "SetWinMetaFileBits failed");
                if (hemf) DeleteEnhMetaFile(hemf);
                free(bits);
            }
            DeleteMetaFile(hmf);
        }
    }

    /* SetEnhMetaFileBits error handling + bad guest pointer probing */
    SetLastError(0);
    BYTE tiny[16] = { 0 };
    HENHMETAFILE bad_emf = SetEnhMetaFileBits(sizeof(tiny), tiny);
    CHECK(bad_emf == NULL && GetLastError() == ERROR_INVALID_DATA,
          "SetEnhMetaFileBits tiny: ret=%p gle=%lu", (void *)bad_emf, (unsigned long)GetLastError());
    SetLastError(0);
    bad_emf = SetEnhMetaFileBits(16, (const BYTE *)(uintptr_t)1);
    CHECK(bad_emf == NULL && GetLastError() == ERROR_INVALID_DATA,
          "SetEnhMetaFileBits bad ptr (16): ret=%p gle=%lu", (void *)bad_emf, (unsigned long)GetLastError());
    SetLastError(0);
    bad_emf = SetEnhMetaFileBits(128, (const BYTE *)(uintptr_t)1);
    CHECK(bad_emf == NULL && GetLastError() == ERROR_INVALID_DATA,
          "SetEnhMetaFileBits bad ptr (128): ret=%p gle=%lu", (void *)bad_emf, (unsigned long)GetLastError());

    /* EMF SaveDC/RestoreDC, WorldTransform, ClipRgn, DCBrushColor, PatternBrush, ExtCreatePen */
    RECT frame = { 0, 0, 1693, 1693 };   /* 64x64 px at 96 DPI (64 * 2540 / 96) */
    HDC edc = CreateEnhMetaFileA(NULL, NULL, &frame, NULL);
    CHECK(edc != NULL, "CreateEnhMetaFileA failed");
    if (edc) {
        int s1 = SaveDC(edc);
        int s2 = SaveDC(edc);
        CHECK(s1 == 1 && s2 == 2, "EMF SaveDC levels %d %d", s1, s2);
        SetGraphicsMode(edc, GM_ADVANCED);
        XFORM xf = { 2.0f, 0.0f, 0.0f, 2.0f, 10.0f, 20.0f };
        CHECK(SetWorldTransform(edc, &xf), "EMF SetWorldTransform failed");
        SelectObject(edc, GetStockObject(DC_BRUSH));
        SelectObject(edc, GetStockObject(DC_PEN));
        SetDCBrushColor(edc, RGB(0x20, 0x40, 0x80));
        SetDCPenColor(edc, RGB(0x80, 0x40, 0x20));
        HRGN rgn = CreateRectRgn(0, 0, 50, 50);
        ExtSelectClipRgn(edc, rgn, RGN_COPY);
        DeleteObject(rgn);
        float old_miter = 0;
        SetMiterLimit(edc, 5.0f, &old_miter);
        SetICMMode(edc, ICM_OFF);
        Rectangle(edc, 2, 2, 12, 12);
        CHECK(RestoreDC(edc, 1), "EMF RestoreDC(1) failed");

        /* Pattern brush */
        BYTE pat_bits[8] = { 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55 };
        HBITMAP hbmp = CreateBitmap(8, 8, 1, 1, pat_bits);
        HBRUSH pbr = CreatePatternBrush(hbmp);
        SelectObject(edc, pbr);
        PatBlt(edc, 0, 0, 8, 8, PATCOPY);
        SelectObject(edc, GetStockObject(WHITE_BRUSH));
        DeleteObject(pbr);
        DeleteObject(hbmp);

        /* Color 32bpp pattern brush (must serialize as EMR_CREATEDIBPATTERNBRUSHPT, not mono) */
        {
            BITMAPINFO cbmi = {};
            cbmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            cbmi.bmiHeader.biWidth = 8;
            cbmi.bmiHeader.biHeight = -8;
            cbmi.bmiHeader.biPlanes = 1;
            cbmi.bmiHeader.biBitCount = 32;
            DWORD *cpx = NULL;
            HBITMAP cbmp = CreateDIBSection(NULL, &cbmi, DIB_RGB_COLORS, (void **)&cpx, NULL, 0);
            if (cbmp && cpx) {
                for (int i = 0; i < 64; i++) cpx[i] = 0x0010A0E0u;   /* RGB(0x10, 0xA0, 0xE0) in 0x00RRGGBB */
                HBRUSH cbr = CreatePatternBrush(cbmp);
                SelectObject(edc, cbr);
                PatBlt(edc, 48, 0, 12, 12, PATCOPY);
                SelectObject(edc, GetStockObject(WHITE_BRUSH));
                DeleteObject(cbr);
                DeleteObject(cbmp);
            }
        }

        /* FillRect with system-color brush index (COLOR_WINDOW + 1) */
        {
            RECT sys_rc = { 48, 48, 60, 60 };
            FillRect(edc, &sys_rc, (HBRUSH)(uintptr_t)(COLOR_WINDOW + 1));
        }

        HENHMETAFILE hemf = CloseEnhMetaFile(edc);
        CHECK(hemf != NULL, "CloseEnhMetaFile failed");
        if (hemf) {
            /* Play back into memory DC and verify transformed DC_BRUSH fill landed at (14..34, 24..44) */
            HDC mdc = CreateCompatibleDC(NULL);
            BITMAPINFO bmi = {};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 64;
            bmi.bmiHeader.biHeight = -64;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            DWORD *px = NULL;
            HBITMAP dib = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
            HBITMAP oldb = (HBITMAP)SelectObject(mdc, dib);
            memset(px, 0, 64 * 64 * 4);
            RECT rc = { 0, 0, 64, 64 };
            CHECK(PlayEnhMetaFile(mdc, hemf, &rc), "PlayEnhMetaFile failed");
            /* Inside transformed rect (2*2+10=14 .. 12*2+10=34, 2*2+20=24 .. 12*2+20=44): RGB(0x20,0x40,0x80) -> BGRA 0x00204080 */
            DWORD inside = px[30 * 64 + 20] & 0x00FFFFFFu;
            CHECK(inside == 0x00204080u, "EMF playback transformed DC_BRUSH pixel=0x%06lx expected 0x00204080", (unsigned long)inside);
            /* Color pattern brush playback preserves RGB(0x10,0xA0,0xE0) */
            DWORD pat_px = px[6 * 64 + 54] & 0x00FFFFFFu;
            CHECK(pat_px == 0x0010A0E0u, "EMF playback color pattern brush pixel=0x%06lx expected 0x0010A0E0", (unsigned long)pat_px);
            /* FillRect(COLOR_WINDOW + 1) matches GetSysColor(COLOR_WINDOW) */
            DWORD sc = GetSysColor(COLOR_WINDOW);
            DWORD sc_bgra = ((sc & 0xFFu) << 16) | (sc & 0xFF00u) | ((sc >> 16) & 0xFFu);
            DWORD sys_px = px[54 * 64 + 54] & 0x00FFFFFFu;
            CHECK(sys_px == sc_bgra, "EMF playback FillRect(COLOR_WINDOW+1) pixel=0x%06lx expected 0x%06lx",
                  (unsigned long)sys_px, (unsigned long)sc_bgra);
            SelectObject(mdc, oldb);
            DeleteObject(dib);
            DeleteDC(mdc);
            DeleteEnhMetaFile(hemf);
        }
    }
}

/* ---- 2. gdiplus:font + gdiplus:metafile regression checks ---- */
struct enum_mf_ctx {
    int emfplus_count;
    int saw_header;
    int saw_eof;
    int saw_fillrects;
    GpMetafile *mf;
    pGdipPlayMetafileRecord_t pPlayRec;
    GpStatus bad_ptr_st;
};

static BOOL CALLBACK enum_mf_cb(INT type, UINT flags, UINT size, const BYTE *data, void *ud)
{
    struct enum_mf_ctx *ctx = (struct enum_mf_ctx *)ud;
    (void)flags; (void)size; (void)data;
    if (type >= 0x4001 && type <= 0x403A) ctx->emfplus_count++;
    if (type == 0x4001) {
        ctx->saw_header++;
        if (ctx->pPlayRec && ctx->mf)
            ctx->bad_ptr_st = ctx->pPlayRec(ctx->mf, 0x4008 /* EmfPlusObject */, 0, 16, (const BYTE *)(uintptr_t)1);
    }
    if (type == 0x4002) ctx->saw_eof++;
    if (type == 0x400A) ctx->saw_fillrects++;
    return TRUE;
}

static void test_gdiplus(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibraryA(gdiplus.dll) failed");
    if (!hgp) return;

    pGdiplusStartup_t pStartup = (pGdiplusStartup_t)GetProcAddress(hgp, "GdiplusStartup");
    pGdiplusShutdown_t pShutdown = (pGdiplusShutdown_t)GetProcAddress(hgp, "GdiplusShutdown");
    pGdipCreateFontFamilyFromName_t pCreateFam = (pGdipCreateFontFamilyFromName_t)GetProcAddress(hgp, "GdipCreateFontFamilyFromName");
    pGdipDeleteFontFamily_t pDelFam = (pGdipDeleteFontFamily_t)GetProcAddress(hgp, "GdipDeleteFontFamily");
    pGdipGetCellAscent_t pAsc = (pGdipGetCellAscent_t)GetProcAddress(hgp, "GdipGetCellAscent");
    pGdipGetCellDescent_t pDesc = (pGdipGetCellDescent_t)GetProcAddress(hgp, "GdipGetCellDescent");
    pGdipGetEmHeight_t pEm = (pGdipGetEmHeight_t)GetProcAddress(hgp, "GdipGetEmHeight");
    pGdipGetLineSpacing_t pLS = (pGdipGetLineSpacing_t)GetProcAddress(hgp, "GdipGetLineSpacing");
    pGdipCreateFont_t pCreateFont = (pGdipCreateFont_t)GetProcAddress(hgp, "GdipCreateFont");
    pGdipDeleteFont_t pDelFont = (pGdipDeleteFont_t)GetProcAddress(hgp, "GdipDeleteFont");
    pGdipCreateBitmapFromScan0_t pCreateBmp = (pGdipCreateBitmapFromScan0_t)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    pGdipGetImageGraphicsContext_t pGetGfx = (pGdipGetImageGraphicsContext_t)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    pGdipDeleteGraphics_t pDelGfx = (pGdipDeleteGraphics_t)GetProcAddress(hgp, "GdipDeleteGraphics");
    pGdipDisposeImage_t pDispImg = (pGdipDisposeImage_t)GetProcAddress(hgp, "GdipDisposeImage");
    pGdipCreateMatrix2_t pMat2 = (pGdipCreateMatrix2_t)GetProcAddress(hgp, "GdipCreateMatrix2");
    pGdipDeleteMatrix_t pDelMat = (pGdipDeleteMatrix_t)GetProcAddress(hgp, "GdipDeleteMatrix");
    pGdipMeasureDriverString_t pMeasDrv = (pGdipMeasureDriverString_t)GetProcAddress(hgp, "GdipMeasureDriverString");
    pGdipRecordMetafile_t pRecMf = (pGdipRecordMetafile_t)GetProcAddress(hgp, "GdipRecordMetafile");
    pGdipGetMetafileHeaderFromMetafile_t pMfHdr = (pGdipGetMetafileHeaderFromMetafile_t)GetProcAddress(hgp, "GdipGetMetafileHeaderFromMetafile");
    pGdipGetDC_t pGetDC = (pGdipGetDC_t)GetProcAddress(hgp, "GdipGetDC");
    pGdipReleaseDC_t pRelDC = (pGdipReleaseDC_t)GetProcAddress(hgp, "GdipReleaseDC");
    pGdipGraphicsClear_t pClear = (pGdipGraphicsClear_t)GetProcAddress(hgp, "GdipGraphicsClear");
    pGdipCreateSolidFill_t pSolid = (pGdipCreateSolidFill_t)GetProcAddress(hgp, "GdipCreateSolidFill");
    pGdipCreateLineBrush_t pLinBr = (pGdipCreateLineBrush_t)GetProcAddress(hgp, "GdipCreateLineBrush");
    pGdipDeleteBrush_t pDelBr = (pGdipDeleteBrush_t)GetProcAddress(hgp, "GdipDeleteBrush");
    pGdipFillRectangle_t pFillRect = (pGdipFillRectangle_t)GetProcAddress(hgp, "GdipFillRectangle");
    pGdipCreatePen1_t pCreatePen = (pGdipCreatePen1_t)GetProcAddress(hgp, "GdipCreatePen1");
    pGdipDeletePen_t pDelPen = (pGdipDeletePen_t)GetProcAddress(hgp, "GdipDeletePen");
    pGdipDrawLines_t pDrawLines = (pGdipDrawLines_t)GetProcAddress(hgp, "GdipDrawLines");
    pGdipSaveGraphics_t pSaveG = (pGdipSaveGraphics_t)GetProcAddress(hgp, "GdipSaveGraphics");
    pGdipRestoreGraphics_t pRestG = (pGdipRestoreGraphics_t)GetProcAddress(hgp, "GdipRestoreGraphics");
    pGdipSetClipRect_t pClipRect = (pGdipSetClipRect_t)GetProcAddress(hgp, "GdipSetClipRect");
    pGdipResetClip_t pResetClip = (pGdipResetClip_t)GetProcAddress(hgp, "GdipResetClip");
    pGdipDrawImageRect_t pDrawImgRect = (pGdipDrawImageRect_t)GetProcAddress(hgp, "GdipDrawImageRect");
    pGdipBitmapGetPixel_t pGetPx = (pGdipBitmapGetPixel_t)GetProcAddress(hgp, "GdipBitmapGetPixel");
    pGdipEnumerateMetafileDestPoint_t pEnumMf = (pGdipEnumerateMetafileDestPoint_t)GetProcAddress(hgp, "GdipEnumerateMetafileDestPoint");
    pGdipPlayMetafileRecord_t pPlayRec = (pGdipPlayMetafileRecord_t)GetProcAddress(hgp, "GdipPlayMetafileRecord");
    pGdipGetHemfFromMetafile_t pGetHemf = (pGdipGetHemfFromMetafile_t)GetProcAddress(hgp, "GdipGetHemfFromMetafile");
    pGdipConvertToEmfPlus_t pConvEp = (pGdipConvertToEmfPlus_t)GetProcAddress(hgp, "GdipConvertToEmfPlus");

    ULONG_PTR tok = 0;
    GpStartupInput si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup && pStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* 2a. Tahoma canonical Win11 design metrics */
    GpFontFamily *fam = NULL;
    CHECK(pCreateFam(L"Tahoma", NULL, &fam) == 0 && fam, "CreateFontFamily(Tahoma) failed");
    if (fam) {
        UINT16 asc = 0, desc = 0, em = 0, ls = 0;
        pAsc(fam, 0, &asc); pDesc(fam, 0, &desc); pEm(fam, 0, &em); pLS(fam, 0, &ls);
        CHECK(em == 2048 && asc == 2049 && desc == 423 && ls == 2472,
              "Tahoma metrics: em=%u asc=%u desc=%u ls=%u", em, asc, desc, ls);

        /* 2b. GdipMeasureDriverString with 90-deg rotation */
        GpFont *font = NULL;
        GpBitmap *bmp = NULL;
        GpGraphics *g = NULL;
        CHECK(pCreateFont(fam, 16.0f, 0, 2 /* UnitPixel */, &font) == 0 && font, "GdipCreateFont failed");
        CHECK(pCreateBmp(64, 64, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "CreateBitmap failed");
        CHECK(pGetGfx((GpImage *)bmp, &g) == 0 && g, "GetImageGraphicsContext failed");
        if (font && g) {
            UINT16 txt[2] = { 'A', 'B' };
            GpPointF pos[2] = { { 10.0f, 20.0f }, { 25.0f, 20.0f } };
            GpRectF r_id = {}, r_rot = {};
            GpMatrix *mrot = NULL;
            pMat2(0.0f, 1.0f, -1.0f, 0.0f, 0.0f, 0.0f, &mrot);
            CHECK(pMeasDrv(g, txt, 2, font, pos, 1 /* CmapLookup */, NULL, &r_id) == 0, "MeasureDriverString id failed");
            CHECK(pMeasDrv(g, txt, 2, font, pos, 1 /* CmapLookup */, mrot, &r_rot) == 0, "MeasureDriverString rot failed");
            CHECK(r_id.Width > 0 && r_id.Height > 0, "MeasureDriverString empty id rect");
            CHECK(fabsf(r_rot.Width - r_id.Height) < 2.0f && fabsf(r_rot.Height - r_id.Width) < 2.0f,
                  "MeasureDriverString 90-deg swap mismatch: id=(%.1f,%.1f) rot=(%.1f,%.1f)",
                  r_id.Width, r_id.Height, r_rot.Width, r_rot.Height);
            if (mrot) pDelMat(mrot);
        }
        if (g) pDelGfx(g);
        if (bmp) pDispImg((GpImage *)bmp);
        if (font) pDelFont(font);
        pDelFam(fam);
    }

    /* 2c. EMF+ Metafile recording, header, GdipGetDC, enumeration, and playback */
    HDC ref_dc = CreateCompatibleDC(NULL);
    GpMetafile *mf = NULL;
    GpRectF mf_rc = { 0, 0, 64, 64 };
    CHECK(pRecMf(ref_dc, 5 /* EmfTypeEmfPlusDual */, &mf_rc, 2 /* MetafileFrameUnitPixel */, NULL, &mf) == 0 && mf,
          "GdipRecordMetafile failed");
    if (mf) {
        GpGraphics *mg = NULL;
        CHECK(pGetGfx((GpImage *)mf, &mg) == 0 && mg, "GetImageGraphicsContext(metafile) failed");
        if (mg) {
            pClear(mg, 0xFF102030u);
            UINT st = 0;
            pSaveG(mg, &st);
            pClipRect(mg, 8, 8, 48, 48, 0 /* CombineModeReplace */);
            GpSolidFill *sbr = NULL;
            pSolid(0xFFE03040u, &sbr);
            pFillRect(mg, (GpBrush *)sbr, 0, 0, 64, 64);
            pDelBr((GpBrush *)sbr);
            pResetClip(mg);
            pRestG(mg, st);

            /* GdipGetDC interop on EMF+ recording DC */
            HDC gdc = NULL;
            CHECK(pGetDC(mg, &gdc) == 0 && gdc != NULL, "GdipGetDC on metafile failed");
            if (gdc) {
                HBRUSH gb = CreateSolidBrush(RGB(0x00, 0xFF, 0x00));
                RECT gr = { 20, 20, 36, 36 };
                FillRect(gdc, &gr, gb);
                DeleteObject(gb);
                CHECK(pRelDC(mg, gdc) == 0, "GdipReleaseDC on metafile failed");
            }

            /* EMF+ pen width preservation (width 3.5f != default 1.0f) */
            GpPen *wpen = NULL;
            if (pCreatePen && pDrawLines && pCreatePen(0xFFFFFF00u, 3.5f, 2 /* UnitPixel */, &wpen) == 0 && wpen) {
                GpPointF lpts[2] = { { 10.0f, 44.0f }, { 54.0f, 44.0f } };
                pDrawLines(mg, wpen, lpts, 2);
                pDelPen(wpen);
            }

            /* Linear gradient brush precision */
            GpPointF p1 = { 0, 0 }, p2 = { 64, 0 };
            GpLineGradient *lbr = NULL;
            if (pLinBr(&p1, &p2, 0xFFFF0000u, 0xFF0000FFu, 0, &lbr) == 0 && lbr) {
                pFillRect(mg, (GpBrush *)lbr, 0, 56, 64, 8);
                pDelBr((GpBrush *)lbr);
            }
            pDelGfx(mg);
        }

        GpMetafileHeader hdr = {};
        CHECK(pMfHdr(mf, &hdr) == 0, "GdipGetMetafileHeaderFromMetafile failed");
        CHECK(hdr.Type == 5 /* MetafileTypeEmfPlusDual */, "metafile header Type=%d expected 5", hdr.Type);

        GpBitmap *dst = NULL;
        GpGraphics *dg = NULL;
        pCreateBmp(64, 64, 0, 0x26200A, NULL, &dst);
        pGetGfx((GpImage *)dst, &dg);
        if (dg && dst) {
            struct enum_mf_ctx ectx = {};
            ectx.mf = mf;
            ectx.pPlayRec = pPlayRec;
            ectx.bad_ptr_st = -1;
            GpPointF pt0 = { 0, 0 };
            CHECK(pEnumMf(dg, mf, &pt0, enum_mf_cb, &ectx, NULL) == 0, "GdipEnumerateMetafileDestPoint failed");
            CHECK(ectx.saw_header == 1 && ectx.saw_eof == 1 && ectx.saw_fillrects >= 1,
                  "EMF+ enum counts: hdr=%d eof=%d fillrects=%d total=%d",
                  ectx.saw_header, ectx.saw_eof, ectx.saw_fillrects, ectx.emfplus_count);
            CHECK(ectx.bad_ptr_st == 2 /* InvalidParameter */,
                  "GdipPlayMetafileRecord bad ptr status=%d expected 2", ectx.bad_ptr_st);

            pClear(dg, 0xFF000000u);
            CHECK(pDrawImgRect(dg, (GpImage *)mf, 0, 0, 64, 64) == 0, "GdipDrawImageRect(metafile) failed");
            DWORD c_bg = 0, c_clip = 0, c_gdi = 0, c_pen_c = 0, c_pen_up = 0, c_pen_dn = 0;
            pGetPx(dst, 2, 2, &c_bg);
            pGetPx(dst, 12, 12, &c_clip);
            pGetPx(dst, 28, 28, &c_gdi);
            pGetPx(dst, 32, 44, &c_pen_c);
            pGetPx(dst, 32, 43, &c_pen_up);
            pGetPx(dst, 32, 45, &c_pen_dn);
            CHECK(c_bg == 0xFF102030u, "EMF+ bg pixel=0x%08lx expected 0xFF102030", (unsigned long)c_bg);
            CHECK(c_clip == 0xFFE03040u, "EMF+ clipped fill pixel=0x%08lx expected 0xFFE03040", (unsigned long)c_clip);
            CHECK(c_gdi == 0xFF00FF00u, "EMF+ GdipGetDC interop pixel=0x%08lx expected 0xFF00FF00", (unsigned long)c_gdi);
            CHECK(c_pen_c == 0xFFFFFF00u && c_pen_up == 0xFFFFFF00u && c_pen_dn == 0xFFFFFF00u,
                  "EMF+ pen width 3.5f not preserved: center=0x%08lx up=0x%08lx dn=0x%08lx",
                  (unsigned long)c_pen_c, (unsigned long)c_pen_up, (unsigned long)c_pen_dn);
        }
        if (dg) pDelGfx(dg);
        if (dst) pDispImg((GpImage *)dst);
        pDispImg((GpImage *)mf);
    }

    /* 2d. GdipConvertToEmfPlus on open EmfOnly metafile */
    GpMetafile *emf_only = NULL;
    if (pRecMf(ref_dc, 3 /* EmfTypeEmfOnly */, &mf_rc, 2, NULL, &emf_only) == 0 && emf_only) {
        GpBitmap *tmpb = NULL;
        GpGraphics *tmpg = NULL;
        pCreateBmp(16, 16, 0, 0x26200A, NULL, &tmpb);
        pGetGfx((GpImage *)tmpb, &tmpg);
        GpMetafile *conv = NULL;
        INT conv_ok = 0;
        CHECK(pConvEp(tmpg, emf_only, &conv_ok, 4 /* EmfTypeEmfPlusOnly */, NULL, &conv) == 0 && conv != NULL,
              "GdipConvertToEmfPlus failed");
        if (conv) {
            GpMetafileHeader ch = {};
            pMfHdr(conv, &ch);
            CHECK(ch.Type == 4 /* MetafileTypeEmfPlusOnly */, "converted header Type=%d expected 4", ch.Type);
            pDispImg((GpImage *)conv);
        }
        /* GdipConvertToEmfPlus after GdipGetHemfFromMetafile must return InvalidParameter */
        GpGraphics *ec_g = NULL;
        if (pGetGfx((GpImage *)emf_only, &ec_g) == 0 && ec_g) pDelGfx(ec_g);   /* closes recording -> m->emf valid */
        if (pGetHemf) {
            HENHMETAFILE det = NULL;
            CHECK(pGetHemf(emf_only, &det) == 0 && det != NULL, "GdipGetHemfFromMetafile failed");
            GpMetafile *conv2 = NULL;
            GpStatus st2 = pConvEp(tmpg, emf_only, &conv_ok, 4, NULL, &conv2);
            CHECK(st2 == 2 /* InvalidParameter */ && conv2 == NULL,
                  "GdipConvertToEmfPlus after GdipGetHemfFromMetafile status=%d expected 2", st2);
            if (conv2) pDispImg((GpImage *)conv2);
            if (det) DeleteEnhMetaFile(det);
        }
        if (tmpg) pDelGfx(tmpg);
        if (tmpb) pDispImg((GpImage *)tmpb);
        pDispImg((GpImage *)emf_only);
    }

    DeleteDC(ref_dc);
    pShutdown(tok);
}

/* ---- 3. gdi32:font + Pass-4 probing regression checks ---- */
static int CALLBACK enum_raster_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    int *saw13 = (int *)lp;
    (void)tm;
    if (type == RASTER_FONTTYPE && lf->lfHeight == 13) (*saw13)++;
    return 1;
}

static int CALLBACK enum_arial_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    int *found = (int *)lp;
    (void)tm; (void)type;
    if (!lstrcmpiA(lf->lfFaceName, "Arial")) {
        if (lf->lfWeight == FW_BOLD) *found |= 2;
        else *found |= 1;
    }
    return 1;
}

static void test_gdi32_font(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC failed");
    if (!hdc) return;

    /* 3a. Stock fonts & raster bitmap font metrics + GdiRealizationInfo + GetCharWidthInfo + GetOutlineTextMetrics */
    {
        LOGFONTA lf = {};
        GetObjectA(GetStockObject(ANSI_FIXED_FONT), sizeof(lf), &lf);
        CHECK(lf.lfHeight == 12, "ANSI_FIXED_FONT lfHeight=%ld expected 12", lf.lfHeight);
        GetObjectA(GetStockObject(ANSI_VAR_FONT), sizeof(lf), &lf);
        CHECK(lf.lfHeight == 12, "ANSI_VAR_FONT lfHeight=%ld expected 12", lf.lfHeight);

        HFONT oldf = (HFONT)SelectObject(hdc, GetStockObject(DEFAULT_GUI_FONT));
        TEXTMETRICA dgtm = {};
        CHECK(GetTextMetricsA(hdc, &dgtm), "GetTextMetrics(DEFAULT_GUI_FONT) failed");
        CHECK(dgtm.tmHeight == 13, "DEFAULT_GUI_FONT tmHeight=%ld expected 13", dgtm.tmHeight);
        SelectObject(hdc, oldf);

        /* Default System font: Win11 26100 GetOutlineTextMetrics returns sizeof(OUTLINETEXTMETRICW)+32 (264 x64 / 248 x86), GdiRealizationInfo flags == 1, GetCharWidthInfo == {0,0,0} */
        CHECK(GetOutlineTextMetricsW(hdc, 0, NULL) == sizeof(OUTLINETEXTMETRICW) + 32,
              "GetOutlineTextMetricsW on System font=%u expected %u",
              GetOutlineTextMetricsW(hdc, 0, NULL), (unsigned)(sizeof(OUTLINETEXTMETRICW) + 32));
        typedef BOOL (WINAPI *pGdiReal_t)(HDC, DWORD *);
        typedef BOOL (WINAPI *pGetFontReal_t)(HDC, void *);
        typedef BOOL (WINAPI *pGetCWI_t)(HDC, int[3]);
        HMODULE hgdi = GetModuleHandleA("gdi32.dll");
        pGdiReal_t pGdiReal = (pGdiReal_t)GetProcAddress(hgdi, "GdiRealizationInfo");
        pGetFontReal_t pGetFontReal = (pGetFontReal_t)GetProcAddress(hgdi, "GetFontRealizationInfo");
        pGetCWI_t pGetCWI = (pGetCWI_t)GetProcAddress(hgdi, "GetCharWidthInfo");
        if (pGdiReal) {
            DWORD ri[3] = { 0, 0, 0 };
            CHECK(pGdiReal(hdc, ri) && (ri[0] & 0xF) == 1, "GdiRealizationInfo(System) flags=0x%lx", (unsigned long)ri[0]);
        }
        if (pGetCWI) {
            int cwi[3] = { 99, 99, 99 };
            CHECK(pGetCWI(hdc, cwi) && cwi[0] == 0 && cwi[1] == 0 && cwi[2] == 0,
                  "GetCharWidthInfo(System) = {%d,%d,%d}", cwi[0], cwi[1], cwi[2]);
        }

        /* GetCharacterPlacementA on System raster font: glyphs[0] == 'W', n == 0 preserves nGlyphs */
        GCP_RESULTSA gcp = {};
        WCHAR glyphs[16] = {};
        gcp.lStructSize = sizeof(gcp);
        gcp.lpGlyphs = glyphs;
        gcp.nGlyphs = 16;
        CHECK(GetCharacterPlacementA(hdc, "Wine", 4, 0, &gcp, 0) != 0 && glyphs[0] == L'W',
              "GetCharacterPlacementA raster glyph[0]=0x%04x", glyphs[0]);
        gcp.nGlyphs = 16;
        CHECK(GetCharacterPlacementA(hdc, "Wine", 0, 0, &gcp, 0) == 0 && gcp.nGlyphs == 16,
              "GetCharacterPlacementA(n=0) clobbered nGlyphs=%u", gcp.nGlyphs);

        /* GetGlyphIndicesW on System raster font with unmapped Kelvin sign U+212A */
        WCHAR unmap[2] = { 0x25BC, 0x212A };
        WORD gi[2] = {};
        CHECK(GetGlyphIndicesW(hdc, unmap, 2, gi, GGI_MARK_NONEXISTING_GLYPHS) == 2 && gi[0] == 0xFFFF && gi[1] == 0xFFFF,
              "GetGlyphIndicesW raster nonexisting: 0x%04x 0x%04x", gi[0], gi[1]);
        CHECK(GetGlyphIndicesW(hdc, unmap, 2, gi, 0) == 2 && gi[0] == 0x80 && gi[1] == 0x80,
              "GetGlyphIndicesW raster default: 0x%04x 0x%04x", gi[0], gi[1]);

        /* EnumFontFamiliesExA("MS Sans Serif") enumerates RASTER_FONTTYPE height 13 */
        LOGFONTA el = {};
        lstrcpyA(el.lfFaceName, "MS Sans Serif");
        el.lfCharSet = ANSI_CHARSET;
        int saw13 = 0;
        EnumFontFamiliesExA(hdc, &el, enum_raster_cb, (LPARAM)&saw13, 0);
        CHECK(saw13 >= 1, "EnumFontFamiliesExA(MS Sans Serif) missing RASTER height 13");

        /* System integer scaling (height 25 -> scale 1 -> 16, height 48 -> scale 3 -> 48) */
        HFONT f25 = CreateFontA(25, 0, 0, 0, FW_BOLD, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "System");
        HFONT f48 = CreateFontA(48, 0, 0, 0, FW_BOLD, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "System");
        TEXTMETRICA tm25 = {}, tm48 = {};
        oldf = (HFONT)SelectObject(hdc, f25); GetTextMetricsA(hdc, &tm25);
        SelectObject(hdc, f48); GetTextMetricsA(hdc, &tm48);
        SelectObject(hdc, oldf); DeleteObject(f25); DeleteObject(f48);
        CHECK(tm25.tmHeight == 16 && tm25.tmAveCharWidth == 7, "System(25) h=%ld w=%ld", tm25.tmHeight, tm25.tmAveCharWidth);
        CHECK(tm48.tmHeight == 48 && tm48.tmAveCharWidth == 21, "System(48) h=%ld w=%ld", tm48.tmHeight, tm48.tmAveCharWidth);

        /* Tahoma Bold+Italic synthetic italic simulation = 0x2, GetCharABCWidths(' ') B == 1 */
        HFONT ftah = CreateFontA(20, 0, 0, 0, FW_BOLD, TRUE, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Tahoma");
        oldf = (HFONT)SelectObject(hdc, ftah);
        if (pGetFontReal) {
            struct { DWORD size, flags, cache_num, id, fcnt; WORD fidx, sim; } fri = {};
            fri.size = sizeof(fri);
            CHECK(pGetFontReal(hdc, &fri) && fri.sim == 0x2,
                  "GetFontRealizationInfo(Tahoma Bold+Italic) sim=0x%x expected 0x2", fri.sim);
        }
        ABC abc = {};
        ABCFLOAT abcf = {};
        CHECK(GetCharABCWidthsW(hdc, ' ', ' ', &abc) && abc.abcB == 1, "space abcB=%u", abc.abcB);
        CHECK(GetCharABCWidthsFloatW(hdc, ' ', ' ', &abcf) && abcf.abcfB == 1.0f, "space abcfB=%f", abcf.abcfB);

        /* GetOutlineTextMetricsW: otmfsSelection has italic bit 0, otmfsType masked to 0x30e */
        OUTLINETEXTMETRICW otm = {};
        CHECK(GetOutlineTextMetricsW(hdc, sizeof(otm), &otm) == sizeof(otm), "GetOutlineTextMetricsW(Tahoma) failed");
        CHECK((otm.otmfsSelection & 1) == 1, "Tahoma italic otmfsSelection=0x%x", otm.otmfsSelection);
        CHECK((otm.otmfsType & ~0x30eu) == 0, "otmfsType unmasked=0x%x", otm.otmfsType);

        /* Negative count & max_extent = -2 in GetTextExtent*A/W */
        SIZE sz = {};
        int fit = -215;
        CHECK(GetTextExtentPointA(hdc, "A", -1, &sz) == FALSE, "GetTextExtentPointA(n=-1) should fail");
        CHECK(GetTextExtentExPointA(hdc, "One", 3, -2, &fit, NULL, &sz) == FALSE && fit == -215,
              "GetTextExtentExPointA(max=-2) should fail & preserve fit=%d", fit);
        CHECK(GetTextExtentExPointW(hdc, L"One", 3, -2, &fit, NULL, &sz) == TRUE && fit == 3,
              "GetTextExtentExPointW(max=-2) should succeed fit=%d", fit);

        /* SetTextCharacterExtra + SetTextJustification under MM_ANISOTROPIC 2x2 */
        SaveDC(hdc);
        SetMapMode(hdc, MM_ANISOTROPIC);
        SetWindowExtEx(hdc, 2, 2, NULL);
        SetViewportExtEx(hdc, 1, 1, NULL);
        SIZE e0 = {}, e1 = {};
        GetTextExtentPoint32A(hdc, "A", 1, &e0);
        SetTextCharacterExtra(hdc, 1);
        GetTextExtentPoint32A(hdc, "A", 1, &e1);
        CHECK(e1.cx == e0.cx + 1, "MM_ANISOTROPIC charextra=1: got %ld expected %ld", e1.cx, e0.cx + 1);
        SetTextCharacterExtra(hdc, 0);
        WORD gis[2] = {};
        GetGlyphIndicesA(hdc, "A ", 2, gis, 0);
        GetTextExtentExPointI(hdc, gis, 2, -1, NULL, NULL, &e0);
        SetTextJustification(hdc, 5, 1);
        GetTextExtentExPointI(hdc, gis, 2, -1, NULL, NULL, &e1);
        CHECK(e1.cx == e0.cx + 5, "SetTextJustification glyph-index: got %ld expected %ld", e1.cx, e0.cx + 5);
        RestoreDC(hdc, -1);

        /* EnumFontFamiliesA(NULL) includes Arial, and Arial Bold enumerates FW_BOLD */
        int afound = 0;
        EnumFontFamiliesA(hdc, NULL, enum_arial_cb, (LPARAM)&afound);
        CHECK((afound & 1) != 0, "EnumFontFamiliesA(NULL) missing Arial");
        afound = 0;
        EnumFontFamiliesA(hdc, "Arial Bold", enum_arial_cb, (LPARAM)&afound);
        CHECK((afound & 2) != 0, "EnumFontFamiliesA(Arial Bold) missing FW_BOLD");

        /* Pass-4 safety: unmapped guest pointers do not end the process under a GDI lock. Windows 10.0.26100
         * (sweep112_win26100_x64.tsv and _x86.tsv, q1440.gdiptr.truetype.*): GetTextMetricsW/A.out.noaccess EXC:C0000005,
         * GetTextFaceW.out.noaccess 0 with the last error kept */
        void *veh = AddVectoredExceptionHandler(1, bad_ptr_veh);
        volatile int av = 0;
        if (!setjmp(bad_ptr_jb)) { bad_ptr_armed = 1; GetTextMetricsW(hdc, (TEXTMETRICW *)(uintptr_t)0x10); } else av++;
        CHECK(av == 1 && !bad_ptr_armed, "GetTextMetricsW bad ptr raises, av=%d", av);
        if (!setjmp(bad_ptr_jb)) { bad_ptr_armed = 1; GetTextMetricsA(hdc, (TEXTMETRICA *)(uintptr_t)0x10); } else av++;
        CHECK(av == 2 && !bad_ptr_armed, "GetTextMetricsA bad ptr raises, av=%d", av);
        bad_ptr_armed = 0;
        RemoveVectoredExceptionHandler(veh);
        TEXTMETRICW after;
        CHECK(GetTextMetricsW(hdc, &after) && after.tmHeight > 0, "GetTextMetricsW after the faults");
        SetLastError(0xdead);
        CHECK(GetTextFaceW(hdc, 16, (LPWSTR)(uintptr_t)0x10) == 0 && GetLastError() == 0xdead,
              "GetTextFaceW bad ptr gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetOutlineTextMetricsA(hdc, sizeof(OUTLINETEXTMETRICA), (LPOUTLINETEXTMETRICA)(uintptr_t)0x10) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetOutlineTextMetricsA bad ptr gle=%lu", (unsigned long)GetLastError());

        SelectObject(hdc, oldf);
        DeleteObject(ftah);
    }

    DeleteDC(hdc);
}

int main(void)
{
    test_gdi32_metafile();
    test_gdiplus();
    test_gdi32_font();

    if (g_fail) {
        fprintf(stderr, "WAVE_1332_GDI_GDIPLUS_CLOSURE FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1332_GDI_GDIPLUS_CLOSURE OK\n");
    return 0;
}
