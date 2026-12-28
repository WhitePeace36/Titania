/* test_stubs_p1_w9_1440: P1 Unimplemented Stubs Wave 9 (D2D1/DWrite-COLRv1/WIC-Meta)
 * + S140-OPEN-11,13,14,15 regression tests. */
#define COBJMACROS
#define CINTERFACE
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <wincodec.h>
IStream *WINAPI SHCreateMemStream(const BYTE *pInit, UINT cbInit);
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define AS_BMP(b) ((ID2D1Bitmap *)(b))
typedef UINT32 (WINAPI *cc_get_space_t)(void *);
typedef UINT32 (WINAPI *cc_get_psz_t)(void *);
typedef HRESULT (WINAPI *cc_get_prof_t)(void *, BYTE *, UINT32);
typedef HRESULT (WINAPI *dc_create_bmp1_t)(void *, D2D1_SIZE_U, const void *, UINT32, const D2D1_BITMAP_PROPERTIES1 *, ID2D1Bitmap1 **);
typedef HRESULT (WINAPI *dc_create_eff_t)(void *, const GUID *, ID2D1Effect **);
typedef void (WINAPI *dc_draw_img_t)(void *, ID2D1Image *, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32, UINT32);
typedef void (WINAPI *dc_draw_bmp1_t)(void *, ID2D1Bitmap *, const D2D1_RECT_F *, FLOAT, UINT32, const D2D1_RECT_F *, const D2D1_MATRIX_4X4_F *);
typedef void (WINAPI *fx_set_in_t)(void *, UINT32, ID2D1Image *, BOOL);
typedef HRESULT (WINAPI *fx_set_val_t)(void *, UINT32, UINT32, const BYTE *, UINT32);
typedef void (WINAPI *fx_get_out_t)(void *, ID2D1Image **);
/* ID2D1DeviceContext slots (RT is 0..56; DC adds 57..91):
 * 57 CreateBitmap1, 58 CreateBitmapFromWicBitmap1, 59 CreateColorContext, 60 CreateColorContextFromFilename,
 * 61 CreateColorContextFromWicColorContext, 62 CreateBitmapFromDxgiSurface, 63 CreateEffect,
 * 64 CreateGradientStopCollection1, 65 CreateImageBrush, 66 CreateBitmapBrush1, 67 CreateCommandList,
 * 68 IsDxgiFormatSupported, 69 IsBufferPrecisionSupported, 70 GetImageLocalBounds, 71 GetImageWorldBounds,
 * 72 GetGlyphRunWorldBounds, 73 GetDevice, 74 SetTarget, 75 GetTarget, 76 SetRenderingControls,
 * 77 GetRenderingControls, 78 SetPrimitiveBlend, 79 GetPrimitiveBlend, 80 SetUnitMode, 81 GetUnitMode,
 * 82 DrawGlyphRun1, 83 DrawImage, 84 DrawGdiMetafile, 85 DrawBitmap1 */
enum {
    DC_CREATE_BMP1 = 57,
    DC_CREATE_CC = 59,
    DC_CREATE_CC_WIC = 61,
    DC_CREATE_EFFECT = 63,
    DC_SET_TARGET = 74,
    DC_DRAW_IMAGE = 83,
    DC_DRAW_BMP1 = 85,
};
/* ID2D1Properties (0..2 IUnknown, 3 GetPropertyCount, 4 GetPropertyName, 5 GetPropertyNameLength,
 * 6 GetType, 7 GetPropertyIndex, 8 SetValueByName, 9 SetValue, 10 GetValueByName, 11 GetValue,
 * 12 GetValueSize, 13 GetSubProperties); ID2D1Effect: 14 SetInput, 15 SetInputCount, 16 GetInput,
 * 17 GetInputCount, 18 GetOutput */
enum { FX_SET_VAL = 9, FX_SET_IN = 14, FX_GET_OUT = 18 };

static int fails, checks;
#define CHECK(c, ...) do { \
    checks++; \
    if (!(c)) { \
        fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])
#define DC_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *))) /* 92 */

/* ID2D1DeviceContext2..5 offsets from DC_BASE (92):
 * DC1: +0 DrawGeometryRealization, +1 CreateFilledGeometryRealization, +2 CreateStrokedGeometryRealization
 * DC2: +3 CreateInk, +4 CreateInkStyle, +5 CreateGradientMesh, +6 CreateImageSourceFromWic,
 *      +7 CreateLookupTable3D, +8 CreateImageSourceFromDxgi, +9 GetGradientMeshWorldBounds,
 *      +10 DrawInk, +11 DrawGradientMesh, +12 DrawGdiMetafile1, +13 CreateTransformedImageSource
 * DC3: +14 CreateSpriteBatch, +15 DrawSpriteBatch
 * DC4: +16 CreateSvgGlyphStyle, +17 DrawText2, +18 DrawTextLayout2,
 *      +19 DrawColorBitmapGlyphRun, +20 DrawSvgGlyphRun,
 *      +21 GetColorBitmapGlyphImage, +22 GetSvgGlyphImage
 * DC5: +23 CreateSvgDocument, +24 DrawSvgDocument, +25 CreateColorContextFromDxgiColorSpace,
 *      +26 CreateColorContextFromSimpleColorProfile */
enum {
    DC2_CREATE_LUT3D = DC_BASE + 7,
    DC3_CREATE_SPRITE_BATCH = DC_BASE + 14,
    DC3_DRAW_SPRITE_BATCH = DC_BASE + 15,
    DC4_DRAW_COLOR_BMP_GLYPH_RUN = DC_BASE + 19,
    DC4_DRAW_SVG_GLYPH_RUN = DC_BASE + 20,
    DC4_GET_COLOR_BMP_GLYPH_IMG = DC_BASE + 21,
    DC4_GET_SVG_GLYPH_IMG = DC_BASE + 22,
    DC5_CREATE_SVG_DOC = DC_BASE + 23,
    DC5_DRAW_SVG_DOC = DC_BASE + 24,
};

static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1DeviceContext5 = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID kIID_ID2D1LookupTable3D = { 0x53dd9855, 0xa3b0, 0x4d5b, { 0x82, 0xe1, 0x26, 0xe2, 0x5c, 0x5e, 0x57, 0x97 } };
static const GUID kIID_ID2D1Resource = { 0x2cd90691, 0x12e2, 0x11dc, { 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9 } };
static const GUID kIID_ID2D1EffectImpl = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID kIID_ID2D1TransformNode = { 0xb2efe1e7, 0x729f, 0x4102, { 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66 } };
static const GUID kIID_ID2D1Effect = { 0x28211a43, 0x7d89, 0x476f, { 0x81, 0x81, 0x2d, 0x61, 0x59, 0xb2, 0x20, 0xad } };

static const GUID kCLSID_Flood = { 0x61c23c20, 0xae69, 0x4d8e, { 0x94, 0xcf, 0x50, 0x07, 0x8d, 0xf6, 0x38, 0xf2 } };
static const GUID kCLSID_ColorManagement = { 0x1a28524c, 0xfdd6, 0x4aa4, { 0xae, 0x8f, 0x83, 0x7e, 0xb8, 0x26, 0x7b, 0x37 } };
static const GUID kCLSID_BitmapSource = { 0x5fb6c24d, 0xc6dd, 0x4231, { 0x94, 0x04, 0x50, 0xf4, 0xd5, 0xc3, 0x25, 0x2d } };
static const GUID kCLSID_DpiCompensation = { 0x6c26c5c7, 0x34e0, 0x46fc, { 0x9c, 0xfd, 0xe5, 0x82, 0x37, 0x06, 0xe2, 0x28 } };
static const GUID kCLSID_TableTransfer = { 0x5bf818c3, 0x5e43, 0x48cb, { 0xb6, 0x31, 0x86, 0x83, 0x96, 0xd6, 0xa1, 0xd4 } };
static const GUID kCLSID_DiscreteTransfer = { 0x90866fcd, 0x488e, 0x454b, { 0xaf, 0x06, 0xe5, 0x04, 0x1b, 0x66, 0xc3, 0x6c } };
static const GUID kCLSID_ConvolveMatrix = { 0x407f8c08, 0x5533, 0x4331, { 0xa3, 0x41, 0x23, 0xcc, 0x38, 0x77, 0x84, 0x3e } };
static const GUID kCLSID_DisplacementMap = { 0xedc48364, 0x0417, 0x4111, { 0x94, 0x50, 0x43, 0x84, 0x5f, 0xa9, 0xf8, 0x90 } };
static const GUID kCLSID_Turbulence = { 0xcf2bb6ae, 0x889a, 0x4ad7, { 0xba, 0x29, 0xa2, 0xfd, 0x73, 0x2c, 0x9f, 0xc9 } };
static const GUID kCLSID_Contrast = { 0xb648a78a, 0x0ed5, 0x4f80, { 0xa9, 0x4a, 0x8e, 0x82, 0x5a, 0xca, 0x6b, 0x77 } };
static const GUID kCLSID_Sepia = { 0x3a1af410, 0x5f1d, 0x4dbe, { 0x84, 0xdf, 0x91, 0x5d, 0xa7, 0x9b, 0x71, 0x53 } };
static const GUID kCLSID_Sharpen = { 0xc9b887cb, 0xc5ff, 0x4dc5, { 0x97, 0x79, 0x27, 0x3d, 0xcf, 0x41, 0x7c, 0x7d } };
static const GUID kCLSID_Exposure = { 0xb56c8cfa, 0xf634, 0x41ee, { 0xbe, 0xe0, 0xff, 0xa6, 0x17, 0x10, 0x60, 0x04 } };
static const GUID kCLSID_TemperatureTint = { 0x89176087, 0x8af9, 0x4a08, { 0xae, 0xb1, 0x89, 0x5f, 0x38, 0xdb, 0x17, 0x66 } };
static const GUID kCLSID_ChromaKey = { 0x74c01f5b, 0x2a0d, 0x408c, { 0x88, 0xe2, 0xc7, 0xa3, 0xc7, 0x19, 0x77, 0x42 } };
static const GUID kCLSID_LookupTable3D = { 0x349e0eda, 0x0088, 0x4a79, { 0x9c, 0xa3, 0xc7, 0xe3, 0x00, 0x20, 0x20, 0x20 } };
static const GUID kCLSID_WhiteLevel = { 0x44a1cadb, 0x6cdd, 0x4818, { 0x8f, 0xf4, 0x26, 0xc1, 0xcf, 0xe9, 0x5b, 0xdb } };
static const GUID kCLSID_HdrToneMap = { 0x7b0b748d, 0x4610, 0x4486, { 0xa9, 0x0c, 0x99, 0x9d, 0x9a, 0x2e, 0x2b, 0x11 } };
static const GUID kCLSID_CrossFade = { 0x12f575e8, 0x4db1, 0x485f, { 0x9a, 0x84, 0x03, 0xa0, 0x7d, 0xd3, 0x82, 0x9f } };
static const GUID kCLSID_EdgeDetection = { 0xeff583ca, 0xcb07, 0x4aa9, { 0xac, 0x5d, 0x2c, 0xc4, 0x4c, 0x76, 0x46, 0x0f } };
static const GUID kCLSID_Emboss = { 0xb1c5eb2b, 0x0348, 0x43f0, { 0x81, 0x07, 0x49, 0x57, 0xca, 0xcb, 0xa2, 0xae } };
static const GUID kCLSID_Posterize = { 0x2188945e, 0x33a3, 0x4366, { 0xb7, 0xbc, 0x08, 0x6b, 0xd0, 0x2d, 0x08, 0x84 } };
static const GUID kCLSID_Vignette = { 0xc00c40be, 0x5e67, 0x4ca3, { 0x95, 0xb4, 0xf4, 0xb0, 0x2c, 0x11, 0x51, 0x35 } };

static const GUID *const kNew21[] = {
    &kCLSID_BitmapSource, &kCLSID_DpiCompensation, &kCLSID_TableTransfer, &kCLSID_DiscreteTransfer,
    &kCLSID_ConvolveMatrix, &kCLSID_DisplacementMap, &kCLSID_Turbulence, &kCLSID_Contrast,
    &kCLSID_Sepia, &kCLSID_Sharpen, &kCLSID_Exposure, &kCLSID_TemperatureTint,
    &kCLSID_ChromaKey, &kCLSID_LookupTable3D, &kCLSID_WhiteLevel, &kCLSID_HdrToneMap,
    &kCLSID_CrossFade, &kCLSID_EdgeDetection, &kCLSID_Emboss, &kCLSID_Posterize, &kCLSID_Vignette,
};

/* ---------- S140-OPEN-14 + S141-OPEN-9 / 10 + S141-RP-04: scrollbar, gdi_text, user32_geom ---------- */
static void test_s140_ui_gdi(void)
{
    /* S141-RP-04 + S141-OPEN-9: Win11 26100 accepts cbSize=0,4,24,28,32 on WS_VSCROLL; SetScrollRange clears LastError=0 */
    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP | WS_VSCROLL, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW failed");
    if (hw) {
        SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS, 0, 100, 20, 95, 0 };
        int p1 = SetScrollInfo(hw, SB_VERT, &si, FALSE);
        CHECK(p1 == 81, "SetScrollInfo p1=%d want 81", p1);
        SCROLLINFO out = { sizeof(out), SIF_ALL, 0, 0, 0, 0, 0 };
        BOOL g1 = GetScrollInfo(hw, SB_VERT, &out);
        CHECK(g1 && out.nMin == 0 && out.nMax == 100 && out.nPage == 20 && out.nPos == 81,
              "GetScrollInfo valid: g1=%d (%d..%d pg=%u pos=%d)", g1, out.nMin, out.nMax, out.nPage, out.nPos);
        /* S141-RP-04: Win11 26100 accepts cbSize=0,4,24,28,32 on WS_VSCROLL */
        const UINT sizes[5] = { 0, 4, sizeof(SCROLLINFO) - sizeof(int), sizeof(SCROLLINFO), 32 };
        for (int k = 0; k < 5; k++) {
            SCROLLINFO probe = { sizes[k], SIF_POS, 0, 0, 0, -1, 0x1234 };
            BOOL ok = GetScrollInfo(hw, SB_VERT, &probe);
            CHECK(ok && probe.nPos == 81, "GetScrollInfo cbSize=%u: ok=%d pos=%d want 1/81", sizes[k], ok, probe.nPos);
        }
        /* S141-OPEN-9 (S141-WO-23): SetScrollRange valid call clears LastError=0; bad bar sets 87 */
        SetLastError(0x5A5A1234u);
        BOOL sr_ok = SetScrollRange(hw, SB_VERT, -10, 90, FALSE);
        DWORD sr_le = GetLastError();
        CHECK(sr_ok == TRUE && sr_le == 0, "SetScrollRange valid ok=%d gle=%lu want 1/0", sr_ok, sr_le);
        SetLastError(0x5A5A1234u);
        BOOL sr_bb = SetScrollRange(hw, 99, 0, 10, FALSE);
        DWORD sr_bble = GetLastError();
        CHECK(sr_bb == TRUE && sr_bble == ERROR_INVALID_PARAMETER,
              "SetScrollRange bad bar ok=%d gle=%lu want 1/87", sr_bb, sr_bble);

        /* S141-OPEN-10 (S141-WO-25) + S142-OPEN-10/11/18: ClientToScreen/ScreenToClient/GetWindowRect(hw, NULL) -> 0/1400; SetWindowPos resize clears LastError=0 */
        SetLastError(0x5A5A1234u);
        BOOL cts = ClientToScreen(hw, NULL);
        DWORD cts_le = GetLastError();
        CHECK(cts == FALSE && cts_le == ERROR_INVALID_WINDOW_HANDLE,
              "ClientToScreen(hw, NULL) = %d gle=%lu want 0/1400", cts, cts_le);
        SetLastError(0x5A5A1234u);
        BOOL stc = ScreenToClient(hw, NULL);
        DWORD stc_le = GetLastError();
        CHECK(stc == FALSE && stc_le == ERROR_INVALID_WINDOW_HANDLE,
              "ScreenToClient(hw, NULL) = %d gle=%lu want 0/1400", stc, stc_le);
        SetLastError(0x5A5A1234u);
        BOOL gwr = GetWindowRect(hw, NULL);
        DWORD gwr_le = GetLastError();
        CHECK(gwr == FALSE && gwr_le == ERROR_INVALID_WINDOW_HANDLE,
              "GetWindowRect(hw, NULL) = %d gle=%lu want 0/1400", gwr, gwr_le);
        SetLastError(0x5A5A1234u);
        BOOL swp_np = SetWindowPos(hw, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        CHECK(swp_np == TRUE && GetLastError() == 0x5A5A1234u,
              "SetWindowPos(SWP_NOSIZE) ok=%d gle=%#lx want 1/kept", swp_np, GetLastError());
        SetLastError(0x5A5A1234u);
        BOOL swp_sz = SetWindowPos(hw, NULL, 0, 0, 80, 60, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        CHECK(swp_sz == TRUE && GetLastError() == 0,
              "SetWindowPos(resize) ok=%d gle=%lu want 1/0", swp_sz, GetLastError());

        DestroyWindow(hw);
    }

    /* S140-OPEN-14 (S140-WO-25): DrawTextW(cch=0) must not read str[0] and returns 1 */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC failed");
    if (dc) {
        RECT r = { 0, 0, 100, 100 };
        int c0 = DrawTextW(dc, L"Hello", 0, &r, DT_CALCRECT);
        CHECK(c0 == 1 && r.right == 100 && r.bottom == 100,
              "DrawTextW(L\"Hello\", 0, DT_CALCRECT) = %d rc=(%ld,%ld) want 1/(100,100)", c0, r.right, r.bottom);
        RECT r2 = { 0, 0, 100, 100 };
        /* Unmapped non-NULL pointer with cch=0 must NOT fault */
        int c0_bad = DrawTextW(dc, (LPCWSTR)(ULONG_PTR)0x10000, 0, &r2, DT_CALCRECT);
        CHECK(c0_bad == 1, "DrawTextW(unmapped, 0, DT_CALCRECT) = %d want 1", c0_bad);
        RECT r3 = { 0, 0, 100, 100 };
        int c0_sl = DrawTextW(dc, L"Hello", 0, &r3, DT_CALCRECT | DT_SINGLELINE);
        CHECK(c0_sl > 1, "DrawTextW(L\"Hello\", 0, DT_CALCRECT|DT_SINGLELINE) = %d want >1", c0_sl);
        /* Empty string with cch=0 still zeroes CALCRECT and checks DRAWTEXTPARAMS; non-empty cch=0 returns before cbSize */
        RECT r4 = { 10, 20, 200, 100 };
        int c0_emp = DrawTextW(dc, L"", 0, &r4, DT_CALCRECT);
        CHECK(c0_emp == 1 && r4.right == 10 && r4.bottom == 20,
              "DrawTextW(L\"\", 0, DT_CALCRECT) = %d rc=(%ld,%ld) want 1/(10,20)", c0_emp, r4.right, r4.bottom);
        DRAWTEXTPARAMS bad_dp = { (UINT)-1, 0, 0, 0, 1337 };
        RECT r5 = { 0, 0, 10, 10 };
        int c0_ex = DrawTextExW(dc, (LPWSTR)L"x", 0, &r5, DT_CALCRECT, &bad_dp);
        CHECK(c0_ex == 1 && r5.right == 10 && r5.bottom == 10 && bad_dp.uiLengthDrawn == 1337,
              "DrawTextExW(L\"x\", 0, bad_dp) = %d rc=(%ld,%ld) drawn=%u", c0_ex, r5.right, r5.bottom, bad_dp.uiLengthDrawn);
        DeleteDC(dc);
    }

    /* S141-RP-04: AdjustWindowRectEx(NULL, ...) keeps defensive 0/87 (wave_832.c:75 parity) */
    SetLastError(0x5A5A1234u);
    BOOL pop_null = AdjustWindowRectEx(NULL, WS_POPUP, FALSE, 0);
    DWORD pop_le = GetLastError();
    CHECK(pop_null == FALSE && pop_le == ERROR_INVALID_PARAMETER,
          "AdjustWindowRectEx(NULL, WS_POPUP) = %d gle=%lu want 0/87", pop_null, pop_le);
    SetLastError(0xdeadbeefu);
    BOOL ov_null = AdjustWindowRectEx(NULL, WS_OVERLAPPEDWINDOW, FALSE, 0);
    CHECK(ov_null == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "AdjustWindowRectEx(NULL, WS_OVERLAPPEDWINDOW) = %d gle=%lu want 0/87", ov_null, GetLastError());
}

/* ---------- S12 P1 #31 + S140-OPEN-11: WIC Metadata SaveEx, SetValueByIndex, SetMetadataByName(L"") ---------- */
static const GUID kIID_IWICComponentFactory = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const GUID kIID_IWICPersistStream = { 0x00675040, 0x6908, 0x45f8, { 0x86, 0xa3, 0x49, 0xc7, 0xdf, 0xd6, 0xd9, 0xad } };
static const GUID kIID_IWICMetadataWriter = { 0xf7836e16, 0x3be0, 0x470b, { 0x86, 0xbb, 0x16, 0x0d, 0x0a, 0xec, 0xd7, 0xde } };
static const GUID kIID_IWICMetadataReader = { 0x9204fe99, 0xd8fc, 0x4fd5, { 0xa0, 0x01, 0x95, 0x36, 0xb0, 0x67, 0xa8, 0x99 } };
static const GUID kFMT_Ifd = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
static const GUID kFMT_App1 = { 0x8fd3dfc3, 0xf951, 0x492b, { 0x81, 0x7f, 0x69, 0xc2, 0xe6, 0xd9, 0xa5, 0xb0 } };
static const GUID kFMT_APE = { 0x32e05614, 0x05a4, 0x458e, { 0x9c, 0x9b, 0x2c, 0x85, 0x2d, 0x26, 0x1e, 0x55 } };
static const GUID kFMT_ChunktEXt = { 0x568d8936, 0xc0a9, 0x4923, { 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc } };
static const GUID kFMT_ChunkgAMA = { 0xf00935a5, 0x1d5d, 0x4cd1, { 0x81, 0xb2, 0x93, 0x24, 0xd7, 0xec, 0xa7, 0x81 } };
typedef HRESULT (WINAPI *mw_rem_val_idx_t)(void *, UINT);

typedef HRESULT (WINAPI *wic_create_mw_t)(void *, const GUID *, const GUID *, DWORD, void **);
typedef HRESULT (WINAPI *wic_create_mr_t)(void *, const GUID *, const GUID *, DWORD, void **);
typedef HRESULT (WINAPI *wic_create_qw_t)(void *, const GUID *, const GUID *, IWICMetadataQueryWriter **);
typedef HRESULT (WINAPI *ps_get_size_max_t)(void *, ULARGE_INTEGER *);
typedef HRESULT (WINAPI *ps_load_ex_t)(void *, IStream *, const GUID *, DWORD);
typedef HRESULT (WINAPI *ps_save_ex_t)(void *, IStream *, DWORD, BOOL);
typedef HRESULT (WINAPI *ps_is_dirty_t)(void *);
typedef HRESULT (WINAPI *mw_set_val_t)(void *, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *mw_set_val_idx_t)(void *, UINT, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
typedef HRESULT (WINAPI *mr_get_cnt_t)(void *, UINT *);
typedef HRESULT (WINAPI *mr_get_val_idx_t)(void *, UINT, PROPVARIANT *, PROPVARIANT *, PROPVARIANT *);

static void test_wic_meta(IWICImagingFactory *wic)
{
    void *cf = NULL;
    HRESULT hr = IUnknown_QueryInterface((IUnknown *)wic, &kIID_IWICComponentFactory, &cf);
    CHECK(hr == S_OK && cf != NULL, "QI IWICComponentFactory hr=%#lx", hr);
    if (!cf) return;

    /* S140-OPEN-11: SetMetadataByName(L"", &pv) -> WINCODEC_ERR_INVALIDQUERYREQUEST (0x88982F92) */
    IWICMetadataQueryWriter *qw = NULL;
    /* IWICComponentFactory::CreateQueryWriter is slot 32 (IWICImagingFactory has 28 slots 0..27,
     * IWICComponentFactory adds: 28 CreateMetadataReader, 29 CreateMetadataReaderFromContainer,
     * 30 CreateMetadataWriter, 31 CreateMetadataWriterFromReader, 32 CreateQueryReaderFromBlockReader,
     * 33 CreateQueryWriterFromBlockWriter, 34 CreateEncoderPropertyBag) -> use CreateQueryWriter on factory (slot 26) */
    hr = IWICImagingFactory_CreateQueryWriter(wic, &kFMT_Ifd, NULL, &qw);
    CHECK(hr == S_OK && qw != NULL, "CreateQueryWriter hr=%#lx", hr);
    if (qw) {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_LPSTR;
        pv.pszVal = "hello";
        hr = IWICMetadataQueryWriter_SetMetadataByName(qw, L"", &pv);
        CHECK(hr == (HRESULT)0x88982F92u, "SetMetadataByName(L\"\") hr=%#lx want 0x88982F92", hr);
        IWICMetadataQueryWriter_Release(qw);
    }

    /* IWICPersistStream::SaveEx & GetSizeMax + SetValueByIndex on tEXt writer */
    void *tw = NULL;
    hr = ((wic_create_mw_t)SLOT(cf, 30))(cf, &kFMT_ChunktEXt, NULL, 0, &tw);
    CHECK(hr == S_OK && tw != NULL, "CreateMetadataWriter(tEXt) hr=%#lx", hr);
    if (tw) {
        PROPVARIANT id, val, id2, val2;
        memset(&id, 0, sizeof(id)); memset(&val, 0, sizeof(val));
        id.vt = VT_LPSTR; id.pszVal = "Title";
        val.vt = VT_LPSTR; val.pszVal = "First";
        hr = ((mw_set_val_t)SLOT(tw, 9))(tw, NULL, &id, &val);
        CHECK(hr == S_OK, "tEXt SetValue hr=%#lx", hr);

        /* SetValueByIndex on tEXt updates entry 0 in place */
        memset(&id2, 0, sizeof(id2)); memset(&val2, 0, sizeof(val2));
        id2.vt = VT_LPSTR; id2.pszVal = "Author";
        val2.vt = VT_LPSTR; val2.pszVal = "Wave9";
        hr = ((mw_set_val_idx_t)SLOT(tw, 10))(tw, 0, NULL, &id2, &val2);
        CHECK(hr == S_OK, "tEXt SetValueByIndex(0) hr=%#lx", hr);

        void *ps = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)tw, &kIID_IWICPersistStream, &ps);
        CHECK(hr == S_OK && ps != NULL, "tEXt QI IWICPersistStream hr=%#lx", hr);
        if (ps) {
            ULARGE_INTEGER sz = { .QuadPart = 0 };
            hr = ((ps_get_size_max_t)SLOT(ps, 7))(ps, &sz);
            CHECK(hr == S_OK && sz.QuadPart > 0, "tEXt GetSizeMax hr=%#lx sz=%llu", hr, (unsigned long long)sz.QuadPart);

            IStream *st = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &st);
            CHECK(st != NULL, "CreateStreamOnHGlobal");
            if (st) {
                hr = ((ps_save_ex_t)SLOT(ps, 9))(ps, st, 0, TRUE);
                CHECK(hr == S_OK, "tEXt SaveEx hr=%#lx", hr);
                STATSTG stg = {};
                IStream_Stat(st, &stg, STATFLAG_NONAME);
                CHECK(stg.cbSize.QuadPart >= 12, "tEXt SaveEx wrote %llu bytes (want >= 12)", (unsigned long long)stg.cbSize.QuadPart);
                /* Roundtrip into a fresh tEXt reader */
                LARGE_INTEGER z0 = { .QuadPart = 0 };
                IStream_Seek(st, z0, STREAM_SEEK_SET, NULL);
                void *tr = NULL;
                hr = ((wic_create_mr_t)SLOT(cf, 28))(cf, &kFMT_ChunktEXt, NULL, 0, &tr);
                if (SUCCEEDED(hr) && tr) {
                    void *rps = NULL;
                    IUnknown_QueryInterface((IUnknown *)tr, &kIID_IWICPersistStream, &rps);
                    if (rps) {
                        hr = ((ps_load_ex_t)SLOT(rps, 8))(rps, st, NULL, 0);
                        CHECK(hr == S_OK, "tEXt roundtrip LoadEx hr=%#lx", hr);
                        UINT cnt = 0;
                        ((mr_get_cnt_t)SLOT(tr, 5))(tr, &cnt);
                        CHECK(cnt == 1, "tEXt roundtrip cnt=%u want 1", cnt);
                        PROPVARIANT rs = {}, ri = {}, rv = {};
                        if (cnt == 1 && SUCCEEDED(((mr_get_val_idx_t)SLOT(tr, 6))(tr, 0, &rs, &ri, &rv))) {
                            CHECK(ri.vt == VT_LPSTR && ri.pszVal && strcmp(ri.pszVal, "Author") == 0,
                                  "tEXt roundtrip id=%s want Author", (ri.vt == VT_LPSTR && ri.pszVal) ? ri.pszVal : "?");
                            CHECK(rv.vt == VT_LPSTR && rv.pszVal && strcmp(rv.pszVal, "Wave9") == 0,
                                  "tEXt roundtrip val=%s want Wave9", (rv.vt == VT_LPSTR && rv.pszVal) ? rv.pszVal : "?");
                            PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                        }
                        IUnknown_Release((IUnknown *)rps);
                    }
                    IUnknown_Release((IUnknown *)tr);
                }
                IStream_Release(st);
            }
            /* Win11 26100 (p8s3_win26100_{x64,x86}.tsv:479): tEXt IsDirty stays S_OK after SaveEx(clear=TRUE) */
            CHECK(((ps_is_dirty_t)SLOT(ps, 4))(ps) == S_OK, "tEXt IsDirty after SaveEx(clear=TRUE)");
            hr = ((mw_rem_val_idx_t)SLOT(tw, 12))(tw, 0);
            CHECK(hr == S_OK, "tEXt RemoveValueByIndex(0) hr=%#lx", hr);
            CHECK(((ps_is_dirty_t)SLOT(ps, 4))(ps) == S_OK, "tEXt IsDirty after RemoveValueByIndex(0)");
            IUnknown_Release((IUnknown *)ps);
        }
        IUnknown_Release((IUnknown *)tw);
    }

    /* Finding #6: APE writer with non-blob VT_UI4 for Application/Data must NOT crash in SaveEx */
    {
        void *aw = NULL;
        if (SUCCEEDED(((wic_create_mw_t)SLOT(cf, 30))(cf, &kFMT_APE, NULL, 0, &aw)) && aw) {
            PROPVARIANT k1 = {}, v1 = {}, k2 = {}, v2 = {};
            k1.vt = VT_LPSTR; k1.pszVal = "Application";
            v1.vt = VT_UI4; v1.ulVal = 0x12345678u;
            k2.vt = VT_LPSTR; k2.pszVal = "Data";
            v2.vt = VT_UI4; v2.ulVal = 0xDEADBEEFu;
            ((mw_set_val_t)SLOT(aw, 9))(aw, NULL, &k1, &v1);
            ((mw_set_val_t)SLOT(aw, 9))(aw, NULL, &k2, &v2);
            void *aps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)aw, &kIID_IWICPersistStream, &aps)) && aps) {
                IStream *ast = NULL;
                CreateStreamOnHGlobal(NULL, TRUE, &ast);
                if (ast) {
                    hr = ((ps_save_ex_t)SLOT(aps, 9))(aps, ast, 0, TRUE);
                    CHECK(hr == S_OK, "APE SaveEx with VT_UI4 values hr=%#lx", hr);
                    IStream_Release(ast);
                }
                IUnknown_Release((IUnknown *)aps);
            }
            IUnknown_Release((IUnknown *)aw);
        }
    }

    /* Finding #7: App1 -> child IFD SaveEx out-of-line >4B TIFF value offsets (+8 header shift) roundtrip */
    {
        void *app1w = NULL, *sub_ifd = NULL;
        if (SUCCEEDED(((wic_create_mw_t)SLOT(cf, 30))(cf, &kFMT_App1, NULL, 0, &app1w)) && app1w &&
            SUCCEEDED(((wic_create_mw_t)SLOT(cf, 30))(cf, &kFMT_Ifd, NULL, 0, &sub_ifd)) && sub_ifd) {
            PROPVARIANT tid = {}, tval = {};
            tid.vt = VT_UI2; tid.uiVal = 272; /* Model */
            tval.vt = VT_LPSTR; tval.pszVal = "CanonEOS_R5_LongModel";
            ((mw_set_val_t)SLOT(sub_ifd, 9))(sub_ifd, NULL, &tid, &tval);
            PROPVARIANT aid = {}, aval = {};
            aid.vt = VT_UI2; aid.uiVal = 0;
            aval.vt = VT_UNKNOWN; aval.punkVal = (IUnknown *)sub_ifd;
            ((mw_set_val_t)SLOT(app1w, 9))(app1w, NULL, &aid, &aval);
            void *aps = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)app1w, &kIID_IWICPersistStream, &aps)) && aps) {
                IStream *ast = NULL;
                CreateStreamOnHGlobal(NULL, TRUE, &ast);
                if (ast) {
                    hr = ((ps_save_ex_t)SLOT(aps, 9))(aps, ast, 0, TRUE);
                    CHECK(hr == S_OK, "App1 SaveEx(child IFD >4B) hr=%#lx", hr);
                    LARGE_INTEGER z0 = { .QuadPart = 0 };
                    IStream_Seek(ast, z0, STREAM_SEEK_SET, NULL);
                    void *app1r = NULL;
                    if (SUCCEEDED(((wic_create_mr_t)SLOT(cf, 28))(cf, &kFMT_App1, NULL, 0, &app1r)) && app1r) {
                        void *arps = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)app1r, &kIID_IWICPersistStream, &arps)) && arps) {
                            hr = ((ps_load_ex_t)SLOT(arps, 8))(arps, ast, NULL, 0);
                            CHECK(hr == S_OK, "App1 LoadEx roundtrip hr=%#lx", hr);
                            PROPVARIANT rs = {}, ri = {}, rv = {};
                            int got_model = 0;
                            if (SUCCEEDED(((mr_get_val_idx_t)SLOT(app1r, 6))(app1r, 0, &rs, &ri, &rv))) {
                                if (rv.vt == VT_UNKNOWN && rv.punkVal) {
                                    void *subr = NULL;
                                    if (SUCCEEDED(IUnknown_QueryInterface(rv.punkVal, &kIID_IWICMetadataReader, &subr)) && subr) {
                                        PROPVARIANT s2 = {}, i2 = {}, v2 = {};
                                        if (SUCCEEDED(((mr_get_val_idx_t)SLOT(subr, 6))(subr, 0, &s2, &i2, &v2))) {
                                            if (i2.vt == VT_UI2 && i2.uiVal == 272 && v2.vt == VT_LPSTR && v2.pszVal &&
                                                strcmp(v2.pszVal, "CanonEOS_R5_LongModel") == 0) got_model = 1;
                                            PropVariantClear(&s2); PropVariantClear(&i2); PropVariantClear(&v2);
                                        }
                                        IUnknown_Release((IUnknown *)subr);
                                    }
                                }
                                PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                            }
                            CHECK(got_model, "App1 child IFD >4B value roundtrip matched");
                            IUnknown_Release((IUnknown *)arps);
                        }
                        IUnknown_Release((IUnknown *)app1r);
                    }
                    IStream_Release(ast);
                }
                IUnknown_Release((IUnknown *)aps);
            }
        }
        if (sub_ifd) IUnknown_Release((IUnknown *)sub_ifd);
        if (app1w) IUnknown_Release((IUnknown *)app1w);
    }

    /* IFD SaveEx roundtrip (LE and BE) + SetValueByIndex stays WINCODEC_ERR_UNSUPPORTEDOPERATION on IFD */
    for (int be = 0; be <= 1; be++) {
        void *iw = NULL;
        hr = ((wic_create_mw_t)SLOT(cf, 30))(cf, &kFMT_Ifd, NULL, 0, &iw);
        CHECK(hr == S_OK && iw != NULL, "CreateMetadataWriter(IFD be=%d) hr=%#lx", be, hr);
        if (!iw) continue;
        PROPVARIANT id = {}, val = {};
        id.vt = VT_UI2; id.uiVal = 270; /* ImageDescription */
        val.vt = VT_LPSTR; val.pszVal = be ? "BigEndianDesc" : "LittleEndianDesc";
        hr = ((mw_set_val_t)SLOT(iw, 9))(iw, NULL, &id, &val);
        CHECK(hr == S_OK, "IFD SetValue(270) hr=%#lx", hr);
        PROPVARIANT id2 = {}, val2 = {};
        id2.vt = VT_UI2; id2.uiVal = 274; /* Orientation */
        val2.vt = VT_UI2; val2.uiVal = 6;
        hr = ((mw_set_val_t)SLOT(iw, 9))(iw, NULL, &id2, &val2);
        CHECK(hr == S_OK, "IFD SetValue(274) hr=%#lx", hr);

        /* Win11 26100 parity: IFD SetValueByIndex returns WINCODEC_ERR_UNSUPPORTEDOPERATION */
        hr = ((mw_set_val_idx_t)SLOT(iw, 10))(iw, 0, NULL, &id2, &val2);
        CHECK(hr == (HRESULT)0x88982F81u, "IFD SetValueByIndex hr=%#lx want UNSUPPORTEDOPERATION", hr);

        void *ps = NULL;
        IUnknown_QueryInterface((IUnknown *)iw, &kIID_IWICPersistStream, &ps);
        if (ps) {
            IStream *st = NULL;
            CreateStreamOnHGlobal(NULL, TRUE, &st);
            if (st) {
                DWORD opts = be ? 1u : 0u; /* WICPersistOptionBigEndian = 1 */
                hr = ((ps_save_ex_t)SLOT(ps, 9))(ps, st, opts, TRUE);
                CHECK(hr == S_OK, "IFD SaveEx(be=%d) hr=%#lx", be, hr);
                STATSTG stg = {};
                IStream_Stat(st, &stg, STATFLAG_NONAME);
                CHECK(stg.cbSize.QuadPart >= 30, "IFD SaveEx(be=%d) size=%llu want >=30", be, (unsigned long long)stg.cbSize.QuadPart);
                LARGE_INTEGER z0 = { .QuadPart = 0 };
                IStream_Seek(st, z0, STREAM_SEEK_SET, NULL);
                void *ir = NULL;
                hr = ((wic_create_mr_t)SLOT(cf, 28))(cf, &kFMT_Ifd, NULL, 0, &ir);
                if (SUCCEEDED(hr) && ir) {
                    void *rps = NULL;
                    IUnknown_QueryInterface((IUnknown *)ir, &kIID_IWICPersistStream, &rps);
                    if (rps) {
                        hr = ((ps_load_ex_t)SLOT(rps, 8))(rps, st, NULL, opts);
                        CHECK(hr == S_OK, "IFD LoadEx(be=%d) hr=%#lx", be, hr);
                        UINT cnt = 0;
                        ((mr_get_cnt_t)SLOT(ir, 5))(ir, &cnt);
                        CHECK(cnt == 2, "IFD roundtrip(be=%d) cnt=%u want 2", be, cnt);
                        int got_desc = 0, got_ori = 0;
                        for (UINT k = 0; k < cnt; k++) {
                            PROPVARIANT rs = {}, ri = {}, rv = {};
                            if (SUCCEEDED(((mr_get_val_idx_t)SLOT(ir, 6))(ir, k, &rs, &ri, &rv))) {
                                if (ri.vt == VT_UI2 && ri.uiVal == 270 && rv.vt == VT_LPSTR && rv.pszVal &&
                                    strcmp(rv.pszVal, be ? "BigEndianDesc" : "LittleEndianDesc") == 0) got_desc = 1;
                                if (ri.vt == VT_UI2 && ri.uiVal == 274 && rv.vt == VT_UI2 && rv.uiVal == 6) got_ori = 1;
                                PropVariantClear(&rs); PropVariantClear(&ri); PropVariantClear(&rv);
                            }
                        }
                        CHECK(got_desc && got_ori, "IFD roundtrip(be=%d) desc=%d ori=%d", be, got_desc, got_ori);
                        IUnknown_Release((IUnknown *)rps);
                    }
                    IUnknown_Release((IUnknown *)ir);
                }
                IStream_Release(st);
            }
            IUnknown_Release((IUnknown *)ps);
        }
        IUnknown_Release((IUnknown *)iw);
    }

    IUnknown_Release((IUnknown *)cf);
}

/* ---------- S12 P1 #26: DWrite COLRv1 PaintReader GetGradientStops / GetGradientStopColors ---------- */
static void wr16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32be(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void wr24be(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 16); p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)v; }

/* Build a minimal valid OpenType TTF with COLR v1 (glyphs 1=Linear, 2=Radial, 3=Sweep) + CPAL */
static size_t build_colrv1_ttf(uint8_t *buf, size_t cap)
{
    /* Table payloads */
    uint8_t head[54]; memset(head, 0, sizeof(head));
    wr32be(head + 0, 0x00010000); /* version */
    wr32be(head + 12, 0x5F0F3CF5); /* magic */
    wr16be(head + 18, 1000); /* unitsPerEm */
    wr16be(head + 50, 0); /* indexToLocFormat = short */

    uint8_t hhea[36]; memset(hhea, 0, sizeof(hhea));
    wr32be(hhea + 0, 0x00010000);
    wr16be(hhea + 4, 800); /* ascender */
    wr16be(hhea + 6, (uint16_t)-200);
    wr16be(hhea + 34, 5); /* numberOfHMetrics */

    uint8_t maxp[6]; memset(maxp, 0, sizeof(maxp));
    wr32be(maxp + 0, 0x00005000); /* v0.5? Use v1.0 for TrueType */
    uint8_t maxp1[32]; memset(maxp1, 0, sizeof(maxp1));
    wr32be(maxp1 + 0, 0x00010000);
    wr16be(maxp1 + 4, 5); /* numGlyphs = 5 */

    uint8_t hmtx[20]; memset(hmtx, 0, sizeof(hmtx));
    for (int i = 0; i < 5; i++) wr16be(hmtx + i * 4, 500);

    uint8_t loca[12]; memset(loca, 0, sizeof(loca)); /* 6 short offsets = 0 */
    uint8_t glyf[4]; memset(glyf, 0, sizeof(glyf));

    /* Minimal cmap format 4 mapping 'A'..'C' -> glyphs 1..3 */
    uint8_t cmap[44]; memset(cmap, 0, sizeof(cmap));
    wr16be(cmap + 0, 0); wr16be(cmap + 2, 1); /* 1 table */
    wr16be(cmap + 4, 3); wr16be(cmap + 6, 1); wr32be(cmap + 8, 12); /* Windows BMP at off 12 */
    wr16be(cmap + 12, 4); wr16be(cmap + 14, 32); /* fmt 4, len 32 */
    wr16be(cmap + 18, 4); wr16be(cmap + 20, 2); wr16be(cmap + 22, 1); wr16be(cmap + 24, 0); /* 2 segs */
    wr16be(cmap + 26, 'C'); wr16be(cmap + 28, 0xFFFF);
    wr16be(cmap + 30, 0); /* pad */
    wr16be(cmap + 32, 'A'); wr16be(cmap + 34, 0xFFFF);
    wr16be(cmap + 36, (uint16_t)(1 - 'A')); wr16be(cmap + 38, 1);
    wr16be(cmap + 40, 0); wr16be(cmap + 42, 0);

    /* Minimal name table */
    uint8_t name_tbl[16]; memset(name_tbl, 0, sizeof(name_tbl));

    /* CPAL v0: 1 palette, 2 entries: [0]=BGRA(0,0,255,255) red, [1]=BGRA(255,0,0,255) blue */
    uint8_t cpal[22]; memset(cpal, 0, sizeof(cpal));
    wr16be(cpal + 0, 0); /* version */
    wr16be(cpal + 2, 2); /* numPaletteEntries */
    wr16be(cpal + 4, 1); /* numPalettes */
    wr16be(cpal + 6, 2); /* numColorRecords */
    wr32be(cpal + 8, 14); /* colorRecordsArrayOffset */
    wr16be(cpal + 12, 0); /* colorRecordIndices[0] */
    cpal[14] = 0; cpal[15] = 0; cpal[16] = 255; cpal[17] = 255; /* red (BGRA) */
    cpal[18] = 255; cpal[19] = 0; cpal[20] = 0; cpal[21] = 255; /* blue (BGRA) */

    /* COLR v1:
     * Header (34 bytes):
     *   0: version=1, 14: baseGlyphListOffset = 34, 18: layerListOffset = 128
     * BaseGlyphList at 34 (4 + 4*6 = 28 bytes, ends at 62):
     *   record 0: glyph=1 -> abs 62 (PaintLinearGradient, 16B -> 78)
     *   record 1: glyph=2 -> abs 78 (PaintRadialGradient, 16B -> 94)
     *   record 2: glyph=3 -> abs 94 (PaintSweepGradient, 12B -> 106)
     *   record 3: glyph=4 -> abs 106 (PaintColrLayers, 2 shared DAG children -> 112)
     * ColorLine at abs 112 (15B -> 127, pad 128)
     * LayerList at abs 128 (4 + 2*4 = 12B -> 140): both entries point to PaintSolid at abs 140 (rel 12)
     * PaintSolid at abs 140 (5B -> 145): paletteIdx=0, alpha=1.0
     */
    uint8_t colr[148]; memset(colr, 0, sizeof(colr));
    wr16be(colr + 0, 1); /* version 1 */
    wr32be(colr + 14, 34); /* baseGlyphListOffset */
    wr32be(colr + 18, 128); /* layerListOffset */
    /* BaseGlyphList at 34 */
    wr32be(colr + 34, 4);
    wr16be(colr + 38, 1); wr32be(colr + 40, 28); /* glyph 1 -> abs 62 */
    wr16be(colr + 44, 2); wr32be(colr + 46, 44); /* glyph 2 -> abs 78 */
    wr16be(colr + 50, 3); wr32be(colr + 52, 60); /* glyph 3 -> abs 94 */
    wr16be(colr + 56, 4); wr32be(colr + 58, 72); /* glyph 4 -> abs 106 */
    /* PaintLinearGradient (format 4) at 62: colorLineOffset = 112-62 = 50 */
    colr[62] = 4; wr24be(colr + 63, 50);
    wr16be(colr + 66, 0); wr16be(colr + 68, 0);
    wr16be(colr + 70, 1000); wr16be(colr + 72, 0);
    wr16be(colr + 74, 0); wr16be(colr + 76, 500);
    /* PaintRadialGradient (format 6) at 78: colorLineOffset = 112-78 = 34 */
    colr[78] = 6; wr24be(colr + 79, 34);
    wr16be(colr + 82, 100); wr16be(colr + 84, 200); wr16be(colr + 86, 50);
    wr16be(colr + 88, 300); wr16be(colr + 90, 400); wr16be(colr + 92, 250);
    /* PaintSweepGradient (format 8) at 94: colorLineOffset = 112-94 = 18 */
    colr[94] = 8; wr24be(colr + 95, 18);
    wr16be(colr + 98, 500); wr16be(colr + 100, 500);
    wr16be(colr + 102, 0); wr16be(colr + 104, 0x4000);
    /* PaintColrLayers (format 1) at 106: numLayers=2, firstLayerIndex=0 */
    colr[106] = 1; colr[107] = 2; wr32be(colr + 108, 0);
    /* ColorLine at 112 */
    colr[112] = 1; /* EXTEND_REPEAT */
    wr16be(colr + 113, 2); /* 2 stops */
    wr16be(colr + 115, 0x0000); wr16be(colr + 117, 0); wr16be(colr + 119, 0x4000);
    wr16be(colr + 121, 0x4000); wr16be(colr + 123, 1); wr16be(colr + 125, 0x2000);
    /* LayerList at 128: 2 layers BOTH pointing to shared PaintSolid at abs 140 (rel 12) */
    wr32be(colr + 128, 2);
    wr32be(colr + 132, 12);
    wr32be(colr + 136, 12);
    /* PaintSolid (format 2) at 140: paletteIdx=0, alpha=1.0 */
    colr[140] = 2; wr16be(colr + 141, 0); wr16be(colr + 143, 0x4000);

    struct { const char *tag; const uint8_t *data; size_t len; } tbls[] = {
        { "COLR", colr, sizeof(colr) },
        { "CPAL", cpal, sizeof(cpal) },
        { "cmap", cmap, sizeof(cmap) },
        { "glyf", glyf, sizeof(glyf) },
        { "head", head, sizeof(head) },
        { "hhea", hhea, sizeof(hhea) },
        { "hmtx", hmtx, sizeof(hmtx) },
        { "loca", loca, sizeof(loca) },
        { "maxp", maxp1, sizeof(maxp1) },
        { "name", name_tbl, sizeof(name_tbl) },
    };
    int n = (int)(sizeof(tbls) / sizeof(tbls[0]));
    size_t dir_end = 12 + (size_t)n * 16;
    size_t off = (dir_end + 3) & ~(size_t)3;
    memset(buf, 0, cap);
    wr32be(buf + 0, 0x00010000);
    wr16be(buf + 4, (uint16_t)n);
    wr16be(buf + 6, 128); wr16be(buf + 8, 3); wr16be(buf + 10, (uint16_t)(n * 16 - 128));
    for (int i = 0; i < n; i++) {
        uint8_t *d = buf + 12 + i * 16;
        memcpy(d, tbls[i].tag, 4);
        wr32be(d + 4, 0);
        wr32be(d + 8, (uint32_t)off);
        wr32be(d + 12, (uint32_t)tbls[i].len);
        if (off + tbls[i].len > cap) return 0;
        memcpy(buf + off, tbls[i].data, tbls[i].len);
        off = (off + tbls[i].len + 3) & ~(size_t)3;
    }
    (void)maxp;
    return off;
}

typedef struct { float r, g, b, a; } DWColorF;
typedef struct { DWColorF value; UINT16 paletteEntryIndex; float alphaMultiplier; int colorAttributes; } DWPaintColor;
typedef struct { float position; DWColorF color; } DWGradStop;
typedef struct {
    int paintType;
    union {
        struct { UINT32 childCount; } layers;
        struct { UINT32 glyphIndex; DWPaintColor color; } solidGlyph;
        DWPaintColor solid;
        struct { UINT32 extendMode, gradientStopCount; float x0, y0, x1, y1, x2, y2; } linearGradient;
        struct { UINT32 extendMode, gradientStopCount; float x0, y0, r0, x1, y1, r1; } radialGradient;
        struct { UINT32 extendMode, gradientStopCount; float cx, cy, startAngle, endAngle; } sweepGradient;
        UINT32 raw[8];
    } paint;
} DWPaintElem;

typedef HRESULT (WINAPI *dw_create_fac_t)(int, REFIID, IUnknown **);
typedef HRESULT (WINAPI *dw_create_mem_loader_t)(void *, void **);
typedef HRESULT (WINAPI *dw_mem_create_file_t)(void *, void *, const void *, UINT32, IUnknown *, void **);
typedef HRESULT (WINAPI *dw_create_face_t)(void *, int, UINT32, void **, UINT32, int, void **);
typedef HRESULT (WINAPI *dw_create_paint_reader_t)(void *, int, int, void **);
typedef HRESULT (WINAPI *dw_pr_set_glyph_t)(void *, UINT32, DWPaintElem *, UINT32, D2D1_RECT_F *, int *);
typedef HRESULT (WINAPI *dw_pr_get_stops_t)(void *, UINT32, UINT32, DWGradStop *);
typedef HRESULT (WINAPI *dw_pr_get_stop_colors_t)(void *, UINT32, UINT32, DWPaintColor *);

static const GUID kIID_IDWriteFactory5 = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID kIID_IDWriteFontFace7 = { 0x3945b85b, 0xbc95, 0x40f7, { 0xb7, 0x2c, 0x8b, 0x73, 0xbf, 0xc7, 0xe1, 0x3b } };

static void test_dwrite_colrv1(void)
{
    HMODULE hdw = LoadLibraryW(L"dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    dw_create_fac_t pCreate = (dw_create_fac_t)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IUnknown *fac5 = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &kIID_IDWriteFactory5, &fac5);
    CHECK(hr == S_OK && fac5 != NULL, "DWriteCreateFactory(Factory5) hr=%#lx", hr);
    if (!fac5) return;

    uint8_t ttf[2048];
    size_t ttf_sz = build_colrv1_ttf(ttf, sizeof(ttf));
    CHECK(ttf_sz > 0, "build_colrv1_ttf");

    /* IDWriteFactory5::CreateInMemoryFontFileLoader is slot 47:
     * Factory(24): 0..23, Factory1(+2=26): 24..25, Factory2(+5=31): 26..30,
     * Factory3(+12=43): 31..42, Factory4(+2=45): 43..44, Factory5(+5=50): 45..49
     * Factory5: 45 CreateFontSetBuilder, 46 CreateInMemoryFontFileLoader, 47 CreateHttpFontFileLoader, ... */
    void *mem_loader = NULL;
    hr = ((dw_create_mem_loader_t)SLOT(fac5, 44))(fac5, &mem_loader);
    CHECK(hr == S_OK && mem_loader != NULL, "CreateInMemoryFontFileLoader hr=%#lx", hr);
    if (mem_loader) {
        /* RegisterFontFileLoader is Factory slot 13 */
        typedef HRESULT (WINAPI *reg_ldr_t)(void *, void *);
        hr = ((reg_ldr_t)SLOT(fac5, 13))(fac5, mem_loader);
        CHECK(hr == S_OK, "RegisterFontFileLoader hr=%#lx", hr);

        /* IDWriteInMemoryFontFileLoader::CreateInMemoryFontFileReference is slot 4 */
        void *ff = NULL;
        hr = ((dw_mem_create_file_t)SLOT(mem_loader, 4))(mem_loader, fac5, ttf, (UINT32)ttf_sz, NULL, &ff);
        CHECK(hr == S_OK && ff != NULL, "CreateInMemoryFontFileReference hr=%#lx", hr);
        if (ff) {
            /* IDWriteFactory::CreateFontFace is slot 9 */
            void *face = NULL;
            hr = ((dw_create_face_t)SLOT(fac5, 9))(fac5, 1 /* TRUETYPE */, 1, &ff, 0, 0, &face);
            CHECK(hr == S_OK && face != NULL, "CreateFontFace(COLRv1) hr=%#lx", hr);
            if (face) {
                void *face7 = NULL;
                hr = IUnknown_QueryInterface((IUnknown *)face, &kIID_IDWriteFontFace7, &face7);
                CHECK(hr == S_OK && face7 != NULL, "QI IDWriteFontFace7 hr=%#lx", hr);
                if (face7) {
                    /* IDWriteFontFace7::CreatePaintReader is last method on FontFace7:
                     * FontFace(18: 0..17), FF1(+11=29: 18..28), FF2(+5=34: 29..33), FF3(+12=46: 34..45),
                     * FF4(+4=50: 46..49), FF5(+4=54: 50..53), FF6(+2=56: 54..55), FF7(+2=58: 56 GetPaintFeatureLevel, 57 CreatePaintReader) */
                    void *pr = NULL;
                    hr = ((dw_create_paint_reader_t)SLOT(face7, 61))(face7, 0x100 /* COLR_PAINT_TREE */, 2 /* COLR_V1 */, &pr);
                    CHECK(hr == S_OK && pr != NULL, "CreatePaintReader(COLR_V1) hr=%#lx", hr);
                    if (pr) {
                        DWPaintElem el;
                        D2D1_RECT_F clip = {};
                        int attrs = 0;

                        /* Glyph 1: PaintLinearGradient */
                        memset(&el, 0, sizeof(el));
                        hr = ((dw_pr_set_glyph_t)SLOT(pr, 3))(pr, 1, &el, sizeof(el), &clip, &attrs);
                        CHECK(hr == S_OK && el.paintType == 4 /* LINEAR_GRADIENT */ && el.paint.linearGradient.gradientStopCount == 2,
                              "COLRv1 LinearGradient: hr=%#lx type=%d stops=%u", hr, el.paintType, el.paint.linearGradient.gradientStopCount);
                        DWGradStop stops[2] = {};
                        hr = ((dw_pr_get_stops_t)SLOT(pr, 10))(pr, 0, 2, stops);
                        CHECK(hr == S_OK && fabsf(stops[0].position - 0.0f) < 0.01f && fabsf(stops[1].position - 1.0f) < 0.01f &&
                              stops[0].color.r > 0.9f && stops[0].color.b < 0.1f &&
                              stops[1].color.b > 0.9f && fabsf(stops[1].color.a - 0.5f) < 0.02f,
                              "GetGradientStops: hr=%#lx p0=%.2f r0=%.2f p1=%.2f b1=%.2f a1=%.2f",
                              hr, stops[0].position, stops[0].color.r, stops[1].position, stops[1].color.b, stops[1].color.a);

                        DWPaintColor pcols[2] = {};
                        hr = ((dw_pr_get_stop_colors_t)SLOT(pr, 11))(pr, 0, 2, pcols);
                        CHECK(hr == S_OK && pcols[0].paletteEntryIndex == 0 && pcols[1].paletteEntryIndex == 1 &&
                              fabsf(pcols[1].alphaMultiplier - 0.5f) < 0.02f,
                              "GetGradientStopColors: hr=%#lx idx0=%u idx1=%u a1=%.2f",
                              hr, pcols[0].paletteEntryIndex, pcols[1].paletteEntryIndex, pcols[1].alphaMultiplier);

                        /* OOB slice rejected */
                        CHECK(((dw_pr_get_stops_t)SLOT(pr, 10))(pr, 1, 2, stops) == E_INVALIDARG, "GetGradientStops OOB");

                        /* Finding #8 & #13: Glyph 4 = PaintColrLayers with 2 shared DAG sibling offsets + child palette attrs */
                        typedef HRESULT (WINAPI *dw_pr_move_t)(void *, DWPaintElem *, UINT32);
                        attrs = 0;
                        memset(&el, 0, sizeof(el));
                        hr = ((dw_pr_set_glyph_t)SLOT(pr, 3))(pr, 4, &el, sizeof(el), &clip, &attrs);
                        CHECK(hr == S_OK && el.paintType == 1 /* LAYERS */ && el.paint.layers.childCount == 2 && (attrs & 1) != 0,
                              "COLRv1 DAG Layers + child attrs: hr=%#lx type=%d n=%u attrs=%#x", hr, el.paintType, el.paint.layers.childCount, attrs);
                        memset(&el, 0, sizeof(el));
                        hr = ((dw_pr_move_t)SLOT(pr, 7))(pr, &el, sizeof(el)); /* MoveToFirstChild = slot 7 */
                        CHECK(hr == S_OK && el.paintType == 3 /* SOLID */, "COLRv1 MoveToFirstChild hr=%#lx type=%d", hr, el.paintType);
                        memset(&el, 0, sizeof(el));
                        hr = ((dw_pr_move_t)SLOT(pr, 8))(pr, &el, sizeof(el)); /* MoveToNextSibling = slot 8 */
                        CHECK(hr == S_OK && el.paintType == 3 /* SOLID */, "COLRv1 DAG shared MoveToNextSibling hr=%#lx type=%d", hr, el.paintType);

                        /* Glyph 2: PaintRadialGradient */
                        memset(&el, 0, sizeof(el));
                        hr = ((dw_pr_set_glyph_t)SLOT(pr, 3))(pr, 2, &el, sizeof(el), &clip, &attrs);
                        CHECK(hr == S_OK && el.paintType == 5 /* RADIAL_GRADIENT */ && el.paint.radialGradient.gradientStopCount == 2,
                              "COLRv1 RadialGradient: hr=%#lx type=%d stops=%u", hr, el.paintType, el.paint.radialGradient.gradientStopCount);
                        hr = ((dw_pr_get_stops_t)SLOT(pr, 10))(pr, 1, 1, stops);
                        CHECK(hr == S_OK && fabsf(stops[0].position - 1.0f) < 0.01f && stops[0].color.b > 0.9f,
                              "RadialGradient slice(1,1) hr=%#lx pos=%.2f b=%.2f", hr, stops[0].position, stops[0].color.b);

                        /* Glyph 3: PaintSweepGradient */
                        memset(&el, 0, sizeof(el));
                        hr = ((dw_pr_set_glyph_t)SLOT(pr, 3))(pr, 3, &el, sizeof(el), &clip, &attrs);
                        CHECK(hr == S_OK && el.paintType == 6 /* SWEEP_GRADIENT */ && el.paint.sweepGradient.gradientStopCount == 2,
                              "COLRv1 SweepGradient: hr=%#lx type=%d stops=%u", hr, el.paintType, el.paint.sweepGradient.gradientStopCount);

                        IUnknown_Release((IUnknown *)pr);
                    }
                    IUnknown_Release((IUnknown *)face7);
                }
                IUnknown_Release((IUnknown *)face);
            }
            IUnknown_Release((IUnknown *)ff);
        }
        ((reg_ldr_t)SLOT(fac5, 14))(fac5, mem_loader); /* UnregisterFontFileLoader */
        IUnknown_Release((IUnknown *)mem_loader);
    }
    IUnknown_Release(fac5);
}

/* ---------- Mock Custom Effect for RegisterEffectFromStream, GetDpi, CreateTransformNodeFromEffect ---------- */
static float g_ectx_dpix, g_ectx_dpiy, g_prep_dpix, g_prep_dpiy;
static UINT32 g_prep_ct;
static HRESULT g_tn_from_eff_hr = E_FAIL;

typedef struct {
    void **vtbl;
    LONG refs;
    void *ectx;
} MockEffectImpl;

static HRESULT WINAPI me_qi(void *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ID2D1EffectImpl)) {
        *out = self;
        InterlockedIncrement(&((MockEffectImpl *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI me_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockEffectImpl *)self)->refs); }
static ULONG WINAPI me_release(void *self)
{
    MockEffectImpl *m = (MockEffectImpl *)self;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (!r) {
        if (m->ectx) IUnknown_Release((IUnknown *)m->ectx);
        free(m);
    }
    return r;
}
typedef void (WINAPI *ectx_get_dpi_t)(void *, float *, float *);
typedef HRESULT (WINAPI *ectx_create_eff_t)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *ectx_create_tn_t)(void *, void *, void **);
typedef HRESULT (WINAPI *tg_set_single_t)(void *, void *);

static HRESULT WINAPI me_init(void *self, void *ectx, void *graph)
{
    MockEffectImpl *m = (MockEffectImpl *)self;
    m->ectx = ectx;
    if (ectx) IUnknown_AddRef((IUnknown *)ectx);
    /* ID2D1EffectContext slots: 0..2 IUnknown, 3 GetDpi, 4 CreateEffect, 5 GetMaxFL, 6 CreateTransformNodeFromEffect */
    ((ectx_get_dpi_t)SLOT(ectx, 3))(ectx, &g_ectx_dpix, &g_ectx_dpiy);
    void *sub_fx = NULL;
    HRESULT hr = ((ectx_create_eff_t)SLOT(ectx, 4))(ectx, &kCLSID_Flood, &sub_fx);
    if (SUCCEEDED(hr) && sub_fx) {
        void *tn = NULL;
        g_tn_from_eff_hr = ((ectx_create_tn_t)SLOT(ectx, 6))(ectx, sub_fx, &tn);
        if (SUCCEEDED(g_tn_from_eff_hr) && tn) {
            ((tg_set_single_t)SLOT(graph, 4))(graph, tn); /* SetSingleTransformNode = slot 4 */
            IUnknown_Release((IUnknown *)tn);
        }
        IUnknown_Release((IUnknown *)sub_fx);
    }
    return S_OK;
}
static HRESULT WINAPI me_prepare(void *self, UINT32 ct)
{
    MockEffectImpl *m = (MockEffectImpl *)self;
    g_prep_ct = ct;
    if (m->ectx) ((ectx_get_dpi_t)SLOT(m->ectx, 3))(m->ectx, &g_prep_dpix, &g_prep_dpiy);
    return S_OK;
}
static HRESULT WINAPI me_set_graph(void *self, void *g) { (void)self; (void)g; return S_OK; }
static void *g_me_vtbl[6] = { (void *)me_qi, (void *)me_addref, (void *)me_release, (void *)me_init, (void *)me_prepare, (void *)me_set_graph };
static HRESULT WINAPI mock_effect_factory(IUnknown **out)
{
    MockEffectImpl *m = (MockEffectImpl *)calloc(1, sizeof(*m));
    if (!m) return E_OUTOFMEMORY;
    m->vtbl = g_me_vtbl;
    m->refs = 1;
    *out = (IUnknown *)m;
    return S_OK;
}

/* ---------- Minimal Mock IDWriteFontFace4 for ColorBitmap & SVG Glyph tests ---------- */
static const GUID kIID_IDWriteFontFace4 = { 0x27f2a904, 0x4eb8, 0x441d, { 0x96, 0x78, 0x05, 0x63, 0xf5, 0x3e, 0x3e, 0x2f } };
static const GUID kIID_IDWriteFontFace = { 0x5f49804d, 0x7024, 0x4d43, { 0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49 } };
typedef struct {
    const void *imageData;
    UINT32 imageDataSize;
    UINT32 uniqueDataId;
    UINT32 pixelsPerEm;
    D2D1_SIZE_U pixelSize;
    POINT horizontalLeftOrigin;
    POINT horizontalRightOrigin;
    POINT verticalTopOrigin;
    POINT verticalBottomOrigin;
} DWGlyphImageData;
_Static_assert(sizeof(DWGlyphImageData) == (sizeof(void *) == 8 ? 64 : 56), "DWGlyphImageData ABI size");

static uint32_t g_mock_bgra[16];
static const char g_mock_svg_glyph[] =
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'><rect x='0' y='0' width='16' height='16' fill='#00ff00'/></svg>";

typedef struct { void **vtbl; LONG refs; } MockFF4;
static HRESULT WINAPI mff_qi(void *self, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IDWriteFontFace) || IsEqualGUID(iid, &kIID_IDWriteFontFace4)) {
        *out = self;
        InterlockedIncrement(&((MockFF4 *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mff_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockFF4 *)self)->refs); }
static ULONG WINAPI mff_release(void *self)
{
    ULONG r = (ULONG)InterlockedDecrement(&((MockFF4 *)self)->refs);
    if (!r) free(self);
    return r;
}
static void WINAPI mff_get_metrics(void *self, DWRITE_FONT_METRICS *m)
{
    (void)self;
    memset(m, 0, sizeof(*m));
    m->designUnitsPerEm = 16;
    m->ascent = 16;
}
static HRESULT WINAPI mff_get_glyph_image_data(void *self, UINT16 glyph, UINT32 ppem, int fmt, DWGlyphImageData *out, void **ctx)
{
    (void)self; (void)ppem;
    memset(out, 0, sizeof(*out));
    *ctx = NULL;
    if (glyph == 1 && fmt == 0x80 /* PREMULTIPLIED_B8G8R8A8 */) {
        for (int i = 0; i < 16; i++) g_mock_bgra[i] = 0xFF0000FFu; /* pure red BGRA */
        out->uniqueDataId = 1;
        out->pixelsPerEm = 16;
        out->pixelSize.width = 4;
        out->pixelSize.height = 4;
        out->imageData = g_mock_bgra;
        out->imageDataSize = sizeof(g_mock_bgra);
        return S_OK;
    }
    if (glyph == 2 && fmt == 0x04 /* SVG */) {
        out->uniqueDataId = 2;
        out->pixelsPerEm = 16;
        out->imageData = g_mock_svg_glyph;
        out->imageDataSize = (UINT32)(sizeof(g_mock_svg_glyph) - 1);
        return S_OK;
    }
    if (glyph == 3 && fmt == 0x80 /* overflow pitch test */) {
        out->uniqueDataId = 3;
        out->pixelsPerEm = 16;
        out->pixelSize.width = 0x40000001u;
        out->pixelSize.height = 1;
        out->imageData = g_mock_bgra;
        out->imageDataSize = sizeof(g_mock_bgra);
        return S_OK;
    }
    return S_OK;
}
static void WINAPI mff_rel_glyph_image_data(void *self, void *ctx) { (void)self; (void)ctx; }
static HRESULT WINAPI mff_stub(void) { return E_NOTIMPL; }
static void *g_mff_vtbl[54];
static MockFF4 *make_mock_ff4(void)
{
    for (int i = 0; i < 54; i++) g_mff_vtbl[i] = (void *)mff_stub;
    g_mff_vtbl[0] = (void *)mff_qi;
    g_mff_vtbl[1] = (void *)mff_addref;
    g_mff_vtbl[2] = (void *)mff_release;
    g_mff_vtbl[8] = (void *)mff_get_metrics; /* IDWriteFontFace::GetMetrics = slot 8 */
    g_mff_vtbl[51] = (void *)mff_get_glyph_image_data; /* IDWriteFontFace4::GetGlyphImageData = slot 51 */
    g_mff_vtbl[52] = (void *)mff_rel_glyph_image_data; /* IDWriteFontFace4::ReleaseGlyphImageData = slot 52 */
    MockFF4 *m = (MockFF4 *)calloc(1, sizeof(*m));
    m->vtbl = g_mff_vtbl;
    m->refs = 1;
    return m;
}

/* Helper: readback 32x32 BGRA target bitmap via CPU_READ staging bitmap */
static int read_pixels(ID2D1DeviceContext *dc, ID2D1Bitmap1 *target, uint32_t *out, UINT32 w, UINT32 h)
{
    D2D1_BITMAP_PROPERTIES1 sp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f,
                                   D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    ID2D1Bitmap1 *cpu = NULL;
    D2D1_SIZE_U sz = { w, h };
    if (FAILED(((dc_create_bmp1_t)SLOT(dc, DC_CREATE_BMP1))(dc, sz, NULL, 0, &sp, &cpu)) || !cpu) return 0;
    D2D1_POINT_2U pt = { 0, 0 };
    D2D1_RECT_U rc = { 0, 0, w, h };
    HRESULT hr = ID2D1Bitmap_CopyFromBitmap(AS_BMP(cpu), &pt, AS_BMP(target), &rc);
    if (FAILED(hr)) { REL(cpu); return 0; }
    D2D1_MAPPED_RECT mr = {};
    hr = ID2D1Bitmap1_Map(cpu, D2D1_MAP_OPTIONS_READ, &mr);
    if (FAILED(hr)) { REL(cpu); return 0; }
    for (UINT32 y = 0; y < h; y++) memcpy(out + y * w, mr.bits + y * mr.pitch, w * 4);
    ID2D1Bitmap1_Unmap(cpu);
    REL(cpu);
    return 1;
}

/* Build minimal channel-swapping ICC v2 profile (R->B, B->R) for testing ColorManagement custom ICC */
static size_t build_rb_swap_icc(uint8_t *p, size_t cap)
{
    if (cap < 368) return 0;
    memset(p, 0, 368);
    wr32be(p + 0, 368); /* size */
    wr32be(p + 8, 0x02100000); /* v2.1 */
    memcpy(p + 12, "mntrRGB XYZ ", 12);
    memcpy(p + 36, "acsp", 4);
    /* D50 illuminant */
    wr32be(p + 68, 0x0000F6D6); wr32be(p + 72, 0x00010000); wr32be(p + 76, 0x0000D32D);
    /* 7 tags: wtpt, rXYZ, gXYZ, bXYZ, rTRC, gTRC, bTRC */
    wr32be(p + 128, 7);
    struct { const char *t; uint32_t off, sz; } tags[7] = {
        { "wtpt", 216, 20 }, { "rXYZ", 236, 20 }, { "gXYZ", 256, 20 }, { "bXYZ", 276, 20 },
        { "rTRC", 296, 14 }, { "gTRC", 296, 14 }, { "bTRC", 296, 14 },
    };
    for (int i = 0; i < 7; i++) {
        uint8_t *e = p + 132 + i * 12;
        memcpy(e, tags[i].t, 4);
        wr32be(e + 4, tags[i].off);
        wr32be(e + 8, tags[i].sz);
    }
    /* wtpt = D65 */
    memcpy(p + 216, "XYZ ", 4); wr32be(p + 224, 0x0000F351); wr32be(p + 228, 0x00010000); wr32be(p + 232, 0x000116CC);
    /* rXYZ = sRGB Blue D50 primary (0.14307, 0.06061, 0.71410) */
    memcpy(p + 236, "XYZ ", 4); wr32be(p + 244, 0x000024A0); wr32be(p + 248, 0x00000F84); wr32be(p + 252, 0x0000B6CF);
    /* gXYZ = sRGB Green D50 primary (0.38515, 0.71687, 0.09708) */
    memcpy(p + 256, "XYZ ", 4); wr32be(p + 264, 0x00006299); wr32be(p + 268, 0x0000B785); wr32be(p + 272, 0x000018DA);
    /* bXYZ = sRGB Red D50 primary (0.43607, 0.22249, 0.01392) */
    memcpy(p + 276, "XYZ ", 4); wr32be(p + 284, 0x00006FA2); wr32be(p + 288, 0x000038F5); wr32be(p + 292, 0x00000390);
    /* TRC = gamma 2.2 (0x0233) */
    memcpy(p + 296, "curv", 4); wr32be(p + 304, 1); wr16be(p + 308, 0x0233);
    return 368;
}

/* Helper: encode 4x4 pure green PNG into memory using WIC, then base64-encode for SVG <image> */
static int make_data_uri_png(IWICImagingFactory *wic, char *out, size_t cap)
{
    IStream *st = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &st)) || !st) return 0;
    IWICBitmapEncoder *enc = NULL;
    if (FAILED(IWICImagingFactory_CreateEncoder(wic, &GUID_ContainerFormatPng, NULL, &enc)) || !enc) { IStream_Release(st); return 0; }
    IWICBitmapEncoder_Initialize(enc, st, WICBitmapEncoderNoCache);
    IWICBitmapFrameEncode *fr = NULL;
    if (FAILED(IWICBitmapEncoder_CreateNewFrame(enc, &fr, NULL)) || !fr) { IWICBitmapEncoder_Release(enc); IStream_Release(st); return 0; }
    IWICBitmapFrameEncode_Initialize(fr, NULL);
    IWICBitmapFrameEncode_SetSize(fr, 4, 4);
    WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
    IWICBitmapFrameEncode_SetPixelFormat(fr, &pf);
    uint32_t px[16];
    for (int i = 0; i < 16; i++) px[i] = 0xFF00FF00u; /* pure green */
    IWICBitmapFrameEncode_WritePixels(fr, 4, 16, sizeof(px), (BYTE *)px);
    IWICBitmapFrameEncode_Commit(fr);
    IWICBitmapEncoder_Commit(enc);
    IWICBitmapFrameEncode_Release(fr);
    IWICBitmapEncoder_Release(enc);

    STATSTG stg = {};
    IStream_Stat(st, &stg, STATFLAG_NONAME);
    ULONG n = (ULONG)stg.cbSize.QuadPart;
    uint8_t *raw = (uint8_t *)malloc(n + 1);
    LARGE_INTEGER z0 = { .QuadPart = 0 };
    IStream_Seek(st, z0, STREAM_SEEK_SET, NULL);
    ULONG got = 0;
    IStream_Read(st, raw, n, &got);
    IStream_Release(st);

    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t pos = (size_t)snprintf(out, cap, "data:image/png;base64,");
    for (ULONG i = 0; i < got && pos + 5 < cap; i += 3) {
        uint32_t v = ((uint32_t)raw[i] << 16) | ((i + 1 < got ? (uint32_t)raw[i + 1] : 0) << 8) | (i + 2 < got ? (uint32_t)raw[i + 2] : 0);
        out[pos++] = b64[(v >> 18) & 63];
        out[pos++] = b64[(v >> 12) & 63];
        out[pos++] = (i + 1 < got) ? b64[(v >> 6) & 63] : '=';
        out[pos++] = (i + 2 < got) ? b64[v & 63] : '=';
    }
    out[pos] = 0;
    free(raw);
    return got > 0;
}

static void test_d2d1_all(IWICImagingFactory *wic)
{
    HMODULE hd2d = LoadLibraryW(L"d2d1.dll");
    HMODULE hd3d = LoadLibraryW(L"d3d11.dll");
    CHECK(hd2d && hd3d, "LoadLibrary d2d1/d3d11");
    if (!hd2d || !hd3d) return;

    typedef HRESULT (WINAPI *d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    typedef HRESULT (WINAPI *d3d_create_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    d2d_create_t pD2D = (d2d_create_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    d3d_create_t pD3D = (d3d_create_t)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pD2D(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", hr);
    if (!fac) return;

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    hr = pD3D(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, NULL, &d3dctx);
    CHECK(hr == S_OK && d3d != NULL, "D3D11CreateDevice hr=%#lx", hr);
    if (!d3d) { REL(fac); return; }

    IDXGIDevice *dxgi = NULL;
    ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgi);
    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", hr);
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", hr);
    void *dc5 = NULL;
    IUnknown_QueryInterface((IUnknown *)dc, &kIID_ID2D1DeviceContext5, &dc5);
    CHECK(dc5 != NULL, "QI ID2D1DeviceContext5");

    /* 1. S12 P1 #20: CreateColorContextFromWicColorContext EXIF=2 (Adobe RGB 1998) */
    IWICColorContext *wcc = NULL;
    hr = IWICImagingFactory_CreateColorContext(wic, &wcc);
    CHECK(hr == S_OK && wcc != NULL, "WIC CreateColorContext hr=%#lx", hr);
    ID2D1ColorContext *adobe_cc = NULL;
    if (wcc) {
        hr = IWICColorContext_InitializeFromExifColorSpace(wcc, 2);
        CHECK(hr == S_OK, "InitializeFromExifColorSpace(2) hr=%#lx", hr);
        typedef HRESULT (WINAPI *cc_from_wic_t)(void *, IWICColorContext *, ID2D1ColorContext **);
        hr = ((cc_from_wic_t)SLOT(dc, DC_CREATE_CC_WIC))(dc, wcc, &adobe_cc);
        CHECK(hr == S_OK && adobe_cc != NULL, "CreateColorContextFromWicColorContext(EXIF=2) hr=%#lx", hr);
        if (adobe_cc) {
            CHECK(((cc_get_space_t)SLOT(adobe_cc, 4))(adobe_cc) == D2D1_COLOR_SPACE_CUSTOM,
                  "AdobeRGB space=%u want CUSTOM(0)", ((cc_get_space_t)SLOT(adobe_cc, 4))(adobe_cc));
            UINT32 psz = ((cc_get_psz_t)SLOT(adobe_cc, 5))(adobe_cc);
            CHECK(psz >= 128, "AdobeRGB profile size=%u want >=128", psz);
            if (psz >= 128) {
                BYTE *pb = (BYTE *)malloc(psz);
                hr = ((cc_get_prof_t)SLOT(adobe_cc, 6))(adobe_cc, pb, psz);
                CHECK(hr == S_OK && memcmp(pb + 36, "acsp", 4) == 0, "AdobeRGB ICC acsp header hr=%#lx", hr);
                free(pb);
            }
        }
        IWICColorContext_Release(wcc);
    }

    /* 2. S12 P1 #18: RegisterEffectFromStream + EffectContextImpl::GetDpi + CreateTransformNodeFromEffect */
    {
        static const GUID kCLSID_StreamEff = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x09 } };
        const char xml_u8[] = "\xEF\xBB\xBF<?xml version='1.0'?><Effect>"
            "<Property name='DisplayName' type='string' value='StreamFX'/>"
            "<Property name='Author' type='string' value='Test'/>"
            "<Property name='Category' type='string' value='Test'/>"
            "<Property name='Description' type='string' value='Test'/>"
            "<Inputs></Inputs></Effect>";
        IStream *st = SHCreateMemStream((const BYTE *)xml_u8, (UINT)(sizeof(xml_u8) - 1));
        CHECK(st != NULL, "SHCreateMemStream");
        typedef HRESULT (WINAPI *reg_stream_t)(void *, const GUID *, IStream *, const void *, UINT32, void *);
        hr = ((reg_stream_t)SLOT(fac, 22))(fac, &kCLSID_StreamEff, st, NULL, 0, (void *)mock_effect_factory);
        CHECK(hr == S_OK, "RegisterEffectFromStream(UTF-8 BOM) hr=%#lx", hr);
        IStream_Release(st);

        /* Win11 26100 (p8s3 d2d_reg_stream): EffectContext::GetDpi returns (96,96) in Initialize(),
         * then updates to live DC DPI (144,192) on PrepareForRender (via GetImageLocalBounds/DrawImage). */
        ID2D1RenderTarget_SetDpi(AS_RT(dc), 144.0f, 192.0f);
        g_ectx_dpix = g_ectx_dpiy = g_prep_dpix = g_prep_dpiy = 0.0f;
        g_prep_ct = 0;
        g_tn_from_eff_hr = E_FAIL;
        ID2D1Effect *ce = NULL;
        hr = ((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_StreamEff, &ce);
        CHECK(hr == S_OK && ce != NULL, "CreateEffect(stream custom) hr=%#lx", hr);
        CHECK(fabsf(g_ectx_dpix - 96.0f) < 0.01f && fabsf(g_ectx_dpiy - 96.0f) < 0.01f,
              "EffectContextImpl::GetDpi in Initialize = (%.1f, %.1f) want (96, 96)", g_ectx_dpix, g_ectx_dpiy);
        CHECK(g_tn_from_eff_hr == S_OK, "CreateTransformNodeFromEffect hr=%#lx", g_tn_from_eff_hr);
        if (ce) {
            D2D1_RECT_F bnd = { 0, 0, 0, 0 };
            ID2D1Image *cout = NULL;
            ((fx_get_out_t)SLOT(ce, FX_GET_OUT))(ce, &cout);
            if (cout) {
                ID2D1DeviceContext_GetImageLocalBounds(dc, cout, &bnd);
                REL(cout);
            }
            CHECK(fabsf(g_prep_dpix - 144.0f) < 0.01f && fabsf(g_prep_dpiy - 192.0f) < 0.01f && (g_prep_ct & 2u) != 0,
                  "EffectContextImpl::GetDpi in PrepareForRender = (%.1f, %.1f) ct=%#x want (144, 192)", g_prep_dpix, g_prep_dpiy, g_prep_ct);
            REL(ce);
        }
        ID2D1Factory1_UnregisterEffect(fac, &kCLSID_StreamEff);
        ID2D1RenderTarget_SetDpi(AS_RT(dc), 96.0f, 96.0f);
    }

    /* 3. S12 P1 #18: All 21 newly registered built-in effects */
    {
        UINT32 ret = 0, reg = 0;
        GUID ids[128];
        hr = ID2D1Factory1_GetRegisteredEffects(fac, ids, 128, &ret, &reg);
        CHECK(hr == S_OK && reg >= 51, "GetRegisteredEffects hr=%#lx reg=%u want >=51", hr, reg);
        for (int i = 0; i < (int)(sizeof(kNew21) / sizeof(kNew21[0])); i++) {
            ID2D1Effect *fx = NULL;
            hr = ((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, kNew21[i], &fx);
            CHECK(hr == S_OK && fx != NULL, "CreateEffect(new21[%d]) hr=%#lx", i, hr);
            if (fx) REL(fx);
        }
    }

    /* Create 32x32 target bitmap + solid red/blue/green input bitmaps for rendering tests */
    D2D1_BITMAP_PROPERTIES1 tp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
    D2D1_SIZE_U sz32 = { 32, 32 };
    ID2D1Bitmap1 *tgt = NULL;
    hr = ((dc_create_bmp1_t)SLOT(dc, DC_CREATE_BMP1))(dc, sz32, NULL, 0, &tp, &tgt);
    CHECK(hr == S_OK && tgt != NULL, "CreateBitmap target hr=%#lx", hr);
    uint32_t red_px[32 * 32], blue_px[32 * 32], px[32 * 32];
    for (int i = 0; i < 32 * 32; i++) { red_px[i] = 0xFFFF0000u; blue_px[i] = 0xFF0000FFu; }
    D2D1_BITMAP_PROPERTIES1 ip = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_NONE, NULL };
    ID2D1Bitmap1 *bmp_red = NULL, *bmp_blue = NULL;
    ((dc_create_bmp1_t)SLOT(dc, DC_CREATE_BMP1))(dc, sz32, red_px, 32 * 4, &ip, &bmp_red);
    ((dc_create_bmp1_t)SLOT(dc, DC_CREATE_BMP1))(dc, sz32, blue_px, 32 * 4, &ip, &bmp_blue);
    typedef void (WINAPI *dc_set_tgt_t)(void *, ID2D1Image *);
    ((dc_set_tgt_t)SLOT(dc, DC_SET_TARGET))(dc, (ID2D1Image *)tgt);

    /* 4. S12 P1 #17: CreateLookupTable3D + CLSID_D2D1LookupTable3D (R<->B swap) */
    {
        /* Win11 CreateLookupTable3D axis order: extents[0]=B (innermost), [1]=G, [2]=R (outermost). */
        BYTE lut_data[2 * 2 * 2 * 4];
        for (int r = 0; r < 2; r++)
            for (int g = 0; g < 2; g++)
                for (int b = 0; b < 2; b++) {
                    int idx = (r * 4 + g * 2 + b) * 4;
                    lut_data[idx + 0] = (BYTE)(b * 255);
                    lut_data[idx + 1] = (BYTE)(g * 255);
                    lut_data[idx + 2] = (BYTE)(r * 255);
                    lut_data[idx + 3] = 255;
                }
        UINT32 ext[3] = { 2, 2, 2 }, str[2] = { 8, 16 };
        typedef HRESULT (WINAPI *create_lut_t)(void *, UINT32, const UINT32 *, const BYTE *, UINT32, const UINT32 *, void **);
        void *lut = NULL;
        hr = ((create_lut_t)SLOT(dc5, DC2_CREATE_LUT3D))(dc5, 1 /* 8BPC_UNORM */, ext, lut_data, sizeof(lut_data), str, &lut);
        CHECK(hr == S_OK && lut != NULL, "CreateLookupTable3D hr=%#lx", hr);
        if (lut) {
            void *q = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)lut, &kIID_ID2D1LookupTable3D, &q) == S_OK && q != NULL, "LUT3D QI");
            if (q) REL(q);
            ID2D1Effect *fx = NULL;
            if (SUCCEEDED(((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_LookupTable3D, &fx)) && fx) {
                ((fx_set_in_t)SLOT(fx, FX_SET_IN))(fx, 0, (ID2D1Image *)bmp_red, TRUE);
                hr = ((fx_set_val_t)SLOT(fx, FX_SET_VAL))(fx, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&lut, sizeof(lut));
                CHECK(hr == S_OK, "LookupTable3D SetValue(Lut) hr=%#lx", hr);
                ID2D1RenderTarget_BeginDraw(AS_RT(dc));
                D2D1_COLOR_F clr = { 0, 0, 0, 0 };
                ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
                ID2D1Image *out_img = NULL;
                ((fx_get_out_t)SLOT(fx, FX_GET_OUT))(fx, &out_img);
                ((dc_draw_img_t)SLOT(dc, DC_DRAW_IMAGE))(dc, out_img, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                REL(out_img);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
                CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "LookupTable3D render hr=%#lx", hr);
                CHECK((px[16 * 32 + 16] & 0xFFu) > 200 && ((px[16 * 32 + 16] >> 16) & 0xFFu) < 40,
                      "LookupTable3D pixel=%#010x want blue (B>200,R<40)", px[16 * 32 + 16]);
                REL(fx);
            }
            REL(lut);
        }
    }

    /* 5. S12 P1 #19: ColorManagement custom ICC (R<->B swap profile) */
    {
        uint8_t icc[368];
        size_t icc_sz = build_rb_swap_icc(icc, sizeof(icc));
        ID2D1ColorContext *src_cc = NULL, *dst_cc = NULL;
        typedef HRESULT (WINAPI *dc_create_cc_t)(void *, UINT32, const BYTE *, UINT32, ID2D1ColorContext **);
        hr = ((dc_create_cc_t)SLOT(dc, DC_CREATE_CC))(dc, D2D1_COLOR_SPACE_CUSTOM, icc, (UINT32)icc_sz, &src_cc);
        CHECK(hr == S_OK && src_cc != NULL, "CreateColorContext(custom ICC) hr=%#lx", hr);
        ((dc_create_cc_t)SLOT(dc, DC_CREATE_CC))(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &dst_cc);
        if (src_cc && dst_cc) {
            ID2D1Effect *cm = NULL;
            if (SUCCEEDED(((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_ColorManagement, &cm)) && cm) {
                ((fx_set_in_t)SLOT(cm, FX_SET_IN))(cm, 0, (ID2D1Image *)bmp_red, TRUE);
                ((fx_set_val_t)SLOT(cm, FX_SET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_COLOR_CONTEXT, (const BYTE *)&src_cc, sizeof(src_cc));
                ((fx_set_val_t)SLOT(cm, FX_SET_VAL))(cm, 2, D2D1_PROPERTY_TYPE_COLOR_CONTEXT, (const BYTE *)&dst_cc, sizeof(dst_cc));
                ID2D1RenderTarget_BeginDraw(AS_RT(dc));
                D2D1_COLOR_F clr = { 0, 0, 0, 0 };
                ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
                ID2D1Image *oi = NULL;
                ((fx_get_out_t)SLOT(cm, FX_GET_OUT))(cm, &oi);
                ((dc_draw_img_t)SLOT(dc, DC_DRAW_IMAGE))(dc, oi, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                REL(oi);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
                CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "ColorManagement custom ICC render hr=%#lx", hr);
                CHECK((px[16 * 32 + 16] & 0xFFu) > 200 && ((px[16 * 32 + 16] >> 16) & 0xFFu) < 50,
                      "ColorManagement custom ICC pixel=%#010x want blue", px[16 * 32 + 16]);
                REL(cm);
            }
        }
        if (src_cc) REL(src_cc);
        if (dst_cc) REL(dst_cc);
    }

    /* 6. S12 P1 #17: DrawBitmap1 with 4x4 perspective matrix */
    {
        D2D1_MATRIX_4X4_F persp = { { {
            0.5f, 0.0f, 0.0f, 0.0f,
            0.0f, 0.5f, 0.0f, 0.0f,
            0.0f, 0.0f, 1.0f, 0.0f,
            16.0f, 16.0f, 0.0f, 1.0f
        } } };
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        D2D1_COLOR_F clr = { 0, 0, 0, 0 };
        ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
        D2D1_RECT_F dst = { 0, 0, 32, 32 };
        ((dc_draw_bmp1_t)SLOT(dc, DC_DRAW_BMP1))(dc, AS_BMP(bmp_red), &dst, 1.0f, D2D1_INTERPOLATION_MODE_LINEAR, NULL, &persp);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawBitmap1 persp hr=%#lx", hr);
        CHECK(px[4 * 32 + 4] == 0 && ((px[24 * 32 + 24] >> 16) & 0xFFu) > 200,
              "DrawBitmap1 persp: (4,4)=%#010x (want 0), (24,24)=%#010x (want red)", px[4 * 32 + 4], px[24 * 32 + 24]);
    }

    /* 7. S12 P1 #17: DrawSpriteBatch D2D1_SPRITE_OPTIONS_CLAMP_TO_SOURCE_RECTANGLE */
    {
        uint32_t atlas_px[2] = { 0xFFFF0000u, 0xFF0000FFu };
        D2D1_SIZE_U sz21 = { 2, 1 };
        ID2D1Bitmap1 *atlas = NULL;
        ((dc_create_bmp1_t)SLOT(dc, DC_CREATE_BMP1))(dc, sz21, atlas_px, 8, &ip, &atlas);
        typedef HRESULT (WINAPI *create_sb_t)(void *, void **);
        typedef HRESULT (WINAPI *add_sp_t)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *, const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *, UINT32, UINT32, UINT32, UINT32);
        typedef void (WINAPI *draw_sb_t)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
        void *sb = NULL;
        hr = ((create_sb_t)SLOT(dc5, DC3_CREATE_SPRITE_BATCH))(dc5, &sb);
        CHECK(hr == S_OK && sb != NULL, "CreateSpriteBatch hr=%#lx", hr);
        if (sb && atlas) {
            D2D1_RECT_F dst = { 0, 0, 32, 32 };
            D2D1_RECT_U src = { 0, 0, 1, 1 };
            ((add_sp_t)SLOT(sb, 4))(sb, 1, &dst, &src, NULL, NULL, sizeof(dst), sizeof(src), 0, 0);
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ID2D1RenderTarget_SetAntialiasMode(AS_RT(dc), D2D1_ANTIALIAS_MODE_ALIASED);
            ((draw_sb_t)SLOT(dc5, DC3_DRAW_SPRITE_BATCH))(dc5, sb, 0, 1, AS_BMP(atlas), 1 /* LINEAR */, 1 /* CLAMP_TO_SOURCE_RECTANGLE */);
            ID2D1RenderTarget_SetAntialiasMode(AS_RT(dc), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSpriteBatch clamp hr=%#lx", hr);
            CHECK((px[16 * 32 + 31] & 0xFFu) == 0 && ((px[16 * 32 + 31] >> 16) & 0xFFu) > 200,
                  "DrawSpriteBatch CLAMP x=31 pixel=%#010x want pure red (B==0)", px[16 * 32 + 31]);
            REL(sb);
        }
        if (atlas) REL(atlas);
    }

    /* 8. S12 P1 #17: GetColorBitmapGlyphImage / DrawColorBitmapGlyphRun / GetSvgGlyphImage / DrawSvgGlyphRun */
    {
        MockFF4 *mff = make_mock_ff4();
        D2D1_POINT_2F org = { 0, 0 };
        D2D1_MATRIX_3X2_F gxf = {};
        ID2D1Image *gimg = NULL;
        typedef HRESULT (WINAPI *get_cb_img_t)(void *, UINT32, D2D1_POINT_2F, void *, FLOAT, UINT16, BOOL, const D2D1_MATRIX_3X2_F *, FLOAT, FLOAT, D2D1_MATRIX_3X2_F *, ID2D1Image **);
        typedef HRESULT (WINAPI *get_svg_img_t)(void *, D2D1_POINT_2F, void *, FLOAT, UINT16, BOOL, const D2D1_MATRIX_3X2_F *, ID2D1Brush *, void *, UINT32, D2D1_MATRIX_3X2_F *, ID2D1CommandList **);
        typedef void (WINAPI *draw_cb_run_t)(void *, UINT32, D2D1_POINT_2F, const DWRITE_GLYPH_RUN *, UINT32, UINT32);
        typedef void (WINAPI *draw_svg_run_t)(void *, D2D1_POINT_2F, const DWRITE_GLYPH_RUN *, ID2D1Brush *, void *, UINT32, UINT32);

        hr = ((get_cb_img_t)SLOT(dc5, DC4_GET_COLOR_BMP_GLYPH_IMG))(dc5, 0x80 /* BGRA */, org, mff, 16.0f, 1, FALSE, NULL, 96.f, 96.f, &gxf, &gimg);
        CHECK(hr == S_OK && gimg != NULL, "GetColorBitmapGlyphImage hr=%#lx img=%p", hr, (void *)gimg);
        if (gimg) REL(gimg);

        ID2D1CommandList *svg_cl = NULL;
        hr = ((get_svg_img_t)SLOT(dc5, DC4_GET_SVG_GLYPH_IMG))(dc5, org, mff, 16.0f, 2, FALSE, NULL, NULL, NULL, 0, &gxf, &svg_cl);
        CHECK(hr == S_OK && svg_cl != NULL, "GetSvgGlyphImage hr=%#lx cl=%p", hr, (void *)svg_cl);
        if (svg_cl) REL(svg_cl);

        UINT16 g1 = 1, g2 = 2;
        FLOAT adv = 16.0f;
        DWRITE_GLYPH_RUN run = {};
        run.fontFace = (IDWriteFontFace *)mff;
        run.fontEmSize = 16.0f;
        run.glyphCount = 1;
        run.glyphIndices = &g1;
        run.glyphAdvances = &adv;

        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        D2D1_COLOR_F clr = { 0, 0, 0, 0 };
        ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
        ((draw_cb_run_t)SLOT(dc5, DC4_DRAW_COLOR_BMP_GLYPH_RUN))(dc5, 0x80, org, &run, 0, 0);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawColorBitmapGlyphRun hr=%#lx", hr);
        int lit_cb = 0;
        for (int i = 0; i < 32 * 32; i++) if (px[i] != 0) lit_cb++;
        CHECK(lit_cb > 0, "DrawColorBitmapGlyphRun lit=%d want >0", lit_cb);

        run.glyphIndices = &g2;
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
        ((draw_svg_run_t)SLOT(dc5, DC4_DRAW_SVG_GLYPH_RUN))(dc5, org, &run, NULL, NULL, 0, 0);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSvgGlyphRun hr=%#lx", hr);
        int lit_svg = 0;
        for (int i = 0; i < 32 * 32; i++) if (((px[i] >> 8) & 0xFFu) > 150) lit_svg++;
        CHECK(lit_svg > 0, "DrawSvgGlyphRun green lit=%d want >0", lit_svg);

        /* Finding #1: overflow pixelSize rejected cleanly */
        ID2D1Image *cb_img = NULL;
        hr = ((get_cb_img_t)SLOT(dc5, DC4_GET_COLOR_BMP_GLYPH_IMG))(dc5, 0x80u, org, mff, 16.f, 3, FALSE, NULL, 96.f, 96.f, &gxf, &cb_img);
        CHECK(hr == E_INVALIDARG && cb_img == NULL, "GetColorBitmapGlyphImage overflow hr=%#lx", hr);

        /* Finding #14: DrawColorBitmapGlyphRun into CommandList records origin transform */
        {
            ID2D1CommandList *cl = NULL;
            if (SUCCEEDED(dc->lpVtbl->CreateCommandList(dc, &cl)) && cl) {
                dc->lpVtbl->SetTarget(dc, (ID2D1Image *)cl);
                ID2D1RenderTarget_BeginDraw(AS_RT(dc));
                D2D1_POINT_2F o16 = { 16.f, 16.f };
                run.glyphIndices = &g1;
                ((draw_cb_run_t)SLOT(dc5, DC4_DRAW_COLOR_BMP_GLYPH_RUN))(dc5, 0x80u, o16, &run, 0, 0);
                ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
                typedef HRESULT (WINAPI *cl_close_t)(void *);
                ((cl_close_t)SLOT(cl, 5))(cl); /* ID2D1CommandList: 0..2 IUnknown, 3 GetFactory, 4 Stream, 5 Close */
                dc->lpVtbl->SetTarget(dc, (ID2D1Image *)tgt);
                ID2D1RenderTarget_BeginDraw(AS_RT(dc));
                ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
                ((dc_draw_img_t)SLOT(dc, DC_DRAW_IMAGE))(dc, (ID2D1Image *)cl, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
                CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "CommandList DrawColorBitmapGlyphRun");
                CHECK(px[2 * 32 + 2] == 0 && (px[17 * 32 + 17] & 0xFFu) > 200,
                      "CommandList ColorBmp transform: (2,2)=%#010x (want 0) (17,17)=%#010x (want blue)", px[2 * 32 + 2], px[17 * 32 + 17]);
                REL(cl);
            }
        }

        REL(mff);
    }

    /* 9. S12 P1 #18: Render verification + R1 findings #3/#4/#5/#10 regressions */
    {
        /* Finding #3: CLSID_D2D1BitmapSource rejects non-IWICBitmapSource (e.g. ID2D1Bitmap1) */
        ID2D1Effect *bsrc = NULL;
        if (SUCCEEDED(((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_BitmapSource, &bsrc)) && bsrc) {
            IUnknown *bad_src = (IUnknown *)bmp_red;
            hr = ((fx_set_val_t)SLOT(bsrc, FX_SET_VAL))(bsrc, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&bad_src, sizeof(bad_src));
            CHECK(hr == E_INVALIDARG, "BitmapSource rejects non-IWICBitmapSource hr=%#lx want E_INVALIDARG", hr);
            /* Valid IWICBitmapSource on MT factory */
            IWICBitmap *wb = NULL;
            if (SUCCEEDED(IWICImagingFactory_CreateBitmap(wic, 4, 4, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb)) && wb) {
                hr = ((fx_set_val_t)SLOT(bsrc, FX_SET_VAL))(bsrc, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&wb, sizeof(wb));
                CHECK(hr == S_OK, "BitmapSource accepts IWICBitmap hr=%#lx", hr);
                IUnknown *got = NULL;
                typedef HRESULT (WINAPI *fx_get_val_t)(ID2D1Effect *, UINT32, UINT32, BYTE *, UINT32);
                hr = ((fx_get_val_t)SLOT(bsrc, 11))(bsrc, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (BYTE *)&got, sizeof(got));
                CHECK(hr == S_OK && got != NULL, "BitmapSource GetValue(0) hr=%#lx got=%p", hr, got);
                if (got) REL(got);
                /* R2 Finding #1: verify exact refcount on SetValue(0, NULL) & no double-release */
                IUnknown *null_u = NULL;
                hr = ((fx_set_val_t)SLOT(bsrc, FX_SET_VAL))(bsrc, 0, D2D1_PROPERTY_TYPE_IUNKNOWN, (const BYTE *)&null_u, sizeof(null_u));
                CHECK(hr == S_OK, "BitmapSource SetValue(0, NULL) hr=%#lx", hr);
                ULONG rc = IWICBitmap_Release(wb);
                CHECK(rc == 0, "BitmapSource IWICBitmap refcount after clear=%lu want 0", rc);
            }
            REL(bsrc);
        }

        /* Finding #4: CrossFade & ConvolveMatrix InvalidateEffectInputRectangle/GetEffectInvalidRectangles (no in[1] OOB!) */
        ID2D1Effect *cf = NULL;
        if (SUCCEEDED(((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_CrossFade, &cf)) && cf) {
            ((fx_set_in_t)SLOT(cf, FX_SET_IN))(cf, 0, (ID2D1Image *)bmp_red, TRUE);
            ((fx_set_in_t)SLOT(cf, FX_SET_IN))(cf, 1, (ID2D1Image *)bmp_blue, TRUE);
            float w = 0.5f;
            ((fx_set_val_t)SLOT(cf, FX_SET_VAL))(cf, 0, D2D1_PROPERTY_TYPE_FLOAT, (const BYTE *)&w, 4);
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ID2D1Image *oi = NULL;
            ((fx_get_out_t)SLOT(cf, FX_GET_OUT))(cf, &oi);
            ((dc_draw_img_t)SLOT(dc, DC_DRAW_IMAGE))(dc, oi, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            REL(oi);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "CrossFade render hr=%#lx", hr);
            uint32_t c = px[16 * 32 + 16];
            int b = (int)(c & 0xFFu), r = (int)((c >> 16) & 0xFFu);
            CHECK(abs(r - 128) <= 8 && abs(b - 128) <= 8, "CrossFade center=%#010x (r=%d b=%d want ~128,~128)", c, r, b);
            /* Trigger changed() on CrossFade (1-element vector!) */
            D2D1_RECT_F ir = { 4.f, 4.f, 12.f, 12.f };
            hr = dc->lpVtbl->InvalidateEffectInputRectangle(dc, cf, 0, &ir);
            UINT32 ninv = 0;
            D2D1_RECT_F out_inv[4] = {};
            if (SUCCEEDED(hr) && SUCCEEDED(dc->lpVtbl->GetEffectInvalidRectangleCount(dc, cf, &ninv)) && ninv > 0 && ninv <= 4)
                hr = dc->lpVtbl->GetEffectInvalidRectangles(dc, cf, out_inv, ninv);
            CHECK(hr == S_OK && ninv >= 1, "CrossFade GetEffectInvalidRectangles hr=%#lx n=%u", hr, ninv);
            REL(cf);
        }

        /* Finding #5: CLUT custom ICC -> sRGB via mscms preserves R vs B (no BM_RGBTRIPLETS swap) */
        {
            /* Build minimal ICC v2 profile with identity mft1 A2B0 (no rXYZ/gXYZ/bXYZ) -> forces mscms path */
            uint8_t clut_icc[128 + 4 + 12 + 48 + 256 * 3 + 2 * 2 * 2 * 3 + 256 * 3];
            memset(clut_icc, 0, sizeof(clut_icc));
            wr32be(clut_icc + 0, (uint32_t)sizeof(clut_icc));
            wr32be(clut_icc + 8, 0x02100000u);
            memcpy(clut_icc + 12, "mntrRGB XYZ ", 12);
            memcpy(clut_icc + 36, "acsp", 4);
            wr32be(clut_icc + 68, 0x0000F6D6u); wr32be(clut_icc + 72, 0x00010000u); wr32be(clut_icc + 76, 0x0000D32Du);
            wr32be(clut_icc + 128, 1);
            memcpy(clut_icc + 132, "A2B0", 4);
            wr32be(clut_icc + 136, 144);
            wr32be(clut_icc + 140, (uint32_t)(sizeof(clut_icc) - 144));
            uint8_t *mft = clut_icc + 144;
            memcpy(mft, "mft1", 4);
            mft[8] = 3; mft[9] = 3; mft[10] = 2; /* 3 in, 3 out, grid=2 */
            wr32be(mft + 12, 0x00010000u); wr32be(mft + 28, 0x00010000u); wr32be(mft + 44, 0x00010000u); /* identity matrix */
            for (int c = 0; c < 3; c++)
                for (int i = 0; i < 256; i++) mft[48 + c * 256 + i] = (uint8_t)i;
            /* 2x2x2 CLUT mapping (R,G,B) in {0,1}^3 to sRGB D50 XYZ (scaled by 1/1.99997 in mft1):
             * pure Red (1,0,0) -> X=0.436, Y=0.222, Z=0.014 -> mft1 bytes (56, 28, 2) */
            uint8_t *grid = mft + 48 + 768;
            const uint8_t corners[8][3] = {
                {0,0,0}, {18,8,91}, {49,92,12}, {67,100,103},
                {56,28,2}, {74,36,93}, {105,120,14}, {123,128,105}
            };
            for (int i = 0; i < 8; i++) { grid[i*3+0]=corners[i][0]; grid[i*3+1]=corners[i][1]; grid[i*3+2]=corners[i][2]; }
            for (int c = 0; c < 3; c++)
                for (int i = 0; i < 256; i++) mft[48 + 768 + 24 + c * 256 + i] = (uint8_t)i;
            ID2D1ColorContext *clut_cc = NULL, *srgb_cc = NULL;
            if (SUCCEEDED(dc->lpVtbl->CreateColorContext(dc, D2D1_COLOR_SPACE_CUSTOM, clut_icc, (UINT32)sizeof(clut_icc), &clut_cc)) && clut_cc &&
                SUCCEEDED(dc->lpVtbl->CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &srgb_cc)) && srgb_cc) {
                ID2D1Effect *cm = NULL;
                if (SUCCEEDED(((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_ColorManagement, &cm)) && cm) {
                    ((fx_set_in_t)SLOT(cm, FX_SET_IN))(cm, 0, (ID2D1Image *)bmp_red, TRUE);
                    ((fx_set_val_t)SLOT(cm, FX_SET_VAL))(cm, 0, D2D1_PROPERTY_TYPE_COLOR_CONTEXT, (const BYTE *)&clut_cc, sizeof(clut_cc));
                    ((fx_set_val_t)SLOT(cm, FX_SET_VAL))(cm, 2, D2D1_PROPERTY_TYPE_COLOR_CONTEXT, (const BYTE *)&srgb_cc, sizeof(srgb_cc));
                    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
                    D2D1_COLOR_F clr = { 0, 0, 0, 0 };
                    ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
                    ID2D1Image *oi = NULL;
                    ((fx_get_out_t)SLOT(cm, FX_GET_OUT))(cm, &oi);
                    ((dc_draw_img_t)SLOT(dc, DC_DRAW_IMAGE))(dc, oi, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                    REL(oi);
                    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
                    CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "ColorManagement CLUT->sRGB render hr=%#lx", hr);
                    uint32_t c = px[16 * 32 + 16];
                    int r = (int)((c >> 16) & 0xFFu), b = (int)(c & 0xFFu);
                    CHECK(r > 180 && b < 40, "ColorManagement CLUT->sRGB R/B preserved: %#010x (r=%d b=%d)", c, r, b);
                    REL(cm);
                }
            }
            if (clut_cc) REL(clut_cc);
            if (srgb_cc) REL(srgb_cc);
        }
        ID2D1Effect *ck = NULL;
        if (SUCCEEDED(((dc_create_eff_t)SLOT(dc, DC_CREATE_EFFECT))(dc, &kCLSID_ChromaKey, &ck)) && ck) {
            ((fx_set_in_t)SLOT(ck, FX_SET_IN))(ck, 0, (ID2D1Image *)bmp_red, TRUE);
            float key[3] = { 1.0f, 0.0f, 0.0f };
            ((fx_set_val_t)SLOT(ck, FX_SET_VAL))(ck, 0, D2D1_PROPERTY_TYPE_VECTOR3, (const BYTE *)key, sizeof(key));
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ID2D1Image *oi = NULL;
            ((fx_get_out_t)SLOT(ck, FX_GET_OUT))(ck, &oi);
            ((dc_draw_img_t)SLOT(dc, DC_DRAW_IMAGE))(dc, oi, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            REL(oi);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "ChromaKey render hr=%#lx", hr);
            CHECK((px[16 * 32 + 16] >> 24) == 0, "ChromaKey red pixel=%#010x want alpha==0", px[16 * 32 + 16]);
            REL(ck);
        }
    }

    /* 10. S12 P1 #23: SVG gradient href inheritance, <clipPath>, <symbol viewBox>, <image> data-URI */
    {
        typedef HRESULT (WINAPI *create_svg_t)(void *, IStream *, D2D1_SIZE_F, void **);
        typedef void (WINAPI *draw_svg_t)(void *, void *);
        D2D1_SIZE_F vp32 = { 32.f, 32.f };

        const char svg_grad[] =
            "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
            "<defs>"
            "<linearGradient id='base'><stop offset='0' stop-color='#ff0000'/><stop offset='1' stop-color='#0000ff'/></linearGradient>"
            "<linearGradient id='derived' href='#base' x1='0' y1='0' x2='1' y2='0'/>"
            "<linearGradient id='cyc' href='#cyc'/>"
            "</defs>"
            "<rect x='0' y='0' width='32' height='32' fill='url(#derived)'/>"
            "<rect x='0' y='0' width='4' height='4' fill='url(#cyc)'/>"
            "</svg>";
        IStream *st = SHCreateMemStream((const BYTE *)svg_grad, (UINT)(sizeof(svg_grad) - 1));
        void *doc = NULL;
        hr = ((create_svg_t)SLOT(dc5, DC5_CREATE_SVG_DOC))(dc5, st, vp32, &doc);
        IStream_Release(st);
        CHECK(hr == S_OK && doc != NULL, "CreateSvgDocument(grad href) hr=%#lx", hr);
        if (doc) {
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ((draw_svg_t)SLOT(dc5, DC5_DRAW_SVG_DOC))(dc5, doc);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSvgDocument(grad href)");
            CHECK(((px[16 * 32 + 2] >> 16) & 0xFFu) > 180 && (px[16 * 32 + 29] & 0xFFu) > 180,
                  "SVG grad href: left=%#010x right=%#010x", px[16 * 32 + 2], px[16 * 32 + 29]);
            REL(doc);
        }

        const char svg_clip[] =
            "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
            "<defs><clipPath id='cp'><rect x='0' y='0' width='16' height='32'/></clipPath></defs>"
            "<rect x='0' y='0' width='32' height='32' fill='#ff0000' clip-path='url(#cp)'/>"
            "</svg>";
        st = SHCreateMemStream((const BYTE *)svg_clip, (UINT)(sizeof(svg_clip) - 1));
        doc = NULL;
        hr = ((create_svg_t)SLOT(dc5, DC5_CREATE_SVG_DOC))(dc5, st, vp32, &doc);
        IStream_Release(st);
        if (SUCCEEDED(hr) && doc) {
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ((draw_svg_t)SLOT(dc5, DC5_DRAW_SVG_DOC))(dc5, doc);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSvgDocument(clipPath)");
            CHECK(((px[16 * 32 + 4] >> 16) & 0xFFu) > 200 && px[16 * 32 + 24] == 0,
                  "SVG clipPath: left=%#010x (want red) right=%#010x (want 0)", px[16 * 32 + 4], px[16 * 32 + 24]);
            REL(doc);
        }

        const char svg_sym[] =
            "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
            "<symbol id='s' viewBox='0 0 10 10'><rect x='0' y='0' width='10' height='10' fill='#0000ff'/></symbol>"
            "<use href='#s' x='0' y='0' width='32' height='32'/>"
            "</svg>";
        st = SHCreateMemStream((const BYTE *)svg_sym, (UINT)(sizeof(svg_sym) - 1));
        doc = NULL;
        hr = ((create_svg_t)SLOT(dc5, DC5_CREATE_SVG_DOC))(dc5, st, vp32, &doc);
        IStream_Release(st);
        if (SUCCEEDED(hr) && doc) {
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ((draw_svg_t)SLOT(dc5, DC5_DRAW_SVG_DOC))(dc5, doc);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSvgDocument(symbol viewBox)");
            CHECK((px[24 * 32 + 24] & 0xFFu) > 200, "SVG symbol viewBox (24,24)=%#010x want blue", px[24 * 32 + 24]);
            REL(doc);
        }

        /* Finding #12: <use href='#s2'/> without width/height preserves <symbol>'s own width/height (16x16, not 32x32) */
        const char svg_sym_own[] =
            "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
            "<symbol id='s2' width='16' height='16' viewBox='0 0 10 10'><rect x='0' y='0' width='10' height='10' fill='#00ff00'/></symbol>"
            "<use href='#s2'/>"
            "</svg>";
        st = SHCreateMemStream((const BYTE *)svg_sym_own, (UINT)(sizeof(svg_sym_own) - 1));
        doc = NULL;
        hr = ((create_svg_t)SLOT(dc5, DC5_CREATE_SVG_DOC))(dc5, st, vp32, &doc);
        IStream_Release(st);
        if (SUCCEEDED(hr) && doc) {
            ID2D1RenderTarget_BeginDraw(AS_RT(dc));
            D2D1_COLOR_F clr = { 0, 0, 0, 0 };
            ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
            ((draw_svg_t)SLOT(dc5, DC5_DRAW_SVG_DOC))(dc5, doc);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
            CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSvgDocument(symbol own size)");
            CHECK(((px[8 * 32 + 8] >> 8) & 0xFFu) > 200 && px[24 * 32 + 24] == 0,
                  "SVG symbol own size: (8,8)=%#010x (want green) (24,24)=%#010x (want 0)", px[8 * 32 + 8], px[24 * 32 + 24]);
            REL(doc);
        }

        char uri[2048];
        if (make_data_uri_png(wic, uri, sizeof(uri))) {
            char svg_img[2560];
            snprintf(svg_img, sizeof(svg_img),
                     "<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32'>"
                     "<image x='0' y='0' width='32' height='32' href='%s'/>"
                     "</svg>", uri);
            st = SHCreateMemStream((const BYTE *)svg_img, (UINT)strlen(svg_img));
            doc = NULL;
            hr = ((create_svg_t)SLOT(dc5, DC5_CREATE_SVG_DOC))(dc5, st, vp32, &doc);
            IStream_Release(st);
            if (SUCCEEDED(hr) && doc) {
                ID2D1RenderTarget_BeginDraw(AS_RT(dc));
                D2D1_COLOR_F clr = { 0, 0, 0, 0 };
                ID2D1RenderTarget_Clear(AS_RT(dc), &clr);
                ((draw_svg_t)SLOT(dc5, DC5_DRAW_SVG_DOC))(dc5, doc);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
                CHECK(hr == S_OK && read_pixels(dc, tgt, px, 32, 32), "DrawSvgDocument(image data-URI)");
                CHECK(((px[16 * 32 + 16] >> 8) & 0xFFu) > 200, "SVG <image> center=%#010x want green", px[16 * 32 + 16]);
                REL(doc);
            }
        }
    }

    if (adobe_cc) REL(adobe_cc);
    if (bmp_red) REL(bmp_red);
    if (bmp_blue) REL(bmp_blue);
    if (tgt) REL(tgt);
    if (dc5) REL(dc5);
    REL(dc);
    REL(dev);
    REL(dxgi);
    REL(d3dctx);
    REL(d3d);
    REL(fac);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_s140_ui_gdi();

    IWICImagingFactory *wic = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic != NULL, "CoCreateInstance(WIC) hr=%#lx", hr);
    if (wic) {
        test_wic_meta(wic);
        test_d2d1_all(wic);
        IWICImagingFactory_Release(wic);
    }
    test_dwrite_colrv1();

    CoUninitialize();
    if (fails) {
        fprintf(stderr, "TEST_STUBS_P1_W9_1440 FAILED (%d/%d checks failed)\n", fails, checks);
        return 1;
    }
    printf("TEST_STUBS_P1_W9_1440 OK (%d checks)\n", checks);
    return 0;
}
