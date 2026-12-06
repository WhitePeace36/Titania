/*
 * wing32.dll: WinG fast DIB/DC blitting API (10 exports), backed by GDI DIBSections.
 */
#include "titania.h"
#include "ui.h"
#include <string.h>

namespace {

struct bmih_ {
    DWORD biSize;
    LONG biWidth, biHeight;
    WORD biPlanes, biBitCount;
    DWORD biCompression, biSizeImage;
    LONG biXPelsPerMeter, biYPelsPerMeter;
    DWORD biClrUsed, biClrImportant;
};
struct bitmap_ {
    LONG bmType, bmWidth, bmHeight, bmWidthBytes;
    WORD bmPlanes, bmBitsPixel;
    void *bmBits;
};
struct dibsection_ {
    bitmap_ dsBm;
    bmih_ dsBmih;
    DWORD dsBitfields[3];
    HANDLE dshSection;
    DWORD dsOffset;
};
static_assert(sizeof(bmih_) == 40, "BITMAPINFOHEADER size");
static_assert(sizeof(dibsection_) == (TT_64 ? 104 : 84), "DIBSECTION size");

} /* anonymous namespace */

static WINAPI HDC tt_WinGCreateDC(void)
{
    UI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC));
    return CreateCompatibleDC_ ? CreateCompatibleDC_(nullptr) : nullptr;
}

static WINAPI BOOL tt_WinGRecommendDIBFormat(void *bmi)
{
    NTSTATUS st = 0;
    if (!bmi || !tt_probe_write_range(bmi, sizeof(bmih_), &st)) return FALSE;
    bmih_ h = {};
    h.biSize = sizeof(bmih_);
    h.biWidth = 1;
    h.biHeight = 1;
    h.biPlanes = 1;
    h.biBitCount = 8;
    h.biCompression = 0 /* BI_RGB */;
    memcpy(bmi, &h, sizeof h);
    return TRUE;
}

static WINAPI HANDLE tt_WinGCreateBitmap(HDC hdc, const void *bmi, void **bits)
{
    NTSTATUS st = 0;
    if (!bmi || !tt_probe_read_range(bmi, sizeof(bmih_), &st)) return nullptr;
    if (bits && !tt_probe_write_range(bits, sizeof(void *), &st)) return nullptr;
    UI("gdi32", CreateDIBSection, HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD));
    if (!CreateDIBSection_) return nullptr;
    void *ptr = nullptr;
    HANDLE hbmp = CreateDIBSection_(hdc, bmi, 0 /* DIB_RGB_COLORS */, &ptr, nullptr, 0);
    if (bits) *bits = hbmp ? ptr : nullptr;
    return hbmp;
}

static WINAPI void *tt_WinGGetDIBPointer(HANDLE hbmp, void *bmi)
{
    if (!hbmp) return nullptr;
    UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
    if (!GetObjectW_) return nullptr;
    dibsection_ ds = {};
    if (GetObjectW_(hbmp, (int)sizeof ds, &ds) != (int)sizeof ds) return nullptr;
    if (!ds.dsBm.bmBits) return nullptr;
    if (bmi) {
        NTSTATUS st = 0;
        if (!tt_probe_write_range(bmi, sizeof(bmih_), &st)) return nullptr;
        memcpy(bmi, &ds.dsBmih, sizeof(bmih_));
    }
    return ds.dsBm.bmBits;
}

static WINAPI UINT tt_WinGGetDIBColorTable(HDC hdc, UINT start, UINT count, void *colors)
{
    UI("gdi32", GetDIBColorTable, UINT (WINAPI *)(HDC, UINT, UINT, void *));
    return GetDIBColorTable_ ? GetDIBColorTable_(hdc, start, count, colors) : 0;
}

static WINAPI UINT tt_WinGSetDIBColorTable(HDC hdc, UINT start, UINT count, const void *colors)
{
    UI("gdi32", SetDIBColorTable, UINT (WINAPI *)(HDC, UINT, UINT, const void *));
    return SetDIBColorTable_ ? SetDIBColorTable_(hdc, start, count, colors) : 0;
}

static WINAPI HANDLE tt_WinGCreateHalftonePalette(void)
{
    UI("user32", GetDC, HDC (WINAPI *)(HWND));
    UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    UI("gdi32", CreateHalftonePalette, HANDLE (WINAPI *)(HDC));
    if (!GetDC_ || !CreateHalftonePalette_) return nullptr;
    HDC hdc = GetDC_(nullptr);
    if (!hdc) return nullptr;
    HANDLE pal = CreateHalftonePalette_(hdc);
    if (ReleaseDC_) ReleaseDC_(nullptr, hdc);
    return pal;
}

static WINAPI HBRUSH tt_WinGCreateHalftoneBrush(HDC hdc, DWORD color, INT type)
{
    (void)hdc; (void)type;
    UI("gdi32", CreateSolidBrush, HBRUSH (WINAPI *)(DWORD));
    return CreateSolidBrush_ ? CreateSolidBrush_(color & 0x00FFFFFFu) : nullptr;
}

static WINAPI BOOL tt_WinGBitBlt(HDC hdcDst, INT xDst, INT yDst, INT width, INT height,
    HDC hdcSrc, INT xSrc, INT ySrc)
{
    UI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, INT, INT, INT, INT, HDC, INT, INT, DWORD));
    return BitBlt_ ? BitBlt_(hdcDst, xDst, yDst, width, height, hdcSrc, xSrc, ySrc, 0x00CC0020u /* SRCCOPY */) : FALSE;
}

static WINAPI BOOL tt_WinGStretchBlt(HDC hdcDst, INT xDst, INT yDst, INT widthDst, INT heightDst,
    HDC hdcSrc, INT xSrc, INT ySrc, INT widthSrc, INT heightSrc)
{
    UI("gdi32", SetStretchBltMode, int (WINAPI *)(HDC, int));
    UI("gdi32", StretchBlt, BOOL (WINAPI *)(HDC, INT, INT, INT, INT, HDC, INT, INT, INT, INT, DWORD));
    if (!StretchBlt_) return FALSE;
    int old_mode = SetStretchBltMode_ ? SetStretchBltMode_(hdcDst, 3 /* COLORONCOLOR */) : 0;
    BOOL ok = StretchBlt_(hdcDst, xDst, yDst, widthDst, heightDst, hdcSrc, xSrc, ySrc, widthSrc, heightSrc, 0x00CC0020u /* SRCCOPY */);
    if (SetStretchBltMode_ && old_mode) SetStretchBltMode_(hdcDst, old_mode);
    return ok;
}

TT_EXPORTS("wing32", wing32_mod,
    TT_X(WinGBitBlt),
    TT_X(WinGCreateBitmap),
    TT_X(WinGCreateDC),
    TT_X(WinGCreateHalftoneBrush),
    TT_X(WinGCreateHalftonePalette),
    TT_X(WinGGetDIBColorTable),
    TT_X(WinGGetDIBPointer),
    TT_X(WinGRecommendDIBFormat),
    TT_X(WinGSetDIBColorTable),
    TT_X(WinGStretchBlt))
