/*
 * Topic 458 dual-arch regression test:
 *  - rasapi32: RasHangUpA / RasHangUpW active connection table validation (0 stubs)
 *  - win32u: 100% REAL-Wine closure across NtGdi*, NtGdiDdDDI*, and NtUser* families
 *    including DC/Bitmap/DIB/Brush/Pen/Font/Path/Region/Palette/Transform,
 *    Window/Class/Prop/Message/Menu/Input/IME/Monitor/Cursor/Icon/Clipboard/WinStation/DPI,
 *    i386 stdcall arity, and bad-pointer / invalid-handle fault safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ras.h>
#include <raserror.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, (unsigned long)GetLastError()); fails++; } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } W32_US;
typedef struct { ULONG size; ULONG count; WCHAR strings[1]; } W32_NAME_LIST;
typedef struct { uint64_t data; WORD atom; BOOLEAN is_string; } W32_PROP_LIST;
typedef struct { void *data; size_t size; size_t data_size; UINT seqno; BOOL data_only; } W32_GET_CLIP;
typedef struct { void *data; size_t size; BOOL cache_only; UINT seqno; } W32_SET_CLIP;
typedef struct { UINT width, height; HBITMAP color, alpha, mask; POINT hotspot; } W32_CI_FRAME;
typedef struct {
    UINT flags, num_steps, num_frames, delay;
    W32_CI_FRAME *frames; DWORD *frame_seq; DWORD *frame_rates; HANDLE rsrc;
} W32_CI_DESC;
typedef struct { RECT *rect; UINT dpi; } W32_WIN_RECTS;
typedef struct { UINT offset; UINT size; } W32_PRIV_GET;
typedef struct { UINT offset; UINT size; int64_t value; } W32_PRIV_SET;

static W32_US make_us(WCHAR *s)
{
    W32_US u;
    size_t n = wcslen(s);
    u.Length = (USHORT)(n * sizeof(WCHAR));
    u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u.Buffer = s;
    return u;
}

static void test_rasapi_hangup(void)
{
    HMODULE ras = LoadLibraryA("rasapi32.dll");
    CHECK(ras != NULL);
    if (!ras) return;
    DWORD (WINAPI *pHangUpA)(HRASCONN) = (void *)GetProcAddress(ras, "RasHangUpA");
    DWORD (WINAPI *pHangUpW)(HRASCONN) = (void *)GetProcAddress(ras, "RasHangUpW");
    DWORD (WINAPI *pEnumW)(RASCONNW *, DWORD *, DWORD *) = (void *)GetProcAddress(ras, "RasEnumConnectionsW");
    DWORD (WINAPI *pStatW)(HRASCONN, RASCONNSTATUSW *) = (void *)GetProcAddress(ras, "RasGetConnectStatusW");
    DWORD (WINAPI *pStatA)(HRASCONN, void *) = (void *)GetProcAddress(ras, "RasGetConnectStatusA");
    DWORD (WINAPI *pNotifyW)(HRASCONN, HANDLE, DWORD) = (void *)GetProcAddress(ras, "RasConnectionNotificationW");
    CHECK(pHangUpA && pHangUpW && pEnumW && pStatW && pStatA && pNotifyW);
    if (pHangUpA && pHangUpW) {
        CHECK(pHangUpA(NULL) == ERROR_INVALID_HANDLE);
        CHECK(pHangUpW(NULL) == ERROR_INVALID_HANDLE);
        CHECK(pHangUpA(INVALID_HANDLE_VALUE) == ERROR_INVALID_HANDLE);
        CHECK(pHangUpW(INVALID_HANDLE_VALUE) == ERROR_INVALID_HANDLE);
        CHECK(pHangUpA((HRASCONN)(ULONG_PTR)0x12345) == ERROR_INVALID_HANDLE);
        CHECK(pHangUpW((HRASCONN)(ULONG_PTR)0x54321) == ERROR_INVALID_HANDLE);
    }
    if (pEnumW && pStatW && pStatA && pNotifyW) {
        RASCONNW c;
        memset(&c, 0, sizeof c);
        c.dwSize = sizeof c;
        DWORD cb = sizeof c, cnt = 99;
        CHECK(pEnumW(&c, &cb, &cnt) == 0 && cb == 0 && cnt == 0);
        RASCONNSTATUSW st;
        memset(&st, 0, sizeof st);
        st.dwSize = sizeof st;
        CHECK(pStatW(NULL, &st) == ERROR_INVALID_HANDLE);
        CHECK(pStatW((HRASCONN)(ULONG_PTR)0x12345, &st) == ERROR_INVALID_HANDLE);
        /* H10: 160-byte Win95/NT4 RASCONNSTATUSA must not overflow past dwSize */
        BYTE st160[160];
        memset(st160, 0, sizeof st160);
        *(DWORD *)st160 = 160;
        CHECK(pStatA((HRASCONN)(ULONG_PTR)0x12345, st160) == ERROR_INVALID_HANDLE);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL);
        CHECK(pNotifyW((HRASCONN)(ULONG_PTR)0x12345, ev, 2 /* RASCN_Disconnection */) == ERROR_INVALID_HANDLE);
        CHECK(pNotifyW(INVALID_HANDLE_VALUE, ev, 2 /* RASCN_Disconnection */) == 0);
        CloseHandle(ev);
    }
    FreeLibrary(ras);
}

static void test_win32u_gdi(HMODULE w32)
{
    HDC (WINAPI *pCreateCompatDC)(HDC) = (void *)GetProcAddress(w32, "NtGdiCreateCompatibleDC");
    BOOL (WINAPI *pDeleteObj)(HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiDeleteObjectApp");
    INT (WINAPI *pSaveDC)(HDC) = (void *)GetProcAddress(w32, "NtGdiSaveDC");
    BOOL (WINAPI *pRestoreDC)(HDC, INT) = (void *)GetProcAddress(w32, "NtGdiRestoreDC");
    BOOL (WINAPI *pGetDCDword)(HDC, UINT, DWORD *) = (void *)GetProcAddress(w32, "NtGdiGetDCDword");
    BOOL (WINAPI *pGetSetDCDword)(HDC, UINT, DWORD, DWORD *) = (void *)GetProcAddress(w32, "NtGdiGetAndSetDCDword");
    BOOL (WINAPI *pGetDCPoint)(HDC, UINT, POINT *) = (void *)GetProcAddress(w32, "NtGdiGetDCPoint");
    BOOL (WINAPI *pComputeXform)(HDC) = (void *)GetProcAddress(w32, "NtGdiComputeXformCoefficients");
    HANDLE (WINAPI *pCreateClientObj)(ULONG) = (void *)GetProcAddress(w32, "NtGdiCreateClientObj");
    BOOL (WINAPI *pDeleteClientObj)(HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiDeleteClientObj");
    HBITMAP (WINAPI *pCreateBitmap)(INT, INT, UINT, UINT, const void *) = (void *)GetProcAddress(w32, "NtGdiCreateBitmap");
    HBITMAP (WINAPI *pCreateDIBSection)(HDC, HANDLE, DWORD, const BITMAPINFO *, UINT, UINT, ULONG, ULONG_PTR, void **) =
        (void *)GetProcAddress(w32, "NtGdiCreateDIBSection");
    HGDIOBJ (WINAPI *pSelectBitmap)(HDC, HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiSelectBitmap");
    HGDIOBJ (WINAPI *pSelectBrush)(HDC, HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiSelectBrush");
    HGDIOBJ (WINAPI *pSelectPen)(HDC, HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiSelectPen");
    HGDIOBJ (WINAPI *pSelectFont)(HDC, HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiSelectFont");
    HANDLE (WINAPI *pGetDCObject)(HDC, UINT) = (void *)GetProcAddress(w32, "NtGdiGetDCObject");
    INT (WINAPI *pExtGetObjectW)(HGDIOBJ, INT, void *) = (void *)GetProcAddress(w32, "NtGdiExtGetObjectW");
    HBRUSH (WINAPI *pCreateSolid)(COLORREF, HBRUSH) = (void *)GetProcAddress(w32, "NtGdiCreateSolidBrush");
    HBRUSH (WINAPI *pCreateHatch)(INT, COLORREF, BOOL) = (void *)GetProcAddress(w32, "NtGdiCreateHatchBrushInternal");
    HBRUSH (WINAPI *pCreatePat)(HBITMAP, BOOL, BOOL) = (void *)GetProcAddress(w32, "NtGdiCreatePatternBrushInternal");
    HPEN (WINAPI *pCreatePen)(INT, INT, COLORREF, HBRUSH) = (void *)GetProcAddress(w32, "NtGdiCreatePen");
    HPEN (WINAPI *pExtCreatePen)(DWORD, DWORD, ULONG, ULONG, ULONG_PTR, ULONG_PTR, DWORD, const DWORD *, ULONG, BOOL, HBRUSH) =
        (void *)GetProcAddress(w32, "NtGdiExtCreatePen");
    BOOL (WINAPI *pBitBlt)(HDC, INT, INT, INT, INT, HDC, INT, INT, DWORD, DWORD, DWORD) = (void *)GetProcAddress(w32, "NtGdiBitBlt");
    BOOL (WINAPI *pStretchBlt)(HDC, INT, INT, INT, INT, HDC, INT, INT, INT, INT, DWORD, COLORREF) =
        (void *)GetProcAddress(w32, "NtGdiStretchBlt");
    BOOL (WINAPI *pAlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD, HANDLE) =
        (void *)GetProcAddress(w32, "NtGdiAlphaBlend");
    BOOL (WINAPI *pTransBlt)(HDC, int, int, int, int, HDC, int, int, int, int, UINT) =
        (void *)GetProcAddress(w32, "NtGdiTransparentBlt");
    COLORREF (WINAPI *pSetPixel)(HDC, INT, INT, COLORREF) = (void *)GetProcAddress(w32, "NtGdiSetPixel");
    COLORREF (WINAPI *pGetPixel)(HDC, INT, INT) = (void *)GetProcAddress(w32, "NtGdiGetPixel");
    BOOL (WINAPI *pMoveTo)(HDC, INT, INT, POINT *) = (void *)GetProcAddress(w32, "NtGdiMoveTo");
    BOOL (WINAPI *pRectangle)(HDC, INT, INT, INT, INT) = (void *)GetProcAddress(w32, "NtGdiRectangle");
    BOOL (WINAPI *pRoundRect)(HDC, INT, INT, INT, INT, INT, INT) = (void *)GetProcAddress(w32, "NtGdiRoundRect");
    BOOL (WINAPI *pEllipse)(HDC, INT, INT, INT, INT) = (void *)GetProcAddress(w32, "NtGdiEllipse");
    BOOL (WINAPI *pArcInternal)(UINT, HDC, INT, INT, INT, INT, INT, INT, INT, INT) = (void *)GetProcAddress(w32, "NtGdiArcInternal");
    BOOL (WINAPI *pAngleArc)(HDC, INT, INT, DWORD, DWORD, DWORD) = (void *)GetProcAddress(w32, "NtGdiAngleArc");
    BOOL (WINAPI *pBeginPath)(HDC) = (void *)GetProcAddress(w32, "NtGdiBeginPath");
    BOOL (WINAPI *pCloseFigure)(HDC) = (void *)GetProcAddress(w32, "NtGdiCloseFigure");
    BOOL (WINAPI *pEndPath)(HDC) = (void *)GetProcAddress(w32, "NtGdiEndPath");
    BOOL (WINAPI *pFlattenPath)(HDC) = (void *)GetProcAddress(w32, "NtGdiFlattenPath");
    BOOL (WINAPI *pStrokeAndFill)(HDC) = (void *)GetProcAddress(w32, "NtGdiStrokeAndFillPath");
    BOOL (WINAPI *pAbortPath)(HDC) = (void *)GetProcAddress(w32, "NtGdiAbortPath");
    BOOL (WINAPI *pSetMiter)(HDC, DWORD, FLOAT *) = (void *)GetProcAddress(w32, "NtGdiSetMiterLimit");
    BOOL (WINAPI *pGetMiter)(HDC, FLOAT *) = (void *)GetProcAddress(w32, "NtGdiGetMiterLimit");
    BOOL (WINAPI *pModXform)(HDC, const XFORM *, DWORD) = (void *)GetProcAddress(w32, "NtGdiModifyWorldTransform");
    BOOL (WINAPI *pXformPts)(HDC, const POINT *, POINT *, INT, UINT) = (void *)GetProcAddress(w32, "NtGdiTransformPoints");
    INT (WINAPI *pIntersectClip)(HDC, INT, INT, INT, INT) = (void *)GetProcAddress(w32, "NtGdiIntersectClipRect");
    INT (WINAPI *pExcludeClip)(HDC, INT, INT, INT, INT) = (void *)GetProcAddress(w32, "NtGdiExcludeClipRect");
    INT (WINAPI *pOffsetClip)(HDC, INT, INT) = (void *)GetProcAddress(w32, "NtGdiOffsetClipRgn");
    INT (WINAPI *pSetMetaRgn)(HDC) = (void *)GetProcAddress(w32, "NtGdiSetMetaRgn");
    HPALETTE (WINAPI *pCreatePal)(const LOGPALETTE *, UINT) = (void *)GetProcAddress(w32, "NtGdiCreatePaletteInternal");
    LONG (WINAPI *pDoPal)(HGDIOBJ, WORD, WORD, void *, DWORD, BOOL) = (void *)GetProcAddress(w32, "NtGdiDoPalette");
    HFONT (WINAPI *pHfontCreate)(const void *, ULONG, ULONG, ULONG, void *) = (void *)GetProcAddress(w32, "NtGdiHfontCreate");
    BOOL (WINAPI *pGetTM)(HDC, TEXTMETRICW *, ULONG) = (void *)GetProcAddress(w32, "NtGdiGetTextMetricsW");
    INT (WINAPI *pGetFace)(HDC, INT, WCHAR *, BOOL) = (void *)GetProcAddress(w32, "NtGdiGetTextFaceW");
    BOOL (WINAPI *pGetExtent)(HDC, const WCHAR *, INT, INT, INT *, INT *, SIZE *, UINT) =
        (void *)GetProcAddress(w32, "NtGdiGetTextExtentExW");
    BOOL (WINAPI *pExtTextOut)(HDC, INT, INT, UINT, const RECT *, const WCHAR *, UINT, const INT *, DWORD) =
        (void *)GetProcAddress(w32, "NtGdiExtTextOutW");
    BOOL (WINAPI *pGetCharW)(HDC, UINT, UINT, WCHAR *, ULONG, void *) = (void *)GetProcAddress(w32, "NtGdiGetCharWidthW");
    BOOL (WINAPI *pGetCharABC)(HDC, UINT, UINT, WCHAR *, ULONG, void *) = (void *)GetProcAddress(w32, "NtGdiGetCharABCWidthsW");
    BOOL (WINAPI *pEnumFonts)(HDC, ULONG, ULONG, ULONG, const WCHAR *, ULONG, ULONG *, void *) =
        (void *)GetProcAddress(w32, "NtGdiEnumFonts");
    BOOL (WINAPI *pSetTextJust)(HDC, INT, INT) = (void *)GetProcAddress(w32, "NtGdiSetTextJustification");
    ULONG (WINAPI *pPolyPolyDraw)(HDC, const POINT *, const ULONG *, DWORD, UINT) = (void *)GetProcAddress(w32, "NtGdiPolyPolyDraw");

    CHECK(pCreateCompatDC && pDeleteObj && pSaveDC && pRestoreDC && pGetDCDword && pGetSetDCDword &&
          pGetDCPoint && pComputeXform && pCreateClientObj && pDeleteClientObj && pCreateBitmap &&
          pCreateDIBSection && pSelectBitmap && pSelectBrush && pSelectPen && pSelectFont &&
          pGetDCObject && pExtGetObjectW && pCreateSolid && pCreateHatch && pCreatePat &&
          pCreatePen && pExtCreatePen && pBitBlt && pStretchBlt && pAlphaBlend && pTransBlt &&
          pSetPixel && pGetPixel && pMoveTo && pRectangle && pRoundRect && pEllipse &&
          pArcInternal && pAngleArc && pBeginPath && pCloseFigure && pEndPath && pFlattenPath &&
          pStrokeAndFill && pAbortPath && pSetMiter && pGetMiter && pModXform && pXformPts &&
          pIntersectClip && pExcludeClip && pOffsetClip && pSetMetaRgn && pCreatePal && pDoPal &&
          pHfontCreate && pGetTM && pGetFace && pGetExtent && pExtTextOut && pGetCharW &&
          pGetCharABC && pEnumFonts && pSetTextJust && pPolyPolyDraw);

    /* Client objects */
    HANDLE co = pCreateClientObj(0x260000);
    CHECK(co != NULL);
    CHECK(pDeleteClientObj(co));
    CHECK(!pDeleteClientObj(co));
    CHECK(!pDeleteClientObj(NULL));

    /* DC + DIBSection + pixel/blit/state */
    HDC dc = pCreateCompatDC(NULL);
    CHECK(dc != NULL);
    CHECK(pComputeXform(dc));
    CHECK(!pComputeXform(NULL));

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 32;
    bmi.bmiHeader.biHeight = -32;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP dib = pCreateDIBSection(dc, NULL, 0, &bmi, DIB_RGB_COLORS, sizeof(BITMAPINFOHEADER), 0, 0, &bits);
    CHECK(dib != NULL && bits != NULL);
    HGDIOBJ oldbm = pSelectBitmap(dc, dib);
    CHECK(oldbm != NULL);
    CHECK(pGetDCObject(dc, 0x050000 /* NTGDI_OBJ_SURF */) == dib);

    BITMAP binfo;
    memset(&binfo, 0, sizeof binfo);
    CHECK(pExtGetObjectW(dib, sizeof binfo, &binfo) == sizeof binfo && binfo.bmWidth == 32 && binfo.bmHeight == 32);

    /* DC dword get/set + save/restore */
    DWORD prev = 0, cur = 0;
    CHECK(pGetSetDCDword(dc, 100 /* NtGdiSetBkColor */, RGB(11, 22, 33), &prev));
    CHECK(pGetDCDword(dc, 1 /* NtGdiGetBkColor */, &cur) && cur == RGB(11, 22, 33));
    CHECK(pGetSetDCDword(dc, 102 /* NtGdiSetTextColor */, RGB(44, 55, 66), &prev));
    CHECK(pGetDCDword(dc, 9 /* NtGdiGetTextColor */, &cur) && cur == RGB(44, 55, 66));
    CHECK(pGetDCDword(dc, 10 /* NtGdiIsMemDC */, &cur) && cur == 1);

    INT lvl = pSaveDC(dc);
    CHECK(lvl > 0);
    CHECK(pGetSetDCDword(dc, 100, RGB(77, 88, 99), &prev) && prev == RGB(11, 22, 33));
    CHECK(pRestoreDC(dc, lvl));
    CHECK(pGetDCDword(dc, 1, &cur) && cur == RGB(11, 22, 33));

    /* Brush, Pen, type-checked Select* */
    HBRUSH br = pCreateSolid(RGB(200, 100, 50), NULL);
    HBRUSH hbr = pCreateHatch(HS_CROSS, RGB(10, 20, 30), FALSE);
    HBITMAP patbm = pCreateBitmap(8, 8, 1, 32, NULL);
    HBRUSH pbr = pCreatePat(patbm, FALSE, TRUE);
    HPEN pen = pCreatePen(PS_SOLID, 2, RGB(1, 2, 3), NULL);
    HPEN epen = pExtCreatePen(PS_GEOMETRIC | PS_SOLID, 3, BS_SOLID, RGB(9, 8, 7), 0, 0, 0, NULL, 0, FALSE, NULL);
    CHECK(br && hbr && patbm && pbr && pen && epen);
    CHECK(pSelectBitmap(dc, pen) == NULL); /* wrong type rejected */
    CHECK(pSelectPen(dc, br) == NULL);     /* wrong type rejected */
    HGDIOBJ oldbr = pSelectBrush(dc, br);
    HGDIOBJ oldpen = pSelectPen(dc, pen);
    CHECK(oldbr && oldpen);
    CHECK(pGetDCObject(dc, 0x100000 /* NTGDI_OBJ_BRUSH */) == br);
    CHECK(pGetDCObject(dc, 0x300000 /* NTGDI_OBJ_PEN */) == pen);

    /* Drawing, pixel, blits, float-as-DWORD miter & AngleArc */
    CHECK(pSetPixel(dc, 5, 5, RGB(12, 34, 56)) != CLR_INVALID);
    CHECK(pGetPixel(dc, 5, 5) == RGB(12, 34, 56));
    POINT prevpt = { 0, 0 }, curpt = { 0, 0 };
    CHECK(pMoveTo(dc, 4, 6, &prevpt));
    CHECK(pGetDCPoint(dc, 1 /* NtGdiGetCurrentPosition */, &curpt) && curpt.x == 4 && curpt.y == 6);
    CHECK(pRectangle(dc, 2, 2, 20, 20));
    CHECK(pRoundRect(dc, 4, 4, 18, 18, 4, 4));
    CHECK(pEllipse(dc, 6, 6, 16, 16));
    CHECK(pArcInternal(0, dc, 0, 0, 20, 20, 10, 0, 20, 10));
    CHECK(!pArcInternal(99, dc, 0, 0, 20, 20, 10, 0, 20, 10));
    float fstart = 0.0f, fsweep = 90.0f, fmiter = 5.5f, gotmiter = 0.0f;
    DWORD dstart = 0, dsweep = 0, dmiter = 0;
    memcpy(&dstart, &fstart, 4); memcpy(&dsweep, &fsweep, 4); memcpy(&dmiter, &fmiter, 4);
    CHECK(pAngleArc(dc, 10, 10, 5, dstart, dsweep));
    CHECK(pSetMiter(dc, dmiter, NULL));
    CHECK(pGetMiter(dc, &gotmiter) && gotmiter > 5.4f && gotmiter < 5.6f);

    /* Paths */
    CHECK(pBeginPath(dc));
    CHECK(pMoveTo(dc, 1, 1, NULL));
    CHECK(pRectangle(dc, 2, 2, 10, 10));
    CHECK(pCloseFigure(dc));
    CHECK(pEndPath(dc));
    CHECK(pFlattenPath(dc));
    CHECK(pStrokeAndFill(dc));
    CHECK(pBeginPath(dc) && pAbortPath(dc));

    /* Transforms + PolyPolyDraw */
    CHECK(pGetSetDCDword(dc, 105 /* NtGdiSetGraphicsMode */, GM_ADVANCED, &prev));
    XFORM xf = { 2.0f, 0.0f, 0.0f, 2.0f, 10.0f, 20.0f };
    CHECK(pModXform(dc, &xf, 4 /* MWT_SET */));
    POINT pin[2] = { { 5, 6 }, { 10, 15 } }, pout[2] = { { 0, 0 }, { 0, 0 } };
    CHECK(pXformPts(dc, pin, pout, 2, 0 /* LPtoDP */));
    CHECK(pout[0].x == 20 && pout[0].y == 32);
    CHECK(pXformPts(dc, pout, pout, 2, 1 /* DPtoLP */));
    CHECK(pout[0].x == 5 && pout[0].y == 6);
    CHECK(pModXform(dc, NULL, MWT_IDENTITY));

    POINT ppts[3] = { { 1, 1 }, { 10, 1 }, { 5, 10 } };
    ULONG pcnt[1] = { 3 };
    CHECK(pPolyPolyDraw(dc, ppts, pcnt, 1, 1 /* PolyPolygon */) != 0);

    /* Blits */
    CHECK(pBitBlt(dc, 16, 0, 8, 8, dc, 0, 0, SRCCOPY, 0, 0));
    CHECK(pStretchBlt(dc, 16, 16, 8, 8, dc, 0, 0, 4, 4, SRCCOPY, 0));
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
    DWORD dbf = 0; memcpy(&dbf, &bf, 4);
    CHECK(pAlphaBlend(dc, 0, 16, 8, 8, dc, 0, 0, 8, 8, dbf, NULL));
    CHECK(pTransBlt(dc, 8, 16, 8, 8, dc, 0, 0, 8, 8, RGB(0, 0, 0)));

    /* Clipping */
    CHECK(pIntersectClip(dc, 0, 0, 30, 30) != ERROR);
    CHECK(pExcludeClip(dc, 0, 0, 2, 2) != ERROR);
    CHECK(pOffsetClip(dc, 1, 1) != ERROR);
    CHECK(pSetMetaRgn(dc) != ERROR);

    /* Palette */
    struct { WORD ver, n; PALETTEENTRY e[4]; } lp = { 0x300, 4, { {1,2,3,0}, {4,5,6,0}, {7,8,9,0}, {10,11,12,0} } };
    HPALETTE pal = pCreatePal((const LOGPALETTE *)&lp, 4);
    CHECK(pal != NULL);
    PALETTEENTRY pe_out[4];
    memset(pe_out, 0, sizeof pe_out);
    CHECK(pDoPal(pal, 0, 4, pe_out, 2 /* GetPaletteEntries */, FALSE) == 4);
    CHECK(pe_out[1].peRed == 4 && pe_out[1].peGreen == 5 && pe_out[1].peBlue == 6);

    /* Fonts */
    LOGFONTW lf;
    memset(&lf, 0, sizeof lf);
    lf.lfHeight = -16;
    wcscpy(lf.lfFaceName, L"Arial");
    CHECK(pHfontCreate(&lf, 12, 0, 0, NULL) == NULL); /* invalid size */
    HFONT hf = pHfontCreate(&lf, sizeof lf, 0, 0, NULL);
    CHECK(hf != NULL);
    HGDIOBJ oldf = pSelectFont(dc, hf);
    CHECK(oldf != NULL);
    TEXTMETRICW tm;
    memset(&tm, 0, sizeof tm);
    CHECK(pGetTM(dc, &tm, 0) && tm.tmHeight > 0);
    WCHAR face[64] = { 0 };
    CHECK(pGetFace(dc, 64, face, FALSE) > 0);
    SIZE sz = { 0, 0 };
    INT nfit = 0;
    CHECK(pGetExtent(dc, L"Hello", 5, 1000, &nfit, NULL, &sz, 0) && sz.cx > 0 && sz.cy > 0);
    CHECK(pExtTextOut(dc, 0, 0, 0, NULL, L"Hi", 2, NULL, 0));
    INT widths[4] = { 0 };
    CHECK(pGetCharW(dc, 'A', 'D', NULL, 0x02 /* INT */, widths) && widths[0] > 0);
    ABC abcs[2];
    memset(abcs, 0, sizeof abcs);
    CHECK(pGetCharABC(dc, 'A', 'B', NULL, 0x01 /* INT */, abcs));
    CHECK(pSetTextJust(dc, 2, 1));
    ULONG fbytes = 0;
    CHECK(pEnumFonts(dc, 0, 0, 0, NULL, DEFAULT_CHARSET, &fbytes, NULL));

    /* Bad-pointer safety (must not fault) */
    CHECK(!pGetDCDword(dc, 1, (DWORD *)(ULONG_PTR)0x1234));
    CHECK(!pGetDCPoint(dc, 1, (POINT *)(ULONG_PTR)0x1234));
    CHECK(!pGetTM(dc, (TEXTMETRICW *)(ULONG_PTR)0x1234, 0));
    CHECK(!pHfontCreate((void *)(ULONG_PTR)0x1234, sizeof(LOGFONTW), 0, 0, NULL));

    pSelectFont(dc, oldf);
    pSelectPen(dc, oldpen);
    pSelectBrush(dc, oldbr);
    pSelectBitmap(dc, oldbm);
    CHECK(pDeleteObj(hf) && pDeleteObj(pal) && pDeleteObj(epen) && pDeleteObj(pen));
    CHECK(pDeleteObj(pbr) && pDeleteObj(patbm) && pDeleteObj(hbr) && pDeleteObj(br));
    CHECK(pDeleteObj(dib) && pDeleteObj(dc));
}

static void test_win32u_user(HMODULE w32)
{
    ATOM (WINAPI *pRegCls)(const WNDCLASSEXW *, W32_US *, W32_US *, void *, DWORD, DWORD, DWORD *) =
        (void *)GetProcAddress(w32, "NtUserRegisterClassExWOW");
    BOOL (WINAPI *pUnregCls)(W32_US *, HINSTANCE, void **) = (void *)GetProcAddress(w32, "NtUserUnregisterClass");
    ATOM (WINAPI *pGetClsInfo)(HINSTANCE, W32_US *, WNDCLASSEXW *, void **, BOOL) =
        (void *)GetProcAddress(w32, "NtUserGetClassInfoEx");
    HWND (WINAPI *pCreateWin)(DWORD, W32_US *, W32_US *, W32_US *, DWORD, INT, INT, INT, INT, HWND, HMENU,
        HINSTANCE, void *, DWORD, HINSTANCE, const WCHAR *, BOOL) = (void *)GetProcAddress(w32, "NtUserCreateWindowEx");
    BOOL (WINAPI *pDestroyWin)(HWND) = (void *)GetProcAddress(w32, "NtUserDestroyWindow");
    INT (WINAPI *pGetClsName)(HWND, BOOL, W32_US *) = (void *)GetProcAddress(w32, "NtUserGetClassName");
    ULONG (WINAPI *pAlterStyle)(HWND, UINT, UINT) = (void *)GetProcAddress(w32, "NtUserAlterWindowStyle");
    LONG (WINAPI *pSetWinLong)(HWND, INT, LONG, BOOL) = (void *)GetProcAddress(w32, "NtUserSetWindowLong");
    LONG_PTR (WINAPI *pSetWinLongPtr)(HWND, INT, LONG_PTR, BOOL) = (void *)GetProcAddress(w32, "NtUserSetWindowLongPtr");
    BOOL (WINAPI *pSetFNID)(HWND, WORD) = (void *)GetProcAddress(w32, "NtUserSetWindowFNID");
    BOOL (WINAPI *pSetProp)(HWND, const WCHAR *, HANDLE) = (void *)GetProcAddress(w32, "NtUserSetProp");
    HANDLE (WINAPI *pGetProp)(HWND, const WCHAR *) = (void *)GetProcAddress(w32, "NtUserGetProp");
    HANDLE (WINAPI *pRemProp)(HWND, const WCHAR *) = (void *)GetProcAddress(w32, "NtUserRemoveProp");
    NTSTATUS (WINAPI *pBuildProps)(HWND, ULONG, W32_PROP_LIST *, ULONG *) = (void *)GetProcAddress(w32, "NtUserBuildPropList");
    ULONG (WINAPI *pGetAtomName)(ATOM, W32_US *) = (void *)GetProcAddress(w32, "NtUserGetAtomName");
    ATOM (WINAPI *pRegMsg)(W32_US *) = (void *)GetProcAddress(w32, "NtUserRegisterWindowMessage");
    BOOL (WINAPI *pPostMsg)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(w32, "NtUserPostMessage");
    BOOL (WINAPI *pPeekMsg)(MSG *, HWND, UINT, UINT, UINT, UINT) = (void *)GetProcAddress(w32, "NtUserPeekMessage");
    BOOL (WINAPI *pTransMsg)(const MSG *, UINT) = (void *)GetProcAddress(w32, "NtUserTranslateMessage");
    LRESULT (WINAPI *pDispMsg)(const MSG *) = (void *)GetProcAddress(w32, "NtUserDispatchMessage");
    LRESULT (WINAPI *pMsgCall)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL) = (void *)GetProcAddress(w32, "NtUserMessageCall");
    ULONG_PTR (WINAPI *pCall0)(ULONG) = (void *)GetProcAddress(w32, "NtUserCallNoParam");
    ULONG_PTR (WINAPI *pCall1)(ULONG_PTR, ULONG) = (void *)GetProcAddress(w32, "NtUserCallOneParam");
    ULONG_PTR (WINAPI *pCall2)(ULONG_PTR, ULONG_PTR, ULONG) = (void *)GetProcAddress(w32, "NtUserCallTwoParam");
    ULONG_PTR (WINAPI *pCallHwnd)(HWND, DWORD) = (void *)GetProcAddress(w32, "NtUserCallHwnd");
    ULONG_PTR (WINAPI *pCallHwndP)(HWND, ULONG_PTR, DWORD) = (void *)GetProcAddress(w32, "NtUserCallHwndParam");
    ULONG_PTR (WINAPI *pThreadState)(DWORD) = (void *)GetProcAddress(w32, "NtUserGetThreadState");
    HMENU (WINAPI *pCreateMenu)(void) = (void *)GetProcAddress(w32, "NtUserCreateMenu");
    BOOL (WINAPI *pDestroyMenu)(HMENU) = (void *)GetProcAddress(w32, "NtUserDestroyMenu");
    BOOL (WINAPI *pThunkMenuInfo)(HMENU, const MENUINFO *) = (void *)GetProcAddress(w32, "NtUserThunkedMenuInfo");
    UINT (WINAPI *pThunkMenuItem)(HMENU, UINT, UINT, UINT, MENUITEMINFOW *, W32_US *) =
        (void *)GetProcAddress(w32, "NtUserThunkedMenuItemInfo");
    BOOL (WINAPI *pSetMenu)(HWND, HMENU, BOOL) = (void *)GetProcAddress(w32, "NtUserSetMenu");
    HWND (WINAPI *pWinFromPt)(LONG, LONG) = (void *)GetProcAddress(w32, "NtUserWindowFromPoint");
    BOOL (WINAPI *pGetCurPos)(POINT *, UINT) = (void *)GetProcAddress(w32, "NtUserGetCursorPos");
    BOOL (WINAPI *pGetKbdName)(WCHAR *) = (void *)GetProcAddress(w32, "NtUserGetKeyboardLayoutName");
    UINT (WINAPI *pMapVK)(UINT, UINT, HKL, UINT) = (void *)GetProcAddress(w32, "NtUserMapVirtualKeyEx");
    WORD (WINAPI *pVkScan)(WCHAR, HKL, UINT) = (void *)GetProcAddress(w32, "NtUserVkKeyScanEx");
    BOOL (WINAPI *pEnMipThread)(void) = (void *)GetProcAddress(w32, "NtUserEnableMouseInPointerForThread");
    BOOL (WINAPI *pRegTP)(BOOL) = (void *)GetProcAddress(w32, "NtUserRegisterTouchPadCapable");
    BOOL (WINAPI *pModStartup)(DWORD, DWORD) = (void *)GetProcAddress(w32, "NtUserModifyUserStartupInfoFlags");
    INT (WINAPI *pSchedDisp)(HWND) = (void *)GetProcAddress(w32, "NtUserScheduleDispatchNotification");
    HANDLE (WINAPI *pCreateIMC)(UINT_PTR) = (void *)GetProcAddress(w32, "NtUserCreateInputContext");
    BOOL (WINAPI *pDestroyIMC)(HANDLE) = (void *)GetProcAddress(w32, "NtUserDestroyInputContext");
    BOOL (WINAPI *pUpdateIMC)(HANDLE, UINT, UINT_PTR) = (void *)GetProcAddress(w32, "NtUserUpdateInputContext");
    UINT_PTR (WINAPI *pQueryIMC)(HANDLE, UINT) = (void *)GetProcAddress(w32, "NtUserQueryInputContext");
    UINT (WINAPI *pAssocIMC)(HWND, HANDLE, ULONG) = (void *)GetProcAddress(w32, "NtUserAssociateInputContext");
    NTSTATUS (WINAPI *pBuildHimc)(UINT, UINT, HANDLE *, UINT *) = (void *)GetProcAddress(w32, "NtUserBuildHimcList");
    NTSTATUS (WINAPI *pBuildNames)(HWINSTA, ULONG, W32_NAME_LIST *, ULONG *) = (void *)GetProcAddress(w32, "NtUserBuildNameList");
    BOOL (WINAPI *pOpenClip)(HWND, ULONG) = (void *)GetProcAddress(w32, "NtUserOpenClipboard");
    BOOL (WINAPI *pCloseClip)(void) = (void *)GetProcAddress(w32, "NtUserCloseClipboard");
    NTSTATUS (WINAPI *pSetClip)(UINT, HANDLE, W32_SET_CLIP *) = (void *)GetProcAddress(w32, "NtUserSetClipboardData");
    HANDLE (WINAPI *pGetClip)(UINT, W32_GET_CLIP *) = (void *)GetProcAddress(w32, "NtUserGetClipboardData");
    BOOL (WINAPI *pGetDefLayout)(ULONG *) = (void *)GetProcAddress(w32, "NtUserGetProcessDefaultLayout");
    ULONG (WINAPI *pGetDpiCtx)(HANDLE) = (void *)GetProcAddress(w32, "NtUserGetProcessDpiAwarenessContext");
    BOOL (WINAPI *pChildDpi)(HWND) = (void *)GetProcAddress(w32, "NtUserIsChildWindowDpiMessageEnabled");
    BOOL (WINAPI *pSPI)(UINT, UINT, void *, UINT) = (void *)GetProcAddress(w32, "NtUserSystemParametersInfo");
    BOOL (WINAPI *pGetIconInfo)(HICON, ICONINFO *, W32_US *, W32_US *, DWORD *, LONG) =
        (void *)GetProcAddress(w32, "NtUserGetIconInfo");
    BOOL (WINAPI *pGetIconSize)(HICON, UINT, LONG *, LONG *) = (void *)GetProcAddress(w32, "NtUserGetIconSize");
    BOOL (WINAPI *pSetCIData)(HCURSOR, W32_US *, W32_US *, W32_CI_DESC *) =
        (void *)GetProcAddress(w32, "NtUserSetCursorIconData");
    HICON (WINAPI *pFindCI)(W32_US *, W32_US *, void *) = (void *)GetProcAddress(w32, "NtUserFindExistingCursorIcon");
    BOOL (WINAPI *pDestroyCur)(HCURSOR, ULONG) = (void *)GetProcAddress(w32, "NtUserDestroyCursor");

    CHECK(pRegCls && pUnregCls && pGetClsInfo && pCreateWin && pDestroyWin && pGetClsName &&
          pAlterStyle && pSetWinLong && pSetWinLongPtr && pSetFNID && pSetProp && pGetProp &&
          pRemProp && pBuildProps && pGetAtomName && pRegMsg && pPostMsg && pPeekMsg &&
          pTransMsg && pDispMsg && pMsgCall && pCall0 && pCall1 && pCall2 && pCallHwnd &&
          pCallHwndP && pThreadState && pCreateMenu && pDestroyMenu && pThunkMenuInfo &&
          pThunkMenuItem && pSetMenu && pWinFromPt && pGetCurPos && pGetKbdName && pMapVK &&
          pVkScan && pEnMipThread && pRegTP && pModStartup && pSchedDisp && pCreateIMC &&
          pDestroyIMC && pUpdateIMC && pQueryIMC && pAssocIMC && pBuildHimc && pBuildNames &&
          pOpenClip && pCloseClip && pSetClip && pGetClip && pGetDefLayout && pGetDpiCtx &&
          pChildDpi && pSPI && pGetIconInfo && pGetIconSize && pSetCIData && pFindCI && pDestroyCur);

    /* Register class + CreateWindowEx (17 args!) */
    HINSTANCE hinst = GetModuleHandleW(NULL);
    WCHAR cls_str[] = L"TitaniaP458Class";
    WCHAR title_str[] = L"TitaniaP458Title";
    W32_US us_cls = make_us(cls_str);
    W32_US us_title = make_us(title_str);

    WNDCLASSEXW wce;
    memset(&wce, 0, sizeof wce);
    wce.cbSize = sizeof wce;
    wce.lpfnWndProc = DefWindowProcW;
    wce.hInstance = hinst;
    wce.lpszClassName = cls_str;
    ATOM cls_atom = pRegCls(&wce, &us_cls, &us_cls, NULL, 0, 0, NULL);
    CHECK(cls_atom != 0);

    WNDCLASSEXW qwc;
    memset(&qwc, 0, sizeof qwc);
    qwc.cbSize = sizeof qwc;
    qwc.lpszClassName = cls_str;
    ATOM got_atom = pGetClsInfo(hinst, &us_cls, &qwc, NULL, FALSE);
    CHECK(got_atom == cls_atom);
    CHECK(qwc.lpszClassName == cls_str); /* H2: must not leave dangling stack pointer */

    HWND hw = pCreateWin(0, &us_cls, &us_cls, &us_title, WS_OVERLAPPEDWINDOW,
                         10, 20, 200, 150, NULL, NULL, hinst, NULL, 0, hinst, NULL, FALSE);
    CHECK(hw != NULL);
    CHECK(pCallHwnd(hw, 10 /* IsWindow */) == 1);
    CHECK(pCallHwnd(hw, 12 /* IsWindowUnicode */) == 1);
    CHECK(pSchedDisp(hw) == 2 && pSchedDisp(NULL) == 0);
    CHECK(pSetFNID(hw, 0x2A0));

    /* Class name + Atom name */
    WCHAR cn_buf[64] = { 0 };
    W32_US us_cn = { 0, sizeof cn_buf, cn_buf };
    INT cn_len = pGetClsName(hw, FALSE, &us_cn);
    CHECK(cn_len == (INT)wcslen(cls_str) && wcscmp(cn_buf, cls_str) == 0);

    ATOM ga = (ATOM)RegisterClipboardFormatW(L"TitaniaP458Atom");
    WCHAR an_buf[64] = { 0 };
    W32_US us_an = { 0, sizeof an_buf, an_buf };
    CHECK(ga != 0 && pGetAtomName(ga, &us_an) == 15 && wcscmp(an_buf, L"TitaniaP458Atom") == 0);

    /* AlterWindowStyle, SetWindowLong/Ptr, CallHwndParam */
    pSetWinLongPtr(hw, GWLP_USERDATA, (LONG_PTR)0x13579, FALSE);
    CHECK((LONG_PTR)pCallHwndP(hw, (ULONG_PTR)GWLP_USERDATA, 12 /* GetWindowLongPtrW */) == (LONG_PTR)0x13579);
    /* Win11 26100: a top-level window's GWL_ID takes only a menu (ERROR_INVALID_MENU_HANDLE; sweep 62/64, 4b069aeb) */
    HMENU id_menu = CreateMenu();
    pSetWinLong(hw, GWL_ID, (LONG)(LONG_PTR)id_menu, FALSE);
    CHECK(id_menu && (LONG)pCallHwndP(hw, (ULONG_PTR)GWL_ID, 10 /* GetWindowLongW */) == (LONG)(LONG_PTR)id_menu);
    /* Win11 26100: NtUserAlterWindowStyle updates allowed bits (0x0030023F) without messages and returns 1 */
    CHECK(pAlterStyle(hw, WS_DISABLED, WS_DISABLED) == 1);
    CHECK((GetWindowLongW(hw, GWL_STYLE) & WS_DISABLED) == 0);
    CHECK(pAlterStyle(hw, WS_VSCROLL, WS_VSCROLL) == 1);
    CHECK((GetWindowLongW(hw, GWL_STYLE) & WS_VSCROLL) != 0);
    CHECK(pAlterStyle(hw, WS_VSCROLL, 0) == 1);
    CHECK((GetWindowLongW(hw, GWL_STYLE) & WS_VSCROLL) == 0);

    RECT rc = { 0, 0, 0, 0 };
    W32_WIN_RECTS wrp = { &rc, 96 };
    CHECK(pCallHwndP(hw, (ULONG_PTR)&wrp, 13 /* GetWindowRect */) != 0 && rc.right > rc.left);
    W32_PRIV_SET ps = { 8, 8, 0x2468ACE0LL };
    W32_PRIV_GET pg = { 8, 8 };
    pCallHwndP(hw, (ULONG_PTR)&ps, 31 /* SetPrivateData */);
    CHECK((uint32_t)pCallHwndP(hw, (ULONG_PTR)&pg, 30 /* GetPrivateData */) == 0x2468ACE0u);

    /* Window properties + BuildPropList (Win11 26100: NtUser*Prop require ATOM <= 0xFFFF) */
    ATOM prop_atom = GlobalAddAtomW(L"P458Key");
    CHECK(prop_atom != 0);
    CHECK(!pSetProp(hw, L"P458Key", (HANDLE)(ULONG_PTR)0xBEEF));
    CHECK(pSetProp(hw, (const WCHAR *)(ULONG_PTR)prop_atom, (HANDLE)(ULONG_PTR)0xBEEF));
    CHECK(pGetProp(hw, (const WCHAR *)(ULONG_PTR)prop_atom) == (HANDLE)(ULONG_PTR)0xBEEF);
    W32_PROP_LIST plist[8];
    ULONG pcnt = 0;
    CHECK(pBuildProps(hw, 8, plist, &pcnt) == 0 && pcnt >= 1);
    CHECK(pRemProp(hw, (const WCHAR *)(ULONG_PTR)prop_atom) == (HANDLE)(ULONG_PTR)0xBEEF);
    CHECK(pGetProp(hw, (const WCHAR *)(ULONG_PTR)prop_atom) == NULL);
    GlobalDeleteAtom(prop_atom);

    /* Messages + NtUserMessageCall */
    WCHAR msg_name[] = L"TitaniaP458CustomMsg";
    W32_US us_msg = make_us(msg_name);
    ATOM mid = pRegMsg(&us_msg);
    CHECK(mid >= 0xC000);
    CHECK(pPostMsg(hw, WM_USER + 7, 111, 222));
    MSG msg;
    memset(&msg, 0, sizeof msg);
    CHECK(pPeekMsg(&msg, hw, WM_USER + 7, WM_USER + 7, PM_REMOVE, 0) && msg.wParam == 111 && msg.lParam == 222);
    pTransMsg(&msg, 0);
    pDispMsg(&msg);
    CHECK(pMsgCall(hw, WM_NULL, 0, 0, NULL, 0x02b1 /* SendMessage */, FALSE) == 0);
    CHECK(pMsgCall(hw, WM_NULL, 0, 0, NULL, 0x029e /* DefWindowProc */, FALSE) == 0);

    /* CallNoParam / CallOneParam / CallTwoParam / ThreadState */
    CHECK((HWND)pCall0(0 /* GetDesktopWindow */) == GetDesktopWindow());
    CHECK(pCall0(1 /* GetDialogBaseUnits */) != 0);
    CHECK((INT)pCall1(SM_CXSCREEN, 9 /* GetSystemMetrics */) == GetSystemMetrics(SM_CXSCREEN));
    RECT prc = { 0, 0, 0, 0 };
    CHECK(pCall1((ULONG_PTR)&prc, 5 /* GetPrimaryMonitorRect */) && prc.right > 0 && prc.bottom > 0);
    CHECK((INT)pCall2(SM_CXBORDER, 96, 3 /* GetSystemMetricsForDpi */) >= 0);
    (void)pThreadState(0);
    (void)pThreadState(6);

    /* Menu thunks + 3-arg NtUserSetMenu */
    HMENU hm = pCreateMenu();
    CHECK(hm != NULL);
    MENUINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    mi.fMask = MIM_MENUDATA;
    mi.dwMenuData = 0xCAFE;
    CHECK(pThunkMenuInfo(hm, &mi));
    MENUITEMINFOW mii;
    memset(&mii, 0, sizeof mii);
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_ID | MIIM_STRING;
    mii.wID = 777;
    WCHAR item_txt[] = L"File";
    W32_US us_item = make_us(item_txt);
    CHECK(pThunkMenuItem(hm, 0, TRUE, 1 /* InsertMenuItem */, &mii, &us_item) != 0);
    CHECK(pThunkMenuItem(hm, 0, 0, 4 /* GetMenuItemID */, NULL, NULL) == 777);
    CHECK(pSetMenu(hw, hm, TRUE));
    CHECK(pSetMenu(hw, NULL, TRUE));
    CHECK(pDestroyMenu(hm));

    /* Input, Keyboard, DPI, SysParams, StartupFlags */
    POINT cpt = { -1, -1 };
    CHECK(pGetCurPos(&cpt, 0));
    (void)pWinFromPt(0, 0);
    WCHAR kbd[16] = { 0 };
    CHECK(pGetKbdName(kbd) && kbd[0] != 0);
    CHECK(pMapVK('A', MAPVK_VK_TO_CHAR, NULL, 0) == 'A');
    CHECK((pVkScan(L'a', NULL, 0) & 0xFF) == 'A');
    CHECK(pEnMipThread());
    CHECK(pRegTP(TRUE));
    CHECK(pModStartup(0x1, 0x1));
    ULONG layout = 99;
    CHECK(pGetDefLayout(&layout));
    CHECK(pGetDpiCtx(NULL) != 0);
    (void)pChildDpi(hw);
    CHECK(!pChildDpi((HWND)(ULONG_PTR)0xdeadbeef));
    BOOL beep = FALSE;
    CHECK(pSPI(SPI_GETBEEP, 0, &beep, 0));

    /* IMM input contexts (Win11 26100: attr 0=PID, 1=TID, 2=0, 3=HIMC; Update attr 0 -> ERROR_ALREADY_INITIALIZED) */
    HANDLE imc = pCreateIMC(0xABCD);
    CHECK(imc != NULL);
    CHECK(pQueryIMC(imc, 0) == (UINT_PTR)GetCurrentProcessId());
    CHECK(pQueryIMC(imc, 1) == (UINT_PTR)GetCurrentThreadId());
    CHECK(pQueryIMC(imc, 3) == (UINT_PTR)imc);
    SetLastError(0);
    CHECK(!pUpdateIMC(imc, 0, 0xDCBA) && GetLastError() == 1247 /* ERROR_ALREADY_INITIALIZED */);
    CHECK(pUpdateIMC(imc, 1, 1));
    CHECK(pAssocIMC(hw, imc, 0) == 0);
    HANDLE hlist[8] = { NULL };
    UINT hcnt = 0;
    CHECK(pBuildHimc(0, 8, hlist, &hcnt) == 0 && hcnt >= 1);
    CHECK(pDestroyIMC(imc));
    CHECK(!pDestroyIMC(imc));

    /* WinStation name list */
    BYTE nbuf[512];
    ULONG nret = 0;
    CHECK(pBuildNames(NULL, sizeof nbuf, (W32_NAME_LIST *)nbuf, &nret) == 0 && ((W32_NAME_LIST *)nbuf)->count >= 1);

    /* Clipboard */
    if (pOpenClip(hw, 0)) {
        const char txt[] = "Titania458";
        W32_SET_CLIP sc = { (void *)txt, sizeof txt, FALSE, 0 };
        CHECK(pSetClip(CF_TEXT, NULL, &sc) == 0);
        char out[32] = { 0 };
        W32_GET_CLIP gc = { out, sizeof out, 0, 0, FALSE };
        HANDLE ch = pGetClip(CF_TEXT, &gc);
        CHECK(ch != NULL && strcmp(out, "Titania458") == 0);
        CHECK(pCloseClip());
    }

    /* Cursor/Icon metadata + cache */
    HCURSOR cur = (HCURSOR)pCall1(1, 0 /* CreateCursorIcon */);
    CHECK(cur != NULL);
    ICONINFO ii;
    memset(&ii, 0, sizeof ii);
    DWORD bpp = 0;
    CHECK(pGetIconInfo(cur, &ii, NULL, NULL, &bpp, 0));
    if (ii.hbmColor) DeleteObject(ii.hbmColor);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);
    LONG iw = 0, ih = 0;
    CHECK(pGetIconSize(cur, 0, &iw, &ih) && iw > 0 && ih > 0);
    WCHAR mod_str[] = L"p458.exe", res_str[] = L"ICO1";
    W32_US us_mod = make_us(mod_str), us_res = make_us(res_str);
    W32_CI_FRAME fr = { 16, 16, NULL, NULL, NULL, { 0, 0 } };
    W32_CI_DESC desc = { 0, 1, 1, 0, &fr, NULL, NULL, (HANDLE)(ULONG_PTR)0x7777 };
    CHECK(pSetCIData(cur, &us_mod, &us_res, &desc));
    CHECK(pFindCI(&us_mod, &us_res, (void *)(ULONG_PTR)0x7777) == cur);
    CHECK(pDestroyCur(cur, 0));

    /* Bad-pointer safety (must not fault) */
    CHECK(!pGetCurPos((POINT *)(ULONG_PTR)0x1234, 0));
    CHECK(!pGetAtomName(1, (W32_US *)(ULONG_PTR)0x1234));
    CHECK(!pGetClsName(hw, FALSE, (W32_US *)(ULONG_PTR)0x1234));
    CHECK(!pPeekMsg((MSG *)(ULONG_PTR)0x1234, hw, 0, 0, 0, 0));
    CHECK(pBuildProps(hw, 1, (W32_PROP_LIST *)(ULONG_PTR)0x1234, &pcnt) != 0);
    CHECK(pBuildNames(NULL, 64, (W32_NAME_LIST *)(ULONG_PTR)0x1234, &nret) != 0);
    CHECK(pBuildHimc(0, 1, (HANDLE *)(ULONG_PTR)0x1234, &hcnt) != 0);

    CHECK(pDestroyWin(hw));
    CHECK(pUnregCls(&us_cls, hinst, NULL));
}

static void test_round2_regressions(HMODULE w32)
{
    ATOM (WINAPI *pRegCls)(const WNDCLASSEXW *, W32_US *, W32_US *, void *, DWORD, DWORD, DWORD *) =
        (void *)GetProcAddress(w32, "NtUserRegisterClassExWOW");
    BOOL (WINAPI *pUnregCls)(W32_US *, HINSTANCE, void **) = (void *)GetProcAddress(w32, "NtUserUnregisterClass");
    ATOM (WINAPI *pGetClsInfo)(HINSTANCE, W32_US *, WNDCLASSEXW *, void **, BOOL) =
        (void *)GetProcAddress(w32, "NtUserGetClassInfoEx");
    HWND (WINAPI *pCreateWin)(DWORD, W32_US *, W32_US *, W32_US *, DWORD, INT, INT, INT, INT, HWND, HMENU,
        HINSTANCE, void *, DWORD, HINSTANCE, const WCHAR *, BOOL) = (void *)GetProcAddress(w32, "NtUserCreateWindowEx");
    BOOL (WINAPI *pDestroyWin)(HWND) = (void *)GetProcAddress(w32, "NtUserDestroyWindow");
    INT (WINAPI *pGetClsName)(HWND, BOOL, W32_US *) = (void *)GetProcAddress(w32, "NtUserGetClassName");
    ULONG (WINAPI *pGetAtomName)(ATOM, W32_US *) = (void *)GetProcAddress(w32, "NtUserGetAtomName");
    ULONG_PTR (WINAPI *pCall1)(ULONG_PTR, ULONG) = (void *)GetProcAddress(w32, "NtUserCallOneParam");
    ULONG_PTR (WINAPI *pCall2)(ULONG_PTR, ULONG_PTR, ULONG) = (void *)GetProcAddress(w32, "NtUserCallTwoParam");
    ULONG_PTR (WINAPI *pCallHwndP)(HWND, ULONG_PTR, DWORD) = (void *)GetProcAddress(w32, "NtUserCallHwndParam");
    LRESULT (WINAPI *pMsgCall)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL) = (void *)GetProcAddress(w32, "NtUserMessageCall");
    BOOL (WINAPI *pGetPtrList)(UINT32, DWORD, UINT_PTR, UINT_PTR, SIZE_T, UINT32 *, UINT32 *, void *) =
        (void *)GetProcAddress(w32, "NtUserGetPointerInfoList");
    ULONG (WINAPI *pGetProcDpi)(HANDLE) = (void *)GetProcAddress(w32, "NtUserGetProcessDpiAwarenessContext");
    UINT (WINAPI *pAssocIMC)(HWND, HANDLE, ULONG) = (void *)GetProcAddress(w32, "NtUserAssociateInputContext");
    NTSTATUS (WINAPI *pSetClip)(UINT, HANDLE, W32_SET_CLIP *) = (void *)GetProcAddress(w32, "NtUserSetClipboardData");
    NTSTATUS (WINAPI *pEnumDispDev)(W32_US *, DWORD, void *, DWORD) = (void *)GetProcAddress(w32, "NtUserEnumDisplayDevices");
    BOOL (WINAPI *pEnumDispSet)(W32_US *, DWORD, void *, DWORD) = (void *)GetProcAddress(w32, "NtUserEnumDisplaySettings");
#ifdef _WIN64
#define QDC_TOPOLOGY(...) , __VA_ARGS__
#else   /* x86: 20 bytes (tests/conformance/windows-26100-i386-pops.tsv) */
#define QDC_TOPOLOGY(...)
#endif
    LONG (WINAPI *pQueryDispCfg)(UINT32, UINT32 *, void *, UINT32 *, void * QDC_TOPOLOGY(UINT32 *)) =
        (void *)GetProcAddress(w32, "NtUserQueryDisplayConfig");
    UINT (WINAPI *pThunkMenuItem)(HMENU, UINT, UINT, UINT, MENUITEMINFOW *, W32_US *) =
        (void *)GetProcAddress(w32, "NtUserThunkedMenuItemInfo");
    HMENU (WINAPI *pCreateMenu)(void) = (void *)GetProcAddress(w32, "NtUserCreateMenu");
    BOOL (WINAPI *pDestroyMenu)(HMENU) = (void *)GetProcAddress(w32, "NtUserDestroyMenu");

    HDC (WINAPI *pCreateCompatDC)(HDC) = (void *)GetProcAddress(w32, "NtGdiCreateCompatibleDC");
    HDC (WINAPI *pCreateMetaDC)(HDC) = (void *)GetProcAddress(w32, "NtGdiCreateMetafileDC");
    BOOL (WINAPI *pComputeXform)(HDC) = (void *)GetProcAddress(w32, "NtGdiComputeXformCoefficients");
    BOOL (WINAPI *pGetDCDword)(HDC, UINT, DWORD *) = (void *)GetProcAddress(w32, "NtGdiGetDCDword");
    BOOL (WINAPI *pDeleteObj)(HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiDeleteObjectApp");
    HANDLE (WINAPI *pCreateClientObj)(ULONG) = (void *)GetProcAddress(w32, "NtGdiCreateClientObj");
    BOOL (WINAPI *pDeleteClientObj)(HGDIOBJ) = (void *)GetProcAddress(w32, "NtGdiDeleteClientObj");
    ULONG (WINAPI *pPolyPolyDraw)(HDC, const POINT *, const ULONG *, DWORD, UINT) = (void *)GetProcAddress(w32, "NtGdiPolyPolyDraw");
    BOOL (WINAPI *pGetCharW)(HDC, UINT, UINT, WCHAR *, ULONG, void *) = (void *)GetProcAddress(w32, "NtGdiGetCharWidthW");
    BOOL (WINAPI *pGetCharABC)(HDC, UINT, UINT, WCHAR *, ULONG, void *) = (void *)GetProcAddress(w32, "NtGdiGetCharABCWidthsW");
    BOOL (WINAPI *pGradFill)(HDC, void *, ULONG, void *, ULONG, ULONG) = (void *)GetProcAddress(w32, "NtGdiGradientFill");
    HPALETTE (WINAPI *pCreatePal)(const LOGPALETTE *, UINT) = (void *)GetProcAddress(w32, "NtGdiCreatePaletteInternal");
    INT (WINAPI *pStartDoc)(HDC, const void *, BOOL *, INT) = (void *)GetProcAddress(w32, "NtGdiStartDoc");
    BOOL (WINAPI *pEnumFonts)(HDC, ULONG, ULONG, ULONG, const WCHAR *, ULONG, ULONG *, void *) =
        (void *)GetProcAddress(w32, "NtGdiEnumFonts");
    HBRUSH (WINAPI *pCreateDIBBrush)(const void *, UINT, UINT, BOOL, BOOL, const void *) =
        (void *)GetProcAddress(w32, "NtGdiCreateDIBBrush");
    BOOL (WINAPI *pIcmBrushInfo)(HDC, HBRUSH, void *, void *, ULONG *, UINT *, BOOL *, UINT) =
        (void *)GetProcAddress(w32, "NtGdiIcmBrushInfo");
    BOOL (WINAPI *pExtTextOut)(HDC, INT, INT, UINT, const RECT *, const WCHAR *, UINT, const INT *, DWORD) =
        (void *)GetProcAddress(w32, "NtGdiExtTextOutW");

    HINSTANCE hinst = GetModuleHandleW(NULL);

    /* H1: NtUserRegisterClassExWOW with string WCHAR[] client_menu_name & integer resource ID */
    WCHAR cls_m1[] = L"TitaniaP458MenuStrCls", cls_m2[] = L"TitaniaP458MenuIdCls";
    WCHAR menu_wstr[] = L"MY_MENU_RES";
    W32_US us_m1 = make_us(cls_m1), us_m2 = make_us(cls_m2);
    WNDCLASSEXW wce;
    memset(&wce, 0, sizeof wce);
    wce.cbSize = sizeof wce;
    wce.lpfnWndProc = DefWindowProcW;
    wce.hInstance = hinst;
    wce.lpszClassName = cls_m1;
    ATOM a_m1 = pRegCls(&wce, &us_m1, &us_m1, (void *)menu_wstr, 0, 0, NULL);
    CHECK(a_m1 != 0);
    wce.lpszClassName = cls_m2;
    ATOM a_m2 = pRegCls(&wce, &us_m2, &us_m2, (void *)(ULONG_PTR)101, 0, 0, NULL);
    CHECK(a_m2 != 0);
    /* Bad menu_name pointer (> 0xFFFF) must fail cleanly without faulting */
    WCHAR cls_bad[] = L"TitaniaP458MenuBadCls";
    W32_US us_bad = make_us(cls_bad);
    wce.lpszClassName = cls_bad;
    void *bad_menu = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_menu != NULL && (ULONG_PTR)bad_menu > 0xFFFF);
    if (bad_menu) {
        CHECK(pRegCls(&wce, &us_bad, &us_bad, bad_menu, 0, 0, NULL) == 0);
        VirtualFree(bad_menu, 0, MEM_RELEASE);
    }
    /* H2: verify returned atom matches registered atom */
    WNDCLASSEXW qwc;
    memset(&qwc, 0, sizeof qwc);
    qwc.cbSize = sizeof qwc;
    qwc.lpszClassName = cls_m1;
    CHECK(pGetClsInfo(hinst, &us_m1, &qwc, NULL, FALSE) == a_m1 && qwc.lpszClassName == cls_m1);
    CHECK(pUnregCls(&us_m1, hinst, NULL));
    CHECK(pUnregCls(&us_m2, hinst, NULL));

    /* H3: NtGdiPolyPolyDraw probes points & rejects negative counts */
    HDC dc = pCreateCompatDC(NULL);
    CHECK(dc != NULL);
    ULONG bad_cnt[1] = { 3 };
    CHECK(pPolyPolyDraw(dc, (const POINT *)(ULONG_PTR)0x1234, bad_cnt, 1, 1) == 0);
    ULONG neg_cnt[1] = { (ULONG)-2 };
    POINT ok_pts[3] = { {0,0}, {1,1}, {2,0} };
    CHECK(pPolyPolyDraw(dc, ok_pts, neg_cnt, 1, 1) == 0);

    /* H4: NtGdiGetCharWidthW / NtGdiGetCharABCWidthsW with INDICES + chars==NULL */
    INT cw_idx[5] = { -1, -1, -1, -1, -1 };
    CHECK(pGetCharW(dc, 10, 5, NULL, 0x08 /* INDICES */ | 0x02 /* INT */, cw_idx));
    ABC abc_idx[5];
    memset(abc_idx, 0, sizeof abc_idx);
    CHECK(pGetCharABC(dc, 10, 5, NULL, 0x02 /* INDICES */ | 0x01 /* INT */, abc_idx));

    /* H5: NtUserThunkedMenuItemInfo with NT4-sized MENUITEMINFOW & invalid cbSize */
    HMENU hm = pCreateMenu();
    CHECK(hm != NULL);
    MENUITEMINFOW mii;
    memset(&mii, 0, sizeof mii);
    mii.cbSize = (UINT)offsetof(MENUITEMINFOW, hbmpItem);
    mii.fMask = MIIM_ID | MIIM_STRING;
    mii.wID = 888;
    WCHAR mi_txt[] = L"NT4Item";
    W32_US us_mit = make_us(mi_txt);
    CHECK(pThunkMenuItem(hm, 0, TRUE, 1 /* InsertMenuItem */, &mii, &us_mit) != 0);
    MENUITEMINFOW mii_out;
    memset(&mii_out, 0, sizeof mii_out);
    mii_out.cbSize = (UINT)offsetof(MENUITEMINFOW, hbmpItem);
    mii_out.fMask = MIIM_ID;
    CHECK(pThunkMenuItem(hm, 0, TRUE, 6 /* GetMenuItemInfoW */, &mii_out, NULL) != 0 && mii_out.wID == 888);
    mii_out.cbSize = 4;
    CHECK(pThunkMenuItem(hm, 0, TRUE, 6 /* GetMenuItemInfoW */, &mii_out, NULL) == 0);
    CHECK(pDestroyMenu(hm));

    /* H6: NtUserGetPointerInfoList rejects undersized size or 0 count without touching bad pointer_info */
    UINT32 ec = 0, pc = 0;
    CHECK(!pGetPtrList(1, 1 /* PT_POINTER */, 0, 0, 4, &ec, &pc, (void *)(ULONG_PTR)0x1234));
    ec = 1; pc = 1;
    CHECK(!pGetPtrList(1, 1 /* PT_POINTER */, 0, 0, 4, &ec, &pc, (void *)(ULONG_PTR)0x1234));

    /* H7: remaining probes & i386 palette overflow */
    TRIVERTEX tv[2];
    memset(tv, 0, sizeof tv);
    CHECK(!pGradFill(dc, tv, 2, (void *)(ULONG_PTR)0x1234, 1, 0));
    struct { WORD ver, n; PALETTEENTRY e[2]; } pal_ov = { 0x300, 2, { {1,2,3,0}, {4,5,6,0} } };
    CHECK(pCreatePal((const LOGPALETTE *)&pal_ov, 0x3FFFFFFFu) == NULL);
    CHECK(pStartDoc(dc, (const void *)(ULONG_PTR)0x1234, NULL, 0) == -1);
    CHECK(pEnumDispDev(NULL, 0, (void *)(ULONG_PTR)0x1234, 0) != 0);
    CHECK(!pEnumDispSet(NULL, ENUM_CURRENT_SETTINGS, (void *)(ULONG_PTR)0x1234, 0));
    UINT32 qnp = 1, qnm = 2;
    CHECK(pQueryDispCfg(1, &qnp, (void *)(ULONG_PTR)0x1234, &qnm, (void *)(ULONG_PTR)0x5678 QDC_TOPOLOGY(NULL)) != 0);
    struct { int bar; void *info; } gsp = { SB_VERT, (void *)(ULONG_PTR)0x1234 };
    CHECK(pCallHwndP(GetDesktopWindow(), (ULONG_PTR)&gsp, 7 /* GetScrollInfo */) == 0);
    DWORD bad_mon_cb = 12;
    CHECK(pCall2(0, (ULONG_PTR)&bad_mon_cb, 2 /* GetMonitorInfo */) == 0);

    /* H8: GetSysColorPen caches handle and rejects out-of-range index */
    HPEN sp1 = (HPEN)pCall1(COLOR_WINDOW, 8 /* GetSysColorPen */);
    HPEN sp2 = (HPEN)pCall1(COLOR_WINDOW, 8 /* GetSysColorPen */);
    CHECK(sp1 != NULL && sp1 == sp2);
    CHECK(pCall1(99, 8 /* GetSysColorPen */) == 0);
    CHECK(pCall1((ULONG_PTR)(LONG_PTR)-1, 8 /* GetSysColorPen */) == 0);

    /* H9: no fake-success stubs */
    CHECK(pCallHwndP(NULL, 0, 21 /* MirrorRgn */) == 0);
    CHECK(pCall2(0, (ULONG_PTR)0x1234, 6 /* SetIMECompositionRect */) == 0);
    ULONG ef_bytes = 0;
    CHECK(!pEnumFonts(NULL, 0, 0, 0, NULL, DEFAULT_CHARSET, &ef_bytes, NULL));
    CHECK(pSetClip(CF_TEXT, NULL, NULL) != 0); /* clipboard not open -> must fail */
    /* H9: NtGdiCreateDIBBrush + NtGdiIcmBrushInfo round-trip */
    struct { BITMAPINFOHEADER hdr; DWORD px[4]; } dib_pack;
    memset(&dib_pack, 0, sizeof dib_pack);
    dib_pack.hdr.biSize = sizeof(BITMAPINFOHEADER);
    dib_pack.hdr.biWidth = 2;
    dib_pack.hdr.biHeight = 2;
    dib_pack.hdr.biPlanes = 1;
    dib_pack.hdr.biBitCount = 32;
    dib_pack.hdr.biCompression = BI_RGB;
    dib_pack.px[0] = 0x11223344u;
    dib_pack.px[3] = 0x55667788u;
    HBRUSH dbr = pCreateDIBBrush(&dib_pack, DIB_RGB_COLORS, sizeof dib_pack, FALSE, FALSE, NULL);
    CHECK(dbr != NULL);
    BITMAPINFOHEADER qhdr;
    memset(&qhdr, 0, sizeof qhdr);
    DWORD qbits[4] = { 0 };
    ULONG qbsz = sizeof qbits;
    UINT qusage = 99;
    CHECK(pIcmBrushInfo(dc, dbr, &qhdr, qbits, &qbsz, &qusage, NULL, 0));
    CHECK(qhdr.biWidth == 2 && qhdr.biHeight == 2 && qbsz == sizeof qbits && qusage == DIB_RGB_COLORS && qbits[0] == 0x11223344u);
    CHECK(!pIcmBrushInfo(dc, (HBRUSH)GetStockObject(WHITE_BRUSH), &qhdr, qbits, &qbsz, &qusage, NULL, 0));
    CHECK(pDeleteObj(dbr));

    /* M1: truncation returns copied length, tiny buffer returns 0 + ERROR_INSUFFICIENT_BUFFER */
    ATOM ta = (ATOM)RegisterClipboardFormatW(L"TitaniaTruncAtom");
    WCHAR tiny[3] = { 0, 0, 0 };
    W32_US us_tiny = { 0, sizeof tiny, tiny };
    CHECK(pGetAtomName(ta, &us_tiny) == 2 && wcscmp(tiny, L"Ti") == 0);
    W32_US us_zero = { 0, 0, tiny };
    SetLastError(0);
    CHECK(pGetAtomName(ta, &us_zero) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    /* M2: NtUserGetProcessDpiAwarenessContext ignores thread DPI override */
    ULONG proc_dpi_before = pGetProcDpi(NULL);
    HANDLE (WINAPI *pSetThreadDpi)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SetThreadDpiAwarenessContext");
    if (pSetThreadDpi) {
        HANDLE prev_tdpi = pSetThreadDpi((HANDLE)(INT_PTR)-4 /* PER_MONITOR_AWARE_V2 */);
        CHECK(pGetProcDpi(NULL) == proc_dpi_before);
        if (prev_tdpi) pSetThreadDpi(prev_tdpi);
    }

    /* M3: MetafileDC works with ComputeXformCoefficients, GetDCDword, DeleteObjectApp */
    HDC mdc = pCreateMetaDC(NULL);
    CHECK(mdc != NULL);
    if (mdc) {
        CHECK(pComputeXform(mdc));
        DWORD bkm = 0;
        CHECK(pGetDCDword(mdc, 2 /* GetBkMode */, &bkm));
        CHECK(pDeleteObj(mdc));
    }

    /* M4/M5/M6/L2/L3 */
    WCHAR cls_r2[] = L"TitaniaP458R2Win";
    W32_US us_r2 = make_us(cls_r2);
    wce.lpszClassName = cls_r2;
    CHECK(pRegCls(&wce, &us_r2, &us_r2, NULL, 0, 0, NULL) != 0);
    HWND hw2 = pCreateWin(0, &us_r2, &us_r2, &us_r2, WS_OVERLAPPEDWINDOW,
                          0, 0, 100, 100, NULL, NULL, hinst, NULL, 0, hinst, NULL, FALSE);
    CHECK(hw2 != NULL);
    CHECK(pAssocIMC(hw2, (HANDLE)(ULONG_PTR)0xdeadbeef, 0) == 2 /* AICR_FAILED */);
    W32_PRIV_SET ps2 = { 16, 8, 0x11223344LL };
    W32_PRIV_GET pg2 = { 16, 8 };
    pCallHwndP((HWND)(ULONG_PTR)0xdeadbeef, (ULONG_PTR)&ps2, 31 /* SetPrivateData on bogus HWND */);
    CHECK(pCallHwndP((HWND)(ULONG_PTR)0xdeadbeef, (ULONG_PTR)&pg2, 30) == 0);
    pCallHwndP(hw2, (ULONG_PTR)&ps2, 31);
    CHECK((uint32_t)pCallHwndP(hw2, (ULONG_PTR)&pg2, 30) == 0x11223344u);
    /* Truncated NtUserGetClassName */
    WCHAR cn_tiny[3] = { 0, 0, 0 };
    W32_US us_cnt = { 0, sizeof cn_tiny, cn_tiny };
    CHECK(pGetClsName(hw2, FALSE, &us_cnt) == 2 && wcscmp(cn_tiny, L"Ti") == 0);
    CHECK(pDestroyWin(hw2));
    CHECK(pCallHwndP(hw2, (ULONG_PTR)&pg2, 30) == 0); /* M5: erased on destroy */
    CHECK(pUnregCls(&us_r2, hinst, NULL));

    /* M6: ETO_PDY probes 2 * count * sizeof(INT) */
    CHECK(!pExtTextOut(dc, 0, 0, 0x2000 /* ETO_PDY */, NULL, L"AB", 2, (const INT *)(ULONG_PTR)0x1234, 0));

    /* L2: NtGdiCreateClientObj uses bit 31 */
    HANDLE co2 = pCreateClientObj(0x260000);
    CHECK(co2 != NULL && (((uintptr_t)co2 & 0x80000000u) != 0));
    CHECK(pDeleteClientObj(co2));

    /* L3: NtUserMessageCall unknown code returns 0 */
    CHECK(pMsgCall(GetDesktopWindow(), WM_NULL, 0, 0, NULL, 0x9999, FALSE) == 0);

    CHECK(pDeleteObj(dc));
}

int main(void)
{
    test_rasapi_hangup();
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL);
    if (w32) {
        test_win32u_gdi(w32);
        test_win32u_user(w32);
        test_round2_regressions(w32);
        FreeLibrary(w32);
    }
    if (fails) {
        printf("P4_WIN32U_458 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("P4_WIN32U_458 OK\n");
    return 0;
}
