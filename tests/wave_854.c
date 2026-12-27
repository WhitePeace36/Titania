/*
 * Wave 854 regression test: Windows 10.0.26100 Oracle Parity for
 * Graphics / UI / Media / Input / Audio / Misc:
 *  - Direct2D: PathGeometry GetSegmentCount counts EndFigure(CLOSED) closing segment;
 *    CreateWicBitmapRenderTarget(NULL, ...) raises 0xC0000005 without deadlocking factory.
 *  - GDI: GdiAlphaBlend bad BlendOp -> FALSE + ERROR_INVALID_PARAMETER (BlendFlags=1 OK);
 *    GdiTransparentBlt NULL DC -> FALSE + ERROR_INVALID_HANDLE (neg size leaves GLE unchanged);
 *    GetCharABCWidthsW/A, GetCharWidth32W/A bad range -> FALSE + ERROR_INVALID_PARAMETER;
 *    GetGlyphOutlineW(' ', GGO_GRAY8_BITMAP, ..., 0, NULL, ...) -> 0 with gmCellIncX > 0;
 *    DrawTextExW bad DRAWTEXTPARAMS.cbSize -> 0 + ERROR_INVALID_PARAMETER.
 *  - User32: GetDlgItemInt signed overflow (> INT_MAX / < INT_MIN) -> tr=0, val=0;
 *    DialogBoxIndirectParamW/A(NULL template) raises 0xC0000005;
 *    UpdateLayeredWindow(ULW_ALPHA, NULL blend) -> FALSE + ERROR_GEN_FAILURE (31);
 *    GetScrollInfo with bad cbSize succeeds on a window with scrollbars and fails silently on desktop;
 *    RegisterRawInputDevices(..., 0, sizeof) -> FALSE + ERROR_INVALID_PARAMETER.
 *  - WIC / D3DCompiler / MF / WTS: TIFF IFD tag 270 roundtrip via GetMetadataQueryWriter;
 *    D3DCompile(..., ppCode=NULL, ...) -> S_OK;
 *    MFCreateWaveFormatExFromMFMediaType on empty MT -> MF_E_ATTRIBUTENOTFOUND (0xC00D36E6);
 *    WTSQuerySessionInformationW/A(..., bad_session, WTSSessionId) -> TRUE echoing session ID.
 *  - WinMM / ODBC / WinSCard: waveOutGetDevCapsW/mixerGetDevCapsW(9999, NULL, sz) -> MMSYSERR_INVALPARAM;
 *    SQLAllocHandle(99, NULL, &h) -> SQL_INVALID_HANDLE (-2);
 *    SQLSetEnvAttr on henv with active hdbc -> HY010 even for unknown attribute;
 *    SCardEstablishContext non-NULL reserved -> SCARD_E_INVALID_VALUE (0x80100011);
 *    SCardIsValidContext(0) & SCardReleaseContext(0) -> ERROR_INVALID_HANDLE (6),
 *    while stale/bogus non-zero context -> SCARD_E_INVALID_HANDLE (0x80100003).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [wave_854:%d]: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); g_fails++; } \
} while (0)

static volatile DWORD g_exc_code = 0;
static volatile int g_exc_armed = 0;
static LONG WINAPI w854_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_exc_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_exc_code = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

#define M(obj, idx, ret, args) ((ret (WINAPI *)args)(*(void ***)obj)[idx])

/* 1. Direct2D */
static void test_d2d(void)
{
    HMODULE hm = LoadLibraryA("d2d1.dll");
    CHECK(hm != NULL, "load d2d1.dll");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_cf)(UINT, const GUID *, const void *, void **);
    fn_cf pCreate = (fn_cf)GetProcAddress(hm, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory");
    if (!pCreate) return;

    static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07 } };
    void *fac = NULL;
    HRESULT hr = pCreate(0, &IID_ID2D1Factory_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory S_OK");
    if (!fac) return;

    /* CreateWicBitmapRenderTarget(NULL, ...) raises 0xC0000005 without deadlocking factory */
    struct { UINT type; UINT fmt; UINT alpha; float dx, dy; UINT usage; UINT minlvl; } rtp = { 1, 87, 1, 96.0f, 96.0f, 0, 0 };
    void *rt = (void *)(uintptr_t)1;
    g_exc_code = 0; g_exc_armed = 1;
    M(fac, 13, HRESULT, (void *, void *, const void *, void **))(fac, NULL, &rtp, &rt);
    g_exc_armed = 0;
    CHECK(g_exc_code == 0xC0000005u && rt == NULL, "CreateWicBitmapRenderTarget(NULL) -> 0xC0000005");

    /* PathGeometry segment count: 2 lines + CLOSED = 3; 2 lines + OPEN = 2; factory still usable */
    typedef struct { float x, y; } PT2F;
    void *pg = NULL, *sink = NULL;
    hr = M(fac, 10, HRESULT, (void *, void **))(fac, &pg);
    CHECK(SUCCEEDED(hr) && pg, "CreatePathGeometry after AV");
    if (pg) {
        hr = M(pg, 17, HRESULT, (void *, void **))(pg, &sink);
        CHECK(SUCCEEDED(hr) && sink, "PathGeometry::Open");
        if (sink) {
            PT2F p0 = { 0, 0 }, p1 = { 20, 0 }, p2 = { 20, 20 };
            M(sink, 5, void, (void *, PT2F, UINT))(sink, p0, 0);
            M(sink, 10, void, (void *, PT2F))(sink, p1);
            M(sink, 10, void, (void *, PT2F))(sink, p2);
            M(sink, 8, void, (void *, UINT))(sink, 1 /* CLOSED */);
            hr = M(sink, 9, HRESULT, (void *))(sink);
            CHECK(SUCCEEDED(hr), "Sink::Close closed");
            M(sink, 2, ULONG, (void *))(sink);
        }
        UINT32 fc = 0, sc = 0;
        M(pg, 20, HRESULT, (void *, UINT32 *))(pg, &fc);
        M(pg, 19, HRESULT, (void *, UINT32 *))(pg, &sc);
        CHECK(fc == 1 && sc == 3, "PathGeometry closed triangle fc=1 sc=3");
        M(pg, 2, ULONG, (void *))(pg);
    }

    pg = NULL; sink = NULL;
    hr = M(fac, 10, HRESULT, (void *, void **))(fac, &pg);
    if (SUCCEEDED(hr) && pg) {
        if (SUCCEEDED(M(pg, 17, HRESULT, (void *, void **))(pg, &sink)) && sink) {
            PT2F p0 = { 0, 0 }, p1 = { 10, 0 }, p2 = { 10, 10 };
            M(sink, 5, void, (void *, PT2F, UINT))(sink, p0, 0);
            M(sink, 10, void, (void *, PT2F))(sink, p1);
            M(sink, 10, void, (void *, PT2F))(sink, p2);
            M(sink, 8, void, (void *, UINT))(sink, 0 /* OPEN */);
            M(sink, 9, HRESULT, (void *))(sink);
            M(sink, 2, ULONG, (void *))(sink);
        }
        UINT32 fc = 0, sc = 0;
        M(pg, 20, HRESULT, (void *, UINT32 *))(pg, &fc);
        M(pg, 19, HRESULT, (void *, UINT32 *))(pg, &sc);
        CHECK(fc == 1 && sc == 2, "PathGeometry open polyline fc=1 sc=2");
        M(pg, 2, ULONG, (void *))(pg);
    }

    M(fac, 2, ULONG, (void *))(fac);
}

/* 2. GDI */
static void test_gdi(void)
{
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void *spx = NULL, *dpx = NULL;
    HBITMAP sbm = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, &spx, NULL, 0);
    HBITMAP dbm = CreateDIBSection(ddc, &bi, DIB_RGB_COLORS, &dpx, NULL, 0);
    HGDIOBJ os = SelectObject(sdc, sbm), od = SelectObject(ddc, dbm);

    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *fn_ab)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
    typedef BOOL (WINAPI *fn_tb)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
    fn_ab pAlpha = (fn_ab)GetProcAddress(gdi, "GdiAlphaBlend");
    fn_tb pTrans = (fn_tb)GetProcAddress(gdi, "GdiTransparentBlt");

    if (pAlpha) {
        BLENDFUNCTION bf = { 99, 0, 255, 0 };
        SetLastError(0x1234);
        CHECK(!pAlpha(ddc, 0, 0, 4, 4, sdc, 0, 0, 4, 4, bf) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GdiAlphaBlend bad BlendOp -> FALSE + ERROR_INVALID_PARAMETER");
        bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 1;
        CHECK(pAlpha(ddc, 0, 0, 4, 4, sdc, 0, 0, 4, 4, bf), "GdiAlphaBlend BlendFlags=1 succeeds");
    }
    if (pTrans) {
        SetLastError(0x1234);
        CHECK(!pTrans(NULL, 0, 0, 4, 4, sdc, 0, 0, 4, 4, 0) && GetLastError() == ERROR_INVALID_HANDLE,
              "GdiTransparentBlt NULL dc -> FALSE + ERROR_INVALID_HANDLE");
        SetLastError(0x1234);
        CHECK(!pTrans(ddc, 0, 0, 4, 4, sdc, 0, 0, -4, 4, 0) && GetLastError() == 0x1234,
              "GdiTransparentBlt neg size -> FALSE + GLE unchanged");
    }

    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ of = SelectObject(ddc, hf);

    ABC abc[2]; int w32[2];
    SetLastError(0x1234);
    CHECK(!GetCharABCWidthsW(ddc, L'Z', L'A', abc) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharABCWidthsW bad range -> FALSE + ERROR_INVALID_PARAMETER");
    SetLastError(0x1234);
    CHECK(!GetCharABCWidthsA(ddc, 'Z', 'A', abc) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharABCWidthsA bad range -> FALSE + ERROR_INVALID_PARAMETER");
    SetLastError(0x1234);
    CHECK(!GetCharWidth32W(ddc, L'Z', L'A', w32) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharWidth32W bad range -> FALSE + ERROR_INVALID_PARAMETER");
    SetLastError(0x1234);
    CHECK(!GetCharWidth32A(ddc, 'Z', 'A', w32) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharWidth32A bad range -> FALSE + ERROR_INVALID_PARAMETER");

    GLYPHMETRICS gm; memset(&gm, 0, sizeof(gm));
    MAT2 mat; memset(&mat, 0, sizeof(mat)); mat.eM11.value = 1; mat.eM22.value = 1;
    DWORD cb = GetGlyphOutlineW(ddc, L' ', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat);
    CHECK(cb == 0 && gm.gmCellIncX > 0, "GetGlyphOutlineW(' ', GGO_GRAY8_BITMAP) -> 0 with cellIncX > 0");

    RECT rc = { 0, 0, 100, 100 };
    DRAWTEXTPARAMS dtp; memset(&dtp, 0, sizeof(dtp)); dtp.cbSize = 4;
    SetLastError(0x1234);
    CHECK(DrawTextExW(ddc, L"Hi", 2, &rc, DT_CALCRECT, &dtp) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "DrawTextExW bad cbSize -> 0 + ERROR_INVALID_PARAMETER");

    SelectObject(ddc, of); DeleteObject(hf);
    SelectObject(sdc, os); SelectObject(ddc, od);
    DeleteObject(sbm); DeleteObject(dbm);
    DeleteDC(sdc); DeleteDC(ddc);
}

/* 3. User32 (Dialog, Layered, Scrollbar, RawInput) */
static INT_PTR CALLBACK w854_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)w; (void)l;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

static void test_user32(void)
{
    /* DialogBoxIndirectParamW/A NULL template -> 0xC0000005 */
    g_exc_code = 0; g_exc_armed = 1;
    DialogBoxIndirectParamW(GetModuleHandleW(NULL), NULL, NULL, w854_dlg_proc, 0);
    g_exc_armed = 0;
    CHECK(g_exc_code == 0xC0000005u, "DialogBoxIndirectParamW(NULL) -> 0xC0000005");

    /* GetDlgItemInt signed overflow & unsigned bounds */
    struct {
        DLGTEMPLATE t;
        WORD menu, cls, title;
        DLGITEMTEMPLATE it;
        WORD icls_mark, icls_ord, ititle, icreate;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.t.style = WS_POPUP; tmpl.t.cdit = 1; tmpl.t.cx = 100; tmpl.t.cy = 50;
    tmpl.it.style = WS_CHILD | WS_VISIBLE; tmpl.it.cx = 80; tmpl.it.cy = 14; tmpl.it.id = 101;
    tmpl.icls_mark = 0xFFFF; tmpl.icls_ord = 0x0081 /* EDIT */;
    HWND hdlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tmpl.t, NULL, w854_dlg_proc, 0);
    CHECK(hdlg != NULL, "CreateDialogIndirectParamW");
    if (hdlg) {
        BOOL tr = TRUE;
        SetDlgItemTextW(hdlg, 101, L"3000000000");
        UINT v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
        CHECK(!tr && v == 0, "GetDlgItemInt signed overflow 3000000000 -> tr=0 v=0");
        tr = FALSE;
        v = GetDlgItemInt(hdlg, 101, &tr, FALSE);
        CHECK(tr && v == 3000000000u, "GetDlgItemInt unsigned 3000000000 -> tr=1");
        SetDlgItemTextW(hdlg, 101, L"-2147483649");
        tr = TRUE;
        v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
        CHECK(!tr && v == 0, "GetDlgItemInt signed underflow -> tr=0 v=0");
        SetDlgItemTextW(hdlg, 101, L"-2147483648");
        tr = TRUE;
        v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
        CHECK(!tr && v == 0x80000000u, "GetDlgItemInt INT_MIN -> tr=0 v=0x80000000");
        SetDlgItemTextW(hdlg, 101, L"-5");
        tr = TRUE;
        v = GetDlgItemInt(hdlg, 101, &tr, FALSE);
        CHECK(!tr && v == 0, "GetDlgItemInt unsigned negative -> tr=0 v=0");
        DestroyWindow(hdlg);
    }

    /* UpdateLayeredWindow(ULW_ALPHA, NULL blend) -> FALSE + ERROR_GEN_FAILURE (31) */
    HWND hlay = CreateWindowExW(WS_EX_LAYERED, L"STATIC", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hlay != NULL, "CreateWindowExW WS_EX_LAYERED");
    if (hlay) {
        HDC mdc = CreateCompatibleDC(NULL);
        BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -16;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        void *px = NULL;
        HBITMAP hbm = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &px, NULL, 0);
        HGDIOBJ old = SelectObject(mdc, hbm);
        POINT pt = { 0, 0 }, spt = { 0, 0 }; SIZE sz = { 16, 16 };
        SetLastError(0x1234);
        BOOL ok = UpdateLayeredWindow(hlay, NULL, &pt, &sz, mdc, &spt, 0, NULL, ULW_ALPHA);
        CHECK(!ok && GetLastError() == ERROR_GEN_FAILURE, "UpdateLayeredWindow NULL blend + ULW_ALPHA -> ERROR_GEN_FAILURE");
        SelectObject(mdc, old); DeleteObject(hbm); DeleteDC(mdc);
        DestroyWindow(hlay);
    }

    /* GetScrollInfo with bad cbSize on scrollbar window -> TRUE; on desktop -> FALSE + GLE unchanged */
    HWND hscr = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPEDWINDOW | WS_VSCROLL, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hscr != NULL, "CreateWindowExW WS_VSCROLL");
    if (hscr) {
        SCROLLINFO si; memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si); si.fMask = SIF_ALL; si.nMin = 0; si.nMax = 100; si.nPage = 10; si.nPos = 5;
        SetScrollInfo(hscr, SB_VERT, &si, FALSE);
        SCROLLINFO gi; memset(&gi, 0, sizeof(gi));
        gi.cbSize = 4; gi.fMask = SIF_ALL;
        SetLastError(0x1234);
        CHECK(GetScrollInfo(hscr, SB_VERT, &gi) && GetLastError() == 0x1234, "GetScrollInfo bad cbSize on scrollbar win -> TRUE");
        DestroyWindow(hscr);
    }
    {
        SCROLLINFO gi; memset(&gi, 0, sizeof(gi));
        gi.cbSize = 4; gi.fMask = SIF_ALL;
        SetLastError(0x1234);
        CHECK(!GetScrollInfo(GetDesktopWindow(), SB_VERT, &gi) && GetLastError() == 0x1234,
              "GetScrollInfo bad cbSize on desktop -> FALSE + GLE unchanged");
    }

    /* RegisterRawInputDevices(..., 0, sizeof) -> FALSE + ERROR_INVALID_PARAMETER */
    RAWINPUTDEVICE rid = { 1, 2, 0, NULL };
    SetLastError(0x1234);
    CHECK(!RegisterRawInputDevices(&rid, 0, sizeof(rid)) && GetLastError() == ERROR_INVALID_PARAMETER,
          "RegisterRawInputDevices zero count -> FALSE + ERROR_INVALID_PARAMETER");
}

/* 4. WIC TIFF IFD 270, D3DCompile NULL ppCode, MF empty MT, WTS bad session */
static void test_wic_d3d_mf_wts(void)
{
    /* WIC TIFF IFD 270 roundtrip */
    {
        static const CLSID CLSID_WIC = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
        static const IID IID_WIC     = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
        static const GUID FMT_TIFF   = { 0x163bcc30, 0xe2e9, 0x4f0b, { 0x96,0x1d,0xa3,0xe9,0xfd,0xb7,0x88,0xa3 } };
        static const GUID PX_BGRA    = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };
        void *wic = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_WIC, NULL, CLSCTX_INPROC_SERVER, &IID_WIC, &wic);
        CHECK(SUCCEEDED(hr) && wic, "CoCreateInstance WIC");
        if (wic) {
            IStream *stm = NULL;
            hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
            void *enc = NULL, *fr = NULL, *wr = NULL;
            if (SUCCEEDED(hr)) hr = M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &FMT_TIFF, NULL, &enc);
            if (SUCCEEDED(hr)) hr = M(enc, 3, HRESULT, (void *, void *, UINT))(enc, stm, 2);
            if (SUCCEEDED(hr)) hr = M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr, NULL);
            if (SUCCEEDED(hr)) hr = M(fr, 3, HRESULT, (void *, void *))(fr, NULL);
            if (SUCCEEDED(hr)) hr = M(fr, 4, HRESULT, (void *, UINT, UINT))(fr, 4, 4);
            GUID pf = PX_BGRA;
            if (SUCCEEDED(hr)) hr = M(fr, 6, HRESULT, (void *, GUID *))(fr, &pf);
            if (SUCCEEDED(hr)) hr = M(fr, 13, HRESULT, (void *, void **))(fr, &wr);
            if (SUCCEEDED(hr) && wr) {
                PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                pv.vt = VT_LPSTR; pv.pszVal = (LPSTR)"TiffDesc854";
                hr = M(wr, 7, HRESULT, (void *, LPCWSTR, const PROPVARIANT *))(wr, L"/ifd/{ushort=270}", &pv);
            }
            BYTE px[4 * 4 * 4]; memset(px, 0x80, sizeof(px));
            if (SUCCEEDED(hr)) hr = M(fr, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(fr, 4, 16, sizeof(px), px);
            if (SUCCEEDED(hr)) hr = M(fr, 12, HRESULT, (void *))(fr);
            if (SUCCEEDED(hr)) hr = M(enc, 11, HRESULT, (void *))(enc);
            CHECK(SUCCEEDED(hr), "TIFF encode with IFD 270");
            if (wr) M(wr, 2, ULONG, (void *))(wr);
            if (fr) M(fr, 2, ULONG, (void *))(fr);
            if (enc) M(enc, 2, ULONG, (void *))(enc);

            if (SUCCEEDED(hr) && stm) {
                LARGE_INTEGER zero = { .QuadPart = 0 };
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                void *dec = NULL, *dfr = NULL, *rd = NULL;
                hr = M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, stm, NULL, 1, &dec);
                if (SUCCEEDED(hr) && dec) hr = M(dec, 13, HRESULT, (void *, UINT, void **))(dec, 0, &dfr);
                if (SUCCEEDED(hr) && dfr) hr = M(dfr, 8, HRESULT, (void *, void **))(dfr, &rd);
                if (SUCCEEDED(hr) && rd) {
                    PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                    hr = M(rd, 5, HRESULT, (void *, LPCWSTR, PROPVARIANT *))(rd, L"/ifd/{ushort=270}", &pv);
                    CHECK(SUCCEEDED(hr) && pv.vt == VT_LPSTR && pv.pszVal && strcmp(pv.pszVal, "TiffDesc854") == 0,
                          "TIFF decode IFD 270 roundtrip");
                    PropVariantClear(&pv);
                    M(rd, 2, ULONG, (void *))(rd);
                } else CHECK(0, "TIFF decode metadata reader");
                if (dfr) M(dfr, 2, ULONG, (void *))(dfr);
                if (dec) M(dec, 2, ULONG, (void *))(dec);
            }
            if (stm) IStream_Release(stm);
            M(wic, 2, ULONG, (void *))(wic);
        }
    }

    /* D3DCompile(..., ppCode=NULL, ...) -> S_OK */
    {
        HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
        if (d3dc) {
            typedef HRESULT (WINAPI *fn_comp)(const void *, SIZE_T, const char *, const void *, void *,
                                              const char *, const char *, UINT, UINT, void **, void **);
            fn_comp pComp = (fn_comp)GetProcAddress(d3dc, "D3DCompile");
            if (pComp) {
                static const char ps[] = "float4 main() : SV_Target { return float4(1,0,0,1); }";
                void *code = NULL, *err = NULL;
                HRESULT hr_ref = pComp(ps, sizeof(ps) - 1, "r.hlsl", NULL, NULL, "main", "ps_5_0", 0, 0, &code, &err);
                if (code) M(code, 2, ULONG, (void *))(code);
                if (err) { M(err, 2, ULONG, (void *))(err); err = NULL; }
                HRESULT hr = pComp(ps, sizeof(ps) - 1, "n.hlsl", NULL, NULL, "main", "ps_5_0", 0, 0, NULL, &err);
                if (err) M(err, 2, ULONG, (void *))(err);
                if (hr_ref == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) {
                    CHECK(hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND),
                          "D3DCompile with ppCode=NULL passes validation without vkd3d");
                } else {
                    CHECK(hr == S_OK, "D3DCompile with ppCode=NULL -> S_OK");
                }
            }
            FreeLibrary(d3dc);
        }
    }

    /* MFCreateWaveFormatExFromMFMediaType on empty media type -> MF_E_ATTRIBUTENOTFOUND (0xC00D36E6) */
    {
        HMODULE mf = LoadLibraryA("mfplat.dll");
        CHECK(mf != NULL, "load mfplat.dll");
        if (mf) {
            typedef HRESULT (WINAPI *fn_st)(ULONG, DWORD);
            typedef HRESULT (WINAPI *fn_sh)(void);
            typedef HRESULT (WINAPI *fn_cmt)(void **);
            typedef HRESULT (WINAPI *fn_wfx)(void *, void **, UINT32 *, UINT32);
            fn_st pSt = (fn_st)GetProcAddress(mf, "MFStartup");
            fn_sh pSh = (fn_sh)GetProcAddress(mf, "MFShutdown");
            fn_cmt pMt = (fn_cmt)GetProcAddress(mf, "MFCreateMediaType");
            fn_wfx pWfx = (fn_wfx)GetProcAddress(mf, "MFCreateWaveFormatExFromMFMediaType");
            if (pSt && pSh && pMt && pWfx && SUCCEEDED(pSt(0x00020070, 0))) {
                void *mt = NULL; void *wfx = NULL; UINT32 cb = 0;
                CHECK(SUCCEEDED(pMt(&mt)) && mt, "MFCreateMediaType");
                HRESULT hr = pWfx(mt, &wfx, &cb, 0);
                CHECK(hr == (HRESULT)0xC00D36E6u, "MFCreateWaveFormatExFromMFMediaType empty -> MF_E_ATTRIBUTENOTFOUND");
                if (wfx) CoTaskMemFree(wfx);
                if (mt) M(mt, 2, ULONG, (void *))(mt);
                pSh();
            }
            FreeLibrary(mf);
        }
    }

    /* WTSQuerySessionInformationW/A(..., 0x7FFFFFFE, WTSSessionId) -> TRUE echoing session ID */
    {
        HMODULE wts = LoadLibraryA("wtsapi32.dll");
        CHECK(wts != NULL, "load wtsapi32.dll");
        if (wts) {
            typedef BOOL (WINAPI *fn_qw)(HANDLE, DWORD, UINT, LPWSTR *, DWORD *);
            typedef BOOL (WINAPI *fn_qa)(HANDLE, DWORD, UINT, LPSTR *, DWORD *);
            typedef void (WINAPI *fn_fr)(PVOID);
            fn_qw pQw = (fn_qw)GetProcAddress(wts, "WTSQuerySessionInformationW");
            fn_qa pQa = (fn_qa)GetProcAddress(wts, "WTSQuerySessionInformationA");
            fn_fr pFr = (fn_fr)GetProcAddress(wts, "WTSFreeMemory");
            if (pQw && pQa && pFr) {
                LPWSTR buf = NULL; DWORD cb = 0;
                SetLastError(0x1234);
                BOOL ok = pQw(NULL, 0x7FFFFFFEu, 4 /* WTSSessionId */, &buf, &cb);
                CHECK(ok && buf && cb == 4 && *(DWORD *)buf == 0x7FFFFFFEu && GetLastError() == 0x1234,
                      "WTSQuerySessionInformationW(0x7FFFFFFE, WTSSessionId) -> TRUE + echoes ID");
                if (buf) pFr(buf);

                LPSTR bufa = NULL; cb = 0;
                ok = pQa(NULL, 0x7FFFFFFEu, 4 /* WTSSessionId */, &bufa, &cb);
                CHECK(ok && bufa && cb == 4 && *(DWORD *)bufa == 0x7FFFFFFEu,
                      "WTSQuerySessionInformationA(0x7FFFFFFE, WTSSessionId) -> TRUE + echoes ID");
                if (bufa) pFr(bufa);
            }
            FreeLibrary(wts);
        }
    }
}

/* 5. WinMM, ODBC, WinSCard */
static void test_winmm_odbc_scard(void)
{
    /* WinMM: NULL caps takes precedence over bad device ID */
    CHECK(waveOutGetDevCapsW(9999u, NULL, sizeof(WAVEOUTCAPSW)) == MMSYSERR_INVALPARAM,
          "waveOutGetDevCapsW(9999, NULL) -> MMSYSERR_INVALPARAM");
    CHECK(waveOutGetDevCapsA(9999u, NULL, sizeof(WAVEOUTCAPSA)) == MMSYSERR_INVALPARAM,
          "waveOutGetDevCapsA(9999, NULL) -> MMSYSERR_INVALPARAM");
    CHECK(waveInGetDevCapsW(9999u, NULL, sizeof(WAVEINCAPSW)) == MMSYSERR_INVALPARAM,
          "waveInGetDevCapsW(9999, NULL) -> MMSYSERR_INVALPARAM");
    CHECK(mixerGetDevCapsW(9999u, NULL, sizeof(MIXERCAPSW)) == MMSYSERR_INVALPARAM,
          "mixerGetDevCapsW(9999, NULL) -> MMSYSERR_INVALPARAM");
    CHECK(mixerGetDevCapsA(9999u, NULL, sizeof(MIXERCAPSA)) == MMSYSERR_INVALPARAM,
          "mixerGetDevCapsA(9999, NULL) -> MMSYSERR_INVALPARAM");

    /* ODBC */
    {
        HMODULE odbc = LoadLibraryA("odbc32.dll");
        CHECK(odbc != NULL, "load odbc32.dll");
        if (odbc) {
            typedef short (WINAPI *fn_alloc)(short, void *, void **);
            typedef short (WINAPI *fn_free)(short, void *);
            typedef short (WINAPI *fn_sete)(void *, int, void *, int);
            typedef short (WINAPI *fn_diag)(short, void *, short, WCHAR *, int *, WCHAR *, short, short *);
            fn_alloc pAlloc = (fn_alloc)GetProcAddress(odbc, "SQLAllocHandle");
            fn_free pFree   = (fn_free)GetProcAddress(odbc, "SQLFreeHandle");
            fn_sete pSetE   = (fn_sete)GetProcAddress(odbc, "SQLSetEnvAttr");
            fn_diag pDiag   = (fn_diag)GetProcAddress(odbc, "SQLGetDiagRecW");
            if (pAlloc && pFree && pSetE && pDiag) {
                void *h = NULL;
                CHECK(pAlloc(99, NULL, &h) == -2 /* SQL_INVALID_HANDLE */, "SQLAllocHandle(99) -> SQL_INVALID_HANDLE");
                void *henv = NULL, *hdbc = NULL;
                CHECK(pAlloc(1, NULL, &henv) == 0 && henv, "SQLAllocHandle(ENV)");
                CHECK(pSetE(henv, 200, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr(ODBC3)");
                CHECK(pAlloc(2, henv, &hdbc) == 0 && hdbc, "SQLAllocHandle(DBC)");
                CHECK(pSetE(henv, 999999, (void *)(uintptr_t)1, 0) == -1, "SQLSetEnvAttr(bad) with active DBC -> SQL_ERROR");
                WCHAR state[8] = { 0 }, msg[128] = { 0 };
                int native = 0; short mlen = 0;
                CHECK(pDiag(1, henv, 1, state, &native, msg, 128, &mlen) == 0 && wcscmp(state, L"HY010") == 0,
                      "SQLGetDiagRecW after bad attr with active DBC -> HY010");
                pFree(2, hdbc);
                pFree(1, henv);
            }
            FreeLibrary(odbc);
        }
    }

    /* WinSCard */
    {
        HMODULE sc = LoadLibraryA("winscard.dll");
        CHECK(sc != NULL, "load winscard.dll");
        if (sc) {
            typedef LONG (WINAPI *fn_est)(DWORD, const void *, const void *, ULONG_PTR *);
            typedef LONG (WINAPI *fn_val)(ULONG_PTR);
            typedef LONG (WINAPI *fn_rel)(ULONG_PTR);
            fn_est pEst = (fn_est)GetProcAddress(sc, "SCardEstablishContext");
            fn_val pVal = (fn_val)GetProcAddress(sc, "SCardIsValidContext");
            fn_rel pRel = (fn_rel)GetProcAddress(sc, "SCardReleaseContext");
            if (pEst && pVal && pRel) {
                ULONG_PTR ctx = 0;
                CHECK(pEst(0, (const void *)(uintptr_t)1, NULL, &ctx) == (LONG)0x80100011u,
                      "SCardEstablishContext non-NULL reserved1 -> SCARD_E_INVALID_VALUE");
                CHECK(pEst(0, NULL, (const void *)(uintptr_t)1, &ctx) == (LONG)0x80100011u,
                      "SCardEstablishContext non-NULL reserved2 -> SCARD_E_INVALID_VALUE");
                CHECK(pVal(0) == ERROR_INVALID_HANDLE, "SCardIsValidContext(0) -> ERROR_INVALID_HANDLE");
                CHECK(pRel(0) == ERROR_INVALID_HANDLE, "SCardReleaseContext(0) -> ERROR_INVALID_HANDLE");
                CHECK(pEst(0, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext valid");
                CHECK(pVal(ctx) == 0, "SCardIsValidContext(active) -> 0");
                CHECK(pRel(ctx) == 0, "SCardReleaseContext(active) -> 0");
                CHECK(pVal(ctx) == (LONG)0x80100003u, "SCardIsValidContext(released) -> SCARD_E_INVALID_HANDLE");
                CHECK(pRel(ctx) == (LONG)0x80100003u, "SCardReleaseContext(released) -> SCARD_E_INVALID_HANDLE");
            }
            FreeLibrary(sc);
        }
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, w854_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_d2d();
    test_gdi();
    test_user32();
    test_wic_d3d_mf_wts();
    test_winmm_odbc_scard();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        printf("WAVE_854 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_854 OK\n");
    return 0;
}
