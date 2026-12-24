/*
 * Wave 1167 regression tests — Wayland WSI / Input / Clipboard / User32 / GDI audit fixes:
 *  - P0 #1: PeekMessageW(PM_NOREMOVE) atomically removes internal messages (no jump to user wParam / double-exec)
 *  - P0 #2 / P1 #4: Open clipboard HGLOBAL survival across EnumClipboardFormats / SetClipboardData / concurrent queries
 *  - P0 #3: GDI bad-pointer probing before gdi_guard + GetCharWidthI/GetCharABCWidthsI n cap (zero GDI lock deadlock),
 *           SetDIBColorTable full n*4 probe, plus User32 DispatchMessage/SendMessageTimeout/GetMouseMovePointsEx probes
 *  - P1 #5: OleSetClipboard(CF_UNICODETEXT only) -> OleGetClipboard -> QueryGetData(CF_TEXT) + GetData(CF_TEXT)
 *  - P2 #9: Per-thread ToUnicodeEx dead-key state isolation
 *  - P2 #10: DeleteObject(brush) / DeleteDC(dc) clears PEB->GdiSharedHandleTable entry
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
        fails++; \
    } \
} while (0)

/* ---- 1. PeekMessageW(PM_NOREMOVE) race vs WM_APP with 0xDEADBEEF ---- */
static HWND peek_hwnd;

static DWORD WINAPI peek_poster_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 400; i++) {
        PostMessageW(peek_hwnd, WM_APP + 1, (WPARAM)0xDEADBEEFu, (LPARAM)i);
        if ((i & 7) == 0) SwitchToThread();
    }
    return 0;
}

static void test_peek_noremove_race(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1167PeekWnd";
    RegisterClassW(&wc);
    peek_hwnd = CreateWindowExW(0, L"Wave1167PeekWnd", L"p", WS_OVERLAPPED, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(peek_hwnd != NULL);
    if (!peek_hwnd) return;

    HANDLE t = CreateThread(NULL, 0, peek_poster_thread, NULL, 0, NULL);
    CHECK(t != NULL);

    int saw_app = 0;
    MSG m;
    for (;;) {
        if (PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE)) {
            if (m.message == WM_APP + 1) {
                CHECK(m.wParam == (WPARAM)0xDEADBEEFu);
            }
            if (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                if (m.message == WM_APP + 1) {
                    CHECK(m.wParam == (WPARAM)0xDEADBEEFu);
                    saw_app++;
                }
            }
        } else if (!t || WaitForSingleObject(t, 0) == WAIT_OBJECT_0) {
            break;
        } else {
            SwitchToThread();
        }
    }
    if (t) {
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CloseHandle(t);
    }
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_APP + 1) {
            CHECK(m.wParam == (WPARAM)0xDEADBEEFu);
            saw_app++;
        }
    }
    CHECK(saw_app == 400);
    DestroyWindow(peek_hwnd);
    UnregisterClassW(L"Wave1167PeekWnd", wc.hInstance);
}

/* ---- 2. OLE clipboard synthesized CF_TEXT from CF_UNICODETEXT-only IDataObject ---- */
typedef struct {
    IEnumFORMATETC iface;
    LONG ref;
    ULONG idx;
} SingleEnum;

static HRESULT STDMETHODCALLTYPE se_qi(IEnumFORMATETC *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumFORMATETC)) {
        *ppv = This;
        IEnumFORMATETC_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE se_addref(IEnumFORMATETC *This)
{
    SingleEnum *s = (SingleEnum *)This;
    return (ULONG)InterlockedIncrement(&s->ref);
}
static ULONG STDMETHODCALLTYPE se_release(IEnumFORMATETC *This)
{
    SingleEnum *s = (SingleEnum *)This;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (!r) free(s);
    return r;
}
static HRESULT STDMETHODCALLTYPE se_next(IEnumFORMATETC *This, ULONG celt, FORMATETC *rgelt, ULONG *fetched)
{
    SingleEnum *s = (SingleEnum *)This;
    if (!rgelt) return E_INVALIDARG;
    ULONG got = 0;
    if (celt > 0 && s->idx == 0) {
        FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        rgelt[0] = fe;
        s->idx = 1;
        got = 1;
    }
    if (fetched) *fetched = got;
    return got == celt ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE se_skip(IEnumFORMATETC *This, ULONG celt)
{
    SingleEnum *s = (SingleEnum *)This;
    s->idx += celt;
    return s->idx <= 1 ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE se_reset(IEnumFORMATETC *This)
{
    ((SingleEnum *)This)->idx = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE se_clone(IEnumFORMATETC *This, IEnumFORMATETC **pp)
{
    (void)This;
    if (pp) *pp = NULL;
    return E_NOTIMPL;
}
static IEnumFORMATETCVtbl se_vtbl = { se_qi, se_addref, se_release, se_next, se_skip, se_reset, se_clone };

typedef struct {
    IDataObject iface;
    LONG ref;
} UniOnlyObj;

static HRESULT STDMETHODCALLTYPE uo_qi(IDataObject *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = This;
        IDataObject_AddRef(This);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE uo_addref(IDataObject *This)
{
    return (ULONG)InterlockedIncrement(&((UniOnlyObj *)This)->ref);
}
static ULONG STDMETHODCALLTYPE uo_release(IDataObject *This)
{
    UniOnlyObj *o = (UniOnlyObj *)This;
    ULONG r = (ULONG)InterlockedDecrement(&o->ref);
    if (!r) free(o);
    return r;
}
static HRESULT STDMETHODCALLTYPE uo_getdata(IDataObject *This, FORMATETC *fe, STGMEDIUM *med)
{
    (void)This;
    if (!fe || !med) return E_INVALIDARG;
    memset(med, 0, sizeof *med);
    if (fe->cfFormat != CF_UNICODETEXT || fe->dwAspect != DVASPECT_CONTENT || fe->lindex != -1 || !(fe->tymed & TYMED_HGLOBAL))
        return DV_E_FORMATETC;
    static const WCHAR text[] = L"HelloSynth1167";
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, sizeof text);
    if (!g) return E_OUTOFMEMORY;
    void *p = GlobalLock(g);
    memcpy(p, text, sizeof text);
    GlobalUnlock(g);
    med->tymed = TYMED_HGLOBAL;
    med->hGlobal = g;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE uo_getdatahere(IDataObject *This, FORMATETC *fe, STGMEDIUM *med) { (void)This; (void)fe; (void)med; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE uo_querygetdata(IDataObject *This, FORMATETC *fe)
{
    (void)This;
    if (!fe) return E_INVALIDARG;
    if (fe->cfFormat == CF_UNICODETEXT && fe->dwAspect == DVASPECT_CONTENT && fe->lindex == -1 && (fe->tymed & TYMED_HGLOBAL))
        return S_OK;
    return DV_E_FORMATETC;
}
static HRESULT STDMETHODCALLTYPE uo_canonical(IDataObject *This, FORMATETC *in, FORMATETC *out) { (void)This; (void)in; (void)out; return DATA_S_SAMEFORMATETC; }
static HRESULT STDMETHODCALLTYPE uo_setdata(IDataObject *This, FORMATETC *fe, STGMEDIUM *med, BOOL rel) { (void)This; (void)fe; (void)med; (void)rel; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE uo_enumfmt(IDataObject *This, DWORD dir, IEnumFORMATETC **pp)
{
    (void)This;
    if (!pp) return E_POINTER;
    *pp = NULL;
    if (dir != DATADIR_GET) return E_NOTIMPL;
    SingleEnum *s = (SingleEnum *)calloc(1, sizeof *s);
    if (!s) return E_OUTOFMEMORY;
    s->iface.lpVtbl = &se_vtbl;
    s->ref = 1;
    *pp = &s->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE uo_dadvise(IDataObject *This, FORMATETC *fe, DWORD f, IAdviseSink *s, DWORD *c) { (void)This; (void)fe; (void)f; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE uo_dunadvise(IDataObject *This, DWORD c) { (void)This; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE uo_enumdadvise(IDataObject *This, IEnumSTATDATA **pp) { (void)This; (void)pp; return OLE_E_ADVISENOTSUPPORTED; }
static IDataObjectVtbl uo_vtbl = {
    uo_qi, uo_addref, uo_release, uo_getdata, uo_getdatahere, uo_querygetdata,
    uo_canonical, uo_setdata, uo_enumfmt, uo_dadvise, uo_dunadvise, uo_enumdadvise
};

static void test_ole_clipboard_synth(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr));
    if (FAILED(hr)) return;

    UniOnlyObj *src = (UniOnlyObj *)calloc(1, sizeof *src);
    CHECK(src != NULL);
    src->iface.lpVtbl = &uo_vtbl;
    src->ref = 1;

    hr = OleSetClipboard(&src->iface);
    CHECK(hr == S_OK);

    IDataObject *dst = NULL;
    hr = OleGetClipboard(&dst);
    CHECK(hr == S_OK && dst != NULL);
    if (dst) {
        FORMATETC fe_ansi = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        CHECK(IDataObject_QueryGetData(dst, &fe_ansi) == S_OK);

        STGMEDIUM med = { 0 };
        hr = IDataObject_GetData(dst, &fe_ansi, &med);
        CHECK(hr == S_OK);
        CHECK(med.tymed == TYMED_HGLOBAL && med.hGlobal != NULL);
        if (med.tymed == TYMED_HGLOBAL && med.hGlobal) {
            const char *s = (const char *)GlobalLock(med.hGlobal);
            CHECK(s != NULL && strcmp(s, "HelloSynth1167") == 0);
            GlobalUnlock(med.hGlobal);
        }
        ReleaseStgMedium(&med);

        /* Unavailable format still fails cleanly */
        FORMATETC fe_bad = { 0xCAFE, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM med2 = { 0 };
        CHECK(FAILED(IDataObject_GetData(dst, &fe_bad, &med2)));
        IDataObject_Release(dst);
    }

    CHECK(OleSetClipboard(NULL) == S_OK);
    IDataObject_Release(&src->iface);
    OleUninitialize();
}

/* ---- 3. Open clipboard HGLOBAL survival across Enum/Set and concurrent queries ---- */
static DWORD WINAPI clip_query_thread(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    for (int i = 0; i < 50; i++) {
        (void)IsClipboardFormatAvailable(CF_UNICODETEXT);
        (void)CountClipboardFormats();
        (void)GetClipboardSequenceNumber();
        if (i == 10) SetEvent(ev);
    }
    return 0;
}

static void test_open_clipboard_hglobal_survival(void)
{
    static const WCHAR msg[] = L"KeepMeAlive1167";
    HGLOBAL g1 = GlobalAlloc(GMEM_MOVEABLE, sizeof msg);
    CHECK(g1 != NULL);
    memcpy(GlobalLock(g1), msg, sizeof msg);
    GlobalUnlock(g1);

    CHECK(OpenClipboard(NULL));
    CHECK(EmptyClipboard());
    CHECK(SetClipboardData(CF_UNICODETEXT, g1) == g1);

    HANDLE hgot = GetClipboardData(CF_UNICODETEXT);
    CHECK(hgot == g1);
    const WCHAR *p1 = (const WCHAR *)GlobalLock(hgot);
    CHECK(p1 != NULL && wcscmp(p1, msg) == 0);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE qt = CreateThread(NULL, 0, clip_query_thread, ev, 0, NULL);
    CHECK(qt != NULL);
    WaitForSingleObject(ev, 5000);

    /* EnumClipboardFormats and adding a second format must not disturb hgot */
    UINT f = EnumClipboardFormats(0);
    CHECK(f != 0);
    UINT custom = RegisterClipboardFormatW(L"Wave1167CustomFmt");
    HGLOBAL g2 = GlobalAlloc(GMEM_MOVEABLE, 8);
    memcpy(GlobalLock(g2), "abc1234", 8);
    GlobalUnlock(g2);
    CHECK(SetClipboardData(custom, g2) == g2);

    CHECK(GetClipboardData(CF_UNICODETEXT) == hgot);
    CHECK(wcscmp(p1, msg) == 0);
    GlobalUnlock(hgot);

    if (qt) {
        CHECK(WaitForSingleObject(qt, 5000) == WAIT_OBJECT_0);
        CloseHandle(qt);
    }
    CloseHandle(ev);
    CHECK(CloseClipboard());
}

/* ---- 4. GDI bad-pointer probing + unbounded n cap + zero GDI lock deadlock ---- */
static DWORD WINAPI gdi_liveness_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 64; i++) {
        HBRUSH br = CreateSolidBrush(RGB(i, 255 - i, i * 2));
        if (!br) return 1;
        if (!DeleteObject(br)) return 2;
    }
    return 0;
}

static jmp_buf av_jb;
static volatile LONG av_armed;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || InterlockedExchange(&av_armed, 0) != (LONG)GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(av_jb, 1);
}
static void test_gdi_bad_ptrs_no_deadlock(void)
{
    /* Reserve 2 pages: first RW, second PAGE_NOACCESS (for partial-tail probe checks like SetDIBColorTable n*4) */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
    void *bad = pages + 4096;

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL);
    HBITMAP hbmp = CreateCompatibleBitmap(hdc, 8, 8);
    CHECK(hbmp != NULL);
    HGDIOBJ oldbmp = SelectObject(hdc, hbmp);

    /* Unbounded n cap + bad pointer probes in GetCharWidthI / GetCharABCWidthsI */
    int widths[4] = { 0 };
    ABC abcs[4];
    WORD gidx[4] = { 1, 2, 3, 4 };
    SetLastError(0);
    CHECK(!GetCharWidthI(hdc, 0, 0xFFFFFFFFu, NULL, (LPINT)bad));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetCharABCWidthsI(hdc, 0, 0xFFFFFFFFu, NULL, (LPABC)bad));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    CHECK(!GetCharWidthI(hdc, 0, 4, (LPWORD)bad, widths));
    CHECK(!GetCharWidthI(hdc, 0, 4, gidx, (LPINT)bad));
    CHECK(!GetCharABCWidthsI(hdc, 0, 4, (LPWORD)bad, abcs));
    CHECK(!GetCharABCWidthsI(hdc, 0, 4, gidx, (LPABC)bad));
    CHECK(!GetCharWidth32W(hdc, 'A', 'D', (LPINT)bad));
    CHECK(!GetCharABCWidthsW(hdc, 'A', 'D', (LPABC)bad));
    CHECK(GetGlyphIndicesW(hdc, L"AB", 2, (LPWORD)bad, 0) == GDI_ERROR);
    CHECK(GetGlyphIndicesW(hdc, (LPCWSTR)bad, 2, gidx, 0) == GDI_ERROR);

    MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
    GLYPHMETRICS gm = { 0 };
    CHECK(GetGlyphOutlineW(hdc, 'A', GGO_METRICS, (LPGLYPHMETRICS)bad, 0, NULL, &mat) == GDI_ERROR);
    CHECK(GetGlyphOutlineW(hdc, 'A', GGO_METRICS, &gm, 0, NULL, (const MAT2 *)bad) == GDI_ERROR);
    /* Windows 10.0.26100: without ETO_OPAQUE or ETO_CLIPPED the rectangle is not looked at (tests-on-windows.tsv,
     * wave_1167 line 379: this very call succeeds on x64 and x86; sweep144 misc.ExtTextOutW.rect.none.noaccess) */
    CHECK(ExtTextOutW(hdc, 0, 0, 0, (const RECT *)bad, L"hi", 2, NULL) == TRUE);
    /* Windows 10.0.26100: an access violation in the caller (sweep112_win26100_x64.tsv and _x86.tsv,
     * q1440.gdiptr.ExtTextOutW.string.noaccess: EXC:C0000005) */
    void *veh = AddVectoredExceptionHandler(1, av_veh);
    volatile int av = 0;
    if (!setjmp(av_jb)) { av_armed = (LONG)GetCurrentThreadId(); ExtTextOutW(hdc, 0, 0, 0, NULL, (LPCWSTR)bad, 2, NULL); }
    else av = 1;
    av_armed = 0;
    RemoveVectoredExceptionHandler(veh);
    CHECK(av);
    CHECK(!ExtTextOutW(hdc, 0, 0, 0, NULL, L"hi", 2, (const INT *)bad));

    /* gdi.cpp bad pointers */
    CHECK(CreatePenIndirect((const LOGPEN *)bad) == NULL);
    CHECK(CreateBrushIndirect((const LOGBRUSH *)bad) == NULL);
    CHECK(ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 1, (const LOGBRUSH *)bad, 0, NULL) == NULL);

    struct { WORD ver, num; PALETTEENTRY e[4]; } lp = { 0x0300, 4, { {1,2,3,PC_RESERVED}, {4,5,6,PC_RESERVED}, {7,8,9,0}, {10,11,12,0} } };
    HPALETTE hpal = CreatePalette((const LOGPALETTE *)&lp);
    CHECK(hpal != NULL);
    if (hpal) {
        CHECK(GetPaletteEntries(hpal, 0, 4, (LPPALETTEENTRY)bad) == 0);
        CHECK(SetPaletteEntries(hpal, 0, 4, (const PALETTEENTRY *)bad) == 0);
        CHECK(!AnimatePalette(hpal, 0, 4, (const PALETTEENTRY *)bad));
        DeleteObject(hpal);
    }

    CHECK(GetBitmapBits(hbmp, 16, bad) == 0);
    /* Windows 10.0.26100: the bytes count as set, the last error stays (sweep112_win26100_x64.tsv and _x86.tsv,
     * q1440.gdiptr.SetBitmapBits.bits.noaccess: 512 of 512) */
    SetLastError(0xdead);
    CHECK(SetBitmapBits(hbmp, 16, bad) == 16 && GetLastError() == 0xdead);

    struct { BITMAPINFOHEADER h; RGBQUAD colors[4]; } bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.h.biSize = sizeof(BITMAPINFOHEADER);
    bmi.h.biWidth = 4;
    bmi.h.biHeight = 4;
    bmi.h.biPlanes = 1;
    bmi.h.biBitCount = 8;
    bmi.h.biCompression = BI_RGB;
    bmi.h.biClrUsed = 4;
    CHECK(CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, (void **)bad, NULL, 0) == NULL);
    /* Windows 10.0.26100: the lines count as set, the last error stays (sweep112_win26100_x64.tsv and _x86.tsv,
     * q1440.gdiptr.SetDIBits.bits.noaccess: 64 of 64 lines, last error kept) */
    SetLastError(0xdead);
    CHECK(SetDIBits(hdc, hbmp, 0, 4, bad, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS) == 4 && GetLastError() == 0xdead);

    /* SetDIBColorTable n*4 probe: only 4 bytes readable before PAGE_NOACCESS, n=4 must fail cleanly */
    void *dib_bits = NULL;
    HBITMAP hdib = CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    CHECK(hdib != NULL);
    if (hdib) {
        HGDIOBJ prev = SelectObject(hdc, hdib);
        RGBQUAD *partial4 = (RGBQUAD *)(pages + 4096 - 4);
        CHECK(SetDIBColorTable(hdc, 0, 4, partial4) == 0);
        CHECK(GetDIBColorTable(hdc, 0, 4, (RGBQUAD *)bad) == 0);
        SelectObject(hdc, prev);
        DeleteObject(hdib);
    }

    /* gdi_dc.cpp bad pointers */
    CHECK(!LPtoDP(hdc, (LPPOINT)bad, 4));
    CHECK(!DPtoLP(hdc, (LPPOINT)bad, 4));
    CHECK(!GetMiterLimit(hdc, (PFLOAT)bad));
    CHECK(!SetMiterLimit(hdc, 2.0f, (PFLOAT)bad));
    CHECK(!GetBrushOrgEx(hdc, (LPPOINT)bad));
    CHECK(!SetBrushOrgEx(hdc, 1, 2, (LPPOINT)bad));
    CHECK(!GetCurrentPositionEx(hdc, (LPPOINT)bad));
    CHECK(!GetDCOrgEx(hdc, (LPPOINT)bad));
    CHECK(!GetWorldTransform(hdc, (LPXFORM)bad));
    SetGraphicsMode(hdc, GM_ADVANCED);
    CHECK(!SetWorldTransform(hdc, (const XFORM *)bad));
    CHECK(!ModifyWorldTransform(hdc, (const XFORM *)bad, MWT_LEFTMULTIPLY));

    /* gdi_misc.cpp bad pointers */
    CHECK(SetBoundsRect(hdc, (const RECT *)bad, DCB_ACCUMULATE) == 0);
    CHECK(GetBoundsRect(hdc, (LPRECT)bad, 0) == 0);
    CHECK(!GetColorAdjustment(hdc, (LPCOLORADJUSTMENT)bad));
    CHECK(!SetColorAdjustment(hdc, (const COLORADJUSTMENT *)bad));
    /* Win11 26100 (run16 p4_sweep167:490-491): unreadable ramp on non-NULL DC raises C0000005 */
    {
        void *gveh = AddVectoredExceptionHandler(1, av_veh);
        volatile int av_get = 0, av_set = 0;
        if (!setjmp(av_jb)) { av_armed = (LONG)GetCurrentThreadId(); GetDeviceGammaRamp(hdc, bad); }
        else av_get = 1;
        av_armed = 0;
        if (!setjmp(av_jb)) { av_armed = (LONG)GetCurrentThreadId(); SetDeviceGammaRamp(hdc, bad); }
        else av_set = 1;
        av_armed = 0;
        RemoveVectoredExceptionHandler(gveh);
        CHECK(av_get);
        CHECK(av_set);
    }
    CHECK(!GetICMProfileW(hdc, (LPDWORD)bad, NULL));
    CHECK(!GetICMProfileA(hdc, (LPDWORD)bad, NULL));

    /* gdi_region.cpp bad pointers */
    HRGN hrgn = CreateRectRgn(0, 0, 10, 10);
    CHECK(hrgn != NULL);
    if (hrgn) {
        CHECK(GetRgnBox(hrgn, (LPRECT)bad) == 0);
        CHECK(!RectInRegion(hrgn, (const RECT *)bad));
        CHECK(GetRegionData(hrgn, 4096, (LPRGNDATA)bad) == 0);
        DeleteObject(hrgn);
    }
    CHECK(GetClipBox(hdc, (LPRECT)bad) == 0);
    CHECK(!RectVisible(hdc, (const RECT *)bad));

    /* gdi_draw.cpp bad pointers */
    CHECK(!MoveToEx(hdc, 1, 2, (LPPOINT)bad));
    CHECK(BeginPath(hdc));
    CHECK(MoveToEx(hdc, 0, 0, NULL));
    CHECK(LineTo(hdc, 5, 5));
    CHECK(EndPath(hdc));
    CHECK(GetPath(hdc, (LPPOINT)bad, (LPBYTE)bad, 4) == -1);

    /* User32 bad pointers (DispatchMessage, SendMessageTimeout, GetMouseMovePointsEx) */
    CHECK(DispatchMessageW((const MSG *)bad) == 0);
    CHECK(DispatchMessageA((const MSG *)bad) == 0);
    CHECK(!SendMessageTimeoutW(GetDesktopWindow(), WM_NULL, 0, 0, SMTO_NORMAL, 50, (PDWORD_PTR)bad));
    MOUSEMOVEPOINT mmp = { 0 };
    CHECK(GetMouseMovePointsEx(sizeof(MOUSEMOVEPOINT), (LPMOUSEMOVEPOINT)bad, &mmp, 1, GMMP_USE_DISPLAY_POINTS) == -1);
    CHECK(GetMouseMovePointsEx(sizeof(MOUSEMOVEPOINT), &mmp, (LPMOUSEMOVEPOINT)bad, 1, GMMP_USE_DISPLAY_POINTS) == -1);

    SelectObject(hdc, oldbmp);
    DeleteObject(hbmp);
    DeleteDC(hdc);
    VirtualFree(pages, 0, MEM_RELEASE);

    /* Concurrent worker thread must acquire gdi_lock freely -> proves zero GDI lock leak/deadlock */
    HANDLE t = CreateThread(NULL, 0, gdi_liveness_thread, NULL, 0, NULL);
    CHECK(t != NULL);
    if (t) {
        DWORD wr = WaitForSingleObject(t, 5000);
        CHECK(wr == WAIT_OBJECT_0);
        DWORD ec = 99;
        GetExitCodeThread(t, &ec);
        CHECK(ec == 0);
        CloseHandle(t);
    }
}

/* ---- 5. DeleteObject / DeleteDC clears PEB->GdiSharedHandleTable ---- */
typedef struct {
    UINT64 Object;
    USHORT ProcessId;
    USHORT LockCount;
    USHORT Unique;
    UCHAR  Type;
    UCHAR  Flags;
    UINT64 UserPointer;
} GDI_ENTRY_1167;

static GDI_ENTRY_1167 *get_gdi_table(void)
{
    BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
    return *(GDI_ENTRY_1167 **)(peb + 0x0F8);
#else
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
    return *(GDI_ENTRY_1167 **)(peb + 0x094);
#endif
}

static void test_gdi_shared_table_cleared(void)
{
    GDI_ENTRY_1167 *tbl = get_gdi_table();
    CHECK(tbl != NULL);
    if (!tbl) return;

    HBRUSH br = CreateSolidBrush(RGB(11, 22, 33));
    CHECK(br != NULL);
    if (br) {
        UINT32 h = (UINT32)(uintptr_t)br;
        GDI_ENTRY_1167 *e = &tbl[h & 0xFFFFu];
        CHECK(e->Object != 0 && e->Unique == (USHORT)(h >> 16));
        CHECK(DeleteObject(br));
        CHECK(e->Object == 0 && e->Unique == 0 && e->ProcessId == 0 && e->Type == 0);
    }

    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL);
    if (dc) {
        UINT32 h = (UINT32)(uintptr_t)dc;
        GDI_ENTRY_1167 *e = &tbl[h & 0xFFFFu];
        CHECK(e->Object != 0 && e->Unique == (USHORT)(h >> 16));
        CHECK(DeleteDC(dc));
        CHECK(e->Object == 0 && e->Unique == 0 && e->ProcessId == 0 && e->Type == 0);
    }
}

/* ---- 6. Per-thread ToUnicodeEx dead-key isolation ---- */
typedef struct {
    HKL de;
    HANDLE ev_primed;
    HANDLE ev_checked;
    int b_ret;
    WCHAR b_ch;
} DeadKeyCtx;

static DWORD WINAPI deadkey_thread_b(void *arg)
{
    DeadKeyCtx *c = (DeadKeyCtx *)arg;
    BYTE st[256] = { 0 };
    WCHAR buf[8] = { 0 };
    WaitForSingleObject(c->ev_primed, 5000);
    /* Thread A has '^' dead key pending; Thread B pressing 'A' must get plain 'a', NOT 'â' */
    c->b_ret = ToUnicodeEx('A', 0x1E, st, buf, 8, 0, c->de);
    c->b_ch = buf[0];
    SetEvent(c->ev_checked);
    return 0;
}

static void test_tounicodeex_tls_deadkey(void)
{
    HKL de = LoadKeyboardLayoutW(L"00000407", 0);
    CHECK(de != NULL);
    if (!de) return;

    DeadKeyCtx ctx = { 0 };
    ctx.de = de;
    ctx.ev_primed = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_checked = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE tb = CreateThread(NULL, 0, deadkey_thread_b, &ctx, 0, NULL);
    CHECK(tb != NULL);

    BYTE st[256] = { 0 };
    WCHAR buf[8] = { 0 };
    /* Prime dead key '^' on main thread */
    int r1 = ToUnicodeEx(VK_OEM_5, 0x29, st, buf, 8, 0, de);
    CHECK(r1 == -1 && buf[0] == L'^');

    SetEvent(ctx.ev_primed);
    CHECK(WaitForSingleObject(ctx.ev_checked, 5000) == WAIT_OBJECT_0);
    CHECK(ctx.b_ret == 1 && ctx.b_ch == L'a');

    /* Main thread's dead key must still compose with 'A' -> 'â' (0x00E2) */
    memset(buf, 0, sizeof buf);
    int r2 = ToUnicodeEx('A', 0x1E, st, buf, 8, 0, de);
    CHECK(r2 == 1 && buf[0] == 0x00E2 && buf[1] == 0);

    if (tb) {
        CHECK(WaitForSingleObject(tb, 5000) == WAIT_OBJECT_0);
        CloseHandle(tb);
    }
    CloseHandle(ctx.ev_primed);
    CloseHandle(ctx.ev_checked);
}

int main(void)
{
    test_peek_noremove_race();
    test_ole_clipboard_synth();
    test_open_clipboard_hglobal_survival();
    test_gdi_bad_ptrs_no_deadlock();
    test_gdi_shared_table_cleared();
    test_tounicodeex_tls_deadkey();

    if (fails) {
        fprintf(stderr, "WAVE_1167 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1167 OK\n");
    return 0;
}
