/*
 * Pass-1 Wave F26 Win11 26100 Parity Regression Test (#99, #100):
 *   - #99 (comdlg): IFileSaveDialog::GetProperties / SetCollectedProperties /
 *                   SetProperties / ApplyProperties lifecycle & error invariants
 *   - #100a (richedit): ITextServices::TxGetText trailing EOP '\r' on
 *                       TXTBIT_MULTILINE vs omission on single-line + IDropTarget::Drop
 *   - #100b (richedit_rtf): EM_STREAMIN(SF_RTF) parser parity (all Win11 26100
 *                           mut_rtf edge cases + full RTF round-trip contract)
 */

#define COBJMACROS
#define CINTERFACE
#define INITGUID

#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <shobjidl.h>
#include <propsys.h>
#include <richedit.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_M_X64) || defined(__x86_64__)
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static const GUID kIID_IUnknown_   = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDataObject = { 0x0000010e, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static uint64_t hash_wstr_lower(const WCHAR *s)
{
    uint64_t h = 0xCBF29CE484222325ULL;
    if (!s) return h;
    for (size_t i = 0; s[i]; i++) {
        WCHAR c = s[i];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + (L'a' - L'A'));
        h ^= (uint64_t)(c & 0xFFu);
        h *= 0x100000001B3ULL;
        h ^= (uint64_t)((c >> 8) & 0xFFu);
        h *= 0x100000001B3ULL;
    }
    return h;
}

static uint64_t hash_bytes(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

/* ============================================================================
 * #99: IFileSaveDialog property collection & lifecycle
 * ============================================================================ */

typedef struct F26FdEvents {
    IFileDialogEvents iface;
    LONG refs;
    int check_props_during_ok;
    HRESULT props_hr_during_ok;
    int props_nonnull_during_ok;
} F26FdEvents;

static HRESULT WINAPI f26_ev_qi(IFileDialogEvents *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IUnknown_) || IsEqualIID(iid, &IID_IFileDialogEvents)) {
        IFileDialogEvents_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI f26_ev_ar(IFileDialogEvents *self) { return (ULONG)InterlockedIncrement(&((F26FdEvents *)self)->refs); }
static ULONG WINAPI f26_ev_rl(IFileDialogEvents *self) { return (ULONG)InterlockedDecrement(&((F26FdEvents *)self)->refs); }
static HRESULT WINAPI f26_ev_ok(IFileDialogEvents *self, IFileDialog *pfd)
{
    F26FdEvents *ev = (F26FdEvents *)self;
    if (ev->check_props_during_ok) {
        IFileSaveDialog *fsd = NULL;
        if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IFileSaveDialog, (void **)&fsd)) && fsd) {
            IPropertyStore *ps = NULL;
            ev->props_hr_during_ok = IFileSaveDialog_GetProperties(fsd, &ps);
            ev->props_nonnull_during_ok = (ps != NULL);
            if (ps) IPropertyStore_Release(ps);
            IFileSaveDialog_Release(fsd);
        }
    }
    return S_OK;
}
static HRESULT WINAPI f26_ev_fcing(IFileDialogEvents *s, IFileDialog *d, IShellItem *i) { (void)s;(void)d;(void)i; return S_OK; }
static HRESULT WINAPI f26_ev_fc(IFileDialogEvents *self, IFileDialog *pfd)
{
    (void)self;
    IOleWindow *ow = NULL;
    HWND hw = NULL;
    if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow)) && ow) {
        if (SUCCEEDED(IOleWindow_GetWindow(ow, &hw)) && hw) {
            IFileDialog_SetFileName(pfd, L"f26_saved.txt");
            PostMessageW(hw, WM_COMMAND, IDOK, 0);
        }
        IOleWindow_Release(ow);
    }
    return S_OK;
}
static HRESULT WINAPI f26_ev_sel(IFileDialogEvents *s, IFileDialog *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI f26_ev_sh(IFileDialogEvents *s, IFileDialog *d, IShellItem *i, FDE_SHAREVIOLATION_RESPONSE *r) { (void)s;(void)d;(void)i;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI f26_ev_ty(IFileDialogEvents *s, IFileDialog *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI f26_ev_ov(IFileDialogEvents *s, IFileDialog *d, IShellItem *i, FDE_OVERWRITE_RESPONSE *r) { (void)s;(void)d;(void)i;(void)r; return E_NOTIMPL; }

static IFileDialogEventsVtbl g_f26_ev_vtbl = {
    f26_ev_qi, f26_ev_ar, f26_ev_rl,
    f26_ev_ok, f26_ev_fcing, f26_ev_fc, f26_ev_sel, f26_ev_sh, f26_ev_ty, f26_ev_ov
};

static void test_bug99_fsd_properties(void)
{
    IFileSaveDialog *fsd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IFileSaveDialog, (void **)&fsd);
    CHECK(hr == S_OK && fsd != NULL, "CoCreate FileSaveDialog hr=0x%lx", (unsigned long)hr);
    if (!fsd) return;

    IPropertyStore *sentinel = (IPropertyStore *)(ULONG_PTR)0xdeadbeef;
    IPropertyStore *ps = sentinel;

    /* 1. Initial GetProperties -> E_UNEXPECTED, *ppStore untouched */
    CHECK(IFileSaveDialog_GetProperties(fsd, NULL) == E_UNEXPECTED, "init GetProperties(NULL)");
    CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == sentinel, "init GetProperties");

    /* 2. SetCollectedProperties(NULL, FALSE) succeeds without enabling collection */
    CHECK(IFileSaveDialog_SetCollectedProperties(fsd, NULL, FALSE) == S_OK, "SetCollectedProperties(NULL, FALSE)");
    ps = sentinel;
    CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == sentinel,
          "GetProperties after SetCollectedProperties(NULL, FALSE)");

    /* 3. SetProperties(psin) before Show() -> S_OK, GetProperties still E_UNEXPECTED */
    HMODULE hps = LoadLibraryA("propsys.dll");
    typedef HRESULT (WINAPI *pscmps_t)(REFIID, void **);
    pscmps_t pCreateMem = hps ? (pscmps_t)(void *)GetProcAddress(hps, "PSCreateMemoryPropertyStore") : NULL;
    IPropertyStore *psin = NULL;
    CHECK(pCreateMem && pCreateMem(&IID_IPropertyStore, (void **)&psin) == S_OK && psin != NULL,
          "PSCreateMemoryPropertyStore");
    PROPERTYKEY pk_title = { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB,0x91,0x08,0x00,0x2B,0x27,0xB3,0xD9 } }, 2 };
    if (psin) {
        PROPVARIANT v;
        PropVariantInit(&v);
        v.vt = VT_LPWSTR;
        v.pwszVal = (LPWSTR)L"F26Title";
        CHECK(IPropertyStore_SetValue(psin, &pk_title, &v) == S_OK, "SetValue PKEY_Title");
        CHECK(IFileSaveDialog_SetProperties(fsd, psin) == S_OK, "SetProperties");
        ps = sentinel;
        CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == sentinel,
              "GetProperties after SetProperties before Show");
    }

    /* 4. SetCollectedProperties(NULL, TRUE) before Show() -> still E_UNEXPECTED until Show() */
    CHECK(IFileSaveDialog_SetCollectedProperties(fsd, NULL, TRUE) == S_OK, "SetCollectedProperties(NULL, TRUE)");
    ps = sentinel;
    CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == sentinel,
          "GetProperties before Show even when collected=TRUE");

    /* 5. End-to-end headless Show() lifecycle: GetProperties succeeds during OnFileOk AND after Show() */
    F26FdEvents ev = { { &g_f26_ev_vtbl }, 1, 1, E_FAIL, 0 };
    DWORD cookie = 0;
    CHECK(IFileSaveDialog_Advise(fsd, &ev.iface, &cookie) == S_OK, "Advise");
    hr = IFileSaveDialog_Show(fsd, NULL);
    CHECK(hr == S_OK, "headless Save Show hr=0x%lx", (unsigned long)hr);
    CHECK(ev.props_hr_during_ok == S_OK && ev.props_nonnull_during_ok == 1,
          "GetProperties during OnFileOk hr=0x%lx nonnull=%d",
          (unsigned long)ev.props_hr_during_ok, ev.props_nonnull_during_ok);

    ps = NULL;
    CHECK(IFileSaveDialog_GetProperties(fsd, NULL) == E_POINTER, "GetProperties(NULL) after Show -> E_POINTER");
    hr = IFileSaveDialog_GetProperties(fsd, &ps);
    CHECK(hr == S_OK && ps != NULL && (!psin || ps == psin),
          "GetProperties after Show hr=0x%lx ps=%p", (unsigned long)hr, (void *)ps);
    if (ps) {
        PROPVARIANT got;
        PropVariantInit(&got);
        CHECK(IPropertyStore_GetValue(ps, &pk_title, &got) == S_OK && got.vt == VT_LPWSTR &&
              got.pwszVal && wcscmp(got.pwszVal, L"F26Title") == 0,
              "GetProperties value round-trip vt=%u", (unsigned)got.vt);
        PropVariantClear(&got);
        IPropertyStore_Release(ps);
    }

    /* 6. Clearing SetProperties(NULL) still yields a lazily created memory store when collected & shown */
    CHECK(IFileSaveDialog_SetProperties(fsd, NULL) == S_OK, "SetProperties(NULL)");
    ps = NULL;
    CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == S_OK && ps != NULL,
          "GetProperties lazy store after SetProperties(NULL)");
    if (ps) IPropertyStore_Release(ps);

    /* 7. Turning collection off with SetCollectedProperties(NULL, FALSE) makes GetProperties return E_UNEXPECTED again */
    CHECK(IFileSaveDialog_SetCollectedProperties(fsd, NULL, FALSE) == S_OK, "disable collection");
    ps = sentinel;
    CHECK(IFileSaveDialog_GetProperties(fsd, &ps) == E_UNEXPECTED && ps == sentinel,
          "GetProperties after disabling collection -> E_UNEXPECTED");

    /* 8. ApplyProperties end-to-end onto a real temp file */
    if (psin) {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"f26", 0, tfile);
        IShellItem *si = NULL;
        if (SUCCEEDED(SHCreateItemFromParsingName(tfile, NULL, &IID_IShellItem, (void **)&si)) && si) {
            CHECK(IFileSaveDialog_ApplyProperties(fsd, si, psin, NULL, NULL) == S_OK, "ApplyProperties");
            IShellItem2 *si2 = NULL;
            if (SUCCEEDED(IShellItem_QueryInterface(si, &IID_IShellItem2, (void **)&si2)) && si2) {
                IPropertyStore *ips = NULL;
                if (SUCCEEDED(IShellItem2_GetPropertyStore(si2, GPS_DEFAULT, &IID_IPropertyStore, (void **)&ips)) && ips) {
                    PROPVARIANT got;
                    PropVariantInit(&got);
                    CHECK(IPropertyStore_GetValue(ips, &pk_title, &got) == S_OK && got.vt == VT_LPWSTR &&
                          got.pwszVal && wcscmp(got.pwszVal, L"F26Title") == 0,
                          "ApplyProperties persisted PKEY_Title");
                    PropVariantClear(&got);
                    IPropertyStore_Release(ips);
                }
                IShellItem2_Release(si2);
            }
            IShellItem_Release(si);
        }
        DeleteFileW(tfile);
        IPropertyStore_Release(psin);
    }

    IFileSaveDialog_Unadvise(fsd, cookie);
    IFileSaveDialog_Release(fsd);
    if (hps) FreeLibrary(hps);
}

/* ============================================================================
 * #100a: RichEdit ITextServices::TxGetText & IDropTarget::Drop
 * ============================================================================ */

typedef struct F26ReHost F26ReHost;
typedef struct F26ReHostVtbl {
    HRESULT (WINAPI *QI)(F26ReHost *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F26ReHost *);
    ULONG   (WINAPI *Release)(F26ReHost *);
    HDC     (RE_TC *TxGetDC)(F26ReHost *);
    INT     (RE_TC *TxReleaseDC)(F26ReHost *, HDC);
    BOOL    (RE_TC *TxShowScrollBar)(F26ReHost *, INT, BOOL);
    BOOL    (RE_TC *TxEnableScrollBar)(F26ReHost *, INT, INT);
    BOOL    (RE_TC *TxSetScrollRange)(F26ReHost *, INT, LONG, INT, BOOL);
    BOOL    (RE_TC *TxSetScrollPos)(F26ReHost *, INT, INT, BOOL);
    void    (RE_TC *TxInvalidateRect)(F26ReHost *, const RECT *, BOOL);
    void    (RE_TC *TxViewChange)(F26ReHost *, BOOL);
    BOOL    (RE_TC *TxCreateCaret)(F26ReHost *, HBITMAP, INT, INT);
    BOOL    (RE_TC *TxShowCaret)(F26ReHost *, BOOL);
    BOOL    (RE_TC *TxSetCaretPos)(F26ReHost *, INT, INT);
    BOOL    (RE_TC *TxSetTimer)(F26ReHost *, UINT, UINT);
    void    (RE_TC *TxKillTimer)(F26ReHost *, UINT);
    void    (RE_TC *TxScrollWindowEx)(F26ReHost *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void    (RE_TC *TxSetCapture)(F26ReHost *, BOOL);
    void    (RE_TC *TxSetFocus)(F26ReHost *);
    void    (RE_TC *TxSetCursor)(F26ReHost *, HCURSOR, BOOL);
    BOOL    (RE_TC *TxScreenToClient)(F26ReHost *, POINT *);
    BOOL    (RE_TC *TxClientToScreen)(F26ReHost *, POINT *);
    HRESULT (RE_TC *TxActivate)(F26ReHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(F26ReHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(F26ReHost *, RECT *);
    HRESULT (RE_TC *TxGetViewInset)(F26ReHost *, RECT *);
    HRESULT (RE_TC *TxGetCharFormat)(F26ReHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(F26ReHost *, const void **);
    COLORREF (RE_TC *TxGetSysColor)(F26ReHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(F26ReHost *, int *);
    HRESULT (RE_TC *TxGetMaxLength)(F26ReHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(F26ReHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(F26ReHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(F26ReHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(F26ReHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(F26ReHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(F26ReHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(F26ReHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(F26ReHost *, DWORD, void *);
    HANDLE  (RE_TC *TxImmGetContext)(F26ReHost *);
    void    (RE_TC *TxImmReleaseContext)(F26ReHost *, HANDLE);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(F26ReHost *, LONG *);
} F26ReHostVtbl;

struct F26ReHost {
    const F26ReHostVtbl *lpVtbl;
    LONG refs;
    DWORD props;
    RECT rc;
};

static HRESULT WINAPI rh_qi(F26ReHost *s, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IUnknown_)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG   WINAPI rh_ar(F26ReHost *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI rh_rl(F26ReHost *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HDC     RE_TC rh_gdc(F26ReHost *s) { (void)s; return NULL; }
static INT     RE_TC rh_rdc(F26ReHost *s, HDC d) { (void)s;(void)d; return 1; }
static BOOL    RE_TC rh_ssb(F26ReHost *s, INT b, BOOL f) { (void)s;(void)b;(void)f; return TRUE; }
static BOOL    RE_TC rh_esb(F26ReHost *s, INT a, INT b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL    RE_TC rh_ssr(F26ReHost *s, INT a, LONG b, INT c, BOOL d) { (void)s;(void)a;(void)b;(void)c;(void)d; return TRUE; }
static BOOL    RE_TC rh_ssp(F26ReHost *s, INT a, INT b, BOOL c) { (void)s;(void)a;(void)b;(void)c; return TRUE; }
static void    RE_TC rh_inv(F26ReHost *s, const RECT *r, BOOL f) { (void)s;(void)r;(void)f; }
static void    RE_TC rh_vc(F26ReHost *s, BOOL u) { (void)s;(void)u; }
static BOOL    RE_TC rh_cc(F26ReHost *s, HBITMAP b, INT w, INT h) { (void)s;(void)b;(void)w;(void)h; return TRUE; }
static BOOL    RE_TC rh_sc(F26ReHost *s, BOOL v) { (void)s;(void)v; return TRUE; }
static BOOL    RE_TC rh_scp(F26ReHost *s, INT x, INT y) { (void)s;(void)x;(void)y; return TRUE; }
static BOOL    RE_TC rh_st(F26ReHost *s, UINT i, UINT t) { (void)s;(void)i;(void)t; return TRUE; }
static void    RE_TC rh_kt(F26ReHost *s, UINT i) { (void)s;(void)i; }
static void    RE_TC rh_sw(F26ReHost *s, INT a, INT b, const RECT *c, const RECT *d, HRGN e, RECT *f, UINT g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; }
static void    RE_TC rh_cap(F26ReHost *s, BOOL c) { (void)s;(void)c; }
static void    RE_TC rh_foc(F26ReHost *s) { (void)s; }
static void    RE_TC rh_cur(F26ReHost *s, HCURSOR c, BOOL t) { (void)s;(void)c;(void)t; }
static BOOL    RE_TC rh_s2c(F26ReHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static BOOL    RE_TC rh_c2s(F26ReHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static HRESULT RE_TC rh_act(F26ReHost *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT RE_TC rh_deact(F26ReHost *s, LONG n) { (void)s;(void)n; return S_OK; }
static HRESULT RE_TC rh_gcr(F26ReHost *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC rh_gvi(F26ReHost *s, RECT *r) { (void)s; memset(r, 0, sizeof(*r)); return S_OK; }
static HRESULT RE_TC rh_gcf(F26ReHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC rh_gpf(F26ReHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC rh_gsc(F26ReHost *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT RE_TC rh_gbs(F26ReHost *s, int *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC rh_gml(F26ReHost *s, DWORD *p) { (void)s; *p = 65536; return S_OK; }
static HRESULT RE_TC rh_gsb(F26ReHost *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC rh_gpwd(F26ReHost *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT RE_TC rh_gacc(F26ReHost *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT RE_TC rh_gext(F26ReHost *s, SIZEL *p) { (void)s; p->cx = 3000; p->cy = 1000; return S_OK; }
static HRESULT RE_TC rh_ocf(F26ReHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC rh_opf(F26ReHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC rh_gpb(F26ReHost *s, DWORD m, DWORD *b) { *b = m & s->props; return S_OK; }
static HRESULT RE_TC rh_ntf(F26ReHost *s, DWORD n, void *p) { (void)s;(void)n;(void)p; return S_OK; }
static HANDLE  RE_TC rh_igc(F26ReHost *s) { (void)s; return NULL; }
static void    RE_TC rh_irc(F26ReHost *s, HANDLE h) { (void)s;(void)h; }
static HRESULT RE_TC rh_gsbw(F26ReHost *s, LONG *p) { (void)s; *p = 0; return S_OK; }

static const F26ReHostVtbl g_rh_vtbl = {
    rh_qi, rh_ar, rh_rl, rh_gdc, rh_rdc, rh_ssb, rh_esb, rh_ssr, rh_ssp, rh_inv, rh_vc,
    rh_cc, rh_sc, rh_scp, rh_st, rh_kt, rh_sw, rh_cap, rh_foc, rh_cur, rh_s2c, rh_c2s,
    rh_act, rh_deact, rh_gcr, rh_gvi, rh_gcf, rh_gpf, rh_gsc, rh_gbs, rh_gml, rh_gsb,
    rh_gpwd, rh_gacc, rh_gext, rh_ocf, rh_opf, rh_gpb, rh_ntf, rh_igc, rh_irc, rh_gsbw
};

typedef struct F26ReTS F26ReTS;
typedef struct F26ReTSVtbl {
    HRESULT (WINAPI *QI)(F26ReTS *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F26ReTS *);
    ULONG   (WINAPI *Release)(F26ReTS *);
    HRESULT (RE_TC *TxSendMessage)(F26ReTS *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(F26ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(F26ReTS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(F26ReTS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(F26ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(F26ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(F26ReTS *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(F26ReTS *);
    HRESULT (RE_TC *OnTxUIActivate)(F26ReTS *);
    HRESULT (RE_TC *OnTxUIDeactivate)(F26ReTS *);
    HRESULT (RE_TC *TxGetText)(F26ReTS *, BSTR *);
    HRESULT (RE_TC *TxSetText)(F26ReTS *, LPCWSTR);
    HRESULT (RE_TC *TxGetCurTargetX)(F26ReTS *, LONG *);
    HRESULT (RE_TC *TxGetBaseLinePos)(F26ReTS *, LONG *);
    HRESULT (RE_TC *TxGetNaturalSize)(F26ReTS *, DWORD, HDC, HDC, void *, DWORD, const SIZEL *, LONG *, LONG *);
    HRESULT (RE_TC *TxGetDropTarget)(F26ReTS *, IDropTarget **);
    HRESULT (RE_TC *OnTxPropertyBitsChange)(F26ReTS *, DWORD, DWORD);
    HRESULT (RE_TC *TxGetCachedSize)(F26ReTS *, DWORD *, DWORD *);
} F26ReTSVtbl;
struct F26ReTS { const F26ReTSVtbl *lpVtbl; };

typedef struct F26TextDO {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
    const WCHAR *wtext;
    const char *rtf;
    UINT cf_rtf;
} F26TextDO;

static HRESULT WINAPI tdo_qi(IDataObject *i, REFIID iid, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(iid, &kIID_IUnknown_) || IsEqualIID(iid, &kIID_IDataObject)) { i->lpVtbl->AddRef(i); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tdo_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((F26TextDO *)i)->refs); }
static ULONG WINAPI tdo_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((F26TextDO *)i)->refs); }
static HRESULT WINAPI tdo_qgd(IDataObject *i, FORMATETC *f) {
    F26TextDO *t = (F26TextDO *)i;
    if (!f || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    if (t->rtf && t->cf_rtf && f->cfFormat == (CLIPFORMAT)t->cf_rtf) return S_OK;
    if (t->wtext && f->cfFormat == CF_UNICODETEXT) return S_OK;
    return DV_E_FORMATETC;
}
static HRESULT WINAPI tdo_gd(IDataObject *i, FORMATETC *f, STGMEDIUM *m) {
    F26TextDO *t = (F26TextDO *)i;
    if (!f || !m || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    const void *src = NULL;
    size_t bytes = 0;
    if (t->rtf && t->cf_rtf && f->cfFormat == (CLIPFORMAT)t->cf_rtf) {
        src = t->rtf; bytes = strlen(t->rtf) + 1;
    } else if (t->wtext && f->cfFormat == CF_UNICODETEXT) {
        src = t->wtext; bytes = (wcslen(t->wtext) + 1) * sizeof(WCHAR);
    } else {
        return DV_E_FORMATETC;
    }
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!g) return E_OUTOFMEMORY;
    memcpy(GlobalLock(g), src, bytes);
    GlobalUnlock(g);
    m->tymed = TYMED_HGLOBAL; m->hGlobal = g; m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI tdo_ni1(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i;(void)f;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI tdo_ni2(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI tdo_ni3(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i;(void)f;(void)m;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI tdo_ni4(IDataObject *i, DWORD d, IEnumFORMATETC **o) { (void)i;(void)d; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tdo_ni5(IDataObject *i, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)i;(void)f;(void)a;(void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI tdo_ni6(IDataObject *i, DWORD c) { (void)i;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI tdo_ni7(IDataObject *i, IEnumSTATDATA **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_tdo_vtbl = {
    tdo_qi, tdo_ar, tdo_rl, tdo_gd, tdo_ni1, tdo_qgd, tdo_ni2, tdo_ni3, tdo_ni4, tdo_ni5, tdo_ni6, tdo_ni7
};

static void test_bug100a_tx_drop(void)
{
    HMODULE hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "LoadLibrary riched20.dll");
    if (!hre) return;
    const IID *pTS = (const IID *)(void *)GetProcAddress(hre, "IID_ITextServices");
    typedef HRESULT (WINAPI *fn_cts)(IUnknown *, void *, IUnknown **);
    fn_cts pCTS = (fn_cts)(void *)GetProcAddress(hre, "CreateTextServices");
    CHECK(pTS && pCTS, "IID_ITextServices / CreateTextServices");
    if (!pTS || !pCTS) { FreeLibrary(hre); return; }

    /* 1. Multiline (TXTBIT_RICHTEXT | TXTBIT_MULTILINE): empty -> L"\r", Drop("DropP8S5") -> L"DropP8S5\r" */
    F26ReHost ml_host = { &g_rh_vtbl, 1, 0x3u, { 0, 0, 160, 60 } };
    IUnknown *unk = NULL;
    CHECK(pCTS(NULL, &ml_host, &unk) == S_OK && unk != NULL, "CreateTextServices multiline");
    if (unk) {
        F26ReTS *ts = NULL;
        CHECK(unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts) == S_OK && ts != NULL, "QI ITextServices");
        if (ts) {
            BSTR b = NULL;
            CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b != NULL &&
                  SysStringLen(b) == 1 && b[0] == L'\r',
                  "empty multiline TxGetText -> L\"\\r\" len=%u", b ? (unsigned)SysStringLen(b) : 999u);
            if (b) SysFreeString(b);

            IDropTarget *dt = NULL;
            CHECK(ts->lpVtbl->TxGetDropTarget(ts, &dt) == S_OK && dt != NULL, "TxGetDropTarget");
            if (dt) {
                F26TextDO dobj = { &g_tdo_vtbl, 1, L"DropP8S5", NULL, 0 };
                POINTL pt = { 8, 8 };
                DWORD eff = DROPEFFECT_COPY;
                CHECK(IDropTarget_DragEnter(dt, (IDataObject *)&dobj, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY, "DragEnter");
                eff = DROPEFFECT_COPY;
                CHECK(IDropTarget_DragOver(dt, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY, "DragOver");
                eff = DROPEFFECT_COPY;
                CHECK(IDropTarget_Drop(dt, (IDataObject *)&dobj, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY, "Drop");

                b = NULL;
                CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b != NULL &&
                      wcscmp(b, L"DropP8S5\r") == 0 && hash_wstr_lower(b) == 0xc338a2a70746039fULL,
                      "re_tx_drop Win11 hash=%016llx", (unsigned long long)hash_wstr_lower(b));
                if (b) SysFreeString(b);

                LRESULT lr = 0;
                CHECK(ts->lpVtbl->TxSendMessage(ts, WM_GETTEXTLENGTH, 0, 0, &lr) == S_OK && lr == 8,
                      "WM_GETTEXTLENGTH excludes final EOP lr=%ld", (long)lr);

                /* Drop RTF format into multiline control */
                UINT cf_rtf = RegisterClipboardFormatA("Rich Text Format");
                F26TextDO rdobj = { &g_tdo_vtbl, 1, NULL, "{\\rtf1\\ansi {\\b Bold}}", cf_rtf };
                eff = DROPEFFECT_COPY;
                CHECK(IDropTarget_Drop(dt, (IDataObject *)&rdobj, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY, "Drop RTF");
                b = NULL;
                CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b != NULL && wcscmp(b, L"DropP8S5Bold\r") == 0,
                      "TxGetText after RTF drop='%ls'", b ? b : L"(null)");
                if (b) SysFreeString(b);

                IDropTarget_Release(dt);
            }
            ts->lpVtbl->Release(ts);
        }
        unk->lpVtbl->Release(unk);
    }

    /* 2. Single-line (props == 0, like Wine riched20:txtsrv): NO trailing '\r' */
    F26ReHost sl_host = { &g_rh_vtbl, 1, 0x0u, { 0, 0, 160, 60 } };
    unk = NULL;
    CHECK(pCTS(NULL, &sl_host, &unk) == S_OK && unk != NULL, "CreateTextServices single-line");
    if (unk) {
        F26ReTS *ts = NULL;
        if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts)) && ts) {
            BSTR b = NULL;
            CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b != NULL && SysStringLen(b) == 0,
                  "empty single-line TxGetText len=%u", b ? (unsigned)SysStringLen(b) : 999u);
            if (b) SysFreeString(b);

            CHECK(ts->lpVtbl->TxSetText(ts, L"Single\r\nLine2") == S_OK, "single-line TxSetText");
            b = NULL;
            CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b != NULL && wcscmp(b, L"Single") == 0,
                  "single-line TxGetText omits trailing CR");
            if (b) SysFreeString(b);
            ts->lpVtbl->Release(ts);
        }
        unk->lpVtbl->Release(unk);
    }
    FreeLibrary(hre);
}

/* ============================================================================
 * #100b: RichEdit EM_STREAMIN(SF_RTF) parser parity & round-trip
 * ============================================================================ */

typedef struct MemStream {
    const uint8_t *data;
    size_t len;
    size_t pos;
} MemStream;

static DWORD CALLBACK mem_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    MemStream *m = (MemStream *)(uintptr_t)cookie;
    size_t rem = m->pos < m->len ? m->len - m->pos : 0;
    size_t take = (cb > 0 && (size_t)cb < rem) ? (size_t)cb : rem;
    if (take) { memcpy(buf, m->data + m->pos, take); m->pos += take; }
    *pcb = (LONG)take;
    return 0;
}

typedef struct OutStream {
    char *buf;
    size_t len;
    size_t cap;
} OutStream;

static DWORD CALLBACK mem_out_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    OutStream *o = (OutStream *)(uintptr_t)cookie;
    if (cb <= 0) { *pcb = 0; return 0; }
    if (o->len + (size_t)cb + 1 > o->cap) {
        size_t ncap = o->cap ? o->cap * 2 : 512;
        while (ncap < o->len + (size_t)cb + 1) ncap *= 2;
        char *nb = (char *)realloc(o->buf, ncap);
        if (!nb) return ERROR_OUTOFMEMORY;
        o->buf = nb; o->cap = ncap;
    }
    memcpy(o->buf + o->len, buf, (size_t)cb);
    o->len += (size_t)cb;
    o->buf[o->len] = '\0';
    *pcb = cb;
    return 0;
}

static LRESULT feed_rtf(HWND re, const void *data, size_t len, DWORD *err_out, WCHAR *out, int out_cap)
{
    SetWindowTextW(re, L"");
    MemStream ms = { (const uint8_t *)data, len, 0 };
    EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&ms, 0, mem_in_cb };
    SendMessageW(re, EM_STREAMIN, SF_RTF, (LPARAM)&es);
    if (err_out) *err_out = es.dwError;
    memset(out, 0, (size_t)out_cap * sizeof(WCHAR));
    return SendMessageW(re, WM_GETTEXT, (WPARAM)out_cap, (LPARAM)out);
}

static void test_bug100b_rtf_parser(void)
{
    HMODULE hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "LoadLibrary riched20.dll");
    if (!hre) return;
    HWND re = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE,
                              0, 0, 200, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(re != NULL, "CreateWindowExW RichEdit20W");
    if (!re) { FreeLibrary(hre); return; }

    WCHAR out[128];
    DWORD err = 0;
    LRESULT gl = 0;

    /* 1. \u without numeric arg emits U+0000 and skips 1 char (p8s5 s=1 st=3000) */
    {
        static const uint8_t b[] =
            "{\\rtf1\\ansi\\deff0{\xff\xff\xff\xffttbl{\\f0 Arial;}}\\pard\\f0 Hello {\\b World} \\u\xff\xff\x00\x00\\par}";
        gl = feed_rtf(re, b, sizeof(b) - 1, &err, out, 128);
        CHECK(err == 0 && gl == 30 && hash_bytes(out, 30 * sizeof(WCHAR)) == 0x8103b41d707d84d0ULL,
              "mut_rtf s1/3000 err=0x%lx gl=%ld h=%016llx",
              (unsigned long)err, (long)gl, (unsigned long long)hash_bytes(out, (size_t)(gl > 0 ? gl : 0) * sizeof(WCHAR)));
    }

    /* 2. Backslash followed by non-ASCII high byte does not consume the byte (s=13/3000 & s=4/3002) */
    {
        static const uint8_t b[] =
            "{\\rtf1\\\xff\xff\xff\xff\\deff0{\\fonttbl{\\f0 Arial;}}\\pard\\f0 Hello {\\b World} \\u945?\\par}";
        gl = feed_rtf(re, b, sizeof(b) - 1, &err, out, 128);
        CHECK(err == 0 && gl == 17 && hash_bytes(out, 17 * sizeof(WCHAR)) == 0xe41f7ba1823ae37dULL,
              "mut_rtf s13/3000 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);
    }

    /* 3. Raw 0x80..0x9F bytes decode as Latin-1 U+0080..U+009F while \'hh decodes via codepage */
    {
        static const uint8_t b[] =
            "{\\rtf1\\ansi{\\colortbl3\\red255\\green0\\blue0;}\\cf1\\i Math {\\mmath x+y}\\pa"
            "\xfe\xff" "q8ZSO\x9d\xc3\xbf\xff\x88\xc7\x92" "7\xf2\xac\xd0\xeb\x88" "5\x9f\xda\xca" "HK\xa3";
        gl = feed_rtf(re, b, sizeof(b) - 1, &err, out, 128);
        CHECK(err == 0x80070026u && gl == 35 && hash_bytes(out, 35 * sizeof(WCHAR)) == 0x9bb7867b5ae7c692ULL,
              "mut_rtf s6/3003 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);

        static const char cp_rtf[] = "{\\rtf1\\ansi \\'80\\'93\\'e9}";
        gl = feed_rtf(re, cp_rtf, sizeof(cp_rtf) - 1, &err, out, 128);
        CHECK(err == 0 && gl == 3 && out[0] == 0x20AC && out[1] == 0x201C && out[2] == 0x00E9,
              "cp1252 hex escapes err=0x%lx gl=%ld %04x %04x %04x",
              (unsigned long)err, (long)gl, out[0], out[1], out[2]);
    }

    /* 4. Unclosed outer group preserves final \par as \r\n (s=3/3002 & s=16/3000) */
    {
        static const uint8_t b[] =
            "{\\rtf Hello {\\bf0{\\fonttbl{\\f0 Arial;}}\\pard\\f0 Hello {\\b World} \\u945?\\par}";
        gl = feed_rtf(re, b, sizeof(b) - 1, &err, out, 128);
        CHECK(err == 0x80070026u && gl == 21 && hash_bytes(out, 21 * sizeof(WCHAR)) == 0x30b56191c2b830acULL,
              "mut_rtf s16/3000 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);
    }

    /* 5. \u and \par inside unclosed \fonttbl / \colortbl emit into document (s=11/3002, s=13/3003) */
    {
        static const uint8_t b1[] =
            "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}\xff\x7fpard\\f0 Hello {\\b World} \\u945?\\par}";
        gl = feed_rtf(re, b1, sizeof(b1) - 1, &err, out, 128);
        CHECK(err == 0x80070026u && gl == 3 && out[0] == 0x03B1 && out[1] == L'\r' && out[2] == L'\n',
              "mut_rtf s11/3002 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);

        static const uint8_t b2[] =
            "{\\rtf1\\ansi{\\colortbl;\\red255\\green0\\blue0;\xff\xff" "cf1\\i Math {\\mmath x+y}\\par}"
            "\xad\xf7" "0\xca\x99\x7f" "c\x97" "4P:BI\xf0~\xc4" "4\xa0" "4\xdc" "90\x98" "1";
        gl = feed_rtf(re, b2, sizeof(b2) - 1, &err, out, 128);
        CHECK(err == 0x80070026u && gl == 26 && hash_bytes(out, 26 * sizeof(WCHAR)) == 0xdf2dc022a3e905a3ULL,
              "mut_rtf s13/3003 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);
    }

    /* 6. Trailing backslash at EOF discards unflushed pending text; truncated control word does not execute */
    {
        static const char b1[] = "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\pard\\f0 Hello {\\b World} \\";
        gl = feed_rtf(re, b1, sizeof(b1) - 1, &err, out, 128);
        CHECK(err == 0x80070026u && gl == 11 && wcscmp(out, L"Hello World") == 0,
              "mut_rtf s12/3002 err=0x%lx gl=%ld '%ls'", (unsigned long)err, (long)gl, out);

        static const char b2[] = "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\par";
        gl = feed_rtf(re, b2, sizeof(b2) - 1, &err, out, 128);
        CHECK(err == 0x80070026u && gl == 0, "mut_rtf s8/3000 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);
    }

    /* 7. Unterminated font entry sub-group followed by non-'}' inside \fonttbl aborts with dwError=-14 */
    {
        static const uint8_t b1[] =
            "{\\rtf1\\ansi\\\xff\x7f" "ff0{\\fonttbl{\\f0 Arial:}a\\pard\\f0 Hello {\\b World} \\u945?\\par}";
        gl = feed_rtf(re, b1, sizeof(b1) - 1, &err, out, 128);
        CHECK(err == (DWORD)-14 && gl == 5 && hash_bytes(out, 5 * sizeof(WCHAR)) == 0x83812f74158231f5ULL,
              "mut_rtf s8/3002 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);

        static const uint8_t b2[] =
            "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f\xff Ari\x00\x00\x00\x80}\\pard\\f0 ";
        gl = feed_rtf(re, b2, sizeof(b2) - 1, &err, out, 128);
        CHECK(err == (DWORD)-14 && gl == 0, "mut_rtf s11/3000 err=0x%lx gl=%ld", (unsigned long)err, (long)gl);

        /* Immediately closed \fonttbl after unterminated sub-group still succeeds */
        static const char b3[] = "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial+}}\\pard\\f0 OK\\par}";
        gl = feed_rtf(re, b3, sizeof(b3) - 1, &err, out, 128);
        CHECK(err == 0 && gl == 2 && wcscmp(out, L"OK") == 0, "fonttbl immediate close err=0x%lx gl=%ld", (unsigned long)err, (long)gl);
    }

    /* 8. Raw 0x0B in RTF becomes \r\n in WM_GETTEXT while \line remains U+000B in EM_GETTEXTEX(GT_DEFAULT) */
    {
        static const uint8_t b[] = "{\\rtf1\\ansi A\x0b" "B}";
        gl = feed_rtf(re, b, sizeof(b) - 1, &err, out, 128);
        CHECK(err == 0 && gl == 4 && wcscmp(out, L"A\r\nB") == 0,
              "raw 0x0B err=0x%lx gl=%ld", (unsigned long)err, (long)gl);

        static const char bline[] = "{\\rtf1\\ansi X\\line Y}";
        gl = feed_rtf(re, bline, sizeof(bline) - 1, &err, out, 128);
        WCHAR gtbuf[32] = { 0 };
        GETTEXTEX gt = { sizeof(gtbuf), GT_DEFAULT, 1200, NULL, NULL };
        SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)gtbuf);
        CHECK(err == 0 && gtbuf[0] == L'X' && gtbuf[1] == 0x000B && gtbuf[2] == L'Y' && gtbuf[3] == 0,
              "\\line preserved as U+000B");
    }

    /* 9. Full RTF EM_STREAMIN -> EM_STREAMOUT -> EM_STREAMIN end-to-end round-trip */
    {
        static const char rt[] =
            "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0 Arial;}}"
            "{\\colortbl;\\red200\\green10\\blue20;}"
            "\\pard\\f0\\cf1 Caf\\'e9 \\b Bold\\b0  \\u945?\\par Second\\par}";
        gl = feed_rtf(re, rt, sizeof(rt) - 1, &err, out, 128);
        CHECK(err == 0 && wcscmp(out, L"Caf\x00e9 Bold \x03b1\r\nSecond") == 0,
              "RTF initial load err=0x%lx", (unsigned long)err);

        OutStream os = { NULL, 0, 0 };
        EDITSTREAM eso = { (DWORD_PTR)(uintptr_t)&os, 0, mem_out_cb };
        LRESULT nout = SendMessageW(re, EM_STREAMOUT, SF_RTF, (LPARAM)&eso);
        CHECK(nout > 0 && eso.dwError == 0 && os.buf && strstr(os.buf, "{\\rtf") != NULL,
              "EM_STREAMOUT SF_RTF nout=%ld err=0x%lx", (long)nout, (unsigned long)eso.dwError);
        if (os.buf) {
            WCHAR out2[128];
            DWORD err2 = 0;
            size_t rlen = (os.len > 0 && os.buf[os.len - 1] == '\0') ? os.len - 1 : os.len;
            LRESULT gl2 = feed_rtf(re, os.buf, rlen, &err2, out2, 128);
            CHECK(err2 == 0 && gl2 == gl && wcscmp(out2, out) == 0,
                  "RTF round-trip mismatch err2=0x%lx gl2=%ld", (unsigned long)err2, (long)gl2);
            free(os.buf);
        }
    }

    /* 10. Review regression: non-CP1252 CJK font face name in \fonttbl must not emit \uN
     * into body text and must round-trip cleanly via charset \'hh encoding (both f0 and f1). */
    {
        static const WCHAR kCjkFace[] = { 0xFF2D, 0xFF33, L' ', 0x30B4, 0x30B7, 0x30C3, 0x30AF, 0 }; /* ＭＳ ゴシック */
        SetWindowTextW(re, L"Hello CJK");
        SendMessageW(re, EM_SETSEL, 6, 9); /* "CJK" uses f1 (non-default font), "Hello " uses f0 */
        CHARFORMAT2W cf;
        memset(&cf, 0, sizeof(cf));
        cf.cbSize = sizeof(cf);
        cf.dwMask = CFM_FACE | CFM_CHARSET;
        cf.bCharSet = SHIFTJIS_CHARSET;
        wcscpy(cf.szFaceName, kCjkFace);
        CHECK(SendMessageW(re, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf) != 0, "EM_SETCHARFORMAT CJK");

        OutStream os = { NULL, 0, 0 };
        EDITSTREAM eso = { (DWORD_PTR)(uintptr_t)&os, 0, mem_out_cb };
        LRESULT nout = SendMessageW(re, EM_STREAMOUT, SF_RTF, (LPARAM)&eso);
        CHECK(nout > 0 && eso.dwError == 0 && os.buf != NULL, "CJK EM_STREAMOUT nout=%ld", (long)nout);
        if (os.buf) {
            /* Must not contain \u inside \fonttbl */
            const char *ft = strstr(os.buf, "{\\fonttbl");
            const char *ft_end = ft ? strstr(ft, "\r\n") : NULL;
            CHECK(ft != NULL && ft_end != NULL, "CJK RTF has fonttbl");
            if (ft && ft_end) {
                int has_u = 0;
                for (const char *q = ft; q + 1 < ft_end; q++) {
                    if (q[0] == '\\' && q[1] == 'u') { has_u = 1; break; }
                }
                CHECK(!has_u, "CJK \\fonttbl must not emit \\uN");
            }
            WCHAR out2[128];
            DWORD err2 = 0;
            size_t rlen = (os.len > 0 && os.buf[os.len - 1] == '\0') ? os.len - 1 : os.len;
            LRESULT gl2 = feed_rtf(re, os.buf, rlen, &err2, out2, 128);
            CHECK(err2 == 0 && gl2 == 9 && wcscmp(out2, L"Hello CJK") == 0,
                  "CJK RTF round-trip body corrupted err2=0x%lx gl2=%ld got='%ls'",
                  (unsigned long)err2, (long)gl2, out2);

            /* Verify face name and charset survived on "CJK" (f1) */
            SendMessageW(re, EM_SETSEL, 6, 9);
            CHARFORMAT2W got_cf;
            memset(&got_cf, 0, sizeof(got_cf));
            got_cf.cbSize = sizeof(got_cf);
            SendMessageW(re, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&got_cf);
            CHECK(got_cf.bCharSet == SHIFTJIS_CHARSET && wcscmp(got_cf.szFaceName, kCjkFace) == 0,
                  "CJK face round-trip cs=%u face='%ls'", (unsigned)got_cf.bCharSet, got_cf.szFaceName);
            free(os.buf);
        }
    }

    DestroyWindow(re);
    FreeLibrary(hre);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");
    test_bug99_fsd_properties();
    test_bug100a_tx_drop();
    test_bug100b_rtf_parser();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F26_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F26_1440 OK\n");
    return 0;
}
