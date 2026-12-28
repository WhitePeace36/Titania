/*
 * p3_ui_core_446.c: comprehensive functional & ABI test for Topic 446 (P3-2 Core UI + 2 stubs).
 * Covers msftedit, riched20, user32, gdi32, imm32, uxtheme, dwmapi, comctl32, usp10, msimg32
 * on both x86_64 and i386.
 */
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

/* ---- minimal ITextHost / ITextServices test harness ---- */
typedef struct TestTextHost TestTextHost;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestTextHost *, const IID *, void **);
    ULONG (WINAPI *AddRef)(TestTextHost *);
    ULONG (WINAPI *Release)(TestTextHost *);
    HDC (RE_TC *TxGetDC)(TestTextHost *);
    INT (RE_TC *TxReleaseDC)(TestTextHost *, HDC);
    BOOL (RE_TC *TxShowScrollBar)(TestTextHost *, INT, BOOL);
    BOOL (RE_TC *TxEnableScrollBar)(TestTextHost *, INT, INT);
    BOOL (RE_TC *TxSetScrollRange)(TestTextHost *, INT, LONG, INT, BOOL);
    BOOL (RE_TC *TxSetScrollPos)(TestTextHost *, INT, INT, BOOL);
    void (RE_TC *TxInvalidateRect)(TestTextHost *, const RECT *, BOOL);
    void (RE_TC *TxViewChange)(TestTextHost *, BOOL);
    BOOL (RE_TC *TxCreateCaret)(TestTextHost *, HBITMAP, INT, INT);
    BOOL (RE_TC *TxShowCaret)(TestTextHost *, BOOL);
    BOOL (RE_TC *TxSetCaretPos)(TestTextHost *, INT, INT);
    BOOL (RE_TC *TxSetTimer)(TestTextHost *, UINT, UINT);
    void (RE_TC *TxKillTimer)(TestTextHost *, UINT);
    void (RE_TC *TxScrollWindowEx)(TestTextHost *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void (RE_TC *TxSetCapture)(TestTextHost *, BOOL);
    void (RE_TC *TxSetFocus)(TestTextHost *);
    void (RE_TC *TxSetCursor)(TestTextHost *, HCURSOR, BOOL);
    BOOL (RE_TC *TxScreenToClient)(TestTextHost *, POINT *);
    BOOL (RE_TC *TxClientToScreen)(TestTextHost *, POINT *);
    HRESULT (RE_TC *TxActivate)(TestTextHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(TestTextHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(TestTextHost *, RECT *);
    HRESULT (RE_TC *TxGetViewInset)(TestTextHost *, RECT *);
    HRESULT (RE_TC *TxGetCharFormat)(TestTextHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(TestTextHost *, const void **);
    COLORREF (RE_TC *TxGetSysColor)(TestTextHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(TestTextHost *, int *);
    HRESULT (RE_TC *TxGetMaxLength)(TestTextHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(TestTextHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(TestTextHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(TestTextHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(TestTextHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(TestTextHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(TestTextHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(TestTextHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(TestTextHost *, DWORD, void *);
    HANDLE (RE_TC *TxImmGetContext)(TestTextHost *);
    void (RE_TC *TxImmReleaseContext)(TestTextHost *, HANDLE);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(TestTextHost *, LONG *);
} TestTextHostVtbl;

struct TestTextHost {
    const TestTextHostVtbl *lpVtbl;
    LONG ref;
    int view_changes;
    RECT rc;
};

static HRESULT WINAPI th_QI(TestTextHost *s, const IID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) { s->ref++; *out = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI th_AddRef(TestTextHost *s) { return ++s->ref; }
static ULONG WINAPI th_Release(TestTextHost *s) { return --s->ref; }
static HDC RE_TC th_GetDC(TestTextHost *s) { (void)s; return GetDC(NULL); }
static INT RE_TC th_ReleaseDC(TestTextHost *s, HDC dc) { (void)s; return ReleaseDC(NULL, dc); }
static BOOL RE_TC th_ShowSB(TestTextHost *s, INT b, BOOL f) { (void)s;(void)b;(void)f; return TRUE; }
static BOOL RE_TC th_EnableSB(TestTextHost *s, INT a, INT b) { (void)s;(void)a;(void)b; return TRUE; }
static BOOL RE_TC th_SetSR(TestTextHost *s, INT a, LONG b, INT c, BOOL d) { (void)s;(void)a;(void)b;(void)c;(void)d; return TRUE; }
static BOOL RE_TC th_SetSP(TestTextHost *s, INT a, INT b, BOOL c) { (void)s;(void)a;(void)b;(void)c; return TRUE; }
static void RE_TC th_Inval(TestTextHost *s, const RECT *r, BOOL f) { (void)s;(void)r;(void)f; }
static void RE_TC th_ViewChange(TestTextHost *s, BOOL u) { (void)u; s->view_changes++; }
static BOOL RE_TC th_CreateCaret(TestTextHost *s, HBITMAP b, INT w, INT h) { (void)s;(void)b;(void)w;(void)h; return TRUE; }
static BOOL RE_TC th_ShowCaret(TestTextHost *s, BOOL f) { (void)s;(void)f; return TRUE; }
static BOOL RE_TC th_SetCaretPos(TestTextHost *s, INT x, INT y) { (void)s;(void)x;(void)y; return TRUE; }
static BOOL RE_TC th_SetTimer(TestTextHost *s, UINT i, UINT t) { (void)s;(void)i;(void)t; return TRUE; }
static void RE_TC th_KillTimer(TestTextHost *s, UINT i) { (void)s;(void)i; }
static void RE_TC th_Scroll(TestTextHost *s, INT a, INT b, const RECT *c, const RECT *d, HRGN e, RECT *f, UINT g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; }
static void RE_TC th_SetCap(TestTextHost *s, BOOL f) { (void)s;(void)f; }
static void RE_TC th_SetFocus(TestTextHost *s) { (void)s; }
static void RE_TC th_SetCur(TestTextHost *s, HCURSOR c, BOOL f) { (void)s;(void)c;(void)f; }
static BOOL RE_TC th_S2C(TestTextHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static BOOL RE_TC th_C2S(TestTextHost *s, POINT *p) { (void)s;(void)p; return TRUE; }
static HRESULT RE_TC th_Act(TestTextHost *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT RE_TC th_Deact(TestTextHost *s, LONG n) { (void)s;(void)n; return S_OK; }
static HRESULT RE_TC th_GetClientRect(TestTextHost *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC th_GetInset(TestTextHost *s, RECT *r) { memset(r, 0, sizeof *r); return S_OK; }
static HRESULT RE_TC th_GetCF(TestTextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC th_GetPF(TestTextHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC th_GetSysCol(TestTextHost *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT RE_TC th_GetBack(TestTextHost *s, int *p) { (void)s; *p = 1; return S_OK; }
static HRESULT RE_TC th_GetMax(TestTextHost *s, DWORD *p) { (void)s; *p = 32767; return S_OK; }
static HRESULT RE_TC th_GetSB(TestTextHost *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC th_GetPwd(TestTextHost *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT RE_TC th_GetAcc(TestTextHost *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT RE_TC th_GetExt(TestTextHost *s, SIZEL *p) { (void)s; p->cx = 2000; p->cy = 1000; return S_OK; }
static HRESULT RE_TC th_OnCF(TestTextHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC th_OnPF(TestTextHost *s, const void *p) { (void)s;(void)p; return S_OK; }
static HRESULT RE_TC th_GetPropBits(TestTextHost *s, DWORD m, DWORD *b) { (void)s; *b = m & 3u; return S_OK; }
static HRESULT RE_TC th_Notify(TestTextHost *s, DWORD n, void *p) { (void)s;(void)n;(void)p; return S_OK; }
static HANDLE RE_TC th_ImmGet(TestTextHost *s) { (void)s; return NULL; }
static void RE_TC th_ImmRel(TestTextHost *s, HANDLE h) { (void)s;(void)h; }
static HRESULT RE_TC th_SelBar(TestTextHost *s, LONG *w) { (void)s; *w = 0; return S_OK; }

static const TestTextHostVtbl g_th_vtbl = {
    th_QI, th_AddRef, th_Release, th_GetDC, th_ReleaseDC, th_ShowSB, th_EnableSB, th_SetSR, th_SetSP,
    th_Inval, th_ViewChange, th_CreateCaret, th_ShowCaret, th_SetCaretPos, th_SetTimer, th_KillTimer,
    th_Scroll, th_SetCap, th_SetFocus, th_SetCur, th_S2C, th_C2S, th_Act, th_Deact, th_GetClientRect,
    th_GetInset, th_GetCF, th_GetPF, th_GetSysCol, th_GetBack, th_GetMax, th_GetSB, th_GetPwd,
    th_GetAcc, th_GetExt, th_OnCF, th_OnPF, th_GetPropBits, th_Notify, th_ImmGet, th_ImmRel, th_SelBar
};

typedef struct TestTextSrv TestTextSrv;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestTextSrv *, const IID *, void **);
    ULONG (WINAPI *AddRef)(TestTextSrv *);
    ULONG (WINAPI *Release)(TestTextSrv *);
    HRESULT (RE_TC *TxSendMessage)(TestTextSrv *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(TestTextSrv *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(TestTextSrv *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(TestTextSrv *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(TestTextSrv *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(TestTextSrv *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(TestTextSrv *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(TestTextSrv *);
    HRESULT (RE_TC *OnTxUIActivate)(TestTextSrv *);
    HRESULT (RE_TC *OnTxUIDeactivate)(TestTextSrv *);
    HRESULT (RE_TC *TxGetText)(TestTextSrv *, BSTR *);
    HRESULT (RE_TC *TxSetText)(TestTextSrv *, LPCWSTR);
    HRESULT (RE_TC *TxGetCurTargetX)(TestTextSrv *, LONG *);
    HRESULT (RE_TC *TxGetBaseLinePos)(TestTextSrv *, LONG *);
    HRESULT (RE_TC *TxGetNaturalSize)(TestTextSrv *, DWORD, HDC, HDC, void *, DWORD, const SIZEL *, LONG *, LONG *);
    HRESULT (RE_TC *TxGetDropTarget)(TestTextSrv *, void **);
    HRESULT (RE_TC *OnTxPropertyBitsChange)(TestTextSrv *, DWORD, DWORD);
    HRESULT (RE_TC *TxGetCachedSize)(TestTextSrv *, DWORD *, DWORD *);
} TestTextSrvVtbl;
struct TestTextSrv { const TestTextSrvVtbl *lpVtbl; };

static void test_richedit_dll(const char *dll_name)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "LoadLibrary(%s) failed", dll_name);
    if (!m) return;

    const IID *pTS = (const IID *)GetProcAddress(m, "IID_ITextServices");
    const IID *pTH = (const IID *)GetProcAddress(m, "IID_ITextHost");
    const IID *pTH2 = (const IID *)GetProcAddress(m, "IID_ITextHost2");
    const IID *pOle = (const IID *)GetProcAddress(m, "IID_IRichEditOle");
    const IID *pCb = (const IID *)GetProcAddress(m, "IID_IRichEditOleCallback");
    CHECK(pTS && pTH && pTH2 && pOle && pCb, "%s missing IID data export", dll_name);
    if (pTS) CHECK(pTS->Data1 == 0x8d33f740u, "%s IID_ITextServices mismatch", dll_name);
    if (pTH) CHECK(pTH->Data1 == 0x13e670f4u, "%s IID_ITextHost mismatch", dll_name);
    if (pTH2) CHECK(pTH2->Data1 == 0x13e670f5u, "%s IID_ITextHost2 mismatch", dll_name);
    if (pOle) CHECK(pOle->Data1 == 0x00020d00u, "%s IID_IRichEditOle mismatch", dll_name);
    if (pCb) CHECK(pCb->Data1 == 0x00020d03u, "%s IID_IRichEditOleCallback mismatch", dll_name);

    typedef HRESULT (WINAPI *cts_t)(IUnknown *, void *, IUnknown **);
    cts_t pCTS = (cts_t)GetProcAddress(m, "CreateTextServices");
    CHECK(pCTS != NULL, "%s missing CreateTextServices", dll_name);
    if (!pCTS || !pTS || !pOle) return;

    TestTextHost host = { &g_th_vtbl, 1, 0, { 0, 0, 300, 100 } };
    IUnknown *unk = NULL;
    HRESULT hr = pCTS(NULL, &host, &unk);
    CHECK(hr == S_OK && unk != NULL, "%s CreateTextServices failed hr=0x%08lx", dll_name, (unsigned long)hr);
    if (unk) {
        TestTextSrv *ts = NULL;
        hr = unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts);
        CHECK(hr == S_OK && ts != NULL, "%s QI ITextServices failed", dll_name);
        if (ts) {
            CHECK(ts->lpVtbl->OnTxInPlaceActivate(ts, &host.rc) == S_OK, "%s OnTxInPlaceActivate", dll_name);
            CHECK(ts->lpVtbl->TxSetText(ts, L"Hello Titania") == S_OK, "%s TxSetText", dll_name);
            CHECK(host.view_changes > 0, "%s TxSetText notifies host", dll_name);
            BSTR b = NULL;
            /* Win11 26100 (p8s5 re_tx_drop): multiline ITextServices::TxGetText includes trailing EOP '\r'. */
            CHECK(ts->lpVtbl->TxGetText(ts, &b) == S_OK && b && wcscmp(b, L"Hello Titania\r") == 0, "%s TxGetText mismatch", dll_name);
            if (b) SysFreeString(b);
            LRESULT lr = 0;
            CHECK(ts->lpVtbl->TxSendMessage(ts, WM_GETTEXTLENGTH, 0, 0, &lr) == S_OK && lr == 13, "%s TxSendMessage WM_GETTEXTLENGTH=%ld", dll_name, (long)lr);
            /* H1 regression: EM_EXSETSEL(-1, -1) sets anchor=caret=len+1; EM_REPLACESEL & EM_SETTEXTEX(ST_SELECTION) must clamp lo <= len */
            {
                struct { LONG cpMin, cpMax; } cr = { -1, -1 };
                CHECK(ts->lpVtbl->TxSendMessage(ts, WM_USER + 55 /* EM_EXSETSEL */, 0, (LPARAM)&cr, &lr) == S_OK, "%s EM_EXSETSEL(-1,-1)", dll_name);
                CHECK(ts->lpVtbl->TxSendMessage(ts, 0x00C2 /* EM_REPLACESEL */, TRUE, (LPARAM)L"!", &lr) == S_OK, "%s EM_REPLACESEL after (-1,-1)", dll_name);
                CHECK(ts->lpVtbl->TxSendMessage(ts, WM_USER + 55 /* EM_EXSETSEL */, 0, (LPARAM)&cr, &lr) == S_OK, "%s EM_EXSETSEL(-1,-1) 2", dll_name);
                struct { DWORD flags; UINT codepage; } st = { 2 /* ST_SELECTION */, 1200 };
                CHECK(ts->lpVtbl->TxSendMessage(ts, WM_USER + 97 /* EM_SETTEXTEX */, (WPARAM)&st, (LPARAM)L"?", &lr) == S_OK, "%s EM_SETTEXTEX(ST_SELECTION) after (-1,-1)", dll_name);
                BSTR b2 = NULL;
                CHECK(ts->lpVtbl->TxGetText(ts, &b2) == S_OK && b2 && wcscmp(b2, L"Hello Titania!?\r") == 0, "%s H1 text mismatch", dll_name);
                if (b2) SysFreeString(b2);
            }
            /* M5 regression: single-line windowless respects TXTBIT_MULTILINE == 0 */
            CHECK(ts->lpVtbl->OnTxPropertyBitsChange(ts, 0x2u /* TXTBIT_MULTILINE */, 0) == S_OK, "%s OnTxPropertyBitsChange single-line", dll_name);
            CHECK(ts->lpVtbl->TxSetText(ts, L"LineOne\r\nLineTwo") == S_OK, "%s TxSetText single-line", dll_name);
            {
                BSTR b3 = NULL;
                CHECK(ts->lpVtbl->TxGetText(ts, &b3) == S_OK && b3 && wcscmp(b3, L"LineOne") == 0, "%s M5 single-line truncation", dll_name);
                if (b3) SysFreeString(b3);
            }
            CHECK(ts->lpVtbl->OnTxPropertyBitsChange(ts, 0x2u, 0x2u) == S_OK, "%s restore multiline", dll_name);
            CHECK(ts->lpVtbl->TxSetText(ts, L"Hello Titania") == S_OK, "%s restore text", dll_name);
            DWORD hit = 0;
            CHECK(ts->lpVtbl->TxQueryHitPoint(ts, 1, 0, NULL, NULL, NULL, NULL, &host.rc, 10, 10, &hit) == S_OK && hit == 3, "%s TxQueryHitPoint inside", dll_name);
            CHECK(ts->lpVtbl->TxQueryHitPoint(ts, 1, 0, NULL, NULL, NULL, NULL, &host.rc, 500, 500, &hit) == S_OK && hit == 0, "%s TxQueryHitPoint outside", dll_name);
            LONG nw = 200, nh = 100;
            CHECK(ts->lpVtbl->TxGetNaturalSize(ts, 1, NULL, NULL, NULL, 1, NULL, &nw, &nh) == S_OK && nh > 0, "%s TxGetNaturalSize", dll_name);
            DWORD cw = 0, ch = 0;
            CHECK(ts->lpVtbl->TxGetCachedSize(ts, &cw, &ch) == S_OK && cw == 300 && ch == 100, "%s TxGetCachedSize", dll_name);
            HDC memdc = CreateCompatibleDC(NULL);
            HBITMAP bmp = CreateCompatibleBitmap(memdc, 300, 100);
            HGDIOBJ old = SelectObject(memdc, bmp);
            CHECK(ts->lpVtbl->TxDraw(ts, 1, 0, NULL, NULL, memdc, NULL, &host.rc, NULL, NULL, NULL, 0, 0) == S_OK, "%s TxDraw", dll_name);
            SelectObject(memdc, old); DeleteObject(bmp); DeleteDC(memdc);
            IUnknown *ole = NULL;
            CHECK(ts->lpVtbl->QueryInterface(ts, pOle, (void **)&ole) == S_OK && ole != NULL, "%s QI IRichEditOle", dll_name);
            if (ole) ole->lpVtbl->Release(ole);
            ts->lpVtbl->Release(ts);
        }
        unk->lpVtbl->Release(unk);
    }
    CHECK(host.ref == 1, "%s host refcount balanced (%ld)", dll_name, (long)host.ref);
    /* M5.1 regression: NULL / invalid pointers */
    CHECK(pCTS(NULL, NULL, &unk) == E_POINTER, "%s CreateTextServices NULL host", dll_name);
    CHECK(pCTS(NULL, (void *)(ULONG_PTR)0x1000, &unk) == E_INVALIDARG, "%s CreateTextServices bad host", dll_name);
}

static void test_msimg32_usp10_dwmapi(HWND hwnd1, HWND hwnd2)
{
    HMODULE msimg = LoadLibraryA("msimg32.dll");
    CHECK(msimg != NULL, "LoadLibrary msimg32");
    if (msimg) {
        typedef BOOL (WINAPI *di_t)(HINSTANCE, DWORD, void *);
        typedef void (WINAPI *vsd_t)(void);
        di_t pDi = (di_t)GetProcAddress(msimg, "DllInitialize");
        vsd_t pVsd = (vsd_t)GetProcAddress(msimg, "vSetDdrawflag");
        CHECK(pDi && pDi(msimg, DLL_PROCESS_ATTACH, NULL), "msimg32 DllInitialize");
        CHECK(pVsd != NULL, "msimg32 vSetDdrawflag");
        if (pVsd) pVsd();
    }

    HMODULE usp = LoadLibraryA("usp10.dll");
    CHECK(usp != NULL, "LoadLibrary usp10");
    if (usp) {
        typedef HRESULT (WINAPI *alloc_t)(int, void **);
        typedef HRESULT (WINAPI *free_t)(void *);
        alloc_t pAC = (alloc_t)GetProcAddress(usp, "UspAllocCache");
        alloc_t pAT = (alloc_t)GetProcAddress(usp, "UspAllocTemp");
        free_t pFM = (free_t)GetProcAddress(usp, "UspFreeMem");
        CHECK(pAC && pAT && pFM, "usp10 UspAlloc* exports");
        if (pAC && pAT && pFM) {
            void *p1 = NULL, *p2 = NULL;
            CHECK(pAC(128, &p1) == S_OK && p1 != NULL, "UspAllocCache");
            CHECK(pAT(64, &p2) == S_OK && p2 != NULL, "UspAllocTemp");
            if (p1) memset(p1, 0x5A, 128);
            if (p2) memset(p2, 0xA5, 64);
            CHECK(pFM(p1) == S_OK && pFM(p2) == S_OK, "UspFreeMem");
        }
    }

    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "LoadLibrary dwmapi");
    if (dwm) {
        typedef HRESULT (WINAPI *ec_t)(UINT);
        typedef HRESULT (WINAPI *gta_t)(BOOL *, BOOL *, DWORD *);
        typedef HRESULT (WINAPI *gsc_t)(UINT, GUID *);
        typedef HRESULT (WINAPI *gsth_t)(UINT, double *);
        typedef HRESULT (WINAPI *rt_t)(HWND, HWND, HANDLE *);
        typedef HRESULT (WINAPI *ut_t)(HANDLE);
        typedef HRESULT (WINAPI *utp_t)(HANDLE, const void *);
        typedef HRESULT (WINAPI *amc_t)(HWND);
        typedef HRESULT (WINAPI *sit_t)(HWND, HBITMAP, DWORD);
        typedef HRESULT (WINAPI *slp_t)(HWND, HBITMAP, POINT *, DWORD);
        typedef HRESULT (WINAPI *sc_t)(DWORD, DWORD);
        ec_t pEc = (ec_t)GetProcAddress(dwm, "DwmEnableComposition");
        gta_t pGta = (gta_t)GetProcAddress(dwm, "DwmGetTransportAttributes");
        gsc_t pGsc = (gsc_t)GetProcAddress(dwm, "DwmGetGraphicsStreamClient");
        gsth_t pGsth = (gsth_t)GetProcAddress(dwm, "DwmGetGraphicsStreamTransformHint");
        rt_t pRt = (rt_t)GetProcAddress(dwm, "DwmRegisterThumbnail");
        ut_t pUt = (ut_t)GetProcAddress(dwm, "DwmUnregisterThumbnail");
        utp_t pUtp = (utp_t)GetProcAddress(dwm, "DwmUpdateThumbnailProperties");
        amc_t pAttach = (amc_t)GetProcAddress(dwm, "DwmAttachMilContent");
        amc_t pDetach = (amc_t)GetProcAddress(dwm, "DwmDetachMilContent");
        amc_t pInv = (amc_t)GetProcAddress(dwm, "DwmInvalidateIconicBitmaps");
        sit_t pSit = (sit_t)GetProcAddress(dwm, "DwmSetIconicThumbnail");
        slp_t pSlp = (slp_t)GetProcAddress(dwm, "DwmSetIconicLivePreviewBitmap");
        sc_t pSc = (sc_t)GetProcAddress(dwm, "DwmShowContact");
        CHECK(pEc && pEc(1) == S_OK, "DwmEnableComposition");
        BOOL rem = TRUE, conn = FALSE; DWORD gen = 0;
        CHECK(pGta && pGta(&rem, &conn, &gen) == S_OK && !rem && conn && gen >= 1, "DwmGetTransportAttributes");
        GUID cid = {0}; double mat[6] = {0};
        CHECK(pGsc && pGsc(0, &cid) == S_OK && cid.Data1 != 0, "DwmGetGraphicsStreamClient");
        CHECK(pGsth && pGsth(0, mat) == (HRESULT)0x80263001, "DwmGetGraphicsStreamTransformHint");
        HANDLE ht = NULL;
        CHECK(pRt && pRt(hwnd1, hwnd2, &ht) == S_OK && ht != NULL, "DwmRegisterThumbnail");
        BYTE props[45]; memset(props, 0, sizeof props); props[0] = 0x0C;
        CHECK(pUtp && pUtp(ht, props) == S_OK, "DwmUpdateThumbnailProperties");
        CHECK(pUt && pUt(ht) == S_OK, "DwmUnregisterThumbnail");
        CHECK(pAttach && pAttach(hwnd1) == S_OK && pDetach && pDetach(hwnd1) == S_OK, "DwmAttach/DetachMilContent");
        HBITMAP bmp = CreateBitmap(16, 16, 1, 32, NULL);
        POINT pt = { 2, 3 };
        CHECK(pSit && pSit(hwnd1, bmp, 0) == S_OK, "DwmSetIconicThumbnail");
        CHECK(pSlp && pSlp(hwnd1, bmp, &pt, 0) == S_OK, "DwmSetIconicLivePreviewBitmap");
        CHECK(pInv && pInv(hwnd1) == S_OK, "DwmInvalidateIconicBitmaps");
        CHECK(pSc && pSc(1, 0x1F) == S_OK, "DwmShowContact");
        DeleteObject(bmp);
    }
}

static void test_uxtheme(HWND hwnd)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "LoadLibrary uxtheme");
    if (!ux) return;
    typedef HANDLE (WINAPI *otd_t)(HWND, LPCWSTR);
    typedef HRESULT (WINAPI *ctd_t)(HANDLE);
    typedef HRESULT (WINAPI *ht_t)(HANDLE, HDC, int, int, DWORD, const RECT *, HRGN, POINT, WORD *);
    typedef HRESULT (WINAPI *gti_t)(HANDLE, int, int, int, int *);
    typedef HRESULT (WINAPI *gtf_t)(HANDLE, HDC, int, int, int, LOGFONTW *);
    typedef HRESULT (WINAPI *gtsf_t)(HANDLE, int, LOGFONTW *);
    typedef HBRUSH (WINAPI *gtscb_t)(HANDLE, int);
    typedef DWORD (WINAPI *gic_t)(UINT, UINT, BOOL, UINT);
    typedef DWORD (WINAPI *gup_t)(BOOL, BOOL);
    typedef HRESULT (WINAPI *swta_t)(HWND, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *gtb_t)(HANDLE, int, int, int, ULONG, HBITMAP *);
    typedef HRESULT (WINAPI *gtm_t)(HANDLE, HDC, int, int, int, RECT *, void *);

    otd_t pOtd = (otd_t)GetProcAddress(ux, "OpenThemeData");
    ctd_t pCtd = (ctd_t)GetProcAddress(ux, "CloseThemeData");
    ht_t pHt = (ht_t)GetProcAddress(ux, "HitTestThemeBackground");
    gti_t pGti = (gti_t)GetProcAddress(ux, "GetThemeInt");
    gtf_t pGtf = (gtf_t)GetProcAddress(ux, "GetThemeFont");
    gtsf_t pGtsf = (gtsf_t)GetProcAddress(ux, "GetThemeSysFont");
    gtscb_t pGtscb = (gtscb_t)GetProcAddress(ux, "GetThemeSysColorBrush");
    gic_t pGic = (gic_t)GetProcAddress(ux, "GetImmersiveColorFromColorSetEx");
    gup_t pGup = (gup_t)GetProcAddress(ux, "GetImmersiveUserColorSetPreference");
    swta_t pSwta = (swta_t)GetProcAddress(ux, "SetWindowThemeAttribute");
    gtb_t pGtb = (gtb_t)GetProcAddress(ux, "GetThemeBitmap");
    gtm_t pGtm = (gtm_t)GetProcAddress(ux, "GetThemeMargins");

    HANDLE th = pOtd ? pOtd(hwnd, L"Button") : NULL;
    CHECK(th != NULL, "OpenThemeData Button");
    if (th) {
        RECT rc = { 10, 10, 110, 50 };
        POINT p_in = { 50, 30 }, p_out = { 5, 5 }, p_right = { 109, 30 };
        WORD code = 99;
        CHECK(pHt && pHt(th, NULL, 1, 1, 0, &rc, NULL, p_in, &code) == S_OK && code == 1, "HitTestThemeBackground inside");
        CHECK(pHt && pHt(th, NULL, 1, 1, 0, &rc, NULL, p_out, &code) == S_OK && code == 0, "HitTestThemeBackground outside");
        /* M3 regression: HTTB_RESIZINGBORDER_RIGHT (0x0040) alone without HTTB_RESIZINGBORDER_LEFT (0x0010) */
        CHECK(pHt && pHt(th, NULL, 1, 1, 0x0040u, &rc, NULL, p_right, &code) == S_OK && code == 11 /* HTRIGHT */, "M3 HitTestThemeBackground right border only (code=%u)", (unsigned)code);
        /* M4 regression: GetThemeMargins with invalid prc */
        int m_out[4] = {0};
        CHECK(pGtm && pGtm(th, NULL, 1, 1, 3602 /* TMT_CONTENTMARGINS */, (RECT *)(ULONG_PTR)0x1000, m_out) == E_POINTER, "M4 GetThemeMargins invalid prc");
        int iv = 0;
        CHECK(pGti && pGti(th, 1, 1, 2403 /* TMT_BORDERSIZE */, &iv) == S_OK && iv == 1, "GetThemeInt");
        LOGFONTW lf; memset(&lf, 0, sizeof lf);
        CHECK(pGtf && pGtf(th, NULL, 1, 1, 210 /* TMT_FONT */, &lf) == S_OK && lf.lfFaceName[0] != 0, "GetThemeFont");
        memset(&lf, 0, sizeof lf);
        CHECK(pGtsf && pGtsf(th, 805 /* TMT_MSGBOXFONT */, &lf) == S_OK && lf.lfFaceName[0] != 0, "GetThemeSysFont");
        HBRUSH br = pGtscb ? pGtscb(th, COLOR_WINDOW) : NULL;
        CHECK(br != NULL, "GetThemeSysColorBrush");
        if (br) DeleteObject(br);
        HBITMAP tbmp = NULL;
        CHECK(pGtb && pGtb(th, 1, 1, 0, 0, &tbmp) == S_OK && tbmp != NULL, "GetThemeBitmap");
        if (tbmp) DeleteObject(tbmp);
        pCtd(th);
    }
    DWORD wta[2] = { 1, 1 };
    CHECK(pSwta && pSwta(hwnd, 1, wta, sizeof wta) == S_OK, "SetWindowThemeAttribute");
    CHECK(pGic && pGic(0, 5, FALSE, 0) != 0, "GetImmersiveColorFromColorSetEx");
    CHECK(pGup && pGup(FALSE, TRUE) == 0, "GetImmersiveUserColorSetPreference");
}

static void test_comctl32(HWND parent)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary comctl32");
    if (!cc) return;

    typedef HIMAGELIST (WINAPI *ilc_t)(int, int, UINT, int, int);
    typedef int (WINAPI *ila_t)(HIMAGELIST, HBITMAP, HBITMAP);
    typedef int (WINAPI *ilgc_t)(HIMAGELIST);
    typedef BOOL (WINAPI *ild_t)(HIMAGELIST);
    typedef HIMAGELIST (WINAPI *ilm_t)(HIMAGELIST, int, HIMAGELIST, int, int, int);
    typedef BOOL (WINAPI *ilw_t)(HIMAGELIST, IStream *);
    typedef HIMAGELIST (WINAPI *ilr_t)(IStream *);
    typedef HRESULT (WINAPI *ilqi_t)(HIMAGELIST, const IID *, void **);
    typedef BOOL (WINAPI *ilsf_t)(HIMAGELIST, void *, LPARAM);
    typedef BOOL (WINAPI *rcn_t)(LPCWSTR);

    ilc_t pCreate = (ilc_t)GetProcAddress(cc, "ImageList_Create");
    ila_t pAdd = (ila_t)GetProcAddress(cc, "ImageList_Add");
    ilgc_t pCount = (ilgc_t)GetProcAddress(cc, "ImageList_GetImageCount");
    ild_t pDestroy = (ild_t)GetProcAddress(cc, "ImageList_Destroy");
    ilm_t pMerge = (ilm_t)GetProcAddress(cc, "ImageList_Merge");
    ilw_t pWrite = (ilw_t)GetProcAddress(cc, "ImageList_Write");
    ilr_t pRead = (ilr_t)GetProcAddress(cc, "ImageList_Read");
    /* HIMAGELIST_QueryInterface is v6-only on Win11: load comctl32 v6 under a v6 ActCtx */
    HMODULE cc6 = NULL;
    {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"Titania.P3UI.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof mp, "%sp3ui_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
        ACTCTXA act = { sizeof act }; act.lpSource = mp;
        HANDLE hctx = CreateActCtxA(&act);
        ULONG_PTR cookie = 0;
        if (hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie)) {
            cc6 = LoadLibraryA("comctl32.dll");
            DeactivateActCtx(0, cookie);
        }
        if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);
        DeleteFileA(mp);
    }
    ilqi_t pQI = (ilqi_t)(cc6 ? GetProcAddress(cc6, "HIMAGELIST_QueryInterface") : NULL);
    ilsf_t pFilter = (ilsf_t)GetProcAddress(cc, "ImageList_SetFilter");
    rcn_t pRcn = (rcn_t)GetProcAddress(cc, "RegisterClassNameW");

    HIMAGELIST il1 = pCreate(16, 16, ILC_COLOR32, 2, 1);
    HBITMAP b1 = CreateBitmap(16, 16, 1, 32, NULL);
    pAdd(il1, b1, NULL);
    HIMAGELIST il2 = pMerge ? pMerge(il1, 0, il1, 0, 4, 4) : NULL;
    CHECK(il2 != NULL && pCount(il2) == 1, "ImageList_Merge");
    /* M6 regression: ImageList_Merge signed overflow on INT_MAX dx/dy returns NULL cleanly */
    CHECK(pMerge && pMerge(il1, 0, il1, 0, 0x7FFFFFFF, 0x7FFFFFFF) == NULL, "M6 ImageList_Merge INT_MAX overflow");
    CHECK(pFilter && pFilter(il1, NULL, 42), "ImageList_SetFilter");

    /* H6.1 regression: ImageList_SetDragCursorImage while dragging */
    {
        typedef BOOL (WINAPI *ilbd_t)(HIMAGELIST, int, int, int);
        typedef BOOL (WINAPI *ilsdc_t)(HIMAGELIST, int, int, int);
        typedef void (WINAPI *iled_t)(void);
        ilbd_t pBegin = (ilbd_t)GetProcAddress(cc, "ImageList_BeginDrag");
        ilsdc_t pSetCur = (ilsdc_t)GetProcAddress(cc, "ImageList_SetDragCursorImage");
        iled_t pEnd = (iled_t)GetProcAddress(cc, "ImageList_EndDrag");
        if (pBegin && pSetCur && pEnd) {
            CHECK(pBegin(il1, 0, 0, 0), "ImageList_BeginDrag");
            CHECK(pSetCur(il1, 0, 2, 2), "H6 ImageList_SetDragCursorImage");
            pEnd();
        }
    }

    /* C1 & H6 regression: IImageList2 vtable slots 32..43, Clone ownership, foreign IUnknown rejection */
    static const IID iid_iml = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
    static const IID iid_iml2 = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };
    typedef struct TestIML2 TestIML2;
    typedef struct {
        void *slots[44];
    } TestIML2Vtbl;
    struct TestIML2 { const TestIML2Vtbl *lpVtbl; };
    TestIML2 *iml2 = NULL;
    CHECK(pQI && pQI(il1, &iid_iml, (void **)&iml2) == S_OK && iml2 != NULL, "HIMAGELIST_QueryInterface IImageList");
    if (iml2) {
        TestIML2 *iml2b = NULL;
        typedef HRESULT (WINAPI *qi_t)(void *, const IID *, void **);
        typedef ULONG (WINAPI *rel_t)(void *);
        typedef HRESULT (WINAPI *clone_t)(void *, const IID *, void **);
        typedef HRESULT (WINAPI *merge_t)(void *, int, IUnknown *, int, int, int, const IID *, void **);
        typedef HRESULT (WINAPI *gos_t)(void *, int, DWORD, int *, int *);
        typedef HRESULT (WINAPI *fip_t)(void *, int, DWORD);
        typedef HRESULT (WINAPI *gstat_t)(void *, void *);
        typedef HRESULT (WINAPI *resz_t)(void *, int, int);
        CHECK(((qi_t)iml2->lpVtbl->slots[0])(iml2, &iid_iml2, (void **)&iml2b) == S_OK && iml2b != NULL, "C1 QI IID_IImageList2");
        if (iml2b) {
            int cx = 0, cy = 0;
            CHECK(((gos_t)iml2b->lpVtbl->slots[33])(iml2b, 0, 0, &cx, &cy) == S_OK && cx == 16 && cy == 16, "C1 IImageList2::GetOriginalSize");
            CHECK(((fip_t)iml2b->lpVtbl->slots[37])(iml2b, 0, 0) == S_OK, "C1 IImageList2::ForceImagePresent");
            DWORD stats[4] = { sizeof(stats), 0, 0, 0 };
            CHECK(((gstat_t)iml2b->lpVtbl->slots[40])(iml2b, stats) == S_OK && stats[1] == 1, "C1 IImageList2::GetStatistics");
            /* Clone & release (tests H6 owns_himl cleanup + Resize on clone) */
            TestIML2 *cloned = NULL;
            CHECK(((clone_t)iml2b->lpVtbl->slots[14])(iml2b, &iid_iml2, (void **)&cloned) == S_OK && cloned != NULL, "H6 IImageList::Clone");
            if (cloned) {
                CHECK(((resz_t)cloned->lpVtbl->slots[32])(cloned, 24, 24) == S_OK, "C1 IImageList2::Resize");
                ((rel_t)cloned->lpVtbl->slots[2])(cloned);
            }
            /* H6.3 foreign IUnknown rejected in Merge */
            TestTextHost foreign = { &g_th_vtbl, 1, 0, {0} };
            void *merged = NULL;
            CHECK(((merge_t)iml2b->lpVtbl->slots[13])(iml2b, 0, (IUnknown *)&foreign, 0, 0, 0, &iid_iml, &merged) == E_INVALIDARG, "H6.3 IImageList::Merge rejects foreign IUnknown");
            ((rel_t)iml2b->lpVtbl->slots[2])(iml2b);
        }
        ((rel_t)iml2->lpVtbl->slots[2])(iml2);
    }

    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
        CHECK(pWrite && pWrite(il1, stm), "ImageList_Write");
        LARGE_INTEGER zero = {{0}};
        stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
        HIMAGELIST il_rd = pRead ? pRead(stm) : NULL;
        CHECK(il_rd != NULL && pCount(il_rd) == 1, "ImageList_Read roundtrip");
        if (il_rd) pDestroy(il_rd);
        stm->lpVtbl->Release(stm);
    }
    if (il2) pDestroy(il2);
    pDestroy(il1);
    DeleteObject(b1);

    /* MRU list */
    typedef struct { DWORD cbSize; UINT uMax; UINT fFlags; HKEY hKey; LPCWSTR lpszSubKey; void *lpfnCompare; } MRUINFOW_;
    typedef HANDLE (WINAPI *cmru_t)(const MRUINFOW_ *);
    typedef int (WINAPI *amru_t)(HANDLE, LPCWSTR);
    typedef int (WINAPI *emru_t)(HANDLE, int, void *, UINT);
    typedef void (WINAPI *fmru_t)(HANDLE);
    cmru_t pCmru = (cmru_t)GetProcAddress(cc, "CreateMRUListW");
    fmru_t pFmru = (fmru_t)GetProcAddress(cc, "FreeMRUList");
    amru_t pAmru = (amru_t)GetProcAddress(cc, "AddMRUStringW");
    emru_t pEmru = (emru_t)GetProcAddress(cc, "EnumMRUListW");
    MRUINFOW_ mi_null = { sizeof(mi_null), 4, 0, NULL, NULL, NULL };
    CHECK(!pCmru || pCmru(&mi_null) == NULL, "CreateMRUListW NULL key/subkey");
    MRUINFOW_ mi = { sizeof(mi), 4, 0, HKEY_CURRENT_USER, L"Software\\TitaniaTest_p3_ui_core_446_MRU", NULL };
    HANDLE hmru = pCmru ? pCmru(&mi) : NULL;
    CHECK(hmru != NULL, "CreateMRUListW");
    if (hmru && pAmru && pEmru) {
        pAmru(hmru, L"first.txt");
        pAmru(hmru, L"second.txt");
        CHECK(pEmru(hmru, -1, NULL, 0) == 2, "EnumMRUListW count");
        WCHAR buf[64] = {0};
        CHECK(pEmru(hmru, 0, buf, 64) > 0 && wcscmp(buf, L"second.txt") == 0, "EnumMRUListW item 0");
    }
    if (hmru && pFmru) pFmru(hmru);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_p3_ui_core_446_MRU");
    CHECK(pRcn && pRcn(L"SysListView32"), "RegisterClassNameW");

    /* Drag list + LBItemFromPt (POINT by value ABI check!) */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, parent, (HMENU)101, NULL, NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"Item0");
    typedef BOOL (WINAPI *mdl_t)(HWND);
    typedef int (WINAPI *lbp_t)(HWND, POINT, BOOL);
    typedef void (WINAPI *gecr_t)(HWND, RECT *, const int *);
    mdl_t pMdl = (mdl_t)GetProcAddress(cc, "MakeDragList");
    lbp_t pLbp = (lbp_t)GetProcAddress(cc, "LBItemFromPt");
    gecr_t pGecr = (gecr_t)GetProcAddress(cc, "GetEffectiveClientRect");
    CHECK(pMdl && pMdl(lb), "MakeDragList");
    POINT scr = { 5, 5 }; ClientToScreen(lb, &scr);
    CHECK(pLbp && pLbp(lb, scr, FALSE) >= 0, "LBItemFromPt inside");
    RECT eff = {0}; int info[4] = { 0, 0, 0, 0 };
    if (pGecr) pGecr(parent, &eff, info);
    CHECK(eff.right > 0 && eff.bottom > 0, "GetEffectiveClientRect");
    DestroyWindow(lb);
}

static int g_imc_enum_cnt = 0;
static BOOL CALLBACK imc_enum_cb(HANDLE himc, LPARAM lp)
{
    (void)himc; (void)lp;
    g_imc_enum_cnt++;
    return TRUE;
}

static void test_imm32(HWND hwnd)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary imm32");
    if (!imm) return;

    typedef UINT (WINAPI *gdw_t)(HKL, LPWSTR, UINT);
    typedef UINT (WINAPI *gda_t)(HKL, LPSTR, UINT);
    typedef HKL (WINAPI *iiw_t)(LPCWSTR, LPCWSTR);
    typedef HANDLE (WINAPI *cic_t)(DWORD);
    typedef HANDLE (WINAPI *dic_t)(HANDLE);
    typedef void *(WINAPI *lic_t)(HANDLE);
    typedef BOOL (WINAPI *uic_t)(HANDLE);
    typedef DWORD (WINAPI *gic_t)(HANDLE);
    typedef HANDLE (WINAPI *ric_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *scf_t)(HANDLE, const LOGFONTW *);
    typedef BOOL (WINAPI *gcf_t)(HANDLE, LOGFONTW *);
    typedef BOOL (WINAPI *ssp_t)(HANDLE, const POINT *);
    typedef BOOL (WINAPI *gsp_t)(HANDLE, POINT *);
    typedef BOOL (WINAPI *rw_t)(HKL, LPCWSTR, DWORD, LPCWSTR);
    typedef BOOL (WINAPI *eic_t)(DWORD, BOOL (CALLBACK *)(HANDLE, LPARAM), LPARAM);
    typedef BOOL (WINAPI *ium_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *cicero_t)(void);
    typedef HANDLE (WINAPI *gcc_t)(void);
    typedef BOOL (WINAPI *dcc_t)(HANDLE);

    gdw_t pGdw = (gdw_t)GetProcAddress(imm, "ImmGetDescriptionW");
    gda_t pGda = (gda_t)GetProcAddress(imm, "ImmGetDescriptionA");
    iiw_t pIiw = (iiw_t)GetProcAddress(imm, "ImmInstallIMEW");
    cic_t pCic = (cic_t)GetProcAddress(imm, "ImmCreateIMCC");
    dic_t pDic = (dic_t)GetProcAddress(imm, "ImmDestroyIMCC");
    lic_t pLic = (lic_t)GetProcAddress(imm, "ImmLockIMCC");
    uic_t pUic = (uic_t)GetProcAddress(imm, "ImmUnlockIMCC");
    gic_t pGicSz = (gic_t)GetProcAddress(imm, "ImmGetIMCCSize");
    gic_t pGicLc = (gic_t)GetProcAddress(imm, "ImmGetIMCCLockCount");
    ric_t pRic = (ric_t)GetProcAddress(imm, "ImmReSizeIMCC");
    scf_t pScf = (scf_t)GetProcAddress(imm, "ImmSetCompositionFontW");
    gcf_t pGcf = (gcf_t)GetProcAddress(imm, "ImmGetCompositionFontW");
    ssp_t pSsp = (ssp_t)GetProcAddress(imm, "ImmSetStatusWindowPos");
    gsp_t pGsp = (gsp_t)GetProcAddress(imm, "ImmGetStatusWindowPos");
    rw_t pRegW = (rw_t)GetProcAddress(imm, "ImmRegisterWordW");
    rw_t pUnregW = (rw_t)GetProcAddress(imm, "ImmUnregisterWordW");
    eic_t pEic = (eic_t)GetProcAddress(imm, "ImmEnumInputContext");
    ium_t pIum = (ium_t)GetProcAddress(imm, "ImmIsUIMessageW");
    cicero_t pCicero = (cicero_t)GetProcAddress(imm, "CtfImmIsCiceroEnabled");
    gcc_t pCreateCtx = (gcc_t)GetProcAddress(imm, "ImmCreateContext");
    dcc_t pDestroyCtx = (dcc_t)GetProcAddress(imm, "ImmDestroyContext");

    /* AION 2 critical export: ImmGetDescriptionW */
    HKL jp_hkl = (HKL)(ULONG_PTR)0xE0010411u;
    WCHAR dwbuf[64] = {0}; char dabuf[64] = {0};
    CHECK(pGdw && pGdw(jp_hkl, NULL, 0) > 0 && pGdw(jp_hkl, dwbuf, 64) > 0, "ImmGetDescriptionW");
    CHECK(pGda && pGda(jp_hkl, dabuf, 64) > 0, "ImmGetDescriptionA");

    HKL inst = pIiw ? pIiw(L"myime.ime", L"My Test IME") : NULL;
    CHECK(inst != NULL, "ImmInstallIMEW");
    if (inst && pGdw) {
        WCHAR d2[64] = {0};
        CHECK(pGdw(inst, d2, 64) > 0 && wcscmp(d2, L"My Test IME") == 0, "ImmInstallIMEW -> ImmGetDescriptionW");
    }

    HANDLE imcc = pCic ? pCic(32) : NULL;
    CHECK(imcc != NULL && pGicSz(imcc) == 32, "ImmCreateIMCC/GetIMCCSize");
    void *ptr = pLic(imcc);
    CHECK(ptr != NULL && pGicLc(imcc) == 1, "ImmLockIMCC/LockCount");
    pUic(imcc);
    CHECK(pGicLc(imcc) == 0, "ImmUnlockIMCC");
    imcc = pRic(imcc, 128);
    CHECK(imcc != NULL && pGicSz(imcc) == 128, "ImmReSizeIMCC");
    CHECK(pDic(imcc) == NULL, "ImmDestroyIMCC");

    HANDLE himc = pCreateCtx();
    LOGFONTW lf = {0}; lf.lfHeight = -18; wcscpy(lf.lfFaceName, L"Consolas");
    CHECK(pScf(himc, &lf), "ImmSetCompositionFontW");
    LOGFONTW lf2 = {0};
    CHECK(pGcf(himc, &lf2) && lf2.lfHeight == -18 && wcscmp(lf2.lfFaceName, L"Consolas") == 0, "ImmGetCompositionFontW");
    POINT sp = { 42, 84 }, sp2 = {0};
    CHECK(pSsp(himc, &sp) && pGsp(himc, &sp2) && sp2.x == 42 && sp2.y == 84, "ImmSet/GetStatusWindowPos");
    CHECK(pRegW(jp_hkl, L"nihon", 1, L"Japan") && pUnregW(jp_hkl, L"nihon", 1, L"Japan"), "ImmRegister/UnregisterWordW");
    g_imc_enum_cnt = 0;
    CHECK(pEic(0, imc_enum_cb, 0) && g_imc_enum_cnt >= 2, "ImmEnumInputContext");
    CHECK(pIum(hwnd, WM_IME_SETCONTEXT, 1, 0) == TRUE && pIum(hwnd, WM_PAINT, 0, 0) == FALSE, "ImmIsUIMessageW");
    CHECK(pCicero && pCicero() == TRUE, "CtfImmIsCiceroEnabled");
    /* H5 regression: ImmDestroyContext while ImmLockIMC is held must not UAF */
    {
        typedef void *(WINAPI *limc_t)(HANDLE);
        typedef BOOL (WINAPI *uimc_t)(HANDLE);
        typedef DWORD (WINAPI *glc_t)(HANDLE);
        limc_t pLockImc = (limc_t)GetProcAddress(imm, "ImmLockIMC");
        uimc_t pUnlockImc = (uimc_t)GetProcAddress(imm, "ImmUnlockIMC");
        glc_t pGetLc = (glc_t)GetProcAddress(imm, "ImmGetIMCLockCount");
        CHECK(pLockImc && pUnlockImc && pGetLc, "ImmLock/UnlockIMC exports");
        if (pLockImc && pUnlockImc && pGetLc) {
            void *ic = pLockImc(himc);
            CHECK(ic != NULL && pGetLc(himc) == 1, "H5 ImmLockIMC");
            CHECK(pDestroyCtx(himc), "H5 ImmDestroyContext while locked");
            /* Win11 26100: destroyed HIMC is immediately invalid for lock/unlock/count */
            CHECK(pLockImc(himc) == NULL, "H5 ImmLockIMC after destroy returns NULL");
            CHECK(pUnlockImc(himc) == FALSE, "H5 ImmUnlockIMC after destroy returns FALSE");
            CHECK(pGetLc(himc) == 0, "H5 ImmGetIMCLockCount after destroy is 0");
            himc = NULL;
        }
    }
    /* H5 sibling: ImmDestroyIMCC while locked */
    {
        HANDLE imcc2 = pCic(32);
        void *p2 = pLic(imcc2);
        CHECK(imcc2 && p2 && pDic(imcc2) == NULL, "H5 sibling ImmDestroyIMCC while locked");
        memset(p2, 0x33, 32);
        CHECK(pUic(imcc2) == FALSE, "H5 sibling ImmUnlockIMCC frees deferred IMCC");
    }
    if (himc) pDestroyCtx(himc);
}

static void test_gdi32(HWND hwnd)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "GetModuleHandle gdi32");
    HDC dc = CreateCompatibleDC(NULL);

    typedef HCOLORSPACE (WINAPI *ccsw_t)(LPLOGCOLORSPACEW);
    typedef BOOL (WINAPI *dcs_t)(HCOLORSPACE);
    typedef HCOLORSPACE (WINAPI *scs_t)(HDC, HCOLORSPACE);
    typedef HCOLORSPACE (WINAPI *gcs_t)(HDC);
    typedef BOOL (WINAPI *glcs_t)(HCOLORSPACE, LPLOGCOLORSPACEW, DWORD);
    typedef BOOL (WINAPI *gar_t)(HDC, SIZE *);
    typedef DWORD (WINAPI *gcp_t)(HDC);
    typedef DEVMODEW *(WINAPI *c2dw_t)(const DEVMODEA *);
    typedef HANDLE (WINAPI *gsfh_t)(LPWSTR, LPDEVMODEW, LPWSTR);
    typedef BOOL (WINAPI *dsfh_t)(HANDLE);
    typedef BOOL (WINAPI *mr_t)(HWND, HRGN);

    ccsw_t pCcs = (ccsw_t)GetProcAddress(gdi, "CreateColorSpaceW");
    dcs_t pDcs = (dcs_t)GetProcAddress(gdi, "DeleteColorSpace");
    scs_t pScs = (scs_t)GetProcAddress(gdi, "SetColorSpace");
    gcs_t pGcs = (gcs_t)GetProcAddress(gdi, "GetColorSpace");
    glcs_t pGlcs = (glcs_t)GetProcAddress(gdi, "GetLogColorSpaceW");
    gar_t pGar = (gar_t)GetProcAddress(gdi, "GetAspectRatioFilterEx");
    gcp_t pGcp = (gcp_t)GetProcAddress(gdi, "GdiGetCodePage");
    c2dw_t pC2dw = (c2dw_t)GetProcAddress(gdi, "GdiConvertToDevmodeW");
    gsfh_t pGsfh = (gsfh_t)GetProcAddress(gdi, "GdiGetSpoolFileHandle");
    dsfh_t pDsfh = (dsfh_t)GetProcAddress(gdi, "GdiDeleteSpoolFileHandle");
    mr_t pMr = (mr_t)GetProcAddress(gdi, "MirrorRgn");

    LOGCOLORSPACEW lcs = {0};
    lcs.lcsSignature = 0x50534F43u;
    lcs.lcsVersion = 0x400;
    lcs.lcsSize = sizeof(lcs);
    lcs.lcsCSType = 0x73524742u; /* LCS_sRGB */
    wcscpy(lcs.lcsFilename, L"sRGB.icm");
    HCOLORSPACE hcs = pCcs ? pCcs(&lcs) : NULL;
    CHECK(hcs != NULL, "CreateColorSpaceW");
    if (hcs) {
        HCOLORSPACE prev = pScs(dc, hcs);
        CHECK(prev != NULL && pGcs(dc) == hcs, "Set/GetColorSpace");
        LOGCOLORSPACEW lcs2 = {0};
        CHECK(pGlcs(hcs, &lcs2, sizeof lcs2) && wcscmp(lcs2.lcsFilename, L"sRGB.icm") == 0, "GetLogColorSpaceW");
        pScs(dc, prev);
        CHECK(pDcs(hcs), "DeleteColorSpace");
    }

    /* Win11 26100 (S147-OPEN-17 / S147-WO-44): (0,0) when ASPECT_FILTERING is off, (1,1) when enabled. */
    SIZE ar = {99, 99};
    CHECK(pGar && pGar(dc, &ar) && ar.cx == 0 && ar.cy == 0, "GetAspectRatioFilterEx default (0,0)");
    DWORD old_mf = SetMapperFlags(dc, 1 /* ASPECT_FILTERING */);
    CHECK(pGar && pGar(dc, &ar) && ar.cx == 1 && ar.cy == 1, "GetAspectRatioFilterEx ASPECT_FILTERING (1,1)");
    SetMapperFlags(dc, old_mf);
    CHECK(pGcp && pGcp(dc) > 0, "GdiGetCodePage");

    DEVMODEA dma = {0};
    strcpy((char *)dma.dmDeviceName, "TestPrinter");
    dma.dmSize = sizeof(dma);
    dma.dmPelsWidth = 1920; dma.dmPelsHeight = 1080;
    DEVMODEW *dmw = pC2dw ? pC2dw(&dma) : NULL;
    CHECK(dmw != NULL && wcscmp(dmw->dmDeviceName, L"TestPrinter") == 0 && dmw->dmPelsWidth == 1920, "GdiConvertToDevmodeW");
    if (dmw) HeapFree(GetProcessHeap(), 0, dmw);

    /* H7 regression: 68-byte DEVMODEA placed right before a PAGE_NOACCESS guard page must not fault */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            BYTE *dm68 = pages + 4096 - 68;
            memset(dm68, 0, 68);
            strcpy((char *)dm68, "Mini68");
            *(WORD *)(dm68 + 36) = 68; /* dmSize = 68 */
            DEVMODEW *dmw68 = pC2dw ? pC2dw((const DEVMODEA *)dm68) : NULL;
            CHECK(dmw68 != NULL && wcscmp(dmw68->dmDeviceName, L"Mini68") == 0, "H7 GdiConvertToDevmodeW 68-byte guard page");
            if (dmw68) HeapFree(GetProcessHeap(), 0, dmw68);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* 585: any dmSize from dmFields on is taken and the result is cut at the same field (Wine gdi32:dc) */
    if (pC2dw) {
        dma.dmSize = 44; dma.dmFields = 0x12345678;
        dmw = pC2dw(&dma);
        CHECK(dmw != NULL && dmw->dmSize == 76 && dmw->dmFields == 0x12345678, "GdiConvertToDevmodeW dmSize 44");
        if (dmw) HeapFree(GetProcessHeap(), 0, dmw);
        dma.dmFields = 0; dma.dmSize = 1024;
        dmw = pC2dw(&dma);
        CHECK(dmw != NULL && dmw->dmSize == sizeof(DEVMODEW) && dmw->dmPelsWidth == 1920, "GdiConvertToDevmodeW dmSize 1024");
        if (dmw) HeapFree(GetProcessHeap(), 0, dmw);
        dma.dmSize = 0; SetLastError(0xdeadbeef);
        CHECK(pC2dw(&dma) == NULL && GetLastError() == 0xdeadbeef, "GdiConvertToDevmodeW dmSize 0");
        dma.dmSize = sizeof(dma);
    }

    /* H3 regression: GetFontFileInfo takes SIZE_T* needed (8 bytes on x64) */
    {
        typedef BOOL (WINAPI *gffi_t)(DWORD, DWORD, void *, SIZE_T, SIZE_T *);
        gffi_t pGffi = (gffi_t)GetProcAddress(gdi, "GetFontFileInfo");
        SIZE_T needed = (SIZE_T)-1;
        CHECK(pGffi && pGffi(0, 0, NULL, 0, &needed) == FALSE && needed == 0, "H3 GetFontFileInfo zeroes full SIZE_T");
    }

    HANDLE sh = pGsfh ? pGsfh((LPWSTR)L"Printer", NULL, (LPWSTR)L"Doc") : NULL;
    CHECK(sh != NULL && pDsfh(sh), "GdiGet/DeleteSpoolFileHandle");

    HRGN rgn = CreateRectRgn(0, 0, 10, 10);
    CHECK(pMr && pMr(hwnd, rgn), "MirrorRgn");
    DeleteObject(rgn);

    /* Windows 11 10.0.26100's gdi32.dll has no such exports (its data: pGdiDevCaps, pGdiSharedHandleTable,
     * pGdiSharedMemory; rows 2002-2004 of tests/win_oracle/q1440 q1440_exports_x64.tsv) */
    SetLastError(0);
    CHECK(GetProcAddress(gdi, "pfnRealizePalette") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND, "pfnRealizePalette");
    SetLastError(0);
    CHECK(GetProcAddress(gdi, "pfnSelectPalette") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND, "pfnSelectPalette");
    DeleteDC(dc);
}

static int g_prop_cnt = 0;
static BOOL CALLBACK prop_cb_w(HWND h, LPWSTR k, HANDLE d, ULONG_PTR lp)
{
    (void)h; (void)k; (void)d; (void)lp;
    g_prop_cnt++;
    return TRUE;
}

static void test_user32(HWND hwnd)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandle user32");

    /* EnumPropsExW */
    SetPropW(hwnd, L"TestProp446", (HANDLE)(ULONG_PTR)0x1234);
    typedef int (WINAPI *epexw_t)(HWND, BOOL (CALLBACK *)(HWND, LPWSTR, HANDLE, ULONG_PTR), LPARAM);
    epexw_t pEpex = (epexw_t)GetProcAddress(u32, "EnumPropsExW");
    g_prop_cnt = 0;
    CHECK(pEpex && pEpex(hwnd, prop_cb_w, 0) != -1 && g_prop_cnt >= 1, "EnumPropsExW");
    RemovePropW(hwnd, L"TestProp446");

    /* Process default layout */
    typedef BOOL (WINAPI *spdl_t)(DWORD);
    typedef BOOL (WINAPI *gpdl_t)(DWORD *);
    spdl_t pSpdl = (spdl_t)GetProcAddress(u32, "SetProcessDefaultLayout");
    gpdl_t pGpdl = (gpdl_t)GetProcAddress(u32, "GetProcessDefaultLayout");
    DWORD lay = 99;
    CHECK(pSpdl && pGpdl && pSpdl(1) && pGpdl(&lay) && lay == 1, "Set/GetProcessDefaultLayout RTL");
    pSpdl(0);

    /* GetWindowWord / SetWindowWord */
    typedef WORD (WINAPI *sww_t)(HWND, int, WORD);
    typedef WORD (WINAPI *gww_t)(HWND, int);
    sww_t pSww = (sww_t)GetProcAddress(u32, "SetWindowWord");
    gww_t pGww = (gww_t)GetProcAddress(u32, "GetWindowWord");
    CHECK(pSww && pGww, "Set/GetWindowWord exports");
    pSww(hwnd, 0, 0xBEEF);
    CHECK(pGww(hwnd, 0) == 0xBEEF, "Set/GetWindowWord roundtrip");
    /* M1 regression: nIndex = INT_MAX must not signed-overflow nIndex + 2 */
    SetLastError(0);
    CHECK(pGww(hwnd, 0x7FFFFFFF) == 0 && GetLastError() == 1413 /* ERROR_INVALID_INDEX */, "M1 GetWindowWord INT_MAX");
    SetLastError(0);
    CHECK(pSww(hwnd, 0x7FFFFFFF, 1) == 0 && GetLastError() == 1413, "M1 SetWindowWord INT_MAX");

    /* M2 regression: SetSystemCursor rejects invalid cursor handle */
    {
        typedef BOOL (WINAPI *ssc_t)(HCURSOR, DWORD);
        ssc_t pSsc = (ssc_t)GetProcAddress(u32, "SetSystemCursor");
        CHECK(pSsc && pSsc((HCURSOR)(ULONG_PTR)0x12345, 32512) == FALSE, "M2 SetSystemCursor rejects bogus handle");
    }

    /* InternalGetWindowText */
    typedef int (WINAPI *igwt_t)(HWND, LPWSTR, int);
    igwt_t pIgwt = (igwt_t)GetProcAddress(u32, "InternalGetWindowText");
    WCHAR tbuf[64] = {0};
    CHECK(pIgwt && pIgwt(hwnd, tbuf, 64) > 0 && wcscmp(tbuf, L"Core446Main") == 0, "InternalGetWindowText");

    /* RegisterShellHookWindow / DeregisterShellHookWindow */
    typedef BOOL (WINAPI *rsh_t)(HWND);
    rsh_t pRegSh = (rsh_t)GetProcAddress(u32, "RegisterShellHookWindow");
    rsh_t pDeregSh = (rsh_t)GetProcAddress(u32, "DeregisterShellHookWindow");
    CHECK(pRegSh && pRegSh(hwnd) && pDeregSh && pDeregSh(hwnd), "Register/DeregisterShellHookWindow");

    /* BroadcastSystemMessageW */
    typedef LONG (WINAPI *bsm_t)(DWORD, LPDWORD, UINT, WPARAM, LPARAM);
    bsm_t pBsm = (bsm_t)GetProcAddress(u32, "BroadcastSystemMessageW");
    DWORD recips = 0x8;
    CHECK(pBsm && pBsm(0x10 /* BSF_POSTMESSAGE */, &recips, WM_NULL, 0, 0) > 0, "BroadcastSystemMessageW");
    /* H4 regression: invalid lpInfo pointer must return -1 cleanly without crashing */
    CHECK(pBsm && pBsm(0x10, (LPDWORD)(ULONG_PTR)0x1000, WM_NULL, 0, 0) == -1, "H4 BroadcastSystemMessageW invalid lpInfo");

    /* SetWindowCompositionAttribute */
    typedef struct { DWORD Attrib; void *pvData; SIZE_T cbData; } WCAD_;
    typedef BOOL (WINAPI *swca_t)(HWND, const WCAD_ *);
    swca_t pSwca = (swca_t)GetProcAddress(u32, "SetWindowCompositionAttribute");
    DWORD dark = 1;
    WCAD_ wcad = { 26, &dark, sizeof dark };
    CHECK(pSwca && pSwca(hwnd, &wcad), "SetWindowCompositionAttribute");

    /* GetKBCodePage, OemKeyScan, WINNLS, Progman/Taskman */
    typedef UINT (WINAPI *gkb_t)(void);
    typedef DWORD (WINAPI *oks_t)(WORD);
    typedef BOOL (WINAPI *we_t)(HWND, BOOL);
    typedef BOOL (WINAPI *wg_t)(HWND);
    typedef HWND (WINAPI *spw_t)(HWND);
    typedef HWND (WINAPI *gpw_t)(void);
    gkb_t pGkb = (gkb_t)GetProcAddress(u32, "GetKBCodePage");
    oks_t pOks = (oks_t)GetProcAddress(u32, "OemKeyScan");
    we_t pWe = (we_t)GetProcAddress(u32, "WINNLSEnableIME");
    wg_t pWg = (wg_t)GetProcAddress(u32, "WINNLSGetEnableStatus");
    spw_t pSpw = (spw_t)GetProcAddress(u32, "SetProgmanWindow");
    gpw_t pGpw = (gpw_t)GetProcAddress(u32, "GetProgmanWindow");
    CHECK(pGkb && pGkb() > 0, "GetKBCodePage");
    CHECK(pOks && pOks('a') != (DWORD)-1, "OemKeyScan('a')");
    CHECK(pWe && pWg && pWe(hwnd, FALSE) == TRUE && pWg(hwnd) == FALSE && pWe(hwnd, TRUE) == FALSE, "WINNLSEnableIME/GetEnableStatus");
    CHECK(pSpw && pGpw && pSpw(hwnd) == hwnd && pGpw() == hwnd, "Set/GetProgmanWindow");

    /* DrawCaption, ExcludeUpdateRgn, PaintDesktop, AlignRects */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 100, 30);
    HGDIOBJ old = SelectObject(dc, bmp);
    typedef BOOL (WINAPI *dc_t)(HWND, HDC, const RECT *, UINT);
    typedef int (WINAPI *eur_t)(HDC, HWND);
    typedef BOOL (WINAPI *pd_t)(HDC);
    typedef BOOL (WINAPI *ar_t)(RECT *, DWORD, DWORD, DWORD);
    dc_t pDc = (dc_t)GetProcAddress(u32, "DrawCaption");
    eur_t pEur = (eur_t)GetProcAddress(u32, "ExcludeUpdateRgn");
    pd_t pPd = (pd_t)GetProcAddress(u32, "PaintDesktop");
    ar_t pAr = (ar_t)GetProcAddress(u32, "AlignRects");
    RECT crc = { 0, 0, 100, 24 };
    CHECK(pDc && pDc(hwnd, dc, &crc, 0x000D), "DrawCaption");
    /* H2 regression: win32u!NtUserDrawCaptionTemp expects UNICODE_STRING* param 6 */
    {
        HMODULE w32u = LoadLibraryA("win32u.dll");
        if (w32u) {
            struct { USHORT Length, MaximumLength; PWSTR Buffer; } us;
            WCHAR raw[4] = { 'A', 'B', 'C', 'D' }; /* intentionally not NUL-terminated */
            us.Length = 4 * sizeof(WCHAR);
            us.MaximumLength = 4 * sizeof(WCHAR);
            us.Buffer = raw;
            typedef BOOL (WINAPI *ntdct_t)(HWND, HDC, const RECT *, HFONT, HICON, const void *, UINT);
            ntdct_t pNtdct = (ntdct_t)GetProcAddress(w32u, "NtUserDrawCaptionTemp");
            CHECK(pNtdct && pNtdct(hwnd, dc, &crc, NULL, NULL, &us, 0x0009 /* DC_ACTIVE|DC_TEXT */), "H2 win32u!NtUserDrawCaptionTemp UNICODE_STRING");
        }
    }
    CHECK(pEur && pEur(dc, hwnd) != ERROR, "ExcludeUpdateRgn");
    CHECK(pPd && pPd(dc), "PaintDesktop");
    RECT rects[2] = { { 10, 10, 110, 110 }, { 110, 10, 210, 110 } };
    CHECK(pAr && pAr(rects, 2, 0, 0) && rects[0].left == 0 && rects[1].left == 100, "AlignRects");
    SelectObject(dc, old); DeleteObject(bmp); DeleteDC(dc);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.cbWndExtra = 16;
    wc.lpszClassName = L"Core446Class";
    RegisterClassW(&wc);

    HWND h1 = CreateWindowExW(0, L"Core446Class", L"Core446Main", WS_OVERLAPPEDWINDOW, 10, 10, 300, 200, NULL, NULL, NULL, NULL);
    HWND h2 = CreateWindowExW(0, L"Core446Class", L"Core446Peer", WS_OVERLAPPEDWINDOW, 20, 20, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(h1 && h2, "CreateWindowExW failed");

    test_richedit_dll("riched20.dll");
    test_richedit_dll("msftedit.dll");
    test_msimg32_usp10_dwmapi(h1, h2);
    test_uxtheme(h1);
    test_comctl32(h1);
    test_imm32(h1);
    test_gdi32(h1);
    test_user32(h1);

    DestroyWindow(h2);
    DestroyWindow(h1);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "P3_UI_CORE_446 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("P3_UI_CORE_446 OK\n");
    return 0;
}
