/*
 * test_fuzz_f28_1440.c: Dual-arch regression tests for Pass-1 Wave F28 Win11 26100 parity (Bugs #106-#111):
 *   #106 src/uxtheme_ext.cpp            : GetThemeTimingFunction/AnimationProperty/AnimationTransform on BUTTON vs Animations,
 *                                         DrawThemeParentBackgroundEx DTPB_USEERASEBKGND bounds check, AllowDarkModeForWindow prev-state
 *   #107 src/xinput.cpp                 : xinput1_4 ords #101 (badflg & async NULL ev -> 160), #104 (NULL -> 160, badidx -> 1167), #109
 *   #108 src/coremessaging.cpp, dplay.cpp: CoreUICallSend(NULL) -> E_INVALIDARG + round-trip; IDirectPlayLobby::RunApplication dwSize -> E_FAIL
 *   #109 src/dinput.cpp                 : IDirectInput8::ConfigureDevices(NULL) -> E_POINTER; EnumEffectsInFile RIFF hardening & round-trip
 *   #110 src/p2_launcher_ui_classes.cpp,
 *        src/msctf.cpp                  : CompCatCacheDaemon Suspend->E_NOTIMPL/Resume->E_FAIL; GetItemFloatingRect->S_FALSE zero rect;
 *                                         ITfRange::ShiftStart/ShiftEnd TS_RUNINFO walking (0-run, PLAIN/HIDDEN/OPAQUE, TF_HF_OBJECT)
 *   #111 src/uiautomation.cpp           : UiaIAccessibleFromProvider hostless/rootless bridge fails without invoking vs hosted bridge works
 */
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <ole2.h>
#include <oleacc.h>
#include <dinput.h>
#include <uxtheme.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void wr32(BYTE *p, DWORD v)
{
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}

/* =====================================================================
 * #106: uxtheme_ext (anim/timing on BUTTON vs Animations, DTPB_USEERASEBKGND, dark-mode #133)
 * ===================================================================== */
static HBRUSH g_ux_br = NULL;
static BOOL g_ux_erase_ret = TRUE;
static BOOL g_ux_erase_paint = FALSE;

static LRESULT CALLBACK f28_ux_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORSTATIC) return (LRESULT)g_ux_br;
    if (m == WM_ERASEBKGND) {
        if (g_ux_erase_ret && g_ux_erase_paint && wp) {
            RECT r = { 0, 0, 12, 12 };
            FillRect((HDC)wp, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
        }
        return g_ux_erase_ret;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_106_uxtheme(void)
{
    HMODULE hUx = LoadLibraryA("uxtheme.dll");
    CHECK(hUx != NULL, "106: LoadLibrary uxtheme");
    if (!hUx) return;

    typedef HANDLE  (WINAPI *fn_otd)(HWND, LPCWSTR);
    typedef HRESULT (WINAPI *fn_ctd)(HANDLE);
    typedef HRESULT (WINAPI *fn_dtpb)(HWND, HDC, DWORD, const RECT *);
    typedef HRESULT (WINAPI *fn_gttf)(HANDLE, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_gtap)(HANDLE, int, int, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_gtat)(HANDLE, int, int, DWORD, void *, DWORD, DWORD *);
    typedef BOOL    (WINAPI *fn_b)(void);
    typedef BOOL    (WINAPI *fn_allow)(HWND, BOOL);
    typedef BOOL    (WINAPI *fn_iswin)(HWND);
    typedef int     (WINAPI *fn_pref)(int);

    fn_otd   pOtd  = (fn_otd)(void *)GetProcAddress(hUx, "OpenThemeData");
    fn_ctd   pCtd  = (fn_ctd)(void *)GetProcAddress(hUx, "CloseThemeData");
    fn_dtpb  pDtpb = (fn_dtpb)(void *)GetProcAddress(hUx, "DrawThemeParentBackgroundEx");
    fn_gttf  pGttf = (fn_gttf)(void *)GetProcAddress(hUx, "GetThemeTimingFunction");
    fn_gtap  pGtap = (fn_gtap)(void *)GetProcAddress(hUx, "GetThemeAnimationProperty");
    fn_gtat  pGtat = (fn_gtat)(void *)GetProcAddress(hUx, "GetThemeAnimationTransform");
    fn_b     p132  = (fn_b)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(132));
    fn_allow p133  = (fn_allow)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(133));
    fn_pref  p135  = (fn_pref)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(135));
    fn_iswin p137  = (fn_iswin)(void *)GetProcAddress(hUx, MAKEINTRESOURCEA(137));
    CHECK(pOtd && pCtd && pDtpb && pGttf && pGtap && pGtat && p132 && p133 && p135 && p137, "106: exports");

    HINSTANCE hinst = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = f28_ux_proc;
    wc.hInstance = hinst;
    wc.lpszClassName = L"TitF28UxCls";
    RegisterClassW(&wc);
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"P", WS_OVERLAPPEDWINDOW, 0, 0, 80, 60, NULL, NULL, hinst, NULL);
    HWND ch  = par ? CreateWindowExW(0, L"STATIC", L"C", WS_CHILD, 0, 0, 40, 30, par, NULL, hinst, NULL) : NULL;
    CHECK(par && ch, "106: windows created");

    if (par && pOtd && pCtd && pGttf && pGtap && pGtat) {
        HANDLE ht_btn = pOtd(par, L"BUTTON");
        CHECK(ht_btn != NULL, "106: OpenThemeData(BUTTON)");
        if (ht_btn) {
            DWORD sz = 77;
            struct { DWORD type; float x0, y0, x1, y1; } tf;
            memset(&tf, 0, sizeof(tf));
            CHECK(pGttf(ht_btn, 2, NULL, 0, &sz) == (HRESULT)0x80070490u && sz == 0, "106: BUTTON timing query -> 0x80070490 sz=0");
            CHECK(pGttf(ht_btn, 2, &tf, sizeof(tf), &sz) == (HRESULT)0x80070490u && sz == 0 && tf.type == 0, "106: BUTTON timing -> 0x80070490");
            DWORD tc = 0;
            CHECK(pGtap(ht_btn, 1, 1, 1, &tc, sizeof(tc), &sz) == (HRESULT)0x80070490u && sz == 4 && tc == 0, "106: BUTTON anim_prop -> 0x80070490 sz=4 tc=0");
            BYTE tr[64] = { 0 };
            CHECK(pGtat(ht_btn, 1, 1, 0, tr, sizeof(tr), &sz) == (HRESULT)0x80070490u && sz == 0, "106: BUTTON anim_xform -> 0x80070490 sz=0");
            pCtd(ht_btn);
        }
        HANDLE ht_an = pOtd(par, L"GLOBALS");
        CHECK(ht_an != NULL, "106: OpenThemeData(GLOBALS)");
        if (ht_an) {
            DWORD sz = 0;
            struct { DWORD type; float x0, y0, x1, y1; } tf;
            memset(&tf, 0, sizeof(tf));
            CHECK(pGttf(ht_an, 2, NULL, 0, &sz) == (HRESULT)0x8007007Au && sz == 20, "106: Animations timing size query");
            CHECK(pGttf(ht_an, 2, &tf, sizeof(tf), &sz) == S_OK && sz == 20 && tf.type == 1, "106: Animations timing ok");
            DWORD tc = 0;
            CHECK(pGtap(ht_an, 1, 1, 1, &tc, sizeof(tc), &sz) == S_OK && sz == 4 && tc == 1, "106: Animations anim_prop ok");
            BYTE tr[64] = { 0 };
            CHECK(pGtat(ht_an, 1, 1, 0, tr, sizeof(tr), &sz) == S_OK && sz == 28, "106: Animations anim_xform ok");
            CHECK(pGtat(ht_an, 1, 1, 99, tr, sizeof(tr), &sz) == (HRESULT)0x80070490u, "106: Animations anim_xform OOR");
            pCtd(ht_an);
        }
    }

    if (ch && pDtpb) {
        HDC mdc = CreateCompatibleDC(NULL);
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -24;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        DWORD *px = NULL;
        HBITMAP dib = mdc ? CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0) : NULL;
        HGDIOBJ old = (mdc && dib) ? SelectObject(mdc, dib) : NULL;
        if (mdc && dib && px) {
            RECT rc = { 0, 0, 32, 24 };
            g_ux_br = CreateSolidBrush(RGB(0x11, 0x22, 0xCC));
            CHECK(pDtpb(ch, mdc, 0x2, &rc) == S_OK && (px[0] & 0xFFFFFFu) == 0x001122CCu, "106: DTPB_USECTLCOLORSTATIC");
            DeleteObject(g_ux_br); g_ux_br = NULL;
            CHECK(pDtpb(ch, mdc, 0x2, &rc) == S_FALSE, "106: DTPB_USECTLCOLORSTATIC NULL brush -> S_FALSE");

            /* Preserve caller DC bounds state across DTPB_USEERASEBKGND */
            RECT seed_rc = { 2, 3, 10, 11 };
            SetBoundsRect(mdc, &seed_rc, DCB_RESET | DCB_ACCUMULATE | DCB_ENABLE);
            g_ux_erase_ret = TRUE; g_ux_erase_paint = FALSE;
            CHECK(pDtpb(ch, mdc, 0x4, &rc) == S_FALSE, "106: DTPB_USEERASEBKGND unpainted -> S_FALSE");
            RECT after_rc = { 0 };
            UINT bst = GetBoundsRect(mdc, &after_rc, 0);
            CHECK(bst == DCB_SET && after_rc.left == 2 && after_rc.top == 3 && after_rc.right == 10 && after_rc.bottom == 11,
                  "106: DTPB_USEERASEBKGND preserved DC bounds st=%u (%ld,%ld,%ld,%ld)",
                  bst, after_rc.left, after_rc.top, after_rc.right, after_rc.bottom);

            g_ux_erase_ret = TRUE; g_ux_erase_paint = TRUE;
            CHECK(pDtpb(ch, mdc, 0x4, &rc) == S_OK, "106: DTPB_USEERASEBKGND painted -> S_OK");
            g_ux_erase_ret = FALSE; g_ux_erase_paint = FALSE;
            CHECK(pDtpb(ch, mdc, 0x4, &rc) == S_FALSE, "106: DTPB_USEERASEBKGND FALSE -> S_FALSE");
            SelectObject(mdc, old);
        }
        if (dib) DeleteObject(dib);
        if (mdc) DeleteDC(mdc);

        /* Review fix #4: DTPB_USEERASEBKGND on a metafile DC (no bounds tracking) falls back to WM_ERASEBKGND return */
        HDC mf = CreateMetaFileW(NULL);
        if (mf) {
            RECT mrc = { 0, 0, 16, 16 };
            g_ux_erase_ret = TRUE; g_ux_erase_paint = FALSE;
            CHECK(pDtpb(ch, mf, 0x4, &mrc) == S_OK, "106: DTPB_USEERASEBKGND metafile TRUE -> S_OK");
            g_ux_erase_ret = FALSE;
            CHECK(pDtpb(ch, mf, 0x4, &mrc) == S_FALSE, "106: DTPB_USEERASEBKGND metafile FALSE -> S_FALSE");
            HMETAFILE hmf = CloseMetaFile(mf);
            if (hmf) DeleteMetaFile(hmf);
        }
    }

    if (par && p132 && p133 && p135 && p137) {
        int prev = p135(2 /* ForceDark */);
        CHECK(p132() == TRUE, "106: ShouldAppsUseDarkMode ForceDark");
        CHECK(p137(par) == FALSE, "106: IsDarkModeAllowedForWindow initially FALSE");
        CHECK(p133(par, TRUE) == FALSE, "106: AllowDarkModeForWindow 1st call returns prev=FALSE");
        CHECK(p137(par) == TRUE, "106: IsDarkModeAllowedForWindow after allow -> TRUE");
        CHECK(p133(par, TRUE) == TRUE, "106: AllowDarkModeForWindow 2nd call returns prev=TRUE");
        CHECK(p133(par, FALSE) == TRUE, "106: AllowDarkModeForWindow(FALSE) returns prev=TRUE");
        CHECK(p137(par) == FALSE, "106: IsDarkModeAllowedForWindow after disallow -> FALSE");
        CHECK(p133(NULL, TRUE) == FALSE, "106: AllowDarkModeForWindow(NULL) -> FALSE");
        p135(prev);
    }

    if (ch) DestroyWindow(ch);
    if (par) DestroyWindow(par);
    UnregisterClassW(wc.lpszClassName, hinst);
    FreeLibrary(hUx);
}

/* =====================================================================
 * #107: xinput1_4 ordinals #101, #102, #104, #109
 * ===================================================================== */
static void test_107_xinput(void)
{
    HMODULE hXi = LoadLibraryA("xinput1_4.dll");
    CHECK(hXi != NULL, "107: LoadLibrary xinput1_4");
    if (!hXi) return;

    typedef DWORD (WINAPI *fn_x101)(DWORD, DWORD, void *);
    typedef DWORD (WINAPI *fn_x102)(DWORD);
    typedef DWORD (WINAPI *fn_x104)(DWORD, void *);
    typedef DWORD (WINAPI *fn_x109)(DWORD, void *);
    fn_x101 p101 = (fn_x101)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(101));
    fn_x102 p102 = (fn_x102)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(102));
    fn_x104 p104 = (fn_x104)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(104));
    fn_x109 p109 = (fn_x109)(void *)GetProcAddress(hXi, MAKEINTRESOURCEA(109));
    CHECK(p101 && p102 && p104 && p109, "107: xinput ordinals present");

    BYTE buf[16] = { 0 };
    if (p101) {
        CHECK(p101(4, 1, NULL) == ERROR_BAD_ARGUMENTS, "107: #101 badidx -> 160");
        CHECK(p101(0, 2, NULL) == ERROR_BAD_ARGUMENTS, "107: #101 badflg -> 160");
        CHECK(p101(3, 1, NULL) == ERROR_BAD_ARGUMENTS, "107: #101 async NULL ev -> 160");
        CHECK(p101(3, 0, NULL) == ERROR_DEVICE_NOT_CONNECTED, "107: #101 sync slot3 -> 1167");
        CHECK(p101(3, 1, buf)  == ERROR_DEVICE_NOT_CONNECTED, "107: #101 async non-NULL ev slot3 -> 1167");
    }
    if (p102) {
        CHECK(p102(4) == ERROR_BAD_ARGUMENTS, "107: #102 badidx -> 160");
        CHECK(p102(3) == ERROR_DEVICE_NOT_CONNECTED, "107: #102 slot3 -> 1167");
    }
    if (p104) {
        CHECK(p104(4, buf)  == ERROR_DEVICE_NOT_CONNECTED, "107: #104 badidx -> 1167");
        CHECK(p104(3, NULL) == ERROR_BAD_ARGUMENTS, "107: #104 NULL -> 160");
        CHECK(p104(4, NULL) == ERROR_BAD_ARGUMENTS, "107: #104 badidx+NULL -> 160");
        CHECK(p104(3, buf)  == ERROR_DEVICE_NOT_CONNECTED, "107: #104 slot3 -> 1167");
    }
    if (p109) {
        CHECK(p109(0, NULL) == ERROR_BAD_ARGUMENTS, "107: #109 NULL -> 160");
        CHECK(p109(4, buf)  == ERROR_BAD_ARGUMENTS, "107: #109 badidx -> 160");
        CHECK(p109(3, buf)  == ERROR_DEVICE_NOT_CONNECTED, "107: #109 slot3 -> 1167");
    }
    FreeLibrary(hXi);
}

/* =====================================================================
 * #108: CoreUICallSend + IDirectPlayLobby::RunApplication
 * ===================================================================== */
static void test_108_coreui_dplay(void)
{
    HMODULE hCm = LoadLibraryA("coremessaging.dll");
    CHECK(hCm != NULL, "108: LoadLibrary coremessaging");
    if (hCm) {
        typedef HRESULT (WINAPI *fn_cuc)(void **);
        typedef HRESULT (__cdecl *fn_ep)(void *, void **);
        typedef HRESULT (__cdecl *fn_send)(void *, const void *, DWORD);
        typedef HRESULT (__cdecl *fn_recv)(void *, void *, DWORD, DWORD *);
        fn_cuc  pCreate = (fn_cuc)(void *)GetProcAddress(hCm, "CoreUICreate");
        fn_ep   pEp     = (fn_ep)(void *)GetProcAddress(hCm, "CoreUICallCreateEndpointHost");
        fn_send pSend   = (fn_send)(void *)GetProcAddress(hCm, "CoreUICallSend");
        fn_send pSendV  = (fn_send)(void *)GetProcAddress(hCm, "CoreUICallSendVaList");
        fn_recv pRecv   = (fn_recv)(void *)GetProcAddress(hCm, "CoreUICallReceive");
        CHECK(pCreate && pEp && pSend && pSendV && pRecv, "108: CoreUI exports");
        if (pSend && pSendV) {
            CHECK(pSend(NULL, "hi", 2) == E_INVALIDARG, "108: CoreUICallSend(NULL) -> E_INVALIDARG");
            CHECK(pSendV(NULL, "hi", 2) == E_INVALIDARG, "108: CoreUICallSendVaList(NULL) -> E_INVALIDARG");
        }
        if (pCreate && pEp && pSend && pRecv) {
            IUnknown *sess = NULL, *ep = NULL;
            CHECK(pCreate((void **)&sess) == S_OK && sess, "108: CoreUICreate");
            if (sess) {
                CHECK(pEp(sess, (void **)&ep) == S_OK && ep, "108: CoreUICallCreateEndpointHost");
                if (ep) {
                    const char msg[] = "F28Payload";
                    char rx[32] = { 0 };
                    DWORD got = 0;
                    CHECK(pSend(ep, msg, (DWORD)sizeof(msg)) == S_OK, "108: CoreUICallSend valid");
                    CHECK(pRecv(ep, rx, sizeof(rx), &got) == S_OK && got == sizeof(msg) && strcmp(rx, msg) == 0,
                          "108: CoreUICallReceive round-trip");
                    IUnknown_Release(ep);
                }
                IUnknown_Release(sess);
            }
        }
        FreeLibrary(hCm);
    }

    HMODULE hDp = LoadLibraryA("dplayx.dll");
    CHECK(hDp != NULL, "108: LoadLibrary dplayx");
    if (hDp) {
        typedef HRESULT (WINAPI *dplc_t)(const GUID *, void **, void *, void *, DWORD);
        dplc_t pDplc = (dplc_t)(void *)GetProcAddress(hDp, "DirectPlayLobbyCreateW");
        void *dpl = NULL;
        CHECK(pDplc && pDplc(NULL, &dpl, NULL, NULL, 0) == S_OK && dpl, "108: DirectPlayLobbyCreateW");
        if (dpl) {
            typedef HRESULT (WINAPI *runapp_t)(void *, DWORD, DWORD *, void *, HANDLE);
            void **vt = *(void ***)dpl;
            runapp_t pRun = (runapp_t)vt[10];
            struct { DWORD sz, fl; void *sd, *pn; GUID sp; void *ad; DWORD adsz; } dpc;
            memset(&dpc, 0, sizeof(dpc));
            DWORD app_id = 0;
            dpc.sz = (DWORD)(sizeof(dpc) - sizeof(void *));
            CHECK(pRun(dpl, 0, &app_id, &dpc, NULL) == E_FAIL, "108: RunApplication undersized dwSize -> E_FAIL");
            dpc.sz = (DWORD)(sizeof(dpc) + 8);
            CHECK(pRun(dpl, 0, &app_id, &dpc, NULL) == E_FAIL, "108: RunApplication oversized dwSize -> E_FAIL");
            dpc.sz = (DWORD)sizeof(dpc);
            CHECK(pRun(dpl, 0, &app_id, &dpc, NULL) == E_INVALIDARG, "108: RunApplication NULL lpSessionDesc -> E_INVALIDARG");
            BYTE sdesc[80] = { 0 };
            sdesc[24] = 0x42;
            dpc.sd = sdesc;
            CHECK(pRun(dpl, 0, &app_id, &dpc, NULL) == (HRESULT)0x88770078u, "108: RunApplication unknown app -> DPERR_UNKNOWNAPPLICATION");
            ((IUnknown *)dpl)->lpVtbl->Release((IUnknown *)dpl);
        }
        FreeLibrary(hDp);
    }
}

/* =====================================================================
 * #109: DirectInput8 ConfigureDevices(NULL) & EnumEffectsInFile RIFF hardening
 * ===================================================================== */
static const GUID kIID_IDirectInput8W_   = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kGUID_SysKeyboard_     = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kGUID_ConstantForce_   = { 0x13541C20, 0x8E33, 0x11D0, { 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35 } };
static const GUID kGUID_Sine_            = { 0x13541C23, 0x8E33, 0x11D0, { 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35 } };

typedef struct { int count; int stop_after; char first[64]; } F28FfeCtx;
static BOOL CALLBACK f28_ffe_cb(LPCDIFILEEFFECT fe, LPVOID ref)
{
    F28FfeCtx *c = (F28FfeCtx *)ref;
    if (c->count == 0 && fe) lstrcpynA(c->first, fe->szFriendlyName, sizeof(c->first));
    c->count++;
    return (c->stop_after > 0 && c->count >= c->stop_after) ? DIENUM_STOP : DIENUM_CONTINUE;
}

static BOOL write_blob_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok;
}

static void test_109_dinput(const WCHAR *tdir)
{
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    CHECK(hDi != NULL, "109: LoadLibrary dinput8");
    if (!hDi) return;

    typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    fn_di8c pDi8c = (fn_di8c)(void *)GetProcAddress(hDi, "DirectInput8Create");
    IDirectInput8W *di = NULL;
    CHECK(pDi8c && pDi8c(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &kIID_IDirectInput8W_, (void **)&di, NULL) == DI_OK && di,
          "109: DirectInput8Create");
    if (!di) { FreeLibrary(hDi); return; }

    CHECK(IDirectInput8_ConfigureDevices(di, NULL, NULL, 0, NULL) == E_POINTER, "109: ConfigureDevices(NULL) -> E_POINTER");
    DICONFIGUREDEVICESPARAMSW cdp;
    memset(&cdp, 0, sizeof(cdp));
    CHECK(IDirectInput8_ConfigureDevices(di, NULL, &cdp, 0, NULL) == DIERR_INVALIDPARAM, "109: ConfigureDevices(bad dwSize)");
    cdp.dwSize = sizeof(cdp);
    CHECK(IDirectInput8_ConfigureDevices(di, NULL, &cdp, 0, NULL) == DIERR_UNSUPPORTED, "109: ConfigureDevices(valid) -> DIERR_UNSUPPORTED");

    IDirectInputDevice8W *kb = NULL;
    CHECK(IDirectInput8_CreateDevice(di, &kGUID_SysKeyboard_, &kb, NULL) == DI_OK && kb, "109: CreateDevice keyboard");
    if (kb) {
        WCHAR fp[MAX_PATH];
        _snwprintf(fp, MAX_PATH, L"%ls\\rt.ffe", tdir);
        DWORD ax[1] = { 0 }; LONG dir[1] = { 0 };
        DIENVELOPE env = { sizeof(env), 1000, 50000, 200, 25000 };
        DICONSTANTFORCE cf = { 4000 };
        DIPERIODIC per = { 3000, 0, 0, 50000 };
        DIEFFECT e0 = { sizeof(e0), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 200000, 0, 8000, DIEB_NOTRIGGER, 0, 1, ax, dir, &env, sizeof(cf), &cf, 0 };
        DIEFFECT e1 = { sizeof(e1), DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 150000, 0, 9000, DIEB_NOTRIGGER, 0, 1, ax, dir, NULL, sizeof(per), &per, 0 };
        DIFILEEFFECT fes[2];
        memset(fes, 0, sizeof(fes));
        fes[0].dwSize = sizeof(DIFILEEFFECT); fes[0].GuidEffect = kGUID_ConstantForce_; fes[0].lpDiEffect = &e0; strcpy(fes[0].szFriendlyName, "F28Kick");
        fes[1].dwSize = sizeof(DIFILEEFFECT); fes[1].GuidEffect = kGUID_Sine_;          fes[1].lpDiEffect = &e1; strcpy(fes[1].szFriendlyName, "F28Wave");

        CHECK(IDirectInputDevice8_WriteEffectToFile(kb, fp, 2, fes, 0) == DI_OK, "109: WriteEffectToFile 2 effects");
        F28FfeCtx fc = { 0, 0, { 0 } };
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fc, 0) == DI_OK && fc.count == 2 && strcmp(fc.first, "F28Kick") == 0,
              "109: EnumEffectsInFile roundtrip n=%d first=%s", fc.count, fc.first);
        F28FfeCtx fs = { 0, 1, { 0 } };
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fs, 0) == DI_OK && fs.count == 1, "109: EnumEffectsInFile DIENUM_STOP");

        /* Missing file vs missing dir */
        WCHAR nofile[MAX_PATH], nodir[MAX_PATH];
        _snwprintf(nofile, MAX_PATH, L"%ls\\missing_f28.ffe", tdir);
        _snwprintf(nodir, MAX_PATH, L"%ls\\no_such_dir_f28\\x.ffe", tdir);
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, nofile, f28_ffe_cb, &fc, 0) == (HRESULT)0x80070002u, "109: missing file -> 0x80070002");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, nodir, f28_ffe_cb, &fc, 0) == (HRESULT)0x80070003u, "109: missing dir -> 0x80070003");

        /* RIFF hardening: reject FORM, truncated sub-chunk, and bad env_flag */
        BYTE form_blob[12] = { 'F','O','R','M', 4,0,0,0, 'F','O','R','C' };
        CHECK(write_blob_w(fp, form_blob, sizeof(form_blob)), "109: write FORM");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fc, 0) == DIERR_INVALIDPARAM, "109: FORM rejected");

        BYTE trunc_sub[24] = { 'R','I','F','F', 16,0,0,0, 'F','O','R','C', 'L','I','S','T', 99,0,0,0, 'e','f','c','t' };
        CHECK(write_blob_w(fp, trunc_sub, sizeof(trunc_sub)), "109: write trunc sub");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fc, 0) == DIERR_INVALIDPARAM, "109: truncated LIST rejected");

        /* Valid LIST/efcl -> LIST/eff  container accepted */
        BYTE efcl[12 + 8 + 4 + 8 + 4 + 8 + 56];
        memset(efcl, 0, sizeof(efcl));
        memcpy(efcl + 0, "RIFF", 4); wr32(efcl + 4, (DWORD)(sizeof(efcl) - 8)); memcpy(efcl + 8, "FORC", 4);
        memcpy(efcl + 12, "LIST", 4); wr32(efcl + 16, (DWORD)(sizeof(efcl) - 20)); memcpy(efcl + 20, "efcl", 4);
        memcpy(efcl + 24, "LIST", 4); wr32(efcl + 28, (DWORD)(sizeof(efcl) - 32)); memcpy(efcl + 32, "eff ", 4);
        memcpy(efcl + 36, "data", 4); wr32(efcl + 40, 56);
        memcpy(efcl + 44, &kGUID_ConstantForce_, 16);
        CHECK(write_blob_w(fp, efcl, sizeof(efcl)), "109: write efcl/eff");
        F28FfeCtx fe2 = { 0, 0, { 0 } };
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fe2, 0) == DI_OK && fe2.count == 1,
              "109: LIST efcl/eff parsed n=%d", fe2.count);

        /* Bad env_flag (>1) inside data chunk rejected */
        wr32(efcl + 44 + 52, 7);
        CHECK(write_blob_w(fp, efcl, sizeof(efcl)), "109: write bad env_flag");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fe2, 0) == DIERR_INVALIDPARAM,
              "109: bad env_flag rejected");

        /* Review fix #5: truncated "data" chunk (<56 bytes) & truncated "LIST" chunk (<4 bytes) rejected */
        BYTE short_data[12 + 8 + 4 + 8 + 16];
        memset(short_data, 0, sizeof(short_data));
        memcpy(short_data + 0, "RIFF", 4); wr32(short_data + 4, (DWORD)(sizeof(short_data) - 8)); memcpy(short_data + 8, "FORC", 4);
        memcpy(short_data + 12, "LIST", 4); wr32(short_data + 16, (DWORD)(sizeof(short_data) - 20)); memcpy(short_data + 20, "efct", 4);
        memcpy(short_data + 24, "data", 4); wr32(short_data + 28, 16);
        CHECK(write_blob_w(fp, short_data, sizeof(short_data)), "109: write short data chunk");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fe2, 0) == DIERR_INVALIDPARAM,
              "109: truncated data chunk (<56B) rejected");

        BYTE short_list[12 + 8 + 2];
        memset(short_list, 0, sizeof(short_list));
        memcpy(short_list + 0, "RIFF", 4); wr32(short_list + 4, (DWORD)(sizeof(short_list) - 8)); memcpy(short_list + 8, "FORC", 4);
        memcpy(short_list + 12, "LIST", 4); wr32(short_list + 16, 2);
        CHECK(write_blob_w(fp, short_list, sizeof(short_list)), "109: write short LIST chunk");
        CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, fp, f28_ffe_cb, &fe2, 0) == DIERR_INVALIDPARAM,
              "109: truncated LIST chunk (<4B) rejected");

        DeleteFileW(fp);
        IDirectInputDevice8_Release(kb);
    }
    IDirectInput8_Release(di);
    FreeLibrary(hDi);
}

/* =====================================================================
 * #110: CompCatCacheDaemon + MSCTF LangBarItemMgr + ITfRange TS_RUNINFO
 * ===================================================================== */
static const GUID kCLSID_CompCatCacheDaemon_ = { 0x8C7461EF, 0x2B13, 0x11D2, { 0xBE,0x35,0x30,0x78,0x30,0x2C,0x20,0x30 } };
static const GUID kIID_IRunnableTask_        = { 0x85788D00, 0x6807, 0x11D0, { 0xB8,0x10,0x00,0xC0,0x4F,0xD7,0x06,0xEC } };
static const GUID kIID_ITextStoreACP_        = { 0x28888FE3, 0xC2A0, 0x483A, { 0xA3,0xEA,0x8C,0xB1,0xCE,0x51,0xFF,0x3D } };
static const GUID kIID_ITfEditSession_       = { 0xAA80E803, 0x2021, 0x11D2, { 0x93,0xE0,0x00,0x60,0xB0,0x67,0xB8,0x6E } };
static const GUID kIID_ITfLangBarItem_       = { 0x73540D69, 0xEDEB, 0x4EE9, { 0x96,0xC9,0x23,0xAA,0x30,0xB2,0x59,0x16 } };
static const GUID kGUID_F28_LbItem_          = { 0xF2800001, 0x1440, 0x4000, { 0x80,0x00,0x00,0x00,0x00,0x00,0xF2,0x81 } };

typedef struct { ULONG uCount; DWORD type; } F28RunInfo;
typedef struct { LONG acpStart, acpOldEnd, acpNewEnd; } F28TextChange;
typedef struct { DWORD dwDynamicFlags, dwStaticFlags; } F28TsStatus;
typedef struct F28Acp F28Acp;
typedef struct {
    HRESULT (WINAPI *QI)(F28Acp *, REFIID, void **);
    ULONG   (WINAPI *AR)(F28Acp *);
    ULONG   (WINAPI *RL)(F28Acp *);
    HRESULT (WINAPI *AdviseSink)(F28Acp *, REFIID, IUnknown *, DWORD);
    HRESULT (WINAPI *UnadviseSink)(F28Acp *, IUnknown *);
    HRESULT (WINAPI *RequestLock)(F28Acp *, DWORD, HRESULT *);
    HRESULT (WINAPI *GetStatus)(F28Acp *, F28TsStatus *);
    void *s7, *s8, *s9;
    HRESULT (WINAPI *GetText)(F28Acp *, LONG, LONG, WCHAR *, ULONG, ULONG *, F28RunInfo *, ULONG, ULONG *, LONG *);
    HRESULT (WINAPI *SetText)(F28Acp *, DWORD, LONG, LONG, const WCHAR *, ULONG, F28TextChange *);
    void *s12, *s13, *s14, *s15, *s16, *s17, *s18, *s19, *s20, *s21, *s22;
    HRESULT (WINAPI *GetEndACP)(F28Acp *, LONG *);
} F28AcpVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    void *a, *b, *c, *d, *e;
    HRESULT (WINAPI *OnLockGranted)(void *, DWORD);
} F28SinkVtbl;

struct F28Acp {
    const F28AcpVtbl *lpVtbl;
    struct { const F28SinkVtbl *lpVtbl; } *sink;
    WCHAR text[128];
    LONG len;
    int mode; /* 0 = no runs, 1 = PLAIN/HIDDEN/OPAQUE, 2 = throw GetEndACP, 3 = throw GetText iter 2, 4 = HIDDEN+OPAQUE only */
    LONG refs;
    int get_calls;
};

static HRESULT WINAPI fa_qi(F28Acp *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ITextStoreACP_)) {
        InterlockedIncrement(&t->refs);
        *o = t; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fa_ar(F28Acp *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI fa_rl(F28Acp *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI fa_adv(F28Acp *t, REFIID r, IUnknown *p, DWORD m) {
    (void)m; void *sk = NULL;
    if (!p || FAILED(p->lpVtbl->QueryInterface(p, r, &sk)) || !sk) return E_NOINTERFACE;
    if (t->sink) ((IUnknown *)t->sink)->lpVtbl->Release((IUnknown *)t->sink);
    t->sink = sk; return S_OK;
}
static HRESULT WINAPI fa_unadv(F28Acp *t, IUnknown *p) {
    (void)p; if (t->sink) { ((IUnknown *)t->sink)->lpVtbl->Release((IUnknown *)t->sink); t->sink = NULL; } return S_OK;
}
static HRESULT WINAPI fa_lock(F28Acp *t, DWORD f, HRESULT *phr) {
    *phr = t->sink ? t->sink->lpVtbl->OnLockGranted(t->sink, f) : S_OK; return S_OK;
}
static HRESULT WINAPI fa_stat(F28Acp *t, F28TsStatus *s) { (void)t; s->dwDynamicFlags = 0; s->dwStaticFlags = 0; return S_OK; }
static HRESULT WINAPI fa_get(F28Acp *t, LONG s, LONG e, WCHAR *out, ULONG cchMax, ULONG *pcch,
                             F28RunInfo *ri, ULONG cRi, ULONG *pcRi, LONG *pNext)
{
    t->get_calls++;
    if (pcRi) *pcRi = 0;
    if (e < 0 || e > t->len) e = t->len;
    if (s < 0) s = 0;
    if (s > e) s = e;
    ULONG avail = (ULONG)(e - s);
    ULONG take = avail < cchMax ? avail : cchMax;
    if (out && take) memcpy(out, t->text + s, take * sizeof(WCHAR));
    if (pcch) *pcch = take;
    if (t->mode == 3 && ri && cRi > 0 && avail > 0) {
        /* Throw SEH on 2nd backward-scan GetText iteration after segs already grew */
        if (t->get_calls >= 3) RaiseException(0xE0F28002u, 0, 0, NULL);
        ri[0].uCount = 1;
        ri[0].type = 0;
        if (pcRi) *pcRi = 1;
        if (pNext) *pNext = s + 1;
        return S_OK;
    }
    if (t->mode == 4 && ri && cRi > 0 && avail > 0) {
        /* 0..3 HIDDEN, 3..4 OPAQUE */
        ULONG n = 0;
        LONG p = s;
        while (p < e && n < cRi) {
            DWORD ty = (p < 3) ? 1u : 2u;
            LONG seg_end = (p < 3 && e > 3) ? 3 : e;
            ri[n].uCount = (ULONG)(seg_end - p);
            ri[n].type = ty;
            n++; p = seg_end;
        }
        if (pcRi) *pcRi = n;
        if (pNext) *pNext = p;
        return S_OK;
    }
    if (t->mode == 1 && ri && cRi > 0 && avail > 0) {
        /* Layout for "He[HID]l\xFFo": 0..2 PLAIN, 2..5 HIDDEN, 5..6 PLAIN, 6..7 OPAQUE, 7..end PLAIN */
        ULONG n = 0;
        LONG p = s;
        while (p < e && n < cRi) {
            DWORD ty = 0;
            LONG seg_end = e;
            if (p < 2)      { ty = 0; seg_end = e < 2 ? e : 2; }
            else if (p < 5) { ty = 1; seg_end = e < 5 ? e : 5; }
            else if (p < 6) { ty = 0; seg_end = e < 6 ? e : 6; }
            else if (p < 7) { ty = 2; seg_end = e < 7 ? e : 7; }
            else            { ty = 0; seg_end = e; }
            ri[n].uCount = (ULONG)(seg_end - p);
            ri[n].type = ty;
            n++;
            p = seg_end;
        }
        if (pcRi) *pcRi = n;
        if (pNext) *pNext = p;
        return S_OK;
    }
    if (pNext) *pNext = s + (LONG)take;
    return S_OK;
}
static HRESULT WINAPI fa_set(F28Acp *t, DWORD f, LONG s, LONG e, const WCHAR *in, ULONG cch, F28TextChange *tc)
{
    (void)f;
    if (s < 0) s = 0; if (e > t->len) e = t->len; if (s > e) s = e;
    LONG tail = t->len - e;
    if (s + (LONG)cch + tail >= 127) return E_OUTOFMEMORY;
    memmove(t->text + s + cch, t->text + e, (size_t)(tail + 1) * sizeof(WCHAR));
    if (cch) memcpy(t->text + s, in, cch * sizeof(WCHAR));
    t->len = s + (LONG)cch + tail; t->text[t->len] = 0;
    if (tc) { tc->acpStart = s; tc->acpOldEnd = e; tc->acpNewEnd = s + (LONG)cch; }
    return S_OK;
}
static HRESULT WINAPI fa_end(F28Acp *t, LONG *p)
{
    if (t->mode == 2) RaiseException(0xE0F28001u, 0, 0, NULL);
    *p = t->len; return S_OK;
}
static const F28AcpVtbl g_fa_vtbl = {
    fa_qi, fa_ar, fa_rl, fa_adv, fa_unadv, fa_lock, fa_stat, NULL, NULL, NULL,
    fa_get, fa_set, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, fa_end
};

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *GetText)(void *, DWORD, DWORD, WCHAR *, ULONG, ULONG *);
    HRESULT (WINAPI *SetText)(void *, DWORD, DWORD, const WCHAR *, LONG);
    void *a, *b, *c;
    HRESULT (WINAPI *ShiftStart)(void *, DWORD, LONG, LONG *, const void *);
    HRESULT (WINAPI *ShiftEnd)(void *, DWORD, LONG, LONG *, const void *);
    void *s10, *s11, *s12, *s13, *s14, *s15, *s16, *s17, *s18, *s19, *s20, *s21, *s22, *s23, *s24;
    HRESULT (WINAPI *GetExtent)(void *, LONG *, LONG *);
} F28RangeVtbl;

static DWORD g_f28_veh_tid = 0;
static volatile LONG g_f28_veh_armed = 0;
static volatile DWORD g_f28_exc_code = 0;
static jmp_buf g_f28_jmp;
static LONG CALLBACK f28_veh_catch(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_f28_veh_armed && GetCurrentThreadId() == g_f28_veh_tid &&
        (c == 0xE0F28001u || c == 0xE0F28002u || c == 0xE0F28003u || c == 0xE0F28004u)) {
        g_f28_veh_armed = 0;
        g_f28_exc_code = c;
        longjmp(g_f28_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct F28CtxVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AR)(void *);
    ULONG   (WINAPI *RL)(void *);
    HRESULT (WINAPI *RequestEditSession)(void *, DWORD, void *, DWORD, HRESULT *);
    void *a, *b, *c;
    HRESULT (WINAPI *GetStart)(void *, DWORD, void **);
} F28CtxVtbl;

typedef struct F28Sess F28Sess;
typedef struct {
    HRESULT (WINAPI *QI)(F28Sess *, REFIID, void **);
    ULONG   (WINAPI *AR)(F28Sess *);
    ULONG   (WINAPI *RL)(F28Sess *);
    HRESULT (WINAPI *DoEditSession)(F28Sess *, DWORD);
} F28SessVtbl;
struct F28Sess { const F28SessVtbl *lpVtbl; struct { const F28CtxVtbl *lpVtbl; } *ctx; F28Acp *acp; int mode; };
static HRESULT WINAPI fs_qi(F28Sess *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ITfEditSession_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_ar(F28Sess *t) { (void)t; return 1; }
static HRESULT WINAPI fs_do(F28Sess *t, DWORD ec)
{
    struct { const F28RangeVtbl *lpVtbl; } *r = NULL;
    CHECK(t->ctx->lpVtbl->GetStart(t->ctx, ec, (void **)&r) == S_OK && r, "110: GetStart");
    if (!r) return E_FAIL;
    LONG sh = 99;
    if (t->mode == 0) {
        /* Zero-run mock: ShiftEnd/ShiftStart shift by 0, SetText inserts at [0,0] */
        CHECK(r->lpVtbl->ShiftEnd(r, ec, 5, &sh, NULL) == S_OK && sh == 0, "110: zero-run ShiftEnd sh=%ld", sh);
        CHECK(r->lpVtbl->ShiftStart(r, ec, 2, &sh, NULL) == S_OK && sh == 0, "110: zero-run ShiftStart sh=%ld", sh);
        CHECK(r->lpVtbl->SetText(r, ec, 0, L"AB", 2) == S_OK, "110: zero-run SetText");
        CHECK(wcscmp(t->acp->text, L"ABHello TSF World") == 0, "110: zero-run text='%ls'", t->acp->text);
    } else if (t->mode == 1) {
        /* PLAIN(0..2) + HIDDEN(2..5) + PLAIN(5..6) + OPAQUE(6..7) + PLAIN(7..10) */
        struct { void *pHaltRange; int aHaltPos; DWORD dwFlags; } halt_obj = { NULL, 0, 1 /* TF_HF_OBJECT */ };
        /* Shifting +3 visible chars skips HIDDEN(2..5) and lands at 6 (just before OPAQUE) */
        CHECK(r->lpVtbl->ShiftEnd(r, ec, 5, &sh, &halt_obj) == S_OK && sh == 3,
              "110: ShiftEnd skips HIDDEN and halts at OPAQUE (sh=%ld)", sh);
        /* Without TF_HF_OBJECT, ShiftEnd +2 crosses OPAQUE(6..7) and 1 PLAIN char -> lands at 8 */
        CHECK(r->lpVtbl->ShiftEnd(r, ec, 2, &sh, NULL) == S_OK && sh == 2,
              "110: ShiftEnd across OPAQUE (sh=%ld)", sh);
        /* Backward ShiftEnd -3 skips back across PLAIN(7..8), OPAQUE(6..7), PLAIN(5..6) -> lands at 5 */
        CHECK(r->lpVtbl->ShiftEnd(r, ec, -3, &sh, NULL) == S_OK && sh == -3,
              "110: backward ShiftEnd (sh=%ld)", sh);
        /* ShiftStart +3 skips HIDDEN(2..5) -> lands at 6, pushing end to 6 */
        CHECK(r->lpVtbl->ShiftStart(r, ec, 3, &sh, NULL) == S_OK && sh == 3,
              "110: ShiftStart skips HIDDEN (sh=%ld)", sh);
    } else if (t->mode == 2) {
        /* Review fix #1: SEH throw in GetEndACP unwinds acp_guard cleanly without refcount leak */
        r->lpVtbl->ShiftEnd(r, ec, 3, &sh, NULL);
    } else if (t->mode == 3) {
        /* Review fix #2: move end to 4 first, then backward ShiftEnd throws on iter 2+ */
        CHECK(r->lpVtbl->ShiftEnd(r, ec, 2, &sh, NULL) == S_OK && sh == 2, "110: mode3 advance");
        r->lpVtbl->ShiftEnd(r, ec, -2, &sh, NULL);
    } else if (t->mode == 4) {
        /* Review fix #6: forward ShiftEnd halted before any visible char (HIDDEN then OPAQUE + TF_HF_OBJECT) keeps pos==0 */
        struct { void *pHaltRange; int aHaltPos; DWORD dwFlags; } halt_obj = { NULL, 0, 1 /* TF_HF_OBJECT */ };
        CHECK(r->lpVtbl->ShiftEnd(r, ec, 2, &sh, &halt_obj) == S_OK && sh == 0, "110: hidden-only 0-shift sh=%ld", sh);
        LONG a = -1, c = -1;
        CHECK(r->lpVtbl->GetExtent(r, &a, &c) == S_OK && a == 0 && c == 0,
              "110: hidden-only 0-shift preserved extent (%ld,%ld)", a, c);
    }
    r->lpVtbl->RL(r);
    return S_OK;
}
static const F28SessVtbl g_fs_vtbl = { fs_qi, fs_ar, fs_ar, fs_do };

typedef struct { GUID clsidService, guidItem; DWORD dwStyle, ulSort; WCHAR szDescription[32]; } F28LbInfo;
typedef struct F28Lb { const void *lpVtbl; } F28Lb;
static HRESULT WINAPI flb_qi(F28Lb *t, REFIID r, void **o) {
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ITfLangBarItem_)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI flb_ar(F28Lb *t) { (void)t; return 1; }
static HRESULT WINAPI flb_info(F28Lb *t, F28LbInfo *i) { (void)t; memset(i, 0, sizeof(*i)); i->guidItem = kGUID_F28_LbItem_; return S_OK; }
static HRESULT WINAPI flb_stat(F28Lb *t, DWORD *s) { (void)t; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI flb_show(F28Lb *t, BOOL f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI flb_tip(F28Lb *t, BSTR *o) { (void)t; if (o) *o = SysAllocString(L"F28"); return S_OK; }
static const void *const g_flb_vtbl[] = { (void *)flb_qi, (void *)flb_ar, (void *)flb_ar, (void *)flb_info, (void *)flb_stat, (void *)flb_show, (void *)flb_tip };

static void test_110_compcat_msctf(void)
{
    void *rt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CompCatCacheDaemon_, NULL, CLSCTX_INPROC_SERVER, &kIID_IRunnableTask_, &rt);
    CHECK(hr == S_OK && rt, "110: CoCreate CompCatCacheDaemon hr=0x%lx", (unsigned long)hr);
    if (rt) {
        void **vt = *(void ***)rt;
        CHECK(((HRESULT (WINAPI *)(void *))vt[5])(rt) == E_NOTIMPL, "110: CompCatCacheDaemon Suspend -> E_NOTIMPL");
        CHECK(((ULONG   (WINAPI *)(void *))vt[7])(rt) == 0, "110: CompCatCacheDaemon IsRunning == 0");
        CHECK(((HRESULT (WINAPI *)(void *))vt[6])(rt) == E_FAIL, "110: CompCatCacheDaemon Resume -> E_FAIL");
        CHECK(((ULONG   (WINAPI *)(void *))vt[7])(rt) == 0, "110: CompCatCacheDaemon IsRunning == 0 after Resume");
        CHECK(((HRESULT (WINAPI *)(void *))vt[3])(rt) == S_OK, "110: CompCatCacheDaemon Run -> S_OK");
        CHECK(((ULONG   (WINAPI *)(void *))vt[7])(rt) == 4, "110: CompCatCacheDaemon IsRunning == FINISHED(4)");
        CHECK(((HRESULT (WINAPI *)(void *, BOOL))vt[4])(rt, FALSE) == S_OK, "110: CompCatCacheDaemon Kill -> S_OK");
        ((ULONG (WINAPI *)(void *))vt[2])(rt);
    }

    HMODULE hCtf = LoadLibraryA("msctf.dll");
    CHECK(hCtf != NULL, "110: LoadLibrary msctf");
    if (!hCtf) return;

    typedef HRESULT (WINAPI *fn_out)(void **);
    fn_out pClbim = (fn_out)(void *)GetProcAddress(hCtf, "TF_CreateLangBarItemMgr");
    fn_out pCtm   = (fn_out)(void *)GetProcAddress(hCtf, "TF_CreateThreadMgr");
    if (pClbim) {
        void *lbim = NULL;
        CHECK(pClbim(&lbim) == S_OK && lbim, "110: TF_CreateLangBarItemMgr");
        if (lbim) {
            void **lvt = *(void ***)lbim;
            F28Lb it = { g_flb_vtbl };
            RECT rc = { 5, 5, 5, 5 };
            CHECK(((HRESULT (WINAPI *)(void *, DWORD, REFGUID, RECT *))lvt[9])(lbim, 0, &kGUID_F28_LbItem_, &rc) == S_FALSE && rc.right == 0,
                  "110: GetItemFloatingRect unregistered -> S_FALSE zero");
            CHECK(((HRESULT (WINAPI *)(void *, void *))lvt[5])(lbim, &it) == S_OK, "110: LangBar AddItem");
            rc.right = 77;
            CHECK(((HRESULT (WINAPI *)(void *, DWORD, REFGUID, RECT *))lvt[9])(lbim, 0, &kGUID_F28_LbItem_, &rc) == S_FALSE && rc.right == 0,
                  "110: GetItemFloatingRect registered non-floating -> S_FALSE zero");
            ((HRESULT (WINAPI *)(void *, void *))lvt[6])(lbim, &it);
            ((ULONG (WINAPI *)(void *))lvt[2])(lbim);
        }
    }

    if (pCtm) {
        void *tm = NULL, *dm = NULL;
        if (pCtm(&tm) == S_OK && tm) {
            void **tvt = *(void ***)tm;
            DWORD tid = 0;
            if (((HRESULT (WINAPI *)(void *, DWORD *))tvt[3])(tm, &tid) == S_OK &&
                ((HRESULT (WINAPI *)(void *, void **))tvt[5])(tm, &dm) == S_OK && dm) {
                void **dvt = *(void ***)dm;
                for (int mode = 0; mode <= 4; mode++) {
                    F28Acp acp;
                    memset(&acp, 0, sizeof(acp));
                    acp.lpVtbl = &g_fa_vtbl;
                    acp.mode = mode;
                    acp.refs = 1;
                    if (mode == 0) { lstrcpyW(acp.text, L"Hello TSF World"); acp.len = 15; }
                    else if (mode == 4) { lstrcpyW(acp.text, L"HIDO"); acp.len = 4; }
                    else { lstrcpyW(acp.text, L"HeHIDlOxyz"); acp.len = 10; }
                    void *ctx = NULL;
                    DWORD ec0 = 0;
                    if (((HRESULT (WINAPI *)(void *, DWORD, DWORD, IUnknown *, void **, DWORD *))dvt[3])(dm, tid, 0, (IUnknown *)&acp, &ctx, &ec0) == S_OK && ctx) {
                        ((HRESULT (WINAPI *)(void *, void *))dvt[4])(dm, ctx);
                        F28Sess es = { &g_fs_vtbl, ctx, &acp, mode };
                        HRESULT shr = E_FAIL;
                        LONG refs_before = acp.refs;
                        if (mode == 2 || mode == 3) {
                            /* Trigger real SEH unwind inside GetEndACP / backward GetText; UnwindUndo balances refs */
                            g_f28_exc_code = 0;
                            g_f28_veh_tid = GetCurrentThreadId();
                            PVOID vh = AddVectoredExceptionHandler(1, f28_veh_catch);
                            if (setjmp(g_f28_jmp) == 0) {
                                g_f28_veh_armed = 1;
                                ((struct { const F28CtxVtbl *lpVtbl; } *)ctx)->lpVtbl->RequestEditSession(ctx, tid, &es, 0x7, &shr);
                                g_f28_veh_armed = 0;
                            }
                            if (vh) RemoveVectoredExceptionHandler(vh);
                            DWORD want_code = (mode == 2) ? 0xE0F28001u : 0xE0F28002u;
                            CHECK(g_f28_exc_code == want_code && acp.refs == refs_before,
                                  "110: mode=%d SEH unwind code=0x%lx refs=%ld/%ld",
                                  mode, (unsigned long)g_f28_exc_code, (long)acp.refs, (long)refs_before);
                        } else {
                            CHECK(((struct { const F28CtxVtbl *lpVtbl; } *)ctx)->lpVtbl->RequestEditSession(ctx, tid, &es, 0x7, &shr) == S_OK && shr == S_OK,
                                  "110: RequestEditSession mode=%d shr=0x%lx", mode, (unsigned long)shr);
                        }
                        ((HRESULT (WINAPI *)(void *, DWORD))dvt[5])(dm, 1);
                        ((ULONG (WINAPI *)(void *))(*(void ***)ctx)[2])(ctx);
                    }
                    if (acp.sink) { ((IUnknown *)acp.sink)->lpVtbl->Release((IUnknown *)acp.sink); acp.sink = NULL; }
                    CHECK(acp.refs == 1, "110: mode=%d final acp.refs=%ld", mode, (long)acp.refs);
                }
                ((ULONG (WINAPI *)(void *))dvt[2])(dm);
            }
            ((HRESULT (WINAPI *)(void *))tvt[4])(tm);
            ((ULONG (WINAPI *)(void *))tvt[2])(tm);
        }
    }
    FreeLibrary(hCtf);
}

/* =====================================================================
 * #111: UIA UiaIAccessibleFromProvider (hostless vs hosted + Invoke count)
 * ===================================================================== */
static const GUID kIID_IRawElProvSimple_ = { 0xD6DD68D1, 0x86FD, 0x4332, { 0x86,0x66,0x9A,0xBE,0xDE,0xA2,0xD2,0x4C } };
static const GUID kIID_IRawElProvFrag_   = { 0xF7063DA8, 0x8359, 0x439C, { 0x92,0x97,0xBB,0xC5,0x29,0x9A,0x7D,0x87 } };
static const GUID kIID_IInvokeProv_      = { 0x54FCB24B, 0xE18E, 0x47A2, { 0xB4,0xD3,0xEC,0xCB,0xE7,0x75,0x99,0xA2 } };

typedef struct F28Uia {
    const void *vtbl_simple;
    const void *vtbl_frag;
    const void *vtbl_invoke;
    LONG refs;
    LONG invoked;
    IUnknown *host;
    int throw_mode; /* 0 = normal, 1 = throw in get_HostRawElementProvider, 2 = throw in get_FragmentRoot */
} F28Uia;

#define F28U_FROM(f, p) ((F28Uia *)((char *)(p) - offsetof(F28Uia, f)))
static HRESULT WINAPI fu_qi(F28Uia *m, REFIID iid, void **o) {
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElProvSimple_)) *o = &m->vtbl_simple;
    else if (IsEqualGUID(iid, &kIID_IRawElProvFrag_)) *o = &m->vtbl_frag;
    else if (IsEqualGUID(iid, &kIID_IInvokeProv_))    *o = &m->vtbl_invoke;
    else { *o = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&m->refs); return S_OK;
}
static ULONG   WINAPI fu_ar(F28Uia *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG   WINAPI fu_rl(F28Uia *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI fu_opts(F28Uia *m, int *o) { (void)m; *o = 2; return S_OK; }
static HRESULT WINAPI fu_pat(F28Uia *m, int pid, IUnknown **o) {
    *o = NULL; return (pid == 10000) ? fu_qi(m, &kIID_IInvokeProv_, (void **)o) : S_OK;
}
static HRESULT WINAPI fu_prop(F28Uia *m, int pid, VARIANT *o) {
    (void)m; VariantInit(o);
    if (pid == 30005) { o->vt = VT_BSTR; o->bstrVal = SysAllocString(L"F28Button"); }
    else if (pid == 30003) { o->vt = VT_I4; o->lVal = 50000; }
    return S_OK;
}
static HRESULT WINAPI fu_host(F28Uia *m, void **o) {
    if (m->throw_mode == 1) RaiseException(0xE0F28003u, 0, 0, NULL);
    if (m->host) { IUnknown_AddRef(m->host); *o = m->host; } else *o = NULL;
    return S_OK;
}
static HRESULT WINAPI fuf_qi(void *p, REFIID i, void **o) { return fu_qi(F28U_FROM(vtbl_frag, p), i, o); }
static ULONG   WINAPI fuf_ar(void *p) { return fu_ar(F28U_FROM(vtbl_frag, p)); }
static ULONG   WINAPI fuf_rl(void *p) { return fu_rl(F28U_FROM(vtbl_frag, p)); }
static HRESULT WINAPI fuf_nav(void *p, int d, void **o) { (void)p; (void)d; *o = NULL; return S_OK; }
static HRESULT WINAPI fuf_rid(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI fuf_bb(void *p, double *o) { (void)p; o[0]=0; o[1]=0; o[2]=10; o[3]=10; return S_OK; }
static HRESULT WINAPI fuf_emb(void *p, SAFEARRAY **o) { (void)p; *o = NULL; return S_OK; }
static HRESULT WINAPI fuf_foc(void *p) { (void)p; return S_OK; }
static HRESULT WINAPI fuf_root(void *p, void **o) {
    F28Uia *m = F28U_FROM(vtbl_frag, p);
    if (m->throw_mode == 2) RaiseException(0xE0F28004u, 0, 0, NULL);
    *o = NULL; return S_OK;
}
static HRESULT WINAPI fui_qi(void *p, REFIID i, void **o) { return fu_qi(F28U_FROM(vtbl_invoke, p), i, o); }
static ULONG   WINAPI fui_ar(void *p) { return fu_ar(F28U_FROM(vtbl_invoke, p)); }
static ULONG   WINAPI fui_rl(void *p) { return fu_rl(F28U_FROM(vtbl_invoke, p)); }
static HRESULT WINAPI fui_inv(void *p) { InterlockedIncrement(&F28U_FROM(vtbl_invoke, p)->invoked); return S_OK; }

static const void *const g_fu_simple[] = { (void *)fu_qi, (void *)fu_ar, (void *)fu_rl, (void *)fu_opts, (void *)fu_pat, (void *)fu_prop, (void *)fu_host };
static const void *const g_fu_frag[]   = { (void *)fuf_qi, (void *)fuf_ar, (void *)fuf_rl, (void *)fuf_nav, (void *)fuf_rid, (void *)fuf_bb, (void *)fuf_emb, (void *)fuf_foc, (void *)fuf_root };
static const void *const g_fu_invoke[] = { (void *)fui_qi, (void *)fui_ar, (void *)fui_rl, (void *)fui_inv };

static void test_111_uia(void)
{
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL, "111: LoadLibrary uiautomationcore");
    if (!hUia) return;

    typedef HRESULT (WINAPI *fn_iacc)(void *, DWORD, IAccessible **, VARIANT *);
    typedef HRESULT (WINAPI *fn_host)(HWND, void **);
    typedef HRESULT (WINAPI *fn_nfp)(void *, void **);
    typedef BOOL    (WINAPI *fn_nrel)(void *);
    typedef HRESULT (WINAPI *fn_gpat)(void *, int, void **);
    typedef BOOL    (WINAPI *fn_prel)(void *);
    typedef HRESULT (WINAPI *fn_inv)(void *);

    fn_iacc pIacc = (fn_iacc)(void *)GetProcAddress(hUia, "UiaIAccessibleFromProvider");
    fn_host pHost = (fn_host)(void *)GetProcAddress(hUia, "UiaHostProviderFromHwnd");
    fn_nfp  pNfp  = (fn_nfp)(void *)GetProcAddress(hUia, "UiaNodeFromProvider");
    fn_nrel pNrel = (fn_nrel)(void *)GetProcAddress(hUia, "UiaNodeRelease");
    fn_gpat pGpat = (fn_gpat)(void *)GetProcAddress(hUia, "UiaGetPatternProvider");
    fn_prel pPrel = (fn_prel)(void *)GetProcAddress(hUia, "UiaPatternRelease");
    fn_inv  pInv  = (fn_inv)(void *)GetProcAddress(hUia, "InvokePattern_Invoke");
    CHECK(pIacc && pHost && pNfp && pNrel && pGpat && pPrel && pInv, "111: UIA exports");

    F28Uia mp = { g_fu_simple, g_fu_frag, g_fu_invoke, 1, 0, NULL, 0 };

    /* 1. Hostless/rootless fragment: UiaIAccessibleFromProvider succeeds, but MSAA methods fail & do NOT invoke */
    IAccessible *acc = NULL;
    VARIANT vc; VariantInit(&vc);
    CHECK(pIacc(&mp.vtbl_simple, 0, &acc, &vc) == S_OK && acc && vc.vt == VT_I4 && vc.lVal == 0,
          "111: hostless UiaIAccessibleFromProvider -> S_OK");
    if (acc) {
        BSTR nm = NULL;
        VARIANT rv; VariantInit(&rv);
        CHECK(FAILED(acc->lpVtbl->get_accName(acc, vc, &nm)) && nm == NULL, "111: hostless get_accName fails");
        CHECK(FAILED(acc->lpVtbl->get_accRole(acc, vc, &rv)) && rv.vt == VT_EMPTY, "111: hostless get_accRole fails");
        CHECK(FAILED(acc->lpVtbl->accDoDefaultAction(acc, vc)) && mp.invoked == 0, "111: hostless accDoDefaultAction no invoke");
        acc->lpVtbl->Release(acc);
        acc = NULL;
    }

    /* Direct InvokePattern_Invoke increments mp.invoked once */
    void *hnode = NULL, *hpat = NULL;
    if (pNfp(&mp.vtbl_simple, &hnode) == S_OK && hnode) {
        if (pGpat(hnode, 10000, &hpat) == S_OK && hpat) {
            CHECK(pInv(hpat) == S_OK && mp.invoked == 1, "111: direct InvokePattern_Invoke n=%ld", (long)mp.invoked);
            pPrel(hpat);
        }
        pNrel(hnode);
    }

    /* 2. Hosted provider (via UiaHostProviderFromHwnd): full MSAA bridge works end-to-end */
    HWND hw = CreateWindowExW(0, L"STATIC", L"F28Host", 0, 0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw && pHost(hw, (void **)&mp.host) == S_OK && mp.host, "111: UiaHostProviderFromHwnd");
    if (mp.host) {
        VariantInit(&vc);
        CHECK(pIacc(&mp.vtbl_simple, 0, &acc, &vc) == S_OK && acc, "111: hosted UiaIAccessibleFromProvider");
        if (acc) {
            BSTR nm = NULL;
            VARIANT rv; VariantInit(&rv);
            CHECK(acc->lpVtbl->get_accName(acc, vc, &nm) == S_OK && nm && wcscmp(nm, L"F28Button") == 0,
                  "111: hosted get_accName == F28Button");
            if (nm) SysFreeString(nm);
            CHECK(acc->lpVtbl->get_accRole(acc, vc, &rv) == S_OK && rv.vt == VT_I4 && rv.lVal == ROLE_SYSTEM_PUSHBUTTON,
                  "111: hosted get_accRole == PUSHBUTTON");
            CHECK(acc->lpVtbl->accDoDefaultAction(acc, vc) == S_OK && mp.invoked == 2,
                  "111: hosted accDoDefaultAction invoked=%ld", (long)mp.invoked);
            acc->lpVtbl->Release(acc);
        }
        IUnknown_Release(mp.host);
        mp.host = NULL;
    }
    if (hw) DestroyWindow(hw);

    /* Review fix #3: real SEH throw in get_HostRawElementProvider / get_FragmentRoot unwinds cleanly with balanced refs */
    for (int tm = 1; tm <= 2; tm++) {
        F28Uia mt = { g_fu_simple, g_fu_frag, g_fu_invoke, 1, 0, NULL, tm };
        IAccessible *acc_t = NULL;
        VARIANT vc_t; VariantInit(&vc_t);
        g_f28_exc_code = 0;
        g_f28_veh_tid = GetCurrentThreadId();
        PVOID vh = AddVectoredExceptionHandler(1, f28_veh_catch);
        if (setjmp(g_f28_jmp) == 0) {
            g_f28_veh_armed = 1;
            pIacc(&mt.vtbl_simple, 0, &acc_t, &vc_t);
            g_f28_veh_armed = 0;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        DWORD want_code = (tm == 1) ? 0xE0F28003u : 0xE0F28004u;
        CHECK(g_f28_exc_code == want_code && acc_t == NULL && mt.refs == 1,
              "111: SEH unwind tm=%d code=0x%lx acc=%p refs=%ld",
              tm, (unsigned long)g_f28_exc_code, (void *)acc_t, (long)mt.refs);
    }
    FreeLibrary(hUia);
}

int main(void)
{
    OleInitialize(NULL);
    WCHAR tbase[MAX_PATH], tdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tbase);
    _snwprintf(tdir, MAX_PATH, L"%ls\\tt_fuzz_f28_%lu", tbase, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tdir, NULL);

    test_106_uxtheme();
    test_107_xinput();
    test_108_coreui_dplay();
    test_109_dinput(tdir);
    test_110_compcat_msctf();
    test_111_uia();

    RemoveDirectoryW(tdir);
    OleUninitialize();
    printf("test_fuzz_f28_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("TEST_FUZZ_F28_1440 OK");
    return g_fail ? 1 : 0;
}
