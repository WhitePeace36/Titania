/*
 * Focused dual-arch regression test for Bug Hunt 84 Wave 2 (w-h84-p1-wsi2):
 *   - H84-WSI-04: post-probe raw guest memcpy/memset/memmove -> fault-safe
 *     tt_peek_copy / tt_poke_copy / tt_poke_zero / tt_copy_guest across
 *     User32/GDI/IMM/DWM/SHCore/cursoricon (plus leak-free rollbacks & overlap).
 *   - H84-PRF-05 / H84-PRF-09: SysvScopedLock conversions in user32_input,
 *     wayland, wayland_surface, user32_hooks.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <imm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static HWND make_test_window(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H84Wsi2TestCls";
    RegisterClassW(&wc);
    return CreateWindowExW(0, L"H84Wsi2TestCls", L"H84Wsi2", WS_OVERLAPPEDWINDOW,
                           10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
}

/* ---- 1. User32 DWM/Band (user32_dwm_band_ext.cpp) ---- */
static void test_user32_dwm_band(HWND hw)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32 handle");
    if (!u32) return;

    typedef BOOL (WINAPI *gwb_t)(HWND, DWORD *);
    typedef BOOL (WINAPI *gwca_t)(HWND, void *);
    typedef BOOL (WINAPI *gwci_t)(HWND, void *);
    typedef BOOL (WINAPI *gwmr_t)(HWND, RECT *);
    typedef BOOL (WINAPI *gpui_t)(HANDLE, void *);
    typedef BOOL (WINAPI *gswa_t)(HWND, DWORD *);
    typedef int (WINAPI *mvrp_t)(HWND, const void *, HWND, const void *, const POINT *, POINT *, UINT);

    gwb_t pGwb = (gwb_t)(void *)GetProcAddress(u32, "GetWindowBand");
    if (pGwb) {
        DWORD band = 0xDEADBEEFu;
        CHECK(pGwb(hw, &band) != FALSE, "GetWindowBand valid");
        SetLastError(0);
        CHECK(pGwb(hw, (DWORD *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetWindowBand(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gwca_t pGwca = (gwca_t)(void *)GetProcAddress(u32, "GetWindowCompositionAttribute");
    if (pGwca) {
        struct { DWORD attrib; void *pv; SIZE_T cb; } d = { 1, g_ro_page, sizeof(BOOL) };
        SetLastError(0);
        CHECK(pGwca(hw, g_na_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetWindowCompositionAttribute(na) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(pGwca(hw, &d) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetWindowCompositionAttribute(ro pv) gle=%lu", (unsigned long)GetLastError());
        BOOL on = FALSE;
        d.pv = &on;
        CHECK(pGwca(hw, &d) != FALSE && on == TRUE, "GetWindowCompositionAttribute valid");
    }

    gwci_t pGwci = (gwci_t)(void *)GetProcAddress(u32, "GetWindowCompositionInfo");
    if (pGwci) {
        DWORD ci[2] = { 8, 0 };
        CHECK(pGwci(hw, ci) != FALSE && ci[0] == 8, "GetWindowCompositionInfo valid");
        SetLastError(0);
        CHECK(pGwci(hw, g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetWindowCompositionInfo(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gwmr_t pGwmr = (gwmr_t)(void *)GetProcAddress(u32, "GetWindowMinimizeRect");
    if (pGwmr) {
        RECT r = { 0, 0, 0, 0 };
        CHECK(pGwmr(hw, &r) != FALSE, "GetWindowMinimizeRect valid");
        SetLastError(0);
        CHECK(pGwmr(hw, (RECT *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetWindowMinimizeRect(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gpui_t pGpui = (gpui_t)(void *)GetProcAddress(u32, "GetProcessUIContextInformation");
    if (pGpui) {
        DWORD info[2] = { 99, 99 };
        CHECK(pGpui(GetCurrentProcess(), info) != FALSE, "GetProcessUIContextInformation valid");
        SetLastError(0);
        CHECK(pGpui(GetCurrentProcess(), g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetProcessUIContextInformation(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gswa_t pGswa = (gswa_t)(void *)GetProcAddress(u32, "GetSuppressedWindowActions");
    if (pGswa) {
        DWORD act = 0x1234;
        CHECK(pGswa(hw, &act) != FALSE, "GetSuppressedWindowActions valid");
        SetLastError(0);
        CHECK(pGswa(hw, (DWORD *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetSuppressedWindowActions(ro) gle=%lu", (unsigned long)GetLastError());
    }

    mvrp_t pMvrp = (mvrp_t)(void *)GetProcAddress(u32, "MapVisualRelativePoints");
    if (pMvrp) {
        POINT pts[4] = { {10, 20}, {30, 40}, {50, 60}, {70, 80} };
        /* Overlapped memmove (dst = src + 1); MapWindowPoints(hw, hw) has delta (0,0) -> returns 0 with GLE 0. */
        SetLastError(0x1234);
        int r = pMvrp(hw, NULL, hw, NULL, &pts[0], &pts[1], 3);
        DWORD gle = GetLastError();
        CHECK(r == 0 && gle == 0 && pts[1].x == 10 && pts[2].x == 30 && pts[3].x == 50,
              "MapVisualRelativePoints overlap r=%d gle=%lu pts=(%ld,%ld,%ld)",
              r, (unsigned long)gle, (long)pts[1].x, (long)pts[2].x, (long)pts[3].x);
        SetLastError(0);
        CHECK(pMvrp(hw, NULL, hw, NULL, pts, (POINT *)g_ro_page, 2) == 0 && GetLastError() == ERROR_NOACCESS,
              "MapVisualRelativePoints(ro) gle=%lu", (unsigned long)GetLastError());
    }
}

/* ---- 2. User32 Mag/Desk/IME (user32_mag_desk_ime_ext.cpp) ---- */
static void test_user32_mag_desk_ime(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) return;

    typedef BOOL (WINAPI *gmdce_t)(float *);
    typedef BOOL (WINAPI *smdce_t)(const float *);
    typedef BOOL (WINAPI *gmdm_t)(double *, int *, int *);
    typedef BOOL (WINAPI *gwsi_t)(void *);
    typedef BOOL (WINAPI *bra_t)(void *, BOOL, BOOL);
    typedef void (WINAPI *dr_t)(void *);
    typedef BOOL (WINAPI *impg_t)(HWND, void *);

    gmdce_t pGce = (gmdce_t)(void *)GetProcAddress(u32, "GetMagnificationDesktopColorEffect");
    smdce_t pSce = (smdce_t)(void *)GetProcAddress(u32, "SetMagnificationDesktopColorEffect");
    if (pGce && pSce) {
        float m[25];
        memset(m, 0, sizeof m);
        CHECK(pGce(m) != FALSE && m[0] == 1.0f, "GetMagnificationDesktopColorEffect valid");
        SetLastError(0);
        CHECK(pGce((float *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetMagnificationDesktopColorEffect(ro) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(pSce((const float *)g_na_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "SetMagnificationDesktopColorEffect(na) gle=%lu", (unsigned long)GetLastError());
    }

    gmdm_t pGdm = (gmdm_t)(void *)GetProcAddress(u32, "GetMagnificationDesktopMagnification");
    if (pGdm) {
        double sc = 0; int xo = 9, yo = 9;
        CHECK(pGdm(&sc, &xo, &yo) != FALSE, "GetMagnificationDesktopMagnification valid");
        SetLastError(0);
        CHECK(pGdm((double *)g_ro_page, &xo, &yo) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetMagnificationDesktopMagnification(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gwsi_t pGwsi = (gwsi_t)(void *)GetProcAddress(u32, "GetWinStationInfo");
    if (pGwsi) {
        DWORD fl = 0;
        CHECK(pGwsi(&fl) != FALSE, "GetWinStationInfo valid");
        SetLastError(0);
        CHECK(pGwsi(g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetWinStationInfo(ro) gle=%lu", (unsigned long)GetLastError());
    }

    bra_t pBra = (bra_t)(void *)GetProcAddress(u32, "BuildReasonArray");
    dr_t pDr = (dr_t)(void *)GetProcAddress(u32, "DestroyReasons");
    if (pBra && pDr) {
        SetLastError(0);
        CHECK(pBra(g_ro_page, TRUE, TRUE) == FALSE && GetLastError() == ERROR_NOACCESS,
              "BuildReasonArray(ro) gle=%lu", (unsigned long)GetLastError());
        struct { void **rg; int c, cap, maxr; } rd;
        memset(&rd, 0, sizeof rd);
        CHECK(pBra(&rd, TRUE, TRUE) != FALSE && rd.rg != NULL && rd.c > 0, "BuildReasonArray valid");
        pDr(&rd);
        CHECK(rd.rg == NULL && rd.c == 0, "DestroyReasons cleared");
        SetLastError(0);
        pDr(g_ro_page);
        CHECK(GetLastError() == ERROR_NOACCESS, "DestroyReasons(ro) gle=%lu", (unsigned long)GetLastError());
    }

    impg_t pImpGet = (impg_t)(void *)GetProcAddress(u32, "IMPGetIMEW");
    if (pImpGet) {
        SetLastError(0);
        CHECK(pImpGet(NULL, g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "IMPGetIMEW(ro) gle=%lu", (unsigned long)GetLastError());
    }
}

/* ---- 3. User32 RIM/Inject & Shell/Legacy (user32_rim_inject_ext.cpp, user32_shell_legacy_ext.cpp) ---- */
static void test_user32_rim_and_shell(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) return;

    typedef BOOL (WINAPI *ighi_t)(const void *, HANDLE *);
    typedef BOOL (WINAPI *rid_t)(HANDLE);
    typedef BOOL (WINAPI *gili_t)(HKL, WCHAR *);
    typedef BOOL (WINAPI *gcm_t)(UINT, void *);
    typedef LONG (WINAPI *gcat_t)(HANDLE *, DWORD);
    typedef LONG (WINAPI *cc_t)(DWORD, void *, ULONG);

    ighi_t pIghi = (ighi_t)(void *)GetProcAddress(u32, "InitializeGenericHidInjection");
    rid_t pRid = (rid_t)(void *)GetProcAddress(u32, "RemoveInjectionDevice");
    if (pIghi && pRid) {
        HANDLE h = NULL;
        SetLastError(0);
        CHECK(pIghi(g_na_page, &h) == FALSE && GetLastError() == ERROR_NOACCESS,
              "InitializeGenericHidInjection(na) gle=%lu", (unsigned long)GetLastError());
        struct { USHORT up, u, vid, pid, ver, fl; } info = { 1, 2, 0x1234, 0x5678, 1, 0 };
        SetLastError(0);
        CHECK(pIghi(&info, (HANDLE *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "InitializeGenericHidInjection(ro out) gle=%lu", (unsigned long)GetLastError());
        CHECK(pIghi(&info, &h) != FALSE && h != NULL, "InitializeGenericHidInjection valid");
        if (h) CHECK(pRid(h) != FALSE, "RemoveInjectionDevice valid");
    }

    gili_t pGili = (gili_t)(void *)GetProcAddress(u32, "GetInputLocaleInfo");
    if (pGili) {
        WCHAR name[16] = { 0 };
        HKL hkl = GetKeyboardLayout(0);
        CHECK(pGili(hkl, name) != FALSE && name[0] != 0, "GetInputLocaleInfo valid");
        SetLastError(0);
        CHECK(pGili(hkl, (WCHAR *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetInputLocaleInfo(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gcm_t pGcm = (gcm_t)(void *)GetProcAddress(u32, "GetClipboardMetadata");
    if (pGcm) {
        BYTE md[64];
        memset(md, 0, sizeof md);
        CHECK(pGcm(CF_TEXT, md) != FALSE, "GetClipboardMetadata valid");
        SetLastError(0);
        CHECK(pGcm(CF_TEXT, g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "GetClipboardMetadata(ro) gle=%lu", (unsigned long)GetLastError());
    }

    gcat_t pGcat = (gcat_t)(void *)GetProcAddress(u32, "GetClipboardAccessToken");
    if (pGcat) {
        LONG st = pGcat((HANDLE *)g_ro_page, 0);
        CHECK(st == (LONG)0xC0000005L, "GetClipboardAccessToken(ro) st=0x%08lx", (unsigned long)st);
    }

    cc_t pCc = (cc_t)(void *)GetProcAddress(u32, "ConsoleControl");
    if (pCc) {
        LONG st = pCc(5, g_na_page, 32);
        CHECK(st == (LONG)0xC0000005L, "ConsoleControl(na) st=0x%08lx", (unsigned long)st);
    }
}

/* ---- 4. User32 UI / Misc / Window / Events / Hooks / Input ---- */
static int g_cwp_calls = 0;
static LRESULT CALLBACK test_cwp_hook(int code, WPARAM wp, LPARAM lp)
{
    g_cwp_calls++;
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_user32_core_and_hooks(HWND hw)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) return;

    DWORD layout = 0xDEADBEEFu;
    CHECK(GetProcessDefaultLayout(&layout) != FALSE, "GetProcessDefaultLayout valid");
    SetLastError(0);
    CHECK(GetProcessDefaultLayout((DWORD *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "GetProcessDefaultLayout(ro) gle=%lu", (unsigned long)GetLastError());

    WINDOWINFO wi;
    memset(&wi, 0, sizeof wi);
    wi.cbSize = sizeof wi;
    CHECK(GetWindowInfo(hw, &wi) != FALSE, "GetWindowInfo valid");
    SetLastError(0);
    CHECK(GetWindowInfo(hw, (WINDOWINFO *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "GetWindowInfo(ro) gle=%lu", (unsigned long)GetLastError());

    TITLEBARINFO ti;
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti;
    CHECK(GetTitleBarInfo(hw, &ti) != FALSE, "GetTitleBarInfo valid");
    SetLastError(0);
    CHECK(GetTitleBarInfo(hw, (TITLEBARINFO *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "GetTitleBarInfo(ro) gle=%lu", (unsigned long)GetLastError());

    GUITHREADINFO gi;
    memset(&gi, 0, sizeof gi);
    gi.cbSize = sizeof gi;
    CHECK(GetGUIThreadInfo(GetCurrentThreadId(), &gi) != FALSE, "GetGUIThreadInfo valid");
    SetLastError(0);
    CHECK(GetGUIThreadInfo(GetCurrentThreadId(), (GUITHREADINFO *)g_na_page) == FALSE,
          "GetGUIThreadInfo(na) must fail");

    WCHAR clsW[64] = { 0 };
    CHECK(RealGetWindowClassW(hw, clsW, 64) > 0, "RealGetWindowClassW valid");
    SetLastError(0);
    CHECK(RealGetWindowClassW(hw, (LPWSTR)g_ro_page, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "RealGetWindowClassW(ro) gle=%lu", (unsigned long)GetLastError());

    char clsA[64] = { 0 };
    CHECK(RealGetWindowClassA(hw, clsA, 64) > 0, "RealGetWindowClassA valid");
    SetLastError(0);
    CHECK(RealGetWindowClassA(hw, (LPSTR)g_ro_page, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "RealGetWindowClassA(ro) gle=%lu", (unsigned long)GetLastError());

    typedef BOOL (WINAPI *cpwp_t)(const POINT *, const SIZE *, UINT, const RECT *, RECT *);
    cpwp_t pCpwp = (cpwp_t)(void *)GetProcAddress(u32, "CalculatePopupWindowPosition");
    if (pCpwp) {
        POINT anc = { 10, 10 }; SIZE sz = { 50, 50 }; RECT out = { 0, 0, 0, 0 };
        CHECK(pCpwp(&anc, &sz, 0, NULL, &out) != FALSE, "CalculatePopupWindowPosition valid");
        SetLastError(0);
        CHECK(pCpwp(&anc, &sz, 0, NULL, (RECT *)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
              "CalculatePopupWindowPosition(ro) gle=%lu", (unsigned long)GetLastError());
    }

    /* user32_events.cpp: DefWindowProcW WM_WINDOWPOSCHANGING / WM_WINDOWPOSCHANGED with faulted lParam */
    CHECK(DefWindowProcW(hw, WM_WINDOWPOSCHANGING, 0, (LPARAM)g_na_page) == 0, "WM_WINDOWPOSCHANGING(na)");
    CHECK(DefWindowProcW(hw, WM_WINDOWPOSCHANGED, 0, (LPARAM)g_na_page) == 0, "WM_WINDOWPOSCHANGED(na)");

    /* user32_window.cpp: GetWindowThreadProcessId(desktop, ro pid) must not crash */
    DWORD dtid = GetWindowThreadProcessId(GetDesktopWindow(), (DWORD *)g_ro_page);
    CHECK(dtid != 0, "GetWindowThreadProcessId(desktop, ro) tid=%lu", (unsigned long)dtid);

    /* user32_hooks.cpp: WH_CALLWNDPROC SysvScopedLock + fault-safe cwp_marshal_call */
    HHOOK hh = SetWindowsHookExW(WH_CALLWNDPROC, test_cwp_hook, NULL, GetCurrentThreadId());
    CHECK(hh != NULL, "SetWindowsHookExW(WH_CALLWNDPROC)");
    if (hh) {
        g_cwp_calls = 0;
        SendMessageW(hw, WM_COPYDATA, 0, (LPARAM)g_na_page);
        SendMessageW(hw, WM_GETTEXT, 16, (LPARAM)g_ro_page);
        WCHAR title[32] = { 0 };
        LRESULT tl = SendMessageW(hw, WM_GETTEXT, 32, (LPARAM)title);
        CHECK(tl > 0 && g_cwp_calls > 0, "WH_CALLWNDPROC valid tl=%ld calls=%d", (long)tl, g_cwp_calls);
        CHECK(UnhookWindowsHookEx(hh) != FALSE, "UnhookWindowsHookEx");
    }

    /* user32_input.cpp: H84-PRF-05 SysvScopedLock smoke + 0-spill GetKeyboardLayout(0) */
    CHECK(GetKeyboardLayout(0) != NULL, "GetKeyboardLayout(0)");
    RECT cr = { 0, 0, 0, 0 };
    CHECK(GetClipCursor(&cr) != FALSE, "GetClipCursor");
    int sc1 = ShowCursor(TRUE);
    int sc2 = ShowCursor(FALSE);
    CHECK(sc2 == sc1 - 1, "ShowCursor pair %d -> %d", sc1, sc2);
}

/* ---- 5. GDI / GDI Text / GDI Ext / GDI Misc / GDI DDI ---- */
static void test_gdi_all(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    char faceA[64] = { 0 };
    CHECK(GetTextFaceA(dc, 64, faceA) > 0, "GetTextFaceA valid");
    SetLastError(0);
    CHECK(GetTextFaceA(dc, 64, (LPSTR)g_ro_page) == 0 && GetLastError() == ERROR_NOACCESS,
          "GetTextFaceA(ro) gle=%lu", (unsigned long)GetLastError());

    SIZE sz = { 0, 0 };
    int fit = 0, dx[4] = { 0 };
    CHECK(GetTextExtentExPointA(dc, "ABCD", 4, 1000, &fit, dx, &sz) != FALSE, "GetTextExtentExPointA valid");
    CHECK(GetTextExtentExPointA(dc, "ABCD", 4, 1000, &fit, (int *)g_ro_page, &sz) == FALSE,
          "GetTextExtentExPointA(ro dx)");

    RASTERIZER_STATUS rs;
    memset(&rs, 0, sizeof rs);
    CHECK(GetRasterizerCaps(&rs, sizeof rs) != FALSE && rs.nSize == 6, "GetRasterizerCaps valid");
    CHECK(GetRasterizerCaps((LPRASTERIZER_STATUS)g_ro_page, sizeof rs) == FALSE, "GetRasterizerCaps(ro)");

    DWORD n = 260;
    WCHAR icmW[260] = { 0 };
    CHECK(GetICMProfileW(dc, &n, icmW) != FALSE && icmW[0] != 0, "GetICMProfileW valid");
    n = 260;
    SetLastError(0);
    CHECK(GetICMProfileW(dc, &n, (LPWSTR)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "GetICMProfileW(ro) gle=%lu", (unsigned long)GetLastError());
    n = 260;
    SetLastError(0);
    CHECK(GetICMProfileA(dc, &n, (LPSTR)g_ro_page) == FALSE && GetLastError() == ERROR_NOACCESS,
          "GetICMProfileA(ro) gle=%lu", (unsigned long)GetLastError());

    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        typedef void *(WINAPI *gctd_t)(const void *);
        typedef DWORD (WINAPI *ggsm_t)(void *, DWORD, void *, DWORD);
        typedef LONG (WINAPI *htpal_t)(void *, USHORT, USHORT, USHORT);
        typedef BOOL (WINAPI *xfapp_t)(void *, ULONG, ULONG, void *, void *);
        typedef ULONG (WINAPI *xfig_t)(void *, void *);
        typedef void (WINAPI *eqlt_t)(void *);

        gctd_t pGctd = (gctd_t)(void *)GetProcAddress(gdi, "GdiConvertToDevmodeW");
        if (pGctd) CHECK(pGctd(g_na_page) == NULL, "GdiConvertToDevmodeW(na)");

        ggsm_t pGgsm = (ggsm_t)(void *)GetProcAddress(gdi, "GdiGetSpoolMessage");
        if (pGgsm) {
            SetLastError(0);
            CHECK(pGgsm(g_ro_page, 8, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "GdiGetSpoolMessage(ro) gle=%lu", (unsigned long)GetLastError());
        }

        htpal_t pHt = (htpal_t)(void *)GetProcAddress(gdi, "HT_Get8BPPFormatPalette");
        if (pHt) {
            BYTE pal[216 * 4];
            CHECK(pHt(pal, 10000, 10000, 10000) == 216, "HT_Get8BPPFormatPalette valid");
            CHECK(pHt(g_ro_page, 10000, 10000, 10000) == 0, "HT_Get8BPPFormatPalette(ro)");
        }

        xfapp_t pXfApp = (xfapp_t)(void *)GetProcAddress(gdi, "XFORMOBJ_bApplyXform");
        if (pXfApp) {
            POINT pts[4] = { {1, 2}, {3, 4}, {5, 6}, {7, 8} };
            CHECK(pXfApp(NULL, 0, 3, &pts[0], &pts[1]) != FALSE &&
                  pts[1].x == 1 && pts[2].x == 3 && pts[3].x == 5,
                  "XFORMOBJ_bApplyXform overlap");
            CHECK(pXfApp(NULL, 0, 2, pts, g_ro_page) == FALSE, "XFORMOBJ_bApplyXform(ro)");
        }

        xfig_t pXfIg = (xfig_t)(void *)GetProcAddress(gdi, "XFORMOBJ_iGetXform");
        if (pXfIg) {
            float xf[6] = { 0 };
            CHECK(pXfIg(NULL, xf) == 0 && xf[0] == 1.0f && xf[3] == 1.0f, "XFORMOBJ_iGetXform valid");
            CHECK(pXfIg(NULL, g_ro_page) == 0, "XFORMOBJ_iGetXform(ro) safe");
        }

        eqlt_t pEqlt = (eqlt_t)(void *)GetProcAddress(gdi, "EngQueryLocalTime");
        if (pEqlt) {
            USHORT tf[8] = { 0 };
            pEqlt(tf);
            CHECK(tf[0] >= 2020, "EngQueryLocalTime year=%u", (unsigned)tf[0]);
            pEqlt(g_ro_page); /* must not crash */
        }
    }

    DeleteDC(dc);
}

/* ---- 6. IMM, DWM, SHCore, CursorIcon ---- */
static void test_imm_dwm_shcore_cursoricon(void)
{
    /* IMM */
    HMODULE imm = LoadLibraryA("imm32.dll");
    if (imm) {
        typedef HIMC (WINAPI *ic_t)(void);
        typedef BOOL (WINAPI *id_t)(HIMC);
        typedef BOOL (WINAPI *igcw_t)(HIMC, DWORD, LPCANDIDATEFORM);
        ic_t pIc = (ic_t)(void *)GetProcAddress(imm, "ImmCreateContext");
        id_t pId = (id_t)(void *)GetProcAddress(imm, "ImmDestroyContext");
        igcw_t pIgcw = (igcw_t)(void *)GetProcAddress(imm, "ImmGetCandidateWindow");
        if (pIc && pId && pIgcw) {
            HIMC himc = pIc();
            CHECK(himc != NULL, "ImmCreateContext");
            if (himc) {
                CANDIDATEFORM cf;
                memset(&cf, 0xAA, sizeof cf);
                CHECK(pIgcw(himc, 4, &cf) != FALSE && cf.dwIndex == 0, "ImmGetCandidateWindow(4) valid");
                CHECK(pIgcw(himc, 4, (LPCANDIDATEFORM)g_ro_page) == FALSE, "ImmGetCandidateWindow(4, ro)");
                pId(himc);
            }
        }
        FreeLibrary(imm);
    }

    /* DWM */
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (dwm) {
        typedef HRESULT (WINAPI *dutp_t)(HANDLE, const void *);
        typedef HRESULT (WINAPI *dgcp_t)(void *);
        typedef HRESULT (WINAPI *dscp_t)(const void *, UINT);
        dutp_t pDutp = (dutp_t)(void *)GetProcAddress(dwm, "DwmUpdateThumbnailProperties");
        if (pDutp) {
            HRESULT hr = pDutp((HANDLE)(uintptr_t)1, g_na_page);
            CHECK(hr == E_INVALIDARG, "DwmUpdateThumbnailProperties(na) hr=0x%08lx", (unsigned long)hr);
        }
        dgcp_t pDgcp = (dgcp_t)(void *)GetProcAddress(dwm, (LPCSTR)(uintptr_t)127);
        dscp_t pDscp = (dscp_t)(void *)GetProcAddress(dwm, (LPCSTR)(uintptr_t)131);
        if (pDgcp && pDscp) {
            DWORD cp[7] = { 0 };
            CHECK(pDgcp(cp) == S_OK, "DwmpGetColorizationParameters valid");
            CHECK(pDgcp(g_ro_page) == E_INVALIDARG, "DwmpGetColorizationParameters(ro)");
            CHECK(pDscp(g_na_page, 0) == E_INVALIDARG, "DwmpSetColorizationParameters(na)");
            CHECK(pDscp(cp, 0) == S_OK, "DwmpSetColorizationParameters valid");
        }
        FreeLibrary(dwm);
    }

    /* SHCore */
    HMODULE shc = LoadLibraryA("shcore.dll");
    if (shc) {
        typedef HRESULT (WINAPI *cras_t)(IStream *, int, REFIID, void **);
        typedef HRESULT (WINAPI *csras_t)(IUnknown *, REFIID, void **);
        cras_t pCras = (cras_t)(void *)GetProcAddress(shc, "CreateRandomAccessStreamOverStream");
        csras_t pCsras = (csras_t)(void *)GetProcAddress(shc, "CreateStreamOverRandomAccessStream");
        if (pCras) {
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                void *out = NULL;
                CHECK(pCras(stm, 0, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                      "CreateRandomAccessStreamOverStream(ro ppv)");
                CHECK(pCras(stm, 0, (REFIID)g_na_page, &out) == E_INVALIDARG,
                      "CreateRandomAccessStreamOverStream(na riid)");
                HRESULT hr = pCras(stm, 0, &IID_IUnknown, &out);
                CHECK(SUCCEEDED(hr) && out != NULL, "CreateRandomAccessStreamOverStream valid hr=0x%08lx", (unsigned long)hr);
                if (out) {
                    IUnknown *unk = (IUnknown *)out;
                    void *qi_out = NULL;
                    CHECK(IUnknown_QueryInterface(unk, (REFIID)g_na_page, &qi_out) == E_INVALIDARG,
                          "RAS::QI(na iid)");
                    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
                          "RAS::QI(ro out)");
                    if (pCsras) {
                        CHECK(pCsras(unk, (REFIID)g_na_page, &qi_out) == E_INVALIDARG,
                              "CreateStreamOverRandomAccessStream(na riid)");
                        CHECK(pCsras(unk, &IID_IStream, (void **)g_ro_page) == E_POINTER,
                              "CreateStreamOverRandomAccessStream(ro ppv)");
                    }
                    IUnknown_Release(unk);
                }
                IStream_Release(stm);
            }
        }
        FreeLibrary(shc);
    }

    /* CursorIcon */
    SetLastError(0);
    CHECK(CreateIconIndirect((PICONINFO)g_na_page) == NULL && GetLastError() == ERROR_NOACCESS,
          "CreateIconIndirect(na) gle=%lu", (unsigned long)GetLastError());
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)g_na_page, TRUE, 32, 32, 0) == 0,
          "LookupIconIdFromDirectoryEx(na)");
}

/* ---- 7. Concurrent VirtualProtect TOCTOU stress ---- */
static volatile LONG g_stop_flip = 0;
static void *g_flip_page = NULL;

static DWORD WINAPI flipper_thread(LPVOID param)
{
    (void)param;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_stop_flip, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
        VirtualProtect(g_flip_page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_toctou_race(HWND hw)
{
    g_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_flip_page != NULL, "alloc flip page");
    if (!g_flip_page) return;

    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *gwb_t)(HWND, DWORD *);
    typedef BOOL (WINAPI *gili_t)(HKL, WCHAR *);
    typedef BOOL (WINAPI *xfapp_t)(void *, ULONG, ULONG, void *, void *);
    gwb_t pGwb = u32 ? (gwb_t)(void *)GetProcAddress(u32, "GetWindowBand") : NULL;
    gili_t pGili = u32 ? (gili_t)(void *)GetProcAddress(u32, "GetInputLocaleInfo") : NULL;
    xfapp_t pXfApp = gdi ? (xfapp_t)(void *)GetProcAddress(gdi, "XFORMOBJ_bApplyXform") : NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HKL hkl = GetKeyboardLayout(0);

    InterlockedExchange(&g_stop_flip, 0);
    HANDLE th = CreateThread(NULL, 0, flipper_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread flipper");
    if (th) {
        DWORD start = GetTickCount();
        int iters = 0;
        while (GetTickCount() - start < 150 && iters < 2000) {
            if (pGwb) pGwb(hw, (DWORD *)g_flip_page);
            if (pGili) pGili(hkl, (WCHAR *)g_flip_page);
            GetProcessDefaultLayout((DWORD *)g_flip_page);
            GetWindowInfo(hw, (WINDOWINFO *)g_flip_page);
            GetRasterizerCaps((LPRASTERIZER_STATUS)g_flip_page, sizeof(RASTERIZER_STATUS));
            if (dc) {
                DWORD n = 260;
                GetICMProfileW(dc, &n, (LPWSTR)g_flip_page);
            }
            if (pXfApp) pXfApp(NULL, 0, 4, g_flip_page, (BYTE *)g_flip_page + 8);
            iters++;
        }
        InterlockedExchange(&g_stop_flip, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    if (dc) DeleteDC(dc);
    VirtualFree(g_flip_page, 0, MEM_RELEASE);
    g_flip_page = NULL;
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc test pages");
    if (!g_ro_page || !g_na_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    HWND hw = make_test_window();
    CHECK(hw != NULL, "make_test_window");
    if (hw) {
        test_user32_dwm_band(hw);
        test_user32_mag_desk_ime();
        test_user32_rim_and_shell();
        test_user32_core_and_hooks(hw);
        test_gdi_all();
        test_imm_dwm_shcore_cursoricon();
        test_toctou_race(hw);
        DestroyWindow(hw);
    }

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H84_P1_WSI2_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H84_P1_WSI2_1440 OK\n");
    return 0;
}
