/*
 * Regression tests for Hunt-14 Priority #1B user32 window/display/geom/ext/xproc fixes:
 *   H14B-1  (user32_geom.cpp, user32_window.cpp): fullscreen minimize + restore preserves fullscreen rect
 *   H14B-2  (user32_display.cpp): non-LAA i386 host-stack pointers in EnumDisplaySettings(Ex)A & GetScaleFactorForMonitor
 *   H14B-18 (user32_display/ext/window/xproc.cpp): guest probes, guard-page string bounds, SPIForDpi & ULW TOCTOU
 *   H14B-19 (user32_display.cpp, user32_window.cpp): EnumDisplayMonitors HDC validation/clipping/coords & tt_code_callable;
 *           Enum{,Thread,Child}Windows NULL/NX callback rejection
 *   H14B-20 (user32_window.cpp): destroy_window invalidates pm_cache when clearing lock_from_warp
 *   H14B-21 (user32_misc.cpp): DeferWindowPos/EndDeferWindowPos mixed-DPI scaling
 *   H14B-22 (user32_window.cpp): create_window HCBT_CREATEWND cancel cleanup & SEH/longjmp unwind cleanup
 *   H14B-23 (user32_xproc.cpp): non-blocking xwatch_thread cross-process SendMessageCallback
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)e_); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG (WINAPI *pGetScaleFactorForMonitor_t)(HMONITOR, int *);
typedef BOOL (WINAPI *pSystemParametersInfoForDpi_t)(UINT, UINT, PVOID, UINT, UINT);
typedef HANDLE (WINAPI *pSetThreadDpiAwarenessContext_t)(HANDLE);
typedef UINT (WINAPI *pGetDpiForWindow_t)(HWND);
typedef BOOL (WINAPI *pUpdateLayeredWindowIndirect_t)(HWND, const void *);
typedef LONG (WINAPI *pGetDisplayConfigBufferSizes_t)(UINT32, UINT32 *, UINT32 *);
typedef LONG (WINAPI *pQueryDisplayConfig_t)(UINT32, UINT32 *, void *, UINT32 *, void *, UINT32 *);
typedef LONG (WINAPI *pDisplayConfigSetDeviceInfo_t)(const void *);

typedef struct {
    DWORD cbSize;
    HDC hdcDst;
    const POINT *pptDst;
    const SIZE *psize;
    HDC hdcSrc;
    const POINT *pptSrc;
    COLORREF crKey;
    const BLENDFUNCTION *pblend;
    DWORD dwFlags;
    const RECT *prcDirty;
} ULWI_LOCAL;

typedef struct {
    UINT32 type;
    UINT32 size;
    LUID adapterId;
    UINT32 id;
    INT32 relativeDpi;
} DC_SET_DPI_LOCAL;

static LRESULT CALLBACK simple_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static void ensure_class(const WCHAR *cls, WNDPROC proc)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
}

/* ================================================================== H14B-2 */

static void test_h14b_2_nonlaa_display(void)
{
    DEVMODEA dm;
    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    SetLastError(0);
    BOOL ok1 = EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dm);
    CHECK(ok1 && dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0,
          "EnumDisplaySettingsA(CURRENT) failed ok=%d %lux%lu",
          ok1, (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight);

    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    SetLastError(0);
    BOOL ok2 = EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, &dm, 0);
    CHECK(ok2 && dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0,
          "EnumDisplaySettingsExA(CURRENT) failed ok=%d %lux%lu",
          ok2, (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight);

    memset(&dm, 0, sizeof dm);
    dm.dmSize = sizeof dm;
    BOOL ok3 = EnumDisplaySettingsA(NULL, 0, &dm);
    CHECK(ok3 && dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0,
          "EnumDisplaySettingsA(0) failed ok=%d", ok3);

    HMODULE u32 = GetModuleHandleA("user32.dll");
    pGetScaleFactorForMonitor_t pGSFM =
        (pGetScaleFactorForMonitor_t)(void *)GetProcAddress(u32, "GetScaleFactorForMonitor");
    CHECK(pGSFM != NULL, "GetScaleFactorForMonitor missing");
    if (pGSFM) {
        POINT pt = { 0, 0 };
        HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
        int scale = 0;
        LONG hr = pGSFM(hm, &scale);
        CHECK(hr == 0 && scale >= 100 && scale <= 500,
              "GetScaleFactorForMonitor failed hr=0x%08lx scale=%d",
              (unsigned long)hr, scale);
    }
}

/* ================================================================== H14B-18 */

typedef struct {
    volatile LONG stop;
    volatile DWORD *cb_ptr;
} spi_race_ctx;

static DWORD WINAPI spi_cb_racer(void *arg)
{
    spi_race_ctx *c = (spi_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->cb_ptr = 504;
        *c->cb_ptr = 500;
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    volatile SIZE *sz_ptr;
} ulw_race_ctx;

static DWORD WINAPI ulw_sz_racer(void *arg)
{
    ulw_race_ctx *c = (ulw_race_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->sz_ptr->cx = -500;
        c->sz_ptr->cy = -500;
        c->sz_ptr->cx = 32;
        c->sz_ptr->cy = 24;
    }
    return 0;
}

static void test_h14b_18_probes_and_toctou(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pSystemParametersInfoForDpi_t pSpiDpi =
        (pSystemParametersInfoForDpi_t)(void *)GetProcAddress(u32, "SystemParametersInfoForDpi");
    pUpdateLayeredWindowIndirect_t pUlwi =
        (pUpdateLayeredWindowIndirect_t)(void *)GetProcAddress(u32, "UpdateLayeredWindowIndirect");
    pQueryDisplayConfig_t pQdc =
        (pQueryDisplayConfig_t)(void *)GetProcAddress(u32, "QueryDisplayConfig");

    /* 2-page region: page 0 RW, page 1 NOACCESS (guard boundary). */
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc two pages");
    DWORD oldp = 0;
    CHECK(VirtualProtect(two + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
    void *bad = two + 0x1000;

    /* Read-only DEVMODEW/A page for ChangeDisplaySettingsW/A dmDriverExtra write probe. */
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    DEVMODEW *ro_dmw = (DEVMODEW *)ro_page;
    ro_dmw->dmSize = sizeof(DEVMODEW);
    DEVMODEA *ro_dma = (DEVMODEA *)(ro_page + 512);
    ro_dma->dmSize = sizeof(DEVMODEA);
    CHECK(VirtualProtect(ro_page, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect READONLY");

    /* Display API probes */
    CHECK(ChangeDisplaySettingsW((DEVMODEW *)bad, CDS_TEST) < 0, "ChangeDisplaySettingsW bad dm");
    CHECK(ChangeDisplaySettingsW(ro_dmw, CDS_TEST) < 0, "ChangeDisplaySettingsW RO dm");
    CHECK(ChangeDisplaySettingsA((DEVMODEA *)bad, CDS_TEST) < 0, "ChangeDisplaySettingsA bad dm");
    CHECK(ChangeDisplaySettingsA(ro_dma, CDS_TEST) < 0, "ChangeDisplaySettingsA RO dm");
    CHECK(ChangeDisplaySettingsExW((LPCWSTR)bad, NULL, NULL, CDS_TEST, NULL) < 0, "ChangeDisplaySettingsExW bad dev");
    CHECK(ChangeDisplaySettingsExA((LPCSTR)bad, NULL, NULL, CDS_TEST, NULL) < 0, "ChangeDisplaySettingsExA bad dev");
    CHECK(ChangeDisplaySettingsExW(NULL, (DEVMODEW *)bad, NULL, CDS_TEST, NULL) < 0, "ChangeDisplaySettingsExW bad dm");
    CHECK(ChangeDisplaySettingsExA(NULL, (DEVMODEA *)bad, NULL, CDS_TEST, NULL) < 0, "ChangeDisplaySettingsExA bad dm");

    /* Guard-page unterminated ANSI device name */
    memset(two, 'A', 0x1000);
    CHECK(ChangeDisplaySettingsExA((LPCSTR)(two + 0xFF0), NULL, NULL, CDS_TEST, NULL) < 0,
          "ChangeDisplaySettingsExA guard-page dev");

    DEVMODEW dmw;
    memset(&dmw, 0, sizeof dmw);
    dmw.dmSize = sizeof dmw;
    DEVMODEA dma;
    memset(&dma, 0, sizeof dma);
    dma.dmSize = sizeof dma;
    CHECK(!EnumDisplaySettingsW((LPCWSTR)bad, ENUM_CURRENT_SETTINGS, &dmw), "EnumDisplaySettingsW bad dev");
    CHECK(!EnumDisplaySettingsA((LPCSTR)bad, ENUM_CURRENT_SETTINGS, &dma), "EnumDisplaySettingsA bad dev");
    CHECK(!EnumDisplaySettingsA((LPCSTR)(two + 0xFF0), ENUM_CURRENT_SETTINGS, &dma), "EnumDisplaySettingsA guard dev");

    DISPLAY_DEVICEW ddw;
    memset(&ddw, 0, sizeof ddw);
    ddw.cb = sizeof ddw;
    DISPLAY_DEVICEA dda;
    memset(&dda, 0, sizeof dda);
    dda.cb = sizeof dda;
    CHECK(!EnumDisplayDevicesW((LPCWSTR)bad, 0, &ddw, 0), "EnumDisplayDevicesW bad dev");
    CHECK(!EnumDisplayDevicesW(NULL, 0, (DISPLAY_DEVICEW *)bad, 0), "EnumDisplayDevicesW bad dd");
    CHECK(!EnumDisplayDevicesA((LPCSTR)bad, 0, &dda, 0), "EnumDisplayDevicesA bad dev");
    CHECK(!EnumDisplayDevicesA(NULL, 0, (DISPLAY_DEVICEA *)bad, 0), "EnumDisplayDevicesA bad dd");
    CHECK(!EnumDisplayDevicesA((LPCSTR)(two + 0xFF0), 0, &dda, 0), "EnumDisplayDevicesA guard dev");

    /* QueryDisplayConfig probes */
    if (pQdc) {
        UINT32 np = 4, nm = 8;
        BYTE pbuf[4 * 72], mbuf[8 * 64];
        CHECK(pQdc(2 /* QDC_ONLY_ACTIVE_PATHS */, (UINT32 *)bad, pbuf, &nm, mbuf, NULL) != 0, "QDC bad np");
        CHECK(pQdc(2, &np, pbuf, (UINT32 *)bad, mbuf, NULL) != 0, "QDC bad nm");
        CHECK(pQdc(2, &np, bad, &nm, mbuf, NULL) != 0, "QDC bad pi");
        CHECK(pQdc(2, &np, pbuf, &nm, bad, NULL) != 0, "QDC bad mi");
        CHECK(pQdc(4 /* QDC_DATABASE_CURRENT */, &np, pbuf, &nm, mbuf, (UINT32 *)bad) != 0, "QDC bad topo");
    }

    /* SystemParametersInfoForDpi probes & 500->504 TOCTOU at page boundary */
    if (pSpiDpi) {
        CHECK(!pSpiDpi(SPI_GETICONTITLELOGFONT, sizeof(LOGFONTW), bad, 0, 144), "SPIForDpi 0x1F bad");
        CHECK(!pSpiDpi(SPI_GETNONCLIENTMETRICS, 504, bad, 0, 144), "SPIForDpi 0x29 bad");
        CHECK(!pSpiDpi(SPI_GETICONMETRICS, 108, bad, 0, 144), "SPIForDpi 0x2D bad");

        /* Place 500-byte NONCLIENTMETRICSW ending right at two + 0x1000 (NOACCESS)! */
        BYTE *ncm_edge = two + 0x1000 - 500;
        memset(ncm_edge, 0, 500);
        *(DWORD *)ncm_edge = 500;
        CHECK(pSpiDpi(SPI_GETNONCLIENTMETRICS, 500, ncm_edge, 0, 144), "SPIForDpi 500-byte at page edge");

        spi_race_ctx rctx;
        rctx.stop = 0;
        rctx.cb_ptr = (volatile DWORD *)ncm_edge;
        HANDLE rt = CreateThread(NULL, 0, spi_cb_racer, &rctx, 0, NULL);
        CHECK(rt != NULL, "CreateThread spi_cb_racer");
        if (rt) {
            for (int i = 0; i < 4000; i++) {
                pSpiDpi(SPI_GETNONCLIENTMETRICS, 500, ncm_edge, 0, 144);
            }
            InterlockedExchange(&rctx.stop, 1);
            WaitForSingleObject(rt, 3000);
            CloseHandle(rt);
        }
        CHECK(1, "SPIForDpi cbSize TOCTOU survived");
    }

    /* user32_ext.cpp probes */
    CHECK(LoadStringW(GetModuleHandleW(NULL), 1, (LPWSTR)bad, 16) == 0, "LoadStringW bad buf");
    CHECK(LoadStringA(GetModuleHandleW(NULL), 1, (LPSTR)bad, 16) == 0, "LoadStringA bad buf");
    CHECK(LoadAcceleratorsA(GetModuleHandleW(NULL), (LPCSTR)bad) == NULL, "LoadAcceleratorsA bad name");
    CHECK(LoadAcceleratorsA(GetModuleHandleW(NULL), (LPCSTR)(two + 0xFF0)) == NULL, "LoadAcceleratorsA guard name");

    ACCEL ac = { FVIRTKEY, 'A', 100 };
    HACCEL hacc = CreateAcceleratorTableW(&ac, 1);
    CHECK(hacc != NULL, "CreateAcceleratorTableW");
    if (hacc) {
        CHECK(CopyAcceleratorTableW(hacc, (LPACCEL)bad, 1) == 0, "CopyAcceleratorTableW bad out");
        HWND hw_tmp = CreateWindowExW(0, L"STATIC", L"x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(TranslateAcceleratorW(hw_tmp, hacc, (LPMSG)bad) == 0, "TranslateAcceleratorW bad msg");
        if (hw_tmp) DestroyWindow(hw_tmp);
        DestroyAcceleratorTable(hacc);
    }

    CHECK(!GetKeyboardLayoutNameW((LPWSTR)bad), "GetKeyboardLayoutNameW bad buf");
    CHECK(!GetKeyboardLayoutNameA((LPSTR)bad), "GetKeyboardLayoutNameA bad buf");

    /* Layered window & window region probes + UpdateLayeredWindow sz TOCTOU */
    ensure_class(L"H14B_ExtCls", simple_wndproc);
    HWND hlw = CreateWindowExW(WS_EX_LAYERED, L"H14B_ExtCls", L"lw", WS_POPUP,
                               10, 10, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hlw != NULL, "CreateWindowExW layered");
    if (hlw) {
        CHECK(SetLayeredWindowAttributes(hlw, RGB(1, 2, 3), 200, LWA_ALPHA | LWA_COLORKEY), "SetLWA");
        CHECK(!GetLayeredWindowAttributes(hlw, (COLORREF *)bad, NULL, NULL), "GetLWA bad key");
        CHECK(!GetLayeredWindowAttributes(hlw, NULL, (BYTE *)bad, NULL), "GetLWA bad alpha");
        CHECK(!GetLayeredWindowAttributes(hlw, NULL, NULL, (DWORD *)bad), "GetLWA bad flags");

        HRGN rgn = CreateRectRgn(0, 0, 20, 20);
        CHECK(SetWindowRgn(hlw, rgn, FALSE) != 0, "SetWindowRgn");
        CHECK(GetWindowRgnBox(hlw, (LPRECT)bad) == 0, "GetWindowRgnBox bad rect");
        DestroyWindow(hlw);
    }

    HWND hulw = CreateWindowExW(WS_EX_LAYERED, L"H14B_ExtCls", L"ulw", WS_POPUP,
                                10, 10, 32, 24, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hulw != NULL, "CreateWindowExW ulw");
    if (hulw) {
        BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 };
        POINT pt = { 10, 10 }, spt = { 0, 0 };
        SIZE sz = { 32, 24 };
        CHECK(!UpdateLayeredWindow(hulw, NULL, (POINT *)bad, &sz, NULL, NULL, 0, &bf, ULW_ALPHA), "ULW bad pt");
        CHECK(!UpdateLayeredWindow(hulw, NULL, &pt, (SIZE *)bad, NULL, NULL, 0, &bf, ULW_ALPHA), "ULW bad sz");
        CHECK(!UpdateLayeredWindow(hulw, NULL, &pt, &sz, NULL, NULL, 0, (BLENDFUNCTION *)bad, ULW_ALPHA), "ULW bad bf");
        if (pUlwi) {
            CHECK(!pUlwi(hulw, bad), "ULWI bad info");
            ULWI_LOCAL u;
            memset(&u, 0, sizeof u);
            u.cbSize = sizeof u;
            u.pptDst = (const POINT *)bad;
            u.dwFlags = ULW_OPAQUE;
            CHECK(!pUlwi(hulw, &u), "ULWI bad pt");
        }

        /* sz TOCTOU: concurrent thread toggles sz between {32,24} and {-500,-500} */
        volatile SIZE rsz = { 32, 24 };
        ulw_race_ctx uctx;
        uctx.stop = 0;
        uctx.sz_ptr = &rsz;
        HANDLE ut = CreateThread(NULL, 0, ulw_sz_racer, &uctx, 0, NULL);
        CHECK(ut != NULL, "CreateThread ulw_sz_racer");
        if (ut) {
            int bad_geom = 0;
            for (int i = 0; i < 1500; i++) {
                UpdateLayeredWindow(hulw, NULL, &pt, (SIZE *)&rsz, NULL, &spt, 0, &bf, ULW_OPAQUE);
                RECT rc;
                if (GetWindowRect(hulw, &rc)) {
                    if (rc.right <= rc.left || rc.bottom <= rc.top) {
                        bad_geom = 1;
                        break;
                    }
                }
            }
            InterlockedExchange(&uctx.stop, 1);
            WaitForSingleObject(ut, 3000);
            CloseHandle(ut);
            CHECK(!bad_geom, "UpdateLayeredWindow sz TOCTOU produced negative/empty rect");
        }
        DestroyWindow(hulw);
    }

    /* Refill page 0 with non-NUL bytes before guard-page string tests (ncm_edge zeroed tail). */
    memset(two, 'A', 0x1000);
    /* CreateWindowExW/A bad cls/title probes */
    CHECK(CreateWindowExW(0, (LPCWSTR)bad, L"ok", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) == NULL,
          "CreateWindowExW bad cls");
    CHECK(CreateWindowExW(0, L"STATIC", (LPCWSTR)bad, WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) == NULL,
          "CreateWindowExW bad title");
    CHECK(CreateWindowExA(0, (LPCSTR)bad, "ok", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) == NULL,
          "CreateWindowExA bad cls");
    CHECK(CreateWindowExA(0, "STATIC", (LPCSTR)bad, WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) == NULL,
          "CreateWindowExA bad title");
    CHECK(CreateWindowExA(0, "STATIC", (LPCSTR)(two + 0xFF0), WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL) == NULL,
          "CreateWindowExA guard-page title");

    /* FindWindowExW/A guard-page title & bad cls probes */
    CHECK(FindWindowExW(NULL, NULL, (LPCWSTR)bad, NULL) == NULL, "FindWindowExW bad cls");
    CHECK(FindWindowExA(NULL, NULL, (LPCSTR)bad, NULL) == NULL, "FindWindowExA bad cls");
    /* Unterminated ANSI title right before PAGE_NOACCESS (tt_acp2w(..., -1) overrun) */
    CHECK(FindWindowExA(NULL, NULL, NULL, (LPCSTR)(two + 0xFF0)) == NULL, "FindWindowExA guard-page ANSI title");

    /* Unterminated 0x100000-WCHAR Unicode title right before PAGE_NOACCESS (tlen+1 overrun!) */
    size_t big_bytes = (size_t)0x100000 * sizeof(WCHAR);
    BYTE *big = (BYTE *)VirtualAlloc(NULL, big_bytes + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc big WCHAR buffer");
    if (big) {
        WCHAR *wb = (WCHAR *)big;
        for (size_t i = 0; i < 0x100000; i++) wb[i] = L'Z';
        CHECK(VirtualProtect(big + big_bytes, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect big tail NOACCESS");
        CHECK(FindWindowExW(NULL, NULL, NULL, wb) == NULL, "FindWindowExW 0x100000-WCHAR guard-page title");
        VirtualFree(big, 0, MEM_RELEASE);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(two, 0, MEM_RELEASE);
}

/* ================================================================== H14B-19 */

typedef struct {
    int count;
    HDC expected_dc;
    int hdc_matched;
    RECT last_rc;
} mon_enum_ctx;

static BOOL CALLBACK test_mon_cb(HMONITOR hm, HDC hdc, LPRECT rc, LPARAM lp)
{
    mon_enum_ctx *c = (mon_enum_ctx *)lp;
    (void)hm;
    c->count++;
    if (hdc == c->expected_dc) c->hdc_matched++;
    if (rc) c->last_rc = *rc;
    return TRUE;
}

static BOOL CALLBACK test_win_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return TRUE;
}

static void test_h14b_19_enum_monitors_and_windows(void)
{
    /* Invalid HDC must fail */
    mon_enum_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    CHECK(!EnumDisplayMonitors((HDC)(ULONG_PTR)0x123456, NULL, test_mon_cb, (LPARAM)&ctx) && ctx.count == 0,
          "EnumDisplayMonitors invalid HDC must fail (count=%d)", ctx.count);

    /* Non-executable (RW) callback must fail without crashing */
    BYTE *nx_buf = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(nx_buf != NULL, "VirtualAlloc nx_buf");
    if (nx_buf) {
        nx_buf[0] = 0xC3; /* ret */
        CHECK(!EnumDisplayMonitors(NULL, NULL, (MONITORENUMPROC)(void *)nx_buf, 0),
              "EnumDisplayMonitors NX callback rejected");
        CHECK(!EnumDisplayMonitors(NULL, NULL, NULL, 0), "EnumDisplayMonitors NULL callback rejected");
    }

    /* Valid window DC: passes hdcMonitor == dc, clips to DC clip box, uses DC coords */
    ensure_class(L"H14B_MonCls", simple_wndproc);
    HWND hw = CreateWindowExW(0, L"H14B_MonCls", L"mon", WS_POPUP | WS_VISIBLE,
                              100, 120, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW for EnumDisplayMonitors");
    if (hw) {
        HDC dc = GetDC(hw);
        CHECK(dc != NULL, "GetDC(hw)");
        if (dc) {
            memset(&ctx, 0, sizeof ctx);
            ctx.expected_dc = dc;
            BOOL ok = EnumDisplayMonitors(dc, NULL, test_mon_cb, (LPARAM)&ctx);
            CHECK(ok && ctx.count >= 1 && ctx.hdc_matched == ctx.count,
                  "EnumDisplayMonitors(dc): ok=%d count=%d hdc_matched=%d", ok, ctx.count, ctx.hdc_matched);
            CHECK(ctx.last_rc.left >= 0 && ctx.last_rc.top >= 0 &&
                  ctx.last_rc.right <= 200 && ctx.last_rc.bottom <= 150 &&
                  ctx.last_rc.right > ctx.last_rc.left && ctx.last_rc.bottom > ctx.last_rc.top,
                  "EnumDisplayMonitors(dc) rect in DC coords: (%ld,%ld,%ld,%ld)",
                  ctx.last_rc.left, ctx.last_rc.top, ctx.last_rc.right, ctx.last_rc.bottom);

            /* IntersectClipRect clips lprcMonitor */
            IntersectClipRect(dc, 10, 20, 90, 80);
            memset(&ctx, 0, sizeof ctx);
            ctx.expected_dc = dc;
            ok = EnumDisplayMonitors(dc, NULL, test_mon_cb, (LPARAM)&ctx);
            CHECK(ok && ctx.count == 1 &&
                  ctx.last_rc.left == 10 && ctx.last_rc.top == 20 &&
                  ctx.last_rc.right == 90 && ctx.last_rc.bottom == 80,
                  "EnumDisplayMonitors(dc clipped): ok=%d cnt=%d rc=(%ld,%ld,%ld,%ld)",
                  ok, ctx.count, ctx.last_rc.left, ctx.last_rc.top, ctx.last_rc.right, ctx.last_rc.bottom);

            /* Empty clip invokes 0 callbacks and returns TRUE */
            IntersectClipRect(dc, 150, 150, 160, 160);
            memset(&ctx, 0, sizeof ctx);
            ctx.expected_dc = dc;
            ok = EnumDisplayMonitors(dc, NULL, test_mon_cb, (LPARAM)&ctx);
            CHECK(ok && ctx.count == 0, "EnumDisplayMonitors empty clip: ok=%d cnt=%d", ok, ctx.count);

            ReleaseDC(hw, dc);
        }

        /* Screen DC */
        HDC sdc = GetDC(NULL);
        CHECK(sdc != NULL, "GetDC(NULL)");
        if (sdc) {
            memset(&ctx, 0, sizeof ctx);
            ctx.expected_dc = sdc;
            BOOL ok = EnumDisplayMonitors(sdc, NULL, test_mon_cb, (LPARAM)&ctx);
            CHECK(ok && ctx.count >= 1 && ctx.hdc_matched == ctx.count,
                  "EnumDisplayMonitors(screen dc): ok=%d cnt=%d matched=%d", ok, ctx.count, ctx.hdc_matched);
            ReleaseDC(NULL, sdc);
        }

        /* EnumWindows / EnumThreadWindows / EnumChildWindows NULL & NX rejection */
        HWND child = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 20, 20, hw, NULL, NULL, NULL);
        CHECK(child != NULL, "CreateWindowExW child");
        int seen = 0;
        CHECK(EnumChildWindows(hw, test_win_cb, (LPARAM)&seen) && seen >= 1, "EnumChildWindows valid cb");
        CHECK(!EnumWindows(NULL, 0), "EnumWindows NULL cb");
        CHECK(!EnumThreadWindows(GetCurrentThreadId(), NULL, 0), "EnumThreadWindows NULL cb");
        CHECK(!EnumChildWindows(hw, NULL, 0), "EnumChildWindows NULL cb");
        if (nx_buf) {
            CHECK(!EnumWindows((WNDENUMPROC)(void *)nx_buf, 0), "EnumWindows NX cb");
            CHECK(!EnumThreadWindows(GetCurrentThreadId(), (WNDENUMPROC)(void *)nx_buf, 0), "EnumThreadWindows NX cb");
            CHECK(!EnumChildWindows(hw, (WNDENUMPROC)(void *)nx_buf, 0), "EnumChildWindows NX cb");
        }
        DestroyWindow(hw);
    }
    if (nx_buf) VirtualFree(nx_buf, 0, MEM_RELEASE);
}

/* ================================================================== H14B-21 */

static void test_h14b_21_mixed_dpi_defer_window_pos(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pGetDisplayConfigBufferSizes_t pGdcbs =
        (pGetDisplayConfigBufferSizes_t)(void *)GetProcAddress(u32, "GetDisplayConfigBufferSizes");
    pQueryDisplayConfig_t pQdc =
        (pQueryDisplayConfig_t)(void *)GetProcAddress(u32, "QueryDisplayConfig");
    pDisplayConfigSetDeviceInfo_t pDcsdi =
        (pDisplayConfigSetDeviceInfo_t)(void *)GetProcAddress(u32, "DisplayConfigSetDeviceInfo");
    pSetThreadDpiAwarenessContext_t pSetDpiCtx =
        (pSetThreadDpiAwarenessContext_t)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    pGetDpiForWindow_t pGetWinDpi =
        (pGetDpiForWindow_t)(void *)GetProcAddress(u32, "GetDpiForWindow");

    CHECK(pGdcbs && pQdc && pDcsdi && pSetDpiCtx && pGetWinDpi, "DPI/DisplayConfig APIs available");
    if (!pGdcbs || !pQdc || !pDcsdi || !pSetDpiCtx || !pGetWinDpi) return;

    UINT32 np = 0, nm = 0;
    if (pGdcbs(2 /* QDC_ONLY_ACTIVE_PATHS */, &np, &nm) != 0 || np == 0) {
        CHECK(0, "GetDisplayConfigBufferSizes failed");
        return;
    }
    BYTE *pbuf = (BYTE *)calloc(np, 72);
    BYTE *mbuf = (BYTE *)calloc(nm, 64);
    LONG qres = pQdc(2, &np, pbuf, &nm, mbuf, NULL);
    CHECK(qres == 0 && np >= 1, "QueryDisplayConfig failed res=%ld", (long)qres);
    LUID adapter = { 0, 0 };
    UINT32 src_id = 0;
    if (qres == 0 && np >= 1) {
        memcpy(&adapter, pbuf, sizeof adapter);
        memcpy(&src_id, pbuf + 8, sizeof src_id);
    }
    free(pbuf);
    free(mbuf);
    if (qres != 0) return;

    /* Set primary monitor to 150% (step 2 -> 144 DPI, valid on 1920x1080 headless). */
    DC_SET_DPI_LOCAL req;
    req.type = (UINT32)-4;
    req.size = sizeof req;
    req.adapterId = adapter;
    req.id = src_id;
    req.relativeDpi = 2; /* 150% */
    LONG sres = pDcsdi(&req);
    CHECK(sres == 0, "DisplayConfigSetDeviceInfo 150%% failed %ld", (long)sres);

    HANDLE prev_ctx = pSetDpiCtx((HANDLE)(LONG_PTR)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */);
    ensure_class(L"H14B_DpiCls", simple_wndproc);
    HWND h1 = CreateWindowExW(0, L"H14B_DpiCls", L"dpi1", WS_POPUP,
                              0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND h2 = CreateWindowExW(0, L"H14B_DpiCls", L"dpi2", WS_POPUP,
                              0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h1 != NULL && h2 != NULL, "CreateWindowExW PMv2 batch");
    if (h1 && h2) {
        UINT wdpi = pGetWinDpi(h1);
        CHECK(wdpi == 144, "expected window DPI 144, got %u", wdpi);

        /* Switch thread to UNAWARE (96 DPI): test single-entry AND multi-entry batch (end_defer_window_pos_batch) */
        pSetDpiCtx((HANDLE)(LONG_PTR)-1 /* DPI_AWARENESS_CONTEXT_UNAWARE */);
        HDWP hdwp1 = BeginDeferWindowPos(1);
        CHECK(hdwp1 != NULL, "BeginDeferWindowPos(1)");
        if (hdwp1) {
            hdwp1 = DeferWindowPos(hdwp1, h1, NULL, 100, 50, 200, 150, SWP_NOZORDER | SWP_NOACTIVATE);
            CHECK(hdwp1 != NULL, "DeferWindowPos single");
            if (hdwp1) CHECK(EndDeferWindowPos(hdwp1), "EndDeferWindowPos single");
        }
        HDWP hdwp2 = BeginDeferWindowPos(2);
        CHECK(hdwp2 != NULL, "BeginDeferWindowPos(2)");
        if (hdwp2) {
            hdwp2 = DeferWindowPos(hdwp2, h1, NULL, 80, 40, 200, 150, SWP_NOZORDER | SWP_NOACTIVATE);
            if (hdwp2) hdwp2 = DeferWindowPos(hdwp2, h2, NULL, 120, 60, 160, 120, SWP_NOZORDER | SWP_NOACTIVATE);
            CHECK(hdwp2 != NULL, "DeferWindowPos batch");
            if (hdwp2) CHECK(EndDeferWindowPos(hdwp2), "EndDeferWindowPos batch");
        }

        /* Verify physical/PMv2 window rects are scaled 1.5x (300x225 and 240x180) */
        pSetDpiCtx((HANDLE)(LONG_PTR)-4);
        RECT rc1, rc2;
        CHECK(GetWindowRect(h1, &rc1) && GetWindowRect(h2, &rc2), "GetWindowRect PMv2");
        CHECK(rc1.right - rc1.left == 300 && rc1.bottom - rc1.top == 225,
              "DeferWindowPos batch h1 expected 300x225, got %ldx%ld",
              rc1.right - rc1.left, rc1.bottom - rc1.top);
        CHECK(rc2.right - rc2.left == 240 && rc2.bottom - rc2.top == 180,
              "DeferWindowPos batch h2 expected 240x180, got %ldx%ld",
              rc2.right - rc2.left, rc2.bottom - rc2.top);
    }
    if (h1) DestroyWindow(h1);
    if (h2) DestroyWindow(h2);

    pSetDpiCtx(prev_ctx);
    req.relativeDpi = 0;
    pDcsdi(&req);
}

/* ================================================================== H14B-22 */

static int g_cbt_mode = 0; /* 1 = cancel, 2 = longjmp unwind */
static HWND g_cbt_seen_hwnd = NULL;
static jmp_buf g_unwind_jb;
static HWND g_mmi_seen_hwnd = NULL;
static int g_mmi_unwind = 0;

static LRESULT CALLBACK cbt_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) {
        g_cbt_seen_hwnd = (HWND)wp;
        if (g_cbt_mode == 1) {
            SetPropW((HWND)wp, L"h14b_cbt_prop", (HANDLE)(ULONG_PTR)0x1234);
            return 1; /* cancel creation */
        }
        if (g_cbt_mode == 2) {
            longjmp(g_unwind_jb, 1);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK mmi_unwind_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETMINMAXINFO && g_mmi_unwind) {
        g_mmi_seen_hwnd = h;
        longjmp(g_unwind_jb, 2);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h14b_22_create_window_cbt_and_unwind(void)
{
    ensure_class(L"H14B_CbtCls", simple_wndproc);
    ensure_class(L"H14B_MmiCls", mmi_unwind_wndproc);

    HHOOK hk = SetWindowsHookExW(WH_CBT, cbt_hook_proc, NULL, GetCurrentThreadId());
    CHECK(hk != NULL, "SetWindowsHookExW WH_CBT");
    if (hk) {
        /* 1. HCBT_CREATEWND cancel cleans up slot, props, desktop map, title/extra */
        g_cbt_mode = 1;
        for (int i = 0; i < 64; i++) {
            g_cbt_seen_hwnd = NULL;
            HWND h = CreateWindowExW(0, L"H14B_CbtCls", L"cancelled_title", WS_OVERLAPPEDWINDOW,
                                     0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            CHECK(h == NULL, "CBT cancel iter %d returned %p", i, h);
            CHECK(g_cbt_seen_hwnd != NULL, "CBT saw hwnd iter %d", i);
            CHECK(!IsWindow(g_cbt_seen_hwnd), "CBT cancelled hwnd still valid iter %d", i);
            CHECK(GetPropW(g_cbt_seen_hwnd, L"h14b_cbt_prop") == NULL, "CBT cancelled prop leaked iter %d", i);
        }

        /* 2. Unwind out of HCBT_CREATEWND before win_link() must NOT leak windows[idx] */
        g_cbt_mode = 2;
        g_cbt_seen_hwnd = NULL;
        if (setjmp(g_unwind_jb) == 0) {
            CreateWindowExW(0, L"H14B_CbtCls", L"unwound_cbt", WS_OVERLAPPEDWINDOW,
                            0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            CHECK(0, "expected longjmp out of HCBT_CREATEWND");
        }
        g_cbt_mode = 0;
        CHECK(g_cbt_seen_hwnd != NULL, "CBT unwind saw hwnd");
        CHECK(!IsWindow(g_cbt_seen_hwnd), "CBT unwound hwnd leaked in windows[] (IsWindow=TRUE)");
        UnhookWindowsHookEx(hk);
    }

    /* 3. Unwind out of WM_GETMINMAXINFO (after win_link, while in_create=true) must tear down window */
    g_mmi_unwind = 1;
    g_mmi_seen_hwnd = NULL;
    if (setjmp(g_unwind_jb) == 0) {
        CreateWindowExW(0, L"H14B_MmiCls", L"unwound_mmi", WS_OVERLAPPEDWINDOW,
                        0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(0, "expected longjmp out of WM_GETMINMAXINFO");
    }
    g_mmi_unwind = 0;
    CHECK(g_mmi_seen_hwnd != NULL, "MMI unwind saw hwnd");
    CHECK(!IsWindow(g_mmi_seen_hwnd), "MMI unwound hwnd leaked (IsWindow=TRUE)");
}

/* ================================================================== H14B-23 */

#define WM_H14B_PING (WM_APP + 77)
static volatile int g_cb_done = 0;
static LRESULT g_cb_res = 0;

static void CALLBACK xproc_send_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m; (void)data;
    g_cb_res = res;
    g_cb_done = 1;
}

static LRESULT CALLBACK xproc_child_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_H14B_PING) {
        PostQuitMessage(0);
        return (LRESULT)(wp + 123);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_child_xproc(const char *tag)
{
    WCHAR title[64];
    MultiByteToWideChar(CP_ACP, 0, tag, -1, title, 64);
    ensure_class(L"H14B_XProcChild", xproc_child_wndproc);
    HWND h = CreateWindowExW(0, L"H14B_XProcChild", title, WS_POPUP,
                             0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!h) return 2;
    MSG msg;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 3000) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { DestroyWindow(h); return 0; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT);
    }
    DestroyWindow(h);
    return 1;
}

static void test_h14b_23_xproc_callback(void)
{
    char exe[MAX_PATH];
    if (!GetModuleFileNameA(NULL, exe, MAX_PATH)) { CHECK(0, "GetModuleFileNameA"); return; }
    char tag[64], cmd[MAX_PATH + 96];
    snprintf(tag, sizeof tag, "H14B_XWIN_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(cmd, sizeof cmd, "\"%s\" child_xproc %s", exe, tag);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess child_xproc");
    if (!pi.hProcess) return;

    WCHAR wtag[64];
    MultiByteToWideChar(CP_ACP, 0, tag, -1, wtag, 64);
    HWND remote = NULL;
    DWORD t0 = GetTickCount();
    while (!remote && GetTickCount() - t0 < 2000) {
        remote = FindWindowW(L"H14B_XProcChild", wtag);
        if (!remote) Sleep(10);
    }
    CHECK(remote != NULL, "FindWindowW child_xproc");
    if (remote) {
        g_cb_done = 0;
        g_cb_res = 0;
        CHECK(SendMessageCallbackW(remote, WM_H14B_PING, 400, 0, xproc_send_cb, 0x99),
              "SendMessageCallbackW cross-process");
        t0 = GetTickCount();
        while (!g_cb_done && GetTickCount() - t0 < 2000) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (!g_cb_done) MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
        }
        CHECK(g_cb_done && g_cb_res == 523,
              "xproc SendMessageCallbackW result expected 523, done=%d res=%ld", g_cb_done, (long)g_cb_res);
    }
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ================================================================== H14B-1 & H14B-20 (Wayland) */

static void pump_ms(DWORD ms)
{
    DWORD t0 = GetTickCount();
    MSG msg;
    while (GetTickCount() - t0 < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static void test_wayland_h14b_1_and_20(void)
{
    /* H14B-1: borderless fullscreen window minimized + restored must NOT shrink back to pre-fullscreen rect */
    POINT pt = { 0, 0 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    CHECK(GetMonitorInfoW(hm, &mi), "GetMonitorInfoW primary");
    int mon_w = mi.rcMonitor.right - mi.rcMonitor.left;
    int mon_h = mi.rcMonitor.bottom - mi.rcMonitor.top;
    CHECK(mon_w >= 640 && mon_h >= 480, "monitor size %dx%d", mon_w, mon_h);

    ensure_class(L"H14B_FsCls", simple_wndproc);
    /* Start windowed at a smaller size (400x300) */
    HWND h = CreateWindowExW(0, L"H14B_FsCls", L"fs_game", WS_POPUP,
                             50, 50, 400, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "CreateWindowExW fullscreen game");
    if (h) {
        ShowWindow(h, SW_SHOW);
        pump_ms(30);

        /* Switch to borderless fullscreen covering entire primary monitor */
        CHECK(SetWindowPos(h, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mon_w, mon_h,
                           SWP_SHOWWINDOW | SWP_FRAMECHANGED), "SetWindowPos fullscreen");
        pump_ms(30);

        RECT r_fs;
        CHECK(GetWindowRect(h, &r_fs), "GetWindowRect fullscreen");
        CHECK(r_fs.left == mi.rcMonitor.left && r_fs.top == mi.rcMonitor.top &&
              r_fs.right == mi.rcMonitor.right && r_fs.bottom == mi.rcMonitor.bottom,
              "fullscreen rect (%ld,%ld,%ld,%ld) != mon (%ld,%ld,%ld,%ld)",
              r_fs.left, r_fs.top, r_fs.right, r_fs.bottom,
              mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right, mi.rcMonitor.bottom);

        /* Minimize (Alt-Tab) then Restore */
        ShowWindow(h, SW_MINIMIZE);
        pump_ms(30);
        CHECK(IsIconic(h), "expected IsIconic after SW_MINIMIZE");

        WINDOWPLACEMENT wp;
        memset(&wp, 0, sizeof wp);
        wp.length = sizeof wp;
        CHECK(GetWindowPlacement(h, &wp), "GetWindowPlacement while minimized");
        CHECK(wp.rcNormalPosition.right - wp.rcNormalPosition.left == mon_w &&
              wp.rcNormalPosition.bottom - wp.rcNormalPosition.top == mon_h,
              "GetWindowPlacement rcNormalPosition shrank to %ldx%ld (expected %dx%d)",
              wp.rcNormalPosition.right - wp.rcNormalPosition.left,
              wp.rcNormalPosition.bottom - wp.rcNormalPosition.top, mon_w, mon_h);

        ShowWindow(h, SW_RESTORE);
        pump_ms(30);
        CHECK(!IsIconic(h), "expected !IsIconic after SW_RESTORE");

        RECT r_rest;
        CHECK(GetWindowRect(h, &r_rest), "GetWindowRect after SW_RESTORE");
        CHECK(r_rest.left == mi.rcMonitor.left && r_rest.top == mi.rcMonitor.top &&
              r_rest.right == mi.rcMonitor.right && r_rest.bottom == mi.rcMonitor.bottom,
              "restored fullscreen rect shrank to (%ld,%ld,%ld,%ld), expected (%ld,%ld,%ld,%ld)",
              r_rest.left, r_rest.top, r_rest.right, r_rest.bottom,
              mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right, mi.rcMonitor.bottom);

        /* H14B-20: hide cursor + SetCursorPos warp lock (no ClipCursor) + DestroyWindow */
        ShowCursor(FALSE);
        SetCursorPos(mi.rcMonitor.left + mon_w / 2, mi.rcMonitor.top + mon_h / 2);
        pump_ms(20);
        DestroyWindow(h);
        pump_ms(20);
        ShowCursor(TRUE);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child_xproc") == 0) {
        return run_child_xproc(argv[2]);
    }
    if (argc >= 2 && strcmp(argv[1], "wayland") == 0) {
        test_wayland_h14b_1_and_20();
        if (g_fails) {
            printf("TEST_H14B_U32WIN_1440 WAYLAND FAIL (%d)\n", g_fails);
            return 1;
        }
        printf("TEST_H14B_U32WIN_1440 WAYLAND OK\n");
        return 0;
    }

    test_h14b_2_nonlaa_display();
    test_h14b_18_probes_and_toctou();
    test_h14b_19_enum_monitors_and_windows();
    test_h14b_21_mixed_dpi_defer_window_pos();
    test_h14b_22_create_window_cbt_and_unwind();
    test_h14b_23_xproc_callback();

    if (g_fails) {
        printf("TEST_H14B_U32WIN_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H14B_U32WIN_1440 OK\n");
    return 0;
}
