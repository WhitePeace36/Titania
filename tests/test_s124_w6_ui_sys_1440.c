/* Sweep-124 Wave 6 regression test (S124-OPEN-34, 35, 36, 38, 39):
 *   1. S124-OPEN-34 (imm.cpp): ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0) on empty composition returns TRUE.
 *   2. S124-OPEN-35 (shell_ext.cpp): double CloseThemeData(ht) returns E_HANDLE (0x80070006), keeping GetWindowTheme retention.
 *   3. S124-OPEN-36 (misc.cpp): DwmSetWindowAttribute / DwmGetWindowAttribute roundtrip for gettable 4-byte attributes.
 *   4. S124-OPEN-38 (winspool.cpp): GetPrinterW/A with pcbNeeded == NULL returns ERROR_INVALID_PARAMETER (87).
 *   5. S124-OPEN-39 (session.cpp): WTSFreeMemoryExW/A with pMemory == NULL returns FALSE.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. S124-OPEN-34: ImmNotifyIME(CPS_COMPLETE) on empty composition ---- */
#ifndef NI_COMPOSITIONSTR
#define NI_COMPOSITIONSTR 0x0015
#endif
#ifndef CPS_COMPLETE
#define CPS_COMPLETE 0x0001
#define CPS_CONVERT  0x0002
#define CPS_REVERT   0x0003
#define CPS_CANCEL   0x0004
#endif
#ifndef SCS_SETSTR
#define SCS_SETSTR 0x0009
#endif
#ifndef GCS_COMPSTR
#define GCS_COMPSTR   0x0008
#define GCS_RESULTSTR 0x0800
#endif

static int g_ime_comp_msgs = 0;
static int g_ime_end_msgs = 0;

static LRESULT CALLBACK ime_test_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_IME_COMPOSITION) g_ime_comp_msgs++;
    else if (msg == WM_IME_ENDCOMPOSITION) g_ime_end_msgs++;
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_s124_open34_imm_notify(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary imm32");
    if (!imm) return;

    typedef HANDLE (WINAPI *fn_GetContext)(HWND);
    typedef BOOL   (WINAPI *fn_ReleaseContext)(HWND, HANDLE);
    typedef BOOL   (WINAPI *fn_NotifyIME)(HANDLE, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *fn_SetCompW)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);
    typedef LONG   (WINAPI *fn_GetCompW)(HANDLE, DWORD, void *, DWORD);

    fn_GetContext     pGetCtx  = (fn_GetContext)GetProcAddress(imm, "ImmGetContext");
    fn_ReleaseContext pRelCtx  = (fn_ReleaseContext)GetProcAddress(imm, "ImmReleaseContext");
    fn_NotifyIME      pNotify  = (fn_NotifyIME)GetProcAddress(imm, "ImmNotifyIME");
    fn_SetCompW       pSetComp = (fn_SetCompW)GetProcAddress(imm, "ImmSetCompositionStringW");
    fn_GetCompW       pGetComp = (fn_GetCompW)GetProcAddress(imm, "ImmGetCompositionStringW");
    CHECK(pGetCtx && pRelCtx && pNotify && pSetComp && pGetComp, "imm32 exports");
    if (!pGetCtx || !pRelCtx || !pNotify || !pSetComp || !pGetComp) { FreeLibrary(imm); return; }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = ime_test_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S124W6ImeTestCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"ime", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindow ime");
    HANDLE himc = hw ? pGetCtx(hw) : NULL;
    CHECK(himc != NULL, "ImmGetContext");
    if (himc) {
        /* Empty composition: both CPS_COMPLETE and CPS_CANCEL succeed without sending WM_IME_COMPOSITION */
        g_ime_comp_msgs = 0;
        g_ime_end_msgs = 0;
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0) == TRUE,
              "S124-OPEN-34: empty CPS_COMPLETE must return TRUE");
        CHECK(g_ime_comp_msgs == 0 && g_ime_end_msgs == 0,
              "empty CPS_COMPLETE emitted comp=%d end=%d", g_ime_comp_msgs, g_ime_end_msgs);
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, CPS_CANCEL, 0) == TRUE,
              "empty CPS_CANCEL must return TRUE");
        CHECK(g_ime_comp_msgs == 0 && g_ime_end_msgs == 0,
              "empty CPS_CANCEL emitted comp=%d end=%d", g_ime_comp_msgs, g_ime_end_msgs);

        /* Non-empty composition -> CPS_COMPLETE produces result -> second CPS_COMPLETE still returns TRUE and preserves result */
        CHECK(pSetComp(himc, SCS_SETSTR, L"ab", 4, NULL, 0) == TRUE, "ImmSetCompositionStringW");
        g_ime_comp_msgs = 0;
        g_ime_end_msgs = 0;
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0) == TRUE, "non-empty CPS_COMPLETE");
        WCHAR rbuf[16];
        memset(rbuf, 0, sizeof rbuf);
        CHECK(pGetComp(himc, GCS_RESULTSTR, rbuf, sizeof rbuf) == 4 && memcmp(rbuf, L"ab", 4) == 0,
              "result string after 1st CPS_COMPLETE");
        CHECK(pGetComp(himc, GCS_COMPSTR, NULL, 0) == 0, "comp string empty after 1st CPS_COMPLETE");

        g_ime_comp_msgs = 0;
        g_ime_end_msgs = 0;
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, CPS_COMPLETE, 0) == TRUE,
              "S124-OPEN-34: 2nd CPS_COMPLETE on empty comp must return TRUE");
        CHECK(g_ime_comp_msgs == 0 && g_ime_end_msgs == 0,
              "2nd CPS_COMPLETE emitted comp=%d end=%d", g_ime_comp_msgs, g_ime_end_msgs);
        memset(rbuf, 0, sizeof rbuf);
        CHECK(pGetComp(himc, GCS_RESULTSTR, rbuf, sizeof rbuf) == 4 && memcmp(rbuf, L"ab", 4) == 0,
              "2nd CPS_COMPLETE preserved previous result string");

        /* Negative cases remain FALSE */
        SetLastError(0x12345);
        CHECK(pNotify(NULL, NI_COMPOSITIONSTR, CPS_COMPLETE, 0) == FALSE && GetLastError() == 0,
              "ImmNotifyIME(NULL) must return FALSE + gle=0");
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, CPS_CONVERT, 0) == FALSE, "CPS_CONVERT FALSE");
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, CPS_REVERT, 0) == FALSE, "CPS_REVERT FALSE");
        CHECK(pNotify(himc, NI_COMPOSITIONSTR, 0x99, 0) == FALSE, "bad index FALSE");

        pRelCtx(hw, himc);
    }
    if (hw) DestroyWindow(hw);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    FreeLibrary(imm);
}

/* ---- 2. S124-OPEN-35: uxtheme CloseThemeData double-close returns E_HANDLE ---- */
static void test_s124_open35_close_theme_data(void)
{
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL, "LoadLibrary uxtheme");
    if (!ux) return;

    typedef HANDLE  (WINAPI *fn_OpenTheme)(HWND, LPCWSTR);
    typedef HRESULT (WINAPI *fn_CloseTheme)(HANDLE);
    typedef HANDLE  (WINAPI *fn_GetWinTheme)(HWND);

    fn_OpenTheme  pOpen  = (fn_OpenTheme)GetProcAddress(ux, "OpenThemeData");
    fn_CloseTheme pClose = (fn_CloseTheme)GetProcAddress(ux, "CloseThemeData");
    fn_GetWinTheme pGetW = (fn_GetWinTheme)GetProcAddress(ux, "GetWindowTheme");
    CHECK(pOpen && pClose && pGetW, "uxtheme exports");
    if (!pOpen || !pClose || !pGetW) { FreeLibrary(ux); return; }

    /* NULL HWND theme handle: 1st close S_OK, 2nd & 3rd close E_HANDLE */
    HANDLE th_null = pOpen(NULL, L"Button");
    CHECK(th_null != NULL, "OpenThemeData(NULL, Button)");
    if (th_null) {
        HRESULT hr1 = pClose(th_null);
        HRESULT hr2 = pClose(th_null);
        HRESULT hr3 = pClose(th_null);
        CHECK(hr1 == S_OK, "1st CloseThemeData(NULL-hwnd) hr=0x%08lx", (unsigned long)hr1);
        CHECK(hr2 == (HRESULT)0x80070006u, "S124-OPEN-35: 2nd CloseThemeData(NULL-hwnd) expected E_HANDLE got 0x%08lx", (unsigned long)hr2);
        CHECK(hr3 == (HRESULT)0x80070006u, "3rd CloseThemeData(NULL-hwnd) expected E_HANDLE got 0x%08lx", (unsigned long)hr3);
    }

    /* Window-bound theme handle: GetWindowTheme retained after close, 2nd close still E_HANDLE */
    HWND hw = CreateWindowExW(0, L"STATIC", L"ux", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindow ux");
    if (hw) {
        HANDLE th_w = pOpen(hw, L"Button");
        CHECK(th_w != NULL && pGetW(hw) == th_w, "OpenThemeData(hw, Button) + GetWindowTheme");
        if (th_w) {
            HRESULT hr1 = pClose(th_w);
            HANDLE retained = pGetW(hw);
            HRESULT hr2 = pClose(th_w);
            CHECK(hr1 == S_OK, "1st CloseThemeData(hw) hr=0x%08lx", (unsigned long)hr1);
            CHECK(retained == th_w, "GetWindowTheme retention after CloseThemeData");
            CHECK(hr2 == (HRESULT)0x80070006u, "S124-OPEN-35: 2nd CloseThemeData(hw) expected E_HANDLE got 0x%08lx", (unsigned long)hr2);
        }
        DestroyWindow(hw);
    }

    CHECK(pClose(NULL) == (HRESULT)0x80070006u, "CloseThemeData(NULL) E_HANDLE");
    CHECK(pClose((HANDLE)(ULONG_PTR)0x12345) == (HRESULT)0x80070006u, "CloseThemeData(bogus) E_HANDLE");
    FreeLibrary(ux);
}

/* ---- 3. S124-OPEN-36: DwmSetWindowAttribute / DwmGetWindowAttribute roundtrip ---- */
static void test_s124_open36_dwm_attr_roundtrip(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "LoadLibrary dwmapi");
    if (!dwm) return;

    typedef HRESULT (WINAPI *fn_DwmGet)(HWND, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *fn_DwmSet)(HWND, DWORD, const void *, DWORD);

    fn_DwmGet pGet = (fn_DwmGet)GetProcAddress(dwm, "DwmGetWindowAttribute");
    fn_DwmSet pSet = (fn_DwmSet)GetProcAddress(dwm, "DwmSetWindowAttribute");
    CHECK(pGet && pSet, "dwmapi exports");
    if (!pGet || !pSet) { FreeLibrary(dwm); return; }

    HWND hw = CreateWindowExW(0, L"STATIC", L"dwm1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND hw2 = CreateWindowExW(0, L"STATIC", L"dwm2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND hc = CreateWindowExW(0, L"STATIC", L"dwmc", WS_CHILD, 0, 0, 20, 20, hw, NULL, NULL, NULL);
    CHECK(hw && hw2 && hc, "CreateWindow dwm");
    if (hw && hw2 && hc) {
        DWORD v = 99;
        /* Defaults read back 0 for 15, 16, 19, 20, 33, 38 */
        const DWORD attrs[] = { 15, 16, 19, 20, 33, 38 };
        for (size_t i = 0; i < sizeof attrs / sizeof attrs[0]; i++) {
            v = 99;
            CHECK(pGet(hw, attrs[i], &v, 4) == S_OK && v == 0,
                  "default DwmGet(%lu) v=%lu", (unsigned long)attrs[i], (unsigned long)v);
        }

        /* Dark mode (20) roundtrip + BOOL normalization */
        DWORD one = 1, zero = 0, two = 2, three = 3, four = 4, bad = 99;
        CHECK(pSet(hw, 20, &one, 4) == S_OK, "DwmSet(20, 1)");
        v = 99;
        CHECK(pGet(hw, 20, &v, 4) == S_OK && v == 1, "S124-OPEN-36: DwmGet(20) expected 1 got %lu", (unsigned long)v);
        CHECK(pSet(hw, 20, &two, 4) == S_OK, "DwmSet(20, 2)");
        v = 99;
        CHECK(pGet(hw, 20, &v, 4) == S_OK && v == 1, "DwmGet(20) BOOL normalized expected 1 got %lu", (unsigned long)v);
        CHECK(pSet(hw, 20, &zero, 4) == S_OK, "DwmSet(20, 0)");
        v = 99;
        CHECK(pGet(hw, 20, &v, 4) == S_OK && v == 0, "DwmGet(20) reset to 0 got %lu", (unsigned long)v);
        CHECK(pSet(hw, 20, &one, 4) == S_OK, "DwmSet(20, 1) again");

        /* Corner preference (33) roundtrip + invalid value does not overwrite */
        CHECK(pSet(hw, 33, &two, 4) == S_OK, "DwmSet(33, 2)");
        v = 99;
        CHECK(pGet(hw, 33, &v, 4) == S_OK && v == 2, "S124-OPEN-36: DwmGet(33) expected 2 got %lu", (unsigned long)v);
        CHECK(pSet(hw, 33, &bad, 4) == E_INVALIDARG, "DwmSet(33, 99) E_INVALIDARG");
        v = 99;
        CHECK(pGet(hw, 33, &v, 4) == S_OK && v == 2, "DwmGet(33) preserved after invalid set got %lu", (unsigned long)v);
        CHECK(pSet(hw, 33, &three, 4) == S_OK, "DwmSet(33, 3)");
        v = 99;
        CHECK(pGet(hw, 33, &v, 4) == S_OK && v == 3, "DwmGet(33) expected 3 got %lu", (unsigned long)v);

        /* System backdrop type (38) roundtrip */
        CHECK(pSet(hw, 38, &two, 4) == S_OK, "DwmSet(38, 2)");
        v = 99;
        CHECK(pGet(hw, 38, &v, 4) == S_OK && v == 2, "DwmGet(38) expected 2 got %lu", (unsigned long)v);
        CHECK(pSet(hw, 38, &four, 4) == S_OK, "DwmSet(38, 4)");
        v = 99;
        CHECK(pGet(hw, 38, &v, 4) == S_OK && v == 4, "DwmGet(38) expected 4 got %lu", (unsigned long)v);

        /* Freeze representation (15), passive update (16), host backdrop brush (19) */
        const DWORD bool_attrs[] = { 15, 16, 19 };
        for (size_t i = 0; i < 3; i++) {
            CHECK(pSet(hw, bool_attrs[i], &one, 4) == S_OK, "DwmSet(%lu, 1)", (unsigned long)bool_attrs[i]);
            v = 99;
            CHECK(pGet(hw, bool_attrs[i], &v, 4) == S_OK && v == 1,
                  "DwmGet(%lu) expected 1 got %lu", (unsigned long)bool_attrs[i], (unsigned long)v);
            CHECK(pSet(hw, bool_attrs[i], &zero, 4) == S_OK, "DwmSet(%lu, 0)", (unsigned long)bool_attrs[i]);
            v = 99;
            CHECK(pGet(hw, bool_attrs[i], &v, 4) == S_OK && v == 0,
                  "DwmGet(%lu) reset 0 got %lu", (unsigned long)bool_attrs[i], (unsigned long)v);
        }

        /* Isolation: hw2 still reads 0 for 20, 33, 38 */
        v = 99; CHECK(pGet(hw2, 20, &v, 4) == S_OK && v == 0, "hw2 isolation 20");
        v = 99; CHECK(pGet(hw2, 33, &v, 4) == S_OK && v == 0, "hw2 isolation 33");
        v = 99; CHECK(pGet(hw2, 38, &v, 4) == S_OK && v == 0, "hw2 isolation 38");

        /* Cloak (13 -> 14) and child extended frame bounds (9) still work */
        CHECK(pSet(hw, 13, &one, 4) == S_OK, "DwmSet(13, 1)");
        v = 99; CHECK(pGet(hw, 14, &v, 4) == S_OK && v == 1, "DwmGet(14) == 1");
        RECT rc;
        CHECK(pGet(hc, 9, &rc, sizeof rc) == (HRESULT)0x80070006u, "DwmGet(hc, 9) E_HANDLE");

        /* Destroyed window returns E_HANDLE */
        DestroyWindow(hc);
        DestroyWindow(hw);
        DestroyWindow(hw2);
        CHECK(pGet(hw, 20, &v, 4) == (HRESULT)0x80070006u, "DwmGet destroyed E_HANDLE");
        CHECK(pSet(hw, 20, &one, 4) == (HRESULT)0x80070006u, "DwmSet destroyed E_HANDLE");

        /* Churn 100 windows to exercise map GC sweep and verify fresh windows default to 0 */
        for (int i = 0; i < 100; i++) {
            HWND tmp = CreateWindowExW(0, L"STATIC", L"c", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            if (tmp) {
                v = 99;
                CHECK(pGet(tmp, 20, &v, 4) == S_OK && v == 0, "churn[%d] fresh dark_mode == 0", i);
                CHECK(pSet(tmp, 20, &one, 4) == S_OK && pSet(tmp, 33, &two, 4) == S_OK, "churn[%d] set", i);
                v = 0;
                CHECK(pGet(tmp, 33, &v, 4) == S_OK && v == 2, "churn[%d] get33 == 2", i);
                DestroyWindow(tmp);
            }
        }
    }
    FreeLibrary(dwm);
}

/* ---- 4. S124-OPEN-38: winspool GetPrinterW/A pcbNeeded == NULL -> ERROR_INVALID_PARAMETER (87) ---- */
typedef struct {
    LPWSTR pPrinterName;
    LPWSTR pServerName;
    DWORD  Attributes;
} TT_PRINTER_INFO_4W;

static void test_s124_open38_get_printer_null_needed(void)
{
    HMODULE ws = LoadLibraryA("winspool.drv");
    CHECK(ws != NULL, "LoadLibrary winspool.drv");
    if (!ws) return;

    typedef BOOL (WINAPI *fn_EnumPrintersW)(DWORD, LPWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    typedef BOOL (WINAPI *fn_OpenPrinterW)(LPWSTR, HANDLE *, void *);
    typedef BOOL (WINAPI *fn_ClosePrinter)(HANDLE);
    typedef BOOL (WINAPI *fn_GetPrinterW)(HANDLE, DWORD, BYTE *, DWORD, DWORD *);
    typedef BOOL (WINAPI *fn_GetPrinterA)(HANDLE, DWORD, BYTE *, DWORD, DWORD *);

    fn_EnumPrintersW pEnum  = (fn_EnumPrintersW)GetProcAddress(ws, "EnumPrintersW");
    fn_OpenPrinterW  pOpen  = (fn_OpenPrinterW)GetProcAddress(ws, "OpenPrinterW");
    fn_ClosePrinter  pClose = (fn_ClosePrinter)GetProcAddress(ws, "ClosePrinter");
    fn_GetPrinterW   pGetW  = (fn_GetPrinterW)GetProcAddress(ws, "GetPrinterW");
    fn_GetPrinterA   pGetA  = (fn_GetPrinterA)GetProcAddress(ws, "GetPrinterA");
    CHECK(pEnum && pOpen && pClose && pGetW && pGetA, "winspool exports");
    if (!pEnum || !pOpen || !pClose || !pGetW || !pGetA) { FreeLibrary(ws); return; }

    DWORD need = 0, ret = 0;
    pEnum(2 /* PRINTER_ENUM_LOCAL */, NULL, 4, NULL, 0, &need, &ret);
    CHECK(need > 0, "EnumPrintersW level 4 need=%lu", (unsigned long)need);
    BYTE *ebuf = need ? (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need) : NULL;
    CHECK(ebuf != NULL, "alloc enum buf");
    if (ebuf) {
        BOOL ok = pEnum(2, NULL, 4, ebuf, need, &need, &ret);
        CHECK(ok && ret >= 1, "EnumPrintersW level 4 ok=%d ret=%lu", ok, (unsigned long)ret);
        if (ok && ret >= 1) {
            TT_PRINTER_INFO_4W *p4 = (TT_PRINTER_INFO_4W *)ebuf;
            HANDLE hp = NULL;
            CHECK(pOpen(p4[0].pPrinterName, &hp, NULL) && hp != NULL, "OpenPrinterW");
            if (hp) {
                /* S124-OPEN-38: pcbNeeded == NULL must fail with ERROR_INVALID_PARAMETER (87), NOT 1780 */
                SetLastError(0x12345);
                BOOL rW = pGetW(hp, 2, NULL, 0, NULL);
                DWORD eW = GetLastError();
                CHECK(!rW && eW == ERROR_INVALID_PARAMETER,
                      "S124-OPEN-38: GetPrinterW(NULL pcbNeeded) r=%d gle=%lu (want 87)", rW, (unsigned long)eW);

                SetLastError(0x12345);
                BOOL rA = pGetA(hp, 2, NULL, 0, NULL);
                DWORD eA = GetLastError();
                CHECK(!rA && eA == ERROR_INVALID_PARAMETER,
                      "S124-OPEN-38: GetPrinterA(NULL pcbNeeded) r=%d gle=%lu (want 87)", rA, (unsigned long)eA);

                /* Invalid handle still takes precedence over NULL pcbNeeded */
                SetLastError(0x12345);
                BOOL rH = pGetW(NULL, 2, NULL, 0, NULL);
                DWORD eH = GetLastError();
                CHECK(!rH && eH == ERROR_INVALID_HANDLE,
                      "GetPrinterW(NULL handle, NULL pcbNeeded) r=%d gle=%lu (want 6)", rH, (unsigned long)eH);

                /* Invalid level (124) & size query (122) & full read still work */
                DWORD gneed = 0;
                SetLastError(0);
                CHECK(!pGetW(hp, 99, NULL, 0, &gneed) && GetLastError() == ERROR_INVALID_LEVEL, "level 99 -> 124");
                SetLastError(0);
                CHECK(!pGetW(hp, 2, NULL, 0, &gneed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && gneed > 0, "size query -> 122");
                BYTE *gbuf = gneed ? (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, gneed) : NULL;
                if (gbuf) {
                    CHECK(pGetW(hp, 2, gbuf, gneed, &gneed) == TRUE, "GetPrinterW level 2 full read");
                    HeapFree(GetProcessHeap(), 0, gbuf);
                }
                CHECK(pClose(hp) == TRUE, "ClosePrinter");
            }
        }
        HeapFree(GetProcessHeap(), 0, ebuf);
    }
    FreeLibrary(ws);
}

/* ---- 5. S124-OPEN-39: wtsapi32 WTSFreeMemoryExW/A(cls, NULL, count) -> FALSE ---- */
static void test_s124_open39_wts_free_memory_ex(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL, "LoadLibrary wtsapi32");
    if (!wts) return;

    typedef BOOL (WINAPI *fn_FreeEx)(DWORD, void *, ULONG);
    typedef BOOL (WINAPI *fn_EnumProcExW)(HANDLE, DWORD *, DWORD, void **, DWORD *);

    fn_FreeEx     pFreeW = (fn_FreeEx)GetProcAddress(wts, "WTSFreeMemoryExW");
    fn_FreeEx     pFreeA = (fn_FreeEx)GetProcAddress(wts, "WTSFreeMemoryExA");
    fn_EnumProcExW pEnum = (fn_EnumProcExW)GetProcAddress(wts, "WTSEnumerateProcessesExW");
    CHECK(pFreeW && pFreeA && pEnum, "wtsapi32 exports");
    if (!pFreeW || !pFreeA || !pEnum) { FreeLibrary(wts); return; }

    /* NULL pointer returns FALSE for every valid WTS_TYPE_CLASS (0, 1, 2) on both W and A */
    for (DWORD cls = 0; cls <= 2; cls++) {
        SetLastError(0);
        BOOL rw0 = pFreeW(cls, NULL, 0);
        CHECK(rw0 == FALSE, "S124-OPEN-39: WTSFreeMemoryExW(%lu, NULL, 0) expected FALSE got %d", (unsigned long)cls, rw0);
        SetLastError(0);
        BOOL rw1 = pFreeW(cls, NULL, 1);
        CHECK(rw1 == FALSE, "S124-OPEN-39: WTSFreeMemoryExW(%lu, NULL, 1) expected FALSE got %d", (unsigned long)cls, rw1);
        SetLastError(0);
        BOOL ra0 = pFreeA(cls, NULL, 0);
        CHECK(ra0 == FALSE, "S124-OPEN-39: WTSFreeMemoryExA(%lu, NULL, 0) expected FALSE got %d", (unsigned long)cls, ra0);
    }

    /* Invalid class returns FALSE + ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(pFreeW(99, NULL, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "WTSFreeMemoryExW(99, NULL, 0)");
    SetLastError(0);
    CHECK(pFreeA(99, NULL, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "WTSFreeMemoryExA(99, NULL, 0)");

    /* Real allocation still frees with TRUE and rejects double-free */
    DWORD level = 1, cnt = 0;
    void *raw = NULL;
    CHECK(pEnum(NULL, &level, (DWORD)-1, &raw, &cnt) && raw != NULL && cnt > 0, "WTSEnumerateProcessesExW");
    if (raw) {
        CHECK(pFreeW(1, raw, cnt) == TRUE, "WTSFreeMemoryExW valid free");
        SetLastError(0);
        CHECK(pFreeW(1, raw, cnt) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "WTSFreeMemoryExW double-free");
    }
    FreeLibrary(wts);
}

int main(void)
{
    test_s124_open34_imm_notify();
    test_s124_open35_close_theme_data();
    test_s124_open36_dwm_attr_roundtrip();
    test_s124_open38_get_printer_null_needed();
    test_s124_open39_wts_free_memory_ex();

    if (g_fail) {
        fprintf(stderr, "TEST_S124_W6_UI_SYS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S124_W6_UI_SYS_1440 OK\n");
    return 0;
}
