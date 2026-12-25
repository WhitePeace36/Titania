/*
 * Wave 862 regression test: Win11 26100 Matrix Error-Code Parity across
 * tapi32.dll, winscard.dll, gdi32.dll, and user32.dll.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [wave_862:%d]: %s (gle=0x%lx)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SENTINEL 0x13572468u

/* ---- 1. tapi32.dll ---- */
static void test_tapi32(void)
{
    HMODULE hm = LoadLibraryA("tapi32.dll");
    CHECK(hm != NULL, "load tapi32.dll");
    if (!hm) return;

    typedef LONG (WINAPI *fn_lineClose)(DWORD);
    typedef LONG (WINAPI *fn_lineShutdown)(DWORD);
    typedef LONG (WINAPI *fn_lineOpenW)(DWORD, DWORD, DWORD *, DWORD, DWORD, DWORD_PTR, DWORD, DWORD, void *);
    typedef LONG (WINAPI *fn_lineGetCountry)(DWORD, DWORD, void *);
    typedef LONG (WINAPI *fn_lineGetStatusMessages)(DWORD, DWORD *, DWORD *);
    typedef LONG (WINAPI *fn_lineParkW)(DWORD, DWORD, LPCWSTR, void *);
    typedef LONG (WINAPI *fn_lineMonitorTones)(DWORD, void *, DWORD);
    typedef LONG (WINAPI *fn_lineSetCurrentLocation)(DWORD, DWORD);
    typedef LONG (WINAPI *fn_lineInitExW)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, void *);
    typedef LONG (WINAPI *fn_phoneClose)(DWORD);
    typedef LONG (WINAPI *fn_phoneShutdown)(DWORD);
    typedef LONG (WINAPI *fn_phoneGetRing)(DWORD, DWORD *, DWORD *);
    typedef LONG (WINAPI *fn_phoneSetHookSwitch)(DWORD, DWORD, DWORD);

    fn_lineClose pLineClose = (fn_lineClose)GetProcAddress(hm, "lineClose");
    fn_lineShutdown pLineShutdown = (fn_lineShutdown)GetProcAddress(hm, "lineShutdown");
    fn_lineOpenW pLineOpenW = (fn_lineOpenW)GetProcAddress(hm, "lineOpenW");
    fn_lineGetCountry pLineGetCountry = (fn_lineGetCountry)GetProcAddress(hm, "lineGetCountry");
    fn_lineGetCountry pLineGetCountryW = (fn_lineGetCountry)GetProcAddress(hm, "lineGetCountryW");
    fn_lineGetStatusMessages pLineGetSM = (fn_lineGetStatusMessages)GetProcAddress(hm, "lineGetStatusMessages");
    fn_lineParkW pLineParkW = (fn_lineParkW)GetProcAddress(hm, "lineParkW");
    fn_lineMonitorTones pLineMonTones = (fn_lineMonitorTones)GetProcAddress(hm, "lineMonitorTones");
    fn_lineSetCurrentLocation pLineSetLoc = (fn_lineSetCurrentLocation)GetProcAddress(hm, "lineSetCurrentLocation");
    fn_lineInitExW pLineInitExW = (fn_lineInitExW)GetProcAddress(hm, "lineInitializeExW");
    fn_phoneClose pPhoneClose = (fn_phoneClose)GetProcAddress(hm, "phoneClose");
    fn_phoneShutdown pPhoneShutdown = (fn_phoneShutdown)GetProcAddress(hm, "phoneShutdown");
    fn_phoneGetRing pPhoneGetRing = (fn_phoneGetRing)GetProcAddress(hm, "phoneGetRing");
    fn_phoneSetHookSwitch pPhoneSetHS = (fn_phoneSetHookSwitch)GetProcAddress(hm, "phoneSetHookSwitch");

    CHECK(pLineClose && pLineShutdown && pLineOpenW && pLineGetCountry && pLineGetCountryW &&
          pLineGetSM && pLineParkW && pLineSetLoc && pLineInitExW &&
          pPhoneClose && pPhoneShutdown && pPhoneGetRing && pPhoneSetHS, "resolve tapi32 exports");
    if (!pLineClose || !pLineShutdown || !pLineOpenW || !pLineGetCountry || !pLineGetCountryW ||
        !pLineGetSM || !pLineParkW || !pLineSetLoc || !pLineInitExW ||
        !pPhoneClose || !pPhoneShutdown || !pPhoneGetRing || !pPhoneSetHS) return;

    /* Uninitialized line* -> LINEERR_UNINITIALIZED (0x80000050) + GLE=0 */
    SetLastError(SENTINEL);
    CHECK((DWORD)pLineClose(0) == 0x80000050u && GetLastError() == 0, "lineClose uninit -> 0x80000050");
    SetLastError(SENTINEL);
    CHECK((DWORD)pLineShutdown(0) == 0x80000050u && GetLastError() == 0, "lineShutdown uninit -> 0x80000050");
    DWORD hline = 0;
    SetLastError(SENTINEL);
    CHECK((DWORD)pLineOpenW(0, 0, &hline, 0x00020000u, 0, 0, 1, 0, NULL) == 0x80000050u && GetLastError() == 0,
          "lineOpenW uninit -> 0x80000050");

    /* Uninitialized phone* -> PHONEERR_UNINITIALIZED (0x90000022) + GLE=0 */
    SetLastError(SENTINEL);
    CHECK((DWORD)pPhoneClose(0) == 0x90000022u && GetLastError() == 0, "phoneClose uninit -> 0x90000022");
    SetLastError(SENTINEL);
    CHECK((DWORD)pPhoneShutdown(0) == 0x90000022u && GetLastError() == 0, "phoneShutdown uninit -> 0x90000022");

    /* API version & legacy lineGetCountry pointer precedence */
    DWORD cl_buf[16] = { sizeof(cl_buf) };
    CHECK((DWORD)pLineGetCountryW(0, 0x00010002u, cl_buf) == 0x8000000cu, "lineGetCountryW ver too low");
    CHECK((DWORD)pLineGetCountryW(0, 0x00030002u, cl_buf) == 0x8000000cu, "lineGetCountryW ver too high");
    CHECK((DWORD)pLineGetCountry(0, 0, NULL) == 0x80000035u, "lineGetCountry NULL ptr before ver");

    /* Aliased out-pointers & parameter checks */
    DWORD d = 0;
    CHECK((DWORD)pLineGetSM(0, &d, &d) == 0x80000035u, "lineGetStatusMessages aliased ptrs");
    CHECK((DWORD)pPhoneGetRing(0, &d, &d) == 0x90000015u, "phoneGetRing aliased ptrs");
    CHECK((DWORD)pLineParkW(0, 0, NULL, NULL) == 0x80000034u, "lineParkW mode=0 -> INVALPARKMODE");
    if (pLineMonTones) {
        void *bad_tones = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_tones != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (bad_tones) {
            CHECK((DWORD)pLineMonTones(0, bad_tones, 0x40000000u) == 0x80000035u,
                  "lineMonitorTones overflow n=0x40000000 -> INVALPOINTER");
            VirtualFree(bad_tones, 0, MEM_RELEASE);
        }
    }
    CHECK((DWORD)pPhoneSetHS(0, 0, 0) == 0x9000000fu, "phoneSetHookSwitch dev=0 -> INVALHOOKSWITCHDEV");
    CHECK((DWORD)pLineSetLoc(0, 0) == 0x8000000eu, "lineSetCurrentLocation(0,0) -> INIFILECORRUPT");
    CHECK((DWORD)pLineSetLoc(0, 99) == 0x8000002Du, "lineSetCurrentLocation(0,99) -> INVALLOCATION");

    /* Initialized session + double shutdown compatibility */
    DWORD app = 0, ndev = 0, ver = 0x00020002u;
    struct { DWORD dwTotalSize, dwNeededSize, dwUsedSize, dwOptions; HANDLE hEvent; DWORD dwCompletionKey; } lp = { 0 };
    lp.dwTotalSize = sizeof(lp);
    lp.dwOptions = 2 /* LINEINITIALIZEEXOPTION_USEEVENT */;
    CHECK(pLineInitExW(&app, GetModuleHandleW(NULL), NULL, L"w862", &ndev, &ver, &lp) == 0 && app != 0,
          "lineInitializeExW succeeds");
    CHECK(pLineShutdown(app) == 0, "lineShutdown(app) succeeds");
    CHECK((DWORD)pLineShutdown(app) == 0x80000014u, "double lineShutdown -> INVALAPPHANDLE");
}

/* ---- 2. winscard.dll ---- */
static void test_winscard(void)
{
    HMODULE hm = LoadLibraryA("winscard.dll");
    CHECK(hm != NULL, "load winscard.dll");
    if (!hm) return;

    typedef ULONG_PTR SCARDCONTEXT_;
    typedef ULONG_PTR SCARDHANDLE_;
    typedef LONG (WINAPI *fn_est)(DWORD, LPCVOID, LPCVOID, SCARDCONTEXT_ *);
    typedef LONG (WINAPI *fn_rel)(SCARDCONTEXT_);
    typedef LONG (WINAPI *fn_val)(SCARDCONTEXT_);
    typedef LONG (WINAPI *fn_can)(SCARDCONTEXT_);
    typedef LONG (WINAPI *fn_con)(SCARDCONTEXT_, LPCWSTR, DWORD, DWORD, SCARDHANDLE_ *, DWORD *);
    typedef LONG (WINAPI *fn_dis)(SCARDHANDLE_, DWORD);
    typedef LONG (WINAPI *fn_btx)(SCARDHANDLE_);

    fn_est pEst = (fn_est)GetProcAddress(hm, "SCardEstablishContext");
    fn_rel pRel = (fn_rel)GetProcAddress(hm, "SCardReleaseContext");
    fn_val pVal = (fn_val)GetProcAddress(hm, "SCardIsValidContext");
    fn_can pCan = (fn_can)GetProcAddress(hm, "SCardCancel");
    fn_con pCon = (fn_con)GetProcAddress(hm, "SCardConnectW");
    fn_dis pDis = (fn_dis)GetProcAddress(hm, "SCardDisconnect");
    fn_btx pBtx = (fn_btx)GetProcAddress(hm, "SCardBeginTransaction");

    CHECK(pEst && pRel && pVal && pCan && pCon && pDis && pBtx, "resolve winscard exports");
    if (!pEst || !pRel || !pVal || !pCan || !pCon || !pDis || !pBtx) return;

    /* Scope checked before phContext */
    CHECK((DWORD)pEst(99, NULL, NULL, NULL) == 0x80100011u, "SCardEstablishContext bad scope before NULL out");
    CHECK((DWORD)pEst(0, (void *)1, NULL, NULL) == 0x80100011u, "SCardEstablishContext reserved before NULL out");

    /* Never-established handles -> ERROR_INVALID_HANDLE (0x6) */
    SCARDCONTEXT_ bogus = (SCARDCONTEXT_)0xdeadbeefu;
    CHECK((DWORD)pVal(0) == ERROR_INVALID_HANDLE, "SCardIsValidContext(0) -> 6");
    CHECK((DWORD)pVal(bogus) == ERROR_INVALID_HANDLE, "SCardIsValidContext(bogus) -> 6");
    CHECK((DWORD)pRel(0) == ERROR_INVALID_HANDLE, "SCardReleaseContext(0) -> 6");
    CHECK((DWORD)pRel(bogus) == ERROR_INVALID_HANDLE, "SCardReleaseContext(bogus) -> 6");
    CHECK((DWORD)pCan(bogus) == ERROR_INVALID_HANDLE, "SCardCancel(bogus) -> 6");
    CHECK((DWORD)pDis((SCARDHANDLE_)0xdeadbeefu, 99) == ERROR_INVALID_HANDLE, "SCardDisconnect(bogus) -> 6");
    CHECK((DWORD)pBtx((SCARDHANDLE_)0xdeadbeefu) == ERROR_INVALID_HANDLE, "SCardBeginTransaction(bogus) -> 6");

    /* SCardConnectW ordering: required ptrs -> hContext -> sharemode */
    SCARDHANDLE_ hc = 0;
    DWORD proto = 0;
    CHECK((DWORD)pCon(0, NULL, 0, 0, NULL, NULL) == 0x80100004u, "SCardConnectW NULL ptrs -> INVALID_PARAMETER");
    CHECK((DWORD)pCon(bogus, L"Reader", 0, 0, &hc, &proto) == ERROR_INVALID_HANDLE, "SCardConnectW bogus ctx -> 6");

    /* Released real context still returns SCARD_E_INVALID_HANDLE (0x80100003) */
    SCARDCONTEXT_ ctx = 0;
    CHECK(pEst(0, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext valid");
    CHECK(pRel(ctx) == 0, "SCardReleaseContext valid");
    CHECK((DWORD)pVal(ctx) == 0x80100003u, "SCardIsValidContext(released) -> 0x80100003");
    CHECK((DWORD)pRel(ctx) == 0x80100003u, "SCardReleaseContext(released) -> 0x80100003");
}

/* ---- 3. gdi32.dll ---- */
static void test_gdi32(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "gdi32 loaded");
    if (!gdi) return;

    /* D3DKMT NULL -> STATUS_INVALID_PARAMETER (0xC000000D) */
    typedef LONG (WINAPI *fn_kmt1)(void *);
    fn_kmt1 pOpenHdc = (fn_kmt1)GetProcAddress(gdi, "D3DKMTOpenAdapterFromHdc");
    fn_kmt1 pCloseAd = (fn_kmt1)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    fn_kmt1 pCreateDC = (fn_kmt1)GetProcAddress(gdi, "D3DKMTCreateDCFromMemory");
    if (pOpenHdc) CHECK((DWORD)pOpenHdc(NULL) == 0xC000000Du, "D3DKMTOpenAdapterFromHdc(NULL) -> 0xC000000D");
    if (pCloseAd) CHECK((DWORD)pCloseAd(NULL) == 0xC000000Du, "D3DKMTCloseAdapter(NULL) -> 0xC000000D");
    if (pCreateDC) CHECK((DWORD)pCreateDC(NULL) == 0xC000000Du, "D3DKMTCreateDCFromMemory(NULL) -> 0xC000000D");

    /* Invalid DC -> ERROR_INVALID_HANDLE (0x6) */
    HDC bad_dc = (HDC)(ULONG_PTR)0xdeadbeefu;
    SetLastError(SENTINEL); CHECK(!Ellipse(bad_dc, 0, 0, 10, 10) && GetLastError() == ERROR_INVALID_HANDLE, "Ellipse bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!RoundRect(bad_dc, 0, 0, 10, 10, 2, 2) && GetLastError() == ERROR_INVALID_HANDLE, "RoundRect bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!BeginPath(bad_dc) && GetLastError() == ERROR_INVALID_HANDLE, "BeginPath bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!EndPath(bad_dc) && GetLastError() == ERROR_INVALID_HANDLE, "EndPath bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!AbortPath(bad_dc) && GetLastError() == ERROR_INVALID_HANDLE, "AbortPath bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!FillPath(bad_dc) && GetLastError() == ERROR_INVALID_HANDLE, "FillPath bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!CancelDC(bad_dc) && GetLastError() == ERROR_INVALID_HANDLE, "CancelDC bad DC -> 6");
    COLORADJUSTMENT ca = { sizeof(ca) };
    SetLastError(SENTINEL); CHECK(!GetColorAdjustment(bad_dc, &ca) && GetLastError() == ERROR_INVALID_HANDLE, "GetColorAdjustment bad DC -> 6");
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd) };
    SetLastError(SENTINEL); CHECK(DescribePixelFormat(bad_dc, 1, sizeof(pfd), &pfd) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "DescribePixelFormat bad DC -> 6");

    /* GdiAlphaBlend zero dims vs non-zero dims with invalid DC */
    typedef BOOL (WINAPI *fn_gab)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
    fn_gab pGab = (fn_gab)GetProcAddress(gdi, "GdiAlphaBlend");
    if (pGab) {
        BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 };
        SetLastError(SENTINEL);
        CHECK(!pGab(NULL, 0, 0, 0, 0, NULL, 0, 0, 0, 0, bf) && GetLastError() == SENTINEL, "GdiAlphaBlend 0-dim GLE unchanged");
        SetLastError(SENTINEL);
        CHECK(!pGab(bad_dc, 0, 0, 4, 4, bad_dc, 0, 0, 4, 4, bf) && GetLastError() == ERROR_INVALID_HANDLE, "GdiAlphaBlend bad DC -> 6");
    }

    /* Color space, miter limit, CombineRgn, metafile, font resource */
    SetLastError(SENTINEL);
    CHECK(!DeleteColorSpace(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteColorSpace(NULL) -> 87");
    LOGCOLORSPACEW lcs = { 0 };
    SetLastError(SENTINEL);
    CHECK(!GetLogColorSpaceW(NULL, &lcs, 4) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetLogColorSpaceW tiny -> 122");
    FLOAT miter = 0.0f;
    SetLastError(SENTINEL);
    CHECK(!GetMiterLimit(NULL, &miter) && GetLastError() == ERROR_INVALID_PARAMETER, "GetMiterLimit(NULL) -> 87");
#ifdef _WIN64
    SetLastError(SENTINEL);
    CHECK(CombineRgn(NULL, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "CombineRgn mode=0 -> 87");
    SetLastError(SENTINEL);
    CHECK(CombineRgn(NULL, NULL, NULL, RGN_AND) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "CombineRgn bad rgn -> 6");
#endif
    SetLastError(SENTINEL);
    CHECK(GetEnhMetaFileW(L"") == NULL && GetLastError() == ERROR_INVALID_NAME, "GetEnhMetaFileW(\"\") -> 123");
    SetLastError(SENTINEL);
    CHECK(AddFontResourceA(NULL) == 0 && GetLastError() == SENTINEL, "AddFontResourceA(NULL) GLE unchanged");
    SetLastError(SENTINEL);
    CHECK(!RemoveFontMemResourceEx(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "RemoveFontMemResourceEx(NULL) -> 87");
}

/* ---- 4. user32.dll ---- */
static void test_user32(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "user32 loaded");
    if (!u32) return;

    HWND bad_w = (HWND)(ULONG_PTR)0xdeadbeefu;
    HMENU bad_m = (HMENU)(ULONG_PTR)0xdeadbeefu;
    HDC bad_dc = (HDC)(ULONG_PTR)0xdeadbeefu;

    /* Invalid HWND -> ERROR_INVALID_WINDOW_HANDLE (0x578) */
    SetLastError(SENTINEL); DefWindowProcW(NULL, WM_NULL, 0, 0);
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DefWindowProcW(NULL) -> 0x578");
    SetLastError(SENTINEL); DefWindowProcA(bad_w, WM_NULL, 0, 0);
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DefWindowProcA(bad) -> 0x578");
    SetLastError(SENTINEL); CHECK(!IsWindowEnabled(bad_w) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsWindowEnabled(bad) -> 0x578");
    SetLastError(SENTINEL); CHECK(!IsIconic(bad_w) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsIconic(bad) -> 0x578");
    SetLastError(SENTINEL); CHECK(!IsZoomed(bad_w) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsZoomed(bad) -> 0x578");
    SetLastError(SENTINEL); CHECK(!IsWindowUnicode(bad_w) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsWindowUnicode(bad) -> 0x578");

    /* GetDesktopWindow() must NOT be rejected with ERROR_INVALID_WINDOW_HANDLE */
    HWND desk = GetDesktopWindow();
    SetLastError(SENTINEL); CHECK(IsWindowEnabled(desk) && GetLastError() == SENTINEL, "IsWindowEnabled(desktop) -> TRUE");
    SetLastError(SENTINEL); CHECK(!IsIconic(desk) && GetLastError() == SENTINEL, "IsIconic(desktop) -> FALSE, GLE unchanged");
    SetLastError(SENTINEL); CHECK(!IsZoomed(desk) && GetLastError() == SENTINEL, "IsZoomed(desktop) -> FALSE, GLE unchanged");
    SetLastError(SENTINEL); CHECK(IsWindowUnicode(desk) && GetLastError() == SENTINEL, "IsWindowUnicode(desktop) -> TRUE");
    /* Win11 returns how many it arranged: none minimized here (user32:win:13358) */
    SetLastError(SENTINEL); CHECK(ArrangeIconicWindows(desk) == 0 && GetLastError() == SENTINEL, "ArrangeIconicWindows(desktop) ok");
    SetLastError(SENTINEL); CascadeWindows(desk, 0, NULL, 0, NULL);
    CHECK(GetLastError() == SENTINEL, "CascadeWindows(desktop) GLE unchanged");
    SetLastError(SENTINEL); TileWindows(desk, 0, NULL, 0, NULL);
    CHECK(GetLastError() == SENTINEL, "TileWindows(desktop) GLE unchanged");
    SetLastError(SENTINEL); CHECK(!GetWindowRect(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowRect(NULL,NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!GetClientRect(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetClientRect(NULL,NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!MapDialogRect(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "MapDialogRect(NULL,NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!InvalidateRgn(NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "InvalidateRgn(NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!ValidateRgn(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ValidateRgn(NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(ArrangeIconicWindows(NULL) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ArrangeIconicWindows(NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!EndPaint(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "EndPaint(NULL,NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!RemoveClipboardFormatListener(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "RemoveClipboardFormatListener(NULL) -> 0x578");
    SetLastError(SENTINEL); CHECK(!IsTouchWindow(NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsTouchWindow(NULL) -> 0x578");

    typedef BOOL (WINAPI *fn_cwmfe)(HWND, UINT, DWORD, void *);
    fn_cwmfe pCwmfe = (fn_cwmfe)GetProcAddress(u32, "ChangeWindowMessageFilterEx");
    if (pCwmfe) {
        SetLastError(SENTINEL);
        CHECK(!pCwmfe(NULL, WM_USER, 1, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ChangeWindowMessageFilterEx(NULL) -> 0x578");
    }

    /* Invalid HMENU -> ERROR_INVALID_MENU_HANDLE (0x579), HACCEL -> 0x57b */
    SetLastError(SENTINEL); CHECK(!IsMenu(bad_m) && GetLastError() == ERROR_INVALID_MENU_HANDLE, "IsMenu(bad) -> 0x579");
    SetLastError(SENTINEL); CHECK(GetMenuItemID(bad_m, 0) == (UINT)-1 && GetLastError() == ERROR_INVALID_MENU_HANDLE, "GetMenuItemID(bad) -> 0x579");
    SetLastError(SENTINEL); CHECK(GetSubMenu(bad_m, 0) == NULL && GetLastError() == ERROR_INVALID_MENU_HANDLE, "GetSubMenu(bad) -> 0x579");
    SetLastError(SENTINEL); CHECK(CopyAcceleratorTableW((HACCEL)(ULONG_PTR)0xdeadbeefu, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_ACCEL_HANDLE, "CopyAcceleratorTableW(bad) -> 0x57b");

    /* Invalid HDC -> ERROR_INVALID_HANDLE (0x6) */
    RECT rc = { 0, 0, 10, 10 };
    SetLastError(SENTINEL); CHECK(!DrawCaption(NULL, bad_dc, &rc, DC_TEXT) && GetLastError() == ERROR_INVALID_HANDLE, "DrawCaption bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!InvertRect(bad_dc, &rc) && GetLastError() == ERROR_INVALID_HANDLE, "InvertRect bad DC -> 6");
    SetLastError(SENTINEL); CHECK(!DrawFrameControl(bad_dc, &rc, DFC_BUTTON, DFCS_BUTTONPUSH) && GetLastError() == ERROR_INVALID_HANDLE, "DrawFrameControl bad DC -> 6");

    /* Resource error codes & touch/gesture NULL handles */
    SetLastError(SENTINEL); CHECK(LoadIconW(NULL, NULL) == NULL && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND, "LoadIconW(NULL,NULL) -> 0x715");
    SetLastError(SENTINEL); CHECK(LoadCursorW(NULL, NULL) == NULL && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND, "LoadCursorW(NULL,NULL) -> 0x716");
    SetLastError(SENTINEL); CHECK(LoadMenuW((HINSTANCE)(ULONG_PTR)0xdeadbeefu, MAKEINTRESOURCEW(1)) == NULL && GetLastError() == ERROR_RESOURCE_DATA_NOT_FOUND, "LoadMenuW(bad) -> 0x714");

    typedef BOOL (WINAPI *fn_ch)(HANDLE);
    fn_ch pCti = (fn_ch)GetProcAddress(u32, "CloseTouchInputHandle");
    fn_ch pCgi = (fn_ch)GetProcAddress(u32, "CloseGestureInfoHandle");
    if (pCti) {
        SetLastError(SENTINEL); CHECK(!pCti(NULL) && GetLastError() == SENTINEL, "CloseTouchInputHandle(NULL) GLE unchanged");
        SetLastError(SENTINEL); CHECK(!pCti((HANDLE)(ULONG_PTR)0xdeadbeefu) && GetLastError() == ERROR_INVALID_HANDLE, "CloseTouchInputHandle(bad) -> 6");
    }
    if (pCgi) {
        SetLastError(SENTINEL); CHECK(!pCgi(NULL) && GetLastError() == SENTINEL, "CloseGestureInfoHandle(NULL) GLE unchanged");
        SetLastError(SENTINEL); CHECK(!pCgi((HANDLE)(ULONG_PTR)0xdeadbeefu) && GetLastError() == ERROR_INVALID_HANDLE, "CloseGestureInfoHandle(bad) -> 6");
    }
}

int main(void)
{
    test_tapi32();
    test_winscard();
    test_gdi32();
    test_user32();
    if (g_fails) {
        printf("WAVE_862 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_862 OK\n");
    return 0;
}
