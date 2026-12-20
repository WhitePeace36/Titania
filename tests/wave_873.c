/*
 * Wave 873: Win11 26100 matrix error-code, GLE, and OK->EXC crash parity across
 * propsys, schannel, windowscodecs, atl, imagehlp, uiautomationcore, bluetoothapis,
 * psapi, wevtapi, userenv, plus wmi.dll ETW CreateTraceInstanceId/TraceEventInstance.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *gpa(HMODULE m, const char *name) { return (void *)GetProcAddress(m, name); }

/* 1. propsys.dll */
static void test_propsys(void)
{
    HMODULE m = LoadLibraryA("propsys.dll");
    CHECK(m != NULL, "LoadLibrary(propsys.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *reg_t)(LPCWSTR);
    typedef HRESULT (WINAPI *gps_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *psstr_t)(const void *, WCHAR *, UINT);
    typedef HRESULT (WINAPI *pvg_t)(const void *, GUID *);
    typedef ULONG   (WINAPI *pvu_t)(const void *, ULONG);
    typedef HRESULT (WINAPI *pvft_t)(const void *, DWORD, void *);
    typedef HRESULT (WINAPI *pvct_t)(void *, const void *, int, USHORT);
    typedef HRESULT (WINAPI *pvb_t)(const void *, WCHAR **);

    reg_t  pReg   = (reg_t)gpa(m, "PSRegisterPropertySchema");
    reg_t  pUnreg = (reg_t)gpa(m, "PSUnregisterPropertySchema");
    gps_t  pSys   = (gps_t)gpa(m, "PSGetPropertySystem");
    psstr_t pStr  = (psstr_t)gpa(m, "PSStringFromPropertyKey");
    pvg_t  pToG   = (pvg_t)gpa(m, "PropVariantToGUID");
    pvu_t  pToU32 = (pvu_t)gpa(m, "PropVariantToUInt32WithDefault");
    pvft_t pToFt  = (pvft_t)gpa(m, "PropVariantToFileTime");
    pvct_t pChg   = (pvct_t)gpa(m, "PropVariantChangeType");
    pvb_t  pToB   = (pvb_t)gpa(m, "PropVariantToBSTR");

    /* Without COM initialized: CO_E_NOTINITIALIZED, no crash on unmapped ptr / bad riid */
    CHECK(pReg((LPCWSTR)(uintptr_t)0x40) == CO_E_NOTINITIALIZED, "PSRegisterPropertySchema unmapped -> CO_E_NOTINITIALIZED");
    CHECK(pUnreg((LPCWSTR)(uintptr_t)0x40) == CO_E_NOTINITIALIZED, "PSUnregisterPropertySchema unmapped -> CO_E_NOTINITIALIZED");
    void *out = (void *)(uintptr_t)1;
    CHECK(pSys((const GUID *)(uintptr_t)0xfff4, &out) == CO_E_NOTINITIALIZED && out == NULL,
          "PSGetPropertySystem bad riid uninit -> CO_E_NOTINITIALIZED");

    /* PSStringFromPropertyKey checks cch <= 40 before touching pkey/psz (no crash) */
    CHECK(pStr((const void *)(uintptr_t)0x40, (WCHAR *)(uintptr_t)0x40, 16) == (HRESULT)0x8007007Au,
          "PSStringFromPropertyKey unmapped short buf -> INSUFFICIENT_BUFFER");

    /* PropVariantToGUID / ToUInt32WithDefault / ToFileTime / ChangeType / ToBSTR */
    BYTE pv_empty[24], pv_null[24], pv_dst[24];
    memset(pv_empty, 0, sizeof pv_empty);
    memset(pv_null, 0, sizeof pv_null);
    *(USHORT *)pv_null = VT_NULL;

    GUID g; memset(&g, 0xAA, sizeof g);
    CHECK(pToG(pv_empty, &g) == S_OK, "PropVariantToGUID(VT_EMPTY) -> S_OK");
    CHECK(pToG(pv_null, &g) == S_OK, "PropVariantToGUID(VT_NULL) -> S_OK");
    CHECK(pToU32(pv_empty, 7) == 7, "PropVariantToUInt32WithDefault(VT_EMPTY) -> default");
    CHECK(pToU32(pv_null, 7) == 0, "PropVariantToUInt32WithDefault(VT_NULL) -> 0");
    FILETIME ft;
    CHECK(pToFt(pv_null, 0, &ft) == E_INVALIDARG, "PropVariantToFileTime(VT_NULL) -> E_INVALIDARG");
    CHECK(pChg(pv_dst, pv_null, 0, VT_I4) == S_OK, "PropVariantChangeType(VT_NULL->VT_I4) -> S_OK");
    CHECK(pChg(pv_dst, pv_empty, 0xFFFF, VT_I4) == E_INVALIDARG, "PropVariantChangeType bad flags -> E_INVALIDARG");
    WCHAR *bstr = NULL;
    SetLastError(0x55aa1234);
    CHECK(pToB(pv_empty, &bstr) == S_OK && GetLastError() == 0, "PropVariantToBSTR clears GLE");
    if (bstr) SysFreeString(bstr);
    FreeLibrary(m);
}

/* 2. schannel.dll */
static void test_schannel(void)
{
    HMODULE m = LoadLibraryA("schannel.dll");
    CHECK(m != NULL, "LoadLibrary(schannel.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *ec_a_t)(LPCSTR, DWORD);
    typedef BOOL (WINAPI *ec_w_t)(LPCWSTR, DWORD);
    typedef LONG (WINAPI *qspi_a_t)(LPCSTR, void **);
    typedef LONG (WINAPI *qspi_w_t)(LPCWSTR, void **);
    typedef LONG (WINAPI *dsc_t)(void *);
    typedef LONG (WINAPI *seal_t)(void *, ULONG, void *, ULONG);
    typedef LONG (WINAPI *unseal_t)(void *, void *, ULONG, ULONG *);

    ec_a_t pEcA = (ec_a_t)gpa(m, "SslEmptyCacheA");
    ec_w_t pEcW = (ec_w_t)gpa(m, "SslEmptyCacheW");
    qspi_a_t pQA = (qspi_a_t)gpa(m, "QuerySecurityPackageInfoA");
    qspi_w_t pQW = (qspi_w_t)gpa(m, "QuerySecurityPackageInfoW");
    dsc_t pDel = (dsc_t)gpa(m, "DeleteSecurityContext");
    seal_t pSeal = (seal_t)gpa(m, "SealMessage");
    unseal_t pUnseal = (unseal_t)gpa(m, "UnsealMessage");

    SetLastError(0x55aa1234);
    CHECK(pEcA(NULL, 0) == TRUE && GetLastError() == 0, "SslEmptyCacheA sets GLE=0");
    SetLastError(0x55aa1234);
    CHECK(pEcW(NULL, 0) == TRUE && GetLastError() == 0, "SslEmptyCacheW sets GLE=0");
    CHECK(pQA(NULL, NULL) == (LONG)0x80090305u, "QuerySecurityPackageInfoA(NULL, NULL) -> SECPKG_NOT_FOUND");
    CHECK(pQW(NULL, NULL) == (LONG)0x80090305u, "QuerySecurityPackageInfoW(NULL, NULL) -> SECPKG_NOT_FOUND");
    ULONG_PTR zero_ctx[2] = { 0, 0 };
    CHECK(pDel(zero_ctx) == 0, "DeleteSecurityContext(zeroed) -> SEC_E_OK");
    CHECK(pSeal(NULL, 0, NULL, 0) == (LONG)0x80090301u, "SealMessage(NULL) -> SEC_E_INVALID_HANDLE");
    CHECK(pUnseal(NULL, NULL, 0, (ULONG *)(uintptr_t)0x40) == (LONG)0x80090301u, "UnsealMessage(NULL) -> SEC_E_INVALID_HANDLE");
    FreeLibrary(m);
}

/* 3. windowscodecs.dll */
static void test_wic(void)
{
    HMODULE m = LoadLibraryA("windowscodecs.dll");
    CHECK(m != NULL, "LoadLibrary(windowscodecs.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *fac_t)(UINT, void **);
    typedef HRESULT (WINAPI *sec_t)(UINT, UINT, const GUID *, HANDLE, UINT, UINT, void **);
    fac_t pFac = (fac_t)gpa(m, "WICCreateImagingFactory_Proxy");
    sec_t pSec = (sec_t)gpa(m, "WICCreateBitmapFromSection");

    CHECK(pFac(0, NULL) == E_INVALIDARG, "WICCreateImagingFactory_Proxy(0, NULL) -> E_INVALIDARG");
    CHECK(pFac(1, (void **)(uintptr_t)0x40) == (HRESULT)0x88982F0Bu,
          "WICCreateImagingFactory_Proxy bad sdk -> UNSUPPORTEDVERSION");
    GUID z = { 0 };
    void *bmp = NULL;
    SetLastError(0x55aa1234);
    CHECK(pSec(1, 1, &z, (HANDLE)(uintptr_t)0xfff4, 0, 0, &bmp) == (HRESULT)0x88982F50u && GetLastError() == 0,
          "WICCreateBitmapFromSection bad fmt clears GLE");
    FreeLibrary(m);
}

/* 4. atl.dll */
static void test_atl(void)
{
    HMODULE m = LoadLibraryA("atl.dll");
    CHECK(m != NULL, "LoadLibrary(atl.dll)");
    if (!m) return;

    typedef DWORD (WINAPI *ver_t)(void *);
    typedef HRESULT (WINAPI *mp_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *ax_attach_t)(void *, HWND, void **);
    typedef HRESULT (WINAPI *ax_get_t)(HWND, void **);
    typedef HRESULT (WINAPI *reg_cat_t)(const GUID *, const void *, BOOL);

    ver_t pVer = (ver_t)gpa(m, "AtlGetVersion");
    mp_t pMP = (mp_t)gpa(m, "AtlMarshalPtrInProc");
    ax_attach_t pAttach = (ax_attach_t)gpa(m, "AtlAxAttachControl");
    ax_get_t pGetCtrl = (ax_get_t)gpa(m, "AtlAxGetControl");
    ax_get_t pGetHost = (ax_get_t)gpa(m, "AtlAxGetHost");
    reg_cat_t pRegCat = (reg_cat_t)gpa(m, "AtlRegisterClassCategoriesHelper");

#ifdef _WIN64
    CHECK(pVer((void *)(uintptr_t)0x40) == 0x0301u, "AtlGetVersion x64 == 0x0301");
#else
    CHECK(pVer((void *)(uintptr_t)0x40) == 0x0300u, "AtlGetVersion x86 == 0x0300");
#endif
    CHECK(pMP(NULL, NULL, NULL) == E_POINTER, "AtlMarshalPtrInProc(0) -> E_POINTER");
    BYTE fake_unk[32]; memset(fake_unk, 0, sizeof fake_unk);
    GUID g = { 0 }; void *stm = NULL;
    CHECK(pMP(fake_unk, &g, &stm) == CO_E_NOTINITIALIZED, "AtlMarshalPtrInProc uninit -> CO_E_NOTINITIALIZED (no crash)");
    CHECK(pAttach(fake_unk, (HWND)(uintptr_t)0xfff4, &stm) == S_FALSE, "AtlAxAttachControl bad hwnd -> S_FALSE (no crash)");
    SetLastError(0);
    CHECK(pGetCtrl((HWND)(uintptr_t)0xfff4, &stm) == E_FAIL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "AtlAxGetControl bad hwnd -> E_FAIL + GLE 1400");
    SetLastError(0);
    CHECK(pGetHost((HWND)(uintptr_t)0xfff4, &stm) == E_FAIL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "AtlAxGetHost bad hwnd -> E_FAIL + GLE 1400");
    CHECK(pRegCat(NULL, NULL, FALSE) == S_OK, "AtlRegisterClassCategoriesHelper(NULL, NULL) -> S_OK");
    FreeLibrary(m);
}

/* 5. imagehlp.dll */
static void test_imagehlp(void)
{
    HMODULE m = LoadLibraryA("imagehlp.dll");
    CHECK(m != NULL, "LoadLibrary(imagehlp.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *ic_enum_t)(HANDLE, WORD, DWORD *, DWORD *, DWORD);
    typedef BOOL (WINAPI *rm_cv_t)(char *, char **, ULONG *);
    typedef void (WINAPI *rm_rel_t)(char *);
    typedef BOOL (WINAPI *touch_t)(HANDLE, SYSTEMTIME *);
    typedef BOOL (WINAPI *bind_t)(DWORD, const char *, const char *, const char *, void *);

    ic_enum_t pEnum = (ic_enum_t)gpa(m, "ImageEnumerateCertificates");
    rm_cv_t pRmCv = (rm_cv_t)gpa(m, "RemovePrivateCvSymbolic");
    rm_rel_t pRmRel = (rm_rel_t)gpa(m, "RemoveRelocations");
    touch_t pTouch = (touch_t)gpa(m, "TouchFileTimes");
    bind_t pBind = (bind_t)gpa(m, "BindImageEx");

    DWORD cnt = 0;
    SetLastError(0);
    CHECK(!pEnum((HANDLE)(uintptr_t)0xfff4, 0, &cnt, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "ImageEnumerateCertificates bad handle -> GLE=87");
    SetLastError(0x55aa1234);
    CHECK(!pRmCv(NULL, NULL, NULL) && GetLastError() == 0x55aa1234, "RemovePrivateCvSymbolic preserves GLE");
    SetLastError(0x55aa1234);
    pRmRel(NULL);
    CHECK(GetLastError() == 0x55aa1234, "RemoveRelocations preserves GLE");
    SetLastError(0);
    CHECK(!pTouch(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "TouchFileTimes(NULL, NULL) -> GLE=6");
    SetLastError(0x55aa1234);
    CHECK(!pBind(0, (const char *)(uintptr_t)0x40, NULL, NULL, NULL) && GetLastError() == 0x55aa1234,
          "BindImageEx unmapped -> preserves GLE");
    FreeLibrary(m);
}

/* 6. uiautomationcore.dll */
static void test_uia(void)
{
    HMODULE m = LoadLibraryA("uiautomationcore.dll");
    CHECK(m != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *has_t)(HWND);
    typedef HRESULT (WINAPI *host_t)(HWND, void **);
    typedef HRESULT (WINAPI *node_t)(HWND, void **);
    typedef HRESULT (WINAPI *evw_t)(void *, HWND);
    typedef HRESULT (WINAPI *pfa_t)(void *, LONG, DWORD, void **);

    has_t pHas = (has_t)gpa(m, "UiaHasServerSideProvider");
    host_t pHost = (host_t)gpa(m, "UiaHostProviderFromHwnd");
    node_t pNode = (node_t)gpa(m, "UiaNodeFromHandle");
    evw_t pEvW = (evw_t)gpa(m, "UiaEventAddWindow");
    pfa_t pPfa = (pfa_t)gpa(m, "UiaProviderFromIAccessible");

    SetLastError(0);
    CHECK(!pHas((HWND)(uintptr_t)0xfff4) && GetLastError() == ERROR_INVALID_PARAMETER,
          "UiaHasServerSideProvider bad hwnd -> GLE=87");
    void *out = NULL;
    SetLastError(0x55aa1234);
    CHECK(pHost((HWND)(uintptr_t)0xfff4, &out) == (HRESULT)0x80040201u && GetLastError() == 0,
          "UiaHostProviderFromHwnd bad hwnd -> UIA_E_ELEMENTNOTAVAILABLE + GLE=0");
    CHECK(pNode((HWND)(uintptr_t)0xfff4, &out) == (HRESULT)0x80040201u,
          "UiaNodeFromHandle bad hwnd -> UIA_E_ELEMENTNOTAVAILABLE");
    CHECK(pEvW((void *)(uintptr_t)1, (HWND)(uintptr_t)0xfff4) == (HRESULT)0x80040201u,
          "UiaEventAddWindow bad hwnd -> UIA_E_ELEMENTNOTAVAILABLE");
    CHECK(pPfa(NULL, 0, 0, NULL) == E_POINTER, "UiaProviderFromIAccessible(0) -> E_POINTER");
    FreeLibrary(m);
}

/* 7. bluetoothapis.dll */
static void test_bluetooth(void)
{
    HMODULE m = LoadLibraryA("bluetoothapis.dll");
    CHECK(m != NULL, "LoadLibrary(bluetoothapis.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *is_t)(HANDLE);
    typedef BOOL (WINAPI *en_t)(HANDLE, BOOL);
    typedef DWORD (WINAPI *gri_t)(HANDLE, void *);
    typedef DWORD (WINAPI *sar_t)(HANDLE, void *);
    typedef BOOL (WINAPI *sdp_t)(const BYTE *, ULONG, void *, void *);

    is_t pConn = (is_t)gpa(m, "BluetoothIsConnectable");
    en_t pEn = (en_t)gpa(m, "BluetoothEnableDiscovery");
    gri_t pGri = (gri_t)gpa(m, "BluetoothGetRadioInfo");
    sar_t pSar = (sar_t)gpa(m, "BluetoothSendAuthenticationResponseEx");
    sdp_t pSdp = (sdp_t)gpa(m, "BluetoothSdpEnumAttributes");

    SetLastError(0);
    CHECK(!pConn(NULL) && GetLastError() == ERROR_NO_MORE_ITEMS, "BluetoothIsConnectable(NULL) -> GLE=259");
    SetLastError(0);
    CHECK(!pConn((HANDLE)(uintptr_t)0xfff4) && GetLastError() == ERROR_INVALID_HANDLE, "BluetoothIsConnectable(bad) -> GLE=6");
    SetLastError(0);
    CHECK(!pEn(NULL, FALSE) && GetLastError() == (DWORD)E_INVALIDARG, "BluetoothEnableDiscovery -> GLE=E_INVALIDARG");
    BYTE ri[600]; memset(ri, 0, sizeof ri);
    CHECK(pGri((HANDLE)(uintptr_t)0xfff4, ri) == ERROR_REVISION_MISMATCH, "BluetoothGetRadioInfo bad dwSize -> 0x51a");
    BYTE resp[32]; memset(resp, 0, sizeof resp);
    CHECK(pSar((HANDLE)(uintptr_t)0xfff4, resp) == ERROR_INVALID_HANDLE, "BluetoothSendAuthenticationResponseEx bad hRadio -> 6");
    BYTE bad_sdp[4] = { 0, 0, 0, 0 };
    SetLastError(0);
    CHECK(!pSdp(bad_sdp, 4, (void *)(uintptr_t)1, NULL) && GetLastError() == ERROR_INVALID_DATA,
          "BluetoothSdpEnumAttributes bad stream -> GLE=13");
    FreeLibrary(m);
}

/* 8. psapi.dll */
static void test_psapi(void)
{
    HMODULE m = LoadLibraryA("psapi.dll");
    CHECK(m != NULL, "LoadLibrary(psapi.dll)");
    if (!m) return;

    typedef DWORD (WINAPI *dd_t)(void *, char *, DWORD);
    typedef BOOL (WINAPI *gmi_t)(HANDLE, HMODULE, void *, DWORD);
    typedef BOOL (WINAPI *qwse_t)(HANDLE, void *, DWORD);
    typedef BOOL (WINAPI *ep_t)(DWORD *, DWORD, DWORD *);
    typedef BOOL (WINAPI *epmx_t)(HANDLE, HMODULE *, DWORD, DWORD *, DWORD);
    typedef BOOL (WINAPI *gpmi_t)(HANDLE, void *, DWORD);

    dd_t pDd = (dd_t)gpa(m, "GetDeviceDriverBaseNameA");
    gmi_t pGmi = (gmi_t)gpa(m, "GetModuleInformation");
    qwse_t pQwse = (qwse_t)gpa(m, "QueryWorkingSetEx");
    ep_t pEp = (ep_t)gpa(m, "EnumProcesses");
    epmx_t pEpmx = (epmx_t)gpa(m, "EnumProcessModulesEx");
    gpmi_t pGpmi = (gpmi_t)gpa(m, "GetProcessMemoryInfo");

    SetLastError(0);
    CHECK(pDd((void *)(uintptr_t)0x40, (char *)(uintptr_t)0x40, 16) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "GetDeviceDriverBaseNameA unmapped -> 0 + GLE=6 (no crash)");
    BYTE mi[64];
    SetLastError(0);
    CHECK(!pGmi((HANDLE)(uintptr_t)0xfff4, NULL, mi, 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetModuleInformation small cb -> GLE=122");
    SetLastError(0);
    CHECK(!pQwse(NULL, NULL, 1) && GetLastError() == ERROR_BAD_LENGTH, "QueryWorkingSetEx tiny -> GLE=24");
    DWORD pids[256], needed = 0;
    CHECK(pEp(pids, 0xFFFFFFFFu, &needed) == TRUE && needed >= sizeof(DWORD),
          "EnumProcesses oversized cb succeeds");
    HMODULE mods[4]; DWORD mneed = 0;
    SetLastError(0);
#ifdef _WIN64
    CHECK(!pEpmx(GetCurrentProcess(), mods, sizeof mods, &mneed, 0x40u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumProcessModulesEx filter=0x40 -> GLE=87");
#else   /* WoW64 does not check a 32-bit caller's filter (Win11 26100, sweep 56) */
    CHECK(pEpmx(GetCurrentProcess(), mods, sizeof mods, &mneed, 0x40u) && mneed >= sizeof(HMODULE),
          "EnumProcessModulesEx filter=0x40 succeeds under WoW64");
#endif
    SetLastError(0);
    CHECK(!pEpmx((HANDLE)(uintptr_t)0xfff4, mods, sizeof mods, &mneed, 0x7f55aa55u) && GetLastError() == ERROR_INVALID_HANDLE,
          "EnumProcessModulesEx filter=0x7f55aa55 passes filter check -> GLE=6");
#ifdef _WIN64
    /* Low 2 bits = 1 (LIST_MODULES_32BIT): 0 modules on a 64-bit process; 0x7f55aa56/57 return 64-bit modules */
    CHECK(pEpmx(GetCurrentProcess(), mods, sizeof mods, &mneed, 0x7f55aa55u) == TRUE && mneed == 0,
          "EnumProcessModulesEx filter=0x7f55aa55 (LIST_MODULES_32BIT) returns 0 on x64");
    CHECK(pEpmx(GetCurrentProcess(), mods, sizeof mods, &mneed, 0x7f55aa56u) == TRUE && mneed >= sizeof(HMODULE),
          "EnumProcessModulesEx filter=0x7f55aa56 (LIST_MODULES_64BIT) succeeds on x64");
#else
    CHECK(pEpmx(GetCurrentProcess(), mods, sizeof mods, &mneed, 0x7f55aa55u) == TRUE && mneed >= sizeof(HMODULE),
          "EnumProcessModulesEx filter=0x7f55aa55 succeeds on current process");
#endif
    SetLastError(0);
    CHECK(!pGpmi(NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetProcessMemoryInfo(NULL, NULL, 0) -> GLE=87");
    FreeLibrary(m);
}

/* 9. wevtapi.dll & wmi.dll ETW */
static void test_wevtapi_and_etw(void)
{
    HMODULE m = LoadLibraryA("wevtapi.dll");
    CHECK(m != NULL, "LoadLibrary(wevtapi.dll)");
    if (m) {
        typedef HANDLE (WINAPI *oce_t)(HANDLE, DWORD);
        typedef BOOL (WINAPI *en_t)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
        typedef BOOL (WINAPI *cl_t)(HANDLE);
        oce_t pOce = (oce_t)gpa(m, "EvtOpenChannelEnum");
        en_t pEn = (en_t)gpa(m, "EvtNext");
        cl_t pClose = (cl_t)gpa(m, "EvtClose");

        SetLastError(0);
        CHECK(pOce((HANDLE)(uintptr_t)0xfff4, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "EvtOpenChannelEnum bad flags precedes bad session -> GLE=87");
        SetLastError(0x55aa1234);
        HANDLE h = pOce(NULL, 0);
        CHECK(h != NULL && GetLastError() == 0, "EvtOpenChannelEnum(NULL, 0) clears GLE");
        if (h) pClose(h);
        DWORD ret = 0;
        SetLastError(0);
        CHECK(!pEn((HANDLE)(uintptr_t)0xfff4, 1, (HANDLE *)(uintptr_t)0x40, 0, 1, &ret) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "EvtNext invalid handle precedes flags/array -> GLE=6");
        FreeLibrary(m);
    }

    HMODULE wmi = LoadLibraryA("wmi.dll");
    CHECK(wmi != NULL, "LoadLibrary(wmi.dll)");
    if (wmi) {
        typedef ULONG (WINAPI *ctid_t)(HANDLE, void *);
        typedef ULONG (WINAPI *tei_t)(ULONG64, void *, void *, void *);
        ctid_t pCtid = (ctid_t)gpa(wmi, "CreateTraceInstanceId");
        tei_t pTei = (tei_t)gpa(wmi, "TraceEventInstance");
        struct { HANDLE reg; ULONG id; } einfo = { NULL, 0 };
        CHECK(pCtid(NULL, &einfo) == ERROR_INVALID_PARAMETER, "wmi!CreateTraceInstanceId(NULL) -> 87");
        BYTE hdr[48]; memset(hdr, 0, sizeof hdr);
        *(USHORT *)hdr = 48;
        CHECK(pTei(0x1234, hdr, &einfo, NULL) == ERROR_INVALID_HANDLE, "wmi!TraceEventInstance bad logger -> 6");
        CHECK(pTei(0x1234, hdr, &einfo, (void *)(uintptr_t)0x40) == ERROR_INVALID_PARAMETER,
              "wmi!TraceEventInstance unmapped parent_info -> 87");
        *(USHORT *)hdr = 4;
        CHECK(pTei(0x1234, hdr, &einfo, NULL) == ERROR_INVALID_PARAMETER, "wmi!TraceEventInstance tiny hdr -> 87");
        FreeLibrary(wmi);
    }
}

/* 10. userenv.dll */
static void test_userenv(void)
{
    HMODULE m = LoadLibraryA("userenv.dll");
    CHECK(m != NULL, "LoadLibrary(userenv.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *gp_t)(DWORD *);
    typedef BOOL (WINAPI *dir_w_t)(WCHAR *, DWORD *);
    typedef DWORD (WINAPI *gpo_t)(DWORD, LPCWSTR, void *, const void *, void **);
    typedef BOOL (WINAPI *lup_t)(HANDLE, void *);
    typedef BOOL (WINAPI *uup_t)(HANDLE, HANDLE);
    typedef BOOL (WINAPI *rgp_t)(HANDLE, BOOL);
    typedef BOOL (WINAPI *ugp_t)(HANDLE);
    typedef LONG (WINAPI *cac_t)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, void **);

    gp_t pGp = (gp_t)gpa(m, "GetProfileType");
    dir_w_t pAllW = (dir_w_t)gpa(m, "GetAllUsersProfileDirectoryW");
    gpo_t pGpo = (gpo_t)gpa(m, "GetAppliedGPOListW");
    lup_t pLup = (lup_t)gpa(m, "LoadUserProfileW");
    uup_t pUup = (uup_t)gpa(m, "UnloadUserProfile");
    rgp_t pRgp = (rgp_t)gpa(m, "RegisterGPNotification");
    ugp_t pUgp = (ugp_t)gpa(m, "UnregisterGPNotification");
    cac_t pCac = (cac_t)gpa(m, "CreateAppContainerProfile");

    DWORD fl = 99;
    SetLastError(0x55aa1234);
    CHECK(pGp(&fl) == TRUE && GetLastError() == 0, "GetProfileType sets GLE=0");
    WCHAR buf[16]; DWORD sz = 0xdead0001u;
    SetLastError(0);
    CHECK(!pAllW(buf, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetAllUsersProfileDirectoryW huge size -> GLE=87");
    BYTE bad_sid[16]; memset(bad_sid, 0, sizeof bad_sid);
    GUID ext = { 0 }; void *list = NULL;
    CHECK(pGpo(0, NULL, bad_sid, &ext, &list) == ERROR_INVALID_SID, "GetAppliedGPOListW bad SID -> ERROR_INVALID_SID");
    SetLastError(0);
    CHECK(!pLup(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "LoadUserProfileW(NULL, NULL) -> GLE=6");
    SetLastError(0);
    CHECK(!pUup(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "UnloadUserProfile(NULL, NULL) -> GLE=6");
    SetLastError(0);
    CHECK(!pRgp(NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "RegisterGPNotification(NULL) -> GLE=87");
    SetLastError(0);
    CHECK(!pUgp((HANDLE)(uintptr_t)0xfff4) && GetLastError() == ERROR_FILE_NOT_FOUND, "UnregisterGPNotification unregistered -> GLE=2");
    void *sid = NULL;
    CHECK(pCac(L"C:\\nosuch\\name", L"disp", L"desc", NULL, 0, &sid) == (LONG)0x8007007Bu,
          "CreateAppContainerProfile invalid path chars -> HRESULT(ERROR_INVALID_NAME)");
    FreeLibrary(m);
}

int main(void)
{
    test_propsys();
    test_schannel();
    test_wic();
    test_atl();
    test_imagehlp();
    test_uia();
    test_bluetooth();
    test_psapi();
    test_wevtapi_and_etw();
    test_userenv();
    if (g_fail) {
        fprintf(stderr, "WAVE_873 FAILED (%d/%d)\n", g_fail, g_pass + g_fail);
        return 1;
    }
    printf("WAVE_873 OK (%d checks)\n", g_pass);
    return 0;
}
