/*
 * Wave 1200 regression test: P3 stub burn-down across bluetoothapis/bthprops/irprops,
 * mscms, odbc32/odbccp32, tapi32, rasapi32 + Win11 26100 parity pins for
 * nddeapi, rpcrt4, sfc/sfc_os, and dbghelp.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [wave_1200:%d]: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define GPA(h, n) GetProcAddress((h), (n))

/* ---- 1. bluetoothapis / bthprops.cpl / irprops.cpl ---- */
static void test_bluetooth(void)
{
    HMODULE bt = LoadLibraryA("bluetoothapis.dll");
    HMODULE bp = LoadLibraryA("bthprops.cpl");
    HMODULE ir = LoadLibraryA("irprops.cpl");
    CHECK(bt && bp && ir, "load bluetoothapis/bthprops/irprops");
    if (!bt || !bp || !ir) return;

    typedef DWORD (WINAPI *fn_cod)(const ULONG *);
    typedef DWORD (WINAPI *fn_auth_agent)(void *, void *, void *, void *);
    typedef DWORD (WINAPI *fn_find_pnp)(void *, void *, void *, void *);
    typedef DWORD (WINAPI *fn_gatt_close)(HANDLE, ULONG);

    fn_cod pImgBp = (fn_cod)GPA(bp, "BluetoothMapClassOfDeviceToImageIndex");
    fn_cod pStrBp = (fn_cod)GPA(bp, "BluetoothMapClassOfDeviceToString");
    fn_cod pImgIr = (fn_cod)GPA(ir, "BluetoothMapClassOfDeviceToImageIndex");
    fn_cod pStrIr = (fn_cod)GPA(ir, "BluetoothMapClassOfDeviceToString");
    fn_auth_agent pAgent = (fn_auth_agent)GPA(bp, "BluetoothAuthenticationAgent");
    fn_find_pnp pFindPnp = (fn_find_pnp)GPA(bt, "BthpFindPnpInfo");
    fn_gatt_close pGattClose = (fn_gatt_close)GPA(bt, "BthpGATTCloseSession");

    CHECK(pImgBp && pStrBp && pImgIr && pStrIr && pAgent && pFindPnp && pGattClose, "resolve bt exports");
    if (!pImgBp || !pStrBp || !pImgIr || !pStrIr || !pAgent || !pFindPnp || !pGattClose) return;

    /* Win11 26100 (sweep103 s103_mscms_bth_query_ndde.001 + libbthprops.a @4): CoD helpers take 1 pointer arg. */
    ULONG cZero = 0, cLap = 0x00010Cu, cPho = 0x00020Cu, cHds = 0x000404u,
          cKbd = 0x000540u, cMou = 0x000580u, cPrt = 0x000680u;
    CHECK(pImgBp(&cZero) == 0 && pStrBp(&cZero) == 0, "CoD 0 -> 0");
    /* Computer/Laptop (major=1, minor=3 -> 0x010C), Phone/Smartphone (major=2, minor=3 -> 0x020C),
     * Audio/Headset (major=4, minor=1 -> 0x0404), Peripheral/Keyboard (major=5, minor=0x10 -> 0x0540),
     * Peripheral/Mouse (major=5, minor=0x20 -> 0x0580), Imaging/Printer (major=6, minor=0x20 -> 0x0680) */
    DWORD iLap = pImgBp(&cLap);
    DWORD iPho = pImgBp(&cPho);
    DWORD iHds = pImgBp(&cHds);
    DWORD iKbd = pImgBp(&cKbd);
    DWORD iMou = pImgBp(&cMou);
    DWORD iPrt = pImgBp(&cPrt);
    CHECK(iLap != 0 && iPho != 0 && iHds != 0 && iKbd != 0 && iMou != 0 && iPrt != 0, "CoD image indices non-zero");
    CHECK(iLap != iPho && iKbd != iMou && iHds != iPrt, "CoD image indices distinct");
    CHECK(pImgIr(&cKbd) == iKbd, "irprops CoD image index matches bthprops");
    CHECK(pStrBp(&cKbd) != 0 && pStrIr(&cKbd) == pStrBp(&cKbd), "CoD string ID matches");

    CHECK(pAgent(NULL, NULL, NULL, NULL) == ERROR_NOT_SUPPORTED, "BluetoothAuthenticationAgent(NULL) -> NOT_SUPPORTED");
    CHECK(pAgent((void *)(uintptr_t)0x1234, NULL, (void *)"", NULL) == ERROR_CANCELLED, "BluetoothAuthenticationAgent(hwnd) -> CANCELLED");
    CHECK(pAgent(NULL, NULL, (void *)(uintptr_t)0x1, NULL) == ERROR_INVALID_PARAMETER, "BluetoothAuthenticationAgent(bad cmdline)");

    /* Win11 26100 oracle pins */
    DWORD out_sentinel = 0xCAFEBABEu;
    CHECK(pFindPnp(NULL, NULL, NULL, &out_sentinel) == 0 && out_sentinel == 0xCAFEBABEu, "BthpFindPnpInfo Win11 parity");
    CHECK(pGattClose(NULL, 0) == (DWORD)E_NOTIMPL, "BthpGATTCloseSession Win11 parity");
}

/* ---- 2. mscms.dll ---- */
static void test_mscms(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "load mscms.dll");
    if (!m) return;

    typedef BOOL (WINAPI *fn_refcal)(LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_getprop)(LPCWSTR, void *);
    typedef HRESULT (WINAPI *fn_relprop)(void *);
    typedef HRESULT (WINAPI *fn_haschg)(LPCWSTR, DWORD, BOOL *);
    typedef HRESULT (WINAPI *fn_resetchg)(LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_load)(DWORD, LPCWSTR, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *fn_save)(DWORD, LPCWSTR, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *fn_merge)(void *, void *);
    typedef HRESULT (WINAPI *fn_over)(LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_dccw_create)(void **);
    typedef HRESULT (WINAPI *fn_dccw_rel)(void *);
    typedef HRESULT (WINAPI *fn_dccw_get)(LPCWSTR, void *, DWORD *);
    typedef HRESULT (WINAPI *fn_dccw_set)(LPCWSTR, void *, DWORD);

    fn_refcal pRefCal = (fn_refcal)GPA(m, "InternalRefreshCalibration");
    fn_getprop pGetProp = (fn_getprop)GPA(m, "ColorCplGetProfileProperties");
    fn_relprop pRelProp = (fn_relprop)GPA(m, "ColorCplReleaseProfileProperties");
    fn_haschg pHasChg = (fn_haschg)GPA(m, "ColorCplHasSystemWideAssociationListChanged");
    fn_resetchg pResetChg = (fn_resetchg)GPA(m, "ColorCplResetSystemWideAssociationListChangedWarning");
    fn_load pLoad = (fn_load)GPA(m, "ColorCplLoadAssociationList");
    fn_save pSave = (fn_save)GPA(m, "ColorCplSaveAssociationList");
    fn_merge pMerge = (fn_merge)GPA(m, "ColorCplMergeAssociationLists");
    fn_over pOver = (fn_over)GPA(m, "ColorCplOverwritePerUserAssociationList");
    fn_dccw_create pDccwCreate = (fn_dccw_create)GPA(m, "DccwCreateDisplayProfileAssociationList");
    fn_dccw_rel pDccwRel = (fn_dccw_rel)GPA(m, "DccwReleaseDisplayProfileAssociationList");
    fn_dccw_get pDccwGet = (fn_dccw_get)GPA(m, "DccwGetDisplayProfileAssociationList");
    fn_dccw_set pDccwSet = (fn_dccw_set)GPA(m, "DccwSetDisplayProfileAssociationList");

    CHECK(pRefCal && pGetProp && pRelProp && pHasChg && pResetChg && pLoad && pSave &&
          pMerge && pOver && pDccwCreate && pDccwRel && pDccwGet && pDccwSet, "resolve mscms exports");
    if (!pRefCal || !pGetProp || !pRelProp || !pHasChg || !pResetChg || !pLoad || !pSave ||
        !pMerge || !pOver || !pDccwCreate || !pDccwRel || !pDccwGet || !pDccwSet) return;

    CHECK(pRefCal(L"DISPLAY1", 0) == TRUE, "InternalRefreshCalibration valid");
    CHECK(pRefCal(L"DISPLAY1", 0x100u) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "InternalRefreshCalibration bad flags");

    DWORD prop_tag = 0;
    CHECK(pGetProp(L"sRGB.icm", &prop_tag) == S_OK && prop_tag != 0, "ColorCplGetProfileProperties");
    CHECK(pRelProp(NULL) == E_INVALIDARG, "ColorCplReleaseProfileProperties(NULL)");
    CHECK(pRelProp(&prop_tag) == S_OK && prop_tag == 0, "ColorCplReleaseProfileProperties clears tag");

    void *l1 = NULL, *l2 = NULL;
    CHECK(pLoad(0, L"DISPLAY1", 0x6D6E7472u, 0, &l1) == S_OK && l1 != NULL, "ColorCplLoadAssociationList l1");
    CHECK(pLoad(1, L"DISPLAY1", 0x6D6E7472u, 0, &l2) == S_OK && l2 != NULL, "ColorCplLoadAssociationList l2");
    CHECK(pSave(0, L"DISPLAY1", 0x6D6E7472u, 0, l1) == S_OK, "ColorCplSaveAssociationList sys");
    CHECK(pSave(0, L"DISPLAY1", 0x6D6E7472u, 0, NULL) == E_INVALIDARG, "ColorCplSaveAssociationList NULL");

    BOOL changed = FALSE;
    CHECK(pHasChg(L"DISPLAY1", 0x6D6E7472u, &changed) == S_OK && changed == TRUE, "sys association changed -> TRUE");
    CHECK(pResetChg(L"DISPLAY1", 0x6D6E7472u) == S_OK, "ColorCplResetSystemWideAssociationListChangedWarning");
    CHECK(pHasChg(L"DISPLAY1", 0x6D6E7472u, &changed) == S_OK && changed == FALSE, "sys association changed -> FALSE after reset");

    CHECK(pMerge(NULL, l2) == E_INVALIDARG && pMerge(l1, l2) == S_OK, "ColorCplMergeAssociationLists");
    CHECK(pOver(NULL, 0x6D6E7472u) == E_INVALIDARG && pOver(L"DISPLAY1", 0x6D6E7472u) == S_OK, "ColorCplOverwritePerUserAssociationList");

    CHECK(pDccwSet(L"DISPLAY1", NULL, 0) == E_INVALIDARG, "DccwSetDisplayProfileAssociationList NULL");
    CHECK(pDccwSet(L"DISPLAY1", l1, 0) == S_OK, "DccwSetDisplayProfileAssociationList valid");
    DWORD cnt = 99;
    CHECK(pDccwGet(L"DISPLAY1", l2, &cnt) == S_OK && cnt == 0, "DccwGetDisplayProfileAssociationList");
    CHECK(pDccwRel(l1) == S_OK && pDccwRel(l2) == S_OK, "DccwRelease lists");
}

/* ---- 3. odbc32.dll & odbccp32.dll ---- */
static void test_odbc(void)
{
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    HMODULE cp = LoadLibraryA("odbccp32.dll");
    CHECK(odbc && cp, "load odbc32 & odbccp32");
    if (!odbc || !cp) return;

    typedef short (WINAPI *fn_alloc)(short, void *, void **);
    typedef short (WINAPI *fn_free)(short, void *);
    typedef DWORD (WINAPI *fn_open_perf)(LPCWSTR);
    typedef DWORD (WINAPI *fn_close_perf)(void);
    typedef void  (WINAPI *fn_post_err)(short, void *, const char *, const char *);
    typedef void  (WINAPI *fn_post_comp)(void *);
    typedef short (WINAPI *fn_search)(void *, const char *);
    typedef void  (WINAPI *fn_vfree)(void *);
    typedef short (WINAPI *fn_vret)(short, void *, void *, void *, void *, void *);
    typedef BOOL  (WINAPI *fn_valq)(void *, DWORD);
    typedef short (WINAPI *fn_diag)(short, void *, short, char *, LONG *, char *, short, short *);
    typedef INT_PTR (WINAPI *fn_dlg)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL  (WINAPI *fn_load_drv)(HWND, int);
    typedef BOOL  (WINAPI *fn_load_dsn)(HWND, int, WORD);

    fn_alloc pAlloc = (fn_alloc)GPA(odbc, "SQLAllocHandle");
    fn_free pFree = (fn_free)GPA(odbc, "SQLFreeHandle");
    fn_open_perf pOpenPerf = (fn_open_perf)GPA(odbc, "OpenODBCPerfData");
    fn_close_perf pClosePerf = (fn_close_perf)GPA(odbc, "CloseODBCPerfData");
    fn_post_err pPostErr = (fn_post_err)GPA(odbc, "PostODBCError");
    fn_post_comp pPostComp = (fn_post_comp)GPA(odbc, "PostComponentError");
    fn_post_comp pPostOdbcComp = (fn_post_comp)GPA(odbc, "PostODBCComponentError");
    fn_search pSearch = (fn_search)GPA(odbc, "SearchStatusCode");
    fn_vfree pVFree = (fn_vfree)GPA(odbc, "VFreeErrors");
    fn_vret pVRet = (fn_vret)GPA(odbc, "VRetrieveDriverErrorsRowCol");
    fn_valq pValQ = (fn_valq)GPA(odbc, "ValidateErrorQueue");
    fn_diag pDiag = (fn_diag)GPA(odbc, "SQLGetDiagRecA");
    fn_dlg pSelDlg = (fn_dlg)GPA(cp, "SelectTransDlg");
    fn_load_drv pLoadDrv = (fn_load_drv)GPA(cp, "SQLLoadDriverListBox");
    fn_load_dsn pLoadDsn = (fn_load_dsn)GPA(cp, "SQLLoadDataSourcesListBox");

    CHECK(pAlloc && pFree && pOpenPerf && pClosePerf && pPostErr && pPostComp && pPostOdbcComp &&
          pSearch && pVFree && pVRet && pValQ && pDiag && pSelDlg && pLoadDrv && pLoadDsn, "resolve odbc exports");
    if (!pAlloc || !pFree || !pOpenPerf || !pClosePerf || !pPostErr || !pPostComp || !pPostOdbcComp ||
        !pSearch || !pVFree || !pVRet || !pValQ || !pDiag || !pSelDlg || !pLoadDrv || !pLoadDsn) return;

    CHECK(pOpenPerf(NULL) == ERROR_SUCCESS && pOpenPerf(L"ODBC") == ERROR_SUCCESS, "OpenODBCPerfData");
    CHECK(pOpenPerf((LPCWSTR)(uintptr_t)0x1) == ERROR_INVALID_PARAMETER, "OpenODBCPerfData bad ptr");
    CHECK(pClosePerf() == ERROR_SUCCESS && pClosePerf() == ERROR_SUCCESS, "CloseODBCPerfData");

    void *henv = NULL;
    CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &henv) == 0 && henv != NULL, "SQLAllocHandle ENV");
    CHECK(pValQ(NULL, 0) == FALSE && pValQ(henv, 0) == TRUE, "ValidateErrorQueue");
    CHECK(pVRet(1, NULL, NULL, NULL, NULL, NULL) == -2 /* SQL_INVALID_HANDLE */, "VRetrieveDriverErrorsRowCol NULL");
    CHECK(pVRet(1, henv, NULL, NULL, NULL, NULL) == 100 /* SQL_NO_DATA */, "VRetrieveDriverErrorsRowCol empty");
    CHECK(pSearch(henv, "42000") == 100, "SearchStatusCode empty");

    pPostErr(1, henv, "42000", "wave_1200 syntax error");
    CHECK(pSearch(henv, "42000") == 0, "SearchStatusCode finds posted SQLSTATE");
    CHECK(pVRet(1, henv, NULL, NULL, NULL, NULL) == 0, "VRetrieveDriverErrorsRowCol non-empty");
    char state[8] = {}, msg[128] = {};
    LONG nat = 0; short ml = 0;
    CHECK(pDiag(1, henv, 1, state, &nat, msg, sizeof(msg), &ml) == 0 && strcmp(state, "42000") == 0, "SQLGetDiagRecA reads PostODBCError");
    pVFree(henv);
    CHECK(pSearch(henv, "42000") == 100, "VFreeErrors clears diagnostics");

    DWORD fake_comp = 0x12345678u;
    pPostComp(&fake_comp);
    pPostOdbcComp(&fake_comp);
    CHECK(pValQ(&fake_comp, 1) == TRUE && pSearch(&fake_comp, "HY000") == 0, "PostComponentError queued");
    pVFree(&fake_comp);
    CHECK(pValQ(&fake_comp, 1) == FALSE, "VFreeErrors clears component queue");
    CHECK(pFree(1, henv) == 0, "SQLFreeHandle ENV");

    CHECK(pSelDlg(NULL, WM_INITDIALOG, 0, 0) == 1 && pSelDlg(NULL, WM_USER, 0, 0) == 0, "SelectTransDlg");
    CHECK(pLoadDrv(NULL, 101) == FALSE && pLoadDsn(NULL, 101, 1) == FALSE, "SQLLoad*ListBox NULL hwnd");
    CHECK(pLoadDsn((HWND)(uintptr_t)0x1234, 101, 99) == FALSE, "SQLLoadDataSourcesListBox bad fRequest");
}

/* ---- 4. tapi32.dll ---- */
static void test_tapi32(void)
{
    HMODULE t = LoadLibraryA("tapi32.dll");
    CHECK(t != NULL, "load tapi32.dll");
    if (!t) return;

    typedef LONG (WINAPI *fn_line_init_exw)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, void *);
    typedef LONG (WINAPI *fn_phone_init_exw)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, void *);
    typedef LONG (WINAPI *fn_1d)(DWORD);
    typedef LONG (WINAPI *fn_2d)(DWORD, DWORD);
    typedef LONG (WINAPI *fn_3d)(DWORD, DWORD, DWORD);
    typedef LONG (WINAPI *fn_4d)(DWORD, DWORD, DWORD, DWORD);
    typedef LONG (WINAPI *fn_cfg_prov)(void *, DWORD);
    typedef LONG (WINAPI *fn_rem_prov)(DWORD, void *);
    typedef LONG (WINAPI *fn_gather)(DWORD, DWORD, char *, DWORD, const char *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_gendig)(DWORD, DWORD, const char *, DWORD);
    typedef LONG (WINAPI *fn_handoff)(DWORD, const char *, DWORD);
    typedef LONG (WINAPI *fn_term)(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD);
    typedef LONG (WINAPI *fn_pdata)(DWORD, DWORD, void *, DWORD);
    typedef LONG (WINAPI *fn_drop)(void *, WPARAM);

    fn_line_init_exw pLineInit = (fn_line_init_exw)GPA(t, "lineInitializeExW");
    fn_1d pLineShutdown = (fn_1d)GPA(t, "lineShutdown");
    fn_phone_init_exw pPhoneInit = (fn_phone_init_exw)GPA(t, "phoneInitializeExW");
    fn_1d pPhoneShutdown = (fn_1d)GPA(t, "phoneShutdown");
    fn_cfg_prov pCfgProv = (fn_cfg_prov)GPA(t, "lineConfigProvider");
    fn_rem_prov pRemProv = (fn_rem_prov)GPA(t, "lineRemoveProvider");
    fn_1d pLineClose = (fn_1d)GPA(t, "lineClose");
    fn_2d pAddConf = (fn_2d)GPA(t, "lineAddToConference");
    fn_1d pDealloc = (fn_1d)GPA(t, "lineDeallocateCall");
    fn_gather pGather = (fn_gather)GPA(t, "lineGatherDigitsA");
    fn_gendig pGenDig = (fn_gendig)GPA(t, "lineGenerateDigitsA");
    fn_handoff pHandoff = (fn_handoff)GPA(t, "lineHandoffA");
    fn_1d pHold = (fn_1d)GPA(t, "lineHold");
    fn_2d pMonDig = (fn_2d)GPA(t, "lineMonitorDigits");
    fn_2d pMonMed = (fn_2d)GPA(t, "lineMonitorMedia");
    fn_1d pRelUui = (fn_1d)GPA(t, "lineReleaseUserUserInfo");
    fn_1d pRemConf = (fn_1d)GPA(t, "lineRemoveFromConference");
    fn_1d pSecCall = (fn_1d)GPA(t, "lineSecureCall");
    fn_2d pAppSpec = (fn_2d)GPA(t, "lineSetAppSpecific");
    fn_2d pCallPriv = (fn_2d)GPA(t, "lineSetCallPrivilege");
    fn_2d pMedMode = (fn_2d)GPA(t, "lineSetMediaMode");
    fn_3d pNumRings = (fn_3d)GPA(t, "lineSetNumRings");
    fn_3d pLineSM = (fn_3d)GPA(t, "lineSetStatusMessages");
    fn_term pTerm = (fn_term)GPA(t, "lineSetTerminal");
    fn_2d pSwapHold = (fn_2d)GPA(t, "lineSwapHold");
    fn_2d pUncomp = (fn_2d)GPA(t, "lineUncompleteCall");
    fn_1d pUnhold = (fn_1d)GPA(t, "lineUnhold");
    fn_4d pRegRecip = (fn_4d)GPA(t, "lineRegisterRequestRecipient");
    fn_1d pPhoneClose = (fn_1d)GPA(t, "phoneClose");
    fn_pdata pPhoneData = (fn_pdata)GPA(t, "phoneGetData");
    fn_3d pPhoneGain = (fn_3d)GPA(t, "phoneSetGain");
    fn_3d pPhoneLamp = (fn_3d)GPA(t, "phoneSetLamp");
    fn_3d pPhoneRing = (fn_3d)GPA(t, "phoneSetRing");
    fn_4d pPhoneSM = (fn_4d)GPA(t, "phoneSetStatusMessages");
    fn_3d pPhoneVol = (fn_3d)GPA(t, "phoneSetVolume");
    fn_drop pDrop = (fn_drop)GPA(t, "tapiRequestDrop");

    CHECK(pLineInit && pLineShutdown && pPhoneInit && pPhoneShutdown && pCfgProv && pRemProv &&
          pLineClose && pAddConf && pDealloc && pGather && pGenDig && pHandoff && pHold &&
          pMonDig && pMonMed && pRelUui && pRemConf && pSecCall && pAppSpec && pCallPriv &&
          pMedMode && pNumRings && pLineSM && pTerm && pSwapHold && pUncomp && pUnhold &&
          pRegRecip && pPhoneClose && pPhoneData && pPhoneGain && pPhoneLamp && pPhoneRing &&
          pPhoneSM && pPhoneVol && pDrop, "resolve tapi32 exports");
    if (!pLineInit || !pPhoneInit || !pDrop) return;

    /* Pre-init uninitialized parity */
    CHECK((DWORD)pLineClose(0) == 0x80000050u, "lineClose uninit");
    CHECK((DWORD)pPhoneClose(0) == 0x90000022u, "phoneClose uninit");

    /* Providers */
    CHECK((DWORD)pCfgProv(NULL, 0) == 0x80000032u, "lineConfigProvider id=0 -> INVALPARAM");
    CHECK((DWORD)pCfgProv(NULL, 1) == 0x80000048u, "lineConfigProvider id=1 -> OPERATIONFAILED");
    CHECK((DWORD)pRemProv(99, NULL) == 0x80000032u, "lineRemoveProvider id=99 -> INVALPARAM");
    CHECK((DWORD)pRemProv(1, NULL) == 0x80000048u, "lineRemoveProvider id=1 -> OPERATIONFAILED");

    /* Initialize line + phone apps */
    struct { DWORD total, needed, used, opts; HANDLE h; DWORD key; } lparams = { sizeof(lparams), 0, 0, 2, NULL, 0 };
    DWORD hLineApp = 0, nDevs = 0, apiVer = 0x00020002u;
    CHECK(pLineInit(&hLineApp, GetModuleHandleA(NULL), NULL, L"w1200", &nDevs, &apiVer, &lparams) == 0 && hLineApp, "lineInitializeExW");

    struct { DWORD total, needed, used, opts; HANDLE h; DWORD key; } pparams = { sizeof(pparams), 0, 0, 2, NULL, 0 };
    DWORD hPhoneApp = 0, pDevs = 0, pApiVer = 0x00020002u;
    CHECK(pPhoneInit(&hPhoneApp, GetModuleHandleA(NULL), NULL, L"w1200", &pDevs, &pApiVer, &pparams) == 0 && hPhoneApp, "phoneInitializeExW");

    /* Post-init parameter & handle validation */
    CHECK((DWORD)pLineClose(0x1234) == 0x8000002Bu, "lineClose bad handle");
    CHECK((DWORD)pAddConf(1, 1) == 0x80000018u, "lineAddToConference same handle");
    CHECK((DWORD)pDealloc(0x1234) == 0x80000018u, "lineDeallocateCall bad handle");
    char duf[8] = {};
    CHECK((DWORD)pGather(1, 0, duf, sizeof(duf), NULL, 0, 0) == 0x80000024u, "lineGatherDigitsA mode=0 -> INVALDIGITMODE");
    CHECK((DWORD)pGather(1, 1, duf, 0, NULL, 0, 0) == 0x80000035u, "lineGatherDigitsA n=0 -> INVALPOINTER");
    CHECK((DWORD)pGenDig(1, 0, "123", 0) == 0x80000024u, "lineGenerateDigitsA mode=0 -> INVALDIGITMODE");
    CHECK((DWORD)pHandoff(1, NULL, 0) == 0x8000002Fu, "lineHandoffA no file & media=0 -> INVALMEDIAMODE");
    CHECK((DWORD)pHold(1) == 0x80000018u && (DWORD)pUnhold(1) == 0x80000018u, "lineHold/lineUnhold bad handle");
    CHECK((DWORD)pMonDig(1, 0x80u) == 0x80000024u && (DWORD)pMonDig(1, 1) == 0x80000018u, "lineMonitorDigits");
    CHECK((DWORD)pMonMed(1, 1) == 0x80000018u, "lineMonitorMedia");
    CHECK((DWORD)pRelUui(1) == 0x80000018u && (DWORD)pRemConf(1) == 0x80000018u && (DWORD)pSecCall(1) == 0x80000018u, "lineReleaseUUI/RemConf/SecCall");
    CHECK((DWORD)pAppSpec(1, 42) == 0x80000018u, "lineSetAppSpecific");
    CHECK((DWORD)pCallPriv(1, 99) == 0x8000001Au && (DWORD)pCallPriv(1, 4) == 0x80000018u, "lineSetCallPrivilege");
    CHECK((DWORD)pMedMode(1, 0) == 0x8000002Fu && (DWORD)pMedMode(1, 1) == 0x80000018u, "lineSetMediaMode");
    CHECK((DWORD)pNumRings(1, 0, 3) == 0x8000002Bu && (DWORD)pLineSM(1, 0, 0) == 0x8000002Bu, "lineSetNumRings/StatusMessages");
    CHECK((DWORD)pTerm(1, 0, 0, 99, 0, 0, 0) == 0x8000001Bu && (DWORD)pTerm(1, 0, 1, 4, 0, 0, 0) == 0x80000018u, "lineSetTerminal");
    CHECK((DWORD)pSwapHold(1, 2) == 0x80000018u && (DWORD)pUncomp(1, 1) == 0x8000002Bu, "lineSwapHold/UncompleteCall");

    CHECK((DWORD)pPhoneClose(0x1234) == 0x90000013u, "phoneClose bad handle");
    CHECK((DWORD)pPhoneData(1, 0, NULL, 16) == 0x90000015u && (DWORD)pPhoneData(1, 0, duf, 4) == 0x90000013u, "phoneGetData");
    CHECK((DWORD)pPhoneGain(1, 0, 100) == 0x9000000Fu && (DWORD)pPhoneGain(1, 1, 0x10000u) == 0x90000012u && (DWORD)pPhoneGain(1, 1, 100) == 0x90000013u, "phoneSetGain");
    CHECK((DWORD)pPhoneLamp(1, 0, 0) == 0x90000011u && (DWORD)pPhoneLamp(1, 0, 1) == 0x90000013u, "phoneSetLamp");
    CHECK((DWORD)pPhoneRing(1, 0, 0x10000u) == 0x90000012u && (DWORD)pPhoneRing(1, 0, 100) == 0x90000013u, "phoneSetRing");
    CHECK((DWORD)pPhoneSM(1, 0, 0, 0) == 0x90000013u, "phoneSetStatusMessages");
    CHECK((DWORD)pPhoneVol(1, 0, 100) == 0x9000000Fu && (DWORD)pPhoneVol(1, 1, 100) == 0x90000013u, "phoneSetVolume");

    /* Request recipient + tapiRequestDrop round-trip */
    CHECK(pDrop(NULL, 0) == -2, "tapiRequestDrop without recipient -> NOREQUESTRECIPIENT");
    CHECK(pRegRecip(hLineApp, 0, 1, 1) == 0, "lineRegisterRequestRecipient register");
    CHECK(pDrop(NULL, 0) == 0, "tapiRequestDrop with recipient -> 0");
    CHECK(pLineShutdown(hLineApp) == 0, "lineShutdown cleans up recipient");
    CHECK(pDrop(NULL, 0) == -2, "tapiRequestDrop after shutdown -> NOREQUESTRECIPIENT");
    CHECK(pPhoneShutdown(hPhoneApp) == 0, "phoneShutdown");
}

/* ---- 5. rasapi32.dll ---- */
static void test_rasapi32(void)
{
    HMODULE r = LoadLibraryA("rasapi32.dll");
    CHECK(r != NULL, "load rasapi32.dll");
    if (!r) return;

    typedef DWORD (WINAPI *fn_set_props_a)(LPCSTR, LPCSTR, void *, DWORD, BYTE *, DWORD);
    typedef DWORD (WINAPI *fn_del_a)(LPCSTR, LPCSTR);
    typedef void  (WINAPI *fn_free_p)(void *);
    typedef HANDLE (WINAPI *fn_hport)(HANDLE);
    typedef DWORD (WINAPI *fn_2p)(void *, void *);
    typedef DWORD (WINAPI *fn_3p)(void *, void *, void *);
    typedef DWORD (WINAPI *fn_4p)(void *, void *, void *, void *);
    typedef DWORD (WINAPI *fn_nqm)(DWORD);
    typedef DWORD (WINAPI *fn_reg_chg)(LPCWSTR, HANDLE, DWORD);
    typedef DWORD (WINAPI *fn_unreg_chg)(LPCWSTR, HANDLE);
    typedef DWORD (WINAPI *fn_script_init)(void *, void *, void *, void *, void *, void *);
    typedef DWORD (WINAPI *fn_script_send)(void *, const BYTE *, DWORD);
    typedef DWORD (WINAPI *fn_1p)(void *);
    typedef DWORD (WINAPI *fn_str_p)(const char *, void *);
    typedef DWORD (WINAPI *fn_str)(const char *);
    typedef DWORD (WINAPI *fn_2str)(const char *, const char *);
    typedef DWORD (WINAPI *fn_hwnd_str)(HWND, const char *);
    typedef DWORD (WINAPI *fn_hwnd_p)(HWND, void *);
    typedef DWORD (WINAPI *fn_hwnd_str_p)(HWND, const char *, void *);
    typedef DWORD (WINAPI *fn_h_d)(HANDLE, DWORD);
    typedef DWORD (WINAPI *fn_h_str)(HANDLE, const char *);
    typedef DWORD (WINAPI *fn_h)(HANDLE);
    typedef DWORD (WINAPI *fn_cb_dlg)(HWND, char *, DWORD);

    fn_set_props_a pSetPropsA = (fn_set_props_a)GPA(r, "RasSetEntryPropertiesA");
    fn_del_a pDelA = (fn_del_a)GPA(r, "RasDeleteEntryA");
    fn_free_p pFreeEapW = (fn_free_p)GPA(r, "RasFreeEapUserIdentityW");
    fn_free_p pFreeEapA = (fn_free_p)GPA(r, "RasFreeEapUserIdentityA");
    fn_free_p pFreeAdv = (fn_free_p)GPA(r, "RasFreeEntryAdvancedProperties");
    fn_hport pHport = (fn_hport)GPA(r, "RasGetHport");
    fn_2p pCompLuid = (fn_2p)GPA(r, "DDMComputeLuid");
    fn_free_p pFreeDial = (fn_free_p)GPA(r, "DDMFreeDialingParam");
    fn_free_p pFreeCtx = (fn_free_p)GPA(r, "DDMFreePhonebookContext");
    fn_free_p pFreeEp = (fn_free_p)GPA(r, "DDMFreeRemoteEndpoint");
    fn_free_p pCleanPbk = (fn_free_p)GPA(r, "DDMRasPbkEntryCleanup");
    fn_4p pDdmAddr = (fn_4p)GPA(r, "DDMGetAddressesFromPhonebook");
    fn_3p pDdmEap = (fn_3p)GPA(r, "DDMGetEapInfo");
    fn_3p pDdmCtx = (fn_3p)GPA(r, "DDMGetPhoneBookContext");
    fn_3p pDdmProto = (fn_3p)GPA(r, "DDMGetProtocolStartParams");
    fn_3p pDdmDial = (fn_3p)GPA(r, "DDMGetRasDialParams");
    fn_3p pDdmDialing = (fn_3p)GPA(r, "DDMGetRasDialingParams");
    fn_3p pDdmTun = (fn_3p)GPA(r, "DDMGetTunnelEndpoints");
    fn_2p pDdmUpd = (fn_2p)GPA(r, "DDMUpdateProtocolConfigInfoFromEntry");
    fn_nqm pNqm = (fn_nqm)GPA(r, "RasNQMStateEnteredNotification");
    fn_reg_chg pRegChg = (fn_reg_chg)GPA(r, "RasRegisterEntryChangeNotification");
    fn_unreg_chg pUnregChg = (fn_unreg_chg)GPA(r, "RasUnregisterEntryChangeNotification");
    fn_script_init pScrInit = (fn_script_init)GPA(r, "RasScriptInit");
    fn_4p pScrExec = (fn_4p)GPA(r, "RasScriptExecute");
    fn_script_send pScrSend = (fn_script_send)GPA(r, "RasScriptSend");
    fn_1p pScrTerm = (fn_1p)GPA(r, "RasScriptTerm");
    fn_1p pRnaEng = (fn_1p)GPA(r, "RnaEngineRequest");
    fn_1p pDialEng = (fn_1p)GPA(r, "DialEngineRequest");
    fn_1p pSuprvReq = (fn_1p)GPA(r, "SuprvRequest");
    fn_1p pDialMsg = (fn_1p)GPA(r, "DialInMessage");
    fn_str_p pRnaGet = (fn_str_p)GPA(r, "RnaGetConnEntry");
    fn_1p pRnaFree = (fn_1p)GPA(r, "RnaFreeConnEntry");
    fn_1p pRnaSave = (fn_1p)GPA(r, "RnaSaveConnEntry");
    fn_str pRnaDel = (fn_str)GPA(r, "RnaDeleteConnEntry");
    fn_2str pRnaRen = (fn_2str)GPA(r, "RnaRenameConnEntry");
    fn_str_p pRnaDevInfo = (fn_str_p)GPA(r, "RnaGetDeviceInfo");
    fn_hwnd_str_p pRnaDevDlg = (fn_hwnd_str_p)GPA(r, "RnaDevConfigDlg");
    fn_1p pRnaFreeDev = (fn_1p)GPA(r, "RnaFreeDevConfig");
    fn_str_p pSuprvGet = (fn_str_p)GPA(r, "SuprvGetAccessInfo");
    fn_str_p pSuprvSet = (fn_str_p)GPA(r, "SuprvSetAccessInfo");
    fn_1p pSuprvAdmin = (fn_1p)GPA(r, "SuprvGetAdminConfig");
    fn_hwnd_str pRnaUiDial = (fn_hwnd_str)GPA(r, "RnaUIDial");
    fn_hwnd_str pRnaImpDial = (fn_hwnd_str)GPA(r, "RnaImplicitDial");
    fn_4p pRasDial16 = (fn_4p)GPA(r, "RasDial16");
    fn_hwnd_p pRnaSmm = (fn_hwnd_p)GPA(r, "RnaSMMInfoDialog");
    fn_str_p pRnaFindDrv = (fn_str_p)GPA(r, "RnaFindDriver");
    fn_str pRnaInstDrv = (fn_str)GPA(r, "RnaInstallDriver");
    fn_1p pRnaGetDial = (fn_1p)GPA(r, "RnaGetDialSettings");
    fn_1p pRnaSetDial = (fn_1p)GPA(r, "RnaSetDialSettings");
    fn_1p pRnaGetIp = (fn_1p)GPA(r, "RnaGetIPInfo");
    fn_1p pRnaSetIp = (fn_1p)GPA(r, "RnaSetIPInfo");
    fn_h pRnaCloseMac = (fn_h)GPA(r, "RnaCloseMac");
    fn_h_d pRnaComplete = (fn_h_d)GPA(r, "RnaComplete");
    fn_1p pRnaProf = (fn_1p)GPA(r, "RnaGetUserProfile");
    fn_1p pRnaSess = (fn_1p)GPA(r, "RnaSessInitialize");
    fn_h_str pRnaCb = (fn_h_str)GPA(r, "RnaStartCallback");
    fn_h pRnaTerm = (fn_h)GPA(r, "RnaTerminate");
    fn_cb_dlg pRnaUiCb = (fn_cb_dlg)GPA(r, "RnaUICallbackDialog");
    fn_hwnd_p pRnaUiUser = (fn_hwnd_p)GPA(r, "RnaUIUsernamePassword");

    CHECK(pSetPropsA && pDelA && pFreeEapW && pFreeEapA && pFreeAdv && pHport && pCompLuid &&
          pFreeDial && pFreeCtx && pFreeEp && pCleanPbk && pDdmAddr && pDdmEap && pDdmCtx &&
          pDdmProto && pDdmDial && pDdmDialing && pDdmTun && pDdmUpd && pNqm && pRegChg &&
          pUnregChg && pScrInit && pScrExec && pScrSend && pScrTerm && pRnaEng && pDialEng &&
          pSuprvReq && pDialMsg && pRnaGet && pRnaFree && pRnaSave && pRnaDel && pRnaRen &&
          pRnaDevInfo && pRnaDevDlg && pRnaFreeDev && pSuprvGet && pSuprvSet && pSuprvAdmin &&
          pRnaUiDial && pRnaImpDial && pRasDial16 && pRnaSmm && pRnaFindDrv && pRnaInstDrv &&
          pRnaGetDial && pRnaSetDial && pRnaGetIp && pRnaSetIp && pRnaCloseMac && pRnaComplete &&
          pRnaProf && pRnaSess && pRnaCb && pRnaTerm && pRnaUiCb && pRnaUiUser, "resolve rasapi32 exports");
    if (!pSetPropsA || !pCompLuid || !pDdmCtx || !pRnaDel) return;

    pFreeEapW(NULL);
    pFreeEapA(NULL);
    pFreeAdv(NULL);
    pFreeDial(NULL);
    pFreeEp(NULL);
    CHECK(pHport((HANDLE)(uintptr_t)0x1234) == INVALID_HANDLE_VALUE, "RasGetHport invalid");

    /* DDMComputeLuid */
    BYTE guid[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint64_t luid = 0;
    CHECK(pCompLuid(NULL, &luid) == ERROR_INVALID_PARAMETER, "DDMComputeLuid NULL");
    CHECK(pCompLuid(guid, &luid) == 0 && (luid >> 48) == 23u, "DDMComputeLuid PPP luid");

    /* Create a real entry in default phonebook for DDM + RNA tests */
    BYTE entry_buf[2048];
    memset(entry_buf, 0, sizeof(entry_buf));
    /* Win95/NT4 RASENTRYA size = 1768 */
    *(DWORD *)entry_buf = 1768u;
    pDelA(NULL, "Wave1200Entry");
    pDelA(NULL, "Wave1200Renamed");
    CHECK(pSetPropsA(NULL, "Wave1200Entry", entry_buf, 1768u, NULL, 0) == 0, "RasSetEntryPropertiesA create");

    void *ddm_ctx = NULL;
    CHECK(pDdmCtx(NULL, (void *)L"Wave1200Entry", &ddm_ctx) == 0 && ddm_ctx != NULL, "DDMGetPhoneBookContext found");
    DWORD dummy_out = 0;
    CHECK(pDdmDial(ddm_ctx, &dummy_out, NULL) == 0, "DDMGetRasDialParams valid ctx");
    CHECK(pDdmDialing(ddm_ctx, &dummy_out, NULL) == 0, "DDMGetRasDialingParams valid ctx");
    CHECK(pDdmProto(ddm_ctx, &dummy_out, NULL) == ERROR_NOT_SUPPORTED, "DDMGetProtocolStartParams valid ctx");
    CHECK(pDdmAddr((void *)L"", (void *)L"Wave1200Entry", &dummy_out, NULL) == 0, "DDMGetAddressesFromPhonebook");
    CHECK(pDdmEap((void *)L"", (void *)L"Wave1200Entry", NULL) == ERROR_NOT_SUPPORTED, "DDMGetEapInfo");
    CHECK(pDdmTun((void *)(uintptr_t)0x1234, &dummy_out, NULL) == ERROR_INVALID_HANDLE, "DDMGetTunnelEndpoints");
    DWORD d1 = 1, d2 = 2;
    CHECK(pDdmUpd(&d1, &d2) == ERROR_NOT_SUPPORTED && pDdmUpd(NULL, &d2) == ERROR_INVALID_PARAMETER, "DDMUpdateProtocolConfigInfoFromEntry");
    pFreeCtx(ddm_ctx);
    CHECK(pDdmDial(ddm_ctx, &dummy_out, NULL) == 623 /* ERROR_CANNOT_FIND_PHONEBOOK_ENTRY */, "DDMGetRasDialParams after free");
    DWORD cleanup_dw = 0x5555u;
    pCleanPbk(&cleanup_dw);
    CHECK(cleanup_dw == 0, "DDMRasPbkEntryCleanup zeros struct");

    /* NQM & change notifications */
    CHECK(pNqm(2) == 0 && pNqm(99) == ERROR_INVALID_PARAMETER, "RasNQMStateEnteredNotification");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(pRegChg(NULL, NULL, 0) == ERROR_INVALID_PARAMETER && pUnregChg(NULL, NULL) == ERROR_INVALID_PARAMETER, "Ras*EntryChangeNotification NULL");
    CHECK(pRegChg(NULL, ev, 0) == 0 && pUnregChg(NULL, ev) == 0, "Ras*EntryChangeNotification round-trip");
    CloseHandle(ev);

    /* RasScript* */
    void *sh = (void *)(uintptr_t)1;
    CHECK(pScrInit(NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RasScriptInit NULL out");
    CHECK(pScrInit((void *)(uintptr_t)0x1234, NULL, NULL, NULL, NULL, &sh) == ERROR_INVALID_HANDLE && sh == NULL, "RasScriptInit bad conn");
    CHECK(pScrExec((void *)(uintptr_t)0x1234, NULL, NULL, NULL) == ERROR_INVALID_HANDLE, "RasScriptExecute bad handle");
    CHECK(pScrSend((void *)(uintptr_t)0x1234, (const BYTE *)"AT", 2) == ERROR_INVALID_HANDLE, "RasScriptSend bad handle");
    CHECK(pScrTerm((void *)(uintptr_t)0x1234) == ERROR_INVALID_HANDLE, "RasScriptTerm bad handle");

    /* RNA / Supervisor */
    DWORD req0 = 0, req1 = 16;
    CHECK(pRnaEng(NULL) == ERROR_INVALID_PARAMETER && pRnaEng(&req0) == 632 && pRnaEng(&req1) == ERROR_NOT_SUPPORTED, "RnaEngineRequest");
    CHECK(pDialEng(&req1) == ERROR_NOT_SUPPORTED && pSuprvReq(&req1) == ERROR_NOT_SUPPORTED && pDialMsg(&req1) == ERROR_NOT_SUPPORTED, "Dial/Suprv requests");

    DWORD ent_sz = 0;
    CHECK(pRnaGet("Wave1200Entry", &ent_sz) == 0 && ent_sz == sizeof(DWORD), "RnaGetConnEntry found");
    CHECK(pRnaUiDial(NULL, "Wave1200Entry") == 633 /* ERROR_PORT_NOT_AVAILABLE */, "RnaUIDial existing");
    CHECK(pRnaImpDial(NULL, "NoSuchEntry1200") == 623, "RnaImplicitDial missing");
    CHECK(pRnaRen("Wave1200Entry", "Wave1200Renamed") == 0, "RnaRenameConnEntry");
    CHECK(pRnaDel("Wave1200Renamed") == 0, "RnaDeleteConnEntry");
    CHECK(pRnaFree(NULL) == 0 && pRnaFreeDev(NULL) == 0, "RnaFreeConnEntry/DevConfig");
    CHECK(pRnaSave(NULL) == ERROR_INVALID_PARAMETER && pRnaSave(&req1) == 624, "RnaSaveConnEntry");
    CHECK(pRnaDevInfo("MODEM", &ent_sz) == ERROR_NOT_SUPPORTED && pRnaDevInfo(NULL, &ent_sz) == ERROR_INVALID_PARAMETER, "RnaGetDeviceInfo");
    CHECK(pRnaDevDlg(NULL, "MODEM", NULL) == ERROR_NOT_SUPPORTED, "RnaDevConfigDlg");

    DWORD acc_in = 0x0Au, acc_out = 0;
    CHECK(pSuprvGet("alice1200", &acc_out) == ERROR_FILE_NOT_FOUND, "SuprvGetAccessInfo missing");
    CHECK(pSuprvSet("alice1200", &acc_in) == 0 && pSuprvGet("ALICE1200", &acc_out) == 0 && acc_out == 0x0Au, "Suprv access round-trip");
    DWORD adm = 0xFFu;
    CHECK(pSuprvAdmin(&adm) == 0 && adm == 0, "SuprvGetAdminConfig");

    DWORD drv_found = 0;
    CHECK(pRnaFindDrv("wave1200drv", &drv_found) == ERROR_FILE_NOT_FOUND, "RnaFindDriver missing");
    CHECK(pRnaInstDrv("Wave1200Drv") == 0 && pRnaFindDrv("wave1200drv", &drv_found) == 0 && drv_found == 1, "RnaInstall/FindDriver round-trip");

    DWORD ds_in = 0x1122u, ds_out = 0, ip_in = 0x3344u, ip_out = 0;
    CHECK(pRnaSetDial(&ds_in) == 0 && pRnaGetDial(&ds_out) == 0 && ds_out == ds_in, "RnaDialSettings round-trip");
    CHECK(pRnaSetIp(&ip_in) == 0 && pRnaGetIp(&ip_out) == 0 && ip_out == ip_in, "RnaIPInfo round-trip");

    CHECK(pRasDial16(NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER && pRasDial16(NULL, &req1, NULL, NULL) == 623, "RasDial16");
    CHECK(pRnaSmm(NULL, &req1) == ERROR_NOT_SUPPORTED, "RnaSMMInfoDialog");
    CHECK(pRnaCloseMac((HANDLE)(uintptr_t)1) == ERROR_INVALID_HANDLE && pRnaComplete((HANDLE)(uintptr_t)1, 0) == ERROR_INVALID_HANDLE, "RnaCloseMac/Complete");
    DWORD prof = 99, sess = 99;
    CHECK(pRnaProf(&prof) == 0 && prof == 0, "RnaGetUserProfile");
    CHECK(pRnaSess(&sess) == ERROR_NOT_SUPPORTED && sess == 0, "RnaSessInitialize");
    CHECK(pRnaCb((HANDLE)(uintptr_t)1, "5551234") == ERROR_INVALID_HANDLE && pRnaTerm((HANDLE)(uintptr_t)1) == ERROR_INVALID_HANDLE, "RnaStartCallback/Terminate");
    char cb_num[16] = "abc";
    CHECK(pRnaUiCb(NULL, cb_num, sizeof(cb_num)) == ERROR_NOT_SUPPORTED && cb_num[0] == 0, "RnaUICallbackDialog");
    CHECK(pRnaUiUser(NULL, &prof) == ERROR_NOT_SUPPORTED, "RnaUIUsernamePassword");
}

/* ---- 6. Win11 26100 oracle-pinned constant-return regression check ---- */
static void test_win11_const_pins(void)
{
    HMODULE nd = LoadLibraryA("nddeapi.dll");
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    HMODULE sfc = LoadLibraryA("sfc.dll");
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(nd && rpc && sfc && dbg, "load nddeapi/rpcrt4/sfc/dbghelp");
    if (!nd || !rpc || !sfc || !dbg) return;

    typedef UINT (WINAPI *fn_ndde_err)(UINT, LPSTR, DWORD);
    typedef UINT (WINAPI *fn_ndde_add)(LPSTR, UINT, void *, BYTE *, DWORD);
    typedef LONG (WINAPI *fn_rpc_stack)(ULONG);
    typedef LONG (WINAPI *fn_rpc_ns)(void *, ULONG, WCHAR *);
    typedef LONG (WINAPI *fn_rpc_sf1)(unsigned char *, unsigned char *, unsigned char *);
    typedef BOOL (WINAPI *fn_sfc_next)(HANDLE, void *);
    typedef BOOL (WINAPI *fn_sfp_ver)(const char *, char *, DWORD);
    typedef HRESULT (WINAPI *fn_wdbg)(void *, const char *);

    fn_ndde_err pNdErr = (fn_ndde_err)GPA(nd, "NDdeGetErrorStringA");
    fn_ndde_add pNdAdd = (fn_ndde_add)GPA(nd, "NDdeShareAddA");
    fn_rpc_stack pStack = (fn_rpc_stack)GPA(rpc, "RpcMgmtSetServerStackSize");
    fn_rpc_ns pNsW = (fn_rpc_ns)GPA(rpc, "I_RpcNsBindingSetEntryNameW");
    fn_rpc_sf1 pSf1 = (fn_rpc_sf1)GPA(rpc, "I_RpcSystemFunction001");
    fn_sfc_next pSfcNext = (fn_sfc_next)GPA(sfc, "SfcGetNextProtectedFile");
    fn_sfp_ver pSfpVer = (fn_sfp_ver)GPA(sfc, "SfpVerifyFile");
    fn_wdbg pWdbg = (fn_wdbg)GPA(dbg, "dbghelp");

    /* 1764 below needs a server endpoint (Windows 11, sweep165 RpcMgmtSetServerStackSize.*). On Windows a part
     * before this one must have made it (which one is not recorded); in Titania none does, so the test does */
    typedef LONG (WINAPI *fn_rpc_ps)(WCHAR *, unsigned, void *);
    fn_rpc_ps pUsePs = (fn_rpc_ps)GPA(rpc, "RpcServerUseProtseqW");
    CHECK(pUsePs && pUsePs((WCHAR *)L"ncalrpc", 10, NULL) == 0, "RpcServerUseProtseqW(ncalrpc)");
    SetLastError(0x55AA55AAu);
    CHECK(pNdErr && pNdErr(0, NULL, 0) == 14u && GetLastError() == 0x55AA55AAu, "NDdeGetErrorStringA Win11 parity");
    CHECK(pNdAdd && pNdAdd(NULL, 0, NULL, NULL, 0) == 14u && GetLastError() == 0x55AA55AAu, "NDdeShareAddA Win11 parity");
    CHECK(pStack && pStack(0x10000u) == 1764, "RpcMgmtSetServerStackSize Win11 parity");
    CHECK(pNsW && pNsW(NULL, 0, NULL) == 1764, "I_RpcNsBindingSetEntryNameW Win11 parity");
    CHECK(pSf1 && pSf1(NULL, NULL, NULL) == 1764, "I_RpcSystemFunction001 Win11 parity");
    CHECK(pSfcNext && !pSfcNext(NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "SfcGetNextProtectedFile Win11 parity");
    CHECK(pSfpVer && !pSfpVer(NULL, NULL, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "SfpVerifyFile Win11 parity");
    CHECK(pWdbg && pWdbg(NULL, NULL) == S_OK, "dbghelp!dbghelp Win11 parity");
}

int main(void)
{
    test_bluetooth();
    test_mscms();
    test_odbc();
    test_tapi32();
    test_rasapi32();
    test_win11_const_pins();
    if (g_fails) {
        printf("WAVE_1200 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1200 OK\n");
    return 0;
}
