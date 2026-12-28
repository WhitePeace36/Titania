/*
 * Wave 1165: P3 system DLL stub burndown & Win11 26100 exports across
 * winsta, vssapi, cldapi, srclient, resutils (new), and utildll (new).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *must_proc(HMODULE m, const char *dll, const char *name)
{
    FARPROC p = GetProcAddress(m, name);
    CHECK(p != NULL, "%s!%s missing", dll, name);
    return (void *)(uintptr_t)p;
}

/* ================================================================ 1. winsta.dll */
static void test_winsta(void)
{
    HMODULE m = LoadLibraryW(L"winsta.dll");
    CHECK(m != NULL, "LoadLibraryW(winsta.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const replaced_exports[] = {
        "RemoteAssistancePrepareSystemRestore",
        "ServerLicensingClose", "ServerLicensingDeactivateCurrentPolicy",
        "ServerLicensingFreePolicyInformation", "ServerLicensingGetPolicyInformationA",
        "ServerLicensingGetPolicyInformationW", "ServerLicensingLoadPolicy",
        "ServerLicensingOpenA", "ServerLicensingOpenW", "ServerLicensingUnloadPolicy",
        "ServerSetInternetConnectorStatus", "WinStationActivateLicense",
        "WinStationAutoReconnect", "WinStationCheckLoopBack",
        "WinStationConnectA", "WinStationConnectCallback", "WinStationConnectW",
        "WinStationDisconnect", "WinStationGenerateLicense", "WinStationInstallLicense",
        "WinStationIsHelpAssistantSession", "WinStationNtsdDebug",
        "WinStationQueryLicense", "WinStationQueryLogonCredentialsW",
        "WinStationRemoveLicense", "WinStationRenameA", "WinStationRenameW",
        "WinStationReset", "WinStationSetPoolCount", "WinStationShadow",
        "WinStationShadowStop", "WinStationShutdownSystem", "WinStationTerminateProcess",
        "_NWLogonQueryAdmin", "_NWLogonSetAdmin", "_WinStationAnnoyancePopup",
        "_WinStationBeepOpen", "_WinStationBreakPoint", "_WinStationCallback",
        "_WinStationFUSCanRemoteUserDisconnect", "_WinStationGetApplicationInfo",
        "_WinStationNotifyLogon", "_WinStationNotifyNewSession",
        "_WinStationReInitializeSecurity", "_WinStationReadRegistry",
        "_WinStationShadowTarget", "_WinStationShadowTargetSetup",
        "_WinStationUpdateClientCachedCredentials", "_WinStationUpdateSettings",
        "_WinStationUpdateUserConfig"
    };
    for (size_t i = 0; i < sizeof(replaced_exports) / sizeof(replaced_exports[0]); i++)
        must_proc(m, "winsta", replaced_exports[i]);

    typedef HANDLE (WINAPI *pOpenW)(const WCHAR *);
    typedef BOOLEAN (WINAPI *pClose)(HANDLE);
    typedef BOOLEAN (WINAPI *pQryW)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
    typedef BOOLEAN (WINAPI *pHelp)(HANDLE, ULONG);
    typedef BOOLEAN (WINAPI *pLoop)(HANDLE, ULONG, ULONG, const WCHAR *);
    typedef BOOLEAN (WINAPI *pConnW)(HANDLE, ULONG, ULONG, const WCHAR *, BOOLEAN);
    typedef BOOLEAN (WINAPI *pRenW)(HANDLE, const WCHAR *, const WCHAR *);
    typedef BOOLEAN (WINAPI *pShut)(HANDLE, ULONG);
    typedef BOOLEAN (WINAPI *pLicOp)(HANDLE, void *, ULONG);
    typedef HANDLE (WINAPI *pSLOpenW)(const WCHAR *);
    typedef void (WINAPI *pSLClose)(HANDLE);
    typedef LONG (WINAPI *pSLLoad)(HANDLE, ULONG);
    typedef LONG (WINAPI *pSLGetInfoW)(HANDLE, ULONG, ULONG *, void *);
    typedef BOOLEAN (WINAPI *pFUS)(ULONG, const WCHAR *, const WCHAR *);
    typedef HANDLE (WINAPI *pBeep)(ULONG);
    typedef BOOLEAN (WINAPI *pReadReg)(void *);

    pOpenW fOpenW = (pOpenW)must_proc(m, "winsta", "WinStationOpenServerW");
    pClose fClose = (pClose)must_proc(m, "winsta", "WinStationCloseServer");
    pQryW fQryW = (pQryW)must_proc(m, "winsta", "WinStationQueryInformationW");
    pHelp fHelp = (pHelp)must_proc(m, "winsta", "WinStationIsHelpAssistantSession");
    pLoop fLoop = (pLoop)must_proc(m, "winsta", "WinStationCheckLoopBack");
    pConnW fConnW = (pConnW)must_proc(m, "winsta", "WinStationConnectW");
    pRenW fRenW = (pRenW)must_proc(m, "winsta", "WinStationRenameW");
    pShut fShut = (pShut)must_proc(m, "winsta", "WinStationShutdownSystem");
    pLicOp fActLic = (pLicOp)must_proc(m, "winsta", "WinStationActivateLicense");
    pSLOpenW fSLOpenW = (pSLOpenW)must_proc(m, "winsta", "ServerLicensingOpenW");
    pSLClose fSLClose = (pSLClose)must_proc(m, "winsta", "ServerLicensingClose");
    pSLLoad fSLLoad = (pSLLoad)must_proc(m, "winsta", "ServerLicensingLoadPolicy");
    pSLGetInfoW fSLGetInfoW = (pSLGetInfoW)must_proc(m, "winsta", "ServerLicensingGetPolicyInformationW");
    pFUS fFUS = (pFUS)must_proc(m, "winsta", "_WinStationFUSCanRemoteUserDisconnect");
    pBeep fBeep = (pBeep)must_proc(m, "winsta", "_WinStationBeepOpen");
    pReadReg fReadReg = (pReadReg)must_proc(m, "winsta", "_WinStationReadRegistry");

    HANDLE srv = fOpenW(NULL);
    HANDLE bad = (HANDLE)(ULONG_PTR)0xDEAD1234u;
    CHECK(srv != NULL, "WinStationOpenServerW(NULL)");

    /* Session 0 (Services) vs Session 1 (Console) vs invalid session 99 */
    BYTE qbuf[1216];
    ULONG qret = 0;
    memset(qbuf, 0, sizeof(qbuf));
    CHECK(fQryW(srv, 0, 8, qbuf, sizeof(qbuf), &qret) && qret == 1216 &&
          *(DWORD *)qbuf == 4 && *(DWORD *)(qbuf + 72) == 0 && wcscmp((const WCHAR *)(qbuf + 4), L"Services") == 0,
          "WinStationQueryInformationW(0) Services/Disconnected");
    memset(qbuf, 0, sizeof(qbuf));
    CHECK(fQryW(srv, (ULONG)-1, 8, qbuf, sizeof(qbuf), &qret) && qret == 1216 &&
          *(DWORD *)qbuf == 0 && *(DWORD *)(qbuf + 72) == 1 && wcscmp((const WCHAR *)(qbuf + 4), L"Console") == 0,
          "WinStationQueryInformationW(-1) Console/Active");
    SetLastError(0);
    CHECK(!fQryW(srv, 99, 8, qbuf, sizeof(qbuf), &qret) && GetLastError() == 7022,
          "WinStationQueryInformationW(99) err=%lu", GetLastError());

    /* Session & handle validation on replaced stubs */
    SetLastError(0);
    CHECK(!fHelp(srv, 1) && GetLastError() == ERROR_SUCCESS, "WinStationIsHelpAssistantSession(1)");
    CHECK(!fHelp(bad, 1) && GetLastError() == ERROR_INVALID_HANDLE, "WinStationIsHelpAssistantSession(bad)");
    CHECK(!fHelp(srv, 99) && GetLastError() == 7022, "WinStationIsHelpAssistantSession(99)");

    SetLastError(0);
    CHECK(!fLoop(srv, 1, 1, NULL) && GetLastError() == ERROR_SUCCESS, "WinStationCheckLoopBack(1,1)");
    CHECK(!fLoop(bad, 1, 1, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "WinStationCheckLoopBack(bad)");
    CHECK(!fLoop(srv, 1, 99, NULL) && GetLastError() == 7022, "WinStationCheckLoopBack(99)");

    CHECK(!fConnW(bad, 1, 0, NULL, FALSE) && GetLastError() == ERROR_INVALID_HANDLE, "WinStationConnectW(bad)");
    CHECK(!fConnW(srv, 1, 99, NULL, FALSE) && GetLastError() == 7022, "WinStationConnectW(99)");
    CHECK(!fConnW(srv, 1, 0, NULL, FALSE) && GetLastError() == ERROR_ACCESS_DENIED, "WinStationConnectW(valid)");

    CHECK(!fRenW(srv, NULL, L"New") && GetLastError() == ERROR_INVALID_PARAMETER, "WinStationRenameW(NULL)");
    CHECK(!fRenW(srv, L"NoSuchWS", L"New") && GetLastError() == 7022, "WinStationRenameW(notfound)");
    CHECK(!fRenW(srv, L"Console", L"New") && GetLastError() == ERROR_ACCESS_DENIED, "WinStationRenameW(Console)");

    CHECK(!fShut(srv, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "WinStationShutdownSystem(0)");
    CHECK(!fShut(srv, 2) && GetLastError() == ERROR_ACCESS_DENIED, "WinStationShutdownSystem(2)");

    DWORD licbuf = 0;
    CHECK(!fActLic(bad, &licbuf, sizeof(licbuf)) && GetLastError() == ERROR_INVALID_HANDLE, "ActivateLicense(bad)");
    CHECK(!fActLic(srv, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "ActivateLicense(NULL)");
    CHECK(!fActLic(srv, &licbuf, sizeof(licbuf)) && GetLastError() == ERROR_NOT_SUPPORTED, "ActivateLicense(valid)");

    /* ServerLicensing handle lifecycle */
    SetLastError(0);
    CHECK(fSLOpenW(L"nonexistent-remote-host-1165") == NULL && GetLastError() == 1722,
          "ServerLicensingOpenW(remote) err=%lu", GetLastError());
    HANDLE hlic = fSLOpenW(NULL);
    CHECK(hlic != NULL, "ServerLicensingOpenW(NULL)");
    CHECK(fSLLoad(hlic, 0) == (LONG)0xC000000Du, "ServerLicensingLoadPolicy(0) STATUS_INVALID_PARAMETER");
    CHECK(fSLLoad(hlic, 1) == (LONG)0xC00000BBu, "ServerLicensingLoadPolicy(1) STATUS_NOT_SUPPORTED");
    ULONG ver = 0; DWORD pinfo = 0;
    CHECK(fSLGetInfoW(hlic, 1, NULL, &pinfo) == (LONG)0xC000000Du, "ServerLicensingGetPolicyInfo(NULL ver)");
    CHECK(fSLGetInfoW(hlic, 1, &ver, &pinfo) == (LONG)0xC00000BBu, "ServerLicensingGetPolicyInfo(valid)");
    fSLClose(hlic);
    CHECK(fSLLoad(hlic, 1) == (LONG)0xC0000008u, "ServerLicensingLoadPolicy(closed) STATUS_INVALID_HANDLE");

    /* Internal _WinStation* validation */
    CHECK(!fFUS(99, L"user", L"dom") && GetLastError() == 7022, "_WinStationFUS(99)");
    CHECK(!fFUS(1, L"user", L"dom") && GetLastError() == ERROR_SUCCESS, "_WinStationFUS(1)");
    CHECK(fBeep(99) == NULL && GetLastError() == 7022, "_WinStationBeepOpen(99)");
    CHECK(fBeep(1) == NULL && GetLastError() == ERROR_NOT_SUPPORTED, "_WinStationBeepOpen(1)");
    CHECK(!fReadReg(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "_WinStationReadRegistry(NULL)");
    CHECK(!fReadReg(&licbuf) && GetLastError() == ERROR_FILE_NOT_FOUND, "_WinStationReadRegistry(valid)");

    CHECK(fClose(srv), "WinStationCloseServer");
    FreeLibrary(m);
}

/* ================================================================ 2. vssapi.dll */
static void test_vssapi(void)
{
    HMODULE m = LoadLibraryW(L"vssapi.dll");
    CHECK(m != NULL, "LoadLibraryW(vssapi.dll) err=%lu", GetLastError());
    if (!m) return;

#ifdef _WIN64
    typedef void *(__cdecl *pCtor)(void *);
    typedef void  (__cdecl *pDtor)(void *);
    const char *s_ctor = "??0CVssWriter@@QEAA@XZ";
    const char *s_dtor = "??1CVssWriter@@UEAA@XZ";
    const char *s_jctor = "??0CVssJetWriter@@QEAA@XZ";
    const char *s_jdtor = "??1CVssJetWriter@@UEAA@XZ";
    const char *s_init = "?Initialize@CVssWriter@@QEAAJU_GUID@@PEBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z";
    const char *s_jinit = "?Initialize@CVssJetWriter@@QEAAJU_GUID@@PEBG_N211K@Z";
    const char *s_are = "?AreComponentsSelected@CVssWriter@@IEBA_NXZ";
    const char *s_boot = "?IsBootableSystemStateBackedUp@CVssJetWriter@@IEBA_NXZ";
    const char *s_part = "?IsPartialFileSupportEnabled@CVssWriter@@IEBA_NXZ";
    const char *s_btype = "?GetBackupType@CVssWriter@@IEBA?AW4_VSS_BACKUP_TYPE@@XZ";
    const char *s_rtype = "?GetRestoreType@CVssWriter@@IEBA?AW4_VSS_RESTORE_TYPE@@XZ";
    const char *s_ctx = "?GetContext@CVssWriter@@IEBAJXZ";
    const char *s_ssid = "?GetCurrentSnapshotSetId@CVssWriter@@IEBA?AU_GUID@@XZ";
    const char *s_varr = "?GetCurrentVolumeArray@CVssWriter@@IEBAPEAPEBGXZ";
    const char *s_vcnt = "?GetCurrentVolumeCount@CVssWriter@@IEBAIXZ";
    const char *s_alt = "?InstallAlternateWriter@CVssWriter@@QEAAJU_GUID@@0@Z";
    const char *s_aff = "?IsPathAffected@CVssWriter@@IEBA_NPEBG@Z";
    const char *s_onshut = "?OnBackupShutdown@CVssWriter@@UEAA_NU_GUID@@@Z";
    const char *s_oncomp = "?OnBackupComplete@CVssWriter@@UEAA_NPEAVIVssWriterComponents@@@Z";
    const char *s_onfreeze = "?OnFreezeBegin@CVssJetWriter@@UEAA_NXZ";
    const char *s_onstart = "?OnVSSApplicationStartup@CVssWriter@@UEAA_NXZ";
    const char *s_onabort = "?OnAbortBegin@CVssJetWriter@@UEAAXXZ";
#else
    typedef void *(__attribute__((thiscall)) *pCtor)(void *);
    typedef void  (__attribute__((thiscall)) *pDtor)(void *);
    const char *s_ctor = "??0CVssWriter@@QAE@XZ";
    const char *s_dtor = "??1CVssWriter@@UAE@XZ";
    const char *s_jctor = "??0CVssJetWriter@@QAE@XZ";
    const char *s_jdtor = "??1CVssJetWriter@@UAE@XZ";
    const char *s_init = "?Initialize@CVssWriter@@QAGJU_GUID@@PBGW4VSS_USAGE_TYPE@@W4VSS_SOURCE_TYPE@@W4_VSS_APPLICATION_LEVEL@@KW4VSS_ALTERNATE_WRITER_STATE@@_N1@Z";
    const char *s_jinit = "?Initialize@CVssJetWriter@@QAGJU_GUID@@PBG_N211K@Z";
    const char *s_are = "?AreComponentsSelected@CVssWriter@@IBG_NXZ";
    const char *s_boot = "?IsBootableSystemStateBackedUp@CVssJetWriter@@IBG_NXZ";
    const char *s_part = "?IsPartialFileSupportEnabled@CVssWriter@@IBG_NXZ";
    const char *s_btype = "?GetBackupType@CVssWriter@@IBG?AW4_VSS_BACKUP_TYPE@@XZ";
    const char *s_rtype = "?GetRestoreType@CVssWriter@@IBG?AW4_VSS_RESTORE_TYPE@@XZ";
    const char *s_ctx = "?GetContext@CVssWriter@@IBGJXZ";
    const char *s_ssid = "?GetCurrentSnapshotSetId@CVssWriter@@IBG?AU_GUID@@XZ";
    const char *s_varr = "?GetCurrentVolumeArray@CVssWriter@@IBGPAPBGXZ";
    const char *s_vcnt = "?GetCurrentVolumeCount@CVssWriter@@IBGIXZ";
    const char *s_alt = "?InstallAlternateWriter@CVssWriter@@QAGJU_GUID@@0@Z";
    const char *s_aff = "?IsPathAffected@CVssWriter@@IBG_NPBG@Z";
    const char *s_onshut = "?OnBackupShutdown@CVssWriter@@UAG_NU_GUID@@@Z";
    const char *s_oncomp = "?OnBackupComplete@CVssWriter@@UAG_NPAVIVssWriterComponents@@@Z";
    const char *s_onfreeze = "?OnFreezeBegin@CVssJetWriter@@UAG_NXZ";
    const char *s_onstart = "?OnVSSApplicationStartup@CVssWriter@@UAG_NXZ";
    const char *s_onabort = "?OnAbortBegin@CVssJetWriter@@UAGXXZ";
#endif

    typedef HRESULT (WINAPI *pInit)(void *, GUID, const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, const WCHAR *);
    typedef HRESULT (WINAPI *pJInit)(void *, GUID, const WCHAR *, BYTE, BYTE, const WCHAR *, const WCHAR *, DWORD);
    typedef BYTE (WINAPI *pBool0)(const void *);
    typedef int (WINAPI *pInt0)(const void *);
    typedef LONG (WINAPI *pLong0)(const void *);
    typedef GUID *(WINAPI *pSsid)(const void *, GUID *);
    typedef const WCHAR *const *(WINAPI *pVArr)(const void *);
    typedef UINT (WINAPI *pVCnt)(const void *);
    typedef HRESULT (WINAPI *pAlt)(void *, GUID, GUID);
    typedef BYTE (WINAPI *pAff)(const void *, const WCHAR *);
    typedef BYTE (WINAPI *pOnShut)(void *, GUID);
    typedef BYTE (WINAPI *pOnComp)(void *, void *);
    typedef BYTE (WINAPI *pOnLife)(void *);
    typedef void (WINAPI *pOnAbort)(void *);

    pCtor fCtor = (pCtor)must_proc(m, "vssapi", s_ctor);
    pDtor fDtor = (pDtor)must_proc(m, "vssapi", s_dtor);
    pCtor fJCtor = (pCtor)must_proc(m, "vssapi", s_jctor);
    pDtor fJDtor = (pDtor)must_proc(m, "vssapi", s_jdtor);
    pInit fInit = (pInit)must_proc(m, "vssapi", s_init);
    pJInit fJInit = (pJInit)must_proc(m, "vssapi", s_jinit);
    pBool0 fAre = (pBool0)must_proc(m, "vssapi", s_are);
    pBool0 fBoot = (pBool0)must_proc(m, "vssapi", s_boot);
    pBool0 fPart = (pBool0)must_proc(m, "vssapi", s_part);
    pInt0 fBType = (pInt0)must_proc(m, "vssapi", s_btype);
    pInt0 fRType = (pInt0)must_proc(m, "vssapi", s_rtype);
    pLong0 fCtx = (pLong0)must_proc(m, "vssapi", s_ctx);
    pSsid fSsid = (pSsid)must_proc(m, "vssapi", s_ssid);
    pVArr fVArr = (pVArr)must_proc(m, "vssapi", s_varr);
    pVCnt fVCnt = (pVCnt)must_proc(m, "vssapi", s_vcnt);
    pAlt fAlt = (pAlt)must_proc(m, "vssapi", s_alt);
    pAff fAff = (pAff)must_proc(m, "vssapi", s_aff);
    pOnShut fOnShut = (pOnShut)must_proc(m, "vssapi", s_onshut);
    pOnComp fOnComp = (pOnComp)must_proc(m, "vssapi", s_oncomp);
    pOnLife fOnFreeze = (pOnLife)must_proc(m, "vssapi", s_onfreeze);
    pOnLife fOnStart = (pOnLife)must_proc(m, "vssapi", s_onstart);
    pOnAbort fOnAbort = (pOnAbort)must_proc(m, "vssapi", s_onabort);

    void *wbuf[8] = {0}, *jbuf[8] = {0};
    GUID wid = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    GUID pid = { 0x87654321, 0x3333, 0x4444, { 8,7,6,5,4,3,2,1 } };
    GUID zguid = {0};

    CHECK(fCtor(wbuf) == wbuf, "CVssWriter ctor");
    CHECK(fAlt(wbuf, wid, pid) == (HRESULT)0x80042301u, "InstallAlternateWriter before Initialize -> VSS_E_BAD_STATE");
    CHECK(fAlt(wbuf, zguid, pid) == E_INVALIDARG, "InstallAlternateWriter(GUID_NULL) -> E_INVALIDARG");
    CHECK(fInit(wbuf, wid, L"Wave1165Writer", 0, 0, 2, 60000, 0, 0, NULL) == S_OK, "CVssWriter::Initialize");
    CHECK(fAlt(wbuf, wid, pid) == S_OK, "InstallAlternateWriter(initialized)");
    CHECK(!fAre(wbuf) && !fPart(wbuf) && fBType(wbuf) == 0 && fRType(wbuf) == 0 && fCtx(wbuf) == 0, "CVssWriter getters");
    CHECK(fVArr(wbuf) == NULL && fVCnt(wbuf) == 0 && !fAff(wbuf, L"C:\\test"), "CVssWriter volumes");
    CHECK(fOnShut(wbuf, pid) != 0, "CVssWriter::OnBackupShutdown");
    GUID got_ss = {0};
    fSsid(wbuf, &got_ss);
    CHECK(memcmp(&got_ss, &pid, sizeof(GUID)) == 0, "GetCurrentSnapshotSetId reflects OnBackupShutdown");
    CHECK(fOnComp(wbuf, NULL) != 0 && fOnComp(NULL, NULL) == 0, "CVssWriter::OnBackupComplete self validation");
    CHECK(fOnStart(wbuf) != 0 && fOnStart(NULL) == 0, "CVssWriter::OnVSSApplicationStartup self validation");

    CHECK(fJCtor(jbuf) == jbuf, "CVssJetWriter ctor");
    CHECK(fJInit(jbuf, wid, L"Wave1165Jet", 1, 1, NULL, NULL, 0) == S_OK, "CVssJetWriter::Initialize(bootable=true)");
    CHECK(fBoot(jbuf) != 0, "CVssJetWriter::IsBootableSystemStateBackedUp == true");
    CHECK(fOnFreeze(jbuf) != 0 && fOnFreeze(NULL) == 0, "CVssJetWriter::OnFreezeBegin");
    fOnAbort(jbuf);

    fJDtor(jbuf);
    fDtor(wbuf);
    FreeLibrary(m);
}

/* ================================================================ 3. cldapi.dll */
static void test_cldapi(void)
{
    HMODULE m = LoadLibraryW(L"cldapi.dll");
    CHECK(m != NULL, "LoadLibraryW(cldapi.dll) err=%lu", GetLastError());
    if (!m) return;

    typedef BOOLEAN (WINAPI *pRef)(HANDLE);
    typedef void (WINAPI *pRel)(HANDLE);
    typedef HRESULT (WINAPI *pDisc)(LONGLONG);
    typedef void (WINAPI *pRelXfer)(HANDLE, LONGLONG *);
    typedef HRESULT (WINAPI *pProg)(LONGLONG, LONGLONG, LONGLONG, LONGLONG);
    typedef HRESULT (WINAPI *pProg2)(LONGLONG, LONGLONG, LONGLONG, LONGLONG, LONGLONG, DWORD);
    typedef HRESULT (WINAPI *pUpdStat)(LONGLONG, DWORD);
    typedef HRESULT (WINAPI *pAbort)(HANDLE, LONGLONG);
    typedef HRESULT (WINAPI *pClosePol)(HANDLE);
    typedef HRESULT (WINAPI *pSetPol)(HANDLE, const void *);
    typedef HRESULT (WINAPI *pHydAttr)(HANDLE, LONGLONG, LONGLONG, DWORD, const void *, void *);
    typedef HRESULT (WINAPI *pLockP)(HANDLE, DWORD);
    typedef HRESULT (WINAPI *pStoreP)(HANDLE, const void *, DWORD);
    typedef HRESULT (WINAPI *pToggle)(BOOL);

    pRef fRef = (pRef)must_proc(m, "cldapi", "CfReferenceProtectedHandle");
    pRel fRel = (pRel)must_proc(m, "cldapi", "CfReleaseProtectedHandle");
    pDisc fDisc = (pDisc)must_proc(m, "cldapi", "CfDisconnectSyncRoot");
    pRelXfer fRelXfer = (pRelXfer)must_proc(m, "cldapi", "CfReleaseTransferKey");
    pProg fProg = (pProg)must_proc(m, "cldapi", "CfReportProviderProgress");
    pProg2 fProg2 = (pProg2)must_proc(m, "cldapi", "CfReportProviderProgress2");
    pUpdStat fUpdStat = (pUpdStat)must_proc(m, "cldapi", "CfUpdateSyncProviderStatus");
    pAbort fAbort = (pAbort)must_proc(m, "cldapi", "CfAbortOperation");
    pClosePol fClosePol = (pClosePol)must_proc(m, "cldapi", "CfCloseAppPolicy");
    pSetPol fSetPol = (pSetPol)must_proc(m, "cldapi", "CfSetAppPolicy");
    pHydAttr fHydAttr = (pHydAttr)must_proc(m, "cldapi", "CfHydratePlaceholderWithAttributionPrivate");
    pLockP fLockP = (pLockP)must_proc(m, "cldapi", "CfLockProperties");
    pLockP fUnlockP = (pLockP)must_proc(m, "cldapi", "CfUnlockProperties");
    pStoreP fStoreP = (pStoreP)must_proc(m, "cldapi", "CfStoreProperties");
    pToggle fToggle = (pToggle)must_proc(m, "cldapi", "CfTestToggleSyncMsgThreadWaitEvent");

    WCHAR tmpdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(fpath, L"%swave1165_cld.tmp", tmpdir);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp for cldapi");

    CHECK(!fRef(INVALID_HANDLE_VALUE) && fRef(hf), "CfReferenceProtectedHandle");
    fRel(hf);
    LONGLONG xkey = 12345;
    fRelXfer(hf, &xkey);
    CHECK(xkey == 0, "CfReleaseTransferKey zeros key");

    CHECK(fDisc(0) == E_INVALIDARG, "CfDisconnectSyncRoot(0)");
    CHECK(fDisc(999) == (HRESULT)0x8007017Cu, "CfDisconnectSyncRoot(unknown) INVALID_REQUEST");
    CHECK(fProg(0, 1, 10, 5) == E_INVALIDARG && fProg(1, 1, 10, 20) == E_INVALIDARG, "CfReportProviderProgress invalid args");
    CHECK(fProg(999, 1, 10, 5) == (HRESULT)0x8007017Cu, "CfReportProviderProgress unknown conn");
    CHECK(fProg2(1, 1, 0, 10, 5, 1) == E_INVALIDARG && fProg2(999, 1, 2, 10, 5, 1) == (HRESULT)0x8007017Cu, "CfReportProviderProgress2");
    CHECK(fUpdStat(0, 1) == E_INVALIDARG && fUpdStat(999, 1) == (HRESULT)0x8007017Cu, "CfUpdateSyncProviderStatus");

    CHECK(fAbort(INVALID_HANDLE_VALUE, 1) == (HRESULT)0x80070006u, "CfAbortOperation bad handle");
    CHECK(fAbort(hf, 0) == E_INVALIDARG && fAbort(hf, 1) == (HRESULT)0x80070178u, "CfAbortOperation");
    CHECK(fClosePol(NULL) == (HRESULT)0x80070006u && fClosePol((HANDLE)(ULONG_PTR)0x1234) == (HRESULT)0x80070006u, "CfCloseAppPolicy no fake S_OK");
    DWORD dummy = 1;
    CHECK(fSetPol(NULL, &dummy) == (HRESULT)0x80070006u, "CfSetAppPolicy bad handle");
    CHECK(fHydAttr(INVALID_HANDLE_VALUE, 0, -1, 0, NULL, NULL) == (HRESULT)0x80070006u, "CfHydrateAttr bad handle");
    CHECK(fHydAttr(hf, -5, 10, 0, NULL, NULL) == E_INVALIDARG, "CfHydrateAttr neg offset");
    CHECK(fHydAttr(hf, 0, -1, 0, NULL, NULL) == (HRESULT)0x80070178u, "CfHydrateAttr local file");
    CHECK(fLockP(INVALID_HANDLE_VALUE, 0) == (HRESULT)0x80070006u && fLockP(hf, 0) == (HRESULT)0x80070178u, "CfLockProperties");
    CHECK(fUnlockP(INVALID_HANDLE_VALUE, 0) == (HRESULT)0x80070006u && fUnlockP(hf, 0) == (HRESULT)0x80070178u, "CfUnlockProperties");
    CHECK(fStoreP(hf, NULL, 1) == E_INVALIDARG && fStoreP(hf, &dummy, 1) == (HRESULT)0x80070178u, "CfStoreProperties");
    CHECK(fToggle(2) == E_INVALIDARG && fToggle(TRUE) == (HRESULT)0x80070032u, "CfTestToggleSyncMsgThreadWaitEvent");

    CloseHandle(hf);
    DeleteFileW(fpath);
    FreeLibrary(m);
}

/* ================================================================ 4. srclient.dll */
#pragma pack(push, 1)
typedef struct { DWORD dwEventType, dwRestorePtType; int64_t llSequenceNumber; WCHAR szDescription[256]; } RPW_T;
typedef struct { DWORD nStatus; int64_t llSequenceNumber; } SMS_T;
#pragma pack(pop)

static void test_srclient(void)
{
    HMODULE m = LoadLibraryW(L"srclient.dll");
    CHECK(m != NULL, "LoadLibraryW(srclient.dll) err=%lu", GetLastError());
    if (!m) return;

    typedef DWORD (WINAPI *pEn1)(const WCHAR *);
    typedef DWORD (WINAPI *pEn2)(const WCHAR *, BOOL);
    typedef DWORD (WINAPI *pVoidD)(void);
    typedef BOOL  (WINAPI *pSetRPW)(RPW_T *, SMS_T *);
    typedef DWORD (WINAPI *pRemRP)(DWORD);

    pEn1 fEn = (pEn1)must_proc(m, "srclient", "EnableSR");
    pEn2 fEnEx = (pEn2)must_proc(m, "srclient", "EnableSREx");
    pEn2 fEnInt = (pEn2)must_proc(m, "srclient", "EnableSRInternal");
    pEn1 fDis = (pEn1)must_proc(m, "srclient", "DisableSR");
    pEn2 fDisInt = (pEn2)must_proc(m, "srclient", "DisableSRInternal");
    pEn1 fSetup = (pEn1)must_proc(m, "srclient", "SetSRStateAfterSetup");
    pVoidD fNewId = (pVoidD)must_proc(m, "srclient", "SRNewSystemId");
    pVoidD fClean = (pVoidD)must_proc(m, "srclient", "SysprepCleanup");
    pVoidD fGen = (pVoidD)must_proc(m, "srclient", "SysprepGeneralize");
    pSetRPW fSetRPW = (pSetRPW)must_proc(m, "srclient", "SRSetRestorePointW");
    pRemRP fRemRP = (pRemRP)must_proc(m, "srclient", "SRRemoveRestorePoint");

    CHECK(fEn(L"not-a-drive") == ERROR_INVALID_DRIVE, "EnableSR(bad drive)");
    CHECK(fDis(L"Q:\\") == ERROR_INVALID_DRIVE, "DisableSR(nonexistent Q:)");
    CHECK(fSetup(L"bad") == ERROR_INVALID_DRIVE, "SetSRStateAfterSetup(bad)");

    CHECK(fDis(NULL) == ERROR_SUCCESS, "DisableSR(NULL)");
    RPW_T rpw; memset(&rpw, 0, sizeof(rpw)); rpw.dwEventType = 100;
    SMS_T st = { 0, 0 };
    CHECK(!fSetRPW(&rpw, &st) && st.nStatus == ERROR_SERVICE_DISABLED, "SRSetRestorePointW fails when disabled (%lu)", st.nStatus);

    CHECK(fEn(L"C:\\") == ERROR_SUCCESS && fEnEx(NULL, TRUE) == ERROR_SUCCESS && fEnInt(NULL, FALSE) == ERROR_SUCCESS, "EnableSR*");
    CHECK(fDisInt(L"C:\\", FALSE) == ERROR_SUCCESS && fSetup(NULL) == ERROR_SUCCESS, "DisableSRInternal + SetSRStateAfterSetup");
    CHECK(fSetRPW(&rpw, &st) && st.nStatus == ERROR_SUCCESS && st.llSequenceNumber > 0, "SRSetRestorePointW re-enabled");
    CHECK(fRemRP((DWORD)st.llSequenceNumber) == ERROR_SUCCESS, "SRRemoveRestorePoint");
    CHECK(fNewId() == ERROR_SUCCESS && fClean() == ERROR_SUCCESS && fGen() == ERROR_SUCCESS, "SRNewSystemId/Sysprep*");
    FreeLibrary(m);
}

/* ================================================================ 5. resutils.dll */
typedef struct { HANDLE hThread; BOOL Terminate; } CLUS_WORKER_T;
typedef struct {
    WCHAR *Name;
    WCHAR *KeyName;
    DWORD Format;
    ULONG_PTR DefaultPtr;
    DWORD Minimum;
    DWORD Maximum;
    DWORD Flags;
    DWORD Offset;
} RU_PROP_ITEM_T;

typedef struct {
    DWORD dwPort;
    WCHAR *pszHost;
} RU_PARAMS_T;

static volatile LONG g_worker_ran = 0;
typedef BOOL (WINAPI *pCWCheck)(CLUS_WORKER_T *);
static pCWCheck g_cw_check = NULL;

static DWORD WINAPI test_clus_worker_fn(CLUS_WORKER_T *w, void *ctx)
{
    LONG *flag = (LONG *)ctx;
    InterlockedExchange(flag, 1);
    while (!g_cw_check(w)) Sleep(5);
    InterlockedExchange(flag, 2);
    return 0;
}

static void test_resutils(void)
{
    HMODULE m = LoadLibraryW(L"resutils.dll");
    CHECK(m != NULL, "LoadLibraryW(resutils.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "ClusWorkerCheckTerminate", "ClusWorkerCreate", "ClusWorkerStart", "ClusWorkerTerminate",
        "ResUtilAddUnknownProperties", "ResUtilCreateDirectoryTree", "ResUtilDupParameterBlock",
        "ResUtilDupString", "ResUtilEnumPrivateProperties", "ResUtilEnumProperties",
        "ResUtilEnumResources", "ResUtilEnumResourcesEx", "ResUtilExpandEnvironmentStrings",
        "ResUtilFindBinaryProperty", "ResUtilFindDependentDiskResourceDriveLetter",
        "ResUtilFindDwordProperty", "ResUtilFindExpandSzProperty", "ResUtilFindExpandedSzProperty",
        "ResUtilFindLongProperty", "ResUtilFindMultiSzProperty", "ResUtilFindSzProperty",
        "ResUtilFreeEnvironment", "ResUtilFreeParameterBlock", "ResUtilGetAllProperties",
        "ResUtilGetBinaryProperty", "ResUtilGetBinaryValue", "ResUtilGetCoreClusterResources",
        "ResUtilGetDwordProperty", "ResUtilGetDwordValue", "ResUtilGetEnvironmentWithNetName",
        "ResUtilGetMultiSzProperty", "ResUtilGetPrivateProperties", "ResUtilGetProperties",
        "ResUtilGetPropertiesToParameterBlock", "ResUtilGetProperty", "ResUtilGetPropertyFormats",
        "ResUtilGetPropertySize", "ResUtilGetResourceDependency", "ResUtilGetResourceDependencyByClass",
        "ResUtilGetResourceDependencyByName", "ResUtilGetResourceDependentIPAddressProps",
        "ResUtilGetResourceName", "ResUtilGetResourceNameDependency", "ResUtilGetSzProperty",
        "ResUtilGetSzValue", "ResUtilIsPathValid", "ResUtilIsResourceClassEqual",
        "ResUtilPropertyListFromParameterBlock", "ResUtilResourceTypesEqual", "ResUtilResourcesEqual",
        "ResUtilSetBinaryValue", "ResUtilSetDwordValue", "ResUtilSetExpandSzValue",
        "ResUtilSetMultiSzValue", "ResUtilSetPrivatePropertyList", "ResUtilSetPropertyParameterBlock",
        "ResUtilSetPropertyParameterBlockEx", "ResUtilSetPropertyTable", "ResUtilSetPropertyTableEx",
        "ResUtilSetResourceServiceEnvironment", "ResUtilSetResourceServiceStartParameters",
        "ResUtilSetSzValue", "ResUtilSetUnknownProperties", "ResUtilStartResourceService",
        "ResUtilStopResourceService", "ResUtilStopService", "ResUtilTerminateServiceProcessFromResDll",
        "ResUtilVerifyPrivatePropertyList", "ResUtilVerifyPropertyTable",
        "ResUtilVerifyResourceService", "ResUtilVerifyService"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "resutils", all_exports[i]);

    /* 5A. ClusWorker real thread lifecycle */
    typedef DWORD (WINAPI *pCWCreate)(CLUS_WORKER_T *, DWORD (WINAPI *)(CLUS_WORKER_T *, void *), void *);
    typedef DWORD (WINAPI *pCWStart)(void *);
    typedef void  (WINAPI *pCWTerm)(CLUS_WORKER_T *);
    pCWCreate fCWCreate = (pCWCreate)must_proc(m, "resutils", "ClusWorkerCreate");
    pCWStart fCWStart = (pCWStart)must_proc(m, "resutils", "ClusWorkerStart");
    g_cw_check = (pCWCheck)must_proc(m, "resutils", "ClusWorkerCheckTerminate");
    pCWTerm fCWTerm = (pCWTerm)must_proc(m, "resutils", "ClusWorkerTerminate");

    CHECK(fCWCreate(NULL, test_clus_worker_fn, NULL) == ERROR_INVALID_PARAMETER, "ClusWorkerCreate(NULL)");
    void *fake_ctx[4] = { NULL, NULL, NULL, NULL };
    CHECK(fCWStart(fake_ctx) == ERROR_INVALID_PARAMETER, "ClusWorkerStart rejects untracked guest pointer");
    CLUS_WORKER_T cw = { NULL, FALSE };
    g_worker_ran = 0;
    CHECK(fCWCreate(&cw, test_clus_worker_fn, (void *)&g_worker_ran) == ERROR_SUCCESS && cw.hThread != NULL, "ClusWorkerCreate");
    for (int i = 0; i < 200 && g_worker_ran == 0; i++) Sleep(5);
    CHECK(g_worker_ran == 1, "ClusWorker thread started");
    fCWTerm(&cw);
    CHECK(g_worker_ran == 2 && cw.hThread == NULL, "ClusWorkerTerminate joined thread");

    /* 5B. String, env, path & directory helpers */
    typedef WCHAR *(WINAPI *pDup)(const WCHAR *);
    typedef WCHAR *(WINAPI *pExp)(const WCHAR *);
    typedef BOOL   (WINAPI *pValid)(const WCHAR *);
    typedef DWORD  (WINAPI *pMkTree)(const WCHAR *);
    pDup fDup = (pDup)must_proc(m, "resutils", "ResUtilDupString");
    pExp fExp = (pExp)must_proc(m, "resutils", "ResUtilExpandEnvironmentStrings");
    pValid fValid = (pValid)must_proc(m, "resutils", "ResUtilIsPathValid");
    pMkTree fMkTree = (pMkTree)must_proc(m, "resutils", "ResUtilCreateDirectoryTree");

    WCHAR *dup = fDup(L"TitaniaCluster");
    CHECK(dup != NULL && wcscmp(dup, L"TitaniaCluster") == 0, "ResUtilDupString");
    if (dup) LocalFree(dup);
    CHECK(fDup(NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "ResUtilDupString(NULL)");

    SetEnvironmentVariableW(L"WAVE1165_VAR", L"ExpandedOK");
    WCHAR *exp = fExp(L"pre_%WAVE1165_VAR%_post");
    CHECK(exp != NULL && wcscmp(exp, L"pre_ExpandedOK_post") == 0, "ResUtilExpandEnvironmentStrings");
    if (exp) LocalFree(exp);

    CHECK(fValid(L"C:\\Windows\\System32") && !fValid(L"C:\\bad|path") && !fValid(NULL), "ResUtilIsPathValid");

    WCHAR tmpdir[MAX_PATH], sub1[MAX_PATH], sub2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(sub1, L"%sw1165_ru", tmpdir);
    wsprintfW(sub2, L"%sw1165_ru\\nested\\leaf", tmpdir);
    CHECK(fMkTree(sub2) == ERROR_SUCCESS && GetFileAttributesW(sub2) != INVALID_FILE_ATTRIBUTES, "ResUtilCreateDirectoryTree");
    RemoveDirectoryW(sub2);
    wsprintfW(sub2, L"%sw1165_ru\\nested", tmpdir);
    RemoveDirectoryW(sub2);
    RemoveDirectoryW(sub1);

    /* 5C. Binary CLUSPROP_LIST serialize -> verify -> find -> dup/free param block */
    typedef DWORD (WINAPI *pPropFromPB)(const RU_PROP_ITEM_T *, void *, DWORD *, const BYTE *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pVerPriv)(const void *, DWORD);
    typedef DWORD (WINAPI *pVerTbl)(const RU_PROP_ITEM_T *, void *, BOOL, const void *, DWORD, BYTE *);
    typedef DWORD (WINAPI *pFindDw)(const void *, DWORD, const WCHAR *, DWORD *);
    typedef DWORD (WINAPI *pFindSz)(const void *, DWORD, const WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *pDupPB)(BYTE *, const BYTE *, const RU_PROP_ITEM_T *);
    typedef void  (WINAPI *pFreePB)(BYTE *, const BYTE *, const RU_PROP_ITEM_T *);
    typedef DWORD (WINAPI *pEnumProps)(const RU_PROP_ITEM_T *, WCHAR *, DWORD, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pGetFmts)(const RU_PROP_ITEM_T *, void *, DWORD, DWORD *, DWORD *);

    pPropFromPB fFromPB = (pPropFromPB)must_proc(m, "resutils", "ResUtilPropertyListFromParameterBlock");
    pVerPriv fVerPriv = (pVerPriv)must_proc(m, "resutils", "ResUtilVerifyPrivatePropertyList");
    pVerTbl fVerTbl = (pVerTbl)must_proc(m, "resutils", "ResUtilVerifyPropertyTable");
    pFindDw fFindDw = (pFindDw)must_proc(m, "resutils", "ResUtilFindDwordProperty");
    pFindSz fFindSz = (pFindSz)must_proc(m, "resutils", "ResUtilFindSzProperty");
    pDupPB fDupPB = (pDupPB)must_proc(m, "resutils", "ResUtilDupParameterBlock");
    pFreePB fFreePB = (pFreePB)must_proc(m, "resutils", "ResUtilFreeParameterBlock");
    pEnumProps fEnumProps = (pEnumProps)must_proc(m, "resutils", "ResUtilEnumProperties");
    pGetFmts fGetFmts = (pGetFmts)must_proc(m, "resutils", "ResUtilGetPropertyFormats");

    RU_PROP_ITEM_T tbl[3] = {
        { L"Port", NULL, 2 /* DWORD */, 80, 1, 65535, 0, (DWORD)offsetof(RU_PARAMS_T, dwPort) },
        { L"Host", NULL, 3 /* SZ */, 0, 0, 0, 0, (DWORD)offsetof(RU_PARAMS_T, pszHost) },
        { NULL, NULL, 0, 0, 0, 0, 0, 0 }
    };
    RU_PARAMS_T pin = { 8443, L"node01.local" };
    BYTE plist[512];
    DWORD plsz = 4, retb = 0, reqb = 0;
    CHECK(fFromPB(tbl, plist, &plsz, (const BYTE *)&pin, &retb, &reqb) == ERROR_MORE_DATA && reqb > 4,
          "ResUtilPropertyListFromParameterBlock size query (req=%lu)", reqb);
    plsz = sizeof(plist);
    CHECK(fFromPB(tbl, plist, &plsz, (const BYTE *)&pin, &retb, &reqb) == ERROR_SUCCESS && retb == reqb,
          "ResUtilPropertyListFromParameterBlock serialize");
    CHECK(fVerPriv(plist, retb) == ERROR_SUCCESS, "ResUtilVerifyPrivatePropertyList valid");
    CHECK(fVerPriv(plist, 2) == ERROR_INSUFFICIENT_BUFFER, "ResUtilVerifyPrivatePropertyList truncated");

    DWORD gotPort = 0;
    WCHAR *gotHost = NULL;
    CHECK(fFindDw(plist, retb, L"port", &gotPort) == ERROR_SUCCESS && gotPort == 8443, "ResUtilFindDwordProperty");
    CHECK(fFindDw(plist, retb, L"NoSuch", &gotPort) == ERROR_FILE_NOT_FOUND, "ResUtilFindDwordProperty missing");
    CHECK(fFindSz(plist, retb, L"Host", &gotHost) == ERROR_SUCCESS && gotHost && wcscmp(gotHost, L"node01.local") == 0,
          "ResUtilFindSzProperty");
    if (gotHost) LocalFree(gotHost);

    RU_PARAMS_T pout = { 0, NULL };
    CHECK(fVerTbl(tbl, NULL, FALSE, plist, retb, (BYTE *)&pout) == ERROR_SUCCESS &&
          pout.dwPort == 8443 && pout.pszHost && wcscmp(pout.pszHost, L"node01.local") == 0,
          "ResUtilVerifyPropertyTable");
    RU_PARAMS_T pdup = { 0, NULL };
    CHECK(fDupPB((BYTE *)&pdup, (const BYTE *)&pout, tbl) == ERROR_SUCCESS &&
          pdup.dwPort == 8443 && pdup.pszHost && pdup.pszHost != pout.pszHost && wcscmp(pdup.pszHost, L"node01.local") == 0,
          "ResUtilDupParameterBlock");
    fFreePB((BYTE *)&pdup, NULL, tbl);
    fFreePB((BYTE *)&pout, NULL, tbl);
    CHECK(pdup.pszHost == NULL && pout.pszHost == NULL, "ResUtilFreeParameterBlock");

    WCHAR enumBuf[128];
    CHECK(fEnumProps(tbl, enumBuf, sizeof(enumBuf), &retb, &reqb) == ERROR_SUCCESS && wcscmp(enumBuf, L"Port") == 0,
          "ResUtilEnumProperties");
    BYTE fmtBuf[256];
    CHECK(fGetFmts(tbl, fmtBuf, sizeof(fmtBuf), &retb, &reqb) == ERROR_SUCCESS && fVerPriv(fmtBuf, retb) == ERROR_SUCCESS,
          "ResUtilGetPropertyFormats");

    /* 5D. Registry-backed ResUtilSet/Get*Value round-trip */
    typedef DWORD (WINAPI *pSetDw)(HKEY, const WCHAR *, DWORD, DWORD *);
    typedef DWORD (WINAPI *pGetDw)(HKEY, const WCHAR *, DWORD *, DWORD);
    typedef DWORD (WINAPI *pSetSz)(HKEY, const WCHAR *, const WCHAR *, WCHAR **);
    typedef WCHAR *(WINAPI *pGetSz)(HKEY, const WCHAR *);
    pSetDw fSetDw = (pSetDw)must_proc(m, "resutils", "ResUtilSetDwordValue");
    pGetDw fGetDw = (pGetDw)must_proc(m, "resutils", "ResUtilGetDwordValue");
    pSetSz fSetSz = (pSetSz)must_proc(m, "resutils", "ResUtilSetSzValue");
    pGetSz fGetSz = (pGetSz)must_proc(m, "resutils", "ResUtilGetSzValue");

    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1165ResUtil", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD outv = 0;
        CHECK(fSetDw(hk, L"TestDw", 4242, &outv) == ERROR_SUCCESS && outv == 4242, "ResUtilSetDwordValue");
        outv = 0;
        CHECK(fGetDw(hk, L"TestDw", &outv, 99) == ERROR_SUCCESS && outv == 4242, "ResUtilGetDwordValue");
        CHECK(fGetDw(hk, L"MissingDw", &outv, 777) == ERROR_SUCCESS && outv == 777, "ResUtilGetDwordValue default");
        WCHAR *szOut = NULL;
        CHECK(fSetSz(hk, L"TestSz", L"HelloRU", &szOut) == ERROR_SUCCESS && szOut && wcscmp(szOut, L"HelloRU") == 0, "ResUtilSetSzValue");
        if (szOut) LocalFree(szOut);
        WCHAR *szGot = fGetSz(hk, L"TestSz");
        CHECK(szGot != NULL && wcscmp(szGot, L"HelloRU") == 0, "ResUtilGetSzValue");
        if (szGot) LocalFree(szGot);
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1165ResUtil");
    }
    CHECK(fSetDw(NULL, L"X", 1, NULL) == ERROR_INVALID_PARAMETER, "ResUtilSetDwordValue(NULL key)");

    /* 5E. Cluster resource / SCM invalid-handle checks */
    typedef DWORD (WINAPI *pResName)(HANDLE, WCHAR *, DWORD *);
    typedef DWORD (WINAPI *pVerSvc)(HANDLE);
    pResName fResName = (pResName)must_proc(m, "resutils", "ResUtilGetResourceName");
    pVerSvc fVerSvc = (pVerSvc)must_proc(m, "resutils", "ResUtilVerifyService");
    DWORD cch = 32; WCHAR rbuf[32];
    CHECK(fResName(NULL, rbuf, &cch) == ERROR_INVALID_PARAMETER, "ResUtilGetResourceName(NULL)");
    CHECK(fResName((HANDLE)(ULONG_PTR)0x1234, rbuf, &cch) == ERROR_INVALID_HANDLE, "ResUtilGetResourceName(bad)");
    CHECK(fVerSvc(NULL) == ERROR_INVALID_HANDLE, "ResUtilVerifyService(NULL)");

    /* Overflow & pre-validation regression checks on ResUtilGetBinaryProperty */
    typedef DWORD (WINAPI *pGetBinProp)(BYTE **, DWORD *, const void *, const BYTE *, DWORD, BYTE **, DWORD *);
    pGetBinProp fGetBinProp = (pGetBinProp)must_proc(m, "resutils", "ResUtilGetBinaryProperty");
    DWORD badProp[4] = { 0x00010001u /* BINARY */, 0xFFFFFFFEu, 0, 0 };
    BYTE *binOut = (BYTE *)(ULONG_PTR)0x1; DWORD binSz = 99;
    CHECK(fGetBinProp(&binOut, &binSz, badProp, NULL, 0, NULL, NULL) == ERROR_INVALID_DATA && binOut == (BYTE *)(ULONG_PTR)0x1,
          "ResUtilGetBinaryProperty rejects wrapping cbLength");
    DWORD smallProp[4] = { 0x00010001u, 4, 0x11223344u, 0 };
    BYTE *listPtr = (BYTE *)smallProp; DWORD listLeft = 4;
    CHECK(fGetBinProp(&binOut, &binSz, smallProp, NULL, 0, &listPtr, &listLeft) == ERROR_INVALID_DATA &&
          binOut == (BYTE *)(ULONG_PTR)0x1, "ResUtilGetBinaryProperty pre-validates listLeft without leaking");

    FreeLibrary(m);
}

/* ================================================================ 6. utildll.dll */
typedef struct { USHORT days, hours, minutes, seconds; } ELAPSED_T;

static void test_utildll(void)
{
    HMODULE m = LoadLibraryW(L"utildll.dll");
    CHECK(m != NULL, "LoadLibraryW(utildll.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "AsyncDeviceEnumerate", "CachedGetUserFromSid", "CalculateDiffTime",
        "CalculateElapsedTime", "CompareElapsedTime", "ConfigureModem",
        "CtxGetAnyDCName", "CurrentDateTimeString", "DateTimeString",
        "ElapsedTimeString", "EnumerateMultiUserServers", "FormDecoratedAsyncDeviceName",
        "GetAssociatedPortName", "GetSystemMessageA", "GetSystemMessageW",
        "GetUnknownString", "GetUserFromSid", "HaveAnonymousUsersChanged",
        "InitializeAnonymousUserCompareList", "InstallModem", "IsPartOfDomain",
        "NetBIOSDeviceEnumerate", "NetworkDeviceEnumerate", "ParseDecoratedAsyncDeviceName",
        "QueryCurrentWinStation", "RegGetNetworkDeviceName", "RegGetNetworkServiceName",
        "SetupAsyncCdConfig", "StandardErrorMessage", "StrAsyncConnectState",
        "StrConnectState", "StrProcessState", "StrSdClass",
        "StrSystemWaitReason", "TestUserForAdmin", "WinEnumerateDevices"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "utildll", all_exports[i]);

    typedef struct { WCHAR DeviceName[129]; WCHAR ModemName[129]; } ASYNC_DEV_T;
    typedef ULONG64 (WINAPI *pDiff)(ULONG64, ULONG64);
    typedef void  (WINAPI *pCalcEl)(const FILETIME *, ELAPSED_T *);
    typedef INT   (WINAPI *pCmpEl)(const ELAPSED_T *, const ELAPSED_T *, BOOL);
    typedef USHORT (WINAPI *pElStr)(const ELAPSED_T *, BOOL, WCHAR *, USHORT);
    typedef USHORT (WINAPI *pCurDT)(WCHAR *, USHORT);
    typedef const WCHAR *(WINAPI *pUnk)(void);
    typedef const WCHAR *(WINAPI *pStrCS)(ULONG, BOOL);
    typedef const WCHAR *(WINAPI *pStrPS)(ULONG);
    typedef BOOL  (WINAPI *pSysMsgW)(DWORD, WCHAR *, DWORD);
    typedef BOOL  (WINAPI *pSysMsgA)(DWORD, char *, DWORD);
    typedef BOOL  (WINAPI *pQryWS)(WCHAR *, WCHAR *, ULONG *, ULONG *);
    typedef BOOL  (WINAPI *pIsDom)(void);
    typedef DWORD (WINAPI *pDC)(const WCHAR *, const WCHAR *, WCHAR **);
    typedef BOOL  (WINAPI *pUserSid)(const void *, WCHAR *, ULONG *);
    typedef void  (WINAPI *pCachedSid)(const void *, WCHAR *, ULONG *);
    typedef BOOL  (WINAPI *pInitAnon)(void **);
    typedef BOOL  (WINAPI *pHaveAnon)(void *);
    typedef HRESULT (WINAPI *pFormDec)(WCHAR *, DWORD, const ASYNC_DEV_T *);
    typedef void  (WINAPI *pParseDec)(const WCHAR *, ASYNC_DEV_T *);
    typedef BOOL  (WINAPI *pPortName)(const WCHAR *, WCHAR *, ULONG);
    typedef DWORD (WINAPI *pEnumDev)(void **, DWORD *);

    pDiff fDiff = (pDiff)must_proc(m, "utildll", "CalculateDiffTime");
    pCalcEl fCalcEl = (pCalcEl)must_proc(m, "utildll", "CalculateElapsedTime");
    pCmpEl fCmpEl = (pCmpEl)must_proc(m, "utildll", "CompareElapsedTime");
    pElStr fElStr = (pElStr)must_proc(m, "utildll", "ElapsedTimeString");
    pCurDT fCurDT = (pCurDT)must_proc(m, "utildll", "CurrentDateTimeString");
    pUnk fUnk = (pUnk)must_proc(m, "utildll", "GetUnknownString");
    pStrCS fStrCS = (pStrCS)must_proc(m, "utildll", "StrConnectState");
    pStrPS fStrPS = (pStrPS)must_proc(m, "utildll", "StrProcessState");
    pSysMsgW fSysMsgW = (pSysMsgW)must_proc(m, "utildll", "GetSystemMessageW");
    pSysMsgA fSysMsgA = (pSysMsgA)must_proc(m, "utildll", "GetSystemMessageA");
    pQryWS fQryWS = (pQryWS)must_proc(m, "utildll", "QueryCurrentWinStation");
    pIsDom fIsDom = (pIsDom)must_proc(m, "utildll", "IsPartOfDomain");
    pDC fDC = (pDC)must_proc(m, "utildll", "CtxGetAnyDCName");
    pUserSid fUserSid = (pUserSid)must_proc(m, "utildll", "GetUserFromSid");
    pCachedSid fCachedSid = (pCachedSid)must_proc(m, "utildll", "CachedGetUserFromSid");
    pInitAnon fInitAnon = (pInitAnon)must_proc(m, "utildll", "InitializeAnonymousUserCompareList");
    pHaveAnon fHaveAnon = (pHaveAnon)must_proc(m, "utildll", "HaveAnonymousUsersChanged");
    pFormDec fFormDec = (pFormDec)must_proc(m, "utildll", "FormDecoratedAsyncDeviceName");
    pParseDec fParseDec = (pParseDec)must_proc(m, "utildll", "ParseDecoratedAsyncDeviceName");
    pPortName fPortName = (pPortName)must_proc(m, "utildll", "GetAssociatedPortName");
    pEnumDev fEnumAsync = (pEnumDev)must_proc(m, "utildll", "AsyncDeviceEnumerate");

    CHECK(fDiff(100ULL, 250ULL) == 0ULL &&
          fDiff(1000000000ULL, 2500000000ULL) == 150ULL &&
          fDiff(250ULL, 100ULL) == 0x1ad7f29abcaULL, "CalculateDiffTime");

    /* 1 day + 2h + 3m + 4s = 93784 seconds ago from now */
    FILETIME ftNow = {0};
    GetSystemTimeAsFileTime(&ftNow);
    uint64_t now64 = ((uint64_t)ftNow.dwHighDateTime << 32) | ftNow.dwLowDateTime;
    uint64_t start64 = now64 - 93784ULL * 10000000ULL;
    FILETIME ft1 = { (DWORD)start64, (DWORD)(start64 >> 32) };
    ELAPSED_T e1 = { 99, 99, 99, 99 }, e2 = { 1, 2, 3, 59 };
    fCalcEl(&ft1, &e1);
    CHECK(e1.days == 1 && e1.hours == 2 && e1.minutes == 3 && e1.seconds >= 3 && e1.seconds <= 6,
          "CalculateElapsedTime (%u+%u:%u:%u)", e1.days, e1.hours, e1.minutes, e1.seconds);
    e1.seconds = 4; /* pin deterministic formatting/comparison checks below */
    CHECK(fCmpEl(&e1, &e2, FALSE) == 0 && fCmpEl(&e1, &e2, TRUE) == -55, "CompareElapsedTime");

    WCHAR tbuf[64] = {0};
    CHECK(fElStr(&e1, TRUE, tbuf, 64) == 0 && wcscmp(tbuf, L"1+02:03:04") == 0, "ElapsedTimeString(full)");
    CHECK(fElStr(&e1, FALSE, tbuf, 64) == 0 && wcscmp(tbuf, L"1+02:03") == 0, "ElapsedTimeString(short)");
    CHECK(fCurDT(tbuf, 64) >= 19 && tbuf[4] == L'-' && tbuf[10] == L' ', "CurrentDateTimeString");
    CHECK(fCurDT(NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "CurrentDateTimeString(NULL)");

    CHECK(wcscmp(fUnk(), L"Unknown") == 0, "GetUnknownString");
    CHECK(wcscmp(fStrCS(0, FALSE), L"Active") == 0 && wcscmp(fStrCS(4, TRUE), L"Disc") == 0 &&
          wcscmp(fStrCS(99, FALSE), L"Unknown") == 0, "StrConnectState");
    CHECK(wcscmp(fStrPS(2), L"Running") == 0 && wcscmp(fStrPS(99), L"Unknown") == 0, "StrProcessState");

    WCHAR msgW[256] = {0}; char msgA[256] = {0};
    CHECK(fSysMsgW(ERROR_ACCESS_DENIED, msgW, 256) && msgW[0] != 0, "GetSystemMessageW");
    CHECK(fSysMsgA(ERROR_ACCESS_DENIED, msgA, 256) && msgA[0] != 0, "GetSystemMessageA");
    CHECK(!fSysMsgW(ERROR_ACCESS_DENIED, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "GetSystemMessageW(NULL)");

    WCHAR wsName[64] = {0}, uName[64] = {0};
    ULONG sid = 0, fl = 99;
    CHECK(fQryWS(wsName, uName, &sid, &fl) && wcscmp(wsName, L"Console") == 0 && sid == 1 && fl == 0,
          "QueryCurrentWinStation");
    CHECK(!fIsDom(), "IsPartOfDomain");
    WCHAR *dc = (WCHAR *)(ULONG_PTR)1;
    CHECK(fDC(NULL, NULL, &dc) == 1355 && dc == NULL, "CtxGetAnyDCName");

    /* SID lookup (S-1-5-18 = LocalSystem) */
    const BYTE sys_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    WCHAR sidUser[128] = {0}; ULONG sidCch = 128;
    CHECK(fUserSid(sys_sid, sidUser, &sidCch) && sidCch > 0 && sidUser[0] != 0, "GetUserFromSid(SYSTEM)");
    sidCch = 128;
    CHECK(!fUserSid(NULL, sidUser, &sidCch) && GetLastError() == ERROR_INVALID_SID, "GetUserFromSid(NULL)");
    WCHAR cachedUser[128] = {0}; ULONG ccch = 128;
    fCachedSid(sys_sid, cachedUser, &ccch);
    CHECK(ccch > 0 && wcscmp(cachedUser, sidUser) == 0, "CachedGetUserFromSid");

    void *anonList = NULL;
    CHECK(fInitAnon(&anonList) && anonList != NULL, "InitializeAnonymousUserCompareList");
    SetLastError(0);
    CHECK(!fHaveAnon(anonList) && GetLastError() == ERROR_SUCCESS, "HaveAnonymousUsersChanged(valid)");
    CHECK(!fHaveAnon((void *)(ULONG_PTR)0x9999) && GetLastError() == ERROR_INVALID_HANDLE, "HaveAnonymousUsersChanged(bad)");

    WCHAR dec[256] = {0}, port[64] = {0};
    ASYNC_DEV_T devIn = {{0}, {0}}, devOut = {{0}, {0}};
    wcscpy(devIn.DeviceName, L"COM3");
    wcscpy(devIn.ModemName, L"HayesModem");
    CHECK(fFormDec(dec, 256, &devIn) == S_OK && wcscmp(dec, L"COM3 - HayesModem") == 0, "FormDecoratedAsyncDeviceName");
    fParseDec(dec, &devOut);
    CHECK(wcscmp(devOut.DeviceName, L"COM3") == 0 && wcscmp(devOut.ModemName, L"HayesModem") == 0, "ParseDecoratedAsyncDeviceName");
    port[0] = 0;
    CHECK(fPortName(L"HayesModem (COM3)", port, 64) && wcscmp(port, L"COM3") == 0, "GetAssociatedPortName");
    CHECK(!fPortName(L"NoPortHere", port, 64) && GetLastError() == ERROR_FILE_NOT_FOUND, "GetAssociatedPortName(none)");
    /* Long (>128 WCHAR) port regression test: no stack buffer overflow */
    WCHAR longDec[240], longPort[240];
    longDec[0] = L'D'; longDec[1] = L' '; longDec[2] = L'(';
    for (int i = 0; i < 200; i++) longDec[3 + i] = L'P';
    longDec[203] = L')'; longDec[204] = 0;
    CHECK(fPortName(longDec, longPort, 240) && wcslen(longPort) == 200 && longPort[0] == L'P' && longPort[199] == L'P',
          "GetAssociatedPortName handles 200-char port safely");

    void *devs = (void *)(ULONG_PTR)1; DWORD cnt = 99;
    CHECK(fEnumAsync(&devs, &cnt) == ERROR_SUCCESS && devs == NULL && cnt == 0, "AsyncDeviceEnumerate");
    CHECK(fEnumAsync(NULL, &cnt) == ERROR_INVALID_PARAMETER, "AsyncDeviceEnumerate(NULL)");

    FreeLibrary(m);
}

int main(void)
{
    test_winsta();
    test_vssapi();
    test_cldapi();
    test_srclient();
    test_resutils();
    test_utildll();
    printf("wave_1165: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1165 OK\n");
    return g_fail ? 1 : 0;
}
