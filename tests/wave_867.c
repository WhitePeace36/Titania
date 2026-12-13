/*
 * Wave 867 regression test: Win11 26100 Matrix Error-Code & GLE Parity across
 * rsaenh, dwmapi, msacm32, httpapi, powrprof, mscms, wtsapi32, winhttp, ws2_32.
 */
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [wave_867:%d]: %s (gle=0x%lx)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SENTINEL 0x13572468u

static void *alloc_noaccess(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ---- 1. rsaenh.dll ---- */
static void test_rsaenh(void)
{
    HMODULE hm = LoadLibraryA("rsaenh.dll");
    CHECK(hm != NULL, "load rsaenh.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *fn_CPGenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_CPDuplicateKey)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_CPExportKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *fn_CPImportKey)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_CPGetKeyParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CPEncrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CPCreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_CPDuplicateHash)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *fn_CPHashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_CPSignHash)(ULONG_PTR, ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *);

    fn_CPGenKey pGenKey = (fn_CPGenKey)GetProcAddress(hm, "CPGenKey");
    fn_CPDuplicateKey pDupKey = (fn_CPDuplicateKey)GetProcAddress(hm, "CPDuplicateKey");
    fn_CPExportKey pExpKey = (fn_CPExportKey)GetProcAddress(hm, "CPExportKey");
    fn_CPImportKey pImpKey = (fn_CPImportKey)GetProcAddress(hm, "CPImportKey");
    fn_CPGetKeyParam pGetKP = (fn_CPGetKeyParam)GetProcAddress(hm, "CPGetKeyParam");
    fn_CPEncrypt pEnc = (fn_CPEncrypt)GetProcAddress(hm, "CPEncrypt");
    fn_CPCreateHash pCreateH = (fn_CPCreateHash)GetProcAddress(hm, "CPCreateHash");
    fn_CPDuplicateHash pDupH = (fn_CPDuplicateHash)GetProcAddress(hm, "CPDuplicateHash");
    fn_CPHashData pHashData = (fn_CPHashData)GetProcAddress(hm, "CPHashData");
    fn_CPSignHash pSignH = (fn_CPSignHash)GetProcAddress(hm, "CPSignHash");

    CHECK(pGenKey && pDupKey && pExpKey && pImpKey && pGetKP && pEnc && pCreateH && pDupH && pHashData && pSignH,
          "resolve rsaenh exports");
    if (!pGenKey || !pDupKey || !pExpKey || !pImpKey || !pGetKP || !pEnc || !pCreateH || !pDupH || !pHashData || !pSignH)
        return;

    ULONG_PTR out = 0;
    DWORD len = 0;
    BYTE buf[16] = { 0 };

    /* Flag & parameter precedence before NTE_BAD_UID */
    SetLastError(SENTINEL);
    CHECK(!pGenKey(0, 0, 0x00001000u, &out) && GetLastError() == 0x80090009u, "CPGenKey bad flags -> NTE_BAD_FLAGS");
    SetLastError(SENTINEL);
    CHECK(!pDupKey(0, 0, NULL, 1, &out) && GetLastError() == ERROR_INVALID_PARAMETER, "CPDuplicateKey flags!=0 -> 87");
    SetLastError(SENTINEL);
    CHECK(!pExpKey(0, 0, 0, 0, 0x100u, buf, &len) && GetLastError() == 0x80090009u, "CPExportKey bad flags -> NTE_BAD_FLAGS");
    SetLastError(SENTINEL);
    CHECK(!pExpKey(0, 0, 0, 0, 0, buf, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CPExportKey NULL len -> 87");
    SetLastError(SENTINEL);
    CHECK(!pImpKey(0, buf, 4, 0, 0, &out) && GetLastError() == ERROR_INVALID_PARAMETER, "CPImportKey short len -> 87");
    SetLastError(SENTINEL);
    CHECK(!pGetKP(0, 0, 0, buf, &len, 1) && GetLastError() == 0x80090009u, "CPGetKeyParam bad flags -> NTE_BAD_FLAGS");
    SetLastError(SENTINEL);
    CHECK(!pEnc(0, 0, 0, TRUE, 1, buf, &len, sizeof(buf)) && GetLastError() == 0x80090009u, "CPEncrypt bad flags -> NTE_BAD_FLAGS");
    SetLastError(SENTINEL);
    CHECK(!pCreateH(0, 0, 0, 1, &out) && GetLastError() == 0x80090009u, "CPCreateHash bad flags -> NTE_BAD_FLAGS");
    SetLastError(SENTINEL);
    CHECK(!pDupH(0, 0, NULL, 1, &out) && GetLastError() == ERROR_INVALID_PARAMETER, "CPDuplicateHash flags!=0 -> 87");
    SetLastError(SENTINEL);
    CHECK(!pHashData(0, 0, buf, 4, 2) && GetLastError() == 0x80090009u, "CPHashData bad flags -> NTE_BAD_FLAGS");
    SetLastError(SENTINEL);
    CHECK(!pSignH(0, 0, 0, NULL, 2, buf, &len) && GetLastError() == 0x80090009u, "CPSignHash bad flags -> NTE_BAD_FLAGS");
}

/* ---- 2. dwmapi.dll ---- */
static void test_dwmapi(void *noaccess)
{
    HMODULE hm = LoadLibraryA("dwmapi.dll");
    CHECK(hm != NULL, "load dwmapi.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *fn_DwmEnableComposition)(UINT);
    typedef HRESULT (WINAPI *fn_DwmAttachMilContent)(HWND);
    typedef HRESULT (WINAPI *fn_DwmGetWindowAttribute)(HWND, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *fn_DwmSetWindowAttribute)(HWND, DWORD, const void *, DWORD);
    typedef HRESULT (WINAPI *fn_DwmExtendFrameIntoClientArea)(HWND, const void *);
    typedef HRESULT (WINAPI *fn_DwmRegisterThumbnail)(HWND, HWND, void *);

    fn_DwmEnableComposition pEnComp = (fn_DwmEnableComposition)GetProcAddress(hm, "DwmEnableComposition");
    fn_DwmAttachMilContent pAttach = (fn_DwmAttachMilContent)GetProcAddress(hm, "DwmAttachMilContent");
    fn_DwmGetWindowAttribute pGetAttr = (fn_DwmGetWindowAttribute)GetProcAddress(hm, "DwmGetWindowAttribute");
    fn_DwmSetWindowAttribute pSetAttr = (fn_DwmSetWindowAttribute)GetProcAddress(hm, "DwmSetWindowAttribute");
    fn_DwmExtendFrameIntoClientArea pExtend = (fn_DwmExtendFrameIntoClientArea)GetProcAddress(hm, "DwmExtendFrameIntoClientArea");
    fn_DwmRegisterThumbnail pRegThumb = (fn_DwmRegisterThumbnail)GetProcAddress(hm, "DwmRegisterThumbnail");

    CHECK(pEnComp && pAttach && pGetAttr && pSetAttr && pExtend && pRegThumb, "resolve dwmapi exports");
    if (!pEnComp || !pAttach || !pGetAttr || !pSetAttr || !pExtend || !pRegThumb) return;

    CHECK(pEnComp(0) == S_OK, "DwmEnableComposition(0) == S_OK");
    CHECK(pAttach(NULL) == (HRESULT)0x80263001u, "DwmAttachMilContent(NULL) -> DWM_E_COMPOSITIONDISABLED");

    DWORD val = 0;
    CHECK(pGetAttr((HWND)(ULONG_PTR)0xdead, 0, &val, 4) == E_INVALIDARG, "DwmGetWindowAttribute attr=0 -> E_INVALIDARG");
    CHECK(pGetAttr(NULL, 1, noaccess, 4) == E_HANDLE, "DwmGetWindowAttribute NULL hwnd before unmapped -> E_HANDLE");
    CHECK(pSetAttr((HWND)(ULONG_PTR)0xdead, 2, &val, 0x7f55aa55u) == E_INVALIDARG,
          "DwmSetWindowAttribute bad size -> E_INVALIDARG");

    int margins[4] = { 1, 1, 1, 1 };
    SetLastError(SENTINEL);
    CHECK(pExtend((HWND)(ULONG_PTR)0xdead, margins) == E_INVALIDARG && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "DwmExtendFrameIntoClientArea invalid hwnd -> E_INVALIDARG + GLE 1400");

    ULONG_PTR thumb = 0;
    SetLastError(SENTINEL);
    CHECK(pRegThumb((HWND)(ULONG_PTR)0xdead, (HWND)(ULONG_PTR)0xbeef, &thumb) == E_INVALIDARG &&
          GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "DwmRegisterThumbnail invalid hwnd -> E_INVALIDARG + GLE 1400");
}

/* ---- 3. msacm32.dll ---- */
static void test_msacm32(void *noaccess)
{
    HMODULE hm = LoadLibraryA("msacm32.dll");
    CHECK(hm != NULL, "load msacm32.dll");
    if (!hm) return;

    typedef DWORD (WINAPI *fn_acmGetVersion)(void);
    typedef UINT (WINAPI *fn_acmDriverClose)(HANDLE, DWORD);
    typedef LRESULT (WINAPI *fn_acmDriverMessage)(HANDLE, UINT, LPARAM, LPARAM);
    typedef UINT (WINAPI *fn_acmDriverDetailsW)(HANDLE, void *, DWORD);
    typedef UINT (WINAPI *fn_acmMetrics)(HANDLE, UINT, void *);
    typedef UINT (WINAPI *fn_acmStreamSize)(HANDLE, DWORD, DWORD *, DWORD);

    fn_acmGetVersion pVer = (fn_acmGetVersion)GetProcAddress(hm, "acmGetVersion");
    fn_acmDriverClose pClose = (fn_acmDriverClose)GetProcAddress(hm, "acmDriverClose");
    fn_acmDriverMessage pMsg = (fn_acmDriverMessage)GetProcAddress(hm, "acmDriverMessage");
    fn_acmDriverDetailsW pDetW = (fn_acmDriverDetailsW)GetProcAddress(hm, "acmDriverDetailsW");
    fn_acmMetrics pMetrics = (fn_acmMetrics)GetProcAddress(hm, "acmMetrics");
    fn_acmStreamSize pSize = (fn_acmStreamSize)GetProcAddress(hm, "acmStreamSize");

    CHECK(pVer && pClose && pMsg && pDetW && pMetrics && pSize, "resolve msacm32 exports");
    if (!pVer || !pClose || !pMsg || !pDetW || !pMetrics || !pSize) return;

    CHECK(pVer() == 0x05000000u, "acmGetVersion == 0x05000000");
    CHECK(pClose(NULL, 0x1234u) == 5 /* MMSYSERR_INVALHANDLE */, "acmDriverClose handle before flags");
    CHECK(pMsg(NULL, 0, 0, 0) == 11 /* MMSYSERR_INVALPARAM */, "acmDriverMessage msg=0 before handle");
    CHECK(pMetrics(NULL, 0x9999u, NULL) == 8 /* MMSYSERR_NOTSUPPORTED */, "acmMetrics bad metric -> NOTSUPPORTED");
    CHECK(pSize(NULL, 0, NULL, 0) == 11 /* MMSYSERR_INVALPARAM */, "acmStreamSize NULL out before handle");
    if (noaccess)
        CHECK(pDetW(NULL, noaccess, 0) == 5 /* MMSYSERR_INVALHANDLE */, "acmDriverDetailsW noaccess safe -> INVALHANDLE");
}

/* ---- 4. httpapi.dll ---- */
static void test_httpapi(void)
{
    HMODULE hm = LoadLibraryA("httpapi.dll");
    CHECK(hm != NULL, "load httpapi.dll");
    if (!hm) return;

    typedef ULONG (WINAPI *fn_HttpInitialize)(DWORD, ULONG, void *);
    typedef ULONG (WINAPI *fn_HttpTerminate)(ULONG, void *);
    typedef ULONG (WINAPI *fn_HttpCreateHttpHandle)(HANDLE *, ULONG);
    typedef ULONG (WINAPI *fn_HttpCreateRequestQueue)(DWORD, LPCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *fn_HttpCloseRequestQueue)(HANDLE);
    typedef ULONG (WINAPI *fn_HttpCloseServerSession)(ULONGLONG);

    fn_HttpInitialize pInit = (fn_HttpInitialize)GetProcAddress(hm, "HttpInitialize");
    fn_HttpTerminate pTerm = (fn_HttpTerminate)GetProcAddress(hm, "HttpTerminate");
    fn_HttpCreateHttpHandle pCreateH = (fn_HttpCreateHttpHandle)GetProcAddress(hm, "HttpCreateHttpHandle");
    fn_HttpCreateRequestQueue pCreateRQ = (fn_HttpCreateRequestQueue)GetProcAddress(hm, "HttpCreateRequestQueue");
    fn_HttpCloseRequestQueue pCloseRQ = (fn_HttpCloseRequestQueue)GetProcAddress(hm, "HttpCloseRequestQueue");
    fn_HttpCloseServerSession pCloseSS = (fn_HttpCloseServerSession)GetProcAddress(hm, "HttpCloseServerSession");

    CHECK(pInit && pTerm && pCreateH && pCreateRQ && pCloseRQ && pCloseSS, "resolve httpapi exports");
    if (!pInit || !pTerm || !pCreateH || !pCreateRQ || !pCloseRQ || !pCloseSS) return;

    /* Pre-init checks */
    CHECK(pTerm(0, NULL) == ERROR_DLL_INIT_FAILED, "HttpTerminate(0,NULL) uninit -> 1114");
    CHECK(pCreateH(NULL, 0) == ERROR_DLL_INIT_FAILED, "HttpCreateHttpHandle uninit -> 1114");
    HANDLE rq = NULL;
    CHECK(pCreateRQ(0x00000002u, NULL, NULL, 0, &rq) == ERROR_DLL_INIT_FAILED,
          "HttpCreateRequestQueue uninit -> 1114");
    SetLastError(SENTINEL);
    CHECK(pCloseSS(0) == ERROR_INVALID_HANDLE && GetLastError() == 0,
          "HttpCloseServerSession uninit -> ERROR_INVALID_HANDLE + GLE=0");
    SetLastError(SENTINEL);
    CHECK(pCloseRQ(NULL) == ERROR_INVALID_HANDLE && GetLastError() == ERROR_INVALID_HANDLE,
          "HttpCloseRequestQueue(NULL) -> ERROR_INVALID_HANDLE + GLE=6");

    /* Version checked before flags */
    CHECK(pInit(0x00000000u, 0x1234u, NULL) == ERROR_INVALID_DLL,
          "HttpInitialize bad version before flags -> ERROR_INVALID_DLL");

    /* Init + terminate round-trip */
    CHECK(pInit(0x00000002u, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpInitialize v2 succeeds");
    CHECK(pTerm(1, NULL) == NO_ERROR, "HttpTerminate succeeds");
}

/* ---- 5. powrprof.dll ---- */
static void test_powrprof(void *noaccess)
{
    HMODULE hm = LoadLibraryA("powrprof.dll");
    CHECK(hm != NULL, "load powrprof.dll");
    if (!hm) return;

    typedef BOOLEAN (WINAPI *fn_GetPwrCapabilities)(void *);
    typedef BOOLEAN (WINAPI *fn_IsPwrSuspendAllowed)(void);
    typedef BOOLEAN (WINAPI *fn_IsAdminOverrideActive)(void *);
    typedef DWORD (WINAPI *fn_PowerGetActiveScheme)(HKEY, GUID **);
    typedef DWORD (WINAPI *fn_PowerReadACValueIndex)(HKEY, const GUID *, const GUID *, const GUID *, DWORD *);
    typedef DWORD (WINAPI *fn_PowerSettingUnregisterNotification)(HANDLE);
    typedef DWORD (WINAPI *fn_PowerSettingRegisterNotification)(const GUID *, DWORD, HANDLE, HANDLE *);

    fn_GetPwrCapabilities pCaps = (fn_GetPwrCapabilities)GetProcAddress(hm, "GetPwrCapabilities");
    fn_IsPwrSuspendAllowed pSusp = (fn_IsPwrSuspendAllowed)GetProcAddress(hm, "IsPwrSuspendAllowed");
    fn_IsAdminOverrideActive pAdmin = (fn_IsAdminOverrideActive)GetProcAddress(hm, "IsAdminOverrideActive");
    fn_PowerGetActiveScheme pGetAct = (fn_PowerGetActiveScheme)GetProcAddress(hm, "PowerGetActiveScheme");
    fn_PowerReadACValueIndex pReadAC = (fn_PowerReadACValueIndex)GetProcAddress(hm, "PowerReadACValueIndex");
    fn_PowerSettingUnregisterNotification pUnreg = (fn_PowerSettingUnregisterNotification)GetProcAddress(hm, "PowerSettingUnregisterNotification");
    fn_PowerSettingRegisterNotification pReg = (fn_PowerSettingRegisterNotification)GetProcAddress(hm, "PowerSettingRegisterNotification");

    CHECK(pCaps && pSusp && pAdmin && pGetAct && pReadAC && pUnreg && pReg, "resolve powrprof exports");
    if (!pCaps || !pSusp || !pAdmin || !pGetAct || !pReadAC || !pUnreg || !pReg) return;

    BYTE caps[128] = { 0 };
    SetLastError(SENTINEL);
    CHECK(pCaps(caps) && GetLastError() == 0, "GetPwrCapabilities sets GLE=0");
    if (noaccess) {
        SetLastError(SENTINEL);
        CHECK(!pCaps(noaccess) && GetLastError() == ERROR_NOACCESS, "GetPwrCapabilities noaccess -> ERROR_NOACCESS");
    }

    SetLastError(SENTINEL);
    CHECK(pSusp() && GetLastError() == 0, "IsPwrSuspendAllowed sets GLE=0");

    SetLastError(SENTINEL);
    (void)pAdmin(NULL);
    CHECK(GetLastError() == SENTINEL, "IsAdminOverrideActive preserves GLE");

    GUID *act = NULL;
    CHECK(pGetAct((HKEY)(ULONG_PTR)1, &act) == ERROR_SUCCESS && act != NULL, "PowerGetActiveScheme ignores root");
    if (act) LocalFree(act);

    GUID fake_guid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    DWORD ac_val = 0;
    CHECK(pReadAC(NULL, NULL, &fake_guid, &fake_guid, &ac_val) == ERROR_FILE_NOT_FOUND,
          "PowerReadACValueIndex unknown guid -> ERROR_FILE_NOT_FOUND");

    CHECK(pUnreg((HANDLE)(ULONG_PTR)0x1234) == ERROR_INVALID_PARAMETER,
          "PowerSettingUnregisterNotification bad handle -> ERROR_INVALID_PARAMETER");

    HANDLE reg_out = NULL;
    CHECK(pReg(&fake_guid, 1 /* DEVICE_NOTIFY_SERVICE_HANDLE */, (HANDLE)(ULONG_PTR)1, &reg_out) == 0x43bu,
          "PowerSettingRegisterNotification flags=1 -> ERROR_SERVICE_NOT_IN_EXE");
}

/* ---- 6. mscms.dll ---- */
static void test_mscms(void *noaccess)
{
    HMODULE hm = LoadLibraryA("mscms.dll");
    CHECK(hm != NULL, "load mscms.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *fn_SelectCMM)(DWORD);
    typedef BOOL (WINAPI *fn_UnregisterCMMW)(LPCWSTR, DWORD);
    typedef BOOL (WINAPI *fn_WcsGetCalibrationManagementState)(BOOL *);
    typedef BOOL (WINAPI *fn_TranslateColors)(HANDLE, void *, DWORD, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *fn_GetColorDirectoryW)(LPCWSTR, LPWSTR, DWORD *);
    typedef HANDLE (WINAPI *fn_OpenColorProfileW)(void *, DWORD, DWORD, DWORD);

    fn_SelectCMM pSelCMM = (fn_SelectCMM)GetProcAddress(hm, "SelectCMM");
    fn_UnregisterCMMW pUnregCMM = (fn_UnregisterCMMW)GetProcAddress(hm, "UnregisterCMMW");
    fn_WcsGetCalibrationManagementState pCalib = (fn_WcsGetCalibrationManagementState)GetProcAddress(hm, "WcsGetCalibrationManagementState");
    fn_TranslateColors pTrans = (fn_TranslateColors)GetProcAddress(hm, "TranslateColors");
    fn_GetColorDirectoryW pGetDir = (fn_GetColorDirectoryW)GetProcAddress(hm, "GetColorDirectoryW");
    fn_OpenColorProfileW pOpen = (fn_OpenColorProfileW)GetProcAddress(hm, "OpenColorProfileW");

    CHECK(pSelCMM && pUnregCMM && pCalib && pTrans && pGetDir && pOpen, "resolve mscms exports");
    if (!pSelCMM || !pUnregCMM || !pCalib || !pTrans || !pGetDir || !pOpen) return;

    SetLastError(SENTINEL);
    CHECK(!pSelCMM(0x12345678u) && GetLastError() == 2010u /* ERROR_INVALID_CMM */,
          "SelectCMM unknown -> ERROR_INVALID_CMM (2010)");

    SetLastError(SENTINEL);
    CHECK(!pUnregCMM(NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "UnregisterCMMW cmm=0 -> ERROR_FILE_NOT_FOUND");

    BOOL state = TRUE;
    SetLastError(SENTINEL);
    CHECK(pCalib(&state) && GetLastError() == 0, "WcsGetCalibrationManagementState sets GLE=0");

    SetLastError(SENTINEL);
    CHECK(!pTrans(NULL, NULL, 0, 0, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TranslateColors NULL params before handle -> ERROR_INVALID_PARAMETER");

    WCHAR dir[MAX_PATH];
    DWORD dsz = sizeof(dir);
    SetLastError(SENTINEL);
    CHECK(!pGetDir(L"\\\\nonexistent", dir, &dsz) &&
          (GetLastError() == ERROR_INVALID_NAME || GetLastError() == ERROR_NOT_SUPPORTED),
          "GetColorDirectoryW remote machine fails cleanly");

    if (noaccess) {
        SetLastError(SENTINEL);
        CHECK(pOpen(noaccess, 1, 1, 3) == NULL && GetLastError() != SENTINEL,
              "OpenColorProfileW noaccess safe");
    }
}

/* ---- 7. wtsapi32.dll ---- */
static void test_wtsapi32(void *noaccess)
{
    HMODULE hm = LoadLibraryA("wtsapi32.dll");
    CHECK(hm != NULL, "load wtsapi32.dll");
    if (!hm) return;

    typedef HANDLE (WINAPI *fn_WTSOpenServerW)(LPWSTR);
    typedef void (WINAPI *fn_WTSCloseServer)(HANDLE);
    typedef BOOL (WINAPI *fn_WTSEnableChildSessions)(BOOL);
    typedef BOOL (WINAPI *fn_WTSUnRegisterSessionNotification)(HWND);
    typedef BOOL (WINAPI *fn_WTSEnumerateSessionsW)(HANDLE, DWORD, DWORD, void **, DWORD *);
    typedef BOOL (WINAPI *fn_WTSVirtualChannelClose)(HANDLE);
    typedef BOOL (WINAPI *fn_WTSQueryUserToken)(ULONG, HANDLE *);
    typedef BOOL (WINAPI *fn_WTSEnumerateProcessesExW)(HANDLE, DWORD *, DWORD, LPWSTR *, DWORD *);
    typedef BOOL (WINAPI *fn_WTSEnumerateServersW)(LPWSTR, DWORD, DWORD, void **, DWORD *);

    fn_WTSOpenServerW pOpen = (fn_WTSOpenServerW)GetProcAddress(hm, "WTSOpenServerW");
    fn_WTSCloseServer pClose = (fn_WTSCloseServer)GetProcAddress(hm, "WTSCloseServer");
    fn_WTSEnableChildSessions pChild = (fn_WTSEnableChildSessions)GetProcAddress(hm, "WTSEnableChildSessions");
    fn_WTSUnRegisterSessionNotification pUnreg = (fn_WTSUnRegisterSessionNotification)GetProcAddress(hm, "WTSUnRegisterSessionNotification");
    fn_WTSEnumerateSessionsW pEnumS = (fn_WTSEnumerateSessionsW)GetProcAddress(hm, "WTSEnumerateSessionsW");
    fn_WTSVirtualChannelClose pVCClose = (fn_WTSVirtualChannelClose)GetProcAddress(hm, "WTSVirtualChannelClose");
    fn_WTSQueryUserToken pQTok = (fn_WTSQueryUserToken)GetProcAddress(hm, "WTSQueryUserToken");
    fn_WTSEnumerateProcessesExW pEnumP = (fn_WTSEnumerateProcessesExW)GetProcAddress(hm, "WTSEnumerateProcessesExW");
    fn_WTSEnumerateServersW pEnumSrv = (fn_WTSEnumerateServersW)GetProcAddress(hm, "WTSEnumerateServersW");

    CHECK(pOpen && pClose && pChild && pUnreg && pEnumS && pVCClose && pQTok && pEnumP && pEnumSrv,
          "resolve wtsapi32 exports");
    if (!pOpen || !pClose || !pChild || !pUnreg || !pEnumS || !pVCClose || !pQTok || !pEnumP || !pEnumSrv) return;

    SetLastError(SENTINEL);
    HANDLE hSrv = pOpen(NULL);
    CHECK(hSrv != NULL && GetLastError() == 0, "WTSOpenServerW(NULL) sets GLE=0");
    if (hSrv) pClose(hSrv);

    SetLastError(SENTINEL);
    CHECK(pChild(FALSE) && GetLastError() == 0, "WTSEnableChildSessions sets GLE=0");

    SetLastError(SENTINEL);
    CHECK(!pUnreg(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WTSUnRegisterSessionNotification(NULL) -> 87");

    void *pInfo = NULL;
    DWORD cnt = 0;
    SetLastError(SENTINEL);
    CHECK(!pEnumS((HANDLE)(ULONG_PTR)0xdead, 1, 1, &pInfo, &cnt) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WTSEnumerateSessionsW reserved!=0 before handle -> 87");

    SetLastError(SENTINEL);
    CHECK(!pVCClose(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WTSVirtualChannelClose(NULL) -> 87");

    if (noaccess) {
        SetLastError(SENTINEL);
        CHECK(!pQTok(0, (HANDLE *)noaccess), "WTSQueryUserToken noaccess does not crash");
    }

    DWORD level = 99;
    LPWSTR pProc = NULL;
    SetLastError(SENTINEL);
    CHECK(!pEnumP(NULL, &level, 0, &pProc, &cnt) && GetLastError() == ERROR_UNKNOWN_REVISION,
          "WTSEnumerateProcessesExW level=99 -> ERROR_UNKNOWN_REVISION (1305)");

    SetLastError(SENTINEL);
    CHECK(!pEnumSrv(NULL, 0, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "WTSEnumerateServersW zero_all -> ERROR_INVALID_USER_BUFFER (1784)");
}

/* ---- 8. winhttp.dll ---- */
static void test_winhttp(void *noaccess)
{
    HMODULE hm = LoadLibraryA("winhttp.dll");
    CHECK(hm != NULL, "load winhttp.dll");
    if (!hm) return;

    typedef DWORD (WINAPI *fn_WinHttpCreateProxyResolver)(HANDLE, HANDLE *);
    typedef DWORD (WINAPI *fn_WinHttpGetProxySettingsVersion)(HANDLE, DWORD *);
    typedef HANDLE (WINAPI *fn_WinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *fn_WinHttpCloseHandle)(HANDLE);
    typedef HANDLE (WINAPI *fn_WinHttpConnect)(HANDLE, LPCWSTR, WORD, DWORD);
    typedef BOOL (WINAPI *fn_WinHttpReceiveResponse)(HANDLE, void *);
    typedef void *(WINAPI *fn_WinHttpSetStatusCallback)(HANDLE, void *, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *fn_WinHttpTimeFromSystemTime)(const SYSTEMTIME *, LPWSTR);
    typedef BOOL (WINAPI *fn_WinHttpGetDefaultProxyConfiguration)(void *);
    typedef DWORD (WINAPI *fn_WinHttpWebSocketReceive)(HANDLE, void *, DWORD, DWORD *, DWORD *);

    fn_WinHttpCreateProxyResolver pCreatePR = (fn_WinHttpCreateProxyResolver)GetProcAddress(hm, "WinHttpCreateProxyResolver");
    fn_WinHttpGetProxySettingsVersion pGetPSV = (fn_WinHttpGetProxySettingsVersion)GetProcAddress(hm, "WinHttpGetProxySettingsVersion");
    fn_WinHttpOpen pOpen = (fn_WinHttpOpen)GetProcAddress(hm, "WinHttpOpen");
    fn_WinHttpCloseHandle pClose = (fn_WinHttpCloseHandle)GetProcAddress(hm, "WinHttpCloseHandle");
    fn_WinHttpConnect pConn = (fn_WinHttpConnect)GetProcAddress(hm, "WinHttpConnect");
    fn_WinHttpReceiveResponse pRecv = (fn_WinHttpReceiveResponse)GetProcAddress(hm, "WinHttpReceiveResponse");
    fn_WinHttpSetStatusCallback pSetCB = (fn_WinHttpSetStatusCallback)GetProcAddress(hm, "WinHttpSetStatusCallback");
    fn_WinHttpTimeFromSystemTime pTime = (fn_WinHttpTimeFromSystemTime)GetProcAddress(hm, "WinHttpTimeFromSystemTime");
    fn_WinHttpGetDefaultProxyConfiguration pDefProxy = (fn_WinHttpGetDefaultProxyConfiguration)GetProcAddress(hm, "WinHttpGetDefaultProxyConfiguration");
    fn_WinHttpWebSocketReceive pWSRecv = (fn_WinHttpWebSocketReceive)GetProcAddress(hm, "WinHttpWebSocketReceive");

    CHECK(pCreatePR && pGetPSV && pOpen && pClose && pConn && pRecv && pSetCB && pTime && pDefProxy && pWSRecv,
          "resolve winhttp exports");
    if (!pCreatePR || !pGetPSV || !pOpen || !pClose || !pConn || !pRecv || !pSetCB || !pTime || !pDefProxy || !pWSRecv)
        return;

    /* DWORD-returning proxy APIs preserve GLE */
    SetLastError(SENTINEL);
    CHECK(pCreatePR(NULL, NULL) != 0 && GetLastError() == SENTINEL, "WinHttpCreateProxyResolver preserves GLE");
    SetLastError(SENTINEL);
    CHECK(pGetPSV(NULL, NULL) != 0 && GetLastError() == SENTINEL, "WinHttpGetProxySettingsVersion preserves GLE");

    /* WinHttpOpen sets GLE=0 on success & probes strings safely */
    SetLastError(SENTINEL);
    HANDLE hSess = pOpen(L"w867", 0, NULL, NULL, 0);
    CHECK(hSess != NULL && GetLastError() == 0, "WinHttpOpen sets GLE=0");
    if (hSess) pClose(hSess);

    if (noaccess) {
        SetLastError(SENTINEL);
        CHECK(pOpen((LPCWSTR)noaccess, 0, NULL, NULL, 0) == NULL, "WinHttpOpen noaccess safe");
    }

    SetLastError(SENTINEL);
    CHECK(pConn(NULL, NULL, 0, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpConnect(NULL,NULL,...) -> ERROR_INVALID_PARAMETER");
    SetLastError(SENTINEL);
    CHECK(pConn(NULL, L"example.com", 80, 0) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
          "WinHttpConnect(NULL,host,...) -> ERROR_INVALID_HANDLE");

    SetLastError(SENTINEL);
    CHECK(!pRecv(NULL, (void *)(ULONG_PTR)1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpReceiveResponse reserved!=NULL -> 87");

    SetLastError(SENTINEL);
    CHECK(pSetCB(NULL, NULL, 0, 1) == (void *)(INT_PTR)-1 && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpSetStatusCallback reserved!=0 -> 87");

    SYSTEMTIME bad_st = { 0 };
    bad_st.wYear = 2026;
    bad_st.wMonth = 13;
    bad_st.wDay = 1;
    WCHAR tbuf[64] = { 0 };
    SetLastError(SENTINEL);
    CHECK(!pTime(&bad_st, tbuf) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpTimeFromSystemTime invalid month -> 87");

    struct { DWORD dwAccessType; LPWSTR lpszProxy; LPWSTR lpszProxyBypass; } pi = { 0 };
    SetLastError(SENTINEL);
    CHECK(pDefProxy(&pi) && GetLastError() == 0, "WinHttpGetDefaultProxyConfiguration sets GLE=0");
    if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
    if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);

    CHECK(pWSRecv(NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_HANDLE,
          "WinHttpWebSocketReceive(NULL,...) -> ERROR_INVALID_HANDLE");
}

/* ---- 9. ws2_32.dll ---- */
static void test_ws2_32(void *noaccess)
{
    /* Pre-WSAStartup checks */
    DWORD xfer = 0, flags = 0;
    WSAOVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    SetLastError(SENTINEL);
    CHECK(!WSAGetOverlappedResult(INVALID_SOCKET, &ov, &xfer, FALSE, &flags) &&
          WSAGetLastError() == WSANOTINITIALISED,
          "WSAGetOverlappedResult uninit -> WSANOTINITIALISED");

    SetLastError(SENTINEL);
    CHECK(WSACancelAsyncRequest(NULL) == SOCKET_ERROR && WSAGetLastError() == WSANOTINITIALISED,
          "WSACancelAsyncRequest uninit -> WSANOTINITIALISED");

    if (noaccess) {
        SetLastError(SENTINEL);
        CHECK(WSAStartup(MAKEWORD(2, 2), (WSADATA *)noaccess) == WSAEFAULT && GetLastError() == SENTINEL,
              "WSAStartup noaccess -> WSAEFAULT without clobbering GLE");
    }

    /* Post-WSAStartup checks */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup(2.2) succeeds");

    CHECK(htons(0x1234) == 0x3412, "htons(0x1234) == 0x3412");

    struct in_addr ia;
    ia.s_addr = 0x0100007fu;
    WSASetLastError(SENTINEL);
    CHECK(inet_ntoa(ia) != NULL && WSAGetLastError() == 0, "inet_ntoa sets WSA(0)");

    WSASetLastError(SENTINEL);
    CHECK(getprotobyname(NULL) == NULL && WSAGetLastError() == WSAEINVAL, "getprotobyname(NULL) -> WSAEINVAL");

    WSASetLastError(SENTINEL);
    CHECK(getservbyname(NULL, NULL) == NULL && WSAGetLastError() == WSAEINVAL, "getservbyname(NULL,NULL) -> WSAEINVAL");

    WSASetLastError(SENTINEL);
    CHECK(WSAStringToAddressW(NULL, 0, NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "WSAStringToAddressW zero_all -> WSAEINVAL");

    WSASetLastError(SENTINEL);
    CHECK(socket(AF_UNIX, SOCK_STREAM, 1) == INVALID_SOCKET && WSAGetLastError() == WSAEPROTONOSUPPORT,
          "socket(AF_UNIX, SOCK_STREAM, 1) -> WSAEPROTONOSUPPORT");

    WSACleanup();
}

int main(void)
{
    void *noaccess = alloc_noaccess();
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    test_rsaenh();
    test_dwmapi(noaccess);
    test_msacm32(noaccess);
    test_httpapi();
    test_powrprof(noaccess);
    test_mscms(noaccess);
    test_wtsapi32(noaccess);
    test_winhttp(noaccess);
    test_ws2_32(noaccess);

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("WAVE_867 OK\n");
        return 0;
    }
    printf("WAVE_867 FAILED (%d failures)\n", g_fails);
    return 1;
}
