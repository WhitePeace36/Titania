/*
 * Wave 872 regression test: Win11 26100 Matrix Error-Code, GLE & Crash Parity
 * across winsqlite3, mpr, hid, ncrypt, nddeapi, msvfw32, dnsapi, odbccp32.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [wave_872:%d]: %s (gle=0x%lx)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SENTINEL 0x13572468u

static void *alloc_noaccess(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ---- 1. nddeapi.dll ---- */
static void test_nddeapi(void)
{
    HMODULE hm = LoadLibraryA("nddeapi.dll");
    CHECK(hm != NULL, "load nddeapi.dll");
    if (!hm) return;

    typedef UINT (WINAPI *fn_AddW)(LPCWSTR, UINT, void *, LPBYTE, DWORD);
    typedef UINT (WINAPI *fn_DelW)(LPCWSTR, LPCWSTR, UINT);
    typedef UINT (WINAPI *fn_EnumW)(LPCWSTR, UINT, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef UINT (WINAPI *fn_ErrW)(UINT, LPWSTR, DWORD);
    typedef BOOL (WINAPI *fn_ValidW)(LPCWSTR);

    fn_AddW pAdd = (fn_AddW)GetProcAddress(hm, "NDdeShareAddW");
    fn_DelW pDel = (fn_DelW)GetProcAddress(hm, "NDdeShareDelW");
    fn_EnumW pEnum = (fn_EnumW)GetProcAddress(hm, "NDdeShareEnumW");
    fn_ErrW pErr = (fn_ErrW)GetProcAddress(hm, "NDdeGetErrorStringW");
    fn_ValidW pValid = (fn_ValidW)GetProcAddress(hm, "NDdeIsValidShareNameW");
    CHECK(pAdd && pDel && pEnum && pErr && pValid, "resolve nddeapi exports");
    if (!pAdd || !pDel || !pEnum || !pErr || !pValid) return;

    SetLastError(SENTINEL);
    CHECK(pAdd(NULL, 0, NULL, NULL, 0) == 14u && GetLastError() == SENTINEL, "NDdeShareAddW -> NDDE_NOT_IMPLEMENTED (14)");
    SetLastError(SENTINEL);
    CHECK(pDel(NULL, NULL, 0) == 14u && GetLastError() == SENTINEL, "NDdeShareDelW -> 14");
    SetLastError(SENTINEL);
    CHECK(pEnum(NULL, 0, NULL, 0, NULL, NULL) == 14u && GetLastError() == SENTINEL, "NDdeShareEnumW -> 14");
    SetLastError(SENTINEL);
    CHECK(pErr(0, NULL, 0) == 14u && GetLastError() == SENTINEL, "NDdeGetErrorStringW -> 14");
    /* Win11 26100 (sweep103 s103_mscms_bth_query_ndde.021): all NetDDE validation exports return FALSE. */
    CHECK(pValid(L"ValidShare$") == FALSE, "NDdeIsValidShareNameW -> FALSE on Win11");
    CHECK(pValid(L"") == FALSE, "NDdeIsValidShareNameW rejects empty");
}

/* ---- 2. hid.dll ---- */
static void test_hid(void)
{
    HMODULE hm = LoadLibraryA("hid.dll");
    CHECK(hm != NULL, "load hid.dll");
    if (!hm) return;

    typedef BOOLEAN (WINAPI *fn_GetAttr)(HANDLE, void *);
    typedef BOOLEAN (WINAPI *fn_GetPP)(HANDLE, void **);
    typedef LONG (WINAPI *fn_GetUsageValue)(int, USHORT, USHORT, USHORT, ULONG *, void *, char *, ULONG);
    typedef LONG (WINAPI *fn_InitRep)(int, UCHAR, void *, char *, ULONG);

    fn_GetAttr pAttr = (fn_GetAttr)GetProcAddress(hm, "HidD_GetAttributes");
    fn_GetPP pPP = (fn_GetPP)GetProcAddress(hm, "HidD_GetPreparsedData");
    fn_GetUsageValue pUV = (fn_GetUsageValue)GetProcAddress(hm, "HidP_GetUsageValue");
    fn_InitRep pInit = (fn_InitRep)GetProcAddress(hm, "HidP_InitializeReportForID");
    CHECK(pAttr && pPP && pUV && pInit, "resolve hid exports");
    if (!pAttr || !pPP || !pUV || !pInit) return;

    SetLastError(SENTINEL);
    CHECK(!pAttr(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "HidD_GetAttributes(NULL, NULL) -> GLE 6");
    SetLastError(SENTINEL);
    CHECK(!pPP(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "HidD_GetPreparsedData(NULL, NULL) -> GLE 6");

    BYTE scratch[64] = { 0 };
    ULONG v = 0;
    CHECK(pUV(0, 1, 0, 1, &v, scratch, (char *)scratch, sizeof(scratch)) == (LONG)0xC0110001u,
          "HidP_GetUsageValue invalid preparsed -> HIDP_STATUS_INVALID_PREPARSED_DATA");
    CHECK(pInit(0, 1, scratch, (char *)scratch, sizeof(scratch)) == (LONG)0xC0110001u,
          "HidP_InitializeReportForID invalid preparsed -> 0xC0110001");
}

/* ---- 3. mpr.dll ---- */
static void test_mpr(void)
{
    HMODULE hm = LoadLibraryA("mpr.dll");
    CHECK(hm != NULL, "load mpr.dll");
    if (!hm) return;

    typedef DWORD (WINAPI *fn_Add2W)(void *, LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *fn_Clear)(LPCWSTR);
    typedef DWORD (WINAPI *fn_SetConnW)(LPCWSTR, DWORD, void *);
    typedef DWORD (WINAPI *fn_GetUnivW)(LPCWSTR, DWORD, void *, LPDWORD);
    typedef DWORD (WINAPI *fn_OpenEnumW)(DWORD, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *fn_CloseEnum)(HANDLE);
    typedef DWORD (WINAPI *fn_EnumResW)(HANDLE, LPDWORD, void *, LPDWORD);
    typedef DWORD (WINAPI *fn_GetNetInfoW)(LPCWSTR, void *);
    typedef DWORD (WINAPI *fn_MultiErrW)(LPWSTR, LPDWORD, DWORD, DWORD);

    fn_Add2W pAdd2 = (fn_Add2W)GetProcAddress(hm, "WNetAddConnection2W");
    fn_Clear pClear = (fn_Clear)GetProcAddress(hm, "WNetClearConnections");
    fn_SetConnW pSetConn = (fn_SetConnW)GetProcAddress(hm, "WNetSetConnectionW");
    fn_GetUnivW pUniv = (fn_GetUnivW)GetProcAddress(hm, "WNetGetUniversalNameW");
    fn_OpenEnumW pOpenEnum = (fn_OpenEnumW)GetProcAddress(hm, "WNetOpenEnumW");
    fn_CloseEnum pCloseEnum = (fn_CloseEnum)GetProcAddress(hm, "WNetCloseEnum");
    fn_EnumResW pEnumRes = (fn_EnumResW)GetProcAddress(hm, "WNetEnumResourceW");
    fn_GetNetInfoW pNetInfo = (fn_GetNetInfoW)GetProcAddress(hm, "WNetGetNetworkInformationW");
    fn_MultiErrW pMultiErr = (fn_MultiErrW)GetProcAddress(hm, "MultinetGetErrorTextW");
    CHECK(pAdd2 && pClear && pSetConn && pUniv && pOpenEnum && pCloseEnum && pEnumRes && pNetInfo && pMultiErr,
          "resolve mpr exports");
    if (!pAdd2 || !pClear || !pSetConn || !pUniv || !pOpenEnum || !pCloseEnum || !pEnumRes || !pNetInfo || !pMultiErr)
        return;

    BYTE nr[64] = { 0 };
    CHECK(pAdd2(nr, NULL, NULL, 0) == 0x1e7u /* ERROR_INVALID_ADDRESS */, "WNetAddConnection2W NULL remote -> 0x1e7");

    SetLastError(SENTINEL);
    CHECK(pClear(NULL) == 0 && GetLastError() == 0x103u /* ERROR_NO_MORE_ITEMS */, "WNetClearConnections -> 0 + GLE 0x103");

    DWORD dummy_val = 0;
    CHECK(pSetConn(L"badname", 1 /* NETPROPERTY_PERSISTENT */, &dummy_val) == 0x4b0u /* ERROR_BAD_DEVICE */,
          "WNetSetConnectionW bad drive -> 0x4b0");

    DWORD cb = 64;
    CHECK(pUniv(L"not_a_drive", 99, nr, &cb) == 0x4b0u, "WNetGetUniversalNameW bad local before level -> 0x4b0");

    HANDLE he = NULL;
    CHECK(pOpenEnum(4 /* RESOURCE_RECENT */, 4, 4, nr, &he) == 0 && he != NULL, "WNetOpenEnumW RESOURCE_RECENT -> 0");
    if (he) pCloseEnum(he);

    DWORD cnt = 0;
    CHECK(pEnumRes((HANDLE)(ULONG_PTR)0xdead, &cnt, nr, &cb) == ERROR_INVALID_HANDLE,
          "WNetEnumResourceW bad handle before count=0 -> 6");

    DWORD nis[10] = { sizeof(nis) };
    CHECK(pNetInfo(L"NoSuchProvider", nis) == 0x4b4u /* WN_BAD_PROVIDER */,
          "WNetGetNetworkInformationW unknown -> 0x4b4");

    SetLastError(SENTINEL);
    CHECK(pMultiErr(NULL, NULL, 0, 0) == 0 && GetLastError() == SENTINEL, "MultinetGetErrorTextW(NULL, NULL, 0, 0) -> 0");
}

/* ---- 4. msvfw32.dll ---- */
static void test_msvfw32(void *noaccess)
{
    HMODULE hm = LoadLibraryA("msvfw32.dll");
    CHECK(hm != NULL, "load msvfw32.dll");
    if (!hm) return;

    typedef DWORD (WINAPI *fn_VfWVer)(void);
    typedef BOOL (WINAPI *fn_ICRemove)(DWORD, DWORD, UINT);
    typedef BOOL (WINAPI *fn_ICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT);
    typedef HANDLE (WINAPI *fn_ICOpen)(DWORD, DWORD, UINT);
    typedef HANDLE (WINAPI *fn_ICLocate)(DWORD, DWORD, void *, void *, WORD);
    typedef LRESULT (WINAPI *fn_ICGetInfo)(HANDLE, void *, DWORD);
    typedef LRESULT (WINAPI *fn_DrawDibProf)(void *);
    typedef HWND (WINAPIV *fn_MCIWndW)(HWND, HINSTANCE, DWORD, LPCWSTR);

    fn_VfWVer pVer = (fn_VfWVer)GetProcAddress(hm, "VideoForWindowsVersion");
    fn_ICRemove pRem = (fn_ICRemove)GetProcAddress(hm, "ICRemove");
    fn_ICInstall pInst = (fn_ICInstall)GetProcAddress(hm, "ICInstall");
    fn_ICOpen pOpen = (fn_ICOpen)GetProcAddress(hm, "ICOpen");
    fn_ICLocate pLoc = (fn_ICLocate)GetProcAddress(hm, "ICLocate");
    fn_ICGetInfo pInfo = (fn_ICGetInfo)GetProcAddress(hm, "ICGetInfo");
    fn_DrawDibProf pProf = (fn_DrawDibProf)GetProcAddress(hm, "DrawDibProfileDisplay");
    fn_MCIWndW pMciW = (fn_MCIWndW)GetProcAddress(hm, "MCIWndCreateW");
    CHECK(pVer && pRem && pInst && pOpen && pLoc && pInfo && pProf && pMciW, "resolve msvfw32 exports");
    if (!pVer || !pRem || !pInst || !pOpen || !pLoc || !pInfo || !pProf || !pMciW) return;

    CHECK(pVer() == 0x010a00beu, "VideoForWindowsVersion == 0x010a00be (Win11 26100)");
    CHECK(pRem(0x11223344u, 0x55667788u, 0) == TRUE, "ICRemove nonexistent -> TRUE");

    /* Non-executable installed proc must NOT crash ICOpen/ICLocate on x86/x64 */
    BYTE nonexec[64] = { 0 };
    CHECK(pInst(0x63646976u, 0x32373877u, (LPARAM)nonexec, NULL, 1 /* ICINSTALL_FUNCTION */) == TRUE,
          "ICInstall non-exec function");
    SetLastError(SENTINEL);
    CHECK(pOpen(0x63646976u, 0x32373877u, 1) == NULL && GetLastError() == SENTINEL,
          "ICOpen non-exec proc returns NULL safely without GLE pollution");
    CHECK(pLoc(0x63646976u, 0x32373877u, noaccess, noaccess, 1) == NULL,
          "ICLocate unmapped BITMAPINFOHEADER returns NULL safely");
    pRem(0x63646976u, 0x32373877u, 0);

    BYTE icinfo[600] = { 0 };
    CHECK(pInfo((HANDLE)(ULONG_PTR)0xdead, icinfo, sizeof(icinfo)) == (LRESULT)-8,
          "ICGetInfo bad handle -> ICERR_BADHANDLE (-8)");

    BYTE bad_bi[40] = { 0 };
    CHECK(pProf(bad_bi) == (LRESULT)-1, "DrawDibProfileDisplay invalid BITMAPINFOHEADER -> -1");

    CHECK(pMciW((HWND)(ULONG_PTR)0xdead, NULL, 0, (LPCWSTR)noaccess) == NULL && GetLastError() == 1400u,
          "MCIWndCreateW bad hwnd + unmapped file -> NULL + GLE 1400 safely");
}

/* ---- 5. odbccp32.dll ---- */
static void test_odbccp32(void)
{
    HMODULE hm = LoadLibraryA("odbccp32.dll");
    CHECK(hm != NULL, "load odbccp32.dll");
    if (!hm) return;

    typedef LONG (WINAPI *fn_Cpl)(HWND, UINT, LPARAM, LPARAM);
    typedef short (WINAPI *fn_PostErrW)(DWORD, LPCWSTR);
    typedef int (WINAPI *fn_GetProfW)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, int, LPCWSTR);
    typedef BOOL (WINAPI *fn_GetDrvW)(LPWSTR, WORD, WORD *);
    typedef BOOL (WINAPI *fn_Manage)(HWND);
    typedef BOOL (WINAPI *fn_ReadFdsnW)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, WORD, WORD *);
    typedef BOOL (WINAPI *fn_WriteFdsnW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);

    fn_Cpl pCpl = (fn_Cpl)GetProcAddress(hm, "ODBCCPlApplet");
    fn_PostErrW pPost = (fn_PostErrW)GetProcAddress(hm, "SQLPostInstallerErrorW");
    fn_GetProfW pProf = (fn_GetProfW)GetProcAddress(hm, "SQLGetPrivateProfileStringW");
    fn_GetDrvW pDrv = (fn_GetDrvW)GetProcAddress(hm, "SQLGetInstalledDriversW");
    fn_Manage pManage = (fn_Manage)GetProcAddress(hm, "SQLManageDataSources");
    fn_ReadFdsnW pRead = (fn_ReadFdsnW)GetProcAddress(hm, "SQLReadFileDSNW");
    fn_WriteFdsnW pWrite = (fn_WriteFdsnW)GetProcAddress(hm, "SQLWriteFileDSNW");
    CHECK(pCpl && pPost && pProf && pDrv && pManage && pRead && pWrite, "resolve odbccp32 exports");
    if (!pCpl || !pPost || !pProf || !pDrv || !pManage || !pRead || !pWrite) return;

    CHECK(pCpl(NULL, 1 /* CPL_INIT */, 0, 0) == 1, "ODBCCPlApplet(CPL_INIT) -> 1");
    CHECK(pPost(0, L"msg") == -1, "SQLPostInstallerErrorW(0) -> SQL_ERROR");
    CHECK(pPost(0x7f55aa55u, L"msg") == -1, "SQLPostInstallerErrorW(>0xFFFF) -> SQL_ERROR");
    CHECK(pPost(1, L"") == -1, "SQLPostInstallerErrorW(empty) -> SQL_ERROR");

    /* Win11 26100 (sweep103 s103_tapi_odbc.003): missing INI path returns lpszDefault. */
    WCHAR out[32] = { 0 };
    CHECK(pProf(L"S", L"K", L"D", out, 32, L"Z:\\bad\\path.ini") == 1 && wcscmp(out, L"D") == 0,
          "SQLGetPrivateProfileStringW missing path returns default");

    WORD cbo = 0;
    CHECK(pDrv(out, 1, &cbo) == FALSE, "SQLGetInstalledDriversW cbBufMax=1 -> FALSE");

    SetLastError(SENTINEL);
    CHECK(pManage(NULL) == FALSE, "SQLManageDataSources(NULL) -> FALSE");
    SetLastError(SENTINEL);
    CHECK(pManage((HWND)(ULONG_PTR)0xdead) == TRUE && GetLastError() == 1400u,
          "SQLManageDataSources(bad hwnd) -> TRUE + GLE 1400");

    SetLastError(SENTINEL);
    CHECK(!pRead(L"", L"", L"", out, 32, &cbo) && GetLastError() == SENTINEL,
          "SQLReadFileDSNW empty args -> FALSE + UNCHANGED GLE");
    SetLastError(SENTINEL);
    CHECK(!pRead(L"Z:\\__no_such_872__.dsn", L"ODBC", L"DRIVER", out, 32, &cbo) && GetLastError() == 3u,
          "SQLReadFileDSNW missing file -> FALSE + GLE 3");
    SetLastError(SENTINEL);
    CHECK(!pWrite(NULL, L"ODBC", L"K", L"V") && GetLastError() == 123u,
          "SQLWriteFileDSNW(NULL) -> FALSE + GLE 123");
}

/* ---- 6. dnsapi.dll ---- */
static void test_dnsapi(void *noaccess)
{
    HMODULE hm = LoadLibraryA("dnsapi.dll");
    CHECK(hm != NULL, "load dnsapi.dll");
    if (!hm) return;

    typedef BOOL (WINAPI *fn_CmpW)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *fn_CmpA)(LPCSTR, LPCSTR);
    typedef LONG (WINAPI *fn_ValW)(LPCWSTR, int);
    typedef LONG (WINAPI *fn_ExtractW)(void *, WORD, void **);
    typedef void *(WINAPI *fn_CopyEx)(void *, int, int);
    typedef void (WINAPI *fn_Free)(void *, int);
    typedef void *(WINAPI *fn_Ctor)(LPCWSTR, LPCWSTR, void *, void *, WORD, WORD, WORD, DWORD, LPCWSTR *, LPCWSTR *);
    typedef LONG (WINAPI *fn_Can)(void *);

    fn_CmpW pCmpW = (fn_CmpW)GetProcAddress(hm, "DnsNameCompare_W");
    fn_CmpA pCmpA = (fn_CmpA)GetProcAddress(hm, "DnsNameCompare_A");
    fn_ValW pValW = (fn_ValW)GetProcAddress(hm, "DnsValidateName_W");
    fn_ExtractW pExtW = (fn_ExtractW)GetProcAddress(hm, "DnsExtractRecordsFromMessage_W");
    fn_CopyEx pCopy = (fn_CopyEx)GetProcAddress(hm, "DnsRecordCopyEx");
    fn_Free pFree = (fn_Free)GetProcAddress(hm, "DnsRecordListFree");
    fn_Ctor pCtor = (fn_Ctor)GetProcAddress(hm, "DnsServiceConstructInstance");
    fn_Can pBrCan = (fn_Can)GetProcAddress(hm, "DnsServiceBrowseCancel");
    fn_Can pRegCan = (fn_Can)GetProcAddress(hm, "DnsServiceRegisterCancel");
    fn_Can pResCan = (fn_Can)GetProcAddress(hm, "DnsServiceResolveCancel");
    CHECK(pCmpW && pCmpA && pValW && pExtW && pCopy && pFree && pCtor && pBrCan && pRegCan && pResCan,
          "resolve dnsapi exports");
    if (!pCmpW || !pCmpA || !pValW || !pExtW || !pCopy || !pFree || !pCtor || !pBrCan || !pRegCan || !pResCan)
        return;

    /* Identical unmapped pointers must match without faulting */
    CHECK(pCmpW((LPCWSTR)noaccess, (LPCWSTR)noaccess) == TRUE, "DnsNameCompare_W identical unmapped -> TRUE");
    CHECK(pCmpA((LPCSTR)noaccess, (LPCSTR)noaccess) == TRUE, "DnsNameCompare_A identical unmapped -> TRUE");

    /* Invalid char takes precedence over underscore; NULL preserves GLE while empty sets 87 */
    CHECK(pValW(L"Z:\\__bad__", 0) == 9560 /* DNS_ERROR_INVALID_NAME_CHAR */, "DnsValidateName_W inv before _ -> 9560");
    SetLastError(SENTINEL);
    CHECK(pValW(NULL, 0) == 123 && GetLastError() == SENTINEL, "DnsValidateName_W(NULL) -> 123 + UNCHANGED GLE");
    SetLastError(SENTINEL);
    CHECK(pValW(L"", 0) == 123 && GetLastError() == ERROR_INVALID_PARAMETER, "DnsValidateName_W(empty) -> 123 + GLE 87");

    BYTE zero_msg[64] = { 0 };
    void *recs = (void *)1;
    CHECK(pExtW(zero_msg, sizeof(zero_msg), &recs) == 0 && recs == NULL, "DnsExtractRecordsFromMessage_W zero query -> 0");

    BYTE zero_rec[128] = { 0 };
    void *copied = pCopy(zero_rec, 999, 999);
    CHECK(copied != NULL, "DnsRecordCopyEx unknown charset defaults safely");
    if (copied) pFree(copied, 1);

    CHECK(pCtor(NULL, NULL, NULL, NULL, 0, 0, 0, 0, NULL, NULL) == NULL, "DnsServiceConstructInstance(NULL) -> NULL");
    CHECK(pCtor(L"", NULL, NULL, NULL, 0, 0, 0, 0, NULL, NULL) == NULL, "DnsServiceConstructInstance(empty) -> NULL");

    void *zero_cancel = NULL;
    CHECK(pBrCan(&zero_cancel) == ERROR_CANCELLED, "DnsServiceBrowseCancel({NULL}) -> ERROR_CANCELLED");
    CHECK(pRegCan(&zero_cancel) == ERROR_CANCELLED, "DnsServiceRegisterCancel({NULL}) -> ERROR_CANCELLED");
    CHECK(pResCan(&zero_cancel) == ERROR_CANCELLED, "DnsServiceResolveCancel({NULL}) -> ERROR_CANCELLED");
}

/* ---- 7. ncrypt.dll ---- */
static void test_ncrypt(void *noaccess)
{
    HMODULE hm = LoadLibraryA("ncrypt.dll");
    CHECK(hm != NULL, "load ncrypt.dll");
    if (!hm) return;

    typedef LONG (WINAPI *fn_EnumAlgs)(ULONG, ULONG *, void **, ULONG);
    typedef LONG (WINAPI *fn_OpenAlg)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef LONG (WINAPI *fn_GenRnd)(void *, BYTE *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_GetProp)(void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_Pbkdf2)(void *, BYTE *, ULONG, BYTE *, ULONG, ULONGLONG, BYTE *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_Capi)(void *, void *, BYTE *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_AddCtxFn)(ULONG, LPCWSTR, ULONG, LPCWSTR, ULONG);
    typedef LONG (WINAPI *fn_OpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *fn_OpenKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, DWORD, DWORD);

    fn_EnumAlgs pEnum = (fn_EnumAlgs)GetProcAddress(hm, "BCryptEnumAlgorithms");
    fn_OpenAlg pOpenA = (fn_OpenAlg)GetProcAddress(hm, "BCryptOpenAlgorithmProvider");
    fn_GenRnd pRnd = (fn_GenRnd)GetProcAddress(hm, "BCryptGenRandom");
    fn_GetProp pProp = (fn_GetProp)GetProcAddress(hm, "BCryptGetProperty");
    fn_Pbkdf2 pPbk = (fn_Pbkdf2)GetProcAddress(hm, "BCryptDeriveKeyPBKDF2");
    fn_Capi pCapi = (fn_Capi)GetProcAddress(hm, "BCryptDeriveKeyCapi");
    fn_AddCtxFn pAddCf = (fn_AddCtxFn)GetProcAddress(hm, "BCryptAddContextFunction");
    fn_OpenProv pOpenP = (fn_OpenProv)GetProcAddress(hm, "NCryptOpenStorageProvider");
    fn_OpenKey pOpenK = (fn_OpenKey)GetProcAddress(hm, "NCryptOpenKey");
    CHECK(pEnum && pOpenA && pRnd && pProp && pPbk && pCapi && pAddCf && pOpenP && pOpenK, "resolve ncrypt exports");
    if (!pEnum || !pOpenA || !pRnd || !pProp || !pPbk || !pCapi || !pAddCf || !pOpenP || !pOpenK) return;

    ULONG cnt = 0; void *lst = NULL;
    CHECK(pEnum(0, &cnt, &lst, 1) == (LONG)0xC000000Du, "BCryptEnumAlgorithms flags!=0 -> STATUS_INVALID_PARAMETER");
    CHECK(pEnum(0, (ULONG *)noaccess, (void **)noaccess, 0) == (LONG)0xC000000Du,
          "BCryptEnumAlgorithms unmapped out -> STATUS_INVALID_PARAMETER");

    void *alg = NULL;
    CHECK(pOpenA(&alg, L"AES", NULL, 1 /* BCRYPT_PROV_DISPATCH */) == (LONG)0xC000000Du,
          "BCryptOpenAlgorithmProvider user-mode PROV_DISPATCH -> 0xC000000D");
    /* Win11 26100: the algorithm name is checked before the flags (sweep 67/68, 366e262a) */
    CHECK(pOpenA(&alg, L"NO_SUCH", L"NO_SUCH", 1 /* BCRYPT_PROV_DISPATCH */) == (LONG)0xC0000225u,
          "BCryptOpenAlgorithmProvider unknown name + PROV_DISPATCH -> STATUS_NOT_FOUND");

    BYTE rnd[8] = { 0 };
    CHECK(pRnd((void *)(ULONG_PTR)0x1234, rnd, 8, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */) == (LONG)0xC000000Du,
          "BCryptGenRandom non-NULL alg with SYSTEM_PREFERRED_RNG -> 0xC000000D");

    ULONG res = 0;
    CHECK(pProp((void *)(ULONG_PTR)0x1234, L"", rnd, 8, &res, 0) == (LONG)0xC000000Du,
          "BCryptGetProperty empty prop before handle -> 0xC000000D");
    CHECK(pPbk((void *)(ULONG_PTR)0x1234, rnd, 4, rnd, 4, 1, rnd, 4, 1) == (LONG)0xC000000Du,
          "BCryptDeriveKeyPBKDF2 bad flags before handle -> 0xC000000D");
    CHECK(pCapi((void *)(ULONG_PTR)0x1234, NULL, rnd, 4, 1) == (LONG)0xC000000Du,
          "BCryptDeriveKeyCapi bad flags before handle -> 0xC000000D");
    CHECK(pAddCf(1, L"NoSuchContext872", 1, L"AES", 0) == (LONG)0xC0000225u,
          "BCryptAddContextFunction missing ctx -> STATUS_NOT_FOUND");

    ULONG_PTR prov = 0;
    CHECK(pOpenP(&prov, L"NoSuchProvider872", 1) == (LONG)0xC0000225u,
          "NCryptOpenStorageProvider unknown provider before flags -> STATUS_NOT_FOUND");
    CHECK(pOpenK(0, NULL, NULL, 0, 0) == (LONG)0x80090027u,
          "NCryptOpenKey(0, NULL, NULL) -> NTE_INVALID_PARAMETER");
}

/* ---- 8. winsqlite3.dll ---- */
static void test_winsqlite3(void)
{
    HMODULE hm = LoadLibraryA("winsqlite3.dll");
    CHECK(hm != NULL, "load winsqlite3.dll");
    if (!hm) return;

    typedef int (WINAPI *fn_BusyTo)(void *, int);
    typedef int (WINAPI *fn_ClearBind)(void *);
    typedef int (WINAPI *fn_BindZb64)(void *, int, uint64_t);
    typedef const char *(WINAPI *fn_ColName)(void *, int);
    typedef int (WINAPI *fn_Comp16)(const void *);
    typedef int (WINAPI *fn_PrepV2)(void *, const char *, int, void **, const char **);
    typedef int (WINAPI *fn_StmtStatus)(void *, int, int);
    typedef int (WINAPI *fn_Expired)(void *);
    typedef int (WINAPI *fn_ReadOnly)(void *);
    typedef void (WINAPI *fn_ResInt)(void *, int);
    typedef int (WINAPI *fn_ResZb64)(void *, uint64_t);
    typedef void *(WINAPI *fn_MutexAlloc)(int);
    typedef int (WINAPI *fn_VfsReg)(void *, int);
    typedef int (WINAPI *fn_VfsUnreg)(void *);
    typedef int (WINAPI *fn_WalCkpt)(void *, const char *);
    typedef int (WINAPI *fn_TabMeta)(void *, const char *, const char *, const char *,
                                     const char **, const char **, int *, int *, int *);

    fn_BusyTo pBusy = (fn_BusyTo)GetProcAddress(hm, "sqlite3_busy_timeout");
    fn_ClearBind pClr = (fn_ClearBind)GetProcAddress(hm, "sqlite3_clear_bindings");
    fn_BindZb64 pBzb = (fn_BindZb64)GetProcAddress(hm, "sqlite3_bind_zeroblob64");
    fn_ColName pCname = (fn_ColName)GetProcAddress(hm, "sqlite3_column_name");
    fn_Comp16 pComp16 = (fn_Comp16)GetProcAddress(hm, "sqlite3_complete16");
    fn_PrepV2 pPrep = (fn_PrepV2)GetProcAddress(hm, "sqlite3_prepare_v2");
    fn_StmtStatus pSst = (fn_StmtStatus)GetProcAddress(hm, "sqlite3_stmt_status");
    fn_Expired pExp = (fn_Expired)GetProcAddress(hm, "sqlite3_expired");
    fn_ReadOnly pRo = (fn_ReadOnly)GetProcAddress(hm, "sqlite3_stmt_readonly");
    fn_ResInt pRint = (fn_ResInt)GetProcAddress(hm, "sqlite3_result_int");
    fn_ResZb64 pRzb = (fn_ResZb64)GetProcAddress(hm, "sqlite3_result_zeroblob64");
    fn_MutexAlloc pMtx = (fn_MutexAlloc)GetProcAddress(hm, "sqlite3_mutex_alloc");
    fn_VfsReg pVreg = (fn_VfsReg)GetProcAddress(hm, "sqlite3_vfs_register");
    fn_VfsUnreg pVunreg = (fn_VfsUnreg)GetProcAddress(hm, "sqlite3_vfs_unregister");
    fn_WalCkpt pWal = (fn_WalCkpt)GetProcAddress(hm, "sqlite3_wal_checkpoint");
    fn_TabMeta pMeta = (fn_TabMeta)GetProcAddress(hm, "sqlite3_table_column_metadata");
    CHECK(pBusy && pClr && pBzb && pCname && pComp16 && pPrep && pSst && pExp &&
          pRo && pRint && pRzb && pMtx && pVreg && pVunreg && pWal && pMeta,
          "resolve winsqlite3 exports");
    if (!pBusy || !pClr || !pBzb || !pCname || !pComp16 || !pPrep || !pSst || !pExp ||
        !pRo || !pRint || !pRzb || !pMtx || !pVreg || !pVunreg || !pWal || !pMeta) return;

    BYTE fake[128] = { 0 };
    CHECK(pBusy(NULL, 100) == 21 /* SQLITE_MISUSE */, "sqlite3_busy_timeout(NULL) -> SQLITE_MISUSE");
    CHECK(pBusy(fake, 100) == 21, "sqlite3_busy_timeout(fake) -> SQLITE_MISUSE");
    CHECK(pClr(NULL) == 21, "sqlite3_clear_bindings(NULL) -> SQLITE_MISUSE");
    CHECK(pBzb(NULL, 1, 10) == 21, "sqlite3_bind_zeroblob64(NULL) -> SQLITE_MISUSE");
    CHECK(pCname(NULL, 0) == NULL, "sqlite3_column_name(NULL) -> NULL safely");
    CHECK(pComp16(NULL) == 7 /* SQLITE_NOMEM */, "sqlite3_complete16(NULL) -> SQLITE_NOMEM");
    CHECK(pPrep(NULL, "SELECT 1", -1, NULL, NULL) == 21, "sqlite3_prepare_v2(NULL) -> SQLITE_MISUSE");
    CHECK(pSst(NULL, 1, 0) == 0 && pSst(fake, 1, 0) == 0, "sqlite3_stmt_status(NULL/fake) -> 0 safely");
    CHECK(pExp(NULL) == 1, "sqlite3_expired(NULL) -> 1");
    CHECK(pRo(NULL) == 1, "sqlite3_stmt_readonly(NULL) -> 1");
    pRint(NULL, 42); /* must not crash */
    CHECK(pRzb(NULL, 8) == 21, "sqlite3_result_zeroblob64(NULL) -> SQLITE_MISUSE");
    CHECK(pMtx(-1) == NULL && pMtx(14) == NULL && pMtx(999) == NULL, "sqlite3_mutex_alloc OOB id -> NULL safely");
    CHECK(pVreg(NULL, 0) == 21, "sqlite3_vfs_register(NULL) -> SQLITE_MISUSE");
    CHECK(pVunreg(NULL) == 0 && pVunreg(fake) == 0, "sqlite3_vfs_unregister(NULL/unknown) -> SQLITE_OK");
    CHECK(pWal(NULL, "main") == 21 && pWal(fake, "main") == 21, "sqlite3_wal_checkpoint(NULL/fake) -> SQLITE_MISUSE");
    CHECK(pMeta(NULL, "main", "t", "c", NULL, NULL, NULL, NULL, NULL) == 21,
          "sqlite3_table_column_metadata(NULL) -> SQLITE_MISUSE");
}

int main(void)
{
    void *noaccess = alloc_noaccess();
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noaccess) return 1;

    test_nddeapi();
    test_hid();
    test_mpr();
    test_msvfw32(noaccess);
    test_odbccp32();
    test_dnsapi(noaccess);
    test_ncrypt(noaccess);
    test_winsqlite3();

    VirtualFree(noaccess, 0, MEM_RELEASE);
    if (g_fails) {
        printf("WAVE_872 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_872 OK\n");
    return 0;
}
