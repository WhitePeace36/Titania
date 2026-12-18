/*
 * Wave 1212 regression test: Wave #22 sweep103 Win11 26100 parity across
 * rasapi32.dll, tapi32.dll, odbc32.dll, odbccp32.dll, mscms.dll,
 * bthprops.cpl, and nddeapi.dll (both x64 and x86).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL [wave_1212:%d]: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define GPA(m, name) ((void *)GetProcAddress((m), (name)))

/* VEH guard for expected 0xC0000005 AVs */
static volatile LONG  g_veh_armed = 0;
static volatile DWORD g_veh_code  = 0;
static DWORD          g_main_tid  = 0;
static jmp_buf        g_veh_jb;

static LONG CALLBACK w1212_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(desc, call_expr) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        (void)(call_expr); \
        g_veh_armed = 0; \
    } \
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s expected AV, got 0x%08lx", (desc), (unsigned long)g_veh_code); \
} while (0)

/* ---- 1. rasapi32.dll (sweep103 s103_mprapi_ras ops 5-9) ---- */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    CHAR  szEntryName[257];
    DWORD dwFlags;
    CHAR  szPhonebookPath[261];
} W1212_RASENTRYNAMEA;

typedef struct {
    DWORD dwSize;
    WCHAR szEntryName[257];
    DWORD dwFlags;
    WCHAR szPhonebookPath[261];
} W1212_RASENTRYNAMEW;

typedef struct {
    DWORD dwSize;
    CHAR  szDeviceType[17];
    CHAR  szDeviceName[129];
} W1212_RASDEVINFOA;

typedef struct {
    DWORD dwSize;
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
} W1212_RASDEVINFOW;
#pragma pack(pop)

static void test_rasapi32(void)
{
    HMODULE m = LoadLibraryA("rasapi32.dll");
    CHECK(m != NULL, "load rasapi32.dll");
    if (!m) return;

    DWORD (WINAPI *pValW)(LPCWSTR, LPCWSTR) = GPA(m, "RasValidateEntryNameW");
    DWORD (WINAPI *pValA)(LPCSTR, LPCSTR)   = GPA(m, "RasValidateEntryNameA");
    DWORD (WINAPI *pErrW)(UINT, LPWSTR, DWORD) = GPA(m, "RasGetErrorStringW");
    DWORD (WINAPI *pErrA)(UINT, LPSTR, DWORD)  = GPA(m, "RasGetErrorStringA");
    DWORD (WINAPI *pEnEntW)(LPCWSTR, LPCWSTR, void *, LPDWORD, LPDWORD) = GPA(m, "RasEnumEntriesW");
    DWORD (WINAPI *pEnEntA)(LPCSTR, LPCSTR, void *, LPDWORD, LPDWORD)   = GPA(m, "RasEnumEntriesA");
    DWORD (WINAPI *pEnDevW)(void *, LPDWORD, LPDWORD) = GPA(m, "RasEnumDevicesW");
    DWORD (WINAPI *pEnDevA)(void *, LPDWORD, LPDWORD) = GPA(m, "RasEnumDevicesA");
    DWORD (WINAPI *pEnConnW)(void *, LPDWORD, LPDWORD) = GPA(m, "RasEnumConnectionsW");
    DWORD (WINAPI *pGetPropW)(LPCWSTR, LPCWSTR, void *, LPDWORD, LPBYTE, LPDWORD) = GPA(m, "RasGetEntryPropertiesW");

    CHECK(pValW && pValA && pErrW && pErrA && pEnEntW && pEnEntA && pEnDevW && pEnDevA && pEnConnW && pGetPropW,
          "resolve rasapi32 exports");
    if (!pValW || !pValA || !pErrW || !pErrA || !pEnEntW || !pEnEntA || !pEnDevW || !pEnDevA || !pEnConnW || !pGetPropW)
        return;

    /* op 5: NULL entry -> ERROR_INVALID_PARAMETER (87), not 123 */
    CHECK(pValW(NULL, NULL) == 87u, "RasValidateEntryNameW(NULL,NULL) -> 87");
    CHECK(pValA(NULL, NULL) == 87u, "RasValidateEntryNameA(NULL,NULL) -> 87");

    /* op 6: RasGetErrorStringW/A zero cch -> 87; code=0 -> 87; small cch -> 122 (W writes, A leaves untouched) */
    WCHAR wb[256];
    char  ab[256];
    memset(wb, 0, sizeof(wb));
    memset(ab, 0, sizeof(ab));
    CHECK(pErrW(600, wb, 0) == 87u && wb[0] == 0, "RasGetErrorStringW(600, cch=0) -> 87");
    CHECK(pErrA(600, ab, 0) == 87u && ab[0] == 0, "RasGetErrorStringA(600, cch=0) -> 87");
    CHECK(pErrW(0, wb, 256) == 87u && wb[0] == 0, "RasGetErrorStringW(0) -> 87");
    CHECK(pErrA(0, ab, 256) == 87u && ab[0] == 0, "RasGetErrorStringA(0) -> 87");
    CHECK(pErrW(623, wb, 4) == 122u && wb[0] != 0 && wcslen(wb) == 3, "RasGetErrorStringW(623,4) -> 122 + trunc");
    CHECK(pErrA(623, ab, 4) == 122u && ab[0] == 0, "RasGetErrorStringA(623,4) -> 122 + untouched");

    /* op 7: RasEnumEntries non-NULL buf with cb=0 -> 632; nonexistent .pbk in existing dir -> 0 (0 entries) */
    WCHAR tmpw[MAX_PATH], pbkw[MAX_PATH + 32];
    char  tmpa[MAX_PATH], pbka[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmpw);
    GetTempPathA(MAX_PATH, tmpa);
    _snwprintf(pbkw, MAX_PATH + 32, L"%sw1212_no_such.pbk", tmpw);
    snprintf(pbka, sizeof(pbka), "%sw1212_no_such.pbk", tmpa);

    W1212_RASENTRYNAMEW ew;
    W1212_RASENTRYNAMEA ea;
    memset(&ew, 0, sizeof(ew));
    memset(&ea, 0, sizeof(ea));
    ew.dwSize = sizeof(ew);
    ea.dwSize = sizeof(ea);
    DWORD cb = 0, cnt = 99;
    CHECK(pEnEntW(NULL, NULL, &ew, &cb, &cnt) == 632u, "RasEnumEntriesW(buf, cb=0) -> 632");
    cb = 0; cnt = 99;
    CHECK(pEnEntW(NULL, pbkw, &ew, &cb, &cnt) == 632u, "RasEnumEntriesW(missing pbk, buf, cb=0) -> 632");
    cb = sizeof(ew); cnt = 99;
    CHECK(pEnEntW(NULL, pbkw, &ew, &cb, &cnt) == 0u && cb == 0 && cnt == 0, "RasEnumEntriesW(missing pbk) -> 0");
    cb = sizeof(ea); cnt = 99;
    CHECK(pEnEntA(NULL, pbka, &ea, &cb, &cnt) == 0u && cb == 0 && cnt == 0, "RasEnumEntriesA(missing pbk) -> 0");

    /* op 8: RasEnumDevices built-in WAN Miniport devices (>4 -> 603 on [4], 0 on [8]); RasEnumConnections cb=0 -> 632 */
    W1212_RASDEVINFOW dw4[4], dw8[8];
    W1212_RASDEVINFOA da4[4];
    memset(dw4, 0, sizeof(dw4));
    memset(dw8, 0, sizeof(dw8));
    memset(da4, 0, sizeof(da4));
    dw4[0].dwSize = sizeof(W1212_RASDEVINFOW);
    dw8[0].dwSize = sizeof(W1212_RASDEVINFOW);
    da4[0].dwSize = sizeof(W1212_RASDEVINFOA);
    cb = sizeof(dw4); cnt = 0;
    CHECK(pEnDevW(dw4, &cb, &cnt) == 603u && cnt >= 6u, "RasEnumDevicesW([4]) -> 603, n=%lu", (unsigned long)cnt);
    cb = sizeof(da4); cnt = 0;
    CHECK(pEnDevA(da4, &cb, &cnt) == 603u && cnt >= 6u, "RasEnumDevicesA([4]) -> 603, n=%lu", (unsigned long)cnt);
    cb = sizeof(dw8); cnt = 0;
    CHECK(pEnDevW(dw8, &cb, &cnt) == 0u && cnt >= 6u && dw8[0].szDeviceName[0] != 0, "RasEnumDevicesW([8]) -> 0");

    BYTE conn[1408];
    memset(conn, 0, sizeof(conn));
    *(DWORD *)conn = (DWORD)(sizeof(void *) == 8 ? 1372u : 1368u);
    cb = 0; cnt = 99;
    CHECK(pEnConnW(conn, &cb, &cnt) == 632u, "RasEnumConnectionsW(buf, cb=0) -> 632");

    /* op 9: RasGetEntryPropertiesW checks dwSize before entry lookup; missing .pbk in existing dir -> 623 */
    BYTE prop[64];
    memset(prop, 0, sizeof(prop));
    *(DWORD *)prop = 4u;
    cb = 16;
    CHECK(pGetPropW(pbkw, L"NoSuchEntry", prop, &cb, NULL, NULL) == 632u, "RasGetEntryPropertiesW bad dwSize -> 632");
    cb = 16;
    CHECK(pGetPropW(pbkw, L"NoSuchEntry", NULL, &cb, NULL, NULL) == 623u, "RasGetEntryPropertiesW missing .pbk -> 623");
}

/* ---- 2. tapi32.dll (sweep103 s103_tapi_odbc ops 1-3) ---- */
static void test_tapi32(void)
{
    HMODULE m = LoadLibraryA("tapi32.dll");
    CHECK(m != NULL, "load tapi32.dll");
    if (!m) return;

    LONG (WINAPI *pLineInit)(HANDLE *, HINSTANCE, void *, LPCWSTR, LPDWORD, LPDWORD, void *) = GPA(m, "lineInitializeExW");
    LONG (WINAPI *pLineShut)(HANDLE) = GPA(m, "lineShutdown");
    LONG (WINAPI *pLineNeg)(HANDLE, DWORD, DWORD, DWORD, LPDWORD, void *) = GPA(m, "lineNegotiateAPIVersion");
    LONG (WINAPI *pLineTransW)(HANDLE, DWORD, DWORD, LPCWSTR, DWORD, DWORD, void *) = GPA(m, "lineTranslateAddressW");
    LONG (WINAPI *pLineSetLoc)(HANDLE, DWORD) = GPA(m, "lineSetCurrentLocation");
    LONG (WINAPI *pPhoneInit)(HANDLE *, HINSTANCE, void *, LPCWSTR, LPDWORD, LPDWORD, void *) = GPA(m, "phoneInitializeExW");
    LONG (WINAPI *pPhoneShut)(HANDLE) = GPA(m, "phoneShutdown");
    LONG (WINAPI *pMakeCallW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR) = GPA(m, "tapiRequestMakeCallW");
    LONG (WINAPI *pMakeCallA)(LPCSTR, LPCSTR, LPCSTR, LPCSTR)     = GPA(m, "tapiRequestMakeCallA");
    LONG (WINAPI *pGetLocW)(LPWSTR, LPWSTR) = GPA(m, "tapiGetLocationInfoW");

    CHECK(pLineInit && pLineShut && pLineNeg && pLineTransW && pLineSetLoc &&
          pPhoneInit && pPhoneShut && pMakeCallW && pMakeCallA && pGetLocW, "resolve tapi32 exports");
    if (!pLineInit || !pLineShut || !pLineNeg || !pLineTransW || !pLineSetLoc ||
        !pPhoneInit || !pPhoneShut || !pMakeCallW || !pMakeCallA || !pGetLocW)
        return;

    BYTE px[32];
    memset(px, 0, sizeof(px));
    DWORD psz = (DWORD)(sizeof(void *) == 8 ? 28u : 24u);
    ((DWORD *)px)[0] = psz;
    ((DWORD *)px)[3] = 2u; /* USEEVENT */
    HANDLE hLine = NULL;
    DWORD nd = 0, ver = 0x00020002u;
    CHECK(pLineInit(&hLine, GetModuleHandleW(NULL), NULL, L"w1212", &nd, &ver, px) == 0 && hLine != NULL, "lineInitializeExW");

    /* op 1: lineNegotiateAPIVersion(NULL, ...) returns LINEERR_BADDEVICEID (0x80000002) */
    DWORD neg = 0, ext[4] = {0};
    CHECK((DWORD)pLineNeg(NULL, 0, 0x00010004u, 0x00020002u, &neg, ext) == 0x80000002u, "lineNegotiateAPIVersion(NULL) -> BADDEVICEID");

    /* op 2: lineTranslateAddressW before location configured -> LINEERR_INIFILECORRUPT (0x8000000E), tiny buf -> STRUCTURETOOSMALL */
    BYTE tbuf[512];
    memset(tbuf, 0, sizeof(tbuf));
    ((DWORD *)tbuf)[0] = 8u;
    CHECK((DWORD)pLineTransW(hLine, 0, 0x00020000u, L"+1 (425) 555-0100", 0, 0, tbuf) == 0x8000004Du, "lineTranslateAddressW tiny -> STRUCTURETOOSMALL");
    ((DWORD *)tbuf)[0] = sizeof(tbuf);
    CHECK((DWORD)pLineTransW(hLine, 0, 0x00020000u, L"+1 (425) 555-0100", 0, 0, tbuf) == 0x8000000Eu, "lineTranslateAddressW unconfigured -> INIFILECORRUPT");

    /* op 3: phoneInitializeExW + phoneShutdown + phoneShutdown(NULL) -> PHONEERR_UNINITIALIZED (0x90000022) */
    memset(px, 0, sizeof(px));
    ((DWORD *)px)[0] = psz;
    ((DWORD *)px)[3] = 2u;
    HANDLE hPhone = NULL;
    ver = 0x00020002u;
    CHECK(pPhoneInit(&hPhone, GetModuleHandleW(NULL), NULL, L"w1212p", &nd, &ver, px) == 0 && hPhone != NULL, "phoneInitializeExW");
    CHECK(pPhoneShut(hPhone) == 0, "phoneShutdown(hPhone)");
    CHECK((DWORD)pPhoneShut(NULL) == 0x90000022u, "phoneShutdown(NULL) after last shutdown -> PHONEERR_UNINITIALIZED");

    /* op 3: tapiRequestMakeCallW/A: NULL -> -4, empty -> 0 */
    CHECK(pMakeCallW(NULL, NULL, NULL, NULL) == -4, "tapiRequestMakeCallW(NULL) -> -4");
    CHECK(pMakeCallA(NULL, NULL, NULL, NULL) == -4, "tapiRequestMakeCallA(NULL) -> -4");
    CHECK(pMakeCallW(L"", NULL, NULL, NULL) == 0, "tapiRequestMakeCallW(empty) -> 0");
    CHECK(pMakeCallA("", NULL, NULL, NULL) == 0, "tapiRequestMakeCallA(empty) -> 0");

    /* op 3: tapiGetLocationInfoW unconfigured -> -16 (TAPIERR_REQUESTFAILED), then configured -> 0 */
    WCHAR cc[32] = L"", city[32] = L"";
    CHECK(pGetLocW(cc, city) == -16 && cc[0] == 0, "tapiGetLocationInfoW unconfigured -> -16");
    CHECK(pGetLocW(NULL, city) == -16 && pGetLocW(cc, NULL) == -16, "tapiGetLocationInfoW(NULL) unconfigured -> -16");
    CHECK(pLineSetLoc(hLine, 1) == 0, "lineSetCurrentLocation(1)");
    CHECK(pGetLocW(cc, city) == 0 && wcscmp(cc, L"1") == 0, "tapiGetLocationInfoW configured -> 0");
    ((DWORD *)tbuf)[0] = sizeof(tbuf);
    CHECK(pLineTransW(hLine, 0, 0x00020000u, L"+1 (425) 555-0100", 0, 0, tbuf) == 0, "lineTranslateAddressW configured -> 0");

    CHECK(pLineShut(hLine) == 0, "lineShutdown");
}

/* ---- 3. odbc32.dll & odbccp32.dll (sweep103 s103_tapi_odbc ops 5 & 9) ---- */
static void test_odbc(void)
{
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    HMODULE cp   = LoadLibraryA("odbccp32.dll");
    CHECK(odbc && cp, "load odbc32 & odbccp32");
    if (!odbc || !cp) return;

    short (WINAPI *pAlloc)(short, void *, void **) = GPA(odbc, "SQLAllocHandle");
    short (WINAPI *pFree)(short, void *)           = GPA(odbc, "SQLFreeHandle");
    short (WINAPI *pSetEnv)(void *, int32_t, void *, int32_t) = GPA(odbc, "SQLSetEnvAttr");
    short (WINAPI *pDrvW)(void *, uint16_t, WCHAR *, short, short *, WCHAR *, short, short *) = GPA(odbc, "SQLDriversW");
    short (WINAPI *pDrvA)(void *, uint16_t, char *, short, short *, char *, short, short *)   = GPA(odbc, "SQLDriversA");
    int   (WINAPI *pProfW)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, int, LPCWSTR) = GPA(cp, "SQLGetPrivateProfileStringW");
    int   (WINAPI *pProfA)(LPCSTR, LPCSTR, LPCSTR, LPSTR, int, LPCSTR)      = GPA(cp, "SQLGetPrivateProfileString");

    CHECK(pAlloc && pFree && pSetEnv && pDrvW && pDrvA && pProfW && pProfA, "resolve odbc exports");
    if (!pAlloc || !pFree || !pSetEnv || !pDrvW || !pDrvA || !pProfW || !pProfA) return;

    /* op 5: SQLDrivers SQL_FETCH_NEXT works on first call AND wraps after SQL_NO_DATA; x64=2 drivers, x86=4 drivers */
    void *henv = NULL;
    CHECK(pAlloc(1, NULL, &henv) == 0 && henv != NULL, "SQLAllocHandle(ENV)");
    CHECK(pSetEnv(henv, 200, (void *)(uintptr_t)3u, 0) == 0, "SQLSetEnvAttr(ODBC3)");

    WCHAR dw[256] = L"", aw[256] = L"";
    char  da[256] = "", aa[256] = "";
    short dlw = 0, alw = 0, dla = 0, ala = 0;
    CHECK(pDrvW(henv, 1 /* SQL_FETCH_NEXT */, dw, 256, &dlw, aw, 256, &alw) == 0 && dlw > 0, "SQLDriversW first FETCH_NEXT -> 0");
    CHECK(pDrvA(henv, 1 /* SQL_FETCH_NEXT */, da, 256, &dla, aa, 256, &ala) == 0 && dla > 0, "SQLDriversA second FETCH_NEXT -> 0");
    if (sizeof(void *) == 8) {
        CHECK(pDrvW(henv, 1, dw, 4, &dlw, aw, 4, &alw) == 100, "x64 3rd FETCH_NEXT -> SQL_NO_DATA (100)");
        CHECK(pDrvA(henv, 1, da, 4, &dla, aa, 4, &ala) == 1 && dla > 0, "x64 4th FETCH_NEXT wraps -> 1");
    } else {
        CHECK(pDrvW(henv, 1, dw, 4, &dlw, aw, 4, &alw) == 1 && dlw > 0, "x86 3rd FETCH_NEXT -> 1");
        CHECK(pDrvA(henv, 1, da, 4, &dla, aa, 4, &ala) == 1 && dla > 0, "x86 4th FETCH_NEXT -> 1");
        CHECK(pDrvW(henv, 1, dw, 4, &dlw, aw, 4, &alw) == 100, "x86 5th FETCH_NEXT -> SQL_NO_DATA (100)");
    }
    CHECK(pFree(1, henv) == 0, "SQLFreeHandle(ENV)");

    /* op 9: SQLGetPrivateProfileStringW/A with nonexistent full path returns default value */
    WCHAR tmpw[MAX_PATH], iniw[MAX_PATH + 32], bw[64] = L"";
    char  tmpa[MAX_PATH], inia[MAX_PATH + 32], ba[64] = "";
    GetTempPathW(MAX_PATH, tmpw);
    GetTempPathA(MAX_PATH, tmpa);
    _snwprintf(iniw, MAX_PATH + 32, L"%sw1212_no.ini", tmpw);
    snprintf(inia, sizeof(inia), "%sw1212_no.ini", tmpa);
    CHECK(pProfW(L"Sec", L"Key", L"DefVal", bw, 64, iniw) == 6 && wcscmp(bw, L"DefVal") == 0, "SQLGetPrivateProfileStringW missing path -> DefVal");
    CHECK(pProfA("Sec", "Key", "DefVal", ba, 64, inia) == 6 && strcmp(ba, "DefVal") == 0, "SQLGetPrivateProfileStringA missing path -> DefVal");
}

/* ---- 4. mscms.dll (sweep103 s103_mscms_bth_query_ndde ops 1-3) ---- */
typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} W1212_PROFILE;

static void test_mscms(void)
{
    HMODULE m = LoadLibraryA("mscms.dll");
    CHECK(m != NULL, "load mscms.dll");
    if (!m) return;

    HANDLE  (WINAPI *pOpenW)(W1212_PROFILE *, DWORD, DWORD, DWORD) = GPA(m, "OpenColorProfileW");
    BOOL    (WINAPI *pWcsPU)(LPCWSTR, DWORD, PBOOL) = GPA(m, "WcsGetUsePerUserProfiles");
    HRESULT (WINAPI *pCplInit)(void) = GPA(m, "ColorCplInitialize");
    HRESULT (WINAPI *pCplUninit)(void) = GPA(m, "ColorCplUninitialize");
    HRESULT (WINAPI *pCplHasChg)(LPCWSTR, DWORD, PBOOL) = GPA(m, "ColorCplHasSystemWideAssociationListChanged");

    CHECK(pOpenW && pWcsPU && pCplInit && pCplUninit && pCplHasChg, "resolve mscms exports");
    if (!pOpenW || !pWcsPU || !pCplInit || !pCplUninit || !pCplHasChg) return;

    /* op 1: missing parent dir / unmounted drive -> ERROR_PATH_NOT_FOUND (3); missing file in existing dir -> ERROR_FILE_NOT_FOUND (2) */
    WCHAR bad_dir[] = L"C:\\w1212_no_such_dir\\prof.icc";
    W1212_PROFILE pr = { 1, bad_dir, (DWORD)sizeof(bad_dir) };
    SetLastError(0);
    CHECK(pOpenW(&pr, 1, FILE_SHARE_READ, OPEN_EXISTING) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND,
          "OpenColorProfileW missing parent dir -> GLE 3");
    WCHAR bad_drv[] = L"Q:\\w1212_no_such_drive\\prof.icc";
    pr.pProfileData = bad_drv;
    pr.cbDataSize = (DWORD)sizeof(bad_drv);
    SetLastError(0);
    CHECK(pOpenW(&pr, 1, FILE_SHARE_READ, OPEN_EXISTING) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND,
          "OpenColorProfileW unmounted drive -> GLE 3");
    WCHAR tmpw[MAX_PATH], bad_f[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmpw);
    _snwprintf(bad_f, MAX_PATH + 32, L"%sw1212_no_such.icc", tmpw);
    pr.pProfileData = bad_f;
    pr.cbDataSize = (DWORD)((wcslen(bad_f) + 1) * sizeof(WCHAR));
    SetLastError(0);
    CHECK(pOpenW(&pr, 1, FILE_SHARE_READ, OPEN_EXISTING) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OpenColorProfileW missing file in existing dir -> GLE 2");

    /* op 2: WcsGetUsePerUserProfiles unconfigured device -> TRUE + GLE ERROR_FILE_NOT_FOUND (2) */
    BOOL pu = TRUE;
    SetLastError(0);
    CHECK(pWcsPU(L"DISPLAY_W1212", 0x6D6E7472u, &pu) == TRUE && pu == FALSE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "WcsGetUsePerUserProfiles unconfigured -> TRUE + GLE 2");

    /* op 3: ColorCplInitialize returns S_FALSE when COM STA already initialized; HasSystemWideAssociationListChanged -> 0x80070002 */
    HRESULT hr_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr_co), "CoInitializeEx");
    CHECK(pCplInit() == S_FALSE, "ColorCplInitialize when STA active -> S_FALSE (1)");
    BOOL chg = TRUE;
    CHECK(pCplHasChg(L"DISPLAY_W1212", 0x6D6E7472u, &chg) == (HRESULT)0x80070002u,
          "ColorCplHasSystemWideAssociationListChanged unconfigured -> 0x80070002");
    CHECK(pCplUninit() == S_OK, "ColorCplUninitialize -> S_OK");
    if (SUCCEEDED(hr_co)) CoUninitialize();
}

/* ---- 5. bthprops.cpl (sweep103 s103_mscms_bth_query_ndde ops 4-5) ---- */
typedef struct {
    DWORD  dwSize;
    BOOL   fReturnAuthenticated;
    BOOL   fReturnRemembered;
    BOOL   fReturnUnknown;
    BOOL   fReturnConnected;
    BOOL   fIssueInquiry;
    UCHAR  cTimeoutMultiplier;
    HANDLE hRadio;
} W1212_BTH_SEARCH;

static void test_bthprops(void)
{
    HMODULE m = LoadLibraryA("bthprops.cpl");
    CHECK(m != NULL, "load bthprops.cpl");
    if (!m) return;

    DWORD (WINAPI *pImg)(const ULONG *) = GPA(m, "BluetoothMapClassOfDeviceToImageIndex");
    DWORD (WINAPI *pStr)(const ULONG *) = GPA(m, "BluetoothMapClassOfDeviceToString");
    HANDLE (WINAPI *pFindDev)(const W1212_BTH_SEARCH *, void *) = GPA(m, "BluetoothFindFirstDevice");

    CHECK(pImg && pStr && pFindDev, "resolve bthprops exports");
    if (!pImg || !pStr || !pFindDev) return;

    /* op 4: @4 single-pointer stdcall ABI + AV on NULL or non-pointer ULONG value */
    ULONG cod = 0x000540u;
    CHECK(pImg(&cod) > 0 && pStr(&cod) > 0, "BluetoothMapClassOfDeviceToImageIndex/String valid ptr");
    EXPECT_AV("BluetoothMapClassOfDeviceToImageIndex(NULL)", pImg(NULL));
    EXPECT_AV("BluetoothMapClassOfDeviceToImageIndex(raw int)", pImg((const ULONG *)(uintptr_t)0x000540u));
    EXPECT_AV("BluetoothMapClassOfDeviceToString(NULL)", pStr(NULL));
    EXPECT_AV("BluetoothMapClassOfDeviceToString(raw int)", pStr((const ULONG *)(uintptr_t)0x000540u));

    /* op 5: BluetoothFindFirstDevice no radio -> NULL + GLE ERROR_INVALID_HANDLE (6) */
    W1212_BTH_SEARCH sp;
    memset(&sp, 0, sizeof(sp));
    sp.dwSize = sizeof(sp);
    sp.fReturnAuthenticated = TRUE;
    BYTE dinfo[560];
    memset(dinfo, 0, sizeof(dinfo));
    *(DWORD *)dinfo = sizeof(dinfo);
    SetLastError(0);
    CHECK(pFindDev(&sp, dinfo) == NULL && GetLastError() == ERROR_INVALID_HANDLE,
          "BluetoothFindFirstDevice no radio -> GLE 6");
    sp.fIssueInquiry = TRUE;
    sp.cTimeoutMultiplier = 200;
    SetLastError(0);
    CHECK(pFindDev(&sp, dinfo) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "BluetoothFindFirstDevice bad timeout -> GLE 87");
}

/* ---- 6. nddeapi.dll (sweep103 s103_mscms_bth_query_ndde op 8) ---- */
static void test_nddeapi(void)
{
    HMODULE m = LoadLibraryA("nddeapi.dll");
    CHECK(m != NULL, "load nddeapi.dll");
    if (!m) return;

    BOOL (WINAPI *pShW)(LPWSTR) = GPA(m, "NDdeIsValidShareNameW");
    BOOL (WINAPI *pShA)(LPSTR)  = GPA(m, "NDdeIsValidShareNameA");
    BOOL (WINAPI *pAtW)(LPWSTR) = GPA(m, "NDdeIsValidAppTopicListW");
    BOOL (WINAPI *pAtA)(LPSTR)  = GPA(m, "NDdeIsValidAppTopicListA");
    CHECK(pShW && pShA && pAtW && pAtA, "resolve nddeapi exports");
    if (!pShW || !pShA || !pAtW || !pAtA) return;

    WCHAR wsh[] = L"Share1$";
    char  ash[] = "Share1$";
    WCHAR wat[] = L"App|Topic\0";
    char  aat[] = "App|Topic\0";
    CHECK(pShW(wsh) == FALSE && pShA(ash) == FALSE, "NDdeIsValidShareNameW/A -> FALSE");
    CHECK(pAtW(wat) == FALSE && pAtA(aat) == FALSE, "NDdeIsValidAppTopicListW/A -> FALSE");
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, w1212_veh);

    test_rasapi32();
    test_tapi32();
    test_odbc();
    test_mscms();
    test_bthprops();
    test_nddeapi();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("WAVE_1212 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1212 OK\n");
    return 0;
}
