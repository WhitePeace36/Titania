/*
 * Wave 967 regression test: Sweep Pack 18 Win11 10.0.26100 behavioral parity
 * across DNS, IPHlpApi, WinHTTP, WinINet, SSPI, Services, WTS, Power & Volume.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define GLE_SENTINEL 0x55AA1234u

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); fails++; } } while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

typedef struct {
    DWORD Format;
    BYTE  Raw[544];
} W967_NET_ADDRESS_INFO;

typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;     DWORD dwSchemeLength;   int nScheme;
    LPWSTR lpszHostName;   DWORD dwHostNameLength; WORD nPort;
    LPWSTR lpszUserName;   DWORD dwUserNameLength;
    LPWSTR lpszPassword;   DWORD dwPasswordLength;
    LPWSTR lpszUrlPath;    DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo;  DWORD dwExtraInfoLength;
} W967_URL_COMPONENTSW;

typedef struct {
    DWORD  dwStructSize;
    LPSTR  lpszScheme;     DWORD dwSchemeLength;   int nScheme;
    LPSTR  lpszHostName;   DWORD dwHostNameLength; WORD nPort;
    LPSTR  lpszUserName;   DWORD dwUserNameLength;
    LPSTR  lpszPassword;   DWORD dwPasswordLength;
    LPSTR  lpszUrlPath;    DWORD dwUrlPathLength;
    LPSTR  lpszExtraInfo;  DWORD dwExtraInfoLength;
} W967_URL_COMPONENTSA;

typedef struct { ULONG_PTR lo, hi; } W967_SECHANDLE;

static void test_dns(void)
{
    typedef LONG (WINAPI *fn_DVNW)(PCWSTR, int);
    typedef LONG (WINAPI *fn_DVNA)(PCSTR, int);
    fn_DVNW pW = (fn_DVNW)gpa("dnsapi.dll", "DnsValidateName_W");
    fn_DVNA pA = (fn_DVNA)gpa("dnsapi.dll", "DnsValidateName_A");
    CHECK(pW && pA, "dns exports");
    if (!pW || !pA) return;

    CHECK(pW(L"*.example.com", 4) == 0, "wild1 ok");
    CHECK(pW(L"*.*.example.com", 4) == 9560, "wild2 -> DNS_ERROR_INVALID_NAME_CHAR");
    CHECK(pW(L"*.a*.example.com", 4) == 9560, "wild embedded star -> 9560");
    CHECK(pW(L"example.com", 6) == 0, "fmt 6 accepted");
    CHECK(pW(L"example.com", 99) == ERROR_INVALID_PARAMETER, "fmt 99 -> 87");
    CHECK(pW(L"example.com", -1) == ERROR_INVALID_PARAMETER, "fmt -1 -> 87");
    CHECK(pA("example.com", 99) == ERROR_INVALID_PARAMETER, "A fmt 99 -> 87");
    CHECK(pA("*.*.example.com", 4) == 9560, "A wild2 -> 9560");
}

static void test_iphlpapi(void)
{
    typedef DWORD (WINAPI *fn_GAI)(PVOID, PULONG);
    typedef DWORD (WINAPI *fn_GIE)(PVOID);
    typedef DWORD (WINAPI *fn_PNS)(PCWSTR, DWORD, W967_NET_ADDRESS_INFO *, USHORT *, BYTE *);
    fn_GAI pGAI = (fn_GAI)gpa("iphlpapi.dll", "GetAdaptersInfo");
    fn_GIE pGIE = (fn_GIE)gpa("iphlpapi.dll", "GetIfEntry");
    fn_PNS pPNS = (fn_PNS)gpa("iphlpapi.dll", "ParseNetworkString");
    CHECK(pGAI && pGIE && pPNS, "iphlpapi exports");
    if (!pGAI || !pGIE || !pPNS) return;

    ULONG sz = 0;
    SetLastError(GLE_SENTINEL);
    DWORD r = pGAI(NULL, &sz);
    CHECK((r == ERROR_BUFFER_OVERFLOW || r == ERROR_NO_DATA) && GetLastError() == 0, "GetAdaptersInfo clears GLE");

    BYTE mib[1024];
    memset(mib, 0, sizeof mib);
    DWORD badidx = 0xFFFFFFFFu;
    memcpy(mib + 512, &badidx, 4);
    SetLastError(GLE_SENTINEL);
    CHECK(pGIE(mib) == ERROR_FILE_NOT_FOUND && GetLastError() == 0, "GetIfEntry bad idx -> 2");

    W967_NET_ADDRESS_INFO ni;
    USHORT port = 0xFFFFu;
    BYTE pfx = 0xFFu;
    memset(&ni, 0, sizeof ni);
    SetLastError(GLE_SENTINEL);
    CHECK(pPNS(L"256.0.0.1", 0x3FFu, &ni, &port, &pfx) == 0 && ni.Format == 1 && port == 0 && GetLastError() == GLE_SENTINEL,
          "ParseNetworkString(256.0.0.1) -> DNS name");
    memset(&ni, 0, sizeof ni);
    port = 0xFFFFu;
    CHECK(pPNS(L"10.1", 0x3FFu, &ni, &port, &pfx) == 0 && ni.Format == 1 && port == 0,
          "ParseNetworkString(10.1) -> DNS name");
    memset(&ni, 0, sizeof ni);
    SetLastError(GLE_SENTINEL);
    CHECK(pPNS(L"", 0x3FFu, &ni, &port, &pfx) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER,
          "ParseNetworkString(empty) -> 87 + GLE 87");
}

static void test_winhttp(void)
{
    typedef PVOID (WINAPI *fn_Open)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
    typedef PVOID (WINAPI *fn_Conn)(PVOID, PCWSTR, WORD, DWORD);
    typedef PVOID (WINAPI *fn_Req)(PVOID, PCWSTR, PCWSTR, PCWSTR, PCWSTR, PCWSTR *, DWORD);
    typedef BOOL  (WINAPI *fn_AddH)(PVOID, PCWSTR, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_QOpt)(PVOID, DWORD, LPVOID, LPDWORD);
    typedef BOOL  (WINAPI *fn_Close)(PVOID);
    typedef BOOL  (WINAPI *fn_TTS)(PCWSTR, SYSTEMTIME *);

    fn_Open  pOpen  = (fn_Open)gpa("winhttp.dll", "WinHttpOpen");
    fn_Conn  pConn  = (fn_Conn)gpa("winhttp.dll", "WinHttpConnect");
    fn_Req   pReq   = (fn_Req)gpa("winhttp.dll", "WinHttpOpenRequest");
    fn_AddH  pAddH  = (fn_AddH)gpa("winhttp.dll", "WinHttpAddRequestHeaders");
    fn_QOpt  pQOpt  = (fn_QOpt)gpa("winhttp.dll", "WinHttpQueryOption");
    fn_Close pClose = (fn_Close)gpa("winhttp.dll", "WinHttpCloseHandle");
    fn_TTS   pTTS   = (fn_TTS)gpa("winhttp.dll", "WinHttpTimeToSystemTime");
    CHECK(pOpen && pConn && pReq && pAddH && pQOpt && pClose && pTTS, "winhttp exports");
    if (!pOpen || !pConn || !pReq || !pAddH || !pQOpt || !pClose || !pTTS) return;

    PVOID s = pOpen(L"W967/1.0", 1, NULL, NULL, 0);
    CHECK(s != NULL, "WinHttpOpen");
    SetLastError(GLE_SENTINEL);
    PVOID c = pConn(s, L"example.invalid", 80, 0);
    CHECK(c != NULL && GetLastError() == 0, "WinHttpConnect clears GLE");
    SetLastError(GLE_SENTINEL);
    PVOID r = pReq(c, L"GET", L"/", NULL, NULL, NULL, 0);
    CHECK(r != NULL && GetLastError() == 0, "WinHttpOpenRequest clears GLE");

    SetLastError(GLE_SENTINEL);
    CHECK(!pAddH(r, L"InvalidHeaderNoColon\r\n", (DWORD)-1, 0x20000000u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpAddRequestHeaders no colon -> 87");
    SetLastError(GLE_SENTINEL);
    CHECK(!pAddH(r, L"", (DWORD)-1, 0x20000000u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpAddRequestHeaders empty -> 87");

    DWORD v = 0, bl = sizeof v;
    SetLastError(GLE_SENTINEL);
    CHECK(!pQOpt(r, 99999u, &v, &bl) && GetLastError() == ERROR_INVALID_PARAMETER,
          "WinHttpQueryOption bad opt on handle -> 87");

    SYSTEMTIME st;
    memset(&st, 0, sizeof st);
    SetLastError(GLE_SENTINEL);
    CHECK(pTTS(L"", &st) && GetLastError() == 0 && st.wYear >= 2024, "WinHttpTimeToSystemTime(empty) -> TRUE + UTC");
    SetLastError(GLE_SENTINEL);
    CHECK(!pTTS(L"not a date", &st) && GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpTimeToSystemTime(garbage) -> 87");

    pClose(r); pClose(c); pClose(s);
}

static void test_wininet(void)
{
    typedef PVOID (WINAPI *fn_IO)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
    typedef PVOID (WINAPI *fn_IC)(PVOID, PCWSTR, WORD, PCWSTR, PCWSTR, DWORD, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_ICH)(PVOID);
    typedef BOOL  (WINAPI *fn_IQO)(PVOID, DWORD, LPVOID, LPDWORD);
    typedef BOOL  (WINAPI *fn_ISO)(PVOID, DWORD, LPVOID, DWORD);
    typedef BOOL  (WINAPI *fn_ICW)(W967_URL_COMPONENTSW *, DWORD, LPWSTR, LPDWORD);
    typedef BOOL  (WINAPI *fn_ICA)(W967_URL_COMPONENTSA *, DWORD, LPSTR, LPDWORD);
    typedef BOOL  (WINAPI *fn_CMBW)(PCWSTR, PCWSTR, LPWSTR, LPDWORD, DWORD);
    typedef BOOL  (WINAPI *fn_CMBA)(PCSTR, PCSTR, LPSTR, LPDWORD, DWORD);
    typedef DWORD (WINAPI *fn_SC)(PCWSTR, PCWSTR, PCWSTR, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_GC)(PCWSTR, PCWSTR, LPWSTR, LPDWORD, DWORD, LPVOID);

    fn_IO   pOpen  = (fn_IO)gpa("wininet.dll", "InternetOpenW");
    fn_IC   pConn  = (fn_IC)gpa("wininet.dll", "InternetConnectW");
    fn_ICH  pClose = (fn_ICH)gpa("wininet.dll", "InternetCloseHandle");
    fn_IQO  pQOpt  = (fn_IQO)gpa("wininet.dll", "InternetQueryOptionW");
    fn_ISO  pSOpt  = (fn_ISO)gpa("wininet.dll", "InternetSetOptionW");
    fn_ICW  pCrW   = (fn_ICW)gpa("wininet.dll", "InternetCreateUrlW");
    fn_ICA  pCrA   = (fn_ICA)gpa("wininet.dll", "InternetCreateUrlA");
    fn_CMBW pCbW   = (fn_CMBW)gpa("wininet.dll", "InternetCombineUrlW");
    fn_CMBA pCbA   = (fn_CMBA)gpa("wininet.dll", "InternetCombineUrlA");
    fn_SC   pSC    = (fn_SC)gpa("wininet.dll", "InternetSetCookieExW");
    fn_GC   pGC    = (fn_GC)gpa("wininet.dll", "InternetGetCookieExW");
    CHECK(pOpen && pConn && pClose && pQOpt && pSOpt && pCrW && pCrA && pCbW && pCbA && pSC && pGC, "wininet exports");
    if (!pOpen || !pConn || !pClose || !pQOpt || !pSOpt || !pCrW || !pCrA || !pCbW || !pCbA || !pSC || !pGC) return;

    PVOID h = pOpen(L"W967/1.0", 1, NULL, NULL, 0);
    CHECK(h != NULL, "InternetOpenW");
    SetLastError(GLE_SENTINEL);
    PVOID c = pConn(h, L"example.invalid", 80, NULL, NULL, 3, 0, 0);
    CHECK(c != NULL && GetLastError() == 0, "InternetConnectW clears GLE");
    if (c) pClose(c);

    DWORD val = 7777u, bl = sizeof val;
    SetLastError(GLE_SENTINEL);
    CHECK(!pQOpt(h, 99999u, &val, &bl) && GetLastError() == ERROR_INVALID_PARAMETER, "InternetQueryOptionW bad opt -> 87");
    SetLastError(GLE_SENTINEL);
    CHECK(pSOpt(h, 2, &val, sizeof val) && GetLastError() == 0, "InternetSetOptionW ok clears GLE");
    SetLastError(GLE_SENTINEL);
    CHECK(!pSOpt(h, 99999u, &val, sizeof val) && GetLastError() == 12009, "InternetSetOptionW bad opt -> 12009");
    pClose(h);

    W967_URL_COMPONENTSW ucw; memset(&ucw, 0, sizeof ucw);
    ucw.dwStructSize = sizeof ucw; ucw.nScheme = 3;
    ucw.lpszHostName = (LPWSTR)L"example.com"; ucw.dwHostNameLength = 11;
    ucw.nPort = 80; ucw.lpszUrlPath = (LPWSTR)L"/x"; ucw.dwUrlPathLength = 2;
    WCHAR wout[128]; DWORD wlen = 128;
    SetLastError(GLE_SENTINEL);
    CHECK(pCrW(&ucw, 0, wout, &wlen) && GetLastError() == 0, "InternetCreateUrlW clears GLE");

    W967_URL_COMPONENTSA uca; memset(&uca, 0, sizeof uca);
    uca.dwStructSize = sizeof uca; uca.nScheme = 3;
    uca.lpszHostName = (LPSTR)"example.com"; uca.dwHostNameLength = 11;
    uca.nPort = 80; uca.lpszUrlPath = (LPSTR)"/a"; uca.dwUrlPathLength = 2;
    char aout[128]; DWORD alen = 128;
    SetLastError(GLE_SENTINEL);
    CHECK(pCrA(&uca, 0, aout, &alen) && GetLastError() == 0, "InternetCreateUrlA clears GLE");

    wlen = 128; SetLastError(GLE_SENTINEL);
    CHECK(pCbW(L"http://a.test/dir/p", L"../z", wout, &wlen, 0) && GetLastError() == 0, "InternetCombineUrlW clears GLE");
    alen = 128; SetLastError(GLE_SENTINEL);
    CHECK(pCbA("http://a.test/dir/p", "../z", aout, &alen, 0) && GetLastError() == 0, "InternetCombineUrlA clears GLE");

    SetLastError(GLE_SENTINEL);
    CHECK(pSC(L"http://w967.invalid/", L"k", L"v", 0, 0) == 1 && GetLastError() == 0, "InternetSetCookieExW clears GLE");
    DWORD clen = 0; SetLastError(GLE_SENTINEL);
    CHECK(pGC(L"http://w967.invalid/", NULL, NULL, &clen, 0, NULL) && GetLastError() == 0 && clen > 0, "InternetGetCookieExW size clears GLE");
    clen = 128; SetLastError(GLE_SENTINEL);
    CHECK(pGC(L"http://w967.invalid/", NULL, wout, &clen, 0, NULL) && GetLastError() == 0, "InternetGetCookieExW val clears GLE");
}

static void test_sspi_svc_wts_pwr_vol(void)
{
    /* SSPI */
    typedef LONG (WINAPI *fn_ACHW)(LPWSTR, LPWSTR, ULONG, PLUID, PVOID, PVOID, PVOID, W967_SECHANDLE *, PLARGE_INTEGER);
    typedef LONG (WINAPI *fn_ACHA)(LPSTR, LPSTR, ULONG, PLUID, PVOID, PVOID, PVOID, W967_SECHANDLE *, PLARGE_INTEGER);
    typedef BOOLEAN (WINAPI *fn_GUNEW)(int, LPWSTR, PULONG);
    typedef BOOLEAN (WINAPI *fn_GUNEA)(int, LPSTR, PULONG);
    fn_ACHW  pACHW  = (fn_ACHW)gpa("secur32.dll", "AcquireCredentialsHandleW");
    fn_ACHA  pACHA  = (fn_ACHA)gpa("secur32.dll", "AcquireCredentialsHandleA");
    fn_GUNEW pGUNEW = (fn_GUNEW)gpa("secur32.dll", "GetUserNameExW");
    fn_GUNEA pGUNEA = (fn_GUNEA)gpa("secur32.dll", "GetUserNameExA");
    CHECK(pACHW && pACHA && pGUNEW && pGUNEA, "sspi exports");
    if (pACHW && pACHA && pGUNEW && pGUNEA) {
        W967_SECHANDLE ch = { 0, 0 };
        LARGE_INTEGER exp = { .QuadPart = 0 };
        SetLastError(GLE_SENTINEL);
        CHECK((DWORD)pACHW(NULL, (LPWSTR)L"NTLM", 0, NULL, NULL, NULL, NULL, &ch, &exp) == 0x80090302u && GetLastError() == 1,
              "AcquireCredentialsHandleW(NTLM, 0) -> SEC_E_UNSUPPORTED_FUNCTION + GLE 1");
        SetLastError(GLE_SENTINEL);
        CHECK((DWORD)pACHA(NULL, (LPSTR)"NTLM", 0, NULL, NULL, NULL, NULL, &ch, &exp) == 0x80090302u && GetLastError() == 1,
              "AcquireCredentialsHandleA(NTLM, 0) -> SEC_E_UNSUPPORTED_FUNCTION + GLE 1");

        WCHAR ub[128]; ULONG sz = 128;
        CHECK(!pGUNEW(99, ub, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUserNameExW(99) -> 87");
        CHECK(!pGUNEW(-1, ub, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUserNameExW(-1) -> 87");
        CHECK(!pGUNEW(13, ub, &sz) && GetLastError() == 1332, "GetUserNameExW(13) -> ERROR_NONE_MAPPED");
        char ab[128]; sz = 128;
        CHECK(!pGUNEA(99, ab, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "GetUserNameExA(99) -> 87");
    }

    /* Services */
    typedef PVOID (WINAPI *fn_OSCM)(PCWSTR, PCWSTR, DWORD);
    typedef PVOID (WINAPI *fn_OSVC)(PVOID, PCWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_CSH)(PVOID);
    fn_OSCM pOSCM = (fn_OSCM)gpa("advapi32.dll", "OpenSCManagerW");
    fn_OSVC pOSVC = (fn_OSVC)gpa("advapi32.dll", "OpenServiceW");
    fn_CSH  pCSH  = (fn_CSH)gpa("advapi32.dll", "CloseServiceHandle");
    if (pOSCM && pOSVC && pCSH) {
        PVOID scm = pOSCM(NULL, NULL, 1);
        CHECK(scm != NULL, "OpenSCManagerW");
        if (scm) {
            SetLastError(GLE_SENTINEL);
            PVOID ev = pOSVC(scm, L"EventLog", 4);
            CHECK(ev != NULL && GetLastError() == 0, "OpenServiceW clears GLE");
            if (ev) pCSH(ev);
            SetLastError(GLE_SENTINEL);
            CHECK(pOSVC(scm, L"EventLog", 0) == NULL && GetLastError() == ERROR_ACCESS_DENIED, "OpenServiceW acc=0 -> 5");
            pCSH(scm);
        }
    }

    /* WTS */
    typedef BOOL (WINAPI *fn_WES)(HANDLE, DWORD, DWORD, PVOID *, DWORD *);
    typedef BOOL (WINAPI *fn_WQW)(HANDLE, DWORD, int, LPWSTR *, DWORD *);
    typedef BOOL (WINAPI *fn_WQA)(HANDLE, DWORD, int, LPSTR *, DWORD *);
    typedef void (WINAPI *fn_WFM)(PVOID);
    fn_WES pWES = (fn_WES)gpa("wtsapi32.dll", "WTSEnumerateSessionsW");
    fn_WQW pWQW = (fn_WQW)gpa("wtsapi32.dll", "WTSQuerySessionInformationW");
    fn_WQA pWQA = (fn_WQA)gpa("wtsapi32.dll", "WTSQuerySessionInformationA");
    fn_WFM pWFM = (fn_WFM)gpa("wtsapi32.dll", "WTSFreeMemory");
    if (pWES && pWQW && pWQA && pWFM) {
        PVOID info = NULL; DWORD cnt = 0;
        SetLastError(GLE_SENTINEL);
        CHECK(pWES(NULL, 0, 1, &info, &cnt) && cnt > 0 && GetLastError() == 0, "WTSEnumerateSessionsW clears GLE");
        if (info) pWFM(info);
        SetLastError(GLE_SENTINEL);
        CHECK(!pWES(NULL, 0, 1, NULL, &cnt) && GetLastError() == ERROR_INVALID_USER_BUFFER, "WTSEnumerateSessionsW null out -> 1784");

        LPWSTR wbuf = NULL; DWORD b = 0;
        SetLastError(GLE_SENTINEL);
        CHECK(pWQW(NULL, (DWORD)-1, 14, &wbuf, &b) && GetLastError() == 0 && b == 24 && wbuf != NULL, "WTSClientAddress W");
        if (wbuf) pWFM(wbuf);
        LPSTR abuf = NULL; b = 0;
        CHECK(pWQA(NULL, (DWORD)-1, 14, &abuf, &b) && b == 24 && abuf != NULL, "WTSClientAddress A");
        if (abuf) pWFM(abuf);
    }

    /* Power */
    typedef LONG (WINAPI *fn_CNPI)(int, PVOID, ULONG, PVOID, ULONG);
    fn_CNPI pCNPI = (fn_CNPI)gpa("powrprof.dll", "CallNtPowerInformation");
    fn_CNPI pNTPI = (fn_CNPI)gpa("ntdll.dll", "NtPowerInformation");
    if (pCNPI && pNTPI) {
        BYTE ob[128];
        SetLastError(GLE_SENTINEL);
        CHECK((DWORD)pCNPI(4, NULL, 0, ob, sizeof ob) == 0 && GetLastError() == 0, "CallNtPowerInformation(4) ok + GLE 0");
        SetLastError(GLE_SENTINEL);
        CHECK((DWORD)pCNPI(4, NULL, 0, ob, 0) == 0xC000000Du && GetLastError() == 0, "CallNtPowerInformation(4, sz=0) -> INVALID_PARAM");
        SetLastError(GLE_SENTINEL);
        CHECK((DWORD)pCNPI(4, NULL, 0, NULL, sizeof ob) == 0xC000000Du && GetLastError() == 0, "CallNtPowerInformation(4, NULL) -> INVALID_PARAM");
        SetLastError(GLE_SENTINEL);
        CHECK((DWORD)pNTPI(4, NULL, 0, ob, sizeof ob) == 0 && GetLastError() == GLE_SENTINEL, "NtPowerInformation leaves GLE unchanged");
    }

    /* Volume */
    WCHAR buf[MAX_PATH];
    char abuf[MAX_PATH];
    SetLastError(GLE_SENTINEL);
    CHECK(QueryDosDeviceW(L"", buf, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "QueryDosDeviceW(empty) -> 6");
    SetLastError(GLE_SENTINEL);
    CHECK(QueryDosDeviceA("", abuf, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "QueryDosDeviceA(empty) -> 6");
    SetLastError(GLE_SENTINEL);
    CHECK(QueryDosDeviceA("C:", NULL, 64) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "QueryDosDeviceA(NULL out, 64) safe");
    SetLastError(GLE_SENTINEL);
    CHECK(QueryDosDeviceW((LPCWSTR)(uintptr_t)0x1000u, buf, MAX_PATH) == 0 && GetLastError() == ERROR_NOACCESS, "QueryDosDeviceW(bad name) -> 998");
    SetLastError(GLE_SENTINEL);
    CHECK(QueryDosDeviceA((LPCSTR)(uintptr_t)0x1000u, abuf, MAX_PATH) == 0 && GetLastError() == ERROR_NOACCESS, "QueryDosDeviceA(bad name) -> 998");
    {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
        if (ro) {
            SetLastError(GLE_SENTINEL);
            CHECK(QueryDosDeviceW(L"C:", (LPWSTR)ro, 256) == 0 && GetLastError() == ERROR_NOACCESS, "QueryDosDeviceW(RO out) -> 998");
            SetLastError(GLE_SENTINEL);
            CHECK(QueryDosDeviceA("C:", (LPSTR)ro, 256) == 0 && GetLastError() == ERROR_NOACCESS, "QueryDosDeviceA(RO out) -> 998");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
    SetLastError(GLE_SENTINEL);
    CHECK(!GetVolumePathNameW(L"", buf, MAX_PATH) && GetLastError() == ERROR_INVALID_NAME, "GetVolumePathNameW(empty) -> 123");
    SetLastError(GLE_SENTINEL);
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", buf, MAX_PATH) && GetLastError() == ERROR_MORE_DATA, "GetVolumeNameForVolumeMountPointW GLE 234");
    WCHAR pbuf[MAX_PATH]; DWORD rlen = 0;
    SetLastError(GLE_SENTINEL);
    CHECK(GetVolumePathNamesForVolumeNameW(buf, pbuf, MAX_PATH, &rlen) && GetLastError() == ERROR_MORE_DATA, "GetVolumePathNamesForVolumeNameW GLE 234");
    SetLastError(GLE_SENTINEL);
    CHECK(!GetVolumeInformationW(L"C:\\__no_such_967__\\", NULL, 0, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "GetVolumeInformationW missing leaf -> 2");
    SetLastError(GLE_SENTINEL);
    CHECK(!GetVolumeInformationW(L"C:\\__no_such_dir_967__\\sub\\", NULL, 0, NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_PATH_NOT_FOUND,
          "GetVolumeInformationW missing parent -> 3");
}

int main(void)
{
    test_dns();
    test_iphlpapi();
    test_winhttp();
    test_wininet();
    test_sspi_svc_wts_pwr_vol();
    if (fails) {
        printf("WAVE_967 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_967 OK\n");
    return 0;
}
