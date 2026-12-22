/*
 * Regression test for Win11 10.0.26100.34034 parity bugs found by the stateful
 * sequence fuzzers on real Windows 11 CI:
 *   1. WinHttp: WinHttpQueryOption initializes WinHttp's handle table so
 *      subsequent NULL-handle WinHttpCloseHandle / WinHttpAddRequestHeaders /
 *      WinHttpConnect / WinHttpOpenRequest / WinHttpQueryHeaders /
 *      WinHttpQueryDataAvailable / WinHttpReadData return ERROR_INVALID_HANDLE (6)
 *      instead of 5023 / 12172 (while pre-init WinHttpCloseHandle(NULL) still
 *      returns ERROR_INVALID_STATE (5023)); plus WinHttpOpenRequest on a
 *      connection whose parent session was closed fails with
 *      ERROR_WINHTTP_OPERATION_CANCELLED (12017).
 *   2. WinINet: HttpQueryInfoW/A(NULL) returns ERROR_INTERNET_NOT_INITIALIZED (12172)
 *      before InternetOpen/InternetConnect, and ERROR_INVALID_HANDLE (6) once
 *      InternetConnectW(NULL, ...) initializes WinINet; InternetCloseHandle(NULL)
 *      returns ERROR_INVALID_HANDLE (6) even before init.
 *   3. ComCtl32: CreateWindowExW of common control classes (ListView, TreeView,
 *      TabControl, Toolbar) must not leak GLE=1410 (ERROR_CLASS_ALREADY_EXISTS).
 *   4. BCrypt: BCryptCreateHash / BCryptCreateMultiHash on a non-hash algorithm
 *      handle (AES) returns STATUS_NOT_SUPPORTED (0xC00000BB), matching
 *      BCryptGenerateSymmetricKey on a hash algorithm handle.
 *   5. MSI: MsiOpenDatabaseW / MsiGetSummaryInformationW sharing locks.
 *   6. Prntvpt: PTOpenProvider / PTOpenProviderEx check printer existence BEFORE
 *      schema version > 1 (nonexistent/empty printer returns 0x80070709 even
 *      when version == 2; valid printer with version == 2 returns 0x80040001).
 *   7. Cabinet FCI: FCICreate opens its scratch temp file via pfnfcigtf +
 *      pfnopen (failing with FCIERR_TEMP_FILE if either fails), and FCIDestroy
 *      closes + deletes the temp file.
 *   8. Trayicon: Shell_NotifyIconW parameter/window validation and lifecycle.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
#include <commctrl.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif
#ifndef ERROR_INVALID_STATE
#define ERROR_INVALID_STATE 5023UL
#endif
#ifndef ERROR_WINHTTP_NOT_INITIALIZED
#define ERROR_WINHTTP_NOT_INITIALIZED 12172UL
#endif
#ifndef ERROR_WINHTTP_INCORRECT_HANDLE_TYPE
#define ERROR_WINHTTP_INCORRECT_HANDLE_TYPE 12018UL
#endif
#ifndef ERROR_WINHTTP_OPERATION_CANCELLED
#define ERROR_WINHTTP_OPERATION_CANCELLED 12017UL
#endif
#ifndef ERROR_INTERNET_NOT_INITIALIZED
#define ERROR_INTERNET_NOT_INITIALIZED 12172UL
#endif

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef HINTERNET (WINAPI *pfn_InternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HINTERNET (WINAPI *pfn_InternetConnectW)(HINTERNET, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *pfn_HttpOpenRequestW)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pfn_HttpQueryInfoW)(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_HttpQueryInfoA)(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_InternetReadFile)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pfn_InternetCloseHandle)(HINTERNET);
typedef NTSTATUS (WINAPI *pfn_BCryptCreateMultiHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pfn_MsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pfn_MsiGetSummaryInformationW)(DWORD, LPCWSTR, UINT, DWORD *);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(DWORD);
typedef HRESULT (WINAPI *pfn_StgCreateDocfile)(LPCWSTR, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *pfn_PTOpenProvider)(PCWSTR, DWORD, HANDLE *);
typedef HRESULT (WINAPI *pfn_PTOpenProviderEx)(PCWSTR, DWORD, DWORD, HANDLE *, DWORD *);
typedef HRESULT (WINAPI *pfn_PTCloseProvider)(HANDLE);
typedef BOOL (WINAPI *pfn_GetDefaultPrinterW)(LPWSTR, LPDWORD);
typedef BOOL (WINAPI *pfn_Shell_NotifyIconW)(DWORD, const void *);

typedef struct { int oper; int type; BOOL error; } FCI_ERF_;
#ifndef _WIN64
#pragma pack(push, 4)
#endif
typedef struct {
    ULONG  cb;
    ULONG  cbFolderThresh;
    UINT   cbReserveCFHeader;
    UINT   cbReserveCFFolder;
    UINT   cbReserveCFData;
    int    iCab;
    int    iDisk;
    int    fFailOnIncompressible;
    USHORT setID;
    char   szDisk[256];
    char   szCab[256];
    char   szCabPath[256];
} FCI_CCAB_;
#ifndef _WIN64
#pragma pack(pop)
#endif
typedef void *(__cdecl *pfn_fci_alloc)(ULONG);
typedef void  (__cdecl *pfn_fci_free)(void *);
typedef int   (__cdecl *pfn_fci_fp)(FCI_CCAB_ *, char *, LONG, BOOL, void *);
typedef INT_PTR (__cdecl *pfn_fci_open)(char *, int, int, int *, void *);
typedef UINT  (__cdecl *pfn_fci_rw)(INT_PTR, void *, UINT, int *, void *);
typedef int   (__cdecl *pfn_fci_close)(INT_PTR, int *, void *);
typedef LONG  (__cdecl *pfn_fci_seek)(INT_PTR, LONG, int, int *, void *);
typedef int   (__cdecl *pfn_fci_del)(char *, int *, void *);
typedef BOOL  (__cdecl *pfn_fci_tmp)(char *, int, void *);
typedef void *(__cdecl *pfn_FCICreate)(FCI_ERF_ *, pfn_fci_fp, pfn_fci_alloc, pfn_fci_free,
                                       pfn_fci_open, pfn_fci_rw, pfn_fci_rw, pfn_fci_close,
                                       pfn_fci_seek, pfn_fci_del, pfn_fci_tmp, FCI_CCAB_ *, void *);
typedef BOOL  (__cdecl *pfn_FCIDestroy)(void *);

static void test_winhttp_parity(void)
{
    /* Pre-init: WinHttpCloseHandle(NULL) -> 5023, WinHttpAddRequestHeaders(NULL) -> 12172 */
    SetLastError(0);
    BOOL ok = WinHttpCloseHandle(NULL);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_STATE,
          "pre-init WinHttpCloseHandle(NULL) ok=%d gle=%lu exp=%lu",
          (int)ok, (unsigned long)gle, (unsigned long)ERROR_INVALID_STATE);

    SetLastError(0);
    ok = WinHttpAddRequestHeaders(NULL, L"X-Test: 1\r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_WINHTTP_NOT_INITIALIZED,
          "pre-init WinHttpAddRequestHeaders(NULL) ok=%d gle=%lu exp=%lu",
          (int)ok, (unsigned long)gle, (unsigned long)ERROR_WINHTTP_NOT_INITIALIZED);

    /* WinHttpQueryOption(NULL, ...) initializes WinHttp global handle table on Win11 */
    DWORD val = 0, vlen = sizeof(val);
    SetLastError(0);
    ok = WinHttpQueryOption(NULL, WINHTTP_OPTION_CONNECT_TIMEOUT, &val, &vlen);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE,
          "WinHttpQueryOption(NULL, CONNECT_TIMEOUT) ok=%d gle=%lu exp=%lu",
          (int)ok, (unsigned long)gle, (unsigned long)ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);

    /* Post-QueryOption (still before WinHttpOpen!): all NULL-handle calls -> ERROR_INVALID_HANDLE (6) */
    SetLastError(0);
    ok = WinHttpCloseHandle(NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpCloseHandle(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    SetLastError(0);
    ok = WinHttpAddRequestHeaders(NULL, L"X-Test: 1\r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpAddRequestHeaders(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    SetLastError(0);
    HINTERNET hc = WinHttpConnect(NULL, L"127.0.0.1", 80, 0);
    gle = GetLastError();
    CHECK(!hc && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpConnect(NULL) h=%p gle=%lu exp=6",
          (void *)hc, (unsigned long)gle);

    SetLastError(0);
    HINTERNET hr = WinHttpOpenRequest(NULL, L"GET", L"/", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    gle = GetLastError();
    CHECK(!hr && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpOpenRequest(NULL) h=%p gle=%lu exp=6",
          (void *)hr, (unsigned long)gle);

    DWORD sc = 0, sclen = sizeof(sc);
    SetLastError(0);
    ok = WinHttpQueryHeaders(NULL, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sclen, WINHTTP_NO_HEADER_INDEX);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpQueryHeaders(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    DWORD avail = 0, got = 0;
    char buf[16];
    SetLastError(0);
    ok = WinHttpQueryDataAvailable(NULL, &avail);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpQueryDataAvailable(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    SetLastError(0);
    ok = WinHttpReadData(NULL, buf, sizeof(buf), &got);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-QueryOption WinHttpReadData(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    /* Closed parent session: WinHttpOpenRequest on live child connect handle -> 12017 */
    HINTERNET sess = WinHttpOpen(L"TitaniaParity/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    CHECK(sess != NULL, "WinHttpOpen failed gle=%lu", (unsigned long)GetLastError());
    if (sess) {
        HINTERNET conn = WinHttpConnect(sess, L"127.0.0.1", 80, 0);
        CHECK(conn != NULL, "WinHttpConnect failed gle=%lu", (unsigned long)GetLastError());
        CHECK(WinHttpCloseHandle(sess), "WinHttpCloseHandle(sess) failed");
        if (conn) {
            SetLastError(0);
            HINTERNET req = WinHttpOpenRequest(conn, L"GET", L"/", NULL,
                                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
            gle = GetLastError();
            CHECK(!req && gle == ERROR_WINHTTP_OPERATION_CANCELLED,
                  "WinHttpOpenRequest(conn with closed sess) req=%p gle=%lu exp=%lu",
                  (void *)req, (unsigned long)gle, (unsigned long)ERROR_WINHTTP_OPERATION_CANCELLED);
            if (req) WinHttpCloseHandle(req);
            CHECK(WinHttpCloseHandle(conn), "WinHttpCloseHandle(conn) failed");
        }
    }
}

static void test_wininet_parity(void)
{
    HMODULE m = LoadLibraryA("wininet.dll");
    CHECK(m != NULL, "LoadLibraryA(wininet.dll) failed");
    if (!m) return;

    pfn_InternetOpenW pOpenW = (pfn_InternetOpenW)(void *)GetProcAddress(m, "InternetOpenW");
    pfn_InternetConnectW pConnW = (pfn_InternetConnectW)(void *)GetProcAddress(m, "InternetConnectW");
    pfn_HttpOpenRequestW pReqW = (pfn_HttpOpenRequestW)(void *)GetProcAddress(m, "HttpOpenRequestW");
    pfn_HttpQueryInfoW pQueryW = (pfn_HttpQueryInfoW)(void *)GetProcAddress(m, "HttpQueryInfoW");
    pfn_HttpQueryInfoA pQueryA = (pfn_HttpQueryInfoA)(void *)GetProcAddress(m, "HttpQueryInfoA");
    pfn_InternetReadFile pRead = (pfn_InternetReadFile)(void *)GetProcAddress(m, "InternetReadFile");
    pfn_InternetCloseHandle pClose = (pfn_InternetCloseHandle)(void *)GetProcAddress(m, "InternetCloseHandle");
    CHECK(pOpenW && pConnW && pReqW && pQueryW && pQueryA && pRead && pClose, "wininet exports missing");
    if (!pOpenW || !pConnW || !pReqW || !pQueryW || !pQueryA || !pRead || !pClose) return;

    /* Pre-init: InternetCloseHandle(NULL) -> 6, HttpQueryInfoW/A(NULL) -> 12172 */
    SetLastError(0);
    BOOL ok = pClose(NULL);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "pre-init InternetCloseHandle(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    DWORD sc = 0, len = sizeof(sc);
    SetLastError(0);
    ok = pQueryW(NULL, 19 | 0x20000000UL /* HTTP_QUERY_STATUS_CODE | FLAG_NUMBER */, &sc, &len, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INTERNET_NOT_INITIALIZED,
          "pre-init HttpQueryInfoW(NULL) ok=%d gle=%lu exp=%lu",
          (int)ok, (unsigned long)gle, (unsigned long)ERROR_INTERNET_NOT_INITIALIZED);

    len = sizeof(sc);
    SetLastError(0);
    ok = pQueryA(NULL, 19 | 0x20000000UL, &sc, &len, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INTERNET_NOT_INITIALIZED,
          "pre-init HttpQueryInfoA(NULL) ok=%d gle=%lu exp=%lu",
          (int)ok, (unsigned long)gle, (unsigned long)ERROR_INTERNET_NOT_INITIALIZED);

    /* InternetConnectW(NULL, ...) fails with 6 AND initializes WinINet global state */
    SetLastError(0);
    HINTERNET hc = pConnW(NULL, L"127.0.0.1", 80, NULL, NULL, 3 /* INTERNET_SERVICE_HTTP */, 0, 0);
    gle = GetLastError();
    CHECK(!hc && gle == ERROR_INVALID_HANDLE,
          "InternetConnectW(NULL) h=%p gle=%lu exp=6",
          (void *)hc, (unsigned long)gle);

    /* Post-InternetConnectW(NULL): HttpQueryInfoW/A(NULL) -> ERROR_INVALID_HANDLE (6) */
    len = sizeof(sc);
    SetLastError(0);
    ok = pQueryW(NULL, 19 | 0x20000000UL, &sc, &len, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-Connect HttpQueryInfoW(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    len = sizeof(sc);
    SetLastError(0);
    ok = pQueryA(NULL, 19 | 0x20000000UL, &sc, &len, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_HANDLE,
          "post-Connect HttpQueryInfoA(NULL) ok=%d gle=%lu exp=6",
          (int)ok, (unsigned long)gle);

    /* Unsent HTTP request: HttpQueryInfoW(STATUS_CODE|NUMBER) -> TRUE (0), InternetReadFile -> TRUE (got=0, GLE=0) */
    HINTERNET hOpen = pOpenW(L"TitaniaParity/1.0", 1 /* DIRECT */, NULL, NULL, 0);
    HINTERNET hConn = hOpen ? pConnW(hOpen, L"127.0.0.1", 80, NULL, NULL, 3 /* HTTP */, 0, 0) : NULL;
    HINTERNET hReq = hConn ? pReqW(hConn, L"GET", L"/ok", NULL, NULL, NULL, 0x84000000UL, 0) : NULL;
    CHECK(hReq != NULL, "unsent HttpOpenRequestW failed gle=%lu", (unsigned long)GetLastError());
    if (hReq) {
        sc = 999; len = sizeof(sc);
        SetLastError(99);
        ok = pQueryW(hReq, 19 | 0x20000000UL, &sc, &len, NULL);
        gle = GetLastError();
        CHECK(ok && sc == 0 && gle == 0, "unsent HttpQueryInfoW ok=%d sc=%lu gle=%lu", (int)ok, (unsigned long)sc, (unsigned long)gle);

        char rbuf[32];
        DWORD got = 123;
        SetLastError(99);
        ok = pRead(hReq, rbuf, sizeof(rbuf), &got);
        gle = GetLastError();
        CHECK(ok && got == 0 && gle == 0, "unsent InternetReadFile ok=%d got=%lu gle=%lu", (int)ok, (unsigned long)got, (unsigned long)gle);
        pClose(hReq);
    }
    if (hConn) pClose(hConn);
    if (hOpen) pClose(hOpen);
}

static void test_comctl32_gle_parity(void)
{
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES;
    SetLastError(0);
    CHECK(InitCommonControlsEx(&icc), "InitCommonControlsEx failed");
    CHECK(GetLastError() == 0, "InitCommonControlsEx leaked gle=%lu", (unsigned long)GetLastError());

    HWND host = CreateWindowExW(0, L"STATIC", L"ParityHost", WS_POPUP,
                                0, 0, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(host != NULL, "host CreateWindowExW failed gle=%lu", (unsigned long)GetLastError());
    if (!host) return;

    static const LPCWSTR classes[4] = {
        WC_LISTVIEWW, WC_TREEVIEWW, WC_TABCONTROLW, TOOLBARCLASSNAMEW
    };
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < 4; i++) {
            DWORD style = WS_CHILD | (i == 0 ? LVS_REPORT : 0);
            SetLastError(0);
            HWND ctrl = CreateWindowExW(0, classes[i], L"", style, 0, 0, 180, 120,
                                        host, NULL, GetModuleHandleW(NULL), NULL);
            DWORD gle = GetLastError();
            CHECK(ctrl != NULL && gle == 0,
                  "CtrlCreate[%d] round=%d hwnd=%p gle=%lu (must not leak 1410)",
                  i, round, (void *)ctrl, (unsigned long)gle);
            if (ctrl) DestroyWindow(ctrl);
        }
    }
    DestroyWindow(host);
}

static void test_bcrypt_parity(void)
{
    BCRYPT_ALG_HANDLE hAes = NULL, hSha = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&hAes, BCRYPT_AES_ALGORITHM, NULL, 0) == STATUS_SUCCESS && hAes,
          "BCryptOpenAlgorithmProvider(AES) failed");
    CHECK(BCryptOpenAlgorithmProvider(&hSha, BCRYPT_SHA256_ALGORITHM, NULL, 0) == STATUS_SUCCESS && hSha,
          "BCryptOpenAlgorithmProvider(SHA256) failed");

    if (hAes) {
        BCRYPT_HASH_HANDLE hh = (BCRYPT_HASH_HANDLE)(ULONG_PTR)0x1;
        NTSTATUS st = BCryptCreateHash(hAes, &hh, NULL, 0, NULL, 0, 0);
        CHECK(st == STATUS_NOT_SUPPORTED && hh == NULL,
              "BCryptCreateHash(AES) st=0x%08lx exp=0x%08lx hh=%p",
              (unsigned long)st, (unsigned long)STATUS_NOT_SUPPORTED, (void *)hh);

        HMODULE mb = GetModuleHandleA("bcrypt.dll");
        if (mb) {
            pfn_BCryptCreateMultiHash pMulti = (pfn_BCryptCreateMultiHash)(void *)GetProcAddress(mb, "BCryptCreateMultiHash");
            if (pMulti) {
                BCRYPT_HASH_HANDLE hm = (BCRYPT_HASH_HANDLE)(ULONG_PTR)0x1;
                st = pMulti(hAes, &hm, 2, NULL, 0, NULL, 0, 0);
                CHECK(st == STATUS_NOT_SUPPORTED && hm == NULL,
                      "BCryptCreateMultiHash(AES) st=0x%08lx exp=0x%08lx hm=%p",
                      (unsigned long)st, (unsigned long)STATUS_NOT_SUPPORTED, (void *)hm);
            }
        }
        BCryptCloseAlgorithmProvider(hAes, 0);
    }

    if (hSha) {
        BCRYPT_KEY_HANDLE hk = NULL;
        BYTE secret[16] = { 1, 2, 3, 4 };
        NTSTATUS st = BCryptGenerateSymmetricKey(hSha, &hk, NULL, 0, secret, sizeof(secret), 0);
        CHECK(st == STATUS_NOT_SUPPORTED && hk == NULL,
              "BCryptGenerateSymmetricKey(SHA256) st=0x%08lx exp=0x%08lx",
              (unsigned long)st, (unsigned long)STATUS_NOT_SUPPORTED);

        BCRYPT_HASH_HANDLE hh = NULL;
        st = BCryptCreateHash(hSha, &hh, NULL, 0, NULL, 0, 0);
        CHECK(st == STATUS_SUCCESS && hh != NULL,
              "BCryptCreateHash(SHA256) st=0x%08lx hh=%p", (unsigned long)st, (void *)hh);
        if (hh) BCryptDestroyHash(hh);

        st = BCryptCreateHash(NULL, &hh, NULL, 0, NULL, 0, 0);
        CHECK(st == STATUS_INVALID_HANDLE,
              "BCryptCreateHash(NULL) st=0x%08lx exp=0x%08lx",
              (unsigned long)st, (unsigned long)STATUS_INVALID_HANDLE);

        BCryptCloseAlgorithmProvider(hSha, 0);
    }
}

static void test_msi_open_sharing_parity(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "LoadLibraryA(msi.dll) failed");
    if (!m) return;
    pfn_MsiOpenDatabaseW pOpen = (pfn_MsiOpenDatabaseW)(void *)GetProcAddress(m, "MsiOpenDatabaseW");
    pfn_MsiDatabaseOpenViewW pView = (pfn_MsiDatabaseOpenViewW)(void *)GetProcAddress(m, "MsiDatabaseOpenViewW");
    pfn_MsiViewExecute pExec = (pfn_MsiViewExecute)(void *)GetProcAddress(m, "MsiViewExecute");
    pfn_MsiDatabaseCommit pCommit = (pfn_MsiDatabaseCommit)(void *)GetProcAddress(m, "MsiDatabaseCommit");
    pfn_MsiGetSummaryInformationW pSumInfo = (pfn_MsiGetSummaryInformationW)(void *)GetProcAddress(m, "MsiGetSummaryInformationW");
    pfn_MsiCloseHandle pClose = (pfn_MsiCloseHandle)(void *)GetProcAddress(m, "MsiCloseHandle");
    CHECK(pOpen && pView && pExec && pCommit && pSumInfo && pClose, "msi exports missing");
    if (!pOpen || !pView || !pExec || !pCommit || !pSumInfo || !pClose) return;

    WCHAR tmp[MAX_PATH], dbp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dbp, L"%lsmsi_parity_1440_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbp);

    DWORD hdb = 0, hv = 0, hdb2 = 0;
    CHECK(pOpen(dbp, (LPCWSTR)(ULONG_PTR)3 /* CREATE */, &hdb) == ERROR_SUCCESS && hdb != 0,
          "MsiOpenDatabaseW CREATE failed");
    if (hdb) {
        DWORD hct = 0;
        CHECK(pView(hdb, L"CREATE TABLE `T` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)", &hct) == ERROR_SUCCESS && hct,
              "CREATE TABLE open failed");
        if (hct) { CHECK(pExec(hct, 0) == ERROR_SUCCESS, "CREATE TABLE exec failed"); pClose(hct); }
        CHECK(pView(hdb, L"SELECT `K` FROM `T`", &hv) == ERROR_SUCCESS && hv, "SELECT open failed");
        if (hv) CHECK(pExec(hv, 0) == ERROR_SUCCESS, "SELECT exec failed");
        CHECK(pCommit(hdb) == ERROR_SUCCESS, "MsiDatabaseCommit failed");
        CHECK(pClose(hdb) == ERROR_SUCCESS, "MsiCloseHandle(hdb) failed");

        hdb2 = 0x1234;
        UINT r = pOpen(dbp, (LPCWSTR)(ULONG_PTR)1 /* TRANSACT */, &hdb2);
        CHECK(r == ERROR_OPEN_FAILED && hdb2 == 0,
              "MsiOpenDatabaseW(TRANSACT) while view open: r=%u h=%lu (want 110)", r, (unsigned long)hdb2);

        /* MsiGetSummaryInformationW(0, locked_path, ...) must respect sharing lock (ERROR_OPEN_FAILED) */
        DWORD hsi = 0x1234;
        UINT rs0 = pSumInfo(0, dbp, 0, &hsi);
        CHECK(rs0 == ERROR_OPEN_FAILED && hsi == 0,
              "MsiGetSummaryInformationW(0, locked, 0) r=%u h=%lu (want 110)", rs0, (unsigned long)hsi);
        hsi = 0x1234;
        UINT rs1 = pSumInfo(0, dbp, 1, &hsi);
        CHECK(rs1 == ERROR_OPEN_FAILED && hsi == 0,
              "MsiGetSummaryInformationW(0, locked, 1) r=%u h=%lu (want 110)", rs1, (unsigned long)hsi);

        if (hv) pClose(hv);
        CHECK(pOpen(dbp, (LPCWSTR)(ULONG_PTR)1 /* TRANSACT */, &hdb2) == ERROR_SUCCESS && hdb2 != 0,
              "MsiOpenDatabaseW(TRANSACT) after view close failed");
        if (hdb2) pClose(hdb2);
        hsi = 0;
        CHECK(pSumInfo(0, dbp, 0, &hsi) == ERROR_SUCCESS && hsi != 0,
              "MsiGetSummaryInformationW(0, unlocked, 0) failed");
        if (hsi) pClose(hsi);
    }
    DeleteFileW(dbp);

    /* Bare relative CREATE path must lock canonical path before & after file creation */
    WCHAR old_cwd[MAX_PATH], rel_name[64];
    DWORD old_len = GetCurrentDirectoryW(MAX_PATH, old_cwd);
    wsprintfW(rel_name, L"msi_rel_1440_%lu.msi", (unsigned long)GetCurrentProcessId());
    if (old_len && SetCurrentDirectoryW(tmp)) {
        DeleteFileW(rel_name);
        DWORD rh1 = 0, rh2 = 0x1234;
        CHECK(pOpen(rel_name, (LPCWSTR)(ULONG_PTR)3 /* CREATE */, &rh1) == ERROR_SUCCESS && rh1 != 0,
              "relative CREATE failed");
        if (rh1) {
            UINT r1 = pOpen(rel_name, (LPCWSTR)(ULONG_PTR)1 /* TRANSACT */, &rh2);
            CHECK(r1 == ERROR_OPEN_FAILED && rh2 == 0, "relative TRANSACT conflict r=%u", r1);
            rh2 = 0x1234;
            UINT r2 = pOpen(rel_name, (LPCWSTR)(ULONG_PTR)3 /* CREATE */, &rh2);
            CHECK(r2 == ERROR_OPEN_FAILED && rh2 == 0, "relative CREATE conflict r=%u", r2);
            rh2 = 0x1234;
            UINT r3 = pOpen(rel_name, (LPCWSTR)(ULONG_PTR)0 /* READONLY */, &rh2);
            CHECK(r3 == ERROR_OPEN_FAILED && rh2 == 0, "relative READONLY conflict r=%u", r3);
            CHECK(pCommit(rh1) == ERROR_SUCCESS, "relative commit failed");
            pClose(rh1);
        }
        DeleteFileW(rel_name);
        SetCurrentDirectoryW(old_cwd);
    }

    /* CREATEDIRECT case-variant conflict before file exists on disk */
    WCHAR cd_lo[MAX_PATH], cd_hi[MAX_PATH];
    wsprintfW(cd_lo, L"%lsMsiCase_1440_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(cd_hi, L"%lsMSICASE_1440_%lu.MSI", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(cd_lo);
    DWORD ch1 = 0, ch2 = 0x1234;
    CHECK(pOpen(cd_lo, (LPCWSTR)(ULONG_PTR)4 /* CREATEDIRECT */, &ch1) == ERROR_SUCCESS && ch1 != 0,
          "CREATEDIRECT lo failed");
    if (ch1) {
        UINT rc = pOpen(cd_hi, (LPCWSTR)(ULONG_PTR)4 /* CREATEDIRECT */, &ch2);
        CHECK(rc == ERROR_OPEN_FAILED && ch2 == 0, "CREATEDIRECT case-variant conflict r=%u", rc);
        pClose(ch1);
    }
    DeleteFileW(cd_lo);

    /* Failed copy-on-save (valid CFB lacking _StringPool -> created_new=true then E_INSTALL_PACKAGE_INVALID)
     * must unlink out_path while still holding the lock, then release both locks cleanly. */
    WCHAR bad_src[MAX_PATH], cos_out[MAX_PATH];
    wsprintfW(bad_src, L"%lsmsi_empty_cfb_1440_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(cos_out, L"%lsmsi_cos_out_1440_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(bad_src);
    DeleteFileW(cos_out);
    HMODULE m_ole = LoadLibraryA("ole32.dll");
    pfn_StgCreateDocfile pStgCreate = m_ole ? (pfn_StgCreateDocfile)(void *)GetProcAddress(m_ole, "StgCreateDocfile") : NULL;
    if (pStgCreate) {
        void *istg = NULL;
        HRESULT shr = pStgCreate(bad_src, 0x1012 /* STGM_CREATE|STGM_READWRITE|STGM_SHARE_EXCLUSIVE */, 0, &istg);
        CHECK(shr == S_OK && istg != NULL, "StgCreateDocfile empty CFB failed hr=0x%08lx", (unsigned long)shr);
        if (istg) {
            typedef ULONG (WINAPI *pfn_Rel)(void *);
            ((pfn_Rel)(*(void ***)istg)[2])(istg);
            DWORD coh = 0x1234;
            UINT rbad = pOpen(bad_src, cos_out, &coh);
            CHECK(rbad == 1620 /* ERROR_INSTALL_PACKAGE_INVALID */ && coh == 0,
                  "copy-on-save empty CFB src r=%u h=%lu", rbad, (unsigned long)coh);
            CHECK(GetFileAttributesW(cos_out) == INVALID_FILE_ATTRIBUTES,
                  "failed copy-on-save left out_path on disk");
            DWORD coh2 = 0;
            CHECK(pOpen(cos_out, (LPCWSTR)(ULONG_PTR)3 /* CREATE */, &coh2) == ERROR_SUCCESS && coh2 != 0,
                  "out_path lock leaked after failed copy-on-save");
            if (coh2) pClose(coh2);
            DeleteFileW(cos_out);
        }
        DeleteFileW(bad_src);
    }
}

static void test_prntvpt_parity(void)
{
    HMODULE m = LoadLibraryA("prntvpt.dll");
    CHECK(m != NULL, "LoadLibraryA(prntvpt.dll) failed");
    if (!m) return;

    pfn_PTOpenProvider pOpen = (pfn_PTOpenProvider)(void *)GetProcAddress(m, "PTOpenProvider");
    pfn_PTOpenProviderEx pOpenEx = (pfn_PTOpenProviderEx)(void *)GetProcAddress(m, "PTOpenProviderEx");
    pfn_PTCloseProvider pClose = (pfn_PTCloseProvider)(void *)GetProcAddress(m, "PTCloseProvider");
    CHECK(pOpen && pOpenEx && pClose, "prntvpt exports missing");
    if (!pOpen || !pOpenEx || !pClose) return;

    const HRESULT HR_INVALID_PRINTER = (HRESULT)0x80070709L;
    const HRESULT HR_VER_UNSUP = (HRESULT)0x80040001L;

    /* NULL printer or version == 0 -> E_INVALIDARG */
    HANDLE hp = (HANDLE)(ULONG_PTR)0x1;
    CHECK(pOpen(NULL, 1, &hp) == E_INVALIDARG, "PTOpenProvider(NULL, 1)");
    CHECK(pOpen(NULL, 2, &hp) == E_INVALIDARG, "PTOpenProvider(NULL, 2)");
    CHECK(pOpen(L"__nonexistent_printer_1440__", 0, &hp) == E_INVALIDARG, "PTOpenProvider(bad, 0)");
    CHECK(pOpen(L"", 0, &hp) == E_INVALIDARG, "PTOpenProvider(empty, 0)");

    /* Win11: nonexistent/empty printer returns 0x80070709 BEFORE schema version > 1 check */
    hp = (HANDLE)(ULONG_PTR)0x1;
    HRESULT hr = pOpen(L"__nonexistent_printer_1440__", 1, &hp);
    CHECK(hr == HR_INVALID_PRINTER && hp == NULL,
          "PTOpenProvider(bad, 1) hr=0x%08lx hp=%p", (unsigned long)hr, (void *)hp);

    hp = (HANDLE)(ULONG_PTR)0x1;
    hr = pOpen(L"__nonexistent_printer_1440__", 2, &hp);
    CHECK(hr == HR_INVALID_PRINTER && hp == NULL,
          "PTOpenProvider(bad, 2) hr=0x%08lx hp=%p (want 0x80070709)", (unsigned long)hr, (void *)hp);

    hp = (HANDLE)(ULONG_PTR)0x1;
    hr = pOpen(L"", 2, &hp);
    CHECK(hr == HR_INVALID_PRINTER && hp == NULL,
          "PTOpenProvider(empty, 2) hr=0x%08lx hp=%p (want 0x80070709)", (unsigned long)hr, (void *)hp);

    DWORD used = 99;
    hp = (HANDLE)(ULONG_PTR)0x1;
    hr = pOpenEx(L"__nonexistent_printer_1440__", 2, 1, &hp, &used);
    CHECK(hr == HR_INVALID_PRINTER && hp == NULL && used == 0,
          "PTOpenProviderEx(bad, 2, 1) hr=0x%08lx hp=%p used=%lu", (unsigned long)hr, (void *)hp, (unsigned long)used);

    /* Valid printer: version 1 -> S_OK, version 2 on PTOpenProvider -> 0x80040001, PTOpenProviderEx -> S_OK (used=1) */
    HMODULE mw = LoadLibraryA("winspool.drv");
    pfn_GetDefaultPrinterW pDef = mw ? (pfn_GetDefaultPrinterW)(void *)GetProcAddress(mw, "GetDefaultPrinterW") : NULL;
    WCHAR def_name[256] = { 0 };
    DWORD def_len = 256;
    if (pDef && pDef(def_name, &def_len) && def_name[0]) {
        hp = NULL;
        hr = pOpen(def_name, 1, &hp);
        CHECK(hr == S_OK && hp != NULL, "PTOpenProvider(def, 1) hr=0x%08lx", (unsigned long)hr);
        if (hp) CHECK(pClose(hp) == S_OK, "PTCloseProvider(def, 1)");

        hp = (HANDLE)(ULONG_PTR)0x1;
        hr = pOpen(def_name, 2, &hp);
        CHECK(hr == HR_VER_UNSUP && hp == NULL,
              "PTOpenProvider(def, 2) hr=0x%08lx (want 0x80040001)", (unsigned long)hr);

        hp = NULL; used = 0;
        hr = pOpenEx(def_name, 2, 2, &hp, &used);
        CHECK(hr == S_OK && hp != NULL && used == 1,
              "PTOpenProviderEx(def, 2, 2) hr=0x%08lx used=%lu", (unsigned long)hr, (unsigned long)used);
        if (hp) CHECK(pClose(hp) == S_OK, "PTCloseProvider(defEx)");
    }
}

typedef struct {
    char tmp_dir[MAX_PATH];
    char last_tmp[MAX_PATH];
    int  seq;
    int  tmp_calls;
    int  open_calls;
    int  close_calls;
    int  del_calls;
    int  fail_tmp;
    int  fail_open;
} fci_parity_ctx_t;

static void *__cdecl fci_p_alloc(ULONG cb) { return HeapAlloc(GetProcessHeap(), 0, cb ? cb : 1); }
static void  __cdecl fci_p_free(void *p)   { HeapFree(GetProcessHeap(), 0, p); }
static int   __cdecl fci_p_fp(FCI_CCAB_ *c, char *f, LONG cb, BOOL cont, void *pv)
{ (void)c; (void)f; (void)cb; (void)cont; (void)pv; return 0; }
static INT_PTR __cdecl fci_p_open(char *p, int f, int m, int *e, void *pv)
{
    (void)m;
    fci_parity_ctx_t *ctx = (fci_parity_ctx_t *)pv;
    if (ctx) ctx->open_calls++;
    if (ctx && ctx->fail_open) { if (e) *e = 13 /* EACCES */; return -1; }
    DWORD disp = (f & 0x0100) ? ((f & 0x0400) ? CREATE_NEW : ((f & 0x0200) ? CREATE_ALWAYS : OPEN_ALWAYS)) : OPEN_EXISTING;
    HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { if (e) *e = (int)GetLastError(); return -1; }
    return (INT_PTR)h;
}
static UINT __cdecl fci_p_read(INT_PTR h, void *b, UINT c, int *e, void *pv)
{
    (void)pv; DWORD got = 0;
    if (!ReadFile((HANDLE)h, b, c, &got, NULL)) { if (e) *e = (int)GetLastError(); return (UINT)-1; }
    return got;
}
static UINT __cdecl fci_p_write(INT_PTR h, void *b, UINT c, int *e, void *pv)
{
    (void)pv; DWORD put = 0;
    if (!WriteFile((HANDLE)h, b, c, &put, NULL)) { if (e) *e = (int)GetLastError(); return (UINT)-1; }
    return put;
}
static int __cdecl fci_p_close(INT_PTR h, int *e, void *pv)
{
    fci_parity_ctx_t *ctx = (fci_parity_ctx_t *)pv;
    if (ctx) ctx->close_calls++;
    if (!CloseHandle((HANDLE)h)) { if (e) *e = (int)GetLastError(); return -1; }
    return 0;
}
static LONG __cdecl fci_p_seek(INT_PTR h, LONG d, int o, int *e, void *pv)
{
    (void)pv;
    DWORD r = SetFilePointer((HANDLE)h, d, NULL, (DWORD)o);
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) { if (e) *e = (int)GetLastError(); return -1; }
    return (LONG)r;
}
static int __cdecl fci_p_del(char *p, int *e, void *pv)
{
    fci_parity_ctx_t *ctx = (fci_parity_ctx_t *)pv;
    if (ctx) ctx->del_calls++;
    if (!DeleteFileA(p)) { if (e) *e = (int)GetLastError(); return -1; }
    return 0;
}
static BOOL __cdecl fci_p_tmp(char *buf, int cb, void *pv)
{
    fci_parity_ctx_t *ctx = (fci_parity_ctx_t *)pv;
    if (ctx) ctx->tmp_calls++;
    if (!ctx || ctx->fail_tmp || !buf || cb < 16) return FALSE;
    int n = snprintf(buf, (size_t)cb, "%sfci_par_%lu_%d.tmp", ctx->tmp_dir, (unsigned long)GetCurrentProcessId(), ++ctx->seq);
    if (n <= 0 || n >= cb) return FALSE;
    snprintf(ctx->last_tmp, sizeof(ctx->last_tmp), "%s", buf);
    return TRUE;
}

static void test_cabinet_fci_parity(void)
{
    HMODULE m = LoadLibraryA("cabinet.dll");
    CHECK(m != NULL, "LoadLibraryA(cabinet.dll) failed");
    if (!m) return;
    pfn_FCICreate pCreate = (pfn_FCICreate)(void *)GetProcAddress(m, "FCICreate");
    pfn_FCIDestroy pDestroy = (pfn_FCIDestroy)(void *)GetProcAddress(m, "FCIDestroy");
    CHECK(pCreate && pDestroy, "cabinet FCI exports missing");
    if (!pCreate || !pDestroy) return;

    fci_parity_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    GetTempPathA(sizeof(ctx.tmp_dir), ctx.tmp_dir);

    FCI_CCAB_ ccab;
    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = 0x100000u;
    ccab.cbFolderThresh = 0x100000u;
    snprintf(ccab.szCab, sizeof(ccab.szCab), "parity.cab");
    snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s", ctx.tmp_dir);

    /* 1. Failing pfnfcigtf -> NULL + FCIERR_TEMP_FILE (4) */
    FCI_ERF_ erf = { 0, 0, FALSE };
    ctx.fail_tmp = 1;
    void *hf = pCreate(&erf, fci_p_fp, fci_p_alloc, fci_p_free, fci_p_open, fci_p_read, fci_p_write,
                       fci_p_close, fci_p_seek, fci_p_del, fci_p_tmp, &ccab, &ctx);
    CHECK(hf == NULL && erf.error && erf.oper == 4,
          "FCICreate(fail_tmp) hf=%p err=%d oper=%d", hf, (int)erf.error, erf.oper);
    if (hf) pDestroy(hf);

    /* 2. Failing pfnopen -> NULL + FCIERR_TEMP_FILE (4) + erf.type == io_err (13) */
    memset(&erf, 0, sizeof(erf));
    ctx.fail_tmp = 0;
    ctx.fail_open = 1;
    hf = pCreate(&erf, fci_p_fp, fci_p_alloc, fci_p_free, fci_p_open, fci_p_read, fci_p_write,
                 fci_p_close, fci_p_seek, fci_p_del, fci_p_tmp, &ccab, &ctx);
    CHECK(hf == NULL && erf.error && erf.oper == 4 && erf.type == 13,
          "FCICreate(fail_open) hf=%p err=%d oper=%d type=%d", hf, (int)erf.error, erf.oper, erf.type);
    if (hf) pDestroy(hf);

    /* 3. Valid callbacks -> succeeds, opens temp file, FCIDestroy closes + deletes it */
    memset(&erf, 0, sizeof(erf));
    ctx.fail_open = 0;
    ctx.tmp_calls = ctx.open_calls = ctx.close_calls = ctx.del_calls = 0;
    hf = pCreate(&erf, fci_p_fp, fci_p_alloc, fci_p_free, fci_p_open, fci_p_read, fci_p_write,
                 fci_p_close, fci_p_seek, fci_p_del, fci_p_tmp, &ccab, &ctx);
    CHECK(hf != NULL && !erf.error && ctx.tmp_calls >= 1 && ctx.open_calls >= 1,
          "FCICreate(valid) hf=%p err=%d tmp=%d open=%d", hf, (int)erf.error, ctx.tmp_calls, ctx.open_calls);
    if (hf) {
        CHECK(pDestroy(hf), "FCIDestroy(valid) failed");
        CHECK(ctx.close_calls >= 1 && ctx.del_calls >= 1,
              "FCIDestroy cleanup close=%d del=%d", ctx.close_calls, ctx.del_calls);
        CHECK(GetFileAttributesA(ctx.last_tmp) == INVALID_FILE_ATTRIBUTES,
              "FCIDestroy leaked temp file %s", ctx.last_tmp);
    }
}

static void test_trayicon_parity(void)
{
    HMODULE m = LoadLibraryA("shell32.dll");
    pfn_Shell_NotifyIconW pNotify = m ? (pfn_Shell_NotifyIconW)(void *)GetProcAddress(m, "Shell_NotifyIconW") : NULL;
    CHECK(pNotify != NULL, "Shell_NotifyIconW export missing");
    if (!pNotify) return;

    NOTIFYICONDATAW d;
    memset(&d, 0, sizeof(d));
    d.cbSize = sizeof(d);
    d.hWnd = (HWND)(ULONG_PTR)0x1234560; /* nonexistent window */
    d.uID = 1440;
    d.uFlags = NIF_TIP;
    lstrcpyW(d.szTip, L"bad");

    CHECK(!pNotify(NIM_ADD, NULL), "Shell_NotifyIconW(NIM_ADD, NULL) must fail");
    CHECK(!pNotify(NIM_ADD, &d), "Shell_NotifyIconW(NIM_ADD, bogus hwnd) must fail");
    d.cbSize = 0;
    CHECK(!pNotify(NIM_ADD, &d), "Shell_NotifyIconW(NIM_ADD, cbSize=0) must fail");

    HWND hw = CreateWindowExW(0, L"STATIC", L"TrayParity", WS_POPUP,
                              0, 0, 16, 16, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW TrayParity failed");
    if (hw) {
        memset(&d, 0, sizeof(d));
        d.cbSize = sizeof(d);
        d.hWnd = hw;
        d.uID = 1440;
        d.uFlags = NIF_TIP;
        lstrcpyW(d.szTip, L"parity");
        /* With a tray watcher (Win11 Explorer / StatusNotifierWatcher): ADD/MODIFY/DELETE succeed.
         * Headless without a watcher: NIM_ADD honestly returns FALSE (matching Windows without Explorer). */
        if (pNotify(NIM_ADD, &d)) {
            CHECK(!pNotify(NIM_ADD, &d), "duplicate NIM_ADD must fail");
            lstrcpyW(d.szTip, L"parity2");
            CHECK(pNotify(NIM_MODIFY, &d), "NIM_MODIFY after NIM_ADD must succeed");
            CHECK(pNotify(NIM_DELETE, &d), "NIM_DELETE after NIM_ADD must succeed");
            CHECK(!pNotify(NIM_DELETE, &d), "duplicate NIM_DELETE must fail");
        } else {
            CHECK(!pNotify(NIM_MODIFY, &d), "NIM_MODIFY without icon must fail");
            CHECK(!pNotify(NIM_DELETE, &d), "NIM_DELETE without icon must fail");
        }
        DestroyWindow(hw);
    }
}

int main(void)
{
    test_winhttp_parity();
    test_wininet_parity();
    test_comctl32_gle_parity();
    test_bcrypt_parity();
    test_msi_open_sharing_parity();
    test_prntvpt_parity();
    test_cabinet_fci_parity();
    test_trayicon_parity();

    if (g_fails) {
        fprintf(stderr, "TEST_P7_WIN11_FUZZ_PARITY_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P7_WIN11_FUZZ_PARITY_1440 OK\n");
    return 0;
}
