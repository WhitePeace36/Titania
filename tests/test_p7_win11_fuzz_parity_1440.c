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
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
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

int main(void)
{
    test_winhttp_parity();
    test_wininet_parity();
    test_comctl32_gle_parity();
    test_bcrypt_parity();
    test_msi_open_sharing_parity();

    if (g_fails) {
        fprintf(stderr, "TEST_P7_WIN11_FUZZ_PARITY_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P7_WIN11_FUZZ_PARITY_1440 OK\n");
    return 0;
}
