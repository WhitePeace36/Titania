/* Regression tests for Sweep-120 Wave E (S120-OPEN-8/9/10/12) and Sweep-121 Wave 5 (S121-OPEN-2/22/37):
 * - S120-OPEN-8  (S120-NSC-15): WinHttpOpen implicit one-shot WSAStartup (persists past WinHttpCloseHandle)
 * - S120-OPEN-9  (S120-NSC-16): InternetOpen{A,W} implicit one-shot WSAStartup (persists past InternetCloseHandle)
 * - S120-OPEN-10 (S120-NSC-18): RpcBindingFromStringBinding{A,W}(ncacn_ip_tcp) implicit WSAStartup + LastError=0
 * - S120-OPEN-12 (S120-NSC-45): CryptSetProviderExW(CRYPT_USER_DEFAULT)->0/120, absent DELETE_DEFAULT->0/2,
 *                               CryptAcquireContextW honors HKLM CRYPT_MACHINE_DEFAULT override
 * - S121-OPEN-2  (S121-LC-41):  GetModuleHandleW/LoadLibraryW trailing-dot ("kernel32.dll." vs "kernel32.")
 * - S121-OPEN-22 (S121-LC-43):  GetModuleFileName{W,A} validates hModule before size==0
 * - S121-OPEN-37 (S121-OSS-49): WinHttpGetProxyForUrl no-scheme->12006, unsupported scheme->E_UNEXPECTED
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef UINT_PTR (WINAPI *p_socket_t)(int, int, int);
typedef int (WINAPI *p_closesocket_t)(UINT_PTR);
typedef int (WINAPI *p_WSAGetLastError_t)(void);
typedef int (WINAPI *p_WSACleanup_t)(void);

typedef void *(WINAPI *p_WinHttpOpen_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL (WINAPI *p_WinHttpCloseHandle_t)(void *);
typedef struct {
    DWORD dwFlags;
    DWORD dwAutoDetectFlags;
    LPCWSTR lpszAutoConfigUrl;
    LPVOID lpvReserved;
    DWORD dwReserved;
    BOOL fAutoLogonIfChallenged;
} WH_AUTOPROXY_OPTS;
typedef struct {
    DWORD dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} WH_PROXY_INFO;
typedef BOOL (WINAPI *p_WinHttpGetProxyForUrl_t)(void *, LPCWSTR, WH_AUTOPROXY_OPTS *, WH_PROXY_INFO *);

typedef void *(WINAPI *p_InternetOpenW_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef void *(WINAPI *p_InternetOpenA_t)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
typedef void *(WINAPI *p_InternetConnectW_t)(void *, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *p_InternetCloseHandle_t)(void *);

typedef LONG (WINAPI *p_RpcBindingFromStringBindingW_t)(const WCHAR *, void **);
typedef LONG (WINAPI *p_RpcBindingFromStringBindingA_t)(const char *, void **);
typedef LONG (WINAPI *p_RpcBindingFree_t)(void **);

typedef BOOL (WINAPI *p_CryptSetProviderExW_t)(LPCWSTR, DWORD, DWORD *, DWORD);
typedef BOOL (WINAPI *p_CryptSetProviderW_t)(LPCWSTR, DWORD);
typedef BOOL (WINAPI *p_CryptSetProviderA_t)(LPCSTR, DWORD);
typedef BOOL (WINAPI *p_CryptGetDefaultProviderW_t)(DWORD, DWORD *, DWORD, LPWSTR, DWORD *);

static int probe_wsa(p_socket_t fn_socket, p_closesocket_t fn_close, p_WSAGetLastError_t fn_gle, int *out_err)
{
    UINT_PTR s = fn_socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
    if (s == (UINT_PTR)-1) {
        if (out_err) *out_err = fn_gle();
        return 0;
    }
    fn_close(s);
    if (out_err) *out_err = 0;
    return 1;
}

static int run_sub_winhttp(void)
{
    HMODULE hws = LoadLibraryW(L"ws2_32.dll");
    HMODULE hwh = LoadLibraryW(L"winhttp.dll");
    CHECK(hws && hwh, "load ws2_32/winhttp");
    if (!hws || !hwh) return 1;
    p_socket_t fn_socket = (p_socket_t)GetProcAddress(hws, "socket");
    p_closesocket_t fn_close = (p_closesocket_t)GetProcAddress(hws, "closesocket");
    p_WSAGetLastError_t fn_gle = (p_WSAGetLastError_t)GetProcAddress(hws, "WSAGetLastError");
    p_WSACleanup_t fn_cleanup = (p_WSACleanup_t)GetProcAddress(hws, "WSACleanup");
    p_WinHttpOpen_t fn_open = (p_WinHttpOpen_t)GetProcAddress(hwh, "WinHttpOpen");
    p_WinHttpCloseHandle_t fn_whclose = (p_WinHttpCloseHandle_t)GetProcAddress(hwh, "WinHttpCloseHandle");
    CHECK(fn_socket && fn_close && fn_gle && fn_cleanup && fn_open && fn_whclose, "resolve winhttp/ws2");

    int err = 0;
    int ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-8 pre: ok=%d err=%d", ok, err);

    /* Invalid WinHttpOpen must not implicitly start Winsock */
    void *bad = fn_open(L"Agent", 1, NULL, NULL, 1u);
    CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "S120-OPEN-8 invalid flags");
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-8 after invalid open: ok=%d err=%d", ok, err);

    SetLastError(0xBEEF);
    void *ses = fn_open(L"Agent", 1 /* NO_PROXY */, NULL, NULL, 0);
    DWORD eopen = GetLastError();
    CHECK(ses != NULL && eopen == 0, "S120-OPEN-8 WinHttpOpen ses=%p err=%lu", ses, (unsigned long)eopen);
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-8 during: ok=%d err=%d", ok, err);

    SetLastError(0xBEEF);
    BOOL cl = fn_whclose(ses);
    DWORD ecl = GetLastError();
    CHECK(cl && ecl == 0, "S120-OPEN-8 close cl=%d err=%lu", (int)cl, (unsigned long)ecl);

    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-8 after close: ok=%d err=%d", ok, err);

    /* Second open/close must not add extra WSAStartup refs (one-shot init) */
    void *ses2 = fn_open(L"Agent", 1, NULL, NULL, 0);
    CHECK(ses2 != NULL, "S120-OPEN-8 second open");
    if (ses2) fn_whclose(ses2);
    CHECK(fn_cleanup() == 0, "S120-OPEN-8 single WSACleanup");
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-8 one-shot after single cleanup: ok=%d err=%d", ok, err);
    return g_fail ? 1 : 0;
}

static int run_sub_wininet(void)
{
    HMODULE hws = LoadLibraryW(L"ws2_32.dll");
    HMODULE hwi = LoadLibraryW(L"wininet.dll");
    CHECK(hws && hwi, "load ws2_32/wininet");
    if (!hws || !hwi) return 1;
    p_socket_t fn_socket = (p_socket_t)GetProcAddress(hws, "socket");
    p_closesocket_t fn_close = (p_closesocket_t)GetProcAddress(hws, "closesocket");
    p_WSAGetLastError_t fn_gle = (p_WSAGetLastError_t)GetProcAddress(hws, "WSAGetLastError");
    p_WSACleanup_t fn_cleanup = (p_WSACleanup_t)GetProcAddress(hws, "WSACleanup");
    p_InternetOpenW_t fn_openw = (p_InternetOpenW_t)GetProcAddress(hwi, "InternetOpenW");
    p_InternetOpenA_t fn_opena = (p_InternetOpenA_t)GetProcAddress(hwi, "InternetOpenA");
    p_InternetConnectW_t fn_conn = (p_InternetConnectW_t)GetProcAddress(hwi, "InternetConnectW");
    p_InternetCloseHandle_t fn_iclose = (p_InternetCloseHandle_t)GetProcAddress(hwi, "InternetCloseHandle");
    CHECK(fn_socket && fn_close && fn_gle && fn_cleanup && fn_openw && fn_opena && fn_conn && fn_iclose, "resolve wininet/ws2");

    int err = 0;
    int ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-9 pre: ok=%d err=%d", ok, err);

    void *bad = fn_openw(L"Agent", 99, NULL, NULL, 0);
    CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "S120-OPEN-9 invalid access");
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-9 after invalid open: ok=%d err=%d", ok, err);

    SetLastError(0xBEEF);
    void *ses = fn_openw(L"Agent", 1 /* DIRECT */, NULL, NULL, 0);
    DWORD eopen = GetLastError();
    CHECK(ses != NULL && eopen == 0, "S120-OPEN-9 InternetOpenW ses=%p err=%lu", ses, (unsigned long)eopen);
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-9 open_wsa: ok=%d err=%d", ok, err);

    void *con = fn_conn(ses, L"127.0.0.1", 80, NULL, NULL, 3 /* HTTP */, 0, 0);
    CHECK(con != NULL, "S120-OPEN-9 InternetConnectW");
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-9 conn_wsa: ok=%d err=%d", ok, err);

    if (con) fn_iclose(con);
    fn_iclose(ses);
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-9 after_wsa: ok=%d err=%d", ok, err);

    /* InternetOpenA shares open_session and one-shot init */
    void *sesa = fn_opena("Agent", 1, NULL, NULL, 0);
    CHECK(sesa != NULL, "S120-OPEN-9 InternetOpenA");
    if (sesa) fn_iclose(sesa);
    CHECK(fn_cleanup() == 0, "S120-OPEN-9 single WSACleanup");
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-9 one-shot after single cleanup: ok=%d err=%d", ok, err);
    return g_fail ? 1 : 0;
}

static int run_sub_rpc(void)
{
    HMODULE hws = LoadLibraryW(L"ws2_32.dll");
    HMODULE hrpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(hws && hrpc, "load ws2_32/rpcrt4");
    if (!hws || !hrpc) return 1;
    p_socket_t fn_socket = (p_socket_t)GetProcAddress(hws, "socket");
    p_closesocket_t fn_close = (p_closesocket_t)GetProcAddress(hws, "closesocket");
    p_WSAGetLastError_t fn_gle = (p_WSAGetLastError_t)GetProcAddress(hws, "WSAGetLastError");
    p_WSACleanup_t fn_cleanup = (p_WSACleanup_t)GetProcAddress(hws, "WSACleanup");
    p_RpcBindingFromStringBindingW_t fn_fromw = (p_RpcBindingFromStringBindingW_t)GetProcAddress(hrpc, "RpcBindingFromStringBindingW");
    p_RpcBindingFromStringBindingA_t fn_froma = (p_RpcBindingFromStringBindingA_t)GetProcAddress(hrpc, "RpcBindingFromStringBindingA");
    p_RpcBindingFree_t fn_free = (p_RpcBindingFree_t)GetProcAddress(hrpc, "RpcBindingFree");
    CHECK(fn_socket && fn_close && fn_gle && fn_cleanup && fn_fromw && fn_froma && fn_free, "resolve rpcrt4/ws2");

    int err = 0;
    int ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-10 pre: ok=%d err=%d", ok, err);

    /* ncalrpc clears LastError to 0 on success without starting Winsock */
    void *b1 = NULL;
    SetLastError(0xBEEF);
    LONG st = fn_fromw(L"ncalrpc:[s120_ep]", &b1);
    DWORD e1 = GetLastError();
    CHECK(st == 0 && b1 != NULL && e1 == 0, "S120-OPEN-10 ncalrpc st=%ld err=%lu", (long)st, (unsigned long)e1);
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-10 ncalrpc must not start WSA: ok=%d err=%d", ok, err);

    SetLastError(0xCAFE);
    st = fn_free(&b1);
    CHECK(st == 0 && b1 == NULL && GetLastError() == 0xCAFE, "S120-OPEN-10 RpcBindingFree preserves LastError");

    /* ncacn_ip_tcp clears LastError to 0 AND implicitly starts Winsock */
    void *b2 = NULL;
    SetLastError(0xBEEF);
    st = fn_fromw(L"ncacn_ip_tcp:127.0.0.1[135]", &b2);
    DWORD e2 = GetLastError();
    CHECK(st == 0 && b2 != NULL && e2 == 0, "S120-OPEN-10 tcp W st=%ld err=%lu", (long)st, (unsigned long)e2);
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-10 tcp wsa: ok=%d err=%d", ok, err);

    void *b3 = NULL;
    SetLastError(0xDEAD);
    st = fn_froma("ncacn_ip_tcp:127.0.0.1[135]", &b3);
    DWORD e3 = GetLastError();
    CHECK(st == 0 && b3 != NULL && e3 == 0, "S120-OPEN-10 tcp A st=%ld err=%lu", (long)st, (unsigned long)e3);

    SetLastError(0x1234);
    CHECK(fn_free(&b2) == 0 && b2 == NULL && GetLastError() == 0x1234, "S120-OPEN-10 free b2");
    CHECK(fn_free(&b3) == 0 && b3 == NULL, "S120-OPEN-10 free b3");

    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 1 && err == 0, "S120-OPEN-10 wsa persists past free: ok=%d err=%d", ok, err);
    CHECK(fn_cleanup() == 0, "S120-OPEN-10 single WSACleanup");
    ok = probe_wsa(fn_socket, fn_close, fn_gle, &err);
    CHECK(ok == 0 && err == 10093, "S120-OPEN-10 one-shot after single cleanup: ok=%d err=%d", ok, err);
    return g_fail ? 1 : 0;
}

static void spawn_self(const WCHAR *arg, const char *label)
{
    WCHAR exe[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "%s GetModuleFileNameW", label);
    WCHAR cmd[MAX_PATH + 64];
    wsprintfW(cmd, L"\"%ls\" %ls", exe, arg);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "%s CreateProcessW failed err=%lu", label, (unsigned long)GetLastError());
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(w == WAIT_OBJECT_0 && code == 0, "%s subprocess failed wait=%lu exit=%lu", label, (unsigned long)w, (unsigned long)code);
}

static void test_s120_open_12_crypto(void)
{
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    CHECK(hadv != NULL, "load advapi32");
    if (!hadv) return;
    p_CryptSetProviderExW_t pSetExW = (p_CryptSetProviderExW_t)GetProcAddress(hadv, "CryptSetProviderExW");
    p_CryptSetProviderW_t pSetW = (p_CryptSetProviderW_t)GetProcAddress(hadv, "CryptSetProviderW");
    p_CryptSetProviderA_t pSetA = (p_CryptSetProviderA_t)GetProcAddress(hadv, "CryptSetProviderA");
    p_CryptGetDefaultProviderW_t pGetDefW = (p_CryptGetDefaultProviderW_t)GetProcAddress(hadv, "CryptGetDefaultProviderW");
    CHECK(pSetExW && pSetW && pSetA && pGetDefW, "resolve CAPI default funcs");

    /* Ensure clean starting state */
    pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT);
    pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT);

    /* Absent CRYPT_DELETE_DEFAULT -> FALSE / ERROR_FILE_NOT_FOUND (2) */
    SetLastError(0xBEEF);
    BOOL r = pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT);
    CHECK(!r && GetLastError() == ERROR_FILE_NOT_FOUND, "S120-OPEN-12 del_u absent r=%d err=%lu", (int)r, (unsigned long)GetLastError());
    SetLastError(0xBEEF);
    r = pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT);
    CHECK(!r && GetLastError() == ERROR_FILE_NOT_FOUND, "S120-OPEN-12 del_m absent r=%d err=%lu", (int)r, (unsigned long)GetLastError());

    /* CRYPT_USER_DEFAULT without CRYPT_DELETE_DEFAULT -> FALSE / ERROR_CALL_NOT_IMPLEMENTED (120) */
    SetLastError(0xBEEF);
    r = pSetExW(MS_DEF_PROV_W, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT);
    CHECK(!r && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "S120-OPEN-12 set_u ExW r=%d err=%lu", (int)r, (unsigned long)GetLastError());
    SetLastError(0xBEEF);
    r = pSetW(MS_DEF_PROV_W, PROV_RSA_FULL);
    CHECK(!r && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "S120-OPEN-12 set_u W r=%d err=%lu", (int)r, (unsigned long)GetLastError());
    SetLastError(0xBEEF);
    r = pSetA(MS_DEF_PROV_A, PROV_RSA_FULL);
    CHECK(!r && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "S120-OPEN-12 set_u A r=%d err=%lu", (int)r, (unsigned long)GetLastError());

    /* Default before machine override is Strong */
    HCRYPTPROV hp = 0;
    char pname[256] = { 0 };
    DWORD plen = sizeof pname;
    CHECK(CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "S120-OPEN-12 acq_u");
    if (hp) {
        CHECK(CryptGetProvParam(hp, PP_NAME, (BYTE *)pname, &plen, 0) &&
              strstr(pname, "Strong") != NULL, "S120-OPEN-12 acq_u expected Strong got '%s'", pname);
        CryptReleaseContext(hp, 0);
        hp = 0;
    }

    /* CRYPT_MACHINE_DEFAULT succeeds, preserves LastError, and CryptAcquireContextW honors it */
    SetLastError(0xBEEF);
    r = pSetExW(MS_DEF_PROV_W, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT);
    DWORD em = GetLastError();
    CHECK(r && em == 0xBEEF, "S120-OPEN-12 set_m r=%d err=0x%lx", (int)r, (unsigned long)em);

    WCHAR defw[256] = { 0 };
    DWORD dlen = sizeof defw;
    CHECK(pGetDefW(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, defw, &dlen) &&
          !wcscmp(defw, MS_DEF_PROV_W), "S120-OPEN-12 gdp_m expected Base");

    memset(pname, 0, sizeof pname);
    plen = sizeof pname;
    CHECK(CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "S120-OPEN-12 acq_m");
    if (hp) {
        CHECK(CryptGetProvParam(hp, PP_NAME, (BYTE *)pname, &plen, 0) &&
              !strcmp(pname, MS_DEF_PROV_A), "S120-OPEN-12 acq_m expected Base got '%s'", pname);
        CryptReleaseContext(hp, 0);
        hp = 0;
    }
    memset(pname, 0, sizeof pname);
    plen = sizeof pname;
    CHECK(CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_MACHINE_KEYSET), "S120-OPEN-12 acq_m machine_keyset");
    if (hp) {
        CHECK(CryptGetProvParam(hp, PP_NAME, (BYTE *)pname, &plen, 0) &&
              !strcmp(pname, MS_DEF_PROV_A), "S120-OPEN-12 acq_m machine_keyset got '%s'", pname);
        CryptReleaseContext(hp, 0);
        hp = 0;
    }

    /* Delete machine override: first succeeds, second returns 0/2, CryptAcquireContextW reverts to Strong */
    CHECK(pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT), "S120-OPEN-12 del_m present");
    SetLastError(0xBEEF);
    r = pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT);
    CHECK(!r && GetLastError() == ERROR_FILE_NOT_FOUND, "S120-OPEN-12 del_m second r=%d err=%lu", (int)r, (unsigned long)GetLastError());

    memset(pname, 0, sizeof pname);
    plen = sizeof pname;
    CHECK(CryptAcquireContextW(&hp, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "S120-OPEN-12 acq revert");
    if (hp) {
        CHECK(CryptGetProvParam(hp, PP_NAME, (BYTE *)pname, &plen, 0) &&
              strstr(pname, "Strong") != NULL, "S120-OPEN-12 acq revert expected Strong got '%s'", pname);
        CryptReleaseContext(hp, 0);
    }
    FreeLibrary(hadv);
}

static void test_s121_open_2_loader_trailing_dot(void)
{
    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(hk32 != NULL, "S121-OPEN-2 kernel32.dll");

    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32.") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-2 gmh kernel32. err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32..") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-2 gmh kernel32.. err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32.dll.") == hk32,
          "S121-OPEN-2 gmh kernel32.dll. err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32.dll..") == hk32,
          "S121-OPEN-2 gmh kernel32.dll.. err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32.dll.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-2 gmh kernel32.dll.dll err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"kernel32.dll   ") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-2 gmh kernel32.dll   err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"C:/Windows/System32/kernel32.dll") == hk32,
          "S121-OPEN-2 gmh fwdslash err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(GetModuleHandleW(L"C:\\Windows\\System32\\kernel32.dll.") == hk32,
          "S121-OPEN-2 gmh fullpath trailing dot err=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(LoadLibraryW(L"kernel32.") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-2 ll kernel32. err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(LoadLibraryW(L"kernel32.   ") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-2 ll kernel32.   err=%lu", (unsigned long)GetLastError());

    HMODULE h1 = LoadLibraryW(L"kernel32.dll.");
    CHECK(h1 == hk32, "S121-OPEN-2 ll kernel32.dll. h=%p err=%lu", h1, (unsigned long)GetLastError());
    if (h1) FreeLibrary(h1);

    HMODULE h2 = LoadLibraryW(L"kernel32.dll   ");
    CHECK(h2 == hk32, "S121-OPEN-2 ll kernel32.dll   h=%p err=%lu", h2, (unsigned long)GetLastError());
    if (h2) FreeLibrary(h2);

    HMODULE h3 = LoadLibraryW(L"kernel32.dll.   ");
    CHECK(h3 == hk32, "S121-OPEN-2 ll kernel32.dll.   h=%p err=%lu", h3, (unsigned long)GetLastError());
    if (h3) FreeLibrary(h3);

    HMODULE h4 = LoadLibraryW(L"C:/Windows/System32/kernel32.dll");
    CHECK(h4 == hk32, "S121-OPEN-2 ll fwdslash h=%p err=%lu", h4, (unsigned long)GetLastError());
    if (h4) FreeLibrary(h4);
}

static void test_s121_open_22_getmodulefilename_order(void)
{
    HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
    WCHAR wbuf[MAX_PATH];
    char abuf[MAX_PATH];

    /* Bad hModule with size==0 must return ERROR_MOD_NOT_FOUND (126), NOT 122 */
    SetLastError(0);
    DWORD r = GetModuleFileNameW((HMODULE)(ULONG_PTR)0x12345678, wbuf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-22 W(bad,0) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = GetModuleFileNameA((HMODULE)(ULONG_PTR)0x12345678, abuf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
          "S121-OPEN-22 A(bad,0) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    /* Valid hModule with size==0 returns 0 / ERROR_INSUFFICIENT_BUFFER (122) */
    SetLastError(0);
    r = GetModuleFileNameW(hk32, wbuf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "S121-OPEN-22 W(k32,0) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = GetModuleFileNameA(hk32, abuf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "S121-OPEN-22 A(k32,0) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = GetModuleFileNameW(NULL, wbuf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "S121-OPEN-22 W(NULL,0) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    /* Truncation parity */
    wbuf[0] = L'X';
    SetLastError(0);
    r = GetModuleFileNameW(hk32, wbuf, 1);
    CHECK(r == 1 && wbuf[0] == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "S121-OPEN-22 W(k32,1) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    DWORD full_len = GetModuleFileNameW(hk32, wbuf, MAX_PATH);
    CHECK(full_len > 5 && GetLastError() == 0, "S121-OPEN-22 W(k32,full) len=%lu err=%lu",
          (unsigned long)full_len, (unsigned long)GetLastError());
    SetLastError(0);
    r = GetModuleFileNameW(hk32, wbuf, full_len);
    CHECK(r == full_len && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "S121-OPEN-22 W(k32,exact) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());
}

static void test_s121_open_37_winhttp_proxy_errors(void)
{
    HMODULE hwh = LoadLibraryW(L"winhttp.dll");
    CHECK(hwh != NULL, "load winhttp");
    if (!hwh) return;
    p_WinHttpOpen_t fn_open = (p_WinHttpOpen_t)GetProcAddress(hwh, "WinHttpOpen");
    p_WinHttpCloseHandle_t fn_close = (p_WinHttpCloseHandle_t)GetProcAddress(hwh, "WinHttpCloseHandle");
    p_WinHttpGetProxyForUrl_t fn_gpfu = (p_WinHttpGetProxyForUrl_t)GetProcAddress(hwh, "WinHttpGetProxyForUrl");
    CHECK(fn_open && fn_close && fn_gpfu, "resolve winhttp proxy funcs");

    void *ses = fn_open(L"Test", 1, NULL, NULL, 0);
    CHECK(ses != NULL, "S121-OPEN-37 WinHttpOpen");
    if (!ses) { FreeLibrary(hwh); return; }

    WH_AUTOPROXY_OPTS ao = { 0 };
    ao.dwFlags = 1 /* WINHTTP_AUTOPROXY_AUTO_DETECT */;
    ao.dwAutoDetectFlags = 3 /* DHCP | DNS_A */;
    WH_PROXY_INFO pi = { 0 };

    /* Missing scheme ("not-a-url", "://foo") -> 12006 (ERROR_WINHTTP_UNRECOGNIZED_SCHEME) */
    SetLastError(0);
    BOOL ok = fn_gpfu(ses, L"not-a-url", &ao, &pi);
    CHECK(!ok && GetLastError() == 12006u, "S121-OPEN-37 invurl ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    SetLastError(0);
    ok = fn_gpfu(ses, L"://no-scheme", &ao, &pi);
    CHECK(!ok && GetLastError() == 12006u, "S121-OPEN-37 ://no-scheme ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    /* Present but unsupported scheme ("gopher://...") -> 0x8000FFFF (E_UNEXPECTED = 2147549183) */
    SetLastError(0);
    ok = fn_gpfu(ses, L"gopher://example.com/x", &ao, &pi);
    CHECK(!ok && GetLastError() == 0x8000FFFFu, "S121-OPEN-37 gopher ok=%d err=0x%lx", (int)ok, (unsigned long)GetLastError());

    /* Recognized scheme with empty host -> 12005 (ERROR_WINHTTP_INVALID_URL) */
    SetLastError(0);
    ok = fn_gpfu(ses, L"http://", &ao, &pi);
    CHECK(!ok && GetLastError() == 12005u, "S121-OPEN-37 http:// ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    /* NULL session handle -> ERROR_INVALID_HANDLE (6) */
    SetLastError(0);
    ok = fn_gpfu(NULL, L"http://example.com/", &ao, &pi);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "S121-OPEN-37 hnull ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    fn_close(ses);
    FreeLibrary(hwh);
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (!strcmp(argv[1], "--sub-winhttp")) return run_sub_winhttp();
        if (!strcmp(argv[1], "--sub-wininet")) return run_sub_wininet();
        if (!strcmp(argv[1], "--sub-rpc"))     return run_sub_rpc();
    }
    spawn_self(L"--sub-winhttp", "S120-OPEN-8");
    spawn_self(L"--sub-wininet", "S120-OPEN-9");
    spawn_self(L"--sub-rpc",     "S120-OPEN-10");
    test_s120_open_12_crypto();
    test_s121_open_2_loader_trailing_dot();
    test_s121_open_22_getmodulefilename_order();
    test_s121_open_37_winhttp_proxy_errors();
    if (g_fail) {
        fprintf(stderr, "TEST_S120_E_NET_CRY_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S120_E_NET_CRY_1440 OK\n");
    return 0;
}
