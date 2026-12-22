/*
 * Wave 863: Matrix High-Multiplier OK->OK Error-Code & GLE Parity
 * Covers: wininet, msi, setupapi, wldap32, iphlpapi, uxtheme, advpack, rasapi32, pdh
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#define SENTINEL 0x13572468u

/* 1. wininet.dll */
static void test_wininet(void)
{
    HMODULE m = LoadLibraryA("wininet.dll");
    CHECK(m != NULL, "load wininet");
    if (!m) return;

    BOOL (WINAPI *pClose)(void *) = (void *)GetProcAddress(m, "InternetCloseHandle");
    BOOL (WINAPI *pQueryOptW)(void *, DWORD, void *, DWORD *) = (void *)GetProcAddress(m, "InternetQueryOptionW");
    BOOL (WINAPI *pSetCookieW)(const WCHAR *, const WCHAR *, const WCHAR *) = (void *)GetProcAddress(m, "InternetSetCookieW");
    BOOL (WINAPI *pGetConnW)(DWORD *, WCHAR *, DWORD, DWORD) = (void *)GetProcAddress(m, "InternetGetConnectedStateExW");
    BOOL (WINAPI *pCrackUrlW)(const WCHAR *, DWORD, DWORD, void *) = (void *)GetProcAddress(m, "InternetCrackUrlW");
    BOOL (WINAPI *pReadFile)(void *, void *, DWORD, DWORD *) = (void *)GetProcAddress(m, "InternetReadFile");
    BOOL (WINAPI *pHttpQueryInfoW)(void *, DWORD, void *, DWORD *, DWORD *) = (void *)GetProcAddress(m, "HttpQueryInfoW");
    void *(WINAPI *pConnectA)(void *, const char *, WORD, const char *, const char *, DWORD, DWORD, DWORD_PTR) =
        (void *)GetProcAddress(m, "InternetConnectA");
    BOOL (WINAPI *pCheckConnW)(const WCHAR *, DWORD, DWORD) = (void *)GetProcAddress(m, "InternetCheckConnectionW");
    BOOL (WINAPI *pCheckConnA)(const char *, DWORD, DWORD) = (void *)GetProcAddress(m, "InternetCheckConnectionA");
    BOOL (WINAPI *pBypass)(int, const char *, DWORD) = (void *)GetProcAddress(m, "IsHostInProxyBypassList");
    void *bogus = (void *)(uintptr_t)0xdeadbeefu;

    if (pClose) {
        SetLastError(SENTINEL);
        BOOL r = pClose(NULL);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "InternetCloseHandle(NULL) r=%d gle=%lu", r, GetLastError());
        SetLastError(SENTINEL);
        r = pClose(bogus);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "InternetCloseHandle(bogus) r=%d gle=%lu", r, GetLastError());
    }
    if (pQueryOptW) {
        DWORD sz = 4, val = 0;
        SetLastError(SENTINEL);
        BOOL r = pQueryOptW(bogus, 9 /* INTERNET_OPTION_HANDLE_TYPE */, &val, &sz);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "InternetQueryOptionW(bogus) r=%d gle=%lu", r, GetLastError());
    }
    if (pReadFile) {
        DWORD n = 0; char buf[8];
        SetLastError(SENTINEL);
        BOOL r = pReadFile(bogus, buf, sizeof(buf), &n);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "InternetReadFile(bogus) r=%d gle=%lu", r, GetLastError());
    }
    if (pHttpQueryInfoW) {
        DWORD sz = 8; char buf[8];
        SetLastError(SENTINEL);
        BOOL r = pHttpQueryInfoW(bogus, 19, buf, &sz, NULL);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "HttpQueryInfoW(bogus) r=%d gle=%lu", r, GetLastError());
    }
    if (pSetCookieW) {
        SetLastError(SENTINEL);
        BOOL r = pSetCookieW(L"not-a-url", L"a", L"b");
        CHECK(!r && GetLastError() == 12006 /* ERROR_INTERNET_UNRECOGNIZED_SCHEME */,
              "InternetSetCookieW(no-scheme) r=%d gle=%lu", r, GetLastError());
    }
    if (pGetConnW) {
        DWORD flags = 0; WCHAR name[64] = { 0 };
        SetLastError(SENTINEL);
        BOOL r = pGetConnW(&flags, name, 64, 0);
        CHECK(r && GetLastError() == 0, "InternetGetConnectedStateExW r=%d gle=%lu", r, GetLastError());
    }
    if (pCrackUrlW) {
        SetLastError(SENTINEL);
        BOOL r = pCrackUrlW(NULL, 0, 0, NULL);
        CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER, "InternetCrackUrlW(NULL) r=%d gle=%lu", r, GetLastError());
    }
    if (pConnectA) {
        SetLastError(SENTINEL);
        void *h = pConnectA(NULL, (const char *)(uintptr_t)0x1000u, 80, NULL, NULL, 3, 0, 0);
        CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "InternetConnectA(unmapped) gle=%lu", GetLastError());
    }
    if (pCheckConnW && pCheckConnA) {
        SetLastError(SENTINEL);
        CHECK(!pCheckConnW(L"://foo", 0, 0) && GetLastError() == 12006, "InternetCheckConnectionW(://foo) gle=%lu", GetLastError());
        SetLastError(SENTINEL);
        CHECK(!pCheckConnA("://foo", 0, 0) && GetLastError() == 12006, "InternetCheckConnectionA(://foo) gle=%lu", GetLastError());
    }
    if (pBypass) {
        /* Non-NUL-terminated buffer abutting an unmapped guard page must succeed with explicit host_len */
        char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            char *tail = pages + 4096 - 9;
            memcpy(tail, "localhost", 9);
            CHECK(pBypass(3 /* HTTP */, tail, 9) == TRUE, "IsHostInProxyBypassList(exact non-NUL host_len)");
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }
}

/* 2. msi.dll */
static void test_msi(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "load msi");
    if (!m) return;

    UINT (WINAPI *pEnableLogW)(DWORD, const WCHAR *, DWORD) = (void *)GetProcAddress(m, "MsiEnableLogW");
    UINT (WINAPI *pViewModify)(DWORD, int, DWORD) = (void *)GetProcAddress(m, "MsiViewModify");
    int (WINAPI *pViewErrW)(DWORD, WCHAR *, DWORD *) = (void *)GetProcAddress(m, "MsiViewGetErrorW");
    UINT (WINAPI *pOpenViewW)(DWORD, const WCHAR *, DWORD *) = (void *)GetProcAddress(m, "MsiDatabaseOpenViewW");
    UINT (WINAPI *pSetPropW)(DWORD, const WCHAR *, const WCHAR *) = (void *)GetProcAddress(m, "MsiSetPropertyW");
    UINT (WINAPI *pDoActionW)(DWORD, const WCHAR *) = (void *)GetProcAddress(m, "MsiDoActionW");
    UINT (WINAPI *pVerifyPkgW)(const WCHAR *) = (void *)GetProcAddress(m, "MsiVerifyPackageW");

    if (pEnableLogW) {
        SetLastError(SENTINEL);
        UINT r = pEnableLogW(0, NULL, 0);
        CHECK(r == ERROR_SUCCESS && GetLastError() == SENTINEL, "MsiEnableLogW(0,NULL,0) r=%u gle=%lu", r, GetLastError());
    }
    if (pViewModify) {
        CHECK(pViewModify(0, 0, 0) == ERROR_INVALID_HANDLE, "MsiViewModify(0,0,0)");
        CHECK(pViewModify(0xdead, 0x7fffffff, 0xdead) == ERROR_INVALID_PARAMETER, "MsiViewModify(bad_mode)");
    }
    if (pViewErrW) {
        DWORD n = 8; WCHAR buf[8];
        CHECK(pViewErrW(0xdead, buf, &n) == -3 /* MSIDBERROR_INVALIDARG */, "MsiViewGetErrorW(bogus)");
    }
    if (pOpenViewW) {
        CHECK(pOpenViewW(0, NULL, NULL) == ERROR_INVALID_PARAMETER, "MsiDatabaseOpenViewW(NULL out)");
    }
    if (pSetPropW) {
        CHECK(pSetPropW(0xdead, NULL, NULL) == ERROR_INVALID_HANDLE, "MsiSetPropertyW(bogus)");
    }
    if (pDoActionW) {
        /* Win11 26100 (msi:package:983,998): NULL action -> ERROR_INVALID_PARAMETER before handle check; non-NULL + bogus handle -> ERROR_INVALID_HANDLE */
        CHECK(pDoActionW(0xdead, NULL) == ERROR_INVALID_PARAMETER, "MsiDoActionW(bogus, NULL)");
        CHECK(pDoActionW(0xdead, L"boo") == ERROR_INVALID_HANDLE, "MsiDoActionW(bogus, boo)");
    }
    if (pVerifyPkgW) {
        CHECK(pVerifyPkgW(NULL) == ERROR_INVALID_PARAMETER, "MsiVerifyPackageW(NULL)");
    }
}

/* 3. setupapi.dll */
static void test_setupapi(void)
{
    HMODULE m = LoadLibraryA("setupapi.dll");
    CHECK(m != NULL, "load setupapi");
    if (!m) return;

    void *(WINAPI *pInitCb)(HWND) = (void *)GetProcAddress(m, "SetupInitDefaultQueueCallback");
    void (WINAPI *pTermCb)(void *) = (void *)GetProcAddress(m, "SetupTermDefaultQueueCallback");
    BOOL (WINAPI *pSetDevParamsW)(HANDLE, void *, const void *) = (void *)GetProcAddress(m, "SetupDiSetDeviceInstallParamsW");
    BOOL (WINAPI *pSetClsParamsW)(HANDLE, void *, const void *, DWORD) = (void *)GetProcAddress(m, "SetupDiSetClassInstallParamsW");
    BOOL (WINAPI *pGetSelDrvW)(HANDLE, void *, void *) = (void *)GetProcAddress(m, "SetupDiGetSelectedDriverW");
    HANDLE (WINAPI *pGetClassDevsExW)(const GUID *, const WCHAR *, HWND, DWORD, HANDLE, const WCHAR *, void *) =
        (void *)GetProcAddress(m, "SetupDiGetClassDevsExW");

    if (pInitCb && pTermCb) {
        SetLastError(SENTINEL);
        void *ctx = pInitCb(NULL);
        CHECK(ctx != NULL && GetLastError() == 0, "SetupInitDefaultQueueCallback gle=%lu", GetLastError());
        if (ctx) pTermCb(ctx);
    }
    HANDLE bogus = (HANDLE)(uintptr_t)0xdeadbeefu;
    if (pSetDevParamsW) {
        DWORD bad[4] = { 1, 0, 0, 0 };
        SetLastError(SENTINEL);
        BOOL r = pSetDevParamsW(bogus, NULL, bad);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "SetupDiSetDeviceInstallParamsW(bogus) gle=%lu", GetLastError());
    }
    if (pSetClsParamsW) {
        DWORD bad[4] = { 1, 0, 0, 0 };
        SetLastError(SENTINEL);
        BOOL r = pSetClsParamsW(bogus, NULL, bad, 4);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "SetupDiSetClassInstallParamsW(bogus) gle=%lu", GetLastError());
    }
    if (pGetSelDrvW) {
        DWORD bad[4] = { 1, 0, 0, 0 };
        SetLastError(SENTINEL);
        BOOL r = pGetSelDrvW(bogus, NULL, bad);
        CHECK(!r && GetLastError() == ERROR_INVALID_HANDLE, "SetupDiGetSelectedDriverW(bogus) gle=%lu", GetLastError());
    }
    if (pGetClassDevsExW) {
        SetLastError(SENTINEL);
        HANDLE h = pGetClassDevsExW(NULL, NULL, NULL, 0, NULL, NULL, (void *)1);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetupDiGetClassDevsExW(reserved!=NULL) gle=%lu", GetLastError());
    }
}

/* 4. wldap32.dll */
static void test_wldap32(void)
{
    HMODULE m = LoadLibraryA("wldap32.dll");
    CHECK(m != NULL, "load wldap32");
    if (!m) return;

    ULONG (__cdecl *pAddExtW)(void *, WCHAR *, void **, void **, void **, ULONG *) = (void *)GetProcAddress(m, "ldap_add_extW");
    ULONG (__cdecl *pDelExtW)(void *, WCHAR *, void **, void **, ULONG *) = (void *)GetProcAddress(m, "ldap_delete_extW");
    ULONG (__cdecl *pBindW)(void *, WCHAR *, WCHAR *, ULONG) = (void *)GetProcAddress(m, "ldap_bind_sW");
    ULONG (__cdecl *pAbandon)(void *, ULONG) = (void *)GetProcAddress(m, "ldap_abandon");
    ULONG (__cdecl *pBerPeek)(void *, ULONG *) = (void *)GetProcAddress(m, "ber_peek_tag");
    void *(__cdecl *pCldapOpenW)(WCHAR *, ULONG) = (void *)GetProcAddress(m, "cldap_openW");
    ULONG (__cdecl *pGetLast)(void) = (void *)GetProcAddress(m, "LdapGetLastError");
    int (__cdecl *pUtf8ToU)(const char *, int, WCHAR *, int) = (void *)GetProcAddress(m, "LdapUTF8ToUnicode");
    void *(__cdecl *pInitW)(WCHAR *, ULONG) = (void *)GetProcAddress(m, "ldap_initW");
    ULONG (__cdecl *pUnbind)(void *) = (void *)GetProcAddress(m, "ldap_unbind");
    ULONG (__cdecl *pCheckFilterW)(void *, WCHAR *) = (void *)GetProcAddress(m, "ldap_check_filterW");
    ULONG (__cdecl *pGetOptW)(void *, int, void *) = (void *)GetProcAddress(m, "ldap_get_optionW");

    if (pAddExtW) {
        SetLastError(SENTINEL);
        ULONG r = pAddExtW(NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(r == 0x59 /* LDAP_PARAM_ERROR */ && GetLastError() == 0, "ldap_add_extW(0) r=0x%lx gle=%lu", r, GetLastError());
    }
    if (pDelExtW) {
        ULONG r = pDelExtW(NULL, NULL, NULL, NULL, NULL);
        CHECK(r == 0x59, "ldap_delete_extW(0) r=0x%lx", r);
    }
    if (pBindW) {
        SetLastError(SENTINEL);
        ULONG r = pBindW((void *)(uintptr_t)0xdead, NULL, NULL, 999);
        CHECK(r == 0x59 && GetLastError() == 0, "ldap_bind_sW(bogus) r=0x%lx gle=%lu", r, GetLastError());
    }
    if (pAbandon) {
        SetLastError(SENTINEL);
        ULONG r = pAbandon(NULL, 0);
        CHECK(r == ~0ul && GetLastError() == 0, "ldap_abandon(NULL) r=0x%lx gle=%lu", r, GetLastError());
    }
    if (pBerPeek) {
        ULONG len = 0;
        CHECK(pBerPeek(NULL, &len) == 0x59, "ber_peek_tag(NULL)");
    }
    if (pCldapOpenW) {
        SetLastError(SENTINEL);
        void *ld = pCldapOpenW(NULL, 0);
        CHECK(ld == NULL && GetLastError() == 58 /* ERROR_BAD_NET_RESP */, "cldap_openW(NULL) gle=%lu", GetLastError());
    }
    if (pGetLast) {
        SetLastError(SENTINEL);
        (void)pGetLast();
        CHECK(GetLastError() == 0, "LdapGetLastError gle=%lu", GetLastError());
    }
    if (pUtf8ToU) {
        SetLastError(SENTINEL);
        int n = pUtf8ToU("abc", 0, NULL, 0);
        CHECK(n == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "LdapUTF8ToUnicode(len=0) n=%d gle=%lu", n, GetLastError());
    }
    if (pInitW && pUnbind && pCheckFilterW && pGetOptW) {
        WCHAR host[] = L"localhost";
        void *ld = pInitW(host, 389);
        CHECK(ld != NULL, "ldap_initW(localhost)");
        if (ld) {
            ULONG rc = pCheckFilterW(ld, NULL);
            ULONG ld_err = 0;
            pGetOptW(ld, 0x31 /* LDAP_OPT_ERROR_NUMBER */, &ld_err);
            CHECK(rc == 0x59 && ld_err == 0x59, "ldap_check_filterW(valid ld, NULL) rc=0x%lx ld_errno=0x%lx", rc, ld_err);
            pUnbind(ld);
        }
    }
}

/* 5. iphlpapi.dll */
static void test_iphlpapi(void)
{
    HMODULE m = LoadLibraryA("iphlpapi.dll");
    CHECK(m != NULL, "load iphlpapi");
    if (!m) return;

    ULONG (WINAPI *pGetAdaptersAddr)(ULONG, ULONG, void *, void *, ULONG *) = (void *)GetProcAddress(m, "GetAdaptersAddresses");
    DWORD (WINAPI *pGetFriendly)(DWORD) = (void *)GetProcAddress(m, "GetFriendlyIfIndex");
    DWORD (WINAPI *pIcmpParse)(void *, DWORD) = (void *)GetProcAddress(m, "IcmpParseReplies");
    DWORD (WINAPI *pCreateProxy)(DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "CreateProxyArpEntry");
    DWORD (WINAPI *pDelProxy)(DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "DeleteProxyArpEntry");
    DWORD (WINAPI *pSetComp)(DWORD) = (void *)GetProcAddress(m, "SetCurrentThreadCompartmentId");

    if (pGetAdaptersAddr) {
        SetLastError(SENTINEL);
        ULONG r = pGetAdaptersAddr(0, 0, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER && GetLastError() == SENTINEL,
              "GetAdaptersAddresses(NULL len) r=%lu gle=%lu", r, GetLastError());
        ULONG sz = 0;
        SetLastError(SENTINEL);
        r = pGetAdaptersAddr(0, 0, NULL, NULL, &sz);
        CHECK(r == ERROR_BUFFER_OVERFLOW && GetLastError() == 0,
              "GetAdaptersAddresses(zero_buf) r=%lu gle=%lu", r, GetLastError());
    }
    if (pGetFriendly) {
        CHECK(pGetFriendly(0xAB123456u) == 0x00123456u, "GetFriendlyIfIndex mask");
    }
    if (pIcmpParse) {
        SetLastError(SENTINEL);
        DWORD r = pIcmpParse(NULL, 0);
        CHECK(r == 0 && GetLastError() == ERROR_GEN_FAILURE, "IcmpParseReplies(NULL,0) r=%lu gle=%lu", r, GetLastError());
    }
    if (pCreateProxy && pDelProxy) {
        SetLastError(SENTINEL);
        CHECK(pCreateProxy(0, 0, 0) == ERROR_FILE_NOT_FOUND && GetLastError() == 0, "CreateProxyArpEntry(0,0,0)");
        SetLastError(SENTINEL);
        CHECK(pDelProxy(0x0100000Au, 0xFFFFFFFFu, 0x7FFFFFF0u) == ERROR_FILE_NOT_FOUND && GetLastError() == 0,
              "DeleteProxyArpEntry(0x7FFFFFF0) -> ERROR_FILE_NOT_FOUND");
    }
    if (pSetComp) {
        SetLastError(SENTINEL);
        CHECK(pSetComp(0) == 0 && GetLastError() == 0, "SetCurrentThreadCompartmentId(0)");
        CHECK(pSetComp(5) == ERROR_INVALID_PARAMETER, "SetCurrentThreadCompartmentId(5)");
    }
}

/* 6. uxtheme.dll */
static void test_uxtheme(void)
{
    HMODULE m = LoadLibraryA("uxtheme.dll");
    CHECK(m != NULL, "load uxtheme");
    if (!m) return;

    DWORD (WINAPI *pGetProps)(void) = (void *)GetProcAddress(m, "GetThemeAppProperties");
    HRESULT (WINAPI *pGetColor)(HANDLE, int, int, int, COLORREF *) = (void *)GetProcAddress(m, "GetThemeColor");
    HRESULT (WINAPI *pGetSysInt)(HANDLE, int, int *) = (void *)GetProcAddress(m, "GetThemeSysInt");
    int (WINAPI *pGetSysSize)(HANDLE, int) = (void *)GetProcAddress(m, "GetThemeSysSize");
    HRESULT (WINAPI *pGetDocProp)(LPCWSTR, LPCWSTR, LPWSTR, int) = (void *)GetProcAddress(m, "GetThemeDocumentationProperty");
    HRESULT (WINAPI *pEndBP)(HANDLE, BOOL) = (void *)GetProcAddress(m, "EndBufferedPaint");
    HRESULT (WINAPI *pGetBits)(HANDLE, void **, int *) = (void *)GetProcAddress(m, "GetBufferedPaintBits");
    BOOL (WINAPI *pIsComp)(void) = (void *)GetProcAddress(m, "IsCompositionActive");
    HRESULT (WINAPI *pGetInt)(HANDLE, int, int, int, int *) = (void *)GetProcAddress(m, "GetThemeInt");
    HRESULT (WINAPI *pGetExtent)(HANDLE, HDC, int, int, const RECT *, RECT *) = (void *)GetProcAddress(m, "GetThemeBackgroundExtent");
    HRESULT (WINAPI *pGetStream)(HANDLE, int, int, int, void **, DWORD *, HINSTANCE) = (void *)GetProcAddress(m, "GetThemeStream");

    if (pGetProps) {
        SetLastError(SENTINEL);
        DWORD p = pGetProps();
        CHECK(p == 0x3u && GetLastError() == 0, "GetThemeAppProperties=0x%lx gle=%lu", p, GetLastError());
    }
    if (pGetColor) {
        CHECK(pGetColor(NULL, 1, 1, 3803, NULL) == E_POINTER, "GetThemeColor(NULL out) -> E_POINTER");
    }
    if (pGetSysInt) {
        int v = 0;
        CHECK(pGetSysInt(NULL, 1301, &v) == E_HANDLE, "GetThemeSysInt(NULL) -> E_HANDLE");
    }
    if (pGetSysSize) {
        SetLastError(SENTINEL);
        (void)pGetSysSize((HANDLE)(uintptr_t)0xdead, 1201);
        CHECK(GetLastError() == (DWORD)E_HANDLE, "GetThemeSysSize(bogus) gle=0x%lx", GetLastError());
    }
    if (pGetDocProp) {
        WCHAR buf[16];
        CHECK(pGetDocProp(NULL, L"DisplayName", buf, 16) == E_POINTER, "GetThemeDocumentationProperty(NULL) -> E_POINTER");
        SetLastError(SENTINEL);
        CHECK(pGetDocProp(L"", L"DisplayName", buf, 16) == E_INVALIDARG && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetThemeDocumentationProperty(empty)");
    }
    if (pEndBP) {
        SetLastError(SENTINEL);
        CHECK(pEndBP(NULL, FALSE) == E_INVALIDARG && GetLastError() == SENTINEL,
              "EndBufferedPaint(NULL) -> E_INVALIDARG, GLE unchanged (gle=%lu)", GetLastError());
        SetLastError(SENTINEL);
        CHECK(pEndBP((HANDLE)(uintptr_t)0xdead, FALSE) == E_FAIL && GetLastError() == 0,
              "EndBufferedPaint(bogus) -> E_FAIL, GLE=0 (gle=%lu)", GetLastError());
    }
    if (pGetBits) {
        void *bits = (void *)(uintptr_t)0x1234; int row = 7;
        SetLastError(SENTINEL);
        CHECK(pGetBits(NULL, &bits, &row) == E_FAIL && bits == (void *)(uintptr_t)0x1234 && row == 7 && GetLastError() == 0,
              "GetBufferedPaintBits(NULL) -> E_FAIL + untouched");
    }
    if (pGetInt && pGetExtent && pGetStream) {
        HANDLE bogus = (HANDLE)(uintptr_t)0xdead;
        void *unmapped = (void *)(uintptr_t)0x1000u;
        CHECK(pGetInt(NULL, 1, 1, 2401, NULL) == E_POINTER, "GetThemeInt(NULL, NULL) -> E_POINTER");
        CHECK(pGetInt(bogus, 1, 1, 2401, (int *)unmapped) == E_HANDLE, "GetThemeInt(bogus, unmapped) -> E_HANDLE");
        CHECK(pGetExtent(bogus, NULL, 1, 1, (const RECT *)unmapped, (RECT *)unmapped) == E_HANDLE,
              "GetThemeBackgroundExtent(bogus, unmapped) -> E_HANDLE");
        CHECK(pGetStream(bogus, 1, 1, 1, (void **)unmapped, NULL, NULL) == E_HANDLE,
              "GetThemeStream(bogus, unmapped) -> E_HANDLE");
    }
    if (pIsComp) {
        CHECK(pIsComp() == TRUE, "IsCompositionActive() == TRUE");
    }
}

/* 7. advpack.dll */
static void test_advpack(void)
{
    HMODULE m = LoadLibraryA("advpack.dll");
    CHECK(m != NULL, "load advpack");
    if (!m) return;

    HRESULT (WINAPI *pCloseInf)(void *) = (void *)GetProcAddress(m, "CloseINFEngine");
    HRESULT (WINAPI *pGetVerA)(const char *, DWORD *, DWORD *, BOOL) = (void *)GetProcAddress(m, "GetVersionFromFileA");
    HRESULT (WINAPI *pExtractW)(const WCHAR *, const WCHAR *, DWORD, const WCHAR *, void *, DWORD) =
        (void *)GetProcAddress(m, "ExtractFilesW");
    HRESULT (WINAPI *pSaveRestA)(HWND, const char *, const char *, const char *, DWORD) =
        (void *)GetProcAddress(m, "FileSaveRestoreA");

    if (pCloseInf) {
        CHECK(pCloseInf(NULL) == E_INVALIDARG, "CloseINFEngine(NULL)");
        CHECK(pCloseInf((void *)(uintptr_t)0xdead) == E_INVALIDARG, "CloseINFEngine(bogus)");
    }
    if (pGetVerA) {
        CHECK(pGetVerA(NULL, NULL, NULL, TRUE) == S_OK, "GetVersionFromFileA(NULL,NULL,NULL,TRUE)");
    }
    if (pExtractW) {
        CHECK(pExtractW(L"", L"", 0, NULL, NULL, 0) == E_FAIL, "ExtractFilesW(empty)");
    }
    if (pSaveRestA) {
        CHECK(pSaveRestA(NULL, NULL, NULL, NULL, 0) == S_OK, "FileSaveRestoreA(NULL)");
        CHECK(pSaveRestA(NULL, NULL, NULL, "..\\evil", 0) == E_INVALIDARG, "FileSaveRestoreA(traversal)");
    }
}

/* 8. rasapi32.dll */
static void test_rasapi32(void)
{
    HMODULE m = LoadLibraryA("rasapi32.dll");
    CHECK(m != NULL, "load rasapi32");
    if (!m) return;

    DWORD (WINAPI *pStatusW)(HANDLE, void *) = (void *)GetProcAddress(m, "RasGetConnectStatusW");
    DWORD (WINAPI *pNotifyW)(HANDLE, HANDLE, DWORD) = (void *)GetProcAddress(m, "RasConnectionNotificationW");
    DWORD (WINAPI *pProjW)(HANDLE, DWORD, void *, DWORD *) = (void *)GetProcAddress(m, "RasGetProjectionInfoW");
    DWORD (WINAPI *pValW)(const WCHAR *, const WCHAR *) = (void *)GetProcAddress(m, "RasValidateEntryNameW");
    DWORD (WINAPI *pPropsW)(const WCHAR *, const WCHAR *, void *, DWORD *, BYTE *, DWORD *) =
        (void *)GetProcAddress(m, "RasGetEntryPropertiesW");

    if (pStatusW) {
        CHECK(pStatusW(NULL, NULL) == ERROR_INVALID_HANDLE, "RasGetConnectStatusW(NULL,NULL)");
    }
    if (pNotifyW) {
        CHECK(pNotifyW(NULL, NULL, 0) == ERROR_INVALID_HANDLE, "RasConnectionNotificationW(NULL,NULL,0)");
    }
    if (pProjW) {
        DWORD cb = 0; char buf[8];
        CHECK(pProjW(NULL, 0, NULL, NULL) == ERROR_INVALID_HANDLE, "RasGetProjectionInfoW(NULL)");
        CHECK(pProjW((HANDLE)(uintptr_t)0xdead, 0x8021, buf, &cb) == 632 /* ERROR_INVALID_SIZE */,
              "RasGetProjectionInfoW(cb=0)");
    }
    if (pValW) {
        SetLastError(SENTINEL);
        CHECK(pValW(L"", L"MyEntry") == 621 /* ERROR_CANNOT_OPEN_PHONEBOOK */ && GetLastError() == 123,
              "RasValidateEntryNameW(empty book)");
    }
    if (pPropsW) {
        DWORD cb = 1; char buf[16] = { 0 };
        CHECK(pPropsW(NULL, L"MyEntry", buf, &cb, NULL, NULL) == 632 /* ERROR_INVALID_SIZE */,
              "RasGetEntryPropertiesW(tiny cb)");
        CHECK(pPropsW(L"", L"MyEntry", buf, &cb, NULL, NULL) == 621 /* ERROR_CANNOT_OPEN_PHONEBOOK */,
              "RasGetEntryPropertiesW(empty book)");
    }
}

/* 9. pdh.dll */
static void test_pdh(void)
{
    HMODULE m = LoadLibraryA("pdh.dll");
    CHECK(m != NULL, "load pdh");
    if (!m) return;

    LONG (WINAPI *pOpenW)(const WCHAR *, DWORD_PTR, void **) = (void *)GetProcAddress(m, "PdhOpenQueryW");
    LONG (WINAPI *pAddW)(void *, const WCHAR *, DWORD_PTR, void **) = (void *)GetProcAddress(m, "PdhAddCounterW");
    LONG (WINAPI *pAddEngW)(void *, const WCHAR *, DWORD_PTR, void **) = (void *)GetProcAddress(m, "PdhAddEnglishCounterW");
    LONG (WINAPI *pConnectW)(const WCHAR *) = (void *)GetProcAddress(m, "PdhConnectMachineW");
    LONG (WINAPI *pGetFmt)(void *, DWORD, DWORD *, void *) = (void *)GetProcAddress(m, "PdhGetFormattedCounterValue");

    if (pOpenW) {
        void *q = NULL;
        SetLastError(SENTINEL);
        LONG r = pOpenW(L"C:\\no_such_dir_863\\bad.blg", 0, &q);
        CHECK(r == (LONG)0xC0000BCAu && GetLastError() == 3, "PdhOpenQueryW(missing path) r=0x%lx gle=%lu", r, GetLastError());
    }
    if (pAddW) {
        void *c = NULL;
        CHECK(pAddW((void *)(uintptr_t)0xdead, L"", 0, &c) == (LONG)0xC0000BBDu /* PDH_INVALID_ARGUMENT */,
              "PdhAddCounterW(empty path)");
    }
    if (pAddEngW) {
        void *c = NULL;
        CHECK(pAddEngW((void *)(uintptr_t)0xdead, L"not_a_path", 0, &c) == (LONG)0xC0000BC0u /* PDH_CSTATUS_BAD_COUNTERNAME */,
              "PdhAddEnglishCounterW(bad syntax)");
    }
    if (pConnectW) {
        CHECK(pConnectW(L"") == (LONG)0xC0000BBDu, "PdhConnectMachineW(empty)");
    }
    if (pGetFmt) {
        DWORD val[4] = { 0 };
        CHECK(pGetFmt((void *)(uintptr_t)0xdead, 0, NULL, val) == (LONG)0xC0000BBDu,
              "PdhGetFormattedCounterValue(bad fmt before handle)");
    }
}

int main(void)
{
    test_wininet();
    test_msi();
    test_setupapi();
    test_wldap32();
    test_iphlpapi();
    test_uxtheme();
    test_advpack();
    test_rasapi32();
    test_pdh();
    if (g_fail) {
        printf("WAVE_863 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("WAVE_863 OK (%d passed)\n", g_pass);
    return 0;
}
