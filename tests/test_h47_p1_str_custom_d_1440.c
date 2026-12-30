/* Bug Hunt 47 P1: H47-SIB-02 batch D custom two-pass guest string helpers
 * Verifies single-pass fault safety (unmapped / VirtualProtect races),
 * embedded-NUL race truncation (zero embedded NULs), lifted artificial caps,
 * and Win11 error-code parity across representative fixed subsystems:
 *   - ktmw32 (read_optional_wstr)
 *   - secur32/schannel (read_pkg_name_w / read_pkg_name_a)
 *   - wldap32 (safe_read_cstr / safe_read_wstr)
 *   - ws2_32_ws1 (rnr_copy_wstr / rnr_copy_astr)
 *   - winspool.drv (read_wstr_opt / read_str_arg / probe_reg_astr)
 *   - wlanapi (read_wlan_str)
 *   - snmpapi (read_astr_std / read_wstr_u16)
 *   - ole32 (peek_guest_ustr)
 *   - advapi32/security_objects (read_w_u8 / read_a_u8)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    volatile LONG stop;
    volatile void *ptr;
    int width; /* 1 or 2 */
    uint16_t a, b;
} ToggleCtx;

static DWORD WINAPI toggle_thread(void *arg)
{
    ToggleCtx *tc = (ToggleCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&tc->stop, 0, 0)) {
        uint16_t v = (i++ & 1) ? tc->a : tc->b;
        if (tc->width == 1)
            *(volatile uint8_t *)tc->ptr = (uint8_t)v;
        else
            *(volatile uint16_t *)tc->ptr = v;
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    void *page;
} ProtectCtx;

static DWORD WINAPI protect_thread(void *arg)
{
    ProtectCtx *pc = (ProtectCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&pc->stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(pc->page, 4096, (i++ & 1) ? PAGE_NOACCESS : PAGE_READWRITE, &old);
    }
    return 0;
}

static void *alloc_unmapped_ptr(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    return p;
}

/* ---- 1. KTM (ktmw32.dll: read_optional_wstr) ---- */
static void test_ktm(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("ktmw32.dll");
    CHECK(h != NULL, "LoadLibrary ktmw32");
    if (!h) return;

    typedef HANDLE (WINAPI *fn_CreateTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *fn_GetTxInfo)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *fn_SetTxInfo)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);

    fn_CreateTx  pCreate = (fn_CreateTx)GetProcAddress(h, "CreateTransaction");
    fn_GetTxInfo pGet    = (fn_GetTxInfo)GetProcAddress(h, "GetTransactionInformation");
    fn_SetTxInfo pSet    = (fn_SetTxInfo)GetProcAddress(h, "SetTransactionInformation");
    CHECK(pCreate && pGet && pSet, "ktm exports missing");
    if (!pCreate || !pGet || !pSet) { FreeLibrary(h); return; }

    /* Faulting description pointer -> INVALID_HANDLE_VALUE + ERROR_INVALID_PARAMETER */
    SetLastError(0);
    HANDLE hbad = pCreate(NULL, NULL, 0, 0, 0, 0, (LPWSTR)bad_ptr);
    CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateTransaction bad desc: h=%p err=%lu", (void *)hbad, (unsigned long)GetLastError());

    /* Long (>1024) description: artificial 1024 cap removed */
    WCHAR long_desc[2049];
    for (int i = 0; i < 2048; i++) long_desc[i] = L'K';
    long_desc[2048] = 0;
    HANDLE htx = pCreate(NULL, NULL, 0, 0, 0, 0, long_desc);
    CHECK(htx != INVALID_HANDLE_VALUE, "CreateTransaction 2048-char desc failed err=%lu", (unsigned long)GetLastError());
    if (htx != INVALID_HANDLE_VALUE) {
        WCHAR got[2060];
        memset(got, 0x55, sizeof got);
        BOOL ok = pGet(htx, NULL, NULL, NULL, NULL, 2060, got);
        CHECK(ok && lstrlenW(got) == 2048 && got[0] == L'K' && got[2047] == L'K',
              "GetTransactionInformation long desc ok=%d len=%d", (int)ok, lstrlenW(got));

        /* Faulting SetTransactionInformation -> FALSE + ERROR_NOACCESS */
        SetLastError(0);
        ok = pSet(htx, 0, 0, 0, (LPWSTR)bad_ptr);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "SetTransactionInformation bad desc ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

        /* Racing embedded-NUL on SetTransactionInformation */
        WCHAR race[33];
        for (int i = 0; i < 32; i++) race[i] = L'A';
        race[32] = 0;
        ToggleCtx tc = { 0, &race[16], 2, L'A', 0 };
        HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
        CHECK(th != NULL, "CreateThread ktm race");
        if (th) {
            for (int iter = 0; iter < 600; iter++) {
                if (pSet(htx, 0, 0, 0, race)) {
                    WCHAR out[40];
                    for (int k = 0; k < 40; k++) out[k] = 0xBEEF;
                    BOOL gok = pGet(htx, NULL, NULL, NULL, NULL, 40, out);
                    int n = lstrlenW(out);
                    CHECK(gok && (n == 16 || n == 32), "ktm race gok=%d len=%d", (int)gok, n);
                    if (n == 16) CHECK(out[17] == 0xBEEF, "ktm embedded NUL leaked past NUL");
                }
                if (g_fail > 5) break;
            }
            InterlockedExchange(&tc.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }

        /* Racing VirtualProtect on description string -> no host SIGSEGV */
        WCHAR *page = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc ktm protect");
        if (page) {
            for (int i = 0; i < 64; i++) page[i] = L'Z';
            page[64] = 0;
            ProtectCtx pc = { 0, page };
            HANDLE pth = CreateThread(NULL, 0, protect_thread, &pc, 0, NULL);
            if (pth) {
                for (int iter = 0; iter < 400; iter++)
                    (void)pSet(htx, 0, 0, 0, page);
                InterlockedExchange(&pc.stop, 1);
                WaitForSingleObject(pth, INFINITE);
                CloseHandle(pth);
            }
            VirtualFree(page, 0, MEM_RELEASE);
        }
        CloseHandle(htx);
    }
    FreeLibrary(h);
}

/* ---- 2. Schannel (secur32.dll: read_pkg_name_w / read_pkg_name_a) ---- */
static void test_schannel(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("secur32.dll");
    CHECK(h != NULL, "LoadLibrary secur32");
    if (!h) return;

    typedef LONG (WINAPI *fn_QspiW)(const WCHAR *, void **);
    typedef LONG (WINAPI *fn_QspiA)(const char *, void **);
    typedef LONG (WINAPI *fn_Free)(void *);
    fn_QspiW pW = (fn_QspiW)GetProcAddress(h, "QuerySecurityPackageInfoW");
    fn_QspiA pA = (fn_QspiA)GetProcAddress(h, "QuerySecurityPackageInfoA");
    fn_Free  pF = (fn_Free)GetProcAddress(h, "FreeContextBuffer");
    CHECK(pW && pA && pF, "secur32 exports missing");
    if (!pW || !pA || !pF) { FreeLibrary(h); return; }

    const LONG SEC_E_OK_ = 0;
    const LONG SEC_E_SECPKG_NOT_FOUND_ = (LONG)0x80090305L;
    const LONG SEC_E_INVALID_PARAMETER_ = (LONG)0x8009035DL;

    void *info = NULL;
    CHECK(pW(L"Schannel", &info) == SEC_E_OK_ && info != NULL, "QspiW Schannel");
    if (info) { pF(info); info = NULL; }
    CHECK(pA("Schannel", &info) == SEC_E_OK_ && info != NULL, "QspiA Schannel");
    if (info) { pF(info); info = NULL; }

    CHECK(pW(NULL, &info) == SEC_E_SECPKG_NOT_FOUND_, "QspiW NULL");
    CHECK(pA(NULL, &info) == SEC_E_SECPKG_NOT_FOUND_, "QspiA NULL");
    CHECK(pW((const WCHAR *)bad_ptr, &info) == SEC_E_INVALID_PARAMETER_, "QspiW bad_ptr");
    CHECK(pA((const char *)bad_ptr, &info) == SEC_E_INVALID_PARAMETER_, "QspiA bad_ptr");

    /* >= 256 chars -> SEC_E_SECPKG_NOT_FOUND (not fault) */
    WCHAR longw[300];
    char longa[300];
    for (int i = 0; i < 299; i++) { longw[i] = L'X'; longa[i] = 'X'; }
    longw[299] = 0; longa[299] = 0;
    CHECK(pW(longw, &info) == SEC_E_SECPKG_NOT_FOUND_, "QspiW >=256");
    CHECK(pA(longa, &info) == SEC_E_SECPKG_NOT_FOUND_, "QspiA >=256");

    /* Racing embedded NUL at offset 8 on "SchannelXXXX" */
    char race_a[16] = "SchannelXXXX";
    ToggleCtx tc = { 0, &race_a[8], 1, 'X', 0 };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    if (th) {
        for (int iter = 0; iter < 600; iter++) {
            info = NULL;
            LONG st = pA(race_a, &info);
            CHECK(st == SEC_E_OK_ || st == SEC_E_SECPKG_NOT_FOUND_, "QspiA race st=%#lx", (unsigned long)st);
            if (info) pF(info);
            if (g_fail > 5) break;
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
    FreeLibrary(h);
}

/* ---- 3. WLDAP32 (wldap32.dll: safe_read_cstr / safe_read_wstr) ---- */
static void test_wldap32(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    CHECK(h != NULL, "LoadLibrary wldap32");
    if (!h) return;

    typedef WCHAR *(__cdecl *fn_dn2ufnW)(WCHAR *);
    typedef char  *(__cdecl *fn_dn2ufnA)(char *);
    typedef void   (__cdecl *fn_freeW)(WCHAR *);
    typedef void   (__cdecl *fn_freeA)(char *);
    typedef void  *(__cdecl *fn_ber_alloc)(int);
    typedef void   (__cdecl *fn_ber_free)(void *, int);
    typedef int    (__cdecl *fn_ber_printf)(void *, const char *, ...);

    fn_dn2ufnW    pDnW = (fn_dn2ufnW)GetProcAddress(h, "ldap_dn2ufnW");
    fn_dn2ufnA    pDnA = (fn_dn2ufnA)GetProcAddress(h, "ldap_dn2ufnA");
    fn_freeW      pFrW = (fn_freeW)GetProcAddress(h, "ldap_memfreeW");
    fn_freeA      pFrA = (fn_freeA)GetProcAddress(h, "ldap_memfreeA");
    fn_ber_alloc  pBa  = (fn_ber_alloc)GetProcAddress(h, "ber_alloc_t");
    fn_ber_free   pBf  = (fn_ber_free)GetProcAddress(h, "ber_free");
    fn_ber_printf pBp  = (fn_ber_printf)GetProcAddress(h, "ber_printf");
    CHECK(pDnW && pDnA && pFrW && pFrA && pBa && pBf && pBp, "wldap32 exports missing");
    if (!pDnW || !pDnA || !pFrW || !pFrA || !pBa || !pBf || !pBp) { FreeLibrary(h); return; }

    CHECK(pDnW((WCHAR *)bad_ptr) == NULL, "ldap_dn2ufnW bad_ptr");
    CHECK(pDnA((char *)bad_ptr) == NULL, "ldap_dn2ufnA bad_ptr");

    WCHAR dn_ok[] = L"cn=Alice,dc=example";
    WCHAR *ufn = pDnW(dn_ok);
    CHECK(ufn != NULL && lstrlenW(ufn) > 0, "ldap_dn2ufnW normal");
    if (ufn) pFrW(ufn);

    /* Racing embedded NUL on ldap_dn2ufnW */
    WCHAR rdn[40];
    lstrcpyW(rdn, L"cn=Alice,dc=example");
    ToggleCtx tc = { 0, &rdn[8], 2, L',', 0 };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    if (th) {
        for (int iter = 0; iter < 500; iter++) {
            WCHAR *r = pDnW(rdn);
            CHECK(r != NULL && (lstrcmpW(r, L"cn=Alice") == 0 || lstrcmpW(r, L"cn=Alice, dc=example") == 0),
                  "ldap_dn2ufnW race unexpected");
            if (r) pFrW(r);
            if (g_fail > 5) break;
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }

    /* ber_printf bad fmt & bad string arg */
    void *ber = pBa(1);
    CHECK(ber != NULL, "ber_alloc_t");
    if (ber) {
        CHECK(pBp(ber, (const char *)bad_ptr) == -1, "ber_printf bad fmt");
        CHECK(pBp(ber, "s", (const char *)bad_ptr) == -1, "ber_printf bad s arg");
        pBf(ber, 1);
    }
    FreeLibrary(h);
}

/* ---- 4. WS2_32 WS1 (ws2_32.dll: rnr_copy_wstr / rnr_copy_astr) ---- */
static void test_ws2_rnr(void *bad_ptr)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    WSAQUERYSETW qw;
    memset(&qw, 0, sizeof qw);
    qw.dwSize = sizeof qw;
    qw.dwNameSpace = NS_ALL;
    qw.lpszServiceInstanceName = (LPWSTR)bad_ptr;
    HANDLE hl = NULL;
    WSASetLastError(0);
    int r = WSALookupServiceBeginW(&qw, LUP_RETURN_NAME, &hl);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSALookupServiceBeginW bad_ptr r=%d err=%d", r, WSAGetLastError());

    WSAQUERYSETA qa;
    memset(&qa, 0, sizeof qa);
    qa.dwSize = sizeof qa;
    qa.dwNameSpace = NS_ALL;
    qa.lpszServiceInstanceName = (LPSTR)bad_ptr;
    WSASetLastError(0);
    r = WSALookupServiceBeginA(&qa, LUP_RETURN_NAME, &hl);
    CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
          "WSALookupServiceBeginA bad_ptr r=%d err=%d", r, WSAGetLastError());

    /* >32768-char instance name must NOT fail with WSAEFAULT (artificial 32768 cap removed) */
    char *big_a = (char *)HeapAlloc(GetProcessHeap(), 0, 40001);
    CHECK(big_a != NULL, "alloc big_a");
    if (big_a) {
        memset(big_a, 'a', 40000);
        big_a[40000] = 0;
        qa.lpszServiceInstanceName = big_a;
        WSASetLastError(0);
        r = WSALookupServiceBeginA(&qa, LUP_RETURN_NAME, &hl);
        CHECK(!(r == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT),
              "WSALookupServiceBeginA 40000-char got WSAEFAULT");
        if (r == 0 && hl) WSALookupServiceEnd(hl);
        HeapFree(GetProcessHeap(), 0, big_a);
    }
    WSACleanup();
}

/* ---- 5. WinSpool (winspool.drv: probe_reg_astr / read_wstr_opt) ---- */
static void test_winspool(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("winspool.drv");
    CHECK(h != NULL, "LoadLibrary winspool.drv");
    if (!h) return;

    typedef BOOL  (WINAPI *fn_OpenW)(LPWSTR, HANDLE *, void *);
    typedef BOOL  (WINAPI *fn_Close)(HANDLE);
    typedef DWORD (WINAPI *fn_SetDataExA)(HANDLE, LPCSTR, LPCSTR, DWORD, BYTE *, DWORD);

    fn_OpenW     pOpen = (fn_OpenW)GetProcAddress(h, "OpenPrinterW");
    fn_Close     pClose = (fn_Close)GetProcAddress(h, "ClosePrinter");
    fn_SetDataExA pSet = (fn_SetDataExA)GetProcAddress(h, "SetPrinterDataExA");
    CHECK(pOpen && pClose && pSet, "winspool exports missing");
    if (!pOpen || !pClose || !pSet) { FreeLibrary(h); return; }

    HANDLE hp = NULL;
    if (pOpen(NULL, &hp, NULL) && hp) {
        BYTE val[4] = { 1, 2, 3, 4 };
        DWORD rc = pSet(hp, "Key", (LPCSTR)bad_ptr, REG_BINARY, val, 4);
        CHECK(rc == ERROR_INVALID_PARAMETER, "SetPrinterDataExA bad val rc=%lu", (unsigned long)rc);
        rc = pSet(hp, (LPCSTR)bad_ptr, "Val", REG_BINARY, val, 4);
        CHECK(rc == ERROR_INVALID_PARAMETER, "SetPrinterDataExA bad key rc=%lu", (unsigned long)rc);
        rc = pSet(hp, "Key", "Val", REG_BINARY, val, 4);
        CHECK(rc == ERROR_SUCCESS, "SetPrinterDataExA normal rc=%lu", (unsigned long)rc);
        pClose(hp);
    }
    FreeLibrary(h);
}

/* ---- 6. WLANAPI (wlanapi.dll: read_wlan_str) ---- */
static void test_wlanapi(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("wlanapi.dll");
    CHECK(h != NULL, "LoadLibrary wlanapi");
    if (!h) return;

    typedef DWORD (WINAPI *fn_Open)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *fn_Close)(HANDLE, void *);
    typedef DWORD (WINAPI *fn_Del)(HANDLE, const GUID *, const WCHAR *, void *);

    fn_Open  pOpen  = (fn_Open)GetProcAddress(h, "WlanOpenHandle");
    fn_Close pClose = (fn_Close)GetProcAddress(h, "WlanCloseHandle");
    fn_Del   pDel   = (fn_Del)GetProcAddress(h, "WlanDeleteProfile");
    CHECK(pOpen && pClose && pDel, "wlanapi exports missing");
    if (!pOpen || !pClose || !pDel) { FreeLibrary(h); return; }

    DWORD neg = 0;
    HANDLE hc = NULL;
    DWORD rc = pOpen(2, NULL, &neg, &hc);
    CHECK(rc == ERROR_SUCCESS && hc != NULL, "WlanOpenHandle rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && hc) {
        GUID g = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        rc = pDel(hc, &g, (const WCHAR *)bad_ptr, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "WlanDeleteProfile bad_ptr rc=%lu", (unsigned long)rc);
        rc = pDel(hc, &g, NULL, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "WlanDeleteProfile NULL rc=%lu", (unsigned long)rc);
        pClose(hc, NULL);
    }
    FreeLibrary(h);
}

/* ---- 7. SNMPAPI (snmpapi.dll: read_astr_std / read_wstr_u16) ---- */
static void test_snmp(void)
{
    HMODULE h = LoadLibraryA("snmpapi.dll");
    CHECK(h != NULL, "LoadLibrary snmpapi");
    if (!h) return;

    typedef INT  (WINAPI *fn_A2U)(const char *, WCHAR **, BOOL);
    typedef INT  (WINAPI *fn_U2A)(const WCHAR *, char **, BOOL);
    typedef void (WINAPI *fn_Free)(void *);

    fn_A2U  pA2U  = (fn_A2U)GetProcAddress(h, "SnmpUtilAnsiToUnicode");
    fn_U2A  pU2A  = (fn_U2A)GetProcAddress(h, "SnmpUtilUnicodeToAnsi");
    fn_Free pFree = (fn_Free)GetProcAddress(h, "SnmpUtilMemFree");
    CHECK(pA2U && pU2A && pFree, "snmpapi exports missing");
    if (!pA2U || !pU2A || !pFree) { FreeLibrary(h); return; }

    /* Long >32768 string round-trip (lifted artificial 32768 cap) */
    char *big_a = (char *)HeapAlloc(GetProcessHeap(), 0, 40001);
    CHECK(big_a != NULL, "alloc snmp big_a");
    if (big_a) {
        memset(big_a, 'S', 40000);
        big_a[40000] = 0;
        WCHAR *wout = NULL;
        INT r = pA2U(big_a, &wout, TRUE);
        CHECK(r == 0 && wout != NULL && lstrlenW(wout) == 40000, "SnmpUtilAnsiToUnicode 40000 r=%d", r);
        if (wout) {
            char *aout = NULL;
            r = pU2A(wout, &aout, TRUE);
            CHECK(r == 0 && aout != NULL && strlen(aout) == 40000, "SnmpUtilUnicodeToAnsi 40000 r=%d", r);
            if (aout) pFree(aout);
            pFree(wout);
        }
        HeapFree(GetProcessHeap(), 0, big_a);
    }

    /* Racing embedded NUL on SnmpUtilUnicodeToAnsi */
    WCHAR rw[33];
    for (int i = 0; i < 32; i++) rw[i] = L'Q';
    rw[32] = 0;
    ToggleCtx tc = { 0, &rw[16], 2, L'Q', 0 };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    if (th) {
        for (int iter = 0; iter < 500; iter++) {
            char *aout = NULL;
            INT r = pU2A(rw, &aout, TRUE);
            CHECK(r == 0 && aout != NULL, "SnmpUtilUnicodeToAnsi race r=%d", r);
            if (aout) {
                size_t alen = strlen(aout);
                CHECK(alen == 16 || alen == 32, "SnmpUtilUnicodeToAnsi race len=%lu", (unsigned long)alen);
                pFree(aout);
            }
            if (g_fail > 5) break;
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
    FreeLibrary(h);
}

/* ---- 8. OLE32 Moniker (ole32.dll: peek_guest_ustr) ---- */
static void test_ole32_moniker(void *bad_ptr)
{
    IMoniker *pmk = NULL;
    HRESULT hr = CreateFileMoniker((LPCOLESTR)bad_ptr, &pmk);
    CHECK(hr == E_POINTER && pmk == NULL, "CreateFileMoniker bad_ptr hr=%#lx", (unsigned long)hr);

    WCHAR path[40];
    lstrcpyW(path, L"C:\\alpha\\beta\\gamma");
    ToggleCtx tc = { 0, &path[8], 2, L'\\', 0 };
    HANDLE th = CreateThread(NULL, 0, toggle_thread, &tc, 0, NULL);
    if (th) {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        for (int iter = 0; iter < 400; iter++) {
            pmk = NULL;
            hr = CreateFileMoniker(path, &pmk);
            CHECK(SUCCEEDED(hr) && pmk != NULL, "CreateFileMoniker race hr=%#lx", (unsigned long)hr);
            if (pmk) {
                LPOLESTR dn = NULL;
                if (bc && SUCCEEDED(IMoniker_GetDisplayName(pmk, bc, NULL, &dn)) && dn) {
                    CHECK(lstrcmpW(dn, L"C:\\alpha") == 0 || lstrcmpW(dn, L"C:\\alpha\\beta\\gamma") == 0,
                          "CreateFileMoniker race unexpected dn");
                    CoTaskMemFree(dn);
                }
                IMoniker_Release(pmk);
            }
            if (g_fail > 5) break;
        }
        if (bc) IBindCtx_Release(bc);
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
}

/* ---- 9. Security Objects (advapi32.dll: read_w_u8 / read_a_u8) ---- */
static void test_security_objects(void *bad_ptr)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary advapi32");
    if (!h) return;

    typedef DWORD (WINAPI *fn_GnsiW)(LPCWSTR, DWORD, DWORD, void **, void **, void **, void **, void **);
    typedef DWORD (WINAPI *fn_GnsiA)(LPCSTR, DWORD, DWORD, void **, void **, void **, void **, void **);

    fn_GnsiW pW = (fn_GnsiW)GetProcAddress(h, "GetNamedSecurityInfoW");
    fn_GnsiA pA = (fn_GnsiA)GetProcAddress(h, "GetNamedSecurityInfoA");
    CHECK(pW && pA, "GetNamedSecurityInfo exports missing");
    if (!pW || !pA) { FreeLibrary(h); return; }

    void *sd = NULL;
    DWORD rc = pW((LPCWSTR)bad_ptr, 1 /* SE_FILE_OBJECT */, 1 /* OWNER_SECURITY_INFORMATION */,
                  NULL, NULL, NULL, NULL, &sd);
    CHECK(rc == ERROR_NOACCESS, "GetNamedSecurityInfoW bad_ptr rc=%lu", (unsigned long)rc);
    rc = pA((LPCSTR)bad_ptr, 1, 1, NULL, NULL, NULL, NULL, &sd);
    CHECK(rc == ERROR_NOACCESS, "GetNamedSecurityInfoA bad_ptr rc=%lu", (unsigned long)rc);

    /* >=32768 -> ERROR_INVALID_PARAMETER (NT UNICODE_STRING bound preserved) */
    WCHAR *too_long = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 32770 * sizeof(WCHAR));
    if (too_long) {
        for (int i = 0; i < 32769; i++) too_long[i] = L'A';
        too_long[32769] = 0;
        rc = pW(too_long, 1, 1, NULL, NULL, NULL, NULL, &sd);
        CHECK(rc == ERROR_INVALID_PARAMETER, "GetNamedSecurityInfoW >=32768 rc=%lu", (unsigned long)rc);
        HeapFree(GetProcessHeap(), 0, too_long);
    }
    FreeLibrary(h);
}

int main(void)
{
    void *bad_ptr = alloc_unmapped_ptr();
    CHECK(bad_ptr != NULL, "alloc_unmapped_ptr");
    if (!bad_ptr) return 1;

    test_ktm(bad_ptr);
    test_schannel(bad_ptr);
    test_wldap32(bad_ptr);
    test_ws2_rnr(bad_ptr);
    test_winspool(bad_ptr);
    test_wlanapi(bad_ptr);
    test_snmp();
    test_ole32_moniker(bad_ptr);
    test_security_objects(bad_ptr);

    VirtualFree(bad_ptr, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H47_P1_STR_CUSTOM_D_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P1_STR_CUSTOM_D_1440 OK\n");
    return 0;
}
