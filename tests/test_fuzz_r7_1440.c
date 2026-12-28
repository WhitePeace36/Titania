/*
 * Wave R7 Win11 26100 Parity Regression Test (Pass-2 p8r7: dhcpcsvc, dhcpsapi,
 * netapi32_ext, jsproxy).
 *
 * Pins both the narrow Win11 26100 bug triggers AND general end-to-end contracts:
 *   1. dhcpcsvc/dhcpcsvc6: DhcpRequestParams & Dhcpv6RequestParams reject empty
 *      nParams==0 with ERROR_INVALID_PARAMETER (87) before adapter lookup, while
 *      non-empty requests still return ERROR_FILE_NOT_FOUND (2) on missing adapters
 *      and round-trip options + persistent/undo requests on loopback; McastApiStartup
 *      clears LastError=0 on success.
 *   2. dhcpsapi: DhcpSetThreadOptions/DhcpGetThreadOptions require DhcpDsInit() TLS
 *      lifecycle (87 + GLE=87 before init/after cleanup, per-thread isolation +
 *      generation reset across init/cleanup); DhcpGetVersion(NULL,NULL,NULL) returns
 *      1753 (x64, GLE=0) / 1780 (i386), and valid out-ptrs return 1753 (local) / 1722 (remote).
 *   3. netapi32: NetValidateName(NULL, NULL, ...) returns RPC_X_NULL_REF_POINTER (1780)
 *      on both arches; full machine/workgroup/domain/DNS/invalid-type validation works.
 *   4. jsproxy: non-Ex exports (InternetInitializeAutoProxyDll,
 *      InternetDeInitializeAutoProxyDll, InternetGetProxyInfo) match Win11 26100
 *      (FALSE, GLE untouched); *Ex exports keep full buffer/file PAC evaluation,
 *      script-error reporting, and env fallback.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    ULONG Flags;
    ULONG OptionId;
    BOOL  IsVendor;
    BYTE *Data;
    DWORD nBytesData;
} R7_DHCPCAPI_PARAMS;

typedef struct {
    ULONG               nParams;
    R7_DHCPCAPI_PARAMS *Params;
} R7_DHCPCAPI_PARAMS_ARRAY;

typedef struct {
    ULONG Flags;
    ULONG OptionId;
    BOOL  IsVendor;
    BYTE *Data;
    DWORD nBytesData;
} R7_DHCPV6_PARAMS;

typedef struct {
    ULONG             nParams;
    R7_DHCPV6_PARAMS *Params;
} R7_DHCPV6_PARAMS_ARRAY;

typedef struct {
    BYTE *ClientUID;
    DWORD ClientUIDLength;
} R7_MCAST_UID;

typedef struct {
    DWORD dwStructSize;
    char *lpszScriptBuffer;
    DWORD dwScriptBufferSize;
} R7_PAC_BUF;

static void test_dhcpcsvc_r7(void)
{
    HMODULE h4 = LoadLibraryA("dhcpcsvc.dll");
    HMODULE h6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(h4 != NULL, "LoadLibrary(dhcpcsvc.dll)");
    if (!h4) return;

    typedef DWORD (WINAPI *fn_init_t)(DWORD *);
    typedef void  (WINAPI *fn_clean_t)(void);
    typedef DWORD (WINAPI *fn_req4_t)(DWORD, void *, WCHAR *, void *,
                                      R7_DHCPCAPI_PARAMS_ARRAY, R7_DHCPCAPI_PARAMS_ARRAY,
                                      BYTE *, DWORD *, WCHAR *);
    typedef DWORD (WINAPI *fn_undo_t)(DWORD, void *, WCHAR *, WCHAR *);
    typedef DWORD (WINAPI *fn_mstart_t)(DWORD *);
    typedef void  (WINAPI *fn_mclean_t)(void);
    typedef DWORD (WINAPI *fn_mgen_t)(R7_MCAST_UID *);

    fn_init_t   pInit   = (fn_init_t)(void *)GetProcAddress(h4, "DhcpCApiInitialize");
    fn_clean_t  pClean  = (fn_clean_t)(void *)GetProcAddress(h4, "DhcpCApiCleanup");
    fn_req4_t   pReq4   = (fn_req4_t)(void *)GetProcAddress(h4, "DhcpRequestParams");
    fn_undo_t   pUndo   = (fn_undo_t)(void *)GetProcAddress(h4, "DhcpUndoRequestParams");
    fn_mstart_t pMStart = (fn_mstart_t)(void *)GetProcAddress(h4, "McastApiStartup");
    fn_mclean_t pMClean = (fn_mclean_t)(void *)GetProcAddress(h4, "McastApiCleanup");
    fn_mgen_t   pMGen   = (fn_mgen_t)(void *)GetProcAddress(h4, "McastGenUID");
    CHECK(pInit && pClean && pReq4 && pUndo && pMStart && pMClean && pMGen, "dhcpcsvc exports");
    if (!pInit || !pClean || !pReq4 || !pUndo || !pMStart || !pMClean || !pMGen) {
        FreeLibrary(h4); if (h6) FreeLibrary(h6); return;
    }

    DWORD ver = 0;
    CHECK(pInit(&ver) == ERROR_SUCCESS && ver == 2, "DhcpCApiInitialize ver=%lu", (unsigned long)ver);

    /* Bug #39a trigger: empty send & recd arrays return 87 BEFORE adapter lookup */
    R7_DHCPCAPI_PARAMS_ARRAY empty = { 0, NULL };
    BYTE buf[256];
    DWORD sz = sizeof(buf);
    WCHAR bogus[] = L"NonExistentAdapter_r7";
    SetLastError(0x55AA1234u);
    DWORD rc = pReq4(2 /* SYNCHRONOUS */, NULL, bogus, NULL, empty, empty, buf, &sz, NULL);
    CHECK(rc == ERROR_INVALID_PARAMETER && GetLastError() == 0x55AA1234u,
          "DhcpRequestParams(bogus, empty) rc=%lu gle=0x%lx", (unsigned long)rc, (unsigned long)GetLastError());

    /* Non-empty recd on missing adapter still returns ERROR_FILE_NOT_FOUND (2) */
    R7_DHCPCAPI_PARAMS opt = { 0, 1 /* OPTION_SUBNET_MASK */, FALSE, NULL, 0 };
    R7_DHCPCAPI_PARAMS_ARRAY one = { 1, &opt };
    sz = sizeof(buf);
    rc = pReq4(2, NULL, bogus, NULL, empty, one, buf, &sz, NULL);
    CHECK(rc == ERROR_FILE_NOT_FOUND, "DhcpRequestParams(bogus, 1 opt) rc=%lu want 2", (unsigned long)rc);

    /* Real adapter end-to-end: empty -> 87; non-empty -> size query + fetch + persistent/undo */
    ULONG buflen = 16384;
    IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(buflen);
    CHECK(aa != NULL && GetAdaptersAddresses(AF_UNSPEC, 0, NULL, aa, &buflen) == ERROR_SUCCESS,
          "GetAdaptersAddresses");
    if (aa) {
        WCHAR adp[256] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, aa->AdapterName, -1, adp, 256);

        sz = sizeof(buf);
        rc = pReq4(2, NULL, adp, NULL, empty, empty, buf, &sz, NULL);
        CHECK(rc == ERROR_INVALID_PARAMETER, "DhcpRequestParams(real, empty) rc=%lu want 87", (unsigned long)rc);

        R7_DHCPCAPI_PARAMS reqs[2];
        memset(reqs, 0, sizeof(reqs));
        reqs[0].OptionId = 1;  /* OPTION_SUBNET_MASK */
        reqs[1].OptionId = 12; /* OPTION_HOST_NAME */
        R7_DHCPCAPI_PARAMS_ARRAY two = { 2, reqs };
        sz = 0;
        rc = pReq4(2, NULL, adp, NULL, empty, two, NULL, &sz, NULL);
        CHECK(rc == ERROR_MORE_DATA && sz >= 4, "DhcpRequestParams size query rc=%lu sz=%lu",
              (unsigned long)rc, (unsigned long)sz);

        DWORD bsz = sizeof(buf);
        rc = pReq4(2 | 1 /* SYNCHRONOUS | PERSISTENT */, NULL, adp, NULL, empty, two, buf, &bsz, L"R7PersistId");
        CHECK(rc == ERROR_SUCCESS && bsz == sz && reqs[0].nBytesData == 4 && reqs[0].Data != NULL,
              "DhcpRequestParams fetch+persist rc=%lu bsz=%lu", (unsigned long)rc, (unsigned long)bsz);
        CHECK(pUndo(0, NULL, adp, L"R7PersistId") == ERROR_SUCCESS, "DhcpUndoRequestParams");
        CHECK(pUndo(0, NULL, adp, L"R7PersistId") == ERROR_FILE_NOT_FOUND, "DhcpUndoRequestParams second");

        /* Sibling: Dhcpv6RequestParams rejects nParams==0 with non-NULL buffer too */
        if (h6) {
            typedef DWORD (WINAPI *fn_req6_t)(BOOL, void *, WCHAR *, void *,
                                              R7_DHCPV6_PARAMS_ARRAY, BYTE *, DWORD *);
            fn_req6_t pReq6 = (fn_req6_t)(void *)GetProcAddress(h6, "Dhcpv6RequestParams");
            if (pReq6) {
                R7_DHCPV6_PARAMS_ARRAY e6 = { 0, NULL };
                bsz = sizeof(buf);
                rc = pReq6(FALSE, NULL, adp, NULL, e6, buf, &bsz);
                CHECK(rc == ERROR_INVALID_PARAMETER, "Dhcpv6RequestParams(real, empty, buf) rc=%lu want 87",
                      (unsigned long)rc);
                bsz = sizeof(buf);
                rc = pReq6(FALSE, NULL, bogus, NULL, e6, buf, &bsz);
                CHECK(rc == ERROR_INVALID_PARAMETER, "Dhcpv6RequestParams(bogus, empty, buf) rc=%lu want 87",
                      (unsigned long)rc);
            }
        }
        free(aa);
    }
    pClean();

    /* Bug #39b: McastApiStartup clears GLE=0 on success + end-to-end MADCAP UID/version checks */
    DWORD mv = 1;
    SetLastError(0x55AA1234u);
    rc = pMStart(&mv);
    DWORD gle = GetLastError();
    CHECK(rc == ERROR_SUCCESS && mv == 1 && gle == 0,
          "McastApiStartup(1) rc=%lu mv=%lu gle=0x%lx", (unsigned long)rc, (unsigned long)mv, (unsigned long)gle);
    BYTE uid_buf[32] = { 0 };
    R7_MCAST_UID uid = { uid_buf, sizeof(uid_buf) };
    CHECK(pMGen(&uid) == ERROR_SUCCESS && uid.ClientUIDLength > 0, "McastGenUID");
    pMClean();

    mv = 99;
    rc = pMStart(&mv);
    CHECK(rc == ERROR_NOT_SUPPORTED && mv == 1, "McastApiStartup(99) rc=%lu mv=%lu",
          (unsigned long)rc, (unsigned long)mv);

    FreeLibrary(h4);
    if (h6) FreeLibrary(h6);
}

typedef struct {
    DWORD (WINAPI *pSet)(DWORD, void *);
    DWORD (WINAPI *pGet)(DWORD *, void *);
    DWORD init_val;
    DWORD set_rc;
    DWORD get_rc;
    DWORD after_val;
} dhcps_thr_ctx_t;

static DWORD WINAPI dhcps_worker_proc(LPVOID arg)
{
    dhcps_thr_ctx_t *c = (dhcps_thr_ctx_t *)arg;
    c->init_val = 0xDEADBEEFu;
    c->get_rc = c->pGet(&c->init_val, NULL);
    c->set_rc = c->pSet(0, NULL);
    c->after_val = 0xDEADBEEFu;
    c->pGet(&c->after_val, NULL);
    return 0;
}

static void test_dhcpsapi_r7(void)
{
    HMODULE h = LoadLibraryA("dhcpsapi.dll");
    CHECK(h != NULL, "LoadLibrary(dhcpsapi.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_ver_t)(LPWSTR, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *fn_dsinit_t)(void);
    typedef void  (WINAPI *fn_dsclean_t)(void);
    typedef DWORD (WINAPI *fn_set_t)(DWORD, void *);
    typedef DWORD (WINAPI *fn_get_t)(DWORD *, void *);

    fn_ver_t     pVer     = (fn_ver_t)(void *)GetProcAddress(h, "DhcpGetVersion");
    fn_dsinit_t  pDsInit  = (fn_dsinit_t)(void *)GetProcAddress(h, "DhcpDsInit");
    fn_dsclean_t pDsClean = (fn_dsclean_t)(void *)GetProcAddress(h, "DhcpDsCleanup");
    fn_set_t     pSet     = (fn_set_t)(void *)GetProcAddress(h, "DhcpSetThreadOptions");
    fn_get_t     pGet     = (fn_get_t)(void *)GetProcAddress(h, "DhcpGetThreadOptions");
    CHECK(pVer && pDsInit && pDsClean && pSet && pGet, "dhcpsapi exports");
    if (!pVer || !pDsInit || !pDsClean || !pSet || !pGet) { FreeLibrary(h); return; }

    /* Bug #40a: DhcpGetVersion(NULL, NULL, NULL) arch parity + valid local/remote/bad-ptr */
    SetLastError(0x55AA1234u);
    DWORD vr = pVer(NULL, NULL, NULL);
    DWORD vgle = GetLastError();
#ifdef __x86_64__
    CHECK(vr == 1753u && vgle == 0, "x64 DhcpGetVersion(NULL,NULL,NULL) rc=%lu gle=%lu",
          (unsigned long)vr, (unsigned long)vgle);
#else
    (void)vgle;
    CHECK(vr == 1780u, "i386 DhcpGetVersion(NULL,NULL,NULL) rc=%lu want 1780", (unsigned long)vr);
#endif
    DWORD maj = 0, minv = 0;
    SetLastError(0x55AA1234u);
    CHECK(pVer(NULL, &maj, &minv) == 1753u && GetLastError() == 0,
          "DhcpGetVersion(NULL, &maj, &min) -> 1753, GLE=0");
    CHECK(pVer(L"192.0.2.1", &maj, &minv) == 1722u,
          "DhcpGetVersion(remote) -> 1722");
    CHECK(pVer((LPWSTR)(uintptr_t)0x1000, &maj, &minv) == ERROR_INVALID_PARAMETER,
          "DhcpGetVersion(bad ptr) -> 87");

    /* Bug #40b: ThreadOptions before DhcpDsInit -> 87 + GLE=87 */
    DWORD opts = 0x12345678u;
    SetLastError(0x55AA1234u);
    DWORD r1 = pSet(0, NULL);
    DWORD g1 = GetLastError();
    SetLastError(0x55AA1234u);
    DWORD r2 = pGet(&opts, NULL);
    DWORD g2 = GetLastError();
    SetLastError(0x55AA1234u);
    DWORD r3 = pGet(NULL, NULL);
    DWORD g3 = GetLastError();
    CHECK(r1 == ERROR_INVALID_PARAMETER && g1 == ERROR_INVALID_PARAMETER,
          "pre-init DhcpSetThreadOptions r=%lu gle=%lu", (unsigned long)r1, (unsigned long)g1);
    CHECK(r2 == ERROR_INVALID_PARAMETER && g2 == ERROR_INVALID_PARAMETER && opts == 0x12345678u,
          "pre-init DhcpGetThreadOptions r=%lu gle=%lu", (unsigned long)r2, (unsigned long)g2);
    CHECK(r3 == ERROR_INVALID_PARAMETER && g3 == ERROR_INVALID_PARAMETER,
          "DhcpGetThreadOptions(NULL) r=%lu gle=%lu", (unsigned long)r3, (unsigned long)g3);

    /* End-to-end DhcpDsInit -> Set/Get -> bad args -> thread isolation -> nested refcount -> reset */
    CHECK(pDsInit() == ERROR_SUCCESS, "DhcpDsInit #1");
    SetLastError(0x55AA1234u);
    CHECK(pGet(&opts, NULL) == ERROR_SUCCESS && opts == 0 && GetLastError() == 0,
          "post-init default opts=0 gle=0");
    SetLastError(0x55AA1234u);
    CHECK(pSet(1u /* DHCP_FLAGS_DONT_ACCESS_DS */, NULL) == ERROR_SUCCESS && GetLastError() == 0,
          "SetThreadOptions(1)");
    CHECK(pGet(&opts, NULL) == ERROR_SUCCESS && opts == 1u, "GetThreadOptions == 1");

    /* Invalid flags / non-NULL reserved rejected without clobbering stored flags */
    CHECK(pSet(2u, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetThreadOptions(bad flag 2)");
    CHECK(pSet(0u, (void *)(uintptr_t)1) == ERROR_INVALID_PARAMETER, "SetThreadOptions(reserved!=NULL)");
    CHECK(pGet(&opts, (void *)(uintptr_t)1) == ERROR_INVALID_PARAMETER, "GetThreadOptions(reserved!=NULL)");
    CHECK(pGet(&opts, NULL) == ERROR_SUCCESS && opts == 1u, "stored opts still 1");

    /* Cross-thread isolation */
    dhcps_thr_ctx_t ctx = { pSet, pGet, 0, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, dhcps_worker_proc, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread dhcps_worker");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(ctx.get_rc == ERROR_SUCCESS && ctx.init_val == 0 &&
              ctx.set_rc == ERROR_SUCCESS && ctx.after_val == 0,
              "worker thread TLS isolated");
    }
    CHECK(pGet(&opts, NULL) == ERROR_SUCCESS && opts == 1u, "main thread opts still 1 after worker");

    /* Nested refcount keeps state until final cleanup, then fails 87 and resets on re-init */
    CHECK(pDsInit() == ERROR_SUCCESS, "DhcpDsInit #2");
    pDsClean();
    CHECK(pGet(&opts, NULL) == ERROR_SUCCESS && opts == 1u, "still active after 1st cleanup");
    pDsClean();
    CHECK(pGet(&opts, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER,
          "inactive after final cleanup");

    CHECK(pDsInit() == ERROR_SUCCESS, "DhcpDsInit #3 (fresh gen)");
    CHECK(pGet(&opts, NULL) == ERROR_SUCCESS && opts == 0u, "fresh gen resets opts to 0");
    pDsClean();
    FreeLibrary(h);
}

static void test_netapi32_r7(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "LoadLibrary(netapi32.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_val_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    fn_val_t pVal = (fn_val_t)(void *)GetProcAddress(h, "NetValidateName");
    CHECK(pVal != NULL, "NetValidateName export");
    if (!pVal) { FreeLibrary(h); return; }

    /* Bug #41: NULL lpName returns RPC_X_NULL_REF_POINTER (1780) */
    CHECK(pVal(NULL, NULL, NULL, NULL, 1) == 1780u, "NetValidateName(NULL, NULL, 1) -> 1780");
    CHECK(pVal(NULL, NULL, NULL, NULL, 2) == 1780u, "NetValidateName(NULL, NULL, 2) -> 1780");
    CHECK(pVal(NULL, NULL, NULL, NULL, 5) == 1780u, "NetValidateName(NULL, NULL, 5) -> 1780");

    /* General contract across all name types */
    CHECK(pVal(NULL, L"R7HOST01", NULL, NULL, 1) == 0u, "valid machine -> 0");
    CHECK(pVal(NULL, L"BAD/HOST", NULL, NULL, 1) == 2351u, "bad machine -> 2351");
    CHECK(pVal(NULL, L"R7WORKGRP", NULL, NULL, 2) == 0u, "valid workgroup -> 0");
    CHECK(pVal(NULL, L"BAD/GRP", NULL, NULL, 2) == 2695u, "bad workgroup -> 2695");
    CHECK(pVal(NULL, L"example.com", NULL, NULL, 3) == 1355u, "domain -> 1355");
    CHECK(pVal(NULL, L"example.com", NULL, NULL, 4) == 0u, "non-existent domain -> 0");
    CHECK(pVal(NULL, L"host.example.local", NULL, NULL, 5) == 0u, "valid DNS machine -> 0");
    CHECK(pVal(NULL, L"bad/host", NULL, NULL, 5) == 9560u, "bad DNS machine -> 9560");
    CHECK(pVal(NULL, L"R7HOST01", NULL, NULL, 99) == ERROR_INVALID_PARAMETER, "invalid type -> 87");
    CHECK(pVal(L"\\\\no-such-r7-server", L"R7HOST01", NULL, NULL, 1) == 1722u /* RPC_S_SERVER_UNAVAILABLE */,
          "remote unknown server -> 1722");

    FreeLibrary(h);
}

static void test_jsproxy_r7(void)
{
    HMODULE h = LoadLibraryA("jsproxy.dll");
    CHECK(h != NULL, "LoadLibrary(jsproxy.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *fn_init_t)(DWORD, char *, char *, void *, R7_PAC_BUF *);
    typedef BOOL (WINAPI *fn_deinit_t)(char *, DWORD);
    typedef BOOL (WINAPI *fn_get_t)(const char *, DWORD, char *, DWORD, char **, DWORD *);

    fn_init_t   pInit     = (fn_init_t)(void *)GetProcAddress(h, "InternetInitializeAutoProxyDll");
    fn_deinit_t pDeinit   = (fn_deinit_t)(void *)GetProcAddress(h, "InternetDeInitializeAutoProxyDll");
    fn_get_t    pGet      = (fn_get_t)(void *)GetProcAddress(h, "InternetGetProxyInfo");
    fn_init_t   pInitEx   = (fn_init_t)(void *)GetProcAddress(h, "InternetInitializeAutoProxyDllEx");
    fn_deinit_t pDeinitEx = (fn_deinit_t)(void *)GetProcAddress(h, "InternetDeInitializeAutoProxyDllEx");
    fn_get_t    pGetEx    = (fn_get_t)(void *)GetProcAddress(h, "InternetGetProxyInfoEx");
    CHECK(pInit && pDeinit && pGet && pInitEx && pDeinitEx && pGetEx, "jsproxy exports");
    if (!pInit || !pDeinit || !pGet || !pInitEx || !pDeinitEx || !pGetEx) { FreeLibrary(h); return; }

    /* Bug #42: non-Ex exports return FALSE leaving GLE untouched on Win11 26100 */
    const char *pac =
        "function FindProxyForURL(u, h) {\n"
        "  if (dnsDomainIs(h, \".r7.test\")) return \"PROXY r7.proxy:8080\";\n"
        "  return \"DIRECT\";\n"
        "}\n";
    R7_PAC_BUF sb = { sizeof(sb), (char *)pac, (DWORD)strlen(pac) + 1 };
    R7_PAC_BUF bad_sb = { 4, (char *)pac, (DWORD)strlen(pac) };

    SetLastError(0x55AA1234u);
    CHECK(!pInit(0, NULL, NULL, NULL, NULL) && GetLastError() == 0x55AA1234u, "non-Ex Init(NULL) FALSE+GLE");
    SetLastError(0x55AA1234u);
    CHECK(!pInit(0, NULL, NULL, NULL, &bad_sb) && GetLastError() == 0x55AA1234u, "non-Ex Init(badsz) FALSE+GLE");
    SetLastError(0x55AA1234u);
    CHECK(!pInit(0, NULL, NULL, NULL, &sb) && GetLastError() == 0x55AA1234u, "non-Ex Init(valid) FALSE+GLE");

    char *px = NULL;
    DWORD plen = 0;
    SetLastError(0x55AA1234u);
    CHECK(!pGet(NULL, 0, NULL, 0, NULL, NULL) && GetLastError() == 0x55AA1234u, "non-Ex Get(NULL) FALSE+GLE");
    SetLastError(0x55AA1234u);
    CHECK(!pGet("http://a.r7.test/", 17, (char *)"a.r7.test", 9, &px, &plen) &&
          GetLastError() == 0x55AA1234u && px == NULL, "non-Ex Get(valid) FALSE+GLE");
    SetLastError(0x55AA1234u);
    CHECK(!pDeinit(NULL, 0) && GetLastError() == 0x55AA1234u, "non-Ex DeInit FALSE+GLE");

    /* End-to-end *Ex PAC engine: buffer + file + script-abort error + env fallback */
    CHECK(pInitEx(0, NULL, NULL, NULL, &sb), "Ex Init(buffer)");
    CHECK(pGetEx("http://api.r7.test/v1", 21, (char *)"api.r7.test", 11, &px, &plen) &&
          px && strcmp(px, "PROXY r7.proxy:8080") == 0 && plen == (DWORD)strlen(px) + 1,
          "Ex GetProxyInfo(buffer) got '%s'", px ? px : "(null)");
    if (px) { GlobalFree(px); px = NULL; }
    CHECK(pGetEx("http://other.example/", 21, (char *)"other.example", 13, &px, &plen) &&
          px && strcmp(px, "DIRECT") == 0, "Ex GetProxyInfo(DIRECT)");
    if (px) { GlobalFree(px); px = NULL; }

    /* Loaded script runtime failure returns FALSE + ERROR_CAN_NOT_COMPLETE */
    const char *bad_pac = "function FindProxyForURL(u, h) { while (true) {} }";
    R7_PAC_BUF loop_sb = { sizeof(loop_sb), (char *)bad_pac, (DWORD)strlen(bad_pac) + 1 };
    CHECK(pInitEx(0, NULL, NULL, NULL, &loop_sb), "Ex Init(infinite loop)");
    SetLastError(0);
    CHECK(!pGetEx("http://x/", 9, (char *)"x", 1, &px, &plen) &&
          GetLastError() == ERROR_CAN_NOT_COMPLETE && px == NULL,
          "Ex loaded script abort -> ERROR_CAN_NOT_COMPLETE (gle=%lu)", (unsigned long)GetLastError());

    CHECK(pDeinitEx(NULL, 0), "Ex DeInit");

    /* Unloaded *Ex env fallback */
    SetEnvironmentVariableA("http_proxy", "http://env.r7.local:3128");
    CHECK(pGetEx("http://outside.test/", 20, (char *)"outside.test", 12, &px, &plen) &&
          px && strcmp(px, "PROXY env.r7.local:3128") == 0,
          "Ex unloaded env fallback got '%s'", px ? px : "(null)");
    if (px) { GlobalFree(px); px = NULL; }
    SetEnvironmentVariableA("http_proxy", NULL);

    /* File-backed PAC via *Ex (and non-Ex rejects the same file without touching GLE) */
    char tmpdir[MAX_PATH], ppath[MAX_PATH];
    if (GetTempPathA(MAX_PATH, tmpdir)) {
        snprintf(ppath, sizeof(ppath), "%stt_r7_1440.pac", tmpdir);
        HANDLE hf = CreateFileA(ppath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, pac, (DWORD)strlen(pac), &wr, NULL);
            CloseHandle(hf);

            SetLastError(0x55AA1234u);
            CHECK(!pInit(0, ppath, NULL, NULL, NULL) && GetLastError() == 0x55AA1234u,
                  "non-Ex Init(file) FALSE+GLE");
            CHECK(pInitEx(0, ppath, NULL, NULL, NULL), "Ex Init(file)");
            CHECK(pGetEx("http://svc.r7.test/", 19, (char *)"svc.r7.test", 11, &px, &plen) &&
                  px && strcmp(px, "PROXY r7.proxy:8080") == 0, "Ex Get(file)");
            if (px) { GlobalFree(px); px = NULL; }
            CHECK(pDeinitEx(NULL, 0), "Ex DeInit(file)");
            DeleteFileA(ppath);
        }
    }

    FreeLibrary(h);
}

int main(void)
{
    test_dhcpcsvc_r7();
    test_dhcpsapi_r7();
    test_netapi32_r7();
    test_jsproxy_r7();
    printf("passed=%d failed=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_FUZZ_R7_1440 OK\n");
    return g_fail == 0 ? 0 : 1;
}
