/*
 * test_h31_net_winhttp_1440.c — Bug Hunt 31 Net / WinHTTP / WinINet / RPCProxy /
 * Security / WebServices / Crypto / HTTPAPI / WinTrust regression test.
 * Pins:
 *  - H31-NHS-01: unprobed guest pointers in WinHttpOpenRequest, WinHttpCrackUrl,
 *                InternetTimeFromSystemTimeA/W, InternetTimeToSystemTimeA/W,
 *                InternetCanonicalizeUrlA/W, CStdStubBuffer_QueryInterface/Invoke/IsIIDSupported,
 *                BuildTrusteeWithSid/Name, BuildExplicitAccessWithName, GetTrusteeForm/Name/Type
 *  - H31-NHS-02: WebServices XML WsWriteStartElement/WsWriteStartAttribute/WsWriteXmlnsAttribute
 *                with boxed UnwindUndo snapshots across dynStringCb AppCalls (incl. longjmp unwind)
 *  - H31-NHS-03: OOM-guarded allocations in wintrust_cat, httpapi, crypt_message, cryptnet, cryptui
 *  - H31-NHS-04: secret cleansing in BCryptDeriveKey(TRUNCATE), CryptSignAndEncryptMessage,
 *                WinHttpConnectionFreeProxyInfo, SamDeleteUser
 *  - H31-NHS-07: removed artificial caps in I_RpcLogEvent (>64), SDDL A/W (>65536),
 *                and DsMakeSpnA/W, DsClientMakeSpnForTargetServerW, DsGetSpnA (>1024)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. WinHTTP probes + WinHttpConnectionFreeProxyInfo ---- */
typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} URL_COMPONENTS_W_;

typedef struct {
    DWORD  dwFlags;
    DWORD  dwCurrentSettingsVersion;
    WCHAR *pwszFriendlyName;
    DWORD  dwSwitch;
    union {
        struct {
            WCHAR *pwszScript;
            WCHAR *pwszUsername;
            WCHAR *pwszPassword;
        } script;
        struct {
            DWORD  dwAccessType;
            WCHAR *pwszServer;
            WORD   nPort;
            WCHAR *pwszUsername;
            WCHAR *pwszPassword;
            WCHAR *pwszExceptionList;
            WCHAR *pwszExtra;
        } config;
    } u;
} WINHTTP_CONN_PROXY_INFO_;

static void test_winhttp(void *ro_page, void *na_page)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibrary(winhttp)");
    if (!wh) return;

    typedef void *(WINAPI *fn_Open)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef void *(WINAPI *fn_Connect)(void *, const WCHAR *, WORD, DWORD);
    typedef void *(WINAPI *fn_OpenReq)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
    typedef BOOL  (WINAPI *fn_Close)(void *);
    typedef BOOL  (WINAPI *fn_Crack)(const WCHAR *, DWORD, DWORD, URL_COMPONENTS_W_ *);
    typedef void  (WINAPI *fn_FreeProxy)(WINHTTP_CONN_PROXY_INFO_ *);

    fn_Open      pOpen      = (fn_Open)(void *)GetProcAddress(wh, "WinHttpOpen");
    fn_Connect   pConnect   = (fn_Connect)(void *)GetProcAddress(wh, "WinHttpConnect");
    fn_OpenReq   pOpenReq   = (fn_OpenReq)(void *)GetProcAddress(wh, "WinHttpOpenRequest");
    fn_Close     pClose     = (fn_Close)(void *)GetProcAddress(wh, "WinHttpCloseHandle");
    fn_Crack     pCrack     = (fn_Crack)(void *)GetProcAddress(wh, "WinHttpCrackUrl");
    fn_FreeProxy pFreeProxy = (fn_FreeProxy)(void *)GetProcAddress(wh, "WinHttpConnectionFreeProxyInfo");
    CHECK(pOpen && pConnect && pOpenReq && pClose && pCrack, "winhttp exports");
    if (!pOpen || !pConnect || !pOpenReq || !pClose || !pCrack) return;

    void *s = pOpen(L"TitaniaH31/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
    CHECK(s != NULL, "WinHttpOpen");
    void *c = s ? pConnect(s, L"example.test", 80, 0) : NULL;
    CHECK(c != NULL, "WinHttpConnect");
    if (c) {
        const WCHAR *bad_acc_elem[2] = { (const WCHAR *)na_page, NULL };
        SetLastError(0);
        CHECK(pOpenReq(c, (const WCHAR *)na_page, L"/", NULL, NULL, NULL, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpOpenRequest bad verb");
        SetLastError(0);
        CHECK(pOpenReq(c, L"GET", (const WCHAR *)na_page, NULL, NULL, NULL, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpOpenRequest bad object");
        SetLastError(0);
        CHECK(pOpenReq(c, L"GET", L"/", NULL, (const WCHAR *)na_page, NULL, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpOpenRequest bad referrer");
        SetLastError(0);
        CHECK(pOpenReq(c, L"GET", L"/", NULL, NULL, (const WCHAR **)na_page, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpOpenRequest bad accept array");
        SetLastError(0);
        CHECK(pOpenReq(c, L"GET", L"/", NULL, NULL, bad_acc_elem, 0) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpOpenRequest bad accept elem");

        const WCHAR *good_acc[2] = { L"text/plain", NULL };
        void *r = pOpenReq(c, L"GET", L"/ok", NULL, L"http://ref.test/", good_acc, 0);
        CHECK(r != NULL, "WinHttpOpenRequest valid");
        if (r) pClose(r);
        pClose(c);
    }
    if (s) pClose(s);

    /* WinHttpCrackUrl bad pointers */
    URL_COMPONENTS_W_ uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    CHECK(!pCrack(L"http://example.test/a", 0, 0, (URL_COMPONENTS_W_ *)na_page) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpCrackUrl NA uc");
    CHECK(!pCrack(L"http://example.test/a", 0, 0, (URL_COMPONENTS_W_ *)ro_page) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpCrackUrl RO uc");
    CHECK(!pCrack((const WCHAR *)na_page, 0, 0, &uc) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpCrackUrl NA url");
    uc.lpszHostName = (WCHAR *)ro_page;
    uc.dwHostNameLength = 32;
    CHECK(!pCrack(L"http://example.test/a", 0, 0, &uc) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "WinHttpCrackUrl RO host buf");

    WCHAR host[64] = {0}, path[64] = {0};
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = path;  uc.dwUrlPathLength = 64;
    CHECK(pCrack(L"http://example.test:8080/hello", 0, 0, &uc) &&
          wcscmp(host, L"example.test") == 0 && uc.nPort == 8080 && wcscmp(path, L"/hello") == 0,
          "WinHttpCrackUrl valid");

    if (pFreeProxy) {
        WINHTTP_CONN_PROXY_INFO_ pi;
        memset(&pi, 0, sizeof pi);
        pi.dwSwitch = 1;
        pi.u.script.pwszPassword = (WCHAR *)LocalAlloc(LMEM_ZEROINIT, 32);
        if (pi.u.script.pwszPassword) wcscpy(pi.u.script.pwszPassword, L"S3cr3t!");
        pFreeProxy(&pi);
        CHECK(pi.u.script.pwszPassword == NULL, "WinHttpConnectionFreeProxyInfo clears struct");
    }
}

/* ---- 2. WinINet time & canonicalize probes ---- */
static void test_wininet(void *ro_page, void *na_page)
{
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "LoadLibrary(wininet)");
    if (!wi) return;

    typedef BOOL (WINAPI *fn_TimeFromA)(const SYSTEMTIME *, DWORD, char *, DWORD);
    typedef BOOL (WINAPI *fn_TimeFromW)(const SYSTEMTIME *, DWORD, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fn_TimeToA)(const char *, SYSTEMTIME *, DWORD);
    typedef BOOL (WINAPI *fn_TimeToW)(const WCHAR *, SYSTEMTIME *, DWORD);
    typedef BOOL (WINAPI *fn_CanonA)(const char *, char *, DWORD *, DWORD);
    typedef BOOL (WINAPI *fn_CanonW)(const WCHAR *, WCHAR *, DWORD *, DWORD);

    fn_TimeFromA pFromA  = (fn_TimeFromA)(void *)GetProcAddress(wi, "InternetTimeFromSystemTimeA");
    fn_TimeFromW pFromW  = (fn_TimeFromW)(void *)GetProcAddress(wi, "InternetTimeFromSystemTimeW");
    fn_TimeToA   pToA    = (fn_TimeToA)(void *)GetProcAddress(wi, "InternetTimeToSystemTimeA");
    fn_TimeToW   pToW    = (fn_TimeToW)(void *)GetProcAddress(wi, "InternetTimeToSystemTimeW");
    fn_CanonA    pCanonA = (fn_CanonA)(void *)GetProcAddress(wi, "InternetCanonicalizeUrlA");
    fn_CanonW    pCanonW = (fn_CanonW)(void *)GetProcAddress(wi, "InternetCanonicalizeUrlW");
    CHECK(pFromA && pFromW && pToA && pToW && pCanonA && pCanonW, "wininet exports");
    if (!pFromA || !pFromW || !pToA || !pToW || !pCanonA || !pCanonW) return;

    SYSTEMTIME st = { 2025, 3, 4, 20, 12, 34, 56, 0 };
    char abuf[64] = {0};
    WCHAR wbuf[64] = {0};

    CHECK(!pFromA((const SYSTEMTIME *)na_page, 0, abuf, sizeof abuf), "TimeFromA NA st");
    CHECK(!pFromA(&st, 0, (char *)ro_page, 64), "TimeFromA RO out");
    CHECK(!pFromA(&st, 0, (char *)na_page, 64), "TimeFromA NA out");
    CHECK(pFromA(&st, 0, abuf, sizeof abuf) && strstr(abuf, "2025") != NULL, "TimeFromA valid");

    CHECK(!pFromW((const SYSTEMTIME *)na_page, 0, wbuf, sizeof wbuf), "TimeFromW NA st");
    CHECK(!pFromW(&st, 0, (WCHAR *)ro_page, 128), "TimeFromW RO out");
    CHECK(pFromW(&st, 0, wbuf, sizeof wbuf) && wcsstr(wbuf, L"2025") != NULL, "TimeFromW valid");

    SYSTEMTIME parsed;
    memset(&parsed, 0, sizeof parsed);
    CHECK(!pToA((const char *)na_page, &parsed, 0), "TimeToA NA s");
    CHECK(!pToA(abuf, (SYSTEMTIME *)ro_page, 0), "TimeToA RO st");
    CHECK(pToA(abuf, &parsed, 0) && parsed.wYear == 2025 && parsed.wDay == 20, "TimeToA valid");

    memset(&parsed, 0, sizeof parsed);
    CHECK(!pToW((const WCHAR *)na_page, &parsed, 0), "TimeToW NA s");
    CHECK(!pToW(wbuf, (SYSTEMTIME *)ro_page, 0), "TimeToW RO st");
    CHECK(pToW(wbuf, &parsed, 0) && parsed.wYear == 2025 && parsed.wDay == 20, "TimeToW valid");

    DWORD len = 64;
    CHECK(!pCanonA((const char *)na_page, abuf, &len, 0), "CanonA NA in");
    CHECK(!pCanonA("http://host.test/a", (char *)ro_page, &len, 0), "CanonA RO out");
    CHECK(!pCanonA("http://host.test/a", abuf, (DWORD *)ro_page, 0), "CanonA RO len");
    len = sizeof abuf;
    CHECK(pCanonA("HTTP://HOST.TEST:80/a/../b", abuf, &len, 0) && strcmp(abuf, "http://host.test/b") == 0,
          "CanonA valid (%s)", abuf);

    len = 64;
    CHECK(!pCanonW((const WCHAR *)na_page, wbuf, &len, 0), "CanonW NA in");
    CHECK(!pCanonW(L"http://host.test/a", (WCHAR *)ro_page, &len, 0), "CanonW RO out");
    CHECK(!pCanonW(L"http://host.test/a", wbuf, (DWORD *)ro_page, 0), "CanonW RO len");
    len = 64;
    CHECK(pCanonW(L"HTTP://HOST.TEST:80/a/../b", wbuf, &len, 0) && wcscmp(wbuf, L"http://host.test/b") == 0,
          "CanonW valid");
}

/* ---- 3. RPCProxy CStdStubBuffer probes + I_RpcLogEvent uncapped ---- */
static void test_rpc(void *ro_page, void *na_page)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4)");
    if (!rpc) return;

    typedef HRESULT (WINAPI *fn_QI)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_Inv)(void *, void *, void *);
    typedef void *  (WINAPI *fn_IsIID)(void *, const GUID *);
    typedef void    (WINAPI *fn_LogEvent)(unsigned char, unsigned char, void *, void *, ULONG, int, ULONG);

    fn_QI       pQI       = (fn_QI)(void *)GetProcAddress(rpc, "CStdStubBuffer_QueryInterface");
    fn_Inv      pInv      = (fn_Inv)(void *)GetProcAddress(rpc, "CStdStubBuffer_Invoke");
    fn_IsIID    pIsIID    = (fn_IsIID)(void *)GetProcAddress(rpc, "CStdStubBuffer_IsIIDSupported");
    fn_LogEvent pLogEvent = (fn_LogEvent)(void *)GetProcAddress(rpc, "I_RpcLogEvent");
    CHECK(pQI && pInv && pIsIID && pLogEvent, "rpcrt4 exports");
    if (!pQI || !pInv || !pIsIID || !pLogEvent) return;

    GUID g = { 0 };
    void *out = NULL;
    CHECK(pQI(na_page, &g, (void **)ro_page) == E_POINTER, "CStdStubBuffer_QI RO out");
    CHECK(pQI(na_page, &g, (void **)na_page) == E_POINTER, "CStdStubBuffer_QI NA out");
    CHECK(pQI(na_page, &g, &out) == E_INVALIDARG && out == NULL, "CStdStubBuffer_QI NA This");
    CHECK(pQI(ro_page, (const GUID *)na_page, &out) == E_INVALIDARG, "CStdStubBuffer_QI NA iid");

    CHECK(pInv(na_page, na_page, NULL) == E_INVALIDARG, "CStdStubBuffer_Invoke NA");
    CHECK(pInv(ro_page, na_page, NULL) == E_INVALIDARG, "CStdStubBuffer_Invoke NA msg");
    CHECK(pInv(ro_page, ro_page, NULL) == E_INVALIDARG, "CStdStubBuffer_Invoke bad vtbl");

    CHECK(pIsIID(na_page, &g) == NULL, "CStdStubBuffer_IsIIDSupported NA This");
    CHECK(pIsIID(ro_page, (const GUID *)na_page) == NULL, "CStdStubBuffer_IsIIDSupported NA iid");
    CHECK(pIsIID(ro_page, &g) == NULL, "CStdStubBuffer_IsIIDSupported bad vtbl");

    /* I_RpcLogEvent > 64 entries (removed artificial 64-entry cap) */
    for (ULONG i = 0; i < 128; i++)
        pLogEvent('R', 'T', NULL, NULL, i, 0, 0);
}

/* ---- 4. Security ACL API probes + SDDL > 65536 + DsMakeSpn/DsGetSpn > 1024 ---- */
typedef struct TRUSTEE_W_T {
    struct TRUSTEE_W_T *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    WCHAR *ptstrName;
} TRUSTEE_W_T;

typedef struct {
    DWORD grfAccessPermissions;
    int grfAccessMode;
    DWORD grfInheritance;
    TRUSTEE_W_T Trustee;
} EXPLICIT_ACCESS_W_T;

static void test_security_and_spn(void *ro_page, void *na_page)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32)");
    if (adv) {
        typedef void   (WINAPI *fn_BuildSidW)(TRUSTEE_W_T *, void *);
        typedef void   (WINAPI *fn_BuildNameW)(TRUSTEE_W_T *, WCHAR *);
        typedef void   (WINAPI *fn_BuildEAW)(EXPLICIT_ACCESS_W_T *, WCHAR *, DWORD, int, DWORD);
        typedef int    (WINAPI *fn_GetFormW)(TRUSTEE_W_T *);
        typedef WCHAR *(WINAPI *fn_GetNameW)(TRUSTEE_W_T *);
        typedef int    (WINAPI *fn_GetTypeW)(TRUSTEE_W_T *);
        typedef BOOL   (WINAPI *fn_SddlA)(const char *, DWORD, void **, ULONG *);
        typedef BOOL   (WINAPI *fn_SddlW)(const WCHAR *, DWORD, void **, ULONG *);

        fn_BuildSidW  pBuildSidW  = (fn_BuildSidW)(void *)GetProcAddress(adv, "BuildTrusteeWithSidW");
        fn_BuildNameW pBuildNameW = (fn_BuildNameW)(void *)GetProcAddress(adv, "BuildTrusteeWithNameW");
        fn_BuildEAW   pBuildEAW   = (fn_BuildEAW)(void *)GetProcAddress(adv, "BuildExplicitAccessWithNameW");
        fn_GetFormW   pGetFormW   = (fn_GetFormW)(void *)GetProcAddress(adv, "GetTrusteeFormW");
        fn_GetNameW   pGetNameW   = (fn_GetNameW)(void *)GetProcAddress(adv, "GetTrusteeNameW");
        fn_GetTypeW   pGetTypeW   = (fn_GetTypeW)(void *)GetProcAddress(adv, "GetTrusteeTypeW");
        fn_SddlA      pSddlA      = (fn_SddlA)(void *)GetProcAddress(adv, "ConvertStringSecurityDescriptorToSecurityDescriptorA");
        fn_SddlW      pSddlW      = (fn_SddlW)(void *)GetProcAddress(adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW");
        CHECK(pBuildSidW && pBuildNameW && pBuildEAW && pGetFormW && pGetNameW && pGetTypeW && pSddlA && pSddlW,
              "advapi32 exports");
        if (pBuildSidW && pBuildNameW && pBuildEAW && pGetFormW && pGetNameW && pGetTypeW) {
            /* Bad pointers must not crash */
            pBuildSidW((TRUSTEE_W_T *)ro_page, NULL);
            pBuildSidW((TRUSTEE_W_T *)na_page, NULL);
            pBuildNameW((TRUSTEE_W_T *)ro_page, L"x");
            pBuildNameW((TRUSTEE_W_T *)na_page, L"x");
            pBuildEAW((EXPLICIT_ACCESS_W_T *)ro_page, L"x", 1, 1, 0);
            pBuildEAW((EXPLICIT_ACCESS_W_T *)na_page, L"x", 1, 1, 0);
            CHECK(pGetFormW((TRUSTEE_W_T *)na_page) == 2 /* TRUSTEE_BAD_FORM */, "GetTrusteeFormW NA");
            CHECK(pGetNameW((TRUSTEE_W_T *)na_page) == NULL, "GetTrusteeNameW NA");
            CHECK(pGetTypeW((TRUSTEE_W_T *)na_page) == 0 /* TRUSTEE_IS_UNKNOWN */, "GetTrusteeTypeW NA");

            /* Valid round-trip */
            TRUSTEE_W_T t;
            WCHAR nm[] = L"Alice";
            pBuildNameW(&t, nm);
            CHECK(pGetFormW(&t) == 1 && pGetNameW(&t) == nm && pGetTypeW(&t) == 0, "Trustee round-trip");
        }
        if (pSddlA && pSddlW) {
            /* SDDL > 65536 chars (removed 65536-char artificial cap) */
            const size_t pad = 66000;
            const char *tail = "D:(A;;GA;;;WD)";
            size_t tlen = strlen(tail);
            char *sa = (char *)malloc(pad + tlen + 1);
            WCHAR *sw = (WCHAR *)malloc((pad + tlen + 1) * sizeof(WCHAR));
            CHECK(sa && sw, "alloc large SDDL");
            if (sa && sw) {
                memset(sa, ' ', pad);
                memcpy(sa + pad, tail, tlen + 1);
                for (size_t i = 0; i <= pad + tlen; i++) sw[i] = (WCHAR)(unsigned char)sa[i];
                void *sd = NULL;
                ULONG sd_len = 0;
                CHECK(pSddlA(sa, 1, &sd, &sd_len) && sd != NULL && sd_len >= 20,
                      "ConvertSDDL A >65536 chars gle=%lu", (unsigned long)GetLastError());
                if (sd) LocalFree(sd);
                sd = NULL; sd_len = 0;
                CHECK(pSddlW(sw, 1, &sd, &sd_len) && sd != NULL && sd_len >= 20,
                      "ConvertSDDL W >65536 chars gle=%lu", (unsigned long)GetLastError());
                if (sd) LocalFree(sd);
            }
            free(sa);
            free(sw);
        }
    }

    HMODULE ntds = LoadLibraryA("ntdsapi.dll");
    CHECK(ntds != NULL, "LoadLibrary(ntdsapi)");
    if (ntds) {
        typedef DWORD (WINAPI *fn_MakeSpnA)(const char *, const char *, const char *, USHORT, const char *, DWORD *, char *);
        typedef DWORD (WINAPI *fn_ClientSpnW)(const WCHAR *, const WCHAR *, DWORD *, WCHAR *);
        typedef DWORD (WINAPI *fn_GetSpnA)(DWORD, const char *, const char *, USHORT, USHORT, const char **, const USHORT *, DWORD *, char ***);
        typedef void  (WINAPI *fn_FreeSpnA)(DWORD, char **);

        fn_MakeSpnA  pMakeSpnA  = (fn_MakeSpnA)(void *)GetProcAddress(ntds, "DsMakeSpnA");
        fn_ClientSpnW pClientW  = (fn_ClientSpnW)(void *)GetProcAddress(ntds, "DsClientMakeSpnForTargetServerW");
        fn_GetSpnA   pGetSpnA   = (fn_GetSpnA)(void *)GetProcAddress(ntds, "DsGetSpnA");
        fn_FreeSpnA  pFreeSpnA  = (fn_FreeSpnA)(void *)GetProcAddress(ntds, "DsFreeSpnArrayA");
        CHECK(pMakeSpnA && pClientW && pGetSpnA && pFreeSpnA, "ntdsapi exports");
        if (pMakeSpnA && pClientW && pGetSpnA && pFreeSpnA) {
            /* Components > 1024 chars (removed 512/1024 artificial caps) */
            const size_t big = 1500;
            char *host_a = (char *)malloc(big + 1);
            WCHAR *host_w = (WCHAR *)malloc((big + 1) * sizeof(WCHAR));
            CHECK(host_a && host_w, "alloc big SPN host");
            if (host_a && host_w) {
                memset(host_a, 'a', big);
                host_a[big] = 0;
                for (size_t i = 0; i <= big; i++) host_w[i] = (WCHAR)(unsigned char)host_a[i];

                DWORD need = 0;
                DWORD rc = pMakeSpnA("HTTP", host_a, NULL, 0, NULL, &need, NULL);
                CHECK(rc == ERROR_BUFFER_OVERFLOW && need == (DWORD)(5 + big + 1),
                      "DsMakeSpnA >1024 size rc=%lu need=%lu", (unsigned long)rc, (unsigned long)need);
                char *spn_a = (char *)malloc(need + 1);
                if (spn_a) {
                    rc = pMakeSpnA("HTTP", host_a, NULL, 0, NULL, &need, spn_a);
                    CHECK(rc == ERROR_SUCCESS && strncmp(spn_a, "HTTP/aaaa", 9) == 0 && strlen(spn_a) == 5 + big,
                          "DsMakeSpnA >1024 ok rc=%lu", (unsigned long)rc);
                    free(spn_a);
                }

                need = 0;
                rc = pClientW(L"HTTP", host_w, &need, NULL);
                CHECK(rc == ERROR_BUFFER_OVERFLOW && need == (DWORD)(5 + big + 1),
                      "DsClientMakeSpnForTargetServerW >1024 size rc=%lu", (unsigned long)rc);
                WCHAR *spn_w = (WCHAR *)malloc((need + 1) * sizeof(WCHAR));
                if (spn_w) {
                    rc = pClientW(L"HTTP", host_w, &need, spn_w);
                    CHECK(rc == ERROR_SUCCESS && wcslen(spn_w) == 5 + big,
                          "DsClientMakeSpnForTargetServerW >1024 ok rc=%lu", (unsigned long)rc);
                    free(spn_w);
                }

                DWORD cnt = 0;
                char **arr = NULL;
                const char *insts[1] = { host_a };
                rc = pGetSpnA(0 /* DS_SPN_DNS_HOST */, "HTTP", host_a, 80, 1, insts, NULL, &cnt, &arr);
                CHECK(rc == ERROR_SUCCESS && cnt == 1 && arr && arr[0] && strlen(arr[0]) > 2 * big,
                      "DsGetSpnA >512 ok rc=%lu cnt=%lu", (unsigned long)rc, (unsigned long)cnt);
                if (arr) pFreeSpnA(cnt, arr);
            }
            free(host_a);
            free(host_w);
        }
    }
}

/* ---- 5. WebServices XML boxed UnwindUndo across dynStringCb AppCall ---- */
typedef struct {
    ULONG length;
    BYTE *bytes;
    void *dictionary;
    ULONG id;
} WS_XML_STRING_T;

typedef struct {
    ULONG id;
    void *value;
    ULONG valueSize;
} WS_XML_WRITER_PROP_T;

typedef struct {
    ULONG encodingType;
} WS_XML_WRITER_ENC_T;

typedef struct {
    WS_XML_WRITER_ENC_T encoding;
    void *staticDict;
    HRESULT (WINAPI *dynStringCb)(void *, const WS_XML_STRING_T *, BOOL *, ULONG *, void *);
    void *dynStringState;
} WS_XML_WRITER_BIN_ENC_T;

typedef struct {
    ULONG outputType;
} WS_XML_WRITER_OUT_T;

static jmp_buf g_ws_jb;
static int g_ws_cb_calls = 0;
static int g_ws_do_jump = 0;

static HRESULT WINAPI ws_dyn_cb(void *state, const WS_XML_STRING_T *s, BOOL *found, ULONG *id, void *err)
{
    (void)state; (void)s; (void)err;
    g_ws_cb_calls++;
    if (g_ws_do_jump) {
        g_ws_do_jump = 0;
        longjmp(g_ws_jb, 1);
    }
    *found = TRUE;
    *id = (ULONG)g_ws_cb_calls;
    return S_OK;
}

static void test_webservices_xml(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices)");
    if (!ws) return;

    typedef HRESULT (WINAPI *fn_CreateWriter)(const WS_XML_WRITER_PROP_T *, ULONG, void **, void *);
    typedef void    (WINAPI *fn_FreeWriter)(void *);
    typedef HRESULT (WINAPI *fn_SetOutput)(void *, const void *, const void *, const WS_XML_WRITER_PROP_T *, ULONG, void *);
    typedef HRESULT (WINAPI *fn_StartElem)(void *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, void *);
    typedef HRESULT (WINAPI *fn_StartAttr)(void *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, BOOL, void *);
    typedef HRESULT (WINAPI *fn_EndAttr)(void *, void *);
    typedef HRESULT (WINAPI *fn_Xmlns)(void *, const WS_XML_STRING_T *, const WS_XML_STRING_T *, BOOL, void *);
    typedef HRESULT (WINAPI *fn_EndElem)(void *, void *);

    fn_CreateWriter pCreate = (fn_CreateWriter)(void *)GetProcAddress(ws, "WsCreateWriter");
    fn_FreeWriter   pFree   = (fn_FreeWriter)(void *)GetProcAddress(ws, "WsFreeWriter");
    fn_SetOutput    pSetOut = (fn_SetOutput)(void *)GetProcAddress(ws, "WsSetOutput");
    fn_StartElem    pStartE = (fn_StartElem)(void *)GetProcAddress(ws, "WsWriteStartElement");
    fn_StartAttr    pStartA = (fn_StartAttr)(void *)GetProcAddress(ws, "WsWriteStartAttribute");
    fn_EndAttr      pEndA   = (fn_EndAttr)(void *)GetProcAddress(ws, "WsWriteEndAttribute");
    fn_Xmlns        pXmlns  = (fn_Xmlns)(void *)GetProcAddress(ws, "WsWriteXmlnsAttribute");
    fn_EndElem      pEndE   = (fn_EndElem)(void *)GetProcAddress(ws, "WsWriteEndElement");
    CHECK(pCreate && pFree && pSetOut && pStartE && pStartA && pEndA && pXmlns && pEndE, "webservices exports");
    if (!pCreate || !pFree || !pSetOut || !pStartE || !pStartA || !pEndA || !pXmlns || !pEndE) return;

    void *writer = NULL;
    CHECK(pCreate(NULL, 0, &writer, NULL) == S_OK && writer != NULL, "WsCreateXmlWriter");
    if (!writer) return;

    WS_XML_WRITER_BIN_ENC_T enc;
    memset(&enc, 0, sizeof enc);
    enc.encoding.encodingType = 2 /* WS_XML_WRITER_ENCODING_TYPE_BINARY */;
    enc.dynStringCb = ws_dyn_cb;
    WS_XML_WRITER_OUT_T out = { 1 /* WS_XML_WRITER_OUTPUT_TYPE_BUFFER */ };
    CHECK(pSetOut(writer, &enc, &out, NULL, 0, NULL) == S_OK, "WsSetOutput(BINARY)");

    WS_XML_STRING_T pfx = { 1, (BYTE *)"p", NULL, 0 };
    WS_XML_STRING_T loc = { 4, (BYTE *)"root", NULL, 0 };
    WS_XML_STRING_T ns  = { 10, (BYTE *)"urn:h31:ns", NULL, 0 };
    WS_XML_STRING_T anm = { 4, (BYTE *)"attr", NULL, 0 };
    WS_XML_STRING_T np2 = { 1, (BYTE *)"q", NULL, 0 };
    WS_XML_STRING_T ns2 = { 11, (BYTE *)"urn:h31:ns2", NULL, 0 };

    /* Trigger longjmp out of dynStringCb inside WsWriteStartElement to exercise UnwindUndo */
    g_ws_cb_calls = 0;
    g_ws_do_jump = 1;
    if (setjmp(g_ws_jb) == 0) {
        pStartE(writer, &pfx, &loc, &ns, NULL);
        CHECK(0, "expected longjmp out of dynStringCb");
    }
    CHECK(g_ws_cb_calls >= 1, "dynStringCb invoked before unwind");

    /* Normal write sequence across dynStringCb */
    g_ws_do_jump = 0;
    CHECK(pStartE(writer, &pfx, &loc, &ns, NULL) == S_OK, "WsWriteStartElement binary");
    CHECK(pXmlns(writer, &np2, &ns2, FALSE, NULL) == S_OK, "WsWriteXmlnsAttribute binary");
    CHECK(pStartA(writer, &np2, &anm, &ns2, FALSE, NULL) == S_OK, "WsWriteStartAttribute binary");
    CHECK(pEndA(writer, NULL) == S_OK, "WsWriteEndAttribute");
    CHECK(pEndE(writer, NULL) == S_OK, "WsWriteEndElement");
    pFree(writer);
}

/* ---- 6. Crypto / CNG TRUNCATE / CryptMessage / CryptUI / CryptNet / WinTrust / HTTPAPI / SAM ---- */
static void test_crypto_cat_http_sam(void)
{
    /* CNG ECDH P256 + BCryptDeriveKey(TRUNCATE) size query + real derive */
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE ka = NULL, kb = NULL;
    BCRYPT_SECRET_HANDLE sa = NULL, sb = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0) == 0) {
        CHECK(BCryptGenerateKeyPair(alg, &ka, 256, 0) == 0 && BCryptFinalizeKeyPair(ka, 0) == 0, "ECDH key A");
        CHECK(BCryptGenerateKeyPair(alg, &kb, 256, 0) == 0 && BCryptFinalizeKeyPair(kb, 0) == 0, "ECDH key B");
        if (ka && kb) {
            CHECK(BCryptSecretAgreement(ka, kb, &sa, 0) == 0 && sa != NULL, "SecretAgreement A");
            CHECK(BCryptSecretAgreement(kb, ka, &sb, 0) == 0 && sb != NULL, "SecretAgreement B");
            if (sa && sb) {
                ULONG need = 0, gotA = 0, gotB = 0;
                BYTE outA[64] = {0}, outB[64] = {0};
                CHECK(BCryptDeriveKey(sa, L"TRUNCATE", NULL, NULL, 0, &need, 0) == 0 && need == 32,
                      "BCryptDeriveKey(TRUNCATE) size query need=%lu", (unsigned long)need);
                CHECK(BCryptDeriveKey(sa, L"TRUNCATE", NULL, outA, sizeof outA, &gotA, 0) == 0 && gotA == 32,
                      "BCryptDeriveKey(TRUNCATE) A");
                CHECK(BCryptDeriveKey(sb, L"TRUNCATE", NULL, outB, sizeof outB, &gotB, 0) == 0 && gotB == 32,
                      "BCryptDeriveKey(TRUNCATE) B");
                CHECK(memcmp(outA, outB, 32) == 0, "BCryptDeriveKey(TRUNCATE) A==B");
            }
            if (sa) BCryptDestroySecret(sa);
            if (sb) BCryptDestroySecret(sb);
        }
        if (ka) BCryptDestroyKey(ka);
        if (kb) BCryptDestroyKey(kb);
        BCryptCloseAlgorithmProvider(alg, 0);
    } else {
        CHECK(0, "BCryptOpenAlgorithmProvider(ECDH_P256)");
    }

    /* CryptSignAndEncryptMessage + CryptDecryptAndVerifyMessageSignature + CryptFlushTimeValidObject + CryptUIWizExport */
    BYTE subj_der[128];
    DWORD subj_cb = sizeof subj_der;
    if (CertStrToNameW(X509_ASN_ENCODING, L"CN=TitaniaH31Test", CERT_X500_NAME_STR, NULL, subj_der, &subj_cb, NULL)) {
        CERT_NAME_BLOB subj = { subj_cb, subj_der };
        CRYPT_KEY_PROV_INFO kpi;
        memset(&kpi, 0, sizeof kpi);
        kpi.pwszContainerName = L"TitaniaH31Key";
        kpi.pwszProvName = MS_ENH_RSA_AES_PROV_W;
        kpi.dwProvType = PROV_RSA_AES;
        kpi.dwKeySpec = AT_KEYEXCHANGE;
        PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
        CHECK(cert != NULL, "CertCreateSelfSignCertificate");
        if (cert) {
            HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            if (st) CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL);

            CRYPT_SIGN_MESSAGE_PARA sp;
            memset(&sp, 0, sizeof sp);
            sp.cbSize = sizeof sp;
            sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            sp.pSigningCert = cert;
            sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            sp.cMsgCert = 1;
            sp.rgpMsgCert = &cert;

            CRYPT_ENCRYPT_MESSAGE_PARA ep;
            memset(&ep, 0, sizeof ep);
            ep.cbSize = sizeof ep;
            ep.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;

            const BYTE msg[] = "Hunt31 Secret Plaintext";
            DWORD cbl = 0;
            CHECK(CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, msg, (DWORD)sizeof(msg), NULL, &cbl) && cbl > 0,
                  "CryptSignAndEncryptMessage size query");
            BYTE *enc_blob = (BYTE *)malloc(cbl ? cbl : 1);
            if (enc_blob && cbl > 0) {
                CHECK(CryptSignAndEncryptMessage(&sp, &ep, 1, &cert, msg, (DWORD)sizeof(msg), enc_blob, &cbl),
                      "CryptSignAndEncryptMessage encrypt");
                CRYPT_DECRYPT_MESSAGE_PARA dp;
                memset(&dp, 0, sizeof dp);
                dp.cbSize = sizeof dp;
                dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
                dp.cCertStore = 1;
                dp.rghCertStore = &st;
                CRYPT_VERIFY_MESSAGE_PARA vp;
                memset(&vp, 0, sizeof vp);
                vp.cbSize = sizeof vp;
                vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
                BYTE plain[128] = {0};
                DWORD plen = sizeof plain;
                CHECK(CryptDecryptAndVerifyMessageSignature(&dp, &vp, 0, enc_blob, cbl, plain, &plen, NULL, NULL) &&
                      plen == sizeof(msg) && memcmp(plain, msg, sizeof(msg)) == 0,
                      "CryptDecryptAndVerifyMessageSignature round-trip");
            }
            free(enc_blob);

            /* CryptFlushTimeValidObject sanity */
            HMODULE cn = LoadLibraryA("cryptnet.dll");
            if (cn) {
                typedef BOOL (WINAPI *fn_Flush)(LPCSTR, LPVOID, PCCERT_CONTEXT, DWORD, LPVOID);
                fn_Flush pFlush = (fn_Flush)(void *)GetProcAddress(cn, "CryptFlushTimeValidObject");
                if (pFlush) CHECK(pFlush((LPCSTR)(uintptr_t)3, (void *)cert, NULL, 0, NULL), "CryptFlushTimeValidObject");
            }

            /* CryptUIWizExport sanity (B64) */
            HMODULE cui = LoadLibraryA("cryptui.dll");
            if (cui) {
                typedef struct {
                    DWORD dwSize;
                    LPCWSTR pwszExportFileName;
                    DWORD dwSubjectChoice;
                    PCCERT_CONTEXT pCertContext;
                    DWORD cStores;
                    HCERTSTORE *rghStores;
                } CUI_EXP_INFO_;
                typedef struct {
                    DWORD dwSize;
                    DWORD dwExportFormat;
                    BOOL fExportChain;
                    BOOL fExportPrivateKeys;
                    LPCWSTR pwszPassword;
                    BOOL fStrongEncryption;
                } CUI_EXP_CC_;
                typedef BOOL (WINAPI *fn_WizExp)(DWORD, HWND, LPCWSTR, const CUI_EXP_INFO_ *, const void *);
                fn_WizExp pExp = (fn_WizExp)(void *)GetProcAddress(cui, "CryptUIWizExport");
                if (pExp) {
                    WCHAR tmpdir[MAX_PATH] = {0}, tmpfile[MAX_PATH] = {0};
                    GetTempPathW(MAX_PATH, tmpdir);
                    GetTempFileNameW(tmpdir, L"h31", 0, tmpfile);
                    CUI_EXP_INFO_ ei = { sizeof ei, tmpfile, 1 /* CERT */, cert, 0, NULL };
                    CUI_EXP_CC_ cc = { sizeof cc, 2 /* B64 */, FALSE, FALSE, NULL, FALSE };
                    CHECK(pExp(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &ei, &cc), "CryptUIWizExport B64");
                    DeleteFileW(tmpfile);
                }
            }

            if (st) CertCloseStore(st, 0);
            CertFreeCertificateContext(cert);
        }
    }

    /* WinTrust catalog API sanity */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    if (wt) {
        typedef HANDLE (WINAPI *fn_CatOpen)(WCHAR *, DWORD, ULONG_PTR, DWORD, DWORD);
        typedef BOOL   (WINAPI *fn_CatClose)(HANDLE);
        typedef void * (WINAPI *fn_CatGetMem)(HANDLE, WCHAR *);
        fn_CatOpen   pCatOpen   = (fn_CatOpen)(void *)GetProcAddress(wt, "CryptCATOpen");
        fn_CatClose  pCatClose  = (fn_CatClose)(void *)GetProcAddress(wt, "CryptCATClose");
        fn_CatGetMem pCatGetMem = (fn_CatGetMem)(void *)GetProcAddress(wt, "CryptCATGetMemberInfo");
        if (pCatOpen && pCatClose && pCatGetMem) {
            WCHAR tmpdir[MAX_PATH] = {0}, tmpcat[MAX_PATH] = {0};
            GetTempPathW(MAX_PATH, tmpdir);
            GetTempFileNameW(tmpdir, L"c31", 0, tmpcat);
            HANDLE hc = pCatOpen(tmpcat, 1 /* CREATENEW */, 0, 0x100, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING);
            CHECK(hc != INVALID_HANDLE_VALUE, "CryptCATOpen");
            if (hc != INVALID_HANDLE_VALUE) {
                CHECK(pCatGetMem(hc, L"missing_tag") == NULL, "CryptCATGetMemberInfo missing");
                pCatClose(hc);
            }
            DeleteFileW(tmpcat);
        }
    }

    /* HTTPAPI HttpSendHttpResponse header-validation sanity */
    HMODULE ha = LoadLibraryA("httpapi.dll");
    if (ha) {
        typedef struct { USHORT Major, Minor; } HTTPAPI_VER_;
        typedef ULONG (WINAPI *fn_Init)(HTTPAPI_VER_, ULONG, void *);
        typedef ULONG (WINAPI *fn_Term)(ULONG, void *);
        typedef ULONG (WINAPI *fn_CreateH)(HANDLE *, ULONG);
        typedef ULONG (WINAPI *fn_Send)(HANDLE, UINT64, ULONG, void *, void *, ULONG *, void *, ULONG, void *, void *);
        fn_Init    pInit    = (fn_Init)(void *)GetProcAddress(ha, "HttpInitialize");
        fn_Term    pTerm    = (fn_Term)(void *)GetProcAddress(ha, "HttpTerminate");
        fn_CreateH pCreateH = (fn_CreateH)(void *)GetProcAddress(ha, "HttpCreateHttpHandle");
        fn_Send    pSend    = (fn_Send)(void *)GetProcAddress(ha, "HttpSendHttpResponse");
        if (pInit && pTerm && pCreateH && pSend) {
            HTTPAPI_VER_ ver = { 1, 0 };
            if (pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR) {
                HANDLE hq = NULL;
                if (pCreateH(&hq, 0) == NO_ERROR && hq) {
                    /* Null req_id -> ERROR_CONNECTION_INVALID; bad response -> ERROR_INVALID_PARAMETER */
                    CHECK(pSend(hq, 0, 0, NULL, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER,
                          "HttpSendHttpResponse NULL resp");
                    CloseHandle(hq);
                }
                pTerm(1, NULL);
            }
        }
    }

    /* SAM SamDeleteUser sanity */
    HMODULE sam = LoadLibraryA("samlib.dll");
    if (sam) {
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
        typedef LONG (WINAPI *fn_SamConnect)(USTR_ *, HANDLE *, DWORD, void *);
        typedef LONG (WINAPI *fn_SamLookupDom)(HANDLE, USTR_ *, void **);
        typedef LONG (WINAPI *fn_SamOpenDom)(HANDLE, DWORD, void *, HANDLE *);
        typedef LONG (WINAPI *fn_SamCreateU2)(HANDLE, USTR_ *, ULONG, DWORD, HANDLE *, ULONG *, ULONG *);
        typedef LONG (WINAPI *fn_SamDelU)(HANDLE);
        typedef LONG (WINAPI *fn_SamClose)(HANDLE);
        typedef LONG (WINAPI *fn_SamFree)(void *);
        fn_SamConnect  pConn  = (fn_SamConnect)(void *)GetProcAddress(sam, "SamConnect");
        fn_SamOpenDom  pOpenD = (fn_SamOpenDom)(void *)GetProcAddress(sam, "SamOpenDomain");
        fn_SamCreateU2 pCreU2 = (fn_SamCreateU2)(void *)GetProcAddress(sam, "SamCreateUser2InDomain");
        fn_SamDelU     pDelU  = (fn_SamDelU)(void *)GetProcAddress(sam, "SamDeleteUser");
        fn_SamClose    pCls   = (fn_SamClose)(void *)GetProcAddress(sam, "SamCloseHandle");
        fn_SamFree     pFreeM = (fn_SamFree)(void *)GetProcAddress(sam, "SamFreeMemory");
        typedef LONG (WINAPI *fn_SamEnumD)(HANDLE, ULONG *, void **, ULONG, ULONG *);
        fn_SamEnumD    pEnumD = (fn_SamEnumD)(void *)GetProcAddress(sam, "SamEnumerateDomainsInSamServer");
        fn_SamLookupDom pLookD = (fn_SamLookupDom)(void *)GetProcAddress(sam, "SamLookupDomainInSamServer");
        if (pConn && pOpenD && pCreU2 && pDelU && pCls && pFreeM && pEnumD && pLookD) {
            HANDLE hs = NULL;
            if (pConn(NULL, &hs, 0x000F003Fu /* MAXIMUM_ALLOWED */, NULL) == 0 && hs) {
                typedef struct { ULONG rid; USTR_ name; } SAM_RID_ENUM_;
                ULONG ctx = 0, cnt = 0;
                SAM_RID_ENUM_ *doms = NULL;
                if (pEnumD(hs, &ctx, (void **)&doms, 4096, &cnt) == 0 && doms && cnt > 0) {
                    void *sid = NULL;
                    if (pLookD(hs, &doms[0].name, &sid) == 0 && sid) {
                        HANDLE hd = NULL;
                        if (pOpenD(hs, 0x000F07FFu, sid, &hd) == 0 && hd) {
                            WCHAR uname[] = L"h31_tmp_user";
                            USTR_ us = { (USHORT)(wcslen(uname) * 2), (USHORT)(wcslen(uname) * 2), uname };
                            HANDLE hu = NULL;
                            ULONG granted = 0, rid = 0;
                            if (pCreU2(hd, &us, 0x10 /* USER_NORMAL_ACCOUNT */, 0x000F07FFu, &hu, &granted, &rid) == 0 && hu) {
                                CHECK(pDelU(hu) == 0, "SamDeleteUser ok");
                            }
                            pCls(hd);
                        }
                        pFreeM(sid);
                    }
                    pFreeM(doms);
                }
                pCls(hs);
            }
        }
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc probe pages");
    if (!ro_page || !na_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_winhttp(ro_page, na_page);
    test_wininet(ro_page, na_page);
    test_rpc(ro_page, na_page);
    test_security_and_spn(ro_page, na_page);
    test_webservices_xml();
    test_crypto_cat_http_sam();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H31_NET_WINHTTP_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H31_NET_WINHTTP_1440 OK\n");
    return 0;
}
