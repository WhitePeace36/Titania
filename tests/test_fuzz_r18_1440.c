/*
 * Pass-2 Wave R18 Win11 10.0.26100 parity regression test (#87-#90, p8r9/sat_dlls):
 *   #87 atmlib!ATMGetVersion returns 0x0105 (ATM 5.1, MAKEWORD(5, 1))
 *   #88 inetcomm!MimeOleCreateMessage(NULL, NULL) -> E_INVALIDARG &
 *       MimeOleParseRfc822Address(A/W) angle-addr / comment / quote splitting
 *   #89 msdrm!DRMCloseSession(0), DRMIsActivated(0, 0..3, NULL), & sibling DRMClose*(0) -> E_INVALIDARG
 *       while preserving E_DRM_INVALID_HANDLE on non-zero/double-closed handles
 *   #90 chakra!JsRunScript ECMAScript ASI statement termination & numeric literal syntax checks
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    DWORD dwProps;
    HANDLE hAddress;
    DWORD ietFriendly;
    HANDLE hCharset;
    DWORD dwAdrType;
    LPSTR pszFriendly;
    LPWSTR pwszReserved;
    LPSTR pszEmail;
    DWORD certstate;
    struct { ULONG cbSize; BYTE *pBlobData; } tbSigning;
    struct { ULONG cbSize; BYTE *pBlobData; } tbEncryption;
    DWORD dwCookie, dwReserved1, dwReserved2;
} R18_ADDRESSPROPS;

typedef struct {
    ULONG cAdrs;
    R18_ADDRESSPROPS *prgAdr;
} R18_ADDRESSLIST;

static void free_addr_list(R18_ADDRESSLIST *al)
{
    if (!al->prgAdr) return;
    for (ULONG i = 0; i < al->cAdrs; i++) {
        if (al->prgAdr[i].pszEmail) CoTaskMemFree(al->prgAdr[i].pszEmail);
        if (al->prgAdr[i].pszFriendly) CoTaskMemFree(al->prgAdr[i].pszFriendly);
        if (al->prgAdr[i].pwszReserved) CoTaskMemFree(al->prgAdr[i].pwszReserved);
    }
    CoTaskMemFree(al->prgAdr);
    al->prgAdr = NULL;
    al->cAdrs = 0;
}

static HRESULT WINAPI dummy_drm_cb(UINT msg, HRESULT hr, void *pvParam, void *pvCtx)
{
    (void)msg; (void)hr; (void)pvParam; (void)pvCtx;
    return S_OK;
}

static void test_atmlib(void)
{
    HMODULE h = LoadLibraryA("atmlib.dll");
    CHECK(h != NULL, "LoadLibraryA(atmlib.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *loaded_t)(void);
    typedef WORD (WINAPI *ver_t)(void);
    loaded_t pLoaded = (loaded_t)(void *)GetProcAddress(h, "ATMProperlyLoaded");
    ver_t pVer = (ver_t)(void *)GetProcAddress(h, "ATMGetVersion");
    CHECK(pLoaded && pVer, "atmlib exports present");
    if (pLoaded && pVer) {
        CHECK(pLoaded() == TRUE, "ATMProperlyLoaded == TRUE");
        WORD v = pVer();
        CHECK(v == 0x0105u, "ATMGetVersion == 0x0105 (got 0x%04x)", (unsigned)v);
    }
    FreeLibrary(h);
}

static void test_inetcomm(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    CHECK(h != NULL, "LoadLibraryA(inetcomm.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *cmsg_t)(IUnknown *, void **);
    typedef HRESULT (WINAPI *rfca_t)(DWORD, DWORD, LPCSTR, R18_ADDRESSLIST *);
    typedef HRESULT (WINAPI *rfcw_t)(DWORD, DWORD, LPCWSTR, R18_ADDRESSLIST *);
    cmsg_t pCreateMsg = (cmsg_t)(void *)GetProcAddress(h, "MimeOleCreateMessage");
    rfca_t pRfcA = (rfca_t)(void *)GetProcAddress(h, "MimeOleParseRfc822Address");
    rfcw_t pRfcW = (rfcw_t)(void *)GetProcAddress(h, "MimeOleParseRfc822AddressW");
    CHECK(pCreateMsg && pRfcA && pRfcW, "inetcomm exports present");
    if (!pCreateMsg || !pRfcA || !pRfcW) { FreeLibrary(h); return; }

    /* #88a: MimeOleCreateMessage NULL/bad-ptr/outer/success contracts */
    HRESULT hr = pCreateMsg(NULL, NULL);
    CHECK(hr == E_INVALIDARG, "MimeOleCreateMessage(NULL, NULL) == E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro_page) {
        hr = pCreateMsg(NULL, (void **)ro_page);
        CHECK(hr == E_INVALIDARG, "MimeOleCreateMessage(NULL, RO) == E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    IUnknown *msg = NULL;
    hr = pCreateMsg(NULL, (void **)&msg);
    CHECK(hr == S_OK && msg != NULL, "MimeOleCreateMessage(NULL, &msg) == S_OK");
    if (msg) {
        void *agg = (void *)(uintptr_t)0x1234;
        hr = pCreateMsg(msg, &agg);
        CHECK(hr == (HRESULT)0x80040110u && agg == NULL,
              "MimeOleCreateMessage(non-null outer) == CLASS_E_NOAGGREGATION & zeroes out");
        msg->lpVtbl->Release(msg);
    }

    /* #88b: MimeOleParseRfc822Address edge cases including exact p8r9 st=5016 */
    R18_ADDRESSLIST al;
    memset(&al, 0, sizeof(al));
    static const char st5016[] = "\"Alice\" <alice@example.com\xfe, bob@example.org";
    hr = pRfcA(0x00000008u, 0, st5016, &al);
    CHECK(hr == S_OK && al.cAdrs == 1, "st=5016 unclosed '<' -> cAdrs==1 (hr=0x%08lx n=%lu)",
          (unsigned long)hr, (unsigned long)al.cAdrs);
    free_addr_list(&al);

    /* Standard 2-address header */
    hr = pRfcA(0x00000008u, 0, "\"Alice\" <alice@example.com>, bob@example.org", &al);
    CHECK(hr == S_OK && al.cAdrs == 2 && al.prgAdr &&
          al.prgAdr[0].pszEmail && strcmp(al.prgAdr[0].pszEmail, "alice@example.com") == 0 &&
          al.prgAdr[1].pszEmail && strcmp(al.prgAdr[1].pszEmail, "bob@example.org") == 0,
          "standard 2-address header");
    free_addr_list(&al);

    /* Source-route comma inside angle-addr must not split */
    hr = pRfcA(0x00000008u, 0, "<@r1,@r2:alice@example.com>, bob@example.org", &al);
    CHECK(hr == S_OK && al.cAdrs == 2, "source-route inside <...> -> cAdrs==2 (n=%lu)", (unsigned long)al.cAdrs);
    free_addr_list(&al);

    /* RFC822 comment with comma must not split */
    hr = pRfcA(0x00000008u, 0, "Alice (Doe, Jr.) <alice@example.com>, bob@example.org", &al);
    CHECK(hr == S_OK && al.cAdrs == 2, "comment with comma -> cAdrs==2 (n=%lu)", (unsigned long)al.cAdrs);
    free_addr_list(&al);

    /* Quoted comma + angle bracket inside quotes */
    hr = pRfcA(0x00000008u, 0, "\"Alice, <Jr.>\" <alice@example.com>; bob@example.org", &al);
    CHECK(hr == S_OK && al.cAdrs == 2, "quoted comma/angle + semicolon -> cAdrs==2 (n=%lu)", (unsigned long)al.cAdrs);
    free_addr_list(&al);

    /* Unclosed quote */
    hr = pRfcA(0x00000008u, 0, "\"Alice <alice@example.com>, bob@example.org", &al);
    CHECK(hr == S_OK && al.cAdrs == 1, "unclosed quote -> cAdrs==1 (n=%lu)", (unsigned long)al.cAdrs);
    free_addr_list(&al);

    /* Wide variant with unclosed '<' */
    hr = pRfcW(0x00000008u, 0, L"\"Alice\" <alice@example.com, bob@example.org", &al);
    CHECK(hr == S_OK && al.cAdrs == 1, "MimeOleParseRfc822AddressW unclosed '<' -> cAdrs==1 (n=%lu)",
          (unsigned long)al.cAdrs);
    free_addr_list(&al);

    CHECK(pRfcA(0x00000008u, 0, NULL, &al) == E_INVALIDARG, "Rfc822 NULL input -> E_INVALIDARG");
    CHECK(pRfcA(0x00000008u, 0, "a@b", NULL) == E_POINTER, "Rfc822 NULL list -> E_POINTER");

    FreeLibrary(h);
}

static void test_msdrm(void)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "LoadLibraryA(msdrm.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *close_t)(ULONG);
    typedef HRESULT (WINAPI *isact_t)(ULONG, UINT, void *);
    typedef HRESULT (WINAPI *create_cli_t)(void *, UINT, WCHAR *, WCHAR *, ULONG *);
    close_t pCloseSess = (close_t)(void *)GetProcAddress(h, "DRMCloseSession");
    close_t pCloseH    = (close_t)(void *)GetProcAddress(h, "DRMCloseHandle");
    close_t pCloseEnv  = (close_t)(void *)GetProcAddress(h, "DRMCloseEnvironmentHandle");
    close_t pClosePub  = (close_t)(void *)GetProcAddress(h, "DRMClosePubHandle");
    close_t pCloseQ    = (close_t)(void *)GetProcAddress(h, "DRMCloseQueryHandle");
    isact_t pIsAct     = (isact_t)(void *)GetProcAddress(h, "DRMIsActivated");
    create_cli_t pCreateCli = (create_cli_t)(void *)GetProcAddress(h, "DRMCreateClientSession");
    CHECK(pCloseSess && pCloseH && pCloseEnv && pClosePub && pCloseQ && pIsAct && pCreateCli,
          "msdrm exports present");
    if (!pCloseSess || !pCloseH || !pCloseEnv || !pClosePub || !pCloseQ || !pIsAct || !pCreateCli) {
        FreeLibrary(h);
        return;
    }

    const HRESULT E_DRM_INVALID_HANDLE = (HRESULT)0x8004CF2Cu;
    const HRESULT E_DRM_NEEDS_MACHINE  = (HRESULT)0x8004CF3Du;

    /* #89: NULL handle (0) -> E_INVALIDARG */
    CHECK(pCloseSess(0) == E_INVALIDARG, "DRMCloseSession(0) == E_INVALIDARG");
    CHECK(pCloseH(0) == E_INVALIDARG, "DRMCloseHandle(0) == E_INVALIDARG");
    CHECK(pCloseEnv(0) == E_INVALIDARG, "DRMCloseEnvironmentHandle(0) == E_INVALIDARG");
    CHECK(pClosePub(0) == E_INVALIDARG, "DRMClosePubHandle(0) == E_INVALIDARG");
    CHECK(pCloseQ(0) == E_INVALIDARG, "DRMCloseQueryHandle(0) == E_INVALIDARG");

    for (UINT f = 0; f <= 3u; f++) {
        HRESULT hr = pIsAct(0, f, NULL);
        CHECK(hr == E_INVALIDARG, "DRMIsActivated(0, %u, NULL) == E_INVALIDARG (got 0x%08lx)",
              f, (unsigned long)hr);
    }

    /* Non-zero bogus handle still returns E_DRM_INVALID_HANDLE */
    CHECK(pCloseSess(0xDEADBEEFu) == E_DRM_INVALID_HANDLE,
          "DRMCloseSession(bogus) == E_DRM_INVALID_HANDLE");
    CHECK(pIsAct(0xDEADBEEFu, 1u, NULL) == E_DRM_INVALID_HANDLE,
          "DRMIsActivated(bogus, 1, NULL) == E_DRM_INVALID_HANDLE");

    /* Valid session lifecycle + double close -> E_DRM_INVALID_HANDLE */
    ULONG hCli = 0;
    HRESULT hr = pCreateCli((void *)dummy_drm_cb, 0, (WCHAR *)L"WindowsAuthProvider", NULL, &hCli);
    CHECK(hr == S_OK && hCli != 0, "DRMCreateClientSession == S_OK");
    if (hr == S_OK && hCli != 0) {
        CHECK(pIsAct(hCli, 1u, NULL) == E_DRM_NEEDS_MACHINE, "DRMIsActivated(valid, 1) before activation");
        CHECK(pCloseSess(hCli) == S_OK, "DRMCloseSession(valid) == S_OK");
        CHECK(pCloseSess(hCli) == E_DRM_INVALID_HANDLE, "DRMCloseSession(double close) == E_DRM_INVALID_HANDLE");
    }

    FreeLibrary(h);
}

static void test_chakra(void)
{
    HMODULE h = LoadLibraryA("chakra.dll");
    CHECK(h != NULL, "LoadLibraryA(chakra.dll)");
    if (!h) return;

    typedef UINT (WINAPI *cr_rt_t)(UINT, void *, void **);
    typedef UINT (WINAPI *disp_rt_t)(void *);
    typedef UINT (WINAPI *cr_ctx_t)(void *, void **);
    typedef UINT (WINAPI *set_ctx_t)(void *);
    typedef UINT (WINAPI *run_t)(LPCWSTR, uintptr_t, LPCWSTR, void **);
    typedef UINT (WINAPI *parse_t)(LPCWSTR, uintptr_t, LPCWSTR, void **);
    typedef UINT (WINAPI *call_t)(void *, void **, unsigned short, void **);
    typedef UINT (WINAPI *undef_t)(void **);
    typedef UINT (WINAPI *get_ex_t)(void **);
    typedef UINT (WINAPI *to_int_t)(void *, int *);
    typedef UINT (WINAPI *to_str_t)(void *, void **);
    typedef UINT (WINAPI *str_ptr_t)(void *, LPCWSTR *, size_t *);

    cr_rt_t   pCrRt   = (cr_rt_t)(void *)GetProcAddress(h, "JsCreateRuntime");
    disp_rt_t pDispRt = (disp_rt_t)(void *)GetProcAddress(h, "JsDisposeRuntime");
    cr_ctx_t  pCrCtx  = (cr_ctx_t)(void *)GetProcAddress(h, "JsCreateContext");
    set_ctx_t pSetCtx = (set_ctx_t)(void *)GetProcAddress(h, "JsSetCurrentContext");
    run_t     pRun    = (run_t)(void *)GetProcAddress(h, "JsRunScript");
    parse_t   pParse  = (parse_t)(void *)GetProcAddress(h, "JsParseScript");
    call_t    pCall   = (call_t)(void *)GetProcAddress(h, "JsCallFunction");
    undef_t   pUndef  = (undef_t)(void *)GetProcAddress(h, "JsGetUndefinedValue");
    get_ex_t  pGetEx  = (get_ex_t)(void *)GetProcAddress(h, "JsGetAndClearException");
    to_int_t  pToInt  = (to_int_t)(void *)GetProcAddress(h, "JsNumberToInt");
    to_str_t  pToStr  = (to_str_t)(void *)GetProcAddress(h, "JsConvertValueToString");
    str_ptr_t pStrPtr = (str_ptr_t)(void *)GetProcAddress(h, "JsStringToPointer");
    CHECK(pCrRt && pDispRt && pCrCtx && pSetCtx && pRun && pParse && pCall && pUndef && pGetEx && pToInt && pToStr && pStrPtr,
          "chakra exports present");
    if (!pCrRt || !pDispRt || !pCrCtx || !pSetCtx || !pRun || !pParse || !pCall || !pUndef || !pGetEx || !pToInt || !pToStr || !pStrPtr) {
        FreeLibrary(h);
        return;
    }

    const UINT JsNoError = 0u;
    const UINT JsErrorScriptCompile = 0x30002u;

    void *rt = NULL, *ctx = NULL;
    CHECK(pCrRt(0, NULL, &rt) == JsNoError && rt != NULL, "JsCreateRuntime");
    CHECK(pCrCtx(rt, &ctx) == JsNoError && ctx != NULL, "JsCreateContext");
    CHECK(pSetCtx(ctx) == JsNoError, "JsSetCurrentContext");

    /* #90: Exact p8r9 st=5000 mutated JS + same-line syntax errors must fail with JsErrorScriptCompile */
    static const WCHAR *const bad_scripts[] = {
        L"7\"3@1%X Ri3aa  |`OaLYc.*ChGyE;;I5Xt4D\"",
        L"1 2",
        L"var x = 1 var y = 2",
        L"'a' 'b'",
        L"(function(){ return 1 2 })()",
        L"throw new Error('x') 1",
        L"1.2.3",
        L"0x",
        L"0x\x0130",
        L"1e",
        L"1e+",
    };
    for (size_t i = 0; i < sizeof(bad_scripts) / sizeof(bad_scripts[0]); i++) {
        void *res = NULL, *exc = NULL;
        UINT rc = pRun(bad_scripts[i], 10u + i, L"bad.js", &res);
        CHECK(rc == JsErrorScriptCompile, "bad_scripts[%zu] -> JsErrorScriptCompile (got 0x%x)", i, rc);
        UINT ge = pGetEx(&exc);
        CHECK(ge == JsNoError && exc != NULL, "bad_scripts[%zu] sets SyntaxError exception (ge=0x%x)", i, ge);
    }

    /* Review #2: JsParseScript + JsCallFunction compile error also sets SyntaxError exception */
    {
        void *fn = NULL, *undef = NULL, *res = NULL, *exc = NULL;
        UINT rp = pParse(L"1 2", 50u, L"parsed_bad.js", &fn);
        if (rp == JsNoError && fn) {
            pUndef(&undef);
            void *args[1] = { undef };
            UINT rc = pCall(fn, args, 1, &res);
            CHECK(rc == JsErrorScriptCompile, "JsCallFunction(parsed '1 2') -> JsErrorScriptCompile (got 0x%x)", rc);
            UINT ge = pGetEx(&exc);
            CHECK(ge == JsNoError && exc != NULL, "JsCallFunction compile error sets SyntaxError exception (ge=0x%x)", ge);
        } else {
            CHECK(rp == JsErrorScriptCompile, "JsParseScript('1 2') -> JsErrorScriptCompile (got 0x%x)", rp);
            UINT ge = pGetEx(&exc);
            CHECK(ge == JsNoError && exc != NULL, "JsParseScript compile error sets SyntaxError exception (ge=0x%x)", ge);
        }
    }

    /* Valid ASI / newline / block / multiline-comment scripts still succeed */
    {
        void *res = NULL, *sv = NULL;
        UINT rc = pRun(L"var a = 6 * 7\n'ans=' + a", 100, L"asi_nl.js", &res);
        CHECK(rc == JsNoError && res != NULL, "ASI across newline succeeds (rc=0x%x)", rc);
        if (rc == JsNoError && res && pToStr(res, &sv) == JsNoError && sv) {
            LPCWSTR p = NULL; size_t len = 0;
            CHECK(pStrPtr(sv, &p, &len) == JsNoError && len == 6 && wcsncmp(p, L"ans=42", 6) == 0,
                  "ASI newline value == 'ans=42'");
        }
    }
    {
        void *res = NULL;
        int iv = 0;
        UINT rc = pRun(L"var x = 1 /*\n*/ var y = 2; x + y", 101, L"asi_cmt.js", &res);
        CHECK(rc == JsNoError && res && pToInt(res, &iv) == JsNoError && iv == 3,
              "ASI across multiline comment == 3 (rc=0x%x iv=%d)", rc, iv);
    }
    {
        void *res = NULL;
        int iv = 0;
        UINT rc = pRun(L"{ var z = 10 } z + 5", 102, L"asi_blk.js", &res);
        CHECK(rc == JsNoError && res && pToInt(res, &iv) == JsNoError && iv == 15,
              "ASI before '}' == 15 (rc=0x%x iv=%d)", rc, iv);
    }
    {
        void *res = NULL;
        int iv = 0;
        UINT rc = pRun(L"function add1(n){ return n + 1 }\nadd1(41)", 103, L"asi_fn.js", &res);
        CHECK(rc == JsNoError && res && pToInt(res, &iv) == JsNoError && iv == 42,
              "function with ASI return == 42 (rc=0x%x iv=%d)", rc, iv);
    }

    pSetCtx(NULL);
    pDispRt(rt);
    FreeLibrary(h);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_atmlib();
    test_inetcomm();
    test_msdrm();
    test_chakra();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_R18_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R18_1440 OK\n");
    return 0;
}
