/*
 * Wave 1191: Sweep100 Domains 3, 4 & 5 Win11 26100 behavioral parity regression test.
 *   D3: advpack (TranslateInfStringExA *pdwRequiredSize capacity, SetPerUserSecValuesA/W NULL AV),
 *       hlink (HlinkTranslateURL DONTAPPLYDEFAULTPREFIX guessed schemes, HlinkGetValueFromParams
 *       quoted syntax, HlinkCreateShortcutFromString/HlinkResolveShortcutToString .url parity),
 *       iertutil (PrivateCoInternetParseIUri/CombineIUri x86 stdcall arity, FastMimeGetIsMimeFilterEnabled).
 *   D4: powrprof (PowerSettingAccessCheck(Ex) per-GUID validation, DevicePowerEnumDevices, IsPwrSuspendAllowed),
 *       cfgmgr32 (HTREE\ROOT\0 has no DEVPKEY_NAME -> CR_NO_SUCH_VALUE).
 *   D5: imagehlp (IsBufferCleanOfInvalidMarkers 3-arg stdcall + NULL AV),
 *       sxs (CreateAssemblyNameObject strict attr whitespace + ERROR_SXS_INVALID_ASSEMBLY_IDENTITY_ATTRIBUTE_NAME),
 *       faultrep (CreateMinidumpA/W Win11 compat TRUE),
 *       glu32 (no GLU 1.3 gluCheckExtension export on Windows).
 */
#define COBJMACROS
#include <windows.h>
#include <cfgmgr32.h>
#include <powrprof.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static jmp_buf g_av_jmp;
static volatile DWORD g_av_code = 0;
static volatile int g_av_armed = 0;

static LONG CALLBACK av_veh(PEXCEPTION_POINTERS ep)
{
    if (g_av_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_av_armed = 0;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(call_expr, label) do { \
    g_av_code = 0; \
    g_av_armed = 1; \
    if (setjmp(g_av_jmp) == 0) { \
        (void)(call_expr); \
        g_av_armed = 0; \
    } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, label " expected AV, got 0x%08lx", (unsigned long)g_av_code); \
} while (0)

static void test_d3_advpack(void)
{
    HMODULE h = LoadLibraryA("advpack.dll");
    CHECK(h != NULL, "load advpack.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *open_a_t)(LPCSTR, LPCSTR, DWORD, void **, void *);
    typedef HRESULT (WINAPI *open_w_t)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
    typedef HRESULT (WINAPI *close_t)(void *);
    typedef HRESULT (WINAPI *tr_ex_a_t)(void *, LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, DWORD *, void *);
    typedef HRESULT (WINAPI *tr_ex_w_t)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD *, void *);
    typedef HRESULT (WINAPI *tr_a_t)(LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, DWORD *, void *);
    typedef HRESULT (WINAPI *setpu_t)(void *);

    open_a_t pOpenA = (open_a_t)(void *)GetProcAddress(h, "OpenINFEngineA");
    open_w_t pOpenW = (open_w_t)(void *)GetProcAddress(h, "OpenINFEngineW");
    close_t pClose = (close_t)(void *)GetProcAddress(h, "CloseINFEngine");
    tr_ex_a_t pTrExA = (tr_ex_a_t)(void *)GetProcAddress(h, "TranslateInfStringExA");
    tr_ex_w_t pTrExW = (tr_ex_w_t)(void *)GetProcAddress(h, "TranslateInfStringExW");
    tr_a_t pTrA = (tr_a_t)(void *)GetProcAddress(h, "TranslateInfStringA");
    setpu_t pSetPuA = (setpu_t)(void *)GetProcAddress(h, "SetPerUserSecValuesA");
    setpu_t pSetPuW = (setpu_t)(void *)GetProcAddress(h, "SetPerUserSecValuesW");
    CHECK(pOpenA && pOpenW && pClose && pTrExA && pTrExW && pTrA && pSetPuA && pSetPuW, "advpack exports");
    if (!pOpenA || !pOpenW || !pClose || !pTrExA || !pTrExW || !pTrA || !pSetPuA || !pSetPuW) return;

    char tmpA[MAX_PATH] = {0}, infA[MAX_PATH] = {0};
    WCHAR tmpW[MAX_PATH] = {0}, infW[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmpA);
    GetTempPathW(MAX_PATH, tmpW);
    snprintf(infA, sizeof(infA), "%swave_1191.inf", tmpA);
    _snwprintf(infW, MAX_PATH, L"%lswave_1191.inf", tmpW);
    infW[MAX_PATH - 1] = 0;

    HANDLE hf = CreateFileA(infA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp inf");
    if (hf != INVALID_HANDLE_VALUE) {
        static const char body[] = "[Version]\r\nSignature=\"$CHICAGO$\"\r\n[DefaultInstall]\r\n[Strings]\r\nGreeting=\"Hello1191\"\r\n";
        DWORD wr = 0;
        WriteFile(hf, body, (DWORD)(sizeof(body) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    void *hinf = NULL;
    CHECK(pOpenA(infA, "DefaultInstall", 0, &hinf, NULL) == S_OK && hinf != NULL, "OpenINFEngineA");
    if (hinf) {
        char buf[64] = {0};
        DWORD req = 0;
        /* Win11: *req == 0 with non-NULL buf fails with ERROR_INSUFFICIENT_BUFFER and returns needed size */
        HRESULT hr = pTrExA(hinf, infA, "Strings", "Greeting", buf, sizeof(buf), &req, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && req == 10,
              "TranslateInfStringExA req=0 -> 0x8007007A (hr=0x%08lx req=%lu)", (unsigned long)hr, (unsigned long)req);
        /* Size query with NULL buf succeeds */
        req = 0;
        hr = pTrExA(hinf, infA, "Strings", "Greeting", NULL, 0, &req, NULL);
        CHECK(hr == S_OK && req == 10, "TranslateInfStringExA NULL size query");
        /* Passing req >= needed succeeds */
        req = sizeof(buf);
        hr = pTrExA(hinf, infA, "Strings", "Greeting", buf, sizeof(buf), &req, NULL);
        CHECK(hr == S_OK && strcmp(buf, "Hello1191") == 0 && req == 10, "TranslateInfStringExA req=64 ok");
        CHECK(pClose(hinf) == S_OK, "CloseINFEngine A");
    }

    /* TranslateInfStringA and TranslateInfStringExW succeed even when *req == 0 */
    {
        char bufA[64] = {0};
        DWORD req = 0;
        CHECK(pTrA(infA, "DefaultInstall", "Strings", "Greeting", bufA, sizeof(bufA), &req, NULL) == S_OK &&
              strcmp(bufA, "Hello1191") == 0, "TranslateInfStringA req=0 ok");
    }
    hinf = NULL;
    CHECK(pOpenW(infW, L"DefaultInstall", 0, &hinf, NULL) == S_OK && hinf != NULL, "OpenINFEngineW");
    if (hinf) {
        WCHAR bufW[64] = {0};
        DWORD req = 0;
        CHECK(pTrExW(hinf, infW, L"Strings", L"Greeting", bufW, 64, &req, NULL) == S_OK &&
              wcscmp(bufW, L"Hello1191") == 0, "TranslateInfStringExW req=0 ok");
        CHECK(pClose(hinf) == S_OK, "CloseINFEngine W");
    }
    DeleteFileA(infA);

    EXPECT_AV(pSetPuA(NULL), "SetPerUserSecValuesA(NULL)");
    EXPECT_AV(pSetPuW(NULL), "SetPerUserSecValuesW(NULL)");
}

static void test_d3_hlink(void)
{
    HMODULE h = LoadLibraryA("hlink.dll");
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(h != NULL && hole != NULL, "load hlink/ole32");
    if (!h || !hole) return;

    typedef void (WINAPI *cofree_t)(void *);
    typedef HRESULT (WINAPI *trans_t)(LPCWSTR, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *gvp_t)(LPCWSTR, LPCWSTR, LPWSTR *);
    typedef HRESULT (WINAPI *csfs_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR *, DWORD);
    typedef HRESULT (WINAPI *rsts_t)(LPCWSTR, LPWSTR *, LPWSTR *);

    cofree_t pCoFree = (cofree_t)(void *)GetProcAddress(hole, "CoTaskMemFree");
    trans_t pTrans = (trans_t)(void *)GetProcAddress(h, "HlinkTranslateURL");
    gvp_t pGvp = (gvp_t)(void *)GetProcAddress(h, "HlinkGetValueFromParams");
    csfs_t pCreateSc = (csfs_t)(void *)GetProcAddress(h, "HlinkCreateShortcutFromString");
    rsts_t pResolveSc = (rsts_t)(void *)GetProcAddress(h, "HlinkResolveShortcutToString");
    CHECK(pCoFree && pTrans && pGvp && pCreateSc && pResolveSc, "hlink exports");
    if (!pCoFree || !pTrans || !pGvp || !pCreateSc || !pResolveSc) return;

    /* HlinkTranslateURL with HLTRANSLATEF_DONTAPPLYDEFAULTPREFIX (1) */
    LPWSTR out = NULL;
    CHECK(pTrans(L"www.example.invalid", 1, &out) == S_OK && out && wcscmp(out, L"http://www.example.invalid") == 0,
          "HlinkTranslateURL www. with DONTAPPLYDEFAULTPREFIX");
    if (out) { pCoFree(out); out = NULL; }
    CHECK(pTrans(L"ftp.example.invalid", 1, &out) == S_OK && out && wcscmp(out, L"ftp://ftp.example.invalid") == 0,
          "HlinkTranslateURL ftp. with DONTAPPLYDEFAULTPREFIX");
    if (out) { pCoFree(out); out = NULL; }
    CHECK(pTrans(L"C:\\tmp\\a.txt", 1, &out) == S_OK && out && wcscmp(out, L"file:///C:/tmp/a.txt") == 0,
          "HlinkTranslateURL drive path with DONTAPPLYDEFAULTPREFIX");
    if (out) { pCoFree(out); out = NULL; }
    CHECK(pTrans(L"example.invalid", 1, &out) == S_FALSE && out == NULL,
          "HlinkTranslateURL bare host with DONTAPPLYDEFAULTPREFIX -> S_FALSE");
    CHECK(pTrans(L"example.invalid", 0, &out) == S_OK && out && wcscmp(out, L"http://example.invalid") == 0,
          "HlinkTranslateURL bare host default -> http://");
    if (out) { pCoFree(out); out = NULL; }
    CHECK(pTrans(L"", 1, &out) == S_FALSE && out == NULL, "HlinkTranslateURL empty DONTAPPLY");

    /* HlinkGetValueFromParams quoted syntax vs unquoted E_INVALIDARG */
    CHECK(pGvp(L"foo=bar&baz=42", L"baz", &out) == E_INVALIDARG && out == NULL, "HlinkGetValueFromParams unquoted hit -> E_INVALIDARG");
    CHECK(pGvp(L"foo=bar&baz=42", L"missing", &out) == E_INVALIDARG && out == NULL, "HlinkGetValueFromParams unquoted miss -> E_INVALIDARG");
    CHECK(pGvp(L"foo=\"bar\" Baz=\"42\"", L"baz", &out) == S_OK && out && wcscmp(out, L"42") == 0, "HlinkGetValueFromParams quoted hit");
    if (out) { pCoFree(out); out = NULL; }
    CHECK(pGvp(L"foo=\"bar\" Baz=\"42\"", L"missing", &out) == S_FALSE && out == NULL, "HlinkGetValueFromParams quoted miss");

    /* HlinkCreateShortcutFromString + HlinkResolveShortcutToString */
    WCHAR tmpW[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpW);
    LPWSTR sc = NULL, tgt = NULL, loc = NULL;
    CHECK(pCreateSc(0, L"https://example.invalid/sc", L"top", tmpW, L"w1191_noext", &sc, 0) == S_OK && sc != NULL,
          "HlinkCreateShortcutFromString noext");
    if (sc) {
        CHECK(pResolveSc(sc, &tgt, &loc) == E_FAIL, "HlinkResolveShortcutToString non-.url -> E_FAIL");
        DeleteFileW(sc);
        pCoFree(sc);
        sc = NULL;
    }
    CHECK(pCreateSc(0, L"https://example.invalid/sc", L"top", tmpW, L"w1191_ok.url", &sc, 0) == S_OK && sc != NULL,
          "HlinkCreateShortcutFromString .url");
    if (sc) {
        CHECK(pResolveSc(sc, &tgt, &loc) == S_OK && tgt && wcscmp(tgt, L"https://example.invalid/sc") == 0 &&
              loc && wcscmp(loc, L"top") == 0, "HlinkResolveShortcutToString .url roundtrip");
        if (tgt) { pCoFree(tgt); tgt = NULL; }
        if (loc) { pCoFree(loc); loc = NULL; }
        DeleteFileW(sc);
        pCoFree(sc);
        sc = NULL;
    }
    CHECK(pCreateSc(2 /* HLSHORTCUTF_USEFILENAMEFROMFRIENDLYNAME */, L"https://example.invalid/fn", NULL,
                    tmpW, L"w1191_friendly", &sc, 0) == S_OK && sc != NULL,
          "HlinkCreateShortcutFromString USEFILENAMEFROMFRIENDLYNAME");
    if (sc) {
        CHECK(pResolveSc(sc, &tgt, NULL) == S_OK && tgt && wcscmp(tgt, L"https://example.invalid/fn") == 0,
              "HlinkResolveShortcutToString friendly .url");
        if (tgt) { pCoFree(tgt); tgt = NULL; }
        DeleteFileW(sc);
        pCoFree(sc);
    }
}

static void test_d3_iertutil(void)
{
    HMODULE h = LoadLibraryA("iertutil.dll");
    CHECK(h != NULL, "load iertutil.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *curi_t)(LPCWSTR, DWORD, DWORD_PTR, void **);
    typedef HRESULT (WINAPI *parse_t)(void *, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
    typedef HRESULT (WINAPI *comb_t)(void *, void *, DWORD, void **, DWORD_PTR);
    typedef BOOL (WINAPI *get_fm_t)(void);
    typedef void (WINAPI *set_fm_t)(BOOL);

    curi_t pCreateUri = (curi_t)(void *)GetProcAddress(h, "CreateUri");
    parse_t pParse = (parse_t)(void *)GetProcAddress(h, "PrivateCoInternetParseIUri");
    comb_t pComb = (comb_t)(void *)GetProcAddress(h, "PrivateCoInternetCombineIUri");
    get_fm_t pGetFm = (get_fm_t)(void *)GetProcAddress(h, "FastMimeGetIsMimeFilterEnabled");
    set_fm_t pSetFm = (set_fm_t)(void *)GetProcAddress(h, "FastMimeSetIsMimeFilterEnabled");
    CHECK(pCreateUri && pParse && pComb && pGetFm && pSetFm, "iertutil exports");
    if (!pCreateUri || !pParse || !pComb || !pGetFm || !pSetFm) return;

    /* FastMimeGetIsMimeFilterEnabled defaults to TRUE on Win11 */
    CHECK(pGetFm() == TRUE, "FastMimeGetIsMimeFilterEnabled default TRUE");
    pSetFm(FALSE);
    CHECK(pGetFm() == FALSE, "FastMimeSetIsMimeFilterEnabled(FALSE)");
    pSetFm(TRUE);
    CHECK(pGetFm() == TRUE, "FastMimeSetIsMimeFilterEnabled(TRUE)");

    /* PrivateCoInternetParseIUri (7-arg) & PrivateCoInternetCombineIUri (5-arg) dual-arch stdcall parity */
    void *base = NULL, *rel = NULL, *comb = NULL;
    CHECK(pCreateUri(L"https://example.invalid/dir/page.html", 0, 0, &base) == S_OK && base != NULL, "CreateUri base");
    if (base) {
        WCHAR pbuf[128] = {0};
        DWORD pcch = 0;
        HRESULT hrp = pParse(base, 1 /* PARSE_CANONICALIZE */, 0, pbuf, 128, &pcch, 0);
        CHECK(hrp == S_OK && pcch == 37 && wcscmp(pbuf, L"https://example.invalid/dir/page.html") == 0,
              "PrivateCoInternetParseIUri hr=0x%08lx pcch=%lu", (unsigned long)hrp, (unsigned long)pcch);
        if (pCreateUri(L"../other.html", 1 /* Uri_CREATE_ALLOW_RELATIVE */, 0, &rel) == S_OK && rel) {
            HRESULT hrc = pComb(base, rel, 0, &comb, 0);
            CHECK(hrc == S_OK && comb != NULL, "PrivateCoInternetCombineIUri hr=0x%08lx", (unsigned long)hrc);
            if (comb) IUnknown_Release((IUnknown *)comb);
            IUnknown_Release((IUnknown *)rel);
        }
        IUnknown_Release((IUnknown *)base);
    }
}

static void test_d4_powrprof_cfgmgr(void)
{
    HMODULE hp = LoadLibraryA("powrprof.dll");
    HMODULE hc = LoadLibraryA("cfgmgr32.dll");
    CHECK(hp != NULL && hc != NULL, "load powrprof/cfgmgr32");
    if (!hp || !hc) return;

    typedef DWORD (WINAPI *ac_t)(DWORD, const GUID *);
    typedef DWORD (WINAPI *acx_t)(DWORD, const GUID *, REGSAM);
    typedef BOOLEAN (WINAPI *dpo_t)(ULONG);
    typedef BOOLEAN (WINAPI *dpe_t)(ULONG, ULONG, ULONG, PBYTE, PULONG);
    typedef BOOLEAN (WINAPI *dpc_t)(void);
    typedef BOOLEAN (WINAPI *caps_t)(PSYSTEM_POWER_CAPABILITIES);
    typedef BOOLEAN (WINAPI *susp_t)(void);

    ac_t pAc = (ac_t)(void *)GetProcAddress(hp, "PowerSettingAccessCheck");
    acx_t pAcx = (acx_t)(void *)GetProcAddress(hp, "PowerSettingAccessCheckEx");
    dpo_t pDpo = (dpo_t)(void *)GetProcAddress(hp, "DevicePowerOpen");
    dpe_t pDpe = (dpe_t)(void *)GetProcAddress(hp, "DevicePowerEnumDevices");
    dpc_t pDpc = (dpc_t)(void *)GetProcAddress(hp, "DevicePowerClose");
    caps_t pCaps = (caps_t)(void *)GetProcAddress(hp, "GetPwrCapabilities");
    susp_t pSusp = (susp_t)(void *)GetProcAddress(hp, "IsPwrSuspendAllowed");
    CHECK(pAc && pAcx && pDpo && pDpe && pDpc && pCaps && pSusp, "powrprof exports");
    if (pAc && pAcx) {
        static const GUID g = { 0x54533251, 0x82be, 0x4824, { 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00 } };
        CHECK(pAc(0, NULL) == ERROR_INVALID_PARAMETER, "PowerSettingAccessCheck(0, NULL) -> INVALID_PARAM");
        CHECK(pAcx(0, NULL, KEY_READ) == ERROR_INVALID_PARAMETER, "PowerSettingAccessCheckEx(0, NULL) -> INVALID_PARAM");
        CHECK(pAc(16, NULL) == ERROR_INVALID_PARAMETER, "PowerSettingAccessCheck(ACCESS_SCHEME, NULL) -> INVALID_PARAM");
        CHECK(pAc(19, NULL) == ERROR_SUCCESS, "PowerSettingAccessCheck(ACCESS_ACTIVE_SCHEME, NULL) -> SUCCESS");
        CHECK(pAc(0, &g) == ERROR_SUCCESS, "PowerSettingAccessCheck(0, &guid) -> SUCCESS");
        CHECK(pAc(99, &g) == ERROR_INVALID_PARAMETER, "PowerSettingAccessCheck(99, &guid) -> INVALID_PARAM");
    }
    if (pDpo && pDpe && pDpc) {
        BYTE dbuf[256] = {0};
        ULONG dsz = sizeof(dbuf);
        pDpc();
        CHECK(!pDpe(0, 1, 0, dbuf, &dsz), "DevicePowerEnumDevices before open fails");
        CHECK(pDpo(0) == TRUE, "DevicePowerOpen(0)");
        dsz = 2;
        CHECK(!pDpe(0, 1, 0, dbuf, &dsz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dsz > 2,
              "DevicePowerEnumDevices small buffer");
        dsz = sizeof(dbuf);
        CHECK(pDpe(0, 1, 0, dbuf, &dsz) == TRUE && dsz >= 4 && ((WCHAR *)dbuf)[0] != 0,
              "DevicePowerEnumDevices index 0 ok");
        dsz = sizeof(dbuf);
        CHECK(pDpe(0, 0x80000000u /* DEVICEPOWER_HARDWAREID */, 0, dbuf, &dsz) == TRUE && ((WCHAR *)dbuf)[0] != 0,
              "DevicePowerEnumDevices HARDWAREID ok");
        dsz = sizeof(dbuf);
        CHECK(!pDpe(1, 1, 0, dbuf, &dsz) && GetLastError() == ERROR_NO_MORE_ITEMS,
              "DevicePowerEnumDevices index 1 -> NO_MORE_ITEMS");
        dsz = sizeof(dbuf);
        CHECK(!pDpe(0, 0x08000000u /* DEVICEPOWER_FILTER_WAKEENABLED */, 0, dbuf, &dsz) &&
              GetLastError() == ERROR_NO_MORE_ITEMS, "DevicePowerEnumDevices wake filter");
        CHECK(pDpc() == TRUE, "DevicePowerClose()");
    }
    if (pCaps && pSusp) {
        SYSTEM_POWER_CAPABILITIES cap;
        memset(&cap, 0, sizeof(cap));
        CHECK(pCaps(&cap) == TRUE, "GetPwrCapabilities");
        BOOLEAN expect_susp = (cap.SystemS1 || cap.SystemS2 || cap.SystemS3) ? TRUE : FALSE;
        SetLastError(0x12345678u);
        CHECK(pSusp() == expect_susp && GetLastError() == 0, "IsPwrSuspendAllowed consistent with caps & GLE=0");
    }

    /* cfgmgr32: HTREE\ROOT\0 does not expose DEVPKEY_NAME -> CR_NO_SUCH_VALUE (37) */
    typedef CONFIGRET (WINAPI *loc_t)(PDEVINST, DEVINSTID_W, ULONG);
    typedef CONFIGRET (WINAPI *gdp_t)(DEVINST, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, PULONG, ULONG);
    loc_t pLoc = (loc_t)(void *)GetProcAddress(hc, "CM_Locate_DevNodeW");
    gdp_t pGdp = (gdp_t)(void *)GetProcAddress(hc, "CM_Get_DevNode_PropertyW");
    CHECK(pLoc && pGdp, "cfgmgr32 exports");
    if (pLoc && pGdp) {
        DEVINST root = 0;
        CHECK(pLoc(&root, NULL, 0) == CR_SUCCESS && root != 0, "CM_Locate_DevNodeW root");
        static const DEVPROPKEY kName = { { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }, 10 };
        static const DEVPROPKEY kInst = { { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256 };
        DEVPROPTYPE pt = 0;
        BYTE pbuf[128] = {0};
        ULONG psz = sizeof(pbuf);
        CONFIGRET cr = pGdp(root, &kName, &pt, pbuf, &psz, 0);
        CHECK(cr == CR_NO_SUCH_VALUE, "HTREE\\ROOT\\0 DEVPKEY_NAME -> CR_NO_SUCH_VALUE (got %lu)", (unsigned long)cr);
        psz = sizeof(pbuf);
        cr = pGdp(root, &kInst, &pt, pbuf, &psz, 0);
        CHECK(cr == CR_SUCCESS && wcscmp((WCHAR *)pbuf, L"HTREE\\ROOT\\0") == 0, "HTREE\\ROOT\\0 InstanceId still works");
    }
}

static void test_d5_image_sxs_fr_glu(void)
{
    /* imagehlp!IsBufferCleanOfInvalidMarkers (3-arg stdcall + NULL AV) */
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    CHECK(himg != NULL, "load imagehlp.dll");
    if (himg) {
        typedef BOOL (WINAPI *clean_t)(const void *, DWORD, DWORD *);
        clean_t pClean = (clean_t)(void *)GetProcAddress(himg, "IsBufferCleanOfInvalidMarkers");
        CHECK(pClean != NULL, "IsBufferCleanOfInvalidMarkers exported");
        if (pClean) {
            BYTE buf[32];
            memset(buf, 0x41, sizeof(buf));
            DWORD flag = 0xDEADBEEFu;
            CHECK(pClean(buf, sizeof(buf), &flag) == TRUE && flag == 0, "IsBufferCleanOfInvalidMarkers 3-arg ok");
            EXPECT_AV(pClean(buf, sizeof(buf), NULL), "IsBufferCleanOfInvalidMarkers NULL out ptr");
            EXPECT_AV(pClean(NULL, sizeof(buf), &flag), "IsBufferCleanOfInvalidMarkers NULL buf");
        }
    }

    /* sxs!CreateAssemblyNameObject strict attr name validation + 0x80073700 */
    HMODULE hsxs = LoadLibraryA("sxs.dll");
    CHECK(hsxs != NULL, "load sxs.dll");
    if (hsxs) {
        typedef HRESULT (WINAPI *cano_t)(void **, LPCWSTR, DWORD, void *);
        cano_t pCano = (cano_t)(void *)GetProcAddress(hsxs, "CreateAssemblyNameObject");
        CHECK(pCano != NULL, "CreateAssemblyNameObject exported");
        if (pCano) {
            void *an = NULL;
            const HRESULT kInvalidAttr = (HRESULT)0x80073700u; /* ERROR_SXS_INVALID_ASSEMBLY_IDENTITY_ATTRIBUTE_NAME */
            CHECK(pCano(&an, L"SimpleAsm", 1, NULL) == S_OK && an != NULL, "sxs SimpleAsm ok");
            if (an) { IUnknown_Release((IUnknown *)an); an = NULL; }
            CHECK(pCano(&an, L"Microsoft.Windows.Common-Controls,version=\"6.0.0.0\"", 1, NULL) == S_OK && an != NULL,
                  "sxs no-space version ok");
            if (an) { IUnknown_Release((IUnknown *)an); an = NULL; }
            CHECK(pCano(&an, L"Microsoft.Windows.Common-Controls, version=\"6.0.0.0\"", 1, NULL) == kInvalidAttr && an == NULL,
                  "sxs leading space in attr name -> 0x80073700");
            CHECK(pCano(&an, L"Foo,version =\"1.0.0.0\"", 1, NULL) == kInvalidAttr && an == NULL,
                  "sxs trailing space in attr name -> 0x80073700");
            CHECK(pCano(&an, L"Foo,bogusAttr=\"1\"", 1, NULL) == kInvalidAttr && an == NULL,
                  "sxs unknown attr name -> 0x80073700");
            CHECK(pCano(&an, L"Foo,version=1.0.0.0", 1, NULL) == E_INVALIDARG && an == NULL,
                  "sxs unquoted value -> E_INVALIDARG");
            CHECK(pCano(&an, L"Foo,version= \"1.0.0.0\"", 1, NULL) == E_INVALIDARG && an == NULL,
                  "sxs space before quote -> E_INVALIDARG");
        }
    }

    /* faultrep!CreateMinidumpA/W Win11 compatibility stubs return TRUE */
    HMODULE hfr = LoadLibraryA("faultrep.dll");
    CHECK(hfr != NULL, "load faultrep.dll");
    if (hfr) {
        typedef BOOL (WINAPI *mda_t)(DWORD, LPCSTR, void *);
        typedef BOOL (WINAPI *mdw_t)(DWORD, LPCWSTR, void *);
        mda_t pMdA = (mda_t)(void *)GetProcAddress(hfr, "CreateMinidumpA");
        mdw_t pMdW = (mdw_t)(void *)GetProcAddress(hfr, "CreateMinidumpW");
        CHECK(pMdA && pMdW, "CreateMinidumpA/W exported");
        if (pMdA && pMdW) {
            CHECK(pMdA(0, NULL, NULL) == TRUE, "CreateMinidumpA(0, NULL, NULL) -> TRUE");
            CHECK(pMdW(0, NULL, NULL) == TRUE, "CreateMinidumpW(0, NULL, NULL) -> TRUE");
        }
    }

    /* glu32: Windows GLU 1.2.2.0 does not export gluCheckExtension */
    HMODULE hglu = LoadLibraryA("glu32.dll");
    CHECK(hglu != NULL, "load glu32.dll");
    if (hglu) {
        CHECK(GetProcAddress(hglu, "gluCheckExtension") == NULL, "glu32 does not export gluCheckExtension");
        CHECK(GetProcAddress(hglu, "gluErrorString") != NULL, "glu32 exports gluErrorString");
        CHECK(GetProcAddress(hglu, "gluGetString") != NULL, "glu32 exports gluGetString");
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    test_d3_advpack();
    test_d3_hlink();
    test_d3_iertutil();
    test_d4_powrprof_cfgmgr();
    test_d5_image_sxs_fr_glu();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        printf("WAVE_1191 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1191 OK\n");
    return 0;
}
