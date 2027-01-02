/*
 * Wave 877 regression test: whole-codebase systemic safety siblings
 *   - Class A: Topic 545 i386 non-LAA host-stack pointer trap
 *       (RtlFindExportedRoutineByName forwarded vs non-forwarded, winspool ANSI wrappers)
 *   - Class C: 32-bit n*sizeof(...) integer overflow guards
 *       (cGetTTFFromFOT, SHPackDispParamsV, IntlPercentEncodeNormalize)
 *   - Class B: guest probes/reads/writes outside mutex locks (unmapped + valid paths)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

static void *bad_ptr(void)
{
    return (void *)(uintptr_t)0x12340000u;
}

/* ---- Class A: i386 non-LAA host-stack pointer trap ---- */
static void test_class_a(void)
{
    typedef void *(WINAPI *find_exp_t)(HMODULE, const char *);
    find_exp_t pFindExp = (find_exp_t)gpa("ntdll.dll", "RtlFindExportedRoutineByName");
    CHECK(pFindExp != NULL, "RtlFindExportedRoutineByName export");
    if (pFindExp) {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        void *ntclose = pFindExp(ntdll, "NtClose");
        CHECK(ntclose != NULL, "RtlFindExportedRoutineByName(ntdll, NtClose) != NULL");
        /* Forwarded export must return NULL: proves internal RtlImageDirectoryEntryToData succeeded
         * with host-stack &exp_size even on i386 non-LAA. */
        void *fwd = pFindExp(k32, "HeapAlloc");
        CHECK(fwd == NULL, "RtlFindExportedRoutineByName(kernel32, HeapAlloc forwarded) == NULL (got %p)", fwd);
    }

    /* ANSI winspool wrappers convert empty server "" to host-stack tt_wstr and call W-impl
     * which calls is_local_server() -> must NOT reject host-stack pointer on i386 non-LAA. */
    typedef BOOL (WINAPI *enum_mon_a_t)(LPSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL (WINAPI *enum_ports_a_t)(LPSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL (WINAPI *enum_pp_a_t)(LPSTR, LPSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    enum_mon_a_t pEnumMonA = (enum_mon_a_t)gpa("winspool.drv", "EnumMonitorsA");
    enum_ports_a_t pEnumPortsA = (enum_ports_a_t)gpa("winspool.drv", "EnumPortsA");
    enum_pp_a_t pEnumPpA = (enum_pp_a_t)gpa("winspool.drv", "EnumPrintProcessorsA");
    CHECK(pEnumMonA && pEnumPortsA && pEnumPpA, "winspool ANSI exports");
    if (pEnumMonA && pEnumPortsA && pEnumPpA) {
        BYTE buf[4096];
        DWORD need = 0, ret = 0;
        SetLastError(0);
        BOOL ok = pEnumMonA((LPSTR)"", 1, buf, sizeof(buf), &need, &ret);
        CHECK(ok && ret >= 1, "EnumMonitorsA(\"\") ok=%d ret=%lu gle=%lu", ok, (unsigned long)ret, (unsigned long)GetLastError());

        need = ret = 0;
        SetLastError(0);
        ok = pEnumPortsA((LPSTR)"", 1, buf, sizeof(buf), &need, &ret);
        CHECK(ok && ret >= 1, "EnumPortsA(\"\") ok=%d ret=%lu gle=%lu", ok, (unsigned long)ret, (unsigned long)GetLastError());

        need = ret = 0;
        SetLastError(0);
        ok = pEnumPpA((LPSTR)"", (LPSTR)"", 1, buf, sizeof(buf), &need, &ret);
        CHECK(ok && ret >= 1, "EnumPrintProcessorsA(\"\", \"\") ok=%d ret=%lu gle=%lu", ok, (unsigned long)ret, (unsigned long)GetLastError());
    }
}

/* ---- Class C: 32-bit n*sizeof(...) integer overflow guards ---- */
static void test_class_c(void)
{
    typedef BOOL (WINAPI *cget_ttf_t)(const WCHAR *, DWORD, WCHAR *, void *, DWORD, WCHAR *, BOOL *);
    cget_ttf_t pGetTTF = (cget_ttf_t)gpa("gdi32.dll", "cGetTTFFromFOT");
    CHECK(pGetTTF != NULL, "cGetTTFFromFOT export");
    if (pGetTTF) {
        WCHAR out[8] = { L'X', 0 };
        BOOL rem = TRUE;
        SetLastError(0);
        BOOL ok = pGetTTF(L"a.fot", 0x80000000u, out, NULL, 0, NULL, &rem);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "cGetTTFFromFOT(0x80000000) ok=%d gle=%lu", ok, (unsigned long)GetLastError());
        CHECK(rem == FALSE, "cGetTTFFromFOT zeroed pbRemote");
    }

    typedef struct { void *rgvarg; void *rgdispidNamedArgs; UINT cArgs; UINT cNamedArgs; } MY_DISPPARAMS;
    typedef HRESULT (WINAPI *shpack_t)(MY_DISPPARAMS *, void *, UINT, void *);
    shpack_t pPack = (shpack_t)gpa("shlwapi.dll", "SHPackDispParamsV");
    CHECK(pPack != NULL, "SHPackDispParamsV export");
    if (pPack) {
        MY_DISPPARAMS dp;
        memset(&dp, 0, sizeof(dp));
        BYTE vars[32], va[32];
        memset(vars, 0, sizeof(vars));
        memset(va, 0, sizeof(va));
        HRESULT hr = pPack(&dp, vars, 0x10000001u, va);
        CHECK(hr == E_INVALIDARG, "SHPackDispParamsV(0x10000001) hr=%#lx", (unsigned long)hr);
    }

    typedef HRESULT (WINAPI *intl_enc_t)(const WCHAR *, DWORD, WCHAR *, DWORD *);
    intl_enc_t pIntl = (intl_enc_t)gpa("urlmon.dll", "IntlPercentEncodeNormalize");
    CHECK(pIntl != NULL, "IntlPercentEncodeNormalize export");
    if (pIntl) {
        WCHAR in[4] = L"abc", out[16] = { 0 };
        DWORD out_len = 16;
        HRESULT hr = pIntl(in, 0x80000001u, out, &out_len);
        CHECK(hr == E_OUTOFMEMORY, "IntlPercentEncodeNormalize(0x80000001) hr=%#lx", (unsigned long)hr);
        /* Valid call still works */
        out_len = 16;
        hr = pIntl(L"a b", 3, out, &out_len);
        CHECK(hr == S_OK && wcscmp(out, L"a%20b") == 0,
              "IntlPercentEncodeNormalize valid hr=%#lx out=%ls", (unsigned long)hr, out);
    }
}

/* ---- Class B: guest probes/reads/writes outside mutex locks ---- */
static void test_class_b(void)
{
    void *bad = bad_ptr();

    /* 1. RtlRegisterFeatureConfigurationChangeNotification */
    typedef LONG (WINAPI *reg_feat_t)(void *, void *, ULONGLONG *, void **);
    reg_feat_t pRegFeat = (reg_feat_t)gpa("ntdll.dll", "RtlRegisterFeatureConfigurationChangeNotification");
    if (pRegFeat) {
        ULONGLONG stamp = 0x1234;
        void *reg = NULL;
        LONG st = pRegFeat(NULL, NULL, (ULONGLONG *)bad, &reg);
        CHECK((ULONG)st == 0xC0000005u && reg == NULL, "RtlRegisterFeatureConfigurationChangeNotification(bad stamp) st=%#lx", (unsigned long)st);
        reg = NULL;
        st = pRegFeat(NULL, NULL, &stamp, &reg);
        CHECK(st == 0 && reg != NULL, "RtlRegisterFeatureConfigurationChangeNotification(valid) st=%#lx", (unsigned long)st);
    }

    /* 2. GetApplicationRestartSettings */
    typedef HRESULT (WINAPI *reg_rst_t)(const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *get_rst_t)(HANDLE, WCHAR *, DWORD *, DWORD *);
    reg_rst_t pRegRst = (reg_rst_t)gpa("kernel32.dll", "RegisterApplicationRestart");
    get_rst_t pGetRst = (get_rst_t)gpa("kernel32.dll", "GetApplicationRestartSettings");
    if (pRegRst && pGetRst) {
        CHECK(pRegRst(L"--w877", 1) == S_OK, "RegisterApplicationRestart");
        DWORD sz = 64, fl = 0;
        HRESULT hr = pGetRst(GetCurrentProcess(), (WCHAR *)bad, &sz, &fl);
        CHECK(hr == (HRESULT)0x800703E6, "GetApplicationRestartSettings(bad cmd) hr=%#lx", (unsigned long)hr);
        WCHAR cmd[64] = { 0 };
        sz = 64; fl = 0;
        hr = pGetRst(GetCurrentProcess(), cmd, &sz, &fl);
        CHECK(hr == S_OK && wcscmp(cmd, L"--w877") == 0 && fl == 1,
              "GetApplicationRestartSettings(valid) hr=%#lx cmd=%ls fl=%lu", (unsigned long)hr, cmd, (unsigned long)fl);
    }

    /* 3. SaferSetLevelInformation */
    typedef BOOL (WINAPI *safer_create_t)(DWORD, DWORD, DWORD, void **, void *);
    typedef BOOL (WINAPI *safer_set_t)(void *, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *safer_close_t)(void *);
    safer_create_t pSaferCreate = (safer_create_t)gpa("advapi32.dll", "SaferCreateLevel");
    safer_set_t pSaferSet = (safer_set_t)gpa("advapi32.dll", "SaferSetLevelInformation");
    safer_close_t pSaferClose = (safer_close_t)gpa("advapi32.dll", "SaferCloseLevel");
    if (pSaferCreate && pSaferSet && pSaferClose) {
        SetLastError(0);
        CHECK(!pSaferSet((void *)(uintptr_t)0xdead, 3, bad, 8) && GetLastError() == ERROR_INVALID_HANDLE,
              "SaferSetLevelInformation(bad handle, bad buf) gle=%lu", (unsigned long)GetLastError());
        void *lvl = NULL;
        CHECK(pSaferCreate(1, 0x40000, 1, &lvl, NULL) && lvl != NULL, "SaferCreateLevel");
        if (lvl) {
            SetLastError(0);
            CHECK(!pSaferSet(lvl, 3, bad, 8) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SaferSetLevelInformation(bad buf) gle=%lu", (unsigned long)GetLastError());
            WCHAR nm[] = L"Wave877";
            CHECK(pSaferSet(lvl, 3, nm, sizeof(nm)), "SaferSetLevelInformation(valid) gle=%lu", (unsigned long)GetLastError());
            pSaferClose(lvl);
        }
    }

    /* 4. CryptInstallOIDFunctionAddress */
    typedef struct { const char *pszOID; void *pvFuncAddr; } MY_OID_ENTRY;
    typedef BOOL (WINAPI *oid_inst_t)(HMODULE, DWORD, const char *, DWORD, const MY_OID_ENTRY *, DWORD);
    oid_inst_t pOidInst = (oid_inst_t)gpa("crypt32.dll", "CryptInstallOIDFunctionAddress");
    if (pOidInst) {
        MY_OID_ENTRY bad_e = { (const char *)bad, (void *)(uintptr_t)0x1234 };
        SetLastError(0);
        CHECK(!pOidInst(NULL, 1, "Wave877Set", 1, &bad_e, 0), "CryptInstallOIDFunctionAddress(bad pszOID) fails");
        MY_OID_ENTRY ok_e = { "1.2.840.877.1", (void *)(uintptr_t)0x1234 };
        CHECK(pOidInst(NULL, 1, "Wave877Set", 1, &ok_e, 0), "CryptInstallOIDFunctionAddress(valid) succeeds");
    }

    /* 5. I_RpcConnectionSetSockBuffSize / I_RpcConnectionInqSockBuffSize */
    typedef LONG (WINAPI *rpc_set_t)(ULONG, ULONG);
    typedef LONG (WINAPI *rpc_inq_t)(ULONG *, ULONG *);
    rpc_set_t pRpcSet = (rpc_set_t)gpa("rpcrt4.dll", "I_RpcConnectionSetSockBuffSize");
    rpc_inq_t pRpcInq = (rpc_inq_t)gpa("rpcrt4.dll", "I_RpcConnectionInqSockBuffSize");
    if (pRpcSet && pRpcInq) {
        CHECK(pRpcSet(16384, 32768) == 0, "I_RpcConnectionSetSockBuffSize");
        ULONG r = 0, s = 0;
        CHECK(pRpcInq((ULONG *)bad, &s) == 0 && s == 32768, "I_RpcConnectionInqSockBuffSize(bad recv) s=%lu", (unsigned long)s);
        CHECK(pRpcInq(&r, &s) == 0 && r == 16384 && s == 32768, "I_RpcConnectionInqSockBuffSize(valid) r=%lu s=%lu", (unsigned long)r, (unsigned long)s);
    }

    /* 6. NetUserModalsSet / NetUserSetInfo / NetDfsSetInfo */
    typedef DWORD (WINAPI *net_modals_set_t)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *net_user_set_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *net_dfs_set_t)(LPWSTR, LPWSTR, LPWSTR, DWORD, LPBYTE);
    net_modals_set_t pModalsSet = (net_modals_set_t)gpa("netapi32.dll", "NetUserModalsSet");
    net_user_set_t pUserSet = (net_user_set_t)gpa("netapi32.dll", "NetUserSetInfo");
    net_dfs_set_t pDfsSet = (net_dfs_set_t)gpa("netapi32.dll", "NetDfsSetInfo");
    if (pModalsSet && pUserSet) {
        DWORD pe = 0;
        CHECK(pModalsSet(NULL, 1001, (LPBYTE)bad, &pe) == ERROR_NOACCESS, "NetUserModalsSet(bad buf) -> ERROR_NOACCESS");
        DWORD min_len = 0;
        CHECK(pModalsSet(NULL, 1001, (LPBYTE)&min_len, &pe) == 0, "NetUserModalsSet(valid) -> 0");
        /* Missing user precedence over bad buf */
        CHECK(pUserSet(NULL, L"no_such_user_w877", 1005, (LPBYTE)bad, &pe) == 2221 /* NERR_UserNotFound */,
              "NetUserSetInfo(missing user, bad buf) -> NERR_UserNotFound");
    }
    if (pDfsSet) {
        DWORD rc = pDfsSet((LPWSTR)L"\\\\localhost\\dfs\\missing_w877", NULL, NULL, 100, (LPBYTE)bad);
        CHECK(rc == 1168 /* ERROR_NOT_FOUND */, "NetDfsSetInfo(missing, bad buf) rc=%lu", (unsigned long)rc);
    }

    /* 7. DdCreateFullscreenSprite / DdDestroyFullscreenSprite */
    typedef HANDLE (WINAPI *dd_create_t)(HDC, COLORREF, HANDLE *, HDC *);
    typedef BOOL (WINAPI *dd_destroy_t)(HDC, HANDLE);
    dd_create_t pDdCreate = (dd_create_t)gpa("gdi32.dll", "DdCreateFullscreenSprite");
    dd_destroy_t pDdDestroy = (dd_destroy_t)gpa("gdi32.dll", "DdDestroyFullscreenSprite");
    if (pDdCreate && pDdDestroy) {
        HDC hdc = CreateCompatibleDC(NULL);
        HANDLE hs = NULL;
        HDC hsd = NULL;
        SetLastError(0);
        HANDLE sp = pDdCreate(hdc, 0, (HANDLE *)bad, &hsd);
        CHECK(sp == NULL && GetLastError() == ERROR_NOACCESS, "DdCreateFullscreenSprite(bad phSprite) err=%lu", (unsigned long)GetLastError());
        sp = pDdCreate(hdc, 0, &hs, &hsd);
        CHECK(sp != NULL && hs == sp && hsd == hdc, "DdCreateFullscreenSprite(valid)");
        if (sp) CHECK(pDdDestroy(hdc, sp), "DdDestroyFullscreenSprite(2)");
        DeleteDC(hdc);
    }

    /* 8. dssenh hash/key param unmapped + valid */
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_DSS_DH, CRYPT_VERIFYCONTEXT)) {
        HCRYPTHASH hHash = 0;
        CHECK(CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash), "CryptCreateHash(DSS_DH, SHA1)");
        if (hHash) {
            const BYTE msg[] = "wave877";
            CHECK(CryptHashData(hHash, msg, sizeof(msg) - 1, 0), "CryptHashData");
            DWORD len = 20;
            SetLastError(0);
            CHECK(!CryptGetHashParam(hHash, HP_HASHVAL, (BYTE *)bad, &len, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptGetHashParam(bad out) gle=%lu", (unsigned long)GetLastError());
            BYTE dig[20] = { 0 };
            len = sizeof(dig);
            CHECK(CryptGetHashParam(hHash, HP_HASHVAL, dig, &len, 0) && len == 20,
                  "CryptGetHashParam(valid) len=%lu gle=%lu", (unsigned long)len, (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!CryptSetHashParam(hHash, HP_HASHVAL, (const BYTE *)bad, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptSetHashParam(bad in) gle=%lu", (unsigned long)GetLastError());
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hProv, 0);
    }

    /* 9. CryptCATPutMemberInfo unmapped ref tag + page-edge unterminated 4096-WCHAR tag */
    typedef void *(WINAPI *cat_put_t)(HANDLE, WCHAR *, WCHAR *, GUID *, DWORD, DWORD, BYTE *);
    cat_put_t pCatPut = (cat_put_t)gpa("wintrust.dll", "CryptCATPutMemberInfo");
    if (pCatPut) {
        SetLastError(0);
        CHECK(pCatPut((HANDLE)(uintptr_t)0x1, NULL, (WCHAR *)bad, NULL, 0x200, 0, NULL) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptCATPutMemberInfo(bad ref tag) gle=%lu", (unsigned long)GetLastError());
        /* 2 readable pages (8192 bytes = 4096 WCHARs, non-NUL) followed by PAGE_NOACCESS guard */
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (pg) {
            DWORD oldp = 0;
            VirtualProtect(pg + 2 * 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *unterm = (WCHAR *)pg;
            for (int i = 0; i < 4096; i++) unterm[i] = L'A';
            SetLastError(0);
            CHECK(pCatPut((HANDLE)(uintptr_t)0x1, NULL, unterm, NULL, 0x200, 0, NULL) == NULL &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptCATPutMemberInfo(page-edge unterminated 4096-WCHAR) gle=%lu", (unsigned long)GetLastError());
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    test_class_a();
    test_class_c();
    test_class_b();
    if (g_fails) {
        fprintf(stderr, "WAVE_877 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_877 OK\n");
    return 0;
}
