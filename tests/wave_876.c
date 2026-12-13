/* Wave 876: Win11 26100 Matrix OK->OK & OK->EXC error-code/GLE parity
 * across 18 disjoint satellite DLLs:
 *   nsi, ntdsapi, credui, clusapi, wlanapi, wmvcore, msdmo, prntvpt,
 *   activeds, hlink, cabinet, sfc, oleacc, msctf, apphelp, ninput, wer, shcore.
 * Prints WAVE_876 OK. */
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static FARPROC gpa(const char *dll, const char *name)
{
    HMODULE h = LoadLibraryA(dll);
    return h ? GetProcAddress(h, name) : NULL;
}

static void test_nsi(void)
{
    typedef DWORD (WINAPI *enum_ex_t)(void *);
    typedef DWORD (WINAPI *getall_ex_t)(void *);
    typedef DWORD (WINAPI *getall_t)(DWORD, const void *, DWORD, const void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD);
    typedef DWORD (WINAPI *getparam_t)(DWORD, const void *, DWORD, const void *, DWORD, DWORD, void *, DWORD, DWORD);
    typedef DWORD (WINAPI *alloc_t)(DWORD, const void *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, DWORD *, DWORD);
    typedef DWORD (WINAPI *req_t)(DWORD, const void *, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *cancel_t)(void *);

    enum_ex_t pEnumEx = (enum_ex_t)gpa("nsi.dll", "NsiEnumerateObjectsAllParametersEx");
    getall_ex_t pGetAllEx = (getall_ex_t)gpa("nsi.dll", "NsiGetAllParametersEx");
    getall_t pGetAll = (getall_t)gpa("nsi.dll", "NsiGetAllParameters");
    getparam_t pGetParam = (getparam_t)gpa("nsi.dll", "NsiGetParameter");
    alloc_t pAlloc = (alloc_t)gpa("nsi.dll", "NsiAllocateAndGetTable");
    req_t pReq = (req_t)gpa("nsi.dll", "NsiRequestChangeNotification");
    cancel_t pCancel = (cancel_t)gpa("nsi.dll", "NsiCancelChangeNotification");
    CHECK(pEnumEx && pGetAllEx && pGetAll && pGetParam && pAlloc && pReq && pCancel, "nsi exports");
    if (!pEnumEx || !pGetAllEx || !pGetAll || !pGetParam || !pAlloc || !pReq || !pCancel) return;

    BYTE zero_buf[128];
    memset(zero_buf, 0, sizeof(zero_buf));

    SetLastError(0x55AA);
    CHECK(pEnumEx(NULL) == ERROR_INVALID_PARAMETER && GetLastError() == 0, "NsiEnumEx(NULL)");
    SetLastError(0x55AA);
    CHECK(pEnumEx((void *)(uintptr_t)0x40) == ERROR_NOACCESS && GetLastError() == 0, "NsiEnumEx(unmapped)");
    SetLastError(0x55AA);
    CHECK(pEnumEx(zero_buf) == ERROR_NOACCESS && GetLastError() == 0, "NsiEnumEx(NULL module)");

    SetLastError(0x55AA);
    CHECK(pGetAllEx((void *)(uintptr_t)0x40) == ERROR_NOACCESS && GetLastError() == 0, "NsiGetAllEx(unmapped)");
    SetLastError(0x55AA);
    CHECK(pGetAll(0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == ERROR_NOACCESS && GetLastError() == 0, "NsiGetAll(NULL)");
    SetLastError(0x55AA);
    CHECK(pGetAll(1, zero_buf, 1, zero_buf, 1, zero_buf, 1, zero_buf, 1, zero_buf, 1) == ERROR_NOT_SUPPORTED && GetLastError() == 0, "NsiGetAll(unknown mod)");

    SetLastError(0x55AA);
    CHECK(pGetParam(3, zero_buf, 3, zero_buf, 3, 3, zero_buf, 3, 3) == ERROR_INVALID_PARAMETER && GetLastError() == 0, "NsiGetParam(bad param_type)");
    SetLastError(0x55AA);
    CHECK(pGetParam(1, zero_buf, 1, zero_buf, 1, 1, zero_buf, 1, 1) == ERROR_NOT_SUPPORTED && GetLastError() == 0, "NsiGetParam(unknown mod)");

    SetLastError(0x55AA);
    CHECK(pAlloc(0, (const void *)(uintptr_t)0x40, 0, (void **)(uintptr_t)0x40, 0, NULL, 0, NULL, 0, NULL, 0, (DWORD *)(uintptr_t)0x40, 0) == ERROR_NOACCESS && GetLastError() == 0, "NsiAlloc(unmapped)");
    SetLastError(0x55AA);
    CHECK(pReq(0, NULL, 0, NULL, NULL) == ERROR_NOACCESS && GetLastError() == 0, "NsiReq(NULL)");
    SetLastError(0x55AA);
    CHECK(pReq(1, zero_buf, 1, zero_buf, (HANDLE *)zero_buf) == ERROR_NOT_SUPPORTED && GetLastError() == ERROR_NOT_SUPPORTED, "NsiReq(unknown mod)");
    SetLastError(0x55AA);
    CHECK(pCancel(NULL) == ERROR_NOT_FOUND && GetLastError() == 0, "NsiCancel(NULL)");

    /* rev-876 #5: PAGE_READONLY NSI_ENUM_EX must return ERROR_NOACCESS instead of faulting */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) {
        memset(ro, 0, 4096);
        DWORD oldp = 0;
        if (VirtualProtect(ro, 4096, PAGE_READONLY, &oldp)) {
            SetLastError(0x55AA);
            CHECK(pEnumEx(ro) == ERROR_NOACCESS && GetLastError() == 0, "NsiEnumEx(PAGE_READONLY)");
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

static void test_security_and_net(void)
{
    /* clusapi */
    typedef BOOL (WINAPI *close_c_t)(HANDLE);
    typedef HANDLE (WINAPI *open_c_t)(LPCWSTR);
    typedef HANDLE (WINAPI *open_e_t)(HANDLE, DWORD);
    typedef DWORD (WINAPI *state_c_t)(LPCWSTR, DWORD *);
    close_c_t pCloseC = (close_c_t)gpa("clusapi.dll", "CloseCluster");
    open_c_t pOpenC = (open_c_t)gpa("clusapi.dll", "OpenCluster");
    open_e_t pOpenE = (open_e_t)gpa("clusapi.dll", "ClusterOpenEnum");
    state_c_t pStateC = (state_c_t)gpa("clusapi.dll", "GetNodeClusterState");
    if (pCloseC && pOpenC && pOpenE && pStateC) {
        SetLastError(0);
        CHECK(!pCloseC(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CloseCluster(NULL)");
        SetLastError(0);
        CHECK(!pOpenE(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "ClusterOpenEnum(0,0)");
        SetLastError(0);
        CHECK(!pOpenC(NULL) && GetLastError() == 1753u, "OpenCluster(NULL) EPT_S_NOT_REGISTERED");
        SetLastError(0);
        CHECK(!pOpenC(L"Z:\\__no_host__") && GetLastError() == 11001u, "OpenCluster(remote) WSAHOST_NOT_FOUND");
        DWORD st = 99;
        SetLastError(0);
        CHECK(pStateC(L"", &st) == ERROR_SUCCESS && st == 0 && GetLastError() == 1060u, "GetNodeClusterState(local)");
        SetLastError(0x55);
        CHECK(pStateC(L"Z:\\__no_host__", &st) == 53u && GetLastError() == 0, "GetNodeClusterState(remote)");
    }

    /* ntdsapi */
    typedef DWORD (WINAPI *dsbind_w_t)(LPCWSTR, LPCWSTR, HANDLE *);
    typedef DWORD (WINAPI *dscli_w_t)(LPCWSTR, LPCWSTR, DWORD *, LPWSTR);
    typedef DWORD (WINAPI *dscrack_w_t)(HANDLE, DWORD, DWORD, DWORD, DWORD, const LPCWSTR *, void **);
    dsbind_w_t pDsBindW = (dsbind_w_t)gpa("ntdsapi.dll", "DsBindW");
    dscli_w_t pDsCliW = (dscli_w_t)gpa("ntdsapi.dll", "DsClientMakeSpnForTargetServerW");
    dscrack_w_t pDsCrackW = (dscrack_w_t)gpa("ntdsapi.dll", "DsCrackNamesW");
    if (pDsBindW && pDsCliW && pDsCrackW) {
        HANDLE hds = (HANDLE)1;
        SetLastError(0x55);
        CHECK(pDsBindW(L"dc", L"dom", &hds) == ERROR_INVALID_PARAMETER, "DsBindW both controller+domain");
        SetLastError(0x55);
        CHECK(pDsBindW(L"", L"", &hds) == ERROR_NO_SUCH_DOMAIN && GetLastError() == 0, "DsBindW empty");
        DWORD len = 64; WCHAR buf[64];
        SetLastError(0x55);
        CHECK(pDsCliW(L"", L"", &len, buf) == 1212u && GetLastError() == 0, "DsClientMakeSpn empty");
        void *res = NULL;
        CHECK(pDsCrackW((HANDLE)0xfff4, 0, 0, 0, 0, NULL, &res) == ERROR_INVALID_PARAMETER, "DsCrackNamesW cNames=0");
    }

    /* credui */
    typedef DWORD (WINAPI *confirm_w_t)(LPCWSTR, BOOL);
    typedef DWORD (WINAPI *readsso_w_t)(LPCWSTR, LPWSTR *);
    typedef DWORD (WINAPI *storesso_w_t)(LPCWSTR, LPCWSTR, LPCWSTR, BOOL);
    typedef BOOL (WINAPI *pack_w_t)(DWORD, LPWSTR, LPWSTR, BYTE *, DWORD *);
    confirm_w_t pConf = (confirm_w_t)gpa("credui.dll", "CredUIConfirmCredentialsW");
    readsso_w_t pReadSso = (readsso_w_t)gpa("credui.dll", "CredUIReadSSOCredW");
    storesso_w_t pStoreSso = (storesso_w_t)gpa("credui.dll", "CredUIStoreSSOCredW");
    pack_w_t pPack = (pack_w_t)gpa("credui.dll", "CredPackAuthenticationBufferW");
    if (pConf && pReadSso && pStoreSso && pPack) {
        CHECK(pConf(L"", FALSE) == ERROR_NOT_FOUND, "CredUIConfirmCredentialsW empty");
        CHECK(pReadSso(NULL, NULL) == ERROR_NOT_FOUND, "CredUIReadSSOCredW(NULL,NULL)");
        LPWSTR u = NULL;
        CHECK(pReadSso(L"", &u) == ERROR_INVALID_PARAMETER, "CredUIReadSSOCredW empty realm");
        CHECK(pStoreSso(NULL, NULL, NULL, FALSE) == ERROR_GEN_FAILURE, "CredUIStoreSSOCredW all NULL");
        CHECK(pStoreSso(L"", L"", L"", FALSE) == ERROR_SUCCESS, "CredUIStoreSSOCredW empty clear");
        /* rev-876 #1: any truthy Win32 BOOL != 0 must be accepted */
        CHECK(pStoreSso(L"realm876", L"user876", L"pw876", 2) == ERROR_SUCCESS, "CredUIStoreSSOCredW BOOL=2");
        CHECK(pReadSso(L"realm876", &u) == ERROR_SUCCESS && u && wcscmp(u, L"user876") == 0, "CredUIReadSSOCredW realm876");
        if (u) LocalFree(u);
        DWORD cb = 0;
        SetLastError(0);
        CHECK(!pPack(0x7f55aa55u, (LPWSTR)L"", (LPWSTR)L"", NULL, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "CredPack size before flags");

        /* rev-876 #4: wraparound BufferOffset in CredUnPackAuthenticationBufferW rejected safely */
        typedef BOOL (WINAPI *unpack_w_t)(DWORD, void *, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *);
        unpack_w_t pUnpack = (unpack_w_t)gpa("credui.dll", "CredUnPackAuthenticationBufferW");
        if (pUnpack) {
            BYTE bad_auth[64];
            memset(bad_auth, 0, sizeof(bad_auth));
            *(DWORD *)bad_auth = 2u; /* KERB_INTERACTIVE_LOGON */
            *(USHORT *)(bad_auth + sizeof(ULONG_PTR)) = 4u; /* LogonDomainName.Length */
            *(USHORT *)(bad_auth + sizeof(ULONG_PTR) + 2) = 4u;
            *(ULONG_PTR *)(bad_auth + sizeof(ULONG_PTR) * 2) = (ULONG_PTR)-4;
            WCHAR ub[16]; DWORD ulen = 16;
            SetLastError(0);
            CHECK(!pUnpack(0, bad_auth, sizeof(bad_auth), ub, &ulen, NULL, NULL, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "CredUnPack wraparound offset");
        }
    }

    /* wlanapi */
    typedef void *(WINAPI *wlan_alloc_t)(DWORD);
    typedef void (WINAPI *wlan_free_t)(void *);
    wlan_alloc_t pWAlloc = (wlan_alloc_t)gpa("wlanapi.dll", "WlanAllocateMemory");
    wlan_free_t pWFree = (wlan_free_t)gpa("wlanapi.dll", "WlanFreeMemory");
    if (pWAlloc && pWFree) {
        void *p = pWAlloc(64);
        CHECK(p != NULL, "WlanAllocateMemory(64)");
        if (p) pWFree(p);
    }
}

static void test_media_print_com_cab(void)
{
    /* wmvcore */
    typedef HRESULT (WINAPI *wm_bkp_t)(IUnknown *, void **);
    typedef HRESULT (WINAPI *wm_ed_t)(void **);
    typedef HRESULT (WINAPI *wm_scheme_t)(LPCWSTR);
    typedef HRESULT (WINAPI *wm_prot_t)(LPCWSTR, BOOL *);
    wm_bkp_t pBkp = (wm_bkp_t)gpa("wmvcore.dll", "WMCreateBackupRestorer");
    wm_ed_t pEd = (wm_ed_t)gpa("wmvcore.dll", "WMCreateEditor");
    wm_scheme_t pScheme = (wm_scheme_t)gpa("wmvcore.dll", "WMCheckURLScheme");
    wm_prot_t pProt = (wm_prot_t)gpa("wmvcore.dll", "WMIsContentProtected");
    if (pBkp && pEd && pScheme && pProt) {
        CHECK(pBkp(NULL, NULL) == (HRESULT)0xC00D271Du, "WMCreateBackupRestorer NS_E_DRM_INVALID_APPLICATION");
        CHECK(pEd(NULL) == E_POINTER, "WMCreateEditor(NULL)");
        CHECK(pScheme(NULL) == (HRESULT)0xC00D001Cu, "WMCheckURLScheme(NULL)");
        BOOL b = TRUE;
        SetLastError(0);
        CHECK(pProt(L"", &b) == (HRESULT)0x80070003u && GetLastError() == ERROR_PATH_NOT_FOUND, "WMIsContentProtected empty");
    }

    /* msdmo */
    typedef HRESULT (WINAPI *mo_init_t)(void *, DWORD);
    mo_init_t pMoInit = (mo_init_t)gpa("msdmo.dll", "MoInitMediaType");
    if (pMoInit) {
        BYTE mt[128];
        memset(mt, 0, sizeof(mt));
#ifndef _WIN64
        SetLastError(0);
        CHECK(pMoInit(mt, 0x7f55aa55u) == E_OUTOFMEMORY && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "MoInitMediaType x86 OOM GLE");
#else
        CHECK(pMoInit(NULL, 0) == E_POINTER, "MoInitMediaType(NULL)");
#endif
    }

    /* prntvpt */
    typedef HRESULT (WINAPI *pt_qsv_t)(LPCWSTR, DWORD *);
    typedef HRESULT (WINAPI *pt_open_t)(LPCWSTR, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *pt_rel_t)(void *);
    pt_qsv_t pQsv = (pt_qsv_t)gpa("prntvpt.dll", "PTQuerySchemaVersionSupport");
    pt_open_t pOpen = (pt_open_t)gpa("prntvpt.dll", "PTOpenProvider");
    pt_rel_t pRel = (pt_rel_t)gpa("prntvpt.dll", "PTReleaseMemory");
    if (pQsv && pOpen && pRel) {
        DWORD ver = 0; HANDLE hp = NULL; int stack_dummy = 0;
        SetLastError(0);
        CHECK(pQsv(L"", &ver) == (HRESULT)0x80070709u && GetLastError() == 1801u, "PTQuerySchemaVersionSupport empty");
        SetLastError(0x55);
        CHECK(pOpen(L"", 1, &hp) == (HRESULT)0x80070709u && GetLastError() == 0, "PTOpenProvider empty");
        CHECK(pRel(&stack_dummy) == E_INVALIDARG, "PTReleaseMemory non-heap ptr");
        /* rev-876 #2: negative ticket_size in GetPrintCapabilitiesThunk2 must return E_INVALIDARG (not E_OUTOFMEMORY on i386) */
        typedef HRESULT (WINAPI *pt_caps2_t)(HANDLE, BYTE *, INT, BYTE **, INT *, WCHAR **);
        pt_caps2_t pCaps2 = (pt_caps2_t)gpa("prntvpt.dll", "GetPrintCapabilitiesThunk2");
        if (pCaps2) {
            BYTE *caps = NULL; INT clen = 0;
            CHECK(pCaps2((HANDLE)(uintptr_t)0x1234, (BYTE *)"<x/>", -1, &caps, &clen, NULL) == E_INVALIDARG,
                  "GetPrintCapabilitiesThunk2 negative ticket_size");
        }
    }

    /* activeds */
    typedef BOOL (WINAPI *free_str_t)(LPWSTR);
    typedef HRESULT (WINAPI *get_le_t)(DWORD *, LPWSTR, DWORD, LPWSTR, DWORD);
    typedef HRESULT (WINAPI *build_str_t)(LPWSTR *, DWORD, VARIANT *);
    free_str_t pFreeStr = (free_str_t)gpa("activeds.dll", "FreeADsStr");
    get_le_t pGetLe = (get_le_t)gpa("activeds.dll", "ADsGetLastError");
    build_str_t pBuildStr = (build_str_t)gpa("activeds.dll", "ADsBuildVarArrayStr");
    if (pFreeStr && pGetLe && pBuildStr) {
        CHECK(pFreeStr(NULL) == FALSE, "FreeADsStr(NULL)");
        CHECK(pGetLe(NULL, NULL, 0, NULL, 0) == E_POINTER, "ADsGetLastError all NULL");
        /* Aliased buffer (bad_cbsize crash regression): VariantInit zeroes before reading strs */
        BYTE aliased[64];
        memset(aliased, 0, sizeof(aliased));
        *(DWORD *)aliased = 0xDEAD0001u;
        SetLastError(0x55);
        HRESULT hr = pBuildStr((LPWSTR *)aliased, 3, (VARIANT *)aliased);
        CHECK(hr == S_OK && GetLastError() == 0, "ADsBuildVarArrayStr aliased no crash hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) VariantClear((VARIANT *)aliased);

        /* rev-876 #3: DOS-backslash paths return E_FAIL while LDAP: root is not blocked by backslash guard */
        typedef HRESULT (WINAPI *ads_get_t)(LPCWSTR, REFIID, void **);
        ads_get_t pAdsGet = (ads_get_t)gpa("activeds.dll", "ADsGetObject");
        if (pAdsGet) {
            void *obj = (void *)1;
            CHECK(pAdsGet(L"Z:\\__tt_no_such_path__", &IID_IUnknown, &obj) == E_FAIL && obj == NULL, "ADsGetObject DOS path -> E_FAIL");
            obj = NULL;
            HRESULT hr_ldap = pAdsGet(L"LDAP:", &IID_IUnknown, &obj);
            CHECK(hr_ldap != E_FAIL, "ADsGetObject(LDAP:) not rejected as DOS path hr=0x%lx", (unsigned long)hr_ldap);
            if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        }
    }

    /* hlink (before CoInitialize!) */
    typedef HRESULT (WINAPI *hl_bc_t)(IUnknown *, REFIID, void **);
    typedef HRESULT (WINAPI *hl_clone_t)(void *, REFIID, void *, DWORD, void **);
    typedef HRESULT (WINAPI *hl_res_t)(void *, DWORD, void *, ULONG, void *, void *, void *);
    typedef HRESULT (WINAPI *hl_trans_t)(LPCWSTR, DWORD, LPWSTR *);
    hl_bc_t pHlBc = (hl_bc_t)gpa("hlink.dll", "HlinkCreateBrowseContext");
    hl_clone_t pHlClone = (hl_clone_t)gpa("hlink.dll", "HlinkClone");
    hl_res_t pHlRes = (hl_res_t)gpa("hlink.dll", "HlinkResolveMonikerForData");
    hl_trans_t pHlTrans = (hl_trans_t)gpa("hlink.dll", "HlinkTranslateURL");
    if (pHlBc && pHlClone && pHlRes && pHlTrans) {
        void *out = NULL;
        BYTE zbuf[64]; memset(zbuf, 0, sizeof(zbuf));
        CHECK(pHlBc(NULL, &IID_IUnknown, &out) == CO_E_NOTINITIALIZED, "HlinkCreateBrowseContext uninit COM");
        CHECK(pHlClone(zbuf, &IID_IUnknown, NULL, 0, &out) == E_INVALIDARG, "HlinkClone invalid COM obj");
        CHECK(pHlRes(zbuf, 0, zbuf, 0, NULL, NULL, NULL) == E_INVALIDARG, "HlinkResolveMonikerForData invalid COM");
        LPWSTR turl = NULL;
        CHECK(pHlTrans(L"", 1, &turl) == S_FALSE, "HlinkTranslateURL empty DONTAPPLY");
        CHECK(pHlTrans(L"", 0, &turl) == S_OK && turl != NULL, "HlinkTranslateURL empty default");
        if (turl) CoTaskMemFree(turl);
    }

    /* cabinet */
    typedef BOOL (WINAPI *create_comp_t)(DWORD, void *, void **);
    typedef LONG (WINAPI *extract_t)(void *, LPCSTR);
    create_comp_t pComp = (create_comp_t)gpa("cabinet.dll", "CreateCompressor");
    extract_t pExt = (extract_t)gpa("cabinet.dll", "Extract");
    if (pComp && pExt) {
        SetLastError(0);
        CHECK(!pComp(0x10, (void *)(uintptr_t)0x40, (void **)(uintptr_t)0x40) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateCompressor bad algo before unmapped out");
        BYTE sess[1024]; memset(sess, 0, sizeof(sess));
        SetLastError(0);
        CHECK(pExt(sess, "") == (LONG)0x80070003u && GetLastError() == ERROR_PATH_NOT_FOUND, "Extract empty cab path");
    }
}

static void test_ui_shell_sys(void)
{
    /* sfc */
    typedef BOOL (WINAPI *sfc_next_t)(HANDLE, void *);
    typedef BOOL (WINAPI *sfc_file_t)(HANDLE, LPCWSTR);
    typedef BOOL (WINAPI *sfp_ver_t)(LPCSTR, LPSTR, DWORD);
    sfc_next_t pSfcNext = (sfc_next_t)gpa("sfc.dll", "SfcGetNextProtectedFile");
    sfc_file_t pSfcFile = (sfc_file_t)gpa("sfc.dll", "SfcIsFileProtected");
    sfp_ver_t pSfpVer = (sfp_ver_t)gpa("sfc.dll", "SfpVerifyFile");
    if (pSfcNext && pSfcFile && pSfpVer) {
        SetLastError(0);
        CHECK(!pSfcNext(NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "SfcGetNextProtectedFile");
        SetLastError(0);
        CHECK(!pSfcFile(NULL, NULL) && GetLastError() == 160u, "SfcIsFileProtected(NULL,NULL)");
        SetLastError(0);
        CHECK(!pSfcFile(NULL, (LPCWSTR)(uintptr_t)0x40) && GetLastError() == 0xC0000005u, "SfcIsFileProtected(unmapped)");
        SetLastError(0);
        CHECK(!pSfpVer(NULL, NULL, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "SfpVerifyFile");
    }

    /* oleacc (before CoInitialize!) */
    typedef LRESULT (WINAPI *lres_obj_t)(REFIID, WPARAM, IUnknown *);
    typedef HRESULT (WINAPI *obj_lres_t)(LRESULT, REFIID, WPARAM, void **);
    typedef HRESULT (WINAPI *aofe_t)(HWND, DWORD, DWORD, void **, VARIANT *);
    typedef HANDLE (WINAPI *gph_t)(HWND);
    typedef UINT (WINAPI *grt_a_t)(DWORD, LPSTR, UINT);
    lres_obj_t pLres = (lres_obj_t)gpa("oleacc.dll", "LresultFromObject");
    obj_lres_t pObjL = (obj_lres_t)gpa("oleacc.dll", "ObjectFromLresult");
    aofe_t pAofe = (aofe_t)gpa("oleacc.dll", "AccessibleObjectFromEvent");
    gph_t pGph = (gph_t)gpa("oleacc.dll", "GetProcessHandleFromHwnd");
    grt_a_t pGrtA = (grt_a_t)gpa("oleacc.dll", "GetRoleTextA");
    if (pLres && pObjL && pAofe && pGph && pGrtA) {
        BYTE zbuf[64]; memset(zbuf, 0, sizeof(zbuf));
        SetLastError(0x55);
        CHECK(pLres(&IID_IUnknown, 0, (IUnknown *)zbuf) == (LRESULT)CO_E_NOTINITIALIZED && GetLastError() == 0, "LresultFromObject uninit COM no crash");
        CHECK(pObjL(0, &IID_IUnknown, 0, NULL) == E_POINTER, "ObjectFromLresult NULL out");
        CHECK(pAofe((HWND)(uintptr_t)0x40, 0, 0, (void **)(uintptr_t)0x40, (VARIANT *)(uintptr_t)0x40) == E_INVALIDARG, "AccessibleObjectFromEvent unmapped");
        SetLastError(0x1234);
        CHECK(pGph(NULL) == NULL && GetLastError() == 0x1234, "GetProcessHandleFromHwnd(NULL) preserves GLE");
        char rb[8];
        SetLastError(0);
        CHECK(pGrtA(3, rb, 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetRoleTextA short buf=3");
    }

    /* msctf */
    typedef HRESULT (WINAPI *set_is_t)(HWND, DWORD);
    typedef HRESULT (WINAPI *tf_c_t)(void **);
    set_is_t pSetIS = (set_is_t)gpa("msctf.dll", "SetInputScope");
    tf_c_t pTfIpp = (tf_c_t)gpa("msctf.dll", "TF_CreateInputProcessorProfiles");
    if (pSetIS && pTfIpp) {
        SetLastError(0);
        CHECK(pSetIS((HWND)(uintptr_t)0x1234, 0) == E_INVALIDARG && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "SetInputScope invalid hwnd");
        CHECK(pTfIpp(NULL) == E_INVALIDARG, "TF_CreateInputProcessorProfiles(NULL)");
    }

    /* apphelp */
    typedef void *(WINAPI *sdb_create_t)(LPCWSTR, DWORD);
    typedef void *(WINAPI *sdb_open_t)(LPCWSTR, DWORD);
    typedef void (WINAPI *sdb_close_t)(void *);
    typedef BOOL (WINAPI *sdb_getperm_t)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    sdb_create_t pSdbCreate = (sdb_create_t)gpa("apphelp.dll", "SdbCreateDatabase");
    sdb_open_t pSdbOpen = (sdb_open_t)gpa("apphelp.dll", "SdbOpenDatabase");
    sdb_close_t pSdbClose = (sdb_close_t)gpa("apphelp.dll", "SdbCloseDatabase");
    sdb_getperm_t pSdbGetPerm = (sdb_getperm_t)gpa("apphelp.dll", "SdbGetPermLayerKeys");
    if (pSdbCreate && pSdbOpen && pSdbClose && pSdbGetPerm) {
        SetLastError(0x55);
        void *pdb = pSdbCreate(NULL, 0);
        CHECK(pdb != NULL && GetLastError() == 0x55, "SdbCreateDatabase(NULL,0)");
        if (pdb) pSdbClose(pdb);
        SetLastError(0);
        CHECK(pSdbCreate(L"", 0) == NULL && GetLastError() == ERROR_PATH_NOT_FOUND, "SdbCreateDatabase empty");
        SetLastError(0);
        CHECK(pSdbOpen(L"", 0) == NULL && GetLastError() == ERROR_INVALID_NAME, "SdbOpenDatabase empty");
        SetLastError(0x1234);
        CHECK(!pSdbGetPerm(NULL, NULL, NULL, 0) && GetLastError() == 0x1234, "SdbGetPermLayerKeys preserves GLE");
    }

    /* ninput */
    typedef HRESULT (WINAPI *ni_getp_t)(HANDLE, UINT32, UINT32 *);
    typedef HRESULT (WINAPI *ni_getcfg_t)(HANDLE, UINT32, void *);
    ni_getp_t pNiGetP = (ni_getp_t)gpa("ninput.dll", "GetPropertyInteractionContext");
    ni_getcfg_t pNiGetCfg = (ni_getcfg_t)gpa("ninput.dll", "GetInteractionConfigurationInteractionContext");
    if (pNiGetP && pNiGetCfg) {
        UINT32 v = 0;
        CHECK(pNiGetP(NULL, 1, &v) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE), "GetProperty NULL ctx");
        CHECK(pNiGetP((HANDLE)0xfff4, 0, &v) == E_INVALIDARG, "GetProperty invalid prop before handle");
        CHECK(pNiGetCfg((HANDLE)0xfff4, 0, NULL) == S_OK, "GetInteractionConfig count=0");
    }

    /* wer */
    typedef HRESULT (WINAPI *wer_create_t)(LPCWSTR, int, void *, HANDLE *);
    typedef HRESULT (WINAPI *wer_addf_t)(HANDLE, LPCWSTR, int, DWORD);
    wer_create_t pWerCreate = (wer_create_t)gpa("wer.dll", "WerReportCreate");
    wer_addf_t pWerAddF = (wer_addf_t)gpa("wer.dll", "WerReportAddFile");
    if (pWerCreate && pWerAddF) {
        SetLastError(0x55);
        CHECK(pWerCreate(NULL, 0, NULL, NULL) == E_INVALIDARG && GetLastError() == 0, "WerReportCreate clears GLE");
        SetLastError(0x55);
        CHECK(pWerAddF((HANDLE)0xfff4, L"", 0, 0) == E_INVALIDARG && GetLastError() == ERROR_PATH_NOT_FOUND, "WerReportAddFile bad handle GLE");
    }

    /* shcore */
    typedef HRESULT (WINAPI *reg_sc_t)(HANDLE, DWORD_PTR *);
    reg_sc_t pRegSc = (reg_sc_t)gpa("shcore.dll", "RegisterScaleChangeEvent");
    if (pRegSc) {
        SetLastError(0);
        CHECK(pRegSc(NULL, NULL) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) && GetLastError() == ERROR_INVALID_HANDLE, "RegisterScaleChangeEvent(NULL,NULL)");
    }
}

int main(void)
{
    test_nsi();
    test_security_and_net();
    test_media_print_com_cab();
    test_ui_shell_sys();

    if (g_fail) {
        printf("WAVE_876 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_876 OK\n");
    return 0;
}
