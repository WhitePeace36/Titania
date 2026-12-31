/*
 * Regression test for sib-h68-cxa-guard.md:190 Part 1 (9 disjoint files):
 * Verifies cached per-call-site builtin lookups (cold + warm invocations) and
 * split non-shared slots (fOpen/Save in p4_tail_w4, waveIn/waveOut in p4_com_classes)
 * across taskschd, windows_storage, p2_web_ext, p4_tail_w4, p4_com_classes,
 * wintrust_cat, explorer, ntmarta, and util/reg_set.h.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commdlg.h>
#include <cderr.h>
#include <aclapi.h>
#include <exdisp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. taskschd.cpp: TaskScheduler IDispatch (DispGetIDsOfNames/DispInvoke) ---- */
static const GUID CLSID_TaskScheduler_t = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID IID_ITaskService_t    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

static void test_taskschd(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler_t, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService_t, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance(TaskScheduler) hr=%#lx", (unsigned long)hr);
    if (!disp) return;

    for (int round = 0; round < 3; round++) {
        UINT tic = 0;
        hr = IDispatch_GetTypeInfoCount(disp, &tic);
        CHECK(hr == S_OK && tic == 1, "taskschd GetTypeInfoCount r=%d hr=%#lx tic=%u", round, (unsigned long)hr, tic);

        WCHAR name_conn[] = L"Connect";
        LPOLESTR names[1] = { name_conn };
        DISPID id_conn = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, 1, LOCALE_USER_DEFAULT, &id_conn);
        CHECK(hr == S_OK && id_conn != DISPID_UNKNOWN, "taskschd GetIDsOfNames(Connect) r=%d hr=%#lx", round, (unsigned long)hr);

        VARIANT args[4];
        for (int i = 0; i < 4; i++) VariantInit(&args[i]);
        DISPPARAMS dp = { args, NULL, 4, 0 };
        VARIANT res;
        VariantInit(&res);
        hr = IDispatch_Invoke(disp, id_conn, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(SUCCEEDED(hr), "taskschd Invoke(Connect) r=%d hr=%#lx", round, (unsigned long)hr);
        VariantClear(&res);

        WCHAR name_srv[] = L"TargetServer";
        names[0] = name_srv;
        DISPID id_srv = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, 1, LOCALE_USER_DEFAULT, &id_srv);
        CHECK(hr == S_OK && id_srv != DISPID_UNKNOWN, "taskschd GetIDsOfNames(TargetServer) r=%d hr=%#lx", round, (unsigned long)hr);

        DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
        VariantInit(&res);
        hr = IDispatch_Invoke(disp, id_srv, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
        CHECK(SUCCEEDED(hr) && res.vt == VT_BSTR, "taskschd Invoke(TargetServer) r=%d hr=%#lx vt=%u", round, (unsigned long)hr, res.vt);
        VariantClear(&res);
    }

    IDispatch_Release(disp);
}

/* ---- 2. windows_storage.cpp: DllGetClassObject + InMemoryRandomAccessStream ---- */
static const GUID CLSID_Bogus_t = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *wds_t)(HSTRING_t);
typedef HRESULT (WINAPI *ws_gco_t)(const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *ws_gaf_t)(HSTRING_t, void **);

typedef struct IActFac_t IActFac_t;
typedef struct IActFacVtbl_t {
    HRESULT (WINAPI *QueryInterface)(IActFac_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActFac_t *);
    ULONG   (WINAPI *Release)(IActFac_t *);
    HRESULT (WINAPI *GetIids)(IActFac_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IActFac_t *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(IActFac_t *, int *);
    HRESULT (WINAPI *ActivateInstance)(IActFac_t *, IUnknown **);
} IActFacVtbl_t;
struct IActFac_t { const IActFacVtbl_t *lpVtbl; };

static void test_windows_storage(void)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hws != NULL && hcb != NULL, "LoadLibrary windows.storage/combase");
    if (!hws || !hcb) return;

    ws_gco_t pGco = (ws_gco_t)GetProcAddress(hws, "DllGetClassObject");
    ws_gaf_t pGaf = (ws_gaf_t)GetProcAddress(hws, "DllGetActivationFactory");
    wcs_t pWcs = (wcs_t)GetProcAddress(hcb, "WindowsCreateString");
    wds_t pWds = (wds_t)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pGco && pGaf && pWcs && pWds, "windows.storage/combase exports");
    if (!pGco || !pGaf || !pWcs || !pWds) return;

    for (int round = 0; round < 3; round++) {
        void *obj = NULL;
        HRESULT hr = pGco(&CLSID_Bogus_t, &IID_IClassFactory, &obj);
        CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && obj == NULL, "ws DllGetClassObject r=%d hr=%#lx", round, (unsigned long)hr);

        const WCHAR cls[] = L"Windows.Storage.Streams.InMemoryRandomAccessStream";
        HSTRING_t hs = NULL;
        hr = pWcs(cls, (UINT32)(sizeof(cls) / sizeof(cls[0]) - 1), &hs);
        CHECK(SUCCEEDED(hr) && hs != NULL, "WindowsCreateString r=%d hr=%#lx", round, (unsigned long)hr);
        if (hs) {
            IActFac_t *af = NULL;
            hr = pGaf(hs, (void **)&af);
            CHECK(SUCCEEDED(hr) && af != NULL, "ws DllGetActivationFactory r=%d hr=%#lx", round, (unsigned long)hr);
            if (af) {
                IUnknown *inst = NULL;
                hr = af->lpVtbl->ActivateInstance(af, &inst);
                CHECK(SUCCEEDED(hr) && inst != NULL, "ws ActivateInstance r=%d hr=%#lx", round, (unsigned long)hr);
                if (inst) IUnknown_Release(inst);
                af->lpVtbl->Release(af);
            }
            pWds(hs);
        }
    }
}

/* ---- 3. p2_web_ext.cpp: iertutil CreateUri / CreateIUriBuilder ---- */
typedef HRESULT (WINAPI *create_uri_t)(const WCHAR *, DWORD, DWORD_PTR, IUnknown **);
typedef HRESULT (WINAPI *create_ub_t)(IUnknown *, DWORD, DWORD_PTR, IUnknown **);

static void test_p2_web_ext(void)
{
    HMODULE h = LoadLibraryA("iertutil.dll");
    CHECK(h != NULL, "LoadLibrary iertutil.dll");
    if (!h) return;

    create_uri_t pCu = (create_uri_t)GetProcAddress(h, "CreateUri");
    create_ub_t pCub = (create_ub_t)GetProcAddress(h, "CreateIUriBuilder");
    CHECK(pCu != NULL && pCub != NULL, "iertutil CreateUri/CreateIUriBuilder exports");
    if (!pCu || !pCub) return;

    for (int round = 0; round < 3; round++) {
        IUnknown *uri = NULL;
        HRESULT hr = pCu(L"https://example.com/path?k=v", 0, 0, &uri);
        CHECK(SUCCEEDED(hr) && uri != NULL, "iertutil CreateUri r=%d hr=%#lx", round, (unsigned long)hr);
        if (uri) {
            IUnknown *ub = NULL;
            hr = pCub(uri, 0, 0, &ub);
            CHECK(SUCCEEDED(hr) && ub != NULL, "iertutil CreateIUriBuilder r=%d hr=%#lx", round, (unsigned long)hr);
            if (ub) IUnknown_Release(ub);
            IUnknown_Release(uri);
        }
    }
}

/* ---- 4. p4_tail_w4.cpp: inetcomm HrAthGetFileName(A/W) fOpen=TRUE vs FALSE split slots ---- */
typedef HRESULT (WINAPI *hr_ath_fn_t)(void *, BOOL);
typedef DWORD   (WINAPI *cd_err_t)(void);

static void test_p4_tail_w4(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    HMODULE hcd = LoadLibraryA("comdlg32.dll");
    CHECK(h != NULL && hcd != NULL, "LoadLibrary inetcomm/comdlg32");
    if (!h || !hcd) return;

    hr_ath_fn_t pGetA = (hr_ath_fn_t)GetProcAddress(h, "HrAthGetFileName");
    hr_ath_fn_t pGetW = (hr_ath_fn_t)GetProcAddress(h, "HrAthGetFileNameW");
    cd_err_t pCdErr = (cd_err_t)GetProcAddress(hcd, "CommDlgExtendedError");
    CHECK(pGetA != NULL && pGetW != NULL && pCdErr != NULL, "inetcomm/comdlg32 exports");
    if (!pGetA || !pGetW || !pCdErr) return;

    for (int round = 0; round < 3; round++) {
        OPENFILENAMEA ofnA;
        memset(&ofnA, 0, sizeof(ofnA));
        ofnA.lStructSize = sizeof(ofnA);
        ofnA.Flags = OFN_ENABLEHOOK; /* NULL lpfnHook -> CDERR_NOHOOK */
        HRESULT hr = pGetA(&ofnA, TRUE);
        DWORD err = pCdErr();
        CHECK(hr == S_FALSE && err == CDERR_NOHOOK, "HrAthGetFileName(open) r=%d hr=%#lx err=%#lx", round, (unsigned long)hr, (unsigned long)err);

        memset(&ofnA, 0, sizeof(ofnA));
        ofnA.lStructSize = sizeof(ofnA); /* NULL lpstrFile -> CDERR_INITIALIZATION */
        hr = pGetA(&ofnA, FALSE);
        err = pCdErr();
        CHECK(hr == S_FALSE && err == CDERR_INITIALIZATION, "HrAthGetFileName(save) r=%d hr=%#lx err=%#lx", round, (unsigned long)hr, (unsigned long)err);

        OPENFILENAMEW ofnW;
        memset(&ofnW, 0, sizeof(ofnW));
        ofnW.lStructSize = sizeof(ofnW);
        ofnW.Flags = OFN_ENABLEHOOK;
        hr = pGetW(&ofnW, TRUE);
        err = pCdErr();
        CHECK(hr == S_FALSE && err == CDERR_NOHOOK, "HrAthGetFileNameW(open) r=%d hr=%#lx err=%#lx", round, (unsigned long)hr, (unsigned long)err);

        memset(&ofnW, 0, sizeof(ofnW));
        ofnW.lStructSize = sizeof(ofnW);
        hr = pGetW(&ofnW, FALSE);
        err = pCdErr();
        CHECK(hr == S_FALSE && err == CDERR_INITIALIZATION, "HrAthGetFileNameW(save) r=%d hr=%#lx err=%#lx", round, (unsigned long)hr, (unsigned long)err);
    }
}

/* ---- 5. p4_com_classes.cpp: SpMMAudioIn vs SpMMAudioOut SetDeviceId split slots ---- */
static const GUID CLSID_SpMMAudioIn_t  = { 0xCF3D2E50, 0x53F2, 0x11D2, { 0x96, 0x0C, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28 } };
static const GUID CLSID_SpMMAudioOut_t = { 0xA8C680EB, 0x3D32, 0x11D2, { 0x9E, 0xE7, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const GUID IID_ISpMMSysAudio_t  = { 0x15806F6E, 0x1D70, 0x4B48, { 0x98, 0xE6, 0x3B, 0x1A, 0x00, 0x75, 0x09, 0xAB } };

typedef struct ISpMM_t ISpMM_t;
typedef HRESULT (WINAPI *sp_get_dev_t)(ISpMM_t *, UINT *);
typedef HRESULT (WINAPI *sp_set_dev_t)(ISpMM_t *, UINT);
struct ISpMM_t { void **lpVtbl; };

static void test_p4_com_classes(void)
{
    ISpMM_t *in_aud = NULL, *out_aud = NULL;
    HRESULT hr1 = CoCreateInstance(&CLSID_SpMMAudioIn_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpMMSysAudio_t, (void **)&in_aud);
    HRESULT hr2 = CoCreateInstance(&CLSID_SpMMAudioOut_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpMMSysAudio_t, (void **)&out_aud);
    CHECK(SUCCEEDED(hr1) && in_aud != NULL, "CoCreateInstance(SpMMAudioIn) hr=%#lx", (unsigned long)hr1);
    CHECK(SUCCEEDED(hr2) && out_aud != NULL, "CoCreateInstance(SpMMAudioOut) hr=%#lx", (unsigned long)hr2);
    if (!in_aud || !out_aud) {
        if (in_aud) IUnknown_Release((IUnknown *)in_aud);
        if (out_aud) IUnknown_Release((IUnknown *)out_aud);
        return;
    }

    sp_get_dev_t in_get  = (sp_get_dev_t)in_aud->lpVtbl[26];
    sp_set_dev_t in_set  = (sp_set_dev_t)in_aud->lpVtbl[27];
    sp_get_dev_t out_get = (sp_get_dev_t)out_aud->lpVtbl[26];
    sp_set_dev_t out_set = (sp_set_dev_t)out_aud->lpVtbl[27];

    for (int round = 0; round < 3; round++) {
        HRESULT hr = in_set(in_aud, 0xFFFEu);
        CHECK(hr == E_INVALIDARG, "SpMMAudioIn SetDeviceId(0xFFFE) r=%d hr=%#lx", round, (unsigned long)hr);
        hr = out_set(out_aud, 0xFFFEu);
        CHECK(hr == E_INVALIDARG, "SpMMAudioOut SetDeviceId(0xFFFE) r=%d hr=%#lx", round, (unsigned long)hr);

        hr = in_set(in_aud, (UINT)-1);
        CHECK(hr == S_OK, "SpMMAudioIn SetDeviceId(-1) r=%d hr=%#lx", round, (unsigned long)hr);
        hr = out_set(out_aud, (UINT)-1);
        CHECK(hr == S_OK, "SpMMAudioOut SetDeviceId(-1) r=%d hr=%#lx", round, (unsigned long)hr);

        UINT id1 = 123, id2 = 456;
        CHECK(in_get(in_aud, &id1) == S_OK && id1 == (UINT)-1, "SpMMAudioIn GetDeviceId r=%d id=%u", round, id1);
        CHECK(out_get(out_aud, &id2) == S_OK && id2 == (UINT)-1, "SpMMAudioOut GetDeviceId r=%d id=%u", round, id2);
    }

    IUnknown_Release((IUnknown *)in_aud);
    IUnknown_Release((IUnknown *)out_aud);
}

/* ---- 6. wintrust_cat.cpp + util/reg_set.h: WintrustAddActionID/RemoveActionID + CryptCATAdmin ---- */
typedef struct {
    DWORD  cbStruct;
    WCHAR *pwszDLLName;
    WCHAR *pwszFunctionName;
} WT_REG_ENTRY_t;

typedef struct {
    DWORD          cbStruct;
    WT_REG_ENTRY_t sInitProvider;
    WT_REG_ENTRY_t sObjectProvider;
    WT_REG_ENTRY_t sSignatureProvider;
    WT_REG_ENTRY_t sCertificateProvider;
    WT_REG_ENTRY_t sCertificatePolicyProvider;
    WT_REG_ENTRY_t sFinalPolicyProvider;
    WT_REG_ENTRY_t sTestPolicyProvider;
    WT_REG_ENTRY_t sCleanupProvider;
} WT_REG_ACTIONID_t;

typedef BOOL (WINAPI *wt_add_t)(GUID *, DWORD, WT_REG_ACTIONID_t *);
typedef BOOL (WINAPI *wt_rem_t)(GUID *);
typedef BOOL (WINAPI *cat_acq_t)(HANDLE *, const GUID *, DWORD);
typedef BOOL (WINAPI *cat_rel_t)(HANDLE, DWORD);

static void test_wintrust_and_regset(void)
{
    HMODULE h = LoadLibraryA("wintrust.dll");
    CHECK(h != NULL, "LoadLibrary wintrust.dll");
    if (!h) return;

    wt_add_t pAdd = (wt_add_t)GetProcAddress(h, "WintrustAddActionID");
    wt_rem_t pRem = (wt_rem_t)GetProcAddress(h, "WintrustRemoveActionID");
    cat_acq_t pAcq = (cat_acq_t)GetProcAddress(h, "CryptCATAdminAcquireContext");
    cat_rel_t pRel = (cat_rel_t)GetProcAddress(h, "CryptCATAdminReleaseContext");
    CHECK(pAdd && pRem && pAcq && pRel, "wintrust exports");
    if (!pAdd || !pRem || !pAcq || !pRel) return;

    GUID test_guid = { 0xA1B2C3D4, 0x1440, 0x4E11, { 0x8A, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 } };
    WCHAR dll_name[] = L"softpub.dll";
    WCHAR fn_name[]  = L"SoftpubInitialize";

    for (int round = 0; round < 3; round++) {
        WT_REG_ACTIONID_t info;
        memset(&info, 0, sizeof(info));
        info.cbStruct = sizeof(info);
        info.sInitProvider.cbStruct = sizeof(WT_REG_ENTRY_t);
        info.sInitProvider.pwszDLLName = dll_name;
        info.sInitProvider.pwszFunctionName = fn_name;

        BOOL ok = pAdd(&test_guid, 0, &info);
        CHECK(ok, "WintrustAddActionID r=%d gle=%lu", round, (unsigned long)GetLastError());

        ok = pRem(&test_guid);
        CHECK(ok, "WintrustRemoveActionID r=%d gle=%lu", round, (unsigned long)GetLastError());

        HANDLE hCat = NULL;
        ok = pAcq(&hCat, NULL, 0);
        CHECK(ok && hCat != NULL, "CryptCATAdminAcquireContext r=%d gle=%lu", round, (unsigned long)GetLastError());
        if (hCat) {
            CHECK(pRel(hCat, 0), "CryptCATAdminReleaseContext r=%d", round);
        }
    }
}

/* ---- 7. explorer.cpp: CLSID_ShellWindows (out-of-proc) ---- */
static void test_explorer(void)
{
    IShellWindows *sw = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (void **)&sw);
    CHECK(SUCCEEDED(hr) && sw != NULL, "CoCreateInstance(ShellWindows) hr=%#lx", (unsigned long)hr);
    if (!sw) return;

    for (int round = 0; round < 2; round++) {
        VARIANT loc, root;
        VariantInit(&loc);
        VariantInit(&root);
        long hwnd = 0;
        IDispatch *disp = NULL;
        hr = IShellWindows_FindWindowSW(sw, &loc, &root, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &disp);
        CHECK(hr == S_OK && disp != NULL && hwnd != 0, "ShellWindows FindWindowSW r=%d hr=%#lx hwnd=%ld", round, (unsigned long)hr, hwnd);
        if (disp) IDispatch_Release(disp);
    }

    IShellWindows_Release(sw);
}

/* ---- 8. ntmarta.cpp: GetNamedSecurityInfoW + GetExplicitEntriesFromAclW + SetEntriesInAclW ---- */
typedef DWORD (WINAPI *gnsi_w_t)(const WCHAR *, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
typedef DWORD (WINAPI *geea_w_t)(PACL, PULONG, PEXPLICIT_ACCESS_W *);
typedef DWORD (WINAPI *seia_w_t)(ULONG, PEXPLICIT_ACCESS_W, PACL, PACL *);

static void test_ntmarta(void)
{
    HMODULE h = LoadLibraryA("ntmarta.dll");
    CHECK(h != NULL, "LoadLibrary ntmarta.dll");
    if (!h) return;

    gnsi_w_t pGnsi = (gnsi_w_t)GetProcAddress(h, "GetNamedSecurityInfoW");
    geea_w_t pGee  = (geea_w_t)GetProcAddress(h, "GetExplicitEntriesFromAclW");
    seia_w_t pSeia = (seia_w_t)GetProcAddress(h, "SetEntriesInAclW");
    CHECK(pGnsi && pGee && pSeia, "ntmarta exports");
    if (!pGnsi || !pGee || !pSeia) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;
    CHECK(GetTempFileNameW(tmp_dir, L"ntm", 0, tmp_file) != 0, "GetTempFileNameW");

    for (int round = 0; round < 3; round++) {
        PSID owner = NULL;
        PACL dacl = NULL;
        PSECURITY_DESCRIPTOR sd = NULL;
        DWORD err = pGnsi(tmp_file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &dacl, NULL, &sd);
        CHECK(err == ERROR_SUCCESS && sd != NULL, "ntmarta GetNamedSecurityInfoW r=%d err=%lu", round, (unsigned long)err);
        if (sd) {
            ULONG cnt = 0;
            PEXPLICIT_ACCESS_W entries = NULL;
            err = pGee(dacl, &cnt, &entries);
            CHECK(err == ERROR_SUCCESS, "ntmarta GetExplicitEntriesFromAclW r=%d err=%lu", round, (unsigned long)err);
            if (entries) LocalFree(entries);

            PACL new_acl = NULL;
            err = pSeia(0, NULL, dacl, &new_acl);
            CHECK(err == ERROR_SUCCESS && new_acl != NULL, "ntmarta SetEntriesInAclW r=%d err=%lu", round, (unsigned long)err);
            if (new_acl) LocalFree(new_acl);
            LocalFree(sd);
        }
    }

    DeleteFileW(tmp_file);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_taskschd();
    test_windows_storage();
    test_p2_web_ext();
    test_p4_tail_w4();
    test_p4_com_classes();
    test_wintrust_and_regset();
    test_explorer();
    test_ntmarta();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_EXT1_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_EXT1_1440 OK\n");
    return 0;
}
