/*
 * Regression test for Wave 1433: P2 WinRT DLL native exports closure across:
 *   - windows.ui.xaml.dll (12 exports)
 *   - windows.devices.radios.dll (6 exports)
 *   - windows.perception.stub.dll (2 exports)
 *   - windows.storage.applicationdata.dll (1 export)
 *   - appxdeploymentclient.dll (77 exports)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef void *HSTRING;

/* Minimal dummy COM object with refcount tracking */
typedef struct DummyUnk {
    const struct DummyUnkVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

typedef struct DummyUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(DummyUnk *self, REFIID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(DummyUnk *self);
    ULONG   (WINAPI *Release)(DummyUnk *self);
} DummyUnkVtbl;

static HRESULT WINAPI dummy_qi(DummyUnk *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI dummy_addref(DummyUnk *self)
{
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI dummy_release(DummyUnk *self)
{
    return (ULONG)InterlockedDecrement(&self->refs);
}

static const DummyUnkVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* IXamlUIPresenter vtable matching windows.ui.xaml */
static const GUID IID_IXamlUIPresenter_T = { 0xa714944a, 0x1619, 0x4fc6, { 0xb3,0x1b,0x89,0x51,0x2e,0xf0,0x22,0xa2 } };

typedef struct IXamlUIPresenterT IXamlUIPresenterT;
typedef struct IXamlUIPresenterTVtbl {
    HRESULT (WINAPI *QueryInterface)(IXamlUIPresenterT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXamlUIPresenterT *);
    ULONG   (WINAPI *Release)(IXamlUIPresenterT *);
    HRESULT (WINAPI *GetIids)(IXamlUIPresenterT *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IXamlUIPresenterT *, HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(IXamlUIPresenterT *, int *);
    HRESULT (WINAPI *get_RootElement)(IXamlUIPresenterT *, IUnknown **);
    HRESULT (WINAPI *put_RootElement)(IXamlUIPresenterT *, IUnknown *);
    HRESULT (WINAPI *get_ThemeKey)(IXamlUIPresenterT *, HSTRING *);
    HRESULT (WINAPI *put_ThemeKey)(IXamlUIPresenterT *, HSTRING);
    HRESULT (WINAPI *get_ThemeResourcesXaml)(IXamlUIPresenterT *, HSTRING *);
    HRESULT (WINAPI *put_ThemeResourcesXaml)(IXamlUIPresenterT *, HSTRING);
    HRESULT (WINAPI *SetSize)(IXamlUIPresenterT *, int32_t, int32_t);
    HRESULT (WINAPI *Render)(IXamlUIPresenterT *);
    HRESULT (WINAPI *Present)(IXamlUIPresenterT *);
} IXamlUIPresenterTVtbl;

struct IXamlUIPresenterT {
    const IXamlUIPresenterTVtbl *lpVtbl;
};

typedef struct XamlGlobalModuleParamsT {
    uint32_t cbSize;
    uint32_t flags;
    uint32_t errorContextTlsIndex;
    uint32_t deferredInvokeDisabled;
} XamlGlobalModuleParamsT;

typedef struct AppxRangeT {
    uint64_t offset;
    uint64_t length;
} AppxRangeT;

static void test_xaml(void)
{
    HMODULE mod = LoadLibraryW(L"windows.ui.xaml.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.ui.xaml.dll) failed: %lu", GetLastError());
    if (!mod) return;

    typedef HRESULT (WINAPI *CreateString_t)(const WCHAR *, uint32_t, HSTRING *);
    typedef HRESULT (WINAPI *DeleteString_t)(HSTRING);
    typedef uint32_t (WINAPI *GetStringLen_t)(HSTRING);
    typedef const WCHAR *(WINAPI *GetStringRawBuffer_t)(HSTRING, uint32_t *);
    typedef HRESULT (WINAPI *InitDiagEx_t)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, GUID, const WCHAR *);
    typedef HRESULT (WINAPI *CreatePresenter_t)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *DisableDeferredInvoke_t)(void);
    typedef HRESULT (WINAPI *GetDepObjAddr_t)(IUnknown *, uint64_t *);
    typedef uint32_t (WINAPI *GetErrorCtxIdx_t)(void);
    typedef HRESULT (WINAPI *GetGlobalParams_t)(void **);
    typedef HRESULT (WINAPI *OverrideObj_t)(IUnknown *);

    CreateString_t pCreateString = (CreateString_t)GetProcAddress(mod, "CreateString");
    DeleteString_t pDeleteString = (DeleteString_t)GetProcAddress(mod, "DeleteString");
    GetStringLen_t pGetStringLen = (GetStringLen_t)GetProcAddress(mod, "GetStringLen");
    GetStringRawBuffer_t pGetRaw = (GetStringRawBuffer_t)GetProcAddress(mod, "GetStringRawBuffer");
    InitDiagEx_t pInitDiag = (InitDiagEx_t)GetProcAddress(mod, "InitializeXamlDiagnosticsEx");
    CreatePresenter_t pCreatePres = (CreatePresenter_t)GetProcAddress(mod, "CreateXamlUIPresenter");
    DisableDeferredInvoke_t pDisDef = (DisableDeferredInvoke_t)GetProcAddress(mod, "DisableDeferredInvoke");
    GetDepObjAddr_t pGetDepAddr = (GetDepObjAddr_t)GetProcAddress(mod, "GetDependencyObjectAddress");
    GetErrorCtxIdx_t pGetErrIdx = (GetErrorCtxIdx_t)GetProcAddress(mod, "GetErrorContextIndex");
    GetGlobalParams_t pGetParams = (GetGlobalParams_t)GetProcAddress(mod, "GetGlobalModuleParams");
    OverrideObj_t pOverMeta = (OverrideObj_t)GetProcAddress(mod, "OverrideXamlMetadataProvider");
    OverrideObj_t pOverBag = (OverrideObj_t)GetProcAddress(mod, "OverrideXamlResourcePropertyBag");

    CHECK(pCreateString && pDeleteString && pGetStringLen && pGetRaw && pInitDiag && pCreatePres &&
          pDisDef && pGetDepAddr && pGetErrIdx && pGetParams && pOverMeta && pOverBag,
          "all 12 windows.ui.xaml exports must resolve");
    if (!pCreateString || !pDeleteString || !pGetStringLen || !pGetRaw || !pInitDiag || !pCreatePres ||
        !pDisDef || !pGetDepAddr || !pGetErrIdx || !pGetParams || !pOverMeta || !pOverBag) {
        FreeLibrary(mod);
        return;
    }

    /* HSTRING wrappers */
    HSTRING hs = (HSTRING)(uintptr_t)0xdead;
    CHECK(pCreateString(L"x", 1, NULL) == E_INVALIDARG, "CreateString NULL out");
    CHECK(pCreateString(NULL, 1, &hs) == E_POINTER && hs == NULL, "CreateString NULL src with len");
    CHECK(pCreateString(L"", 0, &hs) == S_OK && hs == NULL, "CreateString empty");
    uint32_t raw_len = 99;
    const WCHAR *raw = pGetRaw(NULL, &raw_len);
    CHECK(raw != NULL && raw[0] == 0 && raw_len == 0, "GetStringRawBuffer(NULL)");
    CHECK(pGetStringLen(NULL) == 0, "GetStringLen(NULL)");

    CHECK(pCreateString(L"HelloXaml", 9, &hs) == S_OK && hs != NULL, "CreateString HelloXaml");
    CHECK(pGetStringLen(hs) == 9, "GetStringLen == 9");
    raw = pGetRaw(hs, &raw_len);
    CHECK(raw != NULL && raw_len == 9 && wcscmp(raw, L"HelloXaml") == 0, "GetStringRawBuffer HelloXaml");
    CHECK(pDeleteString(hs) == S_OK, "DeleteString");

    /* InitializeXamlDiagnosticsEx */
    GUID zero_guid = {0};
    GUID tap_guid = { 0x11112222, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc } };
    CHECK(pInitDiag(NULL, GetCurrentProcessId(), NULL, L"tap.dll", tap_guid, NULL) == E_INVALIDARG, "InitDiag NULL ep");
    CHECK(pInitDiag(L"ep", 0, NULL, L"tap.dll", tap_guid, NULL) == E_INVALIDARG, "InitDiag pid 0");
    CHECK(pInitDiag(L"ep", GetCurrentProcessId(), NULL, NULL, tap_guid, NULL) == E_INVALIDARG, "InitDiag NULL tap");
    CHECK(pInitDiag(L"ep", GetCurrentProcessId(), NULL, L"tap.dll", zero_guid, NULL) == E_INVALIDARG, "InitDiag zero clsid");
    CHECK(pInitDiag(L"VisualDiag", GetCurrentProcessId(), NULL, L"tap.dll", tap_guid, L"init") == (HRESULT)0x80070490,
          "InitDiag valid args -> ERROR_NOT_FOUND");

    /* CreateXamlUIPresenter */
    DummyUnk site = { &g_dummy_vtbl, 1 };
    IUnknown *pres_unk = (IUnknown *)(uintptr_t)0xdead;
    CHECK(pCreatePres((IUnknown *)&site, NULL) == E_POINTER, "CreatePresenter NULL out");
    CHECK(pCreatePres(NULL, &pres_unk) == E_INVALIDARG && pres_unk == NULL, "CreatePresenter NULL site");
    CHECK(pCreatePres((IUnknown *)&site, &pres_unk) == S_OK && pres_unk != NULL, "CreatePresenter ok");
    CHECK(site.refs == 2, "presenter holds site ref (%ld)", site.refs);
    if (pres_unk) {
        IXamlUIPresenterT *pres = NULL;
        CHECK(pres_unk->lpVtbl->QueryInterface(pres_unk, &IID_IXamlUIPresenter_T, (void **)&pres) == S_OK && pres != NULL,
              "QI IXamlUIPresenter");
        if (pres) {
            HSTRING tk_in = NULL, tk_out = NULL;
            CHECK(pCreateString(L"Dark", 4, &tk_in) == S_OK, "CreateString Dark");
            CHECK(pres->lpVtbl->put_ThemeKey(pres, tk_in) == S_OK, "put_ThemeKey");
            CHECK(pres->lpVtbl->get_ThemeKey(pres, &tk_out) == S_OK && tk_out != NULL, "get_ThemeKey");
            CHECK(wcscmp(pGetRaw(tk_out, NULL), L"Dark") == 0, "ThemeKey matches");
            pDeleteString(tk_in);
            pDeleteString(tk_out);
            CHECK(pres->lpVtbl->SetSize(pres, 800, 600) == S_OK, "SetSize ok");
            CHECK(pres->lpVtbl->SetSize(pres, -1, 100) == E_INVALIDARG, "SetSize negative");
            CHECK(pres->lpVtbl->Render(pres) == S_OK, "Render");
            CHECK(pres->lpVtbl->Present(pres) == S_OK, "Present");
            pres->lpVtbl->Release(pres);
        }
        pres_unk->lpVtbl->Release(pres_unk);
    }
    CHECK(site.refs == 1, "site ref restored after presenter release (%ld)", site.refs);

    /* GetDependencyObjectAddress */
    uint64_t addr = 0;
    CHECK(pGetDepAddr((IUnknown *)&site, NULL) == E_POINTER, "GetDepAddr NULL out");
    CHECK(pGetDepAddr(NULL, &addr) == E_INVALIDARG && addr == 0, "GetDepAddr NULL obj");
    CHECK(pGetDepAddr((IUnknown *)&site, &addr) == S_OK && addr == (uint64_t)(uintptr_t)&site, "GetDepAddr ok");

    /* GetErrorContextIndex + DisableDeferredInvoke + GetGlobalModuleParams */
    uint32_t tls_idx = pGetErrIdx();
    CHECK(tls_idx != TLS_OUT_OF_INDEXES && pGetErrIdx() == tls_idx, "GetErrorContextIndex stable TLS slot");
    void *params_ptr = NULL;
    CHECK(pGetParams(NULL) == E_POINTER, "GetGlobalModuleParams NULL");
    CHECK(pGetParams(&params_ptr) == S_OK && params_ptr != NULL, "GetGlobalModuleParams ok");
    XamlGlobalModuleParamsT *cached_params = (XamlGlobalModuleParamsT *)params_ptr;
    if (cached_params) {
        CHECK(cached_params->cbSize == sizeof(XamlGlobalModuleParamsT), "params cbSize");
        CHECK(cached_params->errorContextTlsIndex == tls_idx, "params tls index");
        CHECK(cached_params->deferredInvokeDisabled == 0, "deferredInvoke initially 0");
    }
    CHECK(pDisDef() == S_OK, "DisableDeferredInvoke");
    if (cached_params) {
        CHECK(cached_params->deferredInvokeDisabled == 1,
              "DisableDeferredInvoke updates cached GetGlobalModuleParams pointer in place");
    }

    /* OverrideXamlMetadataProvider / OverrideXamlResourcePropertyBag */
    DummyUnk meta = { &g_dummy_vtbl, 1 };
    DummyUnk bag = { &g_dummy_vtbl, 1 };
    CHECK(pOverMeta((IUnknown *)&meta) == S_OK && meta.refs == 2, "OverrideXamlMetadataProvider set");
    CHECK(pOverMeta(NULL) == S_OK && meta.refs == 1, "OverrideXamlMetadataProvider clear");
    CHECK(pOverBag((IUnknown *)&bag) == S_OK && bag.refs == 2, "OverrideXamlResourcePropertyBag set");
    CHECK(pOverBag(NULL) == S_OK && bag.refs == 1, "OverrideXamlResourcePropertyBag clear");

    FreeLibrary(mod);
}

static void test_radios(void)
{
    HMODULE mod = LoadLibraryW(L"windows.devices.radios.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.devices.radios.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *RadioDeviceCreate_t)(const WCHAR *, void *, void *, HANDLE *);
    typedef HRESULT (WINAPI *RadioHandleFn_t)(HANDLE);
    typedef HRESULT (WINAPI *StartRadioMonitor_t)(void *, void *, HANDLE *);

    RadioDeviceCreate_t pCreate = (RadioDeviceCreate_t)GetProcAddress(mod, "RadioDeviceCreate");
    RadioHandleFn_t pStart = (RadioHandleFn_t)GetProcAddress(mod, "RadioDeviceStart");
    RadioHandleFn_t pStop = (RadioHandleFn_t)GetProcAddress(mod, "RadioDeviceStop");
    RadioHandleFn_t pDelete = (RadioHandleFn_t)GetProcAddress(mod, "RadioDeviceDelete");
    StartRadioMonitor_t pStartMon = (StartRadioMonitor_t)GetProcAddress(mod, "StartRadioMonitor");
    RadioHandleFn_t pStopMon = (RadioHandleFn_t)GetProcAddress(mod, "StopRadioMonitor");

    CHECK(pCreate && pStart && pStop && pDelete && pStartMon && pStopMon, "all 6 radio exports resolve");
    if (!pCreate || !pStart || !pStop || !pDelete || !pStartMon || !pStopMon) {
        FreeLibrary(mod);
        return;
    }

    HANDLE hDev = NULL, hMon = NULL;
    CHECK(pCreate(L"BT-0", NULL, NULL, NULL) == E_POINTER, "RadioDeviceCreate NULL out");
    CHECK(pCreate(L"BT-0", NULL, NULL, &hDev) == S_OK && hDev != NULL, "RadioDeviceCreate ok");
    CHECK(pStart(hDev) == S_OK, "RadioDeviceStart");
    CHECK(pStop(hDev) == S_OK, "RadioDeviceStop");
    CHECK(pDelete(hDev) == S_OK, "RadioDeviceDelete");
    CHECK(pStart(hDev) == (HRESULT)0x80070006, "RadioDeviceStart after delete -> E_HANDLE");
    CHECK(pStop(hDev) == (HRESULT)0x80070006, "RadioDeviceStop after delete -> E_HANDLE");
    CHECK(pDelete(hDev) == (HRESULT)0x80070006, "RadioDeviceDelete double -> E_HANDLE");
    CHECK(pStart(NULL) == (HRESULT)0x80070006, "RadioDeviceStart NULL -> E_HANDLE");

    CHECK(pStartMon(NULL, NULL, NULL) == E_POINTER, "StartRadioMonitor NULL out");
    CHECK(pStartMon(NULL, NULL, &hMon) == S_OK && hMon != NULL, "StartRadioMonitor ok");
    CHECK(pStopMon(hMon) == S_OK, "StopRadioMonitor ok");
    CHECK(pStopMon(hMon) == (HRESULT)0x80070006, "StopRadioMonitor double -> E_HANDLE");

    FreeLibrary(mod);
}

static void test_perception_stub(void)
{
    HMODULE mod = LoadLibraryW(L"windows.perception.stub.dll");
    HMODULE xaml = LoadLibraryW(L"windows.ui.xaml.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.perception.stub.dll) failed");
    if (!mod) { if (xaml) FreeLibrary(xaml); return; }

    typedef HRESULT (WINAPI *DllGetAF_t)(HSTRING, IUnknown **);
    typedef void (WINAPI *GetProxyDllInfo_t)(const void ***, const GUID **);
    typedef HRESULT (WINAPI *CreateString_t)(const WCHAR *, uint32_t, HSTRING *);
    typedef HRESULT (WINAPI *DeleteString_t)(HSTRING);

    DllGetAF_t pGetAF = (DllGetAF_t)GetProcAddress(mod, "DllGetActivationFactoryPerceptionStub");
    GetProxyDllInfo_t pProxy = (GetProxyDllInfo_t)GetProcAddress(mod, "GetProxyDllInfo");
    CreateString_t pCreateStr = xaml ? (CreateString_t)GetProcAddress(xaml, "CreateString") : NULL;
    DeleteString_t pDeleteStr = xaml ? (DeleteString_t)GetProcAddress(xaml, "DeleteString") : NULL;

    CHECK(pGetAF && pProxy, "both windows.perception.stub exports resolve");
    if (pGetAF && pCreateStr && pDeleteStr) {
        HSTRING cls = NULL;
        IUnknown *fac = NULL;
        const WCHAR *name = L"Windows.Graphics.Holographic.HolographicSpace";
        CHECK(pCreateStr(name, (uint32_t)wcslen(name), &cls) == S_OK, "CreateString HolographicSpace");
        CHECK(pGetAF(cls, NULL) == E_POINTER, "PerceptionStub AF NULL out");
        CHECK(pGetAF(cls, &fac) == S_OK && fac != NULL, "PerceptionStub AF HolographicSpace");
        if (fac) fac->lpVtbl->Release(fac);
        pDeleteStr(cls);
    }
    if (pProxy) {
        const void **pfi = NULL;
        const GUID *clsid = NULL;
        pProxy(NULL, NULL);
        pProxy(&pfi, &clsid);
        CHECK(pfi != NULL && clsid != NULL, "GetProxyDllInfo returns non-NULL pointers");
    }

    if (xaml) FreeLibrary(xaml);
    FreeLibrary(mod);
}

static void test_applicationdata(void)
{
    HMODULE mod = LoadLibraryW(L"windows.storage.applicationdata.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.storage.applicationdata.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *CleanupTemp_t)(void);
    CleanupTemp_t pCleanup = (CleanupTemp_t)GetProcAddress(mod, "CleanupTemporaryState");
    CHECK(pCleanup != NULL, "CleanupTemporaryState resolves");
    if (!pCleanup) { FreeLibrary(mod); return; }

    WCHAR local_app[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH);
    if (n > 0 && n < MAX_PATH - 96) {
        WCHAR p_pkgs[MAX_PATH], p_fam[MAX_PATH], p_ts[MAX_PATH], p_file[MAX_PATH];
        WCHAR p_ext[MAX_PATH], p_keep[MAX_PATH], p_link[MAX_PATH];
        DWORD pid = GetCurrentProcessId();
        swprintf(p_pkgs, MAX_PATH, L"%ls\\Packages", local_app);
        swprintf(p_fam, MAX_PATH, L"%ls\\TitaniaTest1433_%lu_8wekyb3d8bbwe", p_pkgs, (unsigned long)pid);
        swprintf(p_ts, MAX_PATH, L"%ls\\TempState", p_fam);
        swprintf(p_file, MAX_PATH, L"%ls\\stale.tmp", p_ts);
        swprintf(p_ext, MAX_PATH, L"%ls\\TitaniaExtTarget1433_%lu", local_app, (unsigned long)pid);
        swprintf(p_keep, MAX_PATH, L"%ls\\keep.txt", p_ext);
        swprintf(p_link, MAX_PATH, L"%ls\\extlink", p_ts);
        CreateDirectoryW(p_pkgs, NULL);
        CreateDirectoryW(p_fam, NULL);
        CreateDirectoryW(p_ts, NULL);
        CreateDirectoryW(p_ext, NULL);

        HANDLE hkeep = CreateFileW(p_keep, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hkeep != INVALID_HANDLE_VALUE, "created external keep.txt");
        if (hkeep != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hkeep, "keep", 4, &w, NULL);
            CloseHandle(hkeep);
        }
        /* Create a directory symlink inside TempState pointing outside to p_ext */
        typedef BOOLEAN (WINAPI *CreateSymlinkW_t)(const WCHAR *, const WCHAR *, DWORD);
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        CreateSymlinkW_t pSym = k32 ? (CreateSymlinkW_t)GetProcAddress(k32, "CreateSymbolicLinkW") : NULL;
        BOOL made_link = pSym ? pSym(p_link, p_ext, 0x1u /* DIRECTORY */ | 0x2u /* ALLOW_UNPRIVILEGED */) : FALSE;
        CHECK(made_link, "CreateSymbolicLinkW inside TempState failed (%lu)", GetLastError());

        HANDLE hf = CreateFileW(p_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "created TempState stale.tmp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, "tmp", 3, &w, NULL);
            CloseHandle(hf);
            CHECK(GetFileAttributesW(p_file) != INVALID_FILE_ATTRIBUTES, "stale.tmp exists before cleanup");
            CHECK(pCleanup() == S_OK, "CleanupTemporaryState");
            CHECK(GetFileAttributesW(p_file) == INVALID_FILE_ATTRIBUTES, "stale.tmp deleted by CleanupTemporaryState");
            CHECK(GetFileAttributesW(p_ts) != INVALID_FILE_ATTRIBUTES, "TempState dir preserved");
            CHECK(GetFileAttributesW(p_keep) != INVALID_FILE_ATTRIBUTES,
                  "CleanupTemporaryState must skip symlink and preserve external target file");
        }
        if (made_link) RemoveDirectoryW(p_link);
        DeleteFileW(p_keep);
        RemoveDirectoryW(p_ext);
        RemoveDirectoryW(p_ts);
        RemoveDirectoryW(p_fam);
    } else {
        CHECK(pCleanup() == S_OK, "CleanupTemporaryState without LOCALAPPDATA");
    }

    FreeLibrary(mod);
}

static void test_appxdeploymentclient(void)
{
    HMODULE mod = LoadLibraryW(L"appxdeploymentclient.dll");
    CHECK(mod != NULL, "LoadLibrary(appxdeploymentclient.dll) failed");
    if (!mod) return;

    static const char *const kAll77[] = {
        "AppInstallerUpdateAllTask",
        "AppxAddPackageToAllUserStoreForPbr",
        "AppxCleanupOrphanPackages",
        "AppxCleanupSystemAppsMigratedToFOD",
        "AppxCleanupWCIReparsePoints",
        "AppxCreateSharedLocalFolder",
        "AppxCreateSharedLocalFolderForFamilyName",
        "AppxDeletePackageFiles",
        "AppxDestagePackage",
        "AppxDoesSharedLocalFolderExistForFamilyName",
        "AppxGetPackageInstalledLocation",
        "AppxGetStagedPackageFullNameFromFamilyName",
        "AppxIsStagedPackageStoreSigned",
        "AppxPackageRepositoryRecoverStagedPackages",
        "AppxPackageRepositoryRecoverUserInstalls",
        "AppxPreRegisterAllInboxPackages",
        "AppxPreRegisterPackage",
        "AppxPreStageCleanupRunTask",
        "AppxRecoverUserInstallsForUpgrade",
        "AppxRegisterPackage",
        "AppxRemoveAllPackagesForUserSid",
        "AppxRemovePackageForAllUsers",
        "AppxRemovePackageForUserSid",
        "AppxRequestRemovePackageForUser",
        "AppxStagePackage",
        "AppxValidatePackages",
        "AppxValidatePackagesWithOptions",
        "CheckAppInstallerUpdateAvailability",
        "CheckComCallerHasCapabilities",
        "CheckForUpdatesAndWaitForInstallerIfNeeded",
        "CleanupProfileForUser",
        "ClientDeleteAllPackagesFromMainPackageArray",
        "ClientGetAllPackagesToBeInstalledForUser",
        "CreateCanonicalPriFile",
        "DeleteApplicabilityInfoArray",
        "EnsurePackageFamiliesAreRegisteredInContainer",
        "EnsurePackageFamilyIsRegisteredBeforeActivation",
        "FixJunctionsForAppsIfNecessary",
        "GeneratePreInstalledPriFiles",
        "GetApplicability",
        "GetApplicability2",
        "GetApplicability4",
        "GetApplicability5",
        "GetBundleApplicablePackages",
        "GetMetadataRootForPackage",
        "GetNotificationPayload",
        "GetNotificationPayloadForUser",
        "GetPackageApplicabilityForUserLogon",
        "GetPackageRegistrationStatusForUser",
        "GetPackageRegistrationStatusForUserAndDefaultAccount",
        "HasPackageFamilyBeenRegisteredForUser",
        "IsPackageInstalled",
        "IsPackageMetadataUnderSystemMetadata",
        "IsSharedAppsEnabled",
        "NotifyPackageStatusChanged",
        "PopulateProtocolAndFTA",
        "PreRegisterPackagesInContainer",
        "RDSRecoverRequests",
        "ReArmAppxPreStageCleanupTask",
        "RegisterNotification",
        "RegisterNotificationForUser",
        "RemovePackageFromContainer",
        "RepairPackageFileAcls",
        "RequestContentGroups",
        "RequestContentGroupsForFullTrust",
        "UnregisterNotification",
        "UnregisterNotificationForUser",
        "UpdateAgentCancelAllDownloads",
        "UpdateAgentCreateDownload",
        "UpdateAgentFreeDownloadRanges",
        "UpdateAgentGetDownloadRanges",
        "UpdateAgentGetDownloadingPackageCount",
        "UpdateDataSourceAddRange",
        "UpdateDataSourceCancelRun",
        "UpdateDataSourceRegister",
        "UpdateDataSourceRun",
        "VerifyPackage",
    };

    for (size_t i = 0; i < sizeof(kAll77) / sizeof(kAll77[0]); i++) {
        FARPROC p = GetProcAddress(mod, kAll77[i]);
        CHECK(p != NULL, "appxdeploymentclient export missing: %s", kAll77[i]);
    }

    typedef HRESULT (WINAPI *IsPkgInstalled_t)(const WCHAR *, BOOL *);
    typedef HRESULT (WINAPI *StagePkg_t)(const WCHAR *, const WCHAR *const *, uint32_t, uint32_t, const WCHAR *);
    typedef HRESULT (WINAPI *PreRegPkg_t)(const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *GetStrByName_t)(const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *GetRegStatus_t)(const WCHAR *, const WCHAR *, uint32_t *);
    typedef HRESULT (WINAPI *GetRegStatusDef_t)(const WCHAR *, const WCHAR *, uint32_t *, uint32_t *);
    typedef HRESULT (WINAPI *HasFamReg_t)(const WCHAR *, const WCHAR *, BOOL *);
    typedef HRESULT (WINAPI *SingleStr_t)(const WCHAR *);
    typedef HRESULT (WINAPI *ValidatePkgs_t)(const WCHAR *const *, uint32_t);
    typedef HRESULT (WINAPI *GetPending_t)(const WCHAR *, uint32_t *, void **);
    typedef HRESULT (WINAPI *DelPending_t)(uint32_t, void *);
    typedef HRESULT (WINAPI *SharedExist_t)(const WCHAR *, BOOL *);
    typedef HRESULT (WINAPI *GetApp_t)(const WCHAR *, uint32_t *);
    typedef HRESULT (WINAPI *GetApp5_t)(const WCHAR *, uint32_t, const WCHAR *, void **, uint32_t *);
    typedef HRESULT (WINAPI *DelApp_t)(uint32_t, void *);
    typedef HRESULT (WINAPI *CheckCaps_t)(const WCHAR *const *, uint32_t, BOOL *);
    typedef HRESULT (WINAPI *RegNotif_t)(const WCHAR *, void *, void *, uint64_t *);
    typedef HRESULT (WINAPI *UnregNotif_t)(uint64_t);
    typedef HRESULT (WINAPI *NotifyStat_t)(const WCHAR *, uint32_t);
    typedef HRESULT (WINAPI *CreateDl_t)(const WCHAR *, const WCHAR *, HANDLE *);
    typedef HRESULT (WINAPI *GetDlCnt_t)(uint32_t *);
    typedef HRESULT (WINAPI *GetDlRanges_t)(HANDLE, uint32_t *, void **);
    typedef HRESULT (WINAPI *FreeDlRanges_t)(void *);
    typedef HRESULT (WINAPI *CancelAllDl_t)(void);
    typedef HRESULT (WINAPI *AddRange_t)(HANDLE, uint64_t, uint64_t);
    typedef HRESULT (WINAPI *RegDs_t)(const WCHAR *, void *, void *, HANDLE *);
    typedef HRESULT (WINAPI *DsHandleFn_t)(HANDLE);
    typedef HRESULT (WINAPI *RegPkg_t)(const WCHAR *, const WCHAR *const *, uint32_t, uint32_t);
    typedef HRESULT (WINAPI *PreRegContainer_t)(const WCHAR *, const WCHAR *const *, uint32_t);
    typedef HRESULT (WINAPI *ReqContentGroups_t)(const WCHAR *, const WCHAR *const *, uint32_t);
    typedef HRESULT (WINAPI *VerifyPkg_t)(const WCHAR *, uint32_t);

    RegPkg_t pRegPkg = (RegPkg_t)GetProcAddress(mod, "AppxRegisterPackage");
    SingleStr_t pRemAllForSid = (SingleStr_t)GetProcAddress(mod, "AppxRemoveAllPackagesForUserSid");
    PreRegContainer_t pPreRegCont = (PreRegContainer_t)GetProcAddress(mod, "PreRegisterPackagesInContainer");
    ReqContentGroups_t pReqCG = (ReqContentGroups_t)GetProcAddress(mod, "RequestContentGroups");
    VerifyPkg_t pVerify = (VerifyPkg_t)GetProcAddress(mod, "VerifyPackage");

    IsPkgInstalled_t pIsInst = (IsPkgInstalled_t)GetProcAddress(mod, "IsPackageInstalled");
    StagePkg_t pStage = (StagePkg_t)GetProcAddress(mod, "AppxStagePackage");
    PreRegPkg_t pPreReg = (PreRegPkg_t)GetProcAddress(mod, "AppxPreRegisterPackage");
    GetStrByName_t pGetLoc = (GetStrByName_t)GetProcAddress(mod, "AppxGetPackageInstalledLocation");
    GetStrByName_t pGetStaged = (GetStrByName_t)GetProcAddress(mod, "AppxGetStagedPackageFullNameFromFamilyName");
    GetStrByName_t pGetMeta = (GetStrByName_t)GetProcAddress(mod, "GetMetadataRootForPackage");
    GetRegStatus_t pRegStat = (GetRegStatus_t)GetProcAddress(mod, "GetPackageRegistrationStatusForUser");
    GetRegStatusDef_t pRegStatDef = (GetRegStatusDef_t)GetProcAddress(mod, "GetPackageRegistrationStatusForUserAndDefaultAccount");
    HasFamReg_t pHasFam = (HasFamReg_t)GetProcAddress(mod, "HasPackageFamilyBeenRegisteredForUser");
    SingleStr_t pAddPbr = (SingleStr_t)GetProcAddress(mod, "AppxAddPackageToAllUserStoreForPbr");
    SingleStr_t pRemAll = (SingleStr_t)GetProcAddress(mod, "AppxRemovePackageForAllUsers");
    SingleStr_t pDestage = (SingleStr_t)GetProcAddress(mod, "AppxDestagePackage");
    ValidatePkgs_t pValidate = (ValidatePkgs_t)GetProcAddress(mod, "AppxValidatePackages");
    GetPending_t pGetPending = (GetPending_t)GetProcAddress(mod, "ClientGetAllPackagesToBeInstalledForUser");
    DelPending_t pDelPending = (DelPending_t)GetProcAddress(mod, "ClientDeleteAllPackagesFromMainPackageArray");
    SingleStr_t pCreateShared = (SingleStr_t)GetProcAddress(mod, "AppxCreateSharedLocalFolderForFamilyName");
    SharedExist_t pDoesShared = (SharedExist_t)GetProcAddress(mod, "AppxDoesSharedLocalFolderExistForFamilyName");
    GetApp_t pGetApp = (GetApp_t)GetProcAddress(mod, "GetApplicability");
    GetApp5_t pGetApp5 = (GetApp5_t)GetProcAddress(mod, "GetApplicability5");
    DelApp_t pDelApp = (DelApp_t)GetProcAddress(mod, "DeleteApplicabilityInfoArray");
    CheckCaps_t pCheckCaps = (CheckCaps_t)GetProcAddress(mod, "CheckComCallerHasCapabilities");
    RegNotif_t pRegNotif = (RegNotif_t)GetProcAddress(mod, "RegisterNotification");
    UnregNotif_t pUnregNotif = (UnregNotif_t)GetProcAddress(mod, "UnregisterNotification");
    NotifyStat_t pNotifyStat = (NotifyStat_t)GetProcAddress(mod, "NotifyPackageStatusChanged");
    GetStrByName_t pGetPayload = (GetStrByName_t)GetProcAddress(mod, "GetNotificationPayload");
    CreateDl_t pCreateDl = (CreateDl_t)GetProcAddress(mod, "UpdateAgentCreateDownload");
    GetDlCnt_t pGetDlCnt = (GetDlCnt_t)GetProcAddress(mod, "UpdateAgentGetDownloadingPackageCount");
    GetDlRanges_t pGetDlRanges = (GetDlRanges_t)GetProcAddress(mod, "UpdateAgentGetDownloadRanges");
    FreeDlRanges_t pFreeDlRanges = (FreeDlRanges_t)GetProcAddress(mod, "UpdateAgentFreeDownloadRanges");
    CancelAllDl_t pCancelAllDl = (CancelAllDl_t)GetProcAddress(mod, "UpdateAgentCancelAllDownloads");
    AddRange_t pAddRange = (AddRange_t)GetProcAddress(mod, "UpdateDataSourceAddRange");
    RegDs_t pRegDs = (RegDs_t)GetProcAddress(mod, "UpdateDataSourceRegister");
    DsHandleFn_t pRunDs = (DsHandleFn_t)GetProcAddress(mod, "UpdateDataSourceRun");
    DsHandleFn_t pCancelDs = (DsHandleFn_t)GetProcAddress(mod, "UpdateDataSourceCancelRun");

    const WCHAR *pkg = L"Titania.TestApp_1.0.0.0_neutral__8wekyb3d8bbwe";
    const WCHAR *fam = L"Titania.TestApp_8wekyb3d8bbwe";
    const WCHAR *sid = L"S-1-5-21-1000-1001-1002-1003";

    BOOL inst = TRUE;
    CHECK(pIsInst(pkg, NULL) == E_POINTER, "IsPackageInstalled NULL out");
    CHECK(pIsInst(NULL, &inst) == E_INVALIDARG && !inst, "IsPackageInstalled NULL name");
    CHECK(pIsInst(pkg, &inst) == S_OK && !inst, "IsPackageInstalled initially FALSE");

    CHECK(pStage(pkg, NULL, 0, 0, NULL) == S_OK, "AppxStagePackage");
    CHECK(pIsInst(pkg, &inst) == S_OK && inst, "IsPackageInstalled after stage");

    uint32_t pend_cnt = 0;
    void *pend_arr = NULL;
    CHECK(pGetPending(sid, &pend_cnt, &pend_arr) == S_OK && pend_cnt == 1 && pend_arr != NULL,
          "ClientGetAllPackagesToBeInstalledForUser count == 1");
    CHECK(pDelPending(pend_cnt, pend_arr) == S_OK, "ClientDeleteAllPackagesFromMainPackageArray");

    WCHAR *out_str = NULL;
    CHECK(pGetStaged(fam, &out_str) == S_OK && out_str && wcscmp(out_str, pkg) == 0,
          "AppxGetStagedPackageFullNameFromFamilyName");
    if (out_str) CoTaskMemFree(out_str);

    out_str = NULL;
    CHECK(pGetLoc(pkg, &out_str) == S_OK && out_str && wcsstr(out_str, pkg) != NULL,
          "AppxGetPackageInstalledLocation");
    if (out_str) CoTaskMemFree(out_str);

    out_str = NULL;
    CHECK(pGetMeta(pkg, &out_str) == S_OK && out_str && wcsstr(out_str, L"AppxMetadata") != NULL,
          "GetMetadataRootForPackage");
    if (out_str) CoTaskMemFree(out_str);

    CHECK(pPreReg(pkg, sid) == S_OK, "AppxPreRegisterPackage");
    uint32_t reg_st = 0, def_st = 0;
    CHECK(pRegStat(sid, pkg, &reg_st) == S_OK && reg_st == 1, "GetPackageRegistrationStatusForUser == 1");
    CHECK(pAddPbr(pkg) == S_OK, "AppxAddPackageToAllUserStoreForPbr");
    CHECK(pRegStatDef(sid, pkg, &reg_st, &def_st) == S_OK && reg_st == 1 && def_st == 1,
          "GetPackageRegistrationStatusForUserAndDefaultAccount");
    BOOL fam_reg = FALSE;
    CHECK(pHasFam(sid, fam, &fam_reg) == S_OK && fam_reg, "HasPackageFamilyBeenRegisteredForUser");
    CHECK(pValidate(&pkg, 1) == S_OK, "AppxValidatePackages");

    CHECK(pRemAll(pkg) == S_OK, "AppxRemovePackageForAllUsers");
    CHECK(pIsInst(pkg, &inst) == S_OK && !inst, "IsPackageInstalled after remove");
    CHECK(pDestage(pkg) == (HRESULT)0x80070490, "AppxDestagePackage missing -> NOT_FOUND");

    /* SharedLocalFolder */
    WCHAR fam_sl[64];
    swprintf(fam_sl, 64, L"TitaniaShared1433_%lu_8wekyb3d8bbwe", (unsigned long)GetCurrentProcessId());
    BOOL sl_exists = TRUE;
    CHECK(pDoesShared(fam_sl, &sl_exists) == S_OK && !sl_exists, "SharedLocal initially FALSE");
    CHECK(pCreateShared(L"..\\bad") == E_INVALIDARG, "SharedLocal rejects traversal");
    CHECK(pCreateShared(L". ") == E_INVALIDARG, "SharedLocal rejects trailing space/dot '. '");
    CHECK(pCreateShared(L" leading_8wekyb3d8bbwe") == E_INVALIDARG, "SharedLocal rejects leading space");
    CHECK(pCreateShared(L"trailing._8wekyb3d8bbwe.") == E_INVALIDARG, "SharedLocal rejects trailing dot");
    CHECK(pCreateShared(fam_sl) == S_OK, "AppxCreateSharedLocalFolderForFamilyName");
    CHECK(pDoesShared(fam_sl, &sl_exists) == S_OK && sl_exists, "SharedLocal TRUE after create");
    {
        WCHAR local_app[MAX_PATH];
        DWORD ln = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH);
        if (ln > 0 && ln < MAX_PATH - 96) {
            WCHAR p_sl[MAX_PATH], p_fam[MAX_PATH];
            swprintf(p_fam, MAX_PATH, L"%ls\\Packages\\%ls", local_app, fam_sl);
            swprintf(p_sl, MAX_PATH, L"%ls\\SharedLocal", p_fam);
            CHECK(RemoveDirectoryW(p_sl), "RemoveDirectoryW(SharedLocal)");
            CHECK(pDoesShared(fam_sl, &sl_exists) == S_OK && !sl_exists,
                  "AppxDoesSharedLocalFolderExistForFamilyName returns FALSE after RemoveDirectoryW");
            RemoveDirectoryW(p_fam);
        }
    }

    /* Container pre-registration populates install_location & metadata root + family history */
    {
        const WCHAR *cpkg = L"Titania.ContApp_1.0.0.0_neutral__8wekyb3d8bbwe";
        const WCHAR *cfam = L"Titania.ContApp_8wekyb3d8bbwe";
        CHECK(pPreRegCont(L"Cont-1433", &cpkg, 1) == S_OK, "PreRegisterPackagesInContainer");
        out_str = NULL;
        CHECK(pGetLoc(cpkg, &out_str) == S_OK && out_str && wcsstr(out_str, cpkg) != NULL,
              "PreRegisterPackagesInContainer -> AppxGetPackageInstalledLocation");
        if (out_str) CoTaskMemFree(out_str);
        out_str = NULL;
        CHECK(pGetMeta(cpkg, &out_str) == S_OK && out_str && wcsstr(out_str, L"AppxMetadata") != NULL,
              "PreRegisterPackagesInContainer -> GetMetadataRootForPackage");
        if (out_str) CoTaskMemFree(out_str);
        BOOL cfam_reg = FALSE;
        CHECK(pHasFam(sid, cfam, &cfam_reg) == S_OK && cfam_reg, "PreRegisterPackagesInContainer -> HasPackageFamilyBeenRegisteredForUser");
        CHECK(pRemAll(cpkg) == S_OK, "cleanup container pkg");
    }

    /* RequestContentGroups on an unstaged package must fail and NOT create a ghost record for VerifyPackage */
    {
        const WCHAR *ghost = L"Titania.GhostApp_1.0.0.0_neutral__8wekyb3d8bbwe";
        const WCHAR *grp[1] = { L"Level1" };
        CHECK(pReqCG(ghost, grp, 1) == (HRESULT)0x80070490, "RequestContentGroups on unstaged pkg -> ERROR_NOT_FOUND");
        CHECK(pVerify(ghost, 0) == (HRESULT)0x80070002, "VerifyPackage on unstaged pkg still FILE_NOT_FOUND");
        BOOL g_inst = TRUE;
        CHECK(pIsInst(ghost, &g_inst) == S_OK && !g_inst, "IsPackageInstalled on unstaged pkg still FALSE");
    }

    /* AppxRemoveAllPackagesForUserSid must preserve a globally registered package while removing a per-user one */
    {
        const WCHAR *gpkg = L"Titania.GlobalApp_1.0.0.0_neutral__8wekyb3d8bbwe";
        const WCHAR *upkg = L"Titania.UserApp_1.0.0.0_neutral__8wekyb3d8bbwe";
        CHECK(pRegPkg(gpkg, NULL, 0, 0) == S_OK, "AppxRegisterPackage global");
        CHECK(pPreReg(upkg, sid) == S_OK, "AppxPreRegisterPackage per-user");
        CHECK(pRemAllForSid(sid) == S_OK, "AppxRemoveAllPackagesForUserSid");
        uint32_t gst = 0, ust = 99;
        CHECK(pRegStat(sid, gpkg, &gst) == S_OK && gst == 1, "globally registered package preserved across per-user removal");
        CHECK(pRegStat(sid, upkg, &ust) == S_OK && ust == 0, "per-user package unregistered by AppxRemoveAllPackagesForUserSid");
        CHECK(pRemAll(gpkg) == S_OK, "cleanup global pkg");
        CHECK(pRemAll(upkg) == S_OK, "cleanup user pkg");
    }

    /* Applicability & capabilities */
    uint32_t app = 99;
    CHECK(pGetApp(L"App_1.0.0.0_neutral__8wekyb3d8bbwe", &app) == S_OK && app == 1, "GetApplicability neutral");
    CHECK(pGetApp(L"App_1.0.0.0_arm64__8wekyb3d8bbwe", &app) == S_OK && app == 0, "GetApplicability arm64");
    void *app5 = NULL;
    uint32_t app5_cnt = 0;
    CHECK(pGetApp5(L"App_1.0.0.0_neutral__8wekyb3d8bbwe", 0, L"Windows.Desktop", &app5, &app5_cnt) == S_OK &&
          app5 != NULL && app5_cnt == 1, "GetApplicability5");
    CHECK(pDelApp(app5_cnt, app5) == S_OK, "DeleteApplicabilityInfoArray");

    const WCHAR *caps[1] = { L"internetClient" };
    BOOL has_caps = FALSE;
    CHECK(pCheckCaps(NULL, 1, &has_caps) == E_INVALIDARG, "CheckComCallerHasCapabilities NULL arr");
    CHECK(pCheckCaps(caps, 1, &has_caps) == S_OK && has_caps, "CheckComCallerHasCapabilities ok");

    /* Notifications */
    uint64_t cookie = 0;
    CHECK(pRegNotif(L"PackageStatusChanged", NULL, NULL, NULL) == E_POINTER, "RegisterNotification NULL cookie");
    CHECK(pRegNotif(L"PackageStatusChanged", NULL, NULL, &cookie) == S_OK && cookie != 0, "RegisterNotification ok");
    CHECK(pNotifyStat(pkg, 42) == S_OK, "NotifyPackageStatusChanged");
    out_str = NULL;
    CHECK(pGetPayload(L"PackageStatusChanged", &out_str) == S_OK && out_str &&
          wcsstr(out_str, pkg) != NULL && wcsstr(out_str, L"42") != NULL, "GetNotificationPayload");
    if (out_str) CoTaskMemFree(out_str);
    CHECK(pUnregNotif(cookie) == S_OK, "UnregisterNotification");
    CHECK(pUnregNotif(cookie) == (HRESULT)0x80070490, "UnregisterNotification double -> NOT_FOUND");

    /* UpdateAgent & UpdateDataSource */
    HANDLE hDl = NULL, hDs = NULL;
    uint32_t dl_cnt = 99;
    CHECK(pCreateDl(pkg, L"https://example.invalid/pkg.msix", NULL) == E_POINTER, "UpdateAgentCreateDownload NULL out");
    CHECK(pCreateDl(pkg, L"https://example.invalid/pkg.msix", &hDl) == S_OK && hDl != NULL, "UpdateAgentCreateDownload");
    CHECK(pGetDlCnt(&dl_cnt) == S_OK && dl_cnt == 1, "UpdateAgentGetDownloadingPackageCount == 1");
    CHECK(pAddRange(hDl, 0, 4096) == S_OK, "UpdateDataSourceAddRange");
    CHECK(pAddRange(hDl, ~(uint64_t)0, 1) == E_INVALIDARG, "UpdateDataSourceAddRange overflow");
    uint32_t rcnt = 0;
    void *ranges = NULL;
    CHECK(pGetDlRanges(hDl, &rcnt, &ranges) == S_OK && rcnt == 1 && ranges != NULL, "UpdateAgentGetDownloadRanges");
    if (ranges) {
        AppxRangeT *r = (AppxRangeT *)ranges;
        CHECK(r[0].offset == 0 && r[0].length == 4096, "range values match");
        CHECK(pFreeDlRanges(ranges) == S_OK, "UpdateAgentFreeDownloadRanges");
    }
    CHECK(pCancelAllDl() == S_OK, "UpdateAgentCancelAllDownloads");
    CHECK(pGetDlCnt(&dl_cnt) == S_OK && dl_cnt == 0, "UpdateAgentGetDownloadingPackageCount == 0 after cancel");

    CHECK(pRegDs(L"StoreSource", NULL, NULL, &hDs) == S_OK && hDs != NULL, "UpdateDataSourceRegister");
    CHECK(pRunDs(hDs) == S_OK, "UpdateDataSourceRun");
    CHECK(pCancelDs(hDs) == S_OK, "UpdateDataSourceCancelRun");
    CHECK(pRunDs(NULL) == (HRESULT)0x80070006, "UpdateDataSourceRun NULL -> E_HANDLE");

    FreeLibrary(mod);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: 0x%08lx", (unsigned long)hr);

    test_xaml();
    test_radios();
    test_perception_stub();
    test_applicationdata();
    test_appxdeploymentclient();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_WINRT_1433 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_WINRT_1433 OK\n");
    return 0;
}
