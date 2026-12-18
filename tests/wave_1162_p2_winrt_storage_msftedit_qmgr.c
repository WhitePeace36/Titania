/*
 * Wave 1162: P2 WinRT / Storage / MsftEdit / QMGR export closure regression test (x64 & i386):
 *  1. windows.media.mediacontrol.dll (8 Create{Render,Capture}AudioStateMonitor* exports)
 *  2. windows.ui.dll (CreateControlInput, CreateControlInputEx + ICoreInputSourceBase / ICoreInputInterop)
 *  3. msftedit.dll (RichListBoxWndProc #14, RichComboBoxWndProc #15 + REListBox20W / REComboBox20W)
 *  4. qmgr.dll (ServiceMain, DllRegisterServer, DllUnregisterServer, DllCanUnloadNow, DllGetClassObject)
 *  5. windows.storage.dll (all 147 newly closed exports + 12 new ordinals + real runtime behavior & edge cases)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK wave1162_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(stmt, label) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
        CHECK(0, "%s: expected STATUS_ACCESS_VIOLATION, did not fault", (label)); \
    } else { \
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s: expected AV, got 0x%08lx", (label), (unsigned long)g_veh_code); \
    } \
} while (0)

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef void *HSTRING_T;
typedef HRESULT (WINAPI *WinCreateStr_t)(const WCHAR *, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *WinDeleteStr_t)(HSTRING_T);
typedef const WCHAR *(WINAPI *WinGetRawBuf_t)(HSTRING_T, UINT32 *);

/* ---- 1. windows.media.mediacontrol ---- */
static void test_audiostate(void)
{
    HMODULE h = LoadLibraryW(L"windows.media.mediacontrol.dll");
    CHECK(h != NULL, "LoadLibraryW(windows.media.mediacontrol.dll) failed: %lu", GetLastError());
    if (!h) return;

    static const char *const names[8] = {
        "CreateCaptureAudioStateMonitor",
        "CreateCaptureAudioStateMonitorForCategory",
        "CreateCaptureAudioStateMonitorForCategoryAndDeviceId",
        "CreateCaptureAudioStateMonitorForCategoryAndDeviceRole",
        "CreateRenderAudioStateMonitor",
        "CreateRenderAudioStateMonitorForCategory",
        "CreateRenderAudioStateMonitorForCategoryAndDeviceId",
        "CreateRenderAudioStateMonitorForCategoryAndDeviceRole",
    };
    for (int i = 0; i < 8; i++)
        CHECK(GetProcAddress(h, names[i]) != NULL, "missing mediacontrol export %s", names[i]);

    typedef HRESULT (WINAPI *cr_t)(void **);
    typedef HRESULT (WINAPI *crc_t)(int, void **);
    typedef HRESULT (WINAPI *crcr_t)(int, int, void **);
    typedef HRESULT (WINAPI *crci_t)(int, const WCHAR *, void **);
    cr_t pCreateRender = (cr_t)(void *)GetProcAddress(h, "CreateRenderAudioStateMonitor");
    crc_t pCreateCapCat = (crc_t)(void *)GetProcAddress(h, "CreateCaptureAudioStateMonitorForCategory");
    crcr_t pCreateRenRole = (crcr_t)(void *)GetProcAddress(h, "CreateRenderAudioStateMonitorForCategoryAndDeviceRole");
    crci_t pCreateRenId = (crci_t)(void *)GetProcAddress(h, "CreateRenderAudioStateMonitorForCategoryAndDeviceId");

    /* Win11 26100 parity: NULL out faults with AV; out-of-range category/role and NULL device_id return S_OK; empty L"" -> E_OUTOFMEMORY. */
    EXPECT_AV((void)pCreateRender(NULL), "CreateRenderAudioStateMonitor(NULL)");
    void *mon = NULL;
    CHECK(pCreateCapCat(99, &mon) == S_OK && mon != NULL, "category 99 should succeed on Win11");
    if (mon) { ((ULONG (WINAPI *)(void *))(*(void ***)mon)[2])(mon); mon = NULL; }
    CHECK(pCreateRenRole(0, 99, &mon) == S_OK && mon != NULL, "role 99 should succeed on Win11");
    if (mon) { ((ULONG (WINAPI *)(void *))(*(void ***)mon)[2])(mon); mon = NULL; }
    CHECK(pCreateRenId(0, L"", &mon) == E_OUTOFMEMORY && mon == NULL, "empty device id should return E_OUTOFMEMORY");
    CHECK(pCreateRenId(0, NULL, &mon) == S_OK && mon != NULL, "NULL device id should return S_OK (default endpoint)");
    if (mon) { ((ULONG (WINAPI *)(void *))(*(void ***)mon)[2])(mon); mon = NULL; }

    HRESULT hr = pCreateRender(&mon);
    CHECK(hr == S_OK && mon != NULL, "CreateRenderAudioStateMonitor failed: 0x%08lx", (unsigned long)hr);
    if (mon) {
        typedef int (WINAPI *get_lvl_t)(void *);
        typedef HRESULT (WINAPI *reg_cb_t)(void *, void *, void *, LONGLONG *);
        typedef void (WINAPI *unreg_cb_t)(void *, LONGLONG);
        void **vt = *(void ***)mon;
        int lvl = ((get_lvl_t)vt[5])(mon);
        CHECK(lvl == 2 /* Full */, "GetSoundLevel expected 2, got %d", lvl);
        LONGLONG reg = 0;
        CHECK(((reg_cb_t)vt[3])(mon, NULL, NULL, &reg) == E_INVALIDARG, "RegisterCallback(NULL) != E_INVALIDARG");
        CHECK(((reg_cb_t)vt[3])(mon, (void *)test_audiostate, NULL, &reg) == S_OK && reg != 0, "RegisterCallback valid failed");
        ((unreg_cb_t)vt[4])(mon, reg);
        ((ULONG (WINAPI *)(void *))vt[2])(mon);
    }
    FreeLibrary(h);
}

/* ---- 2. windows.ui ---- */
static const GUID IID_ICoreInputSourceBase_t = { 0x9f488807, 0x4580, 0x4be8, { 0xbe,0x68, 0x92,0xa9,0x31,0x17,0x13,0xbb } };
static const GUID IID_ICoreInputInterop_t    = { 0x40bfe3e3, 0xb75a, 0x4479, { 0xac,0x96, 0x47,0x53,0x65,0x74,0x9b,0xb8 } };
static const GUID IID_Bogus_t                = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55, 0x66,0x77,0x88,0x99,0xaa,0xbb } };

static HRESULT WINAPI dummy_cw_qi(void *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_cw_addref_rel(void *self) { (void)self; return 1; }

static void test_windows_ui(void)
{
    HMODULE h = LoadLibraryW(L"windows.ui.dll");
    CHECK(h != NULL, "LoadLibraryW(windows.ui.dll) failed: %lu", GetLastError());
    if (!h) return;

    typedef HRESULT (WINAPI *cci_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *cciex_t)(IUnknown *, const GUID *, void **);
    cci_t pCreateInput = (cci_t)(void *)GetProcAddress(h, "CreateControlInput");
    cciex_t pCreateInputEx = (cciex_t)(void *)GetProcAddress(h, "CreateControlInputEx");
    CHECK(pCreateInput != NULL && pCreateInputEx != NULL, "missing windows.ui CreateControlInput* exports");
    if (!pCreateInput || !pCreateInputEx) { FreeLibrary(h); return; }

    /* Win11 26100 parity: desktop threads without a CoreWindow return E_UNEXPECTED from CreateControlInput;
     * CreateControlInputEx(NULL, ...) returns E_POINTER without zeroing *ppv. */
    void *pv = (void *)(uintptr_t)0x1234;
    CHECK(pCreateInput(&IID_ICoreInputSourceBase_t, NULL) == E_POINTER, "CreateControlInput(NULL ppv) != E_POINTER");
    CHECK(pCreateInput(NULL, &pv) == E_UNEXPECTED && pv == NULL, "CreateControlInput(NULL riid) != E_UNEXPECTED");
    pv = (void *)(uintptr_t)0x1234;
    CHECK(pCreateInput(&IID_Bogus_t, &pv) == E_UNEXPECTED && pv == NULL, "CreateControlInput(bogus riid) != E_UNEXPECTED");
    pv = (void *)(uintptr_t)0x1234;
    CHECK(pCreateInputEx(NULL, &IID_ICoreInputSourceBase_t, &pv) == E_POINTER && pv == (void *)(uintptr_t)0x1234,
          "CreateControlInputEx(NULL cw) != E_POINTER / modified ppv");
    pv = (void *)(uintptr_t)0x1234;
    CHECK(pCreateInput(&IID_ICoreInputSourceBase_t, &pv) == E_UNEXPECTED && pv == NULL,
          "CreateControlInput without CoreWindow != E_UNEXPECTED");

    /* Valid CreateControlInputEx with a non-NULL CoreWindow IUnknown* still creates CoreComponentInputSource */
    static void *dummy_vtbl[3] = { (void *)dummy_cw_qi, (void *)dummy_cw_addref_rel, (void *)dummy_cw_addref_rel };
    void *dummy_cw = (void *)&dummy_vtbl;
    void *src = NULL;
    HRESULT hr = pCreateInputEx((IUnknown *)&dummy_cw, &IID_ICoreInputSourceBase_t, &src);
    CHECK(hr == S_OK && src != NULL, "CreateControlInputEx valid failed: 0x%08lx", (unsigned long)hr);
    if (src) {
        void **vt = *(void ***)src;
        uint8_t enabled = 0;
        CHECK(((HRESULT (WINAPI *)(void *, uint8_t *))vt[7])(src, &enabled) == S_OK && enabled == 1, "get_IsInputEnabled default != 1");
        CHECK(((HRESULT (WINAPI *)(void *, uint8_t))vt[8])(src, 0) == S_OK, "put_IsInputEnabled(0) failed");
        CHECK(((HRESULT (WINAPI *)(void *, uint8_t *))vt[7])(src, &enabled) == S_OK && enabled == 0, "get_IsInputEnabled after put(0) != 0");
        void *disp = (void *)(uintptr_t)1;
        CHECK(((HRESULT (WINAPI *)(void *, void **))vt[6])(src, &disp) == S_OK && disp == NULL, "get_Dispatcher failed");

        void *interop = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt[0])(src, &IID_ICoreInputInterop_t, &interop);
        CHECK(hr == S_OK && interop != NULL, "QI ICoreInputInterop failed: 0x%08lx", (unsigned long)hr);
        if (interop) {
            void **ivt = *(void ***)interop;
            CHECK(((HRESULT (WINAPI *)(void *, uint8_t))ivt[4])(interop, 1) == S_OK, "put_MessageHandled failed");
            CHECK(((HRESULT (WINAPI *)(void *, IUnknown *))ivt[3])(interop, NULL) == S_OK, "SetInputSource(NULL) failed");
            ((ULONG (WINAPI *)(void *))ivt[2])(interop);
        }

        void *src2 = NULL;
        hr = pCreateInputEx((IUnknown *)src, &IID_ICoreInputSourceBase_t, &src2);
        CHECK(hr == S_OK && src2 != NULL, "CreateControlInputEx valid 2 failed: 0x%08lx", (unsigned long)hr);
        if (src2) ((ULONG (WINAPI *)(void *))(*(void ***)src2)[2])(src2);

        ((ULONG (WINAPI *)(void *))vt[2])(src);
    }
    FreeLibrary(h);
}

/* ---- 3. msftedit ---- */
static void test_msftedit(void)
{
    HMODULE h = LoadLibraryW(L"msftedit.dll");
    CHECK(h != NULL, "LoadLibraryW(msftedit.dll) failed: %lu", GetLastError());
    if (!h) return;

    WNDPROC pLB = (WNDPROC)(void *)GetProcAddress(h, "RichListBoxWndProc");
    WNDPROC pCB = (WNDPROC)(void *)GetProcAddress(h, "RichComboBoxWndProc");
    WNDPROC pLB_ord = (WNDPROC)(void *)GetProcAddress(h, MAKEINTRESOURCEA(14));
    WNDPROC pCB_ord = (WNDPROC)(void *)GetProcAddress(h, MAKEINTRESOURCEA(15));
    CHECK(pLB != NULL && pLB == pLB_ord, "RichListBoxWndProc missing or ordinal 14 mismatch");
    CHECK(pCB != NULL && pCB == pCB_ord, "RichComboBoxWndProc missing or ordinal 15 mismatch");
    if (pLB) CHECK(pLB(NULL, WM_NULL, 0, 0) == 0, "RichListBoxWndProc(NULL, WM_NULL) != 0");
    if (pCB) CHECK(pCB(NULL, WM_NULL, 0, 0) == 0, "RichComboBoxWndProc(NULL, WM_NULL) != 0");

    HWND hLB = CreateWindowExW(0, L"REListBox20W", L"", WS_POPUP, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(hLB != NULL, "CreateWindowExW(REListBox20W) failed: %lu", GetLastError());
    if (hLB) {
        LRESULT idx = SendMessageW(hLB, LB_ADDSTRING, 0, (LPARAM)L"ItemA");
        LRESULT cnt = SendMessageW(hLB, LB_GETCOUNT, 0, 0);
        CHECK(idx == 0 && cnt == 1, "REListBox20W LB_ADDSTRING/GETCOUNT failed: idx=%ld cnt=%ld", (long)idx, (long)cnt);
        DestroyWindow(hLB);
    }

    HWND hCB = CreateWindowExW(0, L"REComboBox20W", L"", WS_POPUP | CBS_DROPDOWNLIST, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
    CHECK(hCB != NULL, "CreateWindowExW(REComboBox20W) failed: %lu", GetLastError());
    if (hCB) {
        LRESULT idx = SendMessageW(hCB, CB_ADDSTRING, 0, (LPARAM)L"Choice1");
        LRESULT cnt = SendMessageW(hCB, CB_GETCOUNT, 0, 0);
        CHECK(idx == 0 && cnt == 1, "REComboBox20W CB_ADDSTRING/GETCOUNT failed: idx=%ld cnt=%ld", (long)idx, (long)cnt);
        DestroyWindow(hCB);
    }
    FreeLibrary(h);
}

/* ---- 4. qmgr ---- */
static void test_qmgr(void)
{
    HMODULE h = LoadLibraryW(L"qmgr.dll");
    CHECK(h != NULL, "LoadLibraryW(qmgr.dll) failed: %lu", GetLastError());
    if (!h) return;

    /* Win11 26100 qmgr.dll exports ServiceMain only (no DllRegisterServer/DllCanUnloadNow/DllGetClassObject). */
    typedef void (WINAPI *smain_t)(DWORD, LPWSTR *);
    smain_t pServiceMain = (smain_t)(void *)GetProcAddress(h, "ServiceMain");
    CHECK(pServiceMain != NULL, "qmgr!ServiceMain missing");
    CHECK(GetProcAddress(h, "DllRegisterServer") == NULL, "qmgr!DllRegisterServer should not be exported on Win11");
    CHECK(GetProcAddress(h, "DllUnregisterServer") == NULL, "qmgr!DllUnregisterServer should not be exported on Win11");
    CHECK(GetProcAddress(h, "DllCanUnloadNow") == NULL, "qmgr!DllCanUnloadNow should not be exported on Win11");
    CHECK(GetProcAddress(h, "DllGetClassObject") == NULL, "qmgr!DllGetClassObject should not be exported on Win11");
    /* Calling ServiceMain outside SCM must return cleanly without hanging or crashing */
    if (pServiceMain) {
        pServiceMain(0, NULL);
        pServiceMain(1, NULL);
    }
    FreeLibrary(h);
}

/* ---- 5. windows.storage (all 147 new exports + 12 ordinals + behavior) ---- */
static const GUID IID_IStorageItem_t           = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8, 0x8b,0x10,0x45,0x7a,0x7f,0x30 } };
static const GUID IID_IStorageItemAccessList_t = { 0x2caff6ad, 0xde90, 0x47f5, { 0xb2,0xc3, 0xdd,0x36,0xc9,0xfd,0xd4,0x53 } };
static const GUID IID_ISortColumnArray_t       = { 0x6dfc60fb, 0xf2e9, 0x459b, { 0xbe,0xb5, 0x28,0x8f,0x1a,0x7c,0x7d,0x54 } };
static const GUID IID_IRunnableTask_t          = { 0x85788d00, 0x6807, 0x11d0, { 0xb8,0x10, 0x00,0xc0,0x4f,0xd7,0x06,0xec } };
static const GUID IID_IShellItem_t             = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55, 0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };
static const GUID IID_IShellItemArray_t        = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1,0x9c, 0x48,0x15,0x9e,0xfa,0x85,0x8b } };
static const GUID IID_IShellLinkW_t            = { 0x000214f9, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IShellFolder_t           = { 0x000214e6, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IEnumIDList_t            = { 0x000214f2, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IEnumShellItems_t        = { 0x70629033, 0xe363, 0x4a28, { 0xa5,0x67, 0x0d,0xb7,0x80,0x06,0xe6,0xd7 } };
static const GUID IID_IPropertyStore_t         = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02, 0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
static const GUID FOLDERID_LocalAppData_t      = { 0xf1b32785, 0x6fba, 0x4fcf, { 0x9d,0x55, 0x7b,0x8e,0x7f,0x15,0x70,0x91 } };

static void test_windows_storage(void)
{
    HMODULE h = LoadLibraryW(L"windows.storage.dll");
    CHECK(h != NULL, "LoadLibraryW(windows.storage.dll) failed: %lu", GetLastError());
    if (!h) return;

    /* 1. Verify all 147 newly added exports resolve by name */
    static const char *const all_147[] = {
        "ApplyProviderSettings", "AssocCreateForClasses", "AssocGetDetailsOfPropKey",
        "AssocShouldProcessUseAppToAppLaunching", "BrokerAppSiloShellItemsForApplicationUserModelId",
        "BrokerAppSiloShellItemsForPackageFamilyName", "CCachedShellItem_CreateInstance",
        "CCollectionFactory_CreateInstance", "CDesktopFolder_CreateInstanceWithBindContext",
        "CFSFolder_AdjustForSlowColumn", "CFSFolder_CreateFolder", "CFSFolder_IsCommonItem",
        "CFileOperationRecorder_CreateInstance", "CFreeThreadedItemContainer_CreateInstance",
        "CMruLongList_CreateInstance", "CPrivateProfileCache_Save", "CRegFolder_CreateAndInit",
        "CRegFolder_CreateInstance", "CShellItemArrayAsCollection_CreateInstance",
        "CShellItemArrayAsVirtualizedObjectArray_CreateInstance",
        "CShellItemArrayWithCommonParent_CreateInstance", "CShellItemArray_CreateInstance",
        "CShellItem_CreateInstance", "CStorageItem_GetValidatedStorageItemObject",
        "CTaskAddDoc_Create", "CViewSettings_CreateInstance", "CheckSmartScreenWithAltFile",
        "CopyDefaultLibrariesFromGroupPolicy", "CreateItemArrayFromItemStore",
        "CreateItemArrayFromObjectArray", "CreateLocalizationDesktopIni", "CreateSortColumnArray",
        "CreateStorageItemFromPath_FullTrustCaller",
        "CreateStorageItemFromPath_FullTrustCaller_ForPackage",
        "CreateStorageItemFromPath_PartialTrustCaller", "CreateStorageItemFromShellItem",
        "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage",
        "CreateStorageProviderPropertyStore",
        "CustomStatePropertyDescription_CreateWithItemPropertyStore",
        "CustomStatePropertyDescription_CreateWithStateIdentifier",
        "DataAccessCaches_InvalidateForLibrary", "DeserializeTextToLink",
        "DetermineFolderDestinationParentAppID", "EnumShellItemsFromEnumFullIdList",
        "GatherProviderSettings", "GetCachedFileUpdateInformation",
        "GetCommandProviderForFolderType", "GetFileUndoText",
        "GetFindDataFromFileInformationByHandle", "GetInfoForFileInUse",
        "GetRegDataDrivenCommand", "GetRegDataDrivenCommandWithAssociation",
        "GetSelectionStateFromItemArray", "GetSystemPersistedStorageItemList",
        "GetSystemPersistedStorageItemListForUser", "GetUserChoiceForUrl",
        "Global_WindowsStorage_MaxIcons", "Global_WindowsStorage_Untyped_FileClassSRWLock",
        "Global_WindowsStorage_Untyped_MountPoint",
        "Global_WindowsStorage_Untyped_pFileClassCacheTable",
        "Global_WindowsStorage_Untyped_pFileHanderMap", "Global_WindowsStorage_Untyped_rgshil",
        "Global_WindowsStorage_afNotRedirected", "Global_WindowsStorage_ccIcon",
        "Global_WindowsStorage_csIconCache", "Global_WindowsStorage_csSCN",
        "Global_WindowsStorage_dwThreadBindCtx", "Global_WindowsStorage_dwThreadInitializing",
        "Global_WindowsStorage_esServerMode", "Global_WindowsStorage_fEndInitialized",
        "Global_WindowsStorage_fIconCacheHasBeenSuccessfullyCreated",
        "Global_WindowsStorage_fIconCacheIsValid", "Global_WindowsStorage_fNeedsInitBroadcast",
        "Global_WindowsStorage_hwndSCN", "Global_WindowsStorage_iLastSysIcon",
        "Global_WindowsStorage_iLastSystemColorDepth", "Global_WindowsStorage_iUseLinkPrefix",
        "Global_WindowsStorage_lProcessClassCount", "Global_WindowsStorage_lrFlags",
        "Global_WindowsStorage_nImageManagerVersion", "Global_WindowsStorage_tlsChangeClientProxy",
        "Global_WindowsStorage_tlsIconCache", "Global_WindowsStorage_tlsThreadFlags",
        "Global_WindowsStorage_ulNextID", "GrantPathAccess_FullTrustCaller_ForPackage",
        "GrantWorkingDirectoryAccess_FullTrustCaller_ForPackage", "HideExtension",
        "IsLibraryCreatedByPolicy", "IsLibraryPolicyEnabled", "IsNameListedUnderKey",
        "NeverProvidedByJunction",
        "PathContainedByManifestedKnownFolder_FullTrustCaller_ForPackage",
        "QueryStorageAccess_FullTrustCaller_ForPackage",
        "QueryStorageAccess_FullTrustCaller_ForToken", "RebaseOnDriveLetter", "RebaseOnVolumeID",
        "RegisterChangeNotifications", "RegistryVerbs_GetHandlerMultiSelectModel",
        "SHChangeNotifyRegisterThread", "SHCoCreateInstanceWorker", "SHCreateAssocHandler",
        "SHCreateDefaultExtractIcon", "SHCreateShellItemArrayWithFolderParent",
        "SHFileOperationWithAdditionalFlags", "SHGetTemporaryPropertyForItem",
        "SHPrepareKnownFoldersCommon", "SHPrepareKnownFoldersUser", "SHResolveLibrary",
        "SHSetFolderPathA", "SHSetFolderPathW", "SHSetKnownFolderPath", "SHSysErrorMessageBox",
        "STORAGE_AddItemToRecentDocs", "STORAGE_AddNewFolderToFrequentPlaces",
        "STORAGE_CEnumFiles_CreateInstance", "STORAGE_CStatusProvider_CreateInstance",
        "STORAGE_CStorageItem_GetValidatedStorageItem",
        "STORAGE_CStorageItem_GetValidatedStorageItemObject",
        "STORAGE_ClearDestinationsForAllApps", "STORAGE_CreateSortColumnArrayFromListDesc",
        "STORAGE_CreateStorageItemFromPath_FullTrustCaller",
        "STORAGE_CreateStorageItemFromPath_FullTrustCaller_ForPackage",
        "STORAGE_CreateStorageItemFromPath_PartialTrustCaller",
        "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller",
        "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage",
        "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle",
        "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandleAndSecondaryStreamName",
        "STORAGE_CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage",
        "STORAGE_FillResultWithNullForKeys", "STORAGE_GetShellItemFromStorageItem",
        "STORAGE_GetSystemPersistedStorageItemList", "STORAGE_MakeDestinationItem",
        "STORAGE_PathIsEqualOrSubFolderOfKnownFolders", "STORAGE_SHAddToRecentDocsEx",
        "STORAGE_SHConfirmOperation", "STORAGE_SHGetPathFromMsUri", "STORAGE_SHValidateMSUri",
        "SendNotificationsForLibraryItem", "SerializeLinkToText", "StateRepoVerbsCache_Destroy",
        "StateRepoVerbsCache_GetContextMenuVerbs", "StateRepoVerbsCache_RebuildCacheAsync",
        "StorageItemHelpers_IsSupportedRemovablePath",
        "Storage_Internal_GetAccessListForPackage", "UnregisterChangeNotifications",
        "_CleanRecentDocs", "_PredictReasonableImpact",
    };
    const int n_all = (int)(sizeof(all_147) / sizeof(all_147[0]));
    CHECK(n_all == 147, "expected 147 names in table, got %d", n_all);
    for (int i = 0; i < n_all; i++)
        CHECK(GetProcAddress(h, all_147[i]) != NULL, "missing windows.storage export %s", all_147[i]);

    /* 2. Verify all 12 newly added ordinal mappings match their named exports */
    static const struct { WORD ord; const char *name; } ords[] = {
        { 5, "CreateStorageItemFromPath_FullTrustCaller" },
        { 6, "CreateStorageItemFromPath_FullTrustCaller_ForPackage" },
        { 7, "GatherProviderSettings" },
        { 8, "GetUserChoiceForUrl" },
        { 9, "PathContainedByManifestedKnownFolder_FullTrustCaller_ForPackage" },
        { 10, "RegisterChangeNotifications" },
        { 11, "UnregisterChangeNotifications" },
        { 925, "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage" },
        { 938, "GetCachedFileUpdateInformation" },
        { 942, "CreateStorageItemFromShellItem" },
        { 945, "GetInfoForFileInUse" },
        { 947, "CreateStorageProviderPropertyStore" },
    };
    for (size_t i = 0; i < sizeof(ords) / sizeof(ords[0]); i++) {
        FARPROC by_ord = GetProcAddress(h, MAKEINTRESOURCEA(ords[i].ord));
        FARPROC by_name = GetProcAddress(h, ords[i].name);
        CHECK(by_ord != NULL && by_ord == by_name, "ordinal #%u (%s) mismatch", ords[i].ord, ords[i].name);
    }

    /* 3. Group B: Global_WindowsStorage_* shared state */
    int *(WINAPI *pMaxIcons)(void) = (int *(WINAPI *)(void))(void *)GetProcAddress(h, "Global_WindowsStorage_MaxIcons");
    CRITICAL_SECTION *(WINAPI *pCsIcon)(void) = (CRITICAL_SECTION *(WINAPI *)(void))(void *)GetProcAddress(h, "Global_WindowsStorage_csIconCache");
    DWORD *(WINAPI *pTlsFlags)(void) = (DWORD *(WINAPI *)(void))(void *)GetProcAddress(h, "Global_WindowsStorage_tlsThreadFlags");
    ULONG *(WINAPI *pNextId)(void) = (ULONG *(WINAPI *)(void))(void *)GetProcAddress(h, "Global_WindowsStorage_ulNextID");
    CHECK(pMaxIcons && *pMaxIcons() == 500, "Global_WindowsStorage_MaxIcons != 500");
    CHECK(pNextId && *pNextId() >= 1, "Global_WindowsStorage_ulNextID < 1");
    if (pCsIcon) {
        CRITICAL_SECTION *cs = pCsIcon();
        CHECK(cs != NULL, "csIconCache NULL");
        if (cs) { EnterCriticalSection(cs); LeaveCriticalSection(cs); }
    }
    if (pTlsFlags) {
        DWORD *slot = pTlsFlags();
        CHECK(slot && *slot != TLS_OUT_OF_INDEXES, "tlsThreadFlags invalid TLS slot");
    }

    /* 4. Group C: COM factories & shell item array / enum */
    typedef HRESULT (WINAPI *ci3_t)(IUnknown *, const GUID *, void **);
    ci3_t pDesktop = (ci3_t)(void *)GetProcAddress(h, "CFSFolder_CreateFolder");
    ci3_t pEnumFiles = (ci3_t)(void *)GetProcAddress(h, "STORAGE_CEnumFiles_CreateInstance");
    typedef HRESULT (WINAPI *enum_si_t)(void *, const GUID *, void **);
    enum_si_t pEnumSI = (enum_si_t)(void *)GetProcAddress(h, "EnumShellItemsFromEnumFullIdList");
    void *desk = NULL;
    CHECK(pDesktop && pDesktop(NULL, &IID_IShellFolder_t, &desk) == S_OK && desk != NULL, "CFSFolder_CreateFolder failed");
    if (desk) ((IUnknown *)desk)->lpVtbl->Release((IUnknown *)desk);
    ci3_t pArrCreate = (ci3_t)(void *)GetProcAddress(h, "CShellItemArray_CreateInstance");
    typedef DWORD (WINAPI *selstate_t)(void *);
    selstate_t pSelState = (selstate_t)(void *)GetProcAddress(h, "GetSelectionStateFromItemArray");
    void *arrObj = NULL;
    CHECK(pArrCreate && pArrCreate(NULL, &IID_IShellItemArray_t, &arrObj) == S_OK && arrObj != NULL, "CShellItemArray_CreateInstance failed");
    if (arrObj) {
        void **avt = *(void ***)arrObj;
        DWORD cnt = 99;
        void *it0 = (void *)(uintptr_t)1, *en = NULL;
        CHECK(pSelState && pSelState(arrObj) == 0, "GetSelectionStateFromItemArray(empty) != 0");
        CHECK(((HRESULT (WINAPI *)(void *, DWORD *))avt[7])(arrObj, &cnt) == S_OK && cnt == 0, "IShellItemArray::GetCount != 0");
        CHECK(((HRESULT (WINAPI *)(void *, DWORD, void **))avt[8])(arrObj, 0, &it0) == E_INVALIDARG && it0 == NULL, "IShellItemArray::GetItemAt(0) != E_INVALIDARG");
        CHECK(((HRESULT (WINAPI *)(void *, void **))avt[9])(arrObj, &en) == S_OK && en != NULL, "IShellItemArray::EnumItems failed");
        if (en) ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
        ((IUnknown *)arrObj)->lpVtbl->Release((IUnknown *)arrObj);
    }
    void *ef = NULL;
    CHECK(pEnumFiles && pEnumFiles(NULL, &IID_IEnumIDList_t, &ef) == S_OK && ef != NULL, "STORAGE_CEnumFiles_CreateInstance failed");
    if (ef) {
        void *esi = NULL;
        CHECK(pEnumSI && pEnumSI(ef, &IID_IEnumShellItems_t, &esi) == S_OK && esi != NULL, "EnumShellItemsFromEnumFullIdList failed");
        if (esi) {
            void *got_item = NULL;
            ULONG fetched = 99;
            void **evt = *(void ***)esi;
            HRESULT hr = ((HRESULT (WINAPI *)(void *, ULONG, void **, ULONG *))evt[3])(esi, 1, &got_item, &fetched);
            CHECK(hr == S_FALSE && fetched == 0, "empty EnumShellItems Next != S_FALSE");
            ((IUnknown *)esi)->lpVtbl->Release((IUnknown *)esi);
        }
        ((IUnknown *)ef)->lpVtbl->Release((IUnknown *)ef);
    }

    /* 5. Group D: StorageItem + ShellItem round-trip + AccessList + Grants */
    WCHAR tmpDir[MAX_PATH] = {}, tmpFile[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmpDir);
    GetTempFileNameW(tmpDir, L"w11", 0, tmpFile);
    HANDLE hf = CreateFileW(tmpFile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp file failed: %lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello", 5, &wr, NULL);
        typedef HRESULT (WINAPI *gfd_h_t)(HANDLE, const WCHAR *, WIN32_FIND_DATAW *, SIZE_T);
        gfd_h_t pGetFdHandle = (gfd_h_t)(void *)GetProcAddress(h, "GetFindDataFromFileInformationByHandle");
        WIN32_FIND_DATAW fd = {};
        HRESULT hr = pGetFdHandle(hf, tmpFile, &fd, sizeof(fd));
        CHECK(hr == S_OK && fd.nFileSizeLow == 5 && fd.cFileName[0] != 0, "GetFindDataFromFileInformationByHandle failed: hr=0x%08lx sz=%lu", (unsigned long)hr, fd.nFileSizeLow);
        CHECK(pGetFdHandle(INVALID_HANDLE_VALUE, tmpFile, &fd, sizeof(fd)) == E_INVALIDARG, "GetFindDataFromFileInformationByHandle invalid handle");
        CloseHandle(hf);
    }

    typedef HRESULT (WINAPI *csip_t)(const WCHAR *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *gsi_t)(IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *csis_t)(void *, void *, const GUID *, void **);
    csip_t pCreateFromPath = (csip_t)(void *)GetProcAddress(h, "CreateStorageItemFromPath_FullTrustCaller");
    gsi_t pGetShellItem = (gsi_t)(void *)GetProcAddress(h, "STORAGE_GetShellItemFromStorageItem");
    csis_t pCreateFromSI = (csis_t)(void *)GetProcAddress(h, "CreateStorageItemFromShellItem");

    void *sitem = NULL;
    CHECK(pCreateFromPath(L"C:\\__definitely_does_not_exist_1162__", 0, &IID_IStorageItem_t, &sitem) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
          "missing file should return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)");
    HRESULT hr = pCreateFromPath(tmpFile, 0, &IID_IStorageItem_t, &sitem);
    CHECK(hr == S_OK && sitem != NULL, "CreateStorageItemFromPath_FullTrustCaller failed: 0x%08lx", (unsigned long)hr);
    if (sitem) {
        HMODULE hcb = LoadLibraryW(L"combase.dll");
        WinGetRawBuf_t pRaw = hcb ? (WinGetRawBuf_t)(void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer") : NULL;
        WinDeleteStr_t pDel = hcb ? (WinDeleteStr_t)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
        void **svt = *(void ***)sitem;
        HSTRING_T hpath = NULL;
        CHECK(((HRESULT (WINAPI *)(void *, HSTRING_T *))svt[12])(sitem, &hpath) == S_OK && hpath != NULL, "IStorageItem::get_Path failed");
        if (hpath && pRaw) {
            UINT32 len = 0;
            const WCHAR *buf = pRaw(hpath, &len);
            CHECK(buf && len > 0 && _wcsicmp(buf, tmpFile) == 0, "IStorageItem::get_Path mismatch");
        }
        if (hpath && pDel) pDel(hpath);
        uint8_t isFile = 0, isFolder = 1;
        CHECK(((HRESULT (WINAPI *)(void *, int, uint8_t *))svt[15])(sitem, 1, &isFile) == S_OK && isFile == 1, "IsOfType(File) != 1");
        CHECK(((HRESULT (WINAPI *)(void *, int, uint8_t *))svt[15])(sitem, 2, &isFolder) == S_OK && isFolder == 0, "IsOfType(Folder) != 0");

        /* Round-trip to IShellItem and back */
        void *shitem = NULL;
        hr = pGetShellItem((IUnknown *)sitem, &IID_IShellItem_t, &shitem);
        CHECK(hr == S_OK && shitem != NULL, "STORAGE_GetShellItemFromStorageItem failed: 0x%08lx", (unsigned long)hr);
        if (shitem) {
            void *sitem2 = NULL;
            hr = pCreateFromSI(shitem, NULL, &IID_IStorageItem_t, &sitem2);
            CHECK(hr == S_OK && sitem2 != NULL, "CreateStorageItemFromShellItem failed: 0x%08lx", (unsigned long)hr);
            if (sitem2) ((IUnknown *)sitem2)->lpVtbl->Release((IUnknown *)sitem2);

            /* CTaskAddDoc_Create */
            typedef HRESULT (WINAPI *task_t)(void *, const WCHAR *, const GUID *, void **);
            task_t pTask = (task_t)(void *)GetProcAddress(h, "CTaskAddDoc_Create");
            void *taskObj = NULL;
            CHECK(pTask && pTask(shitem, L"TestApp", &IID_IRunnableTask_t, &taskObj) == S_OK && taskObj != NULL, "CTaskAddDoc_Create failed");
            if (taskObj) {
                void **tvt = *(void ***)taskObj;
                CHECK(((HRESULT (WINAPI *)(void *))tvt[3])(taskObj) == S_OK, "IRunnableTask::Run failed");
                CHECK(((ULONG (WINAPI *)(void *))tvt[7])(taskObj) == 4, "IRunnableTask::IsRunning != FINISHED(4)");
                ((IUnknown *)taskObj)->lpVtbl->Release((IUnknown *)taskObj);
            }
            ((IUnknown *)shitem)->lpVtbl->Release((IUnknown *)shitem);
        }

        /* AccessList add/contains/remove */
        typedef HRESULT (WINAPI *getal_t)(const GUID *, void **);
        getal_t pGetAL = (getal_t)(void *)GetProcAddress(h, "GetSystemPersistedStorageItemList");
        void *al = NULL;
        CHECK(pGetAL && pGetAL(&IID_IStorageItemAccessList_t, &al) == S_OK && al != NULL, "GetSystemPersistedStorageItemList failed");
        if (al) {
            void **avt = *(void ***)al;
            HSTRING_T tok = NULL;
            CHECK(((HRESULT (WINAPI *)(void *, void *, HSTRING_T *))avt[6])(al, sitem, &tok) == S_OK && tok != NULL, "AccessList::Add failed");
            if (tok) {
                uint8_t has = 0;
                CHECK(((HRESULT (WINAPI *)(void *, HSTRING_T, uint8_t *))avt[17])(al, tok, &has) == S_OK && has == 1, "AccessList::ContainsItem != 1");
                CHECK(((HRESULT (WINAPI *)(void *, HSTRING_T))avt[16])(al, tok) == S_OK, "AccessList::Remove failed");
                CHECK(((HRESULT (WINAPI *)(void *, HSTRING_T, uint8_t *))avt[17])(al, tok, &has) == S_OK && has == 0, "AccessList::ContainsItem after remove != 0");
                if (pDel) pDel(tok);
            }
            ((IUnknown *)al)->lpVtbl->Release((IUnknown *)al);
        }

        if (hcb) FreeLibrary(hcb);
        ((IUnknown *)sitem)->lpVtbl->Release((IUnknown *)sitem);
    }

    /* Grants & Queries */
    typedef HRESULT (WINAPI *grant_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *qacc_t)(const WCHAR *, const WCHAR *, DWORD, BOOL *);
    grant_t pGrant = (grant_t)(void *)GetProcAddress(h, "GrantPathAccess_FullTrustCaller_ForPackage");
    qacc_t pQuery = (qacc_t)(void *)GetProcAddress(h, "QueryStorageAccess_FullTrustCaller_ForPackage");
    BOOL hasAcc = TRUE;
    CHECK(pQuery(L"C:\\Users\\test\\doc.txt", L"TestPkg_1162", 0, &hasAcc) == S_OK && hasAcc == FALSE, "ungranted path should be FALSE");
    CHECK(pGrant(L"C:\\Users\\test", L"TestPkg_1162", 1) == S_OK, "GrantPathAccess failed");
    CHECK(pQuery(L"C:\\Users\\test\\doc.txt", L"TestPkg_1162", 0, &hasAcc) == S_OK && hasAcc == TRUE, "granted subpath should be TRUE");

    /* 6. Group E: MS-URI, Rebase, KnownFolders, Junctions */
    typedef HRESULT (WINAPI *valuri_t)(const WCHAR *);
    typedef HRESULT (WINAPI *geturi_t)(const WCHAR *, const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *rebase_t)(const WCHAR *, const WCHAR *, WCHAR *, UINT);
    typedef HRESULT (WINAPI *is_kf_t)(const WCHAR *, const GUID *, UINT, BOOL *);
    valuri_t pValUri = (valuri_t)(void *)GetProcAddress(h, "STORAGE_SHValidateMSUri");
    geturi_t pGetUri = (geturi_t)(void *)GetProcAddress(h, "STORAGE_SHGetPathFromMsUri");
    rebase_t pRebase = (rebase_t)(void *)GetProcAddress(h, "RebaseOnDriveLetter");
    is_kf_t pIsKf = (is_kf_t)(void *)GetProcAddress(h, "STORAGE_PathIsEqualOrSubFolderOfKnownFolders");
    CHECK(pValUri(L"ms-appx:///assets/logo.png") == S_OK, "valid ms-appx URI failed");
    CHECK(pValUri(L"https://example.com") == E_INVALIDARG, "non-ms URI should fail with E_INVALIDARG");
    WCHAR *msPath = NULL;
    CHECK(pGetUri(L"ms-appdata:///local/sub/file.dat", NULL, &msPath) == S_OK && msPath != NULL, "SHGetPathFromMsUri failed");
    if (msPath) {
        BOOL match = FALSE;
        CHECK(pIsKf(msPath, &FOLDERID_LocalAppData_t, 1, &match) == S_OK && match == TRUE, "ms-appdata local path should match LocalAppData");
        CoTaskMemFree(msPath);
    }
    WCHAR rebased[64] = {};
    CHECK(pRebase(L"C:\\Games\\Foo", L"D:\\", rebased, 64) == S_OK && wcscmp(rebased, L"D:\\Games\\Foo") == 0, "RebaseOnDriveLetter mismatch");
    CHECK(pRebase(L"C:\\Games\\Foo", L"D:\\", rebased, 4) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "RebaseOnDriveLetter small buf");

    /* 7. Group F: SortColumnArray & SlowColumn */
    typedef struct { GUID fmtid; DWORD pid; int dir; } SC_T;
    typedef HRESULT (WINAPI *csca_t)(int, const SC_T *, UINT, const GUID *, void **);
    csca_t pCreateSort = (csca_t)(void *)GetProcAddress(h, "CreateSortColumnArray");
    SC_T cols[2] = { { IID_IShellItem_t, 10, 1 }, { IID_IPropertyStore_t, 20, -1 } };
    void *sca = NULL;
    CHECK(pCreateSort(1, cols, 2, &IID_ISortColumnArray_t, &sca) == S_OK && sca != NULL, "CreateSortColumnArray failed");
    if (sca) {
        void **svt = *(void ***)sca;
        UINT cnt = 0;
        SC_T got = {};
        int stype = 0;
        CHECK(((HRESULT (WINAPI *)(void *, UINT *))svt[3])(sca, &cnt) == S_OK && cnt == 2, "SortColumnArray::GetCount != 2");
        CHECK(((HRESULT (WINAPI *)(void *, UINT, SC_T *))svt[4])(sca, 1, &got) == S_OK && got.pid == 20 && got.dir == -1, "SortColumnArray::GetAt(1) mismatch");
        CHECK(((HRESULT (WINAPI *)(void *, UINT, SC_T *))svt[4])(sca, 2, &got) == E_INVALIDARG, "SortColumnArray::GetAt(OOB) != E_INVALIDARG");
        CHECK(((HRESULT (WINAPI *)(void *, int *))svt[5])(sca, &stype) == S_OK && stype == 1, "SortColumnArray::GetSortType != 1");
        ((IUnknown *)sca)->lpVtbl->Release((IUnknown *)sca);
    }

    /* 8. Group H: ChangeNotifications, ProviderSettings, Link Serialize/Deserialize, UndoText, Impact */
    typedef HRESULT (WINAPI *regcn_t)(HWND, DWORD, const void *, DWORD *);
    typedef HRESULT (WINAPI *unregcn_t)(DWORD);
    regcn_t pRegCn = (regcn_t)(void *)GetProcAddress(h, "RegisterChangeNotifications");
    unregcn_t pUnregCn = (unregcn_t)(void *)GetProcAddress(h, "UnregisterChangeNotifications");
    DWORD cookie = 0;
    CHECK(pRegCn(NULL, 0, NULL, &cookie) == S_OK && cookie != 0, "RegisterChangeNotifications failed");
    CHECK(pUnregCn(cookie) == S_OK, "UnregisterChangeNotifications(valid) failed");
    CHECK(pUnregCn(cookie) == E_INVALIDARG, "UnregisterChangeNotifications(double) != E_INVALIDARG");

    typedef HRESULT (WINAPI *apply_t)(const void *, DWORD);
    typedef HRESULT (WINAPI *gather_t)(DWORD, void **, DWORD *);
    apply_t pApply = (apply_t)(void *)GetProcAddress(h, "ApplyProviderSettings");
    gather_t pGather = (gather_t)(void *)GetProcAddress(h, "GatherProviderSettings");
    const char blob[] = "PS1162";
    void *outBlob = NULL;
    DWORD outCb = 0;
    CHECK(pApply(blob, sizeof(blob)) == S_OK, "ApplyProviderSettings failed");
    CHECK(pGather(0, &outBlob, &outCb) == S_OK && outBlob && outCb == sizeof(blob) && memcmp(outBlob, blob, sizeof(blob)) == 0,
          "GatherProviderSettings round-trip failed");
    if (outBlob) CoTaskMemFree(outBlob);

    typedef HRESULT (WINAPI *deser_t)(const WCHAR *, const GUID *, void **);
    typedef HRESULT (WINAPI *ser_t)(IUnknown *, WCHAR **);
    deser_t pDeser = (deser_t)(void *)GetProcAddress(h, "DeserializeTextToLink");
    ser_t pSer = (ser_t)(void *)GetProcAddress(h, "SerializeLinkToText");
    void *lnk = NULL;
    hr = pDeser(L"LNK1|C:\\Windows\\notepad.exe|-test", &IID_IShellLinkW_t, &lnk);
    CHECK(hr == S_OK && lnk != NULL, "DeserializeTextToLink failed: 0x%08lx", (unsigned long)hr);
    if (lnk) {
        WCHAR *txt = NULL;
        CHECK(pSer((IUnknown *)lnk, &txt) == S_OK && txt != NULL && wcsstr(txt, L"notepad.exe") != NULL, "SerializeLinkToText failed");
        if (txt) CoTaskMemFree(txt);
        ((IUnknown *)lnk)->lpVtbl->Release((IUnknown *)lnk);
    }

    typedef HRESULT (WINAPI *undo_t)(DWORD, WCHAR *, UINT);
    typedef HRESULT (WINAPI *imp_t)(const void *, UINT, DWORD *);
    undo_t pUndo = (undo_t)(void *)GetProcAddress(h, "GetFileUndoText");
    imp_t pImp = (imp_t)(void *)GetProcAddress(h, "_PredictReasonableImpact");
    WCHAR ubuf[32] = {};
    CHECK(pUndo(2, ubuf, 32) == S_OK && wcscmp(ubuf, L"Copy") == 0, "GetFileUndoText(2) != Copy");
    DWORD impact = 99;
    int dummy_ops[2] = { 1, 2 };
    CHECK(pImp(dummy_ops, 2, &impact) == S_OK && impact == 1, "_PredictReasonableImpact(2) != 1");
    CHECK(pImp(NULL, 5, &impact) == E_INVALIDARG, "_PredictReasonableImpact(NULL, 5) != E_INVALIDARG");

    DeleteFileW(tmpFile);
    FreeLibrary(h);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, wave1162_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_audiostate();
    test_windows_ui();
    test_msftedit();
    test_qmgr();
    test_windows_storage();
    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (failures == 0) {
        printf("WAVE_1162 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1162 FAILED (%d failures)\n", failures);
    return 1;
}
