/*
 * Topic 475: Wine-Impl Closure #3 verification suite.
 * Covers:
 *   1. windows.storage.dll (PE EAT walk of all 82 Wine-impl + plumbing + extra exports,
 *      ordinal lookup, functional shell/PIDL/path/known-folder round-trips, WinRT
 *      InMemoryRandomAccessStream & RandomAccessStreamReference activation & streams)
 *   2. icu.dll / icuuc.dll / icuin.dll (+18: UCNV callbacks x8, safeClone x3, varargs
 *      u_formatMessage*, u_parseMessage*, umsg_format/parse, utrace_format on x64 & i386)
 *   3. wsock32.dll (+17 + ordinals #1100-#1142: EnumProtocolsA/W, GetTypeByNameA/W,
 *      GetAddressByNameA/W, SetServiceA/W <-> GetServiceA/W, AcceptEx/GetAcceptExSockaddrs/
 *      TransmitFile/WSARecvEx, inet_network, getnetbyname, s_perror)
 *   4. shell32.dll (+3 SHExtractIconsW, SHGetFolderPathAndSubDirA/W + SHUpdateImageA/W,
 *      SHHandleUpdateImage, SHFindFiles upgrades)
 *   5. Stub burn: winusb (19), winmm (16), advpack (6)
 *
 * Prints "WINE_IMPL_475 OK" on success.
 */
#include <winsock2.h>
#include <windows.h>
#include <shlobj.h>
#include <mmsystem.h>
#include <stdio.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s (%s)\n", __LINE__, #cond, (msg)); fails++; } \
} while (0)

static jmp_buf g_cfs_jmp;
static volatile DWORD g_cfs_exc;
static LONG CALLBACK cfs_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_cfs_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_cfs_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD call_cfs_expect_av(HRESULT (WINAPI *fn)(void *, void *, void **), void *self, void *stream, void **out)
{
    g_cfs_exc = 0;
    void *vh = AddVectoredExceptionHandler(1, cfs_av_veh);
    if (!setjmp(g_cfs_jmp)) (void)fn(self, stream, out);
    RemoveVectoredExceptionHandler(vh);
    return g_cfs_exc;
}

static int eat_has_name(HMODULE mod, const char *target)
{
    const uint8_t *base = (const uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *n = (const char *)(base + names[i]);
        if (strcmp(n, target) == 0) return 1;
    }
    return 0;
}

static int eat_count_duplicates(HMODULE mod)
{
    const uint8_t *base = (const uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return -1;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    int dups = 0;
    for (DWORD i = 1; i < ed->NumberOfNames; i++) {
        const char *a = (const char *)(base + names[i - 1]);
        const char *b = (const char *)(base + names[i]);
        if (strcmp(a, b) == 0) dups++;
    }
    return dups;
}

/* ================================================================ 1. windows.storage.dll */

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_t);
typedef LPCWSTR (WINAPI *pWindowsGetStringRawBuffer)(HSTRING_t, UINT32 *);
typedef HRESULT (WINAPI *pDllGetActivationFactory)(HSTRING_t, void **);
typedef HRESULT (WINAPI *pDllGetClassObject)(const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *pDllCanUnloadNow)(void);

typedef struct IInspectable_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspectable_vtbl;

typedef struct IActivationFactory_vtbl {
    IInspectable_vtbl base;
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} IActivationFactory_vtbl;

typedef struct IRandomAccessStream_vtbl {
    IInspectable_vtbl base;
    HRESULT (WINAPI *get_Size)(void *, UINT64 *);
    HRESULT (WINAPI *put_Size)(void *, UINT64);
    HRESULT (WINAPI *GetInputStreamAt)(void *, UINT64, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(void *, UINT64, void **);
    HRESULT (WINAPI *get_Position)(void *, UINT64 *);
    HRESULT (WINAPI *Seek)(void *, UINT64);
    HRESULT (WINAPI *CloneStream)(void *, void **);
    HRESULT (WINAPI *get_CanRead)(void *, unsigned char *);
    HRESULT (WINAPI *get_CanWrite)(void *, unsigned char *);
} IRandomAccessStream_vtbl;

typedef struct IRandomAccessStreamReferenceStatics_vtbl {
    IInspectable_vtbl base;
    HRESULT (WINAPI *CreateFromFile)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(void *, void *, void **);
} IRandomAccessStreamReferenceStatics_vtbl;

typedef struct IRandomAccessStreamReference_vtbl {
    IInspectable_vtbl base;
    HRESULT (WINAPI *OpenReadAsync)(void *, void **);
} IRandomAccessStreamReference_vtbl;

typedef struct IAsyncOp_vtbl {
    IInspectable_vtbl base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOp_vtbl;

typedef struct IContentTypeProvider_vtbl {
    IInspectable_vtbl base;
    HRESULT (WINAPI *get_ContentType)(void *, HSTRING_t *);
} IContentTypeProvider_vtbl;

static const GUID kIID_IUnknown_t = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IRas = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const GUID kIID_IRasWithCT = { 0xcc254827, 0x4b3d, 0x438f, { 0x92, 0x32, 0x10, 0xc7, 0x6b, 0xc7, 0xe0, 0x38 } };
static const GUID kIID_IRasRefStatics = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64 } };
static const GUID kIID_IContentType = { 0x97d098a5, 0x3b99, 0x4de9, { 0x88, 0xa5, 0xe1, 0x1d, 0x2f, 0x50, 0xc7, 0x95 } };
static const GUID kFOLDERID_Docs = { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } };

static void test_windows_storage(void)
{
    HMODULE ws = LoadLibraryW(L"windows.storage.dll");
    CHECK(ws != NULL, "LoadLibraryW(windows.storage.dll)");
    if (!ws) return;
    CHECK(eat_count_duplicates(ws) == 0, "windows.storage EAT 0 duplicates");

    static const char *const k82[] = {
        "SHChangeNotifyRegister", "SHChangeNotifyDeregister", "ILSaveToStream", "SHILCreateFromPath",
        "IsLFNDriveW", "SHGetSetSettings", "SHCreateStdEnumFmtEtc", "PathYetAnotherMakeUniqueName",
        "SHFindFiles", "SHRestricted", "SHCLSIDFromString", "SHChangeNotification_Lock",
        "SHChangeNotification_Unlock", "IsUserAnAdmin", "DragQueryFileW", "ILAppendID",
        "ILClone", "ILCloneFirst", "ILCombine", "ILFindChild", "ILFindLastID", "ILFree",
        "ILGetNext", "ILGetSize", "ILIsEqual", "ILIsParent", "ILRemoveLastID",
        "PathCleanupSpec", "PathIsExe", "PathMakeUniqueName", "SHAssocEnumHandlers",
        "SHAssocEnumHandlersForProtocolByApplication", "SHBindToFolderIDListParent",
        "SHBindToObject", "SHBindToParent", "SHChangeNotify", "SHCreateAssociationRegistration",
        "SHCreateDataObject", "SHCreateDirectory", "SHCreateDirectoryExA", "SHCreateDirectoryExW",
        "SHCreateItemFromIDList", "SHCreateItemFromParsingName", "SHCreateItemFromRelativeName",
        "SHCreateItemInKnownFolder", "SHCreateItemWithParent", "SHCreateShellItemArray",
        "SHCreateShellItemArrayFromDataObject", "SHCreateShellItemArrayFromIDLists",
        "SHCreateShellItemArrayFromShellItem", "SHFlushSFCache", "SHGetDesktopFolder",
        "SHGetFileInfoW", "SHGetFolderLocation", "SHGetFolderPathA", "SHGetFolderPathAndSubDirA",
        "SHGetFolderPathAndSubDirW", "SHGetFolderPathEx", "SHGetFolderPathW",
        "SHGetIDListFromObject", "SHGetInstanceExplorer", "SHGetItemFromObject",
        "SHGetKnownFolderIDList", "SHGetKnownFolderItem", "SHGetKnownFolderPath",
        "SHGetNameFromIDList", "SHGetPathFromIDListEx", "SHGetPathFromIDListW",
        "SHGetSpecialFolderLocation", "SHGetSpecialFolderPathA", "SHGetSpecialFolderPathW",
        "SHGetStockIconInfo", "SHHandleUpdateImage", "SHOpenFolderAndSelectItems",
        "SHParseDisplayName", "SHSetLocalizedName", "SHSetTemporaryPropertyForItem",
        "SHUpdateImageA", "SHUpdateImageW", "ShellExecuteA", "ShellExecuteExW", "ShellExecuteW",
        "DllGetActivationFactory", "DllGetClassObject", "DllCanUnloadNow",
        "SHKnownFolderFromCSIDL", "SHKnownFolderToCSIDL", "SHTestTokenMembership",
        "GetFindDataForPath", "CreateVolatilePropertyStore", "SHChangeNotifySuspendResume",
        "GetThreadFlags", "SetThreadFlags",
    };
    for (size_t i = 0; i < sizeof(k82) / sizeof(k82[0]); i++) {
        CHECK(eat_has_name(ws, k82[i]), k82[i]);
        CHECK(GetProcAddress(ws, k82[i]) != NULL, k82[i]);
    }
    /* Ordinals #75, #245, #680, #846, #943, #946 (M1) */
    CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(680)) != NULL, "ws ordinal 680 IsUserAnAdmin");
    CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(75)) != NULL, "ws ordinal 75 PathYetAnotherMakeUniqueName");
    CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(245)) != NULL, "ws ordinal 245 SHTestTokenMembership");
    CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(846)) != NULL, "ws ordinal 846 ILLoadFromStreamEx");
    CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(943)) != NULL, "ws ordinal 943 CreateExtrinsicPropertyStore");
    CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(946)) != NULL, "ws ordinal 946 SHChangeNotifySuspendResume");

    /* ILSaveToStream + ILLoadFromStreamEx round-trip (H5) */
    {
        typedef HRESULT (WINAPI *pILSave)(IStream *, const void *);
        typedef HRESULT (WINAPI *pILLoad)(IStream *, void **);
        typedef BOOL (WINAPI *pILEq)(const void *, const void *);
        typedef void (WINAPI *pILFree)(void *);
        typedef HRESULT (WINAPI *pSHGetKFIDL)(const GUID *, DWORD, HANDLE, void **);
        pILSave fnSave = (pILSave)GetProcAddress(ws, "ILSaveToStream");
        pILLoad fnLoad = (pILLoad)GetProcAddress(ws, "ILLoadFromStreamEx");
        pILEq fnEq = (pILEq)GetProcAddress(ws, "ILIsEqual");
        pILFree fnFree = (pILFree)GetProcAddress(ws, "ILFree");
        pSHGetKFIDL fnKFIDL = (pSHGetKFIDL)GetProcAddress(ws, "SHGetKnownFolderIDList");
        void *origPidl = NULL, *loadedPidl = NULL;
        IStream *stm = NULL;
        if (fnSave && fnLoad && fnEq && fnFree && fnKFIDL &&
            fnKFIDL(&kFOLDERID_Docs, 0, NULL, &origPidl) == S_OK && origPidl &&
            CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
            CHECK(fnSave(stm, origPidl) == S_OK, "ILSaveToStream");
            LARGE_INTEGER zero = {{0, 0}};
            stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, NULL);
            CHECK(fnLoad(stm, &loadedPidl) == S_OK && loadedPidl != NULL, "ILLoadFromStreamEx roundtrip");
            if (loadedPidl) {
                CHECK(fnEq(origPidl, loadedPidl) == TRUE, "ILLoadFromStreamEx ILIsEqual");
                fnFree(loadedPidl);
            }
            stm->lpVtbl->Release(stm);
            fnFree(origPidl);
        }
    }

    /* Functional calls through windows.storage.dll */
    typedef HRESULT (WINAPI *pSHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, PWSTR *);
    pSHGetKnownFolderPath fnKF = (pSHGetKnownFolderPath)GetProcAddress(ws, "SHGetKnownFolderPath");
    PWSTR kfPath = NULL;
    CHECK(fnKF && fnKF(&kFOLDERID_Docs, 0, NULL, &kfPath) == S_OK && kfPath && kfPath[0], "ws SHGetKnownFolderPath");
    if (kfPath) CoTaskMemFree(kfPath);

    typedef BOOL (WINAPI *pPathIsExe)(LPCWSTR);
    pPathIsExe fnExe = (pPathIsExe)GetProcAddress(ws, "PathIsExe");
    CHECK(fnExe && fnExe(L"C:\\test\\game.exe") == TRUE, "ws PathIsExe(.exe)");
    CHECK(fnExe && fnExe(L"C:\\test\\readme.txt") == FALSE, "ws PathIsExe(.txt)");

    typedef HRESULT (WINAPI *pFromCsidl)(int, GUID *);
    typedef HRESULT (WINAPI *pToCsidl)(const GUID *, int *);
    pFromCsidl fnFC = (pFromCsidl)GetProcAddress(ws, "SHKnownFolderFromCSIDL");
    pToCsidl fnTC = (pToCsidl)GetProcAddress(ws, "SHKnownFolderToCSIDL");
    GUID kfOut = {0};
    int csidlOut = -1;
    CHECK(fnFC && fnFC(CSIDL_APPDATA, &kfOut) == S_OK, "SHKnownFolderFromCSIDL(APPDATA)");
    CHECK(fnTC && fnTC(&kfOut, &csidlOut) == S_OK && csidlOut == CSIDL_APPDATA, "SHKnownFolderToCSIDL roundtrip");
    CHECK(fnFC(CSIDL_APPDATA, NULL) == E_POINTER, "SHKnownFolderFromCSIDL NULL");
    CHECK(fnTC(NULL, &csidlOut) == E_INVALIDARG, "SHKnownFolderToCSIDL NULL");

    typedef DWORD (WINAPI *pGetTF)(DWORD);
    typedef void (WINAPI *pSetTF)(DWORD, DWORD);
    pGetTF fnGTF = (pGetTF)GetProcAddress(ws, "GetThreadFlags");
    pSetTF fnSTF = (pSetTF)GetProcAddress(ws, "SetThreadFlags");
    if (fnGTF && fnSTF) {
        fnSTF(0xFF, 0x5A);
        CHECK(fnGTF(0xFF) == 0x5A, "SetThreadFlags/GetThreadFlags");
    }

    /* WinRT DllGetActivationFactory: InMemoryRandomAccessStream + RandomAccessStreamReference */
    HMODULE combase = LoadLibraryA("combase.dll");
    pWindowsCreateString fnWCS = combase ? (pWindowsCreateString)GetProcAddress(combase, "WindowsCreateString") : NULL;
    pWindowsDeleteString fnWDS = combase ? (pWindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString") : NULL;
    pWindowsGetStringRawBuffer fnWGRB = combase ? (pWindowsGetStringRawBuffer)GetProcAddress(combase, "WindowsGetStringRawBuffer") : NULL;
    pDllGetActivationFactory fnAF = (pDllGetActivationFactory)GetProcAddress(ws, "DllGetActivationFactory");
    pDllGetClassObject fnGCO = (pDllGetClassObject)GetProcAddress(ws, "DllGetClassObject");
    CHECK(fnAF && fnAF(NULL, NULL) == E_POINTER, "DllGetActivationFactory NULL out");
    CHECK(fnGCO && fnGCO(NULL, NULL, NULL) == E_POINTER, "DllGetClassObject NULL out");
    if (fnWCS && fnWDS && fnWGRB && fnAF) {
        HSTRING_t hs = NULL;
        void *fact = NULL;
        const WCHAR *sInMem = L"Windows.Storage.Streams.InMemoryRandomAccessStream";
        CHECK(fnWCS(sInMem, (UINT32)wcslen(sInMem), &hs) == S_OK, "create InMemRAS hstring");
        CHECK(fnAF(hs, &fact) == S_OK && fact != NULL, "DllGetActivationFactory InMemoryRandomAccessStream");
        fnWDS(hs);
        if (fact) {
            IActivationFactory_vtbl *fv = *(IActivationFactory_vtbl **)fact;
            void *inst = NULL;
            CHECK(fv->ActivateInstance(fact, &inst) == S_OK && inst != NULL, "ActivateInstance InMemoryRandomAccessStream");
            if (inst) {
                void *ras = NULL;
                IInspectable_vtbl *iv = *(IInspectable_vtbl **)inst;
                HSTRING_t clsName = NULL;
                CHECK(iv->GetRuntimeClassName(inst, &clsName) == S_OK && clsName, "InMemRAS GetRuntimeClassName");
                if (clsName) {
                    UINT32 clen = 0;
                    LPCWSTR cs = fnWGRB(clsName, &clen);
                    CHECK(cs && wcscmp(cs, L"Windows.Storage.Streams.InMemoryRandomAccessStream") == 0, "InMemRAS exact class name (L2)");
                    fnWDS(clsName);
                }
                CHECK(iv->QueryInterface(inst, (const GUID *)(uintptr_t)0x10, &ras) == E_INVALIDARG, "InMemRAS QI bad iid (H4)");
                CHECK(iv->QueryInterface(inst, &kIID_IRas, &ras) == S_OK && ras != NULL, "QI IRandomAccessStream");
                if (ras) {
                    IRandomAccessStream_vtbl *rv = *(IRandomAccessStream_vtbl **)ras;
                    unsigned char canR = 0, canW = 0;
                    UINT64 sz = 99;
                    CHECK(rv->get_CanRead(ras, &canR) == S_OK && canR == 1, "InMemRAS CanRead");
                    CHECK(rv->get_CanWrite(ras, &canW) == S_OK && canW == 1, "InMemRAS CanWrite");
                    CHECK(rv->get_Size(ras, &sz) == S_OK && sz == 0, "InMemRAS initial Size==0");

                    /* Now wrap in RandomAccessStreamReference via statics */
                    HSTRING_t hsRef = NULL;
                    void *refFact = NULL;
                    const WCHAR *sRef = L"Windows.Storage.Streams.RandomAccessStreamReference";
                    CHECK(fnWCS(sRef, (UINT32)wcslen(sRef), &hsRef) == S_OK, "create RasRef hstring");
                    CHECK(fnAF(hsRef, &refFact) == S_OK && refFact != NULL, "DllGetActivationFactory RasRef");
                    fnWDS(hsRef);
                    if (refFact) {
                        void *statics = NULL;
                        IInspectable_vtbl *rfv = *(IInspectable_vtbl **)refFact;
                        CHECK(rfv->QueryInterface(refFact, &kIID_IRasRefStatics, &statics) == S_OK && statics, "QI RasRefStatics");
                        if (statics) {
                            IRandomAccessStreamReferenceStatics_vtbl *sv = *(IRandomAccessStreamReferenceStatics_vtbl **)statics;
                            void *refObj = (void *)(uintptr_t)1;
                            /* Win11 26100 (run18/p27_sweep269:58-60, W19-82): NULL -> E_POINTER, unreadable 0x10 -> C0000005 with *out zeroed */
                            CHECK(sv->CreateFromStream(statics, NULL, &refObj) == E_POINTER && !refObj, "CreateFromStream NULL stream -> E_POINTER");
                            refObj = (void *)(uintptr_t)1;
                            CHECK(call_cfs_expect_av(sv->CreateFromStream, statics, (void *)(uintptr_t)0x10, &refObj) == EXCEPTION_ACCESS_VIOLATION && !refObj,
                                  "CreateFromStream bad stream ptr -> C0000005 (W19-82)");
                            CHECK(sv->CreateFromStream(statics, ras, &refObj) == S_OK && refObj, "CreateFromStream");
                            if (refObj) {
                                IRandomAccessStreamReference_vtbl *refv = *(IRandomAccessStreamReference_vtbl **)refObj;
                                void *op = NULL;
                                CHECK(refv->OpenReadAsync(refObj, &op) == S_OK && op, "OpenReadAsync");
                                if (op) {
                                    IAsyncOp_vtbl *opv = *(IAsyncOp_vtbl **)op;
                                    CHECK(opv->put_Completed(op, (void *)(uintptr_t)0x10) == E_INVALIDARG, "put_Completed bad handler (H4)");
                                    void *res = NULL;
                                    CHECK(opv->GetResults(op, &res) == S_OK && res, "OpenReadAsync GetResults");
                                    if (res) {
                                        void *ctp = NULL, *ras2 = NULL, *unk1 = NULL, *unk2 = NULL, *ctp2 = NULL, *ctBack = NULL;
                                        IInspectable_vtbl *resv = *(IInspectable_vtbl **)res;
                                        /* H3: COM Identity, Symmetry, Transitivity on RasWithContentTypeObj */
                                        CHECK(resv->QueryInterface(res, &kIID_IUnknown_t, &unk1) == S_OK && unk1, "RasWithCT QI IUnknown");
                                        CHECK(resv->QueryInterface(res, &kIID_IRas, &ras2) == S_OK && ras2, "RasWithCT QI IRas");
                                        if (ras2) {
                                            IInspectable_vtbl *r2v = *(IInspectable_vtbl **)ras2;
                                            CHECK(r2v->QueryInterface(ras2, &kIID_IUnknown_t, &unk2) == S_OK && unk2 == unk1, "RasWithCT COM identity (H3)");
                                            CHECK(r2v->QueryInterface(ras2, &kIID_IContentType, &ctp2) == S_OK && ctp2, "RasWithCT COM transitivity (H3)");
                                            if (ctp2) {
                                                IInspectable_vtbl *c2v = *(IInspectable_vtbl **)ctp2;
                                                CHECK(c2v->QueryInterface(ctp2, &kIID_IRasWithCT, &ctBack) == S_OK && ctBack == unk1, "RasWithCT COM symmetry (H3)");
                                                if (ctBack) (*(IInspectable_vtbl **)ctBack)->Release(ctBack);
                                                c2v->Release(ctp2);
                                            }
                                            if (unk2) (*(IInspectable_vtbl **)unk2)->Release(unk2);
                                            r2v->Release(ras2);
                                        }
                                        if (unk1) (*(IInspectable_vtbl **)unk1)->Release(unk1);
                                        CHECK(resv->QueryInterface(res, &kIID_IContentType, &ctp) == S_OK && ctp, "QI IContentTypeProvider");
                                        if (ctp) {
                                            IContentTypeProvider_vtbl *ctv = *(IContentTypeProvider_vtbl **)ctp;
                                            HSTRING_t ct = NULL;
                                            CHECK(ctv->get_ContentType(ctp, &ct) == S_OK && ct, "get_ContentType");
                                            if (ct) {
                                                UINT32 clen = 0;
                                                LPCWSTR cs = fnWGRB(ct, &clen);
                                                CHECK(cs && clen > 0, "ContentType non-empty");
                                                fnWDS(ct);
                                            }
                                            ctv->base.Release(ctp);
                                        }
                                        resv->Release(res);
                                    }
                                    opv->base.Release(op);
                                }
                                refv->base.Release(refObj);
                            }
                            sv->base.Release(statics);
                        }
                        rfv->Release(refFact);
                    }
                    rv->base.Release(ras);
                }
                iv->Release(inst);
            }
            fv->base.Release(fact);
        }
    }
}

/* ================================================================ 2. ICU (+18) */

typedef int32_t UErrorCode_t;
typedef struct { int32_t line, offset; WCHAR preContext[16], postContext[16]; } UParseError_t;

static void test_icu_18(void)
{
    HMODULE icu = LoadLibraryA("icu.dll");
    HMODULE icuuc = LoadLibraryA("icuuc.dll");
    HMODULE icuin = LoadLibraryA("icuin.dll");
    CHECK(icu && icuuc && icuin, "LoadLibrary icu/icuuc/icuin");
    if (!icu || !icuuc || !icuin) return;
    CHECK(eat_count_duplicates(icu) == 0, "icu EAT 0 duplicates");
    CHECK(eat_count_duplicates(icuuc) == 0, "icuuc EAT 0 duplicates");
    CHECK(eat_count_duplicates(icuin) == 0, "icuin EAT 0 duplicates");

    static const char *const kUc11[] = {
        "UCNV_FROM_U_CALLBACK_ESCAPE", "UCNV_FROM_U_CALLBACK_SKIP",
        "UCNV_FROM_U_CALLBACK_STOP", "UCNV_FROM_U_CALLBACK_SUBSTITUTE",
        "UCNV_TO_U_CALLBACK_ESCAPE", "UCNV_TO_U_CALLBACK_SKIP",
        "UCNV_TO_U_CALLBACK_STOP", "UCNV_TO_U_CALLBACK_SUBSTITUTE",
        "ubrk_safeClone", "ucnv_safeClone", "utrace_format",
    };
    static const char *const kIn7[] = {
        "ucol_safeClone", "u_formatMessage", "u_formatMessageWithError",
        "u_parseMessage", "u_parseMessageWithError", "umsg_format", "umsg_parse",
    };
    for (size_t i = 0; i < sizeof(kUc11) / sizeof(kUc11[0]); i++) {
        CHECK(eat_has_name(icu, kUc11[i]) && GetProcAddress(icu, kUc11[i]), kUc11[i]);
        CHECK(eat_has_name(icuuc, kUc11[i]) && GetProcAddress(icuuc, kUc11[i]), kUc11[i]);
    }
    for (size_t i = 0; i < sizeof(kIn7) / sizeof(kIn7[0]); i++) {
        CHECK(eat_has_name(icu, kIn7[i]) && GetProcAddress(icu, kIn7[i]), kIn7[i]);
        CHECK(eat_has_name(icuin, kIn7[i]) && GetProcAddress(icuin, kIn7[i]), kIn7[i]);
    }

    /* Variadic u_formatMessage / u_formatMessageWithError / u_parseMessage* */
    typedef int32_t (__cdecl *pUFormatMsg)(const char *, const WCHAR *, int32_t, WCHAR *, int32_t, UErrorCode_t *, ...);
    typedef int32_t (__cdecl *pUFormatMsgErr)(const char *, const WCHAR *, int32_t, WCHAR *, int32_t, UParseError_t *, UErrorCode_t *, ...);
    typedef void (__cdecl *pUParseMsg)(const char *, const WCHAR *, int32_t, const WCHAR *, int32_t, UErrorCode_t *, ...);
    typedef void (__cdecl *pUParseMsgErr)(const char *, const WCHAR *, int32_t, const WCHAR *, int32_t, UParseError_t *, UErrorCode_t *, ...);
    typedef void *(__cdecl *pUmsgOpen)(const WCHAR *, int32_t, const char *, UParseError_t *, UErrorCode_t *);
    typedef void (__cdecl *pUmsgClose)(void *);
    typedef int32_t (__cdecl *pUmsgFormat)(const void *, WCHAR *, int32_t, UErrorCode_t *, ...);
    typedef void (__cdecl *pUmsgParse)(const void *, const WCHAR *, int32_t, int32_t *, UErrorCode_t *, ...);
    typedef int32_t (__cdecl *pUtraceFormat)(char *, int32_t, int32_t, const char *, ...);

    pUFormatMsg fnFmt = (pUFormatMsg)GetProcAddress(icu, "u_formatMessage");
    pUFormatMsgErr fnFmtErr = (pUFormatMsgErr)GetProcAddress(icu, "u_formatMessageWithError");
    pUParseMsg fnParse = (pUParseMsg)GetProcAddress(icu, "u_parseMessage");
    pUParseMsgErr fnParseErr = (pUParseMsgErr)GetProcAddress(icu, "u_parseMessageWithError");
    pUmsgOpen fnMOpen = (pUmsgOpen)GetProcAddress(icu, "umsg_open");
    pUmsgClose fnMClose = (pUmsgClose)GetProcAddress(icu, "umsg_close");
    pUmsgFormat fnMFmt = (pUmsgFormat)GetProcAddress(icu, "umsg_format");
    pUmsgParse fnMParse = (pUmsgParse)GetProcAddress(icu, "umsg_parse");
    pUtraceFormat fnTrace = (pUtraceFormat)GetProcAddress(icu, "utrace_format");

    WCHAR out[128] = {0};
    UErrorCode_t st = 0;
    int32_t n = fnFmt("en_US", L"Hello {0}, count={1,number,integer}", -1, out, 128, &st, L"Titania", (int32_t)42);
    CHECK(st <= 0 && n > 0 && wcscmp(out, L"Hello Titania, count=42") == 0, "u_formatMessage");

    UParseError_t pe = {0};
    st = 0;
    n = fnFmtErr("en_US", L"val={0,number,integer}", -1, out, 128, &pe, &st, (int32_t)77);
    CHECK(st <= 0 && n > 0 && wcscmp(out, L"val=77") == 0, "u_formatMessageWithError");

    int32_t parsed = 0;
    st = 0;
    fnParse("en_US", L"val={0,number,integer}", -1, L"val=123", -1, &st, &parsed);
    CHECK(st <= 0 && parsed == 123, "u_parseMessage");

    parsed = 0;
    st = 0;
    fnParseErr("en_US", L"val={0,number,integer}", -1, L"val=456", -1, &pe, &st, &parsed);
    CHECK(st <= 0 && parsed == 456, "u_parseMessageWithError");

    st = 0;
    void *mf = fnMOpen(L"num={0,number,integer}", -1, "en_US", &pe, &st);
    CHECK(st <= 0 && mf != NULL, "umsg_open");
    if (mf) {
        st = 0;
        n = fnMFmt(mf, out, 128, &st, (int32_t)99);
        CHECK(st <= 0 && wcscmp(out, L"num=99") == 0, "umsg_format");
        int32_t cnt = 0;
        parsed = 0;
        st = 0;
        fnMParse(mf, L"num=321", -1, &cnt, &st, &parsed);
        CHECK(st <= 0 && cnt == 1 && parsed == 321, "umsg_parse");
        fnMClose(mf);
    }

    char tbuf[128] = {0};
    int32_t tn = fnTrace(tbuf, sizeof(tbuf), 0, "tag=%s num=%d", "icu", 475);
    CHECK(tn > 0 && strstr(tbuf, "tag=icu") != NULL, "utrace_format");

    /* M5: choice nested placeholder on x64 & i386 */
    st = 0;
    out[0] = 0;
    n = fnFmt("en_US", L"{0,choice,0#none {1}|1#some {1}}", -1, out, 128, &st, (double)1.0, L"OK");
    CHECK(st <= 0 && n > 0 && wcscmp(out, L"some OK") == 0, "u_formatMessage choice nested placeholder (M5)");

    /* H1: guard-page tail probe for pattern and utrace_format fmt */
    {
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (gp) {
            DWORD oldp = 0;
            VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *badPat = (WCHAR *)(gp + 4096 - sizeof(WCHAR));
            badPat[0] = L'A';
            st = 0;
            fnFmt("en_US", badPat, 4, out, 128, &st);
            CHECK(st > 0, "u_formatMessage bad pattern length crosses guard page (H1)");
            char *badFmt = (char *)(gp + 4096 - 4);
            memset(badFmt, 'x', 4);
            CHECK(fnTrace(tbuf, sizeof(tbuf), 0, badFmt) == 0, "utrace_format unterminated fmt at guard page (H1)");
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    /* UCNV callbacks + ucnv_safeClone */
    typedef void *(__cdecl *pUcnvOpen)(const char *, UErrorCode_t *);
    typedef void (__cdecl *pUcnvClose)(void *);
    typedef void (__cdecl *pUcnvSetFrom)(void *, void *, const void *, void **, const void **, UErrorCode_t *);
    typedef void (__cdecl *pUcnvGetFrom)(const void *, void **, const void **);
    typedef void *(__cdecl *pUcnvSafeClone)(const void *, void *, int32_t *, UErrorCode_t *);
    pUcnvOpen fnCnvOpen = (pUcnvOpen)GetProcAddress(icuuc, "ucnv_open");
    pUcnvClose fnCnvClose = (pUcnvClose)GetProcAddress(icuuc, "ucnv_close");
    pUcnvSetFrom fnSetFrom = (pUcnvSetFrom)GetProcAddress(icuuc, "ucnv_setFromUCallBack");
    pUcnvGetFrom fnGetFrom = (pUcnvGetFrom)GetProcAddress(icuuc, "ucnv_getFromUCallBack");
    pUcnvSafeClone fnCnvClone = (pUcnvSafeClone)GetProcAddress(icuuc, "ucnv_safeClone");
    void *cbSkip = (void *)GetProcAddress(icuuc, "UCNV_FROM_U_CALLBACK_SKIP");

    st = 0;
    void *cnv = fnCnvOpen("UTF-8", &st);
    CHECK(st <= 0 && cnv != NULL, "ucnv_open");
    if (cnv) {
        void *oldAct = NULL;
        const void *oldCtx = NULL;
        st = 0;
        fnSetFrom(cnv, cbSkip, NULL, &oldAct, &oldCtx, &st);
        CHECK(st <= 0, "ucnv_setFromUCallBack(SKIP)");
        void *curAct = NULL;
        const void *curCtx = NULL;
        fnGetFrom(cnv, &curAct, &curCtx);
        CHECK(curAct == cbSkip, "ucnv_getFromUCallBack identity");
        int32_t sz = 0;
        st = 0;
        fnCnvClone(cnv, NULL, &sz, &st);
        CHECK(sz > 0, "ucnv_safeClone size query");
        st = 0;
        void *cl = fnCnvClone(cnv, NULL, NULL, &st);
        CHECK(st <= 0 && cl != NULL, "ucnv_safeClone heap clone");
        if (cl) fnCnvClose(cl);
        fnCnvClose(cnv);
    }

    /* ucol_safeClone + ubrk_safeClone */
    typedef void *(__cdecl *pUcolOpen)(const char *, UErrorCode_t *);
    typedef void (__cdecl *pUcolClose)(void *);
    typedef void *(__cdecl *pUcolSafeClone)(const void *, void *, int32_t *, UErrorCode_t *);
    pUcolOpen fnColOpen = (pUcolOpen)GetProcAddress(icuin, "ucol_open");
    pUcolClose fnColClose = (pUcolClose)GetProcAddress(icuin, "ucol_close");
    pUcolSafeClone fnColClone = (pUcolSafeClone)GetProcAddress(icuin, "ucol_safeClone");
    st = 0;
    void *col = fnColOpen("en_US", &st);
    CHECK(st <= 0 && col != NULL, "ucol_open");
    if (col) {
        st = 0;
        void *cl = fnColClone(col, NULL, NULL, &st);
        CHECK(st <= 0 && cl != NULL, "ucol_safeClone");
        if (cl) fnColClose(cl);
        fnColClose(col);
    }

    typedef void *(__cdecl *pUbrkOpen)(int, const char *, const WCHAR *, int32_t, UErrorCode_t *);
    typedef void (__cdecl *pUbrkClose)(void *);
    typedef void *(__cdecl *pUbrkSafeClone)(const void *, void *, int32_t *, UErrorCode_t *);
    pUbrkOpen fnBrkOpen = (pUbrkOpen)GetProcAddress(icuuc, "ubrk_open");
    pUbrkClose fnBrkClose = (pUbrkClose)GetProcAddress(icuuc, "ubrk_close");
    pUbrkSafeClone fnBrkClone = (pUbrkSafeClone)GetProcAddress(icuuc, "ubrk_safeClone");
    st = 0;
    void *brk = fnBrkOpen(1 /* UBRK_WORD */, "en_US", L"hello world", -1, &st);
    CHECK(st <= 0 && brk != NULL, "ubrk_open");
    if (brk) {
        st = 0;
        void *cl = fnBrkClone(brk, NULL, NULL, &st);
        CHECK(st <= 0 && cl != NULL, "ubrk_safeClone");
        if (cl) fnBrkClose(cl);
        fnBrkClose(brk);
    }
}

/* ================================================================ 3. wsock32.dll (+17) */

typedef struct { ULONG cbSize; BYTE *pBlobData; } WS_BLOB_T;
typedef struct {
    GUID *lpServiceType;
    void *lpServiceName;
    void *lpComment;
    void *lpLocale;
    DWORD dwDisplayHint, dwVersion, dwTime;
    void *lpMachineName;
    void *lpServiceAddress;
    WS_BLOB_T ServiceSpecificInfo;
} WS_SERVICE_INFO_T;
typedef struct { DWORD dwNameSpace; WS_SERVICE_INFO_T ServiceInfo; } WS_NS_SERVICE_INFO_T;

static void test_wsock32(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE ws = LoadLibraryA("wsock32.dll");
    CHECK(ws != NULL, "LoadLibraryA(wsock32.dll)");
    if (!ws) return;
    CHECK(eat_count_duplicates(ws) == 0, "wsock32 EAT 0 duplicates");

    static const char *const k17[] = {
        "AcceptEx", "GetAcceptExSockaddrs", "TransmitFile", "WSARecvEx",
        "EnumProtocolsA", "EnumProtocolsW", "GetAddressByNameA", "GetAddressByNameW",
        "GetServiceA", "GetServiceW", "GetTypeByNameA", "GetTypeByNameW",
        "SetServiceA", "SetServiceW", "getnetbyname", "inet_network", "s_perror",
    };
    for (size_t i = 0; i < sizeof(k17) / sizeof(k17[0]); i++) {
        CHECK(eat_has_name(ws, k17[i]) && GetProcAddress(ws, k17[i]) != NULL, k17[i]);
    }
    /* Ordinals #1100-#1142 */
    static const WORD kOrds[] = { 1100, 1101, 1107, 1108, 1109, 1110, 1111, 1112, 1113, 1114, 1117, 1119, 1140, 1141, 1142 };
    for (size_t i = 0; i < sizeof(kOrds) / sizeof(kOrds[0]); i++) {
        CHECK(GetProcAddress(ws, MAKEINTRESOURCEA(kOrds[i])) != NULL, "wsock32 ordinal lookup");
    }

    /* inet_network, getnetbyname, s_perror */
    typedef ULONG (WINAPI *pInetNet)(const char *);
    typedef void *(WINAPI *pGetNet)(const char *);
    typedef void (WINAPI *pSPerror)(const char *, int);
    pInetNet fnInetNet = (pInetNet)GetProcAddress(ws, "inet_network");
    pGetNet fnGetNet = (pGetNet)GetProcAddress(ws, "getnetbyname");
    pSPerror fnSPerror = (pSPerror)GetProcAddress(ws, "s_perror");
    CHECK(fnInetNet("127.0.0.1") == 0x7F000001u, "inet_network 127.0.0.1");
    CHECK(fnInetNet(NULL) == 0xFFFFFFFFu, "inet_network NULL");
    CHECK(fnGetNet("loopback") == NULL && WSAGetLastError() == WSANO_DATA, "getnetbyname WSANO_DATA");
    CHECK(fnGetNet(NULL) == NULL && WSAGetLastError() == WSAEFAULT, "getnetbyname NULL");
    fnSPerror("wsock32_475_ok", 0);

    /* EnumProtocolsA/W size query + full query */
    typedef int (WINAPI *pEnumProto)(int *, void *, DWORD *);
    pEnumProto fnEPA = (pEnumProto)GetProcAddress(ws, "EnumProtocolsA");
    pEnumProto fnEPW = (pEnumProto)GetProcAddress(ws, "EnumProtocolsW");
    DWORD len = 0;
    CHECK(fnEPA(NULL, NULL, &len) == SOCKET_ERROR && WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0, "EnumProtocolsA size query");
    void *pbuf = calloc(1, len + 64);
    CHECK(fnEPA(NULL, pbuf, &len) > 0, "EnumProtocolsA full query");
    free(pbuf);
    len = 0;
    CHECK(fnEPW(NULL, NULL, &len) == SOCKET_ERROR && WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0, "EnumProtocolsW size query");
    pbuf = calloc(1, len + 64);
    CHECK(fnEPW(NULL, pbuf, &len) > 0, "EnumProtocolsW full query");
    free(pbuf);

    /* GetTypeByNameA/W + GetAddressByNameA/W */
    typedef int (WINAPI *pGTBNA)(const char *, GUID *);
    typedef int (WINAPI *pGTBNW)(const WCHAR *, GUID *);
    typedef int (WINAPI *pGABNA)(DWORD, GUID *, char *, int *, DWORD, void *, void *, DWORD *, char *, DWORD *);
    pGTBNA fnGTBNA = (pGTBNA)GetProcAddress(ws, "GetTypeByNameA");
    pGTBNW fnGTBNW = (pGTBNW)GetProcAddress(ws, "GetTypeByNameW");
    pGABNA fnGABNA = (pGABNA)GetProcAddress(ws, "GetAddressByNameA");
    GUID gHttp = {0}, gHttpW = {0};
    CHECK(fnGTBNA("http", &gHttp) == 0 && (gHttp.Data1 & 0xFFFF) == 80, "GetTypeByNameA(http)");
    CHECK(fnGTBNW(L"http", &gHttpW) == 0 && memcmp(&gHttp, &gHttpW, sizeof(GUID)) == 0, "GetTypeByNameW(http)");
    len = 0;
    CHECK(fnGABNA(0, &gHttp, NULL, NULL, 4 /* RES_SERVICE */, NULL, NULL, &len, NULL, NULL) == SOCKET_ERROR &&
          WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0, "GetAddressByNameA size query");
    pbuf = calloc(1, len + 64);
    CHECK(fnGABNA(0, &gHttp, NULL, NULL, 4, NULL, pbuf, &len, NULL, NULL) > 0, "GetAddressByNameA full query");
    free(pbuf);

    /* SetServiceW <-> GetServiceW & SetServiceA <-> GetServiceA round-trip */
    typedef int (WINAPI *pSetSvc)(DWORD, DWORD, DWORD, void *, void *, DWORD *);
    typedef int (WINAPI *pGetSvc)(DWORD, GUID *, void *, DWORD, void *, DWORD *, void *);
    pSetSvc fnSSW = (pSetSvc)GetProcAddress(ws, "SetServiceW");
    pGetSvc fnGSW = (pGetSvc)GetProcAddress(ws, "GetServiceW");
    pSetSvc fnSSA = (pSetSvc)GetProcAddress(ws, "SetServiceA");
    pGetSvc fnGSA = (pGetSvc)GetProcAddress(ws, "GetServiceA");

    GUID gSvc = { 0x12345678, 0x4750, 0x4000, { 0x80, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff } };
    BYTE blobData[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    WS_SERVICE_INFO_T siW = {0};
    siW.lpServiceType = &gSvc;
    siW.lpServiceName = (void *)L"TitaniaTestSvc475";
    siW.lpComment = (void *)L"RNR test comment";
    siW.dwVersion = 7;
    siW.ServiceSpecificInfo.cbSize = sizeof(blobData);
    siW.ServiceSpecificInfo.pBlobData = blobData;
    DWORD stFlags = 99;
    CHECK(fnSSW(12, 1 /* SERVICE_REGISTER */, 0, &siW, NULL, &stFlags) == 0 && stFlags == 0, "SetServiceW register");
    len = 0;
    CHECK(fnGSW(12, &gSvc, (void *)L"TitaniaTestSvc475", 0, NULL, &len, NULL) == SOCKET_ERROR &&
          WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER && len >= sizeof(WS_NS_SERVICE_INFO_T), "GetServiceW size query");
    BYTE *sbuf = (BYTE *)calloc(1, len + 64);
    int nsvc = fnGSW(12, &gSvc, (void *)L"TitaniaTestSvc475", 0, sbuf, &len, NULL);
    WS_NS_SERVICE_INFO_T *nsi = (WS_NS_SERVICE_INFO_T *)sbuf;
    CHECK(nsvc == 1 && nsi->ServiceInfo.dwVersion == 7 &&
          nsi->ServiceInfo.lpServiceName && wcscmp((WCHAR *)nsi->ServiceInfo.lpServiceName, L"TitaniaTestSvc475") == 0 &&
          nsi->ServiceInfo.ServiceSpecificInfo.cbSize == 4 &&
          memcmp(nsi->ServiceInfo.ServiceSpecificInfo.pBlobData, blobData, 4) == 0, "GetServiceW roundtrip");
    free(sbuf);
    /* ANSI query of same service */
    len = 0;
    CHECK(fnGSA(12, &gSvc, (void *)"TitaniaTestSvc475", 0, NULL, &len, NULL) == SOCKET_ERROR &&
          WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0, "GetServiceA size query");
    sbuf = (BYTE *)calloc(1, len + 64);
    nsvc = fnGSA(12, &gSvc, (void *)"TitaniaTestSvc475", 0, sbuf, &len, NULL);
    nsi = (WS_NS_SERVICE_INFO_T *)sbuf;
    CHECK(nsvc == 1 && nsi->ServiceInfo.lpServiceName &&
          strcmp((char *)nsi->ServiceInfo.lpServiceName, "TitaniaTestSvc475") == 0, "GetServiceA roundtrip");
    free(sbuf);
    /* Deregister via ANSI */
    WS_SERVICE_INFO_T siA = {0};
    siA.lpServiceType = &gSvc;
    siA.lpServiceName = (void *)"TitaniaTestSvc475";
    CHECK(fnSSA(12, 2 /* SERVICE_DEREGISTER */, 0, &siA, NULL, NULL) == 0, "SetServiceA deregister");
    len = 256;
    CHECK(fnGSW(12, &gSvc, (void *)L"TitaniaTestSvc475", 0, NULL, &len, NULL) == SOCKET_ERROR &&
          WSAGetLastError() == ERROR_SERVICE_NOT_FOUND, "GetServiceW after deregister");

    /* C1 + C3 + H2: guard-page boundary tests for WS_SERVICE_ADDRESSES_, unterminated strings, and bad protos */
    {
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (gp) {
            DWORD oldp = 0;
            VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
            /* C1: WS_SERVICE_ADDRESSES_ straddling guard page by 2 bytes */
            struct { DWORD cnt; DWORD a, b, c, d; BYTE *p1, *p2; } *badAddrs;
            size_t full_sz = sizeof(*badAddrs);
            badAddrs = (void *)(gp + 4096 - full_sz + 2);
            badAddrs->cnt = 1;
            WS_SERVICE_INFO_T siBad = {0};
            siBad.lpServiceType = &gSvc;
            siBad.lpServiceName = (void *)L"GuardSvc";
            siBad.lpServiceAddress = badAddrs;
            CHECK(fnSSW(12, 1, 0, &siBad, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "SetServiceW WS_SERVICE_ADDRESSES_ guard-page probe (C1)");

            /* C3: unterminated strings right up to guard page (no SIGSEGV) */
            char *u64 = (char *)(gp + 4096 - 64);
            memset(u64, '1', 64);
            CHECK(fnInetNet(u64) == 0xFFFFFFFFu, "inet_network unterminated guard page (C3)");
            char *u256 = (char *)(gp + 4096 - 256);
            memset(u256, 'a', 256);
            GUID gTmp = {0};
            CHECK(fnGTBNA(u256, &gTmp) == SOCKET_ERROR, "GetTypeByNameA unterminated guard page (C3)");
            WCHAR *uw256 = (WCHAR *)(gp + 4096 - 256 * sizeof(WCHAR));
            for (int k = 0; k < 256; k++) uw256[k] = L'a';
            CHECK(fnGTBNW(uw256, &gTmp) == SOCKET_ERROR, "GetTypeByNameW unterminated guard page (C3)");
            char *u1024 = (char *)(gp + 4096 - 1024);
            memset(u1024, 'z', 1024);
            fnSPerror(u1024, 0); /* C3: must not crash */

            /* H2: bad protos pointer in EnumProtocolsA & GetAddressByNameA */
            DWORD dlen = 64;
            CHECK(fnEPA((int *)(gp + 4096), NULL, &dlen) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "EnumProtocolsA bad protos (H2)");
            CHECK(fnGABNA(0, &gHttp, NULL, (int *)(gp + 4096), 4, NULL, NULL, &dlen, NULL, NULL) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEFAULT, "GetAddressByNameA bad protos (H2)");
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    /* GetAcceptExSockaddrs bad-pointer safety + WSARecvEx bad socket */
    typedef void (WINAPI *pGAES)(void *, DWORD, DWORD, DWORD, void **, int *, void **, int *);
    typedef int (WINAPI *pWSARecvEx)(SOCKET, char *, int, int *);
    pGAES fnGAES = (pGAES)GetProcAddress(ws, "GetAcceptExSockaddrs");
    pWSARecvEx fnRecvEx = (pWSARecvEx)GetProcAddress(ws, "WSARecvEx");
    void *la = (void *)1, *ra = (void *)1;
    int ll = 99, rl = 99;
    fnGAES(NULL, 0, 32, 32, &la, &ll, &ra, &rl);
    CHECK(la == NULL && ll == 0 && ra == NULL && rl == 0, "GetAcceptExSockaddrs NULL safe");
    int rflags = 0;
    char rb[8];
    CHECK(fnRecvEx(INVALID_SOCKET, rb, sizeof(rb), &rflags) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK, "WSARecvEx bad socket");

    WSACleanup();
}

/* ================================================================ 4. shell32 (+3 + upgrades) */

static void test_shell32(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32.dll)");
    if (!sh) return;

    typedef HRESULT (WINAPI *pSHGFPSubW)(HWND, int, HANDLE, DWORD, LPCWSTR, LPWSTR);
    typedef HRESULT (WINAPI *pSHGFPSubA)(HWND, int, HANDLE, DWORD, LPCSTR, LPSTR);
    typedef UINT (WINAPI *pSHExtractIconsW)(LPCWSTR, int, int, int, HICON *, UINT *, UINT, UINT);
    typedef int (WINAPI *pSHHandleUpdateImage)(const void *);
    typedef void (WINAPI *pSHUpdateImageW)(LPCWSTR, int, UINT, int);
    typedef BOOL (WINAPI *pSHFindFiles)(const void *, const void *);

    pSHGFPSubW fnSubW = (pSHGFPSubW)GetProcAddress(sh, "SHGetFolderPathAndSubDirW");
    pSHGFPSubA fnSubA = (pSHGFPSubA)GetProcAddress(sh, "SHGetFolderPathAndSubDirA");
    pSHExtractIconsW fnExtW = (pSHExtractIconsW)GetProcAddress(sh, "SHExtractIconsW");
    pSHHandleUpdateImage fnHUI = (pSHHandleUpdateImage)GetProcAddress(sh, "SHHandleUpdateImage");
    pSHUpdateImageW fnUIW = (pSHUpdateImageW)GetProcAddress(sh, "SHUpdateImageW");
    pSHFindFiles fnFF = (pSHFindFiles)GetProcAddress(sh, "SHFindFiles");
    CHECK(fnSubW && fnSubA && fnExtW && fnHUI && fnUIW && fnFF, "shell32 exports present");

    WCHAR wpath[MAX_PATH] = {0};
    CHECK(fnSubW(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, L"Titania475Test\\Sub", wpath) == S_OK, "SHGetFolderPathAndSubDirW DONT_VERIFY");
    CHECK(wcsstr(wpath, L"Titania475Test\\Sub") != NULL, "SHGetFolderPathAndSubDirW appended subdir");

    wpath[0] = 0;
    HRESULT hr = fnSubW(NULL, CSIDL_APPDATA, NULL, 0, L"NonExistent_475_Dir_XYZ", wpath);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) && wcsstr(wpath, L"NonExistent_475_Dir_XYZ") != NULL, "SHGetFolderPathAndSubDirW missing without CREATE");

    hr = fnSubW(NULL, CSIDL_APPDATA | CSIDL_FLAG_CREATE, NULL, 0, L"Created_475_SubDir", wpath);
    CHECK(hr == S_OK && GetFileAttributesW(wpath) != INVALID_FILE_ATTRIBUTES, "SHGetFolderPathAndSubDirW CREATE");
    CHECK(fnSubW(NULL, CSIDL_APPDATA | CSIDL_FLAG_CREATE, NULL, 0, L"Created_475_SubDir", NULL) == E_INVALIDARG, "SHGetFolderPathAndSubDirW NULL path");
    RemoveDirectoryW(wpath);

    /* Windows 10.0.26100: of the flags only SHGFP_TYPE_DEFAULT (bit 0) counts, others are ignored (oracle p11.shell.folder.bad_type) */
    CHECK(fnSubW(NULL, CSIDL_APPDATA, NULL, 2, NULL, wpath) == S_OK && wpath[0], "SHGetFolderPathAndSubDirW unknown flags ignored");
    CHECK(fnSubW(NULL, 0x7fff, NULL, 2, NULL, wpath) == E_INVALIDARG, "SHGetFolderPathAndSubDirW bad CSIDL");
    /* H6: '..' traversal, invalid chars, and regular-file rejection */
    CHECK(fnSubW(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, L"..\\escape475", wpath) == E_INVALIDARG, "SHGetFolderPathAndSubDirW .. traversal (H6)");
    CHECK(fnSubW(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, L"bad:dir", wpath) == E_INVALIDARG, "SHGetFolderPathAndSubDirW colon char (H6)");
    {
        WCHAR fpath[MAX_PATH] = {0};
        if (fnSubW(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, L"FileNotDir_475.tmp", fpath) == S_OK) {
            HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                CloseHandle(hf);
                CHECK(fnSubW(NULL, CSIDL_APPDATA, NULL, 0, L"FileNotDir_475.tmp", wpath) == HRESULT_FROM_WIN32(ERROR_DIRECTORY),
                      "SHGetFolderPathAndSubDirW regular file rejected (H6)");
                DeleteFileW(fpath);
            }
        }
    }

    char apath[MAX_PATH] = {0};
    CHECK(fnSubA(NULL, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, NULL, 0, "SubA475", apath) == S_OK &&
          strstr(apath, "SubA475") != NULL, "SHGetFolderPathAndSubDirA");

    /* SHExtractIconsW + H7 overflow check */
    CHECK(fnExtW(NULL, 0, 32, 32, NULL, NULL, 0, 0) == 0, "SHExtractIconsW NULL");
    CHECK(fnExtW(L"C:\\nonexistent_475.exe", 0, 32, 32, NULL, NULL, 0, 0) == 0xFFFFFFFFu, "SHExtractIconsW nonexistent");
    WCHAR selfPath[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, selfPath, MAX_PATH);
    CHECK(fnExtW(selfPath, 0, 32, 32, NULL, NULL, 0, 0) != 0xFFFFFFFFu, "SHExtractIconsW self count");
    {
        HICON ic[2] = { (HICON)(uintptr_t)0xdead, (HICON)(uintptr_t)0xbeef };
        UINT id[2] = { 99, 99 };
        CHECK(fnExtW(selfPath, INT_MAX, 32, 32, ic, id, 2, 0) == 0 && ic[0] == NULL && ic[1] == NULL && id[0] == 0,
              "SHExtractIconsW INT_MAX overflow & zero-init (H7)");
    }

    /* SHUpdateImageW / SHHandleUpdateImage / SHFindFiles */
    fnUIW(L"C:\\windows\\system32\\shell32.dll", 0, 0, 42);
#pragma pack(push, 1)
    struct { WORD cb; DWORD item1; DWORD item2; } fakePidl = { 10, 42, 0 };
#pragma pack(pop)
    CHECK(fnHUI(&fakePidl) == 42, "SHHandleUpdateImage decodes item1");
    CHECK(fnHUI(NULL) == -1, "SHHandleUpdateImage NULL");
    CHECK(fnFF((const void *)(uintptr_t)0x123, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "SHFindFiles bad ptr");
}

/* ================================================================ 5. Stub burn (winusb, winmm, advpack) */

typedef struct { BYTE RequestType, Request; WORD Value, Index, Length; } WINUSB_SETUP_PACKET_T;

static void test_stub_burn(void)
{
    /* ---- winusb (19 burned + 3 existing = 22) ---- */
    HMODULE wu = LoadLibraryA("winusb.dll");
    CHECK(wu != NULL, "LoadLibraryA(winusb.dll)");
    if (wu) {
        typedef BOOL (WINAPI *pWUInit)(HANDLE, void **);
        typedef BOOL (WINAPI *pWUFree)(void *);
        typedef BOOL (WINAPI *pWUGetAssoc)(void *, BYTE, void **);
        typedef BOOL (WINAPI *pWUGetDesc)(void *, BYTE, BYTE, WORD, BYTE *, ULONG, ULONG *);
        typedef BOOL (WINAPI *pWUQIS)(void *, BYTE, void *);
        typedef BOOL (WINAPI *pWUQDI)(void *, ULONG, ULONG *, void *);
        typedef BOOL (WINAPI *pWUSetAlt)(void *, BYTE);
        typedef BOOL (WINAPI *pWUGetAlt)(void *, BYTE *);
        typedef BOOL (WINAPI *pWUQPipe)(void *, BYTE, BYTE, void *);
        typedef BOOL (WINAPI *pWUSetPP)(void *, BYTE, ULONG, ULONG, void *);
        typedef BOOL (WINAPI *pWUGetPP)(void *, BYTE, ULONG, ULONG *, void *);
        typedef BOOL (WINAPI *pWURWPipe)(void *, BYTE, BYTE *, ULONG, ULONG *, void *);
        typedef BOOL (WINAPI *pWUCtrl)(void *, WINUSB_SETUP_PACKET_T, BYTE *, ULONG, ULONG *, void *);
        typedef BOOL (WINAPI *pWUPipeOp)(void *, BYTE);
        typedef BOOL (WINAPI *pWUSetPwr)(void *, ULONG, ULONG, void *);
        typedef BOOL (WINAPI *pWUGetPwr)(void *, ULONG, ULONG *, void *);
        typedef BOOL (WINAPI *pWUGOR)(void *, void *, DWORD *, BOOL);

        pWUInit fnInit = (pWUInit)GetProcAddress(wu, "WinUsb_Initialize");
        pWUFree fnFree = (pWUFree)GetProcAddress(wu, "WinUsb_Free");
        pWUGetAssoc fnAssoc = (pWUGetAssoc)GetProcAddress(wu, "WinUsb_GetAssociatedInterface");
        pWUGetDesc fnDesc = (pWUGetDesc)GetProcAddress(wu, "WinUsb_GetDescriptor");
        pWUQIS fnQIS = (pWUQIS)GetProcAddress(wu, "WinUsb_QueryInterfaceSettings");
        pWUQDI fnQDI = (pWUQDI)GetProcAddress(wu, "WinUsb_QueryDeviceInformation");
        pWUSetAlt fnSetAlt = (pWUSetAlt)GetProcAddress(wu, "WinUsb_SetCurrentAlternateSetting");
        pWUGetAlt fnGetAlt = (pWUGetAlt)GetProcAddress(wu, "WinUsb_GetCurrentAlternateSetting");
        pWUQPipe fnQPipe = (pWUQPipe)GetProcAddress(wu, "WinUsb_QueryPipe");
        pWUSetPP fnSetPP = (pWUSetPP)GetProcAddress(wu, "WinUsb_SetPipePolicy");
        pWUGetPP fnGetPP = (pWUGetPP)GetProcAddress(wu, "WinUsb_GetPipePolicy");
        pWURWPipe fnRPipe = (pWURWPipe)GetProcAddress(wu, "WinUsb_ReadPipe");
        pWURWPipe fnWPipe = (pWURWPipe)GetProcAddress(wu, "WinUsb_WritePipe");
        pWUCtrl fnCtrl = (pWUCtrl)GetProcAddress(wu, "WinUsb_ControlTransfer");
        pWUPipeOp fnReset = (pWUPipeOp)GetProcAddress(wu, "WinUsb_ResetPipe");
        pWUPipeOp fnAbort = (pWUPipeOp)GetProcAddress(wu, "WinUsb_AbortPipe");
        pWUPipeOp fnFlush = (pWUPipeOp)GetProcAddress(wu, "WinUsb_FlushPipe");
        pWUSetPwr fnSetPwr = (pWUSetPwr)GetProcAddress(wu, "WinUsb_SetPowerPolicy");
        pWUGetPwr fnGetPwr = (pWUGetPwr)GetProcAddress(wu, "WinUsb_GetPowerPolicy");
        pWUGOR fnGOR = (pWUGOR)GetProcAddress(wu, "WinUsb_GetOverlappedResult");

        void *iface = NULL;
        /* Win11 26100: WinUsb_Initialize(NULL, NULL) raises STATUS_ACCESS_VIOLATION (pinned in wave_1193). */
        CHECK(!fnInit(INVALID_HANDLE_VALUE, &iface) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_Initialize bad handle");
        CHECK(fnFree(NULL) == TRUE, "WinUsb_Free NULL returns TRUE on Win11");
        CHECK(!fnAssoc(NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_GetAssociatedInterface NULL");
        CHECK(!fnAssoc((void *)1, 0, &iface) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetAssociatedInterface bad h");
        ULONG xfer = 0;
        CHECK(!fnDesc((void *)1, 1, 0, 0, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_GetDescriptor NULL len");
        CHECK(!fnDesc((void *)1, 1, 0, 0, NULL, 0, &xfer) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetDescriptor bad h");
        BYTE ibuf[16];
        CHECK(!fnQIS((void *)1, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_QueryInterfaceSettings NULL");
        CHECK(!fnQIS((void *)1, 0, ibuf) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_QueryInterfaceSettings bad h");
        ULONG blen = 0;
        /* M4: handle validation precedes buffer size check in QueryDeviceInformation & NULL size-query in GetPipePolicy/GetPowerPolicy */
        CHECK(!fnQDI((void *)1, 1, &blen, NULL) && GetLastError() == ERROR_INVALID_HANDLE && blen == 0, "WinUsb_QueryDeviceInformation handle before size (M4)");
        CHECK(!fnSetAlt((void *)1, 0) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_SetCurrentAlternateSetting bad h");
        BYTE alt = 0;
        CHECK(!fnGetAlt((void *)1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_GetCurrentAlternateSetting NULL");
        CHECK(!fnGetAlt((void *)1, &alt) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetCurrentAlternateSetting bad h");
        CHECK(!fnQPipe((void *)1, 0, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_QueryPipe NULL");
        DWORD pval = 1;
        CHECK(!fnSetPP((void *)1, 0x81, 1, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_SetPipePolicy bad param");
        CHECK(!fnSetPP((void *)1, 0x81, 1, sizeof(pval), &pval) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_SetPipePolicy bad h");
        blen = sizeof(pval);
        CHECK(!fnGetPP((void *)1, 0x81, 1, &blen, &pval) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetPipePolicy bad h");
        blen = 16;
        CHECK(!fnGetPP((void *)1, 0x81, 1, &blen, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetPipePolicy NULL buf size-query reaches handle check (M4)");
        CHECK(!fnRPipe((void *)1, 0x81, ibuf, 4, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_ReadPipe NULL len&ov");
        CHECK(!fnRPipe((void *)1, 0x81, ibuf, 4, &xfer, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_ReadPipe bad h");
        CHECK(!fnWPipe((void *)1, 0x01, ibuf, 4, &xfer, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_WritePipe bad h");
        WINUSB_SETUP_PACKET_T pkt = { 0x80, 6, 0x0100, 0, 8 };
        CHECK(!fnCtrl((void *)1, pkt, ibuf, 8, &xfer, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_ControlTransfer bad h");
        CHECK(!fnReset((void *)1, 0x81) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_ResetPipe bad h");
        CHECK(!fnAbort((void *)1, 0x81) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_AbortPipe bad h");
        CHECK(!fnFlush((void *)1, 0x81) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_FlushPipe bad h");
        CHECK(!fnSetPwr((void *)1, 0x81, 1, ibuf) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_SetPowerPolicy bad h");
        blen = 1;
        CHECK(!fnGetPwr((void *)1, 0x81, &blen, ibuf) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetPowerPolicy bad h");
        blen = 16;
        CHECK(!fnGetPwr((void *)1, 0x81, &blen, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetPowerPolicy NULL buf size-query reaches handle check (M4)");
        OVERLAPPED ov = {0};
        DWORD xfer32 = 0;
        CHECK(!fnGOR((void *)1, NULL, &xfer32, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "WinUsb_GetOverlappedResult NULL");
        CHECK(!fnGOR((void *)1, &ov, &xfer32, FALSE) && GetLastError() == ERROR_INVALID_HANDLE, "WinUsb_GetOverlappedResult bad h");
    }

    /* ---- winmm (16 burned) ---- */
    DWORD vol = 0;
    CHECK(auxGetVolume(0, NULL) == MMSYSERR_INVALPARAM, "auxGetVolume NULL");
    CHECK(auxGetVolume(0, &vol) == MMSYSERR_BADDEVICEID, "auxGetVolume bad id");
    CHECK(auxSetVolume(0, 0xFFFFFFFFu) == MMSYSERR_BADDEVICEID, "auxSetVolume bad id");
    CHECK(auxOutMessage(0, 5 /* AUXDM_GETVOLUME */, 0, 0) == MMSYSERR_INVALPARAM, "auxOutMessage GETVOLUME NULL");
    CHECK(auxOutMessage(0, 5, (DWORD_PTR)&vol, 0) == MMSYSERR_BADDEVICEID, "auxOutMessage bad id");

    MIDIHDR mhdr = {0};
    UINT mid = 0;
    CHECK(midiInPrepareHeader(NULL, NULL, sizeof(mhdr)) == MMSYSERR_INVALPARAM, "midiInPrepareHeader NULL");
    CHECK(midiInPrepareHeader(NULL, &mhdr, sizeof(mhdr)) == MMSYSERR_INVALHANDLE, "midiInPrepareHeader bad h");
    CHECK(midiInUnprepareHeader(NULL, NULL, sizeof(mhdr)) == MMSYSERR_INVALPARAM, "midiInUnprepareHeader NULL");
    CHECK(midiInAddBuffer(NULL, NULL, sizeof(mhdr)) == MMSYSERR_INVALPARAM, "midiInAddBuffer NULL");
    CHECK(midiInGetID(NULL, NULL) == MMSYSERR_INVALPARAM, "midiInGetID NULL");
    CHECK(midiInGetID(NULL, &mid) == MMSYSERR_INVALHANDLE, "midiInGetID bad h");
    CHECK(midiInClose(NULL) == MMSYSERR_INVALHANDLE, "midiInClose bad h");
    CHECK(midiInStart(NULL) == MMSYSERR_INVALHANDLE, "midiInStart bad h");
    CHECK(midiInStop(NULL) == MMSYSERR_INVALHANDLE, "midiInStop bad h");
    CHECK(midiInReset(NULL) == MMSYSERR_INVALHANDLE, "midiInReset bad h");
    CHECK(midiInMessage(NULL, 0, 0, 0) == MMSYSERR_BADDEVICEID, "midiInMessage bad h");

    CHECK(midiConnect(NULL, NULL, (void *)(uintptr_t)1) == MMSYSERR_INVALHANDLE, "midiConnect bad handles before reserved");
    CHECK(midiConnect(NULL, NULL, NULL) == MMSYSERR_INVALHANDLE, "midiConnect bad handles");
    CHECK(midiDisconnect(NULL, NULL, (void *)(uintptr_t)1) == MMSYSERR_INVALHANDLE, "midiDisconnect bad handles before reserved");
    CHECK(midiDisconnect(NULL, NULL, NULL) == MMSYSERR_INVALHANDLE, "midiDisconnect bad handles");

    typedef UINT (WINAPI *pMciElemW)(DWORD, LPCWSTR);
    typedef UINT (WINAPI *pMciElemA)(DWORD, LPCSTR);
    HMODULE wm = GetModuleHandleA("winmm.dll");
    pMciElemW fnElemW = wm ? (pMciElemW)GetProcAddress(wm, "mciGetDeviceIDFromElementIDW") : NULL;
    pMciElemA fnElemA = wm ? (pMciElemA)GetProcAddress(wm, "mciGetDeviceIDFromElementIDA") : NULL;
    CHECK(fnElemW && fnElemW(1, L"waveaudio") == 0 && fnElemW(1, NULL) == 0, "mciGetDeviceIDFromElementIDW");
    CHECK(fnElemA && fnElemA(1, "waveaudio") == 0 && fnElemA(1, NULL) == 0, "mciGetDeviceIDFromElementIDA");
    /* winmm_wave H7: SND_MEMORY RIFF size wraparound guard on i386 */
    {
        BYTE badRiff[16] = { 'R', 'I', 'F', 'F', 0xFC, 0xFF, 0xFF, 0xFF, 'W', 'A', 'V', 'E', 0, 0, 0, 0 };
        CHECK(PlaySoundW((LPCWSTR)badRiff, NULL, SND_MEMORY | SND_NODEFAULT) == FALSE, "PlaySoundW RIFF overflow rejected");
    }

    /* ---- advpack (6 burned) ---- */
    HMODULE adv = LoadLibraryA("advpack.dll");
    CHECK(adv != NULL, "LoadLibraryA(advpack.dll)");
    if (adv) {
        typedef HRESULT (WINAPI *pWrapA)(HWND, HINSTANCE, LPSTR, INT);
        typedef HRESULT (WINAPI *pWrapW)(HWND, HINSTANCE, LPWSTR, INT);
        pWrapA fnIA = (pWrapA)GetProcAddress(adv, "UserInstStubWrapperA");
        pWrapA fnI  = (pWrapA)GetProcAddress(adv, "UserInstStubWrapper");
        pWrapW fnIW = (pWrapW)GetProcAddress(adv, "UserInstStubWrapperW");
        pWrapA fnUA = (pWrapA)GetProcAddress(adv, "UserUnInstStubWrapperA");
        pWrapA fnU  = (pWrapA)GetProcAddress(adv, "UserUnInstStubWrapper");
        pWrapW fnUW = (pWrapW)GetProcAddress(adv, "UserUnInstStubWrapperW");
        CHECK(fnI && fnIA && fnIW && fnU && fnUA && fnUW, "advpack 6 wrapper exports");
        CHECK(fnIW(NULL, NULL, NULL, 0) == E_INVALIDARG, "UserInstStubWrapperW NULL");
        CHECK(fnIA(NULL, NULL, (char *)"", 0) == E_INVALIDARG, "UserInstStubWrapperA empty");
        CHECK(fnUW(NULL, NULL, (WCHAR *)L"{00000000-0000-0000-0000-000000000475}", 0) == S_OK, "UserUnInstStubWrapperW missing");
        /* Real registry round-trip under Active Setup */
        HKEY hk = NULL;
        const WCHAR *ksub = L"Software\\Microsoft\\Active Setup\\Installed Components\\{47547547-0000-0000-0000-000000000475}";
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, ksub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            RegCloseKey(hk);
            CHECK(fnIW(NULL, NULL, (WCHAR *)L"{47547547-0000-0000-0000-000000000475}", 0) == S_OK, "UserInstStubWrapperW valid key");
            CHECK(fnUW(NULL, NULL, (WCHAR *)L"{47547547-0000-0000-0000-000000000475}", 0) == S_OK, "UserUnInstStubWrapperW valid key");
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, ksub);
        }
    }
}

int main(void)
{
    test_windows_storage();
    test_icu_18();
    test_wsock32();
    test_shell32();
    test_stub_burn();
    if (fails) {
        printf("WINE_IMPL_475 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WINE_IMPL_475 OK\n");
    return 0;
}
