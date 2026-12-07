/*
 * Topic 476: Global Stub Burn (74 burned stubs across 18 DLLs) + 4 Sparse Satellites
 * (olecli32 56/56, olesvr32 12/12, wintypes 8/8, urlmon 88/88 -> 100% Wine .spec).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_failures++; \
    } \
} while (0)

/* Walk synthetic PE Export Directory directly to verify PE EAT completeness */
static void *eat_find(HMODULE mod, const char *name)
{
    if (!mod || !name) return NULL;
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress || !dir->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(base + dir->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + exp->AddressOfNames);
    const WORD  *ords  = (const WORD  *)(base + exp->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (strcmp(en, name) == 0) {
            DWORD rva = funcs[ords[i]];
            return (void *)(base + rva);
        }
    }
    return NULL;
}

static void check_eat_list(const char *dll, const char *const *names, size_t count)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, dll);
    if (!m) return;
    for (size_t i = 0; i < count; i++) {
        void *p_eat = eat_find(m, names[i]);
        void *p_gpa = (void *)GetProcAddress(m, names[i]);
        if (!p_eat || !p_gpa) {
            fprintf(stderr, "FAIL EAT %s!%s eat=%p gpa=%p\n", dll, names[i], p_eat, p_gpa);
            g_failures++;
        }
    }
}

/* ================================================================== Part B: 4 Sparse Satellites */

static void test_olecli32(void)
{
    static const char *const exports_56[] = {
        "WEP", "OleDelete", "OleSaveToStream", "OleLoadFromStream", "OleClone",
        "OleCopyFromLink", "OleEqual", "OleQueryLinkFromClip", "OleQueryCreateFromClip",
        "OleCreateLinkFromClip", "OleCreateFromClip", "OleCopyToClipboard", "OleQueryType",
        "OleSetHostNames", "OleSetTargetDevice", "OleSetBounds", "OleQueryBounds",
        "OleDraw", "OleQueryOpen", "OleActivate", "OleUpdate", "OleReconnect",
        "OleGetLinkUpdateOptions", "OleSetLinkUpdateOptions", "OleEnumFormats", "OleClose",
        "OleGetData", "OleSetData", "OleQueryProtocol", "OleQueryOutOfDate",
        "OleObjectConvert", "OleCreateFromTemplate", "OleCreate", "OleQueryReleaseStatus",
        "OleQueryReleaseError", "OleQueryReleaseMethod", "OleCreateFromFile",
        "OleCreateLinkFromFile", "OleRelease", "OleRegisterClientDoc", "OleRevokeClientDoc",
        "OleRenameClientDoc", "OleRevertClientDoc", "OleSavedClientDoc", "OleRename",
        "OleEnumObjects", "OleQueryName", "OleSetColorScheme", "OleRequestData",
        "OleLockServer", "OleUnlockServer", "OleQuerySize", "OleExecute",
        "OleCreateInvisible", "OleQueryClientVersion", "OleIsDcMeta",
    };
    check_eat_list("olecli32.dll", exports_56, sizeof(exports_56) / sizeof(exports_56[0]));

    HMODULE m = GetModuleHandleA("olecli32.dll");
    if (!m) return;

    int (WINAPI *pWEP)(int) = (void *)GetProcAddress(m, "WEP");
    DWORD (WINAPI *pVer)(void) = (void *)GetProcAddress(m, "OleQueryClientVersion");
    LONG (WINAPI *pRegDoc)(const char *, const char *, LONG, LONG_PTR *) = (void *)GetProcAddress(m, "OleRegisterClientDoc");
    LONG (WINAPI *pRevDoc)(LONG_PTR) = (void *)GetProcAddress(m, "OleRevokeClientDoc");
    LONG (WINAPI *pRevertDoc)(LONG_PTR) = (void *)GetProcAddress(m, "OleRevertClientDoc");
    LONG (WINAPI *pCreateInv)(const char *, void *, const char *, LONG_PTR, const char *, void **, LONG, UINT, BOOL) = (void *)GetProcAddress(m, "OleCreateInvisible");
    LONG (WINAPI *pCreateTmpl)(const char *, void *, const char *, LONG_PTR, const char *, void **, LONG, UINT) = (void *)GetProcAddress(m, "OleCreateFromTemplate");
    LONG (WINAPI *pCreateLnk)(const char *, void *, const char *, const char *, const char *, LONG_PTR, const char *, void **, LONG, UINT) = (void *)GetProcAddress(m, "OleCreateLinkFromFile");
    LONG (WINAPI *pClone)(void *, void *, LONG_PTR, const char *, void **) = (void *)GetProcAddress(m, "OleClone");
    LONG (WINAPI *pCopyLink)(void *, const char *, void *, LONG_PTR, const char *, void **) = (void *)GetProcAddress(m, "OleCopyFromLink");
    LONG (WINAPI *pEqual)(void *, void *) = (void *)GetProcAddress(m, "OleEqual");
    LONG (WINAPI *pSetBounds)(void *, const RECT *) = (void *)GetProcAddress(m, "OleSetBounds");
    LONG (WINAPI *pQryBounds)(void *, RECT *) = (void *)GetProcAddress(m, "OleQueryBounds");
    LONG (WINAPI *pSetData)(void *, UINT, HANDLE) = (void *)GetProcAddress(m, "OleSetData");
    LONG (WINAPI *pGetData)(void *, UINT, HANDLE *) = (void *)GetProcAddress(m, "OleGetData");
    UINT (WINAPI *pEnumFmt)(void *, UINT) = (void *)GetProcAddress(m, "OleEnumFormats");
    LONG (WINAPI *pReqData)(void *, UINT) = (void *)GetProcAddress(m, "OleRequestData");
    LONG (WINAPI *pRename)(void *, const char *) = (void *)GetProcAddress(m, "OleRename");
    LONG (WINAPI *pQryName)(void *, char *, UINT *) = (void *)GetProcAddress(m, "OleQueryName");
    LONG (WINAPI *pActivate)(void *, UINT, BOOL, BOOL, HWND, const RECT *) = (void *)GetProcAddress(m, "OleActivate");
    LONG (WINAPI *pQryOpen)(void *) = (void *)GetProcAddress(m, "OleQueryOpen");
    LONG (WINAPI *pClose)(void *) = (void *)GetProcAddress(m, "OleClose");
    LONG (WINAPI *pUpdate)(void *) = (void *)GetProcAddress(m, "OleUpdate");
    LONG (WINAPI *pReconnect)(void *) = (void *)GetProcAddress(m, "OleReconnect");
    LONG (WINAPI *pQryOod)(void *) = (void *)GetProcAddress(m, "OleQueryOutOfDate");
    LONG (WINAPI *pGetLnkOpt)(void *, DWORD *) = (void *)GetProcAddress(m, "OleGetLinkUpdateOptions");
    LONG (WINAPI *pSetLnkOpt)(void *, DWORD) = (void *)GetProcAddress(m, "OleSetLinkUpdateOptions");
    void *(WINAPI *pQryProto)(void *, const char *) = (void *)GetProcAddress(m, "OleQueryProtocol");
    LONG (WINAPI *pConvert)(void *, const char *, void *, LONG_PTR, const char *, void **) = (void *)GetProcAddress(m, "OleObjectConvert");
    LONG (WINAPI *pEnumObj)(LONG_PTR, void **) = (void *)GetProcAddress(m, "OleEnumObjects");
    LONG (WINAPI *pLockSrv)(void *, LONG_PTR *) = (void *)GetProcAddress(m, "OleLockServer");
    LONG (WINAPI *pUnlockSrv)(LONG_PTR) = (void *)GetProcAddress(m, "OleUnlockServer");
    LONG (WINAPI *pQrySize)(void *, DWORD *) = (void *)GetProcAddress(m, "OleQuerySize");
    LONG (WINAPI *pCopyClip)(void *) = (void *)GetProcAddress(m, "OleCopyToClipboard");
    LONG (WINAPI *pSetTgt)(void *, HANDLE) = (void *)GetProcAddress(m, "OleSetTargetDevice");
    LONG (WINAPI *pSetClr)(void *, const void *) = (void *)GetProcAddress(m, "OleSetColorScheme");
    LONG (WINAPI *pDraw)(void *, HDC, const RECT *, const RECT *, HDC) = (void *)GetProcAddress(m, "OleDraw");
    LONG (WINAPI *pExec)(void *, HANDLE, UINT) = (void *)GetProcAddress(m, "OleExecute");
    LONG (WINAPI *pRelStat)(void *) = (void *)GetProcAddress(m, "OleQueryReleaseStatus");
    LONG (WINAPI *pRelErr)(void *) = (void *)GetProcAddress(m, "OleQueryReleaseError");
    LONG (WINAPI *pRelMeth)(void *) = (void *)GetProcAddress(m, "OleQueryReleaseMethod");
    LONG (WINAPI *pDelete)(void *) = (void *)GetProcAddress(m, "OleDelete");
    LONG (WINAPI *pRelease)(void *) = (void *)GetProcAddress(m, "OleRelease");

    CHECK(pWEP(1) == 1 && pWEP(99) == 0, "olecli32 WEP");
    CHECK(pVer() == 0x0100u, "OleQueryClientVersion");

    LONG_PTR doc = 0;
    CHECK(pRegDoc("TestApp", "TestDoc", 0, &doc) == 0 && doc > 0, "OleRegisterClientDoc");
    CHECK(pRevertDoc(doc) == 0, "OleRevertClientDoc");

    void *obj1 = NULL, *obj2 = NULL, *lnk = NULL, *clone = NULL, *conv = NULL, *from_lnk = NULL;
    CHECK(pCreateInv("StdFileEditing", NULL, "Paint", doc, "Obj1", &obj1, 0, 0, FALSE) == 0 && obj1, "OleCreateInvisible");
    CHECK(pCreateTmpl("StdFileEditing", NULL, "C:\\tmpl.bin", doc, "Tmpl1", &obj2, 0, 0) == 0 && obj2, "OleCreateFromTemplate");
    CHECK(pCreateLnk("StdFileEditing", NULL, "Paint", "C:\\src.bmp", "Item1", doc, "Lnk1", &lnk, 0, 0) == 0 && lnk, "OleCreateLinkFromFile");

    /* Bounds */
    RECT rc_in = { 10, 20, 300, 400 }, rc_out = { 0 };
    CHECK(pQryBounds(obj1, &rc_out) != 0, "OleQueryBounds blank before set");
    CHECK(pSetBounds(obj1, &rc_in) == 0, "OleSetBounds");
    CHECK(pQryBounds(obj1, &rc_out) == 0 && rc_out.left == 10 && rc_out.bottom == 400, "OleQueryBounds");

    /* Formats & Data */
    HANDLE hval = (HANDLE)(ULONG_PTR)0x1234, hout = NULL;
    CHECK(pSetData(obj1, CF_TEXT, hval) == 0, "OleSetData");
    CHECK(pGetData(obj1, CF_TEXT, &hout) == 0 && hout == hval, "OleGetData");
    CHECK(pEnumFmt(obj1, 0) == CF_TEXT && pEnumFmt(obj1, CF_TEXT) == 0, "OleEnumFormats");
    CHECK(pReqData(obj1, CF_TEXT) == 0 && pReqData(obj1, CF_BITMAP) != 0, "OleRequestData");

    /* Rename + QueryName size-query */
    char nbuf[32] = { 0 };
    UINT ncb = 2;
    CHECK(pRename(obj1, "RenamedObj") == 0, "OleRename");
    CHECK(pQryName(obj1, nbuf, &ncb) != 0 && ncb == 11, "OleQueryName size-query");
    CHECK(pQryName(obj1, nbuf, &ncb) == 0 && strcmp(nbuf, "RenamedObj") == 0, "OleQueryName");

    /* Open / Activate / Close / Update / Reconnect */
    CHECK(pQryOpen(obj1) != 0, "OleQueryOpen closed initially");
    CHECK(pActivate(obj1, 0, TRUE, FALSE, NULL, NULL) == 0, "OleActivate");
    CHECK(pQryOpen(obj1) == 0, "OleQueryOpen open after activate");
    CHECK(pClose(obj1) == 0 && pQryOpen(obj1) != 0, "OleClose");
    CHECK(pReconnect(obj1) == 0 && pQryOpen(obj1) == 0, "OleReconnect");
    CHECK(pUpdate(obj1) == 0 && pQryOod(obj1) == 0, "OleUpdate/QueryOutOfDate");

    /* Link options & CopyFromLink */
    DWORD opt = 99;
    CHECK(pSetLnkOpt(lnk, 2) == 0 && pGetLnkOpt(lnk, &opt) == 0 && opt == 2, "OleLinkUpdateOptions");
    CHECK(pSetLnkOpt(obj1, 1) != 0, "OleSetLinkUpdateOptions rejects non-link");
    CHECK(pCopyLink(obj1, "StdFileEditing", NULL, doc, "Bad", &from_lnk) != 0, "OleCopyFromLink rejects non-link");
    CHECK(pCopyLink(lnk, "StdFileEditing", NULL, doc, "EmbFromLnk", &from_lnk) == 0 && from_lnk, "OleCopyFromLink");

    /* Clone, Equal, Convert, Protocol, LockServer, Size, Draw, Execute, Release status */
    CHECK(pClone(obj1, NULL, doc, "Obj1Clone", &clone) == 0 && clone, "OleClone");
    CHECK(pEqual(obj1, clone) == 0 && pEqual(obj1, lnk) != 0, "OleEqual");
    CHECK(pQryProto(obj1, "StdFileEditing") == obj1 && pQryProto(obj1, "BadProto") == NULL, "OleQueryProtocol");
    CHECK(pConvert(obj1, "Static", NULL, doc, "StaticObj", &conv) == 0 && conv, "OleObjectConvert");
    CHECK(pQryProto(conv, "StdFileEditing") == NULL && pQryProto(conv, "Static") == conv, "Static protocol check");

    LONG_PTR srv_lh = 0;
    CHECK(pLockSrv(obj1, &srv_lh) == 0 && srv_lh > 0, "OleLockServer");
    CHECK(pUnlockSrv(srv_lh) == 0 && pUnlockSrv(srv_lh) != 0, "OleUnlockServer");

    DWORD objsz = 0;
    CHECK(pQrySize(obj1, &objsz) == 0 && objsz > 0, "OleQuerySize");
    CHECK(pCopyClip(obj1) == 0 && pSetTgt(obj1, NULL) == 0, "OleCopyToClipboard/SetTargetDevice");
    DWORD pal = 0x00010300u;
    CHECK(pSetClr(obj1, &pal) == 0 && pSetClr(obj1, NULL) != 0, "OleSetColorScheme");
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(pDraw(obj1, dc, &rc_in, NULL, NULL) == 0 && pDraw(obj1, NULL, NULL, NULL, NULL) != 0, "OleDraw");
    DeleteDC(dc);
    CHECK(pExec(obj1, (HANDLE)(ULONG_PTR)1, 0) == 0 && pExec(obj1, NULL, 0) != 0, "OleExecute");
    CHECK(pRelStat(obj1) == 0 && pRelErr(obj1) == 0 && pRelMeth(obj1) == 0, "OleQueryRelease*");

    /* EnumObjects */
    void *cur = NULL;
    int cnt = 0;
    while (pEnumObj(doc, &cur) == 0 && cur != NULL) cnt++;
    CHECK(cnt == 6, "OleEnumObjects count == 6");

    /* Delete/Release + RevokeClientDoc cleanup */
    CHECK(pDelete(clone) == 0 && pDelete(clone) != 0, "OleDelete");
    CHECK(pRelease(conv) == 0 && pRelease(conv) != 0, "OleRelease");
    CHECK(pRevDoc(doc) == 0, "OleRevokeClientDoc");
}

static void test_olesvr32(void)
{
    static const char *const exports_12[] = {
        "WEP", "OleRegisterServer", "OleRevokeServer", "OleBlockServer", "OleUnblockServer",
        "OleRegisterServerDoc", "OleRevokeServerDoc", "OleRenameServerDoc", "OleRevertServerDoc",
        "OleSavedServerDoc", "OleRevokeObject", "OleQueryServerVersion",
    };
    check_eat_list("olesvr32.dll", exports_12, sizeof(exports_12) / sizeof(exports_12[0]));

    HMODULE m = GetModuleHandleA("olesvr32.dll");
    if (!m) return;
    int (WINAPI *pWEP)(int) = (void *)GetProcAddress(m, "WEP");
    DWORD (WINAPI *pVer)(void) = (void *)GetProcAddress(m, "OleQueryServerVersion");
    LONG (WINAPI *pRevObj)(void *) = (void *)GetProcAddress(m, "OleRevokeObject");
    CHECK(pWEP(1) == 1 && pWEP(99) == 0, "olesvr32 WEP");
    CHECK(pVer() == 0x0100u, "OleQueryServerVersion");
    void *dummy = NULL;
    CHECK(pRevObj(&dummy) == 0 && pRevObj(NULL) != 0, "OleRevokeObject");
}

static void test_wintypes(void)
{
    static const char *const exports_8[] = {
        "RoCreateNonAgilePropertySet", "RoCreatePropertySetSerializer",
        "RoGetBufferMarshaler", "RoGetMetaDataFile",
        "RoIsApiContractMajorVersionPresent", "RoIsApiContractPresent",
        "RoParseTypeName", "RoResolveNamespace",
    };
    check_eat_list("wintypes.dll", exports_8, sizeof(exports_8) / sizeof(exports_8[0]));

    HMODULE m = GetModuleHandleA("wintypes.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    if (!m || !cb) return;

    HRESULT (WINAPI *pContract)(LPCWSTR, USHORT, USHORT, BOOL *) = (void *)GetProcAddress(m, "RoIsApiContractPresent");
    HRESULT (WINAPI *pMeta)(void *, void *, void **, void **, DWORD *) = (void *)GetProcAddress(m, "RoGetMetaDataFile");
    HRESULT (WINAPI *pMarsh)(IUnknown **) = (void *)GetProcAddress(m, "RoGetBufferMarshaler");
    HRESULT (WINAPI *pPropSet)(IUnknown **) = (void *)GetProcAddress(m, "RoCreateNonAgilePropertySet");
    HRESULT (WINAPI *pSer)(IUnknown **) = (void *)GetProcAddress(m, "RoCreatePropertySetSerializer");
    HRESULT (WINAPI *pWCS)(LPCWSTR, UINT32, void **) = (void *)GetProcAddress(cb, "WindowsCreateString");
    HRESULT (WINAPI *pWDS)(void *) = (void *)GetProcAddress(cb, "WindowsDeleteString");

    BOOL pres = FALSE;
    CHECK(pContract(L"Windows.Foundation.UniversalApiContract", 10, 0, &pres) == S_OK && pres == TRUE, "RoIsApiContractPresent 10.0");
    CHECK(pContract(L"Windows.Foundation.UniversalApiContract", 99, 0, &pres) == S_OK && pres == FALSE, "RoIsApiContractPresent 99.0");
    CHECK(pContract(NULL, 1, 0, &pres) == E_INVALIDARG && pContract(L"X", 1, 0, NULL) == E_INVALIDARG, "RoIsApiContractPresent bad args");

    void *hs = NULL, *out_path = NULL;
    CHECK(pWCS(L"Windows.NoSuch.Type476", 22, &hs) == S_OK && hs, "WindowsCreateString");
    CHECK(pMeta(hs, NULL, &out_path, NULL, NULL) == (HRESULT)0x8000000F /* RO_E_METADATA_NAME_NOT_FOUND */, "RoGetMetaDataFile not found");
    CHECK(pMeta(hs, NULL, NULL, NULL, NULL) == E_INVALIDARG, "RoGetMetaDataFile no outputs");
    pWDS(hs);

    /* RoGetBufferMarshaler */
    IUnknown *bm = NULL;
    CHECK(pMarsh(NULL) == E_POINTER, "RoGetBufferMarshaler NULL");
    CHECK(pMarsh(&bm) == S_OK && bm != NULL, "RoGetBufferMarshaler");
    if (bm) {
        static const GUID kIID_IMarshal = { 0x00000003, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        IUnknown *im = NULL;
        CHECK(bm->lpVtbl->QueryInterface(bm, &kIID_IMarshal, (void **)&im) == S_OK && im, "BufferMarshaler QI IMarshal");
        if (im) im->lpVtbl->Release(im);
        bm->lpVtbl->Release(bm);
    }

    /* RoCreateNonAgilePropertySet */
    IUnknown *ps = NULL;
    CHECK(pPropSet(NULL) == E_POINTER, "RoCreateNonAgilePropertySet NULL");
    CHECK(pPropSet(&ps) == S_OK && ps != NULL, "RoCreateNonAgilePropertySet");
    if (ps) {
        static const GUID kIID_IPropSet = { 0x8A43ED9F, 0xF4E6, 0x4421, { 0xAC, 0xF9, 0x1D, 0xAB, 0x29, 0x86, 0x82, 0x0C } };
        static const GUID kIID_IAgile   = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
        IUnknown *q = NULL;
        CHECK(ps->lpVtbl->QueryInterface(ps, &kIID_IPropSet, (void **)&q) == S_OK && q, "PropertySet QI IPropertySet");
        if (q) q->lpVtbl->Release(q);
        CHECK(ps->lpVtbl->QueryInterface(ps, &kIID_IAgile, (void **)&q) == E_NOINTERFACE, "NonAgilePropertySet rejects IAgileObject");
        ps->lpVtbl->Release(ps);
    }

    /* RoCreatePropertySetSerializer */
    IUnknown *ser = NULL;
    CHECK(pSer(NULL) == E_POINTER, "RoCreatePropertySetSerializer NULL");
    CHECK(pSer(&ser) == S_OK && ser != NULL, "RoCreatePropertySetSerializer");
    if (ser) ser->lpVtbl->Release(ser);
}

static void test_urlmon(void)
{
    static const char *const exports_new20[] = {
        "AsyncGetClassBits", "CDLGetLongPathNameA", "CDLGetLongPathNameW", "CoInstall",
        "FindMediaType", "FindMediaTypeClass", "GetClassURL", "GetComponentIDFromCLSSPEC",
        "GetMarkOfTheWeb", "IEInstallScope", "IsJITInProgress", "PrivateCoInstall",
        "RegisterMediaTypeClass", "SetSoftwareUpdateAdvertisementState", "URLDownloadA",
        "URLDownloadW", "URLOpenPullStreamA", "UrlMkBuildVersion", "WriteHitLogging",
        "ZonesReInit",
    };
    check_eat_list("urlmon.dll", exports_new20, sizeof(exports_new20) / sizeof(exports_new20[0]));

    HMODULE m = GetModuleHandleA("urlmon.dll");
    if (!m) return;

    HRESULT (WINAPI *pFindMT)(LPCSTR, WORD *) = (void *)GetProcAddress(m, "FindMediaType");
    HRESULT (WINAPI *pRegMTC)(void *, UINT, const LPCSTR *, const GUID *, DWORD) = (void *)GetProcAddress(m, "RegisterMediaTypeClass");
    HRESULT (WINAPI *pFindMTC)(void *, LPCSTR, GUID *, DWORD) = (void *)GetProcAddress(m, "FindMediaTypeClass");
    HRESULT (WINAPI *pGetClsUrl)(LPCWSTR, GUID *) = (void *)GetProcAddress(m, "GetClassURL");
    HRESULT (WINAPI *pGetComp)(void *, char **) = (void *)GetProcAddress(m, "GetComponentIDFromCLSSPEC");
    HRESULT (WINAPI *pMotw)(LPCSTR, LPCSTR, DWORD, char **) = (void *)GetProcAddress(m, "GetMarkOfTheWeb");
    HRESULT (WINAPI *pScope)(DWORD *) = (void *)GetProcAddress(m, "IEInstallScope");
    HRESULT (WINAPI *pJit)(void) = (void *)GetProcAddress(m, "IsJITInProgress");
    HRESULT (WINAPI *pSetAd)(LPCWSTR, DWORD, DWORD, DWORD) = (void *)GetProcAddress(m, "SetSoftwareUpdateAdvertisementState");
    HRESULT (WINAPI *pGetSui)(LPCWSTR, void *) = (void *)GetProcAddress(m, "GetSoftwareUpdateInfo");
    DWORD   (WINAPI *pBuildVer)(void) = (void *)GetProcAddress(m, "UrlMkBuildVersion");
    BOOL    (WINAPI *pHitLog)(const void *) = (void *)GetProcAddress(m, "WriteHitLogging");
    HRESULT (WINAPI *pZonesRe)(DWORD) = (void *)GetProcAddress(m, "ZonesReInit");
    DWORD   (WINAPI *pCdlA)(char *, const char *, DWORD) = (void *)GetProcAddress(m, "CDLGetLongPathNameA");
    DWORD   (WINAPI *pCdlW)(WCHAR *, const WCHAR *, DWORD) = (void *)GetProcAddress(m, "CDLGetLongPathNameW");
    HRESULT (WINAPI *pCoInst)(void *, DWORD, void *, void *, WCHAR *) = (void *)GetProcAddress(m, "CoInstall");
    HRESULT (WINAPI *pPrivInst)(void *, DWORD, void *, void *, WCHAR *) = (void *)GetProcAddress(m, "PrivateCoInstall");
    HRESULT (WINAPI *pAsyncBits)(const GUID *, LPCWSTR, LPCWSTR, DWORD, DWORD, LPCWSTR, void *, DWORD, void *, const GUID *, DWORD) = (void *)GetProcAddress(m, "AsyncGetClassBits");
    HRESULT (WINAPI *pPullA)(IUnknown *, LPCSTR, DWORD, void *) = (void *)GetProcAddress(m, "URLOpenPullStreamA");
    HRESULT (WINAPI *pDlA)(IUnknown *, LPCSTR, DWORD, void *, DWORD) = (void *)GetProcAddress(m, "URLDownloadA");
    HRESULT (WINAPI *pDlW)(IUnknown *, LPCWSTR, DWORD, void *, DWORD) = (void *)GetProcAddress(m, "URLDownloadW");

    WORD cf = 0;
    CHECK(pFindMT("text/html", &cf) == S_OK && cf != 0, "FindMediaType");
    CHECK(pFindMT(NULL, &cf) == E_INVALIDARG, "FindMediaType NULL");

    const char *mtypes[1] = { "application/x-titania-test476" };
    GUID g_in = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } }, g_out = { 0 };
    CHECK(pRegMTC(NULL, 1, mtypes, &g_in, 0) == S_OK, "RegisterMediaTypeClass");
    CHECK(pFindMTC(NULL, "application/x-titania-test476", &g_out, 0) == S_OK && memcmp(&g_in, &g_out, sizeof g_in) == 0, "FindMediaTypeClass roundtrip");

    CHECK(pGetClsUrl(NULL, &g_out) == E_INVALIDARG, "GetClassURL NULL");

    struct { DWORD tyspec; union { GUID clsid; WCHAR *p; BYTE pad[32]; } u; } spec;
    memset(&spec, 0, sizeof spec);
    spec.tyspec = 0; spec.u.clsid = g_in;
    char *comp = NULL;
    CHECK(pGetComp(&spec, &comp) == S_OK && comp && comp[0] == '{', "GetComponentIDFromCLSSPEC");
    if (comp) CoTaskMemFree(comp);

    char *motw = NULL;
    CHECK(pMotw("https://example.com/", NULL, 0, &motw) == S_OK && motw && strstr(motw, "saved from url=(0020)https://example.com/") != NULL, "GetMarkOfTheWeb");
    if (motw) CoTaskMemFree(motw);
    CHECK(pMotw(NULL, NULL, 0, &motw) == E_INVALIDARG, "GetMarkOfTheWeb NULL");

    DWORD scope = 0;
    CHECK(pScope(&scope) == S_OK && scope == 1u && pScope(NULL) == E_INVALIDARG, "IEInstallScope");
    CHECK(pJit() == S_FALSE, "IsJITInProgress");
    CHECK(pBuildVer() == 0x000B0000u, "UrlMkBuildVersion");
    CHECK(pZonesRe(0) == S_OK && pZonesRe(1) == E_INVALIDARG, "ZonesReInit");

    struct {
        ULONG cbSize; DWORD dwFlags, dwAdState; WCHAR *t, *a, *h;
        DWORD i1, i2, u1, u2, a1, a2, res;
    } sdi;
    memset(&sdi, 0, sizeof sdi); sdi.cbSize = sizeof sdi;
    CHECK(pSetAd(L"TitaniaUnit476", 2, 0x00010000u, 0x00000005u) == S_OK, "SetSoftwareUpdateAdvertisementState");
    CHECK(pGetSui(L"TitaniaUnit476", &sdi) == S_OK && sdi.dwAdState == 2 && sdi.a1 == 0x00010000u && sdi.a2 == 5u, "GetSoftwareUpdateInfo reflects ad state");

    struct { DWORD cb; char *url; SYSTEMTIME st, et; char *ext; } hli;
    memset(&hli, 0, sizeof hli); hli.cb = sizeof hli; hli.url = (char *)"https://example.com/hit";
    CHECK(pHitLog(&hli) == TRUE, "WriteHitLogging valid");
    hli.cb = 4;
    CHECK(pHitLog(&hli) == FALSE && pHitLog(NULL) == FALSE, "WriteHitLogging rejects invalid");

    char longA[64] = { 0 };
    WCHAR longW[64] = { 0 };
    CHECK(pCdlA(longA, "C:\\short.txt", 64) > 0 && strcmp(longA, "C:\\short.txt") == 0, "CDLGetLongPathNameA");
    CHECK(pCdlW(longW, L"C:\\short.txt", 64) > 0 && wcscmp(longW, L"C:\\short.txt") == 0, "CDLGetLongPathNameW");
    CHECK(pCdlA(NULL, NULL, 0) == 0 && pCdlW(NULL, NULL, 0) == 0, "CDLGetLongPathName NULL");

    CHECK(pCoInst(NULL, 0, &spec, NULL, NULL) == (HRESULT)0x80040154, "CoInstall unregistered CLSID");
    CHECK(pPrivInst(NULL, 0, NULL, NULL, NULL) == E_INVALIDARG, "PrivateCoInstall NULL");
    CHECK(pAsyncBits(&g_in, NULL, NULL, 0, 0, NULL, NULL, 1, NULL, NULL, 0) == (HRESULT)0x80040154, "AsyncGetClassBits");
    CHECK(pAsyncBits(NULL, NULL, NULL, 0, 0, NULL, NULL, 1, NULL, NULL, 0) == E_INVALIDARG, "AsyncGetClassBits NULL");
    CHECK(pPullA(NULL, NULL, 0, NULL) == E_INVALIDARG, "URLOpenPullStreamA NULL");
    CHECK(pDlA(NULL, NULL, 0, NULL, 0) == E_INVALIDARG, "URLDownloadA NULL");
    CHECK(pDlW(NULL, NULL, 0, NULL, 0) == E_INVALIDARG, "URLDownloadW NULL");
}

/* ================================================================== Part A: 74 Burned Stubs */

static void test_user32_and_imm_stubs(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(u32 && imm, "user32 & imm32 loaded");
    if (!u32 || !imm) return;

    HWND w1 = CreateWindowExA(0, "STATIC", "W1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND w2 = CreateWindowExA(0, "STATIC", "W2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w1 && w2, "test windows created");

    /* Gestures */
    BOOL (WINAPI *pGgi)(HANDLE, void *) = (void *)GetProcAddress(u32, "GetGestureInfo");
    BOOL (WINAPI *pGgea)(HANDLE, UINT, BYTE *) = (void *)GetProcAddress(u32, "GetGestureExtraArgs");
    BOOL (WINAPI *pCgi)(HANDLE) = (void *)GetProcAddress(u32, "CloseGestureInfoHandle");
    GESTUREINFO gi; memset(&gi, 0, sizeof gi);
    CHECK(!pGgi((HANDLE)(ULONG_PTR)1, &gi) && GetLastError() == ERROR_INVALID_PARAMETER, "GetGestureInfo wrong cbSize");
    gi.cbSize = sizeof gi;
    CHECK(!pGgi((HANDLE)(ULONG_PTR)1, &gi) && GetLastError() == ERROR_INVALID_HANDLE, "GetGestureInfo invalid handle");
    BYTE gbuf[8];
    CHECK(!pGgea((HANDLE)(ULONG_PTR)1, 0, gbuf) && GetLastError() == ERROR_INVALID_PARAMETER, "GetGestureExtraArgs 0 len");
    CHECK(!pGgea((HANDLE)(ULONG_PTR)1, sizeof gbuf, gbuf) && GetLastError() == ERROR_INVALID_HANDLE, "GetGestureExtraArgs invalid handle");
    CHECK(!pCgi(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CloseGestureInfoHandle NULL");

    /* DelegateInput / UndelegateInput */
    BOOL (WINAPI *pDel)(void *, void *, void *, void *, void *, void *) = (void *)GetProcAddress(u32, "DelegateInput");
    BOOL (WINAPI *pUndel)(void *, void *) = (void *)GetProcAddress(u32, "UndelegateInput");
    CHECK(pDel(w1, w2, NULL, NULL, NULL, NULL) == TRUE, "DelegateInput valid windows");
    CHECK(pDel(w1, w1, NULL, NULL, NULL, NULL) == FALSE, "DelegateInput same window rejected");
    CHECK(pUndel(w1, w2) == TRUE && pUndel(w1, w2) == FALSE, "UndelegateInput roundtrip");

    /* DragObject / AppCompatFlags / PrintRedir / RegisterSystemThread / SetMessageQueue / SetSysColorsTemp */
    DWORD (WINAPI *pDrag)(HWND, HWND, UINT, ULONG_PTR, HCURSOR) = (void *)GetProcAddress(u32, "DragObject");
    DWORD (WINAPI *pAcf1)(HANDLE) = (void *)GetProcAddress(u32, "GetAppCompatFlags");
    DWORD (WINAPI *pAcf2)(WORD) = (void *)GetProcAddress(u32, "GetAppCompatFlags2");
    BOOL  (WINAPI *pRedir)(HWND) = (void *)GetProcAddress(u32, "IsWindowRedirectedForPrint");
    void  (WINAPI *pRegSys)(DWORD, DWORD) = (void *)GetProcAddress(u32, "RegisterSystemThread");
    BOOL  (WINAPI *pSetMq)(int) = (void *)GetProcAddress(u32, "SetMessageQueue");
    ULONG_PTR (WINAPI *pSysClr)(const DWORD *, const HBRUSH *, ULONG_PTR) = (void *)GetProcAddress(u32, "SetSysColorsTemp");
    BOOL  (WINAPI *pImmInit)(DWORD) = (void *)GetProcAddress(u32, "User32InitializeImmEntryTable");
    BOOL  (WINAPI *pUserInit)(HINSTANCE, DWORD, void *) = (void *)GetProcAddress(u32, "UserClientDllInitialize");
    BOOL  (WINAPI *pWow)(const void *, void *) = (void *)GetProcAddress(u32, "UserRegisterWowHandlers");
    DWORD (WINAPI *pSig)(UINT, DWORD, DWORD, HMODULE) = (void *)GetProcAddress(u32, "UserSignalProc");
    UINT  (WINAPI *pHk)(HWND) = (void *)GetProcAddress(u32, "WINNLSGetIMEHotkey");

    CHECK(pDrag(NULL, (HWND)(ULONG_PTR)0xDEAD, 0, 0, NULL) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "DragObject bad hwnd");
    CHECK(pDrag(w1, w2, 0, 0, NULL) == 0, "DragObject valid hwnds");
    CHECK(pAcf1(NULL) == 0 && pAcf2(0x0A00) == 0 && pAcf2(0x0100) == 0, "GetAppCompatFlags/2");
    CHECK(!pRedir(w1) && !pRedir((HWND)(ULONG_PTR)0xDEAD) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsWindowRedirectedForPrint");
    pRegSys(1, 0);
    CHECK(pSetMq(16) == TRUE && pSetMq(-1) == FALSE, "SetMessageQueue");

    DWORD orig_clr = GetSysColor(0);
    DWORD new_clrs[1] = { 0x00112233u };
    ULONG_PTR saved_h = pSysClr(new_clrs, NULL, 1);
    CHECK(saved_h > 1 && GetSysColor(0) == 0x00112233u, "SetSysColorsTemp apply");
    CHECK(pSysClr(NULL, NULL, saved_h) == 1 && GetSysColor(0) == orig_clr, "SetSysColorsTemp restore");
    CHECK(pSysClr(NULL, NULL, saved_h) == 0, "SetSysColorsTemp double restore fails");

    CHECK(pImmInit(0x19650412u) == TRUE && pImmInit(0x1234u) == FALSE, "User32InitializeImmEntryTable");
    CHECK(pUserInit(u32, DLL_PROCESS_ATTACH, NULL) == TRUE && pUserInit(u32, 99, NULL) == FALSE, "UserClientDllInitialize");
    void *wow_in = (void *)1, *wow_out = (void *)0xdead;
    CHECK(pWow(&wow_in, &wow_out) == TRUE && wow_out == NULL && pWow(NULL, &wow_out) == FALSE, "UserRegisterWowHandlers");
    CHECK(pSig(0x10, GetCurrentThreadId(), 0, NULL) == 0 && pSig(0, 0, 0, NULL) == ERROR_INVALID_PARAMETER, "UserSignalProc");
    CHECK(pHk(w1) == 0 && pHk((HWND)(ULONG_PTR)0xDEAD) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "WINNLSGetIMEHotkey");

    /* IMM32 (5 stubs) */
    BOOL  (WINAPI *pAct)(void *) = (void *)GetProcAddress(imm, "ImmActivateLayout");
    BOOL  (WINAPI *pFree)(DWORD) = (void *)GetProcAddress(imm, "ImmFreeLayout");
    DWORD (WINAPI *pConvW)(void *, void *, LPCWSTR, void *, DWORD, UINT) = (void *)GetProcAddress(imm, "ImmGetConversionListW");
    DWORD (WINAPI *pConvA)(void *, void *, LPCSTR, void *, DWORD, UINT) = (void *)GetProcAddress(imm, "ImmGetConversionListA");
    BOOL  (WINAPI *pTrans)(HWND, UINT, WPARAM, LPARAM) = (void *)GetProcAddress(imm, "ImmTranslateMessage");
    void *(WINAPI *pCreateCtx)(void) = (void *)GetProcAddress(imm, "ImmCreateContext");
    BOOL  (WINAPI *pDestCtx)(void *) = (void *)GetProcAddress(imm, "ImmDestroyContext");

    CHECK(pAct((void *)(ULONG_PTR)0x04090409u) == TRUE && pAct(NULL) == FALSE, "ImmActivateLayout");
    CHECK(pFree(0) == TRUE && pFree(0xFFFF0000u) == FALSE, "ImmFreeLayout");
    void *himc = pCreateCtx();
    CHECK(himc != NULL, "ImmCreateContext");
    if (himc) {
        DWORD needW = pConvW(NULL, himc, L"test", NULL, 0, 1);
        CHECK(needW == 28 + 10, "ImmGetConversionListW size-query");
        BYTE cbuf[64] = { 0 };
        CHECK(pConvW(NULL, himc, L"test", cbuf, sizeof cbuf, 1) == needW, "ImmGetConversionListW fill");
        CHECK(wcscmp((const WCHAR *)(cbuf + 28), L"test") == 0, "ImmGetConversionListW content");
        DWORD needA = pConvA(NULL, himc, "abc", NULL, 0, 1);
        CHECK(needA == 28 + 4 && pConvA(NULL, himc, "abc", cbuf, sizeof cbuf, 1) == needA && strcmp((const char *)(cbuf + 28), "abc") == 0, "ImmGetConversionListA");
        pDestCtx(himc);
    }
    CHECK(pTrans(w1, WM_KEYDOWN, 'A', 0) == FALSE && pTrans(NULL, WM_KEYDOWN, 'A', 0) == FALSE, "ImmTranslateMessage");

    DestroyWindow(w1);
    DestroyWindow(w2);
}

static void test_apphelp_gdi_kernel_misc_stubs(void)
{
    /* apphelp (11 stubs) */
    HMODULE ah = LoadLibraryA("apphelp.dll");
    CHECK(ah != NULL, "apphelp loaded");
    if (ah) {
        HMODULE (WINAPI *pOpenRes)(LPCWSTR) = (void *)GetProcAddress(ah, "SdbOpenApphelpResourceFile");
        DWORD   (WINAPI *pNextMsi)(void *, void *) = (void *)GetProcAddress(ah, "SdbFindNextMsiPackage");
        BOOL    (WINAPI *pCreateMst)(void *, LPCWSTR, void *) = (void *)GetProcAddress(ah, "SdbCreateMsiTransformFile");
        BOOL    (WINAPI *pBefore)(const void *, void *) = (void *)GetProcAddress(ah, "SE_InstallBeforeInit");
        BOOL    (WINAPI *pAfter)(const void *, void *) = (void *)GetProcAddress(ah, "SE_InstallAfterInit");
        void    (WINAPI *pLoaded)(void *) = (void *)GetProcAddress(ah, "SE_DllLoaded");
        void    (WINAPI *pUnloaded)(void *) = (void *)GetProcAddress(ah, "SE_DllUnloaded");
        void    (WINAPI *pRemoved)(void *) = (void *)GetProcAddress(ah, "SE_LdrEntryRemoved");
        BOOL    (WINAPI *pIsShim)(void *) = (void *)GetProcAddress(ah, "SE_IsShimDll");
        BOOL    (__cdecl *pDbg)(DWORD, LPCSTR, LPCSTR, ...) = (void *)GetProcAddress(ah, "ShimDbgPrint");
        BOOL    (WINAPI *pDump)(HWND, HINSTANCE, LPCSTR, int) = (void *)GetProcAddress(ah, "ShimDumpCache");

        CHECK(pOpenRes(L"C:\\NoSuchRes476.dll") == NULL, "SdbOpenApphelpResourceFile missing");
        DWORD fi = 1;
        CHECK(pNextMsi(NULL, &fi) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "SdbFindNextMsiPackage invalid handle");
        CHECK(pCreateMst(NULL, L"a.mst", &fi) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "SdbCreateMsiTransformFile invalid handle");
        CHECK(pBefore(NULL, NULL) == TRUE && pAfter(NULL, NULL) == TRUE, "SE_InstallBefore/AfterInit");
        void *ldr = (void *)ah;
        pLoaded(&ldr); pUnloaded(&ldr); pRemoved(&ldr);
        CHECK(pIsShim(ah) == FALSE && pIsShim(NULL) == FALSE, "SE_IsShimDll");
        CHECK(pDbg(0, "fn476", "val=%d", 42) == TRUE && pDbg(0, "fn476", NULL) == FALSE, "ShimDbgPrint");
        CHECK(pDump(NULL, NULL, "", 0) == TRUE, "ShimDumpCache");
    }

    /* kernel32 & kernelbase (9 stubs) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb  = LoadLibraryA("kernelbase.dll");
    if (k32 && kb) {
        SIZE_T sz = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
        LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, sz);
        CHECK(InitializeProcThreadAttributeList(al, 1, 0, &sz), "InitializeProcThreadAttributeList");
        DeleteProcThreadAttributeList(al);
        DWORD dummy = 1;
        CHECK(!UpdateProcThreadAttribute(al, 0, 0x20002, &dummy, sizeof dummy, NULL, NULL), "DeleteProcThreadAttributeList clears count");
        HeapFree(GetProcessHeap(), 0, al);
        CHECK(!FreeResource(NULL) && InitAtomTable(37), "FreeResource & InitAtomTable");
        SIZE_T (WINAPI *pGC)(DWORD) = (void *)GetProcAddress(k32, "GlobalCompact");
        SIZE_T (WINAPI *pLC)(UINT) = (void *)GetProcAddress(k32, "LocalCompact");
        SIZE_T (WINAPI *pLS)(void *, UINT) = (void *)GetProcAddress(k32, "LocalShrink");
        CHECK(pGC(0) > 0 && pLC(0) > 0 && pLS(NULL, 0) > 0, "Global/LocalCompact/LocalShrink");
        CHECK(pLS((void *)(ULONG_PTR)0xDEAD, 0) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "LocalShrink invalid handle");
        BOOL (WINAPI *pQuirk)(ULONG_PTR) = (void *)GetProcAddress(kb, "QuirkIsEnabled");
        DWORD qid = 123;
        CHECK(pQuirk(0) == FALSE && pQuirk((ULONG_PTR)&qid) == FALSE, "QuirkIsEnabled");
        BOOL (WINAPI *pSetFwW)(LPCWSTR, LPCWSTR, void *, DWORD) = (void *)GetProcAddress(k32, "SetFirmwareEnvironmentVariableW");
        BOOL (WINAPI *pSetFwA)(LPCSTR, LPCSTR, void *, DWORD) = (void *)GetProcAddress(k32, "SetFirmwareEnvironmentVariableA");
        BYTE fwv = 1;
        CHECK(!pSetFwW(L"X", L"{00000000-0000-0000-0000-000000000000}", &fwv, 1), "SetFirmwareEnvironmentVariableW");
        CHECK(!pSetFwA("X", "{00000000-0000-0000-0000-000000000000}", &fwv, 1), "SetFirmwareEnvironmentVariableA");
    }

    /* gdi32 (6 stubs) */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        HDC dc = CreateCompatibleDC(NULL);
        POINT pt = { 7, 9 };
        CHECK(!FixBrushOrgEx(dc, 1, 2, &pt) && pt.x == 7 && pt.y == 9, "FixBrushOrgEx valid DC");
        CHECK(!FixBrushOrgEx(NULL, 1, 2, &pt) && GetLastError() == ERROR_INVALID_HANDLE, "FixBrushOrgEx NULL DC");
        BOOL (WINAPI *pFil)(HDC) = (void *)GetProcAddress(gdi, "FontIsLinked");
        BOOL (WINAPI *pGdiInit)(HANDLE, DWORD, void *) = (void *)GetProcAddress(gdi, "GdiDllInitialize");
        DWORD (WINAPI *pSpoolMsg)(void *, DWORD, void *, DWORD) = (void *)GetProcAddress(gdi, "GdiGetSpoolMessage");
        BOOL (WINAPI *pMetaPr)(HDC) = (void *)GetProcAddress(gdi, "GdiIsMetaPrintDC");
        void (WINAPI *pSetOwn)(HGDIOBJ, HANDLE) = (void *)GetProcAddress(gdi, "SetObjectOwner");
        CHECK(!pFil(dc) && !pFil(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "FontIsLinked");
        CHECK(pGdiInit(gdi, DLL_PROCESS_ATTACH, NULL) == TRUE && pGdiInit(gdi, 99, NULL) == FALSE, "GdiDllInitialize");
        DWORD sbuf = 0xdeadbeef;
        CHECK(pSpoolMsg(&sbuf, sizeof sbuf, NULL, 0) == 0 && sbuf == 0 && GetLastError() == ERROR_NO_MORE_ITEMS, "GdiGetSpoolMessage");
        CHECK(pSpoolMsg(NULL, 4, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GdiGetSpoolMessage NULL");
        CHECK(!pMetaPr(dc) && !pMetaPr(NULL), "GdiIsMetaPrintDC");
        pSetOwn(dc, (HANDLE)(ULONG_PTR)1);
        pSetOwn(dc, NULL);
        DeleteDC(dc);
    }

    /* tbs (6) & vdmdbg (2) */
    HMODULE tbs = LoadLibraryA("tbs.dll");
    HMODULE vdm = LoadLibraryA("vdmdbg.dll");
    if (tbs) {
        UINT32 (WINAPI *pWinKey)(UINT32) = (void *)GetProcAddress(tbs, "Tbsi_Create_Windows_Key");
        UINT32 (WINAPI *pFlt)(const BYTE *, UINT32, UINT32, BYTE *, UINT32 *, UINT32) = (void *)GetProcAddress(tbs, "Tbsi_FilterLog");
        UINT32 (WINAPI *pCan)(void *) = (void *)GetProcAddress(tbs, "Tbsip_Cancel_Commands");
        UINT32 (WINAPI *pCls)(void *) = (void *)GetProcAddress(tbs, "Tbsip_Context_Close");
        UINT32 (WINAPI *pInt)(void *) = (void *)GetProcAddress(tbs, "Tbsip_TestInterruptInformation");
        UINT32 (WINAPI *pMor)(void *) = (void *)GetProcAddress(tbs, "Tbsip_TestMorBit");
        CHECK(pWinKey(0) == 0x8028400Fu && pWinKey(0x1234u) == 0x80284002u, "Tbsi_Create_Windows_Key");
        BYTE inlog[4] = { 1, 2, 3, 4 }, outlog[4] = { 0 };
        UINT32 outsz = 0;
        CHECK(pFlt(inlog, 4, 0, NULL, &outsz, 0) == 0x80284005u && outsz == 4, "Tbsi_FilterLog size-query");
        CHECK(pFlt(inlog, 4, 0, outlog, &outsz, 0) == 0 && memcmp(inlog, outlog, 4) == 0, "Tbsi_FilterLog copy");
        CHECK(pCan((void *)1) == 0x80284004u && pCls((void *)1) == 0x80284004u, "Tbsip_Cancel/Close");
        CHECK(pInt((void *)1) == 0x80284004u && pMor((void *)1) == 0x80284004u, "Tbsip_TestInterrupt/MorBit");
    }
    if (vdm) {
        INT (WINAPI *pEP)(void *, LPARAM) = (void *)GetProcAddress(vdm, "VDMEnumProcessWOW");
        INT (WINAPI *pET)(DWORD, void *, LPARAM) = (void *)GetProcAddress(vdm, "VDMEnumTaskWOW");
        CHECK(pEP(NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "VDMEnumProcessWOW NULL");
        CHECK(pET(GetCurrentProcessId(), NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "VDMEnumTaskWOW NULL");
    }

    /* Misc 18 stubs */
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (dwm) {
        HRESULT (WINAPI *pSpp)(HWND, void *) = (void *)GetProcAddress(dwm, "DwmSetPresentParameters");
        HWND hw = CreateWindowExA(0, "STATIC", "DWM", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
        DWORD pp[10] = { 40 };
        CHECK(pSpp(NULL, pp) == E_NOTIMPL && pSpp(hw, NULL) == E_INVALIDARG && pSpp(hw, pp) == E_NOTIMPL, "DwmSetPresentParameters");
        DestroyWindow(hw);
    }
    HMODULE mf = LoadLibraryA("mfplat.dll");
    if (mf) {
        BOOL (WINAPI *pFe)(DWORD) = (void *)GetProcAddress(mf, "MFIsFeatureEnabled");
        BOOL (WINAPI *pQt)(DWORD) = (void *)GetProcAddress(mf, "MFIsQueueThread");
        CHECK(!pFe(1) && !pFe(99) && !pQt(0) && !pQt(1), "MFIsFeatureEnabled / MFIsQueueThread");
    }
    HMODULE oldlg = LoadLibraryA("oledlg.dll");
    if (oldlg) {
        int (__cdecl *pPA)(int, HWND, ...) = (void *)GetProcAddress(oldlg, "OleUIPromptUserA");
        int (__cdecl *pPW)(int, HWND, ...) = (void *)GetProcAddress(oldlg, "OleUIPromptUserW");
        CHECK(pPA(1, NULL, "Title") == IDCANCEL && pPA(0, NULL, "T") == IDCANCEL, "OleUIPromptUserA");
        CHECK(pPW(1, NULL, L"Title") == IDCANCEL && pPW(0, NULL, L"T") == IDCANCEL, "OleUIPromptUserW");
    }
    HMODULE pwr = LoadLibraryA("powrprof.dll");
    if (pwr) {
        BOOLEAN (WINAPI *pAdm)(void *) = (void *)GetProcAddress(pwr, "IsAdminOverrideActive");
        BOOLEAN (WINAPI *pSusp)(BOOLEAN, BOOLEAN, BOOLEAN) = (void *)GetProcAddress(pwr, "SetSuspendState");
        DWORD app[6] = { 0 };
        CHECK(!pAdm(NULL) && GetLastError() == ERROR_INVALID_PARAMETER && !pAdm(app), "IsAdminOverrideActive");
        CHECK(!pSusp(FALSE, FALSE, FALSE), "SetSuspendState refuses cleanly");
    }
    HMODULE ws = LoadLibraryA("winspool.drv");
    HMODULE ss = LoadLibraryA("spoolss.dll");
    if (ws && ss) {
        HANDLE (WINAPI *pConn)(HWND, DWORD) = (void *)GetProcAddress(ws, "ConnectToPrinterDlg");
        DWORD  (WINAPI *pPerf)(LPWSTR) = (void *)GetProcAddress(ws, "PerfOpen");
        HANDLE (WINAPI *pRev)(void) = (void *)GetProcAddress(ss, "RevertToPrinterSelf");
        BOOL   (WINAPI *pImp)(HANDLE) = (void *)GetProcAddress(ss, "ImpersonatePrinterClient");
        CHECK(pConn(NULL, 1) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "ConnectToPrinterDlg bad flags");
        CHECK(pConn(NULL, 0) == NULL, "ConnectToPrinterDlg cancelled");
        CHECK(pPerf(NULL) == 0 && pPerf((LPWSTR)L"Default") == 0, "PerfOpen");
        HANDLE tok = pRev();
        CHECK(pImp(tok) == TRUE && pImp(NULL) == FALSE, "ImpersonatePrinterClient");
    }
    HMODULE atl = LoadLibraryA("atl.dll");
    if (atl) {
        DWORD (WINAPI *pVer)(void *) = (void *)GetProcAddress(atl, "AtlGetVersion");
        CHECK(pVer(NULL) == 0x0300u, "AtlGetVersion");
    }
    HMODULE dci = LoadLibraryA("dciman32.dll");
    if (dci) {
        BOOL (WINAPI *pEp)(HINSTANCE, DWORD, void *) = (void *)GetProcAddress(dci, "DllEntryPoint");
        CHECK(pEp(dci, DLL_PROCESS_ATTACH, NULL) == TRUE && pEp(dci, 99, NULL) == FALSE, "dciman32 DllEntryPoint");
    }
    HMODULE msimg = LoadLibraryA("msimg32.dll");
    if (msimg) {
        BOOL (WINAPI *pDi)(HANDLE, DWORD, void *) = (void *)GetProcAddress(msimg, "DllInitialize");
        CHECK(pDi(msimg, DLL_PROCESS_ATTACH, NULL) == TRUE && pDi(msimg, 99, NULL) == FALSE, "msimg32 DllInitialize");
    }
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    if (ntd) {
        LONG (WINAPI *pCpu)(USHORT *, void **, void **) = (void *)GetProcAddress(ntd, "RtlWow64GetCurrentCpuArea");
        if (pCpu) {
            USHORT mach = 0xFFFF; void *c1 = (void *)1, *c2 = (void *)2;
            CHECK(pCpu(&mach, &c1, &c2) == (LONG)0xC00000BB && mach == 0 && c1 == NULL && c2 == NULL, "RtlWow64GetCurrentCpuArea");
        }
    }
    HMODULE ogl = LoadLibraryA("opengl32.dll");
    if (ogl) {
        BOOL (WINAPI *pDlp)(HDC, int, int, UINT, void *) = (void *)GetProcAddress(ogl, "wglDescribeLayerPlane");
        BYTE lp[40];
        CHECK(!pDlp(NULL, 1, 1, sizeof lp, lp) && GetLastError() == ERROR_INVALID_HANDLE, "wglDescribeLayerPlane NULL DC");
    }
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    if (uxt) {
        DWORD (WINAPI *pImm)(BOOL, BOOL) = (void *)GetProcAddress(uxt, "GetImmersiveUserColorSetPreference");
        CHECK(pImm(FALSE, TRUE) == 0 && pImm(TRUE, TRUE) == 0, "GetImmersiveUserColorSetPreference");
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_olecli32();
    test_olesvr32();
    test_wintypes();
    test_urlmon();
    test_user32_and_imm_stubs();
    test_apphelp_gdi_kernel_misc_stubs();
    CoUninitialize();

    if (g_failures) {
        fprintf(stderr, "STUB_BURN_476 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("STUB_BURN_476 OK\n");
    return 0;
}
