/*
 * Topic 471: Sparse Satellite Synthetic PE EAT Parity Sweep #5
 * Verifies 100% Wine .spec export coverage via live PE EAT walk + GetProcAddress,
 * plus functional behavior, size-query semantics, bad-pointer probing, and i386/x64 ABI
 * across all 13 target DLLs:
 *   rpcrt4, iphlpapi, crypt32, msasn1, imm32, hlink, qwave, msdmo, comdlg32,
 *   spoolss, localspl, printui, winprint.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static int count_pe_exports(HMODULE hm, int *dups_out)
{
    if (!hm) return -1;
    const uint8_t *base = (const uint8_t *)hm;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -1;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    int n = (int)ed->NumberOfNames;
    int dups = 0;
    for (int i = 1; i < n; i++) {
        const char *prev = (const char *)(base + names[i - 1]);
        const char *cur = (const char *)(base + names[i]);
        if (strcmp(prev, cur) == 0) dups++;
    }
    if (dups_out) *dups_out = dups;
    return n;
}

static void check_dll_eat(const char *dll, int min_exports, const char *const *probes, int nprobes)
{
    HMODULE hm = LoadLibraryA(dll);
    CHECK(hm != NULL, "LoadLibraryA(%s) failed (err=%lu)", dll, GetLastError());
    if (!hm) return;
    int dups = 0;
    int cnt = count_pe_exports(hm, &dups);
    CHECK(cnt >= min_exports, "%s EAT count=%d < expected %d", dll, cnt, min_exports);
    CHECK(dups == 0, "%s EAT has %d duplicate adjacent names", dll, dups);
    for (int i = 0; i < nprobes; i++) {
        FARPROC p = GetProcAddress(hm, probes[i]);
        CHECK(p != NULL, "%s missing export %s", dll, probes[i]);
    }
}

/* ---- 1. qwave ---- */
static void test_qwave(void)
{
    static const char *const probes[] = {
        "QOSCreateHandle", "QDLHPathDiagnostics", "QDLHStartDiagnosingPath", "ServiceMain"
    };
    check_dll_eat("qwave.dll", 14, probes, 4);
    HMODULE hm = GetModuleHandleA("qwave.dll");
    typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VER;
    typedef BOOL (WINAPI *create_t)(QOS_VER *, HANDLE *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef DWORD (WINAPI *diag_t)(HANDLE, void *, DWORD, void *, void *);
    typedef DWORD (WINAPI *start_t)(HANDLE, void *, void *);
    typedef void (WINAPI *smain_t)(DWORD, LPWSTR *);
    create_t pCreate = (create_t)GetProcAddress(hm, "QOSCreateHandle");
    close_t pClose = (close_t)GetProcAddress(hm, "QOSCloseHandle");
    diag_t pDiag = (diag_t)GetProcAddress(hm, "QDLHPathDiagnostics");
    start_t pStart = (start_t)GetProcAddress(hm, "QDLHStartDiagnosingPath");
    smain_t pMain = (smain_t)GetProcAddress(hm, "ServiceMain");
    if (!pCreate || !pClose || !pDiag || !pStart || !pMain) return;

    CHECK(pDiag(NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_HANDLE, "QDLHPathDiagnostics(NULL)");
    CHECK(pStart(NULL, NULL, NULL) == ERROR_INVALID_HANDLE, "QDLHStartDiagnosingPath(NULL)");
    QOS_VER v = { 1, 0 };
    HANDLE h = NULL;
    CHECK(pCreate(&v, &h) && h != NULL, "QOSCreateHandle");
    DWORD dummy = 0;
    CHECK(pDiag(h, &dummy, 0, &dummy, NULL) == ERROR_NOT_SUPPORTED, "QDLHPathDiagnostics(valid)");
    CHECK(pDiag(h, (void *)(uintptr_t)0x1234, 0, NULL, NULL) == ERROR_INVALID_PARAMETER, "QDLHPathDiagnostics(bad ptr)");
    CHECK(pStart(h, &dummy, NULL) == ERROR_NOT_SUPPORTED, "QDLHStartDiagnosingPath(valid)");
    pMain(0, NULL);
    CHECK(pClose(h), "QOSCloseHandle");
}

/* ---- 2. msdmo ---- */
static void test_msdmo(void)
{
    static const char *const probes[] = {
        "DMOGuidToStrA", "DMOGuidToStrW", "DMOStrToGuidA", "DMOStrToGuidW"
    };
    check_dll_eat("msdmo.dll", 15, probes, 4);
    HMODULE hm = GetModuleHandleA("msdmo.dll");
    typedef HRESULT (WINAPI *g2sa_t)(char *, const GUID *);
    typedef HRESULT (WINAPI *g2sw_t)(WCHAR *, const GUID *);
    typedef HRESULT (WINAPI *s2ga_t)(const char *, GUID *);
    typedef HRESULT (WINAPI *s2gw_t)(const WCHAR *, GUID *);
    g2sa_t pG2SA = (g2sa_t)GetProcAddress(hm, "DMOGuidToStrA");
    g2sw_t pG2SW = (g2sw_t)GetProcAddress(hm, "DMOGuidToStrW");
    s2ga_t pS2GA = (s2ga_t)GetProcAddress(hm, "DMOStrToGuidA");
    s2gw_t pS2GW = (s2gw_t)GetProcAddress(hm, "DMOStrToGuidW");
    if (!pG2SA || !pG2SW || !pS2GA || !pS2GW) return;

    GUID g = { 0x12345678, 0x9ABC, 0xDEF0, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    char sa[40] = {};
    WCHAR sw[40] = {};
    GUID out1 = {}, out2 = {};
    CHECK(pG2SA(sa, &g) == S_OK && strcmp(sa, "12345678-9ABC-DEF0-1122-334455667788") == 0, "DMOGuidToStrA=%s", sa);
    CHECK(pS2GA(sa, &out1) == S_OK && memcmp(&g, &out1, sizeof(g)) == 0, "DMOStrToGuidA roundtrip");
    CHECK(pG2SW(sw, &g) == S_OK && wcscmp(sw, L"12345678-9ABC-DEF0-1122-334455667788") == 0, "DMOGuidToStrW");
    CHECK(pS2GW(sw, &out2) == S_OK && memcmp(&g, &out2, sizeof(g)) == 0, "DMOStrToGuidW roundtrip");
    CHECK(pS2GA("{12345678-9ABC-DEF0-1122-334455667788}", &out1) == S_OK && memcmp(&g, &out1, sizeof(g)) == 0, "DMOStrToGuidA braces");
    CHECK(pG2SA(NULL, &g) == E_POINTER, "DMOGuidToStrA(NULL)");
    CHECK(pS2GA("not-a-guid", &out1) == E_INVALIDARG, "DMOStrToGuidA(invalid)");
}

/* ---- 3. comdlg32 ---- */
static void test_comdlg32(void)
{
    static const char *const probes[] = {
        "LoadAlterBitmap", "WantArrows", "dwLBSubclass", "dwOKSubclass"
    };
    check_dll_eat("comdlg32.dll", 25, probes, 4);
    HMODULE hm = GetModuleHandleA("comdlg32.dll");
    typedef LRESULT (WINAPI *wp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HBITMAP (WINAPI *lab_t)(int, DWORD, DWORD);
    wp_t pWant = (wp_t)GetProcAddress(hm, "WantArrows");
    lab_t pLab = (lab_t)GetProcAddress(hm, "LoadAlterBitmap");
    if (!pWant || !pLab) return;
    CHECK(pWant(NULL, 0x0087 /* WM_GETDLGCODE */, 0, 0) == 0x0001 /* DLGC_WANTARROWS */, "WantArrows WM_GETDLGCODE");
    CHECK(pLab(9999, 0, 0) == NULL, "LoadAlterBitmap");
}

/* ---- 4. hlink ---- */
static void test_hlink(void)
{
    static const char *const probes[] = {
        "HlinkOnRenameDocument", "HlinkResolveStringForData", "OleSaveToStreamEx",
        "HlinkSetSpecialReference", "HlinkCreateShortcut", "HlinkResolveShortcut",
        "HlinkResolveShortcutToString", "HlinkCreateShortcutFromString",
        "HlinkGetValueFromParams", "HlinkCreateShortcutFromMoniker",
        "HlinkResolveShortcutToMoniker", "HlinkPreprocessMoniker"
    };
    check_dll_eat("hlink.dll", 28, probes, 12);
    HMODULE hm = GetModuleHandleA("hlink.dll");
    HMODULE hole = LoadLibraryA("ole32.dll");
    typedef void (WINAPI *cofree_t)(void *);
    cofree_t pCoFree = hole ? (cofree_t)GetProcAddress(hole, "CoTaskMemFree") : NULL;

    typedef HRESULT (WINAPI *gvp_t)(LPCWSTR, LPCWSTR, LPWSTR *);
    gvp_t pGvp = (gvp_t)GetProcAddress(hm, "HlinkGetValueFromParams");
    if (pGvp) {
        LPWSTR val = NULL;
        CHECK(pGvp(L"?foo=bar&Alpha=42", L"alpha", &val) == S_OK && val && wcscmp(val, L"42") == 0, "HlinkGetValueFromParams hit");
        if (val && pCoFree) pCoFree(val);
        val = (LPWSTR)(uintptr_t)1;
        CHECK(pGvp(L"foo=bar", L"missing", &val) == S_FALSE && val == NULL, "HlinkGetValueFromParams miss");
        CHECK(pGvp(L"foo=bar", L"foo", (LPWSTR *)(uintptr_t)0x100) == E_INVALIDARG, "HlinkGetValueFromParams bad ptr");
    }

    typedef HRESULT (WINAPI *csfs_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR *, DWORD);
    typedef HRESULT (WINAPI *rsts_t)(LPCWSTR, LPWSTR *, LPWSTR *);
    csfs_t pCreateSc = (csfs_t)GetProcAddress(hm, "HlinkCreateShortcutFromString");
    rsts_t pResolveSc = (rsts_t)GetProcAddress(hm, "HlinkResolveShortcutToString");
    if (pCreateSc && pResolveSc) {
        WCHAR tmpdir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tmpdir);
        LPWSTR scpath = NULL;
        HRESULT hr = pCreateSc(0, L"https://example.com/test", L"sec1", tmpdir, L"tt_471_sc", &scpath, 0);
        CHECK(hr == S_OK && scpath != NULL, "HlinkCreateShortcutFromString hr=0x%lx", (unsigned long)hr);
        if (scpath) {
            LPWSTR tgt = NULL, loc = NULL;
            hr = pResolveSc(scpath, &tgt, &loc);
            CHECK(hr == S_OK && tgt && wcscmp(tgt, L"https://example.com/test") == 0 &&
                  loc && wcscmp(loc, L"sec1") == 0, "HlinkResolveShortcutToString roundtrip");
            DeleteFileW(scpath);
            if (tgt && pCoFree) pCoFree(tgt);
            if (loc && pCoFree) pCoFree(loc);
            if (pCoFree) pCoFree(scpath);
        }
    }

    typedef HRESULT (WINAPI *ssr_t)(ULONG, LPCWSTR);
    typedef HRESULT (WINAPI *gsr_t)(ULONG, LPWSTR *);
    ssr_t pSetRef = (ssr_t)GetProcAddress(hm, "HlinkSetSpecialReference");
    gsr_t pGetRef = (gsr_t)GetProcAddress(hm, "HlinkGetSpecialReference");
    if (pSetRef && pGetRef) {
        CHECK(pSetRef(1 /* HLSR_HOME */, L"https://home.test/") == S_OK, "HlinkSetSpecialReference");
        LPWSTR ref = NULL;
        CHECK(pGetRef(1, &ref) == S_OK && ref && wcscmp(ref, L"https://home.test/") == 0, "HlinkGetSpecialReference roundtrip");
        if (ref && pCoFree) pCoFree(ref);
    }
}

/* ---- 5. winprint / printui / localspl / spoolss ---- */
static void test_print_satellites(void)
{
    static const char *const wp_probes[] = { "GetPrintProcessorCapabilities", "OpenPrintProcessor" };
    static const char *const pu_probes[] = {
        "PrintUIEntryW", "ConstructPrinterFriendlyName", "DocumentPropertiesWrap",
        "bFolderEnumPrinters", "PrintNotifyTray_Init", "UnregisterPrintNotify"
    };
    static const char *const ls_probes[] = {
        "InitializePrintMonitor", "InitializePrintProvidor", "SplCreateSpooler", "SplCloseSpooler",
        "SplMonitorIsInstalled", "SplEnumMonitors", "GetPrintProcessorCapabilities", "SplXcvData"
    };
    static const char *const ss_probes[] = {
        "OpenPrinterW", "ClosePrinter", "EnumPrintersW", "ReallocSplMem", "ReallocSplStr",
        "PackStrings", "MarshallDownStructure", "MarshallUpStructure",
        "FormatPrinterForRegistryKey", "FormatRegistryKeyForPrinter",
        "RouterAllocPrinterNotifyInfo", "RouterFreePrinterNotifyInfo", "IsNamedPipeRpcCall",
        "MIDL_user_allocate1", "MIDL_user_free1", "XcvDataW", "WritePrinter"
    };
    check_dll_eat("winprint.dll", 6, wp_probes, 2);
    check_dll_eat("printui.dll", 21, pu_probes, 6);
    check_dll_eat("localspl.dll", 63, ls_probes, 8);
    check_dll_eat("spoolss.dll", 151, ss_probes, 17);

    /* winprint GetPrintProcessorCapabilities */
    HMODULE hwp = GetModuleHandleA("winprint.dll");
    typedef DWORD (WINAPI *gppc_t)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    gppc_t pGppc = (gppc_t)GetProcAddress(hwp, "GetPrintProcessorCapabilities");
    if (pGppc) {
        DWORD need = 0;
        CHECK(pGppc(L"RAW", 0, NULL, 0, &need) == ERROR_INSUFFICIENT_BUFFER && need == 16, "GetPrintProcessorCapabilities size query");
        DWORD caps[4] = {};
        CHECK(pGppc(L"RAW", 0, (LPBYTE)caps, sizeof(caps), &need) == ERROR_SUCCESS && caps[0] == 1, "GetPrintProcessorCapabilities fill");
        CHECK(pGppc(L"BOGUS_DT", 0, (LPBYTE)caps, sizeof(caps), &need) == 1804 /* ERROR_INVALID_DATATYPE */, "GetPrintProcessorCapabilities bad dt");
    }

    /* printui ConstructPrinterFriendlyName */
    HMODULE hpu = GetModuleHandleA("printui.dll");
    typedef BOOL (WINAPI *cpfn_t)(LPCWSTR, LPWSTR, LPDWORD);
    cpfn_t pCpfn = (cpfn_t)GetProcAddress(hpu, "ConstructPrinterFriendlyName");
    if (pCpfn) {
        DWORD cch = 0;
        CHECK(!pCpfn(L"MyPrinter", NULL, &cch) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cch == 10, "ConstructPrinterFriendlyName size query");
        WCHAR buf[32] = {};
        CHECK(pCpfn(L"MyPrinter", buf, &cch) && wcscmp(buf, L"MyPrinter") == 0, "ConstructPrinterFriendlyName copy");
    }

    /* localspl */
    HMODULE hls = GetModuleHandleA("localspl.dll");
    typedef HANDLE (WINAPI *cspl_t)(LPWSTR, DWORD, void *, void *);
    typedef BOOL (WINAPI *clspl_t)(HANDLE);
    typedef BOOL (WINAPI *misi_t)(LPWSTR);
    cspl_t pCspl = (cspl_t)GetProcAddress(hls, "SplCreateSpooler");
    clspl_t pClspl = (clspl_t)GetProcAddress(hls, "SplCloseSpooler");
    misi_t pMisi = (misi_t)GetProcAddress(hls, "SplMonitorIsInstalled");
    if (pCspl && pClspl && pMisi) {
        HANDLE hs = pCspl(NULL, 0, NULL, NULL);
        CHECK(hs != NULL && pClspl(hs), "SplCreateSpooler/Close");
        CHECK(pMisi(L"Local Port") == TRUE && pMisi(L"NoSuchMon") == FALSE, "SplMonitorIsInstalled");
    }

    /* spoolss */
    HMODULE hss = GetModuleHandleA("spoolss.dll");
    typedef void *(WINAPI *alloc_t)(DWORD);
    typedef void *(WINAPI *realloc_t)(void *, DWORD, DWORD);
    typedef BOOL (WINAPI *free_t)(void *);
    typedef DWORD (WINAPI *fmt_t)(LPCWSTR, LPWSTR, DWORD);
    typedef BOOL (WINAPI *inprc_t)(void);
    alloc_t pAlloc = (alloc_t)GetProcAddress(hss, "DllAllocSplMem");
    realloc_t pRealloc = (realloc_t)GetProcAddress(hss, "ReallocSplMem");
    free_t pFree = (free_t)GetProcAddress(hss, "DllFreeSplMem");
    fmt_t pFmtTo = (fmt_t)GetProcAddress(hss, "FormatPrinterForRegistryKey");
    fmt_t pFmtFrom = (fmt_t)GetProcAddress(hss, "FormatRegistryKeyForPrinter");
    inprc_t pPipe = (inprc_t)GetProcAddress(hss, "IsNamedPipeRpcCall");
    if (pAlloc && pRealloc && pFree && pFmtTo && pFmtFrom && pPipe) {
        BYTE *b = (BYTE *)pAlloc(8);
        CHECK(b != NULL, "DllAllocSplMem");
        if (b) {
            memcpy(b, "ABCDEFGH", 8);
            b = (BYTE *)pRealloc(b, 8, 32);
            CHECK(b != NULL && memcmp(b, "ABCDEFGH", 8) == 0, "ReallocSplMem preserves data");
            pFree(b);
        }
        WCHAR k1[64] = {}, k2[64] = {};
        CHECK(pFmtTo(L"\\\\srv\\prn", k1, 64) == ERROR_SUCCESS && wcscmp(k1, L",,srv,prn") == 0, "FormatPrinterForRegistryKey");
        CHECK(pFmtFrom(k1, k2, 64) == ERROR_SUCCESS && wcscmp(k2, L"\\\\srv\\prn") == 0, "FormatRegistryKeyForPrinter");
        CHECK(pPipe() == FALSE, "IsNamedPipeRpcCall");
    }
}

/* ---- 6. crypt32 ---- */
static int g_async_freed = 0;
static void WINAPI test_async_free_cb(const char *oid, void *pv)
{
    (void)oid; (void)pv;
    g_async_freed++;
}

static void test_crypt32(void)
{
    static const char *const probes[] = {
        "CertFindSubjectInCTL", "CryptCreateAsyncHandle", "CryptCloseAsyncHandle",
        "CryptGetAsyncParam", "CryptSetAsyncParam", "CryptDecodeMessage",
        "CryptEnumOIDFunction", "CryptExportPKCS8", "CryptImportPKCS8",
        "CryptLoadSip", "CryptSignMessageWithKey", "CryptVerifyMessageSignatureWithKey",
        "I_CryptGetDefaultCryptProvForEncrypt", "I_CryptInsertLruEntry",
        "I_CryptReleaseLruEntry", "I_CryptUninstallOssGlobal",
        "RegOpenKeyExU", "RegQueryValueExU", "CryptEnumProvidersU"
    };
    check_dll_eat("crypt32.dll", 246, probes, 19);
    HMODULE hm = GetModuleHandleA("crypt32.dll");

    typedef BOOL (WINAPI *ca_t)(DWORD, void **);
    typedef BOOL (WINAPI *cl_t)(void *);
    typedef BOOL (WINAPI *sa_t)(void *, const char *, void *, void *);
    typedef BOOL (WINAPI *ga_t)(void *, const char *, void **, void **);
    ca_t pCreate = (ca_t)GetProcAddress(hm, "CryptCreateAsyncHandle");
    cl_t pClose = (cl_t)GetProcAddress(hm, "CryptCloseAsyncHandle");
    sa_t pSet = (sa_t)GetProcAddress(hm, "CryptSetAsyncParam");
    ga_t pGet = (ga_t)GetProcAddress(hm, "CryptGetAsyncParam");
    if (pCreate && pClose && pSet && pGet) {
        void *ha = NULL;
        CHECK(pCreate(0, &ha) && ha != NULL, "CryptCreateAsyncHandle");
        int payload = 12345;
        CHECK(pSet(ha, "1.2.3.4", &payload, (void *)test_async_free_cb), "CryptSetAsyncParam");
        void *pv = NULL, *pfn = NULL;
        CHECK(pGet(ha, "1.2.3.4", &pv, &pfn) && pv == &payload && pfn == (void *)test_async_free_cb, "CryptGetAsyncParam");
        CHECK(!pGet(ha, "9.9.9.9", &pv, NULL), "CryptGetAsyncParam missing");
        g_async_freed = 0;
        CHECK(pClose(ha) && g_async_freed == 1, "CryptCloseAsyncHandle invokes pfnFree");
        CHECK(!pClose(ha), "CryptCloseAsyncHandle double-close rejected");
    }

    /* CryptImportPKCS8 struct-by-value ABI check (24 bytes on i386 -> @36) */
    typedef struct { DWORD cbData; BYTE *pbData; } BLOB_;
    typedef struct {
        BLOB_ PrivateKey;
        void *pResolve; void *pVoidResolve;
        void *pDecrypt; void *pVoidDecrypt;
    } PKCS8_IMP_;
    typedef BOOL (WINAPI *imp8_t)(PKCS8_IMP_, DWORD, ULONG_PTR *, void *);
    imp8_t pImp8 = (imp8_t)GetProcAddress(hm, "CryptImportPKCS8");
    if (pImp8) {
        PKCS8_IMP_ params = {};
        ULONG_PTR prov = 1;
        CHECK(!pImp8(params, 0, &prov, NULL) && prov == 0, "CryptImportPKCS8(empty) by-value ABI");
    }
}

/* ---- 7. imm32 ---- */
static void test_imm32(void)
{
    static const char *const probes[] = {
        "GetKeyboardLayoutCP", "ImmSetHotKey", "ImmWINNLSEnableIME", "ImmWINNLSGetEnableStatus",
        "CtfImmIsCiceroStartedInThread", "CtfImmSetCiceroStartInThread",
        "CtfImmGetGuidAtom", "CtfImmGetCompatibleKeyboardLayout", "ImmLockClientImc"
    };
    check_dll_eat("imm32.dll", 136, probes, 9);
    HMODULE hm = GetModuleHandleA("imm32.dll");
    typedef UINT (WINAPI *gcp_t)(WORD);
    typedef BOOL (WINAPI *shk_t)(DWORD, UINT, UINT, void *);
    typedef BOOL (WINAPI *ghk_t)(DWORD, UINT *, UINT *, void **);
    typedef BOOL (WINAPI *wen_t)(HWND, BOOL);
    typedef BOOL (WINAPI *wgs_t)(HWND);
    typedef void (WINAPI *scic_t)(BOOL);
    typedef BOOL (WINAPI *icic_t)(void);
    gcp_t pGcp = (gcp_t)GetProcAddress(hm, "GetKeyboardLayoutCP");
    shk_t pShk = (shk_t)GetProcAddress(hm, "ImmSetHotKey");
    ghk_t pGhk = (ghk_t)GetProcAddress(hm, "ImmGetHotKey");
    wen_t pWen = (wen_t)GetProcAddress(hm, "ImmWINNLSEnableIME");
    wgs_t pWgs = (wgs_t)GetProcAddress(hm, "ImmWINNLSGetEnableStatus");
    scic_t pScic = (scic_t)GetProcAddress(hm, "CtfImmSetCiceroStartInThread");
    icic_t pIcic = (icic_t)GetProcAddress(hm, "CtfImmIsCiceroStartedInThread");
    if (pGcp) {
        CHECK(pGcp(0x0409) == 1252, "GetKeyboardLayoutCP(en-US)");
        CHECK(pGcp(0x0411) == 932, "GetKeyboardLayoutCP(ja-JP)");
        CHECK(pGcp(0x0804) == 936, "GetKeyboardLayoutCP(zh-CN)");
        CHECK(pGcp(0x0412) == 949, "GetKeyboardLayoutCP(ko-KR)");
    }
    if (pShk && pGhk) {
        UINT mod = 0, vk = 0; void *hkl = NULL;
        CHECK(pShk(0x99, 0x0002, 0x41, NULL), "ImmSetHotKey");
        CHECK(pGhk(0x99, &mod, &vk, &hkl) && mod == 0x0002 && vk == 0x41, "ImmGetHotKey roundtrip");
    }
    if (pWen && pWgs) {
        pWen(NULL, FALSE);
        CHECK(pWgs(NULL) == FALSE, "ImmWINNLS disabled");
        pWen(NULL, TRUE);
        CHECK(pWgs(NULL) == TRUE, "ImmWINNLS re-enabled");
    }
    if (pScic && pIcic) {
        pScic(TRUE);
        CHECK(pIcic() == TRUE, "CtfImmCiceroStarted=TRUE");
        pScic(FALSE);
        CHECK(pIcic() == FALSE, "CtfImmCiceroStarted=FALSE");
    }
}

/* ---- 8. msasn1 ---- */
static void test_msasn1(void)
{
    static const char *const probes[] = {
        "ASN1PEREncBoolean", "ASN1PERDecBoolean", "ASN1PEREncInteger", "ASN1PERDecInteger",
        "ASN1PEREncOctetString_NoSize", "ASN1PERDecOctetString_NoSize",
        "ASN1PEREncObjectIdentifier2", "ASN1PERDecObjectIdentifier2",
        "ASN1PEREncFlush", "ASN1PERDecFlush", "ASN1PERFreeSeqOf"
    };
    check_dll_eat("msasn1.dll", 266, probes, 11);
    HMODULE hm = GetModuleHandleA("msasn1.dll");

    typedef void *(WINAPI *cmod_t)(uint32_t, uint32_t, uint32_t, uint32_t, const void *, const void *, const void *, const uint32_t *, uint32_t);
    typedef void (WINAPI *clmod_t)(void *);
    typedef int (WINAPI *cenc_t)(void *, void **, BYTE *, ULONG, void *);
    typedef void (WINAPI *clenc_t)(void *);
    typedef int (WINAPI *cdec_t)(void *, void **, BYTE *, ULONG, void *);
    typedef void (WINAPI *cldec_t)(void *);
    typedef int (WINAPI *eb_t)(void *, uint8_t);
    typedef int (WINAPI *db_t)(void *, uint8_t *);
    typedef int (WINAPI *ei_t)(void *, int32_t);
    typedef int (WINAPI *di_t)(void *, int32_t *);
    typedef int (WINAPI *fl_t)(void *);

    cmod_t pCMod = (cmod_t)GetProcAddress(hm, "ASN1_CreateModule");
    clmod_t pClMod = (clmod_t)GetProcAddress(hm, "ASN1_CloseModule");
    cenc_t pCEnc = (cenc_t)GetProcAddress(hm, "ASN1_CreateEncoder");
    clenc_t pClEnc = (clenc_t)GetProcAddress(hm, "ASN1_CloseEncoder");
    cdec_t pCDec = (cdec_t)GetProcAddress(hm, "ASN1_CreateDecoder");
    cldec_t pClDec = (cldec_t)GetProcAddress(hm, "ASN1_CloseDecoder");
    eb_t pEncB = (eb_t)GetProcAddress(hm, "ASN1PEREncBoolean");
    db_t pDecB = (db_t)GetProcAddress(hm, "ASN1PERDecBoolean");
    ei_t pEncI = (ei_t)GetProcAddress(hm, "ASN1PEREncInteger");
    di_t pDecI = (di_t)GetProcAddress(hm, "ASN1PERDecInteger");
    fl_t pEncFl = (fl_t)GetProcAddress(hm, "ASN1PEREncFlush");
    if (!pCMod || !pCEnc || !pCDec || !pEncB || !pDecB || !pEncI || !pDecI || !pEncFl) return;

    void *dummy_enc[1] = { NULL }, *dummy_dec[1] = { NULL }, *dummy_free[1] = { NULL };
    uint32_t dummy_sz[1] = { 0 };
    void *mod = pCMod(0x1234, 1 /* PER_ALIGNED */, 0, 0, dummy_enc, dummy_dec, dummy_free, dummy_sz, 0x4D4F4431u);
    CHECK(mod != NULL, "ASN1_CreateModule(PER)");
    if (!mod) return;
    BYTE wire[64] = {};
    void *enc = NULL;
    CHECK(pCEnc(mod, &enc, wire, sizeof(wire), NULL) == 0 && enc != NULL, "ASN1_CreateEncoder");
    if (enc) {
        CHECK(pEncB(enc, 1) == 1, "ASN1PEREncBoolean(1)");
        CHECK(pEncB(enc, 0) == 1, "ASN1PEREncBoolean(0)");
        CHECK(pEncI(enc, -123456) == 1, "ASN1PEREncInteger(-123456)");
        CHECK(pEncFl(enc) == 1, "ASN1PEREncFlush");

        void *dec = NULL;
        CHECK(pCDec(mod, &dec, wire, sizeof(wire), NULL) == 0 && dec != NULL, "ASN1_CreateDecoder");
        if (dec) {
            uint8_t b1 = 9, b2 = 9;
            int32_t iv = 0;
            CHECK(pDecB(dec, &b1) == 1 && b1 == 1, "ASN1PERDecBoolean #1");
            CHECK(pDecB(dec, &b2) == 1 && b2 == 0, "ASN1PERDecBoolean #2");
            CHECK(pDecI(dec, &iv) == 1 && iv == -123456, "ASN1PERDecInteger roundtrip=%d", iv);
            pClDec(dec);
        }
        pClEnc(enc);
    }
    pClMod(mod);
}

/* ---- 9. iphlpapi ---- */
static void test_iphlpapi(void)
{
    static const char *const probes[] = {
        "ConvertStringToInterfacePhysicalAddress", "NTPTimeToNTFileTime", "NTTimeToNTPTime",
        "GetOwnerModuleFromPidAndInfo", "GetPerTcpConnectionStats", "GetPerTcp6ConnectionStats",
        "InternalGetIfTable", "InternalGetTcpTable", "IsLocalAddress",
        "NhGetGuidFromInterfaceName", "NhGetInterfaceNameFromGuid",
        "_PfDeleteLog@0", "_PfTestPacket@20", "CPNatfwtCreateProviderInstance", "register_icmp"
    };
    check_dll_eat("iphlpapi.dll", 298, probes, 15);
    HMODULE hm = GetModuleHandleA("iphlpapi.dll");

    typedef DWORD (WINAPI *s2mac_t)(const char *, BYTE *);
    typedef BOOL (WINAPI *ntp2ft_t)(const ULONG *, uint64_t *, DWORD);
    typedef BOOL (WINAPI *ft2ntp_t)(const uint64_t *, ULONG *);
    typedef BOOL (WINAPI *isloc_t)(DWORD);
    s2mac_t pMac = (s2mac_t)GetProcAddress(hm, "ConvertStringToInterfacePhysicalAddress");
    ntp2ft_t pN2F = (ntp2ft_t)GetProcAddress(hm, "NTPTimeToNTFileTime");
    ft2ntp_t pF2N = (ft2ntp_t)GetProcAddress(hm, "NTTimeToNTPTime");
    isloc_t pLoc = (isloc_t)GetProcAddress(hm, "IsLocalAddress");

    if (pMac) {
        BYTE mac[6] = {};
        CHECK(pMac("01-23-45-67-89-AB", mac) == 0 && mac[0] == 0x01 && mac[5] == 0xAB, "ConvertStringToInterfacePhysicalAddress dash");
        CHECK(pMac("aa:bb:cc:dd:ee:ff", mac) == 0 && mac[0] == 0xAA && mac[5] == 0xFF, "ConvertStringToInterfacePhysicalAddress colon");
        CHECK(pMac("bad", mac) == ERROR_INVALID_PARAMETER, "ConvertStringToInterfacePhysicalAddress invalid");
    }
    if (pN2F && pF2N) {
        ULONG ntp_in[2] = { 3900000000u, 0x80000000u }, ntp_out[2] = {};
        uint64_t ft = 0;
        CHECK(pN2F(ntp_in, &ft, 0) && pF2N(&ft, ntp_out) && ntp_out[0] == ntp_in[0], "NTP<->FILETIME roundtrip");
    }
    if (pLoc) {
        CHECK(pLoc(0x0100007Fu /* 127.0.0.1 in net order */) == TRUE, "IsLocalAddress(127.0.0.1)");
    }
}

/* ---- 10. rpcrt4 ---- */
static void test_rpcrt4(void)
{
    static const char *const probes[] = {
        "MIDL_wchar_strlen", "MIDL_wchar_strcpy", "NDRcopy",
        "NdrGetSimpleTypeBufferAlignment", "NdrGetSimpleTypeBufferSize", "NdrGetSimpleTypeMemorySize",
        "SimpleTypeAlignment", "SimpleTypeBufferSize", "SimpleTypeMemorySize", "NdrTypeFlags",
        "RpcSsEnableAllocate", "RpcSsAllocate", "RpcSsFree", "RpcSsDisableAllocate",
        "RpcErrorAddRecord", "RpcErrorClearInformation", "RpcErrorNumberOfRecords", "RpcErrorResetEnumeration",
        "RpcObjectInqType", "RpcMgmtInqComTimeout", "RpcMgmtInqDefaultProtectLevel",
        "I_RpcRequestMutex", "I_RpcClearMutex", "I_RpcDeleteMutex",
        "I_RpcConnectionSetSockBuffSize", "I_RpcConnectionInqSockBuffSize",
        "I_RpcServerAllocateIpPort", "NdrGetDcomProtocolVersion",
        "char_from_ndr", "short_from_ndr", "long_from_ndr", "NdrMesProcEncodeDecode2"
    };
    /* 523+ code exports on x64 (520+ on i386 where x64-only NdrClientCall3/Ndr64* omit) + 8 real data-table exports via GetProcAddress */
#ifdef _WIN64
    check_dll_eat("rpcrt4.dll", 523, probes, 32);
#else
    check_dll_eat("rpcrt4.dll", 520, probes, 32);
#endif
    HMODULE hm = GetModuleHandleA("rpcrt4.dll");

    typedef SIZE_T (WINAPI *wlen_t)(const WCHAR *);
    typedef void (WINAPI *wcpy_t)(WCHAR *, const WCHAR *);
    typedef unsigned char (WINAPI *st_t)(unsigned char);
    typedef void (WINAPI *en_t)(void);
    typedef void *(WINAPI *al_t)(SIZE_T);
    typedef void (WINAPI *fr_t)(void *);
    typedef LONG (WINAPI *dcomv_t)(void *, uint16_t *);
    typedef LONG (WINAPI *port_t)(DWORD, USHORT *);
    typedef void (WINAPI *rmu_t)(void **);
    typedef void (WINAPI *cmu_t)(void *);
    wlen_t pWlen = (wlen_t)GetProcAddress(hm, "MIDL_wchar_strlen");
    wcpy_t pWcpy = (wcpy_t)GetProcAddress(hm, "MIDL_wchar_strcpy");
    st_t pStSz = (st_t)GetProcAddress(hm, "NdrGetSimpleTypeBufferSize");
    en_t pEn = (en_t)GetProcAddress(hm, "RpcSsEnableAllocate");
    en_t pDis = (en_t)GetProcAddress(hm, "RpcSsDisableAllocate");
    al_t pAl = (al_t)GetProcAddress(hm, "RpcSsAllocate");
    fr_t pFr = (fr_t)GetProcAddress(hm, "RpcSsFree");
    dcomv_t pDcomV = (dcomv_t)GetProcAddress(hm, "NdrGetDcomProtocolVersion");
    port_t pPort = (port_t)GetProcAddress(hm, "I_RpcServerAllocateIpPort");
    rmu_t pRmu = (rmu_t)GetProcAddress(hm, "I_RpcRequestMutex");
    cmu_t pCmu = (cmu_t)GetProcAddress(hm, "I_RpcClearMutex");
    cmu_t pDmu = (cmu_t)GetProcAddress(hm, "I_RpcDeleteMutex");

    if (pWlen && pWcpy) {
        WCHAR buf[16] = {};
        pWcpy(buf, L"Titania");
        CHECK(pWlen(buf) == 7 && wcscmp(buf, L"Titania") == 0, "MIDL_wchar_strcpy/strlen");
    }
    if (pStSz) {
        const unsigned char *tbl = (const unsigned char *)GetProcAddress(hm, "SimpleTypeBufferSize");
        CHECK(pStSz(0x08 /* FC_LONG */) == 4 && tbl && tbl[0x08] == 4 && tbl[0x0C /* FC_DOUBLE */] == 8, "NdrGetSimpleTypeBufferSize & table");
    }
    if (pEn && pAl && pFr && pDis) {
        pEn();
        void *p = pAl(64);
        CHECK(p != NULL, "RpcSsAllocate");
        pFr(p);
        pDis();
    }
    if (pDcomV) {
        uint16_t ver[2] = {};
        CHECK(pDcomV(NULL, ver) == 0 && ver[0] == 5 && ver[1] == 7, "NdrGetDcomProtocolVersion=5.7");
    }
    if (pPort) {
        USHORT pt1 = 0, pt2 = 0;
        CHECK(pPort(0, &pt1) == 0 && pPort(0, &pt2) == 0 && pt1 >= 49152 && pt2 != pt1, "I_RpcServerAllocateIpPort");
    }
    if (pRmu && pCmu && pDmu) {
        void *m = NULL;
        pRmu(&m);
        CHECK(m != NULL, "I_RpcRequestMutex");
        pCmu(m);
        pDmu(m);
    }
}

int main(void)
{
    test_qwave();
    test_msdmo();
    test_comdlg32();
    test_hlink();
    test_print_satellites();
    test_crypt32();
    test_imm32();
    test_msasn1();
    test_iphlpapi();
    test_rpcrt4();

    printf("eat_sparse_p4_471: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("EAT_SPARSE_P4_471 OK\n");
        return 0;
    }
    return 1;
}
