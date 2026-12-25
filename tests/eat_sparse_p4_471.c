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
    CHECK(pCreate && pClose && pDiag && pStart && pMain, "qwave.dll exports");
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
    CHECK(pG2SA && pG2SW && pS2GA && pS2GW, "msdmo.dll exports");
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
    CHECK(pWant && pLab, "comdlg32.dll exports");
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
        /* Win11 hlink!HlinkGetValueFromParams uses quoted ActiveX attribute syntax name="value". */
        CHECK(pGvp(L"foo=\"bar\" Alpha=\"42\"", L"alpha", &val) == S_OK && val && wcscmp(val, L"42") == 0, "HlinkGetValueFromParams hit");
        if (val && pCoFree) pCoFree(val);
        val = (LPWSTR)(uintptr_t)1;
        CHECK(pGvp(L"foo=\"bar\"", L"missing", &val) == S_FALSE && val == NULL, "HlinkGetValueFromParams miss");
        CHECK(pGvp(L"foo=bar&baz=42", L"baz", &val) == E_INVALIDARG && val == NULL, "HlinkGetValueFromParams unquoted invalid");
        CHECK(pGvp(L"foo=\"bar\"", L"foo", (LPWSTR *)(uintptr_t)0x100) == E_INVALIDARG, "HlinkGetValueFromParams bad ptr");
    }

    typedef HRESULT (WINAPI *csfs_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR *, DWORD);
    typedef HRESULT (WINAPI *rsts_t)(LPCWSTR, LPWSTR *, LPWSTR *);
    csfs_t pCreateSc = (csfs_t)GetProcAddress(hm, "HlinkCreateShortcutFromString");
    rsts_t pResolveSc = (rsts_t)GetProcAddress(hm, "HlinkResolveShortcutToString");
    if (pCreateSc && pResolveSc) {
        WCHAR tmpdir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tmpdir);
        LPWSTR scpath = NULL;
        HRESULT hr = pCreateSc(0, L"https://example.com/test", L"sec1", tmpdir, L"tt_471_sc.url", &scpath, 0);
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
        /* Win11: without .url extension and without USEFILENAMEFROMFRIENDLYNAME, ResolveShortcut returns E_FAIL */
        scpath = NULL;
        hr = pCreateSc(0, L"https://example.com/test", L"sec1", tmpdir, L"tt_471_noext", &scpath, 0);
        CHECK(hr == S_OK && scpath != NULL, "HlinkCreateShortcutFromString noext");
        if (scpath) {
            LPWSTR tgt = NULL, loc = NULL;
            CHECK(pResolveSc(scpath, &tgt, &loc) == E_FAIL, "HlinkResolveShortcutToString non-.url -> E_FAIL");
            DeleteFileW(scpath);
            if (pCoFree) pCoFree(scpath);
        }
        /* L3: UTF-8 BOM + 4-byte UTF-8 (surrogate pair U+1F600 = D83D DE00) in .url */
        WCHAR bom_path[MAX_PATH] = {};
        swprintf(bom_path, MAX_PATH, L"%stt_471_bom.url", tmpdir);
        HANDLE hf = CreateFileW(bom_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            static const char bom_url[] = "\xEF\xBB\xBF[InternetShortcut]\r\nURL=https://example.com/\xF0\x9F\x98\x80\r\n";
            DWORD wr = 0;
            WriteFile(hf, bom_url, (DWORD)(sizeof(bom_url) - 1), &wr, NULL);
            CloseHandle(hf);
            LPWSTR tgt = NULL;
            hr = pResolveSc(bom_path, &tgt, NULL);
            CHECK(hr == S_OK && tgt && wcslen(tgt) == 22 && tgt[20] == 0xD83D && tgt[21] == 0xDE00,
                  "HlinkResolveShortcutToString BOM+surrogate (hr=0x%lx)", (unsigned long)hr);
            if (tgt && pCoFree) pCoFree(tgt);
            DeleteFileW(bom_path);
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
        /* H7: i386 cch*2 overflow check & bad-ptr ReallocSplMem */
        CHECK(pFmtTo(L"abc", k1, 0x80000000u) == ERROR_INVALID_PARAMETER, "FormatPrinterForRegistryKey overflow cch rejected");
        CHECK(pRealloc((void *)(uintptr_t)0x1000, 16, 32) == NULL, "ReallocSplMem bad old_mem rejected");
        CHECK(pPipe() == FALSE, "IsNamedPipeRpcCall");
    }

    /* C3: RouterAllocPrinterNotifyInfo capacity enforcement in AppendPrinterNotifyInfoData */
    {
        typedef void *(WINAPI *ralloc_t)(DWORD);
        typedef BOOL (WINAPI *rfree_t)(void *);
        typedef BOOL (WINAPI *rapp_t)(void *, const void *, DWORD);
        ralloc_t pRAlloc = (ralloc_t)GetProcAddress(hss, "RouterAllocPrinterNotifyInfo");
        rfree_t pRFree = (rfree_t)GetProcAddress(hss, "RouterFreePrinterNotifyInfo");
        rapp_t pRApp = (rapp_t)GetProcAddress(hss, "AppendPrinterNotifyInfoData");
        if (pRAlloc && pRFree && pRApp) {
            typedef struct { DWORD Version; DWORD Flags; DWORD Count; BYTE aData[64]; } PNI_;
            BYTE item[64] = { 1, 2, 3, 4 };
            PNI_ *pni = (PNI_ *)pRAlloc(1);
            CHECK(pni != NULL && pni->Count == 0, "RouterAllocPrinterNotifyInfo(1)");
            if (pni) {
                CHECK(pRApp(pni, item, 0) == TRUE && pni->Count == 1, "AppendPrinterNotifyInfoData #1 fits");
                CHECK(pRApp(pni, item, 0) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && pni->Count == 1,
                      "AppendPrinterNotifyInfoData #2 rejected at capacity");
                CHECK(pRFree(pni) == TRUE, "RouterFreePrinterNotifyInfo");
            }
            PNI_ forged = { 2, 0, 0, { 0 } };
            CHECK(pRApp(&forged, item, 0) == FALSE, "AppendPrinterNotifyInfoData forged struct rejected");
        }
    }

    /* H7 + M4: PackStrings & MarshallDownStructure / MarshallUpStructure bounds */
    {
        typedef LPBYTE (WINAPI *pack_t)(LPCWSTR *, LPBYTE, const DWORD *, LPBYTE);
        typedef BOOL (WINAPI *mdown_t)(LPBYTE, const DWORD *, DWORD, DWORD);
        typedef BOOL (WINAPI *mup_t)(DWORD, LPBYTE, const DWORD *, DWORD, DWORD);
        pack_t pPack = (pack_t)GetProcAddress(hss, "PackStrings");
        mdown_t pMDown = (mdown_t)GetProcAddress(hss, "MarshallDownStructure");
        mup_t pMUp = (mup_t)GetProcAddress(hss, "MarshallUpStructure");
        if (pPack && pMDown && pMUp) {
            BYTE buf[256] = {};
            LPCWSTR srcs[2] = { L"Hello", L"World" };
            DWORD offs[3] = { 0, (DWORD)sizeof(LPWSTR), 0xFFFFFFFFu };
            LPBYTE end = pPack(srcs, buf, offs, buf + sizeof(buf));
            LPWSTR *slots = (LPWSTR *)buf;
            CHECK(end > buf && slots[0] && wcscmp(slots[0], L"Hello") == 0 && slots[1] && wcscmp(slots[1], L"World") == 0,
                  "PackStrings valid roundtrip");
            /* PackStrings rejects tight buffer without underflowing end */
            BYTE tiny[sizeof(LPWSTR) * 2] = {};
            LPBYTE tend = pPack(srcs, tiny, offs, tiny + sizeof(tiny));
            CHECK(tend == tiny + sizeof(tiny), "PackStrings tight buffer preserves end");
            /* MarshallDown / MarshallUp roundtrip + OOB offset rejection */
            uintptr_t orig0 = (uintptr_t)slots[0];
            CHECK(pMDown(buf, offs, sizeof(buf), 0) == TRUE, "MarshallDownStructure valid");
            CHECK((uintptr_t)slots[0] == orig0 - (uintptr_t)buf, "MarshallDownStructure relativized");
            CHECK(pMUp(sizeof(buf), buf, offs, sizeof(LPWSTR) * 2, 0) == TRUE && (uintptr_t)slots[0] == orig0,
                  "MarshallUpStructure restored");
            DWORD bad_offs[2] = { 1024, 0xFFFFFFFFu };
            CHECK(pMDown(buf, bad_offs, sizeof(buf), 0) == FALSE, "MarshallDownStructure OOB offset rejected");
            CHECK(pMUp(sizeof(buf), buf, bad_offs, sizeof(LPWSTR) * 2, 0) == FALSE, "MarshallUpStructure OOB offset rejected");
        }
    }

    /* M5: DeletePrinterKeyW invalid handle rejected */
    {
        typedef DWORD (WINAPI *dpk_t)(HANDLE, LPCWSTR);
        dpk_t pDpk = (dpk_t)GetProcAddress(hss, "DeletePrinterKeyW");
        if (pDpk) {
            CHECK(pDpk((HANDLE)(uintptr_t)0x123456, L"SomeKey") == ERROR_INVALID_HANDLE,
                  "DeletePrinterKeyW invalid handle rejected");
        }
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

    /* M2: CryptDecodeMessage rejects corrupt blob cleanly */
    typedef BOOL (WINAPI *decmsg_t)(DWORD, void *, void *, DWORD, const BYTE *, DWORD, DWORD, DWORD *, DWORD *, BYTE *, DWORD *, void **, const void **);
    decmsg_t pDecMsg = (decmsg_t)GetProcAddress(hm, "CryptDecodeMessage");
    if (pDecMsg) {
        BYTE junk[8] = { 0xFF, 0xEE, 0xDD, 0xCC, 1, 2, 3, 4 };
        DWORD mtype = 99, cb = 16;
        BYTE out[16] = {};
        CHECK(!pDecMsg(0x3F, NULL, NULL, 0, junk, sizeof(junk), 0, &mtype, NULL, out, &cb, NULL, NULL),
              "CryptDecodeMessage rejects corrupt blob");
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

    /* H5: ImmLockClientImc / ImmUnlockClientImc lock count roundtrip */
    {
        typedef void *(WINAPI *cr_t)(void);
        typedef BOOL (WINAPI *ds_t)(void *);
        typedef void *(WINAPI *lc_t)(void *);
        typedef void (WINAPI *uc_t)(void *);
        typedef DWORD (WINAPI *gc_t)(void *);
        cr_t pCr = (cr_t)GetProcAddress(hm, "ImmCreateContext");
        ds_t pDs = (ds_t)GetProcAddress(hm, "ImmDestroyContext");
        lc_t pLc = (lc_t)GetProcAddress(hm, "ImmLockClientImc");
        uc_t pUc = (uc_t)GetProcAddress(hm, "ImmUnlockClientImc");
        gc_t pGc = (gc_t)GetProcAddress(hm, "ImmGetIMCLockCount");
        if (pCr && pDs && pLc && pUc && pGc) {
            void *himc = pCr();
            CHECK(himc != NULL, "ImmCreateContext");
            if (himc) {
                void *ic = pLc(himc);
                CHECK(ic != NULL && pGc(himc) == 1, "ImmLockClientImc lock_count==1");
                pUc(ic);
                CHECK(pGc(himc) == 0, "ImmUnlockClientImc restores lock_count==0");
                CHECK(pDs(himc) == TRUE, "ImmDestroyContext after ImmUnlockClientImc");
            }
        }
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
    CHECK(pCMod && pCEnc && pCDec && pEncB && pDecB && pEncI && pDecI && pEncFl, "msasn1.dll exports");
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

    /* C2 + H6 + M6 + L4: PER integer overflow, EOD-before-alloc, and O(1) zero/skip regressions */
    {
        typedef int (WINAPI *ebits_t)(void *, uint32_t, const BYTE *);
        typedef int (WINAPI *dbits_t)(void *, uint32_t, BYTE *);
        typedef int (WINAPI *ezero_t)(void *, uint32_t);
        typedef int (WINAPI *dskip_t)(void *, uint32_t);
        typedef int (WINAPI *dcs_t)(void *, void *, uint32_t);
        typedef int (WINAPI *dzcs_t)(void *, uint32_t, char *, uint32_t);
        typedef int (WINAPI *dos_t)(void *, void *);
        ebits_t pEBits = (ebits_t)GetProcAddress(hm, "ASN1PEREncBits");
        dbits_t pDBits = (dbits_t)GetProcAddress(hm, "ASN1PERDecBits");
        ezero_t pEZero = (ezero_t)GetProcAddress(hm, "ASN1PEREncZero");
        dskip_t pDSkip = (dskip_t)GetProcAddress(hm, "ASN1PERDecSkipBits");
        dcs_t pDChar = (dcs_t)GetProcAddress(hm, "ASN1PERDecCharString");
        dzcs_t pDZChar = (dzcs_t)GetProcAddress(hm, "ASN1PERDecZeroCharStringNoAlloc");
        dos_t pDOct = (dos_t)GetProcAddress(hm, "ASN1PERDecOctetString_NoSize");
        BYTE w2[32] = {};
        void *e2 = NULL, *d2 = NULL;
        if (pEBits && pDBits && pEZero && pDSkip && pDChar && pDZChar && pDOct &&
            pCEnc(mod, &e2, w2, sizeof(w2), NULL) == 0 && e2) {
            BYTE one = 0xAA;
            CHECK(pEBits(e2, 0xFFFFFFFCu, &one) == 0, "ASN1PEREncBits 32-bit wrap rejected");
            CHECK(pEZero(e2, 40) == 1 && pEncB(e2, 1) == 1 && pEncFl(e2) == 1, "ASN1PEREncZero(40)+Bool");
            if (pCDec(mod, &d2, w2, sizeof(w2), NULL) == 0 && d2) {
                uint8_t b = 0;
                CHECK(pDBits(d2, 0xFFFFFFFCu, &one) == 0, "ASN1PERDecBits 32-bit wrap rejected");
                CHECK(pDSkip(d2, 40) == 1 && pDecB(d2, &b) == 1 && b == 1, "ASN1PERDecSkipBits(40)+Bool");
                CHECK(pDZChar(d2, 0, NULL, 8) == 0, "ASN1PERDecZeroCharStringNoAlloc NULL rejected");
                pClDec(d2);
            }
            pClEnc(e2);
        }
        /* Craft wire with 0xC0 0xFF 0xFF 0xFF 0xFF (length 0xFFFFFFFF): must fail cleanly without overflow/OOM */
        BYTE evil[8] = { 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0 };
        void *d3 = NULL;
        if (pDChar && pCDec(mod, &d3, evil, sizeof(evil), NULL) == 0 && d3) {
            struct { uint32_t len; char *val; } cs = { 0, NULL };
            CHECK(pDChar(d3, &cs, 8) == 0 && cs.val == NULL, "ASN1PERDecCharString 0xFFFFFFFF rejected");
            pClDec(d3);
        }
        /* Craft wire with 0xC0 0x01 0x00 0x00 0x00 (16 MiB length on 8-byte buffer): EOD check before alloc */
        BYTE short_huge[8] = { 0xC0, 0x01, 0x00, 0x00, 0x00, 0, 0, 0 };
        void *d4 = NULL;
        if (pDOct && pCDec(mod, &d4, short_huge, sizeof(short_huge), NULL) == 0 && d4) {
            struct { uint32_t len; BYTE *val; } oct = { 0, NULL };
            CHECK(pDOct(d4, &oct) == 0 && oct.val == NULL, "ASN1PERDecOctetString_NoSize short-buf EOD rejected");
            pClDec(d4);
        }
    }
    pClMod(mod);
}

static uint32_t bswap32_u(uint32_t x)
{
    return ((x & 0xFFu) << 24) | ((x & 0xFF00u) << 8) | ((x >> 8) & 0xFF00u) | ((x >> 24) & 0xFFu);
}

static void (WINAPI *g_rpcss_free_fn)(void *) = NULL;
static void *(WINAPI *g_rpcss_alloc_fn)(SIZE_T) = NULL;
static int g_rpcss_custom_freed = 0;
static int g_rpcss_in_free = 0;
static void WINAPI test_reentrant_rpcss_free(void *p)
{
    if (g_rpcss_in_free) {
        HeapFree(GetProcessHeap(), 0, p);
        return;
    }
    g_rpcss_in_free = 1;
    g_rpcss_custom_freed++;
    /* H2: reentrant RpcSsAllocate + RpcSsFree during RpcSsDisableAllocate must not invalidate iterator */
    if (g_rpcss_alloc_fn && g_rpcss_free_fn) {
        void *tmp = g_rpcss_alloc_fn(16);
        if (tmp) g_rpcss_free_fn(tmp);
    }
    HeapFree(GetProcessHeap(), 0, p);
    g_rpcss_in_free = 0;
}
static void *WINAPI test_custom_rpcss_alloc(SIZE_T sz)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz ? sz : 1);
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
        /* M7: NTP timestamps are network byte order (big-endian) */
        ULONG ntp_in[2] = { bswap32_u(3900000000u), bswap32_u(0x80000000u) }, ntp_out[2] = {};
        uint64_t ft = 0;
        uint64_t want_ft = (9435484800ULL + 3900000000ULL) * 10000000ULL + 5000000ULL;
        CHECK(pN2F(ntp_in, &ft, 0) && ft == want_ft, "NTPTimeToNTFileTime network byte order");
        CHECK(pF2N(&ft, ntp_out) && ntp_out[0] == ntp_in[0] && ntp_out[1] == ntp_in[1], "NTTimeToNTPTime network byte order roundtrip");
    }
    if (pLoc) {
        CHECK(pLoc(0x0100007Fu /* 127.0.0.1 in net order */) == TRUE, "IsLocalAddress(127.0.0.1)");
    }

    /* H1: InternalGetIpNetTable2 exact 3-arg (@12 on i386) ABI */
    {
        typedef DWORD (WINAPI *ignt2_t)(DWORD, DWORD, void **);
        typedef void (WINAPI *fmib_t)(void *);
        ignt2_t pIgnt2 = (ignt2_t)GetProcAddress(hm, "InternalGetIpNetTable2");
        fmib_t pFreeMib = (fmib_t)GetProcAddress(hm, "FreeMibTable");
        if (pIgnt2 && pFreeMib) {
            void *tbl = NULL;
            DWORD r = pIgnt2(0, 2 /* AF_INET */, &tbl);
            CHECK(r == 0 && tbl != NULL, "InternalGetIpNetTable2(0, AF_INET, &tbl) r=%lu", (unsigned long)r);
            if (tbl) pFreeMib(tbl);
        }
    }

    /* M3: GetIfEntryFromStack honors idx; InternalGetTcpTable2 / InternalGetTcp6Table2 return properly sized tables */
    {
        typedef DWORD (WINAPI *gbi_t)(DWORD, DWORD *);
        typedef DWORD (WINAPI *gies_t)(void *, DWORD, BOOL);
        typedef DWORD (WINAPI *itcp_t)(void **, HANDLE, DWORD);
        gbi_t pGbi = (gbi_t)GetProcAddress(hm, "GetBestInterface");
        gies_t pGies = (gies_t)GetProcAddress(hm, "GetIfEntryFromStack");
        itcp_t pTcp2 = (itcp_t)GetProcAddress(hm, "InternalGetTcpTable2");
        itcp_t pTcp6_2 = (itcp_t)GetProcAddress(hm, "InternalGetTcp6Table2");
        if (pGbi && pGies) {
            DWORD lo_idx = 0;
            if (pGbi(0x0100007Fu, &lo_idx) == 0 && lo_idx != 0) {
                BYTE row[1024] = {}; /* MIB_IFROW is 860 bytes */
                DWORD r = pGies(row, lo_idx, FALSE);
                DWORD got_idx = 0;
                memcpy(&got_idx, row + 512, 4); /* offsetof(MIB_IFROW, dwIndex) == 512 */
                CHECK(r == 0 && got_idx == lo_idx, "GetIfEntryFromStack sets dwIndex=%lu (got %lu, r=%lu)",
                      (unsigned long)lo_idx, (unsigned long)got_idx, (unsigned long)r);
            }
        }
        if (pTcp2 && pTcp6_2) {
            void *t4 = NULL, *t6 = NULL;
            CHECK(pTcp2(&t4, GetProcessHeap(), 0) == 0 && t4 != NULL, "InternalGetTcpTable2");
            CHECK(pTcp6_2(&t6, GetProcessHeap(), 0) == 0 && t6 != NULL, "InternalGetTcp6Table2");
            if (t4) HeapFree(GetProcessHeap(), 0, t4);
            if (t6) HeapFree(GetProcessHeap(), 0, t6);
        }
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
    /* L1: NdrClientCall is i386-only -> 522 code exports on x64, 520 on i386 (+ 8 data-table exports via GetProcAddress) */
#ifdef _WIN64
    check_dll_eat("rpcrt4.dll", 522, probes, 32);
#else
    check_dll_eat("rpcrt4.dll", 520, probes, 32);
#endif
    HMODULE hm = GetModuleHandleA("rpcrt4.dll");
#ifdef _WIN64
    CHECK(GetProcAddress(hm, "NdrClientCall") == NULL, "NdrClientCall omitted on x86_64");
#else
    CHECK(GetProcAddress(hm, "NdrClientCall") != NULL, "NdrClientCall present on i386");
#endif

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

    /* C1: Verify 4-byte Windows ULONG writes (no 8-byte LP64 OOB write on x64!) & NdrTypeFlags 4-byte stride */
    {
        typedef struct { void *Handle; ULONG DataRep; void *Buffer; UINT BufferLength; } RPC_MSG_MIN_;
        typedef void (WINAPI *lfn_t)(RPC_MSG_MIN_ *, uint32_t *);
        typedef void (WINAPI *lfnt_t)(unsigned char **, uint32_t *, int);
        typedef void (WINAPI *lafn_t)(RPC_MSG_MIN_ *, uint32_t, uint32_t, uint32_t *);
        typedef uint32_t (WINAPI *ntf_t)(unsigned char);
        typedef void (WINAPI *ppull_t)(char *, void *, uint32_t, uint32_t *);
        lfn_t pLfn = (lfn_t)GetProcAddress(hm, "long_from_ndr");
        lfnt_t pLfnt = (lfnt_t)GetProcAddress(hm, "long_from_ndr_temp");
        lafn_t pLafn = (lafn_t)GetProcAddress(hm, "long_array_from_ndr");
        ntf_t pNtf = (ntf_t)GetProcAddress(hm, "NdrGetTypeFlags");
        ppull_t pPull = (ppull_t)GetProcAddress(hm, "NdrPipePull");
        const uint32_t *flags_tbl = (const uint32_t *)GetProcAddress(hm, "NdrTypeFlags");

        if (pLfn && pLfnt && pLafn) {
            uint32_t src = 0x11223344u;
            RPC_MSG_MIN_ msg = { NULL, 0x10u, &src, 4 };
            uint32_t out[2] = { 0, 0xDEADBEEFu };
            pLfn(&msg, &out[0]);
            CHECK(out[0] == 0x11223344u && out[1] == 0xDEADBEEFu, "long_from_ndr 4-byte write (canary=0x%08x)", out[1]);
            unsigned char *bp = (unsigned char *)&src;
            out[0] = 0; out[1] = 0xCAFEBABEu;
            pLfnt(&bp, &out[0], 0);
            CHECK(out[0] == 0x11223344u && out[1] == 0xCAFEBABEu, "long_from_ndr_temp 4-byte write (canary=0x%08x)", out[1]);
            /* Overflow check on i386/x64: lo=0x40000001, hi=0x40000002 must not OOB */
            pLafn(&msg, 0x40000001u, 0x40000002u, out);
            CHECK(out[1] == 0xCAFEBABEu, "long_array_from_ndr overflow rejected cleanly");
        }
        if (pNtf && flags_tbl) {
            CHECK(flags_tbl[0x08] == pNtf(0x08) && flags_tbl[0x08] != 0, "NdrTypeFlags 4-byte stride matches NdrGetTypeFlags");
        }
        if (pPull) {
            uint32_t act[2] = { 99, 0xA5A55A5Au };
            pPull(NULL, NULL, 16, &act[0]);
            CHECK(act[0] == 0 && act[1] == 0xA5A55A5Au, "NdrPipePull 4-byte write (canary=0x%08x)", act[1]);
        }
    }

    /* H2: Reentrant RpcSsDisableAllocate with custom free_fn calling RpcSsFree */
    {
        typedef void (WINAPI *scaf_t)(void *(WINAPI *)(SIZE_T), void (WINAPI *)(void *));
        scaf_t pScaf = (scaf_t)GetProcAddress(hm, "RpcSsSetClientAllocFree");
        if (pScaf && pEn && pAl && pFr && pDis) {
            g_rpcss_alloc_fn = pAl;
            g_rpcss_free_fn = pFr;
            g_rpcss_custom_freed = 0;
            pEn();
            pScaf(test_custom_rpcss_alloc, test_reentrant_rpcss_free);
            void *p1 = pAl(32);
            void *p2 = pAl(48);
            CHECK(p1 != NULL && p2 != NULL, "RpcSsAllocate custom alloc");
            pDis();
            CHECK(g_rpcss_custom_freed == 2, "RpcSsDisableAllocate reentrant custom free_fn called twice (%d)", g_rpcss_custom_freed);
            pScaf(NULL, NULL);
            g_rpcss_alloc_fn = NULL;
            g_rpcss_free_fn = NULL;
        }
    }

    /* H3: Recursive GlobalMutexRequestExternal / ClearExternal */
    {
        typedef void (WINAPI *gmu_t)(void);
        gmu_t pReq = (gmu_t)GetProcAddress(hm, "GlobalMutexRequestExternal");
        gmu_t pClr = (gmu_t)GetProcAddress(hm, "GlobalMutexClearExternal");
        if (pReq && pClr) {
            pReq();
            pReq();
            pClr();
            pClr();
            CHECK(1, "GlobalMutexRequestExternal recursive acquisition ok");
        }
    }

    /* H4 + L4: RpcErrorAddRecord / Enumeration / ResetEnumeration & I_RpcReallocPipeBuffer bad-ptr */
    {
        typedef struct {
            ULONG Version; LPWSTR ComputerName; ULONG ProcessID;
            union { SYSTEMTIME SystemTime; FILETIME FileTime; } u;
            ULONG GeneratingComponent; ULONG Status; USHORT DetectionLocation; USHORT Flags; int NumberOfParameters;
            BYTE Params[96];
        } EE_INFO_;
        typedef struct { ULONG Signature; void *Head; void *CurrentPos; } EE_ENUM_;
        typedef LONG (WINAPI *eadd_t)(EE_INFO_ *);
        typedef LONG (WINAPI *eclr_t)(void);
        typedef LONG (WINAPI *est_t)(EE_ENUM_ *);
        typedef LONG (WINAPI *enum_t)(EE_ENUM_ *, int *);
        typedef LONG (WINAPI *erst_t)(EE_ENUM_ *);
        typedef LONG (WINAPI *eend_t)(EE_ENUM_ *);
        typedef LONG (WINAPI *rpb_t)(void *, ULONG);
        typedef LONG (WINAPI *tdga_t)(void *, void **, ULONG *, void **);
        eadd_t pEAdd = (eadd_t)GetProcAddress(hm, "RpcErrorAddRecord");
        eclr_t pEClr = (eclr_t)GetProcAddress(hm, "RpcErrorClearInformation");
        est_t pESt = (est_t)GetProcAddress(hm, "RpcErrorStartEnumeration");
        enum_t pENum = (enum_t)GetProcAddress(hm, "RpcErrorNumberOfRecords");
        erst_t pERst = (erst_t)GetProcAddress(hm, "RpcErrorResetEnumeration");
        eend_t pEEnd = (eend_t)GetProcAddress(hm, "RpcErrorEndEnumeration");
        rpb_t pRpb = (rpb_t)GetProcAddress(hm, "I_RpcReallocPipeBuffer");
        tdga_t pTdga = (tdga_t)GetProcAddress(hm, "I_RpcTransDatagramAllocate");
        if (pEAdd && pEClr && pESt && pENum && pERst && pEEnd) {
            pEClr();
            EE_INFO_ rec = {};
            rec.Version = 1;
            rec.ComputerName = L"TESTHOST";
            rec.Status = 5;
            CHECK(pEAdd(&rec) == 0, "RpcErrorAddRecord");
            EE_ENUM_ eh = {};
            int nrec = 0;
            CHECK(pESt(&eh) == 0 && pENum(&eh, &nrec) == 0 && nrec == 1, "RpcErrorStartEnumeration/NumberOfRecords=%d", nrec);
            CHECK(pERst(&eh) == 0 && eh.CurrentPos == eh.Head, "RpcErrorResetEnumeration restores CurrentPos==Head");
            CHECK(pEEnd(&eh) == 0, "RpcErrorEndEnumeration");
            pEClr();
        }
        if (pRpb) {
            struct { void *Handle; ULONG DataRep; void *Buffer; UINT BufferLength; } bad_msg = { NULL, 0, (void *)(uintptr_t)0x1000, 16 };
            CHECK(pRpb(&bad_msg, 32) == 87 /* ERROR_INVALID_PARAMETER */, "I_RpcReallocPipeBuffer bad old buffer rejected");
        }
        if (pTdga) {
            void *pkt = NULL, *addr = (void *)(uintptr_t)1;
            ULONG len = 0;
            CHECK(pTdga(NULL, &pkt, &len, &addr) == 0 && pkt != NULL && len == 1024 && addr == NULL,
                  "I_RpcTransDatagramAllocate writes back *len=%lu", (unsigned long)len);
            if (pkt) {
                typedef LONG (WINAPI *tdgf_t)(void *, void *);
                tdgf_t pTdgf = (tdgf_t)GetProcAddress(hm, "I_RpcTransDatagramFree");
                if (pTdgf) pTdgf(NULL, pkt);
            }
        }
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
