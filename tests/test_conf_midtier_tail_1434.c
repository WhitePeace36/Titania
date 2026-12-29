/*
 * Dual-arch regression test for Wave 1434 mid-tier Win11 26100 conformance burn-down:
 *  - localui: ConfigurePortUI invalid port -> ERROR_UNKNOWN_PORT (ConfigurePortW -> ERROR_NOT_SUPPORTED)
 *  - prntvpt: PTOpenProvider exact version checks + PTOpenProviderEx pref > max
 *  - lz32: LZOpenFileA/W OF_EXIST on missing file fills ofs.szPathName without touching cBytes
 *  - fsutil: hardlink usage + hardlink create (link count == 2, errors exit 1)
 *  - odbc32: SQLGetEnvAttr integer leaves StringLength untouched; SQLGetInfo NULL buf -> SQL_SUCCESS
 *  - dmloader: SetSearchDirectory NULL/repeat, ScanDirectory AllTypes -> REGDB_E_CLASSNOTREG,
 *              EnableCache AllTypes repeat, ParseDescriptor top-level 'catg' chunk
 *  - dpvoice/dpnet: CheckAudioSetup, Initialize(NULL)->DVERR_NOTRANSPORT, GetCompressionTypes
 *                   dwFlags/alias/NULL/dwSize==80/lpszDescription==NULL, IDirectPlay8Client::Connect
 *  - services: SetServiceStatus zeroes dwCheckPoint/dwWaitHint on non-pending states + dead svc stop
 *  - comctl32/combobox: CBS_SIMPLE paint sends WM_CTLCOLORLISTBOX
 *  - wbemprox: ExecNotificationQueryAsync/CancelAsyncCall, BeginEnumeration/Next system props,
 *              projected SELECT NULL system props, Win32_WinSAT/PhysicalMemoryArray/Printer & new props,
 *              WQL invalid escape -> WBEM_E_INVALID_QUERY, bad GetObject path -> WBEM_E_INVALID_OBJECT_PATH
 *  - windows.devices.enumeration: singleton factories, IDeviceInformationStatics2, real FindAllAsync/AQS
 *                                 filter validation, DeviceWatcher IWeakReferenceSource + lifecycle
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <lzexpand.h>
#include <wbemcli.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. localui ---- */
typedef struct {
    DWORD cbSize;
    BOOL (WINAPI *pfnAddPortUI)(PCWSTR, HWND, PCWSTR, PWSTR *);
    BOOL (WINAPI *pfnConfigurePortUI)(PCWSTR, HWND, PCWSTR);
    BOOL (WINAPI *pfnDeletePortUI)(PCWSTR, HWND, PCWSTR);
} MONITORUI_T;

static void test_localui(void)
{
    HMODULE mod = LoadLibraryA("localui.dll");
    CHECK(mod != NULL, "LoadLibrary(localui.dll) failed (%lu)", GetLastError());
    if (mod) {
        typedef MONITORUI_T *(WINAPI *fn_init)(void);
        fn_init pInit = (fn_init)GetProcAddress(mod, "InitializePrintMonitorUI");
        CHECK(pInit != NULL, "InitializePrintMonitorUI missing");
        if (pInit) {
            MONITORUI_T *ui = pInit();
            CHECK(ui != NULL && ui->pfnConfigurePortUI != NULL, "MONITORUI invalid");
            if (ui && ui->pfnConfigurePortUI) {
                SetLastError(0xdeadbeef);
                BOOL r = ui->pfnConfigurePortUI(NULL, NULL, L"no_such_port_1434:");
                CHECK(!r && GetLastError() == ERROR_UNKNOWN_PORT,
                      "ConfigurePortUI bad port: r=%d err=%lu", r, GetLastError());
                /* Unreadable port pointer must fail cleanly without faulting under lock */
                SetLastError(0xdeadbeef);
                r = ui->pfnConfigurePortUI(NULL, NULL, (PCWSTR)(intptr_t)0x1000);
                CHECK(!r && GetLastError() == ERROR_UNKNOWN_PORT,
                      "ConfigurePortUI unreadable port: r=%d err=%lu", r, GetLastError());
            }
        }
        FreeLibrary(mod);
    }

    HMODULE sp = LoadLibraryA("winspool.drv");
    if (sp) {
        typedef BOOL (WINAPI *fn_cfg)(LPWSTR, HWND, LPWSTR);
        fn_cfg pCfg = (fn_cfg)GetProcAddress(sp, "ConfigurePortW");
        if (pCfg) {
            SetLastError(0xdeadbeef);
            BOOL r = pCfg(NULL, NULL, (LPWSTR)L"no_such_port_1434:");
            CHECK(!r && GetLastError() == ERROR_NOT_SUPPORTED,
                  "winspool ConfigurePortW: r=%d err=%lu", r, GetLastError());
            SetLastError(0xdeadbeef);
            r = pCfg(NULL, NULL, (LPWSTR)(intptr_t)0x1000);
            CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER,
                  "winspool ConfigurePortW bad ptr: r=%d err=%lu", r, GetLastError());
        }
        FreeLibrary(sp);
    }
}

/* ---- 2. prntvpt ---- */
static void test_prntvpt(void)
{
    HMODULE mod = LoadLibraryA("prntvpt.dll");
    CHECK(mod != NULL, "LoadLibrary(prntvpt.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_open)(PCWSTR, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *fn_openex)(PCWSTR, DWORD, DWORD, HANDLE *, DWORD *);
    typedef HRESULT (WINAPI *fn_close)(HANDLE);
    fn_open pOpen = (fn_open)GetProcAddress(mod, "PTOpenProvider");
    fn_openex pOpenEx = (fn_openex)GetProcAddress(mod, "PTOpenProviderEx");
    fn_close pClose = (fn_close)GetProcAddress(mod, "PTCloseProvider");
    CHECK(pOpen && pOpenEx && pClose, "prntvpt exports missing");
    if (pOpen && pOpenEx && pClose) {
        WCHAR printer[256] = L"Microsoft Print to PDF";
        HMODULE sp = LoadLibraryA("winspool.drv");
        if (sp) {
            typedef BOOL (WINAPI *fn_def)(LPWSTR, LPDWORD);
            fn_def pDef = (fn_def)GetProcAddress(sp, "GetDefaultPrinterW");
            DWORD sz = 256;
            if (pDef) pDef(printer, &sz);
            FreeLibrary(sp);
        }

        HANDLE h = (HANDLE)(intptr_t)-1;
        HRESULT hr = pOpen(printer, 0, &h);
        CHECK(hr == E_INVALIDARG, "PTOpenProvider(v=0) hr=0x%08lx", (unsigned long)hr);

        h = (HANDLE)(intptr_t)-1;
        hr = pOpen(printer, 2, &h);
        CHECK(hr == (HRESULT)0x80040001u, "PTOpenProvider(v=2) hr=0x%08lx", (unsigned long)hr);

        DWORD used = 0;
        h = NULL;
        hr = pOpenEx(printer, 1, 5, &h, &used);
        CHECK(hr == S_OK && h != NULL && used == 1,
              "PTOpenProviderEx(max=1,pref=5) hr=0x%08lx used=%lu", (unsigned long)hr, used);
        if (h) pClose(h);
    }
    FreeLibrary(mod);
}

/* ---- 3. lz32 ---- */
static void test_lz32(void)
{
    OFSTRUCT ofs;
    memset(&ofs, 0xCC, sizeof(ofs));
    INT fd = LZOpenFileA("nonexistent_1434_abc.txt", &ofs, OF_EXIST);
    CHECK(fd == LZERROR_BADINHANDLE, "LZOpenFileA missing fd=%d", fd);
    CHECK(ofs.cBytes == 0xCC, "ofs.cBytes modified: 0x%x", ofs.cBytes);
    CHECK(strstr(ofs.szPathName, "nonexistent_1434_abc.tx_") != NULL,
          "ofs.szPathName='%s'", ofs.szPathName);

    memset(&ofs, 0xBB, sizeof(ofs));
    fd = LZOpenFileA("nonexistent_1434_noext", &ofs, OF_EXIST);
    CHECK(fd == LZERROR_BADINHANDLE, "LZOpenFileA noext fd=%d", fd);
    CHECK(ofs.cBytes == 0xBB, "ofs.cBytes modified (noext): 0x%x", ofs.cBytes);
    CHECK(strstr(ofs.szPathName, "nonexistent_1434_noext._") != NULL,
          "ofs.szPathName(noext)='%s'", ofs.szPathName);
}

/* ---- 4. fsutil ---- */
static DWORD run_cmd_wait(WCHAR *cmdline)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 0xFFFFFFFFu;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

static void test_fsutil(void)
{
    WCHAR cmd[1024];
    wcscpy(cmd, L"fsutil.exe hardlink");
    CHECK(run_cmd_wait(cmd) == 0, "fsutil hardlink usage failed");

    WCHAR tmp[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(src, MAX_PATH, L"%sfsutil1434_src_%lu.txt", tmp, GetCurrentProcessId());
    swprintf(dst, MAX_PATH, L"%sfsutil1434_lnk_%lu.txt", tmp, GetCurrentProcessId());
    DeleteFileW(src);
    DeleteFileW(dst);

    HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW src failed");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello1434", 9, &wr, NULL);
        CloseHandle(hf);
    }

    swprintf(cmd, 1024, L"fsutil.exe hardlink create \"%ls\" \"%ls\"", dst, src);
    CHECK(run_cmd_wait(cmd) == 0, "fsutil hardlink create failed");

    HANDLE h2 = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "hardlink target missing");
    if (h2 != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION fi;
        memset(&fi, 0, sizeof(fi));
        CHECK(GetFileInformationByHandle(h2, &fi) && fi.nNumberOfLinks == 2,
              "nNumberOfLinks=%lu", fi.nNumberOfLinks);
        CloseHandle(h2);
    }

    /* Duplicate target must fail with exit code 1 */
    swprintf(cmd, 1024, L"fsutil.exe hardlink create \"%ls\" \"%ls\"", dst, src);
    CHECK(run_cmd_wait(cmd) == 1, "fsutil duplicate hardlink should fail");

    DeleteFileW(dst);
    DeleteFileW(src);
}

/* ---- 5. odbc32 ---- */
static void test_odbc32(void)
{
    HMODULE mod = LoadLibraryA("odbc32.dll");
    CHECK(mod != NULL, "LoadLibrary(odbc32.dll) failed (%lu)", GetLastError());
    if (!mod) return;

    typedef short (WINAPI *fn_alloc)(short, void *, void **);
    typedef short (WINAPI *fn_free)(short, void *);
    typedef short (WINAPI *fn_setenv)(void *, int, void *, int);
    typedef short (WINAPI *fn_getenv)(void *, int, void *, int, int *);
    typedef short (WINAPI *fn_getinfo)(void *, unsigned short, void *, short, short *);

    fn_alloc pAlloc = (fn_alloc)GetProcAddress(mod, "SQLAllocHandle");
    fn_free pFree = (fn_free)GetProcAddress(mod, "SQLFreeHandle");
    fn_setenv pSetEnv = (fn_setenv)GetProcAddress(mod, "SQLSetEnvAttr");
    fn_getenv pGetEnv = (fn_getenv)GetProcAddress(mod, "SQLGetEnvAttr");
    fn_getinfo pGetInfo = (fn_getinfo)GetProcAddress(mod, "SQLGetInfo");
    CHECK(pAlloc && pFree && pSetEnv && pGetEnv && pGetInfo, "odbc32 exports missing");
    if (pAlloc && pFree && pSetEnv && pGetEnv && pGetInfo) {
        void *henv = NULL, *hdbc = NULL;
        CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &henv) == 0 && henv != NULL, "SQLAllocHandle ENV");
        if (henv) {
            CHECK(pSetEnv(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(intptr_t)3, 0) == 0, "SQLSetEnvAttr");
            int ver = 0;
            int slen = -1;
            short rc = pGetEnv(henv, 200, &ver, sizeof(ver), &slen);
            CHECK(rc == 0 && ver == 3 && slen == -1,
                  "SQLGetEnvAttr integer: rc=%d ver=%d slen=%d", rc, ver, slen);

            CHECK(pAlloc(2 /* SQL_HANDLE_DBC */, henv, &hdbc) == 0 && hdbc != NULL, "SQLAllocHandle DBC");
            if (hdbc) {
                short info_len = -1;
                rc = pGetInfo(hdbc, 10 /* SQL_ODBC_VER */, NULL, 0, &info_len);
                CHECK(rc == 0 /* SQL_SUCCESS, not SQL_SUCCESS_WITH_INFO(1) */ && info_len > 0,
                      "SQLGetInfo(NULL,0): rc=%d len=%d", rc, info_len);
                pFree(2, hdbc);
            }
            pFree(1, henv);
        }
    }
    FreeLibrary(mod);
}

/* ---- 6. dmloader ---- */
static const GUID kCLSID_DirectMusicLoader =
    { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicLoader8 =
    { 0x19e7c08c, 0x0a44, 0x4e6a, { 0xa1,0x16,0x59,0x5a,0x7c,0xd5,0xde,0x8c } };
static const GUID kCLSID_DirectMusicContainer =
    { 0x9301e380, 0x1f22, 0x11d3, { 0x82,0x26,0xd2,0xfa,0x76,0x25,0x5d,0x47 } };
static const GUID kIID_IDirectMusicObject =
    { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kGUID_DirectMusicAllTypes =
    { 0xd2ac2893, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };

typedef struct {
    DWORD dwSize;
    DWORD dwValidData;
    GUID  guidObject;
    GUID  guidClass;
    FILETIME ftDate;
    DWORD dwVersionMS;
    DWORD dwVersionLS;
    WCHAR wszName[64];
    WCHAR wszCategory[64];
    WCHAR wszFileName[260];
    int64_t llMemLength;
    BYTE *pbMemData;
    IStream *pStream;
} DMUS_OBJDESC_T;

typedef struct DmLoader8Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetObject)(void *, DMUS_OBJDESC_T *, const GUID *, void **);
    HRESULT (WINAPI *SetObject)(void *, DMUS_OBJDESC_T *);
    HRESULT (WINAPI *SetSearchDirectory)(void *, const GUID *, WCHAR *, BOOL);
    HRESULT (WINAPI *ScanDirectory)(void *, const GUID *, WCHAR *, WCHAR *);
    HRESULT (WINAPI *CacheObject)(void *, void *);
    HRESULT (WINAPI *ReleaseObject)(void *, void *);
    HRESULT (WINAPI *ClearCache)(void *, const GUID *);
    HRESULT (WINAPI *EnableCache)(void *, const GUID *, BOOL);
} DmLoader8Vtbl;

typedef struct DmObjVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDescriptor)(void *, DMUS_OBJDESC_T *);
    HRESULT (WINAPI *SetDescriptor)(void *, DMUS_OBJDESC_T *);
    HRESULT (WINAPI *ParseDescriptor)(void *, IStream *, DMUS_OBJDESC_T *);
} DmObjVtbl;

static void test_dmloader(void)
{
    void *ldr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IDirectMusicLoader8, &ldr);
    CHECK(hr == S_OK && ldr != NULL, "CoCreateInstance(DirectMusicLoader) hr=0x%08lx", (unsigned long)hr);
    if (ldr) {
        DmLoader8Vtbl *v = *(DmLoader8Vtbl **)ldr;
        hr = v->SetSearchDirectory(ldr, &kGUID_DirectMusicAllTypes, NULL, FALSE);
        CHECK(hr == E_POINTER, "SetSearchDirectory(NULL) hr=0x%08lx", (unsigned long)hr);

        WCHAR cur[MAX_PATH];
        GetTempPathW(MAX_PATH, cur);
        hr = v->SetSearchDirectory(ldr, &kGUID_DirectMusicAllTypes, cur, FALSE);
        CHECK(hr == S_OK, "SetSearchDirectory first hr=0x%08lx", (unsigned long)hr);
        hr = v->SetSearchDirectory(ldr, &kGUID_DirectMusicAllTypes, cur, FALSE);
        CHECK(hr == S_FALSE, "SetSearchDirectory repeat hr=0x%08lx", (unsigned long)hr);

        hr = v->ScanDirectory(ldr, &kGUID_DirectMusicAllTypes, (WCHAR *)L"*", NULL);
        CHECK(hr == (HRESULT)0x80040154u /* REGDB_E_CLASSNOTREG */,
              "ScanDirectory(AllTypes) hr=0x%08lx", (unsigned long)hr);

        /* EnableCache: per-class FALSE then AllTypes TRUE should still return S_FALSE because AllTypes was already TRUE */
        CHECK(v->EnableCache(ldr, &kCLSID_DirectMusicContainer, FALSE) == S_OK, "EnableCache(Container,FALSE)");
        hr = v->EnableCache(ldr, &kGUID_DirectMusicAllTypes, TRUE);
        CHECK(hr == S_FALSE, "EnableCache(AllTypes,TRUE) hr=0x%08lx", (unsigned long)hr);

        v->Release(ldr);
    }

    /* Top-level 'catg' chunk parsed into DMUS_OBJ_CATEGORY (0x40) */
    void *cont = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicContainer, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IDirectMusicObject, &cont);
    CHECK(hr == S_OK && cont != NULL, "CoCreateInstance(DirectMusicContainer) hr=0x%08lx", (unsigned long)hr);
    if (cont) {
        BYTE riff[64];
        memset(riff, 0, sizeof(riff));
        memcpy(riff + 0, "RIFF", 4);
        uint32_t rsz = 4 + 8 + 10;
        memcpy(riff + 4, &rsz, 4);
        memcpy(riff + 8, "DMCN", 4);
        memcpy(riff + 12, "catg", 4);
        uint32_t csz = 10;
        memcpy(riff + 16, &csz, 4);
        static const WCHAR cat[] = L"Test";
        memcpy(riff + 20, cat, sizeof(cat));

        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 30);
        void *p = GlobalLock(hg);
        memcpy(p, riff, 30);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            DMUS_OBJDESC_T desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            DmObjVtbl *ov = *(DmObjVtbl **)cont;
            hr = ov->ParseDescriptor(cont, stm, &desc);
            CHECK(hr == S_OK && (desc.dwValidData & 0x08 /* DMUS_OBJ_CATEGORY */) &&
                  wcscmp(desc.wszCategory, L"Test") == 0,
                  "ParseDescriptor catg: hr=0x%08lx valid=0x%lx cat='%ls'",
                  (unsigned long)hr, desc.dwValidData, desc.wszCategory);
            IStream_Release(stm);
        }
        ((DmObjVtbl *)(*(void **)cont))->Release(cont);
    }
}

/* ---- 7. dpvoice & dpnet ---- */
static const GUID kCLSID_DirectPlayVoiceTest =
    { 0x0f0f094b, 0xb01c, 0x4091, { 0xa1,0x4d,0xdd,0x0c,0xd8,0x07,0x71,0x1a } };
static const GUID kIID_IDirectPlayVoiceTest =
    { 0xd26af734, 0x208b, 0x41da, { 0x82,0x24,0xe0,0xce,0x79,0x81,0x0b,0xe1 } };
static const GUID kCLSID_DirectPlayVoiceServer =
    { 0xd3f5b8e6, 0x9b78, 0x4a4c, { 0x94,0xea,0xca,0x23,0x97,0xb6,0x63,0xd3 } };
static const GUID kIID_IDirectPlayVoiceServer =
    { 0xfaa1c173, 0x0468, 0x43b6, { 0x8a,0x2a,0xea,0x8a,0x4f,0x20,0x76,0xc9 } };
static const GUID kCLSID_DirectPlay8Client =
    { 0x743f1dc6, 0x5aba, 0x429f, { 0x8b,0xdf,0xc5,0x4d,0x03,0x25,0x3d,0xc2 } };
static const GUID kIID_IDirectPlay8Client =
    { 0x5102dacd, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kCLSID_DirectPlay8Address =
    { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_IDirectPlay8Address =
    { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };

typedef struct {
    DWORD  dwSize;
    GUID   guidType;
    WCHAR *lpszName;
    WCHAR *lpszDescription;
    DWORD  dwFlags;
    DWORD  dwMaxBitsPerSecond;
} DVCOMPINFO_T;

typedef struct DpvTestVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CheckAudioSetup)(void *, const GUID *, const GUID *, HWND, DWORD);
} DpvTestVtbl;

typedef struct DpvSrvVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *StartSession)(void *, void *, DWORD);
    HRESULT (WINAPI *StopSession)(void *, DWORD);
    HRESULT (WINAPI *GetSessionDesc)(void *, void *);
    HRESULT (WINAPI *SetSessionDesc)(void *, void *);
    HRESULT (WINAPI *GetCaps)(void *, void *);
    HRESULT (WINAPI *GetCompressionTypes)(void *, void *, DWORD *, DWORD *, DWORD);
} DpvSrvVtbl;

typedef struct Dp8CliVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, HRESULT (WINAPI *)(void *, DWORD, void *), DWORD);
    HRESULT (WINAPI *EnumServiceProviders)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, void *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsyncOperation)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, DWORD *, DWORD);
} Dp8CliVtbl;

static int g_dp8_connect_called = 0;
static HRESULT WINAPI dp8_cb(void *ctx, DWORD msgid, void *msg)
{
    (void)ctx; (void)msg;
    if (msgid == 0xFFFF0005u /* DPN_MSGID_CONNECT_COMPLETE */) g_dp8_connect_called++;
    return S_OK;
}

static void test_dpvoice_dpnet(void)
{
    void *vt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectPlayVoiceTest, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IDirectPlayVoiceTest, &vt);
    CHECK(hr == S_OK && vt != NULL, "CoCreateInstance(DPVTest) hr=0x%08lx", (unsigned long)hr);
    if (vt) {
        DpvTestVtbl *v = *(DpvTestVtbl **)vt;
        hr = v->CheckAudioSetup(vt, NULL, NULL, NULL, 0);
        CHECK(hr == S_OK, "CheckAudioSetup hr=0x%08lx", (unsigned long)hr);
        v->Release(vt);
    }

    void *vs = NULL;
    hr = CoCreateInstance(&kCLSID_DirectPlayVoiceServer, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IDirectPlayVoiceServer, &vs);
    CHECK(hr == S_OK && vs != NULL, "CoCreateInstance(DPVServer) hr=0x%08lx", (unsigned long)hr);
    if (vs) {
        DpvSrvVtbl *v = *(DpvSrvVtbl **)vs;
        hr = v->Initialize(vs, NULL, NULL, NULL, NULL, 0);
        CHECK(hr == (HRESULT)0x80150188u /* DVERR_NOTRANSPORT */,
              "DPVServer::Initialize(NULL) hr=0x%08lx", (unsigned long)hr);

        DWORD sz = 0, elems = 0;
        hr = v->GetCompressionTypes(vs, NULL, &sz, &elems, 1);
        CHECK(hr == (HRESULT)0x80150078u /* DVERR_INVALIDFLAGS */,
              "GetCompressionTypes(flags=1) hr=0x%08lx", (unsigned long)hr);

        /* Alias pcb == pcElems: must see *pcElems written first, then buffer too small with *pcb = need */
        DWORD alias = 10000;
        hr = v->GetCompressionTypes(vs, NULL, &alias, &alias, 0);
        CHECK(hr == (HRESULT)0x8015001Eu /* DVERR_BUFFERTOOSMALL */ && alias > 100,
              "GetCompressionTypes alias: hr=0x%08lx need=%lu", (unsigned long)hr, alias);

        DWORD need = alias;
        BYTE *buf = (BYTE *)calloc(1, need);
        elems = 0;
        hr = v->GetCompressionTypes(vs, buf, &need, &elems, 0);
        CHECK(hr == S_OK && elems == 3, "GetCompressionTypes valid: hr=0x%08lx elems=%lu", (unsigned long)hr, elems);
        if (hr == S_OK && elems >= 1) {
            DVCOMPINFO_T *ci = (DVCOMPINFO_T *)buf;
            CHECK(ci[0].dwSize == 80 && ci[0].lpszDescription == NULL && ci[0].lpszName != NULL,
                  "DVCOMPINFO[0]: dwSize=%lu desc=%p name=%p", ci[0].dwSize, (void *)ci[0].lpszDescription, (void *)ci[0].lpszName);
        }
        free(buf);
        v->Release(vs);
    }

    void *cli = NULL, *addr1 = NULL, *addr2 = NULL;
    hr = CoCreateInstance(&kCLSID_DirectPlay8Client, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectPlay8Client, &cli);
    CoCreateInstance(&kCLSID_DirectPlay8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectPlay8Address, &addr1);
    CoCreateInstance(&kCLSID_DirectPlay8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectPlay8Address, &addr2);
    if (cli && addr1 && addr2) {
        Dp8CliVtbl *cv = *(Dp8CliVtbl **)cli;
        CHECK(cv->Initialize(cli, NULL, dp8_cb, 0) == S_OK, "DP8Client::Initialize");
        DWORD appdesc[20] = { sizeof(appdesc) };
        DWORD op = 0;
        g_dp8_connect_called = 0;
        hr = cv->Connect(cli, appdesc, addr1, addr2, NULL, NULL, NULL, 0, NULL, &op, 0);
        CHECK(hr == (HRESULT)0x0015800Eu /* DPNSUCCESS_PENDING */ && op != 0 && g_dp8_connect_called == 1,
              "DP8Client::Connect hr=0x%08lx op=%lu cb=%d", (unsigned long)hr, op, g_dp8_connect_called);
    }
    if (addr2) ((IUnknown *)addr2)->lpVtbl->Release((IUnknown *)addr2);
    if (addr1) ((IUnknown *)addr1)->lpVtbl->Release((IUnknown *)addr1);
    if (cli) ((IUnknown *)cli)->lpVtbl->Release((IUnknown *)cli);
}

/* ---- 8. services ---- */
#define SVC_NAME_1434 L"TitaniaConf1434Svc"
static SERVICE_STATUS_HANDLE g_sh;
static HANDLE g_svc_stop;

static DWORD WINAPI svc_handler(DWORD ctrl, DWORD et, void *ed, void *ctx)
{
    (void)et; (void)ed; (void)ctx;
    if (ctrl == SERVICE_CONTROL_STOP) {
        SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOP_PENDING, 0, 0, 0, 9, 4000 };
        SetServiceStatus(g_sh, &st);
        SetEvent(g_svc_stop);
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI svc_main_1434(DWORD argc, WCHAR **argv)
{
    (void)argc; (void)argv;
    g_sh = RegisterServiceCtrlHandlerExW(SVC_NAME_1434, svc_handler, NULL);
    g_svc_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    /* Intentionally pass non-zero checkpoint/waitHint with SERVICE_RUNNING; Win11 zeroes them */
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP, 0, 0, 7, 5000 };
    SetServiceStatus(g_sh, &st);
    WaitForSingleObject(g_svc_stop, 10000);
    /* Exit while in SERVICE_STOP_PENDING (checkpoint=9, waitHint=4000); SCM must zero both on death */
    ExitProcess(0);
}

static void test_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW failed (%lu)", GetLastError());
    if (!scm) return;

    /* Clean up any stale service */
    SC_HANDLE old = OpenServiceW(scm, SVC_NAME_1434, SERVICE_ALL_ACCESS);
    if (old) { DeleteService(old); CloseServiceHandle(old); Sleep(100); }

    WCHAR exe[MAX_PATH], bin[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(bin, MAX_PATH + 32, L"\"%ls\" --svc", exe);

    SC_HANDLE svc = CreateServiceW(scm, SVC_NAME_1434, L"Conf1434", SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, bin, NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW failed (%lu)", GetLastError());
    if (svc) {
        CHECK(StartServiceW(svc, 0, NULL), "StartServiceW failed (%lu)", GetLastError());
        SERVICE_STATUS st;
        memset(&st, 0, sizeof(st));
        for (int i = 0; i < 60; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) break;
            Sleep(50);
        }
        CHECK(st.dwCurrentState == SERVICE_RUNNING && st.dwCheckPoint == 0 && st.dwWaitHint == 0,
              "RUNNING status: state=%lu cp=%lu wh=%lu", st.dwCurrentState, st.dwCheckPoint, st.dwWaitHint);

        SERVICE_STATUS cst;
        ControlService(svc, SERVICE_CONTROL_STOP, &cst);
        for (int i = 0; i < 60; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(50);
        }
        CHECK(st.dwCurrentState == SERVICE_STOPPED && st.dwCheckPoint == 0 && st.dwWaitHint == 0,
              "STOPPED status after dead svc: state=%lu cp=%lu wh=%lu",
              st.dwCurrentState, st.dwCheckPoint, st.dwWaitHint);

        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* ---- 9. combobox (comctl32 misc) ---- */
static int g_got_ctlcolor_lb = 0;
static LRESULT CALLBACK cb_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CTLCOLORLISTBOX) {
        g_got_ctlcolor_lb++;
        return (LRESULT)GetStockObject(WHITE_BRUSH);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_combobox_ctlcolor(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = cb_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"CbParent1434";
    RegisterClassW(&wc);

    HWND par = CreateWindowW(L"CbParent1434", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow parent failed");
    if (par) {
        HWND cb = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_SIMPLE,
                                10, 10, 150, 120, par, (HMENU)101, wc.hInstance, NULL);
        CHECK(cb != NULL, "CreateWindow CBS_SIMPLE failed");
        if (cb) {
            g_got_ctlcolor_lb = 0;
            RedrawWindow(cb, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
            CHECK(g_got_ctlcolor_lb > 0, "CBS_SIMPLE paint did not send WM_CTLCOLORLISTBOX");
            DestroyWindow(cb);
        }
        DestroyWindow(par);
    }
}

/* ---- 10. wbemprox ---- */
typedef struct {
    IWbemObjectSinkVtbl *lpVtbl;
    LONG refs;
} TestWbemSink;

static HRESULT WINAPI sink_qi(IWbemObjectSink *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemObjectSink)) {
        *ppv = s;
        s->lpVtbl->AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(IWbemObjectSink *s) { return (ULONG)InterlockedIncrement(&((TestWbemSink *)s)->refs); }
static ULONG WINAPI sink_release(IWbemObjectSink *s) { return (ULONG)InterlockedDecrement(&((TestWbemSink *)s)->refs); }
static HRESULT WINAPI sink_ind(IWbemObjectSink *s, LONG n, IWbemClassObject **o) { (void)s; (void)n; (void)o; return S_OK; }
static HRESULT WINAPI sink_stat(IWbemObjectSink *s, LONG f, HRESULT h, BSTR p, IWbemClassObject *o) { (void)s; (void)f; (void)h; (void)p; (void)o; return S_OK; }
static IWbemObjectSinkVtbl g_sink_vtbl = { sink_qi, sink_addref, sink_release, sink_ind, sink_stat };

static void test_wbemprox(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        BSTR wql = SysAllocString(L"WQL");

        /* ExecNotificationQueryAsync + CancelAsyncCall + bad sink/lang/text probes */
        TestWbemSink sink = { &g_sink_vtbl, 1 };
        BSTR nq = SysAllocString(L"SELECT * FROM Win32_ProcessStartTrace");
        hr = IWbemServices_ExecNotificationQueryAsync(svc, wql, nq, 0, NULL, (IWbemObjectSink *)&sink);
        CHECK(hr == S_OK && sink.refs == 2, "ExecNotificationQueryAsync hr=0x%08lx refs=%ld", (unsigned long)hr, sink.refs);
        hr = IWbemServices_CancelAsyncCall(svc, (IWbemObjectSink *)&sink);
        CHECK(hr == S_OK && sink.refs == 1, "CancelAsyncCall hr=0x%08lx refs=%ld", (unsigned long)hr, sink.refs);

        IWbemObjectSinkVtbl bad_sink_vtbl = { sink_qi, sink_addref, sink_release, NULL, NULL };
        TestWbemSink bad_sink = { &bad_sink_vtbl, 1 };
        hr = IWbemServices_ExecNotificationQueryAsync(svc, wql, nq, 0, NULL, (IWbemObjectSink *)&bad_sink);
        CHECK(hr == (HRESULT)WBEM_E_INVALID_PARAMETER && bad_sink.refs == 1,
              "ExecNotificationQueryAsync bad sink vtable hr=0x%08lx", (unsigned long)hr);
        hr = IWbemServices_ExecNotificationQueryAsync(svc, (BSTR)(intptr_t)0x1000, nq, 0, NULL, (IWbemObjectSink *)&sink);
        CHECK(hr == (HRESULT)WBEM_E_INVALID_PARAMETER, "ExecNotificationQueryAsync bad lang hr=0x%08lx", (unsigned long)hr);
        hr = IWbemServices_ExecNotificationQueryAsync(svc, wql, (BSTR)(intptr_t)0x1000, 0, NULL, (IWbemObjectSink *)&sink);
        CHECK(hr == (HRESULT)WBEM_E_INVALID_PARAMETER, "ExecNotificationQueryAsync bad text hr=0x%08lx", (unsigned long)hr);
        SysFreeString(nq);

        /* Projected SELECT key-only must return VT_NULL for __PATH */
        BSTR kq = SysAllocString(L"SELECT DeviceID FROM Win32_LogicalDisk");
        IEnumWbemClassObject *ken = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, kq, 0, NULL, &ken);
        CHECK(hr == S_OK && ken != NULL, "projected key-only SELECT LogicalDisk hr=0x%08lx", (unsigned long)hr);
        if (ken) {
            ULONG got = 0; IWbemClassObject *kobj = NULL;
            if (IEnumWbemClassObject_Next(ken, WBEM_INFINITE, 1, &kobj, &got) == S_OK && got == 1 && kobj) {
                VARIANT kv; VariantInit(&kv);
                CHECK(IWbemClassObject_Get(kobj, L"__PATH", 0, &kv, NULL, NULL) == S_OK && V_VT(&kv) == VT_NULL,
                      "projected key-only __PATH vt=%u", V_VT(&kv));
                VariantClear(&kv);
                IWbemClassObject_Release(kobj);
            }
            IEnumWbemClassObject_Release(ken);
        }
        SysFreeString(kq);

        /* Invalid escape in WQL LIKE -> WBEM_E_INVALID_QUERY */
        BSTR badq = SysAllocString(L"SELECT * FROM Win32_VideoController WHERE PNPDeviceID LIKE \"PCI\\%\"");
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, badq, 0, NULL, &en);
        CHECK(hr == (HRESULT)WBEM_E_INVALID_QUERY, "bad escape WQL hr=0x%08lx", (unsigned long)hr);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(badq);

        /* Invalid object path with spaces -> WBEM_E_INVALID_OBJECT_PATH */
        BSTR badp = SysAllocString(L"Win32_LogicalDisk = \"C:\"");
        IWbemClassObject *obj = NULL;
        hr = IWbemServices_GetObject(svc, badp, 0, NULL, &obj, NULL);
        CHECK(hr == (HRESULT)WBEM_E_INVALID_OBJECT_PATH, "bad GetObject path hr=0x%08lx", (unsigned long)hr);
        if (obj) IWbemClassObject_Release(obj);
        SysFreeString(badp);

        /* Projected SELECT: __NAMESPACE and __SERVER must be VT_NULL */
        BSTR pq = SysAllocString(L"SELECT ConfigManagerErrorCode FROM Win32_VideoController");
        en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, pq, 0, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "projected SELECT VideoController hr=0x%08lx", (unsigned long)hr);
        if (en) {
            ULONG got = 0;
            obj = NULL;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got) == S_OK && got == 1 && obj) {
                VARIANT v;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(obj, L"__NAMESPACE", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_NULL,
                      "projected __NAMESPACE vt=%u", V_VT(&v));
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(obj, L"__SERVER", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_NULL,
                      "projected __SERVER vt=%u", V_VT(&v));
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(obj, L"ConfigManagerErrorCode", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4,
                      "ConfigManagerErrorCode vt=%u", V_VT(&v));
                VariantClear(&v);

                /* BeginEnumeration(0) must yield system properties starting with __GENUS */
                CHECK(IWbemClassObject_BeginEnumeration(obj, 0) == S_OK, "BeginEnumeration(0)");
                BSTR pname = NULL;
                hr = IWbemClassObject_Next(obj, 0, &pname, &v, NULL, NULL);
                CHECK(hr == S_OK && pname != NULL && wcscmp(pname, L"__GENUS") == 0,
                      "BeginEnumeration(0) first prop='%ls'", pname ? pname : L"(null)");
                if (pname) SysFreeString(pname);
                VariantClear(&v);
                IWbemClassObject_EndEnumeration(obj);
                IWbemClassObject_Release(obj);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(pq);

        /* New classes & properties: Win32_WinSAT, Win32_PhysicalMemoryArray, Win32_BIOS.IdentificationCode */
        const WCHAR *classes[] = { L"Win32_WinSAT", L"Win32_PhysicalMemoryArray", L"Win32_SoundDevice" };
        for (int i = 0; i < 3; i++) {
            BSTR cn = SysAllocString(classes[i]);
            en = NULL;
            hr = IWbemServices_CreateInstanceEnum(svc, cn, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "CreateInstanceEnum(%ls) hr=0x%08lx", classes[i], (unsigned long)hr);
            if (en) {
                ULONG got = 0; obj = NULL;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
                CHECK(hr == S_OK && got == 1 && obj != NULL, "%ls instance missing", classes[i]);
                if (obj) IWbemClassObject_Release(obj);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(cn);
        }

        SysFreeString(wql);
        IWbemServices_Release(svc);
    }
    IWbemLocator_Release(loc);
}

/* ---- 11. windows.devices.enumeration ---- */
typedef void *HSTRING_T;
typedef struct { int64_t value; } EventRegToken_T;

static const GUID kIID_IActivationFactory =
    { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDeviceInformationStatics =
    { 0xc17f100e, 0x3a46, 0x4a78, { 0x80,0x13,0x76,0x9d,0xc9,0xb9,0x73,0x90 } };
static const GUID kIID_IDeviceInformationStatics2 =
    { 0x493b4f34, 0xa84f, 0x45fd, { 0x91,0x67,0x15,0xd1,0xcb,0x1b,0xd1,0xf9 } };
static const GUID kIID_IWeakReferenceSource =
    { 0x00000038, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct DevStat1Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateFromIdAsync)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *CreateFromIdAsyncAdd)(void *, HSTRING_T, void *, void **);
    HRESULT (WINAPI *FindAllAsync)(void *, void **);
    HRESULT (WINAPI *FindAllAsyncClass)(void *, int, void **);
    HRESULT (WINAPI *FindAllAsyncAqs)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *FindAllAsyncAqsAdd)(void *, HSTRING_T, void *, void **);
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
    HRESULT (WINAPI *CreateWatcherClass)(void *, int, void **);
    HRESULT (WINAPI *CreateWatcherAqs)(void *, HSTRING_T, void **);
} DevStat1Vtbl;

typedef struct AsyncOpVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} AsyncOpVtbl;

typedef struct VecViewVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *IndexOf)(void *, void *, uint32_t *, uint8_t *);
    HRESULT (WINAPI *GetMany)(void *, uint32_t, uint32_t, void **, uint32_t *);
} VecViewVtbl;

typedef struct DevWatcherVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Added)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_Updated)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Updated)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_Removed)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Removed)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_EnumerationCompleted)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_EnumerationCompleted)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_Stopped)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Stopped)(void *, EventRegToken_T);
    HRESULT (WINAPI *get_Status)(void *, int *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} DevWatcherVtbl;

typedef struct WatcherHandlerVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, void *);
} WatcherHandlerVtbl;

typedef struct {
    WatcherHandlerVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    LONG count;
} TestWatcherHandler;

static HRESULT WINAPI wh_qi(void *s, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = s;
    InterlockedIncrement(&((TestWatcherHandler *)s)->refs);
    return S_OK;
}
static ULONG WINAPI wh_addref(void *s) { return (ULONG)InterlockedIncrement(&((TestWatcherHandler *)s)->refs); }
static ULONG WINAPI wh_release(void *s) { return (ULONG)InterlockedDecrement(&((TestWatcherHandler *)s)->refs); }
static HRESULT WINAPI wh_invoke(void *s, void *sender, void *args)
{
    (void)sender; (void)args;
    TestWatcherHandler *h = (TestWatcherHandler *)s;
    InterlockedIncrement(&h->count);
    if (h->ev) SetEvent(h->ev);
    return S_OK;
}
static WatcherHandlerVtbl g_wh_vtbl = { wh_qi, wh_addref, wh_release, wh_invoke };

static void test_winrt_devices(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll) failed");
    if (!cb) return;

    typedef HRESULT (WINAPI *fn_roinit)(int);
    typedef HRESULT (WINAPI *fn_roget)(HSTRING_T, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_mkstr)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *fn_delstr)(HSTRING_T);

    fn_roinit pRoInit = (fn_roinit)GetProcAddress(cb, "RoInitialize");
    fn_roget pRoGet = (fn_roget)GetProcAddress(cb, "RoGetActivationFactory");
    fn_mkstr pMkStr = (fn_mkstr)GetProcAddress(cb, "WindowsCreateString");
    fn_delstr pDelStr = (fn_delstr)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pRoInit && pRoGet && pMkStr && pDelStr, "combase WinRT exports missing");
    if (!pRoInit || !pRoGet || !pMkStr || !pDelStr) { FreeLibrary(cb); return; }

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    HSTRING_T cname = NULL;
    const WCHAR *cls = L"Windows.Devices.Enumeration.DeviceInformation";
    CHECK(pMkStr(cls, (UINT32)wcslen(cls), &cname) == S_OK, "WindowsCreateString");

    void *f1 = NULL, *f2 = NULL;
    HRESULT hr = pRoGet(cname, &kIID_IActivationFactory, &f1);
    CHECK(hr == S_OK && f1 != NULL, "RoGetActivationFactory(DeviceInformation) hr=0x%08lx", (unsigned long)hr);
    if (f1) {
        /* Singleton factory: second fetch returns same pointer, Release returns >= 1 */
        hr = pRoGet(cname, &kIID_IActivationFactory, &f2);
        CHECK(hr == S_OK && f2 == f1, "DeviceInformation factory not singleton");
        if (f2) {
            ULONG rc = ((IUnknown *)f2)->lpVtbl->Release((IUnknown *)f2);
            CHECK(rc >= 1, "singleton factory refcount dropped to %lu", rc);
        }

        /* IDeviceInformationStatics2 QI */
        void *s2 = NULL;
        hr = ((IUnknown *)f1)->lpVtbl->QueryInterface((IUnknown *)f1, &kIID_IDeviceInformationStatics2, &s2);
        CHECK(hr == S_OK && s2 != NULL, "QI(IDeviceInformationStatics2) hr=0x%08lx", (unsigned long)hr);
        if (s2) ((IUnknown *)s2)->lpVtbl->Release((IUnknown *)s2);

        void *s1 = NULL;
        hr = ((IUnknown *)f1)->lpVtbl->QueryInterface((IUnknown *)f1, &kIID_IDeviceInformationStatics, &s1);
        CHECK(hr == S_OK && s1 != NULL, "QI(IDeviceInformationStatics) hr=0x%08lx", (unsigned long)hr);
        if (s1) {
            DevStat1Vtbl *sv = *(DevStat1Vtbl **)s1;

            /* Invalid AQS filters must return E_INVALIDARG; valid >1024-node AQS succeeds (H34-SC-08 iterative AST) */
            HSTRING_T bad1 = NULL, bad2 = NULL, big_aqs = NULL;
            pMkStr(L"   ", 3, &bad1);
            pMkStr(L":= \"foo\"", 8, &bad2);
            void *op = NULL;
            CHECK(sv->FindAllAsyncAqs(s1, bad1, &op) == E_INVALIDARG, "FindAllAsyncAqs whitespace");
            CHECK(sv->FindAllAsyncAqs(s1, bad2, &op) == E_INVALIDARG, "FindAllAsyncAqs missing prop");
            {
                const WCHAR *term = L"System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True";
                const WCHAR *sep = L" AND ";
                size_t tlen = wcslen(term), slen = wcslen(sep);
                int reps = 600; /* 600 preds + 599 AND nodes = 1199 nodes (no artificial 1024 cap) */
                size_t total = (size_t)reps * tlen + (size_t)(reps - 1) * slen;
                WCHAR *big = (WCHAR *)malloc((total + 1) * sizeof(WCHAR));
                if (big) {
                    WCHAR *p = big;
                    for (int k = 0; k < reps; k++) {
                        if (k) { memcpy(p, sep, slen * sizeof(WCHAR)); p += slen; }
                        memcpy(p, term, tlen * sizeof(WCHAR)); p += tlen;
                    }
                    *p = 0;
                    pMkStr(big, (UINT32)total, &big_aqs);
                    op = NULL;
                    CHECK(sv->FindAllAsyncAqs(s1, big_aqs, &op) == S_OK && op != NULL, "FindAllAsyncAqs >1024 nodes");
                    if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
                    pDelStr(big_aqs);
                    free(big);
                }
            }
            /* Bad guest COM iterable (NULL vtable slot) must fail cleanly */
            {
                void *bad_vtbl[4] = { NULL, NULL, NULL, NULL };
                void *bad_obj = bad_vtbl;
                CHECK(sv->FindAllAsyncAqsAdd(s1, NULL, &bad_obj, &op) == E_INVALIDARG,
                      "FindAllAsyncAqsAdd bad COM iterable");
            }
            pDelStr(bad1);
            pDelStr(bad2);

            /* Valid FindAllAsync returns devices + GetMany overflow check */
            op = NULL;
            hr = sv->FindAllAsync(s1, &op);
            CHECK(hr == S_OK && op != NULL, "FindAllAsync hr=0x%08lx", (unsigned long)hr);
            if (op) {
                AsyncOpVtbl *av = *(AsyncOpVtbl **)op;
                void *vec = NULL;
                hr = av->GetResults(op, &vec);
                CHECK(hr == S_OK && vec != NULL, "FindAllAsync GetResults hr=0x%08lx", (unsigned long)hr);
                if (vec) {
                    VecViewVtbl *vv = *(VecViewVtbl **)vec;
                    uint32_t sz = 0;
                    CHECK(vv->get_Size(vec, &sz) == S_OK && sz > 0, "FindAllAsync count=%u", sz);
                    void *one = NULL;
                    uint32_t actual = 99;
                    hr = vv->GetMany(vec, 0, 0x40000001u, &one, &actual);
                    CHECK(hr == E_POINTER && actual == 0,
                          "GetMany overflow cap hr=0x%08lx actual=%u", (unsigned long)hr, actual);
                    vv->Release(vec);
                }
                av->Release(op);
            }

            /* DeviceWatcher: bad handler vtable, Stopping status, Stop/Start restart, release-while-active */
            void *w = NULL;
            hr = sv->CreateWatcher(s1, &w);
            CHECK(hr == S_OK && w != NULL, "CreateWatcher hr=0x%08lx", (unsigned long)hr);
            if (w) {
                DevWatcherVtbl *wv = *(DevWatcherVtbl **)w;
                void *wrs = NULL;
                CHECK(wv->QI(w, &kIID_IWeakReferenceSource, &wrs) == S_OK && wrs != NULL, "DeviceWatcher IWeakReferenceSource");
                if (wrs) ((IUnknown *)wrs)->lpVtbl->Release((IUnknown *)wrs);

                /* Bad guest handler with NULL Invoke slot must be rejected */
                WatcherHandlerVtbl bad_wh_vtbl = { wh_qi, wh_addref, wh_release, NULL };
                TestWatcherHandler bad_wh = { &bad_wh_vtbl, 1, NULL, 0 };
                EventRegToken_T bt = { 0 };
                CHECK(wv->add_Added(w, &bad_wh, &bt) == E_POINTER && bad_wh.refs == 1,
                      "add_Added bad handler vtable");

                TestWatcherHandler h_comp = { &g_wh_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
                TestWatcherHandler h_stop = { &g_wh_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
                EventRegToken_T t1 = { 0 }, t2 = { 0 };
                CHECK(wv->add_EnumerationCompleted(w, &h_comp, &t1) == S_OK, "add_EnumerationCompleted");
                CHECK(wv->add_Stopped(w, &h_stop, &t2) == S_OK, "add_Stopped");

                CHECK(wv->Start(w) == S_OK, "DeviceWatcher::Start");
                CHECK(wv->Start(w) == (HRESULT)0x8000000Eu /* E_ILLEGAL_METHOD_CALL */, "double Start");
                CHECK(WaitForSingleObject(h_comp.ev, 5000) == WAIT_OBJECT_0 && h_comp.count == 1,
                      "EnumerationCompleted not fired (count=%ld)", h_comp.count);

                CHECK(wv->Stop(w) == S_OK, "DeviceWatcher::Stop");
                int st_after_stop = -1;
                CHECK(wv->get_Status(w, &st_after_stop) == S_OK && (st_after_stop == 3 || st_after_stop == 4),
                      "status after Stop=%d (expected Stopping=3 or Stopped=4)", st_after_stop);
                CHECK(WaitForSingleObject(h_stop.ev, 5000) == WAIT_OBJECT_0 && h_stop.count == 1,
                      "Stopped not fired (count=%ld)", h_stop.count);

                /* Restart after Stopped must join old worker and fire events cleanly again */
                ResetEvent(h_comp.ev);
                ResetEvent(h_stop.ev);
                CHECK(wv->Start(w) == S_OK, "DeviceWatcher restart Start");
                CHECK(WaitForSingleObject(h_comp.ev, 5000) == WAIT_OBJECT_0 && h_comp.count == 2,
                      "Restart EnumerationCompleted count=%ld", h_comp.count);
                CHECK(wv->Stop(w) == S_OK, "DeviceWatcher restart Stop");
                CHECK(WaitForSingleObject(h_stop.ev, 5000) == WAIT_OBJECT_0 && h_stop.count == 2,
                      "Restart Stopped count=%ld", h_stop.count);

                wv->remove_EnumerationCompleted(w, t1);
                wv->remove_Stopped(w, t2);
                CloseHandle(h_comp.ev);
                CloseHandle(h_stop.ev);
                wv->Release(w);
            }

            /* Release watcher while active without calling Stop(): must join worker cleanly */
            void *w2 = NULL;
            if (sv->CreateWatcher(s1, &w2) == S_OK && w2) {
                DevWatcherVtbl *wv2 = *(DevWatcherVtbl **)w2;
                TestWatcherHandler h_act = { &g_wh_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
                EventRegToken_T ta = { 0 };
                CHECK(wv2->add_EnumerationCompleted(w2, &h_act, &ta) == S_OK, "active watcher add");
                CHECK(wv2->Start(w2) == S_OK, "active watcher Start");
                WaitForSingleObject(h_act.ev, 5000);
                wv2->Release(w2);
                CHECK(h_act.refs == 1, "active watcher handler leaked refs=%ld", h_act.refs);
                CloseHandle(h_act.ev);
            }
            sv->Release(s1);
        }
        ((IUnknown *)f1)->lpVtbl->Release((IUnknown *)f1);
    }
    pDelStr(cname);
    FreeLibrary(cb);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--svc") == 0) {
        SERVICE_TABLE_ENTRYW tbl[] = {
            { (LPWSTR)SVC_NAME_1434, svc_main_1434 },
            { NULL, NULL }
        };
        StartServiceCtrlDispatcherW(tbl);
        return 0;
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_localui();
    test_prntvpt();
    test_lz32();
    test_fsutil();
    test_odbc32();
    test_dmloader();
    test_dpvoice_dpnet();
    test_services();
    test_combobox_ctlcolor();
    test_wbemprox();
    test_winrt_devices();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_CONF_MIDTIER_TAIL_1434 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_CONF_MIDTIER_TAIL_1434 FAILED (%d failures)\n", g_fails);
    return 1;
}
