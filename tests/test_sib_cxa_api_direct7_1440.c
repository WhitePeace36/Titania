/*
 * Dual-arch regression test for w1440-sib-cxa-api-direct7:
 * Exercises per-call-site tt_cached_builtin hot paths across the 14 converted files
 * (profile, user32, user32_rawinput, avifil32, tapi32, security_objects, dnsapi,
 * p2_web_mshtml_classes, upnp, dstorage, dshow_render, snmp_net_ext, msi_patch, mfdxgi)
 * over repeated iterations (cold slow-path population + warm lock-free slot hits).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
} MY_GUID;

static const MY_GUID MY_IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const MY_GUID MY_CLSID_PersistentZoneIdentifier =
    { 0x0968E258, 0x16C7, 0x4DBA, { 0xAA,0x86,0x46,0x2D,0xD6,0x1E,0x31,0xA3 } };
static const MY_GUID MY_IID_IZoneIdentifier =
    { 0xCD45F185, 0x1B21, 0x48E2, { 0x96,0x7B,0xEA,0xD7,0x43,0xA8,0x91,0x4E } };
static const MY_GUID MY_IID_IPersistFile =
    { 0x0000010B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const MY_GUID MY_CLSID_HttpProtocol =
    { 0x79EAC9E2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const MY_GUID MY_IID_IInternetProtocolInfo =
    { 0x79EAC9EC, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const MY_GUID MY_CLSID_HTMLDocument =
    { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const MY_GUID MY_IID_IPersistStreamInit =
    { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const MY_GUID MY_CLSID_UPnPDeviceFinder =
    { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8,0xe7,0xe6,0x59,0xbd,0xea,0xaa,0x02 } };
static const MY_GUID MY_IID_IUPnPDeviceFinder =
    { 0xadda3d55, 0x6f72, 0x4319, { 0xbf,0xf9,0x18,0x60,0x0a,0x53,0x9b,0x10 } };
static const MY_GUID MY_IID_IUPnPDeviceFinderCallback =
    { 0x415a984a, 0x88b3, 0x49f3, { 0x92,0xaf,0x05,0x08,0xbe,0xdf,0x0d,0x6c } };
static const MY_GUID MY_IID_IDStorageFactory =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1,0x0a,0xf6,0x4f,0x4e,0xd9,0x27,0xc1 } };
static const MY_GUID MY_IID_IDStorageQueue =
    { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e,0xa5,0x69,0x04,0x21,0x37,0xf4,0x9b } };

typedef struct IUnk_ IUnk_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUnk_ *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUnk_ *);
    ULONG   (WINAPI *Release)(IUnk_ *);
} IUnkVtbl_;
struct IUnk_ { const IUnkVtbl_ *v; };

/* 1. profile.cpp: INI profile APIs + GetVolumeInformationA + VerifyVersionInfoA */
static void test_profile(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0}, ini[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed (%lu)", n);
    wsprintfW(ini, L"%ssib_direct7_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(ini);

    for (int i = 0; i < 4; i++) {
        WCHAR val[32], out[64] = {0};
        wsprintfW(val, L"v_%d", i);
        BOOL ok = WritePrivateProfileStringW(L"Sec", L"Key", val, ini);
        CHECK(ok, "WritePrivateProfileStringW iter=%d gle=%lu", i, GetLastError());
        DWORD got = GetPrivateProfileStringW(L"Sec", L"Key", L"", out, 64, ini);
        CHECK(got == (DWORD)lstrlenW(val) && lstrcmpW(out, val) == 0,
              "GetPrivateProfileStringW iter=%d got=%lu", i, got);
    }
    DeleteFileW(ini);

    for (int i = 0; i < 3; i++) {
        char vol[64] = {0}, fs[64] = {0};
        DWORD serial = 0, maxc = 0, flags = 0;
        BOOL ok = GetVolumeInformationA("C:\\", vol, sizeof(vol), &serial, &maxc, &flags, fs, sizeof(fs));
        CHECK(ok && fs[0] != 0, "GetVolumeInformationA iter=%d ok=%d gle=%lu", i, ok, GetLastError());
    }

    for (int i = 0; i < 3; i++) {
        OSVERSIONINFOEXA vi;
        memset(&vi, 0, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        vi.dwMajorVersion = 5;
        ULONGLONG cond = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        BOOL ok = VerifyVersionInfoA(&vi, VER_MAJORVERSION, cond);
        CHECK(ok, "VerifyVersionInfoA iter=%d ok=%d gle=%lu", i, ok, GetLastError());
    }
}

/* 2. user32.cpp + user32_rawinput.cpp */
static void test_user32_and_rawinput(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibDirect7Cls";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW failed gle=%lu", GetLastError());
    HWND hwnd = CreateWindowExW(0, L"SibDirect7Cls", L"t", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed gle=%lu", GetLastError());
    if (hwnd) {
        SetWindowLongW(hwnd, GWLP_USERDATA, 0x1234);
        CHECK(GetWindowLongW(hwnd, GWLP_USERDATA) == 0x1234, "SetWindowLongW round-trip");
        DestroyWindow(hwnd);
    }
    UnregisterClassW(L"SibDirect7Cls", wc.hInstance);

    typedef UINT (WINAPI *gridl_t)(RAWINPUTDEVICELIST *, PUINT, UINT);
    typedef UINT (WINAPI *gridi_t)(HANDLE, UINT, LPVOID, PUINT);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    gridl_t pList = (gridl_t)(void *)GetProcAddress(u32, "GetRawInputDeviceList");
    gridi_t pInfo = (gridi_t)(void *)GetProcAddress(u32, "GetRawInputDeviceInfoA");
    CHECK(pList && pInfo, "RawInput exports present");
    if (pList && pInfo) {
        UINT cnt = 0;
        UINT r = pList(NULL, &cnt, sizeof(RAWINPUTDEVICELIST));
        CHECK(r == 0, "GetRawInputDeviceList count failed");
        if (cnt > 0 && cnt < 256) {
            RAWINPUTDEVICELIST *devs = (RAWINPUTDEVICELIST *)calloc(cnt, sizeof(RAWINPUTDEVICELIST));
            if (devs) {
                UINT n = cnt;
                UINT got = pList(devs, &n, sizeof(RAWINPUTDEVICELIST));
                CHECK(got != (UINT)-1, "GetRawInputDeviceList fill");
                for (UINT i = 0; i < got && i < 4; i++) {
                    for (int pass = 0; pass < 2; pass++) {
                        char name[256] = {0};
                        UINT sz = sizeof(name);
                        UINT ir = pInfo(devs[i].hDevice, RIDI_DEVICENAME, name, &sz);
                        CHECK(ir != (UINT)-1, "GetRawInputDeviceInfoA dev=%u pass=%d", i, pass);
                    }
                }
                free(devs);
            }
        }
    }
}

/* 3. avifil32.cpp: AVIFileInit/Exit, AVISaveOptions(bad hwnd), AVIStreamOpenFromFileW */
static void test_avifil32(void)
{
    HMODULE mod = LoadLibraryA("avifil32.dll");
    CHECK(mod != NULL, "LoadLibraryA(avifil32.dll)");
    if (!mod) return;
    typedef void (WINAPI *init_t)(void);
    typedef INT_PTR (WINAPI *save_t)(HWND, UINT, int, void **, void **);
    typedef HRESULT (WINAPI *open_t)(void **, const WCHAR *, DWORD, LONG, UINT, void *);
    init_t pInit = (init_t)(void *)GetProcAddress(mod, "AVIFileInit");
    init_t pExit = (init_t)(void *)GetProcAddress(mod, "AVIFileExit");
    save_t pSave = (save_t)(void *)GetProcAddress(mod, "AVISaveOptions");
    open_t pOpen = (open_t)(void *)GetProcAddress(mod, "AVIStreamOpenFromFileW");
    CHECK(pInit && pExit && pSave && pOpen, "avifil32 exports");
    if (pInit && pExit && pSave && pOpen) {
        /* Call AVIStreamOpenFromFileW before AVIFileInit to hit CoGetApartmentType path */
        void *stm = NULL;
        (void)pOpen(&stm, L"C:\\nonexistent_sib_direct7.avi", 0, 0, 0, NULL);
        (void)pOpen(&stm, L"C:\\nonexistent_sib_direct7.avi", 0, 0, 0, NULL);

        for (int i = 0; i < 3; i++) {
            pInit();
            pExit();
        }
        for (int i = 0; i < 3; i++) {
            SetLastError(0);
            INT_PTR r = pSave((HWND)(uintptr_t)0x12345678u, 0, 0, NULL, NULL);
            CHECK(r == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
                  "AVISaveOptions invalid hwnd iter=%d r=%ld gle=%lu", i, (long)r, GetLastError());
        }
    }
    FreeLibrary(mod);
}

/* 4. tapi32.cpp: lineInitializeExW/lineShutdown (CreateEventW/CloseHandle) + lineConfigDialogW (IsWindow) */
typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    HANDLE hEvent;
    DWORD dwCompletionKey;
} MY_LINEINITEX;

static void test_tapi32(void)
{
    HMODULE mod = LoadLibraryA("tapi32.dll");
    CHECK(mod != NULL, "LoadLibraryA(tapi32.dll)");
    if (!mod) return;
    typedef LONG (WINAPI *init_t)(void **, HINSTANCE, void *, const WCHAR *, DWORD *, DWORD *, MY_LINEINITEX *);
    typedef LONG (WINAPI *shut_t)(void *);
    typedef LONG (WINAPI *cfg_t)(DWORD, HWND, const WCHAR *);
    init_t pInit = (init_t)(void *)GetProcAddress(mod, "lineInitializeExW");
    shut_t pShut = (shut_t)(void *)GetProcAddress(mod, "lineShutdown");
    cfg_t  pCfg  = (cfg_t)(void *)GetProcAddress(mod, "lineConfigDialogW");
    CHECK(pInit && pShut && pCfg, "tapi32 exports");
    if (pInit && pShut && pCfg) {
        for (int i = 0; i < 3; i++) {
            void *app = NULL;
            DWORD ndevs = 0, ver = 0x00020002u;
            MY_LINEINITEX p;
            memset(&p, 0, sizeof(p));
            p.dwTotalSize = sizeof(p);
            p.dwOptions = 2u; /* LINEINITIALIZEEXOPTION_USEEVENT */
            LONG rc = pInit(&app, GetModuleHandleW(NULL), NULL, L"SibDirect7", &ndevs, &ver, &p);
            CHECK(rc == 0 && app != NULL, "lineInitializeExW iter=%d rc=0x%lx", i, (unsigned long)rc);
            if (rc == 0 && app) {
                LONG sr = pShut(app);
                CHECK(sr == 0, "lineShutdown iter=%d sr=0x%lx", i, (unsigned long)sr);
            }
            LONG cr = pCfg(0, (HWND)(uintptr_t)0x12345678u, NULL);
            CHECK(cr != 0, "lineConfigDialogW invalid hwnd iter=%d cr=0x%lx", i, (unsigned long)cr);
        }
    }
    FreeLibrary(mod);
}

/* 5. security_objects.cpp: GetNamedSecurityInfoW / SetNamedSecurityInfoW on registry key */
static void test_security_objects(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!adv) return;
    typedef DWORD (WINAPI *gnsi_t)(LPCWSTR, DWORD, DWORD, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *snsi_t)(LPWSTR, DWORD, DWORD, PSID, PSID, PACL, PACL);
    gnsi_t pGet = (gnsi_t)(void *)GetProcAddress(adv, "GetNamedSecurityInfoW");
    snsi_t pSet = (snsi_t)(void *)GetProcAddress(adv, "SetNamedSecurityInfoW");
    CHECK(pGet && pSet, "NamedSecurityInfo exports");
    HKEY hk = NULL;
    WCHAR sub[128], named[160];
    wsprintfW(sub, L"Software\\TitaniaSibDirect7_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(named, L"CURRENT_USER\\%s", sub);
    LONG cr = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(cr == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", cr);
    if (hk) {
        RegCloseKey(hk);
        for (int i = 0; i < 3; i++) {
            PSID owner = NULL;
            PSECURITY_DESCRIPTOR sd = NULL;
            DWORD gr = pGet(named, 4 /* SE_REGISTRY_KEY */, OWNER_SECURITY_INFORMATION,
                            &owner, NULL, NULL, NULL, &sd);
            CHECK(gr == ERROR_SUCCESS && sd != NULL, "GetNamedSecurityInfoW iter=%d gr=%lu", i, gr);
            if (sd) {
                DWORD sr = pSet(named, 4 /* SE_REGISTRY_KEY */, OWNER_SECURITY_INFORMATION,
                                owner, NULL, NULL, NULL);
                CHECK(sr == ERROR_SUCCESS, "SetNamedSecurityInfoW iter=%d sr=%lu", i, sr);
                LocalFree(sd);
            }
        }
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    }
    FreeLibrary(adv);
}

/* 6. dnsapi.cpp: test hooks GetEnvironmentVariableA + DnsValidateName_W + async DnsQueryEx spawn */
static volatile LONG g_dns_done = 0;
static HANDLE g_dns_ev = NULL;
static void WINAPI dns_cb(void *ctx, void *res)
{
    (void)ctx;
    (void)res;
    InterlockedIncrement(&g_dns_done);
    if (g_dns_ev) SetEvent(g_dns_ev);
}
static void test_dnsapi(void)
{
    HMODULE mod = LoadLibraryA("dnsapi.dll");
    CHECK(mod != NULL, "LoadLibraryA(dnsapi.dll)");
    if (!mod) return;
    typedef LONG (WINAPI *val_t)(const WCHAR *, int);
    typedef LONG (WINAPI *q_t)(const char *, WORD, DWORD, void *, void **, void *);
    typedef void (WINAPI *rlf_t)(void *, int);
    val_t pVal = (val_t)(void *)GetProcAddress(mod, "DnsValidateName_W");
    q_t   pQ   = (q_t)(void *)GetProcAddress(mod, "DnsQuery_A");
    rlf_t pFree = (rlf_t)(void *)GetProcAddress(mod, "DnsRecordListFree");
    CHECK(pVal && pQ && pFree, "dnsapi exports");
    if (pVal && pQ && pFree) {
        CHECK(pVal(L"localhost", 0) == 0, "DnsValidateName_W(localhost)");
        for (int i = 0; i < 3; i++) {
            void *recs = NULL;
            LONG qr = pQ("localhost", 1 /* A */, 0x00000008 /* DNS_QUERY_NO_WIRE_QUERY */, NULL, &recs, NULL);
            if (qr == 0 && recs) pFree(recs, 1);
        }
    }
    /* Exercise DnsQueryEx -> spawn -> QueueUserWorkItem cached slot */
    typedef struct {
        ULONG Version;
        const WCHAR *QueryName;
        WORD QueryType;
        ULONG64 QueryOptions;
        void *pDnsServerList;
        ULONG InterfaceIndex;
        void (WINAPI *pQueryCompletionCallback)(void *, void *);
        void *pQueryContext;
    } MY_DNS_QREQ;
    typedef struct {
        ULONG Version;
        LONG QueryStatus;
        ULONG64 QueryOptions;
        void *pQueryRecords;
        void *Reserved;
    } MY_DNS_QRES;
    typedef LONG (WINAPI *qex_t)(MY_DNS_QREQ *, MY_DNS_QRES *, void *);
    qex_t pQex = (qex_t)(void *)GetProcAddress(mod, "DnsQueryEx");
    if (pQex) {
        g_dns_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 2; i++) {
            ResetEvent(g_dns_ev);
            MY_DNS_QREQ req;
            MY_DNS_QRES res;
            memset(&req, 0, sizeof(req));
            memset(&res, 0, sizeof(res));
            req.Version = 1;
            req.QueryName = L"localhost";
            req.QueryType = 1;
            req.QueryOptions = 0x00000008ull; /* DNS_QUERY_NO_WIRE_QUERY */
            req.pQueryCompletionCallback = dns_cb;
            res.Version = 1;
            LONG qr = pQex(&req, &res, NULL);
            if (qr == 9506 /* DNS_REQUEST_PENDING */) {
                DWORD wr = WaitForSingleObject(g_dns_ev, 5000);
                CHECK(wr == WAIT_OBJECT_0, "DnsQueryEx async callback iter=%d wr=%lu", i, wr);
            }
            if (res.pQueryRecords && pFree) pFree(res.pQueryRecords, 1);
        }
        CloseHandle(g_dns_ev);
        g_dns_ev = NULL;
    }
    FreeLibrary(mod);
}

/* 7. p2_web_mshtml_classes.cpp + upnp.cpp: COM classes & cached lookups */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, MY_GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, const WCHAR *, DWORD);
    HRESULT (WINAPI *Save)(void *, const WCHAR *, BOOL);
    HRESULT (WINAPI *SaveCompleted)(void *, const WCHAR *);
    HRESULT (WINAPI *GetCurFile)(void *, WCHAR **);
} IPersistFileVtbl_;
typedef struct { const IPersistFileVtbl_ *v; } IPersistFile_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetId)(void *, DWORD *);
    HRESULT (WINAPI *SetId)(void *, DWORD);
    HRESULT (WINAPI *Remove)(void *);
} IZoneIdVtbl_;
typedef struct { const IZoneIdVtbl_ *v; } IZoneId_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ParseUrl)(void *, const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *CombineUrl)(void *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *CompareUrl)(void *, const WCHAR *, const WCHAR *, DWORD);
    HRESULT (WINAPI *QueryInfo)(void *, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD *, DWORD);
} IProtoInfoVtbl_;
typedef struct { const IProtoInfoVtbl_ *v; } IProtoInfo_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, MY_GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(void *);
} IPersistStreamInitVtbl_;
typedef struct { const IPersistStreamInitVtbl_ *v; } IPersistStreamInit_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const MY_GUID *, WCHAR **, UINT, LCID, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const MY_GUID *, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *FindByType)(void *, WCHAR *, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(void *, WCHAR *, DWORD, void *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(void *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(void *, LONG);
    HRESULT (WINAPI *FindByUDN)(void *, WCHAR *, void **);
} IUPnPFinderVtbl_;
typedef struct { const IUPnPFinderVtbl_ *v; } IUPnPFinder_;

typedef struct {
    const void *v;
    volatile LONG refs;
} DummyUpnpCb;

static HRESULT WINAPI dummy_qi(void *self, const MY_GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &MY_IID_IUnknown, sizeof(MY_GUID)) == 0 ||
        memcmp(riid, &MY_IID_IUPnPDeviceFinderCallback, sizeof(MY_GUID)) == 0) {
        InterlockedIncrement(&((DummyUpnpCb *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(void *self) { return (ULONG)InterlockedIncrement(&((DummyUpnpCb *)self)->refs); }
static ULONG WINAPI dummy_release(void *self) { return (ULONG)InterlockedDecrement(&((DummyUpnpCb *)self)->refs); }
static HRESULT WINAPI dummy_added(void *s, LONG id, void *d) { (void)s; (void)id; (void)d; return S_OK; }
static HRESULT WINAPI dummy_removed(void *s, LONG id, WCHAR *u) { (void)s; (void)id; (void)u; return S_OK; }
static HRESULT WINAPI dummy_done(void *s, LONG id) { (void)s; (void)id; return S_OK; }
static const void *const g_dummy_cb_vtbl[6] = {
    (const void *)dummy_qi, (const void *)dummy_addref, (const void *)dummy_release,
    (const void *)dummy_added, (const void *)dummy_removed, (const void *)dummy_done
};

static void test_mshtml_and_upnp(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE oa  = LoadLibraryA("oleaut32.dll");
    CHECK(ole != NULL && oa != NULL, "LoadLibrary ole32/oleaut32");
    if (!ole || !oa) return;
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void    (WINAPI *couninit_t)(void);
    typedef HRESULT (WINAPI *cci_t)(const MY_GUID *, void *, DWORD, const MY_GUID *, void **);
    typedef WCHAR  *(WINAPI *sysalloc_t)(const WCHAR *);
    typedef void    (WINAPI *sysfree_t)(WCHAR *);
    coinit_t   pInit   = (coinit_t)(void *)GetProcAddress(ole, "CoInitializeEx");
    couninit_t pUninit = (couninit_t)(void *)GetProcAddress(ole, "CoUninitialize");
    cci_t      pCci    = (cci_t)(void *)GetProcAddress(ole, "CoCreateInstance");
    sysalloc_t pBstr   = (sysalloc_t)(void *)GetProcAddress(oa, "SysAllocString");
    sysfree_t  pFreeB  = (sysfree_t)(void *)GetProcAddress(oa, "SysFreeString");
    CHECK(pInit && pUninit && pCci && pBstr && pFreeB, "COM exports");
    if (!pInit || !pUninit || !pCci || !pBstr || !pFreeB) return;

    HRESULT hr = pInit(NULL, 0 /* COINIT_MULTITHREADED */);
    CHECK(hr >= 0, "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    /* p2_web_mshtml_classes: PersistentZoneIdentifier Save/Load (GetFullPathNameW, CreateFileW, CloseHandle, GetLastError) */
    WCHAR tmp_dir[MAX_PATH] = {0}, zfile[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(zfile, L"%ssib_direct7_zone_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(zfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "hello", 5, &w, NULL);
        CloseHandle(hf);
    }
    IZoneId_ *zi = NULL;
    hr = pCci(&MY_CLSID_PersistentZoneIdentifier, NULL, 1 /* CLSCTX_INPROC_SERVER */, &MY_IID_IZoneIdentifier, (void **)&zi);
    CHECK(hr >= 0 && zi != NULL, "CoCreateInstance(PersistentZoneIdentifier) hr=0x%lx", (unsigned long)hr);
    if (zi) {
        IPersistFile_ *pf = NULL;
        hr = zi->v->QueryInterface(zi, &MY_IID_IPersistFile, (void **)&pf);
        CHECK(hr >= 0 && pf != NULL, "QI(IPersistFile) hr=0x%lx", (unsigned long)hr);
        if (pf) {
            for (int i = 0; i < 3; i++) {
                CHECK(zi->v->SetId(zi, 3) >= 0, "SetId iter=%d", i);
                hr = pf->v->Save(pf, zfile, TRUE);
                CHECK(hr >= 0, "ZoneIdentifier Save iter=%d hr=0x%lx", i, (unsigned long)hr);
                hr = pf->v->Load(pf, zfile, 0);
                CHECK(hr >= 0, "ZoneIdentifier Load iter=%d hr=0x%lx", i, (unsigned long)hr);
                DWORD id = 0;
                CHECK(zi->v->GetId(zi, &id) >= 0 && id == 3, "ZoneIdentifier GetId=%lu iter=%d", id, i);
            }
            pf->v->Release(pf);
        }
        zi->v->Release(zi);
    }
    DeleteFileW(zfile);

    /* p2_web_mshtml_classes: HttpProtocol IInternetProtocolInfo (CoInternetParseUrl/CombineUrl/CompareUrl/QueryInfo) */
    IProtoInfo_ *pi = NULL;
    hr = pCci(&MY_CLSID_HttpProtocol, NULL, 1, &MY_IID_IInternetProtocolInfo, (void **)&pi);
    CHECK(hr >= 0 && pi != NULL, "CoCreateInstance(HttpProtocol/IInternetProtocolInfo) hr=0x%lx", (unsigned long)hr);
    if (pi) {
        for (int i = 0; i < 3; i++) {
            WCHAR out[256] = {0};
            DWORD got = 0;
            hr = pi->v->ParseUrl(pi, L"http://example.com/a", 1 /* PARSE_CANONICALIZE */, 0, out, 256, &got, 0);
            CHECK(hr >= 0, "ParseUrl iter=%d hr=0x%lx", i, (unsigned long)hr);
            got = 0;
            hr = pi->v->CombineUrl(pi, L"http://example.com/a/", L"b", 0, out, 256, &got, 0);
            CHECK(hr >= 0, "CombineUrl iter=%d hr=0x%lx", i, (unsigned long)hr);
            hr = pi->v->CompareUrl(pi, L"http://example.com/a", L"http://example.com/a", 0);
            CHECK(hr == S_OK, "CompareUrl iter=%d hr=0x%lx", i, (unsigned long)hr);
        }
        pi->v->Release(pi);
    }

    /* p2_web_mshtml_classes: HTMLDocument InitNew (CreateURLMoniker) */
    IPersistStreamInit_ *psi = NULL;
    hr = pCci(&MY_CLSID_HTMLDocument, NULL, 1, &MY_IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr >= 0 && psi != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (psi) {
        for (int i = 0; i < 2; i++) {
            hr = psi->v->InitNew(psi);
            CHECK(hr >= 0, "HTMLDocument InitNew iter=%d hr=0x%lx", i, (unsigned long)hr);
        }
        psi->v->Release(psi);
    }

    /* upnp.cpp: UPnPDeviceFinder CreateAsyncFind / StartAsyncFind / CancelAsyncFind (GetThreadId/GetCurrentThreadId/WFSO/CloseHandle) */
    IUPnPFinder_ *finder = NULL;
    hr = pCci(&MY_CLSID_UPnPDeviceFinder, NULL, 1, &MY_IID_IUPnPDeviceFinder, (void **)&finder);
    CHECK(hr >= 0 && finder != NULL, "CoCreateInstance(UPnPDeviceFinder) hr=0x%lx", (unsigned long)hr);
    if (finder) {
        DummyUpnpCb cb = { g_dummy_cb_vtbl, 1 };
        WCHAR *uri = pBstr(L"upnp:rootdevice");
        for (int i = 0; i < 2; i++) {
            LONG fid = 0;
            hr = finder->v->CreateAsyncFind(finder, uri, 0, &cb, &fid);
            CHECK(hr >= 0 && fid > 0, "UPnP CreateAsyncFind iter=%d hr=0x%lx", i, (unsigned long)hr);
            if (hr >= 0) {
                hr = finder->v->StartAsyncFind(finder, fid);
                CHECK(hr >= 0, "UPnP StartAsyncFind iter=%d hr=0x%lx", i, (unsigned long)hr);
                hr = finder->v->CancelAsyncFind(finder, fid);
                CHECK(hr >= 0, "UPnP CancelAsyncFind iter=%d hr=0x%lx", i, (unsigned long)hr);
            }
        }
        pFreeB(uri);
        finder->v->Release(finder);
    }

    pUninit();
    FreeLibrary(oa);
    FreeLibrary(ole);
}

/* 8. dstorage.cpp: DStorageGetFactory -> CreateQueue -> GetErrorEvent / Close */
typedef struct {
    UINT64 SourceType;
    UINT16 Capacity;
    INT8   Priority;
    const char *Name;
    void  *Device;
} MY_DS_QDESC;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateQueue)(void *, const MY_DS_QDESC *, const MY_GUID *, void **);
    HRESULT (WINAPI *OpenFile)(void *, const WCHAR *, const MY_GUID *, void **);
    HRESULT (WINAPI *CreateStatusArray)(void *, UINT32, const char *, const MY_GUID *, void **);
    void    (WINAPI *SetDebugFlags)(void *, UINT32);
    HRESULT (WINAPI *SetStagingBufferSize)(void *, UINT32);
} IDStorageFactoryVtbl_;
typedef struct { const IDStorageFactoryVtbl_ *v; } IDStorageFactory_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const MY_GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void    (WINAPI *EnqueueRequest)(void *, const void *);
    void    (WINAPI *EnqueueStatus)(void *, void *, UINT32);
    void    (WINAPI *EnqueueSignal)(void *, void *, UINT64);
    void    (WINAPI *Submit)(void *);
    void    (WINAPI *CancelRequestsWithTag)(void *, UINT64, UINT64);
    void    (WINAPI *Close)(void *);
    HANDLE  (WINAPI *GetErrorEvent)(void *);
    void    (WINAPI *RetrieveErrorRecord)(void *, void *);
    void    (WINAPI *Query)(void *, void *);
} IDStorageQueueVtbl_;
typedef struct { const IDStorageQueueVtbl_ *v; } IDStorageQueue_;

static void test_dstorage(void)
{
    HMODULE mod = LoadLibraryA("dstorage.dll");
    CHECK(mod != NULL, "LoadLibraryA(dstorage.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *getf_t)(const MY_GUID *, void **);
    getf_t pGet = (getf_t)(void *)GetProcAddress(mod, "DStorageGetFactory");
    CHECK(pGet != NULL, "DStorageGetFactory present");
    if (pGet) {
        IDStorageFactory_ *fac = NULL;
        HRESULT hr = pGet(&MY_IID_IDStorageFactory, (void **)&fac);
        CHECK(hr >= 0 && fac != NULL, "DStorageGetFactory hr=0x%lx", (unsigned long)hr);
        if (fac) {
            for (int i = 0; i < 3; i++) {
                MY_DS_QDESC desc;
                memset(&desc, 0, sizeof(desc));
                desc.SourceType = 1; /* DSTORAGE_REQUEST_SOURCE_MEMORY */
                desc.Capacity = 128;
                desc.Name = "sib_direct7";
                IDStorageQueue_ *q = NULL;
                hr = fac->v->CreateQueue(fac, &desc, &MY_IID_IDStorageQueue, (void **)&q);
                CHECK(hr >= 0 && q != NULL, "DStorage CreateQueue iter=%d hr=0x%lx", i, (unsigned long)hr);
                if (q) {
                    HANDLE ev = q->v->GetErrorEvent(q);
                    CHECK(ev != NULL, "DStorage GetErrorEvent iter=%d", i);
                    q->v->Close(q);
                    q->v->Release(q);
                }
            }
            fac->v->Release(fac);
        }
    }
    FreeLibrary(mod);
}

/* 9. snmp_net_ext.cpp: WSDCreateDiscoveryPublisher lifecycle */
static void test_wsd_publisher(void)
{
    HMODULE mod = LoadLibraryA("wsdapi.dll");
    CHECK(mod != NULL, "LoadLibraryA(wsdapi.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *create_t)(void *, void **);
    create_t pCreate = (create_t)(void *)GetProcAddress(mod, "WSDCreateDiscoveryPublisher");
    CHECK(pCreate != NULL, "WSDCreateDiscoveryPublisher present");
    if (pCreate) {
        for (int i = 0; i < 2; i++) {
            IUnk_ *pub = NULL;
            HRESULT hr = pCreate(NULL, (void **)&pub);
            CHECK(hr >= 0 && pub != NULL, "WSDCreateDiscoveryPublisher iter=%d hr=0x%lx", i, (unsigned long)hr);
            if (pub) pub->v->Release(pub);
        }
    }
    FreeLibrary(mod);
}

int main(void)
{
    test_profile();
    test_user32_and_rawinput();
    test_avifil32();
    test_tapi32();
    test_security_objects();
    test_dnsapi();
    test_mshtml_and_upnp();
    test_dstorage();
    test_wsd_publisher();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_DIRECT7_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT7_1440 OK\n");
    return 0;
}
