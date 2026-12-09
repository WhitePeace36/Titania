/*
 * Topic 492: Whole-codebase privacy / fingerprint leak regression test.
 * Verifies none of the fixed guest-visible APIs leak "Titania" / "TITANIA".
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static int contains_titania_a(const char *s)
{
    if (!s) return 0;
    size_t n = strlen(s);
    for (size_t i = 0; i + 7 <= n; i++) {
        if (tolower((unsigned char)s[i])   == 't' &&
            tolower((unsigned char)s[i+1]) == 'i' &&
            tolower((unsigned char)s[i+2]) == 't' &&
            tolower((unsigned char)s[i+3]) == 'a' &&
            tolower((unsigned char)s[i+4]) == 'n' &&
            tolower((unsigned char)s[i+5]) == 'i' &&
            tolower((unsigned char)s[i+6]) == 'a')
            return 1;
    }
    return 0;
}

static int contains_titania_w(const WCHAR *s)
{
    if (!s) return 0;
    size_t n = wcslen(s);
    for (size_t i = 0; i + 7 <= n; i++) {
        if (towlower(s[i])   == L't' &&
            towlower(s[i+1]) == L'i' &&
            towlower(s[i+2]) == L't' &&
            towlower(s[i+3]) == L'a' &&
            towlower(s[i+4]) == L'n' &&
            towlower(s[i+5]) == L'i' &&
            towlower(s[i+6]) == L'a')
            return 1;
    }
    return 0;
}

static void test_odbc32(void)
{
    HMODULE h = LoadLibraryA("odbc32.dll");
    CHECK(h != NULL, "load odbc32");
    if (!h) return;

    typedef short (WINAPI *pfn_alloc)(short, void *, void **);
    typedef short (WINAPI *pfn_free)(short, void *);
    typedef short (WINAPI *pfn_set_env)(void *, int, void *, int);
    typedef short (WINAPI *pfn_get_info_w)(void *, unsigned short, void *, short, short *);
    typedef short (WINAPI *pfn_get_diag_w)(short, void *, short, WCHAR *, int *, WCHAR *, short, short *);

    pfn_alloc pAlloc = (pfn_alloc)GetProcAddress(h, "SQLAllocHandle");
    pfn_free pFree = (pfn_free)GetProcAddress(h, "SQLFreeHandle");
    pfn_set_env pSetEnv = (pfn_set_env)GetProcAddress(h, "SQLSetEnvAttr");
    pfn_get_info_w pGetInfoW = (pfn_get_info_w)GetProcAddress(h, "SQLGetInfoW");
    pfn_get_diag_w pGetDiagW = (pfn_get_diag_w)GetProcAddress(h, "SQLGetDiagRecW");
    CHECK(pAlloc && pFree && pSetEnv && pGetInfoW && pGetDiagW, "odbc32 procs");
    if (!pAlloc || !pFree || !pSetEnv || !pGetInfoW || !pGetDiagW) return;

    void *env = NULL, *dbc = NULL;
    CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &env) == 0 && env, "SQLAllocHandle ENV");
    if (!env) return;
    CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr");
    CHECK(pAlloc(2 /* SQL_HANDLE_DBC */, env, &dbc) == 0 && dbc, "SQLAllocHandle DBC");
    if (dbc) {
        /* Trigger diagnostic on unconnected DBC (SQL_DBMS_NAME = 17) */
        WCHAR buf[128] = {0};
        short cb = 0;
        short rc = pGetInfoW(dbc, 17 /* SQL_DBMS_NAME */, buf, sizeof(buf), &cb);
        CHECK(rc == -1 /* SQL_ERROR */, "SQLGetInfoW unconnected returns SQL_ERROR (rc=%d)", (int)rc);
        WCHAR state[16] = {0}, msg[256] = {0};
        int native = 0;
        short msglen = 0;
        CHECK(pGetDiagW(2, dbc, 1, state, &native, msg, 256, &msglen) == 0, "SQLGetDiagRecW");
        CHECK(wcsstr(msg, L"[Microsoft][ODBC Driver Manager]") != NULL, "odbc32 diag prefix is Microsoft");
        CHECK(!contains_titania_w(msg), "odbc32 diag has no Titania");
        pFree(2, dbc);
    }
    pFree(1, env);
}

static void test_pdh(void)
{
    HMODULE h = LoadLibraryA("pdh.dll");
    CHECK(h != NULL, "load pdh");
    if (!h) return;

    typedef long (WINAPI *pfn_enum_a)(const char *, char *, DWORD *);
    typedef long (WINAPI *pfn_enum_w)(const WCHAR *, WCHAR *, DWORD *);
    pfn_enum_a pEnumA = (pfn_enum_a)GetProcAddress(h, "PdhEnumMachinesA");
    pfn_enum_w pEnumW = (pfn_enum_w)GetProcAddress(h, "PdhEnumMachinesW");
    CHECK(pEnumA && pEnumW, "pdh procs");
    if (!pEnumA || !pEnumW) return;

    char bufa[256] = {0};
    DWORD na = sizeof(bufa);
    CHECK(pEnumA(NULL, bufa, &na) == 0 && bufa[0] == '\\', "PdhEnumMachinesA");
    CHECK(!contains_titania_a(bufa), "PdhEnumMachinesA no Titania (%s)", bufa);

    WCHAR bufw[256] = {0};
    DWORD nw = 256;
    CHECK(pEnumW(NULL, bufw, &nw) == 0 && bufw[0] == L'\\', "PdhEnumMachinesW");
    CHECK(!contains_titania_w(bufw), "PdhEnumMachinesW no Titania");
}

static void test_wintab32(void)
{
    HMODULE h = LoadLibraryA("wintab32.dll");
    CHECK(h != NULL, "load wintab32");
    if (!h) return;

    typedef UINT (WINAPI *pfn_wtinfo_a)(UINT, UINT, void *);
    typedef UINT (WINAPI *pfn_wtinfo_w)(UINT, UINT, void *);
    pfn_wtinfo_a pA = (pfn_wtinfo_a)GetProcAddress(h, "WTInfoA");
    pfn_wtinfo_w pW = (pfn_wtinfo_w)GetProcAddress(h, "WTInfoW");
    CHECK(pA && pW, "wintab32 procs");
    if (!pA || !pW) return;

    static const UINT queries[][2] = {
        { 1 /* WTI_INTERFACE */, 1 /* IFC_WINTABID */ },
        { 3 /* WTI_DEFCONTEXT */, 1 /* CTX_NAME */ },
        { 4 /* WTI_DEFSYSCTX */, 1 /* CTX_NAME */ },
        { 100 /* WTI_DEVICES */, 1 /* DVC_NAME */ },
        { 100 /* WTI_DEVICES */, 19 /* DVC_PNPID */ },
    };
    for (size_t i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
        char a[128] = {0};
        WCHAR w[128] = {0};
        CHECK(pA(queries[i][0], queries[i][1], a) > 0, "WTInfoA(%u,%u)", queries[i][0], queries[i][1]);
        CHECK(!contains_titania_a(a), "WTInfoA(%u,%u) no Titania (%s)", queries[i][0], queries[i][1], a);
        CHECK(pW(queries[i][0], queries[i][1], w) > 0, "WTInfoW(%u,%u)", queries[i][0], queries[i][1]);
        CHECK(!contains_titania_w(w), "WTInfoW(%u,%u) no Titania", queries[i][0], queries[i][1]);
    }
}

static void test_wpcap(void)
{
    HMODULE h = LoadLibraryA("wpcap.dll");
    CHECK(h != NULL, "load wpcap");
    if (!h) return;

    typedef const char *(__cdecl *pfn_ver)(void);
    pfn_ver pVer = (pfn_ver)GetProcAddress(h, "pcap_lib_version");
    CHECK(pVer != NULL, "pcap_lib_version proc");
    if (!pVer) return;
    const char *v = pVer();
    CHECK(v && v[0], "pcap_lib_version non-empty");
    CHECK(!contains_titania_a(v), "pcap_lib_version no Titania (%s)", v ? v : "");
}

static void test_capi2032(void)
{
    HMODULE h = LoadLibraryA("capi2032.dll");
    CHECK(h != NULL, "load capi2032");
    if (!h) return;

    typedef void (WINAPI *pfn_manuf)(char *);
    pfn_manuf pM = (pfn_manuf)GetProcAddress(h, "CAPI_GET_MANUFACTURER");
    CHECK(pM != NULL, "CAPI_GET_MANUFACTURER proc");
    if (!pM) return;
    char buf[64] = {0};
    pM(buf);
    CHECK(buf[0] != 0 && !contains_titania_a(buf), "CAPI_GET_MANUFACTURER no Titania (%s)", buf);
}

static void test_xolehlp(void)
{
    HMODULE h = LoadLibraryA("xolehlp.dll");
    CHECK(h != NULL, "load xolehlp");
    if (!h) return;

    static const GUID IID_ITransactionDispenser = {
        0x3A6AD9E1, 0x23B9, 0x11CF, { 0xAD, 0x60, 0x00, 0xAA, 0x00, 0xA7, 0x4C, 0xCD }
    };
    typedef struct XACTOPT_ { ULONG ulTimeout; char szDescription[40]; } XACTOPT_;
    typedef struct ITransactionOptions_ ITransactionOptions_;
    typedef struct ITransactionOptionsVtbl_ {
        HRESULT (WINAPI *QueryInterface)(ITransactionOptions_ *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(ITransactionOptions_ *);
        ULONG   (WINAPI *Release)(ITransactionOptions_ *);
        HRESULT (WINAPI *SetOptions)(ITransactionOptions_ *, XACTOPT_ *);
        HRESULT (WINAPI *GetOptions)(ITransactionOptions_ *, XACTOPT_ *);
    } ITransactionOptionsVtbl_;
    struct ITransactionOptions_ { ITransactionOptionsVtbl_ *lpVtbl; };

    typedef struct ITransactionDispenser_ ITransactionDispenser_;
    typedef struct ITransactionDispenserVtbl_ {
        HRESULT (WINAPI *QueryInterface)(ITransactionDispenser_ *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(ITransactionDispenser_ *);
        ULONG   (WINAPI *Release)(ITransactionDispenser_ *);
        HRESULT (WINAPI *GetOptionsObject)(ITransactionDispenser_ *, ITransactionOptions_ **);
        HRESULT (WINAPI *BeginTransaction)(ITransactionDispenser_ *, void *, LONG, ULONG, ITransactionOptions_ *, void **);
    } ITransactionDispenserVtbl_;
    struct ITransactionDispenser_ { ITransactionDispenserVtbl_ *lpVtbl; };

    typedef HRESULT (__cdecl *pfn_dtc)(const char *, const char *, const GUID *, DWORD, WORD, void *, void **);
    pfn_dtc pDtc = (pfn_dtc)GetProcAddress(h, "DtcGetTransactionManager");
    CHECK(pDtc != NULL, "DtcGetTransactionManager proc");
    if (!pDtc) return;

    ITransactionDispenser_ *disp = NULL;
    CHECK(pDtc(NULL, NULL, &IID_ITransactionDispenser, 0, 0, NULL, (void **)&disp) == S_OK && disp, "DtcGetTransactionManager");
    if (disp) {
        ITransactionOptions_ *opts = NULL;
        CHECK(disp->lpVtbl->GetOptionsObject(disp, &opts) == S_OK && opts, "GetOptionsObject");
        if (opts) {
            XACTOPT_ o = {0};
            CHECK(opts->lpVtbl->GetOptions(opts, &o) == S_OK && o.szDescription[0], "GetOptions");
            CHECK(!contains_titania_a(o.szDescription), "DTC szDescription no Titania (%s)", o.szDescription);
            opts->lpVtbl->Release(opts);
        }
        disp->lpVtbl->Release(disp);
    }
}

static void test_msvfw32(void)
{
    HMODULE h = LoadLibraryA("msvfw32.dll");
    CHECK(h != NULL, "load msvfw32");
    if (!h) return;

    typedef struct ICINFO_ {
        DWORD dwSize, fccType, fccHandler, dwFlags, dwVersion, dwVersionICM;
        WCHAR szName[16];
        WCHAR szDescription[128];
        WCHAR szDriver[128];
    } ICINFO_;
    typedef HANDLE (WINAPI *pfn_icopen)(DWORD, DWORD, UINT);
    typedef LRESULT (WINAPI *pfn_icinfo)(HANDLE, ICINFO_ *, DWORD);
    typedef LRESULT (WINAPI *pfn_icclose)(HANDLE);

    pfn_icopen pOpen = (pfn_icopen)GetProcAddress(h, "ICOpen");
    pfn_icinfo pInfo = (pfn_icinfo)GetProcAddress(h, "ICGetInfo");
    pfn_icclose pClose = (pfn_icclose)GetProcAddress(h, "ICClose");
    CHECK(pOpen && pInfo && pClose, "msvfw32 procs");
    if (!pOpen || !pInfo || !pClose) return;

    DWORD fccType = 'v' | ('i' << 8) | ('d' << 16) | ('c' << 24);
    DWORD fccI420 = 'I' | ('4' << 8) | ('2' << 16) | ('0' << 24);
    HANDLE hic = pOpen(fccType, fccI420, 2 /* ICMODE_DECOMPRESS */);
    CHECK(hic != NULL, "ICOpen I420");
    if (hic) {
        ICINFO_ info;
        memset(&info, 0, sizeof(info));
        info.dwSize = sizeof(info);
        CHECK(pInfo(hic, &info, sizeof(info)) > 0, "ICGetInfo");
        CHECK(info.szDescription[0] != 0 && !contains_titania_w(info.szDescription), "ICGetInfo no Titania");
        pClose(hic);
    }
}

static void test_eas_device_info(void)
{
    HMODULE h_cb = LoadLibraryA("combase.dll");
    CHECK(h_cb != NULL, "load combase");
    if (!h_cb) return;

    typedef void *HSTRING_;
    typedef HRESULT (WINAPI *pfn_cs)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pfn_ds)(HSTRING_);
    typedef const WCHAR *(WINAPI *pfn_gb)(HSTRING_, UINT32 *);
    typedef HRESULT (WINAPI *pfn_ai)(HSTRING_, void **);
    pfn_cs fn_cs = (pfn_cs)GetProcAddress(h_cb, "WindowsCreateString");
    pfn_ds fn_ds = (pfn_ds)GetProcAddress(h_cb, "WindowsDeleteString");
    pfn_gb fn_gb = (pfn_gb)GetProcAddress(h_cb, "WindowsGetStringRawBuffer");
    pfn_ai fn_ai = (pfn_ai)GetProcAddress(h_cb, "RoActivateInstance");
    CHECK(fn_cs && fn_ds && fn_gb && fn_ai, "combase winrt procs");
    if (!fn_cs || !fn_ds || !fn_gb || !fn_ai) return;

    static const GUID kIID_IEas = {
        0x54DFD981, 0x1968, 0x4CA3, { 0xB9, 0x58, 0xE5, 0x95, 0xD1, 0x65, 0x05, 0xEB }
    };
    typedef struct IEas_ IEas_;
    typedef struct IEasVtbl_ {
        HRESULT (WINAPI *QueryInterface)(IEas_ *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(IEas_ *);
        ULONG   (WINAPI *Release)(IEas_ *);
        HRESULT (WINAPI *GetIids)(IEas_ *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(IEas_ *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(IEas_ *, int *);
        HRESULT (WINAPI *get_Id)(IEas_ *, GUID *);
        HRESULT (WINAPI *get_OperatingSystem)(IEas_ *, HSTRING_ *);
        HRESULT (WINAPI *get_FriendlyName)(IEas_ *, HSTRING_ *);
        HRESULT (WINAPI *get_SystemManufacturer)(IEas_ *, HSTRING_ *);
        HRESULT (WINAPI *get_SystemProductName)(IEas_ *, HSTRING_ *);
        HRESULT (WINAPI *get_SystemSku)(IEas_ *, HSTRING_ *);
    } IEasVtbl_;
    struct IEas_ { IEasVtbl_ *lpVtbl; };

    const WCHAR *nm = L"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation";
    HSTRING_ hs = NULL;
    fn_cs(nm, (UINT32)wcslen(nm), &hs);
    IUnknown *inst = NULL;
    CHECK(fn_ai(hs, (void **)&inst) == S_OK && inst, "RoActivateInstance Eas");
    if (inst) {
        IEas_ *eas = NULL;
        CHECK(inst->lpVtbl->QueryInterface(inst, &kIID_IEas, (void **)&eas) == S_OK && eas, "QI IEas");
        if (eas) {
            GUID id = {0};
            CHECK(eas->lpVtbl->get_Id(eas, &id) == S_OK && id.Data1 != 0, "Eas get_Id");
            /* Verify old hardcoded "Titani" bytes are gone */
            CHECK(memcmp(&id.Data4[2], "Titani", 6) != 0, "Eas get_Id does not embed Titani");

            HSTRING_ s = NULL;
            UINT32 len = 0;
            CHECK(eas->lpVtbl->get_FriendlyName(eas, &s) == S_OK && s, "Eas get_FriendlyName");
            if (s) {
                const WCHAR *p = fn_gb(s, &len);
                CHECK(p && p[0] && !contains_titania_w(p), "Eas FriendlyName no Titania");
                fn_ds(s);
            }
            s = NULL;
            CHECK(eas->lpVtbl->get_SystemManufacturer(eas, &s) == S_OK && s, "Eas get_SystemManufacturer");
            if (s) {
                const WCHAR *p = fn_gb(s, &len);
                CHECK(p && p[0] && !contains_titania_w(p), "Eas SystemManufacturer no Titania");
                fn_ds(s);
            }
            s = NULL;
            CHECK(eas->lpVtbl->get_SystemProductName(eas, &s) == S_OK && s, "Eas get_SystemProductName");
            if (s) {
                const WCHAR *p = fn_gb(s, &len);
                CHECK(p && p[0] && !contains_titania_w(p), "Eas SystemProductName no Titania");
                fn_ds(s);
            }
            eas->lpVtbl->Release(eas);
        }
        inst->lpVtbl->Release(inst);
    }
    fn_ds(hs);
}

static void test_wsh_network(void)
{
    static const GUID CLSID_WshNetwork = {
        0x093FF999, 0x1EA0, 0x4079, { 0x95, 0x25, 0x96, 0x14, 0xC3, 0x50, 0x4B, 0x74 }
    };
    static const GUID IID_IWshNetwork = {
        0xF935DC25, 0x1CF0, 0x11D0, { 0xAD, 0xB9, 0x00, 0xC0, 0x4F, 0xD5, 0x8A, 0x0B }
    };
    typedef struct IWshNetwork_ IWshNetwork_;
    typedef struct IWshNetworkVtbl_ {
        HRESULT (WINAPI *QueryInterface)(IWshNetwork_ *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(IWshNetwork_ *);
        ULONG   (WINAPI *Release)(IWshNetwork_ *);
        HRESULT (WINAPI *GetTypeInfoCount)(IWshNetwork_ *, UINT *);
        HRESULT (WINAPI *GetTypeInfo)(IWshNetwork_ *, UINT, LCID, void **);
        HRESULT (WINAPI *GetIDsOfNames)(IWshNetwork_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
        HRESULT (WINAPI *Invoke)(IWshNetwork_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
        HRESULT (WINAPI *get_UserDomain)(IWshNetwork_ *, BSTR *);
        HRESULT (WINAPI *get_UserName)(IWshNetwork_ *, BSTR *);
        HRESULT (WINAPI *get_UserProfile)(IWshNetwork_ *, BSTR *);
        HRESULT (WINAPI *get_ComputerName)(IWshNetwork_ *, BSTR *);
    } IWshNetworkVtbl_;
    struct IWshNetwork_ { IWshNetworkVtbl_ *lpVtbl; };

    IWshNetwork_ *net = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WshNetwork, NULL, CLSCTX_INPROC_SERVER, &IID_IWshNetwork, (void **)&net);
    CHECK(hr == S_OK && net, "CoCreateInstance WshNetwork (hr=0x%08lx)", (unsigned long)hr);
    if (net) {
        BSTR cn = NULL;
        CHECK(net->lpVtbl->get_ComputerName(net, &cn) == S_OK && cn && cn[0], "WshNetwork::get_ComputerName");
        if (cn) {
            CHECK(!contains_titania_w(cn), "WshNetwork ComputerName no Titania");
            SysFreeString(cn);
        }
        net->lpVtbl->Release(net);
    }
}

static void test_user32_pointer(void)
{
    HMODULE h = LoadLibraryA("user32.dll");
    CHECK(h != NULL, "user32 module");
    if (!h) return;

    typedef HANDLE (WINAPI *pfn_create_synth)(DWORD, ULONG, DWORD);
    typedef void   (WINAPI *pfn_destroy_synth)(HANDLE);
    typedef BOOL   (WINAPI *pfn_get_devs)(UINT32 *, void *);
    pfn_create_synth pCreate = (pfn_create_synth)GetProcAddress(h, "CreateSyntheticPointerDevice");
    pfn_destroy_synth pDestroy = (pfn_destroy_synth)GetProcAddress(h, "DestroySyntheticPointerDevice");
    pfn_get_devs pGetDevs = (pfn_get_devs)GetProcAddress(h, "GetPointerDevices");
    CHECK(pCreate && pDestroy && pGetDevs, "user32 synthetic pointer procs");
    if (!pCreate || !pDestroy || !pGetDevs) return;

    HANDLE hdev = pCreate(2 /* PT_TOUCH */, 2, 1 /* POINTER_FEEDBACK_DEFAULT */);
    CHECK(hdev != NULL, "CreateSyntheticPointerDevice");
    if (hdev) {
        typedef struct POINTER_DEVICE_INFO_ {
            DWORD displayOrientation;
            HANDLE device;
            int pointerDeviceType;
            HMONITOR monitor;
            ULONG startingCursorId;
            USHORT maxActiveContacts;
            WCHAR productString[520];
        } POINTER_DEVICE_INFO_;
        UINT32 cnt = 0;
        CHECK(pGetDevs(&cnt, NULL) && cnt > 0, "GetPointerDevices count");
        if (cnt > 0 && cnt < 32) {
            POINTER_DEVICE_INFO_ *arr = (POINTER_DEVICE_INFO_ *)calloc(cnt, sizeof(POINTER_DEVICE_INFO_));
            CHECK(arr && pGetDevs(&cnt, arr), "GetPointerDevices list");
            if (arr) {
                for (UINT32 i = 0; i < cnt; i++) {
                    CHECK(!contains_titania_w(arr[i].productString), "PointerDevice[%u] no Titania", i);
                }
                free(arr);
            }
        }
        pDestroy(hdev);
    }
}

static void test_mm_drivers(void)
{
    HMODULE h = LoadLibraryA("imaadp32.acm");
    CHECK(h != NULL, "load imaadp32.acm");
    if (!h) return;

    typedef LRESULT (WINAPI *pfn_drvproc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
    pfn_drvproc pProc = (pfn_drvproc)GetProcAddress(h, "DriverProc");
    CHECK(pProc != NULL, "imaadp32 DriverProc");
    if (!pProc) return;

#pragma pack(push, 1)
    typedef struct ACMDRIVERDETAILSW_ {
        DWORD cbStruct;
        DWORD fccType;
        DWORD fccComp;
        WORD  wMid;
        WORD  wPid;
        DWORD vdwACM;
        DWORD vdwDriver;
        DWORD fdwSupport;
        DWORD cFormatTags;
        DWORD cFilterTags;
        HANDLE hicon;
        WCHAR szShortName[32];
        WCHAR szLongName[128];
        WCHAR szCopyright[80];
        WCHAR szLicensing[128];
        WCHAR szFeatures[512];
    } ACMDRIVERDETAILSW_;
#pragma pack(pop)

    ACMDRIVERDETAILSW_ dd;
    memset(&dd, 0, sizeof(dd));
    dd.cbStruct = sizeof(dd);
    LRESULT lr = pProc(0, NULL, 0x6000 + 10 /* ACMDM_DRIVER_DETAILS */, (LPARAM)&dd, 0);
    CHECK(lr == 0, "ACMDM_DRIVER_DETAILS lr=%ld", (long)lr);
    CHECK(dd.szCopyright[0] != 0 && !contains_titania_w(dd.szCopyright), "ACM szCopyright no Titania");
}

static void test_winspool_pdf(void)
{
    WCHAR tmp[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(path, L"%spriv492.pdf", tmp);
    DeleteFileW(path);
    HDC dc = CreateDCW(L"WINSPOOL", L"Microsoft Print to PDF", NULL, NULL);
    CHECK(dc != NULL, "CreateDCW Microsoft Print to PDF");
    if (!dc) return;
    DOCINFOW di;
    memset(&di, 0, sizeof(di));
    di.cbSize = sizeof(di);
    di.lpszDocName = L"PrivacyCheck";
    di.lpszOutput = path;
    CHECK(StartDocW(dc, &di) > 0, "StartDocW PDF");
    CHECK(StartPage(dc) > 0, "StartPage PDF");
    CHECK(EndPage(dc) > 0, "EndPage PDF");
    CHECK(EndDoc(dc) > 0, "EndDoc PDF");
    DeleteDC(dc);

    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open generated PDF");
    if (f != INVALID_HANDLE_VALUE) {
        char buf[4096];
        DWORD n = 0;
        if (ReadFile(f, buf, sizeof(buf) - 1, &n, NULL) && n > 0) {
            buf[n] = '\0';
            CHECK(strstr(buf, "/Producer (Microsoft: Print To PDF)") != NULL, "PDF Producer is Microsoft: Print To PDF");
            CHECK(!contains_titania_a(buf), "PDF header has no Titania");
        } else {
            CHECK(0, "ReadFile PDF");
        }
        CloseHandle(f);
    }
    DeleteFileW(path);
}

static void test_winspool_addjob(void)
{
    HMODULE h = LoadLibraryA("winspool.drv");
    CHECK(h != NULL, "load winspool.drv");
    if (!h) return;

    typedef BOOL (WINAPI *pfn_open_w)(const WCHAR *, HANDLE *, void *);
    typedef BOOL (WINAPI *pfn_close)(HANDLE);
    typedef BOOL (WINAPI *pfn_addjob_w)(HANDLE, DWORD, BYTE *, DWORD, DWORD *);
    pfn_open_w pOpen = (pfn_open_w)GetProcAddress(h, "OpenPrinterW");
    pfn_close pClose = (pfn_close)GetProcAddress(h, "ClosePrinter");
    pfn_addjob_w pAddJob = (pfn_addjob_w)GetProcAddress(h, "AddJobW");
    CHECK(pOpen && pClose && pAddJob, "winspool AddJobW procs");
    if (!pOpen || !pClose || !pAddJob) return;

    HANDLE hp = NULL;
    CHECK(pOpen(L"Microsoft Print to PDF", &hp, NULL) && hp, "OpenPrinterW Microsoft Print to PDF");
    if (!hp) return;

    typedef struct ADDJOB_INFO_1W_ { WCHAR *Path; DWORD JobId; } ADDJOB_INFO_1W_;
    BYTE buf[1024];
    memset(buf, 0, sizeof(buf));
    DWORD needed = 0;
    CHECK(pAddJob(hp, 1, buf, sizeof(buf), &needed), "AddJobW");
    ADDJOB_INFO_1W_ *info = (ADDJOB_INFO_1W_ *)buf;
    CHECK(info->Path != NULL && info->Path[0] != 0, "AddJobW Path non-empty");
    if (info->Path) {
        CHECK(!contains_titania_w(info->Path), "AddJobW Path has no Titania");
        /* a file in the spooler's directory (as on Windows), which the program can write */
        CHECK(StrStrIW(info->Path, L"\\system32\\spool\\PRINTERS\\") != NULL, "AddJobW Path in the spool directory");
        HANDLE f = CreateFileW(info->Path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "AddJobW Path opens");
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        DeleteFileW(info->Path);
    }
    pClose(hp);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_odbc32();
    test_pdh();
    test_wintab32();
    test_wpcap();
    test_capi2032();
    test_xolehlp();
    test_msvfw32();
    test_eas_device_info();
    test_wsh_network();
    test_user32_pointer();
    test_mm_drivers();
    test_winspool_pdf();
    test_winspool_addjob();

    CoUninitialize();
    printf("privacy_leaks_492: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("PRIVACY_LEAKS_492 OK\n");
    return g_fail ? 1 : 0;
}
