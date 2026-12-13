/*
 * Wave 860: Windows 10.0.26100 Surface Oracle Parity regression test:
 *   1. API-Set Schema v6 (PEB->ApiSetMap, ApiSetQueryApiSetPresenceEx, LoadLibraryA for redirected hosts)
 *   2. WinRT 19/19 parity (IAgileObject, TrustLevel, RoActivateInstance HRESULTs, non-activatable & STA-only InputPane)
 *   3. COM PSFactoryBuffer ({00000320}) IClassFactory + IPSFactoryBuffer + DefaultHandler QI (0x0c9)
 *      & Ole32 Monikers QI (file/item/anti/pointer/composite/objref/packager 0x091/0x011, class_moniker 0x099 + IMarshal)
 */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

/* ---- 1. API-Set Schema v6 ---- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Version, Size, Flags, Count, EntryOffset, HashOffset, HashFactor; } APISET_NS_V6;
typedef struct { ULONG Flags, NameOffset, NameLength, HashedLength, ValueOffset, ValueCount; } APISET_ENT_V6;
typedef struct { ULONG Flags, NameOffset, NameLength, ValueOffset, ValueLength; } APISET_VAL_V6;
typedef struct { ULONG Hash, Index; } APISET_HASH_V6;

static const BYTE *get_peb_map(void)
{
    const BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    return peb ? *(const BYTE *const *)(peb + 0x68) : NULL;
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    return peb ? *(const BYTE *const *)(peb + 0x38) : NULL;
#endif
}

static int apiset_v6_lookup(const BYTE *base, const char *contract, char *host_out, size_t host_sz, ULONG *vc_out)
{
    const APISET_NS_V6 *ns = (const APISET_NS_V6 *)base;
    const APISET_ENT_V6 *ents = (const APISET_ENT_V6 *)(base + ns->EntryOffset);
    const APISET_HASH_V6 *hashes = (const APISET_HASH_V6 *)(base + ns->HashOffset);
    const char *dash = strrchr(contract, '-');
    size_t hchars = dash ? (size_t)(dash - contract) : strlen(contract);
    ULONG h = 0;
    for (size_t i = 0; i < hchars; i++) {
        unsigned char c = (unsigned char)contract[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        h = h * ns->HashFactor + c;
    }
    long lo = 0, hi = (long)ns->Count - 1;
    while (lo <= hi) {
        long mid = (lo + hi) / 2;
        if (hashes[mid].Hash == h) {
            long s = mid;
            while (s > 0 && hashes[s - 1].Hash == h) s--;
            for (long k = s; k < (long)ns->Count && hashes[k].Hash == h; k++) {
                const APISET_ENT_V6 *e = &ents[hashes[k].Index];
                if (e->HashedLength != hchars * 2) continue;
                const WCHAR *en = (const WCHAR *)(base + e->NameOffset);
                int eq = 1;
                for (size_t i = 0; i < hchars; i++) {
                    unsigned char c = (unsigned char)contract[i];
                    if (c >= 'A' && c <= 'Z') c += 32;
                    if (en[i] != (WCHAR)c) { eq = 0; break; }
                }
                if (!eq) continue;
                if (vc_out) *vc_out = e->ValueCount;
                if (e->ValueCount == 0) { host_out[0] = 0; return 1; }
                const APISET_VAL_V6 *v = (const APISET_VAL_V6 *)(base + e->ValueOffset);
                const WCHAR *vn = (const WCHAR *)(base + v->ValueOffset);
                size_t vc = v->ValueLength / 2;
                if (vc >= host_sz) vc = host_sz - 1;
                for (size_t i = 0; i < vc; i++) host_out[i] = (char)vn[i];
                host_out[vc] = 0;
                return 1;
            }
            return 0;
        }
        if (hashes[mid].Hash < h) lo = mid + 1; else hi = mid - 1;
    }
    return 0;
}

static void test_apiset_win26100(void)
{
    const BYTE *map = get_peb_map();
    CHECK(map != NULL, "PEB->ApiSetMap NULL");
    if (!map) return;

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *qex_t)(const USTR_ *, BOOLEAN *, BOOLEAN *);
    qex_t pQEx = (qex_t)(void *)GetProcAddress(ntdll, "ApiSetQueryApiSetPresenceEx");
    CHECK(pQEx != NULL, "ApiSetQueryApiSetPresenceEx missing");

    /* 7 removed (ABSENT) contracts */
    static const char *const absent[] = {
        "api-ms-win-core-bem-l1-1-0",
        "api-ms-win-core-perfstm-l1-1-0",
        "api-ms-win-eventlog-private-l1-1-0",
        "api-ms-win-ntuser-dc-access-l1-1-0",
        "ext-ms-win-advapi32-eventingcontroller-l1-1-0",
        "ext-ms-win-oleaut32-l1-1-0",
        "ext-ms-win-wer-xbox-l1-1-4",
    };
    for (size_t i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
        char host[64] = "x";
        ULONG vc = 99;
        CHECK(!apiset_v6_lookup(map, absent[i], host, sizeof(host), &vc), "expected ABSENT in PEB map: %s", absent[i]);
        if (pQEx) {
            WCHAR wb[96];
            int n = MultiByteToWideChar(CP_ACP, 0, absent[i], -1, wb, 96) - 1;
            USTR_ us = { (USHORT)(n * 2), (USHORT)((n + 1) * 2), wb };
            BOOLEAN ins = 1, pres = 1;
            CHECK(pQEx(&us, &ins, &pres) == 0 && !ins && !pres,
                  "ApiSetQueryApiSetPresenceEx(%s) got ins=%u pres=%u", absent[i], ins, pres);
        }
    }

    /* 1 UNHOSTED (in_schema=1, present=0) */
    {
        char host[64] = "x";
        ULONG vc = 99;
        CHECK(apiset_v6_lookup(map, "ext-ms-win-ntos-trace-l1-1-0", host, sizeof(host), &vc) && vc == 0 && host[0] == 0,
              "ext-ms-win-ntos-trace-l1-1-0 expected UNHOSTED, got vc=%lu host=%s", (unsigned long)vc, host);
    }

    /* Key updated host mappings across gdi32full, hyperv/vmsvc, coml2, wintypes, windows.storage, ntmarta, thin aliases */
    static const struct { const char *name, *host; int loadable; } present[] = {
        { "api-ms-win-appmodel-runtime-internal-l1-1-11", "kernel.appcore.dll", 1 },
        { "api-ms-win-appmodel-runtime-l1-1-7",           "kernel.appcore.dll", 1 },
        { "api-ms-win-core-com-l2-1-1",                   "coml2.dll",          1 },
        { "api-ms-win-core-crt-l1-1-0",                   "ntdll.dll",          1 },
        { "api-ms-win-core-crt-l2-1-0",                   "kernelbase.dll",     1 },
        { "api-ms-win-core-heap-obsolete-l1-1-0",         "kernelbase.dll",     1 },
        { "api-ms-win-core-slapi-l1-1-0",                 "clipc.dll",          1 },
        { "api-ms-win-core-winrt-robuffer-l1-1-0",        "wintypes.dll",       1 },
        { "api-ms-win-mm-misc-l1-1-1",                    "winmmbase.dll",      1 },
        { "api-ms-win-mm-mme-l1-1-0",                     "winmmbase.dll",      1 },
        { "api-ms-win-mm-time-l1-1-0",                    "kernel32.dll",       1 },
        { "api-ms-win-net-isolation-l1-1-1",              "firewallapi.dll",    1 },
        { "api-ms-win-ro-typeresolution-l1-1-1",          "wintypes.dll",       1 },
        { "api-ms-win-security-activedirectoryclient-l1-1-1", "kernelbase.dll", 1 },
        { "api-ms-win-security-provider-l1-1-0",          "ntmarta.dll",        1 },
        { "api-ms-win-shell-namespace-l1-1-1",            "windows.storage.dll",1 },
        { "api-ms-win-shell-shellcom-l1-1-0",             "kernelbase.dll",     1 },
        { "api-ms-win-shell-shellfolders-l1-1-1",         "windows.storage.dll",1 },
        { "ext-ms-win-com-coml2-l1-1-1",                  "coml2.dll",          1 },
        { "ext-ms-win-compositor-hosting-l1-1-1",         "ism.dll",            1 },
        { "ext-ms-win-gdi-draw-l1-1-3",                   "gdi32full.dll",      1 },
        { "ext-ms-win-usp10-l1-1-0",                      "gdi32full.dll",      1 },
        { "ext-ms-win-kernel32-package-current-l1-1-0",   "kernel.appcore.dll", 1 },
        { "ext-ms-win-kernel32-package-l1-1-2",           "kernel.appcore.dll", 1 },
        { "ext-ms-win-hyperv-compute-l1-2-5",             "computecore.dll",    0 },
        { "ext-ms-win-hyperv-compute-legacy-l1-1-0",      "vmcompute.dll",      0 },
        { "ext-ms-win-hyperv-computenetwork-l1-1-1",      "computenetwork.dll", 0 },
        { "ext-ms-win-hyperv-computestorage-l1-1-2",      "computestorage.dll", 0 },
        { "ext-ms-win-hyperv-devicevirtualization-l1-1-1","vmdevicehost.dll",   0 },
        { "ext-ms-win-hyperv-devicevirtualization-l1-2-2","vmdevicehost.dll",   0 },
        { "ext-ms-win-ntos-vmsvc-l1-1-0",                 "vmsvcext.sys",       0 },
    };
    for (size_t i = 0; i < sizeof(present) / sizeof(present[0]); i++) {
        char host[64] = "";
        ULONG vc = 0;
        CHECK(apiset_v6_lookup(map, present[i].name, host, sizeof(host), &vc) && vc == 1 && !_stricmp(host, present[i].host),
              "%s expected host=%s, got vc=%lu host=%s", present[i].name, present[i].host, (unsigned long)vc, host);
        if (present[i].loadable) {
            char dll[128];
            snprintf(dll, sizeof(dll), "%s.dll", present[i].name);
            HMODULE m = LoadLibraryA(dll);
            CHECK(m != NULL, "LoadLibraryA(%s) failed err=%lu", dll, (unsigned long)GetLastError());
            if (m) FreeLibrary(m);
        }
    }
}

/* ---- 2. WinRT 19/19 ---- */
typedef void *HSTRING_;
typedef struct IInsp IInsp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtbl;
struct IInsp { IInspVtbl *v; };

static const GUID kIID_IInspectable       = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAgileObject       = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0,0xFF,0xEE,0x64,0xCA,0x8F,0x5B,0x90 } };

typedef HRESULT (WINAPI *pfn_RoInit)(int);
typedef void    (WINAPI *pfn_RoUninit)(void);
typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *pfn_RoAct)(HSTRING_, void **);
typedef HRESULT (WINAPI *pfn_WCS)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WDS)(HSTRING_);

static DWORD WINAPI sta_input_pane_thread(LPVOID param)
{
    HRESULT *out_hr = (HRESULT *)param;
    HMODULE cb = GetModuleHandleA("combase.dll");
    pfn_RoInit   ro_init   = (pfn_RoInit)(void *)GetProcAddress(cb, "RoInitialize");
    pfn_RoUninit ro_uninit = (pfn_RoUninit)(void *)GetProcAddress(cb, "RoUninitialize");
    pfn_RoGetAF  ro_af     = (pfn_RoGetAF)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    pfn_WCS      wcs       = (pfn_WCS)(void *)GetProcAddress(cb, "WindowsCreateString");
    pfn_WDS      wds       = (pfn_WDS)(void *)GetProcAddress(cb, "WindowsDeleteString");
    *out_hr = E_FAIL;
    if (ro_init && ro_init(0 /* RO_INIT_SINGLETHREADED */) >= 0) {
        const WCHAR *name = L"Windows.UI.ViewManagement.InputPane";
        HSTRING_ hs = NULL;
        wcs(name, (UINT32)wcslen(name), &hs);
        IInsp *af = NULL;
        *out_hr = ro_af(hs, &kIID_IActivationFactory, (void **)&af);
        if (af) af->v->Release(af);
        wds(hs);
        if (ro_uninit) ro_uninit();
    }
    return 0;
}

static unsigned probe_winrt_qi(IInsp *obj, int is_af)
{
    static const GUID *af_iids[4] = { &IID_IUnknown, &kIID_IInspectable, &kIID_IActivationFactory, &kIID_IAgileObject };
    static const GUID *ai_iids[3] = { &IID_IUnknown, &kIID_IInspectable, &kIID_IAgileObject };
    const GUID **iids = is_af ? af_iids : ai_iids;
    int n = is_af ? 4 : 3;
    unsigned mask = 0;
    for (int i = 0; i < n; i++) {
        void *p = NULL;
        if (obj->v->QueryInterface(obj, iids[i], &p) >= 0 && p) {
            mask |= (1u << i);
            ((IInsp *)p)->v->Release(p);
        }
    }
    return mask;
}

static void test_winrt_19(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    pfn_RoInit   ro_init   = (pfn_RoInit)(void *)GetProcAddress(cb, "RoInitialize");
    pfn_RoUninit ro_uninit = (pfn_RoUninit)(void *)GetProcAddress(cb, "RoUninitialize");
    pfn_RoGetAF  ro_af     = (pfn_RoGetAF)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    pfn_RoAct    ro_act    = (pfn_RoAct)(void *)GetProcAddress(cb, "RoActivateInstance");
    pfn_WCS      wcs       = (pfn_WCS)(void *)GetProcAddress(cb, "WindowsCreateString");
    pfn_WDS      wds       = (pfn_WDS)(void *)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(ro_init && ro_af && ro_act && wcs && wds, "combase WinRT exports");
    if (!ro_init || !ro_af || !ro_act || !wcs || !wds) return;

    CHECK(ro_init(1 /* RO_INIT_MULTITHREADED */) >= 0, "RoInitialize(MTA)");

    static const struct {
        const WCHAR *cls;
        HRESULT af_hr; unsigned af_qi; int af_tl;
        HRESULT ai_hr; unsigned ai_qi; int ai_tl;
    } cases[] = {
        { L"Windows.Data.Json.JsonValue",                                        S_OK, 0x0f, 0, S_OK, 0x07, 0 },
        { L"Windows.Devices.Enumeration.DeviceAccessInformation",                S_OK, 0x07, 1, E_NOTIMPL, 0, -1 },
        { L"Windows.Devices.Enumeration.DeviceInformation",                      S_OK, 0x07, 0, E_NOTIMPL, 0, -1 },
        { L"Windows.Devices.Usb.UsbDevice",                                      S_OK, 0x0f, 0, E_FAIL, 0, -1 },
        { L"Windows.Foundation.PropertyValue",                                   S_OK, 0x0f, 0, CLASS_E_CLASSNOTAVAILABLE, 0, -1 },
        { L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect",             S_OK, 0x07, 0, S_OK, 0x07, 0 },
        { L"Windows.Gaming.Input.ForceFeedback.RampForceEffect",                 S_OK, 0x07, 0, S_OK, 0x07, 0 },
        { L"Windows.Graphics.Display.AdvancedColorInfo",                         REGDB_E_CLASSNOTREG, 0, -1, REGDB_E_CLASSNOTREG, 0, -1 },
        { L"Windows.Management.Deployment.PackageManager",                       S_OK, 0x07, 1, S_OK, 0x07, 1 },
        { L"Windows.Perception.Spatial.Surfaces.SpatialSurfaceObserver",         S_OK, 0x0f, 0, E_ACCESSDENIED, 0, -1 },
        { L"Windows.Security.Authentication.OnlineId.OnlineIdServiceTicketRequest", S_OK, 0x07, 0, E_NOTIMPL, 0, -1 },
        { L"Windows.Security.Credentials.UI.UserConsentVerifier",                S_OK, 0x07, 1, E_NOTIMPL, 0, -1 },
        { L"Windows.Security.Isolation.IsolatedWindowsEnvironmentHost",          REGDB_E_CLASSNOTREG, 0, -1, REGDB_E_CLASSNOTREG, 0, -1 },
        { L"Windows.Storage.Streams.InMemoryRandomAccessStream",                 S_OK, 0x07, 0, S_OK, 0x07, 0 },
        { L"Windows.Storage.Streams.RandomAccessStreamReference",                S_OK, 0x0f, 0, CLASS_E_CLASSNOTAVAILABLE, 0, -1 },
        { L"Windows.System.Profile.SystemManufacturers.SmbiosInformation",       S_OK, 0x0f, 1, E_NOTIMPL, 0, -1 },
        { L"Windows.UI.Notifications.ToastNotification",                         S_OK, 0x07, 1, E_NOTIMPL, 0, -1 },
        { L"Windows.UI.Notifications.ToastNotificationManager",                  S_OK, 0x07, 1, E_NOTIMPL, 0, -1 },
        { L"Windows.UI.ViewManagement.InputPane",                                (HRESULT)0x8000001D, 0, -1, (HRESULT)0x8000001D, 0, -1 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        HSTRING_ hs = NULL;
        wcs(cases[i].cls, (UINT32)wcslen(cases[i].cls), &hs);
        IInsp *af = NULL;
        HRESULT hr_af = ro_af(hs, &kIID_IActivationFactory, (void **)&af);
        unsigned af_qi = 0; int af_tl = -1;
        if (hr_af == S_OK && af) {
            af_qi = probe_winrt_qi(af, 1);
            af->v->GetTrustLevel(af, &af_tl);
            af->v->Release(af);
        }
        IInsp *ai = NULL;
        HRESULT hr_ai = ro_act(hs, (void **)&ai);
        unsigned ai_qi = 0; int ai_tl = -1;
        if (hr_ai == S_OK && ai) {
            ai_qi = probe_winrt_qi(ai, 0);
            ai->v->GetTrustLevel(ai, &ai_tl);
            ai->v->Release(ai);
        }
        CHECK(hr_af == cases[i].af_hr && af_qi == cases[i].af_qi && af_tl == cases[i].af_tl &&
              hr_ai == cases[i].ai_hr && ai_qi == cases[i].ai_qi && ai_tl == cases[i].ai_tl,
              "WinRT %ls: got af=0x%08lx qi=0x%02x tl=%d ai=0x%08lx qi=0x%02x tl=%d",
              cases[i].cls, (unsigned long)hr_af, af_qi, af_tl, (unsigned long)hr_ai, ai_qi, ai_tl);
        wds(hs);
    }

    /* InputPane still succeeds from STA */
    HRESULT sta_hr = E_FAIL;
    HANDLE th = CreateThread(NULL, 0, sta_input_pane_thread, &sta_hr, 0, NULL);
    CHECK(th != NULL, "CreateThread STA");
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(sta_hr == S_OK, "InputPane in STA expected S_OK, got 0x%08lx", (unsigned long)sta_hr);

    if (ro_uninit) ro_uninit();
}

/* ---- 3. COM PSFactoryBuffer & Moniker QI ---- */
static const GUID kCLSID_PSFactoryBuffer  = { 0x00000320, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_FileMoniker      = { 0x00000303, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_ItemMoniker      = { 0x00000304, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_AntiMoniker      = { 0x00000305, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_PointerMoniker   = { 0x00000306, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_PackagerMoniker  = { 0x00000308, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_CompositeMoniker = { 0x00000309, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_ClassMoniker     = { 0x0000031A, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kCLSID_ObjrefMoniker    = { 0x00000327, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_IPSFactoryBuffer   = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const GUID kIID_Bogus              = { 0xDEADBEEF, 0xCAFE, 0xBABE, { 0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0 } };

static unsigned probe_com_qi(IUnknown *unk)
{
    static const GUID *iids[10] = {
        &IID_IUnknown, &IID_IDispatch, &IID_IClassFactory,
        &IID_IPersist, &IID_IPersistStream, &IID_IPersistFile,
        &IID_IOleObject, &IID_IMarshal, &kIID_IAgileObject, &kIID_Bogus
    };
    unsigned mask = 0;
    for (int i = 0; i < 10; i++) {
        void *p = NULL;
        if (IUnknown_QueryInterface(unk, iids[i], &p) >= 0 && p) {
            mask |= (1u << i);
            IUnknown_Release((IUnknown *)p);
        }
    }
    return mask;
}

static void test_com_surface(DWORD coinit)
{
    CHECK(CoInitializeEx(NULL, coinit) >= 0, "CoInitializeEx(0x%lx)", (unsigned long)coinit);

    /* PSFactoryBuffer: IPSFactoryBuffer + IUnknown + IClassFactory + CoCreateInstance(0x0c9) */
    {
        IUnknown *u = NULL;
        void *psf = NULL;
        IClassFactory *cf = NULL;
        CHECK(CoGetClassObject(&kCLSID_PSFactoryBuffer, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&u) == S_OK && u,
              "PSFactoryBuffer CoGetClassObject(IUnknown)");
        if (u) {
            CHECK(IUnknown_QueryInterface(u, &kIID_IPSFactoryBuffer, &psf) == S_OK && psf, "PSFactoryBuffer QI IPSFactoryBuffer");
            CHECK(IUnknown_QueryInterface(u, &IID_IClassFactory, (void **)&cf) == S_OK && cf, "PSFactoryBuffer QI IClassFactory");
            if (psf) IUnknown_Release((IUnknown *)psf);
            if (cf) IClassFactory_Release(cf);
            IUnknown_Release(u);
        }
        cf = NULL;
        CHECK(CoGetClassObject(&kCLSID_PSFactoryBuffer, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf,
              "PSFactoryBuffer CoGetClassObject(IClassFactory)");
        if (cf) IClassFactory_Release(cf);
        IUnknown *inst = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_PSFactoryBuffer, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inst);
        unsigned mask = inst ? probe_com_qi(inst) : 0;
        CHECK(hr == S_OK && inst != NULL && mask == 0x0c9,
              "PSFactoryBuffer CoCreateInstance(coinit=%lu): hr=0x%08lx qi=0x%03x (want 0x0c9)",
              (unsigned long)coinit, (unsigned long)hr, mask);
        if (inst) IUnknown_Release(inst);
    }

    /* Ole32 Monikers */
    static const struct { const char *name; const GUID *clsid; unsigned want_qi; } monikers[] = {
        { "file_moniker",      &kCLSID_FileMoniker,      0x091 },
        { "item_moniker",      &kCLSID_ItemMoniker,      0x091 },
        { "anti_moniker",      &kCLSID_AntiMoniker,      0x091 },
        { "pointer_moniker",   &kCLSID_PointerMoniker,   0x091 },
        { "PackagerMoniker",   &kCLSID_PackagerMoniker,  0x011 },
        { "composite_moniker", &kCLSID_CompositeMoniker, 0x091 },
        { "class_moniker",     &kCLSID_ClassMoniker,     0x099 },
        { "objref_moniker",    &kCLSID_ObjrefMoniker,    0x091 },
    };
    for (size_t i = 0; i < sizeof(monikers) / sizeof(monikers[0]); i++) {
        IUnknown *inst = NULL;
        HRESULT hr = CoCreateInstance(monikers[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inst);
        unsigned mask = inst ? probe_com_qi(inst) : 0;
        CHECK(hr == S_OK && inst != NULL && mask == monikers[i].want_qi,
              "%s(coinit=%lu): hr=0x%08lx qi=0x%03x (want 0x%03x)",
              monikers[i].name, (unsigned long)coinit, (unsigned long)hr, mask, monikers[i].want_qi);
        if (inst) IUnknown_Release(inst);
    }

    /* Verify ClassMoniker IMarshal roundtrip */
    {
        IMoniker *cm = NULL;
        CHECK(CreateClassMoniker(&kCLSID_FileMoniker, &cm) == S_OK && cm, "CreateClassMoniker");
        if (cm) {
            IMarshal *m = NULL;
            CHECK(IMoniker_QueryInterface(cm, &IID_IMarshal, (void **)&m) == S_OK && m, "ClassMoniker QI IMarshal");
            if (m) {
                CLSID uc = { 0 };
                DWORD sz = 0;
                CHECK(IMarshal_GetUnmarshalClass(m, &IID_IMoniker, cm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &uc) == S_OK &&
                      IsEqualCLSID(&uc, &kCLSID_ClassMoniker), "ClassMoniker GetUnmarshalClass");
                CHECK(IMarshal_GetMarshalSizeMax(m, &IID_IMoniker, cm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sz) == S_OK && sz >= 20,
                      "ClassMoniker GetMarshalSizeMax");
                IMarshal_Release(m);
            }
            IMoniker_Release(cm);
        }
    }

    CoUninitialize();
}

static DWORD WINAPI sta_com_thread(LPVOID unused)
{
    (void)unused;
    test_com_surface(COINIT_APARTMENTTHREADED);
    return 0;
}

int main(void)
{
    test_apiset_win26100();
    test_winrt_19();
    test_com_surface(COINIT_MULTITHREADED);

    HANDLE th = CreateThread(NULL, 0, sta_com_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread STA COM");
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }

    if (fails) { printf("WAVE_860 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_860 OK\n");
    return 0;
}
