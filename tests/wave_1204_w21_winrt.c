/*
 * Wave 1204 (Wave #21 sweep102 Domains 1-3): WinRT Win11 26100 parity regression test.
 * Pins:
 *  1. Activation factories return E_ILLEGAL_METHOD_CALL (0x8000000E) + *out=NULL on GetRuntimeClassName
 *     (and E_POINTER on NULL out), while runtime class instances still return S_OK + exact class name.
 *  2. Newly registered WinRT runtime classes: Windows.System.Launcher, Windows.Storage.{KnownFolders,PathIO},
 *     Windows.Web.WebError (+ IWebErrorStatics::GetStatus), Windows.Web.Http.{HttpClient,HttpMethod,
 *     HttpRequestMessage,HttpResponseMessage,HttpStringContent}, Windows.Web.Http.Headers.HttpMediaTypeHeaderValue,
 *     Windows.Media.MediaControl.
 *  3. Per-DLL LoadLibraryA + DllGetActivationFactory + DllCanUnloadNow for windows.web.dll,
 *     windows.gaming.input.dll, windows.media.devices.dll, windows.media.mediacontrol.dll, windows.storage.dll.
 *  4. Windows.Networking.HostName rejects .invalid TLD (RFC 6761 §6.4) with E_INVALIDARG while keeping
 *     localhost / IPv4 / IPv6 / normal domains working.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <wchar.h>

typedef void *WR_HSTR;
#define E_ILLEGAL_METHOD_CALL_ ((HRESULT)0x8000000E)
#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static int g_fail = 0;
#define CHECK(cond, ...) do { if (!(cond)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); g_fail++; } } while (0)

static const GUID G_IInspect   = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID G_IClosable  = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E } };
static const GUID G_IWebErrSt  = { 0xFE616766, 0xBF27, 0x4064, { 0x87,0xB7,0x65,0x63,0xBB,0x11,0xCE,0x2E } };
static const GUID G_IHttpMFac  = { 0x3C51D10D, 0x36D7, 0x40F8, { 0xA8,0x6D,0xE7,0x59,0xCA,0xF2,0xF8,0x3F } };
static const GUID G_IHttpMStat = { 0x64D171F0, 0xD99A, 0x4153, { 0x8D,0xC6,0xD6,0x8C,0xC4,0xCC,0xE3,0x17 } };
static const GUID G_IHostNFac  = { 0x458C23ED, 0x712F, 0x4576, { 0xAD,0xF1,0xC2,0x0B,0x2C,0x64,0x35,0x58 } };

static HRESULT (WINAPI *pRoInit)(int);
static void    (WINAPI *pRoUninit)(void);
static HRESULT (WINAPI *pRoGetAF)(WR_HSTR, REFIID, void **);
static HRESULT (WINAPI *pRoActInst)(WR_HSTR, void **);
static HRESULT (WINAPI *pWCreate)(LPCWSTR, UINT32, WR_HSTR *);
static HRESULT (WINAPI *pWDelete)(WR_HSTR);
static LPCWSTR (WINAPI *pWRaw)(WR_HSTR, UINT32 *);
static UINT32  (WINAPI *pWLen)(WR_HSTR);

static WR_HSTR hnew(const WCHAR *s)
{
    WR_HSTR h = NULL;
    pWCreate(s, (UINT32)wcslen(s), &h);
    return h;
}

static unsigned inspect_flags(void *obj, int *tl_out, HRESULT *rcn_hr_out)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetIids)(void *, ULONG *, GUID **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRCN)(void *, WR_HSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetTL)(void *, int *);
    unsigned flags = 0;
    ULONG niids = 0;
    GUID *iids = NULL;
    WR_HSTR rcn = (WR_HSTR)(uintptr_t)0x1;
    int tl = -1;
    if (SUCCEEDED(((PFN_GetIids)VSLOT(obj, 3))(obj, &niids, &iids))) {
        flags |= 1;
        if (niids > 0) flags |= 2;
        if (iids) CoTaskMemFree(iids);
    }
    HRESULT hrcn = ((PFN_GetRCN)VSLOT(obj, 4))(obj, &rcn);
    if (rcn_hr_out) *rcn_hr_out = hrcn;
    if (SUCCEEDED(hrcn)) {
        flags |= 4;
        if (rcn && pWLen(rcn) > 0) flags |= 8;
        if (rcn) pWDelete(rcn);
    } else {
        CHECK(rcn == NULL, "failed GetRuntimeClassName did not null out parameter");
    }
    if (SUCCEEDED(((PFN_GetTL)VSLOT(obj, 5))(obj, &tl))) flags |= 16;
    if (tl_out) *tl_out = tl;
    return flags;
}

static void check_factory_if13(const WCHAR *cls, int expected_tl)
{
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRCN)(void *, WR_HSTR *);
    WR_HSTR h = hnew(cls);
    void *fac = NULL;
    HRESULT hr = pRoGetAF(h, &G_IInspect, &fac);
    CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory(%ls) hr=0x%08lx", cls, (unsigned long)hr);
    if (fac) {
        int tl = -1;
        HRESULT rcn_hr = S_OK;
        unsigned f = inspect_flags(fac, &tl, &rcn_hr);
        CHECK(f == 0x13u, "%ls factory inspect flags=0x%02X (expected 0x13)", cls, f);
        CHECK(rcn_hr == E_ILLEGAL_METHOD_CALL_, "%ls factory GetRuntimeClassName hr=0x%08lx", cls, (unsigned long)rcn_hr);
        CHECK(tl == expected_tl, "%ls factory trustLevel=%d (expected %d)", cls, tl, expected_tl);
        CHECK(((PFN_GetRCN)VSLOT(fac, 4))(fac, NULL) == E_POINTER, "%ls factory GetRuntimeClassName(NULL)", cls);
        IUnknown_Release((IUnknown *)fac);
    }
    pWDelete(h);
}

static void check_instance_if1f(const WCHAR *cls)
{
    WR_HSTR h = hnew(cls);
    void *obj = NULL;
    HRESULT hr = pRoActInst(h, &obj);
    CHECK(hr == S_OK && obj != NULL, "RoActivateInstance(%ls) hr=0x%08lx", cls, (unsigned long)hr);
    if (obj) {
        int tl = -1;
        HRESULT rcn_hr = E_FAIL;
        unsigned f = inspect_flags(obj, &tl, &rcn_hr);
        CHECK(f == 0x1Fu && rcn_hr == S_OK && tl == 0, "%ls instance flags=0x%02X hr=0x%08lx tl=%d", cls, f, (unsigned long)rcn_hr, tl);
        IUnknown_Release((IUnknown *)obj);
    }
    pWDelete(h);
}

static void check_dll_gaf(const char *dll, const WCHAR *cls)
{
    typedef HRESULT (WINAPI *PFN_GAF)(WR_HSTR, void **);
    typedef HRESULT (WINAPI *PFN_CU)(void);
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, "LoadLibraryA(%s) failed err=%lu", dll, (unsigned long)GetLastError());
    if (!m) return;
    PFN_GAF gaf = (PFN_GAF)(void *)GetProcAddress(m, "DllGetActivationFactory");
    PFN_CU cu = (PFN_CU)(void *)GetProcAddress(m, "DllCanUnloadNow");
    CHECK(gaf != NULL && cu != NULL, "%s missing WinRT exports", dll);
    if (gaf) {
        WR_HSTR h = hnew(cls);
        WR_HSTR bad = hnew(L"Windows.NoSuch.Wave1204Foreign");
        void *fac = NULL, *bfac = (void *)(uintptr_t)1;
        HRESULT hr = gaf(h, &fac);
        CHECK(hr == S_OK && fac != NULL, "%s!DllGetActivationFactory(%ls) hr=0x%08lx", dll, cls, (unsigned long)hr);
        if (fac) {
            int tl = -1;
            HRESULT rcn_hr = S_OK;
            unsigned f = inspect_flags(fac, &tl, &rcn_hr);
            CHECK(f == 0x13u && rcn_hr == E_ILLEGAL_METHOD_CALL_, "%s(%ls) factory flags=0x%02X", dll, cls, f);
            IUnknown_Release((IUnknown *)fac);
        }
        HRESULT hbad = gaf(bad, &bfac);
        CHECK(hbad == CLASS_E_CLASSNOTAVAILABLE && bfac == NULL, "%s foreign hr=0x%08lx", dll, (unsigned long)hbad);
        pWDelete(bad);
        pWDelete(h);
    }
    if (cu) {
        HRESULT hcu = cu();
        CHECK(hcu == S_OK || hcu == S_FALSE, "%s!DllCanUnloadNow hr=0x%08lx", dll, (unsigned long)hcu);
    }
}

int main(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase.dll");
    if (!cb) return 1;
    pRoInit    = (void *)GetProcAddress(cb, "RoInitialize");
    pRoUninit  = (void *)GetProcAddress(cb, "RoUninitialize");
    pRoGetAF   = (void *)GetProcAddress(cb, "RoGetActivationFactory");
    pRoActInst = (void *)GetProcAddress(cb, "RoActivateInstance");
    pWCreate   = (void *)GetProcAddress(cb, "WindowsCreateString");
    pWDelete   = (void *)GetProcAddress(cb, "WindowsDeleteString");
    pWRaw      = (void *)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    pWLen      = (void *)GetProcAddress(cb, "WindowsGetStringLen");
    CHECK(pRoInit && pRoGetAF && pRoActInst && pWCreate && pWDelete && pWRaw && pWLen, "combase exports");
    if (g_fail) return 1;

    CHECK(SUCCEEDED(pRoInit(1 /* RO_INIT_MULTITHREADED */)), "RoInitialize");

    /* 1. Activation factories across all subsystems must return if=13 (E_ILLEGAL_METHOD_CALL on GetRuntimeClassName). */
    check_factory_if13(L"Windows.Globalization.CalendarIdentifiers", 0);
    check_factory_if13(L"Windows.Globalization.ClockIdentifiers", 0);
    check_factory_if13(L"Windows.System.DispatcherQueue", 0);
    check_factory_if13(L"Windows.System.Launcher", 0);
    check_factory_if13(L"Windows.System.Profile.AnalyticsInfo", 0);
    check_factory_if13(L"Windows.System.Profile.SystemIdentification", 0);
    check_factory_if13(L"Windows.Security.Cryptography.CryptographicBuffer", 0);
    check_factory_if13(L"Windows.Security.Credentials.UI.UserConsentVerifier", 1);
    check_factory_if13(L"Windows.ApplicationModel.Core.CoreApplication", 0);
    check_factory_if13(L"Windows.ApplicationModel.DataTransfer.DataTransferManager", 0);
    check_factory_if13(L"Windows.Storage.Streams.RandomAccessStreamReference", 0);
    check_factory_if13(L"Windows.Storage.ApplicationData", 0);
    check_factory_if13(L"Windows.Storage.KnownFolders", 0);
    check_factory_if13(L"Windows.Storage.PathIO", 0);
    check_factory_if13(L"Windows.Networking.HostName", 0);
    check_factory_if13(L"Windows.Networking.EndpointPair", 0);
    check_factory_if13(L"Windows.Web.Http.HttpMethod", 0);
    check_factory_if13(L"Windows.Web.Http.HttpStringContent", 0);
    check_factory_if13(L"Windows.Web.Http.Headers.HttpMediaTypeHeaderValue", 0);
    check_factory_if13(L"Windows.Web.WebError", 0);
    check_factory_if13(L"Windows.UI.ViewManagement.UIViewSettings", 0);
    check_factory_if13(L"Windows.UI.ViewManagement.ApplicationView", 0);
    check_factory_if13(L"Windows.UI.Text.Core.CoreTextServicesManager", 0);
    check_factory_if13(L"Windows.Gaming.Input.Gamepad", 0);
    check_factory_if13(L"Windows.Gaming.Input.RawGameController", 0);
    check_factory_if13(L"Windows.Gaming.Input.Custom.GameControllerFactoryManager", 0);
    check_factory_if13(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect", 0);
    check_factory_if13(L"Windows.Media.Devices.MediaDevice", 0);
    check_factory_if13(L"Windows.Media.MediaControl", 0);
    check_factory_if13(L"Windows.Devices.Enumeration.DeviceInformation", 0);
    check_factory_if13(L"Windows.Graphics.Display.DisplayInformation", 0);

    /* 2. Activatable runtime class instances must still return if=1F (S_OK + non-empty runtime class name). */
    check_instance_if1f(L"Windows.Foundation.Collections.PropertySet");
    check_instance_if1f(L"Windows.Storage.Streams.InMemoryRandomAccessStream");
    check_instance_if1f(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect");
    check_instance_if1f(L"Windows.Web.Http.HttpClient");
    check_instance_if1f(L"Windows.Web.Http.HttpRequestMessage");
    check_instance_if1f(L"Windows.Web.Http.HttpResponseMessage");

    /* 3. Functional checks on new WebError, HttpClient (IClosable), and HttpMethod statics/factory. */
    {
        WR_HSTR h = hnew(L"Windows.Web.WebError");
        void *we = NULL;
        CHECK(pRoGetAF(h, &G_IWebErrSt, &we) == S_OK && we != NULL, "WebError statics");
        if (we) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSt)(void *, INT32, INT32 *);
            INT32 st = -1;
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072EE7, &st) == S_OK && st == 15, "WebError HostNameNotResolved");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072EFD, &st) == S_OK && st == 14, "WebError CannotConnect");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072EFE, &st) == S_OK && st == 10, "WebError ConnectionReset");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072F78, &st) == S_OK && st == 8,  "WebError ErrorHttpInvalidServerResponse");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072EE2, &st) == S_OK && st == 7,  "WebError Timeout");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072F0D, &st) == S_OK && st == 5,  "WebError CertificateIsInvalid");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072F05, &st) == S_OK && st == 2,  "WebError CertificateExpired");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, (INT32)0x80072F06, &st) == S_OK && st == 1,  "WebError CertificateCommonNameIsIncorrect");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, 0, &st) == S_OK && st == 0, "WebError Unknown");
            CHECK(((PFN_GetSt)VSLOT(we, 6))(we, 0, NULL) == E_POINTER, "WebError NULL out");
            IUnknown_Release((IUnknown *)we);
        }
        pWDelete(h);
    }
    /* Distinct COM singleton IUnknown identity across StaticOnlyFactory<Tag> classes. */
    {
        static const WCHAR *const statics_cls[6] = {
            L"Windows.System.Launcher",
            L"Windows.Storage.KnownFolders",
            L"Windows.Storage.PathIO",
            L"Windows.Web.Http.HttpStringContent",
            L"Windows.Web.Http.Headers.HttpMediaTypeHeaderValue",
            L"Windows.Media.MediaControl",
        };
        void *unks[6] = { 0 };
        for (int i = 0; i < 6; i++) {
            WR_HSTR hs = hnew(statics_cls[i]);
            CHECK(pRoGetAF(hs, &IID_IUnknown, &unks[i]) == S_OK && unks[i] != NULL, "StaticOnlyFactory#%d IUnknown", i);
            pWDelete(hs);
        }
        for (int i = 0; i < 6; i++)
            for (int j = i + 1; j < 6; j++)
                CHECK(unks[i] != unks[j], "StaticOnlyFactory#%d and #%d must have distinct IUnknown identity", i, j);
        for (int i = 0; i < 6; i++)
            if (unks[i]) IUnknown_Release((IUnknown *)unks[i]);
    }
    {
        WR_HSTR h = hnew(L"Windows.Web.Http.HttpClient");
        void *cli = NULL, *cl = NULL;
        CHECK(pRoActInst(h, &cli) == S_OK && cli != NULL, "HttpClient activate");
        if (cli) {
            CHECK(IUnknown_QueryInterface((IUnknown *)cli, &G_IClosable, &cl) == S_OK && cl != NULL, "HttpClient IClosable");
            if (cl) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_Close)(void *);
                CHECK(((PFN_Close)VSLOT(cl, 6))(cl) == S_OK, "HttpClient Close");
                IUnknown_Release((IUnknown *)cl);
            }
            IUnknown_Release((IUnknown *)cli);
        }
        pWDelete(h);
    }
    {
        WR_HSTR h = hnew(L"Windows.Web.Http.HttpMethod");
        void *mst = NULL, *mfac = NULL;
        CHECK(pRoGetAF(h, &G_IHttpMStat, &mst) == S_OK && mst != NULL, "HttpMethod statics");
        CHECK(pRoGetAF(h, &G_IHttpMFac, &mfac) == S_OK && mfac != NULL, "HttpMethod factory");
        if (mst) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetM)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Name)(void *, WR_HSTR *);
            void *getm = NULL;
            CHECK(((PFN_GetM)VSLOT(mst, 7))(mst, &getm) == S_OK && getm != NULL, "HttpMethod.Get");
            if (getm) {
                WR_HSTR mn = NULL;
                CHECK(((PFN_Name)VSLOT(getm, 6))(getm, &mn) == S_OK && mn && wcscmp(pWRaw(mn, NULL), L"GET") == 0, "HttpMethod.Get == GET");
                if (mn) pWDelete(mn);
                IUnknown_Release((IUnknown *)getm);
            }
            IUnknown_Release((IUnknown *)mst);
        }
        if (mfac) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrM)(void *, WR_HSTR, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Name)(void *, WR_HSTR *);
            WR_HSTR cust = hnew(L"PURGE"), bad = hnew(L"BAD METHOD");
            void *mo = NULL;
            CHECK(((PFN_CrM)VSLOT(mfac, 6))(mfac, cust, &mo) == S_OK && mo != NULL, "HttpMethod Create(PURGE)");
            if (mo) {
                WR_HSTR mn = NULL;
                CHECK(((PFN_Name)VSLOT(mo, 6))(mo, &mn) == S_OK && mn && wcscmp(pWRaw(mn, NULL), L"PURGE") == 0, "HttpMethod == PURGE");
                if (mn) pWDelete(mn);
                IUnknown_Release((IUnknown *)mo);
            }
            CHECK(((PFN_CrM)VSLOT(mfac, 6))(mfac, bad, &mo) == E_INVALIDARG && mo == NULL, "HttpMethod Create invalid");
            pWDelete(bad);
            pWDelete(cust);
            IUnknown_Release((IUnknown *)mfac);
        }
        pWDelete(h);
    }

    /* 4. Per-DLL LoadLibraryA + DllGetActivationFactory + DllCanUnloadNow parity. */
    check_dll_gaf("windows.web.dll", L"Windows.Web.WebError");
    check_dll_gaf("windows.gaming.input.dll", L"Windows.Gaming.Input.Gamepad");
    check_dll_gaf("windows.gaming.input.dll", L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect");
    check_dll_gaf("windows.media.devices.dll", L"Windows.Media.Devices.MediaDevice");
    check_dll_gaf("windows.media.mediacontrol.dll", L"Windows.Media.MediaControl");
    check_dll_gaf("windows.storage.dll", L"Windows.Storage.KnownFolders");
    check_dll_gaf("windows.storage.dll", L"Windows.Storage.PathIO");

    /* 5. Windows.Networking.HostName .invalid TLD validation parity (Win11 26100). */
    {
        WR_HSTR hc = hnew(L"Windows.Networking.HostName");
        void *hnf = NULL;
        CHECK(pRoGetAF(hc, &G_IHostNFac, &hnf) == S_OK && hnf != NULL, "HostName factory");
        if (hnf) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CrHN)(void *, WR_HSTR, void **);
            static const WCHAR *const rejected[] = { L"example.invalid", L"EXAMPLE.INVALID.", L"invalid", L"bad host!!" };
            static const WCHAR *const accepted[] = { L"localhost", L"127.0.0.1", L"::1", L"example.com", L"invalid.example.com" };
            for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
                WR_HSTR s = hnew(rejected[i]);
                void *hn = (void *)(uintptr_t)1;
                HRESULT hr = ((PFN_CrHN)VSLOT(hnf, 6))(hnf, s, &hn);
                CHECK(hr == E_INVALIDARG && hn == NULL, "HostName(%ls) expected E_INVALIDARG got 0x%08lx", rejected[i], (unsigned long)hr);
                pWDelete(s);
            }
            for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
                WR_HSTR s = hnew(accepted[i]);
                void *hn = NULL;
                HRESULT hr = ((PFN_CrHN)VSLOT(hnf, 6))(hnf, s, &hn);
                CHECK(hr == S_OK && hn != NULL, "HostName(%ls) expected S_OK got 0x%08lx", accepted[i], (unsigned long)hr);
                if (hn) IUnknown_Release((IUnknown *)hn);
                pWDelete(s);
            }
            IUnknown_Release((IUnknown *)hnf);
        }
        pWDelete(hc);
    }

    pRoUninit();
    if (g_fail) {
        printf("WAVE_1204 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1204 OK\n");
    return 0;
}
