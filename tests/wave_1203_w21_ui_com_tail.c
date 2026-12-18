/*
 * Wave 1203: Wave #21 sweep101 D5 + sweep102 D9/D10 Win11 26100 parity regression test (x64 & x86):
 *  - BITS (CLSID_BackgroundCopyManager / IBackgroundCopyManager + arch-gated qmgr.dll)
 *  - DComp IDCompositionDevice3 filter effects (SetInput cycle, CompositeEffect bounds, Blur setters)
 *  - D2D1 ID2D1Factory8::CreateDevice7(NULL) AV parity vs D2D1CreateDevice(NULL) E_INVALIDARG
 *  - HNetCfg INetFwRule IDispatch + hnetcfg!DllGetClassObject Win11 class split
 *  - dispex.dll, actxprxy.dll, olepro32.dll (x86-only), wiaservc.dll (x64-only)
 *  - shdocvw CLSID_CUrlHistory + shdocvw!DllGetClassObject(CLSID_InternetShortcut) == 0x80070002
 *  - mlang IMultiLanguage2 (codepage info, UTF-8 round-trip, RFC1766 <-> LCID)
 *  - locationapi.dll (CLSID_Location / ILocation), portabledeviceapi.dll (CLSID_PortableDeviceManager)
 *  - dxva2 DXVA2CreateVideoService(NULL) AV parity
 *  - synchronization.dll absent on Win11 (WaitOnAddress via api-ms-win-core-synch-l1-2-0.dll)
 *  - coremessaging CreateDispatcherQueueController async shutdown + RPC_E_WRONG_THREAD duplicate
 *  - wuapi CLSID_StringCollection / IStringCollection
 *  - devobj.dll (DevObjCreateDeviceInfoList / DevObjDestroyDeviceInfoList)
 *  - xinputuap.dll (XInputGetState)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK w1203_veh(EXCEPTION_POINTERS *ep)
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
        CHECK(0, "%s: expected STATUS_ACCESS_VIOLATION", (label)); \
    } else { \
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s: expected AV, got 0x%08lx", (label), (unsigned long)g_veh_code); \
    } \
} while (0)

static const GUID kBogus               = { 0x12345678, 0x9ABC, 0x4DEF, { 0x80,0x11,0x22,0x33,0x44,0x55,0x66,0x77 } };
static const GUID kCLSID_BitsMgr       = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID kIID_IBitsMgr        = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
static const GUID kCLSID_NetFwRule     = { 0x2C5BC43E, 0x3369, 0x4C33, { 0xAB,0x0C,0xBE,0x94,0x69,0x67,0x7A,0xF4 } };
static const GUID kCLSID_NetFwPolicy2  = { 0xE2B3C97F, 0x6AE1, 0x41AC, { 0x81,0x7A,0xF6,0xF9,0x21,0x66,0xD7,0xDD } };
static const GUID kCLSID_NetFwMgr      = { 0x304CE942, 0x6E39, 0x40D8, { 0x94,0x3A,0xB9,0x13,0xC4,0x0C,0x9C,0xD4 } };
static const GUID kIID_IDCompDeskDev   = { 0x5F4633FE, 0x1E08, 0x4CB8, { 0x8C,0x75,0xCE,0x24,0x33,0x3F,0x56,0x02 } };
static const GUID kIID_IDCompDev3      = { 0x0987CB06, 0xF916, 0x48BF, { 0x8D,0x35,0xCE,0x76,0x41,0x78,0x1B,0xD9 } };
static const GUID kIID_ID2D1F8         = { 0x677C9311, 0xF36D, 0x4B1F, { 0xAE,0x86,0x86,0xD1,0x22,0x3F,0xFD,0x3A } };
static const GUID kCLSID_CUrlHistory   = { 0x3C374A40, 0xBAE4, 0x11CF, { 0xBF,0x7D,0x00,0xAA,0x00,0x69,0x46,0xEE } };
static const GUID kIID_IUrlHistoryStg2 = { 0xAFA0DC11, 0xC313, 0x11D0, { 0x83,0x1A,0x00,0xC0,0x4F,0xD5,0xAE,0x38 } };
static const GUID kCLSID_InetShortcut  = { 0xFBF23B40, 0xE3F0, 0x101B, { 0x84,0x88,0x00,0xAA,0x00,0x3E,0x56,0xF8 } };
static const GUID kCLSID_MultiLang     = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46 } };
static const GUID kIID_IMultiLang2     = { 0xDCCFC164, 0x2B38, 0x11D2, { 0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A } };
static const GUID kCLSID_Location      = { 0xE5B8E079, 0xEE6D, 0x4E33, { 0xA4,0x38,0xC8,0x7F,0x2E,0x95,0x92,0x54 } };
static const GUID kIID_ILocation       = { 0xAB2ECE69, 0x56D9, 0x4F28, { 0xB5,0x25,0xDE,0x1B,0x0E,0xE4,0x42,0x37 } };
static const GUID kCLSID_PdaMgr        = { 0x0AF10CEC, 0x2ECD, 0x4B92, { 0x95,0x81,0x34,0xF6,0xAE,0x06,0x37,0xF3 } };
static const GUID kIID_IPdaMgr         = { 0xA1567595, 0x4C2F, 0x4574, { 0xA6,0xFA,0xEC,0xEF,0x91,0x7B,0x9A,0x40 } };
static const GUID kCLSID_WuStrColl     = { 0x72C97D74, 0x7C3B, 0x40AE, { 0xB7,0x7D,0xAB,0xDB,0x22,0xEB,0xA6,0xFB } };
static const GUID kIID_IWuStrColl      = { 0xEFF90582, 0x2DDC, 0x480F, { 0xA0,0x6D,0x60,0xF3,0xFB,0xC3,0x62,0xC3 } };

static void test_bits_and_arch_dlls(void)
{
    IUnknown *bits = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BitsMgr, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &kIID_IBitsMgr, (void **)&bits);
    CHECK(hr == S_OK && bits != NULL, "CoCreateInstance(CLSID_BitsMgr) hr=0x%08lx", (unsigned long)hr);
    if (bits) {
        typedef HRESULT (STDMETHODCALLTYPE *getjob_t)(void *, REFGUID, void **);
        typedef HRESULT (STDMETHODCALLTYPE *enum_t)(void *, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *errd_t)(void *, HRESULT, DWORD, LPWSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *cnt_t)(void *, ULONG *);
        void *job = NULL, *en = NULL;
        LPWSTR desc = NULL;
        CHECK(((getjob_t)VSLOT(bits, 4))(bits, &kBogus, &job) == (HRESULT)0x80200001 && !job, "BITS GetJob(bogus)");
        CHECK(((enum_t)VSLOT(bits, 5))(bits, 0, &en) == S_OK && en != NULL, "BITS EnumJobs(0)");
        if (en) {
            typedef HRESULT (STDMETHODCALLTYPE *next_t)(void *, ULONG, void **, ULONG *);
            ULONG cnt = 99;
            void *dummy_job = NULL;
            CHECK(((cnt_t)VSLOT(en, 7))(en, &cnt) == S_OK && cnt == 0, "BITS EnumJobs GetCount");
            CHECK(((next_t)VSLOT(en, 3))(en, 0x40000001u, &dummy_job, &cnt) == E_POINTER, "BITS EnumJobs Next overflow");
            IUnknown_Release((IUnknown *)en);
        }
        CHECK(((errd_t)VSLOT(bits, 6))(bits, (HRESULT)0x80200001, 0x0409, &desc) == S_OK && desc && desc[0], "BITS GetErrorDescription");
        if (desc) CoTaskMemFree(desc);
        IUnknown_Release(bits);
    }

    HMODULE h_qmgr = LoadLibraryA("qmgr.dll");
    HMODULE h_wia  = LoadLibraryA("wiaservc.dll");
    HMODULE h_olep = LoadLibraryA("olepro32.dll");
#ifdef _WIN64
    CHECK(h_qmgr != NULL, "qmgr.dll present on x64");
    CHECK(h_wia  != NULL, "wiaservc.dll present on x64");
    CHECK(h_olep == NULL, "olepro32.dll absent on x64");
    if (h_qmgr) FreeLibrary(h_qmgr);
    if (h_wia)  FreeLibrary(h_wia);
#else
    CHECK(h_qmgr == NULL, "qmgr.dll absent on x86");
    CHECK(h_wia  == NULL, "wiaservc.dll absent on x86");
    CHECK(h_olep != NULL, "olepro32.dll present on x86");
    if (h_olep) {
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        typedef HRESULT (WINAPI *can_t)(void);
        gco_t gco = (gco_t)(void *)GetProcAddress(h_olep, "DllGetClassObject");
        can_t can = (can_t)(void *)GetProcAddress(h_olep, "DllCanUnloadNow");
        void *cf = NULL;
        CHECK(gco && gco(&kBogus, &IID_IClassFactory, &cf) == E_UNEXPECTED && !cf, "olepro32!DllGetClassObject == E_UNEXPECTED");
        CHECK(can && (can() == S_OK || can() == S_FALSE), "olepro32!DllCanUnloadNow");
        FreeLibrary(h_olep);
    }
#endif
}

static void test_dcomp_d2d_dxva2(void)
{
    HMODULE h_dcomp = LoadLibraryA("dcomp.dll");
    CHECK(h_dcomp != NULL, "load dcomp.dll");
    if (h_dcomp) {
        typedef HRESULT (WINAPI *dc3_t)(IUnknown *, REFIID, void **);
        dc3_t fn = (dc3_t)(void *)GetProcAddress(h_dcomp, "DCompositionCreateDevice3");
        IUnknown *desk = NULL, *dev3 = NULL;
        if (fn && SUCCEEDED(fn(NULL, &kIID_IDCompDeskDev, (void **)&desk)) && desk) {
            IUnknown_QueryInterface(desk, &kIID_IDCompDev3, (void **)&dev3);
            IUnknown_Release(desk);
        }
        CHECK(dev3 != NULL, "DCompositionCreateDevice3");
        if (dev3) {
            typedef HRESULT (STDMETHODCALLTYPE *cr_t)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *setin_t)(void *, UINT, IUnknown *, UINT);
            typedef HRESULT (STDMETHODCALLTYPE *setf_t)(void *, float);
            typedef HRESULT (STDMETHODCALLTYPE *setu_t)(void *, UINT);
            IUnknown *blur = NULL, *comp = NULL;
            CHECK(((cr_t)VSLOT(dev3, 24))(dev3, (void **)&blur) == S_OK && blur, "CreateGaussianBlurEffect");
            if (blur) {
                CHECK(((setin_t)VSLOT(blur, 3))(blur, 0, blur, 0) == S_OK, "Blur SetInput(self) == S_OK");
                CHECK(((setf_t)VSLOT(blur, 5))(blur, -1.0f) == S_OK, "Blur SetStandardDeviation(-1.0f) == S_OK");
                CHECK(((setu_t)VSLOT(blur, 6))(blur, 99u) == S_OK, "Blur SetBorderMode(99) == S_OK");
                IUnknown_Release(blur);
            }
            CHECK(((cr_t)VSLOT(dev3, 33))(dev3, (void **)&comp) == S_OK && comp, "CreateCompositeEffect");
            if (comp) {
                CHECK(((setin_t)VSLOT(comp, 3))(comp, 99, NULL, 0) == E_INVALIDARG, "Composite SetInput(99) == E_INVALIDARG");
                IUnknown_Release(comp);
            }
            IUnknown_Release(dev3);
        }
        FreeLibrary(h_dcomp);
    }

    HMODULE h_d2d = LoadLibraryA("d2d1.dll");
    CHECK(h_d2d != NULL, "load d2d1.dll");
    if (h_d2d) {
        typedef HRESULT (WINAPI *cf_t)(UINT, REFIID, const void *, void **);
        typedef HRESULT (WINAPI *cd_t)(void *, const void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *cd7_t)(void *, void *, void **);
        cf_t pCF = (cf_t)(void *)GetProcAddress(h_d2d, "D2D1CreateFactory");
        cd_t pCD = (cd_t)(void *)GetProcAddress(h_d2d, "D2D1CreateDevice");
        void *d = NULL;
        CHECK(pCD && pCD(NULL, NULL, &d) == E_INVALIDARG && !d, "D2D1CreateDevice(NULL) == E_INVALIDARG");
        IUnknown *f8 = NULL, *f8_mt = NULL;
        CHECK(pCF && pCF(0, &kIID_ID2D1F8, NULL, (void **)&f8) == S_OK && f8, "D2D1CreateFactory(Factory8)");
        if (f8) {
            void *dev7 = NULL;
            EXPECT_AV(((cd7_t)VSLOT(f8, 33))(f8, NULL, &dev7), "ID2D1Factory8::CreateDevice7(NULL)");
            IUnknown_Release(f8);
        }
        /* Multi-threaded factory: SEH/VEH unwind from CreateDevice7(NULL) must not deadlock FLock. */
        CHECK(pCF && pCF(1, &kIID_ID2D1F8, NULL, (void **)&f8_mt) == S_OK && f8_mt, "D2D1CreateFactory(Factory8 MT)");
        if (f8_mt) {
            typedef HRESULT (STDMETHODCALLTYPE *chrt_t)(void *, const void *, const void *, void **);
            void *dev7 = NULL, *rt = NULL;
            EXPECT_AV(((cd7_t)VSLOT(f8_mt, 33))(f8_mt, NULL, &dev7), "ID2D1Factory8(MT)::CreateDevice7(NULL)");
            CHECK(((chrt_t)VSLOT(f8_mt, 14))(f8_mt, NULL, NULL, &rt) == E_INVALIDARG && !rt,
                  "ID2D1Factory8(MT) reusable after CreateDevice7(NULL) AV (no FLock deadlock)");
            IUnknown_Release(f8_mt);
        }
        FreeLibrary(h_d2d);
    }

    HMODULE h_dxva2 = LoadLibraryA("dxva2.dll");
    CHECK(h_dxva2 != NULL, "load dxva2.dll");
    if (h_dxva2) {
        typedef HRESULT (WINAPI *cvs_t)(void *, REFIID, void **);
        cvs_t pCVS = (cvs_t)(void *)GetProcAddress(h_dxva2, "DXVA2CreateVideoService");
        void *vs = NULL;
        CHECK(pCVS != NULL, "DXVA2CreateVideoService export");
        if (pCVS) EXPECT_AV(pCVS(NULL, &IID_IUnknown, &vs), "DXVA2CreateVideoService(NULL)");
        FreeLibrary(h_dxva2);
    }
}

static void test_hnetcfg_shdocvw_dispex_actx(void)
{
    /* HNetCfg rule IDispatch round-trip + DllGetClassObject split */
    IDispatch *rule = NULL;
    CHECK(CoCreateInstance(&kCLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&rule) == S_OK && rule,
          "CoCreateInstance(CLSID_NetFwRule)");
    if (rule) {
        LPOLESTR nm = (LPOLESTR)L"Name";
        DISPID id = DISPID_UNKNOWN;
        CHECK(IDispatch_GetIDsOfNames(rule, &GUID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id) == S_OK && id != DISPID_UNKNOWN,
              "FwRule GetIDsOfNames(Name)");
        CHECK(IDispatch_GetIDsOfNames(rule, &GUID_NULL, &nm, 0x40000001u, LOCALE_USER_DEFAULT, &id) == E_INVALIDARG,
              "FwRule GetIDsOfNames(overflow)");
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"W1203Rule");
        DISPID put_id = DISPID_PROPERTYPUT;
        DISPPARAMS dp_put = { &arg, &put_id, 1, 1 };
        DISPPARAMS dp_get = { NULL, NULL, 0, 0 };
        CHECK(IDispatch_Invoke(rule, id, &GUID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL) == S_OK,
              "FwRule Invoke(PUT Name)");
        VariantClear(&arg);
        CHECK(IDispatch_Invoke(rule, id, &GUID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp_get, &res, NULL, NULL) == S_OK &&
              res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"W1203Rule") == 0,
              "FwRule Invoke(GET Name) round-trip");
        VariantClear(&res);
        IDispatch_Release(rule);
    }
    HMODULE h_hnet = LoadLibraryA("hnetcfg.dll");
    if (h_hnet) {
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        gco_t gco = (gco_t)(void *)GetProcAddress(h_hnet, "DllGetClassObject");
        void *cf = NULL;
        CHECK(gco && gco(&kCLSID_NetFwPolicy2, &IID_IClassFactory, &cf) == CLASS_E_CLASSNOTAVAILABLE && !cf, "hnetcfg!GCO(Policy2)");
        CHECK(gco && gco(&kCLSID_NetFwMgr, &IID_IClassFactory, &cf) == CLASS_E_CLASSNOTAVAILABLE && !cf, "hnetcfg!GCO(FwMgr)");
        FreeLibrary(h_hnet);
    }

    /* dispex.dll + actxprxy.dll */
    const char *proxy_dlls[2] = { "dispex.dll", "actxprxy.dll" };
    for (int i = 0; i < 2; i++) {
        HMODULE m = LoadLibraryA(proxy_dlls[i]);
        CHECK(m != NULL, "load %s", proxy_dlls[i]);
        if (m) {
            typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
            typedef HRESULT (WINAPI *can_t)(void);
            gco_t gco = (gco_t)(void *)GetProcAddress(m, "DllGetClassObject");
            can_t can = (can_t)(void *)GetProcAddress(m, "DllCanUnloadNow");
            void *cf = NULL;
            CHECK(gco && gco(&kBogus, &IID_IClassFactory, &cf) == CLASS_E_CLASSNOTAVAILABLE && !cf, "%s!GCO(bogus)", proxy_dlls[i]);
            CHECK(can && (can() == S_OK || can() == S_FALSE), "%s!DllCanUnloadNow", proxy_dlls[i]);
            FreeLibrary(m);
        }
    }

    /* shdocvw: CUrlHistory + DllGetClassObject(InternetShortcut) == 0x80070002 */
    IUnknown *uh = NULL;
    CHECK(CoCreateInstance(&kCLSID_CUrlHistory, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&uh) == S_OK && uh,
          "CoCreateInstance(CLSID_CUrlHistory)");
    if (uh) {
        void *q = NULL;
        CHECK(IUnknown_QueryInterface(uh, &kIID_IUrlHistoryStg2, &q) == S_OK && q, "CUrlHistory QI IUrlHistoryStg2");
        if (q) IUnknown_Release((IUnknown *)q);
        CHECK(IUnknown_QueryInterface(uh, &IID_IDispatch, &q) == E_NOINTERFACE, "CUrlHistory no IDispatch");
        IUnknown_Release(uh);
    }
    HMODULE h_sh = LoadLibraryA("shdocvw.dll");
    if (h_sh) {
        typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
        gco_t gco = (gco_t)(void *)GetProcAddress(h_sh, "DllGetClassObject");
        void *cf = NULL;
        CHECK(gco && gco(&kCLSID_InetShortcut, &IID_IClassFactory, &cf) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !cf,
              "shdocvw!GCO(InternetShortcut) == 0x80070002");
        FreeLibrary(h_sh);
    }
}

static void test_mlang_loc_pda_wu_devobj_xinput_sync_cm(void)
{
    /* mlang IMultiLanguage2 */
    IUnknown *ml2 = NULL;
    CHECK(CoCreateInstance(&kCLSID_MultiLang, NULL, CLSCTX_INPROC_SERVER, &kIID_IMultiLang2, (void **)&ml2) == S_OK && ml2,
          "CoCreateInstance(IMultiLanguage2)");
    if (ml2) {
        typedef HRESULT (STDMETHODCALLTYPE *ncp_t)(void *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fam_t)(void *, UINT, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *tou_t)(void *, DWORD *, DWORD, CHAR *, UINT *, WCHAR *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *fru_t)(void *, DWORD *, DWORD, WCHAR *, UINT *, CHAR *, UINT *);
        typedef HRESULT (STDMETHODCALLTYPE *grfc_t)(void *, LCID, BSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *glcid_t)(void *, LCID *, BSTR);
        UINT ncp = 0, fam = 0;
        CHECK(((ncp_t)VSLOT(ml2, 3))(ml2, &ncp) == S_OK && ncp > 10, "mlang GetNumberOfCodePageInfo");
        CHECK(((fam_t)VSLOT(ml2, 5))(ml2, 1252, &fam) == S_OK && fam == 1252, "mlang GetFamilyCodePage(1252)");
        DWORD mode = 0;
        CHAR src[] = "TitaniaW21", abuf[32] = { 0 };
        WCHAR wbuf[32] = { 0 };
        UINT slen = 10, wlen = 32, alen = 32;
        CHECK(((tou_t)VSLOT(ml2, 10))(ml2, &mode, 65001, src, &slen, wbuf, &wlen) == S_OK && wlen == 10, "mlang ToUnicode");
        mode = 0;
        CHECK(((fru_t)VSLOT(ml2, 11))(ml2, &mode, 65001, wbuf, &wlen, abuf, &alen) == S_OK && alen == 10 && memcmp(abuf, src, 10) == 0,
              "mlang FromUnicode round-trip");
        BSTR rfc = NULL; LCID lcid = 0;
        CHECK(((grfc_t)VSLOT(ml2, 13))(ml2, 0x0409, &rfc) == S_OK && rfc != NULL, "mlang GetRfc1766FromLcid");
        CHECK(rfc && ((glcid_t)VSLOT(ml2, 14))(ml2, &lcid, rfc) == S_OK && lcid == 0x0409, "mlang GetLcidFromRfc1766");
        if (rfc) SysFreeString(rfc);
        IUnknown_Release(ml2);
    }

    /* locationapi + portabledeviceapi */
    HMODULE h_loc = LoadLibraryA("locationapi.dll");
    HMODULE h_pda = LoadLibraryA("portabledeviceapi.dll");
    CHECK(h_loc != NULL && h_pda != NULL, "load locationapi & portabledeviceapi");
    IUnknown *loc = NULL, *pda = NULL;
    CHECK(CoCreateInstance(&kCLSID_Location, NULL, CLSCTX_INPROC_SERVER, &kIID_ILocation, (void **)&loc) == S_OK && loc, "CLSID_Location");
    CHECK(CoCreateInstance(&kCLSID_PdaMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IPdaMgr, (void **)&pda) == S_OK && pda, "CLSID_PortableDeviceMgr");
    if (loc) IUnknown_Release(loc);
    if (pda) IUnknown_Release(pda);
    if (h_loc) FreeLibrary(h_loc);
    if (h_pda) FreeLibrary(h_pda);

    /* wuapi CLSID_StringCollection */
    IUnknown *sc = NULL;
    CHECK(CoCreateInstance(&kCLSID_WuStrColl, NULL, CLSCTX_INPROC_SERVER, &kIID_IWuStrColl, (void **)&sc) == S_OK && sc, "CLSID_StringCollection");
    if (sc) {
        typedef HRESULT (STDMETHODCALLTYPE *add_t)(void *, BSTR, LONG *);
        typedef HRESULT (STDMETHODCALLTYPE *cnt_t)(void *, LONG *);
        typedef HRESULT (STDMETHODCALLTYPE *get_t)(void *, LONG, BSTR *);
        BSTR s = SysAllocString(L"item0"), got = NULL;
        LONG idx = -1, cnt = -1;
        CHECK(((add_t)VSLOT(sc, 12))(sc, s, &idx) == S_OK && idx == 0, "IStringCollection::Add");
        CHECK(((cnt_t)VSLOT(sc, 10))(sc, &cnt) == S_OK && cnt == 1, "IStringCollection::get_Count");
        CHECK(((get_t)VSLOT(sc, 7))(sc, 0, &got) == S_OK && got && wcscmp(got, L"item0") == 0, "IStringCollection::get_Item");
        if (got) SysFreeString(got);
        SysFreeString(s);
        IUnknown_Release(sc);
    }

    /* devobj.dll */
    HMODULE h_dev = LoadLibraryA("devobj.dll");
    CHECK(h_dev != NULL, "load devobj.dll");
    if (h_dev) {
        typedef HANDLE (WINAPI *cr_t)(const GUID *, HWND, PCWSTR, PCWSTR, PVOID);
        typedef BOOL   (WINAPI *ds_t)(HANDLE);
        cr_t pCr = (cr_t)(void *)GetProcAddress(h_dev, "DevObjCreateDeviceInfoList");
        ds_t pDs = (ds_t)(void *)GetProcAddress(h_dev, "DevObjDestroyDeviceInfoList");
        HANDLE h = pCr ? pCr(NULL, NULL, NULL, NULL, NULL) : INVALID_HANDLE_VALUE;
        CHECK(h != NULL && h != INVALID_HANDLE_VALUE, "DevObjCreateDeviceInfoList");
        CHECK(pDs && pDs(h) == TRUE, "DevObjDestroyDeviceInfoList");
        CHECK(pDs && pDs(h) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "DevObjDestroyDeviceInfoList double-free");
        FreeLibrary(h_dev);
    }

    /* xinputuap.dll */
    HMODULE h_xu = LoadLibraryA("xinputuap.dll");
    CHECK(h_xu != NULL, "load xinputuap.dll");
    if (h_xu) {
        typedef DWORD (WINAPI *xgs_t)(DWORD, void *);
        xgs_t fn = (xgs_t)(void *)GetProcAddress(h_xu, "XInputGetState");
        BYTE st[16] = { 0 };
        CHECK(fn && fn(0, st) == ERROR_DEVICE_NOT_CONNECTED && fn(4, st) == ERROR_BAD_ARGUMENTS, "xinputuap!XInputGetState");
        FreeLibrary(h_xu);
    }

    /* synchronization.dll absent on Win11 */
    CHECK(LoadLibraryA("synchronization.dll") == NULL, "synchronization.dll absent on Win11");

    /* coremessaging async shutdown + RPC_E_WRONG_THREAD */
    HMODULE h_cm = LoadLibraryA("coremessaging.dll");
    CHECK(h_cm != NULL, "load coremessaging.dll");
    if (h_cm) {
        typedef struct { DWORD dwSize; int threadType; int apartmentType; } DQC_OPT;
        typedef HRESULT (WINAPI *cdqc_t)(DQC_OPT, void **);
        typedef HRESULT (STDMETHODCALLTYPE *shut_t)(void *, void **);
        cdqc_t pCDQC = (cdqc_t)(void *)GetProcAddress(h_cm, "CreateDispatcherQueueController");
        DQC_OPT opt = { sizeof(DQC_OPT), 2, 0 };
        void *dqc1 = NULL, *dqc2 = NULL, *act = NULL;
        CHECK(pCDQC && pCDQC(opt, &dqc1) == S_OK && dqc1, "CreateDispatcherQueueController #1");
        if (dqc1) {
            CHECK(((shut_t)VSLOT(dqc1, 7))(dqc1, &act) == S_OK && act, "ShutdownQueueAsync");
            if (act) IUnknown_Release((IUnknown *)act);
            IUnknown_Release((IUnknown *)dqc1);
            /* Without pumping messages, queue is still shutting down -> RPC_E_WRONG_THREAD */
            CHECK(pCDQC(opt, &dqc2) == (HRESULT)0x8001010E && !dqc2, "CreateDispatcherQueueController unpumped -> RPC_E_WRONG_THREAD");
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
            /* After pumping messages, re-creation succeeds */
            CHECK(pCDQC(opt, &dqc2) == S_OK && dqc2, "CreateDispatcherQueueController after pump -> S_OK");
            if (dqc2) IUnknown_Release((IUnknown *)dqc2);
        }
        FreeLibrary(h_cm);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, w1203_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_bits_and_arch_dlls();
    test_dcomp_d2d_dxva2();
    test_hnetcfg_shdocvw_dispex_actx();
    test_mlang_loc_pda_wu_devobj_xinput_sync_cm();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "WAVE_1203 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1203 OK (%d checks)\n", g_pass);
    return 0;
}
