/*
 * Regression test for H44-PRF-04 Wave 1 (cold WINAPI COM/WinRT Release() deleters
 * across 11 COM/WinRT TUs + windows_storage ws_get_iids/ws_get_trust_level cleanup):
 *   - Exercises AddRef/Release hot non-zero decrement loops, tear-off forwarding,
 *     and final 1->0 destruction across:
 *       1. propsys.cpp (PSCreateMemoryPropertyStore + INamedPropertyStore)
 *       2. windows_storage.cpp (InMemoryRandomAccessStream + GetIids/GetTrustLevel + E_POINTER)
 *       3. winrt_classes_ext.cpp (PropertySet, XmlDocument singleton + XmlDomNodeImpl)
 *       4. p2_launcher_ui_classes.cpp (EasClientDeviceInformation singleton + private-dtor instance)
 *       5. p123_com_classes.cpp (SharedPropertyGroupManager & DispenserManager lock-free cur>1 CAS + 1->0 cold release + singleton recreation)
 *       6. dmusic.cpp (DirectMusicPerformance destroy_cold + DirectMusicAudioPath)
 *       7. combase_winrt_co_ext.cpp (GetCatalogHelper)
 *       8. p4_satellites.cpp (IMimeMessage + WiaDevMgr)
 *       9. mshtml_dom.cpp & mshtml_location.cpp (HTMLDocument -> parentWindow, location, createElement)
 *      10. mf_dxva_ifaces.cpp (MFCreateMediaSession -> MFGetService quality manager / workqueue)
 *   - Verifies x64 XMM6-15 non-volatile register preservation across all hot Release() & teardown calls.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef void *MY_HSTRING;
typedef struct MyInspectableVtbl {
    HRESULT (WINAPI *QueryInterface)(void *This, REFIID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *GetIids)(void *This, ULONG *iidCount, GUID **iids);
    HRESULT (WINAPI *GetRuntimeClassName)(void *This, MY_HSTRING *className);
    HRESULT (WINAPI *GetTrustLevel)(void *This, int *trustLevel);
} MyInspectableVtbl;
typedef struct MyInspectable { const MyInspectableVtbl *lpVtbl; } MyInspectable;

typedef struct MyFactoryVtbl {
    MyInspectableVtbl base;
    HRESULT (WINAPI *ActivateInstance)(void *This, MyInspectable **instance);
} MyFactoryVtbl;
typedef struct MyFactory { const MyFactoryVtbl *lpVtbl; } MyFactory;

typedef HRESULT (WINAPI *PFN_WindowsCreateString)(LPCWSTR, UINT32, MY_HSTRING *);
typedef HRESULT (WINAPI *PFN_WindowsDeleteString)(MY_HSTRING);
typedef HRESULT (WINAPI *PFN_RoGetActivationFactory)(MY_HSTRING, REFIID, void **);
typedef HRESULT (WINAPI *PFN_GetCatalogHelper)(REFIID, void **);
typedef HRESULT (WINAPI *PFN_PSCreateMemoryPropertyStore)(REFIID, void **);
typedef HRESULT (WINAPI *PFN_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *PFN_MFShutdown)(void);
typedef HRESULT (WINAPI *PFN_MFCreateMediaSession)(void *, IUnknown **);
typedef HRESULT (WINAPI *PFN_MFGetService)(IUnknown *, REFGUID, REFIID, void **);

static const GUID kIID_IInspectable       = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPropertyStore     = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID kIID_INamedPropStore    = { 0x71604B0F, 0x97B0, 0x4764, { 0x85,0x77,0x2F,0x13,0xE9,0x8A,0x14,0x22 } };
static const GUID kIID_IInputStream       = { 0x905A0FE2, 0xBC53, 0x11DF, { 0x8C,0x49,0x00,0x1E,0x4F,0xC6,0x86,0xDA } };
static const GUID kCLSID_DispenserMgr     = { 0xECABB0C0, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };
static const GUID kCLSID_SpmMgr           = { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E,0x66,0x00,0xAA,0x00,0xA3,0xF4,0x64 } };
static const GUID kCLSID_DMDirectMusic    = { 0x636B9F10, 0x0C7D, 0x11D1, { 0x95,0xB2,0x00,0x20,0xAF,0xDC,0x74,0x21 } };
static const GUID kCLSID_DMLoader         = { 0xD2AC2892, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID kCLSID_DMPerf           = { 0xD2AC2881, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID kCLSID_DMAudioPath      = { 0xEE0B9CA0, 0xA81E, 0x11D3, { 0x9B,0xD1,0x00,0x80,0xC7,0x15,0x0A,0x74 } };
static const GUID kCLSID_IMimeMessage     = { 0xFD853CE3, 0x7F86, 0x11D0, { 0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4 } };
static const GUID kCLSID_WiaDevMgr        = { 0xA1F4E726, 0x8CF1, 0x11D1, { 0xBF,0x92,0x00,0x60,0x08,0x1E,0xD8,0x11 } };
static const GUID kCLSID_HTMLDocument     = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kMF_WORKQUEUE_SERVICES  = { 0x8E37D489, 0x41E0, 0x413A, { 0x90,0x68,0x28,0x7C,0x88,0x6D,0x8D,0xDA } };
static const GUID kIID_IMFWorkQueueSvc    = { 0x35FE1BB8, 0xA3A9, 0x40FE, { 0xBB,0xEC,0xEB,0x56,0x9C,0x9C,0xCC,0xA3 } };
static const GUID kMF_SESSION_QUAL_MGR    = { 0x1E83D482, 0x1F1C, 0x4571, { 0x84,0x05,0x88,0xF4,0xB2,0x18,0x1F,0x73 } };

/* Exercise hot non-zero AddRef/Release decrements and verify exact refcount progression to 0. */
static void exercise_refcount_cycle(IUnknown *unk, const char *label, int expect_zero)
{
    CHECK(unk != NULL, "%s: null object", label);
    if (!unk) return;
    for (int i = 0; i < 6; i++) {
        ULONG r = IUnknown_AddRef(unk);
        CHECK(r >= 2, "%s: AddRef[%d] returned %lu", label, i, r);
    }
    for (int i = 0; i < 6; i++) {
        ULONG r = IUnknown_Release(unk);
        CHECK(r >= 1, "%s: hot Release[%d] returned %lu", label, i, r);
    }
    ULONG final_r = IUnknown_Release(unk);
    if (expect_zero)
        CHECK(final_r == 0, "%s: final Release returned %lu (expected 0)", label, final_r);
}

static HRESULT winrt_get_factory(HMODULE combase, LPCWSTR cls, MyFactory **out)
{
    PFN_WindowsCreateString pWCS = (PFN_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    PFN_WindowsDeleteString pWDS = (PFN_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    PFN_RoGetActivationFactory pRo = (PFN_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    if (!pWCS || !pWDS || !pRo) return E_FAIL;
    MY_HSTRING hs = NULL;
    HRESULT hr = pWCS(cls, (UINT32)wcslen(cls), &hs);
    if (FAILED(hr)) return hr;
    hr = pRo(hs, &kIID_IActivationFactory, (void **)out);
    pWDS(hs);
    return hr;
}

static void exercise_all_wave1_subsystems(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    HMODULE propsys = LoadLibraryA("propsys.dll");
    CHECK(combase != NULL && propsys != NULL, "LoadLibrary combase/propsys failed");
    if (!combase || !propsys) return;

    /* 1. propsys.cpp: MemoryPropertyStore + INamedPropertyStore tear-off */
    PFN_PSCreateMemoryPropertyStore pPS = (PFN_PSCreateMemoryPropertyStore)GetProcAddress(propsys, "PSCreateMemoryPropertyStore");
    CHECK(pPS != NULL, "PSCreateMemoryPropertyStore missing");
    if (pPS) {
        IUnknown *ps = NULL, *nps = NULL;
        HRESULT hr = pPS(&kIID_IPropertyStore, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps, "PSCreateMemoryPropertyStore failed: 0x%08lx", hr);
        if (ps) {
            hr = IUnknown_QueryInterface(ps, &kIID_INamedPropStore, (void **)&nps);
            CHECK(SUCCEEDED(hr) && nps, "QI INamedPropertyStore failed: 0x%08lx", hr);
            if (nps) {
                ULONG r = IUnknown_AddRef(nps);
                CHECK(r == 3, "nps AddRef=%lu", r);
                r = IUnknown_Release(nps);
                CHECK(r == 2, "nps hot Release=%lu", r);
                r = IUnknown_Release(nps);
                CHECK(r == 1, "nps Release=%lu", r);
            }
            exercise_refcount_cycle(ps, "MemoryPropertyStore", 1);
        }
    }

    /* 2. windows_storage.cpp: InMemoryRandomAccessStream + GetIids/GetTrustLevel + tear-off */
    {
        MyFactory *fac = NULL;
        HRESULT hr = winrt_get_factory(combase, L"Windows.Storage.Streams.InMemoryRandomAccessStream", &fac);
        CHECK(SUCCEEDED(hr) && fac, "InMemoryRandomAccessStream factory failed: 0x%08lx", hr);
        if (fac) {
            MyInspectable *inst = NULL;
            hr = fac->lpVtbl->ActivateInstance(fac, &inst);
            CHECK(SUCCEEDED(hr) && inst, "InMemoryRandomAccessStream ActivateInstance failed: 0x%08lx", hr);
            if (inst) {
                /* Verify GetIids (direct tt_winrt_iids) & GetTrustLevel (WINAPI ws_get_trust_level) */
                ULONG cnt = 99;
                GUID *iids = NULL;
                CHECK(inst->lpVtbl->GetIids(inst, NULL, &iids) == E_POINTER, "GetIids(NULL, &iids)");
                CHECK(inst->lpVtbl->GetIids(inst, &cnt, NULL) == E_POINTER, "GetIids(&cnt, NULL)");
                hr = inst->lpVtbl->GetIids(inst, &cnt, &iids);
                CHECK(SUCCEEDED(hr) && cnt >= 1 && iids != NULL, "GetIids failed: hr=0x%08lx cnt=%lu", hr, cnt);
                if (iids) CoTaskMemFree(iids);

                int tl = -1;
                CHECK(inst->lpVtbl->GetTrustLevel(inst, NULL) == E_POINTER, "GetTrustLevel(NULL)");
                hr = inst->lpVtbl->GetTrustLevel(inst, &tl);
                CHECK(SUCCEEDED(hr) && tl == 0, "GetTrustLevel failed: hr=0x%08lx tl=%d", hr, tl);

                /* Tear-off AddRef/Release forwarding */
                IUnknown *in_s = NULL;
                hr = inst->lpVtbl->QueryInterface(inst, &kIID_IInputStream, (void **)&in_s);
                CHECK(SUCCEEDED(hr) && in_s, "QI IInputStream failed: 0x%08lx", hr);
                if (in_s) {
                    CHECK(IUnknown_AddRef(in_s) == 3, "IInputStream AddRef");
                    CHECK(IUnknown_Release(in_s) == 2, "IInputStream hot Release");
                    CHECK(IUnknown_Release(in_s) == 1, "IInputStream Release");
                }
                exercise_refcount_cycle((IUnknown *)inst, "InMemoryRandomAccessStream", 1);
            }
            exercise_refcount_cycle((IUnknown *)fac, "InMemoryRandomAccessStreamFactory", 0);
        }
    }

    /* 3. winrt_classes_ext.cpp: PropertySet + XmlDocument singleton & XmlDomNodeImpl */
    {
        MyFactory *fac = NULL;
        HRESULT hr = winrt_get_factory(combase, L"Windows.Foundation.Collections.PropertySet", &fac);
        CHECK(SUCCEEDED(hr) && fac, "PropertySet factory failed: 0x%08lx", hr);
        if (fac) {
            MyInspectable *inst = NULL;
            hr = fac->lpVtbl->ActivateInstance(fac, &inst);
            CHECK(SUCCEEDED(hr) && inst, "PropertySet ActivateInstance failed: 0x%08lx", hr);
            if (inst) exercise_refcount_cycle((IUnknown *)inst, "PropertySet", 1);
            exercise_refcount_cycle((IUnknown *)fac, "PropertySetFactory", 1);
        }

        fac = NULL;
        hr = winrt_get_factory(combase, L"Windows.Data.Xml.Dom.XmlDocument", &fac);
        CHECK(SUCCEEDED(hr) && fac, "XmlDocument factory failed: 0x%08lx", hr);
        if (fac) {
            MyInspectable *doc = NULL;
            hr = fac->lpVtbl->ActivateInstance(fac, &doc);
            CHECK(SUCCEEDED(hr) && doc, "XmlDocument ActivateInstance failed: 0x%08lx", hr);
            if (doc) exercise_refcount_cycle((IUnknown *)doc, "XmlDomNodeImpl", 1);
            /* Singleton factory stays >= 1 */
            exercise_refcount_cycle((IUnknown *)fac, "XmlDocumentFactory(singleton)", 0);
        }
    }

    /* 4. p2_launcher_ui_classes.cpp: EasClientDeviceInformation (singleton factory + private-dtor instance) */
    {
        MyFactory *fac = NULL;
        HRESULT hr = winrt_get_factory(combase, L"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation", &fac);
        CHECK(SUCCEEDED(hr) && fac, "EasClientDeviceInformation factory failed: 0x%08lx", hr);
        if (fac) {
            MyInspectable *inst = NULL;
            hr = fac->lpVtbl->ActivateInstance(fac, &inst);
            CHECK(SUCCEEDED(hr) && inst, "EasClientDeviceInformation ActivateInstance failed: 0x%08lx", hr);
            if (inst) exercise_refcount_cycle((IUnknown *)inst, "EasClientDeviceInformationImpl", 1);
            exercise_refcount_cycle((IUnknown *)fac, "EasClientDeviceInformationFactory(singleton)", 0);
        }
    }

    /* 5. p123_com_classes.cpp: SharedPropertyGroupManager & DispenserManager lock-free cur>1 CAS + 1->0 cold release */
    {
        const GUID *clsids[2] = { &kCLSID_SpmMgr, &kCLSID_DispenserMgr };
        const char *names[2]  = { "SharedPropertyGroupManager", "DispenserManager" };
        for (int k = 0; k < 2; k++) {
            IUnknown *a = NULL, *b = NULL, *c = NULL;
            HRESULT hr1 = CoCreateInstance(clsids[k], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&a);
            HRESULT hr2 = CoCreateInstance(clsids[k], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&b);
            CHECK(SUCCEEDED(hr1) && a && SUCCEEDED(hr2) && b, "%s CoCreateInstance failed: 0x%08lx / 0x%08lx", names[k], hr1, hr2);
            if (a && b) {
                CHECK(a == b, "%s expected singleton identity", names[k]);
                CHECK(IUnknown_AddRef(a) == 3, "%s AddRef->3", names[k]);
                CHECK(IUnknown_AddRef(a) == 4, "%s AddRef->4", names[k]);
                /* Lock-free cur > 1 CAS hot path: 4 -> 3 -> 2 -> 1 */
                CHECK(IUnknown_Release(a) == 3, "%s CAS Release 4->3", names[k]);
                CHECK(IUnknown_Release(b) == 2, "%s CAS Release 3->2", names[k]);
                CHECK(IUnknown_Release(a) == 1, "%s CAS Release 2->1", names[k]);
                /* 1 -> 0 cold path clearing singleton pointer + deleting */
                CHECK(IUnknown_Release(a) == 0, "%s cold Release 1->0", names[k]);
                /* Recreate singleton cleanly after 1->0 teardown */
                HRESULT hr3 = CoCreateInstance(clsids[k], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&c);
                CHECK(SUCCEEDED(hr3) && c, "%s recreate failed: 0x%08lx", names[k], hr3);
                if (c) exercise_refcount_cycle(c, names[k], 1);
            }
        }
    }

    /* 6. dmusic.cpp: DirectMusic + DirectMusicLoader (x64+i386) + Performance/AudioPath (i386 dmime) */
    {
        IUnknown *dm = NULL, *ldr = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_DMDirectMusic, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dm);
        CHECK(SUCCEEDED(hr) && dm, "DirectMusic failed: 0x%08lx", hr);
        if (dm) exercise_refcount_cycle(dm, "DirectMusicObj", 1);

        hr = CoCreateInstance(&kCLSID_DMLoader, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&ldr);
        CHECK(SUCCEEDED(hr) && ldr, "DirectMusicLoader failed: 0x%08lx", hr);
        if (ldr) exercise_refcount_cycle(ldr, "DirectMusicLoaderObj", 1);

#ifndef _WIN64
        IUnknown *perf = NULL, *ap = NULL;
        hr = CoCreateInstance(&kCLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&perf);
        CHECK(SUCCEEDED(hr) && perf, "DirectMusicPerformance failed: 0x%08lx", hr);
        if (perf) exercise_refcount_cycle(perf, "DirectMusicPerformanceObj", 1);

        hr = CoCreateInstance(&kCLSID_DMAudioPath, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&ap);
        CHECK(SUCCEEDED(hr) && ap, "DirectMusicAudioPath failed: 0x%08lx", hr);
        if (ap) exercise_refcount_cycle(ap, "DirectMusicAudioPathObj", 1);
#endif
    }

    /* 7. combase_winrt_co_ext.cpp: GetCatalogHelper */
    {
        PFN_GetCatalogHelper pCat = (PFN_GetCatalogHelper)GetProcAddress(combase, "GetCatalogHelper");
        CHECK(pCat != NULL, "GetCatalogHelper missing");
        if (pCat) {
            IUnknown *cat = NULL;
            HRESULT hr = pCat(&IID_IUnknown, (void **)&cat);
            CHECK(SUCCEEDED(hr) && cat, "GetCatalogHelper failed: 0x%08lx", hr);
            if (cat) exercise_refcount_cycle(cat, "CatalogHelperImpl", 1);
        }
    }

    /* 8. p4_satellites.cpp: IMimeMessage + WiaDevMgr */
    {
        IUnknown *mm = NULL, *wia = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_IMimeMessage, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&mm);
        CHECK(SUCCEEDED(hr) && mm, "IMimeMessage failed: 0x%08lx", hr);
        if (mm) exercise_refcount_cycle(mm, "MimeMessageImpl", 1);

        hr = CoCreateInstance(&kCLSID_WiaDevMgr, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&wia);
        CHECK(SUCCEEDED(hr) && wia, "WiaDevMgr failed: 0x%08lx", hr);
        if (wia) exercise_refcount_cycle(wia, "WiaDevMgrImpl", 1);
    }

    /* 9. mshtml_dom.cpp & mshtml_location.cpp: HTMLDocument -> parentWindow, location, createElement */
    {
        IDispatch *doc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
        CHECK(SUCCEEDED(hr) && doc, "HTMLDocument failed: 0x%08lx", hr);
        if (doc) {
            /* parentWindow -> HtmlWindowObj (mshtml_location.cpp destroy_cold) */
            LPOLESTR nm_pw = (LPOLESTR)L"parentWindow";
            DISPID did = DISPID_UNKNOWN;
            hr = IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_pw, 1, LOCALE_USER_DEFAULT, &did);
            if (SUCCEEDED(hr)) {
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT v; VariantInit(&v);
                hr = IDispatch_Invoke(doc, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, &v, NULL, NULL);
                CHECK(SUCCEEDED(hr) && V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v), "get parentWindow failed: 0x%08lx vt=%u", hr, V_VT(&v));
                if (V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v)) {
                    IDispatch *win = V_DISPATCH(&v);
                    /* location -> HtmlLocationObj (private-dtor destroy_cold) */
                    LPOLESTR nm_loc = (LPOLESTR)L"location";
                    DISPID ldid = DISPID_UNKNOWN;
                    if (SUCCEEDED(IDispatch_GetIDsOfNames(win, &IID_NULL, &nm_loc, 1, LOCALE_USER_DEFAULT, &ldid))) {
                        VARIANT lv; VariantInit(&lv);
                        if (SUCCEEDED(IDispatch_Invoke(win, ldid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, &lv, NULL, NULL)) &&
                            V_VT(&lv) == VT_DISPATCH && V_DISPATCH(&lv)) {
                            exercise_refcount_cycle((IUnknown *)V_DISPATCH(&lv), "HtmlLocationObj", 0);
                        }
                    }
                    exercise_refcount_cycle((IUnknown *)win, "HtmlWindowObj", 0);
                }
            }
            /* createElement("div") -> DomNode (mshtml_dom.cpp destroy_node_iterative) */
            LPOLESTR nm_ce = (LPOLESTR)L"createElement";
            DISPID cdid = DISPID_UNKNOWN;
            if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_ce, 1, LOCALE_USER_DEFAULT, &cdid))) {
                VARIANT arg; VariantInit(&arg);
                V_VT(&arg) = VT_BSTR;
                V_BSTR(&arg) = SysAllocString(L"div");
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                VARIANT elem; VariantInit(&elem);
                hr = IDispatch_Invoke(doc, cdid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &elem, NULL, NULL);
                SysFreeString(V_BSTR(&arg));
                CHECK(SUCCEEDED(hr) && V_VT(&elem) == VT_DISPATCH && V_DISPATCH(&elem), "createElement failed: 0x%08lx", hr);
                if (V_VT(&elem) == VT_DISPATCH && V_DISPATCH(&elem))
                    exercise_refcount_cycle((IUnknown *)V_DISPATCH(&elem), "DomNode", 1);
            }
            exercise_refcount_cycle((IUnknown *)doc, "HTMLDocument", 1);
        }
    }

    /* 10. mf_dxva_ifaces.cpp: MFCreateMediaSession -> MFGetService(WORKQUEUE_SERVICES / QUALITY_MANAGER) */
    {
        HMODULE mfplat = LoadLibraryA("mfplat.dll");
        HMODULE mf = LoadLibraryA("mf.dll");
        if (mfplat && mf) {
            PFN_MFStartup pStart = (PFN_MFStartup)GetProcAddress(mfplat, "MFStartup");
            PFN_MFShutdown pStop = (PFN_MFShutdown)GetProcAddress(mfplat, "MFShutdown");
            PFN_MFCreateMediaSession pSess = (PFN_MFCreateMediaSession)GetProcAddress(mf, "MFCreateMediaSession");
            PFN_MFGetService pGetSvc = (PFN_MFGetService)GetProcAddress(mf, "MFGetService");
            if (pStart && pStop && pSess && pGetSvc && SUCCEEDED(pStart(0x00020070, 0))) {
                IUnknown *sess = NULL;
                HRESULT hr = pSess(NULL, &sess);
                CHECK(SUCCEEDED(hr) && sess, "MFCreateMediaSession failed: 0x%08lx", hr);
                if (sess) {
                    IUnknown *wq = NULL, *qm = NULL;
                    hr = pGetSvc(sess, &kMF_WORKQUEUE_SERVICES, &kIID_IMFWorkQueueSvc, (void **)&wq);
                    if (SUCCEEDED(hr) && wq) exercise_refcount_cycle(wq, "MFWorkQueueServices", 0);
                    hr = pGetSvc(sess, &kMF_SESSION_QUAL_MGR, &IID_IUnknown, (void **)&qm);
                    if (SUCCEEDED(hr) && qm) exercise_refcount_cycle(qm, "MFQualityAdvise(AggCom)", 0);
                    exercise_refcount_cycle(sess, "MFMediaSession", 1);
                }
                pStop();
            }
        }
        if (mf) FreeLibrary(mf);
        if (mfplat) FreeLibrary(mfplat);
    }

    FreeLibrary(propsys);
    FreeLibrary(combase);
}

#ifdef _WIN64
__attribute__((noinline))
static void test_xmm6_15_preserved(void)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++)
        before[i] = 0xC3C3000000000000ULL | (uint64_t)(i + 1) * 0x010203040506ULL;
    __asm__ volatile(
        "movups 0x00(%0), %%xmm6\n\t"
        "movups 0x10(%0), %%xmm7\n\t"
        "movups 0x20(%0), %%xmm8\n\t"
        "movups 0x30(%0), %%xmm9\n\t"
        "movups 0x40(%0), %%xmm10\n\t"
        "movups 0x50(%0), %%xmm11\n\t"
        "movups 0x60(%0), %%xmm12\n\t"
        "movups 0x70(%0), %%xmm13\n\t"
        "movups 0x80(%0), %%xmm14\n\t"
        "movups 0x90(%0), %%xmm15\n\t"
        : : "r"(before) : "memory");
    exercise_all_wave1_subsystems();
    __asm__ volatile(
        "movups %%xmm6,  0x00(%0)\n\t"
        "movups %%xmm7,  0x10(%0)\n\t"
        "movups %%xmm8,  0x20(%0)\n\t"
        "movups %%xmm9,  0x30(%0)\n\t"
        "movups %%xmm10, 0x40(%0)\n\t"
        "movups %%xmm11, 0x50(%0)\n\t"
        "movups %%xmm12, 0x60(%0)\n\t"
        "movups %%xmm13, 0x70(%0)\n\t"
        "movups %%xmm14, 0x80(%0)\n\t"
        "movups %%xmm15, 0x90(%0)\n\t"
        : : "r"(after) : "memory");
    CHECK(memcmp(before, after, sizeof(before)) == 0, "XMM6-15 clobbered across Wave-1 COM/WinRT Release() calls!");
}
#endif

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", hr);
    if (FAILED(hr)) return 1;

#ifdef _WIN64
    test_xmm6_15_preserved();
#else
    exercise_all_wave1_subsystems();
#endif

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H44_P1_PRF04_REL_W1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H44_P1_PRF04_REL_W1_1440 OK\n");
    return 0;
}
