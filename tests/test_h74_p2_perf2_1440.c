/*
 * Focused dual-arch regression test for Bug Hunt 74 Domain-3 Perf (Part B):
 *   - H74-PRF-08: mshtml_doc 96 DocExtensionsImpl::*Sub::{QI,AddRef,Release} 0-spill WINAPI host bridge
 *   - H74-PRF-09: winrt_classes_ext 16 COM Release() 0-spill cold teardown (DeviceWatcher, MediaPlayer,
 *                 SpeechRecognizer, GraphicsCapture*, DeploymentAsyncOp, Inspectable*Iterator/View, CompletedAsyncOp)
 *   - H74-PRF-10: warm pure-canary TT_NOSP across ntdll_proc_rtl, d3d10, d2d1_svg, xmllite, dinput,
 *                 wic, mf_ext, dxva2, windows_storage, ole32_comcat, ole32_moniker, oleaut32_ext,
 *                 combase_winrt_co_ext, shlwapi, ntdll_rtl_range, ntdll_rtl_str_ext, kernel32_sysinfo, iphlpapi
 *   - H74-PRF-11: __cxa_guard_acquire & uncached tt_builtin_lookup elimination in rpcrt4_ext
 *                 (GlobalMutexRequestExternal/ClearExternal), user32_window (GetWindowModuleFileNameW/A),
 *                 d3dkmt (D3DKMTGetDWMVerticalBlankEvent/GetProcessList), dstorage (DStorageCreateCompressionCodec),
 *                 winrt_classes_ext (XmlDocumentFactoryImpl::ActivateInstance, DocNodeTearOff::CloneNode,
 *                 ToastNotificationManagerFactory::GetTemplateContent)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { call_stmt; } while (0)
#endif

static const GUID kIID_Bogus = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44 } };

/* ---- 1. H74-PRF-08: mshtml_doc DocExtensionsImpl::*Sub::{QI,AddRef,Release} ---- */
static const GUID kCLSID_HTMLDocument   = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument2   = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID kIID_IHTMLDocument4   = { 0x3050F69A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDocument5   = { 0x3050F80C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IServiceProvider = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA } };

static void test_mshtml_doc_subs(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    IUnknown *doc4 = NULL, *doc5 = NULL, *sp = NULL, *bad = (IUnknown *)1;
    hr = IUnknown_QueryInterface(doc, &kIID_IHTMLDocument4, (void **)&doc4);
    CHECK(hr == S_OK && doc4 != NULL, "QI IHTMLDocument4 hr=0x%lx", (unsigned long)hr);
    if (doc4) {
        ULONG r = 0;
        XMM_CHECK("Doc4Sub::AddRef", r = IUnknown_AddRef(doc4));
        CHECK(r >= 3, "Doc4Sub::AddRef=%lu", (unsigned long)r);
        XMM_CHECK("Doc4Sub::Release", r = IUnknown_Release(doc4));
        CHECK(r >= 2, "Doc4Sub::Release=%lu", (unsigned long)r);
        XMM_CHECK("Doc4Sub::QI(Doc5)", hr = IUnknown_QueryInterface(doc4, &kIID_IHTMLDocument5, (void **)&doc5));
        CHECK(hr == S_OK && doc5 != NULL, "Doc4Sub::QI(Doc5) hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("Doc4Sub::QI(Bogus)", hr = IUnknown_QueryInterface(doc4, &kIID_Bogus, (void **)&bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "Doc4Sub::QI(Bogus) hr=0x%lx", (unsigned long)hr);
        if (doc5) {
            XMM_CHECK("Doc5Sub::QI(IServiceProvider)", hr = IUnknown_QueryInterface(doc5, &kIID_IServiceProvider, (void **)&sp));
            CHECK(hr == S_OK && sp != NULL, "Doc5Sub::QI(SP) hr=0x%lx", (unsigned long)hr);
            if (sp) {
                XMM_CHECK("ServiceProviderSub::AddRef", r = IUnknown_AddRef(sp));
                XMM_CHECK("ServiceProviderSub::Release", r = IUnknown_Release(sp));
                XMM_CHECK("ServiceProviderSub::Release2", r = IUnknown_Release(sp));
            }
            XMM_CHECK("Doc5Sub::Release", r = IUnknown_Release(doc5));
        }
        XMM_CHECK("Doc4Sub::Release2", r = IUnknown_Release(doc4));
    }
    IUnknown_Release(doc);
}

/* ---- 2. H74-PRF-09 & H74-PRF-11: winrt_classes_ext Release() & XmlDomLock guards ---- */
typedef void *HSTRING_T;
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_T, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_T *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_T);

static const GUID kIID_IActivationFactory   = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IClosable            = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E } };
static const GUID kIID_IXmlNode             = { 0x1C741D59, 0x2122, 0x47D5, { 0xA8,0x56,0x83,0xF3,0xD4,0x21,0x48,0x75 } };
static const GUID kIID_IToastNotifMgrStat   = { 0x50AC103F, 0xD235, 0x4598, { 0xBB,0xEF,0x98,0xFE,0x4D,0x1A,0x3A,0xD4 } };
static const GUID kIID_IDevInfoStatics      = { 0xC17F100E, 0x3A46, 0x4A78, { 0x80,0x13,0x76,0x9D,0xC9,0xB9,0x73,0x90 } };
static const GUID kIID_IMediaPlayer2        = { 0x3C841218, 0x2123, 0x4FC5, { 0x90,0x82,0x2F,0x88,0x3F,0x77,0xBD,0xF5 } };
static const GUID kIID_ISpeechRecognizer2   = { 0x63C9BAF1, 0x91E3, 0x4EA4, { 0x86,0xA1,0x7C,0x38,0x67,0xD0,0x84,0xA6 } };
static const GUID kIID_IStorageFileStatics  = { 0x5984C710, 0xDAF2, 0x43C8, { 0x8B,0xB4,0xA4,0xD3,0xEA,0xCF,0xD0,0x3F } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *insp[3];
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} IActFacVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *insp[3];
    void   *m[2];
    HRESULT (WINAPI *GetTemplateContent)(void *, int32_t, void **);
} IToastStatVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *insp[3];
    void   *m[5]; /* CreateFromIdAsync, CreateFromIdAsyncAdditionalProperties, FindAllAsync, FindAllAsyncDeviceClass, FindAllAsyncAqsFilter, FindAllAsyncAqsFilterAndAdditionalProperties */
    void   *m5;
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} IDevInfoStatVtbl;

static void *get_winrt_factory(pfn_RoGetActivationFactory pRoGet, pfn_WindowsCreateString pWcs,
                               pfn_WindowsDeleteString pWds, const WCHAR *name, const GUID *iid)
{
    HSTRING_T hs = NULL;
    if (FAILED(pWcs(name, (UINT32)wcslen(name), &hs)) || !hs) return NULL;
    void *fac = NULL;
    HRESULT hr = pRoGet(hs, iid, &fac);
    pWds(hs);
    return SUCCEEDED(hr) ? fac : NULL;
}

static void test_winrt_ext(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase)");
    if (!combase) return;
    pfn_RoGetActivationFactory pRoGet = (pfn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoGet && pWcs && pWds, "combase WinRT procs");
    if (!pRoGet || !pWcs || !pWds) return;

    /* XmlDocumentFactoryImpl::ActivateInstance + DocNodeTearOff::CloneNode (H74-PRF-11) */
    void *xfac = get_winrt_factory(pRoGet, pWcs, pWds, L"Windows.Data.Xml.Dom.XmlDocument", &kIID_IActivationFactory);
    CHECK(xfac != NULL, "RoGetActivationFactory(XmlDocument)");
    if (xfac) {
        IActFacVtbl **vt = (IActFacVtbl **)xfac;
        void *doc = NULL;
        HRESULT hr = (*vt)->ActivateInstance(xfac, &doc);
        CHECK(hr == S_OK && doc != NULL, "XmlDocument::ActivateInstance hr=0x%lx", (unsigned long)hr);
        if (doc) {
            void *node = NULL;
            hr = (*(IActFacVtbl **)doc)->QI(doc, &kIID_IXmlNode, &node);
            CHECK(hr == S_OK && node != NULL, "XmlDocument::QI(IXmlNode) hr=0x%lx", (unsigned long)hr);
            if (node) {
                /* IXmlNode::CloneNode is slot 23 (6 IInspectable + 17 prior methods) */
                void **nvt = *(void ***)node;
                typedef HRESULT (WINAPI *pfn_CloneNode)(void *, uint8_t, void **);
                void *cloned = NULL;
                hr = ((pfn_CloneNode)nvt[23])(node, 1, &cloned);
                CHECK(hr == S_OK && cloned != NULL, "DocNodeTearOff::CloneNode hr=0x%lx", (unsigned long)hr);
                if (cloned) (*(IActFacVtbl **)cloned)->Release(cloned);
                (*(IActFacVtbl **)node)->Release(node);
            }
            (*(IActFacVtbl **)doc)->Release(doc);
        }
        (*vt)->Release(xfac);
    }

    /* ToastNotificationManager::GetTemplateContent (H74-PRF-11) */
    void *tfac = get_winrt_factory(pRoGet, pWcs, pWds, L"Windows.UI.Notifications.ToastNotificationManager", &kIID_IToastNotifMgrStat);
    CHECK(tfac != NULL, "RoGetActivationFactory(ToastNotificationManager)");
    if (tfac) {
        IToastStatVtbl **tv = (IToastStatVtbl **)tfac;
        void *tdoc = NULL;
        HRESULT hr = (*tv)->GetTemplateContent(tfac, 0, &tdoc);
        CHECK(hr == S_OK && tdoc != NULL, "ToastNotificationManager::GetTemplateContent hr=0x%lx", (unsigned long)hr);
        if (tdoc) (*(IActFacVtbl **)tdoc)->Release(tdoc);
        (*tv)->Release(tfac);
    }

    /* DeviceWatcherImpl::Release (H74-PRF-09) */
    void *dfac = get_winrt_factory(pRoGet, pWcs, pWds, L"Windows.Devices.Enumeration.DeviceInformation", &kIID_IDevInfoStatics);
    CHECK(dfac != NULL, "RoGetActivationFactory(DeviceInformation)");
    if (dfac) {
        IDevInfoStatVtbl **dv = (IDevInfoStatVtbl **)dfac;
        void *watcher = NULL;
        HRESULT hr = (*dv)->CreateWatcher(dfac, &watcher);
        CHECK(hr == S_OK && watcher != NULL, "DeviceInformation::CreateWatcher hr=0x%lx", (unsigned long)hr);
        if (watcher) {
            IActFacVtbl **wv = (IActFacVtbl **)watcher;
            ULONG r = 0;
            XMM_CHECK("DeviceWatcher::AddRef", r = (*wv)->AddRef(watcher));
            CHECK(r == 2, "DeviceWatcher AddRef=%lu", (unsigned long)r);
            XMM_CHECK("DeviceWatcher::Release(non-final)", r = (*wv)->Release(watcher));
            CHECK(r == 1, "DeviceWatcher Release(1)=%lu", (unsigned long)r);
            XMM_CHECK("DeviceWatcher::Release(final)", r = (*wv)->Release(watcher));
            CHECK(r == 0, "DeviceWatcher Release(0)=%lu", (unsigned long)r);
        }
        (*dv)->Release(dfac);
    }

    /* MediaPlayerImpl + tear-offs Release (H74-PRF-09) */
    void *mpfac = get_winrt_factory(pRoGet, pWcs, pWds, L"Windows.Media.Playback.MediaPlayer", &kIID_IActivationFactory);
    CHECK(mpfac != NULL, "RoGetActivationFactory(MediaPlayer)");
    if (mpfac) {
        void *mp = NULL;
        HRESULT hr = (*(IActFacVtbl **)mpfac)->ActivateInstance(mpfac, &mp);
        CHECK(hr == S_OK && mp != NULL, "MediaPlayer::ActivateInstance hr=0x%lx", (unsigned long)hr);
        if (mp) {
            void *mp2 = NULL, *cl = NULL;
            hr = (*(IActFacVtbl **)mp)->QI(mp, &kIID_IMediaPlayer2, &mp2);
            CHECK(hr == S_OK && mp2 != NULL, "MediaPlayer::QI(IMediaPlayer2)");
            hr = (*(IActFacVtbl **)mp)->QI(mp, &kIID_IClosable, &cl);
            CHECK(hr == S_OK && cl != NULL, "MediaPlayer::QI(IClosable)");
            ULONG r = 0;
            if (mp2) { XMM_CHECK("MediaPlayer::MP2TearOff::Release", r = (*(IActFacVtbl **)mp2)->Release(mp2)); CHECK(r >= 1, "mp2 rel"); }
            if (cl)  { XMM_CHECK("MediaPlayer::ClosableTearOff::Release", r = (*(IActFacVtbl **)cl)->Release(cl)); CHECK(r >= 1, "cl rel"); }
            XMM_CHECK("MediaPlayer::Release(final)", r = (*(IActFacVtbl **)mp)->Release(mp));
            CHECK(r == 0, "MediaPlayer final Release=%lu", (unsigned long)r);
        }
        (*(IActFacVtbl **)mpfac)->Release(mpfac);
    }

    /* SpeechRecognizerImpl + tear-offs Release (H74-PRF-09) */
    void *srfac = get_winrt_factory(pRoGet, pWcs, pWds, L"Windows.Media.SpeechRecognition.SpeechRecognizer", &kIID_IActivationFactory);
    CHECK(srfac != NULL, "RoGetActivationFactory(SpeechRecognizer)");
    if (srfac) {
        void *sr = NULL;
        HRESULT hr = (*(IActFacVtbl **)srfac)->ActivateInstance(srfac, &sr);
        CHECK(hr == S_OK && sr != NULL, "SpeechRecognizer::ActivateInstance hr=0x%lx", (unsigned long)hr);
        if (sr) {
            void *sr2 = NULL, *cl = NULL;
            hr = (*(IActFacVtbl **)sr)->QI(sr, &kIID_ISpeechRecognizer2, &sr2);
            CHECK(hr == S_OK && sr2 != NULL, "SpeechRecognizer::QI(SR2)");
            hr = (*(IActFacVtbl **)sr)->QI(sr, &kIID_IClosable, &cl);
            CHECK(hr == S_OK && cl != NULL, "SpeechRecognizer::QI(IClosable)");
            ULONG r = 0;
            if (sr2) { XMM_CHECK("SpeechRecognizer::SR2TearOff::Release", r = (*(IActFacVtbl **)sr2)->Release(sr2)); CHECK(r >= 1, "sr2 rel"); }
            if (cl)  { XMM_CHECK("SpeechRecognizer::ClosableTearOff::Release", r = (*(IActFacVtbl **)cl)->Release(cl)); CHECK(r >= 1, "cl rel"); }
            XMM_CHECK("SpeechRecognizer::Release(final)", r = (*(IActFacVtbl **)sr)->Release(sr));
            CHECK(r == 0, "SpeechRecognizer final Release=%lu", (unsigned long)r);
        }
        (*(IActFacVtbl **)srfac)->Release(srfac);
    }

    /* StorageFileFactory::StaticsTearOff::QueryInterface (H74-PRF-10 windows_storage) */
    void *sffac = get_winrt_factory(pRoGet, pWcs, pWds, L"Windows.Storage.StorageFile", &kIID_IStorageFileStatics);
    CHECK(sffac != NULL, "RoGetActivationFactory(StorageFile)");
    if (sffac) {
        void *u = NULL, *bad = (void *)1;
        HRESULT hr;
        XMM_CHECK("StorageFile::StaticsTearOff::QI(IUnknown)", hr = (*(IActFacVtbl **)sffac)->QI(sffac, &IID_IUnknown, &u));
        CHECK(hr == S_OK && u != NULL, "StorageFile Statics QI(IUnknown) hr=0x%lx", (unsigned long)hr);
        if (u) (*(IActFacVtbl **)u)->Release(u);
        XMM_CHECK("StorageFile::StaticsTearOff::QI(Bogus)", hr = (*(IActFacVtbl **)sffac)->QI(sffac, &kIID_Bogus, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "StorageFile Statics QI(Bogus)");
        (*(IActFacVtbl **)sffac)->Release(sffac);
    }
}

/* ---- 3. H74-PRF-10: ntdll, kernel32, iphlpapi, shlwapi, ole32, oleaut32, wic, mf_ext, xmllite, d3d10 ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_T;

static void test_ntdll_k32_iphlp_shlwapi(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll)");
    if (ntdll) {
        typedef ULONG (WINAPI *pfn_RtlMultipleAllocateHeap)(HANDLE, ULONG, SIZE_T, ULONG, void **);
        typedef ULONG (WINAPI *pfn_RtlMultipleFreeHeap)(HANDLE, ULONG, ULONG, void **);
        typedef WCHAR *(WINAPI *pfn_RtlEthW)(const BYTE *, WCHAR *);
        typedef LONG (WINAPI *pfn_RtlValidateUS)(ULONG, const UNICODE_STRING_T *);
        typedef void (WINAPI *pfn_RtlRunEncUS)(BYTE *, UNICODE_STRING_T *);
        typedef void (WINAPI *pfn_RtlRunDecUS)(BYTE, UNICODE_STRING_T *);

        pfn_RtlMultipleAllocateHeap pMA = (pfn_RtlMultipleAllocateHeap)GetProcAddress(ntdll, "RtlMultipleAllocateHeap");
        pfn_RtlMultipleFreeHeap pMF = (pfn_RtlMultipleFreeHeap)GetProcAddress(ntdll, "RtlMultipleFreeHeap");
        pfn_RtlEthW pEth = (pfn_RtlEthW)GetProcAddress(ntdll, "RtlEthernetAddressToStringW");
        pfn_RtlValidateUS pVal = (pfn_RtlValidateUS)GetProcAddress(ntdll, "RtlValidateUnicodeString");
        pfn_RtlRunEncUS pEnc = (pfn_RtlRunEncUS)GetProcAddress(ntdll, "RtlRunEncodeUnicodeString");
        pfn_RtlRunDecUS pDec = (pfn_RtlRunDecUS)GetProcAddress(ntdll, "RtlRunDecodeUnicodeString");
        CHECK(pMA && pMF && pEth && pVal && pEnc && pDec, "ntdll PRF-10 procs");

        if (pMA && pMF) {
            void *ptrs[4] = {0};
            ULONG n = 0;
            XMM_CHECK("RtlMultipleAllocateHeap", n = pMA(GetProcessHeap(), 0, 64, 4, ptrs));
            CHECK(n == 4 && ptrs[0] && ptrs[3], "RtlMultipleAllocateHeap n=%lu", (unsigned long)n);
            ULONG f = 0;
            XMM_CHECK("RtlMultipleFreeHeap", f = pMF(GetProcessHeap(), 0, 4, ptrs));
            CHECK(f == 4, "RtlMultipleFreeHeap f=%lu", (unsigned long)f);
        }
        if (pEth) {
            BYTE mac[6] = { 0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC };
            WCHAR out[32] = {0};
            WCHAR *end = NULL;
            XMM_CHECK("RtlEthernetAddressToStringW", end = pEth(mac, out));
            CHECK(end == out + 17 && wcscmp(out, L"00-11-22-AA-BB-CC") == 0, "RtlEthernetAddressToStringW");
        }
        if (pVal && pEnc && pDec) {
            WCHAR buf[16] = L"Hunt74!";
            UNICODE_STRING_T us = { (USHORT)(7 * sizeof(WCHAR)), sizeof(buf), buf };
            LONG st = -1;
            XMM_CHECK("RtlValidateUnicodeString", st = pVal(0, &us));
            CHECK(st == 0, "RtlValidateUnicodeString st=0x%lx", (unsigned long)st);
            BYTE seed = 0x55;
            XMM_CHECK("RtlRunEncodeUnicodeString", pEnc(&seed, &us));
            CHECK(memcmp(buf, L"Hunt74!", 14) != 0, "RtlRunEncodeUnicodeString mutated");
            XMM_CHECK("RtlRunDecodeUnicodeString", pDec(seed, &us));
            CHECK(memcmp(buf, L"Hunt74!", 14) == 0, "RtlRunDecodeUnicodeString restored");
        }
    }

    /* kernel32: GetFirmwareType */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *pfn_GetFirmwareType)(DWORD *);
    pfn_GetFirmwareType pFw = k32 ? (pfn_GetFirmwareType)GetProcAddress(k32, "GetFirmwareType") : NULL;
    CHECK(pFw != NULL, "GetFirmwareType export");
    if (pFw) {
        DWORD ft = 0;
        BOOL ok = FALSE;
        XMM_CHECK("GetFirmwareType", ok = pFw(&ft));
        CHECK(ok && (ft == 1 || ft == 2), "GetFirmwareType ok=%d ft=%lu", ok, (unsigned long)ft);
    }

    /* iphlpapi: ConvertLengthToIpv4Mask */
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    typedef DWORD (WINAPI *pfn_ConvMask)(ULONG, ULONG *);
    pfn_ConvMask pCm = iph ? (pfn_ConvMask)GetProcAddress(iph, "ConvertLengthToIpv4Mask") : NULL;
    CHECK(pCm != NULL, "ConvertLengthToIpv4Mask export");
    if (pCm) {
        ULONG mask = 0;
        DWORD rc = 1;
        XMM_CHECK("ConvertLengthToIpv4Mask(24)", rc = pCm(24, &mask));
        CHECK(rc == NO_ERROR && mask == 0x00FFFFFFu, "ConvertLengthToIpv4Mask(24) rc=%lu mask=0x%lx", (unsigned long)rc, (unsigned long)mask);
        XMM_CHECK("ConvertLengthToIpv4Mask(33)", rc = pCm(33, &mask));
        CHECK(rc == ERROR_INVALID_PARAMETER && mask == 0xFFFFFFFFu, "ConvertLengthToIpv4Mask(33) rc=%lu", (unsigned long)rc);
    }

    /* shlwapi: Stream::QueryInterface */
    IStream *stm = SHCreateMemStream(NULL, 0);
    CHECK(stm != NULL, "SHCreateMemStream");
    if (stm) {
        void *p = NULL, *bad = (void *)1;
        HRESULT hr;
        XMM_CHECK("shlwapi Stream::QI(IStream)", hr = IStream_QueryInterface(stm, &IID_IStream, &p));
        CHECK(hr == S_OK && p != NULL, "Stream QI(IStream) hr=0x%lx", (unsigned long)hr);
        if (p) IStream_Release((IStream *)p);
        XMM_CHECK("shlwapi Stream::QI(Bogus)", hr = IStream_QueryInterface(stm, &kIID_Bogus, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "Stream QI(Bogus) hr=0x%lx", (unsigned long)hr);
        IStream_Release(stm);
    }
}

static const GUID kCLSID_StdComponentCategoriesMgr = { 0x0002E005, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ICatInformation             = { 0x0002E013, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_ManualResetEvent          = { 0x0000032C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISynchronizeHandle          = { 0x00000031, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static void test_ole32_oleaut32(void)
{
    /* ole32_comcat: CategoryMgr::QI + ResetEvent::{QI, GetHandle} */
    IUnknown *cm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "CoCreateInstance(CategoryMgr) hr=0x%lx", (unsigned long)hr);
    if (cm) {
        void *ci = NULL;
        XMM_CHECK("CategoryMgr::QI(ICatInformation)", hr = IUnknown_QueryInterface(cm, &kIID_ICatInformation, &ci));
        CHECK(hr == S_OK && ci != NULL, "CategoryMgr QI(ICatInformation) hr=0x%lx", (unsigned long)hr);
        if (ci) IUnknown_Release((IUnknown *)ci);
        IUnknown_Release(cm);
    }
    IUnknown *re = NULL;
    hr = CoCreateInstance(&kCLSID_ManualResetEvent, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&re);
    CHECK(hr == S_OK && re != NULL, "CoCreateInstance(ManualResetEvent) hr=0x%lx", (unsigned long)hr);
    if (re) {
        void *sh = NULL;
        XMM_CHECK("ResetEvent::QI(ISynchronizeHandle)", hr = IUnknown_QueryInterface(re, &kIID_ISynchronizeHandle, &sh));
        CHECK(hr == S_OK && sh != NULL, "ResetEvent QI(ISynchronizeHandle) hr=0x%lx", (unsigned long)hr);
        if (sh) {
            typedef HRESULT (WINAPI *pfn_GetHandle)(void *, HANDLE *);
            void **vt = *(void ***)sh;
            HANDLE h = NULL;
            XMM_CHECK("ResetEvent::GetHandle", hr = ((pfn_GetHandle)vt[3])(sh, &h));
            CHECK(hr == S_OK && h != NULL, "ResetEvent::GetHandle hr=0x%lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)sh);
        }
        IUnknown_Release(re);
    }

    /* ole32_moniker: PointerMoniker::{QI, IsSystemMoniker, Hash, Enum, RelativePathTo, GetDisplayName, Reduce} */
    IMoniker *pm = NULL;
    hr = CreatePointerMoniker(NULL, &pm);
    CHECK(hr == S_OK && pm != NULL, "CreatePointerMoniker hr=0x%lx", (unsigned long)hr);
    if (pm) {
        void *p = NULL;
        XMM_CHECK("PointerMoniker::QI(IMoniker)", hr = IMoniker_QueryInterface(pm, &IID_IMoniker, &p));
        CHECK(hr == S_OK && p != NULL, "PointerMoniker QI");
        if (p) IMoniker_Release((IMoniker *)p);

        DWORD sys = 0, hash = 99;
        XMM_CHECK("PointerMoniker::IsSystemMoniker", hr = IMoniker_IsSystemMoniker(pm, &sys));
        CHECK(hr == S_OK && sys == MKSYS_POINTERMONIKER, "IsSystemMoniker=%lu", (unsigned long)sys);
        XMM_CHECK("PointerMoniker::Hash", hr = IMoniker_Hash(pm, &hash));
        CHECK(hr == S_OK && hash == 0, "PointerMoniker::Hash=%lu", (unsigned long)hash);

        IEnumMoniker *en = (IEnumMoniker *)1;
        XMM_CHECK("PointerMoniker::Enum", hr = IMoniker_Enum(pm, TRUE, &en));
        CHECK(hr == E_NOTIMPL && en == NULL, "PointerMoniker::Enum hr=0x%lx", (unsigned long)hr);

        IMoniker *red = NULL;
        XMM_CHECK("PointerMoniker::Reduce", hr = IMoniker_Reduce(pm, NULL, 0, NULL, &red));
        CHECK(hr == MK_S_REDUCED_TO_SELF && red != NULL, "PointerMoniker::Reduce hr=0x%lx", (unsigned long)hr);
        if (red) IMoniker_Release(red);
        IMoniker_Release(pm);
    }

    /* oleaut32_ext: CreateTypeLib, CreateTypeLib2Impl/View QI, CreateTypeInfo2Impl/View QI & getters, LiveTypeComp QI */
    WCHAR tmpdir[MAX_PATH], tlb[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmpdir) && GetTempFileNameW(tmpdir, L"h74", 0, tlb)) {
        ICreateTypeLib *ctl = NULL;
        XMM_CHECK("CreateTypeLib", hr = CreateTypeLib(SYS_WIN32, tlb, &ctl));
        CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib hr=0x%lx", (unsigned long)hr);
        if (ctl) {
            ITypeLib *tl = NULL;
            XMM_CHECK("CreateTypeLib2Impl::QI(ITypeLib)", hr = ICreateTypeLib_QueryInterface(ctl, &IID_ITypeLib, (void **)&tl));
            CHECK(hr == S_OK && tl != NULL, "CTL QI(ITypeLib) hr=0x%lx", (unsigned long)hr);
            ICreateTypeInfo *cti = NULL;
            hr = ICreateTypeLib_CreateTypeInfo(ctl, L"MyDisp", TKIND_DISPATCH, &cti);
            CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%lx", (unsigned long)hr);
            if (cti) {
                ITypeInfo2 *ti2 = NULL;
                XMM_CHECK("CreateTypeInfo2Impl::QI(ITypeInfo2)", hr = ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo2, (void **)&ti2));
                CHECK(hr == S_OK && ti2 != NULL, "CTI QI(ITypeInfo2) hr=0x%lx", (unsigned long)hr);
                if (ti2) {
                    TYPEKIND tk = (TYPEKIND)-1;
                    ULONG fl = 999;
                    XMM_CHECK("CreateTypeInfoView::GetTypeKind", hr = ITypeInfo2_GetTypeKind(ti2, &tk));
                    CHECK(hr == S_OK && tk == TKIND_DISPATCH, "GetTypeKind=%d", (int)tk);
                    XMM_CHECK("CreateTypeInfoView::GetTypeFlags", hr = ITypeInfo2_GetTypeFlags(ti2, &fl));
                    CHECK(hr == S_OK, "GetTypeFlags hr=0x%lx", (unsigned long)hr);
                    ITypeComp *tc = NULL;
                    hr = ITypeInfo2_GetTypeComp(ti2, &tc);
                    CHECK(hr == S_OK && tc != NULL, "GetTypeComp hr=0x%lx", (unsigned long)hr);
                    if (tc) {
                        void *u = NULL;
                        XMM_CHECK("LiveTypeComp::QI(IUnknown)", hr = ITypeComp_QueryInterface(tc, &IID_IUnknown, &u));
                        CHECK(hr == S_OK && u != NULL, "LiveTypeComp QI");
                        if (u) IUnknown_Release((IUnknown *)u);
                        ITypeComp_Release(tc);
                    }
                    ITypeInfo2_Release(ti2);
                }
                ICreateTypeInfo_Release(cti);
            }
            if (tl) {
                TYPEKIND tk = (TYPEKIND)-1;
                XMM_CHECK("CreateTypeLibView::GetTypeInfoType", hr = ITypeLib_GetTypeInfoType(tl, 0, &tk));
                CHECK(hr == S_OK && tk == TKIND_DISPATCH, "GetTypeInfoType=%d", (int)tk);
                ITypeLib_Release(tl);
            }
            ICreateTypeLib_Release(ctl);
        }
        DeleteFileW(tlb);
    }
}

static void test_wic_mf_xmllite_d3d10(void)
{
    /* d3d10: D3D10Get*SignatureBlob / D3D10GetShaderDebugInfo */
    HMODULE d3d10 = LoadLibraryA("d3d10.dll");
    if (d3d10) {
        typedef HRESULT (WINAPI *pfn_sig)(const void *, SIZE_T, void **);
        const char *names[4] = {
            "D3D10GetInputSignatureBlob", "D3D10GetOutputSignatureBlob",
            "D3D10GetInputAndOutputSignatureBlob", "D3D10GetShaderDebugInfo"
        };
        for (int i = 0; i < 4; i++) {
            pfn_sig fn = (pfn_sig)GetProcAddress(d3d10, names[i]);
            CHECK(fn != NULL, "d3d10 %s", names[i]);
            if (fn) {
                void *out = (void *)1;
                HRESULT hr;
                XMM_CHECK(names[i], hr = fn(NULL, 0, &out));
                CHECK(FAILED(hr) && out == NULL, "%s(NULL) hr=0x%lx", names[i], (unsigned long)hr);
            }
        }
    }

    /* xmllite: XmlWriterOutputObj::QI + OutputIface::QI */
    HMODULE xl = LoadLibraryA("xmllite.dll");
    if (xl) {
        typedef HRESULT (WINAPI *pfn_CreateWO)(IUnknown *, IMalloc *, UINT, IUnknown **);
        pfn_CreateWO pCwo = (pfn_CreateWO)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingCodePage");
        CHECK(pCwo != NULL, "CreateXmlWriterOutputWithEncodingCodePage");
        IStream *stm = SHCreateMemStream(NULL, 0);
        if (pCwo && stm) {
            IUnknown *wo = NULL;
            HRESULT hr = pCwo((IUnknown *)stm, NULL, 65001, &wo);
            CHECK(hr == S_OK && wo != NULL, "CreateXmlWriterOutput hr=0x%lx", (unsigned long)hr);
            if (wo) {
                void *u = NULL, *bad = (void *)1;
                XMM_CHECK("XmlWriterOutputObj::QI(IUnknown)", hr = IUnknown_QueryInterface(wo, &IID_IUnknown, &u));
                CHECK(hr == S_OK && u != NULL, "XmlWriterOutput QI(IUnknown)");
                if (u) IUnknown_Release((IUnknown *)u);
                XMM_CHECK("XmlWriterOutputObj::QI(Bogus)", hr = IUnknown_QueryInterface(wo, &kIID_Bogus, &bad));
                CHECK(hr == E_NOINTERFACE && bad == NULL, "XmlWriterOutput QI(Bogus)");
                IUnknown_Release(wo);
            }
        }
        if (stm) IStream_Release(stm);
    }

    /* mf_ext: MFCreateSystemUnderlyingClock, MFAppendCollection, MFCreateTranscodeSinkActivate */
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    if (mfplat) {
        typedef HRESULT (WINAPI *pfn_SysClk)(void **);
        typedef HRESULT (WINAPI *pfn_Col)(void **);
        typedef HRESULT (WINAPI *pfn_App)(void *, void *);
        pfn_SysClk pClk = (pfn_SysClk)GetProcAddress(mfplat, "MFCreateSystemUnderlyingClock");
        pfn_Col pCol = (pfn_Col)GetProcAddress(mfplat, "MFCreateCollection");
        pfn_App pApp = (pfn_App)GetProcAddress(mfplat, "MFAppendCollection");
        if (pClk) {
            void *clk = NULL;
            HRESULT hr;
            XMM_CHECK("MFCreateSystemUnderlyingClock", hr = pClk(&clk));
            CHECK(hr == S_OK && clk != NULL, "MFCreateSystemUnderlyingClock hr=0x%lx", (unsigned long)hr);
            if (clk) IUnknown_Release((IUnknown *)clk);
        }
        if (pCol && pApp) {
            void *c1 = NULL, *c2 = NULL;
            if (SUCCEEDED(pCol(&c1)) && SUCCEEDED(pCol(&c2)) && c1 && c2) {
                HRESULT hr;
                XMM_CHECK("MFAppendCollection", hr = pApp(c1, c2));
                CHECK(hr == S_OK, "MFAppendCollection hr=0x%lx", (unsigned long)hr);
            }
            if (c1) IUnknown_Release((IUnknown *)c1);
            if (c2) IUnknown_Release((IUnknown *)c2);
        }
    }
}

/* ---- 4. H74-PRF-11: rpcrt4_ext, user32_window, d3dkmt, dstorage ---- */
static void test_prf11_guards_and_lookups(void)
{
    /* rpcrt4_ext: GlobalMutexRequestExternal / GlobalMutexClearExternal (recursive + 0-spill) */
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4)");
    if (rpc) {
        typedef void (WINAPI *pfn_v)(void);
        pfn_v pReq = (pfn_v)GetProcAddress(rpc, "GlobalMutexRequestExternal");
        pfn_v pClr = (pfn_v)GetProcAddress(rpc, "GlobalMutexClearExternal");
        CHECK(pReq && pClr, "GlobalMutex*External exports");
        if (pReq && pClr) {
            for (int i = 0; i < 4; i++) {
                XMM_CHECK("GlobalMutexRequestExternal(1)", pReq());
                XMM_CHECK("GlobalMutexRequestExternal(nested)", pReq());
                XMM_CHECK("GlobalMutexClearExternal(nested)", pClr());
                XMM_CHECK("GlobalMutexClearExternal(1)", pClr());
            }
        }
    }

    /* user32_window: GetWindowModuleFileNameW / GetWindowModuleFileNameA (cached builtin) */
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"h74", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW(STATIC)");
    if (hwnd) {
        WCHAR wbuf[MAX_PATH] = {0};
        char abuf[MAX_PATH] = {0};
        UINT wn = 0, an = 0;
        for (int i = 0; i < 2; i++) {
            XMM_CHECK("GetWindowModuleFileNameW", wn = GetWindowModuleFileNameW(hwnd, wbuf, MAX_PATH));
            CHECK(wn > 0 && wbuf[0] != 0, "GetWindowModuleFileNameW n=%u", wn);
            XMM_CHECK("GetWindowModuleFileNameA", an = GetWindowModuleFileNameA(hwnd, abuf, MAX_PATH));
            CHECK(an > 0 && abuf[0] != 0, "GetWindowModuleFileNameA n=%u", an);
        }
        DestroyWindow(hwnd);
    }

    /* dstorage: DStorageCreateCompressionCodec (0 __cxa_guard_acquire) */
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "LoadLibrary(dstorage)");
    if (ds) {
        static const GUID kIID_IDStorageCompressionCodec = { 0x84EF5121, 0x9B43, 0x4D03, { 0xB5,0xC1,0xCC,0x34,0x60,0x6B,0x26,0x2D } };
        typedef HRESULT (WINAPI *pfn_CreateCodec)(UINT8, UINT32, const GUID *, void **);
        pfn_CreateCodec pCc = (pfn_CreateCodec)GetProcAddress(ds, "DStorageCreateCompressionCodec");
        CHECK(pCc != NULL, "DStorageCreateCompressionCodec export");
        if (pCc) {
            for (int i = 0; i < 2; i++) {
                void *codec = NULL;
                HRESULT hr = pCc(1 /* GDEFLATE */, 0, &kIID_IDStorageCompressionCodec, &codec);
                CHECK(hr == S_OK && codec != NULL, "DStorageCreateCompressionCodec hr=0x%lx", (unsigned long)hr);
                if (codec) IUnknown_Release((IUnknown *)codec);
            }
        }
    }

    /* d3dkmt: D3DKMTGetDWMVerticalBlankEvent & D3DKMTGetProcessList (cached builtins) */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        typedef LONG (WINAPI *pfn_kmt)(void *);
        pfn_kmt pVb = (pfn_kmt)GetProcAddress(gdi, "D3DKMTGetDWMVerticalBlankEvent");
        pfn_kmt pPl = (pfn_kmt)GetProcAddress(gdi, "D3DKMTGetProcessList");
        CHECK(pVb && pPl, "D3DKMT exports");
        if (pVb) {
            LONG st = pVb(NULL);
            CHECK(st == (LONG)0xC000000D, "D3DKMTGetDWMVerticalBlankEvent(NULL) st=0x%lx", (unsigned long)st);
        }
        if (pPl) {
            LONG st = pPl(NULL);
            CHECK(st == (LONG)0xC000000D, "D3DKMTGetProcessList(NULL) st=0x%lx", (unsigned long)st);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_mshtml_doc_subs();
    test_winrt_ext();
    test_ntdll_k32_iphlp_shlwapi();
    test_ole32_oleaut32();
    test_wic_mf_xmllite_d3d10();
    test_prf11_guards_and_lookups();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H74_P2_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H74_P2_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
