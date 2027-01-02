/* Regression test for Bug Hunt 86 P3 COM13 (H84-AV-12 Part 13):
 * Fault-safe COM/CoTaskMem/scalar/struct out-parameter clears & publishes + safe SysvScopedLock sweep
 * across src/webservices_channel.cpp, src/marshal.cpp, and src/hlink.cpp.
 *
 * Verifies:
 *   1. hlink.dll (src/hlink.cpp): DllGetClassObject/IClassFactory, HlinkCreateFromString,
 *      HlinkCreateBrowseContext, HlinkCreateExtensionServices, HlinkParseDisplayName,
 *      HlinkTranslateURL, HlinkGetSpecialReference, HlinkClone, IHlink, IPersistStream,
 *      IHlinkBrowseContext, IEnumHLITEM, IAuthenticate, IHttpNegotiate.
 *   2. ole32.dll marshalling (src/marshal.cpp): CoGetStandardMarshal, CoCreateFreeThreadedMarshaler,
 *      CoGetMarshalSizeMax, CoUnmarshalInterface, CoMarshalInterThreadInterfaceInStream,
 *      CoGetInterfaceAndReleaseStream, CoGetPSClsid, IMarshal (Std & FTM), IPSFactoryBuffer,
 *      IRpcProxyBuffer, IRpcStubBuffer, IOleWindow proxy, cross-apartment InprocProxyManager
 *      (Unk/IMarshal/IClientSecurity/IMultiQI).
 *   3. webservices.dll (src/webservices_channel.cpp): WsCreateMessage/WsGetMessageProperty/
 *      WsGetHeader/WsGetCustomHeader/WsGetHeaderAttributes, WsCreateChannel/WsGetChannelProperty,
 *      WsCreateListener/WsGetListenerProperty, WsCreateServiceProxy/WsGetServiceProxyProperty,
 *      WsCreateServiceHost/WsGetServiceHostProperty, WsCreateMetadata/WsGetMetadataProperty/
 *      WsGetMissingMetadataDocumentAddress, WsCreateXmlSecurityToken/WsGetSecurityTokenProperty,
 *      WsAsyncExecute.
 *   4. NULL, PAGE_READONLY, PAGE_NOACCESS out-params, multi-out-param non-clobber,
 *      zero COM refcount / CoTaskMem leaks on publish fault, RO page untouched, and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <hlink.h>
#include <hlguids.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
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
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_END(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

static void *g_ro_page;
static void *g_na_page;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    HRESULT hr;
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        IUnknown *p = (IUnknown *)rw;
        p->lpVtbl->Release(p);
    }
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ================================================================== Part 1: hlink.dll */

typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkCreateFromString)(LPCWSTR, LPCWSTR, LPCWSTR, IHlinkSite *, DWORD, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkCreateBrowseContext)(IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkClone)(IHlink *, REFIID, IHlinkSite *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_HlinkTranslateURL)(LPCWSTR, DWORD, LPWSTR *);
typedef HRESULT (WINAPI *pfn_HlinkParseDisplayName)(IBindCtx *, LPCWSTR, BOOL, ULONG *, IMoniker **);
typedef HRESULT (WINAPI *pfn_HlinkCreateExtensionServices)(LPCWSTR, HWND, LPCWSTR, LPCWSTR, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkGetSpecialReference)(ULONG, LPWSTR *);

typedef struct {
    const IHlinkSiteVtbl *lpVtbl;
    LONG refs;
} MockHlinkSite;

static HRESULT WINAPI mhs_qi(IHlinkSite *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IHlinkSite)) {
        *ppv = This;
        InterlockedIncrement(&((MockHlinkSite *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mhs_addref(IHlinkSite *This) { return (ULONG)InterlockedIncrement(&((MockHlinkSite *)This)->refs); }
static ULONG WINAPI mhs_release(IHlinkSite *This) { return (ULONG)InterlockedDecrement(&((MockHlinkSite *)This)->refs); }
static HRESULT WINAPI mhs_qsi(IHlinkSite *This, DWORD d, REFGUID g, REFIID r, IUnknown **p) { (void)This;(void)d;(void)g;(void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mhs_getmk(IHlinkSite *This, DWORD d, DWORD a, DWORD w, IMoniker **p) { (void)This;(void)d;(void)a;(void)w; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mhs_ready(IHlinkSite *This, DWORD d, DWORD r) { (void)This;(void)d;(void)r; return S_OK; }
static HRESULT WINAPI mhs_navcomp(IHlinkSite *This, DWORD d, DWORD r, HRESULT h, LPCWSTR e) { (void)This;(void)d;(void)r;(void)h;(void)e; return S_OK; }
static const IHlinkSiteVtbl k_mhs_vtbl = {
    mhs_qi, mhs_addref, mhs_release, mhs_qsi, mhs_getmk, mhs_ready, mhs_navcomp
};

static const IID kIID_IAuthenticate_t = { 0x79EAC9D0, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const IID kIID_IHttpNegotiate_t = { 0x79EAC9D2, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

static void test_hlink(void)
{
    HMODULE h = LoadLibraryA("hlink.dll");
    CHECK(h != NULL, "LoadLibraryA(hlink.dll)");
    if (!h) return;

    pfn_DllGetClassObject pDGCO = (pfn_DllGetClassObject)(void *)GetProcAddress(h, "DllGetClassObject");
    pfn_HlinkCreateFromString pCreateStr = (pfn_HlinkCreateFromString)(void *)GetProcAddress(h, "HlinkCreateFromString");
    pfn_HlinkCreateBrowseContext pCreateBC = (pfn_HlinkCreateBrowseContext)(void *)GetProcAddress(h, "HlinkCreateBrowseContext");
    pfn_HlinkClone pClone = (pfn_HlinkClone)(void *)GetProcAddress(h, "HlinkClone");
    pfn_HlinkTranslateURL pTranslate = (pfn_HlinkTranslateURL)(void *)GetProcAddress(h, "HlinkTranslateURL");
    pfn_HlinkParseDisplayName pParse = (pfn_HlinkParseDisplayName)(void *)GetProcAddress(h, "HlinkParseDisplayName");
    pfn_HlinkCreateExtensionServices pCreateExt = (pfn_HlinkCreateExtensionServices)(void *)GetProcAddress(h, "HlinkCreateExtensionServices");
    pfn_HlinkGetSpecialReference pGetSpec = (pfn_HlinkGetSpecialReference)(void *)GetProcAddress(h, "HlinkGetSpecialReference");
    CHECK(pDGCO && pCreateStr && pCreateBC && pClone && pTranslate && pParse && pCreateExt && pGetSpec, "hlink exports");
    if (!pDGCO || !pCreateStr || !pCreateBC || !pClone || !pTranslate || !pParse || !pCreateExt || !pGetSpec) return;

    /* DllGetClassObject + IClassFactory::CreateInstance fault safety */
    IClassFactory *cf = NULL;
    CHECK(pDGCO(&CLSID_StdHlink, &IID_IClassFactory, NULL) == E_INVALIDARG, "DGCO NULL");
    CHECK(pDGCO(&CLSID_StdHlink, &IID_IClassFactory, (void **)g_ro_page) == E_INVALIDARG, "DGCO RO");
    CHECK(pDGCO(&CLSID_StdHlink, &IID_IClassFactory, (void **)g_na_page) == E_INVALIDARG, "DGCO NA");
    XMM_BEGIN();
    HRESULT hr = pDGCO(&CLSID_StdHlink, &IID_IClassFactory, (void **)&cf);
    XMM_END("DGCO StdHlink");
    CHECK(hr == S_OK && cf != NULL, "DGCO RW hr=0x%08lx", (unsigned long)hr);
    if (cf) {
        check_qi_fault_safe("HlinkCF", (IUnknown *)cf, &IID_IClassFactory);
        XMM_BEGIN();
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IHlink, NULL) == E_POINTER, "CF::CI NULL");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IHlink, (void **)g_ro_page) == E_POINTER, "CF::CI RO");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IHlink, (void **)g_na_page) == E_POINTER, "CF::CI NA");
        XMM_END("HlinkCF::CreateInstance fault");
        IHlink *hl0 = NULL;
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IHlink, (void **)&hl0) == S_OK && hl0, "CF::CI RW");
        if (hl0) IHlink_Release(hl0);
        IClassFactory_Release(cf);
    }

    /* HlinkCreateFromString + IHlink methods */
    CHECK(FAILED(pCreateStr(L"http://example.com/a", L"loc1", L"Friend", NULL, 0, NULL, &IID_IHlink, NULL)), "CreateStr NULL");
    CHECK(FAILED(pCreateStr(L"http://example.com/a", L"loc1", L"Friend", NULL, 0, NULL, &IID_IHlink, (void **)g_ro_page)), "CreateStr RO");
    CHECK(FAILED(pCreateStr(L"http://example.com/a", L"loc1", L"Friend", NULL, 0, NULL, &IID_IHlink, (void **)g_na_page)), "CreateStr NA");

    IHlink *hl = NULL;
    MockHlinkSite site = { &k_mhs_vtbl, 1 };
    XMM_BEGIN();
    hr = pCreateStr(L"http://example.com/a", L"loc1", L"Friend", (IHlinkSite *)&site, 0x1234, NULL, &IID_IHlink, (void **)&hl);
    XMM_END("HlinkCreateFromString");
    CHECK(hr == S_OK && hl != NULL, "CreateStr RW hr=0x%08lx", (unsigned long)hr);
    if (hl) {
        check_qi_fault_safe("StdHlink:IHlink", (IUnknown *)hl, &IID_IHlink);
        check_qi_fault_safe("StdHlink:IPersistStream", (IUnknown *)hl, &IID_IPersistStream);

        /* Multi-out-param non-clobber: GetHlinkSite */
        LONG sbase = site.refs;
        IHlinkSite *out_site = (IHlinkSite *)(uintptr_t)0xCAFEBABEu;
        DWORD out_data = 0x55AA55AAu;
        XMM_BEGIN();
        CHECK(FAILED(IHlink_GetHlinkSite(hl, &out_site, (DWORD *)g_ro_page)), "GetHlinkSite (valid,RO)");
        CHECK(out_site == (IHlinkSite *)(uintptr_t)0xCAFEBABEu, "GetHlinkSite clobbered site on RO data");
        CHECK(FAILED(IHlink_GetHlinkSite(hl, (IHlinkSite **)g_ro_page, &out_data)), "GetHlinkSite (RO,valid)");
        CHECK(out_data == 0x55AA55AAu, "GetHlinkSite clobbered data on RO site");
        CHECK(FAILED(IHlink_GetHlinkSite(hl, &out_site, (DWORD *)g_na_page)), "GetHlinkSite (valid,NA)");
        CHECK(out_site == (IHlinkSite *)(uintptr_t)0xCAFEBABEu, "GetHlinkSite clobbered site on NA data");
        XMM_END("GetHlinkSite fault");
        CHECK(site.refs == sbase, "GetHlinkSite fault leaked site ref %ld != %ld", (long)site.refs, (long)sbase);

        out_site = NULL; out_data = 0;
        CHECK(IHlink_GetHlinkSite(hl, &out_site, &out_data) == S_OK && out_site == (IHlinkSite *)&site && out_data == 0x1234, "GetHlinkSite RW");
        if (out_site) IHlinkSite_Release(out_site);
        CHECK(site.refs == sbase, "GetHlinkSite RW ref mismatch");

        /* Multi-out-param non-clobber: GetMonikerReference */
        IMoniker *out_mk = (IMoniker *)(uintptr_t)0xBEEFCAFEu;
        WCHAR *out_loc = (WCHAR *)(uintptr_t)0xDEAD1234u;
        XMM_BEGIN();
        CHECK(IHlink_GetMonikerReference(hl, HLINKGETREF_DEFAULT, &out_mk, (WCHAR **)g_ro_page) == E_POINTER, "GetMkRef (valid,RO)");
        CHECK(out_mk == (IMoniker *)(uintptr_t)0xBEEFCAFEu, "GetMkRef clobbered mk on RO loc");
        CHECK(IHlink_GetMonikerReference(hl, HLINKGETREF_DEFAULT, (IMoniker **)g_ro_page, &out_loc) == E_POINTER, "GetMkRef (RO,valid)");
        CHECK(out_loc == (WCHAR *)(uintptr_t)0xDEAD1234u, "GetMkRef clobbered loc on RO mk");
        CHECK(IHlink_GetMonikerReference(hl, HLINKGETREF_DEFAULT, (IMoniker **)g_na_page, &out_loc) == E_POINTER, "GetMkRef (NA,valid)");
        CHECK(out_loc == (WCHAR *)(uintptr_t)0xDEAD1234u, "GetMkRef clobbered loc on NA mk");
        XMM_END("GetMonikerReference fault");
        out_mk = NULL; out_loc = NULL;
        CHECK(IHlink_GetMonikerReference(hl, HLINKGETREF_DEFAULT, &out_mk, &out_loc) == S_OK && out_mk && out_loc, "GetMkRef RW");
        if (out_mk) IMoniker_Release(out_mk);
        if (out_loc) CoTaskMemFree(out_loc);

        /* Multi-out-param non-clobber: GetStringReference */
        WCHAR *out_tgt = (WCHAR *)(uintptr_t)0xFACE1234u;
        out_loc = (WCHAR *)(uintptr_t)0xDEAD5678u;
        XMM_BEGIN();
        CHECK(IHlink_GetStringReference(hl, HLINKGETREF_DEFAULT, &out_tgt, (WCHAR **)g_ro_page) == E_POINTER, "GetStrRef (valid,RO)");
        CHECK(out_tgt == (WCHAR *)(uintptr_t)0xFACE1234u, "GetStrRef clobbered tgt on RO loc");
        CHECK(IHlink_GetStringReference(hl, HLINKGETREF_DEFAULT, (WCHAR **)g_ro_page, &out_loc) == E_POINTER, "GetStrRef (RO,valid)");
        CHECK(out_loc == (WCHAR *)(uintptr_t)0xDEAD5678u, "GetStrRef clobbered loc on RO tgt");
        XMM_END("GetStringReference fault");
        out_tgt = NULL; out_loc = NULL;
        CHECK(IHlink_GetStringReference(hl, HLINKGETREF_DEFAULT, &out_tgt, &out_loc) == S_OK && out_tgt && out_loc, "GetStrRef RW");
        if (out_tgt) CoTaskMemFree(out_tgt);
        if (out_loc) CoTaskMemFree(out_loc);

        /* GetFriendlyName, GetTargetFrameName, GetMiscStatus */
        CHECK(FAILED(IHlink_GetFriendlyName(hl, HLFNAMEF_DEFAULT, NULL)), "GetFriendlyName NULL");
        CHECK(FAILED(IHlink_GetFriendlyName(hl, HLFNAMEF_DEFAULT, (WCHAR **)g_ro_page)), "GetFriendlyName RO");
        CHECK(FAILED(IHlink_GetFriendlyName(hl, HLFNAMEF_DEFAULT, (WCHAR **)g_na_page)), "GetFriendlyName NA");
        WCHAR *fn = NULL;
        CHECK(IHlink_GetFriendlyName(hl, HLFNAMEF_DEFAULT, &fn) == S_OK && fn && wcscmp(fn, L"Friend") == 0, "GetFriendlyName RW");
        if (fn) CoTaskMemFree(fn);

        CHECK(IHlink_SetTargetFrameName(hl, L"_blank") == S_OK, "SetTargetFrameName");
        CHECK(FAILED(IHlink_GetTargetFrameName(hl, NULL)), "GetTargetFrameName NULL");
        CHECK(FAILED(IHlink_GetTargetFrameName(hl, (WCHAR **)g_ro_page)), "GetTargetFrameName RO");
        WCHAR *tf = NULL;
        CHECK(IHlink_GetTargetFrameName(hl, &tf) == S_OK && tf && wcscmp(tf, L"_blank") == 0, "GetTargetFrameName RW");
        if (tf) CoTaskMemFree(tf);

        CHECK(FAILED(IHlink_GetMiscStatus(hl, NULL)), "GetMiscStatus NULL");
        CHECK(FAILED(IHlink_GetMiscStatus(hl, (DWORD *)g_ro_page)), "GetMiscStatus RO");
        CHECK(FAILED(IHlink_GetMiscStatus(hl, (DWORD *)g_na_page)), "GetMiscStatus NA");
        DWORD ms = 0xDEADBEEFu;
        CHECK(IHlink_GetMiscStatus(hl, &ms) == S_OK, "GetMiscStatus RW");

        /* StdHlinkPersist: IPersistStream */
        IPersistStream *ps = NULL;
        CHECK(IHlink_QueryInterface(hl, &IID_IPersistStream, (void **)&ps) == S_OK && ps, "QI IPersistStream");
        if (ps) {
            check_qi_fault_safe("StdHlinkPersist", (IUnknown *)ps, &IID_IHlink);
            CHECK(IPersistStream_GetClassID(ps, NULL) == E_POINTER, "Persist::GetClassID NULL");
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)g_ro_page) == E_POINTER, "Persist::GetClassID RO");
            CHECK(IPersistStream_GetClassID(ps, (CLSID *)g_na_page) == E_POINTER, "Persist::GetClassID NA");
            CLSID cl = {0};
            CHECK(IPersistStream_GetClassID(ps, &cl) == S_OK && IsEqualCLSID(&cl, &CLSID_StdHlink), "Persist::GetClassID RW");
            CHECK(IPersistStream_GetSizeMax(ps, NULL) == E_POINTER, "Persist::GetSizeMax NULL");
            CHECK(IPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)g_ro_page) == E_POINTER, "Persist::GetSizeMax RO");
            ULARGE_INTEGER sz = {0};
            CHECK(IPersistStream_GetSizeMax(ps, &sz) == S_OK && sz.QuadPart > 0, "Persist::GetSizeMax RW");
            IPersistStream_Release(ps);
        }

        /* HlinkClone fault safety */
        CHECK(FAILED(pClone(hl, &IID_IHlink, NULL, 0, NULL)), "HlinkClone NULL");
        CHECK(FAILED(pClone(hl, &IID_IHlink, NULL, 0, (void **)g_ro_page)), "HlinkClone RO");
        CHECK(FAILED(pClone(hl, &IID_IHlink, NULL, 0, (void **)g_na_page)), "HlinkClone NA");
        IHlink *hlc = NULL;
        CHECK(pClone(hl, &IID_IHlink, NULL, 0, (void **)&hlc) == S_OK && hlc, "HlinkClone RW");
        if (hlc) IHlink_Release(hlc);

        /* IHlinkBrowseContext + IEnumHLITEM */
        CHECK(FAILED(pCreateBC(NULL, &IID_IHlinkBrowseContext, NULL)), "CreateBC NULL");
        CHECK(FAILED(pCreateBC(NULL, &IID_IHlinkBrowseContext, (void **)g_ro_page)), "CreateBC RO");
        IHlinkBrowseContext *bc = NULL;
        CHECK(pCreateBC(NULL, &IID_IHlinkBrowseContext, (void **)&bc) == S_OK && bc, "CreateBC RW");
        if (bc) {
            check_qi_fault_safe("BrowseCtx:IBC", (IUnknown *)bc, &IID_IHlinkBrowseContext);
            check_qi_fault_safe("BrowseCtx:IPersist", (IUnknown *)bc, &IID_IPersist);
            check_qi_fault_safe("BrowseCtx:IMarshal", (IUnknown *)bc, &IID_IMarshal);
            IPersist *bcp = NULL;
            if (IHlinkBrowseContext_QueryInterface(bc, &IID_IPersist, (void **)&bcp) == S_OK && bcp) {
                CHECK(IPersist_GetClassID(bcp, NULL) == E_POINTER, "BC::GetClassID NULL");
                CHECK(IPersist_GetClassID(bcp, (CLSID *)g_ro_page) == E_POINTER, "BC::GetClassID RO");
                CLSID bccl = {0};
                CHECK(IPersist_GetClassID(bcp, &bccl) == S_OK, "BC::GetClassID RW");
                IPersist_Release(bcp);
            }

            /* Register / GetObject / GetBrowseWindowInfo / OnNavigateHlink / GetHlink / Enum / Clone */
            IMoniker *mk = NULL;
            CHECK(IHlink_GetMonikerReference(hl, HLINKGETREF_DEFAULT, &mk, NULL) == S_OK && mk, "GetMk for BC");
            if (mk) {
                CHECK(IHlinkBrowseContext_Register(bc, 0, (IUnknown *)hl, mk, (DWORD *)g_ro_page) == E_POINTER, "BC::Register RO");
                DWORD reg_cookie = 0;
                CHECK(IHlinkBrowseContext_Register(bc, 0, (IUnknown *)hl, mk, &reg_cookie) == S_OK, "BC::Register RW");
                CHECK(IHlinkBrowseContext_GetObject(bc, mk, FALSE, NULL) == E_POINTER, "BC::GetObject NULL");
                CHECK(IHlinkBrowseContext_GetObject(bc, mk, FALSE, (IUnknown **)g_ro_page) == E_POINTER, "BC::GetObject RO");
                IUnknown *got_o = NULL;
                CHECK(IHlinkBrowseContext_GetObject(bc, mk, FALSE, &got_o) == S_OK && got_o, "BC::GetObject RW");
                if (got_o) IUnknown_Release(got_o);
                IHlinkBrowseContext_Revoke(bc, reg_cookie);

                CHECK(IHlinkBrowseContext_OnNavigateHlink(bc, 0, mk, L"loc", L"NavItem", (ULONG *)g_ro_page) == E_POINTER, "BC::OnNav RO");
                ULONG hlid = 0;
                XMM_BEGIN();
                hr = IHlinkBrowseContext_OnNavigateHlink(bc, 0, mk, L"loc", L"NavItem", &hlid);
                XMM_END("BC::OnNavigateHlink");
                CHECK(hr == S_OK && hlid != 0, "BC::OnNav RW hr=0x%08lx id=%lu", (unsigned long)hr, (unsigned long)hlid);

                CHECK(IHlinkBrowseContext_GetHlink(bc, hlid, NULL) == E_POINTER, "BC::GetHlink NULL");
                CHECK(IHlinkBrowseContext_GetHlink(bc, hlid, (IHlink **)g_ro_page) == E_POINTER, "BC::GetHlink RO");
                CHECK(IHlinkBrowseContext_GetHlink(bc, hlid, (IHlink **)g_na_page) == E_POINTER, "BC::GetHlink NA");
                IHlink *hl_nav = NULL;
                CHECK(IHlinkBrowseContext_GetHlink(bc, hlid, &hl_nav) == S_OK && hl_nav, "BC::GetHlink RW");
                if (hl_nav) IHlink_Release(hl_nav);
                IMoniker_Release(mk);
            }

            HLBWINFO bwi;
            memset(&bwi, 0, sizeof(bwi));
            bwi.cbSize = sizeof(bwi);
            bwi.rcFramePos.right = 640;
            CHECK(IHlinkBrowseContext_SetBrowseWindowInfo(bc, &bwi) == S_OK, "BC::SetBWI");
            CHECK(IHlinkBrowseContext_GetBrowseWindowInfo(bc, NULL) == E_INVALIDARG, "BC::GetBWI NULL");
            CHECK(FAILED(IHlinkBrowseContext_GetBrowseWindowInfo(bc, (HLBWINFO *)g_ro_page)), "BC::GetBWI RO");
            HLBWINFO bwi2;
            memset(&bwi2, 0, sizeof(bwi2));
            bwi2.cbSize = sizeof(bwi2);
            CHECK(IHlinkBrowseContext_GetBrowseWindowInfo(bc, &bwi2) == S_OK && bwi2.rcFramePos.right == 640, "BC::GetBWI RW");

            /* EnumNavigationStack + IEnumHLITEM multi-out non-clobber & cursor preservation */
            CHECK(IHlinkBrowseContext_EnumNavigationStack(bc, 0, HLFNAMEF_DEFAULT, NULL) == E_POINTER, "BC::Enum NULL");
            CHECK(IHlinkBrowseContext_EnumNavigationStack(bc, 0, HLFNAMEF_DEFAULT, (IEnumHLITEM **)g_ro_page) == E_POINTER, "BC::Enum RO");
            IEnumHLITEM *en = NULL;
            CHECK(IHlinkBrowseContext_EnumNavigationStack(bc, 0, HLFNAMEF_DEFAULT, &en) == S_OK && en, "BC::Enum RW");
            if (en) {
                check_qi_fault_safe("EnumHLITEM", (IUnknown *)en, &IID_IEnumHLITEM);
                HLITEM item_sent;
                item_sent.uHLID = 0x11223344u;
                item_sent.pwzFriendlyName = (WCHAR *)(uintptr_t)0x55667788u;
                ULONG fetched_sent = 0x99887766u;
                CHECK(IEnumHLITEM_Next(en, 1, &item_sent, (ULONG *)g_ro_page) == E_POINTER, "Enum::Next (valid,RO)");
                CHECK(item_sent.uHLID == 0x11223344u && item_sent.pwzFriendlyName == (WCHAR *)(uintptr_t)0x55667788u,
                      "Enum::Next clobbered rgelt on RO pceltFetched");
                CHECK(IEnumHLITEM_Next(en, 1, (HLITEM *)g_ro_page, &fetched_sent) == E_POINTER, "Enum::Next (RO,valid)");
                CHECK(fetched_sent == 0x99887766u, "Enum::Next clobbered pceltFetched on RO rgelt");
                CHECK(IEnumHLITEM_Next(en, 1, (HLITEM *)g_na_page, &fetched_sent) == E_POINTER, "Enum::Next (NA,valid)");
                CHECK(fetched_sent == 0x99887766u, "Enum::Next clobbered pceltFetched on NA rgelt");

                /* Cursor must NOT have advanced on the failed Next calls above */
                HLITEM got_item = {0, NULL};
                ULONG got_n = 0;
                CHECK(IEnumHLITEM_Next(en, 1, &got_item, &got_n) == S_OK && got_n == 1 && got_item.pwzFriendlyName, "Enum::Next RW after fault");
                if (got_item.pwzFriendlyName) CoTaskMemFree(got_item.pwzFriendlyName);

                CHECK(IEnumHLITEM_Clone(en, NULL) == E_POINTER, "Enum::Clone NULL");
                CHECK(IEnumHLITEM_Clone(en, (IEnumHLITEM **)g_ro_page) == E_POINTER, "Enum::Clone RO");
                IEnumHLITEM *en2 = NULL;
                CHECK(IEnumHLITEM_Clone(en, &en2) == S_OK && en2, "Enum::Clone RW");
                if (en2) IEnumHLITEM_Release(en2);
                IEnumHLITEM_Release(en);
            }

            /* Clone (SysvScopedLock + XMM6-15 check) */
            CHECK(IHlinkBrowseContext_Clone(bc, NULL, &IID_IHlinkBrowseContext, NULL) == E_POINTER, "BC::Clone NULL");
            CHECK(IHlinkBrowseContext_Clone(bc, NULL, &IID_IHlinkBrowseContext, (IUnknown **)g_ro_page) == E_POINTER, "BC::Clone RO");
            IUnknown *bc2 = NULL;
            XMM_BEGIN();
            hr = IHlinkBrowseContext_Clone(bc, NULL, &IID_IHlinkBrowseContext, &bc2);
            XMM_END("BC::Clone");
            CHECK(hr == S_OK && bc2, "BC::Clone RW hr=0x%08lx", (unsigned long)hr);
            if (bc2) IUnknown_Release(bc2);
            IHlinkBrowseContext_Release(bc);
        }

        IHlink_Release(hl);
    }

    /* HlinkCreateExtensionServices + IAuthenticate (3-out non-clobber) + IHttpNegotiate */
    CHECK(FAILED(pCreateExt(L"X-Test: 1\r\n", NULL, L"user1", L"pass1", NULL, &IID_IExtensionServices, NULL)), "CreateExt NULL");
    CHECK(FAILED(pCreateExt(L"X-Test: 1\r\n", NULL, L"user1", L"pass1", NULL, &IID_IExtensionServices, (void **)g_ro_page)), "CreateExt RO");
    IExtensionServices *ext = NULL;
    CHECK(pCreateExt(L"X-Test: 1\r\n", (HWND)(uintptr_t)0x1234, L"user1", L"pass1", NULL, &IID_IExtensionServices, (void **)&ext) == S_OK && ext, "CreateExt RW");
    if (ext) {
        check_qi_fault_safe("ExtServ:IExt", (IUnknown *)ext, &IID_IExtensionServices);
        check_qi_fault_safe("ExtServ:IAuth", (IUnknown *)ext, &kIID_IAuthenticate_t);
        check_qi_fault_safe("ExtServ:IHttp", (IUnknown *)ext, &kIID_IHttpNegotiate_t);

        IAuthenticate *auth = NULL;
        if (IExtensionServices_QueryInterface(ext, &kIID_IAuthenticate_t, (void **)&auth) == S_OK && auth) {
            HWND hw_s = (HWND)(uintptr_t)0x1111u;
            WCHAR *u_s = (WCHAR *)(uintptr_t)0x2222u;
            WCHAR *p_s = (WCHAR *)(uintptr_t)0x3333u;
            CHECK(IAuthenticate_Authenticate(auth, (HWND *)g_ro_page, &u_s, &p_s) == E_POINTER && u_s == (WCHAR *)(uintptr_t)0x2222u && p_s == (WCHAR *)(uintptr_t)0x3333u, "Auth RO hwnd");
            CHECK(IAuthenticate_Authenticate(auth, &hw_s, (WCHAR **)g_ro_page, &p_s) == E_POINTER && hw_s == (HWND)(uintptr_t)0x1111u && p_s == (WCHAR *)(uintptr_t)0x3333u, "Auth RO user");
            CHECK(IAuthenticate_Authenticate(auth, &hw_s, &u_s, (WCHAR **)g_ro_page) == E_POINTER && hw_s == (HWND)(uintptr_t)0x1111u && u_s == (WCHAR *)(uintptr_t)0x2222u, "Auth RO pass");
            HWND hw = NULL; WCHAR *u = NULL, *p = NULL;
            CHECK(IAuthenticate_Authenticate(auth, &hw, &u, &p) == S_OK && hw == (HWND)(uintptr_t)0x1234 && u && wcscmp(u, L"user1") == 0 && p && wcscmp(p, L"pass1") == 0, "Auth RW");
            if (u) CoTaskMemFree(u);
            if (p) CoTaskMemFree(p);
            IAuthenticate_Release(auth);
        }

        IHttpNegotiate *hn = NULL;
        if (IExtensionServices_QueryInterface(ext, &kIID_IHttpNegotiate_t, (void **)&hn) == S_OK && hn) {
            CHECK(FAILED(IHttpNegotiate_BeginningTransaction(hn, L"http://a", NULL, 0, (WCHAR **)g_ro_page)), "BeginTx RO");
            WCHAR *hdr = NULL;
            CHECK(IHttpNegotiate_BeginningTransaction(hn, L"http://a", NULL, 0, &hdr) == S_OK && hdr, "BeginTx RW");
            if (hdr) CoTaskMemFree(hdr);
            CHECK(IHttpNegotiate_OnResponse(hn, 200, NULL, NULL, (WCHAR **)g_ro_page) == S_OK, "OnResp RO");
            IHttpNegotiate_Release(hn);
        }
        IExtensionServices_Release(ext);
    }

    /* HlinkParseDisplayName multi-out non-clobber + HlinkTranslateURL + HlinkGetSpecialReference */
    ULONG eaten_s = 0x7777u;
    IMoniker *pmk_s = (IMoniker *)(uintptr_t)0x8888u;
    CHECK(FAILED(pParse(NULL, L"http://example.com/", FALSE, &eaten_s, (IMoniker **)g_ro_page)) && eaten_s == 0x7777u, "HlinkParse (valid,RO)");
    CHECK(FAILED(pParse(NULL, L"http://example.com/", FALSE, (ULONG *)g_ro_page, &pmk_s)) && pmk_s == (IMoniker *)(uintptr_t)0x8888u, "HlinkParse (RO,valid)");
    CHECK(FAILED(pParse(NULL, L"http://example.com/", FALSE, (ULONG *)g_na_page, &pmk_s)) && pmk_s == (IMoniker *)(uintptr_t)0x8888u, "HlinkParse (NA,valid)");
    ULONG eaten = 0; IMoniker *pmk = NULL;
    CHECK(pParse(NULL, L"http://example.com/", FALSE, &eaten, &pmk) == S_OK && pmk && eaten > 0, "HlinkParse RW");
    if (pmk) IMoniker_Release(pmk);

    CHECK(FAILED(pTranslate(L"www.example.com", 0, NULL)), "TranslateURL NULL");
    CHECK(FAILED(pTranslate(L"www.example.com", 0, (WCHAR **)g_ro_page)), "TranslateURL RO");
    WCHAR *turl = NULL;
    hr = pTranslate(L"www.example.com", 0, &turl);
    CHECK(SUCCEEDED(hr) && turl, "TranslateURL RW hr=0x%08lx", (unsigned long)hr);
    if (turl) CoTaskMemFree(turl);

    CHECK(FAILED(pGetSpec(HLSR_HOME, NULL)), "GetSpecRef NULL");
    CHECK(FAILED(pGetSpec(HLSR_HOME, (WCHAR **)g_ro_page)), "GetSpecRef RO");

    FreeLibrary(h);
}

/* ================================================================== Part 2: ole32 marshal (src/marshal.cpp) */

static const IID kIID_TestObj = { 0x6b6b0013, 0x1440, 0x4111, { 0x88,0x13,0x22,0x33,0x44,0x55,0x66,0x77 } };
static const CLSID kCLSID_PSFactoryBuffer_t = { 0x00000320, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IPSFactoryBuffer_t = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const IID kIID_IRpcProxyBuffer_t = { 0xD5F56A34, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const IID kIID_IRpcStubBuffer_t = { 0xD5F56AFC, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };
static const IID kIID_IClientSecurity_t = { 0x0000013D, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const IID kIID_IMultiQI_t = { 0x00000020, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} TestComObj;

static HRESULT WINAPI tco_qi(IUnknown *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_TestObj) ||
        IsEqualIID(riid, &IID_IPersist) || IsEqualIID(riid, &IID_IOleWindow)) {
        *ppv = This;
        InterlockedIncrement(&((TestComObj *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tco_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((TestComObj *)This)->refs); }
static ULONG WINAPI tco_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((TestComObj *)This)->refs); }
static const IUnknownVtbl k_tco_vtbl = { tco_qi, tco_addref, tco_release };

typedef struct {
    TestComObj *obj;
    IStream *stm;
    HANDLE ev_ready;
    HANDLE ev_done;
} MtaMarshalCtx;

static DWORD WINAPI mta_marshal_thread(LPVOID arg)
{
    MtaMarshalCtx *c = (MtaMarshalCtx *)arg;
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)c->obj, &c->stm);
        SetEvent(c->ev_ready);
        WaitForSingleObject(c->ev_done, 5000);
        CoUninitialize();
    } else {
        SetEvent(c->ev_ready);
    }
    return 0;
}

static void test_marshal(void)
{
    TestComObj obj = { &k_tco_vtbl, 1 };
    LONG base = obj.refs;

    /* CoGetStandardMarshal */
    CHECK(CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL) == E_INVALIDARG, "CoGetStdMarshal NULL");
    CHECK(FAILED(CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (IMarshal **)g_ro_page)), "CoGetStdMarshal RO");
    CHECK(FAILED(CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (IMarshal **)g_na_page)), "CoGetStdMarshal NA");
    CHECK(obj.refs == base, "CoGetStdMarshal fault leaked obj ref %ld != %ld", (long)obj.refs, (long)base);

    IMarshal *sm = NULL;
    XMM_BEGIN();
    HRESULT hr = CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sm);
    XMM_END("CoGetStandardMarshal");
    CHECK(hr == S_OK && sm != NULL, "CoGetStdMarshal RW hr=0x%08lx", (unsigned long)hr);
    if (sm) {
        check_qi_fault_safe("StdMarshal", (IUnknown *)sm, &IID_IMarshal);
        CHECK(IMarshal_GetUnmarshalClass(sm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL) == E_POINTER, "SM::GetUnmarshalClass NULL");
        CHECK(IMarshal_GetUnmarshalClass(sm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_ro_page) == E_POINTER, "SM::GetUnmarshalClass RO");
        CHECK(IMarshal_GetMarshalSizeMax(sm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL) == E_POINTER, "SM::GetMarshalSizeMax NULL");
        CHECK(IMarshal_GetMarshalSizeMax(sm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_ro_page) == E_POINTER, "SM::GetMarshalSizeMax RO");
        IStream *tmp_stm = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &tmp_stm);
        if (tmp_stm) {
            CHECK(FAILED(IMarshal_UnmarshalInterface(sm, tmp_stm, &IID_IUnknown, NULL)), "SM::Unmarshal NULL");
            CHECK(FAILED(IMarshal_UnmarshalInterface(sm, tmp_stm, &IID_IUnknown, (void **)g_ro_page)), "SM::Unmarshal RO");
            IStream_Release(tmp_stm);
        }
        IMarshal_Release(sm);
    }
    CHECK(obj.refs == base, "StdMarshal release ref leak %ld != %ld", (long)obj.refs, (long)base);

    /* CoCreateFreeThreadedMarshaler + FtmInner::QueryInterface (TT_NOSP + XMM6-15!) */
    CHECK(CoCreateFreeThreadedMarshaler(NULL, NULL) == E_INVALIDARG, "CoCreateFTM NULL");
    CHECK(FAILED(CoCreateFreeThreadedMarshaler(NULL, (IUnknown **)g_ro_page)), "CoCreateFTM RO");
    CHECK(FAILED(CoCreateFreeThreadedMarshaler(NULL, (IUnknown **)g_na_page)), "CoCreateFTM NA");
    IUnknown *ftm_unk = NULL;
    XMM_BEGIN();
    hr = CoCreateFreeThreadedMarshaler(NULL, &ftm_unk);
    XMM_END("CoCreateFreeThreadedMarshaler");
    CHECK(hr == S_OK && ftm_unk != NULL, "CoCreateFTM RW hr=0x%08lx", (unsigned long)hr);
    if (ftm_unk) {
        check_qi_fault_safe("FtmInner:IUnk", ftm_unk, &IID_IUnknown);
        check_qi_fault_safe("FtmInner:IMarshal", ftm_unk, &IID_IMarshal);
        IMarshal *fm = NULL;
        if (IUnknown_QueryInterface(ftm_unk, &IID_IMarshal, (void **)&fm) == S_OK && fm) {
            CHECK(IMarshal_GetUnmarshalClass(fm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL) == E_POINTER, "FTM::GetUnmClass NULL");
            CHECK(IMarshal_GetUnmarshalClass(fm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_ro_page) == E_POINTER, "FTM::GetUnmClass RO");
            CHECK(IMarshal_GetMarshalSizeMax(fm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL) == E_POINTER, "FTM::GetSizeMax NULL");
            CHECK(IMarshal_GetMarshalSizeMax(fm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_ro_page) == E_POINTER, "FTM::GetSizeMax RO");
            CLSID fcl = {0}; DWORD fsz = 0;
            CHECK(IMarshal_GetUnmarshalClass(fm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &fcl) == S_OK, "FTM::GetUnmClass RW");
            CHECK(IMarshal_GetMarshalSizeMax(fm, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &fsz) == S_OK && fsz > 0, "FTM::GetSizeMax RW");
            IMarshal_Release(fm);
        }
        IUnknown_Release(ftm_unk);
    }

    /* CoGetMarshalSizeMax, CoMarshalInterThreadInterfaceInStream, CoUnmarshalInterface, CoGetPSClsid */
    CHECK(CoGetMarshalSizeMax(NULL, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == E_INVALIDARG, "CoGetMarshalSizeMax NULL");
    CHECK(FAILED(CoGetMarshalSizeMax((ULONG *)g_ro_page, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL)), "CoGetMarshalSizeMax RO");
    CHECK(FAILED(CoGetMarshalSizeMax((ULONG *)g_na_page, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL)), "CoGetMarshalSizeMax NA");

    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj, NULL) == E_INVALIDARG, "CoMarshalIT NULL");
    CHECK(FAILED(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj, (IStream **)g_ro_page)), "CoMarshalIT RO");
    CHECK(FAILED(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj, (IStream **)g_na_page)), "CoMarshalIT NA");
    CHECK(obj.refs == base, "CoMarshalIT fault leaked obj ref %ld != %ld", (long)obj.refs, (long)base);

    IStream *mstm = NULL;
    CHECK(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj, &mstm) == S_OK && mstm, "CoMarshalIT RW");
    if (mstm) {
        CHECK(CoUnmarshalInterface(mstm, &IID_IUnknown, NULL) == E_INVALIDARG, "CoUnmarshal NULL");
        CHECK(FAILED(CoUnmarshalInterface(mstm, &IID_IUnknown, (void **)g_ro_page)), "CoUnmarshal RO");
        CHECK(FAILED(CoUnmarshalInterface(mstm, &IID_IUnknown, (void **)g_na_page)), "CoUnmarshal NA");
        IUnknown *uout = NULL;
        CHECK(CoGetInterfaceAndReleaseStream(mstm, &IID_IUnknown, (void **)&uout) == S_OK && uout == (IUnknown *)&obj, "CoGetIfaceAndRel RW");
        if (uout) IUnknown_Release(uout);
    }
    CHECK(obj.refs == base, "CoUnmarshal roundtrip ref leak %ld != %ld", (long)obj.refs, (long)base);

    CHECK(CoGetPSClsid(&IID_IPersist, NULL) == E_INVALIDARG, "CoGetPSClsid NULL");
    CHECK(FAILED(CoGetPSClsid(&IID_IPersist, (CLSID *)g_ro_page)), "CoGetPSClsid RO");
    CHECK(FAILED(CoGetPSClsid(&IID_IPersist, (CLSID *)g_na_page)), "CoGetPSClsid NA");
    CLSID pscl = {0};
    CHECK(CoGetPSClsid(&IID_IPersist, &pscl) == S_OK, "CoGetPSClsid RW");

    /* IPSFactoryBuffer + IRpcProxyBuffer + IRpcStubBuffer + IOleWindow proxy */
    IPSFactoryBuffer *psfb = NULL;
    hr = CoGetClassObject(&kCLSID_PSFactoryBuffer_t, CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuffer_t, (void **)&psfb);
    CHECK(hr == S_OK && psfb != NULL, "CoGetClassObject(CLSID_PSFactoryBuffer) hr=0x%08lx", (unsigned long)hr);
    if (psfb) {
        check_qi_fault_safe("PSFactoryBuffer", (IUnknown *)psfb, &kIID_IPSFactoryBuffer_t);

        /* CreateProxy multi-out non-clobber */
        IRpcProxyBuffer *p_sent = (IRpcProxyBuffer *)(uintptr_t)0x12345678u;
        void *v_sent = (void *)(uintptr_t)0x87654321u;
        CHECK(IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IOleWindow, &p_sent, (void **)g_ro_page) == E_POINTER, "CreateProxy (valid,RO)");
        CHECK(p_sent == (IRpcProxyBuffer *)(uintptr_t)0x12345678u, "CreateProxy clobbered proxy on RO ppv");
        CHECK(IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IOleWindow, (IRpcProxyBuffer **)g_ro_page, &v_sent) == E_POINTER, "CreateProxy (RO,valid)");
        CHECK(v_sent == (void *)(uintptr_t)0x87654321u, "CreateProxy clobbered ppv on RO proxy");
        CHECK(IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IOleWindow, (IRpcProxyBuffer **)g_na_page, &v_sent) == E_POINTER, "CreateProxy (NA,valid)");
        CHECK(v_sent == (void *)(uintptr_t)0x87654321u, "CreateProxy clobbered ppv on NA proxy");

        IRpcProxyBuffer *pb = NULL;
        IOleWindow *owp = NULL;
        CHECK(IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IOleWindow, &pb, (void **)&owp) == S_OK && pb && owp, "CreateProxy RW");
        if (pb) {
            check_qi_fault_safe("Ole32ProxyBuffer", (IUnknown *)pb, &kIID_IRpcProxyBuffer_t);
            if (owp) {
                XMM_BEGIN();
                CHECK(IOleWindow_GetWindow(owp, NULL) == E_POINTER, "ProxyOleWindow::GetWindow NULL");
                CHECK(IOleWindow_GetWindow(owp, (HWND *)g_ro_page) == E_POINTER, "ProxyOleWindow::GetWindow RO");
                CHECK(IOleWindow_GetWindow(owp, (HWND *)g_na_page) == E_POINTER, "ProxyOleWindow::GetWindow NA");
                XMM_END("proxy_ole_window_get_window");
                IOleWindow_Release(owp);
            }
            IRpcProxyBuffer_Release(pb);
        }

        /* CreateStub + IRpcStubBuffer::QueryInterface & DebugServerQueryInterface */
        CHECK(IPSFactoryBuffer_CreateStub(psfb, &IID_IPersist, (IUnknown *)&obj, NULL) == E_POINTER, "CreateStub NULL");
        CHECK(IPSFactoryBuffer_CreateStub(psfb, &IID_IPersist, (IUnknown *)&obj, (IRpcStubBuffer **)g_ro_page) == E_POINTER, "CreateStub RO");
        CHECK(obj.refs == base, "CreateStub fault leaked server ref %ld != %ld", (long)obj.refs, (long)base);
        IRpcStubBuffer *sb = NULL;
        CHECK(IPSFactoryBuffer_CreateStub(psfb, &IID_IPersist, (IUnknown *)&obj, &sb) == S_OK && sb, "CreateStub RW");
        if (sb) {
            check_qi_fault_safe("Ole32StubBuffer", (IUnknown *)sb, &kIID_IRpcStubBuffer_t);
            LONG sref = obj.refs;
            CHECK(IRpcStubBuffer_DebugServerQueryInterface(sb, NULL) == E_POINTER, "Stub::DebugSQI NULL");
            CHECK(IRpcStubBuffer_DebugServerQueryInterface(sb, (void **)g_ro_page) == E_POINTER, "Stub::DebugSQI RO");
            CHECK(IRpcStubBuffer_DebugServerQueryInterface(sb, (void **)g_na_page) == E_POINTER, "Stub::DebugSQI NA");
            CHECK(obj.refs == sref, "Stub::DebugSQI fault leaked server ref %ld != %ld", (long)obj.refs, (long)sref);
            void *ds = NULL;
            CHECK(IRpcStubBuffer_DebugServerQueryInterface(sb, &ds) == S_OK && ds == &obj, "Stub::DebugSQI RW");
            if (ds) IRpcStubBuffer_DebugServerRelease(sb, ds);
            IRpcStubBuffer_Disconnect(sb);
            IRpcStubBuffer_Release(sb);
        }
        CHECK(obj.refs == base, "Stub lifecycle ref leak %ld != %ld", (long)obj.refs, (long)base);
        IPSFactoryBuffer_Release(psfb);
    }

    /* Cross-apartment InprocProxyManager: Unk, IMarshal, IClientSecurity, IMultiQI */
    MtaMarshalCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.obj = &obj;
    ctx.ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, mta_marshal_thread, &ctx, 0, NULL);
    if (th) {
        WaitForSingleObject(ctx.ev_ready, 5000);
        if (ctx.stm) {
            IUnknown *pm = NULL;
            hr = CoGetInterfaceAndReleaseStream(ctx.stm, &IID_IUnknown, (void **)&pm);
            CHECK(hr == S_OK && pm != NULL && pm != (IUnknown *)&obj, "Cross-apt unmarshal proxy hr=0x%08lx", (unsigned long)hr);
            if (pm) {
                check_qi_fault_safe("ProxyMgr:Unk", pm, &IID_IUnknown);
                check_qi_fault_safe("ProxyMgr:IMarshal", pm, &IID_IMarshal);
                check_qi_fault_safe("ProxyMgr:ICliSec", pm, &kIID_IClientSecurity_t);
                check_qi_fault_safe("ProxyMgr:IMultiQI", pm, &kIID_IMultiQI_t);

                IClientSecurity *cs = NULL;
                if (IUnknown_QueryInterface(pm, &kIID_IClientSecurity_t, (void **)&cs) == S_OK && cs) {
                    DWORD authn_s = 0x1111u;
                    CHECK(IClientSecurity_QueryBlanket(cs, pm, &authn_s, (DWORD *)g_ro_page, NULL, NULL, NULL, NULL, NULL) == E_POINTER && authn_s == 0x1111u,
                          "CliSec::QueryBlanket multi-out non-clobber");
                    CHECK(IClientSecurity_CopyProxy(cs, pm, NULL) == E_POINTER, "CliSec::CopyProxy NULL");
                    CHECK(IClientSecurity_CopyProxy(cs, pm, (IUnknown **)g_ro_page) == E_POINTER, "CliSec::CopyProxy RO");
                    IUnknown *cp = NULL;
                    CHECK(IClientSecurity_CopyProxy(cs, pm, &cp) == S_OK && cp, "CliSec::CopyProxy RW");
                    if (cp) IUnknown_Release(cp);
                    IClientSecurity_Release(cs);
                }
                IUnknown_Release(pm);
            }
        }
        SetEvent(ctx.ev_done);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (ctx.ev_ready) CloseHandle(ctx.ev_ready);
    if (ctx.ev_done) CloseHandle(ctx.ev_done);
}

/* ================================================================== Part 3: webservices.dll */

typedef HRESULT (WINAPI *PFN_WsCreateHeap)(SIZE_T, SIZE_T, const WS_HEAP_PROPERTY *, ULONG, WS_HEAP **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeHeap)(WS_HEAP *);
typedef HRESULT (WINAPI *PFN_WsCreateMessage)(WS_ENVELOPE_VERSION, WS_ADDRESSING_VERSION, const WS_MESSAGE_PROPERTY *, ULONG, WS_MESSAGE **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeMessage)(WS_MESSAGE *);
typedef HRESULT (WINAPI *PFN_WsInitializeMessage)(WS_MESSAGE *, WS_MESSAGE_INITIALIZATION, WS_MESSAGE *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetMessageProperty)(WS_MESSAGE *, WS_MESSAGE_PROPERTY_ID, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsSetHeader)(WS_MESSAGE *, WS_HEADER_TYPE, WS_TYPE, WS_WRITE_OPTION, const void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetHeader)(WS_MESSAGE *, WS_HEADER_TYPE, WS_TYPE, WS_READ_OPTION, WS_HEAP *, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsAddCustomHeader)(WS_MESSAGE *, const WS_ELEMENT_DESCRIPTION *, WS_WRITE_OPTION, const void *, ULONG, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetCustomHeader)(WS_MESSAGE *, const WS_ELEMENT_DESCRIPTION *, WS_REPEATING_HEADER_OPTION, ULONG, WS_READ_OPTION, WS_HEAP *, void *, ULONG, ULONG *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetHeaderAttributes)(WS_MESSAGE *, WS_XML_READER *, ULONG *, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateChannel)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_CHANNEL_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_CHANNEL **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeChannel)(WS_CHANNEL *);
typedef HRESULT (WINAPI *PFN_WsGetChannelProperty)(WS_CHANNEL *, WS_CHANNEL_PROPERTY_ID, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateListener)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_LISTENER_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_LISTENER **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeListener)(WS_LISTENER *);
typedef HRESULT (WINAPI *PFN_WsGetListenerProperty)(WS_LISTENER *, WS_LISTENER_PROPERTY_ID, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateServiceProxy)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_SECURITY_DESCRIPTION *, const WS_PROXY_PROPERTY *, ULONG, const WS_CHANNEL_PROPERTY *, ULONG, WS_SERVICE_PROXY **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeServiceProxy)(WS_SERVICE_PROXY *);
typedef HRESULT (WINAPI *PFN_WsGetServiceProxyProperty)(WS_SERVICE_PROXY *, WS_PROXY_PROPERTY_ID, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateServiceHost)(const void **, USHORT, const void *, ULONG, void **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeServiceHost)(void *);
typedef HRESULT (WINAPI *PFN_WsGetServiceHostProperty)(void *, ULONG, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateMetadata)(const void *, ULONG, void **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeMetadata)(void *);
typedef HRESULT (WINAPI *PFN_WsGetMetadataProperty)(void *, ULONG, void *, ULONG, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsGetMissingMetadataDocumentAddress)(void *, WS_ENDPOINT_ADDRESS **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateXmlBuffer)(WS_HEAP *, const WS_XML_BUFFER_PROPERTY *, ULONG, WS_XML_BUFFER **, WS_ERROR *);
typedef HRESULT (WINAPI *PFN_WsCreateXmlSecurityToken)(WS_XML_BUFFER *, void *, const void *, ULONG, void **, WS_ERROR *);
typedef void    (WINAPI *PFN_WsFreeSecurityToken)(void *);
typedef HRESULT (WINAPI *PFN_WsGetSecurityTokenProperty)(void *, ULONG, void *, ULONG, WS_HEAP *, WS_ERROR *);

typedef struct _WS_TEST_OP WS_TEST_OP;
typedef HRESULT (WINAPI *PFN_WS_TEST_ASYNC_FN)(HRESULT, WS_CALLBACK_MODEL, void *, WS_TEST_OP *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
struct _WS_TEST_OP { PFN_WS_TEST_ASYNC_FN function; };
typedef struct { void *i[5]; } WS_TEST_ASYNC_STATE;
typedef HRESULT (WINAPI *PFN_WsAsyncExecute)(WS_TEST_ASYNC_STATE *, PFN_WS_TEST_ASYNC_FN, WS_CALLBACK_MODEL, void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

static HRESULT WINAPI ws_dummy_step(HRESULT hr, WS_CALLBACK_MODEL model, void *state, WS_TEST_OP *next, const WS_ASYNC_CONTEXT *ctx, WS_ERROR *err)
{
    (void)hr; (void)model; (void)state; (void)ctx; (void)err;
    next->function = NULL;
    return S_OK;
}

static void test_webservices(void)
{
    HMODULE h = LoadLibraryA("webservices.dll");
    CHECK(h != NULL, "LoadLibraryA(webservices.dll)");
    if (!h) return;

    PFN_WsCreateHeap pCreateHeap = (PFN_WsCreateHeap)(void *)GetProcAddress(h, "WsCreateHeap");
    PFN_WsFreeHeap pFreeHeap = (PFN_WsFreeHeap)(void *)GetProcAddress(h, "WsFreeHeap");
    PFN_WsCreateMessage pCreateMsg = (PFN_WsCreateMessage)(void *)GetProcAddress(h, "WsCreateMessage");
    PFN_WsFreeMessage pFreeMsg = (PFN_WsFreeMessage)(void *)GetProcAddress(h, "WsFreeMessage");
    PFN_WsInitializeMessage pInitMsg = (PFN_WsInitializeMessage)(void *)GetProcAddress(h, "WsInitializeMessage");
    PFN_WsGetMessageProperty pGetMsgProp = (PFN_WsGetMessageProperty)(void *)GetProcAddress(h, "WsGetMessageProperty");
    PFN_WsSetHeader pSetHdr = (PFN_WsSetHeader)(void *)GetProcAddress(h, "WsSetHeader");
    PFN_WsGetHeader pGetHdr = (PFN_WsGetHeader)(void *)GetProcAddress(h, "WsGetHeader");
    PFN_WsAddCustomHeader pAddCustomHdr = (PFN_WsAddCustomHeader)(void *)GetProcAddress(h, "WsAddCustomHeader");
    PFN_WsGetCustomHeader pGetCustomHdr = (PFN_WsGetCustomHeader)(void *)GetProcAddress(h, "WsGetCustomHeader");
    PFN_WsGetHeaderAttributes pGetHdrAttr = (PFN_WsGetHeaderAttributes)(void *)GetProcAddress(h, "WsGetHeaderAttributes");
    PFN_WsCreateChannel pCreateCh = (PFN_WsCreateChannel)(void *)GetProcAddress(h, "WsCreateChannel");
    PFN_WsFreeChannel pFreeCh = (PFN_WsFreeChannel)(void *)GetProcAddress(h, "WsFreeChannel");
    PFN_WsGetChannelProperty pGetChProp = (PFN_WsGetChannelProperty)(void *)GetProcAddress(h, "WsGetChannelProperty");
    PFN_WsCreateListener pCreateLs = (PFN_WsCreateListener)(void *)GetProcAddress(h, "WsCreateListener");
    PFN_WsFreeListener pFreeLs = (PFN_WsFreeListener)(void *)GetProcAddress(h, "WsFreeListener");
    PFN_WsGetListenerProperty pGetLsProp = (PFN_WsGetListenerProperty)(void *)GetProcAddress(h, "WsGetListenerProperty");
    PFN_WsCreateServiceProxy pCreateSP = (PFN_WsCreateServiceProxy)(void *)GetProcAddress(h, "WsCreateServiceProxy");
    PFN_WsFreeServiceProxy pFreeSP = (PFN_WsFreeServiceProxy)(void *)GetProcAddress(h, "WsFreeServiceProxy");
    PFN_WsGetServiceProxyProperty pGetSPProp = (PFN_WsGetServiceProxyProperty)(void *)GetProcAddress(h, "WsGetServiceProxyProperty");
    PFN_WsCreateServiceHost pCreateSH = (PFN_WsCreateServiceHost)(void *)GetProcAddress(h, "WsCreateServiceHost");
    PFN_WsFreeServiceHost pFreeSH = (PFN_WsFreeServiceHost)(void *)GetProcAddress(h, "WsFreeServiceHost");
    PFN_WsGetServiceHostProperty pGetSHProp = (PFN_WsGetServiceHostProperty)(void *)GetProcAddress(h, "WsGetServiceHostProperty");
    PFN_WsCreateMetadata pCreateMD = (PFN_WsCreateMetadata)(void *)GetProcAddress(h, "WsCreateMetadata");
    PFN_WsFreeMetadata pFreeMD = (PFN_WsFreeMetadata)(void *)GetProcAddress(h, "WsFreeMetadata");
    PFN_WsGetMetadataProperty pGetMDProp = (PFN_WsGetMetadataProperty)(void *)GetProcAddress(h, "WsGetMetadataProperty");
    PFN_WsGetMissingMetadataDocumentAddress pGetMissing = (PFN_WsGetMissingMetadataDocumentAddress)(void *)GetProcAddress(h, "WsGetMissingMetadataDocumentAddress");
    PFN_WsCreateXmlBuffer pCreateBuf = (PFN_WsCreateXmlBuffer)(void *)GetProcAddress(h, "WsCreateXmlBuffer");
    PFN_WsCreateXmlSecurityToken pCreateTok = (PFN_WsCreateXmlSecurityToken)(void *)GetProcAddress(h, "WsCreateXmlSecurityToken");
    PFN_WsFreeSecurityToken pFreeTok = (PFN_WsFreeSecurityToken)(void *)GetProcAddress(h, "WsFreeSecurityToken");
    PFN_WsGetSecurityTokenProperty pGetTokProp = (PFN_WsGetSecurityTokenProperty)(void *)GetProcAddress(h, "WsGetSecurityTokenProperty");
    PFN_WsAsyncExecute pAsyncExec = (PFN_WsAsyncExecute)(void *)GetProcAddress(h, "WsAsyncExecute");
    CHECK(pCreateHeap && pCreateMsg && pGetMsgProp && pCreateCh && pGetChProp && pCreateLs && pGetLsProp &&
          pCreateSP && pGetSPProp && pCreateSH && pGetSHProp && pCreateMD && pGetMDProp && pCreateTok && pAsyncExec,
          "webservices exports");
    if (!pCreateHeap || !pCreateMsg || !pGetMsgProp || !pCreateCh || !pGetChProp || !pCreateLs || !pGetLsProp ||
        !pCreateSP || !pGetSPProp || !pCreateSH || !pGetSHProp || !pCreateMD || !pGetMDProp || !pCreateTok || !pAsyncExec)
        return;

    WS_HEAP *heap = NULL;
    CHECK(pCreateHeap(1024 * 1024, 4096, NULL, 0, &heap, NULL) == S_OK && heap, "WsCreateHeap");

    /* WsCreateMessage + WsGetMessageProperty + WsGetHeader + WsGetCustomHeader + WsGetHeaderAttributes */
    CHECK(FAILED(pCreateMsg(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, NULL, NULL)), "WsCreateMessage NULL");
    CHECK(FAILED(pCreateMsg(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, (WS_MESSAGE **)g_ro_page, NULL)), "WsCreateMessage RO");
    CHECK(FAILED(pCreateMsg(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, (WS_MESSAGE **)g_na_page, NULL)), "WsCreateMessage NA");

    WS_MESSAGE *msg = NULL;
    XMM_BEGIN();
    HRESULT hr = pCreateMsg(WS_ENVELOPE_VERSION_SOAP_1_2, WS_ADDRESSING_VERSION_1_0, NULL, 0, &msg, NULL);
    XMM_END("WsCreateMessage");
    CHECK(hr == S_OK && msg != NULL, "WsCreateMessage RW hr=0x%08lx", (unsigned long)hr);
    if (msg) {
        CHECK(FAILED(pGetMsgProp(msg, WS_MESSAGE_PROPERTY_STATE, NULL, sizeof(WS_MESSAGE_STATE), NULL)), "GetMsgProp STATE NULL");
        CHECK(FAILED(pGetMsgProp(msg, WS_MESSAGE_PROPERTY_STATE, g_ro_page, sizeof(WS_MESSAGE_STATE), NULL)), "GetMsgProp STATE RO");
        CHECK(FAILED(pGetMsgProp(msg, WS_MESSAGE_PROPERTY_STATE, g_na_page, sizeof(WS_MESSAGE_STATE), NULL)), "GetMsgProp STATE NA");
        CHECK(FAILED(pGetMsgProp(msg, WS_MESSAGE_PROPERTY_HEAP, g_ro_page, sizeof(WS_HEAP *), NULL)), "GetMsgProp HEAP RO");
        WS_MESSAGE_STATE mstate = (WS_MESSAGE_STATE)99;
        XMM_BEGIN();
        CHECK(pGetMsgProp(msg, WS_MESSAGE_PROPERTY_STATE, &mstate, sizeof(mstate), NULL) == S_OK && mstate == WS_MESSAGE_STATE_EMPTY, "GetMsgProp STATE RW");
        XMM_END("WsGetMessageProperty");

        if (pInitMsg && pSetHdr && pGetHdr && heap) {
            CHECK(pInitMsg(msg, WS_BLANK_MESSAGE, NULL, NULL) == S_OK, "WsInitializeMessage");
            WS_XML_STRING act = WS_XML_STRING_VALUE("http://example.com/act");
            CHECK(pSetHdr(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_WRITE_REQUIRED_VALUE, &act, sizeof(act), NULL) == S_OK, "WsSetHeader ACTION");
            CHECK(FAILED(pGetHdr(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_READ_REQUIRED_VALUE, heap, g_ro_page, sizeof(WS_XML_STRING), NULL)), "WsGetHeader RO");
            CHECK(FAILED(pGetHdr(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_READ_REQUIRED_VALUE, heap, g_na_page, sizeof(WS_XML_STRING), NULL)), "WsGetHeader NA");
            WS_XML_STRING got_act = {0};
            CHECK(pGetHdr(msg, WS_ACTION_HEADER, WS_XML_STRING_TYPE, WS_READ_REQUIRED_VALUE, heap, &got_act, sizeof(got_act), NULL) == S_OK &&
                  got_act.length == act.length, "WsGetHeader RW");

            /* WsGetCustomHeader multi-out non-clobber: value + headerAttributes */
            if (pAddCustomHdr && pGetCustomHdr) {
                WS_XML_STRING hname = WS_XML_STRING_VALUE("MyHdr");
                WS_XML_STRING hns = WS_XML_STRING_VALUE("http://example.com/ns");
                WS_ELEMENT_DESCRIPTION edesc;
                memset(&edesc, 0, sizeof(edesc));
                edesc.elementLocalName = &hname;
                edesc.elementNs = &hns;
                edesc.type = WS_UINT32_TYPE;
                ULONG val_in = 0x12345678u;
                CHECK(pAddCustomHdr(msg, &edesc, WS_WRITE_REQUIRED_VALUE, &val_in, sizeof(val_in), 0, NULL) == S_OK, "WsAddCustomHeader");

                ULONG val_sent = 0xCAFEBABEu;
                ULONG attr_sent = 0x55AA55AAu;
                CHECK(FAILED(pGetCustomHdr(msg, &edesc, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE, heap, &val_sent, sizeof(val_sent), (ULONG *)g_ro_page, NULL)),
                      "WsGetCustomHeader (valid,RO attr)");
                CHECK(val_sent == 0xCAFEBABEu, "WsGetCustomHeader clobbered value on RO attr");
                CHECK(FAILED(pGetCustomHdr(msg, &edesc, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE, heap, g_ro_page, sizeof(val_sent), &attr_sent, NULL)),
                      "WsGetCustomHeader (RO val,valid attr)");
                CHECK(attr_sent == 0x55AA55AAu, "WsGetCustomHeader clobbered attr on RO value");

                ULONG val_out = 0, attr_out = 0;
                CHECK(pGetCustomHdr(msg, &edesc, WS_SINGLETON_HEADER, 0, WS_READ_REQUIRED_VALUE, heap, &val_out, sizeof(val_out), &attr_out, NULL) == S_OK &&
                      val_out == 0x12345678u, "WsGetCustomHeader RW");
            }
        }
        if (pGetHdrAttr) {
            CHECK(FAILED(pGetHdrAttr(msg, NULL, (ULONG *)g_ro_page, NULL)), "WsGetHeaderAttributes RO");
        }
        pFreeMsg(msg);
    }

    /* WsCreateChannel + WsGetChannelProperty */
    CHECK(FAILED(pCreateCh(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, NULL, NULL)), "WsCreateChannel NULL");
    CHECK(FAILED(pCreateCh(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, (WS_CHANNEL **)g_ro_page, NULL)), "WsCreateChannel RO");
    CHECK(FAILED(pCreateCh(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, (WS_CHANNEL **)g_na_page, NULL)), "WsCreateChannel NA");
    WS_CHANNEL *ch = NULL;
    CHECK(pCreateCh(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &ch, NULL) == S_OK && ch, "WsCreateChannel RW");
    if (ch) {
        CHECK(FAILED(pGetChProp(ch, WS_CHANNEL_PROPERTY_STATE, NULL, sizeof(WS_CHANNEL_STATE), NULL)), "GetChProp NULL");
        CHECK(FAILED(pGetChProp(ch, WS_CHANNEL_PROPERTY_STATE, g_ro_page, sizeof(WS_CHANNEL_STATE), NULL)), "GetChProp RO");
        CHECK(FAILED(pGetChProp(ch, WS_CHANNEL_PROPERTY_STATE, g_na_page, sizeof(WS_CHANNEL_STATE), NULL)), "GetChProp NA");
        WS_CHANNEL_STATE cstate = (WS_CHANNEL_STATE)99;
        XMM_BEGIN();
        CHECK(pGetChProp(ch, WS_CHANNEL_PROPERTY_STATE, &cstate, sizeof(cstate), NULL) == S_OK && cstate == WS_CHANNEL_STATE_CREATED, "GetChProp RW");
        XMM_END("WsGetChannelProperty");
        pFreeCh(ch);
    }

    /* WsCreateListener + WsGetListenerProperty */
    CHECK(FAILED(pCreateLs(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, NULL, NULL)), "WsCreateListener NULL");
    CHECK(FAILED(pCreateLs(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, (WS_LISTENER **)g_ro_page, NULL)), "WsCreateListener RO");
    WS_LISTENER *ls = NULL;
    CHECK(pCreateLs(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &ls, NULL) == S_OK && ls, "WsCreateListener RW");
    if (ls) {
        CHECK(FAILED(pGetLsProp(ls, WS_LISTENER_PROPERTY_STATE, g_ro_page, sizeof(WS_LISTENER_STATE), NULL)), "GetLsProp RO");
        WS_LISTENER_STATE lstate = (WS_LISTENER_STATE)99;
        CHECK(pGetLsProp(ls, WS_LISTENER_PROPERTY_STATE, &lstate, sizeof(lstate), NULL) == S_OK && lstate == WS_LISTENER_STATE_CREATED, "GetLsProp RW");
        pFreeLs(ls);
    }

    /* WsCreateServiceProxy + WsGetServiceProxyProperty */
    CHECK(FAILED(pCreateSP(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, NULL, NULL)), "WsCreateServiceProxy NULL");
    CHECK(FAILED(pCreateSP(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, (WS_SERVICE_PROXY **)g_ro_page, NULL)), "WsCreateServiceProxy RO");
    WS_SERVICE_PROXY *sp = NULL;
    CHECK(pCreateSP(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, &sp, NULL) == S_OK && sp, "WsCreateServiceProxy RW");
    if (sp) {
        CHECK(FAILED(pGetSPProp(sp, WS_PROXY_PROPERTY_STATE, g_ro_page, sizeof(WS_SERVICE_PROXY_STATE), NULL)), "GetSPProp RO");
        WS_SERVICE_PROXY_STATE sps = (WS_SERVICE_PROXY_STATE)99;
        CHECK(pGetSPProp(sp, WS_PROXY_PROPERTY_STATE, &sps, sizeof(sps), NULL) == S_OK && sps == WS_SERVICE_PROXY_STATE_CREATED, "GetSPProp RW");
        pFreeSP(sp);
    }

    /* WsCreateServiceHost + WsGetServiceHostProperty */
    CHECK(FAILED(pCreateSH(NULL, 0, NULL, 0, NULL, NULL)), "WsCreateServiceHost NULL");
    CHECK(FAILED(pCreateSH(NULL, 0, NULL, 0, (void **)g_ro_page, NULL)), "WsCreateServiceHost RO");
    void *sh = NULL;
    CHECK(pCreateSH(NULL, 0, NULL, 0, &sh, NULL) == S_OK && sh, "WsCreateServiceHost RW");
    if (sh) {
        CHECK(FAILED(pGetSHProp(sh, 5 /* WS_SERVICE_PROPERTY_CLOSE_TIMEOUT */, g_ro_page, sizeof(ULONG), NULL)), "GetSHProp RO");
        ULONG ct = 0;
        CHECK(pGetSHProp(sh, 5 /* WS_SERVICE_PROPERTY_CLOSE_TIMEOUT */, &ct, sizeof(ct), NULL) == S_OK, "GetSHProp RW");
        pFreeSH(sh);
    }

    /* WsCreateMetadata + WsGetMetadataProperty + WsGetMissingMetadataDocumentAddress */
    CHECK(FAILED(pCreateMD(NULL, 0, NULL, NULL)), "WsCreateMetadata NULL");
    CHECK(FAILED(pCreateMD(NULL, 0, (void **)g_ro_page, NULL)), "WsCreateMetadata RO");
    void *md = NULL;
    CHECK(pCreateMD(NULL, 0, &md, NULL) == S_OK && md, "WsCreateMetadata RW");
    if (md) {
        CHECK(FAILED(pGetMDProp(md, 1 /* WS_METADATA_PROPERTY_STATE */, g_ro_page, sizeof(ULONG), NULL)), "GetMDProp RO");
        ULONG mds = 99;
        CHECK(pGetMDProp(md, 1 /* WS_METADATA_PROPERTY_STATE */, &mds, sizeof(mds), NULL) == S_OK, "GetMDProp RW");
        if (pGetMissing) {
            CHECK(FAILED(pGetMissing(md, (WS_ENDPOINT_ADDRESS **)g_ro_page, NULL)), "GetMissingMD RO");
        }
        pFreeMD(md);
    }

    /* WsCreateXmlSecurityToken + WsGetSecurityTokenProperty */
    if (pCreateBuf && heap) {
        WS_XML_BUFFER *xb = NULL;
        if (pCreateBuf(heap, NULL, 0, &xb, NULL) == S_OK && xb) {
            CHECK(FAILED(pCreateTok(xb, NULL, NULL, 0, NULL, NULL)), "WsCreateXmlSecTok NULL");
            CHECK(FAILED(pCreateTok(xb, NULL, NULL, 0, (void **)g_ro_page, NULL)), "WsCreateXmlSecTok RO");
            void *tok = NULL;
            if (pCreateTok(xb, NULL, NULL, 0, &tok, NULL) == S_OK && tok) {
                if (pGetTokProp) {
                    CHECK(FAILED(pGetTokProp(tok, 1, g_ro_page, sizeof(ULONG), heap, NULL)), "GetSecTokProp RO");
                }
                pFreeTok(tok);
            }
        }
    }

    /* WsAsyncExecute */
    WS_TEST_ASYNC_STATE ast;
    memset(&ast, 0, sizeof(ast));
    XMM_BEGIN();
    CHECK(FAILED(pAsyncExec((WS_TEST_ASYNC_STATE *)g_ro_page, ws_dummy_step, WS_SHORT_CALLBACK, NULL, NULL, NULL)), "WsAsyncExecute RO state");
    CHECK(pAsyncExec(&ast, ws_dummy_step, WS_SHORT_CALLBACK, NULL, NULL, NULL) == S_OK, "WsAsyncExecute RW");
    XMM_END("WsAsyncExecute");

    if (heap) pFreeHeap(heap);
    FreeLibrary(h);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc RO/NA pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect PAGE_READONLY");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx STA");

    test_hlink();
    test_marshal();
    test_webservices();

    /* Verify RO sentinel page was never modified */
    const unsigned char *ro = (const unsigned char *)g_ro_page;
    int ro_dirty = 0;
    for (int i = 0; i < 4096; i++) {
        if (ro[i] != 0xA5) { ro_dirty = 1; break; }
    }
    CHECK(!ro_dirty, "g_ro_page sentinel bytes modified!");

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H86_P3_COM13_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H86_P3_COM13_1440 OK\n");
    return 0;
}
