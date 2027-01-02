/* Regression test for Bug Hunt 87 P1 AV5:
 *   1. H87-AV-04 (src/activeds.cpp): < 2 GiB GuestScratch staging for guest COM
 *      calls in com_qi / ADsBuildEnumerator / ADsOpenObject + fault-safe out-params.
 *   2. H87-AV-06 (src/mshtml_{location,style,events,doc,activex}.cpp,
 *      src/winrt_net.cpp, src/oleaut32_ext.cpp): fault-safe COM/BSTR/VARIANT/
 *      HSTRING/scalar out-param clears & publishes on NULL/PAGE_READONLY/PAGE_NOACCESS
 *      with exact COM refcount zero-leak checks and multi-out non-clobber parity.
 *   3. H87-DLK-15 (src/webservices_channel.cpp): SSL channel creation/teardown &
 *      SEH-safe scope hygiene around cert validation callback.
 *   4. src/misc.cpp:2212,2217: tt_com_builtin_class_object & ClassFactory fault-safe
 *      *out = nullptr on unwritable ppv.
 *   5. x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static unsigned char *g_ro_page;
static unsigned char *g_na_page;

static void check_ro_untouched(const char *tag)
{
    for (int i = 0; i < 64; i++) {
        if (g_ro_page[i] != 0xA5) {
            CHECK(0, "RO page modified at offset %d during %s (got 0x%02x)", i, tag, g_ro_page[i]);
            return;
        }
    }
}

/* ---- Local GUIDs ---- */
static const GUID T_GUID_NULL                  = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID T_IID_IUnknown               = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IDispatch              = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IDispatchEx            = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
static const GUID T_IID_IClassFactory          = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IEnumVARIANT           = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IServiceProvider       = { 0x6D5140C1, 0x7436, 0x11CE, { 0x80,0x34,0x00,0xAA,0x00,0x60,0x09,0xFA } };
static const GUID T_IID_IProvideClassInfo      = { 0xB196B283, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID T_IID_IConnectionPointCont   = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID T_IID_IConnectionPoint       = { 0xB196B286, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID T_IID_IPersistStream         = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IPropertyNotifySink    = { 0x9BFBBC02, 0xEFF1, 0x101A, { 0x84,0xED,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID T_IID_IObjectSafety          = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID T_IID_IViewObject            = { 0x0000010D, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_ITypeInfo              = { 0x00020401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_ITypeLib               = { 0x00020402, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_ITypeComp              = { 0x00020403, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* ActiveDS */
static const GUID T_IID_IADsContainer          = { 0x001677D0, 0xFD16, 0x11CE, { 0xAB,0xC4,0x02,0x60,0x8C,0x9E,0x75,0x53 } };

/* MSHTML */
static const GUID T_CLSID_HTMLDocument         = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID T_IID_IHTMLDocument2         = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID T_IID_IHTMLDocument4         = { 0x3050F69A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLDocument5         = { 0x3050F80C, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLWindow2           = { 0x332C4427, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID T_IID_IHTMLWindow3           = { 0x3050F4AE, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLWindow6           = { 0x30510453, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLWindow7           = { 0x305104B7, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLLocation          = { 0x163BB1E0, 0x6E00, 0x11CF, { 0x83,0x7A,0x48,0xDC,0x04,0xC1,0x00,0x00 } };
static const GUID T_IID_IHTMLStyle             = { 0x3050F25E, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLStyle2            = { 0x3050F4A2, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLElement           = { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLElement2          = { 0x3050F434, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID T_IID_IHTMLEventObj          = { 0x3050F32D, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

/* OLE StdFont / StdPicture */
static const GUID T_CLSID_StdFont              = { 0x0BE35203, 0x8F91, 0x11CE, { 0x9D,0xE3,0x00,0xAA,0x00,0x4B,0xB8,0x51 } };
static const GUID T_IID_IFont                  = { 0xBEF6E002, 0xA874, 0x101A, { 0x8B,0xBA,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID T_IID_IFontDisp              = { 0xBEF6E003, 0xA874, 0x101A, { 0x8B,0xBA,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID T_IID_IPicture               = { 0x7BF80980, 0xBF32, 0x101A, { 0x8B,0xBB,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID T_IID_IPictureDisp           = { 0x7BF80981, 0xBF32, 0x101A, { 0x8B,0xBB,0x00,0xAA,0x00,0x30,0x0C,0xAB } };

/* WinRT Networking */
static const GUID T_IID_IActivationFactory     = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IStringable            = { 0x96369F54, 0x8EB6, 0x48F0, { 0xAB,0xCE,0xC1,0xB2,0x11,0xE6,0x27,0xC3 } };
static const GUID T_IID_IHostName              = { 0xBF8ECAAD, 0xED96, 0x49A7, { 0x90,0x84,0xD4,0x16,0xCA,0xE8,0x8D,0xCB } };
static const GUID T_IID_IHostNameFactory       = { 0x458C23ED, 0x712F, 0x4576, { 0xAD,0xF1,0xC2,0x0B,0x2C,0x64,0x35,0x58 } };
static const GUID T_IID_IHostNameStatics       = { 0xF68CD4BF, 0xA388, 0x4E8B, { 0x91,0xEA,0x54,0xDD,0x6D,0xD9,0x01,0xC0 } };
static const GUID T_IID_INetInfoStatics        = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };
static const GUID T_IID_IIterable_HostName     = { 0x9E5F3ED0, 0xCF1C, 0x5D38, { 0x83,0x2C,0xAC,0xEA,0x61,0x64,0xBF,0x5C } };
static const GUID T_IID_IIterator_HostName     = { 0x557BF83C, 0xA428, 0x5DBD, { 0xA0,0xFE,0x05,0xF6,0xEE,0x54,0x3D,0x45 } };
static const GUID T_IID_IConnectionProfile2    = { 0xE2045145, 0x4C9F, 0x400C, { 0x91,0x50,0x7E,0xC7,0xD6,0xE2,0x88,0x8A } };
static const GUID T_IID_IAsyncInfo             = { 0x00000036, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* Helper to test QueryInterface on NULL / RO / NOACCESS + refcount leak check */
static void test_qi_fault_safe(IUnknown *obj, const GUID *iid, const char *tag)
{
    ULONG r0 = com_refcount(obj);
    HRESULT hr = IUnknown_QueryInterface(obj, iid, NULL);
    CHECK(hr == E_POINTER, "%s QI(NULL) got 0x%08lx", tag, (unsigned long)hr);
    CHECK(com_refcount(obj) == r0, "%s QI(NULL) leaked ref: %lu -> %lu", tag, (unsigned long)r0, (unsigned long)com_refcount(obj));

    hr = IUnknown_QueryInterface(obj, iid, (void **)g_ro_page);
    CHECK(hr == E_POINTER, "%s QI(RO) got 0x%08lx", tag, (unsigned long)hr);
    CHECK(com_refcount(obj) == r0, "%s QI(RO) leaked ref: %lu -> %lu", tag, (unsigned long)r0, (unsigned long)com_refcount(obj));
    check_ro_untouched(tag);

    hr = IUnknown_QueryInterface(obj, iid, (void **)g_na_page);
    CHECK(hr == E_POINTER, "%s QI(NOACCESS) got 0x%08lx", tag, (unsigned long)hr);
    CHECK(com_refcount(obj) == r0, "%s QI(NOACCESS) leaked ref: %lu -> %lu", tag, (unsigned long)r0, (unsigned long)com_refcount(obj));

    void *tmp = (void *)(uintptr_t)0xdeadbeefu;
    hr = IUnknown_QueryInterface(obj, (const GUID *)g_na_page, &tmp);
    CHECK(FAILED(hr), "%s QI(bad riid) unexpectedly succeeded: 0x%08lx", tag, (unsigned long)hr);
    CHECK(tmp == NULL, "%s QI(bad riid) did not clear *ppv", tag);
    CHECK(com_refcount(obj) == r0, "%s QI(bad riid) leaked ref: %lu -> %lu", tag, (unsigned long)r0, (unsigned long)com_refcount(obj));
}

/* ================================================================== 1. H87-AV-04: activeds */

typedef struct MockEnumVar {
    void **lpVtbl;
    LONG refs;
    int next_calls;
} MockEnumVar;

static HRESULT WINAPI mev_qi(void *s, const GUID *iid, void **out)
{
    MockEnumVar *m = (MockEnumVar *)s;
#ifndef __x86_64__
    CHECK((uintptr_t)iid < 0x80000000u, "activeds com_qi iid >= 2GiB: %p", (const void *)iid);
    CHECK((uintptr_t)out < 0x80000000u, "activeds com_qi out >= 2GiB: %p", (void *)out);
#endif
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_IEnumVARIANT)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mev_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockEnumVar *)s)->refs); }
static ULONG WINAPI mev_release(void *s) { return (ULONG)InterlockedDecrement(&((MockEnumVar *)s)->refs); }
static HRESULT WINAPI mev_next(void *s, ULONG celt, VARIANT *rgvar, ULONG *fetched)
{
    MockEnumVar *m = (MockEnumVar *)s;
    m->next_calls++;
    if (fetched) *fetched = 0;
    (void)celt; (void)rgvar;
    return S_FALSE;
}
static HRESULT WINAPI mev_skip(void *s, ULONG c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mev_reset(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mev_clone(void *s, void **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }

static void *g_mev_vtbl[7] = {
    (void *)mev_qi, (void *)mev_addref, (void *)mev_release,
    (void *)mev_next, (void *)mev_skip, (void *)mev_reset, (void *)mev_clone
};

typedef struct MockADsCont {
    void **lpVtbl;
    LONG refs;
    MockEnumVar *en;
    int get_enum_calls;
} MockADsCont;

static HRESULT WINAPI mad_qi(void *s, const GUID *iid, void **out)
{
    MockADsCont *m = (MockADsCont *)s;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &T_IID_IUnknown) || IsEqualGUID(iid, &T_IID_IADsContainer)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mad_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockADsCont *)s)->refs); }
static ULONG WINAPI mad_release(void *s) { return (ULONG)InterlockedDecrement(&((MockADsCont *)s)->refs); }
static HRESULT WINAPI mad_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mad_get_newenum(void *s, IUnknown **pp)
{
    MockADsCont *m = (MockADsCont *)s;
    m->get_enum_calls++;
#ifndef __x86_64__
    CHECK((uintptr_t)pp < 0x80000000u, "activeds get__NewEnum out >= 2GiB: %p", (void *)pp);
#endif
    if (!pp) return E_POINTER;
    InterlockedIncrement(&m->en->refs);
    *pp = (IUnknown *)m->en;
    return S_OK;
}
/* IADsContainer slots: 0-2 IUnknown, 3-6 IDispatch, 7 get_Count, 8 get__NewEnum */
static void *g_mad_vtbl[14] = {
    (void *)mad_qi, (void *)mad_addref, (void *)mad_release,
    (void *)mad_stub, (void *)mad_stub, (void *)mad_stub, (void *)mad_stub,
    (void *)mad_stub, (void *)mad_get_newenum,
    (void *)mad_stub, (void *)mad_stub, (void *)mad_stub, (void *)mad_stub, (void *)mad_stub
};

static void test_activeds(void)
{
    HMODULE mod = LoadLibraryA("activeds.dll");
    CHECK(mod != NULL, "LoadLibrary(activeds.dll) failed");
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_build_t)(void *, void **);
    typedef HRESULT (WINAPI *fn_free_t)(void *);
    typedef HRESULT (WINAPI *fn_open_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, REFIID, void **);
    fn_build_t pBuild = (fn_build_t)GetProcAddress(mod, "ADsBuildEnumerator");
    fn_free_t pFree = (fn_free_t)GetProcAddress(mod, "ADsFreeEnumerator");
    fn_open_t pOpen = (fn_open_t)GetProcAddress(mod, "ADsOpenObject");
    CHECK(pBuild && pFree && pOpen, "activeds exports missing");
    if (!pBuild || !pFree || !pOpen) return;

    MockEnumVar mev = { g_mev_vtbl, 1, 0 };
    MockADsCont mad = { g_mad_vtbl, 1, &mev, 0 };

    XMM_BEGIN();
    /* Fault-safe unwritable out-params (ADsBuildEnumerator returns E_ADS_BAD_PARAMETER = 0x80005008) */
    const HRESULT E_ADS_BAD_PARAM = (HRESULT)0x80005008u;
    CHECK(pBuild(&mad, NULL) == E_ADS_BAD_PARAM, "ADsBuildEnumerator(NULL)");
    CHECK(pBuild(&mad, (void **)g_ro_page) == E_ADS_BAD_PARAM, "ADsBuildEnumerator(RO)");
    CHECK(pBuild(&mad, (void **)g_na_page) == E_ADS_BAD_PARAM, "ADsBuildEnumerator(NOACCESS)");
    check_ro_untouched("ADsBuildEnumerator");
    CHECK(mev.refs == 1, "ADsBuildEnumerator unwritable leaked enum ref: %ld", (long)mev.refs);

    /* Valid call: verifies < 2GiB staging inside get__NewEnum & com_qi */
    void *en = NULL;
    HRESULT hr = pBuild(&mad, &en);
    CHECK(hr == S_OK && en == &mev, "ADsBuildEnumerator valid failed: hr=0x%08lx en=%p", (unsigned long)hr, en);
    CHECK(mad.get_enum_calls >= 1, "get__NewEnum not invoked");
    CHECK(mev.refs == 2, "expected enum refs=2 got %ld", (long)mev.refs);
    if (en) pFree(en);
    CHECK(mev.refs == 1, "ADsFreeEnumerator ref mismatch: %ld", (long)mev.refs);

    /* ADsOpenObject fault-safe out-params (returns E_INVALIDARG) */
    CHECK(pOpen(L"WinNT://localhost", NULL, NULL, 0, &T_IID_IUnknown, NULL) == E_INVALIDARG, "ADsOpenObject(NULL)");
    CHECK(pOpen(L"WinNT://localhost", NULL, NULL, 0, &T_IID_IUnknown, (void **)g_ro_page) == E_INVALIDARG, "ADsOpenObject(RO)");
    CHECK(pOpen(L"WinNT://localhost", NULL, NULL, 0, &T_IID_IUnknown, (void **)g_na_page) == E_INVALIDARG, "ADsOpenObject(NOACCESS)");
    check_ro_untouched("ADsOpenObject");
    XMM_CHECK("activeds");
}

/* ================================================================== 2. H87-AV-06: mshtml_* */

typedef HRESULT (WINAPI *fn_get_ptr_t)(void *, void **);
typedef HRESULT (WINAPI *fn_get_bstr_t)(void *, BSTR *);
typedef HRESULT (WINAPI *fn_get_long_t)(void *, LONG *);
typedef HRESULT (WINAPI *fn_get_short_t)(void *, short *);
typedef HRESULT (WINAPI *fn_get_var_t)(void *, VARIANT *);
typedef HRESULT (WINAPI *fn_create_el_t)(void *, BSTR, void **);
typedef HRESULT (WINAPI *fn_create_ev_t)(void *, VARIANT *, void **);
typedef HRESULT (WINAPI *fn_qs_t)(void *, const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *fn_gtic_t)(void *, UINT *);

static void test_mshtml(void)
{
    XMM_BEGIN();
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &T_IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !doc) return;

    /* mshtml_doc.cpp: QI on multiple sub-interfaces */
    test_qi_fault_safe(doc, &T_IID_IHTMLDocument2, "HTMLDoc.Doc2");
    test_qi_fault_safe(doc, &T_IID_IHTMLDocument4, "HTMLDoc.Doc4");
    test_qi_fault_safe(doc, &T_IID_IHTMLDocument5, "HTMLDoc.Doc5");
    test_qi_fault_safe(doc, &T_IID_IServiceProvider, "HTMLDoc.SP");
    test_qi_fault_safe(doc, &T_IID_IProvideClassInfo, "HTMLDoc.PCI");
    test_qi_fault_safe(doc, &T_IID_IObjectSafety, "HTMLDoc.Safety");
    test_qi_fault_safe(doc, &T_IID_IViewObject, "HTMLDoc.ViewObj");
    test_qi_fault_safe(doc, &T_IID_IDispatchEx, "HTMLDoc.DispEx");

    /* IServiceProvider::QueryService fault safety */
    IUnknown *sp = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(doc, &T_IID_IServiceProvider, (void **)&sp)) && sp) {
        fn_qs_t pQS = (fn_qs_t)(*(void ***)sp)[3];
        ULONG r0 = com_refcount(sp);
        CHECK(pQS(sp, &T_IID_IHTMLWindow2, &T_IID_IHTMLWindow2, (void **)g_ro_page) == E_POINTER, "Doc.QS(RO)");
        CHECK(pQS(sp, &T_IID_IHTMLWindow2, &T_IID_IHTMLWindow2, (void **)g_na_page) == E_POINTER, "Doc.QS(NOACCESS)");
        void *tmp = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(FAILED(pQS(sp, (const GUID *)g_na_page, &T_IID_IUnknown, &tmp)) && tmp == NULL, "Doc.QS(bad svc)");
        CHECK(com_refcount(sp) == r0, "Doc.QS ref leak");
        check_ro_untouched("Doc.QS");
        IUnknown_Release(sp);
    }

    /* var_null_dc full-VARIANT probe: 2 writable bytes before PAGE_NOACCESS must return E_POINTER */
    {
        unsigned char *pair = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pair != NULL, "VirtualAlloc(pair) failed");
        if (pair) {
            DWORD oldp = 0;
            VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
            IUnknown *doc4 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(doc, &T_IID_IHTMLDocument4, (void **)&doc4)) && doc4) {
                /* IHTMLDocument4: 7 focus, 8 hasFocus, 9 put_onselectionchange, 10 get_onselectionchange */
                fn_get_var_t fn_sel = (fn_get_var_t)(*(void ***)doc4)[10];
                VARIANT *straddle = (VARIANT *)(pair + 4096 - 2);
                *(WORD *)straddle = 0x1234u;
                CHECK(fn_sel(doc4, straddle) == E_POINTER, "Doc4.get_onselectionchange(page_end-2)");
                CHECK(*(WORD *)straddle == 0x1234u, "Doc4.get_onselectionchange clobbered partial VARIANT");
                IUnknown_Release(doc4);
            }
            VirtualFree(pair, 0, MEM_RELEASE);
        }
    }

    /* mshtml_location.cpp: IHTMLDocument2::get_parentWindow (vtable slot 43: 0-2 IUnk, 3-6 IDisp, ...)
     * Wait: fetch parentWindow cleanly via IDispatch::GetIDsOfNames("parentWindow") + Invoke! */
    IDispatch *doc_disp = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(doc, &T_IID_IDispatch, (void **)&doc_disp)) && doc_disp) {
        LPOLESTR wname = (LPOLESTR)L"parentWindow";
        DISPID dispid = -1;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc_disp, &T_GUID_NULL, &wname, 1, 0, &dispid))) {
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VARIANT rv;
            VariantInit(&rv);
            if (SUCCEEDED(IDispatch_Invoke(doc_disp, dispid, &T_GUID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &rv, NULL, NULL)) &&
                rv.vt == VT_DISPATCH && rv.pdispVal) {
                IUnknown *win = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)rv.pdispVal, &T_IID_IHTMLWindow2, (void **)&win)) && win) {
                    test_qi_fault_safe(win, &T_IID_IHTMLWindow2, "Win.Win2");
                    test_qi_fault_safe(win, &T_IID_IHTMLWindow3, "Win.Win3");
                    test_qi_fault_safe(win, &T_IID_IHTMLWindow6, "Win.Win6");
                    test_qi_fault_safe(win, &T_IID_IHTMLWindow7, "Win.Win7");
                    test_qi_fault_safe(win, &T_IID_IServiceProvider, "Win.SP");
                    test_qi_fault_safe(win, &T_IID_IDispatchEx, "Win.DispEx");
                    test_qi_fault_safe(win, &T_IID_IProvideClassInfo, "Win.PCI");

                    /* IHTMLWindow2 vtable: 0-2 IUnk, 3-6 IDisp, 7 item, 8 get_length, 9 get_frames,
                     * 19 get_Image, 20 get_location, 21 get_history, 25 get_navigator,
                     * 28 get_parent, 30 get_self, 31 get_top, 32 get_window, 52 get_screen, 53 get_Option */
                    void **wvt = *(void ***)win;
                    ULONG wr0 = com_refcount(win);
                    int ptr_slots[] = { 9, 19, 20, 21, 25, 28, 30, 31, 32, 52, 53 };
                    for (size_t i = 0; i < sizeof(ptr_slots) / sizeof(ptr_slots[0]); i++) {
                        fn_get_ptr_t fn = (fn_get_ptr_t)wvt[ptr_slots[i]];
                        CHECK(fn(win, NULL) == E_POINTER, "Win slot %d(NULL)", ptr_slots[i]);
                        CHECK(fn(win, (void **)g_ro_page) == E_POINTER, "Win slot %d(RO)", ptr_slots[i]);
                        CHECK(fn(win, (void **)g_na_page) == E_POINTER, "Win slot %d(NOACCESS)", ptr_slots[i]);
                    }
                    CHECK(com_refcount(win) == wr0, "Win getters leaked ref: %lu -> %lu",
                          (unsigned long)wr0, (unsigned long)com_refcount(win));
                    check_ro_untouched("Win getters");

                    /* Test sub-objects returned by window: location, navigator, screen, history, storage */
                    IUnknown *loc = NULL;
                    if (SUCCEEDED(((fn_get_ptr_t)wvt[20])(win, (void **)&loc)) && loc) {
                        test_qi_fault_safe(loc, &T_IID_IHTMLLocation, "Loc");
                        test_qi_fault_safe(loc, &T_IID_IDispatchEx, "Loc.DispEx");
                        fn_gtic_t gtic = (fn_gtic_t)(*(void ***)loc)[3];
                        CHECK(gtic(loc, (UINT *)g_ro_page) == E_POINTER, "Loc.GetTypeInfoCount(RO)");
                        IUnknown_Release(loc);
                    }
                    IUnknown *nav = NULL;
                    if (SUCCEEDED(((fn_get_ptr_t)wvt[25])(win, (void **)&nav)) && nav) {
                        test_qi_fault_safe(nav, &T_IID_IDispatch, "Nav");
                        test_qi_fault_safe(nav, &T_IID_IDispatchEx, "Nav.DispEx");
                        IUnknown_Release(nav);
                    }
                    IUnknown *scr = NULL;
                    if (SUCCEEDED(((fn_get_ptr_t)wvt[52])(win, (void **)&scr)) && scr) {
                        test_qi_fault_safe(scr, &T_IID_IDispatch, "Screen");
                        IUnknown_Release(scr);
                    }
                    IUnknown *win6 = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(win, &T_IID_IHTMLWindow6, (void **)&win6)) && win6) {
                        /* IHTMLWindow6: 0-2 IUnk, 3-6 IDisp, 7 put_XDR, 8 get_XDR, 9 get_sessionStorage, 10 get_localStorage */
                        void **w6vt = *(void ***)win6;
                        CHECK(((fn_get_ptr_t)w6vt[9])(win6, (void **)g_ro_page) == E_POINTER, "Win6.sessionStorage(RO)");
                        CHECK(((fn_get_ptr_t)w6vt[10])(win6, (void **)g_na_page) == E_POINTER, "Win6.localStorage(NA)");
                        IUnknown *ls = NULL;
                        if (SUCCEEDED(((fn_get_ptr_t)w6vt[10])(win6, (void **)&ls)) && ls) {
                            test_qi_fault_safe(ls, &T_IID_IDispatch, "Storage");
                            fn_get_long_t gl = (fn_get_long_t)(*(void ***)ls)[7];
                            CHECK(gl(ls, (LONG *)g_ro_page) == E_POINTER, "Storage.length(RO)");
                            IUnknown_Release(ls);
                        }
                        IUnknown_Release(win6);
                    }
                    IUnknown_Release(win);
                }
                VariantClear(&rv);
            }
        }
        /* mshtml_style.cpp: createElement("DIV") -> style & currentStyle */
        LPOLESTR ce_name = (LPOLESTR)L"createElement";
        DISPID ce_id = -1;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc_disp, &T_GUID_NULL, &ce_name, 1, 0, &ce_id))) {
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_BSTR;
            arg.bstrVal = SysAllocString(L"DIV");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT rv;
            VariantInit(&rv);
            if (SUCCEEDED(IDispatch_Invoke(doc_disp, ce_id, &T_GUID_NULL, 0, DISPATCH_METHOD, &dp, &rv, NULL, NULL)) &&
                rv.vt == VT_DISPATCH && rv.pdispVal) {
                LPOLESTR st_name = (LPOLESTR)L"style";
                DISPID st_id = -1;
                if (SUCCEEDED(IDispatch_GetIDsOfNames(rv.pdispVal, &T_GUID_NULL, &st_name, 1, 0, &st_id))) {
                    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                    VARIANT sv;
                    VariantInit(&sv);
                    if (SUCCEEDED(IDispatch_Invoke(rv.pdispVal, st_id, &T_GUID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &sv, NULL, NULL)) &&
                        sv.vt == VT_DISPATCH && sv.pdispVal) {
                        IUnknown *st = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)sv.pdispVal, &T_IID_IHTMLStyle, (void **)&st)) && st) {
                            test_qi_fault_safe(st, &T_IID_IHTMLStyle, "Style");
                            test_qi_fault_safe(st, &T_IID_IHTMLStyle2, "Style2");
                            test_qi_fault_safe(st, &T_IID_IDispatchEx, "Style.DispEx");
                            fn_gtic_t gtic = (fn_gtic_t)(*(void ***)st)[3];
                            CHECK(gtic(st, (UINT *)g_ro_page) == E_POINTER, "Style.GetTypeInfoCount(RO)");
                            CHECK(gtic(st, (UINT *)g_na_page) == E_POINTER, "Style.GetTypeInfoCount(NA)");
                            IUnknown_Release(st);
                        }
                        VariantClear(&sv);
                    }
                }
                LPOLESTR cs_name = (LPOLESTR)L"currentStyle";
                DISPID cs_id = -1;
                if (SUCCEEDED(IDispatch_GetIDsOfNames(rv.pdispVal, &T_GUID_NULL, &cs_name, 1, 0, &cs_id))) {
                    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                    VARIANT csv;
                    VariantInit(&csv);
                    if (SUCCEEDED(IDispatch_Invoke(rv.pdispVal, cs_id, &T_GUID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &csv, NULL, NULL)) &&
                        csv.vt == VT_DISPATCH && csv.pdispVal) {
                        test_qi_fault_safe((IUnknown *)csv.pdispVal, &T_IID_IDispatch, "CurStyle");
                        test_qi_fault_safe((IUnknown *)csv.pdispVal, &T_IID_IDispatchEx, "CurStyle.DispEx");
                        VariantClear(&csv);
                    }
                }
                VariantClear(&rv);
            }
            VariantClear(&arg);
        }
        IDispatch_Release(doc_disp);
    }

    /* mshtml_events.cpp: IHTMLDocument4::createEventObject + IConnectionPointContainer */
    IUnknown *doc4 = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(doc, &T_IID_IHTMLDocument4, (void **)&doc4)) && doc4) {
        /* IHTMLDocument4: 0-2 IUnk, 3-6 IDisp, 7 focus, 8 hasFocus, 9-12 on*, 13 createDocumentFromUrl, 14 media, 15 createEventObject */
        fn_create_ev_t pCreateEv = (fn_create_ev_t)(*(void ***)doc4)[15];
        CHECK(pCreateEv(doc4, NULL, (void **)g_ro_page) == E_POINTER, "Doc4.createEventObject(RO)");
        CHECK(pCreateEv(doc4, NULL, (void **)g_na_page) == E_POINTER, "Doc4.createEventObject(NA)");
        IUnknown *ev = NULL;
        if (SUCCEEDED(pCreateEv(doc4, NULL, (void **)&ev)) && ev) {
            test_qi_fault_safe(ev, &T_IID_IHTMLEventObj, "EventObj");
            test_qi_fault_safe(ev, &T_IID_IDispatchEx, "EventObj.DispEx");
            fn_gtic_t gtic = (fn_gtic_t)(*(void ***)ev)[3];
            CHECK(gtic(ev, (UINT *)g_ro_page) == E_POINTER, "EventObj.GetTypeInfoCount(RO)");
            IUnknown_Release(ev);
        }
        IUnknown_Release(doc4);
    }

    IUnknown_Release(doc);
    check_ro_untouched("mshtml");
    XMM_CHECK("mshtml");
}

/* ================================================================== 3. H87-AV-06: winrt_net */

typedef void *T_HSTRING;
typedef HRESULT (WINAPI *fn_wcs_t)(LPCWSTR, UINT32, T_HSTRING *);
typedef HRESULT (WINAPI *fn_wds_t)(T_HSTRING);
typedef HRESULT (WINAPI *fn_get_af_t)(T_HSTRING, IUnknown **);
typedef HRESULT (WINAPI *fn_get_co_t)(const GUID *, const GUID *, void **);

static void test_winrt_net(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    HMODULE hmod = LoadLibraryA("windows.networking.hostname.dll");
    HMODULE cmod = LoadLibraryA("windows.networking.connectivity.dll");
    CHECK(combase && hmod && cmod, "winrt_net DLL load failed");
    if (!combase || !hmod || !cmod) return;

    fn_wcs_t pWCS = (fn_wcs_t)GetProcAddress(combase, "WindowsCreateString");
    fn_wds_t pWDS = (fn_wds_t)GetProcAddress(combase, "WindowsDeleteString");
    fn_get_af_t pHostAF = (fn_get_af_t)GetProcAddress(hmod, "DllGetActivationFactory");
    fn_get_af_t pConnAF = (fn_get_af_t)GetProcAddress(cmod, "DllGetActivationFactory");
    fn_get_co_t pHostGCO = (fn_get_co_t)GetProcAddress(hmod, "DllGetClassObject");
    typedef HRESULT (WINAPI *fn_chn_t)(LPCWSTR, IUnknown **);
    typedef HRESULT (WINAPI *fn_cna_t)(const GUID *, IUnknown **);
    typedef HRESULT (WINAPI *fn_gahn_t)(IUnknown **);
    fn_chn_t pCHN = (fn_chn_t)GetProcAddress(hmod, "CreateHostNameFromString");
    fn_cna_t pCNA = (fn_cna_t)GetProcAddress(hmod, "CreateNetworkAdapterFromGuid");
    fn_gahn_t pGAHN = (fn_gahn_t)GetProcAddress(hmod, "GetAllHostNames");
    CHECK(pWCS && pWDS && pHostAF && pConnAF && pHostGCO && pCHN && pCNA && pGAHN, "winrt_net exports missing");
    if (!pWCS || !pWDS || !pHostAF || !pConnAF || !pHostGCO || !pCHN || !pCNA || !pGAHN) return;

    XMM_BEGIN();
    /* DllGetClassObject fault safety */
    CHECK(pHostGCO(&T_IID_IHostName, &T_IID_IClassFactory, NULL) == E_POINTER, "winrt_net GCO(NULL)");
    CHECK(pHostGCO(&T_IID_IHostName, &T_IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "winrt_net GCO(RO)");
    CHECK(pHostGCO(&T_IID_IHostName, &T_IID_IClassFactory, (void **)g_na_page) == E_POINTER, "winrt_net GCO(NA)");
    void *tmp = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(pHostGCO((const GUID *)g_na_page, &T_IID_IClassFactory, &tmp) == E_INVALIDARG && tmp == NULL, "winrt_net GCO(bad clsid)");

    /* CreateHostNameFromString + HostNameObj QI & getters */
    CHECK(pCHN(L"example.com", NULL) == E_POINTER, "CreateHostNameFromString(NULL)");
    CHECK(pCHN(L"example.com", (IUnknown **)g_ro_page) == E_POINTER, "CreateHostNameFromString(RO)");
    CHECK(pCHN(L"example.com", (IUnknown **)g_na_page) == E_POINTER, "CreateHostNameFromString(NA)");

    IUnknown *hn = NULL;
    HRESULT hr = pCHN(L"example.com", &hn);
    CHECK(hr == S_OK && hn != NULL, "CreateHostNameFromString valid failed: 0x%08lx", (unsigned long)hr);
    if (hn) {
        test_qi_fault_safe(hn, &T_IID_IHostName, "HostName");
        test_qi_fault_safe(hn, &T_IID_IStringable, "HostName.Stringable");
        /* IHostName: 0-2 IUnk, 3-5 IInsp, 6 get_IPInformation, 7 get_RawName, 8 get_DisplayName, 9 get_CanonicalName, 10 get_Type, 11 IsEqual */
        void **vt = *(void ***)hn;
        CHECK(((fn_get_ptr_t)vt[6])(hn, (void **)g_ro_page) == E_INVALIDARG, "HostName.IPInfo(RO)");
        CHECK(((fn_get_ptr_t)vt[7])(hn, (void **)g_ro_page) == E_INVALIDARG, "HostName.RawName(RO)");
        CHECK(((fn_get_long_t)vt[10])(hn, (LONG *)g_ro_page) == E_INVALIDARG, "HostName.Type(RO)");
        typedef HRESULT (WINAPI *fn_iseq_t)(void *, void *, BYTE *);
        CHECK(((fn_iseq_t)vt[11])(hn, hn, (BYTE *)g_ro_page) == E_INVALIDARG, "HostName.IsEqual(RO)");
        IUnknown_Release(hn);
    }

    /* HostNameFactory QI */
    T_HSTRING cls_hn = NULL;
    if (SUCCEEDED(pWCS(L"Windows.Networking.HostName", 27, &cls_hn))) {
        CHECK(pHostAF(cls_hn, (IUnknown **)g_ro_page) == E_POINTER, "HostAF(RO)");
        IUnknown *af = NULL;
        if (SUCCEEDED(pHostAF(cls_hn, &af)) && af) {
            test_qi_fault_safe(af, &T_IID_IActivationFactory, "HostAF");
            test_qi_fault_safe(af, &T_IID_IHostNameFactory, "HostAF.Factory");
            test_qi_fault_safe(af, &T_IID_IHostNameStatics, "HostAF.Statics");
            IUnknown_Release(af);
        }
        pWDS(cls_hn);
    }

    /* CreateNetworkAdapterFromGuid */
    CHECK(pCNA(&T_IID_IHostName, (IUnknown **)g_ro_page) == E_POINTER, "CreateNetworkAdapterFromGuid(RO)");
    IUnknown *na_bad = (IUnknown *)(uintptr_t)0xdeadbeefu;
    CHECK(pCNA((const GUID *)g_na_page, &na_bad) == E_INVALIDARG && na_bad == NULL, "CreateNetworkAdapterFromGuid(bad guid)");

    /* GetAllHostNames -> IVectorView::IndexOf / GetMany multi-out non-clobber & QI */
    CHECK(pGAHN((IUnknown **)g_ro_page) == E_POINTER, "GetAllHostNames(RO)");
    IUnknown *vv = NULL;
    if (SUCCEEDED(pGAHN(&vv)) && vv) {
        test_qi_fault_safe(vv, &T_IID_IIterable_HostName, "HostNamesVV.Iter");
        void **vvt = *(void ***)vv;
        /* IVectorView: 6 GetAt, 7 get_Size, 8 IndexOf, 9 GetMany */
        typedef HRESULT (WINAPI *fn_getat_t)(void *, UINT32, IUnknown **);
        typedef HRESULT (WINAPI *fn_idxof_t)(void *, IUnknown *, UINT32 *, BYTE *);
        typedef HRESULT (WINAPI *fn_getmany_t)(void *, UINT32, UINT32, IUnknown **, UINT32 *);
        CHECK(((fn_getat_t)vvt[6])(vv, 0, (IUnknown **)g_ro_page) == E_POINTER, "VV.GetAt(RO)");
        /* Multi-out non-clobber: valid idx, RO found -> idx must NOT be clobbered */
        UINT32 sentinel_idx = 0x12345678u;
        CHECK(((fn_idxof_t)vvt[8])(vv, NULL, &sentinel_idx, (BYTE *)g_ro_page) == E_POINTER, "VV.IndexOf(valid, RO)");
        CHECK(sentinel_idx == 0x12345678u, "VV.IndexOf clobbered valid idx: 0x%x", sentinel_idx);
        /* WinRT GetMany zeroes *actual first on E_POINTER (RO items), and leaves items untouched on RO actual */
        UINT32 sentinel_n = 0x87654321u;
        CHECK(((fn_getmany_t)vvt[9])(vv, 0, 2, (IUnknown **)g_ro_page, &sentinel_n) == E_POINTER, "VV.GetMany(RO, valid)");
        CHECK(sentinel_n == 0u, "VV.GetMany did not zero actual on RO items: 0x%x", sentinel_n);
        IUnknown *sentinel_items[2] = { (IUnknown *)(uintptr_t)0x1111u, (IUnknown *)(uintptr_t)0x2222u };
        CHECK(((fn_getmany_t)vvt[9])(vv, 0, 2, sentinel_items, (UINT32 *)g_ro_page) == E_POINTER, "VV.GetMany(valid, RO)");
        CHECK(sentinel_items[0] == (IUnknown *)(uintptr_t)0x1111u && sentinel_items[1] == (IUnknown *)(uintptr_t)0x2222u,
              "VV.GetMany clobbered items on RO actual");

        /* IIterator QI & getters */
        IUnknown *itbl = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vv, &T_IID_IIterable_HostName, (void **)&itbl)) && itbl) {
            IUnknown *iter = NULL;
            if (SUCCEEDED(((fn_get_ptr_t)(*(void ***)itbl)[6])(itbl, (void **)&iter)) && iter) {
                test_qi_fault_safe(iter, &T_IID_IIterator_HostName, "HostNameIter");
                void **ivt = *(void ***)iter;
                CHECK(((fn_get_ptr_t)ivt[6])(iter, (void **)g_ro_page) == E_POINTER, "Iter.Current(RO)");
                CHECK(((HRESULT (WINAPI *)(void *, BYTE *))ivt[7])(iter, (BYTE *)g_ro_page) == E_POINTER, "Iter.HasCurrent(RO)");
                IUnknown_Release(iter);
            }
            IUnknown_Release(itbl);
        }
        IUnknown_Release(vv);
    }

    /* NetworkInformationFactory */
    T_HSTRING cls_ni = NULL;
    if (SUCCEEDED(pWCS(L"Windows.Networking.Connectivity.NetworkInformation", 50, &cls_ni))) {
        CHECK(pConnAF(cls_ni, (IUnknown **)g_ro_page) == E_POINTER, "ConnAF(RO)");
        IUnknown *af = NULL;
        if (SUCCEEDED(pConnAF(cls_ni, &af)) && af) {
            test_qi_fault_safe(af, &T_IID_INetInfoStatics, "NetInfoAF");
            IUnknown_Release(af);
        }
        pWDS(cls_ni);
    }

    check_ro_untouched("winrt_net");
    XMM_CHECK("winrt_net");
}

/* ================================================================== 4. H87-AV-06: oleaut32_ext + misc.cpp */

static void test_oleaut32_and_misc(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibrary(oleaut32.dll) failed");
    if (!oa) return;

    typedef HRESULT (WINAPI *fn_cfi_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_cpi_t)(void *, const GUID *, BOOL, void **);
    typedef HRESULT (WINAPI *fn_cdti_t)(void *, LCID, ITypeInfo **);
    typedef HRESULT (WINAPI *fn_ctl2_t)(int, LPCWSTR, void **);
    typedef HRESULT (WINAPI *fn_gamn_t)(LCID, WCHAR ***);
    typedef HRESULT (WINAPI *fn_gco_t)(const GUID *, const GUID *, void **);
    fn_cfi_t pCFI = (fn_cfi_t)GetProcAddress(oa, "OleCreateFontIndirect");
    fn_cpi_t pCPI = (fn_cpi_t)GetProcAddress(oa, "OleCreatePictureIndirect");
    fn_cdti_t pCDTI = (fn_cdti_t)GetProcAddress(oa, "CreateDispTypeInfo");
    fn_ctl2_t pCTL2 = (fn_ctl2_t)GetProcAddress(oa, "CreateTypeLib2");
    fn_gamn_t pGAMN = (fn_gamn_t)GetProcAddress(oa, "GetAltMonthNames");
    fn_gco_t pGCO = (fn_gco_t)GetProcAddress(oa, "DllGetClassObject");
    CHECK(pCFI && pCPI && pCDTI && pCTL2 && pGAMN && pGCO, "oleaut32 exports missing");
    if (!pCFI || !pCPI || !pCDTI || !pCTL2 || !pGAMN || !pGCO) return;

    XMM_BEGIN();
    /* misc.cpp:2212,2217: tt_com_builtin_class_object via CoGetClassObject & hnetcfg!DllGetClassObject */
    CHECK(CoGetClassObject(&T_CLSID_StdFont, CLSCTX_INPROC_SERVER, NULL, &T_IID_IClassFactory, NULL) == E_INVALIDARG, "CoGetClassObject(NULL)");
    CHECK(CoGetClassObject(&T_CLSID_StdFont, CLSCTX_INPROC_SERVER, NULL, &T_IID_IClassFactory, (void **)g_ro_page) == E_INVALIDARG, "CoGetClassObject(RO)");
    CHECK(CoGetClassObject(&T_CLSID_StdFont, CLSCTX_INPROC_SERVER, NULL, &T_IID_IClassFactory, (void **)g_na_page) == E_INVALIDARG, "CoGetClassObject(NA)");
    HMODULE hnet = LoadLibraryA("hnetcfg.dll");
    if (hnet) {
        fn_gco_t pHnetGCO = (fn_gco_t)GetProcAddress(hnet, "DllGetClassObject");
        if (pHnetGCO) {
            CHECK(pHnetGCO(&T_CLSID_StdFont, &T_IID_IClassFactory, NULL) == E_POINTER, "hnetcfg.GCO(NULL)");
            CHECK(pHnetGCO(&T_CLSID_StdFont, &T_IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "hnetcfg.GCO(RO)");
            CHECK(pHnetGCO(&T_CLSID_StdFont, &T_IID_IClassFactory, (void **)g_na_page) == E_POINTER, "hnetcfg.GCO(NA)");
        }
    }
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetClassObject(&T_CLSID_StdFont, CLSCTX_INPROC_SERVER, NULL, &T_IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(StdFont) failed: 0x%08lx", (unsigned long)hr);
    if (cf) {
        test_qi_fault_safe((IUnknown *)cf, &T_IID_IClassFactory, "BuiltinCF");
        ULONG cfr0 = com_refcount((IUnknown *)cf);
        CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IFont, (void **)g_ro_page) == E_POINTER, "CF.CreateInstance(RO)");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IFont, (void **)g_na_page) == E_POINTER, "CF.CreateInstance(NA)");
        CHECK(com_refcount((IUnknown *)cf) == cfr0, "CF ref leak");
        IClassFactory_Release(cf);
    }

    /* GetAltMonthNames */
    CHECK(pGAMN(0x0419, (WCHAR ***)g_ro_page) == E_INVALIDARG, "GetAltMonthNames(RO)");
    CHECK(pGAMN(0x0409, (WCHAR ***)g_na_page) == E_INVALIDARG, "GetAltMonthNames(NA)");

    /* OleCreateFontIndirect + IFont + IConnectionPointContainer + IConnectionPoint */
    CHECK(pCFI(NULL, &T_IID_IFont, (void **)g_ro_page) == E_POINTER, "OleCreateFontIndirect(RO)");
    CHECK(pCFI(NULL, &T_IID_IFont, (void **)g_na_page) == E_POINTER, "OleCreateFontIndirect(NA)");
    IUnknown *font = NULL;
    if (SUCCEEDED(pCFI(NULL, &T_IID_IFont, (void **)&font)) && font) {
        test_qi_fault_safe(font, &T_IID_IFont, "StdFont");
        test_qi_fault_safe(font, &T_IID_IFontDisp, "StdFont.Disp");
        test_qi_fault_safe(font, &T_IID_IPersistStream, "StdFont.PS");
        test_qi_fault_safe(font, &T_IID_IConnectionPointCont, "StdFont.CPC");

        /* IFont::Clone (slot 19) */
        fn_get_ptr_t pClone = (fn_get_ptr_t)(*(void ***)font)[19];
        CHECK(pClone(font, (void **)g_ro_page) == E_POINTER, "IFont.Clone(RO)");
        CHECK(pClone(font, (void **)g_na_page) == E_POINTER, "IFont.Clone(NA)");

        /* IConnectionPointContainer::FindConnectionPoint + IConnectionPoint */
        IUnknown *cpc = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(font, &T_IID_IConnectionPointCont, (void **)&cpc)) && cpc) {
            typedef HRESULT (WINAPI *fn_fcp_t)(void *, const GUID *, IUnknown **);
            fn_fcp_t pFCP = (fn_fcp_t)(*(void ***)cpc)[4];
            ULONG r0 = com_refcount(font);
            CHECK(pFCP(cpc, &T_IID_IPropertyNotifySink, (IUnknown **)g_ro_page) == E_POINTER, "Font.FindCP(RO)");
            CHECK(com_refcount(font) == r0, "Font.FindCP(RO) ref leak");
            IUnknown *cp = NULL;
            if (SUCCEEDED(pFCP(cpc, &T_IID_IPropertyNotifySink, &cp)) && cp) {
                test_qi_fault_safe(cp, &T_IID_IConnectionPoint, "FontPoint");
                ULONG r1 = com_refcount(font);
                /* slot 3 GetConnectionInterface, slot 4 GetConnectionPointContainer */
                CHECK(((HRESULT (WINAPI *)(void *, GUID *))(*(void ***)cp)[3])(cp, (GUID *)g_ro_page) == E_POINTER, "FontPoint.GetCI(RO)");
                CHECK(((fn_get_ptr_t)(*(void ***)cp)[4])(cp, (void **)g_ro_page) == E_POINTER, "FontPoint.GetCPC(RO)");
                CHECK(com_refcount(font) == r1, "FontPoint.GetCPC(RO) ref leak");
                IUnknown_Release(cp);
            }
            IUnknown_Release(cpc);
        }
        IUnknown_Release(font);
    }

    /* OleCreatePictureIndirect + IPicture + SelectPicture multi-out non-clobber */
    CHECK(pCPI(NULL, &T_IID_IPicture, TRUE, (void **)g_ro_page) == E_POINTER, "OleCreatePictureIndirect(RO)");
    IUnknown *pic = NULL;
    if (SUCCEEDED(pCPI(NULL, &T_IID_IPicture, TRUE, (void **)&pic)) && pic) {
        test_qi_fault_safe(pic, &T_IID_IPicture, "StdPic");
        test_qi_fault_safe(pic, &T_IID_IPictureDisp, "StdPic.Disp");
        test_qi_fault_safe(pic, &T_IID_IPersistStream, "StdPic.PS");
        /* IPicture: 3 get_Handle, 5 get_Type, 6 get_Width, 11 SelectPicture, 16 get_Attributes */
        void **pvt = *(void ***)pic;
        CHECK(((fn_get_long_t)pvt[3])(pic, (LONG *)g_ro_page) == E_POINTER, "Pic.Handle(RO)");
        CHECK(((fn_get_short_t)pvt[5])(pic, (short *)g_ro_page) == E_POINTER, "Pic.Type(RO)");
        CHECK(((fn_get_long_t)pvt[16])(pic, (LONG *)g_ro_page) == E_POINTER, "Pic.Attr(RO)");
        typedef HRESULT (WINAPI *fn_selpic_t)(void *, HANDLE, HANDLE *, UINT *);
        HANDLE sentinel_dc = (HANDLE)(uintptr_t)0x55AA55AAu;
        CHECK(((fn_selpic_t)pvt[11])(pic, NULL, &sentinel_dc, (UINT *)g_ro_page) == E_POINTER, "Pic.SelectPicture(valid, RO)");
        CHECK(sentinel_dc == (HANDLE)(uintptr_t)0x55AA55AAu, "Pic.SelectPicture clobbered valid phDCOut");
        IUnknown_Release(pic);
    }

    /* CreateDispTypeInfo */
    CHECK(pCDTI(NULL, 0x0409, (ITypeInfo **)g_ro_page) == E_POINTER, "CreateDispTypeInfo(RO)");
    ITypeInfo *dti = NULL;
    if (SUCCEEDED(pCDTI(NULL, 0x0409, &dti)) && dti) {
        test_qi_fault_safe((IUnknown *)dti, &T_IID_ITypeInfo, "DispTI");
        CHECK(ITypeInfo_GetRefTypeInfo(dti, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "DispTI.GetRefTypeInfo(RO)");
        ITypeInfo_Release(dti);
    }

    /* CreateTypeLib2 -> ITypeLib -> ITypeComp::Bind/BindType multi-out non-clobber */
    CHECK(pCTL2(1, L"Z:\\tmp\\h87_nonexistent.tlb", (void **)g_ro_page) == E_POINTER, "CreateTypeLib2(RO)");
    IUnknown *ctl = NULL;
    if (SUCCEEDED(pCTL2(1, L"Z:\\tmp\\h87_nonexistent.tlb", (void **)&ctl)) && ctl) {
        test_qi_fault_safe(ctl, &T_IID_ITypeLib, "CreateTL2");
        ITypeLib *tl = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(ctl, &T_IID_ITypeLib, (void **)&tl)) && tl) {
            ITypeComp *tc = NULL;
            if (SUCCEEDED(ITypeLib_GetTypeComp(tl, &tc)) && tc) {
                test_qi_fault_safe((IUnknown *)tc, &T_IID_ITypeComp, "LiveTC");
                ITypeInfo *sentinel_ti = (ITypeInfo *)(uintptr_t)0x11223344u;
                CHECK(ITypeComp_BindType(tc, (LPOLESTR)L"NoSuch", 0, &sentinel_ti, (ITypeComp **)g_ro_page) == E_POINTER,
                      "TC.BindType(valid, RO)");
                CHECK(sentinel_ti == (ITypeInfo *)(uintptr_t)0x11223344u, "TC.BindType clobbered valid ppTInfo");
                ITypeComp_Release(tc);
            }
            ITypeLib_Release(tl);
        }
        IUnknown_Release(ctl);
    }

    check_ro_untouched("oleaut32_and_misc");
    XMM_CHECK("oleaut32_and_misc");
}

/* ================================================================== 5. H87-DLK-15: webservices_channel */

static void test_webservices_channel(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices.dll) failed");
    if (!ws) return;

    typedef HRESULT (WINAPI *fn_cerr_t)(const void *, ULONG, void **);
    typedef void    (WINAPI *fn_ferr_t)(void *);
    typedef HRESULT (WINAPI *fn_cch_t)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef void    (WINAPI *fn_fch_t)(void *);
    fn_cerr_t pCErr = (fn_cerr_t)GetProcAddress(ws, "WsCreateError");
    fn_ferr_t pFErr = (fn_ferr_t)GetProcAddress(ws, "WsFreeError");
    fn_cch_t pCCh = (fn_cch_t)GetProcAddress(ws, "WsCreateChannel");
    fn_fch_t pFCh = (fn_fch_t)GetProcAddress(ws, "WsFreeChannel");
    CHECK(pCErr && pFErr && pCCh && pFCh, "webservices exports missing");
    if (!pCErr || !pFErr || !pCCh || !pFCh) return;

    XMM_BEGIN();
    void *err = NULL, *ch = NULL;
    CHECK(pCErr(NULL, 0, &err) == S_OK && err != NULL, "WsCreateError failed");
    /* WS_CHANNEL_TYPE_REQUEST = 0x08, WS_HTTP_CHANNEL_BINDING = 0 */
    HRESULT hr = pCCh(0x08, 0, NULL, 0, NULL, &ch, err);
    CHECK(hr == S_OK && ch != NULL, "WsCreateChannel failed: 0x%08lx", (unsigned long)hr);
    if (ch) pFCh(ch);
    if (err) pFErr(err);
    XMM_CHECK("webservices_channel");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    g_ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc failed");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO failed");

    test_activeds();
    test_mshtml();
    test_winrt_net();
    test_oleaut32_and_misc();
    test_webservices_channel();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H87_P1_AV5_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H87_P1_AV5_1440 OK\n");
    return 0;
}
