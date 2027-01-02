/*
 * Dual-arch regression test for Hunt 85 P3 COM Part 5 (H84-AV-12 + SysvScopedLock):
 *   - src/uiautomation.cpp (IUIAutomation*, IUIAutomationCacheRequest, conditions,
 *     IUIAutomationElement, UiaHostProviderFromHwnd, UiaGetReserved*, UiaGetRootNode)
 *   - src/msctf.cpp (ITfThreadMgr*, ITfDocumentMgr*, ITfContext*, ITfRange*,
 *     ITfProperty*, ITfCompartmentMgr*, ITfInputProcessorProfiles*, ITfCategoryMgr*,
 *     ITfDisplayAttributeMgr*, ITfLangBarMgr*, TF_* C exports)
 *
 * Verifies:
 *   1. NULL, PAGE_READONLY, PAGE_NOACCESS out-parameter fault safety (never crashes,
 *      RO sentinel untouched, exact zero refcount leaks).
 *   2. Concurrent VirtualProtect(PAGE_READONLY <-> PAGE_READWRITE) TOCTOU publish race
 *      with exact zero refcount leaks across both UIA and MSCTF.
 *   3. XMM6-15 register preservation across WINAPI calls on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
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
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw)
        ((IUnknown *)rw)->lpVtbl->Release((IUnknown *)rw);
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Release ref %lu != %lu",
          tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ---- Flipper thread for concurrent VirtualProtect TOCTOU publish races ---- */
typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI flip_thread_proc(LPVOID arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
        InterlockedIncrement(&fc->flips);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ================================================================== 1. UIAutomation */

static const CLSID CLSID_CUIAutomation_t  = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
static const CLSID CLSID_CUIAutomation8_t = { 0xe22ad333, 0xb25f, 0x460c, { 0x83,0xd0,0x05,0x81,0x10,0x73,0x95,0xc9 } };
static const IID IID_IUIAutomation_t     = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee } };
static const IID IID_IUIAutomation2_t    = { 0x34723aff, 0x0c9d, 0x49d0, { 0x98,0x96,0x7a,0xb5,0x2d,0xf8,0xcd,0x8a } };
static const IID IID_IUIAutomationElement_t = { 0xd22108aa, 0x8ac5, 0x49a5, { 0x83,0x7b,0x37,0xbb,0xb3,0xd7,0x59,0x1e } };
static const IID IID_IUIAutomationBoolCondition_t = { 0x1b4e1f2e, 0x75eb, 0x4d0b, { 0x89,0x52,0x5a,0x69,0x98,0x8e,0x23,0x07 } };
static const IID IID_IUIAutomationPropertyCondition_t = { 0x99ebf2cb, 0x5578, 0x4267, { 0x9a,0xd4,0xaf,0xd6,0xea,0x77,0xe9,0x4b } };
static const IID IID_IUIAutomationAndCondition_t = { 0xa7d0af36, 0xb912, 0x45fe, { 0x98,0x55,0x09,0x1d,0xdc,0x17,0x4a,0xec } };
static const IID IID_IUIAutomationNotCondition_t = { 0xf528b657, 0x847b, 0x498c, { 0x88,0x96,0xd5,0x2b,0x56,0x54,0x07,0xa1 } };
static const IID IID_IUIAutomationCacheRequest_t = { 0xb32a92b5, 0xbc25, 0x4078, { 0x9c,0x08,0xd7,0xee,0x95,0xc4,0x8e,0x03 } };
static const IID IID_IRawElementProviderSimple_t = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c } };

typedef HRESULT (WINAPI *fn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *fn_UiaOutPtr)(void *self, void **out);
typedef HRESULT (WINAPI *fn_UiaOutInt)(void *self, int *out);
typedef HRESULT (WINAPI *fn_UiaOutBstr)(void *self, BSTR *out);
typedef HRESULT (WINAPI *fn_UiaOutVar)(void *self, VARIANT *out);
typedef HRESULT (WINAPI *fn_UiaPropCond)(void *self, int pid, VARIANT v, void **out);
typedef HRESULT (WINAPI *fn_UiaAndCond)(void *self, void *c1, void *c2, void **out);
typedef HRESULT (WINAPI *fn_UiaNotCond)(void *self, void *c1, void **out);
typedef HRESULT (WINAPI *fn_UiaProgName)(void *self, int id, BSTR *out);
typedef HRESULT (WINAPI *fn_UiaIntSaToNative)(void *self, SAFEARRAY *sa, int **arr, int *cnt);
typedef HRESULT (WINAPI *fn_UiaPollPatterns)(void *self, void *el, SAFEARRAY **ids, SAFEARRAY **names);
typedef HRESULT (WINAPI *fn_UiaCacheAdd)(void *self, int id);
typedef HRESULT (WINAPI *fn_UiaCachePutInt)(void *self, int v);
typedef HRESULT (WINAPI *fn_UiaCachePutCond)(void *self, void *c);
typedef HRESULT (WINAPI *fn_UiaGetNativeArr)(void *self, void ***arr, int *cnt);
typedef HRESULT (WINAPI *fn_UiaElGetProp)(void *self, int pid, VARIANT *out);
typedef HRESULT (WINAPI *fn_UiaGetReserved)(IUnknown **out);
typedef HRESULT (WINAPI *fn_UiaGetRootNode)(void **out);
typedef BOOL    (WINAPI *fn_UiaNodeRelease)(void *hnode);
typedef HRESULT (WINAPI *fn_UiaHostProvFromHwnd)(HWND hwnd, void **out);

static void test_uiautomation(void)
{
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!hUia) return;

    /* 1. DllGetClassObject + ClassFactory fault-safety */
    fn_DllGetClassObject gco = (fn_DllGetClassObject)(void *)GetProcAddress(hUia, "DllGetClassObject");
    CHECK(gco != NULL, "uia DllGetClassObject");
    if (gco) {
        CHECK(gco(&CLSID_CUIAutomation_t, &IID_IClassFactory, NULL) == E_POINTER, "uia GCO NULL");
        CHECK(gco(&CLSID_CUIAutomation_t, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "uia GCO RO");
        CHECK(gco(&CLSID_CUIAutomation_t, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "uia GCO NA");

        IClassFactory *cf = NULL;
        HRESULT hr = gco(&CLSID_CUIAutomation_t, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "uia GCO RW hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && cf) {
            check_qi_fault_safe("UiaCF", (IUnknown *)cf, &IID_IClassFactory);
            CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUIAutomation_t, NULL) == E_POINTER, "UiaCF CI NULL");
            CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUIAutomation_t, (void **)g_ro_page) == E_POINTER, "UiaCF CI RO");
            CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &IID_IUIAutomation_t, (void **)g_na_page) == E_POINTER, "UiaCF CI NA");
            CHECK(cf->lpVtbl->Release(cf) == 0, "UiaCF release");
        }
    }

    /* 2. C API exports: UiaGetReserved*, UiaGetRootNode, UiaHostProviderFromHwnd */
    fn_UiaGetReserved pNotSup = (fn_UiaGetReserved)(void *)GetProcAddress(hUia, "UiaGetReservedNotSupportedValue");
    fn_UiaGetReserved pMixed  = (fn_UiaGetReserved)(void *)GetProcAddress(hUia, "UiaGetReservedMixedAttributeValue");
    fn_UiaGetRootNode pRoot   = (fn_UiaGetRootNode)(void *)GetProcAddress(hUia, "UiaGetRootNode");
    fn_UiaNodeRelease pRel    = (fn_UiaNodeRelease)(void *)GetProcAddress(hUia, "UiaNodeRelease");
    fn_UiaHostProvFromHwnd pHost = (fn_UiaHostProvFromHwnd)(void *)GetProcAddress(hUia, "UiaHostProviderFromHwnd");
    if (pNotSup) {
        CHECK(FAILED(pNotSup(NULL)), "UiaGetReservedNotSupportedValue NULL");
        CHECK(FAILED(pNotSup((IUnknown **)g_ro_page)), "UiaGetReservedNotSupportedValue RO");
        CHECK(FAILED(pNotSup((IUnknown **)g_na_page)), "UiaGetReservedNotSupportedValue NA");
        IUnknown *u = NULL;
        CHECK(pNotSup(&u) == S_OK && u != NULL, "UiaGetReservedNotSupportedValue RW");
        if (u) {
            check_qi_fault_safe("UiaReservedNotSup", u, &IID_IUnknown);
            u->lpVtbl->Release(u);
        }
    }
    if (pMixed) {
        CHECK(FAILED(pMixed((IUnknown **)g_ro_page)), "UiaGetReservedMixed RO");
        CHECK(FAILED(pMixed((IUnknown **)g_na_page)), "UiaGetReservedMixed NA");
        IUnknown *u = NULL;
        CHECK(pMixed(&u) == S_OK && u != NULL, "UiaGetReservedMixed RW");
        if (u) u->lpVtbl->Release(u);
    }
    if (pRoot && pRel) {
        CHECK(FAILED(pRoot(NULL)), "UiaGetRootNode NULL");
        CHECK(FAILED(pRoot((void **)g_ro_page)), "UiaGetRootNode RO");
        CHECK(FAILED(pRoot((void **)g_na_page)), "UiaGetRootNode NA");
        void *hn = NULL;
        CHECK(pRoot(&hn) == S_OK && hn != NULL, "UiaGetRootNode RW");
        if (hn) {
            check_qi_fault_safe("UiaNode", (IUnknown *)hn, &IID_IUnknown);
            pRel(hn);
        }
    }
    if (pHost) {
        HWND desk = GetDesktopWindow();
        CHECK(FAILED(pHost(desk, NULL)), "UiaHostProviderFromHwnd NULL");
        CHECK(FAILED(pHost(desk, (void **)g_ro_page)), "UiaHostProviderFromHwnd RO");
        CHECK(FAILED(pHost(desk, (void **)g_na_page)), "UiaHostProviderFromHwnd NA");
        IUnknown *hp = NULL;
        HRESULT hr = pHost(desk, (void **)&hp);
        if (SUCCEEDED(hr) && hp) {
            check_qi_fault_safe("UiaHwndHostProv", hp, &IID_IRawElementProviderSimple_t);
            void **hvt = *(void ***)hp;
            fn_UiaOutInt get_opts = (fn_UiaOutInt)hvt[3];
            XMM_GUARD_BEGIN();
            CHECK(get_opts(hp, NULL) == E_POINTER, "HwndHost get_ProviderOptions NULL");
            CHECK(get_opts(hp, (int *)g_ro_page) == E_POINTER, "HwndHost get_ProviderOptions RO");
            CHECK(get_opts(hp, (int *)g_na_page) == E_POINTER, "HwndHost get_ProviderOptions NA");
            int opts = 0;
            CHECK(get_opts(hp, &opts) == S_OK, "HwndHost get_ProviderOptions RW");
            XMM_GUARD_END("HwndHost get_ProviderOptions");
            hp->lpVtbl->Release(hp);
        }
    }

    /* 3. CUIAutomation COM object + sub-objects */
    IUnknown *uia = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CUIAutomation_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation_t, (void **)&uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance(CUIAutomation) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !uia) return;

    check_qi_fault_safe("CUIAutomation", uia, &IID_IUIAutomation_t);

    /* CUIAutomation8 exposes IUIAutomation2 */
    IUnknown *uia8 = NULL;
    hr = CoCreateInstance(&CLSID_CUIAutomation8_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation2_t, (void **)&uia8);
    CHECK(hr == S_OK && uia8 != NULL, "CoCreateInstance(CUIAutomation8) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && uia8) {
        check_qi_fault_safe("CUIAutomation8 IUIAutomation2", uia8, &IID_IUIAutomation2_t);
        uia8->lpVtbl->Release(uia8);
    }

    /* IUIAutomation vtable offsets (IUnknown = 0..2):
     * 3:CompareElements 4:CompareRuntimeIds 5:GetRootElement 6:ElementFromHandle
     * 14:get_ControlViewWalker 16:get_RawViewWalker 17:get_RawViewCondition
     * 20:CreateCacheRequest 21:CreateTrueCondition 22:CreateFalseCondition
     * 23:CreatePropertyCondition 25:CreateAndCondition 31:CreateNotCondition
     * 48:get_ProxyFactoryMapping 49:GetPropertyProgrammaticName 50:GetPatternProgrammaticName
     * 51:PollForPotentialSupportedPatterns 54:get_ReservedNotSupportedValue */
    void **vt = *(void ***)uia;
    fn_UiaOutPtr get_root         = (fn_UiaOutPtr)vt[5];
    fn_UiaOutPtr get_raw_cond     = (fn_UiaOutPtr)vt[17];
    fn_UiaOutPtr create_cache_req = (fn_UiaOutPtr)vt[20];
    fn_UiaOutPtr create_true      = (fn_UiaOutPtr)vt[21];
    fn_UiaOutPtr create_false     = (fn_UiaOutPtr)vt[22];
    fn_UiaPropCond create_prop    = (fn_UiaPropCond)vt[23];
    fn_UiaAndCond create_and      = (fn_UiaAndCond)vt[25];
    fn_UiaNotCond create_not      = (fn_UiaNotCond)vt[31];
    fn_UiaIntSaToNative sa_to_nat = (fn_UiaIntSaToNative)vt[43];
    fn_UiaOutPtr get_proxy_map    = (fn_UiaOutPtr)vt[48];
    fn_UiaProgName get_prop_name  = (fn_UiaProgName)vt[49];
    fn_UiaProgName get_pat_name   = (fn_UiaProgName)vt[50];
    fn_UiaPollPatterns poll_pats  = (fn_UiaPollPatterns)vt[51];
    fn_UiaOutPtr get_res_notsup   = (fn_UiaOutPtr)vt[54];

    XMM_GUARD_BEGIN();
    CHECK(get_root(uia, NULL) == E_POINTER, "GetRootElement NULL");
    CHECK(get_root(uia, (void **)g_ro_page) == E_POINTER, "GetRootElement RO");
    CHECK(get_root(uia, (void **)g_na_page) == E_POINTER, "GetRootElement NA");

    CHECK(get_raw_cond(uia, NULL) == E_POINTER, "get_RawViewCondition NULL");
    CHECK(get_raw_cond(uia, (void **)g_ro_page) == E_POINTER, "get_RawViewCondition RO");
    CHECK(get_raw_cond(uia, (void **)g_na_page) == E_POINTER, "get_RawViewCondition NA");

    CHECK(create_cache_req(uia, NULL) == E_POINTER, "CreateCacheRequest NULL");
    CHECK(create_cache_req(uia, (void **)g_ro_page) == E_POINTER, "CreateCacheRequest RO");
    CHECK(create_cache_req(uia, (void **)g_na_page) == E_POINTER, "CreateCacheRequest NA");

    CHECK(create_true(uia, (void **)g_ro_page) == E_POINTER, "CreateTrueCondition RO");
    CHECK(create_false(uia, (void **)g_na_page) == E_POINTER, "CreateFalseCondition NA");
    CHECK(get_proxy_map(uia, NULL) == E_POINTER, "get_ProxyFactoryMapping NULL");
    CHECK(get_proxy_map(uia, (void **)g_ro_page) == E_POINTER, "get_ProxyFactoryMapping RO");
    CHECK(get_proxy_map(uia, (void **)g_na_page) == E_POINTER, "get_ProxyFactoryMapping NA");

    CHECK(get_prop_name(uia, 30005, NULL) == E_POINTER, "GetPropertyProgrammaticName NULL");
    CHECK(get_prop_name(uia, 30005, (BSTR *)g_ro_page) == E_POINTER, "GetPropertyProgrammaticName RO");
    CHECK(get_prop_name(uia, 30005, (BSTR *)g_na_page) == E_POINTER, "GetPropertyProgrammaticName NA");
    CHECK(get_pat_name(uia, 10000, (BSTR *)g_ro_page) == E_POINTER, "GetPatternProgrammaticName RO");

    CHECK(poll_pats(uia, NULL, (SAFEARRAY **)g_ro_page, (SAFEARRAY **)g_ro_page) == E_POINTER, "PollPatterns RO");
    CHECK(poll_pats(uia, NULL, (SAFEARRAY **)g_na_page, (SAFEARRAY **)g_na_page) == E_POINTER, "PollPatterns NA");
    /* Multi-out-param no-clobber on NULL/RO second out-param */
    {
        int *sent_arr = (int *)(uintptr_t)0x12345678u;
        SAFEARRAY *sent_sa = (SAFEARRAY *)(uintptr_t)0x12345678u;
        CHECK(sa_to_nat(uia, NULL, &sent_arr, NULL) == E_POINTER && sent_arr == (int *)(uintptr_t)0x12345678u,
              "IntSafeArrayToNativeArray NULL cnt preserves *arr");
        CHECK(sa_to_nat(uia, NULL, &sent_arr, (int *)g_ro_page) == E_POINTER && sent_arr == (int *)(uintptr_t)0x12345678u,
              "IntSafeArrayToNativeArray RO cnt preserves *arr");
        CHECK(poll_pats(uia, NULL, &sent_sa, NULL) == E_POINTER && sent_sa == (SAFEARRAY *)(uintptr_t)0x12345678u,
              "PollPatterns NULL names preserves *ids");
        CHECK(poll_pats(uia, NULL, &sent_sa, (SAFEARRAY **)g_ro_page) == E_POINTER && sent_sa == (SAFEARRAY *)(uintptr_t)0x12345678u,
              "PollPatterns RO names preserves *ids");
    }
    CHECK(get_res_notsup(uia, (void **)g_ro_page) == E_INVALIDARG, "get_ReservedNotSupported RO");
    XMM_GUARD_END("CUIAutomation fault-safety");

    /* Verify valid BSTR name */
    BSTR pname = NULL;
    CHECK(get_prop_name(uia, 30005, &pname) == S_OK && pname != NULL, "GetPropertyProgrammaticName RW");
    if (pname) SysFreeString(pname);

    /* ProxyFactoryMapping singleton refcount balance across faulted publishes */
    IUnknown *pm = NULL;
    CHECK(get_proxy_map(uia, (void **)&pm) == S_OK && pm != NULL, "get_ProxyFactoryMapping RW");
    if (pm) {
        ULONG pm_base = peek_refcount(pm);
        CHECK(get_proxy_map(uia, (void **)g_ro_page) == E_POINTER, "get_ProxyFactoryMapping RO leak");
        CHECK(get_proxy_map(uia, (void **)g_na_page) == E_POINTER, "get_ProxyFactoryMapping NA leak");
        CHECK(peek_refcount(pm) == pm_base, "ProxyFactoryMapping ref leak %lu != %lu",
              (unsigned long)peek_refcount(pm), (unsigned long)pm_base);
        pm->lpVtbl->Release(pm);
    }

    /* Conditions: PropertyCondition (with BSTR), NotCondition, AndCondition */
    VARIANT vb;
    VariantInit(&vb);
    vb.vt = VT_BSTR;
    vb.bstrVal = SysAllocString(L"hello_uia");
    CHECK(create_prop(uia, 30005, vb, (void **)g_ro_page) == E_POINTER, "CreatePropertyCondition RO");
    CHECK(create_prop(uia, 30005, vb, (void **)g_na_page) == E_POINTER, "CreatePropertyCondition NA");
    IUnknown *pc = NULL;
    CHECK(create_prop(uia, 30005, vb, (void **)&pc) == S_OK && pc != NULL, "CreatePropertyCondition RW");
    VariantClear(&vb);

    IUnknown *tc = NULL, *fc = NULL;
    CHECK(create_true(uia, (void **)&tc) == S_OK && tc != NULL, "CreateTrueCondition RW");
    CHECK(create_false(uia, (void **)&fc) == S_OK && fc != NULL, "CreateFalseCondition RW");

    if (pc) {
        check_qi_fault_safe("PropCond", pc, &IID_IUIAutomationPropertyCondition_t);
        void **pvt = *(void ***)pc;
        fn_UiaOutInt get_pid = (fn_UiaOutInt)pvt[3];
        fn_UiaOutVar get_val = (fn_UiaOutVar)pvt[4];
        fn_UiaOutInt get_flg = (fn_UiaOutInt)pvt[5];
        XMM_GUARD_BEGIN();
        CHECK(get_pid(pc, (int *)g_ro_page) == E_POINTER, "PropCond get_PropertyId RO");
        CHECK(get_val(pc, NULL) == E_POINTER, "PropCond get_PropertyValue NULL");
        CHECK(get_val(pc, (VARIANT *)g_ro_page) == E_POINTER, "PropCond get_PropertyValue RO");
        CHECK(get_val(pc, (VARIANT *)g_na_page) == E_POINTER, "PropCond get_PropertyValue NA");
        CHECK(get_flg(pc, (int *)g_na_page) == E_POINTER, "PropCond get_PropertyConditionFlags NA");
        VARIANT outv;
        VariantInit(&outv);
        CHECK(get_val(pc, &outv) == S_OK && outv.vt == VT_BSTR && outv.bstrVal &&
              wcscmp(outv.bstrVal, L"hello_uia") == 0, "PropCond get_PropertyValue RW");
        VariantClear(&outv);
        XMM_GUARD_END("PropCond");
    }

    if (tc && fc) {
        IUnknown *ac = NULL;
        CHECK(create_and(uia, tc, fc, (void **)&ac) == S_OK && ac != NULL, "CreateAndCondition RW");
        if (ac) {
            void **avt = *(void ***)ac;
            fn_UiaGetNativeArr get_na = (fn_UiaGetNativeArr)avt[4];
            ULONG tc_base = peek_refcount(tc);
            ULONG fc_base = peek_refcount(fc);
            int cnt = -1;
            void **arr = NULL;
            CHECK(get_na(ac, NULL, &cnt) == E_POINTER, "AndCond GetChildrenAsNativeArray NULL arr");
            CHECK(get_na(ac, (void ***)g_ro_page, &cnt) == E_POINTER, "AndCond GetChildrenAsNativeArray RO arr");
            CHECK(get_na(ac, &arr, (int *)g_ro_page) == E_POINTER, "AndCond GetChildrenAsNativeArray RO cnt");
            CHECK(get_na(ac, (void ***)g_na_page, &cnt) == E_POINTER, "AndCond GetChildrenAsNativeArray NA arr");
            CHECK(peek_refcount(tc) == tc_base && peek_refcount(fc) == fc_base,
                  "AndCond GetChildrenAsNativeArray ref leak (%lu!=%lu, %lu!=%lu)",
                  (unsigned long)peek_refcount(tc), (unsigned long)tc_base,
                  (unsigned long)peek_refcount(fc), (unsigned long)fc_base);
            CHECK(get_na(ac, &arr, &cnt) == S_OK && cnt == 2 && arr != NULL, "AndCond GetChildrenAsNativeArray RW");
            if (arr) {
                for (int i = 0; i < cnt; i++)
                    if (arr[i]) ((IUnknown *)arr[i])->lpVtbl->Release((IUnknown *)arr[i]);
                CoTaskMemFree(arr);
            }
            CHECK(peek_refcount(tc) == tc_base && peek_refcount(fc) == fc_base, "AndCond RW ref leak");
            ac->lpVtbl->Release(ac);
        }

        IUnknown *nc = NULL;
        CHECK(create_not(uia, tc, (void **)&nc) == S_OK && nc != NULL, "CreateNotCondition RW");
        if (nc) {
            void **nvt = *(void ***)nc;
            fn_UiaOutPtr get_child = (fn_UiaOutPtr)nvt[3];
            ULONG tc_base = peek_refcount(tc);
            CHECK(get_child(nc, (void **)g_ro_page) == E_POINTER, "NotCond GetChild RO");
            CHECK(get_child(nc, (void **)g_na_page) == E_POINTER, "NotCond GetChild NA");
            CHECK(peek_refcount(tc) == tc_base, "NotCond GetChild ref leak");
            nc->lpVtbl->Release(nc);
        }
    }

    /* CacheRequest: exercises both SysvScopedLock (AddProperty, AddPattern, Clone, get/put_TreeFilter)
     * and 0-spill ScopedLock (get/put_TreeScope, get/put_AutomationElementMode) + XMM6-15! */
    IUnknown *cr = NULL;
    CHECK(create_cache_req(uia, (void **)&cr) == S_OK && cr != NULL, "CreateCacheRequest RW");
    if (cr && tc) {
        check_qi_fault_safe("CacheReq", cr, &IID_IUIAutomationCacheRequest_t);
        void **cvt = *(void ***)cr;
        fn_UiaCacheAdd add_prop    = (fn_UiaCacheAdd)cvt[3];
        fn_UiaCacheAdd add_pat     = (fn_UiaCacheAdd)cvt[4];
        fn_UiaOutPtr   clone_cr    = (fn_UiaOutPtr)cvt[5];
        fn_UiaOutInt   get_scope   = (fn_UiaOutInt)cvt[6];
        fn_UiaCachePutInt put_scope = (fn_UiaCachePutInt)cvt[7];
        fn_UiaOutPtr   get_filter  = (fn_UiaOutPtr)cvt[8];
        fn_UiaCachePutCond put_flt = (fn_UiaCachePutCond)cvt[9];
        fn_UiaOutInt   get_mode    = (fn_UiaOutInt)cvt[10];
        fn_UiaCachePutInt put_mode = (fn_UiaCachePutInt)cvt[11];

        XMM_GUARD_BEGIN();
        CHECK(add_prop(cr, 30005) == S_OK, "CacheReq AddProperty");
        CHECK(add_pat(cr, 10000) == S_OK, "CacheReq AddPattern");
        CHECK(put_scope(cr, 4) == S_OK, "CacheReq put_TreeScope");
        int sc = 0, md = 0;
        CHECK(get_scope(cr, (int *)g_ro_page) == E_POINTER, "CacheReq get_TreeScope RO");
        CHECK(get_scope(cr, &sc) == S_OK && sc == 4, "CacheReq get_TreeScope RW");
        CHECK(put_mode(cr, 1) == S_OK, "CacheReq put_Mode");
        CHECK(get_mode(cr, (int *)g_na_page) == E_POINTER, "CacheReq get_Mode NA");
        CHECK(get_mode(cr, &md) == S_OK && md == 1, "CacheReq get_Mode RW");
        CHECK(put_flt(cr, tc) == S_OK, "CacheReq put_TreeFilter");
        ULONG tc_base = peek_refcount(tc);
        CHECK(get_filter(cr, NULL) == E_POINTER, "CacheReq get_TreeFilter NULL");
        CHECK(get_filter(cr, (void **)g_ro_page) == E_POINTER, "CacheReq get_TreeFilter RO");
        CHECK(get_filter(cr, (void **)g_na_page) == E_POINTER, "CacheReq get_TreeFilter NA");
        CHECK(peek_refcount(tc) == tc_base, "CacheReq get_TreeFilter ref leak %lu != %lu",
              (unsigned long)peek_refcount(tc), (unsigned long)tc_base);
        CHECK(clone_cr(cr, (void **)g_ro_page) == E_POINTER, "CacheReq Clone RO");
        CHECK(clone_cr(cr, (void **)g_na_page) == E_POINTER, "CacheReq Clone NA");
        IUnknown *cr2 = NULL;
        CHECK(clone_cr(cr, (void **)&cr2) == S_OK && cr2 != NULL, "CacheReq Clone RW");
        if (cr2) cr2->lpVtbl->Release(cr2);
        CHECK(peek_refcount(tc) == tc_base, "CacheReq Clone+Release ref leak");
        XMM_GUARD_END("CacheRequest");
        cr->lpVtbl->Release(cr);
    }

    /* Root element getters fault safety */
    IUnknown *root = NULL;
    CHECK(get_root(uia, (void **)&root) == S_OK && root != NULL, "GetRootElement RW");
    if (root) {
        check_qi_fault_safe("RootElem", root, &IID_IUIAutomationElement_t);
        void **evt = *(void ***)root;
        fn_UiaElGetProp get_cur_prop = (fn_UiaElGetProp)evt[10];
        fn_UiaOutInt get_pid = (fn_UiaOutInt)evt[20];
        fn_UiaOutBstr get_name = (fn_UiaOutBstr)evt[23];
        CHECK(get_cur_prop(root, 30005, (VARIANT *)g_ro_page) == E_POINTER, "Root GetCurrentPropertyValue RO");
        CHECK(get_pid(root, (int *)g_ro_page) == E_POINTER, "Root get_CurrentProcessId RO");
        CHECK(get_name(root, (BSTR *)g_na_page) == E_POINTER, "Root get_CurrentName NA");
        root->lpVtbl->Release(root);
    }

    /* Concurrent VirtualProtect TOCTOU race on CUIAutomation::get_ProxyFactoryMapping */
    {
        IUnknown *pm_ref = NULL;
        CHECK(get_proxy_map(uia, (void **)&pm_ref) == S_OK && pm_ref != NULL, "UIA race setup");
        if (pm_ref) {
            void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(race_page != NULL, "UIA race page");
            if (race_page) {
                ULONG base = peek_refcount(pm_ref);
                FlipCtx fc_ctx = { race_page, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc_ctx, 0, NULL);
                CHECK(th != NULL, "UIA race thread");
                if (th) {
                    int ok_cnt = 0, fault_cnt = 0;
                    for (int i = 0; i < 4000; i++) {
                        HRESULT r = get_proxy_map(uia, (void **)race_page);
                        if (r == S_OK) {
                            IUnknown *got = *(IUnknown **)race_page;
                            if (got) got->lpVtbl->Release(got);
                            ok_cnt++;
                        } else if (r == E_POINTER) {
                            fault_cnt++;
                        }
                    }
                    InterlockedExchange(&fc_ctx.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                    ULONG after = peek_refcount(pm_ref);
                    CHECK(after == base, "UIA TOCTOU race ref leak %lu != %lu (ok=%d fault=%d flips=%ld)",
                          (unsigned long)after, (unsigned long)base, ok_cnt, fault_cnt, (long)fc_ctx.flips);
                }
                VirtualFree(race_page, 0, MEM_RELEASE);
            }
            pm_ref->lpVtbl->Release(pm_ref);
        }
    }

    if (pc) pc->lpVtbl->Release(pc);
    if (tc) tc->lpVtbl->Release(tc);
    if (fc) fc->lpVtbl->Release(fc);
    uia->lpVtbl->Release(uia);
}

/* ================================================================== 2. MSCTF */

static const CLSID CLSID_TF_ThreadMgr_t = { 0x529a9e6b, 0x6587, 0x4f23, { 0xab,0x9e,0x9c,0x7d,0x68,0x3e,0x3c,0x50 } };
static const IID IID_ITfThreadMgr_t     = { 0xaa80e801, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const IID IID_ITfThreadMgrEx_t   = { 0x3e90ade3, 0x7594, 0x4cb0, { 0xbb,0x58,0x69,0x62,0x8f,0x5f,0x45,0x8c } };
static const IID IID_ITfDocumentMgr_t   = { 0xaa80e7f4, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const IID IID_ITfContext_t       = { 0xaa80e7fd, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const IID IID_ITfKeystrokeMgr_t  = { 0xaa80e7f0, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const IID IID_ITfCompartmentMgr_t = { 0x7dcf57ac, 0x18ad, 0x438b, { 0x82,0x4d,0x97,0x9b,0xff,0xb7,0x4b,0x7c } };
static const IID IID_ITfUIElementMgr_t  = { 0xea1ea135, 0x19df, 0x11d7, { 0xa6,0xd2,0x00,0x06,0x5b,0x84,0x43,0x5c } };
static const IID IID_ITfContextOwnerServices_t = { 0xb23eb630, 0x3e1c, 0x11d3, { 0xa7,0x45,0x00,0x50,0x04,0x0a,0xb4,0x07 } };
static const IID IID_ITfProperty_t      = { 0xe2449660, 0x9542, 0x11d2, { 0xbf,0x46,0x00,0x10,0x5a,0x27,0x99,0xb5 } };
static const IID IID_ITfRange_t         = { 0xaa80e7ff, 0x2021, 0x11d2, { 0x93,0xe0,0x00,0x60,0xb0,0x67,0xb8,0x6e } };
static const IID IID_ITfInputProcessorProfiles_t = { 0x1f02b6c5, 0x7842, 0x4ee6, { 0x8a,0x0b,0x9a,0x24,0x18,0x3a,0x95,0xca } };
static const IID IID_ITfCategoryMgr_t   = { 0xc3acefb5, 0xf69d, 0x4905, { 0x93,0x8f,0xfc,0xad,0xcf,0x4b,0xe8,0x30 } };
static const IID IID_ITfDisplayAttributeMgr_t = { 0x8ded7393, 0x5db1, 0x475c, { 0x9e,0x71,0xa3,0x91,0x11,0xb0,0xff,0x67 } };
static const IID IID_ITfLangBarMgr_t    = { 0x87955690, 0xe627, 0x11d2, { 0x8d,0xdb,0x00,0x10,0x5a,0x27,0x99,0xb5 } };

static const GUID GUID_TEST_PROP_t      = { 0x12345678, 0x9abc, 0x4def, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };

typedef HRESULT (WINAPI *fn_TfOutPtr)(void **out);
typedef BOOL    (WINAPI *fn_TfGetThreadFlags)(DWORD tid, DWORD *f1, DWORD *f2, DWORD *f3);
typedef HRESULT (WINAPI *fn_TfMOutPtr)(void *self, void **out);
typedef HRESULT (WINAPI *fn_TfMOutDword)(void *self, DWORD *out);
typedef HRESULT (WINAPI *fn_TfActivateEx)(void *self, DWORD *id, DWORD flags);
typedef HRESULT (WINAPI *fn_TfGetInputScope)(HWND hwnd, void **out);
typedef HRESULT (WINAPI *fn_TfGetScopes)(void *self, DWORD **arr, UINT *cnt);
typedef HRESULT (WINAPI *fn_TfGetPhrase)(void *self, BSTR **arr, UINT *cnt);
typedef HRESULT (WINAPI *fn_TfMOutBool)(void *self, BOOL *out);
typedef HRESULT (WINAPI *fn_TfMOutGuid)(void *self, GUID *out);
typedef HRESULT (WINAPI *fn_TfMVoid)(void *self);
typedef HRESULT (WINAPI *fn_TfMSetPtr)(void *self, void *p);
typedef HRESULT (WINAPI *fn_TfCreateCtx)(void *self, DWORD tid, DWORD flags, IUnknown *punk, void **ppic, DWORD *pec);
typedef HRESULT (WINAPI *fn_TfPop)(void *self, DWORD flags);
typedef HRESULT (WINAPI *fn_TfGetProp)(void *self, const GUID *g, void **out);
typedef HRESULT (WINAPI *fn_TfCreateRange)(void *self, LONG s, LONG e, void **out);
typedef HRESULT (WINAPI *fn_TfGetExtent)(void *self, LONG *s, LONG *cch);
typedef HRESULT (WINAPI *fn_TfGetStatus)(void *self, DWORD *st2);
typedef HRESULT (WINAPI *fn_TfGetLang)(void *self, WORD *lang);
typedef HRESULT (WINAPI *fn_TfGetLangList)(void *self, WORD **arr, ULONG *cnt);
typedef HRESULT (WINAPI *fn_TfRegGuid)(void *self, const GUID *g, DWORD *atom);
typedef HRESULT (WINAPI *fn_TfGetGuid)(void *self, DWORD atom, GUID *g);
typedef HRESULT (WINAPI *fn_TfGetDispAttr)(void *self, const GUID *g, void **ppInfo, GUID *pclsidOwner);
typedef HRESULT (WINAPI *fn_TfGetLbItemMgr)(void *self, DWORD tid, void **pplbie, DWORD *pdwTid);

static void test_msctf(void)
{
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    CHECK(hCtf != NULL, "LoadLibrary(msctf.dll)");
    if (!hCtf) return;

    fn_DllGetClassObject gco = (fn_DllGetClassObject)(void *)GetProcAddress(hCtf, "DllGetClassObject");
    fn_TfOutPtr pCreateTm    = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_CreateThreadMgr");
    fn_TfOutPtr pGetTm       = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_GetThreadMgr");
    fn_TfOutPtr pGetGComp    = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_GetGlobalCompartment");
    fn_TfOutPtr pCreateIpp   = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_CreateInputProcessorProfiles");
    fn_TfOutPtr pCreateCat   = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_CreateCategoryMgr");
    fn_TfOutPtr pCreateDam   = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_CreateDisplayAttributeMgr");
    fn_TfOutPtr pCreateLbm   = (fn_TfOutPtr)(void *)GetProcAddress(hCtf, "TF_CreateLangBarMgr");
    fn_TfGetThreadFlags pGtf = (fn_TfGetThreadFlags)(void *)GetProcAddress(hCtf, "TF_GetThreadFlags");

    if (gco) {
        CHECK(gco(&CLSID_TF_ThreadMgr_t, &IID_IClassFactory, NULL) == E_POINTER, "msctf GCO NULL");
        CHECK(gco(&CLSID_TF_ThreadMgr_t, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "msctf GCO RO");
        CHECK(gco(&CLSID_TF_ThreadMgr_t, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "msctf GCO NA");
    }

    CHECK(pCreateTm != NULL && pGetTm != NULL && pGetGComp != NULL, "msctf exports present");
    if (!pCreateTm) return;

    CHECK(FAILED(pCreateTm(NULL)), "TF_CreateThreadMgr NULL");
    CHECK(FAILED(pCreateTm((void **)g_ro_page)), "TF_CreateThreadMgr RO");
    CHECK(FAILED(pCreateTm((void **)g_na_page)), "TF_CreateThreadMgr NA");

    IUnknown *tm = NULL;
    HRESULT hr = pCreateTm((void **)&tm);
    CHECK(hr == S_OK && tm != NULL, "TF_CreateThreadMgr RW hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !tm) return;

    /* ITfThreadMgr QI fault-safety across primary + tear-offs */
    check_qi_fault_safe("ThreadMgr", tm, &IID_ITfThreadMgr_t);
    check_qi_fault_safe("ThreadMgrEx", tm, &IID_ITfThreadMgrEx_t);
    check_qi_fault_safe("ThreadMgr KeystrokeMgr", tm, &IID_ITfKeystrokeMgr_t);
    check_qi_fault_safe("ThreadMgr CompartmentMgr", tm, &IID_ITfCompartmentMgr_t);
    check_qi_fault_safe("ThreadMgr UIElementMgr", tm, &IID_ITfUIElementMgr_t);

    /* ITfThreadMgrEx vtable:
     * 3:Activate 4:Deactivate 5:CreateDocumentMgr 6:EnumDocumentMgrs 7:GetFocus
     * 8:SetFocus 9:AssociateFocus 10:IsThreadFocus 11:GetFunctionProvider
     * 12:EnumFunctionProviders 13:GetGlobalCompartment 14:ActivateEx 15:GetActiveFlags */
    void **tvt = *(void ***)tm;
    fn_TfMOutDword tm_activate    = (fn_TfMOutDword)tvt[3];
    fn_TfMVoid     tm_deactivate  = (fn_TfMVoid)tvt[4];
    fn_TfMOutPtr   tm_create_dm   = (fn_TfMOutPtr)tvt[5];
    fn_TfMOutPtr   tm_enum_dms    = (fn_TfMOutPtr)tvt[6];
    fn_TfMOutPtr   tm_get_focus   = (fn_TfMOutPtr)tvt[7];
    fn_TfMSetPtr   tm_set_focus   = (fn_TfMSetPtr)tvt[8];
    fn_TfMOutBool  tm_is_focus    = (fn_TfMOutBool)tvt[10];
    fn_TfMOutPtr   tm_enum_fp     = (fn_TfMOutPtr)tvt[12];
    fn_TfMOutPtr   tm_get_gcomp   = (fn_TfMOutPtr)tvt[13];

    DWORD client_id = 0;
    XMM_GUARD_BEGIN();
    CHECK(FAILED(tm_activate(tm, NULL)), "TM Activate NULL");
    CHECK(FAILED(tm_activate(tm, (DWORD *)g_ro_page)), "TM Activate RO");
    CHECK(FAILED(tm_activate(tm, (DWORD *)g_na_page)), "TM Activate NA");
    CHECK(tm_activate(tm, &client_id) == S_OK && client_id != 0, "TM Activate RW");

    CHECK(FAILED(tm_create_dm(tm, NULL)), "TM CreateDocumentMgr NULL");
    CHECK(FAILED(tm_create_dm(tm, (void **)g_ro_page)), "TM CreateDocumentMgr RO");
    CHECK(FAILED(tm_create_dm(tm, (void **)g_na_page)), "TM CreateDocumentMgr NA");
    CHECK(FAILED(tm_enum_dms(tm, (void **)g_ro_page)), "TM EnumDocumentMgrs RO");
    CHECK(FAILED(tm_get_focus(tm, (void **)g_ro_page)), "TM GetFocus RO");
    CHECK(FAILED(tm_is_focus(tm, (BOOL *)g_na_page)), "TM IsThreadFocus NA");
    CHECK(FAILED(tm_enum_fp(tm, (void **)g_ro_page)), "TM EnumFunctionProviders RO");
    CHECK(FAILED(tm_get_gcomp(tm, (void **)g_na_page)), "TM GetGlobalCompartment NA");
    XMM_GUARD_END("ITfThreadMgr");

    /* TF_GetThreadFlags (SysvScopedLock + fault-safe pokes + XMM6-15) */
    if (pGtf) {
        DWORD f1 = 99, f2 = 99, f3 = 99;
        XMM_GUARD_BEGIN();
        CHECK(pGtf(0, (DWORD *)g_ro_page, (DWORD *)g_na_page, NULL) == TRUE, "TF_GetThreadFlags RO/NA");
        CHECK(pGtf(0, &f1, &f2, &f3) == TRUE, "TF_GetThreadFlags RW");
        XMM_GUARD_END("TF_GetThreadFlags");
    }

    /* ITfThreadMgrEx::GetActiveFlags */
    IUnknown *tmex = NULL;
    if (SUCCEEDED(tm->lpVtbl->QueryInterface(tm, &IID_ITfThreadMgrEx_t, (void **)&tmex)) && tmex) {
        void **evt = *(void ***)tmex;
        fn_TfMOutDword get_flags = (fn_TfMOutDword)evt[15];
        DWORD fl = 0;
        XMM_GUARD_BEGIN();
        CHECK(FAILED(get_flags(tmex, NULL)), "TMEx GetActiveFlags NULL");
        CHECK(FAILED(get_flags(tmex, (DWORD *)g_ro_page)), "TMEx GetActiveFlags RO");
        CHECK(FAILED(get_flags(tmex, (DWORD *)g_na_page)), "TMEx GetActiveFlags NA");
        CHECK(get_flags(tmex, &fl) == S_OK, "TMEx GetActiveFlags RW");
        XMM_GUARD_END("ITfThreadMgrEx::GetActiveFlags");
        tmex->lpVtbl->Release(tmex);
    }

    /* ITfKeystrokeMgr::GetForeground (0-spill GUID poke) */
    IUnknown *ksm = NULL;
    if (SUCCEEDED(tm->lpVtbl->QueryInterface(tm, &IID_ITfKeystrokeMgr_t, (void **)&ksm)) && ksm) {
        void **kvt = *(void ***)ksm;
        fn_TfMOutGuid get_fg = (fn_TfMOutGuid)kvt[5];
        GUID g;
        memset(&g, 0xAA, sizeof(g));
        XMM_GUARD_BEGIN();
        CHECK(FAILED(get_fg(ksm, NULL)), "KSM GetForeground NULL");
        CHECK(FAILED(get_fg(ksm, (GUID *)g_ro_page)), "KSM GetForeground RO");
        CHECK(FAILED(get_fg(ksm, (GUID *)g_na_page)), "KSM GetForeground NA");
        CHECK(get_fg(ksm, &g) == S_FALSE, "KSM GetForeground RW");
        XMM_GUARD_END("ITfKeystrokeMgr::GetForeground");
        ksm->lpVtbl->Release(ksm);
    }

    /* ITfDocumentMgr + ITfContext + ITfProperty + ITfRange */
    IUnknown *dm = NULL;
    CHECK(tm_create_dm(tm, (void **)&dm) == S_OK && dm != NULL, "TM CreateDocumentMgr RW");
    if (dm) {
        check_qi_fault_safe("DocumentMgr", dm, &IID_ITfDocumentMgr_t);
        CHECK(tm_set_focus(tm, dm) == S_OK, "TM SetFocus(dm)");

        /* GetFocus refcount leak check on RO/NA */
        ULONG dm_base = peek_refcount(dm);
        CHECK(FAILED(tm_get_focus(tm, (void **)g_ro_page)), "TM GetFocus(focused) RO");
        CHECK(FAILED(tm_get_focus(tm, (void **)g_na_page)), "TM GetFocus(focused) NA");
        CHECK(peek_refcount(dm) == dm_base, "TM GetFocus ref leak %lu != %lu",
              (unsigned long)peek_refcount(dm), (unsigned long)dm_base);

        /* ITfDocumentMgr vtable: 3:CreateContext 4:Push 5:Pop 6:GetTop 7:GetBase 8:EnumContexts */
        void **dvt = *(void ***)dm;
        fn_TfCreateCtx dm_create_ctx = (fn_TfCreateCtx)dvt[3];
        fn_TfMSetPtr   dm_push       = (fn_TfMSetPtr)dvt[4];
        fn_TfPop       dm_pop        = (fn_TfPop)dvt[5];
        fn_TfMOutPtr   dm_get_top    = (fn_TfMOutPtr)dvt[6];
        fn_TfMOutPtr   dm_get_base   = (fn_TfMOutPtr)dvt[7];
        fn_TfMOutPtr   dm_enum_ctx   = (fn_TfMOutPtr)dvt[8];

        DWORD ec = 0;
        IUnknown *ctx = NULL;
        CHECK(FAILED(dm_create_ctx(dm, client_id, 0, NULL, NULL, &ec)), "DM CreateContext NULL ctx");
        CHECK(FAILED(dm_create_ctx(dm, client_id, 0, NULL, (void **)g_ro_page, &ec)), "DM CreateContext RO ctx");
        CHECK(FAILED(dm_create_ctx(dm, client_id, 0, NULL, (void **)&ctx, (DWORD *)g_ro_page)), "DM CreateContext RO ec");
        CHECK(dm_create_ctx(dm, client_id, 0, NULL, (void **)&ctx, &ec) == S_OK && ctx != NULL, "DM CreateContext RW");

        if (ctx) {
            check_qi_fault_safe("Context", ctx, &IID_ITfContext_t);
            CHECK(dm_push(dm, ctx) == S_OK, "DM Push(ctx)");

            ULONG ctx_base = peek_refcount(ctx);
            CHECK(FAILED(dm_get_top(dm, NULL)), "DM GetTop NULL");
            CHECK(FAILED(dm_get_top(dm, (void **)g_ro_page)), "DM GetTop RO");
            CHECK(FAILED(dm_get_top(dm, (void **)g_na_page)), "DM GetTop NA");
            CHECK(FAILED(dm_get_base(dm, (void **)g_ro_page)), "DM GetBase RO");
            CHECK(FAILED(dm_get_base(dm, (void **)g_na_page)), "DM GetBase NA");
            CHECK(FAILED(dm_enum_ctx(dm, (void **)g_ro_page)), "DM EnumContexts RO");
            CHECK(peek_refcount(ctx) == ctx_base, "DM GetTop/GetBase ref leak %lu != %lu",
                  (unsigned long)peek_refcount(ctx), (unsigned long)ctx_base);

            /* ITfContext vtable: 10:EnumViews 11:GetStatus 12:GetProperty 15:EnumProperties 16:GetDocumentMgr */
            void **cvt = *(void ***)ctx;
            fn_TfMOutPtr   ctx_enum_views = (fn_TfMOutPtr)cvt[10];
            fn_TfGetStatus ctx_get_status = (fn_TfGetStatus)cvt[11];
            fn_TfGetProp   ctx_get_prop   = (fn_TfGetProp)cvt[12];
            fn_TfMOutPtr   ctx_enum_props = (fn_TfMOutPtr)cvt[15];
            fn_TfMOutPtr   ctx_get_dm     = (fn_TfMOutPtr)cvt[16];

            ULONG dm_before = peek_refcount(dm);
            CHECK(FAILED(ctx_get_dm(ctx, NULL)), "Ctx GetDocumentMgr NULL");
            CHECK(FAILED(ctx_get_dm(ctx, (void **)g_ro_page)), "Ctx GetDocumentMgr RO");
            CHECK(FAILED(ctx_get_dm(ctx, (void **)g_na_page)), "Ctx GetDocumentMgr NA");
            CHECK(peek_refcount(dm) == dm_before, "Ctx GetDocumentMgr ref leak %lu != %lu",
                  (unsigned long)peek_refcount(dm), (unsigned long)dm_before);
            CHECK(FAILED(ctx_enum_views(ctx, (void **)g_ro_page)), "Ctx EnumViews RO");
            CHECK(FAILED(ctx_get_status(ctx, (DWORD *)g_ro_page)), "Ctx GetStatus RO");
            CHECK(FAILED(ctx_enum_props(ctx, (void **)g_na_page)), "Ctx EnumProperties NA");

            /* ITfProperty::GetType (0-spill GUID poke) & GetContext (refcount leak check) */
            IUnknown *prop = NULL;
            CHECK(FAILED(ctx_get_prop(ctx, &GUID_TEST_PROP_t, (void **)g_ro_page)), "Ctx GetProperty RO");
            CHECK(ctx_get_prop(ctx, &GUID_TEST_PROP_t, (void **)&prop) == S_OK && prop != NULL, "Ctx GetProperty RW");
            if (prop) {
                check_qi_fault_safe("Property", prop, &IID_ITfProperty_t);
                void **pvt = *(void ***)prop;
                fn_TfMOutGuid prop_get_type = (fn_TfMOutGuid)pvt[3];
                fn_TfMOutPtr  prop_get_ctx  = (fn_TfMOutPtr)pvt[6];
                GUID pg = {0};
                ULONG cb = peek_refcount(ctx);
                XMM_GUARD_BEGIN();
                CHECK(FAILED(prop_get_type(prop, NULL)), "Prop GetType NULL");
                CHECK(FAILED(prop_get_type(prop, (GUID *)g_ro_page)), "Prop GetType RO");
                CHECK(FAILED(prop_get_type(prop, (GUID *)g_na_page)), "Prop GetType NA");
                CHECK(prop_get_type(prop, &pg) == S_OK && memcmp(&pg, &GUID_TEST_PROP_t, sizeof(pg)) == 0, "Prop GetType RW");
                CHECK(FAILED(prop_get_ctx(prop, (void **)g_ro_page)), "Prop GetContext RO");
                CHECK(FAILED(prop_get_ctx(prop, (void **)g_na_page)), "Prop GetContext NA");
                XMM_GUARD_END("ITfProperty");
                CHECK(peek_refcount(ctx) == cb, "Prop GetContext ref leak %lu != %lu",
                      (unsigned long)peek_refcount(ctx), (unsigned long)cb);
                prop->lpVtbl->Release(prop);
            }

            /* ITfContextOwnerServices::CreateRange -> ITfRange::Clone / GetContext / GetExtent */
            IUnknown *cos = NULL;
            if (SUCCEEDED(ctx->lpVtbl->QueryInterface(ctx, &IID_ITfContextOwnerServices_t, (void **)&cos)) && cos) {
                void **svt = *(void ***)cos;
                /* IUnknown(0..2) OnLayoutChange(3) OnStatusChange(4) OnAttributeChange(5)
                 * Serialize(6) Unserialize(7) ForceLoadProperty(8) CreateRange(9) */
                fn_TfCreateRange create_range = (fn_TfCreateRange)svt[9];
                CHECK(FAILED(create_range(cos, 0, 5, (void **)g_ro_page)), "COS CreateRange RO");
                IUnknown *rng = NULL;
                CHECK(create_range(cos, 2, 7, (void **)&rng) == S_OK && rng != NULL, "COS CreateRange RW");
                if (rng) {
                    check_qi_fault_safe("Range", rng, &IID_ITfRange_t);
                    void **rvt = *(void ***)rng;
                    /* ITfRange: 23:Clone 24:GetContext 25:GetExtent */
                    fn_TfMOutPtr   rng_clone = (fn_TfMOutPtr)rvt[23];
                    fn_TfMOutPtr   rng_ctx   = (fn_TfMOutPtr)rvt[24];
                    fn_TfGetExtent rng_ext   = (fn_TfGetExtent)rvt[25];
                    ULONG cb = peek_refcount(ctx);
                    CHECK(FAILED(rng_clone(rng, (void **)g_ro_page)), "Range Clone RO");
                    CHECK(FAILED(rng_ctx(rng, (void **)g_ro_page)), "Range GetContext RO");
                    CHECK(FAILED(rng_ctx(rng, (void **)g_na_page)), "Range GetContext NA");
                    CHECK(peek_refcount(ctx) == cb, "Range GetContext ref leak %lu != %lu",
                          (unsigned long)peek_refcount(ctx), (unsigned long)cb);
                    LONG anchor = -1, cch = -1;
                    CHECK(FAILED(rng_ext(rng, (LONG *)g_ro_page, &cch)), "Range GetExtent RO anchor");
                    CHECK(FAILED(rng_ext(rng, &anchor, (LONG *)g_ro_page)), "Range GetExtent RO cch");
                    CHECK(anchor == -1, "Range GetExtent preserves anchor on bad cch");
                    CHECK(rng_ext(rng, &anchor, &cch) == S_OK && anchor == 2 && cch == 5, "Range GetExtent RW");
                    rng->lpVtbl->Release(rng);
                }
                cos->lpVtbl->Release(cos);
            }

            /* Concurrent VirtualProtect TOCTOU race on ITfDocumentMgr::GetTop */
            {
                void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(race_page != NULL, "MSCTF race page");
                if (race_page) {
                    ULONG cb = peek_refcount(ctx);
                    FlipCtx fc_ctx = { race_page, 0, 0 };
                    HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc_ctx, 0, NULL);
                    CHECK(th != NULL, "MSCTF race thread");
                    if (th) {
                        int ok_cnt = 0, fault_cnt = 0;
                        for (int i = 0; i < 4000; i++) {
                            HRESULT r = dm_get_top(dm, (void **)race_page);
                            if (r == S_OK) {
                                IUnknown *got = *(IUnknown **)race_page;
                                if (got) got->lpVtbl->Release(got);
                                ok_cnt++;
                            } else if (FAILED(r)) {
                                fault_cnt++;
                            }
                        }
                        InterlockedExchange(&fc_ctx.stop, 1);
                        WaitForSingleObject(th, 5000);
                        CloseHandle(th);
                        ULONG after = peek_refcount(ctx);
                        CHECK(after == cb, "MSCTF TOCTOU race ref leak %lu != %lu (ok=%d fault=%d flips=%ld)",
                              (unsigned long)after, (unsigned long)cb, ok_cnt, fault_cnt, (long)fc_ctx.flips);
                    }
                    VirtualFree(race_page, 0, MEM_RELEASE);
                }
            }

            CHECK(dm_pop(dm, 1 /* TF_POPF_ALL */) == S_OK, "DM Pop");
            ctx->lpVtbl->Release(ctx);
        }

        CHECK(tm_set_focus(tm, NULL) == S_OK, "TM SetFocus(NULL)");
        dm->lpVtbl->Release(dm);
    }

    /* Global compartment, InputProcessorProfiles, CategoryMgr, DisplayAttributeMgr, LangBarMgr */
    if (pGetGComp) {
        CHECK(FAILED(pGetGComp((void **)g_ro_page)), "TF_GetGlobalCompartment RO");
        CHECK(FAILED(pGetGComp((void **)g_na_page)), "TF_GetGlobalCompartment NA");
        IUnknown *gc = NULL;
        CHECK(pGetGComp((void **)&gc) == S_OK && gc != NULL, "TF_GetGlobalCompartment RW");
        if (gc) {
            check_qi_fault_safe("GlobalCompMgr", gc, &IID_ITfCompartmentMgr_t);
            gc->lpVtbl->Release(gc);
        }
    }
    if (pCreateIpp) {
        CHECK(FAILED(pCreateIpp((void **)g_ro_page)), "TF_CreateInputProcessorProfiles RO");
        IUnknown *ipp = NULL;
        CHECK(pCreateIpp((void **)&ipp) == S_OK && ipp != NULL, "TF_CreateInputProcessorProfiles RW");
        if (ipp) {
            check_qi_fault_safe("IPP", ipp, &IID_ITfInputProcessorProfiles_t);
            void **ivt = *(void ***)ipp;
            /* 7:EnumInputProcessorInfo 13:GetCurrentLanguage 15:GetLanguageList */
            fn_TfMOutPtr    ipp_enum = (fn_TfMOutPtr)ivt[7];
            fn_TfGetLang    ipp_lang = (fn_TfGetLang)ivt[13];
            fn_TfGetLangList ipp_ll  = (fn_TfGetLangList)ivt[15];
            CHECK(FAILED(ipp_enum(ipp, (void **)g_ro_page)), "IPP EnumInputProcessorInfo RO");
            CHECK(FAILED(ipp_lang(ipp, (WORD *)g_ro_page)), "IPP GetCurrentLanguage RO");
            CHECK(FAILED(ipp_lang(ipp, (WORD *)g_na_page)), "IPP GetCurrentLanguage NA");
            WORD lang = 0;
            CHECK(ipp_lang(ipp, &lang) == S_OK && lang != 0, "IPP GetCurrentLanguage RW");
            ULONG cnt = 0;
            WORD *sent_langs = (WORD *)(uintptr_t)0x12345678u;
            CHECK(FAILED(ipp_ll(ipp, &sent_langs, NULL)) && sent_langs == (WORD *)(uintptr_t)0x12345678u,
                  "IPP GetLanguageList NULL cnt preserves *ppLangId");
            CHECK(FAILED(ipp_ll(ipp, &sent_langs, (ULONG *)g_ro_page)) && sent_langs == (WORD *)(uintptr_t)0x12345678u,
                  "IPP GetLanguageList RO cnt preserves *ppLangId");
            CHECK(FAILED(ipp_ll(ipp, (WORD **)g_ro_page, &cnt)), "IPP GetLanguageList RO");
            WORD *langs = NULL;
            CHECK(ipp_ll(ipp, &langs, &cnt) == S_OK && langs != NULL && cnt >= 1, "IPP GetLanguageList RW");
            if (langs) CoTaskMemFree(langs);
            ipp->lpVtbl->Release(ipp);
        }
    }
    if (pCreateCat) {
        IUnknown *cat = NULL;
        CHECK(pCreateCat((void **)&cat) == S_OK && cat != NULL, "TF_CreateCategoryMgr RW");
        if (cat) {
            check_qi_fault_safe("CatMgr", cat, &IID_ITfCategoryMgr_t);
            void **cvt = *(void ***)cat;
            /* 14:RegisterGUID 15:GetGUID */
            fn_TfRegGuid reg_g = (fn_TfRegGuid)cvt[14];
            fn_TfGetGuid get_g = (fn_TfGetGuid)cvt[15];
            DWORD atom = 0;
            CHECK(FAILED(reg_g(cat, &GUID_TEST_PROP_t, (DWORD *)g_ro_page)), "Cat RegisterGUID RO");
            CHECK(reg_g(cat, &GUID_TEST_PROP_t, &atom) == S_OK && atom != 0, "Cat RegisterGUID RW");
            GUID outg = {0};
            CHECK(FAILED(get_g(cat, atom, (GUID *)g_ro_page)), "Cat GetGUID RO");
            CHECK(FAILED(get_g(cat, atom, (GUID *)g_na_page)), "Cat GetGUID NA");
            CHECK(get_g(cat, atom, &outg) == S_OK && memcmp(&outg, &GUID_TEST_PROP_t, sizeof(outg)) == 0, "Cat GetGUID RW");
            cat->lpVtbl->Release(cat);
        }
    }
    if (pCreateDam) {
        IUnknown *dam = NULL;
        CHECK(pCreateDam((void **)&dam) == S_OK && dam != NULL, "TF_CreateDisplayAttributeMgr RW");
        if (dam) {
            check_qi_fault_safe("DispAttrMgr", dam, &IID_ITfDisplayAttributeMgr_t);
            void **dvt = *(void ***)dam;
            fn_TfMOutPtr    enum_da = (fn_TfMOutPtr)dvt[4];
            fn_TfGetDispAttr get_da = (fn_TfGetDispAttr)dvt[5];
            CHECK(FAILED(enum_da(dam, (void **)g_ro_page)), "DAM EnumDisplayAttributeInfo RO");
            CHECK(get_da(dam, &GUID_TEST_PROP_t, (void **)g_ro_page, NULL) == E_INVALIDARG, "DAM GetDisplayAttributeInfo RO");
            void *info = (void *)(uintptr_t)0x1234;
            CHECK(get_da(dam, &GUID_TEST_PROP_t, &info, (GUID *)g_ro_page) == E_FAIL && info == NULL, "DAM GetDisplayAttributeInfo RO owner");
            dam->lpVtbl->Release(dam);
        }
    }
    if (pCreateLbm) {
        IUnknown *lbm = NULL;
        CHECK(pCreateLbm((void **)&lbm) == S_OK && lbm != NULL, "TF_CreateLangBarMgr RW");
        if (lbm) {
            check_qi_fault_safe("LangBarMgr", lbm, &IID_ITfLangBarMgr_t);
            void **lvt = *(void ***)lbm;
            /* 6:GetThreadLangBarItemMgr 11:GetShowFloatingStatus */
            fn_TfGetLbItemMgr get_lbim = (fn_TfGetLbItemMgr)lvt[6];
            fn_TfMOutDword    get_sfs  = (fn_TfMOutDword)lvt[11];
            CHECK(FAILED(get_lbim(lbm, 0, (void **)g_ro_page, NULL)), "LBM GetThreadLangBarItemMgr RO");
            CHECK(FAILED(get_sfs(lbm, (DWORD *)g_ro_page)), "LBM GetShowFloatingStatus RO");
            DWORD fl = 0;
            CHECK(get_sfs(lbm, &fl) == S_OK, "LBM GetShowFloatingStatus RW");
            lbm->lpVtbl->Release(lbm);
        }
    }

    /* ITfInputScope multi-out-param no-clobber check */
    {
        fn_TfGetInputScope pGetIs = (fn_TfGetInputScope)(void *)GetProcAddress(hCtf, "TF_GetInputScope");
        if (pGetIs) {
            IUnknown *is = NULL;
            if (pGetIs(GetDesktopWindow(), (void **)&is) == S_OK && is) {
                void **ivt = *(void ***)is;
                fn_TfGetScopes get_scopes = (fn_TfGetScopes)ivt[3];
                fn_TfGetPhrase get_phrase = (fn_TfGetPhrase)ivt[4];
                DWORD *sent_sc = (DWORD *)(uintptr_t)0x12345678u;
                BSTR *sent_ph = (BSTR *)(uintptr_t)0x12345678u;
                CHECK(get_scopes(is, &sent_sc, NULL) == E_INVALIDARG && sent_sc == (DWORD *)(uintptr_t)0x12345678u,
                      "InputScope GetInputScopes NULL cnt preserves *pprgInputScopes");
                CHECK(get_scopes(is, &sent_sc, (UINT *)g_ro_page) == E_INVALIDARG && sent_sc == (DWORD *)(uintptr_t)0x12345678u,
                      "InputScope GetInputScopes RO cnt preserves *pprgInputScopes");
                CHECK(get_phrase(is, &sent_ph, NULL) == E_INVALIDARG && sent_ph == (BSTR *)(uintptr_t)0x12345678u,
                      "InputScope GetPhrase NULL cnt preserves *ppbstrPhrases");
                CHECK(get_phrase(is, &sent_ph, (UINT *)g_ro_page) == E_INVALIDARG && sent_ph == (BSTR *)(uintptr_t)0x12345678u,
                      "InputScope GetPhrase RO cnt preserves *ppbstrPhrases");
                is->lpVtbl->Release(is);
            }
        }
    }

    CHECK(tm_deactivate(tm) == S_OK, "TM Deactivate");

    /* ActivateEx rollback under concurrent VirtualProtect TOCTOU race:
     * failed pokes must roll back activate_count_ and active_flags_ cleanly. */
    {
        IUnknown *tmex2 = NULL;
        if (SUCCEEDED(tm->lpVtbl->QueryInterface(tm, &IID_ITfThreadMgrEx_t, (void **)&tmex2)) && tmex2) {
            void **evt = *(void ***)tmex2;
            fn_TfActivateEx act_ex   = (fn_TfActivateEx)evt[14];
            fn_TfMOutDword  get_fl   = (fn_TfMOutDword)evt[15];
            void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(race_page != NULL, "ActivateEx race page");
            if (race_page) {
                FlipCtx fc_ctx = { race_page, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc_ctx, 0, NULL);
                CHECK(th != NULL, "ActivateEx race thread");
                if (th) {
                    int ok_cnt = 0, fault_cnt = 0;
                    for (int i = 0; i < 2000; i++) {
                        HRESULT r = act_ex(tmex2, (DWORD *)race_page, 0);
                        if (r == S_OK) {
                            CHECK(tm_deactivate(tm) == S_OK, "ActivateEx race Deactivate");
                            ok_cnt++;
                        } else {
                            fault_cnt++;
                        }
                    }
                    InterlockedExchange(&fc_ctx.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                    DWORD fl = 0xFFFFFFFFu;
                    CHECK(get_fl(tmex2, &fl) == S_OK && fl == 0,
                          "ActivateEx race left active_flags=0x%lx (ok=%d fault=%d)", (unsigned long)fl, ok_cnt, fault_cnt);
                    CHECK(tm_deactivate(tm) == E_UNEXPECTED,
                          "ActivateEx race leaked activate_count_ (ok=%d fault=%d)", ok_cnt, fault_cnt);
                }
                VirtualFree(race_page, 0, MEM_RELEASE);
            }
            tmex2->lpVtbl->Release(tmex2);
        }
    }

    tm->lpVtbl->Release(tm);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc ro/na pages");
    if (!g_ro_page || !g_na_page) return 1;
    *(uintptr_t *)g_ro_page = (uintptr_t)0xCAFEBABEu;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_uiautomation();
    test_msctf();

    CHECK(*(uintptr_t *)g_ro_page == (uintptr_t)0xCAFEBABEu, "RO sentinel untouched");

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_COM5_1440 FAILED: %ld failures out of %ld checks\n",
                (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_COM5_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
