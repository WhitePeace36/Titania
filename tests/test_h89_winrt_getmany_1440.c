/* Regression test for Bug Hunt 89 WinRT GetMany + winrt.cpp H84-AV-12:
 *   1. src/winrt_net.cpp: ObjView/ObjIterator/StrView/StrIterator::GetMany
 *      zeroes *actual = 0 FIRST before validating items (cap>0, items==NULL/RO/
 *      NOACCESS/overflow -> E_POINTER && actual == 0), leaves valid items
 *      untouched when actual is NULL/RO/NOACCESS, preserves iterator cursor on
 *      errors, and succeeds on normal fetches.
 *   2. src/winrt.cpp (H84-AV-12): fault-safe out-param probing/publishing on
 *      RoGetActivationFactory, RoActivateInstance, RoRegisterActivationFactories,
 *      GetRestrictedErrorInfo, RestrictedError (IErrorInfo + IRestrictedErrorInfo),
 *      WindowsStringHasEmbeddedNull, RoGetApartmentIdentifier, and
 *      RoRegisterForApartmentShutdown.
 *   3. x64 XMM6-15 callee-saved preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef void *HSTRING_;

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

static const GUID kIID_IUnknown           = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IInspectable       = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_INetInfoStatics    = { 0x5074F851, 0x950D, 0x4165, { 0x9C,0x15,0x36,0x56,0x19,0x48,0x1E,0xEA } };
static const GUID kIID_IT_HostName        = { 0x9E5F3ED0, 0xCF1C, 0x5D38, { 0x83,0x2C,0xAC,0xEA,0x61,0x64,0xBF,0x5C } };
static const GUID kIID_IT_HSTRING         = { 0xE2FCC7C1, 0x3BFC, 0x5A0B, { 0xB2,0xB0,0x72,0xE7,0x69,0xD1,0xCB,0x7E } };
static const GUID kIID_IStorageFolderStat = { 0x08F327FF, 0x85D5, 0x48B9, { 0xAE,0xE9,0x28,0x51,0x1E,0x33,0x9F,0x9F } };
static const GUID kIID_IStorageFolder     = { 0x72D1CB78, 0xB3EF, 0x4F75, { 0xA8,0x0B,0x6F,0xD9,0xDA,0xE2,0x94,0x4B } };
static const GUID kIID_IT_StorageFile     = { 0x9AC00304, 0x83EA, 0x5688, { 0x87,0xB6,0xAE,0x38,0xAA,0xB6,0x5D,0x0B } };
static const GUID kIID_IAccessList        = { 0x2CAFF6AD, 0xDE90, 0x47F5, { 0xB2,0xC3,0xDD,0x36,0xC9,0xFD,0xD4,0x53 } };
static const GUID kIID_IT_AccessListEntry = { 0x4995C2B0, 0x736B, 0x588D, { 0xAE,0x42,0x6F,0x69,0xB0,0x25,0xB3,0x88 } };

/* Minimal IApartmentShutdown mock */
typedef struct MockShutdown {
    void **vtbl;
    LONG refs;
} MockShutdown;

static HRESULT WINAPI ms_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((MockShutdown *)s)->refs);
        *out = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockShutdown *)s)->refs); }
static ULONG WINAPI ms_release(void *s) { return (ULONG)InterlockedDecrement(&((MockShutdown *)s)->refs); }
static void WINAPI ms_on_uninit(void *s, uint64_t id) { (void)s; (void)id; }
static void *g_ms_vtbl[4] = { (void *)ms_qi, (void *)ms_addref, (void *)ms_release, (void *)ms_on_uninit };

static HRESULT WINAPI dummy_get_factory(HSTRING_ cls, void **out)
{
    (void)cls;
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static void test_winrt_net_getmany(HMODULE cb)
{
    HMODULE wnh = LoadLibraryA("windows.networking.hostname.dll");
    HMODULE wnc = LoadLibraryA("windows.networking.connectivity.dll");
    CHECK(wnh != NULL && wnc != NULL, "LoadLibrary winrt_net DLLs");
    if (!wnh || !wnc) return;

    typedef HRESULT (WINAPI *fn_wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *fn_wds_t)(HSTRING_);
    typedef HRESULT (WINAPI *fn_gahn_t)(void **);
    typedef HRESULT (WINAPI *fn_gaf_t)(HSTRING_, void **);
    fn_wcs_t pWCS = (fn_wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_wds_t pWDS = (fn_wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    fn_gahn_t pGAHN = (fn_gahn_t)(void *)GetProcAddress(wnh, "GetAllHostNames");
    fn_gaf_t pConnAF = (fn_gaf_t)(void *)GetProcAddress(wnc, "DllGetActivationFactory");
    CHECK(pWCS && pWDS && pGAHN && pConnAF, "winrt_net exports");
    if (!pWCS || !pWDS || !pGAHN || !pConnAF) return;

    XMM_BEGIN();

    /* 1. ObjView::GetMany + ObjIterator::GetMany via GetAllHostNames */
    void *vv = NULL;
    CHECK(pGAHN(&vv) == S_OK && vv != NULL, "GetAllHostNames");
    if (vv) {
        void **vvt = *(void ***)vv;
        typedef HRESULT (WINAPI *fn_size_t)(void *, UINT32 *);
        typedef HRESULT (WINAPI *fn_vv_many_t)(void *, UINT32, UINT32, void **, UINT32 *);
        typedef HRESULT (WINAPI *fn_first_t)(void *, void **);
        typedef HRESULT (WINAPI *fn_it_has_t)(void *, BYTE *);
        typedef HRESULT (WINAPI *fn_it_many_t)(void *, UINT32, void **, UINT32 *);

        UINT32 sz = 0;
        CHECK(((fn_size_t)vvt[7])(vv, &sz) == S_OK && sz >= 1, "ObjView get_Size=%u", sz);

        /* ObjView::GetMany error zeroing matrix */
        UINT32 got = 0xdeadbeefu;
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 1, NULL, &got) == E_POINTER && got == 0, "ObjView::GetMany(NULL, &got)");
        got = 0xdeadbeefu;
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, (void **)g_ro_page, &got) == E_POINTER && got == 0, "ObjView::GetMany(RO, &got)");
        got = 0xdeadbeefu;
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, (void **)g_na_page, &got) == E_POINTER && got == 0, "ObjView::GetMany(NA, &got)");
        void *tmp[4] = { (void *)(uintptr_t)0x1111u, (void *)(uintptr_t)0x2222u, NULL, NULL };
        got = 0xdeadbeefu;
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 0x40000001u, tmp, &got) == E_POINTER && got == 0, "ObjView::GetMany(ovf, &got)");
        /* Bad actual leaves valid items untouched */
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, tmp, NULL) == E_POINTER && tmp[0] == (void *)(uintptr_t)0x1111u, "ObjView::GetMany(valid, NULL)");
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, tmp, (UINT32 *)g_ro_page) == E_POINTER && tmp[0] == (void *)(uintptr_t)0x1111u, "ObjView::GetMany(valid, RO)");
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, tmp, (UINT32 *)g_na_page) == E_POINTER && tmp[0] == (void *)(uintptr_t)0x1111u, "ObjView::GetMany(valid, NA)");
        /* cap == 0 with NULL items succeeds; start > size returns E_BOUNDS && got == 0 */
        got = 0xdeadbeefu;
        CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 0, NULL, &got) == S_OK && got == 0, "ObjView::GetMany(cap=0)");
        got = 0xdeadbeefu;
        CHECK(((fn_vv_many_t)vvt[9])(vv, sz + 1, 1, tmp, &got) == (HRESULT)0x8000000Bu && got == 0, "ObjView::GetMany(E_BOUNDS)");

        /* ObjIterator::GetMany error zeroing matrix + cursor preservation */
        void *itbl = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)vv, &kIID_IT_HostName, &itbl) == S_OK && itbl != NULL, "QI IIterable_HostName");
        if (itbl) {
            void *it = NULL;
            CHECK(((fn_first_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it != NULL, "HostName First()");
            if (it) {
                void **ivt = *(void ***)it;
                got = 0xdeadbeefu;
                CHECK(((fn_it_many_t)ivt[9])(it, 1, NULL, &got) == E_POINTER && got == 0, "ObjIterator::GetMany(NULL, &got)");
                got = 0xdeadbeefu;
                CHECK(((fn_it_many_t)ivt[9])(it, 2, (void **)g_ro_page, &got) == E_POINTER && got == 0, "ObjIterator::GetMany(RO, &got)");
                got = 0xdeadbeefu;
                CHECK(((fn_it_many_t)ivt[9])(it, 2, (void **)g_na_page, &got) == E_POINTER && got == 0, "ObjIterator::GetMany(NA, &got)");
                got = 0xdeadbeefu;
                CHECK(((fn_it_many_t)ivt[9])(it, 0x40000001u, tmp, &got) == E_POINTER && got == 0, "ObjIterator::GetMany(ovf, &got)");
                tmp[0] = (void *)(uintptr_t)0x3333u;
                CHECK(((fn_it_many_t)ivt[9])(it, 2, tmp, NULL) == E_POINTER && tmp[0] == (void *)(uintptr_t)0x3333u, "ObjIterator::GetMany(valid, NULL)");
                CHECK(((fn_it_many_t)ivt[9])(it, 2, tmp, (UINT32 *)g_ro_page) == E_POINTER && tmp[0] == (void *)(uintptr_t)0x3333u, "ObjIterator::GetMany(valid, RO)");
                CHECK(((fn_it_many_t)ivt[9])(it, 2, tmp, (UINT32 *)g_na_page) == E_POINTER && tmp[0] == (void *)(uintptr_t)0x3333u, "ObjIterator::GetMany(valid, NA)");
                got = 0xdeadbeefu;
                CHECK(((fn_it_many_t)ivt[9])(it, 0, NULL, &got) == S_OK && got == 0, "ObjIterator::GetMany(cap=0)");
                BYTE has = 0;
                CHECK(((fn_it_has_t)ivt[7])(it, &has) == S_OK && has == 1, "ObjIterator cursor preserved");
                memset(tmp, 0, sizeof(tmp));
                CHECK(((fn_it_many_t)ivt[9])(it, 4, tmp, &got) == S_OK && got >= 1 && tmp[0] != NULL, "ObjIterator::GetMany normal got=%u", got);
                for (UINT32 j = 0; j < got; j++) IUnknown_Release((IUnknown *)tmp[j]);
                IUnknown_Release((IUnknown *)it);
            }
            IUnknown_Release((IUnknown *)itbl);
        }
        IUnknown_Release((IUnknown *)vv);
    }

    /* 2. StrView::GetMany + StrIterator::GetMany via NetworkInformation -> ConnectionProfile -> GetNetworkNames */
    HSTRING_ cls = NULL;
    static const WCHAR kNetInfo[] = L"Windows.Networking.Connectivity.NetworkInformation";
    if (pWCS(kNetInfo, (UINT32)(sizeof(kNetInfo) / sizeof(WCHAR) - 1), &cls) == S_OK && cls) {
        void *af = NULL;
        if (pConnAF(cls, &af) == S_OK && af) {
            void *ni = NULL;
            if (IUnknown_QueryInterface((IUnknown *)af, &kIID_INetInfoStatics, &ni) == S_OK && ni) {
                typedef HRESULT (WINAPI *fn_get_ptr_t)(void *, void **);
                void *prof = NULL;
                ((fn_get_ptr_t)(*(void ***)ni)[7])(ni, &prof); /* GetInternetConnectionProfile */
                if (prof) {
                    void *sv = NULL;
                    CHECK(((fn_get_ptr_t)(*(void ***)prof)[8])(prof, &sv) == S_OK && sv != NULL, "GetNetworkNames");
                    if (sv) {
                        void **svt = *(void ***)sv;
                        typedef HRESULT (WINAPI *fn_sv_many_t)(void *, UINT32, UINT32, HSTRING_ *, UINT32 *);
                        typedef HRESULT (WINAPI *fn_si_many_t)(void *, UINT32, HSTRING_ *, UINT32 *);
                        typedef HRESULT (WINAPI *fn_first_t)(void *, void **);
                        UINT32 got = 0xdeadbeefu;
                        CHECK(((fn_sv_many_t)svt[9])(sv, 0, 1, NULL, &got) == E_POINTER && got == 0, "StrView::GetMany(NULL, &got)");
                        got = 0xdeadbeefu;
                        CHECK(((fn_sv_many_t)svt[9])(sv, 0, 2, (HSTRING_ *)g_ro_page, &got) == E_POINTER && got == 0, "StrView::GetMany(RO, &got)");
                        got = 0xdeadbeefu;
                        CHECK(((fn_sv_many_t)svt[9])(sv, 0, 2, (HSTRING_ *)g_na_page, &got) == E_POINTER && got == 0, "StrView::GetMany(NA, &got)");
                        HSTRING_ hs[4] = { (HSTRING_)(uintptr_t)0x5555u, NULL, NULL, NULL };
                        CHECK(((fn_sv_many_t)svt[9])(sv, 0, 2, hs, (UINT32 *)g_ro_page) == E_POINTER && hs[0] == (HSTRING_)(uintptr_t)0x5555u, "StrView::GetMany(valid, RO)");
                        void *sib = NULL;
                        if (IUnknown_QueryInterface((IUnknown *)sv, &kIID_IT_HSTRING, &sib) == S_OK && sib) {
                            void *sit = NULL;
                            if (((fn_first_t)(*(void ***)sib)[6])(sib, &sit) == S_OK && sit) {
                                void **sitv = *(void ***)sit;
                                got = 0xdeadbeefu;
                                CHECK(((fn_si_many_t)sitv[9])(sit, 1, NULL, &got) == E_POINTER && got == 0, "StrIterator::GetMany(NULL, &got)");
                                got = 0xdeadbeefu;
                                CHECK(((fn_si_many_t)sitv[9])(sit, 2, (HSTRING_ *)g_ro_page, &got) == E_POINTER && got == 0, "StrIterator::GetMany(RO, &got)");
                                got = 0xdeadbeefu;
                                CHECK(((fn_si_many_t)sitv[9])(sit, 2, (HSTRING_ *)g_na_page, &got) == E_POINTER && got == 0, "StrIterator::GetMany(NA, &got)");
                                hs[0] = (HSTRING_)(uintptr_t)0x6666u;
                                CHECK(((fn_si_many_t)sitv[9])(sit, 2, hs, (UINT32 *)g_ro_page) == E_POINTER && hs[0] == (HSTRING_)(uintptr_t)0x6666u, "StrIterator::GetMany(valid, RO)");
                                memset(hs, 0, sizeof(hs));
                                CHECK(((fn_si_many_t)sitv[9])(sit, 4, hs, &got) == S_OK && got >= 1 && hs[0] != NULL, "StrIterator::GetMany normal got=%u", got);
                                for (UINT32 j = 0; j < got; j++) pWDS(hs[j]);
                                IUnknown_Release((IUnknown *)sit);
                            }
                            IUnknown_Release((IUnknown *)sib);
                        }
                        IUnknown_Release((IUnknown *)sv);
                    }
                    IUnknown_Release((IUnknown *)prof);
                }
                IUnknown_Release((IUnknown *)ni);
            }
            IUnknown_Release((IUnknown *)af);
        }
        pWDS(cls);
    }

    check_ro_untouched("winrt_net_getmany");
    XMM_CHECK("winrt_net_getmany");
}

static void test_winrt_exports_fault_safety(HMODULE cb)
{
    typedef HRESULT (WINAPI *fn_wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *fn_wds_t)(HSTRING_);
    typedef HRESULT (WINAPI *fn_hasnul_t)(HSTRING_, BOOL *);
    typedef HRESULT (WINAPI *fn_getaf_t)(HSTRING_, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_act_t)(HSTRING_, void **);
    typedef HRESULT (WINAPI *fn_regaf_t)(HSTRING_ *, void **, UINT32, void **);
    typedef void    (WINAPI *fn_revaf_t)(void *);
    typedef BOOL    (WINAPI *fn_orig_t)(HRESULT, HSTRING_);
    typedef HRESULT (WINAPI *fn_getre_t)(void **);
    typedef HRESULT (WINAPI *fn_getapt_t)(uint64_t *);
    typedef HRESULT (WINAPI *fn_regsd_t)(void *, uint64_t *, void **);
    typedef HRESULT (WINAPI *fn_unregsd_t)(void *);

    fn_wcs_t     pWCS     = (fn_wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_wds_t     pWDS     = (fn_wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    fn_hasnul_t  pHasNul  = (fn_hasnul_t)(void *)GetProcAddress(cb, "WindowsStringHasEmbeddedNull");
    fn_getaf_t   pGetAF   = (fn_getaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    fn_act_t     pAct     = (fn_act_t)(void *)GetProcAddress(cb, "RoActivateInstance");
    fn_regaf_t   pRegAF   = (fn_regaf_t)(void *)GetProcAddress(cb, "RoRegisterActivationFactories");
    fn_revaf_t   pRevAF   = (fn_revaf_t)(void *)GetProcAddress(cb, "RoRevokeActivationFactories");
    fn_orig_t    pOrig    = (fn_orig_t)(void *)GetProcAddress(cb, "RoOriginateError");
    fn_getre_t   pGetRE   = (fn_getre_t)(void *)GetProcAddress(cb, "GetRestrictedErrorInfo");
    fn_getapt_t  pGetApt  = (fn_getapt_t)(void *)GetProcAddress(cb, "RoGetApartmentIdentifier");
    fn_regsd_t   pRegSD   = (fn_regsd_t)(void *)GetProcAddress(cb, "RoRegisterForApartmentShutdown");
    fn_unregsd_t pUnregSD = (fn_unregsd_t)(void *)GetProcAddress(cb, "RoUnregisterForApartmentShutdown");
    CHECK(pWCS && pWDS && pHasNul && pGetAF && pAct && pRegAF && pRevAF && pOrig && pGetRE && pGetApt && pRegSD && pUnregSD,
          "combase winrt exports");
    if (!pWCS || !pWDS || !pHasNul || !pGetAF || !pAct || !pRegAF || !pRevAF || !pOrig || !pGetRE || !pGetApt || !pRegSD || !pUnregSD)
        return;

    XMM_BEGIN();

    /* RoGetActivationFactory / RoActivateInstance / RoRegisterActivationFactories */
    HSTRING_ hn = NULL;
    CHECK(pWCS(L"Windows.Networking.HostName", 27, &hn) == S_OK && hn != NULL, "WCS HostName");
    CHECK(pGetAF(hn, &kIID_IActivationFactory, NULL) == E_POINTER, "RoGetAF(NULL)");
    CHECK(pGetAF(hn, &kIID_IActivationFactory, (void **)g_ro_page) == E_POINTER, "RoGetAF(RO)");
    CHECK(pGetAF(hn, &kIID_IActivationFactory, (void **)g_na_page) == E_POINTER, "RoGetAF(NA)");
    void *tmp_af = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(pGetAF(hn, (const GUID *)g_na_page, &tmp_af) == E_INVALIDARG && tmp_af == NULL, "RoGetAF(bad iid)");

    CHECK(pAct(hn, NULL) == E_POINTER, "RoActInst(NULL)");
    CHECK(pAct(hn, (void **)g_ro_page) == E_POINTER, "RoActInst(RO)");
    CHECK(pAct(hn, (void **)g_na_page) == E_POINTER, "RoActInst(NA)");

    HSTRING_ reg_cls = NULL;
    CHECK(pWCS(L"Test.H89.CustomClass", 20, &reg_cls) == S_OK && reg_cls != NULL, "WCS custom");
    void *fn_arr[1] = { (void *)dummy_get_factory };
    CHECK(pRegAF(&reg_cls, fn_arr, 1, NULL) == E_POINTER, "RoRegAF(NULL)");
    CHECK(pRegAF(&reg_cls, fn_arr, 1, (void **)g_ro_page) == E_POINTER, "RoRegAF(RO)");
    CHECK(pRegAF(&reg_cls, fn_arr, 1, (void **)g_na_page) == E_POINTER, "RoRegAF(NA)");
    void *reg_cookie = NULL;
    CHECK(pRegAF(&reg_cls, fn_arr, 1, &reg_cookie) == S_OK && reg_cookie != NULL, "RoRegAF(valid)");
    if (reg_cookie) pRevAF(reg_cookie);
    pWDS(reg_cls);
    pWDS(hn);

    /* WindowsStringHasEmbeddedNull */
    static const WCHAR kWithNul[5] = { L'a', L'b', 0, L'c', 0 };
    HSTRING_ hnul = NULL, hplain = NULL;
    CHECK(pWCS(kWithNul, 4, &hnul) == S_OK && hnul != NULL, "WCS embedded nul");
    CHECK(pWCS(L"plain", 5, &hplain) == S_OK && hplain != NULL, "WCS plain");
    CHECK(pHasNul(hnul, NULL) == E_INVALIDARG, "HasEmbeddedNull(NULL)");
    CHECK(pHasNul(hnul, (BOOL *)g_ro_page) == E_INVALIDARG, "HasEmbeddedNull(RO)");
    CHECK(pHasNul(hnul, (BOOL *)g_na_page) == E_INVALIDARG, "HasEmbeddedNull(NA)");
    BOOL has_nul = FALSE;
    CHECK(pHasNul(hnul, &has_nul) == S_OK && has_nul == TRUE, "HasEmbeddedNull(true)");
    CHECK(pHasNul(hplain, &has_nul) == S_OK && has_nul == FALSE, "HasEmbeddedNull(false)");
    pWDS(hnul);
    pWDS(hplain);

    /* RoOriginateError + RestrictedError (IErrorInfo + IRestrictedErrorInfo) */
    HSTRING_ emsg = NULL;
    CHECK(pWCS(L"h89 test error", 14, &emsg) == S_OK && emsg != NULL, "WCS emsg");
    CHECK(pOrig(E_ACCESSDENIED, emsg) == TRUE, "RoOriginateError");
    CHECK(pGetRE(NULL) == E_POINTER, "GetRestrictedErrorInfo(NULL)");
    CHECK(pGetRE((void **)g_ro_page) == E_POINTER, "GetRestrictedErrorInfo(RO)");
    CHECK(pGetRE((void **)g_na_page) == E_POINTER, "GetRestrictedErrorInfo(NA)");

    IErrorInfo *ei = NULL;
    CHECK(GetErrorInfo(0, &ei) == S_OK && ei != NULL, "GetErrorInfo");
    if (ei) {
        CHECK(IErrorInfo_GetGUID(ei, NULL) == E_INVALIDARG, "EI.GetGUID(NULL)");
        CHECK(IErrorInfo_GetGUID(ei, (GUID *)g_ro_page) == E_INVALIDARG, "EI.GetGUID(RO)");
        CHECK(IErrorInfo_GetSource(ei, NULL) == E_INVALIDARG, "EI.GetSource(NULL)");
        CHECK(IErrorInfo_GetSource(ei, (BSTR *)g_ro_page) == E_INVALIDARG, "EI.GetSource(RO)");
        CHECK(IErrorInfo_GetDescription(ei, NULL) == E_INVALIDARG, "EI.GetDesc(NULL)");
        CHECK(IErrorInfo_GetDescription(ei, (BSTR *)g_ro_page) == E_INVALIDARG, "EI.GetDesc(RO)");
        CHECK(IErrorInfo_GetDescription(ei, (BSTR *)g_na_page) == E_INVALIDARG, "EI.GetDesc(NA)");
        CHECK(IErrorInfo_GetHelpFile(ei, (BSTR *)g_ro_page) == E_INVALIDARG, "EI.GetHelpFile(RO)");
        CHECK(IErrorInfo_GetHelpContext(ei, (DWORD *)g_ro_page) == E_INVALIDARG, "EI.GetHelpCtx(RO)");
        BSTR bdesc = NULL;
        CHECK(IErrorInfo_GetDescription(ei, &bdesc) == S_OK && bdesc != NULL, "EI.GetDesc(valid)");
        if (bdesc) SysFreeString(bdesc);
        IErrorInfo_Release(ei);
    }

    CHECK(pOrig(E_ACCESSDENIED, emsg) == TRUE, "RoOriginateError #2");
    void *rei = NULL;
    CHECK(pGetRE(&rei) == S_OK && rei != NULL, "GetRestrictedErrorInfo(valid)");
    if (rei) {
        void **rvt = *(void ***)rei;
        typedef HRESULT (WINAPI *fn_ged_t)(void *, BSTR *, HRESULT *, BSTR *, BSTR *);
        typedef HRESULT (WINAPI *fn_gref_t)(void *, BSTR *);
        BSTR d = (BSTR)(uintptr_t)0x1111u, r = (BSTR)(uintptr_t)0x2222u, sid = (BSTR)(uintptr_t)0x3333u;
        HRESULT e = 0x12345678;
        /* Multi-out non-clobber on GetErrorDetails */
        CHECK(((fn_ged_t)rvt[3])(rei, &d, &e, &r, (BSTR *)g_ro_page) == E_POINTER &&
              d == (BSTR)(uintptr_t)0x1111u && e == 0x12345678 && r == (BSTR)(uintptr_t)0x2222u,
              "REI.GetErrorDetails(RO sid) non-clobber");
        CHECK(((fn_ged_t)rvt[3])(rei, (BSTR *)g_ro_page, &e, &r, &sid) == E_POINTER &&
              e == 0x12345678 && r == (BSTR)(uintptr_t)0x2222u && sid == (BSTR)(uintptr_t)0x3333u,
              "REI.GetErrorDetails(RO desc) non-clobber");
        d = r = sid = NULL; e = 0;
        CHECK(((fn_ged_t)rvt[3])(rei, &d, &e, &r, &sid) == S_OK && e == E_ACCESSDENIED && d != NULL && r != NULL && sid == NULL,
              "REI.GetErrorDetails(valid)");
        if (d) SysFreeString(d);
        if (r) SysFreeString(r);
        if (sid) SysFreeString(sid);
        CHECK(((fn_gref_t)rvt[4])(rei, NULL) == E_POINTER, "REI.GetReference(NULL)");
        CHECK(((fn_gref_t)rvt[4])(rei, (BSTR *)g_ro_page) == E_POINTER, "REI.GetReference(RO)");
        BSTR ref = (BSTR)(uintptr_t)0x4444u;
        CHECK(((fn_gref_t)rvt[4])(rei, &ref) == S_OK && ref == NULL, "REI.GetReference(valid)");
        IUnknown_Release((IUnknown *)rei);
    }
    pWDS(emsg);

    /* RoGetApartmentIdentifier & RoRegisterForApartmentShutdown */
    CHECK(pGetApt(NULL) == E_POINTER, "RoGetAptId(NULL)");
    CHECK(pGetApt((uint64_t *)g_ro_page) == E_POINTER, "RoGetAptId(RO)");
    CHECK(pGetApt((uint64_t *)g_na_page) == E_POINTER, "RoGetAptId(NA)");
    uint64_t apt_id = 0;
    CHECK(pGetApt(&apt_id) == S_OK && apt_id != 0, "RoGetAptId(valid)");

    MockShutdown ms = { g_ms_vtbl, 1 };
    uint64_t sd_id = 0x1122334455667788ULL;
    void *sd_cookie = (void *)(uintptr_t)0x55AA55AAu;
    CHECK(pRegSD(&ms, &sd_id, (void **)g_ro_page) == E_POINTER && sd_id == 0x1122334455667788ULL && ms.refs == 1,
          "RoRegSD(valid, RO) non-clobber & no ref leak");
    CHECK(pRegSD(&ms, (uint64_t *)g_ro_page, &sd_cookie) == E_POINTER && sd_cookie == (void *)(uintptr_t)0x55AA55AAu && ms.refs == 1,
          "RoRegSD(RO, valid) non-clobber & no ref leak");
    sd_id = 0; sd_cookie = NULL;
    CHECK(pRegSD(&ms, &sd_id, &sd_cookie) == S_OK && sd_id == apt_id && sd_cookie != NULL && ms.refs == 2,
          "RoRegSD(valid)");
    if (sd_cookie) {
        CHECK(pUnregSD(sd_cookie) == S_OK && ms.refs == 1, "RoUnregSD(valid)");
    }

    check_ro_untouched("winrt_exports");
    XMM_CHECK("winrt_exports");
}

static void test_windows_storage_getmany(HMODULE cb)
{
    typedef HRESULT (WINAPI *fn_wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *fn_wds_t)(HSTRING_);
    typedef HRESULT (WINAPI *fn_getaf_t)(HSTRING_, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_getal_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_get_ptr_t)(void *, void **);
    typedef HRESULT (WINAPI *fn_get_path_t)(void *, HSTRING_, void **);
    typedef HRESULT (WINAPI *fn_vv_many_t)(void *, UINT32, UINT32, void **, UINT32 *);
    typedef HRESULT (WINAPI *fn_it_many_t)(void *, UINT32, void **, UINT32 *);

    fn_wcs_t   pWCS   = (fn_wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    fn_wds_t   pWDS   = (fn_wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    fn_getaf_t pGetAF = (fn_getaf_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    HMODULE ws = LoadLibraryA("windows.storage.dll");
    CHECK(pWCS && pWDS && pGetAF && ws != NULL, "windows.storage load/exports");
    if (!pWCS || !pWDS || !pGetAF || !ws) return;

    XMM_BEGIN();

    /* 1. tt_winrt_vec_get_many & tt_winrt_iter_get_many via StorageFolder::GetFilesAsync */
    HSTRING_ cls = NULL;
    CHECK(pWCS(L"Windows.Storage.StorageFolder", 29, &cls) == S_OK && cls != NULL, "WCS StorageFolder");
    void *sfs = NULL;
    if (cls && pGetAF(cls, &kIID_IStorageFolderStat, &sfs) == S_OK && sfs) {
        WCHAR tmpdir[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        size_t tlen = wcslen(tmpdir);
        if (tlen > 3 && tmpdir[tlen - 1] == L'\\') tmpdir[tlen - 1] = 0;
        HSTRING_ hpath = NULL;
        if (pWCS(tmpdir, (UINT32)wcslen(tmpdir), &hpath) == S_OK && hpath) {
            void *op1 = NULL;
            /* IStorageFolderStatics slot 6 = GetFolderFromPathAsync */
            if (((fn_get_path_t)(*(void ***)sfs)[6])(sfs, hpath, &op1) == S_OK && op1) {
                void *f_raw = NULL;
                /* IAsyncOperation slot 8 = GetResults */
                if (((fn_get_ptr_t)(*(void ***)op1)[8])(op1, &f_raw) == S_OK && f_raw) {
                    void *folder = NULL;
                    if (IUnknown_QueryInterface((IUnknown *)f_raw, &kIID_IStorageFolder, &folder) == S_OK && folder) {
                        void *op2 = NULL;
                        /* IStorageFolder slot 13 = GetFilesAsyncOverloadDefaultOptionsStartAndCount */
                        if (((fn_get_ptr_t)(*(void ***)folder)[13])(folder, &op2) == S_OK && op2) {
                            void *vv = NULL;
                            if (((fn_get_ptr_t)(*(void ***)op2)[8])(op2, &vv) == S_OK && vv) {
                                void **vvt = *(void ***)vv;
                                UINT32 got = 0xdeadbeefu;
                                CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 1, NULL, &got) == E_POINTER && got == 0u,
                                      "WsVecView::GetMany(NULL, &got)");
                                got = 0xdeadbeefu;
                                CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, (void **)g_ro_page, &got) == E_POINTER && got == 0u,
                                      "WsVecView::GetMany(RO, &got)");
                                void *buf[2] = { (void *)(uintptr_t)0x1111u, (void *)(uintptr_t)0x2222u };
                                CHECK(((fn_vv_many_t)vvt[9])(vv, 0, 2, buf, (UINT32 *)g_ro_page) == E_POINTER &&
                                      buf[0] == (void *)(uintptr_t)0x1111u, "WsVecView::GetMany(valid, RO)");
                                /* Trailing zeroing on empty/tail */
                                void *itbl = NULL;
                                if (IUnknown_QueryInterface((IUnknown *)vv, &kIID_IT_StorageFile, &itbl) == S_OK && itbl) {
                                    void *it = NULL;
                                    if (((fn_get_ptr_t)(*(void ***)itbl)[6])(itbl, &it) == S_OK && it) {
                                        void **ivt = *(void ***)it;
                                        got = 0xdeadbeefu;
                                        CHECK(((fn_it_many_t)ivt[9])(it, 1, NULL, &got) == E_POINTER && got == 0u,
                                              "WsIter::GetMany(NULL, &got)");
                                        got = 0xdeadbeefu;
                                        CHECK(((fn_it_many_t)ivt[9])(it, 2, (void **)g_ro_page, &got) == E_POINTER && got == 0u,
                                              "WsIter::GetMany(RO, &got)");
                                        /* Zeroing of out[take..cap-1] */
                                        void *ibuf[2] = { (void *)(uintptr_t)0xAAAAu, (void *)(uintptr_t)0xBBBBu };
                                        got = 99u;
                                        CHECK(((fn_it_many_t)ivt[9])(it, 2, ibuf, &got) == S_OK && got <= 2u,
                                              "WsIter::GetMany normal got=%u", got);
                                        for (UINT32 k = got; k < 2u; k++)
                                            CHECK(ibuf[k] == NULL, "WsIter::GetMany trailing slot %u not zeroed", k);
                                        for (UINT32 k = 0; k < got; k++)
                                            if (ibuf[k]) IUnknown_Release((IUnknown *)ibuf[k]);
                                        IUnknown_Release((IUnknown *)it);
                                    }
                                    IUnknown_Release((IUnknown *)itbl);
                                }
                                IUnknown_Release((IUnknown *)vv);
                            }
                            IUnknown_Release((IUnknown *)op2);
                        }
                        IUnknown_Release((IUnknown *)folder);
                    }
                    IUnknown_Release((IUnknown *)f_raw);
                }
                IUnknown_Release((IUnknown *)op1);
            }
            pWDS(hpath);
        }
        IUnknown_Release((IUnknown *)sfs);
    }
    if (cls) pWDS(cls);

    /* 2. AccessListEntryViewObj::GetMany & AccessListEntryIterObj::GetMany */
    fn_getal_t pGetAL = (fn_getal_t)(void *)GetProcAddress(ws, "GetSystemPersistedStorageItemList");
    CHECK(pGetAL != NULL, "GetSystemPersistedStorageItemList");
    if (pGetAL) {
        void *al = NULL;
        if (pGetAL(&kIID_IAccessList, &al) == S_OK && al) {
            void *avv = NULL;
            /* IStorageItemAccessList slot 20 = get_Entries */
            if (((fn_get_ptr_t)(*(void ***)al)[20])(al, &avv) == S_OK && avv) {
                typedef struct { HSTRING_ tok; HSTRING_ meta; } ALE_t;
                typedef HRESULT (WINAPI *fn_avv_many_t)(void *, UINT32, UINT32, ALE_t *, UINT32 *);
                typedef HRESULT (WINAPI *fn_ait_many_t)(void *, UINT32, ALE_t *, UINT32 *);
                void **avvt = *(void ***)avv;
                UINT32 got = 0xdeadbeefu;
                CHECK(((fn_avv_many_t)avvt[9])(avv, 0, 1, NULL, &got) == E_POINTER && got == 0u,
                      "AccessListView::GetMany(NULL, &got)");
                got = 0xdeadbeefu;
                CHECK(((fn_avv_many_t)avvt[9])(avv, 0, 2, (ALE_t *)g_ro_page, &got) == E_POINTER && got == 0u,
                      "AccessListView::GetMany(RO, &got)");
                void *aitbl = NULL;
                if (IUnknown_QueryInterface((IUnknown *)avv, &kIID_IT_AccessListEntry, &aitbl) == S_OK && aitbl) {
                    void *ait = NULL;
                    if (((fn_get_ptr_t)(*(void ***)aitbl)[6])(aitbl, &ait) == S_OK && ait) {
                        void **aitv = *(void ***)ait;
                        got = 0xdeadbeefu;
                        CHECK(((fn_ait_many_t)aitv[9])(ait, 1, NULL, &got) == E_POINTER && got == 0u,
                              "AccessListIter::GetMany(NULL, &got)");
                        got = 0xdeadbeefu;
                        CHECK(((fn_ait_many_t)aitv[9])(ait, 2, (ALE_t *)g_ro_page, &got) == E_POINTER && got == 0u,
                              "AccessListIter::GetMany(RO, &got)");
                        /* Verify out[0..cap-1] zeroing on empty/tail */
                        ALE_t abuf[2];
                        memset(abuf, 0xCC, sizeof(abuf));
                        got = 99u;
                        CHECK(((fn_ait_many_t)aitv[9])(ait, 2, abuf, &got) == S_OK && got <= 2u,
                              "AccessListIter::GetMany normal got=%u", got);
                        for (UINT32 k = got; k < 2u; k++)
                            CHECK(abuf[k].tok == NULL && abuf[k].meta == NULL,
                                  "AccessListIter::GetMany slot %u not zeroed", k);
                        for (UINT32 k = 0; k < got; k++) {
                            if (abuf[k].tok) pWDS(abuf[k].tok);
                            if (abuf[k].meta) pWDS(abuf[k].meta);
                        }
                        IUnknown_Release((IUnknown *)ait);
                    }
                    IUnknown_Release((IUnknown *)aitbl);
                }
                IUnknown_Release((IUnknown *)avv);
            }
            IUnknown_Release((IUnknown *)al);
        }
    }

    check_ro_untouched("windows_storage_getmany");
    XMM_CHECK("windows_storage_getmany");
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    g_ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc failed");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (cb) {
        test_winrt_net_getmany(cb);
        test_winrt_exports_fault_safety(cb);
        test_windows_storage_getmany(cb);
    }

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H89_WINRT_GETMANY_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H89_WINRT_GETMANY_1440 OK\n");
    return 0;
}
