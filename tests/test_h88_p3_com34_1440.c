/*
 * Focused dual-arch regression test for Bug Hunt 88 P3 COM34 (H84-AV-12 Part 34 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes + safe SysvScopedLock
 * sweep across src/dshow_classes.cpp.
 *
 * Exercises NULL, PAGE_READONLY, PAGE_NOACCESS out-params & input ptrs, multi-out non-clobber,
 * zero refcount / BSTR / CoTaskMem / AM_MEDIA_TYPE leaks, happy-path round-trips, RO page
 * integrity, and x64 XMM6-15 preservation across:
 *   - devenum (SystemDeviceEnum, DeviceMoniker, PropertyBag, EnumMoniker)
 *   - quartz (FilterMapper2/FilterMapper/AMFilterData, SeekingPassThru, AllocPresenter)
 *   - amstream (AMAudioData, AMAudioMediaStream, AMDDMediaStream, MediaStreamFilter, AMMultiMediaStream)
 *   - qcap (FileWriter, AviDest)
 *   - qasf (DMOWrapperFilter, WMAsfReader)
 *   - qdvd (DVDNavigator, DvdState, DvdGraphBuilder)
 *   - qedit (AMTimeline, AMTimelineObj, AMTimelineGroup, MediaDet)
 *   - vidreszr (CResizerDMO, IWMResizerProps)
 *   - wmp (WindowsMediaPlayer, TypeInfo, TypeComp, Network, Controls, Media, Playlist, Collections)
 *   - ksproxy.ax & strmdll exports + per-DLL DllGetClassObject
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int g_checks = 0;
static int g_fails = 0;
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;

static LONG CALLBACK test_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed > 0 && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_seh_armed--;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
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
#define CHECK_XMM(label, call_expr) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    (void)(call_expr); \
    CHECK(check_and_restore_xmm(_sv), "XMM6-15 clobbered by %s", (label)); \
} while (0)
#else
#define CHECK_XMM(label, call_expr) do { (void)(call_expr); } while (0)
#endif

static uint8_t *g_ro = NULL;
static uint8_t *g_noacc = NULL;
static const uint8_t k_ro_fill = 0xA5;

static ULONG get_refcount(IUnknown *u)
{
    if (!u) return 0;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void check_qi_fault_safety(const char *tag, IUnknown *u, const GUID *valid_iid)
{
    static const GUID k_bogus_iid = { 0xdeadbeef, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    ULONG r0 = get_refcount(u);
    void *sentinel = (void *)(uintptr_t)0xCAFEBABE;
    void *p = sentinel;
    HRESULT hr;

    hr = IUnknown_QueryInterface(u, valid_iid, NULL);
    CHECK(hr == E_POINTER, "%s QI(NULL)=0x%08lx", tag, (unsigned long)hr);
    hr = IUnknown_QueryInterface(u, valid_iid, (void **)g_ro);
    CHECK(hr == E_POINTER, "%s QI(RO)=0x%08lx", tag, (unsigned long)hr);
    hr = IUnknown_QueryInterface(u, valid_iid, (void **)g_noacc);
    CHECK(hr == E_POINTER, "%s QI(NOACC)=0x%08lx", tag, (unsigned long)hr);
    hr = IUnknown_QueryInterface(u, (const GUID *)g_noacc, &p);
    CHECK(hr == E_POINTER && p == NULL, "%s QI(bad iid)=0x%08lx p=%p", tag, (unsigned long)hr, p);
    p = sentinel;
    hr = IUnknown_QueryInterface(u, &k_bogus_iid, &p);
    CHECK(hr == E_NOINTERFACE && p == NULL, "%s QI(bogus)=0x%08lx p=%p", tag, (unsigned long)hr, p);
    CHECK(get_refcount(u) == r0, "%s QI leaked refcount (%lu -> %lu)", tag, (unsigned long)r0, (unsigned long)get_refcount(u));
}

/* ---- Minimal COM GUIDs & vtables matching SDK layout ---- */
static const GUID T_CLSID_SystemDeviceEnum   = { 0x62be5d10, 0x60eb, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_CLSID_AudioRendererCat   = { 0xe0f158e1, 0xcb04, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_IID_ICreateDevEnum       = { 0x29840822, 0x5b84, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_IID_IPropertyBag         = { 0x55272a00, 0x42cb, 0x11ce, { 0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };

static const GUID T_CLSID_FilterMapper2      = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_IID_IFilterMapper        = { 0x56a868a3, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IFilterMapper2       = { 0xb79bb0b0, 0x33c1, 0x11d1, { 0xab,0xe1,0x00,0xa0,0xc9,0x05,0xf3,0x75 } };
static const GUID T_IID_IAMFilterData        = { 0x97f7c4d4, 0x547b, 0x4a5f, { 0x83,0x32,0x53,0x64,0x30,0xad,0x2e,0x4d } };

static const GUID T_CLSID_SeekingPassThru    = { 0x060af76c, 0x68dd, 0x11d0, { 0x8f,0xc1,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IMediaSeeking        = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
static const GUID T_IID_IMediaPosition       = { 0x56a868b2, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static const GUID T_CLSID_AllocPresenter     = { 0x99d54f63, 0x1a69, 0x41ae, { 0xaa,0x4d,0xc9,0x76,0xeb,0x3f,0x07,0x13 } };
static const GUID T_IID_IVMRWindowlessControl= { 0x0eb1088c, 0x4dcd, 0x46f0, { 0x87,0x8f,0x39,0xda,0xe8,0x6a,0x51,0xb7 } };

static const GUID T_CLSID_AMAudioData        = { 0xf2468580, 0xaf8a, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAudioData           = { 0x54c719c0, 0xaf60, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_CLSID_AMAudioStream      = { 0x8496e040, 0xaf4c, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAudioMediaStream    = { 0xf7537560, 0xa3be, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IPin                 = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_AMDirectDrawStream = { 0x49c47ce4, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IDirectDrawMediaStream={ 0xf4104fce, 0x9a70, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_CLSID_MPEG1Splitter      = { 0x336475d0, 0x942a, 0x11ce, { 0xa8,0x70,0x00,0xaa,0x00,0x2f,0xea,0xb5 } };
static const GUID T_IID_IAMStreamSelect      = { 0xc1960960, 0x17f5, 0x11d1, { 0xab,0xe1,0x00,0xa0,0xc9,0x05,0xf3,0x75 } };
static const GUID T_IID_IMemInputPin         = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_MediaStreamFilter  = { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IBaseFilter          = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_AMMultiMediaStream = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAMMultiMediaStream  = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };

static const GUID T_CLSID_FileWriter         = { 0x8596e5f0, 0x0da5, 0x11d0, { 0xbd,0x21,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_IID_IFileSinkFilter      = { 0xa2104830, 0x7c70, 0x11cf, { 0x8b,0xce,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID T_CLSID_AviDest            = { 0xe2510970, 0xf137, 0x11ce, { 0x8b,0x67,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };

static const GUID T_CLSID_DMOWrapperFilter   = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0,0xde,0x81,0x77,0x73,0x9c,0x6d,0x20 } };
static const GUID T_CLSID_WMAsfReader        = { 0x187463a0, 0x5bb7, 0x11d3, { 0xac,0xbe,0x00,0x80,0xc7,0x5e,0x24,0x6e } };
static const GUID T_IID_IFileSourceFilter    = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static const GUID T_CLSID_DVDNavigator       = { 0x9b8c4620, 0x2c1a, 0x11d0, { 0x84,0x93,0x00,0xa0,0x24,0x38,0xad,0x48 } };
static const GUID T_IID_IDvdInfo2            = { 0x34151510, 0xeec0, 0x11d2, { 0x82,0x01,0x00,0xa0,0xc9,0xd7,0x48,0x42 } };
static const GUID T_IID_IDvdInfo             = { 0xa70efe60, 0xe2a3, 0x11d0, { 0xa9,0xbe,0x00,0xaa,0x00,0x61,0xbe,0x93 } };
static const GUID T_CLSID_DvdGraphBuilder    = { 0xfcc152b7, 0xf372, 0x11d0, { 0x8e,0x00,0x00,0xc0,0x4f,0xd7,0xc0,0x8b } };
static const GUID T_IID_IDvdGraphBuilder     = { 0xfcc152b6, 0xf372, 0x11d0, { 0x8e,0x00,0x00,0xc0,0x4f,0xd7,0xc0,0x8b } };

static const GUID T_CLSID_AMTimeline         = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID T_IID_IAMTimeline          = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID T_IID_IAMTimelineGroup     = { 0x9eed4f00, 0xb8a6, 0x11d2, { 0x80,0x23,0x00,0xc0,0xdf,0x10,0xd4,0x34 } };
static const GUID T_CLSID_MediaDet           = { 0x65bd0711, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };
static const GUID T_IID_IMediaDet            = { 0x65bd0710, 0x24d2, 0x4ff7, { 0x93,0x24,0xed,0x2e,0x5d,0x3a,0xba,0xfa } };

static const GUID T_CLSID_CResizerDMO        = { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad,0x1a,0xe8,0xae,0xe1,0x0a,0xc8,0x05 } };
static const GUID T_IID_IMediaObject         = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID T_IID_IWMResizerProps      = { 0x57665d4c, 0x0414, 0x4faa, { 0x90,0x5b,0x10,0xe5,0x46,0xf8,0x1c,0x33 } };

static const GUID T_CLSID_WindowsMediaPlayer = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID T_IID_IWMPPlayer4          = { 0x6c497d62, 0x8919, 0x413c, { 0x82,0xdb,0xe9,0x35,0xfb,0x3e,0xc5,0x84 } };
static const GUID T_IID_IProvideClassInfo2   = { 0xa6bc3ac0, 0xdbaa, 0x11ce, { 0x9d,0xe3,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID T_IID_IOleObject           = { 0x00000112, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IOleInPlaceObjWL     = { 0x1c2056cc, 0x5ef4, 0x101b, { 0x8b,0xc8,0x00,0xaa,0x00,0x3e,0x3b,0x29 } };
static const GUID T_IID_IPersistStreamInit   = { 0x7fd52380, 0x4e07, 0x101b, { 0xae,0x2d,0x08,0x00,0x2b,0x2e,0xc7,0x13 } };

static const GUID T_TIME_FORMAT_MEDIA_TIME   = { 0x7b785574, 0x8c82, 0x11cf, { 0xbc,0x0c,0x00,0xaa,0x00,0xac,0x74,0xf6 } };

/* Helper to call raw vtable slots cleanly on both x64 and i386 */
#define VSLOT(obj, idx, fn_t) ((fn_t)((*(void ***)(obj))[(idx)]))

/* ---- 1. devenum ---- */
static void test_devenum(void)
{
    IUnknown *sde = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &T_IID_ICreateDevEnum, (void **)&sde);
    CHECK(hr == S_OK && sde, "CoCreate SystemDeviceEnum hr=0x%08lx", (unsigned long)hr);
    if (!sde) return;
    check_qi_fault_safety("SystemDeviceEnum", sde, &T_IID_ICreateDevEnum);

    typedef HRESULT (WINAPI *cce_t)(void *, const GUID *, IEnumMoniker **, DWORD);
    IEnumMoniker *em = NULL;
    hr = VSLOT(sde, 3, cce_t)(sde, &T_CLSID_AudioRendererCat, (IEnumMoniker **)g_ro, 0);
    CHECK(hr == E_POINTER, "CreateClassEnumerator(RO)=0x%08lx", (unsigned long)hr);
    hr = VSLOT(sde, 3, cce_t)(sde, &T_CLSID_AudioRendererCat, &em, 0);
    CHECK(hr == S_OK && em, "CreateClassEnumerator happy hr=0x%08lx", (unsigned long)hr);
    if (em) {
        check_qi_fault_safety("DeviceEnumMoniker", (IUnknown *)em, &IID_IEnumMoniker);
        IMoniker *mk = NULL;
        ULONG fetched = 0x55555555u;
        hr = IEnumMoniker_Next(em, 1, (IMoniker **)g_ro, &fetched);
        CHECK(hr == E_POINTER && fetched == 0x55555555u, "EnumMoniker::Next(RO out) hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
        hr = IEnumMoniker_Next(em, 1, &mk, &fetched);
        CHECK(hr == S_OK && mk && fetched == 1, "EnumMoniker::Next happy hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            check_qi_fault_safety("DeviceMoniker", (IUnknown *)mk, &IID_IMoniker);
            GUID clsid = {0};
            hr = IMoniker_GetClassID(mk, NULL);
            CHECK(hr == E_INVALIDARG, "Moniker::GetClassID(NULL)=0x%08lx", (unsigned long)hr);
            hr = IMoniker_GetClassID(mk, (GUID *)g_ro);
            CHECK(hr == E_POINTER, "Moniker::GetClassID(RO)=0x%08lx", (unsigned long)hr);
            hr = IMoniker_GetClassID(mk, &clsid);
            CHECK(hr == S_OK, "Moniker::GetClassID happy=0x%08lx", (unsigned long)hr);

            ULARGE_INTEGER sz = {0};
            hr = IMoniker_GetSizeMax(mk, (ULARGE_INTEGER *)g_ro);
            CHECK(hr == E_POINTER, "Moniker::GetSizeMax(RO)=0x%08lx", (unsigned long)hr);
            hr = IMoniker_GetSizeMax(mk, &sz);
            CHECK(hr == S_OK && sz.QuadPart > 0, "Moniker::GetSizeMax happy=%llu", (unsigned long long)sz.QuadPart);

            DWORD h = 0, mksys = 99;
            hr = IMoniker_Hash(mk, (DWORD *)g_ro);
            CHECK(hr == E_POINTER, "Moniker::Hash(RO)=0x%08lx", (unsigned long)hr);
            hr = IMoniker_Hash(mk, &h);
            CHECK(hr == S_OK, "Moniker::Hash happy=0x%08lx", (unsigned long)hr);
            hr = IMoniker_IsSystemMoniker(mk, (DWORD *)g_ro);
            CHECK(hr == E_POINTER, "Moniker::IsSystemMoniker(RO)=0x%08lx", (unsigned long)hr);
            hr = IMoniker_IsSystemMoniker(mk, &mksys);
            CHECK(hr == S_FALSE && mksys == 0, "Moniker::IsSystemMoniker happy=0x%08lx val=%lu", (unsigned long)hr, (unsigned long)mksys);

            /* ParseDisplayName multi-out non-clobber: bad eaten must not clobber out */
            IMoniker *parsed = (IMoniker *)(uintptr_t)0xDEADBEEF;
            hr = IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)L"@device:sw:{083863f1-70de-11d0-bd40-00a0c911ce86}\\{00000000-0000-0000-0000-000000000000}",
                                           (ULONG *)g_ro, &parsed);
            CHECK(hr == E_POINTER && parsed == (IMoniker *)(uintptr_t)0xDEADBEEF,
                  "Moniker::ParseDisplayName bad eaten clobbered out=%p hr=0x%08lx", (void *)parsed, (unsigned long)hr);

            /* PropertyBag::Read fault-safety (BSTR/I4) */
            IUnknown *bag = NULL;
            hr = IMoniker_BindToStorage(mk, NULL, NULL, &T_IID_IPropertyBag, (void **)&bag);
            CHECK(hr == S_OK && bag, "Moniker::BindToStorage PropertyBag hr=0x%08lx", (unsigned long)hr);
            if (bag) {
                check_qi_fault_safety("MemPropertyBag", bag, &T_IID_IPropertyBag);
                typedef HRESULT (WINAPI *pb_read_t)(void *, const WCHAR *, VARIANT *, IUnknown *);
                hr = VSLOT(bag, 3, pb_read_t)(bag, L"FriendlyName", (VARIANT *)g_ro, NULL);
                CHECK(hr == E_POINTER, "PropertyBag::Read(RO)=0x%08lx", (unsigned long)hr);
                hr = VSLOT(bag, 3, pb_read_t)(bag, L"FriendlyName", (VARIANT *)g_noacc, NULL);
                CHECK(hr == E_POINTER, "PropertyBag::Read(NOACC)=0x%08lx", (unsigned long)hr);
                VARIANT v;
                VariantInit(&v);
                hr = VSLOT(bag, 3, pb_read_t)(bag, L"FriendlyName", &v, NULL);
                CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal != NULL, "PropertyBag::Read happy hr=0x%08lx vt=%u", (unsigned long)hr, v.vt);
                VariantClear(&v);
                typedef HRESULT (WINAPI *pb_write_t)(void *, const WCHAR *, VARIANT *);
                hr = VSLOT(bag, 4, pb_write_t)(bag, L"TestProp", (VARIANT *)g_noacc);
                CHECK(hr == E_POINTER, "PropertyBag::Write(NOACC)=0x%08lx", (unsigned long)hr);
                IUnknown_Release(bag);
            }
            IMoniker_Release(mk);
        }
        IEnumMoniker_Release(em);
    }
    IUnknown_Release(sde);
}

/* ---- 2. quartz: FilterMapper2, SeekingPassThru, AllocPresenter ---- */
static void test_quartz_classes(void)
{
    /* FilterMapper2 + AMFilterData + FilterMapper1 */
    IUnknown *fm2 = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFilterMapper2, (void **)&fm2);
    CHECK(hr == S_OK && fm2, "CoCreate FilterMapper2 hr=0x%08lx", (unsigned long)hr);
    if (fm2) {
        check_qi_fault_safety("FilterMapper2", fm2, &T_IID_IFilterMapper2);
        IUnknown *fdata = NULL;
        hr = IUnknown_QueryInterface(fm2, &T_IID_IAMFilterData, (void **)&fdata);
        CHECK(hr == S_OK && fdata, "QI IAMFilterData hr=0x%08lx", (unsigned long)hr);
        if (fdata) {
            typedef HRESULT (WINAPI *cfd_t)(void *, const void *, BYTE **, ULONG *);
            struct { DWORD dwVersion; DWORD dwMerit; ULONG cPins; const void *rgPins; } rf2 = { 1, 0x00200000, 0, NULL };
            BYTE *blob = (BYTE *)(uintptr_t)0xDEADBEEF;
            ULONG cb = 0x12345678u;
            hr = VSLOT(fdata, 4, cfd_t)(fdata, &rf2, &blob, (ULONG *)g_ro);
            CHECK(hr == E_POINTER && blob == (BYTE *)(uintptr_t)0xDEADBEEF, "CreateFilterData(RO pcb) clobbered blob=%p", (void *)blob);
            hr = VSLOT(fdata, 4, cfd_t)(fdata, &rf2, (BYTE **)g_ro, &cb);
            CHECK(hr == E_POINTER && cb == 0x12345678u, "CreateFilterData(RO blob) clobbered cb=0x%lx", (unsigned long)cb);
            hr = VSLOT(fdata, 4, cfd_t)(fdata, &rf2, &blob, &cb);
            CHECK(hr == S_OK && blob && cb > 0, "CreateFilterData happy hr=0x%08lx cb=%lu", (unsigned long)hr, (unsigned long)cb);
            if (blob && blob != (BYTE *)(uintptr_t)0xDEADBEEF) CoTaskMemFree(blob);
            IUnknown_Release(fdata);
        }
        IUnknown *fm1 = NULL;
        hr = IUnknown_QueryInterface(fm2, &T_IID_IFilterMapper, (void **)&fm1);
        CHECK(hr == S_OK && fm1, "QI IFilterMapper hr=0x%08lx", (unsigned long)hr);
        if (fm1) {
            typedef HRESULT (WINAPI *rfi_t)(void *, GUID, const WCHAR *, GUID *);
            GUID mrid = {0};
            hr = VSLOT(fm1, 4, rfi_t)(fm1, T_CLSID_FilterMapper2, L"x", (GUID *)g_ro);
            CHECK(hr == E_POINTER, "RegisterFilterInstance(RO)=0x%08lx", (unsigned long)hr);
            hr = VSLOT(fm1, 4, rfi_t)(fm1, T_CLSID_FilterMapper2, L"x", &mrid);
            CHECK(hr == S_OK && memcmp(&mrid, &T_CLSID_FilterMapper2, sizeof(GUID)) == 0, "RegisterFilterInstance happy=0x%08lx", (unsigned long)hr);
            IUnknown_Release(fm1);
        }
        IUnknown_Release(fm2);
    }

    /* SeekingPassThru */
    IUnknown *spt = NULL;
    hr = CoCreateInstance(&T_CLSID_SeekingPassThru, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaSeeking, (void **)&spt);
    CHECK(hr == S_OK && spt, "CoCreate SeekingPassThru hr=0x%08lx", (unsigned long)hr);
    if (spt) {
        typedef HRESULT (WINAPI *u32_out_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *guid_in_t)(void *, const GUID *);
        typedef HRESULT (WINAPI *guid_out_t)(void *, GUID *);
        typedef HRESULT (WINAPI *i64_out_t)(void *, LONGLONG *);
        DWORD caps = 99;
        CHECK_XMM("SPT::GetCapabilities(RO)", hr = VSLOT(spt, 3, u32_out_t)(spt, (DWORD *)g_ro));
        CHECK(hr == E_POINTER, "SPT::GetCapabilities(RO)=0x%08lx", (unsigned long)hr);
        CHECK_XMM("SPT::GetCapabilities", hr = VSLOT(spt, 3, u32_out_t)(spt, &caps));
        CHECK(hr == S_OK && caps == 0, "SPT::GetCapabilities happy=0x%08lx caps=%lu", (unsigned long)hr, (unsigned long)caps);
        hr = VSLOT(spt, 5, guid_in_t)(spt, (const GUID *)g_noacc);
        CHECK(hr == E_POINTER, "SPT::IsFormatSupported(NOACC)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(spt, 6, guid_out_t)(spt, (GUID *)g_ro);
        CHECK(hr == E_POINTER, "SPT::QueryPreferredFormat(RO)=0x%08lx", (unsigned long)hr);
        GUID fmt = {0};
        hr = VSLOT(spt, 6, guid_out_t)(spt, &fmt);
        CHECK(hr == S_OK && memcmp(&fmt, &T_TIME_FORMAT_MEDIA_TIME, sizeof(GUID)) == 0, "SPT::QueryPreferredFormat happy");
        LONGLONG pre = 99;
        hr = VSLOT(spt, 19, i64_out_t)(spt, (LONGLONG *)g_ro);
        CHECK(hr == E_POINTER, "SPT::GetPreroll(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(spt, 19, i64_out_t)(spt, &pre);
        CHECK(hr == S_OK && pre == 0, "SPT::GetPreroll happy");

        IUnknown *pos = NULL;
        hr = IUnknown_QueryInterface(spt, &T_IID_IMediaPosition, (void **)&pos);
        CHECK(hr == S_OK && pos, "QI IMediaPosition hr=0x%08lx", (unsigned long)hr);
        if (pos) {
            typedef HRESULT (WINAPI *dbl_out_t)(void *, double *);
            typedef HRESULT (WINAPI *l_out_t)(void *, LONG *);
            hr = VSLOT(pos, 7, dbl_out_t)(pos, (double *)g_ro);
            CHECK(hr == E_POINTER, "SPTPos::get_Duration(RO)=0x%08lx", (unsigned long)hr);
            LONG cf = 99;
            hr = VSLOT(pos, 17, l_out_t)(pos, (LONG *)g_ro);
            CHECK(hr == E_POINTER, "SPTPos::CanSeekForward(RO)=0x%08lx", (unsigned long)hr);
            hr = VSLOT(pos, 17, l_out_t)(pos, &cf);
            CHECK(hr == S_OK && cf == 0, "SPTPos::CanSeekForward happy");
            IUnknown_Release(pos);
        }
        IUnknown_Release(spt);
    }

    /* AllocPresenter WindowlessControl */
    IUnknown *ap = NULL;
    hr = CoCreateInstance(&T_CLSID_AllocPresenter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IVMRWindowlessControl, (void **)&ap);
    CHECK(hr == S_OK && ap, "CoCreate AllocPresenter hr=0x%08lx", (unsigned long)hr);
    if (ap) {
        typedef HRESULT (WINAPI *gnvs_t)(void *, LONG *, LONG *, LONG *, LONG *);
        typedef HRESULT (WINAPI *gvp_t)(void *, RECT *, RECT *);
        LONG w = 111, h = 222, arw = 333, arh = 444;
        hr = VSLOT(ap, 3, gnvs_t)(ap, &w, &h, &arw, (LONG *)g_ro);
        CHECK(hr == E_POINTER && w == 111 && h == 222 && arw == 333, "AllocPresenter::GetNativeVideoSize multi-out clobber");
        hr = VSLOT(ap, 3, gnvs_t)(ap, &w, &h, &arw, &arh);
        CHECK(hr == S_OK, "AllocPresenter::GetNativeVideoSize happy=0x%08lx", (unsigned long)hr);
        RECT sr = { 7, 8, 9, 10 }, dr = { 1, 2, 3, 4 };
        hr = VSLOT(ap, 7, gvp_t)(ap, &sr, (RECT *)g_ro);
        CHECK(hr == E_POINTER && sr.left == 7 && sr.right == 9, "AllocPresenter::GetVideoPosition multi-out clobber");
        hr = VSLOT(ap, 7, gvp_t)(ap, &sr, &dr);
        CHECK(hr == S_OK, "AllocPresenter::GetVideoPosition happy");
        IUnknown_Release(ap);
    }

    /* MPEG1Splitter IAMStreamSelect::Info multi-out non-clobber */
    IUnknown *sp = NULL;
    hr = CoCreateInstance(&T_CLSID_MPEG1Splitter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMStreamSelect, (void **)&sp);
    CHECK(hr == S_OK && sp, "CoCreate MPEG1Splitter IAMStreamSelect hr=0x%08lx", (unsigned long)hr);
    if (sp) {
        typedef HRESULT (WINAPI *ss_info_t)(void *, LONG, void **, DWORD *, LCID *, DWORD *, WCHAR **, IUnknown **, IUnknown **);
        void *mt = (void *)(uintptr_t)0xDEADBEEF;
        DWORD fl = 0x11111111u;
        hr = VSLOT(sp, 4, ss_info_t)(sp, 0, &mt, &fl, NULL, NULL, (WCHAR **)g_ro, NULL, NULL);
        CHECK(hr == E_POINTER && mt == (void *)(uintptr_t)0xDEADBEEF && fl == 0x11111111u,
              "StreamSelect::Info(RO name) clobbered mt=%p fl=0x%lx", mt, (unsigned long)fl);
        IUnknown_Release(sp);
    }
}

/* Minimal fake COM surface / advise sink for guest COM tests */
typedef struct {
    void *vtbl;
    volatile LONG refs;
    int throw_on_addref;
    int throw_on_release;
} FakeGuestUnk;
static HRESULT WINAPI fake_qi(void *self, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    FakeGuestUnk *f = (FakeGuestUnk *)self;
    InterlockedIncrement(&f->refs);
    *out = self;
    return S_OK;
}
static ULONG WINAPI fake_addref(void *self)
{
    FakeGuestUnk *f = (FakeGuestUnk *)self;
    if (f->throw_on_addref && f->refs >= f->throw_on_addref) {
        *(volatile BYTE *)g_noacc = 1;
    }
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI fake_release(void *self)
{
    FakeGuestUnk *f = (FakeGuestUnk *)self;
    ULONG r = (ULONG)InterlockedDecrement(&f->refs);
    if (f->throw_on_release) {
        f->throw_on_release = 0;
        *(volatile BYTE *)g_noacc = 1;
    }
    return r;
}
static HRESULT WINAPI fake_stub_ok(void *self, void *a, void *b, void *c, void *d)
{
    (void)self; (void)a; (void)b; (void)c; (void)d;
    return E_NOTIMPL;
}
static void *g_fake_unk_vtbl[36] = {
    (void *)fake_qi, (void *)fake_addref, (void *)fake_release,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok, (void *)fake_stub_ok,
    (void *)fake_stub_ok
};

/* ---- 3. amstream ---- */
static void test_amstream(void)
{
    /* AMAudioData */
    IUnknown *ad = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAudioData, (void **)&ad);
    CHECK(hr == S_OK && ad, "CoCreate AMAudioData hr=0x%08lx", (unsigned long)hr);
    if (ad) {
        typedef HRESULT (WINAPI *setbuf_t)(void *, DWORD, BYTE *, DWORD);
        typedef HRESULT (WINAPI *getinfo_t)(void *, DWORD *, BYTE **, DWORD *);
        BYTE buf[64] = {0};
        hr = VSLOT(ad, 3, setbuf_t)(ad, sizeof(buf), buf, 0);
        CHECK(hr == S_OK, "AMAudioData::SetBuffer hr=0x%08lx", (unsigned long)hr);
        DWORD len = 777, act = 888;
        BYTE *ptr = (BYTE *)(uintptr_t)0xDEADBEEF;
        hr = VSLOT(ad, 4, getinfo_t)(ad, &len, &ptr, (DWORD *)g_ro);
        CHECK(hr == E_POINTER && len == 777 && ptr == (BYTE *)(uintptr_t)0xDEADBEEF, "AMAudioData::GetInfo multi-out clobber");
        hr = VSLOT(ad, 4, getinfo_t)(ad, &len, &ptr, &act);
        CHECK(hr == S_OK && len == sizeof(buf) && ptr == buf, "AMAudioData::GetInfo happy");
        IUnknown_Release(ad);
    }

    /* AMAudioMediaStream + IPin::QueryPinInfo refcount zero-leak */
    IUnknown *ams = NULL;
    hr = CoCreateInstance(&T_CLSID_AMAudioStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAudioMediaStream, (void **)&ams);
    CHECK(hr == S_OK && ams, "CoCreate AMAudioStream hr=0x%08lx", (unsigned long)hr);
    if (ams) {
        typedef HRESULT (WINAPI *gi_t)(void *, GUID *, DWORD *);
        GUID purp = { 0x11111111, 0, 0, {0} };
        DWORD stype = 777;
        hr = VSLOT(ams, 4, gi_t)(ams, &purp, (DWORD *)g_ro);
        CHECK(hr == E_POINTER && purp.Data1 == 0x11111111u, "AMAudioStream::GetInformation multi-out clobber");
        hr = VSLOT(ams, 4, gi_t)(ams, &purp, &stype);
        CHECK(hr == S_OK, "AMAudioStream::GetInformation happy");

        IUnknown *pin = NULL;
        hr = IUnknown_QueryInterface(ams, &T_IID_IPin, (void **)&pin);
        if (hr == S_OK && pin) {
            typedef HRESULT (WINAPI *qpi_t)(void *, void *);
            ULONG r0 = get_refcount(ams);
            hr = VSLOT(pin, 9, qpi_t)(pin, g_ro);
            CHECK(hr == E_POINTER, "AMStreamPin::QueryPinInfo(RO)=0x%08lx", (unsigned long)hr);
            hr = VSLOT(pin, 9, qpi_t)(pin, g_noacc);
            CHECK(hr == E_POINTER, "AMStreamPin::QueryPinInfo(NOACC)=0x%08lx", (unsigned long)hr);
            CHECK(get_refcount(ams) == r0, "AMStreamPin::QueryPinInfo leaked refcount");
            IUnknown_Release(pin);
        }
        IUnknown_Release(ams);
    }

    /* MediaStreamFilter */
    IUnknown *msf = NULL;
    hr = CoCreateInstance(&T_CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&msf);
    CHECK(hr == S_OK && msf, "CoCreate MediaStreamFilter hr=0x%08lx", (unsigned long)hr);
    if (msf) {
        typedef HRESULT (WINAPI *gci_t)(void *, GUID *);
        typedef HRESULT (WINAPI *qfi_t)(void *, void *);
        typedef HRESULT (WINAPI *qvi_t)(void *, WCHAR **);
        hr = VSLOT(msf, 3, gci_t)(msf, (GUID *)g_ro);
        CHECK(hr == E_POINTER, "MediaStreamFilter::GetClassID(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(msf, 12, qfi_t)(msf, g_ro);
        CHECK(hr == E_POINTER, "MediaStreamFilter::QueryFilterInfo(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(msf, 14, qvi_t)(msf, (WCHAR **)g_ro);
        CHECK(hr == E_NOTIMPL, "MediaStreamFilter::QueryVendorInfo(RO)=0x%08lx", (unsigned long)hr);
        IUnknown_Release(msf);
    }

    /* AMMultiMediaStream */
    IUnknown *mms = NULL;
    hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMMultiMediaStream, (void **)&mms);
    CHECK(hr == S_OK && mms, "CoCreate AMMultiMediaStream hr=0x%08lx", (unsigned long)hr);
    if (mms) {
        typedef HRESULT (WINAPI *gi_t)(void *, DWORD *, DWORD *);
        typedef HRESULT (WINAPI *gt_t)(void *, LONGLONG *);
        DWORD fl = 999, st = 888;
        hr = VSLOT(mms, 3, gi_t)(mms, &fl, (DWORD *)g_ro);
        CHECK(hr == E_POINTER && fl == 999, "AMMultiMediaStream::GetInformation multi-out clobber");
        hr = VSLOT(mms, 3, gi_t)(mms, &fl, &st);
        CHECK(hr == S_OK, "AMMultiMediaStream::GetInformation happy");
        LONGLONG t = 999;
        hr = VSLOT(mms, 8, gt_t)(mms, (LONGLONG *)g_ro);
        CHECK(hr == E_POINTER, "AMMultiMediaStream::GetTime(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(mms, 8, gt_t)(mms, &t);
        CHECK(hr == S_FALSE && t == 0, "AMMultiMediaStream::GetTime happy=0x%08lx t=%lld", (unsigned long)hr, (long long)t);
        IUnknown_Release(mms);
    }

    /* AMDirectDrawStream::CreateSample (bad pRect) + DDStreamSampleImpl::GetSurface (multi-out non-clobber & guest surface) */
    IUnknown *dds = NULL;
    hr = CoCreateInstance(&T_CLSID_AMDirectDrawStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectDrawMediaStream, (void **)&dds);
    CHECK(hr == S_OK && dds, "CoCreate AMDirectDrawStream hr=0x%08lx", (unsigned long)hr);
    if (dds) {
        typedef HRESULT (WINAPI *cs_t)(void *, IUnknown *, const RECT *, DWORD, IUnknown **);
        FakeGuestUnk surf = { g_fake_unk_vtbl, 1, 0, 0 };
        IUnknown *smp = NULL;
        hr = VSLOT(dds, 13, cs_t)(dds, (IUnknown *)&surf, (const RECT *)g_noacc, 0, &smp);
        CHECK(hr == E_POINTER && smp == NULL, "DDStream::CreateSample(NOACC pRect) hr=0x%08lx", (unsigned long)hr);
        RECT rc_in = { 1, 2, 17, 18 };
        hr = VSLOT(dds, 13, cs_t)(dds, (IUnknown *)&surf, &rc_in, 0, &smp);
        CHECK(hr == S_OK && smp, "DDStream::CreateSample happy hr=0x%08lx", (unsigned long)hr);
        if (smp) {
            typedef HRESULT (WINAPI *gs_t)(void *, IUnknown **, RECT *);
            IUnknown *out_s = (IUnknown *)(uintptr_t)0xDEADBEEF;
            LONG r0 = surf.refs;
            hr = VSLOT(smp, 8, gs_t)(smp, &out_s, (RECT *)g_ro);
            CHECK(hr == E_POINTER && out_s == (IUnknown *)(uintptr_t)0xDEADBEEF && surf.refs == r0,
                  "DDStreamSample::GetSurface(RO pRect) clobbered out_s=%p refs=%ld/%ld", (void *)out_s, (long)surf.refs, (long)r0);
            RECT rc_out = {0};
            out_s = NULL;
            hr = VSLOT(smp, 8, gs_t)(smp, &out_s, &rc_out);
            CHECK(hr == S_OK && out_s == (IUnknown *)&surf && rc_out.right == 17 && rc_out.bottom == 18,
                  "DDStreamSample::GetSurface happy hr=0x%08lx", (unsigned long)hr);
            if (out_s) IUnknown_Release(out_s);
            IUnknown_Release(smp);
        }
        CHECK(surf.refs == 1, "DDStreamSample zero surface ref leak refs=%ld", (long)surf.refs);
        IUnknown_Release(dds);
    }
}

/* ---- 4. qcap & qasf ---- */
static void test_qcap_qasf(void)
{
    /* FileWriter GetCurFile multi-out non-clobber */
    IUnknown *fw = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FileWriter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFileSinkFilter, (void **)&fw);
    CHECK(hr == S_OK && fw, "CoCreate FileWriter hr=0x%08lx", (unsigned long)hr);
    if (fw) {
        typedef HRESULT (WINAPI *gcf_t)(void *, WCHAR **, void *);
        WCHAR *fn = (WCHAR *)(uintptr_t)0xDEADBEEF;
        hr = VSLOT(fw, 4, gcf_t)(fw, &fn, g_ro);
        CHECK(hr == E_POINTER && fn == (WCHAR *)(uintptr_t)0xDEADBEEF, "FileWriter::GetCurFile(RO pmt) clobbered fn=%p", (void *)fn);
        hr = VSLOT(fw, 4, gcf_t)(fw, &fn, NULL);
        CHECK(hr == S_OK && fn == NULL, "FileWriter::GetCurFile happy hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release(fw);
    }

    /* AviDest IMediaSeeking */
    IUnknown *avi = NULL;
    hr = CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaSeeking, (void **)&avi);
    CHECK(hr == S_OK && avi, "CoCreate AviDest IMediaSeeking hr=0x%08lx", (unsigned long)hr);
    if (avi) {
        typedef HRESULT (WINAPI *u32_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *i64_t)(void *, LONGLONG *);
        DWORD c = 0;
        CHECK_XMM("AviDest::GetCapabilities(RO)", hr = VSLOT(avi, 3, u32_t)(avi, (DWORD *)g_ro));
        CHECK(hr == E_POINTER, "AviDest::GetCapabilities(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(avi, 3, u32_t)(avi, &c);
        CHECK(hr == S_OK && c != 0, "AviDest::GetCapabilities happy");
        hr = VSLOT(avi, 4, u32_t)(avi, (DWORD *)g_noacc);
        CHECK(hr == E_POINTER, "AviDest::CheckCapabilities(NOACC)=0x%08lx", (unsigned long)hr);
        LONGLONG d = 99;
        hr = VSLOT(avi, 10, i64_t)(avi, (LONGLONG *)g_ro);
        CHECK(hr == E_POINTER, "AviDest::GetDuration(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(avi, 10, i64_t)(avi, &d);
        CHECK(hr == S_OK && d == 0, "AviDest::GetDuration happy");
        /* AviDestInPin::GetAllocatorRequirements fault-safety & zero-init */
        IUnknown *bf = NULL;
        if (IUnknown_QueryInterface(avi, &T_IID_IBaseFilter, (void **)&bf) == S_OK && bf) {
            typedef HRESULT (WINAPI *fp_t)(void *, const WCHAR *, IUnknown **);
            IUnknown *pin = NULL;
            if (VSLOT(bf, 11, fp_t)(bf, L"Input 01", &pin) == S_OK && pin) {
                IUnknown *mip = NULL;
                if (IUnknown_QueryInterface(pin, &T_IID_IMemInputPin, (void **)&mip) == S_OK && mip) {
                    typedef HRESULT (WINAPI *gar_t)(void *, void *);
                    hr = VSLOT(mip, 5, gar_t)(mip, g_ro);
                    CHECK(hr == E_POINTER, "AviDestInPin::GetAllocatorRequirements(RO)=0x%08lx", (unsigned long)hr);
                    LONG ap[4] = { 99, 99, 99, 99 };
                    hr = VSLOT(mip, 5, gar_t)(mip, ap);
                    CHECK(hr == S_OK && ap[0] == 0 && ap[1] == 0 && ap[2] == 1 && ap[3] == 8,
                          "AviDestInPin::GetAllocatorRequirements happy=%ld,%ld,%ld,%ld", (long)ap[0], (long)ap[1], (long)ap[2], (long)ap[3]);
                    IUnknown_Release(mip);
                }
                IUnknown_Release(pin);
            }
            IUnknown_Release(bf);
        }
        IUnknown_Release(avi);
    }

    /* WMAsfReader GetCurFile multi-out non-clobber */
    IUnknown *asf = NULL;
    hr = CoCreateInstance(&T_CLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFileSourceFilter, (void **)&asf);
    CHECK(hr == S_OK && asf, "CoCreate WMAsfReader hr=0x%08lx", (unsigned long)hr);
    if (asf) {
        typedef HRESULT (WINAPI *gcf_t)(void *, WCHAR **, void *);
        WCHAR *fn = (WCHAR *)(uintptr_t)0xDEADBEEF;
        hr = VSLOT(asf, 4, gcf_t)(asf, &fn, g_ro);
        CHECK(hr == E_POINTER && fn == (WCHAR *)(uintptr_t)0xDEADBEEF, "WMAsfReader::GetCurFile(RO mt) clobbered fn=%p", (void *)fn);
        hr = VSLOT(asf, 4, gcf_t)(asf, &fn, NULL);
        CHECK(hr == S_OK && fn == NULL, "WMAsfReader::GetCurFile happy");
        IUnknown_Release(asf);
    }
}

/* ---- 5. qdvd ---- */
static void test_qdvd(void)
{
    IUnknown *di2 = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DVDNavigator, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDvdInfo2, (void **)&di2);
    CHECK(hr == S_OK && di2, "CoCreate DVDNavigator IDvdInfo2 hr=0x%08lx", (unsigned long)hr);
    if (di2) {
        typedef HRESULT (WINAPI *dom_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *ttt_t)(void *, DWORD *, ULONG *);
        typedef HRESULT (WINAPI *vol_t)(void *, ULONG *, ULONG *, DWORD *, ULONG *);
        typedef HRESULT (WINAPI *dir_t)(void *, WCHAR *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *st_t)(void *, IUnknown **);
        DWORD dom = 0;
        CHECK_XMM("DvdInfo2::GetCurrentDomain(RO)", hr = VSLOT(di2, 3, dom_t)(di2, (DWORD *)g_ro));
        CHECK(hr == E_POINTER, "DvdInfo2::GetCurrentDomain(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(di2, 3, dom_t)(di2, &dom);
        CHECK(hr == S_OK && dom == 5, "DvdInfo2::GetCurrentDomain happy=%lu", (unsigned long)dom);

        /* GetTotalTitleTime multi-out non-clobber */
        DWORD tc = 0x11223344u;
        hr = VSLOT(di2, 5, ttt_t)(di2, &tc, (ULONG *)g_ro);
        CHECK(hr == E_POINTER && tc == 0x11223344u, "DvdInfo2::GetTotalTitleTime(RO flags) clobbered tc=0x%lx", (unsigned long)tc);

        /* GetCurrentVolumeInfo 4-out non-clobber */
        ULONG vc = 11, cur = 22, tcnt = 33;
        DWORD side = 44;
        hr = VSLOT(di2, 21, vol_t)(di2, &vc, &cur, &side, (ULONG *)g_ro);
        CHECK(hr == E_POINTER && vc == 11 && cur == 22 && side == 44, "DvdInfo2::GetCurrentVolumeInfo multi-out clobber");
        hr = VSLOT(di2, 21, vol_t)(di2, &vc, &cur, &side, &tcnt);
        CHECK(hr == S_OK && side == 1, "DvdInfo2::GetCurrentVolumeInfo happy");

        /* GetDVDDirectory: bad path must NOT clobber *ret_size */
        ULONG rsz = 0x77777777u;
        hr = VSLOT(di2, 29, dir_t)(di2, (WCHAR *)g_ro, 16, &rsz);
        CHECK(hr == E_POINTER && rsz == 0x77777777u, "DvdInfo2::GetDVDDirectory(RO path) clobbered rsz=0x%lx", (unsigned long)rsz);
        WCHAR dirbuf[32] = {0};
        hr = VSLOT(di2, 29, dir_t)(di2, dirbuf, 32, &rsz);
        CHECK(hr == S_OK && rsz >= 1, "DvdInfo2::GetDVDDirectory happy rsz=%lu", (unsigned long)rsz);

        /* GetState -> DvdState::GetDiscID / GetParentalLevel */
        IUnknown *st = NULL;
        hr = VSLOT(di2, 32, st_t)(di2, (IUnknown **)g_ro);
        CHECK(hr == E_POINTER, "DvdInfo2::GetState(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(di2, 32, st_t)(di2, &st);
        CHECK(hr == S_OK && st, "DvdInfo2::GetState happy");
        if (st) {
            typedef HRESULT (WINAPI *did_t)(void *, ULONGLONG *);
            typedef HRESULT (WINAPI *plv_t)(void *, ULONG *);
            hr = VSLOT(st, 3, did_t)(st, (ULONGLONG *)g_ro);
            CHECK(hr == E_POINTER, "DvdState::GetDiscID(RO)=0x%08lx", (unsigned long)hr);
            hr = VSLOT(st, 4, plv_t)(st, (ULONG *)g_ro);
            CHECK(hr == E_POINTER, "DvdState::GetParentalLevel(RO)=0x%08lx", (unsigned long)hr);
            ULONG lvl = 0;
            hr = VSLOT(st, 4, plv_t)(st, &lvl);
            CHECK(hr == S_OK && lvl == 8, "DvdState::GetParentalLevel happy=%lu", (unsigned long)lvl);
            IUnknown_Release(st);
        }
        IUnknown_Release(di2);
    }

    /* DvdGraphBuilder::RenderDvdVideoVolume */
    IUnknown *dgb = NULL;
    hr = CoCreateInstance(&T_CLSID_DvdGraphBuilder, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDvdGraphBuilder, (void **)&dgb);
    CHECK(hr == S_OK && dgb, "CoCreate DvdGraphBuilder hr=0x%08lx", (unsigned long)hr);
    if (dgb) {
        typedef HRESULT (WINAPI *rdvv_t)(void *, const WCHAR *, DWORD, void *);
        hr = VSLOT(dgb, 5, rdvv_t)(dgb, NULL, 0, NULL);
        CHECK(hr == E_POINTER, "RenderDvdVideoVolume(NULL)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(dgb, 5, rdvv_t)(dgb, NULL, 0, g_ro);
        CHECK(hr == E_POINTER, "RenderDvdVideoVolume(RO)=0x%08lx", (unsigned long)hr);
        struct { HRESULT hrVPEStatus; BOOL bDvdVolInvalid; BOOL bDvdVolUnknown; BOOL bNoLine21In; BOOL bNoLine21Out; int iNumStreams; int iNumStreamsFailed; DWORD dwFailedStreamsFlag; } st = {0};
        hr = VSLOT(dgb, 5, rdvv_t)(dgb, NULL, 0, &st);
        CHECK(hr == (HRESULT)0x8004027au && st.bDvdVolInvalid == TRUE, "RenderDvdVideoVolume happy hr=0x%08lx invalid=%d", (unsigned long)hr, st.bDvdVolInvalid);
        IUnknown_Release(dgb);
    }
}

/* ---- 6. qedit & vidreszr ---- */
static void test_qedit_vidreszr(void)
{
    /* AMTimeline */
    IUnknown *tl = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMTimeline, (void **)&tl);
    CHECK(hr == S_OK && tl, "CoCreate AMTimeline hr=0x%08lx", (unsigned long)hr);
    if (tl) {
        typedef HRESULT (WINAPI *cnode_t)(void *, IUnknown **, DWORD);
        typedef HRESULT (WINAPI *gdr_t)(void *, LONGLONG *, LONGLONG *);
        LONGLONG a = 555;
        hr = VSLOT(tl, 21, gdr_t)(tl, &a, (LONGLONG *)g_ro);
        CHECK(hr == E_POINTER && a == 555, "AMTimeline::GetDirtyRange multi-out clobber");
        typedef HRESULT (WINAPI *gdur_t)(void *, LONGLONG *);
        typedef HRESULT (WINAPI *gdur2_t)(void *, double *);
        typedef HRESULT (WINAPI *isdir_t)(void *, BOOL *);
        hr = VSLOT(tl, 16, gdur_t)(tl, (LONGLONG *)g_ro);
        CHECK(hr == E_POINTER, "AMTimeline::GetDuration(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(tl, 17, gdur2_t)(tl, (double *)g_ro);
        CHECK(hr == E_POINTER, "AMTimeline::GetDuration2(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(tl, 20, isdir_t)(tl, (BOOL *)g_ro);
        CHECK(hr == E_POINTER, "AMTimeline::IsDirty(RO)=0x%08lx", (unsigned long)hr);
        IUnknown *obj = NULL;
        hr = VSLOT(tl, 3, cnode_t)(tl, &obj, 128 /* TIMELINE_MAJOR_TYPE_GROUP */);
        CHECK(hr == S_OK && obj, "AMTimeline::CreateEmptyNode hr=0x%08lx", (unsigned long)hr);
        if (obj) {
            typedef HRESULT (WINAPI *bool_out_t)(void *, BOOL *);
            typedef HRESULT (WINAPI *guid_out_t)(void *, GUID *);
            typedef HRESULT (WINAPI *l_out_t)(void *, LONG *);
            hr = VSLOT(obj, 17, bool_out_t)(obj, (BOOL *)g_ro);
            CHECK(hr == E_POINTER, "AMTimelineObj::GetSubObjectLoaded(RO)=0x%08lx", (unsigned long)hr);
            hr = VSLOT(obj, 22, guid_out_t)(obj, (GUID *)g_ro);
            CHECK(hr == E_POINTER, "AMTimelineObj::GetGenID(RO)=0x%08lx", (unsigned long)hr);
            hr = VSLOT(obj, 40, l_out_t)(obj, (LONG *)g_ro);
            CHECK(hr == E_POINTER, "AMTimelineObj::GetEmbedDepth(RO)=0x%08lx", (unsigned long)hr);
            LONG dep = 99;
            hr = VSLOT(obj, 40, l_out_t)(obj, &dep);
            CHECK(hr == S_OK && dep == 0, "AMTimelineObj::GetEmbedDepth happy");
            IUnknown *grp = NULL;
            hr = IUnknown_QueryInterface(obj, &T_IID_IAMTimelineGroup, (void **)&grp);
            if (hr == S_OK && grp) {
                typedef HRESULT (WINAPI *gp_t)(void *, LONG *);
                LONG prio = 99;
                hr = VSLOT(grp, 5, gp_t)(grp, (LONG *)g_ro);
                CHECK(hr == E_POINTER, "AMTimelineGroup::GetPriority(RO)=0x%08lx", (unsigned long)hr);
                hr = VSLOT(grp, 5, gp_t)(grp, &prio);
                CHECK(hr == S_OK && prio == 0, "AMTimelineGroup::GetPriority happy");
                IUnknown_Release(grp);
            }
            IUnknown_Release(obj);
        }
        IUnknown_Release(tl);
    }

    /* MediaDet */
    IUnknown *md = NULL;
    hr = CoCreateInstance(&T_CLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaDet, (void **)&md);
    CHECK(hr == S_OK && md, "CoCreate MediaDet hr=0x%08lx", (unsigned long)hr);
    if (md) {
        typedef HRESULT (WINAPI *gbb_t)(void *, double, LONG *, char *, LONG, LONG);
        typedef HRESULT (WINAPI *gstb_t)(void *, BSTR *);
        LONG bsz = 0x55555555;
        /* Bad pBuffer must NOT clobber *pBufferSize */
        hr = VSLOT(md, 13, gbb_t)(md, 0.0, &bsz, (char *)g_ro, 4, 4);
        CHECK(hr == E_POINTER && bsz == 0x55555555, "MediaDet::GetBitmapBits(RO buf) clobbered bsz=0x%lx", (unsigned long)bsz);
        hr = VSLOT(md, 13, gbb_t)(md, 0.0, &bsz, NULL, 4, 4);
        CHECK(hr == S_OK && bsz == (LONG)(sizeof(BITMAPINFOHEADER) + 4 * 12), "MediaDet::GetBitmapBits query happy=%ld", (long)bsz);
        hr = VSLOT(md, 9, gstb_t)(md, (BSTR *)g_ro);
        CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MediaDet::get_StreamTypeB(RO)=0x%08lx", (unsigned long)hr);
        IUnknown_Release(md);
    }

    /* CResizerDMO + IWMResizerProps */
    IUnknown *dmo = NULL;
    hr = CoCreateInstance(&T_CLSID_CResizerDMO, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo, "CoCreate CResizerDMO hr=0x%08lx", (unsigned long)hr);
    if (dmo) {
        typedef HRESULT (WINAPI *gsc_t)(void *, DWORD *, DWORD *);
        typedef HRESULT (WINAPI *gsi_t)(void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *sit_t)(void *, DWORD, const void *, DWORD);
        typedef HRESULT (WINAPI *po_t)(void *, DWORD, DWORD, void *, DWORD *);
        DWORD a = 77, b = 88;
        hr = VSLOT(dmo, 3, gsc_t)(dmo, &a, (DWORD *)g_ro);
        CHECK(hr == E_POINTER && a == 77, "CResizerDMO::GetStreamCount multi-out clobber");
        hr = VSLOT(dmo, 3, gsc_t)(dmo, &a, &b);
        CHECK(hr == S_OK && a == 1 && b == 1, "CResizerDMO::GetStreamCount happy");
        hr = VSLOT(dmo, 4, gsi_t)(dmo, 0, (DWORD *)g_ro);
        CHECK(hr == E_POINTER, "CResizerDMO::GetInputStreamInfo(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(dmo, 8, sit_t)(dmo, 0, g_noacc, 0);
        CHECK(hr == E_POINTER, "CResizerDMO::SetInputType(NOACC)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(dmo, 22, po_t)(dmo, 0, 1, g_ro, &a);
        CHECK(hr == E_POINTER, "CResizerDMO::ProcessOutput(RO bufs)=0x%08lx", (unsigned long)hr);

        IUnknown *rp = NULL;
        hr = IUnknown_QueryInterface(dmo, &T_IID_IWMResizerProps, (void **)&rp);
        CHECK(hr == S_OK && rp, "QI IWMResizerProps hr=0x%08lx", (unsigned long)hr);
        if (rp) {
            typedef HRESULT (WINAPI *gfcr_t)(void *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *);
            LONG v[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            hr = VSLOT(rp, 7, gfcr_t)(rp, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], (LONG *)g_ro);
            CHECK(hr == E_POINTER && v[0] == 1 && v[6] == 7, "ResizerProps::GetFullCropRegion 8-out clobber");
            hr = VSLOT(rp, 7, gfcr_t)(rp, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
            CHECK(hr == S_OK, "ResizerProps::GetFullCropRegion happy");
            IUnknown_Release(rp);
        }
        IUnknown_Release(dmo);
    }
}

/* ---- 7. wmp ---- */
static void test_wmp(void)
{
    IUnknown *wmp = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMPPlayer4, (void **)&wmp);
    CHECK(hr == S_OK && wmp, "CoCreate WindowsMediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (!wmp) return;
    check_qi_fault_safety("WindowsMediaPlayer", wmp, &T_IID_IWMPPlayer4);

    /* IDispatch::GetTypeInfoCount (WMP_DISPATCH_BY_NAME macro) */
    typedef HRESULT (WINAPI *gtic_t)(void *, UINT *);
    UINT tic = 99;
    CHECK_XMM("WMP::GetTypeInfoCount(RO)", hr = VSLOT(wmp, 3, gtic_t)(wmp, (UINT *)g_ro));
    CHECK(hr == E_POINTER, "WMP::GetTypeInfoCount(RO)=0x%08lx", (unsigned long)hr);
    CHECK_XMM("WMP::GetTypeInfoCount", hr = VSLOT(wmp, 3, gtic_t)(wmp, &tic));
    CHECK(hr == S_OK && tic == 0, "WMP::GetTypeInfoCount happy=%u", tic);

    /* IProvideClassInfo2 -> ITypeInfo + ITypeComp */
    IUnknown *pci = NULL;
    hr = IUnknown_QueryInterface(wmp, &T_IID_IProvideClassInfo2, (void **)&pci);
    CHECK(hr == S_OK && pci, "QI IProvideClassInfo2 hr=0x%08lx", (unsigned long)hr);
    if (pci) {
        typedef HRESULT (WINAPI *gci_t)(void *, ITypeInfo **);
        typedef HRESULT (WINAPI *gg_t)(void *, DWORD, GUID *);
        hr = VSLOT(pci, 4, gg_t)(pci, 1, (GUID *)g_ro);
        CHECK(hr == E_POINTER, "WmpProvideClassInfo::GetGUID(RO)=0x%08lx", (unsigned long)hr);
        ITypeInfo *ti = NULL;
        hr = VSLOT(pci, 3, gci_t)(pci, &ti);
        CHECK(hr == S_OK && ti, "WmpProvideClassInfo::GetClassInfo happy");
        if (ti) {
            /* ITypeInfo::GetDocumentation multi-out & BSTR rollback */
            BSTR nm = (BSTR)(uintptr_t)0xDEADBEEF;
            DWORD hc = 0x55555555u;
            hr = ITypeInfo_GetDocumentation(ti, -1, &nm, NULL, (DWORD *)g_ro, NULL);
            CHECK(hr == E_POINTER && nm == (BSTR)(uintptr_t)0xDEADBEEF, "WmpTypeInfo::GetDocumentation multi-out clobber");
            hr = ITypeInfo_GetDocumentation(ti, -1, &nm, NULL, &hc, NULL);
            CHECK(hr == S_OK && nm != NULL && hc == 0, "WmpTypeInfo::GetDocumentation happy");
            if (nm && nm != (BSTR)(uintptr_t)0xDEADBEEF) SysFreeString(nm);

            /* ITypeInfo::GetIDsOfNames */
            WCHAR *names[2] = { (WCHAR *)L"Foo", (WCHAR *)L"Bar" };
            MEMBERID ids[2] = { 0, 0 };
            hr = ITypeInfo_GetIDsOfNames(ti, names, 2, (MEMBERID *)g_ro);
            CHECK(hr == E_POINTER, "WmpTypeInfo::GetIDsOfNames(RO)=0x%08lx", (unsigned long)hr);
            hr = ITypeInfo_GetIDsOfNames(ti, names, 2, ids);
            CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] == -1 && ids[1] == -1, "WmpTypeInfo::GetIDsOfNames happy");

            /* ITypeComp::Bind & BindType multi-out non-clobber */
            ITypeComp *tc = NULL;
            hr = ITypeInfo_GetTypeComp(ti, &tc);
            CHECK(hr == S_OK && tc, "WmpTypeInfo::GetTypeComp happy");
            if (tc) {
                ITypeInfo *out_ti = (ITypeInfo *)(uintptr_t)0xDEADBEEF;
                DESCKIND dk = (DESCKIND)77;
                BINDPTR bp = {0};
                hr = ITypeComp_Bind(tc, (LPOLESTR)L"x", 0, 0, &out_ti, &dk, (BINDPTR *)g_ro);
                CHECK(hr == E_POINTER && out_ti == (ITypeInfo *)(uintptr_t)0xDEADBEEF && dk == (DESCKIND)77,
                      "WmpTypeComp::Bind multi-out clobber");
                hr = ITypeComp_Bind(tc, (LPOLESTR)L"x", 0, 0, &out_ti, &dk, &bp);
                CHECK(hr == S_OK && out_ti == NULL && dk == DESCKIND_NONE, "WmpTypeComp::Bind happy");

                out_ti = (ITypeInfo *)(uintptr_t)0xDEADBEEF;
                hr = ITypeComp_BindType(tc, (LPOLESTR)L"x", 0, &out_ti, (ITypeComp **)g_ro);
                CHECK(hr == E_POINTER && out_ti == (ITypeInfo *)(uintptr_t)0xDEADBEEF, "WmpTypeComp::BindType multi-out clobber");
                ITypeComp_Release(tc);
            }
            ITypeInfo_Release(ti);
        }
        IUnknown_Release(pci);
    }

    /* IOleObject + IPersistStreamInit + IOleInPlaceObjectWindowless */
    IUnknown *ole = NULL;
    hr = IUnknown_QueryInterface(wmp, &T_IID_IOleObject, (void **)&ole);
    if (hr == S_OK && ole) {
        typedef HRESULT (WINAPI *guc_t)(void *, GUID *);
        typedef HRESULT (WINAPI *gms_t)(void *, DWORD, DWORD *);
        hr = VSLOT(ole, 15, guc_t)(ole, (GUID *)g_ro);
        CHECK(hr == E_POINTER, "WmpOle::GetUserClassID(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(ole, 22, gms_t)(ole, 1, (DWORD *)g_ro);
        CHECK(hr == E_POINTER, "WmpOle::GetMiscStatus(RO)=0x%08lx", (unsigned long)hr);
        DWORD ms = 0;
        hr = VSLOT(ole, 22, gms_t)(ole, 1, &ms);
        CHECK(hr == S_OK && ms != 0, "WmpOle::GetMiscStatus happy=0x%lx", (unsigned long)ms);

        /* H89-DLK-02: WmpEnumStatData::Next re-arming UnwindUndo on chained SEH */
        typedef HRESULT (WINAPI *adv_t)(void *, void *, DWORD *);
        typedef HRESULT (WINAPI *eadv_t)(void *, IUnknown **);
        typedef HRESULT (WINAPI *unadv_t)(void *, DWORD);
        FakeGuestUnk s0 = { g_fake_unk_vtbl, 1, 0, 0 };
        FakeGuestUnk s1 = { g_fake_unk_vtbl, 1, 0, 1 }; /* Release throws once during unwind */
        FakeGuestUnk s2 = { g_fake_unk_vtbl, 1, 2, 0 }; /* 2nd AddRef (in Next) throws SEH */
        DWORD c0 = 0, c1 = 0, c2 = 0;
        CHECK(VSLOT(ole, 19, adv_t)(ole, &s0, &c0) == S_OK && c0 != 0, "WmpOle::Advise s0");
        CHECK(VSLOT(ole, 19, adv_t)(ole, &s1, &c1) == S_OK && c1 != 0, "WmpOle::Advise s1");
        CHECK(VSLOT(ole, 19, adv_t)(ole, &s2, &c2) == S_OK && c2 != 0, "WmpOle::Advise s2");
        IUnknown *esd = NULL;
        hr = VSLOT(ole, 21, eadv_t)(ole, &esd);
        CHECK(hr == S_OK && esd, "WmpOle::EnumAdvise hr=0x%08lx", (unsigned long)hr);
        if (esd) {
            typedef HRESULT (WINAPI *next_sd_t)(void *, ULONG, void *, ULONG *);
            BYTE sd_buf[3 * 64];
            ULONG got = 0;
            volatile int caught = 0;
            if (setjmp(g_seh_jmp) == 0) {
                g_seh_armed = 2; /* 1st AV in s2::AddRef, 2nd chained AV in s1::Release during unwind */
                (void)VSLOT(esd, 3, next_sd_t)(esd, 3, sd_buf, &got);
                g_seh_armed = 0;
            } else {
                caught++;
                g_seh_armed = 0;
            }
            CHECK(caught >= 1, "WmpEnumStatData::Next SEH caught=%d", caught);
            IUnknown_Release(esd);
        }
        VSLOT(ole, 20, unadv_t)(ole, c0);
        VSLOT(ole, 20, unadv_t)(ole, c1);
        VSLOT(ole, 20, unadv_t)(ole, c2);
        CHECK(s0.refs == 1 && s1.refs == 1 && s2.refs == 1,
              "H89-DLK-02 WmpEnumStatData chained SEH leaked refs: s0=%ld s1=%ld s2=%ld", (long)s0.refs, (long)s1.refs, (long)s2.refs);
        IUnknown_Release(ole);
    }

    IUnknown *psi = NULL;
    hr = IUnknown_QueryInterface(wmp, &T_IID_IPersistStreamInit, (void **)&psi);
    if (hr == S_OK && psi) {
        typedef HRESULT (WINAPI *gci_t)(void *, GUID *);
        typedef HRESULT (WINAPI *gsm_t)(void *, uint64_t *);
        hr = VSLOT(psi, 3, gci_t)(psi, (GUID *)g_ro);
        CHECK(hr == E_POINTER, "WmpPersist::GetClassID(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(psi, 7, gsm_t)(psi, (uint64_t *)g_ro);
        CHECK(hr == E_POINTER, "WmpPersist::GetSizeMax(RO)=0x%08lx", (unsigned long)hr);
        IUnknown_Release(psi);
    }

    IUnknown *ipw = NULL;
    hr = IUnknown_QueryInterface(wmp, &T_IID_IOleInPlaceObjWL, (void **)&ipw);
    if (hr == S_OK && ipw) {
        typedef HRESULT (WINAPI *gw_t)(void *, HWND *);
        hr = VSLOT(ipw, 3, gw_t)(ipw, (HWND *)g_ro);
        CHECK(hr == E_POINTER, "WmpInPlace::GetWindow(RO)=0x%08lx", (unsigned long)hr);
        IUnknown_Release(ipw);
    }

    /* WMP sub-objects: network, controls, newMedia, newPlaylist */
    typedef HRESULT (WINAPI *get_disp_t)(void *, IDispatch **);
    typedef HRESULT (WINAPI *get_vb_t)(void *, VARIANT_BOOL *);
    hr = VSLOT(wmp, 25, get_vb_t)(wmp, (VARIANT_BOOL *)g_ro); /* get_isOnline */
    CHECK(hr == E_POINTER, "WMP::get_isOnline(RO)=0x%08lx", (unsigned long)hr);

    IDispatch *net = NULL;
    hr = VSLOT(wmp, 20, get_disp_t)(wmp, &net); /* get_network */
    CHECK(hr == S_OK && net, "WMP::get_network hr=0x%08lx", (unsigned long)hr);
    if (net) {
        typedef HRESULT (WINAPI *gl_t)(void *, LONG *);
        LONG rq = 0;
        hr = VSLOT(net, 12, gl_t)(net, (LONG *)g_ro); /* get_receptionQuality */
        CHECK(hr == E_POINTER, "WmpNetwork::get_receptionQuality(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(net, 12, gl_t)(net, &rq);
        CHECK(hr == S_OK && rq == 100, "WmpNetwork::get_receptionQuality happy=%ld", (long)rq);
        IDispatch_Release(net);
    }

    IDispatch *ctrl = NULL;
    hr = VSLOT(wmp, 12, get_disp_t)(wmp, &ctrl); /* get_controls */
    CHECK(hr == S_OK && ctrl, "WMP::get_controls hr=0x%08lx", (unsigned long)hr);
    if (ctrl) {
        typedef HRESULT (WINAPI *avail_t)(void *, BSTR, VARIANT_BOOL *);
        hr = VSLOT(ctrl, 7, avail_t)(ctrl, NULL, (VARIANT_BOOL *)g_ro);
        CHECK(hr == E_POINTER, "WmpControls::get_isAvailable(RO)=0x%08lx", (unsigned long)hr);
        VARIANT_BOOL av = VARIANT_TRUE;
        hr = VSLOT(ctrl, 7, avail_t)(ctrl, NULL, &av);
        CHECK(hr == S_OK && av == VARIANT_FALSE, "WmpControls::get_isAvailable happy=%d", av);
        IDispatch_Release(ctrl);
    }

    /* WmpMediaImpl::isMemberOf & isReadOnlyItem */
    typedef HRESULT (WINAPI *nm_t)(void *, BSTR, IDispatch **);
    IDispatch *med = NULL;
    hr = VSLOT(wmp, 30, nm_t)(wmp, NULL, &med);
    CHECK(hr == S_OK && med, "WMP::newMedia hr=0x%08lx", (unsigned long)hr);
    if (med) {
        typedef HRESULT (WINAPI *imo_t)(void *, void *, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *iro_t)(void *, BSTR, VARIANT_BOOL *);
        hr = VSLOT(med, 23, imo_t)(med, NULL, (VARIANT_BOOL *)g_ro);
        CHECK(hr == E_POINTER, "WmpMedia::isMemberOf(RO)=0x%08lx", (unsigned long)hr);
        hr = VSLOT(med, 24, iro_t)(med, NULL, (VARIANT_BOOL *)g_ro);
        CHECK(hr == E_POINTER, "WmpMedia::isReadOnlyItem(RO)=0x%08lx", (unsigned long)hr);
        VARIANT_BOOL vb = VARIANT_TRUE;
        hr = VSLOT(med, 23, imo_t)(med, NULL, &vb);
        CHECK(hr == S_OK && vb == VARIANT_FALSE, "WmpMedia::isMemberOf happy");
        vb = VARIANT_TRUE;
        hr = VSLOT(med, 24, iro_t)(med, NULL, &vb);
        CHECK(hr == S_OK && vb == VARIANT_FALSE, "WmpMedia::isReadOnlyItem happy");
        IDispatch_Release(med);
    }

    IUnknown_Release(wmp);
}

/* ---- 8. ksproxy.ax, strmdll & per-DLL DllGetClassObject ---- */
static void test_exports(void)
{
    HMODULE ks = LoadLibraryA("ksproxy.ax");
    CHECK(ks != NULL, "LoadLibrary ksproxy.ax");
    if (ks) {
        typedef HRESULT (WINAPI *ks_sdc_t)(HANDLE, ULONG, void *, ULONG, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *ks_gmtc_t)(HANDLE, ULONG, ULONG *);
        typedef HRESULT (WINAPI *ks_odd_t)(const GUID *, DWORD, HANDLE *);
        ks_sdc_t p_sdc = (ks_sdc_t)GetProcAddress(ks, "KsSynchronousDeviceControl");
        ks_gmtc_t p_gmtc = (ks_gmtc_t)GetProcAddress(ks, "KsGetMediaTypeCount");
        ks_odd_t p_odd = (ks_odd_t)GetProcAddress(ks, "KsOpenDefaultDevice");
        CHECK(p_sdc && p_gmtc && p_odd, "ksproxy exports present");
        if (p_sdc) {
            /* Bad InBuffer must NOT clobber *BytesReturned */
            ULONG br = 0x55555555u;
            HRESULT hr = p_sdc(NULL, 0, g_noacc, 16, NULL, 0, &br);
            CHECK(hr == E_POINTER && br == 0x55555555u, "KsSynchronousDeviceControl(bad InBuffer) clobbered br=0x%lx", (unsigned long)br);
            hr = p_sdc(NULL, 0, NULL, 0, g_ro, 16, &br);
            CHECK(hr == E_POINTER && br == 0x55555555u, "KsSynchronousDeviceControl(RO OutBuffer) clobbered br=0x%lx", (unsigned long)br);
            hr = p_sdc(NULL, 0, NULL, 0, NULL, 0, (ULONG *)g_ro);
            CHECK(hr == E_POINTER, "KsSynchronousDeviceControl(RO br)=0x%08lx", (unsigned long)hr);
        }
        if (p_gmtc) {
            HRESULT hr = p_gmtc(NULL, 0, (ULONG *)g_ro);
            CHECK(hr == E_POINTER, "KsGetMediaTypeCount(RO)=0x%08lx", (unsigned long)hr);
            ULONG cnt = 99;
            hr = p_gmtc(NULL, 0, &cnt);
            CHECK(hr == E_HANDLE && cnt == 0, "KsGetMediaTypeCount happy=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
        }
        if (p_odd) {
            HRESULT hr = p_odd(&T_CLSID_SystemDeviceEnum, 0, (HANDLE *)g_ro);
            CHECK(hr == E_POINTER, "KsOpenDefaultDevice(RO)=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(ks);
    }

    HMODULE strm = LoadLibraryA("strmdll.dll");
    CHECK(strm != NULL, "LoadLibrary strmdll.dll");
    if (strm) {
        typedef HRESULT (WINAPI *cafs_t)(void *, void **);
        cafs_t p_cafs = (cafs_t)GetProcAddress(strm, "CreateAsfFormatSet");
        CHECK(p_cafs != NULL, "strmdll CreateAsfFormatSet");
        if (p_cafs) {
            HRESULT hr = p_cafs(NULL, (void **)g_ro);
            CHECK(hr == E_POINTER, "CreateAsfFormatSet(RO)=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(strm);
    }

    /* Per-DLL DllGetClassObject fault-safety */
    static const char *const k_dlls[] = { "devenum.dll", "amstream.dll", "qcap.dll", "qasf.dll", "qdvd.dll", "vidreszr.dll", "wmp.dll" };
    for (size_t i = 0; i < sizeof(k_dlls) / sizeof(k_dlls[0]); ++i) {
        HMODULE m = LoadLibraryA(k_dlls[i]);
        CHECK(m != NULL, "LoadLibrary %s", k_dlls[i]);
        if (!m) continue;
        typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
        dgco_t fn = (dgco_t)GetProcAddress(m, "DllGetClassObject");
        CHECK(fn != NULL, "%s DllGetClassObject", k_dlls[i]);
        if (fn) {
            HRESULT hr = fn(&T_CLSID_SystemDeviceEnum, &IID_IClassFactory, (void **)g_ro);
            CHECK(hr == E_POINTER, "%s DllGetClassObject(RO out)=0x%08lx", k_dlls[i], (unsigned long)hr);
            void *p = (void *)(uintptr_t)0xCAFEBABE;
            hr = fn((const GUID *)g_noacc, &IID_IClassFactory, &p);
            CHECK(hr == E_POINTER && p == NULL, "%s DllGetClassObject(NOACC clsid)=0x%08lx p=%p", k_dlls[i], (unsigned long)hr, p);
        }
        FreeLibrary(m);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    PVOID veh = AddVectoredExceptionHandler(1, test_seh_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    g_ro = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noacc = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro && g_noacc, "VirtualAlloc guard pages");
    if (!g_ro || !g_noacc) return 1;
    memset(g_ro, k_ro_fill, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_devenum();
    test_quartz_classes();
    test_amstream();
    test_qcap_qasf();
    test_qdvd();
    test_qedit_vidreszr();
    test_wmp();
    test_exports();

    /* Verify RO page remained byte-for-byte untouched */
    int ro_clean = 1;
    for (int i = 0; i < 4096; ++i) {
        if (g_ro[i] != k_ro_fill) { ro_clean = 0; break; }
    }
    CHECK(ro_clean, "RO page was modified!");

    if (veh) RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_noacc, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H88_P3_COM34_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H88_P3_COM34_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
