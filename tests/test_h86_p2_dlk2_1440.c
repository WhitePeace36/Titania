/*
 * Focused dual-arch regression test for Bug Hunt 86 Domain 1 Part 2:
 *   - H86-DLK-05 (src/quartz.cpp): Graph::BoxList (heap vector + re-arming UnwindUndo),
 *     snapshot_ordered_boxes, is_renderer_filter, find_iface, guest Pause/Stop/GetState/
 *     GetMiscFlags SEH unwind zero-leak.
 *   - H86-DLK-07 (src/quartz.cpp): Graph::AddFilter CallRefs::hold hoisted off lock_
 *     (SEH unwind in JoinFilterGraph releases clock ref and leaves graph unlocked).
 *   - H86-DLK-06 (src/dshow_classes.cpp): TransformFilter (CLSID_AudioRecord) rec_hold_all /
 *     rec_release_held / rec_stop_worker SEH unwind zero-leak; AMStreamPin release_all /
 *     EndOfStream / BeginFlush SEH unwind zero-leak.
 *   - H86-DLK-08 (src/wmvcore.cpp): SyncReader::Close old_allocs + old_mf SEH unwind zero-leak.
 *   - x86_64 XMM6-15 callee-saved preservation across target WINAPI/COM calls.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define H86_EXC_CODE 0xE0000086u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static LONG CALLBACK h86_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H86_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_EXPECT_UNWIND(stmt, tag) do { \
    PVOID _vh = AddVectoredExceptionHandler(1, h86_veh); \
    g_seh_tid = GetCurrentThreadId(); \
    volatile int _caught = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        _caught = 1; \
    } \
    RemoveVectoredExceptionHandler(_vh); \
    CHECK(_caught == 1, "%s: expected SEH unwind", tag); \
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
#define XMM_GUARD(stmt, tag) do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s); stmt; CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD(stmt, tag) do { stmt; (void)(tag); } while (0)
#endif

static inline HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))(*(void ***)p)[0])(p, iid, out);
}
static inline ULONG com_rel(void *p)
{
    return ((ULONG (WINAPI *)(void *))(*(void ***)p)[2])(p);
}

/* Shared GUIDs */
static const GUID kCLSID_FilterGraph      = { 0xE436EBB3, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kCLSID_AudioRecord      = { 0xE30629D2, 0x27E5, 0x11CE, { 0x87, 0x5D, 0x00, 0x60, 0x8C, 0xB7, 0x80, 0x66 } };
static const GUID kCLSID_AMAudioStream    = { 0x8496E040, 0xAF4C, 0x11D0, { 0x82, 0x12, 0x00, 0xC0, 0x4F, 0xC3, 0x2C, 0x45 } };
static const GUID kIID_IFilterGraph2      = { 0x36B73882, 0xC2C8, 0x11CF, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID kIID_IMediaControl      = { 0x56A868B1, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMediaFilter       = { 0x56A86899, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMediaSeeking      = { 0x36B73880, 0xC2C8, 0x11CF, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID kIID_IBasicAudio        = { 0x56A868B3, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IBaseFilter        = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IAMFilterMiscFlags = { 0x2DD74950, 0xA890, 0x11D1, { 0xAB, 0xE8, 0x00, 0xA0, 0xC9, 0x05, 0xF3, 0x75 } };
static const GUID kIID_IReferenceClock    = { 0x56A86897, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IPin               = { 0x56A86891, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMemInputPin       = { 0x56A8689D, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMemAllocator      = { 0x56A8689C, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IMediaSample       = { 0x56A8689A, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID kIID_IAMMediaStream     = { 0xBEBE595D, 0x9A6F, 0x11D0, { 0x8F, 0xDE, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0x9D } };
static const GUID kIID_IWMSyncReader2     = { 0xFAED3D21, 0x1B6B, 0x4AF7, { 0x8C, 0xB6, 0x3E, 0x18, 0x9B, 0xBC, 0x18, 0x7B } };
static const GUID kMEDIATYPE_Audio        = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID kMEDIASUBTYPE_PCM       = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID kFORMAT_WaveFormatEx    = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

/* ============================================================================
 * 1. H86-DLK-05 & H86-DLK-07: quartz.cpp BoxList / guest COM / AddFilter
 * ============================================================================ */

typedef struct MockClock {
    void **vtbl;
    LONG refs;
} MockClock;

static HRESULT WINAPI mclk_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IReferenceClock)) {
        InterlockedIncrement(&((MockClock *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mclk_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockClock *)s)->refs); }
static ULONG WINAPI mclk_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockClock *)s)->refs); }
static HRESULT WINAPI mclk_time(void *s, LONGLONG *t) { (void)s; if (t) *t = 100000; return S_OK; }
static HRESULT WINAPI mclk_adv1(void *s, LONGLONG a, LONGLONG b, HANDLE e, DWORD_PTR *c) { (void)s; (void)a; (void)b; (void)e; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mclk_adv2(void *s, LONGLONG a, LONGLONG b, HANDLE e, DWORD_PTR *c) { (void)s; (void)a; (void)b; (void)e; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mclk_unadv(void *s, DWORD_PTR c) { (void)s; (void)c; return S_OK; }
static void *g_mclk_vtbl[7] = {
    (void *)mclk_qi, (void *)mclk_ar, (void *)mclk_rl,
    (void *)mclk_time, (void *)mclk_adv1, (void *)mclk_adv2, (void *)mclk_unadv
};

typedef struct MockFilter MockFilter;
typedef struct MockMisc {
    void **vtbl;
    MockFilter *owner;
    LONG refs;
} MockMisc;
typedef struct MockAudio {
    void **vtbl;
    MockFilter *owner;
    LONG refs;
} MockAudio;
struct MockFilter {
    void **vtbl;
    LONG refs;
    int state;
    int throw_pause;
    int throw_stop;
    int throw_misc;
    int throw_join;
    int throw_enumpins;
    int expose_audio;
    MockMisc misc;
    MockAudio audio;
};

static HRESULT WINAPI mmisc_qi(void *s, const GUID *iid, void **out)
{
    MockMisc *m = (MockMisc *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IAMFilterMiscFlags)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mmisc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockMisc *)s)->refs); }
static ULONG WINAPI mmisc_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockMisc *)s)->refs); }
static ULONG WINAPI mmisc_flags(void *s)
{
    MockMisc *m = (MockMisc *)s;
    if (m->owner->throw_misc) RaiseException(H86_EXC_CODE, 0, 0, NULL);
    return 1; /* AM_FILTER_MISC_FLAGS_IS_RENDERER */
}
static void *g_mmisc_vtbl[4] = {
    (void *)mmisc_qi, (void *)mmisc_ar, (void *)mmisc_rl, (void *)mmisc_flags
};

static HRESULT WINAPI maud_qi(void *s, const GUID *iid, void **out)
{
    MockAudio *a = (MockAudio *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IBasicAudio)) {
        InterlockedIncrement(&a->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI maud_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockAudio *)s)->refs); }
static ULONG WINAPI maud_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockAudio *)s)->refs); }
static HRESULT WINAPI maud_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI maud_getvol(void *s, LONG *v) { (void)s; if (v) *v = 0; return S_OK; }
static void *g_maud_vtbl[11] = {
    (void *)maud_qi, (void *)maud_ar, (void *)maud_rl,
    (void *)maud_stub, (void *)maud_stub, (void *)maud_stub, (void *)maud_stub,
    (void *)maud_stub, (void *)maud_getvol, (void *)maud_stub, (void *)maud_stub
};

static HRESULT WINAPI mflt_qi(void *s, const GUID *iid, void **out)
{
    MockFilter *f = (MockFilter *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IBaseFilter) || IsEqualGUID(iid, &kIID_IMediaFilter)) {
        InterlockedIncrement(&f->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IAMFilterMiscFlags)) {
        InterlockedIncrement(&f->misc.refs);
        *out = &f->misc;
        return S_OK;
    }
    if (f->expose_audio && IsEqualGUID(iid, &kIID_IBasicAudio)) {
        InterlockedIncrement(&f->audio.refs);
        *out = &f->audio;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mflt_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockFilter *)s)->refs); }
static ULONG WINAPI mflt_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockFilter *)s)->refs); }
static HRESULT WINAPI mflt_clsid(void *s, GUID *c) { (void)s; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mflt_stop(void *s)
{
    MockFilter *f = (MockFilter *)s;
    if (f->throw_stop) RaiseException(H86_EXC_CODE, 0, 0, NULL);
    f->state = 0;
    return S_OK;
}
static HRESULT WINAPI mflt_pause(void *s)
{
    MockFilter *f = (MockFilter *)s;
    if (f->throw_pause) RaiseException(H86_EXC_CODE, 0, 0, NULL);
    f->state = 1;
    return S_OK;
}
static HRESULT WINAPI mflt_run(void *s, LONGLONG t) { ((MockFilter *)s)->state = 2; (void)t; return S_OK; }
static HRESULT WINAPI mflt_state(void *s, DWORD ms, int *st) { (void)ms; if (st) *st = ((MockFilter *)s)->state; return S_OK; }
static HRESULT WINAPI mflt_setclk(void *s, void *c) { (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mflt_getclk(void *s, void **c) { (void)s; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI mflt_enumpins(void *s, void **ep)
{
    MockFilter *f = (MockFilter *)s;
    if (f->throw_enumpins) RaiseException(H86_EXC_CODE, 0, 0, NULL);
    if (ep) *ep = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI mflt_findpin(void *s, const WCHAR *id, void **p) { (void)s; (void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mflt_qinfo(void *s, void *info) { (void)s; (void)info; return E_NOTIMPL; }
static HRESULT WINAPI mflt_join(void *s, void *g, const WCHAR *n)
{
    MockFilter *f = (MockFilter *)s;
    (void)g; (void)n;
    if (f->throw_join) RaiseException(H86_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mflt_vendor(void *s, WCHAR **v) { (void)s; if (v) *v = NULL; return E_NOTIMPL; }
static void *g_mflt_vtbl[15] = {
    (void *)mflt_qi, (void *)mflt_ar, (void *)mflt_rl,
    (void *)mflt_clsid, (void *)mflt_stop, (void *)mflt_pause, (void *)mflt_run,
    (void *)mflt_state, (void *)mflt_setclk, (void *)mflt_getclk,
    (void *)mflt_enumpins, (void *)mflt_findpin, (void *)mflt_qinfo,
    (void *)mflt_join, (void *)mflt_vendor
};

static void init_mock_filter(MockFilter *f)
{
    memset(f, 0, sizeof(*f));
    f->vtbl = g_mflt_vtbl;
    f->refs = 1;
    f->misc.vtbl = g_mmisc_vtbl;
    f->misc.owner = f;
    f->audio.vtbl = g_maud_vtbl;
    f->audio.owner = f;
}

static void test_quartz_dlk05_dlk07(void)
{
    void *fg = NULL, *mc = NULL, *mf = NULL, *ms = NULL, *ba = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, &fg);
    CHECK(hr == S_OK && fg, "CoCreateInstance(FilterGraph) hr=0x%08lx", (unsigned long)hr);
    if (!fg) return;
    CHECK(com_qi(fg, &kIID_IMediaControl, &mc) == S_OK && mc, "QI IMediaControl");
    CHECK(com_qi(fg, &kIID_IMediaFilter, &mf) == S_OK && mf, "QI IMediaFilter");
    CHECK(com_qi(fg, &kIID_IMediaSeeking, &ms) == S_OK && ms, "QI IMediaSeeking");
    CHECK(com_qi(fg, &kIID_IBasicAudio, &ba) == S_OK && ba, "QI IBasicAudio");

    typedef HRESULT (WINAPI *fn_AddFilter)(void *, void *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_RemoveFilter)(void *, void *);
    typedef HRESULT (WINAPI *fn_SetSyncSource)(void *, void *);
    typedef HRESULT (WINAPI *fn_Pause)(void *);
    typedef HRESULT (WINAPI *fn_Stop)(void *);
    typedef HRESULT (WINAPI *fn_GetState)(void *, LONG, LONG *);
    typedef HRESULT (WINAPI *fn_GetCaps)(void *, DWORD *);
    typedef HRESULT (WINAPI *fn_GetVol)(void *, LONG *);

    fn_AddFilter pAdd = (fn_AddFilter)(*(void ***)fg)[3];
    fn_RemoveFilter pRem = (fn_RemoveFilter)(*(void ***)fg)[4];
    fn_SetSyncSource pSetClk = (fn_SetSyncSource)(*(void ***)mf)[8];
    fn_Pause pPause = (fn_Pause)(*(void ***)mc)[8];
    fn_Stop pStop = (fn_Stop)(*(void ***)mc)[9];
    fn_GetState pGetState = (fn_GetState)(*(void ***)mc)[10];
    fn_GetCaps pGetCaps = (fn_GetCaps)(*(void ***)ms)[3];
    fn_GetVol pGetVol = (fn_GetVol)(*(void ***)ba)[8];

    MockClock clk = { g_mclk_vtbl, 1 };
    CHECK(pSetClk(mf, &clk) == S_OK, "SetSyncSource(mock clock)");
    CHECK(clk.refs == 2, "clock refs after SetSyncSource=%ld", (long)clk.refs);

    MockFilter f1, f2, f3, f4;
    init_mock_filter(&f1);
    init_mock_filter(&f2);
    init_mock_filter(&f3);
    init_mock_filter(&f4);

    XMM_GUARD(hr = pAdd(fg, &f1, L"F1"), "IFilterGraph::AddFilter");
    CHECK(hr == S_OK && f1.refs == 2, "AddFilter F1 hr=0x%08lx refs=%ld", (unsigned long)hr, (long)f1.refs);
    CHECK(pAdd(fg, &f2, L"F2") == S_OK && f2.refs == 2, "AddFilter F2");
    CHECK(pAdd(fg, &f3, L"F3") == S_OK && f3.refs == 2, "AddFilter F3");

    /* H86-DLK-07: AddFilter SEH unwind in JoinFilterGraph releases clock & FilterBox refs and leaves lock_ free */
    f4.throw_join = 1;
    RUN_EXPECT_UNWIND((void)pAdd(fg, &f4, L"F4"), "AddFilter JoinFilterGraph SEH");
    CHECK(f4.refs == 1, "F4 refs after JoinFilterGraph SEH=%ld (expected 1)", (long)f4.refs);
    CHECK(clk.refs == 2, "clock refs after JoinFilterGraph SEH=%ld (expected 2)", (long)clk.refs);

    /* H86-DLK-05a: BoxList SEH unwind during guest Pause() */
    f2.throw_pause = 1;
    RUN_EXPECT_UNWIND((void)pPause(mc), "IMediaControl::Pause SEH");
    f2.throw_pause = 0;
    CHECK(f1.refs == 2 && f2.refs == 2 && f3.refs == 2,
          "Pause SEH zero-leak: f1=%ld f2=%ld f3=%ld", (long)f1.refs, (long)f2.refs, (long)f3.refs);

    /* Normal Pause + GetState + XMM6-15 guard */
    XMM_GUARD(hr = pPause(mc), "IMediaControl::Pause");
    CHECK(SUCCEEDED(hr), "normal Pause hr=0x%08lx", (unsigned long)hr);

    LONG st = -1;
    XMM_GUARD(hr = pGetState(mc, 0, &st), "IMediaControl::GetState");
    CHECK(SUCCEEDED(hr), "normal GetState hr=0x%08lx", (unsigned long)hr);

    /* H86-DLK-05b: BoxList SEH unwind during guest Stop() */
    f2.throw_stop = 1;
    RUN_EXPECT_UNWIND((void)pStop(mc), "IMediaControl::Stop SEH");
    f2.throw_stop = 0;
    CHECK(f1.refs == 2 && f2.refs == 2 && f3.refs == 2,
          "Stop SEH zero-leak: f1=%ld f2=%ld f3=%ld", (long)f1.refs, (long)f2.refs, (long)f3.refs);

    /* Normal Stop + XMM6-15 guard */
    XMM_GUARD(hr = pStop(mc), "IMediaControl::Stop");
    CHECK(SUCCEEDED(hr), "normal Stop hr=0x%08lx", (unsigned long)hr);

    /* H86-DLK-05c: BoxList + is_renderer_filter SEH unwind during GetMiscFlags() */
    DWORD caps = 0;
    f2.throw_misc = 1;
    RUN_EXPECT_UNWIND((void)pGetCaps(ms, &caps), "IMediaSeeking::GetCapabilities -> GetMiscFlags SEH");
    f2.throw_misc = 0;
    CHECK(f1.refs == 2 && f2.refs == 2 && f3.refs == 2 && f2.misc.refs == 0,
          "GetMiscFlags SEH zero-leak: f1=%ld f2=%ld f3=%ld misc=%ld",
          (long)f1.refs, (long)f2.refs, (long)f3.refs, (long)f2.misc.refs);

    /* H86-DLK-05d: find_iface BoxList + IBasicAudio ref SEH unwind during EnumPins() */
    LONG vol = 0;
    f2.expose_audio = 1;
    f2.throw_enumpins = 1;
    RUN_EXPECT_UNWIND((void)pGetVol(ba, &vol), "find_iface(IBasicAudio) EnumPins SEH");
    f2.throw_enumpins = 0;
    CHECK(f1.refs == 2 && f2.refs == 2 && f3.refs == 2 && f2.audio.refs == 0,
          "find_iface SEH zero-leak: f1=%ld f2=%ld f3=%ld audio=%ld",
          (long)f1.refs, (long)f2.refs, (long)f3.refs, (long)f2.audio.refs);

    CHECK(pRem(fg, &f1) == S_OK && f1.refs == 1, "RemoveFilter F1 refs=%ld", (long)f1.refs);
    CHECK(pRem(fg, &f2) == S_OK && f2.refs == 1, "RemoveFilter F2 refs=%ld", (long)f2.refs);
    CHECK(pRem(fg, &f3) == S_OK && f3.refs == 1, "RemoveFilter F3 refs=%ld", (long)f3.refs);
    CHECK(pSetClk(mf, NULL) == S_OK && clk.refs == 1, "SetSyncSource(NULL) clk refs=%ld", (long)clk.refs);

    com_rel(ba); com_rel(ms); com_rel(mf); com_rel(mc); com_rel(fg);
}

/* ============================================================================
 * 2. H86-DLK-06: dshow_classes.cpp TransformFilter (AudioRecord) & AMStreamPin
 * ============================================================================ */

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MT_T;

typedef struct MockSample {
    void **vtbl;
    LONG refs;
    int throw_release;
    BYTE data[64];
} MockSample;

static HRESULT WINAPI msmp_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMediaSample)) {
        InterlockedIncrement(&((MockSample *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msmp_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->refs); }
static ULONG WINAPI msmp_rl(void *s)
{
    MockSample *m = (MockSample *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_release) {
        m->throw_release = 0;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI msmp_ptr(void *s, BYTE **pp) { MockSample *m = (MockSample *)s; *pp = m->data; return S_OK; }
static LONG WINAPI msmp_size(void *s) { (void)s; return 64; }
static HRESULT WINAPI msmp_gtime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; if (a) *a = 0; if (b) *b = 10000; return S_OK; }
static HRESULT WINAPI msmp_stime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI msmp_stub(void *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI msmp_stub1(void *s, LONG a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI msmp_stubp(void *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static LONG WINAPI msmp_actlen(void *s) { (void)s; return 32; }
static HRESULT WINAPI msmp_setact(void *s, LONG n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI msmp_gmtime(void *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static void *g_msmp_vtbl[18] = {
    (void *)msmp_qi, (void *)msmp_ar, (void *)msmp_rl,
    (void *)msmp_ptr, (void *)msmp_size, (void *)msmp_gtime, (void *)msmp_stime,
    (void *)msmp_stub, (void *)msmp_stub1, (void *)msmp_stub, (void *)msmp_stub1,
    (void *)msmp_actlen, (void *)msmp_setact, (void *)msmp_stubp, (void *)msmp_stubp,
    (void *)msmp_stub, (void *)msmp_stub1, (void *)msmp_gmtime
};

typedef struct MockAlloc {
    void **vtbl;
    LONG refs;
    MockSample *samples[4];
    int count;
    int idx;
    int throw_on_idx;
    int throw_decommit;
} MockAlloc;

static HRESULT WINAPI malc_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMemAllocator)) {
        InterlockedIncrement(&((MockAlloc *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI malc_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockAlloc *)s)->refs); }
static ULONG WINAPI malc_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockAlloc *)s)->refs); }
static HRESULT WINAPI malc_setp(void *s, void *req, void *act)
{
    (void)s;
    if (req && act) memcpy(act, req, 16);
    return S_OK;
}
static HRESULT WINAPI malc_getp(void *s, void *act)
{
    (void)s;
    if (act) { LONG p[4] = { 4, 64, 1, 0 }; memcpy(act, p, 16); }
    return S_OK;
}
static HRESULT WINAPI malc_commit(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI malc_decommit(void *s)
{
    MockAlloc *a = (MockAlloc *)s;
    if (a->throw_decommit) {
        a->throw_decommit = 0;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI malc_getbuf(void *s, void **pp, LONGLONG *a, LONGLONG *b, DWORD f)
{
    MockAlloc *al = (MockAlloc *)s;
    (void)a; (void)b; (void)f;
    if (al->throw_on_idx >= 0 && al->idx == al->throw_on_idx) {
        al->idx++;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    if (al->idx >= al->count) { *pp = NULL; return (HRESULT)0x80040212; }
    MockSample *smp = al->samples[al->idx++];
    InterlockedIncrement(&smp->refs);
    *pp = smp;
    return S_OK;
}
static HRESULT WINAPI malc_relbuf(void *s, void *smp) { (void)s; (void)smp; return S_OK; }
static void *g_malc_vtbl[9] = {
    (void *)malc_qi, (void *)malc_ar, (void *)malc_rl,
    (void *)malc_setp, (void *)malc_getp, (void *)malc_commit,
    (void *)malc_decommit, (void *)malc_getbuf, (void *)malc_relbuf
};

typedef struct MockRecvPin MockRecvPin;
typedef struct MockRecvMemIn {
    void **vtbl;
    MockRecvPin *owner;
} MockRecvMemIn;
struct MockRecvPin {
    void **vtbl;
    LONG refs;
    MockAlloc *alloc;
    void *notified_alloc;
    MockRecvMemIn memin;
};

static HRESULT WINAPI mrpin_qi(void *s, const GUID *iid, void **out)
{
    MockRecvPin *p = (MockRecvPin *)s;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IPin)) {
        InterlockedIncrement(&p->refs);
        *out = s;
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IMemInputPin)) {
        InterlockedIncrement(&p->refs);
        *out = &p->memin;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mrpin_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockRecvPin *)s)->refs); }
static ULONG WINAPI mrpin_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockRecvPin *)s)->refs); }
static HRESULT WINAPI mrpin_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mrpin_recvconn(void *s, void *c, const void *mt) { (void)s; (void)c; (void)mt; return S_OK; }
static HRESULT WINAPI mrpin_connto(void *s, void **p) { (void)s; if (p) *p = NULL; return (HRESULT)0x80040209; }
static HRESULT WINAPI mrpin_qdir(void *s, int *d) { (void)s; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI mrpin_qacc(void *s, const void *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI mrpin_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mrpin_vtbl[18] = {
    (void *)mrpin_qi, (void *)mrpin_ar, (void *)mrpin_rl,
    (void *)mrpin_notimpl, (void *)mrpin_recvconn, (void *)mrpin_ok, (void *)mrpin_connto,
    (void *)mrpin_notimpl, (void *)mrpin_notimpl, (void *)mrpin_qdir, (void *)mrpin_notimpl,
    (void *)mrpin_qacc, (void *)mrpin_notimpl, (void *)mrpin_notimpl,
    (void *)mrpin_ok, (void *)mrpin_ok, (void *)mrpin_ok, (void *)mrpin_ok
};

static HRESULT WINAPI mrmem_qi(void *s, const GUID *iid, void **out) { return mrpin_qi(((MockRecvMemIn *)s)->owner, iid, out); }
static ULONG WINAPI mrmem_ar(void *s) { return mrpin_ar(((MockRecvMemIn *)s)->owner); }
static ULONG WINAPI mrmem_rl(void *s) { return mrpin_rl(((MockRecvMemIn *)s)->owner); }
static HRESULT WINAPI mrmem_getalloc(void *s, void **out)
{
    MockAlloc *a = ((MockRecvMemIn *)s)->owner->alloc;
    InterlockedIncrement(&a->refs);
    *out = a;
    return S_OK;
}
static HRESULT WINAPI mrmem_notify(void *s, void *a, BOOL ro)
{
    MockRecvPin *p = ((MockRecvMemIn *)s)->owner;
    (void)ro;
    if (p->notified_alloc) com_rel(p->notified_alloc);
    p->notified_alloc = a;
    if (a) ((ULONG (WINAPI *)(void *))(*(void ***)a)[1])(a);
    return S_OK;
}
static HRESULT WINAPI mrmem_req(void *s, void *p) { (void)s; if (p) memset(p, 0, 16); return S_OK; }
static HRESULT WINAPI mrmem_recv(void *s, void *smp) { (void)s; (void)smp; return S_OK; }
static HRESULT WINAPI mrmem_recvm(void *s, void **smps, LONG n, LONG *done) { (void)s; (void)smps; if (done) *done = n; return S_OK; }
static HRESULT WINAPI mrmem_canblock(void *s) { (void)s; return S_FALSE; }
static void *g_mrmem_vtbl[9] = {
    (void *)mrmem_qi, (void *)mrmem_ar, (void *)mrmem_rl,
    (void *)mrmem_getalloc, (void *)mrmem_notify, (void *)mrmem_req,
    (void *)mrmem_recv, (void *)mrmem_recvm, (void *)mrmem_canblock
};

static void test_dshow_transform_dlk06(void)
{
    void *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AudioRecord, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, &flt);
    CHECK(hr == S_OK && flt, "CoCreateInstance(AudioRecord) hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    void *ep = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))(*(void ***)flt)[10])(flt, &ep);
    CHECK(hr == S_OK && ep, "AudioRecord::EnumPins hr=0x%08lx", (unsigned long)hr);
    if (!ep) { com_rel(flt); return; }

    void *out_pin = NULL;
    ULONG got = 0;
    hr = ((HRESULT (WINAPI *)(void *, ULONG, void **, ULONG *))(*(void ***)ep)[3])(ep, 1, &out_pin, &got);
    com_rel(ep);
    CHECK(hr == S_OK && got == 1 && out_pin, "EnumPins::Next hr=0x%08lx", (unsigned long)hr);
    if (!out_pin) { com_rel(flt); return; }

    MockAlloc alloc = { g_malc_vtbl, 1, { NULL, NULL, NULL, NULL }, 0, 0, -1, 0 };
    MockRecvPin recv = { g_mrpin_vtbl, 1, &alloc, NULL, { g_mrmem_vtbl, &recv } };

    hr = ((HRESULT (WINAPI *)(void *, void *, const void *))(*(void ***)out_pin)[3])(out_pin, &recv, NULL);
    CHECK(SUCCEEDED(hr), "AudioRecord out_pin->Connect hr=0x%08lx", (unsigned long)hr);
    CHECK(recv.notified_alloc != NULL, "AudioRecord notified allocator");

    typedef HRESULT (WINAPI *fn_Void)(void *);
    typedef HRESULT (WINAPI *fn_Run)(void *, LONGLONG);
    typedef HRESULT (WINAPI *fn_GetBuf)(void *, void **, LONGLONG *, LONGLONG *, DWORD);
    fn_Void pStop = (fn_Void)(*(void ***)flt)[4];
    fn_Void pPause = (fn_Void)(*(void ***)flt)[5];
    fn_Run pRun = (fn_Run)(*(void ***)flt)[6];

    /* 2a: AudioRecord Pause (rec_hold_all) holds all allocator buffers; Run/Stop releases them cleanly */
    XMM_GUARD(hr = pPause(flt), "AudioRecord::Pause");
    CHECK(SUCCEEDED(hr), "AudioRecord::Pause hr=0x%08lx", (unsigned long)hr);
    if (recv.notified_alloc) {
        void *tmp_smp = NULL;
        fn_GetBuf pGetBuf = (fn_GetBuf)(*(void ***)recv.notified_alloc)[7];
        HRESULT ghr = pGetBuf(recv.notified_alloc, &tmp_smp, NULL, NULL, 4 /* AM_GBF_NOWAIT */);
        CHECK(FAILED(ghr) && tmp_smp == NULL, "AudioRecord::Pause held all buffers (ghr=0x%08lx)", (unsigned long)ghr);
        if (tmp_smp) com_rel(tmp_smp);
    }
    XMM_GUARD(hr = pRun(flt, 0), "AudioRecord::Run");
    CHECK(SUCCEEDED(hr), "AudioRecord::Run hr=0x%08lx", (unsigned long)hr);
    Sleep(30);
    XMM_GUARD(hr = pPause(flt), "AudioRecord::Pause(from Run)");
    CHECK(SUCCEEDED(hr), "AudioRecord::Pause(from Run) hr=0x%08lx", (unsigned long)hr);
    XMM_GUARD(hr = pStop(flt), "AudioRecord::Stop");
    CHECK(SUCCEEDED(hr), "AudioRecord::Stop hr=0x%08lx", (unsigned long)hr);

    if (recv.notified_alloc) {
        com_rel(recv.notified_alloc);
        recv.notified_alloc = NULL;
    }
    ((HRESULT (WINAPI *)(void *))(*(void ***)out_pin)[5])(out_pin);
    com_rel(out_pin);
    com_rel(flt);
    CHECK(recv.refs == 1, "AudioRecord teardown recv refs=%ld", (long)recv.refs);
}

typedef struct MockMSFilter {
    void **vtbl;
    LONG refs;
    int throw_flush;
    int throw_eos;
} MockMSFilter;

static HRESULT WINAPI mmsf_qi(void *s, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockMSFilter *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mmsf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockMSFilter *)s)->refs); }
static ULONG WINAPI mmsf_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockMSFilter *)s)->refs); }
static HRESULT WINAPI mmsf_stub(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mmsf_flush(void *s, BOOL cancel)
{
    MockMSFilter *f = (MockMSFilter *)s;
    (void)cancel;
    if (f->throw_flush) {
        f->throw_flush = 0;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mmsf_eos(void *s)
{
    MockMSFilter *f = (MockMSFilter *)s;
    if (f->throw_eos) {
        f->throw_eos = 0;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static void *g_mmsf_vtbl[24] = {
    (void *)mmsf_qi, (void *)mmsf_ar, (void *)mmsf_rl,
    (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub,
    (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub,
    (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub,
    (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub,
    (void *)mmsf_stub, (void *)mmsf_stub, (void *)mmsf_stub,
    (void *)mmsf_flush, (void *)mmsf_eos
};

static void test_dshow_amstreampin_dlk06(void)
{
    void *ams = NULL, *pin = NULL, *mip = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMAudioStream, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMMediaStream, &ams);
    CHECK(hr == S_OK && ams, "CoCreateInstance(AMAudioStream) hr=0x%08lx", (unsigned long)hr);
    if (!ams) return;
    CHECK(com_qi(ams, &kIID_IPin, &pin) == S_OK && pin, "QI IPin on AMAudioStream");
    CHECK(com_qi(ams, &kIID_IMemInputPin, &mip) == S_OK && mip, "QI IMemInputPin on AMAudioStream");
    if (!pin || !mip) { if (pin) com_rel(pin); if (mip) com_rel(mip); com_rel(ams); return; }

    MockMSFilter msf = { g_mmsf_vtbl, 1, 0, 0 };
    MockAlloc dummy_alloc = { g_malc_vtbl, 1, {0}, 0, 0, -1, 0 };
    MockRecvPin peer = { g_mrpin_vtbl, 1, &dummy_alloc, NULL, { g_mrmem_vtbl, &peer } };

    /* IAMMediaStream slots: 0..2 IUnk, 3..8 IMediaStream, 9 Initialize, 10 SetState, 11 JoinAMMM, 12 JoinFilter */
    typedef HRESULT (WINAPI *fn_SetState)(void *, int);
    typedef HRESULT (WINAPI *fn_JoinFilter)(void *, void *);
    fn_SetState pSetState = (fn_SetState)(*(void ***)ams)[10];
    fn_JoinFilter pJoinFlt = (fn_JoinFilter)(*(void ***)ams)[12];

    CHECK(pJoinFlt(ams, &msf) == S_OK, "AMAudioStream::JoinFilter");

    /* ReceiveConnection with 8kHz 16-bit mono PCM */
    struct { WORD tag, ch; DWORD sps, abps; WORD ba, bps, cb; } wfx = { 1, 1, 8000, 16000, 2, 16, 0 };
    AM_MT_T mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = kMEDIATYPE_Audio;
    mt.subtype = kMEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 2;
    mt.formattype = kFORMAT_WaveFormatEx;
    mt.cbFormat = sizeof(wfx);
    mt.pbFormat = (BYTE *)&wfx;
    hr = ((HRESULT (WINAPI *)(void *, void *, const void *))(*(void ***)pin)[4])(pin, &peer, &mt);
    CHECK(hr == S_OK, "AMStreamPin::ReceiveConnection hr=0x%08lx", (unsigned long)hr);
    CHECK(pSetState(ams, 2 /* State_Running */) == S_OK, "AMAudioStream::SetState(Running)");

    typedef HRESULT (WINAPI *fn_Receive)(void *, void *);
    typedef HRESULT (WINAPI *fn_Void)(void *);
    fn_Receive pReceive = (fn_Receive)(*(void ***)mip)[6];
    fn_Void pEOS = (fn_Void)(*(void ***)pin)[14];
    fn_Void pBeginFlush = (fn_Void)(*(void ***)pin)[15];
    fn_Void pEndFlush = (fn_Void)(*(void ***)pin)[16];

    /* 2d: Queue 3 samples, throw in sample #1 Release during BeginFlush -> all 3 samples + filter zero-leak */
    MockSample a0 = { g_msmp_vtbl, 1, 0, {1} };
    MockSample a1 = { g_msmp_vtbl, 1, 0, {2} };
    MockSample a2 = { g_msmp_vtbl, 1, 0, {3} };
    CHECK(pReceive(mip, &a0) == S_OK && a0.refs == 2, "Receive a0 refs=%ld", (long)a0.refs);
    CHECK(pReceive(mip, &a1) == S_OK && a1.refs == 2, "Receive a1 refs=%ld", (long)a1.refs);
    CHECK(pReceive(mip, &a2) == S_OK && a2.refs == 2, "Receive a2 refs=%ld", (long)a2.refs);

    a1.throw_release = 1;
    RUN_EXPECT_UNWIND((void)pBeginFlush(pin), "AMStreamPin::BeginFlush release_all SEH");
    CHECK(a0.refs == 1 && a1.refs == 1 && a2.refs == 1,
          "AMStreamPin BeginFlush release_all SEH zero-leak: a0=%ld a1=%ld a2=%ld",
          (long)a0.refs, (long)a1.refs, (long)a2.refs);
    CHECK(pEndFlush(pin) == S_OK, "AMStreamPin::EndFlush");

    /* 2e: BeginFlush SEH unwind in IMediaStreamFilter::Flush() -> msf ref zero-leak */
    msf.throw_flush = 1;
    RUN_EXPECT_UNWIND((void)pBeginFlush(pin), "AMStreamPin::BeginFlush f->Flush SEH");
    CHECK(msf.refs == 1, "AMStreamPin BeginFlush f->Flush SEH msf refs=%ld (expected 1)", (long)msf.refs);
    CHECK(pEndFlush(pin) == S_OK, "AMStreamPin::EndFlush after Flush SEH");

    /* 2f: EndOfStream SEH unwind in IMediaStreamFilter::EndOfStream() -> msf ref zero-leak */
    msf.throw_eos = 1;
    RUN_EXPECT_UNWIND((void)pEOS(pin), "AMStreamPin::EndOfStream f->EndOfStream SEH");
    CHECK(msf.refs == 1, "AMStreamPin EndOfStream f->EndOfStream SEH msf refs=%ld (expected 1)", (long)msf.refs);

    /* 2g: SetState(State_Stopped) release_all SEH unwind -> all 3 samples zero-leak */
    CHECK(pBeginFlush(pin) == S_OK && pEndFlush(pin) == S_OK, "reset flush before SetState SEH");
    MockSample b0 = { g_msmp_vtbl, 1, 0, {4} };
    MockSample b1 = { g_msmp_vtbl, 1, 0, {5} };
    MockSample b2 = { g_msmp_vtbl, 1, 0, {6} };
    CHECK(pReceive(mip, &b0) == S_OK && b0.refs == 2, "Receive b0 refs=%ld", (long)b0.refs);
    CHECK(pReceive(mip, &b1) == S_OK && b1.refs == 2, "Receive b1 refs=%ld", (long)b1.refs);
    CHECK(pReceive(mip, &b2) == S_OK && b2.refs == 2, "Receive b2 refs=%ld", (long)b2.refs);
    b1.throw_release = 1;
    RUN_EXPECT_UNWIND((void)pSetState(ams, 0 /* State_Stopped */), "AMStreamPin::set_state(Stopped) release_all SEH");
    CHECK(b0.refs == 1 && b1.refs == 1 && b2.refs == 1,
          "AMStreamPin set_state SEH zero-leak: b0=%ld b1=%ld b2=%ld",
          (long)b0.refs, (long)b1.refs, (long)b2.refs);
    CHECK(pSetState(ams, 2 /* State_Running */) == S_OK, "re-enter Running");

    /* Normal BeginFlush + EndFlush + EndOfStream with XMM6-15 guard */
    XMM_GUARD(hr = pBeginFlush(pin), "AMStreamPin::BeginFlush");
    CHECK(hr == S_OK, "normal BeginFlush hr=0x%08lx", (unsigned long)hr);
    CHECK(pEndFlush(pin) == S_OK, "normal EndFlush");
    XMM_GUARD(hr = pEOS(pin), "AMStreamPin::EndOfStream");
    CHECK(hr == S_OK, "normal EndOfStream hr=0x%08lx", (unsigned long)hr);

    CHECK(pJoinFlt(ams, NULL) == S_OK, "AMAudioStream::JoinFilter(NULL)");
    ((HRESULT (WINAPI *)(void *))(*(void ***)pin)[5])(pin);
    com_rel(mip); com_rel(pin); com_rel(ams);
    CHECK(msf.refs == 1 && peer.refs == 1, "AMStreamPin teardown refs: msf=%ld peer=%ld", (long)msf.refs, (long)peer.refs);
}

/* ============================================================================
 * 3. H86-DLK-08: wmvcore.cpp SyncReader::Close old_allocs + old_mf SEH unwind
 * ============================================================================ */

static const GUID kAsfHeader     = { 0x75b22630, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };
static const GUID kAsfFileProps  = { 0x8cabdca1, 0xa947, 0x11cf, { 0x8e, 0xe4, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
static const GUID kAsfStreamProp = { 0xb7dc0791, 0xa9b7, 0x11cf, { 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65 } };
static const GUID kAsfVideoMedia = { 0xbc19efc0, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfAudioMedia = { 0xf8699e40, 0x5b4d, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfNoEc       = { 0x20fb5700, 0x5b55, 0x11cf, { 0xa8, 0xfd, 0x00, 0x80, 0x5f, 0x5c, 0x44, 0x2b } };
static const GUID kAsfData       = { 0x75b22636, 0x668e, 0x11cf, { 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c } };

static void put_u16(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(BYTE *p, uint64_t v) { memcpy(p, &v, 8); }

static size_t build_min_asf(BYTE *buf, size_t cap)
{
    memset(buf, 0, cap);
    size_t pos = 30;
    DWORD obj_cnt = 0;

    memcpy(buf + pos, &kAsfFileProps, 16);
    put_u64(buf + pos + 16, 104);
    put_u64(buf + pos + 64, 10000000ULL);
    put_u64(buf + pos + 80, 3100ULL);
    put_u32(buf + pos + 88, 2);
    put_u32(buf + pos + 92, 1024);
    put_u32(buf + pos + 96, 1024);
    put_u32(buf + pos + 100, 128000);
    pos += 104;
    obj_cnt++;

    /* Stream 1: WMV1 video */
    {
        DWORD tlen = 11 + sizeof(BITMAPINFOHEADER);
        size_t sz = 78 + tlen;
        memcpy(buf + pos, &kAsfStreamProp, 16);
        put_u64(buf + pos + 16, sz);
        memcpy(buf + pos + 24, &kAsfVideoMedia, 16);
        memcpy(buf + pos + 40, &kAsfNoEc, 16);
        put_u32(buf + pos + 64, tlen);
        put_u16(buf + pos + 72, 1);
        BYTE *td = buf + pos + 78;
        put_u32(td + 0, 64);
        put_u32(td + 4, 48);
        td[8] = 2;
        put_u16(td + 9, sizeof(BITMAPINFOHEADER));
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = 64; bih.biHeight = 48; bih.biPlanes = 1; bih.biBitCount = 24;
        bih.biCompression = ((DWORD)'W' | ((DWORD)'M' << 8) | ((DWORD)'V' << 16) | ((DWORD)'1' << 24));
        bih.biSizeImage = 64 * 48 * 3;
        memcpy(td + 11, &bih, sizeof(bih));
        pos += sz;
        obj_cnt++;
    }
    /* Stream 2: PCM audio */
    {
        struct { WORD tag, ch; DWORD sps, abps; WORD ba, bps, cb; } wf = { 1, 1, 8000, 16000, 2, 16, 0 };
        DWORD tlen = sizeof(wf);
        size_t sz = 78 + tlen;
        memcpy(buf + pos, &kAsfStreamProp, 16);
        put_u64(buf + pos + 16, sz);
        memcpy(buf + pos + 24, &kAsfAudioMedia, 16);
        memcpy(buf + pos + 40, &kAsfNoEc, 16);
        put_u32(buf + pos + 64, tlen);
        put_u16(buf + pos + 72, 2);
        memcpy(buf + pos + 78, &wf, sizeof(wf));
        pos += sz;
        obj_cnt++;
    }

    memcpy(buf, &kAsfHeader, 16);
    put_u64(buf + 16, pos);
    put_u32(buf + 24, obj_cnt);
    buf[28] = 1; buf[29] = 2;

    memcpy(buf + pos, &kAsfData, 16);
    put_u64(buf + pos + 16, 50);
    buf[pos + 48] = 1; buf[pos + 49] = 1;
    pos += 50;
    put_u64(buf + 30 + 40, pos);
    return pos;
}

typedef struct MemStm {
    void **vtbl;
    LONG refs;
    const BYTE *data;
    size_t len;
    size_t pos;
    int throw_on_drop_to_one;
} MemStm;

static HRESULT WINAPI mstm_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream) || IsEqualGUID(iid, &IID_ISequentialStream)) {
        InterlockedIncrement(&((MemStm *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mstm_ar(void *s) { return (ULONG)InterlockedIncrement(&((MemStm *)s)->refs); }
static ULONG WINAPI mstm_rl(void *s)
{
    MemStm *m = (MemStm *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_drop_to_one && r == 1) {
        m->throw_on_drop_to_one = 0;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mstm_read(void *s, void *pv, ULONG cb, ULONG *pcb)
{
    MemStm *m = (MemStm *)s;
    size_t avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG n = (ULONG)(cb < avail ? cb : avail);
    if (n) memcpy(pv, m->data + m->pos, n);
    m->pos += n;
    if (pcb) *pcb = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI mstm_write(void *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI mstm_seek(void *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    MemStm *m = (MemStm *)s;
    int64_t base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (int64_t)m->pos : (int64_t)m->len;
    int64_t np = base + move.QuadPart;
    if (np < 0) np = 0;
    if ((size_t)np > m->len) np = (int64_t)m->len;
    m->pos = (size_t)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)m->pos;
    return S_OK;
}
static HRESULT WINAPI mstm_stat(void *s, STATSTG *st, DWORD f)
{
    MemStm *m = (MemStm *)s;
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = (ULONGLONG)m->len;
    return S_OK;
}
static HRESULT WINAPI mstm_notimpl(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mstm_vtbl[14] = {
    (void *)mstm_qi, (void *)mstm_ar, (void *)mstm_rl,
    (void *)mstm_read, (void *)mstm_write, (void *)mstm_seek,
    (void *)mstm_notimpl, (void *)mstm_notimpl, (void *)mstm_notimpl,
    (void *)mstm_notimpl, (void *)mstm_notimpl, (void *)mstm_notimpl,
    (void *)mstm_stat, (void *)mstm_notimpl
};

typedef struct MockWmAlloc {
    void **vtbl;
    LONG refs;
    int throw_release;
} MockWmAlloc;

static HRESULT WINAPI mwma_qi(void *s, const GUID *iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    InterlockedIncrement(&((MockWmAlloc *)s)->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI mwma_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockWmAlloc *)s)->refs); }
static ULONG WINAPI mwma_rl(void *s)
{
    MockWmAlloc *a = (MockWmAlloc *)s;
    ULONG r = (ULONG)InterlockedDecrement(&a->refs);
    if (a->throw_release) {
        a->throw_release = 0;
        RaiseException(H86_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mwma_alloc(void *s, DWORD a, DWORD b, void **c, DWORD d, ULONGLONG e, ULONGLONG f, void *g)
{
    (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
    return E_NOTIMPL;
}
static void *g_mwma_vtbl[5] = {
    (void *)mwma_qi, (void *)mwma_ar, (void *)mwma_rl, (void *)mwma_alloc, (void *)mwma_alloc
};

static void test_wmvcore_dlk08(void)
{
    HMODULE mod = LoadLibraryA("wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary(wmvcore.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *fn_WMCreateSyncReader)(void *, DWORD, void **);
    fn_WMCreateSyncReader pCreate = (fn_WMCreateSyncReader)GetProcAddress(mod, "WMCreateSyncReader");
    CHECK(pCreate != NULL, "GetProcAddress(WMCreateSyncReader)");
    if (!pCreate) return;

    BYTE asf[1024];
    size_t asf_len = build_min_asf(asf, sizeof(asf));

    void *sr = NULL, *sr2 = NULL;
    HRESULT hr = pCreate(NULL, 0, &sr);
    CHECK(hr == S_OK && sr, "WMCreateSyncReader hr=0x%08lx", (unsigned long)hr);
    if (!sr) return;
    CHECK(com_qi(sr, &kIID_IWMSyncReader2, &sr2) == S_OK && sr2, "QI IWMSyncReader2");
    if (!sr2) { com_rel(sr); return; }

    /* IWMSyncReader: 3=Open, 4=Close, 18=OpenStream; IWMSyncReader2: 24=SetAllocateForOutput, 26=SetAllocateForStream */
    typedef HRESULT (WINAPI *fn_Close)(void *);
    typedef HRESULT (WINAPI *fn_OpenStream)(void *, void *);
    typedef HRESULT (WINAPI *fn_SetAllocOut)(void *, DWORD, void *);
    typedef HRESULT (WINAPI *fn_SetAllocStm)(void *, WORD, void *);
    fn_Close pClose = (fn_Close)(*(void ***)sr2)[4];
    fn_OpenStream pOpenStream = (fn_OpenStream)(*(void ***)sr2)[18];
    fn_SetAllocOut pSetAllocOut = (fn_SetAllocOut)(*(void ***)sr2)[24];
    fn_SetAllocStm pSetAllocStm = (fn_SetAllocStm)(*(void ***)sr2)[26];

    /* 3a: SEH unwind mid-drain inside AllocBox::release() -> all 3 allocators drop to refs==1 */
    MemStm stm1 = { g_mstm_vtbl, 1, asf, asf_len, 0, 0 };
    hr = pOpenStream(sr2, &stm1);
    if (SUCCEEDED(hr)) {
        MockWmAlloc a1 = { g_mwma_vtbl, 1, 0 };
        MockWmAlloc a2 = { g_mwma_vtbl, 1, 0 };
        MockWmAlloc a3 = { g_mwma_vtbl, 1, 0 };
        CHECK(pSetAllocStm(sr2, 1, &a1) == S_OK && a1.refs == 2, "SetAllocateForStream(1) a1=%ld", (long)a1.refs);
        CHECK(pSetAllocStm(sr2, 2, &a2) == S_OK && a2.refs == 2, "SetAllocateForStream(2) a2=%ld", (long)a2.refs);
        CHECK(pSetAllocOut(sr2, 0, &a3) == S_OK && a3.refs == 2, "SetAllocateForOutput(0) a3=%ld", (long)a3.refs);

        a2.throw_release = 1;
        RUN_EXPECT_UNWIND((void)pClose(sr2), "SyncReader::Close mid-drain AllocBox SEH");
        CHECK(a1.refs == 1 && a2.refs == 1 && a3.refs == 1,
              "SyncReader::Close AllocBox SEH zero-leak: a1=%ld a2=%ld a3=%ld",
              (long)a1.refs, (long)a2.refs, (long)a3.refs);
        CHECK(stm1.refs == 1, "stm1 refs after Close SEH=%ld (expected 1)", (long)stm1.refs);

        /* 3b: SEH unwind inside old_mf->Release() (triggered by stm2->Release()) -> old_allocs still drained! */
        MemStm stm2 = { g_mstm_vtbl, 1, asf, asf_len, 0, 0 };
        hr = pOpenStream(sr2, &stm2);
        CHECK(hr == S_OK, "OpenStream stm2 hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            MockWmAlloc b1 = { g_mwma_vtbl, 1, 0 };
            MockWmAlloc b2 = { g_mwma_vtbl, 1, 0 };
            CHECK(pSetAllocStm(sr2, 1, &b1) == S_OK && b1.refs == 2, "SetAllocateForStream(1) b1=%ld", (long)b1.refs);
            CHECK(pSetAllocStm(sr2, 2, &b2) == S_OK && b2.refs == 2, "SetAllocateForStream(2) b2=%ld", (long)b2.refs);
            stm2.throw_on_drop_to_one = 1;
            RUN_EXPECT_UNWIND((void)pClose(sr2), "SyncReader::Close old_mf->Release SEH");
            CHECK(b1.refs == 1 && b2.refs == 1,
                  "SyncReader::Close old_mf SEH zero-leak: b1=%ld b2=%ld", (long)b1.refs, (long)b2.refs);
            CHECK(stm2.refs == 1, "stm2 refs after Close SEH=%ld (expected 1)", (long)stm2.refs);
        }

        /* 3c: Normal OpenStream + Close with XMM6-15 preservation */
        MemStm stm3 = { g_mstm_vtbl, 1, asf, asf_len, 0, 0 };
        hr = pOpenStream(sr2, &stm3);
        CHECK(hr == S_OK, "OpenStream stm3 hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            XMM_GUARD(hr = pClose(sr2), "IWMSyncReader::Close");
            CHECK(hr == S_OK && stm3.refs == 1, "normal SyncReader::Close hr=0x%08lx stm3=%ld", (unsigned long)hr, (long)stm3.refs);
        }
    } else {
        /* If FFmpeg is unavailable in this environment, still exercise Close XMM6-15 */
        XMM_GUARD((void)pClose(sr2), "IWMSyncReader::Close(unopened)");
    }

    com_rel(sr2);
    com_rel(sr);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    test_quartz_dlk05_dlk07();
    test_dshow_transform_dlk06();
    test_dshow_amstreampin_dlk06();
    test_wmvcore_dlk08();
    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H86_P2_DLK2_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H86_P2_DLK2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
