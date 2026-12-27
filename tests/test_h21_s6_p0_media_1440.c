/*
 * Bug Hunt 21 Slice 6 P0 Media/Audio regression tests:
 *   - H21-S6-01 (src/dshow_render.cpp): VMR7 init_surfaces7() AppCall + tt_probe_com_slots +
 *     stack-staged IID_IVMRImagePresenter7 + CallRefs pinning/cleanup on SEH unwind +
 *     removal of artificial >16384 width/height caps in check_type()/prepare().
 *   - H21-S6-02 (src/quartz.cpp): FilterGraph::try_mapper_connect() AppCall +
 *     tt_probe_com_slots + CallRefs COM ref cleanup on guest SEH/AV unwind.
 *   - H21-S6-03 (src/xaudio2_internal.h, src/xaudio2.cpp): fallible DSP buffers (FloatBuf)
 *     for Resampler::fifo, blockbuf, a, b, in, tmp, mix_buf — no std::bad_alloc abort on OOM.
 *   - H21-S6-24 (src/xaudio2_voice.cpp): SetChannelVolumes (Source/Submix/Mastering) and
 *     SubmitSourceBuffer fast-path behavior & validation parity.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <setjmp.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { void **vtbl; } ComObj;

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

/* ==================================================================
 * SEH helper for MinGW C (VEH + longjmp)
 * ================================================================== */
#define TEST_SEH_CODE 0xE06D7321u
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_want_code = TEST_SEH_CODE;
static volatile DWORD g_seh_got_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == g_seh_want_code) {
        g_seh_got_code = ep->ExceptionRecord->ExceptionCode;
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ==================================================================
 * Shared GUIDs
 * ================================================================== */
static const GUID G_IID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IClassFactory =
    { 0x00000001, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_CLSID_VideoMixingRenderer =
    { 0xb87beb7b, 0x8d29, 0x423f, { 0xae, 0x4d, 0x65, 0x82, 0xc1, 0x01, 0x75, 0xac } };
static const GUID G_CLSID_VideoMixingRenderer9 =
    { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a } };
static const GUID G_CLSID_VideoRenderer =
    { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID G_CLSID_FilterGraph =
    { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_CLSID_FilterMapper2 =
    { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
static const GUID G_CLSID_LegacyAmFilterCategory =
    { 0x083863f1, 0x70de, 0x11d0, { 0xbd, 0x40, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
static const GUID G_IID_IBaseFilter =
    { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IPin =
    { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IMemInputPin =
    { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IGraphBuilder =
    { 0x56a868a9, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_IID_IFilterMapper2 =
    { 0xb79bb0b0, 0x33c1, 0x11d1, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };
static const GUID G_IID_IVMRFilterConfig =
    { 0x9e5530c5, 0x7034, 0x48b4, { 0xbb, 0x46, 0x0b, 0x8a, 0x6e, 0xfc, 0x8e, 0x36 } };
static const GUID G_IID_IVMRFilterConfig9 =
    { 0x5a804648, 0x4f66, 0x4867, { 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8 } };
static const GUID G_IID_IVMRSurfaceAllocatorNotify7 =
    { 0xaada05a8, 0x5a4e, 0x4729, { 0xaf, 0x0b, 0xce, 0xa2, 0x7a, 0xed, 0x51, 0xe2 } };
static const GUID G_IID_IVMRImagePresenter7 =
    { 0xce704fe7, 0xe71e, 0x41fb, { 0xba, 0xa2, 0xc4, 0x40, 0x3e, 0x11, 0x82, 0xf5 } };
static const GUID G_IID_IVMRWindowlessControl =
    { 0x0eb1088c, 0x4dcd, 0x46f0, { 0x87, 0x8f, 0x39, 0xda, 0xe8, 0x6a, 0x51, 0xb7 } };
static const GUID G_MEDIATYPE_Video =
    { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID G_MEDIASUBTYPE_RGB32 =
    { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID G_FORMAT_VideoInfo =
    { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID G_GUID_NULL =
    { 0x00000000, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct {
    RECT rcSource, rcTarget;
    DWORD dwBitRate, dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} T_VIDEOINFOHEADER;

typedef struct {
    LONG cBuffers, cbBuffer, cbAlign, cbPrefix;
} T_ALLOC_PROPS;

static void make_rgb32_mt(T_AM_MEDIA_TYPE *mt, T_VIDEOINFOHEADER *vih, LONG w, LONG h)
{
    memset(mt, 0, sizeof(*mt));
    memset(vih, 0, sizeof(*vih));
    vih->rcSource.right = w; vih->rcSource.bottom = h;
    vih->rcTarget.right = w; vih->rcTarget.bottom = h;
    vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih->bmiHeader.biWidth = w;
    vih->bmiHeader.biHeight = h;
    vih->bmiHeader.biPlanes = 1;
    vih->bmiHeader.biBitCount = 32;
    vih->bmiHeader.biCompression = BI_RGB;
    vih->bmiHeader.biSizeImage = (DWORD)(w * (h < 0 ? -h : h) * 4);
    mt->majortype = G_MEDIATYPE_Video;
    mt->subtype = G_MEDIASUBTYPE_RGB32;
    mt->bFixedSizeSamples = TRUE;
    mt->lSampleSize = vih->bmiHeader.biSizeImage;
    mt->formattype = G_FORMAT_VideoInfo;
    mt->cbFormat = sizeof(*vih);
    mt->pbFormat = (BYTE *)vih;
}

static ComObj *get_first_pin(ComObj *flt)
{
    typedef HRESULT (WINAPI *enum_pins_fn)(ComObj *, ComObj **);
    typedef HRESULT (WINAPI *next_pin_fn)(ComObj *, ULONG, ComObj **, ULONG *);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);
    ComObj *ep = NULL, *pin = NULL;
    if (((enum_pins_fn)flt->vtbl[10])(flt, &ep) == S_OK && ep) {
        ULONG got = 0;
        if (((next_pin_fn)ep->vtbl[3])(ep, 1, &pin, &got) != S_OK || got != 1) pin = NULL;
        ((rel_fn)ep->vtbl[2])(ep);
    }
    return pin;
}

/* ==================================================================
 * 1. H21-S6-01: VMR7 init_surfaces7() AppCall / StackGuid / CallRefs + >16384 dims
 * ================================================================== */
typedef struct MockOutPin7 {
    void **vtbl;
    LONG refs;
} MockOutPin7;
static HRESULT WINAPI mop7_qi(MockOutPin7 *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &G_IID_IUnknown, sizeof(GUID)) == 0 || memcmp(iid, &G_IID_IPin, sizeof(GUID)) == 0)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mop7_ar(MockOutPin7 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mop7_rel(MockOutPin7 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mop7_stub(MockOutPin7 *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mop7_qdir(MockOutPin7 *s, int *dir) { (void)s; if (dir) *dir = 1; return S_OK; }
static void *kMockOutPin7Vtbl[18] = {
    (void *)mop7_qi, (void *)mop7_ar, (void *)mop7_rel,
    (void *)mop7_stub, (void *)mop7_stub, (void *)mop7_stub,
    (void *)mop7_stub, (void *)mop7_stub, (void *)mop7_stub,
    (void *)mop7_qdir, (void *)mop7_stub, (void *)mop7_stub,
    (void *)mop7_stub, (void *)mop7_stub, (void *)mop7_stub,
    (void *)mop7_stub, (void *)mop7_stub, (void *)mop7_stub
};

typedef struct MockDD7Surf MockDD7Surf;
struct MockDD7Surf {
    void **vtbl;
    LONG refs;
    MockDD7Surf *next;
    int raise_in_get_attached;
    int av_in_get_attached;
};
static HRESULT WINAPI mds_qi(MockDD7Surf *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mds_ar(MockDD7Surf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mds_rel(MockDD7Surf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mds_stub(MockDD7Surf *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mds_get_attached(MockDD7Surf *s, void *caps, MockDD7Surf **out)
{
    (void)caps;
    if (s->av_in_get_attached) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        (void)*bad;
    }
    if (s->raise_in_get_attached) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!out || !s->next) return E_FAIL;
    *out = s->next;
    InterlockedIncrement(&s->next->refs);
    return S_OK;
}
static void *kMockDD7SurfVtbl[34] = {
    (void *)mds_qi, (void *)mds_ar, (void *)mds_rel,
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub, (void *)mds_get_attached, /* slot 12 */
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub, (void *)mds_stub, (void *)mds_stub, (void *)mds_stub,
    (void *)mds_stub
};
static void *kMockDD7SurfNullSlotVtbl[34] = {
    (void *)mds_qi, (void *)mds_ar, (void *)mds_rel,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL /* slot 12 = NULL */
};

typedef struct MockVmr7Alloc {
    void **vtbl;
    LONG refs;
    int qi_pres_calls;
    int qi_pres_on_stack;
    int raise_in_alloc;
    int av_in_alloc;
    int free_calls;
    DWORD ret_bufs;
    MockDD7Surf *front;
} MockVmr7Alloc;

static HRESULT WINAPI mva7_qi(MockVmr7Alloc *s, const GUID *iid, void **out)
{
    if (iid && memcmp(iid, &G_IID_IVMRImagePresenter7, sizeof(GUID)) == 0) {
        s->qi_pres_calls++;
        if (ptr_on_current_stack(iid)) s->qi_pres_on_stack = 1;
    }
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mva7_ar(MockVmr7Alloc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mva7_rel(MockVmr7Alloc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mva7_alloc(MockVmr7Alloc *s, DWORD_PTR id, void *info, DWORD *n, void **surf)
{
    (void)id; (void)info;
    if (s->av_in_alloc) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        (void)*bad;
    }
    if (s->raise_in_alloc) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (n) *n = s->ret_bufs;
    if (surf) *surf = s->front;
    return S_OK;
}
static HRESULT WINAPI mva7_free(MockVmr7Alloc *s, DWORD_PTR id) { (void)id; s->free_calls++; return S_OK; }
static HRESULT WINAPI mva7_prep(MockVmr7Alloc *s, DWORD_PTR id, void *sf, DWORD fl) { (void)s; (void)id; (void)sf; (void)fl; return S_OK; }
static HRESULT WINAPI mva7_adv(MockVmr7Alloc *s, void *notify) { (void)s; (void)notify; return S_OK; }
static void *kMockVmr7AllocVtbl[7] = {
    (void *)mva7_qi, (void *)mva7_ar, (void *)mva7_rel,
    (void *)mva7_alloc, (void *)mva7_free, (void *)mva7_prep, (void *)mva7_adv
};

typedef struct MockSample7 {
    void **vtbl;
    LONG refs;
    BYTE *buf;
    LONG len;
} MockSample7;
static HRESULT WINAPI ms7_qi(MockSample7 *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms7_ar(MockSample7 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms7_rel(MockSample7 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms7_ptr(MockSample7 *s, BYTE **p) { *p = s->buf; return S_OK; }
static LONG WINAPI ms7_size(MockSample7 *s) { return s->len; }
static HRESULT WINAPI ms7_time(MockSample7 *s, LONGLONG *a, LONGLONG *b) { (void)s; *a = 0; *b = 100000; return S_OK; }
static HRESULT WINAPI ms7_false(MockSample7 *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ms7_ok(MockSample7 *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms7_getmt(MockSample7 *s, void **mt) { (void)s; *mt = NULL; return S_FALSE; }
static void *kMockSample7Vtbl[19] = {
    (void *)ms7_qi, (void *)ms7_ar, (void *)ms7_rel,
    (void *)ms7_ptr, (void *)ms7_size, (void *)ms7_time, (void *)ms7_ok,
    (void *)ms7_ok, (void *)ms7_ok, (void *)ms7_false, (void *)ms7_ok,
    (void *)ms7_size, (void *)ms7_ok, (void *)ms7_getmt, (void *)ms7_ok,
    (void *)ms7_false, (void *)ms7_ok, (void *)ms7_false, (void *)ms7_ok
};

static void test_h21_s6_01_vmr7_and_caps(void)
{
    typedef HRESULT (WINAPI *qi_fn)(ComObj *, const GUID *, void **);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);
    typedef HRESULT (WINAPI *set_mode_fn)(ComObj *, DWORD);
    typedef HRESULT (WINAPI *adv_alloc_fn)(ComObj *, DWORD_PTR, void *);
    typedef HRESULT (WINAPI *recv_conn_fn)(ComObj *, void *, const T_AM_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *qacc_fn)(ComObj *, const T_AM_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *disc_fn)(ComObj *);
    typedef HRESULT (WINAPI *get_alloc_fn)(ComObj *, ComObj **);
    typedef HRESULT (WINAPI *set_props_fn)(ComObj *, T_ALLOC_PROPS *, T_ALLOC_PROPS *);
    typedef HRESULT (WINAPI *recv_fn)(ComObj *, void *);
    typedef HRESULT (WINAPI *get_img_fn)(ComObj *, BYTE **);

    /* 1a & 1b: VMR7 init_surfaces7() StackGuid + AppCall + CallRefs + tt_probe_com_slots */
    ComObj *vmr7 = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_VideoMixingRenderer, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, (void **)&vmr7);
    CHECK(hr == S_OK && vmr7 != NULL, "CoCreateInstance VMR7 hr=0x%lx", hr);
    if (hr == S_OK && vmr7) {
        ComObj *cfg = NULL, *an7 = NULL;
        hr = ((qi_fn)vmr7->vtbl[0])(vmr7, &G_IID_IVMRFilterConfig, (void **)&cfg);
        CHECK(hr == S_OK && cfg != NULL, "VMR7 QI IVMRFilterConfig hr=0x%lx", hr);
        if (cfg) {
            hr = ((set_mode_fn)cfg->vtbl[8])(cfg, 4 /* VMRMode_Renderless */);
            CHECK(hr == S_OK, "VMR7 SetRenderingMode(Renderless) hr=0x%lx", hr);
            ((rel_fn)cfg->vtbl[2])(cfg);
        }
        hr = ((qi_fn)vmr7->vtbl[0])(vmr7, &G_IID_IVMRSurfaceAllocatorNotify7, (void **)&an7);
        CHECK(hr == S_OK && an7 != NULL, "VMR7 QI IVMRSurfaceAllocatorNotify7 hr=0x%lx", hr);

        MockDD7Surf back1 = { kMockDD7SurfVtbl, 1, NULL, 0, 0 };
        MockDD7Surf front = { kMockDD7SurfVtbl, 1, &back1, 0, 0 };
        MockVmr7Alloc a7 = { kMockVmr7AllocVtbl, 1, 0, 0, 0, 0, 0, 2, &front };
        if (an7) {
            hr = ((adv_alloc_fn)an7->vtbl[3])(an7, 0x1234, &a7);
            CHECK(hr == S_OK && a7.refs == 2, "AdviseSurfaceAllocator hr=0x%lx refs=%ld", hr, a7.refs);
        }

        ComObj *pin = get_first_pin(vmr7);
        CHECK(pin != NULL, "VMR7 input pin");
        if (pin) {
            MockOutPin7 outpin = { kMockOutPin7Vtbl, 1 };
            T_AM_MEDIA_TYPE mt; T_VIDEOINFOHEADER vih;
            make_rgb32_mt(&mt, &vih, 16, 16);
            hr = ((recv_conn_fn)pin->vtbl[4])(pin, &outpin, &mt);
            CHECK(hr == S_OK, "VMR7 ReceiveConnection hr=0x%lx", hr);

            ComObj *mip = NULL, *alloc = NULL;
            hr = ((qi_fn)pin->vtbl[0])(pin, &G_IID_IMemInputPin, (void **)&mip);
            CHECK(hr == S_OK && mip != NULL, "VMR7 QI IMemInputPin hr=0x%lx", hr);
            if (mip) {
                hr = ((get_alloc_fn)mip->vtbl[3])(mip, &alloc);
                CHECK(hr == S_OK && alloc != NULL, "VMR7 GetAllocator hr=0x%lx", hr);
            }
            if (alloc) {
                T_ALLOC_PROPS req = { 2, 16 * 16 * 4, 1, 0 }, act = { 0 };
                /* Normal call: verify IID_IVMRImagePresenter7 is staged on stack */
                hr = ((set_props_fn)alloc->vtbl[3])(alloc, &req, &act);
                CHECK(hr == S_OK, "VMR7 SetProperties normal hr=0x%lx", hr);
                CHECK(a7.qi_pres_calls >= 1 && a7.qi_pres_on_stack == 1,
                      "H21-S6-01 IID_IVMRImagePresenter7 staged on stack (calls=%d ok=%d)",
                      a7.qi_pres_calls, a7.qi_pres_on_stack);
                CHECK(back1.refs == 2, "VMR7 back1 AddRef'd (refs=%ld)", back1.refs);
                CHECK(a7.refs == 2, "VMR7 a7 pin balanced after normal SetProperties (refs=%ld)", a7.refs);

                /* SEH unwind inside AllocateSurface: caught + no a7_box pin leak */
                a7.raise_in_alloc = 1;
                int caught = 0;
                g_seh_want_code = TEST_SEH_CODE;
                if (setjmp(g_seh_jmp) == 0) {
                    g_seh_armed = 1;
                    (void)((set_props_fn)alloc->vtbl[3])(alloc, &req, &act);
                    g_seh_armed = 0;
                } else caught = 1;
                a7.raise_in_alloc = 0;
                CHECK(caught == 1, "H21-S6-01 SEH in AllocateSurface caught");
                CHECK(a7.refs == 2, "H21-S6-01 SEH in AllocateSurface did not leak a7 pin (refs=%ld)", a7.refs);

                /* Real hardware AV inside AllocateSurface: AppCall converts to guest SEH, not fatal abort */
                a7.av_in_alloc = 1;
                caught = 0;
                g_seh_want_code = EXCEPTION_ACCESS_VIOLATION;
                if (setjmp(g_seh_jmp) == 0) {
                    g_seh_armed = 1;
                    (void)((set_props_fn)alloc->vtbl[3])(alloc, &req, &act);
                    g_seh_armed = 0;
                } else caught = 1;
                a7.av_in_alloc = 0;
                CHECK(caught == 1, "H21-S6-01 guest AV in AllocateSurface caught (AppCall active)");
                CHECK(a7.refs == 2, "H21-S6-01 guest AV in AllocateSurface did not leak a7 pin (refs=%ld)", a7.refs);

                /* SEH unwind inside back1->GetAttachedSurface: no Surfaces7Box/back1/a7 leak */
                a7.ret_bufs = 3;
                back1.raise_in_get_attached = 1;
                LONG back1_before = back1.refs;
                req.cBuffers = 3;
                caught = 0;
                g_seh_want_code = TEST_SEH_CODE;
                if (setjmp(g_seh_jmp) == 0) {
                    g_seh_armed = 1;
                    (void)((set_props_fn)alloc->vtbl[3])(alloc, &req, &act);
                    g_seh_armed = 0;
                } else caught = 1;
                back1.raise_in_get_attached = 0;
                CHECK(caught == 1, "H21-S6-01 SEH in GetAttachedSurface caught");
                CHECK(back1.refs == back1_before,
                      "H21-S6-01 SEH in GetAttachedSurface did not leak back1 surface (before=%ld after=%ld)",
                      back1_before, back1.refs);
                CHECK(a7.refs == 2, "H21-S6-01 SEH in GetAttachedSurface did not leak a7 pin (refs=%ld)", a7.refs);

                /* Sparse/NULL GetAttachedSurface slot: tt_probe_com_slots skips safely without crash */
                MockDD7Surf bad_surf = { kMockDD7SurfNullSlotVtbl, 1, NULL, 0, 0 };
                a7.front = &bad_surf;
                a7.ret_bufs = 2;
                req.cBuffers = 2;
                hr = ((set_props_fn)alloc->vtbl[3])(alloc, &req, &act);
                CHECK(hr == S_OK, "H21-S6-01 NULL GetAttachedSurface slot handled safely hr=0x%lx", hr);
                CHECK(back1.refs == 1, "H21-S6-01 old Surfaces7Box released back1 (refs=%ld)", back1.refs);

                ((rel_fn)alloc->vtbl[2])(alloc);
            }
            if (mip) ((rel_fn)mip->vtbl[2])(mip);
            ((disc_fn)pin->vtbl[5])(pin);
            ((rel_fn)pin->vtbl[2])(pin);
        }
        if (an7) ((rel_fn)an7->vtbl[2])(an7);
        ((rel_fn)vmr7->vtbl[2])(vmr7);
        CHECK(a7.refs == 1, "VMR7 release dropped a7 (refs=%ld)", a7.refs);
        CHECK(back1.refs == 1, "VMR7 release dropped back1 (refs=%ld)", back1.refs);
    }

    /* 1c: No artificial >16384 width/height caps in VMR7, VMR9, VideoRenderer */
    const GUID *clsids[3] = { &G_CLSID_VideoMixingRenderer, &G_CLSID_VideoMixingRenderer9, &G_CLSID_VideoRenderer };
    const char *names[3] = { "VMR7", "VMR9", "VideoRenderer" };
    for (int i = 0; i < 3; i++) {
        ComObj *r = NULL;
        hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, (void **)&r);
        CHECK(hr == S_OK && r != NULL, "CoCreateInstance %s hr=0x%lx", names[i], hr);
        if (!r) continue;
        ComObj *pin = get_first_pin(r);
        CHECK(pin != NULL, "%s pin", names[i]);
        if (pin) {
            T_AM_MEDIA_TYPE mt; T_VIDEOINFOHEADER vih;
            make_rgb32_mt(&mt, &vih, 20000, 2);
            hr = ((qacc_fn)pin->vtbl[11])(pin, &mt);
            CHECK(hr == S_OK, "H21-S6-01 %s QueryAccept(20000x2) hr=0x%lx (want S_OK, no 16384 cap)", names[i], hr);

            /* Overflowing dimensions must still be rejected cleanly */
            make_rgb32_mt(&mt, &vih, 0x40000001, 0x40000001);
            /* On 64-bit, 0x40000001^2 * 4 fits uint64, test exact negative/INT_MIN invalid dims */
            vih.bmiHeader.biHeight = INT32_MIN;
            hr = ((qacc_fn)pin->vtbl[11])(pin, &mt);
            CHECK(hr == S_FALSE, "H21-S6-01 %s QueryAccept(INT32_MIN) rejected hr=0x%lx", names[i], hr);

            /* Deliver a real 20000x2 RGB32 frame into VMR7 windowless and verify prepare() didn't drop it */
            if (i == 0) {
                ComObj *cfg = NULL, *wl = NULL, *mip = NULL;
                if (((qi_fn)r->vtbl[0])(r, &G_IID_IVMRFilterConfig, (void **)&cfg) == S_OK && cfg) {
                    ((set_mode_fn)cfg->vtbl[8])(cfg, 2 /* VMRMode_Windowless */);
                    ((rel_fn)cfg->vtbl[2])(cfg);
                }
                make_rgb32_mt(&mt, &vih, 20000, 2);
                MockOutPin7 outpin = { kMockOutPin7Vtbl, 1 };
                hr = ((recv_conn_fn)pin->vtbl[4])(pin, &outpin, &mt);
                CHECK(hr == S_OK, "H21-S6-01 VMR7 ReceiveConnection(20000x2) hr=0x%lx", hr);
                if (hr == S_OK && ((qi_fn)pin->vtbl[0])(pin, &G_IID_IMemInputPin, (void **)&mip) == S_OK && mip) {
                    size_t bytes = 20000u * 2u * 4u;
                    BYTE *pix = (BYTE *)calloc(1, bytes);
                    if (pix) {
                        pix[0] = 0x12; pix[1] = 0x34; pix[2] = 0x56; pix[3] = 0xFF;
                        MockSample7 smp = { kMockSample7Vtbl, 1, pix, (LONG)bytes };
                        typedef HRESULT (WINAPI *run_fn)(ComObj *, LONGLONG);
                        ((run_fn)r->vtbl[6])(r, 0);
                        hr = ((recv_fn)mip->vtbl[6])(mip, &smp);
                        CHECK(hr == S_OK, "H21-S6-01 VMR7 Receive(20000x2) hr=0x%lx", hr);
                        if (((qi_fn)r->vtbl[0])(r, &G_IID_IVMRWindowlessControl, (void **)&wl) == S_OK && wl) {
                            BYTE *dib = NULL;
                            hr = ((get_img_fn)wl->vtbl[13])(wl, &dib);
                            CHECK(hr == S_OK && dib != NULL, "H21-S6-01 VMR7 GetCurrentImage(20000x2) hr=0x%lx", hr);
                            if (dib) {
                                BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)dib;
                                CHECK(bh->biWidth == 20000 && bh->biHeight == 2,
                                      "H21-S6-01 VMR7 DIB dims %ldx%ld (want 20000x2)", bh->biWidth, bh->biHeight);
                                CoTaskMemFree(dib);
                            }
                            ((rel_fn)wl->vtbl[2])(wl);
                        }
                        typedef HRESULT (WINAPI *stop_fn)(ComObj *);
                        ((stop_fn)r->vtbl[4])(r);
                        free(pix);
                    }
                    ((rel_fn)mip->vtbl[2])(mip);
                }
                ((disc_fn)pin->vtbl[5])(pin);
            }
            ((rel_fn)pin->vtbl[2])(pin);
        }
        ((rel_fn)r->vtbl[2])(r);
    }
}

/* ==================================================================
 * 2. H21-S6-02: FilterGraph::try_mapper_connect() AppCall + probes + CallRefs
 * ================================================================== */
static const GUID G_CLSID_H21MapperTest =
    { 0x71a2b3c4, 0x5d6e, 0x4f80, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x21 } };
static const GUID G_MT_H21_CUSTOM =
    { 0x71a2b3c4, 0x5d6e, 0x4f81, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x21 } };
static const GUID G_SUB_H21_CUSTOM =
    { 0x71a2b3c4, 0x5d6e, 0x4f82, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x21 } };

typedef struct MPin MPin;
typedef struct MFilter MFilter;

static MPin *g_allowed_mid_in = NULL;

struct MPin {
    void **vtbl;
    LONG refs;
    MFilter *flt;
    int dir; /* 0 = input, 1 = output */
    MPin *peer;
    int reject_direct;
    int raise_in_connect;
    int av_in_connect;
};
struct MFilter {
    void **vtbl;
    LONG refs;
    GUID clsid;
    MPin *in_pin;
    MPin *out_pin;
    int raise_in_get_clsid;
    int av_in_get_clsid;
};

typedef struct MEnumMt {
    void **vtbl;
    LONG refs;
    int idx;
} MEnumMt;

static HRESULT WINAPI memt_qi(MEnumMt *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI memt_ar(MEnumMt *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI memt_rel(MEnumMt *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI memt_next(MEnumMt *s, ULONG c, T_AM_MEDIA_TYPE **out, ULONG *got)
{
    if (got) *got = 0;
    if (!c || s->idx > 0) return S_FALSE;
    T_AM_MEDIA_TYPE *mt = (T_AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof(*mt));
    if (!mt) return E_OUTOFMEMORY;
    memset(mt, 0, sizeof(*mt));
    mt->majortype = G_MT_H21_CUSTOM;
    mt->subtype = G_SUB_H21_CUSTOM;
    out[0] = mt;
    if (got) *got = 1;
    s->idx = 1;
    return c == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI memt_skip(MEnumMt *s, ULONG c) { s->idx += (int)c; return S_OK; }
static HRESULT WINAPI memt_reset(MEnumMt *s) { s->idx = 0; return S_OK; }
static HRESULT WINAPI memt_clone(MEnumMt *s, void **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }
static void *kMEnumMtVtbl[7] = {
    (void *)memt_qi, (void *)memt_ar, (void *)memt_rel,
    (void *)memt_next, (void *)memt_skip, (void *)memt_reset, (void *)memt_clone
};

typedef struct MEnumPins {
    void **vtbl;
    LONG refs;
    MFilter *flt;
    int idx;
} MEnumPins;
static HRESULT WINAPI mep_qi(MEnumPins *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mep_ar(MEnumPins *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mep_rel(MEnumPins *s)
{
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI mep_next(MEnumPins *s, ULONG c, MPin **out, ULONG *got)
{
    MPin *pins[2];
    int n = 0;
    if (s->flt->in_pin) pins[n++] = s->flt->in_pin;
    if (s->flt->out_pin) pins[n++] = s->flt->out_pin;
    ULONG cnt = 0;
    while (cnt < c && s->idx < n) {
        out[cnt] = pins[s->idx++];
        InterlockedIncrement(&out[cnt]->refs);
        cnt++;
    }
    if (got) *got = cnt;
    return cnt == c ? S_OK : S_FALSE;
}
static HRESULT WINAPI mep_skip(MEnumPins *s, ULONG c) { s->idx += (int)c; return S_OK; }
static HRESULT WINAPI mep_reset(MEnumPins *s) { s->idx = 0; return S_OK; }
static HRESULT WINAPI mep_clone(MEnumPins *s, void **out) { (void)s; if (out) *out = NULL; return E_NOTIMPL; }
static void *kMEnumPinsVtbl[7] = {
    (void *)mep_qi, (void *)mep_ar, (void *)mep_rel,
    (void *)mep_next, (void *)mep_skip, (void *)mep_reset, (void *)mep_clone
};

static HRESULT WINAPI mp_qi(MPin *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &G_IID_IUnknown, sizeof(GUID)) == 0 || memcmp(iid, &G_IID_IPin, sizeof(GUID)) == 0)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_ar(MPin *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mp_rel(MPin *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mp_connect(MPin *s, MPin *recv, const T_AM_MEDIA_TYPE *mt)
{
    (void)mt;
    if (s->av_in_connect) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        (void)*bad;
    }
    if (s->raise_in_connect) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (s->reject_direct && recv != g_allowed_mid_in)
        return (HRESULT)0x80040207u; /* VFW_E_NO_ACCEPTABLE_TYPES */
    typedef HRESULT (WINAPI *rc_fn)(void *, void *, const T_AM_MEDIA_TYPE *);
    T_AM_MEDIA_TYPE tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.majortype = G_MT_H21_CUSTOM;
    tmp.subtype = G_SUB_H21_CUSTOM;
    HRESULT hr = ((rc_fn)recv->vtbl[4])(recv, s, &tmp);
    if (hr >= 0) { s->peer = recv; InterlockedIncrement(&recv->refs); }
    return hr;
}
static HRESULT WINAPI mp_recv_conn(MPin *s, MPin *conn, const T_AM_MEDIA_TYPE *mt)
{
    (void)mt;
    if (s->peer) return (HRESULT)0x80040204u;
    s->peer = conn;
    InterlockedIncrement(&conn->refs);
    return S_OK;
}
static HRESULT WINAPI mp_disc(MPin *s)
{
    if (s->peer) { MPin *p = s->peer; s->peer = NULL; mp_rel(p); }
    return S_OK;
}
static HRESULT WINAPI mp_conn_to(MPin *s, MPin **out)
{
    if (!out) return E_POINTER;
    *out = s->peer;
    if (s->peer) { InterlockedIncrement(&s->peer->refs); return S_OK; }
    return (HRESULT)0x80040209u;
}
static HRESULT WINAPI mp_conn_mt(MPin *s, T_AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return (HRESULT)0x80040209u; }
typedef struct { void *pFilter; int dir; WCHAR achName[128]; } T_PIN_INFO;
static HRESULT WINAPI mp_qinfo(MPin *s, T_PIN_INFO *pi)
{
    memset(pi, 0, sizeof(*pi));
    pi->pFilter = s->flt;
    if (s->flt) InterlockedIncrement(&s->flt->refs);
    pi->dir = s->dir;
    return S_OK;
}
static HRESULT WINAPI mp_qdir(MPin *s, int *dir) { *dir = s->dir; return S_OK; }
static HRESULT WINAPI mp_qid(MPin *s, WCHAR **id)
{
    WCHAR *w = (WCHAR *)CoTaskMemAlloc(8);
    if (!w) return E_OUTOFMEMORY;
    w[0] = s->dir ? L'O' : L'I'; w[1] = 0;
    *id = w;
    return S_OK;
}
static HRESULT WINAPI mp_qacc(MPin *s, const T_AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI mp_enum_mt(MPin *s, MEnumMt **out)
{
    (void)s;
    MEnumMt *e = (MEnumMt *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->vtbl = kMEnumMtVtbl; e->refs = 1;
    *out = e;
    return S_OK;
}
static HRESULT WINAPI mp_stub(MPin *s) { (void)s; return E_NOTIMPL; }
static void *kMPinVtbl[18] = {
    (void *)mp_qi, (void *)mp_ar, (void *)mp_rel,
    (void *)mp_connect, (void *)mp_recv_conn, (void *)mp_disc,
    (void *)mp_conn_to, (void *)mp_conn_mt, (void *)mp_qinfo,
    (void *)mp_qdir, (void *)mp_qid, (void *)mp_qacc,
    (void *)mp_enum_mt, (void *)mp_stub, (void *)mp_stub,
    (void *)mp_stub, (void *)mp_stub, (void *)mp_stub
};

static HRESULT WINAPI mf_qi(MFilter *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &G_IID_IUnknown, sizeof(GUID)) == 0 || memcmp(iid, &G_IID_IBaseFilter, sizeof(GUID)) == 0)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mf_ar(MFilter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mf_rel(MFilter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mf_get_clsid(MFilter *s, GUID *g)
{
    if (s->av_in_get_clsid) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        (void)*bad;
    }
    if (s->raise_in_get_clsid) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (g) *g = s->clsid;
    return S_OK;
}
static HRESULT WINAPI mf_ok(MFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI mf_state(MFilter *s, DWORD ms, int *st) { (void)s; (void)ms; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mf_enum_pins(MFilter *s, MEnumPins **out)
{
    MEnumPins *e = (MEnumPins *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->vtbl = kMEnumPinsVtbl; e->refs = 1; e->flt = s;
    *out = e;
    return S_OK;
}
static HRESULT WINAPI mf_find_pin(MFilter *s, const WCHAR *id, MPin **out) { (void)s; (void)id; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mf_qinfo(MFilter *s, void *fi) { (void)s; memset(fi, 0, 256 + sizeof(void *)); return S_OK; }
static HRESULT WINAPI mf_join(MFilter *s, void *g, const WCHAR *nm) { (void)s; (void)g; (void)nm; return S_OK; }
static HRESULT WINAPI mf_qvend(MFilter *s, WCHAR **v) { (void)s; if (v) *v = NULL; return E_NOTIMPL; }
static void *kMFilterVtbl[15] = {
    (void *)mf_qi, (void *)mf_ar, (void *)mf_rel,
    (void *)mf_get_clsid, (void *)mf_ok, (void *)mf_ok, (void *)mf_ok,
    (void *)mf_state, (void *)mf_ok, (void *)mf_ok,
    (void *)mf_enum_pins, (void *)mf_find_pin, (void *)mf_qinfo,
    (void *)mf_join, (void *)mf_qvend
};

static MFilter *g_cf_target = NULL;
typedef struct MCF { void **vtbl; LONG refs; } MCF;
static HRESULT WINAPI mcf_qi(MCF *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && (memcmp(iid, &G_IID_IUnknown, sizeof(GUID)) == 0 || memcmp(iid, &G_IID_IClassFactory, sizeof(GUID)) == 0)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(MCF *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mcf_rel(MCF *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mcf_create(MCF *s, IUnknown *outer, const GUID *iid, void **out)
{
    (void)s;
    if (outer || !g_cf_target) return CLASS_E_NOAGGREGATION;
    return mf_qi(g_cf_target, iid, out);
}
static HRESULT WINAPI mcf_lock(MCF *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *kMCFVtbl[5] = { (void *)mcf_qi, (void *)mcf_ar, (void *)mcf_rel, (void *)mcf_create, (void *)mcf_lock };

/* REGFILTER2 (version 1) for IFilterMapper2::RegisterFilter */
typedef struct { const GUID *clsMajorType; const GUID *clsMinorType; } T_REGPINTYPES;
typedef struct {
    WCHAR *strName; BOOL bRendered; BOOL bOutput; BOOL bZero; BOOL bMany;
    const GUID *clsConnectsToFilter; const WCHAR *strConnectsToPin;
    UINT nMediaTypes; const T_REGPINTYPES *lpMediaType;
} T_REGFILTERPINS;
typedef struct {
    DWORD dwVersion; DWORD dwMerit;
    ULONG cPins; const T_REGFILTERPINS *rgPins;
} T_REGFILTER2;

static void test_h21_s6_02_try_mapper_connect(void)
{
    typedef HRESULT (WINAPI *reg_fn)(ComObj *, const GUID *, const WCHAR *, void **, const GUID *, const WCHAR *, const void *);
    typedef HRESULT (WINAPI *unreg_fn)(ComObj *, const GUID *, const WCHAR *, const GUID *);
    typedef HRESULT (WINAPI *addf_fn)(ComObj *, void *, const WCHAR *);
    typedef HRESULT (WINAPI *conn_fn)(ComObj *, void *, void *);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);

    ComObj *fm2 = NULL;
    HRESULT hr = CoCreateInstance(&G_CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &G_IID_IFilterMapper2, (void **)&fm2);
    CHECK(hr == S_OK && fm2 != NULL, "CoCreateInstance FilterMapper2 hr=0x%lx", hr);
    if (!fm2) return;

    T_REGPINTYPES pt = { &G_MT_H21_CUSTOM, &G_SUB_H21_CUSTOM };
    T_REGFILTERPINS rpins[2];
    memset(rpins, 0, sizeof(rpins));
    rpins[0].strName = (WCHAR *)L"In"; rpins[0].bOutput = FALSE; rpins[0].nMediaTypes = 1; rpins[0].lpMediaType = &pt;
    rpins[1].strName = (WCHAR *)L"Out"; rpins[1].bOutput = TRUE; rpins[1].nMediaTypes = 1; rpins[1].lpMediaType = &pt;
    T_REGFILTER2 rf2 = { 1, 0x00800000u /* MERIT_PREFERRED */, 2, rpins };

    hr = ((reg_fn)fm2->vtbl[5])(fm2, &G_CLSID_H21MapperTest, L"H21MapperTest", NULL, &G_CLSID_LegacyAmFilterCategory, NULL, &rf2);
    CHECK(hr == S_OK, "IFilterMapper2::RegisterFilter hr=0x%lx", hr);

    MCF cf = { kMCFVtbl, 1 };
    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&G_CLSID_H21MapperTest, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=0x%lx", hr);

    /* Case A: SEH unwind in f->GetClassID -> must catch & release f without leaking refs */
    {
        MFilter mid = { kMFilterVtbl, 1, G_CLSID_H21MapperTest, NULL, NULL, 1, 0 };
        MPin mid_in = { kMPinVtbl, 1, &mid, 0, NULL, 0, 0, 0 };
        MPin mid_out = { kMPinVtbl, 1, &mid, 1, NULL, 0, 0, 0 };
        mid.in_pin = &mid_in; mid.out_pin = &mid_out;
        g_cf_target = &mid;
        g_allowed_mid_in = &mid_in;

        MFilter src = { kMFilterVtbl, 1, G_GUID_NULL, NULL, NULL, 0, 0 };
        MPin src_out = { kMPinVtbl, 1, &src, 1, NULL, 1, 0, 0 };
        src.out_pin = &src_out;
        MFilter snk = { kMFilterVtbl, 1, G_GUID_NULL, NULL, NULL, 0, 0 };
        MPin snk_in = { kMPinVtbl, 1, &snk, 0, NULL, 0, 0, 0 };
        snk.in_pin = &snk_in;

        ComObj *gb = NULL;
        hr = CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGraphBuilder, (void **)&gb);
        CHECK(hr == S_OK && gb != NULL, "CoCreateInstance FilterGraph hr=0x%lx", hr);
        if (gb) {
            ((addf_fn)gb->vtbl[3])(gb, &src, L"Src");
            ((addf_fn)gb->vtbl[3])(gb, &snk, L"Snk");
            int caught = 0;
            g_seh_want_code = TEST_SEH_CODE;
            if (setjmp(g_seh_jmp) == 0) {
                g_seh_armed = 1;
                (void)((conn_fn)gb->vtbl[11])(gb, &src_out, &snk_in);
                g_seh_armed = 0;
            } else caught = 1;
            CHECK(caught == 1, "H21-S6-02 SEH in mid->GetClassID caught");
            ((rel_fn)gb->vtbl[2])(gb);
            CHECK(mid.refs == 1, "H21-S6-02 SEH in mid->GetClassID did not leak mid filter (refs=%ld)", mid.refs);
        }
    }

    /* Case B: SEH unwind in o->Connect(in, NULL) -> must catch & release outs pins + mid cleanly */
    {
        MFilter mid = { kMFilterVtbl, 1, G_CLSID_H21MapperTest, NULL, NULL, 0, 0 };
        MPin mid_in = { kMPinVtbl, 1, &mid, 0, NULL, 0, 0, 0 };
        MPin mid_out = { kMPinVtbl, 1, &mid, 1, NULL, 0, 1, 0 };
        mid.in_pin = &mid_in; mid.out_pin = &mid_out;
        g_cf_target = &mid;
        g_allowed_mid_in = &mid_in;

        MFilter src = { kMFilterVtbl, 1, G_GUID_NULL, NULL, NULL, 0, 0 };
        MPin src_out = { kMPinVtbl, 1, &src, 1, NULL, 1, 0, 0 };
        src.out_pin = &src_out;
        MFilter snk = { kMFilterVtbl, 1, G_GUID_NULL, NULL, NULL, 0, 0 };
        MPin snk_in = { kMPinVtbl, 1, &snk, 0, NULL, 0, 0, 0 };
        snk.in_pin = &snk_in;

        ComObj *gb = NULL;
        hr = CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGraphBuilder, (void **)&gb);
        if (hr == S_OK && gb) {
            ((addf_fn)gb->vtbl[3])(gb, &src, L"Src");
            ((addf_fn)gb->vtbl[3])(gb, &snk, L"Snk");
            int caught = 0;
            g_seh_want_code = TEST_SEH_CODE;
            if (setjmp(g_seh_jmp) == 0) {
                g_seh_armed = 1;
                (void)((conn_fn)gb->vtbl[11])(gb, &src_out, &snk_in);
                g_seh_armed = 0;
            } else caught = 1;
            CHECK(caught == 1, "H21-S6-02 SEH in mid_out->Connect caught");
            ((rel_fn)gb->vtbl[2])(gb);
            mp_disc(&src_out); mp_disc(&mid_in);
            CHECK(mid_out.refs == 1, "H21-S6-02 SEH in mid_out->Connect did not leak mid_out pin (refs=%ld)", mid_out.refs);
            CHECK(mid.refs == 1, "H21-S6-02 SEH in mid_out->Connect did not leak mid filter (refs=%ld)", mid.refs);
        }
    }

    /* Case C: Real hardware AV in o->Connect(in, NULL) -> AppCall catches as guest AV (no host fatal abort) */
    {
        MFilter mid = { kMFilterVtbl, 1, G_CLSID_H21MapperTest, NULL, NULL, 0, 0 };
        MPin mid_in = { kMPinVtbl, 1, &mid, 0, NULL, 0, 0, 0 };
        MPin mid_out = { kMPinVtbl, 1, &mid, 1, NULL, 0, 0, 1 };
        mid.in_pin = &mid_in; mid.out_pin = &mid_out;
        g_cf_target = &mid;
        g_allowed_mid_in = &mid_in;

        MFilter src = { kMFilterVtbl, 1, G_GUID_NULL, NULL, NULL, 0, 0 };
        MPin src_out = { kMPinVtbl, 1, &src, 1, NULL, 1, 0, 0 };
        src.out_pin = &src_out;
        MFilter snk = { kMFilterVtbl, 1, G_GUID_NULL, NULL, NULL, 0, 0 };
        MPin snk_in = { kMPinVtbl, 1, &snk, 0, NULL, 0, 0, 0 };
        snk.in_pin = &snk_in;

        ComObj *gb = NULL;
        hr = CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGraphBuilder, (void **)&gb);
        if (hr == S_OK && gb) {
            ((addf_fn)gb->vtbl[3])(gb, &src, L"Src");
            ((addf_fn)gb->vtbl[3])(gb, &snk, L"Snk");
            int caught = 0;
            g_seh_want_code = EXCEPTION_ACCESS_VIOLATION;
            if (setjmp(g_seh_jmp) == 0) {
                g_seh_armed = 1;
                (void)((conn_fn)gb->vtbl[11])(gb, &src_out, &snk_in);
                g_seh_armed = 0;
            } else caught = 1;
            CHECK(caught == 1, "H21-S6-02 guest AV in mid_out->Connect caught (AppCall active)");
            ((rel_fn)gb->vtbl[2])(gb);
            mp_disc(&src_out); mp_disc(&mid_in);
            CHECK(mid_out.refs == 1, "H21-S6-02 guest AV in mid_out->Connect did not leak mid_out (refs=%ld)", mid_out.refs);
            CHECK(mid.refs == 1, "H21-S6-02 guest AV in mid_out->Connect did not leak mid (refs=%ld)", mid.refs);
        }
    }

    g_cf_target = NULL;
    g_allowed_mid_in = NULL;
    if (reg_cookie) CoRevokeClassObject(reg_cookie);
    ((unreg_fn)fm2->vtbl[4])(fm2, &G_CLSID_LegacyAmFilterCategory, NULL, &G_CLSID_H21MapperTest);
    ((rel_fn)fm2->vtbl[2])(fm2);
}

/* ==================================================================
 * 3 & 4. H21-S6-03 (XAudio2 fallible DSP buffers) & H21-S6-24 (SetChannelVolumes / SubmitSourceBuffer)
 * ================================================================== */
#pragma pack(push, 1)
typedef struct {
    UINT32 Flags, AudioBytes;
    const BYTE *pAudioData;
    UINT32 PlayBegin, PlayLength, LoopBegin, LoopLength, LoopCount;
    void *pContext;
} T_XA2_BUF;

typedef struct {
    UINT32 Flags;
    ComObj *pOutputVoice;
} T_XA2_SEND_DESC;
typedef struct {
    UINT32 SendCount;
    T_XA2_SEND_DESC *pSends;
} T_XA2_VOICE_SENDS;
#pragma pack(pop)

typedef struct MockEngCb {
    void **vtbl;
    HANDLE pass_ev;
    volatile LONG passes;
} MockEngCb;
static void WINAPI mec_start(MockEngCb *s) { (void)s; }
static void WINAPI mec_end(MockEngCb *s)
{
    if (InterlockedIncrement(&s->passes) >= 3 && s->pass_ev) SetEvent(s->pass_ev);
}
static void WINAPI mec_err(MockEngCb *s, HRESULT hr) { (void)s; (void)hr; }
static void *kMockEngCbVtbl[3] = { (void *)mec_start, (void *)mec_end, (void *)mec_err };

typedef struct MockVoiceCb {
    void **vtbl;
    HANDLE buf_end_ev;
    volatile LONG ended;
} MockVoiceCb;
static void WINAPI mvc_v1(MockVoiceCb *s, UINT32 a) { (void)s; (void)a; }
static void WINAPI mvc_v0(MockVoiceCb *s) { (void)s; }
static void WINAPI mvc_p(MockVoiceCb *s, void *ctx) { (void)s; (void)ctx; }
static void WINAPI mvc_buf_end(MockVoiceCb *s, void *ctx)
{
    (void)ctx;
    InterlockedIncrement(&s->ended);
    if (s->buf_end_ev) SetEvent(s->buf_end_ev);
}
static void WINAPI mvc_err(MockVoiceCb *s, void *ctx, HRESULT hr) { (void)s; (void)ctx; (void)hr; }
static void *kMockVoiceCbVtbl[7] = {
    (void *)mvc_v1, (void *)mvc_v0, (void *)mvc_v0,
    (void *)mvc_p, (void *)mvc_buf_end, (void *)mvc_p, (void *)mvc_err
};

static void test_h21_s6_03_24_xaudio2(int run_oom)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "LoadLibrary xaudio2_9.dll");
    if (!xa) return;

    typedef HRESULT (WINAPI *xac_fn)(ComObj **, UINT32, UINT32);
    typedef HRESULT (WINAPI *reg_cb_fn)(ComObj *, void *);
    typedef void (WINAPI *unreg_cb_fn)(ComObj *, void *);
    typedef HRESULT (WINAPI *cmv_fn)(ComObj *, ComObj **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
    typedef HRESULT (WINAPI *csv_fn)(ComObj *, ComObj **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    typedef HRESULT (WINAPI *csub_fn)(ComObj *, ComObj **, UINT32, UINT32, UINT32, UINT32, const void *, const void *);
    typedef HRESULT (WINAPI *commit_fn)(ComObj *, UINT32);
    typedef HRESULT (WINAPI *set_chv_fn)(ComObj *, UINT32, const float *, UINT32);
    typedef void (WINAPI *get_chv_fn)(ComObj *, UINT32, float *);
    typedef HRESULT (WINAPI *start_fn)(ComObj *, UINT32, UINT32);
    typedef HRESULT (WINAPI *stop_fn)(ComObj *, UINT32, UINT32);
    typedef HRESULT (WINAPI *submit_fn)(ComObj *, const T_XA2_BUF *, const void *);
    typedef HRESULT (WINAPI *set_ratio_fn)(ComObj *, float, UINT32);
    typedef void (WINAPI *destroy_fn)(ComObj *);
    typedef ULONG (WINAPI *rel_fn)(ComObj *);

    xac_fn pXAudio2Create = (xac_fn)(void *)GetProcAddress(xa, "XAudio2Create");
    CHECK(pXAudio2Create != NULL, "GetProcAddress XAudio2Create");
    if (!pXAudio2Create) return;

    ComObj *eng = NULL;
    HRESULT hr = pXAudio2Create(&eng, 0, 1);
    CHECK(hr == S_OK && eng != NULL, "XAudio2Create hr=0x%lx", hr);
    if (!eng) return;

    ComObj *mv = NULL, *sub = NULL, *sv = NULL;
    hr = ((cmv_fn)eng->vtbl[7])(eng, &mv, 2, 48000, 0, NULL, NULL, 6);
    CHECK(hr == S_OK && mv != NULL, "CreateMasteringVoice hr=0x%lx", hr);

    /* Submix at 44100 Hz -> 48000 Hz master exercises submix Resampler + mix_buf */
    hr = ((csub_fn)eng->vtbl[6])(eng, &sub, 2, 44100, 0, 0, NULL, NULL);
    CHECK(hr == S_OK && sub != NULL, "CreateSubmixVoice hr=0x%lx", hr);

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 44100 * 4;

    MockVoiceCb vcb = { kMockVoiceCbVtbl, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    T_XA2_SEND_DESC sdesc = { 0, sub };
    T_XA2_VOICE_SENDS sends = { 1, &sdesc };
    hr = ((csv_fn)eng->vtbl[5])(eng, &sv, &wf, 0, 2.0f, &vcb, sub ? &sends : NULL, NULL);
    CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice PCM hr=0x%lx", hr);

    /* H21-S6-24: SetChannelVolumes on Source, Submix, Mastering + SubmitSourceBuffer validation */
    ComObj *voices[3] = { sv, sub, mv };
    for (int vi = 0; vi < 3; vi++) {
        if (!voices[vi]) continue;
        float okv[2] = { 0.25f, 0.75f }, gotv[2] = { 0, 0 };
        float nanv[2] = { NAN, 1.0f };
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 2, NULL, 0) == (HRESULT)0x88960001u, "SetChannelVolumes(NULL)");
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 0, okv, 0) == (HRESULT)0x88960001u, "SetChannelVolumes(0)");
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 65, okv, 0) == (HRESULT)0x88960001u, "SetChannelVolumes(65)");
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 1, okv, 0) == (HRESULT)0x88960001u, "SetChannelVolumes(wrong ch)");
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 2, nanv, 0) == (HRESULT)0x88960001u, "SetChannelVolumes(NaN)");
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 2, okv, 0) == S_OK, "SetChannelVolumes(valid)");
        ((get_chv_fn)voices[vi]->vtbl[15])(voices[vi], 2, gotv);
        CHECK(fabsf(gotv[0] - 0.25f) < 1e-5f && fabsf(gotv[1] - 0.75f) < 1e-5f, "GetChannelVolumes matched");

        float defv[2] = { 0.5f, 0.4f };
        CHECK(((set_chv_fn)voices[vi]->vtbl[14])(voices[vi], 2, defv, 7) == S_OK, "SetChannelVolumes(deferred)");
    }
    CHECK(((commit_fn)eng->vtbl[10])(eng, 7) == S_OK, "CommitChanges(7)");
    if (sv) {
        float gotv[2] = { 0, 0 };
        ((get_chv_fn)sv->vtbl[15])(sv, 2, gotv);
        CHECK(fabsf(gotv[0] - 0.5f) < 1e-5f && fabsf(gotv[1] - 0.4f) < 1e-5f, "SetChannelVolumes deferred committed");

        /* SubmitSourceBuffer validation + normal playback through submix resampler */
        CHECK(((submit_fn)sv->vtbl[21])(sv, NULL, NULL) == (HRESULT)0x88960001u, "SubmitSourceBuffer(NULL)");
        int16_t pcm[441 * 2];
        memset(pcm, 0, sizeof(pcm));
        T_XA2_BUF xb;
        memset(&xb, 0, sizeof(xb));
        xb.AudioBytes = 3; /* misaligned for nBlockAlign=4 */
        xb.pAudioData = (const BYTE *)pcm;
        CHECK(((submit_fn)sv->vtbl[21])(sv, &xb, NULL) == (HRESULT)0x88960001u, "SubmitSourceBuffer(unaligned)");
        xb.AudioBytes = sizeof(pcm);
        xb.Flags = 0x0040 /* XAUDIO2_END_OF_STREAM */;
        CHECK(((submit_fn)sv->vtbl[21])(sv, &xb, NULL) == S_OK, "SubmitSourceBuffer(valid)");
        CHECK(((start_fn)sv->vtbl[19])(sv, 0, 0) == S_OK, "Start PCM voice");
        DWORD wr = WaitForSingleObject(vcb.buf_end_ev, 3000);
        CHECK(wr == WAIT_OBJECT_0 && vcb.ended >= 1, "PCM+Submix resample completed (wr=%lu ended=%ld)", wr, vcb.ended);
        ((stop_fn)sv->vtbl[20])(sv, 0, 0);
        ((destroy_fn)sv->vtbl[18])(sv);
        sv = NULL;
    }
    CloseHandle(vcb.buf_end_ev);

    /* H21-S6-03: DSP OOM test — 64ch 200kHz source at ratio 1024.0 needs ~524 MB in Resampler::fifo;
     * exhaust VA leaving ~64 MB headroom so DSP realloc fails cleanly and outputs silence (no abort!). */
    if (run_oom && mv) {
        WAVEFORMATEX hwf;
        memset(&hwf, 0, sizeof(hwf));
        hwf.wFormatTag = WAVE_FORMAT_PCM;
        hwf.nChannels = 64;
        hwf.nSamplesPerSec = 200000;
        hwf.wBitsPerSample = 16;
        hwf.nBlockAlign = 64 * 2;
        hwf.nAvgBytesPerSec = 200000 * 64 * 2;

        ComObj *hv = NULL;
        hr = ((csv_fn)eng->vtbl[5])(eng, &hv, &hwf, 0, 1024.0f, NULL, NULL, NULL);
        CHECK(hr == S_OK && hv != NULL, "CreateSourceVoice 64ch 200kHz hr=0x%lx", hr);
        if (hv) {
            BYTE *zero_pcm = (BYTE *)calloc(4096, 128);
            CHECK(zero_pcm != NULL, "alloc zero_pcm");
            if (zero_pcm) {
                T_XA2_BUF xb;
                memset(&xb, 0, sizeof(xb));
                xb.AudioBytes = 4096 * 128;
                xb.pAudioData = zero_pcm;
                xb.LoopCount = 255 /* XAUDIO2_LOOP_INFINITE */;
                CHECK(((submit_fn)hv->vtbl[21])(hv, &xb, NULL) == S_OK, "Submit 64ch buffer");
                CHECK(((set_ratio_fn)hv->vtbl[26])(hv, 1024.0f, 0) == S_OK, "SetFrequencyRatio(1024.0)");

                /* Reserve 8 MiB cushion, then drain VA down to 1 MiB under prlimit --as
                 * so the ~524 MiB Resampler::fifo allocation hits real OOM while small allocs succeed. */
                void *cushion = VirtualAlloc(NULL, 8u << 20, MEM_RESERVE, PAGE_NOACCESS);
                static void *held[4096];
                size_t nheld = 0;
                for (size_t mb = (sizeof(void *) == 8 ? 1024u : 64u); mb >= 1u; mb >>= 1) {
                    while (nheld < sizeof(held) / sizeof(held[0]) &&
                           (held[nheld] = VirtualAlloc(NULL, mb << 20, MEM_RESERVE, PAGE_NOACCESS))) {
                        nheld++;
                    }
                }
                if (cushion) VirtualFree(cushion, 0, MEM_RELEASE);

                MockEngCb ecb = { kMockEngCbVtbl, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
                ((reg_cb_fn)eng->vtbl[3])(eng, &ecb);
                ((start_fn)hv->vtbl[19])(hv, 0, 0);
                DWORD wr = WaitForSingleObject(ecb.pass_ev, 3000);
                ((stop_fn)hv->vtbl[20])(hv, 0, 0);
                ((unreg_cb_fn)eng->vtbl[4])(eng, &ecb);
                CloseHandle(ecb.pass_ev);

                while (nheld > 0) VirtualFree(held[--nheld], 0, MEM_RELEASE);

                CHECK(wr == WAIT_OBJECT_0 && ecb.passes >= 3,
                      "H21-S6-03 DSP survived OOM without abort (wr=%lu passes=%ld)", wr, ecb.passes);
                ((destroy_fn)hv->vtbl[18])(hv);
                free(zero_pcm);
            } else {
                ((destroy_fn)hv->vtbl[18])(hv);
            }
        }
    }

    if (sub) ((destroy_fn)sub->vtbl[18])(sub);
    if (mv) ((destroy_fn)mv->vtbl[18])(mv);
    ((rel_fn)eng->vtbl[2])(eng);
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "vmr7") == 0) test_h21_s6_01_vmr7_and_caps();
    if (!only || strcmp(only, "mapper") == 0) test_h21_s6_02_try_mapper_connect();
    if (!only || strcmp(only, "xa2") == 0) test_h21_s6_03_24_xaudio2(1);

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H21_S6_P0_MEDIA_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H21_S6_P0_MEDIA_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
