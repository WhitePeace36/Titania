/*
 * Bug Hunt 31/32 D2D1 P0/P1 & NLS WoW64 regression tests:
 *   1. H31-GFX-01 [P0]: Effect::Release() SEH unwind must clear thread_local t_effect_dying,
 *      drain remaining queued chained Effect*s, and leave subsequent Effect::Release() calls
 *      on the same thread crash-free and leak-free.
 *   2. H31-GFX-04 [P1]: Effect::SetInputCount SEH unwind drains remaining dropped inputs.
 *   3. H31-GFX-04 [P1]: CustomEffect (SetInput, SetInputCount, SetValue) and TransformGraphImpl
 *      (Clear, SetPassthroughGraph, SetSingleTransformNode) SEH unwinds conserve COM refcounts
 *      and drain remaining nodes/inputs without leaking.
 *   4. H32-ABI-03 [P2]: SetThreadLocale syncs i386 WoW64 TEB64 (+0x108) alongside TEB32 (+0xC4),
 *      and updates TEB64 (+0x108) on x64.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define TEST_EXC_CODE 0xE0003140u

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CATCH_EXC(call) __extension__({ int caught_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; g_armed = 0; caught_; })

/* ---------------- GUIDs ---------------- */
static const GUID IID_IUnknown_              = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory1_         = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Device2_          = { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } };
static const GUID IID_ID3D11Device_          = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_         = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_  = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_           = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_IWICBitmapSource_      = { 0x00000120, 0xa8f2, 0x4877, { 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94 } };
static const GUID GUID_WICPixelFormat32PBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };
static const GUID CLSID_D2D1BitmapSource_    = { 0x5fb6c24d, 0xc6dd, 0x4231, { 0x94, 0x04, 0x50, 0xf4, 0xd5, 0xc3, 0x25, 0x2d } };
static const GUID CLSID_D2D1Composite_       = { 0x48fc9f51, 0xf6ac, 0x48f1, { 0x8b, 0x58, 0x3b, 0x28, 0xac, 0x46, 0xf7, 0x6d } };
static const GUID IID_ID2D1EffectImpl_       = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID IID_ID2D1TransformNode_    = { 0xb2efe1e7, 0x729f, 0x4102, { 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66 } };
static const GUID CLSID_H31CustomEffect_     = { 0x3140abcd, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG get_refcount(void *p) { com_addref(p); return com_rel(p); }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

/* ---------------- Minimal Mock D3D11/DXGI device ---------------- */
typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
} MockD3D;

static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_res_vt[8];

static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt;
    o->refs = 1;
    o->kind = kind;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *desc, const void *init, void **out)
{ (void)d; (void)desc; (void)init; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_shader(MockD3D *d, const void *code, SIZE_T n, void *cl, void **out)
{ (void)d; (void)code; (void)n; (void)cl; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_state(MockD3D *d, const void *desc, void **out)
{ (void)d; (void)desc; *out = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{
    (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    if (ch) *ch = 0xb000;
    *out = md3d_new(g_res_vt, 3);
    return S_OK;
}
static void init_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create_buf; g_dev_vt[5] = (void *)md3d_create_buf;
    g_dev_vt[7] = (void *)md3d_create_buf; g_dev_vt[9] = (void *)md3d_create_buf;
    g_dev_vt[12] = (void *)md3d_create_shader; g_dev_vt[15] = (void *)md3d_create_shader;
    g_dev_vt[20] = (void *)md3d_create_state; g_dev_vt[22] = (void *)md3d_create_state;
    g_dev_vt[23] = (void *)md3d_create_state;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;
}

/* ---------------- Mock IWICBitmapSource (can throw SEH on Release) ---------------- */
typedef struct {
    void **vt;
    LONG refs;
    int throw_on_release;
    int release_calls;
} MockWicSrc;

static HRESULT WINAPI mwic_qi(MockWicSrc *w, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_IWICBitmapSource_)) {
        InterlockedIncrement(&w->refs);
        *out = w;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mwic_addref(MockWicSrc *w) { return (ULONG)InterlockedIncrement(&w->refs); }
static ULONG WINAPI mwic_release(MockWicSrc *w)
{
    LONG r = InterlockedDecrement(&w->refs);
    w->release_calls++;
    if (w->throw_on_release) {
        w->throw_on_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mwic_size(MockWicSrc *w, UINT *cx, UINT *cy) { (void)w; *cx = 4; *cy = 4; return S_OK; }
static HRESULT WINAPI mwic_fmt(MockWicSrc *w, GUID *g) { (void)w; *g = GUID_WICPixelFormat32PBGRA; return S_OK; }
static HRESULT WINAPI mwic_res(MockWicSrc *w, double *x, double *y) { (void)w; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI mwic_pal(MockWicSrc *w, void *p) { (void)w; (void)p; return (HRESULT)0x88982F45; }
static HRESULT WINAPI mwic_copy(MockWicSrc *w, const void *r, UINT s, UINT sz, BYTE *buf)
{ (void)w; (void)r; (void)s; if (buf && sz) memset(buf, 0, sz); return S_OK; }
static void *g_mwic_vt[8] = {
    (void *)mwic_qi, (void *)mwic_addref, (void *)mwic_release,
    (void *)mwic_size, (void *)mwic_fmt, (void *)mwic_res, (void *)mwic_pal, (void *)mwic_copy
};

static void *create_bmpsrc_effect(void *dc, MockWicSrc *wsrc)
{
    void *fx = NULL;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1BitmapSource_, &fx);
    CHECK(SUCCEEDED(hr) && fx != NULL, "CreateEffect(BitmapSource) failed hr=%#lx", (unsigned long)hr);
    if (!fx) return NULL;
    void *wptr = wsrc;
    hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx, 9))(
        fx, 0, 10 /* T_IUNKNOWN */, (const BYTE *)&wptr, (UINT32)sizeof(wptr));
    CHECK(SUCCEEDED(hr), "SetValue(WicBitmapSource) failed hr=%#lx", (unsigned long)hr);
    return fx;
}

/* ---------------- Mock CustomEffect COM objects (H31-GFX-04) ---------------- */
typedef struct {
    void **vt;
    LONG refs;
    int throw_on_addref;
    int throw_on_release;
    int release_calls;
    UINT32 input_count;
} MockGuestObj;

static HRESULT WINAPI mobj_qi(MockGuestObj *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_ID2D1TransformNode_)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mobj_addref(MockGuestObj *o)
{
    if (o->throw_on_addref) {
        o->throw_on_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI mobj_release(MockGuestObj *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    o->release_calls++;
    if (o->throw_on_release) {
        o->throw_on_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static UINT32 WINAPI mobj_get_input_count(MockGuestObj *o) { return o->input_count; }
static void *g_mobj_vt[4] = { (void *)mobj_qi, (void *)mobj_addref, (void *)mobj_release, (void *)mobj_get_input_count };

typedef struct {
    void **vt;
    LONG refs;
    void *last_graph; /* non-owning copy captured in Initialize / SetGraph */
    int throw_on_set_graph;
} MockEffectImpl;

static MockEffectImpl *g_last_impl;

static HRESULT WINAPI mimpl_qi(MockEffectImpl *m, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_ID2D1EffectImpl_)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mimpl_addref(MockEffectImpl *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mimpl_release(MockEffectImpl *m)
{
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) free(m);
    return (ULONG)r;
}
static HRESULT WINAPI mimpl_init(MockEffectImpl *m, void *ectx, void *graph)
{
    (void)ectx;
    m->last_graph = graph;
    return S_OK;
}
static HRESULT WINAPI mimpl_prep(MockEffectImpl *m, UINT32 change) { (void)m; (void)change; return S_OK; }
static HRESULT WINAPI mimpl_set_graph(MockEffectImpl *m, void *graph)
{
    m->last_graph = graph;
    if (m->throw_on_set_graph) {
        m->throw_on_set_graph = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static void *g_mimpl_vt[6] = {
    (void *)mimpl_qi, (void *)mimpl_addref, (void *)mimpl_release,
    (void *)mimpl_init, (void *)mimpl_prep, (void *)mimpl_set_graph
};
static HRESULT WINAPI create_mock_impl(void **out)
{
    MockEffectImpl *m = (MockEffectImpl *)calloc(1, sizeof *m);
    m->vt = g_mimpl_vt;
    m->refs = 1;
    g_last_impl = m;
    *out = m;
    return S_OK;
}

typedef HRESULT (WINAPI *pfn_CreateFactory)(UINT32, const GUID *, const void *, void **);

/* ---------------- 1 & 2. H31-GFX-01 & H31-GFX-04 (Effect::Release & Effect::SetInputCount) ---------------- */
static void test_d2d1_effect_unwinds(void *fac, void *dc)
{
    /* 1a. H31-GFX-01 [P0]: Single Effect::Release() throws SEH inside WicBitmapSource::Release(),
     * then releasing a second Effect on the SAME thread must NOT hit a dangling thread_local dying
     * stack pointer and must actually destroy the second Effect. */
    {
        MockWicSrc w1 = { g_mwic_vt, 1, 0, 0 };
        void *fx1 = create_bmpsrc_effect(dc, &w1);
        CHECK(fx1 != NULL && w1.refs >= 2, "1a: fx1 setup refs=%ld", (long)w1.refs);
        if (fx1) {
            w1.throw_on_release = 1;
            int caught = CATCH_EXC(com_rel(fx1));
            CHECK(caught == 1, "1a: expected SEH in Effect::Release, caught=%d", caught);
        }

        /* Immediately release a fresh Effect on the same thread; before fix this corrupted dead stack
         * via dangling `dying` and leaked fx2 (leaving w2.refs >= 2)! */
        MockWicSrc w2 = { g_mwic_vt, 1, 0, 0 };
        void *fx2 = create_bmpsrc_effect(dc, &w2);
        CHECK(fx2 != NULL && w2.refs >= 2, "1a: fx2 setup refs=%ld", (long)w2.refs);
        if (fx2) {
            com_rel(fx2);
            CHECK(w2.refs == 1 && w2.release_calls >= 1,
                  "1a: post-unwind Effect::Release did not destroy fx2 (refs=%ld rels=%d)",
                  (long)w2.refs, w2.release_calls);
        }
    }

    /* 1b. H31-GFX-01 [P0]: Chained Effect::Release() where child #2 throws SEH while child #1
     * is queued in t_effect_dying; effect_dying_unwind must drain child #1 AND clear t_effect_dying. */
    {
        MockWicSrc w1 = { g_mwic_vt, 1, 0, 0 };
        MockWicSrc w2 = { g_mwic_vt, 1, 0, 0 };
        void *e1 = create_bmpsrc_effect(dc, &w1);
        void *e2 = create_bmpsrc_effect(dc, &w2);
        void *top = NULL;
        HRESULT hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1Composite_, &top);
        CHECK(SUCCEEDED(hr) && top != NULL && e1 != NULL && e2 != NULL, "1b: Composite setup failed hr=%#lx", (unsigned long)hr);
        if (top && e1 && e2) {
            void *o1 = NULL, *o2 = NULL;
            ((void (WINAPI *)(void *, void **))vt_slot(e1, 18))(e1, &o1);
            ((void (WINAPI *)(void *, void **))vt_slot(e2, 18))(e2, &o2);
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(top, 14))(top, 0, o1, FALSE);
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(top, 14))(top, 1, o2, FALSE);
            com_rel(o1); com_rel(e1);
            com_rel(o2); com_rel(e2);
            CHECK(w1.refs >= 2 && w2.refs >= 2, "1b: children still held by top (w1=%ld w2=%ld)", (long)w1.refs, (long)w2.refs);

            /* LIFO dying queue pops e2 first -> throws SEH; unwind must drain e1! */
            w2.throw_on_release = 1;
            int caught = CATCH_EXC(com_rel(top));
            CHECK(caught == 1 && w1.refs == 1,
                  "1b: chained Effect::Release unwind failed to drain queued e1: caught=%d w1.refs=%ld",
                  caught, (long)w1.refs);

            /* Verify subsequent Effect::Release on same thread still works cleanly */
            MockWicSrc w3 = { g_mwic_vt, 1, 0, 0 };
            void *fx3 = create_bmpsrc_effect(dc, &w3);
            if (fx3) {
                com_rel(fx3);
                CHECK(w3.refs == 1, "1b: post-chain-unwind fx3 leaked (refs=%ld)", (long)w3.refs);
            }
        }
    }

    /* 2. H31-GFX-04 [P1]: Effect::SetInputCount SEH unwind drains remaining dropped inputs */
    {
        MockWicSrc w1 = { g_mwic_vt, 1, 0, 0 };
        MockWicSrc w2 = { g_mwic_vt, 1, 0, 0 };
        void *e1 = create_bmpsrc_effect(dc, &w1);
        void *e2 = create_bmpsrc_effect(dc, &w2);
        void *comp = NULL;
        HRESULT hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1Composite_, &comp);
        CHECK(SUCCEEDED(hr) && comp != NULL, "2: Composite create failed");
        if (comp && e1 && e2) {
            hr = ((HRESULT (WINAPI *)(void *, UINT32))vt_slot(comp, 15))(comp, 3);
            CHECK(SUCCEEDED(hr), "2: SetInputCount(3) failed hr=%#lx", (unsigned long)hr);
            void *o1 = NULL, *o2 = NULL;
            ((void (WINAPI *)(void *, void **))vt_slot(e1, 18))(e1, &o1);
            ((void (WINAPI *)(void *, void **))vt_slot(e2, 18))(e2, &o2);
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(comp, 14))(comp, 1, o1, FALSE);
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(comp, 14))(comp, 2, o2, FALSE);
            com_rel(o1); com_rel(e1);
            com_rel(o2); com_rel(e2);

            ULONG rc0 = get_refcount(comp);
            w2.throw_on_release = 1;
            int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32))vt_slot(comp, 15))(comp, 1));
            UINT32 icnt = ((UINT32 (WINAPI *)(void *))vt_slot(comp, 17))(comp);
            CHECK(caught == 1 && w1.refs == 1 && icnt == 1 && get_refcount(comp) == rc0,
                  "2: Effect::SetInputCount SEH unwind: caught=%d w1.refs=%ld icnt=%u rc=%lu/%lu",
                  caught, (long)w1.refs, (unsigned)icnt, (unsigned long)get_refcount(comp), (unsigned long)rc0);
            com_rel(comp);
        }
    }

    /* 3. H31-GFX-04 [P1]: CustomEffect (SetInput, SetInputCount, SetValue) & TransformGraphImpl SEH unwinds */
    {
        static const WCHAR xml[] =
            L"<?xml version='1.0'?>"
            L"<Effect>"
            L"<Property name='DisplayName' type='string' value='H31Custom'/>"
            L"<Property name='Author' type='string' value='T'/>"
            L"<Property name='Category' type='string' value='T'/>"
            L"<Property name='Description' type='string' value='T'/>"
            L"<Inputs minimum='0' maximum='4'>"
            L"<Input name='In0'/>"
            L"<Input name='In1'/>"
            L"</Inputs>"
            L"</Effect>";
        HRESULT hr = ((HRESULT (WINAPI *)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *))vt_slot(fac, 23))(
            fac, &CLSID_H31CustomEffect_, xml, NULL, 0, (void *)create_mock_impl);
        CHECK(SUCCEEDED(hr), "3: RegisterEffectFromString failed hr=%#lx", (unsigned long)hr);

        void *ce = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_H31CustomEffect_, &ce);
        CHECK(SUCCEEDED(hr) && ce != NULL && g_last_impl != NULL && g_last_impl->last_graph != NULL,
              "3: CreateEffect(Custom) failed hr=%#lx", (unsigned long)hr);
        if (ce && g_last_impl && g_last_impl->last_graph) {
            void *g = g_last_impl->last_graph;

            /* 3a: TransformGraphImpl::SetPassthroughGraph SEH unwind drains remaining NodeRef */
            MockGuestObj n1 = { g_mobj_vt, 1, 0, 0, 0, 2 };
            MockGuestObj n2 = { g_mobj_vt, 1, 0, 0, 0, 2 };
            hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(g, 5))(g, &n1);
            CHECK(SUCCEEDED(hr), "3a: AddNode(n1) failed hr=%#lx", (unsigned long)hr);
            hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(g, 5))(g, &n2);
            CHECK(SUCCEEDED(hr), "3a: AddNode(n2) failed hr=%#lx", (unsigned long)hr);
            CHECK(n1.refs == 2 && n2.refs == 2, "3a: nodes refs n1=%ld n2=%ld", (long)n1.refs, (long)n2.refs);

            ULONG g_rc0 = get_refcount(g);
            n2.throw_on_release = 1;
            int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32))vt_slot(g, 11))(g, 0));
            CHECK(caught == 1 && n1.refs == 1 && n2.refs == 1 && get_refcount(g) == g_rc0,
                  "3a: SetPassthroughGraph SEH unwind: caught=%d n1=%ld n2=%ld g_rc=%lu/%lu",
                  caught, (long)n1.refs, (long)n2.refs, (unsigned long)get_refcount(g), (unsigned long)g_rc0);

            /* 3b: TransformGraphImpl::SetSingleTransformNode SEH unwind drains remaining NodeRef */
            MockGuestObj n3 = { g_mobj_vt, 1, 0, 0, 0, 2 };
            MockGuestObj n4 = { g_mobj_vt, 1, 0, 0, 0, 2 };
            MockGuestObj n5 = { g_mobj_vt, 1, 0, 0, 0, 2 };
            hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(g, 5))(g, &n3);
            hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(g, 5))(g, &n4);
            CHECK(SUCCEEDED(hr) && n3.refs == 2 && n4.refs == 2, "3b: AddNode failed");
            n4.throw_on_release = 1;
            caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, void *))vt_slot(g, 4))(g, &n5));
            CHECK(caught == 1 && n3.refs == 1 && n4.refs == 1 && n5.refs == 2 && get_refcount(g) == g_rc0,
                  "3b: SetSingleTransformNode SEH unwind: caught=%d n3=%ld n4=%ld n5=%ld",
                  caught, (long)n3.refs, (long)n4.refs, (long)n5.refs);
            /* Clear n5 cleanly */
            ((void (WINAPI *)(void *))vt_slot(g, 10))(g);
            CHECK(n5.refs == 1, "3b: Clear did not release n5 (refs=%ld)", (long)n5.refs);

            /* 3c: CustomEffect::SetInput SEH unwind inside img->AddRef() */
            ULONG ce_rc0 = get_refcount(ce);
            MockGuestObj img_bad = { g_mobj_vt, 1, 1 /* throw_on_addref */, 0, 0, 0 };
            caught = CATCH_EXC(((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(ce, 14))(ce, 0, &img_bad, TRUE));
            CHECK(caught == 1 && get_refcount(ce) == ce_rc0,
                  "3c: CustomEffect::SetInput SEH unwind: caught=%d ce_rc=%lu/%lu",
                  caught, (unsigned long)get_refcount(ce), (unsigned long)ce_rc0);

            /* 3d: CustomEffect::SetInputCount SEH unwind drains remaining ImgRef inputs AND releases graphs */
            MockGuestObj i1 = { g_mobj_vt, 1, 0, 0, 0, 0 };
            MockGuestObj i2 = { g_mobj_vt, 1, 0, 0, 0, 0 };
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(ce, 14))(ce, 0, &i1, FALSE);
            ((void (WINAPI *)(void *, UINT32, void *, BOOL))vt_slot(ce, 14))(ce, 1, &i2, FALSE);
            CHECK(i1.refs == 2 && i2.refs == 2, "3d: CustomEffect::SetInput refs i1=%ld i2=%ld", (long)i1.refs, (long)i2.refs);

            i2.throw_on_release = 1;
            caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32))vt_slot(ce, 15))(ce, 0));
            CHECK(caught == 1 && i1.refs == 1 && i2.refs == 1 && get_refcount(ce) == ce_rc0,
                  "3d: CustomEffect::SetInputCount SEH unwind: caught=%d i1=%ld i2=%ld ce_rc=%lu/%lu",
                  caught, (long)i1.refs, (long)i2.refs, (unsigned long)get_refcount(ce), (unsigned long)ce_rc0);

            /* 3e: CustomEffect::SetInputCount SEH unwind inside impl->SetGraph(ng) */
            g_last_impl->throw_on_set_graph = 1;
            caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32))vt_slot(ce, 15))(ce, 1));
            CHECK(caught == 1 && get_refcount(ce) == ce_rc0,
                  "3e: CustomEffect::SetInputCount SetGraph SEH: caught=%d ce_rc=%lu/%lu",
                  caught, (unsigned long)get_refcount(ce), (unsigned long)ce_rc0);

            /* 3f: CustomEffect::SetInputCount SEH unwind inside old_g->detach() must still
             * release old_g's ref (no TransformGraphImpl refcount leak) and drain remaining nodes! */
            void *old_g = g_last_impl->last_graph;
            CHECK(old_g != NULL, "3f: old_g NULL");
            if (old_g) {
                com_addref(old_g);
                ULONG og_rc0 = get_refcount(old_g);
                MockGuestObj d1 = { g_mobj_vt, 1, 0, 0, 0, 1 };
                MockGuestObj d2 = { g_mobj_vt, 1, 0, 0, 0, 1 };
                hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(old_g, 5))(old_g, &d1);
                CHECK(SUCCEEDED(hr), "3f: AddNode(d1) failed hr=%#lx", (unsigned long)hr);
                hr = ((HRESULT (WINAPI *)(void *, void *))vt_slot(old_g, 5))(old_g, &d2);
                CHECK(SUCCEEDED(hr), "3f: AddNode(d2) failed hr=%#lx", (unsigned long)hr);
                d2.throw_on_release = 1;
                caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, UINT32))vt_slot(ce, 15))(ce, 2));
                ULONG og_rc1 = get_refcount(old_g);
                CHECK(caught == 1 && d1.refs == 1 && d2.refs == 1 &&
                      og_rc1 == og_rc0 - 1 && get_refcount(ce) == ce_rc0,
                      "3f: old_g->detach() SEH unwind: caught=%d d1=%ld d2=%ld og_rc=%lu->%lu ce_rc=%lu/%lu",
                      caught, (long)d1.refs, (long)d2.refs,
                      (unsigned long)og_rc0, (unsigned long)og_rc1,
                      (unsigned long)get_refcount(ce), (unsigned long)ce_rc0);
                com_rel(old_g);
            }

            com_rel(ce);
        }
    }
}

/* ---------------- 4. H32-ABI-03 [P2]: SetThreadLocale TEB / WoW64 TEB64 sync ---------------- */
static void test_nls_teb_locale_sync(void)
{
    LCID orig = GetThreadLocale();
    LCID udef = GetUserDefaultLCID();
    CHECK(orig != 0 && udef != 0, "4: initial locale zero orig=%#lx udef=%#lx", (unsigned long)orig, (unsigned long)udef);

#if !defined(_WIN64)
    uint8_t *teb32 = NULL;
    __asm__("movl %%fs:0x18, %0" : "=r"(teb32));
    CHECK(teb32 != NULL, "4(i386): fs:0x18 TEB32 NULL");
    if (teb32) {
        uint8_t *teb64 = teb32 - 0x2000u;
        DWORD l32 = *(const volatile DWORD *)(teb32 + 0xC4u);
        DWORD l64 = *(const volatile DWORD *)(teb64 + 0x108u);
        CHECK(l32 == orig && l64 == orig,
              "4(i386): initial TEB32=%#lx TEB64=%#lx vs GetThreadLocale=%#lx",
              (unsigned long)l32, (unsigned long)l64, (unsigned long)orig);

        BOOL ok = SetThreadLocale(0x0407u /* de-DE */);
        CHECK(ok == TRUE && GetThreadLocale() == 0x0407u, "4(i386): SetThreadLocale(de-DE) failed");
        l32 = *(const volatile DWORD *)(teb32 + 0xC4u);
        l64 = *(const volatile DWORD *)(teb64 + 0x108u);
        CHECK(l32 == 0x0407u && l64 == 0x0407u,
              "4(i386): de-DE TEB32=%#lx TEB64=%#lx (expected 0x407)", (unsigned long)l32, (unsigned long)l64);

        ok = SetThreadLocale(0x040Cu /* fr-FR */);
        CHECK(ok == TRUE && GetThreadLocale() == 0x040Cu, "4(i386): SetThreadLocale(fr-FR) failed");
        l32 = *(const volatile DWORD *)(teb32 + 0xC4u);
        l64 = *(const volatile DWORD *)(teb64 + 0x108u);
        CHECK(l32 == 0x040Cu && l64 == 0x040Cu,
              "4(i386): fr-FR TEB32=%#lx TEB64=%#lx (expected 0x40c)", (unsigned long)l32, (unsigned long)l64);

        ok = SetThreadLocale(LOCALE_USER_DEFAULT);
        CHECK(ok == TRUE && GetThreadLocale() == udef, "4(i386): SetThreadLocale(USER_DEFAULT) failed");
        l32 = *(const volatile DWORD *)(teb32 + 0xC4u);
        l64 = *(const volatile DWORD *)(teb64 + 0x108u);
        CHECK(l32 == udef && l64 == udef,
              "4(i386): USER_DEFAULT TEB32=%#lx TEB64=%#lx (expected %#lx)",
              (unsigned long)l32, (unsigned long)l64, (unsigned long)udef);
    }
#else
    uint8_t *teb64 = NULL;
    __asm__("movq %%gs:0x30, %0" : "=r"(teb64));
    CHECK(teb64 != NULL, "4(x64): gs:0x30 TEB64 NULL");
    if (teb64) {
        BOOL ok = SetThreadLocale(0x0407u);
        DWORD l64 = *(const volatile DWORD *)(teb64 + 0x108u);
        CHECK(ok == TRUE && GetThreadLocale() == 0x0407u && l64 == 0x0407u,
              "4(x64): de-DE TEB64=%#lx", (unsigned long)l64);
        SetThreadLocale(orig);
    }
#endif
    SetThreadLocale(orig);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    init_d3d_vtables();

    test_nls_teb_locale_sync();

    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary(d2d1.dll) failed");
    if (d2d) {
        pfn_CreateFactory pCreateFactory = (pfn_CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
        CHECK(pCreateFactory != NULL, "D2D1CreateFactory missing");
        if (pCreateFactory) {
            void *fac = NULL;
            HRESULT hr = pCreateFactory(1, &IID_ID2D1Factory1_, NULL, &fac);
            CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory failed hr=%#lx", (unsigned long)hr);
            if (fac) {
                MockD3D *mdev = md3d_new(g_dev_vt, 1);
                void *dev = NULL, *dev2 = NULL, *dc = NULL;
                hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mdev, &dev);
                if (SUCCEEDED(hr) && dev) hr = com_qi(dev, &IID_ID2D1Device2_, &dev2);
                if (SUCCEEDED(hr) && dev2) hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev2, 12))(dev2, 0, &dc);
                CHECK(SUCCEEDED(hr) && dc != NULL, "D2D1 DeviceContext setup failed hr=%#lx", (unsigned long)hr);
                if (dc) {
                    test_d2d1_effect_unwinds(fac, dc);
                    com_rel(dc);
                }
                com_rel(dev2);
                com_rel(dev);
                com_rel(mdev);
                com_rel(fac);
            }
        }
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("TEST_H31_D2D1_P0_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H31_D2D1_P0_1440 OK\n");
    return 0;
}
