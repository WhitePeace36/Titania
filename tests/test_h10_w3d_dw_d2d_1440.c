/*
 * Hunt-10 Wave 3D regression test (H10G-12, H10G-13, H10G-14 + siblings):
 *   - H10G-12: dwrite_layout.cpp TextLayout::Draw (unprobed r / QI'd r1 + AppPtr<IDWriteTextRenderer1>),
 *              plus siblings EllipsisSign::Draw & read_format.
 *   - H10G-13: dwrite_text.cpp / dwrite_analysis.cpp TextAnalyzer Analyze* (unprobed src/sink,
 *              GetLocaleName/GetNumberSubstitution bad ptrs, CallOut) and GetTextComplexity /
 *              GetBaseline / GetTypographicFeatures / CheckTypographicFeature probes.
 *   - H10G-14: d2d1_target.cpp CreateSharedBitmap (unprobed QI'd IWICBitmapLock),
 *              CreateWicBitmapRenderTarget (11-slot IWICBitmap + RT::begin_draw lock probe),
 *              and d2d1_effect.cpp TransformGraphImpl / create_custom_effect / CustomEffect
 *              unprobed QI-returned derived COM interfaces.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dwrite_3.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define BAD_PTR ((void *)(ULONG_PTR)0x10)

DEFINE_GUID(IID_ID2D1EffectImpl_L,      0xa248fd3f, 0x3e6c, 0x4e63, 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9);
DEFINE_GUID(IID_ID2D1TransformNode_L,   0xb2efe1e7, 0x729f, 0x4102, 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66);
DEFINE_GUID(IID_ID2D1Transform_L,       0xef1a287d, 0x342a, 0x4f76, 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b);
DEFINE_GUID(IID_ID2D1DrawTransform_L,   0x36bfdcb6, 0x9739, 0x435d, 0xa3, 0x0d, 0xa6, 0x53, 0xbe, 0xff, 0x6a, 0x6f);
DEFINE_GUID(IID_ID2D1ComputeTransform_L,0x0d85573c, 0x01e3, 0x4f7d, 0xbf, 0xd9, 0x0d, 0x60, 0x60, 0x8b, 0xf3, 0xc3);
DEFINE_GUID(IID_ID2D1SourceTransform_L, 0xdb1800dd, 0x0c34, 0x4cf9, 0xbe, 0x90, 0x31, 0xcc, 0x0a, 0x56, 0x53, 0xe1);
DEFINE_GUID(CLSID_H10W3D_GraphFx,       0x10144001, 0x3d01, 0x4d01, 0x80, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01);
DEFINE_GUID(CLSID_H10W3D_BadImplFx,     0x10144002, 0x3d02, 0x4d02, 0x80, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02);

/* Guard-paged VEH harness so unprobed faults fail cleanly instead of crashing the test early. */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK h10_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define TRY_CALL(out_hr, expr) do { \
    g_veh_code = 0; \
    g_veh_armed = 1; \
    if (setjmp(g_veh_jmp) == 0) { \
        (out_hr) = (expr); \
        g_veh_armed = 0; \
    } else { \
        (out_hr) = (HRESULT)0x8000FFFFu; \
    } \
} while (0)

#define TRY_VOID(expr) do { \
    g_veh_code = 0; \
    g_veh_armed = 1; \
    if (setjmp(g_veh_jmp) == 0) { \
        (expr); \
        g_veh_armed = 0; \
    } \
} while (0)

/* Guard-paged vtable allocator: places exact `slots` pointers flush before a PAGE_NOACCESS page. */
typedef struct {
    BYTE *base;
    void **vtbl;
} GuardVtbl;

static int guard_vtbl_alloc(GuardVtbl *g, size_t slots, void *const *fns)
{
    memset(g, 0, sizeof *g);
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return 0;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return 0;
    }
    void **vt = (void **)(p + 4096 - slots * sizeof(void *));
    for (size_t i = 0; i < slots; i++) vt[i] = fns[i];
    g->base = p;
    g->vtbl = vt;
    return 1;
}

static void guard_vtbl_free(GuardVtbl *g)
{
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    g->base = NULL;
    g->vtbl = NULL;
}

/* Generic minimal 3-slot IUnknown object that counts Release calls. */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG releases;
} MiniUnk;

static HRESULT STDMETHODCALLTYPE mini_qi(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        *out = s;
        InterlockedIncrement(&((MiniUnk *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mini_addref(void *s) { return (ULONG)InterlockedIncrement(&((MiniUnk *)s)->refs); }
static ULONG STDMETHODCALLTYPE mini_release(void *s)
{
    MiniUnk *m = (MiniUnk *)s;
    InterlockedIncrement(&m->releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}

/* =========================================================================
 * Subtest 1: H10G-12 (src/dwrite_layout.cpp)
 * ========================================================================= */
typedef struct {
    IDWriteTextRenderer1 iface;
    LONG refs;
    LONG r1_releases;
    int qi_mode; /* 0 = E_NOINTERFACE, 1 = return r1_target, 2 = return BAD_PTR, 3 = return self (valid 14-slot) */
    void *r1_target;
    int draw_calls;
} TestRenderer;

static HRESULT STDMETHODCALLTYPE tr_qi(IDWriteTextRenderer1 *s, REFIID iid, void **out)
{
    TestRenderer *m = (TestRenderer *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWritePixelSnapping) || IsEqualIID(iid, &IID_IDWriteTextRenderer)) {
        *out = s;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IDWriteTextRenderer1)) {
        if (m->qi_mode == 1) {
            *out = m->r1_target;
            if (m->r1_target) InterlockedIncrement(&((MiniUnk *)m->r1_target)->refs);
            return S_OK;
        }
        if (m->qi_mode == 2) {
            *out = BAD_PTR;
            return S_OK;
        }
        if (m->qi_mode == 3) {
            *out = s;
            InterlockedIncrement(&m->refs);
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tr_addref(IDWriteTextRenderer1 *s) { return (ULONG)InterlockedIncrement(&((TestRenderer *)s)->refs); }
static ULONG STDMETHODCALLTYPE tr_release(IDWriteTextRenderer1 *s)
{
    TestRenderer *m = (TestRenderer *)s;
    InterlockedIncrement(&m->r1_releases);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT STDMETHODCALLTYPE tr_snap(IDWriteTextRenderer1 *s, void *c, BOOL *d) { (void)s; (void)c; *d = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_xf(IDWriteTextRenderer1 *s, void *c, DWRITE_MATRIX *m)
{ (void)s; (void)c; DWRITE_MATRIX id = { 1, 0, 0, 1, 0, 0 }; *m = id; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_ppd(IDWriteTextRenderer1 *s, void *c, FLOAT *p) { (void)s; (void)c; *p = 1.0f; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_glyphs(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE mode,
    const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, IUnknown *eff)
{ (void)c; (void)x; (void)y; (void)mode; (void)run; (void)desc; (void)eff; ((TestRenderer *)s)->draw_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_ul(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_st(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *st, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)st; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr_obj(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_glyphs(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a,
    DWRITE_MEASURING_MODE mode, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *desc, IUnknown *eff)
{ (void)c; (void)x; (void)y; (void)a; (void)mode; (void)run; (void)desc; (void)eff; ((TestRenderer *)s)->draw_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_ul(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a,
    const DWRITE_UNDERLINE *u, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)a; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_st(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a,
    const DWRITE_STRIKETHROUGH *st, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)a; (void)st; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_obj(IDWriteTextRenderer1 *s, void *c, FLOAT x, FLOAT y, DWRITE_GLYPH_ORIENTATION_ANGLE a,
    IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)s; (void)c; (void)x; (void)y; (void)a; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }

static IDWriteTextRenderer1Vtbl g_tr1_vtbl = {
    tr_qi, tr_addref, tr_release, tr_snap, tr_xf, tr_ppd,
    tr_glyphs, tr_ul, tr_st, tr_obj,
    tr1_glyphs, tr1_ul, tr1_st, tr1_obj
};

static void test_h10g12(IDWriteFactory *fac, GuardVtbl *gv3)
{
    IDWriteTextFormat *fmt = NULL;
    HRESULT hr = IDWriteFactory_CreateTextFormat(fac, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_NORMAL,
        DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=%#lx", (unsigned long)hr);
    if (!fmt) return;

    IDWriteTextLayout *lay = NULL;
    hr = IDWriteFactory_CreateTextLayout(fac, L"Hello", 5, fmt, 200.0f, 200.0f, &lay);
    CHECK(hr == S_OK && lay != NULL, "CreateTextLayout hr=%#lx", (unsigned long)hr);
    if (lay) {
        /* 1. Unprobed r = BAD_PTR */
        TRY_CALL(hr, IDWriteTextLayout_Draw(lay, NULL, (IDWriteTextRenderer *)BAD_PTR, 0.0f, 0.0f));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-12 Draw(BAD_PTR) av=%#lx hr=%#lx",
              (unsigned long)g_veh_code, (unsigned long)hr);

        /* 2. 3-slot guard-paged r */
        MiniUnk fake3 = { gv3->vtbl, 1, 0 };
        TRY_CALL(hr, IDWriteTextLayout_Draw(lay, NULL, (IDWriteTextRenderer *)&fake3, 0.0f, 0.0f));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-12 Draw(3-slot) av=%#lx hr=%#lx",
              (unsigned long)g_veh_code, (unsigned long)hr);

        /* 3. Vertical layout: QI(IDWriteTextRenderer1) returns 3-slot guard-paged object */
        CHECK(IDWriteTextLayout_SetReadingDirection(lay, DWRITE_READING_DIRECTION_TOP_TO_BOTTOM) == S_OK, "SetReadingDirection");
        CHECK(IDWriteTextLayout_SetFlowDirection(lay, DWRITE_FLOW_DIRECTION_RIGHT_TO_LEFT) == S_OK, "SetFlowDirection");

        MiniUnk bad_r1 = { gv3->vtbl, 1, 0 };
        TestRenderer tr = { { &g_tr1_vtbl }, 1, 0, 1, &bad_r1, 0 };
        TRY_CALL(hr, IDWriteTextLayout_Draw(lay, NULL, (IDWriteTextRenderer *)&tr, 0.0f, 0.0f));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_r1.releases == 1 && bad_r1.refs == 1,
              "H10G-12 Draw(vert, 3-slot r1) av=%#lx hr=%#lx rel=%ld refs=%ld",
              (unsigned long)g_veh_code, (unsigned long)hr, bad_r1.releases, bad_r1.refs);

        /* 4. Vertical layout: QI(IDWriteTextRenderer1) returns BAD_PTR (must not Release BAD_PTR) */
        tr.qi_mode = 2;
        tr.r1_target = NULL;
        TRY_CALL(hr, IDWriteTextLayout_Draw(lay, NULL, (IDWriteTextRenderer *)&tr, 0.0f, 0.0f));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-12 Draw(vert, BAD_PTR r1) av=%#lx hr=%#lx",
              (unsigned long)g_veh_code, (unsigned long)hr);

        /* 5. Vertical layout: valid 14-slot IDWriteTextRenderer1 -> succeeds and releases r1 cleanly */
        tr.qi_mode = 3;
        tr.draw_calls = 0;
        tr.r1_releases = 0;
        tr.refs = 1;
        TRY_CALL(hr, IDWriteTextLayout_Draw(lay, NULL, (IDWriteTextRenderer *)&tr, 0.0f, 0.0f));
        CHECK(g_veh_code == 0 && hr == S_OK && tr.draw_calls > 0 && tr.refs == 1 && tr.r1_releases == 1,
              "H10G-12 Draw(vert, valid r1) av=%#lx hr=%#lx calls=%d refs=%ld rel=%ld",
              (unsigned long)g_veh_code, (unsigned long)hr, tr.draw_calls, tr.refs, tr.r1_releases);

        IDWriteTextLayout_Release(lay);
    }

    /* 6. Sibling: EllipsisSign::Draw with BAD_PTR and 3-slot renderer */
    IDWriteInlineObject *ell = NULL;
    hr = IDWriteFactory_CreateEllipsisTrimmingSign(fac, fmt, &ell);
    CHECK(hr == S_OK && ell != NULL, "CreateEllipsisTrimmingSign hr=%#lx", (unsigned long)hr);
    if (ell) {
        MiniUnk fake3 = { gv3->vtbl, 1, 0 };
        TRY_CALL(hr, IDWriteInlineObject_Draw(ell, NULL, (IDWriteTextRenderer *)BAD_PTR, 0.0f, 0.0f, FALSE, FALSE, NULL));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-12 EllipsisSign::Draw(BAD_PTR) av=%#lx hr=%#lx",
              (unsigned long)g_veh_code, (unsigned long)hr);
        TRY_CALL(hr, IDWriteInlineObject_Draw(ell, NULL, (IDWriteTextRenderer *)&fake3, 0.0f, 0.0f, FALSE, FALSE, NULL));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-12 EllipsisSign::Draw(3-slot) av=%#lx hr=%#lx",
              (unsigned long)g_veh_code, (unsigned long)hr);
        IDWriteInlineObject_Release(ell);
    }

    /* 7. Sibling: CreateTextLayout with BAD_PTR / 3-slot format */
    IDWriteTextLayout *bad_lay = NULL;
    MiniUnk fake3 = { gv3->vtbl, 1, 0 };
    TRY_CALL(hr, IDWriteFactory_CreateTextLayout(fac, L"A", 1, (IDWriteTextFormat *)BAD_PTR, 100.0f, 100.0f, &bad_lay));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_lay == NULL, "H10G-12 CreateTextLayout(BAD_PTR fmt) av=%#lx hr=%#lx",
          (unsigned long)g_veh_code, (unsigned long)hr);
    TRY_CALL(hr, IDWriteFactory_CreateTextLayout(fac, L"A", 1, (IDWriteTextFormat *)&fake3, 100.0f, 100.0f, &bad_lay));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_lay == NULL, "H10G-12 CreateTextLayout(3-slot fmt) av=%#lx hr=%#lx",
          (unsigned long)g_veh_code, (unsigned long)hr);

    IDWriteTextFormat_Release(fmt);
}

/* =========================================================================
 * Subtest 2: H10G-13 (src/dwrite_text.cpp & src/dwrite_analysis.cpp)
 * ========================================================================= */
typedef struct {
    IDWriteTextAnalysisSource1 iface;
    const WCHAR *text;
    UINT32 len;
    int bad_locale;
    int bad_subst;
} TestAnalSrc;

static HRESULT STDMETHODCALLTYPE as_qi(IDWriteTextAnalysisSource1 *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteTextAnalysisSource) || IsEqualIID(iid, &IID_IDWriteTextAnalysisSource1)) {
        *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE as_ref(IDWriteTextAnalysisSource1 *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE as_at(IDWriteTextAnalysisSource1 *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    TestAnalSrc *m = (TestAnalSrc *)s;
    if (pos >= m->len) { *t = NULL; *n = 0; }
    else { *t = m->text + pos; *n = m->len - pos; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE as_before(IDWriteTextAnalysisSource1 *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; (void)pos; *t = NULL; *n = 0; return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE as_dir(IDWriteTextAnalysisSource1 *s)
{ (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE as_loc(IDWriteTextAnalysisSource1 *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    TestAnalSrc *m = (TestAnalSrc *)s;
    *n = pos < m->len ? m->len - pos : 0;
    *l = m->bad_locale ? (const WCHAR *)BAD_PTR : L"en-us";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE as_num(IDWriteTextAnalysisSource1 *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    TestAnalSrc *m = (TestAnalSrc *)s;
    *n = pos < m->len ? m->len - pos : 0;
    *sub = m->bad_subst ? (IDWriteNumberSubstitution *)BAD_PTR : NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE as_vert(IDWriteTextAnalysisSource1 *s, UINT32 pos, UINT32 *n,
    DWRITE_VERTICAL_GLYPH_ORIENTATION *o, UINT8 *lvl)
{
    TestAnalSrc *m = (TestAnalSrc *)s;
    *n = pos < m->len ? m->len - pos : 0;
    *o = DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT;
    *lvl = 0;
    return S_OK;
}
static IDWriteTextAnalysisSource1Vtbl g_as1_vtbl = { as_qi, as_ref, as_ref, as_at, as_before, as_dir, as_loc, as_num, as_vert };

typedef struct {
    IDWriteTextAnalysisSink1 iface;
    UINT32 script_calls;
    UINT32 bidi_calls;
    UINT32 bp_calls;
    UINT32 orient_calls;
} TestAnalSink;

static HRESULT STDMETHODCALLTYPE ak_qi(IDWriteTextAnalysisSink1 *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDWriteTextAnalysisSink) || IsEqualIID(iid, &IID_IDWriteTextAnalysisSink1)) {
        *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ak_ref(IDWriteTextAnalysisSink1 *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ak_script(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, const DWRITE_SCRIPT_ANALYSIS *sa)
{ (void)p; (void)n; (void)sa; ((TestAnalSink *)s)->script_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE ak_bp(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, const DWRITE_LINE_BREAKPOINT *bp)
{ (void)p; (void)n; (void)bp; ((TestAnalSink *)s)->bp_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE ak_bidi(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, UINT8 e, UINT8 r)
{ (void)p; (void)n; (void)e; (void)r; ((TestAnalSink *)s)->bidi_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE ak_num(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n, IDWriteNumberSubstitution *sub)
{ (void)s; (void)p; (void)n; (void)sub; return S_OK; }
static HRESULT STDMETHODCALLTYPE ak_orient(IDWriteTextAnalysisSink1 *s, UINT32 p, UINT32 n,
    DWRITE_GLYPH_ORIENTATION_ANGLE a, UINT8 lvl, BOOL side, BOOL rtl)
{ (void)p; (void)n; (void)a; (void)lvl; (void)side; (void)rtl; ((TestAnalSink *)s)->orient_calls++; return S_OK; }
static IDWriteTextAnalysisSink1Vtbl g_ak1_vtbl = { ak_qi, ak_ref, ak_ref, ak_script, ak_bp, ak_bidi, ak_num, ak_orient };

static void test_h10g13(IDWriteFactory *fac, GuardVtbl *gv3)
{
    IDWriteTextAnalyzer *an0 = NULL;
    IDWriteTextAnalyzer2 *an2 = NULL;
    HRESULT hr = IDWriteFactory_CreateTextAnalyzer(fac, &an0);
    CHECK(hr == S_OK && an0 != NULL, "CreateTextAnalyzer hr=%#lx", (unsigned long)hr);
    if (!an0) return;
    hr = IDWriteTextAnalyzer_QueryInterface(an0, &IID_IDWriteTextAnalyzer2, (void **)&an2);
    CHECK(hr == S_OK && an2 != NULL, "QI TextAnalyzer2 hr=%#lx", (unsigned long)hr);
    if (!an2) { IDWriteTextAnalyzer_Release(an0); return; }

    TestAnalSrc src = { { &g_as1_vtbl }, L"abc 123", 7, 0, 0 };
    TestAnalSink sink = { { &g_ak1_vtbl }, 0, 0, 0, 0 };
    MiniUnk fake3 = { gv3->vtbl, 1, 0 };

    /* 1. AnalyzeScript/Bidi/NumberSubstitution/LineBreakpoints with BAD_PTR & 3-slot src/sink */
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeScript(an0, (IDWriteTextAnalysisSource *)BAD_PTR, 0, 7, (IDWriteTextAnalysisSink *)&sink));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeScript(bad src) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeScript(an0, (IDWriteTextAnalysisSource *)&src, 0, 7, (IDWriteTextAnalysisSink *)&fake3));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeScript(3-slot sink) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeBidi(an0, (IDWriteTextAnalysisSource *)&fake3, 0, 7, (IDWriteTextAnalysisSink *)&sink));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeBidi(3-slot src) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeBidi(an0, (IDWriteTextAnalysisSource *)&src, 0, 7, (IDWriteTextAnalysisSink *)&fake3));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeBidi(3-slot sink) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeNumberSubstitution(an0, (IDWriteTextAnalysisSource *)&fake3, 0, 7, (IDWriteTextAnalysisSink *)&sink));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeNumSub(3-slot src) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeNumberSubstitution(an0, (IDWriteTextAnalysisSource *)&src, 0, 7, (IDWriteTextAnalysisSink *)&fake3));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeNumSub(3-slot sink) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeLineBreakpoints(an0, (IDWriteTextAnalysisSource *)&fake3, 0, 7, (IDWriteTextAnalysisSink *)&sink));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeLB(3-slot src) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeLineBreakpoints(an0, (IDWriteTextAnalysisSource *)&src, 0, 7, (IDWriteTextAnalysisSink *)&fake3));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeLB(3-slot sink) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

    /* 2. GetLocaleName returning BAD_PTR in AnalyzeLineBreakpoints */
    src.bad_locale = 1;
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeLineBreakpoints(an0, (IDWriteTextAnalysisSource *)&src, 0, 7, (IDWriteTextAnalysisSink *)&sink));
    CHECK(g_veh_code == 0 && hr == S_OK && sink.bp_calls > 0, "H10G-13 AnalyzeLB(bad locale) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    src.bad_locale = 0;

    /* 3. GetNumberSubstitution returning BAD_PTR in AnalyzeNumberSubstitution */
    src.bad_subst = 1;
    TRY_CALL(hr, IDWriteTextAnalyzer_AnalyzeNumberSubstitution(an0, (IDWriteTextAnalysisSource *)&src, 0, 7, (IDWriteTextAnalysisSink *)&sink));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeNumSub(bad subst) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    src.bad_subst = 0;

    /* 4. AnalyzeVerticalGlyphOrientation with 8-slot src (missing slot 8) & 7-slot sink (missing slot 7) */
    GuardVtbl gv8 = { 0 }, gv7 = { 0 };
    void *as8_fns[8] = { (void *)as_qi, (void *)as_ref, (void *)as_ref, (void *)as_at, (void *)as_before, (void *)as_dir, (void *)as_loc, (void *)as_num };
    void *ak7_fns[7] = { (void *)ak_qi, (void *)ak_ref, (void *)ak_ref, (void *)ak_script, (void *)ak_bp, (void *)ak_bidi, (void *)ak_num };
    CHECK(guard_vtbl_alloc(&gv8, 8, as8_fns) && guard_vtbl_alloc(&gv7, 7, ak7_fns), "guard_vtbl_alloc 8/7");
    if (gv8.vtbl && gv7.vtbl) {
        TestAnalSrc src8 = { { (IDWriteTextAnalysisSource1Vtbl *)gv8.vtbl }, L"abc", 3, 0, 0 };
        TestAnalSink sink7 = { { (IDWriteTextAnalysisSink1Vtbl *)gv7.vtbl }, 0, 0, 0, 0 };
        TRY_CALL(hr, IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an2, (IDWriteTextAnalysisSource1 *)&src8, 0, 3, (IDWriteTextAnalysisSink1 *)&sink));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeVert(8-slot src) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
        TRY_CALL(hr, IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an2, (IDWriteTextAnalysisSource1 *)&src, 0, 3, (IDWriteTextAnalysisSink1 *)&sink7));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 AnalyzeVert(7-slot sink) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
        TRY_CALL(hr, IDWriteTextAnalyzer2_AnalyzeVerticalGlyphOrientation(an2, (IDWriteTextAnalysisSource1 *)&src, 0, 3, (IDWriteTextAnalysisSink1 *)&sink));
        CHECK(g_veh_code == 0 && hr == S_OK && sink.orient_calls > 0, "H10G-13 AnalyzeVert(valid) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
    }
    guard_vtbl_free(&gv8);
    guard_vtbl_free(&gv7);

    /* 5. GetTextComplexity + sibling face methods with unprobed text/glyphs/out/face */
    IDWriteFontCollection *fc = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *fnt = NULL;
    IDWriteFontFace *face = NULL;
    if (IDWriteFactory_GetSystemFontCollection(fac, &fc, FALSE) == S_OK && fc) {
        if (IDWriteFontCollection_GetFontFamily(fc, 0, &fam) == S_OK && fam) {
            if (IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &fnt) == S_OK && fnt) {
                IDWriteFont_CreateFontFace(fnt, &face);
                IDWriteFont_Release(fnt);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(fc);
    }
    CHECK(face != NULL, "Obtain system font face");
    if (face) {
        BOOL simple = FALSE;
        UINT32 nread = 0;
        UINT16 glyphs[4] = { 0 };
        TRY_CALL(hr, IDWriteTextAnalyzer2_GetTextComplexity(an2, (const WCHAR *)BAD_PTR, 4, face, &simple, &nread, glyphs));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 GetTextComplexity(bad text) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        TRY_CALL(hr, IDWriteTextAnalyzer2_GetTextComplexity(an2, L"ABC", 3, face, &simple, &nread, (UINT16 *)BAD_PTR));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 GetTextComplexity(bad glyphs) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        TRY_CALL(hr, IDWriteTextAnalyzer2_GetTextComplexity(an2, L"ABC", 3, face, (BOOL *)BAD_PTR, &nread, glyphs));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 GetTextComplexity(bad simple) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        TRY_CALL(hr, IDWriteTextAnalyzer2_GetTextComplexity(an2, L"ABC", 3, (IDWriteFontFace *)&fake3, &simple, &nread, glyphs));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 GetTextComplexity(3-slot face) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        TRY_CALL(hr, IDWriteTextAnalyzer2_GetTextComplexity(an2, L"ABC", 3, face, &simple, &nread, glyphs));
        CHECK(g_veh_code == 0 && hr == S_OK && simple == TRUE && nread == 3, "H10G-13 GetTextComplexity(valid) av=%#lx hr=%#lx s=%d n=%u",
              (unsigned long)g_veh_code, (unsigned long)hr, simple, nread);

        /* Siblings: GetBaseline / GetTypographicFeatures / CheckTypographicFeature with 3-slot face */
        DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
        INT32 coord = 0; BOOL exists = FALSE;
        TRY_CALL(hr, IDWriteTextAnalyzer2_GetBaseline(an2, (IDWriteFontFace *)&fake3, DWRITE_BASELINE_ROMAN, FALSE, TRUE, sa, L"en-us", &coord, &exists));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 GetBaseline(3-slot face) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        UINT32 actual_tags = 0; DWRITE_FONT_FEATURE_TAG tags[4];
        TRY_CALL(hr, IDWriteTextAnalyzer2_GetTypographicFeatures(an2, (IDWriteFontFace *)&fake3, sa, L"en-us", 4, &actual_tags, tags));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 GetTypographicFeatures(3-slot face) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        UINT8 applies[2] = { 0 };
        TRY_CALL(hr, IDWriteTextAnalyzer2_CheckTypographicFeature(an2, (IDWriteFontFace *)&fake3, sa, L"en-us", DWRITE_FONT_FEATURE_TAG_KERNING, 2, glyphs, applies));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG, "H10G-13 CheckTypographicFeature(3-slot face) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);

        IDWriteFontFace_Release(face);
    }

    IDWriteTextAnalyzer2_Release(an2);
    IDWriteTextAnalyzer_Release(an0);
}

/* =========================================================================
 * Subtest 3: H10G-14 (src/d2d1_target.cpp & src/d2d1_effect.cpp)
 * ========================================================================= */
/* Hostile QI wrapper returning either a 3-slot guard-paged object or BAD_PTR for a target IID. */
typedef struct {
    void **vtbl;
    LONG refs;
    const GUID *match_iid;
    void *ret_obj;
    int addref_ret;
} HostileQiObj;

static HRESULT STDMETHODCALLTYPE hq_qi(void *s, REFIID iid, void **out)
{
    HostileQiObj *h = (HostileQiObj *)s;
    if (!out) return E_POINTER;
    if (h->match_iid && IsEqualIID(iid, h->match_iid)) {
        *out = h->ret_obj;
        if (h->addref_ret && h->ret_obj) InterlockedIncrement(&((MiniUnk *)h->ret_obj)->refs);
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IUnknown)) {
        *out = s;
        InterlockedIncrement(&h->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hq_addref(void *s) { return (ULONG)InterlockedIncrement(&((HostileQiObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE hq_release(void *s) { return (ULONG)InterlockedDecrement(&((HostileQiObj *)s)->refs); }
static void *g_hq_vtbl[3] = { (void *)hq_qi, (void *)hq_addref, (void *)hq_release };

/* 4-slot TransformNode whose QI returns a hostile derived Draw/Compute/Source transform */
typedef struct {
    void **vtbl;
    LONG refs;
    const GUID *match_iid;
    void *ret_obj;
    int addref_ret;
    UINT32 inputs;
} HostileNode;

static HRESULT STDMETHODCALLTYPE hn_qi(void *s, REFIID iid, void **out)
{
    HostileNode *h = (HostileNode *)s;
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID2D1TransformNode_L)) {
        *out = s;
        InterlockedIncrement(&h->refs);
        return S_OK;
    }
    if (h->match_iid && IsEqualIID(iid, h->match_iid)) {
        *out = h->ret_obj;
        if (h->addref_ret && h->ret_obj) InterlockedIncrement(&((MiniUnk *)h->ret_obj)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hn_addref(void *s) { return (ULONG)InterlockedIncrement(&((HostileNode *)s)->refs); }
static ULONG STDMETHODCALLTYPE hn_release(void *s) { return (ULONG)InterlockedDecrement(&((HostileNode *)s)->refs); }
static UINT32 STDMETHODCALLTYPE hn_get_in(void *s) { return ((HostileNode *)s)->inputs; }
static void *g_hn_vtbl[4] = { (void *)hn_qi, (void *)hn_addref, (void *)hn_release, (void *)hn_get_in };

/* Custom effect that runs TransformGraphImpl checks inside Initialize() */
static GuardVtbl *g_gv3_ptr = NULL;
static int g_graph_checks_ran = 0;

typedef struct { void **vtbl; LONG refs; } GraphTestEff;
static HRESULT STDMETHODCALLTYPE ge_qi(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID2D1EffectImpl_L)) {
        *out = s; InterlockedIncrement(&((GraphTestEff *)s)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ge_addref(void *s) { return (ULONG)InterlockedIncrement(&((GraphTestEff *)s)->refs); }
static ULONG STDMETHODCALLTYPE ge_release(void *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&((GraphTestEff *)s)->refs);
    if (!r) free(s);
    return r;
}
static HRESULT STDMETHODCALLTYPE ge_init(void *s, void *ectx, void *graph)
{
    (void)s; (void)ectx;
    typedef HRESULT (WINAPI *pSetSingle)(void *, void *);
    typedef HRESULT (WINAPI *pAddNode)(void *, void *);
    pSetSingle fn_single = (pSetSingle)SLOT(graph, 4);
    pAddNode fn_add = (pAddNode)SLOT(graph, 5);
    HRESULT hr;

    /* 1. SetSingleTransformNode: QI(ID2D1TransformNode) returns 3-slot object (missing slot 3 GetInputCount) */
    MiniUnk bad_tn = { g_gv3_ptr->vtbl, 1, 0 };
    HostileQiObj q_tn = { g_hq_vtbl, 1, &IID_ID2D1TransformNode_L, &bad_tn, 1 };
    TRY_CALL(hr, fn_single(graph, &q_tn));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_tn.releases == 1 && bad_tn.refs == 1,
          "H10G-14 SetSingleTransformNode(3-slot tn) av=%#lx hr=%#lx rel=%ld refs=%ld",
          (unsigned long)g_veh_code, (unsigned long)hr, bad_tn.releases, bad_tn.refs);

    /* 2. AddNode -> bind_node_info: QI(ID2D1DrawTransform) returns 3-slot object (missing slot 7 SetDrawInfo) */
    MiniUnk bad_dt = { g_gv3_ptr->vtbl, 1, 0 };
    HostileNode n_dt = { g_hn_vtbl, 1, &IID_ID2D1DrawTransform_L, &bad_dt, 1, 1 };
    TRY_CALL(hr, fn_add(graph, &n_dt));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_dt.releases == 1 && bad_dt.refs == 1,
          "H10G-14 bind_node_info(3-slot DrawTransform) av=%#lx hr=%#lx rel=%ld refs=%ld",
          (unsigned long)g_veh_code, (unsigned long)hr, bad_dt.releases, bad_dt.refs);

    /* 3. AddNode -> bind_node_info: QI(ID2D1ComputeTransform) returns 3-slot object */
    MiniUnk bad_ct = { g_gv3_ptr->vtbl, 1, 0 };
    HostileNode n_ct = { g_hn_vtbl, 1, &IID_ID2D1ComputeTransform_L, &bad_ct, 1, 1 };
    TRY_CALL(hr, fn_add(graph, &n_ct));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_ct.releases == 1 && bad_ct.refs == 1,
          "H10G-14 bind_node_info(3-slot ComputeTransform) av=%#lx hr=%#lx rel=%ld refs=%ld",
          (unsigned long)g_veh_code, (unsigned long)hr, bad_ct.releases, bad_ct.refs);

    /* 4. AddNode -> bind_node_info: QI(ID2D1SourceTransform) returns 3-slot object */
    MiniUnk bad_st = { g_gv3_ptr->vtbl, 1, 0 };
    HostileNode n_st = { g_hn_vtbl, 1, &IID_ID2D1SourceTransform_L, &bad_st, 1, 1 };
    TRY_CALL(hr, fn_add(graph, &n_st));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_st.releases == 1 && bad_st.refs == 1,
          "H10G-14 bind_node_info(3-slot SourceTransform) av=%#lx hr=%#lx rel=%ld refs=%ld",
          (unsigned long)g_veh_code, (unsigned long)hr, bad_st.releases, bad_st.refs);

    /* 5. AddNode -> bind_node_info: QI(ID2D1DrawTransform) returns BAD_PTR (must not Release BAD_PTR) */
    HostileNode n_bad = { g_hn_vtbl, 1, &IID_ID2D1DrawTransform_L, BAD_PTR, 0, 1 };
    TRY_CALL(hr, fn_add(graph, &n_bad));
    CHECK(g_veh_code == 0 && hr == E_INVALIDARG,
          "H10G-14 bind_node_info(BAD_PTR DrawTransform) av=%#lx hr=%#lx",
          (unsigned long)g_veh_code, (unsigned long)hr);

    g_graph_checks_ran = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ge_prep(void *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE ge_setg(void *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_ge_vtbl[6] = { (void *)ge_qi, (void *)ge_addref, (void *)ge_release, (void *)ge_init, (void *)ge_prep, (void *)ge_setg };

static HRESULT STDMETHODCALLTYPE ge_factory(IUnknown **out)
{
    GraphTestEff *p = (GraphTestEff *)calloc(1, sizeof *p);
    if (!p) return E_OUTOFMEMORY;
    p->vtbl = g_ge_vtbl;
    p->refs = 1;
    *out = (IUnknown *)p;
    return S_OK;
}

/* Custom effect factory returning a 3-slot object whose QI(ID2D1EffectImpl) returns a 3-slot object */
static MiniUnk g_bad_impl = { NULL, 1, 0 };
static HostileQiObj g_bad_impl_outer = { g_hq_vtbl, 1, &IID_ID2D1EffectImpl_L, &g_bad_impl, 1 };
static HRESULT STDMETHODCALLTYPE bad_impl_factory(IUnknown **out)
{
    g_bad_impl.vtbl = g_gv3_ptr->vtbl;
    g_bad_impl.refs = 1;
    g_bad_impl.releases = 0;
    g_bad_impl_outer.refs = 1;
    *out = (IUnknown *)&g_bad_impl_outer;
    return S_OK;
}

/* Minimal 11-slot IWICBitmap whose Lock() returns a 3-slot guard-paged IWICBitmapLock */
typedef struct {
    IWICBitmap iface;
    LONG refs;
    MiniUnk *bad_lock;
} BadLockWicBmp;

static HRESULT STDMETHODCALLTYPE bw_qi(IWICBitmap *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICBitmapSource) || IsEqualIID(iid, &IID_IWICBitmap)) {
        *out = s; InterlockedIncrement(&((BadLockWicBmp *)s)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bw_addref(IWICBitmap *s) { return (ULONG)InterlockedIncrement(&((BadLockWicBmp *)s)->refs); }
static ULONG STDMETHODCALLTYPE bw_release(IWICBitmap *s) { return (ULONG)InterlockedDecrement(&((BadLockWicBmp *)s)->refs); }
static HRESULT STDMETHODCALLTYPE bw_getsize(IWICBitmap *s, UINT *w, UINT *h) { (void)s; *w = 4; *h = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE bw_getpf(IWICBitmap *s, WICPixelFormatGUID *pf) { (void)s; *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT STDMETHODCALLTYPE bw_getres(IWICBitmap *s, double *x, double *y) { (void)s; *x = 96; *y = 96; return S_OK; }
static HRESULT STDMETHODCALLTYPE bw_copypal(IWICBitmap *s, IWICPalette *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE bw_copypix(IWICBitmap *s, const WICRect *r, UINT st, UINT sz, BYTE *b)
{ (void)s; (void)r; (void)st; (void)sz; if (b) memset(b, 0, sz); return S_OK; }
static HRESULT STDMETHODCALLTYPE bw_lock(IWICBitmap *s, const WICRect *r, DWORD flags, IWICBitmapLock **out)
{
    (void)r; (void)flags;
    BadLockWicBmp *b = (BadLockWicBmp *)s;
    *out = (IWICBitmapLock *)b->bad_lock;
    if (b->bad_lock) InterlockedIncrement(&b->bad_lock->refs);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bw_setpal(IWICBitmap *s, IWICPalette *p) { (void)s; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE bw_setres(IWICBitmap *s, double x, double y) { (void)s; (void)x; (void)y; return S_OK; }
static IWICBitmapVtbl g_bw_vtbl = {
    bw_qi, bw_addref, bw_release, bw_getsize, bw_getpf, bw_getres, bw_copypal, bw_copypix,
    bw_lock, bw_setpal, bw_setres
};

static void test_h10g14(GuardVtbl *gv3)
{
    g_gv3_ptr = gv3;
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 1. Sibling: CreateWicBitmapRenderTarget with 8-slot guard-paged IWICBitmapSource (missing slot 8 Lock) */
    GuardVtbl gv8 = { 0 };
    void *wic8_fns[8] = {
        (void *)bw_qi, (void *)bw_addref, (void *)bw_release,
        (void *)bw_getsize, (void *)bw_getpf, (void *)bw_getres, (void *)bw_copypal, (void *)bw_copypix
    };
    CHECK(guard_vtbl_alloc(&gv8, 8, wic8_fns), "guard_vtbl_alloc wic8");
    if (gv8.vtbl) {
        BadLockWicBmp bmp8 = { { (IWICBitmapVtbl *)gv8.vtbl }, 1, NULL };
        D2D1_RENDER_TARGET_PROPERTIES rtp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_UNKNOWN }, 96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT };
        ID2D1RenderTarget *bad_rt = NULL;
        TRY_CALL(hr, ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)fac, &bmp8.iface, &rtp, &bad_rt));
        CHECK(g_veh_code == 0 && hr == E_INVALIDARG && bad_rt == NULL,
              "H10G-14 CreateWicBitmapRenderTarget(8-slot) av=%#lx hr=%#lx", (unsigned long)g_veh_code, (unsigned long)hr);
        REL(bad_rt);
    }
    guard_vtbl_free(&gv8);

    /* 2. Sibling: RT::begin_draw with IWICBitmap::Lock returning 3-slot IWICBitmapLock */
    {
        MiniUnk bad_lk = { gv3->vtbl, 1, 0 };
        BadLockWicBmp bmp = { { &g_bw_vtbl }, 1, &bad_lk };
        D2D1_RENDER_TARGET_PROPERTIES rtp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_UNKNOWN }, 96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT };
        ID2D1RenderTarget *wrt = NULL;
        hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)fac, &bmp.iface, &rtp, &wrt);
        CHECK(hr == S_OK && wrt != NULL, "CreateWicBitmapRenderTarget(valid 11-slot) hr=%#lx", (unsigned long)hr);
        if (wrt) {
            TRY_VOID(ID2D1RenderTarget_BeginDraw(wrt));
            CHECK(g_veh_code == 0 && bad_lk.releases == 1 && bad_lk.refs == 1,
                  "H10G-14 RT::begin_draw(3-slot lock) av=%#lx rel=%ld refs=%ld",
                  (unsigned long)g_veh_code, bad_lk.releases, bad_lk.refs);
            hr = ID2D1RenderTarget_EndDraw(wrt, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "H10G-14 RT::end_draw after bad lock hr=%#lx", (unsigned long)hr);

            /* 3. H10G-14 core: CreateSharedBitmap(IID_IWICBitmapLock, ...) with 3-slot & BAD_PTR QI result */
            MiniUnk bad_slk = { gv3->vtbl, 1, 0 };
            HostileQiObj q_slk = { g_hq_vtbl, 1, &IID_IWICBitmapLock, &bad_slk, 1 };
            ID2D1Bitmap *sbmp = NULL;
            TRY_CALL(hr, ID2D1RenderTarget_CreateSharedBitmap(wrt, &IID_IWICBitmapLock, &q_slk, NULL, &sbmp));
            CHECK(g_veh_code == 0 && hr == E_INVALIDARG && sbmp == NULL && bad_slk.releases == 1 && bad_slk.refs == 1,
                  "H10G-14 CreateSharedBitmap(3-slot lock) av=%#lx hr=%#lx rel=%ld refs=%ld",
                  (unsigned long)g_veh_code, (unsigned long)hr, bad_slk.releases, bad_slk.refs);

            HostileQiObj q_bad = { g_hq_vtbl, 1, &IID_IWICBitmapLock, BAD_PTR, 0 };
            TRY_CALL(hr, ID2D1RenderTarget_CreateSharedBitmap(wrt, &IID_IWICBitmapLock, &q_bad, NULL, &sbmp));
            CHECK(g_veh_code == 0 && hr == E_INVALIDARG && sbmp == NULL,
                  "H10G-14 CreateSharedBitmap(BAD_PTR lock) av=%#lx hr=%#lx",
                  (unsigned long)g_veh_code, (unsigned long)hr);

            ID2D1RenderTarget_Release(wrt);
        }
    }

    /* 4. H10G-14 core: TransformGraphImpl::bind_node_info / SetSingleTransformNode / create_custom_effect */
    HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
        const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn_d3d11 = d3d11_mod ? (pD3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d_dev = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    IDXGIDevice *dxgi_dev = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = fn_d3d11 ? fn_d3d11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                             &fl, 1, D3D11_SDK_VERSION, &d3d_dev, NULL, &d3d_ctx) : E_FAIL;
    CHECK(hr == S_OK && d3d_dev != NULL, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (d3d_dev && SUCCEEDED(IUnknown_QueryInterface((IUnknown *)d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev)) && dxgi_dev) {
        ID2D1Device *d2d_dev = NULL;
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Factory1_CreateDevice(fac, dxgi_dev, &d2d_dev);
        CHECK(hr == S_OK && d2d_dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
        if (d2d_dev && SUCCEEDED(ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
            static const WCHAR xml[] =
                L"<?xml version='1.0'?><Effect>"
                L"<Property name='DisplayName' type='string' value='H10W3D'/>"
                L"<Property name='Author' type='string' value='T'/>"
                L"<Property name='Category' type='string' value='T'/>"
                L"<Property name='Description' type='string' value='T'/>"
                L"<Inputs><Input name='Source'/></Inputs></Effect>";
            hr = ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_H10W3D_GraphFx, xml, NULL, 0, ge_factory);
            CHECK(hr == S_OK, "RegisterEffectFromString(GraphFx) hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                ID2D1Effect *fx = NULL;
                hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_H10W3D_GraphFx, &fx);
                CHECK(hr == S_OK && fx != NULL && g_graph_checks_ran == 1,
                      "CreateEffect(GraphFx) hr=%#lx ran=%d", (unsigned long)hr, g_graph_checks_ran);
                if (fx) {
                    /* Sibling: CustomEffect::SetInput with 1-slot guard-paged object (slot 1 AddRef unmapped) */
                    GuardVtbl gv1 = { 0 };
                    void *one_fn[1] = { (void *)mini_qi };
                    if (guard_vtbl_alloc(&gv1, 1, one_fn)) {
                        MiniUnk one_slot = { gv1.vtbl, 1, 0 };
                        typedef void (WINAPI *pSetInput)(void *, UINT32, ID2D1Image *, BOOL);
                        TRY_VOID(((pSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)&one_slot, TRUE));
                        CHECK(g_veh_code == 0, "H10G-14 CustomEffect::SetInput(1-slot) av=%#lx", (unsigned long)g_veh_code);
                        guard_vtbl_free(&gv1);
                    }
                    REL(fx);
                }
                ID2D1Factory1_UnregisterEffect(fac, &CLSID_H10W3D_GraphFx);
            }

            /* Sibling: create_custom_effect where QI(ID2D1EffectImpl) returns 3-slot object */
            hr = ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_H10W3D_BadImplFx, xml, NULL, 0, bad_impl_factory);
            CHECK(hr == S_OK, "RegisterEffectFromString(BadImplFx) hr=%#lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                ID2D1Effect *fx = NULL;
                TRY_CALL(hr, ID2D1DeviceContext_CreateEffect(dc, &CLSID_H10W3D_BadImplFx, &fx));
                CHECK(g_veh_code == 0 && hr == E_INVALIDARG && fx == NULL && g_bad_impl.releases == 1 && g_bad_impl.refs == 1,
                      "H10G-14 CreateEffect(3-slot EffectImpl) av=%#lx hr=%#lx rel=%ld refs=%ld",
                      (unsigned long)g_veh_code, (unsigned long)hr, g_bad_impl.releases, g_bad_impl.refs);
                REL(fx);
                ID2D1Factory1_UnregisterEffect(fac, &CLSID_H10W3D_BadImplFx);
            }
        }
        REL(dc);
        REL(d2d_dev);
        REL(dxgi_dev);
    }
    REL(d3d_ctx);
    REL(d3d_dev);
    REL(fac);
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, h10_veh);

    GuardVtbl gv3 = { 0 };
    void *mini3[3] = { (void *)mini_qi, (void *)mini_addref, (void *)mini_release };
    if (!guard_vtbl_alloc(&gv3, 3, mini3)) {
        fprintf(stderr, "FAIL: guard_vtbl_alloc failed\n");
        return 1;
    }

    IDWriteFactory *dw_fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory, (IUnknown **)&dw_fac);
    CHECK(hr == S_OK && dw_fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (dw_fac) {
        test_h10g12(dw_fac, &gv3);
        test_h10g13(dw_fac, &gv3);
        IDWriteFactory_Release(dw_fac);
    }

    test_h10g14(&gv3);

    guard_vtbl_free(&gv3);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H10_W3D_DW_D2D_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H10_W3D_DW_D2D_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
