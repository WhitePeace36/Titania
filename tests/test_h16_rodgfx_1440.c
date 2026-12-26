/* Regression test for SIB-H16CB2-18 & SIB-H16CB2-21 (H16S-HOST-RODATA-TO-GUEST):
 * Guest-addressable staging of buffers passed to guest COM / callbacks across 6 files:
 *  1. src/dwrite_tables.cpp: dwrite_run_advances (units + glyphIndices to IDWriteFontFace1)
 *  2. src/dwrite_text.cpp:   simple_shape (cps + glyphs to IDWriteFontFace/1) & AnalyzeLineBreakpoints (>256)
 *  3. src/d2d1_effect.cpp:   custom_effect_bounds / draw / required (in_rects, in_opaque, req to ID2D1Transform)
 *  4. src/d2d1_geom.cpp:     emit_path / emit_loops / Tessellate / Widen (points/triangles to guest sinks)
 *  5. src/wic.cpp:           wic_palette_get / wic_palette_set / wic_stream_bytes / Converter & Bitmap CopyPixels
 *  6. src/devenum.cpp:       deliver() CM_Register_Notification (types 0/1/2) & WM_DEVICECHANGE (type 3)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <dwrite_3.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wincodec.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <dbt.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_pass = 0;
static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

#define SLOT(obj, idx) (((void **)(*(void **)(obj)))[(idx)])

static void check_guest_buf(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: pointer is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T r = VirtualQuery(p, &mbi, sizeof mbi);
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
    BOOL hv = HeapValidate(GetProcessHeap(), 0, p);
    CHECK(hv != 0, "%s: ptr=%p failed HeapValidate(GetProcessHeap())", what, p);
}

/* ---- SEH helper via VEH + setjmp ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * 1 & 2. DirectWrite: dwrite_tables.cpp + dwrite_text.cpp
 * ========================================================================= */
static const GUID IID_IDWriteFactory4_L = { 0x4b0b5bd3, 0x0797, 0x4549, { 0x8a, 0xc5, 0xfe, 0x91, 0x5c, 0xc5, 0x38, 0x56 } };
static const GUID IID_IDWriteFontFace_L = { 0x5f49804d, 0x7024, 0x4d43, { 0xbf, 0xa9, 0xd2, 0x59, 0x84, 0xf5, 0x38, 0x49 } };
static const GUID IID_IDWriteFontFace1_L = { 0xa71efdb4, 0x9fdb, 0x4838, { 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf } };

typedef struct {
    void **vtbl;
    LONG refs;
    int design_adv_calls;
    int gdi_adv_calls;
    int get_glyphs_calls;
    int vert_calls;
    int throw_on_design_adv;
} MockFontFace1;

static HRESULT STDMETHODCALLTYPE mff_qi(MockFontFace1 *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDWriteFontFace_L) || IsEqualGUID(riid, &IID_IDWriteFontFace1_L)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mff_ar(MockFontFace1 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mff_rel(MockFontFace1 *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE mff_stub(void *p) { (void)p; return E_NOTIMPL; }
static int STDMETHODCALLTYPE mff_type(void *p) { (void)p; return DWRITE_FONT_FACE_TYPE_TRUETYPE; }
static UINT32 STDMETHODCALLTYPE mff_zero32(void *p) { (void)p; return 0; }
static UINT16 STDMETHODCALLTYPE mff_glyph_cnt(void *p) { (void)p; return 256; }
static void STDMETHODCALLTYPE mff_metrics(void *p, DWRITE_FONT_METRICS *m)
{
    (void)p;
    if (m) { memset(m, 0, sizeof *m); m->designUnitsPerEm = 1000; m->ascent = 800; m->descent = 200; }
}
static void STDMETHODCALLTYPE mff_metrics1(void *p, DWRITE_FONT_METRICS1 *m)
{
    (void)p;
    if (m) { memset(m, 0, sizeof *m); m->designUnitsPerEm = 1000; m->ascent = 800; m->descent = 200; }
}
static HRESULT STDMETHODCALLTYPE mff_glyph_indices(MockFontFace1 *s, const UINT32 *cps, UINT32 n, UINT16 *glyphs)
{
    s->get_glyphs_calls++;
    if (n > 1) {
        check_guest_buf(cps, "dwrite_text: GetGlyphIndices codePoints");
        check_guest_buf(glyphs, "dwrite_text: GetGlyphIndices glyphIndices");
    }
    for (UINT32 i = 0; i < n; i++) glyphs[i] = (UINT16)(cps[i] & 0xFFu);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mff_try_table(void *p, UINT32 tag, const void **data, UINT32 *sz, void **ctx, BOOL *exists)
{
    (void)p; (void)tag;
    if (data) *data = NULL;
    if (sz) *sz = 0;
    if (ctx) *ctx = NULL;
    if (exists) *exists = FALSE;
    return S_OK;
}
static void STDMETHODCALLTYPE mff_rel_table(void *p, void *ctx) { (void)p; (void)ctx; }
static HRESULT STDMETHODCALLTYPE mff_design_adv(MockFontFace1 *s, UINT32 n, const UINT16 *glyphs, INT32 *adv, BOOL sideways)
{
    (void)sideways;
    s->design_adv_calls++;
    if (n) {
        check_guest_buf(glyphs, "dwrite_tables: GetDesignGlyphAdvances glyphIndices");
        check_guest_buf(adv, "dwrite_tables: GetDesignGlyphAdvances glyphAdvances");
    }
    if (s->throw_on_design_adv) RaiseException(0xE0001440u, 0, 0, NULL);
    for (UINT32 i = 0; i < n; i++) adv[i] = 500 + (INT32)i * 10;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mff_gdi_adv(MockFontFace1 *s, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t,
                                             BOOL natural, BOOL sideways, UINT32 n, const UINT16 *glyphs, INT32 *adv)
{
    (void)em; (void)ppd; (void)t; (void)natural; (void)sideways;
    s->gdi_adv_calls++;
    if (n) {
        check_guest_buf(glyphs, "dwrite_tables: GetGdiCompatibleGlyphAdvances glyphIndices");
        check_guest_buf(adv, "dwrite_tables: GetGdiCompatibleGlyphAdvances glyphAdvances");
    }
    for (UINT32 i = 0; i < n; i++) adv[i] = 600 + (INT32)i * 10;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mff_vert_vars(MockFontFace1 *s, UINT32 n, const UINT16 *nom, UINT16 *vert)
{
    s->vert_calls++;
    if (n) {
        check_guest_buf(nom, "dwrite_text: GetVerticalGlyphVariants nominal");
        check_guest_buf(vert, "dwrite_text: GetVerticalGlyphVariants vertical");
    }
    for (UINT32 i = 0; i < n; i++) vert[i] = (UINT16)(nom[i] + 100);
    return S_OK;
}
static BOOL STDMETHODCALLTYPE mff_has_vert(void *p) { (void)p; return TRUE; }

/* TextAnalysisSource / Sink for AnalyzeLineBreakpoints (>256 chars) */
typedef struct { void **vtbl; LONG refs; const WCHAR *text; UINT32 len; } MockTASrc;
static HRESULT STDMETHODCALLTYPE tas_qi(MockTASrc *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE tas_ar(MockTASrc *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE tas_rel(MockTASrc *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE tas_text_at(MockTASrc *s, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    if (pos >= s->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = s->text + pos; *len = s->len - pos; return S_OK;
}
static HRESULT STDMETHODCALLTYPE tas_text_before(MockTASrc *s, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    if (!pos || pos > s->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = s->text; *len = pos; return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE tas_dir(MockTASrc *s) { (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE tas_loc(MockTASrc *s, UINT32 pos, UINT32 *len, const WCHAR **loc)
{
    *len = pos < s->len ? s->len - pos : 0; *loc = L"en-US"; return S_OK;
}
static HRESULT STDMETHODCALLTYPE tas_num(MockTASrc *s, UINT32 pos, UINT32 *len, IDWriteNumberSubstitution **sub)
{
    *len = pos < s->len ? s->len - pos : 0; *sub = NULL; return S_OK;
}

typedef struct { void **vtbl; LONG refs; int bp_calls; } MockTASink;
static HRESULT STDMETHODCALLTYPE task_qi(MockTASink *s, REFIID r, void **o) { (void)r; InterlockedIncrement(&s->refs); *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE task_ar(MockTASink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE task_rel(MockTASink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE task_script(MockTASink *s, UINT32 p, UINT32 l, const DWRITE_SCRIPT_ANALYSIS *a) { (void)s; (void)p; (void)l; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE task_bp(MockTASink *s, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *bp)
{
    (void)pos;
    s->bp_calls++;
    CHECK(len == 300, "dwrite_text: SetLineBreakpoints len=%u", len);
    check_guest_buf(bp, "dwrite_text: SetLineBreakpoints bp");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE task_bidi(MockTASink *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r) { (void)s; (void)p; (void)l; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE task_num(MockTASink *s, UINT32 p, UINT32 l, IDWriteNumberSubstitution *n) { (void)s; (void)p; (void)l; (void)n; return S_OK; }

static void test_dwrite(void)
{
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    void *ff_vtbl[30];
    for (int i = 0; i < 30; i++) ff_vtbl[i] = (void *)mff_stub;
    ff_vtbl[0] = (void *)mff_qi;
    ff_vtbl[1] = (void *)mff_ar;
    ff_vtbl[2] = (void *)mff_rel;
    ff_vtbl[3] = (void *)mff_type;
    ff_vtbl[5] = (void *)mff_zero32;
    ff_vtbl[6] = (void *)mff_zero32;
    ff_vtbl[7] = (void *)mff_zero32;
    ff_vtbl[8] = (void *)mff_metrics;
    ff_vtbl[9] = (void *)mff_glyph_cnt;
    ff_vtbl[11] = (void *)mff_glyph_indices;
    ff_vtbl[12] = (void *)mff_try_table;
    ff_vtbl[13] = (void *)mff_rel_table;
    ff_vtbl[18] = (void *)mff_metrics1;
    ff_vtbl[23] = (void *)mff_design_adv;
    ff_vtbl[24] = (void *)mff_gdi_adv;
    ff_vtbl[28] = (void *)mff_vert_vars;
    ff_vtbl[29] = (void *)mff_has_vert;

    MockFontFace1 ff = { ff_vtbl, 1, 0, 0, 0, 0, 0 };

    /* 1. dwrite_tables.cpp: dwrite_run_advances via IDWriteFactory4::ComputeGlyphOrigins */
    IDWriteFactory4 *fac4 = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)fac, &IID_IDWriteFactory4_L, (void **)&fac4);
    CHECK(SUCCEEDED(hr) && fac4 != NULL, "QI IDWriteFactory4 hr=%#lx", (unsigned long)hr);
    if (fac4) {
        UINT16 gids[4] = { 10, 20, 30, 40 };
        DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)&ff, 20.0f, 4, gids, NULL, NULL, FALSE, 0 };
        D2D1_POINT_2F origins[4] = {};
        D2D1_POINT_2F base = { 0.0f, 0.0f };

        hr = IDWriteFactory4_ComputeGlyphOrigins(fac4, &run, DWRITE_MEASURING_MODE_NATURAL, base, NULL, origins);
        CHECK(SUCCEEDED(hr) && ff.design_adv_calls == 1, "ComputeGlyphOrigins natural hr=%#lx calls=%d", (unsigned long)hr, ff.design_adv_calls);
        CHECK(origins[1].x > 9.9f && origins[1].x < 10.1f, "ComputeGlyphOrigins natural origin[1].x=%.2f", origins[1].x);

        hr = IDWriteFactory4_ComputeGlyphOrigins(fac4, &run, DWRITE_MEASURING_MODE_GDI_CLASSIC, base, NULL, origins);
        CHECK(SUCCEEDED(hr) && ff.gdi_adv_calls == 1, "ComputeGlyphOrigins GDI hr=%#lx calls=%d", (unsigned long)hr, ff.gdi_adv_calls);
        CHECK(origins[1].x > 11.9f && origins[1].x < 12.1f, "ComputeGlyphOrigins GDI origin[1].x=%.2f", origins[1].x);

        /* SEH unwind inside GetDesignGlyphAdvances must release face ref cleanly */
        ff.throw_on_design_adv = 1;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IDWriteFactory4_ComputeGlyphOrigins(fac4, &run, DWRITE_MEASURING_MODE_NATURAL, base, NULL, origins);
            g_veh_armed = 0;
        }
        ff.throw_on_design_adv = 0;
        CHECK(g_veh_code == 0xE0001440u, "dwrite_tables SEH unwind caught");
        CHECK(ff.refs == 1, "dwrite_tables SEH unwind face refs=%ld (want 1)", (long)ff.refs);

        IUnknown_Release((IUnknown *)fac4);
    }

    /* 2. dwrite_text.cpp: simple_shape (GetGlyphIndices + GetVerticalGlyphVariants) & AnalyzeLineBreakpoints */
    IDWriteTextAnalyzer *ta = NULL;
    hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
    CHECK(SUCCEEDED(hr) && ta != NULL, "CreateTextAnalyzer hr=%#lx", (unsigned long)hr);
    if (ta) {
        const WCHAR *txt = L"Hello";
        DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
        UINT16 clusters[8] = {}, glyphs[8] = {};
        DWRITE_SHAPING_TEXT_PROPERTIES tprops[8] = {};
        DWRITE_SHAPING_GLYPH_PROPERTIES gprops[8] = {};
        UINT32 actual = 0;
        hr = IDWriteTextAnalyzer_GetGlyphs(ta, txt, 5, (IDWriteFontFace *)&ff, TRUE /* sideways */, FALSE,
                                           &sa, L"en-US", NULL, NULL, NULL, 0, 8,
                                           clusters, tprops, glyphs, gprops, &actual);
        CHECK(SUCCEEDED(hr) && actual == 5 && ff.get_glyphs_calls == 1 && ff.vert_calls == 1,
              "GetGlyphs sideways hr=%#lx actual=%u gi=%d vert=%d",
              (unsigned long)hr, actual, ff.get_glyphs_calls, ff.vert_calls);
        CHECK(glyphs[0] == (UINT16)('H' + 100), "GetGlyphs vert glyph[0]=%u", glyphs[0]);
        CHECK(ff.refs == 1, "GetGlyphs face refs=%ld", (long)ff.refs);

        /* Sibling: AnalyzeLineBreakpoints with 300 chars (>256 guest_array stack threshold) */
        WCHAR long_txt[301];
        for (int i = 0; i < 300; i++) long_txt[i] = (i % 7 == 6) ? L' ' : L'a';
        long_txt[300] = 0;
        void *src_vtbl[8] = { (void *)tas_qi, (void *)tas_ar, (void *)tas_rel, (void *)tas_text_at,
                              (void *)tas_text_before, (void *)tas_dir, (void *)tas_loc, (void *)tas_num };
        void *sink_vtbl[7] = { (void *)task_qi, (void *)task_ar, (void *)task_rel, (void *)task_script,
                               (void *)task_bp, (void *)task_bidi, (void *)task_num };
        MockTASrc msrc = { src_vtbl, 1, long_txt, 300 };
        MockTASink msink = { sink_vtbl, 1, 0 };
        hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, (IDWriteTextAnalysisSource *)&msrc, 0, 300,
                                                        (IDWriteTextAnalysisSink *)&msink);
        CHECK(SUCCEEDED(hr) && msink.bp_calls == 1, "AnalyzeLineBreakpoints hr=%#lx calls=%d", (unsigned long)hr, msink.bp_calls);
        IUnknown_Release((IUnknown *)ta);
    }
    IUnknown_Release((IUnknown *)fac);
}

/* =========================================================================
 * 3 & 4. Direct2D: d2d1_effect.cpp + d2d1_geom.cpp
 * ========================================================================= */
static const GUID IID_ID2D1Factory1_L      = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1EffectImpl_L    = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID IID_ID2D1TransformNode_L = { 0xb2efe1e7, 0x729f, 0x4102, { 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66 } };
static const GUID IID_ID2D1Transform_L     = { 0xef1a287d, 0x342a, 0x4f76, { 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b } };
static const GUID CLSID_RodGfxEffect       = { 0x1440cafe, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };

typedef struct {
    void **vtbl;
    LONG refs;
    int map_in_to_out_calls;
    int map_out_to_in_calls;
} MockFxNode;

static MockFxNode g_fx_impl, g_fx_xform;

static HRESULT STDMETHODCALLTYPE fx_qi(MockFxNode *s, REFIID r, void **out)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ID2D1EffectImpl_L) ||
        IsEqualGUID(r, &IID_ID2D1TransformNode_L) || IsEqualGUID(r, &IID_ID2D1Transform_L)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fx_ar(MockFxNode *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE fx_rel(MockFxNode *s) { return (ULONG)InterlockedDecrement(&s->refs); }

static UINT32 STDMETHODCALLTYPE fx_get_in_cnt(MockFxNode *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE fx_map_out_to_in(MockFxNode *s, const D2D1_RECT_L *out_r, D2D1_RECT_L *in_r, UINT32 n)
{
    (void)out_r;
    s->map_out_to_in_calls++;
    CHECK(n == 1, "d2d1_effect: MapOutputRectToInputRects n=%u", n);
    check_guest_buf(in_r, "d2d1_effect: MapOutputRectToInputRects req");
    for (UINT32 i = 0; i < n; i++) {
        in_r[i].left = 1; in_r[i].top = 2; in_r[i].right = 15; in_r[i].bottom = 16;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fx_map_in_to_out(MockFxNode *s, const D2D1_RECT_L *in_r, const D2D1_RECT_L *in_op,
                                                  UINT32 n, D2D1_RECT_L *out_r, D2D1_RECT_L *out_op)
{
    s->map_in_to_out_calls++;
    CHECK(n == 1, "d2d1_effect: MapInputRectsToOutputRect n=%u", n);
    check_guest_buf(in_r, "d2d1_effect: MapInputRectsToOutputRect in_rects");
    check_guest_buf(in_op, "d2d1_effect: MapInputRectsToOutputRect in_opaque");
    *out_r = in_r[0];
    *out_op = in_op[0];
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fx_map_invalid(MockFxNode *s, UINT32 idx, D2D1_RECT_L in_r, D2D1_RECT_L *out_r)
{
    (void)s; (void)idx; *out_r = in_r; return S_OK;
}
static void *g_fx_xform_vtbl[7] = {
    (void *)fx_qi, (void *)fx_ar, (void *)fx_rel,
    (void *)fx_get_in_cnt, (void *)fx_map_out_to_in, (void *)fx_map_in_to_out, (void *)fx_map_invalid
};

static HRESULT STDMETHODCALLTYPE fx_init(MockFxNode *s, void *ectx, void *graph)
{
    (void)s; (void)ectx;
    g_fx_xform.vtbl = g_fx_xform_vtbl;
    g_fx_xform.refs = 1;
    g_fx_xform.map_in_to_out_calls = 0;
    g_fx_xform.map_out_to_in_calls = 0;
    /* ID2D1TransformGraph::SetSingleTransformNode is slot 4 */
    typedef HRESULT (WINAPI *set_single_t)(void *, void *);
    return ((set_single_t)SLOT(graph, 4))(graph, &g_fx_xform);
}
static HRESULT STDMETHODCALLTYPE fx_prepare(MockFxNode *s, UINT32 ch) { (void)s; (void)ch; return S_OK; }
static HRESULT STDMETHODCALLTYPE fx_setgraph(MockFxNode *s, void *g) { (void)s; (void)g; return S_OK; }
static void *g_fx_impl_vtbl[6] = {
    (void *)fx_qi, (void *)fx_ar, (void *)fx_rel,
    (void *)fx_init, (void *)fx_prepare, (void *)fx_setgraph
};
static HRESULT STDMETHODCALLTYPE fx_factory(IUnknown **out)
{
    memset(&g_fx_impl, 0, sizeof g_fx_impl);
    g_fx_impl.vtbl = g_fx_impl_vtbl;
    g_fx_impl.refs = 1;
    *out = (IUnknown *)&g_fx_impl;
    return S_OK;
}

/* Custom ID2D1SimplifiedGeometrySink & ID2D1TessellationSink */
typedef struct {
    const ID2D1SimplifiedGeometrySinkVtbl *lpVtbl;
    LONG refs;
    int line_calls;
    const char *tag;
    int throw_on_lines;
} MockGeoSink;

static HRESULT STDMETHODCALLTYPE mgs_qi(IUnknown *s, REFIID r, void **o)
{
    (void)r; InterlockedIncrement(&((MockGeoSink *)s)->refs); *o = s; return S_OK;
}
static ULONG STDMETHODCALLTYPE mgs_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockGeoSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE mgs_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockGeoSink *)s)->refs); }
static void STDMETHODCALLTYPE mgs_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE mgs_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE mgs_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)s; (void)p; (void)b; }
static void STDMETHODCALLTYPE mgs_lines(ID2D1SimplifiedGeometrySink *iface, const D2D1_POINT_2F *pts, UINT32 n)
{
    MockGeoSink *s = (MockGeoSink *)iface;
    s->line_calls++;
    if (n) {
        /* Note: emit_path passes gpts + 1 for the 2nd AddLines call of a bezier;
         * VirtualQuery + < 0x7FFF0000 always hold, and HeapValidate holds for base pointer (gpts)
         * and for emit_loops / Widen which pass base pointer directly. Check VirtualQuery on all,
         * and HeapValidate on first call / emit_loops / Widen. */
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        SIZE_T r = VirtualQuery(pts, &mbi, sizeof mbi);
        CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
              "%s: AddLines pts=%p not committed guest VM", s->tag, pts);
#if !defined(_WIN64)
        CHECK((uintptr_t)pts < 0x7FFF0000u, "%s: i386 pts=%p >= 2GiB", s->tag, pts);
#endif
        if (s->line_calls == 1) {
            CHECK(HeapValidate(GetProcessHeap(), 0, pts) != 0,
                  "%s: AddLines base pts=%p failed HeapValidate", s->tag, pts);
        }
    }
    if (s->throw_on_lines) RaiseException(0xE0001440u, 0, 0, NULL);
}
static void STDMETHODCALLTYPE mgs_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)s; (void)b; (void)n; }
static void STDMETHODCALLTYPE mgs_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; (void)e; }
static HRESULT STDMETHODCALLTYPE mgs_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }

static const ID2D1SimplifiedGeometrySinkVtbl g_mgs_vtbl = {
    mgs_qi, mgs_ar, mgs_rel, mgs_fill, mgs_flags, mgs_begin, mgs_lines, mgs_beziers, mgs_end, mgs_close
};

typedef struct {
    const ID2D1TessellationSinkVtbl *lpVtbl;
    LONG refs;
    int tri_calls;
    int throw_on_tris;
} MockTessSink;

static HRESULT STDMETHODCALLTYPE mts_qi(IUnknown *s, REFIID r, void **o)
{
    (void)r; InterlockedIncrement(&((MockTessSink *)s)->refs); *o = s; return S_OK;
}
static ULONG STDMETHODCALLTYPE mts_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockTessSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE mts_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockTessSink *)s)->refs); }
static void STDMETHODCALLTYPE mts_tris(ID2D1TessellationSink *iface, const D2D1_TRIANGLE *tris, UINT32 n)
{
    MockTessSink *s = (MockTessSink *)iface;
    s->tri_calls++;
    CHECK(n > 0, "d2d1_geom: Tessellate AddTriangles n=%u", n);
    check_guest_buf(tris, "d2d1_geom: Tessellate AddTriangles triangles");
    if (s->throw_on_tris) RaiseException(0xE0001440u, 0, 0, NULL);
}
static HRESULT STDMETHODCALLTYPE mts_close(ID2D1TessellationSink *s) { (void)s; return S_OK; }

static const ID2D1TessellationSinkVtbl g_mts_vtbl = { mts_qi, mts_ar, mts_rel, mts_tris, mts_close };

static void test_d2d1(void)
{
    D2D1_FACTORY_OPTIONS fopt = { D2D1_DEBUG_LEVEL_NONE };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_L, &fopt, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory1 hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 4. d2d1_geom.cpp: emit_path, emit_loops, Tessellate, Widen */
    D2D1_ELLIPSE ell = { { 50.0f, 50.0f }, 30.0f, 20.0f };
    ID2D1EllipseGeometry *eg = NULL;
    hr = ID2D1Factory_CreateEllipseGeometry((ID2D1Factory *)fac, &ell, &eg);
    CHECK(SUCCEEDED(hr) && eg != NULL, "CreateEllipseGeometry hr=%#lx", (unsigned long)hr);
    if (eg) {
        MockGeoSink gs = { &g_mgs_vtbl, 1, 0, "d2d1_geom: Simplify/emit_path", 0 };
        hr = ID2D1Geometry_Simplify((ID2D1Geometry *)eg, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, NULL, 0.25f,
                                    (ID2D1SimplifiedGeometrySink *)&gs);
        CHECK(SUCCEEDED(hr) && gs.line_calls >= 2, "Simplify hr=%#lx calls=%d", (unsigned long)hr, gs.line_calls);

        gs.line_calls = 0; gs.tag = "d2d1_geom: Outline/emit_loops";
        hr = ID2D1Geometry_Outline((ID2D1Geometry *)eg, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&gs);
        CHECK(SUCCEEDED(hr) && gs.line_calls >= 1, "Outline hr=%#lx calls=%d", (unsigned long)hr, gs.line_calls);

        gs.line_calls = 0; gs.tag = "d2d1_geom: Widen";
        hr = ID2D1Geometry_Widen((ID2D1Geometry *)eg, 4.0f, NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&gs);
        CHECK(SUCCEEDED(hr) && gs.line_calls >= 1, "Widen hr=%#lx calls=%d", (unsigned long)hr, gs.line_calls);

        /* SEH unwind in Widen */
        gs.line_calls = 0; gs.throw_on_lines = 1;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            ID2D1Geometry_Widen((ID2D1Geometry *)eg, 4.0f, NULL, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&gs);
            g_veh_armed = 0;
        }
        gs.throw_on_lines = 0;
        CHECK(g_veh_code == 0xE0001440u, "d2d1_geom Widen SEH caught");

        MockTessSink ts = { &g_mts_vtbl, 1, 0, 0 };
        hr = ID2D1Geometry_Tessellate((ID2D1Geometry *)eg, NULL, 0.25f, (ID2D1TessellationSink *)&ts);
        CHECK(SUCCEEDED(hr) && ts.tri_calls == 1, "Tessellate hr=%#lx calls=%d", (unsigned long)hr, ts.tri_calls);

        /* SEH unwind in Tessellate */
        ts.throw_on_tris = 1;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            ID2D1Geometry_Tessellate((ID2D1Geometry *)eg, NULL, 0.25f, (ID2D1TessellationSink *)&ts);
            g_veh_armed = 0;
        }
        ts.throw_on_tris = 0;
        CHECK(g_veh_code == 0xE0001440u, "d2d1_geom Tessellate SEH caught");

        IUnknown_Release((IUnknown *)eg);
    }

    /* 3. d2d1_effect.cpp: custom_effect_bounds, custom_effect_draw, custom_effect_required */
    HMODULE hd3d11 = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                    const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pfn_D3D11CreateDevice pD3D11Create = hd3d11 ? (pfn_D3D11CreateDevice)(void *)GetProcAddress(hd3d11, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = pD3D11Create ? pD3D11Create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                     NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, &d3d_ctx) : E_FAIL;
    if (FAILED(hr) && pD3D11Create) {
        hr = pD3D11Create(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                          NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, &d3d_ctx);
    }
    CHECK(SUCCEEDED(hr) && d3d != NULL, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (d3d) {
        IDXGIDevice *dxgi = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)d3d, &IID_IDXGIDevice, (void **)&dxgi);
        CHECK(SUCCEEDED(hr) && dxgi != NULL, "QI IDXGIDevice hr=%#lx", (unsigned long)hr);
        if (dxgi) {
            ID2D1Device *d2dev = NULL;
            hr = ID2D1Factory1_CreateDevice(fac, dxgi, &d2dev);
            CHECK(SUCCEEDED(hr) && d2dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
            if (d2dev) {
                ID2D1DeviceContext *dc = NULL;
                hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
                if (dc) {
                    static const WCHAR xml[] =
                        L"<?xml version='1.0'?>"
                        L"<Effect>"
                        L"  <Property name='DisplayName' type='string' value='RodGfx'/>"
                        L"  <Property name='Author' type='string' value='Test'/>"
                        L"  <Property name='Category' type='string' value='Test'/>"
                        L"  <Property name='Description' type='string' value='Test'/>"
                        L"  <Inputs><Input name='Source'/></Inputs>"
                        L"</Effect>";
                    hr = ID2D1Factory1_RegisterEffectFromString(fac, &CLSID_RodGfxEffect, xml, NULL, 0, fx_factory);
                    CHECK(SUCCEEDED(hr), "RegisterEffectFromString hr=%#lx", (unsigned long)hr);

                    ID2D1Effect *fx = NULL;
                    hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_RodGfxEffect, &fx);
                    CHECK(SUCCEEDED(hr) && fx != NULL, "CreateEffect hr=%#lx", (unsigned long)hr);

                    D2D1_BITMAP_PROPERTIES1 bp = {};
                    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                    bp.dpiX = 96.0f; bp.dpiY = 96.0f;
                    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
                    D2D1_SIZE_U sz = { 16, 16 };
                    ID2D1Bitmap1 *bmp = NULL, *tgt = NULL;
                    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &bmp);
                    CHECK(SUCCEEDED(hr) && bmp != NULL, "CreateBitmap in hr=%#lx", (unsigned long)hr);
                    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &tgt);
                    CHECK(SUCCEEDED(hr) && tgt != NULL, "CreateBitmap tgt hr=%#lx", (unsigned long)hr);

                    if (fx && bmp && tgt) {
                        ((void (WINAPI *)(void *, UINT32, ID2D1Image *, BOOL))SLOT(fx, 14))(fx, 0, (ID2D1Image *)bmp, TRUE);
                        ID2D1Image *out_img = NULL;
                        ((void (WINAPI *)(void *, ID2D1Image **))SLOT(fx, 18))(fx, &out_img);

                        /* 3a: custom_effect_bounds -> MapInputRectsToOutputRect */
                        D2D1_RECT_F bounds = {};
                        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, out_img, &bounds);
                        CHECK(SUCCEEDED(hr) && g_fx_xform.map_in_to_out_calls >= 1,
                              "GetImageLocalBounds hr=%#lx calls=%d", (unsigned long)hr, g_fx_xform.map_in_to_out_calls);

                        /* 3b: custom_effect_draw -> MapOutputRectToInputRects */
                        int prev_out_to_in = g_fx_xform.map_out_to_in_calls;
                        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                        ID2D1DeviceContext_DrawImage(dc, out_img, NULL, NULL,
                                                     D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                                     D2D1_COMPOSITE_MODE_SOURCE_OVER);
                        hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                        CHECK(SUCCEEDED(hr) && g_fx_xform.map_out_to_in_calls > prev_out_to_in,
                              "DrawImage custom fx hr=%#lx calls=%d", (unsigned long)hr, g_fx_xform.map_out_to_in_calls);

                        /* 3c: custom_effect_required -> MapOutputRectToInputRects */
                        prev_out_to_in = g_fx_xform.map_out_to_in_calls;
                        D2D1_RECT_F render_r = { 0.0f, 0.0f, 16.0f, 16.0f };
                        D2D1_EFFECT_INPUT_DESCRIPTION ind = {};
                        ind.effect = fx;
                        ind.inputIndex = 0;
                        ind.inputRectangle = render_r;
                        D2D1_RECT_F req_r = {};
                        hr = ID2D1DeviceContext_GetEffectRequiredInputRectangles(dc, fx, &render_r, &ind, &req_r, 1);
                        CHECK(SUCCEEDED(hr) && g_fx_xform.map_out_to_in_calls > prev_out_to_in,
                              "GetEffectRequiredInputRectangles hr=%#lx calls=%d", (unsigned long)hr, g_fx_xform.map_out_to_in_calls);
                        CHECK(req_r.left == 1.0f && req_r.top == 2.0f && req_r.right == 15.0f && req_r.bottom == 16.0f,
                              "GetEffectRequiredInputRectangles req=(%.0f,%.0f,%.0f,%.0f)",
                              req_r.left, req_r.top, req_r.right, req_r.bottom);

                        if (out_img) IUnknown_Release((IUnknown *)out_img);
                    }
                    if (bmp) IUnknown_Release((IUnknown *)bmp);
                    if (tgt) IUnknown_Release((IUnknown *)tgt);
                    if (fx) IUnknown_Release((IUnknown *)fx);
                    ID2D1Factory1_UnregisterEffect(fac, &CLSID_RodGfxEffect);
                    IUnknown_Release((IUnknown *)dc);
                }
                IUnknown_Release((IUnknown *)d2dev);
            }
            IUnknown_Release((IUnknown *)dxgi);
        }
        if (d3d_ctx) IUnknown_Release((IUnknown *)d3d_ctx);
        IUnknown_Release((IUnknown *)d3d);
    }
    IUnknown_Release((IUnknown *)fac);
}

/* =========================================================================
 * 5. WIC: wic.cpp (wic_palette_get, wic_palette_set, wic_stream_bytes,
 *    Converter::CopyPixels, Bitmap::data)
 * ========================================================================= */
typedef struct {
    const IWICPaletteVtbl *lpVtbl;
    LONG refs;
    int get_colors_calls;
    int init_custom_calls;
    UINT expect_n;
    const WICColor *last_init_ptr;
} MockWicPalette;

static HRESULT STDMETHODCALLTYPE mwp_qi(IWICPalette *p, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IWICPalette)) {
        InterlockedIncrement(&((MockWicPalette *)p)->refs); *o = p; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mwp_ar(IWICPalette *p) { return (ULONG)InterlockedIncrement(&((MockWicPalette *)p)->refs); }
static ULONG STDMETHODCALLTYPE mwp_rel(IWICPalette *p) { return (ULONG)InterlockedDecrement(&((MockWicPalette *)p)->refs); }
static HRESULT STDMETHODCALLTYPE mwp_init_pre(IWICPalette *p, WICBitmapPaletteType t, BOOL tr) { (void)p; (void)t; (void)tr; return S_OK; }
static HRESULT STDMETHODCALLTYPE mwp_init_custom(IWICPalette *iface, WICColor *c, UINT n)
{
    MockWicPalette *p = (MockWicPalette *)iface;
    p->init_custom_calls++;
    p->last_init_ptr = c;
    CHECK(n == p->expect_n, "wic: InitializeCustom n=%u (want %u)", n, p->expect_n);
    if (n) check_guest_buf(c, "wic: wic_palette_set InitializeCustom colors");
    else CHECK(c == NULL, "wic: wic_palette_set n==0 must pass NULL, got=%p", c);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mwp_init_bmp(IWICPalette *p, IWICBitmapSource *s, UINT c, BOOL t) { (void)p; (void)s; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mwp_init_pal(IWICPalette *p, IWICPalette *s) { (void)p; (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mwp_get_type(IWICPalette *p, WICBitmapPaletteType *t) { (void)p; *t = WICBitmapPaletteTypeCustom; return S_OK; }
static HRESULT STDMETHODCALLTYPE mwp_get_cnt(IWICPalette *p, UINT *n) { (void)p; *n = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE mwp_get_colors(IWICPalette *iface, UINT n, WICColor *c, UINT *actual)
{
    MockWicPalette *p = (MockWicPalette *)iface;
    p->get_colors_calls++;
    CHECK(n == 4, "wic: GetColors n=%u", n);
    check_guest_buf(c, "wic: wic_palette_get GetColors colors");
    for (UINT i = 0; i < n; i++) c[i] = 0xFF102030u + i;
    *actual = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mwp_bool_false(IWICPalette *p, BOOL *b) { (void)p; *b = FALSE; return S_OK; }

static const IWICPaletteVtbl g_mwp_vtbl = {
    mwp_qi, mwp_ar, mwp_rel, mwp_init_pre, mwp_init_custom, mwp_init_bmp, mwp_init_pal,
    mwp_get_type, mwp_get_cnt, mwp_get_colors, mwp_bool_false, mwp_bool_false, mwp_bool_false
};

typedef struct {
    const IWICBitmapSourceVtbl *lpVtbl;
    LONG refs;
    int copy_calls;
    const char *tag;
    int throw_on_copy;
} MockWicSrc;

static HRESULT STDMETHODCALLTYPE mws_qi(IWICBitmapSource *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IWICBitmapSource)) {
        InterlockedIncrement(&((MockWicSrc *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mws_ar(IWICBitmapSource *s) { return (ULONG)InterlockedIncrement(&((MockWicSrc *)s)->refs); }
static ULONG STDMETHODCALLTYPE mws_rel(IWICBitmapSource *s) { return (ULONG)InterlockedDecrement(&((MockWicSrc *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mws_size(IWICBitmapSource *s, UINT *w, UINT *h) { (void)s; *w = 4; *h = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_fmt(IWICBitmapSource *s, WICPixelFormatGUID *f) { (void)s; *f = GUID_WICPixelFormat32bppBGRA; return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_res(IWICBitmapSource *s, double *x, double *y) { (void)s; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_pal(IWICBitmapSource *s, IWICPalette *p) { (void)s; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT STDMETHODCALLTYPE mws_copy(IWICBitmapSource *iface, const WICRect *rc, UINT stride, UINT cb, BYTE *buf)
{
    MockWicSrc *s = (MockWicSrc *)iface;
    (void)rc; (void)stride;
    s->copy_calls++;
    check_guest_buf(buf, s->tag);
    if (s->throw_on_copy) RaiseException(0xE0001440u, 0, 0, NULL);
    memset(buf, 0x5A, cb);
    return S_OK;
}
static const IWICBitmapSourceVtbl g_mws_vtbl = {
    mws_qi, mws_ar, mws_rel, mws_size, mws_fmt, mws_res, mws_pal, mws_copy
};

/* Minimal 1x1 24bpp BMP (58 bytes) in a custom IStream */
static const BYTE g_bmp1x1[58] = {
    'B','M', 58,0,0,0, 0,0, 0,0, 54,0,0,0,
    40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 24,0, 0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0x11,0x22,0x33,0x00
};
typedef struct { const IStreamVtbl *lpVtbl; LONG refs; ULONG pos; int read_calls; } MockBmpStream;
static HRESULT STDMETHODCALLTYPE mbs_qi(IStream *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IStream) || IsEqualGUID(r, &IID_ISequentialStream)) {
        InterlockedIncrement(&((MockBmpStream *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbs_ar(IStream *s) { return (ULONG)InterlockedIncrement(&((MockBmpStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbs_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((MockBmpStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbs_read(IStream *iface, void *pv, ULONG cb, ULONG *got)
{
    MockBmpStream *s = (MockBmpStream *)iface;
    s->read_calls++;
    /* Skip the small stack sniff Read (<=64B) — check the bulk wic_stream_bytes Read (ask==58 or 65536) */
    if (s->read_calls >= 2) check_guest_buf(pv, "wic: wic_stream_bytes Read buf");
    ULONG avail = s->pos < sizeof(g_bmp1x1) ? (ULONG)(sizeof(g_bmp1x1) - s->pos) : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) { memcpy(pv, g_bmp1x1 + s->pos, n); s->pos += n; }
    if (got) *got = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE mbs_write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_seek(IStream *iface, LARGE_INTEGER mv, DWORD org, ULARGE_INTEGER *np)
{
    MockBmpStream *s = (MockBmpStream *)iface;
    LONGLONG base = (org == STREAM_SEEK_CUR) ? (LONGLONG)s->pos : (org == STREAM_SEEK_END) ? (LONGLONG)sizeof(g_bmp1x1) : 0;
    LONGLONG p = base + mv.QuadPart;
    if (p < 0) return STG_E_INVALIDFUNCTION;
    s->pos = (ULONG)p;
    if (np) np->QuadPart = (ULONGLONG)s->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mbs_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = sizeof(g_bmp1x1);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbs_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_mbs_vtbl = {
    mbs_qi, mbs_ar, mbs_rel, mbs_read, mbs_write, mbs_seek, mbs_setsize,
    mbs_copyto, mbs_commit, mbs_revert, mbs_lock, mbs_unlock, mbs_stat, mbs_clone
};

static void test_wic(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IWICImagingFactory *fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 5a. wic_palette_get (IWICPalette::InitializeFromPalette) */
    MockWicPalette mpal = { &g_mwp_vtbl, 1, 0, 0, 4, NULL };
    IWICPalette *pal = NULL;
    hr = IWICImagingFactory_CreatePalette(fac, &pal);
    CHECK(SUCCEEDED(hr) && pal != NULL, "CreatePalette hr=%#lx", (unsigned long)hr);
    if (pal) {
        hr = IWICPalette_InitializeFromPalette(pal, (IWICPalette *)&mpal);
        CHECK(SUCCEEDED(hr) && mpal.get_colors_calls == 1,
              "InitializeFromPalette hr=%#lx calls=%d", (unsigned long)hr, mpal.get_colors_calls);

        /* 5b. wic_palette_set (Bitmap::CopyPalette -> guest IWICPalette::InitializeCustom, non-empty & empty n==0) */
        IWICBitmap *ibmp = NULL;
        hr = IWICImagingFactory_CreateBitmap(fac, 2, 2, &GUID_WICPixelFormat8bppIndexed, WICBitmapCacheOnLoad, &ibmp);
        CHECK(SUCCEEDED(hr) && ibmp != NULL, "CreateBitmap indexed hr=%#lx", (unsigned long)hr);
        if (ibmp) {
            mpal.expect_n = 0;
            hr = IWICBitmap_CopyPalette(ibmp, (IWICPalette *)&mpal);
            CHECK(SUCCEEDED(hr) && mpal.init_custom_calls == 1 && mpal.last_init_ptr == NULL,
                  "Bitmap::CopyPalette empty hr=%#lx calls=%d ptr=%p", (unsigned long)hr, mpal.init_custom_calls, mpal.last_init_ptr);
            mpal.expect_n = 4;
            hr = IWICBitmap_SetPalette(ibmp, pal);
            CHECK(SUCCEEDED(hr), "Bitmap::SetPalette hr=%#lx", (unsigned long)hr);
            hr = IWICBitmap_CopyPalette(ibmp, (IWICPalette *)&mpal);
            CHECK(SUCCEEDED(hr) && mpal.init_custom_calls == 2,
                  "Bitmap::CopyPalette hr=%#lx calls=%d", (unsigned long)hr, mpal.init_custom_calls);
            IWICBitmap_Release(ibmp);
        }

        /* 5b2. wic_read_source (want == spf) via IWICPalette::InitializeFromBitmap + SEH unwind */
        MockWicSrc rsrc = { &g_mws_vtbl, 1, 0, "wic: wic_read_source same-fmt gbuf", 0 };
        hr = IWICPalette_InitializeFromBitmap(pal, (IWICBitmapSource *)&rsrc, 4, FALSE);
        CHECK(SUCCEEDED(hr) && rsrc.copy_calls == 1,
              "InitializeFromBitmap same-fmt hr=%#lx calls=%d", (unsigned long)hr, rsrc.copy_calls);
        rsrc.throw_on_copy = 1;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IWICPalette_InitializeFromBitmap(pal, (IWICBitmapSource *)&rsrc, 4, FALSE);
            g_veh_armed = 0;
        }
        rsrc.throw_on_copy = 0;
        CHECK(g_veh_code == 0xE0001440u, "wic_read_source same-fmt SEH unwind caught");

        IWICPalette_Release(pal);
    }

    /* 5c. Converter::CopyPixels -> guest IWICBitmapSource::CopyPixels */
    MockWicSrc msrc = { &g_mws_vtbl, 1, 0, "wic: Converter::CopyPixels tmp", 0 };
    IWICFormatConverter *conv = NULL;
    hr = IWICImagingFactory_CreateFormatConverter(fac, &conv);
    CHECK(SUCCEEDED(hr) && conv != NULL, "CreateFormatConverter hr=%#lx", (unsigned long)hr);
    if (conv) {
        hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)&msrc, &GUID_WICPixelFormat32bppRGBA,
                                            WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        CHECK(SUCCEEDED(hr), "FormatConverter::Initialize hr=%#lx", (unsigned long)hr);
        BYTE out[4 * 4 * 4] = {};
        hr = IWICFormatConverter_CopyPixels(conv, NULL, 16, sizeof out, out);
        CHECK(SUCCEEDED(hr) && msrc.copy_calls == 1, "FormatConverter::CopyPixels hr=%#lx calls=%d", (unsigned long)hr, msrc.copy_calls);
        IWICFormatConverter_Release(conv);
    }

    /* 5d. CreateBitmapFromSource + BitmapLock::GetDataPointer */
    msrc.copy_calls = 0; msrc.tag = "wic: CreateBitmapFromSource bm->data";
    IWICBitmap *bmp = NULL;
    hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)&msrc, WICBitmapCacheOnLoad, &bmp);
    CHECK(SUCCEEDED(hr) && bmp != NULL && msrc.copy_calls == 1,
          "CreateBitmapFromSource hr=%#lx calls=%d", (unsigned long)hr, msrc.copy_calls);
    if (bmp) {
        IWICBitmapLock *lk = NULL;
        WICRect r = { 0, 0, 4, 4 };
        hr = IWICBitmap_Lock(bmp, &r, WICBitmapLockRead, &lk);
        CHECK(SUCCEEDED(hr) && lk != NULL, "Bitmap::Lock hr=%#lx", (unsigned long)hr);
        if (lk) {
            UINT cb = 0; BYTE *ptr = NULL;
            hr = IWICBitmapLock_GetDataPointer(lk, &cb, &ptr);
            CHECK(SUCCEEDED(hr), "BitmapLock::GetDataPointer hr=%#lx", (unsigned long)hr);
            check_guest_buf(ptr, "wic: BitmapLock::GetDataPointer");
            IWICBitmapLock_Release(lk);
        }
        IWICBitmap_Release(bmp);
    }

    /* 5e. wic_stream_bytes -> guest IStream::Read */
    MockBmpStream mbs = { &g_mbs_vtbl, 1, 0, 0 };
    IWICBitmapDecoder *dec = NULL;
    hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)&mbs, NULL, WICDecodeMetadataCacheOnLoad, &dec);
    CHECK(SUCCEEDED(hr) && dec != NULL && mbs.read_calls >= 2,
          "CreateDecoderFromStream hr=%#lx reads=%d", (unsigned long)hr, mbs.read_calls);
    if (dec) IWICBitmapDecoder_Release(dec);

    IWICImagingFactory_Release(fac);
}

/* =========================================================================
 * 6. devenum.cpp: deliver() CM_Register_Notification (types 0, 1, 2) + type 3
 * ========================================================================= */
static const GUID g_hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static HANDLE g_ev_if_arr, g_ev_if_rem, g_ev_inst_start, g_ev_inst_rem, g_ev_hdl_rem;
static volatile LONG g_if_arr_cnt, g_if_rem_cnt, g_inst_enum_cnt, g_inst_start_cnt, g_inst_rem_cnt, g_hdl_rem_cnt;
static volatile LONG g_wm_arr_cnt, g_wm_rem_cnt;
static WCHAR g_hot_path[512];

static DWORD WINAPI cm_iface_cb(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD sz)
{
    (void)h; (void)ctx;
    CHECK(sz >= sizeof(CM_NOTIFY_EVENT_DATA), "devenum: iface cb sz=%lu", (unsigned long)sz);
    check_guest_buf(data, "devenum: CM iface callback EventData");
    if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) {
        wcsncpy(g_hot_path, data->u.DeviceInterface.SymbolicLink, 511);
        g_hot_path[511] = 0;
        InterlockedIncrement(&g_if_arr_cnt);
        SetEvent(g_ev_if_arr);
    } else if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL) {
        InterlockedIncrement(&g_if_rem_cnt);
        SetEvent(g_ev_if_rem);
    }
    return ERROR_SUCCESS;
}

static DWORD WINAPI cm_inst_cb(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD sz)
{
    (void)h; (void)ctx; (void)sz;
    check_guest_buf(data, "devenum: CM instance callback EventData");
    if (action == CM_NOTIFY_ACTION_DEVICEINSTANCEENUMERATED) InterlockedIncrement(&g_inst_enum_cnt);
    else if (action == CM_NOTIFY_ACTION_DEVICEINSTANCESTARTED) { InterlockedIncrement(&g_inst_start_cnt); SetEvent(g_ev_inst_start); }
    else if (action == CM_NOTIFY_ACTION_DEVICEINSTANCEREMOVED) { InterlockedIncrement(&g_inst_rem_cnt); SetEvent(g_ev_inst_rem); }
    return ERROR_SUCCESS;
}

static DWORD WINAPI cm_hdl_cb(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD sz)
{
    (void)h; (void)ctx; (void)sz;
    check_guest_buf(data, "devenum: CM handle callback EventData");
    if (action == CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE) {
        InterlockedIncrement(&g_hdl_rem_cnt);
        SetEvent(g_ev_hdl_rem);
    }
    return ERROR_SUCCESS;
}

static LRESULT CALLBACK dev_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DEVICECHANGE && (wp == DBT_DEVICEARRIVAL || wp == DBT_DEVICEREMOVECOMPLETE)) {
        DEV_BROADCAST_HDR *hdr = (DEV_BROADCAST_HDR *)lp;
        if (hdr && hdr->dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE) {
            check_guest_buf((const void *)lp, "devenum: WM_DEVICECHANGE lParam");
            if (wp == DBT_DEVICEARRIVAL) InterlockedIncrement(&g_wm_arr_cnt);
            else InterlockedIncrement(&g_wm_rem_cnt);
        }
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump_until(volatile LONG *cnt, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while (!*cnt && (LONG)(end - GetTickCount()) > 0) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 25, QS_ALLINPUT);
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
}

static void send_hid_cmd(HANDLE pad, BYTE cmd)
{
    BYTE out[2] = { 0, cmd };
    DWORD n = 0;
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(WriteFile(pad, out, 2, &n, &ov) || GetLastError() == ERROR_IO_PENDING, "send_hid_cmd 0x%02X", cmd);
    WaitForSingleObject(ov.hEvent, 2000);
    CloseHandle(ov.hEvent);
}

static void test_devenum(void)
{
    WCHAR pad_path[512] = {};
    for (int attempt = 0; attempt < 100 && !pad_path[0]; attempt++) {
        HDEVINFO set = SetupDiGetClassDevsW(&g_hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set != INVALID_HANDLE_VALUE) {
            SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
            if (SetupDiEnumDeviceInterfaces(set, NULL, &g_hid_guid, 0, &ifd)) {
                BYTE buf[1024];
                SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
                det->cbSize = sizeof *det;
                if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL))
                    wcsncpy(pad_path, det->DevicePath, 511);
            }
            SetupDiDestroyDeviceInfoList(set);
        }
        if (!pad_path[0]) Sleep(20);
    }
    CHECK(pad_path[0] != 0, "devenum: found fake HID pad");
    if (!pad_path[0]) return;

    HANDLE pad = CreateFileW(pad_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(pad != INVALID_HANDLE_VALUE, "devenum: open fake pad gle=%lu", (unsigned long)GetLastError());
    if (pad == INVALID_HANDLE_VALUE) return;

    g_ev_if_arr = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_if_rem = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_inst_start = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_inst_rem = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ev_hdl_rem = CreateEventW(NULL, FALSE, FALSE, NULL);

    CM_NOTIFY_FILTER f0 = {};
    f0.cbSize = sizeof f0;
    f0.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
    f0.u.DeviceInterface.ClassGuid = g_hid_guid;
    HCMNOTIFICATION nh0 = NULL;
    CHECK(CM_Register_Notification(&f0, NULL, cm_iface_cb, &nh0) == CR_SUCCESS && nh0, "CM_Register_Notification iface");

    CM_NOTIFY_FILTER f2 = {};
    f2.cbSize = sizeof f2;
    f2.Flags = CM_NOTIFY_FILTER_FLAG_ALL_DEVICE_INSTANCES;
    f2.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE;
    HCMNOTIFICATION nh2 = NULL;
    CHECK(CM_Register_Notification(&f2, NULL, cm_inst_cb, &nh2) == CR_SUCCESS && nh2, "CM_Register_Notification inst");

    WNDCLASSW wc = {};
    wc.lpfnWndProc = dev_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"RodGfxDevWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"RodGfxDevWnd", L"", 0, 0, 0, 8, 8, NULL, NULL, wc.hInstance, NULL);
    DEV_BROADCAST_DEVICEINTERFACE_W dbf = { sizeof dbf, DBT_DEVTYP_DEVICEINTERFACE, 0, g_hid_guid, { 0 } };
    HDEVNOTIFY dn = RegisterDeviceNotificationW(hwnd, &dbf, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(dn != NULL, "RegisterDeviceNotificationW");

    /* Plug synthetic vendor HID device (pump messages so SendMessageTimeout never stalls watcher) */
    send_hid_cmd(pad, 0xAA);
    pump_until(&g_wm_arr_cnt, 5000);
    CHECK(WaitForSingleObject(g_ev_if_arr, 5000) == WAIT_OBJECT_0, "devenum: iface arrival");
    CHECK(WaitForSingleObject(g_ev_inst_start, 5000) == WAIT_OBJECT_0, "devenum: inst started");
    CHECK(g_if_arr_cnt >= 1 && g_inst_enum_cnt >= 1 && g_inst_start_cnt >= 1 && g_wm_arr_cnt >= 1,
          "devenum arrival counts: if=%ld ie=%ld is=%ld wm=%ld",
          (long)g_if_arr_cnt, (long)g_inst_enum_cnt, (long)g_inst_start_cnt, (long)g_wm_arr_cnt);

    /* Open hotplugged device handle and register CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE (r->type == 1) */
    HANDLE hdev = CreateFileW(g_hot_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hdev != INVALID_HANDLE_VALUE, "devenum: open hotplugged dev gle=%lu", (unsigned long)GetLastError());
    HCMNOTIFICATION nh1 = NULL;
    if (hdev != INVALID_HANDLE_VALUE) {
        CM_NOTIFY_FILTER f1 = {};
        f1.cbSize = sizeof f1;
        f1.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE;
        f1.u.DeviceHandle.hTarget = hdev;
        CHECK(CM_Register_Notification(&f1, NULL, cm_hdl_cb, &nh1) == CR_SUCCESS && nh1, "CM_Register_Notification handle");
    }

    /* Unplug synthetic vendor HID device (pump messages so SendMessageTimeout completes before nh1 callback!) */
    send_hid_cmd(pad, 0xBB);
    pump_until(&g_wm_rem_cnt, 5000);
    CHECK(WaitForSingleObject(g_ev_if_rem, 5000) == WAIT_OBJECT_0, "devenum: iface removal");
    CHECK(WaitForSingleObject(g_ev_inst_rem, 5000) == WAIT_OBJECT_0, "devenum: inst removal");
    if (nh1) CHECK(WaitForSingleObject(g_ev_hdl_rem, 5000) == WAIT_OBJECT_0, "devenum: handle removal");
    CHECK(g_if_rem_cnt >= 1 && g_inst_rem_cnt >= 1 && g_hdl_rem_cnt >= 1 && g_wm_rem_cnt >= 1,
          "devenum removal counts: if=%ld ir=%ld hdl=%ld wm=%ld",
          (long)g_if_rem_cnt, (long)g_inst_rem_cnt, (long)g_hdl_rem_cnt, (long)g_wm_rem_cnt);

    if (nh1) CM_Unregister_Notification(nh1);
    if (hdev != INVALID_HANDLE_VALUE) CloseHandle(hdev);
    if (nh0) CM_Unregister_Notification(nh0);
    if (nh2) CM_Unregister_Notification(nh2);
    if (dn) UnregisterDeviceNotification(dn);
    DestroyWindow(hwnd);
    CloseHandle(pad);
    CloseHandle(g_ev_if_arr); CloseHandle(g_ev_if_rem);
    CloseHandle(g_ev_inst_start); CloseHandle(g_ev_inst_rem);
    CloseHandle(g_ev_hdl_rem);
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    test_dwrite();
    test_d2d1();
    test_wic();
    test_devenum();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fail == 0) {
        printf("TEST_H16_RODGFX_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H16_RODGFX_1440 FAILED (%ld failed, %ld passed)\n", (long)g_fail, (long)g_pass);
    return 1;
}
