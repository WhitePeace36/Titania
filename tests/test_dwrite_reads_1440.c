/* Wave 1440: DirectWrite takes every count, size, position and pointer of the program once.
 *
 * The program's objects (font face, inline object, trimming sign, font file, font face reference, text format, drawing
 * effect, font collection) and its other threads may change a structure, an array or the layout itself between two reads.
 * The call then goes on with what it read first: right results, nothing outside its blocks, no freed memory.
 *
 * Inferred for Windows (the old runtime ended the process or gave random results in each of them): the results are those
 * of the first read. A change before the first read or between two calls counts for the next call.
 *
 * Recorded on Windows 11 10.0.26100 (sweep179): what the AddRef or Release of a drawing effect may do with the layout
 * (q1440.effect.*, "rows", "addref", "gone") and how long names may be (q1440.names.*, "locale"). An object that leaves a
 * call for good leaves a layout that works (inferred: the old runtime crashed or hung). What an inline object, a trimming sign
 * or a font collection that calls the layout back gets, and what the calls then answer (q1440.callback.inline.*, sweep204
 * q1440.sign.*, q1440.find.*, "asks", "find"); locale names (sweep204, sweep205 q1440.locale.*, "names").
 *
 * No argument: every case but "length" (a run of its own: MALLOC_PERTURB_ would fill its 4 GB). "NAME": one of them. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c) && ++g_fail <= 20) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
static const DWRITE_TEXT_RANGE g_all = { 0, 1000 };
static IDWriteFactory3 *g_f;
static IDWriteFactory *g_f0;
static IDWriteFontFace *g_face;
static IDWriteTextFormat *g_fmt;

/* the program replaces methods of one object: it gets a copy of its vtable */
static void *own_vtable(void *obj)
{
    void **vt = malloc(128 * sizeof *vt);
    memcpy(vt, *(void ***)obj, 128 * sizeof *vt);
    return *(void ***)obj = vt;
}
static HRESULT STDMETHODCALLTYPE any_qi(IUnknown *o, REFIID r, void **out) { (void)r; *out = o; return S_OK; }
static HRESULT STDMETHODCALLTYPE no_qi(IUnknown *o, REFIID r, void **out) { (void)o; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE any_ref(IUnknown *o) { (void)o; return 1; }

static IDWriteFontFace *arial_font(DWRITE_FONT_WEIGHT weight)
{
    IDWriteFontCollection *c = NULL; IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL;
    UINT32 i = 0; BOOL ex = FALSE;
    CHECK(!IDWriteFactory_GetSystemFontCollection(g_f0, &c, FALSE) && !IDWriteFontCollection_FindFamilyName(c, L"Arial", &i, &ex), "Arial");
    CHECK(!IDWriteFontCollection_GetFontFamily(c, ex ? i : 0, &fam) && !IDWriteFontFamily_GetFirstMatchingFont(fam, weight, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font) && !IDWriteFont_CreateFontFace(font, &face), "face");
    IDWriteFont_Release(font); IDWriteFontFamily_Release(fam); IDWriteFontCollection_Release(c);
    return face;
}
static IDWriteFontFace *arial(void) { return arial_font(DWRITE_FONT_WEIGHT_NORMAL); }
static IDWriteTextLayout *layout(const WCHAR *text, FLOAT w)
{
    IDWriteTextLayout *l = NULL;
    CHECK(!IDWriteFactory_CreateTextLayout(g_f0, text, lstrlenW(text), g_fmt, w, 200, &l), "layout");
    return l;
}
static FLOAT text_width(IDWriteTextLayout *l) { DWRITE_TEXT_METRICS m = { 0 }; HRESULT hr = IDWriteTextLayout_GetMetrics(l, &m); CHECK(!hr, "%#lx", hr); return m.width; }

/* ---- another thread flips a value for a fifth of a second */
static struct { volatile LONG on; volatile ULONG_PTR *p; int size; ULONG_PTR a, b; } g_flip;
static DWORD WINAPI flip_thread(void *arg)
{
    (void)arg;
    for (int i = 0; g_flip.on; i++) {
        ULONG_PTR v = i & 1 ? g_flip.a : g_flip.b;
        if (g_flip.size == 2) *(volatile WORD *)g_flip.p = (WORD)v;
        else if (g_flip.size == 4) *(volatile DWORD *)g_flip.p = (DWORD)v;
        else *g_flip.p = v;
        for (int k = 0; k < (i * 7 & 63); k++) YieldProcessor();
    }
    return 0;
}
static HANDLE flip(void *p, int size, ULONG_PTR a, ULONG_PTR b)
{
    g_flip.p = p; g_flip.size = size; g_flip.a = a; g_flip.b = b; g_flip.on = 1;
    return CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
}
static void flip_end(HANDLE t) { g_flip.on = 0; WaitForSingleObject(t, INFINITE); CloseHandle(t); }
#define RACE(p, size, a, b) for (struct { HANDLE t; ULONGLONG end; } r_ = { flip(p, size, a, b), GetTickCount64() + 200 }; r_.t; ) \
    for (int more_ = 1; more_ || (flip_end(r_.t), r_.t = NULL); more_ = GetTickCount64() < r_.end)

/* ---- glyph runs: a method of the font face changes the count */
static DWRITE_GLYPH_RUN g_run;
static UINT32 g_count;
static HRESULT (STDMETHODCALLTYPE *g_advances)(IDWriteFontFace1 *, UINT32, const UINT16 *, INT32 *, BOOL);
static HRESULT (STDMETHODCALLTYPE *g_metrics)(IDWriteFontFace1 *, const UINT16 *, UINT32, DWRITE_GLYPH_METRICS *, BOOL);
static HRESULT STDMETHODCALLTYPE my_advances(IDWriteFontFace1 *f, UINT32 n, const UINT16 *g, INT32 *a, BOOL side)
{
    HRESULT hr = g_advances(f, n, g, a, side);
    if (g_count) g_run.glyphCount = g_count;
    return hr;
}
static HRESULT STDMETHODCALLTYPE my_metrics(IDWriteFontFace1 *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side)
{
    HRESULT hr = g_metrics(f, g, n, m, side);
    if (g_count) g_run.glyphCount = g_count;
    return hr;
}
static void case_origins(void)
{
    enum { N = 64 };
    UINT16 g[N]; FLOAT adv[N]; UINT32 cp = 'W'; IDWriteFontFace *face = arial();
    IDWriteFactory4 *f4 = NULL; IDWriteFontFace1 *f1 = NULL;
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory4, (void **)&f4) && !IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&f1), "interfaces");
    IDWriteFontFace_GetGlyphIndices(face, &cp, 1, g);
    for (int i = 0; i < N; i++) { g[i] = g[0]; adv[i] = 5; }
    IDWriteFontFace1Vtbl *vt = own_vtable(f1);
    g_advances = vt->GetDesignGlyphAdvances; vt->GetDesignGlyphAdvances = my_advances;
    g_metrics = vt->GetDesignGlyphMetrics; vt->GetDesignGlyphMetrics = my_metrics;
    for (int k = 0; k < 8; k++) {   /* right to left (the metrics too), with advances of its own, more or fewer glyphs */
        D2D1_POINT_2F at = { 100, 50 }, want[N], got[N];
        DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)f1, 20, 3, g, k & 2 ? adv : NULL, NULL, FALSE, k & 1 };
        memset(want, 0x55, sizeof want); memset(got, 0x55, sizeof got);
        g_run = run; g_count = 0;
        CHECK(!IDWriteFactory4_ComputeGlyphOrigins(f4, &g_run, DWRITE_MEASURING_MODE_NATURAL, at, NULL, want) && want[2].x != want[0].x, "origins %d", k);
        g_count = k & 4 ? 1 : N;
        CHECK(!IDWriteFactory4_ComputeGlyphOrigins(f4, &g_run, DWRITE_MEASURING_MODE_NATURAL, at, NULL, got), "origins %d", k);
        CHECK(!memcmp(got, want, sizeof got), "%d: the first count was 3, now %u; origins %g %g %g | %g", k, g_run.glyphCount, got[0].x, got[1].x, got[2].x, got[3].x);
    }
    g_count = 0;
    IDWriteFontFace1_Release(f1); IDWriteFontFace_Release(face); IDWriteFactory4_Release(f4);
}
/* the count changes while CreateGlyphRunAnalysis asks our own face */
static void case_analysis(void)
{
    enum { N = 8 };
    static UINT16 g[N]; UINT32 cp = ' ';
    IDWriteFontFace_GetGlyphIndices(g_face, &cp, 1, g);
    for (int i = 1; i < N; i++) g[i] = g[0];
    DWRITE_GLYPH_RUN run = { g_face, 20, 1, g, NULL, NULL, FALSE, 0 };
    RACE(&run.glyphCount, 4, 1, N) {
        IDWriteGlyphRunAnalysis *a = NULL; RECT r;
        HRESULT hr = IDWriteFactory_CreateGlyphRunAnalysis(g_f0, &run, 1, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &a);
        CHECK(!hr && a, "%#lx", hr);
        if (!a) continue;
        CHECK(!IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) && IsRectEmpty(&r), "blanks have no ink");
        IDWriteGlyphRunAnalysis_Release(a);
    }
}

/* ---- an inline object and a trimming sign that change the layout and ask it again */
static IDWriteTextLayout *g_lay;
static void grow(void)
{
    for (UINT32 i = 0; i < 40; i++) { DWRITE_TEXT_RANGE r = { i, 1 }; CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 20.0f + i, r), "size"); }
    CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, 90), "width");
    text_width(g_lay);
}
/* a call of the program that never returns: by longjmp, by an exception, or with its thread */
static jmp_buf g_out;
static void leave(int way)
{
    if (way == 2) ExitThread(7);
    if (way == 1) RaiseException(0xE0001440, 0, 0, NULL);
    longjmp(g_out, 1);
}
static LONG CALLBACK leave_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001440) longjmp(g_out, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
/* a drawing effect. Its last Release makes all ranges the same (0), changes the layout and asks it (1), or leaves (2 to 4);
 * its AddRef changes the ranges and asks the layout (1), leaves (3 to 5), or asks the layout and that call is left half way
 * (6). 9: the next one of them calls act(); 8: the last Release does, and AddRef and Release of the layout */
static LONG g_refs, g_asked;
static int g_last, g_hook;
static int g_change;
static void act(void);
static ULONG STDMETHODCALLTYPE fx_addref(IUnknown *o)
{
    int hook = g_hook; DWRITE_TEXT_METRICS m;
    (void)o;
    g_refs++;
    if (!hook) return g_refs;
    g_hook = 0;
    if (hook == 9) { act(); return g_refs; }
    if (hook == 6) {
        g_change = 5;
        if (!setjmp(g_out)) { IDWriteTextLayout_GetMetrics(g_lay, &m); CHECK(0, "the call came back"); }
        return g_refs;
    }
    if (hook >= 3) leave(hook - 3);
    g_asked++;
    HRESULT hr = IDWriteTextLayout_SetFontSize(g_lay, 12, g_all), hr2 = IDWriteTextLayout_GetMetrics(g_lay, &m);
    CHECK(!hr && !hr2, "SetFontSize %#lx, GetMetrics %#lx", hr, hr2);
    g_hook = hook;
    return g_refs;
}
static ULONG STDMETHODCALLTYPE fx_release(IUnknown *o)
{
    (void)o;
    --g_refs;
    if (g_last == 9) { g_last = 0; act(); return g_refs; }
    if (g_refs) return g_refs;
    if (g_last == 8) { g_last = 0; IDWriteTextLayout_AddRef(g_lay); act(); IDWriteTextLayout_Release(g_lay); }
    else if (g_last >= 2) leave(g_last - 2);
    else if (g_last) grow();
    else CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 12, g_all), "size");
    return 0;
}
static IUnknownVtbl fx_vtbl = { any_qi, fx_addref, fx_release };
static IUnknown g_fx = { &fx_vtbl };
/* at the next call. 1: grow. 2: the layout's last analysis alone holds the effect, whose Release does that after the call.
 * 3: vertical text. 4: an analysis asked for from here is left half way, and that caught here. 5: such a leave */
static void change_layout(void)
{
    int how = g_change;
    g_change = 0;
    if (how == 1) grow();
    if (how == 2) {
        g_refs = g_last = 1;
        CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, g_all), "effect");
        IUnknown_Release(&g_fx);
        text_width(g_lay);
        CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all) && g_refs > 0, "%ld", g_refs);
    }
    if (how == 3) CHECK(!IDWriteTextLayout_SetReadingDirection(g_lay, DWRITE_READING_DIRECTION_TOP_TO_BOTTOM) && !IDWriteTextLayout_SetFlowDirection(g_lay, DWRITE_FLOW_DIRECTION_RIGHT_TO_LEFT), "vertical");
    if (how == 4 && !setjmp(g_out)) {
        CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 30, g_all), "size");
        g_change = 5;
        text_width(g_lay);
        CHECK(0, "the call came back");
    }
    if (how == 5) leave(0);
}
static HRESULT STDMETHODCALLTYPE io_draw(IDWriteInlineObject *o, void *c, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL s, BOOL t, IUnknown *e) { (void)o; (void)c; (void)r; (void)x; (void)y; (void)s; (void)t; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m) { (void)o; change_layout(); memset(m, 0, sizeof *m); m->width = m->height = m->baseline = 10; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_over(IDWriteInlineObject *o, DWRITE_OVERHANG_METRICS *m) { (void)o; change_layout(); m->left = 1; m->top = 2; m->right = 3; m->bottom = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_brk(IDWriteInlineObject *o, DWRITE_BREAK_CONDITION *a, DWRITE_BREAK_CONDITION *b) { (void)o; *a = *b = DWRITE_BREAK_CONDITION_NEUTRAL; return S_OK; }
static IDWriteInlineObjectVtbl io_vtbl = { (void *)any_qi, (void *)any_ref, (void *)any_ref, io_draw, io_metrics, io_over, io_brk };
static IDWriteInlineObject g_io = { &io_vtbl };

static void overhang(int how)
{
    DWRITE_OVERHANG_METRICS want, got, next, changed;
    g_lay = layout(L"one two three four five six seven", 60);
    for (UINT32 i = 0; i < 33; i += 4) { DWRITE_TEXT_RANGE r = { i, 1 }; CHECK(!IDWriteTextLayout_SetInlineObject(g_lay, &g_io, r), "inline"); }
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(g_lay, &want), "overhang");
    g_change = how; g_refs = 0;
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(g_lay, &got) && !g_change && !g_refs, "%d: overhang, %ld", how, g_refs);
    CHECK(!memcmp(&want, &got, sizeof got), "%d: %g %g %g %g, not %g %g %g %g", how, got.left, got.top, got.right, got.bottom, want.left, want.top, want.right, want.bottom);
    /* the change counts for the next call */
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(g_lay, &next) && next.right != want.right, "%d: %g", how, next.right);
    CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, how < 4 ? 90 : 60) && !IDWriteTextLayout_GetOverhangMetrics(g_lay, &changed) && !memcmp(&next, &changed, sizeof next), "%d: %g %g", how, next.right, changed.right);
    IDWriteTextLayout_Release(g_lay);
    g_last = 0;
}
static void case_overhang(void) { overhang(1); overhang(2); }
/* A hit test does not ask the sign (q1440.sign.sign.HitTestTextPosition and HitTestPoint: 2 calls, those of the analysis, as for
 * GetMetrics), the analysis does. What the sign changes in there: the box counts at once (SetMaxWidth_60: "from after"), the
 * text does not, and not in the next call either (SetFontSize_40: "from before", asked again too), but with the next change */
static void case_sign(void)
{
    DWRITE_TRIMMING tr = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    const WCHAR *text = L"Wrapping is off in this long line";
    for (int k = 0; k < 2; k++) for (int how = 1; how <= 3; how++) {   /* a hidden character; a point on the sign */
        FLOAT x = 0, y = 0, x2 = 0, y2 = 0; BOOL t = 0, in = 0, t2 = 0, in2 = 0; DWRITE_HIT_TEST_METRICS want, got, next, changed;
#define NEW(w) CHECK((g_lay = layout(text, w)) && !IDWriteTextLayout_SetWordWrapping(g_lay, DWRITE_WORD_WRAPPING_NO_WRAP) && !IDWriteTextLayout_SetTrimming(g_lay, &tr, &g_io), "trimming")
#define HIT(x, y, t, in, m) (k ? IDWriteTextLayout_HitTestPoint(g_lay, 95, 5, t, in, m) : IDWriteTextLayout_HitTestTextPosition(g_lay, 30, FALSE, x, y, m))
#define SAME(want) CHECK(!memcmp(&want, &got, sizeof got) && x == x2 && y == y2 && t == t2 && in == in2, "%d %d: at %u %g..%g, %g high, not %u %g..%g, %g high", k, how, \
              got.textPosition, got.left, got.width, got.height, want.textPosition, want.left, want.width, want.height)
        if (how == 1) {   /* what counts then: the text as it is, in the narrower box */
            NEW(90);
            CHECK(!HIT(&x, &y, &t, &in, &changed), "%d", k);
            IDWriteTextLayout_Release(g_lay);
        }
        NEW(100);
        CHECK(!HIT(&x, &y, &t, &in, &want) && want.isTrimmed && want.width == 10, "%d: the sign: %d %g", k, want.isTrimmed, want.width);
        g_change = how; g_refs = 0;
        CHECK(!HIT(&x2, &y2, &t2, &in2, &got) && g_change == how && !g_refs, "%d %d: %ld", k, how, g_refs);
        SAME(want);
        for (int again = 0; again < (how == 2 ? 1 : 2); again++) {
            if (!again) CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, 100), "%d %d", k, how);
            if (how == 1) CHECK(!HIT(&x2, &y2, &t2, &in2, &got) && !g_change && !memcmp(&got, &changed, sizeof got), "%d: at %u %g, %g high, not %u %g, %g", k, got.textPosition, got.left, got.height, changed.textPosition, changed.left, changed.height);
            else { CHECK(!HIT(&x2, &y2, &t2, &in2, &got) && !g_change && !g_refs, "%d %d: %ld", k, how, g_refs); SAME(want); }
        }
        if (how != 2) CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, how < 3 ? 90 : 100), "%d %d", k, how);
        /* (a point on the sign: its own box, as high as ever, at the line's baseline: q1440.sign.sign.HitTestPoint.GetMetrics.SetMaxWidth_60) */
        if (how < 3) CHECK(!HIT(&x, &y, &t, &in, &next) && (k ? next.height == 10 && next.top > want.top : next.height > want.height), "%d %d: %g, %g high", k, how, next.top, next.height);
        else CHECK(!IDWriteTextLayout_HitTestTextPosition(g_lay, 30, FALSE, &x, &y, &next) && next.left > 50, "%d: not vertical: at %g", k, next.left);
        CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, how < 3 ? 90 : 100), "%d %d", k, how);
        CHECK(!(how < 3 ? HIT(&x, &y, &t, &in, &changed) : IDWriteTextLayout_HitTestTextPosition(g_lay, 30, FALSE, &x, &y, &changed)) && !memcmp(&next, &changed, sizeof next), "%d %d", k, how);
        IDWriteTextLayout_Release(g_lay);
    }
    g_last = 0;
}

/* ---- the last Release of a drawing effect changes the layout: SetDrawingEffect is at work on its ranges */
static void case_release(void)
{
    const WCHAR *text = L"abcdefghijklmnopqrst";
    g_lay = layout(text, 1000);
    FLOAT plain = text_width(g_lay), size = 0; DWRITE_TEXT_RANGE r = { 0, 0 };
    for (UINT32 i = 0; i < 20; i++) { r.startPosition = i; r.length = 1; CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 20.0f + i, r), "size"); }
    r.startPosition = 7; g_refs = 1;
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, r), "effect");
    IUnknown_Release(&g_fx);
    CHECK(g_refs == 1, "%ld", g_refs);
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all) && !g_refs, "%ld", g_refs);
    CHECK(!IDWriteTextLayout_GetFontSize(g_lay, 7, &size, &r) && size == 12 && !r.startPosition && r.length >= 1000, "%g, %u for %u", size, r.startPosition, r.length);
    CHECK(text_width(g_lay) == plain, "%g %g", text_width(g_lay), plain);
    IDWriteTextLayout_Release(g_lay);
}

/* ---- the AddRef or Release of a drawing effect changes or asks the layout that is at work on its ranges. The numbers are those
 * of Windows 11 (sweep179): q1440.effect.<outer call>.<AddRef or Release>.<what it does>, ten times each length */
enum { A_NONE, A_SIZE, A_WIDTH, A_METRICS, A_NO_EFFECT, A_ELSEWHERE, A_HIT, A_FAMILY, ACTS, A_NO_OBJECT, A_RELEASE };
static const struct { const char *outer; struct { short width, height, lines, size, effect /* 0 none, 1 given */; } want[ACTS]; } g_rows[] = {
    { "SetDrawingEffect.AddRef",              { { 1379, 184, 1, 160, 1 }, { 3446, 460, 1, 400, 1 }, { 543, 552, 3, 160, 1 }, { 1379, 184, 1, 160, 1 }, { 1379, 184, 1, 160, 1 }, { 1379, 184, 1, 160, 1 }, { 1379, 184, 1, 160, 1 }, { 1540, 198, 1, 160, 1 } } },
    { "GetDrawingEffect.AddRef",              { { 1379, 184, 1, 160, 1 }, { 3446, 460, 1, 400, 1 }, { 543, 552, 3, 160, 1 }, { 1379, 184, 1, 160, 1 }, { 1379, 184, 1, 160, 0 }, { 1379, 184, 1, 160, 1 }, { 1379, 184, 1, 160, 1 }, { 1540, 198, 1, 160, 1 } } },
    /* (the last and the third last: Windows is left with a layout of no lines, which is not wanted here) */
    { "SetFontSize_part_of_the_range.AddRef", { { 1412, 230, 1, 160, 1 }, { 3280, 460, 1, 400, 1 }, { 565, 644, 3, 160, 1 }, { 1412, 230, 1, 160, 1 }, { 1412, 230, 1, 160, 0 }, { 0 }, { 1412, 230, 1, 160, 1 }, { 0 } } },
    { "GetMetrics.AddRef",                    { { 1387, 195, 1, 160, 1 }, { 2926, 460, 1, 400, 1 }, { 548, 575, 3, 160, 1 }, { 1387, 195, 1, 160, 1 }, { 1387, 195, 1, 160, 0 }, { 1387, 195, 1, 160, 1 }, { 1387, 195, 1, 160, 1 }, { 1515, 201, 1, 160, 1 } } },
    { "GetMetrics.Release",                   { { 1387, 195, 1, 160, 1 }, { 2926, 460, 1, 400, 1 }, { 548, 575, 3, 160, 1 }, { 1387, 195, 1, 160, 1 }, { 1387, 195, 1, 160, 0 }, { 1387, 195, 1, 160, 1 }, { 1387, 195, 1, 160, 1 }, { 1515, 201, 1, 160, 1 } } },
};
static IUnknownVtbl other_vtbl = { any_qi, any_ref, any_ref };
static IUnknown g_other = { &other_vtbl };
static int g_act;
static HRESULT g_nested;
static void act(void)
{
    DWRITE_TEXT_METRICS m; DWRITE_HIT_TEST_METRICS h; BOOL t, in; DWRITE_TEXT_RANGE two = { 12, 2 }, half = { 0, 9 };
    switch (g_act) {
    case A_NONE: g_nested = S_OK; break;
    case A_SIZE: g_nested = IDWriteTextLayout_SetFontSize(g_lay, 40, g_all); break;
    case A_WIDTH: g_nested = IDWriteTextLayout_SetMaxWidth(g_lay, 60); break;
    case A_METRICS: g_nested = IDWriteTextLayout_GetMetrics(g_lay, &m); break;
    case A_NO_EFFECT: g_nested = IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all); break;
    case A_ELSEWHERE: g_nested = IDWriteTextLayout_SetDrawingEffect(g_lay, &g_other, two); break;
    case A_HIT: g_nested = IDWriteTextLayout_HitTestPoint(g_lay, 30, 5, &t, &in, &h); break;
    case A_FAMILY: g_nested = IDWriteTextLayout_SetFontFamilyName(g_lay, L"Courier New", half); break;
    case A_NO_OBJECT: g_nested = IDWriteTextLayout_SetInlineObject(g_lay, NULL, g_all); break;
    case A_RELEASE: g_nested = S_OK; IDWriteTextLayout_Release(g_lay); break;
    }
}
static int ten(FLOAT f) { return (int)(f * 10 + (f < 0 ? -0.5f : 0.5f)); }
static void case_rows(void)
{
    IDWriteTextFormat *was = g_fmt;
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 16, L"en-us", &g_fmt), "format");
    for (int k = 0; k < 5; k++) for (int a = 0; a < ACTS; a++) {
        DWRITE_TEXT_RANGE at = { 2, 8 }, in = { 4, 2 }; DWRITE_TEXT_METRICS m = { 0 }; IUnknown *e = NULL; FLOAT size = 0; HRESULT hr;
        g_lay = layout(L"abcd efgh ijkl mnop", 500);
        g_refs = 1; g_act = a; g_nested = 0x7FFFFFFF;
        if (k) CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, at), "effect");
        if (k >= 3) CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 17, in), "size");
        *(k == 4 ? &g_last : &g_hook) = 9;
        hr = k == 0 ? IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, at) : k == 1 ? IDWriteTextLayout_GetDrawingEffect(g_lay, 3, &e, NULL) :
             k == 2 ? IDWriteTextLayout_SetFontSize(g_lay, 20, in) : IDWriteTextLayout_GetMetrics(g_lay, &m);
        CHECK(!hr && !g_nested && !g_hook && !g_last, "%s.%d: %#lx, nested %#lx", g_rows[k].outer, a, hr, g_nested);
        g_hook = g_last = 0;
        if (e) IUnknown_Release(e);
        e = NULL;
        CHECK(!IDWriteTextLayout_GetMetrics(g_lay, &m) && !IDWriteTextLayout_GetFontSize(g_lay, 3, &size, NULL) && !IDWriteTextLayout_GetDrawingEffect(g_lay, 3, &e, NULL), "%s.%d", g_rows[k].outer, a);
        if (g_rows[k].want[a].width) {
            CHECK(ten(m.width) == g_rows[k].want[a].width && ten(m.height) == g_rows[k].want[a].height && (int)m.lineCount == g_rows[k].want[a].lines, "%s.%d: %d %d, %u lines",
                  g_rows[k].outer, a, ten(m.width), ten(m.height), m.lineCount);
            CHECK(ten(size) == g_rows[k].want[a].size && e == (g_rows[k].want[a].effect ? &g_fx : NULL), "%s.%d: size %g, effect %p", g_rows[k].outer, a, size, (void *)e);
        } else CHECK(m.width > 100 && m.lineCount == 1, "%s.%d: %g", g_rows[k].outer, a, m.width);
        /* the box as it was when the analysis began ("max width=5000") */
        CHECK(m.layoutWidth == (a != A_WIDTH || k >= 3 ? 500 : 60), "%s.%d: layout width %g", g_rows[k].outer, a, m.layoutWidth);
        if (e) IUnknown_Release(e);
        IDWriteTextLayout_Release(g_lay);
        CHECK(g_refs == 1, "%s.%d: %ld references left", g_rows[k].outer, a, g_refs - 1);
    }
    IDWriteTextFormat_Release(g_fmt);
    g_fmt = was;
}
/* ---- many ranges, and every AddRef changes them */
static void case_addref(void)
{
    DWRITE_TEXT_RANGE r = { 0, 1 }; FLOAT size = 0, plain;
    g_lay = layout(L"abcdefghijklmnopqrst", 1000);
    plain = text_width(g_lay);
    for (; r.startPosition < 20; r.startPosition++) CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 20.0f + r.startPosition, r), "size");
    /* one that does nothing: twenty ranges with a reference each, their sizes as they were */
    IUnknown *e = NULL;
    g_refs = 1;
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, g_all) && g_refs >= 21, "%ld", g_refs);
    for (UINT32 i = 0; i < 20; i++) {
        e = NULL;
        CHECK(!IDWriteTextLayout_GetFontSize(g_lay, i, &size, &r) && size == 20.0f + i && r.startPosition == i && r.length == 1, "%u: %g, %u for %u", i, size, r.startPosition, r.length);
        CHECK(!IDWriteTextLayout_GetDrawingEffect(g_lay, i, &e, NULL) && e == &g_fx, "%u: %p", i, (void *)e);
        if (e) IUnknown_Release(e);
    }
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all) && g_refs == 1, "%ld", g_refs);
    g_hook = 1; g_asked = 0;
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, g_all) && g_asked, "effect");
    g_hook = 0;
    e = NULL;
    CHECK(!IDWriteTextLayout_GetFontSize(g_lay, 7, &size, &r) && size == 12 && !r.startPosition, "%g, %u for %u", size, r.startPosition, r.length);
    CHECK(!IDWriteTextLayout_GetDrawingEffect(g_lay, 7, &e, &r) && e == &g_fx && !r.startPosition && r.length == 1000, "%p, %u for %u", (void *)e, r.startPosition, r.length);
    if (e) IUnknown_Release(e);
    CHECK(text_width(g_lay) == plain, "%g %g", text_width(g_lay), plain);
    r.startPosition = 5; r.length = 10;
    CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 30, r), "size");
    r.startPosition = 8; r.length = 2; g_hook = 1; g_asked = 0;   /* cuts the ten in three; then the ten are no more */
    CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 31, r) && g_asked, "size");
    g_hook = 0;
    CHECK(!IDWriteTextLayout_GetFontSize(g_lay, 7, &size, &r) && size == 12 && !r.startPosition && r.length == 8, "%g, %u for %u", size, r.startPosition, r.length);
    CHECK(!IDWriteTextLayout_GetFontSize(g_lay, 9, &size, &r) && size == 31 && r.startPosition == 8 && r.length == 2, "%g, %u for %u", size, r.startPosition, r.length);
    g_hook = 1; g_asked = 0;
    CHECK(text_width(g_lay) > 0 && g_asked, "no AddRef");
    g_hook = 0;
    CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 12, g_all) && text_width(g_lay) == plain, "%g %g", text_width(g_lay), plain);
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all), "effect");
    text_width(g_lay);
    CHECK(g_refs == 1, "%ld", g_refs);
    IDWriteTextLayout_Release(g_lay);
}
/* effects with a count each. The last Release takes a reference to the layout and calls act(), or sets a trimming sign (ACTS),
 * whose last Release asks the layout */
typedef struct { IUnknownVtbl *v; LONG refs; } Own;
static IDWriteInlineObjectVtbl g_sign_vtbl;
static IDWriteInlineObject g_sign = { &g_sign_vtbl };
static ULONG STDMETHODCALLTYPE own_addref(IUnknown *o) { return ++((Own *)o)->refs; }
static ULONG STDMETHODCALLTYPE own_release(IUnknown *o)
{
    DWRITE_TRIMMING tr = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    if (--((Own *)o)->refs) return ((Own *)o)->refs;
    IDWriteTextLayout_AddRef(g_lay);
    g_nested = 0x7FFFFFFF;
    if (g_act < ACTS) act();
    else { g_last = 8; g_nested = IDWriteTextLayout_SetTrimming(g_lay, &tr, &g_sign); }
    CHECK(!g_nested, "%d: nested %#lx", g_act, g_nested);
    g_asked++;
    IDWriteTextLayout_Release(g_lay);
    return 0;
}
static IUnknownVtbl own_vtbl = { any_qi, own_addref, own_release };
/* ---- the last Release asks the layout that goes away (q1440.effect.layout_Release.Release.GetMetrics), and takes and gives back
 * a reference to it. As a drawing effect; as an effect that only the last analysis has; as the trimming sign; as the first of
 * three effects that no analysis has seen yet: the one it asks for takes the others */
static void case_gone(void)
{
    DWRITE_TRIMMING tr = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 }; DWRITE_TEXT_RANGE r = { 2, 8 };
    g_sign_vtbl = io_vtbl; g_sign_vtbl.AddRef = (void *)fx_addref; g_sign_vtbl.Release = (void *)fx_release;
    for (int k = 0; k < 3; k++) {
        g_lay = layout(L"abcd efgh ijkl mnop", 60);
        g_refs = 1;
        CHECK(!(k == 2 ? IDWriteTextLayout_SetTrimming(g_lay, &tr, &g_sign) : IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, r)), "%d", k);
        text_width(g_lay);
        if (k == 1) CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all), "effect");
        g_last = 8; g_act = A_METRICS; g_nested = 0x7FFFFFFF;
        fx_release(&g_fx);
        CHECK(IDWriteTextLayout_Release(g_lay) == 0 && !g_refs && !g_last && !g_nested, "%d: %ld references, nested %#lx", k, g_refs, g_nested);
        g_last = 0;
    }
    for (g_act = 0; g_act <= ACTS; g_act++) {
        Own own[3] = { { &own_vtbl, 1 }, { &own_vtbl, 1 }, { &own_vtbl, 1 } };
        g_lay = layout(L"abcd efgh ijkl mnop", 60);
        g_refs = g_asked = 0;
        for (int i = 0; i < 3; i++) {
            DWRITE_TEXT_RANGE three = { 4 * i, 3 };
            CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, (IUnknown *)&own[i], three), "effect");
            own_release((IUnknown *)&own[i]);
        }
        IDWriteTextLayout_Release(g_lay);
        CHECK(g_asked == 3 && !own[0].refs && !own[1].refs && !own[2].refs && !g_refs && !g_last, "%d: %ld Releases, %ld %ld %ld %ld", g_act, g_asked, own[0].refs, own[1].refs, own[2].refs, g_refs);
    }
}
/* ---- an inline object or a trimming sign (25 x 30, baseline 20, 3 of overhang on each side) that calls the layout from its first
 * GetMetrics: the nested call succeeds. q1440.callback.inline.<call>.GetMetrics.<what it does> and q1440.sign.sign.*, all
 * numbers ten times: what the call answers, and the same when it is asked again. A change of the box counts at once, any other
 * one for neither of them */
static LONG g_orefs;
static int g_calls, g_when;   /* act() in the g_when-th GetMetrics or FindFamilyName; -1: in GetOverhangMetrics */
static ULONG STDMETHODCALLTYPE ob_addref(IDWriteInlineObject *o) { (void)o; return ++g_orefs; }
static ULONG STDMETHODCALLTYPE ob_release(IDWriteInlineObject *o) { (void)o; return --g_orefs; }
static HRESULT STDMETHODCALLTYPE ob_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m)
{
    (void)o;
    if (++g_calls == g_when) act();
    m->width = 25; m->height = 30; m->baseline = 20; m->supportsSideways = FALSE;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ob_over(IDWriteInlineObject *o, DWRITE_OVERHANG_METRICS *m)
{
    (void)o;
    if (g_when == -1) { g_when = 0; act(); }
    m->left = m->top = m->right = m->bottom = 3;
    return S_OK;
}
static IDWriteInlineObjectVtbl ob_vtbl = { (void *)any_qi, ob_addref, ob_release, io_draw, ob_metrics, ob_over, io_brk };
static IDWriteInlineObject g_ob = { &ob_vtbl };
enum { ASKS = 8 };
static const struct { const char *call; struct { const char *same, *width; } want[2]; } g_asks[ASKS] = {
    { "GetMetrics", { { "width 1540 height 300 lines 1", "width 517 height 852 lines 4" }, { "width 864 height 184 lines 1", "width 597 height 184 lines 1" } } },
    { "GetOverhangMetrics", { { NULL } } },   /* see ink() */
    { "HitTestPoint", { { "pos 5 left 391 top 0 width 250 height 300", "pos 4 left 347 top 0 width 44 height 184" }, { "pos 6 left 480 top 0 width 44 height 184", "pos 4 left 347 top -50 width 250 height 300" } } },
    { "HitTestTextPosition", { { "x 775 y 50 left 775 top 50 width 89 height 184", "x 383 y 234 left 383 top 234 width 89 height 184" }, { "x 614 y 0 left 614 top 0 width 250 height 184", "x 347 y 0 left 347 top 0 width 250 height 184" } } },
    { "HitTestTextRange", { { "n 3 left 0 width 391 height 300", "n 5 left 0 width 391 height 184" }, { NULL /* 3 ranges, of which only the first is recorded */ } } },
    { "GetLineMetrics", { { "n 1 height 300 baseline 200", "n 4 height 184 baseline 150" }, { "n 1 height 184 baseline 150", "n 1 height 184 baseline 150" } } },
    { "GetClusterMetrics", { { "n 19 sum 1539", "n 19 sum 1539" }, { "n 19 sum 1378", "n 19 sum 1378" } } },
    { "DetermineMinWidth", { { "472", "472" }, { "400", "400" } } },
};
static HRESULT ask(int q, char *o)
{
    HRESULT hr = E_FAIL; DWRITE_TEXT_METRICS m = { 0 }; DWRITE_OVERHANG_METRICS v = { 0 }; DWRITE_HIT_TEST_METRICS h[8] = { { 0 } }; DWRITE_LINE_METRICS lm[20] = { { 0 } }; DWRITE_CLUSTER_METRICS c[30];
    FLOAT x = 0, y = 0; BOOL t = 0, in = 0; UINT32 n = 0; int sum = 0;
    memset(c, 0, sizeof c);
    switch (q) {
    case 0: hr = IDWriteTextLayout_GetMetrics(g_lay, &m); sprintf(o, "width %d height %d lines %u", ten(m.widthIncludingTrailingWhitespace), ten(m.height), m.lineCount); break;
    case 1: hr = IDWriteTextLayout_GetOverhangMetrics(g_lay, &v); sprintf(o, "%d %d %d %d", ten(v.left), ten(v.top), ten(v.right), ten(v.bottom)); break;
    case 2: hr = IDWriteTextLayout_HitTestPoint(g_lay, 50, 5, &t, &in, h); sprintf(o, "pos %u left %d top %d width %d height %d", h->textPosition, ten(h->left), ten(h->top), ten(h->width), ten(h->height)); break;
    case 3: hr = IDWriteTextLayout_HitTestTextPosition(g_lay, 8, FALSE, &x, &y, h); sprintf(o, "x %d y %d left %d top %d width %d height %d", ten(x), ten(y), ten(h->left), ten(h->top), ten(h->width), ten(h->height)); break;
    case 4: hr = IDWriteTextLayout_HitTestTextRange(g_lay, 0, 19, 0, 0, h, 8, &n); sprintf(o, "n %u left %d width %d height %d", n, ten(h->left), ten(h->width), ten(h->height)); break;
    case 5: hr = IDWriteTextLayout_GetLineMetrics(g_lay, lm, 20, &n); sprintf(o, "n %u height %d baseline %d", n, ten(lm->height), ten(lm->baseline)); break;
    case 6: hr = IDWriteTextLayout_GetClusterMetrics(g_lay, c, 30, &n); for (UINT32 i = 0; i < 30; i++) sum += ten(c[i].width); sprintf(o, "n %u sum %d", n, sum); break;
    case 7: hr = IDWriteTextLayout_DetermineMinWidth(g_lay, &x); sprintf(o, "%d", ten(x)); break;
    }
    return hr;
}
/* GetOverhangMetrics of the layouts below. Recorded with Arial: "-6 30 -3467 -1670", in the narrow box "30 -36 -4538 -1150"; with the
 * sign "-6 80 -6 -1720" and "-6 80 -273 -1720". The font that stands for it here has its widths, but not its outlines, so the ink
 * of the letters at the edges comes from the font (Arial's: a begins 74 units in, d is 1466 high, p 407 deep) */
static DWRITE_GLYPH_METRICS letter(WCHAR c)
{
    UINT32 cp = c; UINT16 g = 0; DWRITE_GLYPH_METRICS m = { 0 };
    CHECK(!IDWriteFontFace_GetGlyphIndices(g_face, &cp, 1, &g) && !IDWriteFontFace_GetDesignGlyphMetrics(g_face, &g, 1, &m, FALSE), "glyph");
    return m;
}
static void ink(int kind, BOOL narrow, char *o)
{
    DWRITE_FONT_METRICS f; IDWriteFontFace_GetMetrics(g_face, &f);
    const FLOAT u = 16.0f / f.designUnitsPerEm, base = (f.ascent + f.lineGap) * u, line = base + f.descent * u;
    const WCHAR *row = kind ? narrow ? L"abcd" : L"abcd efg" : narrow ? L"fgh" : L"abcd fgh ijkl mnop";   /* that reaches furthest, and the object */
    DWRITE_GLYPH_METRICS a = letter('a'), b = letter('b'), d = letter('d'), p = letter('p'), last = letter(row[lstrlenW(row) - 1]);
    FLOAT left = -a.leftSideBearing * u, top = 3, right = 25, bottom = 33;
    for (int i = 0; row[i]; i++) right += letter(row[i]).advanceWidth * u;
    right += kind ? 3 - 90 : -last.rightSideBearing * u - 500;
    if (kind) { top = 3 - (base - 20); bottom = base - 20 + 33; }
    else if (narrow) {
        INT32 hb = b.verticalOriginY - b.topSideBearing, hd = d.verticalOriginY - d.topSideBearing;
        left = 3; top = (hb > hd ? hb : hd) * u - base;
        bottom = 2 * line + 30 + base + ((INT32)p.advanceHeight - p.bottomSideBearing - p.verticalOriginY) * u;
    }
    sprintf(o, "%d %d %d %d", ten(left), ten(top), ten(right), ten(bottom - 200));
}
/* the layout of the recordings, kind: 0 with the inline object, 1 with the trimming sign, 2 with the program's collection */
static void with_object(int kind)
{
    static const DWRITE_TEXT_RANGE at = { 5, 1 }; static const DWRITE_TRIMMING tr = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    g_when = g_calls = 0;
    g_lay = layout(L"abcd efgh ijkl mnop", kind ? 90 : 500);
    if (!kind) CHECK(!IDWriteTextLayout_SetInlineObject(g_lay, &g_ob, at), "inline");
    if (kind == 1) CHECK(!IDWriteTextLayout_SetWordWrapping(g_lay, DWRITE_WORD_WRAPPING_NO_WRAP) && !IDWriteTextLayout_SetTrimming(g_lay, &tr, &g_ob), "sign");
}
static IDWriteTextFormat *format16(IDWriteFontCollection *c)
{
    IDWriteTextFormat *was = g_fmt;
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", c, 400, 0, 5, 16, L"en-us", &g_fmt), "format");
    return was;
}
static void case_asks(void)
{
    static const int acts[] = { A_NONE, A_SIZE, A_WIDTH, A_METRICS, A_NO_EFFECT, A_HIT, A_NO_OBJECT };
    IDWriteTextFormat *was = format16(NULL); char got[200], again[200], edges[200];
    g_orefs = 1;
    for (int kind = 0; kind < 2; kind++) for (int q = 0; q < ASKS; q++) for (int a = 0; a < 7 - kind; a++) {
        const char *want = acts[a] == A_WIDTH ? g_asks[q].want[kind].width : g_asks[q].want[kind].same;
        if (q == 1) ink(kind, acts[a] == A_WIDTH, edges), want = edges;
        with_object(kind);
        g_act = acts[a]; g_nested = 0x7FFFFFFF; g_when = 1;
        HRESULT hr = ask(q, got); int calls = g_calls;
        CHECK(!hr && !g_nested && (acts[a] || calls == (q == 1 ? 3 : 2)), "%d.%s.%d: %#lx, nested %#lx, %d calls", kind, g_asks[q].call, acts[a], hr, g_nested, calls);
        hr = ask(q, again);
        CHECK(!hr && !strcmp(got, again) && (!want || !strcmp(got, want)), "%d.%s.%d: %#lx, %s, again %s, not %s", kind, g_asks[q].call, acts[a], hr, got, again, want ? want : "");
        IDWriteTextLayout_Release(g_lay);
        CHECK(g_orefs == 1, "%d.%s.%d: %ld references", kind, g_asks[q].call, acts[a], g_orefs);
    }
    IDWriteTextFormat_Release(g_fmt); g_fmt = was;
}
/* ---- the inline object, the sign or an effect releases the last reference to the layout in the middle of each of these calls: it
 * answers as ever, and the layout goes away after it */
static void case_last(void)
{
    IDWriteTextFormat *was = format16(NULL); char want[200], got[200];
    g_orefs = 1;
    for (int kind = 0; kind < 2; kind++) for (int q = 0; q < ASKS; q++) for (int when = q == 1 ? -1 : 1; when <= (q == 1 ? 3 : 2); when++) {
        if (!when) continue;
        with_object(kind);
        CHECK(!ask(q, want), "%s", g_asks[q].call);
        IDWriteTextLayout_Release(g_lay);
        with_object(kind);
        g_act = A_RELEASE; g_nested = 0x7FFFFFFF; g_when = when;
        HRESULT hr = ask(q, got);
        CHECK(!hr && !g_nested && !strcmp(got, want) && g_orefs == 1, "%d.%s.%d: %#lx %s, not %s, %ld references", kind, g_asks[q].call, when, hr, got, want, g_orefs);
    }
    for (int q = 0; q < ASKS; q++) for (int k = 0; k < 2; k++) {
        DWRITE_TEXT_RANGE r = { 2, 8 };
        with_object(2);
        CHECK(!ask(q, want), "%s", g_asks[q].call);
        g_refs = 1;
        CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, r), "effect");
        g_act = A_RELEASE; g_nested = 0x7FFFFFFF;
        *(k ? &g_last : &g_hook) = 9;
        HRESULT hr = ask(q, got);
        CHECK(!hr && !g_nested && !g_hook && !g_last && !strcmp(got, want) && g_refs == 1, "%s.%d: %#lx %s, not %s, %ld references", g_asks[q].call, k, hr, got, want, g_refs);
        g_hook = g_last = 0;
    }
    IDWriteTextFormat_Release(g_fmt); g_fmt = was;
}
/* ---- the renderer releases the last reference to the layout that draws: the rest is drawn, the text included */
static WCHAR g_drawn[64];
static UINT32 g_ndrawn;
static HRESULT STDMETHODCALLTYPE rd_snap(IDWriteTextRenderer *r, void *c, BOOL *b) { (void)r; (void)c; *b = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE rd_matrix(IDWriteTextRenderer *r, void *c, DWRITE_MATRIX *m) { (void)r; (void)c; memset(m, 0, sizeof *m); m->m11 = m->m22 = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE rd_ppd(IDWriteTextRenderer *r, void *c, FLOAT *f) { (void)r; (void)c; *f = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE rd_run(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE m, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)r; (void)c; (void)x; (void)y; (void)m; (void)run; (void)e;
    if (!g_ndrawn) IDWriteTextLayout_Release(g_lay);
    for (UINT32 i = 0; i < d->stringLength && g_ndrawn < 63; i++) g_drawn[g_ndrawn++] = d->string[i];
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE rd_under(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE rd_strike(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *u, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE rd_inline(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL s, BOOL t, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)o; (void)s; (void)t; (void)e; return S_OK; }
static IDWriteTextRendererVtbl rd_vtbl = { (void *)no_qi, (void *)any_ref, (void *)any_ref, rd_snap, rd_matrix, rd_ppd, rd_run, rd_under, rd_strike, rd_inline };
static IDWriteTextRenderer g_rd = { &rd_vtbl };
static void case_draw(void)
{
    const WCHAR *text = L"abcd efgh ijkl mnop"; DWRITE_TEXT_RANGE r = { 2, 8 };
    g_lay = layout(text, 500);
    g_refs = 1;
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, r), "effect");
    g_last = 8; g_act = A_METRICS; g_nested = 0x7FFFFFFF;
    fx_release(&g_fx);
    HRESULT hr = IDWriteTextLayout_Draw(g_lay, NULL, &g_rd, 0, 0);
    CHECK(!hr && !lstrcmpW(g_drawn, text), "%#lx: drew \"%ls\"", hr, g_drawn);
    CHECK(!g_refs && !g_last && !g_nested, "%ld references, nested %#lx", g_refs, g_nested);
    g_last = 0;
}
/* ---- GetOverhangMetrics: what has no visual (a line break, a tab at the end, a direction mark) is no ink, as Draw gives no glyphs
 * for it (inferred, not recorded: before, the box of the missing glyph counted) */
static DWRITE_OVERHANG_METRICS over(const WCHAR *text)
{
    DWRITE_OVERHANG_METRICS o = { 0 }; IDWriteTextLayout *l = layout(text, 500);
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(l, &o), "overhang");
    IDWriteTextLayout_Release(l);
    return o;
}
/* the glyphs are asked for once for the same lines */
static IDWriteFontFace *g_drawnface; static int g_glyphcalls;
static HRESULT (STDMETHODCALLTYPE *g_ownmetrics)(IDWriteFontFace1 *, const UINT16 *, UINT32, DWRITE_GLYPH_METRICS *, BOOL);
static HRESULT STDMETHODCALLTYPE count_metrics(IDWriteFontFace1 *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side) { g_glyphcalls++; return g_ownmetrics(f, g, n, m, side); }
static HRESULT STDMETHODCALLTYPE rd_face(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE m, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)r; (void)c; (void)x; (void)y; (void)m; (void)d; (void)e;
    if (!g_drawnface) IDWriteFontFace_AddRef(g_drawnface = run->fontFace);
    return S_OK;
}
static void case_ink(void)
{
    static const WCHAR *const text[] = { L"Hello\nHi", L"Hello\t", L"Hello\x200E" };
    DWRITE_OVERHANG_METRICS want = over(L"Hello"), got, again, fresh;
    for (int i = 0; i < 3; i++) { got = over(text[i]); CHECK(got.right == want.right && got.left == want.left, "%d: %g %g, not %g %g", i, got.left, got.right, want.left, want.right); }

    IDWriteTextRendererVtbl vt = rd_vtbl; IDWriteTextRenderer rd = { &vt };
    vt.DrawGlyphRun = rd_face;
    IDWriteTextLayout *l = layout(L"Hello Hello", 500), *l2 = layout(L"Hello Hello", 40);
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(l2, &fresh) && !IDWriteTextLayout_Draw(l, NULL, &rd, 0, 0) && g_drawnface, "draw");
    void *own = *(void **)g_drawnface; IDWriteFontFace1Vtbl *fv = own_vtable(g_drawnface);
    g_ownmetrics = fv->GetDesignGlyphMetrics; fv->GetDesignGlyphMetrics = count_metrics;
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(l, &got) && g_glyphcalls, "not asked");
    g_glyphcalls = 0;
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(l, &again) && !g_glyphcalls && !memcmp(&got, &again, sizeof got), "asked again: %d calls", g_glyphcalls);
    CHECK(!IDWriteTextLayout_SetMaxWidth(l, 40) && !IDWriteTextLayout_GetOverhangMetrics(l, &again) && !memcmp(&fresh, &again, sizeof fresh) && again.bottom != got.bottom, "%g, not %g", again.bottom, fresh.bottom);
    *(void **)g_drawnface = own; free(fv);
    IDWriteFontFace_Release(g_drawnface); IDWriteTextLayout_Release(l); IDWriteTextLayout_Release(l2);
}
/* ---- and it leaves the call for good */
static DWORD WINAPI leave_thread(void *arg)
{
    INT_PTR place = (INT_PTR)arg;
    DWRITE_TEXT_RANGE r = { 3, 2 }; DWRITE_TEXT_METRICS m;
    if (setjmp(g_out)) return 0;
    if (place == 0) IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, g_all);
    else if (place == 1) IDWriteTextLayout_SetFontSize(g_lay, 30, r);
    else IDWriteTextLayout_GetMetrics(g_lay, &m);
    CHECK(0, "%d: the call came back", (int)place);
    return 1;
}
static void case_leave(void)
{
    void *veh = AddVectoredExceptionHandler(1, leave_veh);
    overhang(4);
    /* the AddRef: in SetDrawingEffect, in SetFontSize, in an analysis. The last Release: in an analysis, half of it done (then it
     * goes on; then the layout is released as it is) */
    for (int place = 0; place < 5; place++) for (int way = 0; way < 3; way++) {
        DWRITE_TEXT_RANGE r = { 5, 3 }, two = { 0, 2 }; DWORD code = 99;
        g_lay = layout(L"abcdefghijklmnopqrst", 1000);
        FLOAT plain = text_width(g_lay);
        g_refs = 1;
        if (place >= 3) {
            CHECK(!IDWriteTextLayout_SetFontFamilyName(g_lay, L"No such family 1440", two) && !IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, r), "effect");
            IUnknown_Release(&g_fx);
            text_width(g_lay);
            CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all) && g_refs == 1, "%ld", g_refs);
            g_last = 2 + way;
        } else {
            if (place) CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, g_all), "effect");
            g_hook = 3 + way;
        }
        HANDLE t = CreateThread(NULL, 0, leave_thread, (void *)(INT_PTR)place, 0, NULL);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == (way == 2 ? 7 : 0), "%d %d: code %lu", place, way, code);
        CloseHandle(t);
        CHECK(!g_hook, "%d %d: no AddRef", place, way);
        g_hook = g_last = 0;
        if (place < 4) {
            HRESULT hr = IDWriteTextLayout_SetFontFamilyName(g_lay, L"Arial", g_all);
            CHECK(!hr && !IDWriteTextLayout_SetFontSize(g_lay, 12, g_all), "%d %d: %#lx", place, way, hr);
            CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all) && text_width(g_lay) == plain, "%d %d: %g %g", place, way, text_width(g_lay), plain);
        }
        g_refs = 100;   /* the call that was left keeps what it had */
        IDWriteTextLayout_Release(g_lay);
    }
    /* the AddRef asks for an analysis that is left half way; the one that called it goes on */
    DWRITE_TEXT_RANGE two = { 0, 2 }, obj = { 5, 1 };
    g_lay = layout(L"abcdefghijklmnopqrst", 1000);
    CHECK(!IDWriteTextLayout_SetInlineObject(g_lay, &g_io, obj), "inline");
    FLOAT plain = text_width(g_lay);
    g_refs = 1;
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, two), "effect");
    g_hook = 6;
    CHECK(text_width(g_lay) == plain && !g_hook && !g_change, "%g, not %g", text_width(g_lay), plain);
    IDWriteTextLayout_Release(g_lay);
    RemoveVectoredExceptionHandler(veh);
}

/* ---- the format's fallback is ours; the program's collection in it takes it away from the layout */
static IDWriteFontCollection *g_sys;
static HRESULT STDMETHODCALLTYPE co_family(IDWriteFontCollection *c, UINT32 i, IDWriteFontFamily **f) { (void)c; return IDWriteFontCollection_GetFontFamily(g_sys, i, f); }
static UINT32 STDMETHODCALLTYPE co_count(IDWriteFontCollection *c) { (void)c; return IDWriteFontCollection_GetFontFamilyCount(g_sys); }
static HRESULT STDMETHODCALLTYPE co_find(IDWriteFontCollection *c, const WCHAR *n, UINT32 *i, BOOL *ex)
{
    (void)c;
    if (++g_calls == g_when) act();
    if (g_change == 2) { g_change = 0; CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 40, g_all), "size"); }
    if (g_change) {
        IDWriteTextLayout2 *l2 = NULL;
        g_change = 0;
        CHECK(!IDWriteTextLayout_QueryInterface(g_lay, &IID_IDWriteTextLayout2, (void **)&l2) && !IDWriteTextLayout2_SetFontFallback(l2, NULL), "SetFontFallback");
        IDWriteTextLayout2_Release(l2);
    }
    return IDWriteFontCollection_FindFamilyName(g_sys, n, i, ex);
}
static HRESULT STDMETHODCALLTYPE co_font(IDWriteFontCollection *c, IDWriteFontFace *f, IDWriteFont **o) { (void)c; return IDWriteFontCollection_GetFontFromFontFace(g_sys, f, o); }
static IDWriteFontCollectionVtbl co_vtbl = { (void *)no_qi, (void *)any_ref, (void *)any_ref, co_count, co_family, co_find, co_font };
static IDWriteFontCollection g_co = { &co_vtbl };
static void case_fallback(void)
{
    IDWriteFactory2 *f2 = NULL; const WCHAR *families[] = { L"No such family 1440", L"Arial" };
    static const DWRITE_UNICODE_RANGE all = { 0, 0x10FFFF };
    FLOAT want = 0;
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory2, (void **)&f2) && !IDWriteFactory_GetSystemFontCollection(g_f0, &g_sys, FALSE), "factory");
    for (int k = 0; k < 2; k++) {
        IDWriteFontFallbackBuilder *b = NULL; IDWriteFontFallback *fb = NULL; IDWriteTextLayout2 *l2 = NULL;
        CHECK(!IDWriteFactory2_CreateFontFallbackBuilder(f2, &b), "builder");
        for (int i = 0; i < 20; i++) CHECK(!IDWriteFontFallbackBuilder_AddMapping(b, &all, 1, families, 2, &g_co, NULL, NULL, 2), "mapping");
        CHECK(!IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb), "fallback");
        IDWriteFontFallbackBuilder_Release(b);
        g_lay = layout(L"a\x65e5\x672c z", 1000);   /* CJK is not in Arial */
        CHECK(!IDWriteTextLayout_QueryInterface(g_lay, &IID_IDWriteTextLayout2, (void **)&l2) && !IDWriteTextLayout2_SetFontFallback(l2, fb), "fallback");
        IDWriteFontFallback_Release(fb); IDWriteTextLayout2_Release(l2);
        g_change = k;
        FLOAT w = text_width(g_lay);
        if (!k) want = w;
        CHECK(w == want && !g_change, "%g, not %g", w, want);
        IDWriteTextLayout_Release(g_lay);
    }
    IDWriteFontCollection_Release(g_sys); IDWriteFactory2_Release(f2);
}

/* ---- the same from FindFamilyName of the program's collection (q1440.find.<call>.FindFamilyName.<what it does>): the nested call
 * succeeds; the box counts at once, the size for neither the call nor the next one */
static void case_find(void)
{
    static const int acts[] = { A_SIZE, A_METRICS, A_NONE, A_WIDTH, A_HIT };   /* (after the third call only the first two are recorded) */
    char before[200], after[200], got[200], again[200];
    CHECK(!IDWriteFactory_GetSystemFontCollection(g_f0, &g_sys, FALSE), "collection");
    IDWriteTextFormat *was = format16(&g_co);
    for (int q = 0; q < ASKS; q++) for (int a = 0; a < (q < 3 ? 5 : 2); a++) {
        g_act = acts[a];
        with_object(2);
        CHECK(!ask(q, before), "%s", g_asks[q].call);
        IDWriteTextLayout_Release(g_lay);
        with_object(2);
        act();
        CHECK(!ask(q, after), "%s", g_asks[q].call);
        IDWriteTextLayout_Release(g_lay);
        with_object(2);
        g_nested = 0x7FFFFFFF; g_when = 1;
        HRESULT hr = ask(q, got), hr2 = ask(q, again);
        CHECK(!hr && !hr2 && !g_nested && !strcmp(got, again), "%s.%d: %#lx %#lx, nested %#lx, %s, again %s", g_asks[q].call, acts[a], hr, hr2, g_nested, got, again);
        if (acts[a] == A_WIDTH && q == 1) CHECK(strcmp(got, before) && strcmp(got, after), "the lines of the new box, measured by the old one: %s", got);   /* "neither" */
        else CHECK(!strcmp(got, acts[a] == A_WIDTH ? after : before), "%s.%d: %s, not %s", g_asks[q].call, acts[a], got, acts[a] == A_WIDTH ? after : before);
        IDWriteTextLayout_Release(g_lay);
    }
    g_when = 0;
    IDWriteTextFormat_Release(g_fmt); g_fmt = was;
    IDWriteFontCollection_Release(g_sys);
}

/* ---- no text: the line's height is that of the size the analysis began with */
static void case_empty(void)
{
    DWRITE_TEXT_METRICS want = { 0 }, got = { 0 };
    CHECK(!IDWriteFactory_GetSystemFontCollection(g_f0, &g_sys, FALSE), "collection");
    g_lay = layout(L"", 100);
    CHECK(!IDWriteTextLayout_SetFontCollection(g_lay, &g_co, g_all) && !IDWriteTextLayout_GetMetrics(g_lay, &want), "metrics");
    CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, 100), "width");
    g_change = 2;
    CHECK(!IDWriteTextLayout_GetMetrics(g_lay, &got) && !g_change && got.height == want.height, "%g, not %g", got.height, want.height);
    IDWriteTextLayout_Release(g_lay); IDWriteFontCollection_Release(g_sys);
}

/* ---- a format of the program: the name does not end where its length says */
static HRESULT STDMETHODCALLTYPE fm_name(IDWriteTextFormat *f, WCHAR *n, UINT32 size) { (void)f; for (UINT32 i = 0; i < size; i++) n[i] = 'A' + i % 26; return S_OK; }
static UINT32 STDMETHODCALLTYPE fm_five(IDWriteTextFormat *f) { (void)f; return 5; }
static UINT32 STDMETHODCALLTYPE fm_long(IDWriteTextFormat *f) { (void)f; return 1048577; }
static UINT32 STDMETHODCALLTYPE fm_huge(IDWriteTextFormat *f) { (void)f; return 0x7FFFFFF0; }
static HRESULT STDMETHODCALLTYPE fm_none(IDWriteTextFormat *f, WCHAR *n, UINT32 size) { (void)f; (void)n; (void)size; return S_OK; }
static void case_format(void)
{
    IDWriteTextFormat *t = NULL; IDWriteTextLayout *l = NULL; UINT32 n = 0; WCHAR name[16];
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 12, L"en-us", &t), "format");
    IDWriteTextFormatVtbl *vt = own_vtable(t), was = *vt;
    vt->GetFontFamilyNameLength = fm_five; vt->GetFontFamilyName = fm_name; vt->GetLocaleNameLength = fm_five; vt->GetLocaleName = fm_name;
    CHECK(!IDWriteFactory_CreateTextLayout(g_f0, L"abc", 3, t, 100, 100, &l), "layout");
    if (l) {
        CHECK(!IDWriteTextLayout_GetFontFamilyNameLength(l, 0, &n, NULL) && n == 5, "%u", n);
        CHECK(!IDWriteTextLayout_GetFontFamilyName(l, 0, name, 16, NULL) && !lstrcmpW(name, L"ABCDE"), "%ls", name);
        CHECK(!IDWriteTextLayout_GetLocaleNameLength(l, 0, &n, NULL) && n == 5, "%u", n);
        IDWriteTextLayout_Release(l);
    }
    for (int k = 0; k < 2; k++) {   /* a long name of the program's format is no error (not recorded for its locale name) */
        *(k ? &vt->GetLocaleNameLength : &vt->GetFontFamilyNameLength) = fm_long; l = NULL;
        HRESULT hr = IDWriteFactory_CreateTextLayout(g_f0, L"abc", 3, t, 100, 100, &l);
        CHECK(!hr && l, "%d: %#lx", k, hr);
        if (!l) continue;
        CHECK(!(k ? IDWriteTextLayout_GetLocaleNameLength(l, 0, &n, NULL) : IDWriteTextLayout_GetFontFamilyNameLength(l, 0, &n, NULL)) && n == 1048577, "%d: %u", k, n);
        IDWriteTextLayout_Release(l);
    }
    *vt = was;
    IDWriteTextFormat_Release(t);
}
static void case_length(void)   /* two billion characters: a layout, or an error if there is no memory for that; not the end of the process */
{
    for (int k = 0; k < 2; k++) {
        IDWriteTextFormat *t = NULL; IDWriteTextLayout *l = NULL;
        CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 12, L"en-us", &t), "format");
        IDWriteTextFormatVtbl *vt = own_vtable(t), was = *vt;
        if (k) { vt->GetLocaleNameLength = fm_huge; vt->GetLocaleName = fm_none; }
        else { vt->GetFontFamilyNameLength = fm_huge; vt->GetFontFamilyName = fm_none; }
        HRESULT hr = IDWriteFactory_CreateTextLayout(g_f0, L"abc", 3, t, 100, 100, &l);
        CHECK(SUCCEEDED(hr) == (l != NULL), "%#lx, %p", hr, (void *)l);
        if (l) IDWriteTextLayout_Release(l);
        *vt = was;
        IDWriteTextFormat_Release(t);
    }
}

/* q1440.names.<CreateTextFormat.family, CreateTextFormat.locale, SetFontFamilyName, SetLocaleName>.<length>: a locale name of 31
 * characters or more is refused and the old one stays, a family name may have any length. Whatever another thread does */
static void case_locale(void)
{
    static const UINT32 len[] = { 0, 1, 31, 32, 33, 84, 85, 86, 255, 65536 };
    static WCHAR name[1048578]; IDWriteTextLayout *l = layout(L"abc", 100); IDWriteTextFormat *t; UINT32 n = 0;
    for (size_t i = 0; i < sizeof len / sizeof *len; i++) {
        BOOL ok = len[i] < 31;
        for (UINT32 k = 0; k < len[i]; k++) name[k] = 'x';
        CHECK(!IDWriteTextLayout_SetLocaleName(l, L"en-us", g_all), "en-us");
        HRESULT hr = IDWriteTextLayout_SetLocaleName(l, name, g_all);
        CHECK(hr == (ok ? S_OK : E_INVALIDARG) && !IDWriteTextLayout_GetLocaleNameLength(l, 0, &n, NULL) && n == (ok ? len[i] : 5), "SetLocaleName.%u: %#lx, %u", len[i], hr, n);
        t = NULL;
        hr = IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 16, name, &t);
        CHECK(hr == (ok ? S_OK : E_INVALIDARG) && !t == !ok && (!t || IDWriteTextFormat_GetLocaleNameLength(t) == len[i]), "CreateTextFormat.locale.%u: %#lx", len[i], hr);
        if (t) IDWriteTextFormat_Release(t);
    }
    for (UINT32 k = 0; k < 1048577; k++) name[k] = 'x';
    t = NULL;
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, name, NULL, 400, 0, 5, 16, L"en-us", &t) && IDWriteTextFormat_GetFontFamilyNameLength(t) == 1048577, "CreateTextFormat.family.1048577");
    if (t) IDWriteTextFormat_Release(t);
    CHECK(!IDWriteTextLayout_SetFontFamilyName(l, name, g_all) && !IDWriteTextLayout_GetFontFamilyNameLength(l, 0, &n, NULL) && n == 1048577, "SetFontFamilyName.1048577: %u", n);
    name[40] = 0;
    for (DWRITE_TEXT_RANGE r = { 0, 1 }; r.startPosition < 3; r.startPosition++) CHECK(!IDWriteTextLayout_SetFontSize(l, 20.0f + r.startPosition, r), "size");
    name[11] = '-';   /* (a locale name of 17 from the fourth on, or one with a part too long) */
    RACE(&name[20], 2, 'x', 0) {
        /* the family name: the same for all ranges, and as long as it says */
        UINT32 m[3] = { 0 }; WCHAR back[41] = { 0 };
        CHECK(!IDWriteTextLayout_SetFontFamilyName(l, name, g_all) && !IDWriteTextLayout_GetFontFamilyName(l, 0, back, 41, NULL), "family");
        for (UINT32 i = 0; i < 3; i++) CHECK(!IDWriteTextLayout_GetFontFamilyNameLength(l, i, &m[i], NULL), "%u", i);
        CHECK(m[0] == m[1] && m[1] == m[2] && m[0] == (UINT32)lstrlenW(back), "%u %u %u, \"%ls\"", m[0], m[1], m[2], back);
        HRESULT hr = IDWriteTextLayout_SetLocaleName(l, name + 3, g_all);
        CHECK((!hr || hr == E_INVALIDARG) && !IDWriteTextLayout_GetLocaleNameLength(l, 0, &n, NULL) && (n == 17 || (hr && n == 5)), "%#lx, %u", hr, n);
        CHECK(!IDWriteTextLayout_SetLocaleName(l, L"en-us", g_all), "en-us");
    }
    IDWriteTextLayout_Release(l);
}

/* q1440.locale.<CreateTextFormat, SetLocaleName, IDWriteFactory6.CreateTextFormat>.<name>: parts of 1 to 8 letters or digits with one
 * - or _ between them, the first of letters; as many as wanted */
static void case_names(void)
{
    static const WCHAR *const good[] = { L"en", L"en-us", L"EN-US", L"en_us", L"zh-hant-tw", L"de-DE-x-private", L"abcdefgh-abcdefgh", L"abcdefgh-abcdefgh-abcdefgh-abcd", L"abcdefgh-abcdefgh-abcdefgh-abcdefgh",
        L"en-1", L"zh-Hans-CN", L"zh-hans-cn-pinyin", L"i-klingon", L"de-DE_phoneb", L"a-b-c-d-e-f-g-h", L"en-1234567", L"en-12345678", L"abcd", L"abcde", L"en-us-us-us", NULL /* parts of 8 */, NULL, NULL, NULL, NULL };
    static const int parts[] = { 6, 9, 10, 11, 20 };
    static const WCHAR *const bad[] = { L"en--us", L"-en", L"en-", L"1", L"a1", L"1a", L"12", L"e.n", L"en/us", L"en.us", L"_en", L"en_", L"en@x", L"en-abcdefghi", L"abcdefghi-en", L"en-us-", L"en-us ", L"en-123456789", L"en us", L"\x00e9\x00e9" };
    enum { GOOD = sizeof good / sizeof *good, BAD = sizeof bad / sizeof *bad };
    IDWriteFactory6 *f6 = NULL; IDWriteTextLayout *l = layout(L"abc", 100); WCHAR name[200], back[200];
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory6, (void **)&f6), "factory");
    for (int i = 0; i < GOOD + BAD; i++) for (int f = 0; f < 3; f++) {
        IDWriteTextFormat *t = NULL; IDWriteTextFormat3 *t3 = NULL; HRESULT want = i < GOOD ? S_OK : E_INVALIDARG, hr;
        const WCHAR *s = i < GOOD ? good[i] : bad[i - GOOD];
        if (!s) { *name = 0; for (int k = 0; k < parts[i - (GOOD - 5)]; k++) lstrcatW(name, k ? L"-abcdefgh" : L"abcdefgh"); s = name; }
        if (f == 1) {
            CHECK(!IDWriteTextLayout_SetLocaleName(l, L"en-us", g_all), "en-us");
            hr = IDWriteTextLayout_SetLocaleName(l, s, g_all);
            CHECK(!IDWriteTextLayout_GetLocaleName(l, 0, back, 200, NULL) && !lstrcmpiW(back, i < GOOD ? s : L"en-us"), "SetLocaleName \"%ls\": \"%ls\"", s, back);
        } else {
            hr = f ? IDWriteFactory6_CreateTextFormat(f6, L"Arial", NULL, NULL, 0, 16, s, &t3) : IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 16, s, &t);
            if (t3) t = (IDWriteTextFormat *)t3;
            CHECK(!t == !!want && (!t || (!IDWriteTextFormat_GetLocaleName(t, back, 200) && !lstrcmpiW(back, s))), "%d \"%ls\"", f, s);
            if (t) IDWriteTextFormat_Release(t);
        }
        CHECK(hr == want, "%d \"%ls\": %#lx", f, s, hr);
    }
    IDWriteTextLayout_Release(l); IDWriteFactory6_Release(f6);
}

/* ---- the cluster map: changed by the font face, and by another thread */
static UINT16 g_map[4];
static HRESULT STDMETHODCALLTYPE ka_glyph(IDWriteFontFace1 *f, const UINT32 *cp, UINT32 n, UINT16 *g) { (void)f; (void)cp; while (n--) g[n] = 9; return S_OK; }
static HRESULT STDMETHODCALLTYPE ka_metrics(IDWriteFontFace1 *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side)
{
    (void)f; (void)g; (void)side;
    while (n--) { memset(&m[n], 0, sizeof *m); m[n].advanceWidth = 100; }
    g_map[1] = g_map[2] = g_map[3] = 0xFFF0;
    return S_OK;
}
static IDWriteTextAnalyzer1 *analyzer(void)
{
    IDWriteTextAnalyzer *a = NULL; IDWriteTextAnalyzer1 *a1 = NULL;
    CHECK(!IDWriteFactory_CreateTextAnalyzer(g_f0, &a) && !IDWriteTextAnalyzer_QueryInterface(a, &IID_IDWriteTextAnalyzer1, (void **)&a1), "analyzer");
    IDWriteTextAnalyzer_Release(a);
    return a1;
}
static void case_justified(void)
{
    IDWriteTextAnalyzer1 *a = analyzer(); IDWriteFontFace *face = arial(); IDWriteFontFace1 *f1 = NULL;
    DWRITE_SCRIPT_ANALYSIS sa = { 0 }; DWRITE_SCRIPT_PROPERTIES sp = { 0 };
    for (sa.script = 0; sa.script < 300 && (IDWriteTextAnalyzer1_GetScriptProperties(a, sa, &sp) || sp.justificationCharacter != 0x0640); sa.script++) {}
    CHECK(sa.script < 300, "no script with a tatweel");
    CHECK(!IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&f1), "face");
    IDWriteFontFace1Vtbl *vt = own_vtable(f1);
    vt->GetGlyphIndices = (void *)ka_glyph; vt->GetDesignGlyphMetrics = (void *)ka_metrics;
    UINT16 g[4] = { 20, 21, 22, 23 }, out_map[4], out_g[8]; FLOAT adv[4] = { 5, 5, 5, 5 }, just[4] = { 5, 5, 5, 5 }, out_adv[8];
    DWRITE_GLYPH_OFFSET off[4] = { { 0 } }, out_off[8]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[4]; UINT32 n = 0;
    memset(gp, 0, sizeof gp);
    for (int i = 0; i < 4; i++) { g_map[i] = (UINT16)i; gp[i].isClusterStart = 1; }
    HRESULT hr = IDWriteTextAnalyzer1_GetJustifiedGlyphs(a, (IDWriteFontFace *)f1, 10, sa, 4, 4, 8, g_map, g, adv, just, off, gp, &n, out_map, out_g, out_adv, out_off);
    CHECK(!hr && n == 4 && g_map[1] == 0xFFF0, "%#lx %u", hr, n);
    for (int i = 0; i < 4; i++) CHECK(out_map[i] == i && out_g[i] == g[i], "%d: %u, glyph %u", i, out_map[i], out_g[i]);
    IDWriteFontFace1_Release(f1); IDWriteFontFace_Release(face); IDWriteTextAnalyzer1_Release(a);
}
static void case_spacing(void)
{
    enum { N = 60000 };
    IDWriteTextAnalyzer1 *a = analyzer();
    FLOAT *adv = calloc(N + 8, sizeof *adv), *out = calloc(N + 8, sizeof *out); DWRITE_GLYPH_OFFSET *off = calloc(N + 8, sizeof *off), *oo = calloc(N + 8, sizeof *oo);
    DWRITE_SHAPING_GLYPH_PROPERTIES *gp = calloc(N + 8, sizeof *gp);
    int bad = 0; HRESULT odd = S_OK; UINT16 map[4] = { 0, 1, 2, 3 };
    RACE(&map[2], 2, 2, N) {
        HRESULT hr = IDWriteTextAnalyzer1_ApplyCharacterSpacing(a, 1, 1, 0, 4, 4, map, adv, off, gp, out, oo);
        if (hr != S_OK && hr != E_INVALIDARG) odd = hr;
        for (int i = 4; i < N; i += 997) bad += out[i] != 0;
        bad += out[4] != 0 || out[N - 1] != 0;
    }
    CHECK(!odd && !bad, "%#lx, %d writes behind the glyphs", odd, bad);
    free(adv); free(out); free(off); free(oo); free(gp);
    IDWriteTextAnalyzer1_Release(a);
}

/* ---- a WOFF file whose table directory changes */
static void be32(BYTE *p, UINT32 v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }
static UINT32 rd32(const BYTE *p) { return (UINT32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void case_woff(void)
{
    enum { TABLES = 60, BIG = 0x4000, DATA = 44 + 20 * TABLES, SIZE = DATA + BIG };
    static BYTE f[SIZE]; IDWriteFactory5 *f5 = NULL; int bad = 0; HRESULT odd = S_OK;
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory5, (void **)&f5), "factory");
    memcpy(f, "wOFF", 4); be32(f + 4, 0x10000); be32(f + 8, SIZE); f[13] = TABLES; be32(f + 16, SIZE);
    for (int i = 0; i < TABLES; i++) { BYTE *e = f + 44 + 20 * i; be32(e, 0x61616161 + i); be32(e + 4, DATA); be32(e + 8, 16); be32(e + 12, 16); }
    /* the last table: 16 bytes as they are, or a compressed length above the full one (refused), or BIG bytes */
    BYTE *last = f + 44 + 20 * (TABLES - 1);
    be32(last + 8, 16);
    ULONG_PTR small, big; BYTE v[4];
    be32(v, 16); small = *(DWORD *)v; be32(v, BIG); big = *(DWORD *)v;
    RACE(last + 12, 4, small, big) {
        IDWriteFontFileStream *s = NULL;
        *(volatile DWORD *)(last + 8) = (DWORD)(GetTickCount64() & 1 ? small : big);
        HRESULT hr = IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, f, SIZE, &s);
        if (hr && hr != DWRITE_E_FILEFORMAT) odd = hr;
        if (!s) continue;
        /* the file is as large as its directory says */
        UINT64 n = 0, sum = 12 + 16 * TABLES; const void *p = NULL; void *ctx = NULL;
        IDWriteFontFileStream_GetFileSize(s, &n);
        if (IDWriteFontFileStream_ReadFileFragment(s, &p, 0, n, &ctx)) bad++;
        else { for (int i = 0; i < TABLES; i++) sum += rd32((const BYTE *)p + 12 + 16 * i + 12); bad += sum != n; IDWriteFontFileStream_ReleaseFileFragment(s, ctx); }
        IDWriteFontFileStream_Release(s);
    }
    CHECK(!odd && !bad, "%#lx, %d files with a directory for another size", odd, bad);
    IDWriteFactory5_Release(f5);
}

/* ---- font sets: indices and property ids */
static IDWriteFontSet1 *system_set(void)
{
    IDWriteFontSet *s = NULL; IDWriteFontSet1 *s1 = NULL;
    CHECK(!IDWriteFactory3_GetSystemFontSet(g_f, &s) && !IDWriteFontSet_QueryInterface(s, &IID_IDWriteFontSet1, (void **)&s1), "font set");
    IDWriteFontSet_Release(s);
    return s1;
}
static void case_indices(void)
{
    IDWriteFontSet1 *s = system_set(); UINT32 idx[2] = { 0, 0 };
    RACE(&idx[1], 4, 0, 0x00FFFFFF) {
        IDWriteFontSet1 *r = NULL; HRESULT hr = IDWriteFontSet1_GetFilteredFonts__(s, idx, 2, &r);
        CHECK(hr == (r ? S_OK : E_INVALIDARG) && (!r || IDWriteFontSet1_GetFontCount(r) == 2), "%#lx", hr);
        if (r) IDWriteFontSet1_Release(r);
    }
    IDWriteFontSet1_Release(s);
}
static void case_match(void)
{
    IDWriteFontSet1 *s = system_set(); DWRITE_FONT_PROPERTY p = { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, L"No such family 1440", L"" };
    RACE(&p.propertyId, 4, p.propertyId, 0x00FFFFFF) {
        IDWriteFontSet *r = NULL; UINT32 n = 0;
        HRESULT hr = IDWriteFontSet_GetMatchingFonts((IDWriteFontSet *)s, &p, 1, &r);
        CHECK(hr == (r ? S_OK : E_INVALIDARG) && (!r || !IDWriteFontSet_GetFontCount(r)), "%#lx, %u fonts", hr, r ? IDWriteFontSet_GetFontCount(r) : 0);
        if (r) IDWriteFontSet_Release(r);
        hr = IDWriteFontSet1_GetPropertyOccurrenceCount(s, &p, &n);
        CHECK((!hr || hr == E_INVALIDARG) && !n, "%#lx, %u fonts", hr, n);
    }
    IDWriteFontSet1_Release(s);
}
static DWRITE_FONT_PROPERTY g_prop[2];
static HRESULT STDMETHODCALLTYPE fr_face(IDWriteFontFaceReference *r, IDWriteFontFace3 **f) { (void)r; *f = NULL; return E_FAIL; }
static UINT32 STDMETHODCALLTYPE fr_zero(IDWriteFontFaceReference *r) { (void)r; return 0; }
static HRESULT STDMETHODCALLTYPE fr_file(IDWriteFontFaceReference *r, IDWriteFontFile **f) { (void)r; *f = NULL; g_prop[0].propertyId = g_prop[1].propertyId = 0x4000; return E_FAIL; }
static IDWriteFontFaceReferenceVtbl fr_vtbl = { .QueryInterface = (void *)no_qi, .AddRef = (void *)any_ref, .Release = (void *)any_ref,
    .CreateFontFace = fr_face, .GetFontFaceIndex = fr_zero, .GetSimulations = (void *)fr_zero, .GetFontFile = fr_file };
static IDWriteFontFaceReference g_fr = { &fr_vtbl };
static ULONG (STDMETHODCALLTYPE *g_file_addref)(IDWriteFontFile *);
static ULONG STDMETHODCALLTYPE file_addref(IDWriteFontFile *f) { g_prop[0].propertyId = g_prop[1].propertyId = 0x4000; return g_file_addref(f); }
static void case_builder(void)
{
    static const DWRITE_FONT_PROPERTY props[2] = { { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, L"Mine", L"en-us" }, { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"700", L"" } };
    IDWriteFactory6 *f6 = NULL; IDWriteFontSetBuilder2 *b = NULL; IDWriteFontSet *s = NULL; UINT32 n = 0; UINT32 one = 1;
    IDWriteFontFile *file = NULL; IDWriteFontFace *face = arial();
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory6, (void **)&f6) && !IDWriteFactory6_CreateFontSetBuilder(f6, &b), "builder");
    CHECK(!IDWriteFontFace_GetFiles(face, &one, &file), "file");
    memcpy(g_prop, props, sizeof props);
    HRESULT hr = IDWriteFontSetBuilder2_AddFontFaceReference_(b, &g_fr, g_prop, 2);
    CHECK(!hr && g_prop[0].propertyId == 0x4000, "%#lx", hr);
    IDWriteFontFileVtbl *vt = own_vtable(file);
    g_file_addref = vt->AddRef; vt->AddRef = file_addref;
    memcpy(g_prop, props, sizeof props);
    hr = IDWriteFontSetBuilder2_AddFont(b, file, 0, DWRITE_FONT_SIMULATIONS_NONE, NULL, 0, NULL, 0, g_prop, 2);
    CHECK(!hr && g_prop[0].propertyId == 0x4000, "%#lx", hr);
    vt->AddRef = g_file_addref;
    CHECK(!IDWriteFontSetBuilder2_CreateFontSet(b, &s) && IDWriteFontSet_GetFontCount(s) == 2, "set");
    for (int i = 0; s && i < 2; i++) CHECK(!IDWriteFontSet_GetPropertyOccurrenceCount(s, &props[i], &n) && n == 2, "property %d: %u fonts", i, n);
    if (s) IDWriteFontSet_Release(s);
    IDWriteFontSetBuilder2_Release(b); IDWriteFactory6_Release(f6); IDWriteFontFile_Release(file); IDWriteFontFace_Release(face);
}

/* ---- the list of files: the face's glyphs and the file it names belong together */
static INT32 i_width(IDWriteFontFace *face)
{
    UINT32 cp = 'i'; UINT16 g = 0; DWRITE_GLYPH_METRICS m = { 0 };
    CHECK(!IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &g) && !IDWriteFontFace_GetDesignGlyphMetrics(face, &g, 1, &m, FALSE), "width");
    return m.advanceWidth;
}
static void case_file(void)
{
    IDWriteFontFile *f[2] = { NULL }, *list[1]; INT32 w[2]; UINT32 one = 1, idx = 0; DWRITE_FONT_FACE_TYPE type = DWRITE_FONT_FACE_TYPE_UNKNOWN; int bad = 0;
    IDWriteFontFace_Release(g_face);   /* no face of these files is left, so that each call makes one */
    for (int i = 0; i < 2; i++) {
        IDWriteFontFace *face = arial_font(i ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL);
        type = IDWriteFontFace_GetType(face); idx = IDWriteFontFace_GetIndex(face); w[i] = i_width(face);
        CHECK(!IDWriteFontFace_GetFiles(face, &one, &f[i]), "file");
        IDWriteFontFace_Release(face);
    }
    CHECK(w[0] != w[1], "Arial and Arial Bold have an i of %d", w[0]);
    list[0] = f[0];
    RACE(list, sizeof(void *), (ULONG_PTR)f[0], (ULONG_PTR)f[1]) {
        IDWriteFontFace *face = NULL; IDWriteFontFile *of = NULL;
        HRESULT hr = IDWriteFactory_CreateFontFace(g_f0, type, 1, list, idx, DWRITE_FONT_SIMULATIONS_NONE, &face);
        CHECK(!hr && !IDWriteFontFace_GetFiles(face, &one, &of), "%#lx", hr);
        if (of) { bad += i_width(face) != w[of == f[1]]; IDWriteFontFile_Release(of); }
        if (face) IDWriteFontFace_Release(face);
    }
    CHECK(!bad, "%d faces with the glyphs of another file", bad);
    IDWriteFontFile_Release(f[0]); IDWriteFontFile_Release(f[1]);
    g_face = arial();
}
/* ---- a file name that changes: a key that names no file opens none */
static void case_path(void)
{
    WCHAR path[MAX_PATH]; IDWriteFontFile *file = NULL; IDWriteFontFileLoader *l = NULL; IDWriteLocalFontFileLoader *ll = NULL; const void *key = NULL;
    UINT32 one = 1, size = 0, n = 0; FILETIME t = { 0 }; int bad = 0;
    CHECK(!IDWriteFontFace_GetFiles(g_face, &one, &file) && !IDWriteFontFile_GetLoader(file, &l) && !IDWriteFontFileLoader_QueryInterface(l, &IID_IDWriteLocalFontFileLoader, (void **)&ll), "loader");
    CHECK(!IDWriteFontFile_GetReferenceKey(file, &key, &size) && !IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(ll, key, size, &n) &&
          !IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, key, size, path, MAX_PATH) && !IDWriteLocalFontFileLoader_GetLastWriteTimeFromKey(ll, key, size, &t), "path");
    RACE(&path[n - 1], 2, path[n - 1], '~') {
        IDWriteFontFile *f = NULL; WCHAR got[MAX_PATH] = L""; BOOL sup = FALSE; DWRITE_FONT_FILE_TYPE ft; DWRITE_FONT_FACE_TYPE fc; UINT32 faces;
        CHECK(!IDWriteFactory_CreateFontFileReference(g_f0, path, &t, &f), "reference");
        if (!f) continue;
        CHECK(!IDWriteFontFile_GetReferenceKey(f, &key, &size) && !IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, key, size, got, MAX_PATH), "key");
        if (got[n - 1] == '~' && !IDWriteFontFile_Analyze(f, &sup, &ft, &fc, &faces) && sup) bad++;
        IDWriteFontFile_Release(f);
    }
    CHECK(!bad, "%d files whose key names no file", bad);
    IDWriteLocalFontFileLoader_Release(ll); IDWriteFontFileLoader_Release(l); IDWriteFontFile_Release(file);
}

/* ---- a key of the local loader without its end */
static void case_key(void)
{
    IDWriteFontFile *file = NULL; UINT32 one = 1, size = 0, n = 0; IDWriteFontFileLoader *l = NULL; IDWriteLocalFontFileLoader *ll = NULL; const void *key = NULL;
    WCHAR path[MAX_PATH], got[MAX_PATH]; DWORD old;
    CHECK(!IDWriteFontFace_GetFiles(g_face, &one, &file) && !IDWriteFontFile_GetLoader(file, &l) && !IDWriteFontFileLoader_QueryInterface(l, &IID_IDWriteLocalFontFileLoader, (void **)&ll), "loader");
    CHECK(!IDWriteFontFile_GetReferenceKey(file, &key, &size) && !IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(ll, key, size, &n) && n && n < MAX_PATH &&
          !IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, key, size, path, MAX_PATH) && lstrlenW(path) == (int)n, "path of %u", n);
    /* the key ends with the path's last character, and so does the page */
    BYTE *p = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); UINT32 cut = 8 + 2 * n, m = 0;
    VirtualProtect(p + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    memcpy(p + 0x1000 - cut, key, cut);
    CHECK(!IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(ll, p + 0x1000 - cut, cut, &m) && m == n, "%u, not %u", m, n);
    CHECK(!IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, p + 0x1000 - cut, cut, got, MAX_PATH) && !lstrcmpW(got, path), "%ls", got);
    VirtualFree(p, 0, MEM_RELEASE);
    IDWriteLocalFontFileLoader_Release(ll); IDWriteFontFileLoader_Release(l); IDWriteFontFile_Release(file);
}

static const struct { const char *name; void (*run)(void); } g_cases[] = {
    { "origins", case_origins }, { "analysis", case_analysis }, { "overhang", case_overhang }, { "sign", case_sign }, { "release", case_release }, { "rows", case_rows }, { "addref", case_addref }, { "gone", case_gone }, { "asks", case_asks }, { "last", case_last }, { "find", case_find }, { "names", case_names }, { "draw", case_draw }, { "ink", case_ink }, { "empty", case_empty },
    { "fallback", case_fallback }, { "format", case_format }, { "length", case_length }, { "locale", case_locale }, { "justified", case_justified }, { "spacing", case_spacing },
    { "woff", case_woff }, { "indices", case_indices }, { "match", case_match }, { "builder", case_builder }, { "file", case_file }, { "path", case_path }, { "key", case_key },
    { "leave", case_leave },   /* the last: a call left half way leaves font faces behind, "file" wants none */
};
int main(int argc, char **argv)
{
    int n = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(!DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&g_f) && !IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory, (void **)&g_f0), "factory");
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12, L"en-us", &g_fmt), "format");
    g_face = arial();
    for (size_t i = 0; i < sizeof g_cases / sizeof *g_cases; i++) {
        int before = g_fail;
        if (argc > 1 ? strcmp(argv[1], g_cases[i].name) : g_cases[i].run == case_length) continue;
        g_cases[i].run();
        n++;
        if (g_fail != before || argc > 1) printf("%s: %s\n", g_cases[i].name, g_fail == before ? "ok" : "FAILED");
    }
    CHECK(n, "no such case");
    printf(g_fail ? "TEST_DWRITE_READS_1440 FAIL (%d)\n" : "TEST_DWRITE_READS_1440 OK\n", g_fail);
    return g_fail != 0;
}
