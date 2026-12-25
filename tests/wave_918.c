/*
 * Wave 918: dwrite + usp10 + riched20 Win11 10.0.26100 conformance & Matrix OK->EXC zero-kill tests.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <usp10.h>
#include <richedit.h>
#include <richole.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal COM definitions for dwrite & riched20 ITextServices / TOM ---- */
typedef struct DWRITE_SCRIPT_ANALYSIS_T { UINT16 script; UINT32 shapes; } DWRITE_SCRIPT_ANALYSIS_T;
typedef struct DWRITE_SHAPING_TEXT_PROPS_T { UINT16 bits; } DWRITE_SHAPING_TEXT_PROPS_T;
typedef struct DWRITE_SHAPING_GLYPH_PROPS_T {
    UINT16 justification : 4;
    UINT16 isClusterStart : 1;
    UINT16 isDiacritic : 1;
    UINT16 isZeroWidthSpace : 1;
    UINT16 reserved : 9;
} DWRITE_SHAPING_GLYPH_PROPS_T;
typedef struct DWRITE_TEXT_RANGE_T { UINT32 startPosition; UINT32 length; } DWRITE_TEXT_RANGE_T;
typedef struct DWRITE_LINE_METRICS_T {
    UINT32 length, trailingWhitespaceLength, newlineLength;
    FLOAT height, baseline;
    BOOL isTrimmed;
} DWRITE_LINE_METRICS_T;
typedef struct DWRITE_FONT_METRICS_T {
    UINT16 designUnitsPerEm, ascent, descent;
    INT16 lineGap;
    UINT16 capHeight, xHeight;
    INT16 underlinePosition; UINT16 underlineThickness;
    INT16 strikethroughPosition; UINT16 strikethroughThickness;
} DWRITE_FONT_METRICS_T;

static const GUID IID_IDWriteFactory_T = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID IID_ITextDocument_T  = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };

typedef HRESULT (WINAPI *PFN_DWriteCreateFactory)(UINT32, REFIID, IUnknown **);
typedef HRESULT (WINAPI *PFN_CreateTextServices)(IUnknown *, void *, IUnknown **);

/* Generic vtable call helpers */
#define VT(obj) (*(void ***)(obj))
static ULONG com_refcount(IUnknown *u) {
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ---- 1. USP10 Matrix OK->EXC zero-kill tests ---- */
static void test_usp10(void)
{
    WCHAR ch[4] = { 'A', 'B', 0, 0 };
    SCRIPT_ANALYSIS sa;
    memset(&sa, 0, sizeof(sa));
    SCRIPT_LOGATTR la[4];
    HRESULT hr;

    /* ScriptBreak with huge n (Matrix bad_flags pattern) must return E_INVALIDARG, never AV */
    hr = ScriptBreak(ch, 0x7fffffff, &sa, la);
    CHECK(hr == E_INVALIDARG, "ScriptBreak huge n: 0x%lx", (unsigned long)hr);

    /* ScriptJustify with huge n (Matrix bad_flags x86 pattern) must return E_OUTOFMEMORY/E_INVALIDARG */
    SCRIPT_VISATTR va[4];
    int adv[4] = { 8, 8, 8, 8 }, just[4] = { 0 };
    memset(va, 0, sizeof(va));
    hr = ScriptJustify(va, adv, 0x0badf00d, 32, 0, just);
    CHECK(hr == E_OUTOFMEMORY || hr == E_INVALIDARG, "ScriptJustify huge n: 0x%lx", (unsigned long)hr);

    /* ScriptShapeOpenType with huge nranges / n / max */
    SCRIPT_CACHE sc = NULL;
    WORD logclust[4], glyphs[4];
    SCRIPT_CHARPROP cprops[4];
    SCRIPT_GLYPHPROP gprops[4];
    int nout = 0;
    int rchars[2] = { 2, 2 };
    TEXTRANGE_PROPERTIES *rprops[2] = { NULL, NULL };
    hr = ScriptShapeOpenType(NULL, &sc, &sa, 0, 0, rchars, rprops, 0x7fffffff,
                             ch, 2, 4, logclust, cprops, glyphs, gprops, &nout);
    CHECK(hr == E_INVALIDARG, "ScriptShapeOpenType huge nranges: 0x%lx", (unsigned long)hr);
    hr = ScriptShapeOpenType(NULL, &sc, &sa, 0, 0, NULL, NULL, 0,
                             ch, 0x7fffffff, 0x7fffffff, logclust, cprops, glyphs, gprops, &nout);
    CHECK(hr == E_INVALIDARG, "ScriptShapeOpenType huge n: 0x%lx", (unsigned long)hr);

    /* ScriptPlaceOpenType with huge n */
    int padv[4];
    GOFFSET goff[4];
    ABC abc;
    hr = ScriptPlaceOpenType(NULL, &sc, &sa, 0, 0, NULL, NULL, 0,
                             ch, logclust, cprops, 2, glyphs, gprops, 0x7fffffff, padv, goff, &abc);
    CHECK(hr == E_INVALIDARG, "ScriptPlaceOpenType huge n: 0x%lx", (unsigned long)hr);

    /* ScriptString_pSize: NULL -> NULL; invalid/unmapped -> NONNULL without AV (Win11 26100) */
    CHECK(ScriptString_pSize(NULL) == NULL, "ScriptString_pSize(NULL) != NULL");
    CHECK(ScriptString_pSize((SCRIPT_STRING_ANALYSIS)(ULONG_PTR)0xDEAD0000u) != NULL,
          "ScriptString_pSize(bad_handle) == NULL");
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (unmapped) {
        CHECK(ScriptString_pSize((SCRIPT_STRING_ANALYSIS)unmapped) != NULL,
              "ScriptString_pSize(unmapped) == NULL");
        VirtualFree(unmapped, 0, MEM_RELEASE);
    }
    /* Live SSA with SSA_GLYPHS returns valid SIZE* */
    HDC hdc = CreateCompatibleDC(NULL);
    SCRIPT_STRING_ANALYSIS ssa = NULL;
    hr = ScriptStringAnalyse(hdc, ch, 2, 16, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa);
    CHECK(hr == S_OK && ssa != NULL, "ScriptStringAnalyse failed: 0x%lx", (unsigned long)hr);
    if (ssa) {
        const SIZE *sz = ScriptString_pSize(ssa);
        CHECK(sz != NULL && sz->cy > 0, "ScriptString_pSize(live) invalid");
        ScriptStringFree(&ssa);
    }
    DeleteDC(hdc);
}

/* ---- 2. DirectWrite conformance tests ---- */
typedef struct {
    void **lpVtbl;
    const WCHAR *text;
    UINT32 len;
    UINT32 reading;
} TestSrc;

static HRESULT WINAPI src_qi(void *t, REFIID r, void **o) { *o = t; return S_OK; }
static ULONG WINAPI src_ar(void *t) { (void)t; return 2; }
static ULONG WINAPI src_rl(void *t) { (void)t; return 1; }
static HRESULT WINAPI src_get_text(void *t, UINT32 pos, const WCHAR **txt, UINT32 *len) {
    TestSrc *s = (TestSrc *)t;
    if (pos >= s->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = s->text + pos; *len = s->len - pos; return S_OK;
}
static HRESULT WINAPI src_get_text_before(void *t, UINT32 pos, const WCHAR **txt, UINT32 *len) {
    TestSrc *s = (TestSrc *)t;
    if (!pos || pos > s->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = s->text; *len = pos; return S_OK;
}
static UINT32 WINAPI src_get_dir(void *t) { return ((TestSrc *)t)->reading; }
static HRESULT WINAPI src_get_loc(void *t, UINT32 pos, UINT32 *len, const WCHAR **loc) {
    TestSrc *s = (TestSrc *)t;
    *len = pos < s->len ? s->len - pos : 0; *loc = L"en-US"; return S_OK;
}
static HRESULT WINAPI src_get_num(void *t, UINT32 pos, UINT32 *len, void **ns) {
    TestSrc *s = (TestSrc *)t;
    *len = pos < s->len ? s->len - pos : 0; *ns = NULL; return S_OK;
}
static void *g_src_vtbl[8] = {
    (void *)src_qi, (void *)src_ar, (void *)src_rl,
    (void *)src_get_text, (void *)src_get_text_before,
    (void *)src_get_dir, (void *)src_get_loc, (void *)src_get_num
};

typedef struct {
    void **lpVtbl;
    UINT32 sa_count;
    UINT32 sa_pos[16], sa_len[16], sa_shapes[16];
    UINT16 sa_script[16];
    UINT8 expl[32], res[32];
} TestSink;

static HRESULT WINAPI sink_set_sa(void *t, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS_T *sa) {
    TestSink *s = (TestSink *)t;
    if (s->sa_count < 16) {
        UINT32 i = s->sa_count++;
        s->sa_pos[i] = pos; s->sa_len[i] = len; s->sa_script[i] = sa->script; s->sa_shapes[i] = sa->shapes;
    }
    return S_OK;
}
static HRESULT WINAPI sink_set_bp(void *t, UINT32 pos, UINT32 len, const void *bp) { (void)t; (void)pos; (void)len; (void)bp; return S_OK; }
static HRESULT WINAPI sink_set_bidi(void *t, UINT32 pos, UINT32 len, UINT8 e, UINT8 r) {
    TestSink *s = (TestSink *)t;
    for (UINT32 i = 0; i < len && pos + i < 32; i++) { s->expl[pos + i] = e; s->res[pos + i] = r; }
    return S_OK;
}
static HRESULT WINAPI sink_set_num(void *t, UINT32 pos, UINT32 len, void *ns) { (void)t; (void)pos; (void)len; (void)ns; return S_OK; }
static void *g_sink_vtbl[7] = {
    (void *)src_qi, (void *)src_ar, (void *)src_rl,
    (void *)sink_set_sa, (void *)sink_set_bp, (void *)sink_set_bidi, (void *)sink_set_num
};

static void test_dwrite(void)
{
    HMODULE mod = LoadLibraryA("dwrite.dll");
    CHECK(mod != NULL, "LoadLibrary(dwrite.dll) failed");
    if (!mod) return;
    PFN_DWriteCreateFactory pCreate = (PFN_DWriteCreateFactory)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) return;

    IUnknown *factory = NULL;
    HRESULT hr = pCreate(1 /* ISOLATED */, &IID_IDWriteFactory_T, &factory);
    CHECK(hr == S_OK && factory != NULL, "DWriteCreateFactory failed: 0x%lx", (unsigned long)hr);
    if (!factory) return;

    /* 1) Factory / Collection / Family / Font / GdiInterop refcount ownership */
    CHECK(com_refcount(factory) == 1, "factory ref=%lu", com_refcount(factory));
    typedef HRESULT (WINAPI *PFN_GetSysColl)(IUnknown *, IUnknown **, BOOL);
    typedef HRESULT (WINAPI *PFN_GetGdiInterop)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *PFN_GetFamily)(IUnknown *, UINT32, IUnknown **);
    typedef HRESULT (WINAPI *PFN_GetFirstFont)(IUnknown *, UINT32, UINT32, UINT32, IUnknown **);
    typedef HRESULT (WINAPI *PFN_GetFontFamily)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *PFN_CreateFontFace)(IUnknown *, IUnknown **);

    IUnknown *coll1 = NULL, *coll2 = NULL;
    hr = ((PFN_GetSysColl)VT(factory)[3])(factory, &coll1, FALSE);
    CHECK(hr == S_OK && coll1 != NULL, "GetSystemFontCollection failed");
    if (coll1) {
        CHECK(com_refcount(coll1) == 1, "coll1 ref=%lu", com_refcount(coll1));
        CHECK(com_refcount(factory) == 2, "factory ref after coll=%lu", com_refcount(factory));
        hr = ((PFN_GetSysColl)VT(factory)[3])(factory, &coll2, FALSE);
        CHECK(hr == S_OK && coll2 == coll1, "second GetSystemFontCollection mismatch");
        CHECK(com_refcount(coll1) == 2, "coll1 ref2=%lu", com_refcount(coll1));
        IUnknown_Release(coll2);

        IUnknown *fam1 = NULL, *fam2 = NULL, *font = NULL, *face = NULL;
        hr = ((PFN_GetFamily)VT(coll1)[4])(coll1, 0, &fam1);
        CHECK(hr == S_OK && fam1 != NULL, "GetFontFamily(0) failed");
        if (fam1) {
            CHECK(com_refcount(coll1) == 2, "coll ref after fam=%lu", com_refcount(coll1));
            hr = ((PFN_GetFirstFont)VT(fam1)[7])(fam1, 400, 5, 0, &font);
            CHECK(hr == S_OK && font != NULL, "GetFirstMatchingFont failed");
            if (font) {
                CHECK(com_refcount(fam1) == 2, "fam ref after font=%lu", com_refcount(fam1));
                hr = ((PFN_GetFontFamily)VT(font)[3])(font, &fam2);
                CHECK(hr == S_OK && fam2 == fam1, "Font::GetFontFamily returned different pointer");
                if (fam2) IUnknown_Release(fam2);
                hr = ((PFN_CreateFontFace)VT(font)[13])(font, &face);
                CHECK(hr == S_OK && face != NULL, "CreateFontFace failed");
                if (face) {
                    /* Test analyzer on this face */
                    typedef HRESULT (WINAPI *PFN_CreateAnalyzer)(IUnknown *, IUnknown **);
                    IUnknown *an = NULL;
                    hr = ((PFN_CreateAnalyzer)VT(factory)[21])(factory, &an);
                    CHECK(hr == S_OK && an != NULL, "CreateTextAnalyzer failed");
                    if (an) {
                        typedef HRESULT (WINAPI *PFN_Analyze)(IUnknown *, void *, UINT32, UINT32, void *);
                        /* AnalyzeScript: LRE+PDF+abc+\r -> 3 runs */
                        static const WCHAR s1[] = { 0x202a, 0x202c, 'a', 'b', 'c', '\r', 0 };
                        TestSrc src = { g_src_vtbl, s1, 6, 0 };
                        TestSink sink; memset(&sink, 0, sizeof(sink)); sink.lpVtbl = g_sink_vtbl;
                        hr = ((PFN_Analyze)VT(an)[3])(an, &src, 0, 6, &sink);
                        CHECK(hr == S_OK && sink.sa_count == 3, "AnalyzeScript s1 count=%u", sink.sa_count);
                        if (sink.sa_count == 3) {
                            CHECK(sink.sa_len[0] == 2 && sink.sa_shapes[0] == 1 && sink.sa_script[0] != 0,
                                  "s1 run0 len=%u shapes=%u script=%u", sink.sa_len[0], sink.sa_shapes[0], sink.sa_script[0]);
                            CHECK(sink.sa_pos[1] == 2 && sink.sa_len[1] == 3 && sink.sa_shapes[1] == 0,
                                  "s1 run1 pos=%u len=%u shapes=%u", sink.sa_pos[1], sink.sa_len[1], sink.sa_shapes[1]);
                            CHECK(sink.sa_pos[2] == 5 && sink.sa_len[2] == 1 && sink.sa_shapes[2] == 1,
                                  "s1 run2 pos=%u len=%u shapes=%u", sink.sa_pos[2], sink.sa_len[2], sink.sa_shapes[2]);
                        }
                        /* Paired punctuation: Arabic + '(' + 'a' + ')' + 'a' -> 2 runs (2, 3) */
                        static const WCHAR s2[] = { 0x0627, '(', 'a', ')', 'a', 0 };
                        src.text = s2; src.len = 5;
                        memset(&sink, 0, sizeof(sink)); sink.lpVtbl = g_sink_vtbl;
                        hr = ((PFN_Analyze)VT(an)[3])(an, &src, 0, 5, &sink);
                        CHECK(hr == S_OK && sink.sa_count == 2 && sink.sa_len[0] == 2 && sink.sa_len[1] == 3,
                              "AnalyzeScript paired punct count=%u (%u,%u)", sink.sa_count, sink.sa_len[0], sink.sa_len[1]);

                        /* AnalyzeBidi: LRE+PDF+ab -> expl {2,2,0,0} res {0,0,0,0}; LRE+ab+PDF -> expl {2,2,2,2} res {0,2,2,2} */
                        static const WCHAR b1[] = { 0x202a, 0x202c, 'a', 'b', 0 };
                        src.text = b1; src.len = 4; src.reading = 0;
                        memset(&sink, 0, sizeof(sink)); sink.lpVtbl = g_sink_vtbl;
                        hr = ((PFN_Analyze)VT(an)[4])(an, &src, 0, 4, &sink);
                        CHECK(hr == S_OK && sink.expl[0] == 2 && sink.expl[1] == 2 && sink.expl[2] == 0 && sink.res[0] == 0,
                              "AnalyzeBidi b1 expl={%u,%u,%u,%u}", sink.expl[0], sink.expl[1], sink.expl[2], sink.expl[3]);

                        static const WCHAR b2[] = { 0x202a, 'a', 'b', 0x202c, 0 };
                        src.text = b2; src.len = 4; src.reading = 0;
                        memset(&sink, 0, sizeof(sink)); sink.lpVtbl = g_sink_vtbl;
                        hr = ((PFN_Analyze)VT(an)[4])(an, &src, 0, 4, &sink);
                        CHECK(hr == S_OK && sink.expl[0] == 2 && sink.res[0] == 0 && sink.res[1] == 2 && sink.res[2] == 2 && sink.res[3] == 2,
                              "AnalyzeBidi b2 res={%u,%u,%u,%u}", sink.res[0], sink.res[1], sink.res[2], sink.res[3]);

                        /* GetGlyphs: Arabic justification & NO_VISUAL isZeroWidthSpace==0 */
                        typedef HRESULT (WINAPI *PFN_GetGlyphs)(IUnknown *, const WCHAR *, UINT32, IUnknown *, BOOL, BOOL,
                            const DWRITE_SCRIPT_ANALYSIS_T *, const WCHAR *, void *, const void **, const UINT32 *, UINT32,
                            UINT32, UINT16 *, DWRITE_SHAPING_TEXT_PROPS_T *, UINT16 *, DWRITE_SHAPING_GLYPH_PROPS_T *, UINT32 *);
                        DWRITE_SCRIPT_ANALYSIS_T sa = { 3 /* Script_Arabic */, 0 };
                        UINT16 cl[8], gl[8]; DWRITE_SHAPING_TEXT_PROPS_T tp[8]; DWRITE_SHAPING_GLYPH_PROPS_T gp[8]; UINT32 ng = 0;
                        static const WCHAR ar_ab[] = { ' ', 'a', ' ', 'b', 0 };
                        hr = ((PFN_GetGlyphs)VT(an)[7])(an, ar_ab, 4, face, FALSE, TRUE, &sa, L"en-US", NULL, NULL, NULL, 0, 8, cl, tp, gl, gp, &ng);
                        CHECK(hr == S_OK && ng == 4 && gp[0].justification == 1 && gp[1].justification == 0 &&
                              gp[2].justification == 1 && gp[3].justification == 0,
                              "GetGlyphs Arabic L' a b' just={%u,%u,%u,%u}", gp[0].justification, gp[1].justification, gp[2].justification, gp[3].justification);

                        sa.script = 0; sa.shapes = 1 /* NO_VISUAL */;
                        hr = ((PFN_GetGlyphs)VT(an)[7])(an, L"a", 1, face, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 8, cl, tp, gl, gp, &ng);
                        CHECK(hr == S_OK && ng == 1 && gp[0].isZeroWidthSpace == 0,
                              "GetGlyphs NO_VISUAL isZeroWidthSpace=%u", gp[0].isZeroWidthSpace);

                        IUnknown_Release(an);
                    }
                    IUnknown_Release(face);
                }
                IUnknown_Release(font);
            }
            IUnknown_Release(fam1);
        }
        CHECK(com_refcount(coll1) == 1, "coll1 ref before release=%lu", com_refcount(coll1));
        CHECK(IUnknown_Release(coll1) == 0, "coll1 not released");
        CHECK(com_refcount(factory) == 1, "factory ref after coll release=%lu", com_refcount(factory));
    }

    /* GdiInterop cached per-factory with refcount ownership */
    IUnknown *gi1 = NULL, *gi2 = NULL;
    hr = ((PFN_GetGdiInterop)VT(factory)[17])(factory, &gi1);
    CHECK(hr == S_OK && gi1 != NULL, "GetGdiInterop failed");
    if (gi1) {
        CHECK(com_refcount(gi1) == 1 && com_refcount(factory) == 2, "gi1/factory ref=%lu/%lu", com_refcount(gi1), com_refcount(factory));
        hr = ((PFN_GetGdiInterop)VT(factory)[17])(factory, &gi2);
        CHECK(hr == S_OK && gi2 == gi1, "second GetGdiInterop mismatch");
        if (gi2) IUnknown_Release(gi2);
        CHECK(IUnknown_Release(gi1) == 0, "gi1 not released");
        CHECK(com_refcount(factory) == 1, "factory ref after gi release=%lu", com_refcount(factory));
    }

    /* TextLayout range overflow validation */
    typedef HRESULT (WINAPI *PFN_CreateTextFormat)(IUnknown *, const WCHAR *, IUnknown *, UINT32, UINT32, UINT32, FLOAT, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *PFN_CreateTextLayout)(IUnknown *, const WCHAR *, UINT32, IUnknown *, FLOAT, FLOAT, IUnknown **);
    typedef HRESULT (WINAPI *PFN_SetWeight)(IUnknown *, UINT32, DWRITE_TEXT_RANGE_T);
    IUnknown *fmt = NULL, *lay = NULL;
    hr = ((PFN_CreateTextFormat)VT(factory)[15])(factory, L"Tahoma", NULL, 400, 0, 5, 12.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat failed");
    if (fmt) {
        hr = ((PFN_CreateTextLayout)VT(factory)[18])(factory, L"string", 6, fmt, 100.0f, 100.0f, &lay);
        CHECK(hr == S_OK && lay != NULL, "CreateTextLayout failed");
        if (lay) {
            DWRITE_TEXT_RANGE_T ovf = { 10, ~0u };
            hr = ((PFN_SetWeight)VT(lay)[32])(lay, 400, ovf);
            CHECK(hr == E_INVALIDARG, "SetFontWeight overflow hr=0x%lx", (unsigned long)hr);
            DWRITE_TEXT_RANGE_T okr = { 10, ~0u - 10 };
            hr = ((PFN_SetWeight)VT(lay)[32])(lay, 900, okr);
            CHECK(hr == S_OK, "SetFontWeight max non-overflow hr=0x%lx", (unsigned long)hr);
            IUnknown_Release(lay);
        }
        IUnknown_Release(fmt);
    }

    CHECK(IUnknown_Release(factory) == 0, "factory leaked");
}

/* ---- 3. RichEd20 conformance tests ---- */
static void test_riched20(void)
{
    HMODULE mod = LoadLibraryA("riched20.dll");
    CHECK(mod != NULL, "LoadLibrary(riched20.dll) failed");
    if (!mod) return;

    /* 3a) EM_REPLACESEL: Win11 26100 post-normalization return length & RTF parsing */
    HWND hw = CreateWindowExA(0, "RichEdit20A", "", WS_POPUP | ES_MULTILINE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindow(RichEdit20A) failed");
    if (hw) {
        LRESULT r = SendMessageA(hw, EM_REPLACESEL, 0, (LPARAM)"RichEdit1\r\n");
        CHECK(r == 11, "EM_REPLACESEL CRLF returned %ld, expected 11", (long)r);   /* riched20 counts CR LF as two (riched20:editor on 26100) */

        SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)"");
        r = SendMessageA(hw, EM_REPLACESEL, 0, (LPARAM)"{\\rtf1 TestSomeText}");
        CHECK(r == 12, "EM_REPLACESEL RTF returned %ld, expected 12", (long)r);
        char buf[64] = "";
        SendMessageA(hw, WM_GETTEXT, sizeof(buf), (LPARAM)buf);
        CHECK(strcmp(buf, "TestSomeText") == 0, "EM_REPLACESEL RTF text='%s'", buf);

        /* 3b) EM_SETFONTSIZE stepped table + undo mark */
        CHARFORMAT2A cf;
        memset(&cf, 0, sizeof(cf));
        cf.cbSize = sizeof(cf);
        cf.dwMask = CFM_SIZE;
        cf.yHeight = 9 * 20;
        SendMessageA(hw, EM_SETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf);
        SendMessageA(hw, WM_SETTEXT, 0, (LPARAM)"ab");
        SendMessageA(hw, EM_EMPTYUNDOBUFFER, 0, 0);
        SendMessageA(hw, EM_SETSEL, 0, 2);
        const int deltas[]   = { 3,  1, -1,  4,  3,  8,  1,  1,  1,  1,  1,  1,  25, -1, -35, -7, -42, -16, -3, -8, -111, 10086 };
        const int expected[] = { 12, 14, 12, 16, 20, 28, 36, 48, 72, 80, 90, 100, 130, 120, 80, 72, 28, 12, 9, 1, 1, 1638 };
        for (size_t i = 0; i < sizeof(deltas) / sizeof(deltas[0]); i++) {
            LRESULT ok = SendMessageA(hw, EM_SETFONTSIZE, (WPARAM)(INT_PTR)deltas[i], 0);
            memset(&cf, 0, sizeof(cf)); cf.cbSize = sizeof(cf);
            SendMessageA(hw, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
            CHECK(ok == TRUE && cf.yHeight / 20 == expected[i],
                  "EM_SETFONTSIZE[%u] delta=%d got %ld expected %d", (unsigned)i, deltas[i], (long)(cf.yHeight / 20), expected[i]);
        }
        CHECK(SendMessageA(hw, EM_CANUNDO, 0, 0) != 0, "EM_SETFONTSIZE did not push undo");

        /* 3c) ITextDocument::Open TOM disposition flags + Undo/Redo */
        IRichEditOle *reole = NULL;
        SendMessageA(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&reole);
        CHECK(reole != NULL, "EM_GETOLEINTERFACE failed");
        if (reole) {
            IUnknown *doc = NULL;
            HRESULT hr = IUnknown_QueryInterface((IUnknown *)reole, &IID_ITextDocument_T, (void **)&doc);
            CHECK(hr == S_OK && doc != NULL, "QI ITextDocument failed: 0x%lx", (unsigned long)hr);
            if (doc) {
                /* ITextDocument::Open is slot 16 (IDispatch 7 + 9 methods before Open) */
                typedef HRESULT (WINAPI *PFN_TomOpen)(IUnknown *, VARIANT *, LONG, LONG);
                typedef HRESULT (WINAPI *PFN_TomUndo)(IUnknown *, LONG, LONG *);
                WCHAR path[MAX_PATH];
                GetTempPathW(MAX_PATH, path);
                lstrcatW(path, L"wave918_tom_test.txt");
                DeleteFileW(path);
                VARIANT v;
                VariantInit(&v);
                V_VT(&v) = VT_BSTR;
                V_BSTR(&v) = SysAllocString(path);
                /* tomCreateNew = 0x10 succeeds when missing, fails when existing */
                hr = ((PFN_TomOpen)VT(doc)[16])(doc, &v, 0x10 /* tomCreateNew */, CP_ACP);
                CHECK(hr == S_OK, "ITextDocument::Open(tomCreateNew) missing: 0x%lx", (unsigned long)hr);
                hr = ((PFN_TomOpen)VT(doc)[16])(doc, &v, 0x10 /* tomCreateNew */, CP_ACP);
                CHECK(FAILED(hr), "ITextDocument::Open(tomCreateNew) existing should fail: 0x%lx", (unsigned long)hr);
                /* tomOpenExisting = 0x30 succeeds when existing */
                hr = ((PFN_TomOpen)VT(doc)[16])(doc, &v, 0x30 /* tomOpenExisting */, CP_ACP);
                CHECK(hr == S_OK, "ITextDocument::Open(tomOpenExisting) existing: 0x%lx", (unsigned long)hr);
                SysFreeString(V_BSTR(&v));
                DeleteFileW(path);

                /* Redo(0) -> S_OK, Undo(1) after EM_EMPTYUNDOBUFFER -> S_FALSE, count=0 */
                SendMessageA(hw, EM_EMPTYUNDOBUFFER, 0, 0);
                LONG cnt = -1;
                hr = ((PFN_TomUndo)VT(doc)[23])(doc, 0, &cnt); /* Redo is slot 23 */
                CHECK(hr == S_OK && cnt == 0, "ITextDocument::Redo(0) hr=0x%lx cnt=%ld", (unsigned long)hr, (long)cnt);
                cnt = -1;
                hr = ((PFN_TomUndo)VT(doc)[22])(doc, 1, &cnt); /* Undo is slot 22 */
                CHECK(hr == S_FALSE && cnt == 0, "ITextDocument::Undo(1) emptied hr=0x%lx cnt=%ld", (unsigned long)hr, (long)cnt);

                IUnknown_Release(doc);
            }
            IUnknown_Release((IUnknown *)reole);
        }
        DestroyWindow(hw);
    }

    /* Win11 26100 (run19/p32_sweep292): single-line EM_REPLACESEL truncates text to "line1" (5 chars) in both,
     * returning input length (12) on ANSI RichEdit20A and normalized length (5) on Unicode RichEdit20W. */
    HWND hws = CreateWindowExA(0, "RichEdit20A", "", WS_POPUP, 0, 0, 200, 30, NULL, NULL, NULL, NULL);
    if (hws) {
        LRESULT r = SendMessageA(hws, EM_REPLACESEL, 0, (LPARAM)"line1\r\nline2");
        char buf[32] = { 0 };
        int n = GetWindowTextA(hws, buf, (int)sizeof(buf));
        CHECK(r == 12, "single-line RichEdit20A EM_REPLACESEL returned %ld, expected 12", (long)r);
        CHECK(n == 5 && strcmp(buf, "line1") == 0, "single-line RichEdit20A text='%s' len=%d", buf, n);
        DestroyWindow(hws);
    }
    HWND hwsw = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP, 0, 0, 200, 30, NULL, NULL, NULL, NULL);
    if (hwsw) {
        LRESULT r = SendMessageW(hwsw, EM_REPLACESEL, 0, (LPARAM)L"line1\r\nline2");
        WCHAR wbuf[32] = { 0 };
        int n = GetWindowTextW(hwsw, wbuf, 32);
        CHECK(r == 5, "single-line RichEdit20W EM_REPLACESEL returned %ld, expected 5", (long)r);
        CHECK(n == 5 && wcscmp(wbuf, L"line1") == 0, "single-line RichEdit20W len=%d", n);
        DestroyWindow(hwsw);
    }
}

int main(void)
{
    test_usp10();
    test_dwrite();
    test_riched20();
    if (g_fail) {
        fprintf(stderr, "WAVE_918 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_918 OK\n");
    return 0;
}
