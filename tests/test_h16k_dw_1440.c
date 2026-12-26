/*
 * Regression tests for Hunt-16 P5A DirectWrite / UIA / RichEdit / GDI+ fixes:
 *   H16K-3  (dwrite_layout.cpp): unprobed COM vtables, post-CallOut raw writes, enter() SEH leak
 *   H16K-4  (dwrite_fallback.cpp): SelfPin UAFs in MapCharacters / AddMapping, post-AppCall raw writes
 *   H16K-5  (dwrite_fontset.cpp): SelfPin UAFs in DownloadQueue / FontFaceRef / FontSetBuilder, probes
 *   H16K-6  (dwrite.cpp): SelfPin UAFs in InMemLoader / FontResource / GlyphRunAnalysis / FontFile, probes
 *   H16K-7  (uiautomation.cpp): SelfPin UAFs in CacheRequest / TreeWalker / Element, GetCurrentPatternAs *piid snapshot
 *   H16K-10 (richedit.cpp): ole_GetObject re-entrant COM UAF + post-AppCall poke, re_ole_cleanup SEH leak
 *   H16K-11 (gdiplus.cpp, gdiplus_metafile.cpp): GdipSaveImageTo* gp_obj_valid, stream post-AppCall *out writes
 *   H16K-17 (dwrite.cpp, gdiplus.cpp, gdiplus_metafile.cpp): unclamped float-to-int UB (NaN/Inf/huge)
 *   H16K-18 (dwrite.cpp): open_custom_stream_face / CreateFontFileReferenceFromUrl SEH safety
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- Portable __try/__except wrapper (x64 & i386 MinGW) ---- */
struct seh_node {
    int (*filter)(struct seh_node *, EXCEPTION_RECORD *);
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (!n->filter || !n->filter(n, r)) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (!f->n->filter || !f->n->filter(f->n, r)) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0); f.handler = seh_call_handler; f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif
static int seh_take_custom(struct seh_node *n, EXCEPTION_RECORD *r)
{
    (void)n;
    return r->ExceptionCode == 0xE0001440u;
}

static void *vslot(void *obj, size_t idx)
{
    return ((void **)(*(void **)obj))[idx];
}

/* ================================================================== DirectWrite minimal ABI */
static const GUID MY_IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID MY_IID_IDWriteFactory2 = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
static const GUID MY_IID_IDWriteFactory3 = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
static const GUID MY_IID_IDWriteFactory5 = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID MY_IID_IDWriteTextFormat1 = { 0x5f174b49, 0x0d8b, 0x4cfb, { 0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67 } };
static const GUID MY_IID_IDWriteFontFaceReference1 = { 0xc081fe77, 0x2fd1, 0x41ac, { 0xa5, 0xa3, 0x34, 0x98, 0x3c, 0x4b, 0xa6, 0x1a } };

typedef struct { int granularity; UINT32 delimiter; UINT32 delimiterCount; } DW_TRIMMING;
typedef struct { UINT32 startPosition; UINT32 length; } DW_TEXT_RANGE;
typedef struct { FLOAT width, height, baseline; BOOL supportsSideways; } DW_INLINE_METRICS;
typedef struct { FLOAT left, top, right, bottom; } DW_OVERHANG;
typedef struct { FLOAT left, top, width, widthIncludingTrailingWhitespace, height, layoutWidth, layoutHeight; UINT32 maxBidiReorderingDepth, lineCount; } DW_TEXT_METRICS;
typedef struct { UINT32 first, last; } DW_UNICODE_RANGE;
typedef struct { FLOAT m11, m12, m21, m22, dx, dy; } DW_MATRIX;
typedef struct {
    void *fontFace; FLOAT fontEmSize; UINT32 glyphCount;
    const UINT16 *glyphIndices; const FLOAT *glyphAdvances; const void *glyphOffsets;
    BOOL isSideways; UINT32 bidiLevel;
} DW_GLYPH_RUN;

typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(int, const GUID *, IUnknown **);

/* ---- H16K-3: dwrite_layout.cpp ---- */
typedef struct MockInlineObj MockInlineObj;
struct MockInlineObj {
    void **vtbl;
    LONG refs;
    int mode; /* 1=unmap_on_addref, 2=raise_on_metrics, 3=unmap_on_metrics, 4=nested_then_raise, 5=raise_on_release */
    void *unmap_ptr;
    LONG addref_calls;
    LONG release_calls;
    IUnknown *nested_lay;
    MockInlineObj *nested_obj;
};

static HRESULT WINAPI mi_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; ((MockInlineObj *)s)->refs++; return S_OK; }
static ULONG WINAPI mi_addref(void *s)
{
    MockInlineObj *m = (MockInlineObj *)s;
    InterlockedIncrement(&m->addref_calls);
    if (m->mode == 1 && m->unmap_ptr) {
        VirtualFree(m->unmap_ptr, 0, MEM_RELEASE);
        m->unmap_ptr = NULL;
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mi_release(void *s)
{
    MockInlineObj *m = (MockInlineObj *)s;
    InterlockedIncrement(&m->release_calls);
    LONG r = InterlockedDecrement(&m->refs);
    if (m->mode == 5) {
        m->mode = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mi_draw(void *s, void *c, void *r, FLOAT x, FLOAT y, BOOL sw, BOOL rtl, void *e)
{ (void)s; (void)c; (void)r; (void)x; (void)y; (void)sw; (void)rtl; (void)e; return S_OK; }
static HRESULT WINAPI mi_get_metrics(void *s, DW_INLINE_METRICS *out)
{
    MockInlineObj *m = (MockInlineObj *)s;
    if (m->mode == 2) RaiseException(0xE0001440u, 0, 0, NULL);
    if (m->mode == 3 && m->unmap_ptr) {
        VirtualFree(m->unmap_ptr, 0, MEM_RELEASE);
        m->unmap_ptr = NULL;
    }
    if (m->mode == 4 && m->nested_lay && m->nested_obj) {
        typedef HRESULT (WINAPI *fn_set_obj)(void *, void *, DW_TEXT_RANGE);
        typedef HRESULT (WINAPI *fn_gm)(void *, DW_TEXT_METRICS *);
        IUnknown *l = m->nested_lay;
        MockInlineObj *inner = m->nested_obj;
        m->nested_lay = NULL;
        m->nested_obj = NULL;
        DW_TEXT_RANGE r1 = { 0, 1 };
        ((fn_set_obj)vslot(l, 39))(l, inner, r1);
        DW_TEXT_METRICS tm_in;
        ((fn_gm)vslot(l, 60))(l, &tm_in);
        /* Inner Laid (holding inner) is now in mu.kept; make inner->Release() raise SEH when outer unwinds! */
        inner->mode = 5;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    out->width = 10.0f; out->height = 10.0f; out->baseline = 8.0f; out->supportsSideways = FALSE;
    return S_OK;
}
static HRESULT WINAPI mi_get_overhang(void *s, DW_OVERHANG *out) { (void)s; memset(out, 0, sizeof *out); return S_OK; }
static HRESULT WINAPI mi_get_break(void *s, int *b, int *a) { (void)s; *b = 0; *a = 0; return S_OK; }
static void *mi_vtbl[7] = {
    (void *)mi_qi, (void *)mi_addref, (void *)mi_release,
    (void *)mi_draw, (void *)mi_get_metrics, (void *)mi_get_overhang, (void *)mi_get_break
};

struct layout_seh_arg { IUnknown *layout; DW_TEXT_METRICS *tm; };
static void call_layout_metrics(void *arg)
{
    struct layout_seh_arg *a = (struct layout_seh_arg *)arg;
    typedef HRESULT (WINAPI *fn_gm)(void *, DW_TEXT_METRICS *);
    ((fn_gm)vslot(a->layout, 60))(a->layout, a->tm);
}

struct create_layout_seh_arg { IUnknown *fac; IUnknown *fmt; IUnknown **out; };
static void call_create_layout(void *arg)
{
    struct create_layout_seh_arg *a = (struct create_layout_seh_arg *)arg;
    typedef HRESULT (WINAPI *fn_ctl)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, IUnknown **);
    ((fn_ctl)vslot(a->fac, 18))(a->fac, L"A", 1, a->fmt, 100.0f, 100.0f, a->out);
}
typedef struct {
    void **vtbl;
    LONG refs;
    void *unmap_on_addref;
    LONG raise_on_addref_n;
    LONG addref_n;
} MockLayoutColl;
static HRESULT WINAPI mlc_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mlc_addref(void *s)
{
    MockLayoutColl *m = (MockLayoutColl *)s;
    LONG n = InterlockedIncrement(&m->addref_n);
    if (m->unmap_on_addref) {
        VirtualFree(m->unmap_on_addref, 0, MEM_RELEASE);
        m->unmap_on_addref = NULL;
    }
    if (m->raise_on_addref_n && n == m->raise_on_addref_n) RaiseException(0xE0001440u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mlc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockLayoutColl *)s)->refs); }
static UINT32 WINAPI mlc_cnt(void *s) { (void)s; return 0; }
static HRESULT WINAPI mlc_fam(void *s, UINT32 i, void **f) { (void)s; (void)i; *f = NULL; return E_FAIL; }
static HRESULT WINAPI mlc_find(void *s, const WCHAR *n, UINT32 *i, BOOL *ex) { (void)s; (void)n; *i = 0; *ex = FALSE; return S_OK; }
static void *mlc_vtbl[6] = { (void *)mlc_qi, (void *)mlc_addref, (void *)mlc_release, (void *)mlc_cnt, (void *)mlc_fam, (void *)mlc_find };

static void test_h16k3_dwrite_layout(IUnknown *fac)
{
    typedef HRESULT (WINAPI *fn_ctf)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, IUnknown **);
    typedef HRESULT (WINAPI *fn_ctl)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, IUnknown **);
    typedef HRESULT (WINAPI *fn_set_trim)(void *, const DW_TRIMMING *, void *);
    typedef HRESULT (WINAPI *fn_get_trim)(void *, DW_TRIMMING *, void **);
    typedef HRESULT (WINAPI *fn_set_fb)(void *, void *);
    typedef HRESULT (WINAPI *fn_set_obj)(void *, void *, DW_TEXT_RANGE);
    typedef HRESULT (WINAPI *fn_get_metrics)(void *, DW_TEXT_METRICS *);

    IUnknown *fmt = NULL, *fmt1 = NULL, *lay = NULL;
    HRESULT hr = ((fn_ctf)vslot(fac, 15))(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt, "H16K-3 CreateTextFormat hr=0x%lx", (unsigned long)hr);
    if (!fmt) return;
    hr = IUnknown_QueryInterface(fmt, &MY_IID_IDWriteTextFormat1, (void **)&fmt1);
    CHECK(hr == S_OK && fmt1, "H16K-3 QI TextFormat1");
    hr = ((fn_ctl)vslot(fac, 18))(fac, L"Hello", 5, fmt, 200.0f, 100.0f, &lay);
    CHECK(hr == S_OK && lay, "H16K-3 CreateTextLayout hr=0x%lx", (unsigned long)hr);

    /* 1. Unprobed bogus COM pointers in setters -> must return E_INVALIDARG, not crash */
    void *bad_vtbl[7] = { NULL };
    void *bad_obj = bad_vtbl; /* *bad_obj = NULL vtable */
    void *bogus = (void *)(uintptr_t)0x1000;
    DW_TRIMMING trim = { 1, 0, 0 };
    DW_TEXT_RANGE rng = { 0, 5 };
    hr = ((fn_set_trim)vslot(fmt, 9))(fmt, &trim, bogus);
    CHECK(hr == E_INVALIDARG, "H16K-3 SetTrimming(bogus) hr=0x%lx", (unsigned long)hr);
    hr = ((fn_set_trim)vslot(fmt, 9))(fmt, &trim, &bad_obj);
    CHECK(hr == E_INVALIDARG, "H16K-3 SetTrimming(null vtbl) hr=0x%lx", (unsigned long)hr);
    if (fmt1) {
        hr = ((fn_set_fb)vslot(fmt1, 34))(fmt1, bogus);
        CHECK(hr == E_INVALIDARG, "H16K-3 SetFontFallback(bogus) hr=0x%lx", (unsigned long)hr);
    }
    if (lay) {
        hr = ((fn_set_obj)vslot(lay, 30))(lay, bogus, rng);
        CHECK(hr == E_INVALIDARG, "H16K-3 SetFontCollection(bogus) hr=0x%lx", (unsigned long)hr);
        hr = ((fn_set_obj)vslot(lay, 38))(lay, bogus, rng);
        CHECK(hr == E_INVALIDARG, "H16K-3 SetDrawingEffect(bogus) hr=0x%lx", (unsigned long)hr);
        hr = ((fn_set_obj)vslot(lay, 39))(lay, bogus, rng);
        CHECK(hr == E_INVALIDARG, "H16K-3 SetInlineObject(bogus) hr=0x%lx", (unsigned long)hr);
        hr = ((fn_set_obj)vslot(lay, 40))(lay, bogus, rng);
        CHECK(hr == E_INVALIDARG, "H16K-3 SetTypography(bogus) hr=0x%lx", (unsigned long)hr);

        /* 2. Exact single AddRef in GetTrimming (AppPtr::detach) + post-CallOut unmapped out-pointer */
        MockInlineObj mio = { mi_vtbl, 1, 0, NULL, 0, 0, NULL, NULL };
        hr = ((fn_set_trim)vslot(fmt, 9))(fmt, &trim, &mio);
        CHECK(hr == S_OK && mio.refs == 2, "H16K-3 SetTrimming(valid) hr=0x%lx refs=%ld", (unsigned long)hr, mio.refs);
        mio.addref_calls = 0; mio.release_calls = 0;
        DW_TRIMMING t_out = { 0, 0, 0 };
        void *sign_got = NULL;
        hr = ((fn_get_trim)vslot(fmt, 17))(fmt, &t_out, &sign_got);
        CHECK(hr == S_OK && sign_got == &mio && mio.addref_calls == 1 && mio.release_calls == 0,
              "H16K-3 GetTrimming single AddRef add=%ld rel=%ld", mio.addref_calls, mio.release_calls);
        if (sign_got) mi_release(sign_got);
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc");
        mio.mode = 1;
        mio.unmap_ptr = page;
        hr = ((fn_get_trim)vslot(fmt, 17))(fmt, &t_out, (void **)page);
        CHECK(hr == E_INVALIDARG, "H16K-3 GetTrimming post-CallOut unmap hr=0x%lx", (unsigned long)hr);
        CHECK(mio.refs == 2, "H16K-3 GetTrimming ref rollback refs=%ld", mio.refs);
        mio.mode = 0;
        ((fn_set_trim)vslot(fmt, 9))(fmt, &trim, NULL);
        CHECK(mio.refs == 1, "H16K-3 SetTrimming(NULL) refs=%ld", mio.refs);

        /* 3. Post-CallOut unmapped out-pointer in GetMetrics -> E_INVALIDARG */
        void *mpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        mio.mode = 3;
        mio.unmap_ptr = mpage;
        hr = ((fn_set_obj)vslot(lay, 39))(lay, &mio, rng);
        CHECK(hr == S_OK, "H16K-3 SetInlineObject hr=0x%lx", (unsigned long)hr);
        hr = ((fn_get_metrics)vslot(lay, 60))(lay, (DW_TEXT_METRICS *)mpage);
        CHECK(hr == E_INVALIDARG, "H16K-3 GetMetrics post-CallOut unmap hr=0x%lx", (unsigned long)hr);

        /* 4. SEH unwind inside TextLayout::enter()/analyze_changed -> no leaked AddRef on TextLayout */
        IUnknown *lay2 = NULL;
        hr = ((fn_ctl)vslot(fac, 18))(fac, L"A", 1, fmt, 200.0f, 100.0f, &lay2);
        CHECK(hr == S_OK && lay2, "H16K-3 CreateTextLayout2");
        if (lay2) {
            MockInlineObj mio2 = { mi_vtbl, 1, 2, NULL, 0, 0, NULL, NULL };
            DW_TEXT_RANGE r1 = { 0, 1 };
            hr = ((fn_set_obj)vslot(lay2, 39))(lay2, &mio2, r1);
            CHECK(hr == S_OK, "H16K-3 SetInlineObject2");
            DW_TEXT_METRICS tm2;
            struct layout_seh_arg arg = { lay2, &tm2 };
            struct seh_node sn = { seh_take_custom, 0 };
            int caught = seh_call(call_layout_metrics, &arg, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001440u, "H16K-3 SEH caught=%d code=0x%lx", caught, (unsigned long)sn.code);
            ULONG rem = IUnknown_Release(lay2);
            CHECK(rem == 0, "H16K-3 TextLayout leaked ref after enter() SEH: rem=%lu", (unsigned long)rem);
        }

        /* 5. LockGuard::drop SEH inside drop_laid(mu.kept) still releases enter()'s AddRef on TextLayout */
        IUnknown *lay3 = NULL;
        hr = ((fn_ctl)vslot(fac, 18))(fac, L"A", 1, fmt, 200.0f, 100.0f, &lay3);
        if (hr == S_OK && lay3) {
            MockInlineObj mio_in = { mi_vtbl, 1, 0, NULL, 0, 0, NULL, NULL };
            MockInlineObj mio_out = { mi_vtbl, 1, 4, NULL, 0, 0, lay3, &mio_in };
            DW_TEXT_RANGE r1 = { 0, 1 };
            ((fn_set_obj)vslot(lay3, 39))(lay3, &mio_out, r1);
            DW_TEXT_METRICS tm3;
            struct layout_seh_arg arg = { lay3, &tm3 };
            struct seh_node sn = { seh_take_custom, 0 };
            int caught = seh_call(call_layout_metrics, &arg, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001440u, "H16K-3 LockGuard::drop SEH caught=%d", caught);
            ULONG rem = IUnknown_Release(lay3);
            CHECK(rem == 0, "H16K-3 TextLayout leaked ref after drop_laid SEH: rem=%lu", (unsigned long)rem);
        }

        /* 6. CreateTextFormat post-CallOut unmap & CreateTextLayout p.coll SEH unwind */
        void *fpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        MockLayoutColl mlc = { mlc_vtbl, 1, fpage, 0, 0 };
        hr = ((fn_ctf)vslot(fac, 15))(fac, L"Arial", &mlc, 400, 0, 5, 16.0f, L"en-us", (IUnknown **)fpage);
        CHECK(hr == E_INVALIDARG && mlc.refs == 1, "H16K-3 CreateTextFormat unmap hr=0x%lx refs=%ld", (unsigned long)hr, mlc.refs);

        MockLayoutColl mlc2 = { mlc_vtbl, 1, NULL, 3 /* 1=CreateTextFormat, 2=read_format, 3=p.coll */, 0 };
        IUnknown *fmt_c = NULL;
        hr = ((fn_ctf)vslot(fac, 15))(fac, L"Arial", &mlc2, 400, 0, 5, 16.0f, L"en-us", &fmt_c);
        CHECK(hr == S_OK && fmt_c && mlc2.refs == 2, "H16K-3 CreateTextFormat(mlc2) hr=0x%lx refs=%ld", (unsigned long)hr, mlc2.refs);
        if (fmt_c) {
            IUnknown *lay_c = NULL;
            struct create_layout_seh_arg carg = { fac, fmt_c, &lay_c };
            struct seh_node sn = { seh_take_custom, 0 };
            int caught = seh_call(call_create_layout, &carg, &sn);
            CHECK(caught == 1 && sn.code == 0xE0001440u, "H16K-3 CreateTextLayout p.coll SEH caught=%d", caught);
            CHECK(mlc2.refs == 2, "H16K-3 CreateTextLayout p.coll SEH leaked TextLayout: refs=%ld", mlc2.refs);
            IUnknown_Release(fmt_c);
            CHECK(mlc2.refs == 1, "H16K-3 fmt_c release refs=%ld", mlc2.refs);
        }
        IUnknown_Release(lay);
    }
    if (fmt1) IUnknown_Release(fmt1);
    IUnknown_Release(fmt);
}

/* ---- H16K-4: dwrite_fallback.cpp ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
    void *unmap_target;
} MockTextSrc;

static HRESULT WINAPI mts_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mts_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockTextSrc *)s)->refs); }
static ULONG WINAPI mts_release(void *s) { return (ULONG)InterlockedDecrement(&((MockTextSrc *)s)->refs); }
static HRESULT WINAPI mts_get_text(void *s, UINT32 pos, const WCHAR **t, UINT32 *len)
{
    MockTextSrc *m = (MockTextSrc *)s;
    static const WCHAR sample[] = L"A";
    if (m->unmap_target) {
        VirtualFree(m->unmap_target, 0, MEM_RELEASE);
        m->unmap_target = NULL;
    }
    if (pos == 0) { *t = sample; *len = 1; } else { *t = NULL; *len = 0; }
    return S_OK;
}
static HRESULT WINAPI mts_get_text_before(void *s, UINT32 p, const WCHAR **t, UINT32 *l) { (void)s; (void)p; *t = NULL; *l = 0; return S_OK; }
static int WINAPI mts_get_dir(void *s) { (void)s; return 0; }
static HRESULT WINAPI mts_get_locale(void *s, UINT32 pos, UINT32 *len, const WCHAR **loc)
{
    MockTextSrc *m = (MockTextSrc *)s;
    (void)pos;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
        /* Churn heap to surface UAF immediately if SelfPin is missing */
        void *p[16];
        for (int i = 0; i < 16; i++) { p[i] = HeapAlloc(GetProcessHeap(), 0, 128); if (p[i]) memset(p[i], 0xDD, 128); }
        for (int i = 0; i < 16; i++) if (p[i]) HeapFree(GetProcessHeap(), 0, p[i]);
    }
    *len = 1; *loc = L"en-us";
    return S_OK;
}
static HRESULT WINAPI mts_get_num(void *s, UINT32 p, UINT32 *l, void **ns) { (void)s; (void)p; *l = 1; *ns = NULL; return S_OK; }
static void *mts_vtbl[8] = {
    (void *)mts_qi, (void *)mts_addref, (void *)mts_release,
    (void *)mts_get_text, (void *)mts_get_text_before, (void *)mts_get_dir, (void *)mts_get_locale, (void *)mts_get_num
};

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
} MockColl;
static HRESULT WINAPI mc_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mc_addref(void *s)
{
    MockColl *m = (MockColl *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockColl *)s)->refs); }
static UINT32 WINAPI mc_cnt(void *s) { (void)s; return 0; }
static HRESULT WINAPI mc_fam(void *s, UINT32 i, void **f) { (void)s; (void)i; *f = NULL; return E_FAIL; }
static HRESULT WINAPI mc_find(void *s, const WCHAR *n, UINT32 *i, BOOL *ex) { (void)s; (void)n; *i = 0; *ex = FALSE; return S_OK; }
static void *mc_vtbl[6] = { (void *)mc_qi, (void *)mc_addref, (void *)mc_release, (void *)mc_cnt, (void *)mc_fam, (void *)mc_find };

static void test_h16k4_dwrite_fallback(IUnknown *fac)
{
    IUnknown *fac2 = NULL;
    if (IUnknown_QueryInterface(fac, &MY_IID_IDWriteFactory2, (void **)&fac2) != S_OK || !fac2) {
        CHECK(0, "H16K-4 QI Factory2");
        return;
    }
    typedef HRESULT (WINAPI *fn_cfb)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_addm)(void *, const DW_UNICODE_RANGE *, UINT32, const WCHAR **, UINT32, void *, const WCHAR *, const WCHAR *, FLOAT);
    typedef HRESULT (WINAPI *fn_create_fb)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_map)(void *, void *, UINT32, UINT32, void *, const WCHAR *, int, int, int, UINT32 *, IUnknown **, FLOAT *);

    /* 1. FallbackBuilder::AddMapping SelfPin UAF */
    IUnknown *b = NULL;
    HRESULT hr = ((fn_cfb)vslot(fac2, 27))(fac2, &b);
    CHECK(hr == S_OK && b, "H16K-4 CreateFontFallbackBuilder");
    if (b) {
        MockColl coll = { mc_vtbl, 1, b };
        DW_UNICODE_RANGE r = { 0x0020, 0x007F };
        const WCHAR *fams[1] = { L"Arial" };
        hr = ((fn_addm)vslot(b, 3))(b, &r, 1, fams, 1, &coll, L"en-us", L"", 1.0f);
        CHECK(hr == S_OK, "H16K-4 AddMapping SelfPin hr=0x%lx", (unsigned long)hr);
        /* b was already released inside coll.AddRef() and kept alive by SelfPin until return! */
        CHECK(coll.refs == 1, "H16K-4 AddMapping coll released when b died: refs=%ld", coll.refs);
    }

    /* 2. FontFallback::MapCharacters SelfPin UAF */
    b = NULL;
    hr = ((fn_cfb)vslot(fac2, 27))(fac2, &b);
    if (hr == S_OK && b) {
        DW_UNICODE_RANGE r = { 0x0020, 0x007F };
        const WCHAR *fams[1] = { L"Arial" };
        hr = ((fn_addm)vslot(b, 3))(b, &r, 1, fams, 1, NULL, L"", L"", 1.0f);
        CHECK(hr == S_OK, "H16K-4 AddMapping2");
        IUnknown *fb = NULL;
        hr = ((fn_create_fb)vslot(b, 5))(b, &fb);
        IUnknown_Release(b);
        CHECK(hr == S_OK && fb, "H16K-4 CreateFontFallback");
        if (fb) {
            MockTextSrc src = { mts_vtbl, 1, fb, NULL };
            UINT32 mlen = 0; IUnknown *mfont = NULL; FLOAT scale = 0;
            hr = ((fn_map)vslot(fb, 3))(fb, &src, 0, 1, NULL, L"NoSuchFamilyXYZ", 400, 0, 5, &mlen, &mfont, &scale);
            CHECK(hr == S_OK && mlen == 1, "H16K-4 MapCharacters SelfPin hr=0x%lx mlen=%u", (unsigned long)hr, mlen);
            if (mfont) IUnknown_Release(mfont);
        }
    }

    /* 3. FontFallback::MapCharacters post-AppCall unmapped out-pointer */
    IUnknown *sys_fb = NULL;
    hr = ((fn_cfb)vslot(fac2, 26))(fac2, &sys_fb);
    if (hr == S_OK && sys_fb) {
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        MockTextSrc src = { mts_vtbl, 1, NULL, page };
        UINT32 mlen = 0; FLOAT scale = 0;
        hr = ((fn_map)vslot(sys_fb, 3))(sys_fb, &src, 0, 1, NULL, L"Arial", 400, 0, 5, &mlen, (IUnknown **)page, &scale);
        CHECK(hr == E_INVALIDARG, "H16K-4 MapCharacters post-AppCall unmap hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(sys_fb);
    }
    IUnknown_Release(fac2);
}

/* ---- H16K-5: dwrite_fontset.cpp ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
} MockDlListener;
static HRESULT WINAPI mdl_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mdl_addref(void *s)
{
    MockDlListener *m = (MockDlListener *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mdl_release(void *s) { return (ULONG)InterlockedDecrement(&((MockDlListener *)s)->refs); }
static void WINAPI mdl_done(void *s, void *q, void *c, HRESULT hr) { (void)s; (void)q; (void)c; (void)hr; }
static void *mdl_vtbl[4] = { (void *)mdl_qi, (void *)mdl_addref, (void *)mdl_release, (void *)mdl_done };

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
} MockFontFile;
static HRESULT WINAPI mff_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mff_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockFontFile *)s)->refs); }
static ULONG WINAPI mff_release(void *s) { return (ULONG)InterlockedDecrement(&((MockFontFile *)s)->refs); }
static HRESULT WINAPI mff_get_key(void *s, const void **k, UINT32 *sz)
{
    MockFontFile *m = (MockFontFile *)s;
    static const DWORD key = 1;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    *k = &key; *sz = sizeof(key);
    return S_OK;
}
static HRESULT WINAPI mff_get_ldr(void *s, void **l) { (void)s; *l = NULL; return E_FAIL; }
static HRESULT WINAPI mff_analyze(void *s, BOOL *sup, int *ft, int *fct, UINT32 *nf)
{
    MockFontFile *m = (MockFontFile *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    *sup = FALSE; *ft = 0; *fct = 6; *nf = 0;
    return S_OK;
}
static void *mff_vtbl[6] = {
    (void *)mff_qi, (void *)mff_addref, (void *)mff_release,
    (void *)mff_get_key, (void *)mff_get_ldr, (void *)mff_analyze
};

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
} MockFfr;
static HRESULT WINAPI mffr_qi(void *s, const GUID *i, void **o) { (void)s; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mffr_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockFfr *)s)->refs); }
static ULONG WINAPI mffr_release(void *s) { return (ULONG)InterlockedDecrement(&((MockFfr *)s)->refs); }
static HRESULT WINAPI mffr_stub(void *s) { (void)s; return E_NOTIMPL; }
static UINT32 WINAPI mffr_idx(void *s)
{
    MockFfr *m = (MockFfr *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    return 99;
}
static int WINAPI mffr_sims(void *s) { (void)s; return 0; }
static HRESULT WINAPI mffr_get_file(void *s, void **f) { (void)s; *f = NULL; return E_FAIL; }
static void *mffr_vtbl[9] = {
    (void *)mffr_qi, (void *)mffr_addref, (void *)mffr_release,
    (void *)mffr_stub, (void *)mffr_stub, (void *)mffr_stub,
    (void *)mffr_idx, (void *)mffr_sims, (void *)mffr_get_file
};

static void test_h16k5_dwrite_fontset(IUnknown *fac)
{
    IUnknown *fac3 = NULL, *fac5 = NULL;
    if (IUnknown_QueryInterface(fac, &MY_IID_IDWriteFactory3, (void **)&fac3) != S_OK || !fac3) {
        CHECK(0, "H16K-5 QI Factory3");
        return;
    }
    typedef HRESULT (WINAPI *fn_get_dq)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_add_l)(void *, void *, UINT32 *);
    typedef HRESULT (WINAPI *fn_cffr)(void *, void *, UINT32, int, IUnknown **);
    typedef UINT64  (WINAPI *fn_gfs)(void *);
    typedef HRESULT (WINAPI *fn_gff)(void *, void **);
    typedef HRESULT (WINAPI *fn_cfsb1)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_aff)(void *, void *);

    /* 1. FontDownloadQueue::AddListener SelfPin UAF */
    IUnknown *dq = NULL;
    HRESULT hr = ((fn_get_dq)vslot(fac3, 39))(fac3, &dq);
    CHECK(hr == S_OK && dq, "H16K-5 GetFontDownloadQueue");
    if (dq) {
        /* Note: factory may return a fresh or shared queue; test SelfPin by releasing our ref inside AddRef */
        MockDlListener l = { mdl_vtbl, 1, dq };
        UINT32 tok = 0;
        hr = ((fn_add_l)vslot(dq, 3))(dq, &l, &tok);
        CHECK(hr == S_OK && tok != 0, "H16K-5 AddListener SelfPin hr=0x%lx", (unsigned long)hr);
    }

    /* 2. FontFaceReference::GetFileSize SelfPin UAF + GetFontFile invalid out-pointer */
    MockFontFile mff = { mff_vtbl, 1, NULL };
    IUnknown *ffr = NULL;
    hr = ((fn_cffr)vslot(fac3, 33))(fac3, &mff, 0, 0, &ffr);
    CHECK(hr == S_OK && ffr, "H16K-5 CreateFontFaceReference");
    if (ffr) {
        hr = ((fn_gff)vslot(ffr, 8))(ffr, (void **)(uintptr_t)0x1000);
        CHECK(hr == E_INVALIDARG, "H16K-5 GetFontFile(bogus out) hr=0x%lx", (unsigned long)hr);
        mff.release_target = ffr;
        UINT64 sz = ((fn_gfs)vslot(ffr, 9))(ffr);
        CHECK(sz == 0, "H16K-5 GetFileSize SelfPin sz=%llu", (unsigned long long)sz);
    }

    /* 2b. FontFaceReference1::CreateFontFace bogus out + FontFaceReference::Equals SelfPin UAF */
    MockFontFile mff_eq = { mff_vtbl, 1, NULL };
    IUnknown *ffr2 = NULL;
    hr = ((fn_cffr)vslot(fac3, 33))(fac3, &mff_eq, 0, 0, &ffr2);
    if (hr == S_OK && ffr2) {
        IUnknown *ffr2_1 = NULL;
        if (IUnknown_QueryInterface(ffr2, &MY_IID_IDWriteFontFaceReference1, (void **)&ffr2_1) == S_OK && ffr2_1) {
            typedef HRESULT (WINAPI *fn_cff5)(void *, void **);
            hr = ((fn_cff5)vslot(ffr2_1, 17))(ffr2_1, (void **)(uintptr_t)0x1000);
            CHECK(hr == E_INVALIDARG, "H16K-5 FontFaceRef1::CreateFontFace(bogus out) hr=0x%lx", (unsigned long)hr);
            IUnknown_Release(ffr2_1);
        }
        typedef BOOL (WINAPI *fn_eq)(void *, void *);
        MockFfr other = { mffr_vtbl, 1, ffr2 };
        BOOL eq = ((fn_eq)vslot(ffr2, 5))(ffr2, &other);
        CHECK(eq == FALSE, "H16K-5 FontFaceRef::Equals SelfPin eq=%d", eq);
    }

    /* 3. FontSetBuilder1::AddFontFile SelfPin UAF */
    if (IUnknown_QueryInterface(fac, &MY_IID_IDWriteFactory5, (void **)&fac5) == S_OK && fac5) {
        IUnknown *fsb = NULL;
        hr = ((fn_cfsb1)vslot(fac5, 43))(fac5, &fsb);
        CHECK(hr == S_OK && fsb, "H16K-5 CreateFontSetBuilder1");
        if (fsb) {
            MockFontFile mff2 = { mff_vtbl, 1, fsb };
            hr = ((fn_aff)vslot(fsb, 7))(fsb, &mff2);
            CHECK(FAILED(hr), "H16K-5 AddFontFile SelfPin hr=0x%lx", (unsigned long)hr);
        }
        IUnknown_Release(fac5);
    }
    IUnknown_Release(fac3);
}

/* ---- H16K-6, H16K-17, H16K-18: dwrite.cpp ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
    void *unmap_target;
} MockOwner;
static HRESULT WINAPI mo_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mo_addref(void *s)
{
    MockOwner *m = (MockOwner *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    if (m->unmap_target) {
        VirtualFree(m->unmap_target, 0, MEM_RELEASE);
        m->unmap_target = NULL;
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mo_release(void *s) { return (ULONG)InterlockedDecrement(&((MockOwner *)s)->refs); }
static void *mo_vtbl[3] = { (void *)mo_qi, (void *)mo_addref, (void *)mo_release };

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
    void *unmap_target;
} MockRP;
static HRESULT WINAPI mrp_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mrp_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockRP *)s)->refs); }
static ULONG WINAPI mrp_release(void *s) { return (ULONG)InterlockedDecrement(&((MockRP *)s)->refs); }
static FLOAT WINAPI mrp_gamma(void *s)
{
    MockRP *m = (MockRP *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    if (m->unmap_target) {
        VirtualFree(m->unmap_target, 0, MEM_RELEASE);
        m->unmap_target = NULL;
    }
    return 1.8f;
}
static FLOAT WINAPI mrp_contrast(void *s) { (void)s; return 0.5f; }
static FLOAT WINAPI mrp_ct(void *s) { (void)s; return 1.0f; }
static int WINAPI mrp_geom(void *s) { (void)s; return 1; }
static int WINAPI mrp_mode(void *s) { (void)s; return 4; }
static void *mrp_vtbl[8] = {
    (void *)mrp_qi, (void *)mrp_addref, (void *)mrp_release,
    (void *)mrp_gamma, (void *)mrp_contrast, (void *)mrp_ct, (void *)mrp_geom, (void *)mrp_mode
};

static void test_h16k6_17_dwrite(IUnknown *fac)
{
    IUnknown *fac5 = NULL;
    if (IUnknown_QueryInterface(fac, &MY_IID_IDWriteFactory5, (void **)&fac5) == S_OK && fac5) {
        typedef HRESULT (WINAPI *fn_cim)(void *, IUnknown **);
        typedef HRESULT (WINAPI *fn_cim_ref)(void *, void *, const void *, UINT32, void *, IUnknown **);
        typedef HRESULT (WINAPI *fn_analyze)(void *, BOOL *, int *, int *, UINT32 *);
        IUnknown *iml = NULL;
        HRESULT hr = ((fn_cim)vslot(fac5, 44))(fac5, &iml);
        CHECK(hr == S_OK && iml, "H16K-6 CreateInMemoryFontFileLoader");
        if (iml) {
            /* Register, test SelfPin in CreateInMemoryFontFileReference */
            typedef HRESULT (WINAPI *fn_reg)(void *, void *);
            ((fn_reg)vslot(fac, 13))(fac, iml);
            static const BYTE dummy[16] = { 0 };
            MockOwner owner = { mo_vtbl, 1, iml, NULL };
            IUnknown *ff = NULL;
            /* Note: factory holds a ref via RegisterFontFileLoader, unregister first so iml refcount=1 */
            ((fn_reg)vslot(fac, 14))(fac, iml);
            hr = ((fn_cim_ref)vslot(iml, 4))(iml, fac, dummy, sizeof(dummy), &owner, &ff);
            /* Since unregistered, CreateCustomFontFileReference fails E_INVALIDARG, but iml MUST NOT UAF during entries.push_back! */
            CHECK(hr == E_INVALIDARG, "H16K-6 CreateInMemoryFontFileReference SelfPin hr=0x%lx", (unsigned long)hr);
            if (ff) IUnknown_Release(ff);
        }

        /* FontFile::Analyze unprobed out-pointers */
        IUnknown *iml2 = NULL;
        hr = ((fn_cim)vslot(fac5, 44))(fac5, &iml2);
        if (hr == S_OK && iml2) {
            typedef HRESULT (WINAPI *fn_reg)(void *, void *);
            ((fn_reg)vslot(fac, 13))(fac, iml2);
            static const BYTE dummy[16] = { 0 };
            IUnknown *ff = NULL;
            hr = ((fn_cim_ref)vslot(iml2, 4))(iml2, fac, dummy, sizeof(dummy), NULL, &ff);
            if (hr == S_OK && ff) {
                BOOL sup = FALSE; int ft = 0, fct = 0; UINT32 nf = 0;
                hr = ((fn_analyze)vslot(ff, 5))(ff, (BOOL *)(uintptr_t)0x1000, &ft, &fct, &nf);
                CHECK(hr == E_INVALIDARG, "H16K-6 FontFile::Analyze(bogus out) hr=0x%lx", (unsigned long)hr);
                IUnknown_Release(ff);
            }
            ((fn_reg)vslot(fac, 14))(fac, iml2);
            IUnknown_Release(iml2);
        }
        IUnknown_Release(fac5);
    }

    /* GlyphRunAnalysis: H16K-17 NaN matrix + H16K-6 GetAlphaBlendParams SelfPin & post-CallOut unmap */
    typedef HRESULT (WINAPI *fn_sys_coll)(void *, IUnknown **, BOOL);
    typedef HRESULT (WINAPI *fn_get_fam)(void *, UINT32, IUnknown **);
    typedef HRESULT (WINAPI *fn_get_font)(void *, UINT32, IUnknown **);
    typedef HRESULT (WINAPI *fn_create_face)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_cgra)(void *, const DW_GLYPH_RUN *, FLOAT, const DW_MATRIX *, int, int, FLOAT, FLOAT, IUnknown **);
    typedef HRESULT (WINAPI *fn_gabp)(void *, void *, FLOAT *, FLOAT *, FLOAT *);

    IUnknown *sc = NULL, *fam = NULL, *font = NULL, *face = NULL;
    if (((fn_sys_coll)vslot(fac, 3))(fac, &sc, FALSE) == S_OK && sc &&
        ((fn_get_fam)vslot(sc, 4))(sc, 0, &fam) == S_OK && fam &&
        ((fn_get_font)vslot(fam, 5))(fam, 0, &font) == S_OK && font &&
        ((fn_create_face)vslot(font, 13))(font, &face) == S_OK && face) {
        UINT16 g = 1;
        DW_GLYPH_RUN run = { face, 16.0f, 1, &g, NULL, NULL, FALSE, 0 };
        DW_MATRIX bad_m = { NAN, 0, 0, 1, 0, 0 };
        IUnknown *gra = NULL;
        HRESULT hr = ((fn_cgra)vslot(fac, 23))(fac, &run, 1.0f, &bad_m, 4, 0, 0.0f, 0.0f, &gra);
        CHECK(hr == E_INVALIDARG && !gra, "H16K-17 CreateGlyphRunAnalysis(NaN matrix) hr=0x%lx", (unsigned long)hr);

        DW_MATRIX huge_m = { 1e20f, 0, 0, 1e20f, 0, 0 };
        hr = ((fn_cgra)vslot(fac, 23))(fac, &run, 1.0f, &huge_m, 4, 0, 0.0f, 0.0f, &gra);
        CHECK(hr == S_OK && gra, "H16K-17 CreateGlyphRunAnalysis(huge matrix) hr=0x%lx", (unsigned long)hr);
        if (gra) IUnknown_Release(gra);

        /* H16K-6 GetAlphaBlendParams SelfPin + post-CallOut unmap */
        gra = NULL;
        hr = ((fn_cgra)vslot(fac, 23))(fac, &run, 1.0f, NULL, 4, 0, 0.0f, 0.0f, &gra);
        CHECK(hr == S_OK && gra, "H16K-6 CreateGlyphRunAnalysis(valid)");
        if (gra) {
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            MockRP rp = { mrp_vtbl, 1, gra, page };
            FLOAT gam = 0, con = 0;
            hr = ((fn_gabp)vslot(gra, 5))(gra, &rp, &gam, &con, (FLOAT *)page);
            CHECK(hr == E_INVALIDARG, "H16K-6 GetAlphaBlendParams SelfPin+unmap hr=0x%lx", (unsigned long)hr);
        }
    }
    if (face) IUnknown_Release(face);
    if (font) IUnknown_Release(font);
    if (fam) IUnknown_Release(fam);
    if (sc) IUnknown_Release(sc);
}

/* ---- H16K-7: uiautomation.cpp ---- */
static const GUID MY_CLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID MY_IID_IUIAutomation = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const GUID MY_IID_IUIAutomationCondition = { 0x352ffba8, 0x0973, 0x437c, { 0xa6, 0x1f, 0xf6, 0x4c, 0xaf, 0xd8, 0x1d, 0xf9 } };
static const GUID MY_IID_IRawElementProviderSimple = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_target;
} MockUiaCond;
static HRESULT WINAPI muc_qi(void *s, const GUID *iid, void **out)
{
    MockUiaCond *m = (MockUiaCond *)s;
    if (m->release_target) {
        IUnknown *t = m->release_target;
        m->release_target = NULL;
        IUnknown_Release(t);
    }
    if (IsEqualGUID(iid, &MY_IID_IUIAutomationCondition) || IsEqualGUID(iid, &IID_IUnknown)) {
        *out = s;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI muc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaCond *)s)->refs); }
static ULONG WINAPI muc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaCond *)s)->refs); }
static void *muc_vtbl[3] = { (void *)muc_qi, (void *)muc_addref, (void *)muc_release };

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_elem;
    void *unmap_iid;
} MockUiaProv;
static HRESULT WINAPI mup_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &MY_IID_IRawElementProviderSimple) || IsEqualGUID(iid, &IID_IUnknown)) {
        *out = s;
        InterlockedIncrement(&((MockUiaProv *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mup_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaProv *)s)->refs); }
static ULONG WINAPI mup_release(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaProv *)s)->refs); }
static HRESULT WINAPI mup_opts(void *s, int *o) { (void)s; *o = 1; return S_OK; }
static HRESULT WINAPI mup_pat(void *s, int pid, IUnknown **ret)
{
    MockUiaProv *m = (MockUiaProv *)s;
    (void)pid;
    if (m->unmap_iid) {
        VirtualFree(m->unmap_iid, 0, MEM_RELEASE);
        m->unmap_iid = NULL;
    }
    if (m->release_elem) {
        IUnknown *t = m->release_elem;
        m->release_elem = NULL;
        IUnknown_Release(t);
    }
    *ret = (IUnknown *)s;
    InterlockedIncrement(&m->refs);
    return S_OK;
}
static HRESULT WINAPI mup_prop(void *s, int pid, VARIANT *v) { (void)s; (void)pid; VariantInit(v); return S_OK; }
static HRESULT WINAPI mup_host(void *s, void **h) { (void)s; *h = NULL; return S_OK; }
static void *mup_vtbl[7] = {
    (void *)mup_qi, (void *)mup_addref, (void *)mup_release,
    (void *)mup_opts, (void *)mup_pat, (void *)mup_prop, (void *)mup_host
};

static MockUiaProv g_uia_prov = { mup_vtbl, 1, NULL, NULL };
static LRESULT CALLBACK uia_wnd_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (LONG)lp == (LONG)0xFFFFFFE7 /* UiaRootObjectId */) {
        HMODULE uia = LoadLibraryW(L"uiautomationcore.dll");
        typedef LRESULT (WINAPI *fn_ret)(HWND, WPARAM, LPARAM, void *);
        fn_ret ret = uia ? (fn_ret)GetProcAddress(uia, "UiaReturnRawElementProvider") : NULL;
        if (ret) return ret(hw, wp, lp, &g_uia_prov);
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_h16k7_uia(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IUnknown *uia = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IUIAutomation, (void **)&uia);
    CHECK(hr == S_OK && uia, "H16K-7 CoCreateInstance CUIAutomation hr=0x%lx", (unsigned long)hr);
    if (!uia) { CoUninitialize(); return; }

    /* 1. ComCacheRequest::put_TreeFilter SelfPin UAF */
    typedef HRESULT (WINAPI *fn_ccr)(void *, IUnknown **);
    typedef HRESULT (WINAPI *fn_ptf)(void *, void *);
    IUnknown *cr = NULL;
    hr = ((fn_ccr)vslot(uia, 20))(uia, &cr);
    CHECK(hr == S_OK && cr, "H16K-7 CreateCacheRequest");
    if (cr) {
        MockUiaCond cond = { muc_vtbl, 1, cr };
        hr = ((fn_ptf)vslot(cr, 9))(cr, &cond);
        CHECK(hr == S_OK, "H16K-7 put_TreeFilter SelfPin hr=0x%lx", (unsigned long)hr);
        CHECK(cond.refs == 1, "H16K-7 put_TreeFilter cond released when cr died: refs=%ld", cond.refs);
    }

    /* 2. ComElement::GetCurrentPatternAs post-AppCall *piid unmap + GetCurrentPattern SelfPin */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = uia_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16K7UiaWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H16K7UiaWnd", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    if (hw) {
        typedef HRESULT (WINAPI *fn_efh)(void *, HWND, IUnknown **);
        typedef HRESULT (WINAPI *fn_gcpa)(void *, int, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_gcp)(void *, int, IUnknown **);
        IUnknown *el = NULL;
        hr = ((fn_efh)vslot(uia, 6))(uia, hw, &el);
        CHECK(hr == S_OK && el, "H16K-7 ElementFromHandle hr=0x%lx", (unsigned long)hr);
        if (el) {
            GUID *iid_page = (GUID *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            *iid_page = IID_IUnknown;
            g_uia_prov.unmap_iid = iid_page;
            g_uia_prov.release_elem = NULL;
            void *pat_out = NULL;
            hr = ((fn_gcpa)vslot(el, 14))(el, 10000 /* UIA_InvokePatternId */, iid_page, &pat_out);
            CHECK(SUCCEEDED(hr) || hr == E_NOINTERFACE, "H16K-7 GetCurrentPatternAs unmapped *piid hr=0x%lx", (unsigned long)hr);
            if (pat_out) IUnknown_Release((IUnknown *)pat_out);

            /* SelfPin in GetCurrentPattern */
            g_uia_prov.unmap_iid = NULL;
            g_uia_prov.release_elem = el;
            IUnknown *pat2 = NULL;
            hr = ((fn_gcp)vslot(el, 16))(el, 10000, &pat2);
            CHECK(hr == S_OK && pat2, "H16K-7 GetCurrentPattern SelfPin hr=0x%lx", (unsigned long)hr);
            if (pat2) IUnknown_Release(pat2);
        }
        DestroyWindow(hw);
    }
    IUnknown_Release(uia);
    CoUninitialize();
}

/* ---- H16K-10: richedit.cpp ---- */
typedef struct {
    DWORD cbStruct;
    LONG cp;
    CLSID clsid;
    void *poleobj;
    void *pstg;
    void *polesite;
    SIZE sizel;
    DWORD dvaspect;
    DWORD dwFlags;
    DWORD dwUser;
} MY_REOBJECT;

typedef struct {
    void **vtbl;
    LONG refs;
    int alive;
    int uaf_seen;
    int raise_on_rel;
    HWND del_hwnd;
    void *unmap_ptr;
} MockOleObj;

static HRESULT WINAPI moo_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; InterlockedIncrement(&((MockOleObj *)s)->refs); return S_OK; }
static ULONG WINAPI moo_addref(void *s)
{
    MockOleObj *m = (MockOleObj *)s;
    if (!m->alive) m->uaf_seen = 1;
    if (m->del_hwnd) {
        HWND h = m->del_hwnd;
        m->del_hwnd = NULL;
        SetWindowTextW(h, L"");
    }
    if (m->unmap_ptr) {
        VirtualFree(m->unmap_ptr, 0, MEM_RELEASE);
        m->unmap_ptr = NULL;
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI moo_release(void *s)
{
    MockOleObj *m = (MockOleObj *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) m->alive = 0;
    if (m->raise_on_rel) {
        m->raise_on_rel = 0;
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI mocb_qio(void *s, const CLSID *c, void *stg, LONG cp) { (void)s; (void)c; (void)stg; (void)cp; return S_OK; }
static HRESULT WINAPI mocb_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *moo_vtbl[3] = { (void *)moo_qi, (void *)moo_addref, (void *)moo_release };
static void *mocb_vtbl[14] = {
    (void *)moo_qi, (void *)moo_addref, (void *)moo_release,
    (void *)mocb_stub, (void *)mocb_stub, (void *)mocb_stub, (void *)mocb_qio,
    (void *)mocb_stub, (void *)mocb_stub, (void *)mocb_stub, (void *)mocb_stub,
    (void *)mocb_stub, (void *)mocb_stub, (void *)mocb_stub
};

static void call_ncdestroy_wnd(void *arg)
{
    HWND hw = (HWND)arg;
    WNDPROC wp = (WNDPROC)GetWindowLongPtrW(hw, GWLP_WNDPROC);
    CallWindowProcW(wp, hw, WM_NCDESTROY, 0, 0);
}

struct get_obj_seh_arg { IUnknown *reole; MY_REOBJECT *p; };
static void call_ole_get_obj(void *arg)
{
    struct get_obj_seh_arg *a = (struct get_obj_seh_arg *)arg;
    typedef HRESULT (WINAPI *fn_get_obj)(void *, LONG, MY_REOBJECT *, DWORD);
    ((fn_get_obj)vslot(a->reole, 6))(a->reole, 0, a->p, 7);
}
static void test_h16k10_richedit(void)
{
    HMODULE hm = LoadLibraryW(L"msftedit.dll");
    CHECK(hm != NULL, "H16K-10 LoadLibrary msftedit");
    if (!hm) return;

    /* 1. ole_GetObject re-entrant delete UAF on pstg/polesite */
    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "H16K-10 CreateWindow RICHEDIT50W");
    if (hw) {
        IUnknown *reole = NULL;
        SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&reole);
        CHECK(reole != NULL, "H16K-10 EM_GETOLEINTERFACE");
        if (reole) {
            typedef HRESULT (WINAPI *fn_get_obj)(void *, LONG, MY_REOBJECT *, DWORD);
            typedef HRESULT (WINAPI *fn_ins_obj)(void *, MY_REOBJECT *);
            MockOleObj obj = { moo_vtbl, 1, 1, 0, 0, NULL, NULL };
            MockOleObj stg = { moo_vtbl, 1, 1, 0, 0, NULL, NULL };
            MockOleObj site = { moo_vtbl, 1, 1, 0, 0, NULL, NULL };
            MY_REOBJECT reo = { 0 };
            reo.cbStruct = sizeof(reo);
            reo.cp = -1;
            reo.poleobj = &obj;
            reo.pstg = &stg;
            reo.polesite = &site;
            reo.sizel.cx = 100;
            reo.sizel.cy = 100;
            HRESULT hr = ((fn_ins_obj)vslot(reole, 7))(reole, &reo);
            CHECK(hr == S_OK && obj.refs == 2 && stg.refs == 2 && site.refs == 2,
                  "H16K-10 InsertObject hr=0x%lx refs=%ld,%ld,%ld", (unsigned long)hr, obj.refs, stg.refs, site.refs);
            /* Drop caller's extra ref on stg & site so RichEdit holds the ONLY ref */
            moo_release(&stg);
            moo_release(&site);
            CHECK(stg.refs == 1 && site.refs == 1, "H16K-10 stg/site single ref");

            /* When GetObject calls obj->AddRef(), it deletes the OLE object from RichEdit! */
            obj.del_hwnd = hw;
            MY_REOBJECT got = { 0 };
            got.cbStruct = sizeof(got);
            hr = ((fn_get_obj)vslot(reole, 6))(reole, 0, &got, 7 /* POLEOBJ|PSTG|POLESITE */);
            CHECK(hr == S_OK, "H16K-10 GetObject re-entrant delete hr=0x%lx", (unsigned long)hr);
            CHECK(!stg.uaf_seen && !site.uaf_seen, "H16K-10 UAF on pstg=%d polesite=%d", stg.uaf_seen, site.uaf_seen);
            CHECK(stg.refs == 1 && site.refs == 1, "H16K-10 returned refs=%ld,%ld", stg.refs, site.refs);
            if (got.poleobj) moo_release(got.poleobj);
            if (got.pstg) moo_release(got.pstg);
            if (got.polesite) moo_release(got.polesite);

            /* 1b. ole_GetObject post-AppCall unmap + SEH inside rollback polesite->Release() must still release pstg & poleobj */
            MockOleObj obj_u = { moo_vtbl, 1, 1, 0, 0, NULL, NULL };
            MockOleObj stg_u = { moo_vtbl, 1, 1, 0, 0, NULL, NULL };
            MockOleObj site_u = { moo_vtbl, 1, 1, 0, 1 /* raise_on_rel */, NULL, NULL };
            MY_REOBJECT reo_u = { 0 };
            reo_u.cbStruct = sizeof(reo_u); reo_u.cp = -1;
            reo_u.poleobj = &obj_u; reo_u.pstg = &stg_u; reo_u.polesite = &site_u;
            reo_u.sizel.cx = 100; reo_u.sizel.cy = 100;
            hr = ((fn_ins_obj)vslot(reole, 7))(reole, &reo_u);
            CHECK(hr == S_OK && obj_u.refs == 2 && stg_u.refs == 2 && site_u.refs == 2, "H16K-10 InsertObject(u)");
            MY_REOBJECT *upage = (MY_REOBJECT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            memset(upage, 0, sizeof(*upage));
            upage->cbStruct = sizeof(*upage);
            obj_u.unmap_ptr = upage;
            struct get_obj_seh_arg garg = { reole, upage };
            struct seh_node sn_g = { seh_take_custom, 0 };
            int caught_g = seh_call(call_ole_get_obj, &garg, &sn_g);
            CHECK(caught_g == 1 && sn_g.code == 0xE0001440u, "H16K-10 ole_GetObject rollback SEH caught=%d", caught_g);
            CHECK(obj_u.refs == 2 && stg_u.refs == 2 && site_u.refs == 2,
                  "H16K-10 ole_GetObject rollback SEH leaked refs=%ld,%ld,%ld", obj_u.refs, stg_u.refs, site_u.refs);
            IUnknown_Release(reole);
        }
        DestroyWindow(hw);
    }

    /* 2. re_ole_cleanup SEH unwind in item Release -> ole_cb and other items must NOT leak */
    HWND hw2 = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (hw2) {
        IUnknown *reole = NULL;
        SendMessageW(hw2, WM_USER + 60, 0, (LPARAM)&reole);
        MockOleObj cb = { mocb_vtbl, 1, 1, 0, 0, NULL, NULL };
        SendMessageW(hw2, WM_USER + 70 /* EM_SETOLECALLBACK */, 0, (LPARAM)&cb);
        CHECK(cb.refs == 2, "H16K-10 EM_SETOLECALLBACK refs=%ld", cb.refs);
        MockOleObj o1 = { moo_vtbl, 1, 1, 0, 1 /* raise_on_rel */, NULL, NULL };
        MockOleObj o2 = { moo_vtbl, 1, 1, 0, 0, NULL, NULL };
        if (reole) {
            typedef HRESULT (WINAPI *fn_ins_obj)(void *, MY_REOBJECT *);
            MY_REOBJECT r1 = { 0 }, r2 = { 0 };
            r1.cbStruct = sizeof(r1); r1.cp = -1; r1.poleobj = &o1; r1.sizel.cx = 100; r1.sizel.cy = 100;
            r2.cbStruct = sizeof(r2); r2.cp = -1; r2.poleobj = &o2; r2.sizel.cx = 100; r2.sizel.cy = 100;
            ((fn_ins_obj)vslot(reole, 7))(reole, &r1);
            ((fn_ins_obj)vslot(reole, 7))(reole, &r2);
            IUnknown_Release(reole);
        }
        struct seh_node sn = { seh_take_custom, 0 };
        int caught = seh_call(call_ncdestroy_wnd, hw2, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001440u, "H16K-10 re_ole_cleanup SEH caught=%d", caught);
        CHECK(o2.refs == 1 && cb.refs == 1, "H16K-10 re_ole_cleanup leaked o2=%ld cb=%ld", o2.refs, cb.refs);
        DestroyWindow(hw2);
    }
}

/* ---- H16K-11 & H16K-17: gdiplus.cpp & gdiplus_metafile.cpp ---- */
typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } GP_IN;
typedef struct { float X, Y, Width, Height; } GP_RECTF;

static const BYTE g_1x1_bmp[58] = {
    'B','M', 58,0,0,0, 0,0,0,0, 54,0,0,0,
    40,0,0,0, 1,0,0,0, 1,0,0,0, 1,0, 32,0, 0,0,0,0, 4,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,255
};
typedef struct {
    void **vtbl;
    LONG refs;
    ULONG pos;
    void *unmap_on_addref;
} MockStream;
static HRESULT WINAPI ms_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; InterlockedIncrement(&((MockStream *)s)->refs); return S_OK; }
static ULONG WINAPI ms_addref(void *s)
{
    MockStream *m = (MockStream *)s;
    if (m->unmap_on_addref) {
        VirtualFree(m->unmap_on_addref, 0, MEM_RELEASE);
        m->unmap_on_addref = NULL;
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI ms_release(void *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT WINAPI ms_read(void *s, void *pv, ULONG cb, ULONG *pcb)
{
    MockStream *m = (MockStream *)s;
    ULONG rem = m->pos < sizeof(g_1x1_bmp) ? (ULONG)(sizeof(g_1x1_bmp) - m->pos) : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n) memcpy(pv, g_1x1_bmp + m->pos, n);
    m->pos += n;
    if (pcb) *pcb = n;
    return S_OK;
}
static HRESULT WINAPI ms_write(void *s, const void *pv, ULONG cb, ULONG *pcb) { (void)s; (void)pv; if (pcb) *pcb = cb; return S_OK; }
static HRESULT WINAPI ms_seek(void *s, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *np)
{
    MockStream *m = (MockStream *)s;
    LONGLONG p = (orig == 0 ? 0 : orig == 1 ? (LONGLONG)m->pos : (LONGLONG)sizeof(g_1x1_bmp)) + d.QuadPart;
    if (p < 0) p = 0;
    if (p > (LONGLONG)sizeof(g_1x1_bmp)) p = (LONGLONG)sizeof(g_1x1_bmp);
    m->pos = (ULONG)p;
    if (np) np->QuadPart = m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(void *s, STATSTG *st, DWORD f)
{
    (void)s; (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = sizeof(g_1x1_bmp);
    return S_OK;
}
static void *ms_vtbl[14] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_read, (void *)ms_write, (void *)ms_seek,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stat, (void *)ms_stub
};

static void test_h16k11_17_gdiplus(void)
{
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    CHECK(gp != NULL, "H16K-11 LoadLibrary gdiplus");
    if (!gp) return;
    typedef int (WINAPI *fn_startup)(ULONG_PTR *, const GP_IN *, void *);
    typedef void (WINAPI *fn_shutdown)(ULONG_PTR);
    typedef int (WINAPI *fn_create_brush)(DWORD, void **);
    typedef int (WINAPI *fn_del_brush)(void *);
    typedef int (WINAPI *fn_save_stream)(void *, void *, const GUID *, const void *);
    typedef int (WINAPI *fn_save_file)(void *, const WCHAR *, const GUID *, const void *);
    typedef int (WINAPI *fn_load_stream)(void *, void **);
    typedef int (WINAPI *fn_create_bm_scan0)(int, int, int, int, void *, void **);
    typedef int (WINAPI *fn_clone_area)(float, float, float, float, int, void *, void **);
    typedef int (WINAPI *fn_dispose)(void *);
    typedef int (WINAPI *fn_rec_stream)(void *, HDC, int, const GP_RECTF *, int, const WCHAR *, void **);

    fn_startup GdiplusStartup = (fn_startup)GetProcAddress(gp, "GdiplusStartup");
    fn_shutdown GdiplusShutdown = (fn_shutdown)GetProcAddress(gp, "GdiplusShutdown");
    fn_create_brush GdipCreateSolidFill = (fn_create_brush)GetProcAddress(gp, "GdipCreateSolidFill");
    fn_del_brush GdipDeleteBrush = (fn_del_brush)GetProcAddress(gp, "GdipDeleteBrush");
    fn_save_stream GdipSaveImageToStream = (fn_save_stream)GetProcAddress(gp, "GdipSaveImageToStream");
    fn_save_file GdipSaveImageToFile = (fn_save_file)GetProcAddress(gp, "GdipSaveImageToFile");
    fn_load_stream GdipLoadImageFromStream = (fn_load_stream)GetProcAddress(gp, "GdipLoadImageFromStream");
    fn_load_stream GdipCreateBitmapFromStream = (fn_load_stream)GetProcAddress(gp, "GdipCreateBitmapFromStream");
    fn_create_bm_scan0 GdipCreateBitmapFromScan0 = (fn_create_bm_scan0)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    fn_clone_area GdipCloneBitmapArea = (fn_clone_area)GetProcAddress(gp, "GdipCloneBitmapArea");
    fn_dispose GdipDisposeImage = (fn_dispose)GetProcAddress(gp, "GdipDisposeImage");
    fn_rec_stream GdipRecordMetafileStream = (fn_rec_stream)GetProcAddress(gp, "GdipRecordMetafileStream");

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    CHECK(GdiplusStartup(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* 1. H16K-11: GdipSaveImageToStream/File with non-image handle (brush) -> InvalidParameter (2) */
    static const GUID png_clsid = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    void *brush = NULL;
    CHECK(GdipCreateSolidFill(0xFFFF0000u, &brush) == 0 && brush, "GdipCreateSolidFill");
    MockStream ms = { ms_vtbl, 1, 0, NULL };
    int st = GdipSaveImageToStream(brush, &ms, &png_clsid, NULL);
    CHECK(st == 2 /* InvalidParameter */, "H16K-11 GdipSaveImageToStream(brush) st=%d", st);
    st = GdipSaveImageToFile(brush, L"Z:\\tmp\\should_not_exist_h16k11.png", &png_clsid, NULL);
    CHECK(st == 2 /* InvalidParameter */, "H16K-11 GdipSaveImageToFile(brush) st=%d", st);
    GdipDeleteBrush(brush);

    /* 2. H16K-11: GdipLoadImageFromStream & GdipCreateBitmapFromStream post-AppCall unmap */
    void *page1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    MockStream ms1 = { ms_vtbl, 1, 0, page1 };
    st = GdipLoadImageFromStream(&ms1, (void **)page1);
    CHECK(st == 2 /* InvalidParameter */, "H16K-11 GdipLoadImageFromStream unmap st=%d", st);
    CHECK(ms1.refs == 1, "H16K-11 GdipLoadImageFromStream stream ref leak=%ld", ms1.refs);

    void *page2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    MockStream ms2 = { ms_vtbl, 1, 0, page2 };
    st = GdipCreateBitmapFromStream(&ms2, (void **)page2);
    CHECK(st == 2 /* InvalidParameter */, "H16K-11 GdipCreateBitmapFromStream unmap st=%d", st);
    CHECK(ms2.refs == 1, "H16K-11 GdipCreateBitmapFromStream stream ref leak=%ld", ms2.refs);

    /* 3. H16K-11 & H16K-17: GdipRecordMetafileStream invalid out/fr, NaN fr, post-AppCall unmap */
    HDC dc = CreateCompatibleDC(NULL);
    st = GdipRecordMetafileStream(&ms, dc, 4, NULL, 2, NULL, (void **)(uintptr_t)0x1000);
    CHECK(st == 2, "H16K-11 GdipRecordMetafileStream(bogus out) st=%d", st);
    void *mf_out = NULL;
    st = GdipRecordMetafileStream(&ms, dc, 4, (const GP_RECTF *)(uintptr_t)0x1000, 2, NULL, &mf_out);
    CHECK(st == 2, "H16K-11 GdipRecordMetafileStream(bogus fr) st=%d", st);
    GP_RECTF nan_fr = { NAN, 0, 10, 10 };
    st = GdipRecordMetafileStream(&ms, dc, 4, &nan_fr, 2, NULL, &mf_out);
    CHECK(st != 0, "H16K-17 GdipRecordMetafileStream(NaN fr) st=%d", st);
    void *page3 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    MockStream ms3 = { ms_vtbl, 1, 0, page3 };
    GP_RECTF ok_fr = { 0, 0, 10, 10 };
    st = GdipRecordMetafileStream(&ms3, dc, 4, &ok_fr, 2, NULL, (void **)page3);
    CHECK(st == 2, "H16K-11 GdipRecordMetafileStream unmap st=%d", st);
    CHECK(ms3.refs == 1, "H16K-11 GdipRecordMetafileStream stream ref leak=%ld", ms3.refs);
    DeleteDC(dc);

    /* 4. H16K-17: GdipCloneBitmapArea NaN/Inf/huge */
    void *bm = NULL;
    CHECK(GdipCreateBitmapFromScan0(4, 4, 0, 0x26200A /* 32bppARGB */, NULL, &bm) == 0 && bm, "CreateBitmap");
    if (bm) {
        void *cl = (void *)(uintptr_t)1;
        st = GdipCloneBitmapArea(NAN, 0, 2, 2, 0x26200A, bm, &cl);
        CHECK(st == 3 /* OutOfMemory */ && !cl, "H16K-17 CloneBitmapArea(NaN) st=%d", st);
        st = GdipCloneBitmapArea(1e30f, 0, 2, 2, 0x26200A, bm, &cl);
        CHECK(st == 3 && !cl, "H16K-17 CloneBitmapArea(1e30) st=%d", st);
        st = GdipCloneBitmapArea(-INFINITY, 0, 2, 2, 0x26200A, bm, &cl);
        CHECK(st == 3 && !cl, "H16K-17 CloneBitmapArea(-Inf) st=%d", st);
        GdipDisposeImage(bm);
    }
    GdiplusShutdown(tok);
}

int main(int argc, char **argv)
{
    const char *sub = (argc >= 3 && !strcmp(argv[1], "--sub")) ? argv[2] : NULL;
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    fn_DWriteCreateFactory DWriteCreateFactory = dw ? (fn_DWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory") : NULL;
    IUnknown *fac = NULL;
    if (DWriteCreateFactory) DWriteCreateFactory(0, &MY_IID_IDWriteFactory, &fac);
    CHECK(fac != NULL, "DWriteCreateFactory");

    if (fac && (!sub || !strcmp(sub, "h16k3"))) test_h16k3_dwrite_layout(fac);
    if (fac && (!sub || !strcmp(sub, "h16k4"))) test_h16k4_dwrite_fallback(fac);
    if (fac && (!sub || !strcmp(sub, "h16k5"))) test_h16k5_dwrite_fontset(fac);
    if (fac && (!sub || !strcmp(sub, "h16k6"))) test_h16k6_17_dwrite(fac);
    if (!sub || !strcmp(sub, "h16k7")) test_h16k7_uia();
    if (!sub || !strcmp(sub, "h16k10")) test_h16k10_richedit();
    if (!sub || !strcmp(sub, "h16k11")) test_h16k11_17_gdiplus();

    if (fac) IUnknown_Release(fac);
    if (g_fail) {
        printf("TEST_H16K_DW_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H16K_DW_1440 OK\n");
    return 0;
}
