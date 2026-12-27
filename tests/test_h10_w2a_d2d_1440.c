/*
 * Hunt-10 Wave 2A regression tests (H10G-6, H10G-7, H10G-8, H10G-9, H10G-11):
 *   1. H10G-6  (src/dwrite.cpp): unprobed guest fragment pointer in open_face_memory,
 *              unprobed ldr/s in open_custom_stream_face, FontFile::loader CallOut lifecycle.
 *   2. H10G-7  (src/d2d1_svg.cpp): qi_svg_stream crashing via s->Release() on invalid s
 *              after !tt_probe_com_iface(s, 5, true) fails (plus valid-IUnknown 3-slot release).
 *   3. H10G-8  (src/d2d1_list.cpp): CommandList::Stream unprobed sink / derived sinks,
 *              AppCall wrapping, and SEH-unwind refcount leak elimination via CallRefs.
 *   4. H10G-9  (src/gdi_region.cpp): CreatePolyPolygonRgn safe cap (<= 1<<22) + fallible
 *              allocation returning NULL + ERROR_NOT_ENOUGH_MEMORY without std::terminate().
 *   5. H10G-11 (src/dwrite.cpp): FontFace::GetGlyphRunOutline probing sink (10 slots) and
 *              glyphs/adv/offs arrays + wrapping sink calls in tt::CallOut.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <wincodec.h>
#include <dwrite.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
static int g_pass = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])
#define BAD_PTR ((void *)(uintptr_t)0xdeadbeef)

static const GUID IID_IDWriteFactory_L =
    { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID IID_ID2D1Factory1_L =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1DeviceContext5_L =
    { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID IID_ID2D1CommandSink_L =
    { 0x54d7898a, 0xa061, 0x40a7, { 0xbe, 0xc7, 0xe4, 0x65, 0xbc, 0xba, 0x2c, 0x4f } };
static const GUID IID_ID2D1CommandSink1_L =
    { 0x9eb767fd, 0x4269, 0x4467, { 0xb8, 0xc2, 0xeb, 0x30, 0xcb, 0x30, 0x57, 0x43 } };
static const GUID IID_ISeqStream_L =
    { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IStream_L =
    { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* ---- VEH + setjmp for catching intentional SEH exception in H10G-8 ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid && code == 0xE0001440u) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

/* ---- Generic 3-slot IUnknown-only object (truncates derived vtable slots) ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    LONG rel_calls;
} TruncUnk;

static HRESULT STDMETHODCALLTYPE tunk_qi(TruncUnk *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = o; InterlockedIncrement(&o->refs); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tunk_addref(TruncUnk *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG STDMETHODCALLTYPE tunk_release(TruncUnk *o)
{
    InterlockedIncrement(&o->rel_calls);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static void *g_tunk_vtbl[3] = { (void *)tunk_qi, (void *)tunk_addref, (void *)tunk_release };

/* =========================================================================
 * 1. H10G-6: DirectWrite custom stream fragment + ldr/s probing + FontFile::loader
 * ========================================================================= */
typedef struct {
    IDWriteFontFileStream iface;
    LONG refs;
    LONG rel_calls;
    LONG release_frag_calls;
    const void *frag_ptr;
    UINT64 file_size;
} BadFragStream;

static HRESULT STDMETHODCALLTYPE bfs_qi(IDWriteFontFileStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; IDWriteFontFileStream_AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bfs_addref(IDWriteFontFileStream *s)
{
    BadFragStream *b = (BadFragStream *)s;
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG STDMETHODCALLTYPE bfs_release(IDWriteFontFileStream *s)
{
    BadFragStream *b = (BadFragStream *)s;
    InterlockedIncrement(&b->rel_calls);
    return (ULONG)InterlockedDecrement(&b->refs);
}
static HRESULT STDMETHODCALLTYPE bfs_read(IDWriteFontFileStream *s, const void **start, UINT64 off, UINT64 sz, void **ctx)
{
    (void)off; (void)sz;
    BadFragStream *b = (BadFragStream *)s;
    *start = b->frag_ptr;
    *ctx = (void *)(uintptr_t)0x1234;
    return S_OK;
}
static void STDMETHODCALLTYPE bfs_rel_frag(IDWriteFontFileStream *s, void *ctx)
{
    BadFragStream *b = (BadFragStream *)s;
    if (ctx == (void *)(uintptr_t)0x1234) InterlockedIncrement(&b->release_frag_calls);
}
static HRESULT STDMETHODCALLTYPE bfs_size(IDWriteFontFileStream *s, UINT64 *sz)
{
    BadFragStream *b = (BadFragStream *)s;
    *sz = b->file_size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bfs_time(IDWriteFontFileStream *s, UINT64 *t)
{
    (void)s; *t = 0; return S_OK;
}
static IDWriteFontFileStreamVtbl g_bfs_vtbl = {
    bfs_qi, bfs_addref, bfs_release, bfs_read, bfs_rel_frag, bfs_size, bfs_time
};

typedef struct {
    IDWriteFontFileLoader iface;
    LONG refs;
    int mode; /* 0 = BadFragStream, 1 = BAD_PTR, 2 = trunc3 */
    BadFragStream *stream;
    TruncUnk *trunc;
} TestFontLoader;

static HRESULT STDMETHODCALLTYPE tfl_qi(IDWriteFontFileLoader *l, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = l; IDWriteFontFileLoader_AddRef(l); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tfl_addref(IDWriteFontFileLoader *l)
{
    return (ULONG)InterlockedIncrement(&((TestFontLoader *)l)->refs);
}
static ULONG STDMETHODCALLTYPE tfl_release(IDWriteFontFileLoader *l)
{
    return (ULONG)InterlockedDecrement(&((TestFontLoader *)l)->refs);
}
static HRESULT STDMETHODCALLTYPE tfl_create(IDWriteFontFileLoader *l, const void *key, UINT32 sz, IDWriteFontFileStream **out)
{
    (void)key; (void)sz;
    TestFontLoader *t = (TestFontLoader *)l;
    if (t->mode == 0) {
        InterlockedIncrement(&t->stream->refs);
        *out = &t->stream->iface;
        return S_OK;
    }
    if (t->mode == 1) {
        *out = (IDWriteFontFileStream *)BAD_PTR;
        return S_OK;
    }
    InterlockedIncrement(&t->trunc->refs);
    *out = (IDWriteFontFileStream *)t->trunc;
    return S_OK;
}
static IDWriteFontFileLoaderVtbl g_tfl_vtbl = { tfl_qi, tfl_addref, tfl_release, tfl_create };

static void test_h10g6(IDWriteFactory *dw, void *noacc, void *ro)
{
    /* Bad loader pointer rejected cleanly */
    HRESULT hr = IDWriteFactory_RegisterFontFileLoader(dw, (IDWriteFontFileLoader *)noacc);
    CHECK(hr == E_INVALIDARG, "H10G-6 RegisterFontFileLoader(noacc) hr=%#lx", (unsigned long)hr);

    /* Allocate 3-slot vtable right before a NOACCESS guard page so slot 3+ is unmapped */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "H10G-6 VirtualAlloc guard");
    if (!guard) return;
    DWORD oldp = 0;
    VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **trunc_vt = (void **)(guard + 4096 - 3 * sizeof(void *));
    memcpy(trunc_vt, g_tunk_vtbl, 3 * sizeof(void *));
    TruncUnk trunc = { trunc_vt, 1, 0 };

    BadFragStream bfs = { { &g_bfs_vtbl }, 1, 0, 0, noacc, 4096 };
    TestFontLoader ldr = { { &g_tfl_vtbl }, 1, 0, &bfs, &trunc };

    hr = IDWriteFactory_RegisterFontFileLoader(dw, &ldr.iface);
    CHECK(hr == S_OK && ldr.refs == 2, "H10G-6 RegisterFontFileLoader hr=%#lx refs=%ld", (unsigned long)hr, ldr.refs);

    /* 6a: ReadFileFragment returns PAGE_NOACCESS pointer -> must fail cleanly, release fragment & stream */
    IDWriteFontFile *ff = NULL;
    hr = IDWriteFactory_CreateCustomFontFileReference(dw, "k0", 2, &ldr.iface, &ff);
    CHECK(hr == S_OK && ff != NULL, "H10G-6a CreateCustomFontFileReference hr=%#lx", (unsigned long)hr);
    if (ff) {
        BOOL sup = TRUE;
        DWRITE_FONT_FILE_TYPE ft = DWRITE_FONT_FILE_TYPE_UNKNOWN;
        DWRITE_FONT_FACE_TYPE fct = DWRITE_FONT_FACE_TYPE_UNKNOWN;
        UINT32 nf = 99;
        hr = IDWriteFontFile_Analyze(ff, &sup, &ft, &fct, &nf);
        CHECK(FAILED(hr) && !sup, "H10G-6a Analyze bad fragment hr=%#lx sup=%d", (unsigned long)hr, sup);
        CHECK(bfs.release_frag_calls == 1 && bfs.rel_calls == 1 && bfs.refs == 1,
              "H10G-6a stream cleanup rfrag=%ld rel=%ld refs=%ld",
              bfs.release_frag_calls, bfs.rel_calls, bfs.refs);
        /* FontFile::GetLoader bad out-ptr & valid refcount */
        CHECK(IDWriteFontFile_GetLoader(ff, NULL) == E_INVALIDARG, "H10G-6 GetLoader(NULL)");
        CHECK(IDWriteFontFile_GetLoader(ff, (IDWriteFontFileLoader **)ro) == E_INVALIDARG, "H10G-6 GetLoader(ro)");
        IDWriteFontFileLoader *got = NULL;
        CHECK(IDWriteFontFile_GetLoader(ff, &got) == S_OK && got == &ldr.iface, "H10G-6 GetLoader valid");
        if (got) IDWriteFontFileLoader_Release(got);
        IDWriteFontFile_Release(ff);
    }

    /* 6b: CreateStreamFromKey returns BAD_PTR -> must not crash calling GetFileSize or Release */
    ldr.mode = 1;
    ff = NULL;
    hr = IDWriteFactory_CreateCustomFontFileReference(dw, "k1", 2, &ldr.iface, &ff);
    if (SUCCEEDED(hr) && ff) {
        BOOL sup = TRUE;
        DWRITE_FONT_FILE_TYPE ft = DWRITE_FONT_FILE_TYPE_UNKNOWN;
        DWRITE_FONT_FACE_TYPE fct = DWRITE_FONT_FACE_TYPE_UNKNOWN;
        UINT32 nf = 0;
        hr = IDWriteFontFile_Analyze(ff, &sup, &ft, &fct, &nf);
        CHECK(FAILED(hr) && !sup, "H10G-6b Analyze BAD_PTR stream hr=%#lx sup=%d", (unsigned long)hr, sup);
        IDWriteFontFile_Release(ff);
    }

    /* 6c: CreateStreamFromKey returns 3-slot truncated IUnknown -> rejected cleanly AND Release() called */
    ldr.mode = 2;
    ff = NULL;
    hr = IDWriteFactory_CreateCustomFontFileReference(dw, "k2", 2, &ldr.iface, &ff);
    if (SUCCEEDED(hr) && ff) {
        BOOL sup = TRUE;
        DWRITE_FONT_FILE_TYPE ft = DWRITE_FONT_FILE_TYPE_UNKNOWN;
        DWRITE_FONT_FACE_TYPE fct = DWRITE_FONT_FACE_TYPE_UNKNOWN;
        UINT32 nf = 0;
        hr = IDWriteFontFile_Analyze(ff, &sup, &ft, &fct, &nf);
        CHECK(FAILED(hr) && !sup && trunc.rel_calls == 1 && trunc.refs == 1,
              "H10G-6c Analyze trunc3 stream hr=%#lx rel=%ld refs=%ld",
              (unsigned long)hr, trunc.rel_calls, trunc.refs);
        IDWriteFontFile_Release(ff);
    }

    hr = IDWriteFactory_UnregisterFontFileLoader(dw, &ldr.iface);
    CHECK(hr == S_OK && ldr.refs == 1, "H10G-6 UnregisterFontFileLoader hr=%#lx refs=%ld", (unsigned long)hr, ldr.refs);
    VirtualFree(guard, 0, MEM_RELEASE);
}

/* =========================================================================
 * 2. H10G-7: Direct2D qi_svg_stream invalid QI-returned stream Release crash
 * ========================================================================= */
typedef struct {
    void **lpVtbl;
    LONG refs;
    void *ret_ptr; /* pointer returned by QI(ISequentialStream / IStream) */
    TruncUnk *addref_target;
} HostileSvgUnk;

static HRESULT STDMETHODCALLTYPE hsu_qi(HostileSvgUnk *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_ISeqStream_L) || IsEqualIID(iid, &IID_IStream_L)) {
        if (o->addref_target) InterlockedIncrement(&o->addref_target->refs);
        *out = o->ret_ptr;
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE hsu_addref(HostileSvgUnk *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG STDMETHODCALLTYPE hsu_release(HostileSvgUnk *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static void *g_hsu_vtbl[3] = { (void *)hsu_qi, (void *)hsu_addref, (void *)hsu_release };

#define DC1_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum { DC5_CREATE_SVG_SLOT = DC1_BASE + 23, DOC_SERIALIZE_SLOT = 9 };

static void test_h10g7(void *dc5)
{
    typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2D1_SIZE_F, void **);
    typedef HRESULT (WINAPI *pSerialize)(void *, IStream *, void *);

    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "H10G-7 VirtualAlloc guard");
    if (!guard) return;
    DWORD oldp = 0;
    VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **trunc_vt = (void **)(guard + 4096 - 3 * sizeof(void *));
    memcpy(trunc_vt, g_tunk_vtbl, 3 * sizeof(void *));
    TruncUnk trunc = { trunc_vt, 1, 0 };

    D2D1_SIZE_F vp = { 32.0f, 32.0f };
    void *doc = NULL;

    /* 7a: QI returns BAD_PTR -> qi_svg_stream must NOT call s->Release() on BAD_PTR */
    HostileSvgUnk bad_u = { g_hsu_vtbl, 1, BAD_PTR, NULL };
    HRESULT hr = ((pCreateSvg)SLOT(dc5, DC5_CREATE_SVG_SLOT))(dc5, (IStream *)&bad_u, vp, &doc);
    CHECK(hr == E_INVALIDARG && doc == NULL, "H10G-7a CreateSvgDocument BAD_PTR stream hr=%#lx doc=%p", (unsigned long)hr, doc);

    /* 7b: QI returns valid 3-slot IUnknown (missing Read/Write slots 3..4) -> returns E_INVALIDARG AND calls Release */
    HostileSvgUnk trunc_u = { g_hsu_vtbl, 1, &trunc, &trunc };
    hr = ((pCreateSvg)SLOT(dc5, DC5_CREATE_SVG_SLOT))(dc5, (IStream *)&trunc_u, vp, &doc);
    CHECK(hr == E_INVALIDARG && doc == NULL && trunc.rel_calls == 1 && trunc.refs == 1,
          "H10G-7b CreateSvgDocument trunc3 stream hr=%#lx rel=%ld refs=%ld",
          (unsigned long)hr, trunc.rel_calls, trunc.refs);

    /* 7c: Doc::Serialize with BAD_PTR QI-returned stream -> E_INVALIDARG, no crash */
    hr = ((pCreateSvg)SLOT(dc5, DC5_CREATE_SVG_SLOT))(dc5, NULL, vp, &doc);
    CHECK(hr == S_OK && doc != NULL, "H10G-7c CreateSvgDocument(NULL) hr=%#lx", (unsigned long)hr);
    if (doc) {
        hr = ((pSerialize)SLOT(doc, DOC_SERIALIZE_SLOT))(doc, (IStream *)&bad_u, NULL);
        CHECK(hr == E_INVALIDARG, "H10G-7c Serialize BAD_PTR stream hr=%#lx", (unsigned long)hr);
        IUnknown_Release((IUnknown *)doc);
    }

    VirtualFree(guard, 0, MEM_RELEASE);
}

/* =========================================================================
 * 3. H10G-8: Direct2D CommandList::Stream probe + AppCall + SEH CallRefs
 * ========================================================================= */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int qi_mode;     /* 0 = E_NOINTERFACE, 1 = BAD_PTR, 2 = trunc28 */
    int raise_in_bd; /* 1 = RaiseException(0xE0001440) inside BeginDraw */
    int begin_calls;
    int fill_calls;
    int end_calls;
    TruncUnk *trunc28;
} TestCmdSink;

static HRESULT STDMETHODCALLTYPE tcs_qi(TestCmdSink *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID2D1CommandSink_L)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    if (IsEqualIID(iid, &IID_ID2D1CommandSink1_L)) {
        if (s->qi_mode == 1) { *out = BAD_PTR; return S_OK; }
        if (s->qi_mode == 2 && s->trunc28) {
            InterlockedIncrement(&s->trunc28->refs);
            *out = s->trunc28;
            return S_OK;
        }
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tcs_addref(TestCmdSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE tcs_release(TestCmdSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE tcs_begin(TestCmdSink *s)
{
    s->begin_calls++;
    if (s->raise_in_bd) RaiseException(0xE0001440u, 0, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tcs_end(TestCmdSink *s) { s->end_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_ok0(void *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_ok1(void *s, ULONG_PTR a) { (void)s; (void)a; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_ok2(void *s, ULONG_PTR a, ULONG_PTR b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_tags(void *s, D2D1_TAG a, D2D1_TAG b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_glyphs(void *s, D2D1_POINT_2F o, const void *r, const void *d, void *b, UINT32 m)
{ (void)s; (void)o; (void)r; (void)d; (void)b; (void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_line(void *s, D2D1_POINT_2F a, D2D1_POINT_2F b, void *br, FLOAT w, void *st)
{ (void)s; (void)a; (void)b; (void)br; (void)w; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_geom(void *s, void *g, void *br, FLOAT w, void *st)
{ (void)s; (void)g; (void)br; (void)w; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_bmp(void *s, void *b, const void *d, FLOAT o, UINT32 i, const void *sr, const void *p)
{ (void)s; (void)b; (void)d; (void)o; (void)i; (void)sr; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_img(void *s, void *i, const void *o, const void *r, UINT32 im, UINT32 cm)
{ (void)s; (void)i; (void)o; (void)r; (void)im; (void)cm; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_opm(void *s, void *m, void *b, const void *d, const void *sr)
{ (void)s; (void)m; (void)b; (void)d; (void)sr; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_fgeom(void *s, void *g, void *b, void *o)
{ (void)s; (void)g; (void)b; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcs_fill_rect(TestCmdSink *s, const D2D1_RECT_F *r, void *b)
{ (void)r; (void)b; s->fill_calls++; return S_OK; }

static void *g_tcs_vtbl[28] = {
    (void *)tcs_qi, (void *)tcs_addref, (void *)tcs_release,
    (void *)tcs_begin, (void *)tcs_end,
    (void *)tcs_ok1, (void *)tcs_tags, (void *)tcs_ok1, (void *)tcs_ok1, (void *)tcs_ok1, (void *)tcs_ok1, (void *)tcs_ok1, (void *)tcs_ok1,
    (void *)tcs_glyphs, (void *)tcs_line, (void *)tcs_geom, (void *)tcs_geom, (void *)tcs_bmp, (void *)tcs_img,
    (void *)tcs_ok2, (void *)tcs_ok2, (void *)tcs_opm, (void *)tcs_fgeom, (void *)tcs_fill_rect,
    (void *)tcs_ok2, (void *)tcs_ok2, (void *)tcs_ok0, (void *)tcs_ok0
};

static void test_h10g8(ID2D1DeviceContext *dc, void *noacc)
{
    typedef HRESULT (WINAPI *pClStream)(ID2D1CommandList *, void *);
    typedef HRESULT (WINAPI *pClClose)(ID2D1CommandList *);

    ID2D1CommandList *cl = NULL;
    HRESULT hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
    CHECK(hr == S_OK && cl != NULL, "H10G-8 CreateCommandList hr=%#lx", (unsigned long)hr);
    if (!cl) return;

    ID2D1Image *prev_tgt = NULL;
    ID2D1DeviceContext_GetTarget(dc, &prev_tgt);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);

    D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
    ID2D1SolidColorBrush *br = NULL;
    hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &br);
    CHECK(hr == S_OK && br != NULL, "H10G-8 CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
    if (br) {
        D2D1_RECT_F rc = { 0, 0, 8, 8 };
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_ADD);
        ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)br);
        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        IUnknown_Release((IUnknown *)br);
    }
    hr = ((pClClose)SLOT(cl, 5))(cl);
    CHECK(hr == S_OK, "H10G-8 CommandList::Close hr=%#lx", (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc, prev_tgt);
    if (prev_tgt) IUnknown_Release((IUnknown *)prev_tgt);

    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "H10G-8 VirtualAlloc guard");
    if (!guard) { IUnknown_Release((IUnknown *)cl); return; }
    DWORD oldp = 0;
    VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);

    /* 8a: Unmapped sink pointer -> E_INVALIDARG */
    hr = ((pClStream)SLOT(cl, 4))(cl, noacc);
    CHECK(hr == E_INVALIDARG, "H10G-8a Stream(noacc) hr=%#lx", (unsigned long)hr);

    /* 8b: Truncated 3-slot vtable sink -> E_INVALIDARG */
    void **trunc3_vt = (void **)(guard + 4096 - 3 * sizeof(void *));
    memcpy(trunc3_vt, g_tunk_vtbl, 3 * sizeof(void *));
    TruncUnk trunc3 = { trunc3_vt, 1, 0 };
    hr = ((pClStream)SLOT(cl, 4))(cl, &trunc3);
    CHECK(hr == E_INVALIDARG, "H10G-8b Stream(trunc3) hr=%#lx", (unsigned long)hr);

    /* 8c: Valid 28-slot sink whose QI(Sink1) returns BAD_PTR -> E_INVALIDARG, no crash */
    TestCmdSink sink_bad = { g_tcs_vtbl, 1, 1, 0, 0, 0, 0, NULL };
    hr = ((pClStream)SLOT(cl, 4))(cl, &sink_bad);
    CHECK(hr == E_INVALIDARG, "H10G-8c Stream(QI Sink1 -> BAD_PTR) hr=%#lx", (unsigned long)hr);

    /* 8d: Valid 28-slot sink whose QI(Sink1) returns 28-slot object (missing slot 28) -> E_INVALIDARG + Release called */
    void **trunc28_vt = (void **)(guard + 4096 - 28 * sizeof(void *));
    memcpy(trunc28_vt, g_tcs_vtbl, 28 * sizeof(void *));
    trunc28_vt[0] = (void *)tunk_qi;
    trunc28_vt[1] = (void *)tunk_addref;
    trunc28_vt[2] = (void *)tunk_release;
    TruncUnk trunc28 = { trunc28_vt, 1, 0 };
    TestCmdSink sink_t28 = { g_tcs_vtbl, 1, 2, 0, 0, 0, 0, &trunc28 };
    hr = ((pClStream)SLOT(cl, 4))(cl, &sink_t28);
    CHECK(hr == E_INVALIDARG && trunc28.rel_calls == 1 && trunc28.refs == 1,
          "H10G-8d Stream(QI Sink1 -> trunc28) hr=%#lx rel=%ld refs=%ld",
          (unsigned long)hr, trunc28.rel_calls, trunc28.refs);

    /* 8e: SEH unwind inside BeginDraw must NOT leak CommandList refcount */
    ULONG rc_before = get_refcount(cl);
    TestCmdSink sink_seh = { g_tcs_vtbl, 1, 0, 1, 0, 0, 0, NULL };
    g_veh_tid = GetCurrentThreadId();
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        ((pClStream)SLOT(cl, 4))(cl, &sink_seh);
        g_veh_armed = 0;
    }
    ULONG rc_after = get_refcount(cl);
    CHECK(g_veh_code == 0xE0001440u && rc_after == rc_before,
          "H10G-8e Stream SEH unwind refcount leak code=%#lx before=%lu after=%lu",
          (unsigned long)g_veh_code, (unsigned long)rc_before, (unsigned long)rc_after);

    /* 8f: Normal 28-slot sink receives BeginDraw, FillRectangle, EndDraw */
    TestCmdSink sink_ok = { g_tcs_vtbl, 1, 0, 0, 0, 0, 0, NULL };
    hr = ((pClStream)SLOT(cl, 4))(cl, &sink_ok);
    CHECK(hr == S_OK && sink_ok.begin_calls == 1 && sink_ok.fill_calls == 1 && sink_ok.end_calls == 1,
          "H10G-8f normal Stream hr=%#lx bd=%d fill=%d ed=%d",
          (unsigned long)hr, sink_ok.begin_calls, sink_ok.fill_calls, sink_ok.end_calls);

    VirtualFree(guard, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)cl);
}

/* =========================================================================
 * 4. H10G-9: CreatePolyPolygonRgn safe cap (<= 1<<22) + fallible allocation
 * ========================================================================= */
static void test_h10g9(void *noacc)
{
    POINT tri[6] = { { 0, 0 }, { 20, 0 }, { 10, 20 }, { 30, 0 }, { 50, 0 }, { 40, 20 } };
    INT cnt2[2] = { 3, 3 };

    /* 9a: Huge n (> 1<<22) with tiny stack counts probes past stack, returns NULL, preserves LastError (H20-S2-24 / wave_891 parity) */
    SetLastError(0x12345678u);
    HRGN r = CreatePolyPolygonRgn(tri, cnt2, (1 << 22) + 1, ALTERNATE);
    CHECK(r == NULL && GetLastError() == 0x12345678u,
          "H10G-9a huge n=(1<<22)+1 r=%p gle=%#lx", (void *)r, (unsigned long)GetLastError());

    /* 9b: Huge total (> 1<<22) with tiny stack pts probes past stack, returns NULL, preserves LastError (H20-S2-24 / wave_891 parity) */
    INT huge_cnt = (1 << 22) + 1;
    SetLastError(0x12345678u);
    r = CreatePolyPolygonRgn(tri, &huge_cnt, 1, ALTERNATE);
    CHECK(r == NULL && GetLastError() == 0x12345678u,
          "H10G-9b huge total=(1<<22)+1 r=%p gle=%#lx", (void *)r, (unsigned long)GetLastError());

    /* 9c: Unmapped pts/counts with small count still returns NULL and preserves LastError (wave_891 parity) */
    INT c3 = 3;
    SetLastError(0xdeadbeefu);
    r = CreatePolyPolygonRgn((const POINT *)noacc, &c3, 1, ALTERNATE);
    CHECK(r == NULL && GetLastError() == 0xdeadbeefu,
          "H10G-9c unmapped pts r=%p gle=%#lx", (void *)r, (unsigned long)GetLastError());
    SetLastError(0xdeadbeefu);
    r = CreatePolyPolygonRgn(tri, (const INT *)noacc, 1, ALTERNATE);
    CHECK(r == NULL && GetLastError() == 0xdeadbeefu,
          "H10G-9c unmapped counts r=%p gle=%#lx", (void *)r, (unsigned long)GetLastError());

    /* 9d: Valid 2-polygon region succeeds */
    r = CreatePolyPolygonRgn(tri, cnt2, 2, ALTERNATE);
    CHECK(r != NULL && PtInRegion(r, 10, 5) && PtInRegion(r, 40, 5) && !PtInRegion(r, 25, 10),
          "H10G-9d valid CreatePolyPolygonRgn r=%p", (void *)r);
    if (r) DeleteObject(r);
}

/* =========================================================================
 * 5. H10G-11: FontFace::GetGlyphRunOutline sink/array probes + CallOut
 * ========================================================================= */
typedef struct {
    ID2D1SimplifiedGeometrySink iface;
    LONG refs;
    int fill_calls;
    int begin_calls;
    int end_calls;
} TestGeomSink;

static HRESULT STDMETHODCALLTYPE tgs_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tgs_ref(IUnknown *s) { (void)s; return 1; }
static void STDMETHODCALLTYPE tgs_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m)
{ (void)m; ((TestGeomSink *)s)->fill_calls++; }
static void STDMETHODCALLTYPE tgs_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE tgs_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b)
{ (void)p; (void)b; ((TestGeomSink *)s)->begin_calls++; }
static void STDMETHODCALLTYPE tgs_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT32 n)
{ (void)s; (void)p; (void)n; }
static void STDMETHODCALLTYPE tgs_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n)
{ (void)s; (void)b; (void)n; }
static void STDMETHODCALLTYPE tgs_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e)
{ (void)e; ((TestGeomSink *)s)->end_calls++; }
static HRESULT STDMETHODCALLTYPE tgs_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }

static ID2D1SimplifiedGeometrySinkVtbl g_tgs_vtbl = {
    { tgs_qi, tgs_ref, tgs_ref }, tgs_fill, tgs_flags, tgs_begin, tgs_lines, tgs_beziers, tgs_end, tgs_close
};

static void test_h10g11(IDWriteFactory *dw, void *noacc)
{
    IDWriteFontCollection *coll = NULL;
    HRESULT hr = IDWriteFactory_GetSystemFontCollection(dw, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "H10G-11 GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (!coll) return;

    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    UINT32 cpA = 'A';
    UINT16 gA = 0;
    UINT32 nfams = IDWriteFontCollection_GetFontFamilyCount(coll);
    UINT32 idx = 0;
    BOOL exists = FALSE;
    if (SUCCEEDED(IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &exists)) && exists) {
        if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) && fam) {
            if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font)
                IDWriteFont_CreateFontFace(font, &face);
        }
        if (face && (IDWriteFontFace_GetGlyphIndices(face, &cpA, 1, &gA) != S_OK || gA == 0)) {
            IDWriteFontFace_Release(face); face = NULL;
            IDWriteFont_Release(font); font = NULL;
            IDWriteFontFamily_Release(fam); fam = NULL;
            gA = 0;
        }
    }
    for (UINT32 fi = 0; !face && fi < nfams; fi++) {
        IDWriteFontFamily *tfam = NULL;
        IDWriteFont *tfont = NULL;
        IDWriteFontFace *tface = NULL;
        if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, fi, &tfam)) && tfam) {
            if (SUCCEEDED(IDWriteFontFamily_GetFont(tfam, 0, &tfont)) && tfont &&
                SUCCEEDED(IDWriteFont_CreateFontFace(tfont, &tface)) && tface) {
                UINT16 g = 0;
                if (IDWriteFontFace_GetGlyphIndices(tface, &cpA, 1, &g) == S_OK && g != 0) {
                    fam = tfam; font = tfont; face = tface; gA = g;
                    break;
                }
                IDWriteFontFace_Release(tface);
            }
            if (tfont) IDWriteFont_Release(tfont);
            IDWriteFontFamily_Release(tfam);
        }
    }
    CHECK(face != NULL && gA != 0, "H10G-11 CreateFontFace + GetGlyphIndices('A')");
    if (!face) {
        if (font) IDWriteFont_Release(font);
        if (fam) IDWriteFontFamily_Release(fam);
        IDWriteFontCollection_Release(coll);
        return;
    }

    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "H10G-11 VirtualAlloc guard");
    if (guard) {
        DWORD oldp = 0;
        VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
        void **trunc3_vt = (void **)(guard + 4096 - 3 * sizeof(void *));
        memcpy(trunc3_vt, g_tunk_vtbl, 3 * sizeof(void *));
        TruncUnk trunc3 = { trunc3_vt, 1, 0 };

        /* 11a: Unmapped sink pointer -> E_INVALIDARG */
        hr = IDWriteFontFace_GetGlyphRunOutline(face, 16.0f, &gA, NULL, NULL, 1, FALSE, FALSE,
                                                (ID2D1SimplifiedGeometrySink *)noacc);
        CHECK(hr == E_INVALIDARG, "H10G-11a bad sink hr=%#lx", (unsigned long)hr);

        /* 11b: Truncated 3-slot sink -> E_INVALIDARG */
        hr = IDWriteFontFace_GetGlyphRunOutline(face, 16.0f, &gA, NULL, NULL, 1, FALSE, FALSE,
                                                (ID2D1SimplifiedGeometrySink *)&trunc3);
        CHECK(hr == E_INVALIDARG, "H10G-11b trunc3 sink hr=%#lx", (unsigned long)hr);

        /* 11c: Unmapped glyphs / adv / offs -> E_INVALIDARG without calling sink->SetFillMode */
        TestGeomSink gs = { { &g_tgs_vtbl }, 1, 0, 0, 0 };
        hr = IDWriteFontFace_GetGlyphRunOutline(face, 16.0f, (const UINT16 *)noacc, NULL, NULL, 1, FALSE, FALSE, &gs.iface);
        CHECK(hr == E_INVALIDARG && gs.fill_calls == 0, "H10G-11c bad glyphs hr=%#lx fill=%d", (unsigned long)hr, gs.fill_calls);

        hr = IDWriteFontFace_GetGlyphRunOutline(face, 16.0f, &gA, (const FLOAT *)noacc, NULL, 1, FALSE, FALSE, &gs.iface);
        CHECK(hr == E_INVALIDARG && gs.fill_calls == 0, "H10G-11c bad adv hr=%#lx fill=%d", (unsigned long)hr, gs.fill_calls);

        hr = IDWriteFontFace_GetGlyphRunOutline(face, 16.0f, &gA, NULL, (const DWRITE_GLYPH_OFFSET *)noacc, 1, FALSE, FALSE, &gs.iface);
        CHECK(hr == E_INVALIDARG && gs.fill_calls == 0, "H10G-11c bad offs hr=%#lx fill=%d", (unsigned long)hr, gs.fill_calls);

        /* 11d: Valid GetGlyphRunOutline works */
        FLOAT adv = 10.0f;
        DWRITE_GLYPH_OFFSET goff = { 1.0f, 2.0f };
        hr = IDWriteFontFace_GetGlyphRunOutline(face, 24.0f, &gA, &adv, &goff, 1, FALSE, FALSE, &gs.iface);
        CHECK(hr == S_OK && gs.fill_calls == 1 && gs.begin_calls > 0 && gs.begin_calls == gs.end_calls,
              "H10G-11d valid outline hr=%#lx fill=%d beg=%d end=%d",
              (unsigned long)hr, gs.fill_calls, gs.begin_calls, gs.end_calls);

        VirtualFree(guard, 0, MEM_RELEASE);
    }

    IDWriteFontFace_Release(face);
    IDWriteFont_Release(font);
    IDWriteFontFamily_Release(fam);
    IDWriteFontCollection_Release(coll);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro) VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    CHECK(noacc != NULL && ro != NULL, "alloc guard pages");

    IDWriteFactory *dw = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_L, (IUnknown **)&dw);
    CHECK(hr == S_OK && dw != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (dw && noacc && ro) {
        test_h10g6(dw, noacc, ro);
        test_h10g11(dw, noacc);
    }
    if (dw) IDWriteFactory_Release(dw);

    /* Software WIC Bitmap Render Target -> QI ID2D1DeviceContext5 (works headless / no GPU) */
    IWICImagingFactory *wic = NULL;
    IWICBitmap *wbmp = NULL;
    ID2D1Factory1 *d2f = NULL;
    ID2D1RenderTarget *rt = NULL;
    void *dc5 = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic != NULL, "CoCreateInstance IWICImagingFactory hr=%#lx", (unsigned long)hr);
    if (wic) {
        hr = IWICImagingFactory_CreateBitmap(wic, 32, 32, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wbmp);
        CHECK(hr == S_OK && wbmp != NULL, "WIC CreateBitmap hr=%#lx", (unsigned long)hr);
    }
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_L, NULL, (void **)&d2f);
    CHECK(hr == S_OK && d2f != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (d2f && wbmp) {
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof rtp);
        rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)d2f, wbmp, &rtp, &rt);
        CHECK(hr == S_OK && rt != NULL, "CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
    }
    if (rt) {
        hr = IUnknown_QueryInterface((IUnknown *)rt, &IID_ID2D1DeviceContext5_L, &dc5);
        CHECK(hr == S_OK && dc5 != NULL, "QI ID2D1DeviceContext5 hr=%#lx", (unsigned long)hr);
    }
    if (dc5 && noacc) {
        test_h10g7(dc5);
        test_h10g8((ID2D1DeviceContext *)dc5, noacc);
    }
    if (dc5) IUnknown_Release((IUnknown *)dc5);
    if (rt) IUnknown_Release((IUnknown *)rt);
    if (d2f) IUnknown_Release((IUnknown *)d2f);
    if (wbmp) IUnknown_Release((IUnknown *)wbmp);
    if (wic) IUnknown_Release((IUnknown *)wic);

    if (noacc) test_h10g9(noacc);

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H10_W2A_D2D_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H10_W2A_D2D_1440 OK (%d checks)\n", g_pass);
    return 0;
}
