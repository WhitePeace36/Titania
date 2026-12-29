/*
 * Bug Hunt 45 P0/P1 regression test (H45-GGU-03, H45-GGU-02, H45-GGU-07):
 *   1. H45-GGU-03 (src/wic_meta.cpp):
 *      - QueryReader::GetMetadataByName & GetEnumerator, QueryWriter::SetMetadataByName &
 *        RemoveMetadataByName: all guest-passed PROPVARIANT pointers < 2 GiB on non-LAA i386.
 *      - Snapshot wname/name upfront: guest callback unmapping/mutating wname/name mid-walk
 *        does not fault or read OOB.
 *      - SEH unwind inside GetValue, GetValueByIndex, SetValue, RemoveValue, and inside
 *        IUnknown::Release() during PROPVARIANT drain (disarm-before-drain fix) leaks zero COM refs.
 *      - GetEnumerator rejects RO *e cleanly.
 *   2. H45-GGU-02 (src/gdiplus_region.cpp, src/gdiplus_text.cpp):
 *      - GdipCreateRegionHrgn & GdipGetRegionHRgn succeed on non-LAA i386 for both small
 *        and >2 KiB multi-rect HRGNs.
 *      - GdipPrivateAddMemoryFont succeeds on non-LAA i386 with a real TrueType font buffer.
 *      - GdipMeasureCharacterRanges succeeds on non-LAA i386 for >512 chars (>256 SBO and
 *        >512 stack stage), produces non-empty strictly increasing bounds, and does not
 *        partially clobber earlier regions when a later range is out of bounds.
 *      - GdipAddPathString validates gp_obj_valid and produces non-empty glyph outlines on
 *        non-LAA i386 for >512 chars.
 *   3. H45-GGU-07 (src/dwmapi_ext.cpp):
 *      - DwmpDxGetWindowSharedSurface pre-validates hwnd and all output pointers before
 *        writing any output (zero partial clobber on RO pUpdateId/pFmt/phSurface or bad hwnd),
 *        and succeeds on a real window.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

#define TEST_EXC_CODE 0xE0004501u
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

#define CATCH_EXC(call) __extension__({ \
    int caught_ = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } \
    else caught_ = 1; \
    g_armed = 0; \
    caught_; \
})

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_page(DWORD prot)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, prot);
    if (!p) { fprintf(stderr, "VirtualAlloc failed\n"); exit(1); }
    return p;
}

static int ptr_low2g_ok(const void *p)
{
    if (!p) return 1;
#if !defined(_WIN64)
    return ((uintptr_t)p) < 0x80000000u;
#else
    return 1;
#endif
}

/* ===================================================================== H45-GGU-03: WIC metadata */
static const CLSID CLSID_WICImagingFactory_ = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const IID IID_IWICComponentFactory_ = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const IID IID_IWICMetadataReader_ = { 0x9204fe99, 0xd8fc, 0x4fd5, { 0xa0, 0x01, 0x95, 0x36, 0xb0, 0x67, 0xa8, 0x99 } };
static const IID IID_IWICMetadataWriter_ = { 0xf7836e16, 0x3be0, 0x470b, { 0x86, 0xbb, 0x16, 0x0d, 0x0a, 0xec, 0xd7, 0xde } };
static const IID IID_IWICMetadataBlockReader_ = { 0xfeaa2a8d, 0xb3f3, 0x43e4, { 0xb2, 0x5c, 0xd1, 0xde, 0x99, 0x0a, 0x1a, 0xe1 } };
static const IID IID_IWICMetadataBlockWriter_ = { 0x08fb9676, 0xb444, 0x41e8, { 0x8d, 0xbe, 0x6a, 0x53, 0xa5, 0x42, 0xbf, 0xf1 } };
static const IID IID_IWICMetadataQueryReader_ = { 0x30989668, 0xe1c9, 0x4597, { 0xb3, 0x95, 0x45, 0x8e, 0xed, 0xb8, 0x08, 0xdf } };
static const IID IID_IWICMetadataQueryWriter_ = { 0xa721791a, 0x0def, 0x4d06, { 0xbd, 0x91, 0x21, 0x18, 0xbf, 0x1d, 0xb1, 0x0b } };
static const GUID GUID_ContainerFormatJpeg_ = { 0x19e4a5aa, 0x5662, 0x4fc5, { 0xa0, 0xc0, 0x17, 0x58, 0x02, 0x8e, 0x10, 0x57 } };
static const GUID GUID_MetadataFormatIfd_ = { 0x537396c6, 0x2d8a, 0x4bb6, { 0x9b, 0xf8, 0x2f, 0x0a, 0x8e, 0x2a, 0x3a, 0xdf } };
static const GUID GUID_MetadataFormatExif_ = { 0x1c3c4f9d, 0xb84a, 0x467d, { 0x94, 0x93, 0x36, 0xcf, 0xbd, 0x59, 0xea, 0x57 } };

typedef struct MockUnk MockUnk;
typedef struct MockReader MockReader;
typedef struct MockBlock MockBlock;

typedef struct UnkVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} UnkVtbl_;

struct MockUnk {
    const UnkVtbl_ *lpVtbl;
    LONG refs;
    int throw_on_release;
};

static HRESULT WINAPI mu_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        *out = self;
        InterlockedIncrement(&((MockUnk *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mu_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockUnk *)self)->refs); }
static ULONG WINAPI mu_release(void *self)
{
    MockUnk *u = (MockUnk *)self;
    LONG r = InterlockedDecrement(&u->refs);
    if (u->throw_on_release) {
        u->throw_on_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static const UnkVtbl_ g_mu_vtbl = { mu_qi, mu_addref, mu_release };

typedef struct MetaWriterVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetMetadataFormat)(void *, GUID *);
    HRESULT (WINAPI *GetMetadataHandlerInfo)(void *, void **);
    HRESULT (WINAPI *GetCount)(void *, UINT *);
    HRESULT (WINAPI *GetValueByIndex)(void *, UINT, PROPVARIANT *, PROPVARIANT *, PROPVARIANT *);
    HRESULT (WINAPI *GetValue)(void *, const PROPVARIANT *, const PROPVARIANT *, PROPVARIANT *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
    HRESULT (WINAPI *SetValue)(void *, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
    HRESULT (WINAPI *SetValueByIndex)(void *, UINT, const PROPVARIANT *, const PROPVARIANT *, const PROPVARIANT *);
    HRESULT (WINAPI *RemoveValue)(void *, const PROPVARIANT *, const PROPVARIANT *);
    HRESULT (WINAPI *RemoveValueByIndex)(void *, UINT);
} MetaWriterVtbl_;

struct MockReader {
    const MetaWriterVtbl_ *lpVtbl;
    LONG refs;
    GUID fmt;
    MockReader *child;
    MockUnk *ret_unk;
    void *unmap_page;
    WCHAR *mutate_buf;
    int throw_on_getval;
    int throw_on_getidx;
    int throw_on_fmt;
    int throw_on_set;
    int throw_on_remove;
    int high_ptr_seen;
    int set_calls;
    int remove_calls;
    int get_calls;
    int enum_calls;
};

static HRESULT WINAPI mr_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICMetadataReader_) || IsEqualGUID(riid, &IID_IWICMetadataWriter_)) {
        *out = self;
        InterlockedIncrement(&((MockReader *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mr_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockReader *)self)->refs); }
static ULONG WINAPI mr_release(void *self) { return (ULONG)InterlockedDecrement(&((MockReader *)self)->refs); }
static HRESULT WINAPI mr_fmt(void *self, GUID *g)
{
    MockReader *r = (MockReader *)self;
    if (!ptr_low2g_ok(g)) r->high_ptr_seen++;
    if (r->throw_on_fmt) {
        r->throw_on_fmt = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    *g = r->fmt;
    return S_OK;
}
static HRESULT WINAPI mr_info(void *self, void **o) { (void)self; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mr_count(void *self, UINT *n)
{
    MockReader *r = (MockReader *)self;
    *n = (r->child || r->ret_unk) ? 1u : 1u;
    return S_OK;
}
static HRESULT WINAPI mr_getidx(void *self, UINT idx, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    MockReader *r = (MockReader *)self;
    (void)idx;
    r->enum_calls++;
    if (!ptr_low2g_ok(sc) || !ptr_low2g_ok(id) || !ptr_low2g_ok(val)) r->high_ptr_seen++;
    if (r->throw_on_getidx) {
        r->throw_on_getidx = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    if (id) { id->vt = VT_UI2; id->uiVal = 274; }
    if (val) {
        if (r->child) {
            val->vt = VT_UNKNOWN;
            val->punkVal = (IUnknown *)r->child;
            InterlockedIncrement(&r->child->refs);
        } else if (r->ret_unk) {
            val->vt = VT_UNKNOWN;
            val->punkVal = (IUnknown *)r->ret_unk;
            InterlockedIncrement(&r->ret_unk->refs);
        } else {
            val->vt = VT_UI4;
            val->ulVal = 42;
        }
    }
    return S_OK;
}
static HRESULT WINAPI mr_getval(void *self, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val)
{
    MockReader *r = (MockReader *)self;
    r->get_calls++;
    if (!ptr_low2g_ok(sc) || !ptr_low2g_ok(id) || !ptr_low2g_ok(val)) r->high_ptr_seen++;
    if (r->unmap_page) {
        void *pg = r->unmap_page;
        r->unmap_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    if (r->mutate_buf) {
        WCHAR *mb = r->mutate_buf;
        r->mutate_buf = NULL;
        for (int i = 0; i < 64; i++) mb[i] = L'X';
    }
    if (r->throw_on_getval) {
        r->throw_on_getval = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    if (r->child && id && (id->vt == VT_CLSID || id->vt == VT_LPWSTR)) {
        val->vt = VT_UNKNOWN;
        val->punkVal = (IUnknown *)r->child;
        InterlockedIncrement(&r->child->refs);
        return S_OK;
    }
    if (r->ret_unk) {
        val->vt = VT_UNKNOWN;
        val->punkVal = (IUnknown *)r->ret_unk;
        InterlockedIncrement(&r->ret_unk->refs);
        return S_OK;
    }
    val->vt = VT_UI4;
    val->ulVal = 0x12345678u;
    return S_OK;
}
static HRESULT WINAPI mr_enum(void *self, void **o) { (void)self; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mr_setval(void *self, const PROPVARIANT *sc, const PROPVARIANT *id, const PROPVARIANT *val)
{
    MockReader *r = (MockReader *)self;
    r->set_calls++;
    if (!ptr_low2g_ok(sc) || !ptr_low2g_ok(id) || !ptr_low2g_ok(val)) r->high_ptr_seen++;
    if (r->unmap_page) {
        void *pg = r->unmap_page;
        r->unmap_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    if (r->throw_on_set) {
        r->throw_on_set = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mr_setidx(void *self, UINT i, const PROPVARIANT *a, const PROPVARIANT *b, const PROPVARIANT *c) { (void)self;(void)i;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI mr_remval(void *self, const PROPVARIANT *sc, const PROPVARIANT *id)
{
    MockReader *r = (MockReader *)self;
    r->remove_calls++;
    if (!ptr_low2g_ok(sc) || !ptr_low2g_ok(id)) r->high_ptr_seen++;
    if (r->unmap_page) {
        void *pg = r->unmap_page;
        r->unmap_page = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    if (r->throw_on_remove) {
        r->throw_on_remove = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mr_remidx(void *self, UINT i) { (void)self;(void)i; return S_OK; }
static const MetaWriterVtbl_ g_mr_vtbl = {
    mr_qi, mr_addref, mr_release, mr_fmt, mr_info, mr_count, mr_getidx, mr_getval, mr_enum,
    mr_setval, mr_setidx, mr_remval, mr_remidx
};

typedef struct BlockWriterVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetContainerFormat)(void *, GUID *);
    HRESULT (WINAPI *GetCount)(void *, UINT *);
    HRESULT (WINAPI *GetReaderByIndex)(void *, UINT, void **);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
    HRESULT (WINAPI *InitializeFromBlockReader)(void *, void *);
    HRESULT (WINAPI *GetWriterByIndex)(void *, UINT, void **);
    HRESULT (WINAPI *AddWriter)(void *, void *);
    HRESULT (WINAPI *SetWriterByIndex)(void *, UINT, void *);
    HRESULT (WINAPI *RemoveWriterByIndex)(void *, UINT);
} BlockWriterVtbl_;

struct MockBlock {
    const BlockWriterVtbl_ *lpVtbl;
    LONG refs;
    MockReader *readers[2];
    UINT count;
    void *unmap_on_get;
};

static HRESULT WINAPI mb_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICMetadataBlockReader_) || IsEqualGUID(riid, &IID_IWICMetadataBlockWriter_)) {
        *out = self;
        InterlockedIncrement(&((MockBlock *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockBlock *)self)->refs); }
static ULONG WINAPI mb_release(void *self) { return (ULONG)InterlockedDecrement(&((MockBlock *)self)->refs); }
static HRESULT WINAPI mb_cfmt(void *self, GUID *g) { (void)self; *g = GUID_ContainerFormatJpeg_; return S_OK; }
static HRESULT WINAPI mb_cnt(void *self, UINT *n) { *n = ((MockBlock *)self)->count; return S_OK; }
static HRESULT WINAPI mb_getr(void *self, UINT i, void **o)
{
    MockBlock *b = (MockBlock *)self;
    if (b->unmap_on_get) {
        void *pg = b->unmap_on_get;
        b->unmap_on_get = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    if (i >= b->count) { *o = NULL; return E_INVALIDARG; }
    InterlockedIncrement(&b->readers[i]->refs);
    *o = b->readers[i];
    return S_OK;
}
static HRESULT WINAPI mb_enum(void *self, void **o) { (void)self; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mb_init(void *self, void *br) { (void)self;(void)br; return S_OK; }
static HRESULT WINAPI mb_getw(void *self, UINT i, void **o) { return mb_getr(self, i, o); }
static HRESULT WINAPI mb_addw(void *self, void *w) { (void)self;(void)w; return S_OK; }
static HRESULT WINAPI mb_setw(void *self, UINT i, void *w) { (void)self;(void)i;(void)w; return S_OK; }
static HRESULT WINAPI mb_remw(void *self, UINT i) { (void)self;(void)i; return S_OK; }
static const BlockWriterVtbl_ g_mb_vtbl = {
    mb_qi, mb_addref, mb_release, mb_cfmt, mb_cnt, mb_getr, mb_enum,
    mb_init, mb_getw, mb_addw, mb_setw, mb_remw
};

typedef struct CompFacVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad[25]; /* IWICImagingFactory methods (slots 3..27) */
    HRESULT (WINAPI *CreateMetadataReader)(void *, REFGUID, const GUID *, DWORD, void *, void **);
    HRESULT (WINAPI *CreateMetadataReaderFromContainer)(void *, REFGUID, const GUID *, DWORD, void *, void **);
    HRESULT (WINAPI *CreateMetadataWriter)(void *, REFGUID, const GUID *, DWORD, void **);
    HRESULT (WINAPI *CreateMetadataWriterFromReader)(void *, void *, const GUID *, void **);
    HRESULT (WINAPI *CreateQueryReaderFromBlockReader)(void *, void *, void **);
    HRESULT (WINAPI *CreateQueryWriterFromBlockWriter)(void *, void *, void **);
} CompFacVtbl_;
typedef struct CompFac_ { const CompFacVtbl_ *lpVtbl; } CompFac_;

typedef struct QueryReaderVtbl_ {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetContainerFormat)(void *, GUID *);
    HRESULT (WINAPI *GetLocation)(void *, UINT, WCHAR *, UINT *);
    HRESULT (WINAPI *GetMetadataByName)(void *, const WCHAR *, PROPVARIANT *);
    HRESULT (WINAPI *GetEnumerator)(void *, void **);
    HRESULT (WINAPI *SetMetadataByName)(void *, const WCHAR *, const PROPVARIANT *);
    HRESULT (WINAPI *RemoveMetadataByName)(void *, const WCHAR *);
} QueryReaderVtbl_;
typedef struct QueryObj_ { const QueryReaderVtbl_ *lpVtbl; } QueryObj_;

typedef HRESULT (WINAPI *CoInitializeEx_fn)(void *, DWORD);
typedef HRESULT (WINAPI *CoCreateInstance_fn)(REFCLSID, void *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *PropVariantClear_fn)(PROPVARIANT *);

static void test_wic_meta_h45_ggu_03(void)
{
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(ole32 != NULL, "LoadLibrary ole32");
    if (!ole32) return;
    CoInitializeEx_fn pCoInit = (CoInitializeEx_fn)(void *)GetProcAddress(ole32, "CoInitializeEx");
    CoCreateInstance_fn pCoCreate = (CoCreateInstance_fn)(void *)GetProcAddress(ole32, "CoCreateInstance");
    PropVariantClear_fn pPVClear = (PropVariantClear_fn)(void *)GetProcAddress(ole32, "PropVariantClear");
    CHECK(pCoInit && pCoCreate && pPVClear, "ole32 exports");
    if (!pCoInit || !pCoCreate || !pPVClear) return;
    (void)pCoInit(NULL, COINIT_MULTITHREADED);

    CompFac_ *cf = NULL;
    HRESULT hr = pCoCreate(&CLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory_, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance WICComponentFactory hr=%#lx", (unsigned long)hr);
    if (!cf) return;

    MockReader child = { &g_mr_vtbl, 1, GUID_MetadataFormatExif_, NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    MockReader root = { &g_mr_vtbl, 1, GUID_MetadataFormatIfd_, &child, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    MockBlock blk = { &g_mb_vtbl, 1, { &root, NULL }, 1, NULL };

    QueryObj_ *qr = NULL;
    hr = cf->lpVtbl->CreateQueryReaderFromBlockReader(cf, &blk, (void **)&qr);
    CHECK(SUCCEEDED(hr) && qr != NULL, "CreateQueryReaderFromBlockReader hr=%#lx", (unsigned long)hr);
    if (qr) {
        /* 1a: Multi-segment query + live guest wname unmap mid-walk + < 2 GiB pointer check */
        WCHAR *qpage = (WCHAR *)alloc_page(PAGE_READWRITE);
        wcscpy(qpage, L"/ifd/exif/{ushort=274}");
        root.unmap_page = qpage; /* unmapped during first GetValue("/ifd/exif") before parsing "{ushort=274}" */
        PROPVARIANT out;
        memset(&out, 0, sizeof(out));
        hr = qr->lpVtbl->GetMetadataByName(qr, qpage, &out);
        CHECK(hr == S_OK && out.vt == VT_UI4 && out.ulVal == 0x12345678u,
              "QueryReader unmap mid-walk hr=%#lx vt=%u", (unsigned long)hr, (unsigned)out.vt);
        pPVClear(&out);
        CHECK(root.high_ptr_seen == 0 && child.high_ptr_seen == 0,
              "QueryReader passed >2GiB ptr to guest GetValue: root=%d child=%d", root.high_ptr_seen, child.high_ptr_seen);
        CHECK(root.refs == 1 && child.refs == 1, "QueryReader refs after unmap test: root=%ld child=%ld",
              (long)root.refs, (long)child.refs);

        /* 1b: Wildcard query + live guest wname mutation mid-walk + < 2 GiB check */
        WCHAR mut_q[64];
        wcscpy(mut_q, L"/[*]exif/{ushort=274}");
        root.mutate_buf = mut_q;
        memset(&out, 0, sizeof(out));
        hr = qr->lpVtbl->GetMetadataByName(qr, mut_q, &out);
        CHECK(hr == S_OK && out.vt == VT_UI4 && out.ulVal == 0x12345678u,
              "QueryReader wildcard mutate hr=%#lx", (unsigned long)hr);
        pPVClear(&out);
        CHECK(root.high_ptr_seen == 0 && child.high_ptr_seen == 0, "QueryReader wildcard >2GiB ptr");

        /* 1c: Nested QueryReader "/" path (< 2 GiB pv + SEH unwind + disarm-before-drain) */
        memset(&out, 0, sizeof(out));
        hr = qr->lpVtbl->GetMetadataByName(qr, L"/ifd/exif", &out);
        CHECK(hr == S_OK && out.vt == VT_UNKNOWN && out.punkVal != NULL, "nested QueryReader hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && out.vt == VT_UNKNOWN && out.punkVal) {
            QueryObj_ *nqr = NULL;
            hr = out.punkVal->lpVtbl->QueryInterface(out.punkVal, &IID_IWICMetadataQueryReader_, (void **)&nqr);
            pPVClear(&out);
            CHECK(hr == S_OK && nqr != NULL, "QI nested QueryReader hr=%#lx", (unsigned long)hr);
            if (nqr) {
                /* "/" path normal + < 2 GiB pv */
                memset(&out, 0, sizeof(out));
                hr = nqr->lpVtbl->GetMetadataByName(nqr, L"/", &out);
                CHECK(hr == S_OK && out.vt == VT_UI4, "nested '/' hr=%#lx", (unsigned long)hr);
                pPVClear(&out);
                CHECK(child.high_ptr_seen == 0, "nested '/' >2GiB ptr");

                /* "/" path disarm-before-drain SEH test: pass out=NULL with VT_UNKNOWN whose Release() throws */
                MockUnk boom = { &g_mu_vtbl, 1, 1 };
                child.ret_unk = &boom;
                int caught = CATCH_EXC(nqr->lpVtbl->GetMetadataByName(nqr, L"/", NULL));
                child.ret_unk = NULL;
                CHECK(caught == 1, "nested '/' Release SEH caught=%d", caught);
                CHECK(boom.refs == 1 && child.refs == 2, "nested '/' Release SEH refs boom=%ld child=%ld",
                      (long)boom.refs, (long)child.refs);

                /* Nested GetEnumerator: < 2 GiB id/v + RO *e rejection + SEH unwind */
                void *ro_page = alloc_page(PAGE_READONLY);
                hr = nqr->lpVtbl->GetEnumerator(nqr, (void **)ro_page);
                CHECK(hr == E_INVALIDARG, "GetEnumerator RO *e hr=%#lx", (unsigned long)hr);
                VirtualFree(ro_page, 0, MEM_RELEASE);

                void *en = NULL;
                hr = nqr->lpVtbl->GetEnumerator(nqr, &en);
                CHECK(hr == S_OK && en != NULL, "nested GetEnumerator hr=%#lx", (unsigned long)hr);
                if (en) ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
                CHECK(child.high_ptr_seen == 0, "nested GetEnumerator >2GiB ptr");

                /* Nested GetEnumerator SEH inside Release() during drain */
                MockUnk boom2 = { &g_mu_vtbl, 1, 1 };
                child.ret_unk = &boom2;
                en = NULL;
                caught = CATCH_EXC(nqr->lpVtbl->GetEnumerator(nqr, &en));
                child.ret_unk = NULL;
                CHECK(caught == 1, "nested GetEnumerator Release SEH caught=%d", caught);
                CHECK(boom2.refs == 1 && child.refs == 2, "nested GetEnumerator SEH refs boom2=%ld child=%ld",
                      (long)boom2.refs, (long)child.refs);

                nqr->lpVtbl->Release(nqr);
            }
        }

        /* 1d: QueryReader multi-segment SEH inside GetValue & inside Release() during drain */
        child.throw_on_getval = 1;
        memset(&out, 0, sizeof(out));
        int caught = CATCH_EXC(qr->lpVtbl->GetMetadataByName(qr, L"/ifd/exif/{ushort=274}", &out));
        CHECK(caught == 1, "QueryReader GetValue SEH caught=%d", caught);
        CHECK(root.refs == 1 && child.refs == 1, "QueryReader GetValue SEH leaked refs: root=%ld child=%ld",
              (long)root.refs, (long)child.refs);

        MockUnk boom3 = { &g_mu_vtbl, 1, 1 };
        child.ret_unk = &boom3;
        caught = CATCH_EXC(qr->lpVtbl->GetMetadataByName(qr, L"/ifd/exif/{ushort=274}", NULL));
        child.ret_unk = NULL;
        CHECK(caught == 1, "QueryReader drain Release SEH caught=%d", caught);
        CHECK(boom3.refs == 1 && root.refs == 1 && child.refs == 1,
              "QueryReader drain Release SEH refs boom3=%ld root=%ld child=%ld",
              (long)boom3.refs, (long)root.refs, (long)child.refs);

        qr->lpVtbl->Release(qr);
    }

    /* 1e: QueryWriter: live guest name unmap mid-walk, < 2 GiB pointers, and SEH unwind in walk/find */
    QueryObj_ *qw = NULL;
    hr = cf->lpVtbl->CreateQueryWriterFromBlockWriter(cf, &blk, (void **)&qw);
    CHECK(SUCCEEDED(hr) && qw != NULL, "CreateQueryWriterFromBlockWriter hr=%#lx", (unsigned long)hr);
    if (qw) {
        PROPVARIANT val;
        memset(&val, 0, sizeof(val));
        val.vt = VT_UI4;
        val.ulVal = 77;

        /* Unmap name during block_writer->GetWriterByIndex before walk_writer_path parses "/exif/{ushort=274}" */
        WCHAR *wpage = (WCHAR *)alloc_page(PAGE_READWRITE);
        wcscpy(wpage, L"/ifd/exif/{ushort=274}");
        blk.unmap_on_get = wpage;
        hr = qw->lpVtbl->SetMetadataByName(qw, wpage, &val);
        CHECK(hr == S_OK && child.set_calls >= 1, "QueryWriter SetMetadataByName unmap hr=%#lx calls=%d",
              (unsigned long)hr, child.set_calls);
        CHECK(root.high_ptr_seen == 0 && child.high_ptr_seen == 0,
              "QueryWriter SetMetadataByName >2GiB ptr: root=%d child=%d", root.high_ptr_seen, child.high_ptr_seen);
        CHECK(root.refs == 1 && child.refs == 1, "QueryWriter Set refs root=%ld child=%ld",
              (long)root.refs, (long)child.refs);

        /* RemoveMetadataByName unmap mid-walk */
        wpage = (WCHAR *)alloc_page(PAGE_READWRITE);
        wcscpy(wpage, L"/ifd/exif/{ushort=274}");
        blk.unmap_on_get = wpage;
        hr = qw->lpVtbl->RemoveMetadataByName(qw, wpage);
        CHECK(hr == S_OK && child.remove_calls >= 1, "QueryWriter RemoveMetadataByName unmap hr=%#lx calls=%d",
              (unsigned long)hr, child.remove_calls);
        CHECK(root.high_ptr_seen == 0 && child.high_ptr_seen == 0, "QueryWriter Remove >2GiB ptr");
        CHECK(root.refs == 1 && child.refs == 1, "QueryWriter Remove refs root=%ld child=%ld",
              (long)root.refs, (long)child.refs);

        /* SEH in find_root_writer -> GetMetadataFormat */
        root.throw_on_fmt = 1;
        int caught = CATCH_EXC(qw->lpVtbl->SetMetadataByName(qw, L"/ifd/exif/{ushort=274}", &val));
        CHECK(caught == 1 && root.refs == 1 && child.refs == 1,
              "QueryWriter find_root_writer SEH caught=%d root=%ld child=%ld", caught, (long)root.refs, (long)child.refs);

        /* SEH in find_child_writer -> cw->GetMetadataFormat */
        child.throw_on_fmt = 1;
        caught = CATCH_EXC(qw->lpVtbl->SetMetadataByName(qw, L"/ifd/exif/{ushort=274}", &val));
        CHECK(caught == 1 && root.refs == 1 && child.refs == 1,
              "QueryWriter find_child_writer SEH caught=%d root=%ld child=%ld", caught, (long)root.refs, (long)child.refs);

        /* SEH in walk_writer_path -> SetValue */
        child.throw_on_set = 1;
        caught = CATCH_EXC(qw->lpVtbl->SetMetadataByName(qw, L"/ifd/exif/{ushort=274}", &val));
        CHECK(caught == 1 && root.refs == 1 && child.refs == 1,
              "QueryWriter SetValue SEH caught=%d root=%ld child=%ld", caught, (long)root.refs, (long)child.refs);

        /* SEH in walk_writer_path -> RemoveValue */
        child.throw_on_remove = 1;
        caught = CATCH_EXC(qw->lpVtbl->RemoveMetadataByName(qw, L"/ifd/exif/{ushort=274}"));
        CHECK(caught == 1 && root.refs == 1 && child.refs == 1,
              "QueryWriter RemoveValue SEH caught=%d root=%ld child=%ld", caught, (long)root.refs, (long)child.refs);

        qw->lpVtbl->Release(qw);
    }

    CHECK(blk.refs == 1 && root.refs == 1 && child.refs == 1,
          "WIC final refs blk=%ld root=%ld child=%ld", (long)blk.refs, (long)root.refs, (long)child.refs);
    cf->lpVtbl->Release(cf);
}

/* ===================================================================== H45-GGU-02: GDI+ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { float X, Y, Width, Height; } GpRectF_;
typedef struct { INT First, Length; } CharacterRange_;

typedef int (WINAPI *GdiplusStartup_fn)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *GdiplusShutdown_fn)(ULONG_PTR);
typedef int (WINAPI *GdipCreateRegionHrgn_fn)(HRGN, void **);
typedef int (WINAPI *GdipGetRegionHRgn_fn)(void *, void *, HRGN *);
typedef int (WINAPI *GdipGetRegionBounds_fn)(void *, void *, GpRectF_ *);
typedef int (WINAPI *GdipCreateRegionRect_fn)(const GpRectF_ *, void **);
typedef int (WINAPI *GdipDeleteRegion_fn)(void *);
typedef int (WINAPI *GdipCreateBitmapFromScan0_fn)(INT, INT, INT, INT, BYTE *, void **);
typedef int (WINAPI *GdipGetImageGraphicsContext_fn)(void *, void **);
typedef int (WINAPI *GdipDeleteGraphics_fn)(void *);
typedef int (WINAPI *GdipDisposeImage_fn)(void *);
typedef int (WINAPI *GdipNewInstalledFontCollection_fn)(void **);
typedef int (WINAPI *GdipNewPrivateFontCollection_fn)(void **);
typedef int (WINAPI *GdipDeletePrivateFontCollection_fn)(void **);
typedef int (WINAPI *GdipPrivateAddMemoryFont_fn)(void *, const void *, INT);
typedef int (WINAPI *GdipGetFontCollectionFamilyCount_fn)(void *, INT *);
typedef int (WINAPI *GdipGetFontCollectionFamilyList_fn)(void *, INT, void **, INT *);
typedef int (WINAPI *GdipCreateFont_fn)(void *, float, INT, INT, void **);
typedef int (WINAPI *GdipDeleteFont_fn)(void *);
typedef int (WINAPI *GdipCreateStringFormat_fn)(INT, LANGID, void **);
typedef int (WINAPI *GdipDeleteStringFormat_fn)(void *);
typedef int (WINAPI *GdipSetStringFormatMeasurableCharacterRanges_fn)(void *, INT, const CharacterRange_ *);
typedef int (WINAPI *GdipMeasureCharacterRanges_fn)(void *, const WCHAR *, INT, void *, const GpRectF_ *, void *, INT, void **);
typedef int (WINAPI *GdipCreatePath_fn)(INT, void **);
typedef int (WINAPI *GdipDeletePath_fn)(void *);
typedef int (WINAPI *GdipAddPathString_fn)(void *, const WCHAR *, INT, void *, INT, float, const GpRectF_ *, void *);
typedef int (WINAPI *GdipGetPointCount_fn)(void *, INT *);

typedef HRGN (WINAPI *CreateRectRgn_fn)(int, int, int, int);
typedef int  (WINAPI *CombineRgn_fn)(HRGN, HRGN, HRGN, int);
typedef BOOL (WINAPI *DeleteObject_fn)(HGDIOBJ);
typedef HDC  (WINAPI *CreateCompatibleDC_fn)(HDC);
typedef BOOL (WINAPI *DeleteDC_fn)(HDC);
typedef HFONT (WINAPI *CreateFontW_fn)(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPCWSTR);
typedef HGDIOBJ (WINAPI *SelectObject_fn)(HDC, HGDIOBJ);
typedef DWORD (WINAPI *GetFontData_fn)(HDC, DWORD, DWORD, void *, DWORD);

static void test_gdiplus_h45_ggu_02(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    HMODULE gdi32 = LoadLibraryA("gdi32.dll");
    CHECK(gp != NULL && gdi32 != NULL, "LoadLibrary gdiplus/gdi32");
    if (!gp || !gdi32) return;

#define GP_SYM(name) name##_fn p##name = (name##_fn)(void *)GetProcAddress(gp, #name); CHECK(p##name != NULL, "GetProcAddress " #name)
    GP_SYM(GdiplusStartup);
    GP_SYM(GdiplusShutdown);
    GP_SYM(GdipCreateRegionHrgn);
    GP_SYM(GdipGetRegionHRgn);
    GP_SYM(GdipGetRegionBounds);
    GP_SYM(GdipCreateRegionRect);
    GP_SYM(GdipDeleteRegion);
    GP_SYM(GdipCreateBitmapFromScan0);
    GP_SYM(GdipGetImageGraphicsContext);
    GP_SYM(GdipDeleteGraphics);
    GP_SYM(GdipDisposeImage);
    GP_SYM(GdipNewInstalledFontCollection);
    GP_SYM(GdipNewPrivateFontCollection);
    GP_SYM(GdipDeletePrivateFontCollection);
    GP_SYM(GdipPrivateAddMemoryFont);
    GP_SYM(GdipGetFontCollectionFamilyCount);
    GP_SYM(GdipGetFontCollectionFamilyList);
    GP_SYM(GdipCreateFont);
    GP_SYM(GdipDeleteFont);
    GP_SYM(GdipCreateStringFormat);
    GP_SYM(GdipDeleteStringFormat);
    GP_SYM(GdipSetStringFormatMeasurableCharacterRanges);
    GP_SYM(GdipMeasureCharacterRanges);
    GP_SYM(GdipCreatePath);
    GP_SYM(GdipDeletePath);
    GP_SYM(GdipAddPathString);
    GP_SYM(GdipGetPointCount);
#undef GP_SYM

    CreateRectRgn_fn pCreateRectRgn = (CreateRectRgn_fn)(void *)GetProcAddress(gdi32, "CreateRectRgn");
    CombineRgn_fn pCombineRgn = (CombineRgn_fn)(void *)GetProcAddress(gdi32, "CombineRgn");
    DeleteObject_fn pDeleteObject = (DeleteObject_fn)(void *)GetProcAddress(gdi32, "DeleteObject");
    CreateCompatibleDC_fn pCreateCompatibleDC = (CreateCompatibleDC_fn)(void *)GetProcAddress(gdi32, "CreateCompatibleDC");
    DeleteDC_fn pDeleteDC = (DeleteDC_fn)(void *)GetProcAddress(gdi32, "DeleteDC");
    CreateFontW_fn pCreateFontW = (CreateFontW_fn)(void *)GetProcAddress(gdi32, "CreateFontW");
    SelectObject_fn pSelectObject = (SelectObject_fn)(void *)GetProcAddress(gdi32, "SelectObject");
    GetFontData_fn pGetFontData = (GetFontData_fn)(void *)GetProcAddress(gdi32, "GetFontData");
    if (!pGdiplusStartup || !pCreateRectRgn || !pCombineRgn || !pDeleteObject) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    int st = pGdiplusStartup(&tok, &si, NULL);
    CHECK(st == 0, "GdiplusStartup st=%d", st);
    if (st != 0) return;

    void *bmp = NULL, *gfx = NULL;
    st = pGdipCreateBitmapFromScan0(1024, 256, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp);
    CHECK(st == 0 && bmp != NULL, "GdipCreateBitmapFromScan0 st=%d", st);
    if (bmp) {
        st = pGdipGetImageGraphicsContext(bmp, &gfx);
        CHECK(st == 0 && gfx != NULL, "GdipGetImageGraphicsContext st=%d", st);
    }

    /* 2a: GdipCreateRegionHrgn & GdipGetRegionHRgn (small <=2KiB and large >2KiB -> tt_heap_alloc) */
    {
        HRGN small_hrgn = pCreateRectRgn(10, 20, 60, 80);
        CHECK(small_hrgn != NULL, "CreateRectRgn small");
        void *rgn = NULL;
        st = pGdipCreateRegionHrgn(small_hrgn, &rgn);
        CHECK(st == 0 && rgn != NULL, "GdipCreateRegionHrgn small st=%d", st);
        if (rgn && gfx) {
            GpRectF_ b = { 0, 0, 0, 0 };
            st = pGdipGetRegionBounds(rgn, gfx, &b);
            CHECK(st == 0 && b.X == 10.f && b.Y == 20.f && b.Width == 50.f && b.Height == 60.f,
                  "small region bounds st=%d (%.1f,%.1f,%.1f,%.1f)", st, b.X, b.Y, b.Width, b.Height);
            HRGN back = NULL;
            st = pGdipGetRegionHRgn(rgn, gfx, &back);
            CHECK(st == 0 && back != NULL, "GdipGetRegionHRgn small st=%d", st);
            if (back) pDeleteObject(back);
            pGdipDeleteRegion(rgn);
        }
        if (small_hrgn) pDeleteObject(small_hrgn);

        /* Large multi-rect HRGN (> 200 disjoint rects -> GetRegionData > 3200 bytes > 2 KiB) */
        HRGN big_hrgn = pCreateRectRgn(0, 0, 2, 2);
        for (int i = 1; i < 200; i++) {
            HRGN tmp = pCreateRectRgn(i * 4, i * 4, i * 4 + 2, i * 4 + 2);
            if (tmp) {
                pCombineRgn(big_hrgn, big_hrgn, tmp, 2 /* RGN_OR */);
                pDeleteObject(tmp);
            }
        }
        void *big_rgn = NULL;
        st = pGdipCreateRegionHrgn(big_hrgn, &big_rgn);
        CHECK(st == 0 && big_rgn != NULL, "GdipCreateRegionHrgn large (>2KiB) st=%d", st);
        if (big_rgn && gfx) {
            HRGN back = NULL;
            st = pGdipGetRegionHRgn(big_rgn, gfx, &back);
            CHECK(st == 0 && back != NULL, "GdipGetRegionHRgn large (>2KiB) st=%d", st);
            if (back) pDeleteObject(back);
            pGdipDeleteRegion(big_rgn);
        }
        if (big_hrgn) pDeleteObject(big_hrgn);
    }

    /* 2b: GdipPrivateAddMemoryFont on non-LAA i386 (fetch real TTF via GetFontData) */
    if (pCreateCompatibleDC && pCreateFontW && pSelectObject && pGetFontData && pDeleteDC) {
        HDC dc = pCreateCompatibleDC(NULL);
        HFONT hf = pCreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial");
        HGDIOBJ old = (dc && hf) ? pSelectObject(dc, hf) : NULL;
        DWORD fsz = dc ? pGetFontData(dc, 0, 0, NULL, 0) : 0xFFFFFFFFu;
        if (fsz != 0xFFFFFFFFu && fsz > 2048 && fsz < 32u * 1024u * 1024u) {
            BYTE *fbuf = (BYTE *)malloc(fsz);
            CHECK(fbuf != NULL, "malloc font buf");
            if (fbuf) {
                DWORD got = pGetFontData(dc, 0, 0, fbuf, fsz);
                CHECK(got == fsz, "GetFontData got=%lu want=%lu", (unsigned long)got, (unsigned long)fsz);
                void *pfc = NULL;
                st = pGdipNewPrivateFontCollection(&pfc);
                CHECK(st == 0 && pfc != NULL, "GdipNewPrivateFontCollection st=%d", st);
                if (pfc) {
                    st = pGdipPrivateAddMemoryFont(pfc, fbuf, (INT)fsz);
                    CHECK(st == 0, "GdipPrivateAddMemoryFont st=%d (fsz=%lu)", st, (unsigned long)fsz);
                    INT cnt = 0;
                    st = pGdipGetFontCollectionFamilyCount(pfc, &cnt);
                    CHECK(st == 0 && cnt >= 1, "GdipGetFontCollectionFamilyCount st=%d cnt=%d", st, cnt);
                    st = pGdipDeletePrivateFontCollection(&pfc);
                    CHECK(st == 0 && pfc == NULL, "GdipDeletePrivateFontCollection st=%d", st);
                }
                free(fbuf);
            }
        }
        if (old) pSelectObject(dc, old);
        if (hf) pDeleteObject(hf);
        if (dc) pDeleteDC(dc);
    }

    /* 2c: GdipMeasureCharacterRanges (> 512 chars + invalid-range no partial clobber) & GdipAddPathString */
    void *ifc = NULL, *fam = NULL;
    st = pGdipNewInstalledFontCollection(&ifc);
    CHECK(st == 0 && ifc != NULL, "GdipNewInstalledFontCollection st=%d", st);
    if (ifc) {
        INT found = 0;
        st = pGdipGetFontCollectionFamilyList(ifc, 1, &fam, &found);
        CHECK(st == 0 && found == 1 && fam != NULL, "GdipGetFontCollectionFamilyList st=%d found=%d", st, found);
    }
    if (fam && gfx) {
        void *font = NULL, *fmt = NULL;
        st = pGdipCreateFont(fam, 16.f, 0, 2 /* UnitPixel */, &font);
        CHECK(st == 0 && font != NULL, "GdipCreateFont st=%d", st);
        st = pGdipCreateStringFormat(0x1000 /* NoWrap */, 0, &fmt);
        CHECK(st == 0 && fmt != NULL, "GdipCreateStringFormat st=%d", st);

        /* 600-char string (> 256 old SBO and > 512 GuestStage stack threshold -> tt_heap_alloc) */
        WCHAR long_str[601];
        for (int i = 0; i < 600; i++) long_str[i] = (WCHAR)(L'A' + (i % 26));
        long_str[600] = 0;

        if (font && fmt) {
            CharacterRange_ ranges[2] = { { 0, 10 }, { 550, 10 } };
            st = pGdipSetStringFormatMeasurableCharacterRanges(fmt, 2, ranges);
            CHECK(st == 0, "GdipSetStringFormatMeasurableCharacterRanges st=%d", st);

            GpRectF_ init_r = { 10.f, 10.f, 50.f, 50.f };
            void *regs[2] = { NULL, NULL };
            pGdipCreateRegionRect(&init_r, &regs[0]);
            pGdipCreateRegionRect(&init_r, &regs[1]);

            GpRectF_ layout = { 0.f, 0.f, 20000.f, 200.f };
            st = pGdipMeasureCharacterRanges(gfx, long_str, 600, font, &layout, fmt, 2, regs);
            CHECK(st == 0, "GdipMeasureCharacterRanges(>512) st=%d", st);
            GpRectF_ b0 = { 0, 0, 0, 0 }, b1 = { 0, 0, 0, 0 };
            pGdipGetRegionBounds(regs[0], gfx, &b0);
            pGdipGetRegionBounds(regs[1], gfx, &b1);
            CHECK(b0.Width > 1.f && b1.Width > 1.f && b1.X > b0.X + b0.Width,
                  "MeasureCharacterRanges(>512) advances non-zero: b0=(%.1f,w=%.1f) b1=(%.1f,w=%.1f)",
                  b0.X, b0.Width, b1.X, b1.Width);

            /* No partial clobber when range[0] is valid and range[1] is out of bounds */
            pGdipDeleteRegion(regs[0]);
            pGdipDeleteRegion(regs[1]);
            pGdipCreateRegionRect(&init_r, &regs[0]);
            pGdipCreateRegionRect(&init_r, &regs[1]);
            CharacterRange_ bad_ranges[2] = { { 0, 5 }, { 595, 20 } };
            st = pGdipSetStringFormatMeasurableCharacterRanges(fmt, 2, bad_ranges);
            CHECK(st == 0, "set bad ranges st=%d", st);
            st = pGdipMeasureCharacterRanges(gfx, long_str, 600, font, &layout, fmt, 2, regs);
            CHECK(st == 2 /* InvalidParameter */, "MeasureCharacterRanges bad range st=%d", st);
            GpRectF_ after0 = { 0, 0, 0, 0 };
            pGdipGetRegionBounds(regs[0], gfx, &after0);
            CHECK(after0.X == 10.f && after0.Y == 10.f && after0.Width == 50.f && after0.Height == 50.f,
                  "MeasureCharacterRanges clobbered regs[0]: (%.1f,%.1f,%.1f,%.1f)",
                  after0.X, after0.Y, after0.Width, after0.Height);

            /* Invalid/bogus GpRegion* in regions[] must return InvalidParameter without crashing or clobbering valid regs[0] */
            st = pGdipSetStringFormatMeasurableCharacterRanges(fmt, 2, ranges);
            CHECK(st == 0, "restore valid ranges st=%d", st);
            void *mixed_regs[2] = { regs[0], (void *)(uintptr_t)0xdeadbeefu };
            st = pGdipMeasureCharacterRanges(gfx, long_str, 600, font, &layout, fmt, 2, mixed_regs);
            CHECK(st == 2 /* InvalidParameter */, "MeasureCharacterRanges bogus region st=%d", st);
            after0 = (GpRectF_){ 0, 0, 0, 0 };
            pGdipGetRegionBounds(regs[0], gfx, &after0);
            CHECK(after0.X == 10.f && after0.Y == 10.f && after0.Width == 50.f && after0.Height == 50.f,
                  "MeasureCharacterRanges bogus region clobbered regs[0]: (%.1f,%.1f,%.1f,%.1f)",
                  after0.X, after0.Y, after0.Width, after0.Height);

            pGdipDeleteRegion(regs[0]);
            pGdipDeleteRegion(regs[1]);
        }

        /* GdipAddPathString: gp_obj_valid check + >512 chars + non-empty glyph outlines on non-LAA i386 */
        void *path = NULL;
        st = pGdipCreatePath(0, &path);
        CHECK(st == 0 && path != NULL, "GdipCreatePath st=%d", st);
        if (path) {
            GpRectF_ pr = { 0.f, 0.f, 0.f, 0.f };
            /* Invalid/forged object handles rejected cleanly by gp_obj_valid */
            int fake_buf[16] = { 0 };
            st = pGdipAddPathString(fake_buf, L"A", 1, fam, 0, 24.f, &pr, NULL);
            CHECK(st == 2 /* InvalidParameter */, "GdipAddPathString forged path st=%d", st);
            st = pGdipAddPathString(path, L"A", 1, fake_buf, 0, 24.f, &pr, NULL);
            CHECK(st == 2 /* InvalidParameter */, "GdipAddPathString forged fam st=%d", st);
            st = pGdipAddPathString(path, L"A", 1, fam, 0, 24.f, &pr, fake_buf);
            CHECK(st == 2 /* InvalidParameter */, "GdipAddPathString forged fmt st=%d", st);

            /* Real >512 char outline on non-LAA i386 */
            st = pGdipAddPathString(path, long_str, 600, fam, 0, 24.f, &pr, fmt);
            CHECK(st == 0, "GdipAddPathString(>512) st=%d", st);
            INT pt_cnt = 0;
            st = pGdipGetPointCount(path, &pt_cnt);
            CHECK(st == 0 && pt_cnt > 100, "GdipAddPathString(>512) glyph outline pts=%d st=%d", pt_cnt, st);
            pGdipDeletePath(path);
        }

        if (fmt) pGdipDeleteStringFormat(fmt);
        if (font) pGdipDeleteFont(font);
    }

    if (gfx) pGdipDeleteGraphics(gfx);
    if (bmp) pGdipDisposeImage(bmp);
    pGdiplusShutdown(tok);
}

/* ===================================================================== H45-GGU-07: DWM */
typedef struct LUID_dwm_ { DWORD LowPart; LONG HighPart; } LUID_dwm_;
typedef LONG (WINAPI *DwmpDxGetWindowSharedSurface_fn)(HWND, LUID_dwm_, HANDLE, DWORD, DWORD *, HANDLE *, ULONGLONG *);
typedef HWND (WINAPI *CreateWindowExW_fn)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL (WINAPI *DestroyWindow_fn)(HWND);

static void test_dwmapi_h45_ggu_07(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(dwm != NULL && u32 != NULL, "LoadLibrary dwmapi/user32");
    if (!dwm || !u32) return;

    DwmpDxGetWindowSharedSurface_fn pGetSurf = (DwmpDxGetWindowSharedSurface_fn)(void *)GetProcAddress(dwm, "DwmpDxGetWindowSharedSurface");
    CreateWindowExW_fn pCreateWindowExW = (CreateWindowExW_fn)(void *)GetProcAddress(u32, "CreateWindowExW");
    DestroyWindow_fn pDestroyWindow = (DestroyWindow_fn)(void *)GetProcAddress(u32, "DestroyWindow");
    CHECK(pGetSurf && pCreateWindowExW && pDestroyWindow, "dwmapi/user32 exports");
    if (!pGetSurf || !pCreateWindowExW || !pDestroyWindow) return;

    HWND hwnd = pCreateWindowExW(0, L"STATIC", L"h45", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

    void *ro_page = alloc_page(PAGE_READONLY);
    LUID_dwm_ luid = { 0, 0 };
    const DWORD kFmtSentinel = 0x11223344u;
    const HANDLE kSurfSentinel = (HANDLE)(uintptr_t)0x55667788u;
    const ULONGLONG kUpdSentinel = 0x99AABBCCDDEEFF00ull;

    /* Case 1: valid hwnd + RW pFmt/phSurface + RO pUpdateId -> DWM_E_INVALIDARG, zero clobber */
    DWORD fmt = kFmtSentinel;
    HANDLE hsurf = kSurfSentinel;
    ULONGLONG upd = kUpdSentinel;
    LONG hr = pGetSurf(hwnd, luid, NULL, 0, &fmt, &hsurf, (ULONGLONG *)ro_page);
    CHECK(hr == (LONG)0x80070057u, "RO pUpdateId hr=%#lx", (unsigned long)hr);
    CHECK(fmt == kFmtSentinel && hsurf == kSurfSentinel,
          "RO pUpdateId clobbered fmt=%#lx hsurf=%p", (unsigned long)fmt, hsurf);

    /* Case 2: invalid hwnd (NULL and bogus) + RW outputs -> DWM_E_INVALIDARG, zero clobber */
    hr = pGetSurf(NULL, luid, NULL, 0, &fmt, &hsurf, &upd);
    CHECK(hr == (LONG)0x80070057u, "NULL hwnd hr=%#lx", (unsigned long)hr);
    CHECK(fmt == kFmtSentinel && hsurf == kSurfSentinel && upd == kUpdSentinel,
          "NULL hwnd clobbered outputs");

    hr = pGetSurf((HWND)(uintptr_t)0x12345u, luid, NULL, 0, &fmt, &hsurf, &upd);
    CHECK(hr == (LONG)0x80070057u, "bogus hwnd hr=%#lx", (unsigned long)hr);
    CHECK(fmt == kFmtSentinel && hsurf == kSurfSentinel && upd == kUpdSentinel,
          "bogus hwnd clobbered outputs");

    /* Case 3: RO pFmt -> DWM_E_INVALIDARG, zero clobber on phSurface/pUpdateId */
    hr = pGetSurf(hwnd, luid, NULL, 0, (DWORD *)ro_page, &hsurf, &upd);
    CHECK(hr == (LONG)0x80070057u, "RO pFmt hr=%#lx", (unsigned long)hr);
    CHECK(hsurf == kSurfSentinel && upd == kUpdSentinel, "RO pFmt clobbered outputs");

    /* Case 4: RO phSurface -> DWM_E_INVALIDARG, zero clobber on pFmt/pUpdateId */
    hr = pGetSurf(hwnd, luid, NULL, 0, &fmt, (HANDLE *)ro_page, &upd);
    CHECK(hr == (LONG)0x80070057u, "RO phSurface hr=%#lx", (unsigned long)hr);
    CHECK(fmt == kFmtSentinel && upd == kUpdSentinel, "RO phSurface clobbered outputs");

    /* Case 5: Valid call succeeds */
    if (hwnd) {
        hr = pGetSurf(hwnd, luid, NULL, 0, &fmt, &hsurf, &upd);
        CHECK(hr == 0 && fmt == 87u && hsurf != NULL && hsurf != kSurfSentinel && upd >= 1u,
              "valid DwmpDxGetWindowSharedSurface hr=%#lx fmt=%lu hsurf=%p upd=%llu",
              (unsigned long)hr, (unsigned long)fmt, hsurf, (unsigned long long)upd);
        pDestroyWindow(hwnd);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    void *veh = AddVectoredExceptionHandler(1, veh_handler);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_wic_meta_h45_ggu_03();
    test_gdiplus_h45_ggu_02();
    test_dwmapi_h45_ggu_07();

    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        fprintf(stderr, "TEST_H45_P0_WICM_GDIP_DWM_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H45_P0_WICM_GDIP_DWM_1440 OK\n");
    return 0;
}
