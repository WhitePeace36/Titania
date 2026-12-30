/*
 * Dual-arch regression test for Bug Hunt 48 P1 COM/SEH unwind wave (H48-COM-01..07):
 *   1. H48-COM-01 (d3dcompiler.cpp, dsound_ds.cpp, msxml.cpp):
 *      Chained-SEH re-arming drainers: D3DPreprocess ID3DInclude::Close loop,
 *      DirectSoundEnumerateW EnumState IMallocSpy drain, MSXML XSLT ext args drain.
 *   2. H48-COM-02 (comsvcs.cpp):
 *      ServiceActivityObj::cleanup_async_item & SynchronousCall SEH cleanup.
 *   3. H48-COM-04 (msxml.cpp):
 *      free_var_box_safe frees heap VARIANT wrapper before guest VariantClear.
 *   4. H48-COM-05 (shell32_pidl.cpp):
 *      SHGetIDListFromObject guards freshly-acquired IPersistFolder2 across
 *      IFolderView::Release() SEH unwind.
 *   5. H48-COM-06 (com_runtime.cpp, wic_meta.cpp, comsvcs.cpp):
 *      Chained-SEH re-arming destructors: BindCtx (~BindCtx + ReleaseBoundObjects),
 *      StringEnum (IMallocSpy), WIC QueryReader (block_reader + blocks[]),
 *      and ServiceActivityObj::destroy.
 *   6. H48-COM-07 (box_vec.h, p2_web_mshtml_classes.cpp):
 *      Box<LoadState, LoadState::drop> & probed make_com_ref during
 *      HTMLDocument IPersistMoniker::Load when IMoniker::Release raises SEH.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <urlmon.h>
#include <shobjidl.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- Chained-SEH VEH + setjmp/longjmp harness (x86_64 + i386) ---- */
#define EXC_H48_1 0xE0480001u
#define EXC_H48_2 0xE0480002u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h48_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXC_H48_1 && code != EXC_H48_2) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_seh_hits);
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    InterlockedExchange(&g_seh_hits, 0); \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Generic throwing IUnknown mock ---- */
typedef struct ThrowUnk ThrowUnk;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ThrowUnk *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ThrowUnk *);
    ULONG   (WINAPI *Release)(ThrowUnk *);
} ThrowUnkVtbl;

struct ThrowUnk {
    const ThrowUnkVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_on_rel;
};

static HRESULT WINAPI tu_qi(ThrowUnk *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_addref(ThrowUnk *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI tu_release(ThrowUnk *self)
{
    InterlockedIncrement(&self->rel_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->raise_on_rel)
        RaiseException(self->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static const ThrowUnkVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

static void tu_init(ThrowUnk *u, DWORD raise_code)
{
    u->lpVtbl = &g_tu_vtbl;
    u->refs = 1;
    u->rel_calls = 0;
    u->raise_on_rel = raise_code;
}

/* =========================================================================
 * 1. H48-COM-06: BindCtx (~BindCtx & ReleaseBoundObjects) chained-SEH drain
 * ========================================================================= */
static void test_com06_bindctx_chained_seh(void)
{
    /* (a) ~BindCtx: 3 bound objects + 2 object params, ALL raising SEH on Release() */
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx failed hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !bc) return;

    ThrowUnk b[3], p[2];
    for (int i = 0; i < 3; i++) {
        tu_init(&b[i], EXC_H48_1);
        hr = IBindCtx_RegisterObjectBound(bc, (IUnknown *)&b[i]);
        CHECK(SUCCEEDED(hr), "RegisterObjectBound[%d] hr=0x%lx", i, (unsigned long)hr);
    }
    const WCHAR *keys[2] = { L"H48_Key0", L"H48_Key1" };
    for (int i = 0; i < 2; i++) {
        tu_init(&p[i], EXC_H48_2);
        hr = IBindCtx_RegisterObjectParam(bc, (LPOLESTR)keys[i], (IUnknown *)&p[i]);
        CHECK(SUCCEEDED(hr), "RegisterObjectParam[%d] hr=0x%lx", i, (unsigned long)hr);
    }

    int caught = 0;
    RUN_CATCH(caught, { IBindCtx_Release(bc); });
    CHECK(caught == 1, "BindCtx::Release expected SEH caught=%d", caught);
    for (int i = 0; i < 3; i++)
        CHECK(b[i].rel_calls == 1 && b[i].refs == 1,
              "BindCtx bound[%d] leaked: rel_calls=%ld refs=%ld",
              i, (long)b[i].rel_calls, (long)b[i].refs);
    for (int i = 0; i < 2; i++)
        CHECK(p[i].rel_calls == 1 && p[i].refs == 1,
              "BindCtx param[%d] leaked: rel_calls=%ld refs=%ld",
              i, (long)p[i].rel_calls, (long)p[i].refs);

    /* (b) BindCtx::ReleaseBoundObjects: 3 bound objects ALL raising SEH on Release() */
    bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx(2) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && bc) {
        for (int i = 0; i < 3; i++) {
            tu_init(&b[i], EXC_H48_1);
            IBindCtx_RegisterObjectBound(bc, (IUnknown *)&b[i]);
        }
        RUN_CATCH(caught, { IBindCtx_ReleaseBoundObjects(bc); });
        CHECK(caught == 1, "ReleaseBoundObjects expected SEH caught=%d", caught);
        for (int i = 0; i < 3; i++)
            CHECK(b[i].rel_calls == 1 && b[i].refs == 1,
                  "ReleaseBoundObjects[%d] leaked: rel_calls=%ld refs=%ld",
                  i, (long)b[i].rel_calls, (long)b[i].refs);
        IBindCtx_Release(bc);
    }
}

/* =========================================================================
 * 2. H48-COM-06: WIC QueryReader chained-SEH drain (block_reader + blocks[])
 * ========================================================================= */
typedef struct MockWicReader MockWicReader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockWicReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockWicReader *);
    ULONG   (WINAPI *Release)(MockWicReader *);
    HRESULT (WINAPI *GetMetadataFormat)(MockWicReader *, GUID *);
    HRESULT (WINAPI *GetMetadataHandlerInfo)(MockWicReader *, void **);
    HRESULT (WINAPI *GetCount)(MockWicReader *, UINT *);
    HRESULT (WINAPI *GetValueByIndex)(MockWicReader *, UINT, PROPVARIANT *, PROPVARIANT *, PROPVARIANT *);
    HRESULT (WINAPI *GetValue)(MockWicReader *, const PROPVARIANT *, const PROPVARIANT *, PROPVARIANT *);
    HRESULT (WINAPI *GetEnumerator)(MockWicReader *, void **);
} MockWicReaderVtbl;

struct MockWicReader {
    const MockWicReaderVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_on_rel;
};

static HRESULT WINAPI mwr_qi(MockWicReader *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwr_addref(MockWicReader *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mwr_release(MockWicReader *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_rel) RaiseException(s->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mwr_fmt(MockWicReader *s, GUID *g) { (void)s; if (!g) return E_INVALIDARG; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI mwr_info(MockWicReader *s, void **o) { (void)s; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mwr_cnt(MockWicReader *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mwr_val_idx(MockWicReader *s, UINT i, PROPVARIANT *a, PROPVARIANT *b, PROPVARIANT *c) { (void)s;(void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mwr_val(MockWicReader *s, const PROPVARIANT *a, const PROPVARIANT *b, PROPVARIANT *c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mwr_enum(MockWicReader *s, void **o) { (void)s;(void)o; return E_NOTIMPL; }
static const MockWicReaderVtbl g_mwr_vtbl = {
    mwr_qi, mwr_addref, mwr_release, mwr_fmt, mwr_info, mwr_cnt, mwr_val_idx, mwr_val, mwr_enum
};

typedef struct MockWicBlockReader MockWicBlockReader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockWicBlockReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockWicBlockReader *);
    ULONG   (WINAPI *Release)(MockWicBlockReader *);
    HRESULT (WINAPI *GetContainerFormat)(MockWicBlockReader *, GUID *);
    HRESULT (WINAPI *GetCount)(MockWicBlockReader *, UINT *);
    HRESULT (WINAPI *GetReaderByIndex)(MockWicBlockReader *, UINT, void **);
    HRESULT (WINAPI *GetEnumerator)(MockWicBlockReader *, void **);
} MockWicBlockReaderVtbl;

struct MockWicBlockReader {
    const MockWicBlockReaderVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_on_rel;
    MockWicReader *readers[3];
};

static HRESULT WINAPI mwbr_qi(MockWicBlockReader *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwbr_addref(MockWicBlockReader *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mwbr_release(MockWicBlockReader *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_rel) RaiseException(s->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mwbr_cfmt(MockWicBlockReader *s, GUID *g) { (void)s; if (!g) return E_INVALIDARG; *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT WINAPI mwbr_cnt(MockWicBlockReader *s, UINT *n) { (void)s; if (n) *n = 3; return S_OK; }
static HRESULT WINAPI mwbr_get(MockWicBlockReader *s, UINT i, void **out)
{
    if (!out || i >= 3) return E_INVALIDARG;
    InterlockedIncrement(&s->readers[i]->refs);
    *out = s->readers[i];
    return S_OK;
}
static HRESULT WINAPI mwbr_enum(MockWicBlockReader *s, void **o) { (void)s;(void)o; return E_NOTIMPL; }
static const MockWicBlockReaderVtbl g_mwbr_vtbl = {
    mwbr_qi, mwbr_addref, mwbr_release, mwbr_cfmt, mwbr_cnt, mwbr_get, mwbr_enum
};

/* Minimal IWICComponentFactory vtable layout (slot 29 = CreateQueryReaderFromBlockReader) */
static const GUID CLSID_WICImagingFactory_loc =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICComponentFactory_loc =
    { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };

typedef HRESULT (WINAPI *fn_create_qr_from_br)(IUnknown *self, void *br, IWICMetadataQueryReader **out);

static void test_com06_wic_query_reader_chained_seh(void)
{
    IUnknown *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_loc, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICComponentFactory_loc, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance(WICComponentFactory) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !cf) return;

    MockWicReader r[3];
    for (int i = 0; i < 3; i++) {
        r[i].lpVtbl = &g_mwr_vtbl;
        r[i].refs = 1;
        r[i].rel_calls = 0;
        r[i].raise_on_rel = EXC_H48_2;
    }
    MockWicBlockReader br;
    br.lpVtbl = &g_mwbr_vtbl;
    br.refs = 1;
    br.rel_calls = 0;
    br.raise_on_rel = EXC_H48_1;
    for (int i = 0; i < 3; i++) br.readers[i] = &r[i];

    void **vt = *(void ***)cf;
    /* IWICImagingFactory has 28 methods (0..27); IWICComponentFactory adds CreateMetadataReader (28),
     * CreateMetadataReaderFromContainer (29), CreateMetadataWriter (30), CreateMetadataWriterFromReader (31),
     * CreateQueryReaderFromBlockReader (32) — wait: verify exact slot! */
    /* Actually IWICImagingFactory = IUnknown(3) + 25 = 28 slots (0..27).
     * IWICComponentFactory:
     *   28: CreateMetadataReader
     *   29: CreateMetadataReaderFromContainer
     *   30: CreateMetadataWriter
     *   31: CreateMetadataWriterFromReader
     *   32: CreateQueryReaderFromBlockReader
     */
    fn_create_qr_from_br create_qr = (fn_create_qr_from_br)vt[32];
    IWICMetadataQueryReader *qr = NULL;
    hr = create_qr(cf, &br, &qr);
    CHECK(SUCCEEDED(hr) && qr != NULL, "CreateQueryReaderFromBlockReader hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && qr) {
        int caught = 0;
        RUN_CATCH(caught, { IUnknown_Release((IUnknown *)qr); });
        CHECK(caught == 1, "QueryReader::Release expected SEH caught=%d", caught);
        CHECK(br.rel_calls == 1 && br.refs == 1,
              "QueryReader block_reader leaked: rel_calls=%ld refs=%ld",
              (long)br.rel_calls, (long)br.refs);
    }
    IUnknown_Release(cf);
}

/* =========================================================================
 * 3. H48-COM-05: shell32_pidl SHGetIDListFromObject guards fpf across fv->Release() SEH
 * ========================================================================= */
static const GUID IID_IFolderView_loc =
    { 0xcde725b0, 0xccc9, 0x4519, { 0x91, 0x7e, 0x32, 0x5d, 0x72, 0xfa, 0xb4, 0xce } };
static const GUID IID_IPersistFolder2_loc =
    { 0x1ac3d9f0, 0x175c, 0x11d1, { 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f } };

typedef struct MockPF2 MockPF2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockPF2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockPF2 *);
    ULONG   (WINAPI *Release)(MockPF2 *);
    HRESULT (WINAPI *GetClassID)(MockPF2 *, CLSID *);
    HRESULT (WINAPI *Initialize)(MockPF2 *, const void *);
    HRESULT (WINAPI *GetCurFolder)(MockPF2 *, void **);
} MockPF2Vtbl;

struct MockPF2 {
    const MockPF2Vtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
};
static HRESULT WINAPI pf2_qi(MockPF2 *s, REFIID r, void **o) { (void)s;(void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pf2_addref(MockPF2 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pf2_release(MockPF2 *s) { InterlockedIncrement(&s->rel_calls); return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI pf2_clsid(MockPF2 *s, CLSID *c) { (void)s;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI pf2_init(MockPF2 *s, const void *p) { (void)s;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI pf2_getcur(MockPF2 *s, void **p) { (void)s; if (p) *p = NULL; return E_FAIL; }
static const MockPF2Vtbl g_pf2_vtbl = { pf2_qi, pf2_addref, pf2_release, pf2_clsid, pf2_init, pf2_getcur };

typedef struct MockFV MockFV;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockFV *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockFV *);
    ULONG   (WINAPI *Release)(MockFV *);
    HRESULT (WINAPI *GetCurrentViewMode)(MockFV *, UINT *);
    HRESULT (WINAPI *SetCurrentViewMode)(MockFV *, UINT);
    HRESULT (WINAPI *GetFolder)(MockFV *, REFIID, void **);
} MockFVVtbl;

struct MockFV {
    const MockFVVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    MockPF2 *pf2;
};
static HRESULT WINAPI fv_qi(MockFV *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IFolderView_loc)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fv_addref(MockFV *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fv_release(MockFV *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    RaiseException(EXC_H48_1, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI fv_getmode(MockFV *s, UINT *m) { (void)s;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI fv_setmode(MockFV *s, UINT m) { (void)s;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI fv_getfolder(MockFV *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IPersistFolder2_loc)) {
        InterlockedIncrement(&s->pf2->refs);
        *out = s->pf2;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static const MockFVVtbl g_fv_vtbl = { fv_qi, fv_addref, fv_release, fv_getmode, fv_setmode, fv_getfolder };

static void test_com05_shell32_pidl_seh(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibraryA(shell32.dll) failed");
    if (!sh) return;
    typedef HRESULT (WINAPI *fn_shget)(IUnknown *, void **);
    fn_shget pSHGet = (fn_shget)GetProcAddress(sh, "SHGetIDListFromObject");
    CHECK(pSHGet != NULL, "GetProcAddress(SHGetIDListFromObject) failed");
    if (!pSHGet) return;

    MockPF2 pf2 = { &g_pf2_vtbl, 1, 0 };
    MockFV fv = { &g_fv_vtbl, 1, 0, &pf2 };
    void *pidl = NULL;
    int caught = 0;
    RUN_CATCH(caught, { pSHGet((IUnknown *)&fv, &pidl); });
    CHECK(caught == 1, "SHGetIDListFromObject expected SEH from fv->Release() caught=%d", caught);
    CHECK(fv.rel_calls == 1 && fv.refs == 1, "fv rel_calls=%ld refs=%ld", (long)fv.rel_calls, (long)fv.refs);
    CHECK(pf2.rel_calls == 1 && pf2.refs == 1,
          "H48-COM-05 fpf leaked across fv->Release() SEH: rel_calls=%ld refs=%ld",
          (long)pf2.rel_calls, (long)pf2.refs);
}

/* =========================================================================
 * 4. H48-COM-06 + H48-COM-02: comsvcs CoCreateActivity & ServiceActivityObj
 * ========================================================================= */
static const GUID IID_IServiceActivity_loc =
    { 0x67532e0c, 0x9e2f, 0x4450, { 0xa3, 0x54, 0x03, 0x56, 0x33, 0x94, 0x4e, 0x17 } };
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SynchronousCall)(void *, void *);
    HRESULT (WINAPI *AsynchronousCall)(void *, void *);
    HRESULT (WINAPI *BindToCurrentThread)(void *);
    HRESULT (WINAPI *UnbindFromThread)(void *);
} IServiceActivityVtbl_loc;

typedef struct MockSvcCall MockSvcCall;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockSvcCall *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockSvcCall *);
    ULONG   (WINAPI *Release)(MockSvcCall *);
    HRESULT (WINAPI *OnCall)(MockSvcCall *);
} MockSvcCallVtbl;
struct MockSvcCall {
    const MockSvcCallVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    volatile LONG oncall_calls;
    DWORD raise_on_call;
    DWORD raise_on_rel;
};
static HRESULT WINAPI msc_qi(MockSvcCall *s, REFIID r, void **o) { (void)s;(void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI msc_addref(MockSvcCall *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI msc_release(MockSvcCall *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_rel) RaiseException(s->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI msc_oncall(MockSvcCall *s)
{
    InterlockedIncrement(&s->oncall_calls);
    if (s->raise_on_call) RaiseException(s->raise_on_call, 0, 0, NULL);
    return S_OK;
}
static const MockSvcCallVtbl g_msc_vtbl = { msc_qi, msc_addref, msc_release, msc_oncall };

static void test_com02_com06_comsvcs_seh(void)
{
    HMODULE cs = LoadLibraryA("comsvcs.dll");
    CHECK(cs != NULL, "LoadLibraryA(comsvcs.dll) failed");
    if (!cs) return;
    typedef HRESULT (WINAPI *fn_cca)(IUnknown *, REFIID, void **);
    fn_cca pCoCreateActivity = (fn_cca)GetProcAddress(cs, "CoCreateActivity");
    CHECK(pCoCreateActivity != NULL, "GetProcAddress(CoCreateActivity) failed");
    if (!pCoCreateActivity) return;

    ThrowUnk cfg;
    tu_init(&cfg, 0);
    void *act = NULL;
    HRESULT hr = pCoCreateActivity((IUnknown *)&cfg, &IID_IServiceActivity_loc, &act);
    CHECK(SUCCEEDED(hr) && act != NULL, "CoCreateActivity hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !act) return;

    const IServiceActivityVtbl_loc *avt = *(const IServiceActivityVtbl_loc **)act;

    /* SynchronousCall where OnCall raises SEH -> pop_service_domain runs, cfg stays balanced */
    MockSvcCall sc = { &g_msc_vtbl, 1, 0, 0, EXC_H48_2, 0 };
    int caught = 0;
    cfg.raise_on_rel = 0; /* don't throw during pop_service_domain of SyncCall */
    RUN_CATCH(caught, { avt->SynchronousCall(act, &sc); });
    CHECK(caught == 1 && sc.oncall_calls == 1,
          "SynchronousCall SEH caught=%d oncall=%ld", caught, (long)sc.oncall_calls);

    /* Now release ServiceActivityObj with throwing cfg->Release() (H48-COM-06) */
    cfg.raise_on_rel = EXC_H48_1;
    LONG rels_before = cfg.rel_calls;
    RUN_CATCH(caught, { avt->Release(act); });
    CHECK(caught == 1, "ServiceActivityObj::Release expected SEH caught=%d", caught);
    CHECK(cfg.rel_calls == rels_before + 1 && cfg.refs == 1,
          "ServiceActivityObj cfg release: calls=%ld (before=%ld) refs=%ld",
          (long)cfg.rel_calls, (long)rels_before, (long)cfg.refs);
}

/* =========================================================================
 * 5. H48-COM-01: d3dcompiler D3DPreprocess ID3DInclude chained-SEH drain
 * ========================================================================= */
typedef struct MockD3DInc MockD3DInc;
typedef struct {
    HRESULT (WINAPI *Open)(MockD3DInc *, int, const char *, const void *, const void **, UINT *);
    HRESULT (WINAPI *Close)(MockD3DInc *, const void *);
} MockD3DIncVtbl;

struct MockD3DInc {
    const MockD3DIncVtbl *lpVtbl;
    volatile LONG open_calls;
    volatile LONG close_calls;
};

static const char g_inc_a[] = "#include \"b.hlsl\"\n";
static const char g_inc_b[] = "#include \"c.hlsl\"\n";

static HRESULT WINAPI d3di_open(MockD3DInc *s, int type, const char *name, const void *parent, const void **data, UINT *bytes)
{
    (void)type; (void)parent;
    LONG n = InterlockedIncrement(&s->open_calls);
    if (name && strcmp(name, "a.hlsl") == 0) {
        *data = g_inc_a;
        *bytes = (UINT)(sizeof(g_inc_a) - 1);
        return S_OK;
    }
    if (name && strcmp(name, "b.hlsl") == 0) {
        *data = g_inc_b;
        *bytes = (UINT)(sizeof(g_inc_b) - 1);
        return S_OK;
    }
    (void)n;
    /* 3rd include ("c.hlsl"): raise SEH while both a.hlsl and b.hlsl are open! */
    RaiseException(EXC_H48_1, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI d3di_close(MockD3DInc *s, const void *data)
{
    (void)data;
    InterlockedIncrement(&s->close_calls);
    /* Raise chained SEH on every Close() to verify guest_inc_unwind re-arms! */
    RaiseException(EXC_H48_2, 0, 0, NULL);
    return S_OK;
}
static const MockD3DIncVtbl g_d3di_vtbl = { d3di_open, d3di_close };

static void test_com01_d3dcompiler_inc_chained_seh(void)
{
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    if (!d3dc) return;
    typedef HRESULT (WINAPI *fn_pre)(const void *, SIZE_T, const char *, const void *, void *, void **, void **);
    fn_pre pPre = (fn_pre)GetProcAddress(d3dc, "D3DPreprocess");
    CHECK(pPre != NULL, "GetProcAddress(D3DPreprocess) failed");
    if (!pPre) return;

    const char src[] = "#include \"a.hlsl\"\nint x = 1;\n";
    MockD3DInc inc = { &g_d3di_vtbl, 0, 0 };
    void *out_blob = NULL, *err_blob = NULL;
    int caught = 0;
    HRESULT hr = S_OK;
    RUN_CATCH(caught, { hr = pPre(src, sizeof(src) - 1, "main.hlsl", NULL, &inc, &out_blob, &err_blob); });
    if (out_blob) IUnknown_Release((IUnknown *)out_blob);
    if (err_blob) IUnknown_Release((IUnknown *)err_blob);
    if (!caught && hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) {
        /* libvkd3d-utils not installed on host: skip gracefully */
        return;
    }
    CHECK(caught == 1, "D3DPreprocess expected SEH caught=%d hr=0x%lx", caught, (unsigned long)hr);
    CHECK(inc.open_calls == 3, "D3DPreprocess open_calls=%ld expected 3", (long)inc.open_calls);
    CHECK(inc.close_calls == 2,
          "H48-COM-01 guest_inc_unwind chained-SEH leaked Close(): close_calls=%ld expected 2",
          (long)inc.close_calls);
}

/* =========================================================================
 * 6. H48-COM-01 & H48-COM-06: IMallocSpy chained SEH on StringEnum & DirectSoundEnumerateW
 * ========================================================================= */
typedef struct MockSpy MockSpy;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockSpy *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockSpy *);
    ULONG   (WINAPI *Release)(MockSpy *);
    SIZE_T  (WINAPI *PreAlloc)(MockSpy *, SIZE_T);
    void *  (WINAPI *PostAlloc)(MockSpy *, void *);
    void *  (WINAPI *PreFree)(MockSpy *, void *, BOOL);
    void    (WINAPI *PostFree)(MockSpy *, BOOL);
    SIZE_T  (WINAPI *PreRealloc)(MockSpy *, void *, SIZE_T, void **, BOOL);
    void *  (WINAPI *PostRealloc)(MockSpy *, void *, BOOL);
    void *  (WINAPI *PreGetSize)(MockSpy *, void *, BOOL);
    SIZE_T  (WINAPI *PostGetSize)(MockSpy *, SIZE_T, BOOL);
    void *  (WINAPI *PreDidAlloc)(MockSpy *, void *, BOOL);
    int     (WINAPI *PostDidAlloc)(MockSpy *, void *, BOOL, int);
    void    (WINAPI *PreHeapMinimize)(MockSpy *);
    void    (WINAPI *PostHeapMinimize)(MockSpy *);
} MockSpyVtbl;

struct MockSpy {
    const MockSpyVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG active;
    volatile LONG free_calls;
    DWORD raise_on_free;
};

static const GUID IID_IMallocSpy_loc =
    { 0x0000001d, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static HRESULT WINAPI spy_qi(MockSpy *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy_loc)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(MockSpy *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI spy_release(MockSpy *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static SIZE_T WINAPI spy_prealloc(MockSpy *s, SIZE_T n) { (void)s; return n; }
static void *WINAPI spy_postalloc(MockSpy *s, void *p) { (void)s; return p; }
static void *WINAPI spy_prefree(MockSpy *s, void *p, BOOL f)
{
    (void)f;
    if (p && InterlockedCompareExchange(&s->active, 0, 0)) {
        InterlockedIncrement(&s->free_calls);
        if (s->raise_on_free) RaiseException(s->raise_on_free, 0, 0, NULL);
    }
    return p;
}
static void WINAPI spy_postfree(MockSpy *s, BOOL f) { (void)s; (void)f; }
static SIZE_T WINAPI spy_prerealloc(MockSpy *s, void *p, SIZE_T n, void **o, BOOL f) { (void)s;(void)f; *o = p; return n; }
static void *WINAPI spy_postrealloc(MockSpy *s, void *p, BOOL f) { (void)s;(void)f; return p; }
static void *WINAPI spy_pregetsize(MockSpy *s, void *p, BOOL f) { (void)s;(void)f; return p; }
static SIZE_T WINAPI spy_postgetsize(MockSpy *s, SIZE_T n, BOOL f) { (void)s;(void)f; return n; }
static void *WINAPI spy_predid(MockSpy *s, void *p, BOOL f) { (void)s;(void)f; return p; }
static int WINAPI spy_postdid(MockSpy *s, void *p, BOOL f, int r) { (void)s;(void)p;(void)f; return r; }
static void WINAPI spy_premin(MockSpy *s) { (void)s; }
static void WINAPI spy_postmin(MockSpy *s) { (void)s; }
static const MockSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_prealloc, spy_postalloc, spy_prefree, spy_postfree,
    spy_prerealloc, spy_postrealloc, spy_pregetsize, spy_postgetsize,
    spy_predid, spy_postdid, spy_premin, spy_postmin
};

static void test_com06_moniker_enum_chained_seh(void)
{
    /* Use CreateGenericComposite -> IMoniker::Enum to create MonikerEnum holding 2 throwing IMonikers */
    /* Implemented below after MockMoniker definition */
}

/* =========================================================================
 * 7. H48-COM-07: p2_web_mshtml_classes Box<LoadState, LoadState::drop> & make_com_ref
 * ========================================================================= */
static const GUID CLSID_HTMLDocument_loc =
    { 0x25336920, 0x03f9, 0x11cf, { 0x8f, 0xd0, 0x00, 0xaa, 0x00, 0x68, 0x6f, 0x13 } };
static const GUID IID_IPersistMoniker_loc =
    { 0x79eac9c9, 0xbaf9, 0x11ce, { 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b } };

typedef struct MockMoniker MockMoniker;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockMoniker *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockMoniker *);
    ULONG   (WINAPI *Release)(MockMoniker *);
    HRESULT (WINAPI *GetClassID)(MockMoniker *, CLSID *);
    HRESULT (WINAPI *IsDirty)(MockMoniker *);
    HRESULT (WINAPI *Load)(MockMoniker *, IStream *);
    HRESULT (WINAPI *Save)(MockMoniker *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(MockMoniker *, ULARGE_INTEGER *);
    HRESULT (WINAPI *BindToObject)(MockMoniker *, IBindCtx *, IMoniker *, REFIID, void **);
    HRESULT (WINAPI *BindToStorage)(MockMoniker *, IBindCtx *, IMoniker *, REFIID, void **);
    HRESULT (WINAPI *Reduce)(MockMoniker *, IBindCtx *, DWORD, IMoniker **, IMoniker **);
    HRESULT (WINAPI *ComposeWith)(MockMoniker *, IMoniker *, BOOL, IMoniker **);
    HRESULT (WINAPI *Enum)(MockMoniker *, BOOL, IEnumMoniker **);
    HRESULT (WINAPI *IsEqual)(MockMoniker *, IMoniker *);
    HRESULT (WINAPI *Hash)(MockMoniker *, DWORD *);
    HRESULT (WINAPI *IsRunning)(MockMoniker *, IBindCtx *, IMoniker *, IMoniker *);
    HRESULT (WINAPI *GetTimeOfLastChange)(MockMoniker *, IBindCtx *, IMoniker *, FILETIME *);
    HRESULT (WINAPI *Inverse)(MockMoniker *, IMoniker **);
    HRESULT (WINAPI *CommonPrefixWith)(MockMoniker *, IMoniker *, IMoniker **);
    HRESULT (WINAPI *RelativePathTo)(MockMoniker *, IMoniker *, IMoniker **);
    HRESULT (WINAPI *GetDisplayName)(MockMoniker *, IBindCtx *, IMoniker *, LPOLESTR *);
    HRESULT (WINAPI *ParseDisplayName)(MockMoniker *, IBindCtx *, IMoniker *, LPOLESTR, ULONG *, IMoniker **);
    HRESULT (WINAPI *IsSystemMoniker)(MockMoniker *, DWORD *);
} MockMonikerVtbl;

struct MockMoniker {
    const MockMonikerVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG rel_calls;
    DWORD raise_on_rel;
    DWORD raise_on_bind_storage;
    const WCHAR *disp_url;
};

static HRESULT WINAPI mm_qi(MockMoniker *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mm_addref(MockMoniker *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mm_release(MockMoniker *s)
{
    InterlockedIncrement(&s->rel_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (s->raise_on_rel) RaiseException(s->raise_on_rel, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mm_clsid(MockMoniker *s, CLSID *c)
{
    (void)s;
    if (!c) return E_POINTER;
    *c = CLSID_HTMLDocument_loc;
    return S_OK;
}
static HRESULT WINAPI mm_dirty(MockMoniker *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI mm_load(MockMoniker *s, IStream *st) { (void)s;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mm_save(MockMoniker *s, IStream *st, BOOL c) { (void)s;(void)st;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI mm_sz(MockMoniker *s, ULARGE_INTEGER *u) { (void)s;(void)u; return E_NOTIMPL; }
static HRESULT WINAPI mm_bto(MockMoniker *s, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)s;(void)b;(void)l;(void)r; if(o)*o=NULL; return E_NOTIMPL; }
static HRESULT WINAPI mm_bts(MockMoniker *s, IBindCtx *b, IMoniker *l, REFIID r, void **o)
{
    (void)b;(void)l;(void)r; if (o) *o = NULL;
    if (s->raise_on_bind_storage) RaiseException(s->raise_on_bind_storage, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI mm_red(MockMoniker *s, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o) { (void)s;(void)b;(void)h;(void)l;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mm_cmp(MockMoniker *s, IMoniker *r, BOOL f, IMoniker **o) { (void)s;(void)r;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mm_enm(MockMoniker *s, BOOL f, IEnumMoniker **o) { (void)s;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mm_eq(MockMoniker *s, IMoniker *o) { return (IMoniker *)s == o ? S_OK : S_FALSE; }
static HRESULT WINAPI mm_hsh(MockMoniker *s, DWORD *d) { if (d) *d = (DWORD)(uintptr_t)s; return S_OK; }
static HRESULT WINAPI mm_run(MockMoniker *s, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)s;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT WINAPI mm_tm(MockMoniker *s, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)s;(void)b;(void)l;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mm_inv(MockMoniker *s, IMoniker **o) { (void)s;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mm_cp(MockMoniker *s, IMoniker *o, IMoniker **r) { (void)s;(void)o;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI mm_rp(MockMoniker *s, IMoniker *o, IMoniker **r) { (void)s;(void)o;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI mm_gdn(MockMoniker *s, IBindCtx *b, IMoniker *l, LPOLESTR *out)
{
    (void)b;(void)l;
    if (!out) return E_POINTER;
    const WCHAR *u = s->disp_url ? s->disp_url : L"about:blank";
    size_t bytes = (wcslen(u) + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)CoTaskMemAlloc(bytes);
    if (!p) return E_OUTOFMEMORY;
    memcpy(p, u, bytes);
    *out = p;
    return S_OK;
}
static HRESULT WINAPI mm_pdn(MockMoniker *s, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)s;(void)b;(void)l;(void)d;(void)e;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mm_sys(MockMoniker *s, DWORD *d) { (void)s; if(d)*d=0; return S_FALSE; }
static const MockMonikerVtbl g_mm_vtbl = {
    mm_qi, mm_addref, mm_release, mm_clsid, mm_dirty, mm_load, mm_save, mm_sz,
    mm_bto, mm_bts, mm_red, mm_cmp, mm_enm, mm_eq, mm_hsh, mm_run, mm_tm,
    mm_inv, mm_cp, mm_rp, mm_gdn, mm_pdn, mm_sys
};

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, BOOL, IMoniker *, IBindCtx *, DWORD);
} IPersistMonikerVtbl_loc;

static void test_com07_mshtml_loadstate_seh(void)
{
    /* First verify H48-COM-06 MonikerEnum::destroy chained-SEH drain across 2 throwing IMonikers */
    {
        IRunningObjectTable *rot = NULL;
        HRESULT rhr = GetRunningObjectTable(0, &rot);
        CHECK(SUCCEEDED(rhr) && rot != NULL, "GetRunningObjectTable hr=0x%lx", (unsigned long)rhr);
        if (SUCCEEDED(rhr) && rot) {
            MockMoniker m0 = { &g_mm_vtbl, 1, 0, 0, 0, L"h48://m0" };
            MockMoniker m1 = { &g_mm_vtbl, 1, 0, 0, 0, L"h48://m1" };
            ThrowUnk obj0, obj1;
            tu_init(&obj0, 0);
            tu_init(&obj1, 0);
            DWORD c0 = 0, c1 = 0;
            HRESULT hr0 = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj0, (IMoniker *)&m0, &c0);
            HRESULT hr1 = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj1, (IMoniker *)&m1, &c1);
            CHECK(SUCCEEDED(hr0) && SUCCEEDED(hr1), "ROT::Register hr0=0x%lx hr1=0x%lx",
                  (unsigned long)hr0, (unsigned long)hr1);
            IEnumMoniker *em = NULL;
            HRESULT ehr = IRunningObjectTable_EnumRunning(rot, &em);
            CHECK(SUCCEEDED(ehr) && em != NULL, "ROT::EnumRunning hr=0x%lx", (unsigned long)ehr);
            if (SUCCEEDED(hr0)) IRunningObjectTable_Revoke(rot, c0);
            if (SUCCEEDED(hr1)) IRunningObjectTable_Revoke(rot, c1);
            if (SUCCEEDED(ehr) && em) {
                LONG r0_before = m0.rel_calls, r1_before = m1.rel_calls;
                m0.raise_on_rel = EXC_H48_1;
                m1.raise_on_rel = EXC_H48_2;
                int caught = 0;
                RUN_CATCH(caught, { IEnumMoniker_Release(em); });
                m0.raise_on_rel = 0;
                m1.raise_on_rel = 0;
                CHECK(caught == 1, "MonikerEnum::Release expected SEH caught=%d", caught);
                CHECK(m0.rel_calls == r0_before + 1 && m1.rel_calls == r1_before + 1,
                      "H48-COM-06 MonikerEnum leaked on chained SEH: m0=%ld(+1?) m1=%ld(+1?)",
                      (long)(m0.rel_calls - r0_before), (long)(m1.rel_calls - r1_before));
            }
            IRunningObjectTable_Release(rot);
            CHECK(m0.refs == 1 && m1.refs == 1, "MonikerEnum refs balanced: m0=%ld m1=%ld",
                  (long)m0.refs, (long)m1.refs);
        }
    }

    /* Now verify H48-COM-07 Box<LoadState, LoadState::drop> & make_com_ref safe Release */
    void *pm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument_loc, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IPersistMoniker_loc, &pm);
    CHECK(SUCCEEDED(hr) && pm != NULL, "CoCreateInstance(HTMLDocument, IPersistMoniker) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !pm) return;

    const IPersistMonikerVtbl_loc *pvt = *(const IPersistMonikerVtbl_loc **)pm;
    MockMoniker mk1 = { &g_mm_vtbl, 1, 0, 0, 0, L"about:blank" };
    MockMoniker mk2 = { &g_mm_vtbl, 1, 0, 0, 0, L"about:blank" };
    hr = pvt->Load(pm, TRUE, (IMoniker *)&mk1, NULL, 0);
    CHECK(SUCCEEDED(hr), "IPersistMoniker::Load(1) hr=0x%lx", (unsigned long)hr);
    /* Arm SEH on mk1->Release(): 2nd Load swaps cur_moniker_ and releases mk1 while Box<LoadState> is live! */
    mk1.raise_on_rel = EXC_H48_1;
    int caught = 0;
    RUN_CATCH(caught, { pvt->Load(pm, TRUE, (IMoniker *)&mk2, NULL, 0); });
    mk1.raise_on_rel = 0;
    CHECK(caught == 1, "IPersistMoniker::Load(2) expected SEH from old moniker Release caught=%d", caught);
    CHECK(mk1.rel_calls == 1 && mk1.refs == 1,
          "H48-COM-07 mk1 balance: rel_calls=%ld refs=%ld",
          (long)mk1.rel_calls, (long)mk1.refs);
    /* Releasing HTMLDocument drops cur_moniker_ (mk2) via make_com_ref's com_release_safe deleter */
    mk2.raise_on_rel = EXC_H48_2;
    RUN_CATCH(caught, { pvt->Release(pm); });
    mk2.raise_on_rel = 0;
    CHECK(caught == 1 && mk2.rel_calls == 1 && mk2.refs == 1,
          "H48-COM-07 make_com_ref Release SEH: caught=%d rel_calls=%ld refs=%ld",
          caught, (long)mk2.rel_calls, (long)mk2.refs);
}

/* =========================================================================
 * 8. H48-COM-01 & H48-COM-04: MSXML XSLT extension args & free_var_box_safe SEH
 * ========================================================================= */
static const GUID CLSID_DOMDocument60_loc =
    { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID CLSID_FreeThreadedDOMDocument60_loc =
    { 0x88d96a06, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID CLSID_XSLTemplate60_loc =
    { 0x88d96a08, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };

typedef struct MockExtDisp MockExtDisp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockExtDisp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockExtDisp *);
    ULONG   (WINAPI *Release)(MockExtDisp *);
    HRESULT (WINAPI *GetTypeInfoCount)(MockExtDisp *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(MockExtDisp *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(MockExtDisp *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(MockExtDisp *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} MockExtDispVtbl;

struct MockExtDisp {
    const MockExtDispVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG invoke_calls;
    ThrowUnk *arg_mocks[2];
    ThrowUnk *res_mock;
};

static HRESULT WINAPI med_qi(MockExtDisp *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI med_addref(MockExtDisp *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI med_release(MockExtDisp *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI med_tic(MockExtDisp *s, UINT *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI med_ti(MockExtDisp *s, UINT i, LCID l, ITypeInfo **o) { (void)s;(void)i;(void)l; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI med_ids(MockExtDisp *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{
    (void)s;(void)r;(void)n;(void)l;
    if (c >= 1 && id) id[0] = 42;
    return S_OK;
}
static HRESULT WINAPI med_invoke(MockExtDisp *s, DISPID id, REFIID r, LCID l, WORD f,
                                 DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id;(void)r;(void)l;(void)f;(void)ei;(void)ae;
    InterlockedIncrement(&s->invoke_calls);
    /* Inject 2 throwing VT_UNKNOWNs into dp->rgvarg[0..1] (owned by XsltExtArgsBox)
     * and 1 throwing VT_UNKNOWN into *res (owned by free_var_box_safe), then raise SEH! */
    if (dp && dp->cArgs >= 2 && dp->rgvarg) {
        for (int i = 0; i < 2; i++) {
            VariantClear(&dp->rgvarg[i]);
            dp->rgvarg[i].vt = VT_UNKNOWN;
            InterlockedIncrement(&s->arg_mocks[i]->refs);
            dp->rgvarg[i].punkVal = (IUnknown *)s->arg_mocks[i];
        }
    }
    if (res && s->res_mock) {
        VariantInit(res);
        res->vt = VT_UNKNOWN;
        InterlockedIncrement(&s->res_mock->refs);
        res->punkVal = (IUnknown *)s->res_mock;
    }
    RaiseException(EXC_H48_1, 0, 0, NULL);
    return S_OK;
}
static const MockExtDispVtbl g_med_vtbl = {
    med_qi, med_addref, med_release, med_tic, med_ti, med_ids, med_invoke
};

static const GUID g_guid_null = { 0 };

static HRESULT disp_call_str(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *out)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &g_guid_null, &nm, 1, 0x0409, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { args, NULL, nargs, 0 };
    DISPID putid = DISPID_PROPERTYPUT;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        dp.rgdispidNamedArgs = &putid;
        dp.cNamedArgs = 1;
    }
    return IDispatch_Invoke(d, id, &g_guid_null, 0x0409, flags, &dp, out, NULL, NULL);
}

static void test_com01_com04_msxml_xslt_seh(void)
{
    IDispatch *xml = NULL, *xsl = NULL, *tmpl = NULL, *proc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_loc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&xml);
    if (FAILED(hr) || !xml) return;
    hr = CoCreateInstance(&CLSID_FreeThreadedDOMDocument60_loc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&xsl);
    if (FAILED(hr) || !xsl) { IDispatch_Release(xml); return; }
    hr = CoCreateInstance(&CLSID_XSLTemplate60_loc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&tmpl);
    if (FAILED(hr) || !tmpl) { IDispatch_Release(xsl); IDispatch_Release(xml); return; }

    VARIANT v; VariantInit(&v);
    v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"<root/>");
    VARIANT r; VariantInit(&r);
    disp_call_str(xml, L"loadXML", DISPATCH_METHOD, &v, 1, &r);
    VariantClear(&v); VariantClear(&r);

    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(
        L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform' xmlns:ext='urn:h48'>"
        L"<xsl:template match='/'><xsl:value-of select='ext:boom(\"a\", \"b\")'/></xsl:template>"
        L"</xsl:stylesheet>");
    disp_call_str(xsl, L"loadXML", DISPATCH_METHOD, &v, 1, &r);
    VariantClear(&v); VariantClear(&r);

    v.vt = VT_DISPATCH; v.pdispVal = xsl;
    disp_call_str(tmpl, L"stylesheet", DISPATCH_PROPERTYPUTREF, &v, 1, NULL);

    VariantInit(&r);
    hr = disp_call_str(tmpl, L"createProcessor", DISPATCH_METHOD, NULL, 0, &r);
    if (SUCCEEDED(hr) && r.vt == VT_DISPATCH && r.pdispVal) {
        proc = r.pdispVal;
        r.pdispVal = NULL; r.vt = VT_EMPTY;

        v.vt = VT_DISPATCH; v.pdispVal = xml;
        disp_call_str(proc, L"input", DISPATCH_PROPERTYPUT, &v, 1, NULL);

        ThrowUnk am0, am1, rm;
        tu_init(&am0, EXC_H48_2);
        tu_init(&am1, EXC_H48_2);
        tu_init(&rm, EXC_H48_2);
        MockExtDisp ext = { &g_med_vtbl, 1, 0, { &am0, &am1 }, &rm };

        /* addObject(obj, uri) — DISPPARAMS args are in reverse order! */
        VARIANT add_args[2];
        VariantInit(&add_args[0]); add_args[0].vt = VT_BSTR; add_args[0].bstrVal = SysAllocString(L"urn:h48");
        VariantInit(&add_args[1]); add_args[1].vt = VT_DISPATCH; add_args[1].pdispVal = (IDispatch *)&ext;
        hr = disp_call_str(proc, L"addObject", DISPATCH_METHOD, add_args, 2, NULL);
        SysFreeString(add_args[0].bstrVal);
        CHECK(SUCCEEDED(hr), "IXSLProcessor::addObject hr=0x%lx", (unsigned long)hr);

        int caught = 0;
        RUN_CATCH(caught, { disp_call_str(proc, L"transform", DISPATCH_METHOD, NULL, 0, &r); });
        CHECK(caught == 1 && ext.invoke_calls == 1,
              "MSXML XSLT ext SEH caught=%d invoke_calls=%ld", caught, (long)ext.invoke_calls);
        CHECK(am0.rel_calls == 1 && am0.refs == 1 && am1.rel_calls == 1 && am1.refs == 1,
              "H48-COM-01 xslt_ext_args_free chained-SEH leaked arg: a0=(%ld,%ld) a1=(%ld,%ld)",
              (long)am0.rel_calls, (long)am0.refs, (long)am1.rel_calls, (long)am1.refs);
        CHECK(rm.rel_calls == 1 && rm.refs == 1,
              "H48-COM-04 free_var_box_safe res_mock: rel_calls=%ld refs=%ld",
              (long)rm.rel_calls, (long)rm.refs);

        IDispatch_Release(proc);
    }
    VariantClear(&r);
    IDispatch_Release(tmpl);
    IDispatch_Release(xsl);
    IDispatch_Release(xml);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h48_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_com06_bindctx_chained_seh();
    test_com06_wic_query_reader_chained_seh();
    test_com05_shell32_pidl_seh();
    test_com02_com06_comsvcs_seh();
    test_com01_d3dcompiler_inc_chained_seh();
    test_com06_moniker_enum_chained_seh();
    test_com07_mshtml_loadstate_seh();
    test_com01_com04_msxml_xslt_seh();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H48_P1_COM01_07_SEH_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H48_P1_COM01_07_SEH_1440 OK (%d checks)\n", g_pass);
    return 0;
}
