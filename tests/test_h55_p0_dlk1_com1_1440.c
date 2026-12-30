/*
 * Focused regression tests for Bug Hunt 55 P0 Wave 3:
 *   - H55-DLK-01: at_end=true UnwindUndo pin/state cleanup on TerminateThread:
 *       1. com_runtime: ROT rot_entry::in_use (IsEqual TerminateThread + Revoke release)
 *                       + H55-COM-01 EnumRunning RO *out rollback
 *       2. combase_internal_ext: AggIdHandler::pins (InternalCAggIdSetHandler TerminateThread)
 *       3. wic: ColorTransform::Initialize TerminateThread doesn't brick initializing flag
 *               + H55-COM-02 WicStream chained-SEH destroy
 *       4. ntdll_trace_ext: RTL_TRACE_DATABASE_::Refs TerminateThread mid-HashFunction + Destroy
 *       5. shell32_ui: PropSheetExtArrayImpl::refs TerminateThread mid-AddPages + Destroy releases handler
 *   - H55-COM-01 + H55-COM-02 + H55-COM-03 + H55-AV-05:
 *       6. mfformat: EvrVideoMixer::GetInputStreamAttributes RO *out -> E_POINTER
 *       7. quartz: FilterGraph::FindFilterByName RO *out flipped inside AddRef -> E_POINTER + ref rollback
 *       8. opcservices: OpcRelationship/OpcPart RO *out -> E_POINTER + OpcRelationshipObj chained-SEH destroy
 *       9. mf_ext_asf: StreamConfig::GetMediaType / ContentInfo::GetProfile / GetEncodingConfigurationPropertyStore RO *out -> E_POINTER
 *   - H55-DLK-04: sync.cpp FlsFree fls_wait_runs TerminateThread decrements fls_waits cleanly
 *   - H55-DLK-06: mmio.cpp buffered MMIOM_READ/MMIOM_RENAME SEH unwind drains guest heap & preserves i386 fs:0
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static const DWORD kSehCode = 0xE0551440u;

static LONG CALLBACK h55_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == kSehCode) {
        g_seh_armed = 0;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_rw_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0, 4096);
    return p;
}

static void set_page_ro(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
}

static void set_page_rw(void *p)
{
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE, &oldp);
}

static int call_release_catching_seh(IUnknown *u)
{
    int caught = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        IUnknown_Release(u);
        g_seh_armed = 0;
    } else {
        caught = 1;
    }
    return caught;
}

/* ================================================================
 * 1. H55-DLK-01 + H55-COM-01: com_runtime ROT pin leak & EnumRunning RO out
 * ================================================================ */

typedef struct RotObj {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG destroyed;
} RotObj;

static HRESULT WINAPI rotobj_qi(IUnknown *iface, REFIID riid, void **out)
{
    RotObj *o = (RotObj *)iface;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&o->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rotobj_addref(IUnknown *iface)
{
    RotObj *o = (RotObj *)iface;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI rotobj_release(IUnknown *iface)
{
    RotObj *o = (RotObj *)iface;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) InterlockedExchange(&o->destroyed, 1);
    return (ULONG)r;
}
static const IUnknownVtbl g_rotobj_vtbl = { rotobj_qi, rotobj_addref, rotobj_release };

typedef struct RotMoniker {
    const IMonikerVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG destroyed;
    volatile LONG block_isequal;
    void *flip_ro_on_addref;
    HANDLE ev_entered;
    HANDLE ev_wait;
} RotMoniker;

static HRESULT WINAPI rm_qi(IMoniker *iface, REFIID riid, void **out)
{
    RotMoniker *m = (RotMoniker *)iface;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMoniker)) {
        InterlockedIncrement(&m->refs);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rm_addref(IMoniker *iface)
{
    RotMoniker *m = (RotMoniker *)iface;
    if (m->flip_ro_on_addref) {
        void *pg = m->flip_ro_on_addref;
        m->flip_ro_on_addref = NULL;
        set_page_ro(pg);
    }
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI rm_release(IMoniker *iface)
{
    RotMoniker *m = (RotMoniker *)iface;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 0) InterlockedExchange(&m->destroyed, 1);
    return (ULONG)r;
}
static HRESULT WINAPI rm_getclsid(IMoniker *i, CLSID *c) { (void)i; if (c) memset(c, 0, sizeof(*c)); return E_NOTIMPL; }
static HRESULT WINAPI rm_isdirty(IMoniker *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI rm_load(IMoniker *i, IStream *s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI rm_save(IMoniker *i, IStream *s, BOOL c) { (void)i; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI rm_getsizemax(IMoniker *i, ULARGE_INTEGER *u) { (void)i; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI rm_bindtoobj(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)i;(void)b;(void)l;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI rm_bindtostg(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)i;(void)b;(void)l;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI rm_reduce(IMoniker *i, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **r) { (void)i;(void)b;(void)h;(void)l; if (r) *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rm_compose(IMoniker *i, IMoniker *r, BOOL o, IMoniker **c) { (void)i;(void)r;(void)o;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI rm_enum(IMoniker *i, BOOL f, IEnumMoniker **e) { (void)i;(void)f;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI rm_isequal(IMoniker *iface, IMoniker *other)
{
    RotMoniker *m = (RotMoniker *)iface;
    if (InterlockedCompareExchange(&m->block_isequal, 0, 1) == 1) {
        SetEvent(m->ev_entered);
        WaitForSingleObject(m->ev_wait, 10000);
    }
    return (iface == other) ? S_OK : S_FALSE;
}
static HRESULT WINAPI rm_hash(IMoniker *i, DWORD *h) { (void)i; if (h) *h = 1; return S_OK; }
static HRESULT WINAPI rm_isrunning(IMoniker *i, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)i;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT WINAPI rm_gettime(IMoniker *i, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)i;(void)b;(void)l;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI rm_inverse(IMoniker *i, IMoniker **o) { (void)i;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI rm_common(IMoniker *i, IMoniker *o, IMoniker **r) { (void)i;(void)o;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI rm_relpath(IMoniker *i, IMoniker *o, IMoniker **r) { (void)i;(void)o;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI rm_dispname(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR *o) { (void)i;(void)b;(void)l; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rm_parsedisp(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)i;(void)b;(void)l;(void)d;(void)e;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI rm_issys(IMoniker *i, DWORD *s) { (void)i; if (s) *s = 0; return S_OK; }

static const IMonikerVtbl g_rm_vtbl = {
    rm_qi, rm_addref, rm_release,
    rm_getclsid, rm_isdirty, rm_load, rm_save, rm_getsizemax,
    rm_bindtoobj, rm_bindtostg, rm_reduce, rm_compose, rm_enum,
    rm_isequal, rm_hash, rm_isrunning, rm_gettime, rm_inverse,
    rm_common, rm_relpath, rm_dispname, rm_parsedisp, rm_issys
};

typedef struct RotLookupArgs {
    IRunningObjectTable *rot;
    IMoniker *query_mk;
} RotLookupArgs;

static DWORD WINAPI rot_lookup_thread(LPVOID arg)
{
    RotLookupArgs *a = (RotLookupArgs *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *got = NULL;
    IRunningObjectTable_GetObject(a->rot, a->query_mk, &got);
    if (got) IUnknown_Release(got);
    CoUninitialize();
    return 0;
}

static void test_rot_terminate_and_enum(void)
{
    IRunningObjectTable *rot = NULL;
    HRESULT hr = GetRunningObjectTable(0, &rot);
    CHK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=0x%lx", (unsigned long)hr);
    if (!rot) return;

    RotObj obj = { &g_rotobj_vtbl, 1, 0 };
    RotMoniker mk = { &g_rm_vtbl, 1, 0, 0, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    RotMoniker qmk = { &g_rm_vtbl, 1, 0, 0, NULL, NULL, NULL };

    DWORD cookie = 0;
    hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, (IMoniker *)&mk, &cookie);
    CHK(hr == S_OK && cookie != 0, "ROT::Register hr=0x%lx ck=%lu", (unsigned long)hr, (unsigned long)cookie);

    /* Trigger EnumRunning post-AppCall RO *out rollback (H55-COM-01) */
    void *pg = alloc_rw_page();
    CHK(pg != NULL, "alloc_rw_page");
    if (pg) {
        LONG refs_before = mk.refs;
        mk.flip_ro_on_addref = pg;
        hr = IRunningObjectTable_EnumRunning(rot, (IEnumMoniker **)pg);
        CHK(hr == E_POINTER, "ROT::EnumRunning RO *out expected E_POINTER got 0x%lx", (unsigned long)hr);
        CHK(mk.refs == refs_before, "ROT::EnumRunning RO *out leaked mk ref (%ld != %ld)", (long)mk.refs, (long)refs_before);
        set_page_rw(pg);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* Block worker inside IMoniker::IsEqual (rot_find_cookie pins rot_entry::in_use), then TerminateThread */
    InterlockedExchange(&mk.block_isequal, 1);
    RotLookupArgs la = { rot, (IMoniker *)&qmk };
    HANDLE th = CreateThread(NULL, 0, rot_lookup_thread, &la, 0, NULL);
    CHK(th != NULL, "CreateThread rot_lookup");
    if (th) {
        DWORD wr = WaitForSingleObject(mk.ev_entered, 5000);
        CHK(wr == WAIT_OBJECT_0, "rot IsEqual entered wr=%lu", (unsigned long)wr);
        CHK(TerminateThread(th, 0x55), "TerminateThread rot_lookup");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* Revoke must reap the entry and drop ROT's refs on obj & mk (proving in_use was unpinned) */
    hr = IRunningObjectTable_Revoke(rot, cookie);
    CHK(hr == S_OK, "ROT::Revoke hr=0x%lx", (unsigned long)hr);
    /* Drop our own ref on obj and mk -> both must reach 0 */
    IUnknown_Release((IUnknown *)&obj);
    IMoniker_Release((IMoniker *)&mk);
    CHK(obj.destroyed == 1 && obj.refs == 0, "ROT obj leaked after TerminateThread (refs=%ld)", (long)obj.refs);
    CHK(mk.destroyed == 1 && mk.refs == 0, "ROT mk leaked after TerminateThread (refs=%ld)", (long)mk.refs);

    CloseHandle(mk.ev_entered);
    CloseHandle(mk.ev_wait);
    IRunningObjectTable_Release(rot);
}

/* ================================================================
 * 2. H55-DLK-01: combase_internal_ext AggIdHandler::pins on TerminateThread
 * ================================================================ */

typedef struct BlockUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG block_addref;
    HANDLE ev_entered;
    HANDLE ev_wait;
} BlockUnk;

static HRESULT WINAPI bu_qi(IUnknown *i, REFIID r, void **o)
{
    BlockUnk *b = (BlockUnk *)i;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&b->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bu_addref(IUnknown *i)
{
    BlockUnk *b = (BlockUnk *)i;
    if (InterlockedCompareExchange(&b->block_addref, 0, 1) == 1) {
        SetEvent(b->ev_entered);
        WaitForSingleObject(b->ev_wait, 10000);
    }
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG WINAPI bu_release(IUnknown *i)
{
    BlockUnk *b = (BlockUnk *)i;
    return (ULONG)InterlockedDecrement(&b->refs);
}
static const IUnknownVtbl g_bu_vtbl = { bu_qi, bu_addref, bu_release };

typedef HRESULT (WINAPI *pfn_InternalCreateCAggId)(const GUID *, void **);
typedef HRESULT (WINAPI *pfn_InternalCAggIdSetHandler)(IUnknown *, IUnknown *);
typedef ULONG (WINAPI *pfn_InternalCAggIdRelease)(IUnknown *);

typedef struct AggArgs {
    pfn_InternalCAggIdSetHandler set_fn;
    IUnknown *agg;
    IUnknown *handler;
} AggArgs;

static DWORD WINAPI agg_sethandler_thread(LPVOID arg)
{
    AggArgs *a = (AggArgs *)arg;
    a->set_fn(a->agg, a->handler);
    return 0;
}

static void test_combase_aggid_terminate(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;
    pfn_InternalCreateCAggId create_fn = (pfn_InternalCreateCAggId)GetProcAddress(cb, "InternalCreateCAggId");
    pfn_InternalCAggIdSetHandler set_fn = (pfn_InternalCAggIdSetHandler)GetProcAddress(cb, "InternalCAggIdSetHandler");
    pfn_InternalCAggIdRelease rel_fn = (pfn_InternalCAggIdRelease)GetProcAddress(cb, "InternalCAggIdRelease");
    CHK(create_fn && set_fn && rel_fn, "combase InternalCAggId* exports");
    if (!create_fn || !set_fn || !rel_fn) return;

    static const GUID dummy_clsid = { 0x55001440, 1, 2, { 3,4,5,6,7,8,9,10 } };
    IUnknown *agg = NULL;
    HRESULT hr = create_fn(&dummy_clsid, (void **)&agg);
    CHK(hr == S_OK && agg != NULL, "InternalCreateCAggId hr=0x%lx", (unsigned long)hr);
    if (!agg) return;

    BlockUnk hdl = { &g_bu_vtbl, 1, 1, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    AggArgs aa = { set_fn, agg, (IUnknown *)&hdl };
    HANDLE th = CreateThread(NULL, 0, agg_sethandler_thread, &aa, 0, NULL);
    CHK(th != NULL, "CreateThread agg_sethandler");
    if (th) {
        CHK(WaitForSingleObject(hdl.ev_entered, 5000) == WAIT_OBJECT_0, "agg handler AddRef entered");
        /* Release agg concurrently while pinned, then terminate the pinning thread -> retire drain frees agg */
        ULONG r = rel_fn(agg);
        CHK(r == 0, "InternalCAggIdRelease r=%lu", (unsigned long)r);
        CHK(TerminateThread(th, 0x55), "TerminateThread agg_sethandler");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(hdl.ev_entered);
    CloseHandle(hdl.ev_wait);
}

/* ================================================================
 * 3. H55-DLK-01 + H55-COM-02: WIC ColorTransform::Initialize & WicStream SEH
 * ================================================================ */

static const GUID kClsidWicFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a } };
static const GUID kIidWicFactory   = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70 } };
static const GUID kWicFmt32BppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f } };

typedef struct WicSrcMock WicSrcMock;
typedef struct WicSrcVtbl {
    HRESULT (WINAPI *QueryInterface)(WicSrcMock *, REFIID, void **);
    ULONG (WINAPI *AddRef)(WicSrcMock *);
    ULONG (WINAPI *Release)(WicSrcMock *);
    HRESULT (WINAPI *GetSize)(WicSrcMock *, UINT *, UINT *);
    HRESULT (WINAPI *GetPixelFormat)(WicSrcMock *, GUID *);
    HRESULT (WINAPI *GetResolution)(WicSrcMock *, double *, double *);
    HRESULT (WINAPI *CopyPalette)(WicSrcMock *, void *);
    HRESULT (WINAPI *CopyPixels)(WicSrcMock *, const void *, UINT, UINT, BYTE *);
} WicSrcVtbl;

struct WicSrcMock {
    const WicSrcVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG block_gpf;
    HANDLE ev_entered;
    HANDLE ev_wait;
};

static HRESULT WINAPI ws_qi(WicSrcMock *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ws_addref(WicSrcMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ws_release(WicSrcMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ws_getsize(WicSrcMock *s, UINT *w, UINT *h) { (void)s; *w = 4; *h = 4; return S_OK; }
static HRESULT WINAPI ws_getpf(WicSrcMock *s, GUID *g)
{
    if (InterlockedCompareExchange(&s->block_gpf, 0, 1) == 1) {
        SetEvent(s->ev_entered);
        WaitForSingleObject(s->ev_wait, 10000);
    }
    *g = kWicFmt32BppBGRA;
    return S_OK;
}
static HRESULT WINAPI ws_getres(WicSrcMock *s, double *x, double *y) { (void)s; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI ws_copypal(WicSrcMock *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI ws_copypx(WicSrcMock *s, const void *rc, UINT st, UINT sz, BYTE *buf)
{
    (void)s; (void)rc; (void)st;
    memset(buf, 0x42, sz);
    return S_OK;
}
static const WicSrcVtbl g_ws_vtbl = { ws_qi, ws_addref, ws_release, ws_getsize, ws_getpf, ws_getres, ws_copypal, ws_copypx };

/* Minimal IWICImagingFactory vtable slots:
 * 0..2 IUnk, 3..13 decoders/encoders, 14 CreateStream, 15 CreateColorContext, 16 CreateColorTransformer */
typedef HRESULT (WINAPI *pfn_wic_create_stream)(void *, void **);
typedef HRESULT (WINAPI *pfn_wic_create_cc)(void *, void **);
typedef HRESULT (WINAPI *pfn_wic_create_ct)(void *, void **);
typedef HRESULT (WINAPI *pfn_ct_init)(void *, void *, void *, void *, const GUID *);
typedef HRESULT (WINAPI *pfn_wic_stm_init_istm)(void *, IStream *);

typedef struct CtInitArgs {
    void *ct;
    void *src;
    void *cc;
} CtInitArgs;

static DWORD WINAPI ct_init_thread(LPVOID arg)
{
    CtInitArgs *a = (CtInitArgs *)arg;
    void **vt = *(void ***)a->ct;
    /* IWICColorTransform: 0..2 IUnk, 3..7 IWICBitmapSource, 8 Initialize */
    pfn_ct_init init_fn = (pfn_ct_init)vt[8];
    init_fn(a->ct, a->src, a->cc, a->cc, &kWicFmt32BppBGRA);
    return 0;
}

typedef struct SehStream {
    const IStreamVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG seh_on_release;
    volatile LONG release_calls;
} SehStream;

static HRESULT WINAPI ss_qi(IStream *i, REFIID r, void **o)
{
    SehStream *s = (SehStream *)i;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStream)) { InterlockedIncrement(&s->refs); *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(IStream *i) { return (ULONG)InterlockedIncrement(&((SehStream *)i)->refs); }
static ULONG WINAPI ss_release(IStream *i)
{
    SehStream *s = (SehStream *)i;
    InterlockedIncrement(&s->release_calls);
    LONG r = InterlockedDecrement(&s->refs);
    if (InterlockedCompareExchange(&s->seh_on_release, 0, 1) == 1)
        RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI ss_read(IStream *i, void *p, ULONG n, ULONG *g) { (void)i;(void)p;(void)n; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI ss_write(IStream *i, const void *p, ULONG n, ULONG *w) { (void)i;(void)p;(void)n;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ss_seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)i;(void)d;(void)o; if (n) n->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ss_setsize(IStream *i, ULARGE_INTEGER s) { (void)i;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI ss_copyto(IStream *i, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ss_commit(IStream *i, DWORD f) { (void)i;(void)f; return S_OK; }
static HRESULT WINAPI ss_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI ss_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI ss_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI ss_stat(IStream *i, STATSTG *st, DWORD f) { (void)i;(void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI ss_clone(IStream *i, IStream **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }
static const IStreamVtbl g_ss_vtbl = {
    ss_qi, ss_addref, ss_release, ss_read, ss_write, ss_seek, ss_setsize,
    ss_copyto, ss_commit, ss_revert, ss_lock, ss_unlock, ss_stat, ss_clone
};

static void test_wic_ct_and_stream(void)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kClsidWicFactory, NULL, CLSCTX_INPROC_SERVER, &kIidWicFactory, &fac);
    CHK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;
    void **fvt = *(void ***)fac;

    /* 3a. ColorTransform::Initialize TerminateThread recovery */
    void *cc = NULL, *ct = NULL;
    hr = ((pfn_wic_create_cc)fvt[15])(fac, &cc);
    CHK(hr == S_OK && cc != NULL, "CreateColorContext hr=0x%lx", (unsigned long)hr);
    hr = ((pfn_wic_create_ct)fvt[16])(fac, &ct);
    CHK(hr == S_OK && ct != NULL, "CreateColorTransformer hr=0x%lx", (unsigned long)hr);
    if (cc && ct) {
        WicSrcMock src = { &g_ws_vtbl, 1, 1, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
        CtInitArgs ca = { ct, &src, cc };
        HANDLE th = CreateThread(NULL, 0, ct_init_thread, &ca, 0, NULL);
        CHK(th != NULL, "CreateThread ct_init");
        if (th) {
            CHK(WaitForSingleObject(src.ev_entered, 5000) == WAIT_OBJECT_0, "ColorTransform GetPixelFormat entered");
            CHK(TerminateThread(th, 0x55), "TerminateThread ct_init");
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        /* Retry Initialize on the SAME ColorTransform: must succeed (not WINCODEC_ERR_WRONGSTATE)! */
        src.block_gpf = 0;
        void **cvt = *(void ***)ct;
        hr = ((pfn_ct_init)cvt[8])(ct, &src, cc, cc, &kWicFmt32BppBGRA);
        CHK(hr == S_OK, "ColorTransform::Initialize after TerminateThread hr=0x%lx (want S_OK)", (unsigned long)hr);
        CloseHandle(src.ev_entered);
        CloseHandle(src.ev_wait);
    }
    if (ct) IUnknown_Release((IUnknown *)ct);
    if (cc) IUnknown_Release((IUnknown *)cc);

    /* 3b. WicStream chained-SEH destroy when inner IStream::Release raises SEH */
    void *wstm = NULL;
    hr = ((pfn_wic_create_stream)fvt[14])(fac, &wstm);
    CHK(hr == S_OK && wstm != NULL, "CreateStream hr=0x%lx", (unsigned long)hr);
    if (wstm) {
        SehStream inner = { &g_ss_vtbl, 1, 1, 0 };
        void **svt = *(void ***)wstm;
        /* IWICStream: 0..2 IUnk, 3..13 IStream, 14 InitializeFromIStream */
        hr = ((pfn_wic_stm_init_istm)svt[14])(wstm, (IStream *)&inner);
        CHK(hr == S_OK, "IWICStream::InitializeFromIStream hr=0x%lx", (unsigned long)hr);
        int caught = call_release_catching_seh((IUnknown *)wstm);
        CHK(caught == 1 && inner.release_calls == 1, "WicStream chained-SEH destroy caught=%d rel=%ld", caught, (long)inner.release_calls);
    }

    IUnknown_Release((IUnknown *)fac);
}

/* ================================================================
 * 4. H55-DLK-01: ntdll_trace_ext RTL_TRACE_DATABASE_::Refs on TerminateThread
 * ================================================================ */

typedef ULONG (WINAPI *pfn_trace_hash)(ULONG, void **);
typedef void *(WINAPI *pfn_RtlTraceDatabaseCreate)(ULONG, SIZE_T, ULONG, ULONG, pfn_trace_hash);
typedef BOOLEAN (WINAPI *pfn_RtlTraceDatabaseDestroy)(void *);
typedef BOOLEAN (WINAPI *pfn_RtlTraceDatabaseAdd)(void *, ULONG, void **, void **);
typedef BOOLEAN (WINAPI *pfn_RtlTraceDatabaseValidate)(void *);

static HANDLE g_tdb_entered = NULL;
static HANDLE g_tdb_wait = NULL;
static volatile LONG g_tdb_block = 0;

static ULONG WINAPI blocking_trace_hash(ULONG count, void **trace)
{
    (void)count; (void)trace;
    if (InterlockedCompareExchange(&g_tdb_block, 0, 1) == 1) {
        SetEvent(g_tdb_entered);
        WaitForSingleObject(g_tdb_wait, 10000);
    }
    return 0x12345678u;
}

typedef struct TraceAddArgs {
    pfn_RtlTraceDatabaseAdd add_fn;
    void *db;
} TraceAddArgs;

static DWORD WINAPI trace_add_thread(LPVOID arg)
{
    TraceAddArgs *a = (TraceAddArgs *)arg;
    void *frames[2] = { (void *)(uintptr_t)0x1111, (void *)(uintptr_t)0x2222 };
    a->add_fn(a->db, 2, frames, NULL);
    return 0;
}

static void test_ntdll_tracedb_terminate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlTraceDatabaseCreate create_fn = (pfn_RtlTraceDatabaseCreate)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    pfn_RtlTraceDatabaseDestroy destroy_fn = (pfn_RtlTraceDatabaseDestroy)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    pfn_RtlTraceDatabaseAdd add_fn = (pfn_RtlTraceDatabaseAdd)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    pfn_RtlTraceDatabaseValidate val_fn = (pfn_RtlTraceDatabaseValidate)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    CHK(create_fn && destroy_fn && add_fn && val_fn, "ntdll RtlTraceDatabase* exports");
    if (!create_fn || !destroy_fn || !add_fn || !val_fn) return;

    g_tdb_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tdb_wait = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tdb_block = 1;

    void *db = create_fn(8, 0, 0, 0, blocking_trace_hash);
    CHK(db != NULL, "RtlTraceDatabaseCreate");
    if (!db) return;

    TraceAddArgs ta = { add_fn, db };
    HANDLE th = CreateThread(NULL, 0, trace_add_thread, &ta, 0, NULL);
    CHK(th != NULL, "CreateThread trace_add");
    if (th) {
        CHK(WaitForSingleObject(g_tdb_entered, 5000) == WAIT_OBJECT_0, "trace hash entered");
        /* Destroy while pinned, then terminate the pinning thread -> Refs hits 0 & retires cleanly */
        CHK(destroy_fn(db) == TRUE, "RtlTraceDatabaseDestroy");
        CHK(TerminateThread(th, 0x55), "TerminateThread trace_add");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHK(val_fn(db) == FALSE, "RtlTraceDatabaseValidate after destroy+terminate must be FALSE");
    CloseHandle(g_tdb_entered);
    CloseHandle(g_tdb_wait);
}

/* ================================================================
 * 5. H55-DLK-01: shell32 PropSheetExtArrayImpl::refs on TerminateThread
 * ================================================================ */

static const GUID kClsidMockPse = { 0x55aa1440, 0x5555, 0x4555, { 0x85,0x55,0x14,0x40,0x55,0x00,0x00,0x01 } };
static const GUID kIidShellPse  = { 0x000214e9, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MockPse MockPse;
typedef struct MockPseVtbl {
    HRESULT (WINAPI *QueryInterface)(MockPse *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockPse *);
    ULONG (WINAPI *Release)(MockPse *);
    HRESULT (WINAPI *AddPages)(MockPse *, void *, LPARAM);
    HRESULT (WINAPI *ReplacePage)(MockPse *, UINT, void *, LPARAM);
} MockPseVtbl;

struct MockPse {
    const MockPseVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile LONG block_addpages;
    HANDLE ev_entered;
    HANDLE ev_wait;
};

static HRESULT WINAPI pse_qi(MockPse *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIidShellPse)) {
        InterlockedIncrement(&p->refs);
        *o = p;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pse_addref(MockPse *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG WINAPI pse_release(MockPse *p)
{
    InterlockedIncrement(&p->release_calls);
    return (ULONG)InterlockedDecrement(&p->refs);
}
static HRESULT WINAPI pse_addpages(MockPse *p, void *fn, LPARAM lp)
{
    (void)fn; (void)lp;
    if (InterlockedCompareExchange(&p->block_addpages, 0, 1) == 1) {
        SetEvent(p->ev_entered);
        WaitForSingleObject(p->ev_wait, 10000);
    }
    return S_OK;
}
static HRESULT WINAPI pse_replacepage(MockPse *p, UINT id, void *fn, LPARAM lp) { (void)p;(void)id;(void)fn;(void)lp; return S_OK; }
static const MockPseVtbl g_pse_vtbl = { pse_qi, pse_addref, pse_release, pse_addpages, pse_replacepage };

typedef struct MockPseFactory {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
    MockPse *inst;
} MockPseFactory;

static HRESULT WINAPI pf_qi(IClassFactory *i, REFIID r, void **o)
{
    MockPseFactory *f = (MockPseFactory *)i;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&f->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pf_addref(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((MockPseFactory *)i)->refs); }
static ULONG WINAPI pf_release(IClassFactory *i) { return (ULONG)InterlockedDecrement(&((MockPseFactory *)i)->refs); }
static HRESULT WINAPI pf_create(IClassFactory *i, IUnknown *outer, REFIID r, void **o)
{
    MockPseFactory *f = (MockPseFactory *)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    return pse_qi(f->inst, r, o);
}
static HRESULT WINAPI pf_lock(IClassFactory *i, BOOL l) { (void)i;(void)l; return S_OK; }
static const IClassFactoryVtbl g_pf_vtbl = { pf_qi, pf_addref, pf_release, pf_create, pf_lock };

typedef HANDLE (WINAPI *pfn_SHCreatePropSheetExtArray)(HKEY, LPCWSTR, UINT);
typedef UINT (WINAPI *pfn_SHAddFromPropSheetExtArray)(HANDLE, void *, LPARAM);
typedef void (WINAPI *pfn_SHDestroyPropSheetExtArray)(HANDLE);

static BOOL CALLBACK dummy_add_page(void *h, LPARAM l) { (void)h; (void)l; return TRUE; }

typedef struct PsxaArgs {
    pfn_SHAddFromPropSheetExtArray add_fn;
    HANDLE hpsxa;
} PsxaArgs;

static DWORD WINAPI psxa_add_thread(LPVOID arg)
{
    PsxaArgs *a = (PsxaArgs *)arg;
    a->add_fn(a->hpsxa, (void *)dummy_add_page, 0);
    return 0;
}

static void test_shell32_psxa_terminate(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHK(sh != NULL, "LoadLibrary(shell32.dll)");
    if (!sh) return;
    pfn_SHCreatePropSheetExtArray create_fn = (pfn_SHCreatePropSheetExtArray)GetProcAddress(sh, "SHCreatePropSheetExtArray");
    pfn_SHAddFromPropSheetExtArray add_fn = (pfn_SHAddFromPropSheetExtArray)GetProcAddress(sh, "SHAddFromPropSheetExtArray");
    pfn_SHDestroyPropSheetExtArray destroy_fn = (pfn_SHDestroyPropSheetExtArray)GetProcAddress(sh, "SHDestroyPropSheetExtArray");
    CHK(create_fn && add_fn && destroy_fn, "shell32 SH*PropSheetExtArray exports");
    if (!create_fn || !add_fn || !destroy_fn) return;

    MockPse pse = { &g_pse_vtbl, 1, 0, 1, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    MockPseFactory fac = { &g_pf_vtbl, 1, &pse };
    DWORD reg_ck = 0;
    HRESULT hr = CoRegisterClassObject(&kClsidMockPse, (IUnknown *)&fac, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_ck);
    CHK(hr == S_OK && reg_ck != 0, "CoRegisterClassObject MockPse hr=0x%lx", (unsigned long)hr);

    HKEY hk = NULL;
    LONG rr = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Psxa\\shellex\\PropertySheetHandlers\\Mock1",
                              0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHK(rr == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW psxa rr=%ld", rr);
    if (hk) {
        const WCHAR clsid_str[] = L"{55AA1440-5555-4555-8555-144055000001}";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_str, (DWORD)sizeof(clsid_str));
        RegCloseKey(hk);
    }

    HANDLE hpsxa = create_fn(HKEY_CURRENT_USER, L"Software\\TitaniaH55Psxa", 4);
    CHK(hpsxa != NULL && pse.refs == 2, "SHCreatePropSheetExtArray h=%p pse.refs=%ld", hpsxa, (long)pse.refs);
    if (hpsxa) {
        PsxaArgs pa = { add_fn, hpsxa };
        HANDLE th = CreateThread(NULL, 0, psxa_add_thread, &pa, 0, NULL);
        CHK(th != NULL, "CreateThread psxa_add");
        if (th) {
            CHK(WaitForSingleObject(pse.ev_entered, 5000) == WAIT_OBJECT_0, "psxa AddPages entered");
            CHK(TerminateThread(th, 0x55), "TerminateThread psxa_add");
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        /* Destroy must see refs drop from 1 to 0 and release MockPse! */
        destroy_fn(hpsxa);
        CHK(pse.refs == 1 && pse.release_calls >= 1,
            "SHDestroyPropSheetExtArray after TerminateThread leaked pin (refs=%ld rel=%ld)",
            (long)pse.refs, (long)pse.release_calls);
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Psxa\\shellex\\PropertySheetHandlers\\Mock1");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Psxa\\shellex\\PropertySheetHandlers");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Psxa\\shellex");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH55Psxa");
    if (reg_ck) CoRevokeClassObject(reg_ck);
    CloseHandle(pse.ev_entered);
    CloseHandle(pse.ev_wait);
}

/* ================================================================
 * 6. H55-COM-01: mfformat EvrVideoMixer::GetInputStreamAttributes RO *out
 * ================================================================ */

static const GUID kClsidEvrMixer = { 0xe474e05a, 0xab65, 0x4f6a, { 0x82,0x7c,0x21,0x8b,0x1b,0xaa,0xf3,0x1f } };
static const GUID kIidMft        = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80,0x00,0xba,0x59,0x89,0x61,0x41,0x4d } };

typedef HRESULT (WINAPI *pfn_MFCreateVideoMixer)(IUnknown *, REFIID, REFIID, void **);
typedef HRESULT (WINAPI *pfn_mft_get_in_attrs)(void *, DWORD, void **);

static void test_mfformat_evr_ro_out(void)
{
    HMODULE evr = LoadLibraryA("evr.dll");
    void *mixer = NULL;
    HRESULT hr = E_FAIL;
    if (evr) {
        pfn_MFCreateVideoMixer create_m = (pfn_MFCreateVideoMixer)GetProcAddress(evr, "MFCreateVideoMixer");
        if (create_m) hr = create_m(NULL, &IID_IUnknown, &kIidMft, &mixer);
    }
    if (FAILED(hr) || !mixer)
        hr = CoCreateInstance(&kClsidEvrMixer, NULL, CLSCTX_INPROC_SERVER, &kIidMft, &mixer);
    CHK(hr == S_OK && mixer != NULL, "EvrVideoMixer create hr=0x%lx", (unsigned long)hr);
    if (!mixer) return;

    void **mvt = *(void ***)mixer;
    /* IMFTransform: 0..2 IUnk, 3 GetStreamLimits, 4 GetStreamCount, 5 GetStreamIDs,
     * 6 GetInputStreamInfo, 7 GetOutputStreamInfo, 8 GetAttributes, 9 GetInputStreamAttributes */
    pfn_mft_get_in_attrs get_in = (pfn_mft_get_in_attrs)mvt[9];

    void *ro = alloc_rw_page();
    if (ro) {
        set_page_ro(ro);
        hr = get_in(mixer, 0, (void **)ro);
        CHK(hr == E_POINTER, "EvrVideoMixer::GetInputStreamAttributes RO out hr=0x%lx (want E_POINTER)", (unsigned long)hr);
        set_page_rw(ro);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    void *attrs = NULL;
    hr = get_in(mixer, 0, &attrs);
    CHK(hr == S_OK && attrs != NULL, "EvrVideoMixer::GetInputStreamAttributes valid hr=0x%lx", (unsigned long)hr);
    if (attrs) IUnknown_Release((IUnknown *)attrs);
    IUnknown_Release((IUnknown *)mixer);
}

/* ================================================================
 * 7. H55-COM-01: quartz FilterGraph::FindFilterByName post-AddRef RO *out rollback
 * ================================================================ */

static const GUID kClsidFilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIidFilterGraph   = { 0x56a8689f, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

typedef struct MockFilter MockFilter;
typedef struct MockFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(MockFilter *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockFilter *);
    ULONG (WINAPI *Release)(MockFilter *);
    HRESULT (WINAPI *GetClassID)(MockFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(MockFilter *);
    HRESULT (WINAPI *Pause)(MockFilter *);
    HRESULT (WINAPI *Run)(MockFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(MockFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(MockFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(MockFilter *, void **);
    HRESULT (WINAPI *EnumPins)(MockFilter *, void **);
    HRESULT (WINAPI *FindPin)(MockFilter *, LPCWSTR, void **);
    HRESULT (WINAPI *QueryFilterInfo)(MockFilter *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(MockFilter *, void *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(MockFilter *, LPWSTR *);
} MockFilterVtbl;

struct MockFilter {
    const MockFilterVtbl *lpVtbl;
    volatile LONG refs;
    void *flip_ro_on_addref;
};

static HRESULT WINAPI mf_qi(MockFilter *f, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&f->refs); *o = f; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(MockFilter *f)
{
    if (f->flip_ro_on_addref) {
        void *pg = f->flip_ro_on_addref;
        f->flip_ro_on_addref = NULL;
        set_page_ro(pg);
    }
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG WINAPI mf_release(MockFilter *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static HRESULT WINAPI mf_getclsid(MockFilter *f, CLSID *c) { (void)f; if (c) memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mf_stop(MockFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mf_pause(MockFilter *f) { (void)f; return S_OK; }
static HRESULT WINAPI mf_run(MockFilter *f, LONGLONG t) { (void)f;(void)t; return S_OK; }
static HRESULT WINAPI mf_getstate(MockFilter *f, DWORD ms, DWORD *st) { (void)f;(void)ms; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI mf_setsync(MockFilter *f, void *c) { (void)f;(void)c; return S_OK; }
static HRESULT WINAPI mf_getsync(MockFilter *f, void **c) { (void)f; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI mf_enumpins(MockFilter *f, void **e) { (void)f; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mf_findpin(MockFilter *f, LPCWSTR id, void **p) { (void)f;(void)id; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mf_qfi(MockFilter *f, void *i) { (void)f;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI mf_join(MockFilter *f, void *g, LPCWSTR n) { (void)f;(void)g;(void)n; return S_OK; }
static HRESULT WINAPI mf_qvi(MockFilter *f, LPWSTR *v) { (void)f; if (v) *v = NULL; return E_NOTIMPL; }
static const MockFilterVtbl g_mf_vtbl = {
    mf_qi, mf_addref, mf_release, mf_getclsid, mf_stop, mf_pause, mf_run,
    mf_getstate, mf_setsync, mf_getsync, mf_enumpins, mf_findpin, mf_qfi, mf_join, mf_qvi
};

typedef HRESULT (WINAPI *pfn_fg_add)(void *, void *, LPCWSTR);
typedef HRESULT (WINAPI *pfn_fg_find)(void *, LPCWSTR, void **);

static void test_quartz_find_filter_ro(void)
{
    void *fg = NULL;
    HRESULT hr = CoCreateInstance(&kClsidFilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIidFilterGraph, &fg);
    CHK(hr == S_OK && fg != NULL, "CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!fg) return;

    void **vt = *(void ***)fg;
    /* IFilterGraph: 0..2 IUnk, 3 AddFilter, 4 RemoveFilter, 5 EnumFilters, 6 FindFilterByName */
    MockFilter filt = { &g_mf_vtbl, 1, NULL };
    hr = ((pfn_fg_add)vt[3])(fg, &filt, L"H55TestFilter");
    CHK(hr == S_OK, "FilterGraph::AddFilter hr=0x%lx", (unsigned long)hr);

    void *pg = alloc_rw_page();
    if (pg) {
        LONG refs_before = filt.refs;
        filt.flip_ro_on_addref = pg;
        hr = ((pfn_fg_find)vt[6])(fg, L"H55TestFilter", (void **)pg);
        CHK(hr == E_POINTER, "FilterGraph::FindFilterByName post-AddRef RO out hr=0x%lx (want E_POINTER)", (unsigned long)hr);
        CHK(filt.refs == refs_before, "FilterGraph::FindFilterByName leaked ref on RO out (%ld != %ld)",
            (long)filt.refs, (long)refs_before);
        set_page_rw(pg);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    IUnknown_Release((IUnknown *)fg);
    CHK(filt.refs == 1, "FilterGraph release left filter refs=%ld", (long)filt.refs);
}

/* ================================================================
 * 8. H55-COM-02 + H55-AV-05: opcservices OpcRelationship RO out & chained-SEH destroy
 * ================================================================ */

static const GUID kClsidOpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIidOpcFactory   = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef HRESULT (WINAPI *pfn_opc_create_pkg)(void *, void **);
typedef HRESULT (WINAPI *pfn_opc_get_relset)(void *, void **);
typedef HRESULT (WINAPI *pfn_opc_create_rel)(void *, LPCWSTR, LPCWSTR, void *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_opc_rel_get_str)(void *, WCHAR **);
typedef HRESULT (WINAPI *pfn_opc_del_rel)(void *, LPCWSTR);

typedef struct SehUri {
    void **lpVtbl;
    volatile LONG refs;
    volatile LONG seh_on_release;
    volatile LONG release_calls;
} SehUri;

static HRESULT WINAPI su_qi(SehUri *u, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&u->refs); *o = u; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(SehUri *u) { return (ULONG)InterlockedIncrement(&u->refs); }
static ULONG WINAPI su_release(SehUri *u)
{
    InterlockedIncrement(&u->release_calls);
    LONG r = InterlockedDecrement(&u->refs);
    if (InterlockedCompareExchange(&u->seh_on_release, 0, 1) == 1)
        RaiseException(kSehCode, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI su_stub(void) { return E_NOTIMPL; }

static void test_opcservices_ro_and_seh(void)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kClsidOpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIidOpcFactory, &fac);
    CHK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;
    void **fvt = *(void ***)fac;
    /* IOpcFactory: 0..2 IUnk, 3 CreatePackageRootUri, 4 CreatePartUri, 5 CreateStreamOnFile, 6 CreatePackage */
    void *pkg = NULL;
    hr = ((pfn_opc_create_pkg)fvt[6])(fac, &pkg);
    CHK(hr == S_OK && pkg != NULL, "IOpcFactory::CreatePackage hr=0x%lx", (unsigned long)hr);
    if (pkg) {
        void **pvt = *(void ***)pkg;
        /* IOpcPackage: 3 GetPartSet, 4 GetRelationshipSet */
        void *rset = NULL;
        hr = ((pfn_opc_get_relset)pvt[4])(pkg, &rset);
        CHK(hr == S_OK && rset != NULL, "IOpcPackage::GetRelationshipSet hr=0x%lx", (unsigned long)hr);
        if (rset) {
            void *su_slots[32];
            su_slots[0] = (void *)su_qi;
            su_slots[1] = (void *)su_addref;
            su_slots[2] = (void *)su_release;
            for (int k = 3; k < 32; k++) su_slots[k] = (void *)su_stub;
            SehUri uri = { su_slots, 1, 0, 0 };

            void **rsvt = *(void ***)rset;
            /* IOpcRelationshipSet: 3 GetRelationship, 4 CreateRelationship, 5 DeleteRelationship */
            void *rel = NULL;
            hr = ((pfn_opc_create_rel)rsvt[4])(rset, L"rId1", L"http://example.org/rel", &uri, 1 /* external */, &rel);
            CHK(hr == S_OK && rel != NULL, "CreateRelationship hr=0x%lx", (unsigned long)hr);
            if (rel) {
                void **rvt = *(void ***)rel;
                /* IOpcRelationship: 3 GetId, 4 GetRelationshipType */
                void *ro = alloc_rw_page();
                if (ro) {
                    set_page_ro(ro);
                    CHK(((pfn_opc_rel_get_str)rvt[3])(rel, (WCHAR **)ro) == E_POINTER, "IOpcRelationship::GetId RO out");
                    CHK(((pfn_opc_rel_get_str)rvt[4])(rel, (WCHAR **)ro) == E_POINTER, "IOpcRelationship::GetRelationshipType RO out");
                    set_page_rw(ro);
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
                /* Remove from set so rel holds the last ref to OpcRelationshipObj, then trigger SEH in target->Release() */
                ((pfn_opc_del_rel)rsvt[5])(rset, L"rId1");
                InterlockedExchange(&uri.seh_on_release, 1);
                int caught = call_release_catching_seh((IUnknown *)rel);
                CHK(caught == 1 && uri.release_calls == 1,
                    "OpcRelationshipObj chained-SEH destroy caught=%d rel=%ld", caught, (long)uri.release_calls);
            }
            IUnknown_Release((IUnknown *)rset);
        }
        IUnknown_Release((IUnknown *)pkg);
    }
    IUnknown_Release((IUnknown *)fac);
}

/* ================================================================
 * 9. H55-COM-01 + H55-AV-05: mf_ext_asf RO *out checks
 * ================================================================ */

typedef HRESULT (WINAPI *pfn_MFCreateASFContentInfo)(void **);
typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(void **);
typedef HRESULT (WINAPI *pfn_asf_ci_get_prof)(void *, void **);
typedef HRESULT (WINAPI *pfn_asf_ci_set_prof)(void *, void *);
typedef HRESULT (WINAPI *pfn_asf_ci_get_ps)(void *, WORD, void **);

static void test_mf_asf_ro_out(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    CHK(mf != NULL, "LoadLibrary(mf.dll)");
    if (!mf) return;
    pfn_MFCreateASFContentInfo create_ci = (pfn_MFCreateASFContentInfo)GetProcAddress(mf, "MFCreateASFContentInfo");
    pfn_MFCreateASFProfile create_prof = (pfn_MFCreateASFProfile)GetProcAddress(mf, "MFCreateASFProfile");
    CHK(create_ci && create_prof, "MFCreateASFContentInfo/Profile exports");
    if (!create_ci || !create_prof) return;

    void *ci = NULL, *prof = NULL;
    CHK(create_ci(&ci) == S_OK && ci != NULL, "MFCreateASFContentInfo");
    CHK(create_prof(&prof) == S_OK && prof != NULL, "MFCreateASFProfile");
    if (ci && prof) {
        void **cvt = *(void ***)ci;
        /* IMFASFContentInfo: 0..2 IUnk, 3 GetHeaderSize, 4 ParseHeader, 5 GenerateHeader,
         * 6 GetProfile, 7 SetProfile, 8 GeneratePresentationDescriptor, 9 GetEncodingConfigurationPropertyStore */
        CHK(((pfn_asf_ci_set_prof)cvt[7])(ci, prof) == S_OK, "ContentInfo::SetProfile");

        void *ro = alloc_rw_page();
        if (ro) {
            set_page_ro(ro);
            CHK(((pfn_asf_ci_get_prof)cvt[6])(ci, (void **)ro) == E_POINTER, "ContentInfo::GetProfile RO out");
            CHK(((pfn_asf_ci_get_ps)cvt[9])(ci, 0, (void **)ro) == E_POINTER, "ContentInfo::GetEncodingConfigurationPropertyStore RO out");
            set_page_rw(ro);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        void *got_ps = NULL;
        CHK(((pfn_asf_ci_get_ps)cvt[9])(ci, 0, &got_ps) == S_OK && got_ps != NULL, "GetEncodingConfigurationPropertyStore valid");
        if (got_ps) IUnknown_Release((IUnknown *)got_ps);
    }
    if (prof) IUnknown_Release((IUnknown *)prof);
    if (ci) IUnknown_Release((IUnknown *)ci);
}

/* ================================================================
 * 10. H55-DLK-04: sync.cpp FlsFree fls_wait_runs TerminateThread
 * ================================================================ */

static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static HANDLE g_fls_cb_entered = NULL;
static HANDLE g_fls_cb_release = NULL;
static HANDLE g_fls_free_started = NULL;

static VOID WINAPI blocking_fls_cb(PVOID data)
{
    if (data == (PVOID)(uintptr_t)0x5555) {
        SetEvent(g_fls_cb_entered);
        WaitForSingleObject(g_fls_cb_release, 10000);
    }
}

static DWORD WINAPI fls_holder_thread(LPVOID arg)
{
    (void)arg;
    FlsSetValue(g_fls_slot, (PVOID)(uintptr_t)0x5555);
    /* Exiting triggers blocking_fls_cb on this thread while slot is active */
    return 0;
}

static DWORD WINAPI fls_freer_thread(LPVOID arg)
{
    (void)arg;
    SetEvent(g_fls_free_started);
    FlsFree(g_fls_slot);
    return 0;
}

static void test_fls_wait_terminate(void)
{
    g_fls_cb_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fls_cb_release = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fls_free_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_fls_slot = FlsAlloc(blocking_fls_cb);
    CHK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc");
    if (g_fls_slot == FLS_OUT_OF_INDEXES) return;

    HANDLE th_hold = CreateThread(NULL, 0, fls_holder_thread, NULL, 0, NULL);
    CHK(th_hold != NULL, "CreateThread fls_holder");
    CHK(WaitForSingleObject(g_fls_cb_entered, 5000) == WAIT_OBJECT_0, "FLS cb entered");

    /* Start freer thread that will block inside fls_wait_runs(g_fls_slot) with fls_waits++ */
    HANDLE th_free = CreateThread(NULL, 0, fls_freer_thread, NULL, 0, NULL);
    CHK(th_free != NULL, "CreateThread fls_freer");
    WaitForSingleObject(g_fls_free_started, 5000);
    Sleep(40);
    /* Terminate freer mid-fls_wait_runs -> must decrement fls_waits AND clear FLS_CB_FREEING_ */
    CHK(TerminateThread(th_free, 0x55), "TerminateThread fls_freer");
    WaitForSingleObject(th_free, 5000);
    CloseHandle(th_free);

    /* Unblock holder so fls_run_end completes cleanly */
    SetEvent(g_fls_cb_release);
    CHK(WaitForSingleObject(th_hold, 5000) == WAIT_OBJECT_0, "fls_holder exited cleanly");
    CloseHandle(th_hold);

    /* Verify FLS allocation & free remain healthy afterward */
    DWORD s2 = FlsAlloc(NULL);
    CHK(s2 != FLS_OUT_OF_INDEXES, "FlsAlloc after TerminateThread");
    if (s2 != FLS_OUT_OF_INDEXES) CHK(FlsFree(s2), "FlsFree after TerminateThread");

    CloseHandle(g_fls_cb_entered);
    CloseHandle(g_fls_cb_release);
    CloseHandle(g_fls_free_started);
}

/* ================================================================
 * 11. H55-DLK-06: mmio.cpp SEH unwind & i386 fs:0 preservation
 * ================================================================ */

static volatile LONG g_mmio_seh_mode = 0;
#ifdef __i386__
static DWORD g_mmio_fs0_want = 0;
#endif

static LRESULT CALLBACK h55_mmio_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    if (uMsg == MMIOM_OPEN) return 0;
    if (uMsg == MMIOM_CLOSE) return 0;
    if (uMsg == MMIOM_SEEK) { ((LPMMIOINFO)lpmmioinfo)->lDiskOffset = (LONG)lParam1; return (LONG)lParam1; }
    if (uMsg == MMIOM_READ) {
#ifdef __i386__
        if (g_mmio_fs0_want)
            CHK(__readfsdword(0) == g_mmio_fs0_want, "mmioRead fs:0 mismatch %#lx != %#lx",
                (unsigned long)__readfsdword(0), (unsigned long)g_mmio_fs0_want);
#endif
        if (InterlockedCompareExchange(&g_mmio_seh_mode, 0, 1) == 1)
            RaiseException(kSehCode, 0, 0, NULL);
        LONG n = (LONG)lParam2 > 16 ? 16 : (LONG)lParam2;
        if (lParam1 && n > 0) memset((void *)lParam1, 'A', (size_t)n);
        ((LPMMIOINFO)lpmmioinfo)->lDiskOffset += n;
        return n;
    }
    if (uMsg == MMIOM_RENAME) {
        if (InterlockedCompareExchange(&g_mmio_seh_mode, 0, 2) == 2)
            RaiseException(kSehCode, 0, 0, NULL);
        return 0;
    }
    return 0;
}

static void test_mmio_seh_and_fs0(void)
{
    FOURCC fcc = mmioFOURCC('H','5','5','M');
    LPMMIOPROC p = mmioInstallIOProcW(fcc, h55_mmio_proc, MMIO_INSTALLPROC | MMIO_GLOBALPROC);
    CHK(p != NULL, "mmioInstallIOProcW");

    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = fcc;
    HMMIO h = mmioOpenW(L"test.H55M+x", &mi, MMIO_READWRITE | MMIO_ALLOCBUF);
    CHK(h != NULL, "mmioOpenW");
    if (h) {
        char buf[16];
        /* Normal buffered read: verify i386 fs:0 preserved */
#ifdef __i386__
        g_mmio_fs0_want = __readfsdword(0);
#endif
        LONG got = mmioRead(h, buf, 16);
        CHK(got == 16 && buf[0] == 'A', "mmioRead normal got=%ld", got);
#ifdef __i386__
        g_mmio_fs0_want = 0;
#endif
        /* SEH unwind mid-fill_buf (buffered MMIOM_READ), then re-enter mmioClose to drain quiet entries */
        mmioFlush(h, MMIO_EMPTYBUF);
        mmioSeek(h, 0, SEEK_SET);
        InterlockedExchange(&g_mmio_seh_mode, 1);
        int caught = 0;
        if (setjmp(g_seh_jb) == 0) {
            g_seh_armed = 1;
            mmioRead(h, buf, 16);
            g_seh_armed = 0;
        } else {
            caught = 1;
        }
        CHK(caught == 1, "mmioRead SEH unwind caught=%d", caught);
        CHK(mmioClose(h, 0) == 0, "mmioClose after SEH unwind");
    }

    /* SEH unwind mid-mmioRenameA->wide proc (tests rename_proc mi_undo record=true) */
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = fcc;
    InterlockedExchange(&g_mmio_seh_mode, 2);
    int caught_ren = 0;
    if (setjmp(g_seh_jb) == 0) {
        g_seh_armed = 1;
        mmioRenameA("a.H55M+1", "b.H55M+2", &mi, 0);
        g_seh_armed = 0;
    } else {
        caught_ren = 1;
    }
    CHK(caught_ren == 1, "mmioRenameA SEH unwind caught=%d", caught_ren);
    mmioInstallIOProcW(fcc, NULL, MMIO_REMOVEPROC);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h55_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_rot_terminate_and_enum();
    test_combase_aggid_terminate();
    test_wic_ct_and_stream();
    test_ntdll_tracedb_terminate();
    test_shell32_psxa_terminate();
    test_mfformat_evr_ro_out();
    test_quartz_find_filter_ro();
    test_opcservices_ro_and_seh();
    test_mf_asf_ro_out();
    test_fls_wait_terminate();
    test_mmio_seh_and_fs0();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H55_P0_DLK1_COM1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H55_P0_DLK1_COM1_1440 OK\n");
    return 0;
}
