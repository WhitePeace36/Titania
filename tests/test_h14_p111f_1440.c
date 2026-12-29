/*
 * Regression test for Hunt-14 Push 111 freed files (w1440-h14-p111f):
 *  - src/dshow_base.cpp: H14G-20 (Allocator::ReleaseBuffer arbitrary/double sample),
 *    H14G-24 (OutputPin::try_connect / InputPin::ReceiveConnection AM_MEDIA_TYPE TOCTOU),
 *    H14G-43 (Renderer::on_stop / ignored GetTime failures),
 *    H14G-44 (BaseFilter::Pause unpinned alloc_->Commit() re-entrant Disconnect).
 *  - src/dnsapi.cpp: H14L-13 (DnsApiHeapReset NX/AppCall + off sd_lock),
 *    H14L-14 (mdns_query_worker_thread UnwindUndo -> DnsStopMulticastQuery non-deadlock),
 *    H14L-31 (DnsConnectionGetProxyInfo/NameList UTF-8 decode),
 *    H14L-50/51 (unprobed ptrs, truncated TXT wDataLength, NX callbacks).
 *  - src/rpcrt4_ext.cpp: H14J-14 (RpcSs* tt_code_callable + AppCall),
 *    H14J-37 (NdrpCreateProxy/NdrpCreateStub psf SEH UnwindUndo),
 *    SIB-H14B-8 (NdrAsyncClientCall RpcNotificationTypeApc on non-LAA i386).
 *  - src/combase_winrt_co_ext.cpp: H14J-5 (pv_clear_safe clear-before-release),
 *    H14J-10 (RoGetMatchingRestrictedErrorInfo dirty *out BSTR on FAILED GetErrorDetails).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <windns.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- VEH + setjmp SEH catcher ---- */
typedef struct SehSlot {
    jmp_buf jb;
    volatile LONG active;
    volatile LONG caught;
    volatile DWORD code;
    DWORD filter_code;
} SehSlot;

static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    SehSlot *s = (g_seh_tls != TLS_OUT_OF_INDEXES) ? (SehSlot *)TlsGetValue(g_seh_tls) : NULL;
    if (s && s->active) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (s->filter_code == 0 || c == s->filter_code) {
            s->active = 0;
            s->caught = 1;
            s->code = c;
            longjmp(s->jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_noaccess = NULL;
static void *g_nx_page = NULL;

/* =========================================================================
 * 1. DirectShow (src/dshow_base.cpp): H14G-20, H14G-24, H14G-43, H14G-44
 * ========================================================================= */

typedef LONGLONG REFERENCE_TIME_;

typedef struct AM_MEDIA_TYPE_ {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_;

typedef struct ALLOCATOR_PROPERTIES_ {
    LONG cBuffers;
    LONG cbBuffer;
    LONG cbAlign;
    LONG cbPrefix;
} ALLOCATOR_PROPERTIES_;

static const GUID CLSID_MemoryAllocator_ = { 0x1e651cc0, 0xb199, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID CLSID_SampleGrabber_   = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID CLSID_NullRenderer_    = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };

static const GUID IID_IMemAllocator_     = { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IBaseFilter_       = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IPin_              = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMemInputPin_      = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_ISampleGrabber_    = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f } };
static const GUID IID_IReferenceClock_   = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID MEDIATYPE_Video_       = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MEDIATYPE_Audio_       = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID FORMAT_None_           = { 0x0f6417d6, 0xc318, 0x11d0, { 0xa4, 0x3f, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } };

typedef struct IMemAllocatorVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperties)(void *, ALLOCATOR_PROPERTIES_ *, ALLOCATOR_PROPERTIES_ *);
    HRESULT (WINAPI *GetProperties)(void *, ALLOCATOR_PROPERTIES_ *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *Decommit)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, void **, REFERENCE_TIME_ *, REFERENCE_TIME_ *, DWORD);
    HRESULT (WINAPI *ReleaseBuffer)(void *, void *);
} IMemAllocatorVtbl_;
typedef struct IMemAllocator_ { IMemAllocatorVtbl_ *lpVtbl; } IMemAllocator_;

typedef struct IMediaSampleVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPointer)(void *, BYTE **);
    LONG    (WINAPI *GetSize)(void *);
    HRESULT (WINAPI *GetTime)(void *, REFERENCE_TIME_ *, REFERENCE_TIME_ *);
    HRESULT (WINAPI *SetTime)(void *, REFERENCE_TIME_ *, REFERENCE_TIME_ *);
    HRESULT (WINAPI *IsSyncPoint)(void *);
    HRESULT (WINAPI *SetSyncPoint)(void *, BOOL);
    HRESULT (WINAPI *IsPreroll)(void *);
    HRESULT (WINAPI *SetPreroll)(void *, BOOL);
    LONG    (WINAPI *GetActualDataLength)(void *);
    HRESULT (WINAPI *SetActualDataLength)(void *, LONG);
    HRESULT (WINAPI *GetMediaType)(void *, AM_MEDIA_TYPE_ **);
    HRESULT (WINAPI *SetMediaType)(void *, AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *IsDiscontinuity)(void *);
    HRESULT (WINAPI *SetDiscontinuity)(void *, BOOL);
    HRESULT (WINAPI *GetMediaTime)(void *, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *SetMediaTime)(void *, LONGLONG *, LONGLONG *);
} IMediaSampleVtbl_;
typedef struct IMediaSample_ { IMediaSampleVtbl_ *lpVtbl; } IMediaSample_;

typedef struct IPinVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, void *, const AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *ReceiveConnection)(void *, void *, const AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *Disconnect)(void *);
    HRESULT (WINAPI *ConnectedTo)(void *, void **);
    HRESULT (WINAPI *ConnectionMediaType)(void *, AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *QueryPinInfo)(void *, void *);
    HRESULT (WINAPI *QueryDirection)(void *, int *);
    HRESULT (WINAPI *QueryId)(void *, WCHAR **);
    HRESULT (WINAPI *QueryAccept)(void *, const AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *EnumMediaTypes)(void *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(void *, void **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(void *);
    HRESULT (WINAPI *BeginFlush)(void *);
    HRESULT (WINAPI *EndFlush)(void *);
    HRESULT (WINAPI *NewSegment)(void *, REFERENCE_TIME_, REFERENCE_TIME_, double);
} IPinVtbl_;
typedef struct IPin_ { IPinVtbl_ *lpVtbl; } IPin_;

typedef struct IMemInputPinVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAllocator)(void *, void **);
    HRESULT (WINAPI *NotifyAllocator)(void *, void *, BOOL);
    HRESULT (WINAPI *GetAllocatorRequirements)(void *, ALLOCATOR_PROPERTIES_ *);
    HRESULT (WINAPI *Receive)(void *, void *);
    HRESULT (WINAPI *ReceiveMultiple)(void *, void **, LONG, LONG *);
    HRESULT (WINAPI *ReceiveCanBlock)(void *);
} IMemInputPinVtbl_;
typedef struct IMemInputPin_ { IMemInputPinVtbl_ *lpVtbl; } IMemInputPin_;

typedef struct IBaseFilterVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, REFERENCE_TIME_);
    HRESULT (WINAPI *GetState)(void *, DWORD, int *);
    HRESULT (WINAPI *SetSyncSource)(void *, void *);
    HRESULT (WINAPI *GetSyncSource)(void *, void **);
    HRESULT (WINAPI *EnumPins)(void *, void **);
    HRESULT (WINAPI *FindPin)(void *, const WCHAR *, IPin_ **);
    HRESULT (WINAPI *QueryFilterInfo)(void *, void *);
    HRESULT (WINAPI *JoinFilterGraph)(void *, void *, const WCHAR *);
    HRESULT (WINAPI *QueryVendorInfo)(void *, WCHAR **);
} IBaseFilterVtbl_;
typedef struct IBaseFilter_ { IBaseFilterVtbl_ *lpVtbl; } IBaseFilter_;

typedef struct ISampleGrabberVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOneShot)(void *, BOOL);
    HRESULT (WINAPI *SetMediaType)(void *, const AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *GetConnectedMediaType)(void *, AM_MEDIA_TYPE_ *);
    HRESULT (WINAPI *SetBufferSamples)(void *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(void *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(void *, void **);
    HRESULT (WINAPI *SetCallback)(void *, void *, LONG);
} ISampleGrabberVtbl_;
typedef struct ISampleGrabber_ { ISampleGrabberVtbl_ *lpVtbl; } ISampleGrabber_;

/* Foreign IMediaSample for H14G-20 */
typedef struct FakeSample {
    IMediaSampleVtbl_ *lpVtbl;
    BYTE pad[64];
} FakeSample;
static HRESULT WINAPI fs_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fs_ar(void *s) { (void)s; return 1; }
static IMediaSampleVtbl_ g_fs_vtbl = { fs_qi, fs_ar, fs_ar };

static void test_dshow_h14g20(void)
{
    IMemAllocator_ *alloc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MemoryAllocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator_, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "H14G-20 CoCreateInstance MemoryAllocator hr=0x%08lx", (unsigned long)hr);
    if (!alloc) return;

    ALLOCATOR_PROPERTIES_ req = { 2, 256, 1, 0 }, act = { 0 };
    CHECK(alloc->lpVtbl->SetProperties(alloc, &req, &act) == S_OK, "H14G-20 SetProperties");
    CHECK(alloc->lpVtbl->Commit(alloc) == S_OK, "H14G-20 Commit");

    /* Foreign IMediaSample must return E_INVALIDARG and not decrement allocator refs */
    FakeSample foreign;
    memset(&foreign, 0, sizeof foreign);
    foreign.lpVtbl = &g_fs_vtbl;
    alloc->lpVtbl->AddRef(alloc);
    ULONG before = alloc->lpVtbl->Release(alloc);
    hr = alloc->lpVtbl->ReleaseBuffer(alloc, &foreign);
    CHECK(hr == E_INVALIDARG, "H14G-20 foreign ReleaseBuffer hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
    alloc->lpVtbl->AddRef(alloc);
    ULONG after_foreign = alloc->lpVtbl->Release(alloc);
    CHECK(after_foreign == before, "H14G-20 foreign ReleaseBuffer changed refs %lu->%lu",
          (unsigned long)before, (unsigned long)after_foreign);

    /* Valid sample returned twice: second ReleaseBuffer must return E_INVALIDARG */
    IMediaSample_ *smp = NULL;
    CHECK(alloc->lpVtbl->GetBuffer(alloc, (void **)&smp, NULL, NULL, 0) == S_OK && smp != NULL, "H14G-20 GetBuffer");
    if (smp) {
        smp->lpVtbl->Release(smp); /* returns smp to free_ */
        alloc->lpVtbl->AddRef(alloc);
        ULONG ref_before_dup = alloc->lpVtbl->Release(alloc);
        hr = alloc->lpVtbl->ReleaseBuffer(alloc, smp);
        CHECK(hr == E_INVALIDARG, "H14G-20 duplicate ReleaseBuffer hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
        alloc->lpVtbl->AddRef(alloc);
        ULONG ref_after_dup = alloc->lpVtbl->Release(alloc);
        CHECK(ref_after_dup == ref_before_dup, "H14G-20 duplicate ReleaseBuffer changed refs %lu->%lu",
              (unsigned long)ref_before_dup, (unsigned long)ref_after_dup);
    }

    alloc->lpVtbl->Decommit(alloc);
    alloc->lpVtbl->Release(alloc);
}

/* Mutating IUnknown for H14G-24 InputPin::ReceiveConnection TOCTOU */
typedef struct MutateUnk {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    AM_MEDIA_TYPE_ *target_mt;
    GUID new_major;
} MutateUnk;

static HRESULT WINAPI mu_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mu_addref(IUnknown *s)
{
    MutateUnk *m = (MutateUnk *)s;
    if (m->target_mt) m->target_mt->majortype = m->new_major;
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mu_release(IUnknown *s)
{
    MutateUnk *m = (MutateUnk *)s;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static IUnknownVtbl g_mu_vtbl = { mu_qi, mu_addref, mu_release };

/* Fake Allocator for H14G-44 (re-entrant Disconnect during BaseFilter::Pause Commit) */
typedef struct ReentAlloc {
    IMemAllocatorVtbl_ *lpVtbl;
    volatile LONG refs;
    IPin_ *out_pin;
    int commit_called;
    LONG min_refs_in_commit;
} ReentAlloc;

static HRESULT WINAPI ra_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMemAllocator_)) {
        *o = s;
        ((ReentAlloc *)s)->lpVtbl->AddRef(s);
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ra_addref(void *s) { return (ULONG)InterlockedIncrement(&((ReentAlloc *)s)->refs); }
static ULONG WINAPI ra_release(void *s) { return (ULONG)InterlockedDecrement(&((ReentAlloc *)s)->refs); }
static HRESULT WINAPI ra_setprops(void *s, ALLOCATOR_PROPERTIES_ *rq, ALLOCATOR_PROPERTIES_ *ac)
{
    (void)s;
    if (ac && rq) *ac = *rq;
    return S_OK;
}
static HRESULT WINAPI ra_getprops(void *s, ALLOCATOR_PROPERTIES_ *p) { (void)s; if (p) memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI ra_commit(void *s)
{
    ReentAlloc *a = (ReentAlloc *)s;
    a->commit_called++;
    if (a->out_pin) a->out_pin->lpVtbl->Disconnect(a->out_pin);
    a->min_refs_in_commit = a->refs;
    return S_OK;
}
static HRESULT WINAPI ra_decommit(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ra_getbuf(void *s, void **o, REFERENCE_TIME_ *a, REFERENCE_TIME_ *b, DWORD f)
{ (void)s; (void)o; (void)a; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ra_relbuf(void *s, void *smp) { (void)s; (void)smp; return S_OK; }
static IMemAllocatorVtbl_ g_ra_vtbl = { ra_qi, ra_addref, ra_release, ra_setprops, ra_getprops, ra_commit, ra_decommit, ra_getbuf, ra_relbuf };

/* Fake Pin + IMemInputPin for H14G-24 and H14G-44 */
typedef struct FakePin {
    IPinVtbl_ *lpVtbl;
    IMemInputPinVtbl_ *mem_vtbl;
    volatile LONG refs;
    int dir; /* 0 = PINDIR_INPUT, 1 = PINDIR_OUTPUT */
    AM_MEDIA_TYPE_ *mutate_mt;
    GUID mutate_to;
    GUID received_major;
    int received_conn;
    ReentAlloc *alloc_to_give;
} FakePin;

static HRESULT WINAPI fp_qi(void *s, REFIID r, void **o)
{
    FakePin *p = (FakePin *)s;
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPin_)) {
        *o = p; InterlockedIncrement(&p->refs); return S_OK;
    }
    if (IsEqualGUID(r, &IID_IMemInputPin_)) {
        *o = &p->mem_vtbl; InterlockedIncrement(&p->refs); return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fp_addref(void *s)
{
    FakePin *p = (FakePin *)s;
    if (p->mutate_mt) p->mutate_mt->majortype = p->mutate_to;
    return (ULONG)InterlockedIncrement(&p->refs);
}
static ULONG WINAPI fp_release(void *s) { return (ULONG)InterlockedDecrement(&((FakePin *)s)->refs); }
static HRESULT WINAPI fp_connect(void *s, void *r, const AM_MEDIA_TYPE_ *m) { (void)s; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fp_recv_conn(void *s, void *c, const AM_MEDIA_TYPE_ *m)
{
    FakePin *p = (FakePin *)s;
    (void)c;
    p->received_conn++;
    if (m) p->received_major = m->majortype;
    return S_OK;
}
static HRESULT WINAPI fp_disconn(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_connto(void *s, void **o) { (void)s; if (o) *o = NULL; return (HRESULT)0x80040209u; }
static HRESULT WINAPI fp_connmt(void *s, AM_MEDIA_TYPE_ *m) { (void)s; (void)m; return (HRESULT)0x80040209u; }
static HRESULT WINAPI fp_qinfo(void *s, void *i) { (void)s; (void)i; return E_NOTIMPL; }
static HRESULT WINAPI fp_qdir(void *s, int *d) { if (d) *d = ((FakePin *)s)->dir; return S_OK; }
static HRESULT WINAPI fp_qid(void *s, WCHAR **id) { (void)s; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qacc(void *s, const AM_MEDIA_TYPE_ *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI fp_enummt(void *s, void **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qic(void *s, void **a, ULONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fp_eos(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_bf(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ef(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ns(void *s, REFERENCE_TIME_ a, REFERENCE_TIME_ b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl_ g_fp_vtbl = {
    fp_qi, fp_addref, fp_release, fp_connect, fp_recv_conn, fp_disconn, fp_connto, fp_connmt,
    fp_qinfo, fp_qdir, fp_qid, fp_qacc, fp_enummt, fp_qic, fp_eos, fp_bf, fp_ef, fp_ns
};

static FakePin *fp_from_mem(void *s) { return (FakePin *)((char *)s - offsetof(FakePin, mem_vtbl)); }
static HRESULT WINAPI fm_qi(void *s, REFIID r, void **o) { return fp_qi(fp_from_mem(s), r, o); }
static ULONG WINAPI fm_addref(void *s) { return (ULONG)InterlockedIncrement(&fp_from_mem(s)->refs); }
static ULONG WINAPI fm_release(void *s) { return (ULONG)InterlockedDecrement(&fp_from_mem(s)->refs); }
static HRESULT WINAPI fm_getalloc(void *s, void **a)
{
    FakePin *p = fp_from_mem(s);
    if (!a) return E_POINTER;
    if (p->alloc_to_give) {
        *a = p->alloc_to_give;
        p->alloc_to_give->lpVtbl->AddRef(p->alloc_to_give);
        return S_OK;
    }
    *a = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI fm_notifyalloc(void *s, void *a, BOOL ro) { (void)s; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI fm_getreq(void *s, ALLOCATOR_PROPERTIES_ *p) { (void)s; if (p) memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI fm_recv(void *s, void *smp) { (void)s; (void)smp; return S_OK; }
static HRESULT WINAPI fm_recvmul(void *s, void **smp, LONG n, LONG *d) { (void)s; (void)smp; (void)n; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI fm_canblock(void *s) { (void)s; return S_FALSE; }
static IMemInputPinVtbl_ g_fm_vtbl = {
    fm_qi, fm_addref, fm_release, fm_getalloc, fm_notifyalloc, fm_getreq, fm_recv, fm_recvmul, fm_canblock
};

static void test_dshow_h14g24_and_h14g44(void)
{
    IBaseFilter_ *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "H14G-24 CoCreateInstance SampleGrabber hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    ISampleGrabber_ *sg = NULL;
    hr = flt->lpVtbl->QueryInterface(flt, &IID_ISampleGrabber_, (void **)&sg);
    CHECK(hr == S_OK && sg != NULL, "H14G-24 QI ISampleGrabber");
    if (!sg) { flt->lpVtbl->Release(flt); return; }

    AM_MEDIA_TYPE_ want = { 0 };
    want.majortype = MEDIATYPE_Video_;
    CHECK(sg->lpVtbl->SetMediaType(sg, &want) == S_OK, "H14G-24 SetMediaType(Video)");

    IPin_ *in_pin = NULL, *out_pin = NULL;
    CHECK(flt->lpVtbl->FindPin(flt, L"In", &in_pin) == S_OK && in_pin != NULL, "H14G-24 FindPin In");
    CHECK(flt->lpVtbl->FindPin(flt, L"Out", &out_pin) == S_OK && out_pin != NULL, "H14G-24 FindPin Out");

    if (in_pin && out_pin) {
        /* 1. H14G-24 InputPin::ReceiveConnection TOCTOU:
         * Start with Audio (rejected), pUnk->AddRef mutates live mt.majortype -> Video.
         * Fixed code validates mt_local (Audio) and rejects with VFW_E_TYPE_NOT_ACCEPTED. */
        AM_MEDIA_TYPE_ mt = { 0 };
        MutateUnk mu = { &g_mu_vtbl, 1, &mt, MEDIATYPE_Video_ };
        mt.majortype = MEDIATYPE_Audio_;
        mt.formattype = FORMAT_None_;
        mt.pUnk = (IUnknown *)&mu;

        FakePin fake_out;
        memset(&fake_out, 0, sizeof fake_out);
        fake_out.lpVtbl = &g_fp_vtbl;
        fake_out.mem_vtbl = &g_fm_vtbl;
        fake_out.refs = 1;
        fake_out.dir = 1; /* PINDIR_OUTPUT */

        hr = in_pin->lpVtbl->ReceiveConnection(in_pin, &fake_out, &mt);
        CHECK(hr == (HRESULT)0x8004022Au /* VFW_E_TYPE_NOT_ACCEPTED */,
              "H14G-24 InputPin ReceiveConnection TOCTOU hr=0x%08lx (want VFW_E_TYPE_NOT_ACCEPTED)", (unsigned long)hr);
        if (hr >= 0) in_pin->lpVtbl->Disconnect(in_pin);

        /* Connect In pin validly with Video so Out pin allows connection */
        AM_MEDIA_TYPE_ good = { 0 };
        good.majortype = MEDIATYPE_Video_;
        good.formattype = FORMAT_None_;
        CHECK(in_pin->lpVtbl->ReceiveConnection(in_pin, &fake_out, &good) == S_OK, "H14G-24 valid In connect");

        /* 2. H14G-24 OutputPin::try_connect TOCTOU + H14G-44 Pause unpinned alloc_->Commit() */
        AM_MEDIA_TYPE_ omt = { 0 };
        omt.majortype = MEDIATYPE_Video_;
        omt.subtype = FORMAT_None_;
        omt.formattype = FORMAT_None_;

        ReentAlloc ralloc;
        memset(&ralloc, 0, sizeof ralloc);
        ralloc.lpVtbl = &g_ra_vtbl;
        ralloc.refs = 0; /* owned solely by OutputPin::alloc_ once GetAllocator returns it */
        ralloc.out_pin = out_pin;
        ralloc.min_refs_in_commit = -1;

        FakePin fake_in;
        memset(&fake_in, 0, sizeof fake_in);
        fake_in.lpVtbl = &g_fp_vtbl;
        fake_in.mem_vtbl = &g_fm_vtbl;
        fake_in.refs = 1;
        fake_in.dir = 0; /* PINDIR_INPUT */
        fake_in.mutate_mt = &omt;
        fake_in.mutate_to = MEDIATYPE_Audio_;
        fake_in.alloc_to_give = &ralloc;

        hr = out_pin->lpVtbl->Connect(out_pin, &fake_in, &omt);
        CHECK(hr == S_OK, "H14G-24 OutputPin Connect hr=0x%08lx", (unsigned long)hr);
        CHECK(fake_in.received_conn == 1 && IsEqualGUID(&fake_in.received_major, &MEDIATYPE_Video_),
              "H14G-24 OutputPin try_connect passed mutated mt to ReceiveConnection");
        AM_MEDIA_TYPE_ cmt = { 0 };
        if (out_pin->lpVtbl->ConnectionMediaType(out_pin, &cmt) == S_OK) {
            CHECK(IsEqualGUID(&cmt.majortype, &MEDIATYPE_Video_),
                  "H14G-24 OutputPin stored mutated mt_ instead of validated snapshot");
            if (cmt.pbFormat) CoTaskMemFree(cmt.pbFormat);
        }

        /* H14G-44: Pause() calls alloc_->Commit() while State_Stopped; Commit() re-entrantly Disconnect()s!
         * Allocator must remain pinned (refs >= 1) during Commit() and drop to 0 after Pause(). */
        CHECK(ralloc.refs == 1, "H14G-44 ralloc refs before Pause=%ld", (long)ralloc.refs);
        hr = flt->lpVtbl->Pause(flt);
        CHECK(ralloc.commit_called == 1, "H14G-44 Commit called=%d", ralloc.commit_called);
        CHECK(ralloc.min_refs_in_commit >= 1,
              "H14G-44 alloc destroyed mid-Commit during re-entrant Disconnect (refs=%ld)",
              (long)ralloc.min_refs_in_commit);
        CHECK(ralloc.refs == 0, "H14G-44 ralloc refs after Pause=%ld (want 0)", (long)ralloc.refs);

        flt->lpVtbl->Stop(flt);
        in_pin->lpVtbl->Disconnect(in_pin);
    }

    if (in_pin) in_pin->lpVtbl->Release(in_pin);
    if (out_pin) out_pin->lpVtbl->Release(out_pin);
    sg->lpVtbl->Release(sg);
    flt->lpVtbl->Release(flt);
}

/* Failing IReferenceClock for H14G-43 */
typedef struct IReferenceClockVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTime)(void *, REFERENCE_TIME_ *);
    HRESULT (WINAPI *AdviseTime)(void *, REFERENCE_TIME_, REFERENCE_TIME_, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(void *, REFERENCE_TIME_, REFERENCE_TIME_, HANDLE, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD_PTR);
} IReferenceClockVtbl_;

typedef struct FailClock {
    IReferenceClockVtbl_ *lpVtbl;
    volatile LONG refs;
    volatile LONG gettime_calls;
    HRESULT hr_ret;
    REFERENCE_TIME_ fixed_time;
} FailClock;

static HRESULT WINAPI fc_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IReferenceClock_)) {
        *o = s; InterlockedIncrement(&((FailClock *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fc_addref(void *s) { return (ULONG)InterlockedIncrement(&((FailClock *)s)->refs); }
static ULONG WINAPI fc_release(void *s) { return (ULONG)InterlockedDecrement(&((FailClock *)s)->refs); }
static HRESULT WINAPI fc_gettime(void *s, REFERENCE_TIME_ *t)
{
    FailClock *c = (FailClock *)s;
    InterlockedIncrement(&c->gettime_calls);
    if (t) *t = c->fixed_time;
    return c->hr_ret;
}
static HRESULT WINAPI fc_at(void *s, REFERENCE_TIME_ a, REFERENCE_TIME_ b, HANDLE h, DWORD_PTR *c) { (void)s; (void)a; (void)b; (void)h; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fc_ap(void *s, REFERENCE_TIME_ a, REFERENCE_TIME_ b, HANDLE h, DWORD_PTR *c) { (void)s; (void)a; (void)b; (void)h; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fc_ua(void *s, DWORD_PTR c) { (void)s; (void)c; return S_OK; }
static IReferenceClockVtbl_ g_fc_vtbl = { fc_qi, fc_addref, fc_release, fc_gettime, fc_at, fc_ap, fc_ua };

typedef struct DeliverCtx {
    IMemInputPin_ *mem;
    IMediaSample_ *smp;
    HANDLE done;
    HRESULT hr;
} DeliverCtx;

static DWORD WINAPI deliver_thread(void *arg)
{
    DeliverCtx *c = (DeliverCtx *)arg;
    c->hr = c->mem->lpVtbl->Receive(c->mem, c->smp);
    SetEvent(c->done);
    return 0;
}

static void test_dshow_h14g43(void)
{
    IBaseFilter_ *nr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NullRenderer_, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_, (void **)&nr);
    CHECK(hr == S_OK && nr != NULL, "H14G-43 CoCreateInstance NullRenderer hr=0x%08lx", (unsigned long)hr);
    if (!nr) return;

    IPin_ *in_pin = NULL;
    CHECK(nr->lpVtbl->FindPin(nr, L"In", &in_pin) == S_OK && in_pin != NULL, "H14G-43 FindPin In");
    IMemInputPin_ *mem = NULL;
    if (in_pin) in_pin->lpVtbl->QueryInterface(in_pin, &IID_IMemInputPin_, (void **)&mem);
    CHECK(mem != NULL, "H14G-43 QI IMemInputPin");

    if (in_pin && mem) {
        FailClock clk = { &g_fc_vtbl, 1, 0, E_FAIL, 0 };
        CHECK(nr->lpVtbl->SetSyncSource(nr, &clk) == S_OK, "H14G-43 SetSyncSource");

        FakePin src;
        memset(&src, 0, sizeof src);
        src.lpVtbl = &g_fp_vtbl;
        src.mem_vtbl = &g_fm_vtbl;
        src.refs = 1;
        src.dir = 1;
        AM_MEDIA_TYPE_ mt = { 0 };
        mt.majortype = MEDIATYPE_Video_;
        mt.formattype = FORMAT_None_;
        CHECK(in_pin->lpVtbl->ReceiveConnection(in_pin, &src, &mt) == S_OK, "H14G-43 ReceiveConnection");

        IMemAllocator_ *alloc = NULL;
        CHECK(mem->lpVtbl->GetAllocator(mem, (void **)&alloc) == S_OK && alloc != NULL, "H14G-43 GetAllocator");
        ALLOCATOR_PROPERTIES_ req = { 2, 64, 1, 0 }, act = { 0 };
        if (alloc) {
            alloc->lpVtbl->SetProperties(alloc, &req, &act);
            alloc->lpVtbl->Commit(alloc);
        }
        /* Start at t_start = 100s; failing GetTime leaves t=0 so broken code computes now = -100s and hangs! */
        CHECK(nr->lpVtbl->Run(nr, 1000000000LL) == S_OK, "H14G-43 Run(100s)");

        IMediaSample_ *smp = NULL;
        if (alloc && alloc->lpVtbl->GetBuffer(alloc, (void **)&smp, NULL, NULL, 0) == S_OK && smp) {
            REFERENCE_TIME_ st = 0, en = 100000;
            smp->lpVtbl->SetTime(smp, &st, &en);
            DeliverCtx dctx = { mem, smp, CreateEventA(NULL, TRUE, FALSE, NULL), E_FAIL };
            HANDLE th = CreateThread(NULL, 0, deliver_thread, &dctx, 0, NULL);
            DWORD wr = WaitForSingleObject(dctx.done, 500);
            CHECK(wr == WAIT_OBJECT_0 && dctx.hr == S_OK,
                  "H14G-43 Receive with failing GetTime hung/failed (wr=%lu hr=0x%08lx calls=%ld)",
                  (unsigned long)wr, (unsigned long)dctx.hr, (long)clk.gettime_calls);
            if (wr != WAIT_OBJECT_0) nr->lpVtbl->Stop(nr);
            if (th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
            CloseHandle(dctx.done);
            smp->lpVtbl->Release(smp);
        }

        nr->lpVtbl->Stop(nr);

        /* Exercise Renderer::deliver_eos -> eos_thread_ -> Stop() join_unlocking_recursive (heap Relock) */
        clk.hr_ret = S_OK;
        clk.fixed_time = 0;
        CHECK(nr->lpVtbl->Run(nr, 0) == S_OK, "H14G-43 Run(0) for EOS");
        if (alloc && alloc->lpVtbl->GetBuffer(alloc, (void **)&smp, NULL, NULL, 0) == S_OK && smp) {
            REFERENCE_TIME_ st = 0, en = 50000000LL; /* 5s in the future so eos_thread_ spawns and sleeps */
            smp->lpVtbl->SetTime(smp, &st, &en);
            CHECK(mem->lpVtbl->Receive(mem, smp) == S_OK, "H14G-43 Receive before EOS");
            smp->lpVtbl->Release(smp);
            CHECK(in_pin->lpVtbl->EndOfStream(in_pin) == S_OK, "H14G-43 EndOfStream");
            CHECK(nr->lpVtbl->Stop(nr) == S_OK, "H14G-43 Stop joining eos_thread_");
            HRESULT phr = nr->lpVtbl->Pause(nr);
            CHECK(phr == S_OK || phr == S_FALSE, "H14G-43 Pause after Stop hr=0x%08lx", (unsigned long)phr);
            CHECK(nr->lpVtbl->Stop(nr) == S_OK, "H14G-43 second Stop");
        }
        if (alloc) { alloc->lpVtbl->Decommit(alloc); alloc->lpVtbl->Release(alloc); }
        in_pin->lpVtbl->Disconnect(in_pin);
        nr->lpVtbl->SetSyncSource(nr, NULL);
    }

    if (mem) mem->lpVtbl->Release(mem);
    if (in_pin) in_pin->lpVtbl->Release(in_pin);
    nr->lpVtbl->Release(nr);
}

/* =========================================================================
 * 2. DNSAPI (src/dnsapi.cpp): H14L-13, H14L-14, H14L-31, H14L-50, H14L-51
 * ========================================================================= */

typedef void *(WINAPI *pfn_DnsApiAlloc)(DWORD);
typedef void *(WINAPI *pfn_DnsApiRealloc)(void *, DWORD);
typedef void  (WINAPI *pfn_DnsApiFree)(void *);
typedef void  (WINAPI *pfn_DnsApiHeapReset)(void *, void *, void *);
typedef LONG  (WINAPI *pfn_DnsQueryEx)(void *, void *, void *);
typedef LONG  (WINAPI *pfn_DnsCancelQuery)(void *);
typedef BOOL  (WINAPI *pfn_DnsGetCacheDataTable)(void **);
typedef LONG  (WINAPI *pfn_DnsQueryConfig)(DWORD, DWORD, const WCHAR *, void *, void *, DWORD *);
typedef PDNS_RECORD (WINAPI *pfn_DnsRecordCopyEx)(PDNS_RECORD, DNS_CHARSET, DNS_CHARSET);
typedef BOOL  (WINAPI *pfn_DnsRecordCompare)(PDNS_RECORD, PDNS_RECORD);
typedef PDNS_RECORD (WINAPI *pfn_DnsRecordSetDetach)(PDNS_RECORD);
typedef DWORD (WINAPI *pfn_DnsConnectionSetProxyInfo)(const WCHAR *, DWORD, const void *);
typedef DWORD (WINAPI *pfn_DnsConnectionGetProxyInfo)(const WCHAR *, DWORD, void *);
typedef void  (WINAPI *pfn_DnsConnectionFreeProxyInfo)(void *);
typedef DWORD (WINAPI *pfn_DnsConnectionDeleteProxyInfo)(const WCHAR *, DWORD);
typedef DWORD (WINAPI *pfn_DnsConnectionGetNameList)(void *);
typedef void  (WINAPI *pfn_DnsConnectionFreeNameList)(void *);
typedef LONG  (WINAPI *pfn_DnsServiceBrowse)(void *, void *);
typedef LONG  (WINAPI *pfn_DnsServiceBrowseCancel)(void *);
typedef DWORD (WINAPI *pfn_DnsServiceRegister)(void *, void *);
typedef DWORD (WINAPI *pfn_DnsServiceDeRegister)(void *, void *);
typedef LONG  (WINAPI *pfn_DnsServiceResolve)(void *, void *);
typedef LONG  (WINAPI *pfn_DnsStartMulticastQuery)(void *, void *);
typedef LONG  (WINAPI *pfn_DnsStopMulticastQuery)(void *);
typedef void *(WINAPI *pfn_DnsServiceConstructInstance)(const WCHAR *, const WCHAR *, DWORD *, void *, WORD, WORD, WORD, DWORD, const WCHAR **, const WCHAR **);
typedef void  (WINAPI *pfn_DnsServiceFreeInstance)(void *);
typedef DWORD (WINAPI *pfn_ThreadPool_QueueWork)(void (WINAPI *)(void *), void *);

typedef struct DnsConnProxyInfo_T {
    DWORD version;
    WCHAR *friendly_name;
    DWORD flags;
    DWORD sw;
    union {
        struct { WCHAR *server, *user, *pass, *excep, *extra; WORD port; } config;
        struct { WCHAR *script, *user, *pass; } script;
    };
} DnsConnProxyInfo_T;

typedef struct DnsConnName_T { WCHAR wszName[65]; } DnsConnName_T;
typedef struct DnsConnNameList_T { DWORD count; DnsConnName_T *names; } DnsConnNameList_T;

typedef struct DnsSvcBrowseReq_T {
    ULONG Version;
    ULONG InterfaceIndex;
    const WCHAR *QueryName;
    void *pBrowseCallback;
    void *pQueryContext;
} DnsSvcBrowseReq_T;

typedef struct DnsSvcRegReq_T {
    ULONG Version;
    ULONG InterfaceIndex;
    void *pServiceInstance;
    void *pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} DnsSvcRegReq_T;

typedef struct DnsSvcResolveReq_T {
    ULONG Version;
    ULONG InterfaceIndex;
    const WCHAR *QueryName;
    void *pResolveCompletionCallback;
    void *pQueryContext;
} DnsSvcResolveReq_T;

typedef struct MdnsQueryReq_T {
    ULONG Version;
    ULONG ulRefCount;
    const WCHAR *Query;
    WORD QueryType;
    ULONG64 QueryOptions;
    ULONG InterfaceIndex;
    void *pQueryCallback;
    void *pQueryContext;
    BOOL fAnswerReceived;
    ULONG ulResendCount;
} MdnsQueryReq_T;

typedef struct MdnsQueryHandle_T {
    WCHAR nameBuf[256];
    WORD wType;
    void *pSubscription;
    void *pWnfCallbackParams;
    ULONG stateNameData[2];
} MdnsQueryHandle_T;

typedef struct DnsQueryReq_T {
    ULONG Version;
    const WCHAR *QueryName;
    WORD QueryType;
    ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    void *pQueryCompletionCallback;
    void *pQueryContext;
} DnsQueryReq_T;

typedef struct DnsQueryRes_T {
    ULONG Version;
    LONG QueryStatus;
    ULONG64 QueryOptions;
    PDNS_RECORD pQueryRecords;
    void *Reserved;
} DnsQueryRes_T;

typedef void (WINAPI *pfn_DnsRecordListFree)(PDNS_RECORD, DNS_FREE_TYPE);
static pfn_DnsServiceBrowseCancel g_pBrowseCancel = NULL;
static pfn_DnsServiceFreeInstance g_pSvcFreeInst = NULL;
static pfn_DnsRecordListFree g_pRecListFree = NULL;
static volatile LONG g_custom_alloc_hits = 0;
static volatile LONG g_custom_free_hits = 0;
static volatile LONG g_custom_reent_ok = 0;
static volatile LONG g_custom_alloc_throw_on = 0;
static HANDLE g_reg_ev = NULL;
static HANDLE g_dereg_ev = NULL;
static HANDLE g_browse_ev = NULL;
static HANDLE g_mdns_exit_ev = NULL;

static void *WINAPI custom_dns_alloc(DWORD sz)
{
    LONG hit = InterlockedIncrement(&g_custom_alloc_hits);
    LONG throw_on = g_custom_alloc_throw_on;
    if (throw_on > 0 && hit == throw_on) {
        g_custom_alloc_throw_on = 0;
        RaiseException(0xE0001446u, 0, 0, NULL);
    }
    if (g_pBrowseCancel) {
        /* Re-enter sd_lock from inside custom allocator: deadlocks on golden if called under sd_lock! */
        void *bogus_cancel = (void *)(uintptr_t)0x10000001u;
        (void)g_pBrowseCancel(&bogus_cancel);
        InterlockedIncrement(&g_custom_reent_ok);
    }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz ? sz : 1);
}
static void *WINAPI custom_dns_realloc(void *p, DWORD sz)
{
    return HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, p, sz ? sz : 1);
}
static void WINAPI custom_dns_free(void *p)
{
    InterlockedIncrement(&g_custom_free_hits);
    if (g_pBrowseCancel) {
        void *bogus_cancel = (void *)(uintptr_t)0x10000001u;
        (void)g_pBrowseCancel(&bogus_cancel);
    }
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static void WINAPI on_reg_done(DWORD st, void *ctx, void *inst)
{
    (void)st; (void)ctx;
    if (inst && g_pSvcFreeInst) g_pSvcFreeInst(inst);
    if (g_reg_ev) SetEvent(g_reg_ev);
}
static void WINAPI on_dereg_done(DWORD st, void *ctx, void *inst)
{
    (void)st; (void)ctx;
    if (inst && g_pSvcFreeInst) g_pSvcFreeInst(inst);
    if (g_dereg_ev) SetEvent(g_dereg_ev);
}
static void WINAPI on_browse_cb(DWORD st, void *ctx, PDNS_RECORD recs)
{
    (void)st; (void)ctx;
    if (recs && g_pRecListFree) g_pRecListFree(recs, DnsFreeRecordList);
    if (g_browse_ev) SetEvent(g_browse_ev);
}
static void WINAPI on_mdns_exit_cb(void *ctx, void *h, void *res)
{
    (void)ctx; (void)h; (void)res;
    if (g_mdns_exit_ev) SetEvent(g_mdns_exit_ev);
    ExitThread(0); /* Unwinds mdns_query_worker_thread while dispatching == true */
}

typedef struct StopMdnsCtx {
    pfn_DnsStopMulticastQuery stop_fn;
    MdnsQueryHandle_T *h;
    HANDLE done;
    LONG rc;
} StopMdnsCtx;

static DWORD WINAPI stop_mdns_thread(void *arg)
{
    StopMdnsCtx *c = (StopMdnsCtx *)arg;
    c->rc = c->stop_fn(c->h);
    SetEvent(c->done);
    return 0;
}

typedef struct SuspendProbeCtx {
    HANDLE target;
    HANDLE ready;
    HANDLE done;
    DWORD suspend_rc;
    DWORD resume_rc;
} SuspendProbeCtx;

static DWORD WINAPI suspend_probe_thread(void *arg)
{
    SuspendProbeCtx *c = (SuspendProbeCtx *)arg;
    SetEvent(c->ready);
    c->suspend_rc = SuspendThread(c->target);
    if (c->suspend_rc != (DWORD)-1) c->resume_rc = ResumeThread(c->target);
    SetEvent(c->done);
    return 0;
}

static void check_self_suspendable(const char *tag)
{
    HANDLE self = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self,
                         THREAD_SUSPEND_RESUME, FALSE, 0))
        return;
    SuspendProbeCtx ctx = { self, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), (DWORD)-1, (DWORD)-1 };
    HANDLE th = CreateThread(NULL, 0, suspend_probe_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready, 1000);
    DWORD wr = WaitForSingleObject(ctx.done, 1000);
    CHECK(wr == WAIT_OBJECT_0 && ctx.suspend_rc != (DWORD)-1,
          "%s self-suspend failed (wr=%lu rc=%lu) -> tt_nosuspend leaked!", tag, (unsigned long)wr, (unsigned long)ctx.suspend_rc);
    if (th) { WaitForSingleObject(th, 500); CloseHandle(th); }
    CloseHandle(ctx.ready);
    CloseHandle(ctx.done);
    CloseHandle(self);
}

static void test_dnsapi_fixes(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    CHECK(d != NULL, "dnsapi load");
    if (!d) return;

    pfn_DnsApiAlloc pAlloc = (pfn_DnsApiAlloc)GetProcAddress(d, "DnsApiAlloc");
    pfn_DnsApiFree pFree = (pfn_DnsApiFree)GetProcAddress(d, "DnsApiFree");
    g_pRecListFree = (pfn_DnsRecordListFree)GetProcAddress(d, "DnsRecordListFree");
    pfn_DnsApiHeapReset pHeapReset = (pfn_DnsApiHeapReset)GetProcAddress(d, "DnsApiHeapReset");
    pfn_DnsQueryEx pQueryEx = (pfn_DnsQueryEx)GetProcAddress(d, "DnsQueryEx");
    pfn_DnsCancelQuery pCancelQuery = (pfn_DnsCancelQuery)GetProcAddress(d, "DnsCancelQuery");
    pfn_DnsGetCacheDataTable pGetCache = (pfn_DnsGetCacheDataTable)GetProcAddress(d, "DnsGetCacheDataTable");
    pfn_DnsQueryConfig pQueryCfg = (pfn_DnsQueryConfig)GetProcAddress(d, "DnsQueryConfig");
    pfn_DnsRecordCopyEx pCopyEx = (pfn_DnsRecordCopyEx)GetProcAddress(d, "DnsRecordCopyEx");
    pfn_DnsRecordCompare pRecCmp = (pfn_DnsRecordCompare)GetProcAddress(d, "DnsRecordCompare");
    pfn_DnsRecordSetDetach pDetach = (pfn_DnsRecordSetDetach)GetProcAddress(d, "DnsRecordSetDetach");
    pfn_DnsConnectionSetProxyInfo pSetProxy = (pfn_DnsConnectionSetProxyInfo)GetProcAddress(d, "DnsConnectionSetProxyInfo");
    pfn_DnsConnectionGetProxyInfo pGetProxy = (pfn_DnsConnectionGetProxyInfo)GetProcAddress(d, "DnsConnectionGetProxyInfo");
    pfn_DnsConnectionFreeProxyInfo pFreeProxy = (pfn_DnsConnectionFreeProxyInfo)GetProcAddress(d, "DnsConnectionFreeProxyInfo");
    pfn_DnsConnectionDeleteProxyInfo pDelProxy = (pfn_DnsConnectionDeleteProxyInfo)GetProcAddress(d, "DnsConnectionDeleteProxyInfo");
    pfn_DnsConnectionGetNameList pGetNames = (pfn_DnsConnectionGetNameList)GetProcAddress(d, "DnsConnectionGetNameList");
    pfn_DnsConnectionFreeNameList pFreeNames = (pfn_DnsConnectionFreeNameList)GetProcAddress(d, "DnsConnectionFreeNameList");
    pfn_DnsServiceBrowse pBrowse = (pfn_DnsServiceBrowse)GetProcAddress(d, "DnsServiceBrowse");
    pfn_DnsServiceBrowseCancel pBrowseCancel = (pfn_DnsServiceBrowseCancel)GetProcAddress(d, "DnsServiceBrowseCancel");
    pfn_DnsServiceRegister pReg = (pfn_DnsServiceRegister)GetProcAddress(d, "DnsServiceRegister");
    pfn_DnsServiceDeRegister pDeReg = (pfn_DnsServiceDeRegister)GetProcAddress(d, "DnsServiceDeRegister");
    pfn_DnsServiceResolve pResolve = (pfn_DnsServiceResolve)GetProcAddress(d, "DnsServiceResolve");
    pfn_DnsStartMulticastQuery pStartMdns = (pfn_DnsStartMulticastQuery)GetProcAddress(d, "DnsStartMulticastQuery");
    pfn_DnsStopMulticastQuery pStopMdns = (pfn_DnsStopMulticastQuery)GetProcAddress(d, "DnsStopMulticastQuery");
    pfn_DnsServiceConstructInstance pConstruct = (pfn_DnsServiceConstructInstance)GetProcAddress(d, "DnsServiceConstructInstance");
    pfn_DnsServiceFreeInstance pFreeInst = (pfn_DnsServiceFreeInstance)GetProcAddress(d, "DnsServiceFreeInstance");
    pfn_ThreadPool_QueueWork pTpQueue = (pfn_ThreadPool_QueueWork)GetProcAddress(d, "ThreadPool_QueueWork");

    /* H14L-31: UTF-8 widening bug in DnsConnectionGetProxyInfo / DnsConnectionGetNameList */
    if (pSetProxy && pGetProxy && pFreeProxy && pDelProxy && pGetNames && pFreeNames) {
        static const WCHAR kConn[] = L"Caf\x00E9-\x8FDE\x63A5";
        static const WCHAR kFriendly[] = L"Pr\x00F6xy-\x65E5\x672C";
        static const WCHAR kSrv[] = L"srv-\x00FC.example";
        DnsConnProxyInfo_T in_p;
        memset(&in_p, 0, sizeof in_p);
        in_p.version = 1;
        in_p.friendly_name = (WCHAR *)kFriendly;
        in_p.sw = 0;
        in_p.config.server = (WCHAR *)kSrv;
        in_p.config.port = 8080;
        CHECK(pSetProxy(kConn, 0, &in_p) == 0, "H14L-31 SetProxyInfo");

        DnsConnProxyInfo_T out_p;
        memset(&out_p, 0, sizeof out_p);
        CHECK(pGetProxy(kConn, 0, &out_p) == 0, "H14L-31 GetProxyInfo");
        CHECK(out_p.friendly_name && wcscmp(out_p.friendly_name, kFriendly) == 0,
              "H14L-31 friendly_name UTF-16 roundtrip mismatch");
        CHECK(out_p.config.server && wcscmp(out_p.config.server, kSrv) == 0,
              "H14L-31 server UTF-16 roundtrip mismatch");
        pFreeProxy(&out_p);

        DnsConnNameList_T nl = { 0, NULL };
        CHECK(pGetNames(&nl) == 0 && nl.count >= 1 && nl.names != NULL, "H14L-31 GetNameList");
        int found_conn = 0;
        for (DWORD i = 0; i < nl.count; i++) {
            if (wcscmp(nl.names[i].wszName, kConn) == 0) found_conn = 1;
        }
        CHECK(found_conn, "H14L-31 GetNameList UTF-16 name mismatch");
        pFreeNames(&nl);
        pDelProxy(kConn, 0);
    }

    /* H14L-51: NX callbacks rejected with ERROR_INVALID_PARAMETER */
    if (pQueryEx) {
        DnsQueryReq_T rq = { 0 };
        DnsQueryRes_T rs = { 0 };
        rq.Version = 1; rq.QueryName = L"localhost"; rq.QueryType = DNS_TYPE_A;
        rq.pQueryCompletionCallback = g_nx_page;
        rs.Version = 1;
        CHECK(pQueryEx(&rq, &rs, NULL) == ERROR_INVALID_PARAMETER, "H14L-51 DnsQueryEx NX cb");
        /* H14L-50: unprobed pointers */
        CHECK(pQueryEx(g_noaccess, &rs, NULL) == ERROR_INVALID_PARAMETER, "H14L-50 DnsQueryEx bad req");
        CHECK(pQueryEx(&rq, g_noaccess, NULL) == ERROR_INVALID_PARAMETER, "H14L-50 DnsQueryEx bad res");
    }
    if (pCancelQuery) {
        CHECK(pCancelQuery(g_noaccess) == ERROR_INVALID_PARAMETER, "H14L-50 DnsCancelQuery bad ptr");
    }
    if (pGetCache) {
        CHECK(pGetCache((void **)g_noaccess) == FALSE, "H14L-50 DnsGetCacheDataTable bad out");
    }
    if (pQueryCfg) {
        DWORD len = 64;
        CHECK(pQueryCfg(12, 0, NULL, NULL, NULL, (DWORD *)g_noaccess) == ERROR_INVALID_PARAMETER,
              "H14L-50 DnsQueryConfig bad buflen");
        CHECK(pQueryCfg(12, 0, NULL, NULL, g_noaccess, &len) == ERROR_INVALID_PARAMETER,
              "H14L-50 DnsQueryConfig bad buf");
    }
    if (pBrowse) {
        DnsSvcBrowseReq_T br = { 1, 0, L"_http._tcp.local", g_nx_page, NULL };
        void *cancel = NULL;
        CHECK(pBrowse(&br, &cancel) == ERROR_INVALID_PARAMETER, "H14L-51 DnsServiceBrowse NX cb");
    }
    if (pReg && pDeReg && pConstruct && pFreeInst) {
        DWORD ip4 = 0x0100007Fu;
        void *inst = pConstruct(L"nx._test._tcp.local", L"host.local", &ip4, NULL, 1234, 0, 0, 0, NULL, NULL);
        if (inst) {
            DnsSvcRegReq_T rr = { 1, 0, inst, g_nx_page, NULL, NULL, FALSE };
            void *cancel = NULL;
            CHECK(pReg(&rr, &cancel) == ERROR_INVALID_PARAMETER, "H14L-51 DnsServiceRegister NX cb");
            CHECK(pDeReg(&rr, NULL) == ERROR_INVALID_PARAMETER, "H14L-51 DnsServiceDeRegister NX cb");
            pFreeInst(inst);
        }
    }
    if (pResolve) {
        DnsSvcResolveReq_T rrq = { 1, 0, L"nx._test._tcp.local", g_nx_page, NULL };
        void *cancel = NULL;
        CHECK(pResolve(&rrq, &cancel) == ERROR_INVALID_PARAMETER, "H14L-51 DnsServiceResolve NX cb");
    }
    if (pStartMdns) {
        MdnsQueryReq_T mq = { 0 };
        MdnsQueryHandle_T mh;
        memset(&mh, 0, sizeof mh);
        mq.Version = 1; mq.Query = L"_http._tcp.local"; mq.QueryType = DNS_TYPE_PTR;
        mq.pQueryCallback = g_nx_page;
        CHECK(pStartMdns(&mq, &mh) == ERROR_INVALID_PARAMETER, "H14L-51 DnsStartMulticastQuery NX cb");
    }
    if (pTpQueue) {
        CHECK(pTpQueue((void (WINAPI *)(void *))g_nx_page, NULL) == ERROR_INVALID_PARAMETER,
              "H14L-51 ThreadPool_QueueWork NX cb");
    }

    /* H14L-50: truncated DNS_TYPE_TEXT (wDataLength=0) right before PAGE_NOACCESS */
    if (pCopyEx && pRecCmp && pDetach) {
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            size_t hdr_sz = offsetof(DNS_RECORDW, Data);
            DNS_RECORDW *trunc = (DNS_RECORDW *)(two + 4096 - hdr_sz);
            memset(trunc, 0, hdr_sz);
            trunc->pName = (PWSTR)L"trunc.example";
            trunc->wType = DNS_TYPE_TEXT;
            trunc->wDataLength = 0;
            trunc->Flags.DW = 1u | (1u << 3);

            PDNS_RECORD cp = pCopyEx((PDNS_RECORD)trunc, DnsCharSetUnicode, DnsCharSetUnicode);
            CHECK(cp == NULL, "H14L-50 DnsRecordCopyEx truncated TXT must return NULL");
            if (cp && g_pRecListFree) g_pRecListFree(cp, DnsFreeRecordList);

            CHECK(pRecCmp((PDNS_RECORD)trunc, (PDNS_RECORD)trunc) == FALSE,
                  "H14L-50 DnsRecordCompare truncated TXT must return FALSE");

            /* DnsRecordSetDetach with unreadable pNext */
            DNS_RECORDW bad_set;
            memset(&bad_set, 0, sizeof bad_set);
            bad_set.pNext = (DNS_RECORDW *)g_noaccess;
            CHECK(pDetach((PDNS_RECORD)&bad_set) == NULL, "H14L-50 DnsRecordSetDetach bad pNext");

            VirtualFree(two, 0, MEM_RELEASE);
        }
    }

    /* H14L-13: DnsApiHeapReset NX rejection + re-entrant sd_lock inside custom alloc/free */
    if (pHeapReset && pAlloc && pFree && pReg && pDeReg && pBrowse && pBrowseCancel && pConstruct && pFreeInst) {
        g_pBrowseCancel = pBrowseCancel;
        g_pSvcFreeInst = pFreeInst;

        /* Reject NX pointers in DnsApiHeapReset */
        pHeapReset(g_nx_page, g_nx_page, g_nx_page);
        void *probe_blk = pAlloc(32);
        CHECK(probe_blk != NULL, "H14L-13 DnsApiAlloc after NX DnsApiHeapReset");
        if (probe_blk) pFree(probe_blk);

        /* Valid custom allocator that re-enters sd_lock */
        g_custom_alloc_hits = 0;
        g_custom_free_hits = 0;
        g_custom_reent_ok = 0;
        g_reg_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_dereg_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_browse_ev = CreateEventA(NULL, FALSE, FALSE, NULL);

        pHeapReset((void *)custom_dns_alloc, (void *)custom_dns_realloc, (void *)custom_dns_free);

        DWORD ip4 = 0x0100007Fu;
        WCHAR svc_name[128], svc_type[96];
        DWORD pid = GetCurrentProcessId();
        swprintf(svc_type, 96, L"_h14p111f%lu._tcp.local", (unsigned long)pid);
        swprintf(svc_name, 128, L"inst._h14p111f%lu._tcp.local", (unsigned long)pid);

        void *inst = pConstruct(svc_name, L"h14host.local", &ip4, NULL, 9123, 0, 0, 0, NULL, NULL);
        CHECK(inst != NULL, "H14L-13 ConstructInstance");
        if (inst) {
            DnsSvcRegReq_T rr = { 1, 0, inst, (void *)on_reg_done, NULL, NULL, FALSE };
            void *rcancel = NULL;
            CHECK(pReg(&rr, &rcancel) == DNS_REQUEST_PENDING, "H14L-13 DnsServiceRegister");
            CHECK(WaitForSingleObject(g_reg_ev, 2000) == WAIT_OBJECT_0, "H14L-13 reg callback");

            DnsSvcBrowseReq_T br = { 1, 0, svc_type, (void *)on_browse_cb, NULL };
            void *bcancel = NULL;
            CHECK(pBrowse(&br, &bcancel) == DNS_REQUEST_PENDING, "H14L-13 DnsServiceBrowse");
            CHECK(WaitForSingleObject(g_browse_ev, 2000) == WAIT_OBJECT_0, "H14L-13 browse callback");
            CHECK(pBrowseCancel(&bcancel) == 0, "H14L-13 DnsServiceBrowseCancel");
            CHECK(WaitForSingleObject(g_browse_ev, 2000) == WAIT_OBJECT_0, "H14L-13 browse cancel callback");

            CHECK(g_custom_alloc_hits > 0 && g_custom_reent_ok > 0,
                  "H14L-13 custom alloc hits=%ld reent=%ld", (long)g_custom_alloc_hits, (long)g_custom_reent_ok);

            /* R1 #1/#2: SEH thrown mid-build inside custom DnsApiHeapReset allocator during
             * DnsServiceBrowse and DnsStartMulticastQuery must unwind cleanly at tt_nosuspend == 0,
             * free the partial record via custom_dns_free, and leave cancel/stop non-deadlocking. */
            {
                SehSlot slot;
                memset(&slot, 0, sizeof slot);
                TlsSetValue(g_seh_tls, &slot);

                /* Browse: 1st record (PTR) allocates, 2nd record (SRV) raises SEH */
                LONG frees_before = g_custom_free_hits;
                g_custom_alloc_hits = 0;
                g_custom_alloc_throw_on = 2;
                void *bcancel_seh = NULL;
                slot.filter_code = 0xE0001446u;
                slot.caught = 0;
                if (setjmp(slot.jb) == 0) {
                    slot.active = 1;
                    (void)pBrowse(&br, &bcancel_seh);
                    slot.active = 0;
                }
                g_custom_alloc_throw_on = 0;
                CHECK(slot.caught == 1, "R1-dnsapi DnsServiceBrowse mid-build SEH caught");
                CHECK(g_custom_free_hits > frees_before,
                      "R1-dnsapi DnsServiceBrowse SEH unwind did not free partial record (frees %ld->%ld)",
                      (long)frees_before, (long)g_custom_free_hits);
                check_self_suspendable("R1-dnsapi-browse-seh");
                if (bcancel_seh) {
                    CHECK(pBrowseCancel(&bcancel_seh) == 0, "R1-dnsapi cancel browse after SEH");
                    CHECK(WaitForSingleObject(g_browse_ev, 2000) == WAIT_OBJECT_0, "R1-dnsapi cancel browse cb after SEH");
                }

                /* StartMulticastQuery: 1st record (PTR) allocates, 2nd record (SRV) raises SEH */
                if (pStartMdns && pStopMdns) {
                    frees_before = g_custom_free_hits;
                    g_custom_alloc_hits = 0;
                    g_custom_alloc_throw_on = 2;
                    MdnsQueryReq_T mq_seh = { 0 };
                    MdnsQueryHandle_T mh_seh;
                    memset(&mh_seh, 0, sizeof mh_seh);
                    mq_seh.Version = 1;
                    mq_seh.Query = svc_type;
                    mq_seh.QueryType = DNS_TYPE_PTR;
                    mq_seh.pQueryCallback = (void *)on_mdns_exit_cb;
                    slot.filter_code = 0xE0001446u;
                    slot.caught = 0;
                    if (setjmp(slot.jb) == 0) {
                        slot.active = 1;
                        (void)pStartMdns(&mq_seh, &mh_seh);
                        slot.active = 0;
                    }
                    g_custom_alloc_throw_on = 0;
                    CHECK(slot.caught == 1, "R1-dnsapi DnsStartMulticastQuery mid-build SEH caught");
                    CHECK(g_custom_free_hits > frees_before,
                          "R1-dnsapi DnsStartMulticastQuery SEH unwind did not free partial record (frees %ld->%ld)",
                          (long)frees_before, (long)g_custom_free_hits);
                    check_self_suspendable("R1-dnsapi-mdns-seh");
                    CHECK(pStopMdns(&mh_seh) == 0, "R1-dnsapi DnsStopMulticastQuery after SEH");
                }
                TlsSetValue(g_seh_tls, NULL);
            }

            /* H14L-14: mdns_query_worker_thread calls ExitThread(0) -> DnsStopMulticastQuery must not deadlock */
            if (pStartMdns && pStopMdns) {
                g_mdns_exit_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
                MdnsQueryReq_T mq = { 0 };
                MdnsQueryHandle_T mh;
                memset(&mh, 0, sizeof mh);
                mq.Version = 1;
                mq.Query = svc_type;
                mq.QueryType = DNS_TYPE_PTR;
                mq.pQueryCallback = (void *)on_mdns_exit_cb;
                CHECK(pStartMdns(&mq, &mh) == 0, "H14L-14 DnsStartMulticastQuery");
                CHECK(WaitForSingleObject(g_mdns_exit_ev, 2000) == WAIT_OBJECT_0, "H14L-14 mdns cb entered");
                /* Give worker thread a tiny moment to finish ExitThread(0) unwind */
                StopMdnsCtx sctx = { pStopMdns, &mh, CreateEventA(NULL, TRUE, FALSE, NULL), -1 };
                HANDLE sth = CreateThread(NULL, 0, stop_mdns_thread, &sctx, 0, NULL);
                DWORD swr = WaitForSingleObject(sctx.done, 1500);
                CHECK(swr == WAIT_OBJECT_0 && sctx.rc == 0,
                      "H14L-14 DnsStopMulticastQuery deadlocked/failed after ExitThread (wr=%lu rc=%ld)",
                      (unsigned long)swr, (long)sctx.rc);
                if (sth) { WaitForSingleObject(sth, 500); CloseHandle(sth); }
                CloseHandle(sctx.done);
                CloseHandle(g_mdns_exit_ev);
                g_mdns_exit_ev = NULL;
            }

            DnsSvcRegReq_T dr = { 1, 0, inst, (void *)on_dereg_done, NULL, NULL, FALSE };
            CHECK(pDeReg(&dr, NULL) == DNS_REQUEST_PENDING, "H14L-13 DnsServiceDeRegister");
            CHECK(WaitForSingleObject(g_dereg_ev, 2000) == WAIT_OBJECT_0, "H14L-13 dereg callback");
            pFreeInst(inst);
        }

        pHeapReset(NULL, NULL, NULL);
        g_pBrowseCancel = NULL;
        CloseHandle(g_reg_ev); CloseHandle(g_dereg_ev); CloseHandle(g_browse_ev);
        g_reg_ev = g_dereg_ev = g_browse_ev = NULL;
    }
}

/* =========================================================================
 * 3. RPCRT4 (src/rpcrt4_ext.cpp): H14J-14, H14J-37, SIB-H14B-8
 * ========================================================================= */

static void *WINAPI rpcss_throw_alloc(SIZE_T sz)
{
    (void)sz;
    RaiseException(0xE0001441u, 0, 0, NULL);
    return NULL;
}
static void WINAPI rpcss_throw_free(void *p)
{
    (void)p;
    RaiseException(0xE0001442u, 0, 0, NULL);
}

/* Custom IPSFactoryBuffer + IClassFactory for H14J-37 */
static const GUID CLSID_TestPSF_ = { 0x4411f140, 0x1111, 0x4444, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
static const GUID IID_TestPSF_   = { 0x4411f141, 0x1111, 0x4444, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
static const GUID IID_IPSFactoryBuffer_T = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };

typedef struct IPSFVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateProxy)(void *, IUnknown *, REFIID, void **, void **);
    HRESULT (WINAPI *CreateStub)(void *, REFIID, IUnknown *, void **);
} IPSFVtbl_T;

typedef struct ThrowPSF {
    IPSFVtbl_T *lpVtbl;
    volatile LONG refs;
} ThrowPSF;

static HRESULT WINAPI psf_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPSFactoryBuffer_T)) {
        *o = s; InterlockedIncrement(&((ThrowPSF *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI psf_addref(void *s) { return (ULONG)InterlockedIncrement(&((ThrowPSF *)s)->refs); }
static ULONG WINAPI psf_release(void *s) { return (ULONG)InterlockedDecrement(&((ThrowPSF *)s)->refs); }
static HRESULT WINAPI psf_create_proxy(void *s, IUnknown *outer, REFIID r, void **p, void **pv)
{
    (void)s; (void)outer; (void)r; (void)p; (void)pv;
    RaiseException(0xE0001443u, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI psf_create_stub(void *s, REFIID r, IUnknown *srv, void **st)
{
    (void)s; (void)r; (void)srv; (void)st;
    RaiseException(0xE0001444u, 0, 0, NULL);
    return E_FAIL;
}
static IPSFVtbl_T g_psf_vtbl = { psf_qi, psf_addref, psf_release, psf_create_proxy, psf_create_stub };

typedef struct PsfClassFactory {
    IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
    ThrowPSF *psf;
} PsfClassFactory;

static HRESULT WINAPI cf_qi(IClassFactory *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory) || IsEqualGUID(r, &IID_IPSFactoryBuffer_T)) {
        if (IsEqualGUID(r, &IID_IPSFactoryBuffer_T)) {
            PsfClassFactory *cf = (PsfClassFactory *)s;
            *o = cf->psf;
            InterlockedIncrement(&cf->psf->refs);
            return S_OK;
        }
        *o = s; InterlockedIncrement(&((PsfClassFactory *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *s) { return (ULONG)InterlockedIncrement(&((PsfClassFactory *)s)->refs); }
static ULONG WINAPI cf_release(IClassFactory *s) { return (ULONG)InterlockedDecrement(&((PsfClassFactory *)s)->refs); }
static HRESULT WINAPI cf_create(IClassFactory *s, IUnknown *outer, REFIID r, void **o)
{
    (void)outer;
    PsfClassFactory *cf = (PsfClassFactory *)s;
    return cf->psf->lpVtbl->QueryInterface(cf->psf, r, o);
}
static HRESULT WINAPI cf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };

/* Minimal async RPC server + APC client for SIB-H14B-8 */
#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)
#define P_SZ ((unsigned)sizeof(void *))

static const GUID kIfP111fRpc = { 0x99887766, 0x5544, 0x4321, { 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89 } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

void * __RPC_USER MIDL_user_allocate(size_t n) { return malloc(n ? n : 1); }
void __RPC_USER MIDL_user_free(void *p) { free(p); }

static LONG WINAPI p111f_srv_op(handle_t h, LONG val, LONG *out_v)
{
    (void)h;
    *out_v = val + 42;
    return 77;
}

static const unsigned char kTypeFmt[] = { 0x00, 0x00 };
static const unsigned char kSrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(3 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x03,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(3 * P_SZ), 0x08, 0x00,
};
static const unsigned char kCliAsyncProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x03,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned short kOffsets[] = { 0 };
static const SERVER_ROUTINE kRoutines[] = { (SERVER_ROUTINE)p111f_srv_op };
static RPC_DISPATCH_FUNCTION kDispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kDisp = { 1, kDispFns, 0 };
static RPC_SERVER_INTERFACE kSrvIf;
static RPC_CLIENT_INTERFACE kCliIf;
static MIDL_STUB_DESC kSrvDesc, kCliDesc;
static MIDL_SERVER_INFO kSrvInfo;

static volatile LONG g_apc_ran = 0;
static void WINAPI p111f_rpc_apc(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    InterlockedIncrement(&g_apc_ran);
}

static void call_async_apc_op(PRPC_ASYNC_STATE as, handle_t h, LONG val, LONG *out_v)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kCliDesc, kCliAsyncProcFmt, as, h, val, out_v);
#else
    void *frame[4] = { as, h, (void *)(intptr_t)val, out_v };
    NdrAsyncClientCall(&kCliDesc, kCliAsyncProcFmt, frame);
#endif
}

static void test_rpcrt4_ext_fixes(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "rpcrt4 load");
    if (!rpc) return;

    void  (WINAPI *pEn)(void) = (void (WINAPI *)(void))GetProcAddress(rpc, "RpcSsEnableAllocate");
    void  (WINAPI *pDis)(void) = (void (WINAPI *)(void))GetProcAddress(rpc, "RpcSsDisableAllocate");
    void *(WINAPI *pAlloc)(SIZE_T) = (void *(WINAPI *)(SIZE_T))GetProcAddress(rpc, "RpcSsAllocate");
    void  (WINAPI *pFree)(void *) = (void (WINAPI *)(void *))GetProcAddress(rpc, "RpcSsFree");
    void  (WINAPI *pSetAF)(void *, void *) = (void (WINAPI *)(void *, void *))GetProcAddress(rpc, "RpcSsSetClientAllocFree");
    HRESULT (WINAPI *pCreateProxy)(const GUID *, void *, void **, void **) =
        (HRESULT (WINAPI *)(const GUID *, void *, void **, void **))GetProcAddress(rpc, "NdrpCreateProxy");
    HRESULT (WINAPI *pCreateStub)(const GUID *, void *, void **) =
        (HRESULT (WINAPI *)(const GUID *, void *, void **))GetProcAddress(rpc, "NdrpCreateStub");

    /* H14J-14: RpcSs* NX callback guard + AppCall SEH */
    if (pEn && pDis && pAlloc && pFree && pSetAF) {
        pEn();
        pSetAF(g_nx_page, g_nx_page);
        void *r = pAlloc(32);
        CHECK(r == NULL, "H14J-14 RpcSsAllocate with NX alloc_fn must return NULL");
        pFree((void *)(uintptr_t)0x123456);
        pDis();

        /* SEH inside valid RpcSsAllocate / RpcSsFree / RpcSsDisableAllocate */
        SehSlot slot;
        memset(&slot, 0, sizeof slot);
        TlsSetValue(g_seh_tls, &slot);

        pEn();
        pSetAF((void *)rpcss_throw_alloc, (void *)rpcss_throw_free);
        slot.filter_code = 0xE0001441u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)pAlloc(16);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "H14J-14 SEH caught from RpcSsAllocate");

        slot.filter_code = 0xE0001442u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            pFree((void *)(uintptr_t)0x4444);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "H14J-14 SEH caught from RpcSsFree");

        /* Allocate using default alloc, then set throwing free_fn, then DisableAllocate */
        pSetAF(NULL, NULL);
        void *blk = pAlloc(16);
        CHECK(blk != NULL, "H14J-14 default RpcSsAllocate");
        pSetAF(NULL, (void *)rpcss_throw_free);
        slot.filter_code = 0xE0001442u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            pDis();
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "H14J-14 SEH caught from RpcSsDisableAllocate");
        pSetAF(NULL, NULL);
        if (blk) pFree(blk);
        TlsSetValue(g_seh_tls, NULL);
    }

    /* H14J-37: NdrpCreateProxy / NdrpCreateStub psf UnwindUndo on SEH */
    if (pCreateProxy && pCreateStub) {
        ThrowPSF psf = { &g_psf_vtbl, 0 };
        PsfClassFactory cf = { &g_cf_vtbl, 1, &psf };
        DWORD reg_cookie = 0;
        HRESULT hr = CoRegisterClassObject(&CLSID_TestPSF_, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
        CHECK(hr == S_OK, "H14J-37 CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);
        hr = CoRegisterPSClsid(&IID_TestPSF_, &CLSID_TestPSF_);
        CHECK(hr == S_OK, "H14J-37 CoRegisterPSClsid hr=0x%08lx", (unsigned long)hr);

        SehSlot slot;
        memset(&slot, 0, sizeof slot);
        TlsSetValue(g_seh_tls, &slot);

        void *proxy = NULL, *pv = NULL, *stub = NULL;
        slot.filter_code = 0xE0001443u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)pCreateProxy(&IID_TestPSF_, NULL, &proxy, &pv);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "H14J-37 NdrpCreateProxy SEH caught");
        CHECK(psf.refs == 0, "H14J-37 NdrpCreateProxy leaked psf (refs=%ld)", (long)psf.refs);

        slot.filter_code = 0xE0001444u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)pCreateStub(&IID_TestPSF_, NULL, &stub);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "H14J-37 NdrpCreateStub SEH caught");
        CHECK(psf.refs == 0, "H14J-37 NdrpCreateStub leaked psf (refs=%ld)", (long)psf.refs);

        TlsSetValue(g_seh_tls, NULL);
        if (reg_cookie) CoRevokeClassObject(reg_cookie);
    }

    /* SIB-H14B-8: NdrAsyncClientCall with RpcNotificationTypeApc on non-LAA i386 (&ac->apc_thread) */
    memset(&kSrvIf, 0, sizeof kSrvIf);
    kSrvIf.Length = sizeof kSrvIf;
    kSrvIf.InterfaceId.SyntaxGUID = kIfP111fRpc;
    kSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kSrvIf.TransferSyntax = kNdr20;
    kSrvIf.DispatchTable = &kDisp;
    kSrvIf.InterpreterInfo = &kSrvInfo;
    kCliIf.Length = sizeof kCliIf;
    kCliIf.InterfaceId = kSrvIf.InterfaceId;
    kCliIf.TransferSyntax = kNdr20;
    kSrvDesc.RpcInterfaceInformation = &kSrvIf;
    kSrvDesc.pfnAllocate = MIDL_user_allocate;
    kSrvDesc.pfnFree = MIDL_user_free;
    kSrvDesc.pFormatTypes = kTypeFmt;
    kSrvDesc.Version = 0x50002;
    kSrvDesc.MIDLVersion = 0x8000253;
    kCliDesc = kSrvDesc;
    kCliDesc.RpcInterfaceInformation = &kCliIf;
    kSrvInfo.pStubDesc = &kSrvDesc;
    kSrvInfo.DispatchTable = kRoutines;
    kSrvInfo.ProcString = kSrvProcFmt;
    kSrvInfo.FmtStringOffset = kOffsets;

    char ep[64];
    snprintf(ep, sizeof ep, "h14p111f_ep_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "SIB-H14B-8 UseProtseq");
    CHECK(RpcServerRegisterIf(&kSrvIf, NULL, NULL) == RPC_S_OK, "SIB-H14B-8 RegisterIf");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "SIB-H14B-8 Listen");

    RPC_CSTR sb = NULL;
    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "SIB-H14B-8 Compose");
    CHECK(RpcBindingFromStringBindingA(sb, &bh) == RPC_S_OK && bh != NULL, "SIB-H14B-8 FromString");
    if (bh) {
        RPC_ASYNC_STATE as;
        memset(&as, 0, sizeof as);
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "SIB-H14B-8 InitHandle");
        as.NotificationType = RpcNotificationTypeApc;
        as.u.APC.NotificationRoutine = p111f_rpc_apc;
        as.u.APC.hThread = NULL; /* defaults to current thread (-2) */

        g_apc_ran = 0;
        LONG out_v = 0;
        SehSlot slot;
        memset(&slot, 0, sizeof slot);
        TlsSetValue(g_seh_tls, &slot);
        slot.filter_code = 0;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            call_async_apc_op(&as, bh, 10, &out_v);
            slot.active = 0;
        }
        TlsSetValue(g_seh_tls, NULL);
        CHECK(slot.caught == 0, "SIB-H14B-8 NdrAsyncClientCall APC threw 0x%08lx", (unsigned long)slot.code);
        if (slot.caught == 0) {
            for (int i = 0; i < 40 && !g_apc_ran; i++) SleepEx(50, TRUE);
            CHECK(g_apc_ran == 1, "SIB-H14B-8 APC callback ran=%ld", (long)g_apc_ran);
            LONG reply = 0;
            RPC_STATUS cst = RpcAsyncCompleteCall(&as, &reply);
            CHECK(cst == RPC_S_OK && reply == 77 && out_v == 52,
                  "SIB-H14B-8 CompleteCall st=%lu reply=%ld out=%ld",
                  (unsigned long)cst, (long)reply, (long)out_v);
        }
        RpcBindingFree(&bh);
    }
    if (sb) RpcStringFreeA(&sb);
    RpcMgmtStopServerListening(NULL);
    RpcServerUnregisterIf(&kSrvIf, NULL, TRUE);
}

/* =========================================================================
 * 4. COMBASE (src/combase_winrt_co_ext.cpp): H14J-5, H14J-10 (#6)
 * ========================================================================= */

typedef struct ClearCheckUnk {
    IUnknownVtbl *lpVtbl;
    volatile LONG release_calls;
    PROPVARIANT *owner_pv;
    VARTYPE vt_seen_in_release;
    void *punk_seen_in_release;
    int do_throw;
} ClearCheckUnk;

static HRESULT WINAPI cc_qi(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cc_addref(IUnknown *s) { (void)s; return 1; }
static ULONG WINAPI cc_release(IUnknown *s)
{
    ClearCheckUnk *u = (ClearCheckUnk *)s;
    InterlockedIncrement(&u->release_calls);
    u->vt_seen_in_release = u->owner_pv->vt;
    u->punk_seen_in_release = (void *)u->owner_pv->punkVal;
    if (u->do_throw) RaiseException(0xE0001445u, 0, 0, NULL);
    return 0;
}
static IUnknownVtbl g_cc_vtbl = { cc_qi, cc_addref, cc_release };

/* Custom IRestrictedErrorInfo returning FAILED(hr) with dirty *out BSTRs */
static const GUID IID_IRestrictedErrorInfo_T = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };

typedef struct IReiVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetErrorDetails)(void *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(void *, BSTR *);
} IReiVtbl_T;

typedef struct DirtyRei {
    IReiVtbl_T *lpVtbl;
    volatile LONG refs;
    int details_calls;
} DirtyRei;

static HRESULT WINAPI drei_qi(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IRestrictedErrorInfo_T)) {
        *o = s; InterlockedIncrement(&((DirtyRei *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI drei_addref(void *s) { return (ULONG)InterlockedIncrement(&((DirtyRei *)s)->refs); }
static ULONG WINAPI drei_release(void *s) { return (ULONG)InterlockedDecrement(&((DirtyRei *)s)->refs); }
static HRESULT WINAPI drei_get_details(void *s, BSTR *d, HRESULT *hr, BSTR *r, BSTR *sid)
{
    ((DirtyRei *)s)->details_calls++;
    /* Leave unmapped dirty pointers in *out and return E_FAIL */
    if (d) *d = (BSTR)g_noaccess;
    if (hr) *hr = E_ACCESSDENIED;
    if (r) *r = (BSTR)g_noaccess;
    if (sid) *sid = (BSTR)g_noaccess;
    return E_FAIL;
}
static HRESULT WINAPI drei_get_ref(void *s, BSTR *ref) { (void)s; if (ref) *ref = NULL; return E_FAIL; }
static IReiVtbl_T g_drei_vtbl = { drei_qi, drei_addref, drei_release, drei_get_details, drei_get_ref };

static void test_combase_fixes(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "combase load");
    if (!cb) return;

    HRESULT (WINAPI *pFreePv)(ULONG, PROPVARIANT *, BOOL) =
        (HRESULT (WINAPI *)(ULONG, PROPVARIANT *, BOOL))GetProcAddress(cb, "FreePropVariantArrayWorker");
    HRESULT (WINAPI *pSetRei)(void *) =
        (HRESULT (WINAPI *)(void *))GetProcAddress(cb, "SetRestrictedErrorInfo");
    HRESULT (WINAPI *pGetMatchRei)(HRESULT, void **) =
        (HRESULT (WINAPI *)(HRESULT, void **))GetProcAddress(cb, "RoGetMatchingRestrictedErrorInfo");

    /* H14J-5: pv_clear_safe must zero *p BEFORE calling guest Release() */
    if (pFreePv) {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof pv);
        ClearCheckUnk unk = { &g_cc_vtbl, 0, &pv, 0xFFFF, (void *)1, 0 };
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&unk;

        HRESULT hr = pFreePv(1, &pv, FALSE);
        CHECK(hr == S_OK && unk.release_calls == 1, "H14J-5 FreePropVariantArrayWorker hr=0x%08lx calls=%ld",
              (unsigned long)hr, (long)unk.release_calls);
        CHECK(unk.vt_seen_in_release == VT_EMPTY && unk.punk_seen_in_release == NULL,
              "H14J-5 pv was NOT cleared before Release() (vt=%u punk=%p)",
              (unsigned)unk.vt_seen_in_release, unk.punk_seen_in_release);

        /* SEH during Release() must still leave pv == VT_EMPTY so repeat clear doesn't double-Release */
        memset(&pv, 0, sizeof pv);
        ClearCheckUnk unk2 = { &g_cc_vtbl, 0, &pv, 0xFFFF, (void *)1, 1 };
        pv.vt = VT_UNKNOWN;
        pv.punkVal = (IUnknown *)&unk2;
        SehSlot slot;
        memset(&slot, 0, sizeof slot);
        TlsSetValue(g_seh_tls, &slot);
        slot.filter_code = 0xE0001445u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)pFreePv(1, &pv, FALSE);
            slot.active = 0;
        }
        TlsSetValue(g_seh_tls, NULL);
        CHECK(slot.caught == 1 && pv.vt == VT_EMPTY, "H14J-5 SEH left pv.vt=%u (want VT_EMPTY)", (unsigned)pv.vt);
        (void)pFreePv(1, &pv, FALSE);
        CHECK(unk2.release_calls == 1, "H14J-5 repeat clear double-released (calls=%ld)", (long)unk2.release_calls);
    }

    /* H14J-10 (#6): RoGetMatchingRestrictedErrorInfo must NOT SysFreeString dirty *out when GetErrorDetails fails */
    if (pSetRei && pGetMatchRei) {
        DirtyRei drei = { &g_drei_vtbl, 1, 0 };
        CHECK(pSetRei(&drei) == S_OK, "H14J-10 SetRestrictedErrorInfo");
        void *out_rei = NULL;
        HRESULT hr = pGetMatchRei(E_ACCESSDENIED, &out_rei);
        CHECK(hr == S_OK && out_rei != NULL && drei.details_calls == 1,
              "H14J-10 RoGetMatchingRestrictedErrorInfo hr=0x%08lx out=%p calls=%d",
              (unsigned long)hr, out_rei, drei.details_calls);
        if (out_rei) ((IUnknown *)out_rei)->lpVtbl->Release((IUnknown *)out_rei);
        pSetRei(NULL);
        CHECK(drei.refs == 1, "H14J-10 DirtyRei refs=%ld (want 1)", (long)drei.refs);
    }
}

int main(void)
{
    g_seh_tls = TlsAlloc();
    AddVectoredExceptionHandler(1, veh_handler);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_nx_page  = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_noaccess != NULL && g_nx_page != NULL, "VirtualAlloc guards");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    test_dshow_h14g20();
    test_dshow_h14g24_and_h14g44();
    test_dshow_h14g43();
    test_dnsapi_fixes();
    test_rpcrt4_ext_fixes();
    test_combase_fixes();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_nx_page)  VirtualFree(g_nx_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H14_P111F_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_P111F_1440 OK\n");
    return 0;
}
