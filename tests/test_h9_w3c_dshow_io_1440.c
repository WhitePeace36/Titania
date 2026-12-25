/*
 * Hunt-9 Wave 3 Batch 3C Regression Test:
 *   1. H9C-7  (dshow_base.cpp, dshow.h, dshow_classes.cpp):
 *             BaseFilter::QueryFilterInfo bad info ptr -> E_POINTER (no host fault under lock),
 *             guest AddRef longjmp unwind / re-entrant JoinFilterGraph / ExitThread -> no hang;
 *             MediaStreamFilter & AMTimelineGroup weak-pointer inflight drain -> no hang.
 *   2. H9C-10 (dshow_source.cpp):
 *             Splitter Stop() & SetPositions() drop BaseFilter::lock_ across Decommit,
 *             deliver_begin_flush, thread_join, deliver_end_flush, deliver_new_segment ->
 *             downstream Receive() calling QueryFilterInfo / GetStopPosition / GetRate does not AB-BA deadlock.
 *   3. H9A-3  (kernel32_p3_ext.cpp, mf_ext.cpp, opcservices.cpp):
 *             Small-stack (32 KiB) fiber runs mailslot compaction ReadFile,
 *             HandleByteStream::Read/Write, and IOpcFactory::ReadPackageFromStream without stack overflow.
 *   4. H9C-14 (mf_ext.cpp):
 *             HandleByteStream::Read on a blocking pipe drops lock_ across ReadFile so concurrent
 *             GetCapabilities() and Close() return immediately without hanging, and Read unblocks cleanly.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* Process-wide deadlock watchdog */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: deadlock watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

static HANDLE start_watchdog(DWORD ms)
{
    g_wd_done = 0;
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    return CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)ms, 0, NULL);
}

static void stop_watchdog(HANDLE th)
{
    InterlockedExchange(&g_wd_done, 1);
    if (g_wd_ev) SetEvent(g_wd_ev);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    if (g_wd_ev) { CloseHandle(g_wd_ev); g_wd_ev = NULL; }
}

/* =========================================================================
 * GUIDs
 * ========================================================================= */
static const GUID CLSID_NullRenderer_t       = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID CLSID_TtFFmpegSplitter_t   = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b,0x51,0x0e,0x2f,0x6a,0x77,0x42,0x01 } };
static const GUID CLSID_MediaStreamFilter_t  = { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID CLSID_AMTimeline_t         = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID IID_IAMTimeline_t          = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID IID_IAMTimelineObj_t       = { 0x78530b77, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID IID_IAMTimelineGroup_t     = { 0x9eed4f00, 0xb8a6, 0x11d2, { 0x80,0x23,0x00,0xc0,0xdf,0x10,0xd4,0x34 } };
static const GUID CLSID_OpcFactory_t         = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID IID_IOpcFactory_t          = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

/* =========================================================================
 * 1. H9C-7: DirectShow weak-pointer inflight drain hangs + bad info ptr
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int mode; /* 0=normal, 1=longjmp, 2=reenter JoinFilterGraph, 3=ExitThread */
    IBaseFilter *reenter_filter;
    jmp_buf *jb;
} MockGraph;

static HRESULT WINAPI mg_QI(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFilterGraph)) {
        MockGraph *m = (MockGraph *)iface;
        InterlockedIncrement(&m->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mg_AddRef(void *iface)
{
    MockGraph *m = (MockGraph *)iface;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->mode == 1 && m->jb) {
        m->mode = 0;
        longjmp(*m->jb, 1);
    } else if (m->mode == 2 && m->reenter_filter) {
        m->mode = 0;
        IBaseFilter_JoinFilterGraph(m->reenter_filter, NULL, NULL);
    } else if (m->mode == 3) {
        m->mode = 0;
        ExitThread(0);
    }
    return (ULONG)r;
}
static ULONG WINAPI mg_Release(void *iface)
{
    MockGraph *m = (MockGraph *)iface;
    return (ULONG)InterlockedDecrement(&m->refs);
}
static HRESULT WINAPI mg_stub(void *iface) { (void)iface; return E_NOTIMPL; }

static const void * const g_mg_vtbl[] = {
    (void *)mg_QI, (void *)mg_AddRef, (void *)mg_Release,
    (void *)mg_stub, (void *)mg_stub, (void *)mg_stub, (void *)mg_stub,
    (void *)mg_stub, (void *)mg_stub, (void *)mg_stub, (void *)mg_stub
};

/* Minimal IAMTimeline / IAMTimelineGroup vtables */
typedef struct IAMTimeline_t IAMTimeline_t;
typedef struct IAMTimelineGroup_t IAMTimelineGroup_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMTimeline_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimeline_t *);
    ULONG   (WINAPI *Release)(IAMTimeline_t *);
    HRESULT (WINAPI *CreateEmptyNode)(IAMTimeline_t *, void **, int);
} IAMTimelineVtbl_t;
struct IAMTimeline_t { const IAMTimelineVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMTimelineGroup_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMTimelineGroup_t *);
    ULONG   (WINAPI *Release)(IAMTimelineGroup_t *);
    HRESULT (WINAPI *SetTimeline)(IAMTimelineGroup_t *, void *);
    HRESULT (WINAPI *GetTimeline)(IAMTimelineGroup_t *, void **);
} IAMTimelineGroupVtbl_t;
struct IAMTimelineGroup_t { const IAMTimelineGroupVtbl_t *lpVtbl; };

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int mode; /* 0=normal, 1=longjmp, 2=reenter SetTimeline */
    IAMTimelineGroup_t *grp;
    jmp_buf *jb;
} MockTimeline;

static HRESULT WINAPI mt_QI(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAMTimeline_t)) {
        InterlockedIncrement(&((MockTimeline *)iface)->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mt_AddRef(void *iface)
{
    MockTimeline *m = (MockTimeline *)iface;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->mode == 1 && m->jb) {
        m->mode = 0;
        longjmp(*m->jb, 1);
    } else if (m->mode == 2 && m->grp) {
        m->mode = 0;
        m->grp->lpVtbl->SetTimeline(m->grp, NULL);
    }
    return (ULONG)r;
}
static ULONG WINAPI mt_Release(void *iface)
{
    return (ULONG)InterlockedDecrement(&((MockTimeline *)iface)->refs);
}
static const void * const g_mt_vtbl[] = { (void *)mt_QI, (void *)mt_AddRef, (void *)mt_Release };

struct qfi_exit_arg { IBaseFilter *flt; };
static DWORD WINAPI qfi_exit_thread(void *arg)
{
    struct qfi_exit_arg *a = (struct qfi_exit_arg *)arg;
    FILTER_INFO fi;
    memset(&fi, 0, sizeof fi);
    IBaseFilter_QueryFilterInfo(a->flt, &fi);
    return 0;
}

static jmp_buf * volatile g_veh_jb = NULL;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK h9c7_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_jb && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        jmp_buf *jb = g_veh_jb;
        g_veh_jb = NULL;
        longjmp(*jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h9c7_filter_drain(const char *tag, const CLSID *clsid, int bad_info_raises)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "%s CoCreateInstance hr=%08lx", tag, (unsigned long)hr);
    if (!flt) return;

    MockGraph mg;
    memset(&mg, 0, sizeof mg);
    mg.lpVtbl = g_mg_vtbl;
    mg.refs = 1;

    g_wd_stage = "h9c7_bad_info";
    hr = IBaseFilter_JoinFilterGraph(flt, (IFilterGraph *)&mg, L"H9C7Filter");
    CHECK(hr == S_OK, "%s JoinFilterGraph(mock) hr=%08lx", tag, (unsigned long)hr);

    CHECK(IBaseFilter_QueryFilterInfo(flt, NULL) == E_POINTER, "%s QueryFilterInfo(NULL) == E_POINTER", tag);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "%s VirtualAlloc PAGE_NOACCESS", tag);
    if (noacc) {
        if (bad_info_raises) {
            /* BaseFilter::QueryFilterInfo raises STATUS_ACCESS_VIOLATION on bad non-NULL info
             * (Win11 parity, off-lock via tt_guest_need) without stranding lock_ or inflight_. */
            jmp_buf av_jb;
            PVOID vh = AddVectoredExceptionHandler(1, h9c7_veh);
            g_veh_code = 0;
            g_veh_jb = &av_jb;
            int caught = 0;
            if (setjmp(av_jb) == 0) {
                IBaseFilter_QueryFilterInfo(flt, (FILTER_INFO *)noacc);
                g_veh_jb = NULL;
            } else {
                caught = 1;
            }
            if (vh) RemoveVectoredExceptionHandler(vh);
            CHECK(caught == 1 && g_veh_code == STATUS_ACCESS_VIOLATION,
                  "%s QueryFilterInfo(PAGE_NOACCESS) raised AV (caught=%d code=%08lx)", tag, caught, (unsigned long)g_veh_code);
            FILTER_STATE st = State_Running;
            CHECK(IBaseFilter_GetState(flt, 0, &st) == S_OK, "%s GetState after bad info AV", tag);
        } else {
            hr = IBaseFilter_QueryFilterInfo(flt, (FILTER_INFO *)noacc);
            CHECK(hr == E_POINTER, "%s QueryFilterInfo(PAGE_NOACCESS) = %08lx, want E_POINTER", tag, (unsigned long)hr);
        }
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* 1. longjmp unwind out of guest AddRef -> JoinFilterGraph(NULL) must not hang */
    g_wd_stage = "h9c7_longjmp_unwind";
    jmp_buf jb;
    mg.jb = &jb;
    mg.mode = 1;
    int jumped = 0;
    if (setjmp(jb) == 0) {
        FILTER_INFO fi;
        memset(&fi, 0, sizeof fi);
        IBaseFilter_QueryFilterInfo(flt, &fi);
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1, "%s QueryFilterInfo longjmp triggered", tag);
    hr = IBaseFilter_JoinFilterGraph(flt, NULL, NULL);
    CHECK(hr == S_OK, "%s JoinFilterGraph(NULL) after longjmp hr=%08lx", tag, (unsigned long)hr);

    /* 2. Re-entrant JoinFilterGraph(NULL) inside guest AddRef -> must not self-deadlock */
    g_wd_stage = "h9c7_reentrant_jfg";
    hr = IBaseFilter_JoinFilterGraph(flt, (IFilterGraph *)&mg, L"H9C7Reenter");
    CHECK(hr == S_OK, "%s JoinFilterGraph(reenter setup) hr=%08lx", tag, (unsigned long)hr);
    mg.reenter_filter = flt;
    mg.mode = 2;
    {
        FILTER_INFO fi;
        memset(&fi, 0, sizeof fi);
        hr = IBaseFilter_QueryFilterInfo(flt, &fi);
        CHECK(hr == S_OK && fi.pGraph == (IFilterGraph *)&mg, "%s reentrant QFI hr=%08lx", tag, (unsigned long)hr);
        if (fi.pGraph) IUnknown_Release((IUnknown *)fi.pGraph);
    }

    /* 3. ExitThread(0) inside guest AddRef -> JoinFilterGraph(NULL) must not hang */
    g_wd_stage = "h9c7_exitthread";
    hr = IBaseFilter_JoinFilterGraph(flt, (IFilterGraph *)&mg, L"H9C7Exit");
    CHECK(hr == S_OK, "%s JoinFilterGraph(exit setup) hr=%08lx", tag, (unsigned long)hr);
    mg.mode = 3;
    struct qfi_exit_arg ea = { flt };
    HANDLE th = CreateThread(NULL, 0, qfi_exit_thread, &ea, 0, NULL);
    CHECK(th != NULL, "%s CreateThread", tag);
    if (th) {
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "%s exit thread finished", tag);
        CloseHandle(th);
    }
    hr = IBaseFilter_JoinFilterGraph(flt, NULL, NULL);
    CHECK(hr == S_OK, "%s JoinFilterGraph(NULL) after ExitThread hr=%08lx", tag, (unsigned long)hr);

    IBaseFilter_Release(flt);
}

static void test_h9c7(void)
{
    test_h9c7_filter_drain("BaseFilter(NullRenderer)", &CLSID_NullRenderer_t, 1);
    test_h9c7_filter_drain("MediaStreamFilter", &CLSID_MediaStreamFilter_t, 0);

    /* AMTimelineGroup::GetTimeline / SetTimeline drain */
    g_wd_stage = "h9c7_timeline_group";
    IAMTimeline_t *tl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMTimeline_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline_t, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "AMTimeline CoCreateInstance hr=%08lx", (unsigned long)hr);
    if (tl) {
        IUnknown *node = NULL;
        hr = tl->lpVtbl->CreateEmptyNode(tl, (void **)&node, 128 /* TIMELINE_MAJOR_TYPE_GROUP */);
        CHECK(hr == S_OK && node != NULL, "CreateEmptyNode(GROUP) hr=%08lx", (unsigned long)hr);
        if (node) {
            IAMTimelineGroup_t *grp = NULL;
            hr = IUnknown_QueryInterface(node, &IID_IAMTimelineGroup_t, (void **)&grp);
            CHECK(hr == S_OK && grp != NULL, "QI IAMTimelineGroup hr=%08lx", (unsigned long)hr);
            if (grp) {
                MockTimeline mt;
                memset(&mt, 0, sizeof mt);
                mt.lpVtbl = g_mt_vtbl;
                mt.refs = 1;
                mt.grp = grp;

                hr = grp->lpVtbl->SetTimeline(grp, &mt);
                CHECK(hr == S_OK, "SetTimeline(mock) hr=%08lx", (unsigned long)hr);

                jmp_buf jb;
                mt.jb = &jb;
                mt.mode = 1;
                int jumped = 0;
                if (setjmp(jb) == 0) {
                    void *got = NULL;
                    grp->lpVtbl->GetTimeline(grp, &got);
                } else {
                    jumped = 1;
                }
                CHECK(jumped == 1, "GetTimeline longjmp triggered");
                hr = grp->lpVtbl->SetTimeline(grp, NULL);
                CHECK(hr == S_OK, "SetTimeline(NULL) after longjmp hr=%08lx", (unsigned long)hr);

                hr = grp->lpVtbl->SetTimeline(grp, &mt);
                mt.mode = 2;
                void *got = NULL;
                hr = grp->lpVtbl->GetTimeline(grp, &got);
                CHECK(hr == S_OK && got == &mt, "reentrant GetTimeline hr=%08lx", (unsigned long)hr);
                if (got) IUnknown_Release((IUnknown *)got);

                grp->lpVtbl->Release(grp);
            }
            IUnknown_Release(node);
        }
        tl->lpVtbl->Release(tl);
    }
}

/* =========================================================================
 * 2. H9C-10: Splitter Stop()/SetPositions() AB-BA deadlock with Receive()
 * ========================================================================= */
typedef struct {
    IMemAllocator iface;
    LONG refs;
    IMemAllocator *inner;
    HANDLE ev_decommit;
} HookAlloc;

static HRESULT WINAPI ha_QI(IMemAllocator *a, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMemAllocator)) {
        InterlockedIncrement(&((HookAlloc *)a)->refs);
        *out = a;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ha_AddRef(IMemAllocator *a) { return (ULONG)InterlockedIncrement(&((HookAlloc *)a)->refs); }
static ULONG WINAPI ha_Release(IMemAllocator *a)
{
    HookAlloc *h = (HookAlloc *)a;
    ULONG r = (ULONG)InterlockedDecrement(&h->refs);
    if (!r) { if (h->inner) IMemAllocator_Release(h->inner); free(h); }
    return r;
}
static HRESULT WINAPI ha_SetProperties(IMemAllocator *a, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{ return IMemAllocator_SetProperties(((HookAlloc *)a)->inner, req, act); }
static HRESULT WINAPI ha_GetProperties(IMemAllocator *a, ALLOCATOR_PROPERTIES *p)
{ return IMemAllocator_GetProperties(((HookAlloc *)a)->inner, p); }
static HRESULT WINAPI ha_Commit(IMemAllocator *a)
{ return IMemAllocator_Commit(((HookAlloc *)a)->inner); }
static HRESULT WINAPI ha_Decommit(IMemAllocator *a)
{
    HookAlloc *h = (HookAlloc *)a;
    if (h->ev_decommit) SetEvent(h->ev_decommit);
    return IMemAllocator_Decommit(h->inner);
}
static HRESULT WINAPI ha_GetBuffer(IMemAllocator *a, IMediaSample **s, REFERENCE_TIME *st, REFERENCE_TIME *en, DWORD f)
{ return IMemAllocator_GetBuffer(((HookAlloc *)a)->inner, s, st, en, f); }
static HRESULT WINAPI ha_ReleaseBuffer(IMemAllocator *a, IMediaSample *s)
{ return IMemAllocator_ReleaseBuffer(((HookAlloc *)a)->inner, s); }

static IMemAllocatorVtbl g_ha_vtbl = {
    ha_QI, ha_AddRef, ha_Release, ha_SetProperties, ha_GetProperties,
    ha_Commit, ha_Decommit, ha_GetBuffer, ha_ReleaseBuffer
};

typedef struct SinkPin SinkPin;
typedef struct {
    IMemInputPin iface;
    SinkPin *pin;
} SinkMemIn;

struct SinkPin {
    IPin iface;
    SinkMemIn mem;
    LONG refs;
    IPin *peer;
    AM_MEDIA_TYPE mt;
    IMemAllocator *alloc;
    IBaseFilter *splitter;
    IMediaSeeking *seeking;
    IPin *spl_out;
    HANDLE ev_in_receive;
    HANDLE ev_decommit;
    HANDLE ev_query_ok;
    volatile LONG armed;
    volatile LONG flush_query_ok;
    volatile LONG newseg_query_ok;
    volatile LONG stop_in_newseg;
    volatile HRESULT disconnect_during_stop_hr;
};

static HRESULT WINAPI sp_QI(IPin *p, REFIID riid, void **out)
{
    SinkPin *s = (SinkPin *)p;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        InterlockedIncrement(&s->refs); *out = &s->iface; return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMemInputPin)) {
        InterlockedIncrement(&s->refs); *out = &s->mem.iface; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sp_AddRef(IPin *p) { return (ULONG)InterlockedIncrement(&((SinkPin *)p)->refs); }
static ULONG WINAPI sp_Release(IPin *p)
{
    SinkPin *s = (SinkPin *)p;
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (!r) {
        if (s->alloc) IMemAllocator_Release(s->alloc);
        if (s->peer) IPin_Release(s->peer);
        if (s->mt.pbFormat) CoTaskMemFree(s->mt.pbFormat);
        free(s);
    }
    return r;
}
static HRESULT WINAPI sp_Connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *m) { (void)p; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sp_ReceiveConnection(IPin *p, IPin *conn, const AM_MEDIA_TYPE *m)
{
    SinkPin *s = (SinkPin *)p;
    s->peer = conn; IPin_AddRef(conn);
    s->mt = *m;
    if (m->cbFormat && m->pbFormat) {
        s->mt.pbFormat = (BYTE *)CoTaskMemAlloc(m->cbFormat);
        if (s->mt.pbFormat) memcpy(s->mt.pbFormat, m->pbFormat, m->cbFormat);
    }
    s->mt.pUnk = NULL;
    return S_OK;
}
static HRESULT WINAPI sp_Disconnect(IPin *p)
{
    SinkPin *s = (SinkPin *)p;
    if (s->peer) { IPin_Release(s->peer); s->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI sp_ConnectedTo(IPin *p, IPin **out)
{
    SinkPin *s = (SinkPin *)p;
    if (!out) return E_POINTER;
    *out = s->peer;
    if (s->peer) { IPin_AddRef(s->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI sp_ConnectionMediaType(IPin *p, AM_MEDIA_TYPE *m) { (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sp_QueryPinInfo(IPin *p, PIN_INFO *pi)
{
    (void)p;
    memset(pi, 0, sizeof *pi);
    pi->dir = PINDIR_INPUT;
    wcscpy(pi->achName, L"SinkIn");
    return S_OK;
}
static HRESULT WINAPI sp_QueryDirection(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI sp_QueryId(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_QueryAccept(IPin *p, const AM_MEDIA_TYPE *m) { (void)p; (void)m; return S_OK; }
static HRESULT WINAPI sp_EnumMediaTypes(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sp_QueryInternalConnections(IPin *p, IPin **a, ULONG *n) { (void)p; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI sp_EndOfStream(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI sp_BeginFlush(IPin *p)
{
    SinkPin *s = (SinkPin *)p;
    /* Called during SetPositions -> restart(): Splitter::lock_ MUST NOT be held */
    LONGLONG sp = -1;
    if (s->seeking && IMediaSeeking_GetStopPosition(s->seeking, &sp) == S_OK && sp >= 0)
        InterlockedExchange(&s->flush_query_ok, 1);
    return S_OK;
}
static HRESULT WINAPI sp_EndFlush(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI sp_NewSegment(IPin *p, REFERENCE_TIME a, REFERENCE_TIME b, double r)
{
    (void)a; (void)b; (void)r;
    SinkPin *s = (SinkPin *)p;
    /* Called during start_streaming(): Splitter::lock_ MUST NOT be held */
    double rate = 0.0;
    if (s->seeking && IMediaSeeking_GetRate(s->seeking, &rate) == S_OK && rate > 0.0)
        InterlockedExchange(&s->newseg_query_ok, 1);
    if (InterlockedCompareExchange(&s->stop_in_newseg, 0, 1) == 1 && s->splitter)
        IBaseFilter_Stop(s->splitter);
    return S_OK;
}

static IPinVtbl g_sp_vtbl = {
    sp_QI, sp_AddRef, sp_Release, sp_Connect, sp_ReceiveConnection, sp_Disconnect,
    sp_ConnectedTo, sp_ConnectionMediaType, sp_QueryPinInfo, sp_QueryDirection,
    sp_QueryId, sp_QueryAccept, sp_EnumMediaTypes, sp_QueryInternalConnections,
    sp_EndOfStream, sp_BeginFlush, sp_EndFlush, sp_NewSegment
};

static HRESULT WINAPI sm_QI(IMemInputPin *m, REFIID r, void **o) { return sp_QI(&((SinkMemIn *)m)->pin->iface, r, o); }
static ULONG WINAPI sm_AddRef(IMemInputPin *m) { return sp_AddRef(&((SinkMemIn *)m)->pin->iface); }
static ULONG WINAPI sm_Release(IMemInputPin *m) { return sp_Release(&((SinkMemIn *)m)->pin->iface); }
static HRESULT WINAPI sm_GetAllocator(IMemInputPin *m, IMemAllocator **a)
{
    SinkPin *s = ((SinkMemIn *)m)->pin;
    if (!s->alloc) return VFW_E_NO_ALLOCATOR;
    IMemAllocator_AddRef(s->alloc);
    *a = s->alloc;
    return S_OK;
}
static HRESULT WINAPI sm_NotifyAllocator(IMemInputPin *m, IMemAllocator *a, BOOL ro) { (void)m; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI sm_GetAllocatorRequirements(IMemInputPin *m, ALLOCATOR_PROPERTIES *p) { (void)m; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI sm_Receive(IMemInputPin *m, IMediaSample *smp)
{
    (void)smp;
    SinkPin *s = ((SinkMemIn *)m)->pin;
    if (InterlockedCompareExchange(&s->armed, 0, 1) == 1) {
        SetEvent(s->ev_in_receive);
        /* Wait until main thread enters Splitter::Stop() and calls HookAlloc::Decommit() */
        if (WaitForSingleObject(s->ev_decommit, 2000) == WAIT_OBJECT_0) {
            /* Now Stop() is inside Decommit()/stop_streaming()/thread_join().
             * Calling QueryFilterInfo and GetStopPosition acquires Splitter::lock_.
             * On golden, Stop() holds Splitter::lock_ -> deterministic AB-BA deadlock! */
            FILTER_INFO fi;
            memset(&fi, 0, sizeof fi);
            LONGLONG sp = -1;
            double rt = 0.0;
            HRESULT hr1 = IBaseFilter_QueryFilterInfo(s->splitter, &fi);
            if (fi.pGraph) IUnknown_Release((IUnknown *)fi.pGraph);
            HRESULT hr2 = IMediaSeeking_GetStopPosition(s->seeking, &sp);
            HRESULT hr3 = IMediaSeeking_GetRate(s->seeking, &rt);
            /* Review pin #1: while Stop() is still draining/joining worker threads,
             * Splitter must NOT yet publish State_Stopped, so Disconnect() must fail with VFW_E_NOT_STOPPED. */
            if (s->spl_out)
                s->disconnect_during_stop_hr = IPin_Disconnect(s->spl_out);
            if (hr1 == S_OK && hr2 == S_OK && hr3 == S_OK)
                SetEvent(s->ev_query_ok);
        }
        return S_FALSE;
    }
    return S_OK;
}
static HRESULT WINAPI sm_ReceiveMultiple(IMemInputPin *m, IMediaSample **s, long n, long *d)
{ (void)m; (void)s; (void)n; if (d) *d = 0; return S_OK; }
static HRESULT WINAPI sm_ReceiveCanBlock(IMemInputPin *m) { (void)m; return S_OK; }

static IMemInputPinVtbl g_sm_vtbl = {
    sm_QI, sm_AddRef, sm_Release, sm_GetAllocator, sm_NotifyAllocator,
    sm_GetAllocatorRequirements, sm_Receive, sm_ReceiveMultiple, sm_ReceiveCanBlock
};

static IPin *find_pin_dir(IBaseFilter *f, PIN_DIRECTION want)
{
    IEnumPins *e = NULL;
    if (IBaseFilter_EnumPins(f, &e) != S_OK || !e) return NULL;
    IPin *p = NULL, *found = NULL;
    while (IEnumPins_Next(e, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION d;
        IPin_QueryDirection(p, &d);
        if (d == want) { found = p; break; }
        IPin_Release(p);
    }
    IEnumPins_Release(e);
    return found;
}

static int write_minimal_wav(WCHAR *path_out, size_t cap)
{
    WCHAR dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir)) return 0;
    swprintf(path_out, cap, L"%sh9c10_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    /* 1 second of 8000 Hz 16-bit mono PCM silence (16000 bytes) */
    DWORD data_sz = 16000;
    BYTE hdr[44];
    memcpy(hdr + 0, "RIFF", 4);
    *(DWORD *)(hdr + 4) = 36 + data_sz;
    memcpy(hdr + 8, "WAVEfmt ", 8);
    *(DWORD *)(hdr + 16) = 16;
    *(WORD *)(hdr + 20) = 1;      /* PCM */
    *(WORD *)(hdr + 22) = 1;      /* mono */
    *(DWORD *)(hdr + 24) = 8000;  /* 8 kHz */
    *(DWORD *)(hdr + 28) = 16000; /* byte rate */
    *(WORD *)(hdr + 32) = 2;      /* block align */
    *(WORD *)(hdr + 34) = 16;     /* bits/sample */
    memcpy(hdr + 36, "data", 4);
    *(DWORD *)(hdr + 40) = data_sz;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, hdr, sizeof hdr, &wr, NULL) && wr == sizeof hdr;
    BYTE *zeros = (BYTE *)calloc(1, data_sz);
    if (ok && zeros) ok = WriteFile(h, zeros, data_sz, &wr, NULL) && wr == data_sz;
    free(zeros);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static void test_h9c10(void)
{
    g_wd_stage = "h9c10_setup";
    WCHAR wav[MAX_PATH];
    CHECK(write_minimal_wav(wav, MAX_PATH), "write_minimal_wav");

    IBaseFilter *src = NULL, *spl = NULL;
    IFileSourceFilter *fsf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src);
    CHECK(hr == S_OK && src != NULL, "AsyncReader hr=%08lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_TtFFmpegSplitter_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
    CHECK(hr == S_OK && spl != NULL, "TtFFmpegSplitter hr=%08lx", (unsigned long)hr);
    if (!src || !spl) { if (src) IBaseFilter_Release(src); if (spl) IBaseFilter_Release(spl); DeleteFileW(wav); return; }

    hr = IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fsf);
    CHECK(hr == S_OK && fsf != NULL, "QI IFileSourceFilter hr=%08lx", (unsigned long)hr);
    hr = IFileSourceFilter_Load(fsf, wav, NULL);
    CHECK(hr == S_OK, "AsyncReader Load WAV hr=%08lx", (unsigned long)hr);
    IFileSourceFilter_Release(fsf);

    IPin *src_out = find_pin_dir(src, PINDIR_OUTPUT);
    IPin *spl_in  = find_pin_dir(spl, PINDIR_INPUT);
    CHECK(src_out && spl_in, "find AsyncReader->Splitter pins");
    hr = IPin_Connect(src_out, spl_in, NULL);
    CHECK(hr == S_OK, "AsyncReader->Splitter Connect hr=%08lx", (unsigned long)hr);
    IPin_Release(src_out);
    IPin_Release(spl_in);

    IPin *spl_out = find_pin_dir(spl, PINDIR_OUTPUT);
    CHECK(spl_out != NULL, "Splitter Audio output pin");
    if (!spl_out) { IBaseFilter_Release(spl); IBaseFilter_Release(src); DeleteFileW(wav); return; }

    IMediaSeeking *seek = NULL;
    hr = IPin_QueryInterface(spl_out, &IID_IMediaSeeking, (void **)&seek);
    CHECK(hr == S_OK && seek != NULL, "Splitter QI IMediaSeeking hr=%08lx", (unsigned long)hr);

    IMemAllocator *base_alloc = NULL;
    hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&base_alloc);
    CHECK(hr == S_OK && base_alloc != NULL, "MemoryAllocator hr=%08lx", (unsigned long)hr);

    HookAlloc *ha = (HookAlloc *)calloc(1, sizeof *ha);
    ha->iface.lpVtbl = &g_ha_vtbl;
    ha->refs = 1;
    ha->inner = base_alloc;
    ha->ev_decommit = CreateEventW(NULL, TRUE, FALSE, NULL);

    SinkPin *sink = (SinkPin *)calloc(1, sizeof *sink);
    sink->iface.lpVtbl = &g_sp_vtbl;
    sink->mem.iface.lpVtbl = &g_sm_vtbl;
    sink->mem.pin = sink;
    sink->refs = 1;
    sink->alloc = &ha->iface;
    sink->splitter = spl;
    sink->seeking = seek;
    sink->spl_out = spl_out;
    sink->ev_in_receive = CreateEventW(NULL, TRUE, FALSE, NULL);
    sink->ev_decommit = ha->ev_decommit;
    sink->ev_query_ok = CreateEventW(NULL, TRUE, FALSE, NULL);
    sink->armed = 1;

    hr = IPin_Connect(spl_out, &sink->iface, NULL);
    CHECK(hr == S_OK, "Splitter->Sink Connect hr=%08lx", (unsigned long)hr);

    g_wd_stage = "h9c10_pause_receive";
    hr = IBaseFilter_Pause(spl);
    CHECK(hr == S_OK, "Splitter Pause hr=%08lx", (unsigned long)hr);
    CHECK(sink->newseg_query_ok == 1, "NewSegment queried Splitter::GetRate without deadlock");

    DWORD w = WaitForSingleObject(sink->ev_in_receive, 2000);
    CHECK(w == WAIT_OBJECT_0, "Receive entered on SplitOut::thread w=%lu", (unsigned long)w);

    /* Now Stop() triggers HookAlloc::Decommit -> Receive queries Splitter::lock_ -> must NOT deadlock! */
    g_wd_stage = "h9c10_stop_abba";
    hr = IBaseFilter_Stop(spl);
    CHECK(hr == S_OK, "Splitter Stop hr=%08lx", (unsigned long)hr);
    CHECK(WaitForSingleObject(sink->ev_query_ok, 1000) == WAIT_OBJECT_0,
          "Receive queried QueryFilterInfo/GetStopPosition/GetRate during Stop()");
    CHECK(sink->disconnect_during_stop_hr == (HRESULT)0x80040224L /* VFW_E_NOT_STOPPED */,
          "Disconnect() during active Stop() drain = %08lx, want VFW_E_NOT_STOPPED",
          (unsigned long)sink->disconnect_during_stop_hr);

    /* Review pin #2: re-entrant Stop() inside NewSegment during Run() from State_Stopped
     * must keep State_Stopped (Run() must not overwrite it to State_Running). */
    g_wd_stage = "h9c10_run_reentrant_stop";
    sink->armed = 0;
    sink->stop_in_newseg = 1;
    hr = IBaseFilter_Run(spl, 0);
    CHECK(hr == S_OK, "Splitter Run (with re-entrant Stop in NewSegment) hr=%08lx", (unsigned long)hr);
    {
        FILTER_STATE st = State_Running;
        CHECK(IBaseFilter_GetState(spl, 0, &st) == S_OK && st == State_Stopped,
              "Splitter state after re-entrant Stop in Run->NewSegment = %d, want State_Stopped(0)", (int)st);
    }

    /* Also test SetPositions -> restart() -> BeginFlush querying GetStopPosition off-lock */
    g_wd_stage = "h9c10_setpositions";
    ResetEvent(sink->ev_decommit);
    ResetEvent(sink->ev_in_receive);
    sink->armed = 0;
    sink->flush_query_ok = 0;
    hr = IBaseFilter_Pause(spl);
    CHECK(hr == S_OK, "Splitter Pause 2 hr=%08lx", (unsigned long)hr);
    LONGLONG pos = 1000000; /* 0.1s */
    hr = IMediaSeeking_SetPositions(seek, &pos, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime,
                                    NULL, AM_SEEKING_NoPositioning);
    CHECK(hr == S_OK && pos == 1000000, "SetPositions hr=%08lx pos=%lld", (unsigned long)hr, (long long)pos);
    CHECK(sink->flush_query_ok == 1, "BeginFlush queried GetStopPosition without deadlock");
    hr = IBaseFilter_Stop(spl);
    CHECK(hr == S_OK, "Splitter Stop 2 hr=%08lx", (unsigned long)hr);

    IPin_Disconnect(spl_out);
    IPin_Disconnect(&sink->iface);
    CloseHandle(sink->ev_in_receive);
    CloseHandle(sink->ev_decommit);
    CloseHandle(sink->ev_query_ok);
    IPin_Release(&sink->iface);
    if (seek) IMediaSeeking_Release(seek);
    IPin_Release(spl_out);
    IBaseFilter_Release(spl);
    IBaseFilter_Release(src);
    DeleteFileW(wav);
}

/* =========================================================================
 * 3. H9A-3: Small-stack (32 KiB) fiber tests for mailslot, HandleByteStream, OPC
 * ========================================================================= */
typedef struct IMFByteStream_t IMFByteStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFByteStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFByteStream_t *);
    ULONG   (WINAPI *Release)(IMFByteStream_t *);
    HRESULT (WINAPI *GetCapabilities)(IMFByteStream_t *, DWORD *);
    HRESULT (WINAPI *GetLength)(IMFByteStream_t *, UINT64 *);
    HRESULT (WINAPI *SetLength)(IMFByteStream_t *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(IMFByteStream_t *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFByteStream_t *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(IMFByteStream_t *, BOOL *);
    HRESULT (WINAPI *Read)(IMFByteStream_t *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(IMFByteStream_t *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(IMFByteStream_t *, void *, ULONG *);
    HRESULT (WINAPI *Write)(IMFByteStream_t *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(IMFByteStream_t *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(IMFByteStream_t *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(IMFByteStream_t *, int, LONGLONG, DWORD, UINT64 *);
    HRESULT (WINAPI *Flush)(IMFByteStream_t *);
    HRESULT (WINAPI *Close)(IMFByteStream_t *);
} IMFByteStreamVtbl_t;
struct IMFByteStream_t { const IMFByteStreamVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *fn_MFCreateFileFromHandle_t)(DWORD, DWORD, DWORD, HANDLE, void *, void **);

typedef struct IOpcPartUri_t IOpcPartUri_t;
typedef struct IOpcPart_t IOpcPart_t;
typedef struct IOpcPartSet_t IOpcPartSet_t;
typedef struct IOpcPackage_t IOpcPackage_t;
typedef struct IOpcFactory_t IOpcFactory_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcFactory_t *);
    ULONG   (WINAPI *Release)(IOpcFactory_t *);
    HRESULT (WINAPI *CreatePackageRootUri)(IOpcFactory_t *, void **);
    HRESULT (WINAPI *CreatePartUri)(IOpcFactory_t *, LPCWSTR, IOpcPartUri_t **);
    HRESULT (WINAPI *CreateStreamOnFile)(IOpcFactory_t *, LPCWSTR, DWORD, SECURITY_ATTRIBUTES *, DWORD, IStream **);
    HRESULT (WINAPI *CreatePackage)(IOpcFactory_t *, IOpcPackage_t **);
    HRESULT (WINAPI *ReadPackageFromStream)(IOpcFactory_t *, IStream *, DWORD, IOpcPackage_t **);
    HRESULT (WINAPI *WritePackageToStream)(IOpcFactory_t *, IOpcPackage_t *, DWORD, IStream *);
} IOpcFactoryVtbl_t;
struct IOpcFactory_t { const IOpcFactoryVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPackage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPackage_t *);
    ULONG   (WINAPI *Release)(IOpcPackage_t *);
    HRESULT (WINAPI *GetPartSet)(IOpcPackage_t *, IOpcPartSet_t **);
} IOpcPackageVtbl_t;
struct IOpcPackage_t { const IOpcPackageVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPartSet_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPartSet_t *);
    ULONG   (WINAPI *Release)(IOpcPartSet_t *);
    HRESULT (WINAPI *GetPart)(IOpcPartSet_t *, IOpcPartUri_t *, IOpcPart_t **);
    HRESULT (WINAPI *CreatePart)(IOpcPartSet_t *, IOpcPartUri_t *, LPCWSTR, int, IOpcPart_t **);
} IOpcPartSetVtbl_t;
struct IOpcPartSet_t { const IOpcPartSetVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IOpcPart_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOpcPart_t *);
    ULONG   (WINAPI *Release)(IOpcPart_t *);
    HRESULT (WINAPI *GetRelationshipSet)(IOpcPart_t *, void **);
    HRESULT (WINAPI *GetContentStream)(IOpcPart_t *, IStream **);
} IOpcPartVtbl_t;
struct IOpcPart_t { const IOpcPartVtbl_t *lpVtbl; };

struct fiber_ctx {
    void *main_fiber;
    int sub; /* 0=mailslot, 1=mf_bytestream, 2=opc */
    HANDLE h_mailslot;
    IMFByteStream_t *bs;
    IOpcFactory_t *opc_fac;
    IStream *opc_stream;
    BYTE *io_buf;
    int ok;
    size_t stack_used;
};

#define STACK_PROBE_BYTES (96 * 1024)

static __attribute__((noinline)) void stack_poison(void)
{
    volatile unsigned char pad[STACK_PROBE_BYTES];
    for (size_t i = 0; i < sizeof pad; i++) pad[i] = 0x5A;
}

static __attribute__((noinline)) size_t stack_highwater(void)
{
    volatile unsigned char pad[STACK_PROBE_BYTES];
    size_t i = 0;
    while (i < sizeof pad && pad[i] == 0x5A) i++;
    return sizeof pad - i;
}

static __attribute__((noinline)) int run_fiber_op(struct fiber_ctx *c)
{
    if (c->sub == 0) {
        DWORD rd = 0;
        BOOL r = ReadFile(c->h_mailslot, c->io_buf, 1024, &rd, NULL);
        return (r && rd == 16 && memcmp(c->io_buf, "H9A3_COMPACT_MSG", 16) == 0) ? 1 : 0;
    } else if (c->sub == 1) {
        ULONG wr = 0, rd = 0;
        HRESULT hr1 = c->bs->lpVtbl->Write(c->bs, c->io_buf, 16384, &wr);
        HRESULT hr2 = c->bs->lpVtbl->SetCurrentPosition(c->bs, 0);
        memset(c->io_buf + 16384, 0, 16384);
        HRESULT hr3 = c->bs->lpVtbl->Read(c->bs, c->io_buf + 16384, 16384, &rd);
        return (hr1 == S_OK && wr == 16384 && hr2 == S_OK && hr3 == S_OK && rd == 16384 &&
                memcmp(c->io_buf, c->io_buf + 16384, 16384) == 0) ? 1 : 0;
    } else if (c->sub == 2) {
        IOpcPackage_t *pkg = NULL;
        HRESULT hr = c->opc_fac->lpVtbl->ReadPackageFromStream(c->opc_fac, c->opc_stream, 0, &pkg);
        if (hr == S_OK && pkg) { pkg->lpVtbl->Release(pkg); return 1; }
        return 0;
    }
    return 0;
}

static VOID WINAPI small_stack_fiber(void *arg)
{
    struct fiber_ctx *c = (struct fiber_ctx *)arg;
    stack_poison();
    c->ok = run_fiber_op(c);
    c->stack_used = stack_highwater();
    SwitchToFiber(c->main_fiber);
}

static int run_on_small_fiber(struct fiber_ctx *c, const char *label)
{
    void *f = CreateFiberEx(16 * 1024, 256 * 1024, 0, small_stack_fiber, c);
    if (!f) return 0;
    SwitchToFiber(f);
    DeleteFiber(f);
    CHECK(c->stack_used < 28 * 1024, "%s stack highwater=%zu B (want < 28672 B)", label, c->stack_used);
    return c->ok;
}

static void test_h9a3(void)
{
    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber");
    if (!main_fib) return;

    BYTE *io_buf = (BYTE *)malloc(32768);
    for (int i = 0; i < 16384; i++) io_buf[i] = (BYTE)((i * 37) ^ 0xA5);

    /* 3a: Mailslot compaction (> 1 MiB dead prefix + remaining message) on 32 KiB fiber */
    g_wd_stage = "h9a3_mailslot";
    WCHAR ms_name[128];
    swprintf(ms_name, 128, L"\\\\.\\mailslot\\h9a3_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hms = CreateMailslotW(ms_name, 0, 1000, NULL);
    CHECK(hms != INVALID_HANDLE_VALUE, "CreateMailslotW gle=%lu", GetLastError());
    if (hms != INVALID_HANDLE_VALUE) {
        HANDLE hwr = CreateFileW(ms_name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hwr != INVALID_HANDLE_VALUE, "CreateFileW mailslot gle=%lu", GetLastError());
        if (hwr != INVALID_HANDLE_VALUE) {
            /* Push 260 x 4096 B (> 1 MiB) + 2 x 16 B messages, pop 260 on main thread so dead >= 1 MiB,
             * then pop the 261st on 32 KiB fiber (triggers compaction because 1 trailing msg remains!) */
            BYTE *big = (BYTE *)calloc(1, 4096);
            DWORD n = 0;
            for (int i = 0; i < 260; i++) WriteFile(hwr, big, 4096, &n, NULL);
            WriteFile(hwr, "H9A3_COMPACT_MSG", 16, &n, NULL);
            WriteFile(hwr, "TAIL_KEEP_QUEUE!", 16, &n, NULL);
            for (int i = 0; i < 260; i++) ReadFile(hms, big, 4096, &n, NULL);
            free(big);

            struct fiber_ctx fc;
            memset(&fc, 0, sizeof fc);
            fc.main_fiber = main_fib;
            fc.sub = 0;
            fc.h_mailslot = hms;
            fc.io_buf = io_buf;
            CHECK(run_on_small_fiber(&fc, "H9A-3 mailslot"), "H9A-3 mailslot compaction on small fiber");
            CloseHandle(hwr);
        }
        CloseHandle(hms);
    }

    /* 3b: HandleByteStream::Read & Write on 32 KiB fiber */
    g_wd_stage = "h9a3_mf_bytestream";
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    fn_MFCreateFileFromHandle_t pCreateFromHandle = hmf ?
        (fn_MFCreateFileFromHandle_t)GetProcAddress(hmf, "MFCreateFileFromHandle") : NULL;
    CHECK(pCreateFromHandle != NULL, "MFCreateFileFromHandle export");
    if (pCreateFromHandle) {
        WCHAR dir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        swprintf(path, MAX_PATH, L"%sh9a3_mf_%lu.bin", dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW mf test");
        if (hf != INVALID_HANDLE_VALUE) {
            IMFByteStream_t *bs = NULL;
            HRESULT hr = pCreateFromHandle(3 /* READWRITE */, 0, 0, hf, NULL, (void **)&bs);
            CloseHandle(hf);
            CHECK(hr == S_OK && bs != NULL, "MFCreateFileFromHandle hr=%08lx", (unsigned long)hr);
            if (bs) {
                struct fiber_ctx fc;
                memset(&fc, 0, sizeof fc);
                fc.main_fiber = main_fib;
                fc.sub = 1;
                fc.bs = bs;
                fc.io_buf = io_buf;
                CHECK(run_on_small_fiber(&fc, "H9A-3 HandleByteStream"), "H9A-3 HandleByteStream Read/Write on small fiber");
                bs->lpVtbl->Close(bs);
                bs->lpVtbl->Release(bs);
            }
            DeleteFileW(path);
        }
    }

    /* 3c: opcservices read_stream_all on 32 KiB fiber */
    g_wd_stage = "h9a3_opc";
    IOpcFactory_t *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "OpcFactory CoCreateInstance hr=%08lx", (unsigned long)hr);
    if (fac) {
        WCHAR dir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        swprintf(path, MAX_PATH, L"%sh9a3_opc_%lu.zip", dir, (unsigned long)GetCurrentProcessId());
        IOpcPackage_t *pkg = NULL;
        hr = fac->lpVtbl->CreatePackage(fac, &pkg);
        CHECK(hr == S_OK && pkg != NULL, "Opc CreatePackage hr=%08lx", (unsigned long)hr);
        if (pkg) {
            IOpcPartSet_t *ps = NULL;
            IOpcPartUri_t *uri = NULL;
            IOpcPart_t *part = NULL;
            if (pkg->lpVtbl->GetPartSet(pkg, &ps) == S_OK &&
                fac->lpVtbl->CreatePartUri(fac, L"/hello.txt", &uri) == S_OK &&
                ps->lpVtbl->CreatePart(ps, uri, L"text/plain", 0, &part) == S_OK) {
                IStream *cs = NULL;
                if (part->lpVtbl->GetContentStream(part, &cs) == S_OK && cs) {
                    ULONG wr = 0;
                    IStream_Write(cs, "Hello H9A-3 OPC!", 16, &wr);
                    IStream_Release(cs);
                }
                part->lpVtbl->Release(part);
            }
            if (uri) IUnknown_Release((IUnknown *)uri);
            if (ps) ps->lpVtbl->Release(ps);

            IStream *ws = NULL;
            hr = fac->lpVtbl->CreateStreamOnFile(fac, path, 2 /* WRITE */, NULL, 0, &ws);
            CHECK(hr == S_OK && ws != NULL, "Opc CreateStreamOnFile(WRITE) hr=%08lx", (unsigned long)hr);
            if (ws) {
                hr = fac->lpVtbl->WritePackageToStream(fac, pkg, 0, ws);
                CHECK(hr == S_OK, "Opc WritePackageToStream hr=%08lx", (unsigned long)hr);
                IStream_Release(ws);
            }
            pkg->lpVtbl->Release(pkg);

            IStream *rs = NULL;
            hr = fac->lpVtbl->CreateStreamOnFile(fac, path, 1 /* READ */, NULL, 0, &rs);
            CHECK(hr == S_OK && rs != NULL, "Opc CreateStreamOnFile(READ) hr=%08lx", (unsigned long)hr);
            if (rs) {
                struct fiber_ctx fc;
                memset(&fc, 0, sizeof fc);
                fc.main_fiber = main_fib;
                fc.sub = 2;
                fc.opc_fac = fac;
                fc.opc_stream = rs;
                CHECK(run_on_small_fiber(&fc, "H9A-3 opcservices"), "H9A-3 opcservices ReadPackageFromStream on small fiber");
                IStream_Release(rs);
            }
            DeleteFileW(path);
        }
        fac->lpVtbl->Release(fac);
    }

    free(io_buf);
    ConvertFiberToThread();
}

/* =========================================================================
 * 4. H9C-14: HandleByteStream::Read on blocking pipe allows concurrent Close()
 * ========================================================================= */
struct pipe_reader_arg {
    IMFByteStream_t *bs;
    HANDLE ev_started;
    HRESULT hr;
    ULONG got;
};

static DWORD WINAPI pipe_reader_thread(void *arg)
{
    struct pipe_reader_arg *a = (struct pipe_reader_arg *)arg;
    BYTE buf[64];
    a->got = 999;
    SetEvent(a->ev_started);
    a->hr = a->bs->lpVtbl->Read(a->bs, buf, sizeof buf, &a->got);
    return 0;
}

static void test_h9c14(void)
{
    g_wd_stage = "h9c14_setup";
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    fn_MFCreateFileFromHandle_t pCreateFromHandle = hmf ?
        (fn_MFCreateFileFromHandle_t)GetProcAddress(hmf, "MFCreateFileFromHandle") : NULL;
    CHECK(pCreateFromHandle != NULL, "H9C-14 MFCreateFileFromHandle");
    if (!pCreateFromHandle) return;

    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 0), "CreatePipe");
    if (!hRead || !hWrite) return;

    IMFByteStream_t *bs = NULL;
    HRESULT hr = pCreateFromHandle(1 /* READ */, 0, 0, hRead, NULL, (void **)&bs);
    CloseHandle(hRead);
    CHECK(hr == S_OK && bs != NULL, "MFCreateFileFromHandle(pipe) hr=%08lx", (unsigned long)hr);
    if (!bs) { CloseHandle(hWrite); return; }

    struct pipe_reader_arg ra;
    memset(&ra, 0, sizeof ra);
    ra.bs = bs;
    ra.ev_started = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, pipe_reader_thread, &ra, 0, NULL);
    CHECK(th != NULL, "CreateThread pipe_reader");

    WaitForSingleObject(ra.ev_started, 2000);
    Sleep(40); /* let reader enter blocking ReadFile */

    /* On golden, HandleByteStream::Read holds ScopedLock l(lock_) across ReadFile,
     * so Close() deadlocks forever! */
    g_wd_stage = "h9c14_concurrent_close";
    DWORD caps = 0;
    hr = bs->lpVtbl->GetCapabilities(bs, &caps);
    CHECK(hr == S_OK && (caps & 1u), "GetCapabilities during blocking Read hr=%08lx caps=%lx", (unsigned long)hr, (unsigned long)caps);

    hr = bs->lpVtbl->Close(bs);
    CHECK(hr == S_OK, "Close() during blocking Read hr=%08lx", (unsigned long)hr);

    /* Close write end as fallback in case Close() raced before ReadFile entered wait */
    CloseHandle(hWrite);

    g_wd_stage = "h9c14_join_reader";
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "pipe_reader_thread exited cleanly");
    CHECK(ra.got == 0, "pipe_reader got=%lu want 0", (unsigned long)ra.got);
    CloseHandle(th);
    CloseHandle(ra.ev_started);

    /* Post-close Read must return E_HANDLE cleanly without crashing */
    BYTE tmp[16];
    ULONG got = 42;
    hr = bs->lpVtbl->Read(bs, tmp, sizeof tmp, &got);
    CHECK(hr == (HRESULT)0x80070006L && got == 0, "Read after Close hr=%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

    bs->lpVtbl->Release(bs);
}

int main(int argc, char **argv)
{
    int only = 0;
    if (argc >= 3 && strcmp(argv[1], "--case") == 0) only = atoi(argv[2]);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=%08lx", (unsigned long)hr);

    HANDLE wd = start_watchdog(4000);
    if (!only || only == 1) test_h9c7();
    if (!only || only == 2) test_h9c10();
    if (!only || only == 3) test_h9a3();
    if (!only || only == 4) test_h9c14();
    stop_watchdog(wd);

    CoUninitialize();
    if (g_fail == 0) {
        printf("TEST_H9_W3C_DSHOW_IO_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H9_W3C_DSHOW_IO_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
    return 1;
}
