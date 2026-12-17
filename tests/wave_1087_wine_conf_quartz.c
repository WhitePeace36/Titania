/*
 * Wave 1087: the quartz filter graph manager against Wine's quartz:filtergraph (Windows 11 26100 behaviour):
 * asynchronous IMediaControl::Run, IMediaFilter::Run without a pause, Stop's S_FALSE, VFW_S_CANT_CUE precedence,
 * RemoveFilter keeping the filter's state, ConnectDirect's circular-graph check, Reconnect's media type,
 * Connect trying every media type with FilterMapper2 and VFW_S_PARTIAL_RENDER, the cached IMediaSeeking and
 * the renderers' seek results, EC_COMPLETE/event handle rules, IMediaEvent type info, AddSourceFilter("").
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <vfwmsgs.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(e) do { if (!(e)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #e); g_fails++; } } while (0)
#define CHECK_HR(e, x) do { HRESULT h_ = (e); if (h_ != (HRESULT)(x)) { \
    fprintf(stderr, "FAIL %s:%d: %s -> 0x%08lx (expected 0x%08lx)\n", __FILE__, __LINE__, #e, (unsigned long)h_, (unsigned long)(x)); \
    g_fails++; } } while (0)

typedef struct Filter Filter;
typedef struct Pin {
    IPin IPin_iface;
    Filter *filter;
    PIN_DIRECTION dir;
    WCHAR name[16];
    IPin *peer;
    const AM_MEDIA_TYPE *mt;          /* what Connect got */
    const AM_MEDIA_TYPE *types;       /* what an output pin offers */
    ULONG ntypes;
    const GUID *accept;               /* an input pin: the only major type it takes (NULL: any) */
    HRESULT qic_hr;
    BOOL require_stopped_disconnect;
    int conn_mt_calls;
} Pin;
struct Filter {
    IBaseFilter IBaseFilter_iface;
    IMediaSeeking IMediaSeeking_iface;
    LONG ref, seek_ref;
    Pin *pins;
    ULONG npins;
    FILTER_STATE state, run_prev;
    HRESULT state_hr, getstate_hr, seek_hr;
    BOOL has_seek;
    LONGLONG duration, stop, seek_cur;
    REFERENCE_TIME run_start;         /* what Run got */
    int pause_calls;
};

/* ---- IEnumPins / IEnumMediaTypes ---- */
typedef struct { IEnumPins iface; LONG ref; Filter *f; ULONG i; } EnumPinsImpl;
static HRESULT WINAPI ep_qi(IEnumPins *i, REFIID iid, void **out) { *out = i; IEnumPins_AddRef(i); return S_OK; }
static ULONG WINAPI ep_addref(IEnumPins *i) { return InterlockedIncrement(&((EnumPinsImpl *)i)->ref); }
static ULONG WINAPI ep_release(IEnumPins *i)
{
    EnumPinsImpl *e = (EnumPinsImpl *)i;
    LONG r = InterlockedDecrement(&e->ref);
    if (!r) HeapFree(GetProcessHeap(), 0, e);
    return r;
}
static HRESULT WINAPI ep_next(IEnumPins *i, ULONG n, IPin **out, ULONG *got)
{
    EnumPinsImpl *e = (EnumPinsImpl *)i;
    ULONG k = 0;
    while (k < n && e->i < e->f->npins) { out[k] = &e->f->pins[e->i++].IPin_iface; IPin_AddRef(out[k]); k++; }
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI ep_skip(IEnumPins *i, ULONG n) { ((EnumPinsImpl *)i)->i += n; return S_OK; }
static HRESULT WINAPI ep_reset(IEnumPins *i) { ((EnumPinsImpl *)i)->i = 0; return S_OK; }
static HRESULT WINAPI ep_clone(IEnumPins *i, IEnumPins **out) { *out = NULL; return E_NOTIMPL; }
static IEnumPinsVtbl ep_vtbl = { ep_qi, ep_addref, ep_release, ep_next, ep_skip, ep_reset, ep_clone };

typedef struct { IEnumMediaTypes iface; LONG ref; Pin *p; ULONG i; } EnumTypesImpl;
static HRESULT WINAPI et_qi(IEnumMediaTypes *i, REFIID iid, void **out) { *out = i; IEnumMediaTypes_AddRef(i); return S_OK; }
static ULONG WINAPI et_addref(IEnumMediaTypes *i) { return InterlockedIncrement(&((EnumTypesImpl *)i)->ref); }
static ULONG WINAPI et_release(IEnumMediaTypes *i)
{
    EnumTypesImpl *e = (EnumTypesImpl *)i;
    LONG r = InterlockedDecrement(&e->ref);
    if (!r) HeapFree(GetProcessHeap(), 0, e);
    return r;
}
static HRESULT WINAPI et_next(IEnumMediaTypes *i, ULONG n, AM_MEDIA_TYPE **out, ULONG *got)
{
    EnumTypesImpl *e = (EnumTypesImpl *)i;
    ULONG k = 0;
    while (k < n && e->i < e->p->ntypes) {
        out[k] = CoTaskMemAlloc(sizeof(AM_MEDIA_TYPE));
        *out[k] = e->p->types[e->i++];
        out[k]->pbFormat = NULL; out[k]->cbFormat = 0; out[k]->pUnk = NULL;
        k++;
    }
    if (got) *got = k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI et_skip(IEnumMediaTypes *i, ULONG n) { ((EnumTypesImpl *)i)->i += n; return S_OK; }
static HRESULT WINAPI et_reset(IEnumMediaTypes *i) { ((EnumTypesImpl *)i)->i = 0; return S_OK; }
static HRESULT WINAPI et_clone(IEnumMediaTypes *i, IEnumMediaTypes **out) { *out = NULL; return E_NOTIMPL; }
static IEnumMediaTypesVtbl et_vtbl = { et_qi, et_addref, et_release, et_next, et_skip, et_reset, et_clone };

/* ---- IPin ---- */
static Pin *pin_of(IPin *i) { return (Pin *)i; }
static HRESULT WINAPI pin_qi(IPin *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPin)) { *out = i; IPin_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pin_addref(IPin *i) { return IBaseFilter_AddRef(&pin_of(i)->filter->IBaseFilter_iface); }
static ULONG WINAPI pin_release(IPin *i) { return IBaseFilter_Release(&pin_of(i)->filter->IBaseFilter_iface); }
static HRESULT WINAPI pin_recv(IPin *i, IPin *peer, const AM_MEDIA_TYPE *mt)
{
    Pin *p = pin_of(i);
    if (p->peer) return VFW_E_ALREADY_CONNECTED;
    if (p->accept && !IsEqualGUID(&mt->majortype, p->accept)) return VFW_E_TYPE_NOT_ACCEPTED;
    p->peer = peer;
    IPin_AddRef(peer);
    return S_OK;
}
static HRESULT WINAPI pin_connect(IPin *i, IPin *peer, const AM_MEDIA_TYPE *mt)
{
    Pin *p = pin_of(i);
    ULONG k;
    if (p->peer) return VFW_E_ALREADY_CONNECTED;
    if (mt) {
        if (IPin_ReceiveConnection(peer, i, mt) < 0) return VFW_E_NO_ACCEPTABLE_TYPES;
    } else {
        for (k = 0; k < p->ntypes; k++) if (IPin_ReceiveConnection(peer, i, &p->types[k]) >= 0) break;
        if (k == p->ntypes) return VFW_E_NO_ACCEPTABLE_TYPES;
    }
    p->mt = mt;
    p->peer = peer;
    IPin_AddRef(peer);
    return S_OK;
}
static HRESULT WINAPI pin_disconnect(IPin *i)
{
    Pin *p = pin_of(i);
    if (!p->peer) return S_FALSE;
    if (p->require_stopped_disconnect && p->filter->state != State_Stopped) return VFW_E_NOT_STOPPED;
    IPin_Release(p->peer);
    p->peer = NULL;
    return S_OK;
}
static HRESULT WINAPI pin_connected_to(IPin *i, IPin **peer)
{
    *peer = pin_of(i)->peer;
    if (!*peer) return VFW_E_NOT_CONNECTED;
    IPin_AddRef(*peer);
    return S_OK;
}
static HRESULT WINAPI pin_conn_mt(IPin *i, AM_MEDIA_TYPE *mt) { pin_of(i)->conn_mt_calls++; return E_NOTIMPL; }
static HRESULT WINAPI pin_info(IPin *i, PIN_INFO *info)
{
    Pin *p = pin_of(i);
    info->pFilter = &p->filter->IBaseFilter_iface;
    IBaseFilter_AddRef(info->pFilter);
    info->dir = p->dir;
    lstrcpyW(info->achName, p->name);
    return S_OK;
}
static HRESULT WINAPI pin_dir(IPin *i, PIN_DIRECTION *d) { *d = pin_of(i)->dir; return S_OK; }
static HRESULT WINAPI pin_id(IPin *i, LPWSTR *id) { *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pin_accept(IPin *i, const AM_MEDIA_TYPE *mt) { return S_OK; }
static HRESULT WINAPI pin_enum_mt(IPin *i, IEnumMediaTypes **out)
{
    EnumTypesImpl *e = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*e));
    e->iface.lpVtbl = &et_vtbl; e->ref = 1; e->p = pin_of(i);
    *out = &e->iface;
    return S_OK;
}
static HRESULT WINAPI pin_qic(IPin *i, IPin **pins, ULONG *n) { *n = 0; return pin_of(i)->qic_hr; }
static HRESULT WINAPI pin_ok(IPin *i) { return S_OK; }
static HRESULT WINAPI pin_seg(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double r) { return S_OK; }
static IPinVtbl pin_vtbl = { pin_qi, pin_addref, pin_release, pin_connect, pin_recv, pin_disconnect, pin_connected_to,
                             pin_conn_mt, pin_info, pin_dir, pin_id, pin_accept, pin_enum_mt, pin_qic, pin_ok, pin_ok,
                             pin_ok, pin_seg };

/* ---- IMediaSeeking (a renderer's) ---- */
static Filter *seek_of(IMediaSeeking *i) { return (Filter *)((char *)i - offsetof(Filter, IMediaSeeking_iface)); }
static HRESULT WINAPI sk_qi(IMediaSeeking *i, REFIID iid, void **out) { return IBaseFilter_QueryInterface(&seek_of(i)->IBaseFilter_iface, iid, out); }
static ULONG WINAPI sk_addref(IMediaSeeking *i) { return InterlockedIncrement(&seek_of(i)->seek_ref); }
static ULONG WINAPI sk_release(IMediaSeeking *i) { return InterlockedDecrement(&seek_of(i)->seek_ref); }
static HRESULT WINAPI sk_caps(IMediaSeeking *i, DWORD *c) { *c = AM_SEEKING_CanSeekAbsolute; return S_OK; }
static HRESULT WINAPI sk_check(IMediaSeeking *i, DWORD *c) { return E_NOTIMPL; }
static HRESULT WINAPI sk_fmt_ok(IMediaSeeking *i, const GUID *f) { return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI sk_fmt_out(IMediaSeeking *i, GUID *f) { return E_NOTIMPL; }
static HRESULT WINAPI sk_set_fmt(IMediaSeeking *i, const GUID *f) { return S_OK; }
static HRESULT WINAPI sk_duration(IMediaSeeking *i, LONGLONG *d) { *d = seek_of(i)->duration; return seek_of(i)->seek_hr; }
static HRESULT WINAPI sk_stop(IMediaSeeking *i, LONGLONG *s) { *s = seek_of(i)->stop; return seek_of(i)->seek_hr; }
static HRESULT WINAPI sk_cur(IMediaSeeking *i, LONGLONG *c) { *c = 0; return S_OK; }
static HRESULT WINAPI sk_convert(IMediaSeeking *i, LONGLONG *t, const GUID *tf, LONGLONG s, const GUID *sf) { return E_NOTIMPL; }
static HRESULT WINAPI sk_set_pos(IMediaSeeking *i, LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf)
{
    Filter *f = seek_of(i);
    if (cf & AM_SEEKING_AbsolutePositioning) f->seek_cur = *cur;
    *cur = 12340000;
    *stop = 43210000;
    return f->seek_hr;
}
static HRESULT WINAPI sk_get_pos(IMediaSeeking *i, LONGLONG *c, LONGLONG *s) { return E_NOTIMPL; }
static HRESULT WINAPI sk_avail(IMediaSeeking *i, LONGLONG *a, LONGLONG *b) { return E_NOTIMPL; }
static HRESULT WINAPI sk_set_rate(IMediaSeeking *i, double r) { return S_OK; }
static HRESULT WINAPI sk_get_rate(IMediaSeeking *i, double *r) { return E_NOTIMPL; }
static HRESULT WINAPI sk_preroll(IMediaSeeking *i, LONGLONG *p) { return E_NOTIMPL; }
static IMediaSeekingVtbl sk_vtbl = { sk_qi, sk_addref, sk_release, sk_caps, sk_check, sk_fmt_ok, sk_fmt_out, sk_fmt_out,
                                     sk_fmt_ok, sk_set_fmt, sk_duration, sk_stop, sk_cur, sk_convert, sk_set_pos,
                                     sk_get_pos, sk_avail, sk_set_rate, sk_get_rate, sk_preroll };

/* ---- IBaseFilter ---- */
static Filter *flt(IBaseFilter *i) { return (Filter *)i; }
static HRESULT WINAPI f_qi(IBaseFilter *i, REFIID iid, void **out)
{
    Filter *f = flt(i);
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersist) || IsEqualGUID(iid, &IID_IMediaFilter)
            || IsEqualGUID(iid, &IID_IBaseFilter)) { *out = i; IBaseFilter_AddRef(i); return S_OK; }
    if (IsEqualGUID(iid, &IID_IMediaSeeking) && f->has_seek) { *out = &f->IMediaSeeking_iface; IMediaSeeking_AddRef(&f->IMediaSeeking_iface); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI f_addref(IBaseFilter *i) { return InterlockedIncrement(&flt(i)->ref); }
static ULONG WINAPI f_release(IBaseFilter *i) { return InterlockedDecrement(&flt(i)->ref); }
static HRESULT WINAPI f_clsid(IBaseFilter *i, CLSID *c) { memset(c, 0xde, sizeof(*c)); return S_OK; }
static HRESULT WINAPI f_stop(IBaseFilter *i) { flt(i)->state = State_Stopped; return flt(i)->state_hr; }
static HRESULT WINAPI f_pause(IBaseFilter *i) { flt(i)->pause_calls++; flt(i)->state = State_Paused; return flt(i)->state_hr; }
static HRESULT WINAPI f_run(IBaseFilter *i, REFERENCE_TIME t) { flt(i)->run_start = t; flt(i)->run_prev = flt(i)->state; flt(i)->state = State_Running; return flt(i)->state_hr; }
static HRESULT WINAPI f_state(IBaseFilter *i, DWORD ms, FILTER_STATE *s) { *s = flt(i)->state; return flt(i)->getstate_hr; }
static HRESULT WINAPI f_set_clock(IBaseFilter *i, IReferenceClock *c) { return S_OK; }
static HRESULT WINAPI f_get_clock(IBaseFilter *i, IReferenceClock **c) { *c = NULL; return S_FALSE; }
static HRESULT WINAPI f_enum_pins(IBaseFilter *i, IEnumPins **out)
{
    EnumPinsImpl *e = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*e));
    e->iface.lpVtbl = &ep_vtbl; e->ref = 1; e->f = flt(i);
    *out = &e->iface;
    return S_OK;
}
static HRESULT WINAPI f_find_pin(IBaseFilter *i, LPCWSTR id, IPin **p) { *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI f_info(IBaseFilter *i, FILTER_INFO *info) { memset(info, 0, sizeof(*info)); return S_OK; }
static HRESULT WINAPI f_join(IBaseFilter *i, IFilterGraph *g, LPCWSTR n) { return S_OK; }
static HRESULT WINAPI f_vendor(IBaseFilter *i, LPWSTR *v) { return E_NOTIMPL; }
static IBaseFilterVtbl f_vtbl = { f_qi, f_addref, f_release, f_clsid, f_stop, f_pause, f_run, f_state, f_set_clock,
                                  f_get_clock, f_enum_pins, f_find_pin, f_info, f_join, f_vendor };

static void init_pin(Pin *p, Filter *f, PIN_DIRECTION dir, const WCHAR *name, const AM_MEDIA_TYPE *types, ULONG n)
{
    memset(p, 0, sizeof(*p));
    p->IPin_iface.lpVtbl = &pin_vtbl;
    p->filter = f; p->dir = dir; p->types = types; p->ntypes = n;
    p->qic_hr = E_NOTIMPL;
    lstrcpynW(p->name, name, 16);
}
static void init_filter(Filter *f, Pin *pins, ULONG n)
{
    memset(f, 0, sizeof(*f));
    f->IBaseFilter_iface.lpVtbl = &f_vtbl;
    f->IMediaSeeking_iface.lpVtbl = &sk_vtbl;
    f->ref = 1; f->pins = pins; f->npins = n;
}

static IFilterGraph2 *new_graph(void)
{
    IFilterGraph2 *g = NULL;
    CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph2, (void **)&g);
    return g;
}

static AM_MEDIA_TYPE g_types[2], g_sink_type;   /* a source's two types; what the sinks take */

/* the sink finishes cueing a little later, from another thread */
static DWORD WINAPI cue_later(void *p)
{
    Filter *f = p;
    Sleep(50);
    InterlockedExchange((LONG *)&f->getstate_hr, S_OK);
    return 0;
}

/* source -> sink; the sink cues asynchronously */
static void test_state(void)
{
    Filter src, sink;
    Pin sp, kp;
    IFilterGraph2 *g = new_graph();
    IMediaControl *mc;
    IMediaFilter *mf;
    OAFilterState st;
    FILTER_STATE fs;
    int i;

    init_filter(&src, &sp, 1); init_pin(&sp, &src, PINDIR_OUTPUT, L"out", g_types, 1);
    init_filter(&sink, &kp, 1); init_pin(&kp, &sink, PINDIR_INPUT, L"in", NULL, 0);
    IFilterGraph2_AddFilter(g, &sink.IBaseFilter_iface, L"sink");
    IFilterGraph2_AddFilter(g, &src.IBaseFilter_iface, L"source");
    CHECK_HR(IFilterGraph2_ConnectDirect(g, &sp.IPin_iface, &kp.IPin_iface, NULL), S_OK);
    IFilterGraph2_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IFilterGraph2_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IMediaFilter_SetSyncSource(mf, NULL);

    /* Run while the sink is still cueing: S_FALSE, the graph runs, its filters stay paused */
    sink.state_hr = S_FALSE; sink.getstate_hr = VFW_S_STATE_INTERMEDIATE;
    CHECK_HR(IMediaControl_Run(mc), S_FALSE);
    CHECK(IMediaControl_GetState(mc, 0, &st) == VFW_S_STATE_INTERMEDIATE && st == State_Running);
    CHECK(sink.state == State_Paused && src.state == State_Paused);
    CHECK_HR(IMediaControl_Run(mc), S_FALSE);
    CHECK(sink.state == State_Paused && src.state == State_Paused);
    sink.state_hr = sink.getstate_hr = S_OK;
    for (i = 0; i < 300 && IMediaControl_GetState(mc, 0, &st) == VFW_S_STATE_INTERMEDIATE; i++) Sleep(10);
    CHECK(IMediaControl_GetState(mc, 0, &st) == S_OK && st == State_Running);
    CHECK(sink.state == State_Running && src.state == State_Running);
    /* Stop: S_FALSE from a filter is the result */
    sink.state_hr = S_FALSE;
    CHECK_HR(IMediaControl_Stop(mc), S_FALSE);
    CHECK(sink.state == State_Stopped && src.state == State_Stopped);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    sink.state_hr = S_OK;

    /* a pending run is cancelled by Pause and Stop */
    sink.state_hr = S_FALSE; sink.getstate_hr = VFW_S_STATE_INTERMEDIATE;
    CHECK_HR(IMediaControl_Run(mc), S_FALSE);
    CHECK_HR(IMediaControl_Pause(mc), S_FALSE);
    sink.state_hr = sink.getstate_hr = S_OK;
    Sleep(100);
    CHECK(IMediaControl_GetState(mc, 0, &st) == S_OK && st == State_Paused);
    CHECK(sink.state == State_Paused && src.state == State_Paused);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);

    /* GetState with a timeout waits for the pending run to start the filters (bug: it held the graph lock, so the
     * run could not start and it returned VFW_S_STATE_INTERMEDIATE) */
    sink.getstate_hr = VFW_S_STATE_INTERMEDIATE;
    CHECK_HR(IMediaControl_Run(mc), S_FALSE);
    {
        HANDLE t = CreateThread(NULL, 0, cue_later, &sink, 0, NULL);
        CHECK(IMediaControl_GetState(mc, 2000, &st) == S_OK && st == State_Running);
        CHECK(sink.state == State_Running && src.state == State_Running);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
    CHECK_HR(IMediaControl_Stop(mc), S_OK);

    /* IMediaFilter::Run during a pending IMediaControl::Run starts the filters at once, at the given time */
    sink.getstate_hr = VFW_S_STATE_INTERMEDIATE;
    CHECK_HR(IMediaControl_Run(mc), S_FALSE);
    CHECK(sink.state == State_Paused);
    CHECK_HR(IMediaFilter_Run(mf, 5000), S_OK);
    CHECK(sink.state == State_Running && src.state == State_Running && sink.run_start == 5000 && src.run_start == 5000);
    CHECK(IMediaFilter_GetState(mf, 0, &fs) == VFW_S_STATE_INTERMEDIATE && fs == State_Running);
    sink.getstate_hr = S_OK;
    CHECK_HR(IMediaControl_Stop(mc), S_OK);

    /* VFW_S_CANT_CUE: Run does not wait, and it wins over VFW_S_STATE_INTERMEDIATE */
    sink.state_hr = S_FALSE; sink.getstate_hr = VFW_S_STATE_INTERMEDIATE; src.getstate_hr = VFW_S_CANT_CUE;
    CHECK_HR(IMediaControl_Run(mc), S_FALSE);
    CHECK(sink.state == State_Running && src.state == State_Running);
    CHECK(IMediaControl_GetState(mc, 0, &st) == VFW_S_CANT_CUE && st == State_Running);
    sink.state_hr = sink.getstate_hr = src.getstate_hr = S_OK;
    CHECK_HR(IMediaControl_Stop(mc), S_OK);

    /* IMediaFilter::Run: no pause first, no waiting */
    sink.state_hr = S_FALSE; sink.getstate_hr = VFW_S_STATE_INTERMEDIATE;
    sink.pause_calls = src.pause_calls = 0;
    sink.run_start = src.run_start = -1;
    CHECK_HR(IMediaFilter_Run(mf, 0), S_FALSE);
    CHECK(sink.state == State_Running && src.state == State_Running);
    CHECK(sink.run_start == 0 && src.run_start == 0);   /* tStart 0 is passed as given */
    CHECK(sink.run_prev == State_Stopped && src.run_prev == State_Stopped && !sink.pause_calls && !src.pause_calls);
    CHECK(IMediaFilter_GetState(mf, 0, &fs) == VFW_S_STATE_INTERMEDIATE && fs == State_Running);
    sink.state_hr = sink.getstate_hr = S_OK;
    CHECK_HR(IMediaFilter_Stop(mf), S_OK);

    /* RemoveFilter leaves the filter's state alone; a pin that cannot disconnect keeps it in the graph */
    CHECK_HR(IMediaControl_Pause(mc), S_OK);
    sp.require_stopped_disconnect = TRUE;
    CHECK_HR(IFilterGraph2_RemoveFilter(g, &src.IBaseFilter_iface), VFW_E_NOT_STOPPED);
    CHECK(src.state == State_Paused && sp.peer == &kp.IPin_iface && !kp.peer);
    sp.require_stopped_disconnect = FALSE;
    kp.peer = &sp.IPin_iface; IPin_AddRef(kp.peer);
    CHECK_HR(IFilterGraph2_RemoveFilter(g, &src.IBaseFilter_iface), S_OK);
    CHECK(src.state == State_Paused && !sp.peer && !kp.peer);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);

    IMediaFilter_Release(mf);
    IMediaControl_Release(mc);
    CHECK(IFilterGraph2_Release(g) == 0);
}

static void test_connect(void)
{
    Filter src, sink, par;
    Pin sp, kp, pp[3];
    IFilterGraph2 *g = new_graph();
    AM_MEDIA_TYPE mt = g_sink_type;

    init_filter(&src, &sp, 1); init_pin(&sp, &src, PINDIR_OUTPUT, L"out", g_types, 1);
    init_filter(&sink, &kp, 1); init_pin(&kp, &sink, PINDIR_INPUT, L"in", NULL, 0);
    kp.accept = &g_sink_type.majortype;
    init_filter(&par, pp, 2);
    init_pin(&pp[0], &par, PINDIR_INPUT, L"in", NULL, 0);
    init_pin(&pp[1], &par, PINDIR_OUTPUT, L"out", &g_sink_type, 1);
    init_pin(&pp[2], &par, PINDIR_OUTPUT, L"out2", &g_sink_type, 1);
    IFilterGraph2_AddFilter(g, &src.IBaseFilter_iface, NULL);
    IFilterGraph2_AddFilter(g, &sink.IBaseFilter_iface, NULL);
    IFilterGraph2_AddFilter(g, &par.IBaseFilter_iface, NULL);

    /* ConnectDirect: a cycle through the filter's internal connections */
    CHECK_HR(IFilterGraph2_ConnectDirect(g, &pp[1].IPin_iface, &pp[0].IPin_iface, NULL), VFW_E_CIRCULAR_GRAPH);
    pp[0].qic_hr = S_OK;   /* no internal connections: no cycle */
    CHECK_HR(IFilterGraph2_ConnectDirect(g, &pp[1].IPin_iface, &pp[0].IPin_iface, NULL), S_OK);
    IFilterGraph2_Disconnect(g, &pp[1].IPin_iface);
    IFilterGraph2_Disconnect(g, &pp[0].IPin_iface);
    pp[0].qic_hr = E_NOTIMPL;

    /* Reconnect passes no media type (and does not ask for the old one), ReconnectEx the caller's */
    kp.accept = NULL;
    CHECK_HR(IFilterGraph2_ConnectDirect(g, &sp.IPin_iface, &kp.IPin_iface, &mt), S_OK);
    CHECK(sp.mt == &mt);
    CHECK_HR(IFilterGraph2_Reconnect(g, &sp.IPin_iface), S_OK);
    CHECK(sp.peer == &kp.IPin_iface && !sp.mt && !sp.conn_mt_calls && !kp.conn_mt_calls);
    CHECK_HR(IFilterGraph2_ReconnectEx(g, &sp.IPin_iface, &mt), S_OK);
    CHECK(sp.mt == &mt);
    IFilterGraph2_Disconnect(g, &sp.IPin_iface);
    IFilterGraph2_Disconnect(g, &kp.IPin_iface);
    kp.accept = &g_sink_type.majortype;

    /* Connect through a filter in the graph: another free output is a partial render, a "~" pin is not */
    CHECK_HR(IFilterGraph2_Connect(g, &sp.IPin_iface, &kp.IPin_iface), S_OK);   /* 2 pins: in, out */
    IFilterGraph2_Disconnect(g, &sp.IPin_iface); IFilterGraph2_Disconnect(g, &pp[0].IPin_iface);
    IFilterGraph2_Disconnect(g, &pp[1].IPin_iface); IFilterGraph2_Disconnect(g, &kp.IPin_iface);
    par.npins = 3;
    CHECK_HR(IFilterGraph2_Connect(g, &sp.IPin_iface, &kp.IPin_iface), VFW_S_PARTIAL_RENDER);
    IFilterGraph2_Disconnect(g, &sp.IPin_iface); IFilterGraph2_Disconnect(g, &pp[0].IPin_iface);
    IFilterGraph2_Disconnect(g, &pp[1].IPin_iface); IFilterGraph2_Disconnect(g, &kp.IPin_iface);
    pp[2].name[0] = '~';
    CHECK_HR(IFilterGraph2_Connect(g, &sp.IPin_iface, &kp.IPin_iface), S_OK);
    CHECK(IFilterGraph2_Release(g) == 0);
    CHECK(src.ref == 1 && sink.ref == 1 && par.ref == 1);
}

/* FilterMapper2: a filter registered for the source's second media type is found */
typedef struct { IClassFactory iface; Filter *f; } Factory;
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_ref(IClassFactory *i) { return 2; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out)
{
    return IBaseFilter_QueryInterface(&((Factory *)i)->f->IBaseFilter_iface, iid, out);
}
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL l) { return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_ref, cf_ref, cf_create, cf_lock };

static void test_mapper_types(void)
{
    static const GUID clsid = { 0x1087abcd, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    Filter src, sink, par;
    Pin sp, kp, pp[2];
    Factory cf = { { &cf_vtbl }, &par };
    REGFILTERPINS2 rp[2] = { { 0 } };
    REGPINTYPES rt = { &g_types[1].majortype, &MEDIASUBTYPE_NULL };
    REGFILTER2 rf = { 0 };
    IFilterMapper2 *mapper = NULL;
    IFilterGraph2 *g;
    DWORD cookie;
    HRESULT hr;

    init_filter(&src, &sp, 1); init_pin(&sp, &src, PINDIR_OUTPUT, L"out", g_types, 2);
    init_filter(&sink, &kp, 1); init_pin(&kp, &sink, PINDIR_INPUT, L"in", NULL, 0);
    kp.accept = &g_sink_type.majortype;
    init_filter(&par, pp, 2);
    init_pin(&pp[0], &par, PINDIR_INPUT, L"in", NULL, 0);
    init_pin(&pp[1], &par, PINDIR_OUTPUT, L"out", &g_sink_type, 1);
    CoRegisterClassObject(&clsid, (IUnknown *)&cf.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CoCreateInstance(&CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&mapper);
    rf.dwVersion = 2; rf.dwMerit = MERIT_UNLIKELY; rf.cPins2 = 2; rf.rgPins2 = rp;
    rp[0].cInstances = 1; rp[0].nMediaTypes = 1; rp[0].lpMediaType = &rt;
    rp[1].dwFlags = REG_PINFLAG_B_OUTPUT; rp[1].cInstances = 1; rp[1].nMediaTypes = 1; rp[1].lpMediaType = &rt;
    hr = mapper ? IFilterMapper2_RegisterFilter(mapper, &clsid, L"wave1087", NULL, NULL, NULL, &rf) : E_FAIL;
    CHECK_HR(hr, S_OK);
    if (hr == S_OK) {
        g = new_graph();
        IFilterGraph2_AddFilter(g, &src.IBaseFilter_iface, NULL);
        IFilterGraph2_AddFilter(g, &sink.IBaseFilter_iface, NULL);
        CHECK_HR(IFilterGraph2_Connect(g, &sp.IPin_iface, &kp.IPin_iface), S_OK);
        CHECK(sp.peer == &pp[0].IPin_iface && kp.peer == &pp[1].IPin_iface);
        CHECK(IFilterGraph2_Release(g) == 0);
        IFilterMapper2_UnregisterFilter(mapper, NULL, NULL, &clsid);
    }
    if (mapper) IFilterMapper2_Release(mapper);
    CoRevokeClassObject(cookie);
}

static void test_seeking(void)
{
    Filter r1, r2;
    IFilterGraph2 *g = new_graph();
    IMediaSeeking *ms;
    IMediaControl *mc;
    LONGLONG t, cur, stop;
    DWORD caps;

    init_filter(&r1, NULL, 0); init_filter(&r2, NULL, 0);
    IFilterGraph2_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    IFilterGraph2_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    CHECK_HR(IMediaSeeking_GetPositions(ms, NULL, NULL), S_OK);
    CHECK_HR(IMediaSeeking_SetTimeFormat(ms, &TIME_FORMAT_NONE), S_OK);
    IFilterGraph2_AddFilter(g, &r1.IBaseFilter_iface, NULL);
    IFilterGraph2_AddFilter(g, &r2.IBaseFilter_iface, NULL);
    r1.has_seek = r2.has_seek = TRUE;   /* exposed after AddFilter: queried when needed */

    /* the graph keeps the renderers' IMediaSeeking until RemoveFilter */
    CHECK_HR(IMediaSeeking_GetCapabilities(ms, &caps), S_OK);
    CHECK(r1.seek_ref > 0 && r2.seek_ref > 0);
    IFilterGraph2_RemoveFilter(g, &r1.IBaseFilter_iface);
    CHECK(r1.seek_ref == 0);
    IFilterGraph2_AddFilter(g, &r1.IBaseFilter_iface, NULL);   /* now r2, then r1 newest */

    /* duration: E_NOTIMPL skipped, another failure is the result */
    r1.duration = 0x23456; r2.duration = 0x12345;
    r1.seek_hr = E_NOTIMPL;
    CHECK(IMediaSeeking_GetDuration(ms, &t) == S_OK && t == 0x12345);
    r1.seek_hr = 0xdeadbeef;
    CHECK_HR(IMediaSeeking_GetDuration(ms, &t), 0xdeadbeef);
    CHECK_HR(IMediaSeeking_GetStopPosition(ms, &t), 0xdeadbeef);
    r1.seek_hr = r2.seek_hr = E_NOTIMPL;
    CHECK_HR(IMediaSeeking_GetDuration(ms, &t), E_NOTIMPL);
    r1.seek_hr = r2.seek_hr = S_OK;

    /* stopped and never run: the cached position, not the renderers' */
    CHECK(IMediaSeeking_GetCurrentPosition(ms, &t) == S_OK && t == 0);
    /* SetPositions: newest first; what one returns reaches the next only with AM_SEEKING_ReturnTime */
    cur = 0x123; stop = 0x321;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime, &stop, AM_SEEKING_AbsolutePositioning), S_OK);
    CHECK(cur == 12340000 && stop == 0x321 && r1.seek_cur == 0x123 && r2.seek_cur == 12340000);
    CHECK(IMediaSeeking_GetCurrentPosition(ms, &t) == S_OK && t == 12340000);
    r2.seek_hr = 0xdeadbeef;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning, &stop, AM_SEEKING_NoPositioning), 0xdeadbeef);
    r2.seek_hr = S_OK;

    /* Stop seeks the renderers to where playback stopped and keeps what they report */
    IMediaFilter *mf;
    IFilterGraph2_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IMediaFilter_SetSyncSource(mf, NULL);
    IMediaFilter_Release(mf);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK_HR(IMediaSeeking_SetTimeFormat(ms, &TIME_FORMAT_MEDIA_TIME), S_OK);   /* also while running */
    r1.seek_cur = r2.seek_cur = 0;
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK(r1.seek_cur != 0 && IMediaSeeking_GetCurrentPosition(ms, &t) == S_OK && t == 12340000);

    IMediaControl_Release(mc);
    IMediaSeeking_Release(ms);
    CHECK(IFilterGraph2_Release(g) == 0);
    CHECK(r1.seek_ref == 0 && r2.seek_ref == 0 && r1.ref == 1 && r2.ref == 1);
}

static int count_events(IMediaEventEx *me, LONG code)
{
    LONG c; LONG_PTR p1, p2; int n = 0;
    while (IMediaEventEx_GetEvent(me, &c, &p1, &p2, 20) == S_OK) {
        if (c == code) n++;
        IMediaEventEx_FreeEventParams(me, c, p1, p2);
    }
    return n;
}

static void test_events(void)
{
    Filter r;
    IFilterGraph2 *g = new_graph();
    IMediaEventSink *sink;
    IMediaControl *mc;
    IMediaEventEx *me;
    IMediaEvent *ev;
    ITypeInfo *ti;
    TYPEATTR *ta;
    HANDLE h;
    LONG code;
    LONG_PTR p1, p2;
    IBaseFilter *bf = (IBaseFilter *)0xdeadbeef;

    init_filter(&r, NULL, 0);
    r.has_seek = TRUE;
    IFilterGraph2_AddFilter(g, &r.IBaseFilter_iface, NULL);
    IFilterGraph2_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IFilterGraph2_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IFilterGraph2_QueryInterface(g, &IID_IMediaEventSink, (void **)&sink);
    IMediaEventEx_GetEventHandle(me, (OAEVENT *)&h);
    count_events(me, 0);

    /* EC_COMPLETE is ignored while paused */
    CHECK_HR(IMediaControl_Pause(mc), S_OK);
    IMediaEventSink_Notify(sink, EC_COMPLETE, S_OK, (LONG_PTR)&r.IBaseFilter_iface);
    CHECK(count_events(me, EC_COMPLETE) == 0);
    /* Run drops a queued EC_COMPLETE (default handling cancelled) */
    CHECK_HR(IMediaControl_Run(mc), S_OK);
    IMediaEventEx_CancelDefaultHandling(me, EC_COMPLETE);
    IMediaEventSink_Notify(sink, EC_COMPLETE, S_OK, (LONG_PTR)&r.IBaseFilter_iface);
    CHECK_HR(IMediaControl_Pause(mc), S_OK);
    CHECK_HR(IMediaControl_Run(mc), S_OK);
    CHECK(count_events(me, EC_COMPLETE) == 0);
    IMediaEventEx_RestoreDefaultHandling(me, EC_COMPLETE);
    /* GetEvent resets a signalled handle without events */
    SetEvent(h);
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);
    CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
    /* notification off: WaitForCompletion completes without an event code */
    IMediaEventEx_SetNotifyFlags(me, AM_MEDIAEVENT_NONOTIFY);
    IMediaEventSink_Notify(sink, EC_COMPLETE, S_OK, (LONG_PTR)&r.IBaseFilter_iface);
    code = 0xdeadbeef;
    CHECK(IMediaEventEx_WaitForCompletion(me, 0, &code) == S_OK && code == 0);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0);
    CHECK_HR(IMediaControl_Pause(mc), S_OK);
    CHECK(WaitForSingleObject(h, 0) == WAIT_OBJECT_0);   /* reset by Run, not Pause */
    CHECK_HR(IMediaControl_Run(mc), S_OK);
    CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
    IMediaEventEx_SetNotifyFlags(me, 0);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);

    /* IMediaEvent's type info, also through IMediaEventEx */
    IFilterGraph2_QueryInterface(g, &IID_IMediaEvent, (void **)&ev);
    if (IMediaEvent_GetTypeInfo(ev, 0, 0, &ti) == S_OK) {
        if (ITypeInfo_GetTypeAttr(ti, &ta) == S_OK) {
            CHECK(IsEqualGUID(&ta->guid, &IID_IMediaEvent));
            ITypeInfo_ReleaseTypeAttr(ti, ta);
        }
        ITypeInfo_Release(ti);
    } else CHECK(!"GetTypeInfo");
    IMediaEvent_Release(ev);

    /* AddSourceFilter(""): VFW_E_NOT_FOUND, the out pointer untouched */
    CHECK_HR(IFilterGraph2_AddSourceFilter(g, L"", NULL, &bf), VFW_E_NOT_FOUND);
    CHECK(bf == (IBaseFilter *)0xdeadbeef);

    IMediaEventSink_Release(sink);
    IMediaEventEx_Release(me);
    IMediaControl_Release(mc);
    CHECK(IFilterGraph2_Release(g) == 0);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    memset(&g_types[0].majortype, 0xcc, sizeof(GUID));
    memset(&g_types[1].majortype, 0xdd, sizeof(GUID));
    memset(&g_sink_type.majortype, 0x66, sizeof(GUID));
    test_state();
    test_connect();
    test_mapper_types();
    test_seeking();
    test_events();
    CoUninitialize();
    if (g_fails) { printf("WAVE_1087 FAILED (%d)\n", g_fails); return 1; }
    printf("WAVE_1087 OK\n");
    return 0;
}
