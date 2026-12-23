/*
 * DirectShow filter graphs of old games and launchers.
 *
 * "ended": a thread is ended by TerminateThread in the middle of a call of the graph: the graph's lock is given back, Stop
 *     answers and the position runs on (bug: every later call of the graph hung).
 * "wait": Stop waits at most once, a second, for another thread's Pause that waits for Stop's thread (bug: twice).
 * "seek": Stop during another thread's seek: the graph stands where the seek went (bug: the seek was lost).
 * "run": Run and Pause during another thread's Stop come after it (bug: no effect), GetState does not wait for it, and a
 *     streaming thread that calls Run while Stop waits for that thread ends in a stopped graph, within a second or so.
 * "sound": the audio renderers use the device their property bag names, every device of the enumerator has a name of its
 *     own, and a device's moniker comes back out of a stream (bug: always the default device, nothing was stored).
 * "overlay": IOverlay of a video renderer that is not connected, as recorded on Windows 11 26100 (sweeps 265 and 269).
 *
 * "test_graphs_1440.exe <part>"; no sound server is needed.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <mmreg.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define SECOND 10000000LL

/* ---- a renderer that can seek; the call `at` sets `in` and then waits for `go` */
enum { AT_NONE, AT_PAUSE, AT_STOP, AT_SEEK, AT_CLOCK };
typedef struct {
    IBaseFilter f;
    IMediaSeeking seek;
    volatile LONG state, at;
    HANDLE in, go;
    DWORD go_ms;
    LONGLONG pos;
    IFilterGraph *graph;
} Filter;
#define OF_SEEK(s) CONTAINING_RECORD(s, Filter, seek)
static void hold(Filter *m, LONG at) { if (InterlockedCompareExchange(&m->at, AT_NONE, at) == at) { SetEvent(m->in); WaitForSingleObject(m->go, m->go_ms); } }
static ULONG WINAPI one_ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI no_iface(void *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI fl_qi(IBaseFilter *f, REFIID iid, void **out)
{
    *out = IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersist) || IsEqualGUID(iid, &IID_IMediaFilter) || IsEqualGUID(iid, &IID_IBaseFilter) ? (void *)f
         : IsEqualGUID(iid, &IID_IMediaSeeking) ? (void *)&((Filter *)f)->seek : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static HRESULT WINAPI fl_clsid(IBaseFilter *f, CLSID *c) { (void)f; memset(c, 1, sizeof *c); return S_OK; }
static HRESULT WINAPI fl_stop(IBaseFilter *f) { hold((Filter *)f, AT_STOP); ((Filter *)f)->state = State_Stopped; return S_OK; }
static HRESULT WINAPI fl_pause(IBaseFilter *f) { hold((Filter *)f, AT_PAUSE); ((Filter *)f)->state = State_Paused; return S_OK; }
static HRESULT WINAPI fl_run(IBaseFilter *f, REFERENCE_TIME t) { (void)t; ((Filter *)f)->state = State_Running; return S_OK; }
static HRESULT WINAPI fl_state(IBaseFilter *f, DWORD ms, FILTER_STATE *st) { (void)ms; *st = ((Filter *)f)->state; return S_OK; }
static HRESULT WINAPI fl_setclock(IBaseFilter *f, IReferenceClock *c) { (void)c; hold((Filter *)f, AT_CLOCK); return S_OK; }
static HRESULT WINAPI fl_getclock(IBaseFilter *f, IReferenceClock **c) { (void)f; *c = NULL; return S_OK; }
static HRESULT WINAPI ep_next(IEnumPins *e, ULONG n, IPin **p, ULONG *got) { (void)e; (void)n; (void)p; if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI ep_skip(IEnumPins *e, ULONG n) { (void)e; (void)n; return S_FALSE; }
static HRESULT WINAPI ep_reset(IEnumPins *e) { (void)e; return S_OK; }
static HRESULT WINAPI ep_clone(IEnumPins *e, IEnumPins **out) { *out = e; return S_OK; }
static IEnumPinsVtbl g_ep_vtbl = { (void *)no_iface, (void *)one_ref, (void *)one_ref, ep_next, ep_skip, ep_reset, ep_clone };
static IEnumPins g_no_pins = { &g_ep_vtbl };
static HRESULT WINAPI fl_pins(IBaseFilter *f, IEnumPins **e) { (void)f; *e = &g_no_pins; return S_OK; }
static HRESULT WINAPI fl_find(IBaseFilter *f, LPCWSTR id, IPin **p) { (void)f; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI fl_info(IBaseFilter *f, FILTER_INFO *i)
{
    lstrcpyW(i->achName, L"f");
    if ((i->pGraph = ((Filter *)f)->graph)) IFilterGraph_AddRef(i->pGraph);
    return S_OK;
}
static HRESULT WINAPI fl_join(IBaseFilter *f, IFilterGraph *g, LPCWSTR n) { (void)n; ((Filter *)f)->graph = g; return S_OK; }
static HRESULT WINAPI fl_vendor(IBaseFilter *f, LPWSTR *v) { (void)f; (void)v; return E_NOTIMPL; }
static IBaseFilterVtbl g_fl_vtbl = { fl_qi, (void *)one_ref, (void *)one_ref, fl_clsid, fl_stop, fl_pause, fl_run, fl_state,
                                     fl_setclock, fl_getclock, fl_pins, fl_find, fl_info, fl_join, fl_vendor };
static HRESULT WINAPI fs_qi(IMediaSeeking *s, REFIID iid, void **out) { return fl_qi(&OF_SEEK(s)->f, iid, out); }
static HRESULT WINAPI fs_caps(IMediaSeeking *s, DWORD *c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fs_format(IMediaSeeking *s, const GUID *f) { (void)s; return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI fs_get_format(IMediaSeeking *s, GUID *f) { (void)s; *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI fs_length(IMediaSeeking *s, LONGLONG *t) { (void)s; *t = 1000 * SECOND; return S_OK; }
static HRESULT WINAPI fs_pos(IMediaSeeking *s, LONGLONG *t) { *t = OF_SEEK(s)->pos; return S_OK; }
static HRESULT WINAPI fs_convert(IMediaSeeking *s, LONGLONG *to, const GUID *tf, LONGLONG from, const GUID *ff) { (void)s; (void)to; (void)tf; (void)from; (void)ff; return E_NOTIMPL; }
static HRESULT WINAPI fs_set(IMediaSeeking *s, LONGLONG *c, DWORD cf, LONGLONG *e, DWORD ef)
{
    (void)e; (void)ef;
    hold(OF_SEEK(s), AT_SEEK);
    if (cf & AM_SEEKING_PositioningBitsMask) OF_SEEK(s)->pos = *c;
    return S_OK;
}
static HRESULT WINAPI fs_get(IMediaSeeking *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fs_set_rate(IMediaSeeking *s, double r) { (void)s; (void)r; return S_OK; }
static HRESULT WINAPI fs_rate(IMediaSeeking *s, double *r) { (void)s; *r = 1; return S_OK; }
static HRESULT WINAPI fs_preroll(IMediaSeeking *s, LONGLONG *t) { (void)s; *t = 0; return S_OK; }
static IMediaSeekingVtbl g_fs_vtbl = { fs_qi, (void *)one_ref, (void *)one_ref, fs_caps, fs_caps, fs_format, fs_get_format, fs_get_format, fs_format,
                                       fs_format, fs_length, fs_length, fs_pos, fs_convert, fs_set, fs_get, fs_get, fs_set_rate, fs_rate, fs_preroll };

typedef struct { IGraphBuilder *g; IMediaControl *mc; IMediaSeeking *ms; IMediaFilter *mf; Filter f; } Test;
static Test *test_open(void)
{
    Test *t = calloc(1, sizeof *t);   /* (never freed: an ended thread may have left something that points to it) */
    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&t->g) == S_OK, "no filter graph");
    if (!t->g) exit(1);
    IGraphBuilder_QueryInterface(t->g, &IID_IMediaControl, (void **)&t->mc);
    IGraphBuilder_QueryInterface(t->g, &IID_IMediaSeeking, (void **)&t->ms);
    IGraphBuilder_QueryInterface(t->g, &IID_IMediaFilter, (void **)&t->mf);
    t->f.f.lpVtbl = &g_fl_vtbl;
    t->f.seek.lpVtbl = &g_fs_vtbl;
    t->f.in = CreateEventW(NULL, FALSE, FALSE, NULL);
    t->f.go = CreateEventW(NULL, FALSE, FALSE, NULL);
    t->f.go_ms = 5000;
    CHECK(IGraphBuilder_AddFilter(t->g, &t->f.f, L"f") == S_OK, "AddFilter");
    return t;
}
static void test_close(Test *t)
{
    IMediaControl_Stop(t->mc);
    IMediaFilter_Release(t->mf); IMediaSeeking_Release(t->ms); IMediaControl_Release(t->mc);
    IGraphBuilder_Release(t->g);
}
static DWORD WINAPI op_run(void *t) { return (DWORD)IMediaControl_Run(((Test *)t)->mc); }
static DWORD WINAPI op_pause(void *t) { return (DWORD)IMediaControl_Pause(((Test *)t)->mc); }
static DWORD WINAPI op_stop(void *t) { return (DWORD)IMediaControl_Stop(((Test *)t)->mc); }
static DWORD WINAPI op_clock(void *t) { return (DWORD)IMediaFilter_SetSyncSource(((Test *)t)->mf, NULL); }
static DWORD WINAPI op_seek(void *t)
{
    LONGLONG to = 50 * SECOND;
    return (DWORD)IMediaSeeking_SetPositions(((Test *)t)->ms, &to, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning);
}
static HANDLE start(DWORD (WINAPI *op)(void *), void *p) { return CreateThread(NULL, 0, op, p, 0, NULL); }
/* the call on another thread, which stands in the filter's call `at` */
static HANDLE start_held(Test *t, DWORD (WINAPI *op)(void *), LONG at)
{
    InterlockedExchange(&t->f.at, at);
    HANDLE h = start(op, t);
    CHECK(WaitForSingleObject(t->f.in, 3000) == WAIT_OBJECT_0, "the filter's call %ld did not come", at);
    return h;
}
static DWORD finish(HANDLE h, DWORD ms, const char *what)
{
    DWORD r = 1;
    if (WaitForSingleObject(h, ms) != WAIT_OBJECT_0) { CHECK(0, "%s hangs", what); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
    GetExitCodeThread(h, &r);
    CloseHandle(h);
    return r;
}
static void end_thread(HANDLE h) { CHECK(TerminateThread(h, 1) && WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "TerminateThread"); CloseHandle(h); }
static LONGLONG position(Test *t) { LONGLONG p = -1; IMediaSeeking_GetCurrentPosition(t->ms, &p); return p; }

/* ---- */
static volatile LONG g_rounds;
static DWORD WINAPI op_loop(void *t) { for (;; InterlockedIncrement(&g_rounds)) { op_run(t); op_pause(t); } }
static void part_ended(void)
{
    /* under the graph's lock, in the filter's SetSyncSource */
    Test *t = test_open();
    end_thread(start_held(t, op_clock, AT_CLOCK));
    CHECK(finish(start(op_pause, t), 3000, "Pause after a thread was ended in SetSyncSource") == S_OK, "Pause");
    test_close(t);
    /* wherever it is in Run and Pause */
    t = test_open();
    for (int r = 0; r < 60; r++) {
        const LONG n = g_rounds;
        HANDLE h = start(op_loop, t);
        while (g_rounds - n < 5 && WaitForSingleObject(h, 0) == WAIT_TIMEOUT) Sleep(0);
        end_thread(h);
        CHECK(finish(start(op_stop, t), 3000, "Stop after a thread was ended in Run or Pause") == S_OK, "round %d: Stop", r);
    }
    test_close(t);
    /* in the filter's Pause, then in its Stop: the graph still runs, so does its position */
    for (LONG at = AT_PAUSE; at <= AT_STOP; at++) {
        const char *what = at == AT_PAUSE ? "Pause" : "Stop";
        t = test_open();
        CHECK(op_run(t) == S_OK, "Run");
        for (ULONGLONG t0 = GetTickCount64(); position(t) <= 0 && GetTickCount64() - t0 < 2000; ) Sleep(1);
        end_thread(start_held(t, at == AT_PAUSE ? op_pause : op_stop, at));
        const LONGLONG p = position(t);
        Sleep(30);
        CHECK(p > 0 && position(t) > p, "a thread was ended in the filter's %s: the position stands at %lld", what, p);
        const ULONGLONG t0 = GetTickCount64();
        CHECK(finish(start(op_stop, t), 3000, "Stop") == S_OK && GetTickCount64() - t0 < 900, "Stop after a thread was ended in the filter's %s: %d ms", what, (int)(GetTickCount64() - t0));
        test_close(t);
    }
}
static void part_wait(void)
{
    Test *t = test_open();
    HANDLE h = start_held(t, op_pause, AT_PAUSE);   /* until this thread's Stop is over */
    const ULONGLONG t0 = GetTickCount64();
    CHECK(op_stop(t) == S_OK, "Stop");
    const int ms = (int)(GetTickCount64() - t0);
    CHECK(ms >= 900 && ms < 1700, "Stop during a Pause that waits for it: %d ms", ms);
    SetEvent(t->f.go);
    finish(h, 3000, "Pause");
    CHECK(t->f.state == State_Stopped, "the filter is in state %ld after Stop", t->f.state);
    test_close(t);
}
static void part_seek(void)
{
    static const FILTER_STATE from[] = { State_Paused, State_Running };
    for (int i = 0; i < 2; i++) {
        Test *t = test_open();
        CHECK((from[i] == State_Paused ? op_pause(t) : op_run(t)) == S_OK, "Pause or Run");
        HANDLE seek = start_held(t, op_seek, AT_SEEK), stop = start(op_stop, t);
        CHECK(WaitForSingleObject(stop, 100) == WAIT_TIMEOUT, "Stop did not wait for the seek");
        SetEvent(t->f.go);
        CHECK(finish(seek, 3000, "the seek") == S_OK && finish(stop, 3000, "Stop") == S_OK, "seek and Stop");
        const LONGLONG p = position(t);
        CHECK(p >= 50 * SECOND && p < 51 * SECOND && t->f.pos == p, "state %d: Stop during a seek to 500000000: the graph is at %lld, the filter at %lld", (int)from[i], p, t->f.pos);
        CHECK(t->f.state == State_Stopped, "the filter is in state %ld", t->f.state);
        test_close(t);
    }
}
static void part_run(void)
{
    for (int i = 0; i < 2; i++) {
        const LONG want = i ? State_Paused : State_Running;
        Test *t = test_open();
        OAFilterState st = -1;
        CHECK(op_run(t) == S_OK, "Run");
        HANDLE stop = start_held(t, op_stop, AT_STOP), other = start(i ? op_pause : op_run, t);
        CHECK(WaitForSingleObject(other, 100) == WAIT_TIMEOUT, "%s did not wait for the Stop", i ? "Pause" : "Run");
        const ULONGLONG t0 = GetTickCount64();
        IMediaControl_GetState(t->mc, 0, &st);
        CHECK(GetTickCount64() - t0 < 500, "GetState waits for the Stop");
        SetEvent(t->f.go);
        CHECK(finish(stop, 3000, "Stop") == S_OK && finish(other, 3000, "Run or Pause") == S_OK, "Stop and %s", i ? "Pause" : "Run");
        CHECK(IMediaControl_GetState(t->mc, 1000, &st) == S_OK && st == want && t->f.state == want, "after Stop, then %s: graph %ld, filter %ld", i ? "Pause" : "Run", st, t->f.state);
        test_close(t);
    }
    /* the filter's Stop waits for a thread that calls Run on the paused graph */
    Test *t = test_open();
    CHECK(op_pause(t) == S_OK, "Pause");
    HANDLE stop = start_held(t, op_stop, AT_STOP);
    const ULONGLONG t0 = GetTickCount64();
    op_run(t);
    const int ms = (int)(GetTickCount64() - t0);
    CHECK(ms < 1700, "Run while Stop waits for its thread: %d ms", ms);
    CHECK(t->f.state != State_Running, "a filter was started in the middle of a Stop");
    SetEvent(t->f.go);
    CHECK(finish(stop, 3000, "Stop") == S_OK && t->f.state == State_Stopped, "the filter is in state %ld after Stop", t->f.state);
    test_close(t);
}

/* ---- the sound device */
typedef struct { IPropertyBag b; const WCHAR *name; VARIANT v; int reads; } Bag;
static HRESULT WINAPI pb_read(IPropertyBag *b, LPCOLESTR n, VARIANT *v, IErrorLog *l) { Bag *m = (Bag *)b; (void)l; m->reads++; return lstrcmpW(n, m->name) ? E_INVALIDARG : VariantCopy(v, &m->v); }
static HRESULT WINAPI pb_write(IPropertyBag *b, LPCOLESTR n, VARIANT *v) { Bag *m = (Bag *)b; return lstrcmpW(n, m->name) ? E_INVALIDARG : VariantCopy(&m->v, v); }
static IPropertyBagVtbl g_pb_vtbl = { (void *)no_iface, (void *)one_ref, (void *)one_ref, pb_read, pb_write };
static HRESULT WINAPI pin_dir(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI pin_ok(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI pin_info(IPin *p, PIN_INFO *i) { (void)p; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static IPinVtbl g_pin_vtbl = { .QueryInterface = (void *)no_iface, .AddRef = (void *)one_ref, .Release = (void *)one_ref, .Disconnect = pin_ok,
                               .QueryPinInfo = pin_info, .QueryDirection = pin_dir, .EndOfStream = pin_ok, .BeginFlush = pin_ok, .EndFlush = pin_ok };
static IPin g_pin = { &g_pin_vtbl };
/* the renderer opens its device when its pin is connected */
static HRESULT open_device(IBaseFilter *f)
{
    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    AM_MEDIA_TYPE mt = { .majortype = MEDIATYPE_Audio, .subtype = MEDIASUBTYPE_PCM, .bFixedSizeSamples = TRUE, .lSampleSize = 4,
                         .formattype = FORMAT_WaveFormatEx, .cbFormat = sizeof wf, .pbFormat = (BYTE *)&wf };
    IEnumPins *e = NULL; IPin *in = NULL;
    HRESULT hr = E_FAIL;
    if (IBaseFilter_EnumPins(f, &e) == S_OK && IEnumPins_Next(e, 1, &in, NULL) == S_OK) {
        hr = IPin_ReceiveConnection(in, &g_pin, &mt);
        if (hr == S_OK) IPin_Disconnect(in);
        IPin_Release(in);
    }
    if (e) IEnumPins_Release(e);
    return hr;
}
static HRESULT connect_with(const CLSID *c, Bag *bag, Bag *saved)
{
    IBaseFilter *f = NULL; IPersistPropertyBag *p = NULL;
    HRESULT hr = CoCreateInstance(c, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    CHECK(hr == S_OK, "no renderer: %#lx", hr);
    if (hr) return hr;
    hr = IBaseFilter_QueryInterface(f, &IID_IPersistPropertyBag, (void **)&p);
    CHECK(hr == S_OK, "no IPersistPropertyBag: %#lx", hr);
    if (p) {
        CHECK(IPersistPropertyBag_InitNew(p) == S_OK && IPersistPropertyBag_Load(p, &bag->b, NULL) == S_OK && bag->reads, "Load");
        CHECK(IPersistPropertyBag_Save(p, &saved->b, TRUE, TRUE) == S_OK, "Save");
        IPersistPropertyBag_Release(p);
        hr = open_device(f);
    }
    IBaseFilter_Release(f);
    return hr;
}
static IMoniker *stored(IMoniker *m)
{
    IStream *s = NULL; IMoniker *back = NULL; ULARGE_INTEGER max = {{0}}, at = {{0}}; const LARGE_INTEGER zero = {{0}}; DWORD end = 0x12345678, got = 0;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    CHECK(IMoniker_Save(m, s, TRUE) == S_OK && IMoniker_GetSizeMax(m, &max) == S_OK, "Save of the moniker");
    IStream_Seek(s, zero, STREAM_SEEK_CUR, &at);
    CHECK(at.QuadPart > 0 && at.QuadPart <= max.QuadPart, "Save wrote %lu bytes, GetSizeMax says %lu", (unsigned long)at.QuadPart, (unsigned long)max.QuadPart);
    IStream_Write(s, &end, 4, NULL);
    IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
    CHECK(IMoniker_Load(m, s) == S_OK, "Load of a moniker that has a name");   /* (reads nothing: the next Load starts here) */
    CLSID c;
    CHECK(IMoniker_GetClassID(m, &c) == S_OK && CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&back) == S_OK, "no empty moniker");
    if (back) CHECK(IMoniker_Load(back, s) == S_OK, "Load of the moniker");
    end = 0;
    IStream_Read(s, &end, 4, &got);
    CHECK(end == 0x12345678, "Load left the stream at another place: %#lx", end);
    IStream_Release(s);
    return back;
}
static void part_sound(void)
{
    static const WCHAR none[] = L"{12345678-9ABC-4DEF-8123-456789ABCDEF}", null_guid[] = L"{00000000-0000-0000-0000-000000000000}";
    Bag bag = { { &g_pb_vtbl }, L"DSGuid" }, saved = { { &g_pb_vtbl }, L"DSGuid" };
    HRESULT hr;
    /* a device that does not exist is not replaced by the default one */
    V_VT(&bag.v) = VT_BSTR; V_BSTR(&bag.v) = SysAllocString(null_guid);
    hr = connect_with(&CLSID_DSoundRender, &bag, &saved);
    CHECK(hr == S_OK, "the default DirectSound device: %#lx", hr);
    V_BSTR(&bag.v) = SysAllocString(none);
    hr = connect_with(&CLSID_DSoundRender, &bag, &saved);
    CHECK(FAILED(hr), "a DirectSound device that is not there: %#lx", hr);
    CHECK(V_VT(&saved.v) == VT_BSTR && !lstrcmpiW(V_BSTR(&saved.v), none), "Save gives another DSGuid");
    /* no bag, or one with something that is no device: S_OK, and the device stays */
    IPersistPropertyBag *pp = NULL;
    CHECK(CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistPropertyBag, (void **)&pp) == S_OK, "no IPersistPropertyBag");
    if (pp) {
        CHECK(IPersistPropertyBag_Load(pp, &bag.b, NULL) == S_OK && IPersistPropertyBag_Load(pp, NULL, NULL) == S_OK && IPersistPropertyBag_Save(pp, NULL, TRUE, TRUE) == S_OK, "Load and Save without a bag");
        V_BSTR(&bag.v) = SysAllocString(L"no device");
        CHECK(IPersistPropertyBag_Load(pp, &bag.b, NULL) == S_OK, "Load of a DSGuid that is no GUID");
        V_VT(&bag.v) = VT_I4;
        CHECK(IPersistPropertyBag_Load(pp, &bag.b, NULL) == S_OK, "Load of a DSGuid that is a number");
        VariantClear(&saved.v);
        CHECK(IPersistPropertyBag_Save(pp, &saved.b, TRUE, TRUE) == S_OK && V_VT(&saved.v) == VT_BSTR && !lstrcmpiW(V_BSTR(&saved.v), none), "the device did not stay");
        IPersistPropertyBag_Release(pp);
    }
    bag.name = saved.name = L"WaveOutId";
    V_VT(&bag.v) = VT_I4; V_I4(&bag.v) = -1;
    hr = connect_with(&CLSID_AudioRender, &bag, &saved);
    CHECK(hr == S_OK, "the default wave device: %#lx", hr);
    V_I4(&bag.v) = 77;
    hr = connect_with(&CLSID_AudioRender, &bag, &saved);
    CHECK(FAILED(hr), "wave device 77: %#lx", hr);
    CHECK(V_VT(&saved.v) == VT_I4 && V_I4(&saved.v) == 77, "Save gives another WaveOutId");

    /* the list a program shows its user */
    ICreateDevEnum *de = NULL; IEnumMoniker *em = NULL; IMoniker *m = NULL;
    WCHAR names[32][160]; int n = 0, wave = 0, ds = 0;
    CoCreateInstance(&CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de);
    CHECK(de && ICreateDevEnum_CreateClassEnumerator(de, &CLSID_AudioRendererCategory, &em, 0) == S_OK, "no list of sound devices");
    while (em && n < 32 && IEnumMoniker_Next(em, 1, &m, NULL) == S_OK) {
        IPropertyBag *b = NULL; IBaseFilter *f = NULL; IPersistPropertyBag *p = NULL; LPOLESTR dn = NULL, dn2 = NULL;
        VARIANT v;
        IMoniker_GetDisplayName(m, NULL, NULL, &dn);
        lstrcpynW(names[n], dn ? dn : L"", 160);
        CoTaskMemFree(dn);
        for (int i = 0; i < n; i++) CHECK(lstrcmpiW(names[i], names[n]), "two devices with the name %ls", names[n]);
        IMoniker *back = stored(m);
        if (back && IMoniker_GetDisplayName(back, NULL, NULL, &dn2) == S_OK) CHECK(!lstrcmpW(dn2, names[n]), "%ls came back as %ls", names[n], dn2);
        CoTaskMemFree(dn2);
        /* the stored device's filter has the device */
        CHECK(back && IMoniker_BindToStorage(back, NULL, NULL, &IID_IPropertyBag, (void **)&b) == S_OK && IMoniker_BindToObject(back, NULL, NULL, &IID_IBaseFilter, (void **)&f) == S_OK, "%ls: no filter", names[n]);
        if (b && f && IBaseFilter_QueryInterface(f, &IID_IPersistPropertyBag, (void **)&p) == S_OK) {
            for (int k = 0; k < 2; k++) {
                saved.name = k ? L"DSGuid" : L"WaveOutId";
                VariantClear(&saved.v); VariantInit(&v);
                if (IPropertyBag_Read(b, saved.name, &v, NULL) == S_OK && IPersistPropertyBag_Save(p, &saved.b, TRUE, TRUE) == S_OK) {
                    CHECK(V_VT(&saved.v) == V_VT(&v) && (k ? !lstrcmpiW(V_BSTR(&v), V_BSTR(&saved.v)) : V_I4(&v) == V_I4(&saved.v)), "%ls: the filter has another device", names[n]);
                    if (k) ds++; else wave += V_I4(&v) >= 0;
                }
                VariantClear(&v);
            }
            IPersistPropertyBag_Release(p);
            hr = open_device(f);
            CHECK(hr == S_OK, "%ls: %#lx", names[n], hr);
        }
        if (f) IBaseFilter_Release(f);
        if (b) IPropertyBag_Release(b);
        if (back) IMoniker_Release(back);
        IMoniker_Release(m);
        n++;
    }
    CHECK(waveOutGetNumDevs() == 0 || (wave && ds), "%u wave devices, but %d and %d (DirectSound) in the list", waveOutGetNumDevs(), wave, ds);
    if (em) IEnumMoniker_Release(em);
    if (de) ICreateDevEnum_Release(de);
}

/* ---- IOverlay */
DEFINE_GUID(T_CLSID_VideoRenderer, 0x70e102b0, 0x5556, 0x11ce, 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
static ULONG WINAPI on_ref(IOverlayNotify *n) { (void)n; return 1; }
static HRESULT WINAPI on_any(IOverlayNotify *n) { (void)n; return S_OK; }
static IOverlayNotifyVtbl g_on_vtbl = { (void *)no_iface, on_ref, on_ref, (void *)on_any, (void *)on_any, (void *)on_any, (void *)on_any };
static IOverlay *overlay_of(const CLSID *c, IBaseFilter **f)
{
    IEnumPins *e = NULL; IPin *in = NULL; IOverlay *o = NULL;
    CHECK(CoCreateInstance(c, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)f) == S_OK, "no video renderer");
    if (*f && IBaseFilter_EnumPins(*f, &e) == S_OK && IEnumPins_Next(e, 1, &in, NULL) == S_OK) { IPin_QueryInterface(in, &IID_IOverlay, (void **)&o); IPin_Release(in); }
    if (e) IEnumPins_Release(e);
    CHECK(o != NULL, "no IOverlay");
    return o;
}
#define HR(call, want) do { const HRESULT hr_ = (call); CHECK(hr_ == (HRESULT)(want), "%s: %#lx, Windows %#lx", #call, hr_, (unsigned long)(want)); } while (0)
static BOOL key_is(const COLORKEY *k, DWORD type) { return k->KeyType == type && !k->PaletteIndex && k->LowColorValue == 0x100010 && k->HighColorValue == 0x100010; }
static void part_overlay(void)
{
    IBaseFilter *f = NULL;
    IOverlayNotify notify = { &g_on_vtbl };
    COLORKEY k = { 0 };
    IOverlay *o = overlay_of(&T_CLSID_VideoRenderer, &f);
    if (o) {
        HR(IOverlay_GetDefaultColorKey(o, &k), S_OK);
        CHECK(key_is(&k, CK_INDEX | CK_RGB), "the default key: type %lu, %lu, %#lx, %#lx", k.KeyType, k.PaletteIndex, k.LowColorValue, k.HighColorValue);
        HR(IOverlay_GetColorKey(o, &k), VFW_E_NO_COLOR_KEY_SET);
        CHECK(key_is(&k, CK_NOCOLORKEY), "no key set: type %lu, %lu, %#lx, %#lx", k.KeyType, k.PaletteIndex, k.LowColorValue, k.HighColorValue);
        k.KeyType = CK_RGB;
        HR(IOverlay_SetColorKey(o, &k), VFW_E_NOT_CONNECTED);
        HR(IOverlay_GetColorKey(o, &k), VFW_E_NO_COLOR_KEY_SET);
        static const DWORD interests[] = { ADVISE_POSITION, ADVISE_CLIPPING, ADVISE_PALETTE };
        for (int i = 0; i < 3; i++) {
            HR(IOverlay_Advise(o, &notify, interests[i]), S_OK);
            HR(IOverlay_Advise(o, &notify, interests[i]), VFW_E_ADVISE_ALREADY_SET);
            HR(IOverlay_Unadvise(o), S_OK);
            HR(IOverlay_Unadvise(o), VFW_E_NO_ADVISE_SET);
        }
        HR(IOverlay_Advise(o, &notify, 0), E_INVALIDARG);
        HR(IOverlay_Unadvise(o), VFW_E_NO_ADVISE_SET);
        IOverlay_Release(o);
    }
    if (f) IBaseFilter_Release(f);
    f = NULL;
    o = overlay_of(&CLSID_VideoRendererDefault, &f);
    if (o) {
        RECT a, b; HWND w = NULL; DWORD n = 0; PALETTEENTRY pe = { 0 }, *pp = NULL; RGNDATA *rgn = NULL;
        HR(IOverlay_GetDefaultColorKey(o, &k), E_NOTIMPL);
        HR(IOverlay_GetColorKey(o, &k), E_NOTIMPL);
        HR(IOverlay_SetColorKey(o, &k), E_NOTIMPL);
        HR(IOverlay_Unadvise(o), E_NOTIMPL);
        HR(IOverlay_Advise(o, &notify, ADVISE_COLORKEY), E_NOTIMPL);
        HR(IOverlay_Advise(o, &notify, 0), E_NOTIMPL);
        HR(IOverlay_SetPalette(o, 1, &pe), E_NOTIMPL);
        HR(IOverlay_GetPalette(o, &n, &pp), E_NOTIMPL);
        HR(IOverlay_GetWindowHandle(o, &w), S_OK);
        HR(IOverlay_GetVideoPosition(o, &a, &b), E_NOTIMPL);
        HR(IOverlay_GetClipList(o, &a, &b, &rgn), E_NOTIMPL);
        IOverlay_Release(o);
    }
    if (f) IBaseFilter_Release(f);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "ended", part_ended }, { "wait", part_wait }, { "seek", part_seek }, { "run", part_run }, { "sound", part_sound }, { "overlay", part_overlay } };
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; i++)
        if (argc > 1 && !strcmp(argv[1], parts[i].name)) {
            const ULONGLONG t0 = GetTickCount64();
            parts[i].fn();
            printf("%s: %d ms\n", parts[i].name, (int)(GetTickCount64() - t0));
            if (!g_fail) printf("GRAPHS %s OK\n", parts[i].name);
            fflush(stdout);
            return g_fail != 0;
        }
    printf("test_graphs_1440.exe ended|wait|seek|run|sound|overlay\n");
    return 2;
}
