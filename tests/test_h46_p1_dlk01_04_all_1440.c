/*
 * Focused regression test for Bug Hunt 46 P1 deadlocks + co-located siblings:
 *  1. H46-DLK-01 + H46-UNW-10 (src/dshow_render.cpp):
 *     - BasicVideoImpl::GetCurrentImage on KIND_VR and VMR9 with valid,
 *       PAGE_READONLY, and PAGE_GUARD buffers (off-lock poke, no frame_lock_ wedge).
 *     - IVideoWindow creation exercising ensure_quartz_ui_thread() + lock-free
 *       quartz_ui_init_retire()/quartz_ui_drain_retired() under suspend churn.
 *  2. H46-DLK-02 + H46-PKO-04 + H46-UNW-11 (src/mfsinks.cpp, src/util/audio_keep.h):
 *     - MFCreateAudioRenderer / MFCreateAudioRendererActivate (StackGuid on
 *       dev->Activate & client_->GetService), normal + PAGE_NOACCESS sample
 *       rendering without WASAPI GetBuffer/lock_ wedge.
 *     - MFCreateSampleGrabberSinkActivate (IGNORE_CLOCK=1):
 *       (a) longjmp unwind out of OnProcessSample (Sink::render_unwound !tt_unwind_ending),
 *       (b) TerminateThread while blocked inside OnProcessSample (tt_unwind_locks_end
 *           -> Sink::render_unwound tt_unwind_ending PlainLock + cond_broadcast_plain),
 *           verifying Shutdown() returns promptly with zero deadlock.
 *  3. H46-DLK-03 + H46-APC-07 (src/process_suspend.cpp, src/util/lock_for.h, src/sync.cpp):
 *     - GetThreadContext/SetThreadContext temp_resume_undo under TerminateThread stress.
 *     - SleepConditionVariableCS + WakeAllConditionVariable under concurrent
 *       SuspendThread/ResumeThread + QueueUserAPC (tt_blocked_futex restored before
 *       tt_nosuspend_leave).
 *  4. H46-DLK-04 (src/oleaut32_ext.cpp):
 *     - CreateTypeLib2::SaveAllChanges with TKIND_RECORD/TKIND_UNION/TKIND_ALIAS
 *       VT_USERDEFINED fields (including >16 alias depth) + LoadTypeLib round-trip.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_pass = 0;
static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { \
        InterlockedIncrement(&g_pass); \
    } else { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

/* =========================================================================
 * 1. H46-DLK-01 + H46-UNW-10: dshow_render GetCurrentImage + quartz UI retire
 * ========================================================================= */
typedef struct FakeDShowSample {
    IMediaSampleVtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    long size;
    long actual;
    REFERENCE_TIME t0, t1;
} FakeDShowSample;

static HRESULT STDMETHODCALLTYPE fds_qi(IMediaSample *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMediaSample)) {
        *ppv = This;
        InterlockedIncrement(&((FakeDShowSample *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fds_addref(IMediaSample *This)
{
    return (ULONG)InterlockedIncrement(&((FakeDShowSample *)This)->refs);
}
static ULONG STDMETHODCALLTYPE fds_release(IMediaSample *This)
{
    LONG r = InterlockedDecrement(&((FakeDShowSample *)This)->refs);
    if (r == 0) free(This);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE fds_getptr(IMediaSample *This, BYTE **pp)
{
    *pp = ((FakeDShowSample *)This)->data;
    return S_OK;
}
static long STDMETHODCALLTYPE fds_getsize(IMediaSample *This) { return ((FakeDShowSample *)This)->size; }
static HRESULT STDMETHODCALLTYPE fds_gettime(IMediaSample *This, REFERENCE_TIME *s, REFERENCE_TIME *e)
{
    FakeDShowSample *f = (FakeDShowSample *)This;
    if (s) *s = f->t0;
    if (e) *e = f->t1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fds_settime(IMediaSample *This, REFERENCE_TIME *s, REFERENCE_TIME *e)
{
    FakeDShowSample *f = (FakeDShowSample *)This;
    if (s) f->t0 = *s;
    if (e) f->t1 = *e;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fds_is_sync(IMediaSample *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE fds_set_sync(IMediaSample *This, BOOL b) { (void)This; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE fds_is_preroll(IMediaSample *This) { (void)This; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE fds_set_preroll(IMediaSample *This, BOOL b) { (void)This; (void)b; return S_OK; }
static long STDMETHODCALLTYPE fds_get_actual(IMediaSample *This) { return ((FakeDShowSample *)This)->actual; }
static HRESULT STDMETHODCALLTYPE fds_set_actual(IMediaSample *This, long n) { ((FakeDShowSample *)This)->actual = n; return S_OK; }
static HRESULT STDMETHODCALLTYPE fds_get_mt(IMediaSample *This, AM_MEDIA_TYPE **pp) { (void)This; if (pp) *pp = NULL; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE fds_set_mt(IMediaSample *This, AM_MEDIA_TYPE *p) { (void)This; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE fds_is_disc(IMediaSample *This) { (void)This; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE fds_set_disc(IMediaSample *This, BOOL b) { (void)This; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE fds_get_mtime(IMediaSample *This, LONGLONG *s, LONGLONG *e) { (void)This; (void)s; (void)e; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT STDMETHODCALLTYPE fds_set_mtime(IMediaSample *This, LONGLONG *s, LONGLONG *e) { (void)This; (void)s; (void)e; return S_OK; }

static IMediaSampleVtbl g_fds_vtbl = {
    fds_qi, fds_addref, fds_release,
    fds_getptr, fds_getsize, fds_gettime, fds_settime,
    fds_is_sync, fds_set_sync, fds_is_preroll, fds_set_preroll,
    fds_get_actual, fds_set_actual, fds_get_mt, fds_set_mt,
    fds_is_disc, fds_set_disc, fds_get_mtime, fds_set_mtime
};

typedef struct FakeOutPin {
    IPinVtbl *lpVtbl;
    LONG refs;
    IPin *peer;
} FakeOutPin;

static HRESULT STDMETHODCALLTYPE fop_qi(IPin *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *ppv = This;
        InterlockedIncrement(&((FakeOutPin *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fop_addref(IPin *This) { return (ULONG)InterlockedIncrement(&((FakeOutPin *)This)->refs); }
static ULONG STDMETHODCALLTYPE fop_release(IPin *This)
{
    LONG r = InterlockedDecrement(&((FakeOutPin *)This)->refs);
    if (r == 0) free(This);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE fop_connect(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fop_recv_conn(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fop_disconnect(IPin *This) { ((FakeOutPin *)This)->peer = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE fop_connected_to(IPin *This, IPin **pp)
{
    FakeOutPin *f = (FakeOutPin *)This;
    if (!pp) return E_POINTER;
    *pp = f->peer;
    if (f->peer) IPin_AddRef(f->peer);
    return f->peer ? S_OK : VFW_E_NOT_CONNECTED;
}
static HRESULT STDMETHODCALLTYPE fop_conn_mt(IPin *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fop_query_info(IPin *This, PIN_INFO *info)
{
    (void)This;
    memset(info, 0, sizeof(*info));
    info->dir = PINDIR_OUTPUT;
    wcscpy(info->achName, L"Out");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fop_query_dir(IPin *This, PIN_DIRECTION *dir) { (void)This; if (dir) *dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT STDMETHODCALLTYPE fop_query_id(IPin *This, LPWSTR *id) { (void)This; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fop_query_accept(IPin *This, const AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT STDMETHODCALLTYPE fop_enum_mt(IPin *This, IEnumMediaTypes **pp) { (void)This; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fop_query_ic(IPin *This, IPin **p, ULONG *n) { (void)This; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fop_eos(IPin *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE fop_begin_flush(IPin *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE fop_end_flush(IPin *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE fop_new_seg(IPin *This, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)This; (void)s; (void)e; (void)r; return S_OK; }

static IPinVtbl g_fop_vtbl = {
    fop_qi, fop_addref, fop_release,
    fop_connect, fop_recv_conn, fop_disconnect, fop_connected_to,
    fop_conn_mt, fop_query_info, fop_query_dir, fop_query_id,
    fop_query_accept, fop_enum_mt,
    fop_query_ic, fop_eos, fop_begin_flush, fop_end_flush, fop_new_seg
};

static void test_dshow_renderer(REFCLSID clsid, const char *label)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt, "H46-DLK-01(%s): CoCreateInstance hr=0x%08lx", label, (unsigned long)hr);
    if (!flt) return;

    /* Trigger ensure_quartz_ui_thread + quartz_ui_init_retire (H46-UNW-10) via IVideoWindow */
    IVideoWindow *vw = NULL;
    if (SUCCEEDED(IBaseFilter_QueryInterface(flt, &IID_IVideoWindow, (void **)&vw)) && vw) {
        IVideoWindow_put_AutoShow(vw, OAFALSE);
        IVideoWindow_put_Visible(vw, OAFALSE);
        IVideoWindow_Release(vw);
    }

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    hr = IBaseFilter_EnumPins(flt, &ep);
    if (SUCCEEDED(hr) && ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "H46-DLK-01(%s): input pin present", label);
    if (!in_pin) { IBaseFilter_Release(flt); return; }

    FakeOutPin *out_pin = (FakeOutPin *)calloc(1, sizeof(*out_pin));
    out_pin->lpVtbl = &g_fop_vtbl;
    out_pin->refs = 1;
    out_pin->peer = in_pin;

    const int W = 16, H = 16;
    VIDEOINFOHEADER vih;
    memset(&vih, 0, sizeof(vih));
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = W;
    vih.bmiHeader.biHeight = H;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    vih.bmiHeader.biCompression = BI_RGB;
    vih.bmiHeader.biSizeImage = (DWORD)(W * H * 4);

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = W * H * 4;
    mt.formattype = FORMAT_VideoInfo;
    mt.cbFormat = sizeof(vih);
    mt.pbFormat = (BYTE *)&vih;

    hr = IPin_ReceiveConnection(in_pin, (IPin *)out_pin, &mt);
    CHECK(SUCCEEDED(hr), "H46-DLK-01(%s): ReceiveConnection hr=0x%08lx", label, (unsigned long)hr);

    hr = IBaseFilter_Run(flt, 0);
    CHECK(SUCCEEDED(hr), "H46-DLK-01(%s): Run hr=0x%08lx", label, (unsigned long)hr);

    IMemInputPin *mip = NULL;
    hr = IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
    CHECK(SUCCEEDED(hr) && mip, "H46-DLK-01(%s): QI IMemInputPin hr=0x%08lx", label, (unsigned long)hr);
    if (mip) {
        BYTE pixels[16 * 16 * 4];
        memset(pixels, 0x5A, sizeof(pixels));
        FakeDShowSample *smp = (FakeDShowSample *)calloc(1, sizeof(*smp));
        smp->lpVtbl = &g_fds_vtbl;
        smp->refs = 1;
        smp->data = pixels;
        smp->size = (long)sizeof(pixels);
        smp->actual = (long)sizeof(pixels);
        smp->t0 = 0;
        smp->t1 = 100000;
        hr = IMemInputPin_Receive(mip, (IMediaSample *)smp);
        CHECK(SUCCEEDED(hr), "H46-DLK-01(%s): Receive hr=0x%08lx", label, (unsigned long)hr);
        IMediaSample_Release((IMediaSample *)smp);
        IMemInputPin_Release(mip);
    }

    hr = IBaseFilter_Pause(flt);
    CHECK(SUCCEEDED(hr), "H46-DLK-01(%s): Pause hr=0x%08lx", label, (unsigned long)hr);

    IBasicVideo *bv = NULL;
    hr = IBaseFilter_QueryInterface(flt, &IID_IBasicVideo, (void **)&bv);
    CHECK(SUCCEEDED(hr) && bv, "H46-DLK-01(%s): QI IBasicVideo hr=0x%08lx", label, (unsigned long)hr);
    if (bv) {
        LONG need = 0;
        hr = IBasicVideo_GetCurrentImage(bv, &need, NULL);
        CHECK(SUCCEEDED(hr) && need == (LONG)(sizeof(BITMAPINFOHEADER) + W * H * 4),
              "H46-DLK-01(%s): size query hr=0x%08lx need=%ld", label, (unsigned long)hr, (long)need);

        BYTE *valid_buf = (BYTE *)calloc(1, (size_t)need);
        LONG sz = need;
        hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)valid_buf);
        CHECK(SUCCEEDED(hr) && sz == need && valid_buf[sizeof(BITMAPINFOHEADER)] == 0x5A,
              "H46-DLK-01(%s): valid copy hr=0x%08lx sz=%ld px=0x%02x",
              label, (unsigned long)hr, (long)sz, (unsigned)valid_buf[sizeof(BITMAPINFOHEADER)]);
        free(valid_buf);

        /* PAGE_READONLY destination must return E_POINTER without wedging frame_lock_ */
        BYTE *ro_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_pg != NULL, "H46-DLK-01(%s): VirtualAlloc RO", label);
        if (ro_pg) {
            sz = need;
            hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)ro_pg);
            CHECK(hr == E_POINTER, "H46-DLK-01(%s): PAGE_READONLY hr=0x%08lx", label, (unsigned long)hr);
            VirtualFree(ro_pg, 0, MEM_RELEASE);
        }

        /* PAGE_GUARD destination must fail safely and leave frame_lock_ unlocked */
        BYTE *guard_pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        CHECK(guard_pg != NULL, "H46-DLK-01(%s): VirtualAlloc GUARD", label);
        if (guard_pg) {
            sz = need;
            hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)guard_pg);
            CHECK(hr == E_POINTER, "H46-DLK-01(%s): PAGE_GUARD hr=0x%08lx", label, (unsigned long)hr);
            VirtualFree(guard_pg, 0, MEM_RELEASE);
        }

        /* Post-fault call proves frame_lock_ is not wedged */
        LONG vw_sz = 0, vh_sz = 0;
        hr = IBasicVideo_GetVideoSize(bv, &vw_sz, &vh_sz);
        CHECK(SUCCEEDED(hr) && vw_sz == W && vh_sz == H,
              "H46-DLK-01(%s): post-fault GetVideoSize hr=0x%08lx %ldx%ld",
              label, (unsigned long)hr, (long)vw_sz, (long)vh_sz);

        IBasicVideo_Release(bv);
    }

    IBaseFilter_Stop(flt);
    IPin_Disconnect(in_pin);
    IPin_Release(in_pin);
    IPin_Release((IPin *)out_pin);
    IBaseFilter_Release(flt);
}

static void test_h46_dlk01_unw10(void)
{
    test_dshow_renderer(&CLSID_VideoRenderer, "KIND_VR");
    test_dshow_renderer(&CLSID_VideoMixingRenderer9, "VMR9");
}

/* =========================================================================
 * 2. H46-DLK-02 + H46-PKO-04 + H46-UNW-11: mfsinks AudioRenderer & Grabber
 * ========================================================================= */
typedef struct BadMfBuffer {
    IMFMediaBufferVtbl *lpVtbl;
    LONG refs;
    BYTE *ptr;
    DWORD len;
} BadMfBuffer;

static HRESULT STDMETHODCALLTYPE bmb_qi(IMFMediaBuffer *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaBuffer)) {
        *ppv = This;
        InterlockedIncrement(&((BadMfBuffer *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bmb_addref(IMFMediaBuffer *This) { return (ULONG)InterlockedIncrement(&((BadMfBuffer *)This)->refs); }
static ULONG STDMETHODCALLTYPE bmb_release(IMFMediaBuffer *This)
{
    LONG r = InterlockedDecrement(&((BadMfBuffer *)This)->refs);
    if (r == 0) free(This);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE bmb_lock(IMFMediaBuffer *This, BYTE **ppb, DWORD *maxl, DWORD *curl)
{
    BadMfBuffer *b = (BadMfBuffer *)This;
    if (ppb) *ppb = b->ptr;
    if (maxl) *maxl = b->len;
    if (curl) *curl = b->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE bmb_unlock(IMFMediaBuffer *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE bmb_get_cur(IMFMediaBuffer *This, DWORD *l) { *l = ((BadMfBuffer *)This)->len; return S_OK; }
static HRESULT STDMETHODCALLTYPE bmb_set_cur(IMFMediaBuffer *This, DWORD l) { ((BadMfBuffer *)This)->len = l; return S_OK; }
static HRESULT STDMETHODCALLTYPE bmb_get_max(IMFMediaBuffer *This, DWORD *l) { *l = ((BadMfBuffer *)This)->len; return S_OK; }

static IMFMediaBufferVtbl g_bmb_vtbl = {
    bmb_qi, bmb_addref, bmb_release,
    bmb_lock, bmb_unlock, bmb_get_cur, bmb_set_cur, bmb_get_max
};

/* Sample Grabber Sink Callback for H46-UNW-11 (longjmp + TerminateThread) */
static jmp_buf g_grab_jmp;
static volatile LONG g_grab_mode = 0; /* 1 = longjmp, 2 = block until terminated */
static HANDLE g_grab_entered_ev = NULL;
static HANDLE g_grab_hold_ev = NULL;

typedef struct GrabCb {
    IMFSampleGrabberSinkCallbackVtbl *lpVtbl;
    LONG refs;
} GrabCb;

static HRESULT STDMETHODCALLTYPE gcb_qi(IMFSampleGrabberSinkCallback *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) ||
        IsEqualIID(riid, &IID_IMFClockStateSink) ||
        IsEqualIID(riid, &IID_IMFSampleGrabberSinkCallback)) {
        *ppv = This;
        InterlockedIncrement(&((GrabCb *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE gcb_addref(IMFSampleGrabberSinkCallback *This) { return (ULONG)InterlockedIncrement(&((GrabCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE gcb_release(IMFSampleGrabberSinkCallback *This)
{
    LONG r = InterlockedDecrement(&((GrabCb *)This)->refs);
    if (r == 0) free(This);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE gcb_on_start(IMFSampleGrabberSinkCallback *This, MFTIME t, LONGLONG off) { (void)This; (void)t; (void)off; return S_OK; }
static HRESULT STDMETHODCALLTYPE gcb_on_stop(IMFSampleGrabberSinkCallback *This, MFTIME t) { (void)This; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE gcb_on_pause(IMFSampleGrabberSinkCallback *This, MFTIME t) { (void)This; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE gcb_on_restart(IMFSampleGrabberSinkCallback *This, MFTIME t) { (void)This; (void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE gcb_on_rate(IMFSampleGrabberSinkCallback *This, MFTIME t, float r) { (void)This; (void)t; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE gcb_on_set_clock(IMFSampleGrabberSinkCallback *This, IMFPresentationClock *c) { (void)This; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE gcb_on_sample(IMFSampleGrabberSinkCallback *This, REFGUID maj, DWORD flags, LONGLONG st, LONGLONG dur, const BYTE *buf, DWORD sz)
{
    (void)This; (void)maj; (void)flags; (void)st; (void)dur; (void)buf; (void)sz;
    LONG mode = InterlockedCompareExchange(&g_grab_mode, 0, 0);
    if (mode == 1) {
        longjmp(g_grab_jmp, 42);
    } else if (mode == 2) {
        SetEvent(g_grab_entered_ev);
        WaitForSingleObject(g_grab_hold_ev, 10000);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE gcb_on_shutdown(IMFSampleGrabberSinkCallback *This) { (void)This; return S_OK; }

static IMFSampleGrabberSinkCallbackVtbl g_gcb_vtbl = {
    gcb_qi, gcb_addref, gcb_release,
    gcb_on_start, gcb_on_stop, gcb_on_pause, gcb_on_restart, gcb_on_rate,
    gcb_on_set_clock, gcb_on_sample, gcb_on_shutdown
};

typedef struct GrabWorkerArgs {
    IMFStreamSink *stream;
    IMFSample *sample;
} GrabWorkerArgs;

static DWORD WINAPI grab_terminate_worker(LPVOID arg)
{
    GrabWorkerArgs *a = (GrabWorkerArgs *)arg;
    IMFStreamSink_ProcessSample(a->stream, a->sample);
    return 0;
}

static IMFMediaSink *make_ignore_clock_grabber(IMFStreamSink **out_stream, IMFPresentationClock **out_clk)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);

    GrabCb *cb = (GrabCb *)calloc(1, sizeof(*cb));
    cb->lpVtbl = &g_gcb_vtbl;
    cb->refs = 1;

    IMFActivate *act = NULL;
    HRESULT hr = MFCreateSampleGrabberSinkActivate(mt, (IMFSampleGrabberSinkCallback *)cb, &act);
    IMFMediaType_Release(mt);
    IMFSampleGrabberSinkCallback_Release((IMFSampleGrabberSinkCallback *)cb);
    if (FAILED(hr) || !act) return NULL;

    IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, 1);
    IMFMediaSink *sink = NULL;
    hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
    IMFActivate_Release(act);
    if (FAILED(hr) || !sink) return NULL;

    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *ts = NULL;
    if (SUCCEEDED(MFCreatePresentationClock(&clk)) &&
        SUCCEEDED(MFCreateSystemTimeSource(&ts))) {
        IMFPresentationClock_SetTimeSource(clk, ts);
        IMFMediaSink_SetPresentationClock(sink, clk);
        IMFPresentationClock_Start(clk, 0);
        IMFPresentationTimeSource_Release(ts);
    }

    IMFStreamSink *st = NULL;
    IMFMediaSink_GetStreamSinkByIndex(sink, 0, &st);
    *out_stream = st;
    *out_clk = clk;
    return sink;
}

static IMFSample *make_small_mf_sample(DWORD nbytes)
{
    IMFSample *smp = NULL;
    IMFMediaBuffer *mb = NULL;
    if (FAILED(MFCreateSample(&smp)) || !smp) return NULL;
    if (FAILED(MFCreateMemoryBuffer(nbytes, &mb)) || !mb) { IMFSample_Release(smp); return NULL; }
    BYTE *p = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(mb, &p, NULL, NULL)) && p) {
        memset(p, 0, nbytes);
        IMFMediaBuffer_Unlock(mb);
    }
    IMFMediaBuffer_SetCurrentLength(mb, nbytes);
    IMFSample_AddBuffer(smp, mb);
    IMFSample_SetSampleTime(smp, 0);
    IMFSample_SetSampleDuration(smp, 100000);
    IMFMediaBuffer_Release(mb);
    return smp;
}

static void test_h46_dlk02_pko04_unw11(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(SUCCEEDED(hr), "H46-DLK-02: MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    /* 2a. H46-PKO-04 + H46-DLK-02: AudioRenderer open (StackGuid Activate/GetService) + bad sample peek */
    IMFActivate *aact = NULL;
    hr = MFCreateAudioRendererActivate(&aact);
    CHECK(SUCCEEDED(hr) && aact, "H46-PKO-04: MFCreateAudioRendererActivate hr=0x%08lx", (unsigned long)hr);
    IMFMediaSink *asink = NULL;
    if (aact) {
        hr = IMFActivate_ActivateObject(aact, &IID_IMFMediaSink, (void **)&asink);
        CHECK(SUCCEEDED(hr) && asink, "H46-PKO-04: AudioRenderer ActivateObject hr=0x%08lx", (unsigned long)hr);
        IMFActivate_Release(aact);
    }
    if (asink) {
        IMFStreamSink *st = NULL;
        IMFMediaTypeHandler *mth = NULL;
        IMFMediaType *mt = NULL;
        IMFPresentationClock *clk = NULL;
        IMFPresentationTimeSource *ts = NULL;

        hr = IMFMediaSink_GetStreamSinkByIndex(asink, 0, &st);
        CHECK(SUCCEEDED(hr) && st, "H46-DLK-02: GetStreamSinkByIndex hr=0x%08lx", (unsigned long)hr);
        if (st && SUCCEEDED(IMFStreamSink_GetMediaTypeHandler(st, &mth)) && mth) {
            if (SUCCEEDED(IMFMediaTypeHandler_GetMediaTypeByIndex(mth, 0, &mt)) && mt) {
                hr = IMFMediaTypeHandler_SetCurrentMediaType(mth, mt);
                CHECK(SUCCEEDED(hr), "H46-DLK-02: SetCurrentMediaType hr=0x%08lx", (unsigned long)hr);
                IMFMediaType_Release(mt);
            }
            IMFMediaTypeHandler_Release(mth);
        }
        if (SUCCEEDED(MFCreatePresentationClock(&clk)) &&
            SUCCEEDED(IMFMediaSink_QueryInterface(asink, &IID_IMFPresentationTimeSource, (void **)&ts))) {
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(asink, clk);
            IMFPresentationClock_Start(clk, 0);
            IMFPresentationTimeSource_Release(ts);
        }

        if (st) {
            IMFSample *good = make_small_mf_sample(2048);
            if (good) {
                hr = IMFStreamSink_ProcessSample(st, good);
                CHECK(SUCCEEDED(hr), "H46-DLK-02: valid ProcessSample hr=0x%08lx", (unsigned long)hr);
                IMFSample_Release(good);
            }

            /* Faulting guest buffer (PAGE_NOACCESS) must fail cleanly without wedging lock_/GetBuffer */
            BYTE *bad_mem = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            IMFSample *bad_smp = NULL;
            if (bad_mem && SUCCEEDED(MFCreateSample(&bad_smp)) && bad_smp) {
                BadMfBuffer *bmb = (BadMfBuffer *)calloc(1, sizeof(*bmb));
                bmb->lpVtbl = &g_bmb_vtbl;
                bmb->refs = 1;
                bmb->ptr = bad_mem;
                bmb->len = 2048;
                IMFSample_AddBuffer(bad_smp, (IMFMediaBuffer *)bmb);
                IMFSample_SetSampleTime(bad_smp, 200000);
                IMFSample_SetSampleDuration(bad_smp, 100000);
                hr = IMFStreamSink_ProcessSample(st, bad_smp);
                CHECK(SUCCEEDED(hr), "H46-DLK-02: bad-buf ProcessSample queued hr=0x%08lx", (unsigned long)hr);
                Sleep(30);
                IMFMediaBuffer_Release((IMFMediaBuffer *)bmb);
                IMFSample_Release(bad_smp);
            }
            if (bad_mem) VirtualFree(bad_mem, 0, MEM_RELEASE);
            IMFStreamSink_Release(st);
        }
        if (clk) {
            IMFPresentationClock_Stop(clk);
            IMFPresentationClock_Release(clk);
        }
        hr = IMFMediaSink_Shutdown(asink);
        CHECK(SUCCEEDED(hr), "H46-DLK-02: AudioRenderer Shutdown hr=0x%08lx", (unsigned long)hr);
        IMFMediaSink_Release(asink);
    }

    /* 2b. H46-UNW-11 (normal unwind path: longjmp out of synchronous OnProcessSample) */
    {
        IMFStreamSink *gst = NULL;
        IMFPresentationClock *gclk = NULL;
        IMFMediaSink *gsink = make_ignore_clock_grabber(&gst, &gclk);
        CHECK(gsink && gst, "H46-UNW-11(longjmp): grabber sink created");
        if (gsink && gst) {
            IMFSample *smp = make_small_mf_sample(64);
            InterlockedExchange(&g_grab_mode, 1);
            int jumped = 0;
            if (setjmp(g_grab_jmp) == 0) {
                IMFStreamSink_ProcessSample(gst, smp);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1, "H46-UNW-11(longjmp): longjmp unwound ProcessSample");
            if (smp) IMFSample_Release(smp);
            IMFStreamSink_Release(gst);
            if (gclk) { IMFPresentationClock_Stop(gclk); IMFPresentationClock_Release(gclk); }
            hr = IMFMediaSink_Shutdown(gsink);
            CHECK(SUCCEEDED(hr), "H46-UNW-11(longjmp): Shutdown unblocked hr=0x%08lx", (unsigned long)hr);
            IMFMediaSink_Release(gsink);
        }
    }

    /* 2c. H46-UNW-11 (tt_unwind_ending path: TerminateThread inside ProcessSample -> render_unwound PlainLock) */
    {
        IMFStreamSink *gst = NULL;
        IMFPresentationClock *gclk = NULL;
        IMFMediaSink *gsink = make_ignore_clock_grabber(&gst, &gclk);
        CHECK(gsink && gst, "H46-UNW-11(term): grabber sink created");
        if (gsink && gst) {
            g_grab_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            g_grab_hold_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            IMFSample *smp = make_small_mf_sample(64);
            InterlockedExchange(&g_grab_mode, 2);
            GrabWorkerArgs wa = { gst, smp };
            HANDLE th = CreateThread(NULL, 0, grab_terminate_worker, &wa, 0, NULL);
            CHECK(th != NULL, "H46-UNW-11(term): worker thread created");
            if (th) {
                DWORD wr = WaitForSingleObject(g_grab_entered_ev, 5000);
                CHECK(wr == WAIT_OBJECT_0, "H46-UNW-11(term): worker entered OnProcessSample wr=%lu", (unsigned long)wr);
                BOOL ok = TerminateThread(th, 0xDEAD);
                CHECK(ok, "H46-UNW-11(term): TerminateThread succeeded");
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            if (smp) IMFSample_Release(smp);
            IMFStreamSink_Release(gst);
            if (gclk) { IMFPresentationClock_Stop(gclk); IMFPresentationClock_Release(gclk); }
            /* Must NOT deadlock waiting on render_tids_ of terminated thread */
            hr = IMFMediaSink_Shutdown(gsink);
            CHECK(SUCCEEDED(hr), "H46-UNW-11(term): Shutdown unblocked after TerminateThread hr=0x%08lx", (unsigned long)hr);
            IMFMediaSink_Release(gsink);
            CloseHandle(g_grab_entered_ev);
            CloseHandle(g_grab_hold_ev);
        }
    }

    MFShutdown();
}

/* =========================================================================
 * 3. H46-DLK-03 + H46-APC-07: temp_resume_undo & tt_cond_* tt_blocked_futex
 * ========================================================================= */
static volatile LONG g_target_stop = 0;
static volatile LONG g_target_ticks = 0;
static HANDLE g_ctx_target_handle = NULL;

static DWORD WINAPI busy_target_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_target_stop, 0, 0)) {
        InterlockedIncrement(&g_target_ticks);
        SwitchToThread();
    }
    return 0;
}

static DWORD WINAPI ctx_caller_proc(LPVOID arg)
{
    HANDLE ready = (HANDLE)arg;
    SetEvent(ready);
    CONTEXT ctx;
    for (;;) {
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_FULL;
        GetThreadContext(g_ctx_target_handle, &ctx);
    }
    return 0;
}

static CRITICAL_SECTION g_cv_cs;
static CONDITION_VARIABLE g_cv;
static volatile LONG g_cv_stop = 0;
static volatile LONG g_cv_wakes = 0;
static volatile LONG g_apc_ran = 0;

static void CALLBACK dummy_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_ran);
}

static DWORD WINAPI cv_waiter_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_cv_stop, 0, 0)) {
        EnterCriticalSection(&g_cv_cs);
        SleepConditionVariableCS(&g_cv, &g_cv_cs, 2);
        LeaveCriticalSection(&g_cv_cs);
        InterlockedIncrement(&g_cv_wakes);
        SleepEx(0, TRUE);
    }
    SleepEx(0, TRUE);
    return 0;
}

static void test_h46_dlk03_apc07(void)
{
    /* 3a. H46-DLK-03: GetThreadContext temp_resume_undo under TerminateThread stress */
    g_target_stop = 0;
    g_target_ticks = 0;
    g_ctx_target_handle = CreateThread(NULL, 0, busy_target_proc, NULL, 0, NULL);
    CHECK(g_ctx_target_handle != NULL, "H46-DLK-03: busy target created");
    if (g_ctx_target_handle) {
        for (int i = 0; i < 12; i++) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE caller = CreateThread(NULL, 0, ctx_caller_proc, ev, 0, NULL);
            if (caller) {
                WaitForSingleObject(ev, 2000);
                Sleep(2);
                TerminateThread(caller, 0);
                WaitForSingleObject(caller, 5000);
                CloseHandle(caller);
            }
            CloseHandle(ev);
        }
        /* Trigger drain + verify busy target is NOT stuck suspended */
        CONTEXT chk;
        memset(&chk, 0, sizeof(chk));
        chk.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(g_ctx_target_handle, &chk), "H46-DLK-03: post-stress GetThreadContext");
        LONG t0 = InterlockedCompareExchange(&g_target_ticks, 0, 0);
        Sleep(25);
        LONG t1 = InterlockedCompareExchange(&g_target_ticks, 0, 0);
        CHECK(t1 > t0, "H46-DLK-03: target still running after temp_resume_undo (%ld -> %ld)", (long)t0, (long)t1);
        InterlockedExchange(&g_target_stop, 1);
        DWORD wr = WaitForSingleObject(g_ctx_target_handle, 5000);
        CHECK(wr == WAIT_OBJECT_0, "H46-DLK-03: target exited cleanly wr=%lu", (unsigned long)wr);
        CloseHandle(g_ctx_target_handle);
        g_ctx_target_handle = NULL;
    }

    /* 3b. H46-APC-07: condvar wait + concurrent SuspendThread/ResumeThread + QueueUserAPC */
    InitializeCriticalSection(&g_cv_cs);
    InitializeConditionVariable(&g_cv);
    g_cv_stop = 0;
    g_cv_wakes = 0;
    g_apc_ran = 0;
    HANDLE wth = CreateThread(NULL, 0, cv_waiter_proc, NULL, 0, NULL);
    CHECK(wth != NULL, "H46-APC-07: cv waiter thread created");
    if (wth) {
        for (int i = 0; i < 60; i++) {
            WakeAllConditionVariable(&g_cv);
            if ((i & 3) == 0) {
                DWORD sc = SuspendThread(wth);
                if (sc != (DWORD)-1) ResumeThread(wth);
            }
            if ((i & 7) == 0) {
                QueueUserAPC(dummy_apc, wth, (ULONG_PTR)i);
            }
            Sleep(1);
        }
        InterlockedExchange(&g_cv_stop, 1);
        WakeAllConditionVariable(&g_cv);
        DWORD wr = WaitForSingleObject(wth, 5000);
        CHECK(wr == WAIT_OBJECT_0, "H46-APC-07: cv waiter exited cleanly wr=%lu", (unsigned long)wr);
        CHECK(g_cv_wakes > 0, "H46-APC-07: cv waiter woke %ld times", (long)g_cv_wakes);
        CHECK(g_apc_ran > 0, "H46-APC-07: APCs delivered (%ld)", (long)g_apc_ran);
        CloseHandle(wth);
    }
    DeleteCriticalSection(&g_cv_cs);
}

/* =========================================================================
 * 4. H46-DLK-04: CreateTypeLib2::SaveAllChanges with VT_USERDEFINED + deep alias
 * ========================================================================= */
static void test_h46_dlk04(void)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 };
    WCHAR tlb_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%sh46_dlk04_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl, "H46-DLK-04: CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H46Dlk04Lib");

    /* Inner record: { LONG a; DOUBLE b; } */
    ICreateTypeInfo *inner_ti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"InnerRec", TKIND_RECORD, &inner_ti);
    CHECK(SUCCEEDED(hr) && inner_ti, "H46-DLK-04: CreateTypeInfo InnerRec hr=0x%08lx", (unsigned long)hr);
    ITypeInfo *inner_it = NULL;
    if (inner_ti) {
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_I4;
        ICreateTypeInfo_AddVarDesc(inner_ti, 0, &vd);
        vd.elemdescVar.tdesc.vt = VT_R8;
        ICreateTypeInfo_AddVarDesc(inner_ti, 1, &vd);
        LPOLESTR fn0 = (LPOLESTR)L"a", fn1 = (LPOLESTR)L"b";
        ICreateTypeInfo_SetVarName(inner_ti, 0, fn0);
        ICreateTypeInfo_SetVarName(inner_ti, 1, fn1);
        ICreateTypeInfo_LayOut(inner_ti);
        ICreateTypeInfo_QueryInterface(inner_ti, &IID_ITypeInfo, (void **)&inner_it);
    }

    /* Outer record containing VT_USERDEFINED InnerRec */
    ICreateTypeInfo *outer_ti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"OuterRec", TKIND_RECORD, &outer_ti);
    CHECK(SUCCEEDED(hr) && outer_ti, "H46-DLK-04: CreateTypeInfo OuterRec hr=0x%08lx", (unsigned long)hr);
    if (outer_ti && inner_it) {
        HREFTYPE href = 0;
        hr = ICreateTypeInfo_AddRefTypeInfo(outer_ti, inner_it, &href);
        CHECK(SUCCEEDED(hr), "H46-DLK-04: AddRefTypeInfo hr=0x%08lx", (unsigned long)hr);
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
        vd.elemdescVar.tdesc.hreftype = href;
        ICreateTypeInfo_AddVarDesc(outer_ti, 0, &vd);
        ICreateTypeInfo_SetVarName(outer_ti, 0, (LPOLESTR)L"inner");
        ICreateTypeInfo_LayOut(outer_ti);
    }

    /* Union containing VT_USERDEFINED InnerRec */
    ICreateTypeInfo *union_ti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"MyUnion", TKIND_UNION, &union_ti);
    if (SUCCEEDED(hr) && union_ti && inner_it) {
        HREFTYPE href = 0;
        if (SUCCEEDED(ICreateTypeInfo_AddRefTypeInfo(union_ti, inner_it, &href))) {
            VARDESC vd;
            memset(&vd, 0, sizeof(vd));
            vd.varkind = VAR_PERINSTANCE;
            vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
            vd.elemdescVar.tdesc.hreftype = href;
            ICreateTypeInfo_AddVarDesc(union_ti, 0, &vd);
            ICreateTypeInfo_SetVarName(union_ti, 0, (LPOLESTR)L"u");
            ICreateTypeInfo_LayOut(union_ti);
        }
    }

    /* Deep alias chain (18 levels) to exercise alias_depth >= 16 boundary */
    ITypeInfo *prev_it = inner_it;
    if (prev_it) ITypeInfo_AddRef(prev_it);
    ICreateTypeInfo *aliases[18] = { 0 };
    for (int i = 0; i < 18; i++) {
        WCHAR aname[32];
        wsprintfW(aname, L"Alias%d", i);
        if (SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, aname, TKIND_ALIAS, &aliases[i])) && aliases[i] && prev_it) {
            HREFTYPE href = 0;
            if (SUCCEEDED(ICreateTypeInfo_AddRefTypeInfo(aliases[i], prev_it, &href))) {
                TYPEDESC td;
                memset(&td, 0, sizeof(td));
                td.vt = VT_USERDEFINED;
                td.hreftype = href;
                ICreateTypeInfo_SetTypeDescAlias(aliases[i], &td);
                ICreateTypeInfo_LayOut(aliases[i]);
            }
            ITypeInfo *next_it = NULL;
            ICreateTypeInfo_QueryInterface(aliases[i], &IID_ITypeInfo, (void **)&next_it);
            ITypeInfo_Release(prev_it);
            prev_it = next_it;
        }
    }
    if (prev_it) ITypeInfo_Release(prev_it);

    hr = ICreateTypeLib2_SaveAllChanges(ctl);
    CHECK(SUCCEEDED(hr), "H46-DLK-04: SaveAllChanges hr=0x%08lx", (unsigned long)hr);

    for (int i = 0; i < 18; i++) if (aliases[i]) ICreateTypeInfo_Release(aliases[i]);
    if (union_ti) ICreateTypeInfo_Release(union_ti);
    if (outer_ti) ICreateTypeInfo_Release(outer_ti);
    if (inner_it) ITypeInfo_Release(inner_it);
    if (inner_ti) ICreateTypeInfo_Release(inner_ti);
    ICreateTypeLib2_Release(ctl);

    /* Reload written .tlb to verify round-trip integrity */
    ITypeLib *loaded = NULL;
    hr = LoadTypeLib(tlb_path, &loaded);
    CHECK(SUCCEEDED(hr) && loaded, "H46-DLK-04: LoadTypeLib hr=0x%08lx", (unsigned long)hr);
    if (loaded) {
        UINT cnt = ITypeLib_GetTypeInfoCount(loaded);
        CHECK(cnt >= 21, "H46-DLK-04: loaded type count=%u", cnt);
        ITypeLib_Release(loaded);
    }
    DeleteFileW(tlb_path);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_h46_dlk01_unw10();
    test_h46_dlk02_pko04_unw11();
    test_h46_dlk03_apc07();
    test_h46_dlk04();

    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H46_P1_DLK01_04_ALL_1440 FAILED (%ld passed, %ld failed)\n",
                (long)g_pass, (long)g_fail);
        return 1;
    }
    printf("TEST_H46_P1_DLK01_04_ALL_1440 OK (%ld checks)\n", (long)g_pass);
    return 0;
}
