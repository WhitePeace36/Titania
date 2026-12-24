/*
 * Hunt-7 H7-B6-MEDIA-DSHOW-MF regression tests:
 *   dls4  DLS-4:  AudioRenderer::write_ds UnwindLock mismatch & lock_ leak on TerminateThread
 *   dls5  DLS-5:  IMFSinkWriter Flush/worker calling guest IMFSample::GetTotalLength under lock_
 *   dls12 DLS-12: IMFTransform GetOutputAvailableType/Get*CurrentType & IMFSinkWriter::GetStatistics
 *                 guest pointer dereference / TOCTOU under ScopedLock
 *   tmr7  TMR-7:  DirectShow wait timeouts (AsyncReader::WaitForNext, BaseFilter::GetState,
 *                 FilterGraph::GetState) use CLOCK_MONOTONIC instead of CLOCK_BOOTTIME
 *   unf5  UNF-5:  MFCalculateBitmapImageSize uses overflow-safe tt_dib_size (stride > UINT32_MAX)
 *   tmr8  TMR-8:  IMFMediaEngine worker parks indefinitely when idle/paused (0 wakeups)
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <mmreg.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mfmediaengine.h>
#include <mferror.h>
#include <math.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef INTSAFE_E_ARITHMETIC_OVERFLOW
#define INTSAFE_E_ARITHMETIC_OVERFLOW ((HRESULT)0x80070216L)
#endif

static const CLSID CLSID_VideoProcessorMFT_t = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
static const CLSID CLSID_CColorConvertDMO_t  = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };

/* ================================================================ Helpers */

static uint64_t mono_ms_now(void)
{
    ULONGLONG t = 0;
    if (QueryUnbiasedInterruptTime(&t)) return t / 10000ULL;
    return GetTickCount64();
}

/* ================================================================ Minimal DirectShow Pin & Sample */

typedef struct TestPin {
    IPin iface;
    LONG refs;
    IPin *peer;
    IBaseFilter *filter;
    AM_MEDIA_TYPE mt;
} TestPin;

static HRESULT WINAPI tp_qi(IPin *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        *out = self;
        IPin_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tp_addref(IPin *self) { return (ULONG)InterlockedIncrement(&((TestPin *)self)->refs); }
static ULONG WINAPI tp_release(IPin *self)
{
    TestPin *p = (TestPin *)self;
    LONG r = InterlockedDecrement(&p->refs);
    if (!r) {
        if (p->peer) IPin_Release(p->peer);
        if (p->mt.pbFormat) CoTaskMemFree(p->mt.pbFormat);
        free(p);
    }
    return (ULONG)r;
}
static HRESULT WINAPI tp_connect(IPin *self, IPin *recv, const AM_MEDIA_TYPE *pmt) { (void)self; (void)recv; (void)pmt; return E_NOTIMPL; }
static HRESULT WINAPI tp_recv_conn(IPin *self, IPin *conn, const AM_MEDIA_TYPE *pmt) { (void)self; (void)conn; (void)pmt; return E_UNEXPECTED; }
static HRESULT WINAPI tp_disconnect(IPin *self)
{
    TestPin *p = (TestPin *)self;
    if (p->peer) { IPin_Release(p->peer); p->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI tp_connected_to(IPin *self, IPin **out)
{
    TestPin *p = (TestPin *)self;
    if (!out) return E_POINTER;
    *out = p->peer;
    if (p->peer) { IPin_AddRef(p->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI tp_conn_mt(IPin *self, AM_MEDIA_TYPE *pmt)
{
    TestPin *p = (TestPin *)self;
    if (!pmt) return E_POINTER;
    *pmt = p->mt;
    if (p->mt.cbFormat && p->mt.pbFormat) {
        pmt->pbFormat = (BYTE *)CoTaskMemAlloc(p->mt.cbFormat);
        if (pmt->pbFormat) memcpy(pmt->pbFormat, p->mt.pbFormat, p->mt.cbFormat);
    }
    return S_OK;
}
static HRESULT WINAPI tp_pin_info(IPin *self, PIN_INFO *info)
{
    TestPin *p = (TestPin *)self;
    if (!info) return E_POINTER;
    info->pFilter = p->filter;
    if (info->pFilter) IBaseFilter_AddRef(info->pFilter);
    info->dir = PINDIR_OUTPUT;
    lstrcpyW(info->achName, L"Out");
    return S_OK;
}
static HRESULT WINAPI tp_dir(IPin *self, PIN_DIRECTION *dir) { (void)self; *dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI tp_id(IPin *self, LPWSTR *id)
{
    (void)self;
    *id = (LPWSTR)CoTaskMemAlloc(8);
    if (*id) lstrcpyW(*id, L"Out");
    return S_OK;
}
static HRESULT WINAPI tp_accept(IPin *self, const AM_MEDIA_TYPE *pmt) { (void)self; (void)pmt; return S_OK; }
static HRESULT WINAPI tp_enum(IPin *self, IEnumMediaTypes **e) { (void)self; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tp_internal(IPin *self, IPin **a, ULONG *n) { (void)self; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI tp_eos(IPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI tp_bflush(IPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI tp_eflush(IPin *self) { (void)self; return S_OK; }
static HRESULT WINAPI tp_newseg(IPin *self, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)self; (void)s; (void)e; (void)r; return S_OK; }

static IPinVtbl g_test_pin_vtbl = {
    tp_qi, tp_addref, tp_release, tp_connect, tp_recv_conn, tp_disconnect,
    tp_connected_to, tp_conn_mt, tp_pin_info, tp_dir, tp_id, tp_accept,
    tp_enum, tp_internal, tp_eos, tp_bflush, tp_eflush, tp_newseg
};

static TestPin *make_pcm_pin(DWORD rate, WORD ch, WORD bits)
{
    TestPin *p = (TestPin *)calloc(1, sizeof *p);
    p->iface.lpVtbl = &g_test_pin_vtbl;
    p->refs = 1;
    WAVEFORMATEX *wf = (WAVEFORMATEX *)CoTaskMemAlloc(sizeof *wf);
    memset(wf, 0, sizeof *wf);
    wf->wFormatTag = WAVE_FORMAT_PCM;
    wf->nChannels = ch;
    wf->nSamplesPerSec = rate;
    wf->wBitsPerSample = bits;
    wf->nBlockAlign = (WORD)(ch * (bits / 8));
    wf->nAvgBytesPerSec = rate * wf->nBlockAlign;
    p->mt.majortype = MEDIATYPE_Audio;
    p->mt.subtype = MEDIASUBTYPE_PCM;
    p->mt.bFixedSizeSamples = TRUE;
    p->mt.lSampleSize = wf->nBlockAlign;
    p->mt.formattype = FORMAT_WaveFormatEx;
    p->mt.cbFormat = sizeof *wf;
    p->mt.pbFormat = (BYTE *)wf;
    return p;
}

typedef struct TestSample {
    IMediaSample iface;
    LONG refs;
    BYTE *buf;
    LONG size;
    LONG actual;
    BOOL has_time;
    REFERENCE_TIME t0, t1;
} TestSample;

static HRESULT WINAPI ts_qi(IMediaSample *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) {
        *out = s; IMediaSample_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((TestSample *)s)->refs); }
static ULONG WINAPI ts_release(IMediaSample *s)
{
    TestSample *ts = (TestSample *)s;
    LONG r = InterlockedDecrement(&ts->refs);
    if (!r) { free(ts->buf); free(ts); }
    return (ULONG)r;
}
static HRESULT WINAPI ts_getptr(IMediaSample *s, BYTE **pp) { *pp = ((TestSample *)s)->buf; return S_OK; }
static LONG WINAPI ts_getsize(IMediaSample *s) { return ((TestSample *)s)->size; }
static HRESULT WINAPI ts_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b)
{
    TestSample *ts = (TestSample *)s;
    if (!ts->has_time) return VFW_E_SAMPLE_TIME_NOT_SET;
    *a = ts->t0; *b = ts->t1; return S_OK;
}
static HRESULT WINAPI ts_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b)
{
    TestSample *ts = (TestSample *)s;
    ts->has_time = (a != NULL);
    if (a) ts->t0 = *a;
    if (b) ts->t1 = *b;
    return S_OK;
}
static HRESULT WINAPI ts_sync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI ts_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ts_preroll(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ts_setpreroll(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI ts_actual(IMediaSample *s) { return ((TestSample *)s)->actual; }
static HRESULT WINAPI ts_setactual(IMediaSample *s, LONG n) { ((TestSample *)s)->actual = n; return S_OK; }
static HRESULT WINAPI ts_getmt(IMediaSample *s, AM_MEDIA_TYPE **pmt) { (void)s; *pmt = NULL; return S_FALSE; }
static HRESULT WINAPI ts_setmt(IMediaSample *s, AM_MEDIA_TYPE *pmt) { (void)s; (void)pmt; return S_OK; }
static HRESULT WINAPI ts_disc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ts_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ts_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI ts_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }

static IMediaSampleVtbl g_test_sample_vtbl = {
    ts_qi, ts_addref, ts_release, ts_getptr, ts_getsize, ts_gettime, ts_settime,
    ts_sync, ts_setsync, ts_preroll, ts_setpreroll, ts_actual, ts_setactual,
    ts_getmt, ts_setmt, ts_disc, ts_setdisc, ts_getmtime, ts_setmtime
};

static TestSample *make_sample(LONG bytes)
{
    TestSample *s = (TestSample *)calloc(1, sizeof *s);
    s->iface.lpVtbl = &g_test_sample_vtbl;
    s->refs = 1;
    s->buf = (BYTE *)calloc(1, (size_t)bytes);
    s->size = bytes;
    s->actual = bytes;
    return s;
}

static IPin *first_pin(IBaseFilter *f)
{
    IEnumPins *ep = NULL;
    IPin *pin = NULL;
    if (IBaseFilter_EnumPins(f, &ep) == S_OK && ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &pin, &got);
        IEnumPins_Release(ep);
    }
    return pin;
}

/* ================================================================ 1. DLS-4 */

typedef struct Dls4Ctx {
    IMemInputPin *mem;
    IMediaSample *smp;
    IBaseFilter *flt;
    IBasicAudio *ba;
    volatile LONG stop_workers;
    volatile LONG poke_active;
    HANDLE entered;
} Dls4Ctx;

static DWORD WINAPI dls4_stream_thread(void *arg)
{
    Dls4Ctx *c = (Dls4Ctx *)arg;
    SetEvent(c->entered);
    IMemInputPin_Receive(c->mem, c->smp);
    return 0;
}

static DWORD WINAPI dls4_poke_thread(void *arg)
{
    Dls4Ctx *c = (Dls4Ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop_workers, 0, 0)) {
        if (!InterlockedCompareExchange(&c->poke_active, 0, 0)) {
            SwitchToThread();
            continue;
        }
        /* Rapidly broadcasts cond_ (waking write_ds's cond_wait_ms so it cycles through
         * holding lock_ continuously) and exercises dev_lock_ via put_Volume. */
        IBaseFilter_SetSyncSource(c->flt, NULL);
        if (c->ba) IBasicAudio_put_Volume(c->ba, -100);
    }
    return 0;
}

static DWORD WINAPI dls4_stop_thread(void *arg)
{
    IBaseFilter *f = (IBaseFilter *)arg;
    IBaseFilter_Stop(f);
    return 0;
}

static void test_dls4(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt, "CoCreateInstance(CLSID_DSoundRender) hr=0x%lx", (unsigned long)hr);
    if (!flt) { CoUninitialize(); return; }

    IPin *in_pin = first_pin(flt);
    CHECK(in_pin != NULL, "DSoundRender has input pin");
    IMemInputPin *mem = NULL;
    IBasicAudio *ba = NULL;
    if (in_pin) IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mem);
    IBaseFilter_QueryInterface(flt, &IID_IBasicAudio, (void **)&ba);
    CHECK(mem != NULL, "DSoundRender pin supports IMemInputPin");

    TestPin *src = make_pcm_pin(8000, 1, 8); /* 8000 B/s -> 8000 B DS buffer */
    hr = IPin_ReceiveConnection(in_pin, &src->iface, &src->mt);
    CHECK(hr == S_OK, "ReceiveConnection PCM 8kHz hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK) goto cleanup;
    src->peer = in_pin; IPin_AddRef(in_pin);

    /* 24 KB sample (> 8 KB buffer): fills DS ring buffer immediately and blocks in write_ds space < min_space */
    TestSample *smp = make_sample(24000);
    HANDLE entered = CreateEventW(NULL, FALSE, FALSE, NULL);
    Dls4Ctx ctx = { mem, &smp->iface, flt, ba, 0, 0, entered };
    HANDLE poker = CreateThread(NULL, 0, dls4_poke_thread, &ctx, 0, NULL);

    int deadlocked = 0;
    for (int iter = 0; iter < 150; iter++) {
        hr = IBaseFilter_Pause(flt);
        CHECK(hr == S_OK || hr == S_FALSE, "iter %d Pause hr=0x%lx", iter, (unsigned long)hr);
        ResetEvent(entered);
        HANDLE th = CreateThread(NULL, 0, dls4_stream_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "iter %d CreateThread", iter);
        WaitForSingleObject(entered, 1000);
        /* Wait until write_ds has entered space < min_space (sets ready_ = true -> GetState returns S_OK) */
        FILTER_STATE st = State_Stopped;
        HRESULT ghr = IBaseFilter_GetState(flt, 1000, &st);
        CHECK(ghr == S_OK, "iter %d GetState hr=0x%lx", iter, (unsigned long)ghr);
        /* Poke lock_ / dev_lock_ concurrently with write_ds while killing streaming thread */
        InterlockedExchange(&ctx.poke_active, 1);
        if (iter & 1) SwitchToThread();
        TerminateThread(th, 1);
        WaitForSingleObject(th, 1000);
        CloseHandle(th);
        InterlockedExchange(&ctx.poke_active, 0);

        /* Verify Stop() does NOT deadlock on leaked lock_ or corrupted dev_lock_ */
        HANDLE st_th = CreateThread(NULL, 0, dls4_stop_thread, flt, 0, NULL);
        if (WaitForSingleObject(st_th, 1000) != WAIT_OBJECT_0) {
            deadlocked = 1;
            TerminateThread(st_th, 1);
            CloseHandle(st_th);
            CHECK(0, "DLS-4 iter %d: Stop() deadlocked after TerminateThread in AudioRenderer::write_ds", iter);
            break;
        }
        CloseHandle(st_th);
    }

    InterlockedExchange(&ctx.stop_workers, 1);
    if (WaitForSingleObject(poker, 1500) != WAIT_OBJECT_0) {
        TerminateThread(poker, 1);
        CHECK(0, "DLS-4 poker thread deadlocked on lock_/dev_lock_");
    }
    CloseHandle(poker);
    CloseHandle(entered);
    IMediaSample_Release(&smp->iface);
    if (!deadlocked) {
        IPin_Disconnect(in_pin);
        IPin_Disconnect(&src->iface);
    }
cleanup:
    if (ba) IBasicAudio_Release(ba);
    if (mem) IMemInputPin_Release(mem);
    if (in_pin) IPin_Release(in_pin);
    IPin_Release(&src->iface);
    if (!deadlocked) IBaseFilter_Release(flt);
    CoUninitialize();
}

/* ================================================================ 2. DLS-5 */

typedef struct ReentSample {
    IMFSample iface;
    LONG refs;
    IMFSample *inner;
    IMFSinkWriter *writer;
    volatile LONG get_len_calls;
    volatile LONG reentered_ok;
} ReentSample;

static HRESULT WINAPI rs_qi(IMFSample *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAttributes) || IsEqualIID(iid, &IID_IMFSample)) {
        *out = s; IMFSample_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IMFSample *s) { return (ULONG)InterlockedIncrement(&((ReentSample *)s)->refs); }
static ULONG WINAPI rs_release(IMFSample *s)
{
    ReentSample *r = (ReentSample *)s;
    LONG c = InterlockedDecrement(&r->refs);
    if (!c) { if (r->inner) IMFSample_Release(r->inner); free(r); }
    return (ULONG)c;
}
/* IMFAttributes forwarding */
static HRESULT WINAPI rs_GetItem(IMFSample *s, REFGUID k, PROPVARIANT *v) { return IMFSample_GetItem(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetItemType(IMFSample *s, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFSample_GetItemType(((ReentSample *)s)->inner, k, t); }
static HRESULT WINAPI rs_CompareItem(IMFSample *s, REFGUID k, REFPROPVARIANT v, BOOL *b) { return IMFSample_CompareItem(((ReentSample *)s)->inner, k, v, b); }
static HRESULT WINAPI rs_Compare(IMFSample *s, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE t, BOOL *b) { return IMFSample_Compare(((ReentSample *)s)->inner, o, t, b); }
static HRESULT WINAPI rs_GetUINT32(IMFSample *s, REFGUID k, UINT32 *v) { return IMFSample_GetUINT32(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetUINT64(IMFSample *s, REFGUID k, UINT64 *v) { return IMFSample_GetUINT64(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetDouble(IMFSample *s, REFGUID k, double *v) { return IMFSample_GetDouble(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetGUID(IMFSample *s, REFGUID k, GUID *v) { return IMFSample_GetGUID(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetStringLength(IMFSample *s, REFGUID k, UINT32 *v) { return IMFSample_GetStringLength(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetString(IMFSample *s, REFGUID k, LPWSTR b, UINT32 c, UINT32 *n) { return IMFSample_GetString(((ReentSample *)s)->inner, k, b, c, n); }
static HRESULT WINAPI rs_GetAllocatedString(IMFSample *s, REFGUID k, LPWSTR *b, UINT32 *n) { return IMFSample_GetAllocatedString(((ReentSample *)s)->inner, k, b, n); }
static HRESULT WINAPI rs_GetBlobSize(IMFSample *s, REFGUID k, UINT32 *v) { return IMFSample_GetBlobSize(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_GetBlob(IMFSample *s, REFGUID k, UINT8 *b, UINT32 c, UINT32 *n) { return IMFSample_GetBlob(((ReentSample *)s)->inner, k, b, c, n); }
static HRESULT WINAPI rs_GetAllocatedBlob(IMFSample *s, REFGUID k, UINT8 **b, UINT32 *n) { return IMFSample_GetAllocatedBlob(((ReentSample *)s)->inner, k, b, n); }
static HRESULT WINAPI rs_GetUnknown(IMFSample *s, REFGUID k, REFIID i, void **v) { return IMFSample_GetUnknown(((ReentSample *)s)->inner, k, i, v); }
static HRESULT WINAPI rs_SetItem(IMFSample *s, REFGUID k, REFPROPVARIANT v) { return IMFSample_SetItem(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_DeleteItem(IMFSample *s, REFGUID k) { return IMFSample_DeleteItem(((ReentSample *)s)->inner, k); }
static HRESULT WINAPI rs_DeleteAllItems(IMFSample *s) { return IMFSample_DeleteAllItems(((ReentSample *)s)->inner); }
static HRESULT WINAPI rs_SetUINT32(IMFSample *s, REFGUID k, UINT32 v) { return IMFSample_SetUINT32(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_SetUINT64(IMFSample *s, REFGUID k, UINT64 v) { return IMFSample_SetUINT64(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_SetDouble(IMFSample *s, REFGUID k, double v) { return IMFSample_SetDouble(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_SetGUID(IMFSample *s, REFGUID k, REFGUID v) { return IMFSample_SetGUID(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_SetString(IMFSample *s, REFGUID k, LPCWSTR v) { return IMFSample_SetString(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_SetBlob(IMFSample *s, REFGUID k, const UINT8 *b, UINT32 n) { return IMFSample_SetBlob(((ReentSample *)s)->inner, k, b, n); }
static HRESULT WINAPI rs_SetUnknown(IMFSample *s, REFGUID k, IUnknown *v) { return IMFSample_SetUnknown(((ReentSample *)s)->inner, k, v); }
static HRESULT WINAPI rs_LockStore(IMFSample *s) { return IMFSample_LockStore(((ReentSample *)s)->inner); }
static HRESULT WINAPI rs_UnlockStore(IMFSample *s) { return IMFSample_UnlockStore(((ReentSample *)s)->inner); }
static HRESULT WINAPI rs_GetCount(IMFSample *s, UINT32 *n) { return IMFSample_GetCount(((ReentSample *)s)->inner, n); }
static HRESULT WINAPI rs_GetItemByIndex(IMFSample *s, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFSample_GetItemByIndex(((ReentSample *)s)->inner, i, k, v); }
static HRESULT WINAPI rs_CopyAllItems(IMFSample *s, IMFAttributes *d) { return IMFSample_CopyAllItems(((ReentSample *)s)->inner, d); }
/* IMFSample forwarding */
static HRESULT WINAPI rs_GetSampleFlags(IMFSample *s, DWORD *f) { return IMFSample_GetSampleFlags(((ReentSample *)s)->inner, f); }
static HRESULT WINAPI rs_SetSampleFlags(IMFSample *s, DWORD f) { return IMFSample_SetSampleFlags(((ReentSample *)s)->inner, f); }
static HRESULT WINAPI rs_GetSampleTime(IMFSample *s, LONGLONG *t) { return IMFSample_GetSampleTime(((ReentSample *)s)->inner, t); }
static HRESULT WINAPI rs_SetSampleTime(IMFSample *s, LONGLONG t) { return IMFSample_SetSampleTime(((ReentSample *)s)->inner, t); }
static HRESULT WINAPI rs_GetSampleDuration(IMFSample *s, LONGLONG *d) { return IMFSample_GetSampleDuration(((ReentSample *)s)->inner, d); }
static HRESULT WINAPI rs_SetSampleDuration(IMFSample *s, LONGLONG d) { return IMFSample_SetSampleDuration(((ReentSample *)s)->inner, d); }
static HRESULT WINAPI rs_GetBufferCount(IMFSample *s, DWORD *c) { return IMFSample_GetBufferCount(((ReentSample *)s)->inner, c); }
static HRESULT WINAPI rs_GetBufferByIndex(IMFSample *s, DWORD i, IMFMediaBuffer **b) { return IMFSample_GetBufferByIndex(((ReentSample *)s)->inner, i, b); }
static HRESULT WINAPI rs_ConvertToContiguousBuffer(IMFSample *s, IMFMediaBuffer **b) { return IMFSample_ConvertToContiguousBuffer(((ReentSample *)s)->inner, b); }
static HRESULT WINAPI rs_AddBuffer(IMFSample *s, IMFMediaBuffer *b) { return IMFSample_AddBuffer(((ReentSample *)s)->inner, b); }
static HRESULT WINAPI rs_RemoveBufferByIndex(IMFSample *s, DWORD i) { return IMFSample_RemoveBufferByIndex(((ReentSample *)s)->inner, i); }
static HRESULT WINAPI rs_RemoveAllBuffers(IMFSample *s) { return IMFSample_RemoveAllBuffers(((ReentSample *)s)->inner); }
static HRESULT WINAPI rs_GetTotalLength(IMFSample *s, DWORD *len)
{
    ReentSample *r = (ReentSample *)s;
    LONG call = InterlockedIncrement(&r->get_len_calls);
    if (call >= 2 && r->writer) {
        /* If Writer::worker or Writer::Flush holds non-recursive lock_ across GetTotalLength,
         * calling GetStatistics here self-deadlocks immediately! */
        MF_SINK_WRITER_STATISTICS st;
        memset(&st, 0, sizeof st);
        st.cb = sizeof st;
        if (IMFSinkWriter_GetStatistics(r->writer, MF_SINK_WRITER_ALL_STREAMS, &st) == S_OK)
            InterlockedIncrement(&r->reentered_ok);
    }
    return IMFSample_GetTotalLength(r->inner, len);
}
static HRESULT WINAPI rs_CopyToBuffer(IMFSample *s, IMFMediaBuffer *b) { return IMFSample_CopyToBuffer(((ReentSample *)s)->inner, b); }

static IMFSampleVtbl g_reent_sample_vtbl = {
    rs_qi, rs_addref, rs_release,
    rs_GetItem, rs_GetItemType, rs_CompareItem, rs_Compare, rs_GetUINT32, rs_GetUINT64,
    rs_GetDouble, rs_GetGUID, rs_GetStringLength, rs_GetString, rs_GetAllocatedString,
    rs_GetBlobSize, rs_GetBlob, rs_GetAllocatedBlob, rs_GetUnknown, rs_SetItem,
    rs_DeleteItem, rs_DeleteAllItems, rs_SetUINT32, rs_SetUINT64, rs_SetDouble,
    rs_SetGUID, rs_SetString, rs_SetBlob, rs_SetUnknown, rs_LockStore, rs_UnlockStore,
    rs_GetCount, rs_GetItemByIndex, rs_CopyAllItems,
    rs_GetSampleFlags, rs_SetSampleFlags, rs_GetSampleTime, rs_SetSampleTime,
    rs_GetSampleDuration, rs_SetSampleDuration, rs_GetBufferCount, rs_GetBufferByIndex,
    rs_ConvertToContiguousBuffer, rs_AddBuffer, rs_RemoveBufferByIndex, rs_RemoveAllBuffers,
    rs_GetTotalLength, rs_CopyToBuffer
};

static ReentSample *make_reent_sample(IMFSinkWriter *w, LONGLONG ts, DWORD bytes)
{
    IMFSample *inner = NULL;
    IMFMediaBuffer *buf = NULL;
    MFCreateSample(&inner);
    MFCreateMemoryBuffer(bytes, &buf);
    BYTE *p = NULL;
    if (buf && IMFMediaBuffer_Lock(buf, &p, NULL, NULL) == S_OK) {
        memset(p, 0, bytes);
        IMFMediaBuffer_Unlock(buf);
        IMFMediaBuffer_SetCurrentLength(buf, bytes);
        IMFSample_AddBuffer(inner, buf);
        IMFMediaBuffer_Release(buf);
    }
    IMFSample_SetSampleTime(inner, ts);
    IMFSample_SetSampleDuration(inner, 100000);
    ReentSample *r = (ReentSample *)calloc(1, sizeof *r);
    r->iface.lpVtbl = &g_reent_sample_vtbl;
    r->refs = 1;
    r->inner = inner;
    r->writer = w;
    return r;
}

typedef struct Dls5Run {
    IMFSinkWriter *w;
    DWORD stream;
    int do_flush;
    HRESULT hr;
} Dls5Run;

static DWORD WINAPI dls5_thread(void *arg)
{
    Dls5Run *r = (Dls5Run *)arg;
    for (int i = 0; i < 8; i++) {
        ReentSample *rs = make_reent_sample(r->w, (LONGLONG)i * 100000, 1024);
        HRESULT hr = IMFSinkWriter_WriteSample(r->w, r->stream, &rs->iface);
        IMFSample_Release(&rs->iface);
        if (hr < 0) { r->hr = hr; return 1; }
    }
    if (r->do_flush) {
        r->hr = IMFSinkWriter_Flush(r->w, r->stream);
        if (r->hr < 0) return 1;
    }
    r->hr = IMFSinkWriter_Finalize(r->w);
    return 0;
}

static void test_dls5(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);

    for (int do_flush = 0; do_flush <= 1; do_flush++) {
        wsprintfW(path, L"%sh7_dls5_%lu_%d.wav", tmp_dir, (unsigned long)GetCurrentProcessId(), do_flush);
        IMFAttributes *attrs = NULL;
        MFCreateAttributes(&attrs, 1);
        IMFAttributes_SetUINT32(attrs, &MF_SINK_WRITER_DISABLE_THROTTLING, 1);

        IMFSinkWriter *w = NULL;
        HRESULT hr = MFCreateSinkWriterFromURL(path, NULL, attrs, &w);
        IMFAttributes_Release(attrs);
        CHECK(hr == S_OK && w, "MFCreateSinkWriterFromURL(%d) hr=0x%lx", do_flush, (unsigned long)hr);
        if (!w) continue;

        IMFMediaType *mt = NULL;
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 44100 * 4);

        DWORD idx = 0;
        hr = IMFSinkWriter_AddStream(w, mt, &idx);
        CHECK(hr == S_OK, "AddStream hr=0x%lx", (unsigned long)hr);
        hr = IMFSinkWriter_SetInputMediaType(w, idx, mt, NULL);
        CHECK(hr == S_OK, "SetInputMediaType hr=0x%lx", (unsigned long)hr);
        IMFMediaType_Release(mt);

        hr = IMFSinkWriter_BeginWriting(w);
        CHECK(hr == S_OK, "BeginWriting hr=0x%lx", (unsigned long)hr);

        Dls5Run run = { w, idx, do_flush, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, dls5_thread, &run, 0, NULL);
        if (WaitForSingleObject(th, 2000) != WAIT_OBJECT_0) {
            TerminateThread(th, 1);
            CloseHandle(th);
            CHECK(0, "DLS-5 (do_flush=%d): self-deadlock on guest IMFSample::GetTotalLength under lock_", do_flush);
            DeleteFileW(path);
            /* Leak w intentionally on deadlock so Release doesn't also hang */
            continue;
        }
        CloseHandle(th);
        CHECK(run.hr == S_OK, "DLS-5 (do_flush=%d) WriteSample/Flush/Finalize hr=0x%lx", do_flush, (unsigned long)run.hr);

        MF_SINK_WRITER_STATISTICS st;
        memset(&st, 0, sizeof st);
        st.cb = sizeof st;
        hr = IMFSinkWriter_GetStatistics(w, idx, &st);
        CHECK(hr == S_OK && st.dwByteCountQueued == 0,
              "DLS-5 (do_flush=%d) dwByteCountQueued=%lu (expected 0)", do_flush, (unsigned long)st.dwByteCountQueued);

        IMFSinkWriter_Release(w);
        DeleteFileW(path);
    }

    MFShutdown();
    CoUninitialize();
}

/* ================================================================ 3. DLS-12 */

/* Custom IMFMediaType wrapping a real IMFMediaType for VideoProcessorMFT:
 * inside CopyAllItems(), checks whether *watched_out is STILL NULL (must NOT have been
 * written to guest memory under ScopedLock before CopyAllItems!). */
typedef struct SpyMediaType {
    IMFMediaType iface;
    LONG refs;
    IMFMediaType *inner;
    IMFMediaType **watched_out;
    volatile LONG saw_nonnull_out;
    volatile LONG copy_calls;
    volatile LONG raise_in_copy;
} SpyMediaType;

static HRESULT WINAPI smt_qi(IMFMediaType *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAttributes) || IsEqualIID(iid, &IID_IMFMediaType)) {
        *out = s; IMFMediaType_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI smt_addref(IMFMediaType *s) { return (ULONG)InterlockedIncrement(&((SpyMediaType *)s)->refs); }
static ULONG WINAPI smt_release(IMFMediaType *s)
{
    SpyMediaType *m = (SpyMediaType *)s;
    LONG r = InterlockedDecrement(&m->refs);
    if (!r) { if (m->inner) IMFMediaType_Release(m->inner); free(m); }
    return (ULONG)r;
}
static HRESULT WINAPI smt_GetItem(IMFMediaType *s, REFGUID k, PROPVARIANT *v) { return IMFMediaType_GetItem(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetItemType(IMFMediaType *s, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFMediaType_GetItemType(((SpyMediaType *)s)->inner, k, t); }
static HRESULT WINAPI smt_CompareItem(IMFMediaType *s, REFGUID k, REFPROPVARIANT v, BOOL *b) { return IMFMediaType_CompareItem(((SpyMediaType *)s)->inner, k, v, b); }
static HRESULT WINAPI smt_Compare(IMFMediaType *s, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE t, BOOL *b) { return IMFMediaType_Compare(((SpyMediaType *)s)->inner, o, t, b); }
static HRESULT WINAPI smt_GetUINT32(IMFMediaType *s, REFGUID k, UINT32 *v) { return IMFMediaType_GetUINT32(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetUINT64(IMFMediaType *s, REFGUID k, UINT64 *v) { return IMFMediaType_GetUINT64(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetDouble(IMFMediaType *s, REFGUID k, double *v) { return IMFMediaType_GetDouble(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetGUID(IMFMediaType *s, REFGUID k, GUID *v) { return IMFMediaType_GetGUID(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetStringLength(IMFMediaType *s, REFGUID k, UINT32 *v) { return IMFMediaType_GetStringLength(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetString(IMFMediaType *s, REFGUID k, LPWSTR b, UINT32 c, UINT32 *n) { return IMFMediaType_GetString(((SpyMediaType *)s)->inner, k, b, c, n); }
static HRESULT WINAPI smt_GetAllocatedString(IMFMediaType *s, REFGUID k, LPWSTR *b, UINT32 *n) { return IMFMediaType_GetAllocatedString(((SpyMediaType *)s)->inner, k, b, n); }
static HRESULT WINAPI smt_GetBlobSize(IMFMediaType *s, REFGUID k, UINT32 *v) { return IMFMediaType_GetBlobSize(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_GetBlob(IMFMediaType *s, REFGUID k, UINT8 *b, UINT32 c, UINT32 *n) { return IMFMediaType_GetBlob(((SpyMediaType *)s)->inner, k, b, c, n); }
static HRESULT WINAPI smt_GetAllocatedBlob(IMFMediaType *s, REFGUID k, UINT8 **b, UINT32 *n) { return IMFMediaType_GetAllocatedBlob(((SpyMediaType *)s)->inner, k, b, n); }
static HRESULT WINAPI smt_GetUnknown(IMFMediaType *s, REFGUID k, REFIID i, void **v) { return IMFMediaType_GetUnknown(((SpyMediaType *)s)->inner, k, i, v); }
static HRESULT WINAPI smt_SetItem(IMFMediaType *s, REFGUID k, REFPROPVARIANT v) { return IMFMediaType_SetItem(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_DeleteItem(IMFMediaType *s, REFGUID k) { return IMFMediaType_DeleteItem(((SpyMediaType *)s)->inner, k); }
static HRESULT WINAPI smt_DeleteAllItems(IMFMediaType *s) { return IMFMediaType_DeleteAllItems(((SpyMediaType *)s)->inner); }
static HRESULT WINAPI smt_SetUINT32(IMFMediaType *s, REFGUID k, UINT32 v) { return IMFMediaType_SetUINT32(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_SetUINT64(IMFMediaType *s, REFGUID k, UINT64 v) { return IMFMediaType_SetUINT64(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_SetDouble(IMFMediaType *s, REFGUID k, double v) { return IMFMediaType_SetDouble(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_SetGUID(IMFMediaType *s, REFGUID k, REFGUID v) { return IMFMediaType_SetGUID(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_SetString(IMFMediaType *s, REFGUID k, LPCWSTR v) { return IMFMediaType_SetString(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_SetBlob(IMFMediaType *s, REFGUID k, const UINT8 *b, UINT32 n) { return IMFMediaType_SetBlob(((SpyMediaType *)s)->inner, k, b, n); }
static HRESULT WINAPI smt_SetUnknown(IMFMediaType *s, REFGUID k, IUnknown *v) { return IMFMediaType_SetUnknown(((SpyMediaType *)s)->inner, k, v); }
static HRESULT WINAPI smt_LockStore(IMFMediaType *s) { return IMFMediaType_LockStore(((SpyMediaType *)s)->inner); }
static HRESULT WINAPI smt_UnlockStore(IMFMediaType *s) { return IMFMediaType_UnlockStore(((SpyMediaType *)s)->inner); }
static HRESULT WINAPI smt_GetCount(IMFMediaType *s, UINT32 *n) { return IMFMediaType_GetCount(((SpyMediaType *)s)->inner, n); }
static HRESULT WINAPI smt_GetItemByIndex(IMFMediaType *s, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFMediaType_GetItemByIndex(((SpyMediaType *)s)->inner, i, k, v); }
static HRESULT WINAPI smt_CopyAllItems(IMFMediaType *s, IMFAttributes *d)
{
    SpyMediaType *m = (SpyMediaType *)s;
    InterlockedIncrement(&m->copy_calls);
    if (m->watched_out && *m->watched_out != NULL) {
        InterlockedIncrement(&m->saw_nonnull_out);
    }
    if (InterlockedCompareExchange(&m->raise_in_copy, 0, 0)) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return IMFMediaType_CopyAllItems(m->inner, d);
}
static HRESULT WINAPI smt_GetMajorType(IMFMediaType *s, GUID *g) { return IMFMediaType_GetMajorType(((SpyMediaType *)s)->inner, g); }
static HRESULT WINAPI smt_IsCompressedFormat(IMFMediaType *s, BOOL *b) { return IMFMediaType_IsCompressedFormat(((SpyMediaType *)s)->inner, b); }
static HRESULT WINAPI smt_IsEqual(IMFMediaType *s, IMFMediaType *o, DWORD *f) { return IMFMediaType_IsEqual(((SpyMediaType *)s)->inner, o, f); }
static HRESULT WINAPI smt_GetRepresentation(IMFMediaType *s, GUID g, void **r) { return IMFMediaType_GetRepresentation(((SpyMediaType *)s)->inner, g, r); }
static HRESULT WINAPI smt_FreeRepresentation(IMFMediaType *s, GUID g, void *r) { return IMFMediaType_FreeRepresentation(((SpyMediaType *)s)->inner, g, r); }

static IMFMediaTypeVtbl g_spy_mt_vtbl = {
    smt_qi, smt_addref, smt_release,
    smt_GetItem, smt_GetItemType, smt_CompareItem, smt_Compare, smt_GetUINT32, smt_GetUINT64,
    smt_GetDouble, smt_GetGUID, smt_GetStringLength, smt_GetString, smt_GetAllocatedString,
    smt_GetBlobSize, smt_GetBlob, smt_GetAllocatedBlob, smt_GetUnknown, smt_SetItem,
    smt_DeleteItem, smt_DeleteAllItems, smt_SetUINT32, smt_SetUINT64, smt_SetDouble,
    smt_SetGUID, smt_SetString, smt_SetBlob, smt_SetUnknown, smt_LockStore, smt_UnlockStore,
    smt_GetCount, smt_GetItemByIndex, smt_CopyAllItems,
    smt_GetMajorType, smt_IsCompressedFormat, smt_IsEqual, smt_GetRepresentation, smt_FreeRepresentation
};

typedef struct RaceCtx {
    void *page;
    volatile LONG stop;
    MF_SINK_WRITER_STATISTICS *stats;
    IMFMediaType **mt_slot;
} RaceCtx;

static __thread volatile LONG t_dls12_armed;
static __thread jmp_buf t_dls12_jmp;
static LONG CALLBACK dls12_veh(PEXCEPTION_POINTERS ep)
{
    if (t_dls12_armed && ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        t_dls12_armed = 0;
        longjmp(t_dls12_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct Dls12ProbeCtx {
    IMFTransform *t;
    HRESULT hr;
} Dls12ProbeCtx;

static DWORD WINAPI dls12_probe_lock_thread(void *arg)
{
    Dls12ProbeCtx *c = (Dls12ProbeCtx *)arg;
    MFT_INPUT_STREAM_INFO si;
    memset(&si, 0, sizeof si);
    c->hr = IMFTransform_GetInputStreamInfo(c->t, 0, &si);
    return 0;
}

static DWORD WINAPI dls12_clobber_mt_thread(void *arg)
{
    RaceCtx *c = (RaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        /* Overwrite *mt_slot with bogus pointer to catch deref-under-lock TOCTOU
         * (if mftransform calls (*type)->SetGUID under lock, this crashes!). */
        *(volatile uintptr_t *)c->mt_slot = (uintptr_t)0x12345678u;
    }
    return 0;
}

static DWORD WINAPI dls12_flip_cb_thread(void *arg)
{
    RaceCtx *c = (RaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->stats->cb = 0xBAD0BEEFu;
        c->stats->cb = sizeof(MF_SINK_WRITER_STATISTICS);
    }
    return 0;
}

static void test_dls12(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    /* Part A: VideoProcessorMFT GetOutputAvailableType(0, 0, &out) and GetInputCurrentType(0, &out)
     * must NOT write *out before CopyAllItems / while holding ScopedLock. */
    IMFTransform *vp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoProcessorMFT_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    CHECK(hr == S_OK && vp, "CoCreateInstance(VideoProcessorMFT) hr=0x%lx", (unsigned long)hr);
    if (vp) {
        IMFMediaType *inner = NULL;
        MFCreateMediaType(&inner);
        IMFMediaType_SetGUID(inner, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(inner, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(inner, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);

        SpyMediaType *spy = (SpyMediaType *)calloc(1, sizeof *spy);
        spy->iface.lpVtbl = &g_spy_mt_vtbl;
        spy->refs = 1;
        spy->inner = inner;

        hr = IMFTransform_SetInputType(vp, 0, &spy->iface, 0);
        CHECK(hr == S_OK, "VideoProcessorMFT::SetInputType hr=0x%lx", (unsigned long)hr);

        IMFMediaType *out = NULL;
        spy->watched_out = &out;
        spy->saw_nonnull_out = 0;
        spy->copy_calls = 0;
        hr = IMFTransform_GetOutputAvailableType(vp, 0, 0, &out);
        CHECK(hr == S_OK && out != NULL, "GetOutputAvailableType(0,0) hr=0x%lx", (unsigned long)hr);
        CHECK(spy->copy_calls >= 1 && spy->saw_nonnull_out == 0,
              "DLS-12 GetOutputAvailableType wrote *type under lock before CopyAllItems (saw=%ld)", (long)spy->saw_nonnull_out);
        if (out) { IMFMediaType_Release(out); out = NULL; }

        spy->saw_nonnull_out = 0;
        spy->copy_calls = 0;
        hr = IMFTransform_GetInputCurrentType(vp, 0, &out);
        CHECK(hr == S_OK && out != NULL, "GetInputCurrentType(0) hr=0x%lx", (unsigned long)hr);
        CHECK(spy->copy_calls >= 1 && spy->saw_nonnull_out == 0,
              "DLS-12 GetInputCurrentType wrote *type under lock before CopyAllItems (saw=%ld)", (long)spy->saw_nonnull_out);
        if (out) { IMFMediaType_Release(out); out = NULL; }

        spy->watched_out = NULL;

        /* Part A2: Guest CopyAllItems raising SEH inside VideoProcessorMFT::GetOutputAvailableType /
         * GetInputCurrentType must unwind Transform::lock_ (via UnwindLock) and release the temp
         * media type (via CallRefs) so another thread calling GetInputStreamInfo never deadlocks. */
        PVOID veh = AddVectoredExceptionHandler(1, dls12_veh);
        int lock_leaked = 0;
        for (int which = 0; which < 2 && !lock_leaked; which++) {
            spy->raise_in_copy = 1;
            volatile int caught = 0;
            t_dls12_armed = 1;
            if (!setjmp(t_dls12_jmp)) {
                out = NULL;
                if (which == 0) IMFTransform_GetOutputAvailableType(vp, 0, 0, &out);
                else IMFTransform_GetInputCurrentType(vp, 0, &out);
                t_dls12_armed = 0;
            } else {
                caught = 1;
            }
            spy->raise_in_copy = 0;
            CHECK(caught == 1, "DLS-12 SEH raise in CopyAllItems (which=%d) not caught", which);
            Dls12ProbeCtx pc = { vp, E_FAIL };
            HANDLE pth = CreateThread(NULL, 0, dls12_probe_lock_thread, &pc, 0, NULL);
            if (WaitForSingleObject(pth, 1500) != WAIT_OBJECT_0) {
                lock_leaked = 1;
                TerminateThread(pth, 1);
                CloseHandle(pth);
                CHECK(0, "DLS-12 SEH unwind (which=%d) leaked Transform::lock_ (GetInputStreamInfo deadlocked)", which);
            } else {
                CloseHandle(pth);
                CHECK(pc.hr == S_OK, "DLS-12 post-SEH GetInputStreamInfo (which=%d) hr=0x%lx", which, (unsigned long)pc.hr);
            }
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
        if (!lock_leaked) IMFTransform_Release(vp);
        IMFMediaType_Release(&spy->iface);
    }

    /* Part B: ColorConvertDMO GetOutputAvailableType/GetInputCurrentType/GetOutputCurrentType
     * must NEVER dereference *type under lock (clobber thread writes 0x12345678 into slot). */
    IMFTransform *cc = NULL;
    hr = CoCreateInstance(&CLSID_CColorConvertDMO_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&cc);
    CHECK(hr == S_OK && cc, "CoCreateInstance(CColorConvertDMO) hr=0x%lx", (unsigned long)hr);
    if (cc) {
        IMFMediaType *mt = NULL;
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64);
        CHECK(IMFTransform_SetInputType(cc, 0, mt, 0) == S_OK, "CC SetInputType");
        CHECK(IMFTransform_SetOutputType(cc, 0, mt, 0) == S_OK, "CC SetOutputType");
        IMFMediaType_Release(mt);

        IMFMediaType *slot = NULL;
        RaceCtx rc = { NULL, 0, NULL, &slot };
        HANDLE th = CreateThread(NULL, 0, dls12_clobber_mt_thread, &rc, 0, NULL);
        for (int i = 0; i < 500; i++) {
            /* Passing &slot while clobber thread overwrites slot: on golden, GetOutputAvailableType /
             * GetInputCurrentType / GetOutputCurrentType call (*type)->SetGUID/CopyAllItems under
             * ScopedLock and crash with tt_host_fault_fatal on 0x12345678!
             * After fix, *type is only written once after lock release, so no deref of 0x12345678! */
            IMFTransform_GetOutputAvailableType(cc, 0, 0, &slot);
            IMFTransform_GetInputCurrentType(cc, 0, &slot);
            IMFTransform_GetOutputCurrentType(cc, 0, &slot);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 1000);
        CloseHandle(th);
        IMFTransform_Release(cc);
    }

    /* Part C: IMFSinkWriter::GetStatistics(MF_SINK_WRITER_ALL_STREAMS, &stats) must NOT
     * re-read stats->cb under ScopedLock (TOCTOU: if another thread flips stats->cb after
     * entry check, GetStatistics must still return stats->cb == sizeof(stats), never 0xBAD0BEEF). */
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(path, L"%sh7_dls12_%lu.wav", tmp_dir, (unsigned long)GetCurrentProcessId());
    IMFSinkWriter *w = NULL;
    hr = MFCreateSinkWriterFromURL(path, NULL, NULL, &w);
    CHECK(hr == S_OK && w, "DLS-12 MFCreateSinkWriterFromURL hr=0x%lx", (unsigned long)hr);
    if (w) {
        MF_SINK_WRITER_STATISTICS stats;
        memset(&stats, 0, sizeof stats);
        stats.cb = sizeof stats;
        RaceCtx rc = { NULL, 0, &stats, NULL };
        HANDLE th = CreateThread(NULL, 0, dls12_flip_cb_thread, &rc, 0, NULL);
        for (int i = 0; i < 5000; i++) {
            stats.cb = sizeof stats;
            hr = IMFSinkWriter_GetStatistics(w, MF_SINK_WRITER_ALL_STREAMS, &stats);
            CHECK(hr == S_OK || hr == E_INVALIDARG, "DLS-12 GetStatistics race hr=0x%lx", (unsigned long)hr);
            if (hr != S_OK && hr != E_INVALIDARG) break;
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 1000);
        CloseHandle(th);
        /* Deterministic check: normal GetStatistics(ALL_STREAMS) sets cb == sizeof(stats) */
        memset(&stats, 0, sizeof stats);
        stats.cb = sizeof stats;
        hr = IMFSinkWriter_GetStatistics(w, MF_SINK_WRITER_ALL_STREAMS, &stats);
        CHECK(hr == S_OK && stats.cb == sizeof stats, "GetStatistics(ALL_STREAMS) hr=0x%lx cb=%lu", (unsigned long)hr, (unsigned long)stats.cb);
        stats.cb = 4;
        hr = IMFSinkWriter_GetStatistics(w, MF_SINK_WRITER_ALL_STREAMS, &stats);
        CHECK(hr == E_INVALIDARG, "GetStatistics bad cb hr=0x%lx", (unsigned long)hr);
        IMFSinkWriter_Release(w);
        DeleteFileW(path);
    }

    MFShutdown();
    CoUninitialize();
}

/* ================================================================ 4. TMR-7 */

typedef BOOL (WINAPI *titania_slept_fn)(int ms);

typedef struct SleepBumpCtx {
    titania_slept_fn slept;
    DWORD delay_ms;
    int jump_ms;
} SleepBumpCtx;

static DWORD WINAPI tmr7_bump_thread(void *arg)
{
    SleepBumpCtx *c = (SleepBumpCtx *)arg;
    Sleep(c->delay_ms);
    c->slept(c->jump_ms);
    return 0;
}

typedef struct AsyncWakeCtx {
    titania_slept_fn slept;
    IAsyncReader *ar;
    IMediaSample *req_smp;
    DWORD delay_ms;
    int jump_ms;
    HRESULT wait_hr;
} AsyncWakeCtx;

static DWORD WINAPI tmr7_async_wake_thread(void *arg)
{
    AsyncWakeCtx *c = (AsyncWakeCtx *)arg;
    IMediaSample *got = NULL;
    DWORD_PTR u = 0;
    /* Wait alongside main thread, then when Request completes, one waiter consumes it
     * and the other wakes from io_cond_ broadcast and re-checks deadline. */
    c->wait_hr = IAsyncReader_WaitForNext(c->ar, 350, &got, &u);
    if (got) IMediaSample_Release(got);
    return 0;
}

static DWORD WINAPI tmr7_async_trigger_thread(void *arg)
{
    AsyncWakeCtx *c = (AsyncWakeCtx *)arg;
    Sleep(c->delay_ms);
    /* Simulate +5s suspend, then push 1 sample so BOTH WaitForNext threads wake:
     * one takes the sample, the other re-checks deadline against the jumped clock. */
    c->slept(c->jump_ms);
    IAsyncReader_Request(c->ar, c->req_smp, 0x42);
    return 0;
}

static void test_tmr7(void)
{
    titania_slept_fn slept = (titania_slept_fn)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestSlept");
    CHECK(slept != NULL, "TitaniaTestSlept missing (run with TITANIA_TEST_HOOKS=1)");
    if (!slept) return;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    /* Use monotonically increasing suspend offsets (5000, 15000, 25000) so per-thread
     * QPC floor never masks subsequent simulated suspends. */
    slept(0);

    /* 4a. AsyncReader::WaitForNext (src/dshow_source.cpp:363) */
    {
        WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        wsprintfW(path, L"%sh7_tmr7_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD wr = 0;
        BYTE data[64] = { 1, 2, 3, 4 };
        if (fh != INVALID_HANDLE_VALUE) { WriteFile(fh, data, sizeof data, &wr, NULL); CloseHandle(fh); }

        IBaseFilter *src = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src);
        CHECK(hr == S_OK && src, "CoCreateInstance(CLSID_AsyncReader) hr=0x%lx", (unsigned long)hr);
        if (src) {
            IFileSourceFilter *fs = NULL;
            IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fs);
            CHECK(fs && IFileSourceFilter_Load(fs, path, NULL) == S_OK, "AsyncReader::Load");
            IPin *pin = first_pin(src);
            IAsyncReader *ar = NULL;
            if (pin) IPin_QueryInterface(pin, &IID_IAsyncReader, (void **)&ar);
            CHECK(ar != NULL, "AsyncReader output pin has IAsyncReader");
            if (ar) {
                TestSample *req = make_sample(64);
                REFERENCE_TIME r0 = 0, r1 = 64 * 10000000LL;
                IMediaSample_SetTime(&req->iface, &r0, &r1);
                AsyncWakeCtx aw = { slept, ar, &req->iface, 60, 5000, E_FAIL };
                uint64_t t0 = mono_ms_now();
                HANDLE wth = CreateThread(NULL, 0, tmr7_async_wake_thread, &aw, 0, NULL);
                HANDLE tth = CreateThread(NULL, 0, tmr7_async_trigger_thread, &aw, 0, NULL);
                IMediaSample *s = NULL;
                DWORD_PTR user = 0;
                hr = IAsyncReader_WaitForNext(ar, 350, &s, &user);
                uint64_t dt_main = mono_ms_now() - t0;
                WaitForSingleObject(wth, 1500);
                uint64_t dt_both = mono_ms_now() - t0;
                WaitForSingleObject(tth, 1000);
                CloseHandle(wth);
                CloseHandle(tth);
                if (s) IMediaSample_Release(s);
                IMediaSample_Release(&req->iface);
                /* Exactly one waiter gets S_OK and the other must wait the full 350ms before VFW_E_TIMEOUT */
                int one_ok_one_to = ((hr == S_OK && aw.wait_hr == VFW_E_TIMEOUT) ||
                                     (hr == VFW_E_TIMEOUT && aw.wait_hr == S_OK));
                CHECK(one_ok_one_to, "WaitForNext hrs=0x%lx/0x%lx (expected one S_OK, one VFW_E_TIMEOUT)",
                      (unsigned long)hr, (unsigned long)aw.wait_hr);
                CHECK(dt_both >= 300, "TMR-7 AsyncReader::WaitForNext(350) timed out prematurely after %llu ms (main %llu ms) on simulated suspend",
                      (unsigned long long)dt_both, (unsigned long long)dt_main);
                IAsyncReader_Release(ar);
            }
            if (pin) IPin_Release(pin);
            if (fs) IFileSourceFilter_Release(fs);
            IBaseFilter_Release(src);
        }
        DeleteFileW(path);
    }

    /* 4b. BaseFilter::GetState (src/dshow_base.cpp:1348) & 4c. FilterGraph::get_state (src/quartz.cpp:2299) */
    {
        IBaseFilter *flt = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
        CHECK(hr == S_OK && flt, "CoCreateInstance(CLSID_DSoundRender) hr=0x%lx", (unsigned long)hr);
        if (flt) {
            IPin *in_pin = first_pin(flt);
            TestPin *src = make_pcm_pin(8000, 1, 8);
            hr = IPin_ReceiveConnection(in_pin, &src->iface, &src->mt);
            CHECK(hr == S_OK, "TMR-7 ReceiveConnection hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                src->peer = in_pin; IPin_AddRef(in_pin);
                /* Pause without delivering preroll sample -> stays VFW_S_STATE_INTERMEDIATE */
                hr = IBaseFilter_Pause(flt);
                CHECK(hr == S_FALSE || hr == S_OK, "Pause hr=0x%lx", (unsigned long)hr);

                SleepBumpCtx bc = { slept, 60, 15000 };
                HANDLE th = CreateThread(NULL, 0, tmr7_bump_thread, &bc, 0, NULL);
                uint64_t t0 = mono_ms_now();
                FILTER_STATE st = State_Stopped;
                hr = IBaseFilter_GetState(flt, 350, &st);
                uint64_t dt = mono_ms_now() - t0;
                WaitForSingleObject(th, 1000);
                CloseHandle(th);
                CHECK(hr == VFW_S_STATE_INTERMEDIATE, "BaseFilter::GetState hr=0x%lx (expected VFW_S_STATE_INTERMEDIATE)", (unsigned long)hr);
                CHECK(dt >= 300, "TMR-7 BaseFilter::GetState(350) returned prematurely after %llu ms on simulated suspend", (unsigned long long)dt);
                IBaseFilter_Stop(flt);

                /* 4c. FilterGraph::get_state (src/quartz.cpp:2299) */
                IFilterGraph *fg = NULL;
                hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterGraph, (void **)&fg);
                CHECK(hr == S_OK && fg, "CoCreateInstance(CLSID_FilterGraph) hr=0x%lx", (unsigned long)hr);
                if (fg) {
                    IMediaControl *mc = NULL;
                    IFilterGraph_QueryInterface(fg, &IID_IMediaControl, (void **)&mc);
                    CHECK(IFilterGraph_AddFilter(fg, flt, L"Audio") == S_OK, "AddFilter");
                    hr = IMediaControl_Pause(mc);
                    CHECK(hr == S_FALSE || hr == S_OK, "IMediaControl::Pause hr=0x%lx", (unsigned long)hr);

                    SleepBumpCtx bc2 = { slept, 60, 25000 };
                    HANDLE th2 = CreateThread(NULL, 0, tmr7_bump_thread, &bc2, 0, NULL);
                    uint64_t tg0 = mono_ms_now();
                    OAFilterState ost = 0;
                    hr = IMediaControl_GetState(mc, 350, &ost);
                    uint64_t dtg = mono_ms_now() - tg0;
                    WaitForSingleObject(th2, 1000);
                    CloseHandle(th2);
                    CHECK(hr == VFW_S_STATE_INTERMEDIATE, "IMediaControl::GetState hr=0x%lx", (unsigned long)hr);
                    CHECK(dtg >= 300, "TMR-7 FilterGraph::GetState(350) returned prematurely after %llu ms on simulated suspend", (unsigned long long)dtg);

                    IMediaControl_Stop(mc);
                    IMediaControl_Release(mc);
                    IFilterGraph_Release(fg);
                }
                IPin_Disconnect(in_pin);
                IPin_Disconnect(&src->iface);
            }
            IPin_Release(in_pin);
            IPin_Release(&src->iface);
            IBaseFilter_Release(flt);
        }
    }

    slept(0);
    CoUninitialize();
}

/* ================================================================ 5. UNF-5 */

static void test_unf5(void)
{
    BITMAPINFOHEADER bmi;
    UINT sz = 999;
    BOOL known = TRUE;

    /* 1. Stride > UINT32_MAX with biHeight == 0: old code did stride * 0 = 0 (S_OK!),
     *    tt_dib_size rejects stride > UINT32_MAX with INTSAFE_E_ARITHMETIC_OVERFLOW. */
    memset(&bmi, 0, sizeof bmi);
    bmi.biSize = sizeof bmi;
    bmi.biWidth = 0x7FFFFFFF;
    bmi.biHeight = 0;
    bmi.biPlanes = 1;
    bmi.biBitCount = 32;
    bmi.biCompression = BI_RGB;
    HRESULT hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == INTSAFE_E_ARITHMETIC_OVERFLOW && sz == 0 && known == FALSE,
          "UNF-5 stride overflow with h=0: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    /* 2. Stride > UINT32_MAX with biHeight = 1 */
    bmi.biWidth = 0x40000000;
    bmi.biHeight = 1;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == INTSAFE_E_ARITHMETIC_OVERFLOW && sz == 0 && known == FALSE,
          "UNF-5 stride=4GiB h=1: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    /* 3. Max width & INT32_MIN height (abs = 0x80000000) */
    bmi.biWidth = 0x7FFFFFFF;
    bmi.biHeight = (LONG)0x80000000u;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == INTSAFE_E_ARITHMETIC_OVERFLOW && sz == 0 && known == FALSE,
          "UNF-5 max w, INT_MIN h: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    /* 4. Product overflow (65536 * 65536 * 1 byte = 4GiB) */
    bmi.biWidth = 65536;
    bmi.biHeight = 65536;
    bmi.biBitCount = 8;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == INTSAFE_E_ARITHMETIC_OVERFLOW && sz == 0 && known == FALSE,
          "UNF-5 65536x65536x8bpp: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    /* 5. Valid edge cases */
    bmi.biWidth = 33; bmi.biHeight = -10; bmi.biBitCount = 1;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == S_OK && sz == 80 && known == TRUE, "UNF-5 33x-10x1bpp: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    bmi.biWidth = 100; bmi.biHeight = 0; bmi.biBitCount = 32;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == S_OK && sz == 0 && known == TRUE, "UNF-5 100x0x32bpp: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    bmi.biWidth = 0; bmi.biHeight = 10; bmi.biBitCount = 32;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == S_OK && sz == 0 && known == TRUE, "UNF-5 0x10x32bpp: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);

    bmi.biWidth = 1024; bmi.biHeight = 1024; bmi.biBitCount = 32;
    hr = MFCalculateBitmapImageSize(&bmi, sizeof bmi, &sz, &known);
    CHECK(hr == S_OK && sz == 4194304u && known == TRUE, "UNF-5 1024x1024x32bpp: hr=0x%lx sz=%u known=%d", (unsigned long)hr, sz, known);
}

/* ================================================================ 6. TMR-8 */

typedef struct DummyNotify {
    IMFMediaEngineNotify iface;
    LONG refs;
} DummyNotify;

static HRESULT WINAPI dn_qi(IMFMediaEngineNotify *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEngineNotify)) {
        *out = s; IMFMediaEngineNotify_AddRef(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dn_addref(IMFMediaEngineNotify *s) { return (ULONG)InterlockedIncrement(&((DummyNotify *)s)->refs); }
static ULONG WINAPI dn_release(IMFMediaEngineNotify *s) { return (ULONG)InterlockedDecrement(&((DummyNotify *)s)->refs); }
static HRESULT WINAPI dn_notify(IMFMediaEngineNotify *s, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)s; (void)ev; (void)p1; (void)p2; return S_OK;
}
static IMFMediaEngineNotifyVtbl g_dn_vtbl = { dn_qi, dn_addref, dn_release, dn_notify };

static int list_tids(DWORD *out, int cap)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (fd.cFileName[0] >= '0' && fd.cFileName[0] <= '9' && n < cap)
            out[n++] = (DWORD)strtoul(fd.cFileName, NULL, 10);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

static int64_t read_voluntary_switches(DWORD tid)
{
    char path[64], line[256];
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu\\status", (unsigned long)tid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int64_t val = -1;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "voluntary_ctxt_switches:", 24)) {
            val = _strtoi64(line + 24, NULL, 10);
            break;
        }
    }
    fclose(f);
    return val;
}

static int has_tid(const DWORD *a, int n, DWORD tid)
{
    for (int i = 0; i < n; i++) if (a[i] == tid) return 1;
    return 0;
}

static void test_tmr8(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    DWORD before[128], after[128];
    int nb = list_tids(before, 128);
    CHECK(nb > 0, "Z:\\proc\\self\\task readable");

    IMFMediaEngineClassFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "CoCreateInstance(MFMediaEngineClassFactory) hr=0x%lx", (unsigned long)hr);
    if (!fac) { MFShutdown(); CoUninitialize(); return; }

    DummyNotify dn = { { &g_dn_vtbl }, 1 };
    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&dn.iface);

    IMFMediaEngine *eng = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng);
    CHECK(hr == S_OK && eng, "MFMediaEngineClassFactory::CreateInstance hr=0x%lx", (unsigned long)hr);
    IMFAttributes_Release(attrs);
    IMFMediaEngineClassFactory_Release(fac);
    if (!eng) { MFShutdown(); CoUninitialize(); return; }

    IMFMediaEngineEx *ex = NULL;
    IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex);

    /* Wait briefly for worker thread to park */
    Sleep(150);
    int na = list_tids(after, 128);
    DWORD new_tids[32];
    int64_t c0[32];
    int nn = 0;
    for (int i = 0; i < na && nn < 32; i++) {
        if (!has_tid(before, nb, after[i])) {
            new_tids[nn] = after[i];
            c0[nn] = read_voluntary_switches(after[i]);
            nn++;
        }
    }
    CHECK(nn >= 1, "expected IMFMediaEngine worker thread (found %d new tids)", nn);

    /* Sleep 2.2s while engine is idle/paused: golden wakes every 1000ms (>= 2 switches),
     * fixed engine parks indefinitely on pthread_cond_wait (0 switches). */
    Sleep(2200);
    int64_t total_delta = 0;
    for (int i = 0; i < nn; i++) {
        int64_t c1 = read_voluntary_switches(new_tids[i]);
        if (c0[i] >= 0 && c1 >= c0[i]) total_delta += (c1 - c0[i]);
    }
    CHECK(total_delta == 0, "TMR-8 idle IMFMediaEngine worker woke %lld times in 2.2s (expected 0)", (long long)total_delta);

    /* Exercise EnableTimeUpdateTimer & SetTimelineMarkerTimer while idle + prompt Shutdown */
    if (ex) {
        CHECK(IMFMediaEngineEx_EnableTimeUpdateTimer(ex, FALSE) == S_OK, "EnableTimeUpdateTimer(FALSE)");
        CHECK(IMFMediaEngineEx_EnableTimeUpdateTimer(ex, TRUE) == S_OK, "EnableTimeUpdateTimer(TRUE)");
        CHECK(IMFMediaEngineEx_SetTimelineMarkerTimer(ex, 1.0) == S_OK, "SetTimelineMarkerTimer");
        CHECK(IMFMediaEngineEx_CancelTimelineMarkerTimer(ex) == S_OK, "CancelTimelineMarkerTimer");
        IMFMediaEngineEx_Release(ex);
    }

    uint64_t t0 = mono_ms_now();
    hr = IMFMediaEngine_Shutdown(eng);
    uint64_t dt = mono_ms_now() - t0;
    CHECK(hr == S_OK && dt < 500, "IMFMediaEngine::Shutdown hr=0x%lx dt=%llu ms", (unsigned long)hr, (unsigned long long)dt);
    IMFMediaEngine_Release(eng);

    MFShutdown();
    CoUninitialize();
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "dls4") || !strcmp(mode, "all")) test_dls4();
    if (!strcmp(mode, "dls5") || !strcmp(mode, "all")) test_dls5();
    if (!strcmp(mode, "dls12") || !strcmp(mode, "all")) test_dls12();
    if (!strcmp(mode, "tmr7") || !strcmp(mode, "all")) test_tmr7();
    if (!strcmp(mode, "unf5") || !strcmp(mode, "all")) test_unf5();
    if (!strcmp(mode, "tmr8") || !strcmp(mode, "all")) test_tmr8();

    if (g_fails) {
        printf("TEST_H7_MEDIA_DSHOW_1440 %s FAILED (%d failures)\n", mode, g_fails);
        return 1;
    }
    printf("TEST_H7_MEDIA_DSHOW_1440 %s OK\n", mode);
    return 0;
}
