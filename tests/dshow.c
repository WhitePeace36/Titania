/* DirectShow (src/quartz.cpp, src/dshow_*.cpp, src/qedit.cpp): the filter graph manager, the system
 * clock, the memory allocator, the File Source (Async), the renderers and the Sample Grabber, against the
 * SDK headers. Without arguments: the API without media (every function's success and failure cases).
 * "dshow.exe media" (clips made by tests/run_tests.sh with ffmpeg: dshow.mp4 = 64x48 H.264 at 10 fps,
 * top half red, bottom half blue, 2 s, with 440 Hz AAC stereo; dshow.avi = the same picture as MPEG-4
 * part 2 without sound; dshow.wav = 0.5 s of 8 kHz PCM; notmedia.txt): RenderFile to EC_COMPLETE,
 * sample grabber frames and their colours and orientation, seeking while running and paused,
 * Stop/Run resuming, the video window as a child of the application's window, VMR-9 windowless.
 * "dshow.exe vmr9" (a compositor and DXVK's d3d9): VMR-9 renderless with an application's
 * allocator-presenter that takes the frames as Direct3D 9 textures. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <dshow.h>
#include <dmo.h>
#include <qedit.h>
#include <d3d9.h>
#include <vmr9.h>
#include <evr.h>
#include <mferror.h>
#define NOAVIFILE
#define NOAVICAP
#define NOMSACM
#ifndef __CRT__NO_INLINE
#define __CRT__NO_INLINE
#endif
#define DRAWDIB_INCLUDE_STRETCHDIB
#include <vfw.h>
#include "parts.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

DEFINE_GUID(CLSID_NullRenderer, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(CLSID_EnhancedVideoRenderer_, 0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);
#define CLSID_EnhancedVideoRenderer CLSID_EnhancedVideoRenderer_
DEFINE_GUID(MEDIASUBTYPE_I420, 0x30323449, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(CLSID_TtFFmpegSplitter, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);

static IGraphBuilder *new_graph(void)
{
    IGraphBuilder *g = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g), S_OK);
    return g;
}
static IBaseFilter *new_filter(const CLSID *clsid)
{
    IBaseFilter *f = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    if (hr != S_OK) { printf("FAIL: CoCreateInstance {%08lx} = %#lx\n", clsid->Data1, (unsigned long)hr); fails++; }
    return f;
}
static void FreeMediaType(AM_MEDIA_TYPE *mt)
{
    if (mt->pbFormat) CoTaskMemFree(mt->pbFormat);
    if (mt->pUnk) IUnknown_Release(mt->pUnk);
    mt->pbFormat = NULL; mt->pUnk = NULL; mt->cbFormat = 0;
}
static void DeleteMediaType(AM_MEDIA_TYPE *mt) { FreeMediaType(mt); CoTaskMemFree(mt); }
static IPin *find_pin(IBaseFilter *f, PIN_DIRECTION want, int index)
{
    IEnumPins *e;
    IPin *p, *found = NULL;
    if (IBaseFilter_EnumPins(f, &e) != S_OK) return NULL;
    while (IEnumPins_Next(e, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION d;
        IPin_QueryDirection(p, &d);
        if (d == want && index-- == 0) { found = p; break; }
        IPin_Release(p);
    }
    IEnumPins_Release(e);
    return found;
}
static ULONG refcount(void *unk) { IUnknown_AddRef((IUnknown *)unk); return IUnknown_Release((IUnknown *)unk); }

/* ------------------------------------------------------------------ creation and interfaces */
static void test_classes(void)
{
    static const CLSID *const classes[] = { &CLSID_FilterGraph, &CLSID_FilterGraphNoThread, &CLSID_AsyncReader, &CLSID_VideoRenderer,
        &CLSID_VideoMixingRenderer, &CLSID_VideoMixingRenderer9, &CLSID_VideoRendererDefault, &CLSID_EnhancedVideoRenderer,
        &CLSID_DSoundRender, &CLSID_AudioRender, &CLSID_NullRenderer, &CLSID_SampleGrabber };
    for (unsigned i = 0; i < sizeof classes / sizeof *classes; i++) {
        IUnknown *u = NULL;
        HRESULT hr = CoCreateInstance(classes[i], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        if (hr != S_OK || !u) { printf("FAIL: class %u (%08lx) = %#lx\n", i, classes[i]->Data1, (unsigned long)hr); fails++; continue; }
        if (i >= 2) {
            IBaseFilter *f = NULL;
            CLSID c;
            CHECK(IUnknown_QueryInterface(u, &IID_IBaseFilter, (void **)&f) == S_OK);
            if (f) { CHECK(IBaseFilter_GetClassID(f, &c) == S_OK && (IsEqualGUID(&c, classes[i]) || i == 6)); CHECK_HR(IBaseFilter_GetClassID(f, NULL), E_POINTER); IBaseFilter_Release(f); }
        }
        CHECK(IUnknown_Release(u) == 0);
    }
    /* the graph's interfaces are one object */
    IGraphBuilder *g = new_graph();
    void *p;
    static const IID *const ifaces[] = { &IID_IFilterGraph, &IID_IFilterGraph2, &IID_IMediaControl, &IID_IMediaEvent, &IID_IMediaEventEx,
        &IID_IMediaSeeking, &IID_IMediaPosition, &IID_IBasicAudio, &IID_IBasicVideo, &IID_IBasicVideo2, &IID_IVideoWindow, &IID_IMediaFilter, &IID_IMediaEventSink };
    for (unsigned i = 0; i < sizeof ifaces / sizeof *ifaces; i++) {
        p = NULL;
        CHECK(IGraphBuilder_QueryInterface(g, ifaces[i], &p) == S_OK && p);
        if (p) {
            IUnknown *u2 = NULL;
            IUnknown_QueryInterface((IUnknown *)p, &IID_IUnknown, (void **)&u2);
            CHECK(u2 == (IUnknown *)g);
            IUnknown_Release(u2);
            IUnknown_Release((IUnknown *)p);
        }
    }
    CHECK_HR(IGraphBuilder_QueryInterface(g, &IID_IBaseFilter, &p), E_NOINTERFACE);
    CHECK(IGraphBuilder_Release(g) == 0);
    /* not a class */
    p = (void *)1;
    CHECK_HR(CoCreateInstance(&IID_IPin, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &p), REGDB_E_CLASSNOTREG);
}

/* ------------------------------------------------------------------ AMGetErrorText */
static void test_error_text(void)
{
    char buf[200];
    WCHAR wbuf[200];
    CHECK(AMGetErrorTextA(VFW_E_NOT_CONNECTED, buf, sizeof buf) > 0 && strstr(buf, "not connected"));
    CHECK(AMGetErrorTextW(VFW_E_CANNOT_RENDER, wbuf, 200) > 0 && wbuf[0]);
    CHECK(AMGetErrorTextA(VFW_E_NOT_CONNECTED, buf, 5) == 0);           /* too small */
    CHECK(AMGetErrorTextA(VFW_E_NOT_CONNECTED, NULL, 100) == 0);
    CHECK(AMGetErrorTextA(0x12345678, buf, sizeof buf) == 0);            /* unknown */
}

/* ------------------------------------------------------------------ the system clock */
static void test_clock(void)
{
    IReferenceClock *c = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&c), S_OK);
    if (!c) return;
    REFERENCE_TIME t1 = 0, t2 = 0;
    CHECK_HR(IReferenceClock_GetTime(c, NULL), E_POINTER);
    CHECK(SUCCEEDED(IReferenceClock_GetTime(c, &t1)) && t1 > 0);
    Sleep(20);
    CHECK(IReferenceClock_GetTime(c, &t2) == S_OK && t2 - t1 >= 150000 && t2 - t1 < 10000000);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), sem = CreateSemaphoreW(NULL, 0, 100, NULL);
    DWORD_PTR cookie = 0, pc = 0;
    CHECK_HR(IReferenceClock_AdviseTime(c, t2, 300000, 0, &cookie), E_OUTOFMEMORY);   /* a NULL event (Win11 26100) */
    CHECK_HR(IReferenceClock_AdviseTime(c, t2, 300000, (HEVENT)ev, NULL), E_POINTER);
    CHECK_HR(IReferenceClock_AdviseTime(c, -t2, 0, (HEVENT)ev, &cookie), E_INVALIDARG);
    CHECK_HR(IReferenceClock_AdvisePeriodic(c, t2, 0, (HSEMAPHORE)sem, &pc), E_INVALIDARG);
    DWORD start = GetTickCount();
    CHECK(SUCCEEDED(IReferenceClock_GetTime(c, &t2)));
    CHECK_HR(IReferenceClock_AdviseTime(c, t2, 300000 /* 30 ms */, (HEVENT)ev, &cookie), S_OK);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && GetTickCount() - start >= 20);
    CHECK_HR(IReferenceClock_Unadvise(c, cookie), S_FALSE);   /* fired: gone */
    CHECK_HR(IReferenceClock_AdvisePeriodic(c, t2, 100000 /* 10 ms */, (HSEMAPHORE)sem, &pc), S_OK);
    Sleep(120);
    CHECK_HR(IReferenceClock_Unadvise(c, pc), S_OK);
    LONG prev = 0;
    ReleaseSemaphore(sem, 1, &prev);
    CHECK(prev >= 5);   /* about 12 periods */
    CHECK_HR(IReferenceClock_Unadvise(c, 12345), S_FALSE);
    /* an advise in the future that is cancelled does not fire */
    IReferenceClock_GetTime(c, &t2);
    CHECK_HR(IReferenceClock_AdviseTime(c, t2, 500000, (HEVENT)ev, &cookie), S_OK);
    CHECK_HR(IReferenceClock_Unadvise(c, cookie), S_OK);
    CHECK(WaitForSingleObject(ev, 100) == WAIT_TIMEOUT);
    CloseHandle(ev); CloseHandle(sem);
    CHECK(IReferenceClock_Release(c) == 0);
}

/* ------------------------------------------------------------------ the memory allocator and samples */
static void test_allocator(void)
{
    IMemAllocator *a = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&a), S_OK);
    if (!a) return;
    ALLOCATOR_PROPERTIES req = { 2, 100, 0, 0 }, act;
    IMediaSample *s1 = NULL, *s2 = NULL, *s3 = NULL;
    CHECK_HR(IMemAllocator_GetBuffer(a, &s1, NULL, NULL, 0), VFW_E_NOT_COMMITTED);
    CHECK_HR(IMemAllocator_Commit(a), VFW_E_SIZENOTSET);
    CHECK_HR(IMemAllocator_SetProperties(a, &req, &act), VFW_E_BADALIGN);
    req.cbAlign = 3;
    CHECK_HR(IMemAllocator_SetProperties(a, &req, &act), VFW_E_BADALIGN);
    req.cbAlign = 16;
    CHECK_HR(IMemAllocator_SetProperties(a, &req, NULL), E_POINTER);   /* a NULL request faults (wave_1010) */
    CHECK_HR(IMemAllocator_SetProperties(a, &req, &act), S_OK);
    CHECK(act.cBuffers == 2 && act.cbBuffer >= 100 && act.cbAlign == 16);
    CHECK_HR(IMemAllocator_Commit(a), S_OK);
    ALLOCATOR_PROPERTIES act2 = act;
    CHECK_HR(IMemAllocator_SetProperties(a, &req, &act2), VFW_E_ALREADY_COMMITTED);
    CHECK(act2.cBuffers == 0 && act2.cbBuffer == 0);
    CHECK_HR(IMemAllocator_GetBuffer(a, &s1, NULL, NULL, 0), S_OK);
    CHECK_HR(IMemAllocator_GetBuffer(a, &s2, NULL, NULL, 0), S_OK);
    CHECK_HR(IMemAllocator_GetBuffer(a, &s3, NULL, NULL, AM_GBF_NOWAIT), VFW_E_TIMEOUT);
    if (s1 && s2) {
        BYTE *p = NULL;
        REFERENCE_TIME st = 5, en = 7;
        CHECK(IMediaSample_GetPointer(s1, &p) == S_OK && p && ((ULONG_PTR)p & 15) == 0);
        CHECK(IMediaSample_GetSize(s1) == act.cbBuffer);
        CHECK_HR(IMediaSample_GetTime(s1, &st, &en), VFW_E_SAMPLE_TIME_NOT_SET);
        REFERENCE_TIME a1 = 100, a2 = 200;
        CHECK_HR(IMediaSample_SetTime(s1, &a1, &a2), S_OK);
        CHECK(IMediaSample_GetTime(s1, &st, &en) == S_OK && st == 100 && en == 200);
        CHECK_HR(IMediaSample_SetTime(s1, &a1, NULL), S_OK);
        CHECK(IMediaSample_GetTime(s1, &st, &en) == VFW_S_NO_STOP_TIME && st == 100 && en == 101);
        CHECK_HR(IMediaSample_SetActualDataLength(s1, act.cbBuffer + 1), VFW_E_BUFFER_OVERFLOW);
        CHECK(IMediaSample_SetActualDataLength(s1, 10) == S_OK && IMediaSample_GetActualDataLength(s1) == 10);
        CHECK(IMediaSample_IsSyncPoint(s1) == S_FALSE && IMediaSample_SetSyncPoint(s1, TRUE) == S_OK && IMediaSample_IsSyncPoint(s1) == S_OK);
        CHECK(IMediaSample_IsDiscontinuity(s1) == S_FALSE && IMediaSample_SetDiscontinuity(s1, TRUE) == S_OK && IMediaSample_IsDiscontinuity(s1) == S_OK);
        LONGLONG m1, m2;
        CHECK_HR(IMediaSample_GetMediaTime(s1, &m1, &m2), VFW_E_MEDIA_TIME_NOT_SET);
        AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)1;
        CHECK(IMediaSample_GetMediaType(s1, &mt) == S_FALSE && !mt);
        /* a sample back in the pool is reset */
        IMediaSample_Release(s1);
        CHECK_HR(IMemAllocator_GetBuffer(a, &s3, NULL, NULL, 0), S_OK);
        CHECK(s3 && IMediaSample_IsSyncPoint(s3) == S_FALSE && IMediaSample_GetTime(s3, &st, &en) == VFW_E_SAMPLE_TIME_NOT_SET);
        /* decommit with samples out: GetBuffer fails at once, the outstanding ones still release */
        CHECK_HR(IMemAllocator_Decommit(a), S_OK);
        CHECK_HR(IMemAllocator_GetBuffer(a, &s1, NULL, NULL, 0), VFW_E_NOT_COMMITTED);
        CHECK_HR(IMemAllocator_SetProperties(a, &req, &act), VFW_E_BUFFERS_OUTSTANDING);
        IMediaSample_Release(s2);
        IMediaSample_Release(s3);
        CHECK_HR(IMemAllocator_SetProperties(a, &req, &act), S_OK);
    }
    CHECK(IMemAllocator_Release(a) == 0);
}

/* ------------------------------------------------------------------ the graph without media */
static void test_graph(void)
{
    IGraphBuilder *g = new_graph();
    IFilterGraph2 *g2 = NULL;
    IGraphBuilder_QueryInterface(g, &IID_IFilterGraph2, (void **)&g2);
    IBaseFilter *n1 = new_filter(&CLSID_NullRenderer), *n2 = new_filter(&CLSID_NullRenderer), *f = NULL;
    /* AddFilter, names */
    CHECK_HR(IGraphBuilder_AddFilter(g, NULL, L"x"), E_POINTER);
    CHECK_HR(IGraphBuilder_AddFilter(g, n1, L"null"), S_OK);
    CHECK(refcount(n1) == 2);
    CHECK_HR(IGraphBuilder_AddFilter(g, n1, L"null"), S_OK);   /* once more: taken again (Win11 26100), one entry still */
    CHECK_HR(IGraphBuilder_AddFilter(g, n2, L"null"), VFW_S_DUPLICATE_NAME);
    FILTER_INFO fi;
    CHECK(IBaseFilter_QueryFilterInfo(n2, &fi) == S_OK && !wcscmp(fi.achName, L"null 0001") && fi.pGraph == (IFilterGraph *)g);
    if (fi.pGraph) IFilterGraph_Release(fi.pGraph);
    CHECK_HR(IGraphBuilder_FindFilterByName(g, L"null", &f), S_OK);
    CHECK(f == n1);
    if (f) IBaseFilter_Release(f);
    f = (IBaseFilter *)1;
    CHECK_HR(IGraphBuilder_FindFilterByName(g, L"none", &f), VFW_E_NOT_FOUND);
    CHECK(!f);
    CHECK_HR(IGraphBuilder_FindFilterByName(g, NULL, &f), E_POINTER);
    /* EnumFilters: the newest first */
    IEnumFilters *ef;
    IBaseFilter *fs[3] = { 0 };
    ULONG got = 0;
    CHECK_HR(IGraphBuilder_EnumFilters(g, &ef), S_OK);
    CHECK(IEnumFilters_Next(ef, 3, fs, &got) == S_FALSE && got == 2 && fs[0] == n2 && fs[1] == n1);
    for (ULONG i = 0; i < got; i++) IBaseFilter_Release(fs[i]);
    CHECK_HR(IEnumFilters_Next(ef, 2, fs, NULL), E_POINTER);
    CHECK_HR(IEnumFilters_Reset(ef), S_OK);
    CHECK_HR(IEnumFilters_Skip(ef, 5), S_FALSE);
    IEnumFilters_Release(ef);
    /* filter state through the graph */
    IMediaControl *mc;
    IMediaEventEx *me;
    IMediaFilter *mf;
    IMediaSeeking *ms;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    OAFilterState st = 99;
    CHECK_HR(IMediaControl_GetState(mc, 0, NULL), E_POINTER);
    CHECK(IMediaControl_GetState(mc, 0, &st) == S_OK && st == State_Stopped);
    CHECK_HR(IMediaControl_Run(mc), S_OK);   /* unconnected renderers are ready at once */
    CHECK(IMediaControl_GetState(mc, 100, &st) == S_OK && st == State_Running);
    FILTER_STATE fst;
    CHECK(IBaseFilter_GetState(n1, 0, &fst) == S_OK && fst == State_Running);
    IReferenceClock *clk = NULL;
    CHECK(IMediaFilter_GetSyncSource(mf, &clk) == S_OK && clk);   /* the default clock */
    IReferenceClock *fclk = NULL;
    CHECK(IBaseFilter_GetSyncSource(n1, &fclk) == S_OK && fclk == clk);
    if (fclk) IReferenceClock_Release(fclk);
    if (clk) IReferenceClock_Release(clk);
    CHECK_HR(IMediaFilter_SetSyncSource(mf, NULL), VFW_E_NOT_STOPPED);
    CHECK_HR(IGraphBuilder_RemoveFilter(g, NULL), E_POINTER);
    LONG code;
    CHECK(IMediaEventEx_WaitForCompletion(me, 10, &code) == S_OK && code == EC_COMPLETE);
    CHECK_HR(IMediaControl_Pause(mc), S_OK);
    CHECK(IMediaControl_GetState(mc, 0, &st) == S_OK && st == State_Paused);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK(IMediaControl_GetState(mc, 0, &st) == S_OK && st == State_Stopped);
    CHECK_HR(IMediaEventEx_WaitForCompletion(me, 0, &code), VFW_E_WRONG_STATE);
    /* no clock: the renderers present at once */
    CHECK_HR(IMediaFilter_SetSyncSource(mf, NULL), S_OK);
    clk = (IReferenceClock *)1;
    CHECK(IMediaFilter_GetSyncSource(mf, &clk) == S_FALSE && !clk);
    /* events */
    LONG_PTR p1, p2;
    OAEVENT h = 0;
    CHECK(IMediaEventEx_GetEventHandle(me, &h) == S_OK && h);
    CHECK_HR(IMediaEventEx_GetEventHandle(me, NULL), E_POINTER);
    int saw_complete = 0;
    while (IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK) {
        if (code == EC_COMPLETE) saw_complete++;
        else CHECK(code == EC_CLOCK_CHANGED);
    }
    CHECK(saw_complete == 1);
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);
    DWORD t0 = GetTickCount();
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 50), E_ABORT);
    CHECK(GetTickCount() - t0 >= 40);
    IMediaEventSink *sink;
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventSink, (void **)&sink);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_USERABORT, 1, 2), S_OK);
    CHECK(WaitForSingleObject((HANDLE)h, 0) == WAIT_OBJECT_0);
    CHECK(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK && code == EC_USERABORT && p1 == 1 && p2 == 2);
    CHECK(WaitForSingleObject((HANDLE)h, 0) == WAIT_TIMEOUT);
    CHECK_HR(IMediaEventEx_FreeEventParams(me, code, p1, p2), S_OK);
    /* default handling: EC_REPAINT is handled, EC_COMPLETE counted per renderer */
    CHECK_HR(IMediaEventSink_Notify(sink, EC_REPAINT, 0, 0), S_OK);
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);
    CHECK_HR(IMediaEventEx_CancelDefaultHandling(me, EC_REPAINT), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_REPAINT, 0, 0), S_OK);
    CHECK(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK && code == EC_REPAINT);
    CHECK_HR(IMediaEventEx_RestoreDefaultHandling(me, EC_REPAINT), S_OK);
    CHECK_HR(IMediaEventEx_CancelDefaultHandling(me, 0x12345), E_INVALIDARG);
    /* regression: handled by default, but they could not be cancelled */
    CHECK_HR(IMediaEventEx_CancelDefaultHandling(me, EC_VMR_RENDERDEVICE_SET), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_VMR_RENDERDEVICE_SET, 1, 0), S_OK);
    CHECK(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK && code == EC_VMR_RENDERDEVICE_SET);
    CHECK_HR(IMediaEventEx_RestoreDefaultHandling(me, EC_VMR_RENDERDEVICE_SET), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_VMR_RENDERDEVICE_SET, 1, 0), S_OK);
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);
    CHECK_HR(IMediaEventEx_CancelDefaultHandling(me, EC_CLOCK_UNSET), S_OK);
    /* regression: cancelling one code cancelled the default handling of the others too */
    CHECK_HR(IMediaEventSink_Notify(sink, EC_VMR_RENDERDEVICE_SET, 1, 0), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_ACTIVATE, 0, 0), S_OK);
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_CLOCK_UNSET, 0, 0), S_OK);
    CHECK(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK && code == EC_CLOCK_UNSET);
    CHECK_HR(IMediaEventEx_RestoreDefaultHandling(me, EC_CLOCK_UNSET), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_CLOCK_UNSET, 0, 0), S_OK);
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);
    /* notify flags and window */
    LONG fl = 5;
    CHECK(IMediaEventEx_GetNotifyFlags(me, &fl) == S_OK && fl == 0);
    CHECK_HR(IMediaEventEx_SetNotifyFlags(me, 2), E_INVALIDARG);
    CHECK_HR(IMediaEventEx_SetNotifyFlags(me, AM_MEDIAEVENT_NONOTIFY), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_USERABORT, 0, 0), S_OK);
    CHECK(WaitForSingleObject((HANDLE)h, 0) == WAIT_TIMEOUT);   /* the handle stays unsignalled */
    CHECK_HR(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0), E_ABORT);   /* not queued while notification is off */
    CHECK_HR(IMediaEventEx_SetNotifyFlags(me, 0), S_OK);
    HWND w = CreateWindowExW(0, L"STATIC", L"notify", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK_HR(IMediaEventEx_SetNotifyWindow(me, (OAHWND)w, WM_APP + 7, 0x55), S_OK);
    CHECK_HR(IMediaEventSink_Notify(sink, EC_USERABORT, 0, 0), S_OK);
    MSG m;
    CHECK(PeekMessageW(&m, w, WM_APP + 7, WM_APP + 7, PM_REMOVE) && m.lParam == 0x55);
    CHECK(IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK && code == EC_USERABORT);
    CHECK_HR(IMediaEventEx_SetNotifyWindow(me, 0, 0, 0), S_OK);
    DestroyWindow(w);
    IMediaEventSink_Release(sink);
    /* forwarders without a renderer that has them */
    IVideoWindow *vw;
    IBasicAudio *ba;
    IGraphBuilder_QueryInterface(g, &IID_IVideoWindow, (void **)&vw);
    IGraphBuilder_QueryInterface(g, &IID_IBasicAudio, (void **)&ba);
    LONG v;
    CHECK_HR(IVideoWindow_get_Visible(vw, &v), E_NOINTERFACE);
    CHECK_HR(IBasicAudio_get_Volume(ba, &v), E_NOTIMPL);
    IVideoWindow_Release(vw);
    IBasicAudio_Release(ba);
    /* seeking with renderers that have nothing upstream */
    LONGLONG d;
    GUID tf;
    CHECK_HR(IMediaSeeking_GetDuration(ms, &d), E_NOTIMPL);
    CHECK_HR(IMediaSeeking_GetDuration(ms, NULL), E_POINTER);
    CHECK(IMediaSeeking_GetTimeFormat(ms, &tf) == S_OK && IsEqualGUID(&tf, &TIME_FORMAT_MEDIA_TIME));
    CHECK_HR(IMediaSeeking_IsFormatSupported(ms, &TIME_FORMAT_MEDIA_TIME), S_OK);
    CHECK_HR(IMediaSeeking_IsFormatSupported(ms, &TIME_FORMAT_BYTE), S_FALSE);
    CHECK_HR(IMediaSeeking_SetTimeFormat(ms, &TIME_FORMAT_BYTE), E_NOTIMPL);
    CHECK_HR(IMediaSeeking_SetRate(ms, 0), E_INVALIDARG);
    LONGLONG cur = 0;
    CHECK_HR(IMediaSeeking_SetPositions(ms, NULL, AM_SEEKING_AbsolutePositioning, NULL, 0), E_POINTER);
    CHECK_HR(IMediaSeeking_ConvertTimeFormat(ms, &cur, NULL, 5, &TIME_FORMAT_MEDIA_TIME), S_OK);
    CHECK(cur == 5);
    /* connections need stopped filters, pins of the graph's filters */
    IBaseFilter *grab = new_filter(&CLSID_SampleGrabber);
    IPin *gout = find_pin(grab, PINDIR_OUTPUT, 0), *nin = find_pin(n1, PINDIR_INPUT, 0), *gin = find_pin(grab, PINDIR_INPUT, 0);
    CHECK(gout && nin && gin);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, gout, nin, NULL), VFW_E_NOT_IN_GRAPH);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, nin, gin, NULL), VFW_E_INVALID_DIRECTION);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, NULL, nin, NULL), E_POINTER);
    CHECK_HR(IGraphBuilder_AddFilter(g, grab, NULL), S_OK);
    CHECK(IBaseFilter_QueryFilterInfo(grab, &fi) == S_OK && fi.achName[0]);   /* a generated name */
    if (fi.pGraph) IFilterGraph_Release(fi.pGraph);
    /* the grabber's output proposes nothing before its input is connected; the null renderer accepts anything */
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Video; mt.subtype = MEDIASUBTYPE_RGB32; mt.formattype = FORMAT_None;
    CHECK_HR(IGraphBuilder_ConnectDirect(g, gout, nin, &mt), S_OK);
    IPin *peer = NULL;
    CHECK(IPin_ConnectedTo(gout, &peer) == S_OK && peer == nin);
    if (peer) IPin_Release(peer);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, gout, nin, &mt), VFW_E_ALREADY_CONNECTED);
    AM_MEDIA_TYPE cmt;
    CHECK(IPin_ConnectionMediaType(nin, &cmt) == S_OK && IsEqualGUID(&cmt.subtype, &MEDIASUBTYPE_RGB32));
    FreeMediaType(&cmt);
    /* a connected renderer waits for its first sample: the transition is not complete */
    CHECK_HR(IMediaControl_Pause(mc), S_FALSE);
    CHECK(IMediaControl_GetState(mc, 0, &st) == VFW_S_STATE_INTERMEDIATE && st == State_Paused);
    CHECK_HR(IGraphBuilder_Disconnect(g, nin), VFW_E_NOT_STOPPED);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK_HR(IGraphBuilder_Disconnect(g, nin), S_OK);
    CHECK_HR(IGraphBuilder_Disconnect(g, nin), S_FALSE);
    CHECK_HR(IGraphBuilder_Disconnect(g, gout), S_OK);
    CHECK_HR(IPin_ConnectedTo(gout, &peer), VFW_E_NOT_CONNECTED);
    CHECK(!peer);
    CHECK_HR(IPin_ConnectionMediaType(gout, &cmt), VFW_E_NOT_CONNECTED);
    /* Render of a pin that proposes no types */
    CHECK_HR(IGraphBuilder_Render(g, gin), VFW_E_INVALID_DIRECTION);
    /* RemoveFilter */
    CHECK_HR(IGraphBuilder_RemoveFilter(g, grab), S_OK);
    CHECK(IBaseFilter_QueryFilterInfo(grab, &fi) == S_OK && !fi.pGraph);
    CHECK_HR(IGraphBuilder_RemoveFilter(g, grab), S_OK);
    IPin_Release(gout); IPin_Release(nin); IPin_Release(gin);
    IBaseFilter_Release(grab);
    /* files */
    CHECK_HR(IGraphBuilder_RenderFile(g, L"no such file.avi", NULL), VFW_E_NOT_FOUND);
    CHECK_HR(IGraphBuilder_RenderFile(g, NULL, NULL), E_POINTER);
    f = (IBaseFilter *)1;
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"no such file.avi", L"src", &f), VFW_E_NOT_FOUND);   /* (Win11 26100) */
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"C:\\no such folder\\x.avi", L"src", &f), VFW_E_NOT_FOUND);
    /* a missing file whose extension names a type (Win11 26100: quartz filtergraph.c:5471) */
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"doesnt_exist.mp3", L"src", &f), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"", L"src", &f), VFW_E_NOT_FOUND);   /* (sweep131 addsource.*.empty) */
    /* a URL without a source filter for its protocol: as it was, Windows was not asked yet (RED3-16) */
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"http://127.0.0.1:9/x.avi", L"src", &f), HRESULT_FROM_WIN32(ERROR_INVALID_NAME));
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"mms://127.0.0.1/x", L"src", &f), HRESULT_FROM_WIN32(ERROR_INVALID_NAME));
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"C:\\bad|name.wav", L"src", &f), VFW_E_NOT_FOUND);
    CHECK_HR(IGraphBuilder_RenderFile(g, L"C:\\bad|name.wav", NULL), VFW_E_NOT_FOUND);
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"C:\\windows", L"src", &f), HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED));   /* a folder */
    CHECK(f == (IBaseFilter *)1);   /* left alone on failure (Windows) */
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"x", L"src", NULL), E_POINTER);
    CHECK_HR(IFilterGraph2_RenderEx(g2, NULL, 2, NULL), E_INVALIDARG);
    IMediaSeeking_Release(ms);
    IMediaFilter_Release(mf);
    IMediaEventEx_Release(me);
    IMediaControl_Release(mc);
    IFilterGraph2_Release(g2);
    CHECK(IGraphBuilder_Release(g) == 0);
    /* the graph released its filters */
    CHECK(IBaseFilter_QueryFilterInfo(n1, &fi) == S_OK && !fi.pGraph);
    CHECK(IBaseFilter_Release(n1) == 0);
    CHECK(IBaseFilter_Release(n2) == 0);
}

/* ------------------------------------------------------------------ filters without media */
static HRESULT WINAPI ds_mock_qi(IPin *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ds_mock_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI ds_mock_enot(IPin *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ds_mock_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static IPinVtbl ds_mock_pin_vtbl = {
    .QueryInterface = ds_mock_qi,
    .AddRef = ds_mock_ref,
    .Release = ds_mock_ref,
    .Connect = (void *)ds_mock_enot,
    .ReceiveConnection = (void *)ds_mock_enot,
    .Disconnect = (void *)ds_mock_enot,
    .ConnectedTo = (void *)ds_mock_enot,
    .ConnectionMediaType = (void *)ds_mock_enot,
    .QueryPinInfo = (void *)ds_mock_enot,
    .QueryDirection = ds_mock_dir,
    .QueryId = (void *)ds_mock_enot,
    .QueryAccept = (void *)ds_mock_enot,
    .EnumMediaTypes = (void *)ds_mock_enot,
    .QueryInternalConnections = (void *)ds_mock_enot,
    .EndOfStream = (void *)ds_mock_enot,
    .BeginFlush = (void *)ds_mock_enot,
    .EndFlush = (void *)ds_mock_enot,
    .NewSegment = (void *)ds_mock_enot,
};

static void test_filters(void)
{
    /* the File Source (Async) */
    IBaseFilter *src = new_filter(&CLSID_AsyncReader);
    IFileSourceFilter *fsf = NULL;
    CHECK(IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fsf) == S_OK);
    LPOLESTR name = (LPOLESTR)1;
    CHECK(IFileSourceFilter_GetCurFile(fsf, &name, NULL) == S_OK && !name);
    CHECK_HR(IFileSourceFilter_GetCurFile(fsf, NULL, NULL), E_POINTER);
    CHECK_HR(IFileSourceFilter_Load(fsf, NULL, NULL), E_POINTER);
    CHECK_HR(IFileSourceFilter_Load(fsf, L"missing.mp4", NULL), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    CHECK_HR(IFileSourceFilter_Load(fsf, self, NULL), S_OK);
    CHECK_HR(IFileSourceFilter_Load(fsf, self, NULL), E_UNEXPECTED);   /* once */
    AM_MEDIA_TYPE mt;
    CHECK(IFileSourceFilter_GetCurFile(fsf, &name, &mt) == S_OK && name && !wcscmp(name, self) && IsEqualGUID(&mt.majortype, &MEDIATYPE_Stream));
    CoTaskMemFree(name);
    if (mt.pbFormat) CoTaskMemFree(mt.pbFormat);
    IPin *out = find_pin(src, PINDIR_OUTPUT, 0);
    IAsyncReader *ar = NULL;
    CHECK(out && IPin_QueryInterface(out, &IID_IAsyncReader, (void **)&ar) == S_OK);
    if (ar) {
        LONGLONG total = 0, avail = 0;
        BYTE head[2];
        CHECK(IAsyncReader_Length(ar, &total, &avail) == S_OK && total > 1024 && avail == total);
        CHECK(IAsyncReader_SyncRead(ar, 0, 2, head) == S_OK && head[0] == 'M' && head[1] == 'Z');   /* this program */
        CHECK_HR(IAsyncReader_SyncRead(ar, total - 1, 2, head), S_FALSE);   /* short */
        CHECK_HR(IAsyncReader_SyncRead(ar, 0, 2, NULL), E_POINTER);
        IAsyncReader_Release(ar);
    }
    WCHAR *id = NULL;
    CHECK(IPin_QueryId(out, &id) == S_OK && !wcscmp(id, L"Output"));
    CoTaskMemFree(id);
    IPin *p2 = NULL;
    CHECK(IBaseFilter_FindPin(src, L"Output", &p2) == S_OK && p2 == out);
    if (p2) IPin_Release(p2);
    CHECK_HR(IBaseFilter_FindPin(src, L"Input", &p2), VFW_E_NOT_FOUND);
    IPin_Release(out);
    IFileSourceFilter_Release(fsf);
    CHECK(IBaseFilter_Release(src) == 0);

    /* the Sample Grabber */
    IBaseFilter *gf = new_filter(&CLSID_SampleGrabber);
    ISampleGrabber *sg = NULL;
    CHECK(IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg) == S_OK);
    if (sg) {
        LONG size = 0;
        CHECK_HR(ISampleGrabber_GetCurrentBuffer(sg, &size, NULL), E_INVALIDARG);   /* not buffering */
        CHECK_HR(ISampleGrabber_SetBufferSamples(sg, TRUE), S_OK);
        CHECK_HR(ISampleGrabber_GetCurrentBuffer(sg, &size, NULL), VFW_E_WRONG_STATE);   /* nothing yet */
        CHECK_HR(ISampleGrabber_GetCurrentBuffer(sg, NULL, NULL), E_POINTER);
        CHECK_HR(ISampleGrabber_GetConnectedMediaType(sg, &mt), VFW_E_NOT_CONNECTED);
        CHECK_HR(ISampleGrabber_GetConnectedMediaType(sg, NULL), VFW_E_NOT_CONNECTED);   /* the connection first (Win11 26100) */
        CHECK_HR(ISampleGrabber_SetMediaType(sg, NULL), E_POINTER);
        CHECK_HR(ISampleGrabber_SetCallback(sg, NULL, 2), E_INVALIDARG);
        CHECK_HR(ISampleGrabber_SetCallback(sg, NULL, 1), S_OK);
        CHECK_HR(ISampleGrabber_SetOneShot(sg, FALSE), S_OK);
        IMediaSample *s = (IMediaSample *)1;
        CHECK_HR(ISampleGrabber_GetCurrentSample(sg, &s), E_NOTIMPL);
        ISampleGrabber_Release(sg);
    }
    CHECK(IBaseFilter_Release(gf) == 0);

    /* VMR-9 configuration */
    IBaseFilter *vmr = new_filter(&CLSID_VideoMixingRenderer9);
    IVMRFilterConfig9 *cfg = NULL;
    IVMRWindowlessControl9 *wl = NULL;
    IVMRSurfaceAllocatorNotify9 *an = NULL;
    IVideoWindow *vw = NULL;
    CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg) == S_OK);
    if (cfg) {
        DWORD mode = 0, n = 5;
        CHECK(IVMRFilterConfig9_GetRenderingMode(cfg, &mode) == S_OK && mode == VMR9Mode_Windowed);
        CHECK_HR(IVMRFilterConfig9_GetRenderingMode(cfg, NULL), E_POINTER);
        CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, 3), E_INVALIDARG);
        CHECK(IVMRFilterConfig9_GetNumberOfStreams(cfg, &n) == VFW_E_VMR_NOT_IN_MIXER_MODE);
        CHECK_HR(IVMRFilterConfig9_SetNumberOfStreams(cfg, 0), E_INVALIDARG);
        CHECK_HR(IVMRFilterConfig9_SetNumberOfStreams(cfg, 1), S_OK);
        CHECK_HR(IVMRFilterConfig9_SetNumberOfStreams(cfg, 2), VFW_E_WRONG_STATE);   /* once */
        CHECK(IVMRFilterConfig9_GetNumberOfStreams(cfg, &n) == S_OK && n == 1);
        CHECK_HR(IBaseFilter_QueryInterface(vmr, &IID_IVMRWindowlessControl9, (void **)&wl), E_NOINTERFACE);   /* windowed */
        CHECK_HR(IBaseFilter_QueryInterface(vmr, &IID_IVMRSurfaceAllocatorNotify9, (void **)&an), E_NOINTERFACE);
        CHECK_HR(IBaseFilter_QueryInterface(vmr, &IID_IVideoWindow, (void **)&vw), S_OK);
        LONG v;
        if (vw) { CHECK_HR(IVideoWindow_get_Visible(vw, &v), VFW_E_NOT_CONNECTED); IVideoWindow_Release(vw); }   /* no window before a connection */
        CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Windowless), S_OK);
        CHECK_HR(IBaseFilter_QueryInterface(vmr, &IID_IVideoWindow, (void **)&vw), E_NOINTERFACE);
        CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRWindowlessControl9, (void **)&wl) == S_OK);
        if (wl) {
            RECT r = { 0, 0, 10, 10 };
            DWORD ar = 7;
            CHECK_HR(IVMRWindowlessControl9_SetVideoClippingWindow(wl, (HWND)0x1234), E_INVALIDARG);
            CHECK_HR(IVMRWindowlessControl9_SetVideoPosition(wl, NULL, NULL), E_POINTER);
            CHECK_HR(IVMRWindowlessControl9_SetVideoPosition(wl, NULL, &r), S_OK);
            CHECK_HR(IVMRWindowlessControl9_SetAspectRatioMode(wl, 5), E_INVALIDARG);
            CHECK(IVMRWindowlessControl9_GetAspectRatioMode(wl, &ar) == S_OK && ar == VMR9ARMode_None);
            BYTE *dib = (BYTE *)1;
            CHECK_HR(IVMRWindowlessControl9_GetCurrentImage(wl, NULL), E_POINTER);
            CHECK(IVMRWindowlessControl9_GetCurrentImage(wl, &dib) == E_FAIL && !dib);   /* no frame */
            IVMRWindowlessControl9_Release(wl);
        }
        /* Win11 10.0.26100: SetRenderingMode cannot change mode once set (VFW_E_WRONG_STATE) */
        CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Renderless), VFW_E_WRONG_STATE);
        IVMRFilterConfig9_Release(cfg);
    }
    CHECK(IBaseFilter_Release(vmr) == 0);

    /* Fresh VMR-9 instance for renderless mode */
    vmr = new_filter(&CLSID_VideoMixingRenderer9);
    if (vmr && IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg) == S_OK) {
        CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Renderless), S_OK);
        CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRSurfaceAllocatorNotify9, (void **)&an) == S_OK);
        if (an) {
            VMR9AllocationInfo info = { 0 };
            DWORD n1 = 1;
            IDirect3DSurface9 *surf;
            CHECK_HR(IVMRSurfaceAllocatorNotify9_SetD3DDevice(an, NULL, NULL), E_POINTER);
            CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, NULL, &n1, &surf), E_POINTER);
            info.dwWidth = info.dwHeight = 16;
            n1 = 0;
            CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n1, &surf), E_INVALIDARG);
            n1 = 1;
            CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n1, &surf), E_FAIL);   /* no device */
            IVMRSurfaceAllocatorNotify9_Release(an);
        }
        IVMRFilterConfig9_Release(cfg);
    }
    CHECK(IBaseFilter_Release(vmr) == 0);

    /* On Win11 10.0.26100, VideoRenderer's IVideoWindow methods return VFW_E_NOT_CONNECTED until the input pin connects */
    IBaseFilter *vr = new_filter(&CLSID_VideoRenderer);
    if (vr && IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw) == S_OK) {
        LONG v = 5;
        BSTR cap = NULL;
        CHECK_HR(IVideoWindow_get_Visible(vw, &v), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_put_Visible(vw, 2), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_get_Caption(vw, &cap), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_get_Caption(vw, NULL), E_POINTER);
        CHECK_HR(IVideoWindow_put_WindowStyle(vw, WS_OVERLAPPED | WS_VSCROLL), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_put_AutoShow(vw, 3), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_get_AutoShow(vw, &v), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_SetWindowPosition(vw, 10, 20, 200, 150), VFW_E_NOT_CONNECTED);
        LONG l, t, w, h;
        CHECK_HR(IVideoWindow_GetWindowPosition(vw, &l, &t, &w, &h), VFW_E_NOT_CONNECTED);
        CHECK_HR(IVideoWindow_GetWindowPosition(vw, NULL, &t, &w, &h), E_POINTER);
        CHECK_HR(IVideoWindow_put_Owner(vw, (OAHWND)0x1234), VFW_E_NOT_CONNECTED);
        OAHWND o = 5;
        CHECK_HR(IVideoWindow_get_Owner(vw, &o), VFW_E_NOT_CONNECTED);
        IBasicVideo *bv = NULL;
        CHECK(IBaseFilter_QueryInterface(vr, &IID_IBasicVideo, (void **)&bv) == S_OK);
        if (bv) { CHECK_HR(IBasicVideo_get_VideoWidth(bv, &v), VFW_E_NOT_CONNECTED); IBasicVideo_Release(bv); }
        IVideoWindow_Release(vw);
    }
    if (vr) CHECK(IBaseFilter_Release(vr) == 0);

    /* VMR-7: windowless with a colour key; no renderless mode (its allocator-presenters are DirectDraw) */
    IBaseFilter *vmr7 = new_filter(&CLSID_VideoMixingRenderer);
    IVMRFilterConfig *cfg7 = NULL;
    if (vmr7 && IBaseFilter_QueryInterface(vmr7, &IID_IVMRFilterConfig, (void **)&cfg7) == S_OK) {
        IVMRWindowlessControl *wl7 = NULL;
        DWORD mode = 0, key = 0;
        CHECK_HR(IBaseFilter_QueryInterface(vmr7, &IID_IVMRFilterConfig9, (void **)&wl7), E_NOINTERFACE);
        CHECK(IVMRFilterConfig_GetRenderingMode(cfg7, &mode) == S_OK && mode == VMRMode_Windowed);
        CHECK_HR(IVMRFilterConfig_SetRenderingMode(cfg7, VMRMode_Windowless), S_OK);
        CHECK(IBaseFilter_QueryInterface(vmr7, &IID_IVMRWindowlessControl, (void **)&wl7) == S_OK);
        if (wl7) {
            CHECK_HR(IVMRWindowlessControl_SetColorKey(wl7, 0x00FF00FF), S_OK);
            CHECK(IVMRWindowlessControl_GetColorKey(wl7, &key) == S_OK && key == 0x00FF00FF);
            CHECK_HR(IVMRWindowlessControl_GetColorKey(wl7, NULL), E_POINTER);
            LONG w = 5, h = 5;
            CHECK(IVMRWindowlessControl_GetNativeVideoSize(wl7, &w, &h, NULL, NULL) == S_OK && w == 0 && h == 0);   /* not connected */
            CHECK_HR(IVMRWindowlessControl_GetNativeVideoSize(wl7, NULL, NULL, NULL, NULL), E_POINTER);
            IVMRWindowlessControl_Release(wl7);
        }
        IVMRFilterConfig_Release(cfg7);
    }
    if (vmr7) CHECK(IBaseFilter_Release(vmr7) == 0);

    /* EVR: the display control through IMFGetService */
    IBaseFilter *evr = new_filter(&CLSID_EnhancedVideoRenderer);
    IMFGetService *gs = NULL;
    if (evr && IBaseFilter_QueryInterface(evr, &IID_IMFGetService, (void **)&gs) == S_OK) {
        IMFVideoDisplayControl *dc = NULL;
        void *p = (void *)1;
        CHECK_HR(IMFGetService_GetService(gs, &IID_IUnknown, &IID_IMFVideoDisplayControl, &p), MF_E_UNSUPPORTED_SERVICE);
        CHECK_HR(IMFGetService_GetService(gs, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, NULL), E_POINTER);
        CHECK(IMFGetService_GetService(gs, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc) == S_OK && dc);
        if (dc) {
            HWND hw = (HWND)1;
            CHECK(IMFVideoDisplayControl_GetVideoWindow(dc, &hw) == S_OK && !hw);
            CHECK_HR(IMFVideoDisplayControl_SetVideoWindow(dc, (HWND)0x1234), E_INVALIDARG);
            MFVideoNormalizedRect bad = { 0, 0, 2, 1 };
            CHECK_HR(IMFVideoDisplayControl_SetVideoPosition(dc, &bad, NULL), E_INVALIDARG);
            CHECK_HR(IMFVideoDisplayControl_SetVideoPosition(dc, NULL, NULL), E_POINTER);
            CHECK_HR(IMFVideoDisplayControl_SetAspectRatioMode(dc, 0x100), E_INVALIDARG);
            /* failed GetCurrentImage clears *dib / *size (no stale caller values) */
            BITMAPINFOHEADER bih = { 0 };
            BYTE *dib = (BYTE *)1; DWORD dsz = 7;
            CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dsz, NULL) == E_INVALIDARG && !dib && !dsz);
            bih.biSize = sizeof bih; dib = (BYTE *)1; dsz = 7;
            CHECK(IMFVideoDisplayControl_GetCurrentImage(dc, &bih, &dib, &dsz, NULL) == E_FAIL && !dib && !dsz);   /* no frame */
            IMFVideoDisplayControl_Release(dc);
        }
        IMFGetService_Release(gs);
    }
    IEVRFilterConfig *ec = NULL;
    if (evr && IBaseFilter_QueryInterface(evr, &IID_IEVRFilterConfig, (void **)&ec) == S_OK) {
        DWORD n = 0;
        CHECK(IEVRFilterConfig_GetNumberOfStreams(ec, &n) == S_OK && n == 1);
        CHECK_HR(IEVRFilterConfig_SetNumberOfStreams(ec, 0), E_INVALIDARG);
        CHECK_HR(IEVRFilterConfig_GetNumberOfStreams(ec, NULL), E_POINTER);
        IEVRFilterConfig_Release(ec);
    }
    if (evr) CHECK(IBaseFilter_Release(evr) == 0);

    /* audio renderers: IBasicAudio ranges */
    IBaseFilter *ds = new_filter(&CLSID_DSoundRender);
    IBasicAudio *ba = NULL;
    if (ds && IBaseFilter_QueryInterface(ds, &IID_IBasicAudio, (void **)&ba) == S_OK) {
        LONG v = 1;
        CHECK(IBasicAudio_get_Volume(ba, &v) == S_OK && v == 0);
        CHECK_HR(IBasicAudio_put_Volume(ba, 1), E_INVALIDARG);
        CHECK_HR(IBasicAudio_put_Volume(ba, -10001), E_INVALIDARG);
        CHECK(IBasicAudio_put_Volume(ba, -500) == S_OK && IBasicAudio_get_Volume(ba, &v) == S_OK && v == -500);
        CHECK_HR(IBasicAudio_put_Balance(ba, 10001), E_INVALIDARG);
        CHECK(IBasicAudio_put_Balance(ba, -300) == S_OK && IBasicAudio_get_Balance(ba, &v) == S_OK && v == -300);
        CHECK_HR(IBasicAudio_get_Balance(ba, NULL), E_POINTER);
        IBasicAudio_Release(ba);
    }
    IAMFilterMiscFlags *mf = NULL;
    if (ds && IBaseFilter_QueryInterface(ds, &IID_IAMFilterMiscFlags, (void **)&mf) == S_OK) {
        CHECK(IAMFilterMiscFlags_GetMiscFlags(mf) == AM_FILTER_MISC_FLAGS_IS_RENDERER);
        IAMFilterMiscFlags_Release(mf);
    }
    if (ds) CHECK(IBaseFilter_Release(ds) == 0);

    /* Medium #23 & M1: AudioRenderer (DSoundRender) with nAvgBytesPerSec == 0, < nBlockAlign, or low rate (<16 Hz) */
    {
        IPin mock_out = { &ds_mock_pin_vtbl };
        static const DWORD test_abps[3] = { 0, 1, 0 };
        static const DWORD test_rates[3] = { 48000, 48000, 8 };
        for (int k = 0; k < 3; k++) {
            IBaseFilter *ar = new_filter(&CLSID_DSoundRender);
            CHECK(ar != NULL);
            if (!ar) continue;
            IPin *in = find_pin(ar, PINDIR_INPUT, 0);
            IMemInputPin *mi = NULL;
            CHECK(in && IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mi) == S_OK && mi);
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof wf);
            wf.wFormatTag = WAVE_FORMAT_PCM;
            wf.nChannels = 2;
            wf.nSamplesPerSec = test_rates[k];
            wf.wBitsPerSample = 16;
            wf.nBlockAlign = 4;
            wf.nAvgBytesPerSec = test_abps[k];
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            mt.formattype = FORMAT_WaveFormatEx;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = 4;
            mt.cbFormat = sizeof wf;
            mt.pbFormat = (BYTE *)&wf;
            CHECK_HR(IPin_QueryAccept(in, &mt), S_OK);
            HRESULT hr = IPin_ReceiveConnection(in, &mock_out, &mt);
            CHECK(hr == S_OK);
            if (hr == S_OK && mi) {
                IMemAllocator *alloc = NULL;
                ALLOCATOR_PROPERTIES req = { 2, 1024, 4, 0 }, act;
                CHECK(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc) == S_OK && alloc);
                CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK);
                CHECK(IMemAllocator_Commit(alloc) == S_OK);
                CHECK_HR(IBaseFilter_Run(ar, 0), S_OK);
                IMediaSample *smp = NULL;
                if (IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0) == S_OK && smp) {
                    BYTE *p = NULL;
                    IMediaSample_GetPointer(smp, &p);
                    DWORD bytes = test_rates[k] < 16 ? 32 : 256;
                    memset(p, 0, bytes);
                    IMediaSample_SetActualDataLength(smp, (LONG)bytes);
                    CHECK_HR(IMemInputPin_Receive(mi, smp), S_OK);
                    IMediaSample_Release(smp);
                }
                CHECK_HR(IBaseFilter_Stop(ar), S_OK);
                IMemAllocator_Decommit(alloc);
                IMemAllocator_Release(alloc);
                IPin_Disconnect(in);
            }
            /* Overflowing nSamplesPerSec * nBlockAlign must be rejected */
            wf.nSamplesPerSec = 0x20000000u;
            wf.nAvgBytesPerSec = 0;
            CHECK_HR(IPin_QueryAccept(in, &mt), S_FALSE);
            if (mi) IMemInputPin_Release(mi);
            if (in) IPin_Release(in);
            CHECK(IBaseFilter_Release(ar) == 0);
        }
    }
}

/* ------------------------------------------------------------------ media */
typedef struct {
    ISampleGrabberCB iface;
    LONG frames;
    LONGLONG first_media, last_media;
    REFERENCE_TIME first_time;
    BYTE first[64 * 48 * 4];
    LONG first_len;
    BOOL record;
} Grab;
static HRESULT WINAPI cb_qi(ISampleGrabberCB *This, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ISampleGrabberCB)) { *out = This; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cb_addref(ISampleGrabberCB *This) { (void)This; return 2; }
static ULONG WINAPI cb_release(ISampleGrabberCB *This) { (void)This; return 1; }
static HRESULT WINAPI cb_sample(ISampleGrabberCB *This, double t, IMediaSample *s)
{
    Grab *g = (Grab *)This;
    LONGLONG a, b;
    REFERENCE_TIME st, en;
    if (IMediaSample_GetMediaTime(s, &a, &b) == S_OK) { if (!g->frames) g->first_media = a; g->last_media = a; }
    if (!g->frames && IMediaSample_GetTime(s, &st, &en) >= 0) g->first_time = st;
    if (!g->frames) {
        BYTE *p;
        IMediaSample_GetPointer(s, &p);
        g->first_len = IMediaSample_GetActualDataLength(s);
        if (g->first_len <= (LONG)sizeof g->first) memcpy(g->first, p, g->first_len);
    }
    (void)t;
    InterlockedIncrement(&g->frames);
    return S_OK;
}
static HRESULT WINAPI cb_buffer(ISampleGrabberCB *This, double t, BYTE *p, LONG n)
{
    Grab *g = (Grab *)This;
    if (!g->frames && n <= (LONG)sizeof g->first) { memcpy(g->first, p, n); g->first_len = n; g->first_time = (REFERENCE_TIME)(t * 1e7); }
    InterlockedIncrement(&g->frames);
    return S_OK;
}
static ISampleGrabberCBVtbl cb_vtbl = { cb_qi, cb_addref, cb_release, cb_sample, cb_buffer };

static int near_(int a, int b) { return a - b < 40 && b - a < 40; }
/* BGR(X) pixel near red / blue */
static int is_red(const BYTE *p) { return near_(p[0], 0) && near_(p[1], 0) && p[2] > 200; }
static int is_blue(const BYTE *p) { return p[0] > 200 && near_(p[1], 0) && near_(p[2], 0); }

/* waits for EC_COMPLETE (or another end) while dispatching messages; returns the code or 0 */
static LONG wait_end(IMediaEventEx *me, DWORD ms)
{
    DWORD start = GetTickCount();
    OAEVENT h;
    IMediaEventEx_GetEventHandle(me, &h);
    while (GetTickCount() - start < ms) {
        MsgWaitForMultipleObjects(1, (HANDLE *)&h, FALSE, 20, QS_ALLINPUT);
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        LONG code; LONG_PTR p1, p2;
        while (IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK) {
            IMediaEventEx_FreeEventParams(me, code, p1, p2);
            if (code == EC_COMPLETE || code == EC_ERRORABORT || code == EC_USERABORT) return code;
        }
    }
    return 0;
}
static int count_filters(IGraphBuilder *g)
{
    IEnumFilters *e;
    IBaseFilter *f;
    int n = 0;
    IGraphBuilder_EnumFilters(g, &e);
    while (IEnumFilters_Next(e, 1, &f, NULL) == S_OK) { n++; IBaseFilter_Release(f); }
    IEnumFilters_Release(e);
    return n;
}
static BOOL has_filter(IGraphBuilder *g, const CLSID *clsid)
{
    IEnumFilters *e;
    IBaseFilter *f;
    BOOL found = FALSE;
    IGraphBuilder_EnumFilters(g, &e);
    while (IEnumFilters_Next(e, 1, &f, NULL) == S_OK) {
        CLSID c;
        if (IBaseFilter_GetClassID(f, &c) == S_OK && IsEqualGUID(&c, clsid)) found = TRUE;
        IBaseFilter_Release(f);
    }
    IEnumFilters_Release(e);
    return found;
}

/* RenderFile, Run to EC_COMPLETE in real time (the default renderers: video window, DirectSound) */
static void test_renderfile(const WCHAR *file, BOOL video, BOOL audio, double secs)
{
    IGraphBuilder *g = new_graph();
    IMediaControl *mc; IMediaEventEx *me; IMediaSeeking *ms; IMediaPosition *mp;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    IGraphBuilder_QueryInterface(g, &IID_IMediaPosition, (void **)&mp);
    CHECK_HR(IGraphBuilder_RenderFile(g, file, NULL), S_OK);
    CHECK(has_filter(g, &CLSID_AsyncReader) && has_filter(g, &CLSID_TtFFmpegSplitter));
    CHECK(!video || has_filter(g, &CLSID_VideoRendererDefault) || has_filter(g, &CLSID_VideoMixingRenderer));
    CHECK(!audio || has_filter(g, &CLSID_DSoundRender));
    CHECK(count_filters(g) == 2 + video + audio);
    LONGLONG d = 0;
    REFTIME rd = 0;
    CHECK(IMediaSeeking_GetDuration(ms, &d) == S_OK && d > (secs - 0.1) * 1e7 && d < (secs + 0.2) * 1e7);
    CHECK(IMediaPosition_get_Duration(mp, &rd) == S_OK && rd > secs - 0.1 && rd < secs + 0.2);
    DWORD caps = 0;
    CHECK(IMediaSeeking_GetCapabilities(ms, &caps) == S_OK && (caps & AM_SEEKING_CanSeekAbsolute) && (caps & AM_SEEKING_CanGetDuration));
    LONG can = 0;
    CHECK(IMediaPosition_CanSeekBackward(mp, &can) == S_OK && can == OATRUE);
    if (video) {
        IBasicVideo *bv;
        LONG w = 0, h = 0;
        IGraphBuilder_QueryInterface(g, &IID_IBasicVideo, (void **)&bv);
        CHECK(IBasicVideo_GetVideoSize(bv, &w, &h) == S_OK && w == 64 && h == 48);
        REFTIME ft = 0;
        CHECK(IBasicVideo_get_AvgTimePerFrame(bv, &ft) == S_OK && ft > 0.09 && ft < 0.11);
        IBasicVideo_Release(bv);
        IVideoWindow *vw;
        IGraphBuilder_QueryInterface(g, &IID_IVideoWindow, (void **)&vw);
        LONG v = 1;
        CHECK(IVideoWindow_get_Visible(vw, &v) == S_OK && v == OAFALSE);   /* shown by Pause (AutoShow) */
        IVideoWindow_Release(vw);
    }
    if (audio) {
        IBasicAudio *ba;
        IGraphBuilder_QueryInterface(g, &IID_IBasicAudio, (void **)&ba);
        CHECK_HR(IBasicAudio_put_Volume(ba, -1000), S_OK);
        IBasicAudio_Release(ba);
    }
    DWORD t0 = GetTickCount();
    HRESULT hr = IMediaControl_Run(mc);
    CHECK(hr == S_OK || hr == S_FALSE);
    OAFilterState st;
    CHECK(IMediaControl_GetState(mc, 2000, &st) == S_OK && st == State_Running);
    if (video) {
        IVideoWindow *vw;
        LONG v = 0;
        IGraphBuilder_QueryInterface(g, &IID_IVideoWindow, (void **)&vw);
        CHECK(IVideoWindow_get_Visible(vw, &v) == S_OK && v == OATRUE);
        IVideoWindow_Release(vw);
    }
    LONG code = 0;
    CHECK(wait_end(me, 10000) == EC_COMPLETE);
    DWORD el = GetTickCount() - t0;
    if (el < (DWORD)(secs * 1000) - 250 || el > (DWORD)(secs * 1000) + 2000) { printf("FAIL: %ls played in %lu ms\n", file, el); fails++; }
    CHECK(IMediaEventEx_WaitForCompletion(me, 0, &code) == S_OK && code == EC_COMPLETE);
    LONGLONG cur = 0;
    CHECK(IMediaSeeking_GetCurrentPosition(ms, &cur) == S_OK && cur > d - 1500000 && cur <= d);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    IMediaPosition_Release(mp);
    IMediaSeeking_Release(ms);
    IMediaEventEx_Release(me);
    IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
}

/* the audio renderer takes the whole clip and its EndOfStream while paused: Run still completes when the clip
 * has played (bug: EC_COMPLETE at once, 1 ms after Run, also after an IMediaControl::Run that waited for cueing) */
static void test_paused_eos(const WCHAR *file, double secs)
{
    IGraphBuilder *g = new_graph();
    IMediaControl *mc; IMediaEventEx *me;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    CHECK_HR(IGraphBuilder_RenderFile(g, file, NULL), S_OK);
    OAFilterState st;
    CHECK(SUCCEEDED(IMediaControl_Pause(mc)));
    CHECK(IMediaControl_GetState(mc, 2000, &st) == S_OK && st == State_Paused);
    Sleep(300);   /* the source delivers the rest and EndOfStream to the paused renderer */
    DWORD t0 = GetTickCount();
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 10000) == EC_COMPLETE);
    DWORD el = GetTickCount() - t0;
    if (el < (DWORD)(secs * 1000) - 250 || el > (DWORD)(secs * 1000) + 2000) { printf("FAIL: %ls after a paused end of stream: %lu ms\n", file, el); fails++; }
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    IMediaEventEx_Release(me);
    IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
}

/* the Sample Grabber with a type set, before a Null Renderer, without a clock (as fast as possible) */
static void test_grabber(const GUID *sub, int bpp)
{
    IGraphBuilder *g = new_graph();
    IBaseFilter *gf = new_filter(&CLSID_SampleGrabber), *nr = new_filter(&CLSID_NullRenderer), *src = NULL;
    ISampleGrabber *sg;
    IMediaControl *mc; IMediaEventEx *me; IMediaFilter *mf;
    Grab grab = { { &cb_vtbl } };
    IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Video; mt.subtype = *sub;
    CHECK_HR(ISampleGrabber_SetMediaType(sg, &mt), S_OK);
    CHECK_HR(ISampleGrabber_SetBufferSamples(sg, TRUE), S_OK);
    CHECK_HR(ISampleGrabber_SetCallback(sg, &grab.iface, 0), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(g, gf, L"grabber"), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(g, nr, L"null"), S_OK);
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"dshow.mp4", L"source", &src), S_OK);
    /* the source's output: the splitter is added; its video pin goes to the grabber already in the graph */
    IPin *sout = find_pin(src, PINDIR_OUTPUT, 0), *gout = find_pin(gf, PINDIR_OUTPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    IPin *gin = find_pin(gf, PINDIR_INPUT, 0);
    IBaseFilter *spl = new_filter(&CLSID_TtFFmpegSplitter);
    CHECK_HR(IGraphBuilder_AddFilter(g, spl, L"splitter"), S_OK);
    IPin *spin = find_pin(spl, PINDIR_INPUT, 0);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, sout, spin, NULL), S_OK);
    IPin *vpin = NULL, *apin = NULL;
    CHECK_HR(IBaseFilter_FindPin(spl, L"Video", &vpin), S_OK);
    CHECK_HR(IBaseFilter_FindPin(spl, L"Audio", &apin), S_OK);
    /* the splitter's pin types: uncompressed video, top choice RGB32 */
    IEnumMediaTypes *et;
    AM_MEDIA_TYPE *pmt = NULL;
    CHECK(vpin && IPin_EnumMediaTypes(vpin, &et) == S_OK);
    if (vpin) {
        CHECK(IEnumMediaTypes_Next(et, 1, &pmt, NULL) == S_OK && IsEqualGUID(&pmt->subtype, &MEDIASUBTYPE_RGB32) && IsEqualGUID(&pmt->formattype, &FORMAT_VideoInfo));
        if (pmt) {
            VIDEOINFOHEADER *vi = (VIDEOINFOHEADER *)pmt->pbFormat;
            CHECK(vi->bmiHeader.biWidth == 64 && vi->bmiHeader.biHeight == 48 && vi->AvgTimePerFrame == 1000000);
            DeleteMediaType(pmt);
        }
        IEnumMediaTypes_Release(et);
    }
    CHECK_HR(IGraphBuilder_Connect(g, vpin, gin), S_OK);
    CHECK_HR(IGraphBuilder_Connect(g, gout, nin), S_OK);
    AM_MEDIA_TYPE cmt;
    CHECK(ISampleGrabber_GetConnectedMediaType(sg, &cmt) == S_OK && IsEqualGUID(&cmt.subtype, sub));
    VIDEOINFOHEADER *vih = (VIDEOINFOHEADER *)cmt.pbFormat;
    CHECK(vih && vih->bmiHeader.biBitCount == bpp && vih->bmiHeader.biHeight == 48);
    FreeMediaType(&cmt);
    /* audio: a second null renderer */
    IBaseFilter *nr2 = new_filter(&CLSID_NullRenderer);
    CHECK_HR(IGraphBuilder_AddFilter(g, nr2, L"null audio"), S_OK);
    IPin *n2in = find_pin(nr2, PINDIR_INPUT, 0);
    CHECK_HR(IGraphBuilder_Connect(g, apin, n2in), S_OK);
    CHECK_HR(IMediaFilter_SetSyncSource(mf, NULL), S_OK);
    DWORD t0 = GetTickCount();
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 10000) == EC_COMPLETE);
    CHECK(GetTickCount() - t0 < 1500);   /* no clock: faster than real time */
    CHECK(grab.frames >= 19 && grab.frames <= 21);
    CHECK(grab.first_time == 0 && grab.first_media == 0 && grab.last_media >= 18000000);
    int stride = ((64 * bpp / 8) + 3) & ~3;
    if (bpp >= 24) {
        /* bottom-up: the first row in memory is the picture's bottom (blue) */
        CHECK(grab.first_len == stride * 48);
        CHECK(is_blue(grab.first + 2 * stride + 10 * (bpp / 8)));
        CHECK(is_red(grab.first + 45 * stride + 10 * (bpp / 8)));
    } else if (IsEqualGUID(sub, &MEDIASUBTYPE_I420)) {
        /* planar YUV is top-down: Y of red ~81, of blue ~41 */
        CHECK(grab.first_len == 64 * 48 * 3 / 2);
        CHECK(near_(grab.first[5 * 64 + 10], 81) && near_(grab.first[40 * 64 + 10], 41));
        CHECK(grab.first[5 * 64 + 10] > grab.first[40 * 64 + 10] + 20);
    }
    LONG size = 0;
    CHECK(ISampleGrabber_GetCurrentBuffer(sg, &size, NULL) == S_OK && size == grab.first_len);
    BYTE *buf = malloc(size);
    LONG small = 10;
    CHECK_HR(ISampleGrabber_GetCurrentBuffer(sg, &small, (LONG *)buf), E_OUTOFMEMORY);
    CHECK_HR(ISampleGrabber_GetCurrentBuffer(sg, &size, (LONG *)buf), S_OK);
    free(buf);

    /* seeking while running: the next frame is from the new position */
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    IReferenceClock *clk = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&clk), S_OK);
    CHECK_HR(IMediaFilter_SetSyncSource(mf, clk), S_OK);
    IMediaSeeking *ms;
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    LONGLONG pos = 0, stop = 0;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning), S_OK);
    grab.frames = 0;
    t0 = GetTickCount();
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    Sleep(500);
    CHECK(grab.frames >= 3 && grab.frames <= 8);   /* real time: ~5 frames */
    pos = 15000000;
    grab.frames = 0;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime, NULL, AM_SEEKING_NoPositioning), S_OK);
    CHECK(pos == 15000000);
    LONGLONG cur = 0;
    /* regression: right after the seek the position was before it (the run starts 10 ms ahead) */
    CHECK(IMediaSeeking_GetCurrentPosition(ms, &cur) == S_OK && cur >= 15000000 && cur < 16000000);
    CHECK(wait_end(me, 3000) == EC_COMPLETE);
    CHECK(GetTickCount() - t0 < 1700);   /* 0.5 s, then the last 0.5 s */
    CHECK(grab.frames >= 4 && grab.frames <= 6 && grab.first_media >= 14000000 && grab.first_media <= 15000000);
    CHECK(IMediaSeeking_GetPositions(ms, &cur, &stop) == S_OK && stop == 20000000);
    /* seeking while paused: the frame at the new position arrives before Run */
    CHECK_HR(IMediaControl_Pause(mc), S_OK);
    grab.frames = 0;
    pos = 10000000;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning), S_OK);
    OAFilterState st;
    CHECK(IMediaControl_GetState(mc, 3000, &st) == S_OK && st == State_Paused);
    CHECK(grab.frames >= 1 && grab.first_media >= 9000000 && grab.first_media <= 10000000);
    /* Stop keeps the position: Run resumes there */
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK(IMediaSeeking_GetCurrentPosition(ms, &cur) == S_OK && cur >= 9000000 && cur <= 11000000);
    grab.frames = 0;
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 3000) == EC_COMPLETE);
    CHECK(grab.frames >= 9 && grab.frames <= 12 && grab.first_media >= 9000000);
    /* a stop position: EC_COMPLETE there */
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    pos = 0; stop = 5000000;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, &stop, AM_SEEKING_AbsolutePositioning), S_OK);
    grab.frames = 0;
    t0 = GetTickCount();
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 3000) == EC_COMPLETE);
    CHECK(GetTickCount() - t0 < 1200 && grab.frames >= 4 && grab.frames <= 6);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    /* one-shot: one frame, then the end */
    stop = 20000000; pos = 0;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, &stop, AM_SEEKING_AbsolutePositioning), S_OK);
    CHECK_HR(ISampleGrabber_SetOneShot(sg, TRUE), S_OK);
    grab.frames = 0;
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    LONG code = wait_end(me, 3000);
    CHECK(code == EC_COMPLETE || grab.frames == 1);
    CHECK(grab.frames == 1);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    IMediaSeeking_Release(ms);
    IReferenceClock_Release(clk);

    IPin_Release(sout); IPin_Release(gout); IPin_Release(nin); IPin_Release(gin); IPin_Release(spin); IPin_Release(n2in);
    if (vpin) IPin_Release(vpin);
    if (apin) IPin_Release(apin);
    IBaseFilter_Release(src); IBaseFilter_Release(spl); IBaseFilter_Release(nr2);
    ISampleGrabber_SetCallback(sg, NULL, 0);
    ISampleGrabber_Release(sg);
    IMediaFilter_Release(mf); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
    CHECK(IBaseFilter_Release(gf) == 0);
    CHECK(IBaseFilter_Release(nr) == 0);
}

static LRESULT WINAPI app_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static HWND app_window(const WCHAR *title, BOOL show)
{
    static ATOM atom;
    if (!atom) {
        WNDCLASSW wc = { 0 };
        wc.lpfnWndProc = app_proc;
        wc.lpszClassName = L"dshow test";
        wc.hbrBackground = GetStockObject(BLACK_BRUSH);
        atom = RegisterClassW(&wc);
    }
    HWND h = CreateWindowExW(0, L"dshow test", title, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    if (show) { ShowWindow(h, SW_SHOW); UpdateWindow(h); }
    return h;
}
static void pump(DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(5);
    }
}

/* the default renderer's window as a child of the application's window; IBasicVideo::GetCurrentImage */
static void test_video_window(void)
{
    HWND app = app_window(L"owner", TRUE);
    IGraphBuilder *g = new_graph();
    IMediaControl *mc; IMediaEventEx *me; IVideoWindow *vw; IBasicVideo *bv;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IVideoWindow, (void **)&vw);
    IGraphBuilder_QueryInterface(g, &IID_IBasicVideo, (void **)&bv);
    CHECK_HR(IGraphBuilder_RenderFile(g, L"dshow.avi", NULL), S_OK);   /* video only */
    CHECK_HR(IVideoWindow_put_Owner(vw, (OAHWND)app), S_OK);
    CHECK_HR(IVideoWindow_put_WindowStyle(vw, WS_CHILD | WS_CLIPSIBLINGS), S_OK);
    HWND child = FindWindowExW(app, NULL, L"VideoRenderer", NULL);
    CHECK(child != NULL);
    OAHWND owner = 0;
    LONG style = 0;
    CHECK(IVideoWindow_get_Owner(vw, &owner) == S_OK && (HWND)owner == app);
    CHECK(IVideoWindow_get_WindowStyle(vw, &style) == S_OK && (style & WS_CHILD));
    CHECK(child && GetParent(child) == app && (GetWindowLongW(child, GWL_STYLE) & WS_CHILD));
    CHECK_HR(IVideoWindow_SetWindowPosition(vw, 16, 8, 128, 96), S_OK);
    RECT rc = { 0 };
    if (child) { GetWindowRect(child, &rc); MapWindowPoints(NULL, app, (POINT *)&rc, 2); }
    CHECK(rc.left == 16 && rc.top == 8 && rc.right - rc.left == 128 && rc.bottom - rc.top == 96);
    LONG l, t, w, h;
    CHECK(IVideoWindow_GetWindowPosition(vw, &l, &t, &w, &h) == S_OK && l == 16 && t == 8 && w == 128 && h == 96);
    /* a drain gets the window's mouse messages */
    CHECK_HR(IVideoWindow_put_MessageDrain(vw, (OAHWND)app), S_OK);
    OAHWND dr = 0;
    CHECK(IVideoWindow_get_MessageDrain(vw, &dr) == S_OK && (HWND)dr == app);
    /* paused: the first frame is there */
    CHECK(SUCCEEDED(IMediaControl_Pause(mc)));
    OAFilterState st;
    CHECK(IMediaControl_GetState(mc, 3000, &st) == S_OK && st == State_Paused);
    LONG v = 0;
    CHECK(IVideoWindow_get_Visible(vw, &v) == S_OK && v == OATRUE);
    CHECK(child && IsWindowVisible(child));
    LONG size = 0;
    CHECK(IBasicVideo_GetCurrentImage(bv, &size, NULL) == S_OK && size == (LONG)(sizeof(BITMAPINFOHEADER) + 64 * 48 * 4));
    LONG *img = malloc(size);
    LONG small = 100;
    CHECK_HR(IBasicVideo_GetCurrentImage(bv, &small, img), S_OK);   /* VMR7 (Win11 26100): copies *size bytes and returns S_OK */
    CHECK_HR(IBasicVideo_GetCurrentImage(bv, &size, img), S_OK);
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)img;
    BYTE *bits = (BYTE *)(bih + 1);
    CHECK(bih->biWidth == 64 && bih->biHeight == 48 && bih->biBitCount == 32);
    CHECK(is_blue(bits + 2 * 256 + 40) && is_red(bits + 45 * 256 + 40));   /* bottom-up DIB */
    free(img);
    /* source and destination rectangles */
    CHECK_HR(IBasicVideo_SetSourcePosition(bv, 0, 0, 65, 48), E_INVALIDARG);
    CHECK_HR(IBasicVideo_SetSourcePosition(bv, 0, 0, 64, 24), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultSource(bv), S_FALSE);
    CHECK(IBasicVideo_get_SourceHeight(bv, &v) == S_OK && v == 24);
    CHECK_HR(IBasicVideo_SetDefaultSourcePosition(bv), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultSource(bv), S_OK);
    CHECK_HR(IBasicVideo_SetDestinationPosition(bv, 0, 0, 0, 10), E_INVALIDARG);
    CHECK(IBasicVideo_GetDestinationPosition(bv, &l, &t, &w, &h) == S_OK && w == 128 && h == 96);   /* the client area */
    CHECK_HR(IBasicVideo_put_DestinationWidth(bv, 64), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultDestination(bv), S_FALSE);
    CHECK_HR(IBasicVideo_SetDefaultDestinationPosition(bv), S_OK);
    /* full screen and back to the child */
    CHECK_HR(IVideoWindow_put_FullScreenMode(vw, OATRUE), S_OK);
    CHECK(IVideoWindow_get_FullScreenMode(vw, &v) == S_OK && v == OATRUE);
    CHECK(child && !GetParent(child));
    CHECK_HR(IVideoWindow_put_FullScreenMode(vw, OAFALSE), S_OK);
    CHECK(child && GetParent(child) == app);
    /* regression (on a compositor): the full-screen surface's late configure resized the child again */
    pump(300);
    l = t = w = h = -1;
    IVideoWindow_GetWindowPosition(vw, &l, &t, &w, &h);
    if (l != 16 || t != 8 || w != 128 || h != 96) { printf("FAIL: after full screen the window is at %ld,%ld %ldx%ld\n", l, t, w, h); fails++; }
    CHECK_HR(IVideoWindow_put_FullScreenMode(vw, 7), E_INVALIDARG);
    DWORD t0 = GetTickCount();
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 6000) == EC_COMPLETE);
    CHECK(GetTickCount() - t0 > 1500);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    /* back to top-level before the owner goes (the documented order) */
    CHECK_HR(IVideoWindow_put_Visible(vw, OAFALSE), S_OK);
    CHECK_HR(IVideoWindow_put_Owner(vw, 0), S_OK);
    CHECK(child && !(GetWindowLongW(child, GWL_STYLE) & WS_CHILD));
    /* WS_EX_TOPMOST goes through the z-order (SetWindowLong alone keeps it); the full-screen fallback relies on it */
    LONG ex = 0;
    CHECK_HR(IVideoWindow_put_WindowStyleEx(vw, WS_EX_TOPMOST), S_OK);
    CHECK(IVideoWindow_get_WindowStyleEx(vw, &ex) == S_OK && (ex & WS_EX_TOPMOST));
    CHECK(child && (GetWindowLongW(child, GWL_EXSTYLE) & WS_EX_TOPMOST));
    CHECK_HR(IVideoWindow_put_WindowStyleEx(vw, 0), S_OK);
    CHECK(IVideoWindow_get_WindowStyleEx(vw, &ex) == S_OK && !(ex & WS_EX_TOPMOST));
    IBasicVideo_Release(bv); IVideoWindow_Release(vw); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
    CHECK(child && !IsWindow(child));   /* the renderer's window went with it */
    DestroyWindow(app);
}

/* VMR-9 windowless into the application's window */
static void test_vmr9_windowless(void)
{
    HWND app = app_window(L"vmr9 windowless", TRUE);
    IGraphBuilder *g = new_graph();
    IBaseFilter *vmr = new_filter(&CLSID_VideoMixingRenderer9);
    IVMRFilterConfig9 *cfg; IVMRWindowlessControl9 *wl = NULL;
    IMediaControl *mc; IMediaEventEx *me;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    CHECK_HR(IGraphBuilder_AddFilter(g, vmr, L"VMR9"), S_OK);
    IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg);
    CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Windowless), S_OK);
    CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRWindowlessControl9, (void **)&wl) == S_OK);
    CHECK_HR(IVMRWindowlessControl9_SetVideoClippingWindow(wl, app), S_OK);
    /* RenderFile uses the VMR already in the graph */
    CHECK_HR(IGraphBuilder_RenderFile(g, L"dshow.avi", NULL), S_OK);
    CHECK(!has_filter(g, &CLSID_VideoRendererDefault) && !has_filter(g, &CLSID_VideoMixingRenderer) && count_filters(g) == 3);
    LONG w = 0, h = 0, arw = 0, arh = 0;
    CHECK(IVMRWindowlessControl9_GetNativeVideoSize(wl, &w, &h, &arw, &arh) == S_OK && w == 64 && h == 48 && arw == 64 && arh == 48);
    CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Windowed), VFW_E_WRONG_STATE);   /* connected */
    RECT src = { 0, 0, 64, 48 }, dst = { 10, 10, 138, 106 }, s2, d2;
    CHECK_HR(IVMRWindowlessControl9_SetVideoPosition(wl, &src, &dst), S_OK);
    CHECK(IVMRWindowlessControl9_GetVideoPosition(wl, &s2, &d2) == S_OK && EqualRect(&s2, &src) && EqualRect(&d2, &dst));
    RECT bad = { 0, 0, 65, 48 };
    CHECK_HR(IVMRWindowlessControl9_SetVideoPosition(wl, &bad, NULL), E_INVALIDARG);
    CHECK_HR(IVMRWindowlessControl9_SetBorderColor(wl, RGB(1, 2, 3)), S_OK);
    COLORREF bc = 0;
    CHECK(IVMRWindowlessControl9_GetBorderColor(wl, &bc) == S_OK && bc == RGB(1, 2, 3));
    CHECK(SUCCEEDED(IMediaControl_Pause(mc)));
    OAFilterState st;
    CHECK(IMediaControl_GetState(mc, 3000, &st) == S_OK && st == State_Paused);
    BYTE *dib = NULL;
    CHECK(IVMRWindowlessControl9_GetCurrentImage(wl, &dib) == S_OK && dib);
    if (dib) {
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)dib;
        BYTE *bits = dib + bih->biSize;
        CHECK(bih->biWidth == 64 && bih->biHeight == 48 && bih->biBitCount == 32);
        CHECK(is_blue(bits + 2 * 256 + 40) && is_red(bits + 45 * 256 + 40));
        CoTaskMemFree(dib);
    }
    HDC dc = GetDC(app);
    CHECK_HR(IVMRWindowlessControl9_RepaintVideo(wl, app, dc), S_OK);
    /* the pixels in the window (its GDI surface) */
    COLORREF top = GetPixel(dc, 74, 20), bottom = GetPixel(dc, 74, 96);
    CHECK(GetRValue(top) > 200 && GetBValue(top) < 40);
    CHECK(GetBValue(bottom) > 200 && GetRValue(bottom) < 40);
    ReleaseDC(app, dc);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 6000) == EC_COMPLETE);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    IVMRWindowlessControl9_Release(wl); IVMRFilterConfig9_Release(cfg);
    IMediaEventEx_Release(me); IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
    CHECK(IBaseFilter_Release(vmr) == 0);
    DestroyWindow(app);
}

/* source + splitter in a graph; the splitter's pin by name */
static IBaseFilter *add_splitter(IGraphBuilder *g, const WCHAR *file, IBaseFilter **src)
{
    IBaseFilter *spl = new_filter(&CLSID_TtFFmpegSplitter);
    *src = NULL;
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, file, L"source", src), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(g, spl, L"splitter"), S_OK);
    IPin *so = *src ? find_pin(*src, PINDIR_OUTPUT, 0) : NULL, *si = find_pin(spl, PINDIR_INPUT, 0);
    CHECK(so && IGraphBuilder_ConnectDirect(g, so, si, NULL) == S_OK);
    if (so) IPin_Release(so);
    IPin_Release(si);
    return spl;
}

/* 4:2:0 output at odd sizes: chroma planes of (w + 1) / 2 x (h + 1) / 2, NV12 rows of an even stride
 * (regression: w / 2 x h / 2 planes, so the scaler wrote up to 427 bytes past the sample; the
 * allocator's guard bytes abort under TITANIA_STRICT) */
static void test_odd_size(const WCHAR *file, LONG w, LONG h, const GUID *sub)
{
    IGraphBuilder *g = new_graph();
    IBaseFilter *src, *spl = add_splitter(g, file, &src), *gf = new_filter(&CLSID_SampleGrabber), *nr = new_filter(&CLSID_NullRenderer);
    ISampleGrabber *sg;
    IMediaControl *mc; IMediaEventEx *me; IMediaFilter *mf;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Video; mt.subtype = *sub;
    ISampleGrabber_SetMediaType(sg, &mt);
    ISampleGrabber_SetBufferSamples(sg, TRUE);
    IGraphBuilder_AddFilter(g, gf, L"grabber");
    IGraphBuilder_AddFilter(g, nr, L"null");
    IPin *vp = NULL, *gin = find_pin(gf, PINDIR_INPUT, 0), *gout = find_pin(gf, PINDIR_OUTPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    CHECK(IBaseFilter_FindPin(spl, L"Video", &vp) == S_OK);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, vp, gin, NULL), S_OK);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, gout, nin, NULL), S_OK);
    BOOL nv12 = IsEqualGUID(sub, &MEDIASUBTYPE_NV12), yv12 = IsEqualGUID(sub, &MEDIASUBTYPE_YV12);
    LONG s = nv12 ? (w + 1) & ~1 : w, cs = (s + 1) / 2, ch = (h + 1) / 2;
    LONG want = nv12 ? s * h + s * ch : s * h + 2 * cs * ch;
    AM_MEDIA_TYPE cmt;
    if (ISampleGrabber_GetConnectedMediaType(sg, &cmt) == S_OK) {
        VIDEOINFOHEADER *vi = (VIDEOINFOHEADER *)cmt.pbFormat;
        if (vi->bmiHeader.biWidth != s || vi->bmiHeader.biHeight != h || (LONG)vi->bmiHeader.biSizeImage != want) {
            printf("FAIL: %ldx%ld %08lx: connected as %ldx%ld, %lu bytes, want %ldx%ld, %ld\n", w, h, sub->Data1, vi->bmiHeader.biWidth,
                   vi->bmiHeader.biHeight, (unsigned long)vi->bmiHeader.biSizeImage, s, h, want);
            fails++;
        }
        CHECK(!nv12 || w % 2 == 0 || (vi->rcSource.right == w && vi->rcSource.bottom == h));
        FreeMediaType(&cmt);
    } else CHECK(!"connected type");
    IMediaFilter_SetSyncSource(mf, NULL);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 10000) == EC_COMPLETE);
    LONG size = 0;
    CHECK(ISampleGrabber_GetCurrentBuffer(sg, &size, NULL) == S_OK);
    if (size != want) { printf("FAIL: %ldx%ld %08lx: %ld-byte samples, want %ld\n", w, h, sub->Data1, size, want); fails++; }
    if (size == want) {
        BYTE *b = malloc(size);
        ISampleGrabber_GetCurrentBuffer(sg, &size, (LONG *)b);
        /* the picture's bottom is blue: the last chroma row has Cb high (it was missing) */
        BYTE *last_cb = nv12 ? b + s * h + (ch - 1) * s + 10 : b + s * h + (yv12 ? cs * ch : 0) + (ch - 1) * cs + 5;
        BYTE *first_cb = nv12 ? b + s * h + 10 : b + s * h + (yv12 ? cs * ch : 0) + 5;
        if (!(*last_cb > 200 && *first_cb < 128)) { printf("FAIL: %ldx%ld subtype %08lx: Cb %u at the top, %u at the bottom\n", w, h, sub->Data1, *first_cb, *last_cb); fails++; }
        free(b);
    }
    IMediaControl_Stop(mc);
    if (vp) IPin_Release(vp);
    IPin_Release(gin); IPin_Release(gout); IPin_Release(nin);
    ISampleGrabber_Release(sg);
    IMediaFilter_Release(mf); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    if (src) IBaseFilter_Release(src);
    IBaseFilter_Release(spl);
    CHECK(IGraphBuilder_Release(g) == 0);
    IBaseFilter_Release(gf); IBaseFilter_Release(nr);
}

/* a one-shot grabber at the end of a branch is not a renderer: the graph completes with the renderer
 * (regression: the grabber's EC_COMPLETE completed it after the first frame) */
static void test_oneshot_not_renderer(void)
{
    IGraphBuilder *g = new_graph();
    IBaseFilter *src, *spl = add_splitter(g, L"dshow.mp4", &src), *gf = new_filter(&CLSID_SampleGrabber), *nr = new_filter(&CLSID_NullRenderer);
    ISampleGrabber *sg;
    IMediaControl *mc; IMediaEventEx *me;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
    ISampleGrabber_SetOneShot(sg, TRUE);
    IGraphBuilder_AddFilter(g, gf, L"grabber");
    IGraphBuilder_AddFilter(g, nr, L"null");
    IPin *vp = NULL, *ap = NULL, *gin = find_pin(gf, PINDIR_INPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    IBaseFilter_FindPin(spl, L"Video", &vp);
    IBaseFilter_FindPin(spl, L"Audio", &ap);
    CHECK_HR(IGraphBuilder_Connect(g, vp, gin), S_OK);
    CHECK_HR(IGraphBuilder_Connect(g, ap, nin), S_OK);
    DWORD t0 = GetTickCount();
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 6000) == EC_COMPLETE);
    CHECK(GetTickCount() - t0 > 1500);   /* the 2 s audio, in real time */
    IMediaControl_Stop(mc);
    IPin_Release(vp); IPin_Release(ap); IPin_Release(gin); IPin_Release(nin);
    ISampleGrabber_Release(sg);
    IMediaEventEx_Release(me); IMediaControl_Release(mc);
    IBaseFilter_Release(src); IBaseFilter_Release(spl);
    CHECK(IGraphBuilder_Release(g) == 0);
    IBaseFilter_Release(gf); IBaseFilter_Release(nr);
}

/* the splitter's output pins after its input is disconnected: the application may still hold them
 * (regression: they pointed into the freed format context) */
static void test_stale_pins(void)
{
    IGraphBuilder *g = new_graph();
    IBaseFilter *src, *spl = add_splitter(g, L"dshow.mp4", &src);
    IPin *vp = NULL, *si = find_pin(spl, PINDIR_INPUT, 0);
    CHECK(IBaseFilter_FindPin(spl, L"Video", &vp) == S_OK);
    CHECK_HR(IGraphBuilder_Disconnect(g, si), S_OK);
    IEnumMediaTypes *et = NULL;
    AM_MEDIA_TYPE *pmt = NULL;
    if (vp && IPin_EnumMediaTypes(vp, &et) == S_OK) {
        CHECK(IEnumMediaTypes_Next(et, 1, &pmt, NULL) == S_FALSE && !pmt);
        IEnumMediaTypes_Release(et);
    }
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Video; mt.subtype = MEDIASUBTYPE_RGB32;
    if (vp) { CHECK(IPin_QueryAccept(vp, &mt) == S_FALSE); IPin_Release(vp); }
    CHECK_HR(IBaseFilter_FindPin(spl, L"Video", &vp), VFW_E_NOT_FOUND);
    IPin_Release(si);
    IBaseFilter_Release(src); IBaseFilter_Release(spl);
    CHECK(IGraphBuilder_Release(g) == 0);
}

/* TITANIA_TEST_DSHOW_DECODER_FAIL=audio|video: that stream ends at once, the graph still completes
 * (regression: its streaming thread called the decoder that did not exist).
 * =scaler: the video scaler is not created, EC_ERRORABORT (regression: the stream stopped without one, or EOS) */
static void test_no_decoder(void)
{
    char what[16] = "";
    GetEnvironmentVariableA("TITANIA_TEST_DSHOW_DECODER_FAIL", what, sizeof what);
    LONG want = strcmp(what, "scaler") ? EC_COMPLETE : EC_ERRORABORT;
    IGraphBuilder *g = new_graph();
    IMediaControl *mc; IMediaEventEx *me; IMediaFilter *mf;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    CHECK_HR(IGraphBuilder_RenderFile(g, L"dshow.mp4", NULL), S_OK);
    IMediaFilter_SetSyncSource(mf, NULL);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 10000) == want);
    if (want == EC_ERRORABORT) CHECK(wait_end(me, 10000) == EC_COMPLETE);   /* the stream still ends */
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    /* and again, from a seek back to the start */
    IMediaSeeking *ms;
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    LONGLONG pos = 0;
    CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning), S_OK);
    IMediaSeeking_Release(ms);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 10000) == want);
    IMediaControl_Stop(mc);
    IMediaFilter_Release(mf); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
}

/* Topic 387 (Part 3 Perf #6): DirectShow Splitter audio decode across multiple Stop/Seek/Run
 * restarts reusing persistent SplitOut::frame_ and audio_tmp_. */
static void test_audio_splitter_restart(void)
{
    IGraphBuilder *g = new_graph();
    IBaseFilter *src = NULL, *sgf = NULL, *nr = NULL;
    ISampleGrabber *sg = NULL;
    IMediaControl *mc = NULL; IMediaEventEx *me = NULL; IMediaFilter *mf = NULL; IMediaSeeking *ms = NULL;
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"dshow.wav", L"src", &src), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&sgf), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr), S_OK);
    if (!src || !sgf || !nr) {
        if (src) IBaseFilter_Release(src);
        if (sgf) IBaseFilter_Release(sgf);
        if (nr) IBaseFilter_Release(nr);
        IGraphBuilder_Release(g);
        return;
    }
    IGraphBuilder_AddFilter(g, sgf, L"sg");
    IGraphBuilder_AddFilter(g, nr, L"nr");
    IBaseFilter_QueryInterface(sgf, &IID_ISampleGrabber, (void **)&sg);
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    CHECK_HR(ISampleGrabber_SetMediaType(sg, &mt), S_OK);
    Grab grab = { { &cb_vtbl }, 0 };
    CHECK_HR(ISampleGrabber_SetCallback(sg, &grab.iface, 0), S_OK);
    IPin *sout = find_pin(src, PINDIR_OUTPUT, 0), *gin = find_pin(sgf, PINDIR_INPUT, 0),
         *gout = find_pin(sgf, PINDIR_OUTPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    CHECK_HR(IGraphBuilder_Connect(g, sout, gin), S_OK);
    CHECK_HR(IGraphBuilder_Connect(g, gout, nin), S_OK);
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    IMediaFilter_SetSyncSource(mf, NULL);
    LONG run1 = 0, run2 = 0;
    for (int pass = 0; pass < 2; pass++) {
        LONGLONG pos = 0;
        CHECK_HR(IMediaSeeking_SetPositions(ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning), S_OK);
        grab.frames = 0;
        CHECK(SUCCEEDED(IMediaControl_Run(mc)));
        CHECK(wait_end(me, 3000) == EC_COMPLETE);
        CHECK_HR(IMediaControl_Stop(mc), S_OK);
        if (pass == 0) run1 = grab.frames;
        else run2 = grab.frames;
    }
    CHECK(run1 >= 2 && run2 == run1);
    ISampleGrabber_SetCallback(sg, NULL, 0);
    IPin_Release(sout); IPin_Release(gin); IPin_Release(gout); IPin_Release(nin);
    ISampleGrabber_Release(sg); IMediaSeeking_Release(ms);
    IMediaFilter_Release(mf); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    IBaseFilter_Release(src); IBaseFilter_Release(sgf); IBaseFilter_Release(nr);
    CHECK(IGraphBuilder_Release(g) == 0);
}

/* an uncompressed AVI of `n` frames of `size` bytes with an index; the last frame is truncated to `last` bytes */
static void put32(BYTE **p, DWORD v) { memcpy(*p, &v, 4); *p += 4; }
static void put_fcc(BYTE **p, const char *f) { memcpy(*p, f, 4); *p += 4; }
static void write_raw_avi(const WCHAR *file, LONG w, LONG h, DWORD compression, WORD bpp, const BYTE *frame, DWORD size, int n, DWORD last)
{
    static BYTE buf[4096];
    BYTE *p = buf, *riff, *movi;
    put_fcc(&p, "RIFF"); riff = p; put32(&p, 0); put_fcc(&p, "AVI ");
    put_fcc(&p, "LIST"); put32(&p, 4 + 64 + 12 + 64 + 48); put_fcc(&p, "hdrl");
    put_fcc(&p, "avih"); put32(&p, 56);
    DWORD avih[14] = { 100000, 0, 0, 0x10 /* AVIF_HASINDEX */, (DWORD)n, 0, 1, size, (DWORD)w, (DWORD)h };
    memcpy(p, avih, 56); p += 56;
    put_fcc(&p, "LIST"); put32(&p, 4 + 64 + 48); put_fcc(&p, "strl");
    put_fcc(&p, "strh"); put32(&p, 56);
    put_fcc(&p, "vids"); put32(&p, compression); put32(&p, 0); put32(&p, 0); put32(&p, 0);
    put32(&p, 1); put32(&p, 10); put32(&p, 0); put32(&p, (DWORD)n); put32(&p, size); put32(&p, ~0u); put32(&p, 0);
    put32(&p, 0); put32(&p, (DWORD)(w & 0xffff) | (DWORD)(h & 0xffff) << 16);   /* rcFrame */
    put_fcc(&p, "strf"); put32(&p, 40);
    BITMAPINFOHEADER bih = { sizeof bih, w, h, 1, bpp, compression, size };
    memcpy(p, &bih, 40); p += 40;
    put_fcc(&p, "LIST"); BYTE *movi_size = p; put32(&p, 0); movi = p; put_fcc(&p, "movi");
    DWORD offs[8], lens[8];
    for (int i = 0; i < n; i++) {
        lens[i] = i == n - 1 ? last : size;
        offs[i] = (DWORD)(p - movi);
        put_fcc(&p, "00db"); put32(&p, lens[i]); memcpy(p, frame, lens[i]); p += (lens[i] + 1) & ~1u;
    }
    DWORD v = (DWORD)(p - movi); memcpy(movi_size, &v, 4);
    put_fcc(&p, "idx1"); put32(&p, 16 * n);
    for (int i = 0; i < n; i++) { put_fcc(&p, "00db"); put32(&p, 0x10 /* AVIIF_KEYFRAME */); put32(&p, offs[i]); put32(&p, lens[i]); }
    v = (DWORD)(p - riff - 4); memcpy(riff, &v, 4);
    HANDLE f = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, buf, (DWORD)(p - buf), &done, NULL) && done == (DWORD)(p - buf));
    CloseHandle(f);
}
/* uncompressed AVI video through the splitter, also where FFmpeg has no rawvideo decoder (regression: the bundled
 * 32-bit FFmpeg's splitter offered no pin, OpenFile failed with VFW_E_UNSUPPORTED_STREAM): BI_RGB rows are DWORD
 * aligned and bottom-up; a truncated frame is dropped, not read past its end */
static void test_raw_avi(const WCHAR *file, LONG w, LONG h, DWORD compression, WORD bpp, const BYTE *frame, DWORD size, const GUID *sub)
{
    write_raw_avi(file, w, h, compression, bpp, frame, size, 3, size / 2);
    IGraphBuilder *g = new_graph();
    IBaseFilter *src, *spl = add_splitter(g, file, &src), *gf = new_filter(&CLSID_SampleGrabber), *nr = new_filter(&CLSID_NullRenderer);
    ISampleGrabber *sg;
    IMediaControl *mc; IMediaEventEx *me; IMediaFilter *mf;
    Grab grab = { { &cb_vtbl } };
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Video; mt.subtype = *sub;
    ISampleGrabber_SetMediaType(sg, &mt);
    ISampleGrabber_SetCallback(sg, &grab.iface, 0);
    IGraphBuilder_AddFilter(g, gf, L"grabber");
    IGraphBuilder_AddFilter(g, nr, L"null");
    IPin *vp = NULL, *gin = find_pin(gf, PINDIR_INPUT, 0), *gout = find_pin(gf, PINDIR_OUTPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    CHECK(IBaseFilter_FindPin(spl, L"Video", &vp) == S_OK);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, vp, gin, NULL), S_OK);
    CHECK_HR(IGraphBuilder_ConnectDirect(g, gout, nin, NULL), S_OK);
    IMediaFilter_SetSyncSource(mf, NULL);
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    CHECK(wait_end(me, 10000) == EC_COMPLETE);
    IMediaControl_Stop(mc);
    int px = IsEqualGUID(sub, &MEDIASUBTYPE_RGB32) ? 4 : 3, stride = (w * px + 3) & ~3;
    if (grab.frames != 2 || grab.first_len != stride * h) {
        printf("FAIL: %08lx %ldx%ld: %ld frames of %ld bytes, want 2 of %ld\n", compression, w, h, grab.frames, grab.first_len, stride * h);
        fails++;
    } else {
        /* the grabber's bottom-up output: the first rows are the picture's bottom (blue), the last ones its top (red) */
        for (int x = 0; x < w; x++) {
            if (!is_blue(grab.first + x * px) || !is_red(grab.first + (h - 1) * stride + x * px)) {
                printf("FAIL: %08lx %ldx%ld: pixel %d is not blue at the bottom and red at the top\n", compression, w, h, x);
                fails++;
                break;
            }
        }
    }
    if (vp) IPin_Release(vp);
    IPin_Release(gin); IPin_Release(gout); IPin_Release(nin);
    ISampleGrabber_SetCallback(sg, NULL, 0);
    ISampleGrabber_Release(sg);
    IMediaFilter_Release(mf); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    if (src) IBaseFilter_Release(src);
    IBaseFilter_Release(spl);
    CHECK(IGraphBuilder_Release(g) == 0);
    IBaseFilter_Release(gf); IBaseFilter_Release(nr);
    CHECK(DeleteFileW(file));
}
static void test_raw_avis(void)
{
    /* BI_RGB 24-bit 5x4, bottom-up: rows of 15 bytes padded to 16, the first two blue (the bottom), then red */
    BYTE rgb[16 * 4] = { 0 };
    for (int y = 0; y < 4; y++)
        for (int x = 0; x < 5; x++) { BYTE *q = rgb + y * 16 + x * 3; q[0] = y < 2 ? 255 : 0; q[2] = y < 2 ? 0 : 255; }
    test_raw_avi(L"dshow_raw24.avi", 5, 4, BI_RGB, 24, rgb, sizeof rgb, &MEDIASUBTYPE_RGB24);
    /* YUY2 8x4, top-down: two red rows (Y 81, U 90, V 240), two blue rows (Y 41, U 240, V 110) */
    BYTE yuy2[16 * 4];
    for (int y = 0; y < 4; y++)
        for (int x = 0; x < 16; x += 4) {
            BYTE *q = yuy2 + y * 16 + x;
            q[0] = q[2] = y < 2 ? 81 : 41; q[1] = y < 2 ? 90 : 240; q[3] = y < 2 ? 240 : 110;
        }
    test_raw_avi(L"dshow_rawyuy2.avi", 8, 4, MAKEFOURCC('Y','U','Y','2'), 16, yuy2, sizeof yuy2, &MEDIASUBTYPE_RGB32);
}

/* the AVI Splitter with streams [vids, txts, auds]: movi chunk ids count every stream, its pins only the
 * A/V ones (bug: the 01tx text chunks went to the audio pin and the 02wb audio chunks were dropped) */
static void test_avi_text_stream(void)
{
    static const GUID clsid_avi_splitter = { 0x1b544c20, 0xfd0b, 0x11ce, { 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e } };
    static BYTE buf[1024];
    BYTE *p = buf, *riff, *hdrl, *movi;
    DWORD v;
    put_fcc(&p, "RIFF"); riff = p; put32(&p, 0); put_fcc(&p, "AVI ");
    put_fcc(&p, "LIST"); hdrl = p; put32(&p, 0); put_fcc(&p, "hdrl");
    put_fcc(&p, "avih"); put32(&p, 56); memset(p, 0, 56); p += 56;
    static const char *const kinds[3] = { "vids", "txts", "auds" };
    for (int i = 0; i < 3; i++) {
        put_fcc(&p, "LIST"); put32(&p, 4 + 64 + (i == 0 ? 48 : i == 2 ? 24 : 0)); put_fcc(&p, "strl");
        put_fcc(&p, "strh"); put32(&p, 56); memset(p, 0, 56);
        memcpy(p, kinds[i], 4); v = 1; memcpy(p + 20, &v, 4); v = i == 2 ? 8000 : 10; memcpy(p + 24, &v, 4); p += 56;
        if (i == 0) { BITMAPINFOHEADER bih = { sizeof bih, 4, 4, 1, 24, BI_RGB, 48 }; put_fcc(&p, "strf"); put32(&p, 40); memcpy(p, &bih, 40); p += 40; }
        if (i == 2) { WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 1, 8000, 8000, 1, 8, 0 }; put_fcc(&p, "strf"); put32(&p, 16); memcpy(p, &wf, 16); p += 16; }
    }
    v = (DWORD)(p - hdrl - 4); memcpy(hdrl, &v, 4);
    put_fcc(&p, "LIST"); BYTE *movi_size = p; put32(&p, 0); movi = p; put_fcc(&p, "movi");
    put_fcc(&p, "00db"); put32(&p, 48); memset(p, 0, 48); p += 48;
    put_fcc(&p, "01tx"); put32(&p, 16); memset(p, 'T', 16); p += 16;
    put_fcc(&p, "02wb"); put32(&p, 16); memset(p, 0xA5, 16); p += 16;
    v = (DWORD)(p - movi); memcpy(movi_size, &v, 4);
    v = (DWORD)(p - riff - 4); memcpy(riff, &v, 4);
    HANDLE f = CreateFileW(L"dshow_txts.avi", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, buf, (DWORD)(p - buf), &done, NULL) && done == (DWORD)(p - buf));
    CloseHandle(f);

    IGraphBuilder *g = new_graph();
    IBaseFilter *src = NULL, *spl = new_filter(&clsid_avi_splitter), *gf = new_filter(&CLSID_SampleGrabber), *nr = new_filter(&CLSID_NullRenderer);
    CHECK_HR(IGraphBuilder_AddSourceFilter(g, L"dshow_txts.avi", L"source", &src), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(g, spl, L"splitter"), S_OK);
    IPin *so = src ? find_pin(src, PINDIR_OUTPUT, 0) : NULL, *si = find_pin(spl, PINDIR_INPUT, 0);
    CHECK(so && IGraphBuilder_ConnectDirect(g, so, si, NULL) == S_OK);
    ISampleGrabber *sg;
    IMediaControl *mc; IMediaEventEx *me; IMediaFilter *mf;
    Grab grab = { { &cb_vtbl } };
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf);
    IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Audio; mt.subtype = MEDIASUBTYPE_PCM;
    ISampleGrabber_SetMediaType(sg, &mt);
    ISampleGrabber_SetCallback(sg, &grab.iface, 0);
    IGraphBuilder_AddFilter(g, gf, L"grabber");
    IGraphBuilder_AddFilter(g, nr, L"null");
    IPin *ap = NULL, *tp = NULL, *gin = find_pin(gf, PINDIR_INPUT, 0), *gout = find_pin(gf, PINDIR_OUTPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    CHECK(IBaseFilter_FindPin(spl, L"Stream 01", &tp) == VFW_E_NOT_FOUND);   /* no pin for the text stream */
    CHECK(IBaseFilter_FindPin(spl, L"Stream 02", &ap) == S_OK);
    if (ap) {
        CHECK_HR(IGraphBuilder_ConnectDirect(g, ap, gin, NULL), S_OK);
        CHECK_HR(IGraphBuilder_ConnectDirect(g, gout, nin, NULL), S_OK);
        IMediaFilter_SetSyncSource(mf, NULL);
        CHECK(SUCCEEDED(IMediaControl_Run(mc)));
        CHECK(wait_end(me, 10000) == EC_COMPLETE);
        IMediaControl_Stop(mc);
        CHECK(grab.frames >= 1 && grab.first_len == 16 && grab.first[0] == 0xA5 && grab.first[15] == 0xA5);
        IPin_Release(ap);
    }
    if (tp) IPin_Release(tp);
    if (so) IPin_Release(so);
    IPin_Release(si); IPin_Release(gin); IPin_Release(gout); IPin_Release(nin);
    ISampleGrabber_SetCallback(sg, NULL, 0);
    ISampleGrabber_Release(sg);
    IMediaFilter_Release(mf); IMediaEventEx_Release(me); IMediaControl_Release(mc);
    if (src) IBaseFilter_Release(src);
    IBaseFilter_Release(spl);
    CHECK(IGraphBuilder_Release(g) == 0);
    IBaseFilter_Release(gf); IBaseFilter_Release(nr);
    CHECK(DeleteFileW(L"dshow_txts.avi"));
}

static void test_files(void)
{
    test_raw_avis();
    test_avi_text_stream();
    test_renderfile(L"dshow.wav", FALSE, TRUE, 0.5);
    test_paused_eos(L"dshow.wav", 0.5);
    test_audio_splitter_restart();
    static const GUID *const planar[] = { &MEDIASUBTYPE_YV12, &MEDIASUBTYPE_I420, &MEDIASUBTYPE_NV12 };
    for (int i = 0; i < 3; i++) {
        test_odd_size(L"dshow_odd1.avi", 640, 481, planar[i]);
        test_odd_size(L"dshow_odd2.avi", 853, 481, planar[i]);
    }
    test_stale_pins();
    /* not a media file: the File Source loads it, nothing reads it */
    IGraphBuilder *g = new_graph();
    CHECK_HR(IGraphBuilder_RenderFile(g, L"notmedia.txt", NULL), VFW_E_UNSUPPORTED_STREAM);
    CHECK(count_filters(g) == 0);
    CHECK(IGraphBuilder_Release(g) == 0);
}

static void test_render_mp4(void) { test_renderfile(L"dshow.mp4", TRUE, TRUE, 2.0); }
static void test_grabber_24(void) { test_grabber(&MEDIASUBTYPE_RGB24, 24); }
static void test_grabber_32(void) { test_grabber(&MEDIASUBTYPE_RGB32, 32); }
static void test_grabber_12(void) { test_grabber(&MEDIASUBTYPE_I420, 12); }
/* playback in real time, 25 s in all */
static const struct part media_cases[] = { PART(test_files), PART(test_render_mp4), PART(test_grabber_24),
                                           PART(test_grabber_32), PART(test_grabber_12), PART(test_video_window),
                                           PART(test_vmr9_windowless), PART(test_oneshot_not_renderer) };

/* ------------------------------------------------------------------ VMR-9 renderless with Direct3D 9 */
typedef struct {
    IVMRSurfaceAllocator9 alloc;
    IVMRImagePresenter9 pres;
    LONG refs;
    IVMRSurfaceAllocatorNotify9 *notify;
    IDirect3DSurface9 *surf[4];
    DWORD n;
    LONG presented, started, stopped;
    IDirect3DSurface9 *last;
    DWORD init_flags, sample_flags;
    REFERENCE_TIME last_start;
    IDirect3DDevice9 *dev;
    LONG change_in_present, changed_in_present;   /* the SDK sample: ChangeD3DDevice from PresentImage */
} AP;
#define AP_OF(p, m) ((AP *)((char *)(p) - offsetof(AP, m)))
static HRESULT ap_qi(AP *ap, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IVMRSurfaceAllocator9)) *out = &ap->alloc;
    else if (IsEqualGUID(iid, &IID_IVMRImagePresenter9)) *out = &ap->pres;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&ap->refs);
    return S_OK;
}
static HRESULT WINAPI a_qi(IVMRSurfaceAllocator9 *This, REFIID iid, void **out) { return ap_qi(AP_OF(This, alloc), iid, out); }
static ULONG WINAPI a_addref(IVMRSurfaceAllocator9 *This) { return InterlockedIncrement(&AP_OF(This, alloc)->refs); }
static ULONG WINAPI a_release(IVMRSurfaceAllocator9 *This) { return InterlockedDecrement(&AP_OF(This, alloc)->refs); }
static HRESULT WINAPI a_init(IVMRSurfaceAllocator9 *This, DWORD_PTR id, VMR9AllocationInfo *info, DWORD *n)
{
    AP *ap = AP_OF(This, alloc);
    (void)id;
    ap->init_flags = info->dwFlags;
    info->dwFlags |= VMR9AllocFlag_TextureSurface;   /* the common pattern: frames as textures */
    if (*n > 4) *n = 4;
    if (*n < 2) *n = 2;
    HRESULT hr = IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(ap->notify, info, n, ap->surf);
    if (hr == S_OK) ap->n = *n;
    return hr;
}
static HRESULT WINAPI a_term(IVMRSurfaceAllocator9 *This, DWORD_PTR id)
{
    AP *ap = AP_OF(This, alloc);
    (void)id;
    for (DWORD i = 0; i < ap->n; i++) if (ap->surf[i]) { IDirect3DSurface9_Release(ap->surf[i]); ap->surf[i] = NULL; }
    ap->n = 0;
    return S_OK;
}
static HRESULT WINAPI a_get(IVMRSurfaceAllocator9 *This, DWORD_PTR id, DWORD i, DWORD flags, IDirect3DSurface9 **s)
{
    AP *ap = AP_OF(This, alloc);
    (void)id; (void)flags;
    if (i >= ap->n) return E_FAIL;
    *s = ap->surf[i];
    IDirect3DSurface9_AddRef(*s);
    return S_OK;
}
static HRESULT WINAPI a_advise(IVMRSurfaceAllocator9 *This, IVMRSurfaceAllocatorNotify9 *n) { AP_OF(This, alloc)->notify = n; return S_OK; }
static IVMRSurfaceAllocator9Vtbl a_vtbl = { a_qi, a_addref, a_release, a_init, a_term, a_get, a_advise };
static HRESULT WINAPI p_qi(IVMRImagePresenter9 *This, REFIID iid, void **out) { return ap_qi(AP_OF(This, pres), iid, out); }
static ULONG WINAPI p_addref(IVMRImagePresenter9 *This) { return InterlockedIncrement(&AP_OF(This, pres)->refs); }
static ULONG WINAPI p_release(IVMRImagePresenter9 *This) { return InterlockedDecrement(&AP_OF(This, pres)->refs); }
static HRESULT WINAPI p_start(IVMRImagePresenter9 *This, DWORD_PTR id) { (void)id; InterlockedIncrement(&AP_OF(This, pres)->started); return S_OK; }
static HRESULT WINAPI p_stop(IVMRImagePresenter9 *This, DWORD_PTR id) { (void)id; InterlockedIncrement(&AP_OF(This, pres)->stopped); return S_OK; }
static HRESULT WINAPI p_present(IVMRImagePresenter9 *This, DWORD_PTR id, VMR9PresentationInfo *info)
{
    AP *ap = AP_OF(This, pres);
    (void)id;
    ap->last = info->lpSurf;
    ap->sample_flags = info->dwFlags;
    ap->last_start = info->rtStart;
    InterlockedIncrement(&ap->presented);
    if (ap->change_in_present) {
        /* the DirectX SDK VMR9Allocator on D3DERR_DEVICELOST: a new device, then ChangeD3DDevice, still
         * inside PresentImage (the sleep widens the window for an app thread's Run) */
        Sleep(15);
        if (IVMRSurfaceAllocatorNotify9_ChangeD3DDevice(ap->notify, ap->dev, MonitorFromWindow(GetDesktopWindow(), MONITOR_DEFAULTTOPRIMARY)) == S_OK)
            InterlockedIncrement(&ap->changed_in_present);
    }
    return S_OK;
}
static IVMRImagePresenter9Vtbl p_vtbl = { p_qi, p_addref, p_release, p_start, p_stop, p_present };

typedef struct { IMediaControl *mc; IMediaSeeking *ms; volatile LONG stop; } RunPause;
static DWORD WINAPI run_pause_thread(void *arg)
{
    RunPause *rp = arg;
    for (int i = 0; !rp->stop; i++) {
        IMediaControl_Run(rp->mc);
        Sleep(20);
        IMediaControl_Pause(rp->mc);
        Sleep(5);
        if (i % 30 == 29) {   /* from the start again, before the clip ends */
            LONGLONG pos = 0;
            IMediaSeeking_SetPositions(rp->ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning);
        }
    }
    return 0;
}

static void test_vmr9_renderless(void)
{
    HMODULE d3d9 = LoadLibraryW(L"d3d9.dll");
    IDirect3D9 *(WINAPI *create)(UINT) = d3d9 ? (void *)GetProcAddress(d3d9, "Direct3DCreate9") : NULL;
    if (!create) { printf("SKIP vmr9 renderless: no d3d9.dll\n"); return; }
    HWND app = app_window(L"vmr9 renderless", TRUE);
    pump(200);
    IDirect3D9 *d3d = create(D3D_SDK_VERSION);
    IDirect3DDevice9 *dev = NULL;
    D3DPRESENT_PARAMETERS pp = { 0 };
    pp.Windowed = TRUE; pp.SwapEffect = D3DSWAPEFFECT_DISCARD; pp.hDeviceWindow = app; pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = 320; pp.BackBufferHeight = 240;
    CHECK(d3d && IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, app, D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED, &pp, &dev) == S_OK);
    if (!dev) return;
    AP ap = { { &a_vtbl }, { &p_vtbl }, 1 };
    IGraphBuilder *g = new_graph();
    IBaseFilter *vmr = new_filter(&CLSID_VideoMixingRenderer9);
    IVMRFilterConfig9 *cfg; IVMRSurfaceAllocatorNotify9 *an = NULL;
    IMediaControl *mc; IMediaEventEx *me;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaEventEx, (void **)&me);
    IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9, (void **)&cfg);
    CHECK_HR(IVMRFilterConfig9_SetNumberOfStreams(cfg, 1), S_OK);
    CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, VMR9Mode_Renderless), S_OK);
    CHECK(IBaseFilter_QueryInterface(vmr, &IID_IVMRSurfaceAllocatorNotify9, (void **)&an) == S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(g, vmr, L"VMR9"), S_OK);
    /* without an allocator-presenter the VMR does not connect */
    {
        IGraphBuilder *g0 = new_graph();
        IBaseFilter *v0 = new_filter(&CLSID_VideoMixingRenderer9);
        IVMRFilterConfig9 *c0;
        IBaseFilter_QueryInterface(v0, &IID_IVMRFilterConfig9, (void **)&c0);
        IVMRFilterConfig9_SetRenderingMode(c0, VMR9Mode_Renderless);
        IGraphBuilder_AddFilter(g0, v0, L"VMR9");
        IFilterGraph2 *f2;
        IGraphBuilder_QueryInterface(g0, &IID_IFilterGraph2, (void **)&f2);
        IBaseFilter *src0 = NULL;
        IGraphBuilder_AddSourceFilter(g0, L"dshow.avi", L"src", &src0);
        IBaseFilter *spl0 = new_filter(&CLSID_TtFFmpegSplitter);
        IGraphBuilder_AddFilter(g0, spl0, L"spl");
        IPin *so = find_pin(src0, PINDIR_OUTPUT, 0), *si = find_pin(spl0, PINDIR_INPUT, 0), *vo = NULL, *vi = find_pin(v0, PINDIR_INPUT, 0);
        IGraphBuilder_ConnectDirect(g0, so, si, NULL);
        IBaseFilter_FindPin(spl0, L"Video", &vo);
        CHECK(vo && FAILED(IGraphBuilder_Connect(g0, vo, vi)));
        if (vo) IPin_Release(vo);
        IPin_Release(so); IPin_Release(si); IPin_Release(vi);
        IBaseFilter_Release(spl0); IBaseFilter_Release(src0); IFilterGraph2_Release(f2); IVMRFilterConfig9_Release(c0);
        IGraphBuilder_Release(g0); IBaseFilter_Release(v0);
    }
    CHECK_HR(IVMRSurfaceAllocatorNotify9_SetD3DDevice(an, dev, MonitorFromWindow(app, MONITOR_DEFAULTTOPRIMARY)), S_OK);
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AdviseSurfaceAllocator(an, 0x77, &ap.alloc), S_OK);
    IVMRSurfaceAllocator9_AdviseNotify(&ap.alloc, an);
    CHECK_HR(IGraphBuilder_RenderFile(g, L"dshow.avi", NULL), S_OK);
    CHECK(ap.n >= 2 && ap.surf[0] && (ap.init_flags & VMR9AllocFlag_3DRenderTarget));
    if (ap.surf[0]) {
        D3DSURFACE_DESC d;
        IDirect3DSurface9_GetDesc(ap.surf[0], &d);
        CHECK(d.Width == 64 && d.Height == 48 && d.Format == D3DFMT_X8R8G8B8 && (d.Usage & D3DUSAGE_RENDERTARGET));
        IDirect3DTexture9 *tex = NULL;
        HRESULT hr = IDirect3DSurface9_GetContainer(ap.surf[0], &IID_IDirect3DTexture9, (void **)&tex);
        if (hr != S_OK || !tex) { printf("FAIL: GetContainer = %#lx (usage %#lx pool %u)\n", (unsigned long)hr, d.Usage, d.Pool); fails++; }   /* a texture's level */
        if (tex) IDirect3DTexture9_Release(tex);
    }
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AdviseSurfaceAllocator(an, 0x77, &ap.alloc), VFW_E_WRONG_STATE);   /* connected */
    CHECK(SUCCEEDED(IMediaControl_Run(mc)));
    /* the game's loop: present the swap chain while the video plays */
    DWORD t0 = GetTickCount();
    LONG code = 0;
    int changes = 0;
    while (GetTickCount() - t0 < 6000 && !code) {
        /* a device reset while frames arrive: ChangeD3DDevice reallocates the surfaces (regression: it
         * freed the staging surface and zeroed the surface count under the streaming thread) */
        if (GetTickCount() - t0 > 700 && changes < 5) {
            CHECK_HR(IVMRSurfaceAllocatorNotify9_ChangeD3DDevice(an, dev, MonitorFromWindow(app, MONITOR_DEFAULTTOPRIMARY)), S_OK);
            changes++;
        }
        IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, D3DCOLOR_XRGB(0, 0, 40), 1, 0);
        IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL);
        LONG_PTR p1, p2;
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        while (!code && IMediaEventEx_GetEvent(me, &code, &p1, &p2, 0) == S_OK) if (code != EC_COMPLETE) code = 0;
    }
    CHECK(code == EC_COMPLETE);
    CHECK(ap.started >= 1 && ap.presented >= 15 && ap.presented <= 22);
    /* regression: the times were flagged with VMR9Sample_Discontinuity's value instead of TimeValid */
    CHECK((ap.sample_flags & VMR9Sample_TimeValid) && !(ap.sample_flags & VMR9Sample_Discontinuity) && ap.last_start >= 18000000);
    /* the last presented frame, read back */
    if (ap.last) {
        IDirect3DSurface9 *sys = NULL;
        D3DLOCKED_RECT lr;
        CHECK(IDirect3DDevice9_CreateOffscreenPlainSurface(dev, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_SYSTEMMEM, &sys, NULL) == S_OK);
        CHECK(sys && IDirect3DDevice9_GetRenderTargetData(dev, ap.last, sys) == S_OK);
        if (sys && IDirect3DSurface9_LockRect(sys, &lr, NULL, D3DLOCK_READONLY) == S_OK) {
            BYTE *p = lr.pBits;
            CHECK(is_red(p + 5 * lr.Pitch + 40) && is_blue(p + 40 * lr.Pitch + 40));   /* top-down */
            IDirect3DSurface9_UnlockRect(sys);
        }
        if (sys) IDirect3DSurface9_Release(sys);
    }
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK(ap.stopped >= 1);
    /* regression: ChangeD3DDevice from inside PresentImage (the SDK allocator on a lost device) took the
     * filter lock under the present lock, while Run takes them the other way round: both threads hung */
    {
        RunPause rp = { mc, NULL, 0 };
        IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&rp.ms);
        LONGLONG pos = 0;
        IMediaSeeking_SetPositions(rp.ms, &pos, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning);
        ap.last = NULL;   /* freed by the reallocations */
        ap.dev = dev;
        ap.change_in_present = 1;
        HANDLE th = CreateThread(NULL, 0, run_pause_thread, &rp, 0, NULL);
        DWORD t1 = GetTickCount(), w = WAIT_TIMEOUT;
        while (w != WAIT_OBJECT_0 && GetTickCount() - t1 < 20000) {
            if (GetTickCount() - t1 > 3000) rp.stop = 1;
            w = MsgWaitForMultipleObjects(1, &th, FALSE, 20, QS_ALLINPUT);
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
        if (w != WAIT_OBJECT_0) {
            printf("FAIL: Run/Pause hung against ChangeD3DDevice from PresentImage (%ld changes)\n", ap.changed_in_present);
            fflush(stdout);
            ExitProcess(1);   /* the threads are deadlocked: no clean teardown */
        }
        CloseHandle(th);
        CHECK(ap.changed_in_present >= 3);
        CHECK_HR(IMediaControl_Stop(mc), S_OK);
        ap.change_in_present = 0;
        IMediaSeeking_Release(rp.ms);
    }
    IVMRSurfaceAllocatorNotify9_Release(an); IVMRFilterConfig9_Release(cfg);
    IMediaEventEx_Release(me); IMediaControl_Release(mc);
    CHECK(IGraphBuilder_Release(g) == 0);
    CHECK(IBaseFilter_Release(vmr) == 0);
    CHECK(ap.n == 0);   /* TerminateDevice */
    IDirect3DDevice9_Release(dev);
    IDirect3D9_Release(d3d);
    DestroyWindow(app);
}

/* ------------------------------------------------------------------ msdmo.dll (dmort.h / dmoreg.h) */

typedef struct {
    IUnknown iface;
    LONG refs;
} DmoTestUnk;

static HRESULT WINAPI dmo_unk_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = self;
        IUnknown_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dmo_unk_addref(IUnknown *self)
{
    DmoTestUnk *u = (DmoTestUnk *)self;
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI dmo_unk_release(IUnknown *self)
{
    DmoTestUnk *u = (DmoTestUnk *)self;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static IUnknownVtbl dmo_unk_vtbl = { dmo_unk_qi, dmo_unk_addref, dmo_unk_release };

static void test_msdmo(void)
{
    typedef HRESULT (WINAPI *pMoInitMediaType)(DMO_MEDIA_TYPE *, DWORD);
    typedef HRESULT (WINAPI *pMoCreateMediaType)(DMO_MEDIA_TYPE **, DWORD);
    typedef HRESULT (WINAPI *pMoFreeMediaType)(DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pMoDeleteMediaType)(DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pMoCopyMediaType)(DMO_MEDIA_TYPE *, const DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pMoDuplicateMediaType)(DMO_MEDIA_TYPE **, const DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *pDMORegister)(LPCWSTR, REFCLSID, REFGUID, DWORD, DWORD, const DMO_PARTIAL_MEDIATYPE *, DWORD, const DMO_PARTIAL_MEDIATYPE *);
    typedef HRESULT (WINAPI *pDMOUnregister)(REFCLSID, REFGUID);
    typedef HRESULT (WINAPI *pDMOGetName)(REFCLSID, WCHAR[80]);
    typedef HRESULT (WINAPI *pDMOGetTypes)(REFCLSID, ULONG, ULONG *, DMO_PARTIAL_MEDIATYPE *, ULONG, ULONG *, DMO_PARTIAL_MEDIATYPE *);
    typedef HRESULT (WINAPI *pDMOEnum)(REFGUID, DWORD, DWORD, const DMO_PARTIAL_MEDIATYPE *, DWORD, const DMO_PARTIAL_MEDIATYPE *, IEnumDMO **);

    HMODULE mod = LoadLibraryA("msdmo.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    pMoInitMediaType fn_init = (pMoInitMediaType)GetProcAddress(mod, "MoInitMediaType");
    pMoCreateMediaType fn_create = (pMoCreateMediaType)GetProcAddress(mod, "MoCreateMediaType");
    pMoFreeMediaType fn_free = (pMoFreeMediaType)GetProcAddress(mod, "MoFreeMediaType");
    pMoDeleteMediaType fn_del = (pMoDeleteMediaType)GetProcAddress(mod, "MoDeleteMediaType");
    pMoCopyMediaType fn_copy = (pMoCopyMediaType)GetProcAddress(mod, "MoCopyMediaType");
    pMoDuplicateMediaType fn_dup = (pMoDuplicateMediaType)GetProcAddress(mod, "MoDuplicateMediaType");
    pDMORegister fn_reg = (pDMORegister)GetProcAddress(mod, "DMORegister");
    pDMOUnregister fn_unreg = (pDMOUnregister)GetProcAddress(mod, "DMOUnregister");
    pDMOGetName fn_getname = (pDMOGetName)GetProcAddress(mod, "DMOGetName");
    pDMOGetTypes fn_gettypes = (pDMOGetTypes)GetProcAddress(mod, "DMOGetTypes");
    pDMOEnum fn_enum = (pDMOEnum)GetProcAddress(mod, "DMOEnum");
    CHECK(fn_init && fn_create && fn_free && fn_del && fn_copy && fn_dup);
    CHECK(fn_reg && fn_unreg && fn_getname && fn_gettypes && fn_enum);
    if (!fn_init || !fn_create || !fn_free || !fn_del || !fn_copy || !fn_dup ||
        !fn_reg || !fn_unreg || !fn_getname || !fn_gettypes || !fn_enum) {
        FreeLibrary(mod);
        return;
    }

    /* Direct PE IMAGE_EXPORT_DIRECTORY walk pinning all 11 synthetic PE EAT entries */
    {
        static const char *const want_exports[11] = {
            "DMOEnum", "DMOGetName", "DMOGetTypes", "DMORegister", "DMOUnregister",
            "MoCopyMediaType", "MoCreateMediaType", "MoDeleteMediaType",
            "MoDuplicateMediaType", "MoFreeMediaType", "MoInitMediaType",
        };
        const BYTE *base = (const BYTE *)mod;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE);
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        CHECK(nt->Signature == IMAGE_NT_SIGNATURE);
        const IMAGE_DATA_DIRECTORY *exp_dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        CHECK(exp_dd->VirtualAddress != 0 && exp_dd->Size >= sizeof(IMAGE_EXPORT_DIRECTORY));
        if (exp_dd->VirtualAddress != 0) {
            const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_dd->VirtualAddress);
            const DWORD *names_rva = (const DWORD *)(base + ed->AddressOfNames);
            const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
            const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
            for (unsigned i = 0; i < 11; i++) {
                int found = 0;
                for (DWORD j = 0; j < ed->NumberOfNames; j++) {
                    const char *ename = (const char *)(base + names_rva[j]);
                    if (!strcmp(ename, want_exports[i])) {
                        const void *eat_fn = (const void *)(base + funcs[ords[j]]);
                        const void *gpa_fn = (const void *)GetProcAddress(mod, want_exports[i]);
                        CHECK(eat_fn == gpa_fn && eat_fn != NULL);
                        found = 1;
                        break;
                    }
                }
                CHECK(found == 1);
            }
        }
    }

    /* ---- 1. Mo*MediaType runtime ---- */
    CHECK_HR(fn_init(NULL, 16), E_POINTER);
    CHECK_HR(fn_create(NULL, 16), E_POINTER);
    CHECK_HR(fn_free(NULL), E_POINTER);
    CHECK_HR(fn_del(NULL), E_POINTER);
    CHECK_HR(fn_copy(NULL, NULL), E_POINTER);
    CHECK_HR(fn_dup(NULL, NULL), E_POINTER);

    DMO_MEDIA_TYPE mt;
    memset(&mt, 0xCC, sizeof(mt));
    CHECK_HR(fn_init(&mt, 0), S_OK);
    CHECK(mt.cbFormat == 0 && mt.pbFormat == NULL && mt.pUnk == NULL && mt.lSampleSize == 0);
    CHECK_HR(fn_free(&mt), S_OK);

    CHECK_HR(fn_init(&mt, 48), S_OK);
    CHECK(mt.cbFormat == 48 && mt.pbFormat != NULL && mt.pUnk == NULL);
    for (unsigned i = 0; i < 48; i++) mt.pbFormat[i] = (BYTE)(i ^ 0x5A);
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.bFixedSizeSamples = TRUE;
    mt.bTemporalCompression = FALSE;
    mt.lSampleSize = 4;

    DmoTestUnk unk = { { &dmo_unk_vtbl }, 1 };
    mt.pUnk = &unk.iface;
    IUnknown_AddRef(&unk.iface);
    CHECK(unk.refs == 2);

    /* MoCopyMediaType deep-copies format block and AddRefs pUnk */
    DMO_MEDIA_TYPE mt_copy;
    memset(&mt_copy, 0xAA, sizeof(mt_copy));
    CHECK_HR(fn_copy(&mt_copy, NULL), E_POINTER);
    CHECK_HR(fn_copy(NULL, &mt), E_POINTER);
    CHECK_HR(fn_copy(&mt_copy, &mt), S_OK);
    CHECK(IsEqualGUID(&mt_copy.majortype, &MEDIATYPE_Audio));
    CHECK(IsEqualGUID(&mt_copy.subtype, &MEDIASUBTYPE_PCM));
    CHECK(IsEqualGUID(&mt_copy.formattype, &FORMAT_WaveFormatEx));
    CHECK(mt_copy.bFixedSizeSamples == TRUE && mt_copy.lSampleSize == 4);
    CHECK(mt_copy.cbFormat == 48 && mt_copy.pbFormat != NULL && mt_copy.pbFormat != mt.pbFormat);
    CHECK(memcmp(mt_copy.pbFormat, mt.pbFormat, 48) == 0);
    CHECK(mt_copy.pUnk == &unk.iface && unk.refs == 3);

    /* Mutating copy's format block does not affect original */
    mt_copy.pbFormat[0] ^= 0xFF;
    CHECK(mt.pbFormat[0] == (BYTE)(0 ^ 0x5A));
    CHECK_HR(fn_free(&mt_copy), S_OK);
    CHECK(mt_copy.pbFormat == NULL && mt_copy.cbFormat == 48 && mt_copy.pUnk == NULL);
    CHECK(unk.refs == 2);
    /* Double-free is safe */
    CHECK_HR(fn_free(&mt_copy), S_OK);
    CHECK(unk.refs == 2);

    /* MoCopyMediaType self-copy must not leak pbFormat or extra pUnk ref */
    {
        BYTE *orig_pb = mt.pbFormat;
        CHECK_HR(fn_copy(&mt, &mt), S_OK);
        CHECK(mt.pbFormat == orig_pb && mt.cbFormat == 48);
        CHECK(mt.pbFormat[0] == (BYTE)(0 ^ 0x5A) && mt.pUnk == &unk.iface && unk.refs == 2);
    }

    /* MoDuplicateMediaType allocates struct + deep copy + AddRef (and zeroes out-ptr on E_POINTER) */
    DMO_MEDIA_TYPE *mt_dup = (DMO_MEDIA_TYPE *)(ULONG_PTR)0x1;
    CHECK_HR(fn_dup(&mt_dup, NULL), E_POINTER);
    CHECK(mt_dup == NULL);
    CHECK_HR(fn_dup(&mt_dup, &mt), S_OK);
    CHECK(mt_dup != NULL && mt_dup->cbFormat == 48 && mt_dup->pbFormat != mt.pbFormat);
    CHECK(memcmp(mt_dup->pbFormat, mt.pbFormat, 48) == 0);
    CHECK(mt_dup->pUnk == &unk.iface && unk.refs == 3);
    CHECK_HR(fn_del(mt_dup), S_OK);
    CHECK(unk.refs == 2);

    /* MoCopyMediaType with cbFormat == 0 and with cbFormat > 0 && pbFormat == NULL */
    DMO_MEDIA_TYPE mt_zero = mt;
    mt_zero.cbFormat = 0;
    mt_zero.pbFormat = NULL;
    mt_zero.pUnk = NULL;
    CHECK_HR(fn_copy(&mt_copy, &mt_zero), S_OK);
    CHECK(mt_copy.cbFormat == 0 && mt_copy.pbFormat == NULL && mt_copy.pUnk == NULL);

    mt_zero.cbFormat = 32;
    mt_zero.pbFormat = NULL;
    CHECK_HR(fn_copy(&mt_copy, &mt_zero), S_OK);
    CHECK(mt_copy.cbFormat == 0 && mt_copy.pbFormat == NULL);
    /* Self-copy normalizes cbFormat = 0 when pbFormat == NULL */
    mt_zero.cbFormat = 32;
    mt_zero.pbFormat = NULL;
    CHECK_HR(fn_copy(&mt_zero, &mt_zero), S_OK);
    CHECK(mt_zero.cbFormat == 0 && mt_zero.pbFormat == NULL);

    CHECK_HR(fn_free(&mt), S_OK);
    CHECK(mt.cbFormat == 48 && mt.pbFormat == NULL && mt.pUnk == NULL && unk.refs == 1);

    /* MoCreateMediaType (cbFormat == 0 and > 0) + MoDeleteMediaType */
    DMO_MEDIA_TYPE *mt_created = NULL;
    CHECK_HR(fn_create(&mt_created, 0), S_OK);
    CHECK(mt_created != NULL && mt_created->cbFormat == 0 && mt_created->pbFormat == NULL);
    CHECK_HR(fn_del(mt_created), S_OK);

    mt_created = NULL;
    CHECK_HR(fn_create(&mt_created, 64), S_OK);
    CHECK(mt_created != NULL && mt_created->cbFormat == 64 && mt_created->pbFormat != NULL);
    mt_created->pUnk = &unk.iface;
    IUnknown_AddRef(&unk.iface);
    CHECK(unk.refs == 2);
    CHECK_HR(fn_del(mt_created), S_OK);
    CHECK(unk.refs == 1);

    /* ---- 2. DMO Registry & Enumeration ---- */
    static const GUID guid_null = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    static const GUID cat1 = { 0x99392001, 0x441f, 0x4cd3, { 0xbc, 0xa8, 0x3e, 0x67, 0x99, 0xaf, 0x34, 0x01 } };
    static const GUID cat2 = { 0x99392002, 0x441f, 0x4cd3, { 0xbc, 0xa8, 0x3e, 0x67, 0x99, 0xaf, 0x34, 0x02 } };
    static const GUID cat_empty = { 0x99392003, 0x441f, 0x4cd3, { 0xbc, 0xa8, 0x3e, 0x67, 0x99, 0xaf, 0x34, 0x03 } };
    static const GUID dmo_a = { 0x99392101, 0x441f, 0x4cd3, { 0xbc, 0xa8, 0x3e, 0x67, 0x99, 0xaf, 0x34, 0x11 } };
    static const GUID dmo_b = { 0x99392102, 0x441f, 0x4cd3, { 0xbc, 0xa8, 0x3e, 0x67, 0x99, 0xaf, 0x34, 0x12 } };
    static const GUID dmo_c = { 0x99392103, 0x441f, 0x4cd3, { 0xbc, 0xa8, 0x3e, 0x67, 0x99, 0xaf, 0x34, 0x13 } };
    static const GUID type_maj1 = { 0x99392201, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01 } };
    static const GUID type_maj2 = { 0x99392202, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x02 } };
    static const GUID type_sub1 = { 0x99392301, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x11 } };
    static const GUID type_sub2 = { 0x99392302, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x12 } };
    static const GUID type_sub3 = { 0x99392303, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x13 } };

    /* Ensure clean start */
    fn_unreg(&dmo_a, &guid_null);
    fn_unreg(&dmo_b, &guid_null);
    fn_unreg(&dmo_c, &guid_null);

    /* Validation and absent-DMO behavior (Win11 26100 S140-RP-08 & S147-RP-23):
     * GUID_NULL checked before szName -> E_INVALIDARG; NULL szName with valid GUIDs -> E_FAIL;
     * DMOUnregister on absent category key -> S_OK (existing category without DMO -> S_FALSE). */
    CHECK_HR(fn_reg(NULL, &dmo_a, &cat1, 0, 0, NULL, 0, NULL), E_FAIL);
    CHECK_HR(fn_reg(NULL, &dmo_a, &guid_null, 0, 0, NULL, 0, NULL), E_INVALIDARG);
    CHECK_HR(fn_reg(L"bad", NULL, &cat1, 0, 0, NULL, 0, NULL), E_POINTER);
    CHECK_HR(fn_reg(L"bad", &dmo_a, NULL, 0, 0, NULL, 0, NULL), E_POINTER);
    CHECK_HR(fn_reg(L"bad", &dmo_a, &guid_null, 0, 0, NULL, 0, NULL), E_INVALIDARG);
    CHECK_HR(fn_reg(L"bad", &guid_null, &cat1, 0, 0, NULL, 0, NULL), E_INVALIDARG);
    CHECK_HR(fn_reg(L"bad", &dmo_a, &cat1, 0, 1, NULL, 0, NULL), E_INVALIDARG);
    CHECK_HR(fn_reg(L"bad", &dmo_a, &cat1, 0, 0, NULL, 1, NULL), E_INVALIDARG);

    CHECK_HR(fn_unreg(NULL, &cat1), E_POINTER);
    CHECK_HR(fn_unreg(&dmo_a, NULL), E_POINTER);
    CHECK_HR(fn_unreg(&dmo_a, &cat1), S_OK);
    CHECK_HR(fn_unreg(&dmo_a, &guid_null), S_FALSE);

    WCHAR namebuf[80];
    namebuf[0] = L'Z';
    CHECK_HR(fn_getname(&dmo_a, NULL), E_FAIL);
    CHECK_HR(fn_getname(&dmo_a, namebuf), E_FAIL);
    CHECK(namebuf[0] == L'Z');

    ULONG in_sup = 99, out_sup = 99;
    DMO_PARTIAL_MEDIATYPE got_in[4], got_out[4];
    CHECK_HR(fn_gettypes(&dmo_a, 1, &in_sup, got_in, 1, &out_sup, got_out), E_FAIL);

    /* Empty category enumeration & IEnumDMO parameter validation (zeroing out-ptr on E_POINTER) */
    IEnumDMO *en = (IEnumDMO *)(ULONG_PTR)0x1;
    CHECK_HR(fn_enum(NULL, 0, 0, NULL, 0, NULL, &en), E_POINTER);
    CHECK(en == NULL);
    CHECK_HR(fn_enum(&cat_empty, 0, 0, NULL, 0, NULL, NULL), E_POINTER);
    CHECK_HR(fn_enum(&cat_empty, 0, 1, NULL, 0, NULL, &en), E_INVALIDARG);
    CHECK_HR(fn_enum(&cat_empty, 0, 0, NULL, 0, NULL, &en), S_OK);
    CHECK(en != NULL);
    if (en) {
        void *qi_p = NULL;
        CHECK_HR(IEnumDMO_QueryInterface(en, &IID_IEnumDMO, &qi_p), S_OK);
        CHECK(qi_p == en);
        if (qi_p) IUnknown_Release((IUnknown *)qi_p);
        qi_p = NULL;
        CHECK_HR(IEnumDMO_QueryInterface(en, &IID_IUnknown, &qi_p), S_OK);
        CHECK(qi_p == en);
        if (qi_p) IUnknown_Release((IUnknown *)qi_p);
        CHECK_HR(IEnumDMO_QueryInterface(en, &IID_IPin, &qi_p), E_NOINTERFACE);
        CHECK_HR(IEnumDMO_QueryInterface(en, &IID_IUnknown, NULL), E_POINTER);

        CLSID cl;
        WCHAR *nm = NULL;
        DWORD fetched = 7;
        CHECK_HR(IEnumDMO_Next(en, 1, &cl, &nm, NULL), S_FALSE);
        CHECK_HR(IEnumDMO_Next(en, 2, &cl, &nm, NULL), E_INVALIDARG);
        CHECK_HR(IEnumDMO_Next(en, 2, NULL, &nm, &fetched), E_POINTER);
        CHECK_HR(IEnumDMO_Next(en, 2, &cl, NULL, &fetched), S_FALSE);
        CHECK(fetched == 0);
        CHECK_HR(IEnumDMO_Next(en, 0, &cl, NULL, &fetched), S_OK);
        CHECK(fetched == 0);
        CHECK_HR(IEnumDMO_Clone(en, NULL), E_POINTER);
        CHECK(IEnumDMO_Release(en) == 0);
    }

    /* Register 3 test DMOs: A (unkeyed, cat1+cat2), B (keyed, cat1), C (unkeyed, long name, wildcard subtype, cat1) */
    const DMO_PARTIAL_MEDIATYPE a_in[2] = { { type_maj1, type_sub1 }, { type_maj1, type_sub2 } };
    const DMO_PARTIAL_MEDIATYPE a_out[1] = { { type_maj2, type_sub1 } };
    const DMO_PARTIAL_MEDIATYPE b_in[1] = { { type_maj1, type_sub3 } };
    const DMO_PARTIAL_MEDIATYPE b_out[2] = { { type_maj2, type_sub2 }, { type_maj2, type_sub3 } };
    const DMO_PARTIAL_MEDIATYPE c_in[1] = { { type_maj1, guid_null } };
    const DMO_PARTIAL_MEDIATYPE c_out[1] = { { guid_null, type_sub2 } };

    WCHAR long_name[96];
    for (int i = 0; i < 90; i++) long_name[i] = (WCHAR)(L'A' + (i % 26));
    long_name[90] = 0;

    CHECK_HR(fn_reg(L"Test DMO Alpha", &dmo_a, &cat1, 0, 2, a_in, 1, a_out), S_OK);
    CHECK_HR(fn_reg(L"Test DMO Alpha", &dmo_a, &cat2, 0, 2, a_in, 1, a_out), S_OK);
    CHECK_HR(fn_reg(L"Test DMO Beta Keyed", &dmo_b, &cat1, DMO_REGISTERF_IS_KEYED, 1, b_in, 2, b_out), S_OK);
    CHECK_HR(fn_reg(long_name, &dmo_c, &cat1, 0, 1, c_in, 1, c_out), S_OK);

    /* Verify Windows registry layout directly */
    {
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\99392101-441F-4CD3-BCA8-3E6799AF3411", 0, KEY_READ, &hk) == ERROR_SUCCESS);
        if (hk) RegCloseKey(hk);
        hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\99392102-441F-4CD3-BCA8-3E6799AF3412\\Keyed", 0, KEY_READ, &hk) == ERROR_SUCCESS);
        if (hk) RegCloseKey(hk);
        hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\Categories\\99392001-441F-4CD3-BCA8-3E6799AF3401\\99392101-441F-4CD3-BCA8-3E6799AF3411", 0, KEY_READ, &hk) == ERROR_SUCCESS);
        if (hk) RegCloseKey(hk);
    }

    /* DMOGetName: exact & 80-char truncation */
    memset(namebuf, 0xCC, sizeof(namebuf));
    CHECK_HR(fn_getname(&dmo_a, namebuf), S_OK);
    CHECK(wcscmp(namebuf, L"Test DMO Alpha") == 0);
    CHECK_HR(fn_getname(&dmo_a, NULL), E_POINTER);

    memset(namebuf, 0xCC, sizeof(namebuf));
    CHECK_HR(fn_getname(&dmo_c, namebuf), S_OK);
    CHECK(wcslen(namebuf) == 79 && wcsncmp(namebuf, long_name, 79) == 0 && namebuf[79] == 0);

    /* DMOGetTypes: 0 requested, partial (1 of 2), full (over-requested) */
    in_sup = 99; out_sup = 99;
    CHECK_HR(fn_gettypes(&dmo_a, 0, &in_sup, got_in, 0, &out_sup, NULL), S_OK);
    CHECK(in_sup == 0 && out_sup == 0);

    memset(got_in, 0, sizeof(got_in));
    CHECK_HR(fn_gettypes(&dmo_a, 1, &in_sup, got_in, 0, &out_sup, NULL), S_OK);
    CHECK(in_sup == 1 && out_sup == 0);
    CHECK(memcmp(&got_in[0], &a_in[0], sizeof(DMO_PARTIAL_MEDIATYPE)) == 0);

    memset(got_in, 0, sizeof(got_in));
    memset(got_out, 0, sizeof(got_out));
    CHECK_HR(fn_gettypes(&dmo_a, 4, &in_sup, got_in, 4, &out_sup, got_out), S_OK);
    CHECK(in_sup == 2 && out_sup == 1);
    CHECK(memcmp(got_in, a_in, sizeof(a_in)) == 0);
    CHECK(memcmp(got_out, a_out, sizeof(a_out)) == 0);

    /* DMOEnum: category filter excluding keyed (A and C only) */
    en = NULL;
    CHECK_HR(fn_enum(&cat1, 0, 0, NULL, 0, NULL, &en), S_OK);
    if (en) {
        CLSID cls[4];
        WCHAR *names[4] = { NULL, NULL, NULL, NULL };
        DWORD got = 0;
        CHECK_HR(IEnumDMO_Next(en, 4, cls, names, &got), S_FALSE);
        CHECK(got == 2);
        int saw_a = 0, saw_b = 0, saw_c = 0;
        for (DWORD i = 0; i < got; i++) {
            if (IsEqualGUID(&cls[i], &dmo_a)) { saw_a++; CHECK(names[i] && wcscmp(names[i], L"Test DMO Alpha") == 0); }
            else if (IsEqualGUID(&cls[i], &dmo_b)) { saw_b++; }
            else if (IsEqualGUID(&cls[i], &dmo_c)) { saw_c++; CHECK(names[i] && wcscmp(names[i], long_name) == 0); }
            if (names[i]) CoTaskMemFree(names[i]);
        }
        CHECK(saw_a == 1 && saw_b == 0 && saw_c == 1);
        CHECK(IEnumDMO_Release(en) == 0);
    }

    /* DMOEnum: category filter WITH DMO_ENUMF_INCLUDE_KEYED + Skip/Reset/Clone/Names=NULL */
    en = NULL;
    CHECK_HR(fn_enum(&cat1, DMO_ENUMF_INCLUDE_KEYED, 0, NULL, 0, NULL, &en), S_OK);
    if (en) {
        CLSID c0, c12[2], all[4];
        WCHAR *n0 = NULL, *n12[2] = { NULL, NULL };
        DWORD got = 0;
        CHECK_HR(IEnumDMO_Next(en, 1, &c0, &n0, NULL), S_OK);
        if (n0) CoTaskMemFree(n0);

        /* Windows msdmo IEnumDMO::Clone returns E_NOTIMPL */
        IEnumDMO *cl = (IEnumDMO *)(ULONG_PTR)1;
        CHECK_HR(IEnumDMO_Clone(en, &cl), E_NOTIMPL);
        CHECK(cl == NULL);

        /* Skip(1) advances from 1 -> 2, Next(1) yields item 2, Skip(5) returns S_FALSE */
        CHECK_HR(IEnumDMO_Skip(en, 1), S_OK);
        CLSID c2;
        WCHAR *n2 = NULL;
        CHECK_HR(IEnumDMO_Next(en, 1, &c2, &n2, &got), S_OK);
        CHECK(got == 1);
        if (n2) CoTaskMemFree(n2);
        CHECK_HR(IEnumDMO_Skip(en, 5), S_FALSE);

        /* Reset rewinds to 0; Names == NULL works */
        CHECK_HR(IEnumDMO_Reset(en), S_OK);
        CHECK_HR(IEnumDMO_Next(en, 3, all, NULL, &got), S_OK);
        CHECK(got == 3 && IsEqualGUID(&c2, &all[2]));
        int saw_a = 0, saw_b = 0, saw_c = 0;
        for (DWORD i = 0; i < got; i++) {
            if (IsEqualGUID(&all[i], &dmo_a)) saw_a++;
            else if (IsEqualGUID(&all[i], &dmo_b)) saw_b++;
            else if (IsEqualGUID(&all[i], &dmo_c)) saw_c++;
        }
        CHECK(saw_a == 1 && saw_b == 1 && saw_c == 1);
        CHECK(IEnumDMO_Release(en) == 0);
    }

    /* DMOEnum: GUID_NULL category deduplicates A (registered in both cat1 and cat2) */
    en = NULL;
    CHECK_HR(fn_enum(&guid_null, 0, 1, &a_in[1], 1, &a_out[0], &en), S_OK);
    if (en) {
        CLSID cls[8];
        DWORD got = 0;
        IEnumDMO_Next(en, 8, cls, NULL, &got);
        int saw_a = 0;
        for (DWORD i = 0; i < got; i++) if (IsEqualGUID(&cls[i], &dmo_a)) saw_a++;
        CHECK(saw_a == 1);
        CHECK(IEnumDMO_Release(en) == 0);
    }

    /* DMOEnum: media type wildcard matching (type_maj1 + GUID_NULL matches A, B, C; sub3 matches B and C(wildcard)) */
    {
        const DMO_PARTIAL_MEDIATYPE f_sub3 = { type_maj1, type_sub3 };
        en = NULL;
        CHECK_HR(fn_enum(&cat1, DMO_ENUMF_INCLUDE_KEYED, 1, &f_sub3, 0, NULL, &en), S_OK);
        if (en) {
            CLSID cls[4];
            DWORD got = 0;
            CHECK_HR(IEnumDMO_Next(en, 4, cls, NULL, &got), S_FALSE);
            CHECK(got == 2);
            int saw_a = 0, saw_b = 0, saw_c = 0;
            for (DWORD i = 0; i < got; i++) {
                if (IsEqualGUID(&cls[i], &dmo_a)) saw_a++;
                else if (IsEqualGUID(&cls[i], &dmo_b)) saw_b++;
                else if (IsEqualGUID(&cls[i], &dmo_c)) saw_c++;
            }
            CHECK(saw_a == 0 && saw_b == 1 && saw_c == 1);
            CHECK(IEnumDMO_Release(en) == 0);
        }

        /* Output filter with major wildcard (GUID_NULL + type_sub2 matches B and C) */
        const DMO_PARTIAL_MEDIATYPE f_out_wild = { guid_null, type_sub2 };
        en = NULL;
        CHECK_HR(fn_enum(&cat1, DMO_ENUMF_INCLUDE_KEYED, 0, NULL, 1, &f_out_wild, &en), S_OK);
        if (en) {
            CLSID cls[4];
            DWORD got = 0;
            CHECK_HR(IEnumDMO_Next(en, 4, cls, NULL, &got), S_FALSE);
            CHECK(got == 2);
            CHECK(IEnumDMO_Release(en) == 0);
        }
    }

    /* DMOGetTypes bounds safety on non-multiple-of-32 registry blob */
    {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\99392103-441F-4CD3-BCA8-3E6799AF3413", 0, KEY_WRITE, &hk) == ERROR_SUCCESS) {
            BYTE weird[40];
            memcpy(weird, &c_in[0], sizeof(DMO_PARTIAL_MEDIATYPE));
            memset(weird + 32, 0xEE, 8);
            RegSetValueExW(hk, L"InputTypes", 0, REG_BINARY, weird, sizeof(weird));
            RegCloseKey(hk);
            in_sup = 99; out_sup = 99;
            CHECK_HR(fn_gettypes(&dmo_c, 4, &in_sup, got_in, 4, &out_sup, got_out), S_OK);
            CHECK(in_sup == 1 && memcmp(&got_in[0], &c_in[0], sizeof(DMO_PARTIAL_MEDIATYPE)) == 0);
            CHECK(out_sup == 1 && memcmp(&got_out[0], &c_out[0], sizeof(DMO_PARTIAL_MEDIATYPE)) == 0);
        }
    }

    /* DMOUnregister: partial category removal preserves root until unreferenced */
    CHECK_HR(fn_unreg(&dmo_a, &cat1), S_OK);
    CHECK_HR(fn_unreg(&dmo_a, &cat1), S_FALSE);
    CHECK_HR(fn_getname(&dmo_a, namebuf), S_OK);   /* still in cat2! */
    CHECK_HR(fn_unreg(&dmo_a, &cat2), S_OK);
    CHECK_HR(fn_getname(&dmo_a, namebuf), E_FAIL); /* root cleaned up */

    /* DMOUnregister(GUID_NULL) removes keyed DMO including its Keyed subkey */
    CHECK_HR(fn_unreg(&dmo_b, &guid_null), S_OK);
    CHECK_HR(fn_getname(&dmo_b, namebuf), E_FAIL);
    CHECK_HR(fn_unreg(&dmo_b, &guid_null), S_FALSE);

    CHECK_HR(fn_unreg(&dmo_c, &cat1), S_OK);
    CHECK_HR(fn_getname(&dmo_c, namebuf), E_FAIL);

    /* Clean up our test category keys */
    RegDeleteKeyW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\Categories\\99392001-441F-4CD3-BCA8-3E6799AF3401");
    RegDeleteKeyW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\Categories\\99392002-441F-4CD3-BCA8-3E6799AF3402");

    FreeLibrary(mod);
}

/* ------------------------------------------------------------------ msvfw32.dll (Topic 404) */

typedef BOOL (WINAPI *pfn_ICInfo_t)(DWORD, DWORD, ICINFO *);
typedef LRESULT (WINAPI *pfn_ICClose_t)(HIC);
static pfn_ICInfo_t g_vfw_icinfo_reentrant;
static pfn_ICClose_t g_vfw_icclose_reentrant;
static int g_vfw_drv_loads, g_vfw_drv_opens, g_vfw_drv_closes, g_vfw_drv_decomp, g_vfw_drv_comp;
static int g_vfw_drv_comp_ends, g_vfw_drv_draw_begin, g_vfw_drv_draw, g_vfw_drv_reentered;
static int g_vfw_drv_dontdraw_mode, g_vfw_drv_no_getinfo;

static LRESULT CALLBACK test_vfw_drvproc(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM lp1, LPARAM lp2)
{
    switch (msg) {
    case DRV_LOAD:
        g_vfw_drv_loads++;
        return 1;
    case DRV_ENABLE:
    case DRV_DISABLE:
    case DRV_FREE:
        return 1;
    case DRV_OPEN: {
        ICOPEN *ico = (ICOPEN *)lp2;
        if (!ico || ico->dwSize < sizeof(ICOPEN)) return 0;
        g_vfw_drv_opens++;
        return (LRESULT)0x12345;
    }
    case DRV_CLOSE:
        g_vfw_drv_closes++;
        return 1;
    case ICM_GETINFO: {
        if (g_vfw_drv_no_getinfo) return ICERR_UNSUPPORTED;
        ICINFO *info = (ICINFO *)lp1;
        if (!info || (DWORD)lp2 < sizeof(ICINFO)) return 0;
        info->dwSize = sizeof(ICINFO);
        info->fccType = ICTYPE_VIDEO;
        info->fccHandler = mmioFOURCC('t','t','v','1');
        info->dwFlags = VIDCF_QUALITY;
        info->dwVersion = 0x00010002;
        info->dwVersionICM = ICVERSION;
        wcscpy(info->szName, L"TTV1");
        wcscpy(info->szDescription, L"Titania Test Codec");
        return (LRESULT)sizeof(ICINFO);
    }
    case ICM_DECOMPRESS_QUERY: {
        BITMAPINFOHEADER *biIn = (BITMAPINFOHEADER *)lp1;
        if (!biIn || biIn->biCompression != mmioFOURCC('t','t','v','1')) return ICERR_BADFORMAT;
        return ICERR_OK;
    }
    case ICM_COMPRESS_GET_FORMAT: {
        BITMAPINFOHEADER *biIn = (BITMAPINFOHEADER *)lp1;
        BITMAPINFOHEADER *biOut = (BITMAPINFOHEADER *)lp2;
        if (!biIn) return ICERR_BADFORMAT;
        if (!biOut) return (LRESULT)sizeof(BITMAPINFOHEADER);
        *biOut = *biIn;
        biOut->biCompression = mmioFOURCC('t','t','v','1');
        return ICERR_OK;
    }
    case ICM_COMPRESS_GET_SIZE:
        return 64;
    case ICM_COMPRESS_END:
        g_vfw_drv_comp_ends++;
        return ICERR_OK;
    case ICM_DECOMPRESS_BEGIN:
    case ICM_DECOMPRESS_END:
    case ICM_COMPRESS_QUERY:
    case ICM_COMPRESS_BEGIN:
        return ICERR_OK;
    case ICM_DECOMPRESS: {
        ICDECOMPRESS *icd = (ICDECOMPRESS *)lp1;
        if (!icd || !icd->lpInput || !icd->lpOutput || id != 0x12345) return ICERR_BADPARAM;
        if (g_vfw_drv_dontdraw_mode) return ICERR_DONTDRAW;
        /* Re-enter msvfw32 from inside DRIVERPROC to verify table lock was dropped */
        if (g_vfw_icinfo_reentrant) {
            ICINFO re = { 0 };
            if (g_vfw_icinfo_reentrant(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), &re))
                g_vfw_drv_reentered++;
        }
        g_vfw_drv_decomp++;
        const BYTE *in = (const BYTE *)icd->lpInput;
        BYTE *out = (BYTE *)icd->lpOutput;
        for (int i = 0; i < 4; i++) out[i] = (BYTE)(in[i] ^ 0x5A);
        return ICERR_OK;
    }
    case ICM_COMPRESS: {
        ICCOMPRESS *icc = (ICCOMPRESS *)lp1;
        if (!icc || !icc->lpInput || !icc->lpOutput || !icc->lpbiOutput) return ICERR_BADPARAM;
        g_vfw_drv_comp++;
        const BYTE *in = (const BYTE *)icc->lpInput;
        BYTE *out = (BYTE *)icc->lpOutput;
        for (int i = 0; i < 4; i++) out[i] = (BYTE)(in[i] ^ 0xA5);
        icc->lpbiOutput->biSizeImage = 4;
        if (icc->lpdwFlags) *icc->lpdwFlags = AVIIF_KEYFRAME;
        return ICERR_OK;
    }
    case ICM_DRAW_BEGIN: {
        ICDRAWBEGIN *icdb = (ICDRAWBEGIN *)lp1;
        if (!icdb || icdb->dxDst != 64 || icdb->dyDst != 48 || icdb->dwRate != 30 || icdb->dwScale != 1)
            return ICERR_BADPARAM;
        g_vfw_drv_draw_begin++;
        return ICERR_OK;
    }
    case ICM_DRAW: {
        ICDRAW *icdr = (ICDRAW *)lp1;
        if (!icdr || icdr->cbData != 16 || icdr->lTime != 77) return ICERR_BADPARAM;
        g_vfw_drv_draw++;
        return ICERR_OK;
    }
    case ICM_USER + 200:
        return (LRESULT)(lp1 + lp2 + (LPARAM)id);
    case ICM_USER + 201:
        /* Reentrant self-ICClose(hic) while inside ICSendMessage: must defer DRV_CLOSE until return */
        if (g_vfw_icclose_reentrant) {
            LRESULT cr = g_vfw_icclose_reentrant((HIC)hdrvr);
            return (cr == ICERR_OK && g_vfw_drv_closes == 0) ? 42 : -1;
        }
        return -1;
    default:
        return ICERR_UNSUPPORTED;
    }
}

static void test_msvfw32(void)
{
    HMODULE mod = LoadLibraryA("msvfw32.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    /* 1. Synthetic PE IMAGE_EXPORT_DIRECTORY walk + GetProcAddress parity for all 46 exports */
    static const char *const expected_exports[] = {
        "VideoForWindowsVersion",
        "DrawDibBegin", "DrawDibChangePalette", "DrawDibClose", "DrawDibDraw", "DrawDibEnd",
        "DrawDibGetBuffer", "DrawDibGetPalette", "DrawDibOpen", "DrawDibProfileDisplay",
        "DrawDibRealize", "DrawDibSetPalette", "DrawDibStart", "DrawDibStop", "DrawDibTime",
        "GetOpenFileNamePreview", "GetOpenFileNamePreviewA", "GetOpenFileNamePreviewW",
        "GetSaveFileNamePreviewA", "GetSaveFileNamePreviewW",
        "ICClose", "ICCompress", "ICCompressorChoose", "ICCompressorFree", "ICDecompress",
        "ICDraw", "ICDrawBegin", "ICGetDisplayFormat", "ICGetInfo", "ICImageCompress",
        "ICImageDecompress", "ICInfo", "ICInstall", "ICLocate", "ICOpen", "ICOpenFunction",
        "ICRemove", "ICSendMessage", "ICSeqCompressFrame", "ICSeqCompressFrameEnd",
        "ICSeqCompressFrameStart",
        "MCIWndCreate", "MCIWndCreateA", "MCIWndCreateW", "MCIWndRegisterClass",
        "StretchDIB",
    };
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE);
    const IMAGE_DATA_DIRECTORY *exp_dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(exp_dd->VirtualAddress != 0 && exp_dd->Size >= sizeof(IMAGE_EXPORT_DIRECTORY));
    if (exp_dd->VirtualAddress != 0) {
        const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_dd->VirtualAddress);
        const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
        CHECK(ed->NumberOfNames >= sizeof(expected_exports) / sizeof(*expected_exports));
        for (size_t i = 0; i < sizeof(expected_exports) / sizeof(*expected_exports); i++) {
            int found_eat = 0;
            for (DWORD j = 0; j < ed->NumberOfNames; j++) {
                const char *ename = (const char *)(base + names[j]);
                if (!strcmp(ename, expected_exports[i])) { found_eat = 1; break; }
            }
            FARPROC p = GetProcAddress(mod, expected_exports[i]);
            if (!found_eat || !p) {
                printf("FAIL msvfw32 export %s: eat=%d gpa=%p\n", expected_exports[i], found_eat, (void *)p);
                fails++;
            }
        }
    }

    /* Ordinal #2 = VideoForWindowsVersion */
    DWORD (WINAPI *fn_VfwVer)(void) = (void *)GetProcAddress(mod, "VideoForWindowsVersion");
    DWORD (WINAPI *fn_ord2)(void) = (void *)GetProcAddress(mod, MAKEINTRESOURCEA(2));
    CHECK(fn_VfwVer != NULL && fn_ord2 != NULL);
    if (fn_VfwVer) CHECK(fn_VfwVer() == 0x010A00BEu);
    if (fn_ord2) CHECK(fn_ord2() == 0x010A00BEu);

    /* Resolve DrawDib* and IC* entry points */
    HDRAWDIB (WINAPI *fn_DrawDibOpen)(void) = (void *)GetProcAddress(mod, "DrawDibOpen");
    BOOL (WINAPI *fn_DrawDibClose)(HDRAWDIB) = (void *)GetProcAddress(mod, "DrawDibClose");
    BOOL (WINAPI *fn_DrawDibBegin)(HDRAWDIB, HDC, int, int, LPBITMAPINFOHEADER, int, int, UINT) = (void *)GetProcAddress(mod, "DrawDibBegin");
    BOOL (WINAPI *fn_DrawDibEnd)(HDRAWDIB) = (void *)GetProcAddress(mod, "DrawDibEnd");
    BOOL (WINAPI *fn_DrawDibDraw)(HDRAWDIB, HDC, int, int, int, int, LPBITMAPINFOHEADER, LPVOID, int, int, int, int, UINT) = (void *)GetProcAddress(mod, "DrawDibDraw");
    LPVOID (WINAPI *fn_DrawDibGetBuffer)(HDRAWDIB, LPBITMAPINFOHEADER, DWORD, DWORD) = (void *)GetProcAddress(mod, "DrawDibGetBuffer");
    HPALETTE (WINAPI *fn_DrawDibGetPalette)(HDRAWDIB) = (void *)GetProcAddress(mod, "DrawDibGetPalette");
    BOOL (WINAPI *fn_DrawDibSetPalette)(HDRAWDIB, HPALETTE) = (void *)GetProcAddress(mod, "DrawDibSetPalette");
    BOOL (WINAPI *fn_DrawDibChangePalette)(HDRAWDIB, int, int, LPPALETTEENTRY) = (void *)GetProcAddress(mod, "DrawDibChangePalette");
    UINT (WINAPI *fn_DrawDibRealize)(HDRAWDIB, HDC, BOOL) = (void *)GetProcAddress(mod, "DrawDibRealize");
    BOOL (WINAPI *fn_DrawDibStart)(HDRAWDIB, DWORD) = (void *)GetProcAddress(mod, "DrawDibStart");
    BOOL (WINAPI *fn_DrawDibStop)(HDRAWDIB) = (void *)GetProcAddress(mod, "DrawDibStop");
    BOOL (WINAPI *fn_DrawDibTime)(HDRAWDIB, LPDRAWDIBTIME) = (void *)GetProcAddress(mod, "DrawDibTime");
    LRESULT (WINAPI *fn_DrawDibProfileDisplay)(LPBITMAPINFOHEADER) = (void *)GetProcAddress(mod, "DrawDibProfileDisplay");
    void (WINAPI *fn_StretchDIB)(LPBITMAPINFOHEADER, LPVOID, int, int, int, int, LPBITMAPINFOHEADER, LPVOID, int, int, int, int) = (void *)GetProcAddress(mod, "StretchDIB");

    BOOL (WINAPI *fn_ICInfo)(DWORD, DWORD, ICINFO *) = (void *)GetProcAddress(mod, "ICInfo");
    BOOL (WINAPI *fn_ICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT) = (void *)GetProcAddress(mod, "ICInstall");
    BOOL (WINAPI *fn_ICRemove)(DWORD, DWORD, UINT) = (void *)GetProcAddress(mod, "ICRemove");
    HIC (WINAPI *fn_ICOpen)(DWORD, DWORD, UINT) = (void *)GetProcAddress(mod, "ICOpen");
    HIC (WINAPI *fn_ICOpenFunction)(DWORD, DWORD, UINT, FARPROC) = (void *)GetProcAddress(mod, "ICOpenFunction");
    LRESULT (WINAPI *fn_ICClose)(HIC) = (void *)GetProcAddress(mod, "ICClose");
    LRESULT (WINAPI *fn_ICSendMessage)(HIC, UINT, DWORD_PTR, DWORD_PTR) = (void *)GetProcAddress(mod, "ICSendMessage");
    LRESULT (WINAPI *fn_ICGetInfo)(HIC, ICINFO *, DWORD) = (void *)GetProcAddress(mod, "ICGetInfo");
    HIC (WINAPI *fn_ICLocate)(DWORD, DWORD, LPBITMAPINFOHEADER, LPBITMAPINFOHEADER, WORD) = (void *)GetProcAddress(mod, "ICLocate");
    HIC (WINAPI *fn_ICGetDisplayFormat)(HIC, LPBITMAPINFOHEADER, LPBITMAPINFOHEADER, int, int, int) = (void *)GetProcAddress(mod, "ICGetDisplayFormat");
    DWORD (WINAPIV *fn_ICCompress)(HIC, DWORD, LPBITMAPINFOHEADER, LPVOID, LPBITMAPINFOHEADER, LPVOID, LPDWORD, LPDWORD, LONG, DWORD, DWORD, LPBITMAPINFOHEADER, LPVOID) = (void *)GetProcAddress(mod, "ICCompress");
    DWORD (WINAPIV *fn_ICDecompress)(HIC, DWORD, LPBITMAPINFOHEADER, LPVOID, LPBITMAPINFOHEADER, LPVOID) = (void *)GetProcAddress(mod, "ICDecompress");
    DWORD (WINAPIV *fn_ICDrawBegin)(HIC, DWORD, HPALETTE, HWND, HDC, int, int, int, int, LPBITMAPINFOHEADER, int, int, int, int, DWORD, DWORD) = (void *)GetProcAddress(mod, "ICDrawBegin");
    DWORD (WINAPIV *fn_ICDraw)(HIC, DWORD, LPVOID, LPVOID, DWORD, LONG) = (void *)GetProcAddress(mod, "ICDraw");
    HANDLE (WINAPI *fn_ICImageCompress)(HIC, UINT, LPBITMAPINFO, LPVOID, LPBITMAPINFO, LONG, LONG *) = (void *)GetProcAddress(mod, "ICImageCompress");
    HANDLE (WINAPI *fn_ICImageDecompress)(HIC, UINT, LPBITMAPINFO, LPVOID, LPBITMAPINFO) = (void *)GetProcAddress(mod, "ICImageDecompress");
    BOOL (WINAPI *fn_ICSeqStart)(PCOMPVARS, LPBITMAPINFO) = (void *)GetProcAddress(mod, "ICSeqCompressFrameStart");
    LPVOID (WINAPI *fn_ICSeqFrame)(PCOMPVARS, UINT, LPVOID, BOOL *, LONG *) = (void *)GetProcAddress(mod, "ICSeqCompressFrame");
    void (WINAPI *fn_ICSeqEnd)(PCOMPVARS) = (void *)GetProcAddress(mod, "ICSeqCompressFrameEnd");
    void (WINAPI *fn_ICCompFree)(PCOMPVARS) = (void *)GetProcAddress(mod, "ICCompressorFree");
    BOOL (WINAPI *fn_ICCompChoose)(HWND, UINT, LPVOID, LPVOID, PCOMPVARS, LPSTR) = (void *)GetProcAddress(mod, "ICCompressorChoose");
    BOOL (WINAPIV *fn_MCIWndReg)(void) = (void *)GetProcAddress(mod, "MCIWndRegisterClass");

    CHECK(fn_DrawDibOpen && fn_DrawDibClose && fn_DrawDibBegin && fn_DrawDibEnd && fn_DrawDibDraw &&
          fn_DrawDibGetBuffer && fn_DrawDibGetPalette && fn_DrawDibSetPalette && fn_DrawDibChangePalette &&
          fn_DrawDibRealize && fn_DrawDibStart && fn_DrawDibStop && fn_DrawDibTime && fn_DrawDibProfileDisplay &&
          fn_StretchDIB && fn_ICInfo && fn_ICInstall && fn_ICRemove && fn_ICOpen && fn_ICOpenFunction &&
          fn_ICClose && fn_ICSendMessage && fn_ICGetInfo && fn_ICLocate && fn_ICGetDisplayFormat &&
          fn_ICCompress && fn_ICDecompress && fn_ICDrawBegin && fn_ICDraw && fn_ICImageCompress &&
          fn_ICImageDecompress && fn_ICSeqStart && fn_ICSeqFrame && fn_ICSeqEnd && fn_ICCompFree &&
          fn_ICCompChoose && fn_MCIWndReg);

    /* 2. DrawDib* real GDI pixel blitting (32-bit, 24-bit odd-width, RLE8 compressed, DDF_DONTDRAW/DDF_UPDATE, palettes) */
    {
        CHECK((fn_DrawDibProfileDisplay(NULL) & (PD_CAN_DRAW_DIB | PD_CAN_STRETCHDIB)) == (PD_CAN_DRAW_DIB | PD_CAN_STRETCHDIB));

        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(hdc != NULL);
        BITMAPINFO dst_bmi;
        memset(&dst_bmi, 0, sizeof(dst_bmi));
        dst_bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        dst_bmi.bmiHeader.biWidth = 16;
        dst_bmi.bmiHeader.biHeight = -16; /* top-down destination DIB section */
        dst_bmi.bmiHeader.biPlanes = 1;
        dst_bmi.bmiHeader.biBitCount = 32;
        dst_bmi.bmiHeader.biCompression = BI_RGB;
        DWORD *dst_px = NULL;
        HBITMAP hbmp = CreateDIBSection(hdc, &dst_bmi, DIB_RGB_COLORS, (void **)&dst_px, NULL, 0);
        CHECK(hbmp != NULL && dst_px != NULL);
        HGDIOBJ old_bmp = SelectObject(hdc, hbmp);
        memset(dst_px, 0, 16 * 16 * 4);

        HDRAWDIB hdd = fn_DrawDibOpen();
        CHECK(hdd != NULL);

        /* 2a. 32-bit bottom-up DIB: rows 0..3 (bottom half) = blue RGB(10,60,230), rows 4..7 (top half) = red RGB(220,40,20) */
        BITMAPINFOHEADER bi32;
        memset(&bi32, 0, sizeof(bi32));
        bi32.biSize = sizeof(bi32);
        bi32.biWidth = 8;
        bi32.biHeight = 8;
        bi32.biPlanes = 1;
        bi32.biBitCount = 32;
        bi32.biCompression = BI_RGB;
        DWORD src32[8 * 8];
        for (int y = 0; y < 8; y++) {
            /* Bottom-up: y=0..3 is bottom half (blue), y=4..7 is top half (red) */
            DWORD px = (y < 4) ? ((10u << 16) | (60u << 8) | 230u) : ((220u << 16) | (40u << 8) | 20u);
            for (int x = 0; x < 8; x++) src32[y * 8 + x] = px;
        }
        CHECK(fn_DrawDibBegin(hdd, hdc, 8, 8, &bi32, 8, 8, 0));
        CHECK(fn_DrawDibDraw(hdd, hdc, 2, 3, 8, 8, &bi32, src32, 0, 0, 8, 8, DDF_SAME_HDC | DDF_SAME_DRAW));
        /* Verify real pixels in HDC via GetPixel AND GetDIBits! */
        CHECK(GetPixel(hdc, 0, 0) == RGB(0, 0, 0));         /* untouched margin */
        CHECK(GetPixel(hdc, 4, 4) == RGB(220, 40, 20));     /* top half of 8x8 at (2,3) -> y in 3..6 */
        CHECK(GetPixel(hdc, 4, 9) == RGB(10, 60, 230));     /* bottom half -> y in 7..10 */

        DWORD readback[16 * 16];
        memset(readback, 0, sizeof(readback));
        CHECK(GetDIBits(hdc, hbmp, 0, 16, readback, &dst_bmi, DIB_RGB_COLORS) == 16);
        CHECK((readback[4 * 16 + 4] & 0xFFFFFFu) == ((220u << 16) | (40u << 8) | 20u));
        CHECK((readback[9 * 16 + 4] & 0xFFFFFFu) == ((10u << 16) | (60u << 8) | 230u));

        /* 2b. DDF_DONTDRAW + DDF_UPDATE + DrawDibGetBuffer */
        memset(dst_px, 0, 16 * 16 * 4);
        DWORD src32_green[8 * 8];
        for (int i = 0; i < 64; i++) src32_green[i] = (30u << 16) | (210u << 8) | 50u;
        CHECK(fn_DrawDibDraw(hdd, hdc, 0, 0, 8, 8, &bi32, src32_green, 0, 0, 8, 8, DDF_DONTDRAW));
        CHECK(GetPixel(hdc, 2, 2) == RGB(0, 0, 0));         /* DDF_DONTDRAW must not paint */
        BITMAPINFOHEADER got_bi;
        memset(&got_bi, 0, sizeof(got_bi));
        void *bufp = fn_DrawDibGetBuffer(hdd, &got_bi, sizeof(got_bi), 0);
        CHECK(bufp != NULL && got_bi.biWidth == 8 && got_bi.biHeight == 8 && got_bi.biBitCount == 32);
        CHECK(fn_DrawDibDraw(hdd, hdc, 1, 1, 8, 8, NULL, NULL, 0, 0, 8, 8, DDF_UPDATE));
        CHECK(GetPixel(hdc, 3, 3) == RGB(30, 210, 50));     /* DDF_UPDATE painted cached green frame */

        /* 2c. 24-bit odd-width DIB (5x4 -> stride = 16 bytes) */
        memset(dst_px, 0, 16 * 16 * 4);
        BITMAPINFOHEADER bi24;
        memset(&bi24, 0, sizeof(bi24));
        bi24.biSize = sizeof(bi24);
        bi24.biWidth = 5;
        bi24.biHeight = 4;
        bi24.biPlanes = 1;
        bi24.biBitCount = 24;
        bi24.biCompression = BI_RGB;
        BYTE src24[16 * 4];
        memset(src24, 0, sizeof(src24));
        for (int y = 0; y < 4; y++) {
            for (int x = 0; x < 5; x++) {
                src24[y * 16 + x * 3 + 0] = 0x11; /* B */
                src24[y * 16 + x * 3 + 1] = 0x88; /* G */
                src24[y * 16 + x * 3 + 2] = 0xEE; /* R */
            }
        }
        CHECK(fn_DrawDibDraw(hdd, hdc, 0, 0, -1, -1, &bi24, src24, 0, 0, 5, 4, 0));
        CHECK(GetPixel(hdc, 4, 3) == RGB(0xEE, 0x88, 0x11));
        CHECK(GetPixel(hdc, 5, 3) == RGB(0, 0, 0));

        /* 2d. Compressed RLE8 DIB drawn via DrawDibDraw (tests ICM mrle integration!) */
        memset(dst_px, 0, 16 * 16 * 4);
        struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } rle_bi;
        memset(&rle_bi, 0, sizeof(rle_bi));
        rle_bi.h.biSize = sizeof(BITMAPINFOHEADER);
        rle_bi.h.biWidth = 4;
        rle_bi.h.biHeight = 4;
        rle_bi.h.biPlanes = 1;
        rle_bi.h.biBitCount = 8;
        rle_bi.h.biCompression = BI_RLE8;
        rle_bi.h.biClrUsed = 4;
        rle_bi.pal[1].rgbRed = 255; rle_bi.pal[1].rgbGreen = 0;   rle_bi.pal[1].rgbBlue = 255; /* magenta */
        rle_bi.pal[2].rgbRed = 0;   rle_bi.pal[2].rgbGreen = 255; rle_bi.pal[2].rgbBlue = 255; /* cyan */
        /* 4 bottom-up rows: bottom 2 rows = index 2 (cyan), top 2 rows = index 1 (magenta) */
        BYTE rle_bits[] = {
            4, 2, 0, 0,
            4, 2, 0, 0,
            4, 1, 0, 0,
            4, 1, 0, 1
        };
        rle_bi.h.biSizeImage = sizeof(rle_bits);
        CHECK(fn_DrawDibDraw(hdd, hdc, 0, 0, 4, 4, &rle_bi.h, rle_bits, 0, 0, 4, 4, 0));
        CHECK(GetPixel(hdc, 1, 0) == RGB(255, 0, 255)); /* top row = magenta */
        CHECK(GetPixel(hdc, 1, 3) == RGB(0, 255, 255)); /* bottom row = cyan */

        /* 2e. Palette, Start/Stop, Time */
        struct { WORD ver; WORD num; PALETTEENTRY e[2]; } lp = { 0x0300, 2, { { 10, 20, 30, 0 }, { 40, 50, 60, 0 } } };
        HPALETTE hpal = CreatePalette((const LOGPALETTE *)&lp);
        CHECK(hpal != NULL);
        CHECK(fn_DrawDibSetPalette(hdd, hpal));
        CHECK(fn_DrawDibGetPalette(hdd) == hpal);
        (void)fn_DrawDibRealize(hdd, hdc, FALSE);
        PALETTEENTRY pe = { 77, 88, 99, 0 };
        CHECK(fn_DrawDibChangePalette(hdd, 0, 1, &pe));
        CHECK(fn_DrawDibStart(hdd, 33333));
        CHECK(fn_DrawDibStop(hdd));
        DRAWDIBTIME dt;
        memset(&dt, 0xCC, sizeof(dt));
        CHECK(fn_DrawDibTime(hdd, &dt) && dt.timeCount >= 4);
        CHECK(fn_DrawDibTime(hdd, &dt) && dt.timeCount == 0); /* reset after query */

        /* 2f. Invalid / overflow / top-down rejection + C1 (lpbi==NULL && lpBits==NULL without DDF_UPDATE) + M2 (palette preserved) */
        CHECK(!fn_DrawDibDraw(hdd, hdc, 0, 0, 8, 8, NULL, NULL, 0, 0, 8, 8, 0));
        {
            HPALETTE orig_pal = (HPALETTE)GetCurrentObject(hdc, OBJ_PAL);
            CHECK(fn_DrawDibDraw(hdd, hdc, 0, 0, 8, 8, &bi32, src32, 0, 0, 8, 8, 0));
            CHECK((HPALETTE)GetCurrentObject(hdc, OBJ_PAL) == orig_pal);
        }
        BITMAPINFOHEADER bad_bi = bi32;
        bad_bi.biHeight = -8;
        CHECK(!fn_DrawDibBegin(hdd, hdc, 8, 8, &bad_bi, 8, 8, 0));
        bad_bi.biHeight = 8;
        bad_bi.biWidth = 0x40000000; /* 32-bit stride overflow */
        CHECK(!fn_DrawDibBegin(hdd, hdc, 8, 8, &bad_bi, 8, 8, 0));
        /* M5: BI_BITFIELDS with 40 < biSize < 52 rejected */
        bad_bi = bi32;
        bad_bi.biCompression = BI_BITFIELDS;
        bad_bi.biSize = 44;
        CHECK(!fn_DrawDibBegin(hdd, hdc, 8, 8, &bad_bi, 8, 8, 0));
        CHECK(!fn_DrawDibTime(hdd, NULL));

        CHECK(fn_DrawDibEnd(hdd));
        CHECK(fn_DrawDibClose(hdd));
        CHECK(!fn_DrawDibClose(hdd)); /* stale handle rejected */
        CHECK(!fn_DrawDibDraw(hdd, hdc, 0, 0, 8, 8, &bi32, src32, 0, 0, 8, 8, 0));

        DeleteObject(hpal);
        SelectObject(hdc, old_bmp);
        DeleteObject(hbmp);
        DeleteDC(hdc);
    }

    /* 3. IC* custom function driver callback + re-entrancy + cdecl ICDecompress/ICCompress/ICDrawBegin/ICDraw */
    {
        g_vfw_icinfo_reentrant = fn_ICInfo;
        g_vfw_drv_loads = g_vfw_drv_opens = g_vfw_drv_closes = 0;
        g_vfw_drv_decomp = g_vfw_drv_comp = g_vfw_drv_draw_begin = g_vfw_drv_draw = g_vfw_drv_reentered = 0;

        CHECK(fn_ICInstall(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), (LPARAM)test_vfw_drvproc, "Test VFW Codec", ICINSTALL_FUNCTION));
        ICINFO info;
        memset(&info, 0, sizeof(info));
        CHECK(fn_ICInfo(ICTYPE_VIDEO, mmioFOURCC('T','T','V','1'), &info));
        CHECK(info.fccType == ICTYPE_VIDEO && info.fccHandler == mmioFOURCC('t','t','v','1'));

        /* Open with uppercase FourCC to verify case-insensitivity */
        HIC hic = fn_ICOpen(mmioFOURCC('V','I','D','C'), mmioFOURCC('T','T','V','1'), ICMODE_DECOMPRESS);
        CHECK(hic != NULL && g_vfw_drv_loads == 1 && g_vfw_drv_opens == 1);
        if (hic) {
            ICINFO gi;
            memset(&gi, 0, sizeof(gi));
            CHECK(fn_ICGetInfo(hic, &gi, sizeof(gi)) == (LRESULT)sizeof(ICINFO));
            CHECK(wcscmp(gi.szName, L"TTV1") == 0);
            CHECK(fn_ICSendMessage(hic, ICM_USER + 200, 10, 20) == 10 + 20 + 0x12345);

            BITMAPINFOHEADER bi_in = { sizeof(BITMAPINFOHEADER), 4, 4, 1, 24, mmioFOURCC('t','t','v','1'), 4, 0, 0, 0, 0 };
            BITMAPINFOHEADER bi_out = { sizeof(BITMAPINFOHEADER), 4, 4, 1, 24, BI_RGB, 0, 0, 0, 0, 0 };
            BYTE in4[4] = { 0x11, 0x22, 0x33, 0x44 }, out4[4] = { 0 };
            CHECK(fn_ICDecompress(hic, 0, &bi_in, in4, &bi_out, out4) == ICERR_OK);
            CHECK(g_vfw_drv_decomp == 1 && g_vfw_drv_reentered == 1);
            CHECK(out4[0] == (0x11 ^ 0x5A) && out4[3] == (0x44 ^ 0x5A));

            DWORD ckid = 0, cflags = 0;
            BYTE comp4[4] = { 0 };
            CHECK(fn_ICCompress(hic, ICCOMPRESS_KEYFRAME, &bi_in, comp4, &bi_out, out4, &ckid, &cflags, 0, 0, 7500, NULL, NULL) == ICERR_OK);
            CHECK(g_vfw_drv_comp == 1 && (cflags & AVIIF_KEYFRAME) && comp4[0] == ((0x11 ^ 0x5A) ^ 0xA5));

            CHECK(fn_ICDrawBegin(hic, 0, NULL, NULL, NULL, 0, 0, 64, 48, &bi_in, 0, 0, 4, 4, 30, 1) == ICERR_OK);
            CHECK(fn_ICDraw(hic, 0, &bi_in, in4, 16, 77) == ICERR_OK);
            CHECK(g_vfw_drv_draw_begin == 1 && g_vfw_drv_draw == 1);

            CHECK(fn_ICClose(hic) == ICERR_OK && g_vfw_drv_closes == 1);
            CHECK(fn_ICClose(hic) == ICERR_BADHANDLE); /* stale handle */
            CHECK(fn_ICSendMessage(hic, ICM_USER + 200, 1, 2) == ICERR_BADHANDLE);
        }

        /* ICLocate finds installed handler via biCompression */
        BITMAPINFOHEADER loc_in = { sizeof(BITMAPINFOHEADER), 4, 4, 1, 24, mmioFOURCC('t','t','v','1'), 4, 0, 0, 0, 0 };
        HIC hloc = fn_ICLocate(ICTYPE_VIDEO, 0, &loc_in, NULL, ICMODE_DECOMPRESS);
        CHECK(hloc != NULL);
        if (hloc) CHECK(fn_ICClose(hloc) == ICERR_OK);

        CHECK(fn_ICRemove(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), 0));
        CHECK(fn_ICRemove(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), 0)); /* Win11 ICRemove returns TRUE even if absent */
        CHECK(fn_ICOpen(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), ICMODE_DECOMPRESS) == NULL);

        /* ICOpenFunction directly */
        HIC hfn = fn_ICOpenFunction(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), ICMODE_DECOMPRESS, (FARPROC)test_vfw_drvproc);
        CHECK(hfn != NULL);
        if (hfn) CHECK(fn_ICClose(hfn) == ICERR_OK);
        g_vfw_icinfo_reentrant = NULL;
    }

    /* 4. Builtin RLE8/BI_RGB round-trip via ICImageCompress, ICImageDecompress, ICSeqCompressFrame*, ICGetDisplayFormat */
    {
        struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } src8;
        memset(&src8, 0, sizeof(src8));
        src8.h.biSize = sizeof(BITMAPINFOHEADER);
        src8.h.biWidth = 4;
        src8.h.biHeight = 4;
        src8.h.biPlanes = 1;
        src8.h.biBitCount = 8;
        src8.h.biCompression = BI_RGB;
        src8.h.biClrUsed = 4;
        src8.pal[1].rgbRed = 200; src8.pal[1].rgbGreen = 100; src8.pal[1].rgbBlue = 50;
        src8.pal[2].rgbRed = 10;  src8.pal[2].rgbGreen = 220; src8.pal[2].rgbBlue = 180;
        BYTE px8[16] = {
            2, 2, 2, 2,
            2, 2, 2, 2,
            1, 1, 1, 1,
            1, 1, 1, 1,
        };

        HIC h_rle = fn_ICOpen(ICTYPE_VIDEO, mmioFOURCC('m','r','l','e'), ICMODE_COMPRESS);
        CHECK(h_rle != NULL);
        if (h_rle) {
            LONG comp_sz = 0;
            HANDLE hcomp = fn_ICImageCompress(h_rle, 0, (LPBITMAPINFO)&src8, px8, NULL, 7500, &comp_sz);
            CHECK(hcomp != NULL && comp_sz > 0);
            if (hcomp) {
                LPBITMAPINFO comp_bmi = (LPBITMAPINFO)GlobalLock(hcomp);
                CHECK(comp_bmi != NULL && comp_bmi->bmiHeader.biCompression == BI_RLE8);
                /* Decompress back via ICImageDecompress(NULL, ...) auto-locating mrle */
                HANDLE hdec = fn_ICImageDecompress(NULL, 0, comp_bmi, NULL, NULL);
                CHECK(hdec != NULL);
                if (hdec) {
                    LPBITMAPINFO dec_bmi = (LPBITMAPINFO)GlobalLock(hdec);
                    CHECK(dec_bmi != NULL && dec_bmi->bmiHeader.biCompression == BI_RGB &&
                          dec_bmi->bmiHeader.biWidth == 4 && dec_bmi->bmiHeader.biHeight == 4 &&
                          dec_bmi->bmiHeader.biBitCount == 8);
                    if (dec_bmi && dec_bmi->bmiHeader.biBitCount == 8) {
                        DWORD ncol = dec_bmi->bmiHeader.biClrUsed ? dec_bmi->bmiHeader.biClrUsed : 256;
                        const BYTE *dec_bits = (const BYTE *)dec_bmi + dec_bmi->bmiHeader.biSize + ncol * sizeof(RGBQUAD);
                        /* Bottom row (y=0) = index 2 = BGR(180,220,10); top row (y=3) = index 1 = BGR(50,100,200) */
                        CHECK(dec_bits[0] == 2 && dec_bits[3 * 4 + 0] == 1);
                        CHECK(dec_bmi->bmiColors[2].rgbBlue == 180 && dec_bmi->bmiColors[2].rgbGreen == 220 && dec_bmi->bmiColors[2].rgbRed == 10);
                        CHECK(dec_bmi->bmiColors[1].rgbBlue == 50 && dec_bmi->bmiColors[1].rgbGreen == 100 && dec_bmi->bmiColors[1].rgbRed == 200);
                    }
                    GlobalUnlock(hdec);
                    GlobalFree(hdec);
                }
                /* ICGetDisplayFormat on RLE8 header (Win11 msrle32 outputs 8bpp BI_RGB + 256-color palette) */
                struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } disp_out;
                memset(&disp_out, 0, sizeof(disp_out));
                HIC hdisp = fn_ICGetDisplayFormat(NULL, &comp_bmi->bmiHeader, &disp_out.h, 32, 0, 0);
                CHECK(hdisp != NULL && disp_out.h.biCompression == BI_RGB && disp_out.h.biBitCount == 8 && disp_out.h.biWidth == 4);
                if (hdisp) CHECK(fn_ICClose(hdisp) == ICERR_OK);

                GlobalUnlock(hcomp);
                GlobalFree(hcomp);
            }

            /* ICSeqCompressFrameStart / ICSeqCompressFrame / ICSeqCompressFrameEnd / ICCompressorFree */
            COMPVARS cv;
            memset(&cv, 0, sizeof(cv));
            cv.cbSize = sizeof(cv);
            cv.hic = h_rle;
            cv.fccType = ICTYPE_VIDEO;
            cv.fccHandler = mmioFOURCC('m','r','l','e');
            cv.lKey = 2;
            cv.lQ = 7500;
            CHECK(fn_ICSeqStart(&cv, (LPBITMAPINFO)&src8));
            BOOL is_key = FALSE;
            LONG fsz = 0;
            void *fbuf = fn_ICSeqFrame(&cv, 0, px8, &is_key, &fsz);
            CHECK(fbuf != NULL && is_key && fsz > 0 && cv.lFrame == 1);
            fn_ICSeqEnd(&cv);
            fn_ICCompFree(&cv); /* also closes h_rle */
            CHECK(cv.hic == NULL);
        }

        /* ICImageDecompress on BI_RGB directly + invalid/overflow rejection */
        HANDLE hrgb = fn_ICImageDecompress(NULL, 0, (LPBITMAPINFO)&src8, px8, NULL);
        CHECK(hrgb != NULL);
        if (hrgb) GlobalFree(hrgb);

        BITMAPINFO bad_rle;
        memset(&bad_rle, 0, sizeof(bad_rle));
        bad_rle.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bad_rle.bmiHeader.biWidth = 0x70000000;
        bad_rle.bmiHeader.biHeight = 4;
        bad_rle.bmiHeader.biPlanes = 1;
        bad_rle.bmiHeader.biBitCount = 8;
        bad_rle.bmiHeader.biCompression = BI_RLE8;
        bad_rle.bmiHeader.biSizeImage = 4;
        CHECK(fn_ICImageDecompress(NULL, 0, &bad_rle, px8, NULL) == NULL);

        /* StretchDIB 2x software stretch + MCIWndRegisterClass + ICCompressorChoose headless cancel */
        BITMAPINFOHEADER sbi = { sizeof(BITMAPINFOHEADER), 2, 2, 1, 32, BI_RGB, 16, 0, 0, 0, 0 };
        BITMAPINFOHEADER dbi = { sizeof(BITMAPINFOHEADER), 4, 4, 1, 32, BI_RGB, 64, 0, 0, 0, 0 };
        DWORD sbuf[4] = { 0x00112233, 0x00445566, 0x00778899, 0x00AABBCC };
        DWORD dbuf[16];
        memset(dbuf, 0, sizeof(dbuf));
        fn_StretchDIB(&dbi, dbuf, 0, 0, 4, 4, &sbi, sbuf, 0, 0, 2, 2);
        CHECK(dbuf[0] == 0x00112233 && dbuf[1] == 0x00112233 && dbuf[15] == 0x00AABBCC);

        CHECK(fn_MCIWndReg());
        COMPVARS bad_cv;
        memset(&bad_cv, 0, sizeof(bad_cv));
        bad_cv.cbSize = sizeof(bad_cv);
        CHECK(!fn_ICCompChoose(NULL, 0, NULL, NULL, &bad_cv, NULL));

        /* 5. Topic 404 review regressions (C2, M1, M3, M5, L1-L5) */
        /* M1: MCIWndCreateW + MCIWNDM_GETSTYLES / CHANGESTYLES / SETOWNER / GETZOOM / SETZOOM */
        {
            HWND (WINAPIV *fn_MCIWndCreateW)(HWND, HINSTANCE, DWORD, LPCWSTR) = (void *)GetProcAddress(mod, "MCIWndCreateW");
            CHECK(fn_MCIWndCreateW != NULL);
            if (fn_MCIWndCreateW) {
                HWND hw = fn_MCIWndCreateW(NULL, NULL, WS_POPUP | MCIWNDF_NOPLAYBAR, NULL);
                CHECK(hw != NULL);
                if (hw) {
                    CHECK((SendMessageW(hw, MCIWNDM_GETSTYLES, 0, 0) & MCIWNDF_NOPLAYBAR) != 0);
                    SendMessageW(hw, MCIWNDM_CHANGESTYLES, MCIWNDF_NOPLAYBAR | MCIWNDF_NOMENU, MCIWNDF_NOMENU);
                    UINT st = (UINT)SendMessageW(hw, MCIWNDM_GETSTYLES, 0, 0);
                    CHECK((st & MCIWNDF_NOPLAYBAR) == 0 && (st & MCIWNDF_NOMENU) != 0);
                    SendMessageW(hw, MCIWNDM_SETZOOM, 0, 200);
                    CHECK(SendMessageW(hw, MCIWNDM_GETZOOM, 0, 0) == 200);
                    /* Verify MCIWNDM_GETPALETTE (+126) does NOT clobber styles */
                    (void)SendMessageW(hw, MCIWNDM_GETPALETTE, 0xFFFF, 0);
                    CHECK((UINT)SendMessageW(hw, MCIWNDM_GETSTYLES, 0, 0) == st);
                    DestroyWindow(hw);
                }
            }
        }

        /* M3 (no duplicate ICM_COMPRESS_END), L1 (ICERR_DONTDRAW in DrawDibDraw), L2 (ICGetInfo->0 on UNSUPPORTED), L5 (reentrant self-ICClose) */
        {
            g_vfw_icclose_reentrant = fn_ICClose;
            g_vfw_drv_closes = 0;
            g_vfw_drv_comp_ends = 0;
            g_vfw_drv_no_getinfo = 1;
            HIC hself = fn_ICOpenFunction(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), ICMODE_DECOMPRESS, (FARPROC)test_vfw_drvproc);
            CHECK(hself != NULL);
            if (hself) {
                /* L2: ICGetInfo returns 0 when driver returns ICERR_UNSUPPORTED */
                ICINFO gi;
                memset(&gi, 0, sizeof(gi));
                CHECK(fn_ICGetInfo(hself, &gi, sizeof(gi)) == 0);
                /* Reentrant self-ICClose inside ICSendMessage defers DRV_CLOSE until return */
                CHECK(fn_ICSendMessage(hself, ICM_USER + 201, 0, 0) == 42);
                CHECK(g_vfw_drv_closes == 1);
                CHECK(fn_ICClose(hself) == ICERR_BADHANDLE);
            }
            g_vfw_drv_no_getinfo = 0;
            g_vfw_icclose_reentrant = NULL;

            /* M3: ICSeqCompressFrameStart twice + End + Free sends ICM_COMPRESS_END once per sequence, not twice on End+Free */
            HIC hseq = fn_ICOpenFunction(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), ICMODE_COMPRESS, (FARPROC)test_vfw_drvproc);
            CHECK(hseq != NULL);
            if (hseq) {
                COMPVARS cv2;
                memset(&cv2, 0, sizeof(cv2));
                cv2.cbSize = sizeof(cv2);
                cv2.hic = hseq;
                CHECK(fn_ICSeqStart(&cv2, (LPBITMAPINFO)&src8));
                CHECK(fn_ICSeqStart(&cv2, (LPBITMAPINFO)&src8)); /* cleans up prior seq -> 1 end */
                CHECK(g_vfw_drv_comp_ends == 1);
                fn_ICSeqEnd(&cv2); /* -> 2 ends */
                CHECK(g_vfw_drv_comp_ends == 2);
                fn_ICCompFree(&cv2); /* must NOT send a 3rd ICM_COMPRESS_END */
                CHECK(g_vfw_drv_comp_ends == 2 && cv2.hic == NULL);
            }

            /* L1: DrawDibDraw returns TRUE on ICERR_DONTDRAW without painting */
            CHECK(fn_ICInstall(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), (LPARAM)test_vfw_drvproc, "DontDraw", ICINSTALL_FUNCTION));
            g_vfw_drv_dontdraw_mode = 1;
            {
                HDC hdc2 = CreateCompatibleDC(NULL);
                BITMAPINFOHEADER bi_dd = { sizeof(BITMAPINFOHEADER), 4, 4, 1, 24, mmioFOURCC('t','t','v','1'), 4, 0, 0, 0, 0 };
                BYTE dummy4[4] = { 1, 2, 3, 4 };
                HDRAWDIB hdd2 = fn_DrawDibOpen();
                CHECK(hdd2 != NULL);
                if (hdd2 && hdc2) {
                    CHECK(fn_DrawDibDraw(hdd2, hdc2, 0, 0, 4, 4, &bi_dd, dummy4, 0, 0, 4, 4, 0));
                    CHECK(fn_DrawDibClose(hdd2));
                }
                if (hdc2) DeleteDC(hdc2);
            }
            g_vfw_drv_dontdraw_mode = 0;
            CHECK(fn_ICRemove(ICTYPE_VIDEO, mmioFOURCC('t','t','v','1'), 0));
        }

        /* C2: FFmpeg codec rejects unsupported 4bpp lpbiOutput on ICDecompress even after ICM_DECOMPRESS_BEGIN
         * (Win11 26100 iccvid accepts 8/16/24/32bpp BI_RGB, rejects 4bpp) */
        {
            HIC hff = fn_ICOpen(ICTYPE_VIDEO, mmioFOURCC('c','v','i','d'), ICMODE_DECOMPRESS);
            if (hff) {
                BITMAPINFOHEADER ff_in = { sizeof(BITMAPINFOHEADER), 8, 8, 1, 24, mmioFOURCC('c','v','i','d'), 16, 0, 0, 0, 0 };
                BITMAPINFOHEADER ff_out24 = { sizeof(BITMAPINFOHEADER), 8, 8, 1, 24, BI_RGB, 8 * 8 * 3, 0, 0, 0, 0 };
                BITMAPINFOHEADER ff_out4 = { sizeof(BITMAPINFOHEADER), 8, 8, 1, 4, BI_RGB, 4 * 8, 0, 0, 0, 0 };
                BYTE pkt[16] = { 0 }, out4[32] = { 0 };
                CHECK(fn_ICSendMessage(hff, ICM_DECOMPRESS_BEGIN, (DWORD_PTR)&ff_in, (DWORD_PTR)&ff_out24) == ICERR_OK);
                CHECK(fn_ICDecompress(hff, 0, &ff_in, pkt, &ff_out4, out4) == (DWORD)ICERR_BADFORMAT);
                CHECK(fn_ICSendMessage(hff, ICM_DECOMPRESS_END, 0, 0) == ICERR_OK);
                CHECK(fn_ICClose(hff) == ICERR_OK);
            }
        }

        /* L3: StretchDIB 16bpp + huge extent clamp (must complete immediately without hanging) */
        {
            BITMAPINFOHEADER s16 = { sizeof(BITMAPINFOHEADER), 2, 2, 1, 16, BI_RGB, 8, 0, 0, 0, 0 };
            BITMAPINFOHEADER d16 = { sizeof(BITMAPINFOHEADER), 4, 4, 1, 16, BI_RGB, 32, 0, 0, 0, 0 };
            WORD sb16[4] = { 0x7C00, 0x03E0, 0x001F, 0x7FFF };
            WORD db16[16];
            memset(db16, 0, sizeof(db16));
            fn_StretchDIB(&d16, db16, 0, 0, 4, 4, &s16, sb16, 0, 0, 2, 2);
            CHECK(db16[0] == 0x7C00 && db16[1] == 0x7C00 && db16[15] == 0x7FFF);
            /* Huge DstXE/DstYE clamped to [0, 4) x [0, 4) */
            fn_StretchDIB(&d16, db16, 0, 0, 0x10000000, 0x10000000, &s16, sb16, 0, 0, 2, 2);
        }

        /* L5: Builtin YUV software decoder (I420 / YV12 / YUY2) */
        {
            BITMAPINFOHEADER y_in = { sizeof(BITMAPINFOHEADER), 2, 2, 1, 12, mmioFOURCC('I','4','2','0'), 6, 0, 0, 0, 0 };
            BITMAPINFOHEADER y_out = { sizeof(BITMAPINFOHEADER), 2, 2, 1, 24, BI_RGB, 16, 0, 0, 0, 0 };
            BYTE i420_white[6] = { 235, 235, 235, 235, 128, 128 }; /* Y=235, U=128, V=128 -> pure white */
            BYTE rgb_out[16] = { 0 };
            HIC hyuv = fn_ICLocate(ICTYPE_VIDEO, 0, &y_in, &y_out, ICMODE_DECOMPRESS);
            CHECK(hyuv != NULL);
            if (hyuv) {
                CHECK(fn_ICDecompress(hyuv, 0, &y_in, i420_white, &y_out, rgb_out) == ICERR_OK);
                CHECK(rgb_out[0] >= 250 && rgb_out[1] >= 250 && rgb_out[2] >= 250);
                CHECK(fn_ICClose(hyuv) == ICERR_OK);
            }
            BITMAPINFOHEADER yuy2_in = { sizeof(BITMAPINFOHEADER), 2, 2, 1, 16, mmioFOURCC('Y','U','Y','2'), 8, 0, 0, 0, 0 };
            BYTE yuy2_white[8] = { 235, 128, 235, 128, 235, 128, 235, 128 };
            memset(rgb_out, 0, sizeof(rgb_out));
            HIC hyuy2 = fn_ICLocate(ICTYPE_VIDEO, 0, &yuy2_in, &y_out, ICMODE_DECOMPRESS);
            CHECK(hyuy2 != NULL);
            if (hyuy2) {
                CHECK(fn_ICDecompress(hyuy2, 0, &yuy2_in, yuy2_white, &y_out, rgb_out) == ICERR_OK);
                CHECK(rgb_out[0] >= 250 && rgb_out[1] >= 250 && rgb_out[2] >= 250);
                CHECK(fn_ICClose(hyuy2) == ICERR_OK);
            }
        }
    }

    FreeLibrary(mod);
}

/* ------------------------------------------------------------------ AVI Decompressor and its VfW codec */
/* a codec that counts what the AVI Decompressor sends it and checks the input header it is given: the
 * format block's own header with its 16 bytes of codec data behind it (bug: a 40-byte stack copy, so codecs
 * read stack bytes up to biSize; and ICOpen/BEGIN/END/ICClose around every frame, so inter-frame codecs
 * lost their reference frames) */
#define AVIDEC_EXTRA 16
static int g_ad_opens, g_ad_closes, g_ad_begins, g_ad_ends, g_ad_frames, g_ad_bad_hdr;
static BOOL avidec_hdr_ok(const BITMAPINFOHEADER *bi)
{
    if (!bi || bi->biSize != sizeof(BITMAPINFOHEADER) + AVIDEC_EXTRA) return FALSE;
    const BYTE *x = (const BYTE *)bi + sizeof(BITMAPINFOHEADER);
    for (int i = 0; i < AVIDEC_EXTRA; i++) if (x[i] != (BYTE)(0xA0 + i)) return FALSE;
    return TRUE;
}
static LRESULT CALLBACK avidec_drvproc(DWORD_PTR id, HDRVR hdrvr, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)hdrvr;
    switch (msg) {
    case DRV_LOAD: case DRV_ENABLE: case DRV_DISABLE: case DRV_FREE: return 1;
    case DRV_OPEN: g_ad_opens++; return (LRESULT)0x5678;
    case DRV_CLOSE: g_ad_closes++; return 1;
    case ICM_DECOMPRESS_QUERY:
        return lp1 && ((BITMAPINFOHEADER *)lp1)->biCompression == mmioFOURCC('t','t','v','2') ? ICERR_OK : ICERR_BADFORMAT;
    case ICM_DECOMPRESS_BEGIN:
        g_ad_begins++;
        if (!avidec_hdr_ok((BITMAPINFOHEADER *)lp1)) g_ad_bad_hdr++;
        return ICERR_OK;
    case ICM_DECOMPRESS: {
        ICDECOMPRESS *icd = (ICDECOMPRESS *)lp1;
        g_ad_frames++;
        if (!icd || !avidec_hdr_ok(icd->lpbiInput) || icd->lpbiInput->biSizeImage != 100) g_ad_bad_hdr++;
        return ICERR_OK;
    }
    case ICM_DECOMPRESS_END: g_ad_ends++; return ICERR_OK;
    }
    return ICERR_UNSUPPORTED;
}
static void test_avidec_codec(void)
{
    HMODULE mod = LoadLibraryA("msvfw32.dll");
    BOOL (WINAPI *fn_ICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT) = mod ? (void *)GetProcAddress(mod, "ICInstall") : NULL;
    BOOL (WINAPI *fn_ICRemove)(DWORD, DWORD, UINT) = mod ? (void *)GetProcAddress(mod, "ICRemove") : NULL;
    CHECK(fn_ICInstall && fn_ICRemove);
    if (!fn_ICInstall || !fn_ICRemove) return;
    CHECK(fn_ICInstall(ICTYPE_VIDEO, mmioFOURCC('t','t','v','2'), (LPARAM)avidec_drvproc, "AVIDec test", ICINSTALL_FUNCTION));
    IGraphBuilder *g = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g), S_OK);
    IBaseFilter *dec = new_filter(&CLSID_AVIDec), *nr = new_filter(&CLSID_NullRenderer);
    if (!g || !dec || !nr) goto done;
    CHECK_HR(IGraphBuilder_AddFilter(g, dec, L"dec"), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(g, nr, L"null"), S_OK);
    IPin *in = find_pin(dec, PINDIR_INPUT, 0), *out = find_pin(dec, PINDIR_OUTPUT, 0), *nin = find_pin(nr, PINDIR_INPUT, 0);
    IMemInputPin *mi = NULL;
    CHECK(in && out && nin && IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mi) == S_OK);
    struct { VIDEOINFOHEADER v; BYTE extra[AVIDEC_EXTRA]; } fmt;
    memset(&fmt, 0, sizeof fmt);
    fmt.v.bmiHeader.biSize = sizeof(BITMAPINFOHEADER) + AVIDEC_EXTRA;
    fmt.v.bmiHeader.biWidth = 64; fmt.v.bmiHeader.biHeight = 48; fmt.v.bmiHeader.biPlanes = 1;
    fmt.v.bmiHeader.biBitCount = 24; fmt.v.bmiHeader.biCompression = mmioFOURCC('t','t','v','2');
    for (int i = 0; i < AVIDEC_EXTRA; i++) fmt.extra[i] = (BYTE)(0xA0 + i);
    GUID sub = { mmioFOURCC('t','t','v','2'), 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video; mt.subtype = sub; mt.formattype = FORMAT_VideoInfo;
    mt.cbFormat = sizeof fmt; mt.pbFormat = (BYTE *)&fmt;
    IPin mock_out = { &ds_mock_pin_vtbl };
    if (in && out && nin && mi) {
        /* biSize past the format block (a crafted strf): refused, the codec never reads behind the block */
        fmt.v.bmiHeader.biSize = 0x10000;
        CHECK_HR(IPin_QueryAccept(in, &mt), S_FALSE);
        CHECK(FAILED(IPin_ReceiveConnection(in, &mock_out, &mt)));
        mt.cbFormat = sizeof(VIDEOINFOHEADER);   /* the header alone, its biSize claims 16 bytes more */
        fmt.v.bmiHeader.biSize = sizeof(BITMAPINFOHEADER) + AVIDEC_EXTRA;
        CHECK_HR(IPin_QueryAccept(in, &mt), S_FALSE);
        mt.cbFormat = sizeof fmt;
        CHECK_HR(IPin_QueryAccept(in, &mt), S_OK);
        CHECK_HR(IPin_ReceiveConnection(in, &mock_out, &mt), S_OK);
        CHECK_HR(IGraphBuilder_ConnectDirect(g, out, nin, NULL), S_OK);
        IMemAllocator *alloc = NULL;
        ALLOCATOR_PROPERTIES req = { 2, 4096, 1, 0 }, act;
        CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
        if (alloc) {
            CHECK_HR(IMemAllocator_SetProperties(alloc, &req, &act), S_OK);
            CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
            CHECK_HR(IMemInputPin_NotifyAllocator(mi, alloc, FALSE), S_OK);
            for (int run = 0; run < 2; run++) {
                CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
                CHECK_HR(IBaseFilter_Run(nr, 0), S_OK);
                CHECK_HR(IBaseFilter_Run(dec, 0), S_OK);
                int opens = g_ad_opens, begins = g_ad_begins, ends = g_ad_ends, closes = g_ad_closes, frames = g_ad_frames;
                for (int f = 0; f < 5; f++) {
                    IMediaSample *smp = NULL;
                    CHECK_HR(IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0), S_OK);
                    if (!smp) break;
                    IMediaSample_SetActualDataLength(smp, 100);
                    IMediaSample_SetSyncPoint(smp, f == 0);
                    CHECK_HR(IMemInputPin_Receive(mi, smp), S_OK);
                    IMediaSample_Release(smp);
                }
                /* one codec instance for the whole stream: decoder state carries across frames */
                CHECK(g_ad_frames - frames == 5);
                CHECK(g_ad_opens - opens == 1 && g_ad_begins - begins == 1);
                CHECK(g_ad_ends == ends && g_ad_closes == closes);
                CHECK_HR(IBaseFilter_Stop(dec), S_OK);
                CHECK(g_ad_ends - ends == 1 && g_ad_closes - closes == 1);   /* Stop ends and closes it */
                CHECK_HR(IBaseFilter_Stop(nr), S_OK);
            }
            CHECK(g_ad_bad_hdr == 0);
            IMemAllocator_Decommit(alloc);
            IMemAllocator_Release(alloc);
        }
        IPin_Disconnect(in);
    }
    if (mi) IMemInputPin_Release(mi);
    if (in) IPin_Release(in);
    if (out) IPin_Release(out);
    if (nin) IPin_Release(nin);
done:
    if (g) IGraphBuilder_Release(g);
    if (dec) IBaseFilter_Release(dec);
    if (nr) IBaseFilter_Release(nr);
    CHECK(fn_ICRemove(ICTYPE_VIDEO, mmioFOURCC('t','t','v','2'), 0));
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "nodecoder")) {
        test_no_decoder();
        if (!fails) printf("DSHOW NODECODER OK\n");
    } else if (!strcmp(mode, "media")) {
        parts(media_cases, 8, &fails);
        if (!fails) printf("DSHOW MEDIA OK\n");
    } else if (!strcmp(mode, "vmr9")) {
        test_video_window();
        test_vmr9_windowless();
        test_vmr9_renderless();
        if (!fails) printf("DSHOW VMR9 OK\n");
    } else {
        test_classes();
        test_error_text();
        test_clock();
        test_allocator();
        test_graph();
        test_filters();
        test_msdmo();
        test_msvfw32();
        test_avidec_codec();
        if (!fails) printf("DSHOW OK\n");
    }
    CoUninitialize();
    return fails;
}
