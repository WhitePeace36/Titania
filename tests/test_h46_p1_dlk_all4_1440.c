/*
 * Focused regression test for Hunt 46 P1 deadlocks (H46-DLK-01..04) + H46-COM-10:
 *  1. H46-DLK-01 (src/dshow_render.cpp): BasicVideoImpl::GetCurrentImage on KIND_VR
 *     (CLSID_VideoRenderer) and full/partial DIB (CLSID_VideoMixingRenderer9) against
 *     valid, PAGE_READONLY, and PAGE_GUARD buffers (with re-entrant VEH check).
 *  2. H46-DLK-02 (src/mfsinks.cpp): MF AudioRenderer::render with normal sample,
 *     PAGE_GUARD/NOACCESS guest sample buffer (no WASAPI GetBuffer wedge), and
 *     Stop/Shutdown cancel under concurrent SuspendThread/ResumeThread.
 *  3. H46-DLK-03 (src/process_suspend.cpp): GetThreadContext/SetThreadContext
 *     temp_resume_undo (at_end=true) under TerminateThread stress (target stays
 *     resumed, no deadlock/crash on normal or last-ref thread exit).
 *  4. H46-DLK-04 (src/oleaut32_ext.cpp): CreateTypeLib2::SaveAllChanges with
 *     TKIND_RECORD/TKIND_UNION/TKIND_ALIAS VT_USERDEFINED fields (ctl_td_layout
 *     never invokes tt_undo_left under lock + t->lock).
 *  5. H46-COM-10 (src/oleaut32_ext.cpp): IFont IConnectionPoint (IFontEventsDisp
 *     IDispatch + IPropertyNotifySink) notification + SEH #1 unwind + chained SEH #2
 *     inside Release() during unwind with balanced sink and font refcounts.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <ocidl.h>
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
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ================================================================== VEH helper */
static jmp_buf g_seh_jmp;
static volatile int g_seh_armed = 0;
static volatile LONG g_seh_hits = 0;
static volatile DWORD g_seh_last = 0;
static IBasicVideo *volatile g_veh_bv = NULL;
static volatile LONG g_veh_guard_hits = 0;

static LONG WINAPI h46_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == STATUS_GUARD_PAGE_VIOLATION && g_veh_bv) {
        /* If GetCurrentImage ever entered AppCall while holding non-recursive frame_lock_,
         * re-entering IBasicVideo here would immediately self-deadlock. */
        InterlockedIncrement(&g_veh_guard_hits);
        LONG sz = 0;
        IBasicVideo_GetCurrentImage(g_veh_bv, &sz, NULL);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (g_seh_armed && (c >= 0xE0004600u && c <= 0xE00046FFu)) {
        g_seh_last = c;
        InterlockedIncrement(&g_seh_hits);
        longjmp(g_seh_jmp, (int)(c - 0xE0004600u) + 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. H46-DLK-01 */
static HRESULT WINAPI mock_pin_qi(IPin *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = t; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_pin_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI mock_pin_enot(IPin *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mock_pin_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }

static IPinVtbl g_mock_pin_vtbl = {
    .QueryInterface = mock_pin_qi,
    .AddRef = mock_pin_ref,
    .Release = mock_pin_ref,
    .Connect = (void *)mock_pin_enot,
    .ReceiveConnection = (void *)mock_pin_enot,
    .Disconnect = (void *)mock_pin_enot,
    .ConnectedTo = (void *)mock_pin_enot,
    .ConnectionMediaType = (void *)mock_pin_enot,
    .QueryPinInfo = (void *)mock_pin_enot,
    .QueryDirection = mock_pin_dir,
    .QueryId = (void *)mock_pin_enot,
    .QueryAccept = (void *)mock_pin_enot,
    .EnumMediaTypes = (void *)mock_pin_enot,
    .QueryInternalConnections = (void *)mock_pin_enot,
    .EndOfStream = (void *)mock_pin_enot,
    .BeginFlush = (void *)mock_pin_enot,
    .EndFlush = (void *)mock_pin_enot,
    .NewSegment = (void *)mock_pin_enot,
};

static IPin *find_input_pin(IBaseFilter *f)
{
    IEnumPins *ep = NULL;
    IPin *pin = NULL, *found = NULL;
    if (FAILED(IBaseFilter_EnumPins(f, &ep)) || !ep) return NULL;
    while (IEnumPins_Next(ep, 1, &pin, NULL) == S_OK) {
        PIN_DIRECTION dir;
        if (SUCCEEDED(IPin_QueryDirection(pin, &dir)) && dir == PINDIR_INPUT) {
            found = pin;
            break;
        }
        IPin_Release(pin);
    }
    IEnumPins_Release(ep);
    return found;
}

static void test_basic_video_renderer(const CLSID *clsid, const char *label, int test_partial)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "%s CoCreateInstance hr=0x%08lx", label, (unsigned long)hr);
    if (FAILED(hr) || !flt) return;

    IPin *in = find_input_pin(flt);
    CHECK(in != NULL, "%s find_input_pin", label);
    if (!in) { IBaseFilter_Release(flt); return; }

    const LONG W = 16, H = 16;
    const DWORD img_bytes = (DWORD)(W * H * 4);
    VIDEOINFOHEADER vih;
    memset(&vih, 0, sizeof vih);
    vih.rcSource.right = W; vih.rcSource.bottom = H;
    vih.rcTarget.right = W; vih.rcTarget.bottom = H;
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = W;
    vih.bmiHeader.biHeight = H;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    vih.bmiHeader.biCompression = BI_RGB;
    vih.bmiHeader.biSizeImage = img_bytes;

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = img_bytes;
    mt.formattype = FORMAT_VideoInfo;
    mt.cbFormat = sizeof vih;
    mt.pbFormat = (BYTE *)&vih;

    IPin mock_out = { &g_mock_pin_vtbl };
    hr = IPin_ReceiveConnection(in, &mock_out, &mt);
    CHECK(hr == S_OK, "%s ReceiveConnection hr=0x%08lx", label, (unsigned long)hr);

    IMemInputPin *mi = NULL;
    hr = IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mi);
    CHECK(hr == S_OK && mi != NULL, "%s QI IMemInputPin hr=0x%08lx", label, (unsigned long)hr);

    IMemAllocator *alloc = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc)) && alloc) {
        ALLOCATOR_PROPERTIES req = { 2, (long)img_bytes, 4, 0 }, act;
        CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK, "%s SetProperties", label);
        CHECK(IMemAllocator_Commit(alloc) == S_OK, "%s Commit", label);
        CHECK(SUCCEEDED(IBaseFilter_Run(flt, 0)), "%s Run", label);
        IMediaSample *smp = NULL;
        hr = IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0);
        CHECK(hr == S_OK && smp != NULL, "%s GetBuffer hr=0x%08lx", label, (unsigned long)hr);
        if (SUCCEEDED(hr) && smp) {
            BYTE *ptr = NULL;
            if (SUCCEEDED(IMediaSample_GetPointer(smp, &ptr)) && ptr) {
                for (DWORD i = 0; i < img_bytes; i++) ptr[i] = (BYTE)((i * 7u + 0x21u) & 0xFFu);
                IMediaSample_SetActualDataLength(smp, (long)img_bytes);
                hr = IMemInputPin_Receive(mi, smp);
                CHECK(hr == S_OK, "%s Receive hr=0x%08lx", label, (unsigned long)hr);
            }
            IMediaSample_Release(smp);
        }
        CHECK(SUCCEEDED(IBaseFilter_Pause(flt)), "%s Pause", label);
    }

    IBasicVideo *bv = NULL;
    hr = IBaseFilter_QueryInterface(flt, &IID_IBasicVideo, (void **)&bv);
    CHECK(hr == S_OK && bv != NULL, "%s QI IBasicVideo hr=0x%08lx", label, (unsigned long)hr);
    if (SUCCEEDED(hr) && bv) {
        LONG need = 0;
        hr = IBasicVideo_GetCurrentImage(bv, &need, NULL);
        CHECK(hr == S_OK && need == (LONG)(sizeof(BITMAPINFOHEADER) + img_bytes),
              "%s size query hr=0x%08lx need=%ld", label, (unsigned long)hr, (long)need);

        BYTE *valid = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *ro    = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        CHECK(valid && ro && guard, "%s VirtualAlloc buffers", label);
        if (valid && ro && guard && need > 0 && need <= 8192) {
            LONG sz = need;
            hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)valid);
            CHECK(hr == S_OK && sz == need, "%s valid GetCurrentImage hr=0x%08lx sz=%ld", label, (unsigned long)hr, (long)sz);
            BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)valid;
            CHECK(bih->biWidth == W && bih->biHeight == H && bih->biBitCount == 32,
                  "%s DIB header w=%ld h=%ld bpp=%u", label, (long)bih->biWidth, (long)bih->biHeight, (unsigned)bih->biBitCount);

            /* Read-only destination must return E_POINTER and leave frame_lock_ unlocked */
            sz = need;
            hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)ro);
            CHECK(hr == E_POINTER, "%s RO GetCurrentImage hr=0x%08lx (want E_POINTER)", label, (unsigned long)hr);

            /* PAGE_GUARD destination must return E_POINTER with zero VEH self-deadlock */
            g_veh_guard_hits = 0;
            g_veh_bv = bv;
            sz = need;
            hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)guard);
            g_veh_bv = NULL;
            CHECK(hr == E_POINTER, "%s PAGE_GUARD GetCurrentImage hr=0x%08lx (want E_POINTER)", label, (unsigned long)hr);
            CHECK(g_veh_guard_hits == 0, "%s PAGE_GUARD should not fire guest VEH (hits=%ld)", label, (long)g_veh_guard_hits);

            if (test_partial) {
                /* Partial copy path (< need) on VMR9: valid + RO + PAGE_GUARD */
                LONG psz = (LONG)sizeof(BITMAPINFOHEADER) + 32;
                hr = IBasicVideo_GetCurrentImage(bv, &psz, (LONG *)valid);
                CHECK(hr == S_OK, "%s partial valid GetCurrentImage hr=0x%08lx", label, (unsigned long)hr);
                psz = (LONG)sizeof(BITMAPINFOHEADER) + 32;
                hr = IBasicVideo_GetCurrentImage(bv, &psz, (LONG *)ro);
                CHECK(hr == E_POINTER, "%s partial RO GetCurrentImage hr=0x%08lx", label, (unsigned long)hr);
            }

            /* Follow-up valid call proves frame_lock_ is still clean and unlocked */
            sz = need;
            hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)valid);
            CHECK(hr == S_OK && sz == need, "%s post-fault GetCurrentImage hr=0x%08lx", label, (unsigned long)hr);
        }
        if (valid) VirtualFree(valid, 0, MEM_RELEASE);
        if (ro)    VirtualFree(ro, 0, MEM_RELEASE);
        if (guard) VirtualFree(guard, 0, MEM_RELEASE);
        IBasicVideo_Release(bv);
    }

    IBaseFilter_Stop(flt);
    if (alloc) { IMemAllocator_Decommit(alloc); IMemAllocator_Release(alloc); }
    if (mi) IMemInputPin_Release(mi);
    IPin_Disconnect(in);
    IPin_Release(in);
    IBaseFilter_Release(flt);
}

static void test_h46_dlk_01_dshow_basic_video(void)
{
    test_basic_video_renderer(&CLSID_VideoRenderer, "VR", 0);
    test_basic_video_renderer(&CLSID_VideoMixingRenderer9, "VMR9", 1);
}

/* ================================================================== 2. H46-DLK-02 */
typedef struct FaultBuf {
    IMFMediaBuffer iface;
    LONG refs;
    BYTE *ptr;
    DWORD len;
    int reprotect_on_lock;
} FaultBuf;

static HRESULT WINAPI fb_qi(IMFMediaBuffer *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaBuffer)) {
        *out = s;
        IMFMediaBuffer_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fb_addref(IMFMediaBuffer *s) { return (ULONG)InterlockedIncrement(&((FaultBuf *)s)->refs); }
static ULONG WINAPI fb_release(IMFMediaBuffer *s) { return (ULONG)InterlockedDecrement(&((FaultBuf *)s)->refs); }
static HRESULT WINAPI fb_lock(IMFMediaBuffer *s, BYTE **pp, DWORD *maxl, DWORD *curl)
{
    FaultBuf *fb = (FaultBuf *)s;
    if (pp) *pp = fb->ptr;
    if (maxl) *maxl = fb->len;
    if (curl) *curl = fb->len;
    return S_OK;
}
static HRESULT WINAPI fb_unlock(IMFMediaBuffer *s) { (void)s; return S_OK; }
static HRESULT WINAPI fb_get_cur(IMFMediaBuffer *s, DWORD *l) { *l = ((FaultBuf *)s)->len; return S_OK; }
static HRESULT WINAPI fb_set_cur(IMFMediaBuffer *s, DWORD l) { ((FaultBuf *)s)->len = l; return S_OK; }
static HRESULT WINAPI fb_get_max(IMFMediaBuffer *s, DWORD *l) { *l = ((FaultBuf *)s)->len; return S_OK; }

static IMFMediaBufferVtbl g_fb_vtbl = {
    fb_qi, fb_addref, fb_release, fb_lock, fb_unlock, fb_get_cur, fb_set_cur, fb_get_max
};

static IMFSample *make_audio_sample(UINT32 rate, UINT32 ch, UINT32 bits, LONGLONG ts, DWORD ms)
{
    DWORD bytes = (DWORD)((ULONGLONG)rate * ch * (bits / 8) * ms / 1000ULL);
    IMFSample *smp = NULL;
    IMFMediaBuffer *buf = NULL;
    if (FAILED(MFCreateSample(&smp)) || !smp) return NULL;
    if (FAILED(MFCreateMemoryBuffer(bytes, &buf)) || !buf) { IMFSample_Release(smp); return NULL; }
    BYTE *p = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &p, NULL, NULL)) && p) {
        memset(p, 0, bytes);
        IMFMediaBuffer_Unlock(buf);
    }
    IMFMediaBuffer_SetCurrentLength(buf, bytes);
    IMFSample_AddBuffer(smp, buf);
    IMFMediaBuffer_Release(buf);
    IMFSample_SetSampleTime(smp, ts);
    IMFSample_SetSampleDuration(smp, (LONGLONG)ms * 10000LL);
    return smp;
}

static int wait_marker(IMFStreamSink *stream, DWORD timeout_ms)
{
    ULONGLONG dl = GetTickCount64() + timeout_ms;
    while (GetTickCount64() < dl) {
        IMFMediaEvent *ev = NULL;
        HRESULT hr = IMFStreamSink_GetEvent(stream, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == S_OK && ev) {
            MediaEventType mt = MEUnknown;
            IMFMediaEvent_GetType(ev, &mt);
            IMFMediaEvent_Release(ev);
            if (mt == MEStreamSinkMarker) return 1;
            continue;
        }
        Sleep(10);
    }
    return 0;
}

typedef struct {
    BYTE *pages;
    size_t sz;
    volatile LONG stop;
} prot_toggle_arg_t;

static DWORD WINAPI prot_toggler(LPVOID p)
{
    prot_toggle_arg_t *a = (prot_toggle_arg_t *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->pages, a->sz, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(a->pages, a->sz, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(a->pages, a->sz, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h46_dlk_02_mfsinks_audio_render(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IMFMediaSink *asink = NULL;
    hr = MFCreateAudioRenderer(NULL, &asink);
    CHECK(hr == S_OK && asink != NULL, "MFCreateAudioRenderer hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !asink) { MFShutdown(); return; }

    IMFPresentationClock *clock = NULL;
    IMFPresentationTimeSource *sys_ts = NULL;
    IMFStreamSink *stream = NULL;
    IMFMediaTypeHandler *th = NULL;
    IMFMediaType *mt = NULL;

    CHECK(MFCreatePresentationClock(&clock) == S_OK && clock, "MFCreatePresentationClock");
    CHECK(MFCreateSystemTimeSource(&sys_ts) == S_OK && sys_ts, "MFCreateSystemTimeSource");
    CHECK(IMFPresentationClock_SetTimeSource(clock, sys_ts) == S_OK, "SetTimeSource");
    CHECK(IMFMediaSink_SetPresentationClock(asink, clock) == S_OK, "SetPresentationClock");
    CHECK(IMFMediaSink_GetStreamSinkByIndex(asink, 0, &stream) == S_OK && stream, "GetStreamSinkByIndex");
    CHECK(IMFStreamSink_GetMediaTypeHandler(stream, &th) == S_OK && th, "GetMediaTypeHandler");
    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt) == S_OK && mt, "GetMediaTypeByIndex");
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(th, mt) == S_OK, "SetCurrentMediaType");

    UINT32 rate = 48000, ch = 2, bits = 32;
    IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
    IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
    IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, &bits);

    CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "clock Start(0)");

    /* 2a. Normal sample + marker */
    IMFSample *s1 = make_audio_sample(rate, ch, bits, 0, 40);
    CHECK(s1 != NULL, "make_audio_sample s1");
    if (s1) {
        CHECK(IMFStreamSink_ProcessSample(stream, s1) == S_OK, "ProcessSample s1");
        IMFSample_Release(s1);
    }
    CHECK(IMFStreamSink_PlaceMarker(stream, MFSTREAMSINK_MARKER_DEFAULT, NULL, NULL) == S_OK, "PlaceMarker 1");
    CHECK(wait_marker(stream, 3000), "AudioRenderer delivered marker 1");

    /* 2b. Sample whose backing memory toggles PAGE_NOACCESS / PAGE_READWRITE concurrently
     *     during render(): tt_probe_peek_copy must catch any mid-copy fault and ReleaseBuffer(0, 0)
     *     cleanly without wedging WASAPI GetBuffer or self-deadlocking AudioRenderer::lock_. */
    DWORD big_bytes = (DWORD)((ULONGLONG)rate * ch * (bits / 8) * 300ULL / 1000ULL);
    size_t alloc_sz = (big_bytes + 4095u) & ~(size_t)4095u;
    BYTE *toggle_mem = (BYTE *)VirtualAlloc(NULL, alloc_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(toggle_mem != NULL, "VirtualAlloc toggle_mem");
    if (toggle_mem) {
        memset(toggle_mem, 0, alloc_sz);
        FaultBuf fb = { { &g_fb_vtbl }, 1, toggle_mem, big_bytes, 0 };
        prot_toggle_arg_t ta = { toggle_mem, alloc_sz, 0 };
        HANDLE th_prot = CreateThread(NULL, 64 * 1024, prot_toggler, &ta, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(th_prot != NULL, "CreateThread prot_toggler");

        for (int i = 0; i < 6; i++) {
            IMFSample *sf = NULL;
            if (SUCCEEDED(MFCreateSample(&sf)) && sf) {
                IMFSample_AddBuffer(sf, &fb.iface);
                IMFSample_SetSampleTime(sf, (LONGLONG)(50 + i * 20) * 10000LL);
                IMFSample_SetSampleDuration(sf, 300 * 10000LL);
                IMFStreamSink_ProcessSample(stream, sf);
                IMFSample_Release(sf);
            }
            Sleep(15);
        }
        InterlockedExchange(&ta.stop, 1);
        if (th_prot) {
            CHECK(WaitForSingleObject(th_prot, 3000) == WAIT_OBJECT_0, "prot_toggler join");
            CloseHandle(th_prot);
        }
        /* Flush/restart and verify WASAPI GetBuffer is NOT wedged: next valid sample + marker succeeds! */
        CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop after fault stress");
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "clock Start after fault stress");
        IMFSample *s2 = make_audio_sample(rate, ch, bits, 0, 40);
        CHECK(s2 != NULL, "make_audio_sample s2");
        if (s2) {
            CHECK(IMFStreamSink_ProcessSample(stream, s2) == S_OK, "ProcessSample s2 post-fault");
            IMFSample_Release(s2);
        }
        CHECK(IMFStreamSink_PlaceMarker(stream, MFSTREAMSINK_MARKER_DEFAULT, NULL, NULL) == S_OK, "PlaceMarker 2");
        CHECK(wait_marker(stream, 3000), "AudioRenderer delivered marker 2 (WASAPI GetBuffer not wedged)");
        VirtualFree(toggle_mem, 0, MEM_RELEASE);
    }

    /* 2c. Stop + Shutdown mid-render of a long sample completes promptly */
    IMFSample *slong = make_audio_sample(rate, ch, bits, 0, 1500);
    if (slong) {
        CHECK(IMFStreamSink_ProcessSample(stream, slong) == S_OK, "ProcessSample long");
        IMFSample_Release(slong);
    }
    Sleep(30);
    ULONGLONG t0 = GetTickCount64();
    CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop mid-long-sample");
    CHECK(IMFMediaSink_Shutdown(asink) == S_OK, "AudioRenderer Shutdown");
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(dt < 2000, "Stop+Shutdown prompt (dt=%llu ms)", (unsigned long long)dt);

    if (mt) IMFMediaType_Release(mt);
    if (th) IMFMediaTypeHandler_Release(th);
    if (stream) IMFStreamSink_Release(stream);
    if (sys_ts) IMFPresentationTimeSource_Release(sys_ts);
    if (clock) IMFPresentationClock_Release(clock);
    IMFMediaSink_Release(asink);
    MFShutdown();
}

/* ================================================================== 3. H46-DLK-03 */
typedef struct {
    volatile LONG stop;
    volatile LONG ticks;
} spin_target_t;

static DWORD WINAPI ctx_target_thread(LPVOID p)
{
    spin_target_t *st = (spin_target_t *)p;
    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        InterlockedIncrement(&st->ticks);
        if ((st->ticks & 1023) == 0) Sleep(0);
    }
    return 0;
}

typedef struct {
    HANDLE target;
    HANDLE started;
    int do_set;
} ctx_caller_t;

static DWORD WINAPI ctx_caller_thread(LPVOID p)
{
    ctx_caller_t *a = (ctx_caller_t *)p;
    CONTEXT ctx;
    SetEvent(a->started);
    for (;;) {
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        if (GetThreadContext(a->target, &ctx) && a->do_set) {
            ctx.ContextFlags = CONTEXT_INTEGER;
            SetThreadContext(a->target, &ctx);
        }
    }
    return 0;
}

static void test_h46_dlk_03_temp_resume_terminate(void)
{
    spin_target_t target_st = { 0, 0 };
    HANDLE target = CreateThread(NULL, 64 * 1024, ctx_target_thread, &target_st,
                                 STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(target != NULL, "CreateThread ctx_target_thread");
    if (!target) return;

    HANDLE started = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(started != NULL, "CreateEvent started");
    if (!started) {
        InterlockedExchange(&target_st.stop, 1);
        WaitForSingleObject(target, 5000);
        CloseHandle(target);
        return;
    }

    /* Repeatedly terminate a caller spinning in GetThreadContext/SetThreadContext on a running
     * target: exercises temp_resume_undo (at_end=true) inside tt_undo_thread_ended(). */
    for (int i = 0; i < 48; i++) {
        ctx_caller_t arg = { target, started, (i & 1) };
        HANDLE caller = CreateThread(NULL, 64 * 1024, ctx_caller_thread, &arg,
                                     STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(caller != NULL, "iter %d CreateThread caller", i);
        if (!caller) break;
        CHECK(WaitForSingleObject(started, 3000) == WAIT_OBJECT_0, "iter %d caller started", i);
        if ((i & 3) == 0) Sleep(2); else SwitchToThread();
        CHECK(TerminateThread(caller, 0x46030000u + (DWORD)i), "iter %d TerminateThread caller", i);
        CHECK(WaitForSingleObject(caller, 5000) == WAIT_OBJECT_0, "iter %d caller join", i);
        CloseHandle(caller);

        /* Verify target is NOT stuck suspended (temp_resume_undo resumed it cleanly). */
        LONG before = InterlockedCompareExchange(&target_st.ticks, 0, 0);
        ULONGLONG dl = GetTickCount64() + 1500;
        LONG after = before;
        while (GetTickCount64() < dl) {
            after = InterlockedCompareExchange(&target_st.ticks, 0, 0);
            if (after != before) break;
            Sleep(1);
        }
        CHECK(after != before, "iter %d target still advancing after caller terminated (ticks=%ld)", i, (long)after);
    }

    /* Drain retired nodes & verify normal SuspendThread / GetThreadContext / ResumeThread work */
    DWORD prev = SuspendThread(target);
    CHECK(prev == 0, "post-stress SuspendThread prev=%lu", (unsigned long)prev);
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    CHECK(GetThreadContext(target, &ctx), "post-stress GetThreadContext");
    prev = ResumeThread(target);
    CHECK(prev == 1, "post-stress ResumeThread prev=%lu", (unsigned long)prev);

    InterlockedExchange(&target_st.stop, 1);
    CHECK(WaitForSingleObject(target, 5000) == WAIT_OBJECT_0, "target join");
    CloseHandle(target);
    CloseHandle(started);
}

/* ================================================================== 4. H46-DLK-04 */
static void test_h46_dlk_04_createtypelib2_save(void)
{
    WCHAR tmpdir[MAX_PATH] = { 0 };
    WCHAR tlbpath[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
    if (!n || n >= MAX_PATH - 32) return;
    wsprintfW(tlbpath, L"%sh46_dlk04_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlbpath);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlbpath, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ctl) return;

    GUID lib_guid = { 0x46040001, 0x1440, 0x4604, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
    GUID inner_guid = { 0x46040002, 0x1440, 0x4604, { 0x80, 1, 2, 3, 4, 5, 6, 8 } };
    GUID outer_guid = { 0x46040003, 0x1440, 0x4604, { 0x80, 1, 2, 3, 4, 5, 6, 9 } };
    GUID union_guid = { 0x46040004, 0x1440, 0x4604, { 0x80, 1, 2, 3, 4, 5, 6, 10 } };
    GUID alias_guid = { 0x46040005, 0x1440, 0x4604, { 0x80, 1, 2, 3, 4, 5, 6, 11 } };

    CHECK(ICreateTypeLib2_SetGuid(ctl, &lib_guid) == S_OK, "SetGuid lib");
    CHECK(ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H46Dlk04Lib") == S_OK, "SetName lib");

    /* Inner record: { LONG x; LONG y; } */
    ICreateTypeInfo *ti_inner = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"InnerRec", TKIND_RECORD, &ti_inner);
    CHECK(hr == S_OK && ti_inner != NULL, "CreateTypeInfo InnerRec hr=0x%08lx", (unsigned long)hr);
    if (ti_inner) {
        ICreateTypeInfo_SetGuid(ti_inner, &inner_guid);
        VARDESC vd;
        memset(&vd, 0, sizeof vd);
        vd.memid = MEMBERID_NIL;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(ti_inner, 0, &vd) == S_OK, "InnerRec AddVarDesc x");
        CHECK(ICreateTypeInfo_SetVarName(ti_inner, 0, (LPOLESTR)L"x") == S_OK, "InnerRec SetVarName x");
        CHECK(ICreateTypeInfo_AddVarDesc(ti_inner, 1, &vd) == S_OK, "InnerRec AddVarDesc y");
        CHECK(ICreateTypeInfo_SetVarName(ti_inner, 1, (LPOLESTR)L"y") == S_OK, "InnerRec SetVarName y");
        CHECK(ICreateTypeInfo_LayOut(ti_inner) == S_OK, "InnerRec LayOut");
    }

    ITypeInfo *inner_view = NULL;
    if (ti_inner) {
        hr = ICreateTypeInfo_QueryInterface(ti_inner, &IID_ITypeInfo, (void **)&inner_view);
        CHECK(hr == S_OK && inner_view != NULL, "InnerRec QI ITypeInfo");
    }

    /* Outer record with VT_USERDEFINED field referencing InnerRec */
    ICreateTypeInfo *ti_outer = NULL;
    if (inner_view && SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"OuterRec", TKIND_RECORD, &ti_outer)) && ti_outer) {
        ICreateTypeInfo_SetGuid(ti_outer, &outer_guid);
        HREFTYPE href = 0;
        CHECK(ICreateTypeInfo_AddRefTypeInfo(ti_outer, inner_view, &href) == S_OK, "OuterRec AddRefTypeInfo");
        VARDESC vd;
        memset(&vd, 0, sizeof vd);
        vd.memid = MEMBERID_NIL;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
        vd.elemdescVar.tdesc.hreftype = href;
        CHECK(ICreateTypeInfo_AddVarDesc(ti_outer, 0, &vd) == S_OK, "OuterRec AddVarDesc inner");
        CHECK(ICreateTypeInfo_SetVarName(ti_outer, 0, (LPOLESTR)L"inner") == S_OK, "OuterRec SetVarName inner");
        CHECK(ICreateTypeInfo_LayOut(ti_outer) == S_OK, "OuterRec LayOut");
    }

    /* Union with VT_USERDEFINED field */
    ICreateTypeInfo *ti_union = NULL;
    if (inner_view && SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"UnionRec", TKIND_UNION, &ti_union)) && ti_union) {
        ICreateTypeInfo_SetGuid(ti_union, &union_guid);
        HREFTYPE href = 0;
        CHECK(ICreateTypeInfo_AddRefTypeInfo(ti_union, inner_view, &href) == S_OK, "UnionRec AddRefTypeInfo");
        VARDESC vd;
        memset(&vd, 0, sizeof vd);
        vd.memid = MEMBERID_NIL;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
        vd.elemdescVar.tdesc.hreftype = href;
        CHECK(ICreateTypeInfo_AddVarDesc(ti_union, 0, &vd) == S_OK, "UnionRec AddVarDesc u");
        CHECK(ICreateTypeInfo_SetVarName(ti_union, 0, (LPOLESTR)L"u") == S_OK, "UnionRec SetVarName u");
        CHECK(ICreateTypeInfo_LayOut(ti_union) == S_OK, "UnionRec LayOut");
    }

    /* Alias referencing InnerRec */
    ICreateTypeInfo *ti_alias = NULL;
    if (inner_view && SUCCEEDED(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"AliasRec", TKIND_ALIAS, &ti_alias)) && ti_alias) {
        ICreateTypeInfo_SetGuid(ti_alias, &alias_guid);
        HREFTYPE href = 0;
        CHECK(ICreateTypeInfo_AddRefTypeInfo(ti_alias, inner_view, &href) == S_OK, "AliasRec AddRefTypeInfo");
        TYPEDESC td;
        memset(&td, 0, sizeof td);
        td.vt = VT_USERDEFINED;
        td.hreftype = href;
        CHECK(ICreateTypeInfo_SetTypeDescAlias(ti_alias, &td) == S_OK, "AliasRec SetTypeDescAlias");
        CHECK(ICreateTypeInfo_LayOut(ti_alias) == S_OK, "AliasRec LayOut");
    }

    hr = ICreateTypeLib2_SaveAllChanges(ctl);
    CHECK(hr == S_OK, "CreateTypeLib2 SaveAllChanges hr=0x%08lx", (unsigned long)hr);

    if (ti_alias) ICreateTypeInfo_Release(ti_alias);
    if (ti_union) ICreateTypeInfo_Release(ti_union);
    if (ti_outer) ICreateTypeInfo_Release(ti_outer);
    if (inner_view) ITypeInfo_Release(inner_view);
    if (ti_inner) ICreateTypeInfo_Release(ti_inner);
    ICreateTypeLib2_Release(ctl);

    /* Reload the saved typelib to confirm valid output */
    ITypeLib *loaded = NULL;
    hr = LoadTypeLibEx(tlbpath, REGKIND_NONE, &loaded);
    CHECK(hr == S_OK && loaded != NULL, "LoadTypeLibEx saved tlb hr=0x%08lx", (unsigned long)hr);
    if (loaded) {
        CHECK(ITypeLib_GetTypeInfoCount(loaded) == 4, "loaded tlb type count=%u (want 4)", ITypeLib_GetTypeInfoCount(loaded));
        ITypeLib_Release(loaded);
    }
    DeleteFileW(tlbpath);
}

/* ================================================================== 5. H46-COM-10 */
typedef struct NotifySink {
    IPropertyNotifySink iface;
    LONG refs;
    LONG calls;
    DISPID last_dispid;
    DWORD throw_on_changed;
    DWORD throw_on_release;
} NotifySink;

static HRESULT WINAPI ns_qi(IPropertyNotifySink *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPropertyNotifySink)) {
        *out = s;
        IPropertyNotifySink_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ns_addref(IPropertyNotifySink *s) { return (ULONG)InterlockedIncrement(&((NotifySink *)s)->refs); }
static ULONG WINAPI ns_release(IPropertyNotifySink *s)
{
    NotifySink *ns = (NotifySink *)s;
    LONG r = InterlockedDecrement(&ns->refs);
    DWORD code = ns->throw_on_release;
    if (code) {
        ns->throw_on_release = 0;
        RaiseException(code, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ns_on_changed(IPropertyNotifySink *s, DISPID id)
{
    NotifySink *ns = (NotifySink *)s;
    InterlockedIncrement(&ns->calls);
    ns->last_dispid = id;
    DWORD code = ns->throw_on_changed;
    if (code) {
        ns->throw_on_changed = 0;
        RaiseException(code, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI ns_on_req_edit(IPropertyNotifySink *s, DISPID id) { (void)s; (void)id; return S_OK; }

static IPropertyNotifySinkVtbl g_ns_vtbl = {
    ns_qi, ns_addref, ns_release, ns_on_changed, ns_on_req_edit
};

typedef struct DispSink {
    IDispatch iface;
    LONG refs;
    LONG calls;
    DWORD throw_on_invoke;
    DWORD throw_on_release;
} DispSink;

static HRESULT WINAPI ds_qi(IDispatch *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch) || IsEqualIID(iid, &IID_IFontEventsDisp)) {
        *out = s;
        IDispatch_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ds_addref(IDispatch *s) { return (ULONG)InterlockedIncrement(&((DispSink *)s)->refs); }
static ULONG WINAPI ds_release(IDispatch *s)
{
    DispSink *ds = (DispSink *)s;
    LONG r = InterlockedDecrement(&ds->refs);
    DWORD code = ds->throw_on_release;
    if (code) {
        ds->throw_on_release = 0;
        RaiseException(code, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ds_gtic(IDispatch *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI ds_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **o) { (void)s; (void)i; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ds_gion(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ds_invoke(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    DispSink *ds = (DispSink *)s;
    InterlockedIncrement(&ds->calls);
    DWORD code = ds->throw_on_invoke;
    if (code) {
        ds->throw_on_invoke = 0;
        RaiseException(code, 0, 0, NULL);
    }
    return S_OK;
}

static IDispatchVtbl g_ds_vtbl = {
    ds_qi, ds_addref, ds_release, ds_gtic, ds_gti, ds_gion, ds_invoke
};

static void test_h46_com_10_font_sinks_seh(void)
{
    FONTDESC fd = { sizeof fd, (LPOLESTR)L"Arial", { 120000, 0 }, FW_NORMAL, ANSI_CHARSET, FALSE, FALSE, FALSE };
    IFont *font = NULL;
    HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font);
    CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !font) return;

    IConnectionPointContainer *cpc = NULL;
    CHECK(IFont_QueryInterface(font, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI ICPC");
    IConnectionPoint *cp_not = NULL, *cp_ev = NULL;
    if (cpc) {
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp_not) == S_OK && cp_not,
              "FindConnectionPoint IPropertyNotifySink");
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IFontEventsDisp, &cp_ev) == S_OK && cp_ev,
              "FindConnectionPoint IFontEventsDisp");
        IConnectionPointContainer_Release(cpc);
    }
    if (!cp_not || !cp_ev) {
        if (cp_not) IConnectionPoint_Release(cp_not);
        if (cp_ev) IConnectionPoint_Release(cp_ev);
        IFont_Release(font);
        return;
    }

    NotifySink ns[3];
    DispSink ds[3];
    DWORD ck_not[3] = { 0 }, ck_ev[3] = { 0 };
    for (int i = 0; i < 3; i++) {
        memset(&ns[i], 0, sizeof ns[i]);
        ns[i].iface.lpVtbl = &g_ns_vtbl;
        ns[i].refs = 1;
        CHECK(IConnectionPoint_Advise(cp_not, (IUnknown *)&ns[i].iface, &ck_not[i]) == S_OK && ck_not[i] != 0,
              "Advise notify %d", i);
        memset(&ds[i], 0, sizeof ds[i]);
        ds[i].iface.lpVtbl = &g_ds_vtbl;
        ds[i].refs = 1;
        CHECK(IConnectionPoint_Advise(cp_ev, (IUnknown *)&ds[i].iface, &ck_ev[i]) == S_OK && ck_ev[i] != 0,
              "Advise events %d", i);
    }

    /* 5a. Normal notification: all 3 notify + 3 event sinks called and refcounts stay at 2 (1 caller + 1 advised) */
    CHECK(IFont_put_Bold(font, TRUE) == S_OK, "IFont put_Bold normal");
    for (int i = 0; i < 3; i++) {
        CHECK(ns[i].calls == 1 && ns[i].last_dispid == DISPID_FONT_BOLD && ns[i].refs == 2,
              "normal ns[%d]: calls=%ld dispid=%ld refs=%ld", i, (long)ns[i].calls, (long)ns[i].last_dispid, (long)ns[i].refs);
        CHECK(ds[i].calls == 1 && ds[i].refs == 2,
              "normal ds[%d]: calls=%ld refs=%ld", i, (long)ds[i].calls, (long)ds[i].refs);
    }

    /* 5b. SEH #1 inside ds[0].Invoke + chained SEH #2 inside ds[1].Release during unwind:
     *     font_drain_sinks must re-arm UnwindUndo so ds[2] is ALSO released (all refs back to 2). */
    ds[0].throw_on_invoke = 0xE0004601u;
    ds[1].throw_on_release = 0xE0004602u;
    g_seh_hits = 0;
    g_seh_last = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        IFont_put_Italic(font, TRUE);
    }
    g_seh_armed = 0;
    CHECK(g_seh_hits == 2, "events chained SEH hits=%ld (want 2)", (long)g_seh_hits);
    for (int i = 0; i < 3; i++) {
        CHECK(ds[i].refs == 2, "post-events-SEH ds[%d].refs=%ld (want 2)", i, (long)ds[i].refs);
        CHECK(ns[i].refs == 2, "post-events-SEH ns[%d].refs=%ld (want 2)", i, (long)ns[i].refs);
    }

    /* 5c. SEH #1 inside ns[0].OnChanged + chained SEH #2 inside ns[1].Release during unwind:
     *     font_drain_sinks must re-arm UnwindUndo so ns[2] is ALSO released (all refs back to 2). */
    ns[0].throw_on_changed = 0xE0004603u;
    ns[1].throw_on_release = 0xE0004604u;
    g_seh_hits = 0;
    g_seh_last = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        IFont_put_Underline(font, TRUE);
    }
    g_seh_armed = 0;
    CHECK(g_seh_hits == 2, "notify chained SEH hits=%ld (want 2)", (long)g_seh_hits);
    for (int i = 0; i < 3; i++) {
        CHECK(ns[i].refs == 2, "post-notify-SEH ns[%d].refs=%ld (want 2)", i, (long)ns[i].refs);
        CHECK(ds[i].refs == 2, "post-notify-SEH ds[%d].refs=%ld (want 2)", i, (long)ds[i].refs);
    }

    /* 5d. Chained SEH in the invoked sink's OWN Release(): ds[0].Invoke raises SEH #1,
     *     ds[0].Release raises SEH #2 during unwind, and ds[1].Release raises SEH #3:
     *     font_drain_sinks + SelfPin must still release ds[2] AND OleFontImpl (0 leaked refs). */
    ds[0].throw_on_invoke = 0xE0004605u;
    ds[0].throw_on_release = 0xE0004606u;
    ds[1].throw_on_release = 0xE0004607u;
    g_seh_hits = 0;
    g_seh_last = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        IFont_put_Strikethrough(font, TRUE);
    }
    g_seh_armed = 0;
    CHECK(g_seh_hits == 3, "events self-Release chained SEH hits=%ld (want 3)", (long)g_seh_hits);
    for (int i = 0; i < 3; i++) {
        CHECK(ds[i].refs == 2, "post-events-self-rel-SEH ds[%d].refs=%ld (want 2)", i, (long)ds[i].refs);
        CHECK(ns[i].refs == 2, "post-events-self-rel-SEH ns[%d].refs=%ld (want 2)", i, (long)ns[i].refs);
    }

    /* 5e. Same for IPropertyNotifySink: ns[0].OnChanged raises SEH #1, ns[0].Release raises SEH #2,
     *     ns[1].Release raises SEH #3 -> ns[2] and OleFontImpl still released cleanly. */
    ns[0].throw_on_changed = 0xE0004608u;
    ns[0].throw_on_release = 0xE0004609u;
    ns[1].throw_on_release = 0xE000460Au;
    g_seh_hits = 0;
    g_seh_last = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        IFont_put_Weight(font, FW_BOLD);
    }
    g_seh_armed = 0;
    CHECK(g_seh_hits == 3, "notify self-Release chained SEH hits=%ld (want 3)", (long)g_seh_hits);
    for (int i = 0; i < 3; i++) {
        CHECK(ns[i].refs == 2, "post-notify-self-rel-SEH ns[%d].refs=%ld (want 2)", i, (long)ns[i].refs);
        CHECK(ds[i].refs == 2, "post-notify-self-rel-SEH ds[%d].refs=%ld (want 2)", i, (long)ds[i].refs);
    }

    /* Unadvise and verify exact balance (refs drop to 1) */
    for (int i = 0; i < 3; i++) {
        CHECK(IConnectionPoint_Unadvise(cp_not, ck_not[i]) == S_OK, "Unadvise notify %d", i);
        CHECK(IConnectionPoint_Unadvise(cp_ev, ck_ev[i]) == S_OK, "Unadvise events %d", i);
        CHECK(ns[i].refs == 1 && ds[i].refs == 1,
              "unadvised sink %d refs: ns=%ld ds=%ld (want 1)", i, (long)ns[i].refs, (long)ds[i].refs);
    }
    IConnectionPoint_Release(cp_not);
    IConnectionPoint_Release(cp_ev);
    ULONG font_rem = IFont_Release(font);
    CHECK(font_rem == 0, "IFont final Release=%lu (want 0)", (unsigned long)font_rem);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    PVOID veh = AddVectoredExceptionHandler(1, h46_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_h46_dlk_01_dshow_basic_video();
    test_h46_dlk_02_mfsinks_audio_render();
    test_h46_dlk_03_temp_resume_terminate();
    test_h46_dlk_04_createtypelib2_save();
    test_h46_com_10_font_sinks_seh();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H46_P1_DLK_ALL4_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H46_P1_DLK_ALL4_1440 FAILED (%ld pass, %ld fail)\n", (long)g_pass, (long)g_fail);
    return 1;
}
