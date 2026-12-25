/* Regression test for:
 *  - T-L remainder (src/mfsinks.cpp): MF audio/video renderer presenter & chunked render waits
 *    must not poll every 5 ms / 20 ms when idle, paused, scrubbing (rate 0), waiting on a marker,
 *    or holding a future video frame, while preserving clean playback, marker delivery, Stop, and Shutdown.
 *  - LOGIC-3 remainder (src/dshow_classes.cpp): WMPlayer.OCX / WMPlayer.OCX.7 ProgID registration
 *    and table-driven IDispatch (GetIDsOfNames / Invoke) across WindowsMediaPlayer and its sub-objects.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "thread_wakes.h"

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do {                                              \
    if (!(cond)) {                                                              \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__);   \
        g_fail++;                                                               \
    }                                                                           \
} while (0)

static const GUID T_CLSID_WindowsMediaPlayer = {
    0x6bf52a52, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 }
};
static const GUID T_IID_IWMPPlayer = {
    0x6bf52a4f, 0x394a, 0x11d3, { 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6 }
};

/* ---- helpers for T-L ---- */

static IMFSample *make_audio_sample(UINT32 rate, UINT32 ch, UINT32 bits, LONGLONG ts_100ns, DWORD ms)
{
    DWORD bytes = (DWORD)((ULONGLONG)rate * ch * (bits / 8) * ms / 1000ULL);
    IMFSample *smp = NULL;
    IMFMediaBuffer *buf = NULL;
    if (FAILED(MFCreateSample(&smp)) || !smp) return NULL;
    if (FAILED(MFCreateMemoryBuffer(bytes, &buf)) || !buf) {
        IMFSample_Release(smp);
        return NULL;
    }
    BYTE *p = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &p, NULL, NULL)) && p) {
        memset(p, 0, bytes);
        IMFMediaBuffer_Unlock(buf);
    }
    IMFMediaBuffer_SetCurrentLength(buf, bytes);
    IMFSample_AddBuffer(smp, buf);
    IMFMediaBuffer_Release(buf);
    IMFSample_SetSampleTime(smp, ts_100ns);
    IMFSample_SetSampleDuration(smp, (LONGLONG)ms * 10000LL);
    return smp;
}

static IMFSample *make_video_sample(UINT32 w, UINT32 h, LONGLONG ts_100ns, LONGLONG dur_100ns)
{
    DWORD bytes = w * h * 4;
    IMFSample *smp = NULL;
    IMFMediaBuffer *buf = NULL;
    if (FAILED(MFCreateSample(&smp)) || !smp) return NULL;
    if (FAILED(MFCreateMemoryBuffer(bytes, &buf)) || !buf) {
        IMFSample_Release(smp);
        return NULL;
    }
    BYTE *p = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &p, NULL, NULL)) && p) {
        memset(p, 0x40, bytes);
        IMFMediaBuffer_Unlock(buf);
    }
    IMFMediaBuffer_SetCurrentLength(buf, bytes);
    IMFSample_AddBuffer(smp, buf);
    IMFMediaBuffer_Release(buf);
    IMFSample_SetSampleTime(smp, ts_100ns);
    IMFSample_SetSampleDuration(smp, dur_100ns);
    return smp;
}

static int drain_marker_event(IMFStreamSink *stream, DWORD timeout_ms)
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

static void test_tl_mfsinks(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    /* 1. AudioRenderer: rate-0 scrub, paused mid-chunked-render (>1s sample), active chunked render,
     *    marker delivery, and prompt Stop/Shutdown. */
    IMFMediaSink *asink = NULL;
    hr = MFCreateAudioRenderer(NULL, &asink);
    CHECK(hr == S_OK && asink != NULL, "MFCreateAudioRenderer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && asink) {
        IMFPresentationClock *clock = NULL;
        IMFPresentationTimeSource *ts = NULL;
        IMFPresentationTimeSource *sys_ts0 = NULL;
        IMFStreamSink *stream = NULL;
        IMFMediaTypeHandler *th = NULL;
        IMFMediaType *mt = NULL;

        CHECK(MFCreatePresentationClock(&clock) == S_OK && clock, "MFCreatePresentationClock");
        CHECK(MFCreateSystemTimeSource(&sys_ts0) == S_OK && sys_ts0, "MFCreateSystemTimeSource(audio)");
        CHECK(IMFMediaSink_QueryInterface(asink, &IID_IMFPresentationTimeSource, (void **)&ts) == S_OK && ts,
              "QI IMFPresentationTimeSource");
        /* Use system time source for 1a so PresentationClock's own 15.625ms custom-source poller
         * (mfsession.cpp) doesn't mask AudioRenderer::due()'s 0-wake rate=0 wait. */
        CHECK(IMFPresentationClock_SetTimeSource(clock, sys_ts0) == S_OK, "SetTimeSource(sys)");
        CHECK(IMFMediaSink_SetPresentationClock(asink, clock) == S_OK, "SetPresentationClock");
        CHECK(IMFMediaSink_GetStreamSinkByIndex(asink, 0, &stream) == S_OK && stream, "GetStreamSinkByIndex");
        CHECK(IMFStreamSink_GetMediaTypeHandler(stream, &th) == S_OK && th, "GetMediaTypeHandler");
        CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(th, 0, &mt) == S_OK && mt, "GetMediaTypeByIndex");
        CHECK(IMFMediaTypeHandler_SetCurrentMediaType(th, mt) == S_OK, "SetCurrentMediaType");

        UINT32 rate = 48000, ch = 2, bits = 32;
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, &bits);

        /* 1a. Rate-0 scrubbing with a sample queued: AudioRenderer::due() must sleep until woken (<= 2 wakes). */
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "clock Start(0)");
        IMFRateControl *rc = NULL;
        CHECK(IMFPresentationClock_QueryInterface(clock, &IID_IMFRateControl, (void **)&rc) == S_OK && rc,
              "QI IMFRateControl");
        if (rc) {
            CHECK(IMFRateControl_SetRate(rc, FALSE, 0.0f) == S_OK, "SetRate(0.0f)");
            IMFSample *s0 = make_audio_sample(rate, ch, bits, 0, 50);
            CHECK(s0 != NULL, "make_audio_sample 50ms");
            if (s0) {
                CHECK(IMFStreamSink_ProcessSample(stream, s0) == S_OK, "ProcessSample rate=0");
                IMFSample_Release(s0);
            }
            Sleep(30);
            int w_rate0 = thread_wakes_most(250);
            CHECK(w_rate0 >= 0 && w_rate0 <= 2, "audio rate=0 with queued sample wakes=%d (want <= 2)", w_rate0);

            /* 1a2. Tiny positive rate (1e-20f) with a future sample: wait_ms_100ns must clamp cleanly in
             *      double without int64 overflow -> 1 ms busy spin (review finding 3). */
            CHECK(IMFRateControl_SetRate(rc, FALSE, 1e-20f) == S_OK, "SetRate(1e-20f)");
            IMFSample *s_tiny = make_audio_sample(rate, ch, bits, 5000000LL, 50);
            CHECK(s_tiny != NULL, "make_audio_sample tiny rate");
            if (s_tiny) {
                CHECK(IMFStreamSink_ProcessSample(stream, s_tiny) == S_OK, "ProcessSample tiny rate");
                IMFSample_Release(s_tiny);
            }
            Sleep(30);
            int w_tiny = thread_wakes_most(200);
            CHECK(w_tiny >= 0 && w_tiny <= 2, "audio rate=1e-20f future sample wakes=%d (want <= 2)", w_tiny);

            /* 1a3. Reverse rate (-1.0f) with a t <= now sample + marker must drop the sample and deliver the
             *      marker promptly instead of sleeping forever (review R2 finding 1). */
            CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop before reverse rate");
            CHECK(IMFPresentationClock_Start(clock, 1000000LL) == S_OK, "clock Start(100ms) for reverse rate");
            CHECK(IMFRateControl_SetRate(rc, FALSE, -1.0f) == S_OK, "SetRate(-1.0f)");
            IMFSample *s_rev = make_audio_sample(rate, ch, bits, 0, 50);
            CHECK(s_rev != NULL, "make_audio_sample reverse rate");
            if (s_rev) {
                CHECK(IMFStreamSink_ProcessSample(stream, s_rev) == S_OK, "ProcessSample reverse rate");
                IMFSample_Release(s_rev);
            }
            CHECK(IMFStreamSink_PlaceMarker(stream, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, NULL) == S_OK,
                  "PlaceMarker reverse rate");
            CHECK(drain_marker_event(stream, 500), "audio reverse-rate marker arrived promptly (t <= now dropped)");

            /* 1b. Switch to AudioRenderer's own time source for buffered-gap, chunked >1s render, pause, and marker tests. */
            CHECK(IMFRateControl_SetRate(rc, FALSE, 1.0f) == S_OK, "SetRate(1.0f)");
            IMFRateControl_Release(rc);
        }
        CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop after rate=0");
        CHECK(IMFPresentationClock_SetTimeSource(clock, ts) == S_OK, "SetTimeSource(audio)");

        /* 1b0. Buffered audio + 21 ms timestamp gap (t = end + 21 ms): AudioRenderer::due() must NOT spin at 1000 Hz
         *      while buffered audio drains (review finding 2). */
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "clock Start(0) for buffered gap");
        IMFSample *sg1 = make_audio_sample(rate, ch, bits, 0, 450);
        IMFSample *sg2 = make_audio_sample(rate, ch, bits, 4710000LL, 50);
        CHECK(sg1 != NULL && sg2 != NULL, "make_audio_sample buffered gap");
        if (sg1 && sg2) {
            CHECK(IMFStreamSink_ProcessSample(stream, sg1) == S_OK, "ProcessSample gap1");
            CHECK(IMFStreamSink_ProcessSample(stream, sg2) == S_OK, "ProcessSample gap2");
        }
        if (sg1) IMFSample_Release(sg1);
        if (sg2) IMFSample_Release(sg2);
        Sleep(40);
        int w_gap = thread_wakes_most(250);
        CHECK(w_gap >= 0 && w_gap <= 35, "audio buffered 21ms-gap 250ms wakes=%d (want <= 35, no 1000Hz spin)", w_gap);
        CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop after buffered gap");

        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "clock Start(0) for 1.5s sample");

        IMFSample *s_big = make_audio_sample(rate, ch, bits, 0, 1500);
        CHECK(s_big != NULL, "make_audio_sample 1500ms");
        if (s_big) {
            CHECK(IMFStreamSink_ProcessSample(stream, s_big) == S_OK, "ProcessSample 1500ms");
            IMFSample_Release(s_big);
        }
        /* Wait briefly so AudioRenderer::render() is inside the chunked wait loop (bufsize == 1s < 1.5s). */
        Sleep(40);
        /* Measure active chunked render: presenter must NOT poll at 5 ms (~50 wakes in 250 ms).
         * On null audio endpoint the WASAPI period thread runs at 10 ms (~25 wakes in 250 ms), so > 40 proves 5 ms polling. */
        int w_chunk = thread_wakes_most(250);
        CHECK(w_chunk >= 0 && w_chunk <= 35, "audio chunked render 250ms wakes=%d (want <= 35, no 5ms polling)", w_chunk);

        /* Pause mid-chunked-sample: BOTH presenter AND WASAPI thread must sleep (<= 2 wakes in 250 ms). */
        ULONGLONG t0 = GetTickCount64();
        CHECK(IMFPresentationClock_Pause(clock) == S_OK, "clock Pause mid-chunk");
        Sleep(30);
        int w_paused = thread_wakes_most(250);
        CHECK(w_paused >= 0 && w_paused <= 2, "audio paused mid-chunk wakes=%d (want <= 2)", w_paused);

        /* Stop must wake chunked render promptly without hanging. */
        t0 = GetTickCount64();
        CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop after pause");
        ULONGLONG stop_dt = GetTickCount64() - t0;
        CHECK(stop_dt < 200, "audio Stop took %llu ms", (unsigned long long)stop_dt);

        /* 1c. Marker wait (hits Sink::presenter marker_ready loop): feed 500ms sample + PlaceMarker,
         *     presenter must NOT poll every 5ms (~50 wakes in 250ms), and marker must arrive cleanly. */
        CHECK(IMFPresentationClock_Start(clock, 0) == S_OK, "clock Start(0) for marker");
        IMFSample *s_mark = make_audio_sample(rate, ch, bits, 0, 450);
        CHECK(s_mark != NULL, "make_audio_sample 450ms");
        if (s_mark) {
            CHECK(IMFStreamSink_ProcessSample(stream, s_mark) == S_OK, "ProcessSample 450ms");
            IMFSample_Release(s_mark);
        }
        CHECK(IMFStreamSink_PlaceMarker(stream, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, NULL) == S_OK, "PlaceMarker");
        Sleep(40);
        int w_mark = thread_wakes_most(250);
        CHECK(w_mark >= 0 && w_mark <= 35, "audio marker wait 250ms wakes=%d (want <= 35, no 5ms polling)", w_mark);
        CHECK(drain_marker_event(stream, 800), "MEStreamSinkMarker arrived after 450ms sample");

        CHECK(IMFPresentationClock_Stop(clock) == S_OK, "clock Stop final");
        t0 = GetTickCount64();
        CHECK(IMFMediaSink_Shutdown(asink) == S_OK, "audio Shutdown");
        ULONGLONG sd_dt = GetTickCount64() - t0;
        CHECK(sd_dt < 200, "audio Shutdown took %llu ms", (unsigned long long)sd_dt);

        if (mt) IMFMediaType_Release(mt);
        if (th) IMFMediaTypeHandler_Release(th);
        if (stream) IMFStreamSink_Release(stream);
        if (ts) IMFPresentationTimeSource_Release(ts);
        if (sys_ts0) IMFPresentationTimeSource_Release(sys_ts0);
        if (clock) IMFPresentationClock_Release(clock);
        IMFMediaSink_Release(asink);
    }

    /* 2. VideoRenderer (EVR): running with a future sample (5s ahead) and paused must NOT poll every 20 ms. */
    HMODULE mfdll = LoadLibraryA("mf.dll");
    typedef HRESULT (WINAPI *evr_fn_t)(REFIID, void **);
    evr_fn_t pMFCreateVideoRenderer = mfdll ? (evr_fn_t)GetProcAddress(mfdll, "MFCreateVideoRenderer") : NULL;
    CHECK(pMFCreateVideoRenderer != NULL, "GetProcAddress(mf, MFCreateVideoRenderer)");
    if (pMFCreateVideoRenderer) {
        IMFMediaSink *vsink = NULL;
        hr = pMFCreateVideoRenderer(&IID_IMFMediaSink, (void **)&vsink);
        CHECK(hr == S_OK && vsink != NULL, "MFCreateVideoRenderer hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vsink) {
            IMFPresentationClock *vclk = NULL;
            IMFPresentationTimeSource *sys_ts = NULL;
            IMFStreamSink *vstream = NULL;
            IMFMediaTypeHandler *vth = NULL;
            IMFMediaType *vmt = NULL;

            CHECK(MFCreatePresentationClock(&vclk) == S_OK && vclk, "video clock");
            CHECK(MFCreateSystemTimeSource(&sys_ts) == S_OK && sys_ts, "MFCreateSystemTimeSource");
            CHECK(IMFPresentationClock_SetTimeSource(vclk, sys_ts) == S_OK, "video SetTimeSource");
            CHECK(IMFMediaSink_SetPresentationClock(vsink, vclk) == S_OK, "video SetPresentationClock");
            CHECK(IMFMediaSink_GetStreamSinkByIndex(vsink, 0, &vstream) == S_OK && vstream, "video GetStreamSinkByIndex");
            CHECK(IMFStreamSink_GetMediaTypeHandler(vstream, &vth) == S_OK && vth, "video GetMediaTypeHandler");
            CHECK(MFCreateMediaType(&vmt) == S_OK && vmt, "video MFCreateMediaType");
            IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
            IMFMediaType_SetUINT64(vmt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            CHECK(IMFMediaTypeHandler_SetCurrentMediaType(vth, vmt) == S_OK, "video SetCurrentMediaType");
            CHECK(IMFPresentationClock_Start(vclk, 0) == S_OK, "video Start");

            /* Queue a sample 5 seconds in the future -> VideoRenderer::due() must sleep without 20 ms polling. */
            IMFSample *vs = make_video_sample(16, 16, 50000000LL, 333333LL);
            CHECK(vs != NULL, "make_video_sample");
            if (vs) {
                CHECK(IMFStreamSink_ProcessSample(vstream, vs) == S_OK, "video ProcessSample future");
                IMFSample_Release(vs);
            }
            Sleep(30);
            int w_vrun = thread_wakes_most(250);
            CHECK(w_vrun >= 0 && w_vrun <= 2, "video future-sample wakes=%d (want <= 2)", w_vrun);

            /* VideoRenderer rate=0 -> rate=1 transition must wake presenter cleanly without hanging (review finding 1). */
            CHECK(IMFPresentationClock_Stop(vclk) == S_OK, "video Stop before rate=0");
            CHECK(IMFPresentationClock_Start(vclk, 0) == S_OK, "video Start before rate=0");
            IMFRateControl *vrc = NULL;
            CHECK(IMFPresentationClock_QueryInterface(vclk, &IID_IMFRateControl, (void **)&vrc) == S_OK && vrc,
                  "video QI IMFRateControl");
            if (vrc) {
                CHECK(IMFRateControl_SetRate(vrc, FALSE, 0.0f) == S_OK, "video SetRate(0.0f)");
                IMFSample *vs2 = make_video_sample(16, 16, 500000LL, 333333LL);
                CHECK(vs2 != NULL, "make_video_sample rate=0");
                if (vs2) {
                    CHECK(IMFStreamSink_ProcessSample(vstream, vs2) == S_OK, "video ProcessSample rate=0");
                    IMFSample_Release(vs2);
                }
                CHECK(IMFStreamSink_PlaceMarker(vstream, MFSTREAMSINK_MARKER_ENDOFSEGMENT, NULL, NULL) == S_OK,
                      "video PlaceMarker rate=0");
                Sleep(30);
                int w_vrate0 = thread_wakes_most(200);
                CHECK(w_vrate0 >= 0 && w_vrate0 <= 2, "video rate=0 future-sample wakes=%d (want <= 2)", w_vrate0);
                CHECK(IMFRateControl_SetRate(vrc, FALSE, 1.0f) == S_OK, "video SetRate(1.0f)");
                CHECK(drain_marker_event(vstream, 500), "video marker arrived after rate 0->1 resume");
                IMFRateControl_Release(vrc);
            }

            /* Pause & Shutdown must wake promptly (not sleep for 5 seconds!). */
            ULONGLONG t0 = GetTickCount64();
            CHECK(IMFPresentationClock_Pause(vclk) == S_OK, "video Pause");
            CHECK(IMFPresentationClock_Stop(vclk) == S_OK, "video Stop");
            CHECK(IMFMediaSink_Shutdown(vsink) == S_OK, "video Shutdown");
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(dt < 200, "video Pause/Stop/Shutdown took %llu ms", (unsigned long long)dt);

            if (vmt) IMFMediaType_Release(vmt);
            if (vth) IMFMediaTypeHandler_Release(vth);
            if (vstream) IMFStreamSink_Release(vstream);
            if (sys_ts) IMFPresentationTimeSource_Release(sys_ts);
            if (vclk) IMFPresentationClock_Release(vclk);
            IMFMediaSink_Release(vsink);
        }
    }

    MFShutdown();
}

/* ---- helpers for LOGIC-3 (WMPlayer.OCX ProgID + IDispatch) ---- */

static const GUID kNullGuid = { 0 };

static HRESULT disp_get_prop(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kNullGuid, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(out);
    return IDispatch_Invoke(d, id, &kNullGuid, 0, DISPATCH_PROPERTYGET, &dp, out, NULL, NULL);
}

static HRESULT disp_put_prop(IDispatch *d, const WCHAR *name, VARIANT *val)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kNullGuid, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPID put_id = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { val, &put_id, 1, 1 };
    return IDispatch_Invoke(d, id, &kNullGuid, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static HRESULT disp_call(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kNullGuid, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { args, NULL, nargs, 0 };
    if (res) VariantInit(res);
    return IDispatch_Invoke(d, id, &kNullGuid, 0, flags, &dp, res, NULL, NULL);
}

static void test_logic3_wmp(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    /* 1. ProgID resolution */
    CLSID clsid = { 0 };
    hr = CLSIDFromProgID(L"WMPlayer.OCX", &clsid);
    CHECK(hr == S_OK && IsEqualGUID(&clsid, &T_CLSID_WindowsMediaPlayer),
          "CLSIDFromProgID(WMPlayer.OCX) hr=0x%08lx", (unsigned long)hr);

    memset(&clsid, 0, sizeof(clsid));
    hr = CLSIDFromProgID(L"WMPlayer.OCX.7", &clsid);
    CHECK(hr == S_OK && IsEqualGUID(&clsid, &T_CLSID_WindowsMediaPlayer),
          "CLSIDFromProgID(WMPlayer.OCX.7) hr=0x%08lx", (unsigned long)hr);

    LPOLESTR progid = NULL;
    hr = ProgIDFromCLSID(&T_CLSID_WindowsMediaPlayer, &progid);
    CHECK(hr == S_OK && progid && _wcsicmp(progid, L"WMPlayer.OCX.7") == 0,
          "ProgIDFromCLSID(WMP) hr=0x%08lx got=%ls", (unsigned long)hr, progid ? progid : L"(null)");
    if (progid) CoTaskMemFree(progid);

    /* 2. CoCreateInstance + IDispatch on WindowsMediaPlayer (IWMPPlayer4) */
    IDispatch *wmp = NULL;
    hr = CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&wmp);
    CHECK(hr == S_OK && wmp != NULL, "CoCreateInstance WMP IDispatch hr=0x%08lx", (unsigned long)hr);
    if (!wmp) { CoUninitialize(); return; }

    /* Unknown name returns DISP_E_UNKNOWNNAME */
    LPOLESTR bad_nm = (LPOLESTR)L"NoSuchWmpMemberXYZ";
    DISPID bad_id = 123;
    hr = IDispatch_GetIDsOfNames(wmp, &kNullGuid, &bad_nm, 1, 0, &bad_id);
    CHECK(hr == DISP_E_UNKNOWNNAME && bad_id == DISPID_UNKNOWN,
          "GetIDsOfNames unknown hr=0x%08lx id=%ld", (unsigned long)hr, (long)bad_id);

    /* versionInfo (get) */
    VARIANT v;
    hr = disp_get_prop(wmp, L"versionInfo", &v);
    CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && wcsncmp(v.bstrVal, L"12.0.", 5) == 0,
          "wmp.versionInfo hr=0x%08lx vt=%u", (unsigned long)hr, v.vt);
    VariantClear(&v);

    /* URL (put + get) */
    VARIANT vurl;
    VariantInit(&vurl);
    vurl.vt = VT_BSTR;
    vurl.bstrVal = SysAllocString(L"http://example.com/music/song.mp3");
    CHECK(disp_put_prop(wmp, L"URL", &vurl) == S_OK, "wmp.URL put");
    VariantClear(&vurl);

    hr = disp_get_prop(wmp, L"URL", &v);
    CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal &&
          wcscmp(v.bstrVal, L"http://example.com/music/song.mp3") == 0,
          "wmp.URL get hr=0x%08lx", (unsigned long)hr);
    VariantClear(&v);

    /* uiMode (put + get) & fullScreen (put + get) */
    VARIANT vmode;
    VariantInit(&vmode);
    vmode.vt = VT_BSTR;
    vmode.bstrVal = SysAllocString(L"mini");
    CHECK(disp_put_prop(wmp, L"uiMode", &vmode) == S_OK, "wmp.uiMode put");
    VariantClear(&vmode);
    hr = disp_get_prop(wmp, L"uiMode", &v);
    CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"mini") == 0, "wmp.uiMode get");
    VariantClear(&v);

    VARIANT vfs;
    VariantInit(&vfs);
    vfs.vt = VT_BOOL;
    vfs.boolVal = VARIANT_TRUE;
    CHECK(disp_put_prop(wmp, L"fullScreen", &vfs) == S_OK, "wmp.fullScreen put");
    hr = disp_get_prop(wmp, L"fullScreen", &v);
    CHECK(hr == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE, "wmp.fullScreen get");
    VariantClear(&v);

    /* settings sub-object via IDispatch (volume VT_I4, rate VT_R8, autoStart VT_BOOL) */
    hr = disp_get_prop(wmp, L"settings", &v);
    CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "wmp.settings get hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
        IDispatch *set = v.pdispVal;
        VARIANT arg, out;
        VariantInit(&arg); arg.vt = VT_I4; arg.lVal = 42;
        CHECK(disp_put_prop(set, L"volume", &arg) == S_OK, "settings.volume put");
        hr = disp_get_prop(set, L"volume", &out);
        CHECK(hr == S_OK && out.vt == VT_I4 && out.lVal == 42, "settings.volume get=%ld", (long)out.lVal);
        VariantClear(&out);

        VariantInit(&arg); arg.vt = VT_R8; arg.dblVal = 1.5;
        CHECK(disp_put_prop(set, L"rate", &arg) == S_OK, "settings.rate put");
        hr = disp_get_prop(set, L"rate", &out);
        CHECK(hr == S_OK && out.vt == VT_R8 && fabs(out.dblVal - 1.5) < 1e-9,
              "settings.rate get vt=%u val=%f", out.vt, out.dblVal);
        VariantClear(&out);

        VariantInit(&arg); arg.vt = VT_BOOL; arg.boolVal = VARIANT_FALSE;
        CHECK(disp_put_prop(set, L"autoStart", &arg) == S_OK, "settings.autoStart put");
        hr = disp_get_prop(set, L"autoStart", &out);
        CHECK(hr == S_OK && out.vt == VT_BOOL && out.boolVal == VARIANT_FALSE, "settings.autoStart get");
        VariantClear(&out);
    }
    VariantClear(&v);

    /* controls sub-object via IDispatch (currentPosition VT_R8, play/pause/stop) */
    hr = disp_get_prop(wmp, L"controls", &v);
    CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "wmp.controls get hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
        IDispatch *ctrl = v.pdispVal;
        VARIANT arg, out;
        VariantInit(&arg); arg.vt = VT_R8; arg.dblVal = 12.5;
        CHECK(disp_put_prop(ctrl, L"currentPosition", &arg) == S_OK, "controls.currentPosition put");
        hr = disp_get_prop(ctrl, L"currentPosition", &out);
        CHECK(hr == S_OK && out.vt == VT_R8 && fabs(out.dblVal - 12.5) < 1e-9,
              "controls.currentPosition get vt=%u val=%f", out.vt, out.dblVal);
        VariantClear(&out);

        CHECK(disp_call(ctrl, L"play", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "controls.play");
        CHECK(disp_call(ctrl, L"pause", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "controls.pause");
        CHECK(disp_call(ctrl, L"stop", DISPATCH_METHOD, NULL, 0, NULL) == S_OK, "controls.stop");
    }
    VariantClear(&v);

    /* newMedia + currentPlaylist (appendItem, count, item(0), media.name, media.duration VT_R8) */
    VARIANT nm_arg, vmedia, vpl;
    VariantInit(&nm_arg);
    nm_arg.vt = VT_BSTR;
    nm_arg.bstrVal = SysAllocString(L"http://example.com/dir/track01.mp3");
    hr = disp_call(wmp, L"newMedia", DISPATCH_METHOD, &nm_arg, 1, &vmedia);
    VariantClear(&nm_arg);
    CHECK(hr == S_OK && vmedia.vt == VT_DISPATCH && vmedia.pdispVal != NULL, "wmp.newMedia hr=0x%08lx", (unsigned long)hr);

    hr = disp_get_prop(wmp, L"currentPlaylist", &vpl);
    CHECK(hr == S_OK && vpl.vt == VT_DISPATCH && vpl.pdispVal != NULL, "wmp.currentPlaylist hr=0x%08lx", (unsigned long)hr);
    if (vmedia.vt == VT_DISPATCH && vmedia.pdispVal && vpl.vt == VT_DISPATCH && vpl.pdispVal) {
        IDispatch *pl = vpl.pdispVal;
        VARIANT cnt, idx, item, mname, mdur;
        hr = disp_get_prop(pl, L"count", &cnt);
        CHECK(hr == S_OK && cnt.vt == VT_I4 && cnt.lVal == 0, "playlist.count==0");
        VariantClear(&cnt);

        CHECK(disp_call(pl, L"appendItem", DISPATCH_METHOD, &vmedia, 1, NULL) == S_OK, "playlist.appendItem");
        hr = disp_get_prop(pl, L"count", &cnt);
        CHECK(hr == S_OK && cnt.vt == VT_I4 && cnt.lVal == 1, "playlist.count==1");
        VariantClear(&cnt);

        VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
        hr = disp_call(pl, L"item", DISPATCH_PROPERTYGET, &idx, 1, &item);
        CHECK(hr == S_OK && item.vt == VT_DISPATCH && item.pdispVal != NULL, "playlist.item(0) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && item.vt == VT_DISPATCH && item.pdispVal) {
            hr = disp_get_prop(item.pdispVal, L"name", &mname);
            CHECK(hr == S_OK && mname.vt == VT_BSTR && mname.bstrVal && wcscmp(mname.bstrVal, L"track01") == 0,
                  "media.name == track01");
            VariantClear(&mname);

            hr = disp_get_prop(item.pdispVal, L"duration", &mdur);
            CHECK(hr == S_OK && mdur.vt == VT_R8, "media.duration vt=%u (want VT_R8)", mdur.vt);
            VariantClear(&mdur);
        }
        VariantClear(&item);
    }
    VariantClear(&vpl);
    VariantClear(&vmedia);

    /* IWMPPlayer (WmpPlayer1TearOff) IDispatch works too */
    IDispatch *wmp1 = NULL;
    hr = IDispatch_QueryInterface(wmp, &T_IID_IWMPPlayer, (void **)&wmp1);
    CHECK(hr == S_OK && wmp1 != NULL, "QI IWMPPlayer hr=0x%08lx", (unsigned long)hr);
    if (wmp1) {
        hr = disp_get_prop(wmp1, L"URL", &v);
        CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal &&
              wcscmp(v.bstrVal, L"http://example.com/music/song.mp3") == 0,
              "IWMPPlayer.URL get hr=0x%08lx", (unsigned long)hr);
        VariantClear(&v);
        IDispatch_Release(wmp1);
    }

    IDispatch_Release(wmp);
    CoUninitialize();
}

int main(void)
{
    test_tl_mfsinks();
    test_logic3_wmp();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_TL_MFSINKS_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_TL_MFSINKS_1440 OK\n");
    return 0;
}
