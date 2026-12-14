/* Wave 994: Deep Audit #14 Part 2 regression test (DirectSound FX DMO & Capture P0/P1 Hardening):
 *   1. Re-entrant guest COM IMediaBuffer callbacks inside ProcessInput / ProcessOutput
 *      (calling GetInputStatus / Flush from GetBufferAndLength & SetLength: no deadlock, no UAF).
 *   2. DmoState::acceptable() rejects huge nSamplesPerSec (> DSBFREQUENCY_MAX / 32-bit wrap / 8 GB OOM)
 *      across Echo, Chorus, Flanger, Compressor, WavesReverb, and I3DL2Reverb; valid rates succeed.
 *   3. Shrinking a held IMediaBuffer below held_pos via SetLength() before ProcessOutput does NOT
 *      underflow or wedge the DMO in an infinite DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE loop.
 *   4. 3-channel EchoCore with lPanDelay=1 produces finite output (no uninitialized stack NaN feedback).
 *   5. CaptureBuffer::GetCurrentPosition / GetStatus bad-pointer fault safety (no lock leak or
 *      permanent capture-thread / destructor deadlock).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <dsound.h>
#include <dmo.h>
#include <uuids.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

DEFINE_GUID(W994_KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

static jmp_buf g_jmp;
static volatile int g_catch_av = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK veh_catch_av(PEXCEPTION_POINTERS ep)
{
    if (g_catch_av && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_catch_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DMO_MEDIA_TYPE make_mt(WAVEFORMATEX *w, WORD tag, DWORD rate, WORD bits, WORD ch)
{
    memset(w, 0, sizeof *w);
    w->wFormatTag = tag;
    w->nChannels = ch;
    w->nSamplesPerSec = rate;
    w->wBitsPerSample = bits;
    w->nBlockAlign = (WORD)(ch * bits / 8);
    w->nAvgBytesPerSec = rate * w->nBlockAlign;
    DMO_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = (tag == WAVE_FORMAT_IEEE_FLOAT) ? MEDIASUBTYPE_IEEE_FLOAT : MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = w->nBlockAlign;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof *w;
    mt.pbFormat = (BYTE *)w;
    return mt;
}

/* ---- Custom guest IMediaBuffer with optional re-entrant callback actions ---- */
enum ReenterAction {
    RE_NONE = 0,
    RE_GET_STATUS_IN_GETBUF,
    RE_FLUSH_IN_GETBUF,
    RE_GET_STATUS_AND_FLUSH_IN_SETLEN,
};

typedef struct TestMediaBuf {
    IMediaBuffer iface;
    LONG ref;
    BYTE *data;
    DWORD len;
    DWORD max_len;
    IMediaObject *dmo;
    int action;
    int triggered;
    HRESULT cb_hr;
    DWORD cb_flags;
    LONG ref_after_flush;
} TestMediaBuf;

static HRESULT WINAPI tmb_qi(IMediaBuffer *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMediaBuffer)) {
        IMediaBuffer_AddRef(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI tmb_addref(IMediaBuffer *iface)
{
    TestMediaBuf *b = (TestMediaBuf *)iface;
    return (ULONG)InterlockedIncrement(&b->ref);
}

static ULONG WINAPI tmb_release(IMediaBuffer *iface)
{
    TestMediaBuf *b = (TestMediaBuf *)iface;
    return (ULONG)InterlockedDecrement(&b->ref);
}

static HRESULT WINAPI tmb_setlen(IMediaBuffer *iface, DWORD len)
{
    TestMediaBuf *b = (TestMediaBuf *)iface;
    if (len > b->max_len) return E_INVALIDARG;
    b->len = len;
    if (b->dmo && b->action == RE_GET_STATUS_AND_FLUSH_IN_SETLEN && !b->triggered) {
        b->triggered = 1;
        b->cb_flags = 0xdeadbeef;
        b->cb_hr = IMediaObject_GetInputStatus(b->dmo, 0, &b->cb_flags);
        HRESULT fhr = IMediaObject_Flush(b->dmo);
        if (FAILED(fhr)) b->cb_hr = fhr;
    }
    return S_OK;
}

static HRESULT WINAPI tmb_getmax(IMediaBuffer *iface, DWORD *max)
{
    TestMediaBuf *b = (TestMediaBuf *)iface;
    if (!max) return E_POINTER;
    *max = b->max_len;
    return S_OK;
}

static HRESULT WINAPI tmb_getbuf(IMediaBuffer *iface, BYTE **buf, DWORD *len)
{
    TestMediaBuf *b = (TestMediaBuf *)iface;
    if (b->dmo && !b->triggered) {
        if (b->action == RE_GET_STATUS_IN_GETBUF) {
            b->triggered = 1;
            b->cb_flags = 0xdeadbeef;
            b->cb_hr = IMediaObject_GetInputStatus(b->dmo, 0, &b->cb_flags);
        } else if (b->action == RE_FLUSH_IN_GETBUF) {
            b->triggered = 1;
            b->cb_hr = IMediaObject_Flush(b->dmo);
            b->ref_after_flush = b->ref;
        }
    }
    if (buf) *buf = b->data;
    if (len) *len = b->len;
    return S_OK;
}

static IMediaBufferVtbl tmb_vtbl = {
    tmb_qi, tmb_addref, tmb_release, tmb_setlen, tmb_getmax, tmb_getbuf
};

static void tmb_init(TestMediaBuf *b, BYTE *data, DWORD len, DWORD max_len, IMediaObject *dmo, int action)
{
    memset(b, 0, sizeof *b);
    b->iface.lpVtbl = &tmb_vtbl;
    b->ref = 1;
    b->data = data;
    b->len = len;
    b->max_len = max_len;
    b->dmo = dmo;
    b->action = action;
}

/* ---- 1. Re-entrant guest COM IMediaBuffer callbacks in ProcessInput / ProcessOutput ---- */
static void test_reentrant_dmo(void)
{
    IMediaObject *mo = NULL;
    HRESULT hr = CoCreateInstance(&GUID_DSFX_STANDARD_GARGLE, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "CoCreateInstance(Gargle) hr=0x%08lx", (unsigned long)hr);
    if (!mo) return;

    WAVEFORMATEX w;
    DMO_MEDIA_TYPE mt = make_mt(&w, WAVE_FORMAT_PCM, 48000, 16, 1);
    CHECK(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK, "SetInputType");
    CHECK(IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "SetOutputType");

    BYTE in_bytes[256], out_bytes[256];
    memset(in_bytes, 0x20, sizeof in_bytes);
    memset(out_bytes, 0, sizeof out_bytes);

    /* 1a: GetInputStatus re-entered inside ProcessInput -> GetBufferAndLength */
    TestMediaBuf in_b, out_b;
    tmb_init(&in_b, in_bytes, sizeof in_bytes, sizeof in_bytes, mo, RE_GET_STATUS_IN_GETBUF);
    hr = IMediaObject_ProcessInput(mo, 0, &in_b.iface, 0, 0, 0);
    CHECK(hr == S_OK, "ProcessInput(re-enter GetInputStatus) hr=0x%08lx", (unsigned long)hr);
    CHECK(in_b.triggered == 1 && in_b.cb_hr == S_OK && in_b.cb_flags == DMO_INPUT_STATUSF_ACCEPT_DATA,
          "re-entrant GetInputStatus in ProcessInput trig=%d hr=0x%08lx flags=%lu",
          in_b.triggered, (unsigned long)in_b.cb_hr, (unsigned long)in_b.cb_flags);
    CHECK(in_b.ref == 2, "in_b held ref=%ld", in_b.ref);

    /* 1b: GetInputStatus re-entered inside ProcessOutput -> GetBufferAndLength,
     *     and GetInputStatus + Flush re-entered inside ProcessOutput -> SetLength */
    in_b.triggered = 0;
    in_b.cb_hr = E_FAIL;
    in_b.cb_flags = 0xdeadbeef;
    tmb_init(&out_b, out_bytes, 0, sizeof out_bytes, mo, RE_GET_STATUS_AND_FLUSH_IN_SETLEN);
    DMO_OUTPUT_DATA_BUFFER ob = { &out_b.iface, 0, 0, 0 };
    DWORD status = 0;
    hr = IMediaObject_ProcessOutput(mo, 0, 1, &ob, &status);
    CHECK(hr == S_OK, "ProcessOutput(re-enter GetInputStatus+SetLength) hr=0x%08lx", (unsigned long)hr);
    CHECK(in_b.triggered == 1 && in_b.cb_hr == S_OK && in_b.cb_flags == 0,
          "re-entrant GetInputStatus in ProcessOutput trig=%d hr=0x%08lx flags=%lu",
          in_b.triggered, (unsigned long)in_b.cb_hr, (unsigned long)in_b.cb_flags);
    CHECK(out_b.triggered == 1 && out_b.cb_hr == S_OK && out_b.cb_flags == DMO_INPUT_STATUSF_ACCEPT_DATA,
          "re-entrant SetLength trig=%d hr=0x%08lx flags=%lu",
          out_b.triggered, (unsigned long)out_b.cb_hr, (unsigned long)out_b.cb_flags);
    CHECK(in_b.ref == 1, "in_b released after ProcessOutput ref=%ld", in_b.ref);

    /* 1c: Flush re-entered inside ProcessInput -> GetBufferAndLength */
    tmb_init(&in_b, in_bytes, sizeof in_bytes, sizeof in_bytes, mo, RE_FLUSH_IN_GETBUF);
    hr = IMediaObject_ProcessInput(mo, 0, &in_b.iface, 0, 0, 0);
    CHECK(hr == S_OK && in_b.triggered == 1 && in_b.cb_hr == S_OK && in_b.ref == 2,
          "ProcessInput(re-enter Flush) hr=0x%08lx trig=%d cb_hr=0x%08lx ref=%ld",
          (unsigned long)hr, in_b.triggered, (unsigned long)in_b.cb_hr, in_b.ref);

    /* 1d: Flush re-entered inside ProcessOutput -> GetBufferAndLength (must not deadlock or UAF) */
    in_b.triggered = 0;
    in_b.cb_hr = E_FAIL;
    in_b.ref_after_flush = 0;
    tmb_init(&out_b, out_bytes, 0, sizeof out_bytes, mo, RE_NONE);
    ob.pBuffer = &out_b.iface;
    ob.dwStatus = 0;
    hr = IMediaObject_ProcessOutput(mo, 0, 1, &ob, &status);
    CHECK(hr == S_FALSE, "ProcessOutput after re-entrant Flush hr=0x%08lx (want S_FALSE)", (unsigned long)hr);
    CHECK(in_b.triggered == 1 && in_b.cb_hr == S_OK, "re-entrant Flush in ProcessOutput trig=%d cb_hr=0x%08lx",
          in_b.triggered, (unsigned long)in_b.cb_hr);
    CHECK(in_b.ref_after_flush >= 2, "in_b stayed pinned during Flush ref=%ld", in_b.ref_after_flush);
    CHECK(in_b.ref == 1, "in_b released once ProcessOutput returned ref=%ld", in_b.ref);

    DWORD flags = 0;
    CHECK(IMediaObject_GetInputStatus(mo, 0, &flags) == S_OK && flags == DMO_INPUT_STATUSF_ACCEPT_DATA,
          "DMO accepts data after re-entrant Flush flags=%lu", (unsigned long)flags);

    /* 1e: Bad pointer to GetInputStatus does not leak st->m */
    g_av_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_catch_av = 1;
        IMediaObject_GetInputStatus(mo, 0, (DWORD *)(uintptr_t)0x10);
        g_catch_av = 0;
        CHECK(0, "GetInputStatus(0x10) should have faulted");
    } else {
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetInputStatus(0x10) caught AV");
    }
    flags = 0;
    CHECK(IMediaObject_GetInputStatus(mo, 0, &flags) == S_OK && flags == DMO_INPUT_STATUSF_ACCEPT_DATA,
          "GetInputStatus still works after fault");

    IMediaObject_Release(mo);
}

/* ---- 2. Huge nSamplesPerSec rejection in SetInputType (no 32-bit overflow / 8 GB OOM) ---- */
static void test_huge_sample_rate(void)
{
    static const GUID *clsids[] = {
        &GUID_DSFX_STANDARD_ECHO,
        &GUID_DSFX_STANDARD_CHORUS,
        &GUID_DSFX_STANDARD_FLANGER,
        &GUID_DSFX_STANDARD_COMPRESSOR,
        &GUID_DSFX_WAVES_REVERB,
        &GUID_DSFX_STANDARD_I3DL2REVERB,
    };
    static const DWORD bad_rates[] = { 0, 200001u, 1000000u, 1000000000u, 0x40000001u, 0x80000001u, 0xFFFFFFFFu };

    for (size_t i = 0; i < sizeof clsids / sizeof clsids[0]; i++) {
        IMediaObject *mo = NULL;
        HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo);
        CHECK(hr == S_OK && mo != NULL, "CoCreateInstance FX[%u] hr=0x%08lx", (unsigned)i, (unsigned long)hr);
        if (!mo) continue;

        for (size_t j = 0; j < sizeof bad_rates / sizeof bad_rates[0]; j++) {
            WAVEFORMATEX w;
            DMO_MEDIA_TYPE mt = make_mt(&w, WAVE_FORMAT_PCM, bad_rates[j], 16, 2);
            hr = IMediaObject_SetInputType(mo, 0, &mt, 0);
            CHECK(hr == DMO_E_TYPE_NOT_ACCEPTED, "FX[%u] rate=%lu hr=0x%08lx (want DMO_E_TYPE_NOT_ACCEPTED)",
                  (unsigned)i, (unsigned long)bad_rates[j], (unsigned long)hr);
        }

        /* Max valid DirectSound frequency (200000 Hz) must succeed cleanly */
        WAVEFORMATEX w;
        DMO_MEDIA_TYPE mt = make_mt(&w, WAVE_FORMAT_PCM, DSBFREQUENCY_MAX, 16, 2);
        CHECK(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK, "FX[%u] rate=200000 accepted", (unsigned)i);
        CHECK(IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "FX[%u] out rate=200000 accepted", (unsigned)i);
        IMediaObject_Release(mo);
    }
}

/* ---- 3. Shrunk held IMediaBuffer in ProcessOutput does not wedge DMO ---- */
static void test_shrunk_held_buffer(void)
{
    IMediaObject *mo = NULL;
    HRESULT hr = CoCreateInstance(&GUID_DSFX_STANDARD_GARGLE, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "CoCreateInstance(Gargle) hr=0x%08lx", (unsigned long)hr);
    if (!mo) return;

    WAVEFORMATEX w;
    DMO_MEDIA_TYPE mt = make_mt(&w, WAVE_FORMAT_PCM, 48000, 16, 1);
    CHECK(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK, "SetInputType");
    CHECK(IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "SetOutputType");

    BYTE in_bytes[960], out_bytes[600];
    memset(in_bytes, 0x10, sizeof in_bytes);
    memset(out_bytes, 0, sizeof out_bytes);

    TestMediaBuf in_b, out_b;
    tmb_init(&in_b, in_bytes, 960, 960, NULL, RE_NONE);
    tmb_init(&out_b, out_bytes, 0, 600, NULL, RE_NONE);
    DMO_OUTPUT_DATA_BUFFER ob = { &out_b.iface, 0, 0, 0 };
    DWORD status = 0, flags = 0;

    CHECK(IMediaObject_ProcessInput(mo, 0, &in_b.iface, 0, 0, 0) == S_OK, "ProcessInput 960B");
    CHECK(IMediaObject_ProcessOutput(mo, 0, 1, &ob, &status) == S_OK, "ProcessOutput #1 600B");
    CHECK(out_b.len == 600 && (ob.dwStatus & DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE) && in_b.ref == 2,
          "after #1: out=%lu status=0x%lx ref=%ld", (unsigned long)out_b.len, (unsigned long)ob.dwStatus, in_b.ref);

    /* Shrink held input buffer below held_pos (100 < 600) */
    CHECK(IMediaBuffer_SetLength(&in_b.iface, 100) == S_OK, "shrink in_b to 100");
    out_b.len = 0;
    ob.dwStatus = 0;
    hr = IMediaObject_ProcessOutput(mo, 0, 1, &ob, &status);
    CHECK(hr == S_OK, "ProcessOutput #2 after shrink hr=0x%08lx", (unsigned long)hr);
    CHECK(!(ob.dwStatus & DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE), "no infinite INCOMPLETE status=0x%lx", (unsigned long)ob.dwStatus);
    CHECK(out_b.len == 0 && in_b.ref == 1, "held buffer released after shrink out=%lu ref=%ld", (unsigned long)out_b.len, in_b.ref);
    CHECK(IMediaObject_GetInputStatus(mo, 0, &flags) == S_OK && flags == DMO_INPUT_STATUSF_ACCEPT_DATA,
          "DMO accepts new input after shrink flags=%lu", (unsigned long)flags);

    /* Also verify shrinking to 0 with NULL data pointer cleanly releases */
    in_b.len = 960;
    CHECK(IMediaObject_ProcessInput(mo, 0, &in_b.iface, 0, 0, 0) == S_OK, "ProcessInput #2");
    out_b.len = 0;
    CHECK(IMediaObject_ProcessOutput(mo, 0, 1, &ob, &status) == S_OK && in_b.ref == 2, "ProcessOutput #3 partial");
    in_b.len = 0;
    in_b.data = NULL;
    out_b.len = 0;
    ob.dwStatus = 0;
    CHECK(IMediaObject_ProcessOutput(mo, 0, 1, &ob, &status) == S_OK, "ProcessOutput #4 after zero+NULL shrink");
    CHECK(!(ob.dwStatus & DMO_OUTPUT_DATA_BUFFERF_INCOMPLETE) && in_b.ref == 1,
          "zero+NULL shrink released status=0x%lx ref=%ld", (unsigned long)ob.dwStatus, in_b.ref);

    IMediaObject_Release(mo);
}

/* ---- 4. 3-channel EchoCore with lPanDelay=1 finite output (no uninitialized stack NaN) ---- */
static __attribute__((noinline)) void dirty_stack_with_nan(void)
{
    volatile uint32_t poison[256];
    for (int i = 0; i < 256; i++) poison[i] = 0x7FC00000u; /* quiet NaN */
    (void)poison[0];
}

static void test_3ch_echo_pandelay(void)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (!ds) return;
    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "SetCooperativeLevel");

    WAVEFORMATEXTENSIBLE wf;
    memset(&wf, 0, sizeof wf);
    wf.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    wf.Format.nChannels = 3;
    wf.Format.nSamplesPerSec = 48000;
    wf.Format.wBitsPerSample = 32;
    wf.Format.nBlockAlign = 3 * 4;
    wf.Format.nAvgBytesPerSec = 48000 * 12;
    wf.Format.cbSize = 22;
    wf.Samples.wValidBitsPerSample = 32;
    wf.dwChannelMask = 0x7; /* FL | FR | FC */
    wf.SubFormat = W994_KSDATAFORMAT_SUBTYPE_IEEE_FLOAT;

    DSBUFFERDESC bd;
    memset(&bd, 0, sizeof bd);
    bd.dwSize = sizeof bd;
    bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
    bd.dwBufferBytes = 48000 * 12 / 2; /* 500 ms (>= DSBSIZE_FX_MIN) */
    bd.lpwfxFormat = &wf.Format;

    IDirectSoundBuffer *b = NULL;
    IDirectSoundBuffer8 *b8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &b, NULL);
    CHECK(hr == DS_OK && b != NULL, "CreateSoundBuffer 3ch float hr=0x%08lx", (unsigned long)hr);
    if (b) {
        hr = IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8);
        IDirectSoundBuffer_Release(b);
    }
    if (!b8) { IDirectSound8_Release(ds); return; }

    DSEFFECTDESC fx;
    memset(&fx, 0, sizeof fx);
    fx.dwSize = sizeof fx;
    fx.guidDSFXClass = GUID_DSFX_STANDARD_ECHO;
    DWORD res = 0;
    hr = IDirectSoundBuffer8_SetFX(b8, 1, &fx, &res);
    CHECK(hr == DS_OK, "SetFX(Echo on 3ch) hr=0x%08lx", (unsigned long)hr);

    IDirectSoundFXEcho *echo = NULL;
    IMediaObjectInPlace *ip = NULL;
    CHECK(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_ECHO, 0, &IID_IDirectSoundFXEcho, (void **)&echo) == DS_OK && echo,
          "GetObjectInPath(IDirectSoundFXEcho)");
    CHECK(IDirectSoundBuffer8_GetObjectInPath(b8, &GUID_DSFX_STANDARD_ECHO, 0, &IID_IMediaObjectInPlace, (void **)&ip) == DS_OK && ip,
          "GetObjectInPath(IMediaObjectInPlace)");

    if (echo && ip) {
        DSFXEcho ep = { 100.0f, 100.0f, 1.0f, 1.0f, 1 /* lPanDelay */ };
        CHECK(IDirectSoundFXEcho_SetAllParameters(echo, &ep) == S_OK, "Echo SetAllParameters(lPanDelay=1)");

        float samples[256 * 3];
        int bad_samples = 0;
        for (int pass = 0; pass < 4; pass++) {
            for (int i = 0; i < 256; i++) {
                samples[i * 3 + 0] = 0.25f;
                samples[i * 3 + 1] = -0.25f;
                samples[i * 3 + 2] = 0.5f;
            }
            dirty_stack_with_nan();
            hr = IMediaObjectInPlace_Process(ip, sizeof samples, (BYTE *)samples, 0, 0);
            CHECK(hr == S_OK, "3ch Echo Process pass %d hr=0x%08lx", pass, (unsigned long)hr);
            for (int i = 0; i < 256 * 3; i++) {
                if (!isfinite(samples[i]) || fabsf(samples[i]) > 1e6f) {
                    bad_samples++;
                    break;
                }
            }
        }
        CHECK(bad_samples == 0, "3ch Echo lPanDelay=1 produced %d non-finite/corrupt pass(es)", bad_samples);
    }

    if (ip) IMediaObjectInPlace_Release(ip);
    if (echo) IDirectSoundFXEcho_Release(echo);
    IDirectSoundBuffer8_Release(b8);
    IDirectSound8_Release(ds);
}

/* ---- 5. CaptureBuffer::GetCurrentPosition & GetStatus bad-pointer fault safety ---- */
static void test_capture_lock_fault_safety(void)
{
    IDirectSoundCapture *dsc = NULL;
    HRESULT hr = DirectSoundCaptureCreate8(NULL, &dsc, NULL);
    if (hr == DSERR_NODRIVER || !dsc) {
        printf("wave_994: no capture endpoint (hr=0x%08lx), skipping live CaptureBuffer fault test\n", (unsigned long)hr);
        return;
    }

    WAVEFORMATEX w;
    memset(&w, 0, sizeof w);
    w.wFormatTag = WAVE_FORMAT_PCM;
    w.nChannels = 1;
    w.nSamplesPerSec = 48000;
    w.wBitsPerSample = 16;
    w.nBlockAlign = 2;
    w.nAvgBytesPerSec = 96000;

    DSCBUFFERDESC desc;
    memset(&desc, 0, sizeof desc);
    desc.dwSize = sizeof desc;
    desc.dwBufferBytes = 9600;
    desc.lpwfxFormat = &w;

    IDirectSoundCaptureBuffer *cb = NULL;
    hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &desc, &cb, NULL);
    CHECK(hr == DS_OK && cb != NULL, "CreateCaptureBuffer hr=0x%08lx", (unsigned long)hr);
    if (!cb) { IDirectSoundCapture_Release(dsc); return; }

    /* Fault in GetCurrentPosition with bad capture pointer */
    g_av_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_catch_av = 1;
        IDirectSoundCaptureBuffer_GetCurrentPosition(cb, (DWORD *)(uintptr_t)0x10, NULL);
        g_catch_av = 0;
        CHECK(0, "GetCurrentPosition(0x10, NULL) should have faulted");
    } else {
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetCurrentPosition(0x10, NULL) caught AV");
    }

    /* Fault in GetCurrentPosition with valid capture pointer + bad read pointer */
    DWORD cap_pos = 0xdeadbeef;
    g_av_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_catch_av = 1;
        IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap_pos, (DWORD *)(uintptr_t)0x10);
        g_catch_av = 0;
        CHECK(0, "GetCurrentPosition(&cap_pos, 0x10) should have faulted");
    } else {
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetCurrentPosition(&cap_pos, 0x10) caught AV");
    }

    /* Fault in GetStatus with bad status pointer */
    g_av_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_catch_av = 1;
        IDirectSoundCaptureBuffer_GetStatus(cb, (DWORD *)(uintptr_t)0x10);
        g_catch_av = 0;
        CHECK(0, "GetStatus(0x10) should have faulted");
    } else {
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "GetStatus(0x10) caught AV");
    }

    /* Post-fault liveness: Start, valid GetCurrentPosition/GetStatus, Stop, Release must NOT deadlock! */
    DWORD rd_pos = 0xdeadbeef, st = 0xdeadbeef;
    CHECK(IDirectSoundCaptureBuffer_Start(cb, DSCBSTART_LOOPING) == DS_OK, "Capture Start after faults");
    Sleep(30);
    CHECK(IDirectSoundCaptureBuffer_GetStatus(cb, &st) == DS_OK && (st & DSCBSTATUS_CAPTURING),
          "Capture GetStatus after faults st=0x%lx", (unsigned long)st);
    CHECK(IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap_pos, &rd_pos) == DS_OK,
          "Capture GetCurrentPosition after faults");
    CHECK(IDirectSoundCaptureBuffer_Stop(cb) == DS_OK, "Capture Stop after faults");
    IDirectSoundCaptureBuffer_Release(cb); /* joins capture thread — would deadlock forever if lock leaked */
    IDirectSoundCapture_Release(dsc);
    printf("wave_994: capture fault-safety verified\n");
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch_av);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_reentrant_dmo();
    test_huge_sample_rate();
    test_shrunk_held_buffer();
    test_3ch_echo_pandelay();
    test_capture_lock_fault_safety();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "WAVE_994 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_994 OK\n");
    return 0;
}
