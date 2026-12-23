/*
 * amstream (DirectShow multimedia streaming): class objects, IAMMultiMediaStream set-up, the stream and sample
 * argument checks, and the sample path end to end: OpenFile on a generated WAV (IAudioStreamSample::Update fills
 * IAudioData with the file's PCM, then MS_S_ENDOFSTREAM and the end-of-stream event) and on a generated
 * uncompressed AVI (IDirectDrawStreamSample::Update copies each frame, upright, into the sample's surface).
 * Regression: Update always returned MS_S_ENDOFSTREAM without data, the filter never ran its streams and the
 * end-of-stream event was never signalled.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <ddraw.h>
#include <amstream.h>
#include <dshow.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)
#define CHECK_HR(expr, want) do { HRESULT hr_ = (expr); CHECK(hr_ == (HRESULT)(want), "%s: hr %#lx, want %#lx", #expr, (unsigned long)hr_, (unsigned long)(want)); } while (0)

DEFINE_GUID(T_CLSID_Bogus, 0x12345678, 0x1234, 0x1234, 0x12, 0x34, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc);

static void write_file(const WCHAR *path, const void *data, DWORD size)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    CHECK(h != INVALID_HANDLE_VALUE, "create %ls: %lu", path, GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;
    CHECK(WriteFile(h, data, size, &done, NULL) && done == size, "write");
    CloseHandle(h);
}

static void put32(BYTE **p, DWORD v) { memcpy(*p, &v, 4); *p += 4; }
static void put16(BYTE **p, WORD v) { memcpy(*p, &v, 2); *p += 2; }
static void putcc(BYTE **p, const char *cc) { memcpy(*p, cc, 4); *p += 4; }

/* 11025 Hz mono 16-bit (IAudioMediaStream's default format) */
#define WAV_BYTES 4410
static BYTE g_pcm[WAV_BYTES];
static void make_wav(const WCHAR *path)
{
    static BYTE buf[44 + WAV_BYTES];
    BYTE *p = buf;
    for (int i = 0; i < WAV_BYTES; i++) g_pcm[i] = (BYTE)(i * 7 + i / 256);
    putcc(&p, "RIFF"); put32(&p, 36 + WAV_BYTES); putcc(&p, "WAVE");
    putcc(&p, "fmt "); put32(&p, 16);
    put16(&p, 1); put16(&p, 1); put32(&p, 11025); put32(&p, 22050); put16(&p, 2); put16(&p, 16);
    putcc(&p, "data"); put32(&p, WAV_BYTES);
    memcpy(p, g_pcm, WAV_BYTES);
    write_file(path, buf, sizeof buf);
}

/* 4x4 RGB32 bottom-up DIB frames at 10 fps; pixel (x, y) of frame f (y from the top) */
#define AVI_W 4
#define AVI_H 4
#define AVI_FRAMES 2
static DWORD avi_pixel(int f, int x, int y) { return (DWORD)((f + 1) << 16 | (y + 1) << 8 | (x + 1) << 4); }
static void make_avi(const WCHAR *path)
{
    static BYTE buf[4096];
    const DWORD frame = AVI_W * AVI_H * 4;
    BYTE *p = buf, *riff_size, *hdrl_size, *strl_size, *movi_size, *movi_start;
    putcc(&p, "RIFF"); riff_size = p; put32(&p, 0); putcc(&p, "AVI ");
    putcc(&p, "LIST"); hdrl_size = p; put32(&p, 0); putcc(&p, "hdrl");
    putcc(&p, "avih"); put32(&p, 56);
    put32(&p, 100000); put32(&p, frame * 10); put32(&p, 0); put32(&p, 0x10 /* AVIF_HASINDEX */);
    put32(&p, AVI_FRAMES); put32(&p, 0); put32(&p, 1); put32(&p, frame);
    put32(&p, AVI_W); put32(&p, AVI_H); put32(&p, 0); put32(&p, 0); put32(&p, 0); put32(&p, 0);
    putcc(&p, "LIST"); strl_size = p; put32(&p, 0); putcc(&p, "strl");
    putcc(&p, "strh"); put32(&p, 56);
    putcc(&p, "vids"); put32(&p, 0); put32(&p, 0); put16(&p, 0); put16(&p, 0); put32(&p, 0);
    put32(&p, 1); put32(&p, 10); put32(&p, 0); put32(&p, AVI_FRAMES); put32(&p, frame); put32(&p, 0xFFFFFFFF); put32(&p, 0);
    put16(&p, 0); put16(&p, 0); put16(&p, AVI_W); put16(&p, AVI_H);
    putcc(&p, "strf"); put32(&p, 40);
    put32(&p, 40); put32(&p, AVI_W); put32(&p, AVI_H); put16(&p, 1); put16(&p, 32); put32(&p, 0 /* BI_RGB */);
    put32(&p, frame); put32(&p, 0); put32(&p, 0); put32(&p, 0); put32(&p, 0);
    { DWORD n = (DWORD)(p - strl_size - 4); memcpy(strl_size, &n, 4); }
    { DWORD n = (DWORD)(p - hdrl_size - 4); memcpy(hdrl_size, &n, 4); }
    putcc(&p, "LIST"); movi_size = p; put32(&p, 0); movi_start = p; putcc(&p, "movi");
    DWORD offs[AVI_FRAMES];
    for (int f = 0; f < AVI_FRAMES; f++) {
        offs[f] = (DWORD)(p - movi_start);
        putcc(&p, "00db"); put32(&p, frame);
        for (int row = 0; row < AVI_H; row++)   /* bottom-up: the last image row first */
            for (int x = 0; x < AVI_W; x++) put32(&p, avi_pixel(f, x, AVI_H - 1 - row));
    }
    { DWORD n = (DWORD)(p - movi_size - 4); memcpy(movi_size, &n, 4); }
    putcc(&p, "idx1"); put32(&p, 16 * AVI_FRAMES);
    for (int f = 0; f < AVI_FRAMES; f++) { putcc(&p, "00db"); put32(&p, 0x10 /* AVIIF_KEYFRAME */); put32(&p, offs[f]); put32(&p, frame); }
    { DWORD n = (DWORD)(p - riff_size - 4); memcpy(riff_size, &n, 4); }
    write_file(path, buf, (DWORD)(p - buf));
}

static void test_class_objects(void)
{
    static const GUID *clsids[] = { &CLSID_AMMultiMediaStream, &CLSID_AMDirectDrawStream, &CLSID_AMAudioStream,
                                    &CLSID_AMAudioData, &CLSID_MediaStreamFilter };
    for (unsigned i = 0; i < sizeof clsids / sizeof *clsids; i++) {
        IUnknown *u = NULL;
        CHECK_HR(CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u), S_OK);
        if (u) IUnknown_Release(u);
    }
    HMODULE mod = LoadLibraryW(L"amstream.dll");
    CHECK(mod != NULL, "LoadLibrary amstream: %lu", GetLastError());
    if (!mod) return;
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(mod, "DllGetClassObject");
    HRESULT (WINAPI *can_unload)(void) = (void *)GetProcAddress(mod, "DllCanUnloadNow");
    CHECK(gco && can_unload, "exports");
    if (gco) {
        IClassFactory *cf = NULL;
        void *obj = (void *)1;
        CHECK_HR(gco(&T_CLSID_Bogus, &IID_IClassFactory, &obj), CLASS_E_CLASSNOTAVAILABLE);
        CHECK(obj == NULL, "out not cleared");
        CHECK_HR(gco(&CLSID_AMMultiMediaStream, &IID_IClassFactory, (void **)&cf), S_OK);
        if (cf) {
            IAMMultiMediaStream *mm = NULL;
            CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
            if (mm) IAMMultiMediaStream_Release(mm);
            IClassFactory_Release(cf);
        }
    }
    if (can_unload) {
        HRESULT hr = can_unload();
        CHECK(hr == S_OK || hr == S_FALSE, "DllCanUnloadNow %#lx", (unsigned long)hr);
    }
    FreeLibrary(mod);
}

static void test_audio_data(void)
{
    IAudioData *ad = NULL;
    DWORD len = 7, actual = 7;
    BYTE *ptr = (BYTE *)1;
    WAVEFORMATEX wf;
    CHECK_HR(CoCreateInstance(&CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioData, (void **)&ad), S_OK);
    if (!ad) return;
    CHECK_HR(IAudioData_GetInfo(ad, &len, &ptr, &actual), MS_E_NOTINIT);
    CHECK_HR(IAudioData_SetBuffer(ad, 0, NULL, 0), E_INVALIDARG);
    CHECK_HR(IAudioData_SetBuffer(ad, 100, NULL, 1), E_INVALIDARG);
    CHECK_HR(IAudioData_SetBuffer(ad, 100, NULL, 0), S_OK);
    CHECK_HR(IAudioData_GetInfo(ad, &len, &ptr, &actual), S_OK);
    CHECK(len == 100 && ptr && actual == 0, "GetInfo %lu %p %lu", len, ptr, actual);
    CHECK_HR(IAudioData_SetActual(ad, 101), E_INVALIDARG);
    CHECK_HR(IAudioData_SetActual(ad, 50), S_OK);
    CHECK_HR(IAudioData_GetInfo(ad, NULL, NULL, &actual), S_OK);
    CHECK(actual == 50, "actual %lu", actual);
    BYTE mine[64];
    CHECK_HR(IAudioData_SetBuffer(ad, sizeof mine, mine, 0), S_OK);
    CHECK_HR(IAudioData_GetInfo(ad, &len, &ptr, &actual), S_OK);
    CHECK(len == sizeof mine && ptr == mine && actual == 0, "caller buffer");
    CHECK_HR(IAudioData_GetFormat(ad, NULL), E_POINTER);
    CHECK_HR(IAudioData_GetFormat(ad, &wf), S_OK);
    CHECK(wf.wFormatTag == WAVE_FORMAT_PCM && wf.nSamplesPerSec == 11025 && wf.wBitsPerSample == 16 && wf.nChannels == 1,
          "default format");
    CHECK_HR(IAudioData_SetFormat(ad, NULL), E_POINTER);
    wf.wFormatTag = 3;
    CHECK_HR(IAudioData_SetFormat(ad, &wf), E_INVALIDARG);
    IAudioData_Release(ad);
}

static IAMMultiMediaStream *new_mmstream(void)
{
    IAMMultiMediaStream *mm = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
    if (mm) CHECK_HR(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL), S_OK);
    return mm;
}

static void test_setup(void)
{
    IAMMultiMediaStream *mm = new_mmstream();
    IMediaStream *vs = NULL, *as = NULL, *got = NULL;
    IGraphBuilder *graph = NULL;
    STREAM_STATE state = 5;
    STREAM_TYPE type = 5;
    DWORD flags = 5;
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_Initialize(mm, 7, 0, NULL), E_INVALIDARG);
    CHECK_HR(IAMMultiMediaStream_GetInformation(mm, &flags, &type), S_OK);
    CHECK(type == STREAMTYPE_READ, "type %d", type);
    CHECK_HR(IAMMultiMediaStream_GetMediaStream(mm, &MSPID_PrimaryVideo, &got), MS_E_NOSTREAM);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, NULL, 0, NULL), E_POINTER);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, AMMSF_ADDDEFAULTRENDERER, &vs), E_INVALIDARG);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, AMMSF_ADDDEFAULTRENDERER, NULL), MS_E_PURPOSEID);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &vs), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, NULL), MS_E_PURPOSEID);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryAudio, 0, &as), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetMediaStream(mm, &MSPID_PrimaryVideo, &got), S_OK);
    CHECK(got == vs, "GetMediaStream: another object");
    if (got) IMediaStream_Release(got);
    CHECK_HR(IAMMultiMediaStream_GetMediaStream(mm, &T_CLSID_Bogus, &got), MS_E_NOSTREAM);
    got = NULL;
    CHECK_HR(IAMMultiMediaStream_EnumMediaStreams(mm, 0, &got), S_OK);
    if (got) IMediaStream_Release(got);
    got = NULL;
    CHECK_HR(IAMMultiMediaStream_EnumMediaStreams(mm, 1, &got), S_OK);
    if (got) IMediaStream_Release(got);
    CHECK_HR(IAMMultiMediaStream_EnumMediaStreams(mm, 2, &got), S_FALSE);
    CHECK_HR(IAMMultiMediaStream_GetFilterGraph(mm, &graph), S_OK);
    CHECK(graph != NULL, "no graph");
    if (graph) IGraphBuilder_Release(graph);
    CHECK_HR(IAMMultiMediaStream_GetState(mm, &state), S_OK);
    CHECK(state == STREAMSTATE_STOP, "state %d", state);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, 7), E_INVALIDARG);
    CHECK_HR(IAMMultiMediaStream_OpenFile(mm, NULL, 0), E_POINTER);

    /* DirectDraw stream: unconnected */
    IDirectDrawMediaStream *dds = NULL;
    IDirectDrawStreamSample *dsample = NULL;
    DDSURFACEDESC desc;
    CHECK_HR(IMediaStream_QueryInterface(vs, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    if (dds) {
        memset(&desc, 0, sizeof desc);
        desc.dwSize = sizeof desc;
        CHECK_HR(IDirectDrawMediaStream_GetFormat(dds, &desc, NULL, NULL, NULL), MS_E_NOSTREAM);
        CHECK_HR(IDirectDrawMediaStream_SetFormat(dds, NULL, NULL), E_POINTER);
        RECT rc = { 0, 0, 4, 4 };
        CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, &rc, 0, &dsample), E_INVALIDARG);
        CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, NULL), E_POINTER);
        CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &dsample), S_OK);
    }
    /* audio stream */
    IAudioMediaStream *ams = NULL;
    IAudioStreamSample *asample = NULL;
    IAudioData *ad = NULL;
    WAVEFORMATEX wf;
    CHECK_HR(IMediaStream_QueryInterface(as, &IID_IAudioMediaStream, (void **)&ams), S_OK);
    if (ams) {
        CHECK_HR(IAudioMediaStream_GetFormat(ams, NULL), E_POINTER);
        CHECK_HR(IAudioMediaStream_GetFormat(ams, &wf), MS_E_NOSTREAM);
        memset(&wf, 0, sizeof wf);
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 1;
        wf.nSamplesPerSec = 11025;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 2;
        wf.nAvgBytesPerSec = 22050;
        CHECK_HR(IAudioMediaStream_SetFormat(ams, NULL), E_POINTER);
        CHECK_HR(IAudioMediaStream_SetFormat(ams, &wf), S_OK);
        CHECK_HR(CoCreateInstance(&CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioData, (void **)&ad), S_OK);
        CHECK_HR(IAudioMediaStream_CreateSample(ams, ad, 0, NULL), E_POINTER);
        CHECK_HR(IAudioMediaStream_CreateSample(ams, ad, 0, &asample), S_OK);
    }
    /* Update: stopped, then running without a connection (the end of the stream) */
    if (dsample) {
        CHECK_HR(IDirectDrawStreamSample_Update(dsample, 0, NULL, NULL, 0), MS_E_NOTRUNNING);
        CHECK_HR(IDirectDrawStreamSample_Update(dsample, 0, (HANDLE)1, (PAPCFUNC)1, 0), E_INVALIDARG);
    }
    if (asample) {
        CHECK_HR(IAudioStreamSample_Update(asample, 0, NULL, NULL, 0), MS_E_NOTINIT);   /* no buffer yet */
        CHECK_HR(IAudioData_SetBuffer(ad, 100, NULL, 0), S_OK);
        CHECK_HR(IAudioStreamSample_Update(asample, 0, NULL, NULL, 0), MS_E_NOTRUNNING);
    }
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetState(mm, &state), S_OK);
    CHECK(state == STREAMSTATE_RUN, "state %d", state);
    if (dsample) {
        CHECK_HR(IDirectDrawStreamSample_Update(dsample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
        CHECK_HR(IDirectDrawStreamSample_CompletionStatus(dsample, 0, 0), MS_S_ENDOFSTREAM);
    }
    if (asample) CHECK_HR(IAudioStreamSample_Update(asample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);

    if (asample) IAudioStreamSample_Release(asample);
    if (ad) IAudioData_Release(ad);
    if (ams) IAudioMediaStream_Release(ams);
    if (dsample) IDirectDrawStreamSample_Release(dsample);
    if (dds) IDirectDrawMediaStream_Release(dds);
    IMediaStream_Release(as);
    IMediaStream_Release(vs);
    IAMMultiMediaStream_Release(mm);
}

static void test_wav(const WCHAR *path)
{
    IAMMultiMediaStream *mm = new_mmstream();
    IMediaStream *ms = NULL;
    IAudioMediaStream *ams = NULL;
    IAudioData *ad = NULL;
    IAudioStreamSample *sample = NULL;
    HANDLE eos = NULL;
    STREAM_TIME duration = 0;
    static BYTE got[WAV_BYTES + 1000];
    DWORD total = 0;
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryAudio, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IAudioMediaStream, (void **)&ams), S_OK);
    CHECK_HR(IAMMultiMediaStream_OpenFile(mm, path, 0), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetDuration(mm, &duration), S_OK);
    CHECK(duration >= 1900000 && duration <= 2100000, "duration %lld", (long long)duration);   /* 0.2 s */
    CHECK_HR(IAMMultiMediaStream_GetEndOfStreamEventHandle(mm, NULL), E_POINTER);
    CHECK_HR(IAMMultiMediaStream_GetEndOfStreamEventHandle(mm, &eos), S_OK);
    CHECK(eos != NULL, "no end-of-stream event");
    CHECK_HR(CoCreateInstance(&CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioData, (void **)&ad), S_OK);
    if (!ams || !ad) goto out;
    CHECK_HR(IAudioData_SetBuffer(ad, 1000, NULL, 0), S_OK);
    CHECK_HR(IAudioMediaStream_CreateSample(ams, ad, 0, &sample), S_OK);
    if (!sample) goto out;
    if (eos) CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "end of stream before running");
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    for (int i = 0; i < 20; i++) {
        HRESULT hr = IAudioStreamSample_Update(sample, 0, NULL, NULL, 0);
        if (hr == MS_S_ENDOFSTREAM) break;
        CHECK(hr == S_OK, "Update %d: %#lx", i, (unsigned long)hr);
        if (hr != S_OK) break;
        DWORD len = 0, actual = 0;
        BYTE *ptr = NULL;
        CHECK_HR(IAudioData_GetInfo(ad, &len, &ptr, &actual), S_OK);
        CHECK(actual > 0 && actual <= len && total + actual <= sizeof got, "actual %lu", actual);
        if (actual > len || total + actual > sizeof got) break;
        memcpy(got + total, ptr, actual);
        total += actual;
        STREAM_TIME st = -1, en = -1;
        CHECK_HR(IAudioStreamSample_GetSampleTimes(sample, &st, &en, NULL), S_OK);
        CHECK(en > st && st >= 0, "sample times %lld %lld", (long long)st, (long long)en);
    }
    CHECK(total == WAV_BYTES && !memcmp(got, g_pcm, WAV_BYTES), "PCM: %lu bytes, want %u", total, WAV_BYTES);
    CHECK_HR(IAudioStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    if (eos) CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "end-of-stream event not signalled");
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 0) == WAIT_OBJECT_0, "stop reset the end-of-stream event");
    CHECK_HR(IAMMultiMediaStream_Seek(mm, 0), S_OK);
out:
    if (sample) IAudioStreamSample_Release(sample);
    if (ad) IAudioData_Release(ad);
    if (ams) IAudioMediaStream_Release(ams);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
}

static void test_avi(const WCHAR *path)
{
    IAMMultiMediaStream *mm = new_mmstream();
    IMediaStream *ms = NULL;
    IDirectDrawMediaStream *dds = NULL;
    IDirectDrawStreamSample *sample = NULL;
    IDirectDrawSurface *surf = NULL;
    RECT rc;
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    CHECK_HR(IAMMultiMediaStream_OpenFile(mm, path, 0), S_OK);
    if (!dds) goto out;
    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &sample), S_OK);
    if (!sample) goto out;
    CHECK_HR(IDirectDrawStreamSample_GetSurface(sample, &surf, &rc), S_OK);
    CHECK(rc.right - rc.left == AVI_W && rc.bottom - rc.top == AVI_H, "sample rect %ldx%ld", rc.right - rc.left, rc.bottom - rc.top);
    if (!surf) goto out;
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    for (int f = 0; f < AVI_FRAMES; f++) {
        CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), S_OK);
        DDSURFACEDESC d;
        memset(&d, 0, sizeof d);
        d.dwSize = sizeof d;
        HRESULT hr = IDirectDrawSurface_Lock(surf, NULL, &d, DDLOCK_WAIT, NULL);
        CHECK(hr == S_OK, "Lock %#lx", (unsigned long)hr);
        if (hr != S_OK) break;
        int bad = 0;
        for (int y = 0; y < AVI_H; y++)
            for (int x = 0; x < AVI_W; x++) {
                DWORD px;
                memcpy(&px, (BYTE *)d.lpSurface + y * d.lPitch + x * 4, 4);
                if ((px & 0xFFFFFF) != avi_pixel(f, x, y)) bad++;
            }
        IDirectDrawSurface_Unlock(surf, d.lpSurface);
        CHECK(!bad, "frame %d: %d pixels differ (rows upside down or not copied)", f, bad);
    }
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    /* async update with an event after the end: completes at once */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
out:
    if (surf) IDirectDrawSurface_Release(surf);
    if (sample) IDirectDrawStreamSample_Release(sample);
    if (dds) IDirectDrawMediaStream_Release(dds);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
}

/* the stream pin driven by this thread: a peer the stream only stores, samples handed straight to Receive */
static ULONG WINAPI fake_seek_ref(IMediaSeeking *t) { (void)t; return 1; }
static HRESULT WINAPI fake_seek_duration(IMediaSeeking *t, LONGLONG *d) { (void)t; *d = 10000000; return S_OK; }
static HRESULT WINAPI fake_seek_qi(IMediaSeeking *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI fake_seek_format(IMediaSeeking *t, const GUID *f) { (void)t; return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI fake_seek_set_format(IMediaSeeking *t, const GUID *f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI fake_seek_caps(IMediaSeeking *t, DWORD *c) { (void)t; *c = 0; return S_OK; }
static HRESULT WINAPI fake_seek_position(IMediaSeeking *t, LONGLONG *p) { (void)t; *p = 0; return S_OK; }
static HRESULT WINAPI fake_seek_positions(IMediaSeeking *t, LONGLONG *c, DWORD cf, LONGLONG *s, DWORD sf) { (void)t; (void)c; (void)cf; (void)s; (void)sf; return S_OK; }
static HRESULT WINAPI fake_seek_get_rate(IMediaSeeking *t, double *r) { (void)t; *r = 1; return S_OK; }
static HRESULT WINAPI fake_seek_preroll(IMediaSeeking *t, LONGLONG *p) { (void)t; *p = 0; return S_OK; }
static HRESULT WINAPI fake_seek_check_caps(IMediaSeeking *t, DWORD *c) { (void)t; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_preferred(IMediaSeeking *t, GUID *f) { (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_convert(IMediaSeeking *t, LONGLONG *to, const GUID *tf, LONGLONG from, const GUID *ff) { (void)t; (void)to; (void)tf; (void)from; (void)ff; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_get_positions(IMediaSeeking *t, LONGLONG *c, LONGLONG *s) { (void)t; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_set_rate(IMediaSeeking *t, double r) { (void)t; (void)r; return E_NOTIMPL; }
static IMediaSeekingVtbl fake_seek_vtbl = { .QueryInterface = fake_seek_qi, .AddRef = fake_seek_ref, .Release = fake_seek_ref,
                                            .GetCapabilities = fake_seek_caps, .IsFormatSupported = fake_seek_format,
                                            .IsUsingTimeFormat = fake_seek_format, .SetTimeFormat = fake_seek_set_format,
                                            .GetDuration = fake_seek_duration, .GetStopPosition = fake_seek_duration,
                                            .GetCurrentPosition = fake_seek_position, .SetPositions = fake_seek_positions,
                                            .GetRate = fake_seek_get_rate, .GetPreroll = fake_seek_preroll,
                                            .CheckCapabilities = fake_seek_check_caps, .QueryPreferredFormat = fake_seek_preferred,
                                            .ConvertTimeFormat = fake_seek_convert, .GetPositions = fake_seek_get_positions,
                                            .GetAvailable = fake_seek_get_positions, .SetRate = fake_seek_set_rate };
static IMediaSeeking fake_seek = { &fake_seek_vtbl };
static HRESULT WINAPI fake_pin_qi(IPin *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = t; return S_OK; }
    if (IsEqualIID(iid, &IID_IMediaSeeking)) { *out = &fake_seek; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_pin_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI fake_pin_disconnect(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI fake_pin_query_accept(IPin *t, const AM_MEDIA_TYPE *mt) { (void)t; (void)mt; return S_OK; }
static HRESULT WINAPI fake_pin_connect(IPin *t, IPin *p, const AM_MEDIA_TYPE *mt) { (void)t; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_connected(IPin *t, IPin **p) { (void)t; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fake_pin_type(IPin *t, AM_MEDIA_TYPE *mt) { (void)t; memset(mt, 0, sizeof *mt); return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fake_pin_info(IPin *t, PIN_INFO *i) { (void)t; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI fake_pin_direction(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI fake_pin_id(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_types(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_inside(IPin *t, IPin **p, ULONG *n) { (void)t; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_event(IPin *t) { (void)t; return E_UNEXPECTED; }
static HRESULT WINAPI fake_pin_segment(IPin *t, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)t; (void)s; (void)e; (void)r; return E_UNEXPECTED; }
static IPinVtbl fake_pin_vtbl = { .QueryInterface = fake_pin_qi, .AddRef = fake_pin_ref, .Release = fake_pin_ref,
                                  .Disconnect = fake_pin_disconnect, .QueryAccept = fake_pin_query_accept, .Connect = fake_pin_connect,
                                  .ReceiveConnection = fake_pin_connect, .ConnectedTo = fake_pin_connected, .ConnectionMediaType = fake_pin_type,
                                  .QueryPinInfo = fake_pin_info, .QueryDirection = fake_pin_direction, .QueryId = fake_pin_id,
                                  .EnumMediaTypes = fake_pin_types, .QueryInternalConnections = fake_pin_inside, .EndOfStream = fake_pin_event,
                                  .BeginFlush = fake_pin_event, .EndFlush = fake_pin_event, .NewSegment = fake_pin_segment };
static IPin fake_pin = { &fake_pin_vtbl };

static void test_async(void)
{
    IAMMultiMediaStream *mm = new_mmstream();
    IMediaStream *ms = NULL;
    IDirectDrawMediaStream *dds = NULL;
    IDirectDrawStreamSample *sample = NULL;
    IPin *pin = NULL;
    IMemInputPin *mem = NULL;
    IMemAllocator *alloc = NULL;
    IMediaSample *media = NULL;
    IMediaStreamFilter *filter = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), eos = NULL;
    VIDEOINFOHEADER vih;
    AM_MEDIA_TYPE mt;
    ALLOCATOR_PROPERTIES req = { 1, AVI_W * AVI_H * 4, 1, 0 }, got;
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IPin, (void **)&pin), S_OK);
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IMemInputPin, (void **)&mem), S_OK);
    if (!dds || !pin || !mem) goto out;
    memset(&vih, 0, sizeof vih);
    vih.bmiHeader.biSize = sizeof vih.bmiHeader;
    vih.bmiHeader.biWidth = AVI_W;
    vih.bmiHeader.biHeight = AVI_H;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.formattype = FORMAT_VideoInfo;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = req.cbBuffer;
    mt.cbFormat = sizeof vih;
    mt.pbFormat = (BYTE *)&vih;
    CHECK_HR(IPin_ReceiveConnection(pin, &fake_pin, &mt), S_OK);
    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &sample), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
    if (!sample || !alloc || !ev) goto out;
    CHECK_HR(IMemAllocator_SetProperties(alloc, &req, &got), S_OK);
    CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
    CHECK_HR(IMemAllocator_GetBuffer(alloc, &media, NULL, NULL, 0), S_OK);
    if (!media) goto out;
    CHECK_HR(IMediaSample_SetActualDataLength(media, req.cbBuffer), S_OK);

    /* a stopped stream takes samples and drops them (Wine's amstream.c:6349, which passes on 26100) */
    CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);

    /* an event makes the update asynchronous; it is set when a frame lands */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, ev, NULL, 0), MS_S_PENDING);
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC, NULL, NULL, 0), MS_E_BUSY);
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_E_BUSY);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, COMPSTAT_WAIT, 0), MS_S_PENDING);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "event set before a frame");
    CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "event not set at completion");
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), S_OK);

    /* abort */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC, NULL, NULL, 0), MS_S_PENDING);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, COMPSTAT_ABORT, 0), MS_S_NOUPDATE);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), MS_S_NOUPDATE);

    /* continuous: stays queued frame after frame, without the event, until COMPSTAT_WAIT ends it */
    CHECK_HR(IDirectDrawStreamSample_Update(sample, SSUPDATE_ASYNC | SSUPDATE_CONTINUOUS, ev, NULL, 0), MS_S_PENDING);
    for (int i = 0; i < 2; i++) {
        HRESULT hr = IDirectDrawStreamSample_CompletionStatus(sample, 0, 0);
        CHECK(hr == MS_S_PENDING, "continuous frame %d: %#lx", i, (unsigned long)hr);
        if (hr != MS_S_PENDING) goto out;   /* Receive would wait for an update forever */
        CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    }
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "continuous update set the event per frame");
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, COMPSTAT_WAIT, 0), MS_S_PENDING);
    CHECK_HR(IMemInputPin_Receive(mem, media), S_OK);
    CHECK_HR(IDirectDrawStreamSample_CompletionStatus(sample, 0, 0), S_OK);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "event not set when continuous mode ended");

    /* an end of stream that reaches the stopped stream before its source stops does not end the next run */
    CHECK_HR(IAMMultiMediaStream_GetEndOfStreamEventHandle(mm, &eos), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    IPin_EndOfStream(pin);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "an old end of stream completed the new run");
    /* the event does not come without SupportSeeking (Windows 11 26100, run 17 part R, q1440.eos.event.*.no_SupportSeeking.*) */
    CHECK_HR(IPin_EndOfStream(pin), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 200) == WAIT_TIMEOUT, "end-of-stream event without SupportSeeking");
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    /* it comes after a successful SupportSeeking (Wine's amstream.c:7896 to 7945, which pass on 26100) */
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetFilter(mm, &filter), S_OK);
    if (filter) CHECK_HR(IMediaStreamFilter_SupportSeeking(filter, TRUE), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "an old end of stream completed the third run");
    CHECK_HR(IPin_EndOfStream(pin), S_OK);
    if (eos) CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "end-of-stream event not signalled");
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
out:
    if (filter) IMediaStreamFilter_Release(filter);
    if (media) IMediaSample_Release(media);
    if (alloc) { IMemAllocator_Decommit(alloc); IMemAllocator_Release(alloc); }
    if (sample) IDirectDrawStreamSample_Release(sample);
    if (mem) IMemInputPin_Release(mem);
    if (pin) IPin_Release(pin);
    if (dds) IDirectDrawMediaStream_Release(dds);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
    if (ev) CloseHandle(ev);
}

/* A stream of the program that takes an interface of the object it leaves and gives it back, while the last Release of
 * that object is what makes it leave (bug: the multimedia stream and its filter were deleted twice). */
typedef struct { IAMMediaStream s; IUnknown *mm, *filter; int left_mm, left_filter; } OwnStream;
static void own_join(IUnknown **at, void *obj, int *left)
{
    IUnknown *was = *at, *u = NULL;
    *at = obj;
    if (obj) return;
    ++*left;
    if (was && IUnknown_QueryInterface(was, &IID_IUnknown, (void **)&u) == S_OK) IUnknown_Release(u);
}
static HRESULT WINAPI own_qi(IAMMediaStream *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaStream) || IsEqualIID(iid, &IID_IAMMediaStream)) { *out = t; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI own_ref(IAMMediaStream *t) { (void)t; return 1; }
static HRESULT WINAPI own_mm(IAMMediaStream *t, IMultiMediaStream **mm) { (void)t; *mm = NULL; return E_NOTIMPL; }
static HRESULT WINAPI own_information(IAMMediaStream *t, MSPID *id, STREAM_TYPE *type) { (void)t; if (id) *id = T_CLSID_Bogus; if (type) *type = STREAMTYPE_READ; return S_OK; }
static HRESULT WINAPI own_same(IAMMediaStream *t, IMediaStream *s, DWORD f) { (void)t; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI own_sample(IAMMediaStream *t, DWORD f, IStreamSample **s) { (void)t; (void)f; *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI own_shared(IAMMediaStream *t, IStreamSample *e, DWORD f, IStreamSample **s) { (void)t; (void)e; (void)f; *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI own_end(IAMMediaStream *t, DWORD f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI own_init(IAMMediaStream *t, IUnknown *o, DWORD f, REFMSPID id, const STREAM_TYPE type) { (void)t; (void)o; (void)f; (void)id; (void)type; return S_OK; }
static HRESULT WINAPI own_state(IAMMediaStream *t, FILTER_STATE s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI own_join_mm(IAMMediaStream *t, IAMMultiMediaStream *mm) { OwnStream *s = (OwnStream *)t; own_join(&s->mm, mm, &s->left_mm); return S_OK; }
static HRESULT WINAPI own_join_filter(IAMMediaStream *t, IMediaStreamFilter *f) { OwnStream *s = (OwnStream *)t; own_join(&s->filter, f, &s->left_filter); return S_OK; }
static HRESULT WINAPI own_join_graph(IAMMediaStream *t, IFilterGraph *g) { (void)t; (void)g; return S_OK; }
static IAMMediaStreamVtbl own_vtbl = { own_qi, own_ref, own_ref, own_mm, own_information, own_same, own_sample, own_shared, own_end, own_init,
                                       own_state, own_join_mm, own_join_filter, own_join_graph };
static void test_last_release(void)
{
    IAMMultiMediaStream *mm = NULL;
    OwnStream s = { .s = { &own_vtbl } };
    CHECK_HR(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, (IUnknown *)&s.s, &T_CLSID_Bogus, 0, NULL), S_OK);
    CHECK(s.mm && s.filter, "the stream did not join");
    CHECK(IAMMultiMediaStream_Release(mm) == 0, "the last Release");
    CHECK(s.left_mm == 1 && s.left_filter == 1, "the stream was told to leave %d and %d times", s.left_mm, s.left_filter);
}

int main(void)
{
    WCHAR dir[MAX_PATH], wav[MAX_PATH], avi[MAX_PATH];
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    GetTempPathW(MAX_PATH, dir);
    lstrcatW(lstrcpyW(wav, dir), L"amstream_test.wav");
    lstrcatW(lstrcpyW(avi, dir), L"amstream_test.avi");
    make_wav(wav);
    make_avi(avi);

    test_class_objects();
    test_audio_data();
    test_setup();
    test_wav(wav);
    test_avi(avi);
    test_async();
    test_last_release();

    DeleteFileW(wav);
    DeleteFileW(avi);
    CoUninitialize();
    printf("amstream: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("AMSTREAM OK\n");
    return g_fail ? 1 : 0;
}
