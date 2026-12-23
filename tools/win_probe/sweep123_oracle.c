/*
 * sweep123_oracle.c - suite "q1440media2": more media questions of wave 1440. Frame and output: see q1440.h.
 *   slots    the vtable slots of tests/wave_908 that must give E_NOTIMPL (lines 350, 351, 573 to 617)
 *   engine   when does the media engine release the program's callback
 *   mft      the decoders and converters with unreadable buffers and bad pointers
 *   writer   the sink writer with an unreadable frame, and with bad pointers
 *   mci      MCI commands with bad parameter blocks on devices that open without a sound card
 */
#define COBJMACROS
#include "q1440.h"
#include <initguid.h>
#include <mmsystem.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#ifdef _MSC_VER
#pragma comment(lib, "strmiids.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "winmm.lib")
#endif
DEFINE_GUID(T_CLSID_MpegAudio, 0x4a2286e0, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_IID_MpegAudio, 0xb45dd570, 0x3c77, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
DEFINE_GUID(T_IID_QualProp, 0x1bd0ecb0, 0xf8e2, 0x11ce, 0xaa, 0xc6, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3);
DEFINE_GUID(T_IID_DDVideo, 0x36d39eb0, 0xdd75, 0x11ce, 0xbf, 0x0e, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_IID_DS3DBuffer, 0x279afa86, 0x4981, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);
DEFINE_GUID(T_VideoProc, 0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);
DEFINE_GUID(T_ColorConv, 0x98230571, 0x0087, 0x4204, 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3);
DEFINE_GUID(T_H264Dec, 0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);
DEFINE_GUID(T_Mp3Dec, 0xbbeea841, 0x0a63, 0x4f52, 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a);
DEFINE_GUID(T_WmaDec, 0x2eeb4adf, 0x4578, 0x4d10, 0xbc, 0xa7, 0xbb, 0x95, 0x5f, 0x56, 0x32, 0x0a);
DEFINE_GUID(T_Resampler, 0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(T_SUB_WMA8, 0x0161, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

static BYTE *g_bad;
#define BAD(type) ((type *)g_bad)
static void start(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    INFO("setup", "MFStartup=%08lX", (unsigned long)MFStartup(MF_VERSION, MFSTARTUP_FULL));
    g_bad = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
}
static void leave(void) { g_sh->done = 1; TerminateProcess(GetCurrentProcess(), 0); }

/* ==== tests/wave_908 ==== */
static void grp_slots(int arg)
{
    typedef HRESULT (WINAPI *get_t)(void *, ULONG *);
    typedef HRESULT (WINAPI *none_t)(void *);
    typedef HRESULT (WINAPI *pos_t)(void *, float, float, float, DWORD);
    static const struct { const char *n; const CLSID *c; const IID *i; int slot, kind; } s[] = {
        { "350.IVideoWindow.put_FullScreenMode", &CLSID_VideoRenderer, &IID_IVideoWindow, -1, 4 }, { "351.IVideoWindow.get_FullScreenMode", &CLSID_VideoRenderer, &IID_IVideoWindow, -1, 5 },
        { "573.IMpegAudioDecoder.get_FrequencyDivider", &T_CLSID_MpegAudio, &T_IID_MpegAudio, 3, 0 }, { "574.IMpegAudioDecoder.get_DualMode", &T_CLSID_MpegAudio, &T_IID_MpegAudio, 15, 0 },
        { "IMpegAudioDecoder.slot_5", &T_CLSID_MpegAudio, &T_IID_MpegAudio, 5, 0 }, { "IMpegAudioDecoder.slot_7", &T_CLSID_MpegAudio, &T_IID_MpegAudio, 7, 0 },
        { "IMpegAudioDecoder.slot_9", &T_CLSID_MpegAudio, &T_IID_MpegAudio, 9, 0 }, { "IMpegAudioDecoder.slot_11", &T_CLSID_MpegAudio, &T_IID_MpegAudio, 11, 0 },
        { "590.IQualProp.get_FramesDroppedInRenderer", &CLSID_VideoRenderer, &T_IID_QualProp, 3, 0 }, { "591.IQualProp.get_DevSyncOffset", &CLSID_VideoRenderer, &T_IID_QualProp, 8, 0 },
        { "IQualProp.slot_4", &CLSID_VideoRenderer, &T_IID_QualProp, 4, 0 }, { "IQualProp.slot_5", &CLSID_VideoRenderer, &T_IID_QualProp, 5, 0 },
        { "601.IDirectDrawVideo.GetSwitches", &CLSID_VideoRenderer, &T_IID_DDVideo, 3, 0 }, { "602.IDirectDrawVideo.SetDefault", &CLSID_VideoRenderer, &T_IID_DDVideo, 26, 2 },
        { "617.IDirectSound3DBuffer.SetPosition", &CLSID_DSoundRender, &T_IID_DS3DBuffer, 15, 3 },
    };
    int i;
    (void)arg;
    start();
    for (i = 0; i < (int)(sizeof s / sizeof *s); i++) {
        IBaseFilter *f = NULL;
        IUnknown *u = NULL;
        HRESULT a, b = E_FAIL;
        ULONG v = 0x5555;
        if (!CASE("%s", s[i].n)) continue;
        a = CoCreateInstance(s[i].c, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
        if (f) b = IBaseFilter_QueryInterface(f, s[i].i, (void **)&u);
        g_ret = -1; g_exc = 0;
        if (u) {
            void **vt = *(void ***)u;
            if (s[i].kind == 0) CALL(((get_t)vt[s[i].slot])(u, &v));
            if (s[i].kind == 2) CALL(((none_t)vt[s[i].slot])(u));
            if (s[i].kind == 3) CALL(((pos_t)vt[s[i].slot])(u, 1.0f, 2.0f, 3.0f, 0));
            if (s[i].kind == 4) CALL(IVideoWindow_put_FullScreenMode((IVideoWindow *)u, OATRUE));
            if (s[i].kind == 5) CALL(IVideoWindow_get_FullScreenMode((IVideoWindow *)u, (LONG *)&v));
        }
        ROWST("create=%08lX interface=%08lX value=%lX", a, b, v);
        NEXT_PROCESS();
    }
    leave();
}

/* ==== the media engine's callback ==== */
typedef struct { IMFMediaEngineNotify i; volatile LONG ref, events, shut, late, in_event; HANDLE busy; } Note;
static HRESULT WINAPI nt_qi(IMFMediaEngineNotify *i, REFIID iid, void **out)
{
    *out = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IMFMediaEngineNotify)) return E_NOINTERFACE;
    InterlockedIncrement(&((Note *)i)->ref);
    *out = i;
    return S_OK;
}
static ULONG WINAPI nt_add(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((Note *)i)->ref); }
static ULONG WINAPI nt_rel(IMFMediaEngineNotify *i) { return InterlockedDecrement(&((Note *)i)->ref); }
static HRESULT WINAPI nt_event(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR a, DWORD b)
{
    Note *n = (Note *)i;
    (void)ev; (void)a; (void)b;
    InterlockedIncrement(&n->events);
    if (n->shut) InterlockedIncrement(&n->late);
    if (n->busy) { InterlockedIncrement(&n->in_event); SetEvent(n->busy); Sleep(400); InterlockedDecrement(&n->in_event); }
    return S_OK;
}
static IMFMediaEngineNotifyVtbl nt_vt = { nt_qi, nt_add, nt_rel, nt_event };
static void grp_engine(int arg)
{
    static const char *const how[] = { "new.Shutdown", "new.Release_only", "source.Shutdown", "source.Release_only", "source.event_running.Shutdown", "missing_source.Shutdown", "source.Shutdown_twice", "source.playing.Shutdown" };
    static const DWORD wavh[] = { 0x46464952, 8036, 0x45564157, 0x20746d66, 16, 0x00010001, 8000, 8000, 0x00080001, 0x61746164, 8000 };
    WCHAR wav[MAX_PATH];
    HANDLE f;
    DWORD n;
    int i, k;
    (void)arg;
    start();
    path_in(wav, L"e.wav");
    f = CreateFileW(wav, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    { static BYTE z[8000]; memset(z, 128, sizeof z); WriteFile(f, wavh, sizeof wavh, &n, NULL); WriteFile(f, z, sizeof z, &n, NULL); }
    CloseHandle(f);
    for (k = 0; k < 2; k++) for (i = 0; i < 8; i++) {
        static Note note;
        IMFMediaEngineClassFactory *fac = NULL;
        IMFMediaEngine *e = NULL;
        IMFAttributes *a = NULL;
        HRESULT hr, hs = S_OK, h2 = 0x5555;
        LONG r[5], before = 0, after = 0, left = -1;
        if (!CASE("%s.%s", k ? "frame_server" : "audio_only", how[i])) continue;
        memset(&note, 0, sizeof note); note.i.lpVtbl = &nt_vt; note.ref = 1;
        hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&fac);
        MFCreateAttributes(&a, 3);
        IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&note.i);
        if (k) IMFAttributes_SetUINT32(a, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */);
        if (hr == S_OK) hr = IMFMediaEngineClassFactory_CreateInstance(fac, k ? 0 : MF_MEDIA_ENGINE_AUDIOONLY, a, &e);
        IMFAttributes_Release(a);
        r[0] = note.ref;
        g_ret = 0; g_exc = 0;
        if (e) {
            if (i >= 2) {
                BSTR u = SysAllocString(i == 5 ? L"C:\\no\\such\\file.wav" : wav);
                if (i == 4) note.busy = CreateEventW(NULL, FALSE, FALSE, NULL);
                hs = IMFMediaEngine_SetSource(e, u);
                SysFreeString(u);
                if (i == 7) IMFMediaEngine_Play(e);
                if (i == 4) WaitForSingleObject(note.busy, 3000); else Sleep(i == 7 ? 600 : 300);
            }
            r[1] = note.ref;
            before = note.in_event;
            if (i != 1 && i != 3) CALL(IMFMediaEngine_Shutdown(e));
            after = note.in_event;
            note.shut = i != 1 && i != 3;
            r[2] = note.ref;
            if (i == 6) h2 = IMFMediaEngine_Shutdown(e);
            Sleep(500);
            r[3] = note.ref;
            left = (LONG)IMFMediaEngine_Release(e);
            Sleep(300);
            r[4] = note.ref;
        } else r[1] = r[2] = r[3] = r[4] = -1;
        ROWST("create=%08lX SetSource=%08lX refs: created=%ld before=%ld Shutdown_returned=%ld 500ms_later=%ld engine_released(%ld)=%ld events=%s after_Shutdown=%ld event_running: before=%ld after=%ld second_Shutdown=%08lX",
              hr, hs, r[0], r[1], r[2], r[3], left, r[4], note.events ? "yes" : "no", note.late, before, after, h2);
        if (fac) IMFMediaEngineClassFactory_Release(fac);
        NEXT_PROCESS();
    }
    leave();
}

/* ==== buffers that cannot be read ==== */
typedef struct { IMFMediaBuffer i; volatile LONG ref; BYTE *p; DWORD len; int raise; } Buf;
static HRESULT WINAPI bf_qi(IMFMediaBuffer *i, REFIID iid, void **out)
{
    *out = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IMFMediaBuffer)) return E_NOINTERFACE;
    InterlockedIncrement(&((Buf *)i)->ref);
    *out = i;
    return S_OK;
}
static ULONG WINAPI bf_add(IMFMediaBuffer *i) { return InterlockedIncrement(&((Buf *)i)->ref); }
static ULONG WINAPI bf_rel(IMFMediaBuffer *i) { return InterlockedDecrement(&((Buf *)i)->ref); }        /* never freed */
static HRESULT WINAPI bf_lock(IMFMediaBuffer *i, BYTE **p, DWORD *max, DWORD *len)
{
    Buf *b = (Buf *)i;
    if (b->raise) (void)*(volatile BYTE *)g_bad;
    *p = b->p;
    if (max) *max = b->len;
    if (len) *len = b->len;
    return S_OK;
}
static HRESULT WINAPI bf_unlock(IMFMediaBuffer *i) { (void)i; return S_OK; }
static HRESULT WINAPI bf_get(IMFMediaBuffer *i, DWORD *n) { *n = ((Buf *)i)->len; return S_OK; }
static HRESULT WINAPI bf_set(IMFMediaBuffer *i, DWORD n) { (void)i; (void)n; return S_OK; }
static IMFMediaBufferVtbl bf_vt = { bf_qi, bf_add, bf_rel, bf_lock, bf_unlock, bf_get, bf_set, bf_get };
enum { GOOD, UNREADABLE, RAISING };
static IMFSample *sample(DWORD len, int kind, int n)
{
    Buf *b = calloc(1, sizeof *b);
    IMFSample *s = NULL;
    DWORD old, r = 12345, k;
    b->i.lpVtbl = &bf_vt; b->ref = 1; b->len = len; b->raise = kind == RAISING;
    b->p = VirtualAlloc(NULL, len + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (k = 0; k < len; k++) { r = r * 1103515245 + 12345; b->p[k] = (BYTE)(r >> 16); }
    if (kind == UNREADABLE) VirtualProtect(b->p, len + 4096, PAGE_NOACCESS, &old);
    MFCreateSample(&s);
    IMFSample_AddBuffer(s, &b->i);
    IMFSample_SetSampleTime(s, (LONGLONG)n * 400000);
    IMFSample_SetSampleDuration(s, 400000);
    return s;
}
static IMFMediaType *vtype(const GUID *sub, LONG stride)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, (UINT64)64 << 32 | 48);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (UINT64)25 << 32 | 1);
    IMFMediaType_SetUINT64(t, &MF_MT_PIXEL_ASPECT_RATIO, (UINT64)1 << 32 | 1);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (stride) IMFMediaType_SetUINT32(t, &MF_MT_DEFAULT_STRIDE, (UINT32)stride);
    return t;
}
static IMFMediaType *atype(const GUID *sub, UINT bits, UINT align, UINT avg, const BYTE *user, UINT user_len)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    if (bits) IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, align);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, avg);
    if (user) IMFMediaType_SetBlob(t, &MF_MT_USER_DATA, user, user_len);
    return t;
}
static const char *const g_mn[] = { "VideoProcessor.NV12", "ColorConvert.NV12", "H264_decoder", "Resampler.PCM", "MP3_decoder", "WMA_decoder" };
static const DWORD g_ml[] = { 64 * 72, 64 * 72, 500, 8000, 8000, 8192 };
static IMFTransform *mft(int k, HRESULT *hr)
{
    static const BYTE mp3u[12] = { 1, 0, 2, 0, 0, 0, 0xa1, 1, 1, 0, 0x71, 5 }, wmau[10] = { 0, 0x88, 0, 0, 0xf, 0, 0, 0, 0, 0 };
    static const GUID *const c[] = { &T_VideoProc, &T_ColorConv, &T_H264Dec, &T_Resampler, &T_Mp3Dec, &T_WmaDec };
    IMFMediaType *in, *out;
    IMFTransform *m = NULL;
    *hr = CoCreateInstance(c[k], NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m);
    if (!m) return NULL;
    in = k < 2 ? vtype(&MFVideoFormat_NV12, 64) : k == 2 ? vtype(&MFVideoFormat_H264, 0) : k == 3 ? atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0)
       : k == 4 ? atype(&MFAudioFormat_MP3, 0, 1, 16000, mp3u, 12) : atype(&T_SUB_WMA8, 16, 4096, 16000, wmau, 10);
    out = k < 2 ? vtype(&MFVideoFormat_RGB32, 256) : k == 2 ? vtype(&MFVideoFormat_NV12, 0) : k == 3 ? atype(&MFAudioFormat_Float, 32, 8, 352800, NULL, 0) : atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0);
    *hr = IMFTransform_SetInputType(m, 0, in, 0);
    if (*hr == S_OK) *hr = IMFTransform_SetOutputType(m, 0, out, 0);
    return m;
}
typedef struct { IMFTransform *m; int k; HRESULT flush, in; } Next;
static DWORD WINAPI next_thread(void *p)
{
    Next *g = p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g->flush = IMFTransform_ProcessMessage(g->m, MFT_MESSAGE_COMMAND_FLUSH, 0);
    g->in = IMFTransform_ProcessInput(g->m, 0, sample(g_ml[g->k], GOOD, 1), 0);
    return 0;
}
/* is the object usable from another thread afterwards */
static const char *next_try(IMFTransform *m, int k)
{
    static Next g;
    static char b[60];
    HANDLE t;
    g.m = m; g.k = k; g.flush = g.in = E_FAIL;
    t = CreateThread(NULL, 0, next_thread, &g, 0, NULL);
    if (WaitForSingleObject(t, 2000)) return "HANGS";
    snprintf(b, sizeof b, "flush=%08lX,input=%08lX", (unsigned long)g.flush, (unsigned long)g.in);
    return b;
}
static IMFSample *out_sample(void)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(1 << 20, &b);
    IMFSample_AddBuffer(s, b);
    return s;
}
static void grp_mft(int arg)
{
    static const char *const bn[] = { "good", "unreadable_buffer", "raising_Lock" };
    static const char *const pn[] = { "ProcessInput.null", "ProcessInput.noaccess", "ProcessOutput.buffers_null", "ProcessOutput.buffers_noaccess", "ProcessOutput.status_null", "ProcessOutput.status_noaccess", "ProcessOutput.sample_noaccess",
        "ProcessOutput.unwritable_buffer", "GetOutputStreamInfo.noaccess", "GetInputStatus.noaccess", "SetInputType.noaccess", "GetStreamCount.noaccess" };
    int k, i;
    (void)arg;
    start();
    for (k = 0; k < 6; k++) for (i = 0; i < 3; i++) {
        HRESULT hr;
        IMFTransform *m;
        MFT_OUTPUT_DATA_BUFFER o;
        DWORD st = 0, x, x2;
        LONGLONG r, r2;
        if (!CASE("%s.%s", g_mn[k], bn[i])) continue;
        m = mft(k, &hr);
        g_ret = -1; g_exc = 0;
        if (hr == S_OK) {
            const char *nx;
            CALL(IMFTransform_ProcessInput(m, 0, sample(g_ml[k], i, 0), 0));
            r = g_ret; x = g_exc;
            memset(&o, 0, sizeof o); o.pSample = out_sample();
            CALL(IMFTransform_ProcessOutput(m, 0, 1, &o, &st));
            r2 = g_ret; x2 = g_exc;
            nx = next_try(m, k);
            g_ret = r; g_exc = x;
            ROWST("setup=%08lX ProcessOutput=%s%08lX then: %s", hr, x2 ? "exception:" : "", x2 ? x2 : (DWORD)r2, nx);
        } else ROWST("setup=%08lX", hr);
        NEXT_PROCESS();
    }
    for (k = 0; k < 4; k += 3) for (i = 0; i < 12; i++) {
        HRESULT hr;
        IMFTransform *m;
        MFT_OUTPUT_DATA_BUFFER o;
        DWORD st = 0;
        LONGLONG r;
        DWORD x;
        const char *nx;
        if (!CASE("%s.%s", g_mn[k], pn[i])) continue;
        m = mft(k, &hr);
        g_ret = -1; g_exc = 0;
        if (hr == S_OK) {
            if (i >= 2) IMFTransform_ProcessInput(m, 0, sample(g_ml[k], GOOD, 0), 0);
            memset(&o, 0, sizeof o); o.pSample = out_sample();
            switch (i) {
            case 0: CALL(IMFTransform_ProcessInput(m, 0, NULL, 0)); break;
            case 1: CALL(IMFTransform_ProcessInput(m, 0, BAD(IMFSample), 0)); break;
            case 2: CALL(IMFTransform_ProcessOutput(m, 0, 1, NULL, &st)); break;
            case 3: CALL(IMFTransform_ProcessOutput(m, 0, 1, BAD(MFT_OUTPUT_DATA_BUFFER), &st)); break;
            case 4: CALL(IMFTransform_ProcessOutput(m, 0, 1, &o, NULL)); break;
            case 5: CALL(IMFTransform_ProcessOutput(m, 0, 1, &o, BAD(DWORD))); break;
            case 6: o.pSample = BAD(IMFSample); CALL(IMFTransform_ProcessOutput(m, 0, 1, &o, &st)); break;
            case 7: o.pSample = sample(1 << 20, UNREADABLE, 0); CALL(IMFTransform_ProcessOutput(m, 0, 1, &o, &st)); break;
            case 8: CALL(IMFTransform_GetOutputStreamInfo(m, 0, BAD(MFT_OUTPUT_STREAM_INFO))); break;
            case 9: CALL(IMFTransform_GetInputStatus(m, 0, BAD(DWORD))); break;
            case 10: CALL(IMFTransform_SetInputType(m, 0, BAD(IMFMediaType), 0)); break;
            case 11: CALL(IMFTransform_GetStreamCount(m, BAD(DWORD), &st)); break;
            }
        }
        r = g_ret; x = g_exc;
        nx = m ? next_try(m, k) : "-";
        g_ret = r; g_exc = x;
        ROWST("setup=%08lX then: %s", hr, nx);
        NEXT_PROCESS();
    }
    leave();
}

/* ==== sink writer ==== */
static void grp_writer(int arg)
{
    static const char *const wn[] = { "good", "unreadable_frame", "raising_Lock", "good_then_unreadable", "WriteSample.null", "WriteSample.noaccess", "GetStatistics.noaccess", "AddStream.null_index", "AddStream.noaccess_index", "MFCreateSinkWriterFromURL.noaccess_url", "MFCreateSinkWriterFromURL.noaccess_out" };
    WCHAR path[MAX_PATH];
    int i, k;
    (void)arg;
    start();
    path_in(path, L"w.mp4");
    for (k = 0; k < 2; k++) for (i = 0; i < 11; i++) {
        IMFSinkWriter *w = NULL;
        IMFMediaType *in, *out;
        DWORD id = 0, x, len = k ? 64 * 48 * 2 : 64 * 72;
        HRESULT hr = S_OK;
        LONGLONG r;
        MF_SINK_WRITER_STATISTICS sst;
        if (k && i > 3) continue;
        /* YUY2 is converted before the encoder reads it */
        if (!CASE("%s.%s", k ? "YUY2" : "NV12", wn[i])) continue;
        in = vtype(k ? &MFVideoFormat_YUY2 : &MFVideoFormat_NV12, 0); out = vtype(&MFVideoFormat_H264, 0);
        IMFMediaType_SetUINT32(out, &MF_MT_AVG_BITRATE, 2000000);
        g_ret = -1; g_exc = 0;
        if (i < 9) hr = MFCreateSinkWriterFromURL(path, NULL, NULL, &w);
        if (hr == S_OK && i < 7) hr = IMFSinkWriter_AddStream(w, out, &id);
        if (hr == S_OK && i < 7) hr = IMFSinkWriter_SetInputMediaType(w, id, in, NULL);
        if (hr == S_OK && i < 7) hr = IMFSinkWriter_BeginWriting(w);
        if (hr != S_OK) { ROWST("setup=%08lX", hr); NEXT_PROCESS(); continue; }
        if (i == 3) IMFSinkWriter_WriteSample(w, id, sample(len, GOOD, 0));
        switch (i) {
        case 0: CALL(IMFSinkWriter_WriteSample(w, id, sample(len, GOOD, 0))); break;
        case 1: case 3: CALL(IMFSinkWriter_WriteSample(w, id, sample(len, UNREADABLE, i == 3))); break;
        case 2: CALL(IMFSinkWriter_WriteSample(w, id, sample(len, RAISING, 0))); break;
        case 4: CALL(IMFSinkWriter_WriteSample(w, id, NULL)); break;
        case 5: CALL(IMFSinkWriter_WriteSample(w, id, BAD(IMFSample))); break;
        case 6: CALL(IMFSinkWriter_GetStatistics(w, id, BAD(MF_SINK_WRITER_STATISTICS))); break;
        case 7: CALL(IMFSinkWriter_AddStream(w, out, NULL)); break;
        case 8: CALL(IMFSinkWriter_AddStream(w, out, BAD(DWORD))); break;
        case 9: CALL(MFCreateSinkWriterFromURL(BAD(WCHAR), NULL, NULL, &w)); break;
        case 10: CALL(MFCreateSinkWriterFromURL(path, NULL, NULL, BAD(IMFSinkWriter *))); break;
        }
        if (i < 7) {
            r = g_ret; x = g_exc;
            Sleep(200);
            memset(&sst, 0, sizeof sst); sst.cb = sizeof sst;
            IMFSinkWriter_GetStatistics(w, id, &sst);
            CALL(IMFSinkWriter_Finalize(w));
            hr = g_exc ? (HRESULT)g_exc : (HRESULT)g_ret;
            g_ret = r; g_exc = x;
            ROWST("Finalize=%08lX received=%lu encoded=%lu processed=%lu", hr, (DWORD)sst.qwNumSamplesReceived, (DWORD)sst.qwNumSamplesEncoded, (DWORD)sst.qwNumSamplesProcessed);
        } else ROWST("-");
        NEXT_PROCESS();
    }
    leave();
}

/* ==== MCI ==== */
static void grp_mci(int arg)
{
    static const BYTE midh[] = { 'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 0, 0, 1, 0, 96, 'M', 'T', 'r', 'k', 0, 0, 0, 12, 0, 0x90, 60, 64, 96, 0x80, 60, 64, 0, 0xFF, 0x2F, 0 };
    static const char *const dn[] = { "sequencer", "avivideo" }, *const an[] = { "good", "null", "noaccess", "readonly" };
    static const struct { const char *n; UINT msg; DWORD fl; } mc[] = {
        { "MCI_STATUS.length", MCI_STATUS, MCI_STATUS_ITEM }, { "MCI_GETDEVCAPS.type", MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM }, { "MCI_INFO.product", MCI_INFO, MCI_INFO_PRODUCT }, { "MCI_SEEK.to", MCI_SEEK, MCI_TO },
        { "MCI_SET.time_format", MCI_SET, MCI_SET_TIME_FORMAT }, { "MCI_PLAY.from", MCI_PLAY, MCI_FROM }, { "MCI_STOP", MCI_STOP, 0 }, { "MCI_CLOSE", MCI_CLOSE, 0 } };
    static const DWORD wavh[] = { 0x46464952, 8036, 0x45564157, 0x20746d66, 16, 0x00010001, 8000, 8000, 0x00080001, 0x61746164, 8000 };
    WCHAR mid[MAX_PATH], wav[MAX_PATH];
    BYTE *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    HANDLE f;
    DWORD n, old;
    int d, i;
    (void)arg;
    start();
    path_in(mid, L"m.mid");
    f = CreateFileW(mid, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, midh, sizeof midh, &n, NULL);
    CloseHandle(f);
    path_in(wav, L"m.wav");
    f = CreateFileW(wav, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    { static BYTE z[8000]; WriteFile(f, wavh, sizeof wavh, &n, NULL); WriteFile(f, z, sizeof z, &n, NULL); }
    CloseHandle(f);
    for (d = 0; d < 2; d++) for (i = 0; i < 32; i++) {
        union { MCI_STATUS_PARMS s; MCI_GETDEVCAPS_PARMS g; MCI_INFO_PARMSW i; MCI_SEEK_PARMS k; MCI_SET_PARMS t; MCI_PLAY_PARMS p; } u;
        WCHAR text[100] = L"", cmd[MAX_PATH + 60], st[64] = L"";
        MCIERROR o, after;
        void *q = &u;
        LONGLONG r;
        DWORD e, x;
        int k = i / 4, a = i % 4;
        if (!CASE("%s.%s.%s", dn[d], mc[k].n, an[a])) continue;
        _snwprintf(cmd, MAX_PATH + 60, L"open \"%ls\" type %ls alias q1440a", d ? wav : mid, d ? L"avivideo" : L"sequencer");
        o = mciSendStringW(cmd, NULL, 0, NULL);
        memset(&u, 0, sizeof u);
        if (k == 0) u.s.dwItem = MCI_STATUS_LENGTH;
        if (k == 1) u.g.dwItem = MCI_GETDEVCAPS_DEVICE_TYPE;
        if (k == 2) { u.i.lpstrReturn = text; u.i.dwRetSize = 100; }
        if (k == 4) u.t.dwTimeFormat = MCI_FORMAT_MILLISECONDS;
        if (a == 1) q = NULL;
        if (a == 2) q = g_bad;
        if (a == 3) { memcpy(ro, &u, sizeof u); VirtualProtect(ro, 4096, PAGE_READONLY, &old); q = ro; }
        CALL(mciSendCommandW(mciGetDeviceIDW(L"q1440a"), mc[k].msg, mc[k].fl, (DWORD_PTR)q));
        r = g_ret; e = g_err; x = g_exc;
        if (a == 3) VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
        after = mciSendStringW(L"status q1440a mode", st, 64, NULL);
        g_ret = r; g_err = e; g_exc = x;
        ROW("opened=%lu status_afterwards=%lu:%.40ls", o, after, st);
        NEXT_PROCESS();
    }
    leave();
}

static const Group groups[] = {
    { "media_env", grp_env, 0, 0, 5000 },
    { "slots", grp_slots, 0, 0, 12000 },
    { "engine", grp_engine, 0, 0, 30000 },
    { "mft", grp_mft, 0, 0, 30000 },
    { "writer", grp_writer, 0, 0, 20000 },
    { "mci", grp_mci, 0, 0, 25000 },
};
int main(int argc, char **argv) { (void)SKIPROW; (void)ROWST; return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440media2"); }
