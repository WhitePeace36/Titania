/* Audio APIs given memory that is bad, or that the program frees while the runtime uses it: the runtime must not touch it
 * under one of its own plain locks (there a fault ends the process), and must not keep the lock afterwards.
 * Every case runs in its own child process. "exe <case> [item]" runs one case, or one item of it.
 *   BAD:  one call with a pointer to a no-access page. It must fail or raise an access violation the program can catch.
 *   RACE: calls while another thread takes the page's access away and gives it back. The process must survive.
 * Runs on the mock audio backend (TITANIA_TEST_AUDIO_MOCK, _MIC): no PipeWire, no sound. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <msacm.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <spatialaudioclient.h>
#include <avrt.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.media.devices.h>
#include <dsound.h>
#include <mediaobj.h>
#include <xapo.h>
#include <xapofx.h>
#include <xaudio2.h>
#include <dmusicc.h>
#include <dmusici.h>
#include <dmusics.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks, item, only = -1;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } fflush(stdout); } while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

/* ------------------------------------------------------------------ harness */
static jmp_buf jb;
static volatile LONG armed;
static DWORD main_tid;
static BYTE *bad;    /* a page without access */
static BYTE *pg;     /* a page whose access comes and goes in RACE */
static BYTE *flip;   /* the page the flipper works on: pg, unless a case says otherwise */
static volatile LONG flip_stop;

static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || GetCurrentThreadId() != main_tid || !armed) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0;
    longjmp(jb, 1);
}
/* 1 when the call raised an access violation */
#define AV(call) __extension__({ int av_ = 0; if (!setjmp(jb)) { armed = 1; (void)(call); } else av_ = 1; armed = 0; av_; })

static int sel(const char *name)
{
    int me = item++;
    if (only >= 0 && only != me) return 0;
    if (only >= 0) printf("item %d: %s\n", me, name);
    fflush(stdout);
    return 1;
}
#define BAD(name, call) do { if (sel(name)) { volatile LONG hr_ = 0; int a_ = AV(hr_ = (LONG)(call)); \
    CHECK(a_ || hr_ != 0, "%s accepted a bad pointer", name); } } while (0)

static DWORD WINAPI flipper(void *arg)
{
    DWORD o;
    (void)arg;
    while (!flip_stop) {
        VirtualProtect(flip, 4096, PAGE_NOACCESS, &o);
        VirtualProtect(flip, 4096, PAGE_READWRITE, &o);
    }
    return 0;
}
#define RACE(name, call) do { if (sel(name)) { \
    flip_stop = 0; \
    HANDLE ft_ = CreateThread(NULL, 0, flipper, NULL, 0, NULL); \
    ULONGLONG t0_ = GetTickCount64(); \
    do { for (int i_ = 0; i_ < 20; i_++) (void)AV(call); } while (GetTickCount64() - t0_ < 40); \
    flip_stop = 1; \
    CHECK(WaitForSingleObject(ft_, 10000) == WAIT_OBJECT_0, "%s: flipper thread", name); \
    CloseHandle(ft_); } } while (0)

/* runs fn on another thread: hangs there when a fault left one of the runtime's locks held */
static void other_thread(const char *what, LPTHREAD_START_ROUTINE fn, void *arg)
{
    DWORD rc = 1;
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "%s: a lock is still held", what);
    GetExitCodeThread(t, &rc);
    CHECK(rc == 0, "%s from another thread -> %08lx", what, rc);
    CloseHandle(t);
}

/* ------------------------------------------------------------------ WASAPI */
/* only forward-declared in mingw-w64's endpointvolume.h (SDK vtable order) */
DEFINE_GUID(IID_IAudioMeterInformation_, 0xc02216f6, 0x8c67, 0x4b5b, 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64);
typedef struct Meter { const struct {
    HRESULT (WINAPI *QueryInterface)(struct Meter *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct Meter *);
    ULONG (WINAPI *Release)(struct Meter *);
    HRESULT (WINAPI *GetPeakValue)(struct Meter *, float *);
    HRESULT (WINAPI *GetMeteringChannelCount)(struct Meter *, UINT *);
    HRESULT (WINAPI *GetChannelsPeakValues)(struct Meter *, UINT32, float *);
} *lpVtbl; } Meter;
static IMMDevice *device(void)
{
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    if (en) IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(dev != NULL, "no render endpoint");
    return dev;
}
static IAudioClient *client(IMMDevice *dev, DWORD flags)
{
    IAudioClient *c = NULL;
    WAVEFORMATEX *mix = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&c);
    if (!c || IAudioClient_GetMixFormat(c, &mix) != S_OK || IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, flags, 2000000, 0, mix, NULL) != S_OK) {
        CHECK(0, "IAudioClient(%lx)", flags);
        return NULL;
    }
    CoTaskMemFree(mix);
    return c;
}
static DWORD WINAPI padding_thread(void *c) { UINT32 n; return (DWORD)IAudioClient_GetCurrentPadding((IAudioClient *)c, &n); }

static void t_wasapi(void)
{
    IMMDevice *dev = device();
    if (!dev) return;
    IAudioClient *c = client(dev, AUDCLNT_STREAMFLAGS_LOOPBACK), *r = client(dev, 0);
    if (!c || !r) return;
    IAudioCaptureClient *cc = NULL;
    IAudioRenderClient *rc = NULL;
    IAudioClock *ck = NULL;
    IAudioClock2 *ck2 = NULL;
    NEED(IAudioClient_GetService(c, &IID_IAudioCaptureClient, (void **)&cc) == S_OK, "capture client");
    NEED(IAudioClient_GetService(r, &IID_IAudioRenderClient, (void **)&rc) == S_OK, "render client");
    NEED(IAudioClient_GetService(c, &IID_IAudioClock, (void **)&ck) == S_OK && IAudioClock_QueryInterface(ck, &IID_IAudioClock2, (void **)&ck2) == S_OK, "clock");
    NEED(IAudioClient_Start(c) == S_OK && IAudioClient_Start(r) == S_OK, "Start");
    UINT32 n = 0;
    BYTE *d;
    DWORD fl;
    for (int i = 0; i < 200 && !n; i++) { Sleep(5); IAudioCaptureClient_GetNextPacketSize(cc, &n); }
    NEED(n, "no loopback packet");

    BAD("IAudioCaptureClient::GetBuffer frames", IAudioCaptureClient_GetBuffer(cc, &d, (UINT32 *)bad, &fl, NULL, NULL));
    IAudioCaptureClient_ReleaseBuffer(cc, 0);
    BAD("IAudioCaptureClient::GetBuffer flags", IAudioCaptureClient_GetBuffer(cc, &d, &n, (DWORD *)bad, NULL, NULL));
    IAudioCaptureClient_ReleaseBuffer(cc, 0);
    BAD("IAudioCaptureClient::GetBuffer position", IAudioCaptureClient_GetBuffer(cc, &d, &n, &fl, (UINT64 *)bad, NULL));
    IAudioCaptureClient_ReleaseBuffer(cc, 0);
    BAD("IAudioCaptureClient::GetNextPacketSize", IAudioCaptureClient_GetNextPacketSize(cc, (UINT32 *)bad));
    BAD("IAudioClock::GetPosition", IAudioClock_GetPosition(ck, (UINT64 *)bad, NULL));
    BAD("IAudioClock::GetPosition qpc", IAudioClock_GetPosition(ck, (UINT64 *)&d, (UINT64 *)bad));
    BAD("IAudioClock2::GetDevicePosition", IAudioClock2_GetDevicePosition(ck2, (UINT64 *)bad, NULL));
    BAD("IAudioRenderClient::GetBuffer", IAudioRenderClient_GetBuffer(rc, 16, (BYTE **)bad));
    IAudioRenderClient_ReleaseBuffer(rc, 0, 0);
    if (sel("IAudioClient::Initialize session")) {
        IAudioClient *x = NULL;
        WAVEFORMATEX *mix = NULL;
        IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&x);
        IAudioClient_GetMixFormat(x, &mix);
        volatile HRESULT hr = S_OK;
        int av = AV(hr = IAudioClient_Initialize(x, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, mix, (const GUID *)bad));
        CHECK(av || hr != S_OK, "Initialize accepted a bad session GUID");
        CHECK(IAudioClient_Initialize(x, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, mix, NULL) == S_OK, "Initialize after a bad session GUID");
        other_thread("IAudioClient after Initialize", padding_thread, x);
        IAudioClient_Release(x);
    }
    RACE("IAudioRenderClient::GetBuffer race", (IAudioRenderClient_GetBuffer(rc, 16, (BYTE **)pg), IAudioRenderClient_ReleaseBuffer(rc, 0, 0)));
    IAudioRenderClient_ReleaseBuffer(rc, 0, 0);
    IAudioClient2 *c2 = NULL;
    IAudioClient *fresh = NULL;
    IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&fresh);
    NEED(fresh && IAudioClient_QueryInterface(fresh, &IID_IAudioClient2, (void **)&c2) == S_OK, "IAudioClient2");
    AudioClientProperties *ap = (AudioClientProperties *)pg;
    memset(ap, 0, sizeof *ap);
    ap->cbSize = sizeof *ap;
    RACE("IAudioClient2::SetClientProperties race", IAudioClient2_SetClientProperties(c2, ap));
    Meter *mi = NULL;
    IMMDevice_Activate(dev, &IID_IAudioMeterInformation_, CLSCTX_ALL, NULL, (void **)&mi);
    UINT ch = 0;
    NEED(mi && mi->lpVtbl->GetMeteringChannelCount(mi, &ch) == S_OK && ch, "meter");
    WAVEFORMATEX *mix = NULL;
    IAudioClient_GetMixFormat(r, &mix);
    UINT32 all = 0, used = 0;
    IAudioClient_GetBufferSize(r, &all);
    IAudioClient_GetCurrentPadding(r, &used);
    NEED(IAudioRenderClient_GetBuffer(rc, all - used, &d) == S_OK, "render buffer");
    for (UINT32 i = 0; i < (all - used) * mix->nChannels; i++) ((float *)d)[i] = 0.25f;   /* a peak makes the meter read and write */
    IAudioRenderClient_ReleaseBuffer(rc, all - used, 0);
    float pk[32] = { 0 };
    for (int i = 0; i < 40 && !pk[0]; i++) { Sleep(5); mi->lpVtbl->GetChannelsPeakValues(mi, ch, pk); }
    CHECK(pk[0] == 0.25f, "peak %f", pk[0]);
    RACE("IAudioMeterInformation::GetChannelsPeakValues race", mi->lpVtbl->GetChannelsPeakValues(mi, ch, (float *)pg));

    other_thread("capture client", padding_thread, c);
    other_thread("render client", padding_thread, r);
    for (n = 0; !n;) { Sleep(5); if (IAudioCaptureClient_GetNextPacketSize(cc, &n) != S_OK) break; }
    CHECK(IAudioCaptureClient_GetBuffer(cc, &d, &n, &fl, NULL, NULL) == S_OK && n, "capture works after the bad calls");
    IAudioCaptureClient_ReleaseBuffer(cc, n);
}

/* ------------------------------------------------------------------ spatial audio */
static HRESULT WINAPI sn_QI(ISpatialAudioObjectRenderStreamNotify *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG WINAPI sn_ref(ISpatialAudioObjectRenderStreamNotify *s) { (void)s; return 2; }
static HRESULT WINAPI sn_change(ISpatialAudioObjectRenderStreamNotify *s, ISpatialAudioObjectRenderStreamBase *b, LONGLONG d, UINT32 c) { (void)s; (void)b; (void)d; (void)c; return S_OK; }
static ISpatialAudioObjectRenderStreamNotifyVtbl sn_vtbl = { sn_QI, sn_ref, sn_ref, sn_change };
static ISpatialAudioObjectRenderStreamNotify sn = { &sn_vtbl };
static DWORD WINAPI spatial_thread(void *s) { UINT32 n; return (DWORD)ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount((ISpatialAudioObjectRenderStream *)s, &n); }

static void t_spatial(void)
{
    IMMDevice *dev = device();
    ISpatialAudioClient *sac = NULL;
    IAudioFormatEnumerator *afe = NULL;
    WAVEFORMATEX *fmt = NULL;
    ISpatialAudioObjectRenderStream *s = NULL;
    ISpatialAudioObject *fl = NULL;
    if (!dev) return;
    NEED(IMMDevice_Activate(dev, &IID_ISpatialAudioClient, CLSCTX_ALL, NULL, (void **)&sac) == S_OK, "ISpatialAudioClient");
    NEED(ISpatialAudioClient_GetSupportedAudioObjectFormatEnumerator(sac, &afe) == S_OK && IAudioFormatEnumerator_GetFormat(afe, 0, &fmt) == S_OK, "format");
    SpatialAudioObjectRenderStreamActivationParams ap = { 0 };
    ap.ObjectFormat = fmt;
    ap.StaticObjectTypeMask = AudioObjectType_FrontLeft | AudioObjectType_FrontRight;
    ap.MaxDynamicObjectCount = 4;
    ap.Category = AudioCategory_GameEffects;
    ap.EventHandle = CreateEventW(NULL, FALSE, FALSE, NULL);
    ap.NotifyObject = &sn;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_BLOB;
    pv.blob.cbSize = sizeof ap;
    pv.blob.pBlobData = (BYTE *)&ap;
    NEED(ISpatialAudioClient_ActivateSpatialAudioStream(sac, &pv, &IID_ISpatialAudioObjectRenderStream, (void **)&s) == S_OK, "stream");
    NEED(ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_FrontLeft, &fl) == S_OK, "object");
    NEED(ISpatialAudioObjectRenderStream_Start(s) == S_OK, "Start");
    UINT32 dyn, fr;
    RACE("GetAvailableDynamicObjectCount", ISpatialAudioObjectRenderStream_GetAvailableDynamicObjectCount(s, (UINT32 *)pg));
    RACE("IsActive", ISpatialAudioObject_IsActive(fl, (BOOL *)pg));
    RACE("GetAudioObjectType", ISpatialAudioObject_GetAudioObjectType(fl, (AudioObjectType *)pg));
    RACE("BeginUpdatingAudioObjects", (ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s), ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, (UINT32 *)pg, &fr)));
    ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s);
    WaitForSingleObject(ap.EventHandle, 1000);
    CHECK(ISpatialAudioObjectRenderStream_BeginUpdatingAudioObjects(s, &dyn, &fr) == S_OK && fr, "BeginUpdatingAudioObjects still works");
    RACE("GetBuffer", ISpatialAudioObject_GetBuffer(fl, (BYTE **)pg, &fr));
    ISpatialAudioObjectRenderStream_EndUpdatingAudioObjects(s);
    /* an access violation loses the object: only as many tries as objects, but the page is mostly without access when it is written */
    RACE("ActivateSpatialAudioObject", (ISpatialAudioObjectRenderStream_ActivateSpatialAudioObject(s, AudioObjectType_Dynamic, (ISpatialAudioObject **)pg) == S_OK
                                            ? (void)ISpatialAudioObject_Release(*(ISpatialAudioObject **)pg) : (void)0));
    other_thread("spatial stream", spatial_thread, s);
}

/* ------------------------------------------------------------------ avrt, MediaDevice */
static DWORD WINAPI avrt_thread(void *arg)
{
    DWORD idx = 0;
    (void)arg;
    HANDLE h = AvSetMmThreadCharacteristicsW(L"Audio", &idx);
    return h && idx && AvRevertMmThreadCharacteristics(h) ? 0 : 1;
}
static void t_avrt(void)
{
    DWORD o, *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
    BAD("AvSetMmThreadCharacteristicsW", !AvSetMmThreadCharacteristicsW(L"Audio", (DWORD *)bad));
    BAD("AvSetMmThreadCharacteristicsA", !AvSetMmThreadCharacteristicsA("Audio", (DWORD *)bad));
    BAD("AvSetMmMaxThreadCharacteristicsW", !AvSetMmMaxThreadCharacteristicsW(L"Audio", L"Games", (DWORD *)bad));
    VirtualProtect(ro, 4096, PAGE_READONLY, &o);
    BAD("AvSetMmThreadCharacteristicsW read-only index", !AvSetMmThreadCharacteristicsW(L"Audio", ro));
    other_thread("AvSetMmThreadCharacteristics", avrt_thread, NULL);
}

typedef __x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics Statics;
static HRESULT WINAPI eh_qi(void *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG WINAPI eh_ref(void *t) { (void)t; return 2; }
static HRESULT WINAPI eh_invoke(void *t, void *a, void *b) { (void)t; (void)a; (void)b; return S_OK; }
static void *eh_vtbl[] = { (void *)eh_qi, (void *)eh_ref, (void *)eh_ref, (void *)eh_invoke };
static struct { void **v; } eh = { eh_vtbl };
static DWORD WINAPI md_thread(void *arg)
{
    Statics *st = arg;
    EventRegistrationToken t = { 0 };
    HRESULT hr = st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, (void *)&eh, &t);
    return hr != S_OK ? (DWORD)hr : !t.value ? 1 : (DWORD)st->lpVtbl->remove_DefaultAudioRenderDeviceChanged(st, t);
}
static void t_mediadevice(void)
{
    static const WCHAR cls[] = L"Windows.Media.Devices.MediaDevice";
    HSTRING hs = NULL;
    Statics *st = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &hs);
    NEED(RoGetActivationFactory(hs, &IID___x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics, (void **)&st) == S_OK, "MediaDevice");
    BAD("add_DefaultAudioRenderDeviceChanged", st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, (void *)&eh, (EventRegistrationToken *)bad));
    BAD("add_DefaultAudioCaptureDeviceChanged", st->lpVtbl->add_DefaultAudioCaptureDeviceChanged(st, (void *)&eh, (EventRegistrationToken *)bad));
    other_thread("MediaDevice events", md_thread, st);
}

/* ------------------------------------------------------------------ XAPOs */
typedef struct { float *pPeakLevels, *pRMSLevels; UINT32 ChannelCount; } LEVELS;
typedef struct { IXAPO *x; IXAPOParameters *p; UINT32 cb; BYTE *params; } Fx;
static float fxin[960], fxout[960];
static int fx_process(IXAPO *x, float *in, float *out)
{
    XAPO_PROCESS_BUFFER_PARAMETERS bi = { in, XAPO_BUFFER_VALID, 480 }, bo = { out, XAPO_BUFFER_VALID, 480 };
    IXAPO_Process(x, 1, &bi, 1, &bo, TRUE);
    return 0;
}
static DWORD WINAPI fx_thread(void *arg)
{
    Fx *f = arg;
    IXAPOParameters_GetParameters(f->p, f->params, f->cb);
    fx_process(f->x, fxin, fxin);
    return 0;
}
static void fx_case(const char *name, IUnknown *u, UINT32 cb, int can_set)
{
    char t[96];
    Fx f = { NULL, NULL, cb, malloc(cb) };
    NEED(u && IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&f.x) == S_OK && IUnknown_QueryInterface(u, &IID_IXAPOParameters, (void **)&f.p) == S_OK, "%s", name);
    WAVEFORMATEX w = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
    XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &w, 480 };
    NEED(IXAPO_LockForProcess(f.x, 1, &lp, 1, &lp) == S_OK, "%s LockForProcess", name);
    IXAPOParameters_GetParameters(f.p, f.params, cb);
    if (!strcmp(name, "FXEQ")) {   /* flat by default: it would not touch the samples */
        ((float *)f.params)[1] = 2.0f;   /* Gain0 */
        IXAPOParameters_SetParameters(f.p, f.params, cb);
    }
    fx_process(f.x, fxin, fxin);
    /* these return void: surviving and working afterwards is the check */
    snprintf(t, sizeof t, "%s GetParameters", name);
    if (sel(t)) (void)AV(IXAPOParameters_GetParameters(f.p, bad, cb));
    snprintf(t, sizeof t, "%s SetParameters", name);
    if (can_set && sel(t)) (void)AV(IXAPOParameters_SetParameters(f.p, bad, cb));
    snprintf(t, sizeof t, "%s Process input", name);
    if (sel(t)) (void)AV(fx_process(f.x, (float *)bad, fxout));
    snprintf(t, sizeof t, "%s Process output", name);
    if (sel(t)) (void)AV(fx_process(f.x, fxin, (float *)bad));
    snprintf(t, sizeof t, "%s Process race", name);
    RACE(t, fx_process(f.x, (float *)pg, (float *)pg));
    memset(pg, 0, 4096);
    other_thread(name, fx_thread, &f);
}
typedef struct { float x, y, z; } HRTF_POS;
typedef struct { float element[9]; } HRTF_ORIENT;
typedef struct IHrtfParams IHrtfParams;
struct IHrtfParams { const struct {
    HRESULT (WINAPI *QueryInterface)(IHrtfParams *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IHrtfParams *);
    ULONG (WINAPI *Release)(IHrtfParams *);
    HRESULT (WINAPI *SetSourcePosition)(IHrtfParams *, const HRTF_POS *);
    HRESULT (WINAPI *SetSourceOrientation)(IHrtfParams *, const HRTF_ORIENT *);
} *lpVtbl; };
DEFINE_GUID(IID_IXAPOHrtfParameters_, 0x15b3cd66, 0xe9de, 0x4464, 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55);
static DWORD WINAPI hrtf_thread(void *arg)
{
    IHrtfParams *p = arg;
    HRTF_POS pos = { 0, 0, -1 };
    return (DWORD)p->lpVtbl->SetSourcePosition(p, &pos);
}
static void t_xapo(void)
{
    typedef HRESULT (WINAPI *create_t)(IUnknown **);
    typedef HRESULT (__cdecl *createfx_t)(REFCLSID, IUnknown **, const void *, UINT32);
    HMODULE xa = LoadLibraryA("xaudio2_9.dll"), ha = LoadLibraryA("hrtfapo.dll");
    create_t meter = (create_t)(void *)GetProcAddress(xa, "CreateAudioVolumeMeter"), reverb = (create_t)(void *)GetProcAddress(xa, "CreateAudioReverb");
    createfx_t fx = (createfx_t)(void *)GetProcAddress(xa, "CreateFX");
    NEED(meter && reverb && fx && ha, "xaudio2_9 / hrtfapo exports");
    IUnknown *u = NULL;
    static float pk[2], rms[2];
    CHECK(meter(&u) == S_OK, "CreateAudioVolumeMeter");
    if (u) {
        IXAPOParameters *p = NULL;
        IUnknown_QueryInterface(u, &IID_IXAPOParameters, (void **)&p);
        LEVELS lv = { pk, rms, 2 };
        IXAPO *x = NULL;
        IUnknown_QueryInterface(u, &IID_IXAPO, (void **)&x);
        WAVEFORMATEX w = { WAVE_FORMAT_IEEE_FLOAT, 2, 48000, 48000 * 8, 8, 32, 0 };
        XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS lp = { &w, 480 };
        IXAPO_LockForProcess(x, 1, &lp, 1, &lp);
        for (int i = 0; i < 960; i++) fxin[i] = 0.5f;
        if (sel("VolumeMeter GetParameters")) (void)AV(IXAPOParameters_GetParameters(p, bad, sizeof lv));
        LEVELS lb = { (float *)bad, rms, 2 };
        if (sel("VolumeMeter GetParameters peaks")) (void)AV(IXAPOParameters_GetParameters(p, &lb, sizeof lb));
        if (sel("VolumeMeter Process")) (void)AV(fx_process(x, (float *)bad, (float *)bad));
        Fx f = { x, p, sizeof lv, (BYTE *)&lv };
        fx_process(x, fxin, fxin);
        other_thread("VolumeMeter", fx_thread, &f);
        CHECK(pk[0] == 0.5f && pk[1] == 0.5f, "VolumeMeter still measures (%f %f)", pk[0], pk[1]);
    }
    memset(fxin, 0, sizeof fxin);
    u = NULL;
    CHECK(reverb(&u) == S_OK, "CreateAudioReverb");
    fx_case("Reverb", u, 57, 1);
    static const struct { const char *name; const GUID *id; UINT32 cb; } e[] = {
        { "FXEQ", &CLSID_FXEQ, 12 * 4 }, { "FXMasteringLimiter", &CLSID_FXMasteringLimiter, 2 * 4 },
        { "FXReverb", &CLSID_FXReverb, 2 * 4 }, { "FXEcho", &CLSID_FXEcho, 3 * 4 },
    };
    for (int i = 0; i < 4; i++) {
        u = NULL;
        CHECK(fx(e[i].id, &u, NULL, 0) == S_OK, "CreateFX(%s)", e[i].name);
        fx_case(e[i].name, u, e[i].cb, 1);
    }
    HRESULT (WINAPI *hc)(const void *, IXAPO **) = (void *)GetProcAddress(ha, "CreateHrtfApo");
    IXAPO *h = NULL;
    IHrtfParams *hp = NULL;
    const void *init[2] = { NULL, NULL };
    NEED(hc && hc(init, &h) == S_OK && IXAPO_QueryInterface(h, &IID_IXAPOHrtfParameters_, (void **)&hp) == S_OK, "CreateHrtfApo");
    BAD("HRTF SetSourcePosition", hp->lpVtbl->SetSourcePosition(hp, (HRTF_POS *)bad));
    BAD("HRTF SetSourceOrientation", hp->lpVtbl->SetSourceOrientation(hp, (HRTF_ORIENT *)bad));
    RACE("HRTF SetSourcePosition race", hp->lpVtbl->SetSourcePosition(hp, (HRTF_POS *)pg));
    RACE("HRTF SetSourceOrientation race", hp->lpVtbl->SetSourceOrientation(hp, (HRTF_ORIENT *)pg));
    other_thread("HRTF parameters", hrtf_thread, hp);
}

/* ------------------------------------------------------------------ MCI */
static DWORD WINAPI mci_thread(void *arg)
{
    WCHAR r[32] = L"";
    MCIERROR e = mciSendStringW(L"status tt mode", r, 32, NULL);
    (void)arg;
    return e ? e : !r[0];
}
static void t_mci(void)
{
    BAD("MCI_OPEN", mciSendCommandW(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)bad));
    BAD("MCI_SYSINFO", mciSendCommandW(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_QUANTITY, (DWORD_PTR)bad));
    MCI_OPEN_PARMSW op = { 0 };
    op.lpstrDeviceType = (LPCWSTR)bad;
    BAD("MCI_OPEN device type", mciSendCommandW(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)&op));
    struct { DWORD riff, size, wave, fmt, fmtlen; WORD tag, ch; DWORD rate, bps; WORD align, bits; DWORD data, len; } wh =
        { 0x46464952, 36 + 16000, 0x45564157, 0x20746D66, 16, 1, 1, 8000, 16000, 2, 16, 0x61746164, 16000 };
    static BYTE pcm[16000];
    char dir[MAX_PATH], path[MAX_PATH], cmd[2 * MAX_PATH];
    DWORD n;
    GetTempPathA(sizeof dir, dir);
    snprintf(path, sizeof path, "%stt_lock_faults.wav", dir);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    WriteFile(f, &wh, sizeof wh, &n, NULL);
    WriteFile(f, pcm, sizeof pcm, &n, NULL);
    CloseHandle(f);
    snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias tt", path);
    MCIERROR e = mciSendStringA(cmd, NULL, 0, NULL);
    NEED(!e, "open waveaudio -> %lu", e);
    MCIDEVICEID id = mciGetDeviceIDW(L"tt");
    if (sel("MCI_OPEN read-only parameters")) {
        MCI_OPEN_PARMSA *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
        DWORD o;
        ro->lpstrDeviceType = "waveaudio";
        ro->lpstrElementName = path;
        ro->lpstrAlias = "ttro";
        VirtualProtect(ro, 4096, PAGE_READONLY, &o);
        CHECK(AV(mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)ro)), "read-only MCI_OPEN_PARMS: no access violation");
        CHECK(!mciGetDeviceIDA("ttro"), "the failed open left its alias");
        VirtualProtect(ro, 4096, PAGE_READWRITE, &o);
        e = mciSendCommandA(0, MCI_OPEN, MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS, (DWORD_PTR)ro);
        CHECK(!e && ro->wDeviceID == mciGetDeviceIDA("ttro"), "the retry with writable memory -> %lu", e);
        CHECK(!mciSendStringA("close ttro", NULL, 0, NULL), "close ttro");
    }
    BAD("MCI_STATUS", mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)bad));
    BAD("MCI_SET", mciSendCommandW(id, MCI_SET, MCI_SET_TIME_FORMAT, (DWORD_PTR)bad));
    BAD("MCI_SEEK", mciSendCommandW(id, MCI_SEEK, MCI_TO, (DWORD_PTR)bad));
    BAD("MCI_PLAY from", mciSendCommandW(id, MCI_PLAY, MCI_FROM, (DWORD_PTR)bad));
    BAD("MCI_PLAY notify", mciSendCommandW(id, MCI_PLAY, MCI_NOTIFY, (DWORD_PTR)bad));
    BAD("MCI_INFO", mciSendCommandW(id, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)bad));
    BAD("MCI_GETDEVCAPS", mciSendCommandW(id, MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM, (DWORD_PTR)bad));
    BAD("MCI_STATUS A", mciSendCommandA(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)bad));
    other_thread("MCI", mci_thread, NULL);
    CHECK(!mciSendStringW(L"close tt", NULL, 0, NULL), "close");
    DeleteFileA(path);
}

/* ------------------------------------------------------------------ queued wave / MIDI buffers freed by the program */
static volatile LONG n_done, n_pos;
static void CALLBACK wave_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR a, DWORD_PTR b)
{
    (void)h; (void)inst; (void)a; (void)b;
    if (msg == WOM_DONE || msg == WIM_DATA || msg == MOM_DONE) InterlockedIncrement(&n_done);
    if (msg == MOM_POSITIONCB) InterlockedIncrement(&n_pos);
}
static int wait_done(LONG n)
{
    for (int i = 0; i < 1000 && n_done < n; i++) Sleep(5);
    return n_done == n;
}
static void *page(void) { return VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }

static void wave_out(const char *name, const WAVEFORMATEX *w)
{
    char t[64];
    for (int k = 0; k < 2; k++) {
        snprintf(t, sizeof t, "waveOut %s: %s freed while queued", name, k ? "header" : "data");
        if (!sel(t)) continue;
        HWAVEOUT h = NULL;
        n_done = 0;
        NEED(waveOutOpen(&h, WAVE_MAPPER, w, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "%s: waveOutOpen", t);
        WAVEHDR *hd[4];
        DWORD len = w->nAvgBytesPerSec / 25 / w->nBlockAlign * w->nBlockAlign;   /* 40 ms */
        waveOutPause(h);   /* all are queued before anything plays */
        for (int i = 0; i < 4; i++) {
            hd[i] = page();
            hd[i]->lpData = page();
            hd[i]->dwBufferLength = len;
            CHECK(waveOutPrepareHeader(h, hd[i], sizeof *hd[i]) == 0, "%s: prepare", t);
            if (i < 3) CHECK(waveOutWrite(h, hd[i], sizeof *hd[i]) == 0, "%s: write", t);
        }
        VirtualFree(k ? (void *)hd[1] : hd[1]->lpData, 0, MEM_RELEASE);
        waveOutRestart(h);
        CHECK(wait_done(3), "%s: %ld of 3 WOM_DONE", t, n_done);
        CHECK((hd[2]->dwFlags & (WHDR_DONE | WHDR_INQUEUE)) == WHDR_DONE, "%s: the next buffer's flags %lx", t, hd[2]->dwFlags);
        if (!k) CHECK((hd[1]->dwFlags & (WHDR_DONE | WHDR_INQUEUE)) == WHDR_DONE, "%s: its flags %lx", t, hd[1]->dwFlags);
        CHECK(waveOutWrite(h, hd[3], sizeof *hd[3]) == 0 && wait_done(4), "%s: the stream goes on", t);
        CHECK(waveOutReset(h) == 0 && waveOutClose(h) == 0, "%s: close", t);
    }
}
static void t_waveout(void)
{
    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 }, ulaw = { WAVE_FORMAT_MULAW, 1, 8000, 8000, 1, 8, 0 };
    wave_out("PCM", &pcm);
    wave_out("mu-law", &ulaw);
}
/* what a program changes in a header it has queued counts: loops, flags, length, data */
static void t_wavelive(void)
{
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    static const struct { const char *name; DWORD passes; } c[] = { { "dwLoops", 5 }, { "dwFlags", 3 }, { "dwBufferLength", 0 }, { "lpData", 1 } };
    enum { LEN = 3840 };   /* 20 ms */
    IMMDevice *dev = device();
    Meter *mi = NULL;
    if (dev) IMMDevice_Activate(dev, &IID_IAudioMeterInformation_, CLSCTX_ALL, NULL, (void **)&mi);
    NEED(mi, "meter");
    for (int k = 0; k < 4; k++) {
        if (!sel(c[k].name)) continue;
        HWAVEOUT h = NULL;
        n_done = 0;
        NEED(waveOutOpen(&h, WAVE_MAPPER, &w, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "waveOutOpen");
        WAVEHDR *hd = page();
        short *loud = page();
        for (int i = 0; i < LEN * 8 / 2; i++) loud[i] = 16384;
        hd->lpData = page();   /* silence */
        hd->dwBufferLength = LEN;
        waveOutPause(h);
        CHECK(waveOutPrepareHeader(h, hd, sizeof *hd) == 0, "prepare");
        if (k == 0) { hd->dwFlags |= WHDR_BEGINLOOP | WHDR_ENDLOOP; hd->dwLoops = 1; }
        CHECK(waveOutWrite(h, hd, sizeof *hd) == 0, "write");
        DWORD want = LEN * c[k].passes;
        if (k == 0) hd->dwLoops = 5;
        if (k == 1) { hd->dwLoops = 3; hd->dwFlags |= WHDR_BEGINLOOP | WHDR_ENDLOOP; }
        if (k == 2) want = hd->dwBufferLength = LEN / 2;
        if (k == 3) { hd->lpData = (LPSTR)loud; want = hd->dwBufferLength = LEN * 8; }
        CHECK(waveOutRestart(h) == 0, "restart");
        float pk = 0, m = 0;
        for (int i = 0; i < 1000 && !n_done; i++) { Sleep(5); if (mi->lpVtbl->GetPeakValue(mi, &m) == S_OK && m > pk) pk = m; }
        MMTIME t = { 0 };
        t.wType = TIME_BYTES;
        CHECK(waveOutGetPosition(h, &t, sizeof t) == 0 && t.wType == TIME_BYTES && t.u.cb == want, "%s changed while queued: %lu bytes played, want %lu", c[k].name, t.u.cb, want);
        CHECK(n_done == 1 && (hd->dwFlags & (WHDR_DONE | WHDR_INQUEUE)) == WHDR_DONE, "%s: done %ld flags %lx", c[k].name, n_done, hd->dwFlags);
        if (k == 3) CHECK(pk > 0.4f, "lpData changed while queued: peak %f", pk);
        CHECK(waveOutReset(h) == 0 && waveOutClose(h) == 0, "close");
    }
    if (sel("waveIn lpData and dwBufferLength")) {
        HWAVEIN h = NULL;
        n_done = 0;
        NEED(waveInOpen(&h, WAVE_MAPPER, &w, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "waveInOpen");
        WAVEHDR *hd = page();
        BYTE *a = page(), *b = page();
        memset(a, 0x55, 7680);
        memset(b, 0x55, 7680);
        hd->lpData = (LPSTR)a;
        hd->dwBufferLength = 7680;
        CHECK(waveInPrepareHeader(h, hd, sizeof *hd) == 0 && waveInAddBuffer(h, hd, sizeof *hd) == 0, "add");
        hd->lpData = (LPSTR)b;
        hd->dwBufferLength = 3840;
        CHECK(waveInStart(h) == 0 && wait_done(1), "waveIn: %ld WIM_DATA", n_done);
        CHECK(hd->dwBytesRecorded == 3840, "waveIn: dwBufferLength changed while queued: %lu bytes", hd->dwBytesRecorded);
        CHECK(a[0] == 0x55 && a[3839] == 0x55 && b[0] != 0x55 && b[3839] != 0x55 && b[3840] == 0x55, "waveIn: lpData changed while queued: %02x %02x %02x %02x", a[0], b[0], b[3839], b[3840]);
        CHECK(waveInReset(h) == 0 && waveInClose(h) == 0, "close");
    }
}
static void t_wavein(void)
{
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    char t[64];
    for (int k = 0; k < 2; k++) {
        snprintf(t, sizeof t, "waveIn: %s freed while queued", k ? "header" : "data");
        if (!sel(t)) continue;
        HWAVEIN h = NULL;
        n_done = 0;
        NEED(waveInOpen(&h, WAVE_MAPPER, &w, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "%s: waveInOpen", t);
        WAVEHDR *hd[4];
        for (int i = 0; i < 4; i++) {
            hd[i] = page();
            hd[i]->lpData = page();
            hd[i]->dwBufferLength = 7680;   /* 40 ms */
            CHECK(waveInPrepareHeader(h, hd[i], sizeof *hd[i]) == 0, "%s: prepare", t);
            if (i < 3) CHECK(waveInAddBuffer(h, hd[i], sizeof *hd[i]) == 0, "%s: add", t);
        }
        VirtualFree(k ? (void *)hd[1] : hd[1]->lpData, 0, MEM_RELEASE);
        waveInStart(h);
        CHECK(wait_done(3), "%s: %ld of 3 WIM_DATA", t, n_done);
        CHECK((hd[2]->dwFlags & (WHDR_DONE | WHDR_INQUEUE)) == WHDR_DONE && hd[2]->dwBytesRecorded == 7680, "%s: the next buffer %lx %lu", t, hd[2]->dwFlags, hd[2]->dwBytesRecorded);
        if (!k) CHECK((hd[1]->dwFlags & (WHDR_DONE | WHDR_INQUEUE)) == WHDR_DONE && !hd[1]->dwBytesRecorded, "%s: it %lx %lu", t, hd[1]->dwFlags, hd[1]->dwBytesRecorded);
        CHECK(waveInAddBuffer(h, hd[3], sizeof *hd[3]) == 0 && wait_done(4), "%s: the stream goes on", t);
        CHECK(waveInReset(h) == 0 && waveInClose(h) == 0, "%s: close", t);
    }
    if (sel("waveIn: the buffer's second page freed, in the middle of a frame")) {
        HWAVEIN h = NULL;
        DWORD o;
        n_done = 0;
        NEED(waveInOpen(&h, WAVE_MAPPER, &w, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "waveInOpen");
        WAVEHDR *hd = page();
        BYTE *d = page();
        hd->lpData = (LPSTR)d + 4096 - 402;
        hd->dwBufferLength = 4000;
        CHECK(waveInPrepareHeader(h, hd, sizeof *hd) == 0 && waveInAddBuffer(h, hd, sizeof *hd) == 0, "add");
        VirtualProtect(d + 4096, 4096, PAGE_NOACCESS, &o);
        CHECK(waveInStart(h) == 0 && wait_done(1), "%ld of 1 WIM_DATA", n_done);
        CHECK(hd->dwBytesRecorded == 400, "%lu bytes recorded, want the 100 whole frames", hd->dwBytesRecorded);
        CHECK(waveInReset(h) == 0 && waveInClose(h) == 0, "close");
    }
}
static void t_midistream(void)
{
    static const DWORD ev[] = { 0, 0, 0x007F4590, 24, 0, 0x00004580, 24, 0, MEVT_F_LONG | 8, 0x7F7F06F0, 0xF7010001 };
    char t[64];
    for (int k = 0; k < 2; k++) {
        snprintf(t, sizeof t, "midiStream: %s freed while queued", k ? "header" : "events");
        if (!sel(t)) continue;
        HMIDISTRM s = NULL;
        UINT dev = 0;
        n_done = 0;
        MMRESULT mr = midiStreamOpen(&s, &dev, 1, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION);
        NEED(mr == 0, "%s: midiStreamOpen -> %u", t, mr);
        MIDIHDR *hd[4];
        for (int i = 0; i < 4; i++) {
            hd[i] = page();
            hd[i]->lpData = page();
            memcpy(hd[i]->lpData, ev, sizeof ev);
            hd[i]->dwBufferLength = hd[i]->dwBytesRecorded = sizeof ev;
            CHECK(midiOutPrepareHeader((HMIDIOUT)s, hd[i], sizeof *hd[i]) == 0, "%s: prepare", t);
            if (i < 3) CHECK(midiStreamOut(s, hd[i], sizeof *hd[i]) == 0, "%s: queue", t);   /* a new stream is paused */
        }
        VirtualFree(k ? (void *)hd[1] : hd[1]->lpData, 0, MEM_RELEASE);
        CHECK(midiStreamRestart(s) == 0, "%s: restart", t);
        CHECK(wait_done(3), "%s: %ld of 3 MOM_DONE", t, n_done);
        CHECK((hd[2]->dwFlags & (MHDR_DONE | MHDR_INQUEUE)) == MHDR_DONE, "%s: the next buffer's flags %lx", t, hd[2]->dwFlags);
        if (!k) CHECK((hd[1]->dwFlags & (MHDR_DONE | MHDR_INQUEUE)) == MHDR_DONE, "%s: its flags %lx", t, hd[1]->dwFlags);
        CHECK(midiStreamOut(s, hd[3], sizeof *hd[3]) == 0 && wait_done(4), "%s: the stream goes on", t);
        CHECK(midiStreamClose(s) == 0, "%s: close", t);
    }
    if (sel("midiStreamStop with a freed header")) {
        HMIDISTRM s = NULL;
        UINT dev = 0;
        n_done = 0;
        NEED(midiStreamOpen(&s, &dev, 1, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "midiStreamOpen");
        MIDIHDR *h = page();
        h->lpData = page();
        memcpy(h->lpData, ev, sizeof ev);
        h->dwBufferLength = h->dwBytesRecorded = sizeof ev;
        CHECK(midiOutPrepareHeader((HMIDIOUT)s, h, sizeof *h) == 0 && midiStreamOut(s, h, sizeof *h) == 0, "queue");
        VirtualFree(h, 0, MEM_RELEASE);
        CHECK(midiStreamStop(s) == 0 && wait_done(1), "midiStreamStop returns the header");
        CHECK(midiStreamClose(s) == 0, "close");
    }
    if (sel("midiStream lpData and dwBytesRecorded changed while queued")) {
        static const DWORD nop = MEVT_F_CALLBACK | (DWORD)MEVT_NOP << 24;
        HMIDISTRM s = NULL;
        UINT dev = 0;
        n_done = n_pos = 0;
        NEED(midiStreamOpen(&s, &dev, 1, (DWORD_PTR)wave_cb, 0, CALLBACK_FUNCTION) == 0, "midiStreamOpen");
        MIDIHDR *h = page();
        DWORD *cb = page();
        for (int i = 0; i < 4; i++) cb[3 * i + 2] = nop;   /* four events that call back, at once */
        h->lpData = page();
        memcpy(h->lpData, ev, sizeof ev);
        h->dwBufferLength = h->dwBytesRecorded = 48;
        CHECK(midiOutPrepareHeader((HMIDIOUT)s, h, sizeof *h) == 0 && midiStreamOut(s, h, sizeof *h) == 0, "queue");
        h->lpData = (LPSTR)cb;
        h->dwBytesRecorded = 36;
        CHECK(midiStreamRestart(s) == 0 && wait_done(1), "%ld MOM_DONE", n_done);
        CHECK(n_pos == 3, "%ld MOM_POSITIONCB, want 3", n_pos);
        CHECK(midiStreamClose(s) == 0, "close");
    }
}

/* MIDI input on the in-process virtual port pair. The sends run on their own thread: a fault there is the runtime's */
static struct { HMIDIIN in; HMIDIOUT out; MIDIHDR ih, oh; ULONGLONG until; LONG sent; } mi_;
static DWORD WINAPI midi_send_thread(void *arg)
{
    (void)arg;
    do {
        midiInAddBuffer(mi_.in, &mi_.ih, sizeof mi_.ih);   /* refused while the page has no access */
        if (midiOutLongMsg(mi_.out, &mi_.oh, sizeof mi_.oh)) return 1;
        mi_.sent++;
    } while (GetTickCount64() < mi_.until);
    return 0;
}
static void CALLBACK midi_in_cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR a, DWORD_PTR b)
{
    (void)h; (void)inst; (void)a; (void)b;
    if (msg == MIM_LONGDATA) InterlockedIncrement(&n_done);
}
static void t_midiin(void)
{
    enum { LEN = 60 * 1024 };   /* its last page comes and goes: the copy takes a while to get there */
    static BYTE sysex[LEN];
    SetEnvironmentVariableA("TITANIA_VIRTUAL_MIDI", "1");
    memset(sysex, 1, sizeof sysex);
    sysex[0] = 0xF0;
    sysex[LEN - 1] = 0xF7;
    flip = pg + LEN - 4096;
    NEED(midiInGetNumDevs() >= 1 && midiInOpen(&mi_.in, 0, (DWORD_PTR)midi_in_cb, 0, CALLBACK_FUNCTION) == 0, "midiInOpen");
    NEED(midiOutOpen(&mi_.out, midiOutGetNumDevs() - 1, 0, 0, CALLBACK_NULL) == 0, "midiOutOpen");
    mi_.oh.lpData = (LPSTR)sysex;
    mi_.ih.lpData = (LPSTR)pg;
    mi_.oh.dwBufferLength = mi_.ih.dwBufferLength = LEN;
    CHECK(midiOutPrepareHeader(mi_.out, &mi_.oh, sizeof mi_.oh) == 0 && midiInPrepareHeader(mi_.in, &mi_.ih, sizeof mi_.ih) == 0 && midiInStart(mi_.in) == 0, "prepare, start");
    if (sel("midiIn buffer race")) {
        n_done = 0;
        flip_stop = 0;
        mi_.until = GetTickCount64() + 100;
        HANDLE f = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
        other_thread("midiOutLongMsg", midi_send_thread, NULL);
        flip_stop = 1;
        CHECK(WaitForSingleObject(f, 10000) == WAIT_OBJECT_0, "flipper thread");
        CloseHandle(f);
        CHECK(n_done > 0, "%ld sent, %ld delivered", mi_.sent, n_done);
        midiInReset(mi_.in);
        midiInStart(mi_.in);
        memset(pg, 0, LEN);
        n_done = 0;
        mi_.until = 0;
        other_thread("midiOutLongMsg", midi_send_thread, NULL);
        CHECK(n_done == 1 && mi_.ih.dwBytesRecorded == LEN && !memcmp(pg, sysex, LEN), "a delivery after the race: %ld, %lu bytes", n_done, mi_.ih.dwBytesRecorded);
    }
    if (sel("midiInReset with a freed header")) {
        MIDIHDR *h = page();
        h->lpData = page();
        h->dwBufferLength = 64;
        CHECK(midiInPrepareHeader(mi_.in, h, sizeof *h) == 0 && midiInAddBuffer(mi_.in, h, sizeof *h) == 0, "add");
        VirtualFree(h, 0, MEM_RELEASE);
        CHECK(midiInReset(mi_.in) == 0, "midiInReset");
    }
    CHECK(midiInReset(mi_.in) == 0 && midiInClose(mi_.in) == 0 && midiOutClose(mi_.out) == 0, "close");
}

/* ------------------------------------------------------------------ mmio, msacm, multimedia drivers */
static LRESULT CALLBACK io_proc(LPSTR info, UINT msg, LPARAM a, LPARAM b)
{
    MMIOINFO *mi = (MMIOINFO *)info;
    switch (msg) {
    case MMIOM_READ: case MMIOM_WRITE: case MMIOM_WRITEFLUSH: mi->lDiskOffset += (LONG)b; return b;   /* endless data, never touched */
    case MMIOM_SEEK: return mi->lDiskOffset = (LONG)a;
    default: return 0;
    }
}
static void t_mmio(void)
{
    char tmp[4096];
    memset(tmp, 7, sizeof tmp);
    MMIOINFO mi = { 0 };
    mi.pIOProc = io_proc;   /* a file of the program's own: the runtime copies between its buffer and the procedure */
    mi.pchBuffer = (HPSTR)pg;
    mi.cchBuffer = 4096;
    HMMIO h = mmioOpenA(NULL, &mi, MMIO_READWRITE);
    NEED(h, "mmioOpen with a procedure");
    CHECK(mmioRead(h, tmp, 16) == 16 && mmioGetInfo(h, &mi, 0) == 0, "mmioRead");
    RACE("mmioRead", (mmioSeek(h, 0, SEEK_SET), mmioRead(h, tmp, 4096)));
    RACE("mmioRead fill", (mmioSeek(h, 65536, SEEK_SET), mmioRead(h, tmp, 1), mmioSeek(h, 0, SEEK_SET), mmioRead(h, tmp, 1)));
    mi.dwFlags |= MMIO_DIRTY;
    mi.lBufOffset = 0;
    mi.pchNext = mi.pchEndRead = (HPSTR)pg + 4096;
    RACE("mmioFlush", (mmioSetInfo(h, &mi, 0), mmioFlush(h, 0)));
    CHECK(mmioSetInfo(h, &mi, 0) == 0 && mmioFlush(h, 0) == 0, "mmioFlush still works");
    mmioClose(h, 0);

    memset(&mi, 0, sizeof mi);
    mi.fccIOProc = FOURCC_MEM;
    mi.pchBuffer = (HPSTR)pg;
    mi.cchBuffer = 4096;
    h = mmioOpenA(NULL, &mi, MMIO_READWRITE);
    NEED(h, "mmioOpen of a memory file");
    RACE("mmioWrite memory file", (mmioSeek(h, 0, SEEK_SET), mmioWrite(h, tmp, 4096)));
    CHECK(mmioSeek(h, 0, SEEK_SET) == 0 && mmioWrite(h, tmp, 4096) == 4096, "the memory file still works");
    mmioClose(h, 0);
}
static DWORD WINAPI acm_close_thread(void *has) { return acmStreamClose((HACMSTREAM)has, 0); }
static void t_msacm(void)
{
    WAVEFORMATEX a = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 }, b = { WAVE_FORMAT_PCM, 1, 16000, 32000, 2, 16, 0 };
    static BYTE buf[4096];
    for (int k = 0; k < 2; k++) {
        HACMSTREAM has = NULL;
        NEED(acmStreamOpen(&has, NULL, &a, &b, NULL, 0, 0, ACM_STREAMOPENF_NONREALTIME) == 0, "acmStreamOpen");
        ACMSTREAMHEADER h = { 0 };
        h.cbStruct = sizeof h;
        h.pbSrc = k ? buf : pg;
        h.cbSrcLength = 1024;
        h.pbDst = k ? pg : buf;
        h.cbDstLength = 4096;
        CHECK(acmStreamPrepareHeader(has, &h, 0) == 0, "acmStreamPrepareHeader");
        RACE(k ? "acmStreamConvert output" : "acmStreamConvert input", acmStreamConvert(has, &h, 0));
        CHECK(acmStreamConvert(has, &h, 0) == 0, "acmStreamConvert after the faults");
        h.cbSrcLength = 1024;
        h.cbDstLength = 4096;
        CHECK(acmStreamUnprepareHeader(has, &h, 0) == 0, "acmStreamUnprepareHeader");
        other_thread("acmStreamClose", acm_close_thread, has);
    }
}

typedef LRESULT (WINAPI *driverproc_t)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM);
#pragma pack(push, 1)   /* msacmdrv.h: all of them */
typedef struct { DWORD cbStruct; void *src, *dst, *flt; DWORD_PTR cb, inst; DWORD fdwOpen, fdwDriver; DWORD_PTR dwDriver; HANDLE has; } DRVINST;
typedef struct {
    DWORD cbStruct, fdwStatus; DWORD_PTR dwUser;
    BYTE *pbSrc; DWORD cbSrcLength, cbSrcLengthUsed; DWORD_PTR dwSrcUser;
    BYTE *pbDst; DWORD cbDstLength, cbDstLengthUsed; DWORD_PTR dwDstUser;
    DWORD fdwConvert; void *next; DWORD fdwDriver; DWORD_PTR dwDriver; DWORD fdwPrepared; DWORD_PTR dwPrepared;
    BYTE *pbPreparedSrc; DWORD cbPreparedSrcLength; BYTE *pbPreparedDst; DWORD cbPreparedDstLength;
} DRVHDR;
#pragma pack(pop)
static struct { driverproc_t dp; DWORD_PTR id; DRVINST *in; DRVHDR *h; } dc;
static DWORD WINAPI drv_thread(void *arg) { (void)arg; return (DWORD)dc.dp(dc.id, NULL, 0x6000 + 79 /* ACMDM_STREAM_CONVERT */, (LPARAM)dc.in, (LPARAM)dc.h); }
static void t_drivers(void)
{
    static BYTE buf[4096];
    WAVEFORMATEX pcm = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 }, ulaw = { WAVE_FORMAT_MULAW, 1, 8000, 8000, 1, 8, 0 };
    HMODULE m = LoadLibraryA("msg711.acm");
    driverproc_t dp = m ? (driverproc_t)(void *)GetProcAddress(m, "DriverProc") : NULL;
    NEED(dp, "msg711.acm");
    DWORD_PTR id = (DWORD_PTR)dp(0, NULL, DRV_OPEN, 0, 0);
    DRVINST in = { sizeof in, &pcm, &ulaw, NULL, 0, 0, 0, 0, 0, NULL };
    NEED(id && dp(id, NULL, 0x6000 + 76 /* ACMDM_STREAM_OPEN */, (LPARAM)&in, 0) == 0, "msg711 open");
    for (int k = 0; k < 2; k++) {
        DRVHDR h = { 0 };
        h.cbStruct = sizeof h;
        h.pbSrc = k ? buf : pg;
        h.cbSrcLength = 2048;
        h.pbDst = k ? pg : buf;
        h.cbDstLength = 2048;
        RACE(k ? "msg711 convert output" : "msg711 convert input", dp(id, NULL, 0x6000 + 79, (LPARAM)&in, (LPARAM)&h));
        dc.dp = dp; dc.id = id; dc.in = &in; dc.h = &h;
        other_thread("msg711", drv_thread, NULL);
    }
    m = LoadLibraryA("mciwave.dll");
    dp = m ? (driverproc_t)(void *)GetProcAddress(m, "DriverProc") : NULL;
    NEED(dp, "mciwave.dll");
    id = (DWORD_PTR)dp(0, NULL, DRV_OPEN, 0, 0);
    MCI_STATUS_PARMS *st = (MCI_STATUS_PARMS *)pg;
    st->dwItem = MCI_STATUS_MODE;
    RACE("mciwave MCI_STATUS", dp(id, NULL, MCI_STATUS, MCI_STATUS_ITEM, (LPARAM)pg));
    RACE("mciwave MCI_SEEK", dp(id, NULL, MCI_SEEK, MCI_TO, (LPARAM)pg));
    RACE("mciwave MCI_SET", dp(id, NULL, MCI_SET, MCI_SET_TIME_FORMAT, (LPARAM)pg));
    MCI_STATUS_PARMS s2 = { 0, 0, MCI_STATUS_MODE, 0 };
    CHECK(dp(id, NULL, MCI_STATUS, MCI_STATUS_ITEM, (LPARAM)&s2) == 0 && s2.dwReturn, "mciwave still answers");
}

/* ------------------------------------------------------------------ DirectSound */
typedef struct { IMediaBuffer iface; BYTE *data; DWORD len; LONG refs; } MBuf;
static HRESULT WINAPI mb_qi(IMediaBuffer *b, REFIID r, void **o) { (void)r; *o = b; return S_OK; }
static ULONG WINAPI mb_addref(IMediaBuffer *b) { return InterlockedIncrement(&((MBuf *)b)->refs); }
static ULONG WINAPI mb_release(IMediaBuffer *b) { return InterlockedDecrement(&((MBuf *)b)->refs); }
static HRESULT WINAPI mb_setlen(IMediaBuffer *b, DWORD n) { ((MBuf *)b)->len = n; return S_OK; }
static HRESULT WINAPI mb_max(IMediaBuffer *b, DWORD *n) { (void)b; *n = 4096; return S_OK; }
static HRESULT WINAPI mb_get(IMediaBuffer *b, BYTE **p, DWORD *n) { if (p) *p = ((MBuf *)b)->data; if (n) *n = ((MBuf *)b)->len; return S_OK; }
static IMediaBufferVtbl mb_vtbl = { mb_qi, mb_addref, mb_release, mb_setlen, mb_max, mb_get };
DEFINE_GUID(FMT_WAVEFORMATEX_, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(MT_AUDIO_, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(ST_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
static BYTE dmo_buf[4096];
static DWORD WINAPI dmo_thread(void *ip) { HRESULT hr = IMediaObjectInPlace_Process((IMediaObjectInPlace *)ip, 1024, dmo_buf, 0, 0); return FAILED(hr) ? (DWORD)hr : 0; }

static void t_dsound(void)
{
    IDirectSound8 *ds = NULL;
    NEED(DirectSoundCreate8(NULL, &ds, NULL) == DS_OK, "DirectSoundCreate8");
    IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 }, w2 = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    DSBUFFERDESC pd = { sizeof pd, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D, 0, 0, NULL, { 0 } }, d3 = { sizeof d3, DSBCAPS_CTRL3D, 22050, 0, &w, { 0 } },
                 df = { sizeof df, DSBCAPS_CTRLFX, 44100, 0, &w2, { 0 } };
    IDirectSoundBuffer *prim = NULL, *b = NULL, *fb = NULL;
    IDirectSoundBuffer8 *f8 = NULL;
    IDirectSound3DBuffer *b3 = NULL;
    IDirectSound3DListener *li = NULL;
    NEED(IDirectSound8_CreateSoundBuffer(ds, &pd, &prim, NULL) == DS_OK && IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&li) == S_OK, "listener");
    NEED(IDirectSound8_CreateSoundBuffer(ds, &d3, &b, NULL) == DS_OK && IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DBuffer, (void **)&b3) == S_OK, "3D buffer");
    NEED(IDirectSound8_CreateSoundBuffer(ds, &df, &fb, NULL) == DS_OK && IDirectSoundBuffer_QueryInterface(fb, &IID_IDirectSoundBuffer8, (void **)&f8) == S_OK, "FX buffer");
    DSEFFECTDESC e = { sizeof e, 0, GUID_DSFX_STANDARD_PARAMEQ, 0, 0 };
    DWORD r = 0;
    CHECK(SUCCEEDED(IDirectSoundBuffer8_SetFX(f8, 1, &e, &r)), "SetFX");

    ((DS3DBUFFER *)pg)->dwSize = sizeof(DS3DBUFFER);
    RACE("3DBuffer GetAllParameters", IDirectSound3DBuffer_GetAllParameters(b3, (DS3DBUFFER *)pg));
    RACE("3DBuffer GetPosition", IDirectSound3DBuffer_GetPosition(b3, (D3DVECTOR *)pg));
    RACE("3DBuffer GetConeAngles", IDirectSound3DBuffer_GetConeAngles(b3, (DWORD *)pg, (DWORD *)pg + 1));
    RACE("3DBuffer GetMinDistance", IDirectSound3DBuffer_GetMinDistance(b3, (float *)pg));
    ((DS3DLISTENER *)pg)->dwSize = sizeof(DS3DLISTENER);
    RACE("Listener GetAllParameters", IDirectSound3DListener_GetAllParameters(li, (DS3DLISTENER *)pg));
    RACE("Listener GetOrientation", IDirectSound3DListener_GetOrientation(li, (D3DVECTOR *)pg, (D3DVECTOR *)pg + 1));
    RACE("Listener GetDopplerFactor", IDirectSound3DListener_GetDopplerFactor(li, (float *)pg));
    IUnknown *u = NULL;
    *(GUID *)pg = GUID_DSFX_STANDARD_PARAMEQ;
    RACE("GetObjectInPath", (IDirectSoundBuffer8_GetObjectInPath(f8, (GUID *)pg, 0, &IID_IDirectSoundFXParamEq, (void **)&u) == DS_OK ? (void)IUnknown_Release(u) : (void)0));
    RACE("CreateSoundBuffer primary", (IDirectSound8_CreateSoundBuffer(ds, &pd, (IDirectSoundBuffer **)pg, NULL) == DS_OK ? (void)IDirectSoundBuffer_Release(prim) : (void)0));
    RACE("DuplicateSoundBuffer", (IDirectSound8_DuplicateSoundBuffer(ds, b, (IDirectSoundBuffer **)pg) == DS_OK ? (void)IDirectSoundBuffer_Release(*(IDirectSoundBuffer **)pg) : (void)0));
    D3DVECTOR v;
    CHECK(IDirectSound3DBuffer_GetPosition(b3, &v) == DS_OK, "the device still works");

    IMediaObject *mo = NULL;
    IMediaObjectInPlace *ip = NULL;
    NEED(CoCreateInstance(&GUID_DSFX_STANDARD_GARGLE, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo) == S_OK &&
         IMediaObject_QueryInterface(mo, &IID_IMediaObjectInPlace, (void **)&ip) == S_OK, "gargle DMO");
    DMO_MEDIA_TYPE mt = { MT_AUDIO_, ST_PCM_, TRUE, FALSE, 4, FMT_WAVEFORMATEX_, NULL, sizeof w2, (BYTE *)&w2 };
    NEED(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK && IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "DMO types");
    BAD("IMediaObjectInPlace::Process", IMediaObjectInPlace_Process(ip, 1024, bad, 0, 0));
    RACE("IMediaObjectInPlace::Process race", IMediaObjectInPlace_Process(ip, 1024, pg, 0, 0));
    static BYTE src[4096];
    MBuf in = { { &mb_vtbl }, src, 1024, 1 }, out = { { &mb_vtbl }, bad, 0, 1 };
    DMO_OUTPUT_DATA_BUFFER ob = { &out.iface, 0, 0, 0 };
    DWORD st;
    if (sel("IMediaObject::ProcessOutput")) {
        CHECK(IMediaObject_ProcessInput(mo, 0, &in.iface, 0, 0, 0) == S_OK, "ProcessInput");
        volatile HRESULT hr = S_OK;
        int av = AV(hr = IMediaObject_ProcessOutput(mo, 0, 1, &ob, &st));
        CHECK(av || FAILED(hr), "ProcessOutput accepted a bad buffer");
    }
    out.data = pg;
    RACE("IMediaObject::ProcessOutput race", (IMediaObject_Flush(mo), out.len = 0, IMediaObject_ProcessInput(mo, 0, &in.iface, 0, 0, 0), IMediaObject_ProcessOutput(mo, 0, 1, &ob, &st)));
    IMediaObject_Flush(mo);
    CHECK(in.refs == 1, "the effect keeps %ld references to the input buffer after Flush", in.refs - 1);
    other_thread("gargle DMO", dmo_thread, ip);
}

/* ------------------------------------------------------------------ DirectMusic */
static void t_dmusic(void)
{
    IDirectMusic8 *dm = NULL;
    IDirectMusicBuffer *mb = NULL;
    NEED(CoCreateInstance(&CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic8, (void **)&dm) == S_OK, "DirectMusic8");
    DMUS_BUFFERDESC bd = { 0 };
    bd.dwSize = sizeof bd;
    bd.cbBuffer = 1024;
    NEED(IDirectMusic8_CreateMusicBuffer(dm, &bd, &mb, NULL) == S_OK, "CreateMusicBuffer");
    CHECK(IDirectMusicBuffer_PackStructured(mb, 100000, 1, 0x007F3C90) == S_OK, "PackStructured");
    REFERENCE_TIME rt;
    DWORD grp, len;
    BYTE *p;
    RACE("Buffer GetNextEvent", (IDirectMusicBuffer_ResetReadPtr(mb), IDirectMusicBuffer_GetNextEvent(mb, (REFERENCE_TIME *)pg, &grp, &len, &p)));
    RACE("Buffer GetRawBufferPtr", IDirectMusicBuffer_GetRawBufferPtr(mb, (BYTE **)pg));
    RACE("Buffer GetStartTime", IDirectMusicBuffer_GetStartTime(mb, (REFERENCE_TIME *)pg));
    RACE("Buffer GetUsedBytes", IDirectMusicBuffer_GetUsedBytes(mb, (DWORD *)pg));
    RACE("Buffer GetMaxBytes", IDirectMusicBuffer_GetMaxBytes(mb, (DWORD *)pg));
    RACE("Buffer GetBufferFormat", IDirectMusicBuffer_GetBufferFormat(mb, (GUID *)pg));
    RACE("Buffer PackUnstructured", (IDirectMusicBuffer_Flush(mb), IDirectMusicBuffer_PackUnstructured(mb, 0, 1, 256, pg)));
    IDirectMusicBuffer_Flush(mb);
    CHECK(IDirectMusicBuffer_PackStructured(mb, 5, 1, 0x007F3C90) == S_OK && IDirectMusicBuffer_ResetReadPtr(mb) == S_OK &&
          IDirectMusicBuffer_GetNextEvent(mb, &rt, &grp, &len, &p) == S_OK && len == 3, "the buffer still works");

    IDirectMusicSynth8 *sy = NULL;
    IDirectMusicSynthSink *sk = NULL;
    NEED(CoCreateInstance(&CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynth8, (void **)&sy) == S_OK, "Synth8");
    NEED(CoCreateInstance(&CLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSynthSink, (void **)&sk) == S_OK, "SynthSink");
    DMUS_PORTPARAMS8 *pp = (DMUS_PORTPARAMS8 *)pg;
    memset(pp, 0, sizeof *pp);
    pp->dwSize = sizeof *pp;
    pp->dwValidParams = DMUS_PORTPARAMS_AUDIOCHANNELS | DMUS_PORTPARAMS_SAMPLERATE | DMUS_PORTPARAMS_VOICES;
    pp->dwAudioChannels = 2;
    pp->dwSampleRate = 44100;
    pp->dwVoices = 32;
    DMUS_PORTPARAMS8 good = *pp;
    RACE("Synth Open", (IDirectMusicSynth8_Close(sy), IDirectMusicSynth8_Open(sy, pp)));
    IDirectMusicSynth8_Close(sy);
    NEED(IDirectMusicSynth8_Open(sy, &good) == S_OK && IDirectMusicSynth8_SetSynthSink(sy, sk) == S_OK && IDirectMusicSynth8_Activate(sy, TRUE) == S_OK, "synth");
    RACE("Synth Render", IDirectMusicSynth8_Render(sy, (short *)pg, 512, 0));
    RACE("Synth GetChannelPriority", IDirectMusicSynth8_GetChannelPriority(sy, 1, 0, (DWORD *)pg));
    static short pcm[1024];
    CHECK(IDirectMusicSynth8_Render(sy, pcm, 512, 0) == S_OK, "the synth still renders");
    RACE("SynthSink GetDesiredBufferSize", IDirectMusicSynthSink_GetDesiredBufferSize(sk, (DWORD *)pg));

#ifndef _WIN64   /* Windows 11 has dmime.dll and dmstyle.dll for 32-bit programs only */
    IDirectMusicSegment8 *sg = NULL;
    NEED(CoCreateInstance(&CLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSegment8, (void **)&sg) == S_OK, "Segment8");
    MUSIC_TIME mtm;
    RACE("Segment GetLength", IDirectMusicSegment8_GetLength(sg, (MUSIC_TIME *)pg));
    RACE("Segment GetRepeats", IDirectMusicSegment8_GetRepeats(sg, (DWORD *)pg));
    RACE("Segment GetDefaultResolution", IDirectMusicSegment8_GetDefaultResolution(sg, (DWORD *)pg));
    RACE("Segment GetStartPoint", IDirectMusicSegment8_GetStartPoint(sg, (MUSIC_TIME *)pg));
    RACE("Segment GetLoopPoints", IDirectMusicSegment8_GetLoopPoints(sg, (MUSIC_TIME *)pg, &mtm));
    IDirectMusicSegmentState8 *ss = NULL;
    NEED(CoCreateInstance(&CLSID_DirectMusicSegmentState, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicSegmentState8, (void **)&ss) == S_OK, "SegmentState8");
    RACE("SegmentState GetRepeats", IDirectMusicSegmentState8_GetRepeats(ss, (DWORD *)pg));
    RACE("SegmentState GetStartTime", IDirectMusicSegmentState8_GetStartTime(ss, (MUSIC_TIME *)pg));
    RACE("SegmentState GetSeek", IDirectMusicSegmentState8_GetSeek(ss, (MUSIC_TIME *)pg));
    RACE("SegmentState GetStartPoint", IDirectMusicSegmentState8_GetStartPoint(ss, (MUSIC_TIME *)pg));

    IDirectMusicPerformance8 *pf = NULL;
    NEED(CoCreateInstance(&CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicPerformance8, (void **)&pf) == S_OK, "Performance8");
    RACE("Performance GetPrepareTime", IDirectMusicPerformance8_GetPrepareTime(pf, (DWORD *)pg));
    RACE("Performance GetBumperLength", IDirectMusicPerformance8_GetBumperLength(pf, (DWORD *)pg));
    static const struct { const char *n; const GUID *g; DWORD cb; } gp[] = {
        { "MasterTempo", &GUID_PerfMasterTempo, 4 }, { "MasterVolume", &GUID_PerfMasterVolume, 4 }, { "MasterGrooveLevel", &GUID_PerfMasterGrooveLevel, 1 }, { "AutoDownload", &GUID_PerfAutoDownload, 4 },
    };
    for (int i = 0; i < 4; i++) {
        char t[64];
        snprintf(t, sizeof t, "Performance GetGlobalParam %s", gp[i].n);
        RACE(t, IDirectMusicPerformance8_GetGlobalParam(pf, gp[i].g, pg, gp[i].cb));
        *(float *)pg = 1.0f;
        snprintf(t, sizeof t, "Performance SetGlobalParam %s", gp[i].n);
        RACE(t, IDirectMusicPerformance8_SetGlobalParam(pf, gp[i].g, pg, gp[i].cb));
    }
    IDirectMusicStyle8 *sty = NULL;
    NEED(CoCreateInstance(&CLSID_DirectMusicStyle, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusicStyle8, (void **)&sty) == S_OK, "Style8");
    RACE("Style GetTimeSignature", IDirectMusicStyle8_GetTimeSignature(sty, (DMUS_TIMESIGNATURE *)pg));
    RACE("Style GetTempo", IDirectMusicStyle8_GetTempo(sty, (double *)pg));
#endif
}

/* ------------------------------------------------------------------ main */
static const struct { const char *name; void (*fn)(void); } cases[] = {
    { "wasapi", t_wasapi }, { "spatial", t_spatial }, { "avrt", t_avrt }, { "mediadevice", t_mediadevice }, { "xapo", t_xapo }, { "mci", t_mci },
    { "waveout", t_waveout }, { "wavelive", t_wavelive }, { "midiin", t_midiin }, { "wavein", t_wavein }, { "midistream", t_midistream }, { "mmio", t_mmio }, { "msacm", t_msacm }, { "drivers", t_drivers },
    { "dsound", t_dsound }, { "dmusic", t_dmusic },
};
enum { NCASES = sizeof cases / sizeof *cases };

int main(int argc, char **argv)
{
    if (argc > 1) {
        if (argc > 2) only = atoi(argv[2]);
        main_tid = GetCurrentThreadId();
        AddVectoredExceptionHandler(1, veh);
        bad = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        flip = pg = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        for (int i = 0; i < NCASES; i++) {
            if (strcmp(argv[1], cases[i].name)) continue;
            cases[i].fn();
            CHECK(checks > 0, "nothing ran");
            printf("%s: %d items, %d checks, %d failed\n", argv[1], item, checks, fails);
            fflush(stdout);
            ExitProcess(fails ? 1 : 0);
        }
        return 2;
    }
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    for (int i = 0; i < NCASES; i++) {
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        DWORD rc = ~0u;
        snprintf(cmd, sizeof cmd, "\"%s\" %s", self, cases[i].name);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %lu", GetLastError()); continue; }
        if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 99);
        WaitForSingleObject(pi.hProcess, 5000);
        GetExitCodeProcess(pi.hProcess, &rc);
        CHECK(rc == 0, "case %s: exit code %08lx", cases[i].name, rc);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (fails) { printf("TEST_AUDIO_LOCK_FAULTS_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_AUDIO_LOCK_FAULTS_1440 OK\n");
    return 0;
}
