/* Hunt-11 Wave 1F (H11G-1..H11G-6) regression tests:
 *  - H11G-1: DxvahdVideoProcessor off-lock SW plugin callbacks (AppCall), off-lock guest copies,
 *            and probed VideoProcessBltHD streams array.
 *  - H11G-2: DirectSound CaptureBuffer::Start wakes run() from INFINITE rest on AUDIO_DEVICE_LOST.
 *  - H11G-3: DmoObject ProcessInput/ProcessOutput unwind ref/pin cleanup + exact gen + Flush tail clear.
 *  - H11G-5: GetRawInputDeviceInfo(RIDI_DEVICENAME) handles invalid/unplugged joystick handles cleanly.
 *  - H11G-6: D3DDecompressShaders probes/snapshots src_data, indices, shaders, total_shaders before libz.so inflate().
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <initguid.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <dxvahd.h>
#include <dsound.h>
#include <mediaobj.h>
#include <d3dcompiler.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static BYTE *g_bad_page;
static BYTE *g_flip_page;
static volatile LONG g_flip_stop;

static jmp_buf g_jb;
static volatile LONG g_veh_armed;
static DWORD g_veh_tid;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_veh_tid || !InterlockedCompareExchange(&g_veh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_veh_armed, 0);
    longjmp(g_jb, 1);
}

#define CATCH_AV(expr) __extension__({ \
    int caught_ = 0; \
    g_veh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_jb)) { InterlockedExchange(&g_veh_armed, 1); (void)(expr); } \
    else caught_ = 1; \
    InterlockedExchange(&g_veh_armed, 0); \
    caught_; \
})

static DWORD WINAPI page_flipper(LPVOID arg)
{
    DWORD oldp;
    (void)arg;
    while (!InterlockedCompareExchange(&g_flip_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ================================================================== H11G-1: DXVA-HD */
typedef struct { void **vtbl; LONG refs; } fake_obj;
static void *g_dev_vtbl[119], *g_surf_vtbl[3];
static fake_obj g_dev = { g_dev_vtbl, 1 };
static fake_obj g_in_surf = { g_surf_vtbl, 1 }, g_out_surf = { g_surf_vtbl, 1 };
static int g_stretch_calls;

static ULONG WINAPI f_addref(fake_obj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI f_release(fake_obj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI f_dev_qi(fake_obj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9) || IsEqualGUID(iid, &IID_IDirect3DDevice9Ex)) {
        f_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI f_stretch(fake_obj *o, fake_obj *src, const RECT *sr, fake_obj *dst, const RECT *dr, D3DTEXTUREFILTERTYPE flt)
{
    (void)o; (void)sr; (void)dr; (void)flt;
    g_stretch_calls++;
    return (src && dst) ? S_OK : D3DERR_INVALIDCALL;
}

static const GUID H11_SW_VP_GUID = { 0x22334455, 0x6677, 0x8899, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x11 } };
static IDXVAHD_VideoProcessor *g_reent_vp;
static int g_sw_mode; /* 0=normal, 1=reenter get_blt/stream, 2=fault AV */
static int g_reent_ok;
static int g_sw_blt_calls;

static HRESULT CALLBACK h11_sw_create_dev(IDirect3DDevice9Ex *d, HANDLE *h) { (void)d; *h = (HANDLE)0x101; return S_OK; }
static HRESULT CALLBACK h11_sw_destroy_dev(HANDLE h) { (void)h; return S_OK; }
static HRESULT CALLBACK h11_sw_dev_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, DXVAHD_VPDEVCAPS *c)
{
    (void)h; (void)d; (void)u;
    memset(c, 0, sizeof *c);
    c->DeviceType = DXVAHD_DEVICE_TYPE_OTHER;
    c->OutputFormatCount = 1; c->InputFormatCount = 1; c->VideoProcessorCount = 1;
    c->MaxInputStreams = 2; c->MaxStreamStates = 2;
    return S_OK;
}
static HRESULT CALLBACK h11_sw_fmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK h11_sw_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, DXVAHD_VPCAPS *c)
{ (void)h; (void)d; (void)u; if (n != 1) return E_INVALIDARG; memset(c, 0, sizeof *c); c[0].VPGuid = H11_SW_VP_GUID; return S_OK; }
static HRESULT CALLBACK h11_sw_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_DATA *r) { (void)h; (void)g; (void)n; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK h11_sw_filter(HANDLE h, DXVAHD_FILTER f, DXVAHD_FILTER_RANGE_DATA *r) { (void)h; (void)f; (void)r; return E_INVALIDARG; }
static HRESULT CALLBACK h11_sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp) { (void)h; (void)g; *vp = (HANDLE)0x202; return S_OK; }
static HRESULT CALLBACK h11_sw_destroy_vp(HANDLE vp) { (void)vp; return S_OK; }
static HRESULT CALLBACK h11_sw_set_blt(HANDLE vp, DXVAHD_BLT_STATE s, UINT sz, const void *d)
{
    (void)vp; (void)s; (void)sz; (void)d;
    if (g_sw_mode == 1 && g_reent_vp) {
        DXVAHD_BLT_STATE_TARGET_RECT_DATA tr = { 0 };
        if (IDXVAHD_VideoProcessor_GetVideoProcessBltState(g_reent_vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof tr, &tr) == S_OK)
            g_reent_ok++;
    } else if (g_sw_mode == 2) {
        *(volatile int *)g_bad_page = 42;
    }
    return S_OK;
}
static HRESULT CALLBACK h11_sw_set_stream(HANDLE vp, UINT n, DXVAHD_STREAM_STATE s, UINT sz, const void *d)
{
    (void)vp; (void)n; (void)s; (void)sz; (void)d;
    if (g_sw_mode == 1 && g_reent_vp) {
        DXVAHD_STREAM_STATE_D3DFORMAT_DATA f = { 0 };
        if (IDXVAHD_VideoProcessor_GetVideoProcessStreamState(g_reent_vp, 0, DXVAHD_STREAM_STATE_D3DFORMAT, sizeof f, &f) == S_OK)
            g_reent_ok++;
    } else if (g_sw_mode == 2) {
        *(volatile int *)g_bad_page = 43;
    }
    return S_OK;
}
static HRESULT CALLBACK h11_sw_blt(HANDLE vp, IDirect3DSurface9 *out, UINT frame, UINT count, const DXVAHD_STREAM_DATA *s)
{ (void)vp; (void)out; (void)frame; (void)count; (void)s; g_sw_blt_calls++; return S_OK; }

static HRESULT CALLBACK h11_sw_plugin(UINT size, void *p)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS *c = (DXVAHDSW_CALLBACKS *)p;
    memset(c, 0, sizeof *c);
    c->CreateDevice = h11_sw_create_dev;
    c->DestroyDevice = h11_sw_destroy_dev;
    c->GetVideoProcessorDeviceCaps = h11_sw_dev_caps;
    c->GetVideoProcessorOutputFormats = h11_sw_fmts;
    c->GetVideoProcessorInputFormats = h11_sw_fmts;
    c->GetVideoProcessorCaps = h11_sw_vp_caps;
    c->GetVideoProcessorCustomRates = h11_sw_rates;
    c->GetVideoProcessorFilterRange = h11_sw_filter;
    c->CreateVideoProcessor = h11_sw_create_vp;
    c->DestroyVideoProcessor = h11_sw_destroy_vp;
    c->SetVideoProcessBltState = h11_sw_set_blt;
    c->SetVideoProcessStreamState = h11_sw_set_stream;
    c->VideoProcessBltHD = h11_sw_blt;
    return S_OK;
}

static DWORD WINAPI dxvahd_reent_thread(LPVOID arg)
{
    IDXVAHD_VideoProcessor *vp = (IDXVAHD_VideoProcessor *)arg;
    DXVAHD_BLT_STATE_TARGET_RECT_DATA tr = { TRUE, { 1, 2, 30, 40 } };
    DXVAHD_BLT_STATE_PRIVATE_DATA priv = { H11_SW_VP_GUID, 0, NULL };
    DXVAHD_STREAM_STATE_D3DFORMAT_DATA fmt = { D3DFMT_A8R8G8B8 };
    DXVAHD_STREAM_STATE_PRIVATE_DATA spriv = { H11_SW_VP_GUID, 0, NULL };
    if (IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof tr, &tr) != S_OK) return 1;
    if (IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_PRIVATE, sizeof priv, &priv) != S_OK) return 2;
    if (IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_D3DFORMAT, sizeof fmt, &fmt) != S_OK) return 3;
    if (IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PRIVATE, sizeof spriv, &spriv) != S_OK) return 4;
    return 0;
}

static DWORD WINAPI dxvahd_probe_lock_thread(LPVOID arg)
{
    IDXVAHD_VideoProcessor *vp = (IDXVAHD_VideoProcessor *)arg;
    DXVAHD_BLT_STATE_TARGET_RECT_DATA tr = { 0 };
    return (DWORD)IDXVAHD_VideoProcessor_GetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof tr, &tr);
}

static void test_h11g1_dxva2(void)
{
    typedef HRESULT (WINAPI *create_t)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    g_dev_vtbl[0] = f_dev_qi; g_dev_vtbl[1] = f_addref; g_dev_vtbl[2] = f_release; g_dev_vtbl[34] = f_stretch;
    g_surf_vtbl[0] = f_dev_qi; g_surf_vtbl[1] = f_addref; g_surf_vtbl[2] = f_release;

    HMODULE mod = LoadLibraryA("dxva2.dll");
    create_t pCreate = mod ? (create_t)(void *)GetProcAddress(mod, "DXVAHD_CreateDevice") : NULL;
    CHECK(pCreate != NULL, "DXVAHD_CreateDevice export");
    if (!pCreate) return;

    DXVAHD_CONTENT_DESC desc = { 0 };
    desc.InputFrameFormat = DXVAHD_FRAME_FORMAT_PROGRESSIVE;
    desc.InputWidth = 64; desc.InputHeight = 64;
    desc.OutputWidth = 64; desc.OutputHeight = 64;

    /* 1a/1b/1c/1d: plugin VP */
    IDXVAHD_Device *hd = NULL;
    IDXVAHD_VideoProcessor *vp = NULL;
    CHECK(pCreate((IDirect3DDevice9Ex *)&g_dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, h11_sw_plugin, &hd) == S_OK && hd, "plugin CreateDevice");
    if (hd) {
        CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &H11_SW_VP_GUID, &vp) == S_OK && vp, "plugin CreateVP");
    }
    if (vp) {
        /* 1a: re-entrant plugin callbacks must not deadlock on lock_ */
        g_reent_vp = vp;
        g_sw_mode = 1;
        g_reent_ok = 0;
        HANDLE th = CreateThread(NULL, 0, dxvahd_reent_thread, vp, 0, NULL);
        DWORD w = WaitForSingleObject(th, 1500);
        CHECK(w == WAIT_OBJECT_0, "re-entrant SW plugin callback deadlocked (w=%lu)", w);
        if (w == WAIT_OBJECT_0) {
            DWORD rc = 99;
            GetExitCodeThread(th, &rc);
            CHECK(rc == 0 && g_reent_ok == 4, "re-entrant rc=%lu ok=%d", rc, g_reent_ok);
        }
        CloseHandle(th);
        g_sw_mode = 0;

        /* 1b: guest SEH AV inside SW plugin callback must unwind cleanly (no tt_host_fault_fatal, no stuck lock) */
        g_sw_mode = 2;
        DXVAHD_BLT_STATE_TARGET_RECT_DATA tr = { TRUE, { 5, 6, 7, 8 } };
        int av1 = CATCH_AV(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof tr, &tr));
        CHECK(av1 == 1, "expected caught AV in SetVideoProcessBltState plugin");
        DXVAHD_STREAM_STATE_D3DFORMAT_DATA fmt = { D3DFMT_A8R8G8B8 };
        int av2 = CATCH_AV(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_D3DFORMAT, sizeof fmt, &fmt));
        CHECK(av2 == 1, "expected caught AV in SetVideoProcessStreamState plugin");
        g_sw_mode = 0;

        /* Verify lock_ is free on another thread */
        HANDLE t2 = CreateThread(NULL, 0, dxvahd_probe_lock_thread, vp, 0, NULL);
        DWORD w2 = WaitForSingleObject(t2, 1500);
        CHECK(w2 == WAIT_OBJECT_0, "lock_ still held after plugin AV");
        CloseHandle(t2);

        /* 1c: concurrent VirtualProtect race on GetVideoProcessBltState / GetVideoProcessStreamState */
        InterlockedExchange(&g_flip_stop, 0);
        HANDLE fl = CreateThread(NULL, 0, page_flipper, NULL, 0, NULL);
        ULONGLONG t0 = GetTickCount64();
        do {
            for (int i = 0; i < 20; i++) {
                (void)CATCH_AV(IDXVAHD_VideoProcessor_GetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(DXVAHD_BLT_STATE_TARGET_RECT_DATA), g_flip_page));
                (void)CATCH_AV(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_D3DFORMAT, sizeof(DXVAHD_STREAM_STATE_D3DFORMAT_DATA), g_flip_page));
            }
        } while (GetTickCount64() - t0 < 40);
        InterlockedExchange(&g_flip_stop, 1);
        CHECK(WaitForSingleObject(fl, 5000) == WAIT_OBJECT_0, "dxva2 flipper join");
        CloseHandle(fl);

        /* 1d: VideoProcessBltHD with unprobed bad streams pointer must return E_POINTER without crashing */
        HRESULT hr_bad = S_OK;
        int av3 = CATCH_AV(hr_bad = IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, (IDirect3DSurface9 *)&g_out_surf, 0, 1, (const DXVAHD_STREAM_DATA *)g_bad_page));
        CHECK(av3 == 0 && hr_bad == E_POINTER, "VideoProcessBltHD bad streams av=%d hr=0x%08lx", av3, (unsigned long)hr_bad);

        /* Normal plugin blt */
        DXVAHD_STREAM_DATA sd = { 0 };
        sd.Enable = TRUE; sd.pInputSurface = (IDirect3DSurface9 *)&g_in_surf;
        g_sw_blt_calls = 0;
        CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, (IDirect3DSurface9 *)&g_out_surf, 0, 1, &sd) == S_OK && g_sw_blt_calls == 1, "plugin VideoProcessBltHD");

        g_reent_vp = NULL;
        IDXVAHD_VideoProcessor_Release(vp);
    }
    if (hd) IDXVAHD_Device_Release(hd);

    /* 1e: Built-in VP StretchRect path */
    hd = NULL; vp = NULL;
    CHECK(pCreate((IDirect3DDevice9Ex *)&g_dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, &hd) == S_OK && hd, "builtin CreateDevice");
    if (hd) {
        DXVAHD_VPCAPS vpc = { 0 };
        CHECK(IDXVAHD_Device_GetVideoProcessorCaps(hd, 1, &vpc) == S_OK, "builtin caps");
        CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &vpc.VPGuid, &vp) == S_OK && vp, "builtin CreateVP");
        if (vp) {
            DXVAHD_STREAM_DATA sd = { 0 };
            sd.Enable = TRUE; sd.pInputSurface = (IDirect3DSurface9 *)&g_in_surf;
            g_stretch_calls = 0;
            CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, (IDirect3DSurface9 *)&g_out_surf, 0, 1, &sd) == S_OK && g_stretch_calls == 1, "builtin VideoProcessBltHD");
            IDXVAHD_VideoProcessor_Release(vp);
        }
        IDXVAHD_Device_Release(hd);
    }
    CHECK(g_dev.refs == 1, "dxva2 dev ref leak: %ld", g_dev.refs);
}

static BOOL CALLBACK pick_cap_guid(GUID *g, const WCHAR *d, const WCHAR *m, void *ctx)
{
    (void)d; (void)m;
    if (g) { *(GUID *)ctx = *g; return FALSE; }
    return TRUE;
}

/* ================================================================== H11G-2: CaptureBuffer::Start */
static void test_h11g2_dsound_capture(void)
{
    HMODULE mm = LoadLibraryA("mmdevapi.dll");
    LONGLONG (WINAPI *audio_hook)(int) = mm ? (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(mm, "TitaniaAudioTest") : NULL;
    CHECK(audio_hook != NULL, "mmdevapi!TitaniaAudioTest (run with TITANIA_TEST_HOOKS=1)");
    if (!audio_hook) return;

    GUID cap_guid;
    memset(&cap_guid, 0, sizeof cap_guid);
    CHECK(DirectSoundCaptureEnumerateW(pick_cap_guid, &cap_guid) == DS_OK, "DirectSoundCaptureEnumerateW");

    IDirectSoundCapture *dsc = NULL;
    CHECK(DirectSoundCaptureCreate(&cap_guid, &dsc, NULL) == DS_OK && dsc, "DirectSoundCaptureCreate chosen mic");
    if (!dsc) return;

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    DSCBUFFERDESC desc = { sizeof desc, 0, 192000, 0, &wf, 0, NULL };
    IDirectSoundCaptureBuffer *cb = NULL;
    CHECK(IDirectSoundCapture_CreateCaptureBuffer(dsc, &desc, &cb, NULL) == DS_OK && cb, "CreateCaptureBuffer");
    if (!cb) { IDirectSoundCapture_Release(dsc); return; }

    /* 2a: Unplug chosen mic while capture buffer is stopped (resting in INFINITE wait), then Start() */
    Sleep(30);
    CHECK(audio_hook(19 /* UNPLUG_MIC */) == 0, "TitaniaAudioTest(UNPLUG_MIC) before first Start");
    CHECK(IDirectSoundCaptureBuffer_Start(cb, DSCBSTART_LOOPING) == DS_OK, "Start after AUDIO_DEVICE_LOST");

    DWORD cap = 0, rd = 0;
    ULONGLONG t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 500) {
        IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap, &rd);
        if (cap > 0) break;
        Sleep(10);
    }
    CHECK(cap > 0, "CaptureBuffer::run wedged after AUDIO_DEVICE_LOST before Start (cap=%lu)", (unsigned long)cap);

    /* 2b: Replug mic, Stop -> rest -> unplug again -> Start */
    CHECK(audio_hook(25 /* PLUG_MIC */) == 0, "TitaniaAudioTest(PLUG_MIC)");
    Sleep(250);
    CHECK(IDirectSoundCaptureBuffer_Stop(cb) == DS_OK, "Stop capture");
    Sleep(30);
    DWORD cap0 = 0;
    IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap0, &rd);
    CHECK(audio_hook(19 /* UNPLUG_MIC */) == 0, "TitaniaAudioTest(UNPLUG_MIC) after Stop");
    CHECK(IDirectSoundCaptureBuffer_Start(cb, DSCBSTART_LOOPING) == DS_OK, "Second Start after AUDIO_DEVICE_LOST");
    DWORD cap1 = cap0;
    t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 500) {
        IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap1, &rd);
        if (cap1 != cap0) break;
        Sleep(10);
    }
    CHECK(cap1 != cap0, "CaptureBuffer::run wedged after Stop + AUDIO_DEVICE_LOST + Start (cap0=%lu cap1=%lu)", (unsigned long)cap0, (unsigned long)cap1);
    CHECK(audio_hook(25 /* PLUG_MIC */) == 0, "TitaniaAudioTest(PLUG_MIC) restore");

    /* 2c: Also verify LOSE_ALL immediately followed by Start */
    CHECK(IDirectSoundCaptureBuffer_Stop(cb) == DS_OK, "Stop before LOSE_ALL");
    Sleep(30);
    IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap0, &rd);
    CHECK(audio_hook(18 /* LOSE_ALL */) == 0, "TitaniaAudioTest(LOSE_ALL)");
    CHECK(IDirectSoundCaptureBuffer_Start(cb, DSCBSTART_LOOPING) == DS_OK, "Start after LOSE_ALL");
    cap1 = cap0;
    t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 500) {
        IDirectSoundCaptureBuffer_GetCurrentPosition(cb, &cap1, &rd);
        if (cap1 != cap0) break;
        Sleep(10);
    }
    CHECK(cap1 != cap0, "CaptureBuffer::run wedged after LOSE_ALL + Start (cap0=%lu cap1=%lu)", (unsigned long)cap0, (unsigned long)cap1);

    IDirectSoundCaptureBuffer_Stop(cb);
    IDirectSoundCaptureBuffer_Release(cb);
    IDirectSoundCapture_Release(dsc);
}

/* ================================================================== H11G-3: DmoObject unwind & Flush */
typedef struct TestMB TestMB;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestMB *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(TestMB *);
    ULONG   (WINAPI *Release)(TestMB *);
    HRESULT (WINAPI *SetLength)(TestMB *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(TestMB *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(TestMB *, BYTE **, DWORD *);
} TestMBVtbl;

struct TestMB {
    const TestMBVtbl *lpVtbl;
    LONG refs;
    BYTE *data;
    DWORD len, max;
    int mode; /* 0=normal, 1=fault in GetBufferAndLength, 2=Flush+fault in GetBufferAndLength, 3=fault in SetLength */
    IMediaObject *flush_mo;
};

static HRESULT WINAPI mb_qi(TestMB *m, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMediaBuffer)) {
        InterlockedIncrement(&m->refs); *out = m; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(TestMB *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mb_release(TestMB *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI mb_setlen(TestMB *m, DWORD l)
{
    if (m->mode == 3) *(volatile int *)g_bad_page = 99;
    m->len = l;
    return S_OK;
}
static HRESULT WINAPI mb_getmax(TestMB *m, DWORD *mx) { *mx = m->max; return S_OK; }
static HRESULT WINAPI mb_getbuf(TestMB *m, BYTE **p, DWORD *l)
{
    if (m->mode == 2 && m->flush_mo) IMediaObject_Flush(m->flush_mo);
    if (m->mode == 1 || m->mode == 2) *(volatile int *)g_bad_page = 88;
    if (p) *p = m->data;
    if (l) *l = m->len;
    return S_OK;
}
static const TestMBVtbl g_mb_vtbl = { mb_qi, mb_addref, mb_release, mb_setlen, mb_getmax, mb_getbuf };

static DWORD WINAPI dmo_lock_probe_thread(LPVOID arg)
{
    IMediaObject *mo = (IMediaObject *)arg;
    DWORD flags = 0;
    return (DWORD)IMediaObject_GetInputStatus(mo, 0, &flags);
}

static const GUID H11_MEDIATYPE_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID H11_MEDIASUBTYPE_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID H11_FORMAT_WaveFormatEx = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };

static void test_h11g3_dsound_fx(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMediaObject *mo = NULL;
    CHECK(CoCreateInstance(&GUID_DSFX_STANDARD_ECHO, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo) == S_OK && mo, "CoCreateInstance DSFX Echo");
    if (!mo) return;

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    DMO_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = H11_MEDIATYPE_Audio;
    mt.subtype = H11_MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = wf.nBlockAlign;
    mt.formattype = H11_FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof wf;
    mt.pbFormat = (BYTE *)&wf;
    CHECK(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK, "DMO SetInputType");
    CHECK(IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "DMO SetOutputType");

    /* 3a: ProcessInput unwind must release buf (no ref leak) */
    BYTE pcm[256];
    memset(pcm, 0, sizeof pcm);
    TestMB in_mb = { &g_mb_vtbl, 1, pcm, sizeof pcm, sizeof pcm, 1, NULL };
    int av_in = CATCH_AV(IMediaObject_ProcessInput(mo, 0, (IMediaBuffer *)&in_mb, 0, 0, 0));
    CHECK(av_in == 1, "ProcessInput expected caught AV");
    CHECK(in_mb.refs == 1, "ProcessInput leaked IMediaBuffer ref on unwind (refs=%ld)", in_mb.refs);

    /* 3b: ProcessOutput unwind after Flush() changes held_gen must unpin exact gen and release in_buf */
    in_mb.mode = 0;
    in_mb.refs = 1;
    CHECK(IMediaObject_ProcessInput(mo, 0, (IMediaBuffer *)&in_mb, 0, 0, 0) == S_OK && in_mb.refs == 2, "ProcessInput valid (refs=%ld)", in_mb.refs);
    BYTE out_pcm[256];
    TestMB out_mb = { &g_mb_vtbl, 1, out_pcm, 0, sizeof out_pcm, 2, mo };
    DMO_OUTPUT_DATA_BUFFER odb = { (IMediaBuffer *)&out_mb, 0, 0, 0 };
    DWORD status = 0;
    int av_out = CATCH_AV(IMediaObject_ProcessOutput(mo, 0, 1, &odb, &status));
    CHECK(av_out == 1, "ProcessOutput expected caught AV in out_buf->GetBufferAndLength");
    CHECK(in_mb.refs == 1, "ProcessOutput leaked pinned IMediaBuffer on Flush+unwind (refs=%ld)", in_mb.refs);

    /* 3c: ProcessOutput unwind in SetLength must release consumed in_buf */
    in_mb.refs = 1;
    CHECK(IMediaObject_ProcessInput(mo, 0, (IMediaBuffer *)&in_mb, 0, 0, 0) == S_OK && in_mb.refs == 2, "ProcessInput for 3c");
    out_mb.mode = 3;
    out_mb.len = 0;
    int av_sl = CATCH_AV(IMediaObject_ProcessOutput(mo, 0, 1, &odb, &status));
    CHECK(av_sl == 1, "ProcessOutput expected caught AV in SetLength");
    CHECK(in_mb.refs == 1, "ProcessOutput leaked rel_held on SetLength unwind (refs=%ld)", in_mb.refs);

    /* Verify DMO lock st->m is not left held after unwinds */
    HANDLE lt = CreateThread(NULL, 0, dmo_lock_probe_thread, mo, 0, NULL);
    CHECK(WaitForSingleObject(lt, 1500) == WAIT_OBJECT_0, "DMO st->m stuck after unwind");
    CloseHandle(lt);

    /* 3d: Verify Flush() clears Echo delay line tail completely */
    IDirectSoundFXEcho *echo_fx = NULL;
    if (IMediaObject_QueryInterface(mo, &IID_IDirectSoundFXEcho, (void **)&echo_fx) == S_OK && echo_fx) {
        DSFXEcho ep = { 100.0f, 0.0f, 1.0f, 1.0f, 0 }; /* 100% wet, 1 ms = 48 frames delay */
        CHECK(IDirectSoundFXEcho_SetAllParameters(echo_fx, &ep) == S_OK, "Echo SetAllParameters");
        IDirectSoundFXEcho_Release(echo_fx);
    }
    int16_t imp[256], dst[256];
    memset(imp, 0, sizeof imp);
    imp[0] = 24000; imp[1] = 24000; /* impulse at frame 0 */
    TestMB mb_imp = { &g_mb_vtbl, 1, (BYTE *)imp, sizeof imp, sizeof imp, 0, NULL };
    TestMB mb_dst = { &g_mb_vtbl, 1, (BYTE *)dst, 0, sizeof dst, 0, NULL };
    odb.pBuffer = (IMediaBuffer *)&mb_dst;
    CHECK(IMediaObject_ProcessInput(mo, 0, (IMediaBuffer *)&mb_imp, 0, 0, 0) == S_OK, "Echo impulse in");
    CHECK(IMediaObject_ProcessOutput(mo, 0, 1, &odb, &status) == S_OK, "Echo impulse out");
    CHECK(IMediaObject_Flush(mo) == S_OK, "Echo Flush");
    /* Feed silence: after Flush(), delay tail must be zero */
    memset(imp, 0, sizeof imp);
    memset(dst, 0x5A, sizeof dst);
    mb_dst.len = 0;
    CHECK(IMediaObject_ProcessInput(mo, 0, (IMediaBuffer *)&mb_imp, 0, 0, 0) == S_OK, "Echo silence in");
    CHECK(IMediaObject_ProcessOutput(mo, 0, 1, &odb, &status) == S_OK, "Echo silence out");
    int nonzero = 0;
    for (int i = 0; i < 256; i++) if (dst[i] != 0) nonzero++;
    CHECK(nonzero == 0, "Echo Flush did not clear delay tail (%d nonzero samples)", nonzero);

    IMediaObject_Release(mo);

    /* 3e: Attached Echo + I3DL2Reverb Flush() while playing on DirectSound8 buffer */
    IDirectSound8 *ds = NULL;
    if (DirectSoundCreate8(NULL, &ds, NULL) == DS_OK && ds) {
        IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
        DSBUFFERDESC bd = { sizeof bd, DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS, 192000, 0, &wf, { 0 } };
        IDirectSoundBuffer *sb = NULL;
        IDirectSoundBuffer8 *sb8 = NULL;
        if (IDirectSound8_CreateSoundBuffer(ds, &bd, &sb, NULL) == DS_OK && sb) {
            if (IDirectSoundBuffer_QueryInterface(sb, &IID_IDirectSoundBuffer8, (void **)&sb8) == S_OK && sb8) {
                DSEFFECTDESC fxd[2];
                memset(fxd, 0, sizeof fxd);
                fxd[0].dwSize = sizeof fxd[0]; fxd[0].guidDSFXClass = GUID_DSFX_STANDARD_ECHO;
                fxd[1].dwSize = sizeof fxd[1]; fxd[1].guidDSFXClass = GUID_DSFX_STANDARD_I3DL2REVERB;
                DWORD res[2] = { 0, 0 };
                CHECK(IDirectSoundBuffer8_SetFX(sb8, 2, fxd, res) == DS_OK, "SetFX Echo+I3DL2");
                IMediaObject *mo0 = NULL, *mo1 = NULL;
                CHECK(IDirectSoundBuffer8_GetObjectInPath(sb8, &GUID_DSFX_STANDARD_ECHO, 0, &IID_IMediaObject, (void **)&mo0) == S_OK && mo0, "GetObjectInPath Echo");
                CHECK(IDirectSoundBuffer8_GetObjectInPath(sb8, &GUID_DSFX_STANDARD_I3DL2REVERB, 0, &IID_IMediaObject, (void **)&mo1) == S_OK && mo1, "GetObjectInPath I3DL2");
                CHECK(IDirectSoundBuffer8_Play(sb8, 0, 0, DSBPLAY_LOOPING) == DS_OK, "DSB8 Play");
                for (int k = 0; k < 5; k++) {
                    if (mo0) CHECK(IMediaObject_Flush(mo0) == S_OK, "attached Echo Flush %d", k);
                    if (mo1) CHECK(IMediaObject_Flush(mo1) == S_OK, "attached I3DL2 Flush %d", k);
                }
                IDirectSoundBuffer8_Stop(sb8);
                if (mo0) IMediaObject_Release(mo0);
                if (mo1) IMediaObject_Release(mo1);
                IDirectSoundBuffer8_Release(sb8);
            }
            IDirectSoundBuffer_Release(sb);
        }
        IDirectSound8_Release(ds);
    }
}

/* ================================================================== H11G-5: RawInput */
static void test_h11g5_rawinput(void)
{
    char nameA[256];
    UINT sz = sizeof nameA;
    memset(nameA, 0xCC, sizeof nameA);
    UINT r = GetRawInputDeviceInfoA((HANDLE)(UINT_PTR)1, RIDI_DEVICENAME, nameA, &sz);
    CHECK(r != (UINT)-1 && r > 4 && strncmp(nameA, "\\\\?\\", 4) == 0, "mouse RIDI_DEVICENAME A r=%u", r);

    WCHAR nameW[256];
    sz = 256;
    r = GetRawInputDeviceInfoW((HANDLE)(UINT_PTR)2, RIDI_DEVICENAME, nameW, &sz);
    CHECK(r != (UINT)-1 && r > 4 && nameW[0] == L'\\' && nameW[1] == L'\\', "kbd RIDI_DEVICENAME W r=%u", r);

    /* Unplugged/invalid joystick handle must fail with ERROR_INVALID_HANDLE */
    SetLastError(0);
    sz = sizeof nameA;
    r = GetRawInputDeviceInfoA((HANDLE)(UINT_PTR)0x123, RIDI_DEVICENAME, nameA, &sz);
    CHECK(r == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE, "invalid joy handle r=%u err=%lu", r, GetLastError());
}

/* ================================================================== H11G-6: D3DDecompressShaders */
static const unsigned char g_ps_dxbc[] = {
0x44, 0x58, 0x42, 0x43, 0x4b, 0xd0, 0xdb, 0x3a, 0xd1, 0x43, 0x89, 0xa3, 0x82, 0xe0, 0x06, 0x97,
0xb8, 0xbb, 0xd8, 0x2b, 0x01, 0x00, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
0x2c, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x49, 0x53, 0x47, 0x4e,
0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x0f, 0x0f, 0x00, 0x00, 0x43, 0x4f, 0x4c, 0x4f, 0x52, 0x00, 0xab, 0xab, 0x4f, 0x53, 0x47, 0x4e,
0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
0x0f, 0x00, 0x00, 0x00, 0x53, 0x56, 0x5f, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x00, 0xab, 0xab,
0x53, 0x48, 0x44, 0x52, 0x4c, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
0x65, 0x00, 0x00, 0x03, 0xf2, 0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x10, 0x00, 0x03,
0xf2, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x0a, 0xf2, 0x20, 0x10, 0x00,
0x00, 0x00, 0x00, 0x00, 0x46, 0x1e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x40, 0x00, 0x00,
0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
0x3e, 0x00, 0x00, 0x01
};

typedef struct { LPCVOID pBytecode; SIZE_T BytecodeLength; } H11_SHADER_DATA;
typedef HRESULT (WINAPI *compress_fn)(UINT, const H11_SHADER_DATA *, UINT, ID3DBlob **);
typedef HRESULT (WINAPI *decompress_fn)(const void *, SIZE_T, UINT, UINT, UINT *, UINT, ID3DBlob **, UINT *);

static void test_h11g6_d3dcompiler(void)
{
    HMODULE mod = LoadLibraryA("d3dcompiler_47.dll");
    compress_fn pComp = mod ? (compress_fn)(void *)GetProcAddress(mod, "D3DCompressShaders") : NULL;
    decompress_fn pDecomp = mod ? (decompress_fn)(void *)GetProcAddress(mod, "D3DDecompressShaders") : NULL;
    CHECK(pComp && pDecomp, "D3DCompressShaders / D3DDecompressShaders exports");
    if (!pComp || !pDecomp) return;

    unsigned char sh2[sizeof g_ps_dxbc];
    memcpy(sh2, g_ps_dxbc, sizeof sh2);
    sh2[sizeof sh2 - 1] ^= 0x55;

    H11_SHADER_DATA sd[2] = { { g_ps_dxbc, sizeof g_ps_dxbc }, { sh2, sizeof sh2 } };
    ID3DBlob *comp = NULL;
    CHECK(pComp(2, sd, 1, &comp) == S_OK && comp, "D3DCompressShaders");
    if (!comp) return;
    const BYTE *cptr = (const BYTE *)comp->lpVtbl->GetBufferPointer(comp);
    SIZE_T csz = comp->lpVtbl->GetBufferSize(comp);
    CHECK(csz > 32 && csz < 4096, "compressed size=%lu", (unsigned long)csz);

    /* 6a: Truncated src_data crossing into PAGE_NOACCESS (would SIGSEGV inside host libz.so inflate!) */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard != NULL, "VirtualAlloc guard pair");
    if (guard) {
        DWORD oldp;
        VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
        BYTE *partial = guard + 4096 - 32; /* 24B valid header + 8B zlib stream, rest is PAGE_NOACCESS */
        memcpy(partial, cptr, 32);
        ID3DBlob *out = NULL;
        UINT tot = 0;
        HRESULT hr = pDecomp(partial, csz, 1, 0, NULL, 0, &out, &tot);
        CHECK(hr == E_INVALIDARG && !out, "truncated src_data into PAGE_NOACCESS hr=0x%08lx", (unsigned long)hr);
        VirtualFree(guard, 0, MEM_RELEASE);
    }

    /* 6b: Unprobed total_shaders, indices, shaders pointing to PAGE_NOACCESS */
    ID3DBlob *out = NULL;
    UINT tot = 0;
    HRESULT hr_tot = S_OK, hr_idx = S_OK, hr_sh = S_OK;
    int av_t = CATCH_AV(hr_tot = pDecomp(cptr, csz, 1, 0, NULL, 0, &out, (UINT *)g_bad_page));
    CHECK(av_t == 0 && hr_tot == E_INVALIDARG && !out, "bad total_shaders av=%d hr=0x%08lx", av_t, (unsigned long)hr_tot);
    int av_i = CATCH_AV(hr_idx = pDecomp(cptr, csz, 1, 0, (UINT *)g_bad_page, 0, &out, &tot));
    CHECK(av_i == 0 && hr_idx == E_INVALIDARG && !out, "bad indices av=%d hr=0x%08lx", av_i, (unsigned long)hr_idx);
    int av_s = CATCH_AV(hr_sh = pDecomp(cptr, csz, 1, 0, NULL, 0, (ID3DBlob **)g_bad_page, &tot));
    CHECK(av_s == 0 && hr_sh == E_INVALIDARG, "bad shaders av=%d hr=0x%08lx", av_s, (unsigned long)hr_sh);

    /* 6c: Concurrent VirtualProtect race on src_data (must never SIGSEGV in host libz.so inflate!) */
    memcpy(g_flip_page, cptr, csz);
    InterlockedExchange(&g_flip_stop, 0);
    HANDLE fl = CreateThread(NULL, 0, page_flipper, NULL, 0, NULL);
    ULONGLONG t0 = GetTickCount64();
    do {
        for (int i = 0; i < 15; i++) {
            ID3DBlob *b = NULL;
            UINT nt = 0;
            HRESULT hr = pDecomp(g_flip_page, csz, 1, 0, NULL, 0, &b, &nt);
            if (hr == S_OK && b) {
                CHECK(b->lpVtbl->GetBufferSize(b) == sizeof g_ps_dxbc &&
                      memcmp(b->lpVtbl->GetBufferPointer(b), g_ps_dxbc, sizeof g_ps_dxbc) == 0,
                      "decompressed bytes corrupted under race");
                b->lpVtbl->Release(b);
            } else {
                CHECK(hr == E_INVALIDARG && !b, "unexpected hr=0x%08lx under race", (unsigned long)hr);
            }
        }
    } while (GetTickCount64() - t0 < 40);
    InterlockedExchange(&g_flip_stop, 1);
    CHECK(WaitForSingleObject(fl, 5000) == WAIT_OBJECT_0, "d3dcompiler flipper join");
    CloseHandle(fl);

    /* 6d: Normal round-trip (count query, indices, start_index) */
    tot = 0;
    CHECK(pDecomp(cptr, csz, 0, 0, NULL, 0, NULL, &tot) == S_OK && tot == 2, "count query tot=%u", tot);
    ID3DBlob *outs[2] = { NULL, NULL };
    UINT idxs[2] = { 1, 0 };
    CHECK(pDecomp(cptr, csz, 2, 0, idxs, 0, outs, &tot) == S_OK && tot == 2 && outs[0] && outs[1], "indices round-trip");
    if (outs[0] && outs[1]) {
        CHECK(outs[0]->lpVtbl->GetBufferSize(outs[0]) == sizeof sh2 &&
              memcmp(outs[0]->lpVtbl->GetBufferPointer(outs[0]), sh2, sizeof sh2) == 0, "idx[0] == sh2");
        CHECK(outs[1]->lpVtbl->GetBufferSize(outs[1]) == sizeof g_ps_dxbc &&
              memcmp(outs[1]->lpVtbl->GetBufferPointer(outs[1]), g_ps_dxbc, sizeof g_ps_dxbc) == 0, "idx[1] == sh0");
        outs[0]->lpVtbl->Release(outs[0]);
        outs[1]->lpVtbl->Release(outs[1]);
    }
    comp->lpVtbl->Release(comp);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *only = (argc > 1) ? argv[1] : "all";

    g_bad_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_bad_page && g_flip_page, "VirtualAlloc harness pages");
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);

    if (!strcmp(only, "all") || !strcmp(only, "h11g1")) test_h11g1_dxva2();
    if (!strcmp(only, "all") || !strcmp(only, "h11g2")) test_h11g2_dsound_capture();
    if (!strcmp(only, "all") || !strcmp(only, "h11g3")) test_h11g3_dsound_fx();
    if (!strcmp(only, "all") || !strcmp(only, "h11g5")) test_h11g5_rawinput();
    if (!strcmp(only, "all") || !strcmp(only, "h11g6")) test_h11g6_d3dcompiler();

    RemoveVectoredExceptionHandler(vh);
    if (g_bad_page) VirtualFree(g_bad_page, 0, MEM_RELEASE);
    if (g_flip_page) VirtualFree(g_flip_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H11_W1F_GPU_AUD_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H11_W1F_GPU_AUD_1440 OK\n");
    return 0;
}
