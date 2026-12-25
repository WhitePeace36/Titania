/* Media Foundation video for games (src/mfengine.cpp, src/mfdxgi.cpp, the D3D path of src/mfreader.cpp):
 * the media engine (IMFMediaEngine/Ex through CLSID_MFMediaEngineClassFactory, the player of Unity's
 * and Unreal's video components), its time range and error objects, the DXGI device manager, DXGI
 * surface buffers and the source reader decoding into D3D11 textures.
 *   mfengine.exe          API cases without media
 *   mfengine.exe media    playback of clips made by tests/run_tests.sh with ffmpeg (audio and frame-server
 *                         mode into WIC bitmaps): event order and thread, pixels, seek, loop, end
 *   mfengine.exe d3d      the same into DXVK's D3D11 textures (frame server with MF_MEDIA_ENGINE_DXGI_MANAGER,
 *                         TransferVideoFrame, OnVideoStreamTick), the DXGI device manager and surface buffers,
 *                         the source reader with MF_SOURCE_READER_D3D_MANAGER
 * mfeng.mp4: 64x48, 10 fps, 1 s red then 1 s blue, H.264 + AAC sine; mfeng_short.mp4: 1 s red, 4 s sine. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <d3d11.h>
#include <d3d12.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <evr.h>
#include <mfapi.h>
#include <mfd3d12.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <wincodec.h>

static int fails;
static const GUID GUID_NULL_ = { 0 };
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, v) do { HRESULT h_ = (e); if (h_ != (HRESULT)(v)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(v)); fails++; } } while (0)
#define CLOSE_(a, b, tol) (abs((int)(a) - (int)(b)) <= (tol))

#define MF_E_DXGI_DEVICE_NOT_INITIALIZED_ ((HRESULT)0x80041000)
#define MF_E_DXGI_NEW_VIDEO_DEVICE_ ((HRESULT)0x80041001)
#define MF_E_DXGI_VIDEO_DEVICE_LOCKED_ ((HRESULT)0x80041002)
#define WAS_UNLOCKED_ ((HRESULT)0x800702CB)   /* HRESULT_FROM_WIN32(ERROR_WAS_UNLOCKED): 715 */

/* ------------------------------------------------------------------ IMFMediaEngineNotify that logs */

#define MAXEV 4096
typedef struct {
    IMFMediaEngineNotify iface;
    LONG ref;
    CRITICAL_SECTION cs;
    HANDLE signal;
    int n;
    DWORD ev[MAXEV], tid[MAXEV];
    DWORD_PTR p1[MAXEV];
    DWORD p2[MAXEV];
    IMFMediaEngine *shutdown_on_canplay;   /* reentrancy: Shutdown from inside a callback */
    HRESULT shutdown_hr;
} Notify;

static HRESULT WINAPI nt_qi(IMFMediaEngineNotify *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) { *out = i; IMFMediaEngineNotify_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nt_addref(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((Notify *)i)->ref); }
static ULONG WINAPI nt_release(IMFMediaEngineNotify *i) { return InterlockedDecrement(&((Notify *)i)->ref); }   /* static storage */
static HRESULT WINAPI nt_event(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    Notify *n = (Notify *)i;
    EnterCriticalSection(&n->cs);
    if (n->n < MAXEV) { n->ev[n->n] = ev; n->tid[n->n] = GetCurrentThreadId(); n->p1[n->n] = p1; n->p2[n->n] = p2; n->n++; }
    LeaveCriticalSection(&n->cs);
    if (ev == MF_MEDIA_ENGINE_EVENT_CANPLAY && n->shutdown_on_canplay) {
        IMFMediaEngine *e = n->shutdown_on_canplay;
        n->shutdown_on_canplay = NULL;
        n->shutdown_hr = IMFMediaEngine_Shutdown(e);
    }
    SetEvent(n->signal);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl nt_vtbl = { nt_qi, nt_addref, nt_release, nt_event };
static void nt_init(Notify *n)
{
    memset(n, 0, sizeof *n);
    n->iface.lpVtbl = &nt_vtbl;
    n->ref = 1;
    InitializeCriticalSection(&n->cs);
    n->signal = CreateEventW(NULL, FALSE, FALSE, NULL);
}
static void nt_reset(Notify *n) { EnterCriticalSection(&n->cs); n->n = 0; LeaveCriticalSection(&n->cs); }
/* index of the first `ev` at or after `from`, -1 if none */
static int nt_find(Notify *n, DWORD ev, int from)
{
    int r = -1;
    EnterCriticalSection(&n->cs);
    for (int i = from; i < n->n; i++) if (n->ev[i] == ev) { r = i; break; }
    LeaveCriticalSection(&n->cs);
    return r;
}
static int nt_wait(Notify *n, DWORD ev, int from, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        int i = nt_find(n, ev, from);
        if (i >= 0) return i;
        LONG left = (LONG)(end - GetTickCount());
        if (left <= 0) { printf("  (no event %lu after %d; %d events:", ev, from, n->n); for (int k = 0; k < n->n && k < 40; k++) printf(" %lu", n->ev[k]); printf(")\n"); return -1; }
        WaitForSingleObject(n->signal, (DWORD)left);
    }
}

static IMFMediaEngineClassFactory *factory(void)
{
    IMFMediaEngineClassFactory *f = NULL;
    CHECKHR(CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&f), S_OK);
    return f;
}
/* mode: 0 audio, else a DXGI_FORMAT for frame-server mode; manager: MF_MEDIA_ENGINE_DXGI_MANAGER */
static IMFMediaEngineEx *engine(Notify *n, DXGI_FORMAT fmt, IMFDXGIDeviceManager *manager, DWORD flags)
{
    IMFMediaEngineClassFactory *f = factory();
    IMFAttributes *a;
    IMFMediaEngine *e = NULL;
    IMFMediaEngineEx *ex = NULL;
    if (!f) return NULL;
    MFCreateAttributes(&a, 3);
    IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&n->iface);
    if (fmt) IMFAttributes_SetUINT32(a, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, fmt);
    if (manager) IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_DXGI_MANAGER, (IUnknown *)manager);
    CHECKHR(IMFMediaEngineClassFactory_CreateInstance(f, flags, a, &e), S_OK);
    if (e) { CHECKHR(IMFMediaEngine_QueryInterface(e, &IID_IMFMediaEngineEx, (void **)&ex), S_OK); IMFMediaEngine_Release(e); }
    IMFAttributes_Release(a);
    IMFMediaEngineClassFactory_Release(f);
    return ex;
}
static HRESULT set_source(IMFMediaEngineEx *e, const WCHAR *url)
{
    BSTR b = SysAllocString(url);
    HRESULT hr = IMFMediaEngineEx_SetSource(e, b);
    SysFreeString(b);
    return hr;
}
/* the absolute path of a file in the current directory (URLs are resolved by the source resolver) */
static const WCHAR *full(const WCHAR *name)
{
    static WCHAR buf[MAX_PATH];
    GetFullPathNameW(name, MAX_PATH, buf, NULL);
    return buf;
}

/* ------------------------------------------------------------------ objects without media */

static void test_factory(void)
{
    IMFMediaEngineClassFactory *f = factory();
    IMFMediaEngineClassFactoryEx *fx = NULL;
    IMFAttributes *a;
    IMFMediaEngine *e = (IMFMediaEngine *)0xdead;
    IUnknown *unk = NULL;
    if (!f) return;
    /* the Ex interface is the same object */
    CHECKHR(IMFMediaEngineClassFactory_QueryInterface(f, &IID_IMFMediaEngineClassFactoryEx, (void **)&fx), S_OK);
    CHECK((void *)fx == (void *)f);
    if (fx) IMFMediaEngineClassFactoryEx_Release(fx);
    /* aggregation is not supported */
    CHECKHR(CoCreateInstance(&CLSID_MFMediaEngineClassFactory, (IUnknown *)f, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk), CLASS_E_NOAGGREGATION);
    /* CreateInstance: attributes and the callback are required */
    MFCreateAttributes(&a, 1);
    CHECKHR(IMFMediaEngineClassFactory_CreateInstance(f, 0, NULL, &e), E_POINTER);
    CHECKHR(IMFMediaEngineClassFactory_CreateInstance(f, 0, a, NULL), E_POINTER);
    e = (IMFMediaEngine *)0xdead;
    CHECKHR(IMFMediaEngineClassFactory_CreateInstance(f, 0, a, &e), MF_E_ATTRIBUTENOTFOUND);
    CHECK(e == NULL);
    /* a callback attribute that is not an IMFMediaEngineNotify */
    IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)a);
    CHECKHR(IMFMediaEngineClassFactory_CreateInstance(f, 0, a, &e), E_NOINTERFACE);
    IMFAttributes_Release(a);
    IMFMediaEngineClassFactory_Release(f);
}

static void test_time_range(void)
{
    IMFMediaEngineClassFactoryEx *f = NULL;
    IMFMediaTimeRange *r = NULL;
    double s = -1, t = -1;
    CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactoryEx, (void **)&f);
    if (!f) { CHECK(0); return; }
    CHECKHR(IMFMediaEngineClassFactoryEx_CreateTimeRange(f, NULL), E_POINTER);
    CHECKHR(IMFMediaEngineClassFactoryEx_CreateTimeRange(f, &r), S_OK);
    CHECK(IMFMediaTimeRange_GetLength(r) == 0);
    CHECKHR(IMFMediaTimeRange_GetStart(r, 0, &s), E_INVALIDARG);
    CHECKHR(IMFMediaTimeRange_GetEnd(r, 0, &t), E_INVALIDARG);
    CHECK(s == -1 && t == -1);
    CHECK(!IMFMediaTimeRange_ContainsTime(r, 0.0));
    CHECKHR(IMFMediaTimeRange_AddRange(r, 0.1, 1.0), S_OK);
    CHECKHR(IMFMediaTimeRange_AddRange(r, 2.0, 3.0), S_OK);              /* disjoint: appended */
    CHECK(IMFMediaTimeRange_GetLength(r) == 2);
    CHECKHR(IMFMediaTimeRange_AddRange(r, 0.2, 0.5), S_OK);              /* inside the first: nothing */
    CHECK(IMFMediaTimeRange_GetLength(r) == 2);
    CHECKHR(IMFMediaTimeRange_GetStart(r, 0, &s), S_OK); CHECKHR(IMFMediaTimeRange_GetEnd(r, 0, &t), S_OK);
    CHECK(s == 0.1 && t == 1.0);
    CHECKHR(IMFMediaTimeRange_AddRange(r, 0.0, 1.5), S_OK);              /* around the first: replaces it */
    CHECKHR(IMFMediaTimeRange_GetStart(r, 0, &s), S_OK); CHECKHR(IMFMediaTimeRange_GetEnd(r, 0, &t), S_OK);
    CHECK(s == 0.0 && t == 1.5);
    CHECKHR(IMFMediaTimeRange_AddRange(r, 2.5, 4.0), S_OK);              /* overlaps the second: extends it */
    CHECKHR(IMFMediaTimeRange_GetStart(r, 1, &s), S_OK); CHECKHR(IMFMediaTimeRange_GetEnd(r, 1, &t), S_OK);
    CHECK(s == 2.0 && t == 4.0);
    CHECK(IMFMediaTimeRange_GetLength(r) == 2);
    CHECK(IMFMediaTimeRange_ContainsTime(r, 1.5));
    CHECK(IMFMediaTimeRange_ContainsTime(r, 3.0));
    CHECK(!IMFMediaTimeRange_ContainsTime(r, 1.75));
    CHECKHR(IMFMediaTimeRange_GetStart(r, 2, &s), E_INVALIDARG);
    CHECKHR(IMFMediaTimeRange_Clear(r), S_OK);
    CHECK(IMFMediaTimeRange_GetLength(r) == 0);
    IMFMediaTimeRange_Release(r);
    IMFMediaEngineClassFactoryEx_Release(f);
}

static void test_error_object(void)
{
    IMFMediaEngineClassFactoryEx *f = NULL;
    IMFMediaError *err = NULL;
    CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactoryEx, (void **)&f);
    if (!f) { CHECK(0); return; }
    CHECKHR(IMFMediaEngineClassFactoryEx_CreateError(f, NULL), E_POINTER);
    CHECKHR(IMFMediaEngineClassFactoryEx_CreateError(f, &err), S_OK);
    CHECK(IMFMediaError_GetErrorCode(err) == MF_MEDIA_ENGINE_ERR_NOERROR);
    CHECKHR(IMFMediaError_GetExtendedErrorCode(err), S_OK);
    CHECKHR(IMFMediaError_SetErrorCode(err, MF_MEDIA_ENGINE_ERR_ENCRYPTED + 1), E_INVALIDARG);
    CHECKHR(IMFMediaError_SetErrorCode(err, MF_MEDIA_ENGINE_ERR_DECODE), S_OK);
    CHECK(IMFMediaError_GetErrorCode(err) == MF_MEDIA_ENGINE_ERR_DECODE);
    CHECKHR(IMFMediaError_SetExtendedErrorCode(err, E_FAIL), S_OK);
    CHECKHR(IMFMediaError_GetExtendedErrorCode(err), E_FAIL);
    IMFMediaError_Release(err);
    IMFMediaEngineClassFactoryEx_Release(f);
}

static void test_engine_api(void)
{
    static Notify n, n2;   /* never re-initialised while an engine may still hold it */
    IMFMediaEngineEx *e;
    IMFMediaError *err = (IMFMediaError *)0xdead, *err2 = NULL;
    IMFMediaTimeRange *r = NULL;
    LONGLONG pts = 0;
    DWORD x = 77, cx = 0, cy = 0;
    MF_MEDIA_ENGINE_CANPLAY can;
    BSTR b;
    nt_init(&n);
    e = engine(&n, 0, NULL, 0);
    if (!e) return;
    /* the HTML media element's initial state */
    CHECK(IMFMediaEngineEx_GetNetworkState(e) == MF_MEDIA_ENGINE_NETWORK_EMPTY);
    CHECK(IMFMediaEngineEx_GetReadyState(e) == MF_MEDIA_ENGINE_READY_HAVE_NOTHING);
    CHECK(IMFMediaEngineEx_IsPaused(e));
    CHECK(!IMFMediaEngineEx_IsEnded(e));
    CHECK(isnan(IMFMediaEngineEx_GetDuration(e)));
    CHECK(IMFMediaEngineEx_GetCurrentTime(e) == 0.0);
    CHECK(IMFMediaEngineEx_GetVolume(e) == 1.0);
    CHECK(IMFMediaEngineEx_GetPlaybackRate(e) == 1.0);
    CHECK(!IMFMediaEngineEx_HasVideo(e) && !IMFMediaEngineEx_HasAudio(e));
    /* errors: none, then the one set; GetError makes a new object each time */
    CHECKHR(IMFMediaEngineEx_GetError(e, NULL), E_POINTER);
    CHECKHR(IMFMediaEngineEx_GetError(e, &err), S_OK);
    CHECK(err == NULL);
    CHECKHR(IMFMediaEngineEx_SetErrorCode(e, MF_MEDIA_ENGINE_ERR_ENCRYPTED + 1), E_INVALIDARG);
    CHECKHR(IMFMediaEngineEx_SetErrorCode(e, MF_MEDIA_ENGINE_ERR_NETWORK), S_OK);
    CHECKHR(IMFMediaEngineEx_GetError(e, &err), S_OK);
    CHECKHR(IMFMediaEngineEx_GetError(e, &err2), S_OK);
    CHECK(err && err2 && err != err2);
    if (err) { CHECK(IMFMediaError_GetErrorCode(err) == MF_MEDIA_ENGINE_ERR_NETWORK); IMFMediaError_Release(err); }
    if (err2) IMFMediaError_Release(err2);
    CHECKHR(IMFMediaEngineEx_SetErrorCode(e, MF_MEDIA_ENGINE_ERR_NOERROR), S_OK);
    /* nothing loaded */
    CHECKHR(IMFMediaEngineEx_GetNumberOfStreams(e, &x), E_FAIL);
    CHECK(x == 77);
    CHECKHR(IMFMediaEngineEx_GetResourceCharacteristics(e, &x), E_FAIL);
    CHECKHR(IMFMediaEngineEx_SetSourceFromByteStream(e, NULL, NULL), E_POINTER);
    CHECKHR(IMFMediaEngineEx_OnVideoStreamTick(e, NULL), E_POINTER);
    CHECKHR(IMFMediaEngineEx_OnVideoStreamTick(e, &pts), S_FALSE);
    CHECK(pts == MINLONGLONG);
    CHECKHR(IMFMediaEngineEx_GetNativeVideoSize(e, &cx, &cy), E_FAIL);
    CHECKHR(IMFMediaEngineEx_GetCurrentSource(e, &b), S_OK);
    CHECK(b == NULL);
    CHECKHR(IMFMediaEngineEx_GetBuffered(e, &r), S_OK);
    if (r) { CHECK(IMFMediaTimeRange_GetLength(r) == 0); IMFMediaTimeRange_Release(r); }
    /* CanPlayType */
    b = SysAllocString(L"video/mp4");
    CHECKHR(IMFMediaEngineEx_CanPlayType(e, b, NULL), E_POINTER);
    can = 77; CHECKHR(IMFMediaEngineEx_CanPlayType(e, b, &can), S_OK);
    CHECK(can != MF_MEDIA_ENGINE_CANPLAY_NOT_SUPPORTED);
    SysFreeString(b);
    /* codecs=: PROBABLY only when every listed codec is decodable */
    b = SysAllocString(L"video/mp4; codecs=\"avc1.42E01E, mp4a.40.2\"");
    can = 77; CHECKHR(IMFMediaEngineEx_CanPlayType(e, b, &can), S_OK);
    CHECK(can == MF_MEDIA_ENGINE_CANPLAY_PROBABLY);
    SysFreeString(b);
    /* regression: any codecs= parameter used to give PROBABLY */
    b = SysAllocString(L"video/mp4; codecs=\"avc1.42E01E, xyz9.1\"");
    can = 77; CHECKHR(IMFMediaEngineEx_CanPlayType(e, b, &can), S_OK);
    CHECK(can == MF_MEDIA_ENGINE_CANPLAY_NOT_SUPPORTED);
    SysFreeString(b);
    b = SysAllocString(L"application/x-not-media");
    can = 77; CHECKHR(IMFMediaEngineEx_CanPlayType(e, b, &can), S_OK);
    CHECK(can == MF_MEDIA_ENGINE_CANPLAY_NOT_SUPPORTED);
    SysFreeString(b);
    /* properties */
    CHECKHR(IMFMediaEngineEx_SetLoop(e, TRUE), S_OK);
    CHECK(IMFMediaEngineEx_GetLoop(e));
    CHECKHR(IMFMediaEngineEx_SetLoop(e, FALSE), S_OK);
    CHECKHR(IMFMediaEngineEx_SetVolume(e, 0.25), S_OK);
    CHECK(IMFMediaEngineEx_GetVolume(e) == 0.25);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_VOLUMECHANGE, 0, 3000) >= 0);
    CHECKHR(IMFMediaEngineEx_SetMuted(e, TRUE), S_OK);
    CHECK(IMFMediaEngineEx_GetMuted(e));
    CHECK(IMFMediaEngineEx_IsPlaybackRateSupported(e, 1.0));
    CHECK(!IMFMediaEngineEx_IsPlaybackRateSupported(e, -1.0));
    CHECKHR(IMFMediaEngineEx_GetStatistics(e, MF_MEDIA_ENGINE_STATISTIC_FRAMES_RENDERED, NULL), E_POINTER);
    /* Play without a source: S_OK, no longer paused at once */
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    CHECK(!IMFMediaEngineEx_IsPaused(e));
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAY, 0, 3000) >= 0);
    CHECKHR(IMFMediaEngineEx_Pause(e), S_OK);
    CHECK(IMFMediaEngineEx_IsPaused(e));
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    /* Shutdown: then most calls fail; loop/autoplay/preload stay accessible; still not paused */
    CHECKHR(IMFMediaEngineEx_Shutdown(e), S_OK);
    CHECKHR(IMFMediaEngineEx_Shutdown(e), MF_E_SHUTDOWN);
    CHECKHR(IMFMediaEngineEx_Play(e), MF_E_SHUTDOWN);
    CHECKHR(IMFMediaEngineEx_Pause(e), MF_E_SHUTDOWN);
    CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, 1.0), MF_E_SHUTDOWN);
    CHECKHR(IMFMediaEngineEx_GetError(e, &err), MF_E_SHUTDOWN);
    CHECKHR(IMFMediaEngineEx_OnVideoStreamTick(e, &pts), MF_E_SHUTDOWN);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, NULL, NULL, NULL, NULL), MF_E_SHUTDOWN);
    b = SysAllocString(L"x.mp4");
    CHECKHR(IMFMediaEngineEx_SetSource(e, b), MF_E_SHUTDOWN);
    SysFreeString(b);
    CHECKHR(IMFMediaEngineEx_SetLoop(e, TRUE), S_OK);
    CHECK(IMFMediaEngineEx_GetLoop(e));
    CHECKHR(IMFMediaEngineEx_SetAutoPlay(e, TRUE), S_OK);
    CHECKHR(IMFMediaEngineEx_SetPreload(e, MF_MEDIA_ENGINE_PRELOAD_AUTOMATIC), S_OK);
    CHECK(!IMFMediaEngineEx_IsPaused(e));
    CHECK(IMFMediaEngineEx_GetNetworkState(e) == MF_MEDIA_ENGINE_NETWORK_EMPTY);
    {   /* no callback after Shutdown returned */
        int before = n.n;
        Sleep(300);
        CHECK(n.n == before);
    }
    IMFMediaEngineEx_Release(e);
    /* released without Shutdown: the engine lives on, holds its callback, and Shutdown is what ends it (recorded: sweep184 and
     * sweep185, busy.IMFMediaEngine.last_Release.*, answers Y and AL) */
    nt_init(&n2);
    e = engine(&n2, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    if (e) {
        IMFMediaEngineEx_Play(e);
        CHECK(IMFMediaEngineEx_Release(e) != 0);
        CHECK(n2.ref > 1);
        CHECKHR(IMFMediaEngineEx_Shutdown(e), S_OK);
        CHECK(n2.ref == 1);
    }
}

/* ------------------------------------------------------------------ playback */

/* a 32bpp WIC bitmap's pixel (B, G, R, A) */
static DWORD wic_pixel(IWICBitmap *bmp, UINT x, UINT y)
{
    IWICBitmapLock *l = NULL;
    WICRect rc = { 0, 0, 0, 0 };
    UINT w, h, stride = 0, size = 0;
    BYTE *p = NULL;
    DWORD v = 0;
    IWICBitmap_GetSize(bmp, &w, &h);
    rc.Width = w; rc.Height = h;
    if (IWICBitmap_Lock(bmp, &rc, WICBitmapLockRead, &l) != S_OK) return 0xdeadbeef;
    IWICBitmapLock_GetStride(l, &stride);
    IWICBitmapLock_GetDataPointer(l, &size, &p);
    memcpy(&v, p + y * stride + x * 4, 4);
    IWICBitmapLock_Release(l);
    return v;
}
#define B_(v) ((v) & 0xff)
#define G_(v) ((v) >> 8 & 0xff)
#define R_(v) ((v) >> 16 & 0xff)
#define IS_RED(v) (R_(v) > 230 && G_(v) < 30 && B_(v) < 30)
#define IS_BLUE(v) (B_(v) > 230 && R_(v) < 30 && G_(v) < 30)
#define IS_BLACK(v) (R_(v) < 8 && G_(v) < 8 && B_(v) < 8)

static IWICImagingFactory *wic;
static IWICBitmap *wic_bitmap(UINT w, UINT h, const GUID *fmt)
{
    IWICBitmap *b = NULL;
    if (!wic) CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    if (wic) IWICImagingFactory_CreateBitmap(wic, w, h, fmt, WICBitmapCacheOnLoad, &b);
    CHECK(b != NULL);
    return b;
}

static void check_thread(Notify *n, DWORD main_tid)
{
    /* every callback (but the ones Windows sends from inside SetCurrentTime) comes from the engine's one worker */
    DWORD worker = 0;
    int bad = 0;
    for (int i = 0; i < n->n; i++) {
        if (n->tid[i] == main_tid) continue;
        if (!worker) worker = n->tid[i];
        else if (n->tid[i] != worker) bad++;
    }
    CHECK(worker != 0 && bad == 0);
}

static void test_audio_mode(void)
{
    static Notify n;
    IMFMediaEngineEx *e;
    int a, b, c, d, i;
    nt_init(&n);
    e = engine(&n, 0, NULL, 0);
    if (!e) return;
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    CHECK(IMFMediaEngineEx_GetNetworkState(e) == MF_MEDIA_ENGINE_NETWORK_LOADING);
    d = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000);
    CHECK(d >= 0);
    /* the load sequence, in order */
    i = nt_find(&n, MF_MEDIA_ENGINE_EVENT_LOADSTART, 0);
    a = nt_find(&n, MF_MEDIA_ENGINE_EVENT_DURATIONCHANGE, 0);
    b = nt_find(&n, MF_MEDIA_ENGINE_EVENT_LOADEDMETADATA, 0);
    c = nt_find(&n, MF_MEDIA_ENGINE_EVENT_LOADEDDATA, 0);
    CHECK(i >= 0 && i < a && a < b && b < c && c < d);
    CHECK(nt_find(&n, MF_MEDIA_ENGINE_EVENT_ERROR, 0) < 0);
    CHECK(IMFMediaEngineEx_GetReadyState(e) == MF_MEDIA_ENGINE_READY_HAVE_ENOUGH_DATA);
    CHECK(fabs(IMFMediaEngineEx_GetDuration(e) - 2.0) < 0.15);
    CHECK(IMFMediaEngineEx_HasAudio(e));
    CHECK(IMFMediaEngineEx_IsPaused(e));
    {
        BSTR url = NULL;
        CHECKHR(IMFMediaEngineEx_GetCurrentSource(e, &url), S_OK);
        CHECK(url && wcsstr(url, L"mfeng.mp4"));
        SysFreeString(url);
        DWORD cnt = 0;
        CHECKHR(IMFMediaEngineEx_GetNumberOfStreams(e, &cnt), S_OK);
        CHECK(cnt == 2);
        IMFMediaTimeRange *r = NULL;
        CHECKHR(IMFMediaEngineEx_GetSeekable(e, &r), S_OK);
        if (r) { double t = 0; CHECK(IMFMediaTimeRange_GetLength(r) == 1); IMFMediaTimeRange_GetEnd(r, 0, &t); CHECK(fabs(t - 2.0) < 0.15); IMFMediaTimeRange_Release(r); }
    }
    /* play to the end */
    DWORD t0 = GetTickCount();
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    a = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAY, d, 3000);
    b = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAYING, d, 5000);
    CHECK(a >= 0 && b > a);
    Sleep(600);
    {
        double t = IMFMediaEngineEx_GetCurrentTime(e);
        CHECK(t > 0.2 && t < 1.9);
    }
    c = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ENDED, d, 8000);
    CHECK(c > b);
    CHECK(GetTickCount() - t0 >= 1700);   /* at the presentation clock's pace */
    CHECK(nt_find(&n, MF_MEDIA_ENGINE_EVENT_TIMEUPDATE, b) > b);
    CHECK(IMFMediaEngineEx_IsEnded(e));
    CHECK(IMFMediaEngineEx_IsPaused(e));
    CHECK(fabs(IMFMediaEngineEx_GetCurrentTime(e) - IMFMediaEngineEx_GetDuration(e)) < 0.01);
    check_thread(&n, GetCurrentThreadId());
    CHECKHR(IMFMediaEngineEx_Shutdown(e), S_OK);
    IMFMediaEngineEx_Release(e);
}

static void test_bad_source(void)
{
    static Notify n;
    IMFMediaEngineEx *e;
    IMFMediaError *err = NULL;
    int i;
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    if (!e) return;
    CHECKHR(set_source(e, full(L"notmedia.txt")), S_OK);
    i = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ERROR, 0, 10000);
    CHECK(i >= 0);
    if (i >= 0) { CHECK(n.p1[i] == MF_MEDIA_ENGINE_ERR_SRC_NOT_SUPPORTED); CHECK((HRESULT)n.p2[i] < 0); }
    CHECK(nt_find(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0) < 0);
    CHECK(IMFMediaEngineEx_GetNetworkState(e) == MF_MEDIA_ENGINE_NETWORK_NO_SOURCE);
    CHECKHR(IMFMediaEngineEx_GetError(e, &err), S_OK);
    if (err) { CHECK(IMFMediaError_GetErrorCode(err) == MF_MEDIA_ENGINE_ERR_SRC_NOT_SUPPORTED); IMFMediaError_Release(err); }
    else CHECK(0);
    /* a missing file too */
    nt_reset(&n);
    CHECKHR(set_source(e, full(L"does-not-exist.mp4")), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ERROR, 0, 10000) >= 0);
    /* the engine recovers with a good source */
    nt_reset(&n);
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000) >= 0);
    CHECKHR(IMFMediaEngineEx_GetError(e, &err), S_OK);
    CHECK(err == NULL);
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
}

typedef struct { IMFMediaEngineEx *e; IWICBitmap *bmp; LONG stop; } Hammer;
static DWORD WINAPI hammer_transfer(void *p)
{
    Hammer *h = p;
    while (!h->stop) IMFMediaEngineEx_TransferVideoFrame(h->e, (IUnknown *)h->bmp, NULL, NULL, NULL);
    return 0;
}
static DWORD WINAPI hammer_stats(void *p)
{
    Hammer *h = p;
    PROPVARIANT pv;
    while (!h->stop) IMFMediaEngineEx_GetStatistics(h->e, MF_MEDIA_ENGINE_STATISTIC_FRAMES_RENDERED, &pv);
    return 0;
}

/* waits (by OnVideoStreamTick, up to `ms`) for the frame that shows time `t` (seconds): its pts */
static LONGLONG wait_frame_at(IMFMediaEngineEx *e, double t, DWORD ms)
{
    LONGLONG want = (LONGLONG)(t * 1e7), pts = -1;
    DWORD end = GetTickCount() + ms;
    do {
        if (IMFMediaEngineEx_OnVideoStreamTick(e, &pts) == S_OK && pts <= want && pts + 1000000 > want) return pts;
        Sleep(5);
    } while ((LONG)(end - GetTickCount()) > 0);
    printf("  (no frame for %.2f s; last pts %lld)\n", t, (long long)pts);
    return -1;
}
static ULONG frames_rendered(IMFMediaEngineEx *e)
{
    PROPVARIANT pv;
    PropVariantInit(&pv);
    CHECKHR(IMFMediaEngineEx_GetStatistics(e, MF_MEDIA_ENGINE_STATISTIC_FRAMES_RENDERED, &pv), S_OK);
    return pv.vt == VT_UI4 ? pv.ulVal : 0;
}

/* frame-server mode into WIC bitmaps (no DXGI manager): the frame before Play, letterboxing, seek, loop */
static void test_frame_server_wic(void)
{
    static Notify n;
    IMFMediaEngineEx *e;
    IWICBitmap *bmp, *wide, *rgba;
    LONGLONG pts = 1;
    DWORD cx = 0, cy = 0, v;
    ULONG frames;
    int i, k;
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    if (!e) return;
    bmp = wic_bitmap(64, 48, &GUID_WICPixelFormat32bppBGRA);
    wide = wic_bitmap(128, 48, &GUID_WICPixelFormat32bppBGRA);
    rgba = wic_bitmap(64, 48, &GUID_WICPixelFormat32bppRGBA);
    if (!bmp || !wide || !rgba) return;
    /* no frame yet */
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), MF_E_UNEXPECTED);
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    i = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_FIRSTFRAMEREADY, 0, 10000);
    CHECK(i >= 0);
    k = nt_find(&n, MF_MEDIA_ENGINE_EVENT_FORMATCHANGE, 0);
    CHECK(k >= 0 && k < i && nt_find(&n, MF_MEDIA_ENGINE_EVENT_LOADEDMETADATA, 0) < k);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 5000) > i);
    CHECK(IMFMediaEngineEx_HasVideo(e));
    CHECKHR(IMFMediaEngineEx_GetNativeVideoSize(e, &cx, &cy), S_OK);
    CHECK(cx == 64 && cy == 48);
    CHECKHR(IMFMediaEngineEx_GetNativeVideoSize(e, NULL, NULL), E_INVALIDARG);
    CHECKHR(IMFMediaEngineEx_GetVideoAspectRatio(e, &cx, &cy), S_OK);
    CHECK(cx == 4 && cy == 3);
    /* the first frame is there before Play; one tick reports it, the next has nothing new */
    CHECKHR(IMFMediaEngineEx_OnVideoStreamTick(e, &pts), S_OK);
    CHECK(pts == 0);
    CHECKHR(IMFMediaEngineEx_OnVideoStreamTick(e, &pts), S_FALSE);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, NULL, NULL, NULL, NULL), E_POINTER);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)e, NULL, NULL, NULL), E_NOINTERFACE);   /* not a surface */
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), S_OK);
    v = wic_pixel(bmp, 32, 24); CHECK(IS_RED(v));
    v = wic_pixel(bmp, 0, 0); CHECK(IS_RED(v));
    v = wic_pixel(rgba, 5, 5);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)rgba, NULL, NULL, NULL), S_OK);
    v = wic_pixel(rgba, 5, 5); CHECK((v & 0xff) > 230 && (v >> 16 & 0xff) < 30);   /* R first */
    /* 128x48: pillarboxed, the 4:3 picture in the middle 64 columns, black bars */
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)wide, NULL, NULL, NULL), S_OK);
    v = wic_pixel(wide, 10, 24); CHECK(IS_BLACK(v));
    v = wic_pixel(wide, 117, 24); CHECK(IS_BLACK(v));
    v = wic_pixel(wide, 64, 24); CHECK(IS_RED(v));
    {   /* a destination rectangle with a border colour: the rest of the bitmap is black */
        RECT dst = { 64, 0, 128, 24 };
        MFARGB border = { 0, 255, 0, 255 };   /* B, G, R, A: green */
        MFVideoNormalizedRect bad = { 0.5f, 0.0f, 0.25f, 1.0f };
        CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)wide, NULL, &dst, &border), S_OK);
        v = wic_pixel(wide, 10, 24); CHECK(IS_BLACK(v));
        v = wic_pixel(wide, 66, 12); CHECK(G_(v) > 230 && R_(v) < 30);   /* letterbox bar inside dst */
        v = wic_pixel(wide, 96, 12); CHECK(IS_RED(v));
        CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)wide, &bad, NULL, NULL), E_INVALIDARG);
        RECT empty = { 10, 10, 10, 20 };
        CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)wide, NULL, &empty, NULL), E_INVALIDARG);
    }
    /* seek while paused: SEEKING from inside the call, then the frame at the new position */
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, 1.5), S_OK);
    CHECK(nt_find(&n, MF_MEDIA_ENGINE_EVENT_SEEKING, 0) == 0 && n.tid[0] == GetCurrentThreadId());
    CHECK(fabs(IMFMediaEngineEx_GetCurrentTime(e) - 1.5) < 0.01);
    for (k = 0; k < 100 && IMFMediaEngineEx_OnVideoStreamTick(e, &pts) != S_OK; k++) Sleep(20);
    CHECK(k < 100 && pts >= 13000000 && pts <= 16000000);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), S_OK);
    v = wic_pixel(bmp, 32, 24); CHECK(IS_BLUE(v));
    CHECK(IMFMediaEngineEx_IsPaused(e));
    /* positions are clamped to the clip */
    CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, -5.0), S_OK);
    CHECK(IMFMediaEngineEx_GetCurrentTime(e) == 0.0);
    for (k = 0; k < 250 && !(IMFMediaEngineEx_OnVideoStreamTick(e, &pts) == S_OK && pts < 1000000); k++) Sleep(20);
    CHECK(k < 250 && pts < 1000000);   /* (its frame first: a second paused seek right behind one is a separate case) */
    /* play from 1.5: frames keep coming at their times until ENDED */
    /* the frame at 1.5 is there before Play, and the count starts from it (bug, a flake: a fixed 300 ms for the paused
     * seek, and a total that counted the frames before; when the seek had not finished, Play rendered none of the blue
     * part) */
    CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, 1.5), S_OK);
    CHECK(wait_frame_at(e, 1.5, 3000) == 15000000);
    frames = frames_rendered(e);
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAYING, 0, 5000) >= 0);
    i = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0, 5000);
    CHECK(i >= 0);
    CHECK(nt_find(&n, MF_MEDIA_ENGINE_EVENT_PAUSE, 0) >= 0 && nt_find(&n, MF_MEDIA_ENGINE_EVENT_PAUSE, 0) < i);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), S_OK);
    v = wic_pixel(bmp, 32, 24); CHECK(IS_BLUE(v));
    /* 1.6 .. 1.9 (regression: after two seeks back to back while paused the session delivered no frames) */
    k = (int)(frames_rendered(e) - frames);
    if (k < 3) { printf("FAIL: %d frames rendered from 1.5 to the end\n", k); fails++; }
    /* Play after the end starts over: the red part again */
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_SetLoop(e, TRUE), S_OK);
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    CHECK(!IMFMediaEngineEx_IsEnded(e));
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAYING, 0, 5000) >= 0);
    Sleep(300);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), S_OK);
    v = wic_pixel(bmp, 32, 24); CHECK(IS_RED(v));
    /* looping: past the end it seeks back to 0 instead of ENDED */
    i = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_SEEKING, 0, 5000);
    CHECK(i >= 0);
    Sleep(500);
    CHECK(nt_find(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0) < 0);
    CHECK(!IMFMediaEngineEx_IsPaused(e));
    {
        double t = IMFMediaEngineEx_GetCurrentTime(e);
        CHECK(t >= 0.0 && t < 1.5);
    }
    /* regression: TransferVideoFrame and GetStatistics on two threads took the engine's two locks in
     * opposite orders and deadlocked */
    {
        Hammer h = { e, bmp, 0 };
        HANDLE th[2];
        th[0] = CreateThread(NULL, 0, hammer_transfer, &h, 0, NULL);
        th[1] = CreateThread(NULL, 0, hammer_stats, &h, 0, NULL);
        Sleep(1500);
        InterlockedExchange(&h.stop, 1);
        CHECK(WaitForMultipleObjects(2, th, TRUE, 10000) == WAIT_OBJECT_0);
        CloseHandle(th[0]); CloseHandle(th[1]);
    }
    /* regression: a huge destination rectangle used to size the scaled picture before clipping
     * (about 40 GB here: abort); only the visible part is scaled now */
    {
        RECT huge = { 0, 0, 100000, 100000 }, around = { -1000000, -750000, 1000000, 750000 };
        CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, &huge, NULL), S_OK);
        v = wic_pixel(bmp, 32, 24); CHECK(IS_BLACK(v));   /* the 4:3 picture starts at y 12500 */
        CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, &around, NULL), S_OK);
        v = wic_pixel(bmp, 32, 24); CHECK(!IS_BLACK(v) && (IS_RED(v) || IS_BLUE(v)));
    }
    CHECKHR(IMFMediaEngineEx_Pause(e), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PAUSE, i, 3000) >= 0);
    check_thread(&n, GetCurrentThreadId());
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
    IWICBitmap_Release(bmp); IWICBitmap_Release(wide); IWICBitmap_Release(rgba);
}

/* seeks while paused, two back to back (regression: the second seek's frame was sometimes lost, and Play
 * afterwards rendered nothing): the last one wins, its frame is presented while paused, Play continues there */
static void test_paused_seeks(void)
{
    static Notify n;
    static const double pairs[][2] = { { 0.3, 1.5 }, { 1.7, 0.2 }, { -5.0, 1.5 }, { 1.2, 1.8 }, { 0.5, 0.9 }, { 0.5, 5.0 }, { 1.9, 0.0 }, { 0.4, 1.3 } };
    IMFMediaEngineEx *e;
    IWICBitmap *bmp;
    DWORD v;
    ULONG before;
    int i, k, ticks = 0;
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    bmp = wic_bitmap(64, 48, &GUID_WICPixelFormat32bppBGRA);
    if (!e || !bmp) return;
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000) >= 0);
    for (i = 0; i < (int)(sizeof pairs / sizeof pairs[0]); i++) {
        double b = pairs[i][1], dur = IMFMediaEngineEx_GetDuration(e);
        double t = b < 0 ? 0 : b > dur ? dur : b, shown = t > 1.95 ? 1.95 : t;   /* past the end: the last frame */
        int s1, s2;
        nt_reset(&n);
        CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, pairs[i][0]), S_OK);
        CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, b), S_OK);
        /* each seek: SEEKING from inside the call, SEEKED after it */
        s1 = nt_find(&n, MF_MEDIA_ENGINE_EVENT_SEEKING, 0);
        s2 = s1 >= 0 ? nt_find(&n, MF_MEDIA_ENGINE_EVENT_SEEKING, s1 + 1) : -1;
        CHECK(s1 == 0 && s2 > s1 && nt_wait(&n, MF_MEDIA_ENGINE_EVENT_SEEKED, s2, 3000) > s2);
        CHECK(fabs(IMFMediaEngineEx_GetCurrentTime(e) - t) < 0.01);
        if (wait_frame_at(e, shown, 3000) < 0) { printf("FAIL: pair %d: no frame at %.2f\n", i, shown); fails++; continue; }
        CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), S_OK);
        v = wic_pixel(bmp, 32, 24); CHECK(b < 1.0 ? IS_RED(v) : IS_BLUE(v));
        CHECK(IMFMediaEngineEx_IsPaused(e));
    }
    /* paused at 1.3: Play presents 1.4 .. 1.9 (six frames; a margin for load), then ENDED */
    before = frames_rendered(e);
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    for (k = 0; k < 600 && nt_find(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0) < 0; k++) {
        LONGLONG pts;
        if (IMFMediaEngineEx_OnVideoStreamTick(e, &pts) == S_OK) ticks++;
        Sleep(5);
    }
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0, 3000) >= 0);
    k = (int)(frames_rendered(e) - before);
    if (k < 4 || !ticks) { printf("FAIL: %d frames rendered, %d ticks after Play\n", k, ticks); fails++; }
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
    IWICBitmap_Release(bmp);
}

/* waits up to `ms` for IsSeeking to turn FALSE */
static BOOL wait_not_seeking(IMFMediaEngineEx *e, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while (IMFMediaEngineEx_IsSeeking(e)) {
        if ((LONG)(end - GetTickCount()) <= 0) return FALSE;
        Sleep(5);
    }
    return TRUE;
}

/* Play and Pause back to back while a paused seek runs (regression: the seek never ended, IsSeeking stayed
 * TRUE and a later Play sent PLAYING with the session still paused) */
static void test_paused_seek_play_pause(void)
{
    static Notify n;
    IMFMediaEngineEx *e;
    ULONG before;
    int i, k, ticks;
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    if (!e) return;
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000) >= 0);
    for (i = 0; i < 6; i++) {
        double t = i & 1 ? 0.4 : 1.2;
        nt_reset(&n);
        CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, t), S_OK);
        CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
        CHECKHR(IMFMediaEngineEx_Pause(e), S_OK);
        CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_SEEKED, 0, 3000) >= 0);
        if (!wait_not_seeking(e, 3000)) { printf("FAIL: round %d: still seeking\n", i); fails++; }
        CHECK(IMFMediaEngineEx_IsPaused(e));
        CHECK(fabs(IMFMediaEngineEx_GetCurrentTime(e) - t) < 0.01);
    }
    /* paused at 0.4 (or near it): Play presents frames up to the end */
    before = frames_rendered(e);
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAYING, 0, 3000) >= 0);
    for (k = ticks = 0; k < 600 && nt_find(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0) < 0; k++) {
        LONGLONG pts;
        if (IMFMediaEngineEx_OnVideoStreamTick(e, &pts) == S_OK) ticks++;
        Sleep(5);
    }
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0, 3000) >= 0);
    k = (int)(frames_rendered(e) - before);
    if (k < 8 || !ticks) { printf("FAIL: %d frames rendered, %d ticks after Play\n", k, ticks); fails++; }
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
}

/* a paused seek past the end of a shorter video track (mfeng_short.mp4: 1 s red video, 4 s audio): no frame
 * comes, so the seek ends after a short wait with the last frame, paused, and Play starts at the target
 * (regression: the session played on muted until the audio ended, and Play resumed that far) */
static void test_paused_seek_no_frame(void)
{
    static Notify n;
    IMFMediaEngineEx *e;
    IWICBitmap *bmp;
    DWORD start, took, v;
    double now;
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    bmp = wic_bitmap(64, 48, &GUID_WICPixelFormat32bppBGRA);
    if (!e || !bmp) return;
    CHECKHR(set_source(e, full(L"mfeng_short.mp4")), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000) >= 0);
    nt_reset(&n);
    start = GetTickCount();
    CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, 2.0), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_SEEKED, 0, 3000) >= 0);
    CHECK(wait_not_seeking(e, 3000));
    took = GetTickCount() - start;
    if (took > 1500) { printf("FAIL: the seek took %lu ms\n", (unsigned long)took); fails++; }
    CHECK(IMFMediaEngineEx_IsPaused(e));
    CHECK(fabs(IMFMediaEngineEx_GetCurrentTime(e) - 2.0) < 0.01);
    CHECK(wait_frame_at(e, 0.9, 1000) == 9000000);   /* the last frame, before the target */
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), S_OK);
    v = wic_pixel(bmp, 32, 24); CHECK(IS_RED(v));
    Sleep(300);
    CHECK(fabs(IMFMediaEngineEx_GetCurrentTime(e) - 2.0) < 0.01);
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAYING, 0, 3000) >= 0);
    now = IMFMediaEngineEx_GetCurrentTime(e);
    if (now < 1.99 || now > 2.25) { printf("FAIL: Play started at %.3f, not 2.0\n", now); fails++; }
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0, 5000) >= 0);
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
    IWICBitmap_Release(bmp);
}

/* SetSourceFromByteStream, autoplay, and Shutdown from inside a callback */
static void test_byte_stream_autoplay(void)
{
    static Notify n, n2;
    IMFMediaEngineEx *e;
    IMFByteStream *bs = NULL;
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    if (!e) return;
    CHECKHR(MFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, full(L"mfeng.mp4"), &bs), S_OK);
    if (!bs) return;
    CHECKHR(IMFMediaEngineEx_SetAutoPlay(e, TRUE), S_OK);
    CHECKHR(IMFMediaEngineEx_SetSourceFromByteStream(e, bs, NULL), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000) >= 0);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_PLAYING, 0, 5000) >= 0);
    CHECK(IMFMediaEngineEx_HasVideo(e) && IMFMediaEngineEx_HasAudio(e));
    {
        PROPVARIANT pv;
        PropVariantInit(&pv);
        CHECKHR(IMFMediaEngineEx_GetPresentationAttribute(e, &MF_PD_DURATION, &pv), S_OK);
        CHECK(pv.vt == VT_UI8 && pv.uhVal.QuadPart > 19000000 && pv.uhVal.QuadPart < 21500000);
        BOOL sel = FALSE;
        CHECKHR(IMFMediaEngineEx_GetStreamSelection(e, 0, &sel), S_OK);
        CHECK(sel);
        CHECKHR(IMFMediaEngineEx_GetStreamSelection(e, 9, &sel), E_INVALIDARG);
    }
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
    IMFByteStream_Release(bs);

    /* Shutdown called from the CANPLAY callback (on the engine's worker): S_OK, nothing after it */
    nt_init(&n2);
    e = engine(&n2, 0, NULL, 0);
    if (!e) return;
    n2.shutdown_on_canplay = (IMFMediaEngine *)e;
    n2.shutdown_hr = E_FAIL;
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    CHECK(nt_wait(&n2, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 10000) >= 0);
    Sleep(300);
    CHECKHR(n2.shutdown_hr, S_OK);
    CHECK(nt_find(&n2, MF_MEDIA_ENGINE_EVENT_CANPLAYTHROUGH, 0) < 0);
    CHECKHR(IMFMediaEngineEx_Play(e), MF_E_SHUTDOWN);
    IMFMediaEngineEx_Release(e);
}

/* ------------------------------------------------------------------ D3D11 (DXVK) */

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;

static int d3d_init(void)
{
    HMODULE m = LoadLibraryA("d3d11.dll");
    PFN_D3D11_CREATE_DEVICE create = m ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(m, "D3D11CreateDevice") : NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    if (!create) { printf("FAIL: no d3d11.dll\n"); fails++; return 0; }
    HRESULT hr = create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (hr != S_OK) hr = create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (hr != S_OK) { printf("FAIL: D3D11CreateDevice 0x%08lx\n", hr); fails++; return 0; }
    return 1;
}
static ID3D11Texture2D *texture(UINT w, UINT h, DXGI_FORMAT fmt, D3D11_USAGE usage, UINT bind)
{
    D3D11_TEXTURE2D_DESC d = { w, h, 1, 1, fmt, { 1, 0 }, usage, bind, 0, 0 };
    ID3D11Texture2D *t = NULL;
    if (usage == D3D11_USAGE_STAGING) d.CPUAccessFlags = D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE;
    if (usage == D3D11_USAGE_DYNAMIC) d.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
    CHECKHR(ID3D11Device_CreateTexture2D(dev, &d, NULL, &t), S_OK);
    return t;
}
/* reads a texture back (through a staging copy): `out` gets rows of w*bpp bytes (NV12: Y rows, then UV rows) */
static void readback(ID3D11Texture2D *t, BYTE *out)
{
    D3D11_TEXTURE2D_DESC d;
    D3D11_MAPPED_SUBRESOURCE m;
    ID3D11Texture2D *s;
    UINT rows, row;
    ID3D11Texture2D_GetDesc(t, &d);
    s = texture(d.Width, d.Height, d.Format, D3D11_USAGE_STAGING, 0);
    if (!s) return;
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)s, (ID3D11Resource *)t);
    if (ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)s, 0, D3D11_MAP_READ, 0, &m) == S_OK) {
        row = d.Format == DXGI_FORMAT_NV12 ? d.Width : d.Width * 4;
        rows = d.Format == DXGI_FORMAT_NV12 ? d.Height * 3 / 2 : d.Height;
        for (UINT y = 0; y < rows; y++) memcpy(out + y * row, (BYTE *)m.pData + y * m.RowPitch, row);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)s, 0);
    } else CHECK(0);
    ID3D11Texture2D_Release(s);
}
static DWORD tex_pixel(ID3D11Texture2D *t, UINT x, UINT y)
{
    static BYTE buf[256 * 256 * 4];
    D3D11_TEXTURE2D_DESC d;
    ID3D11Texture2D_GetDesc(t, &d);
    memset(buf, 0xcd, sizeof buf);
    readback(t, buf);
    return *(DWORD *)(buf + (y * d.Width + x) * 4);
}

static DWORD WINAPI try_lock_thread(void *p)
{
    IMFDXGIDeviceManager *m = p;
    HANDLE h = NULL;
    ID3D11Device *d = NULL;
    HRESULT hr;
    IMFDXGIDeviceManager_OpenDeviceHandle(m, &h);
    hr = IMFDXGIDeviceManager_LockDevice(m, h, &IID_ID3D11Device, (void **)&d, FALSE);
    if (d) { IMFDXGIDeviceManager_UnlockDevice(m, h, FALSE); ID3D11Device_Release(d); }
    IMFDXGIDeviceManager_CloseDeviceHandle(m, h);
    return (DWORD)hr;
}
static HRESULT lock_from_thread(IMFDXGIDeviceManager *m)
{
    HANDLE t = CreateThread(NULL, 0, try_lock_thread, m, 0, NULL);
    DWORD rc = 0;
    WaitForSingleObject(t, 10000);
    GetExitCodeThread(t, &rc);
    CloseHandle(t);
    return (HRESULT)rc;
}

static void test_dxgi_manager(void)
{
    IMFDXGIDeviceManager *m = NULL, *m2 = NULL, *shared = NULL;
    UINT token = 0, token2 = 0;
    HANDLE h = NULL, h2 = NULL;
    ID3D11Device *d = NULL;
    IUnknown *unk = NULL;
    CHECKHR(MFCreateDXGIDeviceManager(NULL, &m), E_POINTER);
    CHECKHR(MFCreateDXGIDeviceManager(&token, NULL), E_POINTER);
    CHECKHR(MFCreateDXGIDeviceManager(&token, &m), S_OK);
    CHECKHR(MFCreateDXGIDeviceManager(&token2, &m2), S_OK);
    CHECK(token && token2 && token != token2);
    /* before a device is set */
    CHECKHR(IMFDXGIDeviceManager_OpenDeviceHandle(m, &h), MF_E_DXGI_DEVICE_NOT_INITIALIZED_);
    CHECKHR(IMFDXGIDeviceManager_CloseDeviceHandle(m, NULL), E_HANDLE);
    /* ResetDevice: the right token and a D3D device */
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev, token + 1), E_INVALIDARG);
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, NULL, token), E_INVALIDARG);
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)m2, token), E_INVALIDARG);
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev, token), S_OK);
    CHECKHR(IMFDXGIDeviceManager_OpenDeviceHandle(m, NULL), E_POINTER);
    CHECKHR(IMFDXGIDeviceManager_OpenDeviceHandle(m, &h), S_OK);
    CHECKHR(IMFDXGIDeviceManager_OpenDeviceHandle(m, &h2), S_OK);
    CHECK(h && h2 && h != h2);
    CHECKHR(IMFDXGIDeviceManager_TestDevice(m, h), S_OK);
    /* GetVideoService */
    CHECKHR(IMFDXGIDeviceManager_GetVideoService(m, NULL, &IID_ID3D11Device, (void **)&d), E_HANDLE);
    CHECKHR(IMFDXGIDeviceManager_GetVideoService(m, h, &IID_ID3D11Device, (void **)&d), S_OK);
    CHECK(d == dev);
    if (d) { ID3D11Device_Release(d); d = NULL; }
    /* LockDevice: one thread at a time; the owner may lock several handles */
    CHECKHR(IMFDXGIDeviceManager_LockDevice(m, (HANDLE)(ULONG_PTR)1000, &IID_ID3D11Device, (void **)&d, FALSE), E_HANDLE);
    CHECKHR(IMFDXGIDeviceManager_UnlockDevice(m, h, FALSE), E_INVALIDARG);   /* not locked */
    CHECKHR(IMFDXGIDeviceManager_UnlockDevice(m, (HANDLE)(ULONG_PTR)1000, FALSE), E_FAIL);
    CHECKHR(IMFDXGIDeviceManager_LockDevice(m, h, &IID_ID3D11Device, (void **)&d, FALSE), S_OK);
    CHECK(d == dev);
    if (d) { ID3D11Device_Release(d); d = NULL; }
    CHECKHR(lock_from_thread(m), MF_E_DXGI_VIDEO_DEVICE_LOCKED_);
    CHECKHR(IMFDXGIDeviceManager_LockDevice(m, h2, &IID_IUnknown, (void **)&unk, FALSE), S_OK);
    if (unk) IUnknown_Release(unk);
    CHECKHR(IMFDXGIDeviceManager_UnlockDevice(m, h2, FALSE), S_OK);
    CHECKHR(IMFDXGIDeviceManager_UnlockDevice(m, h, FALSE), S_OK);
    CHECKHR(lock_from_thread(m), S_OK);
    /* closing a locked handle unlocks it */
    CHECKHR(IMFDXGIDeviceManager_LockDevice(m, h2, &IID_ID3D11Device, (void **)&d, FALSE), S_OK);
    if (d) { ID3D11Device_Release(d); d = NULL; }
    CHECKHR(IMFDXGIDeviceManager_CloseDeviceHandle(m, h2), S_OK);
    CHECKHR(IMFDXGIDeviceManager_CloseDeviceHandle(m, h2), E_HANDLE);
    CHECKHR(lock_from_thread(m), S_OK);
    /* regression: a reused handle slot used to add a second slot as well (Wine's OpenDeviceHandle) */
    CHECKHR(IMFDXGIDeviceManager_OpenDeviceHandle(m, &h2), S_OK);
    {
        HANDLE h3 = NULL;
        CHECKHR(IMFDXGIDeviceManager_OpenDeviceHandle(m, &h3), S_OK);
        CHECK(h3 != h2 && h3 != h);
        CHECKHR(IMFDXGIDeviceManager_TestDevice(m, h3), S_OK);
        IMFDXGIDeviceManager_CloseDeviceHandle(m, h3);
    }
    /* a new device invalidates the open handles */
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev, token), S_OK);
    CHECKHR(IMFDXGIDeviceManager_TestDevice(m, h), MF_E_DXGI_NEW_VIDEO_DEVICE_);
    CHECKHR(IMFDXGIDeviceManager_GetVideoService(m, h, &IID_ID3D11Device, (void **)&d), MF_E_DXGI_NEW_VIDEO_DEVICE_);
    CHECKHR(IMFDXGIDeviceManager_LockDevice(m, h, &IID_ID3D11Device, (void **)&d, FALSE), MF_E_DXGI_NEW_VIDEO_DEVICE_);
    CHECKHR(IMFDXGIDeviceManager_CloseDeviceHandle(m, h), S_OK);
    CHECKHR(IMFDXGIDeviceManager_CloseDeviceHandle(m, h2), S_OK);
    IMFDXGIDeviceManager_Release(m);
    IMFDXGIDeviceManager_Release(m2);
    /* the shared manager: the same object for every lock */
    token = 0;
    CHECKHR(MFLockDXGIDeviceManager(&token, &shared), S_OK);
    CHECK(shared != NULL && token != 0);
    CHECKHR(MFLockDXGIDeviceManager(NULL, &m), S_OK);
    CHECK(m == shared);
    CHECKHR(MFLockDXGIDeviceManager(&token, NULL), E_POINTER);
    if (m) IMFDXGIDeviceManager_Release(m);
    CHECKHR(MFUnlockDXGIDeviceManager(), S_OK);
    CHECKHR(MFUnlockDXGIDeviceManager(), S_OK);
    if (shared) IMFDXGIDeviceManager_Release(shared);
}

static void test_dxgi_buffer(void)
{
    ID3D11Texture2D *t = texture(64, 48, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
    ID3D11Texture2D *t3 = NULL;
    IMFMediaBuffer *b = NULL;
    IMF2DBuffer *b2 = NULL;
    IMFDXGIBuffer *dx = NULL;
    BYTE *p = NULL;
    LONG pitch = 0;
    DWORD max = 0, cur = 77;
    UINT sub = 9;
    IUnknown *unk = NULL;
    if (!t) return;
    CHECKHR(MFCreateDXGISurfaceBuffer(&IID_IUnknown, (IUnknown *)t, 0, FALSE, &b), E_INVALIDARG);
    CHECKHR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, NULL, 0, FALSE, &b), E_POINTER);
    CHECKHR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)t, 0, FALSE, NULL), E_POINTER);
    CHECKHR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)t, 0, FALSE, &b), S_OK);
    if (!b) return;
    CHECKHR(IMFMediaBuffer_GetMaxLength(b, &max), S_OK);
    CHECK(max == 64 * 48 * 4);
    CHECKHR(IMFMediaBuffer_GetCurrentLength(b, &cur), S_OK);
    CHECK(cur == 0);
    /* the linear lock: write a pattern, it reaches the texture */
    CHECKHR(IMFMediaBuffer_Lock(b, &p, &max, &cur), S_OK);
    if (p) for (DWORD i = 0; i < 64 * 48; i++) ((DWORD *)p)[i] = 0xff000000u | i;
    CHECKHR(IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer, (void **)&b2), S_OK);
    if (b2) CHECKHR(IMF2DBuffer_Lock2D(b2, &p, &pitch), MF_E_UNEXPECTED);   /* already locked linearly */
    CHECKHR(IMFMediaBuffer_Unlock(b), S_OK);
    CHECKHR(IMFMediaBuffer_Unlock(b), WAS_UNLOCKED_);
    CHECK(tex_pixel(t, 5, 2) == (0xff000000u | (2 * 64 + 5)));
    /* Lock2D maps the texture; Lock2DSize(Read) rejects nested write upgrades */
    if (b2) {
        IMF2DBuffer2 *b22 = NULL;
        CHECKHR(IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer2, (void **)&b22), S_OK);
        if (b22) {
            BYTE *s0 = NULL, *bs = NULL; LONG sp = 0; DWORD bl = 0;
            CHECKHR(IMF2DBuffer2_Lock2DSize(b22, MF2DBuffer_LockFlags_Read, &s0, &sp, &bs, &bl), S_OK);
            CHECK(s0 && sp >= 64 * 4 && bl >= (DWORD)sp * 48);
            if (s0) CHECK(*(DWORD *)(s0 + 3 * sp + 4 * 4) == (0xff000000u | (3 * 64 + 4)));
            /* nested write upgrade on a read-only lock must fail */
            BYTE *s1 = NULL; LONG sp1 = 0;
            CHECK(FAILED(IMF2DBuffer2_Lock2DSize(b22, MF2DBuffer_LockFlags_Write, &s1, &sp1, &bs, &bl)));
            CHECKHR(IMF2DBuffer2_Unlock2D(b22), S_OK);
            IMF2DBuffer2_Release(b22);
        }
        /* read-only Lock/Unlock cycle must preserve texture contents */
        CHECKHR(IMFMediaBuffer_Lock(b, &p, &max, &cur), S_OK);
        if (p) CHECK(((DWORD *)p)[2 * 64 + 5] == (0xff000000u | (2 * 64 + 5)));
        CHECKHR(IMFMediaBuffer_Unlock(b), S_OK);
        CHECK(tex_pixel(t, 5, 2) == (0xff000000u | (2 * 64 + 5)));
        CHECKHR(IMF2DBuffer_Unlock2D(b2), WAS_UNLOCKED_);
        CHECKHR(IMF2DBuffer_Lock2D(b2, NULL, &pitch), E_POINTER);
        CHECKHR(IMF2DBuffer_Lock2D(b2, &p, &pitch), S_OK);
        CHECK(p && pitch >= 64 * 4);
        if (p) CHECK(*(DWORD *)(p + 3 * pitch + 4 * 4) == (0xff000000u | (3 * 64 + 4)));
        CHECKHR(IMF2DBuffer_Unlock2D(b2), S_OK);
        IMF2DBuffer_Release(b2);
    }
    /* IMFDXGIBuffer */
    CHECKHR(IMFMediaBuffer_QueryInterface(b, &IID_IMFDXGIBuffer, (void **)&dx), S_OK);
    if (dx) {
        CHECKHR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, NULL), E_POINTER);
        CHECKHR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&t3), S_OK);
        CHECK(t3 == t);
        if (t3) ID3D11Texture2D_Release(t3);
        CHECKHR(IMFDXGIBuffer_GetSubresourceIndex(dx, &sub), S_OK);
        CHECK(sub == 0);
        CHECKHR(IMFDXGIBuffer_GetUnknown(dx, &MFSampleExtension_CleanPoint, &IID_IUnknown, (void **)&unk), MF_E_NOT_FOUND);
        CHECKHR(IMFDXGIBuffer_SetUnknown(dx, &MFSampleExtension_CleanPoint, (IUnknown *)b), S_OK);
        CHECKHR(IMFDXGIBuffer_SetUnknown(dx, &MFSampleExtension_CleanPoint, (IUnknown *)b), HRESULT_FROM_WIN32(ERROR_OBJECT_ALREADY_EXISTS));
        CHECKHR(IMFDXGIBuffer_GetUnknown(dx, &MFSampleExtension_CleanPoint, &IID_IMFMediaBuffer, (void **)&unk), S_OK);
        CHECK(unk == (IUnknown *)b);
        if (unk) IUnknown_Release(unk);
        CHECKHR(IMFDXGIBuffer_SetUnknown(dx, &MFSampleExtension_CleanPoint, NULL), S_OK);
        IMFDXGIBuffer_Release(dx);
    }
    IMFMediaBuffer_Release(b);
    /* Win11 26100 (mfplat:mfplat, commit 522611337): R32_FLOAT is a supported uncompressed DXGI format;
     * block-compressed BC1_UNORM is unsupported -> MF_E_INVALIDMEDIATYPE */
    {
        ID3D11Texture2D *f = texture(16, 16, DXGI_FORMAT_R32_FLOAT, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
        if (f) {
            IMFMediaBuffer *fb = NULL;
            CHECKHR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)f, 0, FALSE, &fb), S_OK);
            CHECK(fb != NULL);
            if (fb) IMFMediaBuffer_Release(fb);
            ID3D11Texture2D_Release(f);
        }
        ID3D11Texture2D *bc = texture(16, 16, DXGI_FORMAT_BC1_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
        if (bc) {
            CHECKHR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)bc, 0, FALSE, &b), MF_E_INVALIDMEDIATYPE);
            ID3D11Texture2D_Release(bc);
        }
    }
    ID3D11Texture2D_Release(t);
}

/* the source reader decoding into textures of the manager's device */
static void reader_d3d(IMFDXGIDeviceManager *m, const GUID *sub, DXGI_FORMAT want)
{
    IMFAttributes *a;
    IMFSourceReader *r = NULL;
    IMFMediaType *t;
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    IMFDXGIBuffer *dx = NULL;
    ID3D11Texture2D *tex = NULL;
    DWORD idx, flags = 0, n = 0;
    LONGLONG ts;
    static BYTE img[64 * 72 * 4];
    MFCreateAttributes(&a, 1);
    IMFAttributes_SetUnknown(a, &MF_SOURCE_READER_D3D_MANAGER, (IUnknown *)m);
    CHECKHR(MFCreateSourceReaderFromURL(full(L"mfeng.mp4"), a, &r), S_OK);
    IMFAttributes_Release(a);
    if (!r) return;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    CHECKHR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t), S_OK);
    IMFMediaType_Release(t);
    CHECKHR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &s), S_OK);
    if (!s) { CHECK(0); IMFSourceReader_Release(r); return; }
    CHECKHR(IMFSample_GetBufferCount(s, &n), S_OK);
    CHECK(n == 1);
    CHECKHR(IMFSample_GetBufferByIndex(s, 0, &b), S_OK);
    CHECKHR(IMFMediaBuffer_QueryInterface(b, &IID_IMFDXGIBuffer, (void **)&dx), S_OK);
    if (dx) {
        CHECKHR(IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&tex), S_OK);
        IMFDXGIBuffer_Release(dx);
    }
    if (tex) {
        D3D11_TEXTURE2D_DESC d;
        ID3D11Device *td = NULL;
        ID3D11Texture2D_GetDesc(tex, &d);
        CHECK(d.Width == 64 && d.Height == 48 && d.Format == want);
        CHECK(d.BindFlags & D3D11_BIND_SHADER_RESOURCE);
        ID3D11Texture2D_GetDevice(tex, &td);
        CHECK(td == dev);
        if (td) ID3D11Device_Release(td);
        readback(tex, img);
        if (want == DXGI_FORMAT_NV12) {   /* red in BT.601 limited range: Y 81, U 90, V 240 */
            CHECK(CLOSE_(img[24 * 64 + 32], 81, 6));
            CHECK(CLOSE_(img[48 * 64 + 12 * 64 + 32], 90, 6) && CLOSE_(img[48 * 64 + 12 * 64 + 33], 240, 6));
        } else {
            DWORD v = *(DWORD *)(img + (24 * 64 + 32) * 4);
            CHECK(IS_RED(v));
        }
        ID3D11Texture2D_Release(tex);
    } else CHECK(0);
    {   /* the buffer's linear lock reads the texture back */
        BYTE *p = NULL;
        DWORD len = 0;
        CHECKHR(IMFMediaBuffer_Lock(b, &p, NULL, &len), S_OK);
        if (p) {
            if (want == DXGI_FORMAT_NV12) CHECK(len == 64 * 72 && CLOSE_(p[10], 81, 6));
            else CHECK(len == 64 * 48 * 4 && IS_RED(*(DWORD *)p));
            IMFMediaBuffer_Unlock(b);
        }
    }
    IMFMediaBuffer_Release(b);
    IMFSample_Release(s);
    /* the later frames too: the second second is blue */
    {
        PROPVARIANT pos;
        PropVariantInit(&pos);
        pos.vt = VT_I8; pos.hVal.QuadPart = 15000000;
        CHECKHR(IMFSourceReader_SetCurrentPosition(r, &GUID_NULL_, &pos), S_OK);
    }
    s = NULL;
    CHECKHR(IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &s), S_OK);
    if (s) {
        CHECKHR(IMFSample_ConvertToContiguousBuffer(s, &b), S_OK);
        if (b) {
            BYTE *p = NULL;
            if (IMFMediaBuffer_Lock(b, &p, NULL, NULL) == S_OK) {
                if (want == DXGI_FORMAT_NV12) CHECK(CLOSE_(p[10], 41, 6));
                else CHECK(IS_BLUE(*(DWORD *)p));
                IMFMediaBuffer_Unlock(b);
            }
            IMFMediaBuffer_Release(b);
        }
        IMFSample_Release(s);
    } else CHECK(0);
    IMFSourceReader_Release(r);
}

static void test_reader_d3d(void)
{
    IMFDXGIDeviceManager *m = NULL;
    UINT token = 0;
    CHECKHR(MFCreateDXGIDeviceManager(&token, &m), S_OK);
    if (!m) return;
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev, token), S_OK);
    reader_d3d(m, &MFVideoFormat_RGB32, DXGI_FORMAT_B8G8R8X8_UNORM);
    reader_d3d(m, &MFVideoFormat_ARGB32, DXGI_FORMAT_B8G8R8A8_UNORM);
    reader_d3d(m, &MFVideoFormat_NV12, DXGI_FORMAT_NV12);
    IMFDXGIDeviceManager_Release(m);
}

static IMFSourceReader *rgb_reader(IMFDXGIDeviceManager *m, UINT bind)
{
    IMFAttributes *a;
    IMFSourceReader *r = NULL;
    IMFMediaType *t;
    MFCreateAttributes(&a, 2);
    IMFAttributes_SetUnknown(a, &MF_SOURCE_READER_D3D_MANAGER, (IUnknown *)m);
    if (bind) IMFAttributes_SetUINT32(a, &MF_SA_D3D11_BINDFLAGS, bind);
    CHECKHR(MFCreateSourceReaderFromURL(full(L"mfeng.mp4"), a, &r), S_OK);
    IMFAttributes_Release(a);
    if (!r) return NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    CHECKHR(IMFSourceReader_SetCurrentMediaType(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, t), S_OK);
    IMFMediaType_Release(t);
    return r;
}
/* the next video sample's texture (a reference), NULL at the end */
static ID3D11Texture2D *read_tex(IMFSourceReader *r, IMFSample **out)
{
    DWORD idx, flags = 0;
    LONGLONG ts;
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    IMFDXGIBuffer *dx = NULL;
    ID3D11Texture2D *t = NULL;
    *out = NULL;
    if (IMFSourceReader_ReadSample(r, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &flags, &ts, &s) != S_OK || !s) return NULL;
    if (IMFSample_GetBufferByIndex(s, 0, &b) == S_OK) {
        if (IMFMediaBuffer_QueryInterface(b, &IID_IMFDXGIBuffer, (void **)&dx) == S_OK) {
            IMFDXGIBuffer_GetResource(dx, &IID_ID3D11Texture2D, (void **)&t);
            IMFDXGIBuffer_Release(dx);
        }
        IMFMediaBuffer_Release(b);
    }
    *out = s;
    return t;
}
static ID3D11Device *tex_device(ID3D11Texture2D *t)
{
    ID3D11Device *d = NULL;
    ID3D11Texture2D_GetDevice(t, &d);
    if (d) ID3D11Device_Release(d);
    return d;
}

typedef struct { LONG stop; LONG loops; } Render;
static DWORD WINAPI render_thread(void *p)
{
    /* an application's render thread on the same immediate context */
    Render *r = p;
    static DWORD px[64 * 48];
    ID3D11Texture2D *a = texture(64, 48, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
    ID3D11Texture2D *b = texture(64, 48, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
    if (!a || !b) return 1;
    while (!r->stop) {
        ID3D11DeviceContext_UpdateSubresource(ctx, (ID3D11Resource *)a, 0, NULL, px, 64 * 4, 0);
        ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)b, (ID3D11Resource *)a);
        ID3D11DeviceContext_Flush(ctx);
        r->loops++;
    }
    ID3D11Texture2D_Release(a); ID3D11Texture2D_Release(b);
    return 0;
}

static void test_reader_d3d_threads(void)
{
    IMFDXGIDeviceManager *m = NULL;
    IMFSourceReader *r;
    ID3D10Multithread *mt = NULL;
    ID3D11Device *dev2 = NULL;
    ID3D11DeviceContext *ctx2 = NULL;
    IMFSample *s1, *s2, *s3;
    ID3D11Texture2D *t1, *t2, *t3;
    UINT token = 0;
    CHECKHR(MFCreateDXGIDeviceManager(&token, &m), S_OK);
    if (!m) return;
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev, token), S_OK);
    /* the reader writes through the immediate context from its thread: it makes the device
     * multithread-protected (a Titania safeguard; regression: it used the unprotected context) */
    CHECKHR(ID3D11Device_QueryInterface(dev, &IID_ID3D10Multithread, (void **)&mt), S_OK);
    if (mt) ID3D10Multithread_SetMultithreadProtected(mt, FALSE);
    r = rgb_reader(m, 0);
    if (r && mt) {
        Render rd = { 0, 0 };
        HANDLE th;
        int frames = 0, bad = 0;
        t1 = read_tex(r, &s1);
        CHECK(t1 != NULL);
        CHECK(ID3D10Multithread_GetMultithreadProtected(mt));
        if (t1) { D3D11_TEXTURE2D_DESC d; ID3D11Texture2D_GetDesc(t1, &d); CHECK(d.BindFlags == (D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET)); ID3D11Texture2D_Release(t1); }
        if (s1) IMFSample_Release(s1);
        /* turned off again by the application: the next sample turns it back on (regression: only when
         * the device changed) */
        ID3D10Multithread_SetMultithreadProtected(mt, FALSE);
        t1 = read_tex(r, &s1);
        CHECK(t1 != NULL);
        CHECK(ID3D10Multithread_GetMultithreadProtected(mt));
        if (t1) ID3D11Texture2D_Release(t1);
        if (s1) IMFSample_Release(s1);
        /* a render thread and the reader on the context at once: frames stay correct */
        th = CreateThread(NULL, 0, render_thread, &rd, 0, NULL);
        while ((t1 = read_tex(r, &s1))) {
            DWORD v = tex_pixel(t1, 32, 24);
            frames++;
            if (!IS_RED(v) && !IS_BLUE(v)) bad++;
            ID3D11Texture2D_Release(t1);
            IMFSample_Release(s1);
        }
        if (s1) IMFSample_Release(s1);
        InterlockedExchange(&rd.stop, 1);
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CloseHandle(th);
        CHECK(frames >= 15 && bad == 0 && rd.loops > 0);
    }
    if (r) IMFSourceReader_Release(r);
    if (mt) ID3D10Multithread_Release(mt);
    /* MF_SA_D3D11_BINDFLAGS picks the textures' bind flags */
    r = rgb_reader(m, D3D11_BIND_SHADER_RESOURCE);
    if (r) {
        t1 = read_tex(r, &s1);
        if (t1) { D3D11_TEXTURE2D_DESC d; ID3D11Texture2D_GetDesc(t1, &d); CHECK(d.BindFlags == D3D11_BIND_SHADER_RESOURCE); ID3D11Texture2D_Release(t1); }
        else CHECK(0);
        if (s1) IMFSample_Release(s1);
        IMFSourceReader_Release(r);
    }
    /* regression: after a device change a late-released sample of the old device went back into the
     * texture pool, and a later sample came on the old device */
    {
        HMODULE dll = GetModuleHandleA("d3d11.dll");
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(dll, "D3D11CreateDevice");
        D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
        CHECKHR(create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, &fl, 1, D3D11_SDK_VERSION, &dev2, NULL, &ctx2), S_OK);
    }
    r = dev2 ? rgb_reader(m, 0) : NULL;
    if (r) {
        t1 = read_tex(r, &s1);
        CHECK(t1 && tex_device(t1) == dev);
        CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev2, token), S_OK);
        t2 = read_tex(r, &s2);
        CHECK(t2 && tex_device(t2) == dev2);
        if (t1) ID3D11Texture2D_Release(t1);
        if (t2) ID3D11Texture2D_Release(t2);
        if (s2) IMFSample_Release(s2);
        if (s1) IMFSample_Release(s1);   /* the old device's texture comes back last */
        t3 = read_tex(r, &s3);
        CHECK(t3 && tex_device(t3) == dev2);
        if (t3) ID3D11Texture2D_Release(t3);
        if (s3) IMFSample_Release(s3);
        IMFSourceReader_Release(r);
    }
    IMFDXGIDeviceManager_Release(m);
    if (ctx2) ID3D11DeviceContext_Release(ctx2);
    if (dev2) ID3D11Device_Release(dev2);
}

/* Unity's and Unreal's pattern: frame server with a DXGI manager, OnVideoStreamTick each frame, then
 * TransferVideoFrame into a render-target texture */
/* TransferVideoFrame from a thread inside ID3D10Multithread::Enter() while another thread transfers */
typedef struct { IMFMediaEngineEx *e; ID3D11Texture2D *t1, *t2; ID3D10Multithread *mt; HRESULT hr1, hr2; } XferLock;
static DWORD WINAPI xfer_plain(void *p)
{
    XferLock *x = p;
    x->hr2 = IMFMediaEngineEx_TransferVideoFrame(x->e, (IUnknown *)x->t2, NULL, NULL, NULL);
    return 0;
}
static DWORD WINAPI xfer_entered(void *p)
{
    XferLock *x = p;
    HANDLE th;
    ID3D10Multithread_Enter(x->mt);
    th = CreateThread(NULL, 0, xfer_plain, x, 0, NULL);
    Sleep(300);   /* the other transfer composes, then waits for the context lock */
    x->hr1 = IMFMediaEngineEx_TransferVideoFrame(x->e, (IUnknown *)x->t1, NULL, NULL, NULL);
    ID3D10Multithread_Leave(x->mt);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    return 0;
}

static void test_engine_d3d(void)
{
    static Notify n;
    IMFDXGIDeviceManager *m = NULL;
    IMFMediaEngineEx *e;
    ID3D11Texture2D *bgra, *wide, *rgba, *nv12, *dyn, *imm = NULL;
    IWICBitmap *bmp;
    LONGLONG pts = 0;
    UINT token = 0;
    DWORD v;
    int i, k, frames = 0;
    static BYTE img[64 * 72];
    CHECKHR(MFCreateDXGIDeviceManager(&token, &m), S_OK);
    if (!m) return;
    CHECKHR(IMFDXGIDeviceManager_ResetDevice(m, (IUnknown *)dev, token), S_OK);
    nt_init(&n);
    e = engine(&n, DXGI_FORMAT_B8G8R8A8_UNORM, m, 0);
    if (!e) return;
    bgra = texture(64, 48, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE);
    wide = texture(128, 48, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE);
    rgba = texture(64, 48, DXGI_FORMAT_R8G8B8A8_UNORM, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE);
    nv12 = texture(64, 48, DXGI_FORMAT_NV12, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
    dyn = texture(64, 48, DXGI_FORMAT_B8G8R8A8_UNORM, D3D11_USAGE_DYNAMIC, D3D11_BIND_SHADER_RESOURCE);
    {
        static DWORD px[16 * 16];
        D3D11_TEXTURE2D_DESC d = { 16, 16, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_IMMUTABLE, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        D3D11_SUBRESOURCE_DATA init = { px, 64, 0 };
        ID3D11Device_CreateTexture2D(dev, &d, &init, &imm);
    }
    bmp = wic_bitmap(64, 48, &GUID_WICPixelFormat32bppBGRA);
    if (!bgra || !wide || !rgba || !nv12 || !dyn || !bmp) return;
    CHECKHR(set_source(e, full(L"mfeng.mp4")), S_OK);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_FIRSTFRAMEREADY, 0, 10000) >= 0);
    CHECK(nt_wait(&n, MF_MEDIA_ENGINE_EVENT_CANPLAY, 0, 5000) >= 0);
    CHECKHR(IMFMediaEngineEx_OnVideoStreamTick(e, &pts), S_OK);
    CHECK(pts == 0);
    /* with a DXGI manager no WIC bitmaps */
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bmp, NULL, NULL, NULL), E_NOINTERFACE);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bgra, NULL, NULL, NULL), S_OK);
    v = tex_pixel(bgra, 32, 24); CHECK(IS_RED(v) && (v >> 24) == 0xff);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)rgba, NULL, NULL, NULL), S_OK);
    v = tex_pixel(rgba, 32, 24); CHECK((v & 0xff) > 230 && (v >> 16 & 0xff) < 30);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)dyn, NULL, NULL, NULL), S_OK);
    v = tex_pixel(dyn, 0, 47); CHECK(IS_RED(v));
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)wide, NULL, NULL, NULL), S_OK);
    v = tex_pixel(wide, 10, 24); CHECK(IS_BLACK(v));
    v = tex_pixel(wide, 64, 24); CHECK(IS_RED(v));
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)nv12, NULL, NULL, NULL), S_OK);
    readback(nv12, img);
    CHECK(CLOSE_(img[24 * 64 + 32], 81, 8));
    if (imm) { CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)imm, NULL, NULL, NULL), E_INVALIDARG); ID3D11Texture2D_Release(imm); }
    /* regression: TransferVideoFrame held its scratch lock while it wrote through the context, so a thread
     * transferring inside ID3D10Multithread::Enter() and another transferring thread deadlocked */
    {
        XferLock x = { e, bgra, rgba, NULL, E_FAIL, E_FAIL };
        HANDLE th;
        CHECKHR(ID3D11Device_QueryInterface(dev, &IID_ID3D10Multithread, (void **)&x.mt), S_OK);
        if (x.mt) {
            ID3D10Multithread_SetMultithreadProtected(x.mt, TRUE);
            th = CreateThread(NULL, 0, xfer_entered, &x, 0, NULL);
            if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) { printf("FAIL: TransferVideoFrame deadlock\n"); ExitProcess(1); }
            CloseHandle(th);
            CHECKHR(x.hr1, S_OK); CHECKHR(x.hr2, S_OK);
            v = tex_pixel(bgra, 32, 24); CHECK(IS_RED(v));
            v = tex_pixel(rgba, 32, 24); CHECK((v & 0xff) > 230 && (v >> 16 & 0xff) < 30);
            ID3D10Multithread_Release(x.mt);
        }
    }
    /* play: a game's render loop ticks and transfers every frame */
    nt_reset(&n);
    CHECKHR(IMFMediaEngineEx_Play(e), S_OK);
    for (k = 0; k < 500 && nt_find(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0) < 0; k++) {
        if (IMFMediaEngineEx_OnVideoStreamTick(e, &pts) == S_OK) {
            CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bgra, NULL, NULL, NULL), S_OK);
            frames++;
        }
        Sleep(10);
    }
    i = nt_wait(&n, MF_MEDIA_ENGINE_EVENT_ENDED, 0, 2000);
    CHECK(i >= 0);
    CHECK(frames >= 12);   /* 20 frames at 10 fps; a few may be coalesced */
    v = tex_pixel(bgra, 32, 24); CHECK(IS_BLUE(v));
    /* seek back while ended (paused): the red frame again */
    CHECKHR(IMFMediaEngineEx_SetCurrentTime(e, 0.2), S_OK);
    for (k = 0; k < 100 && IMFMediaEngineEx_OnVideoStreamTick(e, &pts) != S_OK; k++) Sleep(20);
    CHECK(k < 100 && pts < 5000000);
    CHECKHR(IMFMediaEngineEx_TransferVideoFrame(e, (IUnknown *)bgra, NULL, NULL, NULL), S_OK);
    v = tex_pixel(bgra, 32, 24); CHECK(IS_RED(v));
    check_thread(&n, GetCurrentThreadId());
    IMFMediaEngineEx_Shutdown(e);
    IMFMediaEngineEx_Release(e);
    ID3D11Texture2D_Release(bgra); ID3D11Texture2D_Release(wide); ID3D11Texture2D_Release(rgba);
    ID3D11Texture2D_Release(nv12); ID3D11Texture2D_Release(dyn);
    IWICBitmap_Release(bmp);
    IMFDXGIDeviceManager_Release(m);
}

/* ------------------------------------------------------------------ MFCreateD3D12SynchronizationObject */

typedef struct MockD3D12Fence {
    void **vtbl;
    LONG refs;
    UINT64 completed;
    UINT64 wait_val;
    HANDLE wait_ev;
} MockD3D12Fence;

typedef struct MockD3D12Queue {
    void **vtbl;
    LONG refs;
    MockD3D12Fence *last_signal_fence;
    UINT64 last_signal_val;
    MockD3D12Fence *last_wait_fence;
    UINT64 last_wait_val;
    int signal_calls, wait_calls;
} MockD3D12Queue;

typedef struct MockD3D12Device {
    void **vtbl;
    LONG refs;
    int fail_fence_on;
    int fence_calls;
} MockD3D12Device;

static void *d3d12_dev_vtbl[44], *d3d12_q_vtbl[19], *d3d12_fence_vtbl[11];
static LONG d3d12_fences_alive;

static HRESULT WINAPI m12_fence_qi(MockD3D12Fence *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ID3D12Fence)) { InterlockedIncrement(&f->refs); *out = f; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m12_fence_addref(MockD3D12Fence *f) { return InterlockedIncrement(&f->refs); }
static ULONG WINAPI m12_fence_release(MockD3D12Fence *f)
{
    LONG r = InterlockedDecrement(&f->refs);
    if (!r) { InterlockedDecrement(&d3d12_fences_alive); free(f); }
    return r;
}
static UINT64 WINAPI m12_fence_completed(MockD3D12Fence *f) { return f->completed; }
static HRESULT WINAPI m12_fence_set_event(MockD3D12Fence *f, UINT64 val, HANDLE ev)
{
    f->wait_val = val; f->wait_ev = ev;
    if (f->completed >= val && ev) SetEvent(ev);
    return S_OK;
}
static HRESULT WINAPI m12_q_qi(MockD3D12Queue *q, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ID3D12CommandQueue)) { InterlockedIncrement(&q->refs); *out = q; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m12_q_addref(MockD3D12Queue *q) { return InterlockedIncrement(&q->refs); }
static ULONG WINAPI m12_q_release(MockD3D12Queue *q) { return InterlockedDecrement(&q->refs); }
static HRESULT WINAPI m12_q_signal(MockD3D12Queue *q, MockD3D12Fence *f, UINT64 val)
{
    q->signal_calls++; q->last_signal_fence = f; q->last_signal_val = val;
    return S_OK;
}
static HRESULT WINAPI m12_q_wait(MockD3D12Queue *q, MockD3D12Fence *f, UINT64 val)
{
    q->wait_calls++; q->last_wait_fence = f; q->last_wait_val = val;
    return S_OK;
}
static HRESULT WINAPI m12_dev_qi(MockD3D12Device *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ID3D12Device)) { InterlockedIncrement(&d->refs); *out = d; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m12_dev_addref(MockD3D12Device *d) { return InterlockedIncrement(&d->refs); }
static ULONG WINAPI m12_dev_release(MockD3D12Device *d) { return InterlockedDecrement(&d->refs); }
static HRESULT WINAPI m12_dev_create_fence(MockD3D12Device *d, UINT64 init, D3D12_FENCE_FLAGS flags, REFIID iid, void **out)
{
    d->fence_calls++;
    if (d->fail_fence_on && d->fence_calls == d->fail_fence_on) { *out = NULL; return E_OUTOFMEMORY; }
    if (!IsEqualGUID(iid, &IID_ID3D12Fence)) { *out = NULL; return E_NOINTERFACE; }
    MockD3D12Fence *f = calloc(1, sizeof(*f));
    f->vtbl = d3d12_fence_vtbl; f->refs = 1; f->completed = init;
    InterlockedIncrement(&d3d12_fences_alive);
    *out = f;
    return S_OK;
}

static void test_d3d12_sync_object(void)
{
    typedef HRESULT (WINAPI *fn_t)(ID3D12Device *, REFIID, void **);
    fn_t pCreate = (fn_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateD3D12SynchronizationObject");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    d3d12_dev_vtbl[0] = m12_dev_qi; d3d12_dev_vtbl[1] = m12_dev_addref; d3d12_dev_vtbl[2] = m12_dev_release;
    d3d12_dev_vtbl[36] = m12_dev_create_fence;
    d3d12_q_vtbl[0] = m12_q_qi; d3d12_q_vtbl[1] = m12_q_addref; d3d12_q_vtbl[2] = m12_q_release;
    d3d12_q_vtbl[14] = m12_q_signal; d3d12_q_vtbl[15] = m12_q_wait;
    d3d12_fence_vtbl[0] = m12_fence_qi; d3d12_fence_vtbl[1] = m12_fence_addref; d3d12_fence_vtbl[2] = m12_fence_release;
    d3d12_fence_vtbl[8] = m12_fence_completed; d3d12_fence_vtbl[9] = m12_fence_set_event;

    MockD3D12Device mdev = { d3d12_dev_vtbl, 1, 0, 0 };
    MockD3D12Queue prod_q = { d3d12_q_vtbl, 1, NULL, 0, NULL, 0, 0, 0 };
    MockD3D12Queue cons_q = { d3d12_q_vtbl, 1, NULL, 0, NULL, 0, 0, 0 };
    IMFD3D12SynchronizationObject *sync = (IMFD3D12SynchronizationObject *)1;
    IMFD3D12SynchronizationObjectCommands *cmds = NULL;

    CHECKHR(pCreate((ID3D12Device *)&mdev, &IID_IMFD3D12SynchronizationObject, NULL), E_POINTER);
    CHECKHR(pCreate((ID3D12Device *)&mdev, NULL, (void **)&sync), E_POINTER);
    CHECK(!sync);
    CHECKHR(pCreate(NULL, &IID_IMFD3D12SynchronizationObject, (void **)&sync), E_INVALIDARG);
    CHECKHR(pCreate((ID3D12Device *)&prod_q, &IID_IMFD3D12SynchronizationObject, (void **)&sync), E_NOINTERFACE);
    CHECKHR(pCreate((ID3D12Device *)&mdev, &IID_ID3D12Device, (void **)&sync), E_NOINTERFACE);
    CHECK(d3d12_fences_alive == 0 && mdev.refs == 1);

    /* CreateFence failure on 2nd fence cleans up 1st fence */
    mdev.fence_calls = 0; mdev.fail_fence_on = 2;
    CHECKHR(pCreate((ID3D12Device *)&mdev, &IID_IMFD3D12SynchronizationObject, (void **)&sync), E_OUTOFMEMORY);
    CHECK(d3d12_fences_alive == 0 && mdev.refs == 1);
    mdev.fail_fence_on = 0;

    /* Valid creation & COM identity */
    CHECKHR(pCreate((ID3D12Device *)&mdev, &IID_IMFD3D12SynchronizationObject, (void **)&sync), S_OK);
    CHECK(sync && d3d12_fences_alive == 2 && mdev.refs == 2);
    CHECKHR(IMFD3D12SynchronizationObject_QueryInterface(sync, &IID_IMFD3D12SynchronizationObjectCommands, (void **)&cmds), S_OK);
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECKHR(IMFD3D12SynchronizationObject_QueryInterface(sync, &IID_IUnknown, (void **)&u1), S_OK);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_QueryInterface(cmds, &IID_IUnknown, (void **)&u2), S_OK);
    CHECK(u1 && u1 == u2);
    IUnknown_Release(u1); IUnknown_Release(u2);

    /* Producer -> Consumer -> Release -> Reset lifecycle */
    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_rel = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReady(cmds, NULL), E_POINTER);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReadyWait(cmds, NULL), E_POINTER);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceRelease(cmds, NULL), E_POINTER);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_SignalEventOnResourceReady(cmds, NULL), E_INVALIDARG);
    CHECKHR(IMFD3D12SynchronizationObject_SignalEventOnFinalResourceRelease(sync, NULL), E_INVALIDARG);
    CHECKHR(IMFD3D12SynchronizationObject_SignalEventOnFinalResourceRelease(sync, INVALID_HANDLE_VALUE), E_INVALIDARG);

    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReady(cmds, (ID3D12CommandQueue *)&prod_q), S_OK);
    CHECK(prod_q.signal_calls == 1 && prod_q.last_signal_val == 1 && prod_q.last_signal_fence != NULL);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReadyWait(cmds, (ID3D12CommandQueue *)&cons_q), S_OK);
    CHECK(cons_q.wait_calls == 1 && cons_q.last_wait_val == 1 && cons_q.last_wait_fence == prod_q.last_signal_fence);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_SignalEventOnResourceReady(cmds, ev_ready), S_OK);
    CHECK(WaitForSingleObject(ev_ready, 0) == WAIT_TIMEOUT);
    prod_q.last_signal_fence->completed = 1;
    CHECKHR(IMFD3D12SynchronizationObjectCommands_SignalEventOnResourceReady(cmds, ev_ready), S_OK);
    CHECK(WaitForSingleObject(ev_ready, 0) == WAIT_OBJECT_0);

    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceRelease(cmds, (ID3D12CommandQueue *)&cons_q), S_OK);
    CHECK(cons_q.last_signal_val == 1);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceRelease(cmds, (ID3D12CommandQueue *)&cons_q), S_OK);
    CHECK(cons_q.last_signal_val == 2);
    CHECKHR(IMFD3D12SynchronizationObject_SignalEventOnFinalResourceRelease(sync, ev_rel), S_OK);
    CHECK(WaitForSingleObject(ev_rel, 0) == WAIT_TIMEOUT);
    cons_q.last_signal_fence->completed = 2;
    CHECKHR(IMFD3D12SynchronizationObject_SignalEventOnFinalResourceRelease(sync, ev_rel), S_OK);
    CHECK(WaitForSingleObject(ev_rel, 0) == WAIT_OBJECT_0);

    /* Reset advances ready target to 2; M2 regression: release_fence device-removed returns DXGI_ERROR_DEVICE_REMOVED without mutating ready_val_ */
    CHECKHR(IMFD3D12SynchronizationObject_Reset(sync), S_OK);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReady(cmds, (ID3D12CommandQueue *)&prod_q), S_OK);
    CHECK(prod_q.last_signal_val == 2);
    prod_q.last_signal_fence->completed = 2;
    cons_q.last_signal_fence->completed = ~(UINT64)0;
    CHECKHR(IMFD3D12SynchronizationObject_Reset(sync), (HRESULT)0x887A0005);
    cons_q.last_signal_fence->completed = 2;
    /* ready_val_ was NOT bumped by the failed Reset, so EnqueueResourceReady still signals 2 until a succeeding Reset */
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReady(cmds, (ID3D12CommandQueue *)&prod_q), S_OK);
    CHECK(prod_q.last_signal_val == 2);
    CHECKHR(IMFD3D12SynchronizationObject_Reset(sync), S_OK);
    CHECKHR(IMFD3D12SynchronizationObjectCommands_EnqueueResourceReady(cmds, (ID3D12CommandQueue *)&prod_q), S_OK);
    CHECK(prod_q.last_signal_val == 3);

    CloseHandle(ev_ready); CloseHandle(ev_rel);
    IMFD3D12SynchronizationObjectCommands_Release(cmds);
    IMFD3D12SynchronizationObject_Release(sync);
    CHECK(d3d12_fences_alive == 0 && mdev.refs == 1);
}

/* ------------------------------------------------------------------ EVR mixer/presenter/sample + format helpers */

typedef struct MockD3D9Surf {
    void **vtbl;
    LONG refs;
    D3DSURFACE_DESC desc;
} MockD3D9Surf;

static void *m9surf_vtbl[17];
static HRESULT WINAPI m9s_qi(MockD3D9Surf *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DSurface9)) { InterlockedIncrement(&s->refs); *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI m9s_addref(MockD3D9Surf *s) { return InterlockedIncrement(&s->refs); }
static ULONG WINAPI m9s_release(MockD3D9Surf *s) { return InterlockedDecrement(&s->refs); }
static HRESULT WINAPI m9s_getdesc(MockD3D9Surf *s, D3DSURFACE_DESC *d) { *d = s->desc; return S_OK; }

typedef struct MockLookup {
    IMFTopologyServiceLookup iface;
    LONG refs;
    IMFTransform *mixer;
    IUnknown *events;   /* the host's IMediaEventSink */
} MockLookup;
static const GUID kIID_IMediaEventSink = { 0x56a868a2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
typedef struct { void **vtbl; LONG refs; } MockEvents;
static HRESULT WINAPI me_qi(MockEvents *e, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IMediaEventSink)) { InterlockedIncrement(&e->refs); *out = e; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI me_addref(MockEvents *e) { return InterlockedIncrement(&e->refs); }
static ULONG WINAPI me_release(MockEvents *e) { return InterlockedDecrement(&e->refs); }
static HRESULT WINAPI me_notify(MockEvents *e, LONG code, LONG_PTR a, LONG_PTR b) { (void)e; (void)code; (void)a; (void)b; return S_OK; }
static void *me_vtbl[4] = { me_qi, me_addref, me_release, me_notify };
static HRESULT WINAPI ml_qi(IMFTopologyServiceLookup *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFTopologyServiceLookup)) {
        InterlockedIncrement(&((MockLookup *)i)->refs); *out = i; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ml_addref(IMFTopologyServiceLookup *i) { return InterlockedIncrement(&((MockLookup *)i)->refs); }
static ULONG WINAPI ml_release(IMFTopologyServiceLookup *i) { return InterlockedDecrement(&((MockLookup *)i)->refs); }
static HRESULT WINAPI ml_lookup(IMFTopologyServiceLookup *i, MF_SERVICE_LOOKUP_TYPE t, DWORD idx, REFGUID svc, REFIID iid, LPVOID *objs, DWORD *n)
{
    MockLookup *m = (MockLookup *)i;
    if (IsEqualGUID(svc, &MR_VIDEO_MIXER_SERVICE) && IsEqualGUID(iid, &IID_IMFTransform) && m->mixer && *n >= 1) {
        IMFTransform_AddRef(m->mixer);
        objs[0] = m->mixer; *n = 1;
        return S_OK;
    }
    if (IsEqualGUID(svc, &MR_VIDEO_RENDER_SERVICE) && IsEqualGUID(iid, &kIID_IMediaEventSink) && m->events && *n >= 1) {
        IUnknown_AddRef(m->events);
        objs[0] = m->events; *n = 1;
        return S_OK;
    }
    *n = 0;
    return MF_E_UNSUPPORTED_SERVICE;
}
static IMFTopologyServiceLookupVtbl ml_vtbl = { ml_qi, ml_addref, ml_release, ml_lookup };

/* a host whose lookup has no IMediaEventSink: InitServicePointers fails with the lookup's error, and the presenter stays
 * unconnected (recorded on Windows 11 26100: the mixer has an input type, no output type) */
static void test_evr_unconnected(IMFTopologyServiceLookupClient *lc, MockLookup *lookup, IMFVideoPresenter *pres, IMFTransform *mixer)
{
    CHECKHR(IMFTopologyServiceLookupClient_InitServicePointers(lc, &lookup->iface), MF_E_UNSUPPORTED_SERVICE);
    CHECK(lookup->refs == 1);
    CHECKHR(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0), MF_E_INVALIDREQUEST);
    IMFVideoMediaType *vmt = NULL;
    CHECKHR(IMFVideoPresenter_GetCurrentMediaType(pres, &vmt), MF_E_NOT_INITIALIZED);
    CHECK(!vmt);
    IMFVideoDisplayControl *dc = NULL;
    CHECKHR(IMFVideoPresenter_QueryInterface(pres, &IID_IMFVideoDisplayControl, (void **)&dc), S_OK);
    if (dc) {
        SIZE nat = { 7, 7 }, ar = { 7, 7 };
        CHECKHR(IMFVideoDisplayControl_GetNativeVideoSize(dc, &nat, &ar), S_OK);
        CHECK(!nat.cx && !nat.cy && !ar.cx && !ar.cy);
        IMFVideoDisplayControl_Release(dc);
    }
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    CHECKHR(MFCreateSample(&s), S_OK);
    CHECKHR(MFCreateMemoryBuffer(16, &b), S_OK);
    IMFMediaBuffer_SetCurrentLength(b, 16);
    IMFSample_AddBuffer(s, b);
    CHECKHR(IMFTransform_ProcessInput(mixer, 0, s, 0), MF_E_TRANSFORM_TYPE_NOT_SET);
    MFT_OUTPUT_DATA_BUFFER odb = { 0, s, 0, NULL };
    DWORD status = 0;
    LONGLONG ts = 0;
    CHECKHR(IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &status), E_NOINTERFACE);   /* a sample without a Direct3D surface */
    CHECKHR(IMFSample_GetSampleTime(s, &ts), MF_E_NO_SAMPLE_TIMESTAMP);
    IMFMediaBuffer_Release(b);
    IMFSample_Release(s);
}
static void test_evr_and_video_format(void)
{
    HMODULE mfplat = GetModuleHandleA("mfplat.dll");
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(mfplat && evr);
    if (!mfplat || !evr) return;

    typedef HRESULT (WINAPI *init_vf_t)(MFVIDEOFORMAT *, MFStandardVideoFormat);
    typedef HRESULT (WINAPI *from_dxva_t)(MFVIDEOFORMAT *, DWORD);
    typedef HRESULT (WINAPI *to_dxva_t)(DWORD *, const MFVIDEOFORMAT *);
    typedef HRESULT (WINAPI *sample_surf_t)(IUnknown *, IMFSample **);
    typedef HRESULT (WINAPI *create_mix_t)(IUnknown *, REFIID, REFIID, void **);
    typedef HRESULT (WINAPI *create_pres_t)(IUnknown *, REFIID, REFIID, void **);
    typedef HRESULT (WINAPI *create_both_t)(IUnknown *, IUnknown *, REFIID, void **, REFIID, void **);

    init_vf_t pInitVF_mf = (init_vf_t)(void *)GetProcAddress(mfplat, "MFInitVideoFormat");
    init_vf_t pInitVF_evr = (init_vf_t)(void *)GetProcAddress(evr, "MFInitVideoFormat");
    from_dxva_t pFromDXVA_mf = (from_dxva_t)(void *)GetProcAddress(mfplat, "MFConvertColorInfoFromDXVA");
    from_dxva_t pFromDXVA_evr = (from_dxva_t)(void *)GetProcAddress(evr, "MFConvertColorInfoFromDXVA");
    to_dxva_t pToDXVA = (to_dxva_t)(void *)GetProcAddress(mfplat, "MFConvertColorInfoToDXVA");
    sample_surf_t pSampleSurf = (sample_surf_t)(void *)GetProcAddress(evr, "MFCreateVideoSampleFromSurface");
    create_mix_t pCreateMixer = (create_mix_t)(void *)GetProcAddress(evr, "MFCreateVideoMixer");
    create_pres_t pCreatePres = (create_pres_t)(void *)GetProcAddress(evr, "MFCreateVideoPresenter");
    create_both_t pCreateBoth = (create_both_t)(void *)GetProcAddress(evr, "MFCreateVideoMixerAndPresenter");
    CHECK(pInitVF_mf && pInitVF_evr && pFromDXVA_mf && pFromDXVA_evr && pToDXVA);
    CHECK(pSampleSurf && pCreateMixer && pCreatePres && pCreateBoth);
    if (!pInitVF_mf || !pFromDXVA_mf || !pSampleSurf || !pCreateMixer || !pCreatePres || !pCreateBoth) { FreeLibrary(evr); return; }

    /* MFInitVideoFormat */
    MFVIDEOFORMAT vf = { 0 };
    CHECKHR(pInitVF_mf(NULL, MFStdVideoFormat_ATSC_HD720p), E_INVALIDARG);
    CHECKHR(pInitVF_mf(&vf, MFStdVideoFormat_reserved), E_INVALIDARG);
    CHECKHR(pInitVF_mf(&vf, (MFStandardVideoFormat)10), E_INVALIDARG);
    CHECKHR(pInitVF_mf(&vf, MFStdVideoFormat_ATSC_HD720p), S_OK);
    CHECK(vf.dwSize == sizeof(vf) && vf.videoInfo.dwWidth == 1280 && vf.videoInfo.dwHeight == 720);
    CHECK(vf.videoInfo.FramesPerSecond.Numerator == 60000 && vf.videoInfo.FramesPerSecond.Denominator == 1001);
    CHECK(vf.videoInfo.InterlaceMode == MFVideoInterlace_Progressive && vf.videoInfo.ColorPrimaries == MFVideoPrimaries_BT709);
    CHECK(vf.videoInfo.TransferMatrix == MFVideoTransferMatrix_BT709 && vf.videoInfo.NominalRange == MFNominalRange_16_235);
    CHECKHR(pInitVF_evr(&vf, MFStdVideoFormat_PAL), S_OK);
    CHECK(vf.videoInfo.dwWidth == 720 && vf.videoInfo.dwHeight == 576 && vf.videoInfo.FramesPerSecond.Numerator == 25);
    CHECK(vf.videoInfo.ColorPrimaries == MFVideoPrimaries_EBU3213 && vf.videoInfo.TransferMatrix == MFVideoTransferMatrix_BT601);
    CHECKHR(pInitVF_mf(&vf, MFStdVideoFormat_ATSC_HD1080i), S_OK);
    CHECK(vf.videoInfo.dwWidth == 1920 && vf.videoInfo.dwHeight == 1080);

    /* MFConvertColorInfoFromDXVA / ToDXVA round-trip */
    CHECKHR(pFromDXVA_mf(NULL, 0), E_POINTER);
    MFVIDEOFORMAT src_vf = { 0 }, dst_vf = { 0 };
    CHECKHR(pInitVF_mf(&src_vf, MFStdVideoFormat_ATSC_HD720p), S_OK);
    DWORD dxva_bits = 0;
    CHECKHR(pToDXVA(&dxva_bits, &src_vf), S_OK);
    dst_vf.videoInfo.InterlaceMode = MFVideoInterlace_Progressive;
    CHECKHR(pFromDXVA_evr(&dst_vf, dxva_bits), S_OK);
    CHECK(dst_vf.videoInfo.SourceChromaSubsampling == src_vf.videoInfo.SourceChromaSubsampling);
    CHECK(dst_vf.videoInfo.NominalRange == src_vf.videoInfo.NominalRange);
    CHECK(dst_vf.videoInfo.TransferMatrix == src_vf.videoInfo.TransferMatrix);
    CHECK(dst_vf.videoInfo.SourceLighting == src_vf.videoInfo.SourceLighting);
    CHECK(dst_vf.videoInfo.ColorPrimaries == src_vf.videoInfo.ColorPrimaries);
    CHECK(dst_vf.videoInfo.TransferFunction == src_vf.videoInfo.TransferFunction);
    CHECK(dst_vf.videoInfo.InterlaceMode == MFVideoInterlace_Progressive);

    /* MFCreateVideoSampleFromSurface */
    IMFSample *samp = (IMFSample *)1;
    CHECKHR(pSampleSurf(NULL, NULL), E_INVALIDARG);
    CHECKHR(pSampleSurf(NULL, &samp), S_OK);
    CHECK(samp != NULL);
    if (samp) {
        DWORD cnt = 99;
        CHECKHR(IMFSample_GetBufferCount(samp, &cnt), S_OK);
        CHECK(cnt == 0);
        IMFDesiredSample *des = NULL;
        IMFTrackedSample *trk = NULL;
        CHECKHR(IMFSample_QueryInterface(samp, &IID_IMFDesiredSample, (void **)&des), S_OK);
        CHECKHR(IMFSample_QueryInterface(samp, &IID_IMFTrackedSample, (void **)&trk), S_OK);
        if (des && trk) {
            IUnknown *u1 = NULL, *u2 = NULL, *u3 = NULL;
            CHECKHR(IMFSample_QueryInterface(samp, &IID_IUnknown, (void **)&u1), S_OK);
            CHECKHR(IMFDesiredSample_QueryInterface(des, &IID_IUnknown, (void **)&u2), S_OK);
            CHECKHR(IMFTrackedSample_QueryInterface(trk, &IID_IUnknown, (void **)&u3), S_OK);
            CHECK(u1 == u2 && u2 == u3);
            IUnknown_Release(u1); IUnknown_Release(u2); IUnknown_Release(u3);
            LONGLONG t = 0, d = 0;
            CHECKHR(IMFDesiredSample_GetDesiredSampleTimeAndDuration(des, &t, &d), MF_E_NOT_AVAILABLE);
            IMFDesiredSample_SetDesiredSampleTimeAndDuration(des, 12345, 6789);
            CHECKHR(IMFDesiredSample_GetDesiredSampleTimeAndDuration(des, &t, &d), S_OK);
            CHECK(t == 12345 && d == 6789);
            IMFDesiredSample_Clear(des);
            CHECKHR(IMFDesiredSample_GetDesiredSampleTimeAndDuration(des, &t, &d), MF_E_NOT_AVAILABLE);
        }
        if (des) IMFDesiredSample_Release(des);
        if (trk) IMFTrackedSample_Release(trk);
        IMFSample_Release(samp);
    }

    /* With a stand-in IDirect3DSurface9 */
    m9surf_vtbl[0] = m9s_qi; m9surf_vtbl[1] = m9s_addref; m9surf_vtbl[2] = m9s_release; m9surf_vtbl[12] = m9s_getdesc;
    MockD3D9Surf surf = { m9surf_vtbl, 1, { D3DFMT_X8R8G8B8, D3DRTYPE_SURFACE, 0, D3DPOOL_DEFAULT, D3DMULTISAMPLE_NONE, 0, 64, 48 } };
    samp = NULL;
    CHECKHR(pSampleSurf((IUnknown *)&surf, &samp), S_OK);
    CHECK(samp != NULL && surf.refs == 2);
    if (samp) {
        DWORD cnt = 0;
        IMFMediaBuffer *buf = NULL;
        CHECKHR(IMFSample_GetBufferCount(samp, &cnt), S_OK);
        CHECK(cnt == 1);
        CHECKHR(IMFSample_GetBufferByIndex(samp, 0, &buf), S_OK);
        if (buf) {
            IMFGetService *gs = NULL;
            IDirect3DSurface9 *got = NULL;
            CHECKHR(IMFMediaBuffer_QueryInterface(buf, &IID_IMFGetService, (void **)&gs), S_OK);
            if (gs) {
                CHECKHR(IMFGetService_GetService(gs, &MR_BUFFER_SERVICE, &IID_IDirect3DSurface9, (void **)&got), S_OK);
                CHECK(got == (IDirect3DSurface9 *)&surf);
                if (got) IDirect3DSurface9_Release(got);
                IMFGetService_Release(gs);
            }
            IMFMediaBuffer_Release(buf);
        }
        IMFSample_Release(samp);
    }
    CHECK(surf.refs == 1);

    /* any object is taken; the buffer's IMFGetService asks it for the interface */
    MockLookup non_surf = { { &ml_vtbl }, 1, NULL, NULL };
    samp = NULL;
    CHECKHR(pSampleSurf((IUnknown *)&non_surf, &samp), S_OK);
    CHECK(samp != NULL);
    if (samp) {
        DWORD cnt = 0;
        CHECKHR(IMFSample_GetBufferCount(samp, &cnt), S_OK);
        CHECK(cnt == 1 && non_surf.refs > 1);
        IMFSample_Release(samp);
    }
    CHECK(non_surf.refs == 1);

    /* MFCreateVideoMixer / Presenter / MixerAndPresenter validation & interfaces */
    IMFTransform *mixer = NULL;
    IMFVideoPresenter *pres = NULL;
    CHECKHR(pCreateMixer(NULL, &IID_IDirect3DDevice9, &IID_IMFTransform, NULL), E_POINTER);
    CHECKHR(pCreateMixer((IUnknown *)&non_surf, &IID_IDirect3DDevice9, &IID_IMFTransform, (void **)&mixer), E_NOINTERFACE);
    CHECKHR(pCreateMixer(NULL, &IID_IUnknown, &IID_IMFTransform, (void **)&mixer), E_INVALIDARG);
    CHECKHR(pCreateMixer(NULL, &IID_IDirect3DDevice9, &IID_ID3D12Device, (void **)&mixer), E_NOINTERFACE);
    CHECKHR(pCreatePres((IUnknown *)&non_surf, &IID_IDirect3DDevice9, &IID_IMFVideoPresenter, (void **)&pres), E_NOINTERFACE);
    CHECKHR(pCreatePres(NULL, &IID_IUnknown, &IID_IMFVideoPresenter, (void **)&pres), E_INVALIDARG);
    CHECKHR(pCreateBoth((IUnknown *)&non_surf, NULL, &IID_IMFTransform, (void **)&mixer, &IID_IMFVideoPresenter, (void **)&pres), E_NOINTERFACE);
    CHECKHR(pCreateBoth(NULL, NULL, &IID_IMFTransform, (void **)&mixer, &IID_ID3D12Device, (void **)&pres), E_NOINTERFACE);
    CHECK(!mixer && !pres);

    CHECKHR(pCreateBoth(NULL, NULL, &IID_IMFTransform, (void **)&mixer, &IID_IMFVideoPresenter, (void **)&pres), S_OK);
    CHECK(mixer && pres);
    if (mixer && pres) {
        /* Mixer: IMFVideoDeviceID, IMFVideoMixerControl2, IMFVideoPositionMapper, IMFTransform */
        IMFVideoDeviceID *did = NULL;
        GUID dev_guid = { 0 };
        CHECKHR(IMFTransform_QueryInterface(mixer, &IID_IMFVideoDeviceID, (void **)&did), S_OK);
        CHECKHR(IMFVideoDeviceID_GetDeviceID(did, &dev_guid), S_OK);
        CHECK(IsEqualGUID(&dev_guid, &IID_IDirect3DDevice9));
        IMFVideoDeviceID_Release(did);

        DWORD in_n = 0, out_n = 0, add_id = 1, add_ids2[2] = { 2, 3 };
        CHECKHR(IMFTransform_GetStreamCount(mixer, &in_n, &out_n), S_OK);
        CHECK(in_n == 1 && out_n == 1);
        /* H4 regression: huge stream count must not wrap 32-bit unsigned on i386 */
        CHECKHR(IMFTransform_AddInputStreams(mixer, 0xFFFFFFFFu, &add_id), E_INVALIDARG);
        CHECKHR(IMFTransform_AddInputStreams(mixer, 1, &add_id), S_OK);
        CHECKHR(IMFTransform_AddInputStreams(mixer, 1, &add_ids2[0]), S_OK);
        CHECKHR(IMFTransform_GetStreamCount(mixer, &in_n, &out_n), S_OK);
        CHECK(in_n == 3);

        IMFVideoMixerControl2 *mc = NULL;
        CHECKHR(IMFTransform_QueryInterface(mixer, &IID_IMFVideoMixerControl2, (void **)&mc), S_OK);
        DWORD z = 99, prefs = 0;
        MFVideoNormalizedRect rc = { 0.25f, 0.25f, 0.75f, 0.75f }, rc_out = { 0 };
        CHECKHR(IMFVideoMixerControl2_GetStreamZOrder(mc, 0, &z), S_OK); CHECK(z == 0);
        CHECKHR(IMFVideoMixerControl2_SetStreamZOrder(mc, 0, 1), MF_E_INVALIDREQUEST);
        CHECKHR(IMFVideoMixerControl2_SetStreamZOrder(mc, 0, 3), E_INVALIDARG);   /* no such place with 3 streams */
        /* L2 regression: deleting intermediate stream 1 compacts stream 2 z-order to 1 so stream 3 gets unique z=2 */
        CHECKHR(IMFTransform_DeleteInputStream(mixer, 1), S_OK);
        CHECKHR(IMFVideoMixerControl2_GetStreamZOrder(mc, 2, &z), S_OK); CHECK(z == 1);
        CHECKHR(IMFTransform_AddInputStreams(mixer, 1, &add_ids2[1]), S_OK);
        CHECKHR(IMFVideoMixerControl2_GetStreamZOrder(mc, 3, &z), S_OK); CHECK(z == 2);
        CHECKHR(IMFTransform_DeleteInputStream(mixer, 3), S_OK);
        CHECKHR(IMFTransform_DeleteInputStream(mixer, 2), S_OK);
        CHECKHR(IMFTransform_AddInputStreams(mixer, 1, &add_id), S_OK);
        CHECKHR(IMFVideoMixerControl2_SetStreamOutputRect(mc, 0, &rc), S_OK);
        CHECKHR(IMFVideoMixerControl2_GetStreamOutputRect(mc, 0, &rc_out), S_OK);
        CHECK(rc_out.left == 0.25f && rc_out.right == 0.75f);
        CHECKHR(IMFVideoMixerControl2_SetMixingPrefs(mc, MFVideoMixPrefs_ForceBob), S_OK);
        CHECKHR(IMFVideoMixerControl2_GetMixingPrefs(mc, &prefs), S_OK); CHECK(prefs == MFVideoMixPrefs_ForceBob);
        IMFVideoMixerControl2_Release(mc);

        IMFVideoPositionMapper *pm = NULL;
        float xin = 0.0f, yin = 0.0f;
        CHECKHR(IMFTransform_QueryInterface(mixer, &IID_IMFVideoPositionMapper, (void **)&pm), S_OK);
        CHECKHR(IMFVideoPositionMapper_MapOutputCoordinateToInputStream(pm, 0.5f, 0.5f, 0, 0, &xin, &yin), MF_E_TRANSFORM_TYPE_NOT_SET);
        CHECK(xin == 0.0f && yin == 0.0f);   /* mapped below, once the types are set */

        CHECKHR(IMFTransform_DeleteInputStream(mixer, 0), MF_E_INVALIDSTREAMNUMBER);
        CHECKHR(IMFTransform_DeleteInputStream(mixer, 1), S_OK);

        /* Set D3D9 device manager (required by Win11 EVR mixer before SetInputType) */
        IMFGetService *pres_gs = NULL;
        IUnknown *pres_dm = NULL;
        CHECKHR(IMFVideoPresenter_QueryInterface(pres, &IID_IMFGetService, (void **)&pres_gs), S_OK);
        if (pres_gs) {
            static const GUID kMR_VIDEO_ACCELERATION_SERVICE = {0xefef5175,0x5c7d,0x4ce2,{0xbb,0xbd,0x34,0xff,0x8b,0xca,0x65,0x54}};
            static const GUID kIID_IDirect3DDeviceManager9 = {0xa0cade0f,0x06d5,0x4cf4,{0xa1,0xc7,0xf3,0xcd,0xd7,0x25,0xaa,0x75}};
            CHECKHR(IMFGetService_GetService(pres_gs, &kMR_VIDEO_ACCELERATION_SERVICE, &kIID_IDirect3DDeviceManager9, (void **)&pres_dm), S_OK);
            IMFGetService_Release(pres_gs);
        }
        if (pres_dm) {
            CHECKHR(IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)pres_dm), S_OK);
            IUnknown_Release(pres_dm);
        }

        /* Set mixer input type, connect presenter via IMFTopologyServiceLookupClient, negotiate output type */
        IMFMediaType *mt = NULL;
        CHECKHR(MFCreateMediaType(&mt), S_OK);
        CHECKHR(IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video), S_OK);
        CHECKHR(IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32), S_OK);
        CHECKHR(IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)320 << 32) | 240), S_OK);
        CHECKHR(IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, TRUE), S_OK);
        CHECKHR(IMFTransform_SetInputType(mixer, 0, mt, 0), S_OK);
        IMFMediaType_Release(mt);

        IMFTopologyServiceLookupClient *lc = NULL;
        MockLookup lookup = { { &ml_vtbl }, 1, mixer, NULL };
        CHECKHR(IMFVideoPresenter_QueryInterface(pres, &IID_IMFTopologyServiceLookupClient, (void **)&lc), S_OK);
        test_evr_unconnected(lc, &lookup, pres, mixer);
        MockEvents events = { me_vtbl, 1 };
        lookup.events = (IUnknown *)&events;
        CHECKHR(IMFTopologyServiceLookupClient_InitServicePointers(lc, &lookup.iface), S_OK);
        CHECKHR(IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_INVALIDATEMEDIATYPE, 0), S_OK);
        CHECKHR(IMFVideoPositionMapper_MapOutputCoordinateToInputStream(pm, 0.5f, 0.5f, 0, 0, &xin, &yin), S_OK);
        CHECK(fabsf(xin - 0.5f) < 0.001f && fabsf(yin - 0.5f) < 0.001f);
        IMFVideoPositionMapper_Release(pm);

        IMFVideoMediaType *cur_vmt = NULL;
        CHECKHR(IMFVideoPresenter_GetCurrentMediaType(pres, &cur_vmt), S_OK);
        CHECK(cur_vmt != NULL);
        if (cur_vmt) IMFVideoMediaType_Release(cur_vmt);

        /* Presenter: IMFVideoDisplayControl via IMFGetService */
        IMFGetService *gs = NULL;
        IMFVideoDisplayControl *dc = NULL;
        CHECKHR(IMFVideoPresenter_QueryInterface(pres, &IID_IMFGetService, (void **)&gs), S_OK);
        CHECKHR(IMFGetService_GetService(gs, &MR_VIDEO_RENDER_SERVICE, &IID_IMFVideoDisplayControl, (void **)&dc), S_OK);
        SIZE nat = { 0 }, ar = { 0 };
        CHECKHR(IMFVideoDisplayControl_GetNativeVideoSize(dc, &nat, &ar), S_OK);
        CHECK(nat.cx == 320 && nat.cy == 240);
        CHECK(ar.cx == 4 && ar.cy == 3);
        CHECKHR(IMFVideoDisplayControl_SetBorderColor(dc, 0x00112233), S_OK);
        COLORREF c = 0;
        CHECKHR(IMFVideoDisplayControl_GetBorderColor(dc, &c), S_OK); CHECK(c == 0x00112233);
        IMFVideoDisplayControl_Release(dc);
        IMFGetService_Release(gs);

        /* Mixer ProcessInput -> ProcessOutput passthrough */
        IMFSample *in_s = NULL, *out_s = NULL;
        IMFMediaBuffer *in_b = NULL, *out_b = NULL;
        BYTE *ptr = NULL;
        CHECKHR(MFCreateSample(&in_s), S_OK);
        CHECKHR(MFCreateMemoryBuffer(16, &in_b), S_OK);
        CHECKHR(IMFMediaBuffer_Lock(in_b, &ptr, NULL, NULL), S_OK);
        memcpy(ptr, "EVR_MIXER_TEST!!", 16);
        IMFMediaBuffer_Unlock(in_b);
        IMFMediaBuffer_SetCurrentLength(in_b, 16);
        IMFSample_AddBuffer(in_s, in_b);
        IMFSample_SetSampleTime(in_s, 99999);
        CHECKHR(IMFTransform_ProcessInput(mixer, 0, in_s, 0), S_OK);

        CHECKHR(MFCreateSample(&out_s), S_OK);
        CHECKHR(MFCreateMemoryBuffer(16, &out_b), S_OK);
        IMFSample_AddBuffer(out_s, out_b);
        MFT_OUTPUT_DATA_BUFFER odb = { 0, out_s, 0, NULL };
        DWORD status = 0;
        CHECKHR(IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &status), S_OK);
        LONGLONG out_ts = 0;
        CHECKHR(IMFSample_GetSampleTime(out_s, &out_ts), S_OK);
        CHECK(out_ts == 99999);
        CHECKHR(IMFMediaBuffer_Lock(out_b, &ptr, NULL, NULL), S_OK);
        CHECK(memcmp(ptr, "EVR_MIXER_TEST!!", 16) == 0);
        IMFMediaBuffer_Unlock(out_b);
        IMFMediaBuffer_Release(in_b); IMFMediaBuffer_Release(out_b);
        IMFSample_Release(in_s); IMFSample_Release(out_s);

        CHECKHR(IMFTopologyServiceLookupClient_ReleaseServicePointers(lc), S_OK);
        IMFTopologyServiceLookupClient_Release(lc);
        IMFVideoPresenter_Release(pres);
        IMFTransform_Release(mixer);
        CHECK(events.refs == 1 && lookup.refs == 1);
    }
    FreeLibrary(evr);
}

/* ------------------------------------------------------------------ Topic 400: mfplay.dll MFPCreateMediaPlayer */

static void *mfp_find_pe_eat(HMODULE mod, const char *name)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!base || dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *ed = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ed->VirtualAddress || !ed->Size) return NULL;
    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(base + ed->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + exp->AddressOfNames);
    const WORD *ords = (const WORD *)(base + exp->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (!strcmp(en, name)) return (void *)(base + funcs[ords[i]]);
    }
    return NULL;
}

#define MFP_MAXEV 128
typedef struct {
    IMFPMediaPlayerCallback iface;
    LONG ref;
    CRITICAL_SECTION cs;
    HANDLE signal;
    int n;
    MFP_EVENT_TYPE types[MFP_MAXEV];
    HRESULT hrs[MFP_MAXEV];
    MFP_MEDIAPLAYER_STATE states[MFP_MAXEV];
    DWORD_PTR user_data[MFP_MAXEV];
    float rates[MFP_MAXEV];
    IMFPMediaItem *created_item;
    /* Reentrancy test: call GetState + Shutdown inside OnMediaPlayerEvent on MEDIAITEM_SET */
    BOOL reentrant_shutdown_on_set;
    HRESULT reentrant_shutdown_hr;
    MFP_MEDIAPLAYER_STATE reentrant_state_before;
    MFP_MEDIAPLAYER_STATE reentrant_state_after;
} MfpCb;

static HRESULT WINAPI mfp_qi(IMFPMediaPlayerCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFPMediaPlayerCallback)) {
        *out = i; IMFPMediaPlayerCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfp_addref(IMFPMediaPlayerCallback *i) { return InterlockedIncrement(&((MfpCb *)i)->ref); }
static ULONG WINAPI mfp_release(IMFPMediaPlayerCallback *i) { return InterlockedDecrement(&((MfpCb *)i)->ref); }
static void WINAPI mfp_on_event(IMFPMediaPlayerCallback *i, MFP_EVENT_HEADER *hdr)
{
    MfpCb *cb = (MfpCb *)i;
    EnterCriticalSection(&cb->cs);
    if (cb->n < MFP_MAXEV) {
        int idx = cb->n++;
        cb->types[idx] = hdr->eEventType;
        cb->hrs[idx] = hdr->hrEvent;
        cb->states[idx] = hdr->eState;
        if (hdr->eEventType == MFP_EVENT_TYPE_MEDIAITEM_CREATED) {
            MFP_MEDIAITEM_CREATED_EVENT *ce = MFP_GET_MEDIAITEM_CREATED_EVENT(hdr);
            cb->user_data[idx] = ce ? ce->dwUserData : 0;
            if (ce && ce->pMediaItem && !cb->created_item) {
                cb->created_item = ce->pMediaItem;
                IMFPMediaItem_AddRef(cb->created_item);
            }
        } else if (hdr->eEventType == MFP_EVENT_TYPE_RATE_SET) {
            MFP_RATE_SET_EVENT *re = MFP_GET_RATE_SET_EVENT(hdr);
            cb->rates[idx] = re ? re->flRate : 0.0f;
        }
    }
    BOOL do_shut = (hdr->eEventType == MFP_EVENT_TYPE_MEDIAITEM_SET && cb->reentrant_shutdown_on_set);
    if (do_shut) cb->reentrant_shutdown_on_set = FALSE;
    LeaveCriticalSection(&cb->cs);

    if (do_shut && hdr->pMediaPlayer) {
        /* C1 regression: AddRef/Release on hdr->pMediaPlayer inside callback must be safe */
        IMFPMediaPlayer_AddRef(hdr->pMediaPlayer);
        IMFPMediaPlayer_GetState(hdr->pMediaPlayer, &cb->reentrant_state_before);
        cb->reentrant_shutdown_hr = IMFPMediaPlayer_Shutdown(hdr->pMediaPlayer);
        IMFPMediaPlayer_GetState(hdr->pMediaPlayer, &cb->reentrant_state_after);
        IMFPMediaPlayer_Release(hdr->pMediaPlayer);
    }
    SetEvent(cb->signal);
}
static IMFPMediaPlayerCallbackVtbl mfp_cb_vtbl = { mfp_qi, mfp_addref, mfp_release, mfp_on_event };
static void mfp_cb_init(MfpCb *cb)
{
    memset(cb, 0, sizeof *cb);
    cb->iface.lpVtbl = &mfp_cb_vtbl;
    cb->ref = 1;
    InitializeCriticalSection(&cb->cs);
    cb->signal = CreateEventW(NULL, FALSE, FALSE, NULL);
}
static int mfp_cb_wait(MfpCb *cb, MFP_EVENT_TYPE want, int from, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        int found = -1;
        EnterCriticalSection(&cb->cs);
        for (int k = from; k < cb->n; k++) if (cb->types[k] == want) { found = k; break; }
        LeaveCriticalSection(&cb->cs);
        if (found >= 0) return found;
        LONG left = (LONG)(end - GetTickCount());
        if (left <= 0) {
            printf("  (mfplay: timeout waiting for event %d from %d; got %d events)\n", (int)want, from, cb->n);
            return -1;
        }
        /* without MFP_OPTION_FREE_THREADED_CALLBACK an MTA thread too gets the events through its message loop (recorded:
         * sweep184 busy.IMFPMediaPlayer.no_flag.*.MTA, answer Y) */
        if (MsgWaitForMultipleObjects(1, &cb->signal, FALSE, (DWORD)left, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
    }
}

/* Helper: generate a 48 kHz stereo 16-bit PCM WAV file via mfsrcsnk.dll!MFCreateWAVEMediaSink (zero FFmpeg!) */
typedef struct {
    IMFAsyncCallback iface;
    LONG ref;
    HANDLE done;
    IMFAsyncResult *res;
} WavFinCb;
static HRESULT WINAPI wfin_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) { *out = i; IMFAsyncCallback_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wfin_addref(IMFAsyncCallback *i) { return InterlockedIncrement(&((WavFinCb *)i)->ref); }
static ULONG WINAPI wfin_release(IMFAsyncCallback *i) { return InterlockedDecrement(&((WavFinCb *)i)->ref); }
static HRESULT WINAPI wfin_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI wfin_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    WavFinCb *cb = (WavFinCb *)i;
    cb->res = r; if (r) IMFAsyncResult_AddRef(r);
    SetEvent(cb->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl wfin_vtbl = { wfin_qi, wfin_addref, wfin_release, wfin_params, wfin_invoke };

static BOOL write_test_wav_file(const WCHAR *path, DWORD frames)
{
    typedef HRESULT (WINAPI *wave_sink_t)(IMFByteStream *, IMFMediaType *, IMFMediaSink **);
    typedef HRESULT (WINAPI *mk_clock_t)(IMFPresentationClock **);
    typedef HRESULT (WINAPI *mk_ts_t)(IMFPresentationTimeSource **);
    HMODULE hsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (!hsrcsnk || !hmf) { if (hsrcsnk) FreeLibrary(hsrcsnk); if (hmf) FreeLibrary(hmf); return FALSE; }
    wave_sink_t pWave = (wave_sink_t)(void *)GetProcAddress(hsrcsnk, "MFCreateWAVEMediaSink");
    mk_clock_t pClk = (mk_clock_t)(void *)GetProcAddress(hmf, "MFCreatePresentationClock");
    mk_ts_t pTs = (mk_ts_t)(void *)GetProcAddress(LoadLibraryA("mfplat.dll"), "MFCreateSystemTimeSource");   /* mf.dll has none */
    if (!pWave || !pClk || !pTs) { FreeLibrary(hsrcsnk); FreeLibrary(hmf); return FALSE; }

    IMFByteStream *bs = NULL;
    HRESULT hr = MFCreateFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, path, &bs);
    if (FAILED(hr) || !bs) { FreeLibrary(hsrcsnk); FreeLibrary(hmf); return FALSE; }

    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);

    IMFMediaSink *sink = NULL;
    BOOL ok = FALSE;
    if (SUCCEEDED(pWave(bs, mt, &sink)) && sink) {
        IMFStreamSink *ss = NULL; IMFFinalizableMediaSink *fin = NULL;
        IMFPresentationClock *clk = NULL; IMFPresentationTimeSource *ts = NULL;
        if (SUCCEEDED(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss)) && ss &&
            SUCCEEDED(IMFMediaSink_QueryInterface(sink, &IID_IMFFinalizableMediaSink, (void **)&fin)) && fin &&
            SUCCEEDED(pClk(&clk)) && clk && SUCCEEDED(pTs(&ts)) && ts) {
            IMFPresentationClock_SetTimeSource(clk, ts);
            IMFMediaSink_SetPresentationClock(sink, clk);
            IMFPresentationClock_Start(clk, 0);
            DWORD total_bytes = frames * 4;
            IMFMediaBuffer *buf = NULL; BYTE *p = NULL;
            if (SUCCEEDED(MFCreateMemoryBuffer(total_bytes, &buf)) && buf) {
                if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &p, NULL, NULL))) {
                    memset(p, 0, total_bytes);
                    IMFMediaBuffer_Unlock(buf);
                    IMFMediaBuffer_SetCurrentLength(buf, total_bytes);
                    IMFSample *s = NULL;
                    MFCreateSample(&s);
                    IMFSample_AddBuffer(s, buf);
                    IMFSample_SetSampleTime(s, 0);
                    IMFSample_SetSampleDuration(s, (LONGLONG)frames * 10000000LL / 48000LL);
                    if (SUCCEEDED(IMFStreamSink_ProcessSample(ss, s))) {
                        WavFinCb fcb = { { &wfin_vtbl }, 1, CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
                        if (SUCCEEDED(IMFFinalizableMediaSink_BeginFinalize(fin, &fcb.iface, NULL)) &&
                            WaitForSingleObject(fcb.done, 5000) == WAIT_OBJECT_0 && fcb.res) {
                            ok = SUCCEEDED(IMFFinalizableMediaSink_EndFinalize(fin, fcb.res));
                            IMFAsyncResult_Release(fcb.res);
                        }
                        /* fcb is on this stack: the work queue drops its result (and so fcb) after Invoke returns */
                        for (int spin = 0; spin < 5000 && InterlockedCompareExchange(&fcb.ref, 0, 0) > 1; spin++) Sleep(1);
                        CloseHandle(fcb.done);
                    }
                    IMFSample_Release(s);
                }
                IMFMediaBuffer_Release(buf);
            }
            IMFPresentationClock_Stop(clk);
        }
        if (ts) IMFPresentationTimeSource_Release(ts);
        if (clk) IMFPresentationClock_Release(clk);
        if (fin) IMFFinalizableMediaSink_Release(fin);
        if (ss) IMFStreamSink_Release(ss);
        IMFMediaSink_Shutdown(sink);
        IMFMediaSink_Release(sink);
    }
    IMFMediaType_Release(mt);
    IMFByteStream_Close(bs);
    IMFByteStream_Release(bs);
    FreeLibrary(hsrcsnk);
    FreeLibrary(hmf);
    return ok;
}

static void test_mfplay(void)
{
    typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);

    /* Verify Windows ABI event struct sizes match our header definitions */
    CHECK(sizeof(MFP_EVENT_HEADER) == (sizeof(void *) == 8 ? 32 : 20));
    CHECK(sizeof(MFP_PLAY_EVENT) == (sizeof(void *) == 8 ? 40 : 24));
    CHECK(sizeof(MFP_RATE_SET_EVENT) == (sizeof(void *) == 8 ? 48 : 28));
    CHECK(sizeof(MFP_MEDIAITEM_CREATED_EVENT) == (sizeof(void *) == 8 ? 48 : 28));
    CHECK(sizeof(MFP_MF_EVENT) == (sizeof(void *) == 8 ? 56 : 32));
    CHECK(sizeof(MFP_PLAYBACK_ENDED_EVENT) == (sizeof(void *) == 8 ? 40 : 24));

    /* PE EAT walk + GetProcAddress verification for mfplay.dll */
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL);
    if (!hmfp) return;
    void *eat_fn = mfp_find_pe_eat(hmfp, "MFPCreateMediaPlayer");
    mfp_create_t pCreate = (mfp_create_t)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL && eat_fn != NULL && eat_fn == (void *)pCreate);
    if (!pCreate) { FreeLibrary(hmfp); return; }

    /* Create 0.6s and 0.12s test WAV files in per-prefix temp dir (avoids bwrap --unshare-pid PID==3 CWD collision) */
    WCHAR tdir[MAX_PATH], wav_long[MAX_PATH], wav_short[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tdir)) lstrcpyW(tdir, L".\\");
    DWORD pid = GetCurrentProcessId();
    wsprintfW(wav_long, L"%smfplay_long_%lu.wav", tdir, (unsigned long)pid);
    wsprintfW(wav_short, L"%smfplay_short_%lu.wav", tdir, (unsigned long)pid);
    CHECK(write_test_wav_file(wav_long, 28800));   /* 0.60 s at 48 kHz */
    CHECK(write_test_wav_file(wav_short, 5760));   /* 0.12 s at 48 kHz */

    /* Argument validation */
    IMFPMediaPlayer *p = (IMFPMediaPlayer *)0xdead;
    CHECKHR(pCreate(NULL, FALSE, 0, NULL, NULL, NULL), E_POINTER);
    CHECKHR(pCreate(NULL, TRUE, 0, NULL, NULL, &p), E_INVALIDARG);
    CHECK(p == NULL);
    CHECKHR(pCreate(NULL, FALSE, 0x80, NULL, NULL, &p), E_INVALIDARG);
    CHECK(p == NULL);
    CHECK(FAILED(pCreate(L"mfplay_does_not_exist_xyz.wav", FALSE, 0, NULL, NULL, &p)));
    CHECK(p == NULL);

    /* Create player with callback and verify COM identity (IMFPMediaPlayer <-> IPropertyStore) */
    static MfpCb cb1;
    mfp_cb_init(&cb1);
    CHECKHR(pCreate(NULL, FALSE, MFP_OPTION_NONE, &cb1.iface, (HWND)(ULONG_PTR)0x1234, &p), S_OK);
    CHECK(p != NULL);
    if (p) {
        IPropertyStore *ps = NULL;
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECKHR(IMFPMediaPlayer_QueryInterface(p, &IID_IPropertyStore, (void **)&ps), S_OK);
        CHECKHR(IMFPMediaPlayer_QueryInterface(p, &IID_IUnknown, (void **)&u1), S_OK);
        CHECKHR(IPropertyStore_QueryInterface(ps, &IID_IUnknown, (void **)&u2), S_OK);
        CHECK(u1 == u2);
        IUnknown_Release(u1); IUnknown_Release(u2); IPropertyStore_Release(ps);

        MFP_MEDIAPLAYER_STATE st = (MFP_MEDIAPLAYER_STATE)99;
        HWND hw = NULL;
        CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK);
        CHECK(st == MFP_MEDIAPLAYER_STATE_EMPTY);
        CHECKHR(IMFPMediaPlayer_GetVideoWindow(p, &hw), S_OK);
        CHECK(hw == (HWND)(ULONG_PTR)0x1234);

        /* Sync CreateMediaItemFromURL + full IMFPMediaItem method coverage */
        IMFPMediaItem *item = NULL;
        CHECKHR(IMFPMediaPlayer_CreateMediaItemFromURL(p, NULL, TRUE, 0, &item), E_POINTER);
        CHECKHR(IMFPMediaPlayer_CreateMediaItemFromURL(p, wav_long, TRUE, 0, NULL), E_POINTER);
        CHECKHR(IMFPMediaPlayer_CreateMediaItemFromURL(p, wav_long, FALSE, 0, &item), E_INVALIDARG);
        CHECKHR(IMFPMediaPlayer_CreateMediaItemFromURL(p, wav_long, TRUE, 0x1234, &item), S_OK);
        CHECK(item != NULL);
        if (item) {
            IMFPMediaPlayer *owner = NULL;
            CHECKHR(IMFPMediaItem_GetMediaPlayer(item, &owner), S_OK);
            CHECK(owner == p);
            if (owner) IMFPMediaPlayer_Release(owner);

            LPWSTR got_url = NULL;
            CHECKHR(IMFPMediaItem_GetURL(item, &got_url), S_OK);
            CHECK(got_url != NULL && wcscmp(got_url, wav_long) == 0);
            if (got_url) CoTaskMemFree(got_url);

            IUnknown *orig_obj = (IUnknown *)1;
            CHECKHR(IMFPMediaItem_GetObject(item, &orig_obj), MF_E_NOT_FOUND);
            CHECK(orig_obj == NULL);

            DWORD_PTR ud = 0;
            CHECKHR(IMFPMediaItem_GetUserData(item, &ud), S_OK);
            CHECK(ud == 0x1234);
            CHECKHR(IMFPMediaItem_SetUserData(item, 0x5678), S_OK);
            CHECKHR(IMFPMediaItem_GetUserData(item, &ud), S_OK);
            CHECK(ud == 0x5678);

            BOOL ha = FALSE, sa = FALSE, hv = TRUE, sv = TRUE, prot = TRUE;
            CHECKHR(IMFPMediaItem_HasAudio(item, &ha, &sa), S_OK);
            CHECK(ha == TRUE && sa == TRUE);
            CHECKHR(IMFPMediaItem_HasVideo(item, &hv, &sv), S_OK);
            CHECK(hv == FALSE && sv == FALSE);
            CHECKHR(IMFPMediaItem_IsProtected(item, &prot), S_FALSE);
            CHECK(prot == FALSE);

            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECKHR(IMFPMediaItem_GetDuration(item, NULL, &pv), E_POINTER);
            CHECKHR(IMFPMediaItem_GetDuration(item, &IID_IUnknown, &pv), E_INVALIDARG);
            CHECKHR(IMFPMediaItem_GetDuration(item, &MFP_POSITIONTYPE_100NS, &pv), S_OK);
            CHECK(pv.vt == VT_I8 && pv.hVal.QuadPart >= 5500000LL && pv.hVal.QuadPart <= 6500000LL);
            PropVariantClear(&pv);

            DWORD ns = 0; BOOL en = FALSE;
            CHECKHR(IMFPMediaItem_GetNumberOfStreams(item, &ns), S_OK);
            CHECK(ns == 1);
            CHECKHR(IMFPMediaItem_GetStreamSelection(item, 0, &en), S_OK);
            CHECK(en == TRUE);
            CHECKHR(IMFPMediaItem_SetStreamSelection(item, 0, FALSE), S_OK);
            CHECKHR(IMFPMediaItem_GetStreamSelection(item, 0, &en), S_OK);
            CHECK(en == FALSE);
            CHECKHR(IMFPMediaItem_SetStreamSelection(item, 0, TRUE), S_OK);

            CHECKHR(IMFPMediaItem_GetPresentationAttribute(item, &MF_PD_DURATION, &pv), S_OK);
            CHECK(pv.vt == VT_UI8 && pv.uhVal.QuadPart >= 5500000ULL);
            PropVariantClear(&pv);
            CHECKHR(IMFPMediaItem_GetStreamAttribute(item, 99, &MF_SD_LANGUAGE, &pv), E_INVALIDARG);

            MFP_MEDIAITEM_CHARACTERISTICS ch = 0;
            CHECKHR(IMFPMediaItem_GetCharacteristics(item, &ch), S_OK);
            CHECK((ch & (MFP_MEDIAITEM_CAN_SEEK | MFP_MEDIAITEM_CAN_PAUSE)) == (MFP_MEDIAITEM_CAN_SEEK | MFP_MEDIAITEM_CAN_PAUSE));

            /* Start/Stop position round-trip */
            PROPVARIANT pstart, pstop, gstart, gstop;
            GUID gs_t = { 0 }, ge_t = { 0 };
            PropVariantInit(&pstart); PropVariantInit(&pstop);
            PropVariantInit(&gstart); PropVariantInit(&gstop);
            pstart.vt = VT_I8; pstart.hVal.QuadPart = 100000;
            pstop.vt = VT_I8; pstop.hVal.QuadPart = 500000;
            CHECKHR(IMFPMediaItem_SetStartStopPosition(item, &MFP_POSITIONTYPE_100NS, &pstop, &MFP_POSITIONTYPE_100NS, &pstart), E_INVALIDARG);
            CHECKHR(IMFPMediaItem_SetStartStopPosition(item, &MFP_POSITIONTYPE_100NS, &pstart, &MFP_POSITIONTYPE_100NS, &pstop), S_OK);
            CHECKHR(IMFPMediaItem_GetStartStopPosition(item, &gs_t, &gstart, &ge_t, &gstop), S_OK);
            CHECK(gstart.vt == VT_I8 && gstart.hVal.QuadPart == 100000 && gstop.vt == VT_I8 && gstop.hVal.QuadPart == 500000);
            CHECKHR(IMFPMediaItem_SetStartStopPosition(item, NULL, NULL, NULL, NULL), S_OK);

            /* SetStreamSink & GetMetadata */
            CHECKHR(IMFPMediaItem_SetStreamSink(item, 0, NULL), S_OK);
            CHECKHR(IMFPMediaItem_SetStreamSink(item, 99, NULL), E_INVALIDARG);
            IPropertyStore *meta = NULL;
            CHECKHR(IMFPMediaItem_GetMetadata(item, &meta), S_OK);
            CHECK(meta != NULL);
            if (meta) IPropertyStore_Release(meta);

            /* Async CreateMediaItemFromURL -> MFP_EVENT_TYPE_MEDIAITEM_CREATED */
            int ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_CreateMediaItemFromURL(p, wav_short, FALSE, 0xCAFE, NULL), S_OK);
            int ci = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_MEDIAITEM_CREATED, ev_from, 5000);
            CHECK(ci >= 0 && cb1.hrs[ci] == S_OK && cb1.user_data[ci] == 0xCAFE && cb1.created_item != NULL);

            /* CreateMediaItemFromObject with an IMFByteStream */
            {
                IMFByteStream *bs_obj = NULL;
                IMFPMediaItem *obj_item = NULL;
                CHECKHR(MFCreateFile(MF_ACCESSMODE_READ, MF_OPENMODE_FAIL_IF_NOT_EXIST, MF_FILEFLAGS_NONE, wav_short, &bs_obj), S_OK);
                if (bs_obj) {
                    CHECKHR(IMFPMediaPlayer_CreateMediaItemFromObject(p, (IUnknown *)bs_obj, TRUE, 0xBEEF, &obj_item), S_OK);
                    CHECK(obj_item != NULL);
                    if (obj_item) {
                        IUnknown *got_o = NULL; LPWSTR u_none = NULL;
                        CHECKHR(IMFPMediaItem_GetObject(obj_item, &got_o), S_OK);
                        CHECK(got_o == (IUnknown *)bs_obj);
                        if (got_o) IUnknown_Release(got_o);
                        CHECKHR(IMFPMediaItem_GetURL(obj_item, &u_none), MF_E_NOT_FOUND);
                        IMFPMediaItem_Release(obj_item);
                    }
                    IMFByteStream_Release(bs_obj);
                }
            }

            /* SetMediaItem -> STOPPED */
            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_SetMediaItem(p, item), S_OK);
            int si = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_MEDIAITEM_SET, ev_from, 5000);
            CHECK(si >= 0 && cb1.hrs[si] == S_OK && cb1.states[si] == MFP_MEDIAPLAYER_STATE_STOPPED);
            CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK);
            CHECK(st == MFP_MEDIAPLAYER_STATE_STOPPED);

            IMFPMediaItem *cur = NULL;
            CHECKHR(IMFPMediaPlayer_GetMediaItem(p, &cur), S_OK);
            CHECK(cur == item);
            if (cur) IMFPMediaItem_Release(cur);

            /* H1 + H2 regressions: GetNativeVideoSize & GetIdealVideoSize on audio-only item (no double-release / unlock-after-free) */
            {
                SIZE sz1 = { 0 }, sz2 = { 0 };
                CHECKHR(IMFPMediaPlayer_GetNativeVideoSize(p, &sz1, &sz2), MF_E_NOT_FOUND);
                CHECKHR(IMFPMediaPlayer_GetIdealVideoSize(p, &sz1, &sz2), MF_E_NOT_FOUND);
            }

            /* Duration, Volume, Mute, Balance, Rate, Video/Effect properties */
            CHECKHR(IMFPMediaPlayer_GetDuration(p, &MFP_POSITIONTYPE_100NS, &pv), S_OK);
            CHECK(pv.vt == VT_I8 && pv.hVal.QuadPart >= 5500000LL);
            PropVariantClear(&pv);

            float vol = -1.0f, bal = 9.0f, rate = 0.0f, slow = -1.0f, fast = -1.0f;
            BOOL mute = TRUE;
            CHECKHR(IMFPMediaPlayer_GetVolume(p, &vol), S_OK); CHECK(fabsf(vol - 1.0f) < 0.001f);
            CHECKHR(IMFPMediaPlayer_SetVolume(p, -0.1f), E_INVALIDARG);
            CHECKHR(IMFPMediaPlayer_SetVolume(p, 1.5f), E_INVALIDARG);
            CHECKHR(IMFPMediaPlayer_SetVolume(p, 0.5f), S_OK);
            CHECKHR(IMFPMediaPlayer_GetVolume(p, &vol), S_OK); CHECK(fabsf(vol - 0.5f) < 0.001f);

            CHECKHR(IMFPMediaPlayer_GetMute(p, &mute), S_OK); CHECK(mute == FALSE);
            CHECKHR(IMFPMediaPlayer_SetMute(p, TRUE), S_OK);
            CHECKHR(IMFPMediaPlayer_GetMute(p, &mute), S_OK); CHECK(mute == TRUE);
            CHECKHR(IMFPMediaPlayer_SetMute(p, FALSE), S_OK);

            CHECKHR(IMFPMediaPlayer_GetBalance(p, &bal), S_OK); CHECK(fabsf(bal) < 0.001f);
            CHECKHR(IMFPMediaPlayer_SetBalance(p, -1.5f), E_INVALIDARG);
            CHECKHR(IMFPMediaPlayer_SetBalance(p, -0.25f), S_OK);
            CHECKHR(IMFPMediaPlayer_GetBalance(p, &bal), S_OK); CHECK(fabsf(bal + 0.25f) < 0.001f);

            CHECKHR(IMFPMediaPlayer_GetSupportedRates(p, TRUE, &slow, &fast), S_OK);
            CHECK(fast >= 1.0f);
            CHECKHR(IMFPMediaPlayer_SetRate(p, 0.0f), MF_E_OUT_OF_RANGE);
            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_SetRate(p, 1.5f), S_OK);
            int ri = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_RATE_SET, ev_from, 5000);
            CHECK(ri >= 0 && fabsf(cb1.rates[ri] - 1.5f) < 0.001f);
            CHECKHR(IMFPMediaPlayer_GetRate(p, &rate), S_OK); CHECK(fabsf(rate - 1.5f) < 0.001f);
            CHECKHR(IMFPMediaPlayer_SetRate(p, 1.0f), S_OK);

            /* Video source rect, aspect ratio, border color, update, effects */
            MFVideoNormalizedRect vrc = { 0.1f, 0.2f, 0.9f, 0.8f }, vrc_out = { 0 };
            CHECKHR(IMFPMediaPlayer_SetVideoSourceRect(p, &vrc), S_OK);
            CHECKHR(IMFPMediaPlayer_GetVideoSourceRect(p, &vrc_out), S_OK);
            CHECK(fabsf(vrc_out.left - 0.1f) < 0.001f && fabsf(vrc_out.bottom - 0.8f) < 0.001f);
            DWORD arm = 0; COLORREF bclr = 0;
            CHECKHR(IMFPMediaPlayer_SetAspectRatioMode(p, MFVideoARMode_None), S_OK);
            CHECKHR(IMFPMediaPlayer_GetAspectRatioMode(p, &arm), S_OK); CHECK(arm == MFVideoARMode_None);
            CHECKHR(IMFPMediaPlayer_SetBorderColor(p, 0x00445566), S_OK);
            CHECKHR(IMFPMediaPlayer_GetBorderColor(p, &bclr), S_OK); CHECK(bclr == 0x00445566);
            CHECKHR(IMFPMediaPlayer_UpdateVideo(p), S_OK);
            CHECKHR(IMFPMediaPlayer_InsertEffect(p, (IUnknown *)item, TRUE), S_OK);
            CHECKHR(IMFPMediaPlayer_RemoveEffect(p, (IUnknown *)item), S_OK);
            CHECKHR(IMFPMediaPlayer_RemoveEffect(p, (IUnknown *)item), MF_E_NOT_FOUND);
            CHECKHR(IMFPMediaPlayer_InsertEffect(p, (IUnknown *)item, FALSE), S_OK);
            CHECKHR(IMFPMediaPlayer_RemoveAllEffects(p), S_OK);

            /* SetPosition / GetPosition + H4 extreme INT64_MAX seek clamping */
            PROPVARIANT seek_pv, got_pos;
            PropVariantInit(&seek_pv); PropVariantInit(&got_pos);
            seek_pv.vt = VT_I8; seek_pv.hVal.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_SetPosition(p, &MFP_POSITIONTYPE_100NS, &seek_pv), S_OK);
            CHECK(mfp_cb_wait(&cb1, MFP_EVENT_TYPE_POSITION_SET, ev_from, 5000) >= 0);

            seek_pv.vt = VT_I8; seek_pv.hVal.QuadPart = 1500000;
            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_SetPosition(p, &MFP_POSITIONTYPE_100NS, &seek_pv), S_OK);
            int pi = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_POSITION_SET, ev_from, 5000);
            CHECK(pi >= 0 && cb1.hrs[pi] == S_OK);
            CHECKHR(IMFPMediaPlayer_GetPosition(p, &MFP_POSITIONTYPE_100NS, &got_pos), S_OK);
            CHECK(got_pos.vt == VT_I8 && got_pos.hVal.QuadPart == 1500000);

            /* Play -> Pause -> Stop */
            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_Play(p), S_OK);
            int pli = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_PLAY, ev_from, 5000);
            CHECK(pli >= 0 && cb1.hrs[pli] == S_OK);

            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_Pause(p), S_OK);
            int pai = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_PAUSE, ev_from, 5000);
            CHECK(pai >= 0 && cb1.hrs[pai] == S_OK && cb1.states[pai] == MFP_MEDIAPLAYER_STATE_PAUSED);
            CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK); CHECK(st == MFP_MEDIAPLAYER_STATE_PAUSED);

            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_Stop(p), S_OK);
            int sti = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_STOP, ev_from, 5000);
            CHECK(sti >= 0 && cb1.hrs[sti] == S_OK && cb1.states[sti] == MFP_MEDIAPLAYER_STATE_STOPPED);
            CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK); CHECK(st == MFP_MEDIAPLAYER_STATE_STOPPED);

            /* Switch to short 0.12s WAV and play to PLAYBACK_ENDED */
            if (cb1.created_item) {
                ev_from = cb1.n;
                CHECKHR(IMFPMediaPlayer_SetMediaItem(p, cb1.created_item), S_OK);
                CHECK(mfp_cb_wait(&cb1, MFP_EVENT_TYPE_MEDIAITEM_SET, ev_from, 5000) >= 0);
                ev_from = cb1.n;
                CHECKHR(IMFPMediaPlayer_Play(p), S_OK);
                int endi = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_PLAYBACK_ENDED, ev_from, 5000);
                CHECK(endi >= 0 && cb1.hrs[endi] == S_OK && cb1.states[endi] == MFP_MEDIAPLAYER_STATE_STOPPED);
            }

            /* ClearMediaItem -> EMPTY */
            ev_from = cb1.n;
            CHECKHR(IMFPMediaPlayer_ClearMediaItem(p), S_OK);
            CHECK(mfp_cb_wait(&cb1, MFP_EVENT_TYPE_MEDIAITEM_CLEARED, ev_from, 5000) >= 0);
            CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK); CHECK(st == MFP_MEDIAPLAYER_STATE_EMPTY);

            /* L2 regression: SetMediaItem with all streams deselected rolls back state to EMPTY and clears current_item */
            {
                CHECKHR(IMFPMediaItem_SetStreamSelection(item, 0, FALSE), S_OK);
                ev_from = cb1.n;
                CHECKHR(IMFPMediaPlayer_SetMediaItem(p, item), S_OK);
                int bad_si = mfp_cb_wait(&cb1, MFP_EVENT_TYPE_MEDIAITEM_SET, ev_from, 5000);
                CHECK(bad_si >= 0 && FAILED(cb1.hrs[bad_si]));
                CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK);
                CHECK(st == MFP_MEDIAPLAYER_STATE_EMPTY);
                IMFPMediaItem *none_cur = (IMFPMediaItem *)1;
                CHECKHR(IMFPMediaPlayer_GetMediaItem(p, &none_cur), MF_E_NOT_FOUND);
                CHECK(none_cur == NULL);
                CHECKHR(IMFPMediaItem_SetStreamSelection(item, 0, TRUE), S_OK);
            }

            /* Shutdown -> MF_E_SHUTDOWN on player & item; GetState == SHUTDOWN; 2nd Shutdown == S_OK */
            CHECKHR(IMFPMediaPlayer_Shutdown(p), S_OK);
            CHECKHR(IMFPMediaPlayer_Shutdown(p), S_OK);
            CHECKHR(IMFPMediaPlayer_GetState(p, &st), S_OK); CHECK(st == MFP_MEDIAPLAYER_STATE_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_Play(p), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_Pause(p), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_Stop(p), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_SetVolume(p, 0.5f), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_GetVolume(p, &vol), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_GetRate(p, &rate), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_GetDuration(p, &MFP_POSITIONTYPE_100NS, &pv), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_GetPosition(p, &MFP_POSITIONTYPE_100NS, &pv), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaItem_GetDuration(item, &MFP_POSITIONTYPE_100NS, &pv), MF_E_SHUTDOWN);
            CHECKHR(IMFPMediaItem_GetNumberOfStreams(item, &ns), MF_E_SHUTDOWN);

            IMFPMediaItem_Release(item);
        }
        if (cb1.created_item) { IMFPMediaItem_Release(cb1.created_item); cb1.created_item = NULL; }
        IMFPMediaPlayer_Release(p);
    }

    /* Reentrant Shutdown() + GetState() from INSIDE OnMediaPlayerEvent (must never deadlock!) */
    {
        static MfpCb cb2;
        mfp_cb_init(&cb2);
        cb2.reentrant_shutdown_on_set = TRUE;
        cb2.reentrant_shutdown_hr = E_FAIL;
        IMFPMediaPlayer *p2 = NULL;
        CHECKHR(pCreate(wav_short, FALSE, MFP_OPTION_NONE, &cb2.iface, NULL, &p2), S_OK);
        if (p2) {
            int si = mfp_cb_wait(&cb2, MFP_EVENT_TYPE_MEDIAITEM_SET, 0, 5000);
            CHECK(si >= 0);
            CHECKHR(cb2.reentrant_shutdown_hr, S_OK);
            CHECK(cb2.reentrant_state_before == MFP_MEDIAPLAYER_STATE_STOPPED);
            CHECK(cb2.reentrant_state_after == MFP_MEDIAPLAYER_STATE_SHUTDOWN);
            MFP_MEDIAPLAYER_STATE st2 = MFP_MEDIAPLAYER_STATE_EMPTY;
            CHECKHR(IMFPMediaPlayer_GetState(p2, &st2), S_OK);
            CHECK(st2 == MFP_MEDIAPLAYER_STATE_SHUTDOWN);
            CHECKHR(IMFPMediaPlayer_Play(p2), MF_E_SHUTDOWN);
            /* M1 regression: Wait for worker teardown via second Shutdown() (non-worker thread) and confirm callback_ was released BEFORE player Release() */
            CHECKHR(IMFPMediaPlayer_Shutdown(p2), S_OK);
            CHECK(cb2.ref == 1);
            IMFPMediaPlayer_Release(p2);
        }
    }

    /* C1 regression: MediaItem::GetMediaPlayer() after final player Release() must return MF_E_SHUTDOWN (no 0->1 resurrection) */
    {
        IMFPMediaPlayer *p3 = NULL;
        IMFPMediaItem *it3 = NULL;
        CHECKHR(pCreate(NULL, FALSE, MFP_OPTION_NONE, NULL, NULL, &p3), S_OK);
        if (p3) {
            CHECKHR(IMFPMediaPlayer_CreateMediaItemFromURL(p3, wav_short, TRUE, 0, &it3), S_OK);
            /* Drop final app ref WITHOUT calling Shutdown() first */
            IMFPMediaPlayer_Release(p3);
            if (it3) {
                IMFPMediaPlayer *resurrected = (IMFPMediaPlayer *)1;
                CHECKHR(IMFPMediaItem_GetMediaPlayer(it3, &resurrected), MF_E_SHUTDOWN);
                CHECK(resurrected == NULL);
                IMFPMediaItem_Release(it3);
            }
        }
    }

    /* H4 regression: malformed RIFF/WAVE headers (bad bits, 0 channels, avg_bps overflow, huge chunk size) */
    {
        typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
        onstream_t onstream = (onstream_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateMFByteStreamOnStream");
        IMFPMediaPlayer *p4 = NULL;
        CHECKHR(pCreate(NULL, FALSE, MFP_OPTION_NONE, NULL, NULL, &p4), S_OK);
        if (p4 && onstream) {
            /* Probe whether FFmpeg is active (FFmpeg's wav demuxer accepts some malformed fmt fields until decode,
             * whereas MFPlay's pure RIFF/WAVE fallback rejects them upfront in try_open_wave_source). */
            BOOL have_ffmpeg = FALSE;
            IMFSourceReader *probe_r = NULL;
            if (SUCCEEDED(MFCreateSourceReaderFromURL(wav_short, NULL, &probe_r)) && probe_r) {
                have_ffmpeg = TRUE;
                IMFSourceReader_Release(probe_r);
            }
            static const struct { WORD tag; WORD ch; DWORD rate; DWORD avg; WORD ba; WORD bits; DWORD csz; } bad_wavs[] = {
                { 1, 2, 48000, 192000, 4, 13, 16 },              /* invalid 13-bit PCM */
                { 1, 0, 48000, 192000, 4, 16, 16 },              /* 0 channels */
                { 1, 64, 0x7FFFFFFFu, 0, 256, 32, 16 },          /* avg_bps overflow */
                { 1, 2, 48000, 192000, 4, 16, 0xFFFFFFFFu },     /* huge fmt chunk size */
                { 0x9999, 2, 48000, 192000, 4, 16, 16 },         /* unsupported format tag */
            };
            for (size_t k = 0; k < sizeof(bad_wavs) / sizeof(bad_wavs[0]); k++) {
                BYTE raw[48];
                memset(raw, 0, sizeof raw);
                memcpy(raw + 0, "RIFF", 4);
                raw[4] = 40;
                memcpy(raw + 8, "WAVE", 4);
                memcpy(raw + 12, "fmt ", 4);
                memcpy(raw + 16, &bad_wavs[k].csz, 4);
                memcpy(raw + 20, &bad_wavs[k].tag, 2);
                memcpy(raw + 22, &bad_wavs[k].ch, 2);
                memcpy(raw + 24, &bad_wavs[k].rate, 4);
                memcpy(raw + 28, &bad_wavs[k].avg, 4);
                memcpy(raw + 32, &bad_wavs[k].ba, 2);
                memcpy(raw + 34, &bad_wavs[k].bits, 2);
                memcpy(raw + 36, "data", 4);
                raw[40] = 4;

                IStream *stm = NULL; IMFByteStream *bs = NULL; IMFPMediaItem *bad_it = NULL;
                CreateStreamOnHGlobal(NULL, TRUE, &stm);
                ULONG wr = 0;
                IStream_Write(stm, raw, sizeof raw, &wr);
                LARGE_INTEGER zero = { { 0, 0 } };
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                if (SUCCEEDED(onstream(stm, &bs)) && bs) {
                    HRESULT hr = IMFPMediaPlayer_CreateMediaItemFromObject(p4, (IUnknown *)bs, TRUE, 0, &bad_it);
                    if (!have_ffmpeg || k == 3) CHECK(FAILED(hr) && bad_it == NULL);
                    if (bad_it) IMFPMediaItem_Release(bad_it);
                    IMFByteStream_Release(bs);
                }
                IStream_Release(stm);
            }
            IMFPMediaPlayer_Shutdown(p4);
            IMFPMediaPlayer_Release(p4);
        }
    }

    DeleteFileW(wav_long);
    DeleteFileW(wav_short);
    FreeLibrary(hmfp);
}

static void test_mfplay_media(void)
{
    typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL);
    if (!hmfp) return;
    mfp_create_t pCreate = (mfp_create_t)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL);
    if (!pCreate) { FreeLibrary(hmfp); return; }

    static MfpCb cb;
    mfp_cb_init(&cb);
    IMFPMediaPlayer *p = NULL;
    CHECKHR(pCreate(full(L"mfeng.mp4"), FALSE, 0, &cb.iface, NULL, &p), S_OK);
    if (p) {
        int si = mfp_cb_wait(&cb, MFP_EVENT_TYPE_MEDIAITEM_SET, 0, 5000);
        CHECK(si >= 0 && cb.hrs[si] == S_OK);
        IMFPMediaItem *item = NULL;
        CHECKHR(IMFPMediaPlayer_GetMediaItem(p, &item), S_OK);
        if (item) {
            BOOL hv = FALSE, sv = FALSE, ha = FALSE, sa = FALSE;
            CHECKHR(IMFPMediaItem_HasVideo(item, &hv, &sv), S_OK);
            CHECK(hv == TRUE && sv == TRUE);
            CHECKHR(IMFPMediaItem_HasAudio(item, &ha, &sa), S_OK);
            CHECK(ha == TRUE && sa == TRUE);
            SIZE nat = { 0 }, ar = { 0 }, mn = { 0 }, mx = { 0 };
            CHECKHR(IMFPMediaPlayer_GetNativeVideoSize(p, &nat, &ar), S_OK);
            CHECK(nat.cx == 64 && nat.cy == 48);
            CHECKHR(IMFPMediaPlayer_GetIdealVideoSize(p, &mn, &mx), S_OK);
            CHECK(mx.cx >= 64 && mx.cy >= 48);
            IMFPMediaItem_Release(item);
        }
        CHECKHR(IMFPMediaPlayer_Shutdown(p), S_OK);
        IMFPMediaPlayer_Release(p);
    }
    FreeLibrary(hmfp);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);
    if (!strcmp(mode, "d3d")) {
        if (d3d_init()) {
            test_dxgi_manager();
            test_dxgi_buffer();
            test_reader_d3d();
            test_reader_d3d_threads();
            test_engine_d3d();
            ID3D11DeviceContext_Release(ctx);
            ID3D11Device_Release(dev);
        }
    } else {
        test_factory();
        test_time_range();
        test_error_object();
        test_engine_api();
        test_d3d12_sync_object();
        test_evr_and_video_format();
        test_mfplay();
        if (!strcmp(mode, "media")) {
            test_audio_mode();
            test_bad_source();
            test_frame_server_wic();
            test_paused_seeks();
            test_paused_seek_play_pause();
            test_paused_seek_no_frame();
            test_byte_stream_autoplay();
            test_mfplay_media();
        }
    }
    if (wic) IWICImagingFactory_Release(wic);
    CHECK(MFShutdown() == S_OK);
    if (!fails) printf(!strcmp(mode, "d3d") ? "MFENGINE D3D OK\n" : !strcmp(mode, "media") ? "MFENGINE MEDIA OK\n" : "MFENGINE OK\n");
    return fails;
}
