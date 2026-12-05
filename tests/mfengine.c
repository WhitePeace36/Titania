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
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mfmediaengine.h>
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
    /* released without Shutdown: the engine shuts itself down (its worker must not outlive it) */
    nt_init(&n2);
    e = engine(&n2, DXGI_FORMAT_B8G8R8A8_UNORM, NULL, 0);
    if (e) { IMFMediaEngineEx_Play(e); CHECK(IMFMediaEngineEx_Release(e) == 0); }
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
    /* an unsupported texture format */
    {
        ID3D11Texture2D *f = texture(16, 16, DXGI_FORMAT_R32_FLOAT, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE);
        if (f) { CHECKHR(MFCreateDXGISurfaceBuffer(&IID_ID3D11Texture2D, (IUnknown *)f, 0, FALSE, &b), MF_E_INVALIDMEDIATYPE); ID3D11Texture2D_Release(f); }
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
        if (!strcmp(mode, "media")) {
            test_audio_mode();
            test_bad_source();
            test_frame_server_wic();
            test_paused_seeks();
            test_paused_seek_play_pause();
            test_paused_seek_no_frame();
            test_byte_stream_autoplay();
        }
    }
    if (wic) IWICImagingFactory_Release(wic);
    CHECK(MFShutdown() == S_OK);
    if (!fails) printf(!strcmp(mode, "d3d") ? "MFENGINE D3D OK\n" : !strcmp(mode, "media") ? "MFENGINE MEDIA OK\n" : "MFENGINE OK\n");
    return fails;
}
