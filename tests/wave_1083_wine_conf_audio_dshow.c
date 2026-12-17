/*
 * Wave 1083: Wine conformance burn-down, audio & media (quartz renderers), Win11 26100 behaviour:
 *   - renderer base: pausing from running while a Receive holds a sample completes the pause (GetState S_OK,
 *     not VFW_S_STATE_INTERMEDIATE until Run; GetState(INFINITE) hung)
 *   - Receive results: Video Renderer E_FAIL when stopped or flushing, VMR-7/9 VFW_E_WRONG_STATE when stopped
 *     and S_FALSE when flushing
 *   - WM_CLOSE on the renderer's window: Receive fails with E_UNEXPECTED until the filter is started again
 *   - IBasicVideo: GetVideoPaletteEntries argument order, IsUsingDefaultSource for the whole frame, a new
 *     connection resets the destination to the default; VMR Get{Min,Max}IdealImageSize VFW_E_WRONG_STATE stopped
 *   - VMR-9 keeps its last frame for GetCurrentImage after a stop
 *   - VMR-9 windowless SetVideoClippingWindow while connected: VFW_E_WRONG_STATE
 *   - IVMRSurfaceAllocatorNotify9::AllocateSurfaceHelper: offscreen|texture E_INVALIDARG, fewer than MinBuffers
 *     S_OK with none, no surfaces (count 0) on failure, the picked format reported, plain textures DYNAMIC
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <dshow.h>
#include <d3d9.h>
#include <vmr9.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

#define W 32
#define H 16
#ifndef VFW_E_NO_PALETTE_AVAILABLE
#define VFW_E_NO_PALETTE_AVAILABLE ((HRESULT)0x80040220)
#endif

/* ---- a bare output pin the renderer connects to ---- */
static HRESULT WINAPI op_qi(IPin *p, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPin)) { *out = p; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI op_addref(IPin *p) { (void)p; return 2; }
static ULONG WINAPI op_release(IPin *p) { (void)p; return 1; }
static HRESULT WINAPI op_connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI op_recvconn(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI op_disconnect(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI op_connectedto(IPin *p, IPin **r) { (void)p; *r = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI op_connmt(IPin *p, AM_MEDIA_TYPE *mt) { (void)p; (void)mt; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI op_pininfo(IPin *p, PIN_INFO *pi) { (void)p; pi->pFilter = NULL; pi->dir = PINDIR_OUTPUT; lstrcpyW(pi->achName, L"Out"); return S_OK; }
static HRESULT WINAPI op_dir(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI op_id(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI op_accept(IPin *p, const AM_MEDIA_TYPE *mt) { (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI op_enummt(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI op_internal(IPin *p, IPin **a, ULONG *n) { (void)p; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI op_void(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI op_segment(IPin *p, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)p; (void)s; (void)e; (void)r; return S_OK; }
static const IPinVtbl op_vtbl = { op_qi, op_addref, op_release, op_connect, op_recvconn, op_disconnect, op_connectedto,
    op_connmt, op_pininfo, op_dir, op_id, op_accept, op_enummt, op_internal, op_void, op_void, op_void, op_segment };
static IPin out_pin = { (IPinVtbl *)&op_vtbl };

static VIDEOINFOHEADER vih;
static AM_MEDIA_TYPE mt;

static void init_mt(void)
{
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = W;
    vih.bmiHeader.biHeight = H;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    vih.bmiHeader.biSizeImage = W * H * 4;
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.formattype = FORMAT_VideoInfo;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = W * H * 4;
    mt.cbFormat = sizeof(vih);
    mt.pbFormat = (BYTE *)&vih;
}

typedef struct {
    IBaseFilter *f;
    IPin *pin;
    IMemInputPin *mip;
    IMemAllocator *alloc;
} rend;

static IBaseFilter *create(REFCLSID clsid)
{
    IBaseFilter *f = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    CHECK(hr == S_OK && f);
    return f;
}

static IPin *first_pin(IBaseFilter *f)
{
    IEnumPins *e = NULL;
    IPin *p = NULL;
    if (IBaseFilter_EnumPins(f, &e) == S_OK) { IEnumPins_Next(e, 1, &p, NULL); IEnumPins_Release(e); }
    return p;
}

/* connects `r->f` (already created) to the bare pin and sets up its allocator */
static BOOL connect_renderer(rend *r)
{
    ALLOCATOR_PROPERTIES req = { 2, W * H * 4, 1, 0 }, got;
    if (!r->pin) r->pin = first_pin(r->f);
    if (!r->pin) { CHECK(0); return FALSE; }
    CHECK_HR(IPin_ReceiveConnection(r->pin, &out_pin, &mt), S_OK);
    if (!r->mip) IPin_QueryInterface(r->pin, &IID_IMemInputPin, (void **)&r->mip);
    if (!r->mip) { CHECK(0); return FALSE; }
    if (r->alloc) { IMemAllocator_Release(r->alloc); r->alloc = NULL; }
    CHECK_HR(IMemInputPin_GetAllocator(r->mip, &r->alloc), S_OK);
    if (!r->alloc) return FALSE;
    CHECK_HR(IMemAllocator_SetProperties(r->alloc, &req, &got), S_OK);
    CHECK_HR(IMemInputPin_NotifyAllocator(r->mip, r->alloc, FALSE), S_OK);
    return TRUE;
}

static rend open_renderer(REFCLSID clsid)
{
    rend r = { create(clsid), NULL, NULL, NULL };
    if (r.f && !connect_renderer(&r)) { CHECK(0); }
    return r;
}

static void close_renderer(rend *r)
{
    if (r->f) IBaseFilter_Stop(r->f);
    if (r->pin) IPin_Disconnect(r->pin);
    if (r->alloc) IMemAllocator_Release(r->alloc);
    if (r->mip) IMemInputPin_Release(r->mip);
    if (r->pin) IPin_Release(r->pin);
    if (r->f) IBaseFilter_Release(r->f);
    memset(r, 0, sizeof *r);
}

static IMediaSample *get_sample(rend *r, REFERENCE_TIME start)
{
    IMediaSample *s = NULL;
    BYTE *data;
    REFERENCE_TIME end = start + 10000000;
    if (IMemAllocator_GetBuffer(r->alloc, &s, NULL, NULL, AM_GBF_NOWAIT) != S_OK || !s) { CHECK(0); return NULL; }   /* never block the test */
    IMediaSample_GetPointer(s, &data);
    memset(data, 0x55, W * H * 4);
    IMediaSample_SetActualDataLength(s, W * H * 4);
    IMediaSample_SetTime(s, &start, &end);
    return s;
}

struct recv_args { IMemInputPin *mip; IMediaSample *s; };
static DWORD WINAPI recv_thread(void *arg)
{
    struct recv_args *a = arg;
    HRESULT hr = IMemInputPin_Receive(a->mip, a->s);
    IMediaSample_Release(a->s);
    free(a);
    return (DWORD)hr;
}
static HANDLE send_async(rend *r, REFERENCE_TIME start)
{
    struct recv_args *a = malloc(sizeof *a);
    a->mip = r->mip;
    a->s = get_sample(r, start);
    if (!a->s) { free(a); return NULL; }
    return CreateThread(NULL, 0, recv_thread, a, 0, NULL);
}
static HRESULT join(HANDLE th, DWORD ms)
{
    DWORD code = 0xdeadbeef;
    if (!th) return E_FAIL;
    CHECK(WaitForSingleObject(th, ms) == WAIT_OBJECT_0);
    GetExitCodeThread(th, &code);
    CloseHandle(th);
    return (HRESULT)code;
}

/* ---- Receive results while stopped and while flushing ---- */
static void test_receive_codes(REFCLSID clsid, HRESULT stopped, HRESULT flushing)
{
    rend r = open_renderer(clsid);
    IMediaSample *s;
    if (!r.alloc) { close_renderer(&r); return; }
    CHECK_HR(IMemAllocator_Commit(r.alloc), S_OK);
    if ((s = get_sample(&r, 0))) {
        CHECK_HR(IMemInputPin_Receive(r.mip, s), stopped);
        CHECK_HR(IBaseFilter_Pause(r.f), S_FALSE);
        CHECK_HR(IPin_BeginFlush(r.pin), S_OK);
        CHECK_HR(IMemInputPin_Receive(r.mip, s), flushing);
        CHECK_HR(IPin_EndFlush(r.pin), S_OK);
        IMediaSample_Release(s);
    }
    close_renderer(&r);
}

/* ---- pausing from running while a sample waits for its time ---- */
static void test_pause_from_running(void)
{
    rend r = open_renderer(&CLSID_VideoRenderer);
    IReferenceClock *clock = NULL;
    REFERENCE_TIME now = 0;
    FILTER_STATE st;
    HANDLE th;
    if (!r.alloc) { close_renderer(&r); return; }
    CHECK_HR(CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&clock), S_OK);
    if (!clock) { close_renderer(&r); return; }
    CHECK_HR(IBaseFilter_SetSyncSource(r.f, clock), S_OK);
    IReferenceClock_GetTime(clock, &now);
    CHECK(SUCCEEDED(IBaseFilter_Run(r.f, now)));
    th = send_async(&r, 30 * 10000000LL);   /* due in 30 s: the thread waits in Receive */
    CHECK(WaitForSingleObject(th, 200) == WAIT_TIMEOUT);
    CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
    /* the held sample completes the pause (was VFW_S_STATE_INTERMEDIATE until Run) */
    CHECK_HR(IBaseFilter_GetState(r.f, 2000, &st), S_OK);
    CHECK(st == State_Paused);
    CHECK(WaitForSingleObject(th, 100) == WAIT_TIMEOUT);
    CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    CHECK_HR(join(th, 2000), S_OK);
    IBaseFilter_SetSyncSource(r.f, NULL);
    IReferenceClock_Release(clock);
    close_renderer(&r);
}

/* ---- WM_CLOSE on the renderer's window ---- */
static void test_window_close(void)
{
    rend r = open_renderer(&CLSID_VideoRenderer);
    IOverlay *ov = NULL;
    HWND hwnd = NULL;
    HANDLE th;
    if (!r.alloc) { close_renderer(&r); return; }
    IPin_QueryInterface(r.pin, &IID_IOverlay, (void **)&ov);
    CHECK(ov != NULL);
    if (ov) { CHECK_HR(IOverlay_GetWindowHandle(ov, &hwnd), S_OK); IOverlay_Release(ov); }
    if (!hwnd) { close_renderer(&r); return; }
    CHECK_HR(IBaseFilter_Pause(r.f), S_FALSE);
    SendMessageW(hwnd, WM_CLOSE, 0, 0);
    CHECK(IsWindow(hwnd) && !IsWindowVisible(hwnd));
    CHECK_HR(join(send_async(&r, 0), 2000), E_UNEXPECTED);
    /* a new start clears it: the sample is held again (paused) until the stop */
    CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    CHECK_HR(IBaseFilter_Pause(r.f), S_FALSE);
    th = send_async(&r, 0);
    CHECK(WaitForSingleObject(th, 200) == WAIT_TIMEOUT);
    CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    CHECK_HR(join(th, 2000), S_OK);
    close_renderer(&r);
}

/* ---- IBasicVideo / IVideoWindow ---- */
static void test_basic_video(REFCLSID clsid, BOOL vmr)
{
    rend r = { create(clsid), NULL, NULL, NULL };
    IBasicVideo *bv = NULL;
    IVideoWindow *vw = NULL;
    LONG l = 0, w, h;
    if (!r.f) return;
    IBaseFilter_QueryInterface(r.f, &IID_IBasicVideo, (void **)&bv);
    IBaseFilter_QueryInterface(r.f, &IID_IVideoWindow, (void **)&vw);
    CHECK(bv && vw);
    if (!bv || !vw) goto out;
    CHECK_HR(IBasicVideo_GetVideoPaletteEntries(bv, 0, 1, NULL, &l), E_POINTER);
    CHECK_HR(IBasicVideo_GetVideoPaletteEntries(bv, 0, 1, &l, NULL), VFW_E_NOT_CONNECTED);
    if (!connect_renderer(&r)) goto out;
    CHECK_HR(IBasicVideo_GetVideoPaletteEntries(bv, 0, 1, &l, NULL), VFW_E_NO_PALETTE_AVAILABLE);
    CHECK_HR(IBasicVideo_GetVideoPaletteEntries(bv, 0, 1, NULL, &l), E_POINTER);

    CHECK_HR(IBasicVideo_SetSourcePosition(bv, 0, 0, W / 2, H), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultSource(bv), S_FALSE);
    CHECK_HR(IBasicVideo_SetSourcePosition(bv, 0, 0, W, H), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultSource(bv), S_OK);   /* the whole frame is the default */
    CHECK_HR(IBasicVideo_SetSourcePosition(bv, 1, 0, W - 1, H), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultSource(bv), S_FALSE);

    CHECK_HR(IBasicVideo_SetDestinationPosition(bv, 0, 0, 10, 10), S_OK);
    CHECK_HR(IBasicVideo_IsUsingDefaultDestination(bv), S_FALSE);
    CHECK_HR(IPin_Disconnect(r.pin), S_OK);
    if (!connect_renderer(&r)) goto out;
    CHECK_HR(IBasicVideo_IsUsingDefaultDestination(bv), S_OK);   /* a new connection resets it */
    CHECK_HR(IBasicVideo_IsUsingDefaultSource(bv), S_OK);

    CHECK_HR(IVideoWindow_GetMinIdealImageSize(vw, &w, &h), vmr ? VFW_E_WRONG_STATE : S_OK);
    CHECK_HR(IVideoWindow_GetMaxIdealImageSize(vw, &w, &h), vmr ? VFW_E_WRONG_STATE : S_OK);
    CHECK_HR(IVideoWindow_GetMinIdealImageSize(vw, NULL, &h), E_POINTER);
    if (vmr) {
        CHECK_HR(IBaseFilter_Pause(r.f), S_FALSE);
        CHECK_HR(IVideoWindow_GetMinIdealImageSize(vw, &w, &h), S_OK);
        CHECK_HR(IVideoWindow_GetMaxIdealImageSize(vw, &w, &h), S_OK);
        CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    }
out:
    if (vw) IVideoWindow_Release(vw);
    if (bv) IBasicVideo_Release(bv);
    close_renderer(&r);
}

/* ---- VMR-9 keeps the last frame after a stop ---- */
static void test_vmr9_image_after_stop(void)
{
    rend r = open_renderer(&CLSID_VideoMixingRenderer9);
    IBasicVideo *bv = NULL;
    LONG buf[(sizeof(BITMAPINFOHEADER) + W * H * 4) / 4];
    LONG size = sizeof(buf);
    FILTER_STATE st;
    HANDLE th;
    if (!r.alloc) { close_renderer(&r); return; }
    IBaseFilter_QueryInterface(r.f, &IID_IBasicVideo, (void **)&bv);
    if (!bv) { CHECK(0); close_renderer(&r); return; }
    CHECK_HR(IBasicVideo_GetCurrentImage(bv, &size, buf), E_UNEXPECTED);   /* nothing shown yet */
    CHECK_HR(IBaseFilter_Pause(r.f), S_FALSE);
    th = send_async(&r, 0);
    CHECK_HR(IBaseFilter_GetState(r.f, 2000, &st), S_OK);
    CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    CHECK_HR(join(th, 2000), S_OK);
    size = sizeof(buf);
    CHECK_HR(IBasicVideo_GetCurrentImage(bv, &size, buf), S_OK);
    CHECK(size == (LONG)sizeof(buf));
    CHECK(((BITMAPINFOHEADER *)buf)->biWidth == W && ((BITMAPINFOHEADER *)buf)->biHeight == H);
    IBasicVideo_Release(bv);
    close_renderer(&r);
}

static IBaseFilter *create_vmr9(DWORD mode)
{
    IBaseFilter *f = create(&CLSID_VideoMixingRenderer9);
    IVMRFilterConfig9 *cfg = NULL;
    if (!f) return NULL;
    IBaseFilter_QueryInterface(f, &IID_IVMRFilterConfig9, (void **)&cfg);
    CHECK(cfg != NULL);
    if (cfg) { CHECK_HR(IVMRFilterConfig9_SetRenderingMode(cfg, mode), S_OK); IVMRFilterConfig9_Release(cfg); }
    return f;
}

/* ---- VMR-9 windowless: the clipping window is set before connecting ---- */
static void test_vmr9_clipping_window(void)
{
    rend r = { create_vmr9(VMR9Mode_Windowless), NULL, NULL, NULL };
    IVMRWindowlessControl9 *wl = NULL;
    HWND win = CreateWindowA("static", "w1083", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, 0, 0, 0, 0);
    if (!r.f || !win) { CHECK(0); goto out; }
    IBaseFilter_QueryInterface(r.f, &IID_IVMRWindowlessControl9, (void **)&wl);
    CHECK(wl != NULL);
    if (!wl) goto out;
    CHECK_HR(IVMRWindowlessControl9_SetVideoClippingWindow(wl, NULL), E_INVALIDARG);
    if (!connect_renderer(&r)) goto out;
    CHECK_HR(IVMRWindowlessControl9_SetVideoClippingWindow(wl, win), VFW_E_WRONG_STATE);
    CHECK_HR(IPin_Disconnect(r.pin), S_OK);
    CHECK_HR(IVMRWindowlessControl9_SetVideoClippingWindow(wl, win), S_OK);
out:
    if (wl) IVMRWindowlessControl9_Release(wl);
    close_renderer(&r);
    if (win) DestroyWindow(win);
}

/* ---- IVMRSurfaceAllocatorNotify9::AllocateSurfaceHelper ---- */
static IDirect3DDevice9 *create_device(HWND win)
{
    HMODULE m = LoadLibraryW(L"d3d9.dll");
    IDirect3D9 *(WINAPI *create9)(UINT) = m ? (void *)GetProcAddress(m, "Direct3DCreate9") : NULL;
    D3DPRESENT_PARAMETERS pp = { 0 };
    IDirect3DDevice9 *dev = NULL;
    IDirect3D9 *d3d = create9 ? create9(D3D_SDK_VERSION) : NULL;
    if (!d3d) return NULL;
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.hDeviceWindow = win;
    if (FAILED(IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, win, D3DCREATE_SOFTWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED, &pp, &dev)))
        dev = NULL;
    IDirect3D9_Release(d3d);
    return dev;
}

static void test_allocate_surface_helper(void)
{
    IBaseFilter *f = create_vmr9(VMR9Mode_Renderless);
    IVMRSurfaceAllocatorNotify9 *an = NULL;
    IDirect3DSurface9 *s[2] = { 0 };
    IDirect3DDevice9 *dev;
    D3DSURFACE_DESC desc;
    VMR9AllocationInfo info = { 0 };
    HWND win;
    DWORD n;
    if (!f) return;
    IBaseFilter_QueryInterface(f, &IID_IVMRSurfaceAllocatorNotify9, (void **)&an);
    CHECK(an != NULL);
    if (!an) { IBaseFilter_Release(f); return; }
    info.dwWidth = W; info.dwHeight = H; info.Format = D3DFMT_X8R8G8B8; info.Pool = D3DPOOL_DEFAULT; info.MinBuffers = 2;
    info.dwFlags = VMR9AllocFlag_OffscreenSurface | VMR9AllocFlag_TextureSurface;
    n = 1;
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, s), E_INVALIDARG);
    CHECK(n == 1 && !s[0]);
    info.dwFlags = VMR9AllocFlag_OffscreenSurface;
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, s), E_FAIL);   /* no device yet */

    win = CreateWindowA("static", "w1083", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, 0, 0, 0, 0);
    dev = win ? create_device(win) : NULL;
    if (!dev || IVMRSurfaceAllocatorNotify9_SetD3DDevice(an, dev, MonitorFromWindow(win, MONITOR_DEFAULTTOPRIMARY)) != S_OK) {
        printf("SKIP AllocateSurfaceHelper with a device: no Direct3D 9 device\n");
        goto out;
    }
    n = 1;   /* fewer than MinBuffers: success without surfaces */
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, s), S_OK);
    CHECK(n == 0 && !s[0]);
    n = 2;
    info.dwFlags = VMR9AllocFlag_TextureSurface;
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, s), S_OK);
    CHECK(n == 2 && s[0] && s[1]);
    if (s[0] && IDirect3DSurface9_GetDesc(s[0], &desc) == D3D_OK) CHECK(desc.Usage == D3DUSAGE_DYNAMIC);
    if (s[0]) IDirect3DSurface9_Release(s[0]);
    if (s[1]) IDirect3DSurface9_Release(s[1]);
    s[0] = s[1] = NULL;
    n = 2;   /* a format the device cannot make: no surfaces, count 0 */
    info.dwFlags = VMR9AllocFlag_OffscreenSurface;
    info.Format = D3DFMT_R8G8B8;
    CHECK(FAILED(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, s)));
    CHECK(n == 0 && !s[0] && !s[1]);
    n = 1;   /* no format: the one picked is reported */
    info.Format = 0;
    info.dwFlags = VMR9AllocFlag_3DRenderTarget;
    info.MinBuffers = 1;
    CHECK_HR(IVMRSurfaceAllocatorNotify9_AllocateSurfaceHelper(an, &info, &n, s), S_OK);
    CHECK(n == 1 && s[0] && info.Format != 0);
    if (s[0] && IDirect3DSurface9_GetDesc(s[0], &desc) == D3D_OK) CHECK(desc.Format == (D3DFORMAT)info.Format);
    if (s[0]) IDirect3DSurface9_Release(s[0]);
out:
    IVMRSurfaceAllocatorNotify9_Release(an);
    IBaseFilter_Release(f);
    if (dev) IDirect3DDevice9_Release(dev);
    if (win) DestroyWindow(win);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_mt();
    printf("-- %s\n", "test_receive_codes");
    test_receive_codes(&CLSID_VideoRenderer, E_FAIL, E_FAIL);
    test_receive_codes(&CLSID_VideoMixingRenderer, VFW_E_WRONG_STATE, S_FALSE);
    test_receive_codes(&CLSID_VideoMixingRenderer9, VFW_E_WRONG_STATE, S_FALSE);
    printf("-- %s\n", "test_pause_from_running");
    test_pause_from_running();
    printf("-- %s\n", "test_window_close");
    test_window_close();
    printf("-- %s\n", "test_basic_video");
    test_basic_video(&CLSID_VideoRenderer, FALSE);
    test_basic_video(&CLSID_VideoMixingRenderer9, TRUE);
    printf("-- %s\n", "test_vmr9_image_after_stop");
    test_vmr9_image_after_stop();
    printf("-- %s\n", "test_vmr9_clipping_window");
    test_vmr9_clipping_window();
    printf("-- %s\n", "test_allocate_surface_helper");
    test_allocate_surface_helper();
    CoUninitialize();
    if (fails) { printf("wave_1083: %d failures\n", fails); return 1; }
    printf("WAVE_1083 OK\n");
    return 0;
}
