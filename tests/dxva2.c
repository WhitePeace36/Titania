/* dxva2.dll (src/dxva2.cpp): the Direct3D 9 device manager (tokens, handles, ResetDevice invalidation,
 * locking per handle, saved device state, GetVideoService), the video services on a stand-in IDirect3DDevice9 (surfaces,
 * no decoder or processor GUIDs) and the physical monitor API (one per HMONITOR, DDC/CI requests fail). */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <dxvahd.h>
#include <opmapi.h>
#include <physicalmonitorenumerationapi.h>
#include <lowlevelmonitorconfigurationapi.h>
#include <highlevelmonitorconfigurationapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define ERR_I2C 0xC0262582u
#define ERR_PHYS 0xC026258Cu
#define ERR_OPM_NOT_SUPPORTED ((HRESULT)0xC0262500u)
#define ERR_COPP_NOT_SUPPORTED ((HRESULT)0xC0262501u)
#define MF_E_NO_MORE_TYPES_ ((HRESULT)0xC00D36B9u)

/* ---- a stand-in IDirect3DDevice9(Ex): refcounted, creates refcounted surfaces, reports the primary monitor */
typedef struct { void **vtbl; LONG refs; } obj;
static void *dev_vtbl[119], *dev_noex_vtbl[119], *d3d_vtbl[17], *surf_vtbl[3], *sb_vtbl[6];
static LONG surfaces_alive, fail_after = -1, rt_calls, plain_calls, stretch_calls, blocks_alive, block_creates, block_applies;
static RECT last_stretch_src, last_stretch_dst;
static BOOL last_stretch_has_src, last_stretch_has_dst;
static HMONITOR primary;

static ULONG WINAPI o_addref(obj *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI s_release(obj *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) { InterlockedDecrement(&surfaces_alive); free(o); } return r; }
static ULONG WINAPI o_release(obj *o) { return InterlockedDecrement(&o->refs); }
static HRESULT WINAPI dev_qi(obj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9) || IsEqualGUID(iid, &IID_IDirect3DDevice9Ex)) {
        o_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI dev_noex_qi(obj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDirect3DDevice9)) { o_addref(o); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d3d_qi(obj *o, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { o_addref(o); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static obj d3d = { d3d_vtbl, 1 }, dev = { dev_vtbl, 1 }, dev_noex = { dev_noex_vtbl, 1 };
static HRESULT WINAPI dev_get_d3d(obj *o, obj **out) { o_addref(&d3d); *out = &d3d; return S_OK; }
static HRESULT WINAPI dev_params(obj *o, D3DDEVICE_CREATION_PARAMETERS *p) { memset(p, 0, sizeof(*p)); return S_OK; }
static HMONITOR WINAPI d3d_monitor(obj *o, UINT adapter) { return adapter ? NULL : primary; }
static HRESULT new_surface(obj **out)
{
    if (fail_after == 0) { *out = NULL; return E_OUTOFMEMORY; }
    if (fail_after > 0) fail_after--;
    obj *s = malloc(sizeof(*s));
    s->vtbl = surf_vtbl; s->refs = 1;
    InterlockedIncrement(&surfaces_alive);
    *out = s;
    return S_OK;
}
static HRESULT WINAPI dev_rt(obj *o, UINT w, UINT h, D3DFORMAT f, D3DMULTISAMPLE_TYPE m, DWORD q, BOOL l, obj **s, HANDLE *sh)
{ rt_calls++; return new_surface(s); }
static HRESULT WINAPI dev_stretch(obj *o, obj *src, const RECT *sr, obj *dst, const RECT *dr, D3DTEXTUREFILTERTYPE f)
{
    stretch_calls++;
    last_stretch_has_src = sr != NULL;
    if (sr) last_stretch_src = *sr;
    last_stretch_has_dst = dr != NULL;
    if (dr) last_stretch_dst = *dr;
    return (src && dst) ? S_OK : D3DERR_INVALIDCALL;
}
static HRESULT WINAPI dev_plain(obj *o, UINT w, UINT h, D3DFORMAT f, D3DPOOL p, obj **s, HANDLE *sh)
{ plain_calls++; return w && h ? new_surface(s) : D3DERR_INVALIDCALL; }

static ULONG WINAPI sb_release(obj *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) { InterlockedDecrement(&blocks_alive); free(o); } return r; }
static HRESULT WINAPI sb_apply(obj *o) { block_applies++; return S_OK; }
static HRESULT WINAPI dev_state_block(obj *o, D3DSTATEBLOCKTYPE t, obj **out)
{
    block_creates++;
    if (t != D3DSBT_ALL) { *out = NULL; return D3DERR_INVALIDCALL; }
    obj *b = malloc(sizeof(*b));
    b->vtbl = sb_vtbl; b->refs = 1;
    InterlockedIncrement(&blocks_alive);
    *out = b;
    return S_OK;
}

static void setup_device(void)
{
    dev_vtbl[0] = dev_qi; dev_vtbl[1] = o_addref; dev_vtbl[2] = o_release;
    dev_vtbl[6] = dev_get_d3d; dev_vtbl[9] = dev_params; dev_vtbl[28] = dev_rt; dev_vtbl[34] = dev_stretch; dev_vtbl[36] = dev_plain; dev_vtbl[59] = dev_state_block;
    memcpy(dev_noex_vtbl, dev_vtbl, sizeof(dev_vtbl));
    dev_noex_vtbl[0] = dev_noex_qi;
    sb_vtbl[0] = d3d_qi; sb_vtbl[1] = o_addref; sb_vtbl[2] = sb_release; sb_vtbl[5] = sb_apply;
    d3d_vtbl[0] = d3d_qi; d3d_vtbl[1] = o_addref; d3d_vtbl[2] = o_release; d3d_vtbl[15] = d3d_monitor;
    surf_vtbl[0] = dev_qi; surf_vtbl[1] = o_addref; surf_vtbl[2] = s_release;
}

static DWORD WINAPI lock_other(void *p)
{
    void **a = p;
    IDirect3DDevice9 *d = NULL;
    HRESULT hr = IDirect3DDeviceManager9_LockDevice((IDirect3DDeviceManager9 *)a[0], (HANDLE)a[1], &d, (BOOL)(INT_PTR)a[2]);
    if (d) IDirect3DDevice9_Release(d);
    return (DWORD)hr;
}
static HRESULT lock_on_thread(IDirect3DDeviceManager9 *m, HANDLE h, BOOL block, IDirect3DDeviceManager9 *unlock_m, HANDLE unlock_h)
{
    void *a[3] = { m, h, (void *)(INT_PTR)block };
    HANDLE t = CreateThread(NULL, 0, lock_other, a, 0, NULL);
    if (unlock_m) { Sleep(50); CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT); IDirect3DDeviceManager9_UnlockDevice(unlock_m, unlock_h, FALSE); }
    WaitForSingleObject(t, INFINITE);
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return (HRESULT)code;
}

static void test_device_manager(void)
{
    IDirect3DDeviceManager9 *m = NULL, *m2 = NULL;
    UINT token = 0, token2 = 0;
    HANDLE h = NULL, h2 = NULL;
    IDirect3DDevice9 *d = NULL;
    IDirectXVideoDecoderService *ds = NULL;

    CHECK(DXVA2CreateDirect3DDeviceManager9(NULL, &m) == E_POINTER);
    CHECK(DXVA2CreateDirect3DDeviceManager9(&token, NULL) == E_POINTER);
    CHECK(DXVA2CreateDirect3DDeviceManager9(&token, &m) == S_OK && m && token);
    CHECK(DXVA2CreateDirect3DDeviceManager9(&token2, &m2) == S_OK && token2 != token);
    IUnknown *u = NULL;
    CHECK(IDirect3DDeviceManager9_QueryInterface(m, &IID_IDirect3DDeviceManager9, (void **)&u) == S_OK && u == (IUnknown *)m);
    if (u) IUnknown_Release(u);
    CHECK(IDirect3DDeviceManager9_QueryInterface(m, &IID_IDirectXVideoDecoderService, (void **)&u) == E_NOINTERFACE && !u);

    /* no device yet: reported before the handle is looked at */
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h) == DXVA2_E_NOT_INITIALIZED && !h);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, NULL, &d, FALSE) == DXVA2_E_NOT_INITIALIZED && !d);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, (HANDLE)1, &d, TRUE) == DXVA2_E_NOT_INITIALIZED && !d);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, NULL) == E_POINTER);
    CHECK(IDirect3DDeviceManager9_ResetDevice(m, (IDirect3DDevice9 *)&dev, token + 1) == E_INVALIDARG);
    CHECK(IDirect3DDeviceManager9_ResetDevice(m, NULL, token) == E_INVALIDARG);
    CHECK(IDirect3DDeviceManager9_ResetDevice(m, (IDirect3DDevice9 *)&d3d, token) == E_INVALIDARG);   /* not a device */
    CHECK(IDirect3DDeviceManager9_ResetDevice(m, (IDirect3DDevice9 *)&dev, token) == S_OK);
    CHECK(IDirect3DDeviceManager9_ResetDevice(m2, (IDirect3DDevice9 *)&dev, token2) == S_OK);
    CHECK(dev.refs == 3);

    /* handles */
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h) == S_OK && h);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h2) == S_OK && h2 && h2 != h);
    CHECK(IDirect3DDeviceManager9_TestDevice(m, h) == S_OK);
    CHECK(IDirect3DDeviceManager9_TestDevice(m, NULL) == E_HANDLE);
    CHECK(IDirect3DDeviceManager9_TestDevice(m, (HANDLE)0x1234) == E_HANDLE);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h2) == S_OK);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h2) == E_HANDLE);
    CHECK(IDirect3DDeviceManager9_TestDevice(m, h2) == E_HANDLE);

    /* locking: one handle holds the lock; any other lock fails or waits, also on the same thread */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, NULL, FALSE) == E_POINTER);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, FALSE) == E_INVALIDARG);   /* not locked */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK && d == (IDirect3DDevice9 *)&dev);
    if (d) IDirect3DDevice9_Release(d);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h2) == S_OK);
    d = NULL;
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h2, &d, FALSE) == DXVA2_E_VIDEO_DEVICE_LOCKED && !d);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == DXVA2_E_VIDEO_DEVICE_LOCKED && !d);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h2, FALSE) == E_INVALIDARG);   /* h2 does not hold it */
    CHECK(lock_on_thread(m, h2, FALSE, NULL, NULL) == DXVA2_E_VIDEO_DEVICE_LOCKED);
    CHECK(lock_on_thread(m, h2, TRUE, m, h) == S_OK);   /* waits until this thread unlocks */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == DXVA2_E_VIDEO_DEVICE_LOCKED && !d);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h2, FALSE) == S_OK);   /* any thread may unlock */
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, (HANDLE)0x1234, FALSE) == E_INVALIDARG);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, NULL, FALSE) == E_INVALIDARG);

    /* UnlockDevice(save_state): the next lock of that handle applies the saved state */
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK);
    if (d) IDirect3DDevice9_Release(d);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, TRUE) == S_OK);
    CHECK(block_creates == 1 && blocks_alive == 1 && block_applies == 0);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h2, &d, FALSE) == S_OK);   /* another handle: not its state */
    if (d) IDirect3DDevice9_Release(d);
    CHECK(block_applies == 0 && blocks_alive == 1);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h2, FALSE) == S_OK);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK);
    if (d) IDirect3DDevice9_Release(d);
    CHECK(block_applies == 1 && blocks_alive == 0);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, FALSE) == S_OK);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == S_OK);   /* applied once only */
    if (d) IDirect3DDevice9_Release(d);
    CHECK(block_applies == 1);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, TRUE) == S_OK);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h, TRUE) == E_INVALIDARG && blocks_alive == 1);   /* not locked: nothing kept */
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h2) == S_OK);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h2) == S_OK);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h2, &d, FALSE) == S_OK);
    if (d) IDirect3DDevice9_Release(d);
    CHECK(IDirect3DDeviceManager9_UnlockDevice(m, h2, TRUE) == S_OK && blocks_alive == 2);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h2) == S_OK && blocks_alive == 1);   /* closing drops it */
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h2) == S_OK);

    /* GetVideoService */
    CHECK(IDirect3DDeviceManager9_GetVideoService(m, h, &IID_IDirectXVideoDecoderService, NULL) == E_POINTER);
    CHECK(IDirect3DDeviceManager9_GetVideoService(m, h, &IID_IDirect3DDevice9, (void **)&u) == E_NOINTERFACE && !u);
    CHECK(IDirect3DDeviceManager9_GetVideoService(m, (HANDLE)0x1234, &IID_IDirectXVideoDecoderService, (void **)&ds) == E_HANDLE);
    CHECK(IDirect3DDeviceManager9_GetVideoService(m, h, &IID_IDirectXVideoDecoderService, (void **)&ds) == S_OK && ds);
    if (ds) IDirectXVideoDecoderService_Release(ds);

    /* ResetDevice invalidates the handles, drops the locks and h's saved state */
    CHECK(blocks_alive == 1);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h2, &d, FALSE) == S_OK);
    if (d) IDirect3DDevice9_Release(d);
    CHECK(IDirect3DDeviceManager9_ResetDevice(m, (IDirect3DDevice9 *)&dev, token) == S_OK);
    CHECK(blocks_alive == 0);   /* states saved for the old device are dropped */
    CHECK(IDirect3DDeviceManager9_TestDevice(m, h) == DXVA2_E_NEW_VIDEO_DEVICE);
    CHECK(IDirect3DDeviceManager9_LockDevice(m, h, &d, FALSE) == DXVA2_E_NEW_VIDEO_DEVICE && !d);
    CHECK(IDirect3DDeviceManager9_GetVideoService(m, h, &IID_IDirectXVideoDecoderService, (void **)&ds) == DXVA2_E_NEW_VIDEO_DEVICE);
    CHECK(lock_on_thread(m, h2, FALSE, NULL, NULL) == DXVA2_E_NEW_VIDEO_DEVICE);   /* no stale lock blocks it */
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h) == S_OK);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h2) == S_OK);
    CHECK(IDirect3DDeviceManager9_OpenDeviceHandle(m, &h) == S_OK && IDirect3DDeviceManager9_TestDevice(m, h) == S_OK);
    CHECK(IDirect3DDeviceManager9_CloseDeviceHandle(m, h) == S_OK);

    CHECK(IDirect3DDeviceManager9_Release(m) == 0);
    CHECK(IDirect3DDeviceManager9_Release(m2) == 0);
    CHECK(dev.refs == 1);   /* the managers released the device */
}

static volatile LONG g_dxva2_veh_armed;
static volatile DWORD g_dxva2_veh_code;
static jmp_buf g_dxva2_veh_jb;
static LONG CALLBACK dxva2_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_dxva2_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_dxva2_veh_armed = 0;
    g_dxva2_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_dxva2_veh_jb, 1);
}

static void test_services(void)
{
    IDirectXVideoDecoderService *ds = NULL;
    IDirectXVideoProcessorService *ps = NULL;
    IDirectXVideoAccelerationService *as = NULL;
    IDirect3DSurface9 *s[4] = { 0 };
    UINT n = 99;
    GUID *g = (GUID *)1;
    D3DFORMAT *f = (D3DFORMAT *)1;

    /* Win11 26100 (sweep102 fuzz.s102_p1p2_remaining_tail.001): DXVA2CreateVideoService(NULL) raises STATUS_ACCESS_VIOLATION */
    {
        PVOID vh = AddVectoredExceptionHandler(1, dxva2_veh);
        g_dxva2_veh_code = 0;
        if (setjmp(g_dxva2_veh_jb) == 0) {
            g_dxva2_veh_armed = 1;
            DXVA2CreateVideoService(NULL, &IID_IDirectXVideoDecoderService, (void **)&ds);
            g_dxva2_veh_armed = 0;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        CHECK(g_dxva2_veh_code == EXCEPTION_ACCESS_VIOLATION && !ds);
    }
    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirect3DDevice9, (void **)&ds) == E_NOINTERFACE && !ds);
    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoDecoderService, NULL) == E_POINTER);
    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoDecoderService, (void **)&ds) == S_OK && ds);
    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoProcessorService, (void **)&ps) == S_OK && ps);
    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoAccelerationService, (void **)&as) == S_OK && as);
    if (!ds || !ps || !as) return;
    CHECK(dev.refs == 4);

    /* no hardware decoders or processors: players take their software path */
    CHECK(IDirectXVideoDecoderService_GetDecoderDeviceGuids(ds, &n, &g) == S_OK && n == 0 && !g);
    CHECK(IDirectXVideoDecoderService_GetDecoderDeviceGuids(ds, NULL, &g) == E_POINTER);
    n = 99;
    CHECK(IDirectXVideoDecoderService_GetDecoderRenderTargets(ds, &DXVA2_ModeH264_E, &n, &f) == E_INVALIDARG && n == 0 && !f);
    IDirectXVideoDecoder *dec = (IDirectXVideoDecoder *)1;
    DXVA2_VideoDesc desc = { 64, 48 };
    DXVA2_ConfigPictureDecode cfg = { 0 };
    CHECK(IDirectXVideoDecoderService_CreateVideoDecoder(ds, &DXVA2_ModeH264_E, &desc, &cfg, s, 1, &dec) == E_INVALIDARG && !dec);
    g = (GUID *)1;
    CHECK(IDirectXVideoProcessorService_GetVideoProcessorDeviceGuids(ps, &desc, &n, &g) == S_OK && n == 0 && !g);
    IDirectXVideoProcessor *proc = (IDirectXVideoProcessor *)1;
    CHECK(IDirectXVideoProcessorService_CreateVideoProcessor(ps, &DXVA2_VideoProcSoftwareDevice, &desc, D3DFMT_X8R8G8B8, 0, &proc) == E_INVALIDARG && !proc);
    CHECK(IDirectXVideoProcessorService_RegisterVideoProcessorSoftwareDevice(ps, NULL) == E_NOTIMPL);

    /* CreateSurface: backbuffers + 1 surfaces; Usage == 0 uses CreateOffscreenPlainSurface (Windows/Wine dxva2 parity) */
    CHECK(IDirectXVideoDecoderService_CreateSurface(ds, 64, 48, 2, (D3DFORMAT)MAKEFOURCC('N','V','1','2'), D3DPOOL_DEFAULT, 0,
                                                    DXVA2_VideoDecoderRenderTarget, s, NULL) == S_OK);
    CHECK(s[0] && s[1] && s[2] && !s[3] && surfaces_alive == 3 && plain_calls == 3 && rt_calls == 0);
    for (int i = 0; i < 3; i++) if (s[i]) { IDirect3DSurface9_Release(s[i]); s[i] = NULL; }
    CHECK(IDirectXVideoProcessorService_CreateSurface(ps, 64, 48, 0, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0,
                                                      DXVA2_VideoProcessorRenderTarget, s, NULL) == S_OK && s[0] && plain_calls == 4 && rt_calls == 0);
    if (s[0]) { IDirect3DSurface9_Release(s[0]); s[0] = NULL; }
    fail_after = 1;   /* the second surface fails: the first is released, none is returned */
    CHECK(IDirectXVideoAccelerationService_CreateSurface(as, 64, 48, 2, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0,
                                                         DXVA2_VideoSoftwareRenderTarget, s, NULL) == E_OUTOFMEMORY);
    fail_after = -1;
    CHECK(!s[0] && !s[1] && !s[2] && surfaces_alive == 0);
    CHECK(IDirectXVideoAccelerationService_CreateSurface(as, 0, 48, 0, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0,
                                                         DXVA2_VideoSoftwareRenderTarget, s, NULL) == D3DERR_INVALIDCALL && !s[0]);
    CHECK(IDirectXVideoAccelerationService_CreateSurface(as, 64, 48, 0, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, 7, s, NULL) == E_INVALIDARG);
    CHECK(IDirectXVideoAccelerationService_CreateSurface(as, 64, 48, 0, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0,
                                                         DXVA2_VideoSoftwareRenderTarget, NULL, NULL) == E_POINTER);
    CHECK(surfaces_alive == 0);

    IDirectXVideoDecoderService_Release(ds);
    IDirectXVideoProcessorService_Release(ps);
    IDirectXVideoAccelerationService_Release(as);
    CHECK(dev.refs == 1);
}

static void test_monitors(void)
{
    POINT pt = { 0, 0 };
    primary = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    DWORD n = 0, v1, v2, v3;
    PHYSICAL_MONITOR pm[2];

    CHECK(primary != NULL);
    CHECK(GetNumberOfPhysicalMonitorsFromHMONITOR(primary, &n) && n == 1);
    SetLastError(0);
    CHECK(!GetNumberOfPhysicalMonitorsFromHMONITOR((HMONITOR)0x7777, &n) && GetLastError() == ERROR_INVALID_MONITOR_HANDLE);
    CHECK(!GetNumberOfPhysicalMonitorsFromHMONITOR(primary, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GetPhysicalMonitorsFromHMONITOR(primary, 0, pm) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetPhysicalMonitorsFromHMONITOR(primary, 1, pm) && pm[0].hPhysicalMonitor && pm[0].szPhysicalMonitorDescription[0]);
    CHECK(GetPhysicalMonitorsFromHMONITOR(primary, 1, pm + 1) && pm[1].hPhysicalMonitor != pm[0].hPhysicalMonitor);

    /* DDC/CI: the monitor does not answer; a destroyed handle is invalid */
    SetLastError(0);
    CHECK(!GetMonitorBrightness(pm[0].hPhysicalMonitor, &v1, &v2, &v3) && GetLastError() == ERR_I2C);
    CHECK(!SetMonitorBrightness(pm[0].hPhysicalMonitor, 50) && GetLastError() == ERR_I2C);
    CHECK(!GetMonitorCapabilities(pm[0].hPhysicalMonitor, &v1, &v2) && GetLastError() == ERR_I2C);
    CHECK(!GetVCPFeatureAndVCPFeatureReply(pm[0].hPhysicalMonitor, 0x10, NULL, &v1, &v2) && GetLastError() == ERR_I2C);
    CHECK(!SetVCPFeature(pm[0].hPhysicalMonitor, 0x10, 50) && GetLastError() == ERR_I2C);
    CHECK(DestroyPhysicalMonitor(pm[0].hPhysicalMonitor));
    CHECK(!DestroyPhysicalMonitor(pm[0].hPhysicalMonitor) && GetLastError() == ERR_PHYS);
    CHECK(!GetMonitorContrast(pm[0].hPhysicalMonitor, &v1, &v2, &v3) && GetLastError() == ERR_PHYS);
    CHECK(DestroyPhysicalMonitors(1, pm + 1));
    CHECK(!DestroyPhysicalMonitors(0, pm) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* through the device's adapter */
    CHECK(GetNumberOfPhysicalMonitorsFromIDirect3DDevice9((IDirect3DDevice9 *)&dev, &n) == S_OK && n == 1);
    CHECK(GetNumberOfPhysicalMonitorsFromIDirect3DDevice9(NULL, &n) == E_POINTER);
    CHECK(GetPhysicalMonitorsFromIDirect3DDevice9((IDirect3DDevice9 *)&dev, 1, pm) == S_OK && pm[0].hPhysicalMonitor);
    CHECK(GetPhysicalMonitorsFromIDirect3DDevice9((IDirect3DDevice9 *)&dev, 2, pm + 1) == E_INVALIDARG);
    CHECK(DestroyPhysicalMonitor(pm[0].hPhysicalMonitor));
}

/* ---- IDirectXVideoMemoryConfiguration on ProcessorService */
static void test_memory_config(void)
{
    IDirectXVideoProcessorService *ps = NULL;
    IDirectXVideoMemoryConfiguration *mc = NULL, *mc2 = NULL;
    IUnknown *u1 = NULL, *u2 = NULL;
    DXVA2_SurfaceType st = 99;

    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoMemoryConfiguration, (void **)&mc) == S_OK && mc);
    if (mc) {
        CHECK(IDirectXVideoMemoryConfiguration_GetAvailableSurfaceTypeByIndex(mc, 0, NULL) == E_POINTER);
        CHECK(IDirectXVideoMemoryConfiguration_GetAvailableSurfaceTypeByIndex(mc, 0, &st) == S_OK && st == DXVA2_SurfaceType_ProcessorRenderTarget);
        CHECK(IDirectXVideoMemoryConfiguration_GetAvailableSurfaceTypeByIndex(mc, 1, &st) == S_OK && st == DXVA2_SurfaceType_D3DRenderTargetTexture);
        CHECK(IDirectXVideoMemoryConfiguration_GetAvailableSurfaceTypeByIndex(mc, 2, &st) == MF_E_NO_MORE_TYPES_);
        CHECK(IDirectXVideoMemoryConfiguration_SetSurfaceType(mc, DXVA2_SurfaceType_D3DRenderTargetTexture) == S_OK);
        CHECK(IDirectXVideoMemoryConfiguration_SetSurfaceType(mc, (DXVA2_SurfaceType)9) == E_INVALIDARG);
        IDirectXVideoMemoryConfiguration_Release(mc);
    }

    CHECK(DXVA2CreateVideoService((IDirect3DDevice9 *)&dev, &IID_IDirectXVideoProcessorService, (void **)&ps) == S_OK && ps);
    if (ps) {
        CHECK(IDirectXVideoProcessorService_QueryInterface(ps, &IID_IDirectXVideoMemoryConfiguration, (void **)&mc2) == S_OK && mc2);
        CHECK(IDirectXVideoProcessorService_QueryInterface(ps, &IID_IUnknown, (void **)&u1) == S_OK);
        CHECK(IDirectXVideoMemoryConfiguration_QueryInterface(mc2, &IID_IUnknown, (void **)&u2) == S_OK && u1 == u2);
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
        if (mc2) IDirectXVideoMemoryConfiguration_Release(mc2);
        IDirectXVideoProcessorService_Release(ps);
    }
    CHECK(dev.refs == 1);
}

/* ---- DXVA-HD software plugin callback test fixture */
static int sw_dev_created, sw_dev_destroyed, sw_vp_created, sw_vp_destroyed, sw_blt_calls, sw_set_blt_calls, sw_set_stream_calls;
static HRESULT sw_set_blt_hr = S_OK, sw_set_stream_hr = S_OK;
static const GUID TEST_SW_VP_GUID = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

static HRESULT CALLBACK sw_create_dev(IDirect3DDevice9Ex *d, HANDLE *h) { sw_dev_created++; *h = (HANDLE)0x101; return S_OK; }
static HRESULT CALLBACK sw_destroy_dev(HANDLE h) { CHECK(h == (HANDLE)0x101); sw_dev_destroyed++; return S_OK; }
static HRESULT CALLBACK sw_get_dev_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, DXVAHD_VPDEVCAPS *c)
{
    memset(c, 0, sizeof *c);
    c->DeviceType = DXVAHD_DEVICE_TYPE_OTHER;
    c->OutputFormatCount = 1; c->InputFormatCount = 1; c->VideoProcessorCount = 1;
    c->MaxInputStreams = 2; c->MaxStreamStates = 2;
    return S_OK;
}
static HRESULT CALLBACK sw_get_out_fmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f)
{ if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK sw_get_in_fmts(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, D3DFORMAT *f)
{ if (n != 1) return E_INVALIDARG; f[0] = D3DFMT_A8R8G8B8; return S_OK; }
static HRESULT CALLBACK sw_get_vp_caps(HANDLE h, const DXVAHD_CONTENT_DESC *d, DXVAHD_DEVICE_USAGE u, UINT n, DXVAHD_VPCAPS *c)
{ if (n != 1) return E_INVALIDARG; memset(c, 0, sizeof *c); c[0].VPGuid = TEST_SW_VP_GUID; return S_OK; }
static HRESULT CALLBACK sw_get_rates(HANDLE h, const GUID *g, UINT n, DXVAHD_CUSTOM_RATE_DATA *r) { return E_INVALIDARG; }
static HRESULT CALLBACK sw_get_filter(HANDLE h, DXVAHD_FILTER f, DXVAHD_FILTER_RANGE_DATA *r) { return E_INVALIDARG; }
static HRESULT CALLBACK sw_create_vp(HANDLE h, const GUID *g, HANDLE *vp)
{ if (!IsEqualGUID(g, &TEST_SW_VP_GUID)) return E_INVALIDARG; sw_vp_created++; *vp = (HANDLE)0x202; return S_OK; }
static HRESULT CALLBACK sw_destroy_vp(HANDLE vp) { CHECK(vp == (HANDLE)0x202); sw_vp_destroyed++; return S_OK; }
static HRESULT CALLBACK sw_set_blt(HANDLE vp, DXVAHD_BLT_STATE s, UINT sz, const void *d) { sw_set_blt_calls++; return sw_set_blt_hr; }
static HRESULT CALLBACK sw_set_stream(HANDLE vp, UINT n, DXVAHD_STREAM_STATE s, UINT sz, const void *d) { sw_set_stream_calls++; return sw_set_stream_hr; }
static HRESULT CALLBACK sw_blt(HANDLE vp, IDirect3DSurface9 *out, UINT frame, UINT count, const DXVAHD_STREAM_DATA *s)
{ CHECK(vp == (HANDLE)0x202); sw_blt_calls++; return S_OK; }
static HRESULT CALLBACK sw_plugin_ok(UINT size, void *p)
{
    if (size < sizeof(DXVAHDSW_CALLBACKS)) return E_INVALIDARG;
    DXVAHDSW_CALLBACKS *c = (DXVAHDSW_CALLBACKS *)p;
    memset(c, 0, sizeof *c);
    c->CreateDevice = sw_create_dev;
    c->DestroyDevice = sw_destroy_dev;
    c->GetVideoProcessorDeviceCaps = sw_get_dev_caps;
    c->GetVideoProcessorOutputFormats = sw_get_out_fmts;
    c->GetVideoProcessorInputFormats = sw_get_in_fmts;
    c->GetVideoProcessorCaps = sw_get_vp_caps;
    c->GetVideoProcessorCustomRates = sw_get_rates;
    c->GetVideoProcessorFilterRange = sw_get_filter;
    c->CreateVideoProcessor = sw_create_vp;
    c->DestroyVideoProcessor = sw_destroy_vp;
    c->SetVideoProcessBltState = sw_set_blt;
    c->SetVideoProcessStreamState = sw_set_stream;
    c->VideoProcessBltHD = sw_blt;
    return S_OK;
}
static HRESULT CALLBACK sw_plugin_incomplete(UINT size, void *p) { memset(p, 0, size); return S_OK; }

static void test_dxvahd(void)
{
    typedef HRESULT (WINAPI *create_t)(IDirect3DDevice9Ex *, const DXVAHD_CONTENT_DESC *, DXVAHD_DEVICE_USAGE, PDXVAHDSW_Plugin, IDXVAHD_Device **);
    HMODULE mod = GetModuleHandleA("dxva2.dll");
    create_t pCreate = (create_t)(void *)GetProcAddress(mod, "DXVAHD_CreateDevice");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    DXVAHD_CONTENT_DESC desc = {
        DXVAHD_FRAME_FORMAT_PROGRESSIVE, { 60, 1 }, 640, 480, { 60, 1 }, 640, 480
    };
    IDXVAHD_Device *hd = (IDXVAHD_Device *)1;

    /* validation */
    CHECK(pCreate(NULL, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, &hd) == E_POINTER && !hd);
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, NULL, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, &hd) == E_POINTER && !hd);
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, NULL) == E_POINTER);
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, (DXVAHD_DEVICE_USAGE)3, NULL, &hd) == E_INVALIDARG && !hd);
    DXVAHD_CONTENT_DESC bad_desc = desc;
    bad_desc.InputFrameFormat = (DXVAHD_FRAME_FORMAT)9;
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &bad_desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, &hd) == E_INVALIDARG && !hd);
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev_noex, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, NULL, &hd) == E_NOINTERFACE && !hd);
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, sw_plugin_incomplete, &hd) == E_INVALIDARG && !hd);
    CHECK(dev.refs == 1 && dev_noex.refs == 1);

    /* built-in DXVA-HD device */
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_OPTIMAL_QUALITY, NULL, &hd) == S_OK && hd);
    if (!hd) return;
    CHECK(dev.refs == 2);
    IUnknown *u = NULL;
    CHECK(IDXVAHD_Device_QueryInterface(hd, &IID_IDXVAHD_Device, (void **)&u) == S_OK && u == (IUnknown *)hd);
    if (u) IUnknown_Release(u);
    CHECK(IDXVAHD_Device_QueryInterface(hd, &IID_IDirect3DDevice9, (void **)&u) == E_NOINTERFACE && !u);

    DXVAHD_VPDEVCAPS caps;
    CHECK(IDXVAHD_Device_GetVideoProcessorDeviceCaps(hd, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_GetVideoProcessorDeviceCaps(hd, &caps) == S_OK);
    CHECK(caps.DeviceType == DXVAHD_DEVICE_TYPE_SOFTWARE);
    CHECK(caps.OutputFormatCount == 2 && caps.InputFormatCount == 5 && caps.VideoProcessorCount == 1);
    CHECK(caps.MaxInputStreams >= 1 && caps.MaxStreamStates >= 1);

    D3DFORMAT out_fmts[2] = { 0 }, in_fmts[5] = { 0 };
    CHECK(IDXVAHD_Device_GetVideoProcessorOutputFormats(hd, 2, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_GetVideoProcessorOutputFormats(hd, 1, out_fmts) == E_INVALIDARG);
    CHECK(IDXVAHD_Device_GetVideoProcessorOutputFormats(hd, 2, out_fmts) == S_OK && out_fmts[0] == D3DFMT_X8R8G8B8);
    CHECK(IDXVAHD_Device_GetVideoProcessorInputFormats(hd, 5, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_GetVideoProcessorInputFormats(hd, 3, in_fmts) == E_INVALIDARG);
    CHECK(IDXVAHD_Device_GetVideoProcessorInputFormats(hd, 5, in_fmts) == S_OK && in_fmts[2] == (D3DFORMAT)MAKEFOURCC('N','V','1','2'));

    DXVAHD_VPCAPS vpcaps;
    CHECK(IDXVAHD_Device_GetVideoProcessorCaps(hd, 1, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_GetVideoProcessorCaps(hd, 2, &vpcaps) == E_INVALIDARG);
    CHECK(IDXVAHD_Device_GetVideoProcessorCaps(hd, 1, &vpcaps) == S_OK);
    CHECK(IsEqualGUID(&vpcaps.VPGuid, &DXVA2_VideoProcSoftwareDevice));

    DXVAHD_CUSTOM_RATE_DATA rate;
    CHECK(IDXVAHD_Device_GetVideoProcessorCustomRates(hd, &vpcaps.VPGuid, 1, &rate) == E_INVALIDARG);

    DXVAHD_FILTER_RANGE_DATA fr;
    CHECK(IDXVAHD_Device_GetVideoProcessorFilterRange(hd, DXVAHD_FILTER_BRIGHTNESS, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_GetVideoProcessorFilterRange(hd, DXVAHD_FILTER_BRIGHTNESS, &fr) == S_OK && fr.Minimum == -100 && fr.Maximum == 100 && fr.Default == 0);
    CHECK(IDXVAHD_Device_GetVideoProcessorFilterRange(hd, DXVAHD_FILTER_CONTRAST, &fr) == S_OK && fr.Default == 100);
    CHECK(IDXVAHD_Device_GetVideoProcessorFilterRange(hd, DXVAHD_FILTER_NOISE_REDUCTION, &fr) == E_INVALIDARG);

    /* CreateVideoSurface */
    IDirect3DSurface9 *in_surf[2] = { 0 }, *out_surf = NULL;
    rt_calls = plain_calls = 0;
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, DXVAHD_SURFACE_TYPE_VIDEO_INPUT, 2, NULL, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, DXVAHD_SURFACE_TYPE_VIDEO_INPUT, 0, in_surf, NULL) == E_INVALIDARG);
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 0, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, DXVAHD_SURFACE_TYPE_VIDEO_INPUT, 1, in_surf, NULL) == E_INVALIDARG);
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, (DXVAHD_SURFACE_TYPE)9, 1, in_surf, NULL) == E_INVALIDARG);
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, DXVAHD_SURFACE_TYPE_VIDEO_INPUT, 2, in_surf, NULL) == S_OK);
    CHECK(in_surf[0] && in_surf[1] && plain_calls == 2 && rt_calls == 0);
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, DXVAHD_SURFACE_TYPE_VIDEO_OUTPUT, 1, &out_surf, NULL) == S_OK);
    CHECK(out_surf && rt_calls == 1);
    fail_after = 1;
    IDirect3DSurface9 *fail_surf[2] = { (IDirect3DSurface9 *)1, (IDirect3DSurface9 *)1 };
    CHECK(IDXVAHD_Device_CreateVideoSurface(hd, 64, 48, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0, DXVAHD_SURFACE_TYPE_VIDEO_INPUT, 2, fail_surf, NULL) == E_OUTOFMEMORY);
    fail_after = -1;
    CHECK(!fail_surf[0] && !fail_surf[1] && surfaces_alive == 3);

    /* VideoProcessor */
    IDXVAHD_VideoProcessor *vp = (IDXVAHD_VideoProcessor *)1;
    CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, NULL, &vp) == E_POINTER && !vp);
    CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &vpcaps.VPGuid, NULL) == E_POINTER);
    CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &TEST_SW_VP_GUID, &vp) == E_INVALIDARG && !vp);
    CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &vpcaps.VPGuid, &vp) == S_OK && vp);
    if (vp) {
        DXVAHD_BLT_STATE_TARGET_RECT_DATA tr = { TRUE, { 10, 20, 310, 220 } }, tr_out = { 0 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(tr) - 1, &tr) == E_INVALIDARG);
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(tr), NULL) == E_POINTER);
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(tr), &tr) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(tr_out), &tr_out) == S_OK);
        CHECK(tr_out.Enable && tr_out.TargetRect.left == 10 && tr_out.TargetRect.bottom == 220);

        DXVAHD_BLT_STATE_BACKGROUND_COLOR_DATA bg = { FALSE, { { 0.25f, 0.5f, 0.75f, 1.0f } } }, bg_out = { 0 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_BACKGROUND_COLOR, sizeof(bg), &bg) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessBltState(vp, DXVAHD_BLT_STATE_BACKGROUND_COLOR, sizeof(bg_out), &bg_out) == S_OK && bg_out.BackgroundColor.RGB.G == 0.5f);

        DXVAHD_BLT_STATE_ALPHA_FILL_DATA af = { DXVAHD_ALPHA_FILL_MODE_BACKGROUND, 0 }, af_out = { 0 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_ALPHA_FILL, sizeof(af), &af) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessBltState(vp, DXVAHD_BLT_STATE_ALPHA_FILL, sizeof(af_out), &af_out) == S_OK && af_out.Mode == DXVAHD_ALPHA_FILL_MODE_BACKGROUND);
        af.Mode = (DXVAHD_ALPHA_FILL_MODE)9;
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_ALPHA_FILL, sizeof(af), &af) == E_INVALIDARG);

        /* stream state round-trip */
        DXVAHD_STREAM_STATE_SOURCE_RECT_DATA sr = { TRUE, { 4, 8, 60, 40 } }, sr_out = { 0 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 99, DXVAHD_STREAM_STATE_SOURCE_RECT, sizeof(sr), &sr) == E_INVALIDARG);
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_SOURCE_RECT, sizeof(sr), &sr) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_SOURCE_RECT, sizeof(sr_out), &sr_out) == S_OK && sr_out.SourceRect.right == 60);

        DXVAHD_STREAM_STATE_ALPHA_DATA al = { TRUE, 0.5f }, al_out = { 0 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_ALPHA, sizeof(al), &al) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_ALPHA, sizeof(al_out), &al_out) == S_OK && al_out.Alpha == 0.5f);
        al.Alpha = 1.5f;
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_ALPHA, sizeof(al), &al) == E_INVALIDARG);
        {
            volatile float zero = 0.0f;
            al.Alpha = zero / zero;   /* NaN must be rejected */
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_ALPHA, sizeof(al), &al) == E_INVALIDARG);
        }

        D3DCOLOR pal_in[2] = { 0x11223344, 0x55667788 }, pal_read[2] = { 0 };
        DXVAHD_STREAM_STATE_PALETTE_DATA pal = { 2, pal_in }, pal_out = { 2, pal_read };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(pal), &pal) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(pal_out), &pal_out) == S_OK);
        CHECK(pal_out.Count == 2 && pal_read[0] == 0x11223344 && pal_read[1] == 0x55667788);
        /* empty palette with NULL pEntries clears cleanly without nullptr+0 UB */
        pal.Count = 0; pal.pEntries = NULL;
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(pal), &pal) == S_OK);
        pal_out.Count = 2; pal_out.pEntries = pal_read;
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_PALETTE, sizeof(pal_out), &pal_out) == S_OK && pal_out.Count == 0);

        DXVAHD_STREAM_STATE_FILTER_DATA flt = { TRUE, 25 }, flt_out = { 0 };
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_FILTER_BRIGHTNESS, sizeof(flt), &flt) == S_OK);
        CHECK(IDXVAHD_VideoProcessor_GetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_FILTER_BRIGHTNESS, sizeof(flt_out), &flt_out) == S_OK && flt_out.Level == 25);
        flt.Level = 500;
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_FILTER_BRIGHTNESS, sizeof(flt), &flt) == E_INVALIDARG);
        CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_FILTER_NOISE_REDUCTION, sizeof(flt), &flt) == E_INVALIDARG);

        /* VideoProcessBltHD */
        DXVAHD_STREAM_DATA sd = { 0 };
        sd.Enable = TRUE; sd.pInputSurface = in_surf[0];
        CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, NULL, 0, 1, &sd) == E_POINTER);
        CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, out_surf, 0, 1, NULL) == E_POINTER);
        CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, out_surf, 0, 0, &sd) == E_INVALIDARG);
        sd.pInputSurface = NULL;
        CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, out_surf, 0, 1, &sd) == E_INVALIDARG);
        sd.pInputSurface = in_surf[0];
        stretch_calls = 0;
        CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, out_surf, 0, 1, &sd) == S_OK);
        CHECK(stretch_calls == 1 && last_stretch_has_src && last_stretch_src.left == 4 && last_stretch_has_dst && last_stretch_dst.left == 10);

        IDXVAHD_VideoProcessor_Release(vp);
    }

    IDirect3DSurface9_Release(in_surf[0]);
    IDirect3DSurface9_Release(in_surf[1]);
    IDirect3DSurface9_Release(out_surf);
    CHECK(surfaces_alive == 0);
    IDXVAHD_Device_Release(hd);
    CHECK(dev.refs == 1);

    /* software plugin path: validation must happen BEFORE plugin invocation and cache stays consistent on plugin error */
    sw_dev_created = sw_dev_destroyed = sw_vp_created = sw_vp_destroyed = sw_blt_calls = sw_set_blt_calls = sw_set_stream_calls = 0;
    sw_set_blt_hr = sw_set_stream_hr = S_OK;
    CHECK(pCreate((IDirect3DDevice9Ex *)&dev, &desc, DXVAHD_DEVICE_USAGE_PLAYBACK_NORMAL, sw_plugin_ok, &hd) == S_OK && hd);
    if (hd) {
        CHECK(sw_dev_created == 1);
        CHECK(IDXVAHD_Device_GetVideoProcessorDeviceCaps(hd, &caps) == S_OK && caps.DeviceType == DXVAHD_DEVICE_TYPE_OTHER);
        CHECK(IDXVAHD_Device_CreateVideoProcessor(hd, &TEST_SW_VP_GUID, &vp) == S_OK && vp && sw_vp_created == 1);
        if (vp) {
            DXVAHD_BLT_STATE_ALPHA_FILL_DATA bad_af = { (DXVAHD_ALPHA_FILL_MODE)9, 0 };
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_ALPHA_FILL, sizeof(bad_af), &bad_af) == E_INVALIDARG);
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, 1, &bad_af) == E_INVALIDARG);
            CHECK(sw_set_blt_calls == 0);   /* invalid inputs never reach plugin */

            DXVAHD_STREAM_STATE_ALPHA_DATA bad_al = { TRUE, 2.0f };
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessStreamState(vp, 0, DXVAHD_STREAM_STATE_ALPHA, sizeof(bad_al), &bad_al) == E_INVALIDARG);
            CHECK(sw_set_stream_calls == 0);

            /* Plugin failure must not mutate cached state */
            sw_set_blt_hr = E_FAIL;
            DXVAHD_BLT_STATE_TARGET_RECT_DATA tr = { TRUE, { 1, 2, 3, 4 } }, tr_out = { 0 };
            CHECK(IDXVAHD_VideoProcessor_SetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(tr), &tr) == E_FAIL);
            CHECK(sw_set_blt_calls == 1);
            CHECK(IDXVAHD_VideoProcessor_GetVideoProcessBltState(vp, DXVAHD_BLT_STATE_TARGET_RECT, sizeof(tr_out), &tr_out) == S_OK && !tr_out.Enable);
            sw_set_blt_hr = S_OK;

            DXVAHD_STREAM_DATA sd = { 0 };
            sd.Enable = FALSE;
            CHECK(IDXVAHD_VideoProcessor_VideoProcessBltHD(vp, (IDirect3DSurface9 *)&dev, 0, 1, &sd) == S_OK && sw_blt_calls == 1);
            IDXVAHD_VideoProcessor_Release(vp);
            CHECK(sw_vp_destroyed == 1);
        }
        IDXVAHD_Device_Release(hd);
        CHECK(sw_dev_destroyed == 1);
    }
    CHECK(dev.refs == 1);
}

static BOOL pe_eat_has(HMODULE mod, const char *target)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress || !dir->Size) return FALSE;
    const IMAGE_EXPORT_DIRECTORY *exp = (const IMAGE_EXPORT_DIRECTORY *)(base + dir->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + exp->AddressOfNames);
    for (DWORD i = 0; i < exp->NumberOfNames; i++)
        if (!strcmp((const char *)(base + names[i]), target)) return TRUE;
    return FALSE;
}

static void test_opm(void)
{
    typedef HRESULT (WINAPI *opm_mon_t)(HMONITOR, OPM_VIDEO_OUTPUT_SEMANTICS, ULONG *, IOPMVideoOutput ***);
    typedef HRESULT (WINAPI *opm_dev_t)(IDirect3DDevice9 *, OPM_VIDEO_OUTPUT_SEMANTICS, ULONG *, IOPMVideoOutput ***);
    HMODULE mod = GetModuleHandleA("dxva2.dll");
    /* H1 regression: all 3 new dxva2 exports must appear in dxva2.dll's PE export directory */
    CHECK(pe_eat_has(mod, "DXVAHD_CreateDevice"));
    CHECK(pe_eat_has(mod, "OPMGetVideoOutputsFromHMONITOR"));
    CHECK(pe_eat_has(mod, "OPMGetVideoOutputsFromIDirect3DDevice9Object"));
    opm_mon_t pMon = (opm_mon_t)(void *)GetProcAddress(mod, "OPMGetVideoOutputsFromHMONITOR");
    opm_dev_t pDev = (opm_dev_t)(void *)GetProcAddress(mod, "OPMGetVideoOutputsFromIDirect3DDevice9Object");
    CHECK(pMon && pDev);
    if (!pMon || !pDev) return;

    ULONG n = 99;
    IOPMVideoOutput **arr = (IOPMVideoOutput **)1;
    CHECK(pMon(primary, OPM_VOS_OPM_SEMANTICS, NULL, &arr) == E_POINTER && arr == NULL);
    arr = (IOPMVideoOutput **)1;
    CHECK(pMon(primary, OPM_VOS_OPM_SEMANTICS, &n, NULL) == E_POINTER && n == 0);
    n = 99; arr = (IOPMVideoOutput **)1;
    CHECK(pMon(primary, (OPM_VIDEO_OUTPUT_SEMANTICS)9, &n, &arr) == E_INVALIDARG && n == 0 && arr == NULL);
    CHECK(pMon(NULL, OPM_VOS_OPM_SEMANTICS, &n, &arr) == E_INVALIDARG);
    CHECK(pMon((HMONITOR)0x7777, OPM_VOS_OPM_SEMANTICS, &n, &arr) == E_INVALIDARG);
    n = 99; arr = (IOPMVideoOutput **)1;
    CHECK(pMon(primary, OPM_VOS_OPM_SEMANTICS, &n, &arr) == ERR_OPM_NOT_SUPPORTED && n == 0 && arr == NULL);
    CHECK(pMon(primary, (OPM_VIDEO_OUTPUT_SEMANTICS)2, &n, &arr) == ERR_OPM_NOT_SUPPORTED && n == 0 && arr == NULL);
    CHECK(pMon(primary, OPM_VOS_COPP_SEMANTICS, &n, &arr) == ERR_COPP_NOT_SUPPORTED && n == 0 && arr == NULL);

    n = 99; arr = (IOPMVideoOutput **)1;
    CHECK(pDev(NULL, OPM_VOS_OPM_SEMANTICS, &n, &arr) == E_POINTER && n == 0 && arr == NULL);
    CHECK(pDev((IDirect3DDevice9 *)&dev, OPM_VOS_OPM_SEMANTICS, NULL, &arr) == E_POINTER);
    CHECK(pDev((IDirect3DDevice9 *)&dev, OPM_VOS_OPM_SEMANTICS, &n, NULL) == E_POINTER);
    CHECK(pDev((IDirect3DDevice9 *)&dev, (OPM_VIDEO_OUTPUT_SEMANTICS)9, &n, &arr) == E_INVALIDARG);
    /* M1 regression: non-D3D9 object must fail QI cleanly with E_NOINTERFACE */
    CHECK(pDev((IDirect3DDevice9 *)&d3d, OPM_VOS_OPM_SEMANTICS, &n, &arr) == E_NOINTERFACE && d3d.refs == 1);
    n = 99; arr = (IOPMVideoOutput **)1;
    CHECK(pDev((IDirect3DDevice9 *)&dev, OPM_VOS_OPM_SEMANTICS, &n, &arr) == ERR_OPM_NOT_SUPPORTED && n == 0 && arr == NULL);
    CHECK(pDev((IDirect3DDevice9 *)&dev, OPM_VOS_COPP_SEMANTICS, &n, &arr) == ERR_COPP_NOT_SUPPORTED && n == 0 && arr == NULL);
    CHECK(dev.refs == 1);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setup_device();
    test_monitors();
    test_device_manager();
    test_services();
    test_memory_config();
    test_dxvahd();
    test_opm();
    if (fails) { printf("DXVA2 FAILED (%d)\n", fails); return 1; }
    printf("DXVA2 OK\n");
    return 0;
}
