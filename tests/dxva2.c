/* dxva2.dll (src/dxva2.cpp): the Direct3D 9 device manager (tokens, handles, ResetDevice invalidation,
 * locking per handle, saved device state, GetVideoService), the video services on a stand-in IDirect3DDevice9 (surfaces,
 * no decoder or processor GUIDs) and the physical monitor API (one per HMONITOR, DDC/CI requests fail). */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <physicalmonitorenumerationapi.h>
#include <lowlevelmonitorconfigurationapi.h>
#include <highlevelmonitorconfigurationapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define ERR_I2C 0xC0262582u
#define ERR_PHYS 0xC026258Bu

/* ---- a stand-in IDirect3DDevice9: refcounted, creates refcounted surfaces, reports the primary monitor */
typedef struct { void **vtbl; LONG refs; } obj;
static void *dev_vtbl[119], *d3d_vtbl[17], *surf_vtbl[3], *sb_vtbl[6];
static LONG surfaces_alive, fail_after = -1, rt_calls, plain_calls, blocks_alive, block_creates, block_applies;
static HMONITOR primary;

static ULONG WINAPI o_addref(obj *o) { return InterlockedIncrement(&o->refs); }
static ULONG WINAPI s_release(obj *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) { InterlockedDecrement(&surfaces_alive); free(o); } return r; }
static ULONG WINAPI o_release(obj *o) { return InterlockedDecrement(&o->refs); }
static HRESULT WINAPI dev_qi(obj *o, REFIID iid, void **out)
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
static obj d3d = { d3d_vtbl, 1 }, dev = { dev_vtbl, 1 };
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
    dev_vtbl[6] = dev_get_d3d; dev_vtbl[9] = dev_params; dev_vtbl[28] = dev_rt; dev_vtbl[36] = dev_plain; dev_vtbl[59] = dev_state_block;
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

static void test_services(void)
{
    IDirectXVideoDecoderService *ds = NULL;
    IDirectXVideoProcessorService *ps = NULL;
    IDirectXVideoAccelerationService *as = NULL;
    IDirect3DSurface9 *s[4] = { 0 };
    UINT n = 99;
    GUID *g = (GUID *)1;
    D3DFORMAT *f = (D3DFORMAT *)1;

    CHECK(DXVA2CreateVideoService(NULL, &IID_IDirectXVideoDecoderService, (void **)&ds) == E_INVALIDARG && !ds);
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

    /* CreateSurface: backbuffers + 1 surfaces, render targets for a processor's output */
    CHECK(IDirectXVideoDecoderService_CreateSurface(ds, 64, 48, 2, (D3DFORMAT)MAKEFOURCC('N','V','1','2'), D3DPOOL_DEFAULT, 0,
                                                    DXVA2_VideoDecoderRenderTarget, s, NULL) == S_OK);
    CHECK(s[0] && s[1] && s[2] && !s[3] && surfaces_alive == 3 && plain_calls == 3 && rt_calls == 0);
    for (int i = 0; i < 3; i++) if (s[i]) { IDirect3DSurface9_Release(s[i]); s[i] = NULL; }
    CHECK(IDirectXVideoProcessorService_CreateSurface(ps, 64, 48, 0, D3DFMT_X8R8G8B8, D3DPOOL_DEFAULT, 0,
                                                      DXVA2_VideoProcessorRenderTarget, s, NULL) == S_OK && s[0] && rt_calls == 1);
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
    CHECK(!GetNumberOfPhysicalMonitorsFromHMONITOR((HMONITOR)0x7777, &n) && GetLastError() == ERROR_INVALID_HANDLE);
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

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setup_device();
    test_monitors();
    test_device_manager();
    test_services();
    if (fails) { printf("DXVA2 FAILED (%d)\n", fails); return 1; }
    printf("DXVA2 OK\n");
    return 0;
}
