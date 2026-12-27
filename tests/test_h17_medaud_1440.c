/*
 * Hunt-17 Gaming DX11 Video Cutscenes & Audio/Media P1 regression tests:
 *   H17C-1  [P1]: Transform::wrap_d3d11_sample LockDevice (with MF_E_DXGI_NEW_VIDEO_DEVICE retry)
 *                 + tt_d3d::protect() around GetVideoService/UpdateSubresource + SEH unwind
 *   H17C-9  [P2]: mftransform lock_2d_buf & ProcessOutput AppCall + tt_probe_com_iface + SEH unwind
 *   H17C-2  [P1]: GenericSourceReader NV12/YUY2 D3D11 format, ProcessOutput failure propagation,
 *                 LockDevice SEH unwind, out-pointer probing, and start_over at_end=true
 *   H17C-7  [P1]: IMFMediaEngineEx GetStreamAttribute/GetStreamSelection/SetStreamSelection off lock_
 *   SIB-H17AE-15 [P1]: Engine::shutdown_self_undo SEH unwind off tt_nosuspend
 *   H17C-8  [P1]: DirectShow VMR9 VideoRenderer::init_device AppCall, FilterPin, CallRefs unwind
 *   H17C-3  [P1]: ExitProcess/DLL_PROCESS_DETACH shutdown hangs (dsound, dsound_capture, dshow_source)
 *   SIB-H17AE-13 [P1]: dsound release_fx_vec_unwind SEH unwind off tt_nosuspend
 *   H17C-10 [P2]: AvRtCreateThreadOrderingGroupExW TaskName probe & ExA GetLastError parity
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mfmediaengine.h>
#include <mferror.h>
#include <d3d11.h>
#include <dsound.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH unwind helper ---- */
#define TEST_SEH_CODE 0xE017C001u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Local GUIDs (avoid mingw missing defs) ---- */
static const GUID L_GUID_NULL                = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID L_CLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82 } };
static const GUID L_CLSID_AudioResamplerMFT = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80,0x55,0x34,0x6f,0x74,0xd6,0xed,0xb3 } };
static const GUID L_IID_IMFSourceReaderEx    = { 0x7b981cf0, 0x560e, 0x4116, { 0x98,0x75,0xb0,0x99,0x89,0x5f,0x23,0xd7 } };
static const GUID L_IID_IMFDXGIDeviceManager = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07 } };
static const GUID L_IID_ID3D10Multithread    = { 0x9b7e4e00, 0x342c, 0x4106, { 0xa1,0x9f,0x4f,0x27,0x04,0xf6,0x89,0xf0 } };
static const GUID L_IID_ID3D11Device         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82,0x53,0x81,0x9d,0xf9,0xbb,0xf1,0x40 } };
static const GUID L_IID_ID3D11Texture2D      = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const GUID L_IID_IMF2DBuffer2         = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d,0xdd,0xd7,0x3d,0x22,0xf8,0x29,0xec } };
static const GUID L_IID_IMF2DBuffer          = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb } };
static const GUID L_IID_IMFDXGIBuffer        = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };
static const GUID L_CLSID_MFMediaEngineCF    = { 0xb44392da, 0x499b, 0x446b, { 0xa4,0xcb,0x00,0x5f,0xea,0xd0,0xe6,0xd5 } };
static const GUID L_IID_IMFMediaEngineCF     = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b,0xe1,0xdf,0x35,0x16,0x99,0x0b,0x93 } };
static const GUID L_IID_IMFMediaEngineEx     = { 0x83015ead, 0xb1e6, 0x40d0, { 0xa9,0x8a,0x37,0x14,0x5f,0xfe,0x1a,0xd1 } };
static const GUID L_IID_IMFMediaEngineNotify = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b,0xbf,0x00,0x48,0x52,0x4e,0x2b,0xd5 } };
static const GUID L_MF_MEDIA_ENGINE_CALLBACK = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3,0xd0,0xde,0x05,0x07,0x68,0x49,0xa9 } };
static const GUID L_IID_IMFByteStreamHandler = { 0xbb420aa4, 0x765b, 0x4a1f, { 0x91,0xfe,0xd6,0xa8,0xa1,0x43,0x92,0x4c } };
static const GUID L_CLSID_VMR9               = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID L_IID_IVMRFilterConfig9    = { 0x5a804648, 0x4f66, 0x4867, { 0x9c,0x43,0x4f,0x5c,0x82,0x2c,0xf1,0xb8 } };
static const GUID L_IID_IVMRAllocNotify9     = { 0xdca3f5df, 0xbb3a, 0x4d03, { 0xbd,0x81,0x84,0x61,0x4b,0xfb,0xfa,0x0c } };
static const GUID L_IID_IVMRSurfaceAlloc9    = { 0x8d5148ea, 0x3f5d, 0x46cf, { 0x9d,0xf1,0xd1,0xb8,0x96,0xee,0xdb,0x1f } };
static const GUID L_IID_IVMRImagePres9       = { 0x69188c61, 0x12a3, 0x40f0, { 0x8f,0xfc,0x34,0x2e,0x7b,0x43,0x3f,0xd7 } };
static const GUID L_IID_IMediaObject         = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID L_IID_IMediaObjectInPlace  = { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95,0x38,0xd8,0x99,0x31,0x01,0x07,0x41 } };
static const GUID L_CLSID_H17_DMO            = { 0x17171701, 0x4102, 0x4aa9, { 0x95,0x38,0xd8,0x99,0x31,0x01,0x17,0x01 } };
static const GUID L_CLSID_AsyncReader        = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };

static int can_suspend_self_from_helper(void);

struct susp_ctx { HANDLE th; volatile LONG ok; };
static DWORD WINAPI susp_helper_thread(void *p)
{
    struct susp_ctx *c = (struct susp_ctx *)p;
    DWORD r = SuspendThread(c->th);
    if (r != (DWORD)-1) {
        ResumeThread(c->th);
        InterlockedExchange(&c->ok, 1);
    }
    return 0;
}
static int can_suspend_self_from_helper(void)
{
    HANDLE self = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self,
                         THREAD_SUSPEND_RESUME, FALSE, 0))
        return 0;
    struct susp_ctx ctx = { self, 0 };
    HANDLE h = CreateThread(NULL, 0, susp_helper_thread, &ctx, 0, NULL);
    if (!h) { CloseHandle(self); return 0; }
    DWORD w = WaitForSingleObject(h, 1500);
    if (w == WAIT_TIMEOUT) TerminateThread(h, 1);
    CloseHandle(h);
    CloseHandle(self);
    return w == WAIT_OBJECT_0 && ctx.ok == 1;
}

/* =========================================================================
 * DLL_PROCESS_DETACH child modes for H17C-3 (ExitProcess hangs)
 * ========================================================================= */
enum {
    DETACH_NONE = 0,
    DETACH_DSOUND = 1,
    DETACH_DSCAP = 2,
    DETACH_DSHOW = 3,
    DETACH_DSOUND_SETFX = 4,
};

static volatile LONG g_detach_mode = DETACH_NONE;
static IDirectSound8 *g_exit_ds = NULL;
static IDirectSoundBuffer8 *g_exit_dsb = NULL;
static IDirectSoundCapture *g_exit_dsc = NULL;
static IDirectSoundCaptureBuffer *g_exit_dscb = NULL;
static IAsyncReader *g_exit_ar = NULL;

static void WINAPI h17_detach_tls_cb(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (reason != DLL_PROCESS_DETACH) return;
    LONG m = g_detach_mode;
    if (m == DETACH_DSOUND) {
        if (g_exit_dsb) { IDirectSoundBuffer8_Release(g_exit_dsb); g_exit_dsb = NULL; }
        if (g_exit_ds) { IDirectSound8_Release(g_exit_ds); g_exit_ds = NULL; }
    } else if (m == DETACH_DSCAP) {
        if (g_exit_dscb) { IDirectSoundCaptureBuffer_Release(g_exit_dscb); g_exit_dscb = NULL; }
        if (g_exit_dsc) { IDirectSoundCapture_Release(g_exit_dsc); g_exit_dsc = NULL; }
    } else if (m == DETACH_DSHOW) {
        if (g_exit_ar) {
            IMediaSample *s = NULL;
            DWORD_PTR u = 0;
            HRESULT hr = IAsyncReader_WaitForNext(g_exit_ar, INFINITE, &s, &u);
            if (hr != VFW_E_TIMEOUT) TerminateProcess(GetCurrentProcess(), 71);
        }
    } else if (m == DETACH_DSOUND_SETFX) {
        if (g_exit_dsb) {
            HRESULT hr = IDirectSoundBuffer8_SetFX(g_exit_dsb, 0, NULL, NULL);
            if (hr != DSERR_INVALIDCALL) TerminateProcess(GetCurrentProcess(), 72);
        }
    }
}

__attribute__((used, section(".CRT$XLB")))
static const PIMAGE_TLS_CALLBACK g_h17_tls_cb = h17_detach_tls_cb;

static int run_child(const char *arg, DWORD timeout_ms, DWORD *out_code)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, arg);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcess(%s) err=%lu", arg, (unsigned long)GetLastError());
        return 0;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD code = 99;
    if (w == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 1000);
        code = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (out_code) *out_code = code;
    return w == WAIT_OBJECT_0;
}

/* =========================================================================
 * Fake DXGI DeviceManager + D3D11 Device / Context / Multithread / Texture2D
 * Shared by H17C-1 (mftransform) and H17C-2 (mfreader)
 * ========================================================================= */
typedef struct FakeD3D11Dev FakeD3D11Dev;
typedef struct FakeD3D11Mgr FakeD3D11Mgr;

typedef struct FakeD3D11Tex {
    void **vt;
    LONG refs;
    FakeD3D11Dev *dev;
    D3D11_TEXTURE2D_DESC desc;
} FakeD3D11Tex;

typedef struct FakeD3D11Ctx {
    void **vt;
    LONG refs;
    FakeD3D11Dev *dev;
    FakeD3D11Mgr *mgr;
    LONG update_calls;
    LONG saw_locked;
    LONG saw_mt_protected;
    volatile LONG throw_in_update;
} FakeD3D11Ctx;

typedef struct FakeD3D10MT {
    void **vt;
    FakeD3D11Dev *dev;
} FakeD3D10MT;

struct FakeD3D11Dev {
    void **vt;
    LONG refs;
    FakeD3D10MT mt;
    FakeD3D11Ctx ctx;
    BOOL mt_protected;
    LONG tex_created;
    D3D11_TEXTURE2D_DESC last_desc;
    volatile LONG throw_in_create_tex;
};

struct FakeD3D11Mgr {
    IMFDXGIDeviceManager iface;
    LONG refs;
    LONG open_handles;
    LONG lock_held;
    LONG lock_calls;
    LONG unlock_calls;
    volatile LONG fail_lock_new_dev;
    FakeD3D11Dev *dev;
};

static HRESULT WINAPI ft_qi(void *T, REFIID r, void **o)
{
    FakeD3D11Tex *t = (FakeD3D11Tex *)T;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_ID3D11Texture2D)) {
        InterlockedIncrement(&t->refs);
        *o = t;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ft_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeD3D11Tex *)T)->refs); }
static ULONG WINAPI ft_rel(void *T)
{
    FakeD3D11Tex *t = (FakeD3D11Tex *)T;
    LONG r = InterlockedDecrement(&t->refs);
    if (r == 0) {
        if (t->dev) InterlockedDecrement(&t->dev->refs);
        free(t);
    }
    return (ULONG)r;
}
static void WINAPI ft_getdev(void *T, void **d)
{
    FakeD3D11Tex *t = (FakeD3D11Tex *)T;
    InterlockedIncrement(&t->dev->refs);
    *d = t->dev;
}
static void WINAPI ft_getdesc(void *T, D3D11_TEXTURE2D_DESC *d) { *d = ((FakeD3D11Tex *)T)->desc; }
static HRESULT WINAPI ft_noop(void *T) { (void)T; return E_NOTIMPL; }
static void *g_ft_vt[16] = {
    (void *)ft_qi, (void *)ft_ar, (void *)ft_rel,
    (void *)ft_getdev, (void *)ft_noop, (void *)ft_noop, (void *)ft_noop,
    (void *)ft_noop, (void *)ft_noop, (void *)ft_noop, (void *)ft_getdesc,
    (void *)ft_noop, (void *)ft_noop, (void *)ft_noop, (void *)ft_noop, (void *)ft_noop
};

static HRESULT WINAPI fctx_qi(void *T, REFIID r, void **o)
{
    FakeD3D11Ctx *c = (FakeD3D11Ctx *)T;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&c->refs); *o = c; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fctx_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeD3D11Ctx *)T)->refs); }
static ULONG WINAPI fctx_rel(void *T) { return (ULONG)InterlockedDecrement(&((FakeD3D11Ctx *)T)->refs); }
static BYTE g_fctx_map_buf[1024];
static HRESULT WINAPI fctx_map(void *T, void *res, UINT sub, UINT map_type, UINT flags, D3D11_MAPPED_SUBRESOURCE *mapped)
{
    FakeD3D11Tex *t = (FakeD3D11Tex *)res;
    (void)T; (void)sub; (void)map_type; (void)flags;
    if (!mapped) return E_POINTER;
    mapped->pData = g_fctx_map_buf;
    mapped->RowPitch = t ? (t->desc.Format == DXGI_FORMAT_NV12 ? t->desc.Width : t->desc.Format == DXGI_FORMAT_YUY2 ? t->desc.Width * 2 : t->desc.Width * 4) : 16;
    mapped->DepthPitch = sizeof(g_fctx_map_buf);
    return S_OK;
}
static void WINAPI fctx_unmap(void *T, void *res, UINT sub) { (void)T; (void)res; (void)sub; }
static void WINAPI fctx_copy_region(void *T, void *dst, UINT dsub, UINT dx, UINT dy, UINT dz, void *src, UINT ssub, const void *box)
{ (void)T; (void)dst; (void)dsub; (void)dx; (void)dy; (void)dz; (void)src; (void)ssub; (void)box; }
static void WINAPI fctx_update(void *T, void *dst, UINT sub, const void *box, const void *data, UINT pitch, UINT depth)
{
    FakeD3D11Ctx *c = (FakeD3D11Ctx *)T;
    (void)dst; (void)sub; (void)box; (void)data; (void)pitch; (void)depth;
    InterlockedIncrement(&c->update_calls);
    if (c->mgr && c->mgr->lock_held > 0) InterlockedIncrement(&c->saw_locked);
    if (c->dev && c->dev->mt_protected) InterlockedIncrement(&c->saw_mt_protected);
    if (InterlockedCompareExchange(&c->throw_in_update, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}
static void *g_fctx_vt[64];

static HRESULT WINAPI fmt_qi(void *T, REFIID r, void **o)
{
    FakeD3D10MT *m = (FakeD3D10MT *)T;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_ID3D10Multithread)) {
        InterlockedIncrement(&m->dev->refs);
        *o = m;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fmt_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeD3D10MT *)T)->dev->refs); }
static ULONG WINAPI fmt_rel(void *T) { return (ULONG)InterlockedDecrement(&((FakeD3D10MT *)T)->dev->refs); }
static void WINAPI fmt_enter(void *T) { (void)T; }
static void WINAPI fmt_leave(void *T) { (void)T; }
static BOOL WINAPI fmt_set_mt(void *T, BOOL p)
{
    FakeD3D10MT *m = (FakeD3D10MT *)T;
    BOOL old = m->dev->mt_protected;
    m->dev->mt_protected = p;
    return old;
}
static BOOL WINAPI fmt_get_mt(void *T) { return ((FakeD3D10MT *)T)->dev->mt_protected; }
static void *g_fmt_vt[7] = {
    (void *)fmt_qi, (void *)fmt_ar, (void *)fmt_rel,
    (void *)fmt_enter, (void *)fmt_leave, (void *)fmt_set_mt, (void *)fmt_get_mt
};

static HRESULT WINAPI fd_qi(void *T, REFIID r, void **o)
{
    FakeD3D11Dev *d = (FakeD3D11Dev *)T;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_ID3D11Device)) {
        InterlockedIncrement(&d->refs);
        *o = d;
        return S_OK;
    }
    if (IsEqualIID(r, &L_IID_ID3D10Multithread)) {
        InterlockedIncrement(&d->refs);
        *o = &d->mt;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fd_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeD3D11Dev *)T)->refs); }
static ULONG WINAPI fd_rel(void *T) { return (ULONG)InterlockedDecrement(&((FakeD3D11Dev *)T)->refs); }
static HRESULT WINAPI fd_create_tex2d(void *T, const D3D11_TEXTURE2D_DESC *desc, const void *init, void **out)
{
    FakeD3D11Dev *d = (FakeD3D11Dev *)T;
    (void)init;
    if (desc) d->last_desc = *desc;
    if (InterlockedCompareExchange(&d->throw_in_create_tex, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    FakeD3D11Tex *t = (FakeD3D11Tex *)calloc(1, sizeof(*t));
    if (!t) return E_OUTOFMEMORY;
    t->vt = g_ft_vt;
    t->refs = 1;
    t->dev = d;
    if (desc) t->desc = *desc;
    InterlockedIncrement(&d->refs);
    InterlockedIncrement(&d->tex_created);
    *out = t;
    return S_OK;
}
static void WINAPI fd_get_imm(void *T, void **out)
{
    FakeD3D11Dev *d = (FakeD3D11Dev *)T;
    InterlockedIncrement(&d->ctx.refs);
    *out = &d->ctx;
}
static void *g_fd_vt[48];

static HRESULT WINAPI fm_qi(IMFDXGIDeviceManager *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMFDXGIDeviceManager)) {
        InterlockedIncrement(&((FakeD3D11Mgr *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fm_ar(IMFDXGIDeviceManager *T) { return (ULONG)InterlockedIncrement(&((FakeD3D11Mgr *)T)->refs); }
static ULONG WINAPI fm_rel(IMFDXGIDeviceManager *T) { return (ULONG)InterlockedDecrement(&((FakeD3D11Mgr *)T)->refs); }
static HRESULT WINAPI fm_close(IMFDXGIDeviceManager *T, HANDLE h)
{
    (void)h;
    InterlockedDecrement(&((FakeD3D11Mgr *)T)->open_handles);
    return S_OK;
}
static HRESULT WINAPI fm_getvs(IMFDXGIDeviceManager *T, HANDLE h, REFIID r, void **o)
{
    FakeD3D11Mgr *m = (FakeD3D11Mgr *)T;
    (void)h;
    return fd_qi(m->dev, r, o);
}
static HRESULT WINAPI fm_lock(IMFDXGIDeviceManager *T, HANDLE h, REFIID r, void **o, BOOL blk)
{
    FakeD3D11Mgr *m = (FakeD3D11Mgr *)T;
    (void)h; (void)blk;
    InterlockedIncrement(&m->lock_calls);
    if (InterlockedCompareExchange(&m->fail_lock_new_dev, 0, 1) == 1)
        return (HRESULT)0x80041001; /* MF_E_DXGI_NEW_VIDEO_DEVICE */
    InterlockedIncrement(&m->lock_held);
    return fd_qi(m->dev, r, o);
}
static HRESULT WINAPI fm_open(IMFDXGIDeviceManager *T, HANDLE *h)
{
    InterlockedIncrement(&((FakeD3D11Mgr *)T)->open_handles);
    *h = (HANDLE)(uintptr_t)0x5678;
    return S_OK;
}
static HRESULT WINAPI fm_reset(IMFDXGIDeviceManager *T, IUnknown *d, UINT tok) { (void)T; (void)d; (void)tok; return S_OK; }
static HRESULT WINAPI fm_test(IMFDXGIDeviceManager *T, HANDLE h) { (void)T; (void)h; return S_OK; }
static HRESULT WINAPI fm_unlock(IMFDXGIDeviceManager *T, HANDLE h, BOOL save)
{
    (void)h; (void)save;
    FakeD3D11Mgr *m = (FakeD3D11Mgr *)T;
    InterlockedIncrement(&m->unlock_calls);
    InterlockedDecrement(&m->lock_held);
    return S_OK;
}
static IMFDXGIDeviceManagerVtbl g_fm_vt = {
    fm_qi, fm_ar, fm_rel, fm_close, fm_getvs, fm_lock, fm_open, fm_reset, fm_test, fm_unlock
};

static void init_fake_d3d11(FakeD3D11Dev *dev, FakeD3D11Mgr *mgr)
{
    if (!g_fd_vt[0]) {
        for (int i = 0; i < 48; i++) g_fd_vt[i] = (void *)ft_noop;
        g_fd_vt[0] = (void *)fd_qi;
        g_fd_vt[1] = (void *)fd_ar;
        g_fd_vt[2] = (void *)fd_rel;
        g_fd_vt[5] = (void *)fd_create_tex2d;
        g_fd_vt[40] = (void *)fd_get_imm;
        for (int i = 0; i < 64; i++) g_fctx_vt[i] = (void *)ft_noop;
        g_fctx_vt[0] = (void *)fctx_qi;
        g_fctx_vt[1] = (void *)fctx_ar;
        g_fctx_vt[2] = (void *)fctx_rel;
        g_fctx_vt[14] = (void *)fctx_map;
        g_fctx_vt[15] = (void *)fctx_unmap;
        g_fctx_vt[46] = (void *)fctx_copy_region;
        g_fctx_vt[48] = (void *)fctx_update;
    }
    memset(dev, 0, sizeof(*dev));
    dev->vt = g_fd_vt;
    dev->refs = 1;
    dev->mt.vt = g_fmt_vt;
    dev->mt.dev = dev;
    dev->ctx.vt = g_fctx_vt;
    dev->ctx.refs = 1;
    dev->ctx.dev = dev;
    dev->ctx.mgr = mgr;
    memset(mgr, 0, sizeof(*mgr));
    mgr->iface.lpVtbl = &g_fm_vt;
    mgr->refs = 1;
    mgr->dev = dev;
}

static IMFMediaType *make_video_mt(const GUID *sub, UINT w, UINT h)
{
    IMFMediaType *mt = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    return mt;
}

static IMFSample *make_cpu_sample(const BYTE *data, DWORD len, LONGLONG ts, LONGLONG dur)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    MFCreateSample(&s);
    MFCreateMemoryBuffer(len ? len : 16, &b);
    if (len && data) {
        BYTE *p = NULL;
        if (SUCCEEDED(IMFMediaBuffer_Lock(b, &p, NULL, NULL))) {
            memcpy(p, data, len);
            IMFMediaBuffer_Unlock(b);
        }
    }
    IMFMediaBuffer_SetCurrentLength(b, len);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, ts);
    IMFSample_SetSampleDuration(s, dur);
    return s;
}

/* =========================================================================
 * Test 1: H17C-1 (Transform::wrap_d3d11_sample LockDevice + retry + protect + SEH)
 * ========================================================================= */
static void test_h17c1_mft_dxgi_lock(void)
{
    IMFTransform *vp = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    CHECK(SUCCEEDED(hr) && vp, "H17C-1 CoCreate VideoProcessorMFT hr=0x%08lx", (unsigned long)hr);
    if (!vp) return;

    FakeD3D11Dev dev;
    FakeD3D11Mgr mgr;
    init_fake_d3d11(&dev, &mgr);
    mgr.fail_lock_new_dev = 1; /* force MF_E_DXGI_NEW_VIDEO_DEVICE retry */

    hr = IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&mgr.iface);
    CHECK(SUCCEEDED(hr), "H17C-1 SET_D3D_MANAGER hr=0x%08lx", (unsigned long)hr);
    IMFMediaType *mt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
    IMFTransform_SetInputType(vp, 0, mt, 0);
    IMFTransform_SetOutputType(vp, 0, mt, 0);
    IMFMediaType_Release(mt);

    BYTE px[64];
    memset(px, 0x5A, sizeof(px));
    IMFSample *in_s = make_cpu_sample(px, sizeof(px), 0, 333333);
    CHECK(SUCCEEDED(IMFTransform_ProcessInput(vp, 0, in_s, 0)), "H17C-1 ProcessInput");
    IMFSample_Release(in_s);

    MFT_OUTPUT_DATA_BUFFER ob = { 0, NULL, 0, NULL };
    DWORD st = 0;
    hr = IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st);
    CHECK(SUCCEEDED(hr) && ob.pSample != NULL, "H17C-1 ProcessOutput hr=0x%08lx sample=%p", (unsigned long)hr, (void *)ob.pSample);
    CHECK(mgr.lock_calls == 2, "H17C-1 expected 2 LockDevice calls (1 NEW_VIDEO_DEVICE retry + 1 ok), got %ld", (long)mgr.lock_calls);
    CHECK(mgr.unlock_calls == 1, "H17C-1 expected 1 UnlockDevice call, got %ld", (long)mgr.unlock_calls);
    CHECK(mgr.lock_held == 0 && mgr.open_handles == 0, "H17C-1 leaked lock/handle (%ld/%ld)", (long)mgr.lock_held, (long)mgr.open_handles);
    CHECK(dev.ctx.update_calls == 1, "H17C-1 expected UpdateSubresource call, got %ld", (long)dev.ctx.update_calls);
    CHECK(dev.ctx.saw_locked == 1, "H17C-1 UpdateSubresource ran WITHOUT LockDevice held!");
    CHECK(dev.ctx.saw_mt_protected == 1, "H17C-1 UpdateSubresource ran WITHOUT ID3D10Multithread::SetMultithreadProtected(TRUE)!");
    if (ob.pSample) IMFSample_Release(ob.pSample);

    /* SEH unwind inside UpdateSubresource must unlock + close + release device */
    dev.ctx.throw_in_update = 1;
    in_s = make_cpu_sample(px, sizeof(px), 333333, 333333);
    IMFTransform_ProcessInput(vp, 0, in_s, 0);
    IMFSample_Release(in_s);
    ob.pSample = NULL; ob.dwStatus = 0; ob.pEvents = NULL;
    g_seh_tid = GetCurrentThreadId();
    g_seh_caught = 0;
    if (setjmp(g_seh_jmp) == 0)
        IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st);
    g_seh_tid = 0;
    CHECK(g_seh_caught == 1, "H17C-1 SEH inside UpdateSubresource caught=%ld", (long)g_seh_caught);
    CHECK(mgr.lock_held == 0 && mgr.open_handles == 0, "H17C-1 SEH leaked lock/handle (%ld/%ld)", (long)mgr.lock_held, (long)mgr.open_handles);

    IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, 0);
    IMFTransform_Release(vp);
    CHECK(dev.refs == 1, "H17C-1 dev.refs=%ld (want 1)", (long)dev.refs);
}

/* =========================================================================
 * Test 2: H17C-9 (mftransform lock_2d_buf & ProcessOutput probes + SEH)
 * ========================================================================= */
typedef struct BadBuf9 {
    IMFMediaBuffer iface;
    LONG refs;
    int bad_2d_qi;
    int throw_setlen;
    BYTE data[64];
} BadBuf9;

static HRESULT WINAPI bb9_qi(IMFMediaBuffer *T, REFIID r, void **o)
{
    BadBuf9 *b = (BadBuf9 *)T;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaBuffer)) {
        InterlockedIncrement(&b->refs); *o = b; return S_OK;
    }
    if (b->bad_2d_qi && (IsEqualIID(r, &L_IID_IMF2DBuffer2) || IsEqualIID(r, &L_IID_IMF2DBuffer))) {
        *o = (void *)(uintptr_t)0x1000; /* unmapped bogus interface pointer */
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bb9_ar(IMFMediaBuffer *T) { return (ULONG)InterlockedIncrement(&((BadBuf9 *)T)->refs); }
static ULONG WINAPI bb9_rel(IMFMediaBuffer *T) { return (ULONG)InterlockedDecrement(&((BadBuf9 *)T)->refs); }
static HRESULT WINAPI bb9_lock(IMFMediaBuffer *T, BYTE **p, DWORD *mx, DWORD *cur)
{
    BadBuf9 *b = (BadBuf9 *)T;
    if (p) *p = b->data;
    if (mx) *mx = sizeof(b->data);
    if (cur) *cur = 0;
    return S_OK;
}
static HRESULT WINAPI bb9_unlock(IMFMediaBuffer *T) { (void)T; return S_OK; }
static HRESULT WINAPI bb9_getcur(IMFMediaBuffer *T, DWORD *l) { (void)T; *l = 0; return S_OK; }
static HRESULT WINAPI bb9_setcur(IMFMediaBuffer *T, DWORD l)
{
    BadBuf9 *b = (BadBuf9 *)T;
    (void)l;
    if (b->throw_setlen) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI bb9_getmax(IMFMediaBuffer *T, DWORD *l) { (void)T; *l = 64; return S_OK; }
static IMFMediaBufferVtbl g_bb9_vt = { bb9_qi, bb9_ar, bb9_rel, bb9_lock, bb9_unlock, bb9_getcur, bb9_setcur, bb9_getmax };

typedef struct BadSample9 {
    void **vt;
    LONG refs;
    BadBuf9 *buf;
    int bad_contig;
    int fail_contig_bogus;
} BadSample9;

static HRESULT WINAPI bs9_qi(void *T, REFIID r, void **o)
{
    BadSample9 *s = (BadSample9 *)T;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFSample)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bs9_ar(void *T) { return (ULONG)InterlockedIncrement(&((BadSample9 *)T)->refs); }
static ULONG WINAPI bs9_rel(void *T) { return (ULONG)InterlockedDecrement(&((BadSample9 *)T)->refs); }
static HRESULT WINAPI bs9_ok(void *T) { (void)T; return S_OK; }
static HRESULT WINAPI bs9_getbuf(void *T, DWORD idx, IMFMediaBuffer **out)
{
    BadSample9 *s = (BadSample9 *)T;
    (void)idx;
    if (s->bad_contig) { *out = NULL; return E_FAIL; }
    InterlockedIncrement(&s->buf->refs);
    *out = &s->buf->iface;
    return S_OK;
}
static HRESULT WINAPI bs9_contig(void *T, IMFMediaBuffer **out)
{
    BadSample9 *s = (BadSample9 *)T;
    if (s->fail_contig_bogus) { *out = (IMFMediaBuffer *)(uintptr_t)0x1000; return E_FAIL; }
    if (s->bad_contig) { *out = (IMFMediaBuffer *)(uintptr_t)0x1000; return S_OK; }
    InterlockedIncrement(&s->buf->refs);
    *out = &s->buf->iface;
    return S_OK;
}
static void *g_bs9_vt[44];

static void test_h17c9_mft_probes_and_seh(void)
{
    if (!g_bs9_vt[0]) {
        for (int i = 0; i < 44; i++) g_bs9_vt[i] = (void *)bs9_ok;
        g_bs9_vt[0] = (void *)bs9_qi;
        g_bs9_vt[1] = (void *)bs9_ar;
        g_bs9_vt[2] = (void *)bs9_rel;
        g_bs9_vt[40] = (void *)bs9_getbuf;  /* GetBufferByIndex */
        g_bs9_vt[41] = (void *)bs9_contig;  /* ConvertToContiguousBuffer */
    }
    IMFTransform *vp = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    CHECK(SUCCEEDED(hr) && vp, "H17C-9 CoCreate VideoProcessorMFT hr=0x%08lx", (unsigned long)hr);
    if (!vp) return;
    IMFMediaType *mt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
    IMFTransform_SetInputType(vp, 0, mt, 0);
    IMFTransform_SetOutputType(vp, 0, mt, 0);
    IMFMediaType_Release(mt);

    /* 9a: QI(IMF2DBuffer2/IMF2DBuffer) returns unmapped ptr -> probed safely, falls back to linear copy */
    BadBuf9 bb = { { &g_bb9_vt }, 1, 1, 0, { 0 } };
    BadSample9 bs = { g_bs9_vt, 1, &bb, 0, 0 };
    BYTE px[64]; memset(px, 0x33, sizeof(px));
    IMFSample *in_s = make_cpu_sample(px, sizeof(px), 0, 333333);
    IMFTransform_ProcessInput(vp, 0, in_s, 0);
    IMFSample_Release(in_s);
    MFT_OUTPUT_DATA_BUFFER ob = { 0, (IMFSample *)&bs, 0, NULL };
    DWORD st = 0;
    hr = IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st);
    CHECK(SUCCEEDED(hr) && bb.data[0] == 0x33, "H17C-9a bad 2D QI fallback hr=0x%08lx b0=0x%02x", (unsigned long)hr, bb.data[0]);
    CHECK(bb.refs == 1, "H17C-9a bb.refs=%ld (want 1)", (long)bb.refs);

    /* 9b: ConvertToContiguousBuffer returns unmapped ptr -> E_INVALIDARG without crash */
    bs.bad_contig = 1;
    in_s = make_cpu_sample(px, sizeof(px), 333333, 333333);
    IMFTransform_ProcessInput(vp, 0, in_s, 0);
    IMFSample_Release(in_s);
    hr = IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st);
    CHECK(hr == E_INVALIDARG, "H17C-9b bad ConvertToContiguousBuffer hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);

    /* 9c: SetCurrentLength raises SEH -> clean unwind with 0 ref leaks */
    bs.bad_contig = 0; bb.bad_2d_qi = 0; bb.throw_setlen = 1;
    in_s = make_cpu_sample(px, sizeof(px), 666666, 333333);
    IMFTransform_ProcessInput(vp, 0, in_s, 0);
    IMFSample_Release(in_s);
    g_seh_tid = GetCurrentThreadId();
    g_seh_caught = 0;
    if (setjmp(g_seh_jmp) == 0)
        IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st);
    g_seh_tid = 0;
    CHECK(g_seh_caught == 1 && bb.refs == 1, "H17C-9c SetCurrentLength SEH caught=%ld refs=%ld", (long)g_seh_caught, (long)bb.refs);
    IMFTransform_Release(vp);

    /* 9d (R1-F3): Audio MFT ConvertToContiguousBuffer fails while leaving bogus non-null *out -> E_INVALIDARG, no Release() crash */
    IMFTransform *ar = NULL;
    hr = CoCreateInstance(&L_CLSID_AudioResamplerMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&ar);
    CHECK(SUCCEEDED(hr) && ar, "H17C-9d CoCreate AudioResamplerMFT hr=0x%08lx", (unsigned long)hr);
    if (ar) {
        IMFMediaType *amt = NULL;
        MFCreateMediaType(&amt);
        IMFMediaType_SetGUID(amt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(amt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
        IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 192000);
        IMFTransform_SetInputType(ar, 0, amt, 0);
        IMFTransform_SetOutputType(ar, 0, amt, 0);
        IMFMediaType_Release(amt);
        BYTE pcm[64]; memset(pcm, 0, sizeof(pcm));
        IMFSample *as = make_cpu_sample(pcm, sizeof(pcm), 0, 10000);
        IMFTransform_ProcessInput(ar, 0, as, 0);
        IMFSample_Release(as);
        bs.bad_contig = 0; bs.fail_contig_bogus = 1;
        ob.pSample = (IMFSample *)&bs; ob.dwStatus = 0; ob.pEvents = NULL;
        hr = IMFTransform_ProcessOutput(ar, 0, 1, &ob, &st);
        CHECK(hr == E_INVALIDARG, "H17C-9d audio fail+bogus db hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
        IMFTransform_Release(ar);
    }
}

/* =========================================================================
 * Custom IMFMediaSource / IMFMediaStream for H17C-2 (GenericSourceReader)
 * ========================================================================= */
typedef struct TestStream2 {
    IMFMediaStream iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFStreamDescriptor *sd;
    int emit_empty_sample;
    LONGLONG ts;
} TestStream2;

typedef struct TestSource2 {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    IMFPresentationDescriptor *pd;
    TestStream2 *st;
    HANDLE block_start_ev;
    HANDLE entered_start_ev;
} TestSource2;

static HRESULT WINAPI ts2_qi(IMFMediaStream *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        InterlockedIncrement(&((TestStream2 *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts2_ar(IMFMediaStream *T) { return (ULONG)InterlockedIncrement(&((TestStream2 *)T)->refs); }
static ULONG WINAPI ts2_rel(IMFMediaStream *T) { return (ULONG)InterlockedDecrement(&((TestStream2 *)T)->refs); }
static HRESULT WINAPI ts2_ge(IMFMediaStream *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((TestStream2 *)T)->q, f, e); }
static HRESULT WINAPI ts2_bge(IMFMediaStream *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((TestStream2 *)T)->q, c, s); }
static HRESULT WINAPI ts2_ege(IMFMediaStream *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((TestStream2 *)T)->q, r, e); }
static HRESULT WINAPI ts2_qe(IMFMediaStream *T, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((TestStream2 *)T)->q, m, g, hr, v); }
static HRESULT WINAPI ts2_gms(IMFMediaStream *T, IMFMediaSource **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ts2_gsd(IMFMediaStream *T, IMFStreamDescriptor **o)
{
    TestStream2 *s = (TestStream2 *)T;
    IMFStreamDescriptor_AddRef(s->sd);
    *o = s->sd;
    return S_OK;
}
static HRESULT WINAPI ts2_req(IMFMediaStream *T, IUnknown *tok)
{
    TestStream2 *s = (TestStream2 *)T;
    (void)tok;
    IMFSample *smp = NULL;
    if (s->emit_empty_sample) {
        /* 0-buffer sample makes VideoProcessorMFT::ProcessInput/ProcessOutput fail */
        MFCreateSample(&smp);
        IMFSample_SetSampleTime(smp, s->ts);
    } else {
        BYTE px[64];
        for (int i = 0; i < 64; i += 4) { px[i] = 0x10; px[i+1] = 0x20; px[i+2] = 0xE0; px[i+3] = 0xFF; }
        smp = make_cpu_sample(px, sizeof(px), s->ts, 333333);
    }
    s->ts += 333333;
    HRESULT hr = IMFMediaEventQueue_QueueEventParamUnk(s->q, MEMediaSample, &L_GUID_NULL, S_OK, (IUnknown *)smp);
    IMFSample_Release(smp);
    return hr;
}
static IMFMediaStreamVtbl g_ts2_vt = { ts2_qi, ts2_ar, ts2_rel, ts2_ge, ts2_bge, ts2_ege, ts2_qe, ts2_gms, ts2_gsd, ts2_req };

static HRESULT WINAPI tsrc2_qi(IMFMediaSource *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        InterlockedIncrement(&((TestSource2 *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tsrc2_ar(IMFMediaSource *T) { return (ULONG)InterlockedIncrement(&((TestSource2 *)T)->refs); }
static ULONG WINAPI tsrc2_rel(IMFMediaSource *T) { return (ULONG)InterlockedDecrement(&((TestSource2 *)T)->refs); }
static HRESULT WINAPI tsrc2_ge(IMFMediaSource *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((TestSource2 *)T)->q, f, e); }
static HRESULT WINAPI tsrc2_bge(IMFMediaSource *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((TestSource2 *)T)->q, c, s); }
static HRESULT WINAPI tsrc2_ege(IMFMediaSource *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((TestSource2 *)T)->q, r, e); }
static HRESULT WINAPI tsrc2_qe(IMFMediaSource *T, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((TestSource2 *)T)->q, m, g, hr, v); }
static HRESULT WINAPI tsrc2_chars(IMFMediaSource *T, DWORD *c) { (void)T; *c = MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI tsrc2_cpd(IMFMediaSource *T, IMFPresentationDescriptor **o)
{
    TestSource2 *s = (TestSource2 *)T;
    IMFPresentationDescriptor_AddRef(s->pd);
    *o = s->pd;
    return S_OK;
}
static HRESULT WINAPI tsrc2_start(IMFMediaSource *T, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    TestSource2 *s = (TestSource2 *)T;
    (void)pd; (void)fmt; (void)pos;
    if (s->block_start_ev) {
        if (s->entered_start_ev) SetEvent(s->entered_start_ev);
        WaitForSingleObject(s->block_start_ev, 5000);
        return S_OK;
    }
    IMFMediaEventQueue_QueueEventParamUnk(s->q, MENewStream, &L_GUID_NULL, S_OK, (IUnknown *)&s->st->iface);
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &L_GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI tsrc2_stop(IMFMediaSource *T) { (void)T; return S_OK; }
static HRESULT WINAPI tsrc2_pause(IMFMediaSource *T) { (void)T; return S_OK; }
static HRESULT WINAPI tsrc2_shut(IMFMediaSource *T) { (void)T; return S_OK; }
static IMFMediaSourceVtbl g_tsrc2_vt = {
    tsrc2_qi, tsrc2_ar, tsrc2_rel, tsrc2_ge, tsrc2_bge, tsrc2_ege, tsrc2_qe,
    tsrc2_chars, tsrc2_cpd, tsrc2_start, tsrc2_stop, tsrc2_pause, tsrc2_shut
};

static DWORD WINAPI h17c2_read_thread(void *p)
{
    IMFSourceReader *sr = (IMFSourceReader *)p;
    DWORD idx = 0, fl = 0; LONGLONG ts = 0; IMFSample *s = NULL;
    HRESULT hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &s);
    if (s) IMFSample_Release(s);
    return (DWORD)hr;
}

/* =========================================================================
 * Test 3: H17C-2 (GenericSourceReader D3D NV12/YUY2, error prop, SEH, probe, start_over)
 * ========================================================================= */
static void test_h17c2_generic_reader(void)
{
    IMFMediaType *in_mt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    MFCreateStreamDescriptor(0, 1, &in_mt, &sd);
    MFCreatePresentationDescriptor(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    TestStream2 st = { { &g_ts2_vt }, 1, NULL, sd, 0, 0 };
    TestSource2 src = { { &g_tsrc2_vt }, 1, NULL, pd, &st, NULL, NULL };
    MFCreateEventQueue(&st.q);
    MFCreateEventQueue(&src.q);

    FakeD3D11Dev dev;
    FakeD3D11Mgr mgr;
    init_fake_d3d11(&dev, &mgr);

    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 2);
    IMFAttributes_SetUnknown(attrs, &MF_SOURCE_READER_D3D_MANAGER, (IUnknown *)&mgr.iface);
    static const GUID L_MF_SR_ENABLE_ADV_VP = { 0x0f81da2c, 0xb537, 0x4672, { 0xa8,0xb2,0xa6,0x81,0xb1,0x73,0x07,0xa3 } };
    IMFAttributes_SetUINT32(attrs, &L_MF_SR_ENABLE_ADV_VP, 1);

    IMFSourceReader *sr = NULL;
    HRESULT hr = MFCreateSourceReaderFromMediaSource(&src.iface, attrs, &sr);
    IMFAttributes_Release(attrs);
    CHECK(SUCCEEDED(hr) && sr, "H17C-2 MFCreateSourceReaderFromMediaSource hr=0x%08lx", (unsigned long)hr);
    if (sr) {
        /* 2a: NV12 output must allocate DXGI_FORMAT_NV12 (103) without RENDER_TARGET */
        IMFMediaType *nv12 = make_video_mt(&MFVideoFormat_NV12, 4, 4);
        hr = IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, nv12);
        IMFMediaType_Release(nv12);
        CHECK(SUCCEEDED(hr), "H17C-2a SetCurrentMediaType(NV12) hr=0x%08lx", (unsigned long)hr);

        DWORD idx = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &smp);
        CHECK(SUCCEEDED(hr) && smp, "H17C-2a ReadSample(NV12) hr=0x%08lx smp=%p", (unsigned long)hr, (void *)smp);
        CHECK(dev.last_desc.Format == DXGI_FORMAT_NV12, "H17C-2a NV12 texture Format=%u (want %u DXGI_FORMAT_NV12)",
              dev.last_desc.Format, (unsigned)DXGI_FORMAT_NV12);
        CHECK((dev.last_desc.BindFlags & D3D11_BIND_RENDER_TARGET) == 0,
              "H17C-2a NV12 BindFlags=0x%x must not set RENDER_TARGET", dev.last_desc.BindFlags);
        if (smp) IMFSample_Release(smp);

        /* YUY2 output must allocate DXGI_FORMAT_YUY2 (107) */
        IMFMediaType *yuy2 = make_video_mt(&MFVideoFormat_YUY2, 4, 4);
        hr = IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, yuy2);
        IMFMediaType_Release(yuy2);
        CHECK(SUCCEEDED(hr), "H17C-2a SetCurrentMediaType(YUY2) hr=0x%08lx", (unsigned long)hr);
        smp = NULL;
        hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &smp);
        CHECK(SUCCEEDED(hr) && smp, "H17C-2a ReadSample(YUY2) hr=0x%08lx", (unsigned long)hr);
        CHECK(dev.last_desc.Format == DXGI_FORMAT_YUY2, "H17C-2a YUY2 texture Format=%u (want %u DXGI_FORMAT_YUY2)",
              dev.last_desc.Format, (unsigned)DXGI_FORMAT_YUY2);
        if (smp) IMFSample_Release(smp);

        /* 2b: ProcessOutput failure must propagate error (NOT return blank texture S_OK) */
        st.emit_empty_sample = 1;
        smp = (IMFSample *)(uintptr_t)0x1;
        fl = 0;
        hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &smp);
        st.emit_empty_sample = 0;
        CHECK(FAILED(hr) && smp == NULL && (fl & MF_SOURCE_READERF_ERROR),
              "H17C-2b failed vp must not return blank S_OK: hr=0x%08lx fl=0x%lx smp=%p",
              (unsigned long)hr, (unsigned long)fl, (void *)smp);
        if (smp && smp != (IMFSample *)(uintptr_t)0x1) IMFSample_Release(smp);

        /* 2c: SEH inside make_out_sample (CreateTexture2D) must unlock DXGI device & close handle */
        dev.throw_in_create_tex = 1;
        smp = NULL;
        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        if (setjmp(g_seh_jmp) == 0)
            IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &smp);
        g_seh_tid = 0;
        if (smp) IMFSample_Release(smp);
        CHECK(g_seh_caught == 1, "H17C-2c make_out_sample SEH caught=%ld", (long)g_seh_caught);
        CHECK(mgr.lock_held == 0 && mgr.open_handles == 0,
              "H17C-2c make_out_sample SEH leaked lock/handle (%ld/%ld)", (long)mgr.lock_held, (long)mgr.open_handles);

        /* 2d: RO out-pointer must return E_POINTER without crashing */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO");
        if (ro) {
            hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0,
                                            (DWORD *)ro, &fl, &ts, &smp);
            CHECK(hr == E_POINTER, "H17C-2d RO actual ptr hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        /* 2f (R1-F1): sync flags==0 ppSample==NULL -> E_POINTER (Win11 26100 S150-RP-32); PROVIDES_SAMPLES VP must not leak texture */
        {
            void *srex = NULL;
            if (SUCCEEDED(IMFSourceReader_QueryInterface(sr, &L_IID_IMFSourceReaderEx, &srex)) && srex) {
                typedef HRESULT (WINAPI *gtfs_t)(void *, DWORD, DWORD, GUID *, IMFTransform **);
                GUID cat; IMFTransform *vp_t = NULL;
                /* IMFSourceReaderEx::GetTransformForStream is vtable slot 15 */
                if (SUCCEEDED(((gtfs_t)(*(void ***)srex)[15])(srex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &cat, &vp_t)) && vp_t) {
                    IMFTransform_ProcessMessage(vp_t, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&mgr.iface);
                    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, NULL);
                    CHECK(hr == E_POINTER, "H17C-2f sync flags=0 ReadSample(NULL) hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                    LONG refs_before = dev.refs;
                    IMFSample *psmp = NULL;
                    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &psmp);
                    CHECK(SUCCEEDED(hr) && psmp, "H17C-2f PROVIDES_SAMPLES ReadSample hr=0x%08lx", (unsigned long)hr);
                    if (psmp) { IMFSample_Release(psmp); psmp = NULL; }
                    /* VP's texture pool holds at most 1 pooled texture; read 3 more times and verify refs stay bounded (not leaking per frame) */
                    LONG refs_after1 = dev.refs;
                    for (int k = 0; k < 3; k++) {
                        if (SUCCEEDED(IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &psmp)) && psmp) {
                            IMFSample_Release(psmp);
                            psmp = NULL;
                        }
                    }
                    CHECK(dev.refs == refs_after1 && refs_after1 <= refs_before + 1,
                          "H17C-2f PROVIDES_SAMPLES leaked per-frame texture! before=%ld after1=%ld after4=%ld",
                          (long)refs_before, (long)refs_after1, (long)dev.refs);
                    IMFTransform_ProcessMessage(vp_t, MFT_MESSAGE_SET_D3D_MANAGER, 0);
                    IMFTransform_Release(vp_t);
                }
                ((IUnknownVtbl *)(*(void ***)srex))->Release((IUnknown *)srex);
            }
        }

        IMFSourceReader_Release(sr);
    }

    /* 2e: TerminateThread inside source_->Start() must fire start_over (at_end=true) so next ReadSample doesn't deadlock */
    TestStream2 st2 = { { &g_ts2_vt }, 1, NULL, sd, 0, 0 };
    TestSource2 src2 = { { &g_tsrc2_vt }, 1, NULL, pd, &st2, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    MFCreateEventQueue(&st2.q);
    MFCreateEventQueue(&src2.q);
    IMFSourceReader *sr2 = NULL;
    hr = MFCreateSourceReaderFromMediaSource(&src2.iface, NULL, &sr2);
    CHECK(SUCCEEDED(hr) && sr2, "H17C-2e create sr2 hr=0x%08lx", (unsigned long)hr);
    if (sr2) {
        HANDLE th1 = CreateThread(NULL, 0, h17c2_read_thread, sr2, 0, NULL);
        CHECK(WaitForSingleObject(src2.entered_start_ev, 2000) == WAIT_OBJECT_0, "H17C-2e th1 entered Start");
        TerminateThread(th1, 1);
        WaitForSingleObject(th1, 2000);
        CloseHandle(th1);
        CloseHandle(src2.block_start_ev); src2.block_start_ev = NULL;
        CloseHandle(src2.entered_start_ev); src2.entered_start_ev = NULL;

        HANDLE th2 = CreateThread(NULL, 0, h17c2_read_thread, sr2, 0, NULL);
        DWORD w2 = WaitForSingleObject(th2, 2000);
        if (w2 == WAIT_TIMEOUT) TerminateThread(th2, 2);
        DWORD ec2 = (DWORD)E_FAIL;
        GetExitCodeThread(th2, &ec2);
        CloseHandle(th2);
        CHECK(w2 == WAIT_OBJECT_0 && ec2 == (DWORD)S_OK,
              "H17C-2e start_over deadlock! wait=%lu ec=0x%08lx", (unsigned long)w2, (unsigned long)ec2);
        IMFSourceReader_Release(sr2);
    }
    IMFMediaEventQueue_Shutdown(st2.q); IMFMediaEventQueue_Release(st2.q);
    IMFMediaEventQueue_Shutdown(src2.q); IMFMediaEventQueue_Release(src2.q);
    IMFMediaEventQueue_Shutdown(st.q); IMFMediaEventQueue_Release(st.q);
    IMFMediaEventQueue_Shutdown(src.q); IMFMediaEventQueue_Release(src.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(in_mt);
    CHECK(dev.refs == 1, "H17C-2 dev.refs=%ld (want 1)", (long)dev.refs);
}

/* =========================================================================
 * Test 4: H17C-7 (IMFMediaEngineEx::stream off lock_) & SIB-H17AE-15 (shutdown_self_undo)
 * ========================================================================= */
typedef struct EngNotify7 {
    void **vt;
    LONG refs;
    HANDLE loaded_ev;
    IMFMediaEngine *drop_eng_on_rel;
    int throw_on_rel;
} EngNotify7;

static HRESULT WINAPI en7_qi(void *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((EngNotify7 *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI en7_ar(void *T) { return (ULONG)InterlockedIncrement(&((EngNotify7 *)T)->refs); }
static ULONG WINAPI en7_rel(void *T)
{
    EngNotify7 *n = (EngNotify7 *)T;
    LONG r = InterlockedDecrement(&n->refs);
    if (n->drop_eng_on_rel) {
        IMFMediaEngine *e = n->drop_eng_on_rel;
        n->drop_eng_on_rel = NULL;
        IMFMediaEngine_Release(e);
    }
    if (n->throw_on_rel) {
        n->throw_on_rel = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI en7_notify(void *T, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    EngNotify7 *n = (EngNotify7 *)T;
    (void)p1; (void)p2;
    if ((ev == MF_MEDIA_ENGINE_EVENT_LOADEDDATA || ev == MF_MEDIA_ENGINE_EVENT_CANPLAY ||
         ev == MF_MEDIA_ENGINE_EVENT_ERROR) && n->loaded_ev)
        SetEvent(n->loaded_ev);
    return S_OK;
}
static void *g_en7_vt[4] = { (void *)en7_qi, (void *)en7_ar, (void *)en7_rel, (void *)en7_notify };

/* Wrapping IMFPresentationDescriptor that re-enters IMFMediaEngineEx::IsProtected inside GetStreamDescriptorCount */
typedef struct ReentPD {
    void **vt;
    LONG refs;
    IMFPresentationDescriptor *inner;
    IMFMediaEngineEx *eng_ex;
    volatile LONG reenter_armed;
    volatile LONG reenter_ok;
    volatile LONG throw_on_get_sd;
} ReentPD;

static ReentPD *g_rpd = NULL;

static HRESULT WINAPI rpd_qi(void *T, REFIID r, void **o)
{
    ReentPD *p = (ReentPD *)T;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFPresentationDescriptor)) {
        InterlockedIncrement(&p->refs); *o = p; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rpd_ar(void *T) { return (ULONG)InterlockedIncrement(&((ReentPD *)T)->refs); }
static ULONG WINAPI rpd_rel(void *T) { return (ULONG)InterlockedDecrement(&((ReentPD *)T)->refs); }
static HRESULT WINAPI rpd_get_count(void *T, DWORD *n)
{
    ReentPD *p = (ReentPD *)T;
    if (p->reenter_armed && p->eng_ex) {
        BOOL prot = TRUE;
        HRESULT hr = IMFMediaEngineEx_IsProtected(p->eng_ex, &prot);
        if (hr == S_OK && prot == FALSE) InterlockedIncrement(&p->reenter_ok);
    }
    return IMFPresentationDescriptor_GetStreamDescriptorCount(p->inner, n);
}
static HRESULT WINAPI rpd_get_sd(void *T, DWORD i, BOOL *sel, IMFStreamDescriptor **sd)
{
    ReentPD *p = (ReentPD *)T;
    if (InterlockedCompareExchange(&p->throw_on_get_sd, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return IMFPresentationDescriptor_GetStreamDescriptorByIndex(p->inner, i, sel, sd);
}
static HRESULT WINAPI rpd_sel(void *T, DWORD i) { return IMFPresentationDescriptor_SelectStream(((ReentPD *)T)->inner, i); }
static HRESULT WINAPI rpd_desel(void *T, DWORD i) { return IMFPresentationDescriptor_DeselectStream(((ReentPD *)T)->inner, i); }
static HRESULT WINAPI rpd_clone(void *T, IMFPresentationDescriptor **o) { return IMFPresentationDescriptor_Clone(((ReentPD *)T)->inner, o); }
static HRESULT WINAPI rpd_get_u32(void *T, REFGUID k, UINT32 *v) { return IMFPresentationDescriptor_GetUINT32(((ReentPD *)T)->inner, k, v); }
static HRESULT WINAPI rpd_get_u64(void *T, REFGUID k, UINT64 *v) { return IMFPresentationDescriptor_GetUINT64(((ReentPD *)T)->inner, k, v); }
static HRESULT WINAPI rpd_get_item(void *T, REFGUID k, PROPVARIANT *v) { return IMFPresentationDescriptor_GetItem(((ReentPD *)T)->inner, k, v); }
static HRESULT WINAPI rpd_fail(void *T) { (void)T; return E_NOTIMPL; }
static void *g_rpd_vt[38];

/* Minimal IMFMediaSource + IMFSchemeHandler + IMFActivate for MFRegisterLocalSchemeHandler */
typedef struct EngSrc7 {
    IMFMediaSource iface;
    LONG refs;
    IMFMediaEventQueue *q;
    ReentPD *rpd;
} EngSrc7;

static HRESULT WINAPI es7_qi(IMFMediaSource *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        InterlockedIncrement(&((EngSrc7 *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI es7_ar(IMFMediaSource *T) { return (ULONG)InterlockedIncrement(&((EngSrc7 *)T)->refs); }
static ULONG WINAPI es7_rel(IMFMediaSource *T) { return (ULONG)InterlockedDecrement(&((EngSrc7 *)T)->refs); }
static HRESULT WINAPI es7_ge(IMFMediaSource *T, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((EngSrc7 *)T)->q, f, e); }
static HRESULT WINAPI es7_bge(IMFMediaSource *T, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((EngSrc7 *)T)->q, c, s); }
static HRESULT WINAPI es7_ege(IMFMediaSource *T, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((EngSrc7 *)T)->q, r, e); }
static HRESULT WINAPI es7_qe(IMFMediaSource *T, MediaEventType m, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((EngSrc7 *)T)->q, m, g, hr, v); }
static HRESULT WINAPI es7_chars(IMFMediaSource *T, DWORD *c) { (void)T; *c = MFMEDIASOURCE_CAN_SEEK; return S_OK; }
static HRESULT WINAPI es7_cpd(IMFMediaSource *T, IMFPresentationDescriptor **o)
{
    EngSrc7 *s = (EngSrc7 *)T;
    InterlockedIncrement(&s->rpd->refs);
    *o = (IMFPresentationDescriptor *)s->rpd;
    return S_OK;
}
static HRESULT WINAPI es7_start(IMFMediaSource *T, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    EngSrc7 *s = (EngSrc7 *)T; (void)pd; (void)fmt; (void)pos;
    IMFMediaEventQueue_QueueEventParamVar(s->q, MESourceStarted, &L_GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT WINAPI es7_ok(IMFMediaSource *T) { (void)T; return S_OK; }
static IMFMediaSourceVtbl g_es7_vt = {
    es7_qi, es7_ar, es7_rel, es7_ge, es7_bge, es7_ege, es7_qe,
    es7_chars, es7_cpd, es7_start, es7_ok, es7_ok, es7_ok
};

typedef struct SchemeH7 {
    void **vt;
    LONG refs;
    EngSrc7 *src;
} SchemeH7;

static HRESULT WINAPI sh7_qi(void *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMFByteStreamHandler)) {
        InterlockedIncrement(&((SchemeH7 *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sh7_ar(void *T) { return (ULONG)InterlockedIncrement(&((SchemeH7 *)T)->refs); }
static ULONG WINAPI sh7_rel(void *T) { return (ULONG)InterlockedDecrement(&((SchemeH7 *)T)->refs); }
static HRESULT WINAPI sh7_begin(void *T, IMFByteStream *bs, LPCWSTR url, DWORD fl, IPropertyStore *ps, IUnknown **cancel, IMFAsyncCallback *cb, IUnknown *st)
{
    SchemeH7 *h = (SchemeH7 *)T; (void)bs; (void)url; (void)fl; (void)ps;
    if (cancel) *cancel = NULL;
    IMFAsyncResult *ar = NULL;
    MFCreateAsyncResult((IUnknown *)&h->src->iface, cb, st, &ar);
    IMFAsyncResult_SetStatus(ar, S_OK);
    IMFAsyncCallback_Invoke(cb, ar);
    IMFAsyncResult_Release(ar);
    return S_OK;
}
static HRESULT WINAPI sh7_end(void *T, IMFAsyncResult *ar, MF_OBJECT_TYPE *ot, IUnknown **obj)
{
    (void)T;
    *ot = MF_OBJECT_MEDIASOURCE;
    return IMFAsyncResult_GetObject(ar, obj);
}
static HRESULT WINAPI sh7_cancel(void *T, IUnknown *c) { (void)T; (void)c; return S_OK; }
static HRESULT WINAPI sh7_maxb(void *T, QWORD *qw) { (void)T; *qw = 0; return S_OK; }
static void *g_sh7_vt[7] = { (void *)sh7_qi, (void *)sh7_ar, (void *)sh7_rel, (void *)sh7_begin, (void *)sh7_end, (void *)sh7_cancel, (void *)sh7_maxb };

typedef struct SchemeAct7 {
    void **vt;
    LONG refs;
    SchemeH7 *sh;
} SchemeAct7;

static HRESULT WINAPI sa7_qi(void *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFActivate)) {
        InterlockedIncrement(&((SchemeAct7 *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sa7_ar(void *T) { return (ULONG)InterlockedIncrement(&((SchemeAct7 *)T)->refs); }
static ULONG WINAPI sa7_rel(void *T) { return (ULONG)InterlockedDecrement(&((SchemeAct7 *)T)->refs); }
static HRESULT WINAPI sa7_act(void *T, REFIID riid, void **ppv) { return sh7_qi(((SchemeAct7 *)T)->sh, riid, ppv); }
static HRESULT WINAPI sa7_ok(void *T) { (void)T; return S_OK; }
static void *g_sa7_vt[36];

struct h17c7_thr_ctx { IMFMediaEngineEx *ex; HRESULT hr_sel, hr_attr, hr_set; };
static DWORD WINAPI h17c7_stream_thread(void *p)
{
    struct h17c7_thr_ctx *c = (struct h17c7_thr_ctx *)p;
    BOOL en = FALSE;
    c->hr_sel = IMFMediaEngineEx_GetStreamSelection(c->ex, 0, &en);
    PROPVARIANT pv; PropVariantInit(&pv);
    c->hr_attr = IMFMediaEngineEx_GetStreamAttribute(c->ex, 0, &MF_SD_STREAM_NAME, &pv);
    PropVariantClear(&pv);
    c->hr_set = IMFMediaEngineEx_SetStreamSelection(c->ex, 0, TRUE);
    return 0;
}

static void test_h17c7_mfengine_and_sib15(void)
{
    if (!g_rpd_vt[0]) {
        for (int i = 0; i < 38; i++) g_rpd_vt[i] = (void *)rpd_fail;
        g_rpd_vt[0] = (void *)rpd_qi; g_rpd_vt[1] = (void *)rpd_ar; g_rpd_vt[2] = (void *)rpd_rel;
        g_rpd_vt[3] = (void *)rpd_get_item;
        g_rpd_vt[7] = (void *)rpd_get_u32;
        g_rpd_vt[8] = (void *)rpd_get_u64;
        g_rpd_vt[33] = (void *)rpd_get_count;
        g_rpd_vt[34] = (void *)rpd_get_sd;
        g_rpd_vt[35] = (void *)rpd_sel;
        g_rpd_vt[36] = (void *)rpd_desel;
        g_rpd_vt[37] = (void *)rpd_clone;
        for (int i = 0; i < 36; i++) g_sa7_vt[i] = (void *)sa7_ok;
        g_sa7_vt[0] = (void *)sa7_qi; g_sa7_vt[1] = (void *)sa7_ar; g_sa7_vt[2] = (void *)sa7_rel;
        g_sa7_vt[33] = (void *)sa7_act;
    }

    IMFMediaType *amt = NULL;
    MFCreateMediaType(&amt);
    IMFMediaType_SetGUID(amt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(amt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    MFCreateStreamDescriptor(0, 1, &amt, &sd);
    {
        IMFMediaTypeHandler *th = NULL;
        if (SUCCEEDED(IMFStreamDescriptor_GetMediaTypeHandler(sd, &th)) && th) {
            IMFMediaTypeHandler_SetCurrentMediaType(th, amt);
            IMFMediaTypeHandler_Release(th);
        }
    }
    IMFStreamDescriptor_SetString(sd, &MF_SD_STREAM_NAME, L"main");
    MFCreatePresentationDescriptor(1, &sd, &pd);
    IMFPresentationDescriptor_SelectStream(pd, 0);

    ReentPD rpd = { g_rpd_vt, 1, pd, NULL, 0, 0, 0 };
    g_rpd = &rpd;
    EngSrc7 src = { { &g_es7_vt }, 1, NULL, &rpd };
    MFCreateEventQueue(&src.q);
    SchemeH7 sh = { g_sh7_vt, 1, &src };
    SchemeAct7 sa = { g_sa7_vt, 1, &sh };
    typedef HRESULT (WINAPI *reg_bsh_t)(LPCWSTR, LPCWSTR, IMFActivate *);
    HMODULE hplat = GetModuleHandleA("mfplat.dll");
    reg_bsh_t pRegBSH = hplat ? (reg_bsh_t)(void *)GetProcAddress(hplat, "MFRegisterLocalByteStreamHandler") : NULL;
    CHECK(pRegBSH && SUCCEEDED(pRegBSH(L".h17wav", NULL, (IMFActivate *)&sa)), "H17C-7 MFRegisterLocalByteStreamHandler");

    /* Build a tiny valid PCM WAV in a temp IMFByteStream so Engine::probe succeeds and open_session uses .h17wav */
    IMFByteStream *wav_bs = NULL;
    MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, &wav_bs);
    if (wav_bs) {
        static const BYTE wav_hdr[60] = {
            'R','I','F','F', 52,0,0,0, 'W','A','V','E',
            'f','m','t',' ', 16,0,0,0, 1,0, 2,0, 0x80,0xBB,0,0, 0x00,0xEE,0x02,0, 4,0, 16,0,
            'd','a','t','a', 16,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
        };
        ULONG wr = 0;
        IMFByteStream_Write(wav_bs, wav_hdr, sizeof(wav_hdr), &wr);
        IMFByteStream_SetCurrentPosition(wav_bs, 0);
    }

    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_MFMediaEngineCF, NULL, CLSCTX_INPROC_SERVER, &L_IID_IMFMediaEngineCF, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf, "H17C-7 CoCreate MFMediaEngineClassFactory hr=0x%08lx", (unsigned long)hr);
    if (cf) {
        EngNotify7 notify = { g_en7_vt, 1, CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0 };
        IMFAttributes *a = NULL;
        MFCreateAttributes(&a, 2);
        IMFAttributes_SetUnknown(a, &L_MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify);
        IMFMediaEngine *eng = NULL;
        hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, a, &eng);
        IMFAttributes_Release(a);
        CHECK(SUCCEEDED(hr) && eng, "H17C-7 CreateInstance hr=0x%08lx", (unsigned long)hr);
        if (eng) {
            IMFMediaEngineEx *ex = NULL;
            IMFMediaEngine_QueryInterface(eng, &L_IID_IMFMediaEngineEx, (void **)&ex);
            CHECK(ex != NULL, "H17C-7 QI IMFMediaEngineEx");
            if (ex) {
                BSTR url = SysAllocString(L"test.h17wav");
                IMFMediaEngineEx_SetSourceFromByteStream(ex, wav_bs, url);
                SysFreeString(url);
                WaitForSingleObject(notify.loaded_ev, 2500);

                /* 4a: Re-entrant call into Engine::lock_ inside IMFPresentationDescriptor::GetStreamDescriptorCount */
                rpd.eng_ex = ex;
                rpd.reenter_armed = 1;
                struct h17c7_thr_ctx tc = { ex, E_FAIL, E_FAIL, E_FAIL };
                HANDLE th = CreateThread(NULL, 0, h17c7_stream_thread, &tc, 0, NULL);
                DWORD w = WaitForSingleObject(th, 2000);
                if (w == WAIT_TIMEOUT) TerminateThread(th, 1);
                CloseHandle(th);
                rpd.reenter_armed = 0;
                CHECK(w == WAIT_OBJECT_0, "H17C-7 Engine::stream() DEADLOCKED on re-entrant IsProtected!");
                CHECK(SUCCEEDED(tc.hr_sel) && SUCCEEDED(tc.hr_attr) && SUCCEEDED(tc.hr_set) && rpd.reenter_ok >= 3,
                      "H17C-7 stream calls hr=(0x%08lx,0x%08lx,0x%08lx) reenter_ok=%ld",
                      (unsigned long)tc.hr_sel, (unsigned long)tc.hr_attr, (unsigned long)tc.hr_set, (long)rpd.reenter_ok);

                /* SEH inside GetStreamDescriptorByIndex must not leave lock_ held or leak pd */
                rpd.throw_on_get_sd = 1;
                BOOL en = FALSE;
                g_seh_tid = GetCurrentThreadId();
                g_seh_caught = 0;
                if (setjmp(g_seh_jmp) == 0)
                    IMFMediaEngineEx_GetStreamSelection(ex, 0, &en);
                g_seh_tid = 0;
                CHECK(g_seh_caught == 1, "H17C-7 SEH caught=%ld", (long)g_seh_caught);
                BOOL prot = TRUE;
                CHECK(IMFMediaEngineEx_IsProtected(ex, &prot) == S_OK && !prot, "H17C-7 lock_ usable after SEH");
                IMFMediaEngineEx_Release(ex);
            }
            IMFMediaEngine_Shutdown(eng);
            IMFMediaEngine_Release(eng);
        }
        CloseHandle(notify.loaded_ev);

        /* 4b (SIB-H17AE-15): Shutdown() where notify->Release() drops last Engine ref AND raises SEH.
         * Before fix, shutdown_self_undo ran under tt_nosuspend >= 1 (at_end=true) calling e->gone().
         * After fix, self_undo runs off tt_nosuspend and thread remains suspendable! */
        EngNotify7 notify2 = { g_en7_vt, 1, NULL, NULL, 0 };
        MFCreateAttributes(&a, 2);
        IMFAttributes_SetUnknown(a, &L_MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify2);
        IMFMediaEngine *eng2 = NULL;
        hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, a, &eng2);
        IMFAttributes_Release(a);
        CHECK(SUCCEEDED(hr) && eng2, "SIB-H17AE-15 CreateInstance hr=0x%08lx", (unsigned long)hr);
        if (eng2) {
            notify2.drop_eng_on_rel = eng2;
            notify2.throw_on_rel = 1;
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            if (setjmp(g_seh_jmp) == 0)
                IMFMediaEngine_Shutdown(eng2);
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "SIB-H17AE-15 Shutdown notify SEH caught=%ld", (long)g_seh_caught);
            CHECK(can_suspend_self_from_helper(), "SIB-H17AE-15 thread still suspendable (tt_nosuspend == 0)");
        }
        IMFMediaEngineClassFactory_Release(cf);
    }
    if (wav_bs) IMFByteStream_Release(wav_bs);
    IMFMediaEventQueue_Shutdown(src.q); IMFMediaEventQueue_Release(src.q);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(amt);
}

/* =========================================================================
 * Test 5: H17C-8 (VMR9 VideoRenderer::init_device FilterPin + CallRefs + AppCall)
 * ========================================================================= */
typedef struct FakeSurf9 {
    void **vt;
    LONG refs;
} FakeSurf9;
static HRESULT WINAPI fs9_qi(void *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((FakeSurf9 *)T)->refs); *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs9_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeSurf9 *)T)->refs); }
static ULONG WINAPI fs9_rel(void *T) { return (ULONG)InterlockedDecrement(&((FakeSurf9 *)T)->refs); }
static void *g_fs9_vt[16];

typedef struct FakeAP9 {
    void **vt;
    LONG refs;
    FakeSurf9 *surf0;
    int throw_on_get1;
    IBaseFilter *drop_vmr_in_init;
    int init_calls;
} FakeAP9;

static HRESULT WINAPI ap9_qi(void *T, REFIID r, void **o)
{
    FakeAP9 *a = (FakeAP9 *)T;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IVMRSurfaceAlloc9)) {
        InterlockedIncrement(&a->refs); *o = a; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ap9_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeAP9 *)T)->refs); }
static ULONG WINAPI ap9_rel(void *T) { return (ULONG)InterlockedDecrement(&((FakeAP9 *)T)->refs); }
static HRESULT WINAPI ap9_init(void *T, DWORD_PTR id, void *info, DWORD *n)
{
    FakeAP9 *a = (FakeAP9 *)T;
    (void)id; (void)info;
    a->init_calls++;
    if (a->drop_vmr_in_init) {
        IBaseFilter *f = a->drop_vmr_in_init;
        a->drop_vmr_in_init = NULL;
        IBaseFilter_Release(f);
    }
    *n = 2;
    return S_OK;
}
static HRESULT WINAPI ap9_term(void *T, DWORD_PTR id) { (void)T; (void)id; return S_OK; }
static HRESULT WINAPI ap9_get(void *T, DWORD_PTR id, DWORD idx, DWORD fl, void **out)
{
    FakeAP9 *a = (FakeAP9 *)T; (void)id; (void)fl;
    if (idx == 0) {
        InterlockedIncrement(&a->surf0->refs);
        *out = a->surf0;
        return S_OK;
    }
    if (idx == 1 && a->throw_on_get1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI ap9_advise(void *T, void *n) { (void)T; (void)n; return S_OK; }
static void *g_ap9_vt[7] = {
    (void *)ap9_qi, (void *)ap9_ar, (void *)ap9_rel,
    (void *)ap9_init, (void *)ap9_term, (void *)ap9_get, (void *)ap9_advise
};

static void test_h17c8_vmr9_init_device(void)
{
    if (!g_fs9_vt[0]) {
        for (int i = 0; i < 16; i++) g_fs9_vt[i] = (void *)ft_noop;
        g_fs9_vt[0] = (void *)fs9_qi; g_fs9_vt[1] = (void *)fs9_ar; g_fs9_vt[2] = (void *)fs9_rel;
    }
    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr);
    CHECK(SUCCEEDED(hr) && vmr, "H17C-8 CoCreate VMR9 hr=0x%08lx", (unsigned long)hr);
    if (!vmr) return;

    void *cfg = NULL, *an = NULL;
    IBaseFilter_QueryInterface(vmr, &L_IID_IVMRFilterConfig9, &cfg);
    CHECK(cfg != NULL, "H17C-8 VMR9 config QI");
    if (cfg) {
        /* SetRenderingMode(VMR9Mode_Renderless = 4) -> vtable slot 8 (must be called before QI IVMRSurfaceAllocatorNotify9) */
        typedef HRESULT (WINAPI *set_mode_t)(void *, DWORD);
        ((set_mode_t)(*(void ***)cfg)[8])(cfg, 4);
        IBaseFilter_QueryInterface(vmr, &L_IID_IVMRAllocNotify9, &an);
    }
    CHECK(cfg && an, "H17C-8 VMR9 notify QI");
    if (cfg && an) {

        FakeSurf9 surf0 = { g_fs9_vt, 1 };
        FakeAP9 ap = { g_ap9_vt, 1, &surf0, 1, NULL, 0 };
        /* AdviseSurfaceAllocator(id, ap) -> vtable slot 3 */
        typedef HRESULT (WINAPI *advise_t)(void *, DWORD_PTR, void *);
        hr = ((advise_t)(*(void ***)an)[3])(an, 1, &ap);
        CHECK(SUCCEEDED(hr), "H17C-8 AdviseSurfaceAllocator hr=0x%08lx", (unsigned long)hr);

        /* Get input pin -> IMemInputPin -> GetAllocator -> SetProperties(cBuffers=2) triggers init_device(2) */
        IEnumPins *ep = NULL;
        IPin *pin = NULL;
        if (SUCCEEDED(IBaseFilter_EnumPins(vmr, &ep)) && ep) {
            ULONG got = 0;
            IEnumPins_Next(ep, 1, &pin, &got);
            IEnumPins_Release(ep);
        }
        IMemInputPin *mip = NULL;
        IMemAllocator *alloc = NULL;
        if (pin) {
            IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mip);
            if (mip) IMemInputPin_GetAllocator(mip, &alloc);
        }
        CHECK(alloc != NULL, "H17C-8 VmrAllocator acquired");
        if (alloc) {
            LONG ap_refs_before = ap.refs;
            ALLOCATOR_PROPERTIES req = { 2, 1024, 1, 0 }, act = { 0, 0, 0, 0 };
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            if (setjmp(g_seh_jmp) == 0)
                IMemAllocator_SetProperties(alloc, &req, &act);
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "H17C-8 GetSurface(1) SEH caught=%ld", (long)g_seh_caught);
            CHECK(surf0.refs == 1, "H17C-8 surf0 LEAKED on init_device SEH! refs=%ld (want 1)", (long)surf0.refs);
            CHECK(ap.refs == ap_refs_before, "H17C-8 alloc_b LEAKED on init_device SEH! refs=%ld (want %ld)",
                  (long)ap.refs, (long)ap_refs_before);
            IMemAllocator_Release(alloc);
        }
        if (mip) IMemInputPin_Release(mip);
        if (pin) IPin_Release(pin);
        ((IUnknownVtbl *)(*(void ***)an))->Release((IUnknown *)an);
        ((IUnknownVtbl *)(*(void ***)cfg))->Release((IUnknown *)cfg);
    }
    IBaseFilter_Release(vmr);

    /* 8b (R1-F7): Release caller's VMR9 ref inside InitializeDevice -> FilterPin prevents UAF */
    IBaseFilter *vmr2 = NULL;
    if (SUCCEEDED(CoCreateInstance(&L_CLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr2)) && vmr2) {
        void *cfg2 = NULL, *an2 = NULL;
        IBaseFilter_QueryInterface(vmr2, &L_IID_IVMRFilterConfig9, &cfg2);
        if (cfg2) {
            typedef HRESULT (WINAPI *set_mode_t)(void *, DWORD);
            ((set_mode_t)(*(void ***)cfg2)[8])(cfg2, 4);
            IBaseFilter_QueryInterface(vmr2, &L_IID_IVMRAllocNotify9, &an2);
            ((IUnknownVtbl *)(*(void ***)cfg2))->Release((IUnknown *)cfg2);
        }
        if (an2) {
            FakeSurf9 surf2 = { g_fs9_vt, 1 };
            FakeAP9 ap2 = { g_ap9_vt, 1, &surf2, 0, vmr2, 0 };
            typedef HRESULT (WINAPI *advise_t)(void *, DWORD_PTR, void *);
            ((advise_t)(*(void ***)an2)[3])(an2, 2, &ap2);
            ((IUnknownVtbl *)(*(void ***)an2))->Release((IUnknown *)an2);
            IEnumPins *ep2 = NULL; IPin *pin2 = NULL; IMemInputPin *mip2 = NULL; IMemAllocator *alloc2 = NULL;
            if (SUCCEEDED(IBaseFilter_EnumPins(vmr2, &ep2)) && ep2) {
                ULONG got = 0; IEnumPins_Next(ep2, 1, &pin2, &got); IEnumPins_Release(ep2);
            }
            if (pin2) {
                IPin_QueryInterface(pin2, &IID_IMemInputPin, (void **)&mip2);
                if (mip2) { IMemInputPin_GetAllocator(mip2, &alloc2); IMemInputPin_Release(mip2); }
                IPin_Release(pin2);
            }
            if (alloc2) {
                ALLOCATOR_PROPERTIES req = { 1, 1024, 1, 0 }, act = { 0, 0, 0, 0 };
                hr = IMemAllocator_SetProperties(alloc2, &req, &act);
                CHECK(SUCCEEDED(hr) && ap2.init_calls == 1 && ap2.drop_vmr_in_init == NULL,
                      "H17C-8b FilterPin self-release in init_device hr=0x%08lx calls=%d", (unsigned long)hr, ap2.init_calls);
                IMemAllocator_Release(alloc2);
            } else {
                IBaseFilter_Release(vmr2);
            }
            CHECK(surf2.refs == 1 && ap2.refs == 1, "H17C-8b post-destroy refs surf=%ld ap=%ld", (long)surf2.refs, (long)ap2.refs);
        } else {
            IBaseFilter_Release(vmr2);
        }
    }
}

/* =========================================================================
 * Custom DMO for SIB-H17AE-13 (dsound release_fx_vec_unwind) & H17C-3 (SetFX exit)
 * ========================================================================= */
typedef struct FakeDmo13 FakeDmo13;
typedef struct FakeDmoIP13 {
    void **vt;
    FakeDmo13 *owner;
} FakeDmoIP13;

struct FakeDmo13 {
    void **vt;
    FakeDmoIP13 ip;
    LONG refs;
    int throw_on_rel;
    int block_in_process;
    LONG rel_count;
};

static FakeDmo13 g_dmo_slots[2];
static int g_dmo_next = 0;
static HANDLE g_dmo_proc_entered = NULL;
static HANDLE g_dmo_proc_block = NULL;

static HRESULT WINAPI dmo13_qi(void *T, REFIID r, void **o)
{
    FakeDmo13 *d = (FakeDmo13 *)T;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMediaObject)) {
        InterlockedIncrement(&d->refs); *o = d; return S_OK;
    }
    if (IsEqualIID(r, &L_IID_IMediaObjectInPlace)) {
        InterlockedIncrement(&d->refs); *o = &d->ip; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmo13_ar(void *T) { return (ULONG)InterlockedIncrement(&((FakeDmo13 *)T)->refs); }
static ULONG WINAPI dmo13_rel(void *T)
{
    FakeDmo13 *d = (FakeDmo13 *)T;
    InterlockedIncrement(&d->rel_count);
    LONG r = InterlockedDecrement(&d->refs);
    if (r == 0 && d->throw_on_rel) {
        d->throw_on_rel = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT WINAPI dmo13_ok(void *T) { (void)T; return S_OK; }
static HRESULT WINAPI dmo13_get_sc(void *T, DWORD *in_c, DWORD *out_c) { (void)T; *in_c = 1; *out_c = 1; return S_OK; }
static HRESULT WINAPI dmo13_set_type(void *T, DWORD i, const void *mt, DWORD fl) { (void)T; (void)i; (void)mt; (void)fl; return S_OK; }
static void *g_dmo13_vt[20];

static HRESULT WINAPI dmoip13_qi(void *T, REFIID r, void **o) { return dmo13_qi(((FakeDmoIP13 *)T)->owner, r, o); }
static ULONG WINAPI dmoip13_ar(void *T) { return dmo13_ar(((FakeDmoIP13 *)T)->owner); }
static ULONG WINAPI dmoip13_rel(void *T) { return dmo13_rel(((FakeDmoIP13 *)T)->owner); }
static HRESULT WINAPI dmoip13_proc(void *T, ULONG sz, BYTE *data, REFERENCE_TIME ref, DWORD fl)
{
    FakeDmo13 *d = ((FakeDmoIP13 *)T)->owner;
    (void)sz; (void)data; (void)ref; (void)fl;
    if (d->block_in_process) {
        if (g_dmo_proc_entered) SetEvent(g_dmo_proc_entered);
        if (g_dmo_proc_block) WaitForSingleObject(g_dmo_proc_block, 15000);
    }
    return S_OK;
}
static HRESULT WINAPI dmoip13_clone(void *T, void **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dmoip13_lat(void *T, REFERENCE_TIME *l) { (void)T; *l = 0; return S_OK; }
static void *g_dmoip13_vt[6] = {
    (void *)dmoip13_qi, (void *)dmoip13_ar, (void *)dmoip13_rel,
    (void *)dmoip13_proc, (void *)dmoip13_clone, (void *)dmoip13_lat
};

static HRESULT WINAPI cf13_qi(IClassFactory *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf13_ar(IClassFactory *T) { (void)T; return 2; }
static ULONG WINAPI cf13_rel(IClassFactory *T) { (void)T; return 1; }
static HRESULT WINAPI cf13_create(IClassFactory *T, IUnknown *outer, REFIID r, void **o)
{
    (void)T; (void)outer;
    FakeDmo13 *d = &g_dmo_slots[g_dmo_next++ & 1];
    return dmo13_qi(d, r, o);
}
static HRESULT WINAPI cf13_lock(IClassFactory *T, BOOL f) { (void)T; (void)f; return S_OK; }
static IClassFactoryVtbl g_cf13_vt = { cf13_qi, cf13_ar, cf13_rel, cf13_create, cf13_lock };
static IClassFactory g_cf13 = { &g_cf13_vt };

static void init_dmo13_vt(void)
{
    if (g_dmo13_vt[0]) return;
    for (int i = 0; i < 20; i++) g_dmo13_vt[i] = (void *)dmo13_ok;
    g_dmo13_vt[0] = (void *)dmo13_qi;
    g_dmo13_vt[1] = (void *)dmo13_ar;
    g_dmo13_vt[2] = (void *)dmo13_rel;
    g_dmo13_vt[3] = (void *)dmo13_get_sc;
    g_dmo13_vt[8] = (void *)dmo13_set_type;
    g_dmo13_vt[9] = (void *)dmo13_set_type;
}

static void test_sib_h17ae13_dsound_fx(void)
{
    init_dmo13_vt();
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&L_CLSID_H17_DMO, (IUnknown *)&g_cf13, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "SIB-H17AE-13 CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);

    IDirectSound8 *ds = NULL;
    hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(SUCCEEDED(hr) && ds, "SIB-H17AE-13 DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (ds) {
        IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
        WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        DSBUFFERDESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        desc.dwBufferBytes = 48000 * 4 / 5;
        desc.lpwfxFormat = &wfx;
        IDirectSoundBuffer *b = NULL;
        IDirectSoundBuffer8 *b8 = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &b, NULL);
        if (SUCCEEDED(hr) && b) {
            IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8);
            IDirectSoundBuffer_Release(b);
        }
        CHECK(b8 != NULL, "SIB-H17AE-13 CreateSoundBuffer8");
        if (b8) {
            memset(g_dmo_slots, 0, sizeof(g_dmo_slots));
            g_dmo_slots[0].vt = g_dmo13_vt; g_dmo_slots[0].ip.vt = g_dmoip13_vt; g_dmo_slots[0].ip.owner = &g_dmo_slots[0];
            g_dmo_slots[1].vt = g_dmo13_vt; g_dmo_slots[1].ip.vt = g_dmoip13_vt; g_dmo_slots[1].ip.owner = &g_dmo_slots[1];
            g_dmo_next = 0;

            DSEFFECTDESC fx[2];
            memset(fx, 0, sizeof(fx));
            fx[0].dwSize = sizeof(DSEFFECTDESC); fx[0].guidDSFXClass = L_CLSID_H17_DMO;
            fx[1].dwSize = sizeof(DSEFFECTDESC); fx[1].guidDSFXClass = L_CLSID_H17_DMO;
            DWORD res[2] = { 0, 0 };
            hr = IDirectSoundBuffer8_SetFX(b8, 2, fx, res);
            CHECK(SUCCEEDED(hr), "SIB-H17AE-13 SetFX(2) hr=0x%08lx", (unsigned long)hr);

            /* Arm DMO #1 (popped first from vector back!) to raise SEH on final Release during SetFX(0).
             * Before fix, release_fx_vec_unwind ran as at_end=true under tt_nosuspend >= 1, and when DMO #0
             * ALSO raises or finishes, tt_nosuspend leaked on nested unwind! */
            g_dmo_slots[1].throw_on_rel = 1;
            g_dmo_slots[0].throw_on_rel = 1;
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            if (setjmp(g_seh_jmp) == 0)
                IDirectSoundBuffer8_SetFX(b8, 0, NULL, NULL);
            g_seh_tid = 0;
            CHECK(g_seh_caught == 2, "SIB-H17AE-13 SetFX(0) SEH caught=%ld (want 2: both DMOs unwound)", (long)g_seh_caught);
            CHECK(g_dmo_slots[0].refs == 0 && g_dmo_slots[1].refs == 0,
                  "SIB-H17AE-13 DMO refs leaked: (%ld, %ld)", (long)g_dmo_slots[0].refs, (long)g_dmo_slots[1].refs);
            /* CRITICAL: on golden, nested SEH unwind from DMO #0 inside at_end=true skipped tt_nosuspend_leave()
             * permanently! Verify another thread can still SuspendThread this thread! */
            CHECK(can_suspend_self_from_helper(),
                  "SIB-H17AE-13 tt_nosuspend LEAKED by at_end=true guest Release() unwind!");
            IDirectSoundBuffer8_Release(b8);
        }
        IDirectSound8_Release(ds);
    }
    if (cookie) CoRevokeClassObject(cookie);
}

/* =========================================================================
 * Test 6: H17C-3 (ExitProcess / DLL_PROCESS_DETACH hang tests)
 * ========================================================================= */
static void test_h17c3_exit_hangs(void)
{
    DWORD code = 0;
    int ok = run_child("--exit-dsound", 2500, &code);
    CHECK(ok && code == 0, "H17C-3 dsound Device::shutdown ExitProcess hung/failed! ok=%d code=%lu", ok, (unsigned long)code);

    ok = run_child("--exit-dscap", 2500, &code);
    CHECK(ok && code == 0, "H17C-3 dsound_capture ~CaptureBuffer ExitProcess hung/failed! ok=%d code=%lu", ok, (unsigned long)code);

    ok = run_child("--exit-dshow", 2500, &code);
    CHECK(ok && code == 0, "H17C-3 dshow_source AsyncReader::WaitForNext ExitProcess hung/failed! ok=%d code=%lu", ok, (unsigned long)code);

    ok = run_child("--exit-dsfx", 2500, &code);
    CHECK(ok && code == 0, "H17C-3 dsound Buffer::SetFX ExitProcess hung/failed! ok=%d code=%lu", ok, (unsigned long)code);
}

/* =========================================================================
 * Test 7: H17C-10 (avrt AvRtCreateThreadOrderingGroupExW/A probe & error parity)
 * ========================================================================= */
static void test_h17c10_avrt(void)
{
    HMODULE hav = LoadLibraryA("avrt.dll");
    CHECK(hav != NULL, "H17C-10 LoadLibrary(avrt.dll)");
    if (!hav) return;

    typedef BOOL (WINAPI *fn_exw)(HANDLE *, LARGE_INTEGER *, GUID *, LARGE_INTEGER *, LPCWSTR);
    typedef BOOL (WINAPI *fn_exa)(HANDLE *, LARGE_INTEGER *, GUID *, LARGE_INTEGER *, LPCSTR);
    typedef BOOL (WINAPI *fn_del)(HANDLE);
    fn_exw pExW = (fn_exw)(void *)GetProcAddress(hav, "AvRtCreateThreadOrderingGroupExW");
    fn_exa pExA = (fn_exa)(void *)GetProcAddress(hav, "AvRtCreateThreadOrderingGroupExA");
    fn_del pDel = (fn_del)(void *)GetProcAddress(hav, "AvRtDeleteThreadOrderingGroup");
    CHECK(pExW && pExA && pDel, "H17C-10 GetProcAddress avrt");
    if (!pExW || !pExA || !pDel) { FreeLibrary(hav); return; }

    HANDLE ctx = NULL;
    LARGE_INTEGER period, timeout;
    period.QuadPart = 100000; /* 10 ms */
    timeout.QuadPart = 500000;
    GUID gid;
    memset(&gid, 0, sizeof(gid));

    /* Unmapped TaskName in ExW: must return FALSE + ERROR_NOACCESS (998), not crash */
    SetLastError(0);
    BOOL r = pExW(&ctx, &period, &gid, &timeout, (LPCWSTR)(uintptr_t)0x1000);
    DWORD e = GetLastError();
    CHECK(!r && e == ERROR_NOACCESS, "H17C-10 ExW(unmapped) r=%d err=%lu (want 0, 998)", r, (unsigned long)e);

    /* Overlong TaskName in ExW (>= 260): ERROR_INVALID_TASK_NAME (1550) */
    WCHAR longw[300];
    for (int i = 0; i < 299; i++) longw[i] = L'A';
    longw[299] = 0;
    SetLastError(0);
    r = pExW(&ctx, &period, &gid, &timeout, longw);
    e = GetLastError();
    CHECK(!r && e == 1550u, "H17C-10 ExW(overlong) r=%d err=%lu (want 0, 1550)", r, (unsigned long)e);

    /* Unmapped TaskName in ExA: must return FALSE + ERROR_NOACCESS (998), NOT ERROR_OUTOFMEMORY (14) */
    SetLastError(0);
    r = pExA(&ctx, &period, &gid, &timeout, (LPCSTR)(uintptr_t)0x1000);
    e = GetLastError();
    CHECK(!r && e == ERROR_NOACCESS, "H17C-10 ExA(unmapped) r=%d err=%lu (want 0, 998)", r, (unsigned long)e);

    /* Overlong TaskName in ExA (>= 520): ERROR_INVALID_TASK_NAME (1550), NOT ERROR_OUTOFMEMORY (14) */
    char longa[600];
    memset(longa, 'A', 599);
    longa[599] = 0;
    SetLastError(0);
    r = pExA(&ctx, &period, &gid, &timeout, longa);
    e = GetLastError();
    CHECK(!r && e == 1550u, "H17C-10 ExA(overlong) r=%d err=%lu (want 0, 1550)", r, (unsigned long)e);

    /* Valid ExW and ExA still work */
    memset(&gid, 0, sizeof(gid));
    r = pExW(&ctx, &period, &gid, &timeout, L"Audio");
    CHECK(r && ctx != NULL, "H17C-10 ExW(Audio) r=%d err=%lu", r, (unsigned long)GetLastError());
    if (r && ctx) pDel(ctx);

    ctx = NULL;
    memset(&gid, 0, sizeof(gid));
    r = pExA(&ctx, &period, &gid, &timeout, "Audio");
    CHECK(r && ctx != NULL, "H17C-10 ExA(Audio) r=%d err=%lu", r, (unsigned long)GetLastError());
    if (r && ctx) pDel(ctx);

    FreeLibrary(hav);
}

/* ---- Child mode entrypoints ---- */
static int run_child_mode(const char *arg)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (strcmp(arg, "--exit-dsound") == 0) {
        if (SUCCEEDED(DirectSoundCreate8(NULL, &g_exit_ds, NULL)) && g_exit_ds) {
            IDirectSound8_SetCooperativeLevel(g_exit_ds, GetDesktopWindow(), DSSCL_PRIORITY);
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
            DSBUFFERDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            desc.dwFlags = DSBCAPS_GLOBALFOCUS;
            desc.dwBufferBytes = 48000 * 4 / 5;
            desc.lpwfxFormat = &wfx;
            IDirectSoundBuffer *b = NULL;
            if (SUCCEEDED(IDirectSound8_CreateSoundBuffer(g_exit_ds, &desc, &b, NULL)) && b) {
                IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&g_exit_dsb);
                IDirectSoundBuffer_Release(b);
            }
            g_detach_mode = DETACH_DSOUND;
        }
        ExitProcess(0);
    } else if (strcmp(arg, "--exit-dscap") == 0) {
        typedef HRESULT (WINAPI *dsc_fn)(LPCGUID, LPDIRECTSOUNDCAPTURE *, LPUNKNOWN);
        HMODULE hds = LoadLibraryA("dsound.dll");
        dsc_fn pDsc = hds ? (dsc_fn)(void *)GetProcAddress(hds, "DirectSoundCaptureCreate8") : NULL;
        if (pDsc && SUCCEEDED(pDsc(NULL, &g_exit_dsc, NULL)) && g_exit_dsc) {
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 48000, 48000 * 2, 2, 16, 0 };
            DSCBUFFERDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            desc.dwBufferBytes = 48000 * 2 / 5;
            desc.lpwfxFormat = &wfx;
            IDirectSoundCapture_CreateCaptureBuffer(g_exit_dsc, &desc, &g_exit_dscb, NULL);
            g_detach_mode = DETACH_DSCAP;
        }
        ExitProcess(0);
    } else if (strcmp(arg, "--exit-dshow") == 0) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"h17", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0; BYTE buf[64] = { 1 };
            WriteFile(hf, buf, sizeof(buf), &w, NULL);
            CloseHandle(hf);
        }
        IBaseFilter *f = NULL;
        if (SUCCEEDED(CoCreateInstance(&L_CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f)) && f) {
            IFileSourceFilter *fsf = NULL;
            if (SUCCEEDED(IBaseFilter_QueryInterface(f, &IID_IFileSourceFilter, (void **)&fsf)) && fsf) {
                IFileSourceFilter_Load(fsf, tmpfile, NULL);
                IFileSourceFilter_Release(fsf);
            }
            IEnumPins *ep = NULL; IPin *pin = NULL; ULONG got = 0;
            if (SUCCEEDED(IBaseFilter_EnumPins(f, &ep)) && ep) {
                if (SUCCEEDED(IEnumPins_Next(ep, 1, &pin, &got)) && pin)
                    IPin_QueryInterface(pin, &IID_IAsyncReader, (void **)&g_exit_ar);
                IEnumPins_Release(ep);
            }
            g_detach_mode = DETACH_DSHOW;
        }
        DeleteFileW(tmpfile);
        ExitProcess(0);
    } else if (strcmp(arg, "--exit-dsfx") == 0) {
        init_dmo13_vt();
        DWORD cookie = 0;
        CoRegisterClassObject(&L_CLSID_H17_DMO, (IUnknown *)&g_cf13, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        if (SUCCEEDED(DirectSoundCreate8(NULL, &g_exit_ds, NULL)) && g_exit_ds) {
            IDirectSound8_SetCooperativeLevel(g_exit_ds, GetDesktopWindow(), DSSCL_PRIORITY);
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
            DSBUFFERDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.dwSize = sizeof(desc);
            desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
            desc.dwBufferBytes = 48000 * 4 / 5;
            desc.lpwfxFormat = &wfx;
            IDirectSoundBuffer *b = NULL;
            if (SUCCEEDED(IDirectSound8_CreateSoundBuffer(g_exit_ds, &desc, &b, NULL)) && b) {
                IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&g_exit_dsb);
                IDirectSoundBuffer_Release(b);
            }
            if (g_exit_dsb) {
                memset(g_dmo_slots, 0, sizeof(g_dmo_slots));
                g_dmo_slots[0].vt = g_dmo13_vt; g_dmo_slots[0].ip.vt = g_dmoip13_vt;
                g_dmo_slots[0].ip.owner = &g_dmo_slots[0];
                g_dmo_slots[0].block_in_process = 1;
                g_dmo_next = 0;
                g_dmo_proc_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
                g_dmo_proc_block = CreateEventW(NULL, TRUE, FALSE, NULL);
                DSEFFECTDESC fx;
                memset(&fx, 0, sizeof(fx));
                fx.dwSize = sizeof(fx); fx.guidDSFXClass = L_CLSID_H17_DMO;
                DWORD res = 0;
                if (SUCCEEDED(IDirectSoundBuffer8_SetFX(g_exit_dsb, 1, &fx, &res))) {
                    IDirectSoundBuffer8_Play(g_exit_dsb, 0, 0, DSBPLAY_LOOPING);
                    WaitForSingleObject(g_dmo_proc_entered, 2000);
                    g_detach_mode = DETACH_DSOUND_SETFX;
                }
            }
        }
        ExitProcess(0);
    }
    return 1;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc >= 2 && strncmp(argv[1], "--exit-", 7) == 0)
        return run_child_mode(argv[1]);

    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_h17c1_mft_dxgi_lock();
    test_h17c9_mft_probes_and_seh();
    test_h17c2_generic_reader();
    test_h17c7_mfengine_and_sib15();
    test_h17c8_vmr9_init_device();
    test_sib_h17ae13_dsound_fx();
    test_h17c3_exit_hangs();
    test_h17c10_avrt();

    MFShutdown();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H17_MEDAUD_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H17_MEDAUD_1440 OK\n");
    return 0;
}
