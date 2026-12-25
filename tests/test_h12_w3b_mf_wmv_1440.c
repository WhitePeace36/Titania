/*
 * Regression tests for Hunt-12 Wave 3B (MF / EVR / WMVCore):
 *   H12M-1:  EvrVideoMixer::ProcessOutput 32-bit size_t overflow on Pitch * Height (black-fill, NV12, RGB)
 *   H12M-2:  wmvcore RpcWorker::entry, AsyncState::thread_main, AsyncReader::open unwind & ExitThread safety
 *   H12M-8:  wmvcore Writer::BeginWriting UnwindUndo on starting_, prof pin, and IWMStreamConfig/IWMMediaProps
 *   H12M-10: EvrVideoPresenter::ProcessMessage non-throwing alloc on large frame OOM (no std::bad_alloc abort)
 *   H12M-12: MFCreateMemoryBufferFromRawBuffer probes/copies cur_len bytes and sets CurrentLength
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <evr.h>
#include <d3d9.h>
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

/* =========================================================================
 * SEH / VEH unwind helper (for testing host UnwindUndo on guest exceptions)
 * ========================================================================= */
#define TEST_SEH_CODE 0xE01203B0u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK test_veh_handler(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Watchdog thread to catch deadlocks cleanly instead of hanging test timeout */
static volatile LONG g_wd_armed = 0;
static const char *g_wd_label = "";

static DWORD WINAPI deadlock_watchdog(LPVOID param)
{
    HANDLE cancel_ev = (HANDLE)param;
    if (WaitForSingleObject(cancel_ev, 3000) == WAIT_TIMEOUT &&
        InterlockedCompareExchange(&g_wd_armed, 0, 1) == 1) {
        fprintf(stderr, "FAIL: DEADLOCK watchdog fired in %s\n", g_wd_label);
        fflush(stderr);
        ExitProcess(2);
    }
    return 0;
}

static HANDLE wd_start(const char *label, HANDLE *out_cancel)
{
    *out_cancel = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_wd_label = label;
    InterlockedExchange(&g_wd_armed, 1);
    return CreateThread(NULL, 0, deadlock_watchdog, *out_cancel, 0, NULL);
}

static void wd_stop(HANDLE wd, HANDLE cancel_ev)
{
    InterlockedExchange(&g_wd_armed, 0);
    SetEvent(cancel_ev);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(cancel_ev);
}

/* =========================================================================
 * H12M-12: MFCreateMemoryBufferFromRawBuffer
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_MFCreateMemoryBufferFromRawBuffer)(
    void *raw_buf, DWORD max_len, DWORD cur_len, DWORD flags, void *cb, IMFMediaBuffer **out);

static void test_h12m12_raw_memory_buffer(void)
{
    HMODULE mod = LoadLibraryA("mfplat.dll");
    CHECK(mod != NULL, "H12M-12 LoadLibraryA(mfplat.dll) failed");
    if (!mod) return;

    PFN_MFCreateMemoryBufferFromRawBuffer pCreate =
        (PFN_MFCreateMemoryBufferFromRawBuffer)(void *)GetProcAddress(mod, "MFCreateMemoryBufferFromRawBuffer");
    CHECK(pCreate != NULL, "H12M-12 GetProcAddress(MFCreateMemoryBufferFromRawBuffer) failed");
    if (!pCreate) return;

    /* Valid buffer with non-zero cur_len: data and CurrentLength must be preserved */
    BYTE raw[64];
    for (int i = 0; i < 64; i++) raw[i] = (BYTE)(0xA0 + i);
    IMFMediaBuffer *mb = NULL;
    HRESULT hr = pCreate(raw, 64, 24, 0, NULL, &mb);
    CHECK(hr == S_OK && mb != NULL, "H12M-12 valid call hr=0x%08lx mb=%p", (unsigned long)hr, (void *)mb);
    if (mb) {
        DWORD max_l = 0, cur_l = 999;
        CHECK(IMFMediaBuffer_GetMaxLength(mb, &max_l) == S_OK && max_l == 64,
              "H12M-12 GetMaxLength got %lu want 64", (unsigned long)max_l);
        CHECK(IMFMediaBuffer_GetCurrentLength(mb, &cur_l) == S_OK && cur_l == 24,
              "H12M-12 GetCurrentLength got %lu want 24", (unsigned long)cur_l);
        BYTE *ptr = NULL;
        DWORD lmax = 0, lcur = 0;
        hr = IMFMediaBuffer_Lock(mb, &ptr, &lmax, &lcur);
        CHECK(hr == S_OK && ptr != NULL && lmax == 64 && lcur == 24,
              "H12M-12 Lock hr=0x%08lx lmax=%lu lcur=%lu", (unsigned long)hr, (unsigned long)lmax, (unsigned long)lcur);
        if (hr == S_OK && ptr) {
            CHECK(memcmp(ptr, raw, 24) == 0,
                  "H12M-12 Lock data mismatch: got %02x %02x %02x %02x want %02x %02x %02x %02x",
                  ptr[0], ptr[1], ptr[2], ptr[3], raw[0], raw[1], raw[2], raw[3]);
            IMFMediaBuffer_Unlock(mb);
        }
        IMFMediaBuffer_Release(mb);
    }

    /* cur_len == 0 with non-zero max_len */
    mb = NULL;
    hr = pCreate(raw, 32, 0, 0, NULL, &mb);
    CHECK(hr == S_OK && mb != NULL, "H12M-12 cur_len=0 hr=0x%08lx", (unsigned long)hr);
    if (mb) {
        DWORD max_l = 0, cur_l = 999;
        IMFMediaBuffer_GetMaxLength(mb, &max_l);
        IMFMediaBuffer_GetCurrentLength(mb, &cur_l);
        CHECK(max_l == 32 && cur_l == 0, "H12M-12 cur_len=0 got max=%lu cur=%lu",
              (unsigned long)max_l, (unsigned long)cur_l);
        IMFMediaBuffer_Release(mb);
    }

    /* Invalid args */
    mb = (IMFMediaBuffer *)(uintptr_t)0x1234;
    CHECK(pCreate(NULL, 16, 0, 0, NULL, &mb) == E_INVALIDARG && mb == NULL,
          "H12M-12 raw=NULL expected E_INVALIDARG");
    CHECK(pCreate(raw, 16, 32, 0, NULL, &mb) == E_INVALIDARG && mb == NULL,
          "H12M-12 cur>max expected E_INVALIDARG");
    CHECK(pCreate(raw, 16, 8, 0, NULL, NULL) == E_POINTER,
          "H12M-12 out=NULL expected E_POINTER");

    /* Unreadable raw_buf must return E_POINTER without faulting */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "H12M-12 VirtualAlloc PAGE_NOACCESS failed");
    if (noacc) {
        mb = (IMFMediaBuffer *)(uintptr_t)0x1234;
        hr = pCreate(noacc, 64, 16, 0, NULL, &mb);
        CHECK(hr == E_POINTER && mb == NULL,
              "H12M-12 unreadable raw_buf expected E_POINTER, got 0x%08lx", (unsigned long)hr);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

static const GUID LOCAL_IID_IMediaEventSink =
    { 0x56a868a2, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct {
    IUnknown iface;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dunk_qi(IUnknown *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &LOCAL_IID_IMediaEventSink)) {
        InterlockedIncrement(&((DummyUnk *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dunk_addref(IUnknown *T) { return (ULONG)InterlockedIncrement(&((DummyUnk *)T)->refs); }
static ULONG WINAPI dunk_release(IUnknown *T) { return (ULONG)InterlockedDecrement(&((DummyUnk *)T)->refs); }
static IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };

/* =========================================================================
 * H12M-1: EvrVideoMixer::ProcessOutput Pitch * Height 32-bit size_t overflow
 * ========================================================================= */
typedef HRESULT (WINAPI *PFN_MFCreateVideoSampleFromSurface)(IUnknown *surf, IMFSample **out);
typedef HRESULT (WINAPI *PFN_MFCreateVideoMixer)(IUnknown *owner, REFIID riid_dev, REFIID riid, void **out);
typedef HRESULT (WINAPI *PFN_MFCreateVideoPresenter)(IUnknown *owner, REFIID riid_dev, REFIID riid, void **out);

typedef struct {
    IDirect3DSurface9 iface;
    LONG refs;
    D3DFORMAT fmt;
    UINT width;
    UINT height;
    void *bits;
    INT pitch;
    LONG lock_count;
} FakeD3D9Surface;

static HRESULT WINAPI fsurf_qi(IDirect3DSurface9 *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDirect3DResource9) ||
        IsEqualIID(r, &IID_IDirect3DSurface9)) {
        InterlockedIncrement(&((FakeD3D9Surface *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsurf_addref(IDirect3DSurface9 *T) { return (ULONG)InterlockedIncrement(&((FakeD3D9Surface *)T)->refs); }
static ULONG WINAPI fsurf_release(IDirect3DSurface9 *T) { return (ULONG)InterlockedDecrement(&((FakeD3D9Surface *)T)->refs); }
static HRESULT WINAPI fsurf_get_dev(IDirect3DSurface9 *T, IDirect3DDevice9 **d) { (void)T; if (d) *d = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsurf_set_pd(IDirect3DSurface9 *T, REFGUID g, const void *d, DWORD s, DWORD f) { (void)T;(void)g;(void)d;(void)s;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI fsurf_get_pd(IDirect3DSurface9 *T, REFGUID g, void *d, DWORD *s) { (void)T;(void)g;(void)d;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fsurf_free_pd(IDirect3DSurface9 *T, REFGUID g) { (void)T;(void)g; return E_NOTIMPL; }
static DWORD WINAPI fsurf_set_pri(IDirect3DSurface9 *T, DWORD p) { (void)T;(void)p; return 0; }
static DWORD WINAPI fsurf_get_pri(IDirect3DSurface9 *T) { (void)T; return 0; }
static void WINAPI fsurf_preload(IDirect3DSurface9 *T) { (void)T; }
static D3DRESOURCETYPE WINAPI fsurf_get_type(IDirect3DSurface9 *T) { (void)T; return D3DRTYPE_SURFACE; }
static HRESULT WINAPI fsurf_get_cont(IDirect3DSurface9 *T, REFIID r, void **o) { (void)T;(void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsurf_get_desc(IDirect3DSurface9 *T, D3DSURFACE_DESC *desc)
{
    FakeD3D9Surface *s = (FakeD3D9Surface *)T;
    memset(desc, 0, sizeof(*desc));
    desc->Format = s->fmt;
    desc->Type = D3DRTYPE_SURFACE;
    desc->Width = s->width;
    desc->Height = s->height;
    return S_OK;
}
static HRESULT WINAPI fsurf_lock_rect(IDirect3DSurface9 *T, D3DLOCKED_RECT *lr, const RECT *r, DWORD f)
{
    FakeD3D9Surface *s = (FakeD3D9Surface *)T;
    (void)r; (void)f;
    InterlockedIncrement(&s->lock_count);
    lr->Pitch = s->pitch;
    lr->pBits = s->bits;
    return S_OK;
}
static HRESULT WINAPI fsurf_unlock_rect(IDirect3DSurface9 *T) { (void)T; return S_OK; }
static HRESULT WINAPI fsurf_get_dc(IDirect3DSurface9 *T, HDC *h) { (void)T; if (h) *h = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fsurf_rel_dc(IDirect3DSurface9 *T, HDC h) { (void)T;(void)h; return E_NOTIMPL; }

static IDirect3DSurface9Vtbl g_fsurf_vtbl = {
    fsurf_qi, fsurf_addref, fsurf_release,
    fsurf_get_dev, fsurf_set_pd, fsurf_get_pd, fsurf_free_pd,
    fsurf_set_pri, fsurf_get_pri, fsurf_preload, fsurf_get_type,
    fsurf_get_cont, fsurf_get_desc, fsurf_lock_rect, fsurf_unlock_rect,
    fsurf_get_dc, fsurf_rel_dc
};

static IMFMediaType *make_video_mt(const GUID *sub, UINT w, UINT h)
{
    IMFMediaType *mt = NULL;
    if (MFCreateMediaType(&mt) != S_OK || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    return mt;
}

static void test_h12m1_evr_mixer_pitch_overflow(void)
{
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(evr != NULL, "H12M-1 LoadLibraryA(evr.dll) failed");
    if (!evr) return;

    PFN_MFCreateVideoSampleFromSurface pCreateSample =
        (PFN_MFCreateVideoSampleFromSurface)(void *)GetProcAddress(evr, "MFCreateVideoSampleFromSurface");
    PFN_MFCreateVideoMixer pCreateMixer =
        (PFN_MFCreateVideoMixer)(void *)GetProcAddress(evr, "MFCreateVideoMixer");
    CHECK(pCreateSample && pCreateMixer, "H12M-1 evr exports missing");
    if (!pCreateSample || !pCreateMixer) return;

    IMFTransform *mixer = NULL;
    HRESULT hr = pCreateMixer(NULL, &IID_IDirect3DDevice9, &IID_IMFTransform, (void **)&mixer);
    CHECK(hr == S_OK && mixer != NULL, "H12M-1 MFCreateVideoMixer hr=0x%08lx", (unsigned long)hr);
    if (!mixer) return;

    /* Set a dummy D3D manager so SetInputType/SetOutputType succeed */
    DummyUnk dm_unk = { { &g_dunk_vtbl }, 1 };
    CHECK(IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&dm_unk.iface) == S_OK,
          "H12M-1 SET_D3D_MANAGER");

    /* Allocate 1 RW page followed by 1 PAGE_NOACCESS guard page */
    BYTE *guard_buf = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_buf != NULL, "H12M-1 VirtualAlloc failed");
    if (guard_buf) {
        DWORD oldp = 0;
        VirtualProtect(guard_buf + 4096, 4096, PAGE_NOACCESS, &oldp);
        memset(guard_buf, 0xCC, 4096);

        /* 1a: Black-fill write wraparound on i386: (4097 - 1) * 0x100000 + 16 = 0x100000010 -> wraps to 16 */
        IMFMediaType *mt_rgb = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
        CHECK(IMFTransform_SetInputType(mixer, 0, mt_rgb, 0) == S_OK, "H12M-1a SetInputType");
        CHECK(IMFTransform_SetOutputType(mixer, 0, mt_rgb, 0) == S_OK, "H12M-1a SetOutputType");
        {
            FakeD3D9Surface osurf = { { &g_fsurf_vtbl }, 1, D3DFMT_A8R8G8B8, 4, 4097, guard_buf, 0x100000, 0 };
            IMFSample *out_smp = NULL;
            hr = pCreateSample((IUnknown *)&osurf.iface, &out_smp);
            CHECK(hr == S_OK && out_smp != NULL, "H12M-1a CreateVideoSample hr=0x%08lx", (unsigned long)hr);
            if (out_smp) {
                IMFDesiredSample *des = NULL;
                if (IMFSample_QueryInterface(out_smp, &IID_IMFDesiredSample, (void **)&des) == S_OK && des) {
                    IMFDesiredSample_SetDesiredSampleTimeAndDuration(des, 0, 100000);
                    IMFDesiredSample_Release(des);
                }
                MFT_OUTPUT_DATA_BUFFER odb = { 0, out_smp, 0, NULL };
                DWORD st = 0;
                hr = IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &st);
                CHECK(hr == S_OK, "H12M-1a ProcessOutput black-fill wrap hr=0x%08lx", (unsigned long)hr);
                /* Buffer must NOT have been zeroed because span overflowed / exceeded writable memory */
                CHECK(guard_buf[0] == 0xCC, "H12M-1a black-fill wrote into guard_buf[0]=0x%02x (overflow bypass!)",
                      guard_buf[0]);
                IMFSample_Release(out_smp);
            }
        }

        /* 1b: NV12 read wraparound on i386: 0x155556 * (2048 + 1024) = 0x100000800 -> wraps to 2048 */
        IMFMediaType *mt_nv12 = make_video_mt(&MFVideoFormat_NV12, 4, 2048);
        IMFMediaType *mt_out2k = make_video_mt(&MFVideoFormat_RGB32, 4, 2048);
        CHECK(IMFTransform_SetInputType(mixer, 0, mt_nv12, 0) == S_OK, "H12M-1b SetInputType NV12");
        CHECK(IMFTransform_SetOutputType(mixer, 0, mt_out2k, 0) == S_OK, "H12M-1b SetOutputType");
        {
            FakeD3D9Surface isurf = { { &g_fsurf_vtbl }, 1, (D3DFORMAT)MAKEFOURCC('N','V','1','2'),
                                      4, 2048, guard_buf, 0x155556, 0 };
            IMFSample *in_smp = NULL, *out_smp = NULL;
            IMFMediaBuffer *dst_buf = NULL;
            CHECK(pCreateSample((IUnknown *)&isurf.iface, &in_smp) == S_OK, "H12M-1b in_smp");
            CHECK(MFCreateSample(&out_smp) == S_OK, "H12M-1b out_smp");
            CHECK(MFCreateMemoryBuffer(4 * 2048 * 4, &dst_buf) == S_OK, "H12M-1b dst_buf");
            if (in_smp && out_smp && dst_buf) {
                IMFSample_AddBuffer(out_smp, dst_buf);
                CHECK(IMFTransform_ProcessInput(mixer, 0, in_smp, 0) == S_OK, "H12M-1b ProcessInput");
                MFT_OUTPUT_DATA_BUFFER odb = { 0, out_smp, 0, NULL };
                DWORD st = 0;
                hr = IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &st);
                CHECK(hr == S_OK, "H12M-1b ProcessOutput NV12 wrap hr=0x%08lx", (unsigned long)hr);
                DWORD cur = 999;
                IMFMediaBuffer_GetCurrentLength(dst_buf, &cur);
                CHECK(cur == 0, "H12M-1b NV12 overflow should skip copy, got cur=%lu", (unsigned long)cur);
            }
            if (dst_buf) IMFMediaBuffer_Release(dst_buf);
            if (out_smp) IMFSample_Release(out_smp);
            if (in_smp) IMFSample_Release(in_smp);
        }

        /* 1c: RGB read wraparound on i386: (4097 - 1) * 0x100000 + 16 -> wraps to 16 */
        IMFMediaType *mt_rgb4k = make_video_mt(&MFVideoFormat_RGB32, 4, 4097);
        CHECK(IMFTransform_SetInputType(mixer, 0, mt_rgb4k, 0) == S_OK, "H12M-1c SetInputType RGB");
        CHECK(IMFTransform_SetOutputType(mixer, 0, mt_rgb4k, 0) == S_OK, "H12M-1c SetOutputType RGB");
        {
            FakeD3D9Surface isurf = { { &g_fsurf_vtbl }, 1, D3DFMT_A8R8G8B8, 4, 4097, guard_buf, 0x100000, 0 };
            IMFSample *in_smp = NULL, *out_smp = NULL;
            IMFMediaBuffer *dst_buf = NULL;
            CHECK(pCreateSample((IUnknown *)&isurf.iface, &in_smp) == S_OK, "H12M-1c in_smp");
            CHECK(MFCreateSample(&out_smp) == S_OK, "H12M-1c out_smp");
            CHECK(MFCreateMemoryBuffer(4 * 4097 * 4, &dst_buf) == S_OK, "H12M-1c dst_buf");
            if (in_smp && out_smp && dst_buf) {
                IMFSample_AddBuffer(out_smp, dst_buf);
                CHECK(IMFTransform_ProcessInput(mixer, 0, in_smp, 0) == S_OK, "H12M-1c ProcessInput");
                MFT_OUTPUT_DATA_BUFFER odb = { 0, out_smp, 0, NULL };
                DWORD st = 0;
                hr = IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &st);
                CHECK(hr == S_OK, "H12M-1c ProcessOutput RGB wrap hr=0x%08lx", (unsigned long)hr);
                DWORD cur = 999;
                IMFMediaBuffer_GetCurrentLength(dst_buf, &cur);
                CHECK(cur == 0, "H12M-1c RGB overflow should skip copy, got cur=%lu", (unsigned long)cur);
            }
            if (dst_buf) IMFMediaBuffer_Release(dst_buf);
            if (out_smp) IMFSample_Release(out_smp);
            if (in_smp) IMFSample_Release(in_smp);
        }

        /* 1d: Positive control — valid 4x4 RGB32 copies cleanly */
        CHECK(IMFTransform_SetInputType(mixer, 0, mt_rgb, 0) == S_OK, "H12M-1d SetInputType");
        CHECK(IMFTransform_SetOutputType(mixer, 0, mt_rgb, 0) == S_OK, "H12M-1d SetOutputType");
        {
            BYTE pixels[64];
            for (int i = 0; i < 64; i++) pixels[i] = (BYTE)(0x11 + i);
            FakeD3D9Surface isurf = { { &g_fsurf_vtbl }, 1, D3DFMT_A8R8G8B8, 4, 4, pixels, 16, 0 };
            IMFSample *in_smp = NULL, *out_smp = NULL;
            IMFMediaBuffer *dst_buf = NULL;
            pCreateSample((IUnknown *)&isurf.iface, &in_smp);
            MFCreateSample(&out_smp);
            MFCreateMemoryBuffer(64, &dst_buf);
            if (in_smp && out_smp && dst_buf) {
                IMFSample_AddBuffer(out_smp, dst_buf);
                IMFTransform_ProcessInput(mixer, 0, in_smp, 0);
                MFT_OUTPUT_DATA_BUFFER odb = { 0, out_smp, 0, NULL };
                DWORD st = 0;
                hr = IMFTransform_ProcessOutput(mixer, 0, 1, &odb, &st);
                DWORD cur = 0;
                IMFMediaBuffer_GetCurrentLength(dst_buf, &cur);
                BYTE *dp = NULL;
                CHECK(hr == S_OK && cur == 64, "H12M-1d valid copy hr=0x%08lx cur=%lu", (unsigned long)hr, (unsigned long)cur);
                if (IMFMediaBuffer_Lock(dst_buf, &dp, NULL, NULL) == S_OK && dp) {
                    CHECK(memcmp(dp, pixels, 64) == 0, "H12M-1d pixel data mismatch");
                    IMFMediaBuffer_Unlock(dst_buf);
                }
            }
            if (dst_buf) IMFMediaBuffer_Release(dst_buf);
            if (out_smp) IMFSample_Release(out_smp);
            if (in_smp) IMFSample_Release(in_smp);
        }

        IMFMediaType_Release(mt_rgb4k);
        IMFMediaType_Release(mt_out2k);
        IMFMediaType_Release(mt_nv12);
        IMFMediaType_Release(mt_rgb);
        VirtualFree(guard_buf, 0, MEM_RELEASE);
    }

    IMFTransform_Release(mixer);
}

/* =========================================================================
 * H12M-10: EvrVideoPresenter::ProcessMessage non-throwing alloc on OOM
 * ========================================================================= */
typedef struct {
    IMFTransform iface;
    LONG refs;
    UINT w, h;
    BOOL fill_pattern;
    int process_calls;
} FakeEvrMixer;

static HRESULT WINAPI fmix_qi(IMFTransform *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFTransform)) {
        InterlockedIncrement(&((FakeEvrMixer *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fmix_addref(IMFTransform *T) { return (ULONG)InterlockedIncrement(&((FakeEvrMixer *)T)->refs); }
static ULONG WINAPI fmix_release(IMFTransform *T) { return (ULONG)InterlockedDecrement(&((FakeEvrMixer *)T)->refs); }
static HRESULT WINAPI fmix_get_sl(IMFTransform *T, DWORD *a, DWORD *b, DWORD *c, DWORD *d) { (void)T;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_sc(IMFTransform *T, DWORD *i, DWORD *o) { (void)T; if (i) *i = 1; if (o) *o = 1; return S_OK; }
static HRESULT WINAPI fmix_get_sids(IMFTransform *T, DWORD is, DWORD *ii, DWORD os, DWORD *oi) { (void)T;(void)is;(void)ii;(void)os;(void)oi; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_isi(IMFTransform *T, DWORD id, MFT_INPUT_STREAM_INFO *i) { (void)T;(void)id;(void)i; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_osi(IMFTransform *T, DWORD id, MFT_OUTPUT_STREAM_INFO *o) { (void)T;(void)id;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_attr(IMFTransform *T, IMFAttributes **a) { (void)T; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_isa(IMFTransform *T, DWORD id, IMFAttributes **a) { (void)T;(void)id; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_osa(IMFTransform *T, DWORD id, IMFAttributes **a) { (void)T;(void)id; if (a) *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fmix_del_is(IMFTransform *T, DWORD id) { (void)T;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI fmix_add_is(IMFTransform *T, DWORD c, DWORD *ids) { (void)T;(void)c;(void)ids; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_iat(IMFTransform *T, DWORD id, DWORD idx, IMFMediaType **t) { (void)T;(void)id;(void)idx; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fmix_get_oat(IMFTransform *T, DWORD id, DWORD idx, IMFMediaType **t) { (void)T;(void)id;(void)idx; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fmix_set_it(IMFTransform *T, DWORD id, IMFMediaType *t, DWORD f) { (void)T;(void)id;(void)t;(void)f; return S_OK; }
static HRESULT WINAPI fmix_set_ot(IMFTransform *T, DWORD id, IMFMediaType *t, DWORD f) { (void)T;(void)id;(void)t;(void)f; return S_OK; }
static HRESULT WINAPI fmix_get_ict(IMFTransform *T, DWORD id, IMFMediaType **t)
{
    FakeEvrMixer *m = (FakeEvrMixer *)T;
    (void)id;
    *t = make_video_mt(&MFVideoFormat_RGB32, m->w, m->h);
    return *t ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI fmix_get_oct(IMFTransform *T, DWORD id, IMFMediaType **t) { return fmix_get_ict(T, id, t); }
static HRESULT WINAPI fmix_get_is(IMFTransform *T, DWORD id, DWORD *f) { (void)T;(void)id; if (f) *f = 0; return S_OK; }
static HRESULT WINAPI fmix_get_os(IMFTransform *T, DWORD *f) { (void)T; if (f) *f = 0; return S_OK; }
static HRESULT WINAPI fmix_set_ob(IMFTransform *T, LONGLONG a, LONGLONG b) { (void)T;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fmix_pe(IMFTransform *T, DWORD id, IMFMediaEvent *e) { (void)T;(void)id;(void)e; return S_OK; }
static HRESULT WINAPI fmix_pm(IMFTransform *T, MFT_MESSAGE_TYPE m, ULONG_PTR p) { (void)T;(void)m;(void)p; return S_OK; }
static HRESULT WINAPI fmix_pi(IMFTransform *T, DWORD id, IMFSample *s, DWORD f) { (void)T;(void)id;(void)s;(void)f; return S_OK; }
static HRESULT WINAPI fmix_po(IMFTransform *T, DWORD f, DWORD n, MFT_OUTPUT_DATA_BUFFER *bufs, DWORD *st)
{
    FakeEvrMixer *m = (FakeEvrMixer *)T;
    (void)f; (void)n;
    m->process_calls++;
    if (st) *st = 0;
    if (m->fill_pattern && bufs && bufs[0].pSample) {
        IMFMediaBuffer *b = NULL;
        IMFSample_SetSampleTime(bufs[0].pSample, 123456LL);
        if (IMFSample_GetBufferByIndex(bufs[0].pSample, 0, &b) == S_OK && b) {
            BYTE *p = NULL;
            DWORD max_l = 0;
            if (IMFMediaBuffer_Lock(b, &p, &max_l, NULL) == S_OK && p) {
                DWORD need = m->w * m->h * 4;
                if (max_l >= need) {
                    /* row 0 = 0x11, last row = 0x22 to verify bottom-up flip */
                    memset(p, 0x11, m->w * 4);
                    if (m->h > 1) memset(p + (size_t)(m->h - 1) * m->w * 4, 0x22, m->w * 4);
                    IMFMediaBuffer_SetCurrentLength(b, need);
                }
                IMFMediaBuffer_Unlock(b);
            }
            IMFMediaBuffer_Release(b);
        }
    }
    return S_OK;
}

static IMFTransformVtbl g_fmix_vtbl = {
    fmix_qi, fmix_addref, fmix_release,
    fmix_get_sl, fmix_get_sc, fmix_get_sids, fmix_get_isi, fmix_get_osi,
    fmix_get_attr, fmix_get_isa, fmix_get_osa, fmix_del_is, fmix_add_is,
    fmix_get_iat, fmix_get_oat, fmix_set_it, fmix_set_ot, fmix_get_ict, fmix_get_oct,
    fmix_get_is, fmix_get_os, fmix_set_ob, fmix_pe, fmix_pm, fmix_pi, fmix_po
};

typedef struct {
    IMFTopologyServiceLookup iface;
    LONG refs;
    DummyUnk *ev;
    FakeEvrMixer *mixer;
} FakeTopoLookup;

static HRESULT WINAPI flkp_qi(IMFTopologyServiceLookup *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFTopologyServiceLookup)) {
        InterlockedIncrement(&((FakeTopoLookup *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI flkp_addref(IMFTopologyServiceLookup *T) { return (ULONG)InterlockedIncrement(&((FakeTopoLookup *)T)->refs); }
static ULONG WINAPI flkp_release(IMFTopologyServiceLookup *T) { return (ULONG)InterlockedDecrement(&((FakeTopoLookup *)T)->refs); }
static HRESULT WINAPI flkp_lookup(IMFTopologyServiceLookup *T, MF_SERVICE_LOOKUP_TYPE type, DWORD idx,
                                  REFGUID svc, REFIID riid, LPVOID *objs, DWORD *cnt)
{
    FakeTopoLookup *l = (FakeTopoLookup *)T;
    (void)type; (void)idx;
    if (!objs || !cnt || *cnt == 0) return E_INVALIDARG;
    if (IsEqualIID(riid, &LOCAL_IID_IMediaEventSink)) {
        IUnknown_AddRef(&l->ev->iface);
        objs[0] = &l->ev->iface;
        *cnt = 1;
        return S_OK;
    }
    if (IsEqualIID(svc, &MR_VIDEO_MIXER_SERVICE) && IsEqualIID(riid, &IID_IMFTransform)) {
        IMFTransform_AddRef(&l->mixer->iface);
        objs[0] = &l->mixer->iface;
        *cnt = 1;
        return S_OK;
    }
    *cnt = 0;
    return MF_E_UNSUPPORTED_SERVICE;
}
static IMFTopologyServiceLookupVtbl g_flkp_vtbl = { flkp_qi, flkp_addref, flkp_release, flkp_lookup };

static void test_h12m10_evr_presenter_oom(void)
{
    HMODULE evr = LoadLibraryA("evr.dll");
    CHECK(evr != NULL, "H12M-10 LoadLibraryA(evr.dll) failed");
    if (!evr) return;

    PFN_MFCreateVideoPresenter pCreatePres =
        (PFN_MFCreateVideoPresenter)(void *)GetProcAddress(evr, "MFCreateVideoPresenter");
    CHECK(pCreatePres != NULL, "H12M-10 MFCreateVideoPresenter missing");
    if (!pCreatePres) return;

    IMFVideoPresenter *pres = NULL;
    HRESULT hr = pCreatePres(NULL, &IID_IDirect3DDevice9, &IID_IMFVideoPresenter, (void **)&pres);
    CHECK(hr == S_OK && pres != NULL, "H12M-10 MFCreateVideoPresenter hr=0x%08lx", (unsigned long)hr);
    if (!pres) return;

    IMFTopologyServiceLookupClient *lkp_cli = NULL;
    IMFVideoDisplayControl *disp = NULL;
    CHECK(IMFVideoPresenter_QueryInterface(pres, &IID_IMFTopologyServiceLookupClient, (void **)&lkp_cli) == S_OK,
          "H12M-10 QI LookupClient");
    CHECK(IMFVideoPresenter_QueryInterface(pres, &IID_IMFVideoDisplayControl, (void **)&disp) == S_OK,
          "H12M-10 QI DisplayControl");

    DummyUnk ev = { { &g_dunk_vtbl }, 1 };
    FakeEvrMixer mixer = { { &g_fmix_vtbl }, 1, 4, 4, TRUE, 0 };
    FakeTopoLookup lkp = { { &g_flkp_vtbl }, 1, &ev, &mixer };

    if (lkp_cli && disp) {
        hr = IMFTopologyServiceLookupClient_InitServicePointers(lkp_cli, &lkp.iface);
        CHECK(hr == S_OK, "H12M-10 InitServicePointers hr=0x%08lx", (unsigned long)hr);

        /* Positive functional check: small 4x4 frame captured and returned by GetCurrentImage */
        hr = IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0);
        CHECK(hr == S_OK && mixer.process_calls == 1,
              "H12M-10 ProcessMessage(4x4) hr=0x%08lx calls=%d", (unsigned long)hr, mixer.process_calls);

        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(bih);
        BYTE *dib = NULL;
        DWORD dib_sz = 0;
        LONGLONG ts = 0;
        hr = IMFVideoDisplayControl_GetCurrentImage(disp, &bih, &dib, &dib_sz, &ts);
        CHECK(hr == S_OK && dib != NULL && dib_sz == 64 && ts == 123456LL,
              "H12M-10 GetCurrentImage hr=0x%08lx sz=%lu ts=%lld", (unsigned long)hr, (unsigned long)dib_sz, (long long)ts);
        if (dib) {
            /* Bottom-up flip: row 0 in DIB is last row (0x22), last row is first row (0x11) */
            CHECK(dib[0] == 0x22 && dib[48] == 0x11,
                  "H12M-10 GetCurrentImage flip check: dib[0]=0x%02x dib[48]=0x%02x", dib[0], dib[48]);
            CoTaskMemFree(dib);
        }

        /* On i386: squeeze 32-bit VA space with zero-RSS MEM_RESERVE so out_buf (256 MiB)
         * succeeds and rgb (256 MiB) hits OOM -> must return E_OUTOFMEMORY, NEVER SIGABRT! */
#if defined(_M_IX86) || defined(__i386__)
        {
            void *reserves[128];
            int nres = 0;
            const SIZE_T chunk = 64u * 1024u * 1024u;
            /* Reserve 64 MiB chunks until VA is nearly full */
            while (nres < 128) {
                void *p = VirtualAlloc(NULL, chunk, MEM_RESERVE, PAGE_NOACCESS);
                if (!p) break;
                reserves[nres++] = p;
            }
            /* Release 5 chunks (320 MiB) so ONE 256 MiB buffer (out_buf) can fit, but NOT two (out_buf + rgb) */
            int freed = 0;
            while (nres > 0 && freed < 5) {
                VirtualFree(reserves[--nres], 0, MEM_RELEASE);
                freed++;
            }

            mixer.w = 8192;
            mixer.h = 8192; /* 8192 * 8192 * 4 = 256 MiB <= 0x20000000 */
            mixer.fill_pattern = FALSE;
            hr = IMFVideoPresenter_ProcessMessage(pres, MFVP_MESSAGE_PROCESSINPUTNOTIFY, 0);
            CHECK(hr == E_OUTOFMEMORY,
                  "H12M-10 i386 OOM ProcessMessage expected E_OUTOFMEMORY, got 0x%08lx", (unsigned long)hr);

            while (nres > 0) VirtualFree(reserves[--nres], 0, MEM_RELEASE);
        }
#endif

        IMFTopologyServiceLookupClient_ReleaseServicePointers(lkp_cli);
    }

    if (disp) IMFVideoDisplayControl_Release(disp);
    if (lkp_cli) IMFTopologyServiceLookupClient_Release(lkp_cli);
    IMFVideoPresenter_Release(pres);
}

/* =========================================================================
 * Minimal WMVCore COM interfaces (matching src/wmvcore.cpp / wmsdkidl.h)
 * ========================================================================= */
#define NS_E_INVALID_REQUEST_LOCAL ((HRESULT)0xC00D002Bu)
#define WMT_OPENED_LOCAL 1
#define WMT_CLOSED_LOCAL 13

static const GUID LOCAL_IID_IWMReaderCallback =
    { 0x96406bd8, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID LOCAL_IID_IWMReaderCallbackAdvanced =
    { 0x96406beb, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID LOCAL_IID_IWMReaderAdvanced2 =
    { 0xae14a945, 0xb90c, 0x4d0d, { 0x91, 0x27, 0x80, 0xd6, 0x65, 0xf7, 0xd7, 0x3e } };
static const GUID LOCAL_IID_IWMProfile =
    { 0x96406bdb, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID LOCAL_IID_IWMStreamConfig =
    { 0x96406bdc, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID LOCAL_IID_IWMMediaProps =
    { 0x96406bce, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };

typedef struct L_IWMWriter L_IWMWriter;
typedef struct L_IWMWriterVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMWriter *);
    ULONG   (WINAPI *Release)(L_IWMWriter *);
    HRESULT (WINAPI *SetProfileByID)(L_IWMWriter *, REFGUID);
    HRESULT (WINAPI *SetProfile)(L_IWMWriter *, void *);
    HRESULT (WINAPI *SetOutputFilename)(L_IWMWriter *, const WCHAR *);
    HRESULT (WINAPI *GetInputCount)(L_IWMWriter *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(L_IWMWriter *, DWORD, void **);
    HRESULT (WINAPI *SetInputProps)(L_IWMWriter *, DWORD, void *);
    HRESULT (WINAPI *GetInputFormatCount)(L_IWMWriter *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(L_IWMWriter *, DWORD, DWORD, void **);
    HRESULT (WINAPI *BeginWriting)(L_IWMWriter *);
    HRESULT (WINAPI *EndWriting)(L_IWMWriter *);
    HRESULT (WINAPI *AllocateSample)(L_IWMWriter *, DWORD, void **);
    HRESULT (WINAPI *WriteSample)(L_IWMWriter *, DWORD, UINT64, DWORD, void *);
    HRESULT (WINAPI *Flush)(L_IWMWriter *);
} L_IWMWriterVtbl;
struct L_IWMWriter { const L_IWMWriterVtbl *lpVtbl; };

typedef struct L_IWMStreamConfig L_IWMStreamConfig;
typedef struct L_IWMStreamConfigVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMStreamConfig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMStreamConfig *);
    ULONG   (WINAPI *Release)(L_IWMStreamConfig *);
    HRESULT (WINAPI *GetStreamType)(L_IWMStreamConfig *, GUID *);
    HRESULT (WINAPI *GetStreamNumber)(L_IWMStreamConfig *, WORD *);
    HRESULT (WINAPI *SetStreamNumber)(L_IWMStreamConfig *, WORD);
    HRESULT (WINAPI *GetStreamName)(L_IWMStreamConfig *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetStreamName)(L_IWMStreamConfig *, const WCHAR *);
    HRESULT (WINAPI *GetConnectionName)(L_IWMStreamConfig *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetConnectionName)(L_IWMStreamConfig *, const WCHAR *);
    HRESULT (WINAPI *GetBitrate)(L_IWMStreamConfig *, DWORD *);
    HRESULT (WINAPI *SetBitrate)(L_IWMStreamConfig *, DWORD);
    HRESULT (WINAPI *GetBufferWindow)(L_IWMStreamConfig *, DWORD *);
    HRESULT (WINAPI *SetBufferWindow)(L_IWMStreamConfig *, DWORD);
} L_IWMStreamConfigVtbl;
struct L_IWMStreamConfig { const L_IWMStreamConfigVtbl *lpVtbl; };

typedef struct L_IWMProfile L_IWMProfile;
typedef struct L_IWMProfileVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMProfile *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMProfile *);
    ULONG   (WINAPI *Release)(L_IWMProfile *);
    HRESULT (WINAPI *GetVersion)(L_IWMProfile *, int *);
    HRESULT (WINAPI *GetName)(L_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(L_IWMProfile *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(L_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(L_IWMProfile *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(L_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetStream)(L_IWMProfile *, DWORD, L_IWMStreamConfig **);
    HRESULT (WINAPI *GetStreamByNumber)(L_IWMProfile *, WORD, L_IWMStreamConfig **);
    HRESULT (WINAPI *RemoveStream)(L_IWMProfile *, L_IWMStreamConfig *);
    HRESULT (WINAPI *RemoveStreamByNumber)(L_IWMProfile *, WORD);
    HRESULT (WINAPI *AddStream)(L_IWMProfile *, L_IWMStreamConfig *);
    HRESULT (WINAPI *ReconfigStream)(L_IWMProfile *, L_IWMStreamConfig *);
    HRESULT (WINAPI *CreateNewStream)(L_IWMProfile *, REFGUID, L_IWMStreamConfig **);
    HRESULT (WINAPI *GetMutualExclusionCount)(L_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(L_IWMProfile *, DWORD, IUnknown **);
    HRESULT (WINAPI *RemoveMutualExclusion)(L_IWMProfile *, IUnknown *);
    HRESULT (WINAPI *AddMutualExclusion)(L_IWMProfile *, IUnknown *);
    HRESULT (WINAPI *CreateNewMutualExclusion)(L_IWMProfile *, IUnknown **);
} L_IWMProfileVtbl;
struct L_IWMProfile { const L_IWMProfileVtbl *lpVtbl; };

typedef struct L_IWMReaderCallback L_IWMReaderCallback;
typedef struct L_IWMReaderCallbackVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMReaderCallback *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReaderCallback *);
    ULONG   (WINAPI *Release)(L_IWMReaderCallback *);
    HRESULT (WINAPI *OnStatus)(L_IWMReaderCallback *, int, HRESULT, int, BYTE *, void *);
    HRESULT (WINAPI *OnSample)(L_IWMReaderCallback *, DWORD, UINT64, UINT64, DWORD, void *, void *);
} L_IWMReaderCallbackVtbl;
struct L_IWMReaderCallback { const L_IWMReaderCallbackVtbl *lpVtbl; };

typedef struct L_IWMReaderCallbackAdvanced L_IWMReaderCallbackAdvanced;
typedef struct L_IWMReaderCallbackAdvancedVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMReaderCallbackAdvanced *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReaderCallbackAdvanced *);
    ULONG   (WINAPI *Release)(L_IWMReaderCallbackAdvanced *);
    HRESULT (WINAPI *OnStreamSample)(L_IWMReaderCallbackAdvanced *, WORD, UINT64, UINT64, DWORD, void *, void *);
    HRESULT (WINAPI *OnTime)(L_IWMReaderCallbackAdvanced *, UINT64, void *);
    HRESULT (WINAPI *OnStreamSelection)(L_IWMReaderCallbackAdvanced *, WORD, WORD *, int *, void *);
    HRESULT (WINAPI *OnOutputPropsChanged)(L_IWMReaderCallbackAdvanced *, DWORD, void *, void *);
    HRESULT (WINAPI *AllocateForStream)(L_IWMReaderCallbackAdvanced *, WORD, DWORD, void **, void *);
    HRESULT (WINAPI *AllocateForOutput)(L_IWMReaderCallbackAdvanced *, DWORD, DWORD, void **, void *);
} L_IWMReaderCallbackAdvancedVtbl;
struct L_IWMReaderCallbackAdvanced { const L_IWMReaderCallbackAdvancedVtbl *lpVtbl; };

typedef struct L_IWMReader L_IWMReader;
typedef struct L_IWMReaderVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReader *);
    ULONG   (WINAPI *Release)(L_IWMReader *);
    HRESULT (WINAPI *Open)(L_IWMReader *, const WCHAR *, L_IWMReaderCallback *, void *);
    HRESULT (WINAPI *Close)(L_IWMReader *);
    HRESULT (WINAPI *GetOutputCount)(L_IWMReader *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(L_IWMReader *, DWORD, void **);
    HRESULT (WINAPI *SetOutputProps)(L_IWMReader *, DWORD, void *);
    HRESULT (WINAPI *GetOutputFormatCount)(L_IWMReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(L_IWMReader *, DWORD, DWORD, void **);
    HRESULT (WINAPI *Start)(L_IWMReader *, UINT64, UINT64, float, void *);
    HRESULT (WINAPI *Stop)(L_IWMReader *);
    HRESULT (WINAPI *Pause)(L_IWMReader *);
    HRESULT (WINAPI *Resume)(L_IWMReader *);
} L_IWMReaderVtbl;
struct L_IWMReader { const L_IWMReaderVtbl *lpVtbl; };

typedef struct L_IWMReaderAdvanced2 L_IWMReaderAdvanced2;
typedef struct L_IWMReaderAdvanced2Vtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMReaderAdvanced2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMReaderAdvanced2 *);
    ULONG   (WINAPI *Release)(L_IWMReaderAdvanced2 *);
    /* IWMReaderAdvanced (slots 3..22 = 20 methods) */
    void *adv_pad[20];
    /* IWMReaderAdvanced2 (slots 23..36 = 14 methods before OpenStream at slot 37) */
    void *adv2_pad[14];
    HRESULT (WINAPI *OpenStream)(L_IWMReaderAdvanced2 *, IStream *, L_IWMReaderCallback *, void *);
} L_IWMReaderAdvanced2Vtbl;
struct L_IWMReaderAdvanced2 { const L_IWMReaderAdvanced2Vtbl *lpVtbl; };

typedef struct L_IWMSyncReader L_IWMSyncReader;
typedef struct L_IWMSyncReaderVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IWMSyncReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(L_IWMSyncReader *);
    ULONG   (WINAPI *Release)(L_IWMSyncReader *);
    HRESULT (WINAPI *Open)(L_IWMSyncReader *, const WCHAR *);
    HRESULT (WINAPI *Close)(L_IWMSyncReader *);
    void *sync_pad[18];
    HRESULT (WINAPI *OpenStream)(L_IWMSyncReader *, IStream *);
} L_IWMSyncReaderVtbl;
struct L_IWMSyncReader { const L_IWMSyncReaderVtbl *lpVtbl; };

typedef HRESULT (WINAPI *PFN_WMCreateWriter)(IUnknown *, L_IWMWriter **);
typedef HRESULT (WINAPI *PFN_WMCreateReader)(IUnknown *, DWORD, L_IWMReader **);
typedef HRESULT (WINAPI *PFN_WMCreateSyncReader)(IUnknown *, DWORD, L_IWMSyncReader **);

/* =========================================================================
 * H12M-8: Writer::BeginWriting UnwindUndo on starting_, prof pin, and sc
 * ========================================================================= */
typedef struct {
    L_IWMStreamConfig iface;
    LONG refs;
    volatile LONG arm_throw;
} FakeStreamCfg;

static HRESULT WINAPI fsc_qi(L_IWMStreamConfig *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &LOCAL_IID_IWMStreamConfig)) {
        InterlockedIncrement(&((FakeStreamCfg *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsc_addref(L_IWMStreamConfig *T) { return (ULONG)InterlockedIncrement(&((FakeStreamCfg *)T)->refs); }
static ULONG WINAPI fsc_release(L_IWMStreamConfig *T) { return (ULONG)InterlockedDecrement(&((FakeStreamCfg *)T)->refs); }
static HRESULT WINAPI fsc_gst(L_IWMStreamConfig *T, GUID *g) { (void)T; *g = MFMediaType_Audio; return S_OK; }
static HRESULT WINAPI fsc_gsn(L_IWMStreamConfig *T, WORD *n) { (void)T; *n = 1; return S_OK; }
static HRESULT WINAPI fsc_ssn(L_IWMStreamConfig *T, WORD n) { (void)T;(void)n; return S_OK; }
static HRESULT WINAPI fsc_gname(L_IWMStreamConfig *T, WCHAR *s, WORD *l) { (void)T;(void)s;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI fsc_sname(L_IWMStreamConfig *T, const WCHAR *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fsc_gconn(L_IWMStreamConfig *T, WCHAR *s, WORD *l) { (void)T;(void)s;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI fsc_sconn(L_IWMStreamConfig *T, const WCHAR *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fsc_gbr(L_IWMStreamConfig *T, DWORD *br)
{
    FakeStreamCfg *s = (FakeStreamCfg *)T;
    if (InterlockedCompareExchange(&s->arm_throw, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *br = 64000;
    return S_OK;
}
static HRESULT WINAPI fsc_sbr(L_IWMStreamConfig *T, DWORD br) { (void)T;(void)br; return S_OK; }
static HRESULT WINAPI fsc_gbw(L_IWMStreamConfig *T, DWORD *ms) { (void)T; *ms = 1000; return S_OK; }
static HRESULT WINAPI fsc_sbw(L_IWMStreamConfig *T, DWORD ms) { (void)T;(void)ms; return S_OK; }

static const L_IWMStreamConfigVtbl g_fsc_vtbl = {
    fsc_qi, fsc_addref, fsc_release,
    fsc_gst, fsc_gsn, fsc_ssn, fsc_gname, fsc_sname, fsc_gconn, fsc_sconn,
    fsc_gbr, fsc_sbr, fsc_gbw, fsc_sbw
};

typedef struct {
    L_IWMProfile iface;
    LONG refs;
    volatile LONG arm_throw_count;
    FakeStreamCfg *sc;
} FakeProfile;

static HRESULT WINAPI fprof_qi(L_IWMProfile *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &LOCAL_IID_IWMProfile)) {
        InterlockedIncrement(&((FakeProfile *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fprof_addref(L_IWMProfile *T) { return (ULONG)InterlockedIncrement(&((FakeProfile *)T)->refs); }
static ULONG WINAPI fprof_release(L_IWMProfile *T) { return (ULONG)InterlockedDecrement(&((FakeProfile *)T)->refs); }
static HRESULT WINAPI fprof_gv(L_IWMProfile *T, int *v) { (void)T; *v = 0x00080000; return S_OK; }
static HRESULT WINAPI fprof_gn(L_IWMProfile *T, WCHAR *s, DWORD *l) { (void)T;(void)s;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI fprof_sn(L_IWMProfile *T, const WCHAR *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fprof_gd(L_IWMProfile *T, WCHAR *s, DWORD *l) { (void)T;(void)s;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI fprof_sd(L_IWMProfile *T, const WCHAR *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fprof_gsc(L_IWMProfile *T, DWORD *cnt)
{
    FakeProfile *p = (FakeProfile *)T;
    if (InterlockedCompareExchange(&p->arm_throw_count, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *cnt = p->sc ? 1 : 0;
    return S_OK;
}
static HRESULT WINAPI fprof_gs(L_IWMProfile *T, DWORD idx, L_IWMStreamConfig **out)
{
    FakeProfile *p = (FakeProfile *)T;
    if (idx == 0 && p->sc) {
        InterlockedIncrement(&p->sc->refs);
        *out = &p->sc->iface;
        return S_OK;
    }
    *out = NULL;
    return E_INVALIDARG;
}
static HRESULT WINAPI fprof_gsbn(L_IWMProfile *T, WORD n, L_IWMStreamConfig **o) { (void)T;(void)n; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fprof_rs(L_IWMProfile *T, L_IWMStreamConfig *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fprof_rsbn(L_IWMProfile *T, WORD n) { (void)T;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI fprof_as(L_IWMProfile *T, L_IWMStreamConfig *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fprof_rcs(L_IWMProfile *T, L_IWMStreamConfig *s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI fprof_cns(L_IWMProfile *T, REFGUID g, L_IWMStreamConfig **o) { (void)T;(void)g; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fprof_gmec(L_IWMProfile *T, DWORD *c) { (void)T; *c = 0; return S_OK; }
static HRESULT WINAPI fprof_gme(L_IWMProfile *T, DWORD i, IUnknown **o) { (void)T;(void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fprof_rme(L_IWMProfile *T, IUnknown *m) { (void)T;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI fprof_ame(L_IWMProfile *T, IUnknown *m) { (void)T;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI fprof_cnme(L_IWMProfile *T, IUnknown **o) { (void)T; *o = NULL; return E_NOTIMPL; }

static const L_IWMProfileVtbl g_fprof_vtbl = {
    fprof_qi, fprof_addref, fprof_release,
    fprof_gv, fprof_gn, fprof_sn, fprof_gd, fprof_sd,
    fprof_gsc, fprof_gs, fprof_gsbn, fprof_rs, fprof_rsbn, fprof_as, fprof_rcs, fprof_cns,
    fprof_gmec, fprof_gme, fprof_rme, fprof_ame, fprof_cnme
};

static void test_h12m8_wmv_writer_begin_writing_unwind(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "H12M-8 LoadLibraryA(wmvcore.dll) failed");
    if (!wmv) return;

    PFN_WMCreateWriter pWMCreateWriter =
        (PFN_WMCreateWriter)(void *)GetProcAddress(wmv, "WMCreateWriter");
    CHECK(pWMCreateWriter != NULL, "H12M-8 WMCreateWriter missing");
    if (!pWMCreateWriter) return;

    L_IWMWriter *w = NULL;
    HRESULT hr = pWMCreateWriter(NULL, &w);
    CHECK(hr == S_OK && w != NULL, "H12M-8 WMCreateWriter hr=0x%08lx", (unsigned long)hr);
    if (!w) return;

    FakeStreamCfg sc = { { &g_fsc_vtbl }, 1, 0 };
    FakeProfile prof = { { &g_fprof_vtbl }, 1, 0, &sc };

    hr = w->lpVtbl->SetProfile(w, &prof.iface);
    CHECK(hr == S_OK && prof.refs == 2, "H12M-8 SetProfile hr=0x%08lx refs=%ld", (unsigned long)hr, (long)prof.refs);

    /* Case 8a: Unwind inside prof->GetStreamCount */
    g_seh_tid = GetCurrentThreadId();
    g_seh_caught = 0;
    prof.arm_throw_count = 1;
    if (setjmp(g_seh_jmp) == 0) {
        w->lpVtbl->BeginWriting(w);
        CHECK(0, "H12M-8a BeginWriting did not throw as expected");
    }
    g_seh_tid = 0;
    CHECK(g_seh_caught == 1, "H12M-8a expected 1 SEH catch, got %ld", (long)g_seh_caught);

    /* starting_ must be cleared so subsequent BeginWriting succeeds! */
    hr = w->lpVtbl->BeginWriting(w);
    CHECK(hr == S_OK, "H12M-8a second BeginWriting after unwind hr=0x%08lx (want S_OK, NS_E_INVALID_REQUEST=wedged)",
          (unsigned long)hr);
    if (hr == S_OK) w->lpVtbl->EndWriting(w);

    /* Case 8b: Unwind inside sc->GetBitrate (inside read_stream_media_type) */
    g_seh_tid = GetCurrentThreadId();
    g_seh_caught = 0;
    sc.arm_throw = 1;
    if (setjmp(g_seh_jmp) == 0) {
        w->lpVtbl->BeginWriting(w);
        CHECK(0, "H12M-8b BeginWriting(sc) did not throw as expected");
    }
    g_seh_tid = 0;
    CHECK(g_seh_caught == 1, "H12M-8b expected 1 SEH catch, got %ld", (long)g_seh_caught);
    CHECK(sc.refs == 1, "H12M-8b sc.refs=%ld leaked (want 1)", (long)sc.refs);

    /* starting_ must again be cleared */
    hr = w->lpVtbl->BeginWriting(w);
    CHECK(hr == S_OK, "H12M-8b BeginWriting after sc unwind hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) w->lpVtbl->EndWriting(w);

    /* Release Writer -> prof->refs must drop back to 1 (no leaked ComBoxNode pin!) */
    w->lpVtbl->Release(w);
    CHECK(prof.refs == 1, "H12M-8 prof.refs=%ld after Writer::Release (want 1 — pin leaked!)", (long)prof.refs);
    CHECK(sc.refs == 1, "H12M-8 sc.refs=%ld after Writer::Release (want 1)", (long)sc.refs);
}

/* =========================================================================
 * H12M-2: WMVCore RpcWorker, AsyncState::thread_main, AsyncReader::open unwind
 * ========================================================================= */
/* Minimal 44 + 320 byte PCM WAV in memory so FFmpeg opens it reliably on both arches */
typedef struct {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONG size;
    ULONG pos;
    volatile LONG exit_in_read;
    volatile LONG exit_on_read_n;
    volatile LONG read_count;
    volatile LONG throw_in_read;
} MemWavStream;

static HRESULT WINAPI mws_qi(IStream *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((MemWavStream *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mws_addref(IStream *T) { return (ULONG)InterlockedIncrement(&((MemWavStream *)T)->refs); }
static ULONG WINAPI mws_release(IStream *T) { return (ULONG)InterlockedDecrement(&((MemWavStream *)T)->refs); }
static HRESULT WINAPI mws_read(IStream *T, void *pv, ULONG cb, ULONG *rd)
{
    MemWavStream *s = (MemWavStream *)T;
    LONG ncall = InterlockedIncrement(&s->read_count);
    if (InterlockedCompareExchange(&s->throw_in_read, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (InterlockedCompareExchange(&s->exit_in_read, 0, 1) == 1)
        ExitThread(0);
    if (s->exit_on_read_n > 0 && ncall == s->exit_on_read_n)
        ExitThread(0);
    ULONG avail = s->pos < s->size ? s->size - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (rd) *rd = n;
    return S_OK;
}
static HRESULT WINAPI mws_write(IStream *T, const void *pv, ULONG cb, ULONG *wr) { (void)T;(void)pv;(void)cb;(void)wr; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI mws_seek(IStream *T, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *npos)
{
    MemWavStream *s = (MemWavStream *)T;
    LONGLONG base = orig == STREAM_SEEK_CUR ? (LONGLONG)s->pos : (orig == STREAM_SEEK_END ? (LONGLONG)s->size : 0);
    LONGLONG np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    if ((ULONGLONG)np > s->size) np = s->size;
    s->pos = (ULONG)np;
    if (npos) npos->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI mws_setsize(IStream *T, ULARGE_INTEGER sz) { (void)T;(void)sz; return E_NOTIMPL; }
static HRESULT WINAPI mws_copyto(IStream *T, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T;(void)d;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mws_commit(IStream *T, DWORD f) { (void)T;(void)f; return S_OK; }
static HRESULT WINAPI mws_revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI mws_lock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI mws_unlock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI mws_stat(IStream *T, STATSTG *st, DWORD f)
{
    MemWavStream *s = (MemWavStream *)T;
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = s->size;
    return S_OK;
}
static HRESULT WINAPI mws_clone(IStream *T, IStream **o) { (void)T; if (o) *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_mws_vtbl = {
    mws_qi, mws_addref, mws_release,
    mws_read, mws_write, mws_seek, mws_setsize, mws_copyto,
    mws_commit, mws_revert, mws_lock, mws_unlock, mws_stat, mws_clone
};

static void make_pcm_wav(BYTE *buf, ULONG total_size)
{
    ULONG data_sz = total_size - 44;
    ULONG riff_sz = total_size - 8;
    memset(buf, 0, total_size);
    memcpy(buf + 0, "RIFF", 4);
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    DWORD fmt_sz = 16; WORD fmt_tag = 1, ch = 1, align = 2, bps = 16;
    DWORD rate = 8000, avg = 16000;
    memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &fmt_tag, 2);
    memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4);
    memcpy(buf + 28, &avg, 4);
    memcpy(buf + 32, &align, 2);
    memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    memcpy(buf + 40, &data_sz, 4);
}

typedef struct {
    L_IWMReaderCallback iface;
    L_IWMReaderCallbackAdvanced adv;
    LONG refs;
    LONG adv_refs;
    volatile LONG throw_in_qi;
    volatile LONG throw_in_addref;
    volatile LONG exit_in_opened;
    HANDLE opened_ev;
    HANDLE block_ev;
    volatile DWORD thread_tid;
} FakeReaderCb;

static FakeReaderCb *rcb_from_adv(L_IWMReaderCallbackAdvanced *a)
{
    return (FakeReaderCb *)((BYTE *)a - offsetof(FakeReaderCb, adv));
}
static HRESULT WINAPI rcb_qi(L_IWMReaderCallback *T, REFIID r, void **o)
{
    FakeReaderCb *c = (FakeReaderCb *)T;
    if (IsEqualIID(r, &LOCAL_IID_IWMReaderCallbackAdvanced)) {
        if (InterlockedCompareExchange(&c->throw_in_qi, 0, 1) == 1)
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        InterlockedIncrement(&c->adv_refs);
        *o = &c->adv;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &LOCAL_IID_IWMReaderCallback)) {
        InterlockedIncrement(&c->refs);
        *o = &c->iface;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rcb_addref(L_IWMReaderCallback *T)
{
    FakeReaderCb *c = (FakeReaderCb *)T;
    if (InterlockedCompareExchange(&c->throw_in_addref, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI rcb_release(L_IWMReaderCallback *T)
{
    return (ULONG)InterlockedDecrement(&((FakeReaderCb *)T)->refs);
}
static HRESULT WINAPI rcb_on_status(L_IWMReaderCallback *T, int st, HRESULT hr, int dt, BYTE *val, void *ctx)
{
    FakeReaderCb *c = (FakeReaderCb *)T;
    (void)hr; (void)dt; (void)val; (void)ctx;
    if (st == WMT_OPENED_LOCAL) {
        c->thread_tid = GetCurrentThreadId();
        if (c->opened_ev) SetEvent(c->opened_ev);
        if (InterlockedCompareExchange(&c->exit_in_opened, 0, 1) == 1)
            ExitThread(0);
        if (c->block_ev) WaitForSingleObject(c->block_ev, 5000);
    }
    return S_OK;
}
static HRESULT WINAPI rcb_on_sample(L_IWMReaderCallback *T, DWORD o, UINT64 t, UINT64 d, DWORD f, void *s, void *c)
{
    (void)T;(void)o;(void)t;(void)d;(void)f;(void)s;(void)c;
    return S_OK;
}
static const L_IWMReaderCallbackVtbl g_rcb_vtbl = {
    rcb_qi, rcb_addref, rcb_release, rcb_on_status, rcb_on_sample
};

static HRESULT WINAPI radv_qi(L_IWMReaderCallbackAdvanced *T, REFIID r, void **o) { return rcb_qi(&rcb_from_adv(T)->iface, r, o); }
static ULONG WINAPI radv_addref(L_IWMReaderCallbackAdvanced *T) { return (ULONG)InterlockedIncrement(&rcb_from_adv(T)->adv_refs); }
static ULONG WINAPI radv_release(L_IWMReaderCallbackAdvanced *T) { return (ULONG)InterlockedDecrement(&rcb_from_adv(T)->adv_refs); }
static HRESULT WINAPI radv_oss(L_IWMReaderCallbackAdvanced *T, WORD s, UINT64 t, UINT64 d, DWORD f, void *b, void *c) { (void)T;(void)s;(void)t;(void)d;(void)f;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI radv_ot(L_IWMReaderCallbackAdvanced *T, UINT64 t, void *c) { (void)T;(void)t;(void)c; return S_OK; }
static HRESULT WINAPI radv_osel(L_IWMReaderCallbackAdvanced *T, WORD n, WORD *s, int *sel, void *c) { (void)T;(void)n;(void)s;(void)sel;(void)c; return S_OK; }
static HRESULT WINAPI radv_oop(L_IWMReaderCallbackAdvanced *T, DWORD o, void *m, void *c) { (void)T;(void)o;(void)m;(void)c; return S_OK; }
static HRESULT WINAPI radv_afs(L_IWMReaderCallbackAdvanced *T, WORD s, DWORD sz, void **b, void *c) { (void)T;(void)s;(void)sz;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI radv_afo(L_IWMReaderCallbackAdvanced *T, DWORD o, DWORD sz, void **b, void *c) { (void)T;(void)o;(void)sz;(void)b;(void)c; return E_NOTIMPL; }
static const L_IWMReaderCallbackAdvancedVtbl g_radv_vtbl = {
    radv_qi, radv_addref, radv_release, radv_oss, radv_ot, radv_osel, radv_oop, radv_afs, radv_afo
};

static void test_h12m2_wmv_async_reader_unwind(void)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL, "H12M-2 LoadLibraryA(wmvcore.dll) failed");
    if (!wmv) return;

    PFN_WMCreateReader pWMCreateReader =
        (PFN_WMCreateReader)(void *)GetProcAddress(wmv, "WMCreateReader");
    CHECK(pWMCreateReader != NULL, "H12M-2 WMCreateReader missing");
    if (!pWMCreateReader) return;

    BYTE wav[44 + 640];
    make_pcm_wav(wav, sizeof(wav));

    /* 2a: RpcWorker::entry ExitThread inside guest IStream::Read -> OpenStream MUST NOT deadlock! */
    {
        L_IWMReader *r = NULL;
        L_IWMReaderAdvanced2 *adv2 = NULL;
        CHECK(pWMCreateReader(NULL, 0, &r) == S_OK && r, "H12M-2a WMCreateReader");
        if (r) {
            CHECK(r->lpVtbl->QueryInterface(r, &LOCAL_IID_IWMReaderAdvanced2, (void **)&adv2) == S_OK && adv2,
                  "H12M-2a QI IWMReaderAdvanced2");
            if (adv2) {
                MemWavStream ms = { { &g_mws_vtbl }, 1, wav, sizeof(wav), 0, 1, 0, 0, 0 };
                FakeReaderCb cb = { { &g_rcb_vtbl }, { &g_radv_vtbl }, 1, 1, 0, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0 };

                HANDLE cancel = NULL, wd = wd_start("H12M-2a RpcWorker ExitThread", &cancel);
                HRESULT hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
                wd_stop(wd, cancel);
                CHECK(FAILED(hr), "H12M-2a OpenStream after io_worker ExitThread expected failure, got 0x%08lx",
                      (unsigned long)hr);

                /* Reader must NOT be wedged in opening=true: a normal OpenStream must now succeed! */
                ms.pos = 0;
                ms.exit_in_read = 0;
                hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
                CHECK(hr == S_OK, "H12M-2a re-OpenStream after RpcWorker death hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    WaitForSingleObject(cb.opened_ev, 2000);
                    CHECK(r->lpVtbl->Close(r) == S_OK, "H12M-2a Close after re-open");
                }
                CloseHandle(cb.opened_ev);
                adv2->lpVtbl->Release(adv2);
            }
            r->lpVtbl->Release(r);
        }
    }

    /* 2b: AsyncReader::open SEH unwind in cb->QueryInterface and cb->AddRef -> must NOT wedge opening or leak cba */
    {
        L_IWMReader *r = NULL;
        L_IWMReaderAdvanced2 *adv2 = NULL;
        CHECK(pWMCreateReader(NULL, 0, &r) == S_OK && r, "H12M-2b WMCreateReader");
        if (r && r->lpVtbl->QueryInterface(r, &LOCAL_IID_IWMReaderAdvanced2, (void **)&adv2) == S_OK && adv2) {
            MemWavStream ms = { { &g_mws_vtbl }, 1, wav, sizeof(wav), 0, 0, 0, 0, 0 };
            FakeReaderCb cb = { { &g_rcb_vtbl }, { &g_radv_vtbl }, 1, 1, 1, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0 };

            /* Throw in cb->QueryInterface */
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            if (setjmp(g_seh_jmp) == 0) {
                adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
                CHECK(0, "H12M-2b QI did not throw");
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "H12M-2b QI catch count=%ld", (long)g_seh_caught);

            /* Throw in cb->AddRef (AFTER QI returned cba) -> cba must be released! */
            ms.pos = 0;
            cb.throw_in_qi = 0;
            cb.throw_in_addref = 1;
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            if (setjmp(g_seh_jmp) == 0) {
                adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
                CHECK(0, "H12M-2b AddRef did not throw");
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "H12M-2b AddRef catch count=%ld", (long)g_seh_caught);
            CHECK(cb.adv_refs == 1, "H12M-2b cba leaked on AddRef unwind: adv_refs=%ld (want 1)", (long)cb.adv_refs);

            /* Reader must NOT be wedged (opening==false, core closed) -> subsequent OpenStream succeeds! */
            ms.pos = 0;
            cb.throw_in_addref = 0;
            HRESULT hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
            CHECK(hr == S_OK, "H12M-2b subsequent OpenStream after unwind hr=0x%08lx (E_UNEXPECTED=wedged!)",
                  (unsigned long)hr);
            if (hr == S_OK) {
                CHECK(WaitForSingleObject(cb.opened_ev, 2000) == WAIT_OBJECT_0, "H12M-2b WMT_OPENED");
                CHECK(r->lpVtbl->Close(r) == S_OK, "H12M-2b Close");
            }
            CloseHandle(cb.opened_ev);
            adv2->lpVtbl->Release(adv2);
        }
        if (r) r->lpVtbl->Release(r);
    }

    /* 2c: AsyncState::thread_main ExitThread inside cb->OnStatus(WMT_OPENED) -> Close & Release MUST NOT deadlock! */
    {
        L_IWMReader *r = NULL;
        L_IWMReaderAdvanced2 *adv2 = NULL;
        CHECK(pWMCreateReader(NULL, 0, &r) == S_OK && r, "H12M-2c WMCreateReader");
        if (r && r->lpVtbl->QueryInterface(r, &LOCAL_IID_IWMReaderAdvanced2, (void **)&adv2) == S_OK && adv2) {
            MemWavStream ms = { { &g_mws_vtbl }, 1, wav, sizeof(wav), 0, 0, 0, 0, 0 };
            FakeReaderCb cb = { { &g_rcb_vtbl }, { &g_radv_vtbl }, 1, 1, 0, 0, 1, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0 };

            HRESULT hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
            CHECK(hr == S_OK, "H12M-2c OpenStream hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                CHECK(WaitForSingleObject(cb.opened_ev, 2000) == WAIT_OBJECT_0, "H12M-2c WMT_OPENED wait");
                Sleep(30); /* let delivery thread execute ExitThread(0) */

                HANDLE cancel = NULL, wd = wd_start("H12M-2c Close after delivery thread ExitThread", &cancel);
                r->lpVtbl->Close(r);
                wd_stop(wd, cancel);

                /* Re-open after dead delivery thread must also succeed cleanly! */
                ms.pos = 0;
                cb.exit_in_opened = 0;
                ResetEvent(cb.opened_ev);
                wd = wd_start("H12M-2c re-OpenStream after dead delivery thread", &cancel);
                hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
                wd_stop(wd, cancel);
                CHECK(hr == S_OK, "H12M-2c re-OpenStream hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK) {
                    CHECK(WaitForSingleObject(cb.opened_ev, 2000) == WAIT_OBJECT_0, "H12M-2c re-open WMT_OPENED");
                    CHECK(r->lpVtbl->Close(r) == S_OK, "H12M-2c final Close");
                }
            }
            CloseHandle(cb.opened_ev);
            adv2->lpVtbl->Release(adv2);
            r->lpVtbl->Release(r);
            CHECK(cb.refs == 1 && cb.adv_refs == 1,
                  "H12M-2c callback refs after Release: refs=%ld adv_refs=%ld (want 1, 1)",
                  (long)cb.refs, (long)cb.adv_refs);
            CHECK(ms.refs == 1, "H12M-2c stream refs=%ld (want 1)", (long)ms.refs);
        }
    }

    /* 2d (R1 #3b): WmCore::open StreamBytes CallRefs — SEH unwind in guest IStream::Read must not leak IStream ref */
    {
        PFN_WMCreateSyncReader pWMCreateSyncReader =
            (PFN_WMCreateSyncReader)(void *)GetProcAddress(wmv, "WMCreateSyncReader");
        CHECK(pWMCreateSyncReader != NULL, "H12M-2d WMCreateSyncReader missing");
        if (pWMCreateSyncReader) {
            L_IWMSyncReader *sr = NULL;
            CHECK(pWMCreateSyncReader(NULL, 0, &sr) == S_OK && sr, "H12M-2d WMCreateSyncReader");
            if (sr) {
                MemWavStream ms = { { &g_mws_vtbl }, 1, wav, sizeof(wav), 0, 0, 0, 0, 1 };
                g_seh_tid = GetCurrentThreadId();
                g_seh_caught = 0;
                if (setjmp(g_seh_jmp) == 0) {
                    sr->lpVtbl->OpenStream(sr, &ms.iface);
                    CHECK(0, "H12M-2d SyncReader::OpenStream did not throw");
                }
                g_seh_tid = 0;
                CHECK(g_seh_caught == 1, "H12M-2d expected 1 SEH catch, got %ld", (long)g_seh_caught);
                CHECK(ms.refs == 1, "H12M-2d StreamBytes leaked guest IStream ref: ms.refs=%ld (want 1)",
                      (long)ms.refs);
                sr->lpVtbl->Release(sr);
            }
        }
    }

    /* 2e (R1 #2): Mid-open io_worker ExitThread on later Read -> failed OpenStream must close half-opened WmCore & release IStream */
    {
        L_IWMReader *r = NULL;
        L_IWMReaderAdvanced2 *adv2 = NULL;
        CHECK(pWMCreateReader(NULL, 0, &r) == S_OK && r, "H12M-2e WMCreateReader");
        if (r && r->lpVtbl->QueryInterface(r, &LOCAL_IID_IWMReaderAdvanced2, (void **)&adv2) == S_OK && adv2) {
            /* Large enough WAV so FFmpeg/scan performs multiple reads; exit on read #2 */
            BYTE big_wav[44 + 4096];
            make_pcm_wav(big_wav, sizeof(big_wav));
            MemWavStream ms = { { &g_mws_vtbl }, 1, big_wav, sizeof(big_wav), 0, 0, 2, 0, 0 };
            FakeReaderCb cb = { { &g_rcb_vtbl }, { &g_radv_vtbl }, 1, 1, 0, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0 };

            HANDLE cancel = NULL, wd = wd_start("H12M-2e mid-open io_worker ExitThread", &cancel);
            HRESULT hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
            wd_stop(wd, cancel);
            if (FAILED(hr)) {
                CHECK(ms.refs == 1, "H12M-2e failed OpenStream leaked IStream ref (core not closed): ms.refs=%ld",
                      (long)ms.refs);
            } else {
                /* If FFmpeg buffered the whole clip in read #1, still close cleanly */
                WaitForSingleObject(cb.opened_ev, 2000);
                r->lpVtbl->Close(r);
            }
            /* Subsequent normal open must succeed cleanly */
            ms.pos = 0; ms.exit_on_read_n = 0; ms.read_count = 0;
            ResetEvent(cb.opened_ev);
            hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
            CHECK(hr == S_OK, "H12M-2e subsequent OpenStream hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                CHECK(WaitForSingleObject(cb.opened_ev, 2000) == WAIT_OBJECT_0, "H12M-2e WMT_OPENED");
                CHECK(r->lpVtbl->Close(r) == S_OK, "H12M-2e Close");
            }
            CloseHandle(cb.opened_ev);
            adv2->lpVtbl->Release(adv2);
            r->lpVtbl->Release(r);
            CHECK(ms.refs == 1 && cb.refs == 1 && cb.adv_refs == 1,
                  "H12M-2e final refs ms=%ld cb=%ld adv=%ld (want 1,1,1)",
                  (long)ms.refs, (long)cb.refs, (long)cb.adv_refs);
        }
    }

    /* 2f (R1 #1): External TerminateThread on delivery thread -> workers stopped before cb/cba release on Release & re-Open */
    {
        L_IWMReader *r = NULL;
        L_IWMReaderAdvanced2 *adv2 = NULL;
        CHECK(pWMCreateReader(NULL, 0, &r) == S_OK && r, "H12M-2f WMCreateReader");
        if (r && r->lpVtbl->QueryInterface(r, &LOCAL_IID_IWMReaderAdvanced2, (void **)&adv2) == S_OK && adv2) {
            MemWavStream ms = { { &g_mws_vtbl }, 1, wav, sizeof(wav), 0, 0, 0, 0, 0 };
            HANDLE blk = CreateEventA(NULL, TRUE, FALSE, NULL);
            FakeReaderCb cb = { { &g_rcb_vtbl }, { &g_radv_vtbl }, 1, 1, 0, 0, 0, CreateEventA(NULL, TRUE, FALSE, NULL), blk, 0 };

            HRESULT hr = adv2->lpVtbl->OpenStream(adv2, &ms.iface, &cb.iface, NULL);
            CHECK(hr == S_OK, "H12M-2f OpenStream hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                CHECK(WaitForSingleObject(cb.opened_ev, 2000) == WAIT_OBJECT_0 && cb.thread_tid != 0,
                      "H12M-2f WMT_OPENED tid=%lu", (unsigned long)cb.thread_tid);
                HANDLE th = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb.thread_tid);
                CHECK(th != NULL, "H12M-2f OpenThread failed");
                if (th) {
                    CHECK(TerminateThread(th, 0), "H12M-2f TerminateThread failed");
                    WaitForSingleObject(th, 2000);
                    CloseHandle(th);
                }
                /* Directly Release without Close -> ~AsyncReader -> ~AsyncState stops workers before releasing cb/cba */
                HANDLE cancel = NULL, wd = wd_start("H12M-2f Release after TerminateThread", &cancel);
                adv2->lpVtbl->Release(adv2);
                r->lpVtbl->Release(r);
                wd_stop(wd, cancel);
                CHECK(cb.refs == 1 && cb.adv_refs == 1 && ms.refs == 1,
                      "H12M-2f refs after Release: cb=%ld adv=%ld ms=%ld (want 1,1,1)",
                      (long)cb.refs, (long)cb.adv_refs, (long)ms.refs);
            } else {
                adv2->lpVtbl->Release(adv2);
                r->lpVtbl->Release(r);
            }
            SetEvent(blk);
            CloseHandle(blk);
            CloseHandle(cb.opened_ev);
        }
    }
}

int main(int argc, char **argv)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh_handler);
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);

    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "--h12m12") == 0) test_h12m12_raw_memory_buffer();
    if (!only || strcmp(only, "--h12m1") == 0)  test_h12m1_evr_mixer_pitch_overflow();
    if (!only || strcmp(only, "--h12m10") == 0) test_h12m10_evr_presenter_oom();
    if (!only || strcmp(only, "--h12m8") == 0)  test_h12m8_wmv_writer_begin_writing_unwind();
    if (!only || strcmp(only, "--h12m2") == 0)  test_h12m2_wmv_async_reader_unwind();

    MFShutdown();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H12_W3B_MF_WMV_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H12_W3B_MF_WMV_1440 OK\n");
    return 0;
}
