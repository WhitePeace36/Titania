/*
 * Bug Hunt 24 — Media & Input + Class B dshow tt_unwind_locks Regression Tests
 *
 * Covers:
 *  1. DirectInput DeviceT::QueryInterface(IID_IUnknown) COM identity stability
 *     across ANSI -> Wide lazy interface creation (`src/dinput.cpp`).
 *  2. DirectSound DsLock 3+ thread contention + SuspendThread/ResumeThread
 *     (`SUSP-FUTEX-1` stranded FUTEX_WAKE(1) regression) + DMO SEH unwind
 *     in `Discontinuity()` & `Release()` (`src/dsound_internal.h`, `src/dsound.cpp`).
 *  3. DirectShow Class B `tt_unwind_locks` (`BaseFilter::cond_wait_until`,
 *     `cond_wait_answering`, `join_unlocking_recursive`) under guest WndProc
 *     SEH unwind & TerminateThread (`src/dshow.h`, `src/dshow_base.cpp`).
 *  4. EVR `IMFVideoDisplayControl` (`src/dshow_render.cpp`):
 *     - NaN rejection in `SetVideoPosition`
 *     - Pre-connection `SetVideoPosition` preserved (not baked to {0,0,0,0})
 *     - Bad-pointer probing in `GetIdealVideoSize`/`GetAspectRatioMode`/
 *       `GetVideoWindow`/`GetBorderColor`/`SetVideoPosition`
 *     - Concurrent `SetBorderColor`/`GetBorderColor`/`SetAspectRatioMode`/`RepaintVideo`
 *  5. HID `HidP_*` numbered-report `report[0] == 0` rejection
 *     (`HIDP_STATUS_INCOMPATIBLE_REPORT_ID`, not wildcard match) (`src/hid.cpp`).
 *  6. `H264EncoderMFT` (`src/mf_video_classes.cpp`):
 *     - Real NV12 encode never fabricates bogus 6-byte AUD frames on EAGAIN
 *     - Multi-frame timestamps/durations preserved through ProcessOutput & DRAIN
 *  7. SAPI `SpVoiceObj` (`src/p4_com_classes.cpp`):
 *     - `ISpTTSEngine::Speak()` receives guest-heap `fmt`/`wfx` (readable & valid)
 *     - `Speak()` increments `ulStreamNum` monotonically (1, 2, 3...) instead of
 *       clamping `last_queued_ = 1`
 *  8. `mmdevapi` (`src/mmdevapi.cpp`):
 *     - Unwritable out-pointers return `E_POINTER` (no AV) on `AudioSesFactory`
 *       and `Windows.Media.Devices.MediaDevice` statics.
 *  9. `avicap32` (`src/avicap32.cpp`):
 *     - `WM_CAP_GRAB_FRAME` respects >16 MiB `BITMAPINFOHEADER` format without
 *       artificial 16 MiB cap (with `TITANIA_TEST_AVICAP_MOCK=1`).
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define DIRECTINPUT_VERSION 0x0800
#define _WIN32_WINNT 0x0A00

#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <dsound.h>
#include <dinput.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#ifndef MF_E_TRANSFORM_NEED_MORE_INPUT
#define MF_E_TRANSFORM_NEED_MORE_INPUT ((HRESULT)0xC00D6D72L)
#endif
#include <hidsdi.h>
#include <hidpi.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- Deadlock watchdog ---- */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- VEH + setjmp for intentional SEH unwind ---- */
#define TEST_SEH_CODE 0xE0002440u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_seh_armed, 0, 0) &&
        ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        InterlockedExchange(&g_seh_armed, 0);
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_SEH(stmt) ({ \
    int caught_ = 0; \
    g_seh_code = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        caught_ = 1; \
    } \
    caught_; \
})

static void *g_bad_page = NULL;

/* ================================================================== 1. DirectInput IUnknown identity */

static void test_dinput_iunknown_identity(void)
{
    g_wd_stage = "dinput_iunknown";
    IDirectInput8A *di = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                    &IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(SUCCEEDED(hr) && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    IDirectInputDevice8A *devA = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &devA, NULL);
    CHECK(SUCCEEDED(hr) && devA != NULL, "CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
    if (devA) {
        IUnknown *u1 = NULL, *u2 = NULL, *u3 = NULL;
        IDirectInputDevice8W *devW = NULL;

        hr = IDirectInputDevice8_QueryInterface(devA, &IID_IUnknown, (void **)&u1);
        CHECK(hr == S_OK && u1 != NULL, "devA QI(IUnknown) #1 hr=0x%08lx", (unsigned long)hr);

        /* Lazily materialize Wide tear-off */
        hr = IDirectInputDevice8_QueryInterface(devA, &IID_IDirectInputDevice8W, (void **)&devW);
        CHECK(hr == S_OK && devW != NULL, "devA QI(IDirectInputDevice8W) hr=0x%08lx", (unsigned long)hr);

        /* IUnknown identity MUST remain identical from both A and W */
        hr = IDirectInputDevice8_QueryInterface(devA, &IID_IUnknown, (void **)&u2);
        CHECK(hr == S_OK && u2 == u1, "devA QI(IUnknown) #2 matches #1 (%p vs %p)", (void *)u2, (void *)u1);

        if (devW) {
            hr = IDirectInputDevice8_QueryInterface(devW, &IID_IUnknown, (void **)&u3);
            CHECK(hr == S_OK && u3 == u1, "devW QI(IUnknown) matches devA (%p vs %p)", (void *)u3, (void *)u1);
            if (u3) IUnknown_Release(u3);
            IDirectInputDevice8_Release(devW);
        }
        if (u2) IUnknown_Release(u2);
        if (u1) IUnknown_Release(u1);
        IDirectInputDevice8_Release(devA);
    }
    IDirectInput8_Release(di);
}

/* ================================================================== 2. DirectSound DsLock suspend + DMO SEH */

typedef struct {
    IDirectSoundBuffer *buf;
    volatile LONG stop;
    volatile LONG iters;
} DsSpinCtx;

static DWORD WINAPI ds_lock_contender(void *arg)
{
    DsSpinCtx *c = (DsSpinCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD play = 0, wr = 0;
        IDirectSoundBuffer_GetCurrentPosition(c->buf, &play, &wr);
        IDirectSoundBuffer_SetVolume(c->buf, -100);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

/* Minimal custom DMO implementing IMediaObject + IMediaObjectInPlace for SEH unwind tests */
static const GUID CLSID_TestSehDmo = { 0x24402440, 0x1440, 0x4440, { 0x99, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
static const GUID IID_IMediaObject_t = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID IID_IMediaObjectInPlace_t = { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41 } };

typedef struct TestDmo TestDmo;
typedef struct {
    void **vtbl;
    TestDmo *parent;
} TestDmoInPlace;

struct TestDmo {
    void **vtbl;
    TestDmoInPlace ip;
    LONG refs;
    int throw_discontinuity;
    int throw_ip_release;
    volatile LONG mo_releases;
    volatile LONG ip_releases;
};

static TestDmo *g_active_dmo = NULL;
static int g_dmo_throw_disc = 0;
static int g_dmo_throw_ip_rel = 0;
static volatile LONG g_dmo_mo_rel_total = 0;
static volatile LONG g_dmo_ip_rel_total = 0;

static HRESULT WINAPI tdmo_qi(void *self, REFIID riid, void **out)
{
    TestDmo *d = (TestDmo *)self;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMediaObject_t)) {
        InterlockedIncrement(&d->refs);
        *out = d;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMediaObjectInPlace_t)) {
        InterlockedIncrement(&d->refs);
        *out = &d->ip;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tdmo_ar(void *self) { return (ULONG)InterlockedIncrement(&((TestDmo *)self)->refs); }
static ULONG WINAPI tdmo_rel(void *self)
{
    TestDmo *d = (TestDmo *)self;
    InterlockedIncrement(&d->mo_releases);
    InterlockedIncrement(&g_dmo_mo_rel_total);
    LONG r = InterlockedDecrement(&d->refs);
    if (r == 0) free(d);
    return (ULONG)r;
}
static HRESULT WINAPI tdmo_stub0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI tdmo_stub1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI tdmo_stub2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI tdmo_stub3(void *s, DWORD a, const void *b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI tdmo_stub4(void *s, DWORD a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI tdmo_discontinuity(void *self, DWORD idx)
{
    TestDmo *d = (TestDmo *)self;
    (void)idx;
    if (d->throw_discontinuity)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static void *g_tdmo_vtbl[23] = {
    (void *)tdmo_qi, (void *)tdmo_ar, (void *)tdmo_rel,
    (void *)tdmo_stub2, /* GetStreamCount */
    (void *)tdmo_stub2, /* GetInputStreamInfo */
    (void *)tdmo_stub2, /* GetOutputStreamInfo */
    (void *)tdmo_stub3, /* GetInputType */
    (void *)tdmo_stub3, /* GetOutputType */
    (void *)tdmo_stub3, /* SetInputType */
    (void *)tdmo_stub3, /* SetOutputType */
    (void *)tdmo_stub2, /* GetInputCurrentType */
    (void *)tdmo_stub2, /* GetOutputCurrentType */
    (void *)tdmo_stub4, /* GetInputSizeInfo */
    (void *)tdmo_stub3, /* GetOutputSizeInfo */
    (void *)tdmo_stub2, /* GetInputMaxLatency */
    (void *)tdmo_stub2, /* SetInputMaxLatency */
    (void *)tdmo_stub0, /* Flush */
    (void *)tdmo_discontinuity, /* Discontinuity (slot 17) */
    (void *)tdmo_stub0, /* AllocateStreamingResources */
    (void *)tdmo_stub0, /* FreeStreamingResources */
    (void *)tdmo_stub2, /* GetInputStatus */
    (void *)tdmo_stub3, /* ProcessInput */
    (void *)tdmo_stub4, /* ProcessOutput */
};

static HRESULT WINAPI tdmo_ip_qi(void *self, REFIID riid, void **out) { return tdmo_qi(((TestDmoInPlace *)self)->parent, riid, out); }
static ULONG WINAPI tdmo_ip_ar(void *self) { return tdmo_ar(((TestDmoInPlace *)self)->parent); }
static ULONG WINAPI tdmo_ip_rel(void *self)
{
    TestDmo *d = ((TestDmoInPlace *)self)->parent;
    int do_throw = d->throw_ip_release;
    d->throw_ip_release = 0;
    InterlockedIncrement(&d->ip_releases);
    InterlockedIncrement(&g_dmo_ip_rel_total);
    LONG r = InterlockedDecrement(&d->refs);
    if (r == 0) free(d);
    if (do_throw) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI tdmo_ip_process(void *self, ULONG sz, BYTE *data, REFERENCE_TIME start, DWORD flags)
{
    (void)self; (void)sz; (void)data; (void)start; (void)flags;
    return S_OK;
}
static HRESULT WINAPI tdmo_ip_clone(void *self, void **out) { (void)self; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tdmo_ip_latency(void *self, REFERENCE_TIME *lat) { (void)self; if (lat) *lat = 0; return S_OK; }

static void *g_tdmo_ip_vtbl[6] = {
    (void *)tdmo_ip_qi, (void *)tdmo_ip_ar, (void *)tdmo_ip_rel,
    (void *)tdmo_ip_process, (void *)tdmo_ip_clone, (void *)tdmo_ip_latency
};

typedef struct {
    void **vtbl;
    LONG refs;
} TestDmoFactory;

static HRESULT WINAPI tfac_qi(void *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&((TestDmoFactory *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tfac_ar(void *s) { return (ULONG)InterlockedIncrement(&((TestDmoFactory *)s)->refs); }
static ULONG WINAPI tfac_rel(void *s) { return (ULONG)InterlockedDecrement(&((TestDmoFactory *)s)->refs); }
static HRESULT WINAPI tfac_create(void *s, IUnknown *outer, REFIID riid, void **out)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    TestDmo *d = (TestDmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->vtbl = g_tdmo_vtbl;
    d->ip.vtbl = g_tdmo_ip_vtbl;
    d->ip.parent = d;
    d->refs = 1;
    d->throw_discontinuity = g_dmo_throw_disc;
    d->throw_ip_release = g_dmo_throw_ip_rel;
    g_active_dmo = d;
    HRESULT hr = tdmo_qi(d, riid, out);
    tdmo_rel(d);
    return hr;
}
static HRESULT WINAPI tfac_lock(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *g_tfac_vtbl[5] = { (void *)tfac_qi, (void *)tfac_ar, (void *)tfac_rel, (void *)tfac_create, (void *)tfac_lock };
static TestDmoFactory g_tfac = { g_tfac_vtbl, 1 };

static void test_dsound_lock_and_dmo_seh(void)
{
    g_wd_stage = "dsound_lock";
    IDirectSound8 *ds = NULL;
    HRESULT hr = DirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (!ds) return;

    HWND hw = CreateWindowExW(0, L"STATIC", L"ds", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for dsound");
    hr = IDirectSound8_SetCooperativeLevel(ds, hw, DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wfx = { 0 };
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    DSBUFFERDESC desc = { 0 };
    desc.dwSize = sizeof(desc);
    desc.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_CTRLVOLUME | DSBCAPS_GLOBALFOCUS;
    desc.dwBufferBytes = wfx.nAvgBytesPerSec / 4;
    desc.lpwfxFormat = &wfx;

    IDirectSoundBuffer *buf = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &desc, &buf, NULL);
    CHECK(hr == DS_OK && buf != NULL, "CreateSoundBuffer(CTRLFX) hr=0x%08lx", (unsigned long)hr);
    if (!buf) { DestroyWindow(hw); IDirectSound8_Release(ds); return; }

    /* Part A: 3 contending threads + SuspendThread/ResumeThread on waiter 1 -> no deadlock */
    DsSpinCtx ctx = { buf, 0, 0 };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, ds_lock_contender, &ctx, 0, NULL);
    for (int round = 0; round < 30; round++) {
        if (SuspendThread(th[0]) != (DWORD)-1) {
            Sleep(2);
            ResumeThread(th[0]);
        }
        Sleep(1);
    }
    LONG before = InterlockedCompareExchange(&ctx.iters, 0, 0);
    Sleep(20);
    LONG after = InterlockedCompareExchange(&ctx.iters, 0, 0);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        CHECK(WaitForSingleObject(th[i], 3000) == WAIT_OBJECT_0, "dsound contender %d exited cleanly", i);
        CloseHandle(th[i]);
    }
    CHECK(after > before, "dsound DsLock contenders kept progressing (%ld -> %ld)", (long)before, (long)after);

    /* Part B: DMO SEH unwind in Discontinuity() and in inplace->Release() */
    g_wd_stage = "dsound_dmo_seh";
    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&CLSID_TestSehDmo, (IUnknown *)&g_tfac, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject TestSehDmo hr=0x%08lx", (unsigned long)hr);

    IDirectSoundBuffer8 *buf8 = NULL;
    hr = IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundBuffer8, (void **)&buf8);
    CHECK(hr == DS_OK && buf8 != NULL, "QI IDirectSoundBuffer8 hr=0x%08lx", (unsigned long)hr);

    if (hr == S_OK && buf8) {
        DSEFFECTDESC fx = { 0 };
        fx.dwSize = sizeof(fx);
        fx.guidDSFXClass = CLSID_TestSehDmo;
        DWORD res = 0;

        /* Case B1: Discontinuity() raises SEH during Play() */
        g_dmo_throw_disc = 1;
        g_dmo_throw_ip_rel = 0;
        g_dmo_mo_rel_total = 0;
        g_dmo_ip_rel_total = 0;
        hr = IDirectSoundBuffer8_SetFX(buf8, 1, &fx, &res);
        CHECK(hr == DS_OK, "SetFX(TestSehDmo disc) hr=0x%08lx", (unsigned long)hr);
        if (hr == DS_OK) {
            int caught = CATCH_SEH(IDirectSoundBuffer8_Play(buf8, 0, 0, 0));
            CHECK(caught && g_seh_code == TEST_SEH_CODE, "Play() propagated DMO Discontinuity SEH (caught=%d)", caught);
            IDirectSoundBuffer8_Stop(buf8);
            CHECK(IDirectSoundBuffer8_SetFX(buf8, 0, NULL, NULL) == DS_OK, "SetFX(0) after Discontinuity SEH");
            CHECK(g_dmo_mo_rel_total >= 1 && g_dmo_ip_rel_total >= 1,
                  "DMO refs released after Discontinuity SEH (mo=%ld ip=%ld)",
                  (long)g_dmo_mo_rel_total, (long)g_dmo_ip_rel_total);
        }

        /* Case B2: inplace->Release() raises SEH inside FxBox::unpin() -> obj->Release() MUST still run */
        g_dmo_throw_disc = 0;
        g_dmo_throw_ip_rel = 1;
        g_dmo_mo_rel_total = 0;
        g_dmo_ip_rel_total = 0;
        hr = IDirectSoundBuffer8_SetFX(buf8, 1, &fx, &res);
        CHECK(hr == DS_OK, "SetFX(TestSehDmo ip_rel) hr=0x%08lx", (unsigned long)hr);
        if (hr == DS_OK) {
            int caught = CATCH_SEH(IDirectSoundBuffer8_SetFX(buf8, 0, NULL, NULL));
            CHECK(caught && g_seh_code == TEST_SEH_CODE, "SetFX(0) propagated inplace->Release SEH (caught=%d)", caught);
            CHECK(g_dmo_ip_rel_total >= 1 && g_dmo_mo_rel_total >= 1,
                  "obj->Release() still ran after inplace->Release() SEH (mo=%ld ip=%ld)",
                  (long)g_dmo_mo_rel_total, (long)g_dmo_ip_rel_total);
        }
        IDirectSoundBuffer8_Release(buf8);
    }

    if (reg_cookie) CoRevokeClassObject(reg_cookie);
    IDirectSoundBuffer_Release(buf);
    DestroyWindow(hw);
    IDirectSound8_Release(ds);
}

/* ================================================================== 3. DirectShow Class B unwind_locks + EVR */

static const GUID T_CLSID_EVR = { 0xfa10746c, 0x9b63, 0x4b6c, { 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56 } };
static const GUID T_IID_IMFGetService = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
static const GUID T_MR_VIDEO_RENDER_SERVICE = { 0x1092a86c, 0xab1a, 0x459a, { 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff } };
static const GUID T_IID_IMFVideoDisplayControl = { 0xa490b1e4, 0xab84, 0x4d31, { 0xa1, 0xb2, 0x18, 0x1e, 0x03, 0xb1, 0x07, 0x7a } };

typedef struct { float left, top, right, bottom; } T_MFNormRect;

typedef struct T_IMFVideoDisplayControl T_IMFVideoDisplayControl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFVideoDisplayControl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFVideoDisplayControl *);
    ULONG   (WINAPI *Release)(T_IMFVideoDisplayControl *);
    HRESULT (WINAPI *GetNativeVideoSize)(T_IMFVideoDisplayControl *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(T_IMFVideoDisplayControl *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoPosition)(T_IMFVideoDisplayControl *, const T_MFNormRect *, const RECT *);
    HRESULT (WINAPI *GetVideoPosition)(T_IMFVideoDisplayControl *, T_MFNormRect *, RECT *);
    HRESULT (WINAPI *SetAspectRatioMode)(T_IMFVideoDisplayControl *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(T_IMFVideoDisplayControl *, DWORD *);
    HRESULT (WINAPI *SetVideoWindow)(T_IMFVideoDisplayControl *, HWND);
    HRESULT (WINAPI *GetVideoWindow)(T_IMFVideoDisplayControl *, HWND *);
    HRESULT (WINAPI *RepaintVideo)(T_IMFVideoDisplayControl *);
    HRESULT (WINAPI *GetCurrentImage)(T_IMFVideoDisplayControl *, BITMAPINFOHEADER *, BYTE **, DWORD *, LONGLONG *);
    HRESULT (WINAPI *SetBorderColor)(T_IMFVideoDisplayControl *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(T_IMFVideoDisplayControl *, COLORREF *);
} T_IMFVideoDisplayControlVtbl;
struct T_IMFVideoDisplayControl { T_IMFVideoDisplayControlVtbl *lpVtbl; };

typedef struct T_IMFGetService T_IMFGetService;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFGetService *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFGetService *);
    ULONG   (WINAPI *Release)(T_IMFGetService *);
    HRESULT (WINAPI *GetService)(T_IMFGetService *, REFGUID, REFIID, void **);
} T_IMFGetServiceVtbl;
struct T_IMFGetService { T_IMFGetServiceVtbl *lpVtbl; };

/* Minimal IPin peer to connect to EVR input pin */
typedef struct {
    IPin iface;
    LONG refs;
    IPin *peer;
} DummyOutPin;

static HRESULT WINAPI dpin_qi(IPin *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        InterlockedIncrement(&((DummyOutPin *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dpin_ar(IPin *s) { return (ULONG)InterlockedIncrement(&((DummyOutPin *)s)->refs); }
static ULONG WINAPI dpin_rel(IPin *s) { return (ULONG)InterlockedDecrement(&((DummyOutPin *)s)->refs); }
static HRESULT WINAPI dpin_connect(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dpin_rcvconn(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dpin_disc(IPin *s) { ((DummyOutPin *)s)->peer = NULL; return S_OK; }
static HRESULT WINAPI dpin_connto(IPin *s, IPin **o) { *o = ((DummyOutPin *)s)->peer; if (*o) IPin_AddRef(*o); return *o ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dpin_connmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI dpin_qinfo(IPin *s, PIN_INFO *pi) { (void)s; memset(pi, 0, sizeof(*pi)); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dpin_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI dpin_qid(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI dpin_emt(IPin *s, IEnumMediaTypes **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dpin_qic(IPin *s, IPin **p, ULONG *n) { (void)s; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dpin_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI dpin_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }

static IPinVtbl g_dpin_vtbl = {
    dpin_qi, dpin_ar, dpin_rel, dpin_connect, dpin_rcvconn, dpin_disc,
    dpin_connto, dpin_connmt, dpin_qinfo, dpin_qdir, dpin_qid, dpin_qacc,
    dpin_emt, dpin_qic, dpin_eos, dpin_bf, dpin_ef, dpin_ns
};

/* WndProc that throws SEH on WM_APP+7 to test BaseFilter::cond_wait_answering unwind */
static IBaseFilter *g_seh_filter = NULL;
static LRESULT CALLBACK evr_seh_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 7) {
        /* Re-enter BaseFilter::lock_ on the same thread before raising SEH:
         * if cond_wait_answering left the outer lock_ entry active in tt_unwind_locks,
         * unwinding would double-unlock lock_! */
        if (g_seh_filter) {
            FILTER_STATE st = State_Stopped;
            IBaseFilter_GetState(g_seh_filter, 0, &st);
        }
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

typedef struct {
    HWND hw;
    HANDLE ready_ev;
} SendMsgCtx;

static DWORD WINAPI send_seh_msg_thread(void *arg)
{
    SendMsgCtx *c = (SendMsgCtx *)arg;
    WaitForSingleObject(c->ready_ev, 2000);
    Sleep(15);
    SendMessageW(c->hw, WM_APP + 7, 0, 0);
    return 0;
}

static void test_dshow_evr_and_unwind(void)
{
    g_wd_stage = "dshow_evr";
    IBaseFilter *evr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_EVR, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&evr);
    CHECK(SUCCEEDED(hr) && evr != NULL, "CoCreateInstance(EVR) hr=0x%08lx", (unsigned long)hr);
    if (!evr) return;

    T_IMFGetService *gs = NULL;
    T_IMFVideoDisplayControl *dc = NULL;
    hr = IBaseFilter_QueryInterface(evr, &T_IID_IMFGetService, (void **)&gs);
    if (SUCCEEDED(hr) && gs) {
        hr = gs->lpVtbl->GetService(gs, &T_MR_VIDEO_RENDER_SERVICE, &T_IID_IMFVideoDisplayControl, (void **)&dc);
        gs->lpVtbl->Release(gs);
    }
    CHECK(dc != NULL, "EVR GetService(IMFVideoDisplayControl)");
    if (!dc) { IBaseFilter_Release(evr); return; }

    /* 1. NaN bypass rejected with E_INVALIDARG */
    float nanf_v = 0.0f / 0.0f;
    T_MFNormRect nan_r1 = { nanf_v, 0.0f, 1.0f, 1.0f };
    T_MFNormRect nan_r2 = { 0.0f, 0.0f, nanf_v, 1.0f };
    CHECK(dc->lpVtbl->SetVideoPosition(dc, &nan_r1, NULL) == E_INVALIDARG, "EVR SetVideoPosition NaN left rejected");
    CHECK(dc->lpVtbl->SetVideoPosition(dc, &nan_r2, NULL) == E_INVALIDARG, "EVR SetVideoPosition NaN right rejected");

    /* 2. Bad pointer checks on EVR getters (must return E_POINTER, never AV) */
    CHECK(dc->lpVtbl->GetIdealVideoSize(dc, (SIZE *)g_bad_page, NULL) == E_POINTER, "EVR GetIdealVideoSize bad ptr");
    CHECK(dc->lpVtbl->GetAspectRatioMode(dc, (DWORD *)g_bad_page) == E_POINTER, "EVR GetAspectRatioMode bad ptr");
    CHECK(dc->lpVtbl->GetVideoWindow(dc, (HWND *)g_bad_page) == E_POINTER, "EVR GetVideoWindow bad ptr");
    CHECK(dc->lpVtbl->GetBorderColor(dc, (COLORREF *)g_bad_page) == E_POINTER, "EVR GetBorderColor bad ptr");
    CHECK(dc->lpVtbl->SetVideoPosition(dc, (const T_MFNormRect *)g_bad_page, NULL) == E_POINTER, "EVR SetVideoPosition bad src ptr");

    /* 3. SetVideoPosition BEFORE media connection -> preserved and applied once connected */
    T_MFNormRect pre_src = { 0.25f, 0.25f, 0.75f, 0.75f };
    RECT pre_dst = { 0, 0, 160, 120 };
    CHECK(dc->lpVtbl->SetVideoPosition(dc, &pre_src, &pre_dst) == S_OK, "EVR SetVideoPosition pre-connect");
    T_MFNormRect got_src = { 0 };
    RECT got_dst = { 0 };
    CHECK(dc->lpVtbl->GetVideoPosition(dc, &got_src, &got_dst) == S_OK, "EVR GetVideoPosition pre-connect");
    CHECK(fabsf(got_src.left - 0.25f) < 0.01f && fabsf(got_src.right - 0.75f) < 0.01f &&
          fabsf(got_src.top - 0.25f) < 0.01f && fabsf(got_src.bottom - 0.75f) < 0.01f,
          "EVR pre-connect normalized src preserved (%.2f,%.2f,%.2f,%.2f)",
          got_src.left, got_src.top, got_src.right, got_src.bottom);

    /* Connect EVR input pin with 64x64 RGB32 media type */
    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    if (SUCCEEDED(IBaseFilter_EnumPins(evr, &ep)) && ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "EVR input pin enumerated");
    if (in_pin) {
        VIDEOINFOHEADER vih = { 0 };
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 64;
        vih.bmiHeader.biHeight = 64;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 64 * 64 * 4;
        AM_MEDIA_TYPE mt = { 0 };
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB32;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 64 * 64 * 4;
        mt.formattype = FORMAT_VideoInfo;
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;

        DummyOutPin dpin = { { &g_dpin_vtbl }, 1, in_pin };
        hr = IPin_ReceiveConnection(in_pin, &dpin.iface, &mt);
        CHECK(hr == S_OK, "EVR ReceiveConnection hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            /* After connection, pre-connect normalized rect must NOT be {0,0,0,0} */
            memset(&got_src, 0, sizeof(got_src));
            CHECK(dc->lpVtbl->GetVideoPosition(dc, &got_src, &got_dst) == S_OK, "EVR GetVideoPosition post-connect");
            CHECK(fabsf(got_src.left - 0.25f) < 0.02f && fabsf(got_src.right - 0.75f) < 0.02f,
                  "EVR post-connect normalized src preserved (%.2f..%.2f)", got_src.left, got_src.right);

            /* Verify via IBasicVideo::GetSourcePosition if exposed, else via pixel crop consistency */
            IBasicVideo *bv = NULL;
            if (SUCCEEDED(IBaseFilter_QueryInterface(evr, &IID_IBasicVideo, (void **)&bv)) && bv) {
                LONG l = 0, t = 0, w = 0, h = 0;
                if (SUCCEEDED(IBasicVideo_GetSourcePosition(bv, &l, &t, &w, &h))) {
                    CHECK(l == 16 && t == 16 && w == 32 && h == 32,
                          "EVR pixel src resolved to 16,16,32,32 (got %ld,%ld,%ld,%ld)", l, t, w, h);
                }
                IBasicVideo_Release(bv);
            }

            /* 4. Class B: BaseFilter::GetState -> cond_wait_answering -> guest WndProc SEH unwind!
             * Pause the connected renderer without delivering a preroll sample so GetState enters
             * VFW_S_STATE_INTERMEDIATE -> cond_wait_answering(). A helper thread sends WM_APP+7
             * whose WndProc raises TEST_SEH_CODE. After catching SEH, EVR lock_ must remain clean! */
            g_wd_stage = "dshow_cond_wait_answering_seh";
            WNDCLASSW wc = { 0 };
            wc.lpfnWndProc = evr_seh_wndproc;
            wc.hInstance = GetModuleHandleW(NULL);
            wc.lpszClassName = L"H24EvrSehWnd";
            RegisterClassW(&wc);
            HWND msg_hw = CreateWindowExW(0, L"H24EvrSehWnd", L"t", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
            CHECK(msg_hw != NULL, "CreateWindowExW for cond_wait_answering SEH");
            if (msg_hw) {
                g_seh_filter = evr;
                CHECK(IBaseFilter_Pause(evr) == S_FALSE || IBaseFilter_Pause(evr) == S_OK, "EVR Pause");
                HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
                SendMsgCtx smc = { msg_hw, ev_ready };
                HANDLE sender = CreateThread(NULL, 0, send_seh_msg_thread, &smc, 0, NULL);
                SetEvent(ev_ready);
                FILTER_STATE st = State_Stopped;
                int caught = CATCH_SEH(IBaseFilter_GetState(evr, 1500, &st));
                CHECK(caught && g_seh_code == TEST_SEH_CODE,
                      "GetState cond_wait_answering WndProc SEH caught (caught=%d code=0x%08lx)",
                      caught, (unsigned long)g_seh_code);
                WaitForSingleObject(sender, 2000);
                CloseHandle(sender);
                CloseHandle(ev_ready);
                g_seh_filter = NULL;
                DestroyWindow(msg_hw);

                /* Filter lock must be completely intact and non-corrupted after SEH unwind */
                CHECK(IBaseFilter_Stop(evr) == S_OK, "EVR Stop succeeds cleanly after cond_wait_answering SEH");
            }

            IPin_Disconnect(in_pin);
        }
        IPin_Release(in_pin);
    }

    dc->lpVtbl->Release(dc);
    IBaseFilter_Release(evr);
}

/* ================================================================== 4. HID HidP_* numbered report_id==0 */

/* Matches Windows/Titania "HidP KDR" preparsed binary layout (src/hid.cpp:75-112) */
#pragma pack(push, 1)
typedef struct {
    USHORT usage_page;
    UCHAR  report_id;
    UCHAR  start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG  bit_field;
    USHORT end_byte, link_collection;
    USAGE  link_usage_page, link_usage;
    ULONG  flags;
    ULONG  unknown_tokens[8];
    USAGE  usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;
    LONG   logical_min, logical_max;
    LONG   physical_min, physical_max;
    LONG   units, units_exp;
} RawValueCaps;

typedef struct {
    USAGE  usage, usage_page;
    USHORT parent, number_of_children, next_sibling, first_child;
    ULONG  collection_type;
} RawCollNode;

typedef struct {
    char   magic[8];
    USAGE  usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;
    USHORT number_link_collection_nodes;
    RawValueCaps caps[2];
    RawCollNode  nodes[1];
} RawNumberedPreparsed;
#pragma pack(pop)

static void test_hid_numbered_report_id_zero(void)
{
    g_wd_stage = "hid_report_id_zero";
    RawNumberedPreparsed pp;
    memset(&pp, 0, sizeof(pp));
    memcpy(pp.magic, "HidP KDR", 8);
    pp.usage_page = 0x01; /* Generic Desktop */
    pp.usage = 0x05;      /* Game Pad */
    pp.r[0].start = 0;
    pp.r[0].count = 2;
    pp.r[0].end = 2;
    pp.r[0].byte_length = 4; /* [report_id, axis_x, buttons, pad] */
    pp.caps_size = sizeof(pp.caps);
    pp.number_link_collection_nodes = 1;

    /* Cap 0: 8-bit value (Usage Page 1, Usage 0x30 X) on Report ID 1 */
    pp.caps[0].usage_page = 0x01;
    pp.caps[0].report_id = 1;
    pp.caps[0].start_byte = 1;
    pp.caps[0].start_bit = 0;
    pp.caps[0].bit_size = 8;
    pp.caps[0].report_count = 1;
    pp.caps[0].total_bits = 8;
    pp.caps[0].bit_field = 2; /* Variable */
    pp.caps[0].end_byte = 2;
    pp.caps[0].flags = 0x08; /* CAPS_ABSOLUTE */
    pp.caps[0].usage_min = 0x30;
    pp.caps[0].usage_max = 0x30;
    pp.caps[0].data_index_min = 0;
    pp.caps[0].data_index_max = 0;
    pp.caps[0].logical_min = 0;
    pp.caps[0].logical_max = 255;

    /* Cap 1: 4 buttons (Usage Page 9, Usages 1..4) on Report ID 1 */
    pp.caps[1].usage_page = 0x09;
    pp.caps[1].report_id = 1;
    pp.caps[1].start_byte = 2;
    pp.caps[1].start_bit = 0;
    pp.caps[1].bit_size = 1;
    pp.caps[1].report_count = 4;
    pp.caps[1].total_bits = 4;
    pp.caps[1].bit_field = 2;
    pp.caps[1].end_byte = 3;
    pp.caps[1].flags = 0x04 | 0x08 | 0x10; /* CAPS_BUTTON | CAPS_ABSOLUTE | CAPS_RANGE */
    pp.caps[1].usage_min = 1;
    pp.caps[1].usage_max = 4;
    pp.caps[1].data_index_min = 1;
    pp.caps[1].data_index_max = 4;

    pp.nodes[0].usage_page = 0x01;
    pp.nodes[0].usage = 0x05;
    pp.nodes[0].collection_type = 1;

    PHIDP_PREPARSED_DATA pd = (PHIDP_PREPARSED_DATA)&pp;

    /* Report with Report ID == 1 MUST succeed */
    char rep_ok[4] = { 1, 0x5A, 0x05, 0 };
    ULONG val = 0;
    NTSTATUS st = HidP_GetUsageValue(HidP_Input, 0x01, 0, 0x30, &val, pd, rep_ok, sizeof(rep_ok));
    CHECK(st == HIDP_STATUS_SUCCESS && val == 0x5A, "HidP_GetUsageValue(rid=1) st=0x%08lx val=0x%lx", (unsigned long)st, (unsigned long)val);

    USAGE btns[8] = { 0 };
    ULONG nbtns = 8;
    st = HidP_GetUsages(HidP_Input, 0x09, 0, btns, &nbtns, pd, rep_ok, sizeof(rep_ok));
    CHECK(st == HIDP_STATUS_SUCCESS && nbtns == 2, "HidP_GetUsages(rid=1) st=0x%08lx n=%lu", (unsigned long)st, (unsigned long)nbtns);

    /* Report with Report ID == 0 on a numbered (rid=1) device MUST fail with INCOMPATIBLE_REPORT_ID! */
    char rep_zero[4] = { 0, 0x5A, 0x05, 0 };
    val = 0;
    st = HidP_GetUsageValue(HidP_Input, 0x01, 0, 0x30, &val, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_GetUsageValue(rid=0 on rid=1 dev) got 0x%08lx", (unsigned long)st);

    LONG sval = 0;
    st = HidP_GetScaledUsageValue(HidP_Input, 0x01, 0, 0x30, &sval, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_GetScaledUsageValue(rid=0) got 0x%08lx", (unsigned long)st);

    st = HidP_SetUsageValue(HidP_Input, 0x01, 0, 0x30, 0x11, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_SetUsageValue(rid=0) got 0x%08lx", (unsigned long)st);

    nbtns = 8;
    st = HidP_GetUsages(HidP_Input, 0x09, 0, btns, &nbtns, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_GetUsages(rid=0) got 0x%08lx", (unsigned long)st);

    USAGE_AND_PAGE up[8];
    nbtns = 8;
    st = HidP_GetUsagesEx(HidP_Input, 0, up, &nbtns, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_GetUsagesEx(rid=0) got 0x%08lx", (unsigned long)st);

    USAGE b1 = 1;
    ULONG cnt = 1;
    st = HidP_SetUsages(HidP_Input, 0x09, 0, &b1, &cnt, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_SetUsages(rid=0) got 0x%08lx", (unsigned long)st);

    cnt = 1;
    st = HidP_UnsetUsages(HidP_Input, 0x09, 0, &b1, &cnt, pd, rep_zero, sizeof(rep_zero));
    CHECK(st == HIDP_STATUS_INCOMPATIBLE_REPORT_ID, "HidP_UnsetUsages(rid=0) got 0x%08lx", (unsigned long)st);
}

/* ================================================================== 5. H264EncoderMFT timestamps & no bogus AUD */

static const GUID T_CLSID_CMSH264EncoderMFT = { 0x6ca50344, 0x051a, 0x4ded, { 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35 } };
static const GUID T_IID_IMFTransform = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID T_MFMediaType_Video = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MFVideoFormat_NV12 = { 0x3231564E, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MFVideoFormat_H264 = { 0x34363248, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_MF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID T_MF_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID T_MF_MT_FRAME_SIZE = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID T_MF_MT_FRAME_RATE = { 0xc459a2e8, 0x3d2c, 0x4e44, { 0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0 } };
static const GUID T_MF_MT_AVG_BITRATE = { 0x20332624, 0xfb0d, 0x4d9e, { 0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e } };

static void test_h264_encoder_timestamps_and_drain(void)
{
    g_wd_stage = "h264_encoder";
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    IMFTransform *enc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMFTransform, (void **)&enc);
    CHECK(SUCCEEDED(hr) && enc != NULL, "H264EncoderMFT CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!enc) { MFShutdown(); return; }

    IMFMediaType *in_mt = NULL, *out_mt = NULL;
    MFCreateMediaType(&in_mt);
    MFCreateMediaType(&out_mt);
    if (in_mt && out_mt) {
        UINT64 fsz = ((UINT64)64 << 32) | 64u;
        UINT64 fr = ((UINT64)30 << 32) | 1u;
        IMFMediaType_SetGUID(in_mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Video);
        IMFMediaType_SetGUID(in_mt, &T_MF_MT_SUBTYPE, &T_MFVideoFormat_NV12);
        IMFMediaType_SetUINT64(in_mt, &T_MF_MT_FRAME_SIZE, fsz);
        IMFMediaType_SetUINT64(in_mt, &T_MF_MT_FRAME_RATE, fr);

        IMFMediaType_SetGUID(out_mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Video);
        IMFMediaType_SetGUID(out_mt, &T_MF_MT_SUBTYPE, &T_MFVideoFormat_H264);
        IMFMediaType_SetUINT64(out_mt, &T_MF_MT_FRAME_SIZE, fsz);
        IMFMediaType_SetUINT64(out_mt, &T_MF_MT_FRAME_RATE, fr);
        IMFMediaType_SetUINT32(out_mt, &T_MF_MT_AVG_BITRATE, 400000);

        CHECK(SUCCEEDED(IMFTransform_SetOutputType(enc, 0, out_mt, 0)), "H264 SetOutputType");
        CHECK(SUCCEEDED(IMFTransform_SetInputType(enc, 0, in_mt, 0)), "H264 SetInputType");

        static const BYTE aud_nal[6] = { 0x00, 0x00, 0x00, 0x01, 0x09, 0x10 };
        const int N = 5;
        LONGLONG out_ts[16] = { 0 };
        LONGLONG out_dur[16] = { 0 };
        int got_pkts = 0;
        int saw_real_h264 = 0;
        int saw_bogus_aud = 0;

        for (int i = 0; i < N; i++) {
            IMFSample *s = NULL;
            IMFMediaBuffer *b = NULL;
            DWORD nv12_sz = 64 * 64 * 3 / 2;
            MFCreateSample(&s);
            MFCreateMemoryBuffer(nv12_sz, &b);
            BYTE *p = NULL;
            if (b && SUCCEEDED(IMFMediaBuffer_Lock(b, &p, NULL, NULL))) {
                memset(p, (BYTE)(32 + i * 30), 64 * 64);
                memset(p + 64 * 64, 128, 64 * 64 / 2);
                IMFMediaBuffer_Unlock(b);
                IMFMediaBuffer_SetCurrentLength(b, nv12_sz);
            }
            IMFSample_AddBuffer(s, b);
            IMFSample_SetSampleTime(s, (LONGLONG)(i + 1) * 333333LL);
            IMFSample_SetSampleDuration(s, 333333LL);

            hr = IMFTransform_ProcessInput(enc, 0, s, 0);
            CHECK(hr == S_OK, "H264 ProcessInput #%d hr=0x%08lx", i, (unsigned long)hr);
            IMFMediaBuffer_Release(b);
            IMFSample_Release(s);

            for (;;) {
                MFT_OUTPUT_DATA_BUFFER odb = { 0 };
                DWORD status = 0;
                hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &status);
                if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) break;
                CHECK(hr == S_OK && odb.pSample != NULL, "H264 ProcessOutput #%d hr=0x%08lx", i, (unsigned long)hr);
                if (hr != S_OK || !odb.pSample) break;
                LONGLONG ts = -1, dur = -1;
                IMFSample_GetSampleTime(odb.pSample, &ts);
                IMFSample_GetSampleDuration(odb.pSample, &dur);
                IMFMediaBuffer *ob = NULL;
                if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(odb.pSample, &ob)) && ob) {
                    BYTE *op = NULL; DWORD olen = 0;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(ob, &op, NULL, &olen)) && op) {
                        if (olen == 6 && memcmp(op, aud_nal, 6) == 0) saw_bogus_aud++;
                        else if (olen > 6) saw_real_h264++;
                        IMFMediaBuffer_Unlock(ob);
                    }
                    IMFMediaBuffer_Release(ob);
                }
                if (got_pkts < 16) { out_ts[got_pkts] = ts; out_dur[got_pkts] = dur; }
                got_pkts++;
                IMFSample_Release(odb.pSample);
            }
        }

        CHECK(IMFTransform_ProcessMessage(enc, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK, "H264 DRAIN");
        for (;;) {
            MFT_OUTPUT_DATA_BUFFER odb = { 0 };
            DWORD status = 0;
            hr = IMFTransform_ProcessOutput(enc, 0, 1, &odb, &status);
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) break;
            CHECK(hr == S_OK && odb.pSample != NULL, "H264 drain ProcessOutput hr=0x%08lx", (unsigned long)hr);
            if (hr != S_OK || !odb.pSample) break;
            LONGLONG ts = -1, dur = -1;
            IMFSample_GetSampleTime(odb.pSample, &ts);
            IMFSample_GetSampleDuration(odb.pSample, &dur);
            if (got_pkts < 16) { out_ts[got_pkts] = ts; out_dur[got_pkts] = dur; }
            got_pkts++;
            IMFSample_Release(odb.pSample);
        }

        CHECK(got_pkts == N, "H264 produced %d packets (expected %d)", got_pkts, N);
        if (saw_real_h264 > 0) {
            CHECK(saw_bogus_aud == 0, "H264 real encoder emitted 0 bogus 6-byte AUD frames (got %d)", saw_bogus_aud);
        }
        int ts_ok = 1;
        for (int i = 0; i < got_pkts && i < N; i++) {
            if (out_ts[i] != (LONGLONG)(i + 1) * 333333LL || out_dur[i] != 333333LL) ts_ok = 0;
        }
        CHECK(ts_ok, "H264 preserved exact per-frame timestamps & durations across encode+drain");
    }
    if (in_mt) IMFMediaType_Release(in_mt);
    if (out_mt) IMFMediaType_Release(out_mt);
    IMFTransform_Release(enc);
    MFShutdown();
}

/* ================================================================== 6. SAPI SpVoice guest-staged fmt/wfx & stream numbering */

static const GUID T_CLSID_SpVoice = { 0x96749377, 0x3391, 0x11d2, { 0x9e, 0xe3, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96 } };
static const GUID T_IID_ISpVoice = { 0x6c44df74, 0x72b9, 0x4992, { 0xa1, 0xec, 0xef, 0x99, 0x6e, 0x04, 0x22, 0xd4 } };
static const GUID T_IID_ISpObjectToken = { 0x14056589, 0xe16c, 0x11d2, { 0xbb, 0x90, 0x00, 0xc0, 0x4f, 0x8e, 0xe6, 0xc0 } };
static const GUID T_IID_ISpTTSEngine = { 0xa74d7c8e, 0x4cc5, 0x4f2f, { 0xa6, 0xeb, 0x80, 0x4d, 0xee, 0x18, 0x50, 0x0e } };
static const GUID T_SPDFID_WaveFormatEx = { 0xc31adbae, 0x527f, 0x4ff5, { 0xa2, 0x30, 0xf6, 0x2b, 0xb6, 0x1f, 0xf7, 0x0c } };

typedef struct T_ISpVoice T_ISpVoice;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpVoice *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpVoice *);
    ULONG   (WINAPI *Release)(T_ISpVoice *);
    HRESULT (WINAPI *SetNotifySink)(T_ISpVoice *, void *);
    HRESULT (WINAPI *SetNotifyWindowMessage)(T_ISpVoice *, HWND, UINT, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackFunction)(T_ISpVoice *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyCallbackInterface)(T_ISpVoice *, void *, WPARAM, LPARAM);
    HRESULT (WINAPI *SetNotifyWin32Event)(T_ISpVoice *);
    HRESULT (WINAPI *WaitForNotifyEvent)(T_ISpVoice *, DWORD);
    HANDLE  (WINAPI *NotifyEventHandle)(T_ISpVoice *);
    HRESULT (WINAPI *SetInterest)(T_ISpVoice *, ULONGLONG, ULONGLONG);
    HRESULT (WINAPI *GetEvents)(T_ISpVoice *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *GetInfo)(T_ISpVoice *, void *);
    HRESULT (WINAPI *SetOutput)(T_ISpVoice *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetOutputObjectToken)(T_ISpVoice *, void **);
    HRESULT (WINAPI *GetOutputStream)(T_ISpVoice *, void **);
    HRESULT (WINAPI *Pause)(T_ISpVoice *);
    HRESULT (WINAPI *Resume)(T_ISpVoice *);
    HRESULT (WINAPI *SetVoice)(T_ISpVoice *, void *);
    HRESULT (WINAPI *GetVoice)(T_ISpVoice *, void **);
    HRESULT (WINAPI *Speak)(T_ISpVoice *, LPCWSTR, DWORD, ULONG *);
} T_ISpVoiceVtbl;
struct T_ISpVoice { T_ISpVoiceVtbl *lpVtbl; };

typedef struct {
    void **vtbl;
    LONG refs;
    int saw_valid_fmt;
    int saw_valid_wfx;
    int ptrs_in_guest_heap;
    int speak_calls;
} CheckTtsEngine;

static HRESULT WINAPI ceng_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_ISpTTSEngine)) {
        InterlockedIncrement(&((CheckTtsEngine *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ceng_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((CheckTtsEngine *)s)->refs); }
static ULONG WINAPI ceng_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((CheckTtsEngine *)s)->refs); }
static HRESULT WINAPI ceng_speak(IUnknown *s, DWORD flags, const GUID *fmt, const WAVEFORMATEX *wfx, const void *frags, void *site)
{
    CheckTtsEngine *e = (CheckTtsEngine *)s;
    (void)flags; (void)frags; (void)site;
    e->speak_calls++;
    if (fmt && IsEqualGUID(fmt, &T_SPDFID_WaveFormatEx)) e->saw_valid_fmt = 1;
    if (wfx && wfx->wFormatTag == WAVE_FORMAT_PCM && wfx->nSamplesPerSec > 0) e->saw_valid_wfx = 1;
    /* Verify fmt and wfx are NOT on the host thread stack (VirtualQuery succeeds in guest address space) */
    MEMORY_BASIC_INFORMATION mbi1 = { 0 }, mbi2 = { 0 };
    if (fmt && wfx &&
        VirtualQuery(fmt, &mbi1, sizeof(mbi1)) && mbi1.State == MEM_COMMIT &&
        VirtualQuery(wfx, &mbi2, sizeof(mbi2)) && mbi2.State == MEM_COMMIT) {
        /* Also ensure pointers are not near our own current stack pointer (host stack would fail VQ or be outside heap) */
        uintptr_t sp_approx = (uintptr_t)&mbi1;
        uintptr_t df = (uintptr_t)fmt > sp_approx ? (uintptr_t)fmt - sp_approx : sp_approx - (uintptr_t)fmt;
        uintptr_t dw = (uintptr_t)wfx > sp_approx ? (uintptr_t)wfx - sp_approx : sp_approx - (uintptr_t)wfx;
        if (df > 0x4000 && dw > 0x4000) e->ptrs_in_guest_heap = 1;
    }
    return S_OK;
}
static HRESULT WINAPI ceng_getfmt(IUnknown *s, const GUID *tfmt, const WAVEFORMATEX *twfx, GUID *ofmt, WAVEFORMATEX **owfx)
{
    (void)s; (void)tfmt; (void)twfx; (void)ofmt; (void)owfx;
    return E_NOTIMPL;
}
static void *g_ceng_vtbl[5] = { (void *)ceng_qi, (void *)ceng_ar, (void *)ceng_rel, (void *)ceng_speak, (void *)ceng_getfmt };

typedef struct {
    void **vtbl;
    LONG refs;
    CheckTtsEngine *eng;
} CheckToken;

static HRESULT WINAPI ctok_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &T_IID_ISpObjectToken)) {
        InterlockedIncrement(&((CheckToken *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ctok_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((CheckToken *)s)->refs); }
static ULONG WINAPI ctok_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((CheckToken *)s)->refs); }
static HRESULT WINAPI ctok_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI ctok_create(IUnknown *s, IUnknown *outer, DWORD ctx, REFIID riid, void **out)
{
    CheckToken *t = (CheckToken *)s;
    (void)outer; (void)ctx;
    return ceng_qi((IUnknown *)t->eng, riid, out);
}
/* ISpObjectToken inherits ISpDataKey (slots 3..14); slot 15=SetId, 16=GetId, 17=Slot, 18=CreateInstance */
static void *g_ctok_vtbl[22] = {
    (void *)ctok_qi, (void *)ctok_ar, (void *)ctok_rel,
    (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub,
    (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub,
    (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub,
    (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub,
    (void *)ctok_create,
    (void *)ctok_stub, (void *)ctok_stub, (void *)ctok_stub
};

static void test_sapi_speak_guest_buf_and_stream_num(void)
{
    g_wd_stage = "sapi_speak";
    T_ISpVoice *voice = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_SpVoice, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISpVoice, (void **)&voice);
    CHECK(SUCCEEDED(hr) && voice != NULL, "CoCreateInstance(SpVoice) hr=0x%08lx", (unsigned long)hr);
    if (!voice) return;

    CheckTtsEngine eng = { g_ceng_vtbl, 1, 0, 0, 0, 0 };
    CheckToken tok = { g_ctok_vtbl, 1, &eng };
    hr = voice->lpVtbl->SetVoice(voice, &tok);
    CHECK(hr == S_OK, "SpVoice::SetVoice hr=0x%08lx", (unsigned long)hr);

    ULONG n1 = 0, n2 = 0, n3 = 0;
    CHECK(voice->lpVtbl->Speak(voice, L"first", 0, &n1) == S_OK, "SpVoice::Speak #1");
    CHECK(voice->lpVtbl->Speak(voice, L"second", 0, &n2) == S_OK, "SpVoice::Speak #2");
    CHECK(voice->lpVtbl->Speak(voice, L"third", 0, &n3) == S_OK, "SpVoice::Speak #3");
    CHECK(n1 == 1 && n2 == 2 && n3 == 3, "SpVoice::Speak stream numbers monotonic (got %lu,%lu,%lu)", n1, n2, n3);
    CHECK(eng.speak_calls == 3 && eng.saw_valid_fmt && eng.saw_valid_wfx && eng.ptrs_in_guest_heap,
          "ISpTTSEngine::Speak got guest-heap fmt & wfx (calls=%d fmt=%d wfx=%d heap=%d)",
          eng.speak_calls, eng.saw_valid_fmt, eng.saw_valid_wfx, eng.ptrs_in_guest_heap);

    voice->lpVtbl->SetVoice(voice, NULL);
    voice->lpVtbl->Release(voice);
}

/* ================================================================== 7. mmdevapi unprobed out-pointers */

static void test_mmdevapi_bad_out_ptrs(void)
{
    g_wd_stage = "mmdevapi_ptrs";
    HMODULE hm = LoadLibraryA("audioses.dll");
    CHECK(hm != NULL, "LoadLibrary audioses.dll");
    if (hm) {
        typedef HRESULT (WINAPI *PFN_DGCO)(REFCLSID, REFIID, void **);
        PFN_DGCO pDgco = (PFN_DGCO)GetProcAddress(hm, "DllGetClassObject");
        if (pDgco) {
            static const GUID IID_IAudioClient_t = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
            IClassFactory *cf = NULL;
            HRESULT hr = pDgco(&IID_IAudioClient_t, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "audioses DllGetClassObject hr=0x%08lx", (unsigned long)hr);
            if (cf) {
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)g_bad_page) == E_POINTER,
                      "AudioSesFactory::CreateInstance bad out ptr -> E_POINTER");
                IClassFactory_Release(cf);
            }
        }
        FreeLibrary(hm);
    }

    HMODULE combase = LoadLibraryA("combase.dll");
    if (combase) {
        typedef HRESULT (WINAPI *PFN_RoGetAct)(void *, REFIID, void **);
        typedef HRESULT (WINAPI *PFN_WinCreateStr)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *PFN_WinDelStr)(void *);
        PFN_RoGetAct pRoGet = (PFN_RoGetAct)GetProcAddress(combase, "RoGetActivationFactory");
        PFN_WinCreateStr pCreateStr = (PFN_WinCreateStr)GetProcAddress(combase, "WindowsCreateString");
        PFN_WinDelStr pDelStr = (PFN_WinDelStr)GetProcAddress(combase, "WindowsDeleteString");
        if (pRoGet && pCreateStr && pDelStr) {
            static const WCHAR cls[] = L"Windows.Media.Devices.MediaDevice";
            static const GUID IID_IMediaDeviceStatics_t = { 0xaa2d9a40, 0x909f, 0x4bba, { 0xbf, 0x8b, 0x0c, 0x0d, 0x29, 0x6f, 0x14, 0xf0 } };
            void *hs = NULL;
            if (SUCCEEDED(pCreateStr(cls, (UINT32)(sizeof(cls) / sizeof(cls[0]) - 1), &hs)) && hs) {
                typedef struct T_IMediaDeviceStatics T_IMediaDeviceStatics;
                typedef struct {
                    HRESULT (WINAPI *QueryInterface)(T_IMediaDeviceStatics *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(T_IMediaDeviceStatics *);
                    ULONG   (WINAPI *Release)(T_IMediaDeviceStatics *);
                    HRESULT (WINAPI *GetIids)(T_IMediaDeviceStatics *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(T_IMediaDeviceStatics *, void **);
                    HRESULT (WINAPI *GetTrustLevel)(T_IMediaDeviceStatics *, int *);
                    HRESULT (WINAPI *GetAudioCaptureSelector)(T_IMediaDeviceStatics *, void **);
                    HRESULT (WINAPI *GetAudioRenderSelector)(T_IMediaDeviceStatics *, void **);
                    HRESULT (WINAPI *GetVideoCaptureSelector)(T_IMediaDeviceStatics *, void **);
                    HRESULT (WINAPI *GetDefaultAudioCaptureId)(T_IMediaDeviceStatics *, int, void **);
                    HRESULT (WINAPI *GetDefaultAudioRenderId)(T_IMediaDeviceStatics *, int, void **);
                } T_IMediaDeviceStaticsVtbl;
                struct T_IMediaDeviceStatics { T_IMediaDeviceStaticsVtbl *lpVtbl; };

                T_IMediaDeviceStatics *mds = NULL;
                HRESULT hr = pRoGet(hs, &IID_IMediaDeviceStatics_t, (void **)&mds);
                CHECK(hr == S_OK && mds != NULL, "RoGetActivationFactory(MediaDevice) hr=0x%08lx", (unsigned long)hr);
                if (mds) {
                    CHECK(mds->lpVtbl->QueryInterface(mds, &IID_IUnknown, (void **)g_bad_page) == E_POINTER,
                          "MediaDevice::QI bad out ptr -> E_POINTER");
                    CHECK(mds->lpVtbl->GetTrustLevel(mds, (int *)g_bad_page) == E_POINTER,
                          "MediaDevice::GetTrustLevel bad out ptr -> E_POINTER");
                    CHECK(mds->lpVtbl->GetAudioRenderSelector(mds, (void **)g_bad_page) == E_POINTER,
                          "MediaDevice::GetAudioRenderSelector bad out ptr -> E_POINTER");
                    CHECK(mds->lpVtbl->GetDefaultAudioRenderId(mds, 0, (void **)g_bad_page) == E_POINTER,
                          "MediaDevice::GetDefaultAudioRenderId bad out ptr -> E_POINTER");
                    mds->lpVtbl->Release(mds);
                }
                pDelStr(hs);
            }
        }
        FreeLibrary(combase);
    }
}

/* ================================================================== 8. avicap32 >16 MiB frame (no artificial cap) */

typedef struct {
    BYTE     *lpData;
    DWORD     dwBufferLength;
    DWORD     dwBytesUsed;
    DWORD     dwTimeCaptured;
    DWORD_PTR dwUser;
    DWORD     dwFlags;
    DWORD_PTR dwReserved[4];
} CAP_VIDEOHDR_T;

static DWORD g_avicap_got_len = 0;

static LRESULT CALLBACK avicap_large_cb(HWND hwnd, CAP_VIDEOHDR_T *vh)
{
    (void)hwnd;
    if (vh && vh->lpData) g_avicap_got_len = vh->dwBufferLength;
    return TRUE;
}

static void test_avicap32_no_16mb_cap(void)
{
    g_wd_stage = "avicap32_large";
    HMODULE hm = LoadLibraryA("avicap32.dll");
    CHECK(hm != NULL, "LoadLibrary avicap32.dll");
    if (!hm) return;

    typedef HWND (WINAPI *capCreateW_t)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
    capCreateW_t pCreate = (capCreateW_t)GetProcAddress(hm, "capCreateCaptureWindowW");
    if (!pCreate) { FreeLibrary(hm); return; }

    HWND hw = pCreate(L"CapLarge", WS_POPUP, 0, 0, 64, 64, NULL, 0);
    CHECK(hw != NULL, "capCreateCaptureWindowW");
    if (hw) {
        const UINT WM_CAP_SET_CALLBACK_FRAME = WM_USER + 5;
        const UINT WM_CAP_DRIVER_CONNECT     = WM_USER + 10;
        const UINT WM_CAP_DRIVER_DISCONNECT  = WM_USER + 11;
        const UINT WM_CAP_SET_VIDEOFORMAT    = WM_USER + 45;
        const UINT WM_CAP_GRAB_FRAME         = WM_USER + 60;

        if (SendMessageW(hw, WM_CAP_DRIVER_CONNECT, 0, 0) == TRUE) {
            /* 2560 x 2160 x 4 = 22,118,400 bytes (> 16 MiB old artificial cap) */
            BITMAPINFOHEADER bih = { 0 };
            bih.biSize = sizeof(bih);
            bih.biWidth = 2560;
            bih.biHeight = 2160;
            bih.biPlanes = 1;
            bih.biBitCount = 32;
            bih.biCompression = BI_RGB;
            bih.biSizeImage = 2560u * 2160u * 4u;
            CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof(bih), (LPARAM)&bih) == TRUE, "WM_CAP_SET_VIDEOFORMAT 22MB");
            CHECK(SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME, 0, (LPARAM)avicap_large_cb) == TRUE, "WM_CAP_SET_CALLBACK_FRAME");
            g_avicap_got_len = 0;
            CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == TRUE, "WM_CAP_GRAB_FRAME >16MiB");
            CHECK(g_avicap_got_len == bih.biSizeImage,
                  "avicap32 delivered full %lu-byte frame (got %lu, no 16MiB cap)",
                  (unsigned long)bih.biSizeImage, (unsigned long)g_avicap_got_len);

            /* Overflowing dimensions with biSizeImage==0 must be rejected (never wrap or silently fall back) */
            BITMAPINFOHEADER ovf = { 0 };
            ovf.biSize = sizeof(ovf);
            ovf.biWidth = 0x7FFFFFFF;
            ovf.biHeight = 0x7FFFFFFF;
            ovf.biPlanes = 1;
            ovf.biBitCount = 0xFFFF;
            ovf.biCompression = BI_RGB;
            ovf.biSizeImage = 0;
            CHECK(SendMessageW(hw, WM_CAP_SET_VIDEOFORMAT, sizeof(ovf), (LPARAM)&ovf) == TRUE, "WM_CAP_SET_VIDEOFORMAT overflow bih");
            g_avicap_got_len = 0;
            CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == FALSE && g_avicap_got_len == 0,
                  "avicap32 rejected overflowing BIH dimensions (got_len=%lu)", (unsigned long)g_avicap_got_len);

            SendMessageW(hw, WM_CAP_DRIVER_DISCONNECT, 0, 0);
        } else {
            CHECK(0, "WM_CAP_DRIVER_CONNECT(0) failed (expected TITANIA_TEST_AVICAP_MOCK=1)");
        }
        DestroyWindow(hw);
    }
    FreeLibrary(hm);
}

int main(void)
{
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)25000, 0, NULL);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_bad_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dinput_iunknown_identity();
    test_dsound_lock_and_dmo_seh();
    test_dshow_evr_and_unwind();
    test_hid_numbered_report_id_zero();
    test_h264_encoder_timestamps_and_drain();
    test_sapi_speak_guest_buf_and_stream_num();
    test_mmdevapi_bad_out_ptrs();
    test_avicap32_no_16mb_cap();

    CoUninitialize();
    if (g_bad_page) VirtualFree(g_bad_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    InterlockedExchange(&g_wd_done, 1);
    SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(g_wd_ev);

    if (g_fail == 0) {
        printf("TEST_H24_MEDIA_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H24_MEDIA_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
