/*
 * Regression test for Hunt 37 P1 DirectInput + Audio batch:
 *   - H37-PERF-03  (src/dinput.cpp): lock-free inline active_hwnd check in DISCL_FOREGROUND
 *                  GetDeviceState / GetDeviceData / Poll (0 XMM6-15 spills, exact foreground loss)
 *   - H37-UNIFY-01 (src/dsound_capture.cpp, src/mmdevapi.cpp): fault-safe QueryInterface probing
 *                  (CaptureBuffer, DSoundCapture, FullDuplex, ProcessLoopbackClient, AsyncOp,
 *                  MediaDeviceFactory) with NOACCESS/READONLY out & iid pointers
 *   - H37-UNIFY-03 (src/dsound_capture.cpp, src/mmdevapi.cpp): fault-safe PrivFactory::CreateInstance,
 *                  PrivateProps::QuerySupport/Get, dsound!DllGetClassObject, audioses!DllGetClassObject
 *   - H37-DLK-03   (src/msacm.cpp): acmStreamReset acquires convert_lock under tt::NoStop +
 *                  tt_mutex_lock_blocked so SuspendThread / TerminateThread never deadlocks the stream
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmreg.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- DirectInput 8 minimal ABI ---- */
#ifndef DI_OK
#define DI_OK ((HRESULT)0)
#endif
#ifndef DI_NOEFFECT
#define DI_NOEFFECT ((HRESULT)1)
#endif
#define DIERR_INPUTLOST   ((HRESULT)0x8007001EL)
#define DIERR_NOTACQUIRED ((HRESULT)0x8007000CL)
#define DIERR_OTHERAPPHASPRIO ((HRESULT)0x80070005L)
#define DISCL_NONEXCLUSIVE 2u
#define DISCL_FOREGROUND   4u
#define DISCL_BACKGROUND   8u
#define DIDFT_PSHBUTTON    4u
#define DIDF_RELAXIS       2u
#define DIPH_DEVICE        0u
#define DIPROP_BUFFERSIZE  ((const GUID *)(uintptr_t)1)

typedef struct {
    const GUID *pguid;
    DWORD dwOfs, dwType, dwFlags;
} DIOBJECTDATAFORMAT_T;

typedef struct {
    DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs;
    DIOBJECTDATAFORMAT_T *rgodf;
} DIDATAFORMAT_T;

typedef struct {
    DWORD dwSize, dwHeaderSize, dwObj, dwHow;
} DIPROPHEADER_T;

typedef struct {
    DIPROPHEADER_T diph;
    DWORD dwData;
} DIPROPDWORD_T;

typedef struct {
    DWORD dwOfs, dwData, dwTimeStamp, dwSequence;
    UINT_PTR uAppData;
} DIDEVICEOBJECTDATA_T;

typedef struct IDirectInputDevice8A_T IDirectInputDevice8A_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectInputDevice8A_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectInputDevice8A_T *);
    ULONG   (WINAPI *Release)(IDirectInputDevice8A_T *);
    HRESULT (WINAPI *GetCapabilities)(IDirectInputDevice8A_T *, void *);
    HRESULT (WINAPI *EnumObjects)(IDirectInputDevice8A_T *, void *, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(IDirectInputDevice8A_T *, const GUID *, DIPROPHEADER_T *);
    HRESULT (WINAPI *SetProperty)(IDirectInputDevice8A_T *, const GUID *, const DIPROPHEADER_T *);
    HRESULT (WINAPI *Acquire)(IDirectInputDevice8A_T *);
    HRESULT (WINAPI *Unacquire)(IDirectInputDevice8A_T *);
    HRESULT (WINAPI *GetDeviceState)(IDirectInputDevice8A_T *, DWORD, void *);
    HRESULT (WINAPI *GetDeviceData)(IDirectInputDevice8A_T *, DWORD, DIDEVICEOBJECTDATA_T *, DWORD *, DWORD);
    HRESULT (WINAPI *SetDataFormat)(IDirectInputDevice8A_T *, const DIDATAFORMAT_T *);
    HRESULT (WINAPI *SetEventNotification)(IDirectInputDevice8A_T *, HANDLE);
    HRESULT (WINAPI *SetCooperativeLevel)(IDirectInputDevice8A_T *, HWND, DWORD);
    HRESULT (WINAPI *GetObjectInfo)(IDirectInputDevice8A_T *, void *, DWORD, DWORD);
    HRESULT (WINAPI *GetDeviceInfo)(IDirectInputDevice8A_T *, void *);
    HRESULT (WINAPI *RunControlPanel)(IDirectInputDevice8A_T *, HWND, DWORD);
    HRESULT (WINAPI *Initialize)(IDirectInputDevice8A_T *, HINSTANCE, DWORD, REFGUID);
    HRESULT (WINAPI *CreateEffect)(IDirectInputDevice8A_T *, REFGUID, void *, void **, IUnknown *);
    HRESULT (WINAPI *EnumEffects)(IDirectInputDevice8A_T *, void *, void *, DWORD);
    HRESULT (WINAPI *GetEffectInfo)(IDirectInputDevice8A_T *, void *, REFGUID);
    HRESULT (WINAPI *GetForceFeedbackState)(IDirectInputDevice8A_T *, DWORD *);
    HRESULT (WINAPI *SendForceFeedbackCommand)(IDirectInputDevice8A_T *, DWORD);
    HRESULT (WINAPI *EnumCreatedEffectObjects)(IDirectInputDevice8A_T *, void *, void *, DWORD);
    HRESULT (WINAPI *Escape)(IDirectInputDevice8A_T *, void *);
    HRESULT (WINAPI *Poll)(IDirectInputDevice8A_T *);
} IDirectInputDevice8A_Vtbl;
struct IDirectInputDevice8A_T { const IDirectInputDevice8A_Vtbl *lpVtbl; };

typedef struct IDirectInput8A_T IDirectInput8A_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectInput8A_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectInput8A_T *);
    ULONG   (WINAPI *Release)(IDirectInput8A_T *);
    HRESULT (WINAPI *CreateDevice)(IDirectInput8A_T *, REFGUID, IDirectInputDevice8A_T **, IUnknown *);
} IDirectInput8A_Vtbl;
struct IDirectInput8A_T { const IDirectInput8A_Vtbl *lpVtbl; };

static const GUID T_IID_IDirectInput8A = { 0xBF798030, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID T_GUID_SysKeyboard   = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID T_GUID_Key           = { 0x55728220, 0xD33C, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

static void test_dinput_foreground(void)
{
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    CHECK(hdi != NULL, "LoadLibrary(dinput8.dll)");
    if (!hdi) return;
    typedef HRESULT (WINAPI *di8_create_t)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
    di8_create_t pCreate = (di8_create_t)GetProcAddress(hdi, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create)");
    if (!pCreate) return;

    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H37DiFgCls";
    RegisterClassA(&wc);
    HWND hw1 = CreateWindowExA(0, "H37DiFgCls", "fg1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND hw2 = CreateWindowExA(0, "H37DiFgCls", "fg2", WS_OVERLAPPEDWINDOW,
                               120, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw1 != NULL && hw2 != NULL, "CreateWindowExA");
    if (!hw1 || !hw2) return;
    SetForegroundWindow(hw1);
    SetActiveWindow(hw1);
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    CHECK(GetForegroundWindow() == hw1, "hw1 foreground fg=%p hw1=%p", (void *)GetForegroundWindow(), (void *)hw1);

    IDirectInput8A_T *di = NULL;
    HRESULT hr = pCreate(wc.hInstance, 0x0800, &T_IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (hr != DI_OK || !di) { DestroyWindow(hw1); DestroyWindow(hw2); return; }

    IDirectInputDevice8A_T *dev = NULL;
    hr = di->lpVtbl->CreateDevice(di, &T_GUID_SysKeyboard, &dev, NULL);
    CHECK(hr == DI_OK && dev != NULL, "CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
    if (hr == DI_OK && dev) {
        DIOBJECTDATAFORMAT_T objs[256];
        for (DWORD i = 0; i < 256; i++) {
            objs[i].pguid = &T_GUID_Key;
            objs[i].dwOfs = i;
            objs[i].dwType = DIDFT_PSHBUTTON | 0x80000000u /* DIDFT_OPTIONAL */ | (i << 8);
            objs[i].dwFlags = 0;
        }
        DIDATAFORMAT_T df = { sizeof(df), sizeof(DIOBJECTDATAFORMAT_T), DIDF_RELAXIS, 256, 256, objs };
        hr = dev->lpVtbl->SetDataFormat(dev, &df);
        CHECK(hr == DI_OK, "SetDataFormat hr=0x%08lx", (unsigned long)hr);

        DIPROPDWORD_T prop = { { sizeof(prop), sizeof(prop.diph), 0, DIPH_DEVICE }, 16 };
        hr = dev->lpVtbl->SetProperty(dev, DIPROP_BUFFERSIZE, &prop.diph);
        CHECK(hr == DI_OK, "SetProperty(BUFFERSIZE) hr=0x%08lx", (unsigned long)hr);

        hr = dev->lpVtbl->SetCooperativeLevel(dev, hw1, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND);
        CHECK(hr == DI_OK, "SetCooperativeLevel(FOREGROUND) hr=0x%08lx", (unsigned long)hr);

        hr = dev->lpVtbl->Acquire(dev);
        CHECK(hr == DI_OK, "Acquire(hw1 active) hr=0x%08lx", (unsigned long)hr);

        BYTE ks[256];
        DIDEVICEOBJECTDATA_T dod[4];
        for (int i = 0; i < 64; i++) {
            HRESULT hp = dev->lpVtbl->Poll(dev);
            CHECK(hp == DI_OK || hp == DI_NOEFFECT, "Poll #%d hr=0x%08lx", i, (unsigned long)hp);
            HRESULT hs = dev->lpVtbl->GetDeviceState(dev, sizeof(ks), ks);
            CHECK(hs == DI_OK, "GetDeviceState #%d hr=0x%08lx", i, (unsigned long)hs);
            DWORD cnt = 4;
            HRESULT hd = dev->lpVtbl->GetDeviceData(dev, sizeof(DIDEVICEOBJECTDATA_T), dod, &cnt, 0);
            CHECK(hd == DI_OK, "GetDeviceData #%d hr=0x%08lx", i, (unsigned long)hd);
        }

        /* Switching foreground to hw2 must immediately trip foreground_ok_atomic() via tt_user32::active_hwnd. */
        ShowWindow(hw2, SW_SHOW);
        SetForegroundWindow(hw2);
        SetActiveWindow(hw2);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
        CHECK(GetForegroundWindow() == hw2, "hw2 foreground fg=%p hw2=%p", (void *)GetForegroundWindow(), (void *)hw2);
        if (GetForegroundWindow() == hw2) {
            HRESULT hp = dev->lpVtbl->Poll(dev);
            CHECK(hp == DIERR_INPUTLOST || hp == DIERR_NOTACQUIRED,
                  "Poll after fg switch hr=0x%08lx", (unsigned long)hp);
            HRESULT hs = dev->lpVtbl->GetDeviceState(dev, sizeof(ks), ks);
            CHECK(hs == DIERR_INPUTLOST || hs == DIERR_NOTACQUIRED,
                  "GetDeviceState after fg switch hr=0x%08lx", (unsigned long)hs);
            DWORD cnt = 4;
            HRESULT hd = dev->lpVtbl->GetDeviceData(dev, sizeof(DIDEVICEOBJECTDATA_T), dod, &cnt, 0);
            CHECK(hd == DIERR_INPUTLOST || hd == DIERR_NOTACQUIRED,
                  "GetDeviceData after fg switch hr=0x%08lx", (unsigned long)hd);
            /* Restore foreground and re-acquire cleanly. */
            SetForegroundWindow(hw1);
            SetActiveWindow(hw1);
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
            CHECK(GetForegroundWindow() == hw1, "hw1 foreground restored");
            CHECK(dev->lpVtbl->Acquire(dev) == DI_OK, "Re-acquire after restoring hw1");
            CHECK(dev->lpVtbl->GetDeviceState(dev, sizeof(ks), ks) == DI_OK, "GetDeviceState after re-acquire");
        }
        dev->lpVtbl->Unacquire(dev);
        dev->lpVtbl->Release(dev);
    }
    di->lpVtbl->Release(di);
    DestroyWindow(hw1);
    DestroyWindow(hw2);
}

/* ---- DirectSound / Capture / PrivateProps minimal ABI ---- */
static const GUID T_CLSID_DirectSoundPrivate      = { 0x11AB3EC0, 0x25EC, 0x11D1, { 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA } };
static const GUID T_CLSID_DirectSoundCapture8     = { 0xE4BCAC13, 0x7F99, 0x4908, { 0x9A, 0x8E, 0x74, 0xE3, 0xBF, 0x24, 0xB6, 0xE1 } };
static const GUID T_CLSID_DirectSoundFullDuplex   = { 0xFEA4300C, 0x7959, 0x4147, { 0xB2, 0x6A, 0x23, 0x77, 0xB9, 0xE7, 0xA9, 0x1D } };
static const GUID T_IID_IDirectSoundCapture       = { 0xB0210781, 0x89CD, 0x11D0, { 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16 } };
static const GUID T_IID_IDirectSoundCaptureBuffer = { 0xB0210782, 0x89CD, 0x11D0, { 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16 } };
static const GUID T_IID_IDirectSoundCaptureBuf8   = { 0x00990DF4, 0x0DBB, 0x4872, { 0x83, 0x3E, 0x6D, 0x30, 0x3E, 0x80, 0xAE, 0xB6 } };
static const GUID T_IID_IDirectSoundNotify        = { 0xB0210783, 0x89CD, 0x11D0, { 0xAF, 0x08, 0x00, 0xA0, 0xC9, 0x25, 0xCD, 0x16 } };
static const GUID T_IID_IDirectSoundFullDuplex    = { 0xEDCB4C7A, 0xDAAB, 0x4216, { 0xA4, 0x2E, 0x6C, 0x50, 0x59, 0x6D, 0xDC, 0x1D } };
static const GUID T_IID_IKsPropertySet            = { 0x31EFAC30, 0x515C, 0x11D0, { 0xA9, 0xAA, 0x00, 0xAA, 0x00, 0x61, 0xBE, 0x93 } };
static const GUID T_DSPROPSETID_DSDevice          = { 0x84624F82, 0x25EC, 0x11D1, { 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA } };
static const GUID T_IID_Bogus                     = { 0xDEADBEEF, 0x1440, 0x4037, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    DWORD dwFXCount;
    void *lpDSCFXDesc;
} DSCBUFFERDESC_T;

typedef struct IDirectSoundCapture_T IDirectSoundCapture_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDirectSoundCapture_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDirectSoundCapture_T *);
    ULONG   (WINAPI *Release)(IDirectSoundCapture_T *);
    HRESULT (WINAPI *CreateCaptureBuffer)(IDirectSoundCapture_T *, const DSCBUFFERDESC_T *, IUnknown **, IUnknown *);
    HRESULT (WINAPI *GetCaps)(IDirectSoundCapture_T *, void *);
    HRESULT (WINAPI *Initialize)(IDirectSoundCapture_T *, const GUID *);
} IDirectSoundCapture_Vtbl;
struct IDirectSoundCapture_T { const IDirectSoundCapture_Vtbl *lpVtbl; };

typedef struct IKsPropertySet_T IKsPropertySet_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IKsPropertySet_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IKsPropertySet_T *);
    ULONG   (WINAPI *Release)(IKsPropertySet_T *);
    HRESULT (WINAPI *Get)(IKsPropertySet_T *, REFGUID, ULONG, void *, ULONG, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Set)(IKsPropertySet_T *, REFGUID, ULONG, void *, ULONG, void *, ULONG);
    HRESULT (WINAPI *QuerySupport)(IKsPropertySet_T *, REFGUID, ULONG, ULONG *);
} IKsPropertySet_Vtbl;
struct IKsPropertySet_T { const IKsPropertySet_Vtbl *lpVtbl; };

static void test_dsound_capture_and_priv(void *noacc, void *ro)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary(dsound.dll)");
    if (!hds) return;
    typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
    dgco_t pDgco = (dgco_t)GetProcAddress(hds, "DllGetClassObject");
    CHECK(pDgco != NULL, "GetProcAddress(dsound!DllGetClassObject)");

    /* DllGetClassObject fault safety */
    if (pDgco) {
        void *out = (void *)(uintptr_t)0x1234;
        CHECK(pDgco(&T_CLSID_DirectSoundPrivate, &IID_IClassFactory, NULL) == E_INVALIDARG, "ds dgco NULL out");
        CHECK(pDgco(&T_CLSID_DirectSoundPrivate, &IID_IClassFactory, (void **)noacc) == E_INVALIDARG, "ds dgco noacc out");
        CHECK(pDgco(&T_CLSID_DirectSoundPrivate, &IID_IClassFactory, (void **)ro) == E_INVALIDARG, "ds dgco ro out");
        CHECK(pDgco((const GUID *)noacc, &IID_IClassFactory, &out) == E_INVALIDARG && out == NULL, "ds dgco noacc clsid");
        out = (void *)(uintptr_t)0x1234;
        CHECK(pDgco(&T_CLSID_DirectSoundPrivate, (const GUID *)noacc, &out) == E_INVALIDARG && out == NULL, "ds dgco noacc iid");

        IClassFactory *cf = NULL;
        HRESULT hr = pDgco(&T_CLSID_DirectSoundPrivate, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "ds dgco DirectSoundPrivate hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && cf) {
            /* PrivFactory::CreateInstance & LockServer (H37-UNIFY-03) */
            CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IKsPropertySet, NULL) == E_INVALIDARG, "PrivFactory NULL out");
            CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IKsPropertySet, (void **)noacc) == E_INVALIDARG, "PrivFactory noacc out");
            CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IKsPropertySet, (void **)ro) == E_INVALIDARG, "PrivFactory ro out");
            CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &T_IID_IKsPropertySet, (void **)ro) == E_INVALIDARG, "PrivFactory agg+ro out");
            out = (void *)(uintptr_t)0x1234;
            CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &T_IID_IKsPropertySet, &out) == CLASS_E_NOAGGREGATION && out == NULL,
                  "PrivFactory agg valid out");
            out = (void *)(uintptr_t)0x1234;
            CHECK(IClassFactory_CreateInstance(cf, NULL, (const GUID *)noacc, &out) == E_POINTER && out == NULL,
                  "PrivFactory noacc iid");
            CHECK(IClassFactory_LockServer(cf, TRUE) == S_OK, "PrivFactory LockServer(TRUE)");
            CHECK(IClassFactory_LockServer(cf, FALSE) == S_OK, "PrivFactory LockServer(FALSE)");
            CHECK(IClassFactory_LockServer(cf, FALSE) == S_OK, "PrivFactory LockServer(FALSE) 2");

            IKsPropertySet_T *ps = NULL;
            hr = IClassFactory_CreateInstance(cf, NULL, &T_IID_IKsPropertySet, (void **)&ps);
            CHECK(hr == S_OK && ps != NULL, "PrivFactory CreateInstance(IKsPropertySet) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && ps) {
                ULONG sup = 0, got = 0;
                CHECK(ps->lpVtbl->QuerySupport(ps, (const GUID *)noacc, 1, &sup) == E_POINTER, "PrivateProps QuerySupport noacc set");
                CHECK(ps->lpVtbl->QuerySupport(ps, &T_DSPROPSETID_DSDevice, 1, (ULONG *)ro) == E_POINTER, "PrivateProps QuerySupport ro out");
                CHECK(ps->lpVtbl->QuerySupport(ps, &T_DSPROPSETID_DSDevice, 1, &sup) == S_OK && sup == 1, "PrivateProps QuerySupport ok");
                CHECK(ps->lpVtbl->Get(ps, (const GUID *)noacc, 1, NULL, 0, &sup, sizeof(sup), &got) == E_POINTER, "PrivateProps Get noacc set");
                ps->lpVtbl->Release(ps);
            }
            IClassFactory_Release(cf);
        }
    }

    /* DSoundCapture::QueryInterface & CaptureBuffer::QueryInterface (H37-UNIFY-01) */
    IDirectSoundCapture_T *dsc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DirectSoundCapture8, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectSoundCapture, (void **)&dsc);
    CHECK(hr == S_OK && dsc != NULL, "CoCreateInstance(DirectSoundCapture8) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && dsc) {
        void *out = (void *)(uintptr_t)0x5678;
        CHECK(dsc->lpVtbl->QueryInterface(dsc, &T_IID_IDirectSoundCapture, NULL) == E_POINTER, "DSC QI NULL out");
        CHECK(dsc->lpVtbl->QueryInterface(dsc, &T_IID_IDirectSoundCapture, (void **)noacc) == E_POINTER, "DSC QI noacc out");
        CHECK(dsc->lpVtbl->QueryInterface(dsc, &T_IID_IDirectSoundCapture, (void **)ro) == E_POINTER, "DSC QI ro out");
        CHECK(dsc->lpVtbl->QueryInterface(dsc, (const GUID *)noacc, &out) == E_POINTER && out == NULL, "DSC QI noacc iid");
        out = (void *)(uintptr_t)0x5678;
        CHECK(dsc->lpVtbl->QueryInterface(dsc, &T_IID_Bogus, &out) == E_NOINTERFACE && out == NULL, "DSC QI bogus iid");
        CHECK(dsc->lpVtbl->QueryInterface(dsc, &IID_IUnknown, &out) == S_OK && out != NULL, "DSC QI IUnknown");
        if (out) IUnknown_Release((IUnknown *)out);

        hr = dsc->lpVtbl->Initialize(dsc, NULL);
        if (SUCCEEDED(hr)) {
            WAVEFORMATEX wfx = { 0 };
            wfx.wFormatTag = WAVE_FORMAT_PCM;
            wfx.nChannels = 1;
            wfx.nSamplesPerSec = 44100;
            wfx.wBitsPerSample = 16;
            wfx.nBlockAlign = 2;
            wfx.nAvgBytesPerSec = 88200;
            DSCBUFFERDESC_T desc = { 0 };
            desc.dwSize = sizeof(desc);
            desc.dwBufferBytes = 8820;
            desc.lpwfxFormat = &wfx;
            IUnknown *cb = NULL;
            hr = dsc->lpVtbl->CreateCaptureBuffer(dsc, &desc, &cb, NULL);
            CHECK(hr == S_OK && cb != NULL, "CreateCaptureBuffer hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && cb) {
                CHECK(IUnknown_QueryInterface(cb, &T_IID_IDirectSoundCaptureBuffer, NULL) == E_INVALIDARG, "CapBuf QI NULL out");
                CHECK(IUnknown_QueryInterface(cb, &T_IID_IDirectSoundCaptureBuffer, (void **)noacc) == E_INVALIDARG, "CapBuf QI noacc out");
                CHECK(IUnknown_QueryInterface(cb, &T_IID_IDirectSoundCaptureBuffer, (void **)ro) == E_INVALIDARG, "CapBuf QI ro out");
                out = (void *)(uintptr_t)0x9abc;
                CHECK(IUnknown_QueryInterface(cb, (const GUID *)noacc, &out) == E_INVALIDARG && out == NULL, "CapBuf QI noacc iid");
                out = (void *)(uintptr_t)0x9abc;
                CHECK(IUnknown_QueryInterface(cb, &T_IID_Bogus, &out) == E_NOINTERFACE && out == NULL, "CapBuf QI bogus iid");
                CHECK(IUnknown_QueryInterface(cb, &T_IID_IDirectSoundCaptureBuf8, &out) == S_OK && out != NULL, "CapBuf QI Buf8");
                if (out) IUnknown_Release((IUnknown *)out);
                out = NULL;
                CHECK(IUnknown_QueryInterface(cb, &T_IID_IDirectSoundNotify, &out) == S_OK && out != NULL, "CapBuf QI Notify");
                if (out) IUnknown_Release((IUnknown *)out);
                IUnknown_Release(cb);
            }
        }
        dsc->lpVtbl->Release(dsc);
    }

    /* FullDuplex::QueryInterface (H37-UNIFY-01 sibling) */
    IUnknown *fd = NULL;
    hr = CoCreateInstance(&T_CLSID_DirectSoundFullDuplex, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectSoundFullDuplex, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "CoCreateInstance(FullDuplex) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && fd) {
        void *out = (void *)(uintptr_t)0x4321;
        CHECK(IUnknown_QueryInterface(fd, &T_IID_IDirectSoundFullDuplex, NULL) == E_INVALIDARG, "FD QI NULL out");
        CHECK(IUnknown_QueryInterface(fd, &T_IID_IDirectSoundFullDuplex, (void **)noacc) == E_INVALIDARG, "FD QI noacc out");
        CHECK(IUnknown_QueryInterface(fd, &T_IID_IDirectSoundFullDuplex, (void **)ro) == E_INVALIDARG, "FD QI ro out");
        CHECK(IUnknown_QueryInterface(fd, (const GUID *)noacc, &out) == E_INVALIDARG && out == NULL, "FD QI noacc iid");
        out = (void *)(uintptr_t)0x4321;
        CHECK(IUnknown_QueryInterface(fd, &T_IID_Bogus, &out) == E_NOINTERFACE && out == NULL, "FD QI bogus");
        CHECK(IUnknown_QueryInterface(fd, &IID_IUnknown, &out) == S_OK && out != NULL, "FD QI IUnknown");
        if (out) IUnknown_Release((IUnknown *)out);
        IUnknown_Release(fd);
    }
}

/* ---- MMDevAPI / ProcessLoopback / AsyncOp / MediaDeviceFactory / audioses ---- */
static const GUID T_IID_IAudioClient   = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID T_IID_IAudioClient3  = { 0x7ED4EE07, 0x8E67, 0x4CD4, { 0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42 } };
static const GUID T_IID_IAgileObject   = { 0x94EA2B94, 0xE9CC, 0x49E0, { 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90 } };
static const GUID T_IID_AsyncOp        = { 0x72A22D78, 0xCDE4, 0x431D, { 0xB8, 0xCC, 0x84, 0x3A, 0x71, 0x19, 0x9B, 0x6D } };
static const GUID T_IID_IActFactory    = { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID T_IID_MediaDevStat   = { 0xAA2D9A40, 0x909F, 0x4BBA, { 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0 } };

typedef struct IActOp_T IActOp_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActOp_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActOp_T *);
    ULONG   (WINAPI *Release)(IActOp_T *);
    HRESULT (WINAPI *GetActivateResult)(IActOp_T *, HRESULT *, IUnknown **);
} IActOp_Vtbl;
struct IActOp_T { const IActOp_Vtbl *lpVtbl; };

typedef struct Handler_T {
    const void *lpVtbl;
    LONG refs;
    HANDLE ev;
} Handler_T;

static HRESULT WINAPI handler_qi(Handler_T *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = self;
    InterlockedIncrement(&self->refs);
    return S_OK;
}
static ULONG WINAPI handler_addref(Handler_T *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI handler_release(Handler_T *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI handler_completed(Handler_T *self, IActOp_T *op)
{
    (void)op;
    SetEvent(self->ev);
    return S_OK;
}
static const struct {
    HRESULT (WINAPI *QueryInterface)(Handler_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(Handler_T *);
    ULONG   (WINAPI *Release)(Handler_T *);
    HRESULT (WINAPI *ActivateCompleted)(Handler_T *, IActOp_T *);
} g_handler_vtbl = { handler_qi, handler_addref, handler_release, handler_completed };

typedef struct {
    DWORD ActivationType;
    DWORD TargetProcessId;
    DWORD ProcessLoopbackMode;
} AUDIOCLIENT_ACT_PARAMS_T;

static void test_mmdevapi_qi(void *noacc, void *ro)
{
    HMODULE hmm = LoadLibraryA("mmdevapi.dll");
    CHECK(hmm != NULL, "LoadLibrary(mmdevapi.dll)");
    if (hmm) {
        typedef HRESULT (WINAPI *aia_t)(const WCHAR *, REFIID, PROPVARIANT *, void *, IActOp_T **);
        aia_t pAia = (aia_t)GetProcAddress(hmm, "ActivateAudioInterfaceAsync");
        CHECK(pAia != NULL, "GetProcAddress(ActivateAudioInterfaceAsync)");
        if (pAia) {
            AUDIOCLIENT_ACT_PARAMS_T ap = { 1 /* PROCESS_LOOPBACK */, GetCurrentProcessId(), 0 /* INCLUDE */ };
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_BLOB;
            pv.blob.cbSize = sizeof(ap);
            pv.blob.pBlobData = (BYTE *)&ap;

            Handler_T h = { &g_handler_vtbl, 1, CreateEventA(NULL, TRUE, FALSE, NULL) };
            IActOp_T *op = NULL;
            HRESULT hr = pAia(L"VAD\\Process_Loopback", &T_IID_IAudioClient, &pv, &h, &op);
            CHECK(hr == S_OK && op != NULL, "ActivateAudioInterfaceAsync(Process_Loopback) hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && op) {
                CHECK(WaitForSingleObject(h.ev, 5000) == WAIT_OBJECT_0, "Process_Loopback completion event");
                /* AsyncOp::QueryInterface */
                void *out = (void *)(uintptr_t)0x1111;
                CHECK(op->lpVtbl->QueryInterface(op, &T_IID_AsyncOp, NULL) == E_POINTER, "AsyncOp QI NULL out");
                CHECK(op->lpVtbl->QueryInterface(op, &T_IID_AsyncOp, (void **)noacc) == E_POINTER, "AsyncOp QI noacc out");
                CHECK(op->lpVtbl->QueryInterface(op, &T_IID_AsyncOp, (void **)ro) == E_POINTER, "AsyncOp QI ro out");
                CHECK(op->lpVtbl->QueryInterface(op, (const GUID *)noacc, &out) == E_POINTER && out == NULL, "AsyncOp QI noacc iid");
                out = (void *)(uintptr_t)0x1111;
                CHECK(op->lpVtbl->QueryInterface(op, &T_IID_Bogus, &out) == E_NOINTERFACE && out == NULL, "AsyncOp QI bogus");
                CHECK(op->lpVtbl->QueryInterface(op, &T_IID_IAgileObject, &out) == S_OK && out != NULL, "AsyncOp QI Agile");
                if (out) IUnknown_Release((IUnknown *)out);

                HRESULT ahr = E_FAIL;
                IUnknown *client = NULL;
                hr = op->lpVtbl->GetActivateResult(op, &ahr, &client);
                CHECK(hr == S_OK && ahr == S_OK && client != NULL,
                      "GetActivateResult hr=0x%08lx ahr=0x%08lx", (unsigned long)hr, (unsigned long)ahr);
                if (hr == S_OK && ahr == S_OK && client) {
                    /* ProcessLoopbackClient::QueryInterface */
                    out = (void *)(uintptr_t)0x2222;
                    CHECK(IUnknown_QueryInterface(client, &T_IID_IAudioClient, NULL) == E_POINTER, "PLC QI NULL out");
                    CHECK(IUnknown_QueryInterface(client, &T_IID_IAudioClient, (void **)noacc) == E_POINTER, "PLC QI noacc out");
                    CHECK(IUnknown_QueryInterface(client, &T_IID_IAudioClient, (void **)ro) == E_POINTER, "PLC QI ro out");
                    CHECK(IUnknown_QueryInterface(client, (const GUID *)noacc, &out) == E_POINTER && out == NULL, "PLC QI noacc iid");
                    out = (void *)(uintptr_t)0x2222;
                    CHECK(IUnknown_QueryInterface(client, &T_IID_Bogus, &out) == E_NOINTERFACE && out == NULL, "PLC QI bogus");
                    CHECK(IUnknown_QueryInterface(client, &T_IID_IAudioClient3, &out) == S_OK && out != NULL, "PLC QI IAudioClient3");
                    if (out) IUnknown_Release((IUnknown *)out);
                    IUnknown_Release(client);
                }
                op->lpVtbl->Release(op);
            }
            CloseHandle(h.ev);
        }
    }

    /* MediaDeviceFactory::QueryInterface via WinRT RoGetActivationFactory */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef void *HSTRING_T;
        typedef HRESULT (WINAPI *wcreate_t)(const WCHAR *, UINT32, HSTRING_T *);
        typedef HRESULT (WINAPI *wdel_t)(HSTRING_T);
        typedef HRESULT (WINAPI *rogaf_t)(HSTRING_T, REFIID, void **);
        wcreate_t pCreate = (wcreate_t)GetProcAddress(hcb, "WindowsCreateString");
        wdel_t pDel = (wdel_t)GetProcAddress(hcb, "WindowsDeleteString");
        rogaf_t pGaf = (rogaf_t)GetProcAddress(hcb, "RoGetActivationFactory");
        if (pCreate && pDel && pGaf) {
            const WCHAR *cls = L"Windows.Media.Devices.MediaDevice";
            HSTRING_T hs = NULL;
            if (pCreate(cls, (UINT32)wcslen(cls), &hs) == S_OK && hs) {
                IUnknown *fac = NULL;
                HRESULT hr = pGaf(hs, &T_IID_IActFactory, (void **)&fac);
                CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory(MediaDevice) hr=0x%08lx", (unsigned long)hr);
                if (hr == S_OK && fac) {
                    void *out = (void *)(uintptr_t)0x3333;
                    CHECK(IUnknown_QueryInterface(fac, &T_IID_IActFactory, NULL) == E_POINTER, "MediaDev QI NULL out");
                    CHECK(IUnknown_QueryInterface(fac, &T_IID_IActFactory, (void **)noacc) == E_POINTER, "MediaDev QI noacc out");
                    CHECK(IUnknown_QueryInterface(fac, &T_IID_IActFactory, (void **)ro) == E_POINTER, "MediaDev QI ro out");
                    CHECK(IUnknown_QueryInterface(fac, (const GUID *)noacc, &out) == E_POINTER && out == NULL, "MediaDev QI noacc iid");
                    out = (void *)(uintptr_t)0x3333;
                    CHECK(IUnknown_QueryInterface(fac, &T_IID_Bogus, &out) == E_NOINTERFACE && out == NULL, "MediaDev QI bogus");
                    CHECK(IUnknown_QueryInterface(fac, &T_IID_MediaDevStat, &out) == S_OK && out != NULL, "MediaDev QI Statics");
                    if (out) IUnknown_Release((IUnknown *)out);
                    IUnknown_Release(fac);
                }
                pDel(hs);
            }
        }
    }

    /* audioses!DllGetClassObject + AudioSesFactory::CreateInstance */
    HMODULE has = LoadLibraryA("audioses.dll");
    if (has) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        dgco_t pDgco = (dgco_t)GetProcAddress(has, "DllGetClassObject");
        if (pDgco) {
            void *out = (void *)(uintptr_t)0x4444;
            CHECK(pDgco(&T_IID_IAudioClient, &IID_IClassFactory, (void **)ro) == E_POINTER, "audioses dgco ro out");
            CHECK(pDgco((const GUID *)noacc, &IID_IClassFactory, &out) == E_POINTER && out == NULL, "audioses dgco noacc clsid");
            IClassFactory *cf = NULL;
            if (pDgco(&T_IID_IAudioClient, &IID_IClassFactory, (void **)&cf) == S_OK && cf) {
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)ro) == E_POINTER, "AudioSesFactory ro out");
                IClassFactory_Release(cf);
            }
        }
    }
}

/* ---- MSACM H37-DLK-03: SuspendThread / TerminateThread during acmStreamReset ---- */
typedef HANDLE HACMSTREAM_T;
typedef DWORD  MMRESULT_T;
typedef MMRESULT_T (WINAPI *acmStreamOpen_t)(HACMSTREAM_T *, HANDLE, const WAVEFORMATEX *, const WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT_T (WINAPI *acmStreamReset_t)(HACMSTREAM_T, DWORD);
typedef MMRESULT_T (WINAPI *acmStreamClose_t)(HACMSTREAM_T, DWORD);

typedef struct {
    acmStreamReset_t pReset;
    HACMSTREAM_T has;
    volatile LONG stop;
    volatile LONG iters;
} AcmCtx;

static DWORD WINAPI acm_reset_worker(void *arg)
{
    AcmCtx *c = (AcmCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->pReset(c->has, 0);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_msacm_reset_suspend_terminate(void)
{
    HMODULE hacm = LoadLibraryA("msacm32.dll");
    CHECK(hacm != NULL, "LoadLibrary(msacm32.dll)");
    if (!hacm) return;
    acmStreamOpen_t pOpen = (acmStreamOpen_t)GetProcAddress(hacm, "acmStreamOpen");
    acmStreamReset_t pReset = (acmStreamReset_t)GetProcAddress(hacm, "acmStreamReset");
    acmStreamClose_t pClose = (acmStreamClose_t)GetProcAddress(hacm, "acmStreamClose");
    CHECK(pOpen && pReset && pClose, "msacm32 exports");
    if (!pOpen || !pReset || !pClose) return;

    WAVEFORMATEX src = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    WAVEFORMATEX dst = { WAVE_FORMAT_PCM, 1, 22050,  44100, 2, 16, 0 };
    HACMSTREAM_T has = NULL;
    MMRESULT_T mr = pOpen(&has, NULL, &src, &dst, NULL, 0, 0, 0);
    CHECK(mr == 0 && has != NULL, "acmStreamOpen mr=%lu", (unsigned long)mr);
    if (mr != 0 || !has) return;

    /* 1) SuspendThread stress: main thread must never deadlock in acmStreamReset while worker is suspended. */
    AcmCtx ctx = { pReset, has, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, acm_reset_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(acm suspend)");
    if (th) {
        while (InterlockedCompareExchange(&ctx.iters, 0, 0) < 10) Sleep(1);
        for (int i = 0; i < 60; i++) {
            DWORD sr = SuspendThread(th);
            CHECK(sr != (DWORD)-1, "SuspendThread #%d", i);
            MMRESULT_T r = pReset(has, 0);
            CHECK(r == 0, "acmStreamReset while worker suspended #%d mr=%lu", i, (unsigned long)r);
            CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread #%d", i);
            Sleep(0);
        }
        InterlockedExchange(&ctx.stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join acm suspend worker");
        CloseHandle(th);
    }

    /* 2) TerminateThread stress: killing a thread mid-acmStreamReset must never leave convert_lock wedged. */
    for (int round = 0; round < 5; round++) {
        AcmCtx tctx = { pReset, has, 0, 0 };
        HANDLE t2 = CreateThread(NULL, 0, acm_reset_worker, &tctx, 0, NULL);
        CHECK(t2 != NULL, "CreateThread(acm term %d)", round);
        if (t2) {
            while (InterlockedCompareExchange(&tctx.iters, 0, 0) < 20) Sleep(0);
            CHECK(TerminateThread(t2, 0), "TerminateThread(acm %d)", round);
            CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "wait terminated acm worker %d", round);
            CloseHandle(t2);
            CHECK(pReset(has, 0) == 0, "acmStreamReset after TerminateThread %d", round);
        }
    }

    CHECK(pClose(has, 0) == 0, "acmStreamClose");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(noacc != NULL && ro != NULL && VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "probe pages");

    test_dinput_foreground();
    test_dsound_capture_and_priv(noacc, ro);
    test_mmdevapi_qi(noacc, ro);
    test_msacm_reset_suspend_terminate();

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H37_P1_DINPUT_AUD_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H37_P1_DINPUT_AUD_1440 OK\n");
    return 0;
}
