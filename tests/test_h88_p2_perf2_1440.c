/*
 * Focused dual-arch regression test for Bug Hunt 88 Wave 5 (H88-PRF-08 Part 2):
 * Exercises SysvScoped{,Rd,Wr}Lock conversions & preserved 0-spill ScopedLock paths across 7 hot TUs:
 *   1. dcomp.cpp     (IDCompositionDevice2/Visual SetOffsetX/Y -> dcomp_obj_set_ms, SetVisible,
 *                     SetOpacityMode, SetBackFaceVisibility, SetTransform, Target/Commit)
 *   2. audio.cpp     (IAudioClient GetMixFormat/IsFormatSupported/Initialize/GetService/Start/apply_volume,
 *                     IAudioSessionControl GetState/DisplayName/GroupingParam, ISimpleAudioVolume,
 *                     IChannelAudioVolume, IAudioMeterInformation, IAudioEndpointVolume)
 *   3. dinput.cpp    (DirectInput8Create keyboard/mouse SetCooperativeLevel/SetEventNotification/Acquire/GetDeviceState)
 *   4. gdiplus.cpp   (GdiplusStartup, GdipCreateBitmapFromScan0/SetPixel/GetPixel/DisposeImage, invalid handle slow path)
 *   5. oleaut32.cpp  (CreateErrorInfo/IErrorInfo round-trip, SysAllocString/SysAddRefString/SysFreeString/SysReleaseString)
 *   6. kernel32.cpp  (GetTimeZoneInformation, GetDynamicTimeZoneInformation, GetTimeZoneInformationForYear + MT zcache)
 *   7. vblank.cpp    (DwmGetCompositionTimingInfo + DwmFlush + MT vblank queries)
 * Plus x64 XMM6-15 callee-saved register preservation across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <dinput.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* ================================================================== 1. DComp */
static const GUID IID_IDCompDevice_t = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_IDCompVisual3_t = { 0x2775f462, 0xb6c1, 0x4015, { 0xb0, 0xbe, 0xb3, 0xe7, 0xd6, 0xa4, 0x97, 0x6d } };

typedef struct { float m11, m12, m21, m22, m31, m32; } DCompM3x2;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Commit)(void *);
    HRESULT (WINAPI *WaitForCommitCompletion)(void *);
    HRESULT (WINAPI *GetFrameStatistics)(void *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(void *, HWND, BOOL, void **);
    HRESULT (WINAPI *CreateVisual)(void *, void **);
} DCompDevVtbl;
typedef struct { DCompDevVtbl *lpVtbl; } DCompDev;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetRoot)(void *, void *);
} DCompTargetVtbl;
typedef struct { DCompTargetVtbl *lpVtbl; } DCompTarget;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOffsetXA)(void *, void *);
    HRESULT (WINAPI *SetOffsetX)(void *, float);
    HRESULT (WINAPI *SetOffsetYA)(void *, void *);
    HRESULT (WINAPI *SetOffsetY)(void *, float);
    HRESULT (WINAPI *SetTransformO)(void *, void *);
    HRESULT (WINAPI *SetTransform)(void *, const DCompM3x2 *);
    HRESULT (WINAPI *SetTransformParent)(void *, void *);
    HRESULT (WINAPI *SetEffect)(void *, void *);
    HRESULT (WINAPI *SetBitmapInterpolationMode)(void *, int);
    HRESULT (WINAPI *SetBorderMode)(void *, int);
    HRESULT (WINAPI *SetClipO)(void *, void *);
    HRESULT (WINAPI *SetClip)(void *, const void *);
    HRESULT (WINAPI *SetContent)(void *, void *);
    HRESULT (WINAPI *AddVisual)(void *, void *, BOOL, void *);
    HRESULT (WINAPI *RemoveVisual)(void *, void *);
    HRESULT (WINAPI *RemoveAllVisuals)(void *);
    HRESULT (WINAPI *SetCompositeMode)(void *, int);
    HRESULT (WINAPI *SetOpacityMode)(void *, int);
    HRESULT (WINAPI *SetBackFaceVisibility)(void *, int);
    HRESULT (WINAPI *EnableHeatMap)(void *, const float *);
    HRESULT (WINAPI *DisableHeatMap)(void *);
    HRESULT (WINAPI *EnableRedrawRegions)(void *);
    HRESULT (WINAPI *DisableRedrawRegions)(void *);
    HRESULT (WINAPI *SetDepthMode)(void *, int);
    HRESULT (WINAPI *SetOffsetZA)(void *, void *);
    HRESULT (WINAPI *SetOffsetZ)(void *, float);
    HRESULT (WINAPI *SetOpacityA)(void *, void *);
    HRESULT (WINAPI *SetOpacity)(void *, float);
    HRESULT (WINAPI *SetTransform3DO)(void *, void *);
    HRESULT (WINAPI *SetTransform3D)(void *, const void *);
    HRESULT (WINAPI *SetVisible)(void *, BOOL);
} DCompVisVtbl;
typedef struct { DCompVisVtbl *lpVtbl; } DCompVis;

static void test_dcomp_sec(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "dcomp: LoadLibraryA");
    if (!dc) return;
    typedef HRESULT (WINAPI *pCreateDev2)(IUnknown *, REFIID, void **);
    pCreateDev2 fCreate = (pCreateDev2)GetProcAddress(dc, "DCompositionCreateDevice2");
    CHECK(fCreate != NULL, "dcomp: DCompositionCreateDevice2");
    if (!fCreate) return;

    DCompDev *dev = NULL;
    HRESULT hr = fCreate(NULL, &IID_IDCompDevice_t, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "dcomp: CreateDevice2 hr=0x%lx", (unsigned long)hr);
    if (!dev) return;

    DCompVis *vis = NULL;
    hr = dev->lpVtbl->CreateVisual(dev, (void **)&vis);
    CHECK(SUCCEEDED(hr) && vis != NULL, "dcomp: CreateVisual hr=0x%lx", (unsigned long)hr);
    if (vis) {
        /* Exercises dcomp_obj_set_ms (SysvLock) and preserved 0-spill Lock sites */
        CHECK(vis->lpVtbl->SetOffsetX(vis, 12.5f) == S_OK, "dcomp: SetOffsetX");
        CHECK(vis->lpVtbl->SetOffsetY(vis, -4.25f) == S_OK, "dcomp: SetOffsetY");
        CHECK(vis->lpVtbl->SetOffsetX(vis, NAN) == E_INVALIDARG, "dcomp: SetOffsetX(NaN)");
        DCompM3x2 id = { 1.0f, 0.0f, 0.0f, 1.0f, 3.0f, 4.0f };
        CHECK(vis->lpVtbl->SetTransform(vis, &id) == S_OK, "dcomp: SetTransform");
        DCompVis *vis3 = NULL;
        hr = vis->lpVtbl->QueryInterface(vis, &IID_IDCompVisual3_t, (void **)&vis3);
        CHECK(SUCCEEDED(hr) && vis3 != NULL, "dcomp: QI Visual3 hr=0x%lx", (unsigned long)hr);
        if (vis3) {
            CHECK(vis3->lpVtbl->SetOpacityMode(vis3, 0) == S_OK, "dcomp: SetOpacityMode");
            CHECK(vis3->lpVtbl->SetBackFaceVisibility(vis3, 1) == S_OK, "dcomp: SetBackFaceVisibility");
            CHECK(vis3->lpVtbl->SetOpacity(vis3, 0.75f) == S_OK, "dcomp: SetOpacity");
            CHECK(vis3->lpVtbl->SetVisible(vis3, FALSE) == S_OK, "dcomp: SetVisible(FALSE)");
            CHECK(vis3->lpVtbl->SetVisible(vis3, TRUE) == S_OK, "dcomp: SetVisible(TRUE)");
            vis3->lpVtbl->Release(vis3);
        }
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"h88_dcomp", WS_OVERLAPPEDWINDOW,
                                    0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (hwnd) {
            DCompTarget *tgt = NULL;
            hr = dev->lpVtbl->CreateTargetForHwnd(dev, hwnd, TRUE, (void **)&tgt);
            CHECK(SUCCEEDED(hr) && tgt != NULL, "dcomp: CreateTargetForHwnd hr=0x%lx", (unsigned long)hr);
            if (tgt) {
                CHECK(tgt->lpVtbl->SetRoot(tgt, vis) == S_OK, "dcomp: SetRoot");
                CHECK(dev->lpVtbl->Commit(dev) == S_OK, "dcomp: Commit");
                CHECK(dev->lpVtbl->WaitForCommitCompletion(dev) == S_OK, "dcomp: WaitForCommitCompletion");
                tgt->lpVtbl->Release(tgt);
            }
            DestroyWindow(hwnd);
        }
        vis->lpVtbl->Release(vis);
    }
    dev->lpVtbl->Release(dev);
}

/* ================================================================== 2. WASAPI */
static void test_audio_sec(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "audio: MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eMultimedia, &dev);
    CHECK(hr == S_OK && dev != NULL, "audio: GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
    if (dev) {
        DWORD st = 0;
        CHECK(IMMDevice_GetState(dev, &st) == S_OK && st == DEVICE_STATE_ACTIVE, "audio: MMDevice::GetState");

        /* IAudioEndpointVolume (preserved 0-spill paths) */
        IAudioEndpointVolume *ev = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev);
        CHECK(hr == S_OK && ev != NULL, "audio: Activate EndpointVolume hr=0x%lx", (unsigned long)hr);
        if (ev) {
            UINT ch = 0, step = 0, cnt = 0;
            float sc = -1.0f;
            BOOL mute = -1;
            CHECK(IAudioEndpointVolume_GetChannelCount(ev, &ch) == S_OK && ch >= 1, "audio: EV GetChannelCount=%u", ch);
            CHECK(IAudioEndpointVolume_GetMasterVolumeLevelScalar(ev, &sc) == S_OK && sc >= 0.0f && sc <= 1.0f, "audio: EV GetMasterScalar");
            CHECK(IAudioEndpointVolume_GetMute(ev, &mute) == S_OK, "audio: EV GetMute");
            CHECK(IAudioEndpointVolume_GetVolumeStepInfo(ev, &step, &cnt) == S_OK && cnt > 0, "audio: EV GetVolumeStepInfo");
            IAudioEndpointVolume_Release(ev);
        }

        /* IAudioMeterInformation */
        static const GUID IID_IAudioMeterInformation_t = { 0xc02216f6, 0x8c67, 0x4b5b, { 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64 } };
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetPeakValue)(void *, float *);
            HRESULT (WINAPI *GetMeteringChannelCount)(void *, UINT *);
            HRESULT (WINAPI *GetChannelsPeakValues)(void *, UINT32, float *);
            HRESULT (WINAPI *QueryHardwareSupport)(void *, DWORD *);
        } AudioMeterVtbl;
        typedef struct { AudioMeterVtbl *lpVtbl; } AudioMeter;
        AudioMeter *meter = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioMeterInformation_t, CLSCTX_ALL, NULL, (void **)&meter);
        CHECK(hr == S_OK && meter != NULL, "audio: Activate Meter hr=0x%lx", (unsigned long)hr);
        if (meter) {
            float pk = -1.0f, chpk[8] = { -1.0f, -1.0f };
            UINT mch = 0;
            CHECK(meter->lpVtbl->GetMeteringChannelCount(meter, &mch) == S_OK && mch >= 1, "audio: Meter ch=%u", mch);
            CHECK(meter->lpVtbl->GetPeakValue(meter, &pk) == S_OK && pk >= 0.0f, "audio: Meter GetPeakValue");
            if (mch <= 8)
                CHECK(meter->lpVtbl->GetChannelsPeakValues(meter, mch, chpk) == S_OK, "audio: Meter GetChannelsPeakValues");
            meter->lpVtbl->Release(meter);
        }

        /* IAudioClient -> GetMixFormat, IsFormatSupported, Initialize, GetService, SessionControl, Simple/ChannelVolume, apply_volume */
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac != NULL, "audio: Activate AudioClient hr=0x%lx", (unsigned long)hr);
        if (ac) {
            CHECK(IAudioClient_GetMixFormat(ac, NULL) == E_POINTER, "audio: GetMixFormat(NULL)");
            WAVEFORMATEX *mix = NULL;
            hr = IAudioClient_GetMixFormat(ac, &mix);
            CHECK(hr == S_OK && mix != NULL, "audio: GetMixFormat hr=0x%lx", (unsigned long)hr);
            if (mix) {
                WAVEFORMATEX *closest = NULL;
                hr = IAudioClient_IsFormatSupported(ac, AUDCLNT_SHAREMODE_SHARED, mix, &closest);
                CHECK(hr == S_OK, "audio: IsFormatSupported(mix) hr=0x%lx", (unsigned long)hr);
                if (closest) CoTaskMemFree(closest);

                hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 200000, 0, mix, NULL);
                CHECK(hr == S_OK, "audio: Initialize hr=0x%lx", (unsigned long)hr);
                if (hr == S_OK) {
                    /* AudioClient::GetService (session_ref_sysv) */
                    ISimpleAudioVolume *sv = NULL;
                    IChannelAudioVolume *cv = NULL;
                    IAudioSessionControl *sc = NULL;
                    IAudioRenderClient *rc = NULL;
                    CHECK(IAudioClient_GetService(ac, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK && sv, "audio: GetService SimpleVolume");
                    CHECK(IAudioClient_GetService(ac, &IID_IChannelAudioVolume, (void **)&cv) == S_OK && cv, "audio: GetService ChannelVolume");
                    CHECK(IAudioClient_GetService(ac, &IID_IAudioSessionControl, (void **)&sc) == S_OK && sc, "audio: GetService SessionControl");
                    CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "audio: GetService RenderClient");

                    if (sv) {
                        float v = 0.0f;
                        BOOL m = TRUE;
                        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.5f, NULL) == S_OK, "audio: SV SetMasterVolume");
                        CHECK(ISimpleAudioVolume_GetMasterVolume(sv, &v) == S_OK && fabsf(v - 0.5f) < 0.01f, "audio: SV GetMasterVolume=%f", v);
                        CHECK(ISimpleAudioVolume_SetMute(sv, FALSE, NULL) == S_OK, "audio: SV SetMute");
                        CHECK(ISimpleAudioVolume_GetMute(sv, &m) == S_OK && m == FALSE, "audio: SV GetMute");
                        ISimpleAudioVolume_Release(sv);
                    }
                    if (cv) {
                        UINT32 nch = 0;
                        CHECK(IChannelAudioVolume_GetChannelCount(cv, &nch) == S_OK && nch >= 1, "audio: CV GetChannelCount=%u", nch);
                        if (nch >= 1 && nch <= 32) {
                            float v = 0.0f, all[32] = { 0 };
                            CHECK(IChannelAudioVolume_SetChannelVolume(cv, 0, 0.75f, NULL) == S_OK, "audio: CV SetChannelVolume");
                            CHECK(IChannelAudioVolume_GetChannelVolume(cv, 0, &v) == S_OK && fabsf(v - 0.75f) < 0.01f, "audio: CV GetChannelVolume=%f", v);
                            CHECK(IChannelAudioVolume_GetAllVolumes(cv, nch, all) == S_OK && fabsf(all[0] - 0.75f) < 0.01f, "audio: CV GetAllVolumes");
                        }
                        IChannelAudioVolume_Release(cv);
                    }
                    if (sc) {
                        AudioSessionState sstate = (AudioSessionState)-1;
                        LPWSTR dname = NULL;
                        GUID g = { 0x12345678, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } }, gout = { 0 };
                        CHECK(IAudioSessionControl_GetState(sc, &sstate) == S_OK, "audio: SC GetState");
                        CHECK(IAudioSessionControl_SetDisplayName(sc, L"H88Perf2", NULL) == S_OK, "audio: SC SetDisplayName");
                        CHECK(IAudioSessionControl_GetDisplayName(sc, &dname) == S_OK && dname && wcscmp(dname, L"H88Perf2") == 0, "audio: SC GetDisplayName");
                        if (dname) CoTaskMemFree(dname);
                        CHECK(IAudioSessionControl_SetGroupingParam(sc, &g, NULL) == S_OK, "audio: SC SetGroupingParam");
                        CHECK(IAudioSessionControl_GetGroupingParam(sc, &gout) == S_OK && memcmp(&g, &gout, sizeof g) == 0, "audio: SC GetGroupingParam");
                        IAudioSessionControl_Release(sc);
                    }
                    if (rc) {
                        UINT32 bsz = 0;
                        BYTE *buf = NULL;
                        CHECK(IAudioClient_GetBufferSize(ac, &bsz) == S_OK && bsz >= 128, "audio: GetBufferSize");
                        if (IAudioRenderClient_GetBuffer(rc, 64, &buf) == S_OK && buf) {
                            memset(buf, 0, 64u * mix->nBlockAlign);
                            CHECK(IAudioRenderClient_ReleaseBuffer(rc, 64, 0) == S_OK, "audio: ReleaseBuffer");
                        }
                        CHECK(IAudioClient_Start(ac) == S_OK, "audio: Start");
                        Sleep(15);
                        CHECK(IAudioClient_Stop(ac) == S_OK, "audio: Stop");
                        IAudioRenderClient_Release(rc);
                    }
                }
                CoTaskMemFree(mix);
            }
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ================================================================== 3. DirectInput */
static const GUID IID_IDirectInput8W_t = { 0xbf798031, 0x483a, 0x4da2, { 0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00 } };
static const GUID GUID_SysKeyboard_t   = { 0x6f1d2b61, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID GUID_Key_t           = { 0x55728220, 0xd33c, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };

static void test_dinput_sec(void)
{
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL, "dinput: LoadLibraryA(dinput8.dll)");
    if (!di) return;
    typedef HRESULT (WINAPI *pDI8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    pDI8Create fCreate = (pDI8Create)GetProcAddress(di, "DirectInput8Create");
    CHECK(fCreate != NULL, "dinput: DirectInput8Create");
    if (!fCreate) return;

    IDirectInput8W *di8 = NULL;
    HRESULT hr = fCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W_t, (void **)&di8, NULL);
    CHECK(hr == DI_OK && di8 != NULL, "dinput: DirectInput8Create hr=0x%lx", (unsigned long)hr);
    if (!di8) return;

    IDirectInputDevice8W *kbd = NULL;
    hr = IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard_t, &kbd, NULL);
    CHECK(hr == DI_OK && kbd != NULL, "dinput: CreateDevice(SysKeyboard) hr=0x%lx", (unsigned long)hr);
    if (kbd) {
        DIOBJECTDATAFORMAT objs[256];
        for (DWORD i = 0; i < 256; i++) {
            objs[i].pguid = &GUID_Key_t;
            objs[i].dwOfs = i;
            objs[i].dwType = DIDFT_BUTTON | DIDFT_MAKEINSTANCE(i) | DIDFT_OPTIONAL;
            objs[i].dwFlags = 0;
        }
        DIDATAFORMAT df;
        df.dwSize = sizeof(df);
        df.dwObjSize = sizeof(DIOBJECTDATAFORMAT);
        df.dwFlags = DIDF_RELAXIS;
        df.dwDataSize = 256;
        df.dwNumObjs = 256;
        df.rgodf = objs;

        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(IDirectInputDevice8_SetCooperativeLevel(kbd, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK, "dinput: SetCooperativeLevel");
        CHECK(IDirectInputDevice8_SetEventNotification(kbd, ev) == DI_OK, "dinput: SetEventNotification(ev)");
        CHECK(IDirectInputDevice8_SetDataFormat(kbd, &df) == DI_OK, "dinput: SetDataFormat");
        CHECK(IDirectInputDevice8_Acquire(kbd) == DI_OK, "dinput: Acquire");
        BYTE keys[256];
        memset(keys, 0xAA, sizeof keys);
        CHECK(IDirectInputDevice8_GetDeviceState(kbd, sizeof keys, keys) == DI_OK, "dinput: GetDeviceState");
        CHECK(IDirectInputDevice8_Unacquire(kbd) == DI_OK, "dinput: Unacquire");
        CHECK(IDirectInputDevice8_SetEventNotification(kbd, NULL) == DI_OK, "dinput: SetEventNotification(NULL)");
        if (ev) CloseHandle(ev);
        IDirectInputDevice8_Release(kbd);
    }
    IDirectInput8_Release(di8);
}

/* ================================================================== 4. GDI+ */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GpStartupIn;

static void test_gdiplus_sec(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "gdiplus: LoadLibraryA");
    if (!gp) return;
    typedef int (WINAPI *pStartup)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef int (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *pSetPx)(void *, INT, INT, DWORD);
    typedef int (WINAPI *pGetPx)(void *, INT, INT, DWORD *);
    typedef int (WINAPI *pGetW)(void *, UINT *);
    typedef int (WINAPI *pGetPalSz)(void *, INT *);
    typedef int (WINAPI *pDispose)(void *);

    pStartup fStart = (pStartup)GetProcAddress(gp, "GdiplusStartup");
    pShutdown fStop = (pShutdown)GetProcAddress(gp, "GdiplusShutdown");
    pCreateBmp fCreate = (pCreateBmp)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pSetPx fSetPx = (pSetPx)GetProcAddress(gp, "GdipBitmapSetPixel");
    pGetPx fGetPx = (pGetPx)GetProcAddress(gp, "GdipBitmapGetPixel");
    pGetW fGetW = (pGetW)GetProcAddress(gp, "GdipGetImageWidth");
    pGetPalSz fGetPalSz = (pGetPalSz)GetProcAddress(gp, "GdipGetImagePaletteSize");
    pDispose fDisp = (pDispose)GetProcAddress(gp, "GdipDisposeImage");
    CHECK(fStart && fStop && fCreate && fSetPx && fGetPx && fGetW && fGetPalSz && fDisp, "gdiplus: exports");
    if (!fStart || !fStop || !fCreate || !fSetPx || !fGetPx || !fGetW || !fGetPalSz || !fDisp) return;

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(fStart(&tok, &in, NULL) == 0, "gdiplus: Startup");
    void *bmp = NULL;
    CHECK(fCreate(8, 8, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp != NULL, "gdiplus: CreateBitmap");
    if (bmp) {
        UINT w = 0;
        INT psz = 0;
        DWORD px = 0;
        CHECK(fGetW(bmp, &w) == 0 && w == 8, "gdiplus: GetImageWidth=%u", w);
        CHECK(fGetPalSz(bmp, &psz) == 0 && psz > 0, "gdiplus: GetImagePaletteSize=%d", psz);
        CHECK(fSetPx(bmp, 3, 4, 0xFF112233u) == 0, "gdiplus: SetPixel");
        CHECK(fGetPx(bmp, 3, 4, &px) == 0 && px == 0xFF112233u, "gdiplus: GetPixel=0x%lx", (unsigned long)px);
        CHECK(fDisp(bmp) == 0, "gdiplus: DisposeImage");
        /* Disposed pointer hits gp_obj_valid_slow without dereferencing */
        CHECK(fGetPalSz(bmp, &psz) == 2 /* InvalidParameter */, "gdiplus: GetImagePaletteSize(disposed) fails");
    }
    fStop(tok);
}

/* ================================================================== 5. OLEAUT32 */
static void test_oleaut32_sec(void)
{
    ICreateErrorInfo *cei = NULL;
    HRESULT hr = CreateErrorInfo(&cei);
    CHECK(hr == S_OK && cei != NULL, "oleaut32: CreateErrorInfo hr=0x%lx", (unsigned long)hr);
    if (cei) {
        static const GUID g = { 0xaabbccdd, 0x1234, 0x5678, { 9, 8, 7, 6, 5, 4, 3, 2 } };
        CHECK(ICreateErrorInfo_SetGUID(cei, &g) == S_OK, "oleaut32: SetGUID");
        CHECK(ICreateErrorInfo_SetSource(cei, L"H88Src") == S_OK, "oleaut32: SetSource");
        CHECK(ICreateErrorInfo_SetDescription(cei, L"H88Desc") == S_OK, "oleaut32: SetDescription");
        CHECK(ICreateErrorInfo_SetHelpFile(cei, L"H88Help.chm") == S_OK, "oleaut32: SetHelpFile");
        CHECK(ICreateErrorInfo_SetHelpContext(cei, 42u) == S_OK, "oleaut32: SetHelpContext");

        IErrorInfo *ei = NULL;
        CHECK(ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&ei) == S_OK && ei, "oleaut32: QI IErrorInfo");
        if (ei) {
            CHECK(SetErrorInfo(0, ei) == S_OK, "oleaut32: SetErrorInfo");
            IErrorInfo_Release(ei);
            IErrorInfo *got = NULL;
            CHECK(GetErrorInfo(0, &got) == S_OK && got != NULL, "oleaut32: GetErrorInfo");
            if (got) {
                GUID gg = { 0 };
                BSTR src = NULL, desc = NULL, hf = NULL;
                DWORD ctx = 0;
                CHECK(IErrorInfo_GetGUID(got, &gg) == S_OK && memcmp(&gg, &g, sizeof g) == 0, "oleaut32: GetGUID");
                CHECK(IErrorInfo_GetSource(got, &src) == S_OK && src && wcscmp(src, L"H88Src") == 0, "oleaut32: GetSource");
                CHECK(IErrorInfo_GetDescription(got, &desc) == S_OK && desc && wcscmp(desc, L"H88Desc") == 0, "oleaut32: GetDescription");
                CHECK(IErrorInfo_GetHelpFile(got, &hf) == S_OK && hf && wcscmp(hf, L"H88Help.chm") == 0, "oleaut32: GetHelpFile");
                CHECK(IErrorInfo_GetHelpContext(got, &ctx) == S_OK && ctx == 42u, "oleaut32: GetHelpContext");
                SysFreeString(src);
                SysFreeString(desc);
                SysFreeString(hf);
                IErrorInfo_Release(got);
            }
        }
        ICreateErrorInfo_Release(cei);
    }

    /* BSTR pin + deferred free path (bstr_defer_free_ms) */
    HMODULE oa = GetModuleHandleA("oleaut32.dll");
    typedef HRESULT (WINAPI *pAddRefStr)(BSTR);
    typedef void (WINAPI *pRelStr)(BSTR);
    pAddRefStr fAdd = oa ? (pAddRefStr)GetProcAddress(oa, "SysAddRefString") : NULL;
    pRelStr fRel = oa ? (pRelStr)GetProcAddress(oa, "SysReleaseString") : NULL;
    BSTR b = SysAllocString(L"pinned_bstr_h88");
    CHECK(b != NULL && SysStringLen(b) == 15, "oleaut32: SysAllocString");
    if (b) {
        if (fAdd && fRel) {
            CHECK(fAdd(b) == S_OK, "oleaut32: SysAddRefString");
            SysFreeString(b); /* deferred via bstr_defer_free_ms while pinned */
            CHECK(wcscmp(b, L"pinned_bstr_h88") == 0, "oleaut32: pinned BSTR alive until SysReleaseString");
            fRel(b);
        } else {
            SysFreeString(b);
        }
    }
}

/* ================================================================== 6. Kernel32 TZ */
static DWORD WINAPI tz_mt_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 40; i++) {
        TIME_ZONE_INFORMATION tzi;
        DYNAMIC_TIME_ZONE_INFORMATION dtzi;
        DWORD r1 = GetTimeZoneInformation(&tzi);
        DWORD r2 = GetDynamicTimeZoneInformation(&dtzi);
        BOOL r3 = GetTimeZoneInformationForYear((USHORT)(2022 + ((id + i) & 3)), NULL, &tzi);
        if (r1 == TIME_ZONE_ID_INVALID || r2 == TIME_ZONE_ID_INVALID || !r3)
            return 1;
    }
    return 0;
}

static void test_kernel32_tz_sec(void)
{
    TIME_ZONE_INFORMATION tzi;
    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    CHECK(GetTimeZoneInformation(&tzi) != TIME_ZONE_ID_INVALID, "k32: GetTimeZoneInformation");
    CHECK(GetDynamicTimeZoneInformation(&dtzi) != TIME_ZONE_ID_INVALID, "k32: GetDynamicTimeZoneInformation");
    CHECK(GetTimeZoneInformationForYear(2025, NULL, &tzi), "k32: GetTimeZoneInformationForYear");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, tz_mt_worker, (void *)(intptr_t)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(th[i] != NULL, "k32: CreateThread tz_mt_worker %d", i);
        if (th[i]) {
            DWORD ec = 99;
            WaitForSingleObject(th[i], 10000);
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "k32: tz_mt_worker %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

/* ================================================================== 7. Vblank */
#pragma pack(push, 1)
typedef struct {
    UINT32 cbSize;
    UINT32 rateRefresh[2];
    UINT32 qpcRefreshPeriod_lo;
    UINT32 qpcRefreshPeriod_hi;
    UINT32 rateCompose[2];
    UINT64 qpcVBlank;
    UINT64 cRefresh;
    UINT32 cDXRefresh;
    UINT64 qpcCompose;
    BYTE rest[292 - 56];
} DwmTimingMin;
#pragma pack(pop)

typedef HRESULT (WINAPI *pDwmTimingFn)(HWND, void *);
static pDwmTimingFn g_dwm_timing = NULL;

static DWORD WINAPI vblank_mt_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 30; i++) {
        DwmTimingMin ti;
        memset(&ti, 0, sizeof ti);
        ti.cbSize = sizeof ti;
        if (g_dwm_timing(NULL, &ti) != S_OK) return 1;
        UINT64 per = ((UINT64)ti.qpcRefreshPeriod_hi << 32) | ti.qpcRefreshPeriod_lo;
        if (per == 0) return 2;
    }
    return 0;
}

static void test_vblank_sec(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "vblank: LoadLibraryA(dwmapi.dll)");
    if (!dwm) return;
    g_dwm_timing = (pDwmTimingFn)GetProcAddress(dwm, "DwmGetCompositionTimingInfo");
    typedef HRESULT (WINAPI *pDwmFlushFn)(void);
    pDwmFlushFn fFlush = (pDwmFlushFn)GetProcAddress(dwm, "DwmFlush");
    CHECK(g_dwm_timing != NULL && fFlush != NULL, "vblank: dwmapi exports");
    if (!g_dwm_timing || !fFlush) return;

    DwmTimingMin ti;
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti;
    CHECK(g_dwm_timing(NULL, &ti) == S_OK, "vblank: DwmGetCompositionTimingInfo");
    UINT64 per = ((UINT64)ti.qpcRefreshPeriod_hi << 32) | ti.qpcRefreshPeriod_lo;
    CHECK(per > 0, "vblank: qpcRefreshPeriod > 0");
    CHECK(fFlush() == S_OK, "vblank: DwmFlush");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, vblank_mt_worker, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(th[i] != NULL, "vblank: CreateThread %d", i);
        if (th[i]) {
            DWORD ec = 99;
            WaitForSingleObject(th[i], 10000);
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "vblank: vblank_mt_worker %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=0x%lx", (unsigned long)co);

    run_xmm_guarded(test_dcomp_sec, "dcomp");
    run_xmm_guarded(test_audio_sec, "audio");
    run_xmm_guarded(test_dinput_sec, "dinput");
    run_xmm_guarded(test_gdiplus_sec, "gdiplus");
    run_xmm_guarded(test_oleaut32_sec, "oleaut32");
    run_xmm_guarded(test_kernel32_tz_sec, "kernel32_tz");
    run_xmm_guarded(test_vblank_sec, "vblank");

    if (SUCCEEDED(co)) CoUninitialize();
    printf("TEST_H88_P2_PERF2_1440 checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) printf("TEST_H88_P2_PERF2_1440 OK\n");
    return g_fails ? 1 : 0;
}
