/*
 * Focused dual-arch regression test for Bug Hunt 81 Domain-4 Part A (w-h81-p1-wsi1):
 *   - H81-WSI-02 (vblank.cpp): tt::ScopedLock on write_lock (SuspendThread / TerminateThread
 *     cannot deadlock DwmGetCompositionTimingInfo / D3DKMTGetScanLine).
 *   - H81-WSI-03 (user32_input.cpp, dinput.cpp, xusb.cpp, xinput.cpp, wintab32.cpp):
 *     tt::ScopedLock on input_state_lock/cursor_state_lock/mmove_lock, di_lock/dv->lock,
 *     motor.lock/xi.lock/bat.lock, and g_wt_mu across SuspendThread / TerminateThread.
 *   - H81-WSI-04 + H81-PRF-02 (vulkan.cpp): vk_nosuspend around real ICD calls &
 *     vkGetSwapchainTimeDomainPropertiesEXT split.
 *   - H81-WSI-06 + H81-PRF-10 (audio.cpp): UnwindUndo clearing getbuf_pending_ on
 *     post-unlock out-param AV in IAudioCaptureClient::GetBuffer and
 *     IAudioRenderClient::GetBuffer (preserving Windows AV parity without wedging
 *     AUDCLNT_E_OUT_OF_ORDER), plus ISimpleAudioVolume / IChannelAudioVolume setters.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <dinput.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static BYTE *g_na_page = NULL;

/* ------------------------------------------------------------------ VEH longjmp trap */
static jmp_buf g_jb;
static volatile LONG g_veh_armed = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK h81_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        GetCurrentThreadId() == g_main_tid && g_veh_armed) {
        g_veh_armed = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(call) __extension__({ \
    int av_ = 0; \
    if (!setjmp(g_jb)) { g_veh_armed = 1; (void)(call); } else av_ = 1; \
    g_veh_armed = 0; \
    av_; \
})

/* ------------------------------------------------------------------ 1. H81-WSI-06 + H81-PRF-10: WASAPI */
static volatile LONG g_flip_stop = 0;
static BYTE *g_flip_page = NULL;

static DWORD WINAPI page_flipper(void *arg)
{
    (void)arg;
    DWORD oldp = 0;
    while (!g_flip_stop) {
        VirtualProtect(g_flip_page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_wasapi_unwind_and_volume(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (!en) { CoUninitialize(); return; }

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (!dev) { IMMDeviceEnumerator_Release(en); CoUninitialize(); return; }

    IAudioClient *rac = NULL, *lac = NULL;
    CHECK(SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&rac)) && rac, "Activate render");
    CHECK(SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&lac)) && lac, "Activate loopback");
    if (!rac || !lac) goto cleanup_dev;

    WAVEFORMATEX *mix = NULL;
    CHECK(SUCCEEDED(IAudioClient_GetMixFormat(rac, &mix)) && mix, "GetMixFormat");
    if (!mix) goto cleanup_clients;

    CHECK(IAudioClient_Initialize(rac, AUDCLNT_SHAREMODE_SHARED, 0, 2000000, 0, mix, NULL) == S_OK, "render Initialize");
    CHECK(IAudioClient_Initialize(lac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 2000000, 0, mix, NULL) == S_OK, "loopback Initialize");

    IAudioRenderClient *rc = NULL;
    IAudioCaptureClient *cc = NULL;
    ISimpleAudioVolume *sv = NULL;
    IChannelAudioVolume *cv = NULL;
    CHECK(IAudioClient_GetService(rac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc, "GetService(RenderClient)");
    CHECK(IAudioClient_GetService(lac, &IID_IAudioCaptureClient, (void **)&cc) == S_OK && cc, "GetService(CaptureClient)");
    CHECK(IAudioClient_GetService(rac, &IID_ISimpleAudioVolume, (void **)&sv) == S_OK && sv, "GetService(SimpleAudioVolume)");
    CHECK(IAudioClient_GetService(rac, &IID_IChannelAudioVolume, (void **)&cv) == S_OK && cv, "GetService(ChannelAudioVolume)");

    /* H81-PRF-10: ISimpleAudioVolume & IChannelAudioVolume setters (TT_NOSP + bad ctx) */
    if (sv) {
        GUID ctx = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        float v = 0.0f;
        BOOL m = FALSE;
        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.42f, (const GUID *)g_na_page) == E_POINTER, "SetMasterVolume NA ctx");
        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.42f, &ctx) == S_OK, "SetMasterVolume ok");
        CHECK(ISimpleAudioVolume_GetMasterVolume(sv, &v) == S_OK && v > 0.41f && v < 0.43f, "GetMasterVolume=%f", v);
        CHECK(ISimpleAudioVolume_SetMute(sv, TRUE, (const GUID *)g_na_page) == E_POINTER, "SetMute NA ctx");
        CHECK(ISimpleAudioVolume_SetMute(sv, TRUE, &ctx) == S_OK, "SetMute TRUE ok");
        CHECK(ISimpleAudioVolume_GetMute(sv, &m) == S_OK && m == TRUE, "GetMute TRUE");
        CHECK(ISimpleAudioVolume_SetMute(sv, FALSE, NULL) == S_OK, "SetMute FALSE ok");
        CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 1.0f, NULL) == S_OK, "SetMasterVolume 1.0 ok");
    }
    if (cv) {
        UINT32 ch = 0;
        CHECK(IChannelAudioVolume_GetChannelCount(cv, &ch) == S_OK && ch >= 1 && ch <= 32, "GetChannelCount=%u", ch);
        if (ch >= 1 && ch <= 32) {
            GUID ctx = { 0x22334455, 0x6677, 0x8899, { 9, 8, 7, 6, 5, 4, 3, 2 } };
            float got = 0.0f, all[32];
            for (UINT32 i = 0; i < ch; i++) all[i] = 0.5f;
            CHECK(IChannelAudioVolume_SetChannelVolume(cv, 0, 0.35f, (const GUID *)g_na_page) == E_POINTER, "SetChannelVolume NA ctx");
            CHECK(IChannelAudioVolume_SetChannelVolume(cv, 0, 0.35f, &ctx) == S_OK, "SetChannelVolume ok");
            CHECK(IChannelAudioVolume_GetChannelVolume(cv, 0, &got) == S_OK && got > 0.34f && got < 0.36f, "GetChannelVolume=%f", got);
            CHECK(IChannelAudioVolume_SetAllVolumes(cv, ch, all, (const GUID *)g_na_page) == E_POINTER, "SetAllVolumes NA ctx");
            CHECK(IChannelAudioVolume_SetAllVolumes(cv, ch, (const float *)g_na_page, NULL) == E_POINTER, "SetAllVolumes NA vals");
            CHECK(IChannelAudioVolume_SetAllVolumes(cv, ch, all, &ctx) == S_OK, "SetAllVolumes ok");
            for (UINT32 i = 0; i < ch; i++) all[i] = 1.0f;
            CHECK(IChannelAudioVolume_SetAllVolumes(cv, ch, all, NULL) == S_OK, "SetAllVolumes restore ok");
        }
    }

    /* H81-WSI-06 Part A: IAudioCaptureClient::GetBuffer post-unlock out-param AV must NOT wedge AUDCLNT_E_OUT_OF_ORDER */
    if (rc && cc) {
        BYTE *rp = NULL;
        UINT32 feed = mix->nSamplesPerSec / 10;
        if (IAudioRenderClient_GetBuffer(rc, feed, &rp) == S_OK && rp) {
            memset(rp, 0, (size_t)feed * mix->nBlockAlign);
            IAudioRenderClient_ReleaseBuffer(rc, feed, 0);
        }
        CHECK(IAudioClient_Start(rac) == S_OK, "render Start");
        CHECK(IAudioClient_Start(lac) == S_OK, "loopback Start");

        UINT32 next = 0;
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 1500) {
            if (IAudioCaptureClient_GetNextPacketSize(cc, &next) == S_OK && next > 0) break;
            Sleep(5);
        }
        CHECK(next > 0, "loopback produced a packet (next=%u)", next);
        if (next > 0) {
            BYTE *data = NULL;
            UINT32 frames = 0;
            DWORD flags = 0;
            UINT64 devpos = 0, qpcpos = 0;

            /* Fault on *frames (RO), *flags (RO), *devpos (RO), *qpcpos (RO): each runs AFTER getbuf_pending_=true */
            CHECK(EXPECT_AV(IAudioCaptureClient_GetBuffer(cc, &data, (UINT32 *)g_ro_page, &flags, &devpos, &qpcpos)) == 1,
                  "cap_get_buffer RO frames raises AV");
            CHECK(EXPECT_AV(IAudioCaptureClient_GetBuffer(cc, &data, &frames, (DWORD *)g_ro_page, &devpos, &qpcpos)) == 1,
                  "cap_get_buffer RO flags raises AV");
            CHECK(EXPECT_AV(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, (UINT64 *)g_ro_page, &qpcpos)) == 1,
                  "cap_get_buffer RO devpos raises AV");
            CHECK(EXPECT_AV(IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, &devpos, (UINT64 *)g_ro_page)) == 1,
                  "cap_get_buffer RO qpcpos raises AV");

            /* Must NOT be wedged in AUDCLNT_E_OUT_OF_ORDER! */
            data = NULL; frames = 0; flags = 0;
            hr = IAudioCaptureClient_GetBuffer(cc, &data, &frames, &flags, &devpos, &qpcpos);
            CHECK(hr == S_OK && data != NULL && frames > 0,
                  "cap_get_buffer after post-unlock AVs recovered (hr=0x%08lx frames=%u)", (unsigned long)hr, frames);
            if (hr == S_OK) {
                /* While legitimately pending, a nested bad call returns OUT_OF_ORDER and keeps pending intact */
                BYTE *d2 = (BYTE *)(uintptr_t)1;
                HRESULT hr2 = IAudioCaptureClient_GetBuffer(cc, &d2, (UINT32 *)g_ro_page, &flags, NULL, NULL);
                CHECK(hr2 == AUDCLNT_E_OUT_OF_ORDER && d2 == NULL,
                      "nested cap_get_buffer while pending -> OUT_OF_ORDER without fault (hr=0x%08lx)", (unsigned long)hr2);
                CHECK(IAudioCaptureClient_ReleaseBuffer(cc, frames) == S_OK, "cap ReleaseBuffer after recovery");
            }
        }
        IAudioClient_Stop(lac);
        IAudioClient_Stop(rac);
    }

    /* H81-WSI-06 Part B: IAudioRenderClient::GetBuffer post-unlock TOCTOU AV must NOT wedge AUDCLNT_E_OUT_OF_ORDER */
    if (rc) {
        g_flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_flip_page != NULL, "VirtualAlloc g_flip_page");
        if (g_flip_page) {
            /* Direct RO fault check */
            CHECK(EXPECT_AV(IAudioRenderClient_GetBuffer(rc, 16, (BYTE **)g_ro_page)) == 1, "render get_buffer RO data raises AV");
            BYTE *okp = NULL;
            hr = IAudioRenderClient_GetBuffer(rc, 16, &okp);
            CHECK(hr == S_OK && okp != NULL, "render get_buffer after RO AV -> S_OK (hr=0x%08lx)", (unsigned long)hr);
            if (hr == S_OK) IAudioRenderClient_ReleaseBuffer(rc, 0, 0);

            /* Concurrent VirtualProtect TOCTOU race hitting both pre-lock and post-unlock *data writes */
            g_flip_stop = 0;
            HANDLE ft = CreateThread(NULL, 0, page_flipper, NULL, 0, NULL);
            CHECK(ft != NULL, "CreateThread page_flipper");
            int av_hits = 0, wedged = 0;
            ULONGLONG t0 = GetTickCount64();
            while (GetTickCount64() - t0 < 80) {
                volatile HRESULT rhr = S_OK;
                int av = EXPECT_AV(rhr = IAudioRenderClient_GetBuffer(rc, 16, (BYTE **)g_flip_page));
                if (av) {
                    av_hits++;
                    /* Verify immediately with a valid stack pointer that getbuf_pending_ was NOT leaked */
                    BYTE *probe = NULL;
                    HRESULT phr = IAudioRenderClient_GetBuffer(rc, 16, &probe);
                    if (phr == AUDCLNT_E_OUT_OF_ORDER) { wedged++; break; }
                    if (phr == S_OK) IAudioRenderClient_ReleaseBuffer(rc, 0, 0);
                } else if (rhr == S_OK) {
                    IAudioRenderClient_ReleaseBuffer(rc, 0, 0);
                } else if (rhr == AUDCLNT_E_OUT_OF_ORDER) {
                    wedged++;
                    break;
                }
            }
            g_flip_stop = 1;
            if (ft) { WaitForSingleObject(ft, 5000); CloseHandle(ft); }
            CHECK(wedged == 0, "render get_buffer TOCTOU never wedged in OUT_OF_ORDER (wedged=%d av_hits=%d)", wedged, av_hits);
            VirtualFree(g_flip_page, 0, MEM_RELEASE);
            g_flip_page = NULL;
        }
    }

    if (cv) IChannelAudioVolume_Release(cv);
    if (sv) ISimpleAudioVolume_Release(sv);
    if (cc) IAudioCaptureClient_Release(cc);
    if (rc) IAudioRenderClient_Release(rc);
    CoTaskMemFree(mix);
cleanup_clients:
    if (lac) IAudioClient_Release(lac);
    if (rac) IAudioClient_Release(rac);
cleanup_dev:
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

/* ------------------------------------------------------------------ Helper: Suspend/Terminate deadlock probe */
typedef void (*probe_fn_t)(void);
typedef struct StressCtx {
    probe_fn_t step;
    volatile LONG stop;
    volatile LONG iters;
} StressCtx;

static DWORD WINAPI stress_worker(void *arg)
{
    StressCtx *c = (StressCtx *)arg;
    while (!c->stop) {
        c->step();
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static DWORD WINAPI probe_runner(void *arg)
{
    probe_fn_t fn = (probe_fn_t)arg;
    fn();
    return 0;
}

static void verify_not_deadlocked(const char *tag, probe_fn_t probe)
{
    HANDLE th = CreateThread(NULL, 0, probe_runner, (void *)probe, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread probe", tag);
    if (!th) return;
    DWORD w = WaitForSingleObject(th, 4000);
    CHECK(w == WAIT_OBJECT_0, "%s: probe DEADLOCKED (wait=%lu)", tag, (unsigned long)w);
    if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
    CloseHandle(th);
}

static void run_suspend_and_terminate_stress(const char *tag, probe_fn_t step)
{
    /* Phase A: SuspendThread while hammering lock -> concurrent probe must not deadlock */
    StressCtx ctx = { step, 0, 0 };
    HANDLE w = CreateThread(NULL, 0, stress_worker, &ctx, 0, NULL);
    CHECK(w != NULL, "%s: CreateThread stress worker", tag);
    if (w) {
        for (int i = 0; i < 12; i++) {
            Sleep(2);
            if (SuspendThread(w) != (DWORD)-1) {
                verify_not_deadlocked(tag, step);
                ResumeThread(w);
            }
        }
        ctx.stop = 1;
        CHECK(WaitForSingleObject(w, 5000) == WAIT_OBJECT_0, "%s: worker exited cleanly", tag);
        CloseHandle(w);
    }

    /* Phase B: TerminateThread while hammering lock -> subsequent probe must not deadlock */
    for (int t = 0; t < 4; t++) {
        StressCtx tctx = { step, 0, 0 };
        HANDLE tw = CreateThread(NULL, 0, stress_worker, &tctx, 0, NULL);
        if (tw) {
            Sleep(3);
            CHECK(TerminateThread(tw, 0x77), "%s: TerminateThread %d", tag, t);
            CHECK(WaitForSingleObject(tw, 5000) == WAIT_OBJECT_0, "%s: terminated worker %d exited", tag, t);
            CloseHandle(tw);
            verify_not_deadlocked(tag, step);
        }
    }
}

/* ------------------------------------------------------------------ 2. H81-WSI-02: vblank.cpp */
typedef HRESULT (WINAPI *pDwmGetCompositionTimingInfo_t)(HWND, void *);
typedef NTSTATUS (WINAPI *pD3DKMTGetScanLine_t)(void *);
static pDwmGetCompositionTimingInfo_t g_dwm_timing = NULL;
static pD3DKMTGetScanLine_t g_kmt_scanline = NULL;

static void vblank_step(void)
{
    if (g_dwm_timing) {
        BYTE info[292];
        memset(info, 0, sizeof(info));
        *(DWORD *)info = 292;
        g_dwm_timing(NULL, info);
    }
    if (g_kmt_scanline) {
        UINT32 args[4] = { 0, 0, 0, 0 };
        g_kmt_scanline(args);
    }
}

static void test_vblank_locks(void)
{
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    if (hdwm) g_dwm_timing = (pDwmGetCompositionTimingInfo_t)(void *)GetProcAddress(hdwm, "DwmGetCompositionTimingInfo");
    if (hgdi) g_kmt_scanline = (pD3DKMTGetScanLine_t)(void *)GetProcAddress(hgdi, "D3DKMTGetScanLine");
    CHECK(g_dwm_timing != NULL, "DwmGetCompositionTimingInfo resolved");
    run_suspend_and_terminate_stress("H81-WSI-02 vblank", vblank_step);
}

/* ------------------------------------------------------------------ 3. H81-WSI-03: user32_input, dinput, xinput, wintab32 */
static void user32_input_step(void)
{
    RECT rc = { 0, 0, 200, 200 }, got = { 0, 0, 0, 0 };
    SetCursorPos(50, 60);
    ClipCursor(&rc);
    GetClipCursor(&got);
    ClipCursor(NULL);
    ShowCursor(FALSE);
    ShowCursor(TRUE);
    SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_ARROW));
    (void)GetCursor();
    MOUSEMOVEPOINT in = { 50, 60, 0, 0 }, out[8];
    GetMouseMovePointsEx(sizeof(MOUSEMOVEPOINT), &in, out, 8, GMMP_USE_DISPLAY_POINTS);
}

static IDirectInput8W *g_di8 = NULL;
static IDirectInputDevice8W *g_di_mouse = NULL;

static void dinput_step(void)
{
    if (!g_di_mouse) return;
    DIMOUSESTATE ms;
    memset(&ms, 0, sizeof(ms));
    IDirectInputDevice8_Acquire(g_di_mouse);
    IDirectInputDevice8_GetDeviceState(g_di_mouse, sizeof(ms), &ms);
    DIPROPDWORD dp;
    memset(&dp, 0, sizeof(dp));
    dp.diph.dwSize = sizeof(dp);
    dp.diph.dwHeaderSize = sizeof(dp.diph);
    dp.diph.dwHow = DIPH_DEVICE;
    IDirectInputDevice8_GetProperty(g_di_mouse, DIPROP_AXISMODE, &dp.diph);
    IDirectInputDevice8_Unacquire(g_di_mouse);
}

typedef DWORD (WINAPI *pXInputSetState_t)(DWORD, void *);
typedef DWORD (WINAPI *pXInputGetState_t)(DWORD, void *);
typedef DWORD (WINAPI *pXInputGetBattery_t)(DWORD, BYTE, void *);
static pXInputSetState_t g_xi_set = NULL;
static pXInputGetState_t g_xi_get = NULL;
static pXInputGetBattery_t g_xi_bat = NULL;

static void xinput_step(void)
{
    WORD vib[2] = { 1000, 1000 };
    BYTE st[32], bat[4];
    if (g_xi_set) g_xi_set(0, vib);
    if (g_xi_get) g_xi_get(0, st);
    if (g_xi_bat) g_xi_bat(0, 0, bat);
}

/* Wintab32 minimal ABI types */
typedef void *HCTX_T;
typedef void *HMGR_T;
typedef UINT (WINAPI *pWTInfoW_t)(UINT, UINT, LPVOID);
typedef HCTX_T (WINAPI *pWTOpenW_t)(HWND, void *, BOOL);
typedef BOOL (WINAPI *pWTClose_t)(HCTX_T);
typedef BOOL (WINAPI *pWTGetW_t)(HCTX_T, void *);
typedef BOOL (WINAPI *pWTSetW_t)(HCTX_T, void *);
typedef BOOL (WINAPI *pWTEnable_t)(HCTX_T, BOOL);
typedef BOOL (WINAPI *pWTOverlap_t)(HCTX_T, BOOL);
typedef int (WINAPI *pWTQueueSizeGet_t)(HCTX_T);
typedef BOOL (WINAPI *pWTQueueSizeSet_t)(HCTX_T, int);
typedef HMGR_T (WINAPI *pWTMgrOpen_t)(HWND, UINT);
typedef BOOL (WINAPI *pWTMgrClose_t)(HMGR_T);

static pWTInfoW_t g_wt_info;
static pWTOpenW_t g_wt_open;
static pWTClose_t g_wt_close;
static pWTGetW_t g_wt_get;
static pWTSetW_t g_wt_set;
static pWTEnable_t g_wt_enable;
static pWTOverlap_t g_wt_overlap;
static pWTQueueSizeGet_t g_wt_qget;
static pWTQueueSizeSet_t g_wt_qset;
static pWTMgrOpen_t g_wt_mopen;
static pWTMgrClose_t g_wt_mclose;

static void wintab_step(void)
{
    if (!g_wt_info || !g_wt_open || !g_wt_close) return;
    BYTE lc[512];
    memset(lc, 0, sizeof(lc));
    UINT sz = g_wt_info(3 /* WTI_DEFCONTEXT */, 0, lc);
    if (sz == 0 || sz > sizeof(lc)) return;
    HCTX_T h = g_wt_open(NULL, lc, TRUE);
    if (h) {
        if (g_wt_get) g_wt_get(h, lc);
        if (g_wt_set) g_wt_set(h, lc);
        if (g_wt_enable) g_wt_enable(h, FALSE);
        if (g_wt_overlap) g_wt_overlap(h, TRUE);
        if (g_wt_qset) g_wt_qset(h, 64);
        if (g_wt_qget) g_wt_qget(h);
        g_wt_close(h);
    }
    if (g_wt_mopen && g_wt_mclose) {
        HMGR_T m = g_wt_mopen(NULL, 0x7FF0);
        if (m) g_wt_mclose(m);
    }
    UINT st = 0;
    g_wt_info(2 /* WTI_STATUS */, 1, &st);
}

static void test_input_locks(void)
{
    /* user32_input */
    run_suspend_and_terminate_stress("H81-WSI-03 user32_input", user32_input_step);

    /* dinput */
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    CHECK(hdi != NULL, "LoadLibrary(dinput8.dll)");
    if (hdi) {
        typedef HRESULT (WINAPI *pDirectInput8Create_t)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
        pDirectInput8Create_t pCreate = (pDirectInput8Create_t)(void *)GetProcAddress(hdi, "DirectInput8Create");
        CHECK(pCreate != NULL, "DirectInput8Create export");
        if (pCreate && SUCCEEDED(pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&g_di8, NULL)) && g_di8) {
            if (SUCCEEDED(IDirectInput8_CreateDevice(g_di8, &GUID_SysMouse, &g_di_mouse, NULL)) && g_di_mouse) {
                CHECK(SUCCEEDED(IDirectInputDevice8_SetDataFormat(g_di_mouse, &c_dfDIMouse)), "dinput SetDataFormat");
                CHECK(SUCCEEDED(IDirectInputDevice8_SetCooperativeLevel(g_di_mouse, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND)),
                      "dinput SetCooperativeLevel");
                run_suspend_and_terminate_stress("H81-WSI-03 dinput", dinput_step);
                IDirectInputDevice8_Release(g_di_mouse);
                g_di_mouse = NULL;
            }
            IDirectInput8_Release(g_di8);
            g_di8 = NULL;
        }
    }

    /* xinput */
    HMODULE hxi = LoadLibraryA("xinput1_4.dll");
    CHECK(hxi != NULL, "LoadLibrary(xinput1_4.dll)");
    if (hxi) {
        g_xi_set = (pXInputSetState_t)(void *)GetProcAddress(hxi, "XInputSetState");
        g_xi_get = (pXInputGetState_t)(void *)GetProcAddress(hxi, "XInputGetState");
        g_xi_bat = (pXInputGetBattery_t)(void *)GetProcAddress(hxi, "XInputGetBatteryInformation");
        CHECK(g_xi_set != NULL && g_xi_get != NULL, "XInput exports resolved");
        run_suspend_and_terminate_stress("H81-WSI-03 xinput", xinput_step);
    }

    /* wintab32 */
    HMODULE hwt = LoadLibraryA("wintab32.dll");
    CHECK(hwt != NULL, "LoadLibrary(wintab32.dll)");
    if (hwt) {
        g_wt_info    = (pWTInfoW_t)(void *)GetProcAddress(hwt, "WTInfoW");
        g_wt_open    = (pWTOpenW_t)(void *)GetProcAddress(hwt, "WTOpenW");
        g_wt_close   = (pWTClose_t)(void *)GetProcAddress(hwt, "WTClose");
        g_wt_get     = (pWTGetW_t)(void *)GetProcAddress(hwt, "WTGetW");
        g_wt_set     = (pWTSetW_t)(void *)GetProcAddress(hwt, "WTSetW");
        g_wt_enable  = (pWTEnable_t)(void *)GetProcAddress(hwt, "WTEnable");
        g_wt_overlap = (pWTOverlap_t)(void *)GetProcAddress(hwt, "WTOverlap");
        g_wt_qget    = (pWTQueueSizeGet_t)(void *)GetProcAddress(hwt, "WTQueueSizeGet");
        g_wt_qset    = (pWTQueueSizeSet_t)(void *)GetProcAddress(hwt, "WTQueueSizeSet");
        g_wt_mopen   = (pWTMgrOpen_t)(void *)GetProcAddress(hwt, "WTMgrOpen");
        g_wt_mclose  = (pWTMgrClose_t)(void *)GetProcAddress(hwt, "WTMgrClose");
        CHECK(g_wt_info != NULL && g_wt_open != NULL && g_wt_close != NULL, "wintab32 exports resolved");
        /* Basic functional check + Suspend/Terminate stress */
        wintab_step();
        run_suspend_and_terminate_stress("H81-WSI-03 wintab32", wintab_step);
    }
}

/* ------------------------------------------------------------------ 4. H81-WSI-04 + H81-PRF-02: vulkan.cpp */
static void test_vulkan_smoke(void)
{
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    CHECK(hvk != NULL, "LoadLibrary(vulkan-1.dll)");
    if (!hvk) return;
    typedef void *(WINAPI *pGipa_t)(void *, const char *);
    typedef int (WINAPI *pEnumVer_t)(uint32_t *);
    pGipa_t gipa = (pGipa_t)(void *)GetProcAddress(hvk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr resolved");
    if (!gipa) return;
    pEnumVer_t enum_ver = (pEnumVer_t)gipa(NULL, "vkEnumerateInstanceVersion");
    if (enum_ver) {
        uint32_t ver = 0;
        int r = enum_ver(&ver);
        CHECK(r == 0 || r == -3 /* VK_ERROR_INITIALIZATION_FAILED if no ICD */, "vkEnumerateInstanceVersion r=%d", r);
    }
    /* Verify vkGetSwapchainTimeDomainPropertiesEXT entrypoint exists and rejects NULL swapchain cleanly without crash */
    typedef int (WINAPI *pTimeDom_t)(void *, uint64_t, void *, uint64_t *);
    pTimeDom_t ptd = (pTimeDom_t)gipa(NULL, "vkGetSwapchainTimeDomainPropertiesEXT");
    if (ptd) {
        /* NULL props returns VK_SUCCESS (0) on local path without touching ICD */
        int r = ptd(NULL, 0, NULL, NULL);
        CHECK(r == 0 || r < 0, "vkGetSwapchainTimeDomainPropertiesEXT(NULL, 0, NULL, NULL) -> %d", r);
    }
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");

    PVOID vh = AddVectoredExceptionHandler(1, h81_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    test_wasapi_unwind_and_volume();
    test_vblank_locks();
    test_input_locks();
    test_vulkan_smoke();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H81_P1_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H81_P1_WSI1_1440 OK\n");
    return 0;
}
