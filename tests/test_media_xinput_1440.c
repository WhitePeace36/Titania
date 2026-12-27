/* Regression tests for Wave 1440 P3 gaming media/controller bugs:
 *  - MV-YV12: ProcessOutput use_2d_dst double-swapped YV12 U/V planes
 *  - XIN-1:   tt_joy_state/gamepad/rumble/ff_call/battery ignored Pad::hidden
 *  - EXIT-SIB-1: mfengine/mfplay/mfsession/mfwriter/wmvcore used
 *             tt_process_in_exit_process() instead of tt_process_only_exiter()
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <wmsdkidl.h>
#include <xinput.h>
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <setupapi.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* =========================================================================
 * Part 1: MV-YV12 (VideoProcessorMFT ProcessOutput YV12 2D vs 1D planes)
 * ========================================================================= */
DEFINE_GUID(T_CLSID_VideoProcessorMFT, 0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);
DEFINE_GUID(T_MFVideoFormat_IYUV,      0x56555949, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

static HRESULT set_vid_type(IMFTransform *vp, BOOL is_out, const GUID *sub, UINT32 w, UINT32 h)
{
    IMFMediaType *mt = NULL;
    HRESULT hr = MFCreateMediaType(&mt);
    if (FAILED(hr)) return hr;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    hr = is_out ? IMFTransform_SetOutputType(vp, 0, mt, 0) : IMFTransform_SetInputType(vp, 0, mt, 0);
    IMFMediaType_Release(mt);
    return hr;
}

static HRESULT run_vp_rgb_to_420(IMFTransform *vp, UINT32 w, UINT32 h,
                                 BYTE r, BYTE g, BYTE b, DWORD fourcc, BOOL use_2d,
                                 BYTE *out_y, BYTE *out_p1, BYTE *out_p2)
{
    IMFSample *in_s = NULL, *out_s = NULL;
    IMFMediaBuffer *in_b = NULL, *out_b = NULL;
    HRESULT hr = MFCreateSample(&in_s);
    if (FAILED(hr)) return hr;
    hr = MFCreateMemoryBuffer(w * h * 4, &in_b);
    if (FAILED(hr)) { IMFSample_Release(in_s); return hr; }
    BYTE *p = NULL;
    hr = IMFMediaBuffer_Lock(in_b, &p, NULL, NULL);
    if (SUCCEEDED(hr)) {
        for (UINT32 i = 0; i < w * h; i++) {
            p[i * 4 + 0] = b;
            p[i * 4 + 1] = g;
            p[i * 4 + 2] = r;
            p[i * 4 + 3] = 255;
        }
        IMFMediaBuffer_Unlock(in_b);
        IMFMediaBuffer_SetCurrentLength(in_b, w * h * 4);
    }
    IMFSample_AddBuffer(in_s, in_b);
    IMFSample_SetSampleTime(in_s, 0);
    IMFSample_SetSampleDuration(in_s, 333333);
    hr = IMFTransform_ProcessInput(vp, 0, in_s, 0);
    IMFMediaBuffer_Release(in_b);
    IMFSample_Release(in_s);
    if (FAILED(hr)) return hr;

    hr = MFCreateSample(&out_s);
    if (FAILED(hr)) return hr;
    if (use_2d) {
        hr = MFCreate2DMediaBuffer(w, h, fourcc, FALSE, &out_b);
    } else {
        hr = MFCreateMemoryBuffer(w * h * 3 / 2, &out_b);
    }
    if (FAILED(hr)) { IMFSample_Release(out_s); return hr; }
    IMFSample_AddBuffer(out_s, out_b);

    MFT_OUTPUT_DATA_BUFFER odb = { 0, out_s, 0, NULL };
    DWORD status = 0;
    hr = IMFTransform_ProcessOutput(vp, 0, 1, &odb, &status);
    if (SUCCEEDED(hr)) {
        if (use_2d) {
            IMF2DBuffer *b2 = NULL;
            hr = IMFMediaBuffer_QueryInterface(out_b, &IID_IMF2DBuffer, (void **)&b2);
            if (SUCCEEDED(hr)) {
                BYTE *scan0 = NULL;
                LONG pitch = 0;
                hr = IMF2DBuffer_Lock2D(b2, &scan0, &pitch);
                if (SUCCEEDED(hr) && scan0 && pitch > 0) {
                    LONG cpitch = pitch / 2;
                    UINT32 ch = (h + 1) / 2;
                    *out_y  = scan0[0];
                    *out_p1 = scan0[(size_t)h * (size_t)pitch];
                    *out_p2 = scan0[(size_t)h * (size_t)pitch + (size_t)ch * (size_t)cpitch];
                    IMF2DBuffer_Unlock2D(b2);
                }
                IMF2DBuffer_Release(b2);
            }
        } else {
            BYTE *dp = NULL;
            DWORD len = 0;
            hr = IMFMediaBuffer_Lock(out_b, &dp, NULL, &len);
            if (SUCCEEDED(hr) && dp && len >= w * h * 3 / 2) {
                UINT32 ysz = w * h;
                UINT32 csz = (w / 2) * (h / 2);
                *out_y  = dp[0];
                *out_p1 = dp[ysz];
                *out_p2 = dp[ysz + csz];
                IMFMediaBuffer_Unlock(out_b);
            }
        }
    }
    IMFMediaBuffer_Release(out_b);
    IMFSample_Release(out_s);
    return hr;
}

static int test_mv_yv12(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%08lx", (unsigned long)hr);

    IMFTransform *vp = NULL;
    hr = CoCreateInstance(&T_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    CHECK(SUCCEEDED(hr) && vp, "CoCreateInstance VideoProcessorMFT hr=0x%08lx", (unsigned long)hr);
    if (!vp) return 1;

    const UINT32 W = 8, H = 4;
    CHECK(SUCCEEDED(set_vid_type(vp, FALSE, &MFVideoFormat_RGB32, W, H)), "set input RGB32");
    CHECK(SUCCEEDED(set_vid_type(vp, TRUE, &MFVideoFormat_YV12, W, H)), "set output YV12");

    BYTE y1 = 0, p1_1 = 0, p2_1 = 0;
    hr = run_vp_rgb_to_420(vp, W, H, 255, 0, 0, MAKEFOURCC('Y','V','1','2'), FALSE, &y1, &p1_1, &p2_1);
    CHECK(SUCCEEDED(hr), "YV12 1D red hr=0x%08lx", (unsigned long)hr);
    /* Pure red: Y~63..82, V~240 (>=200), U~90 (<=120); YV12 order is [Y][V][U] */
    CHECK(y1 >= 50 && y1 <= 110 && p1_1 >= 200 && p2_1 <= 120,
          "YV12 1D red: Y=%u P1(V)=%u P2(U)=%u", y1, p1_1, p2_1);

    BYTE y2 = 0, p1_2 = 0, p2_2 = 0;
    hr = run_vp_rgb_to_420(vp, W, H, 255, 0, 0, MAKEFOURCC('Y','V','1','2'), TRUE, &y2, &p1_2, &p2_2);
    CHECK(SUCCEEDED(hr), "YV12 2D red hr=0x%08lx", (unsigned long)hr);
    CHECK(y2 >= 50 && y2 <= 110 && p1_2 >= 200 && p2_2 <= 120,
          "YV12 2D red (MV-YV12): Y=%u P1(V)=%u P2(U)=%u", y2, p1_2, p2_2);
    CHECK(p1_2 == p1_1 && p2_2 == p2_1,
          "YV12 2D vs 1D parity: 2D=(%u,%u) 1D=(%u,%u)", p1_2, p2_2, p1_1, p2_1);

    /* Pure blue on YV12 2D: V<=130, U>=200 */
    BYTE yb = 0, p1_b = 0, p2_b = 0;
    hr = run_vp_rgb_to_420(vp, W, H, 0, 0, 255, MAKEFOURCC('Y','V','1','2'), TRUE, &yb, &p1_b, &p2_b);
    CHECK(SUCCEEDED(hr), "YV12 2D blue hr=0x%08lx", (unsigned long)hr);
    CHECK(p1_b <= 130 && p2_b >= 200, "YV12 2D blue: Y=%u P1(V)=%u P2(U)=%u", yb, p1_b, p2_b);

    /* IYUV/I420 2D red must remain [Y][U][V]: P1(U)<=120, P2(V)>=200 */
    CHECK(SUCCEEDED(set_vid_type(vp, TRUE, &T_MFVideoFormat_IYUV, W, H)), "set output IYUV");
    BYTE yi = 0, p1_i = 0, p2_i = 0;
    hr = run_vp_rgb_to_420(vp, W, H, 255, 0, 0, MAKEFOURCC('I','Y','U','V'), TRUE, &yi, &p1_i, &p2_i);
    CHECK(SUCCEEDED(hr), "IYUV 2D red hr=0x%08lx", (unsigned long)hr);
    CHECK(p1_i <= 120 && p2_i >= 200, "IYUV 2D red: Y=%u P1(U)=%u P2(V)=%u", yi, p1_i, p2_i);

    IMFTransform_Release(vp);
    MFShutdown();
    CoUninitialize();
    if (!fails) printf("TEST_MEDIA_XINPUT_1440 MV OK\n");
    return fails ? 1 : 0;
}

/* =========================================================================
 * Part 2: XIN-1 (hidden pad rejected by joy_state/gamepad/rumble/ff/battery)
 * ========================================================================= */
DEFINE_GUID(T_XUSB_GUID, 0xEC87F1E3, 0xC13B, 0x4100, 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB);
#define T_IOCTL_XUSB_GET_STATE               0x8000E00C
#define T_IOCTL_XUSB_SET_STATE               0x8000A010
#define T_IOCTL_XUSB_GET_BATTERY_INFORMATION 0x8000E018
#define T_IOCTL_XUSB_WAIT_SYSTEM_EVENT       0x8000E388

static DWORD WINAPI xusb_wait_ev_thread(void *p)
{
    BYTE in[4] = { 0x03, 0x01, 0, 1 }, out[24] = {};
    DWORD n = 0;
    if (DeviceIoControl((HANDLE)p, T_IOCTL_XUSB_WAIT_SYSTEM_EVENT, in, 4, out, 24, &n, NULL)) return 0;
    return GetLastError();
}

static size_t read_ff_log_size(const char *pad_dir)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s/input/event0.ff", pad_dir);
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD sz = GetFileSize(h, NULL);
    CloseHandle(h);
    return sz == INVALID_FILE_SIZE ? 0 : (size_t)sz;
}

static HANDLE open_first_xusb(void)
{
    HDEVINFO set = SetupDiGetClassDevsW(&T_XUSB_GUID, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    HANDLE h = INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    if (SetupDiEnumDeviceInterfaces(set, NULL, &T_XUSB_GUID, 0, &ifd)) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_W d; char b[1024]; } u;
        u.d.cbSize = sizeof u.d;
        if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, &u.d, sizeof u, NULL, NULL)) {
            h = CreateFileW(u.d.DevicePath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        }
    }
    SetupDiDestroyDeviceInfoList(set);
    return h;
}

struct di_pick { GUID inst; BOOL found; };
static BOOL CALLBACK di_enum_cb(LPCDIDEVICEINSTANCEA inst, LPVOID ref)
{
    struct di_pick *p = (struct di_pick *)ref;
    p->inst = inst->guidInstance;
    p->found = TRUE;
    return DIENUM_STOP;
}

static int test_xin_hidden(const char *pad_dir)
{
    HMODULE hxi = LoadLibraryA("xinput1_4.dll");
    CHECK(hxi != NULL, "load xinput1_4.dll");
    DWORD (WINAPI *pGetState)(DWORD, XINPUT_STATE *) = hxi ? (void *)GetProcAddress(hxi, "XInputGetState") : NULL;
    CHECK(pGetState != NULL, "XInputGetState");
    if (!pGetState) return 1;

    /* Wait for synthetic Xbox 360 pad (045e:028e) with BTN_SOUTH held to appear */
    XINPUT_STATE xs = {};
    BOOL up = FALSE;
    for (int i = 0; i < 200; i++) {
        if (pGetState(0, &xs) == 0 && (xs.Gamepad.wButtons & XINPUT_GAMEPAD_A)) { up = TRUE; break; }
        Sleep(10);
    }
    CHECK(up, "synthetic pad arrived with BTN_SOUTH (wButtons=0x%04x)", xs.Gamepad.wButtons);
    if (!up) return 1;

    /* Open XUSB handle while pad is visible */
    HANDLE hx = open_first_xusb();
    CHECK(hx != INVALID_HANDLE_VALUE, "open XUSB handle (gle=%lu)", GetLastError());
    if (hx == INVALID_HANDLE_VALUE) return 1;

    /* Open DirectInput8 device + FF effect while pad is visible */
    HWND hwnd = CreateWindowA("STATIC", "xin1440", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    HRESULT (WINAPI *pDI8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN) =
        hdi ? (void *)GetProcAddress(hdi, "DirectInput8Create") : NULL;
    IDirectInput8A *di = NULL;
    IDirectInputDevice8A *dev = NULL;
    IDirectInputEffect *eff = NULL;
    if (pDI8Create && SUCCEEDED(pDI8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL))) {
        struct di_pick pk = {};
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, di_enum_cb, &pk, DIEDFL_ATTACHEDONLY);
        CHECK(pk.found, "DirectInput EnumDevices found synthetic pad");
        if (pk.found && SUCCEEDED(IDirectInput8_CreateDevice(di, &pk.inst, &dev, NULL))) {
            IDirectInputDevice8_SetDataFormat(dev, &c_dfDIJoystick2);
            IDirectInputDevice8_SetCooperativeLevel(dev, hwnd, DISCL_BACKGROUND | DISCL_EXCLUSIVE);
            IDirectInputDevice8_Acquire(dev);
            DWORD axes[1] = { DIJOFS_X };
            LONG dirs[1] = { 0 };
            DICONSTANTFORCE cf = { 5000 };
            DIEFFECT ef = {};
            ef.dwSize = sizeof ef;
            ef.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
            ef.dwDuration = 1000000;
            ef.dwGain = DI_FFNOMINALMAX;
            ef.dwTriggerButton = DIEB_NOTRIGGER;
            ef.cAxes = 1;
            ef.rgdwAxes = axes;
            ef.rglDirection = dirs;
            ef.cbTypeSpecificParams = sizeof cf;
            ef.lpvTypeSpecificParams = &cf;
            HRESULT ehr = IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, &ef, &eff, NULL);
            CHECK(SUCCEEDED(ehr) && eff, "DirectInput CreateEffect hr=0x%08lx", (unsigned long)ehr);
        }
    }

    /* Verify all 4 paths work BEFORE hiding */
    BYTE get_in[3] = { 0x01, 0x01, 0 }, state_out[29] = {};
    BYTE set_in[5] = { 0, 0, 0x80, 0x40, 2 };
    BYTE bat_in[4] = { 0x02, 0x01, 0, 0 }, bat_out[4] = {};
    DWORD nr = 0;
    CHECK(DeviceIoControl(hx, T_IOCTL_XUSB_GET_STATE, get_in, 3, state_out, 29, &nr, NULL) && nr == 29 &&
          (*(WORD *)(state_out + 11) & XINPUT_GAMEPAD_A),
          "visible XUSB GET_STATE failed (gle=%lu)", GetLastError());
    CHECK(DeviceIoControl(hx, T_IOCTL_XUSB_SET_STATE, set_in, 5, NULL, 0, &nr, NULL),
          "visible XUSB SET_STATE failed (gle=%lu)", GetLastError());
    CHECK(DeviceIoControl(hx, T_IOCTL_XUSB_GET_BATTERY_INFORMATION, bat_in, 4, bat_out, 4, &nr, NULL) && nr == 4,
          "visible XUSB GET_BATTERY failed (gle=%lu)", GetLastError());
    if (eff) CHECK(SUCCEEDED(IDirectInputEffect_Start(eff, 1, 0)), "visible DI Effect Start");
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    CHECK(joyGetPosEx(0, &ji) == JOYERR_NOERROR && (ji.dwButtons & 1), "visible joyGetPosEx");

    /* Start a synchronous XUSB WAIT_SYSTEM_EVENT while pad is visible (parks in wait_sync -> tt_joy_gamepad) */
    HANDLE hwait = CreateThread(NULL, 0, xusb_wait_ev_thread, hx, 0, NULL);
    CHECK(hwait != NULL, "spawn xusb_wait_ev_thread");
    Sleep(30);

    /* Hide pad via Steam Input filter env var: verify immediate env-stale refresh on XUSB GET_STATE! */
    CHECK(SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x045e/0x028e"), "set ignore env");
    SetLastError(0);
    BOOL ok_imm = DeviceIoControl(hx, T_IOCTL_XUSB_GET_STATE, get_in, 3, state_out, 29, &nr, NULL);
    DWORD gle_imm = GetLastError();
    CHECK(!ok_imm && gle_imm == ERROR_DEVICE_NOT_CONNECTED,
          "hidden XUSB GET_STATE (immediate) should fail 1167, got ok=%d gle=%lu", (int)ok_imm, gle_imm);

    /* Ensure Pad::hidden is definitely set via XInputGetState too */
    CHECK(pGetState(0, &xs) == ERROR_DEVICE_NOT_CONNECTED, "hidden XInputGetState");

    /* The parked WAIT_SYSTEM_EVENT thread MUST wake and exit with ERROR_DEVICE_NOT_CONNECTED via tt_joy_gamepad! */
    if (hwait) {
        DWORD wr = WaitForSingleObject(hwait, 400);
        DWORD ec = 0;
        if (wr == WAIT_OBJECT_0) GetExitCodeThread(hwait, &ec);
        else CancelSynchronousIo(hwait);
        CHECK(wr == WAIT_OBJECT_0 && ec == ERROR_DEVICE_NOT_CONNECTED,
              "hidden XUSB WAIT_SYSTEM_EVENT (tt_joy_gamepad) wr=%lu ec=%lu", wr, ec);
        WaitForSingleObject(hwait, 500);
        CloseHandle(hwait);
    }

    /* Snapshot .ff log size AFTER hide stopped any prior rumble */
    Sleep(20);
    size_t ff_before = read_ff_log_size(pad_dir);

    /* Now verify ALL lookups by id reject the hidden pad! */
    SetLastError(0);
    CHECK(!DeviceIoControl(hx, T_IOCTL_XUSB_GET_STATE, get_in, 3, state_out, 29, &nr, NULL) &&
          GetLastError() == ERROR_DEVICE_NOT_CONNECTED,
          "hidden XUSB GET_STATE (tt_joy_gamepad) gle=%lu", GetLastError());

    SetLastError(0);
    CHECK(!DeviceIoControl(hx, T_IOCTL_XUSB_SET_STATE, set_in, 5, NULL, 0, &nr, NULL) &&
          GetLastError() == ERROR_DEVICE_NOT_CONNECTED,
          "hidden XUSB SET_STATE (tt_joy_rumble) gle=%lu", GetLastError());

    SetLastError(0);
    CHECK(!DeviceIoControl(hx, T_IOCTL_XUSB_GET_BATTERY_INFORMATION, bat_in, 4, bat_out, 4, &nr, NULL) &&
          GetLastError() == ERROR_DEVICE_NOT_CONNECTED,
          "hidden XUSB GET_BATTERY (tt_joy_xinput_battery) gle=%lu", GetLastError());

    if (eff) {
        HRESULT shr = IDirectInputEffect_Start(eff, 1, 0);
        CHECK(FAILED(shr), "hidden DI Effect Start (ff_call) must fail, got 0x%08lx", (unsigned long)shr);
    }
    if (dev) {
        IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_RESET);
    }
    CHECK(joyGetPosEx(0, &ji) == JOYERR_UNPLUGGED, "hidden joyGetPosEx (tt_joy_state)");

    size_t ff_after = read_ff_log_size(pad_dir);
    CHECK(ff_after == ff_before, "hidden pad must not receive FF/rumble writes (before=%zu after=%zu)", ff_before, ff_after);

    /* Unhide pad and confirm XUSB recovers cleanly */
    CHECK(SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL), "clear ignore env");
    CHECK(pGetState(0, &xs) == 0 && (xs.Gamepad.wButtons & XINPUT_GAMEPAD_A), "unhidden XInputGetState");
    CHECK(DeviceIoControl(hx, T_IOCTL_XUSB_GET_STATE, get_in, 3, state_out, 29, &nr, NULL) && nr == 29 &&
          (*(WORD *)(state_out + 11) & XINPUT_GAMEPAD_A),
          "unhidden XUSB GET_STATE failed (gle=%lu)", GetLastError());

    if (eff) IDirectInputEffect_Release(eff);
    if (dev) IDirectInputDevice8_Release(dev);
    if (di) IDirectInput8_Release(di);
    if (hwnd) DestroyWindow(hwnd);
    CloseHandle(hx);
    if (!fails) printf("TEST_MEDIA_XINPUT_1440 XIN OK\n");
    return fails ? 1 : 0;
}

/* =========================================================================
 * Part 3: EXIT-SIB-1 (concurrent ExitProcess before terminate_other_threads)
 * ========================================================================= */
static HANDLE g_ev_release, g_ev_go_shut;
static HANDLE g_ev_mfe_in, g_ev_clk_in, g_ev_wr_in, g_ev_wmv_in;
static HANDLE g_ev_mfe_done, g_ev_clk_done, g_ev_wr_done, g_ev_wmv_done;
static DWORD g_main_tid;

/* --- 3a: IMFMediaEngineNotify --- */
typedef struct { IMFMediaEngineNotify iface; LONG refs; LONG hit; } MfeNotify;
static HRESULT STDMETHODCALLTYPE mfe_qi(IMFMediaEngineNotify *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEngineNotify)) { *o = t; IMFMediaEngineNotify_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mfe_add(IMFMediaEngineNotify *t) { return (ULONG)InterlockedIncrement(&((MfeNotify *)t)->refs); }
static ULONG STDMETHODCALLTYPE mfe_rel(IMFMediaEngineNotify *t) { return (ULONG)InterlockedDecrement(&((MfeNotify *)t)->refs); }
static HRESULT STDMETHODCALLTYPE mfe_ev(IMFMediaEngineNotify *t, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)ev; (void)p1; (void)p2;
    MfeNotify *m = (MfeNotify *)t;
    if (InterlockedExchange(&m->hit, 1) == 0) {
        SetEvent(g_ev_mfe_in);
        WaitForSingleObject(g_ev_release, 3000);
    }
    return S_OK;
}
static IMFMediaEngineNotifyVtbl mfe_vtbl = { mfe_qi, mfe_add, mfe_rel, mfe_ev };

/* --- 3b: IMFPresentationTimeSource + IMFTimer callback (for mfsession PresentationClock::poll_proc) --- */
typedef struct { IMFPresentationTimeSource iface; LONG refs; LONG hit; } FakeTimeSrc;
static HRESULT STDMETHODCALLTYPE ts_qi(IMFPresentationTimeSource *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClock) || IsEqualIID(riid, &IID_IMFPresentationTimeSource)) {
        *o = t; IMFPresentationTimeSource_AddRef(t); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ts_add(IMFPresentationTimeSource *t) { return (ULONG)InterlockedIncrement(&((FakeTimeSrc *)t)->refs); }
static ULONG STDMETHODCALLTYPE ts_rel(IMFPresentationTimeSource *t) { return (ULONG)InterlockedDecrement(&((FakeTimeSrc *)t)->refs); }
static HRESULT STDMETHODCALLTYPE ts_chars(IMFPresentationTimeSource *t, DWORD *c) { (void)t; *c = MFCLOCK_CHARACTERISTICS_FLAG_FREQUENCY_10MHZ; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_corr(IMFPresentationTimeSource *t, DWORD r, LONGLONG *ct, MFTIME *st)
{
    (void)r;
    FakeTimeSrc *s = (FakeTimeSrc *)t;
    if (GetCurrentThreadId() != g_main_tid && InterlockedExchange(&s->hit, 1) == 0) {
        SetEvent(g_ev_clk_in);
        WaitForSingleObject(g_ev_release, 3000);
    }
    *ct = 10000; *st = 10000;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_key(IMFPresentationTimeSource *t, DWORD *k) { (void)t; *k = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_state(IMFPresentationTimeSource *t, DWORD r, MFCLOCK_STATE *st) { (void)t; (void)r; *st = MFCLOCK_STATE_RUNNING; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_props(IMFPresentationTimeSource *t, MFCLOCK_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); p->qwClockFrequency = 10000000; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_und(IMFPresentationTimeSource *t, IMFClock **u) { (void)t; *u = NULL; return E_NOTIMPL; }
static IMFPresentationTimeSourceVtbl ts_vtbl = { ts_qi, ts_add, ts_rel, ts_chars, ts_corr, ts_key, ts_state, ts_props, ts_und };

typedef struct { IMFAsyncCallback iface; LONG refs; } FakeTimerCb;
static HRESULT STDMETHODCALLTYPE tcb_qi(IMFAsyncCallback *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) { *o = t; IMFAsyncCallback_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tcb_add(IMFAsyncCallback *t) { return (ULONG)InterlockedIncrement(&((FakeTimerCb *)t)->refs); }
static ULONG STDMETHODCALLTYPE tcb_rel(IMFAsyncCallback *t) { return (ULONG)InterlockedDecrement(&((FakeTimerCb *)t)->refs); }
static HRESULT STDMETHODCALLTYPE tcb_gp(IMFAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_STANDARD; return S_OK; }
static HRESULT STDMETHODCALLTYPE tcb_inv(IMFAsyncCallback *t, IMFAsyncResult *r) { (void)t; (void)r; return S_OK; }
static IMFAsyncCallbackVtbl tcb_vtbl = { tcb_qi, tcb_add, tcb_rel, tcb_gp, tcb_inv };

/* --- 3c: Minimal IMFMediaSink + IMFStreamSink + IMFMediaTypeHandler + IMFSinkWriterCallback --- */
typedef struct { IMFMediaTypeHandler iface; LONG refs; IMFMediaType *mt; } FakeMth;
static HRESULT STDMETHODCALLTYPE mth_qi(IMFMediaTypeHandler *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaTypeHandler)) { *o = t; IMFMediaTypeHandler_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mth_add(IMFMediaTypeHandler *t) { return (ULONG)InterlockedIncrement(&((FakeMth *)t)->refs); }
static ULONG STDMETHODCALLTYPE mth_rel(IMFMediaTypeHandler *t) { return (ULONG)InterlockedDecrement(&((FakeMth *)t)->refs); }
static HRESULT STDMETHODCALLTYPE mth_sup(IMFMediaTypeHandler *t, IMFMediaType *m, IMFMediaType **o) { (void)t; (void)m; if (o) *o = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mth_cnt(IMFMediaTypeHandler *t, DWORD *c) { (void)t; *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mth_idx(IMFMediaTypeHandler *t, DWORD i, IMFMediaType **m)
{
    FakeMth *h = (FakeMth *)t;
    if (i != 0) return MF_E_NO_MORE_TYPES;
    *m = h->mt; IMFMediaType_AddRef(h->mt); return S_OK;
}
static HRESULT STDMETHODCALLTYPE mth_set(IMFMediaTypeHandler *t, IMFMediaType *m) { (void)t; (void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE mth_cur(IMFMediaTypeHandler *t, IMFMediaType **m)
{
    FakeMth *h = (FakeMth *)t;
    *m = h->mt; IMFMediaType_AddRef(h->mt); return S_OK;
}
static HRESULT STDMETHODCALLTYPE mth_maj(IMFMediaTypeHandler *t, GUID *g) { (void)t; *g = MFMediaType_Audio; return S_OK; }
static IMFMediaTypeHandlerVtbl mth_vtbl = { mth_qi, mth_add, mth_rel, mth_sup, mth_cnt, mth_idx, mth_set, mth_cur, mth_maj };

typedef struct { IMFStreamSink iface; LONG refs; IMFMediaSink *parent; FakeMth *mth; IMFMediaEventQueue *eq; } FakeStreamSink;
static HRESULT STDMETHODCALLTYPE ss_qi(IMFStreamSink *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) || IsEqualIID(riid, &IID_IMFStreamSink)) {
        *o = t; IMFStreamSink_AddRef(t); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ss_add(IMFStreamSink *t) { return (ULONG)InterlockedIncrement(&((FakeStreamSink *)t)->refs); }
static ULONG STDMETHODCALLTYPE ss_rel(IMFStreamSink *t) { return (ULONG)InterlockedDecrement(&((FakeStreamSink *)t)->refs); }
static HRESULT STDMETHODCALLTYPE ss_getev(IMFStreamSink *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((FakeStreamSink *)t)->eq, f, e); }
static HRESULT STDMETHODCALLTYPE ss_bgev(IMFStreamSink *t, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((FakeStreamSink *)t)->eq, cb, st); }
static HRESULT STDMETHODCALLTYPE ss_egev(IMFStreamSink *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((FakeStreamSink *)t)->eq, r, e); }
static HRESULT STDMETHODCALLTYPE ss_qev(IMFStreamSink *t, MediaEventType ty, REFGUID g, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((FakeStreamSink *)t)->eq, ty, g, hr, v); }
static HRESULT STDMETHODCALLTYPE ss_sink(IMFStreamSink *t, IMFMediaSink **s) { *s = ((FakeStreamSink *)t)->parent; IMFMediaSink_AddRef(*s); return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_id(IMFStreamSink *t, DWORD *id) { (void)t; *id = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_mth(IMFStreamSink *t, IMFMediaTypeHandler **h) { *h = &((FakeStreamSink *)t)->mth->iface; IMFMediaTypeHandler_AddRef(*h); return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_proc(IMFStreamSink *t, IMFSample *s) { (void)t; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_mark(IMFStreamSink *t, MFSTREAMSINK_MARKER_TYPE ty, const PROPVARIANT *mv, const PROPVARIANT *cv) { (void)t; (void)ty; (void)mv; (void)cv; return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_flush(IMFStreamSink *t) { (void)t; return S_OK; }
static IMFStreamSinkVtbl ss_vtbl = { ss_qi, ss_add, ss_rel, ss_getev, ss_bgev, ss_egev, ss_qev, ss_sink, ss_id, ss_mth, ss_proc, ss_mark, ss_flush };

typedef struct { IMFMediaSink iface; LONG refs; FakeStreamSink *ss; } FakeSink;
static HRESULT STDMETHODCALLTYPE ms_qi(IMFMediaSink *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaSink)) { *o = t; IMFMediaSink_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_add(IMFMediaSink *t) { return (ULONG)InterlockedIncrement(&((FakeSink *)t)->refs); }
static ULONG STDMETHODCALLTYPE ms_rel(IMFMediaSink *t) { return (ULONG)InterlockedDecrement(&((FakeSink *)t)->refs); }
static HRESULT STDMETHODCALLTYPE ms_chars(IMFMediaSink *t, DWORD *c) { (void)t; *c = MEDIASINK_FIXED_STREAMS; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_addss(IMFMediaSink *t, DWORD id, IMFMediaType *m, IMFStreamSink **o) { (void)t; (void)id; (void)m; (void)o; return MF_E_STREAMSINKS_FIXED; }
static HRESULT STDMETHODCALLTYPE ms_remss(IMFMediaSink *t, DWORD id) { (void)t; (void)id; return MF_E_STREAMSINKS_FIXED; }
static HRESULT STDMETHODCALLTYPE ms_cnt(IMFMediaSink *t, DWORD *c) { (void)t; *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_byidx(IMFMediaSink *t, DWORD i, IMFStreamSink **o)
{
    if (i != 0) return MF_E_INVALIDINDEX;
    *o = &((FakeSink *)t)->ss->iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_byid(IMFMediaSink *t, DWORD id, IMFStreamSink **o)
{
    if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
    *o = &((FakeSink *)t)->ss->iface; IMFStreamSink_AddRef(*o); return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_setclk(IMFMediaSink *t, IMFPresentationClock *c) { (void)t; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_getclk(IMFMediaSink *t, IMFPresentationClock **c) { (void)t; *c = NULL; return MF_E_NO_CLOCK; }
static HRESULT STDMETHODCALLTYPE ms_shut(IMFMediaSink *t) { (void)t; return S_OK; }
static IMFMediaSinkVtbl ms_vtbl = { ms_qi, ms_add, ms_rel, ms_chars, ms_addss, ms_remss, ms_cnt, ms_byidx, ms_byid, ms_setclk, ms_getclk, ms_shut };

typedef struct { IMFSinkWriterCallback iface; LONG refs; } FakeSwCb;
static HRESULT STDMETHODCALLTYPE swcb_qi(IMFSinkWriterCallback *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFSinkWriterCallback)) { *o = t; IMFSinkWriterCallback_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE swcb_add(IMFSinkWriterCallback *t) { return (ULONG)InterlockedIncrement(&((FakeSwCb *)t)->refs); }
static ULONG STDMETHODCALLTYPE swcb_rel(IMFSinkWriterCallback *t) { return (ULONG)InterlockedDecrement(&((FakeSwCb *)t)->refs); }
static HRESULT STDMETHODCALLTYPE swcb_fin(IMFSinkWriterCallback *t, HRESULT hr) { (void)t; (void)hr; return S_OK; }
static HRESULT STDMETHODCALLTYPE swcb_mark(IMFSinkWriterCallback *t, DWORD st, LPVOID ctx)
{
    (void)t; (void)st; (void)ctx;
    SetEvent(g_ev_wr_in);
    WaitForSingleObject(g_ev_release, 3000);
    return S_OK;
}
static IMFSinkWriterCallbackVtbl swcb_vtbl = { swcb_qi, swcb_add, swcb_rel, swcb_fin, swcb_mark };

/* --- 3d: IWMReaderCallback --- */
typedef struct { IWMReaderCallback iface; LONG refs; LONG hit; } FakeWmCb;
static HRESULT STDMETHODCALLTYPE wmcb_qi(IWMReaderCallback *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWMStatusCallback) || IsEqualIID(riid, &IID_IWMReaderCallback)) {
        *o = t; IWMReaderCallback_AddRef(t); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wmcb_add(IWMReaderCallback *t) { return (ULONG)InterlockedIncrement(&((FakeWmCb *)t)->refs); }
static ULONG STDMETHODCALLTYPE wmcb_rel(IWMReaderCallback *t) { return (ULONG)InterlockedDecrement(&((FakeWmCb *)t)->refs); }
static HRESULT STDMETHODCALLTYPE wmcb_st(IWMReaderCallback *t, WMT_STATUS st, HRESULT hr, WMT_ATTR_DATATYPE dt, BYTE *v, void *ctx)
{
    (void)hr; (void)dt; (void)v; (void)ctx;
    FakeWmCb *c = (FakeWmCb *)t;
    if (st == WMT_OPENED && InterlockedExchange(&c->hit, 1) == 0) {
        SetEvent(g_ev_wmv_in);
        WaitForSingleObject(g_ev_release, 3000);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE wmcb_smp(IWMReaderCallback *t, DWORD o, QWORD tm, QWORD dur, DWORD fl, INSSBuffer *b, void *ctx)
{
    (void)t; (void)o; (void)tm; (void)dur; (void)fl; (void)b; (void)ctx; return S_OK;
}
static IWMReaderCallbackVtbl wmcb_vtbl = { wmcb_qi, wmcb_add, wmcb_rel, wmcb_st, wmcb_smp };

/* --- 3e: Dummy IUnknown effect for IMFPMediaPlayer::InsertEffect / Shutdown --- */
typedef struct { IUnknown iface; LONG refs; } FakeUnk;
static HRESULT STDMETHODCALLTYPE fu_qi(IUnknown *t, REFIID riid, void **o)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *o = t; IUnknown_AddRef(t); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fu_add(IUnknown *t) { return (ULONG)InterlockedIncrement(&((FakeUnk *)t)->refs); }
static ULONG STDMETHODCALLTYPE fu_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((FakeUnk *)t)->refs); }
static IUnknownVtbl fu_vtbl = { fu_qi, fu_add, fu_rel };

static void write_tiny_wav(const WCHAR *path)
{
    BYTE wav[44 + 160];
    memset(wav, 0, sizeof wav);
    memcpy(wav + 0, "RIFF", 4);
    *(DWORD *)(wav + 4) = sizeof(wav) - 8;
    memcpy(wav + 8, "WAVEfmt ", 8);
    *(DWORD *)(wav + 16) = 16;
    *(WORD  *)(wav + 20) = 1;     /* PCM */
    *(WORD  *)(wav + 22) = 1;     /* mono */
    *(DWORD *)(wav + 24) = 8000;  /* 8 kHz */
    *(DWORD *)(wav + 28) = 16000; /* byte rate */
    *(WORD  *)(wav + 32) = 2;     /* block align */
    *(WORD  *)(wav + 34) = 16;    /* bits */
    memcpy(wav + 36, "data", 4);
    *(DWORD *)(wav + 40) = 160;
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, wav, sizeof wav, &w, NULL);
        CloseHandle(f);
    }
}

static DWORD WINAPI exiter_thread(void *p) { (void)p; ExitProcess(99); return 0; }
static DWORD WINAPI shut_mfe_thread(void *p) { WaitForSingleObject(g_ev_go_shut, 3000); IMFMediaEngine_Shutdown((IMFMediaEngine *)p); SetEvent(g_ev_mfe_done); return 0; }
static DWORD WINAPI shut_clk_thread(void *p) { WaitForSingleObject(g_ev_go_shut, 3000); IMFPresentationClock_Stop((IMFPresentationClock *)p); SetEvent(g_ev_clk_done); return 0; }
static DWORD WINAPI shut_wr_thread(void *p)  { WaitForSingleObject(g_ev_go_shut, 3000); IMFSinkWriter_Release((IMFSinkWriter *)p); SetEvent(g_ev_wr_done); return 0; }
static DWORD WINAPI shut_wmv_thread(void *p) { WaitForSingleObject(g_ev_go_shut, 3000); IWMReader_Close((IWMReader *)p); SetEvent(g_ev_wmv_done); return 0; }

static int run_exit_child(void)
{
    LONGLONG (WINAPI *hook)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(hook != NULL && hook(19, 0) >= 0, "TitaniaRegionTest hook available (need TITANIA_TEST_HOOKS=1)");
    if (!hook || hook(19, 0) < 0) return 2;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    g_main_tid    = GetCurrentThreadId();
    g_ev_release  = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_go_shut  = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_mfe_in   = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_clk_in   = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_wr_in    = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_wmv_in   = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_mfe_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_clk_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_wr_done  = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ev_wmv_done = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* 1. IMFMediaEngine */
    static MfeNotify mfe_cb = { { &mfe_vtbl }, 1, 0 };
    IMFMediaEngineClassFactory *mfe_fac = NULL;
    IMFMediaEngine *mfe = NULL;
    IMFAttributes *mfe_attr = NULL;
    MFCreateAttributes(&mfe_attr, 1);
    IMFAttributes_SetUnknown(mfe_attr, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&mfe_cb.iface);
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&mfe_fac);
    CHECK(SUCCEEDED(hr) && mfe_fac, "CoCreateInstance MFMediaEngineClassFactory hr=0x%08lx", (unsigned long)hr);
    if (mfe_fac) {
        hr = IMFMediaEngineClassFactory_CreateInstance(mfe_fac, 0, mfe_attr, &mfe);
        CHECK(SUCCEEDED(hr) && mfe, "MFMediaEngine CreateInstance hr=0x%08lx", (unsigned long)hr);
        if (mfe) IMFMediaEngine_SetVolume(mfe, 0.5);
    }

    /* 2. IMFPresentationClock (mfsession poll_proc — started lazily once a non-relative IMFTimer is armed) */
    static FakeTimeSrc tsrc = { { &ts_vtbl }, 1, 0 };
    static FakeTimerCb tcb = { { &tcb_vtbl }, 1 };
    IMFPresentationClock *clk = NULL;
    IMFTimer *clk_tmr = NULL;
    IUnknown *clk_tkey = NULL;
    hr = MFCreatePresentationClock(&clk);
    CHECK(SUCCEEDED(hr) && clk, "MFCreatePresentationClock hr=0x%08lx", (unsigned long)hr);
    if (clk) {
        IMFPresentationClock_SetTimeSource(clk, &tsrc.iface);
        IMFPresentationClock_Start(clk, 0);
        hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFTimer, (void **)&clk_tmr);
        CHECK(SUCCEEDED(hr) && clk_tmr, "IMFPresentationClock QI IMFTimer hr=0x%08lx", (unsigned long)hr);
        if (clk_tmr) {
            hr = IMFTimer_SetTimer(clk_tmr, 0, 100000000LL, &tcb.iface, NULL, &clk_tkey);
            CHECK(SUCCEEDED(hr), "IMFTimer SetTimer hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* 3. IMFSinkWriter (mfwriter worker) */
    IMFMediaType *amt = NULL;
    MFCreateMediaType(&amt);
    IMFMediaType_SetGUID(amt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(amt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 8000);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    static FakeMth mth = { { &mth_vtbl }, 1, NULL };
    mth.mt = amt;
    static FakeStreamSink fss = { { &ss_vtbl }, 1, NULL, &mth, NULL };
    MFCreateEventQueue(&fss.eq);
    static FakeSink fsink = { { &ms_vtbl }, 1, &fss };
    fss.parent = &fsink.iface;
    static FakeSwCb swcb = { { &swcb_vtbl }, 1 };
    IMFAttributes *wattr = NULL;
    MFCreateAttributes(&wattr, 1);
    IMFAttributes_SetUnknown(wattr, &MF_SINK_WRITER_ASYNC_CALLBACK, (IUnknown *)&swcb.iface);
    IMFSinkWriter *wr = NULL;
    hr = MFCreateSinkWriterFromMediaSink(&fsink.iface, wattr, &wr);
    CHECK(SUCCEEDED(hr) && wr, "MFCreateSinkWriterFromMediaSink hr=0x%08lx", (unsigned long)hr);
    if (wr) {
        hr = IMFSinkWriter_BeginWriting(wr);
        CHECK(SUCCEEDED(hr), "IMFSinkWriter BeginWriting hr=0x%08lx", (unsigned long)hr);
        hr = IMFSinkWriter_PlaceMarker(wr, 0, (void *)0x1234);
        CHECK(SUCCEEDED(hr), "IMFSinkWriter PlaceMarker hr=0x%08lx", (unsigned long)hr);
    }

    /* 4. IWMReader (wmvcore delivery thread) */
    WCHAR wav_path[MAX_PATH], tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(wav_path, MAX_PATH, L"%stt_exitsib_%lu.wav", tmp_dir, GetCurrentProcessId());
    write_tiny_wav(wav_path);
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    HRESULT (WINAPI *pWMCreateReader)(IUnknown *, DWORD, IWMReader **) =
        hwmv ? (void *)GetProcAddress(hwmv, "WMCreateReader") : NULL;
    static FakeWmCb wmcb = { { &wmcb_vtbl }, 1, 0 };
    IWMReader *wmr = NULL;
    CHECK(pWMCreateReader && SUCCEEDED(pWMCreateReader(NULL, 0, &wmr)) && wmr, "WMCreateReader");
    if (wmr) {
        hr = IWMReader_Open(wmr, wav_path, &wmcb.iface, NULL);
        CHECK(SUCCEEDED(hr), "IWMReader Open hr=0x%08lx", (unsigned long)hr);
    }

    /* 5. IMFPMediaPlayer (mfplay teardown_session on Shutdown) */
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    HRESULT (WINAPI *pMFPCreate)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **) =
        hmfp ? (void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer") : NULL;
    IMFPMediaPlayer *mfp = NULL;
    static FakeUnk eff_unk = { { &fu_vtbl }, 1 };
    CHECK(pMFPCreate && SUCCEEDED(pMFPCreate(NULL, FALSE, 0, NULL, NULL, &mfp)) && mfp, "MFPCreateMediaPlayer");
    if (mfp) {
        hr = IMFPMediaPlayer_InsertEffect(mfp, &eff_unk.iface, TRUE);
        CHECK(SUCCEEDED(hr) && eff_unk.refs == 2, "MFP InsertEffect hr=0x%08lx refs=%ld", (unsigned long)hr, eff_unk.refs);
    }

    /* Wait until all 4 worker threads are actively blocked in their callbacks */
    HANDLE ins[4] = { g_ev_mfe_in, g_ev_clk_in, g_ev_wr_in, g_ev_wmv_in };
    DWORD wr_in = WaitForMultipleObjects(4, ins, TRUE, 2000);
    CHECK(wr_in == WAIT_OBJECT_0,
          "all 4 media workers entered callbacks (rc=%lu mfe=%lu clk=%lu wr=%lu wmv=%lu)",
          wr_in, WaitForSingleObject(g_ev_mfe_in, 0), WaitForSingleObject(g_ev_clk_in, 0),
          WaitForSingleObject(g_ev_wr_in, 0), WaitForSingleObject(g_ev_wmv_in, 0));
    if (wr_in != WAIT_OBJECT_0) {
        DeleteFileW(wav_path);
        TerminateProcess(GetCurrentProcess(), 1);
    }

    /* Pre-create the 4 shutdown threads BEFORE ExitProcess starts so they don't hit loader shutdown */
    CreateThread(NULL, 0, shut_mfe_thread, mfe, 0, NULL);
    CreateThread(NULL, 0, shut_clk_thread, clk, 0, NULL);
    CreateThread(NULL, 0, shut_wr_thread,  wr,  0, NULL);
    CreateThread(NULL, 0, shut_wmv_thread, wmr, 0, NULL);
    Sleep(20);

    /* Arm place=3 (after shutdown_tid is set, BEFORE terminate_other_threads!) for 2000 ms */
    hook(18, (3u << 16) | 2000u);
    CreateThread(NULL, 0, exiter_thread, NULL, 0, NULL);
    for (int i = 0; i < 1000 && !(hook(19, 0) & (1 << 3)); i++) Sleep(1);
    CHECK((hook(19, 0) & (1 << 3)) != 0, "ExitProcess reached place=3 (in_exit_process=1, only_exiter=0)");

    /* Unblock all 4 pre-spawned shutdown threads concurrently while ExitProcess is at place=3 */
    SetEvent(g_ev_go_shut);

    /* Test mfplay Shutdown synchronously: MUST run teardown_session(true) and release eff_unk! */
    if (mfp) {
        IMFPMediaPlayer_Shutdown(mfp);
        LONG refs_after = eff_unk.refs;
        CHECK(refs_after == 1, "mfplay Shutdown skipped teardown_session during pre-term ExitProcess (refs=%ld)", refs_after);
    }

    /* Give the 4 shutdown threads 120 ms: NONE of them may bypass their worker wait! */
    Sleep(120);
    CHECK(WaitForSingleObject(g_ev_mfe_done, 0) == WAIT_TIMEOUT, "mfengine Shutdown bypassed live worker wait!");
    CHECK(WaitForSingleObject(g_ev_clk_done, 0) == WAIT_TIMEOUT, "mfsession PresentationClock::Stop bypassed live poll_proc wait!");
    CHECK(WaitForSingleObject(g_ev_wr_done,  0) == WAIT_TIMEOUT, "mfwriter Release bypassed live worker wait!");
    CHECK(WaitForSingleObject(g_ev_wmv_done, 0) == WAIT_TIMEOUT, "wmvcore IWMReader::Close bypassed live delivery thread wait!");

    /* Release the workers: now ALL 4 shutdown calls MUST complete promptly */
    SetEvent(g_ev_release);
    HANDLE dones[4] = { g_ev_mfe_done, g_ev_clk_done, g_ev_wr_done, g_ev_wmv_done };
    DWORD wd = WaitForMultipleObjects(4, dones, TRUE, 1500);
    CHECK(wd == WAIT_OBJECT_0, "all 4 shutdowns finished after workers released (rc=%lu)", wd);

    DeleteFileW(wav_path);
    if (!fails) printf("EXIT_CHILD OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), fails ? 1 : 0);
    return 0;
}

static int test_exit_sib1(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%s\" exit_child", exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn exit_child (gle=%lu)", GetLastError());
    if (!ok) return 1;
    DWORD w = WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 999;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(w == WAIT_OBJECT_0 && code == 0, "exit_child w=%lu code=%lu", w, code);
    if (!fails) printf("TEST_MEDIA_XINPUT_1440 EXIT OK\n");
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: %s mv | xin <dir> | exit | exit_child\n", argv[0]); return 2; }
    if (!strcmp(argv[1], "mv")) return test_mv_yv12();
    if (!strcmp(argv[1], "xin") && argc >= 3) return test_xin_hidden(argv[2]);
    if (!strcmp(argv[1], "exit")) return test_exit_sib1();
    if (!strcmp(argv[1], "exit_child")) return run_exit_child();
    printf("unknown mode %s\n", argv[1]);
    return 2;
}
