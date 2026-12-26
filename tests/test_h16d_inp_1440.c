/*
 * Hunt-16 Priority #2B Gaming Input regression test (H16D-1..5, H16D-7..12):
 *   H16D-1  [P0 | i386 ABI] wgi.cpp / wgi_ff.cpp: alignas(8) on GamepadReading, ArcadeStickReading, etc.
 *   H16D-2  [P1 | i386]     user32_input.cpp: LoadKeyboardLayoutEx host-stack cur_list into kbd_list_effective
 *   H16D-3  [P1 | both]     user32_input.cpp: LoadImageA / LoadBitmapA / LoadImageW(LR_LOADFROMFILE) string probes
 *   H16D-4  [P1 | both]     gameinput.cpp: GameInputCreate / GameInputInitialize tt_code_callable + AppCall
 *   H16D-5  [P1 | both]     dinput.cpp: SelfPin across EnumObjects, EnumEffects, EnumDevices callbacks
 *   H16D-7  [P2 | both]     wgi.cpp: add_handler, from_controller, try_get_factory_controller, CustomControllerWrap::GetIids probes/rollbacks
 *   H16D-8  [P2 | both]     wgi_ff.cpp: Motor/AsyncOp/Periodic/Condition/EffectFactory tt_mem_writable probes
 *   H16D-9  [P2 | both]     user32_input.cpp: concurrent SetCursor/ShowCursor/GetCursorInfo synchronization
 *   H16D-10 [P2 | both]     dinput.cpp: FFB pause freezes finite effect duration; DISFFC_SETACTUATORSON stays muted while paused
 *   H16D-11 [P2 | both]     hid.cpp: HidP_GetExtendedAttributes updates IN OUT *LengthAttributes
 *   H16D-12 [P2 | both]     dinput.cpp & wgi.cpp: unprobed guest pointer checks returning E_POINTER
 */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Foundation_Numerics
#define WIDL_using_Windows_Gaming_Input
#define WIDL_using_Windows_Gaming_Input_Custom
#define WIDL_using_Windows_Gaming_Input_ForceFeedback
#include <windows.h>
#include <initguid.h>
#include <dinput.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <setupapi.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <windows.gaming.input.custom.h>
#include <windows.gaming.input.forcefeedback.h>
#undef Size
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; \
    printf("FAIL line %d: %s (err=%lu) ", __LINE__, #c, (unsigned long)e_); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static const char *g_dir;
static void *g_noaccess;

static HRESULT wgi_factory(const WCHAR *cls, REFIID iid, void **out)
{
    HSTRING s = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
    HRESULT hr = RoGetActivationFactory(s, iid, out);
    WindowsDeleteString(s);
    return hr;
}

static int read_last_gain(const char *rel_path, int *out_gain, int *out_count)
{
    char path[512];
    snprintf(path, sizeof path, "Z:%s/%s", g_dir, rel_path);
    for (char *p = path; *p; p++) if (*p == '/') *p = '\\';
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    char buf[8192];
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, sizeof buf - 1, &got, NULL);
    CloseHandle(f);
    if (!ok) return 0;
    buf[got] = 0;
    int last = -1, cnt = 0;
    for (char *p = buf; *p; ) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = 0;
        if (!strncmp(p, "gain ", 5)) { last = atoi(p + 5); cnt++; }
        if (!nl) break;
        p = nl + 1;
    }
    if (out_gain) *out_gain = last;
    if (out_count) *out_count = cnt;
    return cnt > 0;
}

/* =========================================================================
 * 1. H16D-1: i386 WGI GamepadReading / ArcadeStickReading ABI layout
 * ========================================================================= */
static void test_h16d_1_wgi_abi(void)
{
    CHECK(sizeof(GamepadReading) == 64 && offsetof(GamepadReading, LeftTrigger) == 16,
          "H16D-1: guest GamepadReading sizeof=%u off(LT)=%u",
          (unsigned)sizeof(GamepadReading), (unsigned)offsetof(GamepadReading, LeftTrigger));
    CHECK(sizeof(ArcadeStickReading) == 16,
          "H16D-1: guest ArcadeStickReading sizeof=%u", (unsigned)sizeof(ArcadeStickReading));
    CHECK(sizeof(GamepadVibration) == 32 && sizeof(RacingWheelReading) == 56 && sizeof(FlightStickReading) == 48,
          "H16D-1: guest other WGI reading sizes");

    IGamepadStatics *gp_stat = NULL;
    HRESULT hr = wgi_factory(L"Windows.Gaming.Input.Gamepad", &IID_IGamepadStatics, (void **)&gp_stat);
    CHECK(SUCCEEDED(hr) && gp_stat, "H16D-1: Gamepad factory hr=0x%08lx", (unsigned long)hr);
    if (!gp_stat) return;

    IVectorView_Gamepad *v = NULL;
    UINT32 cnt = 0;
    for (int i = 0; i < 100; i++) {
        if (v) { IVectorView_Gamepad_Release(v); v = NULL; }
        if (SUCCEEDED(IGamepadStatics_get_Gamepads(gp_stat, &v)) && v) {
            IVectorView_Gamepad_get_Size(v, &cnt);
            if (cnt >= 1) break;
        }
        Sleep(10);
    }
    CHECK(cnt >= 1, "H16D-1: expected >= 1 gamepad, got %u", (unsigned)cnt);
    if (v && cnt >= 1) {
        IGamepad *gp = NULL;
        CHECK(SUCCEEDED(IVectorView_Gamepad_GetAt(v, 0, &gp)) && gp, "H16D-1: GetAt(0)");
        if (gp) {
            GamepadReading r;
            memset(&r, 0xCC, sizeof r);
            for (int i = 0; i < 60; i++) {
                hr = IGamepad_GetCurrentReading(gp, &r);
                if (SUCCEEDED(hr) && (r.Buttons & GamepadButtons_A)) break;
                Sleep(10);
            }
            CHECK(SUCCEEDED(hr), "H16D-1: GetCurrentReading hr=0x%08lx", (unsigned long)hr);
            CHECK((r.Buttons & GamepadButtons_A) != 0, "H16D-1: Buttons=0x%x want A", (unsigned)r.Buttons);
            CHECK(r.LeftTrigger > 0.95 && r.LeftTrigger <= 1.01,
                  "H16D-1: LeftTrigger=%.4f want ~1.0", r.LeftTrigger);
            CHECK(r.RightTrigger > 0.45 && r.RightTrigger < 0.55,
                  "H16D-1: RightTrigger=%.4f want ~0.502", r.RightTrigger);
            CHECK(r.LeftThumbstickX > 0.45 && r.LeftThumbstickX < 0.55,
                  "H16D-1: LeftThumbstickX=%.4f want ~0.5", r.LeftThumbstickX);
            CHECK(r.LeftThumbstickY > 0.45 && r.LeftThumbstickY < 0.55,
                  "H16D-1: LeftThumbstickY=%.4f want ~0.5", r.LeftThumbstickY);
            CHECK(r.RightThumbstickX > 0.95 && r.RightThumbstickX <= 1.01,
                  "H16D-1: RightThumbstickX=%.4f want ~1.0", r.RightThumbstickX);
            CHECK(fabs(r.RightThumbstickY) < 0.05,
                  "H16D-1: RightThumbstickY=%.4f want ~0.0", r.RightThumbstickY);
            IGamepad_Release(gp);
        }
    }
    if (v) IVectorView_Gamepad_Release(v);
    IGamepadStatics_Release(gp_stat);
}

/* =========================================================================
 * 2. H16D-2: LoadKeyboardLayoutEx on non-LAA i386
 * ========================================================================= */
static void test_h16d_2_load_kbd_ex(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef HKL (WINAPI *pfn_lkle)(HKL, LPCWSTR, UINT);
    pfn_lkle pLoadKeyboardLayoutEx = u32 ? (pfn_lkle)GetProcAddress(u32, "LoadKeyboardLayoutEx") : NULL;
    CHECK(pLoadKeyboardLayoutEx != NULL, "H16D-2: GetProcAddress LoadKeyboardLayoutEx");
    if (!pLoadKeyboardLayoutEx) return;

    HKL list[32];
    int n = GetKeyboardLayoutList(32, list);
    CHECK(n >= 1, "H16D-2: GetKeyboardLayoutList n=%d", n);
    if (n >= 1) {
        HKL orig = list[0];
        SetLastError(0);
        HKL rep = pLoadKeyboardLayoutEx(orig, L"00000407", 0);
        CHECK(rep != NULL, "H16D-2: LoadKeyboardLayoutEx(orig=%p, 00000407) returned NULL", (void *)orig);
        if (rep && rep != orig) {
            /* restore original layout */
            pLoadKeyboardLayoutEx(rep, L"00000409", 0);
        }
    }
}

/* =========================================================================
 * 3. H16D-5: DirectInput EnumDevices / EnumObjects / EnumEffects SelfPin
 * ========================================================================= */
typedef struct {
    IDirectInput8W *di;
    int count;
    ULONG rel_ret;
} DiPinCtx;

static BOOL CALLBACK di_enum_pin_cb(LPCDIDEVICEINSTANCEW inst, LPVOID ref)
{
    (void)inst;
    DiPinCtx *c = (DiPinCtx *)ref;
    c->count++;
    if (c->count == 1) {
        c->rel_ret = IDirectInput8_Release(c->di);
        c->di = NULL;
    }
    return DIENUM_CONTINUE;
}

typedef struct {
    IDirectInputDevice8W *dev;
    int count;
    ULONG rel_ret;
} DevPinCtx;

static BOOL CALLBACK obj_enum_pin_cb(LPCDIDEVICEOBJECTINSTANCEW obj, LPVOID ref)
{
    (void)obj;
    DevPinCtx *c = (DevPinCtx *)ref;
    c->count++;
    if (c->count == 1) {
        c->rel_ret = IDirectInputDevice8_Release(c->dev);
        c->dev = NULL;
    }
    return DIENUM_CONTINUE;
}

static BOOL CALLBACK eff_enum_pin_cb(LPCDIEFFECTINFOW eff, LPVOID ref)
{
    (void)eff;
    DevPinCtx *c = (DevPinCtx *)ref;
    c->count++;
    if (c->count == 1) {
        c->rel_ret = IDirectInputDevice8_Release(c->dev);
        c->dev = NULL;
    }
    return DIENUM_CONTINUE;
}

typedef struct {
    GUID wheel_guid;
    int got_wheel;
} FindWheelCtx;

static BOOL CALLBACK find_wheel_cb(LPCDIDEVICEINSTANCEW inst, LPVOID ref)
{
    FindWheelCtx *c = (FindWheelCtx *)ref;
    if (wcsstr(inst->tszProductName, L"Wheel")) {
        c->wheel_guid = inst->guidInstance;
        c->got_wheel = 1;
        return DIENUM_STOP;
    }
    return DIENUM_CONTINUE;
}

static void test_h16d_5_dinput_selfpin(void)
{
    /* 1) EnumDevices SelfPin: callback releases last ref on IDirectInput8W */
    IDirectInput8W *di_tmp = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                    &IID_IDirectInput8W, (void **)&di_tmp, NULL);
    CHECK(SUCCEEDED(hr) && di_tmp, "H16D-5: DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (di_tmp) {
        DiPinCtx pc = { di_tmp, 0, 0 };
        hr = IDirectInput8_EnumDevices(di_tmp, DI8DEVCLASS_ALL, di_enum_pin_cb, &pc, DIEDFL_ATTACHEDONLY);
        CHECK(SUCCEEDED(hr) && pc.count >= 2 && pc.rel_ret >= 1,
              "H16D-5: EnumDevices SelfPin hr=0x%08lx count=%d rel_ret=%lu (want >=1)",
              (unsigned long)hr, pc.count, (unsigned long)pc.rel_ret);
        if (pc.di) IDirectInput8_Release(pc.di);
    }

    IDirectInput8W *di = NULL;
    hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                            &IID_IDirectInput8W, (void **)&di, NULL);
    if (!di) return;

    /* 2) EnumObjects SelfPin: callback releases last ref on IDirectInputDevice8W */
    IDirectInputDevice8W *kbd = NULL;
    if (SUCCEEDED(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kbd, NULL)) && kbd) {
        DevPinCtx oc = { kbd, 0, 0 };
        hr = IDirectInputDevice8_EnumObjects(kbd, obj_enum_pin_cb, &oc, DIDFT_ALL);
        CHECK(SUCCEEDED(hr) && oc.count >= 2 && oc.rel_ret >= 1,
              "H16D-5: EnumObjects SelfPin hr=0x%08lx count=%d rel_ret=%lu (want >=1)",
              (unsigned long)hr, oc.count, (unsigned long)oc.rel_ret);
        if (oc.dev) IDirectInputDevice8_Release(oc.dev);
    }

    /* 3) EnumEffects SelfPin: callback releases last ref on FF device */
    FindWheelCtx fw = { {0}, 0 };
    IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, find_wheel_cb, &fw, DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK);
    CHECK(fw.got_wheel, "H16D-5: found synthetic FF wheel");
    if (fw.got_wheel) {
        IDirectInputDevice8W *wdev = NULL;
        if (SUCCEEDED(IDirectInput8_CreateDevice(di, &fw.wheel_guid, &wdev, NULL)) && wdev) {
            DevPinCtx ec = { wdev, 0, 0 };
            hr = IDirectInputDevice8_EnumEffects(wdev, eff_enum_pin_cb, &ec, DIEFT_ALL);
            CHECK(SUCCEEDED(hr) && ec.count >= 2 && ec.rel_ret >= 1,
                  "H16D-5: EnumEffects SelfPin hr=0x%08lx count=%d rel_ret=%lu (want >=1)",
                  (unsigned long)hr, ec.count, (unsigned long)ec.rel_ret);
            if (ec.dev) IDirectInputDevice8_Release(ec.dev);
        }
    }
    IDirectInput8_Release(di);
}

/* =========================================================================
 * 4. H16D-10: DirectInput FFB pause freezes duration & SETACTUATORSON muted while paused
 * ========================================================================= */
static void test_h16d_10_dinput_ffb_pause(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16D_FFB_Wnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H16D_FFB_Wnd", L"H16D", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "H16D-10: CreateWindowExW");
    if (!hwnd) return;

    IDirectInput8W *di = NULL;
    if (FAILED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                  &IID_IDirectInput8W, (void **)&di, NULL)) || !di) {
        DestroyWindow(hwnd);
        return;
    }
    FindWheelCtx fw = { {0}, 0 };
    IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, find_wheel_cb, &fw, DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK);
    CHECK(fw.got_wheel, "H16D-10: found FF wheel");
    if (fw.got_wheel) {
        IDirectInputDevice8W *dev = NULL;
        HRESULT hr = IDirectInput8_CreateDevice(di, &fw.wheel_guid, &dev, NULL);
        CHECK(SUCCEEDED(hr) && dev, "H16D-10: CreateDevice hr=0x%08lx", (unsigned long)hr);
        if (dev) {
            CHECK(SUCCEEDED(IDirectInputDevice8_SetDataFormat(dev, &c_dfDIJoystick2)), "H16D-10: SetDataFormat");
            CHECK(SUCCEEDED(IDirectInputDevice8_SetCooperativeLevel(dev, hwnd, DISCL_EXCLUSIVE | DISCL_BACKGROUND)),
                  "H16D-10: SetCooperativeLevel");
            CHECK(SUCCEEDED(IDirectInputDevice8_Acquire(dev)), "H16D-10: Acquire");

            DWORD axes[1] = { DIJOFS_X };
            LONG dir[1] = { 0 };
            DICONSTANTFORCE cf = { 5000 };
            DIEFFECT ef;
            memset(&ef, 0, sizeof ef);
            ef.dwSize = sizeof ef;
            ef.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
            ef.dwDuration = 100000; /* 100 ms */
            ef.dwGain = DI_FFNOMINALMAX;
            ef.dwTriggerButton = DIEB_NOTRIGGER;
            ef.cAxes = 1;
            ef.rgdwAxes = axes;
            ef.rglDirection = dir;
            ef.cbTypeSpecificParams = sizeof cf;
            ef.lpvTypeSpecificParams = &cf;

            IDirectInputEffect *fx = NULL;
            hr = IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, &ef, &fx, NULL);
            CHECK(SUCCEEDED(hr) && fx, "H16D-10: CreateEffect hr=0x%08lx", (unsigned long)hr);
            if (fx) {
                CHECK(SUCCEEDED(IDirectInputEffect_Start(fx, 1, 0)), "H16D-10: Start");
                Sleep(15);
                DWORD st = 0;
                CHECK(SUCCEEDED(IDirectInputEffect_GetEffectStatus(fx, &st)) && (st & DIEGES_PLAYING),
                      "H16D-10: playing before pause st=0x%lx", (unsigned long)st);

                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_PAUSE)), "H16D-10: PAUSE");
                /* While paused: SETACTUATORSOFF then SETACTUATORSON must NOT unmute FF_GAIN! */
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_SETACTUATORSOFF)),
                      "H16D-10: SETACTUATORSOFF while paused");
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_SETACTUATORSON)),
                      "H16D-10: SETACTUATORSON while paused");
                int gain_val = -1, gain_cnt = 0;
                CHECK(read_last_gain("in/event2.ff", &gain_val, &gain_cnt) && gain_val == 0,
                      "H16D-10: FF_GAIN must stay 0 on SETACTUATORSON while paused (got %d, cnt=%d)",
                      gain_val, gain_cnt);

                /* Sleep past the 100 ms finite duration while paused */
                Sleep(140);
                st = 0;
                DWORD ffs = 0;
                CHECK(SUCCEEDED(IDirectInputEffect_GetEffectStatus(fx, &st)) && (st & DIEGES_PLAYING),
                      "H16D-10: finite effect must NOT expire while paused (st=0x%lx)", (unsigned long)st);
                CHECK(SUCCEEDED(IDirectInputDevice8_GetForceFeedbackState(dev, &ffs)) &&
                      (ffs & DIGFFS_PAUSED) && !(ffs & DIGFFS_STOPPED),
                      "H16D-10: GetForceFeedbackState while paused ffs=0x%lx", (unsigned long)ffs);

                /* Resume: gain restores to 65535 and effect stays playing until remaining time elapses */
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_CONTINUE)), "H16D-10: CONTINUE");
                CHECK(read_last_gain("in/event2.ff", &gain_val, &gain_cnt) && gain_val == 65535,
                      "H16D-10: FF_GAIN must restore to 65535 on CONTINUE (got %d)", gain_val);
                st = 0;
                CHECK(SUCCEEDED(IDirectInputEffect_GetEffectStatus(fx, &st)) && (st & DIEGES_PLAYING),
                      "H16D-10: effect still playing right after CONTINUE (st=0x%lx)", (unsigned long)st);

                /* Also verify CONTINUE while actuators off stays muted (0) */
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_SETACTUATORSOFF)),
                      "H16D-10: SETACTUATORSOFF");
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_PAUSE)), "H16D-10: PAUSE 2");
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_CONTINUE)),
                      "H16D-10: CONTINUE while actuators off");
                CHECK(read_last_gain("in/event2.ff", &gain_val, &gain_cnt) && gain_val == 0,
                      "H16D-10: FF_GAIN must stay 0 on CONTINUE while actuators off (got %d)", gain_val);
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_SETACTUATORSON)),
                      "H16D-10: SETACTUATORSON after CONTINUE");

                /* Now let the remaining ~85 ms expire cleanly */
                Sleep(130);
                st = DIEGES_PLAYING;
                CHECK(SUCCEEDED(IDirectInputEffect_GetEffectStatus(fx, &st)) && st == 0,
                      "H16D-10: finite effect expired after CONTINUE (st=0x%lx)", (unsigned long)st);

                /* Review #1: Effect::Start() while already paused must also freeze duration */
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_PAUSE)), "H16D-10/Rev1: PAUSE before Start");
                CHECK(SUCCEEDED(IDirectInputEffect_Start(fx, 1, 0)), "H16D-10/Rev1: Start while paused");
                Sleep(140);
                st = 0;
                CHECK(SUCCEEDED(IDirectInputEffect_GetEffectStatus(fx, &st)) && (st & DIEGES_PLAYING),
                      "H16D-10/Rev1: effect started while paused must not expire (st=0x%lx)", (unsigned long)st);
                CHECK(SUCCEEDED(IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_CONTINUE)), "H16D-10/Rev1: CONTINUE");
                st = 0;
                CHECK(SUCCEEDED(IDirectInputEffect_GetEffectStatus(fx, &st)) && (st & DIEGES_PLAYING),
                      "H16D-10/Rev1: effect started while paused still playing after CONTINUE (st=0x%lx)", (unsigned long)st);
                IDirectInputEffect_Stop(fx);
                IDirectInputEffect_Release(fx);
            }
            IDirectInputDevice8_Unacquire(dev);
            IDirectInputDevice8_Release(dev);
        }
    }
    IDirectInput8_Release(di);
    DestroyWindow(hwnd);
}

/* Review #1: deterministic 32-bit now_ms() == 0 wraparound regression test for FFB pause/start */
static int run_ffb_wrap_child(const char *mode)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H16D_Wrap_Wnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H16D_Wrap_Wnd", L"W", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    IDirectInput8W *di = NULL;
    if (!hwnd || FAILED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                           &IID_IDirectInput8W, (void **)&di, NULL)) || !di) {
        if (hwnd) DestroyWindow(hwnd);
        return 2;
    }
    FindWheelCtx fw = { {0}, 0 };
    IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, find_wheel_cb, &fw, DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK);
    IDirectInputDevice8W *dev = NULL;
    if (!fw.got_wheel || FAILED(IDirectInput8_CreateDevice(di, &fw.wheel_guid, &dev, NULL)) || !dev) {
        IDirectInput8_Release(di);
        DestroyWindow(hwnd);
        return 3;
    }
    IDirectInputDevice8_SetDataFormat(dev, &c_dfDIJoystick2);
    IDirectInputDevice8_SetCooperativeLevel(dev, hwnd, DISCL_EXCLUSIVE | DISCL_BACKGROUND);
    IDirectInputDevice8_Acquire(dev);

    DWORD axes[1] = { DIJOFS_X };
    LONG dir[1] = { 0 };
    DICONSTANTFORCE cf = { 5000 };
    DIEFFECT ef;
    memset(&ef, 0, sizeof ef);
    ef.dwSize = sizeof ef;
    ef.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
    ef.dwDuration = 100000; /* 100 ms */
    ef.dwGain = DI_FFNOMINALMAX;
    ef.dwTriggerButton = DIEB_NOTRIGGER;
    ef.cAxes = 1; ef.rgdwAxes = axes; ef.rglDirection = dir;
    ef.cbTypeSpecificParams = sizeof cf; ef.lpvTypeSpecificParams = &cf;

    IDirectInputEffect *fx = NULL;
    if (FAILED(IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, &ef, &fx, NULL)) || !fx) {
        IDirectInputDevice8_Unacquire(dev);
        IDirectInputDevice8_Release(dev);
        IDirectInput8_Release(di);
        DestroyWindow(hwnd);
        return 4;
    }
    /* Wait until just before 32-bit tick wraps to 0 */
    while ((int32_t)GetTickCount() < -20) Sleep(1);
    if (!strcmp(mode, "pause0")) {
        /* Start before wrap, then DISFFC_PAUSE right at GetTickCount() == 0 */
        IDirectInputEffect_Start(fx, 1, 0);
        while ((int32_t)GetTickCount() < 0) {}
        DWORD t_pause = GetTickCount();
        IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_PAUSE);
        Sleep(130);
        IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_CONTINUE);
        DWORD st = 0;
        IDirectInputEffect_GetEffectStatus(fx, &st);
        CHECK(t_pause == 0 && (st & DIEGES_PLAYING),
              "H16D-10/Rev1(pause0): t_pause=%lu st=0x%lx want DIEGES_PLAYING",
              (unsigned long)t_pause, (unsigned long)st);
    } else {
        /* DISFFC_PAUSE before wrap (0xFFFFFFE0..0xFFFFFFFF), then Start() right at GetTickCount() == 0 */
        IDirectInputDevice8_SendForceFeedbackCommand(dev, DISFFC_PAUSE);
        while ((int32_t)GetTickCount() < 0) {}
        DWORD t_start = GetTickCount();
        IDirectInputEffect_Start(fx, 1, 0);
        DWORD st = 0;
        IDirectInputEffect_GetEffectStatus(fx, &st);
        CHECK(t_start == 0 && (st & DIEGES_PLAYING),
              "H16D-10/Rev1(start0): t_start=%lu st=0x%lx want DIEGES_PLAYING",
              (unsigned long)t_start, (unsigned long)st);
    }
    IDirectInputEffect_Stop(fx);
    IDirectInputEffect_Release(fx);
    IDirectInputDevice8_Unacquire(dev);
    IDirectInputDevice8_Release(dev);
    IDirectInput8_Release(di);
    DestroyWindow(hwnd);
    return fails ? 1 : 0;
}

/* =========================================================================
 * 5. H16D-11: HidP_GetExtendedAttributes updates IN OUT *LengthAttributes
 * ========================================================================= */
static HANDLE open_fake_hid(void)
{
    GUID hg;
    HidD_GetHidGuid(&hg);
    HDEVINFO di = SetupDiGetClassDevsW(&hg, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (di == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA did = { sizeof did };
    HANDLE found = INVALID_HANDLE_VALUE;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(di, NULL, &hg, i, &did); i++) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof *det;
        if (!SetupDiGetDeviceInterfaceDetailW(di, &did, det, sizeof buf, NULL, NULL)) continue;
        HANDLE h = CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE)
            h = CreateFileW(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            HIDD_ATTRIBUTES att = { sizeof att };
            if (HidD_GetAttributes(h, &att) && att.VendorID == 0x1209 && att.ProductID == 0x1441) {
                found = h;
                break;
            }
            CloseHandle(h);
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    return found;
}

static void test_h16d_11_hid_ext_attrs(void)
{
    HANDLE h = open_fake_hid();
    CHECK(h != INVALID_HANDLE_VALUE, "H16D-11: open fake HID device");
    if (h == INVALID_HANDLE_VALUE) return;

    PHIDP_PREPARSED_DATA pp = NULL;
    CHECK(HidD_GetPreparsedData(h, &pp) && pp != NULL, "H16D-11: HidD_GetPreparsedData");
    if (pp) {
        const ULONG head = (ULONG)offsetof(HIDP_EXTENDED_ATTRIBUTES, Data);
        const ULONG need = head + 2 * (ULONG)sizeof(HIDP_UNKNOWN_TOKEN);

        /* 1) Size query (cap=0, buf=NULL): must return BUFFER_TOO_SMALL and write required length */
        ULONG len = 0;
        NTSTATUS st = HidP_GetExtendedAttributes(HidP_Input, 0, pp, NULL, &len);
        CHECK(st == HIDP_STATUS_BUFFER_TOO_SMALL && len == need,
              "H16D-11: size query st=0x%08lx len=%lu want %lu",
              (unsigned long)st, (unsigned long)len, (unsigned long)need);

        /* 2) Partial buffer (fits 1 of 2 tokens): must return BUFFER_TOO_SMALL and write required length */
        BYTE small_buf[64];
        memset(small_buf, 0, sizeof small_buf);
        len = head + (ULONG)sizeof(HIDP_UNKNOWN_TOKEN);
        st = HidP_GetExtendedAttributes(HidP_Input, 0, pp, (PHIDP_EXTENDED_ATTRIBUTES)small_buf, &len);
        HIDP_EXTENDED_ATTRIBUTES *sa = (HIDP_EXTENDED_ATTRIBUTES *)small_buf;
        CHECK(st == HIDP_STATUS_BUFFER_TOO_SMALL && len == need && sa->NumGlobalUnknowns == 2,
              "H16D-11: partial buf st=0x%08lx len=%lu want %lu num=%u",
              (unsigned long)st, (unsigned long)len, (unsigned long)need, (unsigned)sa->NumGlobalUnknowns);

        /* 3) Oversized buffer: must return SUCCESS and update *len to exact written byte size */
        BYTE big_buf[256];
        memset(big_buf, 0, sizeof big_buf);
        len = sizeof big_buf;
        st = HidP_GetExtendedAttributes(HidP_Input, 0, pp, (PHIDP_EXTENDED_ATTRIBUTES)big_buf, &len);
        HIDP_EXTENDED_ATTRIBUTES *ba = (HIDP_EXTENDED_ATTRIBUTES *)big_buf;
        CHECK(st == HIDP_STATUS_SUCCESS && len == need && ba->NumGlobalUnknowns == 2,
              "H16D-11: full buf st=0x%08lx len=%lu want %lu num=%u",
              (unsigned long)st, (unsigned long)len, (unsigned long)need, (unsigned)ba->NumGlobalUnknowns);

        HidD_FreePreparsedData(pp);
    }
    CloseHandle(h);
}

/* =========================================================================
 * 6. H16D-9: Concurrent SetCursor / ShowCursor / GetCursorInfo thread safety
 * ========================================================================= */
static volatile LONG g_cur_stop;
static DWORD WINAPI cur_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    HCURSOR c1 = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    HCURSOR c2 = LoadCursorW(NULL, (LPCWSTR)IDC_IBEAM);
    for (int i = 0; i < 300 && !g_cur_stop; i++) {
        SetCursor((i + id) & 1 ? c1 : c2);
        ShowCursor(FALSE);
        CURSORINFO ci;
        ci.cbSize = sizeof ci;
        GetCursorInfo(&ci);
        ShowCursor(TRUE);
    }
    return 0;
}

static void test_h16d_9_cursor_mt(void)
{
    g_cur_stop = 0;
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, cur_worker, (LPVOID)0, 0, NULL);
    th[1] = CreateThread(NULL, 0, cur_worker, (LPVOID)1, 0, NULL);
    for (int i = 0; i < 2; i++) {
        CHECK(th[i] != NULL, "H16D-9: CreateThread %d", i);
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 5000);
            CHECK(w == WAIT_OBJECT_0, "H16D-9: cursor worker %d finished (w=%lu)", i, (unsigned long)w);
            CloseHandle(th[i]);
        }
    }
    CURSORINFO ci = { sizeof ci };
    CHECK(GetCursorInfo(&ci), "H16D-9: GetCursorInfo after MT stress");
}

/* =========================================================================
 * 7. H16D-3: LoadImageA / LoadBitmapA / LoadImageW(LR_LOADFROMFILE) probes
 * ========================================================================= */
static void test_h16d_3_loadimage_probes(void)
{
    SetLastError(0);
    HANDLE h1 = LoadImageA(NULL, (LPCSTR)g_noaccess, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
    CHECK(h1 == NULL && GetLastError() == ERROR_NOACCESS,
          "H16D-3: LoadImageA(noaccess) h=%p err=%lu", h1, (unsigned long)GetLastError());

    SetLastError(0);
    HBITMAP h2 = LoadBitmapA(GetModuleHandleW(NULL), (LPCSTR)g_noaccess);
    CHECK(h2 == NULL && GetLastError() == ERROR_NOACCESS,
          "H16D-3: LoadBitmapA(noaccess) h=%p err=%lu", (void *)h2, (unsigned long)GetLastError());

    SetLastError(0);
    HANDLE h3 = LoadImageW(NULL, (LPCWSTR)g_noaccess, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
    CHECK(h3 == NULL && GetLastError() == ERROR_NOACCESS,
          "H16D-3: LoadImageW(noaccess, LR_LOADFROMFILE) h=%p err=%lu", h3, (unsigned long)GetLastError());
}

/* =========================================================================
 * 8. H16D-4: GameInputCreate / GameInputInitialize tt_code_callable + AppCall
 * ========================================================================= */
static void test_h16d_4_gameinput_callable(void)
{
    const char *rdir = sizeof(void *) == 8 ? "C:\\Program Files\\Microsoft GameInput\\x64"
                                           : "C:\\Program Files\\Microsoft GameInput\\x86";
    char dst[MAX_PATH], exe[MAX_PATH], src[MAX_PATH];
    snprintf(dst, sizeof dst, "%s\\GameInputRedist.dll", rdir);
    CreateDirectoryA("C:\\Program Files\\Microsoft GameInput", NULL);
    CreateDirectoryA(rdir, NULL);
    GetModuleFileNameA(NULL, exe, sizeof exe);
    char *slash = strrchr(exe, '\\');
    if (slash) *slash = 0;
    snprintf(src, sizeof src, "%s\\gameinput_fake.dll", exe);
    BOOL copied = CopyFileA(src, dst, FALSE);
    CHECK(copied, "H16D-4: CopyFileA(%s -> %s)", src, dst);
    if (!copied) return;

    HMODULE gm = LoadLibraryA("gameinput.dll");
    CHECK(gm != NULL, "H16D-4: LoadLibraryA(gameinput.dll)");
    if (gm) {
        HRESULT (WINAPI *pCreate)(void **) = (void *)GetProcAddress(gm, "GameInputCreate");
        HRESULT (WINAPI *pInit)(const GUID *, void **) = (void *)GetProcAddress(gm, "GameInputInitialize");
        CHECK(pCreate && pInit, "H16D-4: GetProcAddress GameInput*");
        if (pCreate && pInit) {
            void *out = NULL;
            CHECK(pCreate(&out) == S_OK && out == (void *)0x1234, "H16D-4: normal GameInputCreate");
            HMODULE redist = GetModuleHandleA(dst);
            CHECK(redist != NULL, "H16D-4: GameInputRedist.dll loaded");
            if (redist) {
                FARPROC rCreate = GetProcAddress(redist, "GameInputCreate");
                FARPROC rInit = GetProcAddress(redist, "GameInputInitialize");
                CHECK(rCreate && rInit, "H16D-4: redist exports");
                if (rCreate && rInit) {
                    DWORD old1 = 0, old2 = 0;
                    BOOL vp1 = VirtualProtect((void *)rCreate, 16, PAGE_READONLY, &old1);
                    BOOL vp2 = VirtualProtect((void *)rInit, 16, PAGE_READONLY, &old2);
                    CHECK(vp1 && vp2, "H16D-4: VirtualProtect NX");
                    if (vp1 && vp2) {
                        out = (void *)0x5678;
                        HRESULT hr1 = pCreate(&out);
                        CHECK(hr1 == E_FAIL && out == NULL,
                              "H16D-4: NX GameInputCreate hr=0x%08lx out=%p", (unsigned long)hr1, out);
                        out = (void *)0x5678;
                        GUID iid = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
                        HRESULT hr2 = pInit(&iid, &out);
                        CHECK(hr2 == E_FAIL && out == NULL,
                              "H16D-4: NX GameInputInitialize hr=0x%08lx out=%p", (unsigned long)hr2, out);
                        VirtualProtect((void *)rInit, 16, old2, &old2);
                        VirtualProtect((void *)rCreate, 16, old1, &old1);
                    }
                }
            }
        }
        FreeLibrary(gm);
    }
    DeleteFileA(dst);
}

/* =========================================================================
 * 9. H16D-7 & H16D-12 (WGI): probes & post-AppCall rollbacks
 * ========================================================================= */
typedef struct {
    IEventHandler_Gamepad iface;
    volatile LONG refs;
    void *protect_page;
} HostilePadHandler;

static HRESULT WINAPI hph_qi(IEventHandler_Gamepad *This, REFIID iid, void **out)
{
    (void)iid;
    *out = This;
    InterlockedIncrement(&((HostilePadHandler *)This)->refs);
    return S_OK;
}
static ULONG WINAPI hph_addref(IEventHandler_Gamepad *This)
{
    HostilePadHandler *h = (HostilePadHandler *)This;
    if (h->protect_page) {
        DWORD old = 0;
        VirtualProtect(h->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return InterlockedIncrement(&h->refs);
}
static ULONG WINAPI hph_release(IEventHandler_Gamepad *This)
{
    return InterlockedDecrement(&((HostilePadHandler *)This)->refs);
}
static HRESULT WINAPI hph_invoke(IEventHandler_Gamepad *This, IInspectable *s, IGamepad *g)
{
    (void)This; (void)s; (void)g;
    return S_OK;
}
static IEventHandler_GamepadVtbl g_hph_vtbl = { hph_qi, hph_addref, hph_release, hph_invoke };

/* Hostile IGameController proxy that redirects QI(IID_IUnknown) to real gamepad AND unprotects out_page */
typedef struct {
    IGameController iface;
    IInspectable *real_gp;
    void *protect_page;
    volatile LONG refs;
} HostileGcProxy;

static HRESULT WINAPI hgc_qi(IGameController *This, REFIID iid, void **out)
{
    HostileGcProxy *p = (HostileGcProxy *)This;
    if (p->protect_page) {
        DWORD old = 0;
        VirtualProtect(p->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    return IInspectable_QueryInterface(p->real_gp, iid, out);
}
static ULONG WINAPI hgc_addref(IGameController *This) { return InterlockedIncrement(&((HostileGcProxy *)This)->refs); }
static ULONG WINAPI hgc_release(IGameController *This) { return InterlockedDecrement(&((HostileGcProxy *)This)->refs); }
static HRESULT WINAPI hgc_iids(IGameController *This, ULONG *c, IID **g) { (void)This; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI hgc_name(IGameController *This, HSTRING *n) { (void)This; *n = NULL; return S_OK; }
static HRESULT WINAPI hgc_trust(IGameController *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI hgc_stub(void) { return E_NOTIMPL; }
static IGameControllerVtbl g_hgc_vtbl = {
    hgc_qi, hgc_addref, hgc_release, hgc_iids, hgc_name, hgc_trust,
    (void *)hgc_stub, (void *)hgc_stub, (void *)hgc_stub, (void *)hgc_stub,
    (void *)hgc_stub, (void *)hgc_stub, (void *)hgc_stub, (void *)hgc_stub, (void *)hgc_stub
};

/* Hostile custom factory inner object for CustomControllerWrap::GetIids rollback */
typedef struct {
    IInspectable iface;
    void *protect_page;
    volatile LONG refs;
} HostileInner;

static HRESULT WINAPI hi_qi(IInspectable *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInspectable)) {
        *out = This;
        InterlockedIncrement(&((HostileInner *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hi_addref(IInspectable *This) { return InterlockedIncrement(&((HostileInner *)This)->refs); }
static ULONG WINAPI hi_release(IInspectable *This) { return InterlockedDecrement(&((HostileInner *)This)->refs); }
static HRESULT WINAPI hi_iids(IInspectable *This, ULONG *c, IID **g)
{
    HostileInner *hi = (HostileInner *)This;
    if (hi->protect_page) {
        DWORD old = 0;
        VirtualProtect(hi->protect_page, 4096, PAGE_NOACCESS, &old);
    }
    *c = 0; *g = NULL;
    return S_OK;
}
static HRESULT WINAPI hi_name(IInspectable *This, HSTRING *n) { (void)This; *n = NULL; return S_OK; }
static HRESULT WINAPI hi_trust(IInspectable *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static IInspectableVtbl g_hi_vtbl = { hi_qi, hi_addref, hi_release, hi_iids, hi_name, hi_trust };

typedef struct {
    ICustomGameControllerFactory iface;
    HostileInner *inner;
    volatile LONG refs;
} MiniFactory;

static HRESULT WINAPI mf_qi(ICustomGameControllerFactory *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IInspectable) ||
        IsEqualIID(iid, &IID_ICustomGameControllerFactory)) {
        *out = This;
        InterlockedIncrement(&((MiniFactory *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(ICustomGameControllerFactory *This) { return InterlockedIncrement(&((MiniFactory *)This)->refs); }
static ULONG WINAPI mf_release(ICustomGameControllerFactory *This) { return InterlockedDecrement(&((MiniFactory *)This)->refs); }
static HRESULT WINAPI mf_iids(ICustomGameControllerFactory *This, ULONG *c, IID **g) { (void)This; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI mf_name(ICustomGameControllerFactory *This, HSTRING *n) { (void)This; *n = NULL; return S_OK; }
static HRESULT WINAPI mf_trust(ICustomGameControllerFactory *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI mf_create(ICustomGameControllerFactory *This, IGameControllerProvider *prov, IInspectable **out)
{
    (void)prov;
    MiniFactory *f = (MiniFactory *)This;
    InterlockedIncrement(&f->inner->refs);
    *out = &f->inner->iface;
    return S_OK;
}
static HRESULT WINAPI mf_added(ICustomGameControllerFactory *This, IGameController *c) { (void)This; (void)c; return S_OK; }
static HRESULT WINAPI mf_removed(ICustomGameControllerFactory *This, IGameController *c) { (void)This; (void)c; return S_OK; }
static ICustomGameControllerFactoryVtbl g_mf_vtbl = {
    mf_qi, mf_addref, mf_release, mf_iids, mf_name, mf_trust, mf_create, mf_added, mf_removed
};

static void test_h16d_7_12_wgi_probes(void)
{
    IGamepadStatics *gp_stat = NULL;
    IGamepadStatics2 *gp_stat2 = NULL;
    if (FAILED(wgi_factory(L"Windows.Gaming.Input.Gamepad", &IID_IGamepadStatics, (void **)&gp_stat)) || !gp_stat)
        return;
    IGamepadStatics_QueryInterface(gp_stat, &IID_IGamepadStatics2, (void **)&gp_stat2);

    /* H16D-7a: add_handler with upfront unwritable token must NOT call AddRef or leak */
    HostilePadHandler h1 = { { &g_hph_vtbl }, 1, NULL };
    HRESULT hr = IGamepadStatics_add_GamepadAdded(gp_stat, &h1.iface, (EventRegistrationToken *)g_noaccess);
    CHECK(hr == E_POINTER && h1.refs == 1,
          "H16D-7: add_handler(noaccess) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)h1.refs);

    /* H16D-7b: add_handler where guest AddRef unprotects token page -> rollback + release handler! */
    void *tok_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(tok_page != NULL, "VirtualAlloc tok_page");
    if (tok_page) {
        HostilePadHandler h2 = { { &g_hph_vtbl }, 1, tok_page };
        hr = IGamepadStatics_add_GamepadAdded(gp_stat, &h2.iface, (EventRegistrationToken *)tok_page);
        CHECK(hr == E_POINTER && h2.refs == 1,
              "H16D-7: add_handler post-AddRef rollback hr=0x%08lx refs=%ld", (unsigned long)hr, (long)h2.refs);
        VirtualFree(tok_page, 0, MEM_RELEASE);
    }

    IVectorView_Gamepad *gv = NULL;
    IGamepad *gp = NULL;
    if (SUCCEEDED(IGamepadStatics_get_Gamepads(gp_stat, &gv)) && gv) {
        UINT32 n = 0;
        IVectorView_Gamepad_get_Size(gv, &n);
        if (n >= 1) IVectorView_Gamepad_GetAt(gv, 0, &gp);
        IVectorView_Gamepad_Release(gv);
    }
    if (gp) {
        /* H16D-12: Gamepad2::GetButtonLabel, GamepadObj::get_Vibration, GetCurrentReading */
        IGamepad2 *gp2 = NULL;
        if (SUCCEEDED(IGamepad_QueryInterface(gp, &IID_IGamepad2, (void **)&gp2)) && gp2) {
            CHECK(IGamepad2_GetButtonLabel(gp2, GamepadButtons_A, (GameControllerButtonLabel *)g_noaccess) == E_POINTER,
                  "H16D-12: Gamepad2::GetButtonLabel(noaccess)");
            IGamepad2_Release(gp2);
        }
        CHECK(IGamepad_get_Vibration(gp, (GamepadVibration *)g_noaccess) == E_POINTER,
              "H16D-12: GamepadObj::get_Vibration(noaccess)");
        CHECK(IGamepad_GetCurrentReading(gp, (GamepadReading *)g_noaccess) == E_POINTER,
              "H16D-12: GamepadObj::GetCurrentReading(noaccess)");

        /* H16D-7: from_controller upfront probe & post-AppCall rollback */
        if (gp_stat2) {
            IGameController *gc = NULL;
            if (SUCCEEDED(IGamepad_QueryInterface(gp, &IID_IGameController, (void **)&gc)) && gc) {
                CHECK(IGamepadStatics2_FromGameController(gp_stat2, gc, (IGamepad **)g_noaccess) == E_POINTER,
                      "H16D-7: FromGameController(noaccess)");
                IGameController_Release(gc);
            }
            void *out_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (out_page) {
                HostileGcProxy proxy = { { &g_hgc_vtbl }, (IInspectable *)gp, out_page, 1 };
                hr = IGamepadStatics2_FromGameController(gp_stat2, &proxy.iface, (IGamepad **)out_page);
                CHECK(hr == E_POINTER, "H16D-7: FromGameController post-QI rollback hr=0x%08lx", (unsigned long)hr);
                VirtualFree(out_page, 0, MEM_RELEASE);
            }
        }

        /* H16D-7: try_get_factory_controller + CustomControllerWrap::GetIids */
        IGameControllerFactoryManagerStatics *fm1 = NULL;
        IGameControllerFactoryManagerStatics2 *fm2 = NULL;
        if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.Custom.GameControllerFactoryManager",
                                  &IID_IGameControllerFactoryManagerStatics, (void **)&fm1)) && fm1) {
            IGameControllerFactoryManagerStatics_QueryInterface(
                fm1, &IID_IGameControllerFactoryManagerStatics2, (void **)&fm2);
            if (fm2) {
                CHECK(IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(
                          fm2, NULL, NULL, (IGameController **)g_noaccess) == E_POINTER,
                      "H16D-7: TryGetFactoryController(noaccess)");

                HostileInner hi = { { &g_hi_vtbl }, NULL, 1 };
                MiniFactory mf = { { &g_mf_vtbl }, &hi, 1 };
                IGameControllerFactoryManagerStatics_RegisterCustomFactoryForHardwareId(fm1, &mf.iface, 0x045E, 0x028E);
                IGameController *gc = NULL;
                if (SUCCEEDED(IGamepad_QueryInterface(gp, &IID_IGameController, (void **)&gc)) && gc) {
                    IGameController *wrap = NULL;
                    for (int t = 0; t < 60 && !wrap; t++) {
                        IGameControllerFactoryManagerStatics2_TryGetFactoryControllerFromGameController(
                            fm2, &mf.iface, gc, &wrap);
                        if (!wrap) Sleep(10);
                    }
                    CHECK(wrap != NULL, "H16D-7: got CustomControllerWrap");
                    if (wrap) {
                        void *g_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                        if (g_page) {
                            hi.protect_page = g_page;
                            ULONG ic = 99;
                            hr = IGameController_GetIids(wrap, &ic, (IID **)g_page);
                            CHECK(hr == E_POINTER, "H16D-7: CustomControllerWrap::GetIids rollback hr=0x%08lx",
                                  (unsigned long)hr);
                            hi.protect_page = NULL;
                            VirtualFree(g_page, 0, MEM_RELEASE);
                        }
                        IGameController_Release(wrap);
                    }
                    IGameController_Release(gc);
                }
                IGameControllerFactoryManagerStatics2_Release(fm2);
            }
            IGameControllerFactoryManagerStatics_Release(fm1);
        }
        IGamepad_Release(gp);
    }
    if (gp_stat2) IGamepadStatics2_Release(gp_stat2);
    IGamepadStatics_Release(gp_stat);

    /* H16D-12: RawGameController::GetCurrentReading */
    IRawGameControllerStatics *raw_stat = NULL;
    if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.RawGameController",
                              &IID_IRawGameControllerStatics, (void **)&raw_stat)) && raw_stat) {
        IVectorView_RawGameController *rv = NULL;
        if (SUCCEEDED(IRawGameControllerStatics_get_RawGameControllers(raw_stat, &rv)) && rv) {
            UINT32 n = 0;
            IVectorView_RawGameController_get_Size(rv, &n);
            if (n >= 1) {
                IRawGameController *rc = NULL;
                if (SUCCEEDED(IVectorView_RawGameController_GetAt(rv, 0, &rc)) && rc) {
                    INT32 nb = 0, ns = 0, na = 0;
                    IRawGameController_get_ButtonCount(rc, &nb);
                    IRawGameController_get_SwitchCount(rc, &ns);
                    IRawGameController_get_AxisCount(rc, &na);
                    boolean btns[64] = { 0 };
                    GameControllerSwitchPosition sws[8] = { 0 };
                    DOUBLE axes[16] = { 0 };
                    UINT64 ts = 0;
                    CHECK(IRawGameController_GetCurrentReading(rc, (UINT32)nb, btns, (UINT32)ns, sws,
                                                               (UINT32)na, axes, (UINT64 *)g_noaccess) == E_POINTER,
                          "H16D-12: RawObj::GetCurrentReading(ts=noaccess)");
                    if (nb > 0)
                        CHECK(IRawGameController_GetCurrentReading(rc, (UINT32)nb, (boolean *)g_noaccess,
                                                                   (UINT32)ns, sws, (UINT32)na, axes, &ts) == E_POINTER,
                              "H16D-12: RawObj::GetCurrentReading(buttons=noaccess)");
                    if (na > 0) {
                        CHECK(IRawGameController_GetCurrentReading(rc, (UINT32)nb, btns, (UINT32)ns, sws,
                                                                   (UINT32)na, (DOUBLE *)g_noaccess, &ts) == E_POINTER,
                              "H16D-12: RawObj::GetCurrentReading(axes=noaccess)");
                        CHECK(IRawGameController_GetCurrentReading(rc, (UINT32)nb, btns, (UINT32)ns, sws,
                                                                   0x40000001u, axes, &ts) == E_POINTER,
                              "H16D-12: RawObj::GetCurrentReading(axes overflow)");
                    }
                    IRawGameController_Release(rc);
                }
            }
            IVectorView_RawGameController_Release(rv);
        }
        IRawGameControllerStatics_Release(raw_stat);
    }

    /* H16D-12: RacingWheel::GetCurrentReading */
    IRacingWheelStatics *rw_stat = NULL;
    if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.RacingWheel",
                              &IID_IRacingWheelStatics, (void **)&rw_stat)) && rw_stat) {
        IVectorView_RacingWheel *wv = NULL;
        if (SUCCEEDED(IRacingWheelStatics_get_RacingWheels(rw_stat, &wv)) && wv) {
            UINT32 n = 0;
            IVectorView_RacingWheel_get_Size(wv, &n);
            CHECK(n >= 1, "H16D-12: saw >= 1 RacingWheel (%u)", (unsigned)n);
            if (n >= 1) {
                IRacingWheel *w = NULL;
                if (SUCCEEDED(IVectorView_RacingWheel_GetAt(wv, 0, &w)) && w) {
                    CHECK(IRacingWheel_GetCurrentReading(w, (RacingWheelReading *)g_noaccess) == E_POINTER,
                          "H16D-12: WheelObj::GetCurrentReading(noaccess)");
                    IRacingWheel_Release(w);
                }
            }
            IVectorView_RacingWheel_Release(wv);
        }
        IRacingWheelStatics_Release(rw_stat);
    }

    /* H16D-12: FlightStick::GetCurrentReading */
    IFlightStickStatics *fs_stat = NULL;
    if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.FlightStick",
                              &IID_IFlightStickStatics, (void **)&fs_stat)) && fs_stat) {
        IVectorView_FlightStick *fv = NULL;
        if (SUCCEEDED(IFlightStickStatics_get_FlightSticks(fs_stat, &fv)) && fv) {
            UINT32 n = 0;
            IVectorView_FlightStick_get_Size(fv, &n);
            CHECK(n >= 1, "H16D-12: saw >= 1 FlightStick (%u)", (unsigned)n);
            if (n >= 1) {
                IFlightStick *fs = NULL;
                if (SUCCEEDED(IVectorView_FlightStick_GetAt(fv, 0, &fs)) && fs) {
                    CHECK(IFlightStick_GetCurrentReading(fs, (FlightStickReading *)g_noaccess) == E_POINTER,
                          "H16D-12: StickObj::GetCurrentReading(noaccess)");
                    IFlightStick_Release(fs);
                }
            }
            IVectorView_FlightStick_Release(fv);
        }
        IFlightStickStatics_Release(fs_stat);
    }
}

/* =========================================================================
 * 10. H16D-8: WGI ForceFeedback tt_mem_writable probes
 * ========================================================================= */
static void test_h16d_8_wgi_ff_probes(void)
{
    /* EffectFactory QueryInterface & ActivateInstance */
    IActivationFactory *cf_af = NULL;
    if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect",
                              &IID_IActivationFactory, (void **)&cf_af)) && cf_af) {
        CHECK(IActivationFactory_QueryInterface(cf_af, &IID_IActivationFactory, (void **)g_noaccess) == E_POINTER,
              "H16D-8: EffectFactory::QI(noaccess)");
        CHECK(IActivationFactory_ActivateInstance(cf_af, (IInspectable **)g_noaccess) == E_POINTER,
              "H16D-8: EffectFactory::ActivateInstance(noaccess)");
        IActivationFactory_Release(cf_af);
    }

    /* PeriodicForceEffect::get_Kind & ConditionForceEffect::get_Kind & GetTrustLevel */
    IPeriodicForceEffectFactory *pf = NULL;
    if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.ForceFeedback.PeriodicForceEffect",
                              &IID_IPeriodicForceEffectFactory, (void **)&pf)) && pf) {
        CHECK(IPeriodicForceEffectFactory_CreateInstance(pf, PeriodicForceEffectKind_SineWave,
                                                         (IForceFeedbackEffect **)g_noaccess) == E_POINTER,
              "H16D-8: PeriodicFactory::CreateInstance(noaccess)");
        IForceFeedbackEffect *pfe = NULL;
        if (SUCCEEDED(IPeriodicForceEffectFactory_CreateInstance(pf, PeriodicForceEffectKind_SineWave, &pfe)) && pfe) {
            IPeriodicForceEffect *pe = NULL;
            if (SUCCEEDED(IForceFeedbackEffect_QueryInterface(pfe, &IID_IPeriodicForceEffect, (void **)&pe)) && pe) {
                CHECK(IPeriodicForceEffect_get_Kind(pe, (PeriodicForceEffectKind *)g_noaccess) == E_POINTER,
                      "H16D-8: Periodic::get_Kind(noaccess)");
                CHECK(IPeriodicForceEffect_GetTrustLevel(pe, (TrustLevel *)g_noaccess) == E_POINTER,
                      "H16D-8: trust(noaccess)");
                IPeriodicForceEffect_Release(pe);
            }
            IForceFeedbackEffect_Release(pfe);
        }
        IPeriodicForceEffectFactory_Release(pf);
    }
    IConditionForceEffectFactory *cf = NULL;
    if (SUCCEEDED(wgi_factory(L"Windows.Gaming.Input.ForceFeedback.ConditionForceEffect",
                              &IID_IConditionForceEffectFactory, (void **)&cf)) && cf) {
        IForceFeedbackEffect *cfe = NULL;
        if (SUCCEEDED(IConditionForceEffectFactory_CreateInstance(cf, ConditionForceEffectKind_Spring, &cfe)) && cfe) {
            IConditionForceEffect *ce = NULL;
            if (SUCCEEDED(IForceFeedbackEffect_QueryInterface(cfe, &IID_IConditionForceEffect, (void **)&ce)) && ce) {
                CHECK(IConditionForceEffect_get_Kind(ce, (ConditionForceEffectKind *)g_noaccess) == E_POINTER,
                      "H16D-8: Condition::get_Kind(noaccess)");
                IConditionForceEffect_Release(ce);
            }
            IForceFeedbackEffect_Release(cfe);
        }
        IConditionForceEffectFactory_Release(cf);
    }

    /* Motor: LoadEffectAsync, TryResetAsync (must not unload effects!), TryUnloadEffectAsync, AsyncOp Info/GetResults */
    IRacingWheelStatics *rw_stat = NULL;
    if (FAILED(wgi_factory(L"Windows.Gaming.Input.RacingWheel", &IID_IRacingWheelStatics, (void **)&rw_stat)) || !rw_stat)
        return;
    IVectorView_RacingWheel *wv = NULL;
    if (SUCCEEDED(IRacingWheelStatics_get_RacingWheels(rw_stat, &wv)) && wv) {
        UINT32 n = 0;
        IVectorView_RacingWheel_get_Size(wv, &n);
        if (n >= 1) {
            IRacingWheel *w = NULL;
            if (SUCCEEDED(IVectorView_RacingWheel_GetAt(wv, 0, &w)) && w) {
                IForceFeedbackMotor *motor = NULL;
                if (SUCCEEDED(IRacingWheel_get_WheelMotor(w, &motor)) && motor) {
                    IInspectable *inst = NULL;
                    HSTRING cls = NULL;
                    WindowsCreateString(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect",
                                        (UINT32)wcslen(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect"), &cls);
                    if (SUCCEEDED(RoActivateInstance(cls, &inst)) && inst) {
                        IForceFeedbackEffect *fx = NULL;
                        IInspectable_QueryInterface(inst, &IID_IForceFeedbackEffect, (void **)&fx);
                        IInspectable_Release(inst);
                        if (fx) {
                            CHECK(IForceFeedbackMotor_LoadEffectAsync(
                                      motor, fx, (IAsyncOperation_ForceFeedbackLoadEffectResult **)g_noaccess) == E_POINTER,
                                  "H16D-8: Motor::LoadEffectAsync(noaccess)");
                            IAsyncOperation_ForceFeedbackLoadEffectResult *lop = NULL;
                            CHECK(SUCCEEDED(IForceFeedbackMotor_LoadEffectAsync(motor, fx, &lop)) && lop,
                                  "H16D-8: Motor::LoadEffectAsync valid");
                            if (lop) {
                                CHECK(IAsyncOperation_ForceFeedbackLoadEffectResult_GetResults(
                                          lop, (ForceFeedbackLoadEffectResult *)g_noaccess) == E_POINTER,
                                      "H16D-8: AsyncOp::GetResults(noaccess)");
                                IAsyncInfo *ai = NULL;
                                if (SUCCEEDED(IAsyncOperation_ForceFeedbackLoadEffectResult_QueryInterface(
                                                  lop, &IID_IAsyncInfo, (void **)&ai)) && ai) {
                                    CHECK(IAsyncInfo_get_Id(ai, (UINT32 *)g_noaccess) == E_POINTER, "H16D-8: get_Id(noaccess)");
                                    CHECK(IAsyncInfo_get_Status(ai, (AsyncStatus *)g_noaccess) == E_POINTER, "H16D-8: get_Status(noaccess)");
                                    CHECK(IAsyncInfo_get_ErrorCode(ai, (HRESULT *)g_noaccess) == E_POINTER, "H16D-8: get_ErrorCode(noaccess)");
                                    IAsyncInfo_Release(ai);
                                }
                                IAsyncOperation_ForceFeedbackLoadEffectResult_Release(lop);
                            }
                            /* TryResetAsync(noaccess) must return E_POINTER WITHOUT unloading fx! */
                            CHECK(IForceFeedbackMotor_TryResetAsync(motor, (IAsyncOperation_boolean **)g_noaccess) == E_POINTER,
                                  "H16D-8: Motor::TryResetAsync(noaccess)");
                            CHECK(IForceFeedbackMotor_TryUnloadEffectAsync(motor, fx, (IAsyncOperation_boolean **)g_noaccess) == E_POINTER,
                                  "H16D-8: Motor::TryUnloadEffectAsync(noaccess)");
                            /* fx must STILL be loaded -> Start() succeeds (returns S_OK, not E_UNEXPECTED) */
                            CHECK(IForceFeedbackEffect_Start(fx) == S_OK,
                                  "H16D-8: effect remained loaded after failed TryResetAsync/TryUnloadEffectAsync");
                            IForceFeedbackEffect_Stop(fx);
                            IAsyncOperation_boolean *uop = NULL;
                            if (SUCCEEDED(IForceFeedbackMotor_TryUnloadEffectAsync(motor, fx, &uop)) && uop)
                                IAsyncOperation_boolean_Release(uop);
                            IForceFeedbackEffect_Release(fx);
                        }
                    }
                    WindowsDeleteString(cls);
                    IForceFeedbackMotor_Release(motor);
                }
                IRacingWheel_Release(w);
            }
        }
        IVectorView_RacingWheel_Release(wv);
    }
    IRacingWheelStatics_Release(rw_stat);
}

/* =========================================================================
 * 11. H16D-12 (DirectInput): unprobed guest pointers
 * ========================================================================= */
/* Minimal IDirectInputJoyConfig8 vtable layout (matches dinputd.h) */
typedef struct H16_JoyConfig8 H16_JoyConfig8;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H16_JoyConfig8 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H16_JoyConfig8 *);
    ULONG   (WINAPI *Release)(H16_JoyConfig8 *);
    HRESULT (WINAPI *Acquire)(H16_JoyConfig8 *);
    HRESULT (WINAPI *Unacquire)(H16_JoyConfig8 *);
    HRESULT (WINAPI *SetCooperativeLevel)(H16_JoyConfig8 *, HWND, DWORD);
    HRESULT (WINAPI *SendNotify)(H16_JoyConfig8 *);
    HRESULT (WINAPI *EnumTypes)(H16_JoyConfig8 *, void *, void *);
    HRESULT (WINAPI *GetTypeInfo)(H16_JoyConfig8 *, LPCWSTR, void *, DWORD);
    HRESULT (WINAPI *SetTypeInfo)(H16_JoyConfig8 *, LPCWSTR, const void *, DWORD, LPWSTR);
    HRESULT (WINAPI *DeleteType)(H16_JoyConfig8 *, LPCWSTR);
    HRESULT (WINAPI *GetConfig)(H16_JoyConfig8 *, UINT, void *, DWORD);
    HRESULT (WINAPI *SetConfig)(H16_JoyConfig8 *, UINT, const void *, DWORD);
    HRESULT (WINAPI *DeleteConfig)(H16_JoyConfig8 *, UINT);
    HRESULT (WINAPI *GetUserValues)(H16_JoyConfig8 *, void *, DWORD);
    HRESULT (WINAPI *SetUserValues)(H16_JoyConfig8 *, const void *, DWORD);
    HRESULT (WINAPI *AddNewHardware)(H16_JoyConfig8 *, HWND, REFGUID);
    HRESULT (WINAPI *OpenTypeKey)(H16_JoyConfig8 *, LPCWSTR, DWORD, HKEY *);
    HRESULT (WINAPI *OpenAppStatusKey)(H16_JoyConfig8 *, HKEY *);
} H16_JoyConfig8Vtbl;
struct H16_JoyConfig8 { H16_JoyConfig8Vtbl *lpVtbl; };
static const GUID IID_H16_JoyConfig8 = { 0xEB0D7DFA, 0x1990, 0x4F27, { 0xB4, 0xD6, 0xED, 0xF2, 0xEE, 0xC4, 0xA4, 0x4C } };

static void test_h16d_12_dinput_probes(void)
{
    IDirectInput8W *di = NULL;
    if (FAILED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                  &IID_IDirectInput8W, (void **)&di, NULL)) || !di)
        return;

    IDirectInputDevice8W *tmp = NULL;
    CHECK(IDirectInput8_CreateDevice(di, (const GUID *)g_noaccess, &tmp, NULL) == E_POINTER,
          "H16D-12: CreateDevice(g=noaccess)");
    CHECK(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, (LPDIRECTINPUTDEVICE8W *)g_noaccess, NULL) == E_POINTER,
          "H16D-12: CreateDevice(out=noaccess)");
    CHECK(IDirectInput8_GetDeviceStatus(di, (const GUID *)g_noaccess) == E_POINTER,
          "H16D-12: GetDeviceStatus(g=noaccess)");

    IDirectInputDevice8W *dev = NULL;
    if (SUCCEEDED(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &dev, NULL)) && dev) {
        CHECK(IDirectInputDevice8_Initialize(dev, GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                             (const GUID *)g_noaccess) == E_POINTER,
              "H16D-12: Device::Initialize(g=noaccess)");
        DIEFFECTINFOW ei;
        memset(&ei, 0, sizeof ei);
        ei.dwSize = sizeof ei;
        CHECK(IDirectInputDevice8_GetEffectInfo(dev, (LPDIEFFECTINFOW)g_noaccess, &GUID_ConstantForce) == E_POINTER,
              "H16D-12: GetEffectInfo(info=noaccess)");
        CHECK(IDirectInputDevice8_GetEffectInfo(dev, &ei, (const GUID *)g_noaccess) == E_POINTER,
              "H16D-12: GetEffectInfo(g=noaccess)");
        IDirectInputDevice8_Release(dev);
    }

    H16_JoyConfig8 *jc = NULL;
    if (SUCCEEDED(IDirectInput8_QueryInterface(di, &IID_H16_JoyConfig8, (void **)&jc)) && jc) {
        BYTE ro_buf[2092];
        memset(ro_buf, 0, sizeof ro_buf);
        *(DWORD *)ro_buf = 2092;
        CHECK(jc->lpVtbl->GetTypeInfo(jc, (LPCWSTR)g_noaccess, ro_buf, 1) == E_POINTER,
              "H16D-12: JoyConfig8::GetTypeInfo(type=noaccess)");
        CHECK(jc->lpVtbl->GetTypeInfo(jc, L"VID_045E&PID_028E", g_noaccess, 1) == E_POINTER,
              "H16D-12: JoyConfig8::GetTypeInfo(info=noaccess)");
        CHECK(jc->lpVtbl->GetConfig(jc, 0, g_noaccess, 1) == E_POINTER,
              "H16D-12: JoyConfig8::GetConfig(info=noaccess)");
        CHECK(jc->lpVtbl->GetUserValues(jc, g_noaccess, 1) == E_POINTER,
              "H16D-12: JoyConfig8::GetUserValues(uv=noaccess)");
        HKEY k = NULL;
        CHECK(jc->lpVtbl->OpenTypeKey(jc, (LPCWSTR)g_noaccess, KEY_READ, &k) == E_POINTER,
              "H16D-12: JoyConfig8::OpenTypeKey(type=noaccess)");
        CHECK(jc->lpVtbl->OpenTypeKey(jc, L"VID_045E&PID_028E", KEY_READ, (HKEY *)g_noaccess) == E_POINTER,
              "H16D-12: JoyConfig8::OpenTypeKey(key=noaccess)");
        CHECK(jc->lpVtbl->OpenAppStatusKey(jc, (HKEY *)g_noaccess) == E_POINTER,
              "H16D-12: JoyConfig8::OpenAppStatusKey(key=noaccess)");
        jc->lpVtbl->Release(jc);
    }
    IDirectInput8_Release(di);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--wrap")) {
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        int rc = run_ffb_wrap_child(argv[2]);
        CoUninitialize();
        return rc;
    }
    g_dir = argc > 1 ? argv[1] : ".";
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    RoInitialize(RO_INIT_MULTITHREADED);

    /* Non-crashing behavioral checks first (so golden prints failures clearly) */
    test_h16d_1_wgi_abi();
    test_h16d_2_load_kbd_ex();
    test_h16d_5_dinput_selfpin();
    test_h16d_10_dinput_ffb_pause();
    test_h16d_11_hid_ext_attrs();
    test_h16d_9_cursor_mt();

    /* Probe / NX / fault-safety checks */
    test_h16d_3_loadimage_probes();
    test_h16d_4_gameinput_callable();
    test_h16d_7_12_wgi_probes();
    test_h16d_8_wgi_ff_probes();
    test_h16d_12_dinput_probes();

    RoUninitialize();
    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (!fails) printf("TEST_H16D_INP_1440 OK\n");
    else printf("TEST_H16D_INP_1440 FAILED (%d)\n", fails);
    fflush(stdout);
    return fails ? 1 : 0;
}
