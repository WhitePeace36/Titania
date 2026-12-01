/* Windows.Gaming.Input (src/wgi.cpp, src/winrt.cpp) and winmm joysticks (src/winmm_joy.cpp) on
 * synthetic controllers (tests/fake_gi.py: an Xbox 360 pad, then a flight stick and a racing wheel),
 * through the SDK's windows.gaming.input.h and mmsystem.h. */
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Gaming_Input
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <xinput.h>
#include <stdlib.h>
#include <errno.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { HRESULT hr_ = (expr); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #expr, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static void touch(const char *f) { HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }

static HRESULT factory(const WCHAR *cls, REFIID iid, void **out)
{
    HSTRING s = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
    HRESULT hr = RoGetActivationFactory(s, iid, out);
    WindowsDeleteString(s);
    return hr;
}
static int class_is(IInspectable *o, const WCHAR *name)
{
    HSTRING s = NULL;
    if (IInspectable_GetRuntimeClassName(o, &s) != S_OK) return 0;
    int r = !wcscmp(WindowsGetStringRawBuffer(s, NULL), name);
    WindowsDeleteString(s);
    return r;
}
static int has_iface(void *o, REFIID iid)
{
    IUnknown *u = NULL;
    if (IUnknown_QueryInterface((IUnknown *)o, iid, (void **)&u) != S_OK) return 0;
    IUnknown_Release(u);
    return 1;
}

/* ------------------------------------------------------------------ event handlers */
typedef struct { IEventHandler_IInspectable iface; volatile LONG calls; IInspectable *last; LONG refs; } Handler;
static HRESULT WINAPI h_qi(IEventHandler_IInspectable *This, REFIID iid, void **out) { *out = This; IEventHandler_IInspectable_AddRef(This); (void)iid; return S_OK; }
static ULONG WINAPI h_addref(IEventHandler_IInspectable *This) { return InterlockedIncrement(&((Handler *)This)->refs); }
static ULONG WINAPI h_release(IEventHandler_IInspectable *This) { return InterlockedDecrement(&((Handler *)This)->refs); }
static HRESULT WINAPI h_invoke(IEventHandler_IInspectable *This, IInspectable *sender, IInspectable *args)
{
    Handler *h = (Handler *)This;
    CHECK(sender == NULL && args != NULL);
    if (h->last) IInspectable_Release(h->last);
    IInspectable_AddRef(args);
    h->last = args;
    InterlockedIncrement(&h->calls);
    return S_OK;
}
static IEventHandler_IInspectableVtbl h_vtbl = { h_qi, h_addref, h_release, h_invoke };
static Handler pad_added = { { &h_vtbl } }, pad_removed = { { &h_vtbl } }, raw_added = { { &h_vtbl } }, raw_removed = { { &h_vtbl } };
static int wait_calls(volatile LONG *c, LONG n, DWORD ms) { DWORD t0 = GetTickCount(); while (*c < n && GetTickCount() - t0 < ms) Sleep(10); return *c >= n; }

/* ------------------------------------------------------------------ RoGetActivationFactory and the statics */

static IGamepadStatics *pads;
static IGamepadStatics2 *pads2;
static IRawGameControllerStatics *raws;
static IRacingWheelStatics *wheels;
static IRacingWheelStatics2 *wheels2;
static IFlightStickStatics *sticks;
static IArcadeStickStatics *arcades;
static EventRegistrationToken t_pad_added, t_pad_removed, t_raw_added, t_raw_removed;

static void test_activation(void)
{
    HSTRING s = NULL;
    IActivationFactory *af = NULL;
    IInspectable *insp = (IInspectable *)1;
    void *p = (void *)1;
    CHECK_HR(RoGetActivationFactory(NULL, &IID_IGamepadStatics, &p), E_INVALIDARG);
    WindowsCreateString(L"Windows.Gaming.Input.Nothing", 28, &s);
    CHECK_HR(RoGetActivationFactory(s, &IID_IActivationFactory, &p), REGDB_E_CLASSNOTREG);
    CHECK(p == NULL);
    CHECK_HR(RoActivateInstance(s, &insp), REGDB_E_CLASSNOTREG);
    CHECK(insp == NULL);
    WindowsDeleteString(s);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IGamepadStatics, (void **)&pads), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IGamepadStatics2, (void **)&pads2), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IRawGameControllerStatics, &p), E_NOINTERFACE);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_RawGameController, &IID_IRawGameControllerStatics, (void **)&raws), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_RacingWheel, &IID_IRacingWheelStatics, (void **)&wheels), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_RacingWheel, &IID_IRacingWheelStatics2, (void **)&wheels2), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_FlightStick, &IID_IFlightStickStatics, (void **)&sticks), S_OK);
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_ArcadeStick, &IID_IArcadeStickStatics, (void **)&arcades), S_OK);
    /* the factory: static classes cannot be activated */
    CHECK_HR(factory(RuntimeClass_Windows_Gaming_Input_Gamepad, &IID_IActivationFactory, (void **)&af), S_OK);
    if (af) {
        CHECK(class_is((IInspectable *)af, L"Windows.Gaming.Input.Gamepad"));
        CHECK(has_iface(af, &IID_IAgileObject) && has_iface(af, &IID_IInspectable));
        ULONG n = 0; IID *iids = NULL; TrustLevel tl = 7;
        CHECK_HR(IActivationFactory_GetIids(af, &n, &iids), S_OK);
        CHECK(n == 3 && iids && IsEqualGUID(&iids[1], &IID_IGamepadStatics));
        CoTaskMemFree(iids);
        CHECK_HR(IActivationFactory_GetTrustLevel(af, &tl), S_OK);
        CHECK(tl == BaseTrust);
        CHECK_HR(IActivationFactory_ActivateInstance(af, &insp), E_NOTIMPL);
        IActivationFactory_Release(af);
    }
    WindowsCreateString(RuntimeClass_Windows_Gaming_Input_Gamepad, (UINT32)wcslen(RuntimeClass_Windows_Gaming_Input_Gamepad), &s);
    CHECK_HR(RoActivateInstance(s, &insp), E_NOTIMPL);
    WindowsDeleteString(s);
}

static void test_empty_and_events(void)
{
    IVectorView_Gamepad *v = NULL;
    IGamepad *g = (IGamepad *)1;
    UINT32 n = 7, idx = 9;
    boolean found = 1;
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, NULL), E_POINTER);
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, &v), S_OK);
    if (v) {
        CHECK_HR(IVectorView_Gamepad_get_Size(v, &n), S_OK);
        CHECK(n == 0);
        CHECK_HR(IVectorView_Gamepad_GetAt(v, 0, &g), E_BOUNDS);
        CHECK(g == NULL);
        CHECK_HR(IVectorView_Gamepad_IndexOf(v, NULL, &idx, &found), S_OK);
        CHECK(idx == 0 && !found);
        CHECK_HR(IVectorView_Gamepad_GetMany(v, 1, 1, NULL, &n), E_POINTER);
        CHECK_HR(IVectorView_Gamepad_GetMany(v, 1, 0, NULL, &n), E_BOUNDS);
        IVectorView_Gamepad_Release(v);
    }
    CHECK_HR(IGamepadStatics_add_GamepadAdded(pads, NULL, &t_pad_added), E_INVALIDARG);
    CHECK_HR(IGamepadStatics_add_GamepadAdded(pads, (IEventHandler_Gamepad *)&pad_added.iface, &t_pad_added), S_OK);
    CHECK_HR(IGamepadStatics_add_GamepadRemoved(pads, (IEventHandler_Gamepad *)&pad_removed.iface, &t_pad_removed), S_OK);
    CHECK_HR(IRawGameControllerStatics_add_RawGameControllerAdded(raws, (IEventHandler_RawGameController *)&raw_added.iface, &t_raw_added), S_OK);
    CHECK_HR(IRawGameControllerStatics_add_RawGameControllerRemoved(raws, (IEventHandler_RawGameController *)&raw_removed.iface, &t_raw_removed), S_OK);
    CHECK(t_pad_added.value && t_pad_removed.value && t_pad_added.value != t_pad_removed.value);
    EventRegistrationToken bogus = { 0x7fffffff };
    CHECK_HR(IGamepadStatics_remove_GamepadAdded(pads, bogus), S_OK);   /* unknown tokens are ignored */
    CHECK(pad_added.refs == 1);   /* the statics keep a reference */
    /* winmm: nothing connected yet */
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    JOYCAPSW jc;
    CHECK(joyGetNumDevs() == 16);
    CHECK(joyGetPosEx(0, &ji) == JOYERR_UNPLUGGED);
    CHECK(joyGetDevCapsW(0, &jc, sizeof jc) == JOYERR_PARMS);
    CHECK(joyGetPosEx(16, &ji) == JOYERR_PARMS);
}

/* ------------------------------------------------------------------ the gamepad */

static IGamepad *gamepad;
static IRawGameController *pad_raw;

static void test_gamepad(void)
{
    CHECK(wait_calls(&pad_added.calls, 1, 10000) && wait_calls(&raw_added.calls, 1, 3000));
    if (!pad_added.last || !raw_added.last) return;
    CHECK_HR(IInspectable_QueryInterface(pad_added.last, &IID_IGamepad, (void **)&gamepad), S_OK);
    CHECK_HR(IInspectable_QueryInterface(raw_added.last, &IID_IRawGameController, (void **)&pad_raw), S_OK);
    if (!gamepad || !pad_raw) return;
    /* the list now has it, the same object */
    IVectorView_Gamepad *v = NULL;
    IGamepad *g = NULL;
    UINT32 n = 0, idx = 9;
    boolean found = 0;
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, &v), S_OK);
    CHECK_HR(IVectorView_Gamepad_get_Size(v, &n), S_OK);
    CHECK(n == 1);
    CHECK_HR(IVectorView_Gamepad_GetAt(v, 0, &g), S_OK);
    CHECK(g == gamepad);
    if (g) IGamepad_Release(g);
    CHECK_HR(IVectorView_Gamepad_IndexOf(v, gamepad, &idx, &found), S_OK);
    CHECK(found && idx == 0);
    IIterable_Gamepad *it = NULL;
    IIterator_Gamepad *iter = NULL;
    boolean has = 0;
    CHECK_HR(IVectorView_Gamepad_QueryInterface(v, &IID_IIterable_Gamepad, (void **)&it), S_OK);
    if (it) {
        CHECK_HR(IIterable_Gamepad_First(it, &iter), S_OK);
        if (iter) {
            CHECK_HR(IIterator_Gamepad_get_HasCurrent(iter, &has), S_OK);
            CHECK(has);
            CHECK_HR(IIterator_Gamepad_get_Current(iter, &g), S_OK);
            CHECK(g == gamepad);
            if (g) IGamepad_Release(g);
            CHECK_HR(IIterator_Gamepad_MoveNext(iter, &has), S_OK);
            CHECK(!has);
            CHECK_HR(IIterator_Gamepad_get_Current(iter, &g), E_BOUNDS);
            IIterator_Gamepad_Release(iter);
        }
        IIterable_Gamepad_Release(it);
    }
    IVectorView_Gamepad_Release(v);
    /* interfaces and identity */
    CHECK(class_is((IInspectable *)gamepad, L"Windows.Gaming.Input.Gamepad"));
    CHECK(class_is((IInspectable *)pad_raw, L"Windows.Gaming.Input.RawGameController"));
    CHECK(has_iface(gamepad, &IID_IGamepad2) && has_iface(gamepad, &IID_IGameController) && has_iface(gamepad, &IID_IGameControllerBatteryInfo));
    CHECK(has_iface(gamepad, &IID_IAgileObject) && !has_iface(gamepad, &IID_IRawGameController));
    CHECK(has_iface(pad_raw, &IID_IRawGameController2) && !has_iface(pad_raw, &IID_IGamepad));
    IGameController *gc = NULL;
    IGamepad *from = (IGamepad *)1;
    IRawGameController *rfrom = NULL;
    CHECK_HR(IGamepad_QueryInterface(gamepad, &IID_IGameController, (void **)&gc), S_OK);
    if (gc) {
        boolean wireless = 1;
        IHeadset *hs = (IHeadset *)1;
        CHECK_HR(IGameController_get_IsWireless(gc, &wireless), S_OK);
        CHECK(!wireless);
        CHECK_HR(IGameController_get_Headset(gc, &hs), S_OK);
        CHECK(hs == NULL);
        CHECK_HR(IGameController_get_IsWireless(gc, NULL), E_POINTER);
        CHECK_HR(IGamepadStatics2_FromGameController(pads2, gc, &from), S_OK);
        CHECK(from == gamepad);
        if (from) IGamepad_Release(from);
        CHECK_HR(IRawGameControllerStatics_FromGameController(raws, gc, &rfrom), S_OK);
        CHECK(rfrom == pad_raw);   /* the same device's raw controller */
        if (rfrom) IRawGameController_Release(rfrom);
        IRacingWheel *w = (IRacingWheel *)1;
        CHECK_HR(IRacingWheelStatics2_FromGameController(wheels2, gc, &w), S_OK);
        CHECK(w == NULL);   /* a gamepad is no racing wheel */
        IGameController_Release(gc);
    }
    CHECK_HR(IGamepadStatics2_FromGameController(pads2, NULL, &from), E_INVALIDARG);
    /* battery: the pad's power supply (tests/fake_gi.py), not the system's battery */
    IGameControllerBatteryInfo *bi = NULL;
    __x_ABI_CWindows_CDevices_CPower_CIBatteryReport *br = NULL;
    CHECK_HR(IGamepad_QueryInterface(gamepad, &IID_IGameControllerBatteryInfo, (void **)&bi), S_OK);
    if (bi) {
        CHECK_HR(IGameControllerBatteryInfo_TryGetBatteryReport(bi, NULL), E_POINTER);
        CHECK_HR(IGameControllerBatteryInfo_TryGetBatteryReport(bi, &br), S_OK);
        CHECK(br != NULL);
        if (br) {
            __x_ABI_CWindows_CSystem_CPower_CBatteryStatus st = 0;
            __FIReference_1_INT32 *ref = NULL;
            INT32 v = 0;
            CHECK(class_is((IInspectable *)br, L"Windows.Devices.Power.BatteryReport"));
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_Status(br, &st), S_OK);
            CHECK(st == BatteryStatus_Discharging);
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_RemainingCapacityInMilliwattHours(br, &ref), S_OK);
            CHECK(ref && __FIReference_1_INT32_get_Value(ref, &v) == S_OK && v == 73);
            if (ref) __FIReference_1_INT32_Release(ref);
            ref = NULL;
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_FullChargeCapacityInMilliwattHours(br, &ref), S_OK);
            CHECK(ref && __FIReference_1_INT32_get_Value(ref, &v) == S_OK && v == 100);   /* a percentage: relative values */
            if (ref) __FIReference_1_INT32_Release(ref);
            ref = (void *)1;
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_ChargeRateInMilliwatts(br, &ref), S_OK);
            CHECK(ref == NULL);   /* not reported by the driver */
            CHECK_HR(__x_ABI_CWindows_CDevices_CPower_CIBatteryReport_get_Status(br, NULL), E_POINTER);
            __x_ABI_CWindows_CDevices_CPower_CIBatteryReport_Release(br);
        }
        IGameControllerBatteryInfo_Release(bi);
    }
    /* the same battery through XInput: a rechargeable at 73% is BATTERY_TYPE_NIMH, full (bug: always
     * wired and full). The reading comes from a battery thread: the call returns the last one and
     * asks for a new one when it is a second old, so a changed charge (20%: low) shows on a later
     * call, never on the one that asked (bug: that call read sysfs itself, on the game's thread,
     * where a controller's battery property can block on a device round trip) */
    {
        XINPUT_BATTERY_INFORMATION xb = { 0xcc, 0xcc };
        DWORD t0 = GetTickCount();
        while ((XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) != 0 || xb.BatteryType != BATTERY_TYPE_NIMH) && GetTickCount() - t0 < 3000) Sleep(10);
        CHECK(xb.BatteryType == BATTERY_TYPE_NIMH && xb.BatteryLevel == BATTERY_LEVEL_FULL);
        char cap[MAX_PATH], stp[MAX_PATH]; const char *root = getenv("TITANIA_SYSFS");
        snprintf(cap, sizeof cap, "Z:%s/sys/class/power_supply/pad-battery/capacity", root ? root : "/nonexistent");
        snprintf(stp, sizeof stp, "Z:%s/sys/class/power_supply/pad-battery/status", root ? root : "/nonexistent");
        for (char *c = cap; *c; c++) if (*c == '/') *c = '\\';
        for (char *c = stp; *c; c++) if (*c == '/') *c = '\\';
        FILE *f = fopen(cap, "w");
        CHECK(f != NULL);
        if (!f) printf("  cannot write %s (errno %d)\n", cap, errno);
        if (f) {
            fputs("20\n", f); fclose(f);
            CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryLevel == BATTERY_LEVEL_FULL);   /* kept for a second */
            Sleep(1100);
            CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryLevel == BATTERY_LEVEL_FULL);   /* asks, gets the old one */
            t0 = GetTickCount();
            while (XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryLevel != BATTERY_LEVEL_LOW && GetTickCount() - t0 < 3000) Sleep(10);
            CHECK(xb.BatteryType == BATTERY_TYPE_NIMH && xb.BatteryLevel == BATTERY_LEVEL_LOW);
            /* charging on its USB cable (the fake pad's bus): wired and full, as XInput on Windows
             * reports a cabled pad (bug: NiMH with its charge) */
            if ((f = fopen(stp, "wb"))) { fputs("Charging\n", f); fclose(f); }
            Sleep(1100);
            t0 = GetTickCount();
            while (XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &xb) == 0 && xb.BatteryType != BATTERY_TYPE_WIRED && GetTickCount() - t0 < 3000) Sleep(10);
            CHECK(xb.BatteryType == BATTERY_TYPE_WIRED && xb.BatteryLevel == BATTERY_LEVEL_FULL);
            if (xb.BatteryType != BATTERY_TYPE_WIRED) printf("  charging on USB: type %u level %u\n", xb.BatteryType, xb.BatteryLevel);
            if ((f = fopen(stp, "wb"))) { fputs("Discharging\n", f); fclose(f); }
            if ((f = fopen(cap, "w"))) { fputs("73\n", f); fclose(f); }
        }
    }
    /* the reading: A and Menu, left stick right/up, left trigger, d-pad left */
    GamepadReading r;
    DWORD t0 = GetTickCount();
    memset(&r, 0, sizeof r);
    while (GetTickCount() - t0 < 5000 && !(r.Buttons & GamepadButtons_A)) { IGamepad_GetCurrentReading(gamepad, &r); Sleep(10); }
    {   /* the reading's time stamp: microseconds on QueryPerformanceCounter's clock, also after the host was
         * suspended (the runner simulates an hour of it; bug: CLOCK_MONOTONIC, behind by the suspended time) */
        LARGE_INTEGER qa, qb; GamepadReading r2;
        QueryPerformanceCounter(&qa); IGamepad_GetCurrentReading(gamepad, &r2); QueryPerformanceCounter(&qb);
        CHECK(r2.Timestamp >= (UINT64)qa.QuadPart / 10 && r2.Timestamp <= (UINT64)qb.QuadPart / 10);
        CHECK(r2.Timestamp >= r.Timestamp);
    }
    CHECK_HR(IGamepad_GetCurrentReading(gamepad, NULL), E_POINTER);
    printf("gamepad: buttons %#x lx %.3f ly %.3f lt %.3f\n", r.Buttons, r.LeftThumbstickX, r.LeftThumbstickY, r.LeftTrigger);
    CHECK(r.Buttons == (GamepadButtons_A | GamepadButtons_Menu | GamepadButtons_DPadLeft));
    CHECK(r.LeftThumbstickX == 1.0 && r.LeftThumbstickY == 1.0 && r.LeftTrigger == 1.0 && r.RightTrigger == 0.0);
    CHECK(fabs(r.RightThumbstickX) < 1e-4 && r.Timestamp != 0);
    /* labels (an Xbox pad) */
    IGamepad2 *g2 = NULL;
    GameControllerButtonLabel lab = 99;
    CHECK_HR(IGamepad_QueryInterface(gamepad, &IID_IGamepad2, (void **)&g2), S_OK);
    if (g2) {
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_A, &lab), S_OK);
        CHECK(lab == GameControllerButtonLabel_XboxA);
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_Menu, &lab), S_OK);
        CHECK(lab == GameControllerButtonLabel_XboxMenu);
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_A | GamepadButtons_B, &lab), E_INVALIDARG);
        CHECK_HR(IGamepad2_GetButtonLabel(g2, GamepadButtons_None, &lab), E_INVALIDARG);
        IGamepad2_Release(g2);
    }
    /* raw view of the pad: the DirectInput numbering */
    INT32 na = 0, nb = 0, ns = 0;
    UINT16 vid = 0, pid = 0;
    IRawGameController_get_AxisCount(pad_raw, &na);
    IRawGameController_get_ButtonCount(pad_raw, &nb);
    IRawGameController_get_SwitchCount(pad_raw, &ns);
    IRawGameController_get_HardwareVendorId(pad_raw, &vid);
    IRawGameController_get_HardwareProductId(pad_raw, &pid);
    CHECK(na == 6 && nb == 11 && ns == 1 && vid == 0x045E && pid == 0x028E);
    boolean btn[11]; GameControllerSwitchPosition sw[1]; DOUBLE ax[6]; UINT64 ts = 0;
    CHECK_HR(IRawGameController_GetCurrentReading(pad_raw, 11, btn, 1, sw, 6, ax, &ts), S_OK);
    CHECK(btn[0] && !btn[1] && btn[7] && sw[0] == GameControllerSwitchPosition_Left && ax[0] == 1.0 && ax[1] == 0.0 && ax[2] == 1.0 && ts);
    CHECK_HR(IRawGameController_GetCurrentReading(pad_raw, 10, btn, 1, sw, 6, ax, &ts), E_INVALIDARG);   /* arrays too small */
    CHECK_HR(IRawGameController_GetCurrentReading(pad_raw, 11, btn, 1, sw, 6, ax, NULL), E_POINTER);
    GameControllerSwitchKind kind = 7;
    CHECK_HR(IRawGameController_GetSwitchKind(pad_raw, 0, &kind), S_OK);
    CHECK(kind == GameControllerSwitchKind_EightWay);
    CHECK_HR(IRawGameController_GetSwitchKind(pad_raw, 1, &kind), E_INVALIDARG);
    CHECK_HR(IRawGameController_GetButtonLabel(pad_raw, 0, &lab), S_OK);
    CHECK_HR(IRawGameController_GetButtonLabel(pad_raw, 11, &lab), E_INVALIDARG);
    IVectorView_ForceFeedbackMotor *motors = NULL;
    CHECK_HR(IRawGameController_get_ForceFeedbackMotors(pad_raw, &motors), S_OK);
    if (motors) { CHECK_HR(IVectorView_ForceFeedbackMotor_get_Size(motors, &n), S_OK); CHECK(n == 0); IVectorView_ForceFeedbackMotor_Release(motors); }
    IRawGameController2 *r2 = NULL;
    HSTRING str = NULL;
    CHECK_HR(IRawGameController_QueryInterface(pad_raw, &IID_IRawGameController2, (void **)&r2), S_OK);
    if (r2) {
        CHECK_HR(IRawGameController2_get_DisplayName(r2, &str), S_OK);
        CHECK(!wcscmp(WindowsGetStringRawBuffer(str, NULL), L"Microsoft X-Box 360 pad"));
        WindowsDeleteString(str);
        CHECK_HR(IRawGameController2_get_NonRoamableId(r2, &str), S_OK);
        CHECK(!wcsncmp(WindowsGetStringRawBuffer(str, NULL), L"{wgi/nrid/", 10));
        WindowsDeleteString(str);
        CHECK_HR(IRawGameController2_get_DisplayName(r2, NULL), E_POINTER);
        IRawGameController2_Release(r2);
    }
    /* vibration: the rumble motors (the runner checks the request arrived); trigger values read back */
    GamepadVibration vib = { 0.5, 0.25, 0.75, 1.5 }, got;
    CHECK_HR(IGamepad_put_Vibration(gamepad, vib), S_OK);
    CHECK_HR(IGamepad_get_Vibration(gamepad, &got), S_OK);
    CHECK(got.LeftMotor == 0.5 && got.RightMotor == 0.25 && got.LeftTrigger == 0.75 && got.RightTrigger == 1.0);   /* clamped */
    CHECK_HR(IGamepad_get_Vibration(gamepad, NULL), E_POINTER);
    /* winmm: the pad is joystick 1 */
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL | JOY_RETURNPOVCTS };
    CHECK(joyGetPosEx(0, &ji) == JOYERR_NOERROR);
    CHECK(ji.dwXpos == 65535 && ji.dwYpos == 0 && ji.dwZpos == 65535 && ji.dwButtons == 0x81 && ji.dwButtonNumber == 2 && ji.dwPOV == 27000);
}

/* ------------------------------------------------------------------ flight stick, wheel, winmm */

static LONG msgs_move, msgs_down;
static DWORD down_wparam, move_lparam;
static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == MM_JOY2MOVE) { msgs_move++; move_lparam = (DWORD)l; }
    if (m == MM_JOY2BUTTONDOWN) { msgs_down++; down_wparam = (DWORD)w; }
    return DefWindowProcW(h, m, w, l);
}

static void test_stick_wheel_winmm(void)
{
    UINT32 n = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 10000 && raw_added.calls < 3) Sleep(10);
    CHECK(raw_added.calls == 3 && pad_added.calls == 1);   /* stick and wheel are no gamepads */
    IVectorView_FlightStick *fv = NULL;
    IVectorView_RacingWheel *wv = NULL;
    IVectorView_ArcadeStick *av = NULL;
    IFlightStick *fs = NULL;
    IRacingWheel *rw = NULL;
    CHECK_HR(IFlightStickStatics_get_FlightSticks(sticks, &fv), S_OK);
    CHECK_HR(IRacingWheelStatics_get_RacingWheels(wheels, &wv), S_OK);
    CHECK_HR(IArcadeStickStatics_get_ArcadeSticks(arcades, &av), S_OK);
    if (av) { IVectorView_ArcadeStick_get_Size(av, &n); CHECK(n == 0); IVectorView_ArcadeStick_Release(av); }
    if (fv) { IVectorView_FlightStick_get_Size(fv, &n); CHECK(n == 1); IVectorView_FlightStick_GetAt(fv, 0, &fs); IVectorView_FlightStick_Release(fv); }
    if (wv) { IVectorView_RacingWheel_get_Size(wv, &n); CHECK(n == 1); IVectorView_RacingWheel_GetAt(wv, 0, &rw); IVectorView_RacingWheel_Release(wv); }
    if (fs) {
        FlightStickReading r = { 0 };
        GameControllerSwitchKind k = 0;
        CHECK(class_is((IInspectable *)fs, L"Windows.Gaming.Input.FlightStick"));
        CHECK_HR(IFlightStick_get_HatSwitchKind(fs, &k), S_OK);
        CHECK(k == GameControllerSwitchKind_EightWay);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 3000 && !(r.Buttons & FlightStickButtons_FirePrimary)) { IFlightStick_GetCurrentReading(fs, &r); Sleep(10); }
        printf("flight stick: buttons %#x hat %d roll %.3f pitch %.3f yaw %.3f throttle %.3f\n", r.Buttons, r.HatSwitch, r.Roll, r.Pitch, r.Yaw, r.Throttle);
        CHECK(r.Buttons == FlightStickButtons_FirePrimary && r.HatSwitch == GameControllerSwitchPosition_UpRight);
        CHECK(r.Roll == 1.0 && fabs(r.Pitch) < 1e-3 && r.Yaw == 1.0 && r.Throttle == 1.0);
        CHECK_HR(IFlightStick_GetCurrentReading(fs, NULL), E_POINTER);
        IFlightStick_Release(fs);
    }
    if (rw) {
        RacingWheelReading r = { 0 };
        boolean b = 1;
        DOUBLE angle = 0;
        __x_ABI_CWindows_CGaming_CInput_CForceFeedback_CIForceFeedbackMotor *motor = (void *)1;
        CHECK(class_is((IInspectable *)rw, L"Windows.Gaming.Input.RacingWheel"));
        CHECK_HR(IRacingWheel_get_HasClutch(rw, &b), S_OK);
        CHECK(!b);
        CHECK_HR(IRacingWheel_get_MaxWheelAngle(rw, &angle), S_OK);
        CHECK(angle > 0);
        CHECK_HR(IRacingWheel_get_WheelMotor(rw, &motor), S_OK);
        CHECK(motor == NULL);
        t0 = GetTickCount();
        while (GetTickCount() - t0 < 3000 && !(r.Buttons & RacingWheelButtons_NextGear)) { IRacingWheel_GetCurrentReading(rw, &r); Sleep(10); }
        printf("racing wheel: buttons %#x wheel %.3f throttle %.3f brake %.3f\n", r.Buttons, r.Wheel, r.Throttle, r.Brake);
        CHECK(r.Buttons == (RacingWheelButtons_NextGear | RacingWheelButtons_DPadDown | RacingWheelButtons_Button2));
        CHECK(r.Wheel == -1.0 && r.Throttle == 1.0 && r.Brake == 0.0);
        CHECK_HR(IRacingWheel_GetButtonLabel(rw, RacingWheelButtons_Button1 | RacingWheelButtons_Button2, NULL), E_POINTER);
        IRacingWheel_Release(rw);
    }
    /* winmm: stick = joystick 2, wheel = joystick 3 */
    JOYCAPSW c;
    JOYCAPSA ca;
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    JOYINFO jp;
    UINT th = 9;
    CHECK(joyGetDevCapsW(1, NULL, sizeof c) == MMSYSERR_INVALPARAM);
    CHECK(joyGetDevCapsW(1, &c, sizeof c - 1) == JOYERR_PARMS);
    CHECK(joyGetDevCapsW(1, &c, sizeof c) == JOYERR_NOERROR);
    CHECK(c.wMid == 0x046D && c.wPid == 0xC215 && !wcscmp(c.szPname, L"Titania Test Stick") && c.wNumButtons == 3 && c.wNumAxes == 4);
    CHECK(c.wCaps == (JOYCAPS_HASZ | JOYCAPS_HASR | JOYCAPS_HASPOV | JOYCAPS_POV4DIR | JOYCAPS_POVCTS) && c.wXmax == 65535 && c.wMaxButtons == 32);
    CHECK(joyGetDevCapsA(2, &ca, sizeof ca) == JOYERR_NOERROR);
    CHECK(!strcmp(ca.szPname, "Titania Test Racing Wheel") && !strcmp(ca.szRegKey, "DINPUT.DLL"));
    CHECK(joyGetDevCapsW((UINT_PTR)-1, &c, sizeof c) == JOYERR_NOERROR && !wcscmp(c.szRegKey, L"DINPUT.DLL"));
    CHECK(joyGetPosEx(1, NULL) == MMSYSERR_INVALPARAM);
    ji.dwSize = 8;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_PARMS);
    ji.dwSize = sizeof ji;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR);
    CHECK(ji.dwXpos == 65535 && ji.dwZpos == 65535 && ji.dwRpos == 65535 && ji.dwButtons == 1 && ji.dwPOV == 0);   /* up-right in four directions: up */
    ji.dwFlags = JOY_RETURNPOV | JOY_RETURNPOVCTS;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR && ji.dwPOV == 4500);
    ji.dwFlags = JOY_RETURNX | JOY_RETURNRAWDATA;
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR && ji.dwXpos == 65535);   /* raw: offset from the minimum */
    CHECK(joyGetPos(2, &jp) == JOYERR_NOERROR && jp.wXpos == 0 && jp.wZpos == 65535 && jp.wButtons == 2);
    CHECK(joyGetPos(2, NULL) == MMSYSERR_INVALPARAM);
    CHECK(joySetThreshold(1, 70000) == MMSYSERR_INVALPARAM);
    CHECK(joySetThreshold(1, 100) == JOYERR_NOERROR);
    CHECK(joyGetThreshold(1, &th) == JOYERR_NOERROR && th == 100);
    CHECK(joyGetThreshold(16, &th) == JOYERR_PARMS);
    /* capture: MM_JOY2MOVE and MM_JOY2BUTTONDOWN to a window */
    WNDCLASSW wc = { 0, wndproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"gijoy" };
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowW(L"gijoy", L"gi", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(joySetCapture(NULL, 1, 20, TRUE) == JOYERR_PARMS);
    CHECK(joySetCapture(hwnd, 2, 20, TRUE) == JOYERR_PARMS);   /* messages exist for joysticks 1 and 2 */
    CHECK(joySetCapture(hwnd, 1, 20, TRUE) == JOYERR_NOERROR);
    CHECK(joySetCapture(hwnd, 1, 20, TRUE) == JOYERR_NOCANDO);   /* already captured */
    touch("gi-capture");
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000 && !(msgs_move && msgs_down)) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(5);
    }
    printf("capture: %ld move, %ld button-down (wParam %#lx)\n", msgs_move, msgs_down, down_wparam);
    CHECK(msgs_move >= 1 && LOWORD(move_lparam) == 0);   /* moved to the left; "changed": not every period */
    CHECK(msgs_down == 1 && down_wparam == ((JOY_BUTTON2CHG) | JOY_BUTTON1 | JOY_BUTTON2));
    CHECK(joyReleaseCapture(1) == JOYERR_NOERROR);
    CHECK(joyReleaseCapture(16) == JOYERR_PARMS);
    DestroyWindow(hwnd);
}

static void test_unplug(void)
{
    touch("gi-unplug");
    CHECK(wait_calls(&pad_removed.calls, 1, 5000) && wait_calls(&raw_removed.calls, 1, 3000));
    CHECK(pad_removed.last == (IInspectable *)gamepad);   /* the same object */
    IVectorView_Gamepad *v = NULL;
    UINT32 n = 9;
    CHECK_HR(IGamepadStatics_get_Gamepads(pads, &v), S_OK);
    if (v) { IVectorView_Gamepad_get_Size(v, &n); CHECK(n == 0); IVectorView_Gamepad_Release(v); }
    if (gamepad) {   /* a disconnected gamepad reads neutral */
        GamepadReading r;
        CHECK_HR(IGamepad_GetCurrentReading(gamepad, &r), S_OK);
        CHECK(r.Buttons == 0 && r.LeftThumbstickX == 0);
    }
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    CHECK(joyGetPosEx(0, &ji) == JOYERR_UNPLUGGED);
    CHECK(joyGetPosEx(1, &ji) == JOYERR_NOERROR);   /* the others keep their ids */
    CHECK_HR(IGamepadStatics_remove_GamepadAdded(pads, t_pad_added), S_OK);
    CHECK(pad_added.refs == 0);
    CHECK_HR(IGamepadStatics_remove_GamepadRemoved(pads, t_pad_removed), S_OK);
    CHECK_HR(IRawGameControllerStatics_remove_RawGameControllerAdded(raws, t_raw_added), S_OK);
    CHECK_HR(IRawGameControllerStatics_remove_RawGameControllerRemoved(raws, t_raw_removed), S_OK);
    touch("gi-done");
}

int main(void)
{
    RoInitialize(RO_INIT_MULTITHREADED);
    test_activation();
    if (pads && pads2 && raws && wheels && wheels2 && sticks && arcades) {
        test_empty_and_events();
        touch("gi-ready");
        test_gamepad();
        test_stick_wheel_winmm();
        test_unplug();
    } else touch("gi-done");
    if (gamepad) IGamepad_Release(gamepad);
    if (pad_raw) IRawGameController_Release(pad_raw);
    if (!fails) printf("GAMEINPUT OK\n");
    return fails;
}
