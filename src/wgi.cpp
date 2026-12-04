/*
 * Windows.Gaming.Input on Titania's evdev game controller layer (src/joystick.h).
 *
 * Runtime classes (activation factories through RoGetActivationFactory, src/winrt.cpp):
 *  - Gamepad: the devices XInput maps (a south button and two stick axes), with GetCurrentReading in
 *    WGI units (sticks -1..1, triggers 0..1), Vibration on the rumble motors (the trigger motors
 *    have no Linux interface: their values are kept and read back, nothing moves) and button labels
 *    by vendor (Xbox, PlayStation, Nintendo);
 *  - RawGameController: every controller, with the Windows/HID numbering DirectInput uses (axes
 *    0..1, buttons, hats as eight-way switches), hardware ids, display name and a non-roamable id;
 *  - RacingWheel and FlightStick: wheels (ABS_WHEEL, gear buttons or "wheel" in the name) and
 *    joysticks (a trigger button and X/Y) that are no gamepads;
 *  - ArcadeStick: registered, with no devices (no evdev driver tells arcade sticks apart).
 * Windows.Gaming.UI.GameBar answers "not visible, no input redirected" (Titania has no Game Bar).
 * Wheels and joysticks with evdev force feedback have a ForceFeedbackMotor (RacingWheel.WheelMotor,
 * RawGameController.ForceFeedbackMotors; src/wgi_ff.cpp with the effect classes).
 * Every controller object also answers IGameController and IGameControllerBatteryInfo: the battery
 * report comes from the controller's power supply in /sys/class/power_supply (null for wired ones). The lists are snapshots, as on
 * Windows; the objects of a controller stay the same while it is connected. Added/Removed handlers
 * run on a dispatcher thread (a Windows thread): the input layer's listener only signals it.
 */
#include "winrt.h"
#include "joystick.h"
#include <dirent.h>
#include <limits.h>
#include <string>
#include <vector>

/* interfaces Titania calls on application objects (event handlers) need external linkage
 * (CLAUDE.md, "Known gotchas"); the others follow windows.gaming.input.h */
typedef int32_t INT32;
typedef uint16_t UINT16;

namespace tt_wgi {
using tt::IInspectable;
struct GamepadReading { ULONGLONG Timestamp; UINT32 Buttons; DOUBLE LeftTrigger, RightTrigger, LeftThumbstickX, LeftThumbstickY, RightThumbstickX, RightThumbstickY; };
struct GamepadVibration { DOUBLE LeftMotor, RightMotor, LeftTrigger, RightTrigger; };
struct RacingWheelReading { ULONGLONG Timestamp; UINT32 Buttons; INT32 PatternShifterGear; DOUBLE Wheel, Throttle, Brake, Clutch, Handbrake; };
struct FlightStickReading { ULONGLONG Timestamp; UINT32 Buttons; INT32 HatSwitch; DOUBLE Roll, Pitch, Yaw, Throttle; };
struct ArcadeStickReading { ULONGLONG Timestamp; UINT32 Buttons; };

struct IEventHandler : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IInspectable *sender, IInspectable *args) = 0;
};
struct IGameController : IInspectable {
    virtual HRESULT WINAPI add_HeadsetConnected(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_HeadsetConnected(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_HeadsetDisconnected(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_HeadsetDisconnected(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_UserChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_UserChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_Headset(IInspectable **v) = 0;
    virtual HRESULT WINAPI get_IsWireless(BYTE *v) = 0;
    virtual HRESULT WINAPI get_User(IInspectable **v) = 0;
};
struct IGameControllerBatteryInfo : IInspectable {
    virtual HRESULT WINAPI TryGetBatteryReport(IInspectable **v) = 0;
};
struct IGamepad : IInspectable {
    virtual HRESULT WINAPI get_Vibration(GamepadVibration *v) = 0;
    virtual HRESULT WINAPI put_Vibration(GamepadVibration v) = 0;
    virtual HRESULT WINAPI GetCurrentReading(GamepadReading *v) = 0;
};
struct IGamepad2 : IInspectable {
    virtual HRESULT WINAPI GetButtonLabel(UINT32 button, INT32 *label) = 0;
};
struct IRawGameController : IInspectable {
    virtual HRESULT WINAPI get_AxisCount(INT32 *v) = 0;
    virtual HRESULT WINAPI get_ButtonCount(INT32 *v) = 0;
    virtual HRESULT WINAPI get_ForceFeedbackMotors(IInspectable **v) = 0;
    virtual HRESULT WINAPI get_HardwareProductId(UINT16 *v) = 0;
    virtual HRESULT WINAPI get_HardwareVendorId(UINT16 *v) = 0;
    virtual HRESULT WINAPI get_SwitchCount(INT32 *v) = 0;
    virtual HRESULT WINAPI GetButtonLabel(INT32 index, INT32 *label) = 0;
    virtual HRESULT WINAPI GetCurrentReading(UINT32 nb, BYTE *buttons, UINT32 ns, INT32 *switches, UINT32 na, DOUBLE *axes, ULONGLONG *ts) = 0;
    virtual HRESULT WINAPI GetSwitchKind(INT32 index, INT32 *kind) = 0;
};
struct IRawGameController2 : IInspectable {
    virtual HRESULT WINAPI get_SimpleHapticsControllers(IInspectable **v) = 0;
    virtual HRESULT WINAPI get_NonRoamableId(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_DisplayName(HSTRING *v) = 0;
};
struct IRacingWheel : IInspectable {
    virtual HRESULT WINAPI get_HasClutch(BYTE *v) = 0;
    virtual HRESULT WINAPI get_HasHandbrake(BYTE *v) = 0;
    virtual HRESULT WINAPI get_HasPatternShifter(BYTE *v) = 0;
    virtual HRESULT WINAPI get_MaxPatternShifterGear(INT32 *v) = 0;
    virtual HRESULT WINAPI get_MaxWheelAngle(DOUBLE *v) = 0;
    virtual HRESULT WINAPI get_WheelMotor(IInspectable **v) = 0;
    virtual HRESULT WINAPI GetButtonLabel(UINT32 button, INT32 *label) = 0;
    virtual HRESULT WINAPI GetCurrentReading(RacingWheelReading *v) = 0;
};
struct IFlightStick : IInspectable {
    virtual HRESULT WINAPI get_HatSwitchKind(INT32 *v) = 0;
    virtual HRESULT WINAPI GetButtonLabel(UINT32 button, INT32 *label) = 0;
    virtual HRESULT WINAPI GetCurrentReading(FlightStickReading *v) = 0;
};
/* the statics share one shape: Added and Removed events, the list, and (RawGameController,
 * FlightStick) FromGameController; Gamepad, RacingWheel and ArcadeStick have that in a Statics2 */
struct IStatics : IInspectable {
    virtual HRESULT WINAPI add_Added(IEventHandler *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Added(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_Removed(IEventHandler *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_Removed(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_List(IInspectable **v) = 0;
    virtual HRESULT WINAPI FromGameController(IGameController *gc, IInspectable **v) = 0;   /* Raw/FlightStick only */
};
struct IStatics2 : IInspectable {
    virtual HRESULT WINAPI FromGameController(IGameController *gc, IInspectable **v) = 0;
};
/* Windows.Foundation.Collections over interface pointers */
struct IIterator : IInspectable {
    virtual HRESULT WINAPI get_Current(IInspectable **v) = 0;
    virtual HRESULT WINAPI get_HasCurrent(BYTE *v) = 0;
    virtual HRESULT WINAPI MoveNext(BYTE *v) = 0;
    virtual HRESULT WINAPI GetMany(UINT32 cap, IInspectable **items, UINT32 *n) = 0;
};
struct IIterable : IInspectable {
    virtual HRESULT WINAPI First(IIterator **v) = 0;
};
struct IVectorView : IInspectable {
    virtual HRESULT WINAPI GetAt(UINT32 i, IInspectable **v) = 0;
    virtual HRESULT WINAPI get_Size(UINT32 *v) = 0;
    virtual HRESULT WINAPI IndexOf(IInspectable *item, UINT32 *i, BYTE *found) = 0;
    virtual HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, IInspectable **items, UINT32 *n) = 0;
};
} // namespace tt_wgi
using namespace tt_wgi;

/* src/wgi_ff.cpp: a ForceFeedbackMotor for a device whose driver plays evdev effects, null for none */
tt::IInspectable *tt_wgi_ff_motor(uint32_t id, const tt_joy_info &j, bool wheel);

namespace {

TT_GUID(IID_IGameController, 0x1BAF6522, 0x5F64, 0x42C5, 0x82, 0x67, 0xB9, 0xFE, 0x22, 0x15, 0xBF, 0xBD);
TT_GUID(IID_IGamepad, 0xBC7BB43C, 0x0A69, 0x3903, 0x9E, 0x9D, 0xA5, 0x0F, 0x86, 0xA4, 0x5D, 0xE5);
TT_GUID(IID_IGamepad2, 0x3C1689BD, 0x5915, 0x4245, 0xB0, 0xC0, 0xC8, 0x9F, 0xAE, 0x03, 0x08, 0xFF);
TT_GUID(IID_IGamepadStatics, 0x8BBCE529, 0xD49C, 0x39E9, 0x95, 0x60, 0xE4, 0x7D, 0xDE, 0x96, 0xB7, 0xC8);
TT_GUID(IID_IGamepadStatics2, 0x42676DC5, 0x0856, 0x47C4, 0x92, 0x13, 0xB3, 0x95, 0x50, 0x4C, 0x3A, 0x3C);
TT_GUID(IID_IRawGameController, 0x7CAD6D91, 0xA7E1, 0x4F71, 0x9A, 0x78, 0x33, 0xE9, 0xC5, 0xDF, 0xEA, 0x62);
TT_GUID(IID_IRawGameController2, 0x43C0C035, 0xBB73, 0x4756, 0xA7, 0x87, 0x3E, 0xD6, 0xBE, 0xA6, 0x17, 0xBD);
TT_GUID(IID_IRawGameControllerStatics, 0xEB8D0792, 0xE95A, 0x4B19, 0xAF, 0xC7, 0x0A, 0x59, 0xF8, 0xBF, 0x75, 0x9E);
TT_GUID(IID_IGameControllerBatteryInfo, 0xDCECC681, 0x3963, 0x4DA6, 0x95, 0x5D, 0x55, 0x3F, 0x3B, 0x6F, 0x61, 0x61);
TT_GUID(IID_IRacingWheel, 0xF546656F, 0xE106, 0x4C82, 0xA9, 0x0F, 0x55, 0x40, 0x12, 0x90, 0x4B, 0x85);
TT_GUID(IID_IRacingWheelStatics, 0x3AC12CD5, 0x581B, 0x4936, 0x9F, 0x94, 0x69, 0xF1, 0xE6, 0x51, 0x4C, 0x7D);
TT_GUID(IID_IRacingWheelStatics2, 0xE666BCAA, 0xEDFD, 0x4323, 0xA9, 0xF6, 0x3C, 0x38, 0x40, 0x48, 0xD1, 0xED);
TT_GUID(IID_IFlightStick, 0xB4A2C01C, 0xB83B, 0x4459, 0xA1, 0xA9, 0x97, 0xB0, 0x3C, 0x33, 0xDA, 0x7C);
TT_GUID(IID_IFlightStickStatics, 0x5514924A, 0xFECC, 0x435E, 0x83, 0xDC, 0x5C, 0xEC, 0x8A, 0x18, 0xA5, 0x20);
TT_GUID(IID_IArcadeStickStatics, 0x5C37B8C8, 0x37B1, 0x4AD8, 0x94, 0x58, 0x20, 0x0F, 0x1A, 0x30, 0x01, 0x8E);
TT_GUID(IID_IArcadeStickStatics2, 0x52B5D744, 0xBB86, 0x445A, 0xB5, 0x9C, 0x59, 0x6F, 0x0E, 0x2A, 0x49, 0xDF);
TT_GUID(IID_VV_Gamepad, 0xEB97BB69, 0x09C9, 0x5A99, 0x86, 0xB2, 0x3E, 0x36, 0x08, 0x52, 0x84, 0xD4);
TT_GUID(IID_IT_Gamepad, 0x47132BA0, 0x6B17, 0x5CD2, 0xA8, 0xBD, 0xB5, 0xD3, 0x44, 0x3C, 0xCB, 0x13);
TT_GUID(IID_IR_Gamepad, 0x246737E8, 0x12BC, 0x5C64, 0xAF, 0x52, 0x06, 0xDB, 0x4B, 0x13, 0xFA, 0x2F);
TT_GUID(IID_VV_Raw, 0x779CC322, 0x40C0, 0x55C1, 0x8D, 0xC5, 0xCC, 0x6E, 0x3A, 0xFE, 0x02, 0xCF);
TT_GUID(IID_IT_Raw, 0x8F2F08CC, 0xF4F4, 0x5539, 0x93, 0x57, 0x1F, 0x07, 0x33, 0x4D, 0x38, 0x1F);
TT_GUID(IID_IR_Raw, 0x51CC88DC, 0x66FB, 0x55EA, 0x9A, 0x1B, 0xAA, 0xDC, 0xD7, 0x1C, 0xC0, 0x8E);
TT_GUID(IID_VV_Wheel, 0x153993B2, 0x6052, 0x5959, 0x91, 0xEC, 0x90, 0x0C, 0x53, 0xFE, 0xF1, 0x20);
TT_GUID(IID_IT_Wheel, 0x9A7C3830, 0x9A87, 0x5287, 0xA1, 0xE2, 0x8A, 0x2A, 0xF2, 0x9C, 0xF6, 0x8C);
TT_GUID(IID_IR_Wheel, 0x23D735B8, 0x4D36, 0x5377, 0xA2, 0x45, 0x69, 0xDF, 0x97, 0xC9, 0xFC, 0xD9);
TT_GUID(IID_VV_Stick, 0x8B9D067E, 0xB6F5, 0x592F, 0xA9, 0x0A, 0xD7, 0x2C, 0x3D, 0x98, 0xD4, 0xDA);
TT_GUID(IID_IT_Stick, 0x3B7FC175, 0xBEBE, 0x52EF, 0xA3, 0xE9, 0xDD, 0xA7, 0x5E, 0xA1, 0xAC, 0xFC);
TT_GUID(IID_IR_Stick, 0xF5FA1919, 0x3F18, 0x5560, 0xBB, 0x13, 0xCF, 0x70, 0x18, 0xAC, 0x41, 0xD5);
TT_GUID(IID_VV_Arcade, 0xBECACE75, 0xD0CD, 0x5A9C, 0x84, 0x5F, 0x72, 0xF0, 0x85, 0x50, 0x3C, 0xDF);
TT_GUID(IID_IT_Arcade, 0x9376F457, 0x2DA5, 0x544A, 0xA4, 0x09, 0xC6, 0x36, 0xF5, 0xD8, 0x1C, 0x35);
TT_GUID(IID_IR_Arcade, 0xD30629AF, 0xCC9D, 0x52E1, 0x8B, 0x1F, 0x0F, 0xFA, 0x96, 0x29, 0xAF, 0xEE);
TT_GUID(IID_VV_Motor, 0x5BFC5070, 0x101D, 0x5FBB, 0x8D, 0x5F, 0xCE, 0x5C, 0x23, 0xBE, 0xCD, 0xD9);
TT_GUID(IID_IT_Motor, 0xC14440D1, 0xFEA0, 0x5147, 0xAE, 0xD8, 0x9B, 0x85, 0x23, 0x9D, 0xA8, 0x82);
TT_GUID(IID_IR_Motor, 0x64CF69E0, 0x5464, 0x5B72, 0xBD, 0x4B, 0x82, 0xF7, 0xC3, 0xD0, 0x38, 0x6D);
TT_GUID(IID_VV_Haptics, 0x5390F01E, 0xC701, 0x5382, 0x97, 0xCC, 0x94, 0xEA, 0xAC, 0x4B, 0x6C, 0xBF);
TT_GUID(IID_IT_Haptics, 0xB50DA692, 0x4A2B, 0x5C8A, 0x8E, 0x14, 0x04, 0x39, 0xC0, 0xB1, 0xDB, 0xA4);
TT_GUID(IID_IR_Haptics, 0x3C501BA4, 0xEDA4, 0x5238, 0xBD, 0xB7, 0xD1, 0x0B, 0xA3, 0x50, 0xCD, 0x83);
/* private: hands a controller object's device to FromGameController */
TT_GUID(IID_TtWgiDevice, 0x7174A001, 0x5767, 0x4900, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01);

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
/* reading time stamps: QueryPerformanceCounter's clock in microseconds (it counts host suspend; bug: CLOCK_MONOTONIC) */
ULONGLONG now_us() { return tt_qpc_100ns() / 10; }

/* ------------------------------------------------------------------ IInspectable helpers */

/* a further interface of an object: everything IUnknown/IInspectable goes to the owner */
template <class I, class O> struct Part : I {
    O *o_;
    explicit Part(O *o) : o_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return o_->AddRef(); }
    ULONG WINAPI Release() override { return o_->Release(); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return o_->GetTrustLevel(t); }
};
HRESULT class_name(const char16_t *n, HSTRING *out) { if (!out) return E_POINTER; return tt_hstring_create(n, out); }
HRESULT trust(int *t) { if (!t) return E_POINTER; *t = 0; /* BaseTrust */ return S_OK; }

/* ------------------------------------------------------------------ collections */

struct ViewIids { const GUID *view, *iterable, *iterator; const char16_t *name; };

class View;
class Iterator final : public tt::Com<Iterator, IIterator> {
    View *v_;
    UINT32 i_ = 0;
public:
    explicit Iterator(View *v);
    ~Iterator();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.Collections.IIterator`1", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Current(IInspectable **v) override;
    HRESULT WINAPI get_HasCurrent(BYTE *v) override;
    HRESULT WINAPI MoveNext(BYTE *v) override;
    HRESULT WINAPI GetMany(UINT32 cap, IInspectable **items, UINT32 *n) override;
};

class View final : public tt::Com<View, IVectorView> {
public:
    std::vector<IInspectable *> items;   /* referenced */
    const ViewIids *ids;
    struct IterablePart final : Part<IIterable, View> {
        using Part::Part;
        HRESULT WINAPI First(IIterator **v) override { if (!v) return E_POINTER; *v = new Iterator(o_); return S_OK; }
    } iterable{ this };
    explicit View(const ViewIids *i) : ids(i) {}
    ~View() { for (auto *p : items) p->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IInspectable || iid == IID_IAgileObject || iid == *ids->view) { AddRef(); *out = static_cast<IVectorView *>(this); return S_OK; }
        if (iid == *ids->iterable) { AddRef(); *out = static_cast<IIterable *>(&iterable); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { ids->view, ids->iterable }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(ids->name, n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI GetAt(UINT32 i, IInspectable **v) override
    {
        if (!v) return E_POINTER;
        *v = nullptr;
        if (i >= items.size()) return E_BOUNDS;
        (*v = items[i])->AddRef();
        return S_OK;
    }
    HRESULT WINAPI get_Size(UINT32 *v) override { if (!v) return E_POINTER; *v = (UINT32)items.size(); return S_OK; }
    HRESULT WINAPI IndexOf(IInspectable *item, UINT32 *i, BYTE *found) override
    {
        if (!i || !found) return E_POINTER;
        *i = 0; *found = 0;
        for (UINT32 k = 0; k < items.size(); k++) if (items[k] == item) { *i = k; *found = 1; break; }
        return S_OK;
    }
    HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, IInspectable **out, UINT32 *n) override
    {
        if (!n || (cap && !out)) return E_POINTER;
        *n = 0;
        if (start > items.size()) return E_BOUNDS;
        UINT32 k = 0;
        for (; k < cap && start + k < items.size(); k++) (out[k] = items[start + k])->AddRef();
        *n = k;
        return S_OK;
    }
};
Iterator::Iterator(View *v) : v_(v) { v_->AddRef(); }
Iterator::~Iterator() { v_->Release(); }
HRESULT WINAPI Iterator::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IInspectable || iid == IID_IAgileObject || iid == *v_->ids->iterator) { AddRef(); *out = this; return S_OK; }
    *out = nullptr;
    return E_NOINTERFACE;
}
HRESULT WINAPI Iterator::GetIids(ULONG *c, GUID **g) { return tt_winrt_iids(c, g, { v_->ids->iterator }); }
HRESULT WINAPI Iterator::get_Current(IInspectable **v)
{
    if (!v) return E_POINTER;
    *v = nullptr;
    if (i_ >= v_->items.size()) return E_BOUNDS;
    (*v = v_->items[i_])->AddRef();
    return S_OK;
}
HRESULT WINAPI Iterator::get_HasCurrent(BYTE *v) { if (!v) return E_POINTER; *v = i_ < v_->items.size(); return S_OK; }
HRESULT WINAPI Iterator::MoveNext(BYTE *v)
{
    if (!v) return E_POINTER;
    if (i_ < v_->items.size()) i_++;
    *v = i_ < v_->items.size();
    return S_OK;
}
HRESULT WINAPI Iterator::GetMany(UINT32 cap, IInspectable **out, UINT32 *n)
{
    if (!n || (cap && !out)) return E_POINTER;
    UINT32 k = 0;
    for (; k < cap && i_ < v_->items.size(); k++, i_++) (out[k] = v_->items[i_])->AddRef();
    *n = k;
    return S_OK;
}

const ViewIids vv_gamepad = { &IID_VV_Gamepad, &IID_IT_Gamepad, &IID_IR_Gamepad, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.Gamepad>" };
const ViewIids vv_raw = { &IID_VV_Raw, &IID_IT_Raw, &IID_IR_Raw, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.RawGameController>" };
const ViewIids vv_wheel = { &IID_VV_Wheel, &IID_IT_Wheel, &IID_IR_Wheel, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.RacingWheel>" };
const ViewIids vv_stick = { &IID_VV_Stick, &IID_IT_Stick, &IID_IR_Stick, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.FlightStick>" };
const ViewIids vv_arcade = { &IID_VV_Arcade, &IID_IT_Arcade, &IID_IR_Arcade, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.ArcadeStick>" };
const ViewIids vv_motor = { &IID_VV_Motor, &IID_IT_Motor, &IID_IR_Motor, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.ForceFeedback.ForceFeedbackMotor>" };
const ViewIids vv_haptics = { &IID_VV_Haptics, &IID_IT_Haptics, &IID_IR_Haptics, u"Windows.Foundation.Collections.IVectorView`1<Windows.Devices.Haptics.SimpleHapticsController>" };

/* ------------------------------------------------------------------ devices */

struct Dev {
    LONG refs = 1;
    uint32_t id;
    tt_joy_info info;
    tt_joy_layout lay;
    bool connected = true, gamepad, wheel, stick;
    GamepadVibration vib = {};
    IInspectable *motor = nullptr;
    bool motor_made = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* vib, motor */
    ~Dev() { if (motor) motor->Release(); }
    /* the force feedback motor (one per device, so StopAllEffects and the master gain cover every effect);
     * gamepads have none: their motors are Gamepad.Vibration, as on Windows */
    IInspectable *ff_motor()
    {
        tt::ScopedLock l(lock);
        if (!motor_made && !gamepad) motor = tt_wgi_ff_motor(id, info, wheel);
        motor_made = true;
        if (motor) motor->AddRef();
        return motor;
    }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
    /* current values: false once the device is gone (readings are then neutral) */
    bool state(int *abs, uint8_t *keys) { memset(keys, 0, KEY_CNT / 8 + 1); return connected && tt_joy_state(id, abs, keys); }
    double unit(const int *abs, int code) const   /* 0..1 over the axis range */
    {
        const tt_joy_axis &a = info.abs[code];
        if (!a.present || a.max <= a.min) return 0;
        double v = (double)(abs[code] - a.min) / (a.max - a.min);
        return v < 0 ? 0 : v > 1 ? 1 : v;
    }
    double centered(const int *abs, int code) const { return info.abs[code].present ? unit(abs, code) * 2 - 1 : 0; }
};

bool name_has(const char *name, const char *word)
{
    std::string n(name), w(word);
    for (char &c : n) c = (char)tolower((unsigned char)c);
    return n.find(w) != std::string::npos;
}
void classify(Dev *d)
{
    const tt_joy_info &j = d->info;
    d->gamepad = tt_joy_is_gamepad(&j);
    d->wheel = !d->gamepad && (j.abs[ABS_WHEEL].present || tt_joy_bit(j.keys, BTN_GEAR_DOWN) || tt_joy_bit(j.keys, BTN_GEAR_UP) || name_has(j.name, "wheel"));
    d->stick = !d->gamepad && !d->wheel && tt_joy_bit(j.keys, BTN_TRIGGER) && j.abs[ABS_X].present && j.abs[ABS_Y].present;
}
INT32 switch_pos(int x, int y)
{
    static const INT32 pos[3][3] = { { 8, 1, 2 }, { 7, 0, 3 }, { 6, 5, 4 } };   /* [y+1][x+1]: UpLeft Up UpRight / Left Center Right / ... */
    return pos[y + 1][x + 1];
}

/* event handler lists: tokens are unique across all events */
struct Handlers {
    std::vector<std::pair<int64_t, tt::IUnknown *>> list;
};
int64_t next_token = 1;
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;   /* controller list, handler lists */
HRESULT add_handler(Handlers &h, tt::IUnknown *fn, EventRegistrationToken *t)
{
    if (!fn || !t) return E_INVALIDARG;
    tt::ScopedLock l(g_lock);
    fn->AddRef();
    t->value = next_token++;
    h.list.push_back({ t->value, fn });
    return S_OK;
}
HRESULT remove_handler(Handlers &h, EventRegistrationToken t)
{
    tt::IUnknown *fn = nullptr;
    {
        tt::ScopedLock l(g_lock);
        for (size_t i = 0; i < h.list.size(); i++) if (h.list[i].first == t.value) { fn = h.list[i].second; h.list.erase(h.list.begin() + (long)i); break; }
    }
    if (fn) fn->Release();
    return S_OK;   /* unknown tokens are ignored, as on Windows */
}

/* ------------------------------------------------------------------ controller objects */

template <class O> struct ControllerPart final : Part<IGameController, O> {
    Handlers headset_on, headset_off, user;
    using Part<IGameController, O>::Part;
    ~ControllerPart() { for (Handlers *h : { &headset_on, &headset_off, &user }) for (auto &e : h->list) e.second->Release(); }
    HRESULT WINAPI add_HeadsetConnected(tt::IUnknown *h, EventRegistrationToken *t) override { return add_handler(headset_on, h, t); }
    HRESULT WINAPI remove_HeadsetConnected(EventRegistrationToken t) override { return remove_handler(headset_on, t); }
    HRESULT WINAPI add_HeadsetDisconnected(tt::IUnknown *h, EventRegistrationToken *t) override { return add_handler(headset_off, h, t); }
    HRESULT WINAPI remove_HeadsetDisconnected(EventRegistrationToken t) override { return remove_handler(headset_off, t); }
    HRESULT WINAPI add_UserChanged(tt::IUnknown *h, EventRegistrationToken *t) override { return add_handler(user, h, t); }
    HRESULT WINAPI remove_UserChanged(EventRegistrationToken t) override { return remove_handler(user, t); }
    HRESULT WINAPI get_Headset(IInspectable **v) override { if (!v) return E_POINTER; *v = nullptr; return S_OK; }   /* no headset jack */
    HRESULT WINAPI get_IsWireless(BYTE *v) override { if (!v) return E_POINTER; *v = this->o_->dev->info.bustype == BUS_BLUETOOTH; return S_OK; }
    HRESULT WINAPI get_User(IInspectable **v) override { if (!v) return E_POINTER; *v = nullptr; return S_OK; }   /* not paired to a user */
};
/* ------------------------------------------------------------------ battery reports */

struct IReferenceInt32 : IInspectable { virtual HRESULT WINAPI get_Value(INT32 *v) = 0; };
struct IBatteryReport : IInspectable {
    virtual HRESULT WINAPI get_ChargeRateInMilliwatts(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_DesignCapacityInMilliwattHours(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_FullChargeCapacityInMilliwattHours(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_RemainingCapacityInMilliwattHours(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_Status(INT32 *v) = 0;
};
TT_GUID(IID_IReferenceInt32, 0x548cefbd, 0xbc8a, 0x5fa0, 0x8d, 0xf2, 0x95, 0x74, 0x40, 0xfc, 0x8b, 0xf4);
TT_GUID(IID_IBatteryReport, 0xc9858c3a, 0x4e13, 0x420a, 0xa8, 0xd0, 0x24, 0xf1, 0x8f, 0x39, 0x54, 0x01);

class Int32Ref final : public tt::Com<Int32Ref, IReferenceInt32> {
    INT32 v_;
public:
    explicit Int32Ref(INT32 v) : v_(v) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IReferenceInt32 }); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IReferenceInt32 }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.IReference`1<Int32>", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Value(INT32 *v) override { if (!v) return E_POINTER; *v = v_; return S_OK; }
};
/* a snapshot of the battery (values < 0: not reported) */
class BatteryReport final : public tt::Com<BatteryReport, IBatteryReport> {
public:
    INT32 rate = INT32_MIN, design = INT32_MIN, full = INT32_MIN, remaining = INT32_MIN, status = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IBatteryReport }); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IBatteryReport }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Devices.Power.BatteryReport", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_ChargeRateInMilliwatts(IReferenceInt32 **v) override { if (!v) return E_POINTER; *v = rate != INT32_MIN ? new Int32Ref(rate) : nullptr; return S_OK; }
    HRESULT WINAPI get_DesignCapacityInMilliwattHours(IReferenceInt32 **v) override { if (!v) return E_POINTER; *v = design != INT32_MIN ? new Int32Ref(design) : nullptr; return S_OK; }
    HRESULT WINAPI get_FullChargeCapacityInMilliwattHours(IReferenceInt32 **v) override { if (!v) return E_POINTER; *v = full != INT32_MIN ? new Int32Ref(full) : nullptr; return S_OK; }
    HRESULT WINAPI get_RemainingCapacityInMilliwattHours(IReferenceInt32 **v) override { if (!v) return E_POINTER; *v = remaining != INT32_MIN ? new Int32Ref(remaining) : nullptr; return S_OK; }
    HRESULT WINAPI get_Status(INT32 *v) override { if (!v) return E_POINTER; *v = status; return S_OK; }
};

/* the controller's battery (src/xinput.cpp reads its power supply) */
BatteryReport *controller_battery(const char *dev_path)
{
    tt_joy_battery_info b;
    if (!tt_joy_battery(dev_path, &b)) return nullptr;
    BatteryReport *r = new BatteryReport;
    r->status = b.status; r->remaining = b.remaining; r->full = b.full; r->design = b.design;
    if (b.has_rate) r->rate = b.rate;
    return r;
}

template <class O> struct BatteryPart final : Part<IGameControllerBatteryInfo, O> {
    using Part<IGameControllerBatteryInfo, O>::Part;
    /* null for controllers without a battery (wired ones) */
    HRESULT WINAPI TryGetBatteryReport(IInspectable **v) override
    {
        if (!v) return E_POINTER;
        *v = controller_battery(this->o_->dev->info.path);
        return S_OK;
    }
};

/* common QueryInterface for controller objects: IUnknown/IInspectable/IAgileObject and the main IID
 * give the main interface, IGameController and the battery info their parts */
template <class O, class Main> HRESULT controller_qi(O *o, Main *main, const GUID &main_iid, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    tt::IUnknown *r = nullptr;
    if (iid == IID_IUnknown || iid == IID_IInspectable || iid == IID_IAgileObject || iid == main_iid) r = main;
    else if (iid == IID_IGameController) r = &o->ctl;
    else if (iid == IID_IGameControllerBatteryInfo) r = &o->battery;
    else if (iid == IID_TtWgiDevice) { o->dev->addref(); *out = o->dev; return S_OK; }
    if (!r) { *out = nullptr; return E_NOINTERFACE; }
    r->AddRef();
    *out = r;
    return S_OK;
}

INT32 xbox_label(UINT32 b)
{
    switch (b) {
    case 0x1: return 3; case 0x2: return 4; case 0x4: return 9; case 0x8: return 10; case 0x10: return 11; case 0x20: return 12;   /* Menu View A B X Y */
    case 0x40: return 5; case 0x80: return 6; case 0x100: return 7; case 0x200: return 8;                                       /* d-pad */
    case 0x400: return 13; case 0x800: return 16; case 0x1000: return 15; case 0x2000: return 18;                               /* bumpers, stick buttons */
    }
    return 0;
}
INT32 sony_label(UINT32 b)
{
    switch (b) {
    case 0x1: return 29; case 0x2: return 30; case 0x4: return 43; case 0x8: return 44; case 0x10: return 45; case 0x20: return 46;   /* Options Share Cross Circle Square Triangle */
    case 0x40: return 31; case 0x80: return 32; case 0x100: return 33; case 0x200: return 34;
    case 0x400: return 50; case 0x800: return 56; case 0x1000: return 52; case 0x2000: return 58;                                     /* L1 R1 L3 R3 */
    }
    return 0;
}
INT32 nintendo_label(UINT32 b)
{
    switch (b) {   /* by position: the south button is labelled B, the east A, the west Y, the north X */
    case 0x1: return 63; case 0x2: return 64; case 0x4: return 36; case 0x8: return 35; case 0x10: return 41; case 0x20: return 40;   /* Plus Minus B A Y X */
    case 0x40: return 31; case 0x80: return 32; case 0x100: return 33; case 0x200: return 34;
    case 0x400: return 38; case 0x800: return 39; case 0x1000: return 49; case 0x2000: return 55;                                     /* L R, stick buttons */
    }
    return 0;
}

class GamepadObj final : public tt::Com<GamepadObj, IGamepad> {
public:
    Dev *dev;
    ControllerPart<GamepadObj> ctl{ this };
    BatteryPart<GamepadObj> battery{ this };
    struct Pad2 final : Part<IGamepad2, GamepadObj> {
        using Part::Part;
        HRESULT WINAPI GetButtonLabel(UINT32 b, INT32 *label) override
        {
            if (!label) return E_POINTER;
            *label = 0;
            if (!b || (b & (b - 1)) || b > 0x20000) return E_INVALIDARG;
            uint16_t v = o_->dev->info.vendor;
            *label = v == 0x054C ? sony_label(b) : v == 0x057E ? nintendo_label(b) : xbox_label(b);
            return S_OK;
        }
    } pad2{ this };
    explicit GamepadObj(Dev *d) : dev(d) { d->addref(); }
    ~GamepadObj() { dev->release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IGamepad2) { AddRef(); *out = static_cast<IGamepad2 *>(&pad2); return S_OK; }
        return controller_qi(this, static_cast<IGamepad *>(this), IID_IGamepad, iid, out);
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IGamepad, &IID_IGamepad2, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.Gamepad", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Vibration(GamepadVibration *v) override
    {
        if (!v) return E_POINTER;
        tt::ScopedLock l(dev->lock);
        *v = dev->vib;
        return S_OK;
    }
    HRESULT WINAPI put_Vibration(GamepadVibration v) override
    {
        auto clamp = [](DOUBLE x) { return !(x > 0) ? 0.0 : x > 1 ? 1.0 : x; };
        v.LeftMotor = clamp(v.LeftMotor); v.RightMotor = clamp(v.RightMotor); v.LeftTrigger = clamp(v.LeftTrigger); v.RightTrigger = clamp(v.RightTrigger);
        {
            tt::ScopedLock l(dev->lock);
            dev->vib = v;
        }
        /* low-frequency (left, strong) and high-frequency (right, weak) motors; evdev has no trigger motors */
        if (dev->connected) tt_joy_rumble(dev->id, (uint16_t)(v.LeftMotor * 65535 + 0.5), (uint16_t)(v.RightMotor * 65535 + 0.5));
        return S_OK;
    }
    HRESULT WINAPI GetCurrentReading(GamepadReading *r) override
    {
        if (!r) return E_POINTER;
        memset(r, 0, sizeof *r);
        r->Timestamp = now_us();
        tt_joy_pad p;
        if (!dev->connected || !tt_joy_gamepad(dev->id, &p)) return S_OK;   /* gone: a neutral reading */
        static const struct { uint16_t xi; UINT32 wgi; } map[] = {
            { 0x0010, 0x1 }, { 0x0020, 0x2 }, { 0x1000, 0x4 }, { 0x2000, 0x8 }, { 0x4000, 0x10 }, { 0x8000, 0x20 }, { 0x0001, 0x40 },
            { 0x0002, 0x80 }, { 0x0004, 0x100 }, { 0x0008, 0x200 }, { 0x0100, 0x400 }, { 0x0200, 0x800 }, { 0x0040, 0x1000 }, { 0x0080, 0x2000 },
        };
        for (auto &m : map) if (p.buttons & m.xi) r->Buttons |= m.wgi;
        auto stick = [](int16_t v) { double d = v / 32767.0; return d < -1 ? -1.0 : d; };
        r->LeftTrigger = p.lt / 255.0; r->RightTrigger = p.rt / 255.0;
        r->LeftThumbstickX = stick(p.lx); r->LeftThumbstickY = stick(p.ly);
        r->RightThumbstickX = stick(p.rx); r->RightThumbstickY = stick(p.ry);
        return S_OK;
    }
};

std::u16string utf16(const char *s)
{
    WCHAR *w = tt_u2w(s, -1);
    std::u16string r((const char16_t *)w);
    free(w);
    return r;
}

class RawObj final : public tt::Com<RawObj, IRawGameController> {
public:
    Dev *dev;
    ControllerPart<RawObj> ctl{ this };
    BatteryPart<RawObj> battery{ this };
    struct Raw2 final : Part<IRawGameController2, RawObj> {
        using Part::Part;
        HRESULT WINAPI get_SimpleHapticsControllers(IInspectable **v) override
        {
            if (!v) return E_POINTER;
            *v = static_cast<IVectorView *>(new View(&vv_haptics));   /* no haptics (HID LampArray/haptic pages) */
            return S_OK;
        }
        HRESULT WINAPI get_NonRoamableId(HSTRING *v) override
        {
            if (!v) return E_POINTER;
            const tt_joy_info &j = o_->dev->info;
            uint64_t h = 0xcbf29ce484222325ull;
            for (const char *p = j.path; *p; p++) h = (h ^ (unsigned char)*p) * 0x100000001b3ull;
            char b[96];
            snprintf(b, sizeof b, "{wgi/nrid/%04X%04X-%016llX}", j.vendor, j.product, (unsigned long long)h);
            return tt_hstring_create(utf16(b).c_str(), v);
        }
        HRESULT WINAPI get_DisplayName(HSTRING *v) override
        {
            if (!v) return E_POINTER;
            const char *n = o_->dev->info.name;
            return tt_hstring_create(utf16(*n ? n : "HID-compliant game controller").c_str(), v);
        }
    } raw2{ this };
    explicit RawObj(Dev *d) : dev(d) { d->addref(); }
    ~RawObj() { dev->release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IRawGameController2) { AddRef(); *out = static_cast<IRawGameController2 *>(&raw2); return S_OK; }
        return controller_qi(this, static_cast<IRawGameController *>(this), IID_IRawGameController, iid, out);
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IRawGameController, &IID_IRawGameController2, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.RawGameController", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_AxisCount(INT32 *v) override { if (!v) return E_POINTER; *v = dev->lay.naxes; return S_OK; }
    HRESULT WINAPI get_ButtonCount(INT32 *v) override { if (!v) return E_POINTER; *v = dev->lay.nbuttons; return S_OK; }
    HRESULT WINAPI get_ForceFeedbackMotors(IInspectable **v) override
    {
        if (!v) return E_POINTER;
        View *view = new View(&vv_motor);
        if (IInspectable *m = dev->ff_motor()) view->items.push_back(m);
        *v = static_cast<IVectorView *>(view);
        return S_OK;
    }
    HRESULT WINAPI get_HardwareProductId(UINT16 *v) override { if (!v) return E_POINTER; *v = dev->info.product; return S_OK; }
    HRESULT WINAPI get_HardwareVendorId(UINT16 *v) override { if (!v) return E_POINTER; *v = dev->info.vendor; return S_OK; }
    HRESULT WINAPI get_SwitchCount(INT32 *v) override { if (!v) return E_POINTER; *v = dev->lay.nhats; return S_OK; }
    HRESULT WINAPI GetButtonLabel(INT32 i, INT32 *label) override
    {
        if (!label) return E_POINTER;
        *label = 0;
        return i >= 0 && i < dev->lay.nbuttons ? S_OK : E_INVALIDARG;   /* generic controllers carry no labels */
    }
    HRESULT WINAPI GetSwitchKind(INT32 i, INT32 *kind) override
    {
        if (!kind) return E_POINTER;
        *kind = 2;   /* EightWay */
        return i >= 0 && i < dev->lay.nhats ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetCurrentReading(UINT32 nb, BYTE *buttons, UINT32 ns, INT32 *switches, UINT32 na, DOUBLE *axes, ULONGLONG *ts) override
    {
        const tt_joy_layout &l = dev->lay;
        if (!ts || (nb && !buttons) || (ns && !switches) || (na && !axes)) return E_POINTER;
        if (nb < (UINT32)l.nbuttons || ns < (UINT32)l.nhats || na < (UINT32)l.naxes) return E_INVALIDARG;
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1];
        bool on = dev->state(abs, keys);
        for (UINT32 i = 0; i < nb; i++) buttons[i] = on && (int)i < l.nbuttons && tt_joy_bit(keys, l.buttons[i]);
        for (UINT32 i = 0; i < ns; i++) {
            int x = 0, y = 0;
            if (on && (int)i < l.nhats) tt_joy_hat_state(&l, (int)i, abs, keys, &x, &y);
            switches[i] = switch_pos(x, y);
        }
        for (UINT32 i = 0; i < na; i++) axes[i] = (int)i < l.naxes ? (on ? dev->unit(abs, l.axes[i]) : 0.5) : 0;
        *ts = now_us();
        return S_OK;
    }
};

class WheelObj final : public tt::Com<WheelObj, IRacingWheel> {
public:
    Dev *dev;
    ControllerPart<WheelObj> ctl{ this };
    BatteryPart<WheelObj> battery{ this };
    explicit WheelObj(Dev *d) : dev(d) { d->addref(); }
    ~WheelObj() { dev->release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return controller_qi(this, static_cast<IRacingWheel *>(this), IID_IRacingWheel, iid, out); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IRacingWheel, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.RacingWheel", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    int axis_wheel() const { return dev->info.abs[ABS_WHEEL].present ? ABS_WHEEL : ABS_X; }
    int axis_throttle() const { const tt_joy_axis *a = dev->info.abs; return a[ABS_GAS].present ? ABS_GAS : a[ABS_Z].present ? ABS_Z : a[ABS_THROTTLE].present ? ABS_THROTTLE : -1; }
    int axis_brake() const { const tt_joy_axis *a = dev->info.abs; return a[ABS_BRAKE].present ? ABS_BRAKE : a[ABS_RZ].present ? ABS_RZ : -1; }
    HRESULT WINAPI get_HasClutch(BYTE *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }   /* evdev has no clutch axis */
    HRESULT WINAPI get_HasHandbrake(BYTE *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_HasPatternShifter(BYTE *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_MaxPatternShifterGear(INT32 *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI get_MaxWheelAngle(DOUBLE *v) override { if (!v) return E_POINTER; *v = 900; return S_OK; }   /* the usual lock-to-lock range; evdev does not report it */
    HRESULT WINAPI get_WheelMotor(IInspectable **v) override { if (!v) return E_POINTER; *v = dev->ff_motor(); return S_OK; }
    HRESULT WINAPI GetButtonLabel(UINT32 b, INT32 *label) override
    {
        if (!label) return E_POINTER;
        *label = 0;
        return b && !(b & (b - 1)) && b <= 0x40000000 ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetCurrentReading(RacingWheelReading *r) override
    {
        if (!r) return E_POINTER;
        memset(r, 0, sizeof *r);
        r->Timestamp = now_us();
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1];
        if (!dev->state(abs, keys)) return S_OK;
        r->Wheel = dev->centered(abs, axis_wheel());
        int t = axis_throttle(), b = axis_brake();
        r->Throttle = t >= 0 ? dev->unit(abs, t) : 0;
        r->Brake = b >= 0 ? dev->unit(abs, b) : 0;
        if (tt_joy_bit(keys, BTN_GEAR_DOWN)) r->Buttons |= 0x1;   /* PreviousGear */
        if (tt_joy_bit(keys, BTN_GEAR_UP)) r->Buttons |= 0x2;     /* NextGear */
        const tt_joy_layout &l = dev->lay;
        if (l.nhats) {
            int x, y;
            tt_joy_hat_state(&l, 0, abs, keys, &x, &y);
            if (y < 0) r->Buttons |= 0x4;
            if (y > 0) r->Buttons |= 0x8;
            if (x < 0) r->Buttons |= 0x10;
            if (x > 0) r->Buttons |= 0x20;
        }
        int n = 0;   /* Button1..Button16: the other buttons in order */
        for (int i = 0; i < l.nbuttons && n < 16; i++) {
            int k = l.buttons[i];
            if (k == BTN_GEAR_DOWN || k == BTN_GEAR_UP) continue;
            if (tt_joy_bit(keys, k)) r->Buttons |= 0x40u << n;
            n++;
        }
        return S_OK;
    }
};

class StickObj final : public tt::Com<StickObj, IFlightStick> {
public:
    Dev *dev;
    ControllerPart<StickObj> ctl{ this };
    BatteryPart<StickObj> battery{ this };
    explicit StickObj(Dev *d) : dev(d) { d->addref(); }
    ~StickObj() { dev->release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return controller_qi(this, static_cast<IFlightStick *>(this), IID_IFlightStick, iid, out); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IFlightStick, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.FlightStick", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_HatSwitchKind(INT32 *v) override { if (!v) return E_POINTER; *v = 2; return S_OK; }   /* EightWay */
    HRESULT WINAPI GetButtonLabel(UINT32 b, INT32 *label) override
    {
        if (!label) return E_POINTER;
        *label = 0;
        return b == 1 || b == 2 ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetCurrentReading(FlightStickReading *r) override
    {
        if (!r) return E_POINTER;
        memset(r, 0, sizeof *r);
        r->Timestamp = now_us();
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1];
        if (!dev->state(abs, keys)) return S_OK;
        const tt_joy_layout &l = dev->lay;
        if (l.nbuttons > 0 && tt_joy_bit(keys, l.buttons[0])) r->Buttons |= 1;   /* FirePrimary: the trigger */
        if (l.nbuttons > 1 && tt_joy_bit(keys, l.buttons[1])) r->Buttons |= 2;   /* FireSecondary */
        if (l.nhats) { int x, y; tt_joy_hat_state(&l, 0, abs, keys, &x, &y); r->HatSwitch = switch_pos(x, y); }
        const tt_joy_axis *a = dev->info.abs;
        r->Roll = dev->centered(abs, ABS_X);
        r->Pitch = dev->centered(abs, ABS_Y);
        r->Yaw = a[ABS_RZ].present ? dev->centered(abs, ABS_RZ) : dev->centered(abs, ABS_RUDDER);
        r->Throttle = a[ABS_THROTTLE].present ? dev->unit(abs, ABS_THROTTLE) : 0;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ the controller list */

enum Kind { K_GAMEPAD, K_RAW, K_WHEEL, K_STICK, K_ARCADE, K_COUNT };
struct Ctl {
    Dev *dev;
    GamepadObj *pad = nullptr;
    RawObj *raw;
    WheelObj *wheel = nullptr;
    StickObj *stick = nullptr;
    IInspectable *item(int k) const
    {
        switch (k) {
        case K_GAMEPAD: return pad ? static_cast<IGamepad *>(pad) : nullptr;
        case K_RAW: return static_cast<IRawGameController *>(raw);
        case K_WHEEL: return wheel ? static_cast<IRacingWheel *>(wheel) : nullptr;
        case K_STICK: return stick ? static_cast<IFlightStick *>(stick) : nullptr;
        default: return nullptr;
        }
    }
};
std::vector<Ctl> ctls;
Handlers added[K_COUNT], removed[K_COUNT];
pthread_once_t init_once = PTHREAD_ONCE_INIT;
tt_object *wake_obj;

Ctl make_ctl(const tt_joy_info &j)
{
    Ctl c;
    c.dev = new Dev();
    c.dev->id = j.id;
    c.dev->info = j;
    tt_joy_layout_of(&j, &c.dev->lay);
    classify(c.dev);
    c.raw = new RawObj(c.dev);
    if (c.dev->gamepad) c.pad = new GamepadObj(c.dev);
    if (c.dev->wheel) c.wheel = new WheelObj(c.dev);
    if (c.dev->stick) c.stick = new StickObj(c.dev);
    return c;
}
void free_ctl(Ctl &c)
{
    c.dev->connected = false;
    if (c.pad) c.pad->Release();
    c.raw->Release();
    if (c.wheel) c.wheel->Release();
    if (c.stick) c.stick->Release();
    c.dev->release();
}

/* calls the handlers of one event with the object (dispatcher thread, no lock held) */
void fire(Handlers &h, IInspectable *obj)
{
    std::vector<tt::IUnknown *> fns;
    {
        tt::ScopedLock l(g_lock);
        for (auto &e : h.list) { e.second->AddRef(); fns.push_back(e.second); }
    }
    for (auto *f : fns) { static_cast<IEventHandler *>(f)->Invoke(nullptr, obj); f->Release(); }
}

/* brings the list in line with the input layer and raises Added/Removed */
void reconcile()
{
    std::vector<tt_joy_info> now(64);
    int n = tt_joy_list(now.data(), (int)now.size());
    now.resize((size_t)(n < 64 ? n : 64));
    std::vector<Ctl> gone, fresh;
    {
        tt::ScopedLock l(g_lock);
        for (size_t i = 0; i < ctls.size(); i++) {
            bool still = false;
            for (auto &j : now) still = still || j.id == ctls[i].dev->id;
            if (!still) { gone.push_back(ctls[i]); ctls.erase(ctls.begin() + (long)i); i--; }
        }
        for (auto &j : now) {
            bool known = false;
            for (auto &c : ctls) known = known || c.dev->id == j.id;
            if (!known) { Ctl c = make_ctl(j); ctls.push_back(c); fresh.push_back(c); }
        }
    }
    for (Ctl &c : gone) {
        c.dev->connected = false;
        for (int k = 0; k < K_COUNT; k++) if (IInspectable *o = c.item(k)) fire(removed[k], o);
        free_ctl(c);
    }
    for (Ctl &c : fresh) for (int k = 0; k < K_COUNT; k++) if (IInspectable *o = c.item(k)) fire(added[k], o);
}

/* the input thread's listener (native thread): only wakes the dispatcher */
void on_joy(void *, uint32_t, int type, int, int) { if ((type == TT_JOY_ADDED || type < 0) && wake_obj) tt_event_set(wake_obj); }

void init()
{
    std::vector<tt_joy_info> now(64);
    int n = tt_joy_list(now.data(), (int)now.size());
    {
        tt::ScopedLock l(g_lock);
        for (int i = 0; i < n && i < 64; i++) ctls.push_back(make_ctl(now[(size_t)i]));
    }
    HANDLE ev = api<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, FALSE, FALSE, nullptr);
    wake_obj = tt_handle_get(ev, TT_OBJ_EVENT);
    tt_joy_listen(on_joy, nullptr);
    HANDLE t = api<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("kernel32", "CreateThread")(
        nullptr, 0, [](void *p) WINAPI -> DWORD {
            auto wait = api<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject");
            for (;;) { wait((HANDLE)p, INFINITE); reconcile(); }
            return 0;
        }, ev, 0, nullptr);
    if (t) api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(t);
    reconcile();   /* devices that came between the list and the listener */
}

View *list_view(int k)
{
    static const ViewIids *const ids[K_COUNT] = { &vv_gamepad, &vv_raw, &vv_wheel, &vv_stick, &vv_arcade };
    View *v = new View(ids[k]);
    tt::ScopedLock l(g_lock);
    for (auto &c : ctls) if (IInspectable *o = c.item(k)) { o->AddRef(); v->items.push_back(o); }
    return v;
}

/* the object of kind k for the controller behind gc (null if it is no such controller) */
HRESULT from_controller(int k, IGameController *gc, IInspectable **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!gc) return E_INVALIDARG;
    Dev *d = nullptr;
    if (gc->QueryInterface(IID_TtWgiDevice, (void **)&d) != S_OK || !d) return S_OK;
    {
        tt::ScopedLock l(g_lock);
        for (auto &c : ctls) if (c.dev == d) { if (IInspectable *o = c.item(k)) { o->AddRef(); *out = o; } break; }
    }
    d->release();
    return S_OK;
}

/* ------------------------------------------------------------------ activation factories (statics) */

struct KindInfo { const char16_t *name; const GUID *statics, *statics2; };
const KindInfo kinds[K_COUNT] = {
    { u"Windows.Gaming.Input.Gamepad", &IID_IGamepadStatics, &IID_IGamepadStatics2 },
    { u"Windows.Gaming.Input.RawGameController", &IID_IRawGameControllerStatics, nullptr },
    { u"Windows.Gaming.Input.RacingWheel", &IID_IRacingWheelStatics, &IID_IRacingWheelStatics2 },
    { u"Windows.Gaming.Input.FlightStick", &IID_IFlightStickStatics, nullptr },
    { u"Windows.Gaming.Input.ArcadeStick", &IID_IArcadeStickStatics, &IID_IArcadeStickStatics2 },
};

class Factory final : public tt::IActivationFactory {
public:
    int k;
    struct S final : Part<IStatics, Factory> {
        using Part::Part;
        HRESULT WINAPI add_Added(IEventHandler *h, EventRegistrationToken *t) override { return add_handler(added[o_->k], h, t); }
        HRESULT WINAPI remove_Added(EventRegistrationToken t) override { return remove_handler(added[o_->k], t); }
        HRESULT WINAPI add_Removed(IEventHandler *h, EventRegistrationToken *t) override { return add_handler(removed[o_->k], h, t); }
        HRESULT WINAPI remove_Removed(EventRegistrationToken t) override { return remove_handler(removed[o_->k], t); }
        HRESULT WINAPI get_List(IInspectable **v) override { if (!v) return E_POINTER; *v = static_cast<IVectorView *>(list_view(o_->k)); return S_OK; }
        HRESULT WINAPI FromGameController(IGameController *gc, IInspectable **v) override { return from_controller(o_->k, gc, v); }
    } statics{ this };
    struct S2 final : Part<IStatics2, Factory> {
        using Part::Part;
        HRESULT WINAPI FromGameController(IGameController *gc, IInspectable **v) override { return from_controller(o_->k, gc, v); }
    } statics2{ this };
    explicit Factory(int kind) : k(kind) {}
    /* a static object of the process: references do not matter */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const KindInfo &ki = kinds[k];
        if (iid == IID_IUnknown || iid == IID_IInspectable || iid == IID_IAgileObject || iid == IID_IActivationFactory) *out = static_cast<tt::IActivationFactory *>(this);
        else if (iid == *ki.statics) *out = static_cast<IStatics *>(&statics);
        else if (ki.statics2 && iid == *ki.statics2) *out = static_cast<IStatics2 *>(&statics2);
        else { *out = nullptr; return E_NOINTERFACE; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        const KindInfo &ki = kinds[k];
        return ki.statics2 ? tt_winrt_iids(c, g, { &IID_IActivationFactory, ki.statics, ki.statics2 }) : tt_winrt_iids(c, g, { &IID_IActivationFactory, ki.statics });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(kinds[k].name, n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override { if (out) *out = nullptr; return E_NOTIMPL; }   /* static classes */
};
Factory factories[K_COUNT] = { Factory(K_GAMEPAD), Factory(K_RAW), Factory(K_WHEEL), Factory(K_STICK), Factory(K_ARCADE) };

template <int K> HRESULT get_factory(const GUID &iid, void **out)
{
    pthread_once(&init_once, init);
    return factories[K].QueryInterface(iid, out);
}

/* ------------------------------------------------------------------ Windows.Gaming.UI.GameBar */

/* Titania has no Game Bar overlay: never visible, never redirecting input, so the change events never fire
 * (handlers are kept until removed) */
struct IGameBarStatics : IInspectable {
    virtual HRESULT WINAPI add_VisibilityChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_VisibilityChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_IsInputRedirectedChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_IsInputRedirectedChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_Visible(BYTE *v) = 0;
    virtual HRESULT WINAPI get_IsInputRedirected(BYTE *v) = 0;
};
TT_GUID(IID_IGameBarStatics, 0x1DB9A292, 0xCC78, 0x4173, 0xBE, 0x45, 0xB6, 0x1E, 0x67, 0x28, 0x3E, 0xA7);

class GameBarFactory final : public tt::IActivationFactory {
public:
    Handlers visibility, redirect;
    struct S final : Part<IGameBarStatics, GameBarFactory> {
        using Part::Part;
        HRESULT WINAPI add_VisibilityChanged(tt::IUnknown *h, EventRegistrationToken *t) override { return add_handler(o_->visibility, h, t); }
        HRESULT WINAPI remove_VisibilityChanged(EventRegistrationToken t) override { return remove_handler(o_->visibility, t); }
        HRESULT WINAPI add_IsInputRedirectedChanged(tt::IUnknown *h, EventRegistrationToken *t) override { return add_handler(o_->redirect, h, t); }
        HRESULT WINAPI remove_IsInputRedirectedChanged(EventRegistrationToken t) override { return remove_handler(o_->redirect, t); }
        HRESULT WINAPI get_Visible(BYTE *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
        HRESULT WINAPI get_IsInputRedirected(BYTE *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    } statics{ this };
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override   /* a static object: references do not matter */
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IInspectable || iid == IID_IAgileObject || iid == IID_IActivationFactory) *out = static_cast<tt::IActivationFactory *>(this);
        else if (iid == IID_IGameBarStatics) *out = static_cast<IGameBarStatics *>(&statics);
        else { *out = nullptr; return E_NOINTERFACE; }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_IGameBarStatics }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.UI.GameBar", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override { if (out) *out = nullptr; return E_NOTIMPL; }   /* a static class */
} gamebar;
HRESULT get_gamebar(const GUID &iid, void **out) { return gamebar.QueryInterface(iid, out); }

} // namespace

TT_WINRT_CLASS(wgi_gamepad, u"Windows.Gaming.Input.Gamepad", get_factory<K_GAMEPAD>)
TT_WINRT_CLASS(wgi_raw, u"Windows.Gaming.Input.RawGameController", get_factory<K_RAW>)
TT_WINRT_CLASS(wgi_wheel, u"Windows.Gaming.Input.RacingWheel", get_factory<K_WHEEL>)
TT_WINRT_CLASS(wgi_stick, u"Windows.Gaming.Input.FlightStick", get_factory<K_STICK>)
TT_WINRT_CLASS(wgi_arcade, u"Windows.Gaming.Input.ArcadeStick", get_factory<K_ARCADE>)
TT_WINRT_CLASS(wgi_gamebar, u"Windows.Gaming.UI.GameBar", get_gamebar)
