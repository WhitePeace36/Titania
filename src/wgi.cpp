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
 *  - ArcadeStick: registered, with no devices (no evdev driver tells arcade sticks apart);
 *  - Custom.GameControllerFactoryManager: custom controller factories registered by hardware id,
 *    XUSB type/subtype or GIP interface id, with Hid/Xusb IGameControllerProvider objects,
 *    IGameControllerInputSink notifications and TryGetFactoryControllerFromGameController.
 * Wheels and joysticks with evdev force feedback have a ForceFeedbackMotor (RacingWheel.WheelMotor,
 * RawGameController.ForceFeedbackMotors; src/wgi_ff.cpp with the effect classes).
 * Every controller object also answers IGameController (with Headset returning null when none is
 * attached, backed by HeadsetObj / IHeadset) and IGameControllerBatteryInfo: the battery
 * report comes from the controller's power supply in /sys/class/power_supply (null for wired ones). The lists are snapshots, as on
 * Windows; the objects of a controller stay the same while it is connected. Added/Removed handlers
 * run on a dispatcher thread (a Windows thread): the input layer's listener only signals it.
 */
#include "winrt.h"
#include "hid.h"
#include "joystick.h"
#include "com_server.h"
#include "util/sysv_lock.h"
extern void tt_com_mta_retire_drop(bool drain_now);
extern void tt_com_mta_drain_retired(void);
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_identity.h"
#include "util/com_slots.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/pad_layout.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/hidraw.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <string>
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* interfaces Titania calls on application objects (event handlers) need external linkage
 * (CLAUDE.md, "Known gotchas"); the others follow windows.gaming.input.h */
typedef int32_t INT32;
typedef uint16_t UINT16;

namespace tt_wgi {
using tt::IInspectable;
struct alignas(8) GamepadReading {
    alignas(8) ULONGLONG Timestamp;
    UINT32 Buttons;
    alignas(8) DOUBLE LeftTrigger, RightTrigger, LeftThumbstickX, LeftThumbstickY, RightThumbstickX, RightThumbstickY;
};
struct alignas(8) GamepadVibration { alignas(8) DOUBLE LeftMotor, RightMotor, LeftTrigger, RightTrigger; };
struct alignas(8) RacingWheelReading {
    alignas(8) ULONGLONG Timestamp;
    UINT32 Buttons;
    INT32 PatternShifterGear;
    alignas(8) DOUBLE Wheel, Throttle, Brake, Clutch, Handbrake;
};
struct alignas(8) FlightStickReading {
    alignas(8) ULONGLONG Timestamp;
    UINT32 Buttons;
    INT32 HatSwitch;
    alignas(8) DOUBLE Roll, Pitch, Yaw, Throttle;
};
struct alignas(8) ArcadeStickReading { alignas(8) ULONGLONG Timestamp; UINT32 Buttons; };
static_assert(sizeof(GamepadReading) == 64 && alignof(GamepadReading) == 8 &&
              offsetof(GamepadReading, Buttons) == 8 && offsetof(GamepadReading, LeftTrigger) == 16 &&
              offsetof(GamepadReading, RightThumbstickY) == 56, "GamepadReading MSVC ABI");
static_assert(sizeof(GamepadVibration) == 32 && alignof(GamepadVibration) == 8, "GamepadVibration MSVC ABI");
static_assert(sizeof(RacingWheelReading) == 56 && alignof(RacingWheelReading) == 8 &&
              offsetof(RacingWheelReading, Wheel) == 16, "RacingWheelReading MSVC ABI");
static_assert(sizeof(FlightStickReading) == 48 && alignof(FlightStickReading) == 8 &&
              offsetof(FlightStickReading, Roll) == 16, "FlightStickReading MSVC ABI");
static_assert(sizeof(ArcadeStickReading) == 16 && alignof(ArcadeStickReading) == 8 &&
              offsetof(ArcadeStickReading, Buttons) == 8, "ArcadeStickReading MSVC ABI");
struct GameControllerVersionInfo { UINT16 Major, Minor, Build, Revision; };
static_assert(sizeof(GameControllerVersionInfo) == 8);
enum XusbDeviceType : INT32 { XusbDeviceType_Unknown = 0, XusbDeviceType_Gamepad = 1 };
enum XusbDeviceSubtype : INT32 {
    XusbDeviceSubtype_Unknown = 0, XusbDeviceSubtype_Gamepad = 1, XusbDeviceSubtype_ArcadePad = 2,
    XusbDeviceSubtype_ArcadeStick = 3, XusbDeviceSubtype_FlightStick = 4, XusbDeviceSubtype_Wheel = 5,
    XusbDeviceSubtype_Guitar = 6, XusbDeviceSubtype_GuitarAlternate = 7, XusbDeviceSubtype_GuitarBass = 8,
    XusbDeviceSubtype_DrumKit = 9, XusbDeviceSubtype_DancePad = 10,
};

struct IEventHandler : tt::IUnknown {
    virtual HRESULT WINAPI Invoke(IInspectable *sender, IInspectable *args) = 0;
};
struct IHeadset : IInspectable {
    virtual HRESULT WINAPI get_CaptureDeviceId(HSTRING *v) = 0;
    virtual HRESULT WINAPI get_RenderDeviceId(HSTRING *v) = 0;
};
struct IGameController : IInspectable {
    virtual HRESULT WINAPI add_HeadsetConnected(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_HeadsetConnected(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_HeadsetDisconnected(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_HeadsetDisconnected(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI add_UserChanged(tt::IUnknown *h, EventRegistrationToken *t) = 0;
    virtual HRESULT WINAPI remove_UserChanged(EventRegistrationToken t) = 0;
    virtual HRESULT WINAPI get_Headset(IHeadset **v) = 0;
    virtual HRESULT WINAPI get_IsWireless(BYTE *v) = 0;
    virtual HRESULT WINAPI get_User(IInspectable **v) = 0;
};
struct IGameControllerInputSink : IInspectable {
    virtual HRESULT WINAPI OnInputResumed(UINT64 timestamp) = 0;
    virtual HRESULT WINAPI OnInputSuspended(UINT64 timestamp) = 0;
};
struct IGameControllerProvider : IInspectable {
    virtual HRESULT WINAPI get_FirmwareVersionInfo(GameControllerVersionInfo *v) = 0;
    virtual HRESULT WINAPI get_HardwareProductId(UINT16 *v) = 0;
    virtual HRESULT WINAPI get_HardwareVendorId(UINT16 *v) = 0;
    virtual HRESULT WINAPI get_HardwareVersionInfo(GameControllerVersionInfo *v) = 0;
    virtual HRESULT WINAPI get_IsConnected(BYTE *v) = 0;
};
struct IHidGameControllerProvider : IInspectable {
    virtual HRESULT WINAPI get_UsageId(UINT16 *v) = 0;
    virtual HRESULT WINAPI get_UsagePage(UINT16 *v) = 0;
    virtual HRESULT WINAPI GetFeatureReport(BYTE id, UINT32 report_len, BYTE *report_buf) = 0;
    virtual HRESULT WINAPI SendFeatureReport(BYTE id, UINT32 report_len, BYTE *report_buf) = 0;
    virtual HRESULT WINAPI SendOutputReport(BYTE id, UINT32 report_len, BYTE *report_buf) = 0;
};
struct IXusbGameControllerProvider : IInspectable {
    virtual HRESULT WINAPI SetVibration(DOUBLE rumble_intensity, DOUBLE buzz_intensity) = 0;
};
struct ICustomGameControllerFactory : IInspectable {
    virtual HRESULT WINAPI CreateGameController(IGameControllerProvider *provider, IInspectable **v) = 0;
    virtual HRESULT WINAPI OnGameControllerAdded(IGameController *v) = 0;
    virtual HRESULT WINAPI OnGameControllerRemoved(IGameController *v) = 0;
};
struct IGameControllerFactoryManagerStatics : IInspectable {
    virtual HRESULT WINAPI RegisterCustomFactoryForGipInterface(ICustomGameControllerFactory *factory, GUID interfaceId) = 0;
    virtual HRESULT WINAPI RegisterCustomFactoryForHardwareId(ICustomGameControllerFactory *factory, UINT16 vendor_id, UINT16 product_id) = 0;
    virtual HRESULT WINAPI RegisterCustomFactoryForXusbType(ICustomGameControllerFactory *factory, XusbDeviceType type, XusbDeviceSubtype subtype) = 0;
};
struct IGameControllerFactoryManagerStatics2 : IInspectable {
    virtual HRESULT WINAPI TryGetFactoryControllerFromGameController(ICustomGameControllerFactory *factory, IGameController *controller, IGameController **v) = 0;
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
TT_GUID(IID_IHeadset, 0x3FD156EF, 0x6925, 0x3FA8, 0x91, 0x81, 0x02, 0x9C, 0x52, 0x23, 0xAE, 0x3B);
TT_GUID(IID_IGameControllerInputSink, 0x1FF6F922, 0xC640, 0x4C78, 0xA8, 0x20, 0x9A, 0x71, 0x5C, 0x55, 0x8B, 0xCB);
TT_GUID(IID_IGameControllerProvider, 0xE6D73982, 0x2996, 0x4559, 0xB1, 0x6C, 0x3E, 0x57, 0xD4, 0x6E, 0x58, 0xD6);
TT_GUID(IID_IHidGameControllerProvider, 0x95CE3AF4, 0xABF0, 0x4B68, 0xA0, 0x81, 0x3B, 0x7D, 0xE7, 0x3F, 0xF0, 0xE7);
TT_GUID(IID_IXusbGameControllerProvider, 0x6E2971EB, 0x0EFB, 0x48B4, 0x80, 0x8B, 0x83, 0x76, 0x43, 0xB2, 0xF2, 0x16);
TT_GUID(IID_ICustomGameControllerFactory, 0x69A0AE5E, 0x758E, 0x4CBE, 0xAC, 0xE6, 0x62, 0x15, 0x5F, 0xE9, 0x12, 0x6F);
TT_GUID(IID_IGameControllerFactoryManagerStatics, 0x36CB66E3, 0xD0A1, 0x4986, 0xA2, 0x4C, 0x40, 0xB1, 0x37, 0xDE, 0xBA, 0x9E);
TT_GUID(IID_IGameControllerFactoryManagerStatics2, 0xEACE5644, 0x19DF, 0x4115, 0xB3, 0x2A, 0x27, 0x93, 0xE2, 0xAE, 0xA3, 0xBB);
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

#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
extern "C" {
WINAPI uint64_t tt_qpc_fast_100ns(void);
WINAPI uint64_t tt_joy_rumble_gen(void);
WINAPI int tt_joy_rumble_stamped(uint32_t id, uint16_t strong, uint16_t weak, uint64_t *gen_out);
}
/* reading time stamps: QueryPerformanceCounter's clock in microseconds (it counts host suspend; bug: CLOCK_MONOTONIC) */
static inline __attribute__((always_inline)) ULONGLONG now_us() { return tt_qpc_fast_100ns() / 10; }

/* Bumped lock-free on every joystick event or Dev disconnect so GetCurrentReading fast paths stay 0-spill & lock-free. */
alignas(64) uint32_t g_joy_event_gen = 1;

static inline __attribute__((always_inline)) bool wgi_writable_inline(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (last < a) return false;
    uintptr_t cur = a;
    for (;;) {
        if (!tt_touch_write_byte((void *)cur)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
static inline __attribute__((always_inline)) bool wgi_poke_copy_inline(void *dst, const void *src, size_t n)
{
    int ok = 1;
    if (n)
        __asm__ volatile(
            "cld\n\t"
            "1: rep movsb\n\t"
            "movl $1, %0\n\t"
            "jmp 3f\n\t"
            "2: xorl %0, %0\n\t"
            "3:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long 2b - .\n.popsection\n"
            : "=&r"(ok), "+S"(src), "+D"(dst), "+c"(n)
            :
            : "memory", "cc");
    return ok != 0;
}
static WINAPI __attribute__((noinline, cold)) bool wgi_poke_zero_ms(void *dst, size_t n)
{
    return tt_poke_zero(dst, n);
}
static inline __attribute__((always_inline)) void wgi_copy_0xmm(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8) {
        uint64_t w; memcpy(&w, s, 8); memcpy(d, &w, 8);
        s += 8; d += 8; n -= 8;
    }
    if (n >= 4) {
        uint32_t w; memcpy(&w, s, 4); memcpy(d, &w, 4);
        s += 4; d += 4; n -= 4;
    }
    while (n--) *d++ = *s++;
}

/* ------------------------------------------------------------------ IInspectable helpers */

/* a further interface of an object: everything IUnknown/IInspectable goes to the owner */
template <class I, class O> struct Part : I {
    O *o_;
    explicit Part(O *o) : o_(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return o_->AddRef(); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return o_->Release(); }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return o_->GetTrustLevel(t); }
};
HRESULT class_name(const char16_t *n, HSTRING *out) { if (!out) return E_POINTER; return tt_hstring_create(n, out); }
HRESULT trust(int *t) { if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER; *t = 0; /* BaseTrust */ return S_OK; }

/* ------------------------------------------------------------------ collections */

struct ViewIids { const GUID *view, *iterable, *iterator; const char16_t *name; };

class View;
class Iterator final : public tt::Com<Iterator, IIterator> {
    View *v_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    UINT32 i_ = 0;
public:
    explicit Iterator(View *v);
    ~Iterator();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.Collections.IIterator`1", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Current(IInspectable **v) override;
    HRESULT WINAPI TT_NOSP get_HasCurrent(BYTE *v) override;
    HRESULT WINAPI TT_NOSP MoveNext(BYTE *v) override;
    HRESULT WINAPI TT_NOSP GetMany(UINT32 cap, IInspectable **items, UINT32 *n) override;
};

template <class T> inline bool zero_out(T **p) { return tt_poke(p, (T *)nullptr); }
inline bool zero_out(void *p, size_t n) { return tt_poke_zero(p, n); }
template <class T> inline HRESULT wgi_poke_out(T *dst, T val)
{
    return (dst && tt_probe_poke_copy(dst, &val, sizeof val)) ? S_OK : E_POINTER;
}

template <class T> HRESULT wgi_out_ptr(T **out, T *obj, bool addref = false)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) {
        if (!addref && obj) obj->Release();
        return E_POINTER;
    }
    if (addref && obj) obj->AddRef();
    if (!tt_poke(out, obj)) {
        if (obj) obj->Release();
        return E_POINTER;
    }
    return S_OK;
}

class View final : public tt::Com<View, IVectorView> {
public:
    std::vector<IInspectable *> items;   /* referenced */
    const ViewIids *ids;
    struct IterablePart final : Part<IIterable, View> {
        using Part::Part;
        HRESULT WINAPI First(IIterator **v) override
        {
            if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
            IIterator *it = new (std::nothrow) Iterator(o_);
            if (!it) return E_OUTOFMEMORY;
            return wgi_out_ptr(v, it);
        }
    } iterable{ this };
    explicit View(const ViewIids *i) : ids(i) {}
    ~View() { for (auto *p : items) p->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == *ids->view) r = static_cast<IVectorView *>(this);
        else if (g == *ids->iterable) r = static_cast<IIterable *>(&iterable);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, r, static_cast<IVectorView *>(this));
    }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { ids->view, ids->iterable }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(ids->name, n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI GetAt(UINT32 i, IInspectable **v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v) || !zero_out(v)) return E_POINTER;
        if (i >= items.size()) return E_BOUNDS;
        return wgi_out_ptr(v, items[i], true);
    }
    HRESULT WINAPI TT_NOSP get_Size(UINT32 *v) override { return wgi_poke_out(v, (UINT32)items.size()); }
    HRESULT WINAPI TT_NOSP IndexOf(IInspectable *item, UINT32 *i, BYTE *found) override
    {
        if (!i || !found) return E_POINTER;
        UINT32 idx = 0;
        BYTE f = 0;
        for (UINT32 k = 0; k < items.size(); k++) if (items[k] == item) { idx = k; f = 1; break; }
        return (tt_probe_poke_copy(i, &idx, sizeof idx) && tt_probe_poke_copy(found, &f, sizeof f)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, IInspectable **out, UINT32 *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n)) || !tt_poke(n, (UINT32)0)) return E_POINTER;
        if (cap) {
            size_t bytes = 0;
            if (!out || !tt::checked_mul((size_t)cap, sizeof(*out), &bytes) || !tt_mem_writable(out, bytes) || !zero_out(out, bytes))
                return E_POINTER;
        }
        /* Win11 26100 WGI IVectorView::GetMany returns E_BOUNDS when start >= size (commit 51fd6394e). */
        if (start >= items.size()) return E_BOUNDS;
        UINT32 k = 0;
        for (; k < cap && start + k < items.size(); k++) {
            IInspectable *item = items[start + k];
            item->AddRef();
            if (!tt_poke(&out[k], item)) {
                item->Release();
                for (UINT32 j = 0; j < k; j++) { items[start + j]->Release(); tt_poke(&out[j], (IInspectable *)nullptr); }
                return E_POINTER;
            }
        }
        if (!tt_poke(n, k)) {
            for (UINT32 j = 0; j < k; j++) { items[start + j]->Release(); tt_poke(&out[j], (IInspectable *)nullptr); }
            return E_POINTER;
        }
        return S_OK;
    }
};
Iterator::Iterator(View *v) : v_(v) { v_->AddRef(); }
Iterator::~Iterator() { pthread_mutex_destroy(&mu_); v_->Release(); }
HRESULT WINAPI TT_NOSP Iterator::QueryInterface(const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == *v_->ids->iterator) {
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IIterator *>(this), static_cast<IIterator *>(this));
    }
    return E_NOINTERFACE;
}
HRESULT WINAPI Iterator::GetIids(ULONG *c, GUID **g) { return tt_winrt_iids(c, g, { v_->ids->iterator }); }
HRESULT WINAPI Iterator::get_Current(IInspectable **v)
{
    if (!v || !tt_mem_writable(v, sizeof *v) || !tt_poke(v, (IInspectable *)nullptr)) return E_POINTER;
    IInspectable *item = nullptr;
    {
        tt::SysvScopedLock l(mu_);
        if (i_ >= v_->items.size()) return E_BOUNDS;
        item = v_->items[i_];
    }
    return wgi_out_ptr(v, item, true);
}
HRESULT WINAPI TT_NOSP Iterator::get_HasCurrent(BYTE *v)
{
    BYTE has = 0;
    { tt::ScopedLock l(mu_); has = i_ < v_->items.size() ? 1 : 0; }
    return wgi_poke_out(v, has);
}
HRESULT WINAPI TT_NOSP Iterator::MoveNext(BYTE *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    BYTE has = 0;
    UINT32 prev = 0, next = 0;
    {
        tt::ScopedLock l(mu_);
        prev = i_;
        next = i_ < v_->items.size() ? i_ + 1 : i_;
        i_ = next;
        has = next < v_->items.size() ? 1 : 0;
    }
    if (!tt_probe_poke_copy(v, &has, sizeof has)) {
        tt::ScopedLock l(mu_);
        if (i_ == next) i_ = prev;
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT WINAPI __attribute__((noinline)) wgi_iter_get_many_staged(
    View *v, pthread_mutex_t *mu, UINT32 *idx, UINT32 start, UINT32 take, IInspectable **out, UINT32 *n)
{
    std::vector<IInspectable *> staged;
    if (!tt::try_vec_grow(staged, take)) {
        tt::SysvScopedLock l(*mu);
        if (*idx == start + take) *idx = start;
        return E_OUTOFMEMORY;
    }
    for (UINT32 j = 0; j < take; j++) {
        IInspectable *item = v->items[(size_t)start + j];
        item->AddRef();
        staged.push_back(item);
    }
    size_t copy_bytes = (size_t)take * sizeof(*out);
    UINT32 zero = 0;
    bool ok = tt_poke_copy(n, &take, sizeof(take));
    bool poked_out = false;
    if (ok) {
        poked_out = true;
        ok = tt_poke_copy(out, staged.data(), copy_bytes);
    }
    if (!ok) {
        if (poked_out) {
            size_t wiped = 0;
            tt_poke_zero(out, copy_bytes, &wiped);
        }
        tt_poke_copy(n, &zero, sizeof(zero));
        for (IInspectable *item : staged) item->Release();
        tt::SysvScopedLock l(*mu);
        if (*idx == start + take) *idx = start;
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP Iterator::GetMany(UINT32 cap, IInspectable **out, UINT32 *n)
{
    UINT32 zero = 0;
    if (!n || !tt_probe_poke_copy(n, &zero, sizeof(zero))) return E_POINTER;
    size_t bytes = 0;
    if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(*out), &bytes) || !tt_mem_writable(out, bytes) || !zero_out(out, bytes)))
        return E_POINTER;
    if (!cap) return S_OK;
    UINT32 start = 0, take = 0;
    {
        tt::ScopedLock l(mu_);
        start = i_;
        size_t avail = i_ < v_->items.size() ? v_->items.size() - i_ : 0;
        take = cap < avail ? cap : (UINT32)avail;
        i_ = start + take;
    }
    if (!take) return S_OK;
    return wgi_iter_get_many_staged(v_, &mu_, &i_, start, take, out, n);
}

const ViewIids vv_gamepad = { &IID_VV_Gamepad, &IID_IT_Gamepad, &IID_IR_Gamepad, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.Gamepad>" };
const ViewIids vv_raw = { &IID_VV_Raw, &IID_IT_Raw, &IID_IR_Raw, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.RawGameController>" };
const ViewIids vv_wheel = { &IID_VV_Wheel, &IID_IT_Wheel, &IID_IR_Wheel, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.RacingWheel>" };
const ViewIids vv_stick = { &IID_VV_Stick, &IID_IT_Stick, &IID_IR_Stick, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.FlightStick>" };
const ViewIids vv_arcade = { &IID_VV_Arcade, &IID_IT_Arcade, &IID_IR_Arcade, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.ArcadeStick>" };
const ViewIids vv_motor = { &IID_VV_Motor, &IID_IT_Motor, &IID_IR_Motor, u"Windows.Foundation.Collections.IVectorView`1<Windows.Gaming.Input.ForceFeedback.ForceFeedbackMotor>" };
const ViewIids vv_haptics = { &IID_VV_Haptics, &IID_IT_Haptics, &IID_IR_Haptics, u"Windows.Foundation.Collections.IVectorView`1<Windows.Devices.Haptics.SimpleHapticsController>" };

/* ------------------------------------------------------------------ devices */

/* Windows.Gaming.Input.Headset: evdev exposes no controller headset audio endpoint, so Dev::headset
 * remains null until a controller headset producer is wired up */
/* Apartment-bound WinRT delegate box for WGI event handlers (non-handler objects use tt::ComBoxNode<T>). */
struct WgiHandlerBox {
    tt::IUnknown *p;
    LONG refs;
    int32_t apt = 0;
    static WgiHandlerBox *make(tt::IUnknown *obj, int32_t a = 0)
    {
        if (!obj || !tt::com_addref_safe(obj)) return nullptr;
        WgiHandlerBox *b = new (std::nothrow) WgiHandlerBox{ obj, 1, a };
        if (!b) tt::com_release_safe(obj);
        return b;
    }
    void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            tt::IUnknown *old = p;
            int32_t a = apt;
            delete this;
            if (old && !tt_unwind_ending) tt_winrt_release_on_apt(a, old);
        }
    }
};

class HeadsetObj final : public tt::Com<HeadsetObj, IHeadset> {
public:
    std::u16string capture_id, render_id;
    IInspectable *battery_report = nullptr;   /* headset battery is not exposed by evdev */
    struct Battery final : Part<IGameControllerBatteryInfo, HeadsetObj> {
        using Part::Part;
        HRESULT WINAPI TryGetBatteryReport(IInspectable **v) override
        {
            return wgi_out_ptr(v, this->o_->battery_report, true);
        }
    } battery{ this };
    HeadsetObj(std::u16string cap, std::u16string ren) : capture_id(std::move(cap)), render_id(std::move(ren)) {}
    ~HeadsetObj() { if (battery_report) battery_report->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IHeadset)
            r = static_cast<IHeadset *>(this);
        else if (g == IID_IGameControllerBatteryInfo)
            r = static_cast<IGameControllerBatteryInfo *>(&battery);
        else
            return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, r, static_cast<IHeadset *>(this));
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IHeadset, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.Headset", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_CaptureDeviceId(HSTRING *v) override { if (!v) return E_POINTER; return tt_hstring_create(capture_id.c_str(), v); }
    HRESULT WINAPI get_RenderDeviceId(HSTRING *v) override { if (!v) return E_POINTER; return tt_hstring_create(render_id.c_str(), v); }
};

struct Dev {
    LONG refs = 1;
    uint32_t id;
    tt_joy_info info;
    tt_joy_layout lay;
    tt_pad_layout play;
    bool connected = true, gamepad, xusb, wheel, stick;
    GamepadVibration vib = {};
    uint16_t vib_sent_strong = 0, vib_sent_weak = 0;
    uint64_t vib_sent_gen = 0, vib_seq = 0;
    tt::ComBoxNode<IInspectable> *motor = nullptr;
    IInspectable *paired_user = nullptr;   /* not paired to a Windows user */
    tt::ComBoxNode<HeadsetObj> *headset = nullptr;   /* null when no controller headset is attached */
    bool motor_made = false;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* vib, motor, headset */
    pthread_mutex_t snap_lock = PTHREAD_MUTEX_INITIALIZER;   /* seqlock writers for GetCurrentReading snapshots */
    uint32_t gp_snap_seq = 0, gp_snap_gen = 0;
    uint8_t gp_snap_valid = 0;
    GamepadReading gp_snap = {};
    uint32_t raw_snap_seq = 0, raw_snap_gen = 0;
    uint8_t raw_snap_valid = 0;
    int raw_nbtn = 0, raw_nsw = 0, raw_nax = 0;
    uint8_t raw_buttons[128] = {};
    INT32 raw_switches[4] = {};
    DOUBLE raw_axes[16] = {};
    uint32_t wheel_snap_seq = 0, wheel_snap_gen = 0;
    uint8_t wheel_snap_valid = 0;
    RacingWheelReading wheel_snap = {};
    uint32_t stick_snap_seq = 0, stick_snap_gen = 0;
    uint8_t stick_snap_valid = 0;
    FlightStickReading stick_snap = {};
    ~Dev() {
        if (!tt_unwind_ending) {
            if (motor) motor->release();
            if (paired_user) paired_user->Release();
            if (headset) headset->release();
        }
        pthread_mutex_destroy(&lock);
        pthread_mutex_destroy(&snap_lock);
    }
    bool is_connected() const { return __atomic_load_n(&connected, __ATOMIC_ACQUIRE); }
    void disconnect()
    {
        __atomic_store_n(&connected, false, __ATOMIC_RELEASE);
        __atomic_store_n(&gp_snap_valid, (uint8_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&raw_snap_valid, (uint8_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&wheel_snap_valid, (uint8_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&stick_snap_valid, (uint8_t)0, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_joy_event_gen, 1u, __ATOMIC_RELEASE);
    }
    /* the force feedback motor (one per device, so StopAllEffects and the master gain cover every effect);
     * gamepads have none: their motors are Gamepad.Vibration, as on Windows */
    IInspectable *ff_motor()
    {
        tt::ComBoxNode<IInspectable> *box = nullptr;
        bool need_make = false;
        {
            tt::SysvScopedLock l(lock);
            if (motor_made) {
                box = motor;
                if (box) box->pin();
            } else if (gamepad) {
                motor_made = true;
            } else {
                need_make = true;
            }
        }
        if (need_make) {
            IInspectable *raw_m = tt_wgi_ff_motor(id, info, wheel);
            tt::ComBoxNode<IInspectable> *created = tt::ComBoxNode<IInspectable>::adopt(raw_m);
            tt::ComBoxNode<IInspectable> *extra = nullptr;
            {
                tt::SysvScopedLock l(lock);
                if (!motor_made) {
                    motor = created;
                    motor_made = true;
                    box = motor;
                    if (box) box->pin();
                } else {
                    extra = created;
                    box = motor;
                    if (box) box->pin();
                }
            }
            if (extra) extra->release();
        }
        if (!box) return nullptr;
        IInspectable *ret = box->ptr;
        ret->AddRef();
        box->release();
        return ret;
    }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
    /* current values: false once the device is gone (readings are then neutral) */
    bool state(int *abs, uint8_t *keys) { memset(keys, 0, KEY_CNT / 8 + 1); return is_connected() && tt_joy_state(id, abs, keys); }
    double unit(const int *abs, int code) const   /* 0..1 over the axis range */
    {
        const tt_joy_axis &a = info.abs[code];
        if (!a.present || a.max <= a.min) return 0;
        double v = ((double)abs[code] - a.min) / ((double)a.max - a.min);
        return v < 0 ? 0 : v > 1 ? 1 : v;
    }
    double centered(const int *abs, int code) const { return info.abs[code].present ? unit(abs, code) * 2 - 1 : 0; }
    int raw_axis_count() const
    {
        if (!play.xbox) return lay.naxes;
        int n = 0;
        for (int i = 0; i < 5; i++) if (play.ax[i] != -1) n++;
        return n;
    }
    int raw_button_count() const { return play.xbox ? play.nbuttons : lay.nbuttons; }
    int raw_switch_count() const
    {
        int n = 0;
        for (int i = 0; i < lay.nhats; i++) if (!tt_pad_skip_hat(play, lay.hats[i])) n++;
        return n;
    }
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
    d->xusb = d->gamepad && j.vendor != 0x054C && j.vendor != 0x057E;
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
    std::vector<std::pair<int64_t, WgiHandlerBox *>> list;
};
int64_t next_token = 1;
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;   /* controller list, handler lists */
HRESULT add_handler(Handlers &h, tt::IUnknown *fn, EventRegistrationToken *t)
{
    if (!fn || !t || !tt_probe_com_slots(fn, { 0, 1, 2 }, false)) return E_INVALIDARG;
    if (!tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    WgiHandlerBox *box = WgiHandlerBox::make(fn);
    if (!box) return E_OUTOFMEMORY;
    tt::UnwindUndo box_u(box, [](void *p) { if (p && !tt_unwind_ending) static_cast<WgiHandlerBox *>(p)->release(); });
    box->apt = tt_winrt_delegate_apt(fn);
    bool poked = false;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_lock);
        if (!tt::try_vec_grow(h.list, h.list.size() + 1)) {
            oom = true;
        } else {
            int64_t tok = next_token;
            poked = tt_poke_copy(&t->value, &tok, sizeof tok);
            if (poked) {
                next_token = tok + 1;
                h.list.push_back({ tok, box });
            }
        }
    }
    box_u.end();
    if (oom) {
        box->release();
        return E_OUTOFMEMORY;
    }
    if (!poked) {
        box->release();
        return E_POINTER;
    }
    return S_OK;
}
WINAPI __attribute__((noinline)) HRESULT remove_handler(Handlers &h, EventRegistrationToken t)
{
    WgiHandlerBox *box = nullptr;
    {
        tt::SysvScopedLock l(g_lock);
        const size_t n = h.list.size();
        auto *d = h.list.data();
        for (size_t i = 0; i < n; i++) {
            if (d[i].first == t.value) {
                box = d[i].second;
                if (i + 1 < n) d[i] = d[n - 1];
                h.list.erase(h.list.end() - 1);
                break;
            }
        }
    }
    if (box) box->release();
    return S_OK;   /* unknown tokens are ignored, as on Windows */
}

/* ------------------------------------------------------------------ controller objects */

template <class O> struct ControllerPart final : Part<IGameController, O> {
    Handlers headset_on, headset_off, user;
    using Part<IGameController, O>::Part;
    ~ControllerPart() = default;
    WgiHandlerBox *pop_handler()
    {
        for (Handlers *h : { &headset_on, &headset_off, &user }) {
            if (!h->list.empty()) {
                WgiHandlerBox *b = h->list.back().second;
                h->list.pop_back();
                return b;
            }
        }
        return nullptr;
    }
    HRESULT WINAPI TT_NOSP add_HeadsetConnected(tt::IUnknown *h, EventRegistrationToken *t) override { tt::SelfPin<O> pin(this->o_); return add_handler(headset_on, h, t); }
    HRESULT WINAPI remove_HeadsetConnected(EventRegistrationToken t) override { return remove_handler(headset_on, t); }
    HRESULT WINAPI add_HeadsetDisconnected(tt::IUnknown *h, EventRegistrationToken *t) override { tt::SelfPin<O> pin(this->o_); return add_handler(headset_off, h, t); }
    HRESULT WINAPI remove_HeadsetDisconnected(EventRegistrationToken t) override { return remove_handler(headset_off, t); }
    HRESULT WINAPI TT_NOSP add_UserChanged(tt::IUnknown *h, EventRegistrationToken *t) override { tt::SelfPin<O> pin(this->o_); return add_handler(user, h, t); }
    HRESULT WINAPI remove_UserChanged(EventRegistrationToken t) override { return remove_handler(user, t); }
    HRESULT WINAPI get_Headset(IHeadset **v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        tt::ComBoxNode<HeadsetObj> *box = nullptr;
        if (__atomic_load_n(&this->o_->dev->headset, __ATOMIC_ACQUIRE)) {
            tt::SysvScopedLock l(this->o_->dev->lock);
            box = this->o_->dev->headset;
            if (box) box->pin();
        }
        IHeadset *h = box ? box->ptr : nullptr;
        if (h) h->AddRef();
        if (box) box->release();
        return wgi_out_ptr(v, h);
    }
    HRESULT WINAPI TT_NOSP get_IsWireless(BYTE *v) override { return wgi_poke_out(v, (BYTE)(this->o_->dev->info.bustype == BUS_BLUETOOTH)); }
    HRESULT WINAPI get_User(IInspectable **v) override
    {
        return wgi_out_ptr(v, this->o_->dev->paired_user, true);
    }
};
/* ------------------------------------------------------------------ battery reports */

} // namespace

namespace tt_wgi {
struct IReferenceInt32 : IInspectable { virtual HRESULT WINAPI get_Value(INT32 *v) = 0; };
struct IBatteryReport : IInspectable {
    virtual HRESULT WINAPI get_ChargeRateInMilliwatts(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_DesignCapacityInMilliwattHours(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_FullChargeCapacityInMilliwattHours(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_RemainingCapacityInMilliwattHours(IReferenceInt32 **v) = 0;
    virtual HRESULT WINAPI get_Status(INT32 *v) = 0;
};
} // namespace tt_wgi

namespace {
TT_GUID(IID_IReferenceInt32, 0x548cefbd, 0xbc8a, 0x5fa0, 0x8d, 0xf2, 0x95, 0x74, 0x40, 0xfc, 0x8b, 0xf4);
TT_GUID(IID_IBatteryReport, 0xc9858c3a, 0x4e13, 0x420a, 0xa8, 0xd0, 0x24, 0xf1, 0x8f, 0x39, 0x54, 0x01);

class Int32Ref final : public tt::Com<Int32Ref, IReferenceInt32> {
    INT32 v_;
public:
    explicit Int32Ref(INT32 v) : v_(v) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IReferenceInt32 }); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IReferenceInt32 }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.IReference`1<Int32>", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI TT_NOSP get_Value(INT32 *v) override { return wgi_poke_out(v, v_); }
};
/* a snapshot of the battery (values < 0: not reported) */
class BatteryReport final : public tt::Com<BatteryReport, IBatteryReport> {
public:
    INT32 rate = INT32_MIN, design = INT32_MIN, full = INT32_MIN, remaining = INT32_MIN, status = 0;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IBatteryReport }); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IBatteryReport }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Devices.Power.BatteryReport", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    static HRESULT make_i32_ref(INT32 val, IReferenceInt32 **v)
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        if (val == INT32_MIN) return tt_poke(v, (IReferenceInt32 *)nullptr) ? S_OK : E_POINTER;
        IReferenceInt32 *r = new (std::nothrow) Int32Ref(val);
        if (!r) return E_OUTOFMEMORY;
        return wgi_out_ptr(v, r);
    }
    HRESULT WINAPI get_ChargeRateInMilliwatts(IReferenceInt32 **v) override { return make_i32_ref(rate, v); }
    HRESULT WINAPI get_DesignCapacityInMilliwattHours(IReferenceInt32 **v) override { return make_i32_ref(design, v); }
    HRESULT WINAPI get_FullChargeCapacityInMilliwattHours(IReferenceInt32 **v) override { return make_i32_ref(full, v); }
    HRESULT WINAPI get_RemainingCapacityInMilliwattHours(IReferenceInt32 **v) override { return make_i32_ref(remaining, v); }
    HRESULT WINAPI TT_NOSP get_Status(INT32 *v) override { return wgi_poke_out(v, status); }
};

/* the controller's battery (cached async snapshot from src/xinput.cpp's battery_thread) */
HRESULT controller_battery(uint32_t id, IInspectable **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out) || !tt_poke(out, (IInspectable *)nullptr)) return E_POINTER;
    tt_joy_battery_info b;
    if (!::tt_joy_battery_cached(id, &b)) return S_OK;
    BatteryReport *r = new (std::nothrow) BatteryReport;
    if (!r) return E_OUTOFMEMORY;
    r->status = b.status; r->remaining = b.remaining; r->full = b.full; r->design = b.design;
    if (b.has_rate) r->rate = b.rate;
    return wgi_out_ptr(out, static_cast<IInspectable *>(r));
}

template <class O> struct BatteryPart final : Part<IGameControllerBatteryInfo, O> {
    using Part<IGameControllerBatteryInfo, O>::Part;
    /* null for controllers without a battery (wired ones) */
    HRESULT WINAPI TryGetBatteryReport(IInspectable **v) override
    {
        if (!v) return E_POINTER;
        return controller_battery(this->o_->dev->info.id, v);
    }
};

/* common QueryInterface for controller objects: IUnknown/IInspectable/IAgileObject and the main IID
 * give the main interface, IGameController and the battery info their parts */
template <class O, class Main> HRESULT WINAPI TT_NOSP controller_qi(O *o, Main *main, const GUID &main_iid, const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    tt::IUnknown *r = nullptr;
    if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == main_iid) r = main;
    else if (g == IID_IGameController) r = &o->ctl;
    else if (g == IID_IGameControllerBatteryInfo) r = &o->battery;
    if (!r) return E_NOINTERFACE;
    r->AddRef();
    return tt_com_qi_publish_ref(out, r, r);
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

template <class Derived, class Iface>
class ControllerCom : public tt::Com<Derived, Iface> {
    LONG own_refs_ = 1;
public:
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *o = static_cast<Derived *>(p);
        if (!o || tt_unwind_ending) return;
        tt::UnwindUndo retry(o, destroy);
        while (WgiHandlerBox *b = o->ctl.pop_handler()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            b->release();
        }
        retry.end();
        delete o;
    }
    static WINAPI __attribute__((noinline, cold)) void destroy_zero(ControllerCom *self)
    {
        __atomic_store_n(&self->own_refs_, 0x40000000, __ATOMIC_RELEASE);
        destroy(self);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_zero(this);
        return (ULONG)r;
    }
};

class GamepadObj final : public ControllerCom<GamepadObj, IGamepad> {
public:
    Dev *dev;
    ControllerPart<GamepadObj> ctl{ this };
    BatteryPart<GamepadObj> battery{ this };
    struct Pad2 final : Part<IGamepad2, GamepadObj> {
        using Part::Part;
        HRESULT WINAPI GetButtonLabel(UINT32 b, INT32 *label) override
        {
            if (!label || !tt_mem_writable(label, sizeof(*label))) return E_POINTER;
            *label = 0;
            if (!b || (b & (b - 1)) || b > 0x20000) return E_INVALIDARG;
            uint16_t v = o_->dev->info.vendor;
            *label = v == 0x054C ? sony_label(b) : v == 0x057E ? nintendo_label(b) : xbox_label(b);
            return S_OK;
        }
    } pad2{ this };
    explicit GamepadObj(Dev *d) : dev(d) { d->addref(); }
    ~GamepadObj() { dev->release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IGamepad2) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IGamepad2 *>(&pad2), static_cast<IGamepad *>(this));
        }
        return controller_qi(this, static_cast<IGamepad *>(this), IID_IGamepad, g, out);
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IGamepad, &IID_IGamepad2, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.Gamepad", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI TT_NOSP get_Vibration(GamepadVibration *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        GamepadVibration snap = {};
        { tt::ScopedLock l(dev->lock); snap = dev->vib; }
        memcpy(v, &snap, sizeof snap);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP put_Vibration(GamepadVibration v) override
    {
        auto clamp = [](DOUBLE x) { return !(x > 0) ? 0.0 : x > 1 ? 1.0 : x; };
        uint16_t strong, weak;
        bool connected = dev->is_connected();
        uint64_t rgen = connected ? tt_joy_rumble_gen() : 0;
        bool send = false;
        uint64_t my_seq = 0;
        {
            tt::ScopedLock l(dev->lock);
            DOUBLE lm = clamp(v.LeftMotor);
            DOUBLE rm = clamp(v.RightMotor);
            dev->vib.LeftMotor = lm;
            dev->vib.RightMotor = rm;
            dev->vib.LeftTrigger = clamp(v.LeftTrigger);
            dev->vib.RightTrigger = clamp(v.RightTrigger);
            strong = (uint16_t)(lm * 65535 + 0.5);
            weak = (uint16_t)(rm * 65535 + 0.5);
            if (connected && (dev->vib_sent_gen != rgen || !rgen ||
                              dev->vib_sent_strong != strong || dev->vib_sent_weak != weak)) {
                dev->vib_sent_gen = 0;
                my_seq = ++dev->vib_seq;
                send = true;
            }
        }
        /* low-frequency (left, strong) and high-frequency (right, weak) motors; evdev has no trigger motors */
        if (send && dev->is_connected()) {
            uint64_t stamped = 0;
            if (tt_joy_rumble_stamped(dev->id, strong, weak, &stamped) == 0 && stamped != 0) {
                tt::ScopedLock l(dev->lock);
                if (dev->vib_seq == my_seq) {
                    dev->vib_sent_strong = strong;
                    dev->vib_sent_weak = weak;
                    dev->vib_sent_gen = stamped;
                }
            }
        }
        return S_OK;
    }
    static WINAPI __attribute__((noinline, cold)) HRESULT get_current_reading_slow(Dev *d, GamepadReading *r)
    {
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        GamepadReading out = {};
        tt_joy_pad p;
        if (d->is_connected() && tt_joy_gamepad(d->id, &p)) {
            static const struct { uint16_t xi; UINT32 wgi; } map[] = {
                { 0x0010, 0x1 }, { 0x0020, 0x2 }, { 0x1000, 0x4 }, { 0x2000, 0x8 }, { 0x4000, 0x10 }, { 0x8000, 0x20 }, { 0x0001, 0x40 },
                { 0x0002, 0x80 }, { 0x0004, 0x100 }, { 0x0008, 0x200 }, { 0x0100, 0x400 }, { 0x0200, 0x800 }, { 0x0040, 0x1000 }, { 0x0080, 0x2000 },
            };
            for (auto &m : map) if (p.buttons & m.xi) out.Buttons |= m.wgi;
            auto stick = [](int16_t v) { double dv = v / 32767.0; return dv < -1 ? -1.0 : dv; };
            out.LeftTrigger = p.lt / 255.0; out.RightTrigger = p.rt / 255.0;
            out.LeftThumbstickX = stick(p.lx); out.LeftThumbstickY = stick(p.ly);
            out.RightThumbstickX = stick(p.rx); out.RightThumbstickY = stick(p.ry);
        }
        {
            tt::SysvScopedLock l(d->snap_lock);
            if (!d->gp_snap_valid || (int32_t)(gen - d->gp_snap_gen) >= 0) {
                uint32_t q = __atomic_load_n(&d->gp_snap_seq, __ATOMIC_RELAXED);
                __atomic_store_n(&d->gp_snap_seq, q + 1u, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                d->gp_snap = out;
                __atomic_store_n(&d->gp_snap_gen, gen, __ATOMIC_RELAXED);
                __atomic_store_n(&d->gp_snap_valid, (uint8_t)1, __ATOMIC_RELAXED);
                __atomic_store_n(&d->gp_snap_seq, q + 2u, __ATOMIC_RELEASE);
            }
        }
        out.Timestamp = now_us();
        return tt_poke_copy(r, &out, sizeof out) ? S_OK : E_POINTER;
    }
    __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
    HRESULT WINAPI GetCurrentReading(GamepadReading *r) override
    {
        if (__builtin_expect(!r || !wgi_writable_inline(r, sizeof(*r)), 0)) return E_POINTER;
        Dev *d = dev;
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        uint32_t s0 = __atomic_load_n(&d->gp_snap_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s0 & 1u) == 0 && __atomic_load_n(&d->gp_snap_valid, __ATOMIC_RELAXED) &&
                             __atomic_load_n(&d->gp_snap_gen, __ATOMIC_RELAXED) == gen, 1)) {
            alignas(8) uint64_t tmp[sizeof(GamepadReading) / 8];
            wgi_copy_0xmm(tmp, &d->gp_snap, sizeof tmp);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&d->gp_snap_seq, __ATOMIC_RELAXED) == s0, 1)) {
                tmp[0] = now_us();
                return wgi_poke_copy_inline(r, tmp, sizeof tmp) ? S_OK : E_POINTER;
            }
        }
        return get_current_reading_slow(d, r);
    }
};

std::u16string utf16(const char *s)
{
    WCHAR *w = tt_u2w(s, -1);
    if (!w) return {};
    std::u16string r((const char16_t *)w);
    free(w);
    return r;
}

class RawObj final : public ControllerCom<RawObj, IRawGameController> {
public:
    Dev *dev;
    ControllerPart<RawObj> ctl{ this };
    BatteryPart<RawObj> battery{ this };
    struct Raw2 final : Part<IRawGameController2, RawObj> {
        using Part::Part;
        HRESULT WINAPI get_SimpleHapticsControllers(IInspectable **v) override
        {
            if (!v || !tt_mem_writable(v, sizeof *v) || !tt_poke(v, (IInspectable *)nullptr)) return E_POINTER;
            View *view = new (std::nothrow) View(&vv_haptics);   /* no haptics (HID LampArray/haptic pages) */
            if (!view) return E_OUTOFMEMORY;
            return wgi_out_ptr(v, static_cast<IInspectable *>(static_cast<IVectorView *>(view)));
        }
        HRESULT WINAPI get_NonRoamableId(HSTRING *v) override
        {
            if (!v) return E_POINTER;
            const tt_joy_info &j = o_->dev->info;
            uint64_t h = tt_fnv1a_64(j.path, strlen(j.path));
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IRawGameController2) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IRawGameController2 *>(&raw2), static_cast<IRawGameController *>(this));
        }
        return controller_qi(this, static_cast<IRawGameController *>(this), IID_IRawGameController, g, out);
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IRawGameController, &IID_IRawGameController2, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.RawGameController", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI TT_NOSP get_AxisCount(INT32 *v) override { return wgi_poke_out(v, dev->raw_axis_count()); }
    HRESULT WINAPI TT_NOSP get_ButtonCount(INT32 *v) override { return wgi_poke_out(v, dev->raw_button_count()); }
    HRESULT WINAPI get_ForceFeedbackMotors(IInspectable **v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v) || !tt_poke(v, (IInspectable *)nullptr)) return E_POINTER;
        View *view = new (std::nothrow) View(&vv_motor);
        if (!view) return E_OUTOFMEMORY;
        if (IInspectable *m = dev->ff_motor()) {
            if (!tt::try_vec_grow(view->items, view->items.size() + 1u)) {
                m->Release();
                static_cast<IVectorView *>(view)->Release();
                return E_OUTOFMEMORY;
            }
            view->items.push_back(m);
        }
        return wgi_out_ptr(v, static_cast<IInspectable *>(static_cast<IVectorView *>(view)));
    }
    HRESULT WINAPI TT_NOSP get_HardwareProductId(UINT16 *v) override { return wgi_poke_out(v, dev->info.product); }
    HRESULT WINAPI TT_NOSP get_HardwareVendorId(UINT16 *v) override { return wgi_poke_out(v, dev->info.vendor); }
    HRESULT WINAPI TT_NOSP get_SwitchCount(INT32 *v) override { return wgi_poke_out(v, dev->raw_switch_count()); }
    HRESULT WINAPI TT_NOSP GetButtonLabel(INT32 i, INT32 *label) override
    {
        if (wgi_poke_out(label, (INT32)0) != S_OK) return E_POINTER;
        return i >= 0 && i < dev->raw_button_count() ? S_OK : E_INVALIDARG;   /* generic controllers carry no labels */
    }
    HRESULT WINAPI TT_NOSP GetSwitchKind(INT32 i, INT32 *kind) override
    {
        if (wgi_poke_out(kind, (INT32)2) != S_OK) return E_POINTER;   /* EightWay */
        return i >= 0 && i < dev->raw_switch_count() ? S_OK : E_INVALIDARG;
    }
    static WINAPI __attribute__((noinline, cold)) HRESULT get_current_reading_slow(
        Dev *d, UINT32 nb, BYTE *buttons, UINT32 ns, INT32 *switches, UINT32 na, DOUBLE *axes, ULONGLONG *ts)
    {
        const tt_joy_layout &l = d->lay;
        const tt_pad_layout &pl = d->play;
        const UINT32 nbtn = std::min<UINT32>((UINT32)d->raw_nbtn, 128u),
                     nsw = std::min<UINT32>((UINT32)d->raw_nsw, 4u),
                     nax = std::min<UINT32>((UINT32)d->raw_nax, 16u);
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1];
        bool on = d->state(abs, keys);
        uint8_t btmp[128] = {};
        INT32 stmp[4] = {};
        DOUBLE atmp[16] = {};
        const int *btns = pl.xbox ? pl.buttons : l.buttons;
        for (UINT32 i = 0; i < nbtn; i++) btmp[i] = on && tt_joy_bit(keys, btns[i]);
        for (int i = 0, s = 0; i < l.nhats && (UINT32)s < nsw; i++) {
            if (tt_pad_skip_hat(pl, l.hats[i])) continue;
            int x = 0, y = 0;
            if (on) tt_joy_hat_state(&l, i, abs, keys, &x, &y);
            stmp[s++] = switch_pos(x, y);
        }
        int ax_codes[16];
        int ax_n = 0;
        if (pl.xbox) {
            for (int i = 0; i < 5; i++) if (pl.ax[i] != -1) ax_codes[ax_n++] = pl.ax[i];
        } else {
            for (int i = 0; i < l.naxes; i++) ax_codes[ax_n++] = l.axes[i];
        }
        for (int i = 0; i < ax_n; i++) {
            if (!on) atmp[i] = 0.5;
            else if (ax_codes[i] == TT_PAD_COMBINED_Z)
                atmp[i] = (double)tt_pad_combined_z(d->info, pl.lt_code, pl.rt_code, abs[pl.lt_code], abs[pl.rt_code]) / 65535.0;
            else atmp[i] = d->unit(abs, ax_codes[i]);
        }
        {
            tt::SysvScopedLock lk(d->snap_lock);
            if (!d->raw_snap_valid || (int32_t)(gen - d->raw_snap_gen) >= 0) {
                uint32_t q = __atomic_load_n(&d->raw_snap_seq, __ATOMIC_RELAXED);
                __atomic_store_n(&d->raw_snap_seq, q + 1u, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                if (nbtn) memcpy(d->raw_buttons, btmp, nbtn);
                if (nsw) memcpy(d->raw_switches, stmp, (size_t)nsw * sizeof(INT32));
                if (nax) memcpy(d->raw_axes, atmp, (size_t)nax * sizeof(DOUBLE));
                __atomic_store_n(&d->raw_snap_gen, gen, __ATOMIC_RELAXED);
                __atomic_store_n(&d->raw_snap_valid, (uint8_t)1, __ATOMIC_RELAXED);
                __atomic_store_n(&d->raw_snap_seq, q + 2u, __ATOMIC_RELEASE);
            }
        }
        if (nbtn && !tt_poke_copy(buttons, btmp, nbtn)) return E_POINTER;
        if (nb > nbtn && !tt_poke_zero(buttons + nbtn, nb - nbtn)) return E_POINTER;
        if (nsw && !tt_poke_copy(switches, stmp, (size_t)nsw * sizeof(INT32))) return E_POINTER;
        if (ns > nsw && !tt_poke_zero(switches + nsw, (size_t)(ns - nsw) * sizeof(INT32))) return E_POINTER;
        if (nax && !tt_poke_copy(axes, atmp, (size_t)nax * sizeof(DOUBLE))) return E_POINTER;
        if (na > nax && !tt_poke_zero(axes + nax, (size_t)(na - nax) * sizeof(DOUBLE))) return E_POINTER;
        ULONGLONG now = now_us();
        return tt_poke_copy(ts, &now, sizeof now) ? S_OK : E_POINTER;
    }
    __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
    HRESULT WINAPI GetCurrentReading(UINT32 nb, BYTE *buttons, UINT32 ns, INT32 *switches, UINT32 na, DOUBLE *axes, ULONGLONG *ts) override
    {
        Dev *d = dev;
        const UINT32 nbtn = std::min<UINT32>((UINT32)d->raw_nbtn, 128u),
                     nsw = std::min<UINT32>((UINT32)d->raw_nsw, 4u),
                     nax = std::min<UINT32>((UINT32)d->raw_nax, 16u);
        size_t sb = (size_t)ns * sizeof(*switches), ab = (size_t)na * sizeof(*axes);
        if (__builtin_expect(!ts || (nb && !buttons) ||
                             (ns && (!switches || ns > SIZE_MAX / sizeof(*switches))) ||
                             (na && (!axes || na > SIZE_MAX / sizeof(*axes))) ||
                             !wgi_writable_inline(ts, sizeof(*ts)) ||
                             (nb && !wgi_writable_inline(buttons, nb)) ||
                             (ns && !wgi_writable_inline(switches, sb)) ||
                             (na && !wgi_writable_inline(axes, ab)), 0))
            return E_POINTER;
        if (__builtin_expect(nb < nbtn || ns < nsw || na < nax, 0)) return E_INVALIDARG;
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        uint32_t s0 = __atomic_load_n(&d->raw_snap_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s0 & 1u) == 0 && __atomic_load_n(&d->raw_snap_valid, __ATOMIC_RELAXED) &&
                             __atomic_load_n(&d->raw_snap_gen, __ATOMIC_RELAXED) == gen, 1)) {
            uint8_t btmp[128];
            INT32 stmp[4];
            alignas(8) uint64_t atmp[16];
            if (nbtn) wgi_copy_0xmm(btmp, d->raw_buttons, nbtn);
            if (nsw) wgi_copy_0xmm(stmp, d->raw_switches, (size_t)nsw * sizeof(INT32));
            if (nax) wgi_copy_0xmm(atmp, d->raw_axes, (size_t)nax * sizeof(uint64_t));
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&d->raw_snap_seq, __ATOMIC_RELAXED) == s0, 1)) {
                if (nbtn && !wgi_poke_copy_inline(buttons, btmp, nbtn)) return E_POINTER;
                if (__builtin_expect(nb > nbtn, 0) && !wgi_poke_zero_ms(buttons + nbtn, nb - nbtn)) return E_POINTER;
                if (nsw && !wgi_poke_copy_inline(switches, stmp, (size_t)nsw * sizeof(INT32))) return E_POINTER;
                if (__builtin_expect(ns > nsw, 0) && !wgi_poke_zero_ms(switches + nsw, (size_t)(ns - nsw) * sizeof(INT32))) return E_POINTER;
                if (nax && !wgi_poke_copy_inline(axes, atmp, (size_t)nax * sizeof(uint64_t))) return E_POINTER;
                if (__builtin_expect(na > nax, 0) && !wgi_poke_zero_ms(axes + nax, (size_t)(na - nax) * sizeof(uint64_t))) return E_POINTER;
                ULONGLONG now = now_us();
                return wgi_poke_copy_inline(ts, &now, sizeof now) ? S_OK : E_POINTER;
            }
        }
        return get_current_reading_slow(d, nb, buttons, ns, switches, na, axes, ts);
    }
};

class WheelObj final : public ControllerCom<WheelObj, IRacingWheel> {
public:
    Dev *dev;
    ControllerPart<WheelObj> ctl{ this };
    BatteryPart<WheelObj> battery{ this };
    explicit WheelObj(Dev *d) : dev(d) { d->addref(); }
    ~WheelObj() { dev->release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return controller_qi(this, static_cast<IRacingWheel *>(this), IID_IRacingWheel, iid, out); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IRacingWheel, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.RacingWheel", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    int axis_wheel() const { return dev->info.abs[ABS_WHEEL].present ? ABS_WHEEL : ABS_X; }
    int axis_throttle() const { const tt_joy_axis *a = dev->info.abs; return a[ABS_GAS].present ? ABS_GAS : a[ABS_Z].present ? ABS_Z : a[ABS_THROTTLE].present ? ABS_THROTTLE : -1; }
    int axis_brake() const { const tt_joy_axis *a = dev->info.abs; return a[ABS_BRAKE].present ? ABS_BRAKE : a[ABS_RZ].present ? ABS_RZ : -1; }
    HRESULT WINAPI TT_NOSP get_HasClutch(BYTE *v) override { return wgi_poke_out(v, (BYTE)0); }   /* evdev has no clutch axis */
    HRESULT WINAPI TT_NOSP get_HasHandbrake(BYTE *v) override { return wgi_poke_out(v, (BYTE)0); }
    HRESULT WINAPI TT_NOSP get_HasPatternShifter(BYTE *v) override { return wgi_poke_out(v, (BYTE)0); }
    HRESULT WINAPI TT_NOSP get_MaxPatternShifterGear(INT32 *v) override { return wgi_poke_out(v, (INT32)0); }
    HRESULT WINAPI TT_NOSP get_MaxWheelAngle(DOUBLE *v) override { return wgi_poke_out(v, (DOUBLE)900); }   /* the usual lock-to-lock range; evdev does not report it */
    HRESULT WINAPI get_WheelMotor(IInspectable **v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        return wgi_out_ptr(v, dev->ff_motor());
    }
    HRESULT WINAPI TT_NOSP GetButtonLabel(UINT32 b, INT32 *label) override
    {
        if (wgi_poke_out(label, (INT32)0) != S_OK) return E_POINTER;
        return b && !(b & (b - 1)) && b <= 0x40000000 ? S_OK : E_INVALIDARG;
    }
    static WINAPI __attribute__((noinline, cold)) HRESULT get_current_reading_slow(WheelObj *self, RacingWheelReading *r)
    {
        Dev *d = self->dev;
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        RacingWheelReading out = {};
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1];
        if (d->state(abs, keys)) {
            out.Wheel = d->centered(abs, self->axis_wheel());
            int t = self->axis_throttle(), b = self->axis_brake();
            out.Throttle = t >= 0 ? d->unit(abs, t) : 0;
            out.Brake = b >= 0 ? d->unit(abs, b) : 0;
            if (tt_joy_bit(keys, BTN_GEAR_DOWN)) out.Buttons |= 0x1;   /* PreviousGear */
            if (tt_joy_bit(keys, BTN_GEAR_UP)) out.Buttons |= 0x2;     /* NextGear */
            const tt_joy_layout &l = d->lay;
            if (l.nhats) {
                int x, y;
                tt_joy_hat_state(&l, 0, abs, keys, &x, &y);
                if (y < 0) out.Buttons |= 0x4;
                if (y > 0) out.Buttons |= 0x8;
                if (x < 0) out.Buttons |= 0x10;
                if (x > 0) out.Buttons |= 0x20;
            }
            int n = 0;   /* Button1..Button16: the other buttons in order */
            for (int i = 0; i < l.nbuttons && n < 16; i++) {
                int k = l.buttons[i];
                if (k == BTN_GEAR_DOWN || k == BTN_GEAR_UP) continue;
                if (tt_joy_bit(keys, k)) out.Buttons |= 0x40u << n;
                n++;
            }
        }
        {
            tt::SysvScopedLock lk(d->snap_lock);
            if (!d->wheel_snap_valid || (int32_t)(gen - d->wheel_snap_gen) >= 0) {
                uint32_t q = __atomic_load_n(&d->wheel_snap_seq, __ATOMIC_RELAXED);
                __atomic_store_n(&d->wheel_snap_seq, q + 1u, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                d->wheel_snap = out;
                __atomic_store_n(&d->wheel_snap_gen, gen, __ATOMIC_RELAXED);
                __atomic_store_n(&d->wheel_snap_valid, (uint8_t)1, __ATOMIC_RELAXED);
                __atomic_store_n(&d->wheel_snap_seq, q + 2u, __ATOMIC_RELEASE);
            }
        }
        out.Timestamp = now_us();
        return tt_poke_copy(r, &out, sizeof out) ? S_OK : E_POINTER;
    }
    __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
    HRESULT WINAPI GetCurrentReading(RacingWheelReading *r) override
    {
        if (__builtin_expect(!r || !wgi_writable_inline(r, sizeof(*r)), 0)) return E_POINTER;
        Dev *d = dev;
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        uint32_t s0 = __atomic_load_n(&d->wheel_snap_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s0 & 1u) == 0 && __atomic_load_n(&d->wheel_snap_valid, __ATOMIC_RELAXED) &&
                             __atomic_load_n(&d->wheel_snap_gen, __ATOMIC_RELAXED) == gen, 1)) {
            alignas(8) uint64_t tmp[sizeof(RacingWheelReading) / 8];
            wgi_copy_0xmm(tmp, &d->wheel_snap, sizeof tmp);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&d->wheel_snap_seq, __ATOMIC_RELAXED) == s0, 1)) {
                tmp[0] = now_us();
                return wgi_poke_copy_inline(r, tmp, sizeof tmp) ? S_OK : E_POINTER;
            }
        }
        return get_current_reading_slow(this, r);
    }
};

class StickObj final : public ControllerCom<StickObj, IFlightStick> {
public:
    Dev *dev;
    ControllerPart<StickObj> ctl{ this };
    BatteryPart<StickObj> battery{ this };
    explicit StickObj(Dev *d) : dev(d) { d->addref(); }
    ~StickObj() { dev->release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return controller_qi(this, static_cast<IFlightStick *>(this), IID_IFlightStick, iid, out); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IFlightStick, &IID_IGameController, &IID_IGameControllerBatteryInfo }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Gaming.Input.FlightStick", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI TT_NOSP get_HatSwitchKind(INT32 *v) override { return wgi_poke_out(v, (INT32)2); }   /* EightWay */
    HRESULT WINAPI TT_NOSP GetButtonLabel(UINT32 b, INT32 *label) override
    {
        if (wgi_poke_out(label, (INT32)0) != S_OK) return E_POINTER;
        return b == 1 || b == 2 ? S_OK : E_INVALIDARG;
    }
    static WINAPI __attribute__((noinline, cold)) HRESULT get_current_reading_slow(Dev *d, FlightStickReading *r)
    {
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        FlightStickReading out = {};
        int abs[ABS_CNT] = {};
        uint8_t keys[KEY_CNT / 8 + 1];
        if (d->state(abs, keys)) {
            const tt_joy_layout &l = d->lay;
            if (l.nbuttons > 0 && tt_joy_bit(keys, l.buttons[0])) out.Buttons |= 1;   /* FirePrimary: the trigger */
            if (l.nbuttons > 1 && tt_joy_bit(keys, l.buttons[1])) out.Buttons |= 2;   /* FireSecondary */
            if (l.nhats) { int x, y; tt_joy_hat_state(&l, 0, abs, keys, &x, &y); out.HatSwitch = switch_pos(x, y); }
            const tt_joy_axis *a = d->info.abs;
            out.Roll = d->centered(abs, ABS_X);
            out.Pitch = d->centered(abs, ABS_Y);
            out.Yaw = a[ABS_RZ].present ? d->centered(abs, ABS_RZ) : d->centered(abs, ABS_RUDDER);
            out.Throttle = a[ABS_THROTTLE].present ? d->unit(abs, ABS_THROTTLE) : 0;
        }
        {
            tt::SysvScopedLock lk(d->snap_lock);
            if (!d->stick_snap_valid || (int32_t)(gen - d->stick_snap_gen) >= 0) {
                uint32_t q = __atomic_load_n(&d->stick_snap_seq, __ATOMIC_RELAXED);
                __atomic_store_n(&d->stick_snap_seq, q + 1u, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_RELEASE);
                d->stick_snap = out;
                __atomic_store_n(&d->stick_snap_gen, gen, __ATOMIC_RELAXED);
                __atomic_store_n(&d->stick_snap_valid, (uint8_t)1, __ATOMIC_RELAXED);
                __atomic_store_n(&d->stick_snap_seq, q + 2u, __ATOMIC_RELEASE);
            }
        }
        out.Timestamp = now_us();
        return tt_poke_copy(r, &out, sizeof out) ? S_OK : E_POINTER;
    }
    __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
    HRESULT WINAPI GetCurrentReading(FlightStickReading *r) override
    {
        if (__builtin_expect(!r || !wgi_writable_inline(r, sizeof(*r)), 0)) return E_POINTER;
        Dev *d = dev;
        uint32_t gen = __atomic_load_n(&g_joy_event_gen, __ATOMIC_ACQUIRE);
        uint32_t s0 = __atomic_load_n(&d->stick_snap_seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect((s0 & 1u) == 0 && __atomic_load_n(&d->stick_snap_valid, __ATOMIC_RELAXED) &&
                             __atomic_load_n(&d->stick_snap_gen, __ATOMIC_RELAXED) == gen, 1)) {
            alignas(8) uint64_t tmp[sizeof(FlightStickReading) / 8];
            wgi_copy_0xmm(tmp, &d->stick_snap, sizeof tmp);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&d->stick_snap_seq, __ATOMIC_RELAXED) == s0, 1)) {
                tmp[0] = now_us();
                return wgi_poke_copy_inline(r, tmp, sizeof tmp) ? S_OK : E_POINTER;
            }
        }
        return get_current_reading_slow(d, r);
    }
};

/* ------------------------------------------------------------------ custom controller providers & wrappers */

static bool wgi_find_hidraw_node(const tt_joy_info &info, char *out, size_t out_sz)
{
    int di = -1, ci = -1;
    if (tt_joy_hid_coll(&info, &di, &ci) && di >= 0) {
        bool present = false;
        if (tt_hid_copy_node(di, out, out_sz, &present) && present && out[0])
            return true;
    }
    if (!info.syspath[0]) return false;
    std::string cur = info.syspath;
    const char *dev_dir = tt_hid_dev_dir();
    if (!dev_dir || !dev_dir[0]) dev_dir = "/dev";
    for (int up = 0; up < 3 && cur.size() > 1; up++) {
        std::string hdir = cur + "/hidraw";
        DIR *d = opendir(hdir.c_str());
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (strncmp(e->d_name, "hidraw", 6) == 0) {
                    snprintf(out, out_sz, "%s/%s", dev_dir, e->d_name);
                    closedir(d);
                    return access(out, F_OK) == 0;
                }
            }
            closedir(d);
        }
        size_t sl = cur.rfind('/');
        if (sl == std::string::npos) break;
        cur.resize(sl);
    }
    return false;
}

static int wgi_open_hidraw(const tt_joy_info &info, HRESULT *err_hr)
{
    char node[512] = "";
    if (!wgi_find_hidraw_node(info, node, sizeof node)) {
        *err_hr = E_NOTIMPL;
        return -1;
    }
    struct stat st{};
    if (stat(node, &st) == 0 && S_ISSOCK(st.st_mode)) {
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) { *err_hr = E_FAIL; return -1; }
        struct sockaddr_un a{};
        a.sun_family = AF_UNIX;
        if (strlen(node) >= sizeof a.sun_path) { close(fd); *err_hr = E_FAIL; return -1; }
        snprintf(a.sun_path, sizeof a.sun_path, "%s", node);
        int cr;
        do { cr = connect(fd, (struct sockaddr *)&a, sizeof a); } while (cr < 0 && errno == EINTR);
        if (cr < 0) {
            int e = errno;
            close(fd);
            *err_hr = (e == EACCES || e == EPERM) ? (HRESULT)0x80070005u
                    : (e == ENOENT || e == ENODEV || e == ECONNREFUSED) ? (HRESULT)0x8007048Fu
                    : (HRESULT)(0x80070000u | (tt_errno_to_win(e) & 0xFFFFu));
            return -1;
        }
        return fd;
    }
    int fd;
    do { fd = open(node, O_RDWR | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        int e = errno;
        *err_hr = (e == EACCES || e == EPERM) ? (HRESULT)0x80070005u
                : (e == ENOENT || e == ENODEV) ? (HRESULT)0x8007048Fu
                : (HRESULT)(0x80070000u | (tt_errno_to_win(e) & 0xFFFFu));
        return -1;
    }
    return fd;
}

static HRESULT wgi_hidraw_report(const tt_joy_info &info, int op /* 0=get_feat, 1=set_feat, 2=out */,
                                 BYTE reportId, UINT32 len, BYTE *buf)
{
    HRESULT hr = S_OK;
    int fd = wgi_open_hidraw(info, &hr);
    if (fd < 0) return hr;
    size_t total = (size_t)len + 1u;
    if (total < (size_t)len) { close(fd); return E_INVALIDARG; }
    uint8_t sbuf[256];
    uint8_t *heap = nullptr;
    uint8_t *tmp = sbuf;
    if (total > sizeof sbuf) {
        heap = (uint8_t *)malloc(total);
        if (!heap) { close(fd); return E_OUTOFMEMORY; }
        tmp = heap;
    }
    tmp[0] = reportId;
    if (op == 0) {
        if (len) memset(tmp + 1, 0, len);
    } else if (len) {
        if (!tt_peek_copy(tmp + 1, buf, len)) { free(heap); close(fd); return E_POINTER; }
    }
    ssize_t r = -1;
    if (op == 0) {
        if (total > 0x3FFFu) { free(heap); close(fd); return E_INVALIDARG; }
        do { r = ioctl(fd, HIDIOCGFEATURE(total), tmp); } while (r < 0 && errno == EINTR);
    } else if (op == 1) {
        if (total > 0x3FFFu) { free(heap); close(fd); return E_INVALIDARG; }
        do { r = ioctl(fd, HIDIOCSFEATURE(total), tmp); } while (r < 0 && errno == EINTR);
    } else {
        do { r = write(fd, tmp, total); } while (r < 0 && errno == EINTR);
    }
    int saved_errno = (r < 0) ? errno : 0;
    close(fd);
    if (r < 0) {
        free(heap);
        if (saved_errno == ENODEV || saved_errno == ENOENT || saved_errno == EPIPE) return (HRESULT)0x8007048Fu;
        if (saved_errno == EACCES || saved_errno == EPERM) return (HRESULT)0x80070005u;
        if (saved_errno == ENOTTY || saved_errno == EOPNOTSUPP) return E_NOTIMPL;
        return (HRESULT)(0x80070000u | (tt_errno_to_win(saved_errno) & 0xFFFFu));
    }
    if (op == 0 && len) {
        bool ok = tt_poke_copy(buf, tmp + 1, len);
        free(heap);
        return ok ? S_OK : E_POINTER;
    }
    free(heap);
    return S_OK;
}

class ProviderObj final : public tt::Com<ProviderObj, IGameControllerProvider> {
public:
    Dev *dev;
    bool xusb;
    struct HidPart final : Part<IHidGameControllerProvider, ProviderObj> {
        using Part::Part;
        HRESULT WINAPI TT_NOSP get_UsageId(UINT16 *v) override
        {
            return wgi_poke_out(v, (UINT16)(o_->dev->gamepad ? 0x0005 : 0x0004));   /* Generic Desktop: Game Pad / Joystick */
        }
        HRESULT WINAPI TT_NOSP get_UsagePage(UINT16 *v) override
        {
            return wgi_poke_out(v, (UINT16)0x0001);   /* Generic Desktop */
        }
        HRESULT WINAPI GetFeatureReport(BYTE reportId, UINT32 len, BYTE *buf) override
        {
            NTSTATUS pst = 0;
            if (len && (!buf || !tt_probe_write_range(buf, len, &pst))) return E_POINTER;
            if (!o_->dev->is_connected()) return (HRESULT)0x8007048F;   /* ERROR_DEVICE_NOT_CONNECTED */
            return wgi_hidraw_report(o_->dev->info, 0, reportId, len, buf);
        }
        HRESULT WINAPI SendFeatureReport(BYTE reportId, UINT32 len, BYTE *buf) override
        {
            NTSTATUS pst = 0;
            if (len && (!buf || !tt_probe_read_range(buf, len, &pst))) return E_POINTER;
            if (!o_->dev->is_connected()) return (HRESULT)0x8007048F;
            return wgi_hidraw_report(o_->dev->info, 1, reportId, len, buf);
        }
        HRESULT WINAPI SendOutputReport(BYTE reportId, UINT32 len, BYTE *buf) override
        {
            NTSTATUS pst = 0;
            if (len && (!buf || !tt_probe_read_range(buf, len, &pst))) return E_POINTER;
            if (!o_->dev->is_connected()) return (HRESULT)0x8007048F;
            return wgi_hidraw_report(o_->dev->info, 2, reportId, len, buf);
        }
    } hid{ this };
    struct XusbPart final : Part<IXusbGameControllerProvider, ProviderObj> {
        using Part::Part;
        HRESULT WINAPI SetVibration(DOUBLE rumble, DOUBLE buzz) override
        {
            auto clamp = [](DOUBLE x) { return !(x > 0) ? 0.0 : x > 1 ? 1.0 : x; };
            double s = clamp(rumble), w = clamp(buzz);
            if (o_->dev->is_connected())
                tt_joy_rumble(o_->dev->id, (uint16_t)(s * 65535 + 0.5), (uint16_t)(w * 65535 + 0.5));
            return S_OK;
        }
    } xusb_part{ this };
    ProviderObj(Dev *d, bool is_xusb) : dev(d), xusb(is_xusb) { d->addref(); }
    ~ProviderObj() { dev->release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        tt::IUnknown *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IGameControllerProvider) r = static_cast<IGameControllerProvider *>(this);
        else if (xusb && g == IID_IXusbGameControllerProvider) r = static_cast<IXusbGameControllerProvider *>(&xusb_part);
        else if (!xusb && g == IID_IHidGameControllerProvider) r = static_cast<IHidGameControllerProvider *>(&hid);
        if (!r) return E_NOINTERFACE;
        r->AddRef();
        return tt_com_qi_publish_ref(out, r, r);
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return xusb
            ? tt_winrt_iids(c, g, { &IID_IXusbGameControllerProvider, &IID_IGameControllerProvider })
            : tt_winrt_iids(c, g, { &IID_IHidGameControllerProvider, &IID_IGameControllerProvider });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override
    {
        return class_name(xusb ? u"Windows.Gaming.Input.Custom.XusbGameControllerProvider" : u"Windows.Gaming.Input.Custom.HidGameControllerProvider", n);
    }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI TT_NOSP get_FirmwareVersionInfo(GameControllerVersionInfo *v) override
    {
        GameControllerVersionInfo info = {};
        return wgi_poke_out(v, info);
    }
    HRESULT WINAPI TT_NOSP get_HardwareProductId(UINT16 *v) override { return wgi_poke_out(v, dev->info.product); }
    HRESULT WINAPI TT_NOSP get_HardwareVendorId(UINT16 *v) override { return wgi_poke_out(v, dev->info.vendor); }
    HRESULT WINAPI TT_NOSP get_HardwareVersionInfo(GameControllerVersionInfo *v) override
    {
        GameControllerVersionInfo info = { (UINT16)(dev->info.version >> 8), (UINT16)(dev->info.version & 0xff), 0, 0 };
        return wgi_poke_out(v, info);
    }
    HRESULT WINAPI TT_NOSP get_IsConnected(BYTE *v) override { return wgi_poke_out(v, (BYTE)(dev->is_connected() ? 1 : 0)); }
};

constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF;

/* outer IGameController wrapper when a custom factory returns an inner IInspectable without IGameController;
 * note: inner is a standalone guest object (not COM-aggregated with pUnkOuter), so interfaces delegated
 * directly to inner retain inner's own IUnknown identity */
class CustomControllerWrap final : public IInspectable {
    LONG refs_ = 1;
public:
    Dev *dev;
    IInspectable *inner;
    ControllerPart<CustomControllerWrap> ctl{ this };
    BatteryPart<CustomControllerWrap> battery{ this };
    /* adopts a pre-AddRef'd inner pointer so construction never invokes guest COM under -fno-exceptions */
    CustomControllerWrap(Dev *d, IInspectable *in) : dev(d), inner(in) { d->addref(); }
    ~CustomControllerWrap() { dev->release(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *o = static_cast<CustomControllerWrap *>(p);
        if (!o || tt_unwind_ending) return;
        tt::UnwindUndo retry(o, destroy);
        if (IInspectable *in = o->inner) {
            o->inner = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(in);
        }
        while (WgiHandlerBox *b = o->ctl.pop_handler()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            b->release();
        }
        retry.end();
        delete o;
    }
    static WINAPI __attribute__((noinline, cold)) void destroy_zero(CustomControllerWrap *self)
    {
        __atomic_store_n(&self->refs_, 0x40000000, __ATOMIC_RELEASE);
        destroy(self);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_zero(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject) r = static_cast<IInspectable *>(this);
        else if (g == IID_IGameController) r = static_cast<IGameController *>(&ctl);
        else if (g == IID_IGameControllerBatteryInfo) r = static_cast<IGameControllerBatteryInfo *>(&battery);
        if (r) {
            AddRef();
            return tt_com_qi_publish_ref(out, r, static_cast<IInspectable *>(this));
        }
        if (!inner || !tt_probe_com_slots(inner, { 0 }, false)) return E_NOINTERFACE;
        tt::AppCall app;
        return inner->QueryInterface(g, out);
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        if (!c || !g || !tt_mem_writable(c, sizeof(*c)) || !tt_mem_writable(g, sizeof(*g))) return E_POINTER;
        *c = 0; *g = nullptr;
        ULONG nc = 0;
        GUID *ng = nullptr;
        HRESULT ihr = E_FAIL;
        if (inner && tt_probe_com_slots(inner, { 3 }, false)) {
            tt::AppCall app;
            ihr = inner->GetIids(&nc, &ng);
        }
        std::vector<GUID> list = { IID_IGameController, IID_IGameControllerBatteryInfo };
        if (ihr == S_OK && ng) {
            bool oom = false;
            size_t ng_bytes = 0;
            if (nc > 0 && tt::checked_mul((size_t)nc, sizeof(GUID), &ng_bytes) && tt_mem_readable(ng, ng_bytes)) {
                for (ULONG i = 0; i < nc; i++) {
                    bool dup = false;
                    for (const GUID &e : list) if (e == ng[i]) { dup = true; break; }
                    if (!dup) {
                        if (!tt::try_vec_grow(list, list.size() + 1)) { oom = true; break; }
                        list.push_back(ng[i]);
                    }
                }
            }
            tt_CoTaskMemFree(ng);
            if (oom) return E_OUTOFMEMORY;
        }
        GUID *out = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID) * list.size());
        if (!out) return E_OUTOFMEMORY;
        memcpy(out, list.data(), sizeof(GUID) * list.size());
        ULONG cnt = (ULONG)list.size();
        if (!tt_poke(c, cnt) || !tt_poke(g, out)) {
            ULONG zero = 0;
            tt_poke(c, zero);
            tt_CoTaskMemFree(out);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetRuntimeClassName(HSTRING *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        *n = nullptr;
        if (!inner || !tt_probe_com_slots(inner, { 4 }, false)) return E_UNEXPECTED_;
        tt::AppCall app;
        return inner->GetRuntimeClassName(n);
    }
    HRESULT WINAPI TT_NOSP GetTrustLevel(int *t) override
    {
        if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
        if (!inner || !tt_probe_com_slots(inner, { 5 }, false)) return E_UNEXPECTED_;
        tt::AppCall app;
        return inner->GetTrustLevel(t);
    }
};

/* ------------------------------------------------------------------ the controller list */

enum Kind { K_GAMEPAD, K_RAW, K_WHEEL, K_STICK, K_ARCADE, K_COUNT };
struct Ctl {
    Dev *dev;
    tt::ComBoxNode<IInspectable> *items[K_COUNT] = {};
    tt::ComBoxNode<IInspectable> *box(int k) const { return (k >= 0 && k < K_COUNT) ? items[k] : nullptr; }
    IInspectable *item(int k) const { tt::ComBoxNode<IInspectable> *b = box(k); return b ? b->ptr : nullptr; }
};
enum FactoryRegKind { REG_GIP, REG_HWID, REG_XUSB };
struct FactoryReg {
    FactoryRegKind kind;
    ICustomGameControllerFactory *factory;
    void *factory_id;
    GUID gip_id;
    UINT16 vendor_id, product_id;
    XusbDeviceType xusb_type;
    XusbDeviceSubtype xusb_subtype;
};
struct CustomCtl {
    LONG refs = 1;
    Dev *dev;
    ICustomGameControllerFactory *factory;
    void *factory_id;
    ProviderObj *provider;
    IGameController *gc;
    void *gc_id;
    IGameControllerInputSink *sink;
    bool added_sent;
    bool pending_remove;
    ~CustomCtl() = default;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *raw)
    {
        auto *c = static_cast<CustomCtl *>(raw);
        if (!c || tt_unwind_ending) return;
        IGameControllerInputSink *s = c->sink;
        IGameController *g = c->gc;
        ICustomGameControllerFactory *f = c->factory;
        ProviderObj *p = c->provider;
        Dev *d = c->dev;
        c->sink = nullptr; c->gc = nullptr; c->factory = nullptr; c->provider = nullptr; c->dev = nullptr;
        delete c;
        if (p) p->Release();
        if (d) d->release();
        tt::UnwindUndo f_u(f, [](void *x) { if (x && !tt_unwind_ending) tt::com_release_safe(static_cast<ICustomGameControllerFactory *>(x)); }, false);
        tt::UnwindUndo g_u(g, [](void *x) { if (x && !tt_unwind_ending) tt::com_release_safe(static_cast<IGameController *>(x)); }, false);
        if (s) tt::com_release_safe(s);
        g_u.end();
        if (g) tt::com_release_safe(g);
        f_u.end();
        if (f) tt::com_release_safe(f);
    }
    void release()
    {
        if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) destroy(this);
    }
};
std::vector<Ctl> ctls;
std::vector<FactoryReg> custom_regs;
std::vector<CustomCtl *> custom_ctls;
std::vector<std::pair<void *, Dev *>> custom_creating;
Handlers added[K_COUNT], removed[K_COUNT];
pthread_once_t init_once = PTHREAD_ONCE_INIT;
tt_object *wake_obj;

void *safe_com_identity(tt::IUnknown *p)
{
    if (!p || !tt_probe_com_slots(p, { 0 }, false)) return p;
    tt::IUnknown *id = nullptr;
    HRESULT hr;
    { GUID giid = IID_IUnknown; asm volatile("" : "+m"(giid)); tt::AppCall app; hr = p->QueryInterface(giid, (void **)&id); }
    if (hr < 0 || !id) return p;
    tt::com_release_safe(id);
    return id;
}

bool matches_reg(const FactoryReg &r, const Dev *d)
{
    switch (r.kind) {
    case REG_HWID: return d->info.vendor == r.vendor_id && d->info.product == r.product_id;
    case REG_XUSB: return d->xusb && r.xusb_type == XusbDeviceType_Gamepad && r.xusb_subtype == XusbDeviceSubtype_Gamepad;
    case REG_GIP: return false;   /* evdev exposes no GIP protocol interfaces */
    }
    return false;
}
bool same_reg(const FactoryReg &a, const FactoryReg &b)
{
    if (a.kind != b.kind || a.factory_id != b.factory_id) return false;
    switch (a.kind) {
    case REG_HWID: return a.vendor_id == b.vendor_id && a.product_id == b.product_id;
    case REG_XUSB: return a.xusb_type == b.xusb_type && a.xusb_subtype == b.xusb_subtype;
    case REG_GIP: return a.gip_id == b.gip_id;
    }
    return false;
}
bool dev_in_ctls_locked(const Dev *d)
{
    for (auto &c : ctls) if (c.dev == d) return true;
    return false;
}
void erase_creating_locked(void *fid, Dev *d)
{
    for (size_t i = 0; i < custom_creating.size(); i++)
        if (custom_creating[i].first == fid && custom_creating[i].second == d) {
            if (i + 1 < custom_creating.size()) custom_creating[i] = custom_creating.back();
            custom_creating.pop_back();
            return;
        }
}
void finish_remove_custom(CustomCtl *cc)
{
    tt::UnwindUndo cc_u(cc, [](void *p) { static_cast<CustomCtl *>(p)->release(); });
    if (cc->sink && tt_probe_com_slots(cc->sink, { 7 }, false)) {
        tt::AppCall app;
        cc->sink->OnInputSuspended(now_us());
    }
    if (cc->factory && tt_probe_com_slots(cc->factory, { 8 }, false)) {
        tt::AppCall app;
        cc->factory->OnGameControllerRemoved(cc->gc);
    }
    cc_u.end();
    cc->release();
}

/* instantiate a custom controller for (factory, dev) with no lock held across guest COM calls */
void attach_custom_controller(ICustomGameControllerFactory *factory, void *fid, Dev *dev, bool as_xusb)
{
    if (!factory || !tt_probe_com_slots(factory, { 6 }, true)) return;
    struct CreatingUndo {
        void *fid; Dev *dev; ProviderObj *prov; bool in_creating;
        void drop_refs() {
            ProviderObj *pr = prov;
            Dev *dv = dev;
            delete this;
            if (pr) pr->Release();
            if (dv) dv->release();
        }
        void abort(tt::UnwindUndo &create_u, tt::UnwindUndo &create_refs_u) {
            {
                tt::SysvScopedLock l(g_lock);
                if (in_creating) {
                    erase_creating_locked(fid, dev);
                    in_creating = false;
                }
                create_u.end();
                create_refs_u.end();
            }
            drop_refs();
        }
    };
    auto undo_creating_host = [](void *p) {
        auto *c = static_cast<CreatingUndo *>(p);
        if (!c) return;
        if (c->in_creating) {
            tt::PlainLock l(g_lock);
            erase_creating_locked(c->fid, c->dev);
            c->in_creating = false;
        }
    };
    auto undo_creating_refs = [](void *p) {
        if (p) static_cast<CreatingUndo *>(p)->drop_refs();
    };
    CreatingUndo *cu = new (std::nothrow) CreatingUndo{ fid, dev, nullptr, false };
    if (!cu) return;
    dev->addref();
    tt::UnwindUndo create_refs_u(cu, undo_creating_refs);
    tt::UnwindUndo create_u(cu, undo_creating_host, true);
    bool skip = false;
    {
        tt::SysvScopedLock l(g_lock);
        if (!dev_in_ctls_locked(dev)) skip = true;
        if (!skip) for (CustomCtl *cc : custom_ctls) if (!cc->pending_remove && cc->factory_id == fid && cc->dev == dev) { skip = true; break; }
        if (!skip) for (auto &p : custom_creating) if (p.first == fid && p.second == dev) { skip = true; break; }
        if (!skip && !tt::try_vec_grow(custom_creating, custom_creating.size() + 1u)) skip = true;
        if (!skip) {
            custom_creating.push_back({ fid, dev });
            cu->in_creating = true;
        } else {
            create_u.end();
            create_refs_u.end();
        }
    }
    if (skip) { dev->release(); delete cu; return; }

    ProviderObj *prov = new (std::nothrow) ProviderObj(dev, as_xusb);
    if (!prov) { cu->abort(create_u, create_refs_u); return; }
    cu->prov = prov;

    IInspectable *raw_obj = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = factory->CreateGameController(static_cast<IGameControllerProvider *>(prov), &raw_obj); }
    if (hr < 0 || !raw_obj || !tt_probe_com_slots(raw_obj, {}, true)) {
        cu->abort(create_u, create_refs_u);
        return;
    }
    tt::UnwindUndo raw_u(raw_obj, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IInspectable *>(p)); });

    IGameController *gc = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    { GUID giid = IID_IGameController; asm volatile("" : "+m"(giid)); tt::AppCall app; qhr = raw_obj->QueryInterface(giid, (void **)&gc); }
    if (qhr != S_OK || !gc || !tt_probe_com_slots(gc, { 0, 1, 2 }, false)) {
        if (qhr >= 0 && gc) tt::com_release_safe(gc);
        gc = nullptr;
        if (!tt::com_addref_safe(raw_obj)) {
            raw_u.end();
            tt::com_release_safe(raw_obj);
            cu->abort(create_u, create_refs_u);
            return;
        }
        CustomControllerWrap *wrap = new (std::nothrow) CustomControllerWrap(dev, raw_obj);
        if (!wrap) {
            tt::com_release_safe(raw_obj);
            raw_u.end();
            tt::com_release_safe(raw_obj);
            cu->abort(create_u, create_refs_u);
            return;
        }
        wrap->QueryInterface(IID_IGameController, (void **)&gc);
        wrap->Release();
    }
    tt::UnwindUndo gc_u(gc, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<IGameController *>(p)); });

    IGameControllerInputSink *sink = nullptr;
    HRESULT shr = E_NOINTERFACE;
    { GUID giid = IID_IGameControllerInputSink; asm volatile("" : "+m"(giid)); tt::AppCall app; shr = raw_obj->QueryInterface(giid, (void **)&sink); }
    if (shr != S_OK || !sink || !tt_probe_com_slots(sink, { 2 }, false)) {
        if (shr >= 0 && sink) tt::com_release_safe(sink);
        sink = nullptr;
    }
    tt::UnwindUndo sink_u(sink, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<IGameControllerInputSink *>(p)); });

    void *gc_id = safe_com_identity(gc);
    raw_u.end();
    tt::com_release_safe(raw_obj);
    raw_obj = nullptr;

    if (!tt::com_addref_safe(factory)) {
        sink_u.end();
        if (sink) tt::com_release_safe(sink);
        gc_u.end();
        tt::com_release_safe(gc);
        cu->abort(create_u, create_refs_u);
        return;
    }
    tt::UnwindUndo fac_u(factory, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<ICustomGameControllerFactory *>(p)); });

    struct AddedUndo { CustomCtl *cc; bool remove_now; };
    AddedUndo *au = new (std::nothrow) AddedUndo{ nullptr, false };
    CustomCtl *cc = au ? new (std::nothrow) CustomCtl{ 1, dev, factory, fid, prov, gc, gc_id, sink, false, false } : nullptr;
    if (!cc) {
        delete au;
        fac_u.end();
        tt::com_release_safe(factory);
        sink_u.end();
        if (sink) tt::com_release_safe(sink);
        gc_u.end();
        tt::com_release_safe(gc);
        cu->abort(create_u, create_refs_u);
        return;
    }
    dev->addref();

    auto undo_added_host = [](void *p) {
        auto *a = static_cast<AddedUndo *>(p);
        if (!a) return;
        CustomCtl *c = a->cc;
        if (!c) return;
        bool remove_now = false;
        {
            tt::PlainLock l(g_lock);
            c->added_sent = true;
            if (c->pending_remove) {
                remove_now = true;
                for (size_t i = 0; i < custom_ctls.size(); i++)
                    if (custom_ctls[i] == c) { if (i + 1 < custom_ctls.size()) custom_ctls[i] = custom_ctls.back(); custom_ctls.pop_back(); break; }
            }
        }
        if (!tt_unwind_ending) {
            a->remove_now = remove_now;
        }
    };
    auto undo_added_guest = [](void *p) {
        auto *a = static_cast<AddedUndo *>(p);
        if (!a) return;
        CustomCtl *c = a->remove_now ? a->cc : nullptr;
        delete a;
        if (c) finish_remove_custom(c);
    };
    tt::UnwindUndo remove_u(au, undo_added_guest);
    tt::UnwindUndo added_u(au, undo_added_host, true);
    bool published = false;
    {
        tt::SysvScopedLock l(g_lock);
        erase_creating_locked(fid, dev);
        create_u.end();
        create_refs_u.end();
        fac_u.end();
        sink_u.end();
        gc_u.end();
        if (dev_in_ctls_locked(dev) && tt::try_vec_grow(custom_ctls, custom_ctls.size() + 1u)) {
            custom_ctls.push_back(cc);
            au->cc = cc;
            published = true;
        }
    }
    cu->dev->release();
    delete cu;
    if (!published) {
        added_u.end();
        remove_u.end();
        delete au;
        cc->release();
        return;
    }
    if (tt_probe_com_slots(factory, { 7 }, false)) {
        tt::AppCall app;
        factory->OnGameControllerAdded(gc);
    }
    if (sink && tt_probe_com_slots(sink, { 6 }, false)) {
        tt::AppCall app;
        sink->OnInputResumed(now_us());
    }
    bool remove_now = false;
    {
        tt::SysvScopedLock l(g_lock);
        cc->added_sent = true;
        if (cc->pending_remove) {
            remove_now = true;
            for (size_t i = 0; i < custom_ctls.size(); i++)
                if (custom_ctls[i] == cc) { if (i + 1 < custom_ctls.size()) custom_ctls[i] = custom_ctls.back(); custom_ctls.pop_back(); break; }
        }
        added_u.end();
        remove_u.end();
    }
    delete au;
    if (remove_now) finish_remove_custom(cc);
}

HRESULT register_custom_factory(FactoryRegKind kind, ICustomGameControllerFactory *factory, GUID gip_id,
                                UINT16 vid, UINT16 pid, XusbDeviceType xtype, XusbDeviceSubtype xsub)
{
    if (!factory || !tt_probe_com_slots(factory, { 6, 7, 8 }, true)) return E_INVALIDARG;
    void *fid = safe_com_identity(factory);
    FactoryReg reg = { kind, factory, fid, gip_id, vid, pid, xtype, xsub };
    if (!tt::com_addref_safe(factory)) return E_INVALIDARG;
    struct MatchedDevs { std::vector<Dev *> devs; size_t next; };
    MatchedDevs *ml = new (std::nothrow) MatchedDevs{ {}, 0 };
    if (!ml) { tt::com_release_safe(factory); return E_OUTOFMEMORY; }
    bool dup = false, oom = false;
    {
        tt::SysvScopedLock l(g_lock);
        for (auto &r : custom_regs) if (same_reg(r, reg)) { dup = true; break; }
        if (!dup) {
            size_t match_n = 0;
            for (auto &c : ctls) if (matches_reg(reg, c.dev)) match_n++;
            if (!tt::try_vec_grow(custom_regs, custom_regs.size() + 1u) ||
                (match_n && !tt::try_vec_grow(ml->devs, match_n))) {
                oom = true;
            } else {
                custom_regs.push_back(reg);
                for (auto &c : ctls) if (matches_reg(reg, c.dev)) { c.dev->addref(); ml->devs.push_back(c.dev); }
            }
        }
    }
    if (oom) { delete ml; tt::com_release_safe(factory); return E_OUTOFMEMORY; }
    if (dup) { delete ml; tt::com_release_safe(factory); return S_OK; }
    tt::UnwindUndo ml_u(ml, [](void *p) {
        auto *m = static_cast<MatchedDevs *>(p);
        for (size_t i = m->next; i < m->devs.size(); i++) m->devs[i]->release();
        delete m;
    });
    while (ml->next < ml->devs.size()) {
        Dev *d = ml->devs[ml->next];
        attach_custom_controller(factory, fid, d, kind == REG_XUSB);
        ml->next++;
        d->release();
    }
    ml_u.end();
    delete ml;
    return S_OK;
}

Ctl make_ctl(const tt_joy_info &j)
{
    Ctl c{};
    c.dev = new (std::nothrow) Dev();
    if (!c.dev) return c;
    c.dev->id = j.id;
    c.dev->info = j;
    tt_joy_layout_of(&j, &c.dev->lay);
    tt_pad_layout_of(&j, &c.dev->play);
    c.dev->raw_nbtn = c.dev->raw_button_count();
    c.dev->raw_nsw = c.dev->raw_switch_count();
    c.dev->raw_nax = c.dev->raw_axis_count();
    classify(c.dev);
    c.items[K_RAW] = tt::ComBoxNode<IInspectable>::adopt(static_cast<IRawGameController *>(new (std::nothrow) RawObj(c.dev)));
    if (c.dev->gamepad) c.items[K_GAMEPAD] = tt::ComBoxNode<IInspectable>::adopt(static_cast<IGamepad *>(new (std::nothrow) GamepadObj(c.dev)));
    if (c.dev->wheel) c.items[K_WHEEL] = tt::ComBoxNode<IInspectable>::adopt(static_cast<IRacingWheel *>(new (std::nothrow) WheelObj(c.dev)));
    if (c.dev->stick) c.items[K_STICK] = tt::ComBoxNode<IInspectable>::adopt(static_cast<IFlightStick *>(new (std::nothrow) StickObj(c.dev)));
    return c;
}
void free_ctl(Ctl &c)
{
    c.dev->disconnect();
    for (int k = 0; k < K_COUNT; k++) if (c.items[k]) c.items[k]->release();
    c.dev->release();
}

/* calls the handlers of one event with the object (dispatcher thread, no lock held) */
void fire(Handlers &h, IInspectable *obj)
{
    struct FireList {
        std::vector<WgiHandlerBox *> fns;
        size_t next = 0;
        static void drop(void *p)
        {
            auto *l = static_cast<FireList *>(p);
            if (!l || tt_unwind_ending) return;
            tt::UnwindUndo retry(l, drop);
            while (l->next < l->fns.size()) {
                WgiHandlerBox *f = l->fns[l->next++];
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (f) f->release();
            }
            retry.end();
            delete l;
        }
    };
    FireList *fl = new (std::nothrow) FireList();
    if (!fl) return;
    {
        tt::SysvScopedLock l(g_lock);
        if (tt::try_vec_grow(fl->fns, h.list.size())) {
            for (auto &e : h.list) { e.second->retain(); fl->fns.push_back(e.second); }
        }
    }
    tt::UnwindUndo fl_u(fl, FireList::drop);
    while (fl->next < fl->fns.size()) {
        WgiHandlerBox *f = fl->fns[fl->next];
        tt_winrt_invoke_event(f->apt, f->p, f,
                              [](void *p) { static_cast<WgiHandlerBox *>(p)->retain(); },
                              [](void *p) { static_cast<WgiHandlerBox *>(p)->release(); },
                              nullptr, obj);
        fl->next++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        f->release();
    }
    fl_u.end();
    delete fl;
}

/* brings the list in line with the input layer and raises Added/Removed (single-threaded:
 * called once synchronously from init() before the dispatcher starts, then only on the dispatcher) */
void reconcile()
{
    struct PendingAttach { ICustomGameControllerFactory *factory; void *fid; Dev *dev; bool as_xusb; };
    struct ReconcileWork {
        std::vector<Ctl> gone;
        std::vector<std::pair<int, tt::ComBoxNode<IInspectable> *>> fresh_events;
        std::vector<CustomCtl *> gone_custom;
        std::vector<PendingAttach> to_attach;
        size_t i_custom = 0, i_gone = 0, i_attach = 0, i_fresh = 0;
        static void drop(void *p)
        {
            auto *w = static_cast<ReconcileWork *>(p);
            if (!w || tt_unwind_ending) return;
            tt::UnwindUndo retry(w, drop);
            while (w->i_custom < w->gone_custom.size()) {
                CustomCtl *cc = w->gone_custom[w->i_custom++];
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                cc->release();
            }
            while (w->i_gone < w->gone.size()) {
                Ctl c = w->gone[w->i_gone++];
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                free_ctl(c);
            }
            while (w->i_attach < w->to_attach.size()) {
                Dev *d = w->to_attach[w->i_attach++].dev;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                d->release();
            }
            while (w->i_fresh < w->fresh_events.size()) {
                auto *b = w->fresh_events[w->i_fresh++].second;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                b->release();
            }
            retry.end();
            delete w;
        }
    };
    std::unique_ptr<tt_joy_info[]> now_buf;
    int n = 0;
    int want = tt_joy_list(nullptr, 0);
    while (want > 0) {
        now_buf.reset(new (std::nothrow) tt_joy_info[(size_t)want]);
        if (!now_buf) return;
        int got = tt_joy_list(now_buf.get(), want);
        if (got <= 0) { n = 0; break; }
        if (got <= want) { n = got; break; }
        want = got;
    }
    ReconcileWork *rw = new (std::nothrow) ReconcileWork();
    if (!rw) return;
    {
        tt::SysvScopedLock l(g_lock);
        size_t out_i = 0;
        for (size_t i = 0; i < ctls.size(); i++) {
            bool still = false;
            for (int ji = 0; ji < n; ji++) still = still || now_buf[(size_t)ji].id == ctls[i].dev->id;
            if (!still) {
                Dev *gd = ctls[i].dev;
                size_t need_gc = 0;
                for (size_t j = 0; j < custom_ctls.size(); j++)
                    if (custom_ctls[j]->dev == gd && custom_ctls[j]->added_sent) need_gc++;
                if (!tt::try_vec_grow(rw->gone, rw->gone.size() + 1u) ||
                    (need_gc && !tt::try_vec_grow(rw->gone_custom, rw->gone_custom.size() + need_gc))) {
                    if (out_i != i) ctls[out_i] = ctls[i];
                    out_i++;
                    continue;
                }
                gd->disconnect();
                rw->gone.push_back(ctls[i]);
                for (size_t j = 0; j < custom_ctls.size();) {
                    if (custom_ctls[j]->dev != gd) { j++; continue; }
                    if (!custom_ctls[j]->added_sent) { custom_ctls[j]->pending_remove = true; j++; continue; }
                    rw->gone_custom.push_back(custom_ctls[j]);
                    if (j + 1 < custom_ctls.size()) custom_ctls[j] = custom_ctls.back();
                    custom_ctls.pop_back();
                }
                continue;
            }
            if (out_i != i) ctls[out_i] = ctls[i];
            out_i++;
        }
        while (ctls.size() > out_i) ctls.pop_back();
        for (int ji = 0; ji < n; ji++) {
            const tt_joy_info &j = now_buf[(size_t)ji];
            bool known = false;
            for (auto &c : ctls) known = known || c.dev->id == j.id;
            if (!known) {
                if (!tt::try_vec_grow(ctls, ctls.size() + 1u) ||
                    !tt::try_vec_grow(rw->fresh_events, rw->fresh_events.size() + (size_t)K_COUNT) ||
                    (!custom_regs.empty() && !tt::try_vec_grow(rw->to_attach, rw->to_attach.size() + custom_regs.size())))
                    break;
                Ctl c = make_ctl(j);
                if (!c.dev) continue;
                ctls.push_back(c);
                for (int k = 0; k < K_COUNT; k++)
                    if (tt::ComBoxNode<IInspectable> *b = c.box(k)) { b->pin(); rw->fresh_events.push_back({ k, b }); }
                for (auto &r : custom_regs)
                    if (matches_reg(r, c.dev)) { c.dev->addref(); rw->to_attach.push_back({ r.factory, r.factory_id, c.dev, r.kind == REG_XUSB }); }
            }
        }
    }
    now_buf.reset();
    tt::UnwindUndo rw_u(rw, ReconcileWork::drop);
    while (rw->i_custom < rw->gone_custom.size()) {
        CustomCtl *cc = rw->gone_custom[rw->i_custom++];
        finish_remove_custom(cc);
    }
    while (rw->i_gone < rw->gone.size()) {
        Ctl &c = rw->gone[rw->i_gone];
        for (int k = 0; k < K_COUNT; k++) if (IInspectable *o = c.item(k)) fire(removed[k], o);
        rw->i_gone++;
        free_ctl(c);
    }
    while (rw->i_attach < rw->to_attach.size()) {
        PendingAttach &a = rw->to_attach[rw->i_attach];
        attach_custom_controller(a.factory, a.fid, a.dev, a.as_xusb);
        rw->i_attach++;
        a.dev->release();
    }
    while (rw->i_fresh < rw->fresh_events.size()) {
        auto &fe = rw->fresh_events[rw->i_fresh];
        fire(added[fe.first], fe.second->ptr);
        rw->i_fresh++;
        fe.second->release();
    }
    rw_u.end();
    delete rw;
}

/* the input thread's listener (native thread): bumps snapshot gen and wakes the dispatcher on hotplug */
void on_joy(void *, uint32_t, int type, int, int)
{
    __atomic_fetch_add(&g_joy_event_gen, 1u, __ATOMIC_RELEASE);
    if ((type == TT_JOY_ADDED || type < 0) && wake_obj) tt_event_set(wake_obj);
}

static void wgi_mta_defer_drop(void *p)
{
    if (p) tt_com_mta_retire_drop(false);
}
void init()
{
    HANDLE ev = ((HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))TT_CACHED_FN("kernel32", "CreateEventW"))(nullptr, FALSE, FALSE, nullptr);
    if (ev) wake_obj = tt_handle_get(ev, TT_OBJ_EVENT);
    tt_joy_listen(on_joy, nullptr);
    /* populate the initial list before spawning the dispatcher so reconcile() never runs concurrently */
    reconcile();
    if (!ev) return;
    DWORD err;   /* (not CreateThread and CloseHandle: they call a program's hooks on ntdll, which must not run inside the once) */
    HANDLE t = tt_thread_create_internal(
        0, [](void *p) WINAPI -> DWORD {
            auto wait = (DWORD (WINAPI *)(HANDLE, DWORD))TT_CACHED_FN("kernel32", "WaitForSingleObject");
            tt_undo_left();
            tt::UnwindUndo mta_u(nullptr, wgi_mta_defer_drop, /*at_end=*/true);
            {
                tt::NoStop ns;
                tt_com_mta_usage(1);   /* the program's event handlers run here */
                mta_u.held((void *)1);
            }
            for (;;) {
                if (wait((HANDLE)p, INFINITE) != 0) break;
                reconcile();
            }
            {
                tt::NoStop ns;
                mta_u.end();
                tt_com_mta_retire_drop(false);
            }
            tt_com_mta_drain_retired();
            return 0;
        }, ev, 0, nullptr, &err);
    if (t) {
        if (tt::Ref ho = tt::handle(t, TT_OBJ_THREAD)) tt_handle_close_if(t, ho.get());
    }
}

View *list_view(int k)
{
    static const ViewIids *const ids[K_COUNT] = { &vv_gamepad, &vv_raw, &vv_wheel, &vv_stick, &vv_arcade };
    View *v = new (std::nothrow) View(ids[k]);
    if (!v) return nullptr;
    std::vector<tt::ComBoxNode<IInspectable> *> snap;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_lock);
        size_t need = 0;
        for (auto &c : ctls) if (c.box(k)) need++;
        if (need && !tt::try_vec_grow(snap, need)) oom = true;
        else for (auto &c : ctls) if (tt::ComBoxNode<IInspectable> *b = c.box(k)) { b->pin(); snap.push_back(b); }
    }
    if (oom || (!snap.empty() && !tt::try_vec_grow(v->items, snap.size()))) {
        for (auto *b : snap) b->release();
        v->Release();
        return nullptr;
    }
    for (auto *b : snap) {
        b->ptr->AddRef();
        v->items.push_back(b->ptr);
        b->release();
    }
    return v;
}

/* resolves the underlying Dev for either a builtin or custom factory IGameController via COM identity */
Dev *dev_from_controller(IGameController *gc)
{
    void *id = safe_com_identity(gc);
    tt::SysvScopedLock l(g_lock);
    for (auto &c : ctls) {
        for (int k = 0; k < K_COUNT; k++)
            if (c.item(k) == id) { c.dev->addref(); return c.dev; }
    }
    for (CustomCtl *cc : custom_ctls) {
        if (!cc->pending_remove && cc->gc_id == id) {
            cc->dev->addref();
            return cc->dev;
        }
    }
    return nullptr;
}

/* the object of kind k for the controller behind gc (null if it is no such controller) */
HRESULT from_controller(int k, IGameController *gc, IInspectable **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!gc) return E_INVALIDARG;
    Dev *d = dev_from_controller(gc);
    if (!d) return S_OK;
    tt::UnwindUndo d_u(d, [](void *p) { if (p) static_cast<Dev *>(p)->release(); });
    tt::ComBoxNode<IInspectable> *hit = nullptr;
    {
        tt::SysvScopedLock l(g_lock);
        for (auto &c : ctls) if (c.dev == d) { if (tt::ComBoxNode<IInspectable> *b = c.box(k)) { b->pin(); hit = b; } break; }
    }
    HRESULT hr = S_OK;
    if (hit) {
        hit->ptr->AddRef();
        if (!tt_poke(out, hit->ptr)) {
            hit->ptr->Release();
            hr = E_POINTER;
        }
        hit->release();
    }
    d_u.end();
    d->release();
    return hr;
}

HRESULT try_get_factory_controller(ICustomGameControllerFactory *factory, IGameController *gc, IGameController **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!factory || !gc) return E_INVALIDARG;
    Dev *d = dev_from_controller(gc);
    if (!d) return S_OK;
    tt::UnwindUndo d_u(d, [](void *p) { if (p) static_cast<Dev *>(p)->release(); });
    void *fid = safe_com_identity(factory);
    CustomCtl *hit = nullptr;
    {
        tt::SysvScopedLock l(g_lock);
        for (CustomCtl *cc : custom_ctls) {
            if (!cc->pending_remove && cc->dev == d && cc->factory_id == fid) {
                cc->addref();   /* native atomic: never call guest AddRef() under g_lock */
                hit = cc;
                break;
            }
        }
    }
    HRESULT hr = S_OK;
    if (hit) {
        tt::UnwindUndo h_u(hit, [](void *p) { if (p) static_cast<CustomCtl *>(p)->release(); });
        if (tt::com_addref_safe(hit->gc)) {
            if (!tt_poke(out, hit->gc)) {
                tt::com_release_safe(hit->gc);
                hr = E_POINTER;
            }
        }
        h_u.end();
        hit->release();
    }
    d_u.end();
    d->release();
    return hr;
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
        HRESULT WINAPI get_List(IInspectable **v) override
        {
            if (!v || !tt_mem_writable(v, sizeof *v) || !tt_poke(v, (IInspectable *)nullptr)) return E_POINTER;
            View *lv = list_view(o_->k);
            if (!lv) return E_OUTOFMEMORY;
            return wgi_out_ptr(v, static_cast<IInspectable *>(static_cast<IVectorView *>(lv)));
        }
        HRESULT WINAPI FromGameController(IGameController *gc, IInspectable **v) override { return from_controller(o_->k, gc, v); }
    } statics{ this };
    struct S2 final : Part<IStatics2, Factory> {
        using Part::Part;
        HRESULT WINAPI FromGameController(IGameController *gc, IInspectable **v) override { return from_controller(o_->k, gc, v); }
    } statics2{ this };
    explicit Factory(int kind) : k(kind) {}
    /* a static object of the process: references do not matter */
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        const KindInfo &ki = kinds[k];
        void *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) r = static_cast<tt::IActivationFactory *>(this);
        else if (g == *ki.statics) r = static_cast<IStatics *>(&statics);
        else if (ki.statics2 && g == *ki.statics2) r = static_cast<IStatics2 *>(&statics2);
        else return E_NOINTERFACE;
        return tt_com_qi_publish(out, r) ? S_OK : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override
    {
        const KindInfo &ki = kinds[k];
        return ki.statics2 ? tt_winrt_iids(c, g, { &IID_IActivationFactory, ki.statics, ki.statics2 }) : tt_winrt_iids(c, g, { &IID_IActivationFactory, ki.statics });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (out && !tt_poke(out, (IInspectable *)nullptr)) return E_POINTER;
        return E_NOTIMPL;   /* static classes */
    }
};
Factory factories[K_COUNT] = { Factory(K_GAMEPAD), Factory(K_RAW), Factory(K_WHEEL), Factory(K_STICK), Factory(K_ARCADE) };

template <int K> HRESULT get_factory(const GUID &iid, void **out)
{
    pthread_once(&init_once, init);
    return factories[K].QueryInterface(iid, out);
}

/* ------------------------------------------------------------------ Windows.Gaming.Input.Custom.GameControllerFactoryManager */

class FactoryManager final : public tt::IActivationFactory {
public:
    struct S final : Part<IGameControllerFactoryManagerStatics, FactoryManager> {
        using Part::Part;
        HRESULT WINAPI RegisterCustomFactoryForGipInterface(ICustomGameControllerFactory *factory, GUID interfaceId) override
        {
            return register_custom_factory(REG_GIP, factory, interfaceId, 0, 0, XusbDeviceType_Unknown, XusbDeviceSubtype_Unknown);
        }
        HRESULT WINAPI RegisterCustomFactoryForHardwareId(ICustomGameControllerFactory *factory, UINT16 vid, UINT16 pid) override
        {
            return register_custom_factory(REG_HWID, factory, {}, vid, pid, XusbDeviceType_Unknown, XusbDeviceSubtype_Unknown);
        }
        HRESULT WINAPI RegisterCustomFactoryForXusbType(ICustomGameControllerFactory *factory, XusbDeviceType type, XusbDeviceSubtype subtype) override
        {
            return register_custom_factory(REG_XUSB, factory, {}, 0, 0, type, subtype);
        }
    } statics{ this };
    struct S2 final : Part<IGameControllerFactoryManagerStatics2, FactoryManager> {
        using Part::Part;
        HRESULT WINAPI TryGetFactoryControllerFromGameController(ICustomGameControllerFactory *factory, IGameController *controller, IGameController **v) override
        {
            return try_get_factory_controller(factory, controller, v);
        }
    } statics2{ this };
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override   /* a static object: references do not matter */
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *r = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory) r = static_cast<tt::IActivationFactory *>(this);
        else if (g == IID_IGameControllerFactoryManagerStatics) r = static_cast<IGameControllerFactoryManagerStatics *>(&statics);
        else if (g == IID_IGameControllerFactoryManagerStatics2) r = static_cast<IGameControllerFactoryManagerStatics2 *>(&statics2);
        else return E_NOINTERFACE;
        return tt_com_qi_publish(out, r) ? S_OK : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override
    {
        return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_IGameControllerFactoryManagerStatics, &IID_IGameControllerFactoryManagerStatics2 });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override
    {
        if (out && !tt_poke(out, (IInspectable *)nullptr)) return E_POINTER;
        return E_NOTIMPL;   /* static class */
    }
} factory_mgr;
HRESULT get_factory_mgr(const GUID &iid, void **out)
{
    pthread_once(&init_once, init);
    return factory_mgr.QueryInterface(iid, out);
}

} // namespace

TT_WINRT_CLASS(wgi_gamepad, u"Windows.Gaming.Input.Gamepad", get_factory<K_GAMEPAD>)
TT_WINRT_CLASS(wgi_raw, u"Windows.Gaming.Input.RawGameController", get_factory<K_RAW>)
TT_WINRT_CLASS(wgi_wheel, u"Windows.Gaming.Input.RacingWheel", get_factory<K_WHEEL>)
TT_WINRT_CLASS(wgi_stick, u"Windows.Gaming.Input.FlightStick", get_factory<K_STICK>)
TT_WINRT_CLASS(wgi_arcade, u"Windows.Gaming.Input.ArcadeStick", get_factory<K_ARCADE>)
TT_WINRT_CLASS(wgi_factory_mgr, u"Windows.Gaming.Input.Custom.GameControllerFactoryManager", get_factory_mgr)
