/*
 * DirectInput 8 and 7 (dinput8.dll, dinput.dll) on Titania's own input:
 *
 *  - the system keyboard and mouse are fed by the Wayland input path in user32.cpp
 *    (tt_dinput_keyboard / tt_dinput_mouse_*): DIK codes are the PC scan codes the keymap
 *    already produces, mouse motion is the unaccelerated relative-pointer delta;
 *  - joysticks, gamepads, wheels and flight sticks come from evdev through the joystick layer
 *    shared with XInput (src/joystick.h); axes, hats and buttons are numbered like Windows'
 *    HID mapping (X, Y, Z, Rx, Ry, Rz, sliders; hats as POVs; trigger/thumb buttons first);
 *  - data formats are matched object by object (GUID, type, instance, aspect, FF flags), so
 *    c_dfDIKeyboard/Mouse/Mouse2/Joystick/Joystick2 and custom formats all work; immediate and
 *    buffered data, DIPROP_* properties, cooperative levels with foreground loss and event
 *    notification behave as on Windows;
 *  - force feedback: constant, ramp, periodic (square/sine/triangle/sawtooth) and condition
 *    effects (spring/damper/inertia/friction) become evdev ff_effects; gain and autocenter.
 *
 * Exclusive foreground mouse acquisition locks the pointer (zwp_pointer_constraints).
 * CLSID_DirectInputDevice(8) objects stay uninitialised until IDirectInputDevice::Initialize;
 * IDirectInputJoyConfig8 reports the controllers by winmm joystick id (read-only).
 * Action mapping (BuildActionMap/SetActionMap/EnumDevicesBySemantics/ConfigureDevices) is not
 * implemented and fails with DIERR_UNSUPPORTED.
 */
#include "titania.h"
#define DI_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "com.h"
#include "com_server.h"
#include "joystick.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/crc32.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/host_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sysv_lock.h"
#include "util/pad_layout.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <math.h>
#include <memory>
#include <string>
#include <deque>
#include <vector>
#include <new>
#ifndef FAILED
#define FAILED(h) ((HRESULT)(h) < 0)
#endif
#define TT_NOSP __attribute__((no_stack_protector))

/* hooks into user32.cpp */
HWND tt_user_active_window(void);
bool tt_user_deactivation_waits(HWND h);
void tt_user_dinput_exclusive_mouse(bool on);
void tt_user_dinput_exclusive_mouse_lost(HWND h);
extern "C" void tt_user_dinput_raw_input(USHORT usage, DWORD flags, HWND target);
namespace tt_user32 { extern HWND active_hwnd; }

namespace {
/* ---- SDK constants (dinput.h) ---- */
constexpr HRESULT DI_OK = 0, DI_NOEFFECT = 1, DI_NOTATTACHED = 1, DI_BUFFEROVERFLOW = 1, DI_PROPNOEFFECT = 1, DI_DOWNLOADSKIPPED = 3,
    DI_EFFECTRESTARTED = 4, DI_TRUNCATED = 8, DI_SETTINGSNOTSAVED = 0x0000000B;
constexpr HRESULT DIERR_INVALIDPARAM = (HRESULT)0x80070057, DIERR_NOINTERFACE = (HRESULT)0x80004002, DIERR_UNSUPPORTED = (HRESULT)0x80004001,
    DIERR_GENERIC = (HRESULT)0x80004005, DIERR_OUTOFMEMORY = (HRESULT)0x8007000E, DIERR_NOAGGREGATION = (HRESULT)0x80040110,
    DIERR_OLDDIRECTINPUTVERSION = (HRESULT)0x8007047E, DIERR_BETADIRECTINPUTVERSION = (HRESULT)0x80070481,
    DIERR_DEVICENOTREG = (HRESULT)0x80040154, DIERR_NOTFOUND = (HRESULT)0x80070002, DIERR_OBJECTNOTFOUND = (HRESULT)0x80070002,
    DIERR_NOTINITIALIZED = (HRESULT)0x80070015, DIERR_ALREADYINITIALIZED = (HRESULT)0x800704DF, DIERR_OTHERAPPHASPRIO = (HRESULT)0x80070005,
    DIERR_INPUTLOST = (HRESULT)0x8007001E, DIERR_ACQUIRED = (HRESULT)0x800700AA, DIERR_NOTACQUIRED = (HRESULT)0x8007000C,
    DIERR_READONLY = (HRESULT)0x80070005, DIERR_NOTDOWNLOADED = (HRESULT)0x80040203, DIERR_NOTEXCLUSIVEACQUIRED = (HRESULT)0x80040205,
    DIERR_INCOMPLETEEFFECT = (HRESULT)0x80040206, DIERR_NOTBUFFERED = (HRESULT)0x80040207, DIERR_UNPLUGGED = (HRESULT)0x80040209,
    DIERR_DEVICEFULL = (HRESULT)0x80040201, DIERR_MOREDATA = (HRESULT)0x80040202, E_POINTER_ = (HRESULT)0x80004003, E_HANDLE_ = (HRESULT)0x80070006;
enum : DWORD {
    DIDFT_RELAXIS = 1, DIDFT_ABSAXIS = 2, DIDFT_AXIS = 3, DIDFT_PSHBUTTON = 4, DIDFT_TGLBUTTON = 8, DIDFT_BUTTON = 0xC, DIDFT_POV = 0x10,
    DIDFT_COLLECTION = 0x40, DIDFT_NODATA = 0x80, DIDFT_ANYINSTANCE = 0x00FFFF00, DIDFT_FFACTUATOR = 0x01000000,
    DIDFT_FFEFFECTTRIGGER = 0x02000000, DIDFT_OPTIONAL = 0x80000000,
    DIDF_ABSAXIS = 1, DIDF_RELAXIS = 2, DIDOI_FFACTUATOR = 1, DIDOI_FFEFFECTTRIGGER = 2, DIDOI_ASPECTPOSITION = 0x100, DIDOI_ASPECTMASK = 0xF00,
    DISCL_EXCLUSIVE = 1, DISCL_NONEXCLUSIVE = 2, DISCL_FOREGROUND = 4, DISCL_BACKGROUND = 8, DISCL_NOWINKEY = 0x10,
    DIPH_DEVICE = 0, DIPH_BYOFFSET = 1, DIPH_BYID = 2, DIPH_BYUSAGE = 3, DIGDD_PEEK = 1,
    DIEDFL_ATTACHEDONLY = 1, DIEDFL_FORCEFEEDBACK = 0x100, DIEDFL_INCLUDEALIASES = 0x10000, DIEDFL_INCLUDEPHANTOMS = 0x20000, DIEDFL_INCLUDEHIDDEN = 0x40000,
    DIEDBS_MAPPEDPRI1 = 1, DIEDBSFL_THISUSER = 0x10, DIEDBSFL_FORCEFEEDBACK = 0x100, DIEDBSFL_AVAILABLEDEVICES = 0x1000, DIEDBSFL_VALID = 0x7110,
    DIDBAM_HWDEFAULTS = 1, DIDBAM_INITIALIZE = 2, DIDBAM_PRESERVE = 4, DIDSAM_NOUSER = 1, DIDSAM_FORCESAVE = 2,
    DIA_APPNOMAP = 4, DIAH_UNMAPPED = 0, DIAH_DEFAULT = 0x20,
    DI8DEVCLASS_ALL = 0, DI8DEVCLASS_DEVICE = 1, DI8DEVCLASS_POINTER = 2, DI8DEVCLASS_KEYBOARD = 3, DI8DEVCLASS_GAMECTRL = 4,
    DI8DEVTYPE_DEVICE = 0x11, DI8DEVTYPE_MOUSE = 0x12, DI8DEVTYPE_KEYBOARD = 0x13, DI8DEVTYPE_JOYSTICK = 0x14, DI8DEVTYPE_GAMEPAD = 0x15,
    DI8DEVTYPE_DRIVING = 0x16, DI8DEVTYPE_FLIGHT = 0x17, DI8DEVTYPE_1STPERSON = 0x18, DI8DEVTYPE_SUPPLEMENTAL = 0x1C,
    DIDEVTYPE_DEVICE = 1, DIDEVTYPE_MOUSE = 2, DIDEVTYPE_KEYBOARD = 3, DIDEVTYPE_JOYSTICK = 4, DIDEVTYPE_HID = 0x10000,
    DIDC_ATTACHED = 1, DIDC_EMULATED = 4, DIDC_FORCEFEEDBACK = 0x100, DIDC_FFATTACK = 0x200, DIDC_FFFADE = 0x400, DIDC_SATURATION = 0x800,
    DIDC_POSNEGCOEFFICIENTS = 0x1000, DIDC_POSNEGSATURATION = 0x2000, DIDC_DEADBAND = 0x4000, DIDC_STARTDELAY = 0x8000,
    DIPROPAXISMODE_ABS = 0, DIPROPAXISMODE_REL = 1, DIPROPAUTOCENTER_OFF = 0, DIPROPAUTOCENTER_ON = 1,
    RIDEV_REMOVE = 1, RIDEV_NOLEGACY = 0x30, RIDEV_INPUTSINK = 0x100, RIDEV_CAPTUREMOUSE = 0x200, RIDEV_NOHOTKEYS = 0x200,
    DIEFT_CONSTANTFORCE = 1, DIEFT_RAMPFORCE = 2, DIEFT_PERIODIC = 3, DIEFT_CONDITION = 4, DIEFT_FFATTACK = 0x200, DIEFT_FFFADE = 0x400,
    DIEFT_SATURATION = 0x800, DIEFT_POSNEGCOEFFICIENTS = 0x1000, DIEFT_POSNEGSATURATION = 0x2000, DIEFT_DEADBAND = 0x4000, DIEFT_STARTDELAY = 0x8000,
    DIEFF_OBJECTIDS = 1, DIEFF_OBJECTOFFSETS = 2, DIEFF_CARTESIAN = 0x10, DIEFF_POLAR = 0x20, DIEFF_SPHERICAL = 0x40,
    DIEP_DURATION = 1, DIEP_SAMPLEPERIOD = 2, DIEP_GAIN = 4, DIEP_TRIGGERBUTTON = 8, DIEP_TRIGGERREPEATINTERVAL = 0x10, DIEP_AXES = 0x20,
    DIEP_DIRECTION = 0x40, DIEP_ENVELOPE = 0x80, DIEP_TYPESPECIFICPARAMS = 0x100, DIEP_STARTDELAY = 0x200, DIEP_ALLPARAMS_DX5 = 0x1FF,
    DIEP_ALLPARAMS = 0x3FF, DIEP_START = 0x20000000, DIEP_NORESTART = 0x40000000, DIEP_NODOWNLOAD = 0x80000000,
    DIES_SOLO = 1, DIES_NODOWNLOAD = 0x80000000, DIEGES_PLAYING = 1,
    DISFFC_RESET = 1, DISFFC_STOPALL = 2, DISFFC_PAUSE = 4, DISFFC_CONTINUE = 8, DISFFC_SETACTUATORSON = 0x10, DISFFC_SETACTUATORSOFF = 0x20,
    DIGFFS_EMPTY = 1, DIGFFS_STOPPED = 2, DIGFFS_PAUSED = 4, DIGFFS_ACTUATORSON = 0x10, DIGFFS_ACTUATORSOFF = 0x20, DIGFFS_POWERON = 0x40,
    DIGFFS_DEVICELOST = 0x80000000,
    DIENUM_STOP = 0, DIENUM_CONTINUE = 1, INFINITE_ = 0xFFFFFFFF,
};
enum : UINT_PTR { DIPROP_BUFFERSIZE = 1, DIPROP_AXISMODE, DIPROP_GRANULARITY, DIPROP_RANGE, DIPROP_DEADZONE, DIPROP_SATURATION, DIPROP_FFGAIN,
    DIPROP_FFLOAD, DIPROP_AUTOCENTER, DIPROP_CALIBRATIONMODE, DIPROP_CALIBRATION, DIPROP_GUIDANDPATH, DIPROP_INSTANCENAME, DIPROP_PRODUCTNAME,
    DIPROP_JOYSTICKID, DIPROP_GETPORTDISPLAYNAME, DIPROP_PHYSICALRANGE = 18, DIPROP_LOGICALRANGE, DIPROP_KEYNAME, DIPROP_CPOINTS, DIPROP_APPDATA,
    DIPROP_SCANCODE, DIPROP_VIDPID, DIPROP_USERNAME, DIPROP_TYPENAME };

TT_GUID(IID_IDirectInputA, 0x89521360, 0xAA8A, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInputW, 0x89521361, 0xAA8A, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInput2A, 0x5944E662, 0xAA8A, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInput2W, 0x5944E663, 0xAA8A, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInput7A, 0x9A4CB684, 0x236D, 0x11D3, 0x8E, 0x9D, 0x00, 0xC0, 0x4F, 0x68, 0x44, 0xAE);
TT_GUID(IID_IDirectInput7W, 0x9A4CB685, 0x236D, 0x11D3, 0x8E, 0x9D, 0x00, 0xC0, 0x4F, 0x68, 0x44, 0xAE);
TT_GUID(IID_IDirectInput8A, 0xBF798030, 0x483A, 0x4DA2, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00);
TT_GUID(IID_IDirectInput8W, 0xBF798031, 0x483A, 0x4DA2, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00);
TT_GUID(IID_IDirectInputDeviceA, 0x5944E680, 0xC92E, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInputDeviceW, 0x5944E681, 0xC92E, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInputDevice2A, 0x5944E682, 0xC92E, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInputDevice2W, 0x5944E683, 0xC92E, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInputDevice7A, 0x57D7C6BC, 0x2356, 0x11D3, 0x8E, 0x9D, 0x00, 0xC0, 0x4F, 0x68, 0x44, 0xAE);
TT_GUID(IID_IDirectInputDevice7W, 0x57D7C6BD, 0x2356, 0x11D3, 0x8E, 0x9D, 0x00, 0xC0, 0x4F, 0x68, 0x44, 0xAE);
TT_GUID(IID_IDirectInputDevice8A, 0x54D41080, 0xDC15, 0x4833, 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79);
TT_GUID(IID_IDirectInputDevice8W, 0x54D41081, 0xDC15, 0x4833, 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79);
TT_GUID(IID_IDirectInputEffect, 0xE7E1F7C0, 0x88D2, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_XAxis, 0xA36D02E0, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_YAxis, 0xA36D02E1, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_ZAxis, 0xA36D02E2, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_RxAxis, 0xA36D02F4, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_RyAxis, 0xA36D02F5, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_RzAxis, 0xA36D02E3, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_Slider, 0xA36D02E4, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_Button, 0xA36D02F0, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_Key, 0x55728220, 0xD33C, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_POV, 0xA36D02F2, 0xC9F3, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SysMouse, 0x6F1D2B60, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SysKeyboard, 0x6F1D2B61, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SysMouseEm, 0x6F1D2B80, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SysMouseEm2, 0x6F1D2B81, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SysKeyboardEm, 0x6F1D2B82, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_SysKeyboardEm2, 0x6F1D2B83, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(GUID_ConstantForce, 0x13541C20, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_RampForce, 0x13541C21, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Square, 0x13541C22, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Sine, 0x13541C23, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Triangle, 0x13541C24, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_SawtoothUp, 0x13541C25, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_SawtoothDown, 0x13541C26, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Spring, 0x13541C27, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Damper, 0x13541C28, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Inertia, 0x13541C29, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_Friction, 0x13541C2A, 0x8E33, 0x11D0, 0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35);
TT_GUID(GUID_DEVCLASS_HIDCLASS, 0x745a17a0, 0x74d3, 0x11d0, 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda);
TT_GUID(CLSID_DirectInput, 0x25E609E0, 0xB259, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_DirectInput8, 0x25E609E4, 0xB259, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_DirectInputDevice, 0x25E609E1, 0xB259, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(CLSID_DirectInputDevice8, 0x25E609E5, 0xB259, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IDirectInputJoyConfig8, 0xEB0D7DFA, 0x1990, 0x4F27, 0xB4, 0xD6, 0xED, 0xF2, 0xEE, 0xC4, 0xA4, 0x4C);
/* RIFF FORC (.ffe) file format GUID written at offset 12..27 before LIST/efct chunks. */
TT_GUID(GUID_FORC_File, 0x5B582552, 0x1234, 0x11D0, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);

/* ---- SDK structures ---- */
struct DIOBJECTDATAFORMAT_ { const GUID *pguid; DWORD dwOfs, dwType, dwFlags; };
struct DIDATAFORMAT_ { DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs; DIOBJECTDATAFORMAT_ *rgodf; };
struct DIDEVICEOBJECTDATA_ { DWORD dwOfs, dwData, dwTimeStamp, dwSequence; UINT_PTR uAppData; };
constexpr DWORD OBJDATA_DX3 = 16;
struct DIPROPHEADER_ { DWORD dwSize, dwHeaderSize, dwObj, dwHow; };
struct DIPROPDWORD_ { DIPROPHEADER_ diph; DWORD dwData; };
struct DIPROPRANGE_ { DIPROPHEADER_ diph; LONG lMin, lMax; };
struct DIPROPCAL_ { DIPROPHEADER_ diph; LONG lMin, lCenter, lMax; };
struct DIPROPGUIDANDPATH_ { DIPROPHEADER_ diph; GUID guidClass; WCHAR wszPath[260]; };
struct DIPROPSTRING_ { DIPROPHEADER_ diph; WCHAR wsz[260]; };
struct DIPROPPOINTER_ { DIPROPHEADER_ diph; UINT_PTR uData; };
struct DIDEVCAPS_ { DWORD dwSize, dwFlags, dwDevType, dwAxes, dwButtons, dwPOVs, dwFFSamplePeriod, dwFFMinTimeResolution,
                    dwFirmwareRevision, dwHardwareRevision, dwFFDriverVersion; };
constexpr DWORD DEVCAPS_DX3 = 24;
template <class C> struct DIDEVICEINSTANCE_T { DWORD dwSize; GUID guidInstance, guidProduct; DWORD dwDevType; C tszInstanceName[260], tszProductName[260];
                                              GUID guidFFDriver; WORD wUsagePage, wUsage; };
template <class C> constexpr DWORD devinst_dx3() { return (DWORD)offsetof(DIDEVICEINSTANCE_T<C>, guidFFDriver); }
template <class C> struct DIDEVICEOBJECTINSTANCE_T { DWORD dwSize; GUID guidType; DWORD dwOfs, dwType, dwFlags; C tszName[260];
                                                    DWORD dwFFMaxForce, dwFFForceResolution; WORD wCollectionNumber, wDesignatorIndex, wUsagePage, wUsage;
                                                    DWORD dwDimension; WORD wExponent, wReportId; };
template <class C> constexpr DWORD objinst_dx3() { return (DWORD)offsetof(DIDEVICEOBJECTINSTANCE_T<C>, dwFFMaxForce); }
template <class C> struct DIEFFECTINFO_T { DWORD dwSize; GUID guid; DWORD dwEffType, dwStaticParams, dwDynamicParams; C tszName[260]; };
struct DIENVELOPE_ { DWORD dwSize, dwAttackLevel, dwAttackTime, dwFadeLevel, dwFadeTime; };
struct DIEFFECT_ { DWORD dwSize, dwFlags, dwDuration, dwSamplePeriod, dwGain, dwTriggerButton, dwTriggerRepeatInterval, cAxes;
                   DWORD *rgdwAxes; LONG *rglDirection; DIENVELOPE_ *lpEnvelope; DWORD cbTypeSpecificParams; void *lpvTypeSpecificParams; DWORD dwStartDelay; };
constexpr DWORD EFFECT_DX5 = (DWORD)offsetof(DIEFFECT_, dwStartDelay);
struct DICONSTANTFORCE_ { LONG lMagnitude; };
struct DIRAMPFORCE_ { LONG lStart, lEnd; };
struct DIPERIODIC_ { DWORD dwMagnitude; LONG lOffset; DWORD dwPhase, dwPeriod; };
struct DICONDITION_ { LONG lOffset, lPositiveCoefficient, lNegativeCoefficient; DWORD dwPositiveSaturation, dwNegativeSaturation; LONG lDeadBand; };
struct DIEFFESCAPE_ { DWORD dwSize, dwCommand; void *lpvInBuffer; DWORD cbInBuffer; void *lpvOutBuffer; DWORD cbOutBuffer; };
struct DIFILEEFFECT_ { DWORD dwSize; GUID GuidEffect; const DIEFFECT_ *lpDiEffect; char szFriendlyName[260]; };
#if TT_64
static_assert(sizeof(DIFILEEFFECT_) == 296, "DIFILEEFFECT x64 size");
#else
static_assert(sizeof(DIFILEEFFECT_) == 284, "DIFILEEFFECT i386 size");
#endif
struct DIRECT_ { LONG left, top, right, bottom; };
struct DIPOINT_ { LONG x, y; };
template <class C> struct DIDEVICEIMAGEINFO_T {
    C tszImagePath[260];
    DWORD dwFlags, dwViewID;
    DIRECT_ rcOverlay;
    DWORD dwObjID, dwcValidPts;
    DIPOINT_ rgptCalloutLine[5];
    DIRECT_ rcCalloutRect;
    DWORD dwTextAlign;
};
template <class C> struct DIDEVICEIMAGEINFOHEADER_T {
    DWORD dwSize, dwSizeImageInfo, dwcViews, dwcButtons, dwcAxes, dwcPOVs, dwBufferSize, dwBufferUsed;
    DIDEVICEIMAGEINFO_T<C> *lprgImageInfoArray;
};
struct DICOLORSET_ { DWORD dwSize, cTextFore, cTextHighlight, cCalloutLine, cCalloutHighlight, cBorder, cControlFill, cHighlightFill, cAreaFill; };
constexpr DWORD DIFEF_INCLUDENONSTANDARD = 0x00000001u;
constexpr DWORD DIFEF_MODIFYIFNEEDED = 0x00000010u;
constexpr DWORD DISDD_CONTINUE = 0x00000001u;
constexpr DWORD DICD_EDIT = 0x00000001u;
using enum_effects_file_cb = BOOL (WINAPI *)(const DIFILEEFFECT_ *, void *);
template <class C> struct DIACTION_T {
    UINT_PTR uAppData; DWORD dwSemantic, dwFlags;
    union { const C *lptszActionName; UINT uResIdString; };
    GUID guidInstance; DWORD dwObjID, dwHow;
};
template <class C> struct DIACTIONFORMAT_T {
    DWORD dwSize, dwActionSize, dwDataSize, dwNumActions;
    DIACTION_T<C> *rgoAction;
    GUID guidActionMap;
    DWORD dwGenre, dwBufferSize;
    LONG lAxisMin, lAxisMax;
    HINSTANCE hInstString;
    DWORD ftLow, ftHigh;
    DWORD dwCRC;
    C tszActionMap[260];
};
template <class C> struct DICONFIGUREDEVICESPARAMS_T {
    DWORD dwSize, dwcUsers;
    C *lptszUserNames;
    DWORD dwcFormats;
    DIACTIONFORMAT_T<C> *lprgFormats;
    HWND hwnd;
    DICOLORSET_ dics;
    tt::IUnknown *lpUnkDDSTarget;
};
struct RAWINPUTDEVICE_ { WORD usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; };
template <class C> using enum_devices_cb = BOOL (WINAPI *)(const DIDEVICEINSTANCE_T<C> *, void *);
template <class C> using enum_objects_cb = BOOL (WINAPI *)(const DIDEVICEOBJECTINSTANCE_T<C> *, void *);
template <class C> using enum_effects_cb = BOOL (WINAPI *)(const DIEFFECTINFO_T<C> *, void *);

const struct { BYTE dik; const char *name; } dik_names[] = {
#include "dinput_keys.inc"
};

extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);
DWORD now_ms()
{
    uint64_t v = tt_qpc_fast_100ns() + tt_tick_offset_100ns;
#if TT_64
    return (DWORD)(v / 10000ULL);
#else
    uint32_t hi = (uint32_t)(v >> 32), lo = (uint32_t)v;
    uint32_t rh = hi % 10000u;
    uint32_t mid = (rh << 16) | (lo >> 16);
    uint32_t qm = mid / 10000u, rm = mid % 10000u;
    uint32_t low = (rm << 16) | (lo & 0xFFFFu);
    return (DWORD)((qm << 16) | (low / 10000u));
#endif
}   /* dwTimeStamp matches GetTickCount */
void copy_name(WCHAR *d, const char *s, size_t n) { tt_utf8_to_utf16(s, -1, d, (int)n); }
void copy_name(char *d, const char *s, size_t n) { snprintf(d, n, "%s", s); }
template <class C>
bool probe_user_str(const C *u, std::string &out)
{
    out.clear();
    if (!u) return true;
    if constexpr (sizeof(C) == 2) {
        std::u16string ws;
        if (!tt_probe_copy_wstr((const WCHAR *)u, ws)) return false;
        if (!ws.empty()) {
            char *s = tt_w2u((const WCHAR *)ws.c_str(), (int)ws.size());
            if (s) { out = s; free(s); }
        }
        return true;
    } else {
        return tt_probe_copy_astr((const char *)u, out);
    }
}
} // namespace

/* ------------------------------------------------------------------ interfaces (named namespace: see CLAUDE.md) */
namespace ttdi {
struct IDirectInputEffect : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(HINSTANCE, DWORD, const GUID *) = 0;
    virtual HRESULT WINAPI GetEffectGuid(GUID *) = 0;
    virtual HRESULT WINAPI GetParameters(DIEFFECT_ *, DWORD) = 0;
    virtual HRESULT WINAPI SetParameters(const DIEFFECT_ *, DWORD) = 0;
    virtual HRESULT WINAPI Start(DWORD, DWORD) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI GetEffectStatus(DWORD *) = 0;
    virtual HRESULT WINAPI Download() = 0;
    virtual HRESULT WINAPI Unload() = 0;
    virtual HRESULT WINAPI Escape(DIEFFESCAPE_ *) = 0;
};
template <class C> struct IDirectInputDevice8T : tt::IUnknown {
    virtual HRESULT WINAPI GetCapabilities(DIDEVCAPS_ *) = 0;
    virtual HRESULT WINAPI EnumObjects(enum_objects_cb<C>, void *, DWORD) = 0;
    virtual HRESULT WINAPI GetProperty(const GUID *, DIPROPHEADER_ *) = 0;
    virtual HRESULT WINAPI SetProperty(const GUID *, const DIPROPHEADER_ *) = 0;
    virtual HRESULT WINAPI Acquire() = 0;
    virtual HRESULT WINAPI Unacquire() = 0;
    virtual HRESULT WINAPI GetDeviceState(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetDeviceData(DWORD, DIDEVICEOBJECTDATA_ *, DWORD *, DWORD) = 0;
    virtual HRESULT WINAPI SetDataFormat(const DIDATAFORMAT_ *) = 0;
    virtual HRESULT WINAPI SetEventNotification(HANDLE) = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND, DWORD) = 0;
    virtual HRESULT WINAPI GetObjectInfo(DIDEVICEOBJECTINSTANCE_T<C> *, DWORD, DWORD) = 0;
    virtual HRESULT WINAPI GetDeviceInfo(DIDEVICEINSTANCE_T<C> *) = 0;
    virtual HRESULT WINAPI RunControlPanel(HWND, DWORD) = 0;
    virtual HRESULT WINAPI Initialize(HINSTANCE, DWORD, const GUID *) = 0;
    virtual HRESULT WINAPI CreateEffect(const GUID *, const DIEFFECT_ *, IDirectInputEffect **, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI EnumEffects(enum_effects_cb<C>, void *, DWORD) = 0;
    virtual HRESULT WINAPI GetEffectInfo(DIEFFECTINFO_T<C> *, const GUID *) = 0;
    virtual HRESULT WINAPI GetForceFeedbackState(DWORD *) = 0;
    virtual HRESULT WINAPI SendForceFeedbackCommand(DWORD) = 0;
    virtual HRESULT WINAPI EnumCreatedEffectObjects(BOOL (WINAPI *)(IDirectInputEffect *, void *), void *, DWORD) = 0;
    virtual HRESULT WINAPI Escape(DIEFFESCAPE_ *) = 0;
    virtual HRESULT WINAPI Poll() = 0;
    virtual HRESULT WINAPI SendDeviceData(DWORD, const DIDEVICEOBJECTDATA_ *, DWORD *, DWORD) = 0;
    virtual HRESULT WINAPI EnumEffectsInFile(const C *, void *, void *, DWORD) = 0;
    virtual HRESULT WINAPI WriteEffectToFile(const C *, DWORD, void *, DWORD) = 0;
    virtual HRESULT WINAPI BuildActionMap(void *, const C *, DWORD) = 0;
    virtual HRESULT WINAPI SetActionMap(void *, const C *, DWORD) = 0;
    virtual HRESULT WINAPI GetImageInfo(void *) = 0;
};
template <class C> struct IDirectInput8T : tt::IUnknown {
    virtual HRESULT WINAPI CreateDevice(const GUID *, IDirectInputDevice8T<C> **, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI EnumDevices(DWORD, enum_devices_cb<C>, void *, DWORD) = 0;
    virtual HRESULT WINAPI GetDeviceStatus(const GUID *) = 0;
    virtual HRESULT WINAPI RunControlPanel(HWND, DWORD) = 0;
    virtual HRESULT WINAPI Initialize(HINSTANCE, DWORD) = 0;
    virtual HRESULT WINAPI FindDevice(const GUID *, const C *, GUID *) = 0;
    virtual HRESULT WINAPI EnumDevicesBySemantics(const C *, void *, void *, void *, DWORD) = 0;
    virtual HRESULT WINAPI ConfigureDevices(void *, void *, DWORD, void *) = 0;
};
template <class C> struct IDirectInput7T : tt::IUnknown {
    virtual HRESULT WINAPI CreateDevice(const GUID *, IDirectInputDevice8T<C> **, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI EnumDevices(DWORD, enum_devices_cb<C>, void *, DWORD) = 0;
    virtual HRESULT WINAPI GetDeviceStatus(const GUID *) = 0;
    virtual HRESULT WINAPI RunControlPanel(HWND, DWORD) = 0;
    virtual HRESULT WINAPI Initialize(HINSTANCE, DWORD) = 0;
    virtual HRESULT WINAPI FindDevice(const GUID *, const C *, GUID *) = 0;
    virtual HRESULT WINAPI CreateDeviceEx(const GUID *, const GUID *, void **, tt::IUnknown *) = 0;
};
}
using namespace ttdi;

/* ------------------------------------------------------------------ devices */
namespace {
enum dev_kind { KBD, MOUSE, JOY };
struct dobj {
    GUID guid; DWORD type, flags; WORD page, usage;
    std::string name;
    int src;                                  /* KBD: DIK code; MOUSE: 0-2 axes, 3-10 buttons; JOY: ABS/KEY code or POV index */
    int native_ofs;
    LONG lmin = 0, lmax = 65535; DWORD dead = 0, sat = 10000; UINT_PTR appdata = ~(UINT_PTR)0;
    int raw_min = 0, raw_max = 0;
    int ofs = -1;                             /* offset in the current data format */
    int8_t rel_slot = -1;                     /* index in Device::rel_axes[] when relative fast path active */
    bool ov_moved = false;                    /* axis/POV moved while the Steam overlay held its events back */
};
DWORD instance_of(DWORD type) { return (type >> 8) & 0xFFFF; }

struct Effect;
struct Device;
/* lock order: the joystick lock (xi.lock, src/xinput.cpp) -> di_lock -> Device::lock;
 * excl_mouse_lock -> di_lock -> Device::lock (and -> user32 input_state_lock).
 * The input thread calls on_joy_event with xi.lock held and takes di_lock -> dv->lock, so:
 *  - no tt_joy_* call (takes xi.lock) may be made with di_lock or dv->lock held (audit 10.9);
 *  - di_lock may never be acquired while dv->lock is held (strictly di_lock -> dv->lock). */
pthread_mutex_t di_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Device *> acquired;               /* devices receiving input; di_lock */
uint32_t g_di_kbd_count = 0;                  /* atomic count of acquired KBD devices (lock-free fast exit) */
uint32_t g_di_mouse_count = 0;                /* atomic count of acquired MOUSE devices (lock-free fast exit) */
uint32_t g_di_joy_count = 0;                  /* atomic count of acquired JOY devices (lock-free fast exit) */
BYTE g_keys[256];                             /* current DIK states */
BYTE g_enter_keys[256];                       /* DIK states held at wl_keyboard.enter (Wayland); seeded on Acquire */
BYTE g_buttons[8];                            /* current mouse buttons */
double g_frac_x, g_frac_y;
DWORD g_seq = 1;                              /* atomic sequence counter for buffered events */
bool joy_listening;
struct DevOwner { GUID guid; std::string user; };
std::vector<DevOwner> g_owners;               /* action-map device ownership; di_lock */
HWND g_di_emwin = nullptr;                    /* hidden "DIEmWin" window for RawInput registration */
struct joy_stamp { uint32_t id; uint64_t seq; };
uint64_t joy_ev_seq = 0;                      /* monotonic order of joystick connect/disconnect events; di_lock */
std::deque<joy_stamp> joy_added_log, joy_gone_log;
void record_joy_stamp_locked(std::deque<joy_stamp> &log, uint32_t id)
{
    if (log.size() >= 64) log.pop_front();
    if (!tt::try_deque_push_ok(log)) return;
    log.push_back({ id, ++joy_ev_seq });
}
uint64_t find_joy_stamp_locked(const std::deque<joy_stamp> &log, uint32_t id)
{
    for (size_t i = log.size(); i-- > 0; ) if (log[i].id == id) return log[i].seq;
    return 0;
}

bool owner_get_locked(const GUID &g, std::string &out)
{
    out.clear();
    for (const DevOwner &o : g_owners) {
        if (o.guid == g) {
            if (!tt::try_str_reserve(out, o.user.size())) return false;
            out.assign(o.user.data(), o.user.size());
            return true;
        }
    }
    return true;
}
void owner_set_locked(const GUID &g, const std::string &u)
{
    for (DevOwner &o : g_owners) if (o.guid == g) {
        if (tt::try_str_reserve(o.user, u.size())) o.user.assign(u.data(), u.size());
        return;
    }
    std::string copy;
    if (!tt::try_str_reserve(copy, u.size()) || !tt::try_vec_grow(g_owners, g_owners.size() + 1)) return;
    copy.assign(u.data(), u.size());
    g_owners.push_back({ g, std::move(copy) });
}
WINAPI TT_NOSP bool valid_hwnd(HWND h);
HWND ensure_di_emwin()
{
    HWND h = __atomic_load_n(&g_di_emwin, __ATOMIC_ACQUIRE);
    if (h && valid_hwnd(h)) return h;
    typedef WORD (WINAPI *reg_t)(const void *);
    typedef HWND (WINAPI *cwe_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    void *defwp = DI_API("user32", "DefWindowProcW", void *);
    auto reg = DI_API("user32", "RegisterClassW", reg_t);
    auto cwe = DI_API("user32", "CreateWindowExW", cwe_t);
    if (!defwp || !reg || !cwe) return nullptr;
    static const WCHAR cls[] = { 'D','I','E','m','W','i','n',0 };
    struct { UINT style; void *wndproc; int cbCls, cbWnd; HINSTANCE inst; HICON ico; HCURSOR cur; HBRUSH bg; const WCHAR *menu, *cls; } wc{};
    wc.wndproc = defwp; wc.cls = cls;
    reg(&wc);
    HWND created = cwe(0, cls, cls, 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
    if (!created) return nullptr;
    HWND exp = h;
    if (__atomic_compare_exchange_n(&g_di_emwin, &exp, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return created;
    typedef BOOL (WINAPI *dw_t)(HWND);
    auto dw = DI_API("user32", "DestroyWindow", dw_t);
    if (dw) dw(created);
    return exp;
}
void update_raw_input_for(dev_kind kind, bool allow_create = true);
DWORD dik_to_scancode(BYTE dik)
{
    if (dik == 0x45) return 0x451DE1u;        /* DIK_NUMLOCK */
    if (dik == 0xC5) return 0x45u;            /* DIK_PAUSE */
    /* Japanese / Brazilian PC-only keys not present on standard PCENH keyboard */
    if (dik == 0x70 || dik == 0x73 || dik == 0x79 || dik == 0x7B || dik == 0x7D || dik == 0x7E) return 0;
    if (dik >= 0x80) return (((DWORD)(dik & 0x7Fu)) << 8) | 0xE0u;
    return dik;
}

/* the device descriptor for enumeration */
struct dev_desc {
    dev_kind kind; uint32_t joy_id = 0; GUID instance, product; std::string inst_name, prod_name;
    DWORD type8, type7; WORD page, usage; bool ff = false;
    tt_joy_info info{};
};
/* named after the physical device (not /dev/input/eventN): games keep per-device settings under it */
GUID joy_instance_guid(const tt_joy_info &j)
{
    uint32_t h = tt_joy_identity(&j);
    return GUID{ 0x9e573ed8 ^ h, 0x7734, 0x11d2, { 0x8d, 0x4a, 0x23, 0x90, 0x3f, 0xb6, 0xbd, 0xf7 } };
}
void desc_keyboard_into(dev_desc &d)
{
    d.kind = KBD; d.instance = d.product = GUID_SysKeyboard; d.inst_name = "Keyboard"; d.prod_name = "Keyboard";
    d.type8 = DI8DEVTYPE_KEYBOARD | (4 /* PCENH */ << 8); d.type7 = DIDEVTYPE_KEYBOARD | (4 << 8); d.page = 0; d.usage = 0;
}
void desc_mouse_into(dev_desc &d)
{
    d.kind = MOUSE; d.instance = d.product = GUID_SysMouse; d.inst_name = "Mouse"; d.prod_name = "Mouse";
    d.type8 = DI8DEVTYPE_MOUSE | (1 /* UNKNOWN */ << 8); d.type7 = DIDEVTYPE_MOUSE | (1 << 8); d.page = 0; d.usage = 0;
}
DWORD joy_product(const tt_joy_info &j) { return (DWORD)j.vendor | ((DWORD)j.product << 16); }
bool desc_joy_into(dev_desc &d, const tt_joy_info &j)
{
    d.kind = JOY; d.joy_id = j.id; d.info = j;
    d.instance = joy_instance_guid(j);
    d.product = GUID{ joy_product(j), 0, 0, { 0, 0, 'P', 'I', 'D', 'V', 'I', 'D' } };
    const char *nm = j.name[0] ? j.name : "Game Controller";
    size_t nlen = strlen(nm);
    if (!tt::try_str_reserve(d.inst_name, nlen) || !tt::try_str_reserve(d.prod_name, nlen)) return false;
    d.inst_name.assign(nm, nlen);
    d.prod_name.assign(nm, nlen);
    d.ff = j.ff_effects > 0 && (tt_joy_bit(j.ff_bits, FF_CONSTANT) || tt_joy_bit(j.ff_bits, FF_PERIODIC) || tt_joy_bit(j.ff_bits, FF_SPRING));
    bool gamepad = tt_joy_bit(j.keys, BTN_GAMEPAD);
    /* GAS and BRAKE are also the triggers of a gamepad (Xbox pads over Bluetooth) */
    bool wheel = j.abs[ABS_WHEEL].present || (!gamepad && (j.abs[ABS_GAS].present || j.abs[ABS_BRAKE].present));
    bool flight = j.abs[ABS_THROTTLE].present || j.abs[ABS_RUDDER].present;
    if (wheel) { d.type8 = DI8DEVTYPE_DRIVING | (3 /* DUALPEDALS */ << 8); d.type7 = DIDEVTYPE_JOYSTICK | (6 /* WHEEL */ << 8); d.usage = 4; }
    else if (flight) { d.type8 = DI8DEVTYPE_FLIGHT | (2 /* STICK */ << 8); d.type7 = DIDEVTYPE_JOYSTICK | (3 /* FLIGHTSTICK */ << 8); d.usage = 4; }
    else if (gamepad) { d.type8 = DI8DEVTYPE_GAMEPAD | (2 /* STANDARD */ << 8); d.type7 = DIDEVTYPE_JOYSTICK | (4 /* GAMEPAD */ << 8); d.usage = 5; }
    else { d.type8 = DI8DEVTYPE_JOYSTICK | (2 << 8); d.type7 = DIDEVTYPE_JOYSTICK | (2 /* TRADITIONAL */ << 8); d.usage = 4; }
    d.type8 |= DIDEVTYPE_HID; d.type7 |= DIDEVTYPE_HID; d.page = 1;
    return true;
}
/* where a controller is, the same each time it is plugged in: its USB port and interface ("/sys/.../1-2:1.0" and what is
 * below, without the numbers that count connections), or its Bluetooth address. "": unknown, it is never found again */
bool joy_place(const tt_joy_info &j, std::string &out)
{
    out.clear();
    if (!j.syspath[0]) {
        size_t n = strlen(j.path);
        if (!tt::try_str_reserve(out, n)) return false;
        out.assign(j.path, n);
        return true;
    }
    size_t sn = strlen(j.syspath);
    if (j.bustype == BUS_BLUETOOTH || strstr(j.syspath, "/devices/virtual/")) {
        std::string upath;
        size_t ulen = 0;
        if (!tt::checked_add(sn, (size_t)5, &ulen) || !tt::try_str_reserve(upath, ulen)) return false;
        upath.assign(j.syspath, sn);
        upath.append("/uniq", 5);
        std::vector<uint8_t> v;
        if (!tt_read_regular_file(upath.c_str(), v, 4096)) return true;
        while (!v.empty() && v.back() <= ' ') v.pop_back();
        if (!tt::try_str_reserve(out, v.size())) return false;
        out.assign((const char *)v.data(), v.size());
        return true;
    }
    if (!tt::try_str_reserve(out, sn)) return false;
    out.assign(j.syspath, sn);
    size_t cut = out.rfind("/input/input");                  /* input7 */
    if (cut != std::string::npos) out.resize(cut);
    size_t hid = out.rfind('/') + 1;                         /* 0003:054C:0CE6.0001 */
    if (out.size() > hid + 14 && out[hid + 4] == ':' && out[hid + 9] == ':' && out[hid + 14] == '.') out.resize(hid + 14);
    return true;
}
bool all_devices(std::vector<dev_desc> &v)
{
    v.clear();
    tt_joy_list_buf js;
    if (!tt::try_vec_grow(v, (size_t)js.n + 2u)) return false;
    desc_mouse_into(v.emplace_back());
    desc_keyboard_into(v.emplace_back());
    for (int i = 0; i < js.n; i++) {
        if (!desc_joy_into(v.emplace_back(), js[i])) return false;
    }
    return true;
}

/* joystick axes in Windows' HID order: X Y Z Rx Ry Rz, then sliders */
const struct { int code; const GUID *guid; WORD usage; const char *name; } joy_axes[] = {
    { ABS_X, &GUID_XAxis, 0x30, "X Axis" }, { ABS_Y, &GUID_YAxis, 0x31, "Y Axis" }, { ABS_Z, &GUID_ZAxis, 0x32, "Z Axis" },
    { ABS_RX, &GUID_RxAxis, 0x33, "X Rotation" }, { ABS_RY, &GUID_RyAxis, 0x34, "Y Rotation" }, { ABS_RZ, &GUID_RzAxis, 0x35, "Z Rotation" },
    { ABS_THROTTLE, &GUID_Slider, 0x36, "Slider" }, { ABS_RUDDER, &GUID_Slider, 0x36, "Slider" }, { ABS_WHEEL, &GUID_Slider, 0x36, "Slider" },
    { ABS_GAS, &GUID_Slider, 0x36, "Slider" }, { ABS_BRAKE, &GUID_Slider, 0x36, "Slider" },
};
constexpr int DPAD_POV = 100;                 /* src of a POV built from BTN_DPAD_* */

struct Effect final : public tt::Com<Effect, IDirectInputEffect> {
    LONG refs_ = 1;
    Device *dev;                              /* referenced while the effect lives */
    GUID guid;
    DWORD eff_type;                           /* DIEFT_* */
    DIEFFECT_ p = {};                         /* parameters, with copies of the arrays below */
    DWORD axes[4] = {}; LONG dirs[4] = {};
    DIENVELOPE_ env = {}; bool has_env = false;
    alignas(8) BYTE specific[sizeof(DICONDITION_) * 4] = {}; DWORD specific_size = 0;
    DWORD set_flags = 0;                      /* DIEP_* given so far */
    pthread_mutex_t ff_lock = PTHREAD_MUTEX_INITIALIZER;   /* serializes Download/Unload EVIOCSFF/EVIOCRMFF; before dev->lock */
    int ff_id = -1; bool playing = false, has_pause = false; DWORD started = 0, paused_at = 0, iterations = 0;
    uint32_t ff_joy = 0;                      /* the connection ff_id belongs to */
    DWORD parts = 1;                          /* what was built lasts 1/parts of the duration */
    explicit Effect(Device *d, const GUID &g, DWORD t);
    bool attach();
    ~Effect();
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs_, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    static WINAPI __attribute__((noinline, cold)) bool release_last(Effect *self, LONG *r);
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDirectInputEffect }); }
    HRESULT WINAPI TT_NOSP Initialize(HINSTANCE inst, DWORD ver, const GUID *g) override
    {
        (void)inst; (void)ver;
        if (!g) return DIERR_DEVICENOTREG;
        NTSTATUS pst = 0;
        GUID gid;
        if (!tt_probe_read_val(g, &gid, &pst)) return E_POINTER_;
        return gid == guid ? DI_OK : DIERR_DEVICENOTREG;
    }
    HRESULT WINAPI GetEffectGuid(GUID *g) override
    {
        NTSTATUS pst = 0;
        if (!g || !tt_probe_write_range(g, sizeof(GUID), &pst) || !tt_poke_copy(g, &guid, sizeof(GUID))) return E_POINTER_;
        return DI_OK;
    }
    HRESULT WINAPI GetParameters(DIEFFECT_ *e, DWORD flags) override;
    HRESULT WINAPI SetParameters(const DIEFFECT_ *e, DWORD flags) override;
    HRESULT WINAPI Start(DWORD n, DWORD flags) override;
    HRESULT WINAPI Stop() override;
    template <class LockT> inline __attribute__((always_inline)) HRESULT stop_impl();
    HRESULT WINAPI GetEffectStatus(DWORD *s) override;
    HRESULT WINAPI Download() override;
    HRESULT WINAPI Unload() override;
    static HRESULT validate_escape(DIEFFESCAPE_ *p)
    {
        if (!p) return E_POINTER_;
        NTSTATUS pst = 0;
        DIEFFESCAPE_ esc{};
        if (!tt_probe_read_val(p, &esc, &pst)) return E_POINTER_;
        if (esc.dwSize != sizeof(DIEFFESCAPE_)) return DIERR_INVALIDPARAM;
        if (esc.cbInBuffer && (!esc.lpvInBuffer || !tt_probe_read_range(esc.lpvInBuffer, esc.cbInBuffer, &pst)))
            return E_POINTER_;
        if (esc.cbOutBuffer && (!esc.lpvOutBuffer || !tt_probe_write_range(esc.lpvOutBuffer, esc.cbOutBuffer, &pst)))
            return E_POINTER_;
        return DIERR_UNSUPPORTED;
    }
    HRESULT WINAPI TT_NOSP Escape(DIEFFESCAPE_ *p) override { return validate_escape(p); }
    HRESULT build(struct ff_effect *fe);
    bool play(uint32_t joy, int id, DWORD n);           /* NO locks held */
    bool still_playing_locked();                        /* dev->lock held: false once its time is over, too */
};
/* effects to stop once the locks are released */
struct ff_stops {
    uint32_t joy = 0;
    std::vector<int> ids;
    void run() const { for (int id : ids) tt_joy_ff_play(joy, id, 0); }
};

template <class C> class DeviceT;
struct Device {
    LONG refs = 1;
    dev_desc d;
    DWORD version;                            /* DirectInput version of the creating object (0x800, 0x700, ...) */
    std::vector<dobj> objs;
    int kbd_index[256];
    int kbd0_ofs = -1;                        /* optional DIK 0 offset (c_dfDIKeyboard) for DI8 scancode=0 state */
    int n_axes = 0, n_buttons = 0, n_povs = 0;
    /* format and state (per-device lock; lock order: xi.lock -> di_lock -> lock) */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static constexpr DWORD SNAP_MAX = 512;    /* covers DIKEYBOARD (256B), DIMOUSESTATE2 (20B), DIJOYSTATE2 (272B) */
    static constexpr uint32_t MAX_REL_AXES = 8;
    struct RelAxisSlot {
        DWORD ofs;
        int32_t delta;                        /* atomic accumulated relative motion since last GetDeviceState */
    };
    uint32_t snap_seq = 0;                    /* seqlock over snap_* and rel_axes[].ofs (odd while publishing under lock) */
    bool snap_valid = false;
    DWORD snap_size = 0;
    uint32_t rel_axis_count = 0;              /* number of active atomic relative axis slots (0 if !relative) */
    RelAxisSlot rel_axes[MAX_REL_AXES] = {};
    BYTE snap_data[SNAP_MAX] = {};
    bool have_format = false;
    DWORD data_size = 0;
    std::unique_ptr<BYTE[]> state;
    size_t state_size = 0;
    std::unique_ptr<DWORD[]> unmatched_povs;  /* optional DIDFT_POV offsets not backed by a device POV */
    size_t unmatched_pov_count = 0;
    bool relative = false;                    /* DIPROP_AXISMODE */
    bool raw_cal = false;                     /* DIPROP_CALIBRATIONMODE */
    DWORD buffer_size = 0;
    std::deque<DIDEVICEOBJECTDATA_> queue;   /* (full: the oldest goes, O(1)) */
    uint32_t queue_len = 0;                   /* atomic mirror of queue.size() under lock */
    bool overflow = false;
    bool is_acquired = false, lost = false;   /* written under lock with atomic release; readable atomically */
    DWORD coop = DISCL_NONEXCLUSIVE | DISCL_BACKGROUND;
    HWND hwnd = nullptr;
    tt_object *notify = nullptr;
    uint32_t overlay_seen = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED) & ~1u;   /* last closed generation */
    int hat[5][2] = {};                       /* joystick hats: x, y in -1..1; [4]: the one made of BTN_DPAD_* */
    uint32_t joy_events = 0;                  /* events of the controller seen while acquired (Acquire) */
    /* force feedback */
    DWORD ff_gain = 10000; bool autocenter = true; bool actuators = true; bool paused = false;
    std::vector<Effect *> effects;            /* not referenced: effects remove themselves */
    std::string place; int nth = 0;           /* JOY: joy_place(), and how many like it there were before this one (constant) */
    mutable uint64_t find_miss_gen = 0;       /* JOY: tt_joy_hotplug_gen() when find_joy last missed (skip retry allocs until hotplug) */
    mutable uint32_t find_miss_id = 0;        /* JOY: d.joy_id corresponding to find_miss_gen */
    DWORD number = 0;                         /* JOY: DIPROP_JOYSTICKID as last seen */
    bool xbox_pad = false;                    /* JOY: Windows Xbox 5-axis/10-button layout (CTL-103) */
    int lt_code = -1, rt_code = -1;
    int lt_raw = 0, rt_raw = 0;               /* latest raw trigger readings under lock */
    DeviceT<WCHAR> *w = nullptr; DeviceT<char> *a = nullptr;
    void *unk = nullptr;                      /* canonical IUnknown identity (first interface created) */

    ~Device() { pthread_mutex_destroy(&lock); }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release();
    bool build_objects();
    int find_obj(DWORD how, DWORD id) const;
    void axis_props_reset();
    LONG scale_axis(const dobj &o, int raw) const;
    DWORD pov_value(int i) const;
    void publish_snap_locked();                         /* lock held */
    void put(int obj, DWORD value, bool rel_delta);     /* lock held */
    void queue_put(const dobj &o, DWORD value);
    bool overlay_open();
    void overlay_closed_locked();
    void signal_locked();
    bool foreground_ok() const { return !(coop & DISCL_FOREGROUND) || tt_user_active_window() == hwnd; }
    /* a key or button at ofs changes: in the background only the release of what the device has pressed counts, as long as it
     * is acquired (tt_dinput_foreground_lost). Lock held */
    bool takes(int ofs, bool down) const { return foreground_ok() || (!down && ofs >= 0 && (size_t)ofs < state_size && state[(size_t)ofs]); }
    __attribute__((always_inline)) inline bool foreground_ok_atomic() const
    {
        DWORD c = __atomic_load_n(&coop, __ATOMIC_ACQUIRE);
        return !(c & DISCL_FOREGROUND) || __atomic_load_n(&tt_user32::active_hwnd, __ATOMIC_RELAXED) == __atomic_load_n(&hwnd, __ATOMIC_ACQUIRE);
    }
    void sync_state_locked();
    void fill_neutral_state(void *data, DWORD size) const;
    ff_stops stop_effects_locked();                     /* lock held */
    [[nodiscard]] ff_stops unacquire_locked();          /* di_lock and lock held */
    bool find_joy(tt_joy_info *out) const;              /* NO locks held */
    void joy_returned_locked(uint32_t joy);             /* di_lock and lock held */
    HRESULT WINAPI handle_input_lost();                 /* NO locks held */
};

bool Device::build_objects()
{
    for (int &k : kbd_index) k = -1;
    auto add = [&](const GUID &g, DWORD type, DWORD flags, WORD page, WORD usage, const char *name, int src, int native) -> bool {
        size_t nlen = name ? strlen(name) : 0;
        dobj o; o.guid = g; o.type = type; o.flags = flags; o.page = page; o.usage = usage; o.src = src; o.native_ofs = native;
        if (!tt::try_str_reserve(o.name, nlen) || !tt::try_vec_grow(objs, objs.size() + 1u)) return false;
        if (nlen) o.name.assign(name, nlen);
        objs.push_back(std::move(o));
        return true;
    };
    if (d.kind == KBD) {
        for (auto &k : dik_names) {
            /* Exclude non-PCENH Japanese / Brazilian / NEC PC-98 keys so PCENH reports 128 buttons */
            if (k.dik == 0x66 || k.dik == 0x70 || k.dik == 0x73 || k.dik == 0x79 ||
                k.dik == 0x7B || k.dik == 0x7D || k.dik == 0x7E || k.dik == 0x8D ||
                (k.dik >= 0x91 && k.dik <= 0x97) || k.dik == 0xB3)
                continue;
            kbd_index[k.dik] = (int)objs.size();
            if (!add(GUID_Key, DIDFT_PSHBUTTON | (k.dik << 8), 0, 0, 0, k.name, k.dik, k.dik)) return false;
            n_buttons++;
        }
    } else if (d.kind == MOUSE) {
        if (!add(GUID_XAxis, DIDFT_RELAXIS | (0 << 8), DIDOI_ASPECTPOSITION, 0, 0, "X-axis", 0, 0) ||
            !add(GUID_YAxis, DIDFT_RELAXIS | (1 << 8), DIDOI_ASPECTPOSITION, 0, 0, "Y-axis", 1, 4) ||
            !add(GUID_ZAxis, DIDFT_RELAXIS | (2 << 8), DIDOI_ASPECTPOSITION, 0, 0, "Wheel", 2, 8))
            return false;
        for (int i = 0; i < 5; i++) {
            char nb[24]; snprintf(nb, sizeof nb, "Button %d", i);
            if (!add(GUID_Button, DIDFT_PSHBUTTON | ((3 + i) << 8), 0, 0, 0, nb, 3 + i, 12 + i)) return false;
        }
        n_axes = 3; n_buttons = 5;
        relative = false;
    } else {
        const tt_joy_info &j = d.info;
        bool ff = d.ff;
        tt_pad_layout play;
        tt_pad_layout_of(&j, &play);
        if (play.xbox) {
            xbox_pad = true;
            lt_code = play.lt_code; rt_code = play.rt_code;
            lt_raw = j.abs[lt_code].min; rt_raw = j.abs[rt_code].min;
            static const struct { const GUID *guid; WORD usage; const char *name; int native; } xbox_axes[5] = {
                { &GUID_XAxis, 0x30, "X Axis", 0 }, { &GUID_YAxis, 0x31, "Y Axis", 4 },
                { &GUID_ZAxis, 0x32, "Z Axis", 8 }, { &GUID_RxAxis, 0x33, "X Rotation", 12 },
                { &GUID_RyAxis, 0x34, "Y Rotation", 16 },
            };
            for (int i = 0; i < 5; i++) {
                int code = play.ax[i];
                if (code == -1) continue;
                bool act = ff && (code == ABS_X || code == ABS_Y);
                if (!add(*xbox_axes[i].guid, DIDFT_ABSAXIS | (n_axes << 8) | (act ? (DWORD)DIDFT_FFACTUATOR : 0u),
                         DIDOI_ASPECTPOSITION | (act ? (DWORD)DIDOI_FFACTUATOR : 0u), 1, xbox_axes[i].usage,
                         xbox_axes[i].name, code, xbox_axes[i].native))
                    return false;
                if (code == TT_PAD_COMBINED_Z) { objs.back().raw_min = 0; objs.back().raw_max = 65535; }
                else { objs.back().raw_min = j.abs[code].min; objs.back().raw_max = j.abs[code].max; }
                n_axes++;
            }
        } else {
            int slider = 0;
            for (auto &a : joy_axes) {
                if (!j.abs[a.code].present) continue;
                int native = a.guid == &GUID_Slider ? 24 + 4 * (slider < 2 ? slider : 1) : 4 * (int)(&a - joy_axes);
                if (a.guid == &GUID_Slider) slider++;
                bool act = ff && (a.code == ABS_X || a.code == ABS_Y);
                if (!add(*a.guid, DIDFT_ABSAXIS | (n_axes << 8) | (act ? (DWORD)DIDFT_FFACTUATOR : 0u), DIDOI_ASPECTPOSITION | (act ? (DWORD)DIDOI_FFACTUATOR : 0u),
                         1, a.usage, a.name, a.code, native))
                    return false;
                objs.back().raw_min = j.abs[a.code].min; objs.back().raw_max = j.abs[a.code].max;
                n_axes++;
            }
        }
        for (int h = 0; h < 4; h++) {
            if (play.xbox && h == 2 && play.lt_code == ABS_HAT2Y) continue;
            if (!j.abs[ABS_HAT0X + 2 * h].present && !j.abs[ABS_HAT0Y + 2 * h].present) continue;
            if (!add(GUID_POV, DIDFT_POV | (n_povs << 8), 0, 1, 0x39, "Hat Switch", h, 32 + 4 * n_povs)) return false;
            n_povs++;
        }
        bool dpad = tt_joy_bit(j.keys, BTN_DPAD_UP) && tt_joy_bit(j.keys, BTN_DPAD_DOWN);
        if (dpad && !j.abs[ABS_HAT0X].present && n_povs < 4) {
            if (!add(GUID_POV, DIDFT_POV | (n_povs << 8), 0, 1, 0x39, "Hat Switch", DPAD_POV, 32 + 4 * n_povs)) return false;
            n_povs++;
        }
        if (play.xbox) {
            for (int i = 0; i < play.nbuttons && n_buttons < 128; i++) {
                char nb[24]; snprintf(nb, sizeof nb, "Button %d", n_buttons);
                if (!add(GUID_Button, DIDFT_PSHBUTTON | (n_buttons << 8) | (ff ? (DWORD)DIDFT_FFEFFECTTRIGGER : 0u), ff ? (DWORD)DIDOI_FFEFFECTTRIGGER : 0u,
                         9, (WORD)(n_buttons + 1), nb, play.buttons[i], 48 + n_buttons))
                    return false;
                n_buttons++;
            }
        } else {
            /* buttons: joystick/gamepad range first, then misc and trigger-happy buttons */
            int codes[128];
            int ncodes = 0;
            auto push_code = [&](int k) { if (ncodes < 128) codes[ncodes++] = k; };
            for (int k = BTN_JOYSTICK; k < BTN_DIGI; k++) if (tt_joy_bit(j.keys, k)) push_code(k);
            for (int k = BTN_MISC; k < BTN_MOUSE; k++) if (tt_joy_bit(j.keys, k)) push_code(k);
            for (int k = BTN_TRIGGER_HAPPY; k < KEY_CNT; k++) if (tt_joy_bit(j.keys, k)) push_code(k);
            if (!dpad || j.abs[ABS_HAT0X].present)
                for (int k = BTN_DPAD_UP; k <= BTN_DPAD_RIGHT; k++) if (tt_joy_bit(j.keys, k)) push_code(k);
            for (int ci = 0; ci < ncodes && n_buttons < 128; ci++) {
                char nb[24]; snprintf(nb, sizeof nb, "Button %d", n_buttons);
                if (!add(GUID_Button, DIDFT_PSHBUTTON | (n_buttons << 8) | (ff ? (DWORD)DIDFT_FFEFFECTTRIGGER : 0u), ff ? (DWORD)DIDOI_FFEFFECTTRIGGER : 0u,
                         9, (WORD)(n_buttons + 1), nb, codes[ci], 48 + n_buttons))
                    return false;
                n_buttons++;
            }
        }
    }
    return true;
}
int Device::find_obj(DWORD how, DWORD id) const
{
    for (size_t i = 0; i < objs.size(); i++) {
        const dobj &o = objs[i];
        if (how == DIPH_BYOFFSET && have_format && o.ofs >= 0 && (DWORD)o.ofs == id) return (int)i;
        if (how == DIPH_BYID && (o.type & 0x00FFFFFF) == (id & 0x00FFFFFF)) return (int)i;
        if (how == DIPH_BYUSAGE && (((DWORD)o.page << 16) | o.usage) == id) return (int)i;
    }
    return -1;
}
LONG Device::scale_axis(const dobj &o, int raw) const
{
    if (raw_cal || o.raw_max <= o.raw_min) return raw;
    double half = ((double)o.raw_max - o.raw_min) / 2.0, center = o.raw_min + half;
    double x = (raw - center) / half;
    double dz = o.dead / 10000.0, st = o.sat / 10000.0, ax = fabs(x);
    if (ax <= dz) x = 0;
    else if (ax >= st) x = x < 0 ? -1 : 1;
    else x = (x < 0 ? -1 : 1) * (ax - dz) / (st - dz);
    double v = o.lmin + (x + 1) / 2 * ((double)o.lmax - o.lmin);
    return (LONG)llround(v);
}
DWORD Device::pov_value(int i) const
{
    int x = hat[i][0], y = hat[i][1];
    if (!x && !y) return 0xFFFFFFFF;
    static const DWORD tab[3][3] = { { 31500, 0, 4500 }, { 27000, 0xFFFFFFFF, 9000 }, { 22500, 18000, 13500 } };   /* [y+1][x+1] */
    return tab[y + 1][x + 1];
}
void Device::signal_locked()
{
    if (!notify) return;
    tt_event_set(notify);
}
void Device::queue_put(const dobj &o, DWORD value)
{
    if (queue.size() >= buffer_size) { queue.pop_front(); __atomic_store_n(&overflow, true, __ATOMIC_RELEASE); }
    if (!tt::try_deque_push_ok(queue)) { __atomic_store_n(&overflow, true, __ATOMIC_RELEASE); return; }
    queue.push_back({ (DWORD)o.ofs, value, now_ms(), __atomic_fetch_add(&g_seq, 1, __ATOMIC_RELAXED), o.appdata });
    __atomic_store_n(&queue_len, (uint32_t)queue.size(), __ATOMIC_RELEASE);
}
void Device::publish_snap_locked()
{
    uint32_t q = __atomic_load_n(&snap_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&snap_seq, q + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    bool can_snap = is_acquired && !lost && data_size > 0 && data_size <= SNAP_MAX;
    uint32_t nrel = 0;
    bool rel_ok = true;
    if (can_snap && relative) {
        uint32_t cnt = 0;
        for (const dobj &o : objs)
            if ((o.type & DIDFT_AXIS) && o.ofs >= 0 && (size_t)o.ofs + 4 <= data_size) cnt++;
        if (cnt <= MAX_REL_AXES) {
            for (dobj &o : objs) {
                if ((o.type & DIDFT_AXIS) && o.ofs >= 0 && (size_t)o.ofs + 4 <= data_size) {
                    int8_t prev = o.rel_slot;
                    o.rel_slot = (int8_t)nrel;
                    __atomic_store_n(&rel_axes[nrel].ofs, (DWORD)o.ofs, __ATOMIC_RELAXED);
                    if (prev < 0) {
                        int32_t init = 0;
                        memcpy(&init, &state[(size_t)o.ofs], 4);
                        __atomic_store_n(&rel_axes[nrel].delta, init, __ATOMIC_RELAXED);
                        uint32_t z = 0;
                        memcpy(&state[(size_t)o.ofs], &z, 4);
                    }
                    nrel++;
                } else {
                    o.rel_slot = -1;
                }
            }
        } else {
            rel_ok = false;
            for (dobj &o : objs) o.rel_slot = -1;
        }
    } else {
        for (dobj &o : objs) o.rel_slot = -1;
    }
    bool ok = can_snap && rel_ok;
    __atomic_store_n(&snap_valid, ok, __ATOMIC_RELAXED);
    __atomic_store_n(&snap_size, ok ? data_size : 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&rel_axis_count, ok ? nrel : 0u, __ATOMIC_RELAXED);
    if (ok) {
        memcpy(snap_data, state.get(), data_size);
        for (uint32_t i = 0; i < nrel; i++) {
            uint32_t z = 0;
            memcpy(snap_data + rel_axes[i].ofs, &z, 4);
        }
        for (size_t i = 0; i < unmatched_pov_count; i++) {
            DWORD ofs = unmatched_povs[i];
            if ((size_t)ofs + 4 <= data_size) { uint32_t c = 0xFFFFFFFFu; memcpy(snap_data + ofs, &c, 4); }
        }
    }
    __atomic_store_n(&snap_seq, q + 2, __ATOMIC_RELEASE);
}
/* the overlay closed: queue the current value of the axes and POVs that moved while it held their events back, so a
 * buffered reader does not keep a stick or hat off-centre (lock held) */
__attribute__((noinline, cold)) void Device::overlay_closed_locked()
{
    bool any = false;
    for (dobj &o : objs) {
        if (!o.ov_moved) continue;
        o.ov_moved = false;
        if (o.ofs < 0 || !buffer_size) continue;
        queue_put(o, *(DWORD *)&state[(size_t)o.ofs]);
        any = true;
    }
    if (any) signal_locked();
}
/* Steam overlay open (tt_steam_overlay_gen odd)? The first call after it closed catches the buffer up (lock held).
 * Closed and caught up: one relaxed load and a compare. */
inline bool Device::overlay_open()
{
    uint32_t g = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
    if (__builtin_expect(g == overlay_seen, 1)) return false;
    if (g & 1) return true;
    __atomic_store_n(&overlay_seen, g, __ATOMIC_RELEASE);
    overlay_closed_locked();
    return false;
}
/* an object changed: update the formatted state and the buffer; lock held */
void Device::put(int obj, DWORD value, bool rel_delta)
{
    dobj &o = objs[(size_t)obj];
    if (o.ofs < 0) return;
    bool overlay = overlay_open();
    bool button = !(o.type & (DIDFT_AXIS | DIDFT_POV));
    /* Steam overlay: presses go to the overlay; releases of keys/buttons the game saw down still reach it (no stuck keys) */
    if (overlay && button && ((value & 0x80) || !state[(size_t)o.ofs])) return;
    DWORD stored = value;
    bool changed = true;
    bool need_snap = true;
    if (o.type & DIDFT_AXIS) {
        if (relative && o.rel_slot >= 0) {
            if (rel_delta) {
                if (!overlay) __atomic_fetch_add(&rel_axes[(size_t)o.rel_slot].delta, (int32_t)value, __ATOMIC_ACQ_REL);
            } else {
                LONG *slot = (LONG *)&state[(size_t)o.ofs];
                changed = *slot != (LONG)value;
                *slot = (LONG)value;
                __atomic_store_n(&rel_axes[(size_t)o.rel_slot].delta, (int32_t)value, __ATOMIC_RELEASE);
            }
            need_snap = false;
        } else {
            LONG *slot = (LONG *)&state[(size_t)o.ofs];
            if (rel_delta) { if (!overlay) { *slot += (LONG)value; if (!relative) stored = (DWORD)*slot; } }
            else { changed = *slot != (LONG)value; *slot = (LONG)value; }
            if (relative) need_snap = false;
        }
    } else if (o.type & DIDFT_POV) {
        DWORD *slot = (DWORD *)&state[(size_t)o.ofs];
        changed = *slot != value;
        *slot = value;
    } else {
        changed = state[(size_t)o.ofs] != (BYTE)value;
        state[(size_t)o.ofs] = (BYTE)value;
    }
    if (need_snap) publish_snap_locked();
    if (d.kind == JOY && !changed) return;
    if (overlay && !button) { if (!rel_delta) o.ov_moved = true; return; }   /* queued when the overlay closes */
    if (buffer_size) queue_put(o, stored);
    signal_locked();
}
/* neutral device state reported while the Steam overlay is active: zeroed keys/buttons/mouse, centred joystick axes and POVs */
void Device::fill_neutral_state(void *data, DWORD size) const
{
    memset(data, 0, size);
    BYTE *b = (BYTE *)data;
    if (d.kind == JOY) {
        for (const dobj &o : objs) {
            if (o.ofs < 0) continue;
            if (o.type & DIDFT_POV) {
                if ((size_t)o.ofs + 4 <= size) { uint32_t c = 0xFFFFFFFFu; memcpy(b + o.ofs, &c, 4); }
            } else if ((o.type & DIDFT_AXIS) && !relative) {
                LONG mid = raw_cal ? (LONG)(((int64_t)o.raw_min + o.raw_max) / 2)
                                   : (LONG)llround(o.lmin + 0.5 * ((double)o.lmax - o.lmin));
                if ((size_t)o.ofs + 4 <= size) memcpy(b + o.ofs, &mid, 4);
            }
        }
    }
    for (size_t i = 0; i < unmatched_pov_count; i++) {
        DWORD ofs = unmatched_povs[i];
        if ((size_t)ofs + 4 <= size) { uint32_t c = 0xFFFFFFFFu; memcpy(b + ofs, &c, 4); }
    }
}
/* state when acquiring: neutral POVs, currently held mouse buttons, and keys held at wl_keyboard.enter
 * (di_lock and lock held; normal key events reset on Unacquire/Acquire to match Windows 11, while
 * Wayland wl_keyboard.enter held keys have no subsequent wl_keyboard.key press after Acquire) */
void Device::sync_state_locked()
{
    if (state_size) memset(state.get(), 0, state_size);
    for (uint32_t i = 0; i < MAX_REL_AXES; i++) __atomic_store_n(&rel_axes[i].delta, 0, __ATOMIC_RELAXED);
    for (size_t i = 0; i < objs.size(); i++) {
        dobj &o = objs[i];
        if (o.ofs < 0) continue;
        if (o.type & DIDFT_POV) *(DWORD *)&state[(size_t)o.ofs] = 0xFFFFFFFF;
        else if (d.kind == KBD) state[(size_t)o.ofs] = __atomic_load_n(&g_enter_keys[o.src & 0xFF], __ATOMIC_ACQUIRE);
        else if (d.kind == MOUSE && i >= 3 && i < 8) state[(size_t)o.ofs] = __atomic_load_n(&g_buttons[i - 3], __ATOMIC_ACQUIRE);
    }
}
ff_stops Device::stop_effects_locked()
{
    ff_stops s;
    s.joy = d.joy_id;
    for (Effect *e : effects) {
        if (e->ff_id >= 0 && tt::try_vec_grow(s.ids, s.ids.size() + 1u)) s.ids.push_back(e->ff_id);
        e->playing = false;
        e->has_pause = false;
        e->paused_at = 0;
    }
    return s;
}
/* the controller of this object: its connection, or the same controller plugged in again (a connection's number is never
 * used twice). Recognised by what it is and where it is, so two equal ones never change places. */
bool Device::find_joy(tt_joy_info *out) const
{
    uint32_t cur = __atomic_load_n(&d.joy_id, __ATOMIC_RELAXED);
    uint64_t gen = tt_joy_hotplug_gen();
    if (__builtin_expect(gen && __atomic_load_n(&find_miss_gen, __ATOMIC_ACQUIRE) == gen &&
                         __atomic_load_n(&find_miss_id, __ATOMIC_RELAXED) == cur, 0))
        return false;
    if (tt_joy_info_of(cur, out)) return true;
    tt_joy_list_buf js;
    if (js.oom) return false;
    int n = js.n;
    std::string jp;
    auto record_miss = [&] {
        __atomic_store_n(&find_miss_id, cur, __ATOMIC_RELAXED);
        __atomic_store_n(&find_miss_gen, gen, __ATOMIC_RELEASE);
    };
    if (!place.empty()) {
        int before = 0;
        for (int i = 0; i < n; i++)
            if (joy_product(js[i]) == d.product.d1 && joy_place(js[i], jp) && jp == place && before++ == nth) { *out = js[i]; return true; }
        record_miss();
        return false;
    }
    /* virtual pad without uniq (uinput/Steam Input): take the sole matching virtual pad connected after ours went */
    if (n <= 0) { record_miss(); return false; }
    std::unique_ptr<uint8_t[]> cand(new (std::nothrow) uint8_t[(size_t)n]());
    if (!cand) return false;
    for (int i = 0; i < n; i++)
        cand[(size_t)i] = (uint8_t)(joy_product(js[i]) == d.product.d1 && joy_place(js[i], jp) && jp.empty());
    int best = -1, matches = 0;
    {
        tt::SysvScopedLock dl(di_lock);
        uint64_t gone = find_joy_stamp_locked(joy_gone_log, cur);
        if (gone) {
            for (int i = 0; i < n; i++) {
                if (!cand[(size_t)i]) continue;
                if (find_joy_stamp_locked(joy_added_log, js[i].id) > gone) { best = i; matches++; }
            }
        }
    }
    if (matches == 1) { *out = js[best]; return true; }
    record_miss();
    return false;
}
/* plugged in again: it knows nothing of the effects that were downloaded before */
void Device::joy_returned_locked(uint32_t joy)
{
    __atomic_store_n(&d.joy_id, joy, __ATOMIC_RELAXED);
    __atomic_store_n(&find_miss_gen, 0, __ATOMIC_RELEASE);
    for (Effect *e : effects) { e->ff_id = -1; e->playing = false; e->has_pause = false; e->paused_at = 0; }
    paused = false; actuators = true;
}
/* the effects stop with it: only who has the device exclusively may play them */
ff_stops Device::unacquire_locked()
{
    if (!is_acquired) return {};
    ff_stops stops = stop_effects_locked();
    __atomic_store_n(&is_acquired, false, __ATOMIC_RELEASE);
    if (version >= 0x800 && !queue.empty()) __atomic_store_n(&overflow, true, __ATOMIC_RELEASE);
    if (state_size) memset(state.get(), 0, state_size);
    for (uint32_t i = 0; i < MAX_REL_AXES; i++) __atomic_store_n(&rel_axes[i].delta, 0, __ATOMIC_RELAXED);
    publish_snap_locked();
    for (size_t i = 0; i < acquired.size(); i++) if (acquired[i] == this) {
        acquired[i] = acquired.back();
        acquired.pop_back();
        if (d.kind == KBD) __atomic_sub_fetch(&g_di_kbd_count, 1, __ATOMIC_RELEASE);
        else if (d.kind == MOUSE) __atomic_sub_fetch(&g_di_mouse_count, 1, __ATOMIC_RELEASE);
        else if (d.kind == JOY) __atomic_sub_fetch(&g_di_joy_count, 1, __ATOMIC_RELEASE);
        break;
    }
    return stops;
}
void update_raw_input_for(dev_kind kind, bool allow_create)
{
    if (kind != KBD && kind != MOUSE) return;
    HWND checked = nullptr;
    for (;;) {
        tt::SysvScopedLock dl(di_lock);
        bool any = false, excl_fg = false;
        for (Device *d : acquired) {
            if (d->d.kind != kind || d->version < 0x800) continue;
            any = true;
            if ((__atomic_load_n(&d->coop, __ATOMIC_ACQUIRE) & (DISCL_EXCLUSIVE | DISCL_FOREGROUND)) == (DISCL_EXCLUSIVE | DISCL_FOREGROUND)) excl_fg = true;
        }
        HWND tgt = nullptr;
        DWORD flags = RIDEV_REMOVE;
        if (any) {
            tgt = __atomic_load_n(&g_di_emwin, __ATOMIC_ACQUIRE);
            if (allow_create && (!tgt || tgt != checked)) {
                dl.unlock();
                checked = ensure_di_emwin();
                if (!checked) return;
                continue;
            }
            if (!tgt) return;
            if (excl_fg) flags = kind == MOUSE ? (RIDEV_CAPTUREMOUSE | RIDEV_NOLEGACY) : (RIDEV_NOHOTKEYS | RIDEV_NOLEGACY);
            else flags = RIDEV_INPUTSINK;
        }
        tt_user_dinput_raw_input((USHORT)(kind == MOUSE ? 2 : 6), flags, tgt);
        return;
    }
}
pthread_mutex_t excl_mouse_lock = PTHREAD_MUTEX_INITIALIZER;
bool has_excl_mouse_locked()
{
    for (Device *o : acquired)
        if (o->d.kind == MOUSE && (__atomic_load_n(&o->coop, __ATOMIC_ACQUIRE) & (DISCL_EXCLUSIVE | DISCL_FOREGROUND)) == (DISCL_EXCLUSIVE | DISCL_FOREGROUND))
            return true;
    return false;
}
void sync_excl_mouse(HWND lost_hwnd = nullptr)
{
    tt::SysvScopedLock el(excl_mouse_lock);
    bool want;
    {
        tt::SysvScopedLock dl(di_lock);
        want = has_excl_mouse_locked();
    }
    if (lost_hwnd) {
        if (!want) tt_user_dinput_exclusive_mouse_lost(lost_hwnd);
    } else {
        tt_user_dinput_exclusive_mouse(want);
    }
}
HRESULT WINAPI Device::handle_input_lost()
{
    bool drop_excl_mouse = false, update_raw = false;
    ff_stops stops;
    HRESULT hr = DI_OK;
    {
        tt::SysvScopedLock dl(di_lock);
        tt::SysvScopedLock l(lock);
        if (lost) {                                           /* unplugged, or tt_dinput_foreground_lost: reported once, then not acquired */
            __atomic_store_n(&lost, false, __ATOMIC_RELEASE);
            update_raw = is_acquired && version >= 0x800;
            stops = unacquire_locked();
            hr = DIERR_INPUTLOST;
        } else if (!is_acquired) {
            hr = DIERR_NOTACQUIRED;
        } else if (!foreground_ok()) {
            drop_excl_mouse = d.kind == MOUSE && (coop & DISCL_EXCLUSIVE);
            update_raw = version >= 0x800;
            stops = unacquire_locked();
            hr = DIERR_INPUTLOST;
        }
    }
    if (drop_excl_mouse) sync_excl_mouse();
    stops.run();
    if (update_raw) update_raw_input_for(d.kind);
    return hr;
}

/* joystick events from the input thread (joystick lock held; takes di_lock) */
/* test hook (TITANIA_TEST_HOOKS=1, dinput.exe gap): a joystick Acquire between its controller read and di_lock sets
 * *gap to 1 and waits (at most 10 s) until the test sets 2, so the test can unplug the pad in that window.
 * The same between its read of the positions and their use, if *gap is 10: 11, 12 (test_pads_feel_1440.exe acquire) */
volatile LONG *test_gap;
void test_acquire_gap(LONG at)
{
    volatile LONG *g = __atomic_load_n(&test_gap, __ATOMIC_ACQUIRE);
    if (!g || __atomic_load_n(g, __ATOMIC_ACQUIRE) != at) return;
    __atomic_store_n(g, at + 1, __ATOMIC_RELEASE);
    for (int t = 0; t < 10000 && __atomic_load_n(g, __ATOMIC_ACQUIRE) != at + 2; t++) usleep(1000);
}
void on_joy_events(void *, const tt_joy_event *evs, size_t nevs)
{
    if (!nevs) return;
    bool has_hotplug = false;
    for (size_t k = 0; k < nevs; k++) {
        if (evs[k].type == TT_JOY_ADDED || evs[k].type < 0) { has_hotplug = true; break; }
    }
    if (!has_hotplug && !__atomic_load_n(&g_di_joy_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock dl(di_lock);
    bool has_input = false;
    for (size_t k = 0; k < nevs; k++) {
        const tt_joy_event &e = evs[k];
        if (e.type == TT_JOY_ADDED) record_joy_stamp_locked(joy_added_log, e.id);
        else if (e.type < 0) { record_joy_stamp_locked(joy_gone_log, e.id); has_input = true; }
        else if (e.type == EV_ABS || e.type == EV_KEY) has_input = true;
    }
    if (has_input) {
        for (Device *dv : acquired) {
            if (dv->d.kind != JOY) continue;
            bool match = false;
            for (size_t k = 0; k < nevs; k++)
                if (evs[k].id == dv->d.joy_id && (evs[k].type < 0 || evs[k].type == EV_ABS || evs[k].type == EV_KEY)) { match = true; break; }
            if (!match) continue;
            tt::SysvScopedLock l(dv->lock);
            for (size_t k = 0; k < nevs; k++) {
                const tt_joy_event &e = evs[k];
                if (e.id != dv->d.joy_id) continue;
                int type = e.type, code = e.code, value = e.value;
                if (type < 0) {
                    __atomic_store_n(&dv->lost, true, __ATOMIC_RELEASE);
                    dv->publish_snap_locked();
                    break;
                }
                if (__atomic_load_n(&dv->lost, __ATOMIC_ACQUIRE)) break;
                if (type != EV_ABS && type != EV_KEY) continue;
                dv->joy_events++;
                if (type == EV_ABS && dv->xbox_pad && (code == dv->lt_code || code == dv->rt_code)) {
                    if (code == dv->lt_code) dv->lt_raw = value; else dv->rt_raw = value;
                    int z = tt_pad_combined_z(dv->d.info, dv->lt_code, dv->rt_code, dv->lt_raw, dv->rt_raw);
                    for (size_t i = 0; i < dv->objs.size(); i++)
                        if ((dv->objs[i].type & DIDFT_AXIS) && dv->objs[i].src == TT_PAD_COMBINED_Z)
                            dv->put((int)i, (DWORD)dv->scale_axis(dv->objs[i], z), false);
                }
                /* one of a window in the background too, as long as it is acquired (tt_dinput_foreground_lost): the state stays true */
                for (size_t i = 0; i < dv->objs.size(); i++) {
                    dobj &o = dv->objs[i];
                    if (type == EV_ABS && (o.type & DIDFT_AXIS) && o.src == code) dv->put((int)i, (DWORD)dv->scale_axis(o, value), false);
                    else if (type == EV_ABS && (o.type & DIDFT_POV) && o.src < 4 && (code == ABS_HAT0X + 2 * o.src || code == ABS_HAT0Y + 2 * o.src)) {
                        int v = value < 0 ? -1 : value > 0;
                        if (code == ABS_HAT0X + 2 * o.src) dv->hat[o.src][0] = v; else dv->hat[o.src][1] = v;
                        dv->put((int)i, dv->pov_value(o.src), false);
                    } else if (type == EV_KEY && (o.type & DIDFT_POV) && o.src == DPAD_POV && code >= BTN_DPAD_UP && code <= BTN_DPAD_RIGHT) {
                        constexpr int pi = 4;
                        if (code == BTN_DPAD_UP) dv->hat[pi][1] = value ? -1 : (dv->hat[pi][1] == -1 ? 0 : dv->hat[pi][1]);
                        if (code == BTN_DPAD_DOWN) dv->hat[pi][1] = value ? 1 : (dv->hat[pi][1] == 1 ? 0 : dv->hat[pi][1]);
                        if (code == BTN_DPAD_LEFT) dv->hat[pi][0] = value ? -1 : (dv->hat[pi][0] == -1 ? 0 : dv->hat[pi][0]);
                        if (code == BTN_DPAD_RIGHT) dv->hat[pi][0] = value ? 1 : (dv->hat[pi][0] == 1 ? 0 : dv->hat[pi][0]);
                        dv->put((int)i, dv->pov_value(pi), false);
                    } else if (type == EV_KEY && (o.type & DIDFT_BUTTON) && o.src == code) dv->put((int)i, value ? 0x80 : 0, false);
                }
            }
        }
    }
}
void ensure_joy_listener()
{
    if (__atomic_exchange_n(&joy_listening, true, __ATOMIC_ACQ_REL)) return;
    tt_joy_listen_batch(on_joy_events, nullptr);
}
} // namespace

/* ---- hooks called by user32.cpp's input path (Wayland thread) ---- */
void tt_dinput_keyboard_ex(unsigned raw_dik, unsigned vk_dik, bool down)
{
    if (raw_dik >= 256) return;
    BYTE val = down ? 0x80 : 0;
    if (raw_dik > 0) {
        __atomic_store_n(&g_keys[raw_dik], val, __ATOMIC_RELEASE);
        __atomic_store_n(&g_enter_keys[raw_dik], (BYTE)0, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&g_keys[0], val, __ATOMIC_RELEASE);
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&g_di_kbd_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock dl(di_lock);
    if (raw_dik > 0) {
        for (Device *dv : acquired) {
            if (dv->d.kind != KBD || dv->kbd_index[raw_dik] < 0) continue;
            tt::SysvScopedLock l(dv->lock);
            int obj = dv->kbd_index[raw_dik];
            if (dv->takes(dv->objs[(size_t)obj].ofs, down)) dv->put(obj, val, false);
        }
    } else {
        /* Scancode 0 (e.g. keybd_event(vk, 0, ...)): DI<8 falls back to VK's DIK; DI8 ignores VK,
         * updates scancode 0 in immediate state if formatted, buffers nothing, and still signals notify. */
        for (Device *dv : acquired) {
            if (dv->d.kind != KBD) continue;
            tt::SysvScopedLock l(dv->lock);
            if (dv->version < 0x800) {
                int obj = vk_dik > 0 && vk_dik < 256 ? dv->kbd_index[vk_dik] : -1;
                if (obj >= 0 && dv->takes(dv->objs[(size_t)obj].ofs, down)) dv->put(obj, val, false);
            } else if (dv->takes(dv->kbd0_ofs, down)) {
                if (dv->kbd0_ofs >= 0 && (size_t)dv->kbd0_ofs < dv->state_size) {
                    dv->state[(size_t)dv->kbd0_ofs] = val;
                    dv->publish_snap_locked();
                }
                dv->signal_locked();
            }
        }
    }
}
void tt_dinput_keyboard(unsigned dik, bool down) { tt_dinput_keyboard_ex(dik, dik, down); }
/* a key already held when our window got the keyboard (wl_keyboard.enter): an acquired device that has it up gets the
 * press, buffered too, as a background device sees every key on Windows (bug: only the state changed, so after the
 * buffered release of the focus loss GetDeviceData readers took a key held throughout for up until pressed again).
 * Not behind foreground_ok: the focus event that activates the window may still wait for a low-level hook. */
void tt_dinput_sync_key(unsigned dik, bool down)
{
    if (dik >= 256) return;
    BYTE val = down ? 0x80 : 0;
    __atomic_store_n(&g_keys[dik], val, __ATOMIC_RELEASE);
    __atomic_store_n(&g_enter_keys[dik], val, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&g_di_kbd_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock dl(di_lock);
    for (Device *dv : acquired) {
        if (dv->d.kind != KBD || dv->kbd_index[dik] < 0) continue;
        tt::SysvScopedLock l(dv->lock);
        int obj = dv->kbd_index[dik], ofs = dv->objs[(size_t)obj].ofs;
        if (ofs >= 0 && dv->state[(size_t)ofs] != val) dv->put(obj, val, false);
    }
}
/* the keyboard focus (keys) or the pointer (buttons) went to another program: their releases go there, so what is
 * held is released here, buffered too (bug: a DISCL_BACKGROUND device kept a key held across Alt+Tab down) */
static void release_held(bool keys)
{
    tt::SysvScopedLock dl(di_lock);
    if (keys) {
        for (size_t k = 0; k < sizeof g_enter_keys; k++) __atomic_store_n(&g_enter_keys[k], (BYTE)0, __ATOMIC_RELEASE);
    }
    BYTE *held = keys ? g_keys : g_buttons;
    size_t n = keys ? sizeof g_keys : sizeof g_buttons;
    for (size_t k = 0; k < n; k++) {
        if (!__atomic_load_n(&held[k], __ATOMIC_ACQUIRE)) continue;
        __atomic_store_n(&held[k], (BYTE)0, __ATOMIC_RELEASE);
        for (Device *dv : acquired) {
            if (dv->d.kind != (keys ? KBD : MOUSE)) continue;
            int obj = keys ? dv->kbd_index[k] : (k < 5 ? 3 + (int)k : -1);
            if (obj < 0) continue;
            tt::SysvScopedLock l(dv->lock);
            int ofs = dv->objs[(size_t)obj].ofs;
            if (ofs >= 0 && dv->state[(size_t)ofs]) dv->put(obj, 0, false);
        }
    }
}
/* "If foreground access is granted, the device is automatically unacquired when the associated window moves to the background"
 * (learn.microsoft.com, IDirectInputDevice8::SetCooperativeLevel). At once, not at the program's next call, which may not
 * come before it is in the foreground again: the wheel pulled until then, and what was released meanwhile stayed pressed.
 * Called without locks after every change of the active window, before the program is told of it (one that acquires in
 * WM_ACTIVATE finds the device lost); the device's own window can be the active one (the focus left another window).
 * A window whose thread does not know yet keeps its devices until it does: if it gets the foreground back before (a splash
 * screen of another thread is gone), it gets no WM_ACTIVATE to acquire them in */
void tt_dinput_foreground_lost(void)
{
    std::vector<ff_stops> stops;
    HWND excl_mouse = nullptr;
    bool lost_mouse = false, lost_kbd = false;
    {
        tt::SysvScopedLock dl(di_lock);
        (void)tt::try_vec_grow(stops, acquired.size());
        for (size_t i = acquired.size(); i-- > 0; ) {
            Device *dv = acquired[i];
            tt::SysvScopedLock l(dv->lock);
            if (!dv->foreground_ok() && !tt_user_deactivation_waits(dv->hwnd)) {
                if (dv->d.kind == MOUSE && (dv->coop & DISCL_EXCLUSIVE)) excl_mouse = dv->hwnd;
                if (dv->version >= 0x800) {
                    if (dv->d.kind == MOUSE) lost_mouse = true;
                    else if (dv->d.kind == KBD) lost_kbd = true;
                }
                ff_stops st = dv->unacquire_locked();
                if (!st.ids.empty() && tt::try_vec_grow(stops, stops.size() + 1u))
                    stops.push_back(std::move(st));
                __atomic_store_n(&dv->lost, true, __ATOMIC_RELEASE);
            }
        }
    }
    if (excl_mouse) sync_excl_mouse(excl_mouse);
    for (const ff_stops &s : stops) s.run();
    if (lost_mouse) update_raw_input_for(MOUSE, false);
    if (lost_kbd) update_raw_input_for(KBD, false);
}
void tt_dinput_focus_lost(void) { release_held(true); release_held(false); }
void tt_dinput_mouse_buttons_lost(void) { release_held(false); }
void tt_dinput_mouse_move(double dx, double dy)
{
    if (!__atomic_load_n(&g_di_mouse_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock dl(di_lock);
    g_frac_x += dx; g_frac_y += dy;
    LONG ix = (LONG)g_frac_x, iy = (LONG)g_frac_y;
    g_frac_x -= ix; g_frac_y -= iy;
    if (ix || iy)
        for (Device *dv : acquired) {
            if (dv->d.kind != MOUSE) continue;
            tt::SysvScopedLock l(dv->lock);
            if (dv->foreground_ok()) {
                if (ix) dv->put(0, (DWORD)ix, true);
                if (iy) dv->put(1, (DWORD)iy, true);
            }
        }
}
void tt_dinput_mouse_button(int b, bool down)
{
    if (b < 0 || b >= 5) return;
    BYTE val = down ? 0x80 : 0;
    __atomic_store_n(&g_buttons[b], val, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&g_di_mouse_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock dl(di_lock);
    for (Device *dv : acquired) {
        if (dv->d.kind != MOUSE) continue;
        tt::SysvScopedLock l(dv->lock);
        if (dv->takes(dv->objs[(size_t)(3 + b)].ofs, down)) dv->put(3 + b, val, false);
    }
}
void tt_dinput_mouse_wheel(int delta)
{
    if (!__atomic_load_n(&g_di_mouse_count, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock dl(di_lock);
    for (Device *dv : acquired) {
        if (dv->d.kind != MOUSE) continue;
        tt::SysvScopedLock l(dv->lock);
        if (dv->foreground_ok()) dv->put(2, (DWORD)delta, true);
    }
}

/* ------------------------------------------------------------------ device interface (A and W) */
namespace {
template <class T, class Make, class Free>
T *lazy_slot(T **slot, Make make, Free del)
{
    T *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (p) return p;
    T *n = make();
    T *exp = nullptr;
    if (__atomic_compare_exchange_n(slot, &exp, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return n;
    del(n);
    return exp;
}

WINAPI TT_NOSP bool valid_hwnd(HWND h)
{
    auto fn = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
    return fn && fn(h);
}

template <class C> class DeviceT final : public IDirectInputDevice8T<C> {
    Device *v_;
public:
    explicit DeviceT(Device *v) : v_(v) {}
    Device *impl() const { return v_; }
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_other_face_cold(Device *v, bool is_w, void **out)
    {
        void *res = is_w
            ? (void *)lazy_slot(&v->w, [&]() { return new (std::nothrow) DeviceT<WCHAR>(v); }, [](DeviceT<WCHAR> *p) { delete p; })
            : (void *)lazy_slot(&v->a, [&]() { return new (std::nothrow) DeviceT<char>(v); }, [](DeviceT<char> *p) { delete p; });
        if (!res) return E_OUTOFMEMORY;
        v->addref();
        if (!tt_poke(out, res)) { ((tt::IUnknown *)res)->Release(); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID riid;
        if (!piid || !tt_peek_copy(&riid, piid, sizeof riid)) return E_POINTER_;
        bool wide = sizeof(C) == 2;
        if (riid == IID_IUnknown) {
            void *u = v_->unk;
            if (!u) u = __atomic_load_n(&v_->w, __ATOMIC_ACQUIRE);
            if (!u) u = __atomic_load_n(&v_->a, __ATOMIC_ACQUIRE);
            ((tt::IUnknown *)u)->AddRef();
            if (!tt_poke(out, u)) { ((tt::IUnknown *)u)->Release(); return E_POINTER_; }
            return S_OK;
        }
        bool is_w = riid == IID_IDirectInputDeviceW || riid == IID_IDirectInputDevice2W || riid == IID_IDirectInputDevice7W || riid == IID_IDirectInputDevice8W;
        bool is_a = riid == IID_IDirectInputDeviceA || riid == IID_IDirectInputDevice2A || riid == IID_IDirectInputDevice7A || riid == IID_IDirectInputDevice8A;
        bool is8 = riid == IID_IDirectInputDevice8W || riid == IID_IDirectInputDevice8A;
        if ((is8 && v_->version < 0x800) || (!is8 && (is_w || is_a) && v_->version >= 0x800)) return E_NOINTERFACE;
        if (is_w || is_a) {
            if (is_w == wide) {
                AddRef();
                if (!tt_poke(out, (void *)this)) { Release(); return E_POINTER_; }
                return S_OK;
            }
            return qi_other_face_cold(v_, is_w, out);
        }
        return E_NOINTERFACE;
    }
    static WINAPI __attribute__((noinline, cold)) void release_zero(Device *v) { v->refs = 1; v->release(); }
    ULONG WINAPI AddRef() override { v_->addref(); return (ULONG)v_->refs; }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&v_->refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_zero(v_);
        return (ULONG)r;
    }

    HRESULT WINAPI GetCapabilities(DIDEVCAPS_ *c) override
    {
        if (!c || !tt_mem_readable(c, sizeof(DWORD))) return E_POINTER_;
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, &c->dwSize, sizeof sz)) return E_POINTER_;
        if (sz != sizeof(DIDEVCAPS_) && sz != DEVCAPS_DX3) return DIERR_INVALIDPARAM;
        if (!tt_mem_writable(c, sz)) return E_POINTER_;
        DIDEVCAPS_ out{};
        out.dwSize = sz;
        bool attached = true;
        if (v_->d.kind == JOY) {                         /* read outside locks (lock order), stored under dv->lock; a racing Acquire
                                                            may store an older copy: same id = same device (never reused) */
            tt_joy_info ji;
            attached = v_->find_joy(&ji);
            if (attached) { tt::SysvScopedLock l(v_->lock); if (ji.id == v_->d.joy_id) v_->d.info = ji; }
        }
        out.dwFlags = attached ? (DWORD)DIDC_ATTACHED : 0u;
        if (v_->d.kind != JOY) out.dwFlags |= DIDC_EMULATED;
        if (v_->d.ff) out.dwFlags |= DIDC_FORCEFEEDBACK | DIDC_FFATTACK | DIDC_FFFADE | DIDC_SATURATION | DIDC_POSNEGCOEFFICIENTS |
                                     DIDC_POSNEGSATURATION | DIDC_DEADBAND | DIDC_STARTDELAY;
        out.dwDevType = v_->version >= 0x800 ? v_->d.type8 : v_->d.type7;
        out.dwAxes = (DWORD)v_->n_axes; out.dwButtons = (DWORD)v_->n_buttons; out.dwPOVs = (DWORD)v_->n_povs;
        if (sz >= sizeof(DIDEVCAPS_) && v_->d.ff) { out.dwFFSamplePeriod = 1000; out.dwFFMinTimeResolution = 1000; }
        if (!tt_poke_copy(c, &out, sz)) return E_POINTER_;
        return DI_OK;
    }
    void fill_obj(DIDEVICEOBJECTINSTANCE_T<C> *o, const dobj &ob, DWORD size)
    {
        memset(o, 0, size);
        o->dwSize = size;
        o->guidType = ob.guid;
        o->dwOfs = v_->have_format ? (ob.ofs >= 0 ? (DWORD)ob.ofs : 0xFFFFFFFF) : (DWORD)ob.native_ofs;
        o->dwType = ob.type; o->dwFlags = ob.flags;
        copy_name(o->tszName, ob.name.c_str(), 260);
        if (size >= sizeof(DIDEVICEOBJECTINSTANCE_T<C>)) {
            if (ob.type & DIDFT_FFACTUATOR) { o->dwFFMaxForce = 10000; o->dwFFForceResolution = 1; }
            o->wUsagePage = ob.page; o->wUsage = ob.usage;
        }
    }
    HRESULT WINAPI EnumObjects(enum_objects_cb<C> cb, void *ctx, DWORD flags) override
    {
        if (!cb || !tt_code_callable((const void *)cb)) return DIERR_INVALIDPARAM;
        tt::GuestScratch<DIDEVICEOBJECTINSTANCE_T<C>> o;
        if (!o) return DIERR_OUTOFMEMORY;
        tt::SelfPin<DeviceT<C>> self_pin(this);
        tt::UnwindUndo o_undo(o.heap ? (void *)o.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        auto *snapshot = new (std::nothrow) std::vector<dobj>();
        if (!snapshot) { o_undo.end(); return DIERR_OUTOFMEMORY; }
        tt::UnwindUndo snap_undo(snapshot, [](void *p) { delete static_cast<std::vector<dobj> *>(p); });
        bool ok;
        {
            tt::SysvScopedLock l(v_->lock);
            ok = tt::try_vec_grow(*snapshot, v_->objs.size());
            if (ok) {
                for (const dobj &src : v_->objs) {
                    dobj &dst = snapshot->emplace_back();
                    if (!tt::try_str_reserve(dst.name, src.name.size())) { ok = false; break; }
                    dst.guid = src.guid; dst.type = src.type; dst.flags = src.flags;
                    dst.page = src.page; dst.usage = src.usage;
                    dst.name = src.name;
                    dst.src = src.src; dst.native_ofs = src.native_ofs;
                    dst.lmin = src.lmin; dst.lmax = src.lmax; dst.dead = src.dead; dst.sat = src.sat;
                    dst.appdata = src.appdata; dst.raw_min = src.raw_min; dst.raw_max = src.raw_max;
                    dst.ofs = src.ofs; dst.rel_slot = src.rel_slot; dst.ov_moved = src.ov_moved;
                }
            }
        }
        if (!ok) {
            snap_undo.end();
            delete snapshot;
            o_undo.end();
            return DIERR_OUTOFMEMORY;
        }
        HRESULT hr = DI_OK;
        for (const dobj &ob : *snapshot) {
            DWORD t = flags & 0xFF;
            if (t && !(t & ob.type & 0xFF)) continue;
            if ((flags & DIDFT_FFACTUATOR) && !(ob.type & DIDFT_FFACTUATOR)) continue;
            if ((flags & DIDFT_FFEFFECTTRIGGER) && !(ob.type & DIDFT_FFEFFECTTRIGGER)) continue;
            DWORD inst = instance_of(flags);
            if ((flags & DIDFT_ANYINSTANCE) && inst != 0xFFFF && inst != instance_of(ob.type)) continue;
            if (!tt_code_callable((const void *)cb)) { hr = DIERR_INVALIDPARAM; break; }
            fill_obj(o.get(), ob, sizeof(*o.get()));
            BOOL cont;
            { tt::AppCall app; cont = cb(o.get(), ctx); }
            if (cont == DIENUM_STOP) break;
        }
        snap_undo.end();
        delete snapshot;
        o_undo.end();
        return hr;
    }
    /* property header validation and object lookup; returns the object index, -1 for the device, or an error via hr */
    int prop_target(const DIPROPHEADER_ *h, DWORD size, HRESULT *hr)
    {
        *hr = DI_OK;
        if (!h) { *hr = DIERR_INVALIDPARAM; return -2; }
        if (h->dwHeaderSize != sizeof(DIPROPHEADER_) || h->dwSize != size) { *hr = DIERR_INVALIDPARAM; return -2; }
        if (h->dwHow == DIPH_DEVICE) { if (h->dwObj) { *hr = DIERR_INVALIDPARAM; return -2; } return -1; }
        if (h->dwHow > DIPH_BYUSAGE) { *hr = DIERR_INVALIDPARAM; return -2; }
        if (h->dwHow == DIPH_BYUSAGE && v_->d.kind != JOY) { *hr = DIERR_UNSUPPORTED; return -2; }
        int i = v_->find_obj(h->dwHow, h->dwObj);
        if (i < 0) { *hr = DIERR_NOTFOUND; return -2; }
        return i;
    }
    HRESULT WINAPI GetProperty(const GUID *g, DIPROPHEADER_ *h) override
    {
        if (!g || !h) return DIERR_INVALIDPARAM;
        UINT_PTR id = (UINT_PTR)g;
        if (id >> 16) return DIERR_UNSUPPORTED;               /* real GUIDs: vendor properties */
        DWORD expected_size = 0;
        switch (id) {
        case DIPROP_BUFFERSIZE: case DIPROP_AXISMODE: case DIPROP_FFGAIN: case DIPROP_AUTOCENTER: case DIPROP_CALIBRATIONMODE:
        case DIPROP_JOYSTICKID: case DIPROP_VIDPID: case DIPROP_FFLOAD: case DIPROP_GRANULARITY: case DIPROP_DEADZONE: case DIPROP_SATURATION:
        case DIPROP_SCANCODE: expected_size = sizeof(DIPROPDWORD_); break;
        case DIPROP_RANGE: case DIPROP_LOGICALRANGE: case DIPROP_PHYSICALRANGE: expected_size = sizeof(DIPROPRANGE_); break;
        case DIPROP_CALIBRATION: expected_size = sizeof(DIPROPCAL_); break;
        case DIPROP_INSTANCENAME: case DIPROP_PRODUCTNAME: case DIPROP_KEYNAME: case DIPROP_TYPENAME: case DIPROP_USERNAME: expected_size = sizeof(DIPROPSTRING_); break;
        case DIPROP_GUIDANDPATH: expected_size = sizeof(DIPROPGUIDANDPATH_); break;
        case DIPROP_APPDATA: expected_size = sizeof(DIPROPPOINTER_); break;
        default: return DIERR_UNSUPPORTED;
        }
        NTSTATUS pst = 0;
        DIPROPHEADER_ hdr;
        if (!tt_probe_read_val(h, &hdr, &pst)) return E_POINTER_;
        if (hdr.dwHeaderSize != sizeof(DIPROPHEADER_) || hdr.dwSize != expected_size) return DIERR_INVALIDPARAM;
        if (!tt_probe_write_range(h, expected_size, &pst)) return E_POINTER_;
        HRESULT hr = DI_OK;
        Device *dv = v_;
        bool is_gp = false;                                     /* filled after dv->lock: tt_joy_hid_path may rescan sysfs */
        std::unique_ptr<tt_joy_info> gp_info;
        if (id == DIPROP_GUIDANDPATH) {
            gp_info.reset(new (std::nothrow) tt_joy_info{});
            if (!gp_info) return DIERR_OUTOFMEMORY;
        }
        bool want_user = false;                                 /* read under di_lock after dv->lock (strict lock order) */
        DWORD out_dw = 0;
        uint32_t joy = 0;
        LONG out_min = 0, out_max = 0, out_center = 0;
        std::string out_str;
        bool has_str = false;
        UINT_PTR out_ptr = 0;
        bool has_dw = false, has_range = false, has_cal = false, has_ptr = false;
        {
            tt::SysvScopedLock l(dv->lock);
            int i = prop_target(&hdr, expected_size, &hr);
            if (!hr) {
                switch (id) {
                case DIPROP_BUFFERSIZE: case DIPROP_AXISMODE: case DIPROP_FFGAIN: case DIPROP_AUTOCENTER: case DIPROP_CALIBRATIONMODE:
                case DIPROP_JOYSTICKID: case DIPROP_VIDPID: case DIPROP_FFLOAD: case DIPROP_GRANULARITY: case DIPROP_DEADZONE: case DIPROP_SATURATION:
                case DIPROP_SCANCODE: {
                    const dobj *o = i >= 0 ? &dv->objs[(size_t)i] : nullptr;
                    if (id == DIPROP_BUFFERSIZE) out_dw = dv->buffer_size;
                    else if (id == DIPROP_AXISMODE) out_dw = dv->relative ? DIPROPAXISMODE_REL : DIPROPAXISMODE_ABS;
                    else if (id == DIPROP_FFGAIN) out_dw = dv->ff_gain;
                    else if (id == DIPROP_AUTOCENTER) { if (!dv->d.ff) hr = DIERR_UNSUPPORTED; else out_dw = dv->autocenter ? DIPROPAUTOCENTER_ON : DIPROPAUTOCENTER_OFF; }
                    else if (id == DIPROP_CALIBRATIONMODE) { if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED; else out_dw = dv->raw_cal ? 1 : 0; }
                    else if (id == DIPROP_JOYSTICKID) { if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED; else { out_dw = dv->number; joy = dv->d.joy_id; } }
                    else if (id == DIPROP_VIDPID) { if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED; else out_dw = joy_product(dv->d.info); }
                    else if (id == DIPROP_FFLOAD) { if (!dv->d.ff) hr = DIERR_UNSUPPORTED; else if (!(dv->is_acquired && (dv->coop & DISCL_EXCLUSIVE))) hr = DIERR_NOTEXCLUSIVEACQUIRED; else out_dw = 0; }
                    else if (id == DIPROP_GRANULARITY) {
                        if (dv->d.kind == KBD || (!o && dv->d.kind != JOY)) hr = DIERR_UNSUPPORTED;
                        else if (!o) hr = DIERR_INVALIDPARAM;
                        else out_dw = (dv->d.kind == MOUSE && o->src == 2) ? 120 : 1;
                    } else if (id == DIPROP_DEADZONE || id == DIPROP_SATURATION) {
                        if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED;
                        else if (!o) hr = DIERR_INVALIDPARAM;
                        else if (!(o->type & DIDFT_AXIS)) hr = DIERR_UNSUPPORTED;
                        else out_dw = id == DIPROP_DEADZONE ? o->dead : o->sat;
                    } else if (id == DIPROP_SCANCODE) {
                        if (dv->d.kind == KBD && o) {
                            DWORD sc = dik_to_scancode((BYTE)o->src);
                            if (!sc) hr = DIERR_NOTFOUND;
                            else if (dv->version < 0x800) hr = DIERR_UNSUPPORTED;
                            else out_dw = sc;
                        } else if (dv->version < 0x800) hr = DIERR_UNSUPPORTED;
                        else if (!o) hr = DIERR_INVALIDPARAM;
                        else hr = DIERR_UNSUPPORTED;
                    }
                    if (!hr) has_dw = true;
                    break;
                }
                case DIPROP_RANGE: case DIPROP_LOGICALRANGE: case DIPROP_PHYSICALRANGE: {
                    if (i < 0) { hr = DIERR_INVALIDPARAM; break; }
                    const dobj &o = dv->objs[(size_t)i];
                    if (id == DIPROP_RANGE && dv->d.kind == MOUSE && (o.type & DIDFT_AXIS)) {
                        out_min = (LONG)0x80000000; out_max = (LONG)0x7FFFFFFF;
                        has_range = true;
                        break;
                    }
                    if (!(o.type & DIDFT_AXIS) || dv->d.kind != JOY) { hr = DIERR_UNSUPPORTED; break; }
                    if (id == DIPROP_RANGE) { out_min = o.lmin; out_max = o.lmax; } else { out_min = o.raw_min; out_max = o.raw_max; }
                    has_range = true;
                    break;
                }
                case DIPROP_CALIBRATION: {
                    if (i < 0 || !(dv->objs[(size_t)i].type & DIDFT_AXIS) || dv->d.kind != JOY) { hr = i < 0 ? DIERR_INVALIDPARAM : DIERR_UNSUPPORTED; break; }
                    const dobj &o = dv->objs[(size_t)i];
                    out_min = o.raw_min; out_max = o.raw_max; out_center = (LONG)((int64_t)o.raw_min + ((int64_t)o.raw_max - o.raw_min) / 2);
                    has_cal = true;
                    break;
                }
                case DIPROP_INSTANCENAME: case DIPROP_PRODUCTNAME: case DIPROP_KEYNAME: case DIPROP_TYPENAME: case DIPROP_USERNAME: {
                    if (id == DIPROP_KEYNAME) { if (i < 0 || dv->d.kind != KBD) { hr = i < 0 ? DIERR_INVALIDPARAM : DIERR_UNSUPPORTED; break; } if (!tt::try_str_reserve(out_str, dv->objs[(size_t)i].name.size())) { hr = DIERR_OUTOFMEMORY; break; } out_str = dv->objs[(size_t)i].name; has_str = true; }
                    else if (i >= 0) hr = DIERR_UNSUPPORTED;
                    else if (id == DIPROP_INSTANCENAME) { if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED; else if (!tt::try_str_reserve(out_str, dv->d.inst_name.size())) hr = DIERR_OUTOFMEMORY; else { out_str = dv->d.inst_name; has_str = true; } }
                    else if (id == DIPROP_PRODUCTNAME) { if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED; else if (!tt::try_str_reserve(out_str, dv->d.prod_name.size())) hr = DIERR_OUTOFMEMORY; else { out_str = dv->d.prod_name; has_str = true; } }
                    else if (id == DIPROP_TYPENAME) { if (dv->d.kind != JOY) hr = DIERR_UNSUPPORTED; else { char t[32]; int tn = snprintf(t, sizeof t, "VID_%04X&PID_%04X", dv->d.info.vendor, dv->d.info.product); if (tn < 0 || !tt::try_str_reserve(out_str, (size_t)tn)) hr = DIERR_OUTOFMEMORY; else { out_str.assign(t, (size_t)tn); has_str = true; } } }
                    else {
                        if (dv->version < 0x800) { hr = DIERR_UNSUPPORTED; break; }
                        want_user = true;
                    }
                    break;
                }
                case DIPROP_GUIDANDPATH: {
                    if (i >= 0 || dv->d.kind != JOY) { hr = DIERR_UNSUPPORTED; break; }
                    is_gp = true;
                    *gp_info = dv->d.info;
                    break;
                }
                case DIPROP_APPDATA: {
                    if (i < 0) { hr = DIERR_INVALIDPARAM; break; }
                    if (dv->version < 0x800) { hr = DIERR_UNSUPPORTED; break; }
                    out_ptr = dv->objs[(size_t)i].appdata;
                    has_ptr = true;
                    break;
                }
                default: hr = DIERR_UNSUPPORTED;
                }
            }
        }
        if (has_dw && id == DIPROP_JOYSTICKID) {                /* joyGetPosEx's number, also after a replug (takes joystick locks) */
            std::unique_ptr<tt_joy_info> ji(new (std::nothrow) tt_joy_info{});
            int n = tt_joy_winmm_index((ji && dv->find_joy(ji.get())) ? ji->id : joy);
            if (n >= 0) { out_dw = (DWORD)n; tt::SysvScopedLock l(dv->lock); dv->number = out_dw; }
        }
        if (has_dw) ((DIPROPDWORD_ *)h)->dwData = out_dw;
        if (has_range) { DIPROPRANGE_ *r = (DIPROPRANGE_ *)h; r->lMin = out_min; r->lMax = out_max; }
        if (has_cal) { DIPROPCAL_ *c = (DIPROPCAL_ *)h; c->lMin = out_min; c->lMax = out_max; c->lCenter = out_center; }
        if (has_str) copy_name(((DIPROPSTRING_ *)h)->wsz, out_str.c_str(), 260);
        if (has_ptr) ((DIPROPPOINTER_ *)h)->uData = out_ptr;
        if (want_user) {
            std::string owner;
            bool ok_own;
            {
                tt::SysvScopedLock dl(di_lock);
                ok_own = owner_get_locked(dv->d.instance, owner);
            }
            if (!ok_own) return DIERR_OUTOFMEMORY;
            DIPROPSTRING_ *s = (DIPROPSTRING_ *)h;
            if (owner.empty()) { s->wsz[0] = 0; hr = DI_NOEFFECT; }
            else { copy_name(s->wsz, owner == "<default>" ? "" : owner.c_str(), 260); }
        }
        if (is_gp) {
            DIPROPGUIDANDPATH_ *gp = (DIPROPGUIDANDPATH_ *)h;
            gp->guidClass = GUID_DEVCLASS_HIDCLASS;
            char path[200];
            tt_joy_hid_path(gp_info.get(), path, sizeof path);
            copy_name(gp->wszPath, path, 260);
        }
        return hr;
    }
    HRESULT WINAPI SetProperty(const GUID *g, const DIPROPHEADER_ *h) override
    {
        if (!g || !h) return DIERR_INVALIDPARAM;
        UINT_PTR id = (UINT_PTR)g;
        if (id >> 16) return DIERR_UNSUPPORTED;
        DWORD expected_size = 0;
        switch (id) {
        case DIPROP_BUFFERSIZE: case DIPROP_AXISMODE: case DIPROP_FFGAIN: case DIPROP_AUTOCENTER: case DIPROP_CALIBRATIONMODE:
        case DIPROP_DEADZONE: case DIPROP_SATURATION: expected_size = sizeof(DIPROPDWORD_); break;
        case DIPROP_RANGE: expected_size = sizeof(DIPROPRANGE_); break;
        case DIPROP_APPDATA: expected_size = sizeof(DIPROPPOINTER_); break;
        case DIPROP_INSTANCENAME: expected_size = sizeof(DIPROPSTRING_); break;
        case DIPROP_PRODUCTNAME: case DIPROP_KEYNAME: case DIPROP_GUIDANDPATH: case DIPROP_JOYSTICKID: case DIPROP_VIDPID: case DIPROP_GRANULARITY:
        case DIPROP_LOGICALRANGE: case DIPROP_PHYSICALRANGE: case DIPROP_SCANCODE: case DIPROP_FFLOAD: case DIPROP_TYPENAME:
            return DIERR_READONLY;
        default: return DIERR_UNSUPPORTED;
        }
        NTSTATUS pst = 0;
        DIPROPHEADER_ hdr;
        if (!tt_probe_read_val(h, &hdr, &pst)) return E_POINTER_;
        if (hdr.dwHeaderSize != sizeof(DIPROPHEADER_) || hdr.dwSize != expected_size) return DIERR_INVALIDPARAM;
        DWORD in_dw = 0;
        LONG in_min = 0, in_max = 0;
        UINT_PTR in_ptr = 0;
        std::string in_inst;
        if (id == DIPROP_APPDATA) {
            DIPROPPOINTER_ p;
            if (!tt_probe_read_val((const DIPROPPOINTER_ *)h, &p, &pst)) return E_POINTER_;
            in_ptr = p.uData;
        } else if (expected_size == sizeof(DIPROPDWORD_)) {
            DIPROPDWORD_ d;
            if (!tt_probe_read_val((const DIPROPDWORD_ *)h, &d, &pst)) return E_POINTER_;
            in_dw = d.dwData;
        } else if (id == DIPROP_RANGE) {
            DIPROPRANGE_ r;
            if (!tt_probe_read_val((const DIPROPRANGE_ *)h, &r, &pst)) return E_POINTER_;
            in_min = r.lMin; in_max = r.lMax;
        } else if (id == DIPROP_INSTANCENAME) {
            DIPROPSTRING_ ds;
            if (!tt_probe_read_val((const DIPROPSTRING_ *)h, &ds, &pst)) return E_POINTER_;
            size_t wlen = 0;
            if (!tt_safe_cwcsnlen(ds.wsz, 260, &wlen)) return DIERR_INVALIDPARAM;
            if (wlen) {
                char *u = tt_w2u(ds.wsz, (int)wlen);
                if (!u) return DIERR_OUTOFMEMORY;
                size_t ulen = strlen(u);
                if (!tt::try_str_reserve(in_inst, ulen)) { free(u); return DIERR_OUTOFMEMORY; }
                in_inst.assign(u, ulen);
                free(u);
            }
        }
        HRESULT hr = DI_OK;
        Device *dv = v_;
        int ff_code = -1, ff_value = 0;
        uint32_t joy = 0;
        {
            tt::SysvScopedLock l(dv->lock);
            joy = dv->d.joy_id;
            int i = prop_target(&hdr, expected_size, &hr);
            if (!hr) {
                switch (id) {
                case DIPROP_BUFFERSIZE: case DIPROP_AXISMODE: case DIPROP_FFGAIN: case DIPROP_AUTOCENTER: case DIPROP_CALIBRATIONMODE:
                case DIPROP_DEADZONE: case DIPROP_SATURATION: {
                    DWORD val = in_dw;
                    bool acq = dv->is_acquired;
                    if (id == DIPROP_BUFFERSIZE) {
                        if (i >= 0) { hr = DIERR_INVALIDPARAM; break; }
                        if (acq) { hr = DIERR_ACQUIRED; break; }
                        __atomic_store_n(&dv->buffer_size, val > 1024 * 1024 ? 1024 * 1024 : val, __ATOMIC_RELEASE);
                        dv->queue.clear();
                        __atomic_store_n(&dv->queue_len, 0u, __ATOMIC_RELEASE);
                        __atomic_store_n(&dv->overflow, false, __ATOMIC_RELEASE);
                    } else if (id == DIPROP_AXISMODE) {
                        if (i >= 0 || val > 1) { hr = DIERR_INVALIDPARAM; break; }
                        if (acq) { hr = DIERR_ACQUIRED; break; }
                        dv->relative = val == DIPROPAXISMODE_REL;
                    } else if (id == DIPROP_FFGAIN) {
                        if (i >= 0 || val > 10000) { hr = DIERR_INVALIDPARAM; break; }
                        dv->ff_gain = val;
                        if (dv->d.ff && !dv->paused && dv->actuators) { ff_code = FF_GAIN; ff_value = (int)(val * 0xFFFFull / 10000); }
                    } else if (id == DIPROP_AUTOCENTER) {
                        if (i >= 0 || val > 1) { hr = DIERR_INVALIDPARAM; break; }
                        if (!dv->d.ff) { hr = DIERR_UNSUPPORTED; break; }
                        if (acq) { hr = DIERR_ACQUIRED; break; }
                        dv->autocenter = val == DIPROPAUTOCENTER_ON;
                        ff_code = FF_AUTOCENTER; ff_value = val ? 0xFFFF : 0;
                    } else if (id == DIPROP_CALIBRATIONMODE) {
                        if (i >= 0 || val > 1) { hr = DIERR_INVALIDPARAM; break; }
                        if (acq) { hr = DIERR_ACQUIRED; break; }
                        dv->raw_cal = val == 1;
                    } else {
                        if (val > 10000) { hr = DIERR_INVALIDPARAM; break; }
                        if (dv->d.kind != JOY) { hr = DIERR_UNSUPPORTED; break; }
                        if (acq) { hr = DIERR_ACQUIRED; break; }
                        for (size_t k = 0; k < dv->objs.size(); k++) {
                            dobj &o = dv->objs[k];
                            if (!(o.type & DIDFT_AXIS) || (i >= 0 && (int)k != i)) continue;
                            if (id == DIPROP_DEADZONE) o.dead = val; else o.sat = val;
                        }
                        if (i >= 0 && !(dv->objs[(size_t)i].type & DIDFT_AXIS)) hr = DIERR_UNSUPPORTED;
                    }
                    break;
                }
                case DIPROP_RANGE: {
                    if (in_min >= in_max) { hr = DIERR_INVALIDPARAM; break; }
                    if (dv->d.kind != JOY) { hr = DIERR_UNSUPPORTED; break; }
                    if (dv->is_acquired) { hr = DIERR_ACQUIRED; break; }
                    if (i >= 0 && !(dv->objs[(size_t)i].type & DIDFT_AXIS)) { hr = DIERR_UNSUPPORTED; break; }
                    for (size_t k = 0; k < dv->objs.size(); k++) {
                        dobj &o = dv->objs[k];
                        if ((o.type & DIDFT_AXIS) && (i < 0 || (int)k == i)) { o.lmin = in_min; o.lmax = in_max; }
                    }
                    break;
                }
                case DIPROP_APPDATA: {
                    if (dv->version < 0x800) { hr = DIERR_UNSUPPORTED; break; }
                    if (i < 0) { hr = DIERR_INVALIDPARAM; break; }
                    if (!dv->have_format || dv->objs[(size_t)i].ofs < 0) { hr = DIERR_OBJECTNOTFOUND; break; }
                    dv->objs[(size_t)i].appdata = in_ptr;
                    break;
                }
                case DIPROP_INSTANCENAME: {
                    if (i >= 0) { hr = DIERR_UNSUPPORTED; break; }
                    dv->d.inst_name = std::move(in_inst);
                    break;
                }
                default: hr = DIERR_UNSUPPORTED;
                }
            }
        }
        if (!hr && ff_code >= 0) tt_joy_ff_set(joy, ff_code, ff_value);
        return hr;
    }
    HRESULT WINAPI Acquire() override
    {
        Device *dv = v_;
        if (__atomic_load_n(&dv->is_acquired, __ATOMIC_ACQUIRE)) return DI_NOEFFECT;
        tt_joy_info ji;                                        /* before di_lock: the lock order (see di_lock) */
        int abs[ABS_CNT]; uint8_t keys[KEY_CNT / 8 + 1];
        bool present = dv->d.kind != JOY || (dv->find_joy(&ji) && tt_joy_state(ji.id, abs, keys)), returned = false;
        auto positions = [&] {                                 /* of the controller, as read (lock held) */
            DWORD bs = dv->buffer_size; __atomic_store_n(&dv->buffer_size, 0u, __ATOMIC_RELEASE);     /* the initial state is not a buffered event */
            tt_object *n = dv->notify; dv->notify = nullptr;
            if (dv->xbox_pad) { dv->lt_raw = abs[dv->lt_code]; dv->rt_raw = abs[dv->rt_code]; }
            for (size_t i = 0; i < dv->objs.size(); i++) {
                dobj &o = dv->objs[i];
                if (o.type & DIDFT_AXIS) {
                    int raw = o.src == TT_PAD_COMBINED_Z
                        ? tt_pad_combined_z(dv->d.info, dv->lt_code, dv->rt_code, dv->lt_raw, dv->rt_raw)
                        : abs[o.src];
                    dv->put((int)i, (DWORD)dv->scale_axis(o, raw), false);
                }
                else if ((o.type & DIDFT_POV) && o.src < 4) {
                    int x = abs[ABS_HAT0X + 2 * o.src], y = abs[ABS_HAT0Y + 2 * o.src];
                    dv->hat[o.src][0] = x < 0 ? -1 : x > 0; dv->hat[o.src][1] = y < 0 ? -1 : y > 0;
                    dv->put((int)i, dv->pov_value(o.src), false);
                } else if (o.type & DIDFT_POV) {
                    dv->hat[4][0] = tt_joy_bit(keys, BTN_DPAD_LEFT) ? -1 : tt_joy_bit(keys, BTN_DPAD_RIGHT) ? 1 : 0;
                    dv->hat[4][1] = tt_joy_bit(keys, BTN_DPAD_UP) ? -1 : tt_joy_bit(keys, BTN_DPAD_DOWN) ? 1 : 0;
                    dv->put((int)i, dv->pov_value(4), false);
                } else if (o.type & DIDFT_BUTTON) dv->put((int)i, tt_joy_bit(keys, o.src) ? 0x80 : 0, false);
            }
            __atomic_store_n(&dv->buffer_size, bs, __ATOMIC_RELEASE); dv->notify = n;
        };
        uint32_t joy_id = 0;
        int gain = 0; bool autocenter = true, reset = false;
        if (dv->d.kind == JOY) test_acquire_gap(0);
        HRESULT hr = DI_OK;
        bool joy = false, excl_mouse = false;
        {
            tt::SysvScopedLock dl(di_lock);
            tt::SysvScopedLock l(dv->lock);
            if (dv->is_acquired) hr = DI_NOEFFECT;
            else if (!dv->have_format) hr = DIERR_INVALIDPARAM;
            else if ((dv->coop & DISCL_FOREGROUND) && tt_user_active_window() != dv->hwnd) hr = DIERR_OTHERAPPHASPRIO;
            else if (!present) hr = dv->version >= 0x800 ? DIERR_UNPLUGGED : DIERR_INPUTLOST;
            else {
                if (dv->d.kind == JOY) {
                    if ((returned = ji.id != dv->d.joy_id)) dv->joy_returned_locked(ji.id);
                    dv->d.info = ji;
                    joy_id = ji.id; gain = (int)(dv->ff_gain * 0xFFFFull / 10000); autocenter = dv->autocenter;
                }
                if (dv->coop & DISCL_EXCLUSIVE)
                    for (Device *o : acquired)
                        if (o != dv && (__atomic_load_n(&o->coop, __ATOMIC_ACQUIRE) & DISCL_EXCLUSIVE) && o->d.kind == dv->d.kind && o->d.joy_id == dv->d.joy_id) { hr = DIERR_OTHERAPPHASPRIO; break; }
                if (!hr) {
                    if (!tt::try_vec_grow(acquired, acquired.size() + 1)) {
                        hr = DIERR_OUTOFMEMORY;
                    } else {
                        /* Publish acquired count before sync_state_locked (Dekker-ordered with lock-free g_keys/g_buttons fast exit). */
                        if (dv->d.kind == KBD) __atomic_add_fetch(&g_di_kbd_count, 1, __ATOMIC_SEQ_CST);
                        else if (dv->d.kind == MOUSE) __atomic_add_fetch(&g_di_mouse_count, 1, __ATOMIC_SEQ_CST);
                        else if (dv->d.kind == JOY) __atomic_add_fetch(&g_di_joy_count, 1, __ATOMIC_SEQ_CST);
                        /* Windows resets the device and sends the object's gain (recorded: dinput:force_feedback, expect_acquire) */
                        if ((reset = dv->d.ff && (dv->coop & DISCL_EXCLUSIVE))) { dv->paused = false; dv->actuators = true; }
                        dv->sync_state_locked();
                        if (dv->d.kind == JOY) positions();            /* (another thread may read the device from here on) */
                        __atomic_store_n(&dv->lost, false, __ATOMIC_RELEASE);
                        __atomic_store_n(&dv->is_acquired, true, __ATOMIC_RELEASE);
                        dv->publish_snap_locked();
                        acquired.push_back(dv);
                    }
                }
            }
            joy = !hr && dv->d.kind == JOY;
            excl_mouse = !hr && dv->d.kind == MOUSE && (dv->coop & (DISCL_EXCLUSIVE | DISCL_FOREGROUND)) == (DISCL_EXCLUSIVE | DISCL_FOREGROUND);
        }
        /* the device properties belong to the object */
        if (reset || (returned && dv->d.ff && gain != 0xFFFF)) tt_joy_ff_set(joy_id, FF_GAIN, gain);
        if (returned && dv->d.ff && !autocenter) tt_joy_ff_set(joy_id, FF_AUTOCENTER, 0);
        if (joy) {                                            /* again: a change before the device got its events */
            uint32_t seen = 0;
            bool same = false;
            {
                tt::SysvScopedLock l(dv->lock);
                same = dv->is_acquired && __atomic_load_n(&dv->d.joy_id, __ATOMIC_RELAXED) == joy_id;
                if (same) seen = dv->joy_events;
            }
            while (same) {                                    /* read again if an event came meanwhile: it is newer */
                bool there = tt_joy_state(joy_id, abs, keys);
                test_acquire_gap(10);
                tt::SysvScopedLock l(dv->lock);
                same = dv->is_acquired && __atomic_load_n(&dv->d.joy_id, __ATOMIC_RELAXED) == joy_id;
                if (!same) break;
                if (there && seen != dv->joy_events) { seen = dv->joy_events; continue; }
                if (there) {
                    positions();
                } else {
                    /* unplugged after the read above, before the device was in `acquired`: its removal notice found it
                     * not listening. close_device notifies and removes the pad in one joystick-lock hold, so either this
                     * read fails or the notice came after the push and set lost. Reported like an unplug right after
                     * Acquire: DIERR_INPUTLOST once, then not acquired. */
                    __atomic_store_n(&dv->lost, true, __ATOMIC_RELEASE);
                    dv->publish_snap_locked();
                }
                break;
            }
        }
        if (excl_mouse) sync_excl_mouse();
        if (!hr && dv->version >= 0x800) update_raw_input_for(dv->d.kind);
        return hr;
    }
    HRESULT WINAPI Unacquire() override
    {
        Device *dv = v_;
        bool was, was_lost, excl_mouse;
        ff_stops stops;
        dev_kind kind;
        DWORD ver;
        {
            tt::SysvScopedLock dl(di_lock);
            tt::SysvScopedLock l(dv->lock);
            was = dv->is_acquired; was_lost = dv->lost;
            stops = dv->unacquire_locked();
            if (!was) __atomic_store_n(&dv->lost, false, __ATOMIC_RELEASE);   /* (foreground_lost: known now) */
            excl_mouse = was && dv->d.kind == MOUSE && (dv->coop & DISCL_EXCLUSIVE);
            kind = dv->d.kind;
            ver = dv->version;
        }
        if (excl_mouse) sync_excl_mouse();
        stops.run();
        if ((was || was_lost) && ver >= 0x800) update_raw_input_for(kind);
        return was ? DI_OK : DI_NOEFFECT;
    }
    static inline __attribute__((always_inline)) void copy_small_0xmm(void *dst, const void *src, DWORD n)
    {
        uint8_t *d = (uint8_t *)dst;
        const uint8_t *s = (const uint8_t *)src;
        while (n >= 8) {
            uint64_t w;
            memcpy(&w, s, 8);
            memcpy(d, &w, 8);
            s += 8; d += 8; n -= 8;
        }
        if (n >= 4) {
            uint32_t w;
            memcpy(&w, s, 4);
            memcpy(d, &w, 4);
            s += 4; d += 4; n -= 4;
        }
        while (n--) *d++ = *s++;
    }
    static WINAPI __attribute__((noinline)) HRESULT get_device_state_slow(Device *dv, DWORD size, void *data)
    {
        NTSTATUS pst = 0;
        bool data_ok = !size || (data && tt_probe_write_range(data, size, &pst));
        BYTE sbuf[512];
        std::unique_ptr<BYTE[]> hbuf;
        BYTE *tmp = nullptr;
        HRESULT hr = DI_OK;
        uint32_t saved_nrel = 0;
        int32_t saved_rdel[Device::MAX_REL_AXES];
        for (;;) {
            tt::SysvScopedLock l(dv->lock);
            if (!dv->lost && dv->is_acquired && dv->foreground_ok()) {
                if (!data) hr = E_POINTER_;
                else if (size != dv->data_size) hr = DIERR_INVALIDPARAM;
                else if (!data_ok) hr = E_POINTER_;
                if (!hr && size) {
                    if (size <= sizeof sbuf) {
                        tmp = sbuf;
                    } else {
                        hbuf.reset(new (std::nothrow) BYTE[size]);
                        if (!hbuf) hr = DIERR_OUTOFMEMORY;
                        else tmp = hbuf.get();
                    }
                }
                if (!hr && size) {
                    if (__builtin_expect(dv->overlay_open(), 0)) {
                        dv->fill_neutral_state(tmp, size);
                    } else {
                        memcpy(tmp, dv->state.get(), size);
                        for (size_t i = 0; i < dv->unmatched_pov_count; i++) {
                            DWORD ofs = dv->unmatched_povs[i];
                            if ((size_t)ofs + 4 <= size) { uint32_t c = 0xFFFFFFFFu; memcpy(tmp + ofs, &c, 4); }
                        }
                        if (dv->relative) {                               /* relative axes report the motion since the last call */
                            uint32_t nrel = __atomic_load_n(&dv->rel_axis_count, __ATOMIC_RELAXED);
                            if (nrel > 0) {
                                saved_nrel = nrel;
                                for (uint32_t i = 0; i < nrel; i++) {
                                    int32_t d = __atomic_load_n(&dv->rel_axes[i].delta, __ATOMIC_RELAXED);
                                    if (d != 0) d = __atomic_exchange_n(&dv->rel_axes[i].delta, 0, __ATOMIC_ACQ_REL);
                                    saved_rdel[i] = d;
                                    DWORD ofs = dv->rel_axes[i].ofs;
                                    if ((size_t)ofs + 4 <= size) memcpy(tmp + ofs, &d, 4);
                                }
                            } else {
                                for (dobj &o : dv->objs) if ((o.type & DIDFT_AXIS) && o.ofs >= 0) *(LONG *)&dv->state[(size_t)o.ofs] = 0;
                            }
                        }
                    }
                }
                break;
            }
            l.unlock();
            HRESULT lhr = dv->handle_input_lost();
            if (lhr) return lhr;
        }
        if (!hr && size && !tt_poke_copy(data, tmp, size)) {
            for (uint32_t i = 0; i < saved_nrel; i++)
                if (saved_rdel[i] != 0) __atomic_add_fetch(&dv->rel_axes[i].delta, saved_rdel[i], __ATOMIC_ACQ_REL);
            hr = E_POINTER_;
        }
        return hr;
    }
    __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
    HRESULT WINAPI GetDeviceState(DWORD size, void *data) override
    {
        Device *dv = v_;
        /* lock-free seqlock fast path for acquired devices (buttons/POVs via seqlock, relative axes via atomic exchange) */
        if (__builtin_expect(size <= Device::SNAP_MAX && data != nullptr &&
                             __atomic_load_n(&dv->snap_valid, __ATOMIC_RELAXED) &&
                             !__atomic_load_n(&dv->lost, __ATOMIC_ACQUIRE) &&
                             __atomic_load_n(&dv->is_acquired, __ATOMIC_ACQUIRE) &&
                             dv->foreground_ok_atomic() &&
                             __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED) == __atomic_load_n(&dv->overlay_seen, __ATOMIC_RELAXED), 1)) {
            uint64_t tmp[(Device::SNAP_MAX + 7) / 8];
            DWORD rofs[Device::MAX_REL_AXES];
            for (int tries = 0; tries < 4; tries++) {
                uint32_t s0 = __atomic_load_n(&dv->snap_seq, __ATOMIC_ACQUIRE);
                if (s0 & 1) continue;
                bool ok = __atomic_load_n(&dv->snap_valid, __ATOMIC_RELAXED);
                DWORD sz = __atomic_load_n(&dv->snap_size, __ATOMIC_RELAXED);
                uint32_t nrel = __atomic_load_n(&dv->rel_axis_count, __ATOMIC_RELAXED);
                if (!ok || sz == 0 || sz > Device::SNAP_MAX || sz != size || nrel > Device::MAX_REL_AXES) break;
                for (uint32_t i = 0; i < nrel; i++)
                    rofs[i] = __atomic_load_n(&dv->rel_axes[i].ofs, __ATOMIC_RELAXED);
                copy_small_0xmm(tmp, dv->snap_data, sz);
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__atomic_load_n(&dv->snap_seq, __ATOMIC_RELAXED) == s0) {
                    NTSTATUS pst = 0;
                    if (!tt_probe_write_range(data, sz, &pst)) return E_POINTER_;
                    int32_t rdel[Device::MAX_REL_AXES];
                    if (nrel > 0) {
                        uint8_t *tb = (uint8_t *)tmp;
                        for (uint32_t i = 0; i < nrel; i++) {
                            int32_t d = __atomic_load_n(&dv->rel_axes[i].delta, __ATOMIC_RELAXED);
                            if (d != 0) {
                                d = __atomic_exchange_n(&dv->rel_axes[i].delta, 0, __ATOMIC_ACQ_REL);
                                memcpy(tb + rofs[i], &d, 4);
                            }
                            rdel[i] = d;
                        }
                    }
                    if (__builtin_expect(!tt_poke_copy(data, tmp, sz), 0)) {
                        for (uint32_t i = 0; i < nrel; i++)
                            if (rdel[i] != 0) __atomic_add_fetch(&dv->rel_axes[i].delta, rdel[i], __ATOMIC_ACQ_REL);
                        return E_POINTER_;
                    }
                    return DI_OK;
                }
            }
        }
        return get_device_state_slow(dv, size, data);
    }
    static WINAPI __attribute__((noinline)) HRESULT get_device_data_slow(Device *dv, DWORD objsize, DIDEVICEOBJECTDATA_ *out, DWORD *inout, DWORD flags, DWORD req)
    {
        NTSTATUS pst = 0;
        HRESULT hr = DI_OK;
        size_t n = 0;
        bool cleared_overflow = false;
        DIDEVICEOBJECTDATA_ sbuf[32];
        std::unique_ptr<DIDEVICEOBJECTDATA_[]> hbuf;
        DIDEVICEOBJECTDATA_ *snap = sbuf;
        for (;;) {
            tt::SysvScopedLock l(dv->lock);
            if (!dv->lost && (dv->is_acquired ? dv->foreground_ok() : dv->version < 0x800)) {
                if (!dv->buffer_size) hr = DIERR_NOTBUFFERED;
                if (!hr) {
                    (void)dv->overlay_open();
                    n = dv->queue.size();
                    if (out) {
                        n = n < req ? n : req;
                        if (n) {
                            if (n > 32) {
                                size_t hbytes = 0;
                                if (tt::checked_mul(n, sizeof(DIDEVICEOBJECTDATA_), &hbytes))
                                    hbuf.reset(new (std::nothrow) DIDEVICEOBJECTDATA_[n]);
                                if (!hbuf) return DIERR_OUTOFMEMORY;
                                snap = hbuf.get();
                            }
                            for (size_t i = 0; i < n; i++) snap[i] = dv->queue[i];
                        }
                    } else if (req != INFINITE_) n = n < req ? n : req;
                    if (!(flags & DIGDD_PEEK)) {
                        dv->queue.erase(dv->queue.begin(), dv->queue.begin() + (long)n);
                        __atomic_store_n(&dv->queue_len, (uint32_t)dv->queue.size(), __ATOMIC_RELEASE);
                    }
                    if (dv->overflow) {
                        if (dv->version >= 0x800) hr = DI_BUFFEROVERFLOW;
                        if (!(flags & DIGDD_PEEK)) {
                            cleared_overflow = true;
                            __atomic_store_n(&dv->overflow, false, __ATOMIC_RELEASE);
                        }
                    }
                }
                break;
            }
            l.unlock();
            HRESULT lhr = dv->handle_input_lost();
            if (lhr) return lhr;
        }
        if (!FAILED(hr)) {
            DWORD out_n = (DWORD)n;
            if (out && n) {
                bool wrote = tt_probe_write_range(out, n * (size_t)objsize, &pst);
                if (wrote) {
                    if (objsize == sizeof(DIDEVICEOBJECTDATA_)) {
                        wrote = tt_poke_copy(out, snap, n * (size_t)objsize);
                    } else {
                        for (size_t i = 0; i < n; i++)
                            if (!tt_poke_copy((BYTE *)out + i * objsize, &snap[i], objsize)) { wrote = false; break; }
                    }
                }
                if (wrote) wrote = tt_poke_copy(inout, &out_n, sizeof out_n);
                if (!wrote) {
                    if (!(flags & DIGDD_PEEK)) {
                        tt::SysvScopedLock l(dv->lock);
                        if (dv->buffer_size) {
                            size_t cur = dv->queue.size();
                            size_t keep = cur < dv->buffer_size ? dv->buffer_size - cur : 0;
                            if (keep > n) keep = n;
                            if (keep && tt::try_deque_push_n_ok(dv->queue, keep))
                                dv->queue.insert(dv->queue.begin(), snap + (n - keep), snap + n);
                            else if (keep)
                                cleared_overflow = true;
                            if (keep < n) cleared_overflow = true;
                            __atomic_store_n(&dv->queue_len, (uint32_t)dv->queue.size(), __ATOMIC_RELEASE);
                        }
                        if (cleared_overflow) __atomic_store_n(&dv->overflow, true, __ATOMIC_RELEASE);
                    }
                    return E_POINTER_;
                }
            } else if (!tt_poke_copy(inout, &out_n, sizeof out_n)) {
                if (cleared_overflow) __atomic_store_n(&dv->overflow, true, __ATOMIC_RELEASE);
                return E_POINTER_;
            }
        }
        return hr;
    }
    __attribute__((noinline, no_stack_protector))
    HRESULT WINAPI GetDeviceData(DWORD objsize, DIDEVICEOBJECTDATA_ *out, DWORD *inout, DWORD flags) override
    {
        Device *dv = v_;
        if (__builtin_expect(!inout, 0)) return DIERR_INVALIDPARAM;
        if (__builtin_expect(objsize != sizeof(DIDEVICEOBJECTDATA_) && objsize != OBJDATA_DX3, 0)) return DIERR_INVALIDPARAM;
        if (__builtin_expect(flags & ~DIGDD_PEEK, 0)) return DIERR_INVALIDPARAM;
        NTSTATUS pst = 0;
        DWORD req = 0;
        if (__builtin_expect(!tt_probe_read_val(inout, &req, &pst) || !tt_probe_write_range(inout, sizeof(DWORD), &pst), 0))
            return E_POINTER_;
        if (out && req && __builtin_expect(!tt_probe_write_range(out, objsize, &pst), 0))
            return E_POINTER_;
        if (__builtin_expect(!__atomic_load_n(&dv->lost, __ATOMIC_ACQUIRE) &&
                             (__atomic_load_n(&dv->is_acquired, __ATOMIC_ACQUIRE) ? dv->foreground_ok_atomic() : dv->version < 0x800) &&
                             __atomic_load_n(&dv->buffer_size, __ATOMIC_ACQUIRE) != 0 &&
                             __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED) == __atomic_load_n(&dv->overlay_seen, __ATOMIC_RELAXED) &&
                             __atomic_load_n(&dv->queue_len, __ATOMIC_ACQUIRE) == 0 &&
                             !__atomic_load_n(&dv->overflow, __ATOMIC_ACQUIRE), 1)) {
            DWORD zero = 0;
            if (__builtin_expect(!tt_poke_copy(inout, &zero, sizeof zero), 0)) return E_POINTER_;
            return DI_OK;
        }
        return get_device_data_slow(dv, objsize, out, inout, flags, req);
    }
    HRESULT WINAPI SetDataFormat(const DIDATAFORMAT_ *f) override
    {
        Device *dv = v_;
        if (!f) return E_POINTER_;
        NTSTATUS pst = 0;
        DIDATAFORMAT_ df;
        if (!tt_probe_read_val(f, &df, &pst)) return E_POINTER_;
        if (df.dwSize != sizeof(DIDATAFORMAT_) || df.dwObjSize != sizeof(DIOBJECTDATAFORMAT_) || (df.dwDataSize & 3) ||
            (df.dwFlags & ~(DIDF_ABSAXIS | DIDF_RELAXIS)) || (df.dwNumObjs && !df.rgodf))
            return DIERR_INVALIDPARAM;
        struct OdfCopy { bool has_guid; GUID guid; DWORD dwOfs, dwType, dwFlags; };
        std::unique_ptr<OdfCopy[]> odfs;
        if (df.dwNumObjs) {
            size_t odf_bytes = 0, copy_bytes = 0;
            if (!tt::checked_mul((size_t)df.dwNumObjs, sizeof(DIOBJECTDATAFORMAT_), &odf_bytes) ||
                !tt_probe_read_range(df.rgodf, odf_bytes, &pst))
                return E_POINTER_;
            if (!tt::checked_mul((size_t)df.dwNumObjs, sizeof(OdfCopy), &copy_bytes))
                return DIERR_OUTOFMEMORY;
            odfs.reset(new (std::nothrow) OdfCopy[df.dwNumObjs]);
            if (!odfs) return DIERR_OUTOFMEMORY;
            for (DWORD k = 0; k < df.dwNumObjs; k++) {
                DIOBJECTDATAFORMAT_ src;
                if (!tt_peek_copy(&src, df.rgodf + k, sizeof src)) return E_POINTER_;
                odfs[k].has_guid = src.pguid != nullptr;
                if (src.pguid && !tt_probe_read_val(src.pguid, &odfs[k].guid, &pst)) return E_POINTER_;
                odfs[k].dwOfs = src.dwOfs;
                odfs[k].dwType = src.dwType;
                odfs[k].dwFlags = src.dwFlags;
            }
        }
        size_t max_povs = 0;
        for (DWORD k = 0; k < df.dwNumObjs; k++)
            if ((odfs[k].dwType & (DIDFT_POV | DIDFT_OPTIONAL)) == (DIDFT_POV | DIDFT_OPTIONAL))
                max_povs++;
        std::unique_ptr<DWORD[]> new_unmatched_povs;
        if (max_povs) {
            size_t pov_bytes = 0;
            if (!tt::checked_mul(max_povs, sizeof(DWORD), &pov_bytes)) return DIERR_OUTOFMEMORY;
            new_unmatched_povs.reset(new (std::nothrow) DWORD[max_povs]);
            if (!new_unmatched_povs) return DIERR_OUTOFMEMORY;
        }
        tt::SysvScopedLock l(dv->lock);
        if (dv->is_acquired) return DIERR_ACQUIRED;
        const size_t n_objs = dv->objs.size();
        std::unique_ptr<int[]> map;
        if (n_objs) {
            map.reset(new (std::nothrow) int[n_objs]);
            if (!map) return DIERR_OUTOFMEMORY;
            for (size_t i = 0; i < n_objs; i++) map[i] = -1;
        }
        size_t new_pov_count = 0;
        int new_kbd0_ofs = -1;
        HRESULT hr = DI_OK;
        for (DWORD k = 0; k < df.dwNumObjs && !hr; k++) {
            const OdfCopy &e = odfs[k];
            DWORD need = (e.dwType & (DIDFT_AXIS | DIDFT_POV)) ? 4 : 1;
            if ((uint64_t)e.dwOfs + need > df.dwDataSize || ((e.dwType & (DIDFT_AXIS | DIDFT_POV)) && (e.dwOfs & 3))) { hr = DIERR_INVALIDPARAM; break; }
            int found = -1;
            for (size_t i = 0; i < dv->objs.size() && found < 0; i++) {
                const dobj &o = dv->objs[i];
                if (map[i] >= 0) continue;
                if (e.has_guid && !(e.guid == o.guid)) continue;
                DWORD ft = e.dwType & 0x1F;
                if (ft && !(ft & o.type & 0x1F)) continue;
                DWORD inst = instance_of(e.dwType);
                if (inst != 0xFFFF && inst != instance_of(o.type)) continue;
                if ((e.dwType & DIDFT_FFACTUATOR) && !(o.type & DIDFT_FFACTUATOR)) continue;
                if ((e.dwType & DIDFT_FFEFFECTTRIGGER) && !(o.type & DIDFT_FFEFFECTTRIGGER)) continue;
                if ((e.dwFlags & DIDOI_ASPECTMASK) && (e.dwFlags & DIDOI_ASPECTMASK) != (o.flags & DIDOI_ASPECTMASK)) continue;
                found = (int)i;
            }
            if (found >= 0) {
                DWORD oneed = (dv->objs[(size_t)found].type & (DIDFT_AXIS | DIDFT_POV)) ? 4 : 1;
                if ((uint64_t)e.dwOfs + oneed > df.dwDataSize || (oneed == 4 && (e.dwOfs & 3))) { hr = DIERR_INVALIDPARAM; break; }
                map[(size_t)found] = (int)e.dwOfs;
            } else if (!(e.dwType & DIDFT_OPTIONAL)) hr = DIERR_INVALIDPARAM;
            else if (e.dwType & DIDFT_POV) new_unmatched_povs[new_pov_count++] = e.dwOfs;
            else if (dv->d.kind == KBD && new_kbd0_ofs < 0 && (!e.has_guid || e.guid == GUID_Key) &&
                     (!(e.dwType & 0x1F) || (e.dwType & DIDFT_BUTTON)) && instance_of(e.dwType) == 0)
                new_kbd0_ofs = (int)e.dwOfs;
        }
        if (!hr) {
            std::unique_ptr<BYTE[]> new_state;
            if (df.dwDataSize) {
                new_state.reset(new (std::nothrow) BYTE[df.dwDataSize]());
                if (!new_state) return DIERR_OUTOFMEMORY;
            }
            for (size_t i = 0; i < dv->objs.size(); i++) { dv->objs[i].ofs = map[i]; dv->objs[i].rel_slot = -1; dv->objs[i].appdata = ~(UINT_PTR)0; }
            for (uint32_t i = 0; i < Device::MAX_REL_AXES; i++) __atomic_store_n(&dv->rel_axes[i].delta, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&dv->rel_axis_count, 0u, __ATOMIC_RELAXED);
            dv->kbd0_ofs = new_kbd0_ofs;
            dv->data_size = df.dwDataSize;
            dv->state = std::move(new_state);
            dv->state_size = df.dwDataSize;
            for (const dobj &o : dv->objs)
                if (o.ofs >= 0 && (o.type & DIDFT_POV) && (size_t)o.ofs + 4 <= df.dwDataSize) {
                    uint32_t c = 0xFFFFFFFFu;
                    memcpy(&dv->state[(size_t)o.ofs], &c, 4);
                }
            dv->unmatched_povs = std::move(new_unmatched_povs);
            dv->unmatched_pov_count = new_pov_count;
            dv->have_format = true;
            if (df.dwFlags & DIDF_RELAXIS) dv->relative = true;
            else if (df.dwFlags & DIDF_ABSAXIS) dv->relative = false;
            dv->queue.clear();
            __atomic_store_n(&dv->queue_len, 0u, __ATOMIC_RELEASE);
        }
        return hr;
    }
    HRESULT WINAPI SetEventNotification(HANDLE ev) override
    {
        Device *dv = v_;
        tt_object *o = nullptr;
        if (ev) {
            tt::Ref r = tt::handle(ev, TT_OBJ_EVENT);
            if (!r) return DIERR_INVALIDPARAM;
            o = r.release();
        }
        tt_object *old = nullptr;
        {
            tt::ScopedLock l(dv->lock);
            if (dv->is_acquired) { l.unlock(); if (o) tt_object_release(o); return DIERR_ACQUIRED; }
            old = dv->notify;
            dv->notify = o;
        }
        if (old) tt_object_release(old);
        return DI_OK;
    }
    HRESULT WINAPI SetCooperativeLevel(HWND h, DWORD flags) override
    {
        Device *dv = v_;
        if (flags & ~(DISCL_EXCLUSIVE | DISCL_NONEXCLUSIVE | DISCL_FOREGROUND | DISCL_BACKGROUND | DISCL_NOWINKEY)) return DIERR_INVALIDPARAM;
        if (!(flags & DISCL_EXCLUSIVE) == !(flags & DISCL_NONEXCLUSIVE)) return DIERR_INVALIDPARAM;
        if (!(flags & DISCL_FOREGROUND) == !(flags & DISCL_BACKGROUND)) return DIERR_INVALIDPARAM;
        if ((flags & DISCL_NOWINKEY) && !(flags & DISCL_FOREGROUND)) return DIERR_INVALIDPARAM;
        if (h) {
            typedef HWND (WINAPI *anc_t)(HWND, UINT);
            static void *anc_slot;
            if (!valid_hwnd(h)) return E_HANDLE_;
            auto anc = (anc_t)tt_cached_builtin(&anc_slot, "user32", "GetAncestor");
            if (!anc || anc(h, 2 /* GA_ROOT */) != h) return E_HANDLE_;
        } else if (flags & (DISCL_FOREGROUND | DISCL_EXCLUSIVE)) return E_HANDLE_;
        if (dv->d.kind == KBD && dv->version == 0x500 && (flags & DISCL_EXCLUSIVE)) return DIERR_INVALIDPARAM;
        if (dv->d.kind != JOY && (flags & (DISCL_EXCLUSIVE | DISCL_BACKGROUND)) == (DISCL_EXCLUSIVE | DISCL_BACKGROUND)) return DIERR_UNSUPPORTED;
        tt::ScopedLock l(dv->lock);
        if (dv->is_acquired) return DIERR_ACQUIRED;
        __atomic_store_n(&dv->hwnd, h, __ATOMIC_RELEASE);
        __atomic_store_n(&dv->coop, flags, __ATOMIC_RELEASE);
        return DI_OK;
    }
    HRESULT WINAPI GetObjectInfo(DIDEVICEOBJECTINSTANCE_T<C> *o, DWORD obj, DWORD how) override
    {
        DWORD sz = 0;
        if (!o || !tt_peek_copy(&sz, &o->dwSize, sizeof sz)) return E_POINTER_;
        if (sz != sizeof(*o) && sz != objinst_dx3<C>()) return DIERR_INVALIDPARAM;
        if (!tt_mem_writable(o, sz)) return E_POINTER_;
        if (how == DIPH_DEVICE || how > DIPH_BYUSAGE) return DIERR_INVALIDPARAM;
        if (how == DIPH_BYUSAGE && v_->d.kind != JOY) return DIERR_UNSUPPORTED;
        int i;
        dobj copy;
        {
            tt::SysvScopedLock l(v_->lock);
            i = v_->find_obj(how, obj);
            if (i >= 0) copy = v_->objs[(size_t)i];
        }
        if (i < 0) return DIERR_NOTFOUND;
        DIDEVICEOBJECTINSTANCE_T<C> tmp{};
        fill_obj(&tmp, copy, sz);
        if (!tt_poke_copy(o, &tmp, sz)) return E_POINTER_;
        return DI_OK;
    }
    HRESULT WINAPI GetDeviceInfo(DIDEVICEINSTANCE_T<C> *d) override
    {
        DWORD sz = 0;
        if (!d || !tt_peek_copy(&sz, &d->dwSize, sizeof sz)) return E_POINTER_;
        if (sz != sizeof(*d) && sz != devinst_dx3<C>()) return DIERR_INVALIDPARAM;
        if (!tt_mem_writable(d, sz)) return E_POINTER_;
        std::string inst_snap;
        bool ok;
        {
            tt::SysvScopedLock l(v_->lock);
            ok = tt::try_str_reserve(inst_snap, v_->d.inst_name.size());
            if (ok) inst_snap = v_->d.inst_name;
        }
        if (!ok) return DIERR_OUTOFMEMORY;
        DIDEVICEINSTANCE_T<C> tmp{};
        fill_instance(&tmp, sz, v_->d, v_->version, inst_snap.c_str());
        if (!tt_poke_copy(d, &tmp, sz)) return E_POINTER_;
        return DI_OK;
    }
    HRESULT WINAPI RunControlPanel(HWND h, DWORD flags) override
    {
        if (h && !valid_hwnd(h)) return E_HANDLE_;
        return flags ? DIERR_INVALIDPARAM : DI_OK;
    }
    HRESULT WINAPI Initialize(HINSTANCE inst, DWORD ver, const GUID *g) override
    {
        if (!inst) return DIERR_INVALIDPARAM;
        if (!ver) return DIERR_NOTINITIALIZED;
        GUID gid{};
        if (!g || !tt_peek_copy(&gid, g, sizeof(GUID))) return E_POINTER_;
        if (gid == v_->d.instance || gid == v_->d.product) return DI_OK;
        if (v_->d.kind == MOUSE && (gid == GUID_SysMouse || gid == GUID_SysMouseEm || gid == GUID_SysMouseEm2)) return DI_OK;
        if (v_->d.kind == KBD && (gid == GUID_SysKeyboard || gid == GUID_SysKeyboardEm || gid == GUID_SysKeyboardEm2)) return DI_OK;
        return DIERR_DEVICENOTREG;
    }
    HRESULT WINAPI CreateEffect(const GUID *g, const DIEFFECT_ *e, IDirectInputEffect **out, tt::IUnknown *outer) override;
    HRESULT WINAPI EnumEffects(enum_effects_cb<C> cb, void *ctx, DWORD type) override;
    HRESULT WINAPI GetEffectInfo(DIEFFECTINFO_T<C> *info, const GUID *g) override;
    HRESULT WINAPI GetForceFeedbackState(DWORD *out) override;
    HRESULT WINAPI SendForceFeedbackCommand(DWORD cmd) override;
    HRESULT WINAPI EnumCreatedEffectObjects(BOOL (WINAPI *cb)(IDirectInputEffect *, void *), void *ctx, DWORD flags) override
    {
        if (!cb || !tt_code_callable((const void *)cb) || flags) return DIERR_INVALIDPARAM;
        struct EffEnumState {
            std::vector<Effect *> list;
            size_t idx = 0;
            static void drop(void *p)
            {
                auto *st = static_cast<EffEnumState *>(p);
                for (size_t i = st->idx; i < st->list.size(); i++) st->list[i]->Release();
                delete st;
            }
        };
        auto *st = new (std::nothrow) EffEnumState();
        if (!st) return DIERR_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(v_->lock);
            if (!tt::try_vec_grow(st->list, v_->effects.size())) {
                l.unlock();
                delete st;
                return DIERR_OUTOFMEMORY;
            }
            for (Effect *e : v_->effects) if (e->try_addref()) st->list.push_back(e);
        }
        tt::UnwindUndo undo(st, EffEnumState::drop);
        HRESULT hr = DI_OK;
        bool stop = false;
        while (st->idx < st->list.size()) {
            Effect *e = st->list[st->idx];
            if (!stop) {
                if (!tt_code_callable((const void *)cb)) { hr = DIERR_INVALIDPARAM; stop = true; }
                else {
                    BOOL cont;
                    { tt::AppCall app; cont = cb(e, ctx); }
                    if (cont == DIENUM_STOP) stop = true;
                }
            }
            st->idx++;
            e->Release();
        }
        undo.end();
        delete st;
        return hr;
    }
    HRESULT WINAPI Escape(DIEFFESCAPE_ *p) override { return Effect::validate_escape(p); }
    HRESULT WINAPI TT_NOSP Poll() override
    {
        Device *dv = v_;
        if (__builtin_expect(!__atomic_load_n(&dv->lost, __ATOMIC_ACQUIRE) &&
                             __atomic_load_n(&dv->is_acquired, __ATOMIC_ACQUIRE) &&
                             dv->foreground_ok_atomic(), 1))
            return DI_NOEFFECT;
        HRESULT hr = dv->handle_input_lost();
        return hr ? hr : DI_NOEFFECT;                         /* event-driven devices need no polling */
    }
    HRESULT WINAPI TT_NOSP SendDeviceData(DWORD size, const DIDEVICEOBJECTDATA_ *rgdod, DWORD *inout, DWORD flags) override
    {
        if (!inout || (flags & ~DISDD_CONTINUE) || (size != sizeof(DIDEVICEOBJECTDATA_) && size != OBJDATA_DX3))
            return DIERR_INVALIDPARAM;
        NTSTATUS pst = 0;
        DWORD count = 0;
        if (!tt_probe_write_range(inout, sizeof(DWORD), &pst) || !tt_peek_copy(&count, inout, sizeof(DWORD)))
            return E_POINTER_;
        /* Preserve test_h17_hiddc_1440.c:222 contract: NULL rgdod with count > 0 reaches DIERR_UNSUPPORTED with *inout = 0. */
        if (count > 0 && rgdod) {
            size_t total = 0;
            if (!tt::checked_mul((size_t)count, (size_t)size, &total) || !tt_probe_read_range(rgdod, total, &pst))
                return E_POINTER_;
        }
        HRESULT hr = __atomic_load_n(&v_->is_acquired, __ATOMIC_ACQUIRE) ? DI_OK : DIERR_NOTACQUIRED;
        if (!hr) {
            if (!tt_poke(inout, (DWORD)0)) return E_POINTER_;
            hr = count == 0 ? DI_OK : DIERR_UNSUPPORTED;      /* 0 items succeeds; no output reports (LEDs) */
        }
        return hr;
    }
    static bool ffe_open_path(const C *name, std::u16string &wpath)
    {
        if (!name) return false;
        if constexpr (sizeof(C) == 2) {
            return tt_probe_copy_wstr((const WCHAR *)name, wpath) && !wpath.empty();
        } else {
            std::string s;
            if (!tt_probe_copy_astr((const char *)name, s) || s.empty()) return false;
            WCHAR *w = tt_acp2w(s.c_str(), -1);
            if (!w) return false;
            wpath.assign((const char16_t *)w);
            free(w);
            return !wpath.empty();
        }
    }
    HRESULT WINAPI EnumEffectsInFile(const C *fileName, void *cb_raw, void *pvRef, DWORD flags) override
    {
        /* Win11 26100 (S146-OPEN-8 / S146-RP-11): NULL fileName returns DIERR_INVALIDPARAM (0x80070057). */
        if (!fileName) return DIERR_INVALIDPARAM;
        if (!cb_raw || !tt_code_callable(cb_raw) || (flags & ~DIFEF_MODIFYIFNEEDED))
            return DIERR_INVALIDPARAM;
        typedef HANDLE (WINAPI *cf_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        static void *s_cf, *s_ch;
        auto pCf = (cf_t)tt_cached_builtin(&s_cf, "kernel32", "CreateFileW");
        auto pCh = (ch_t)tt_cached_builtin(&s_ch, "kernel32", "CloseHandle");
        if (!pCf || !pCh) return DIERR_GENERIC;
        HANDLE fh = INVALID_HANDLE_VALUE;
        {
            std::u16string wpath;
            if (!ffe_open_path(fileName, wpath)) return E_POINTER_;
            fh = pCf((LPCWSTR)wpath.c_str(), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */,
                     nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        }
        if (fh == INVALID_HANDLE_VALUE) {
            DWORD e = tt_get_last_error();
            /* Win11 26100 (S150-RP-09): preserve ERROR_PATH_NOT_FOUND (0x80070003) vs ERROR_FILE_NOT_FOUND (DIERR_NOTFOUND = 0x80070002). */
            return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : DIERR_GENERIC;
        }
        struct ParsedEff {
            GUID guid{};
            char name[260] = {};
            DIEFFECT_ eff{};
            DIENVELOPE_ env{};
            bool has_env = false;
            std::vector<DWORD> axes;
            std::vector<LONG> dirs;
            std::vector<uint8_t> spec;
        };
        auto *effects = new (std::nothrow) std::vector<ParsedEff>();
        if (!effects) { pCh(fh); return DIERR_OUTOFMEMORY; }
        /* Scope raw so its buffer is destroyed before any guest callback AppCall. */
        {
            std::vector<uint8_t> raw;
            auto *chunk = (uint8_t *)malloc(65536u);
            if (!chunk) { delete effects; pCh(fh); return DIERR_OUTOFMEMORY; }
            bool read_ok = true;
            bool read_oom = false;
            for (;;) {
                DWORD got = 0;
                if (!tt_file_read_host(fh, chunk, 65536u, &got, nullptr)) { read_ok = false; break; }
                if (got == 0) break;
                size_t need = 0;
                if (!tt::checked_add(raw.size(), (size_t)got, &need) || !tt::try_vec_grow(raw, need)) {
                    read_oom = true;
                    break;
                }
                raw.insert(raw.end(), chunk, chunk + got);
            }
            free(chunk);
            pCh(fh);
            if (read_oom) { delete effects; return DIERR_OUTOFMEMORY; }
            if (!read_ok) { delete effects; return DIERR_GENERIC; }
            if (raw.size() < 12) { delete effects; return DIERR_INVALIDPARAM; }
            if (memcmp(raw.data(), "RIFF", 4) != 0 || memcmp(raw.data() + 8, "FORC", 4) != 0) {
                delete effects;
                return DIERR_INVALIDPARAM;
            }
            uint32_t riff_sz = tt_rd32_le(raw.data() + 4);
            if (riff_sz < 4) { delete effects; return DIERR_INVALIDPARAM; }

            /* Standard Win11 RIFF FORC layout has a 16-byte format GUID at offset 12..27 followed by
             * LIST/efct entries; also retain support for direct LIST/efcl/eff containers at offset 12. */
            bool is_legacy_list = (raw.size() >= 16 && memcmp(raw.data() + 12, "LIST", 4) == 0);
            if (is_legacy_list) {
                uint64_t riff_end = (uint64_t)riff_sz + 8ull;
                if (riff_end > (uint64_t)raw.size()) { delete effects; return (HRESULT)0x8007001Bu; }
                size_t file_end = (size_t)riff_end;
                bool parse_oom = false;

                auto parse_efct_list = [&](const uint8_t *p, size_t len) -> bool {
                    ParsedEff pe{};
                    bool has_data = false;
                    size_t pos = 0;
                    while (pos + 8 <= len) {
                        const uint8_t *cid = p + pos;
                        uint32_t csz = tt_rd32_le(p + pos + 4);
                        pos += 8;
                        if (csz > len - pos) return false;
                        if (memcmp(cid, "data", 4) == 0) {
                            if (csz < 56) return false;
                            memcpy(&pe.guid, p + pos, 16);
                            pe.eff.dwSize = sizeof(DIEFFECT_);
                            pe.eff.dwFlags = tt_rd32_le(p + pos + 16);
                            pe.eff.dwDuration = tt_rd32_le(p + pos + 20);
                            pe.eff.dwSamplePeriod = tt_rd32_le(p + pos + 24);
                            pe.eff.dwGain = tt_rd32_le(p + pos + 28);
                            pe.eff.dwTriggerButton = tt_rd32_le(p + pos + 32);
                            pe.eff.dwTriggerRepeatInterval = tt_rd32_le(p + pos + 36);
                            pe.eff.cAxes = tt_rd32_le(p + pos + 40);
                            pe.eff.cbTypeSpecificParams = tt_rd32_le(p + pos + 44);
                            pe.eff.dwStartDelay = tt_rd32_le(p + pos + 48);
                            uint32_t env_flag = tt_rd32_le(p + pos + 52);
                            if (env_flag > 1u) return false;
                            size_t off = 56;
                            if (env_flag) {
                                if (off + sizeof(DIENVELOPE_) > csz) return false;
                                memcpy(&pe.env, p + pos + off, sizeof(DIENVELOPE_));
                                if (pe.env.dwSize != sizeof(DIENVELOPE_)) return false;
                                pe.has_env = true;
                                off += sizeof(DIENVELOPE_);
                            }
                            size_t ax_bytes = 0, dir_bytes = 0;
                            if (!tt::checked_mul((size_t)pe.eff.cAxes, sizeof(DWORD), &ax_bytes) ||
                                !tt::checked_mul((size_t)pe.eff.cAxes, sizeof(LONG), &dir_bytes) ||
                                ax_bytes > csz - off) return false;
                            if (ax_bytes && !tt::try_vec_grow(pe.axes, pe.eff.cAxes)) { parse_oom = true; return false; }
                            pe.axes.resize(pe.eff.cAxes);
                            if (ax_bytes) memcpy(pe.axes.data(), p + pos + off, ax_bytes);
                            off += ax_bytes;
                            if (dir_bytes > csz - off) return false;
                            if (dir_bytes && !tt::try_vec_grow(pe.dirs, pe.eff.cAxes)) { parse_oom = true; return false; }
                            pe.dirs.resize(pe.eff.cAxes);
                            if (dir_bytes) memcpy(pe.dirs.data(), p + pos + off, dir_bytes);
                            off += dir_bytes;
                            if (pe.eff.cbTypeSpecificParams > csz - off) return false;
                            if (pe.eff.cbTypeSpecificParams && !tt::try_vec_grow(pe.spec, pe.eff.cbTypeSpecificParams)) { parse_oom = true; return false; }
                            pe.spec.resize(pe.eff.cbTypeSpecificParams);
                            if (pe.eff.cbTypeSpecificParams) memcpy(pe.spec.data(), p + pos + off, pe.eff.cbTypeSpecificParams);
                            has_data = true;
                        } else if (memcmp(cid, "name", 4) == 0) {
                            size_t n = std::min<size_t>(csz, sizeof(pe.name) - 1);
                            if (n) memcpy(pe.name, p + pos, n);
                            pe.name[n] = 0;
                        }
                        size_t pad = ((csz & 1u) && (csz < len - pos)) ? 1u : 0u;
                        pos += (size_t)csz + pad;
                    }
                    if (has_data) {
                        size_t need = 0;
                        if (!tt::checked_add(effects->size(), (size_t)1, &need) || !tt::try_vec_grow(*effects, need)) {
                            parse_oom = true;
                            return false;
                        }
                        effects->push_back(std::move(pe));
                    }
                    return true;
                };

                bool riff_ok = true;
                size_t pos = 12;
                while (pos + 8 <= file_end) {
                    const uint8_t *cid = raw.data() + pos;
                    uint32_t csz = tt_rd32_le(raw.data() + pos + 4);
                    pos += 8;
                    if (csz > file_end - pos) { riff_ok = false; break; }
                    if (memcmp(cid, "LIST", 4) == 0) {
                        if (csz < 4) { riff_ok = false; break; }
                        if (memcmp(raw.data() + pos, "efct", 4) == 0 || memcmp(raw.data() + pos, "eff ", 4) == 0) {
                            if (!parse_efct_list(raw.data() + pos + 4, csz - 4)) { riff_ok = false; break; }
                        } else if (memcmp(raw.data() + pos, "efcs", 4) == 0 || memcmp(raw.data() + pos, "efcl", 4) == 0) {
                            size_t sp = pos + 4, send = pos + csz;
                            while (sp + 8 <= send) {
                                uint32_t sub_sz = tt_rd32_le(raw.data() + sp + 4);
                                sp += 8;
                                if (sub_sz > send - sp) { riff_ok = false; break; }
                                if (memcmp(raw.data() + sp - 8, "LIST", 4) == 0) {
                                    if (sub_sz < 4) { riff_ok = false; break; }
                                    if (memcmp(raw.data() + sp, "efct", 4) == 0 || memcmp(raw.data() + sp, "eff ", 4) == 0) {
                                        if (!parse_efct_list(raw.data() + sp + 4, sub_sz - 4)) { riff_ok = false; break; }
                                    }
                                }
                                size_t spad = ((sub_sz & 1u) && (sub_sz < send - sp)) ? 1u : 0u;
                                sp += (size_t)sub_sz + spad;
                            }
                            if (!riff_ok) break;
                        }
                    }
                    size_t pad = ((csz & 1u) && (csz < file_end - pos)) ? 1u : 0u;
                    pos += (size_t)csz + pad;
                }
                if (!riff_ok) { delete effects; return parse_oom ? DIERR_OUTOFMEMORY : DIERR_INVALIDPARAM; }
            } else {
                /* Win11 26100 (S150-RP-09 / F32 #123): FORC header requires 16-byte GUID at offset 12..27. */
                if (raw.size() < 28) {
                    delete effects;
                    return ((uint64_t)riff_sz + 8ull > (uint64_t)raw.size()) ? (HRESULT)0x8007001Bu : DIERR_INVALIDPARAM;
                }
                if (memcmp(raw.data() + 12, &GUID_FORC_File, 16) != 0) {
                    delete effects;
                    return DIERR_INVALIDPARAM;
                }
                size_t pos = 28;
                while (pos + 8 <= raw.size()) {
                    const uint8_t *cid = raw.data() + pos;
                    uint32_t csz = tt_rd32_le(raw.data() + pos + 4);
                    uint64_t next_pos = (uint64_t)pos + 8ull + (uint64_t)csz + (uint64_t)(csz & 1u);
                    if (memcmp(cid, "LIST", 4) != 0) {
                        if (next_pos <= (uint64_t)pos || next_pos > (uint64_t)raw.size()) break;
                        pos = (size_t)next_pos;
                        continue;
                    }
                    if (pos + 12 > raw.size()) break;
                    if (memcmp(raw.data() + pos + 8, "efct", 4) != 0) {
                        if (next_pos <= (uint64_t)pos || next_pos > (uint64_t)raw.size()) break;
                        pos = (size_t)next_pos;
                        continue;
                    }
                    size_t p = pos + 12;
                    if (raw.size() - p < 140u) { delete effects; return (HRESULT)0x8007001Bu; }
                    ParsedEff pe{};
                    memcpy(pe.name, raw.data() + p, 64);
                    pe.name[64] = 0;
                    const uint8_t *eb = raw.data() + p + 64;
                    uint32_t eff_dwSize = tt_rd32_le(eb + 0);
                    if (eff_dwSize != 56u && eff_dwSize != 52u) { delete effects; return DIERR_INVALIDPARAM; }
                    pe.eff.dwSize = sizeof(DIEFFECT_);
                    pe.eff.dwFlags = tt_rd32_le(eb + 4);
                    pe.eff.dwDuration = tt_rd32_le(eb + 8);
                    pe.eff.dwSamplePeriod = tt_rd32_le(eb + 12);
                    pe.eff.dwGain = tt_rd32_le(eb + 16);
                    pe.eff.dwTriggerButton = tt_rd32_le(eb + 20);
                    pe.eff.dwTriggerRepeatInterval = tt_rd32_le(eb + 24);
                    pe.eff.cAxes = tt_rd32_le(eb + 28);
                    uint32_t env_ptr = tt_rd32_le(eb + 40);
                    pe.eff.cbTypeSpecificParams = tt_rd32_le(eb + 44);
                    pe.eff.dwStartDelay = (eff_dwSize == 56u) ? tt_rd32_le(eb + 52) : 0u;
                    memcpy(&pe.guid, raw.data() + p + 120, 16);

                    size_t q = p + 140u;
                    bool ok_eff = true;
                    auto take_data = [&](size_t want, const uint8_t **out_ptr) -> bool {
                        if (q > raw.size() || raw.size() - q < 8u) return false;
                        if (memcmp(raw.data() + q, "data", 4) != 0) return false;
                        uint32_t dsz = tt_rd32_le(raw.data() + q + 4);
                        q += 8u;
                        if ((size_t)dsz != want || (size_t)dsz > raw.size() - q) return false;
                        *out_ptr = raw.data() + q;
                        size_t pad = ((dsz & 1u) && ((size_t)dsz < raw.size() - q)) ? 1u : 0u;
                        q += (size_t)dsz + pad;
                        return true;
                    };
                    if (env_ptr != 0) {
                        const uint8_t *ep = nullptr;
                        if (!take_data(sizeof(DIENVELOPE_), &ep)) {
                            ok_eff = false;
                        } else {
                            memcpy(&pe.env, ep, sizeof(DIENVELOPE_));
                            if (pe.env.dwSize != sizeof(DIENVELOPE_)) ok_eff = false;
                            else pe.has_env = true;
                        }
                    }
                    if (ok_eff && pe.eff.cAxes > 0) {
                        size_t ax_bytes = 0, dir_bytes = 0;
                        const uint8_t *ap = nullptr, *dp = nullptr;
                        if (!tt::checked_mul((size_t)pe.eff.cAxes, sizeof(DWORD), &ax_bytes) ||
                            !tt::checked_mul((size_t)pe.eff.cAxes, sizeof(LONG), &dir_bytes) ||
                            !take_data(ax_bytes, &ap) || !take_data(dir_bytes, &dp)) {
                            ok_eff = false;
                        } else {
                            if (!tt::try_vec_grow(pe.axes, pe.eff.cAxes) || !tt::try_vec_grow(pe.dirs, pe.eff.cAxes)) {
                                delete effects;
                                return DIERR_OUTOFMEMORY;
                            }
                            pe.axes.resize(pe.eff.cAxes);
                            memcpy(pe.axes.data(), ap, ax_bytes);
                            pe.dirs.resize(pe.eff.cAxes);
                            memcpy(pe.dirs.data(), dp, dir_bytes);
                        }
                    }
                    if (ok_eff && pe.eff.cbTypeSpecificParams > 0) {
                        const uint8_t *sp = nullptr;
                        if (!take_data((size_t)pe.eff.cbTypeSpecificParams, &sp)) {
                            ok_eff = false;
                        } else {
                            if (!tt::try_vec_grow(pe.spec, pe.eff.cbTypeSpecificParams)) {
                                delete effects;
                                return DIERR_OUTOFMEMORY;
                            }
                            pe.spec.resize(pe.eff.cbTypeSpecificParams);
                            memcpy(pe.spec.data(), sp, pe.eff.cbTypeSpecificParams);
                        }
                    }
                    if (ok_eff) {
                        size_t need = 0;
                        if (!tt::checked_add(effects->size(), (size_t)1, &need) || !tt::try_vec_grow(*effects, need)) {
                            delete effects;
                            return DIERR_OUTOFMEMORY;
                        }
                        effects->push_back(std::move(pe));
                    }
                    if (next_pos < (uint64_t)q || next_pos > (uint64_t)raw.size()) break;
                    pos = (size_t)next_pos;
                }
            }
        }

        tt::UnwindUndo eff_undo(effects, [](void *p) { delete static_cast<std::vector<ParsedEff> *>(p); });
        auto cb = (enum_effects_file_cb)cb_raw;
        for (auto &pe : *effects) {
            pe.eff.rgdwAxes = pe.axes.empty() ? nullptr : pe.axes.data();
            pe.eff.rglDirection = pe.dirs.empty() ? nullptr : pe.dirs.data();
            pe.eff.lpEnvelope = pe.has_env ? &pe.env : nullptr;
            pe.eff.lpvTypeSpecificParams = pe.spec.empty() ? nullptr : pe.spec.data();
            DIFILEEFFECT_ fe{};
            fe.dwSize = sizeof(DIFILEEFFECT_);
            fe.GuidEffect = pe.guid;
            fe.lpDiEffect = &pe.eff;
            memcpy(fe.szFriendlyName, pe.name, sizeof(fe.szFriendlyName));
            BOOL cont = DIENUM_CONTINUE;
            { tt::AppCall app; cont = cb(&fe, pvRef); }
            if (cont == DIENUM_STOP) break;
        }
        eff_undo.end();
        delete effects;
        return DI_OK;
    }
    HRESULT WINAPI WriteEffectToFile(const C *fileName, DWORD dwEntries, void *rgFileEffects, DWORD flags) override
    {
        if (!fileName) return E_POINTER_;
        if (flags & ~DIFEF_INCLUDENONSTANDARD) return DIERR_INVALIDPARAM;
        if (dwEntries > 0 && !rgFileEffects) return E_POINTER_;
        std::u16string wpath;
        if (!ffe_open_path(fileName, wpath)) return E_POINTER_;
        NTSTATUS pst = 0;
        size_t arr_bytes = 0;
        if (dwEntries > 0) {
            if (!tt::checked_mul((size_t)dwEntries, sizeof(DIFILEEFFECT_), &arr_bytes) ||
                !tt_probe_read_range(rgFileEffects, arr_bytes, &pst))
                return E_POINTER_;
        }
        auto append_bytes = [](std::vector<uint8_t> &v, const void *p, size_t n) -> bool {
            if (!n) return true;
            size_t need = 0;
            if (!tt::checked_add(v.size(), n, &need) || !tt::try_vec_grow(v, need)) return false;
            v.insert(v.end(), (const uint8_t *)p, (const uint8_t *)p + n);
            return true;
        };
        auto append_u32 = [&](std::vector<uint8_t> &v, uint32_t x) -> bool {
            uint8_t b[4]; tt_wr32_le(b, x); return append_bytes(v, b, 4);
        };
        auto append_zero = [&](std::vector<uint8_t> &v) -> bool {
            uint8_t z = 0; return append_bytes(v, &z, 1);
        };
        std::vector<uint8_t> body;
        for (DWORD i = 0; i < dwEntries; i++) {
            DIFILEEFFECT_ fe{};
            if (!tt_peek_copy(&fe, (const uint8_t *)rgFileEffects + (size_t)i * sizeof(DIFILEEFFECT_), sizeof fe))
                return E_POINTER_;
            if (fe.dwSize != sizeof(DIFILEEFFECT_) || !fe.lpDiEffect) return DIERR_INVALIDPARAM;
            DWORD eff_sz = 0;
            if (!tt_probe_read_val(&fe.lpDiEffect->dwSize, &eff_sz, &pst)) return E_POINTER_;
            if (eff_sz != sizeof(DIEFFECT_) && eff_sz != EFFECT_DX5) return DIERR_INVALIDPARAM;
            DIEFFECT_ eff{};
            if (!tt_peek_copy(&eff, fe.lpDiEffect, eff_sz)) return E_POINTER_;
            DIENVELOPE_ env{};
            bool has_env = false;
            if (eff.lpEnvelope) {
                if (!tt_probe_read_val(eff.lpEnvelope, &env, &pst)) return E_POINTER_;
                if (env.dwSize != sizeof(DIENVELOPE_)) return DIERR_INVALIDPARAM;
                has_env = true;
            }
            size_t ax_bytes = 0, dir_bytes = 0;
            if (!tt::checked_mul((size_t)eff.cAxes, sizeof(DWORD), &ax_bytes) ||
                !tt::checked_mul((size_t)eff.cAxes, sizeof(LONG), &dir_bytes))
                return DIERR_INVALIDPARAM;
            std::vector<uint8_t> ax_buf, dir_buf, spec_buf;
            if (ax_bytes) {
                if (!eff.rgdwAxes || !tt_probe_read_range(eff.rgdwAxes, ax_bytes, &pst)) return E_POINTER_;
                if (!tt::try_vec_grow(ax_buf, ax_bytes)) return DIERR_OUTOFMEMORY;
                ax_buf.resize(ax_bytes);
                if (!tt_peek_copy(ax_buf.data(), eff.rgdwAxes, ax_bytes)) return E_POINTER_;
            }
            if (dir_bytes) {
                if (!eff.rglDirection || !tt_probe_read_range(eff.rglDirection, dir_bytes, &pst)) return E_POINTER_;
                if (!tt::try_vec_grow(dir_buf, dir_bytes)) return DIERR_OUTOFMEMORY;
                dir_buf.resize(dir_bytes);
                if (!tt_peek_copy(dir_buf.data(), eff.rglDirection, dir_bytes)) return E_POINTER_;
            }
            if (eff.cbTypeSpecificParams) {
                if (!eff.lpvTypeSpecificParams || !tt_probe_read_range(eff.lpvTypeSpecificParams, eff.cbTypeSpecificParams, &pst))
                    return E_POINTER_;
                if (!tt::try_vec_grow(spec_buf, eff.cbTypeSpecificParams)) return DIERR_OUTOFMEMORY;
                spec_buf.resize(eff.cbTypeSpecificParams);
                if (!tt_peek_copy(spec_buf.data(), eff.lpvTypeSpecificParams, eff.cbTypeSpecificParams))
                    return E_POINTER_;
            }
            std::vector<uint8_t> list_body;
            auto append_data_chunk = [&](const void *p, size_t n) -> HRESULT {
                if constexpr (sizeof(size_t) > 4) { if ((uint64_t)n > UINT32_MAX) return DIERR_INVALIDPARAM; }
                if (!append_bytes(list_body, "data", 4) ||
                    !append_u32(list_body, (uint32_t)n) ||
                    !append_bytes(list_body, p, n) ||
                    ((n & 1u) && !append_zero(list_body)))
                    return DIERR_OUTOFMEMORY;
                return DI_OK;
            };
            if (!append_bytes(list_body, "efct", 4)) return DIERR_OUTOFMEMORY;
            char name64[64] = {};
            size_t nlen = strnlen(fe.szFriendlyName, sizeof(name64) - 1);
            if (nlen) memcpy(name64, fe.szFriendlyName, nlen);
            /* 56-byte 32-bit DIEFFECT wire block matching Win11 dinput8 .ffe format. */
            if (!append_bytes(list_body, name64, sizeof(name64)) ||
                !append_u32(list_body, eff_sz == sizeof(DIEFFECT_) ? 56u : 52u) ||
                !append_u32(list_body, eff.dwFlags) ||
                !append_u32(list_body, eff.dwDuration) ||
                !append_u32(list_body, eff.dwSamplePeriod) ||
                !append_u32(list_body, eff.dwGain) ||
                !append_u32(list_body, eff.dwTriggerButton) ||
                !append_u32(list_body, eff.dwTriggerRepeatInterval) ||
                !append_u32(list_body, eff.cAxes) ||
                !append_u32(list_body, eff.cAxes ? 1u : 0u) ||
                !append_u32(list_body, eff.cAxes ? 1u : 0u) ||
                !append_u32(list_body, has_env ? 1u : 0u) ||
                !append_u32(list_body, eff.cbTypeSpecificParams) ||
                !append_u32(list_body, eff.cbTypeSpecificParams ? 1u : 0u) ||
                !append_u32(list_body, eff_sz == sizeof(DIEFFECT_) ? eff.dwStartDelay : 0u) ||
                !append_bytes(list_body, &fe.GuidEffect, 16) ||
                !append_u32(list_body, 0u))
                return DIERR_OUTOFMEMORY;
            if (has_env) {
                HRESULT chr = append_data_chunk(&env, sizeof(DIENVELOPE_));
                if (chr != DI_OK) return chr;
            }
            if (eff.cAxes) {
                HRESULT chr = append_data_chunk(ax_buf.data(), ax_buf.size());
                if (chr != DI_OK) return chr;
                chr = append_data_chunk(dir_buf.data(), dir_buf.size());
                if (chr != DI_OK) return chr;
            }
            if (eff.cbTypeSpecificParams) {
                HRESULT chr = append_data_chunk(spec_buf.data(), spec_buf.size());
                if (chr != DI_OK) return chr;
            }
            if constexpr (sizeof(size_t) > 4) { if ((uint64_t)list_body.size() > UINT32_MAX) return DIERR_INVALIDPARAM; }

            if (!append_bytes(body, "LIST", 4) ||
                !append_u32(body, (uint32_t)list_body.size()) ||
                !append_bytes(body, list_body.data(), list_body.size()) ||
                ((list_body.size() & 1u) && !append_zero(body)))
                return DIERR_OUTOFMEMORY;
            if ((uint64_t)body.size() > (uint64_t)UINT32_MAX - 20ull) return DIERR_INVALIDPARAM;
        }
        std::vector<uint8_t> out;
        if (!append_bytes(out, "RIFF", 4) ||
            !append_u32(out, (uint32_t)(20u + body.size())) ||
            !append_bytes(out, "FORC", 4) ||
            !append_bytes(out, &GUID_FORC_File, 16) ||
            !append_bytes(out, body.data(), body.size()))
            return DIERR_OUTOFMEMORY;

        typedef HANDLE (WINAPI *cf_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        static void *s_cf, *s_ch;
        auto pCf = (cf_t)tt_cached_builtin(&s_cf, "kernel32", "CreateFileW");
        auto pCh = (ch_t)tt_cached_builtin(&s_ch, "kernel32", "CloseHandle");
        if (!pCf || !pCh) return DIERR_GENERIC;
        HANDLE fh = pCf((LPCWSTR)wpath.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                        2u /* CREATE_ALWAYS */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (fh == INVALID_HANDLE_VALUE) {
            DWORD e = tt_get_last_error();
            return (HRESULT)(0x80070000u | (e & 0xFFFFu));
        }
        size_t off = 0;
        bool ok = true;
        while (off < out.size()) {
            DWORD chunk_sz = (DWORD)std::min<size_t>(out.size() - off, 65536u);
            DWORD wrote = 0;
            if (!tt_file_write_host(fh, out.data() + off, chunk_sz, &wrote, nullptr) || wrote == 0) { ok = false; break; }
            off += wrote;
        }
        pCh(fh);
        return ok ? DI_OK : DIERR_GENERIC;
    }
    HRESULT WINAPI BuildActionMap(void *m, const C *u, DWORD f) override
    {
        if (!m) return E_POINTER_;
        if ((f & ~(DIDBAM_HWDEFAULTS | DIDBAM_INITIALIZE | DIDBAM_PRESERVE)) || (f & (f - 1)))
            return DIERR_INVALIDPARAM;
        NTSTATUS pst = 0;
        DIACTIONFORMAT_T<C> af_snap;
        if (!tt_probe_read_val((const DIACTIONFORMAT_T<C> *)m, &af_snap, &pst)) return E_POINTER_;
        if (af_snap.dwSize != sizeof(af_snap) || af_snap.dwActionSize != sizeof(DIACTION_T<C>))
            return DIERR_INVALIDPARAM;
        if (af_snap.dwNumActions && !af_snap.rgoAction) return E_POINTER_;
        if ((uint64_t)af_snap.dwNumActions * 4u != af_snap.dwDataSize) return DIERR_INVALIDPARAM;
        std::string uname;
        if (u && !probe_user_str(u, uname)) return E_POINTER_;
        size_t act_bytes = 0;
        if (af_snap.dwNumActions) {
            if (!tt::checked_mul<size_t>(af_snap.dwNumActions, sizeof(DIACTION_T<C>), &act_bytes) ||
                !tt_probe_write_range(af_snap.rgoAction, act_bytes, &pst))
                return E_POINTER_;
        }
        for (DWORD i = 0; i < af_snap.dwNumActions; i++) {
            DIACTION_T<C> a;
            if (!tt_peek_copy(&a, (const uint8_t *)af_snap.rgoAction + (size_t)i * sizeof(a), sizeof(a))) return E_POINTER_;
            if (!a.dwSemantic) return DIERR_INVALIDPARAM;
        }
        if (!tt_probe_write_range((uint8_t *)m + offsetof(DIACTIONFORMAT_T<C>, dwCRC), sizeof(DWORD), &pst))
            return E_POINTER_;
        Device *dv = v_;
        bool mapped = false;
        uint32_t crc = 0;
        crc = tt_crc32_update(crc, &af_snap.guidActionMap, sizeof af_snap.guidActionMap);
        crc = tt_crc32_update(crc, &af_snap.dwGenre, sizeof af_snap.dwGenre);
        crc = tt_crc32_update(crc, &af_snap.dwNumActions, sizeof af_snap.dwNumActions);
        crc = tt_crc32_update(crc, &af_snap.dwBufferSize, sizeof af_snap.dwBufferSize);
        crc = tt_crc32_update(crc, &af_snap.lAxisMin, sizeof af_snap.lAxisMin);
        crc = tt_crc32_update(crc, &af_snap.lAxisMax, sizeof af_snap.lAxisMax);
        {
            std::string map_name;
            if constexpr (sizeof(C) == 1) {
                size_t ml = strnlen(af_snap.tszActionMap, 260);
                map_name.assign(af_snap.tszActionMap, ml);
            } else {
                size_t ml = 0;
                while (ml < 260 && af_snap.tszActionMap[ml]) ml++;
                if (ml) {
                    char *u8 = tt_w2u(af_snap.tszActionMap, (int)ml);
                    if (u8) { map_name.assign(u8); free(u8); }
                }
            }
            if (!map_name.empty()) crc = tt_crc32_update(crc, map_name.data(), map_name.size());
        }
        for (DWORD i = 0; i < af_snap.dwNumActions; i++) {
            DIACTION_T<C> a;
            uint8_t *slot = (uint8_t *)af_snap.rgoAction + (size_t)i * sizeof(a);
            if (!tt_peek_copy(&a, slot, sizeof(a))) return E_POINTER_;
            bool dirty = false;
            if (f & DIDBAM_INITIALIZE) {
                a.dwFlags &= ~DIA_APPNOMAP;
                a.dwHow = DIAH_UNMAPPED;
                dirty = true;
            }
            if (!(a.dwFlags & DIA_APPNOMAP)) {
                DWORD dev_cls = a.dwSemantic & 0xFF000000u;
                if (dv->d.kind == KBD && dev_cls == 0x81000000u) {
                    BYTE dik = (BYTE)(a.dwSemantic & 0xFFu);
                    if (dv->kbd_index[dik] >= 0) {
                        a.guidInstance = dv->d.instance;
                        a.dwObjID = DIDFT_PSHBUTTON | ((DWORD)dik << 8);
                        a.dwHow = DIAH_DEFAULT;
                        mapped = true;
                        dirty = true;
                    }
                } else if (dv->d.kind == MOUSE && dev_cls == 0x82000000u) {
                    DWORD sub = a.dwSemantic & 0x00FFFFFFu;
                    DWORD obj_id = 0;
                    if (sub == 0x00000201u || sub == 0x00008201u) obj_id = DIDFT_RELAXIS | (0 << 8);
                    else if (sub == 0x00000202u || sub == 0x00008202u) obj_id = DIDFT_RELAXIS | (1 << 8);
                    else if (sub == 0x00000203u || sub == 0x00008203u) obj_id = DIDFT_RELAXIS | (2 << 8);
                    else if ((sub & 0xFFFF00u) == 0x000400u) {
                        DWORD btn = sub & 0xFFu;
                        if (btn >= 0x0C && btn < 0x11) obj_id = DIDFT_PSHBUTTON | ((3 + (btn - 0x0C)) << 8);
                    }
                    if (obj_id) {
                        a.guidInstance = dv->d.instance;
                        a.dwObjID = obj_id;
                        a.dwHow = DIAH_DEFAULT;
                        mapped = true;
                        dirty = true;
                    }
                }
            }
            uint32_t app32 = (uint32_t)a.uAppData;
            crc = tt_crc32_update(crc, &app32, sizeof app32);
            crc = tt_crc32_update(crc, &a.dwSemantic, sizeof a.dwSemantic);
            crc = tt_crc32_update(crc, &a.dwFlags, sizeof a.dwFlags);
            if (dirty && !tt_poke_copy(slot, &a, sizeof(a))) return E_POINTER_;
        }
        DWORD out_crc = crc ? crc : 1u;
        if (!tt_poke_copy((uint8_t *)m + offsetof(DIACTIONFORMAT_T<C>, dwCRC), &out_crc, sizeof out_crc))
            return E_POINTER_;
        return mapped ? DI_OK : DI_NOEFFECT;
    }
    HRESULT WINAPI SetActionMap(void *m, const C *u, DWORD f) override
    {
        if (!m) return E_POINTER_;
        if ((f & ~(DIDSAM_NOUSER | DIDSAM_FORCESAVE)) ||
            (f & (DIDSAM_NOUSER | DIDSAM_FORCESAVE)) == (DIDSAM_NOUSER | DIDSAM_FORCESAVE))
            return DIERR_INVALIDPARAM;
        NTSTATUS pst = 0;
        DIACTIONFORMAT_T<C> af_snap;
        if (!tt_probe_read_val((const DIACTIONFORMAT_T<C> *)m, &af_snap, &pst)) return E_POINTER_;
        if (af_snap.dwSize != sizeof(af_snap) || af_snap.dwActionSize != sizeof(DIACTION_T<C>))
            return DIERR_INVALIDPARAM;
        std::string uname;
        if (f & DIDSAM_NOUSER) {
            uname = "";
        } else {
            if (u && !probe_user_str(u, uname)) return E_POINTER_;
            if (uname.empty()) uname = "<default>";
        }
        {
            tt::SysvScopedLock dl(di_lock);
            if (__atomic_load_n(&v_->is_acquired, __ATOMIC_ACQUIRE))
                return DIERR_ACQUIRED;
            owner_set_locked(v_->d.instance, uname);
        }
        return (f & DIDSAM_FORCESAVE) ? DI_SETTINGSNOTSAVED : DI_OK;
    }
    HRESULT WINAPI GetImageInfo(void *p) override
    {
        if (!p) return E_POINTER_;
        NTSTATUS pst = 0;
        DIDEVICEIMAGEINFOHEADER_T<C> hdr{};
        if (!tt_probe_read_val((const DIDEVICEIMAGEINFOHEADER_T<C> *)p, &hdr, &pst) ||
            !tt_probe_write_range(p, sizeof hdr, &pst))
            return E_POINTER_;
        if (hdr.dwSize != sizeof(DIDEVICEIMAGEINFOHEADER_T<C>) ||
            hdr.dwSizeImageInfo != sizeof(DIDEVICEIMAGEINFO_T<C>))
            return DIERR_INVALIDPARAM;
        if (hdr.dwBufferSize > 0) {
            if (!hdr.lprgImageInfoArray || !tt_probe_write_range(hdr.lprgImageInfoArray, hdr.dwBufferSize, &pst))
                return E_POINTER_;
        }
        hdr.dwcViews = 0;
        hdr.dwcButtons = (DWORD)v_->n_buttons;
        hdr.dwcAxes = (DWORD)v_->n_axes;
        hdr.dwcPOVs = (DWORD)v_->n_povs;
        hdr.dwBufferUsed = 0;
        return tt_poke_copy(p, &hdr, sizeof hdr) ? DI_OK : E_POINTER_;
    }

    static void fill_instance(DIDEVICEINSTANCE_T<C> *d, DWORD sz, const dev_desc &dd, DWORD version, const char *inst_override = nullptr)
    {
        memset(d, 0, sz);
        d->dwSize = sz;
        d->guidInstance = dd.instance; d->guidProduct = dd.product;
        d->dwDevType = version >= 0x800 ? dd.type8 : dd.type7;
        copy_name(d->tszInstanceName, inst_override ? inst_override : dd.inst_name.c_str(), 260);
        copy_name(d->tszProductName, dd.prod_name.c_str(), 260);
        if (sz >= sizeof(*d)) { d->wUsagePage = dd.page; d->wUsage = dd.usage; }
    }
};

void Device::release()
{
    if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) return;
    bool was, was_lost, excl_mouse, full_gain;
    {
        tt::SysvScopedLock dl(di_lock);
        tt::SysvScopedLock l(lock);
        was = is_acquired; was_lost = lost;
        excl_mouse = was && d.kind == MOUSE && (coop & DISCL_EXCLUSIVE);
        (void)unacquire_locked();                 /* (each effect holds a reference: there are none) */
        /* the controller keeps its gain: full again for the next program, unless another device object works with it */
        full_gain = d.kind == JOY && d.ff && (ff_gain != 10000 || paused || !actuators);
        for (Device *o : acquired) if (o->d.kind == JOY && o->d.joy_id == d.joy_id) full_gain = false;
    }
    if (full_gain) tt_joy_ff_set(d.joy_id, FF_GAIN, 0xFFFF);
    if (excl_mouse) sync_excl_mouse();
    if ((was || was_lost) && version >= 0x800) update_raw_input_for(d.kind, false);
    if (notify) tt_object_release(notify);
    delete w; delete a;
    delete this;
}

Device *make_device(const dev_desc &d, DWORD version)
{
    constexpr size_t dq_chunk = sizeof(DIDEVICEOBJECTDATA_) > 512u ? sizeof(DIDEVICEOBJECTDATA_) : 512u;
    if (!tt::try_alloc_probe(sizeof(Device) + dq_chunk + 16u * sizeof(void *))) return nullptr;
    Device *v = new (std::nothrow) Device();
    if (!v) return nullptr;
    if (!tt::try_str_reserve(v->d.inst_name, d.inst_name.size()) ||
        !tt::try_str_reserve(v->d.prod_name, d.prod_name.size())) {
        delete v;
        return nullptr;
    }
    v->d = d;
    v->version = version;
    if (!v->build_objects()) { delete v; return nullptr; }
    v->number = d.joy_id - 1;
    if (d.kind == JOY) {
        if (!joy_place(d.info, v->place)) { delete v; return nullptr; }
        if (!v->place.empty()) {
            tt_joy_list_buf js;
            std::string jp;
            for (int i = 0; i < js.n; i++)
                if (js[i].id < d.joy_id && joy_product(js[i]) == d.product.d1 && joy_place(js[i], jp) && jp == v->place) v->nth++;
        }
    }
    return v;
}

/* ------------------------------------------------------------------ force feedback */
const struct { const GUID *guid; DWORD type; int ff; int wave; const char *name; } effect_kinds[] = {
    { &GUID_ConstantForce, DIEFT_CONSTANTFORCE, FF_CONSTANT, 0, "Constant Force" },
    { &GUID_RampForce, DIEFT_RAMPFORCE, FF_RAMP, 0, "Ramp Force" },
    { &GUID_Square, DIEFT_PERIODIC, FF_PERIODIC, FF_SQUARE, "Square" },
    { &GUID_Sine, DIEFT_PERIODIC, FF_PERIODIC, FF_SINE, "Sine" },
    { &GUID_Triangle, DIEFT_PERIODIC, FF_PERIODIC, FF_TRIANGLE, "Triangle" },
    { &GUID_SawtoothUp, DIEFT_PERIODIC, FF_PERIODIC, FF_SAW_UP, "Sawtooth Up" },
    { &GUID_SawtoothDown, DIEFT_PERIODIC, FF_PERIODIC, FF_SAW_DOWN, "Sawtooth Down" },
    { &GUID_Spring, DIEFT_CONDITION, FF_SPRING, 0, "Spring" },
    { &GUID_Damper, DIEFT_CONDITION, FF_DAMPER, 0, "Damper" },
    { &GUID_Inertia, DIEFT_CONDITION, FF_INERTIA, 0, "Inertia" },
    { &GUID_Friction, DIEFT_CONDITION, FF_FRICTION, 0, "Friction" },
};
int effect_kind(const GUID &g) { for (size_t i = 0; i < sizeof effect_kinds / sizeof *effect_kinds; i++) if (*effect_kinds[i].guid == g) return (int)i; return -1; }
bool kind_supported(const tt_joy_info &j, int k)
{
    if (!tt_joy_bit(j.ff_bits, effect_kinds[k].ff)) return false;
    return !effect_kinds[k].wave || tt_joy_bit(j.ff_bits, effect_kinds[k].wave);
}
DWORD effect_type_flags(int k)
{
    DWORD t = effect_kinds[k].type | DIEFT_STARTDELAY;
    if (t == (DIEFT_CONDITION | DIEFT_STARTDELAY)) t |= DIEFT_SATURATION | DIEFT_POSNEGCOEFFICIENTS | DIEFT_POSNEGSATURATION | DIEFT_DEADBAND;
    else t |= DIEFT_FFATTACK | DIEFT_FFFADE;
    return t;
}
DWORD specific_size_for(DWORD type, DWORD axes)
{
    switch (type) {
    case DIEFT_CONSTANTFORCE: return sizeof(DICONSTANTFORCE_);
    case DIEFT_RAMPFORCE: return sizeof(DIRAMPFORCE_);
    case DIEFT_PERIODIC: return sizeof(DIPERIODIC_);
    case DIEFT_CONDITION: return sizeof(DICONDITION_) * (axes ? axes : 1);
    }
    return 0;
}

Effect::Effect(Device *d, const GUID &g, DWORD t) : dev(d), guid(g), eff_type(t)
{
    dev->addref();
    p.dwSize = sizeof p; p.dwGain = 10000; p.dwDuration = INFINITE_; p.dwTriggerButton = INFINITE_;
}
bool Effect::attach()
{
    tt::SysvScopedLock l(dev->lock);
    bool ok = tt::try_vec_grow(dev->effects, dev->effects.size() + 1u);
    if (ok) dev->effects.push_back(this);
    return ok;
}
WINAPI __attribute__((noinline, cold)) bool Effect::release_last(Effect *self, LONG *r)
{
    /* Unlink from dev->effects under dev->lock atomically with 1 -> 0 before blocking FF
     * ioctls run in ~Effect(), so no concurrent enumeration/command can revive or double-delete. */
    {
        tt::SysvScopedLock l(self->dev->lock);
        if (!__atomic_compare_exchange_n(&self->refs_, r, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return false;
        for (size_t i = 0; i < self->dev->effects.size(); i++)
            if (self->dev->effects[i] == self) { self->dev->effects[i] = self->dev->effects.back(); self->dev->effects.pop_back(); break; }
    }
    delete self;
    return true;
}
ULONG WINAPI __attribute__((no_stack_protector)) Effect::Release()
{
    LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
    for (;;) {
        if (__builtin_expect(r <= 0, 0)) return 0;
        if (__builtin_expect(r == 1, 0)) {
            if (release_last(this, &r)) return 0;
            continue;
        }
        if (__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return (ULONG)(r - 1);
    }
}
Effect::~Effect()
{
    if (ff_id >= 0) { tt_joy_ff_play(ff_joy, ff_id, 0); tt_joy_ff_erase(ff_joy, ff_id); }
    pthread_mutex_destroy(&ff_lock);
    dev->release();
}
/* DirectInput direction -> evdev. DirectInput's angle is where the force comes from (0 = north, 90 = east), linux/input.h's where
 * it pushes to (0 = down, 0x4000 = left): the same number. (src/wgi_ff.cpp has the vector it pushes along, so half a turn more) */
uint16_t ff_direction(const Effect &e)
{
    double deg = 0;
    const int o = e.p.cAxes == 1 ? e.dev->find_obj((e.p.dwFlags & DIEFF_OBJECTIDS) ? DIPH_BYID : DIPH_BYOFFSET, e.axes[0]) : -1;
    const bool only_y = o >= 0 && e.dev->objs[(size_t)o].src == ABS_Y;
    if (!(e.set_flags & DIEP_DIRECTION) || !e.p.cAxes) return only_y ? 0x8000 : 0x4000;
    if (e.p.dwFlags & DIEFF_POLAR) deg = e.dirs[0] / 100.0;
    else if (e.p.dwFlags & DIEFF_CARTESIAN) {
        double x = e.dirs[0], y = e.p.cAxes > 1 ? e.dirs[1] : 0;
        if (e.p.cAxes == 1) deg = x >= 0 ? 90 : 270;
        else deg = atan2(x, -y) * 180 / M_PI;
    } else deg = e.p.cAxes == 1 ? 90 : e.dirs[0] / 100.0 + 90;   /* spherical: from +x, counter-clockwise -> polar */
    if (only_y) deg = 270 - deg;                                   /* +y is south (180), -y north (0) */
    return (uint16_t)(int)floor(fmod(deg, 360) * 65536 / 360);
}
int16_t level(LONG v, DWORD gain)
{
    double x = (double)v / 10000 * gain / 10000;
    if (x > 1) x = 1;
    if (x < -1) x = -1;
    return (int16_t)lround(x * 0x7FFF);
}
/* evdev's milliseconds: at most 32767 (linux/input.h); less than one is one, as 0 means without end */
uint16_t ms_of(DWORD us, uint16_t inf) { if (us == INFINITE_) return inf; DWORD m = us && us < 1000 ? 1 : us / 1000; return (uint16_t)(m > 0x7FFF ? 0x7FFF : m); }
HRESULT Effect::build(struct ff_effect *fe)
{
    memset(fe, 0, sizeof *fe);
    int k = effect_kind(guid);
    if (k < 0) return DIERR_UNSUPPORTED;
    if (!(set_flags & DIEP_TYPESPECIFICPARAMS) || !(set_flags & DIEP_AXES)) return DIERR_INCOMPLETEEFFECT;
    if (p.cAxes > 1 && eff_type != DIEFT_CONDITION && !(set_flags & DIEP_DIRECTION)) return DIERR_INCOMPLETEEFFECT;
    fe->type = (uint16_t)effect_kinds[k].ff;
    fe->id = (int16_t)ff_id;
    fe->direction = ff_direction(*this);
    /* a longer one is played as several in a row, unless one would see where they meet.
     * shortcut: those (ramp, envelope, start delay) end after 32767 ms, a timer that stops them when a game needs it */
    parts = 1;
    if (p.dwDuration != INFINITE_ && p.dwDuration / 1000 > 0x7FFF && eff_type != DIEFT_RAMPFORCE && !p.dwStartDelay &&
        !(has_env && (env.dwAttackTime || env.dwFadeTime))) parts = (p.dwDuration / 1000 + 0x7FFE) / 0x7FFF;
    fe->replay.length = ms_of(p.dwDuration == INFINITE_ ? INFINITE_ : p.dwDuration / parts, 0);
    fe->replay.delay = ms_of(p.dwStartDelay, 0);
    DWORD gain = p.dwGain > 10000 ? 10000 : p.dwGain;
    struct ff_envelope envl = {};
    if (has_env) {
        envl.attack_length = ms_of(env.dwAttackTime, 0x7FFF); envl.attack_level = (uint16_t)(env.dwAttackLevel > 10000 ? 0x7FFF : env.dwAttackLevel * 0x7FFF / 10000);
        envl.fade_length = ms_of(env.dwFadeTime, 0x7FFF); envl.fade_level = (uint16_t)(env.dwFadeLevel > 10000 ? 0x7FFF : env.dwFadeLevel * 0x7FFF / 10000);
    }
    switch (eff_type) {
    case DIEFT_CONSTANTFORCE: {
        DICONSTANTFORCE_ cf; memcpy(&cf, specific, sizeof cf);
        fe->u.constant.level = level(cf.lMagnitude, gain); fe->u.constant.envelope = envl; break;
    }
    case DIEFT_RAMPFORCE: {
        DIRAMPFORCE_ rf; memcpy(&rf, specific, sizeof rf);
        fe->u.ramp.start_level = level(rf.lStart, gain); fe->u.ramp.end_level = level(rf.lEnd, gain);
        fe->u.ramp.envelope = envl; break;
    }
    case DIEFT_PERIODIC: {
        DIPERIODIC_ pp; memcpy(&pp, specific, sizeof pp);
        fe->u.periodic.waveform = (uint16_t)effect_kinds[k].wave;
        fe->u.periodic.period = ms_of(pp.dwPeriod, 0);
        fe->u.periodic.magnitude = level((LONG)(pp.dwMagnitude > 10000 ? 10000 : pp.dwMagnitude), gain);
        fe->u.periodic.offset = level(pp.lOffset, gain);
        fe->u.periodic.phase = (uint16_t)((uint64_t)(pp.dwPhase % 36000) * 0x10000 / 36000);
        fe->u.periodic.envelope = envl;
        break;
    }
    case DIEFT_CONDITION: {
        DWORD n = specific_size / sizeof(DICONDITION_);
        for (DWORD i = 0; i < 2; i++) {
            DICONDITION_ c; memcpy(&c, specific + (size_t)(i < n ? i : 0) * sizeof c, sizeof c);
            auto sat = [](DWORD s) { return (uint16_t)(s > 10000 ? 0xFFFF : (uint64_t)s * 0xFFFF / 10000); };
            fe->u.condition[i].right_saturation = sat(c.dwPositiveSaturation);
            fe->u.condition[i].left_saturation = sat(c.dwNegativeSaturation);
            fe->u.condition[i].right_coeff = level(c.lPositiveCoefficient, gain);
            fe->u.condition[i].left_coeff = level(c.lNegativeCoefficient, gain);
            fe->u.condition[i].deadband = (uint16_t)(c.lDeadBand < 0 ? 0 : c.lDeadBand > 10000 ? 0xFFFF : (uint64_t)c.lDeadBand * 0xFFFF / 10000);
            fe->u.condition[i].center = level(c.lOffset, 10000);
        }
        break;
    }
    }
    return DI_OK;
}
bool exclusive_acquired(Device *d) { return d->is_acquired && (d->coop & DISCL_EXCLUSIVE); }
HRESULT Effect::GetParameters(DIEFFECT_ *e, DWORD flags)
{
    if (!e) return E_POINTER_;
    NTSTATUS pst = 0;
    DWORD sz = 0;
    if (!tt_probe_read_val(&e->dwSize, &sz, &pst)) return E_POINTER_;
    if (sz != sizeof(DIEFFECT_) && sz != EFFECT_DX5) return DIERR_INVALIDPARAM;
    if (sz == EFFECT_DX5 && (flags & DIEP_STARTDELAY)) return DIERR_INVALIDPARAM;
    if (flags & ~DIEP_ALLPARAMS) return DIERR_INVALIDPARAM;
    if (!tt_probe_write_range(e, sz, &pst)) return E_POINTER_;
    DIEFFECT_ out = {};
    if (!tt_peek_copy(&out, e, sz)) return E_POINTER_;
    DIEFFECT_ snap_p;
    DWORD snap_axes[4]; LONG snap_dirs[4];
    DIENVELOPE_ snap_env; bool snap_has_env;
    BYTE snap_spec[sizeof specific]; DWORD snap_spec_sz;
    {
        tt::SysvScopedLock l(dev->lock);
        snap_p = p;
        memcpy(snap_axes, axes, sizeof snap_axes);
        memcpy(snap_dirs, dirs, sizeof snap_dirs);
        snap_env = env; snap_has_env = has_env;
        snap_spec_sz = specific_size;
        if (snap_spec_sz) memcpy(snap_spec, specific, snap_spec_sz);
    }
    if (flags & DIEP_DURATION) out.dwDuration = snap_p.dwDuration;
    if (flags & DIEP_SAMPLEPERIOD) out.dwSamplePeriod = snap_p.dwSamplePeriod;
    if (flags & DIEP_GAIN) out.dwGain = snap_p.dwGain;
    if (flags & DIEP_TRIGGERBUTTON) out.dwTriggerButton = snap_p.dwTriggerButton;
    if (flags & DIEP_TRIGGERREPEATINTERVAL) out.dwTriggerRepeatInterval = snap_p.dwTriggerRepeatInterval;
    if (flags & DIEP_STARTDELAY) out.dwStartDelay = snap_p.dwStartDelay;
    if (flags & (DIEP_AXES | DIEP_DIRECTION)) {
        DWORD cap = out.cAxes;
        out.cAxes = snap_p.cAxes;
        if (cap < snap_p.cAxes) return tt_poke_copy(e, &out, sz) ? DIERR_MOREDATA : E_POINTER_;
        if ((flags & DIEP_AXES) && snap_p.cAxes) {
            if (!out.rgdwAxes) return DIERR_INVALIDPARAM;
            if (!tt_probe_write_range(out.rgdwAxes, snap_p.cAxes * 4, &pst) ||
                !tt_poke_copy(out.rgdwAxes, snap_axes, snap_p.cAxes * 4))
                return E_POINTER_;
        }
        if (flags & DIEP_DIRECTION) {
            DWORD coords = out.dwFlags & (DIEFF_CARTESIAN | DIEFF_POLAR | DIEFF_SPHERICAL);
            if (!coords) return DIERR_INVALIDPARAM;
            if (snap_p.cAxes && !out.rglDirection) return DIERR_INVALIDPARAM;
            if (snap_p.cAxes && !tt_probe_write_range(out.rglDirection, snap_p.cAxes * 4, &pst)) return E_POINTER_;
            out.dwFlags = (out.dwFlags & ~(DIEFF_CARTESIAN | DIEFF_POLAR | DIEFF_SPHERICAL)) | (snap_p.dwFlags & (DIEFF_CARTESIAN | DIEFF_POLAR | DIEFF_SPHERICAL));
            if (snap_p.cAxes && !tt_poke_copy(out.rglDirection, snap_dirs, snap_p.cAxes * 4)) return E_POINTER_;
        }
    }
    if (flags & DIEP_ENVELOPE) {
        if (!snap_has_env) out.lpEnvelope = nullptr;
        else if (out.lpEnvelope) {
            DWORD s = 0;
            if (!tt_probe_write_range(out.lpEnvelope, sizeof(DIENVELOPE_), &pst) ||
                !tt_peek_copy(&s, &out.lpEnvelope->dwSize, sizeof s))
                return E_POINTER_;
            DIENVELOPE_ env_out = snap_env;
            env_out.dwSize = s;
            if (!tt_poke_copy(out.lpEnvelope, &env_out, sizeof env_out)) return E_POINTER_;
        }
    }
    if (flags & DIEP_TYPESPECIFICPARAMS) {
        DWORD cap = out.cbTypeSpecificParams;
        out.cbTypeSpecificParams = snap_spec_sz;
        if (cap < snap_spec_sz) return tt_poke_copy(e, &out, sz) ? DIERR_MOREDATA : E_POINTER_;
        if (snap_spec_sz) {
            if (!out.lpvTypeSpecificParams) return DIERR_INVALIDPARAM;
            if (!tt_probe_write_range(out.lpvTypeSpecificParams, snap_spec_sz, &pst) ||
                !tt_poke_copy(out.lpvTypeSpecificParams, snap_spec, snap_spec_sz))
                return E_POINTER_;
        }
    }
    if (!tt_poke_copy(e, &out, sz)) return E_POINTER_;
    return DI_OK;
}
HRESULT Effect::SetParameters(const DIEFFECT_ *e, DWORD flags)
{
    if (!e) return E_POINTER_;
    NTSTATUS pst = 0;
    DWORD sz = 0;
    if (!tt_probe_read_val(&e->dwSize, &sz, &pst)) return E_POINTER_;
    if (sz != sizeof(DIEFFECT_) && sz != EFFECT_DX5) return DIERR_INVALIDPARAM;
    if (sz == EFFECT_DX5 && (flags & DIEP_STARTDELAY)) return DIERR_INVALIDPARAM;
    if (flags & ~(DIEP_ALLPARAMS | DIEP_START | DIEP_NORESTART | DIEP_NODOWNLOAD)) return DIERR_INVALIDPARAM;
    DIEFFECT_ in = {};
    if (!tt_probe_read_range(e, sz, &pst) || !tt_peek_copy(&in, e, sz)) return E_POINTER_;
    DIENVELOPE_ in_env = {};
    if ((flags & DIEP_ENVELOPE) && in.lpEnvelope) {
        if (!tt_probe_read_val(in.lpEnvelope, &in_env, &pst)) return E_POINTER_;
        if (in_env.dwSize != sizeof(DIENVELOPE_)) return DIERR_INVALIDPARAM;
    }
    if ((flags & DIEP_GAIN) && in.dwGain > 10000) return DIERR_INVALIDPARAM;
    DWORD in_axes[2] = {};
    if (flags & DIEP_AXES) {
        if (!in.cAxes || in.cAxes > 2 || !in.rgdwAxes || !(in.dwFlags & (DIEFF_OBJECTIDS | DIEFF_OBJECTOFFSETS)))
            return DIERR_INVALIDPARAM;
        if (!tt_probe_read_range(in.rgdwAxes, in.cAxes * 4, &pst) || !tt_peek_copy(in_axes, in.rgdwAxes, in.cAxes * 4)) return E_POINTER_;
    }
    DWORD cur_axes = 0;
    if (!(flags & DIEP_AXES) && (flags & (DIEP_DIRECTION | DIEP_TYPESPECIFICPARAMS))) {
        tt::SysvScopedLock l(dev->lock);
        cur_axes = p.cAxes;
    }
    DWORD naxes_pre = (flags & DIEP_AXES) ? in.cAxes : cur_axes;
    LONG in_dirs[2] = {};
    if (flags & DIEP_DIRECTION) {
        DWORD c = in.dwFlags & (DIEFF_CARTESIAN | DIEFF_POLAR | DIEFF_SPHERICAL);
        if (!c || (c & (c - 1)) || !naxes_pre || naxes_pre > 2 || !in.rglDirection || (c == DIEFF_POLAR && naxes_pre != 2))
            return DIERR_INVALIDPARAM;
        if (!tt_probe_read_range(in.rglDirection, naxes_pre * 4, &pst) || !tt_peek_copy(in_dirs, in.rglDirection, naxes_pre * 4)) return E_POINTER_;
    }
    BYTE in_spec[sizeof specific] = {};
    if (flags & DIEP_TYPESPECIFICPARAMS) {
        DWORD want = specific_size_for(eff_type, naxes_pre);
        bool cond_one = eff_type == DIEFT_CONDITION && in.cbTypeSpecificParams == sizeof(DICONDITION_);
        if (!in.lpvTypeSpecificParams || in.cbTypeSpecificParams > sizeof specific ||
            (in.cbTypeSpecificParams != want && !cond_one))
            return DIERR_INVALIDPARAM;
        if (!tt_probe_read_range(in.lpvTypeSpecificParams, in.cbTypeSpecificParams, &pst) ||
            !tt_peek_copy(in_spec, in.lpvTypeSpecificParams, in.cbTypeSpecificParams))
            return E_POINTER_;
    }
    bool was_playing = false, nodl = false, excl = false;
    {
        tt::SysvScopedLock l(dev->lock);
        /* validate everything before changing anything */
        DWORD naxes = (flags & DIEP_AXES) ? in.cAxes : p.cAxes;
        if (flags & DIEP_AXES) {
            for (DWORD i = 0; i < in.cAxes; i++) {
                int o = dev->find_obj((in.dwFlags & DIEFF_OBJECTIDS) ? DIPH_BYID : DIPH_BYOFFSET, in_axes[i]);
                if (o < 0 || !(dev->objs[(size_t)o].type & DIDFT_FFACTUATOR))
                    return DIERR_INVALIDPARAM;
            }
        }
        if (flags & DIEP_DIRECTION) {
            DWORD c = in.dwFlags & (DIEFF_CARTESIAN | DIEFF_POLAR | DIEFF_SPHERICAL);
            if (!c || (c & (c - 1)) || !naxes || naxes != naxes_pre || (c == DIEFF_POLAR && naxes != 2))
                return DIERR_INVALIDPARAM;
        }
        if (flags & DIEP_TYPESPECIFICPARAMS) {
            DWORD want = specific_size_for(eff_type, naxes);
            bool cond_one = eff_type == DIEFT_CONDITION && in.cbTypeSpecificParams == sizeof(DICONDITION_);
            if (in.cbTypeSpecificParams != want && !cond_one)
                return DIERR_INVALIDPARAM;
        }
        /* apply */
        was_playing = still_playing_locked();             /* with the duration it was started with */
        if (flags & DIEP_DURATION) p.dwDuration = in.dwDuration;
        if (flags & DIEP_SAMPLEPERIOD) p.dwSamplePeriod = in.dwSamplePeriod;
        if (flags & DIEP_GAIN) p.dwGain = in.dwGain;
        if (flags & DIEP_TRIGGERBUTTON) p.dwTriggerButton = in.dwTriggerButton;
        if (flags & DIEP_TRIGGERREPEATINTERVAL) p.dwTriggerRepeatInterval = in.dwTriggerRepeatInterval;
        if (flags & DIEP_STARTDELAY) p.dwStartDelay = in.dwStartDelay;
        if (flags & DIEP_AXES) { p.cAxes = in.cAxes; memcpy(axes, in_axes, in.cAxes * 4); p.dwFlags = (p.dwFlags & ~3u) | (in.dwFlags & 3); }
        if (flags & DIEP_DIRECTION) { memcpy(dirs, in_dirs, naxes * 4); p.dwFlags = (p.dwFlags & 3) | (in.dwFlags & (DIEFF_CARTESIAN | DIEFF_POLAR | DIEFF_SPHERICAL)); }
        if (flags & DIEP_ENVELOPE) { has_env = in.lpEnvelope != nullptr; if (has_env) env = in_env; }
        if (flags & DIEP_TYPESPECIFICPARAMS) { specific_size = in.cbTypeSpecificParams; memcpy(specific, in_spec, specific_size); }
        set_flags |= flags & DIEP_ALLPARAMS;
        nodl = (flags & DIEP_NODOWNLOAD) != 0;
        excl = !nodl && exclusive_acquired(dev);
    }
    if (nodl || !excl) return DI_DOWNLOADSKIPPED;
    HRESULT hr = Download();
    if (FAILED(hr)) return hr;
    if (flags & DIEP_START) return Start(1, 0);
    if (was_playing && !(flags & DIEP_NORESTART)) {
        int id;
        DWORD iters;
        uint32_t jid;
        {
            tt::SysvScopedLock l(dev->lock);
            id = ff_id;
            iters = iterations;
            jid = ff_joy;
        }
        if (id >= 0) play(jid, id, iters);
        return DI_EFFECTRESTARTED;
    }
    return hr;
}
HRESULT Effect::Download()
{
    tt::SysvScopedLock fl(ff_lock);
    struct ff_effect fe;
    uint32_t jid;
    HRESULT hr;
    {
        tt::SysvScopedLock l(dev->lock);
        if (!exclusive_acquired(dev)) return DIERR_NOTEXCLUSIVEACQUIRED;
        hr = build(&fe);
        jid = dev->d.joy_id;
    }
    if (hr) return hr;
    int r = tt_joy_ff_upload(jid, &fe);
    if (r == -ENOSPC) return DIERR_DEVICEFULL;
    if (r < 0) return r == -ENODEV ? DIERR_INPUTLOST : DIERR_GENERIC;
    {
        tt::SysvScopedLock l(dev->lock);
        if (jid == dev->d.joy_id) { ff_id = r; ff_joy = jid; }   /* else plugged in again meanwhile: that slot is gone */
    }
    return DI_OK;
}
HRESULT Effect::Unload()
{
    tt::SysvScopedLock fl(ff_lock);
    int id;
    uint32_t jid;
    {
        tt::SysvScopedLock l(dev->lock);
        id = ff_id;
        jid = ff_joy;
        ff_id = -1;
        playing = false;
        has_pause = false;
        paused_at = 0;
    }
    if (id < 0) return DI_OK;
    tt_joy_ff_play(jid, id, 0);
    tt_joy_ff_erase(jid, id);
    return DI_OK;
}
/* false: the controller is gone. Who took the device away meanwhile (Unacquire, the focus went) did not see it playing:
 * stopped here again */
bool Effect::play(uint32_t joy, int id, DWORD n)
{
    uint64_t count;
    {
        tt::SysvScopedLock l(dev->lock);
        count = n == INFINITE_ ? 0x7FFFFFFF : (uint64_t)n * parts;
    }
    if (tt_joy_ff_play(joy, id, (int)std::min<uint64_t>(count, 0x7FFFFFFF)) < 0) return false;
    bool still;
    {
        tt::SysvScopedLock l(dev->lock);
        still = exclusive_acquired(dev) && joy == dev->d.joy_id;
        if (still && ff_id == id) {
            DWORD now = now_ms();
            playing = true;
            started = now;
            has_pause = dev->paused;
            paused_at = dev->paused ? now : 0;
            iterations = n;
        }
    }
    if (!still) tt_joy_ff_play(joy, id, 0);
    return true;
}
HRESULT Effect::Start(DWORD n, DWORD flags)
{
    if (flags & ~(DIES_SOLO | DIES_NODOWNLOAD)) return DIERR_INVALIDPARAM;
    if (!n) return DIERR_INVALIDPARAM;
    bool excl;
    std::vector<Effect *> others;
    int id;
    uint32_t jid;
    {
        tt::SysvScopedLock l(dev->lock);
        excl = exclusive_acquired(dev);
        if (excl && (flags & DIES_SOLO)) {
            for (Effect *o : dev->effects)
                if (o != this && o->playing && tt::try_vec_grow(others, others.size() + 1u) && o->try_addref())
                    others.push_back(o);
        }
        id = ff_id;
        jid = id >= 0 ? ff_joy : dev->d.joy_id;
    }
    if (!excl) return DIERR_NOTEXCLUSIVEACQUIRED;
    for (Effect *o : others) { o->stop_impl<tt::SysvScopedLock>(); o->Release(); }
    if (id < 0) {
        if (flags & DIES_NODOWNLOAD) return DIERR_NOTDOWNLOADED;
        HRESULT hr = Download();
        if (hr) return hr;
        {
            tt::SysvScopedLock l(dev->lock);
            id = ff_id;
            jid = ff_joy;
        }
        if (id < 0) return DIERR_NOTDOWNLOADED;
    }
    return play(jid, id, n) ? DI_OK : DIERR_INPUTLOST;
}
template <class LockT> inline __attribute__((always_inline)) HRESULT Effect::stop_impl()
{
    int id;
    uint32_t jid;
    {
        LockT l(dev->lock);
        if (!exclusive_acquired(dev)) return DIERR_NOTEXCLUSIVEACQUIRED;
        id = ff_id;
        jid = ff_joy;
        playing = false;
        has_pause = false;
        paused_at = 0;
    }
    if (id >= 0) tt_joy_ff_play(jid, id, 0);
    return DI_OK;
}
HRESULT Effect::Stop()
{
    return stop_impl<tt::ScopedLock>();
}
bool Effect::still_playing_locked()
{
    if (playing && p.dwDuration != INFINITE_ && iterations != INFINITE_) {
        uint64_t total = (uint64_t)p.dwDuration / 1000 * iterations + p.dwStartDelay / 1000;
        DWORD ref = has_pause ? paused_at : now_ms();
        if ((uint64_t)(DWORD)(ref - started) >= total) { playing = false; has_pause = false; paused_at = 0; }
    }
    return playing;
}
HRESULT Effect::GetEffectStatus(DWORD *s)
{
    if (!s) return E_POINTER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(s, sizeof *s, &pst)) return E_POINTER_;
    DWORD status = 0;
    {
        tt::SysvScopedLock l(dev->lock);
        if (!exclusive_acquired(dev)) return DIERR_NOTEXCLUSIVEACQUIRED;
        status = still_playing_locked() ? (DWORD)DIEGES_PLAYING : 0u;
    }
    *s = status;
    return DI_OK;
}

template <class C> HRESULT WINAPI DeviceT<C>::CreateEffect(const GUID *g, const DIEFFECT_ *e, IDirectInputEffect **out, tt::IUnknown *outer)
{
    NTSTATUS pst = 0;
    if (!out || !tt_probe_write_range(out, sizeof *out, &pst)) return E_POINTER_;
    *out = nullptr;
    if (outer) return DIERR_NOAGGREGATION;
    if (!g) return DIERR_INVALIDPARAM;
    GUID gid;
    if (!tt_probe_read_val(g, &gid, &pst)) return E_POINTER_;
    DWORD esz = 0;
    if (e && !tt_probe_read_val(&e->dwSize, &esz, &pst)) return E_POINTER_;
    if (!v_->d.ff) return DIERR_UNSUPPORTED;
    int k = effect_kind(gid);
    if (k < 0 || !kind_supported(v_->d.info, k)) return DIERR_DEVICENOTREG;
    Effect *ef = new (std::nothrow) Effect(v_, gid, effect_kinds[k].type);
    if (!ef) return DIERR_OUTOFMEMORY;
    if (!ef->attach()) { ef->Release(); return DIERR_OUTOFMEMORY; }
    HRESULT hr = DI_OK;
    if (e) {
        hr = ef->SetParameters(e, esz == EFFECT_DX5 ? DIEP_ALLPARAMS_DX5 : DIEP_ALLPARAMS);
        if (FAILED(hr)) { ef->Release(); return hr; }
    }
    *out = ef;
    return hr;                                            /* DI_DOWNLOADSKIPPED when the device is not acquired exclusively */
}
template <class C> HRESULT WINAPI DeviceT<C>::EnumEffects(enum_effects_cb<C> cb, void *ctx, DWORD type)
{
    if (!cb || !tt_code_callable((const void *)cb)) return DIERR_INVALIDPARAM;
    if (!v_->d.ff) return DI_OK;
    tt::GuestScratch<DIEFFECTINFO_T<C>> info;
    if (!info) return DIERR_OUTOFMEMORY;
    tt::SelfPin<DeviceT<C>> self_pin(this);
    tt::UnwindUndo info_undo(info.heap ? (void *)info.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    DWORD want = type & 0xFF;
    HRESULT hr = DI_OK;
    for (size_t k = 0; k < sizeof effect_kinds / sizeof *effect_kinds; k++) {
        if (!kind_supported(v_->d.info, (int)k)) continue;
        if (want && want != 0xFF && want != effect_kinds[k].type) continue;
        if (GetEffectInfo((info->dwSize = sizeof(*info.get()), info.get()), effect_kinds[k].guid)) continue;
        if (!tt_code_callable((const void *)cb)) { hr = DIERR_INVALIDPARAM; break; }
        BOOL cont;
        { tt::AppCall app; cont = cb(info.get(), ctx); }
        if (cont == DIENUM_STOP) break;
    }
    info_undo.end();
    return hr;
}
template <class C> HRESULT WINAPI DeviceT<C>::GetEffectInfo(DIEFFECTINFO_T<C> *info, const GUID *g)
{
    if (!info || !g || !tt_mem_readable(info, sizeof(DWORD)) || !tt_mem_readable(g, sizeof(GUID))) return E_POINTER_;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, &info->dwSize, sizeof sz)) return E_POINTER_;
    if (sz != sizeof(*info)) return DIERR_INVALIDPARAM;
    if (!tt_mem_writable(info, sizeof(*info))) return E_POINTER_;
    GUID gid{};
    if (!tt_peek_copy(&gid, g, sizeof(GUID))) return E_POINTER_;
    int k = effect_kind(gid);
    if (!v_->d.ff || k < 0 || !kind_supported(v_->d.info, k)) return DIERR_DEVICENOTREG;
    DIEFFECTINFO_T<C> out{};
    out.dwSize = sizeof out;
    out.guid = gid;
    out.dwEffType = effect_type_flags(k);
    DWORD params = DIEP_DURATION | DIEP_GAIN | DIEP_TRIGGERBUTTON | DIEP_AXES | DIEP_DIRECTION | DIEP_TYPESPECIFICPARAMS | DIEP_STARTDELAY;
    if (effect_kinds[k].type != DIEFT_CONDITION) params |= DIEP_ENVELOPE;
    out.dwStaticParams = out.dwDynamicParams = params;
    copy_name(out.tszName, effect_kinds[k].name, 260);
    if (!tt_poke_copy(info, &out, sizeof out)) return E_POINTER_;
    return DI_OK;
}
template <class C> HRESULT WINAPI DeviceT<C>::GetForceFeedbackState(DWORD *out)
{
    if (!out) return E_POINTER_;
    if (!v_->d.ff) return DIERR_UNSUPPORTED;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return E_POINTER_;
    DWORD state = 0;
    HRESULT hr = DI_OK;
    {
        tt::ScopedLock l(v_->lock);
        if (!exclusive_acquired(v_)) hr = DIERR_NOTEXCLUSIVEACQUIRED;
        else {
            bool any_dl = false, any_play = false;
            for (Effect *e : v_->effects) { any_dl |= e->ff_id >= 0; any_play |= e->still_playing_locked(); }
            state = (any_dl ? 0u : (DWORD)DIGFFS_EMPTY) | (any_play ? 0u : (DWORD)DIGFFS_STOPPED) | (v_->paused ? (DWORD)DIGFFS_PAUSED : 0u) |
                    (v_->actuators ? DIGFFS_ACTUATORSON : DIGFFS_ACTUATORSOFF) | DIGFFS_POWERON;
        }
    }
    if (!hr) *out = state;
    return hr;
}
template <class C> HRESULT WINAPI DeviceT<C>::SendForceFeedbackCommand(DWORD cmd)
{
    if (!v_->d.ff) return DIERR_UNSUPPORTED;
    if (!cmd || (cmd & (cmd - 1)) || cmd > DISFFC_SETACTUATORSOFF) return DIERR_INVALIDPARAM;
    bool excl;
    uint32_t id;
    std::vector<Effect *> list;
    ff_stops stops;
    DWORD gain;
    bool want_gain = false;
    {
        tt::SysvScopedLock l(v_->lock);
        excl = exclusive_acquired(v_);
        id = v_->d.joy_id;
        gain = v_->ff_gain;
        if (excl) {
            if (cmd == DISFFC_RESET) {
                if (!tt::try_vec_grow(list, v_->effects.size()))
                    return DIERR_OUTOFMEMORY;
                for (Effect *e : v_->effects) if (e->try_addref()) list.push_back(e);
                v_->paused = false; v_->actuators = true;
            } else if (cmd == DISFFC_STOPALL) stops = v_->stop_effects_locked();
            if (cmd == DISFFC_PAUSE && !v_->paused) {
                DWORD now = now_ms();
                v_->paused = true;
                for (Effect *e : v_->effects) {
                    if (!e->playing) continue;
                    if (e->p.dwDuration != INFINITE_ && e->iterations != INFINITE_) {
                        uint64_t total = (uint64_t)e->p.dwDuration / 1000 * e->iterations + e->p.dwStartDelay / 1000;
                        if ((uint64_t)(DWORD)(now - e->started) >= total) { e->playing = false; e->has_pause = false; e->paused_at = 0; continue; }
                    }
                    e->has_pause = true;
                    e->paused_at = now;
                }
            }
            if (cmd == DISFFC_CONTINUE && v_->paused) {
                DWORD now = now_ms();
                v_->paused = false;
                for (Effect *e : v_->effects) {
                    bool was_paused = e->has_pause;
                    DWORD pat = e->paused_at;
                    e->has_pause = false;
                    e->paused_at = 0;
                    if (!e->playing || !was_paused) continue;
                    e->started += (DWORD)(now - pat);
                }
            }
            if (cmd == DISFFC_SETACTUATORSON) v_->actuators = true;
            if (cmd == DISFFC_SETACTUATORSOFF) v_->actuators = false;
            want_gain = !v_->paused && v_->actuators;
        }
    }
    if (excl) {
        for (Effect *e : list) e->Unload();                    /* DISFFC_RESET */
        if (cmd == DISFFC_STOPALL) stops.run();
        else if (cmd == DISFFC_PAUSE || cmd == DISFFC_SETACTUATORSOFF ||
                 cmd == DISFFC_CONTINUE || cmd == DISFFC_SETACTUATORSON || cmd == DISFFC_RESET)
            tt_joy_ff_set(id, FF_GAIN, want_gain ? (int)(gain * 0xFFFFull / 10000) : 0);
    }
    for (Effect *e : list) e->Release();
    return excl ? DI_OK : DIERR_NOTEXCLUSIVEACQUIRED;
}
} // namespace

/* ------------------------------------------------------------------ IDirectInput8 / IDirectInput7 */
namespace {
struct DInput;
void *new_joyconfig(DInput *s);
void delete_joyconfig(void *p);
struct DInput {
    struct InnerUnk final : public tt::IUnknown {
        DInput *s_;
        explicit InnerUnk(DInput *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
        static WINAPI __attribute__((noinline, cold)) void destroy_zero(DInput *s);
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&s_->refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override;
    };
    LONG refs = 1;
    bool di8 = false;
    DWORD version = 0;
    InnerUnk inner{this};
    void *w8 = nullptr, *a8 = nullptr, *w7 = nullptr, *a7 = nullptr;
    void *jc = nullptr;                           /* IDirectInputJoyConfig8 */
    explicit DInput(bool v8) : di8(v8) {}
};
bool type_matches8(const dev_desc &d, DWORD type)
{
    BYTE t = (BYTE)d.type8;
    if (!type) return true;
    if (type == DI8DEVCLASS_POINTER) return t == DI8DEVTYPE_MOUSE;
    if (type == DI8DEVCLASS_KEYBOARD) return t == DI8DEVTYPE_KEYBOARD;
    if (type == DI8DEVCLASS_GAMECTRL) return t >= DI8DEVTYPE_JOYSTICK && t <= DI8DEVTYPE_1STPERSON;
    if (type == DI8DEVCLASS_DEVICE) return t == DI8DEVTYPE_DEVICE;
    return t == type;
}
bool type_matches7(const dev_desc &d, DWORD type) { return !type || (d.type7 & 0xFF) == type; }
const dev_desc *find_desc(const std::vector<dev_desc> &all, const GUID &g)
{
    for (const dev_desc &d : all) if (d.instance == g || (d.kind != JOY && d.product == g)) return &d;
    for (const dev_desc &d : all) if (d.kind == JOY && d.product == g) return &d;
    return nullptr;
}
int lookup_desc(const std::vector<dev_desc> &all, const GUID &g, dev_desc *out)
{
    if (const dev_desc *d = find_desc(all, g)) {
        if (out) {
            if (!tt::try_str_reserve(out->inst_name, d->inst_name.size()) ||
                !tt::try_str_reserve(out->prod_name, d->prod_name.size()))
                return -1;
            *out = *d;
        }
        return 1;
    }
    if (g == GUID_SysMouseEm || g == GUID_SysMouseEm2) {
        if (out) { desc_mouse_into(*out); out->instance = out->product = g; }
        return 1;
    }
    if (g == GUID_SysKeyboardEm || g == GUID_SysKeyboardEm2) {
        if (out) { desc_keyboard_into(*out); out->instance = out->product = g; }
        return 1;
    }
    return 0;
}

template <class C, class I> class DInputBase : public I {
protected:
    DInput *s_;
public:
    explicit DInputBase(DInput *s) : s_(s) {}
    ULONG WINAPI AddRef() override { return s_->inner.AddRef(); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return s_->inner.Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return s_->inner.QueryInterface(iid, out);
    }
    WINAPI HRESULT create_device(const GUID *g, IDirectInputDevice8T<C> **out, tt::IUnknown *outer, bool di8)
    {
        IDirectInputDevice8T<C> *null_dev = nullptr;
        if (!out || !tt_poke_copy(out, &null_dev, sizeof(null_dev))) return E_POINTER_;
        GUID gid{};
        if (!g || !tt_peek_copy(&gid, g, sizeof(GUID))) return E_POINTER_;
        if (outer) return DIERR_NOAGGREGATION;
        if (!s_->version) return DIERR_NOTINITIALIZED;
        ensure_joy_listener();
        std::vector<dev_desc> all;
        if (!all_devices(all)) return DIERR_OUTOFMEMORY;
        dev_desc d;
        int lr = lookup_desc(all, gid, &d);
        if (lr <= 0) return lr < 0 ? DIERR_OUTOFMEMORY : DIERR_DEVICENOTREG;
        Device *v = make_device(d, di8 ? 0x800 : (s_->version >= 0x800 ? 0x700 : s_->version));
        if (!v) return DIERR_OUTOFMEMORY;
        DeviceT<C> *t = new (std::nothrow) DeviceT<C>(v);
        if (!t) { v->release(); return DIERR_OUTOFMEMORY; }
        v->unk = t;
        if (sizeof(C) == 2) v->w = (DeviceT<WCHAR> *)(void *)t; else v->a = (DeviceT<char> *)(void *)t;
        IDirectInputDevice8T<C> *res = t;
        if (!tt_poke_copy(out, &res, sizeof(res))) { t->Release(); return E_POINTER_; }
        return DI_OK;
    }
    WINAPI HRESULT enum_devices(DWORD type, enum_devices_cb<C> cb, void *ctx, DWORD flags, bool di8)
    {
        if (!cb || !tt_code_callable((const void *)cb)) return DIERR_INVALIDPARAM;
        if (di8 && ((type > DI8DEVCLASS_GAMECTRL && type < DI8DEVTYPE_DEVICE) || type > DI8DEVTYPE_SUPPLEMENTAL)) return DIERR_INVALIDPARAM;
        if (!di8 && type > DIDEVTYPE_JOYSTICK) return DIERR_INVALIDPARAM;
        if (flags & ~(DIEDFL_ATTACHEDONLY | DIEDFL_FORCEFEEDBACK | DIEDFL_INCLUDEALIASES | DIEDFL_INCLUDEPHANTOMS | DIEDFL_INCLUDEHIDDEN)) return DIERR_INVALIDPARAM;
        if (!s_->version) return DIERR_NOTINITIALIZED;
        ensure_joy_listener();
        tt::GuestScratch<DIDEVICEINSTANCE_T<C>> inst;
        if (!inst) return DIERR_OUTOFMEMORY;
        tt::SelfPin<DInputBase> self_pin(this);
        tt::UnwindUndo inst_undo(inst.heap ? (void *)inst.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        auto *all = new (std::nothrow) std::vector<dev_desc>();
        if (!all || !all_devices(*all)) { delete all; inst_undo.end(); return DIERR_OUTOFMEMORY; }
        tt::UnwindUndo all_undo(all, [](void *p) { delete static_cast<std::vector<dev_desc> *>(p); });
        HRESULT hr = DI_OK;
        for (const dev_desc &d : *all) {
            if (di8 ? !type_matches8(d, type) : !type_matches7(d, type)) continue;
            if ((flags & DIEDFL_FORCEFEEDBACK) && !d.ff) continue;
            if (!tt_code_callable((const void *)cb)) { hr = DIERR_INVALIDPARAM; break; }
            DWORD isz = (!di8 && s_->version < 0x500) ? devinst_dx3<C>() : (DWORD)sizeof(*inst.get());
            DeviceT<C>::fill_instance(inst.get(), isz, d, di8 ? 0x800 : s_->version);
            BOOL cont;
            { tt::AppCall app; cont = cb(inst.get(), ctx); }
            if (cont == DIENUM_STOP) break;
        }
        all_undo.end();
        delete all;
        inst_undo.end();
        return hr;
    }
    WINAPI HRESULT device_status(const GUID *g)
    {
        GUID gid{};
        if (!g || !tt_peek_copy(&gid, g, sizeof(GUID))) return E_POINTER_;
        if (!s_->version) return DIERR_NOTINITIALIZED;
        std::vector<dev_desc> all;
        if (!all_devices(all)) return DIERR_OUTOFMEMORY;
        if (lookup_desc(all, gid, nullptr) > 0) return DI_OK;
        return DIERR_DEVICENOTREG;
    }
    WINAPI HRESULT find_device(const GUID *cls, const C *name, GUID *out)
    {
        if (!cls || !name || !out) return E_POINTER_;
        GUID cg{};
        if (!tt_peek_copy(&cg, cls, sizeof(GUID))) return E_POINTER_;
        if (!tt_mem_writable(out, sizeof(GUID))) return E_POINTER_;
        bool oom = false;
        std::string want_a;
        std::u16string want_w;
        if constexpr (sizeof(C) == 2) {
            if (!tt_peek_guest_wstr((const WCHAR *)name, want_w, false, &oom))
                return oom ? DIERR_OUTOFMEMORY : E_POINTER_;
        } else {
            if (!tt_peek_guest_astr((const char *)name, want_a, false, &oom))
                return oom ? DIERR_OUTOFMEMORY : E_POINTER_;
        }
        if (!(cg == GUID_DEVCLASS_HIDCLASS)) return DIERR_DEVICENOTREG;
        auto match_want = [&](const char *want) -> HRESULT {
            std::vector<dev_desc> all;
            if (!all_devices(all)) return DIERR_OUTOFMEMORY;
            for (const dev_desc &d : all) {
                if (d.kind == JOY && (d.prod_name == want || strstr(want, d.info.path))) {
                    if (!tt_poke_copy(out, &d.instance, sizeof(GUID))) return E_POINTER_;
                    return DI_OK;
                }
            }
            return DIERR_DEVICENOTREG;
        };
        if constexpr (sizeof(C) == 2) {
            tt::U8 u8((const WCHAR *)want_w.c_str());
            if (!u8.c_str()) return DIERR_OUTOFMEMORY;
            return match_want(u8.c_str());
        } else {
            return match_want(want_a.c_str());
        }
    }
};

template <class C> class DInput8T final : public DInputBase<C, IDirectInput8T<C>> {
    using B = DInputBase<C, IDirectInput8T<C>>;
public:
    using B::B;
    HRESULT WINAPI CreateDevice(const GUID *g, IDirectInputDevice8T<C> **out, tt::IUnknown *outer) override { return this->create_device(g, out, outer, true); }
    HRESULT WINAPI EnumDevices(DWORD type, enum_devices_cb<C> cb, void *ctx, DWORD flags) override { return this->enum_devices(type, cb, ctx, flags, true); }
    HRESULT WINAPI GetDeviceStatus(const GUID *g) override { return this->device_status(g); }
    HRESULT WINAPI RunControlPanel(HWND h, DWORD flags) override
    {
        if (h && !valid_hwnd(h)) return E_HANDLE_;
        if (flags) return DIERR_INVALIDPARAM;
        return this->s_->version ? DI_OK : DIERR_NOTINITIALIZED;
    }
    HRESULT WINAPI Initialize(HINSTANCE inst, DWORD ver) override
    {
        if (!inst) return DIERR_INVALIDPARAM;
        if (!ver) return DIERR_NOTINITIALIZED;
        if (ver < 0x800) return DIERR_BETADIRECTINPUTVERSION;
        if (ver > 0x800) return DIERR_OLDDIRECTINPUTVERSION;
        if (!this->s_->version) this->s_->version = ver;
        return DI_OK;
    }
    HRESULT WINAPI FindDevice(const GUID *cls, const C *name, GUID *out) override { return this->find_device(cls, name, out); }
    HRESULT WINAPI EnumDevicesBySemantics(const C *user, void *af_void, void *cb_void, void *ctx, DWORD flags) override
    {
        using cb_t = BOOL (WINAPI *)(const DIDEVICEINSTANCE_T<C> *, IDirectInputDevice8T<C> *, DWORD, DWORD, void *);
        auto cb = (cb_t)cb_void;
        if (!af_void || !cb || !tt_code_callable((const void *)cb)) return DIERR_INVALIDPARAM;
        if (flags & ~DIEDBSFL_VALID) return DIERR_INVALIDPARAM;
        NTSTATUS pst = 0;
        DIACTIONFORMAT_T<C> af_snap;
        if (!tt_probe_read_val((const DIACTIONFORMAT_T<C> *)af_void, &af_snap, &pst)) return E_POINTER_;
        if (af_snap.dwSize != sizeof(af_snap) || af_snap.dwActionSize != sizeof(DIACTION_T<C>)) return DIERR_INVALIDPARAM;
        GUID zero_g{};
        if (af_snap.guidActionMap == zero_g) return DIERR_INVALIDPARAM;
        if (!this->s_->version) return DIERR_NOTINITIALIZED;
        auto *matched = new (std::nothrow) std::vector<dev_desc>();
        if (!matched) return DIERR_OUTOFMEMORY;
        {
            std::string uname;
            if (user && !probe_user_str(user, uname)) { delete matched; return E_POINTER_; }
            ensure_joy_listener();
            std::vector<dev_desc> all;
            if (!all_devices(all) || !tt::try_vec_grow(*matched, all.size())) { delete matched; return DIERR_OUTOFMEMORY; }
            std::string own;
            for (dev_desc &d : all) {
                if ((flags & DIEDBSFL_FORCEFEEDBACK) && !d.ff) continue;
                bool ok_own;
                {
                    tt::SysvScopedLock dl(di_lock);
                    ok_own = owner_get_locked(d.instance, own);
                }
                if (!ok_own) { delete matched; return DIERR_OUTOFMEMORY; }
                bool want_this = (flags & DIEDBSFL_THISUSER) != 0;
                bool want_avail = (flags & DIEDBSFL_AVAILABLEDEVICES) != 0;
                if (want_this || want_avail) {
                    bool is_avail = own.empty();
                    bool is_this = !own.empty() && (uname.empty() || own == uname);
                    if (!((want_this && is_this) || (want_avail && is_avail))) continue;
                }
                matched->push_back(std::move(d));
            }
        }
        tt::UnwindUndo matched_undo(matched, [](void *p) { delete static_cast<std::vector<dev_desc> *>(p); });
        tt::GuestScratch<DIDEVICEINSTANCE_T<C>> inst;
        if (!inst) { matched_undo.end(); delete matched; return DIERR_OUTOFMEMORY; }
        tt::UnwindUndo inst_undo(inst.heap ? (void *)inst.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        HRESULT hr = DI_OK;
        for (size_t i = 0; i < matched->size(); i++) {
            if (!tt_code_callable((const void *)cb)) { hr = DIERR_INVALIDPARAM; break; }
            const dev_desc &d = (*matched)[i];
            DeviceT<C>::fill_instance(inst.get(), (DWORD)sizeof(*inst.get()), d, 0x800);
            Device *v = make_device(d, 0x800);
            if (!v) { inst_undo.end(); matched_undo.end(); delete matched; return DIERR_OUTOFMEMORY; }
            DeviceT<C> *t = new (std::nothrow) DeviceT<C>(v);
            if (!t) { v->release(); inst_undo.end(); matched_undo.end(); delete matched; return DIERR_OUTOFMEMORY; }
            v->unk = t;
            if (sizeof(C) == 2) v->w = (DeviceT<WCHAR> *)(void *)t; else v->a = (DeviceT<char> *)(void *)t;
            DWORD rem = (DWORD)(matched->size() - 1 - i);
            tt::UnwindUndo undo(t, [](void *p) { static_cast<DeviceT<C> *>(p)->Release(); });
            BOOL cont;
            { tt::AppCall app; cont = cb(inst.get(), t, DIEDBS_MAPPEDPRI1, rem, ctx); }
            undo.end();
            t->Release();
            if (cont == DIENUM_STOP) break;
        }
        inst_undo.end();
        matched_undo.end();
        delete matched;
        return hr;
    }
    HRESULT WINAPI ConfigureDevices(void *cb, void *params, DWORD flags, void *pvRef) override
    {
        (void)pvRef;
        if (!params) return E_POINTER_;
        if (flags & ~DICD_EDIT) return DIERR_INVALIDPARAM;
        if (cb && !tt_code_callable(cb)) return DIERR_INVALIDPARAM;
        NTSTATUS pst = 0;
        DICONFIGUREDEVICESPARAMS_T<C> p{};
        if (!tt_probe_read_val((const DICONFIGUREDEVICESPARAMS_T<C> *)params, &p, &pst)) return E_POINTER_;
        if (p.dwSize != sizeof(DICONFIGUREDEVICESPARAMS_T<C>)) return DIERR_INVALIDPARAM;
        return DIERR_UNSUPPORTED;
    }
};
template <class C> class DInput7T final : public DInputBase<C, IDirectInput7T<C>> {
    using B = DInputBase<C, IDirectInput7T<C>>;
public:
    using B::B;
    HRESULT WINAPI CreateDevice(const GUID *g, IDirectInputDevice8T<C> **out, tt::IUnknown *outer) override { return this->create_device(g, out, outer, false); }
    HRESULT WINAPI EnumDevices(DWORD type, enum_devices_cb<C> cb, void *ctx, DWORD flags) override { return this->enum_devices(type, cb, ctx, flags, false); }
    HRESULT WINAPI GetDeviceStatus(const GUID *g) override { return this->device_status(g); }
    HRESULT WINAPI RunControlPanel(HWND h, DWORD flags) override
    {
        if (h && !valid_hwnd(h)) return E_HANDLE_;
        if (flags) return DIERR_INVALIDPARAM;
        return this->s_->version ? DI_OK : DIERR_NOTINITIALIZED;
    }
    HRESULT WINAPI Initialize(HINSTANCE inst, DWORD ver) override
    {
        if (!inst && ver != 0x300) return DIERR_INVALIDPARAM;
        if (!ver) return DIERR_NOTINITIALIZED;
        if (ver > 0x700) return DIERR_OLDDIRECTINPUTVERSION;
        if (ver != 0x300 && ver != 0x500 && ver != 0x50A && ver != 0x5B2 && ver != 0x602 && ver != 0x61A && ver != 0x700) return DIERR_BETADIRECTINPUTVERSION;
        if (!this->s_->version) this->s_->version = ver;
        return DI_OK;
    }
    HRESULT WINAPI FindDevice(const GUID *cls, const C *name, GUID *out) override { return this->find_device(cls, name, out); }
    HRESULT WINAPI CreateDeviceEx(const GUID *g, const GUID *iid, void **out, tt::IUnknown *outer) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER_;
        GUID riid{};
        if (!iid || !tt_peek_copy(&riid, iid, sizeof(GUID))) return E_POINTER_;
        IDirectInputDevice8T<C> *dev = nullptr;
        HRESULT hr = this->create_device(g, &dev, outer, false);
        if (hr) return hr;
        hr = dev->QueryInterface(riid, out);
        dev->Release();
        return hr;
    }
};

WINAPI __attribute__((noinline, cold)) void DInput::InnerUnk::destroy_zero(DInput *s)
{
    delete (DInput8T<WCHAR> *)s->w8; delete (DInput8T<char> *)s->a8;
    delete (DInput7T<WCHAR> *)s->w7; delete (DInput7T<char> *)s->a7;
    delete_joyconfig(s->jc);
    delete s;
}
ULONG WINAPI __attribute__((no_stack_protector)) DInput::InnerUnk::Release()
{
    DInput *s = s_;
    LONG r = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!r, 0)) destroy_zero(s);
    return (ULONG)r;
}
static inline bool di_guid_eq(const GUID &a, const GUID &b)
{
    uint64_t a0, a1, b0, b1;
    memcpy(&a0, (const char *)&a, 8);
    memcpy(&a1, (const char *)&a + 8, 8);
    memcpy(&b0, (const char *)&b, 8);
    memcpy(&b1, (const char *)&b + 8, 8);
    return ((a0 ^ b0) | (a1 ^ b1)) == 0;
}
[[gnu::noinline, gnu::cold]] static void *WINAPI dinput_inner_alloc_slot_cold(DInput *s, void **slot, int which)
{
    if (which == 4)
        return lazy_slot(&s->jc, [&]() { return new_joyconfig(s); }, delete_joyconfig);
    return lazy_slot(slot, [&]() -> void * {
        if (which == 0) return new (std::nothrow) DInput8T<WCHAR>(s);
        if (which == 1) return new (std::nothrow) DInput8T<char>(s);
        if (which == 2) return new (std::nothrow) DInput7T<WCHAR>(s);
        return new (std::nothrow) DInput7T<char>(s);
    }, [which](void *p) {
        if (which == 0) delete (DInput8T<WCHAR> *)p;
        else if (which == 1) delete (DInput8T<char> *)p;
        else if (which == 2) delete (DInput7T<WCHAR> *)p;
        else delete (DInput7T<char> *)p;
    });
}
HRESULT WINAPI TT_NOSP DInput::InnerUnk::QueryInterface(const GUID &iid, void **out)
{
    const GUID *piid = tt_refiid_ptr(iid);
    GUID riid;
    if (!piid || !out || !tt_peek_copy(&riid, piid, sizeof riid) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER_;
    if (!tt_poke(out, (void *)nullptr)) return E_POINTER_;
    void **slot = nullptr; int which = -1;
    if (di_guid_eq(riid, IID_IUnknown)) {
        slot = s_->di8 ? &s_->w8 : &s_->w7; which = s_->di8 ? 0 : 2;
    } else if (di_guid_eq(riid, IID_IDirectInput8W)) { slot = &s_->w8; which = 0; }
    else if (di_guid_eq(riid, IID_IDirectInput8A)) { slot = &s_->a8; which = 1; }
    else if (di_guid_eq(riid, IID_IDirectInputW) || di_guid_eq(riid, IID_IDirectInput2W) || di_guid_eq(riid, IID_IDirectInput7W)) { slot = &s_->w7; which = 2; }
    else if (di_guid_eq(riid, IID_IDirectInputA) || di_guid_eq(riid, IID_IDirectInput2A) || di_guid_eq(riid, IID_IDirectInput7A)) { slot = &s_->a7; which = 3; }
    else if (di_guid_eq(riid, IID_IDirectInputJoyConfig8)) {
        if (!s_->di8) return E_NOINTERFACE;
        void *jc = __atomic_load_n(&s_->jc, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!jc, 0)) jc = dinput_inner_alloc_slot_cold(s_, &s_->jc, 4);
        if (!jc) return E_OUTOFMEMORY;
        ((tt::IUnknown *)jc)->AddRef();
        if (!tt_poke(out, jc)) { ((tt::IUnknown *)jc)->Release(); return E_POINTER_; }
        return S_OK;
    }
    if (!slot) return E_NOINTERFACE;
    if ((which < 2 && !s_->di8) || (which >= 2 && s_->di8)) return E_NOINTERFACE;
    void *res = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!res, 0)) res = dinput_inner_alloc_slot_cold(s_, slot, which);
    if (!res) return E_OUTOFMEMORY;
    ((tt::IUnknown *)res)->AddRef();
    if (!tt_poke(out, res)) { ((tt::IUnknown *)res)->Release(); return E_POINTER_; }
    return S_OK;
}

/* an uninitialised object answering the given IID (DirectInput8Create, CoCreateInstance) */
HRESULT new_dinput(const GUID &iid, void **out, bool di8)
{
    if (!out) return E_POINTER_;
    DInput *s = new (std::nothrow) DInput(di8);
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = s->inner.QueryInterface(iid, out);
    s->inner.Release();
    return hr;
}
HRESULT com_dinput8(const GUID &iid, void **out) { return new_dinput(iid, out, true); }
HRESULT com_dinput7(const GUID &iid, void **out) { return new_dinput(iid, out, false); }

/* CLSID_DirectInputDevice(8) from CoCreateInstance: an uninitialised device that becomes the
 * device named by IDirectInputDevice::Initialize; until then every other method fails with
 * DIERR_NOTINITIALIZED. After Initialize the calls go straight to the real device (no lock). */
struct DevShell {
    LONG refs = 1;
    bool di8;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    void *in[2] = {};                             /* the device's A and W interfaces once initialised */
    void *face[2] = {};                           /* this object's A and W interfaces */
    GUID guid{};
    std::vector<tt::IUnknown *> retired;          /* devices replaced by a later Initialize */
    explicit DevShell(bool v8) : di8(v8) {}
    ~DevShell() { pthread_mutex_destroy(&lock); }
};
template <class C> class DevShellT final : public IDirectInputDevice8T<C> {
    DevShell *s_;
    static constexpr int W = sizeof(C) == 2;
    IDirectInputDevice8T<C> *in() const { return (IDirectInputDevice8T<C> *)__atomic_load_n(&s_->in[W], __ATOMIC_ACQUIRE); }
public:
    explicit DevShellT(DevShell *s) : s_(s) {}
    [[gnu::noinline, gnu::cold]] static void *WINAPI alloc_shell_face_cold(DevShell *s, int want)
    {
        return lazy_slot(&s->face[want], [&]() -> void * {
            return want ? (void *)new (std::nothrow) DevShellT<WCHAR>(s) : (void *)new (std::nothrow) DevShellT<char>(s);
        }, [want](void *p) {
            if (want) delete (DevShellT<WCHAR> *)p; else delete (DevShellT<char> *)p;
        });
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID riid;
        if (!piid || !tt_peek_copy(&riid, piid, sizeof riid)) return E_POINTER_;
        int want = -1;
        if (riid == IID_IUnknown) want = __atomic_load_n(&s_->face[1], __ATOMIC_ACQUIRE) ? 1 : W;
        else if (s_->di8) { if (riid == IID_IDirectInputDevice8W) want = 1; else if (riid == IID_IDirectInputDevice8A) want = 0; }
        else if (riid == IID_IDirectInputDeviceW || riid == IID_IDirectInputDevice2W || riid == IID_IDirectInputDevice7W) want = 1;
        else if (riid == IID_IDirectInputDeviceA || riid == IID_IDirectInputDevice2A || riid == IID_IDirectInputDevice7A) want = 0;
        if (want < 0) return E_NOINTERFACE;
        void *res = __atomic_load_n(&s_->face[want], __ATOMIC_ACQUIRE);
        if (__builtin_expect(!res, 0)) res = alloc_shell_face_cold(s_, want);
        if (!res) return E_OUTOFMEMORY;
        AddRef();
        if (!tt_poke(out, res)) { Release(); return E_POINTER_; }
        return S_OK;
    }
    static WINAPI __attribute__((noinline, cold)) void destroy_zero(DevShell *s)
    {
        for (void *p : s->in) if (p) ((tt::IUnknown *)p)->Release();
        for (tt::IUnknown *p : s->retired) p->Release();
        delete (DevShellT<char> *)s->face[0]; delete (DevShellT<WCHAR> *)s->face[1];
        delete s;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&s_->refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        DevShell *s = s_;                         /* `this` is one of the faces deleted below */
        LONG r = __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_zero(s);
        return (ULONG)r;
    }
    HRESULT WINAPI Initialize(HINSTANCE inst, DWORD ver, const GUID *g) override
    {
        if (!g) return E_POINTER_;
        NTSTATUS pst = 0;
        GUID want;
        if (!tt_probe_read_val(g, &want, &pst)) return E_POINTER_;
        IDirectInputDevice8T<C> *same_cur = nullptr;
        {
            tt::SysvScopedLock l(s_->lock);
            IDirectInputDevice8T<C> *cur = in();
            if (cur && want == s_->guid) same_cur = cur;
            else if (cur) {
                Device *dv = ((DeviceT<WCHAR> *)s_->in[1])->impl();
                if (__atomic_load_n(&dv->is_acquired, __ATOMIC_ACQUIRE)) return DIERR_ACQUIRED;
            }
        }
        if (same_cur) return same_cur->Initialize(inst, ver, &want);
        /* a DirectInput object of the class's generation validates the version and finds the device */
        tt::IUnknown *u = nullptr;
        HRESULT hr = new_dinput(s_->di8 ? IID_IDirectInput8W : IID_IDirectInput7W, (void **)&u, s_->di8);
        if (hr) return hr;
        IDirectInputDevice8T<WCHAR> *dw = nullptr;
        if (s_->di8) { auto *d = (IDirectInput8T<WCHAR> *)u; hr = d->Initialize(inst, ver); if (!hr) hr = d->CreateDevice(&want, &dw, nullptr); }
        else { auto *d = (IDirectInput7T<WCHAR> *)u; hr = d->Initialize(inst, ver); if (!hr) hr = d->CreateDevice(&want, &dw, nullptr); }
        u->Release();
        if (hr) return hr;
        void *da = nullptr;
        hr = dw->QueryInterface(s_->di8 ? IID_IDirectInputDevice8A : IID_IDirectInputDevice7A, &da);
        if (FAILED(hr) || !da) { dw->Release(); return FAILED(hr) ? hr : DIERR_OUTOFMEMORY; }
        bool discard = false, oom = false;
        {
            tt::SysvScopedLock l(s_->lock);
            IDirectInputDevice8T<C> *cur = in();
            if (cur) {
                Device *dv = ((DeviceT<WCHAR> *)s_->in[1])->impl();
                if (__atomic_load_n(&dv->is_acquired, __ATOMIC_ACQUIRE)) discard = true;
            }
            if (!discard) {
                size_t need = (s_->in[0] ? 1u : 0u) + (s_->in[1] ? 1u : 0u);
                if (need && !tt::try_vec_grow(s_->retired, s_->retired.size() + need)) {
                    discard = true;
                    oom = true;
                } else {
                    for (void *p : s_->in) if (p) s_->retired.push_back((tt::IUnknown *)p);   /* a poll may still be using them */
                    s_->guid = want;
                    __atomic_store_n(&s_->in[1], (void *)dw, __ATOMIC_RELEASE);
                    __atomic_store_n(&s_->in[0], da, __ATOMIC_RELEASE);
                }
            }
        }
        if (discard) {
            if (da) ((tt::IUnknown *)da)->Release();
            dw->Release();
            return oom ? DIERR_OUTOFMEMORY : DIERR_ACQUIRED;
        }
        return DI_OK;
    }
#define FWD(call) { IDirectInputDevice8T<C> *i = in(); return i ? i->call : DIERR_NOTINITIALIZED; }
    HRESULT WINAPI GetCapabilities(DIDEVCAPS_ *c) override FWD(GetCapabilities(c))
    HRESULT WINAPI EnumObjects(enum_objects_cb<C> cb, void *ctx, DWORD f) override FWD(EnumObjects(cb, ctx, f))
    HRESULT WINAPI GetProperty(const GUID *g, DIPROPHEADER_ *h) override FWD(GetProperty(g, h))
    HRESULT WINAPI SetProperty(const GUID *g, const DIPROPHEADER_ *h) override FWD(SetProperty(g, h))
    HRESULT WINAPI Acquire() override FWD(Acquire())
    HRESULT WINAPI Unacquire() override FWD(Unacquire())
    HRESULT WINAPI GetDeviceState(DWORD n, void *p) override FWD(GetDeviceState(n, p))
    HRESULT WINAPI GetDeviceData(DWORD sz, DIDEVICEOBJECTDATA_ *d, DWORD *n, DWORD f) override FWD(GetDeviceData(sz, d, n, f))
    HRESULT WINAPI SetDataFormat(const DIDATAFORMAT_ *f) override FWD(SetDataFormat(f))
    HRESULT WINAPI SetEventNotification(HANDLE h) override FWD(SetEventNotification(h))
    HRESULT WINAPI SetCooperativeLevel(HWND h, DWORD f) override FWD(SetCooperativeLevel(h, f))
    HRESULT WINAPI GetObjectInfo(DIDEVICEOBJECTINSTANCE_T<C> *o, DWORD obj, DWORD how) override FWD(GetObjectInfo(o, obj, how))
    HRESULT WINAPI GetDeviceInfo(DIDEVICEINSTANCE_T<C> *d) override FWD(GetDeviceInfo(d))
    HRESULT WINAPI RunControlPanel(HWND h, DWORD f) override { if (h && !valid_hwnd(h)) return E_HANDLE_; FWD(RunControlPanel(h, f)) }
    HRESULT WINAPI CreateEffect(const GUID *g, const DIEFFECT_ *e, IDirectInputEffect **o, tt::IUnknown *u) override FWD(CreateEffect(g, e, o, u))
    HRESULT WINAPI EnumEffects(enum_effects_cb<C> cb, void *ctx, DWORD t) override FWD(EnumEffects(cb, ctx, t))
    HRESULT WINAPI GetEffectInfo(DIEFFECTINFO_T<C> *e, const GUID *g) override FWD(GetEffectInfo(e, g))
    HRESULT WINAPI GetForceFeedbackState(DWORD *o) override FWD(GetForceFeedbackState(o))
    HRESULT WINAPI SendForceFeedbackCommand(DWORD c) override FWD(SendForceFeedbackCommand(c))
    HRESULT WINAPI EnumCreatedEffectObjects(BOOL (WINAPI *cb)(IDirectInputEffect *, void *), void *ctx, DWORD f) override FWD(EnumCreatedEffectObjects(cb, ctx, f))
    HRESULT WINAPI Escape(DIEFFESCAPE_ *e) override FWD(Escape(e))
    HRESULT WINAPI TT_NOSP Poll() override FWD(Poll())
    HRESULT WINAPI TT_NOSP SendDeviceData(DWORD sz, const DIDEVICEOBJECTDATA_ *d, DWORD *n, DWORD f) override FWD(SendDeviceData(sz, d, n, f))
    HRESULT WINAPI EnumEffectsInFile(const C *f, void *cb, void *ctx, DWORD fl) override FWD(EnumEffectsInFile(f, cb, ctx, fl))
    HRESULT WINAPI WriteEffectToFile(const C *f, DWORD n, void *e, DWORD fl) override FWD(WriteEffectToFile(f, n, e, fl))
    HRESULT WINAPI BuildActionMap(void *m, const C *u, DWORD f) override FWD(BuildActionMap(m, u, f))
    HRESULT WINAPI SetActionMap(void *m, const C *u, DWORD f) override FWD(SetActionMap(m, u, f))
    HRESULT WINAPI GetImageInfo(void *h) override FWD(GetImageInfo(h))
#undef FWD
};
HRESULT new_devshell(const GUID &iid, void **out, bool di8)
{
    if (!out) return E_POINTER_;
    DevShell *s = new (std::nothrow) DevShell(di8);
    if (!s) return E_OUTOFMEMORY;
    auto *w = new (std::nothrow) DevShellT<WCHAR>(s);
    if (!w) { delete s; return E_OUTOFMEMORY; }
    s->face[1] = w;
    HRESULT hr = w->QueryInterface(iid, out);
    w->Release();
    return hr;
}
HRESULT com_didevice8(const GUID &iid, void **out) { return new_devshell(iid, out, true); }
HRESULT com_didevice7(const GUID &iid, void **out) { return new_devshell(iid, out, false); }

/* IDirectInputJoyConfig8 (QueryInterface on an IDirectInput8): joystick configuration as the
 * control panel sees it. Joystick ids are winmm's; each controller's type is its HID
 * "VID_xxxx&PID_xxxx" key with the product name as display name. Changing the configuration
 * needs the machine-wide joystick key: Acquire answers DIERR_INSUFFICIENTPRIVS as for a
 * standard (non-elevated) user, so the setters fail with DIERR_NOTACQUIRED. */
} // namespace

namespace tt_dinput_com {

struct JOYPOS_ { DWORD x, y, z, r, u, v; };
struct JOYREGHWCONFIG_ {
    DWORD hws_flags, hws_buttons, usage;
    struct { JOYPOS_ jmin, jmax, jcenter; } range; DWORD pov[4]; DWORD cal_flags;
    DWORD type, reserved;
};
struct DIJOYCONFIG_ { DWORD dwSize; GUID guidInstance; JOYREGHWCONFIG_ hwc; DWORD dwGain; WCHAR wszType[256], wszCallout[256]; GUID guidGameport; };
struct DIJOYTYPEINFO_ {
    DWORD dwSize; DWORD hws_flags, hws_buttons; GUID clsidConfig; WCHAR wszDisplayName[256], wszCallout[260];
    WCHAR wszHardwareId[256]; DWORD dwFlags1;           /* DX6 */
    DWORD dwFlags2; WCHAR wszMapFile[256];               /* DX8 */
};
struct DIJOYUSERVALUES_ { DWORD dwSize; DWORD timeout; struct { JOYPOS_ jmin, jmax, jcenter; } range; JOYPOS_ dead; WCHAR wszGlobalDriver[256], wszGameportEmulator[256]; };
static_assert(sizeof(DIJOYCONFIG_) == 1176 && sizeof(DIJOYTYPEINFO_) == 2092 && sizeof(DIJOYUSERVALUES_) == 1128, "dinputd.h layouts");

typedef void *HKEY;
struct IDirectInputJoyConfig8_ : tt::IUnknown {
    virtual HRESULT WINAPI Acquire() = 0;
    virtual HRESULT WINAPI Unacquire() = 0;
    virtual HRESULT WINAPI SetCooperativeLevel(HWND, DWORD) = 0;
    virtual HRESULT WINAPI SendNotify() = 0;
    virtual HRESULT WINAPI EnumTypes(BOOL (WINAPI *)(const WCHAR *, void *), void *) = 0;
    virtual HRESULT WINAPI GetTypeInfo(const WCHAR *, DIJOYTYPEINFO_ *, DWORD) = 0;
    virtual HRESULT WINAPI SetTypeInfo(const WCHAR *, const DIJOYTYPEINFO_ *, DWORD, WCHAR *) = 0;
    virtual HRESULT WINAPI DeleteType(const WCHAR *) = 0;
    virtual HRESULT WINAPI GetConfig(UINT, DIJOYCONFIG_ *, DWORD) = 0;
    virtual HRESULT WINAPI SetConfig(UINT, const DIJOYCONFIG_ *, DWORD) = 0;
    virtual HRESULT WINAPI DeleteConfig(UINT) = 0;
    virtual HRESULT WINAPI GetUserValues(DIJOYUSERVALUES_ *, DWORD) = 0;
    virtual HRESULT WINAPI SetUserValues(const DIJOYUSERVALUES_ *, DWORD) = 0;
    virtual HRESULT WINAPI AddNewHardware(HWND, const GUID *) = 0;
    virtual HRESULT WINAPI OpenTypeKey(const WCHAR *, DWORD, HKEY *) = 0;
    virtual HRESULT WINAPI OpenAppStatusKey(HKEY *) = 0;
};

} // namespace tt_dinput_com

namespace {
using namespace tt_dinput_com;
constexpr DWORD JOYCONFIG_DX5 = 1160, JOYTYPEINFO_DX5 = 1060, JOYTYPEINFO_DX6 = 1576;
constexpr DWORD DIJC_GUIDINSTANCE = 1, DIJC_REGHWCONFIGTYPE = 2, DIJC_GAIN = 4, DIJC_CALLOUT = 8, DIJC_WDMGAMEPORT = 0x10;
constexpr DWORD DITC_REGHWSETTINGS = 1, DITC_CLSIDCONFIG = 2, DITC_DISPLAYNAME = 4, DITC_CALLOUT = 8, DITC_HARDWAREID = 0x10,
                DITC_FLAGS1 = 0x20, DITC_FLAGS2 = 0x40, DITC_MAPFILE = 0x80;
constexpr DWORD DIJU_USERVALUES = 1, DIJU_GLOBALDRIVER = 2, DIJU_GAMEPORTEMULATOR = 4;
constexpr HRESULT DIERR_INSUFFICIENTPRIVS = (HRESULT)0x80040200, DIERR_NOMOREITEMS = (HRESULT)0x80070103, DIERR_CANCELLED = (HRESULT)0x80040401;
constexpr DWORD JOY_HWS_HASZ = 1, JOY_HWS_HASPOV = 2, JOY_HWS_ISGAMEPAD = 0x20, JOY_HWS_ISCARCTRL = 0x40, JOY_HWS_HASR = 0x80000,
                JOY_HWS_HASU = 0x800000, JOY_HWS_HASV = 0x1000000, JOY_US_PRESENT = 2, JOY_HW_CUSTOM = 1;
bool wcs_ieq(const WCHAR *a, const WCHAR *b)
{
    auto up = [](WCHAR c) { return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c; };
    for (; *a && up(*a) == up(*b); a++, b++) {}
    return up(*a) == up(*b);
}
/* "VID_045E&PID_028E", the controller's joystick type name */
void joy_type_name(const tt_joy_info &j, WCHAR *out)
{
    char n[32];
    snprintf(n, sizeof n, "VID_%04X&PID_%04X", j.vendor, j.product);
    copy_name(out, n, 256);
}
bool joy_of_type(const WCHAR *type, tt_joy_info *out)
{
    tt_joy_list_buf js;
    WCHAR t[256];
    for (int i = 0; i < js.n; i++) {
        joy_type_name(js[i], t);
        if (wcs_ieq(t, type)) { *out = js[i]; return true; }
    }
    return false;
}
void joy_hw_settings(const tt_joy_info &j, DWORD *flags, DWORD *buttons)
{
    dev_desc d;
    if (!desc_joy_into(d, j)) { *flags = 0; *buttons = 0; return; }
    Device *v = make_device(d, 0x800);
    if (!v) { *flags = 0; *buttons = 0; return; }
    DWORD f = 0, t = (BYTE)v->d.type8;
    if (t == DI8DEVTYPE_GAMEPAD) f |= JOY_HWS_ISGAMEPAD;
    if (t == DI8DEVTYPE_DRIVING) f |= JOY_HWS_ISCARCTRL;
    if (v->n_povs) f |= JOY_HWS_HASPOV;
    if (v->n_axes > 2) f |= JOY_HWS_HASZ;
    if (v->n_axes > 3) f |= JOY_HWS_HASR;
    if (v->n_axes > 4) f |= JOY_HWS_HASU;
    if (v->n_axes > 5) f |= JOY_HWS_HASV;
    *flags = f; *buttons = (DWORD)v->n_buttons;
    v->release();
}
const char media_props_key[] = "System\\CurrentControlSet\\Control\\MediaProperties\\PrivateProperties\\";
typedef LONG (WINAPI *RegOpenKeyExW_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
typedef LONG (WINAPI *RegCreateKeyExW_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);

class JoyConfig8 final : public IDirectInputJoyConfig8_ {
    DInput *s_;
public:
    explicit JoyConfig8(DInput *s) : s_(s) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return s_->inner.QueryInterface(iid, out);
    }
    ULONG WINAPI AddRef() override { return s_->inner.AddRef(); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return s_->inner.Release(); }
    HRESULT WINAPI Acquire() override { return DIERR_INSUFFICIENTPRIVS; }
    HRESULT WINAPI Unacquire() override { return DI_OK; }
    HRESULT WINAPI SetCooperativeLevel(HWND, DWORD flags) override
    {
        return flags == (DISCL_EXCLUSIVE | DISCL_BACKGROUND) ? DI_OK : DIERR_INVALIDPARAM;
    }
    HRESULT WINAPI SendNotify() override { return DIERR_NOTACQUIRED; }
    HRESULT WINAPI EnumTypes(BOOL (WINAPI *cb)(const WCHAR *, void *), void *ctx) override
    {
        if (!cb || !tt_code_callable((const void *)cb)) return DIERR_INVALIDPARAM;
        struct TypeBuf { WCHAR t[256]; };
        tt::GuestScratch<TypeBuf> tb;
        if (!tb) return DIERR_OUTOFMEMORY;
        tt::UnwindUndo tb_undo(tb.heap ? (void *)tb.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        struct EnumTypesState {
            tt_joy_list_buf js;
            std::vector<std::u16string> seen;
        };
        auto *st = new (std::nothrow) EnumTypesState();
        if (!st) { tb_undo.end(); return DIERR_OUTOFMEMORY; }
        tt::UnwindUndo st_undo(st, [](void *p) { delete static_cast<EnumTypesState *>(p); });
        if (st->js.n > 0 && !tt::try_vec_grow(st->seen, (size_t)st->js.n)) {
            st_undo.end();
            delete st;
            tb_undo.end();
            return DIERR_OUTOFMEMORY;
        }
        HRESULT hr = DI_OK;
        for (int i = 0; i < st->js.n; i++) {
            joy_type_name(st->js[i], tb->t);
            bool dup = false;
            for (const auto &prev : st->seen) {
                if (wcs_ieq((const WCHAR *)prev.c_str(), tb->t)) { dup = true; break; }
            }
            if (dup) continue;
            if (!tt_code_callable((const void *)cb)) { hr = DIERR_INVALIDPARAM; break; }
            std::u16string entry;
            size_t tlen = tt_wcslen(tb->t);
            if (!tt::try_str_reserve(entry, tlen) || !tt::try_vec_grow(st->seen, st->seen.size() + 1u)) {
                hr = DIERR_OUTOFMEMORY;
                break;
            }
            entry.assign((const char16_t *)tb->t, tlen);
            st->seen.push_back(std::move(entry));
            BOOL cont;
            { tt::AppCall app; cont = cb(tb->t, ctx); }
            if (cont == DIENUM_STOP) break;
        }
        st_undo.end();
        delete st;
        tb_undo.end();
        return hr;
    }
    HRESULT WINAPI GetTypeInfo(const WCHAR *type, DIJOYTYPEINFO_ *info, DWORD flags) override
    {
        if (!type || !info) return E_POINTER_;
        std::u16string tstr;
        tt_probe_str_status tst = tt_peek_cstr_u16(type, tstr, 256, false);
        if (tst == TT_PROBE_STR_OOM) return DIERR_OUTOFMEMORY;
        if (tst != TT_PROBE_STR_OK && tst != TT_PROBE_STR_TOO_LONG) return E_POINTER_;
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, &info->dwSize, sizeof sz)) return E_POINTER_;
        DWORD ok = DITC_REGHWSETTINGS | DITC_CLSIDCONFIG | DITC_DISPLAYNAME | DITC_CALLOUT;
        if (sz == JOYTYPEINFO_DX6) ok |= DITC_HARDWAREID | DITC_FLAGS1;
        else if (sz == sizeof(DIJOYTYPEINFO_)) ok |= DITC_HARDWAREID | DITC_FLAGS1 | DITC_FLAGS2 | DITC_MAPFILE;
        else if (sz != JOYTYPEINFO_DX5) return DIERR_INVALIDPARAM;
        if (flags & ~ok) return DIERR_INVALIDPARAM;
        if (!tt_mem_writable(info, sz)) return E_POINTER_;
        std::unique_ptr<tt_joy_info> jp(new (std::nothrow) tt_joy_info{});
        if (!jp) return DIERR_OUTOFMEMORY;
        if (tst == TT_PROBE_STR_TOO_LONG || !joy_of_type((const WCHAR *)tstr.c_str(), jp.get())) return DIERR_NOTFOUND;
        const tt_joy_info &j = *jp;
        std::unique_ptr<DIJOYTYPEINFO_> tmp(new (std::nothrow) DIJOYTYPEINFO_{});
        if (!tmp) return DIERR_OUTOFMEMORY;
        if (!tt_peek_copy(tmp.get(), info, sz)) return E_POINTER_;
        if (flags & DITC_REGHWSETTINGS) joy_hw_settings(j, &tmp->hws_flags, &tmp->hws_buttons);
        if (flags & DITC_CLSIDCONFIG) tmp->clsidConfig = GUID{};
        if (flags & DITC_DISPLAYNAME) copy_name(tmp->wszDisplayName, j.name[0] ? j.name : "Game Controller", 256);
        if (flags & DITC_CALLOUT) tmp->wszCallout[0] = 0;
        if (flags & DITC_HARDWAREID) {
            char h[64];
            snprintf(h, sizeof h, "HID\\VID_%04X&PID_%04X", j.vendor, j.product);
            copy_name(tmp->wszHardwareId, h, 256);
        }
        if (flags & DITC_FLAGS1) tmp->dwFlags1 = 0;
        if (flags & DITC_FLAGS2) tmp->dwFlags2 = 0;
        if (flags & DITC_MAPFILE) tmp->wszMapFile[0] = 0;
        if (!tt_poke_copy(info, tmp.get(), sz)) return E_POINTER_;
        return DI_OK;
    }
    HRESULT WINAPI SetTypeInfo(const WCHAR *, const DIJOYTYPEINFO_ *, DWORD, WCHAR *) override { return DIERR_NOTACQUIRED; }
    HRESULT WINAPI DeleteType(const WCHAR *) override { return DIERR_NOTACQUIRED; }
    HRESULT WINAPI GetConfig(UINT id, DIJOYCONFIG_ *info, DWORD flags) override
    {
        DWORD sz = 0;
        if (!info || !tt_peek_copy(&sz, &info->dwSize, sizeof sz)) return E_POINTER_;
        DWORD ok = DIJC_GUIDINSTANCE | DIJC_REGHWCONFIGTYPE | DIJC_GAIN | DIJC_CALLOUT;
        if (sz == sizeof(DIJOYCONFIG_)) ok |= DIJC_WDMGAMEPORT;
        else if (sz != JOYCONFIG_DX5) return DIERR_INVALIDPARAM;
        if (flags & ~ok) return DIERR_INVALIDPARAM;
        if (!tt_mem_writable(info, sz)) return E_POINTER_;
        uint32_t jid = tt_joy_winmm_id(id);
        tt_joy_info j;
        if (!jid || !tt_joy_info_of(jid, &j)) return DIERR_NOMOREITEMS;
        DIJOYCONFIG_ tmp{};
        if (!tt_peek_copy(&tmp, info, sz)) return E_POINTER_;
        if (flags & DIJC_GUIDINSTANCE) tmp.guidInstance = joy_instance_guid(j);
        if (flags & DIJC_REGHWCONFIGTYPE) {
            memset(&tmp.hwc, 0, sizeof tmp.hwc);
            joy_hw_settings(j, &tmp.hwc.hws_flags, &tmp.hwc.hws_buttons);
            tmp.hwc.usage = JOY_US_PRESENT;
            tmp.hwc.type = JOY_HW_CUSTOM;
            joy_type_name(j, tmp.wszType);
        }
        if (flags & DIJC_GAIN) tmp.dwGain = 10000;
        if (flags & DIJC_CALLOUT) tmp.wszCallout[0] = 0;
        if (flags & DIJC_WDMGAMEPORT) tmp.guidGameport = GUID{};
        if (!tt_poke_copy(info, &tmp, sz)) return E_POINTER_;
        return DI_OK;
    }
    HRESULT WINAPI SetConfig(UINT, const DIJOYCONFIG_ *, DWORD) override { return DIERR_NOTACQUIRED; }
    HRESULT WINAPI DeleteConfig(UINT) override { return DIERR_NOTACQUIRED; }
    HRESULT WINAPI GetUserValues(DIJOYUSERVALUES_ *uv, DWORD flags) override
    {
        DWORD sz = 0;
        if (!uv || !tt_peek_copy(&sz, &uv->dwSize, sizeof sz)) return E_POINTER_;
        if (sz != sizeof *uv || (flags & ~(DIJU_USERVALUES | DIJU_GLOBALDRIVER | DIJU_GAMEPORTEMULATOR))) return DIERR_INVALIDPARAM;
        if (!tt_mem_writable(uv, sizeof *uv)) return E_POINTER_;
        DIJOYUSERVALUES_ tmp{};
        if (!tt_peek_copy(&tmp, uv, sizeof tmp)) return E_POINTER_;
        if (flags & DIJU_USERVALUES) {   /* Windows' defaults: full 16-bit range, centred, no dead zone */
            tmp.timeout = 0;
            tmp.range.jmin = JOYPOS_{};
            tmp.range.jmax = JOYPOS_{ 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF };
            tmp.range.jcenter = JOYPOS_{ 0x7FFF, 0x7FFF, 0x7FFF, 0x7FFF, 0x7FFF, 0x7FFF };
            tmp.dead = JOYPOS_{};
        }
        if (flags & DIJU_GLOBALDRIVER) tmp.wszGlobalDriver[0] = 0;
        if (flags & DIJU_GAMEPORTEMULATOR) tmp.wszGameportEmulator[0] = 0;
        if (!tt_poke_copy(uv, &tmp, sizeof tmp)) return E_POINTER_;
        return DI_OK;
    }
    HRESULT WINAPI SetUserValues(const DIJOYUSERVALUES_ *, DWORD) override { return DIERR_NOTACQUIRED; }
    /* no gameport hardware wizard: as if the user cancelled it */
    HRESULT WINAPI AddNewHardware(HWND, const GUID *cls) override { return cls ? DIERR_CANCELLED : E_POINTER_; }
    HRESULT WINAPI OpenTypeKey(const WCHAR *type, DWORD access, HKEY *key) override
    {
        HKEY null_k = nullptr;
        if (!type || !key || !tt_poke_copy(key, &null_k, sizeof(null_k))) return E_POINTER_;
        std::u16string wtype;
        bool oom = false;
        if (!tt_peek_guest_wstr(type, wtype, false, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER_;
        if (access & ~(DWORD)0x20019 /* KEY_READ */) return DIERR_NOTACQUIRED;
        static constexpr char kOemSub[] = "Joystick\\OEM\\";
        size_t pfx_len = strlen(media_props_key) + (sizeof(kOemSub) - 1u);
        size_t total = 0;
        std::u16string path;
        if (!tt::checked_add(pfx_len, wtype.size(), &total) || !tt::try_str_reserve(path, total))
            return E_OUTOFMEMORY;
        for (const char *q = media_props_key; *q; q++) path.push_back((char16_t)(unsigned char)*q);
        for (const char *q = kOemSub; *q; q++) path.push_back((char16_t)(unsigned char)*q);
        path.append(wtype);
        LONG r = DI_API("advapi32", "RegOpenKeyExW", RegOpenKeyExW_t)((HKEY)(ULONG_PTR)0x80000002, (const WCHAR *)path.c_str(), 0, access, key);
        return r ? (HRESULT)(0x80070000u | (DWORD)r) : DI_OK;
    }
    HRESULT WINAPI OpenAppStatusKey(HKEY *key) override
    {
        HKEY null_k = nullptr;
        if (!key || !tt_poke_copy(key, &null_k, sizeof(null_k))) return E_POINTER_;
        WCHAR path[256];
        copy_name(path, media_props_key, 256);
        size_t n = 0;
        while (path[n]) n++;
        copy_name(path + n, "DirectInput", 256 - n);
        LONG r = DI_API("advapi32", "RegCreateKeyExW", RegCreateKeyExW_t)((HKEY)(ULONG_PTR)0x80000001, path, 0, nullptr,
                                                                                         0, 0xF003F /* KEY_ALL_ACCESS */, nullptr, key, nullptr);
        return r ? (HRESULT)(0x80070000u | (DWORD)r) : DI_OK;
    }
};
void *new_joyconfig(DInput *s) { return new (std::nothrow) JoyConfig8(s); }
void delete_joyconfig(void *p) { delete (JoyConfig8 *)p; }
} // namespace
TT_COM_CLASS(DirectInput8, CLSID_DirectInput8, com_dinput8)
TT_COM_CLASS(DirectInput, CLSID_DirectInput, com_dinput7)
TT_COM_CLASS(DirectInputDevice8, CLSID_DirectInputDevice8, com_didevice8)
TT_COM_CLASS(DirectInputDevice, CLSID_DirectInputDevice, com_didevice7)

static bool di7_iid_ok(const GUID &g)
{
    return g == IID_IDirectInputA || g == IID_IDirectInputW ||
           g == IID_IDirectInput2A || g == IID_IDirectInput2W ||
           g == IID_IDirectInput7A || g == IID_IDirectInput7W;
}
static bool valid_outer_unk(tt::IUnknown *outer)
{
    void *vtbl = nullptr;
    if (!outer || !tt_peek_ptr(outer, &vtbl) || !vtbl) return false;
    void *slot = nullptr;
    for (size_t i = 0; i < 3; i++)
        if (!tt_peek_ptr((const uint8_t *)vtbl + i * sizeof(void *), &slot)) return false;
    return true;
}
static WINAPI HRESULT tt_DirectInput8Create(HINSTANCE inst, DWORD ver, const GUID *iid, void **out, tt::IUnknown *outer)
{
    if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_POINTER_;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER_;
    *out = nullptr;
    if (outer) {
        if (!valid_outer_unk(outer)) return DIERR_INVALIDPARAM;
        if (!(*iid == IID_IDirectInput8A || *iid == IID_IDirectInput8W)) return DIERR_NOINTERFACE;
        return DI_OK;
    }
    if (!(*iid == IID_IDirectInput8A || *iid == IID_IDirectInput8W)) return DIERR_NOINTERFACE;
    tt::IUnknown *u = nullptr;
    HRESULT hr = new_dinput(*iid, (void **)&u, true);
    if (hr) return hr;
    IDirectInput8T<WCHAR> *w = nullptr;
    hr = u->QueryInterface(IID_IDirectInput8W, (void **)&w);
    if (FAILED(hr) || !w) { u->Release(); return FAILED(hr) ? hr : E_OUTOFMEMORY; }
    hr = w->Initialize(inst, ver);
    w->Release();
    if (hr) { u->Release(); return hr; }
    *out = u;
    return DI_OK;
}
static HRESULT dinput_create7(HINSTANCE inst, DWORD ver, const GUID &iid, void **out, tt::IUnknown *outer)
{
    if (!di7_iid_ok(iid)) return DIERR_NOINTERFACE;
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER_;
    *out = nullptr;
    if (outer) {
        if (!valid_outer_unk(outer)) return DIERR_INVALIDPARAM;
        return DI_OK;
    }
    tt::IUnknown *u = nullptr;
    HRESULT hr = new_dinput(iid, (void **)&u, false);
    if (hr) return hr == E_OUTOFMEMORY ? DIERR_OUTOFMEMORY : DIERR_NOINTERFACE;
    IDirectInput7T<WCHAR> *w = nullptr;
    hr = u->QueryInterface(IID_IDirectInput7W, (void **)&w);
    if (FAILED(hr) || !w) { u->Release(); return FAILED(hr) ? hr : DIERR_OUTOFMEMORY; }
    hr = w->Initialize(inst, ver);
    w->Release();
    if (hr) { u->Release(); return hr; }
    *out = u;
    return DI_OK;
}
static WINAPI HRESULT tt_DirectInputCreateEx(HINSTANCE inst, DWORD ver, const GUID *iid, void **out, tt::IUnknown *outer)
{
    if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_POINTER_;
    return dinput_create7(inst, ver, *iid, out, outer);
}
static WINAPI HRESULT tt_DirectInputCreateW(HINSTANCE inst, DWORD ver, void **out, tt::IUnknown *outer)
{ return dinput_create7(inst, ver, ver >= 0x700 ? IID_IDirectInput7W : IID_IDirectInputW, out, outer); }
static WINAPI HRESULT tt_DirectInputCreateA(HINSTANCE inst, DWORD ver, void **out, tt::IUnknown *outer)
{ return dinput_create7(inst, ver, ver >= 0x700 ? IID_IDirectInput7A : IID_IDirectInputA, out, outer); }

/* c_dfDIJoystick, which dinput8 exports through GetdfDIJoystick */
static const DIOBJECTDATAFORMAT_ df_joystick_objs[] = {
    { &GUID_XAxis, 0, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_YAxis, 4, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_ZAxis, 8, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_RxAxis, 12, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_RyAxis, 16, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_RzAxis, 20, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_Slider, 24, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_Slider, 28, DIDFT_OPTIONAL | DIDFT_AXIS | DIDFT_ANYINSTANCE, DIDOI_ASPECTPOSITION },
    { &GUID_POV, 32, DIDFT_OPTIONAL | DIDFT_POV | DIDFT_ANYINSTANCE, 0 }, { &GUID_POV, 36, DIDFT_OPTIONAL | DIDFT_POV | DIDFT_ANYINSTANCE, 0 },
    { &GUID_POV, 40, DIDFT_OPTIONAL | DIDFT_POV | DIDFT_ANYINSTANCE, 0 }, { &GUID_POV, 44, DIDFT_OPTIONAL | DIDFT_POV | DIDFT_ANYINSTANCE, 0 },
#define B(n) { nullptr, 48 + n, DIDFT_OPTIONAL | DIDFT_BUTTON | DIDFT_ANYINSTANCE, 0 }
    B(0), B(1), B(2), B(3), B(4), B(5), B(6), B(7), B(8), B(9), B(10), B(11), B(12), B(13), B(14), B(15),
    B(16), B(17), B(18), B(19), B(20), B(21), B(22), B(23), B(24), B(25), B(26), B(27), B(28), B(29), B(30), B(31),
#undef B
};
static const DIDATAFORMAT_ df_joystick = { sizeof(DIDATAFORMAT_), sizeof(DIOBJECTDATAFORMAT_), DIDF_ABSAXIS, 80,
                                           (DWORD)(sizeof df_joystick_objs / sizeof *df_joystick_objs), (DIOBJECTDATAFORMAT_ *)df_joystick_objs };
static pthread_mutex_t df_joystick_lock = PTHREAD_MUTEX_INITIALIZER;
static const DIDATAFORMAT_ *df_joystick_guest = nullptr;
static WINAPI const DIDATAFORMAT_ *tt_GetdfDIJoystick(void)
{
    if (const DIDATAFORMAT_ *cached = __atomic_load_n(&df_joystick_guest, __ATOMIC_ACQUIRE))
        return cached;
    tt::SysvScopedLock l(df_joystick_lock);
    if (df_joystick_guest) return df_joystick_guest;
    /* Materialize in low guest heap so clamped SetDataFormat probes succeed on non-LAA i386. */
    struct GuestDfJoy {
        DIDATAFORMAT_ df;
        DIOBJECTDATAFORMAT_ objs[sizeof(df_joystick_objs) / sizeof(*df_joystick_objs)];
        GUID guids[8];
    };
    GuestDfJoy *g = (GuestDfJoy *)tt_heap_alloc(sizeof(GuestDfJoy), false);
    if (!g) return nullptr;
    static const GUID *const src_guids[8] = {
        &GUID_XAxis, &GUID_YAxis, &GUID_ZAxis, &GUID_RxAxis, &GUID_RyAxis, &GUID_RzAxis, &GUID_Slider, &GUID_POV
    };
    for (int i = 0; i < 8; i++) g->guids[i] = *src_guids[i];
    memcpy(g->objs, df_joystick_objs, sizeof(df_joystick_objs));
    for (size_t k = 0; k < sizeof(df_joystick_objs) / sizeof(*df_joystick_objs); k++) {
        if (!g->objs[k].pguid) continue;
        for (int i = 0; i < 8; i++) {
            if (g->objs[k].pguid == src_guids[i]) { g->objs[k].pguid = &g->guids[i]; break; }
        }
    }
    g->df = df_joystick;
    g->df.rgodf = g->objs;
    __atomic_store_n(&df_joystick_guest, &g->df, __ATOMIC_RELEASE);
    return &g->df;
}
static WINAPI HRESULT tt_di_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_di_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_dll_get_class_object(clsid, iid, out);
}
static WINAPI HRESULT tt_di_DllRegisterServer(void) { return S_OK; }
/* test hook (TITANIA_TEST_HOOKS=1): gap: see test_acquire_gap, NULL turns it off; FALSE without test hooks */
static WINAPI BOOL tt_TitaniaDinputTest(volatile LONG *gap)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    __atomic_store_n(&test_gap, gap, __ATOMIC_RELEASE);
    return TRUE;
}

TT_EXPORTS("dinput8", dinput8, TT_X(DirectInput8Create), TT_X(GetdfDIJoystick), TT_X(TitaniaDinputTest), { "DllCanUnloadNow", (void *)tt_di_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_di_DllGetClassObject }, { "DllRegisterServer", (void *)tt_di_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_di_DllRegisterServer })
TT_EXPORTS("dinput", dinput, TT_X(DirectInputCreateA), TT_X(DirectInputCreateW), TT_X(DirectInputCreateEx),
    { "DllCanUnloadNow", (void *)tt_di_DllCanUnloadNow }, { "DllGetClassObject", (void *)tt_di_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_di_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_di_DllRegisterServer })
