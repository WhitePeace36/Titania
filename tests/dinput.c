/* DirectInput 8 and 7 (src/dinput.cpp) against the SDK headers: creation and version checks,
 * enumeration, keyboard and mouse fed by SendInput (src/user32.cpp), data formats, immediate and
 * buffered data, properties, cooperative levels, event notification, and a synthetic flight stick
 * with force feedback (tests/fake_joy.py through TITANIA_INPUT_DIR). At least one successful and
 * one failing case per method. */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <dinput.h>
#include <dinputd.h>

/* dinput.dll's creators: the SDK header declares them only for DIRECTINPUT_VERSION < 0x800 */
HRESULT WINAPI DirectInputCreateA(HINSTANCE, DWORD, IDirectInputA **, IUnknown *);
HRESULT WINAPI DirectInputCreateW(HINSTANCE, DWORD, IDirectInputW **, IUnknown *);
HRESULT WINAPI DirectInputCreateEx(HINSTANCE, DWORD, REFIID, LPVOID *, IUnknown *);
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

static HINSTANCE inst;
static const GUID GUID_bogus = { 0x12345678, 0x1234, 0x1234, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static void key(WORD vk, WORD scan, DWORD flags)
{
    INPUT in = { 0 };
    in.type = INPUT_KEYBOARD; in.ki.wVk = vk; in.ki.wScan = scan; in.ki.dwFlags = flags;
    CHECK(SendInput(1, &in, sizeof in) == 1);
}
static void mouse(LONG dx, LONG dy, DWORD data, DWORD flags)
{
    INPUT in = { 0 };
    in.type = INPUT_MOUSE; in.mi.dx = dx; in.mi.dy = dy; in.mi.mouseData = data; in.mi.dwFlags = flags;
    CHECK(SendInput(1, &in, sizeof in) == 1);
}

static int enum_count, enum_kbd, enum_mouse, enum_joy, enum_stop_calls;
static GUID joy_guid; static DWORD joy_type; static char joy_name[MAX_PATH];
static BOOL CALLBACK count_devices(const DIDEVICEINSTANCEA *d, void *ctx)
{
    enum_count++;
    if (IsEqualGUID(&d->guidInstance, &GUID_SysKeyboard)) enum_kbd++;
    else if (IsEqualGUID(&d->guidInstance, &GUID_SysMouse)) enum_mouse++;
    else { enum_joy++; joy_guid = d->guidInstance; joy_type = d->dwDevType; strcpy(joy_name, d->tszProductName); }
    return ctx ? DIENUM_STOP : DIENUM_CONTINUE;
}
static BOOL CALLBACK count_devices_w(const DIDEVICEINSTANCEW *d, void *ctx) { (void)d; (void)ctx; enum_stop_calls++; return DIENUM_STOP; }
static int obj_count;
static BOOL CALLBACK count_objects(const DIDEVICEOBJECTINSTANCEA *o, void *ctx) { (void)o; (void)ctx; obj_count++; return DIENUM_CONTINUE; }
static int effect_count;
static BOOL CALLBACK count_effects(const DIEFFECTINFOA *e, void *ctx) { (void)e; (void)ctx; effect_count++; return DIENUM_CONTINUE; }
static BOOL CALLBACK enum_created_cb(LPDIRECTINPUTEFFECT eff, void *ctx)
{
    (void)ctx;
    GUID g;
    if (eff) IDirectInputEffect_GetEffectGuid(eff, &g);
    return DIENUM_CONTINUE;
}
struct eff_race_arg { IDirectInputDevice8A *dev; volatile LONG stop; };
static DWORD WINAPI effect_race_thr(void *p)
{
    struct eff_race_arg *a = (struct eff_race_arg *)p;
    while (!a->stop) {
        IDirectInputEffect *e1 = NULL, *e2 = NULL;
        if (IDirectInputDevice8_CreateEffect(a->dev, &GUID_ConstantForce, NULL, &e1, NULL) == DI_OK && e1)
            IDirectInputEffect_Release(e1);
        if (IDirectInputDevice8_CreateEffect(a->dev, &GUID_Sine, NULL, &e2, NULL) == DI_OK && e2)
            IDirectInputEffect_Release(e2);
    }
    return 0;
}

static void test_create(void)
{
    IDirectInput8A *di = (IDirectInput8A *)1;
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, NULL, NULL), E_POINTER);
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInputA, (void **)&di, NULL), DIERR_NOINTERFACE);
    CHECK_HR(DirectInput8Create(NULL, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DIERR_INVALIDPARAM);
    CHECK(di == NULL);
    CHECK_HR(DirectInput8Create(inst, 0, &IID_IDirectInput8A, (void **)&di, NULL), DIERR_NOTINITIALIZED);
    CHECK_HR(DirectInput8Create(inst, 0x0700, &IID_IDirectInput8A, (void **)&di, NULL), DIERR_BETADIRECTINPUTVERSION);
    CHECK_HR(DirectInput8Create(inst, 0x0900, &IID_IDirectInput8A, (void **)&di, NULL), DIERR_OLDDIRECTINPUTVERSION);
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, (IUnknown *)1), DIERR_NOAGGREGATION);
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);
    if (di) {
        IDirectInput8W *w = NULL; IUnknown *old = NULL;
        CHECK_HR(IDirectInput8_QueryInterface(di, &IID_IDirectInput8W, (void **)&w), S_OK);
        CHECK_HR(IDirectInput8_QueryInterface(di, &IID_IDirectInput7A, (void **)&old), E_NOINTERFACE);   /* DirectInput8 objects are not DI7 */
        CHECK_HR(IDirectInput8_Initialize(di, inst, 0x0801), DIERR_OLDDIRECTINPUTVERSION);
        if (w) IDirectInput8_Release(w);
        IDirectInput8_Release(di);
    }
    /* CoCreateInstance gives an uninitialised object */
    CoInitialize(NULL);
    di = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectInput8, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectInput8A, (void **)&di), S_OK);
    if (di) {
        CHECK_HR(IDirectInput8_EnumDevices(di, 0, count_devices, NULL, 0), DIERR_NOTINITIALIZED);
        CHECK_HR(IDirectInput8_Initialize(di, inst, DIRECTINPUT_VERSION), DI_OK);
        CHECK_HR(IDirectInput8_EnumDevices(di, 0, count_devices, NULL, 0), DI_OK);
        IDirectInput8_Release(di);
    }
    CoUninitialize();
}

static void test_enum(IDirectInput8A *di)
{
    enum_count = enum_kbd = enum_mouse = 0;
    CHECK_HR(IDirectInput8_EnumDevices(di, DI8DEVCLASS_ALL, count_devices, NULL, DIEDFL_ATTACHEDONLY), DI_OK);
    CHECK(enum_kbd == 1 && enum_mouse == 1 && enum_count >= 2);
    enum_count = enum_kbd = enum_mouse = 0;
    CHECK_HR(IDirectInput8_EnumDevices(di, DI8DEVCLASS_KEYBOARD, count_devices, NULL, 0), DI_OK);
    CHECK(enum_count == 1 && enum_kbd == 1);
    enum_count = 0;
    CHECK_HR(IDirectInput8_EnumDevices(di, DI8DEVTYPE_MOUSE, count_devices, NULL, 0), DI_OK);
    CHECK(enum_count == 1 && enum_mouse == 1);
    enum_count = 0;
    CHECK_HR(IDirectInput8_EnumDevices(di, DI8DEVCLASS_ALL, count_devices, (void *)1, 0), DI_OK);   /* DIENUM_STOP */
    CHECK(enum_count == 1);
    enum_count = 0;
    CHECK_HR(IDirectInput8_EnumDevices(di, DI8DEVCLASS_KEYBOARD, count_devices, NULL, DIEDFL_FORCEFEEDBACK), DI_OK);
    CHECK(enum_count == 0);
    CHECK_HR(IDirectInput8_EnumDevices(di, 5, count_devices, NULL, 0), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInput8_EnumDevices(di, 0, count_devices, NULL, 0x8), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInput8_EnumDevices(di, 0, NULL, NULL, 0), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInput8_GetDeviceStatus(di, &GUID_SysKeyboard), DI_OK);
    CHECK_HR(IDirectInput8_GetDeviceStatus(di, &GUID_bogus), DIERR_DEVICENOTREG);
    CHECK_HR(IDirectInput8_RunControlPanel(di, NULL, 0), DI_OK);
    CHECK_HR(IDirectInput8_RunControlPanel(di, NULL, 1), DIERR_INVALIDPARAM);
    GUID g;
    CHECK_HR(IDirectInput8_FindDevice(di, &GUID_bogus, "nothing", &g), DIERR_DEVICENOTREG);
    IDirectInputDevice8A *dev = (IDirectInputDevice8A *)1;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_bogus, &dev, NULL), DIERR_DEVICENOTREG);
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, NULL, NULL), E_POINTER);
    CHECK_HR(IDirectInput8_ConfigureDevices(di, NULL, NULL, 0, NULL), DIERR_UNSUPPORTED);
}

static void test_keyboard(IDirectInput8A *di)
{
    IDirectInputDevice8A *kb = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    if (!kb) return;
    IDirectInputDevice7A *old = NULL;
    CHECK_HR(IDirectInputDevice8_QueryInterface(kb, &IID_IDirectInputDevice7A, (void **)&old), E_NOINTERFACE);

    DIDEVCAPS caps = { sizeof caps };
    CHECK_HR(IDirectInputDevice8_GetCapabilities(kb, &caps), DI_OK);
    CHECK(caps.dwFlags & DIDC_ATTACHED);
    CHECK(GET_DIDEVICE_TYPE(caps.dwDevType) == DI8DEVTYPE_KEYBOARD && caps.dwButtons > 100 && caps.dwAxes == 0);
    caps.dwSize = 12;
    CHECK_HR(IDirectInputDevice8_GetCapabilities(kb, &caps), DIERR_INVALIDPARAM);
    DIDEVICEINSTANCEA di_ = { sizeof di_ };
    CHECK_HR(IDirectInputDevice8_GetDeviceInfo(kb, &di_), DI_OK);
    CHECK(IsEqualGUID(&di_.guidInstance, &GUID_SysKeyboard) && di_.tszInstanceName[0]);
    DIDEVICEINSTANCE_DX3A dx3 = { sizeof dx3 };
    CHECK_HR(IDirectInputDevice8_GetDeviceInfo(kb, (DIDEVICEINSTANCEA *)&dx3), DI_OK);
    di_.dwSize = 8;
    CHECK_HR(IDirectInputDevice8_GetDeviceInfo(kb, &di_), DIERR_INVALIDPARAM);

    obj_count = 0;
    CHECK_HR(IDirectInputDevice8_EnumObjects(kb, count_objects, NULL, DIDFT_ALL), DI_OK);
    CHECK(obj_count == (int)caps.dwButtons);
    obj_count = 0;
    CHECK_HR(IDirectInputDevice8_EnumObjects(kb, count_objects, NULL, DIDFT_AXIS), DI_OK);
    CHECK(obj_count == 0);
    CHECK_HR(IDirectInputDevice8_EnumObjects(kb, NULL, NULL, DIDFT_ALL), DIERR_INVALIDPARAM);

    DIDEVICEOBJECTINSTANCEA oi = { sizeof oi };
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(kb, &oi, DIDFT_MAKEINSTANCE(DIK_A) | DIDFT_PSHBUTTON, DIPH_BYID), DI_OK);
    CHECK(IsEqualGUID(&oi.guidType, &GUID_Key) && oi.dwOfs == DIK_A && DIDFT_GETINSTANCE(oi.dwType) == DIK_A);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(kb, &oi, DIDFT_MAKEINSTANCE(0) | DIDFT_PSHBUTTON, DIPH_BYID), DIERR_NOTFOUND);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(kb, &oi, 0, DIPH_DEVICE), DIERR_INVALIDPARAM);
    oi.dwSize = 16;
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(kb, &oi, DIK_A, DIPH_BYOFFSET), DIERR_INVALIDPARAM);

    /* data formats */
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DIERR_INVALIDPARAM);             /* no format yet */
    DIDATAFORMAT bad = c_dfDIKeyboard; bad.dwSize = 8;
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &bad), DIERR_INVALIDPARAM);
    DIOBJECTDATAFORMAT need_axis = { &GUID_XAxis, 0, DIDFT_AXIS | DIDFT_ANYINSTANCE, 0 };
    DIDATAFORMAT axis_fmt = { sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_ABSAXIS, 4, 1, &need_axis };
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &axis_fmt), DIERR_INVALIDPARAM);   /* a keyboard has no axis */
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DI_OK);

    /* cooperative levels */
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, NULL, DISCL_BACKGROUND), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, NULL, DISCL_EXCLUSIVE | DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, NULL, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), E_HANDLE);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, (HWND)0xdead, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), E_HANDLE);
    HWND hwnd = CreateWindowA("static", "dinput", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    CHECK(hwnd != NULL);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, hwnd, DISCL_EXCLUSIVE | DISCL_BACKGROUND), DIERR_UNSUPPORTED);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, hwnd, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    if (GetForegroundWindow() != hwnd) CHECK_HR(IDirectInputDevice8_Acquire(kb), DIERR_OTHERAPPHASPRIO);   /* never activated */
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);

    /* properties */
    DIPROPDWORD pd = { { sizeof pd, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 32 };
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DI_OK);
    pd.dwData = 0;
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DI_OK);
    CHECK(pd.dwData == 32);
    pd.diph.dwHeaderSize = 8;
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DIERR_INVALIDPARAM);
    pd.diph.dwHeaderSize = sizeof(DIPROPHEADER);
    pd.diph.dwObj = 1;
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DIERR_INVALIDPARAM);   /* DIPH_DEVICE needs dwObj 0 */
    pd.diph.dwObj = 0;
    DIPROPRANGE pr = { { sizeof pr, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 0, 100 };
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_RANGE, &pr.diph), DIERR_UNSUPPORTED);
    DIPROPSTRING ps = { { sizeof ps, sizeof(DIPROPHEADER), DIK_A, DIPH_BYOFFSET } };
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, DIPROP_KEYNAME, &ps.diph), DI_OK);
    CHECK(ps.wsz[0] == 'A' && ps.wsz[1] == 0);
    DIPROPDWORD sc = { { sizeof sc, sizeof(DIPROPHEADER), DIK_RCONTROL, DIPH_BYOFFSET } };
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, DIPROP_SCANCODE, &sc.diph), DI_OK);
    CHECK(sc.dwData == DIK_RCONTROL);
    sc.diph.dwObj = 0xFFF;
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, DIPROP_SCANCODE, &sc.diph), DIERR_NOTFOUND);
    pd.diph.dwObj = 0;
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, DIPROP_VIDPID, &pd.diph), DIERR_UNSUPPORTED);
    ps.diph.dwObj = 0; ps.diph.dwHow = DIPH_DEVICE;
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_PRODUCTNAME, &ps.diph), DIERR_READONLY);
    CHECK_HR(IDirectInputDevice8_GetProperty(kb, (REFGUID)(UINT_PTR)99, &pd.diph), DIERR_UNSUPPORTED);

    /* immediate and buffered data from injected keys */
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK_HR(IDirectInputDevice8_SetEventNotification(kb, (HANDLE)0xdead0), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_SetEventNotification(kb, ev), DI_OK);
    BYTE st[256];
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DIERR_NOTACQUIRED);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_NOEFFECT);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DIERR_ACQUIRED);
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DIERR_ACQUIRED);
    CHECK_HR(IDirectInputDevice8_SetEventNotification(kb, NULL), DIERR_ACQUIRED);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, 255, st), DIERR_INVALIDPARAM);
    key('A', 0, 0);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_A] == 0x80 && st[DIK_B] == 0);
    key(VK_CONTROL, 0, KEYEVENTF_EXTENDEDKEY);                                  /* right control */
    key(0, 0x30 /* B */, KEYEVENTF_SCANCODE);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_RCONTROL] == 0x80 && st[DIK_LCONTROL] == 0 && st[DIK_B] == 0x80);
    key('A', 0, KEYEVENTF_KEYUP); key(VK_CONTROL, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP); key(0, 0x30, KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_A] == 0 && st[DIK_RCONTROL] == 0 && st[DIK_B] == 0);
    DIDEVICEOBJECTDATA od[16]; DWORD n = 2;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, DIGDD_PEEK), DI_OK);
    CHECK(n == 2 && od[0].dwOfs == DIK_A && od[0].dwData == 0x80 && od[1].dwOfs == DIK_RCONTROL);
    CHECK((int)(od[1].dwSequence - od[0].dwSequence) > 0);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 6 && od[3].dwOfs == DIK_A && od[3].dwData == 0);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 0);
    n = 1;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, 12, od, &n, 0), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, NULL, 0), DIERR_INVALIDPARAM);
    /* overflow: 40 events into a 32-entry buffer */
    for (int i = 0; i < 20; i++) { key('C', 0, 0); key('C', 0, KEYEVENTF_KEYUP); }
    n = INFINITE;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], NULL, &n, 0), DI_BUFFEROVERFLOW);   /* flush */
    CHECK(n == 32);
    CHECK_HR(IDirectInputDevice8_Poll(kb), DI_NOEFFECT);
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_NOEFFECT);
    CHECK_HR(IDirectInputDevice8_Poll(kb), DIERR_NOTACQUIRED);
    n = 1;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DIERR_NOTACQUIRED);
    pd.dwData = 0;
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DIERR_NOTBUFFERED);
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, NULL, NULL, 0), DIERR_UNSUPPORTED);
    IDirectInputEffect *eff = (IDirectInputEffect *)1;
    CHECK_HR(IDirectInputDevice8_CreateEffect(kb, &GUID_ConstantForce, NULL, &eff, NULL), DIERR_UNSUPPORTED);
    IDirectInputDevice8_Release(kb);
    CloseHandle(ev);
    DestroyWindow(hwnd);
}

static void test_mouse(IDirectInput8A *di)
{
    IDirectInputDevice8A *m = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &m, NULL), DI_OK);
    if (!m) return;
    DIDEVCAPS caps = { sizeof caps };
    CHECK_HR(IDirectInputDevice8_GetCapabilities(m, &caps), DI_OK);
    CHECK(GET_DIDEVICE_TYPE(caps.dwDevType) == DI8DEVTYPE_MOUSE && caps.dwAxes == 3 && caps.dwButtons == 8);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(m, &c_dfDIMouse2), DI_OK);
    DIPROPDWORD pd = { { sizeof pd, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 0 };
    CHECK_HR(IDirectInputDevice8_GetProperty(m, DIPROP_AXISMODE, &pd.diph), DI_OK);
    CHECK(pd.dwData == DIPROPAXISMODE_REL);
    pd.diph.dwObj = DIMOFS_Z; pd.diph.dwHow = DIPH_BYOFFSET;
    CHECK_HR(IDirectInputDevice8_GetProperty(m, DIPROP_GRANULARITY, &pd.diph), DI_OK);
    CHECK(pd.dwData == WHEEL_DELTA);
    pd.diph.dwObj = 0; pd.diph.dwHow = DIPH_DEVICE; pd.dwData = 16;
    CHECK_HR(IDirectInputDevice8_SetProperty(m, DIPROP_BUFFERSIZE, &pd.diph), DI_OK);
    pd.dwData = 5;
    CHECK_HR(IDirectInputDevice8_SetProperty(m, DIPROP_AXISMODE, &pd.diph), DIERR_INVALIDPARAM);
    DIPROPRANGE pr = { { sizeof pr, sizeof(DIPROPHEADER), DIMOFS_X, DIPH_BYOFFSET } };
    CHECK_HR(IDirectInputDevice8_GetProperty(m, DIPROP_RANGE, &pr.diph), DIERR_UNSUPPORTED);
    CHECK_HR(IDirectInputDevice8_Acquire(m), DI_OK);
    DIMOUSESTATE2 s;
    mouse(10, -5, 0, MOUSEEVENTF_MOVE);
    mouse(3, 0, 0, MOUSEEVENTF_MOVE);
    mouse(0, 0, WHEEL_DELTA, MOUSEEVENTF_WHEEL);
    mouse(0, 0, 0, MOUSEEVENTF_LEFTDOWN);
    mouse(0, 0, XBUTTON2, MOUSEEVENTF_XDOWN);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(m, sizeof s, &s), DI_OK);
    CHECK(s.lX == 13 && s.lY == -5 && s.lZ == WHEEL_DELTA && s.rgbButtons[0] == 0x80 && s.rgbButtons[1] == 0 && s.rgbButtons[4] == 0x80);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(m, sizeof s, &s), DI_OK);
    CHECK(s.lX == 0 && s.lY == 0 && s.lZ == 0 && s.rgbButtons[0] == 0x80);       /* relative: motion since the last call */
    mouse(0, 0, 0, MOUSEEVENTF_LEFTUP);
    mouse(0, 0, XBUTTON2, MOUSEEVENTF_XUP);
    DIDEVICEOBJECTDATA od[16]; DWORD n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(m, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 8 && od[0].dwOfs == DIMOFS_X && (LONG)od[0].dwData == 10 && od[1].dwOfs == DIMOFS_Y && (LONG)od[1].dwData == -5);
    CHECK(od[3].dwOfs == DIMOFS_Z && od[4].dwOfs == DIMOFS_BUTTON0 && od[4].dwData == 0x80 && od[5].dwOfs == DIMOFS_BUTTON4);
    DIDEVICEOBJECTDATA_DX3 o3[4]; n = 4;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(m, sizeof o3[0], (DIDEVICEOBJECTDATA *)o3, &n, 0), DI_OK);   /* DX3-sized records */
    CHECK(n == 0);
    pd.dwData = DIPROPAXISMODE_ABS;
    CHECK_HR(IDirectInputDevice8_SetProperty(m, DIPROP_AXISMODE, &pd.diph), DIERR_ACQUIRED);
    IDirectInputDevice8_Unacquire(m);
    CHECK_HR(IDirectInputDevice8_SetProperty(m, DIPROP_AXISMODE, &pd.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(m), DI_OK);
    mouse(4, 4, 0, MOUSEEVENTF_MOVE);
    mouse(4, 4, 0, MOUSEEVENTF_MOVE);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(m, sizeof s, &s), DI_OK);
    CHECK(s.lX == 8 && s.lY == 8);                                               /* absolute: the position accumulates */
    CHECK_HR(IDirectInputDevice8_GetDeviceState(m, sizeof s, &s), DI_OK);
    CHECK(s.lX == 8);
    /* SendInput itself */
    INPUT in = { 0 };
    SetLastError(0xdeadbeef);
    CHECK(SendInput(0, &in, sizeof in) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(SendInput(1, &in, sizeof in - 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(SendInput(1, NULL, sizeof in) == 0 && GetLastError() == ERROR_NOACCESS);
    POINT before, after;
    GetCursorPos(&before);
    HWND mw = CreateWindowA("STATIC", "", WS_POPUP | WS_VISIBLE | SS_NOTIFY, before.x - 10, before.y - 10, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(mw != NULL);
    in.type = INPUT_MOUSE; in.mi.dx = 7; in.mi.dy = 2; in.mi.dwFlags = MOUSEEVENTF_MOVE; in.mi.dwExtraInfo = 0x5151;
    CHECK(SendInput(1, &in, sizeof in) == 1);
    GetCursorPos(&after);
    CHECK(after.x == before.x + 7 && after.y == before.y + 2);
    MSG mm;
    CHECK(PeekMessageA(&mm, mw, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE));
    CHECK(GetMessageExtraInfo() == 0x5151);
    if (mw) DestroyWindow(mw);
    keybd_event(VK_F7, 0, 0, 0);
    CHECK(GetAsyncKeyState(VK_F7) & 0x8000);
    keybd_event(VK_F7, 0, KEYEVENTF_KEYUP, 0);
    CHECK(!(GetAsyncKeyState(VK_F7) & 0x8000));
    mouse_event(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0);
    CHECK(GetAsyncKeyState(VK_RBUTTON) & 0x8000);
    mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);
    CHECK(!(GetAsyncKeyState(VK_RBUTTON) & 0x8000));
    IDirectInputDevice8_Release(m);
}

/* ---- the synthetic flight stick ---- */
static char ff_log[MAX_PATH];
static int ff_has(const char *needle)
{
    for (int t = 0; t < 30; t++) {
        HANDLE f = CreateFileA(ff_log, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            char buf[8192] = ""; DWORD got = 0;
            ReadFile(f, buf, sizeof buf - 1, &got, NULL);
            CloseHandle(f);
            buf[got] = 0;
            if (strstr(buf, needle)) return 1;
        }
        Sleep(50);
    }
    printf("  ff log lacks \"%s\"\n", needle);
    return 0;
}
static int wait_state(IDirectInputDevice8A *j, DIJOYSTATE2 *s, LONG want_x)
{
    for (int t = 0; t < 60; t++) {
        if (IDirectInputDevice8_GetDeviceState(j, sizeof *s, s) == DI_OK && s->lX == want_x) return 1;
        Sleep(50);
    }
    return 0;
}
/* IDirectInputJoyConfig8 (dinputd.h declares only the DX5 IDirectInputJoyConfig) */
typedef struct JoyCfg8 JoyCfg8;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(JoyCfg8 *, REFIID, void **); ULONG (WINAPI *AddRef)(JoyCfg8 *); ULONG (WINAPI *Release)(JoyCfg8 *);
    HRESULT (WINAPI *Acquire)(JoyCfg8 *); HRESULT (WINAPI *Unacquire)(JoyCfg8 *); HRESULT (WINAPI *SetCooperativeLevel)(JoyCfg8 *, HWND, DWORD);
    HRESULT (WINAPI *SendNotify)(JoyCfg8 *); HRESULT (WINAPI *EnumTypes)(JoyCfg8 *, LPDIJOYTYPECALLBACK, void *);
    HRESULT (WINAPI *GetTypeInfo)(JoyCfg8 *, LPCWSTR, DIJOYTYPEINFO *, DWORD);
    HRESULT (WINAPI *SetTypeInfo)(JoyCfg8 *, LPCWSTR, const DIJOYTYPEINFO *, DWORD, LPWSTR);
    HRESULT (WINAPI *DeleteType)(JoyCfg8 *, LPCWSTR); HRESULT (WINAPI *GetConfig)(JoyCfg8 *, UINT, DIJOYCONFIG *, DWORD);
    HRESULT (WINAPI *SetConfig)(JoyCfg8 *, UINT, const DIJOYCONFIG *, DWORD); HRESULT (WINAPI *DeleteConfig)(JoyCfg8 *, UINT);
    HRESULT (WINAPI *GetUserValues)(JoyCfg8 *, DIJOYUSERVALUES *, DWORD); HRESULT (WINAPI *SetUserValues)(JoyCfg8 *, const DIJOYUSERVALUES *, DWORD);
    HRESULT (WINAPI *AddNewHardware)(JoyCfg8 *, HWND, REFGUID); HRESULT (WINAPI *OpenTypeKey)(JoyCfg8 *, LPCWSTR, DWORD, HKEY *);
    HRESULT (WINAPI *OpenAppStatusKey)(JoyCfg8 *, HKEY *);
} JoyCfg8Vtbl;
struct JoyCfg8 { const JoyCfg8Vtbl *lpVtbl; };
static const GUID IID_JoyConfig8 = { 0xeb0d7dfa, 0x1990, 0x4f27, { 0xb4, 0xd6, 0xed, 0xf2, 0xee, 0xc4, 0xa4, 0x4c } };
static int type_count, type_seen;
static BOOL WINAPI count_types(LPCWSTR t, void *ctx) { (void)ctx; type_count++; if (!wcscmp(t, L"VID_046D&PID_C215")) type_seen++; return DIENUM_CONTINUE; }

static void test_joyconfig(IDirectInput8A *di)
{
    JoyCfg8 *jc = NULL;
    CHECK_HR(IDirectInput8_QueryInterface(di, &IID_JoyConfig8, (void **)&jc), S_OK);
    if (!jc) return;
    IDirectInput8W *back = NULL;
    CHECK_HR(jc->lpVtbl->QueryInterface(jc, &IID_IDirectInput8W, (void **)&back), S_OK);
    if (back) IDirectInput8_Release(back);
    CHECK_HR(jc->lpVtbl->SetCooperativeLevel(jc, NULL, 0), DIERR_INVALIDPARAM);
    CHECK_HR(jc->lpVtbl->SetCooperativeLevel(jc, NULL, DISCL_EXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(jc->lpVtbl->Acquire(jc), DIERR_INSUFFICIENTPRIVS);      /* a standard user cannot change it */
    DIJOYCONFIG cfg; memset(&cfg, 0, sizeof cfg); cfg.dwSize = sizeof cfg;
    CHECK_HR(jc->lpVtbl->SetConfig(jc, 0, &cfg, DIJC_GAIN), DIERR_NOTACQUIRED);
    CHECK_HR(jc->lpVtbl->GetConfig(jc, 16, &cfg, DIJC_GUIDINSTANCE), DIERR_NOMOREITEMS);
    cfg.dwSize = sizeof(DIJOYCONFIG_DX5);
    CHECK_HR(jc->lpVtbl->GetConfig(jc, 0, &cfg, DIJC_WDMGAMEPORT), DIERR_INVALIDPARAM);
    cfg.dwSize = 12;
    CHECK_HR(jc->lpVtbl->GetConfig(jc, 0, &cfg, DIJC_GUIDINSTANCE), DIERR_INVALIDPARAM);
    int found = -1;
    for (UINT id = 0; id < 16 && found < 0; id++) {
        memset(&cfg, 0, sizeof cfg); cfg.dwSize = sizeof cfg;
        if (jc->lpVtbl->GetConfig(jc, id, &cfg, DIJC_GUIDINSTANCE | DIJC_REGHWCONFIGTYPE | DIJC_GAIN | DIJC_WDMGAMEPORT) != DI_OK) continue;
        if (IsEqualGUID(&cfg.guidInstance, &joy_guid)) found = (int)id;
    }
    CHECK(found >= 0);
    if (found >= 0) {
        CHECK(!wcscmp(cfg.wszType, L"VID_046D&PID_C215"));
        CHECK(cfg.hwc.hws.dwNumButtons == 5 && (cfg.hwc.hws.dwFlags & JOY_HWS_HASPOV) && (cfg.hwc.dwUsageSettings & JOY_US_PRESENT));
        CHECK(cfg.dwGain == DI_FFNOMINALMAX);
    }
    DIJOYTYPEINFO ti; memset(&ti, 0, sizeof ti); ti.dwSize = sizeof ti;
    CHECK_HR(jc->lpVtbl->GetTypeInfo(jc, L"vid_046d&pid_c215", &ti, DITC_DISPLAYNAME | DITC_HARDWAREID | DITC_REGHWSETTINGS), DI_OK);
    CHECK(!wcscmp(ti.wszDisplayName, L"Titania Test Stick") && !wcscmp(ti.wszHardwareId, L"HID\\VID_046D&PID_C215") && ti.hws.dwNumButtons == 5);
    CHECK_HR(jc->lpVtbl->GetTypeInfo(jc, L"VID_FFFF&PID_FFFF", &ti, DITC_DISPLAYNAME), DIERR_NOTFOUND);
    ti.dwSize = sizeof(DIJOYTYPEINFO_DX5);
    CHECK_HR(jc->lpVtbl->GetTypeInfo(jc, L"VID_046D&PID_C215", &ti, DITC_HARDWAREID), DIERR_INVALIDPARAM);
    CHECK_HR(jc->lpVtbl->GetTypeInfo(jc, L"VID_046D&PID_C215", &ti, DITC_DISPLAYNAME), DI_OK);
    type_count = type_seen = 0;
    CHECK_HR(jc->lpVtbl->EnumTypes(jc, count_types, NULL), DI_OK);
    CHECK(type_count >= 1 && type_seen == 1);
    DIJOYUSERVALUES uv; memset(&uv, 0, sizeof uv); uv.dwSize = sizeof uv;
    CHECK_HR(jc->lpVtbl->GetUserValues(jc, &uv, DIJU_USERVALUES | DIJU_GLOBALDRIVER), DI_OK);
    CHECK(uv.ruv.jrvRanges.jpMax.dwX == 0xFFFF && uv.ruv.jrvRanges.jpCenter.dwY == 0x7FFF && !uv.wszGlobalDriver[0]);
    HKEY k = NULL;
    CHECK_HR(jc->lpVtbl->OpenTypeKey(jc, L"VID_046D&PID_C215", KEY_WRITE, &k), DIERR_NOTACQUIRED);
    CHECK_HR(jc->lpVtbl->OpenAppStatusKey(jc, &k), DI_OK);
    if (k) RegCloseKey(k);
    CHECK(jc->lpVtbl->Release(jc) >= 1);
}

static void test_joystick(IDirectInput8A *di)
{
    const char *indir = getenv("TITANIA_INPUT_DIR");
    if (!indir) { printf("no TITANIA_INPUT_DIR: joystick part skipped\n"); return; }
    snprintf(ff_log, sizeof ff_log, "Z:%s/event9.ff", indir);
    for (char *p = ff_log; *p; p++) if (*p == '/') *p = '\\';
    enum_joy = 0;
    for (int t = 0; t < 60 && !enum_joy; t++) {
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, count_devices, NULL, DIEDFL_ATTACHEDONLY);
        if (!enum_joy) Sleep(100);
    }
    CHECK(enum_joy == 1);
    if (!enum_joy) return;
    Sleep(300);                                            /* a synthetic stick has no initial-state ioctl: let its first report arrive */
    CHECK(!strcmp(joy_name, "Titania Test Stick"));
    CHECK(GET_DIDEVICE_TYPE(joy_type) == DI8DEVTYPE_FLIGHT && (joy_type & DIDEVTYPE_HID));
    test_joyconfig(di);
    enum_count = 0;
    CHECK_HR(IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, count_devices, NULL, DIEDFL_FORCEFEEDBACK), DI_OK);
    CHECK(enum_count == 1);
    CHECK_HR(IDirectInput8_GetDeviceStatus(di, &joy_guid), DI_OK);
    IDirectInputDevice8A *j = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &joy_guid, &j, NULL), DI_OK);
    if (!j) return;
    DIDEVICEINSTANCEA info = { sizeof info };
    CHECK_HR(IDirectInputDevice8_GetDeviceInfo(j, &info), DI_OK);
    CHECK(info.guidProduct.Data1 == MAKELONG(0x046d, 0xc215) && !memcmp(info.guidProduct.Data4 + 2, "PIDVID", 6));
    DIDEVCAPS caps = { sizeof caps };
    CHECK_HR(IDirectInputDevice8_GetCapabilities(j, &caps), DI_OK);
    CHECK(caps.dwAxes == 4 && caps.dwButtons == 5 && caps.dwPOVs == 1 && (caps.dwFlags & DIDC_FORCEFEEDBACK) && (caps.dwFlags & DIDC_ATTACHED));
    obj_count = 0;
    CHECK_HR(IDirectInputDevice8_EnumObjects(j, count_objects, NULL, DIDFT_FFACTUATOR), DI_OK);
    CHECK(obj_count == 2);                                                        /* X and Y drive the motors */
    DIPROPDWORD vp = { { sizeof vp, sizeof(DIPROPHEADER), 0, DIPH_DEVICE } };
    CHECK_HR(IDirectInputDevice8_GetProperty(j, DIPROP_VIDPID, &vp.diph), DI_OK);
    CHECK(vp.dwData == MAKELONG(0x046d, 0xc215));
    DIPROPGUIDANDPATH gp = { { sizeof gp, sizeof(DIPROPHEADER), 0, DIPH_DEVICE } };
    CHECK_HR(IDirectInputDevice8_GetProperty(j, DIPROP_GUIDANDPATH, &gp.diph), DI_OK);
    CHECK(wcsstr(gp.wszPath, L"VID_046D&PID_C215&IG_00") != NULL);       /* the XInput pad 0: "IG_" marks XInput devices */
    /* raw input lists the stick as a HID device (SDL matches DirectInput devices against it) */
    {
        RAWINPUTDEVICELIST rl[8]; UINT rn = 8;
        UINT got = GetRawInputDeviceList(rl, &rn, sizeof rl[0]);
        CHECK(got >= 3 && got != (UINT)-1);
        HANDLE hid = NULL;
        for (UINT i = 0; i < got && got != (UINT)-1; i++) if (rl[i].dwType == RIM_TYPEHID) hid = rl[i].hDevice;
        CHECK(hid != NULL);
        RID_DEVICE_INFO di = { sizeof di }; UINT dsz = sizeof di;
        CHECK(GetRawInputDeviceInfoA(hid, RIDI_DEVICEINFO, &di, &dsz) == sizeof di && di.dwType == RIM_TYPEHID);
        CHECK(MAKELONG(di.hid.dwVendorId, di.hid.dwProductId) == (LONG)MAKELONG(0x046d, 0xc215) && di.hid.usUsagePage == 1);
        char rname[256]; UINT nsz = sizeof rname;
        CHECK(GetRawInputDeviceInfoA(hid, RIDI_DEVICENAME, rname, &nsz) > 0 && strstr(rname, "VID_046D&PID_C215&IG_00") != NULL);
        UINT need = 0;
        CHECK(GetRawInputDeviceInfoW(hid, RIDI_DEVICENAME, NULL, &need) == 0 && need == strlen(rname) + 1);
        UINT small = 4;
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceInfoA(hid, RIDI_DEVICENAME, rname, &small) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small == need);
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceInfoA((HANDLE)0x7777, RIDI_DEVICEINFO, &di, &dsz) == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE);
        rn = 1;
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceList(rl, &rn, sizeof rl[0]) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && rn == got);
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceList(rl, &rn, 4) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &c_dfDIJoystick2), DI_OK);
    DIDEVICEOBJECTINSTANCEA oi = { sizeof oi };
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_RZ, DIPH_BYOFFSET), DI_OK);
    CHECK(IsEqualGUID(&oi.guidType, &GUID_RzAxis));
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_SLIDER(0), DIPH_BYOFFSET), DI_OK);
    CHECK(IsEqualGUID(&oi.guidType, &GUID_Slider));
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_RX, DIPH_BYOFFSET), DIERR_NOTFOUND);
    DIPROPRANGE pr = { { sizeof pr, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, -1000, 1000 };
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_RANGE, &pr.diph), DI_OK);
    pr.lMin = 5; pr.lMax = 5;
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_RANGE, &pr.diph), DIERR_INVALIDPARAM);
    pr.diph.dwObj = DIJOFS_X; pr.diph.dwHow = DIPH_BYOFFSET;
    CHECK_HR(IDirectInputDevice8_GetProperty(j, DIPROP_RANGE, &pr.diph), DI_OK);
    CHECK(pr.lMin == -1000 && pr.lMax == 1000);
    CHECK_HR(IDirectInputDevice8_GetProperty(j, DIPROP_LOGICALRANGE, &pr.diph), DI_OK);
    CHECK(pr.lMin == -32768 && pr.lMax == 32767);
    DIPROPDWORD dz = { { sizeof dz, sizeof(DIPROPHEADER), DIJOFS_Y, DIPH_BYOFFSET }, 20000 };
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_DEADZONE, &dz.diph), DIERR_INVALIDPARAM);
    dz.dwData = 500;
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_DEADZONE, &dz.diph), DI_OK);
    DIPROPDWORD bs = { { sizeof bs, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 64 };
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_BUFFERSIZE, &bs.diph), DI_OK);
    DIPROPDWORD ac = { { sizeof ac, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, DIPROPAUTOCENTER_OFF };
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_AUTOCENTER, &ac.diph), DI_OK);

    HWND hwnd = CreateWindowA("static", "stick", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, hwnd, DISCL_EXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    IDirectInputEffect *eff = NULL;
    DWORD axes[1] = { DIJOFS_X }; LONG dir[1] = { 1 };
    DICONSTANTFORCE cf = { 5000 };
    DIEFFECT e = { sizeof e, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, INFINITE, 0, DI_FFNOMINALMAX, DIEB_NOTRIGGER, 0, 1, axes, dir, NULL, sizeof cf, &cf, 0 };
    CHECK_HR(IDirectInputDevice8_CreateEffect(j, &GUID_ConstantForce, &e, &eff, NULL), DI_DOWNLOADSKIPPED);   /* not acquired yet */
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);

    DIJOYSTATE2 s;
    CHECK_HR(IDirectInputDevice8_GetDeviceState(j, sizeof s, &s), DI_OK);
    /* centred at acquisition; 128 on a 0..255 axis is +4 of -1000..1000, as on Windows */
    CHECK(s.lX == 0 && s.lRz == 4 && s.rglSlider[0] == 4 && s.rgdwPOV[0] == 0xFFFFFFFF && s.rgbButtons[0] == 0);
    if (s.lX || s.lRz != 4) printf("  at acquisition: x %ld y %ld rz %ld slider %ld pov %lx\n", s.lX, s.lY, s.lRz, s.rglSlider[0], s.rgdwPOV[0]);
    CHECK(wait_state(j, &s, 1000));
    CHECK(s.lY == -1000 && s.lRz == 1000 && s.rglSlider[0] == -1000 && s.rgdwPOV[0] == 4500);
    CHECK(s.rgbButtons[0] == 0x80 && s.rgbButtons[4] == 0x80 && s.rgbButtons[1] == 0);
    DIDEVICEOBJECTDATA od[64]; DWORD n = 64;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &n, 0), DI_OK);
    int saw_trigger = 0, saw_pov = 0;
    for (DWORD i = 0; i < n; i++) { if (od[i].dwOfs == DIJOFS_BUTTON0 && od[i].dwData == 0x80) saw_trigger = 1; if (od[i].dwOfs == DIJOFS_POV(0)) saw_pov = 1; }
    CHECK(n >= 8 && saw_trigger && saw_pov);
    /* Steam overlay active while stick is deflected: neutral state (centred axes, centred POV, buttons 0) and empty buffer */
    {
        HANDLE ov = CreateEventA(NULL, TRUE, TRUE, "__wine_steamclient_GameOverlayActivated");
        CHECK(ov != NULL);
        DIJOYSTATE2 ovs; memset(&ovs, 0x55, sizeof ovs);
        CHECK_HR(IDirectInputDevice8_GetDeviceState(j, sizeof ovs, &ovs), DI_OK);
        CHECK(ovs.lX == 0 && ovs.lY == 0 && ovs.lRz == 0 && ovs.rglSlider[0] == 0 &&
              ovs.rgdwPOV[0] == 0xFFFFFFFF && ovs.rgbButtons[0] == 0 && ovs.rgbButtons[4] == 0);
        DWORD ovn = 64;
        CHECK_HR(IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &ovn, 0), DI_OK);
        CHECK(ovn == 0);
        /* the stick and hat return to centre while the overlay is open: only the button releases are buffered then
         * (the axes come first in the same report); closing it queues the axes and POV that moved, so a buffered
         * reader does not keep them off-centre (review 274 Low 1) */
        int rel = 0, held_axis = 0;
        for (int t = 0; t < 60 && !rel; t++) {
            ovn = 64;
            CHECK_HR(IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &ovn, 0), DI_OK);
            for (DWORD i = 0; i < ovn; i++) {
                if (od[i].dwOfs == DIJOFS_BUTTON0 && od[i].dwData == 0) rel = 1;
                if (od[i].dwOfs < DIJOFS_BUTTON0) held_axis = 1;   /* axes, sliders, POVs */
            }
            if (!rel) Sleep(50);
        }
        CHECK(rel && !held_axis);
        CloseHandle(ov);
        int cx = 0, cy = 0, cpov = 0; ovn = 64;
        CHECK_HR(IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &ovn, 0), DI_OK);
        for (DWORD i = 0; i < ovn; i++) {
            if (od[i].dwOfs == DIJOFS_X && od[i].dwData == 0) cx = 1;
            if (od[i].dwOfs == DIJOFS_Y && od[i].dwData == 0) cy = 1;
            if (od[i].dwOfs == DIJOFS_POV(0) && od[i].dwData == 0xFFFFFFFF) cpov = 1;
        }
        CHECK(cx && cy && cpov);
        if (!(cx && cy && cpov)) printf("  after the overlay: %lu events, x %d y %d pov %d\n", ovn, cx, cy, cpov);
        ovn = 64;
        CHECK_HR(IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &ovn, 0), DI_OK);
        CHECK(ovn == 0);   /* queued once */
    }
    CHECK(wait_state(j, &s, 0));
    CHECK(s.lY == 0 && s.rgdwPOV[0] == 0xFFFFFFFF && s.rgbButtons[0] == 0 && s.rgbButtons[4] == 0);

    /* force feedback */
    effect_count = 0;
    CHECK_HR(IDirectInputDevice8_EnumEffects(j, count_effects, NULL, DIEFT_ALL), DI_OK);
    CHECK(effect_count == 11);
    effect_count = 0;
    CHECK_HR(IDirectInputDevice8_EnumEffects(j, count_effects, NULL, DIEFT_CONDITION), DI_OK);
    CHECK(effect_count == 4);
    DIEFFECTINFOA ei = { sizeof ei };
    CHECK_HR(IDirectInputDevice8_GetEffectInfo(j, &ei, &GUID_Sine), DI_OK);
    CHECK(DIEFT_GETTYPE(ei.dwEffType) == DIEFT_PERIODIC && (ei.dwEffType & DIEFT_FFATTACK));
    CHECK_HR(IDirectInputDevice8_GetEffectInfo(j, &ei, &GUID_CustomForce), DIERR_DEVICENOTREG);
    IDirectInputEffect *bad = (IDirectInputEffect *)1;
    CHECK_HR(IDirectInputDevice8_CreateEffect(j, &GUID_CustomForce, NULL, &bad, NULL), DIERR_DEVICENOTREG);
    CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, 3), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, DISFFC_RESET), DI_OK);
    DWORD ffs = 0;
    CHECK_HR(IDirectInputDevice8_GetForceFeedbackState(j, &ffs), DI_OK);
    CHECK((ffs & DIGFFS_EMPTY) && (ffs & DIGFFS_STOPPED) && (ffs & DIGFFS_ACTUATORSON));
    DIPROPDWORD gain = { { sizeof gain, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 5000 };
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_FFGAIN, &gain.diph), DI_OK);
    CHECK(ff_has("gain 32767"));
    CHECK(ff_has("autocenter 0"));
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_AUTOCENTER, &ac.diph), DIERR_ACQUIRED);
    if (eff) {
        GUID g;
        CHECK_HR(IDirectInputEffect_GetEffectGuid(eff, &g), DI_OK);
        CHECK(IsEqualGUID(&g, &GUID_ConstantForce));
        CHECK_HR(IDirectInputEffect_Download(eff), DI_OK);
        CHECK(ff_has("type 82") && ff_has("level 16384"));                       /* FF_CONSTANT, 50% of 0x7fff */
        CHECK_HR(IDirectInputEffect_Start(eff, 0, 0), DIERR_INVALIDPARAM);
        CHECK_HR(IDirectInputEffect_Start(eff, 1, 0), DI_OK);
        CHECK(ff_has("play 0 1"));
        DWORD status = 0;
        CHECK_HR(IDirectInputEffect_GetEffectStatus(eff, &status), DI_OK);
        CHECK(status == DIEGES_PLAYING);
        DICONSTANTFORCE wrong[2] = { { 1 }, { 2 } };
        DIEFFECT e2 = { sizeof e2, 0, 0, 0, 0, 0, 0, 0, NULL, NULL, NULL, sizeof wrong, wrong, 0 };
        CHECK_HR(IDirectInputEffect_SetParameters(eff, &e2, DIEP_TYPESPECIFICPARAMS), DIERR_INVALIDPARAM);
        cf.lMagnitude = -10000;
        CHECK_HR(IDirectInputEffect_SetParameters(eff, &e, DIEP_TYPESPECIFICPARAMS), DI_EFFECTRESTARTED);
        CHECK(ff_has("level -32767"));
        DIEFFECT got = { sizeof got }; DICONSTANTFORCE gcf; DWORD gax[2]; LONG gdir[2];
        got.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS; got.cAxes = 2; got.rgdwAxes = gax; got.rglDirection = gdir;
        got.cbTypeSpecificParams = sizeof gcf; got.lpvTypeSpecificParams = &gcf;
        CHECK_HR(IDirectInputEffect_GetParameters(eff, &got, DIEP_AXES | DIEP_DIRECTION | DIEP_TYPESPECIFICPARAMS | DIEP_DURATION), DI_OK);
        CHECK(got.cAxes == 1 && gax[0] == DIJOFS_X && gdir[0] == 1 && gcf.lMagnitude == -10000 && got.dwDuration == INFINITE);
        got.cbTypeSpecificParams = 1;
        CHECK_HR(IDirectInputEffect_GetParameters(eff, &got, DIEP_TYPESPECIFICPARAMS), DIERR_MOREDATA);
        CHECK_HR(IDirectInputEffect_Stop(eff), DI_OK);
        CHECK(ff_has("play 0 0"));
        CHECK_HR(IDirectInputDevice8_GetForceFeedbackState(j, &ffs), DI_OK);
        CHECK(!(ffs & DIGFFS_EMPTY) && (ffs & DIGFFS_STOPPED));
    }
    /* a periodic effect with an envelope through SetParameters */
    IDirectInputEffect *sine = NULL;
    CHECK_HR(IDirectInputDevice8_CreateEffect(j, &GUID_Sine, NULL, &sine, NULL), DI_OK);
    if (sine) {
        DIPERIODIC per = { 8000, 0, 9000, 100000 };   /* 90 deg phase -> 0x4000 = 16384 in evdev (bug: scaled by period -> 25) */
        DIENVELOPE env = { sizeof env, 0, 50000, 0, 50000 };
        DIEFFECT pe = { sizeof pe, DIEFF_POLAR | DIEFF_OBJECTOFFSETS, 500000, 0, DI_FFNOMINALMAX, DIEB_NOTRIGGER, 0, 1, axes, dir, &env, sizeof per, &per, 0 };
        CHECK_HR(IDirectInputEffect_Start(sine, 1, 0), DIERR_INCOMPLETEEFFECT);
        CHECK_HR(IDirectInputEffect_SetParameters(sine, &pe, DIEP_AXES | DIEP_DIRECTION), DIERR_INVALIDPARAM);   /* polar needs two axes */
        pe.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
        CHECK_HR(IDirectInputEffect_SetParameters(sine, &pe, DIEP_ALLPARAMS | DIEP_START), DI_OK);
        CHECK(ff_has("wave 90 period 100 phase 16384 mag 26214"));                           /* FF_SINE, 100 ms, 90 deg, 80% */
        CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, DISFFC_STOPALL), DI_OK);
        IDirectInputEffect_Release(sine);
    }
    /* Concurrent Effect::Release() vs EnumCreatedEffectObjects (bug: ~Effect UAF/double-delete on dev->effects) */
    {
        struct eff_race_arg ra = { j, 0 };
        HANDLE th[2] = {
            CreateThread(NULL, 0, effect_race_thr, &ra, 0, NULL),
            CreateThread(NULL, 0, effect_race_thr, &ra, 0, NULL)
        };
        for (int r = 0; r < 60; r++)
            CHECK_HR(IDirectInputDevice8_EnumCreatedEffectObjects(j, enum_created_cb, NULL, 0), DI_OK);
        InterlockedExchange(&ra.stop, 1);
        for (int i = 0; i < 2; i++) if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    IDirectInputDevice8_Unacquire(j);
    /* SetDataFormat dwOfs + need 32-bit overflow & matched-object bounds/alignment checks */
    {
        DIOBJECTDATAFORMAT bad_obj = { &GUID_XAxis, 0xFFFFFFFCu, DIDFT_AXIS | DIDFT_ANYINSTANCE, 0 };
        DIDATAFORMAT bad_fmt = { sizeof bad_fmt, sizeof bad_obj, DIDF_ABSAXIS, 64, 1, &bad_obj };
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &bad_fmt), DIERR_INVALIDPARAM);
        /* Matching axis/POV via GUID with DIDFT_ANYINSTANCE (no DIDFT_AXIS/DIDFT_POV bits in e.dwType):
         * must still validate 4-byte size and 4-byte alignment against the matched device object */
        DIOBJECTDATAFORMAT oob_axis = { &GUID_XAxis, 63, DIDFT_ANYINSTANCE, 0 };
        bad_fmt.rgodf = &oob_axis;
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &bad_fmt), DIERR_INVALIDPARAM);
        DIOBJECTDATAFORMAT unal_axis = { &GUID_XAxis, 2, DIDFT_ANYINSTANCE, 0 };
        bad_fmt.rgodf = &unal_axis;
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &bad_fmt), DIERR_INVALIDPARAM);
        DIOBJECTDATAFORMAT oob_pov = { &GUID_POV, 63, DIDFT_ANYINSTANCE, 0 };
        bad_fmt.rgodf = &oob_pov;
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &bad_fmt), DIERR_INVALIDPARAM);
        DIOBJECTDATAFORMAT unal_pov = { &GUID_POV, 2, DIDFT_ANYINSTANCE, 0 };
        bad_fmt.rgodf = &unal_pov;
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &bad_fmt), DIERR_INVALIDPARAM);
        DIOBJECTDATAFORMAT ok_objs[2] = {
            { &GUID_XAxis, 0, DIDFT_ANYINSTANCE, 0 },
            { &GUID_POV,   4, DIDFT_ANYINSTANCE, 0 },
        };
        DIDATAFORMAT ok_fmt = { sizeof ok_fmt, sizeof ok_objs[0], DIDF_ABSAXIS, 64, 2, ok_objs };
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &ok_fmt), DI_OK);
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &c_dfDIJoystick2), DI_OK);
    }
    if (eff) {
        CHECK_HR(IDirectInputEffect_Download(eff), DIERR_NOTEXCLUSIVEACQUIRED);
        CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, DISFFC_STOPALL), DIERR_NOTEXCLUSIVEACQUIRED);
        CHECK_HR(IDirectInputEffect_Unload(eff), DI_OK);
        IDirectInputEffect_Release(eff);
        CHECK(ff_has("erase 0"));
    }
    /* unplugging: the acquired device loses its input, then cannot be acquired */
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    HRESULT hr = DI_OK;
    for (int t = 0; t < 100 && hr == DI_OK; t++) { hr = IDirectInputDevice8_GetDeviceState(j, sizeof s, &s); if (hr == DI_OK) Sleep(50); }
    CHECK_HR(hr, DIERR_INPUTLOST);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(j, sizeof s, &s), DIERR_NOTACQUIRED);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DIERR_UNPLUGGED);
    caps.dwSize = sizeof caps;
    CHECK_HR(IDirectInputDevice8_GetCapabilities(j, &caps), DI_OK);
    CHECK(!(caps.dwFlags & DIDC_ATTACHED));
    IDirectInputDevice8_Release(j);
    DestroyWindow(hwnd);
}

typedef struct { const IUnknownVtbl *lpVtbl; LONG refs; int qi_calls; } TestOuterUnk;
static HRESULT WINAPI test_outer_qi(IUnknown *u, REFIID iid, void **p)
{
    ((TestOuterUnk *)u)->qi_calls++;
    if (p) *p = NULL;
    (void)iid;
    return E_NOINTERFACE;
}
static ULONG WINAPI test_outer_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((TestOuterUnk *)u)->refs); }
static ULONG WINAPI test_outer_rel(IUnknown *u) { return (ULONG)InterlockedDecrement(&((TestOuterUnk *)u)->refs); }
static const IUnknownVtbl test_outer_vtbl = { test_outer_qi, test_outer_ar, test_outer_rel };

static void test_dinput7(void)
{
    IDirectInputA *d7 = NULL;
    CHECK_HR(DirectInputCreateA(inst, 0x0800, &d7, NULL), DIERR_OLDDIRECTINPUTVERSION);
    CHECK_HR(DirectInputCreateA(inst, 0x0600, &d7, NULL), DIERR_BETADIRECTINPUTVERSION);
    CHECK_HR(DirectInputCreateA(NULL, 0x0700, &d7, NULL), DIERR_INVALIDPARAM);
    CHECK_HR(DirectInputCreateA(inst, 0x0700, &d7, NULL), DI_OK);
    if (!d7) return;
    IDirectInput8A *d8 = NULL; IDirectInput7A *v7 = NULL;
    CHECK_HR(IDirectInput_QueryInterface(d7, &IID_IDirectInput8A, (void **)&d8), E_NOINTERFACE);
    CHECK_HR(IDirectInput_QueryInterface(d7, &IID_IDirectInput7A, (void **)&v7), S_OK);
    IDirectInputDeviceA *kb = NULL;
    CHECK_HR(IDirectInput_CreateDevice(d7, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    if (kb) {
        IDirectInputDevice8A *k8 = NULL; IDirectInputDevice7A *k7 = NULL;
        CHECK_HR(IDirectInputDevice_QueryInterface(kb, &IID_IDirectInputDevice8A, (void **)&k8), E_NOINTERFACE);
        CHECK_HR(IDirectInputDevice_QueryInterface(kb, &IID_IDirectInputDevice7A, (void **)&k7), S_OK);
        DIDEVCAPS caps = { sizeof caps };
        CHECK_HR(IDirectInputDevice_GetCapabilities(kb, &caps), DI_OK);
        CHECK(GET_DIDEVICE_TYPE(caps.dwDevType) == DIDEVTYPE_KEYBOARD);
        if (k7) IDirectInputDevice7_Release(k7);
        IDirectInputDevice_Release(kb);
    }
    if (v7) {
        IDirectInputDevice7W *dw = NULL;
        CHECK_HR(IDirectInput7_CreateDeviceEx(v7, &GUID_SysMouse, &IID_IDirectInputDevice7W, (void **)&dw, NULL), DI_OK);
        if (dw) IDirectInputDevice7_Release(dw);
        CHECK_HR(IDirectInput7_CreateDeviceEx(v7, &GUID_SysMouse, &IID_IDirectInputDevice8W, (void **)&dw, NULL), E_NOINTERFACE);
        IDirectInput7_Release(v7);
    }
    enum_count = enum_kbd = 0;
    CHECK_HR(IDirectInput_EnumDevices(d7, DIDEVTYPE_KEYBOARD, (LPDIENUMDEVICESCALLBACKA)count_devices, NULL, 0), DI_OK);
    CHECK(enum_count == 1 && enum_kbd == 1);
    CHECK_HR(IDirectInput_EnumDevices(d7, 9, (LPDIENUMDEVICESCALLBACKA)count_devices, NULL, 0), DIERR_INVALIDPARAM);
    IDirectInput_Release(d7);
    IDirectInputW *dw7 = NULL;
    CHECK_HR(DirectInputCreateW(inst, 0x0500, &dw7, NULL), DI_OK);
    if (dw7) {
        void *out = (void *)0xdeadbeef;
        CHECK_HR(IDirectInput_QueryInterface(dw7, NULL, &out), E_POINTER);
        CHECK(out == NULL);
        CHECK_HR(IDirectInput_RunControlPanel(dw7, (HWND)0xdeadbeef, 0), E_HANDLE);
        CHECK_HR(IDirectInput_RunControlPanel(dw7, (HWND)0xdeadbeef, 1), E_HANDLE);
        /* Emulated system mouse/keyboard aliases (GUID_SysMouseEm / GUID_SysKeyboardEm) */
        static const GUID em_guids[4] = {
            { 0x6F1D2B80, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } },
            { 0x6F1D2B81, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } },
            { 0x6F1D2B82, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } },
            { 0x6F1D2B83, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } },
        };
        for (int i = 0; i < 4; i++) {
            IDirectInputDeviceW *ed = NULL;
            CHECK_HR(IDirectInput_GetDeviceStatus(dw7, &em_guids[i]), DI_OK);
            CHECK_HR(IDirectInput_CreateDevice(dw7, &em_guids[i], &ed, NULL), DI_OK);
            if (ed) {
                DIDEVICEINSTANCEW dii = { sizeof dii };
                CHECK_HR(IDirectInputDevice_GetDeviceInfo(ed, &dii), DI_OK);
                CHECK(IsEqualGUID(&dii.guidInstance, &em_guids[i]));
                CHECK_HR(IDirectInputDevice_QueryInterface(ed, NULL, &out), E_POINTER);
                CHECK_HR(IDirectInputDevice_RunControlPanel(ed, (HWND)0xdeadbeef, 0), E_HANDLE);
                IDirectInputDevice_Release(ed);
            }
        }
        /* Unmatched optional POV overlapping keys in SetDataFormat must fill 0xFFFFFFFF in GetDeviceState */
        IDirectInputDeviceW *kbd = NULL;
        CHECK_HR(IDirectInput_CreateDevice(dw7, &GUID_SysKeyboard, &kbd, NULL), DI_OK);
        if (kbd) {
            DIOBJECTDATAFORMAT objs[2] = {
                { &GUID_Key, 0, DIDFT_BUTTON | DIDFT_ANYINSTANCE, 0 },
                { &GUID_POV, 0, DIDFT_OPTIONAL | DIDFT_POV | DIDFT_ANYINSTANCE, 0 },
            };
            DIDATAFORMAT df = { sizeof df, sizeof(DIOBJECTDATAFORMAT), DIDF_ABSAXIS, 4, 2, objs };
            BYTE st[4] = { 1, 2, 3, 4 };
            CHECK_HR(IDirectInputDevice_SetDataFormat(kbd, &df), DI_OK);
            CHECK_HR(IDirectInputDevice_Acquire(kbd), DI_OK);
            CHECK_HR(IDirectInputDevice_GetDeviceState(kbd, sizeof st, st), DI_OK);
            CHECK(st[0] == 0xFF && st[1] == 0xFF && st[2] == 0xFF && st[3] == 0xFF);
            IDirectInputDevice_Unacquire(kbd);
            IDirectInputDevice_Release(kbd);
        }
        enum_stop_calls = 0;
        CHECK_HR(IDirectInput_EnumDevices(dw7, 0, count_devices_w, NULL, 0), DI_OK);
        CHECK(enum_stop_calls == 1);
        IDirectInput_Release(dw7);
    }
    /* DirectInputCreateEx: IID_IUnknown rejected without aggregation and *out left untouched */
    {
        void *sentinel = (void *)0xdeadbeef;
        CHECK_HR(DirectInputCreateEx(inst, 0x0300, &IID_IUnknown, NULL, NULL), DIERR_NOINTERFACE);
        CHECK_HR(DirectInputCreateEx(inst, 0x0300, &IID_IUnknown, &sentinel, NULL), DIERR_NOINTERFACE);
        CHECK(sentinel == (void *)0xdeadbeef);
        CHECK_HR(DirectInputCreateEx(inst, 0x0300, &IID_IDirectInput8W, &sentinel, NULL), DIERR_NOINTERFACE);
        CHECK(sentinel == (void *)0xdeadbeef);
        CHECK_HR(DirectInputCreateEx(inst, 0x0300, NULL, &sentinel, NULL), E_POINTER);
    }
    /* COM aggregation via DirectInputCreateW / DirectInputCreateEx / DirectInput8Create */
    {
        TestOuterUnk outer = { &test_outer_vtbl, 1, 0 };
        IDirectInputW *agg = NULL;
        CHECK_HR(DirectInputCreateW(inst, 0x0300, &agg, (IUnknown *)&outer), DI_OK);
        CHECK(agg != NULL);
        if (agg) {
            IDirectInputW *di = NULL;
            void *dummy = NULL;
            CHECK_HR(IUnknown_QueryInterface((IUnknown *)agg, &IID_IDirectInputW, (void **)&di), S_OK);
            CHECK(di != NULL);
            if (di) {
                /* Non-delegating QI for a non-IUnknown interface AddRefs outer (refs 1 -> 2) */
                CHECK(outer.refs == 2);
                /* Aggregated inner interfaces delegate AddRef/Release/QI to outer */
                CHECK(IDirectInput_AddRef(di) == 3 && outer.refs == 3);
                CHECK(IDirectInput_Release(di) == 2 && outer.refs == 2);
                CHECK_HR(IDirectInput_QueryInterface(di, &GUID_bogus, &dummy), E_NOINTERFACE);
                CHECK(outer.qi_calls == 1);
                /* Aggregated object starts uninitialized until Initialize is called */
                CHECK_HR(IDirectInput_RunControlPanel(di, NULL, 0), DIERR_NOTINITIALIZED);
                CHECK_HR(IDirectInput_Initialize(di, inst, 0x0300), DI_OK);
                CHECK_HR(IDirectInput_RunControlPanel(di, NULL, 0), DI_OK);
                CHECK(IDirectInput_Release(di) == 1 && outer.refs == 1);
            }
            CHECK(IUnknown_Release((IUnknown *)agg) == 0);
        }
        void *agg2 = NULL;
        CHECK_HR(DirectInputCreateEx(inst, 0x0700, &IID_IUnknown, &agg2, (IUnknown *)&outer), DI_OK);
        CHECK(agg2 != NULL);
        if (agg2) IUnknown_Release((IUnknown *)agg2);
        CHECK_HR(DirectInputCreateEx(inst, 0x0700, &IID_IDirectInput7W, &agg2, (IUnknown *)&outer), DIERR_NOAGGREGATION);
        void *agg8 = NULL;
        CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IUnknown, &agg8, (IUnknown *)&outer), DI_OK);
        CHECK(agg8 != NULL);
        if (agg8) IUnknown_Release((IUnknown *)agg8);
    }
}

/* CLSID_DirectInputDevice8 / CLSID_DirectInputDevice: uninitialised devices until Initialize */
static void test_device_class(void)
{
    CoInitialize(NULL);
    IDirectInputDevice8W *d8 = NULL; IDirectInputDevice8A *a8 = NULL; IUnknown *unk = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectInputDevice8, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectInputDevice7W, (void **)&unk), E_NOINTERFACE);
    CHECK_HR(CoCreateInstance(&CLSID_DirectInputDevice8, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectInputDevice8W, (void **)&d8), S_OK);
    if (d8) {
        DIDEVCAPS caps = { sizeof caps };
        DIDEVICEINSTANCEA di = { sizeof di };
        CHECK_HR(IDirectInputDevice8_GetCapabilities(d8, &caps), DIERR_NOTINITIALIZED);
        CHECK_HR(IDirectInputDevice8_Acquire(d8), DIERR_NOTINITIALIZED);
        CHECK_HR(IDirectInputDevice8_QueryInterface(d8, &IID_IDirectInputDevice8A, (void **)&a8), S_OK);
        CHECK_HR(IDirectInputDevice8_QueryInterface(d8, &IID_IDirectInputDevice2W, (void **)&unk), E_NOINTERFACE);
        CHECK_HR(IDirectInputDevice8_Initialize(d8, inst, 0x0700, &GUID_SysKeyboard), DIERR_BETADIRECTINPUTVERSION);
        CHECK_HR(IDirectInputDevice8_Initialize(d8, inst, DIRECTINPUT_VERSION, &GUID_bogus), DIERR_DEVICENOTREG);
        CHECK_HR(IDirectInputDevice8_GetCapabilities(d8, &caps), DIERR_NOTINITIALIZED);
        CHECK_HR(IDirectInputDevice8_Initialize(d8, inst, DIRECTINPUT_VERSION, &GUID_SysKeyboard), DI_OK);
        CHECK_HR(IDirectInputDevice8_GetCapabilities(d8, &caps), DI_OK);
        CHECK(GET_DIDEVICE_TYPE(caps.dwDevType) == DI8DEVTYPE_KEYBOARD);
        if (a8) {   /* the other character set sees the same device */
            CHECK_HR(IDirectInputDevice8_GetDeviceInfo(a8, &di), DI_OK);
            CHECK(IsEqualGUID(&di.guidInstance, &GUID_SysKeyboard));
            CHECK_HR(IDirectInputDevice8_SetDataFormat(a8, &c_dfDIKeyboard), DI_OK);
            CHECK_HR(IDirectInputDevice8_Acquire(a8), DI_OK);
            CHECK_HR(IDirectInputDevice8_Initialize(d8, inst, DIRECTINPUT_VERSION, &GUID_SysMouse), DIERR_ACQUIRED);
            BYTE keys[256];
            CHECK_HR(IDirectInputDevice8_GetDeviceState(a8, sizeof keys, keys), DI_OK);
            CHECK_HR(IDirectInputDevice8_Unacquire(a8), DI_OK);
        }
        /* a second Initialize switches the object to another device */
        CHECK_HR(IDirectInputDevice8_Initialize(d8, inst, DIRECTINPUT_VERSION, &GUID_SysMouse), DI_OK);
        CHECK_HR(IDirectInputDevice8_GetCapabilities(d8, &caps), DI_OK);
        CHECK(GET_DIDEVICE_TYPE(caps.dwDevType) == DI8DEVTYPE_MOUSE);
        if (a8) IDirectInputDevice8_Release(a8);
        CHECK(IDirectInputDevice8_Release(d8) == 0);
    }
    IDirectInputDevice2A *d2 = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DirectInputDevice, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectInputDevice8A, (void **)&unk), E_NOINTERFACE);
    CHECK_HR(CoCreateInstance(&CLSID_DirectInputDevice, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectInputDevice2A, (void **)&d2), S_OK);
    if (d2) {
        DIDEVCAPS caps = { sizeof caps };
        CHECK_HR(IDirectInputDevice2_Poll(d2), DIERR_NOTINITIALIZED);
        CHECK_HR(IDirectInputDevice2_Initialize(d2, inst, 0x0800, &GUID_SysMouse), DIERR_OLDDIRECTINPUTVERSION);
        CHECK_HR(IDirectInputDevice2_Initialize(d2, inst, 0x0500, &GUID_SysMouse), DI_OK);
        CHECK_HR(IDirectInputDevice2_Initialize(d2, inst, 0x0500, &GUID_SysMouse), DI_OK);
        CHECK_HR(IDirectInputDevice2_GetCapabilities(d2, &caps), DI_OK);
        CHECK(GET_DIDEVICE_TYPE(caps.dwDevType) == DIDEVTYPE_MOUSE);
        IDirectInputDevice2_Release(d2);
    }
    CoUninitialize();
}

/* ---- stress (dinput.exe stress, tests/fake_joy.py DIR stress): Acquire, Unacquire, Poll, GetDeviceState and
 * GetDeviceData on four threads while the stick streams events, then its unplug. Acquire held di_lock while it
 * read the controller (joystick lock) and the input thread holds the joystick lock while dinput's listener takes
 * di_lock: the game and every pad froze (audit 10.9). A watchdog fails the run instead of hanging. ---- */
#define STRESS_THREADS 4
#define STRESS_ITER 5000
static IDirectInputDevice8A *stress_dev[2];
static volatile LONG stress_past_iter, stress_unplugged, stress_bad, stress_moves, stress_done;
static void stress_bad_hr(const char *what, HRESULT hr)
{
    if (InterlockedIncrement(&stress_bad) <= 10) printf("FAIL stress: %s = %#lx\n", what, (unsigned long)hr);
}
static DWORD WINAPI stress_thread(void *arg)
{
    int k = (int)(INT_PTR)arg;
    IDirectInputDevice8A *j = stress_dev[k & 1];
    LONG last_x = -1;
    DWORD deadline = GetTickCount() + 15000;
    for (int i = 0;; i++) {
        if (i == STRESS_ITER) InterlockedIncrement(&stress_past_iter);
        if (i >= STRESS_ITER && stress_unplugged) break;
        if ((LONG)(GetTickCount() - deadline) > 0) { stress_bad_hr("no unplug within 15 s, Acquire", 0); break; }
        HRESULT hr = IDirectInputDevice8_Acquire(j);
        if (hr == DIERR_UNPLUGGED) InterlockedExchange(&stress_unplugged, 1);
        else if (hr != DI_OK && hr != DI_NOEFFECT) stress_bad_hr("Acquire", hr);
        hr = IDirectInputDevice8_Poll(j);
        if (hr != DI_OK && hr != DI_NOEFFECT && hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST) stress_bad_hr("Poll", hr);
        DIJOYSTATE2 st;
        memset(&st, 0xCC, sizeof st);
        hr = IDirectInputDevice8_GetDeviceState(j, sizeof st, &st);
        if (hr == DI_OK) {
            if (st.lX < 0 || st.lX > 65535 || (st.rgbButtons[0] & 0x7F) || (st.rgdwPOV[0] != (DWORD)-1 && st.rgdwPOV[0] >= 36000)) stress_bad_hr("GetDeviceState value", (HRESULT)st.lX);
            if (st.lX != last_x) { if (last_x >= 0) InterlockedIncrement(&stress_moves); last_x = st.lX; }
        } else if (hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST) stress_bad_hr("GetDeviceState", hr);
        DIDEVICEOBJECTDATA od[8]; DWORD n = 8;
        hr = IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &n, 0);
        if (hr == DI_OK || hr == DI_BUFFEROVERFLOW) { if (n > 8) stress_bad_hr("GetDeviceData count", (HRESULT)n); }
        else if (hr != DIERR_NOTACQUIRED && hr != DIERR_INPUTLOST) stress_bad_hr("GetDeviceData", hr);
        if (!(i & 63)) {
            DIDEVCAPS caps = { sizeof caps };
            hr = IDirectInputDevice8_GetCapabilities(j, &caps);
            if (hr != DI_OK) stress_bad_hr("GetCapabilities", hr);
        }
        hr = IDirectInputDevice8_Unacquire(j);
        if (hr != DI_OK && hr != DI_NOEFFECT) stress_bad_hr("Unacquire", hr);
    }
    InterlockedIncrement(&stress_done);
    return 0;
}
static int test_stress(void)
{
    const char *indir = getenv("TITANIA_INPUT_DIR");
    if (!indir) { printf("FAIL: stress needs TITANIA_INPUT_DIR\n"); return 1; }
    char stop[MAX_PATH];
    snprintf(stop, sizeof stop, "Z:%s/stop", indir);
    for (char *p = stop; *p; p++) if (*p == '/') *p = '\\';
    IDirectInput8A *di = NULL;
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);
    if (!di) return 1;
    enum_joy = 0;
    for (int t = 0; t < 60 && !enum_joy; t++) {
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, count_devices, NULL, DIEDFL_ATTACHEDONLY);
        if (!enum_joy) Sleep(100);
    }
    CHECK(enum_joy == 1);
    if (!enum_joy) return 1;
    for (int d = 0; d < 2; d++) {
        CHECK_HR(IDirectInput8_CreateDevice(di, &joy_guid, &stress_dev[d], NULL), DI_OK);
        if (!stress_dev[d]) return 1;
        CHECK_HR(IDirectInputDevice8_SetDataFormat(stress_dev[d], &c_dfDIJoystick2), DI_OK);
        DIPROPDWORD bs = { { sizeof bs, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 4 };   /* small: overflows too */
        CHECK_HR(IDirectInputDevice8_SetProperty(stress_dev[d], DIPROP_BUFFERSIZE, &bs.diph), DI_OK);
    }
    HANDLE th[STRESS_THREADS];
    for (int k = 0; k < STRESS_THREADS; k++) th[k] = CreateThread(NULL, 0, stress_thread, (void *)(INT_PTR)k, 0, NULL);
    DWORD start = GetTickCount();
    int stopped = 0;
    while (WaitForMultipleObjects(STRESS_THREADS, th, TRUE, 50) == WAIT_TIMEOUT) {
        if (!stopped && stress_past_iter == STRESS_THREADS) {     /* everyone did its share under streaming: unplug */
            HANDLE f = CreateFileA(stop, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(f != INVALID_HANDLE_VALUE);
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            stopped = 1;
        }
        if (GetTickCount() - start > 20000) {                       /* the watchdog: a deadlock never returns */
            printf("FAIL stress: threads hang (deadlock) after %lu ms; %ld/%d past %d iterations, %ld done\n",
                   (unsigned long)(GetTickCount() - start), stress_past_iter, STRESS_THREADS, STRESS_ITER, stress_done);
            fflush(stdout);
            TerminateProcess(GetCurrentProcess(), 3);
        }
    }
    CHECK(stress_bad == 0);
    CHECK(stress_unplugged);
    CHECK(stress_moves > 10);                                         /* events really arrived during the run */
    printf("stress: %d x %d iterations, %ld position changes, %lu ms\n", STRESS_THREADS, STRESS_ITER, stress_moves, (unsigned long)(GetTickCount() - start));
    for (int d = 0; d < 2; d++) {                                     /* gone: not attached, cannot be acquired */
        DIDEVCAPS caps = { sizeof caps };
        CHECK_HR(IDirectInputDevice8_GetCapabilities(stress_dev[d], &caps), DI_OK);
        CHECK(!(caps.dwFlags & DIDC_ATTACHED));
        CHECK_HR(IDirectInputDevice8_Acquire(stress_dev[d]), DIERR_UNPLUGGED);
        DIJOYSTATE2 st;
        CHECK_HR(IDirectInputDevice8_GetDeviceState(stress_dev[d], sizeof st, &st), DIERR_NOTACQUIRED);
        IDirectInputDevice8_Release(stress_dev[d]);
    }
    for (int k = 0; k < STRESS_THREADS; k++) CloseHandle(th[k]);
    IDirectInput8_Release(di);
    DeleteFileA(stop);
    if (!fails) printf("DINPUT STRESS OK\n");
    return fails;
}
/* ---- gap (dinput.exe gap, TITANIA_TEST_HOOKS=1, tests/fake_joy.py DIR stress): the pad unplugs after Acquire read
 * it and before Acquire took di_lock and joined the listening devices. Its removal notice found the device not
 * listening: Acquire returned DI_OK and GetDeviceState DI_OK with frozen data forever (review of audit 10.9's fix). ---- */
static IDirectInputDevice8A *gap_dev;
static volatile HRESULT gap_hr = 0x7fffffff;
static DWORD WINAPI gap_thread(void *arg) { (void)arg; gap_hr = IDirectInputDevice8_Acquire(gap_dev); return 0; }
static int test_gap(void)
{
    const char *indir = getenv("TITANIA_INPUT_DIR");
    if (!indir) { printf("FAIL: gap needs TITANIA_INPUT_DIR\n"); return 1; }
    char stop[MAX_PATH];
    snprintf(stop, sizeof stop, "Z:%s/stop", indir);
    for (char *p = stop; *p; p++) if (*p == '/') *p = '\\';
    typedef BOOL (WINAPI *hook_t)(volatile LONG *);
    IDirectInput8A *di = NULL;
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);
    if (!di) return 1;
    hook_t hook = (hook_t)GetProcAddress(GetModuleHandleA("dinput8.dll"), "TitaniaDinputTest");
    CHECK(hook != NULL);
    if (!hook) return 1;
    enum_joy = 0;
    for (int t = 0; t < 60 && !enum_joy; t++) {
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, count_devices, NULL, DIEDFL_ATTACHEDONLY);
        if (!enum_joy) Sleep(100);
    }
    CHECK(enum_joy == 1);
    if (!enum_joy) return 1;
    IDirectInputDevice8A *other = NULL;                               /* watches for the unplug */
    CHECK_HR(IDirectInput8_CreateDevice(di, &joy_guid, &gap_dev, NULL), DI_OK);
    CHECK_HR(IDirectInput8_CreateDevice(di, &joy_guid, &other, NULL), DI_OK);
    if (!gap_dev || !other) return 1;
    CHECK_HR(IDirectInputDevice8_SetDataFormat(gap_dev, &c_dfDIJoystick2), DI_OK);
    /* the hook off: an ordinary Acquire/Unacquire on the attached pad */
    CHECK_HR(IDirectInputDevice8_Acquire(gap_dev), DI_OK);
    CHECK_HR(IDirectInputDevice8_Unacquire(gap_dev), DI_OK);
    volatile LONG gap = 0;
    CHECK(hook(&gap));
    HANDLE th = CreateThread(NULL, 0, gap_thread, NULL, 0, NULL);
    for (int t = 0; t < 500 && gap != 1; t++) Sleep(10);              /* Acquire read the pad and waits */
    CHECK(gap == 1);
    HANDLE f = CreateFileA(stop, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);   /* fake_joy.py unplugs */
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    int gone = 0;
    for (int t = 0; t < 500 && !gone; t++) {
        DIDEVCAPS caps = { sizeof caps };
        gone = IDirectInputDevice8_GetCapabilities(other, &caps) == DI_OK && !(caps.dwFlags & DIDC_ATTACHED);
        if (!gone) Sleep(10);
    }
    CHECK(gone);
    gap = 2;
    CHECK(hook(NULL));
    if (WaitForSingleObject(th, 15000) != WAIT_OBJECT_0) {            /* the watchdog */
        printf("FAIL gap: Acquire hangs\n"); fflush(stdout); TerminateProcess(GetCurrentProcess(), 3);
    }
    CloseHandle(th);
    CHECK(gap_hr == DI_OK || gap_hr == DIERR_UNPLUGGED);
    if (gap_hr != DI_OK && gap_hr != DIERR_UNPLUGGED) printf("  Acquire = %#lx\n", (unsigned long)gap_hr);
    DIJOYSTATE2 st;
    if (gap_hr == DI_OK) {                                            /* acquired a gone pad: lost once, then not acquired */
        CHECK_HR(IDirectInputDevice8_GetDeviceState(gap_dev, sizeof st, &st), DIERR_INPUTLOST);
        CHECK_HR(IDirectInputDevice8_Poll(gap_dev), DIERR_NOTACQUIRED);
    }
    CHECK_HR(IDirectInputDevice8_GetDeviceState(gap_dev, sizeof st, &st), DIERR_NOTACQUIRED);
    CHECK_HR(IDirectInputDevice8_Acquire(gap_dev), DIERR_UNPLUGGED);  /* the hook is off again: no wait */
    CHECK_HR(IDirectInputDevice8_Unacquire(gap_dev), DI_NOEFFECT);
    IDirectInputDevice8_Release(gap_dev);
    IDirectInputDevice8_Release(other);
    IDirectInput8_Release(di);
    DeleteFileA(stop);
    if (!fails) printf("DINPUT GAP OK\n");
    return fails;
}
/* ---- Steam overlay input gate (__wine_steamclient_GameOverlayActivated): keyboard + mouse ---- */
static void test_overlay(IDirectInput8A *di)
{
    HWND hwnd = CreateWindowA("static", "ov", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    IDirectInputDevice8A *kb = NULL, *ms = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &ms, NULL), DI_OK);
    if (!kb || !ms) { if (kb) IDirectInputDevice8_Release(kb); if (ms) IDirectInputDevice8_Release(ms); DestroyWindow(hwnd); return; }
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(ms, &c_dfDIMouse2), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, hwnd, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(ms, hwnd, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    DIPROPDWORD bs = { { sizeof bs, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 32 };
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &bs.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetProperty(ms, DIPROP_BUFFERSIZE, &bs.diph), DI_OK);
    HANDLE ke = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK_HR(IDirectInputDevice8_SetEventNotification(kb, ke), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(ms), DI_OK);

    HANDLE ov = CreateEventA(NULL, TRUE, FALSE, "__wine_steamclient_GameOverlayActivated");
    CHECK(ov != NULL);
    /* unsignaled: normal input works */
    key('D', 0, 0);
    BYTE ks[256];
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof ks, ks), DI_OK);
    CHECK(ks[DIK_D] == 0x80);
    CHECK(WaitForSingleObject(ke, 200) == WAIT_OBJECT_0);
    /* activate overlay while D is held: GetDeviceState reports neutral, GetDeviceData still has the D press from before it */
    CHECK(SetEvent(ov));
    memset(ks, 0xcc, sizeof ks);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof ks, ks), DI_OK);
    CHECK(ks[DIK_D] == 0);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, 255, ks), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof ks, NULL), E_POINTER);
    DIDEVICEOBJECTDATA od[16]; DWORD n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 1 && od[0].dwOfs == DIK_D && od[0].dwData == 0x80);
    /* input while overlay is open: ignored by GetDeviceState; presses are not buffered, but the release of D (held before
     * the overlay) is, and signals the notification, so the game's D does not stay down */
    ResetEvent(ke);
    key('E', 0, 0); key('E', 0, KEYEVENTF_KEYUP); key('D', 0, KEYEVENTF_KEYUP);
    INPUT mi[3] = {
        { INPUT_MOUSE, .mi = { 25, -15, 0, MOUSEEVENTF_MOVE, 0, 0 } },
        { INPUT_MOUSE, .mi = { 0, 0, 0, MOUSEEVENTF_LEFTDOWN, 0, 0 } },
        { INPUT_MOUSE, .mi = { 0, 0, 0, MOUSEEVENTF_LEFTUP, 0, 0 } },
    };
    SendInput(3, mi, sizeof mi[0]);
    CHECK(WaitForSingleObject(ke, 0) == WAIT_OBJECT_0);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 1 && od[0].dwOfs == DIK_D && od[0].dwData == 0);
    DIMOUSESTATE2 mstate; memset(&mstate, 0xcc, sizeof mstate);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(ms, sizeof mstate, &mstate), DI_OK);
    CHECK(mstate.lX == 0 && mstate.lY == 0 && mstate.rgbButtons[0] == 0);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(ms, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 0);
    /* close overlay: D was released during overlay (not stuck), relative mouse motion did not accumulate, overlay events were not buffered */
    CHECK(ResetEvent(ov));
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof ks, ks), DI_OK);
    CHECK(ks[DIK_D] == 0 && ks[DIK_E] == 0);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(ms, sizeof mstate, &mstate), DI_OK);
    CHECK(mstate.lX == 0 && mstate.lY == 0 && mstate.rgbButtons[0] == 0);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(ms, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 0);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 0);   /* the E press/release inside the overlay left nothing */
    key('F', 0, 0); key('F', 0, KEYEVENTF_KEYUP);
    n = 16;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 2 && od[0].dwOfs == DIK_F && od[0].dwData == 0x80 && od[1].dwOfs == DIK_F && od[1].dwData == 0);

    CloseHandle(ov);
    CloseHandle(ke);
    IDirectInputDevice8_Unacquire(kb);
    IDirectInputDevice8_Unacquire(ms);
    IDirectInputDevice8_Release(kb);
    IDirectInputDevice8_Release(ms);
    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    inst = GetModuleHandleA(NULL);
    if (argc > 1 && !strcmp(argv[1], "stress")) return test_stress();
    if (argc > 1 && !strcmp(argv[1], "gap")) return test_gap();
    test_create();
    IDirectInput8A *di = NULL;
    CHECK_HR(DirectInput8Create(inst, DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);
    if (di) {
        test_enum(di);
        test_keyboard(di);
        test_mouse(di);
        test_overlay(di);
        test_joystick(di);
        IDirectInput8_Release(di);
    }
    test_dinput7();
    test_device_class();
    if (!fails) printf("DINPUT OK\n");
    return fails;
}
