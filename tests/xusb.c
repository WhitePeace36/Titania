/* XUSB devices (src/xusb.cpp, src/devenum.cpp): XInput pads as the XUSB driver shows them to XInput 1.4 and
 * GameInput: enumeration (setupapi, cfgmgr32, CM_Register_Notification), CreateFile on the interface path and
 * the IOCTL_XUSB_* control codes, on the synthetic pads of tests/fake_xusb.py:
 *   event7  Xbox 360 pad (045e:028e, rumble), evdev only: a USB device of its own
 *   event8  generic HID gamepad (0079:0006) that is also hidraw0 of TITANIA_HID_ROOT: its XUSB side is in the
 *           HID device's container, under the same USB node
 * Buffer layouts: see src/xusb.cpp (OpenXinput's reverse-engineered structures, GameInput's requests). */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <xinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

DEFINE_GUID(XUSB_GUID, 0xEC87F1E3, 0xC13B, 0x4100, 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB);
DEFINE_GUID(XNA_CLASS, 0xd61ca365, 0x5af4, 0x4486, 0x99, 0x8b, 0x9d, 0xb4, 0x73, 0x4c, 0x6c, 0xa3);
DEFINE_GUID(HID_GUID, 0x4D1E55B2, 0xF16F, 0x11CF, 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30);
#define IOCTL_XUSB_GET_INFORMATION 0x80006000
#define IOCTL_XUSB_GET_CAPABILITIES 0x8000E004
#define IOCTL_XUSB_GET_LED_STATE 0x8000E008
#define IOCTL_XUSB_GET_STATE 0x8000E00C
#define IOCTL_XUSB_SET_STATE 0x8000A010
#define IOCTL_XUSB_WAIT_GUIDE_BUTTON 0x8000A014
#define IOCTL_XUSB_GET_BATTERY_INFORMATION 0x8000E018
#define IOCTL_XUSB_POWER_DOWN 0x8000A01C
#define IOCTL_XUSB_WAIT_SYSTEM_EVENT 0x8000E388
#define IOCTL_XUSB_WAIT_FOR_INPUT 0x8000E3AC

static char dir[MAX_PATH];   /* TITANIA_INPUT_DIR's parent as a Windows path (Z:) */
static void step(const char *name)
{
    char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", dir, name);
    HANDLE f = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create step file %s", p);
    CloseHandle(f);
}

static volatile LONG arrivals, removals;
static WCHAR arrived_path[2][300];
static DWORD CALLBACK notify_cb(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION a, CM_NOTIFY_EVENT_DATA *d, DWORD size)
{
    if (a == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) { LONG n = InterlockedIncrement(&arrivals); if (n <= 2) wcsncpy(arrived_path[n - 1], d->u.DeviceInterface.SymbolicLink, 299); }
    if (a == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL) InterlockedIncrement(&removals);
    return 0;
}

struct pad { WCHAR path[300]; DEVINST inst; GUID cls; WCHAR id[300]; };
static int list_xusb(struct pad *out, int max)
{
    HDEVINFO set = SetupDiGetClassDevsW(&XUSB_GUID, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, &XUSB_GUID, i, &ifd); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_W d; char b[1024]; } u;
        u.d.cbSize = sizeof u.d;
        SP_DEVINFO_DATA dev = { sizeof dev };
        if (n < max && SetupDiGetDeviceInterfaceDetailW(set, &ifd, &u.d, sizeof u, NULL, &dev)) {
            wcscpy(out[n].path, u.d.DevicePath); out[n].inst = dev.DevInst; out[n].cls = dev.ClassGuid;
            CM_Get_Device_IDW(dev.DevInst, out[n].id, 300, 0);
            n++;
        }
    }
    SetupDiDestroyDeviceInfoList(set);
    return n;
}

static BOOL ioctl(HANDLE h, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret)
{
    *ret = 0xdead;
    return DeviceIoControl(h, code, (void *)in, inl, out, outl, ret, NULL);
}
/* an overlapped ioctl: TRUE done at once, FALSE pending (ERROR_IO_PENDING) */
static int ioctl_ov(HANDLE h, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, OVERLAPPED *ov)
{
    DWORD n;
    if (DeviceIoControl(h, code, (void *)in, inl, out, outl, &n, ov)) return 1;
    return GetLastError() == ERROR_IO_PENDING ? 0 : -1;
}

static DWORD CALLBACK sync_wait(void *h)
{
    BYTE in[3] = { 0x01, 0x01, 0 }, out[29];
    DWORD n;
    return DeviceIoControl((HANDLE)h, IOCTL_XUSB_WAIT_GUIDE_BUTTON, in, 3, out, 29, &n, NULL) && n == 29 && (*(WORD *)(out + 11) & 0x400) ? 1 : 2;
}

int main(void)
{
    const char *u = getenv("TITANIA_INPUT_DIR");
    if (!u) { printf("XUSB FAIL: no TITANIA_INPUT_DIR\n"); return 1; }
    snprintf(dir, sizeof dir, "Z:%s", u);
    for (char *c = dir; *c; c++) if (*c == '/') *c = '\\';
    *strrchr(dir, '\\') = 0;   /* <dir>/input -> <dir> */

    /* nothing yet; the empty list and a path that does not exist */
    struct pad pads[4];
    CHECK(list_xusb(pads, 4) == 0, "no XUSB device before the pads");
    SetLastError(0xdeadbeef);
    HANDLE bad = CreateFileW(L"\\\\?\\usb#vid_045e&pid_028e#6&00000000&0&1#{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(bad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "unknown XUSB path: %lu", GetLastError());

    CM_NOTIFY_FILTER f = { 0 };
    HCMNOTIFICATION nh = NULL;
    f.cbSize = sizeof f; f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE; f.u.DeviceInterface.ClassGuid = XUSB_GUID;
    CHECK(CM_Register_Notification(&f, NULL, notify_cb, &nh) == CR_SUCCESS && nh, "CM_Register_Notification(XUSB)");
    step("ready");
    int n = 0;
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 5000 && (n = list_xusb(pads, 4)) < 2; ) Sleep(10);
    CHECK(n == 2, "two XUSB devices (%d)", n);
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 3000 && arrivals < 2; ) Sleep(10);
    CHECK(arrivals == 2, "two interface arrivals (%ld)", arrivals);
    if (n != 2) { printf("XUSB FAIL\n"); return 1; }
    struct pad *xbox = NULL, *gen = NULL;
    for (int i = 0; i < 2; i++) {
        if (wcsstr(pads[i].path, L"vid_045e&pid_028e")) xbox = &pads[i];
        if (wcsstr(pads[i].path, L"vid_0079&pid_0006")) gen = &pads[i];
        size_t l = wcslen(pads[i].path);
        CHECK(l > 39 && !wcscmp(pads[i].path + l - 39, L"#{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}"), "interface path %ls", pads[i].path);
        CHECK(IsEqualGUID(&pads[i].cls, &XNA_CLASS), "XnaComposite setup class");
        CHECK(!wcscmp(arrived_path[0], pads[i].path) || !wcscmp(arrived_path[1], pads[i].path), "arrival names %ls", pads[i].path);
    }
    CHECK(xbox && gen, "both pads");
    if (!xbox || !gen) { printf("XUSB FAIL\n"); return 1; }
    CHECK(!wcsncmp(xbox->id, L"USB\\VID_045E&PID_028E\\", 22), "Xbox pad: a USB device (%ls)", xbox->id);
    CHECK(!wcsncmp(gen->id, L"HID\\VID_0079&PID_0006&IG_00\\", 28), "HID pad: the IG_ node (%ls)", gen->id);
    /* the HID pad: the same container and parent as its HID device */
    {
        WCHAR hidlist[4096]; DEVINST hid = 0;
        CHECK(CM_Get_Device_Interface_ListW((GUID *)&HID_GUID, NULL, hidlist, 4096, 0) == CR_SUCCESS, "HID interface list");
        for (WCHAR *p = hidlist; *p; p += wcslen(p) + 1)
            if (wcsstr(p, L"vid_0079&pid_0006")) {
                WCHAR id[300]; ULONG l = sizeof id; DEVPROPTYPE t;
                if (CM_Get_Device_Interface_PropertyW(p, &DEVPKEY_Device_InstanceId, &t, (BYTE *)id, &l, 0) == CR_SUCCESS) CM_Locate_DevNodeW(&hid, id, 0);
            }
        CHECK(hid, "the HID pad's HID device");
        GUID c1 = { 0 }, c2 = { 1 }; ULONG l = sizeof c1; DEVPROPTYPE t;
        CHECK(CM_Get_DevNode_PropertyW(gen->inst, &DEVPKEY_Device_ContainerId, &t, (BYTE *)&c1, &l, 0) == CR_SUCCESS && t == DEVPROP_TYPE_GUID, "XUSB container");
        l = sizeof c2;
        CHECK(CM_Get_DevNode_PropertyW(hid, &DEVPKEY_Device_ContainerId, &t, (BYTE *)&c2, &l, 0) == CR_SUCCESS && IsEqualGUID(&c1, &c2), "same container as the HID device");
        DEVINST p1 = 0, p2 = 1;
        CHECK(CM_Get_Parent(&p1, gen->inst, 0) == CR_SUCCESS && CM_Get_Parent(&p2, hid, 0) == CR_SUCCESS && p1 == p2, "same parent as the HID device");
        WCHAR svc[64]; l = sizeof svc;
        CHECK(CM_Get_DevNode_PropertyW(gen->inst, &DEVPKEY_Device_Service, &t, (BYTE *)svc, &l, 0) == CR_SUCCESS && !wcscmp(svc, L"xusb22"), "service xusb22");
        l = sizeof c2;
        CHECK(CM_Get_DevNode_PropertyW(xbox->inst, &DEVPKEY_Device_ContainerId, &t, (BYTE *)&c2, &l, 0) == CR_SUCCESS && !IsEqualGUID(&c1, &c2), "the Xbox pad: a container of its own");
    }

    /* CM_Open_Device_Interface_Key(_Ex)W: the interface's Device Parameters key (GameInput's per-device settings).
     * Bug: missing (an i386 import stub that did not pop its arguments) */
    {
        HKEY k = (HKEY)1;
        CHECK(CM_Open_Device_Interface_KeyW(xbox->path, KEY_READ, RegDisposition_OpenExisting, &k, 0) == CR_NO_SUCH_REGISTRY_KEY && !k, "interface key before it exists");
        CHECK(CM_Open_Device_Interface_KeyW(xbox->path, KEY_ALL_ACCESS, RegDisposition_OpenAlways, &k, 0) == CR_SUCCESS && k, "interface key created");
        DWORD v = 7;
        CHECK(RegSetValueExW(k, L"TestValue", 0, REG_DWORD, (BYTE *)&v, 4) == 0, "write a value");
        RegCloseKey(k);
        HKEY k2 = NULL; DWORD got = 0, gl = 4;
        CHECK(CM_Open_Device_Interface_Key_ExW(xbox->path, KEY_READ, RegDisposition_OpenExisting, &k2, 0, NULL) == CR_SUCCESS && k2, "Ex opens it");
        CHECK(k2 && RegQueryValueExW(k2, L"TestValue", NULL, NULL, (BYTE *)&got, &gl) == 0 && got == 7, "the value is there");
        if (k2) RegCloseKey(k2);
        WCHAR rp[400]; swprintf(rp, 400, L"SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}\\##?#%ls\\#\\Device Parameters", xbox->path + 4);
        k2 = NULL;
        CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, rp, 0, KEY_READ, &k2) == 0, "where Windows keeps it");
        if (k2) RegCloseKey(k2);
        char pa[300]; WideCharToMultiByte(CP_ACP, 0, xbox->path, -1, pa, 300, NULL, NULL);
        k2 = NULL;
        CHECK(CM_Open_Device_Interface_KeyA(pa, KEY_READ, RegDisposition_OpenExisting, &k2, 0) == CR_SUCCESS && k2, "the A variant");
        if (k2) RegCloseKey(k2);
        k = (HKEY)1;
        CHECK(CM_Open_Device_Interface_KeyW(L"\\\\?\\usb#vid_0000&pid_0000#1#{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}", KEY_READ, RegDisposition_OpenAlways, &k, 0) == CR_NO_SUCH_DEVICE_INTERFACE && !k, "unknown interface");
        CHECK(CM_Open_Device_Interface_KeyW(NULL, KEY_READ, RegDisposition_OpenAlways, &k, 0) == CR_INVALID_POINTER, "NULL path");
        CHECK(CM_Open_Device_Interface_KeyW(xbox->path, KEY_READ, RegDisposition_OpenAlways, NULL, 0) == CR_INVALID_POINTER, "NULL key");
        CHECK(CM_Open_Device_Interface_KeyW(xbox->path, KEY_READ, RegDisposition_OpenAlways, &k, 1) == CR_INVALID_FLAG, "flags");
        CHECK(CM_Open_Device_Interface_KeyW(xbox->path, KEY_READ, 2, &k, 0) == CR_INVALID_DATA, "disposition 2");
    }

    HANDLE h = CreateFileW(xbox->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    HANDLE hs = CreateFileW(xbox->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE ro = CreateFileW(xbox->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hg = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && hs != INVALID_HANDLE_VALUE && ro != INVALID_HANDLE_VALUE && hg != INVALID_HANDLE_VALUE, "CreateFile on XUSB paths (%lu)", GetLastError());
    BYTE out[64], in[16]; DWORD r;

    /* IOCTL_XUSB_GET_INFORMATION: version 1.3, one pad, ready, vendor/product */
    memset(out, 0xcc, sizeof out);
    CHECK(ioctl(hs, IOCTL_XUSB_GET_INFORMATION, NULL, 0, out, 12, &r) && r == 12 && *(WORD *)out == 0x0103 && out[2] == 1 && !(out[4] & 0x80) &&
          *(WORD *)(out + 8) == 0x045e && *(WORD *)(out + 10) == 0x028e, "GET_INFORMATION (%lu)", r);
    SetLastError(0xdeadbeef);
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_INFORMATION, NULL, 0, out, 11, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_INFORMATION: 11 bytes (%lu)", GetLastError());
    CHECK(ioctl(hg, IOCTL_XUSB_GET_INFORMATION, NULL, 0, out, 12, &r) && *(WORD *)(out + 8) == 0x0079 && *(WORD *)(out + 10) == 0x0006, "GET_INFORMATION of the HID pad");

    /* IOCTL_XUSB_GET_CAPABILITIES: 1.2 (36 bytes, vendor/product) and 1.1 (24 bytes); bad index, size, version */
    in[0] = 0x02; in[1] = 0x01; in[2] = 0;
    memset(out, 0xcc, sizeof out);
    CHECK(ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, in, 3, out, 36, &r) && r == 36 && *(WORD *)out == 0x0102 && out[2] == XINPUT_DEVTYPE_GAMEPAD &&
          out[3] == XINPUT_DEVSUBTYPE_GAMEPAD && *(WORD *)(out + 4) == XINPUT_CAPS_FFB_SUPPORTED && *(WORD *)(out + 6) == 0x045e && *(WORD *)(out + 8) == 0x028e &&
          *(WORD *)(out + 16) == 0xF3FF && out[18] == 0xFF && *(SHORT *)(out + 20) == (SHORT)0xFFC0 && out[34] == 0xFF && out[35] == 0xFF, "GET_CAPABILITIES 1.2");
    in[0] = 0x01;
    CHECK(ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, in, 3, out, 24, &r) && r == 24 && *(WORD *)out == 0x0101 && *(WORD *)(out + 4) == 0xF3FF && out[22] == 0xFF, "GET_CAPABILITIES 1.1");
    CHECK(ioctl(hg, IOCTL_XUSB_GET_CAPABILITIES, in, 3, out, 24, &r) && out[22] == 0 && out[23] == 0, "GET_CAPABILITIES: no motors without rumble");
    in[0] = 0x02; in[2] = 1;
    SetLastError(0xdeadbeef);
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, in, 3, out, 36, &r) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "GET_CAPABILITIES index 1 (%lu)", GetLastError());
    in[2] = 0;
    SetLastError(0xdeadbeef);
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, in, 2, out, 36, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_CAPABILITIES: 2-byte request");
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, in, 3, out, 35, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_CAPABILITIES: 35-byte answer");
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, NULL, 3, out, 36, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_CAPABILITIES: no request");
    in[0] = 0x00; in[1] = 0x02;
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_CAPABILITIES, in, 3, out, 36, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_CAPABILITIES: version 2.0");

    /* IOCTL_XUSB_GET_LED_STATE: "on, player n" for XInput user n (the Xbox pad came first: user 0; the HID pad: 1) */
    in[0] = 0x01; in[1] = 0x01; in[2] = 0;
    CHECK(ioctl(hs, IOCTL_XUSB_GET_LED_STATE, in, 3, out, 3, &r) && r == 3 && *(WORD *)out == 0x0101 && out[2] == 6, "GET_LED_STATE (%u)", out[2]);
    CHECK(ioctl(hg, IOCTL_XUSB_GET_LED_STATE, in, 3, out, 3, &r) && out[2] == 7, "GET_LED_STATE of user 1 (%u)", out[2]);
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_LED_STATE, in, 3, out, 2, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_LED_STATE: 2 bytes");

    /* IOCTL_XUSB_GET_STATE: 1.1 (29 bytes) and 1.0 (1-byte request, 20 bytes), against XInputGetState */
    XINPUT_STATE xs;
    CHECK(XInputGetState(0, &xs) == 0, "XInputGetState(0)");
    memset(out, 0xcc, sizeof out);
    CHECK(ioctl(hs, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r) && r == 29 && *(WORD *)out == 0x0101 && out[2] == 1 && *(DWORD *)(out + 5) == xs.dwPacketNumber &&
          *(WORD *)(out + 11) == xs.Gamepad.wButtons && *(SHORT *)(out + 15) == xs.Gamepad.sThumbLX, "GET_STATE 1.1");
    in[0] = 0;
    CHECK(ioctl(hs, IOCTL_XUSB_GET_STATE, in, 1, out, 20, &r) && r == 20 && out[0] == 1 && *(DWORD *)(out + 3) == xs.dwPacketNumber, "GET_STATE 1.0");
    in[0] = 1;
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_STATE, in, 1, out, 20, &r) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "GET_STATE 1.0: index 1");
    in[0] = 0x01; in[1] = 0x01; in[2] = 0;
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_STATE, in, 3, out, 28, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "GET_STATE: 28 bytes");

    /* control codes that do not exist, and access */
    SetLastError(0xdeadbeef);
    CHECK(!ioctl(hs, 0x8000E3FC, in, 3, out, 64, &r) && GetLastError() == ERROR_INVALID_FUNCTION, "unknown XUSB code (%lu)", GetLastError());
    CHECK(!ioctl(hs, 0x00220000, in, 3, out, 64, &r) && GetLastError() == ERROR_INVALID_FUNCTION, "another device type's code");
    BYTE set[5] = { 0, 0, 156, 78, 2 };
    SetLastError(0xdeadbeef);
    CHECK(!ioctl(ro, IOCTL_XUSB_SET_STATE, set, 5, NULL, 0, &r) && GetLastError() == ERROR_ACCESS_DENIED, "SET_STATE on a read-only handle (%lu)", GetLastError());
    CHECK(!ioctl(ro, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r) && GetLastError() == ERROR_ACCESS_DENIED, "GET_STATE needs write access too");
    CHECK(ioctl(ro, IOCTL_XUSB_GET_INFORMATION, NULL, 0, out, 12, &r), "GET_INFORMATION needs read access only");

    /* IOCTL_XUSB_SET_STATE: the motors (0..255 -> 0..65535 as XInput's), the LED; bad size and index */
    CHECK(ioctl(hs, IOCTL_XUSB_SET_STATE, set, 5, NULL, 0, &r), "SET_STATE motors");
    char ff[MAX_PATH]; snprintf(ff, sizeof ff, "%s\\input\\event7.ff", dir);
    int rumbled = 0;
    for (DWORD t0 = GetTickCount(); !rumbled && GetTickCount() - t0 < 3000; Sleep(10)) {
        char buf[4096] = ""; FILE *fp = fopen(ff, "r");
        if (fp) { size_t k = fread(buf, 1, sizeof buf - 1, fp); buf[k] = 0; fclose(fp); }
        rumbled = strstr(buf, "rumble 40092 20046") != NULL;
    }
    CHECK(rumbled, "SET_STATE rumble reached the pad");
    BYTE led[5] = { 0, 2, 0, 0, 1 };
    CHECK(ioctl(hs, IOCTL_XUSB_SET_STATE, led, 5, NULL, 0, &r), "SET_STATE LED");
    CHECK(ioctl(hs, IOCTL_XUSB_GET_LED_STATE, in, 3, out, 3, &r) && out[2] == 2, "the LED pattern set (%u)", out[2]);
    BYTE set9[9] = { 0, 0, 0, 0, 2, 0x01, 0x01, 0, 0 };   /* GameInput's request: trigger motors appended */
    CHECK(ioctl(hs, IOCTL_XUSB_SET_STATE, set9, 9, NULL, 0, &r), "SET_STATE, 9 bytes");
    CHECK(!ioctl(hs, IOCTL_XUSB_SET_STATE, set, 4, NULL, 0, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "SET_STATE: 4 bytes");
    set[0] = 1;
    CHECK(!ioctl(hs, IOCTL_XUSB_SET_STATE, set, 5, NULL, 0, &r) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "SET_STATE: index 1");

    /* IOCTL_XUSB_GET_BATTERY_INFORMATION (no power supply: wired, full; a headset: none) and POWER_DOWN */
    BYTE bin[4] = { 0x02, 0x01, 0, 0 };
    CHECK(ioctl(hs, IOCTL_XUSB_GET_BATTERY_INFORMATION, bin, 4, out, 4, &r) && r == 4 && *(WORD *)out == 0x0102 && out[2] == BATTERY_TYPE_WIRED && out[3] == BATTERY_LEVEL_FULL, "battery");
    bin[3] = BATTERY_DEVTYPE_HEADSET;
    CHECK(ioctl(hs, IOCTL_XUSB_GET_BATTERY_INFORMATION, bin, 4, out, 4, &r) && out[2] == BATTERY_TYPE_DISCONNECTED, "battery: headset");
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_BATTERY_INFORMATION, bin, 3, out, 4, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "battery: 3-byte request");
    CHECK(ioctl(hs, IOCTL_XUSB_POWER_DOWN, in, 3, NULL, 0, &r), "POWER_DOWN");

    /* IOCTL_XUSB_WAIT_FOR_INPUT: pends until the state differs from the last one this handle returned (GET_STATE
     * above), then has the new state; the event of the OVERLAPPED is reset when it pends */
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
    BYTE win[4] = { 0x02, 0x01, 0, 0 }, wout[29];
    CHECK(ioctl(h, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r) || 1, "");   /* sets this handle's last state (overlapped: done at once) */
    CHECK(ioctl_ov(h, IOCTL_XUSB_WAIT_FOR_INPUT, win, 4, wout, 29, &ov) == 0, "WAIT_FOR_INPUT pends");
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT, "its event is reset");
    step("go1");
    /* bug: XInput's reader did not tell its listeners about input (no EV_SYN notification), so this never ended */
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "WAIT_FOR_INPUT ends on input");
    CHECK(GetOverlappedResult(h, &ov, &r, FALSE) && r == 29 && (*(WORD *)(wout + 11) & XINPUT_GAMEPAD_A) && *(SHORT *)(wout + 15) == 32767, "the new state (A, stick right)");
    /* the next wait: at once while the state is newer than the last returned one, else pends; CancelIoEx */
    int k = ioctl_ov(h, IOCTL_XUSB_WAIT_FOR_INPUT, win, 4, wout, 29, &ov);
    if (k == 1) k = ioctl_ov(h, IOCTL_XUSB_WAIT_FOR_INPUT, win, 4, wout, 29, &ov);
    CHECK(k == 0, "WAIT_FOR_INPUT pends again");
    CHECK(CancelIoEx(h, &ov) && !GetOverlappedResult(h, &ov, &r, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED, "CancelIoEx ends it");

    /* IOCTL_XUSB_WAIT_GUIDE_BUTTON: pends until the guide button; a handle without FILE_FLAG_OVERLAPPED blocks */
    BYTE gin[3] = { 0x01, 0x01, 0 };
    CHECK(ioctl_ov(h, IOCTL_XUSB_WAIT_GUIDE_BUTTON, gin, 3, wout, 29, &ov) == 0, "WAIT_GUIDE_BUTTON pends");
    HANDLE th = CreateThread(NULL, 0, sync_wait, hs, 0, NULL);
    CHECK(WaitForSingleObject(th, 200) == WAIT_TIMEOUT, "a synchronous wait blocks");
    step("go2");
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &r, FALSE) && (*(WORD *)(wout + 11) & 0x400), "guide button");
    DWORD code = 0;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 1, "the synchronous wait ended with the guide button (%lu)", code);
    CloseHandle(th);

    /* the system-event wait (GameInput's 0x8000E388) pends until the pad goes; WAIT_FOR_INPUT too: both end
     * with ERROR_DEVICE_NOT_CONNECTED; the handle then answers the same, the path is gone, a removal arrives */
    OVERLAPPED ov2 = { 0 }; ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE ein[4] = { 0x03, 0x01, 0, 1 }, eout[24];
    CHECK(ioctl_ov(h, IOCTL_XUSB_WAIT_SYSTEM_EVENT, ein, 4, eout, 24, &ov2) == 0, "system-event wait pends");
    CHECK(ioctl(h, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r), "GET_STATE");
    CHECK(ioctl_ov(h, IOCTL_XUSB_WAIT_FOR_INPUT, win, 4, wout, 29, &ov) == 0, "WAIT_FOR_INPUT pends before the unplug");
    step("go3");
    CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0 && !GetOverlappedResult(h, &ov, &r, FALSE) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "unplug ends WAIT_FOR_INPUT (%lu)", GetLastError());
    CHECK(WaitForSingleObject(ov2.hEvent, 5000) == WAIT_OBJECT_0 && !GetOverlappedResult(h, &ov2, &r, FALSE) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "unplug ends the system-event wait");
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "GET_STATE after the unplug");
    CHECK(!ioctl(hs, IOCTL_XUSB_GET_INFORMATION, NULL, 0, out, 12, &r) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "GET_INFORMATION after the unplug");
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 3000 && removals < 1; ) Sleep(10);
    CHECK(removals == 1, "interface removal (%ld)", removals);
    SetLastError(0xdeadbeef);
    bad = CreateFileW(xbox->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(bad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "the unplugged pad's path (%lu)", GetLastError());
    CHECK(list_xusb(pads, 4) == 1, "one XUSB device left");
    /* a wait pending when its handle is closed ends with STATUS_CANCELLED */
    CHECK(ioctl(hg, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r), "GET_STATE of the HID pad");
    HANDLE hg2 = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ioctl(hg2, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r), "GET_STATE (overlapped handle)");
    OVERLAPPED ov3 = { 0 }; ov3.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ioctl_ov(hg2, IOCTL_XUSB_WAIT_FOR_INPUT, win, 4, wout, 29, &ov3) == 0, "a wait on the HID pad");
    CloseHandle(hg2);
    CHECK(WaitForSingleObject(ov3.hEvent, 3000) == WAIT_OBJECT_0 && ov3.Internal == 0xC0000120, "closing the handle cancels it (%#lx)", (unsigned long)ov3.Internal);

    CloseHandle(h); CloseHandle(hs); CloseHandle(ro); CloseHandle(hg);
    CM_Unregister_Notification(nh);
    step("done");
    printf("%s\n", ok ? "XUSB OK" : "XUSB FAIL");
    return !ok;
}
