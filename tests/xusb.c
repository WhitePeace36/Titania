/* XUSB devices (src/xusb.cpp, src/devenum.cpp): XInput pads as the XUSB driver shows them to XInput 1.4 and
 * GameInput: enumeration (setupapi, cfgmgr32, CM_Register_Notification), CreateFile on the interface path and
 * the IOCTL_XUSB_* control codes, on the synthetic pads of tests/fake_xusb.py:
 *   event7  Xbox 360 pad (045e:028e, rumble), evdev only: a USB device of its own
 *   event8  generic HID gamepad (0079:0006) that is also hidraw0 of TITANIA_HID_ROOT: its XUSB side is in the
 *           HID device's container, under the same USB node
 *   event9  Xbox Wireless Controller over Bluetooth (045e:02e0), hidraw1: its XUSB node has the Bluetooth HID prefix
 * Buffer layouts: see src/xusb.cpp (OpenXinput's reverse-engineered structures, GameInput's requests). */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <xinput.h>
#define DIRECTINPUT_VERSION 0x0800
#include <dinput.h>
#include <winternl.h>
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
/* Windows' SetupDi DevicePath is all lower case (Wine setupapi:devinst check_all_lower_case, run on Windows) while
 * CM_NOTIFY_EVENT_DATA's SymbolicLink and CM_Get_Device_Interface_List keep the upper-case bus/hardware prefix:
 * interface paths are compared without regard to case */
static int has_id(const WCHAR *path, const WCHAR *upper)
{
    WCHAR u[300]; wcsncpy(u, path, 299); u[299] = 0;
    return wcsstr(_wcsupr(u), upper) != NULL;
}
static WCHAR arrived_path[3][300];
static DWORD CALLBACK notify_cb(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION a, CM_NOTIFY_EVENT_DATA *d, DWORD size)
{
    if (a == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) { LONG n = InterlockedIncrement(&arrivals); if (n <= 3) wcsncpy(arrived_path[n - 1], d->u.DeviceInterface.SymbolicLink, 299); }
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
/* a synchronous system-event wait: its error (it never succeeds) */
static DWORD CALLBACK sync_event(void *h)
{
    BYTE in[4] = { 0x03, 0x01, 0, 1 }, out[24];
    DWORD n;
    return DeviceIoControl((HANDLE)h, IOCTL_XUSB_WAIT_SYSTEM_EVENT, in, 4, out, 24, &n, NULL) ? 0 : GetLastError();
}
/* an overlapped system-event wait issued by a thread that then ends */
static DWORD CALLBACK issue_and_exit(void *ov)
{
    BYTE in[4] = { 0x03, 0x01, 0, 1 };
    static BYTE out[2][24];
    OVERLAPPED *o = ov;
    DWORD n;
    return DeviceIoControl(*(HANDLE *)(o + 1), IOCTL_XUSB_WAIT_SYSTEM_EVENT, in, 4, out[o->Offset & 1], 24, &n, o) ? 0 : GetLastError();
}
/* NtDeviceIoControlFile on an overlapped handle, on a thread of its own (a call that blocks must not hang the test),
 * which then waits alertably (APCs run) until nt_end: its exit would cancel the request */
typedef NTSTATUS (WINAPI *ntdioc_t)(HANDLE, HANDLE, PIO_APC_ROUTINE, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
struct ntreq { HANDLE h, ev; PIO_APC_ROUTINE apc; void *ctx; IO_STATUS_BLOCK io; NTSTATUS st; BYTE out[24]; HANDLE done, release, thread; };
static DWORD CALLBACK nt_request(void *p)
{
    struct ntreq *r = p;
    BYTE in[4] = { 0x03, 0x01, 0, 1 };
    ntdioc_t f = (ntdioc_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
    r->st = f(r->h, r->ev, r->apc, r->ctx, &r->io, IOCTL_XUSB_WAIT_SYSTEM_EVENT, in, 4, r->out, 24);
    SetEvent(r->done);
    while (WaitForSingleObjectEx(r->release, INFINITE, TRUE) == WAIT_IO_COMPLETION) { }
    return 0;
}
static NTSTATUS nt_call(struct ntreq *r)
{
    r->st = 0x7fffffff;
    r->done = CreateEventW(NULL, TRUE, FALSE, NULL); r->release = CreateEventW(NULL, TRUE, FALSE, NULL);
    r->thread = CreateThread(NULL, 0, nt_request, r, 0, NULL);
    return WaitForSingleObject(r->done, 3000) == WAIT_OBJECT_0 ? r->st : 0x7fffffff;   /* 0x7fffffff: it blocked */
}
static void nt_end(struct ntreq *r)
{
    SetEvent(r->release);
    WaitForSingleObject(r->thread, 3000);
    CloseHandle(r->thread); CloseHandle(r->done); CloseHandle(r->release);
}
static volatile LONG apc_calls; static void *apc_ctx_seen, *apc_io_seen;
static void WINAPI nt_apc(void *ctx, IO_STATUS_BLOCK *io, ULONG reserved) { apc_calls++; apc_ctx_seen = ctx; apc_io_seen = io; }
/* review 176 M1: cancels the request with ov from another thread after a while */
struct cancel_later { HANDLE h; OVERLAPPED *ov; };
static DWORD CALLBACK cancel_later(void *p)
{
    struct cancel_later *c = p;
    Sleep(200);
    return CancelIoEx(c->h, c->ov);
}
/* review 176 M2: a thread that holds XUSB's lock (the POWER_DOWN test hook, TITANIA_TEST_HOOKS=1: 10 * in[3] ms) */
static DWORD CALLBACK hold_lock(void *h)
{
    BYTE in[4] = { 0x01, 0x01, 0, 30 };
    DWORD n;
    for (;;) DeviceIoControl((HANDLE)h, 0x8000A01C, in, 4, NULL, 0, &n, NULL);
    return 0;
}
static DWORD CALLBACK get_state_once(void *h)
{
    BYTE in[3] = { 0x01, 0x01, 0 }, out[29];
    DWORD n;
    return DeviceIoControl((HANDLE)h, 0x8000E00C, in, 3, out, 29, &n, NULL) && n == 29;
}
static DWORD CALLBACK terminate_it(void *t) { return TerminateThread((HANDLE)t, 7); }
/* fn(arg) on a thread of its own: its result, or 0xdead when it does not return within 3 s (blocked) */
static DWORD within(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    DWORD r = 0xdead;
    if (WaitForSingleObject(t, 3000) == WAIT_OBJECT_0) GetExitCodeThread(t, &r);
    CloseHandle(t);
    return r;
}
/* the rumble lines the fake pad logged ("rumble <strong> <weak>"), the last one in last */
static int rumble_lines(const char *ff, char *last)
{
    char buf[65536] = ""; FILE *fp = fopen(ff, "r");
    if (fp) { size_t k = fread(buf, 1, sizeof buf - 1, fp); buf[k] = 0; fclose(fp); }
    int n = 0; *last = 0;
    for (char *p = buf; (p = strstr(p, "rumble ")); p++) {
        n++;
        size_t l = strcspn(p, "\n"); if (l > 63) l = 63;
        memcpy(last, p, l); last[l] = 0;
    }
    return n;
}

/* the HID pads' names as DirectInput, raw input and SetupDi show them (review 200 M1) */
struct names { WCHAR di[300]; GUID inst; WCHAR raw[300]; };
static IDirectInput8W *dinput;
static BOOL CALLBACK di_pad(const DIDEVICEINSTANCEW *d, void *ctx)
{
    struct names *out = ctx;
    IDirectInputDevice8W *dev = NULL;
    if (FAILED(IDirectInput8_CreateDevice(dinput, &d->guidInstance, &dev, NULL))) return DIENUM_CONTINUE;
    DIPROPGUIDANDPATH gp = { { sizeof gp, sizeof(DIPROPHEADER), 0, DIPH_DEVICE } };
    if (SUCCEEDED(IDirectInputDevice8_GetProperty(dev, DIPROP_GUIDANDPATH, &gp.diph))) {
        int k = wcsstr(gp.wszPath, L"VID_0079&PID_0006") ? 0 : wcsstr(gp.wszPath, L"PID&02E0") ? 1 : -1;
        if (k >= 0) { wcscpy(out[k].di, gp.wszPath); out[k].inst = d->guidInstance; }
    }
    IDirectInputDevice8_Release(dev);
    return DIENUM_CONTINUE;
}
/* fills out[0] (the USB HID pad) and out[1] (the Bluetooth one); 1 when both were found everywhere */
static int pad_names(struct names *out)
{
    memset(out, 0, 2 * sizeof *out);
    IDirectInput8_EnumDevices(dinput, DI8DEVCLASS_GAMECTRL, di_pad, out, DIEDFL_ATTACHEDONLY);
    RAWINPUTDEVICELIST rl[16]; UINT rn = 16;
    UINT got = GetRawInputDeviceList(rl, &rn, sizeof rl[0]);
    for (UINT i = 0; i < got && got != (UINT)-1; i++) {
        WCHAR name[300]; UINT nsz = 300;
        if (rl[i].dwType != RIM_TYPEHID || GetRawInputDeviceInfoW(rl[i].hDevice, RIDI_DEVICENAME, name, &nsz) == (UINT)-1) continue;
        int k = wcsstr(name, L"VID_0079&PID_0006") ? 0 : wcsstr(name, L"PID&02E0") ? 1 : -1;
        if (k >= 0) wcscpy(out[k].raw, name);
    }
    return out[0].di[0] && out[1].di[0] && out[0].raw[0] && out[1].raw[0];
}
static int in_hid_list(const WCHAR *path)
{
    static WCHAR list[8192];
    if (CM_Get_Device_Interface_ListW((GUID *)&HID_GUID, NULL, list, 8192, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS) return 0;
    for (WCHAR *p = list; *p; p += wcslen(p) + 1) if (!_wcsicmp(p, path)) return 1;
    return 0;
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
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 5000 && (n = list_xusb(pads, 4)) < 3; ) Sleep(10);
    CHECK(n == 3, "three XUSB devices (%d)", n);
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 3000 && arrivals < 3; ) Sleep(10);
    CHECK(arrivals == 3, "three interface arrivals (%ld)", arrivals);
    if (n != 3) { printf("XUSB FAIL\n"); return 1; }
    struct pad *xbox = NULL, *gen = NULL, *bt = NULL;
    for (int i = 0; i < 3; i++) {
        if (has_id(pads[i].path, L"VID_045E&PID_028E")) xbox = &pads[i];
        if (has_id(pads[i].path, L"VID_0079&PID_0006")) gen = &pads[i];
        if (has_id(pads[i].path, L"PID&02E0")) bt = &pads[i];
        size_t l = wcslen(pads[i].path);
        CHECK(l > 39 && !wcscmp(pads[i].path + l - 39, L"#{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}"), "interface path %ls", pads[i].path);
        CHECK(IsEqualGUID(&pads[i].cls, &XNA_CLASS), "XnaComposite setup class");
        CHECK(!_wcsicmp(arrived_path[0], pads[i].path) || !_wcsicmp(arrived_path[1], pads[i].path) || !_wcsicmp(arrived_path[2], pads[i].path), "arrival names %ls", pads[i].path);
    }
    CHECK(xbox && gen && bt, "the three pads");
    if (!xbox || !gen || !bt) { printf("XUSB FAIL\n"); return 1; }
    CHECK(!wcsncmp(xbox->id, L"USB\\VID_045E&PID_028E\\", 22), "Xbox pad: a USB device (%ls)", xbox->id);
    CHECK(!wcsncmp(gen->id, L"HID\\VID_0079&PID_0006&IG_00\\", 28), "HID pad: the IG_ node (%ls)", gen->id);
    /* review 146 L5: a Bluetooth pad's node carries the Bluetooth HID prefix, as xinputhid's does on Windows
     * (bug: HID\VID_045E&PID_02E0&IG_00); device instance IDs are upper case, the UUID too (Wine setupapi:devinst on
     * Windows: "Root\LEGACY_BOGUS\0000" reads back as "ROOT\LEGACY_BOGUS\0000"; Titania since Wave 844 8ea4ff09) */
    CHECK(!wcsncmp(bt->id, L"HID\\{00001124-0000-1000-8000-00805F9B34FB}_VID&0002045E_PID&02E0&IG_00\\", 70), "Bluetooth pad: its IG_ node (%ls)", bt->id);
    {
        DEVINST par = 0; WCHAR pid[300];
        CHECK(CM_Get_Parent(&par, bt->inst, 0) == CR_SUCCESS && CM_Get_Device_IDW(par, pid, 300, 0) == CR_SUCCESS && !wcsncmp(pid, L"BTHENUM\\", 8),
              "under the BTHENUM node (%ls)", pid);
    }
    /* the HID pad: the same container and parent as its HID device */
    {
        WCHAR hidlist[4096]; DEVINST hid = 0;
        CHECK(CM_Get_Device_Interface_ListW((GUID *)&HID_GUID, NULL, hidlist, 4096, 0) == CR_SUCCESS, "HID interface list");
        for (WCHAR *p = hidlist; *p; p += wcslen(p) + 1)
            if (has_id(p, L"VID_0079&PID_0006")) {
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
        /* review 146 L7: the A form with a machine, and the machine handle: NULL (CM_Connect_Machine's local machine)
         * only; another is refused (no remote access since Windows 8; bug: ignored, and _ExA was missing) */
        HMACHINE mach = (HMACHINE)1;
        CHECK(CM_Connect_MachineW(NULL, &mach) == CR_SUCCESS && !mach, "CM_Connect_Machine: the local machine");
        CHECK(CM_Connect_MachineW(L"\\\\no-such-host", &mach) == CR_ACCESS_DENIED, "CM_Connect_Machine: another machine");
        k2 = NULL;
        CHECK(CM_Open_Device_Interface_Key_ExA(pa, KEY_READ, RegDisposition_OpenExisting, &k2, 0, mach) == CR_SUCCESS && k2, "_ExA, the local machine");
        if (k2) RegCloseKey(k2);
        k2 = (HKEY)1;
        CHECK(CM_Open_Device_Interface_Key_ExA(pa, KEY_READ, RegDisposition_OpenExisting, &k2, 0, (HMACHINE)0x1234) == CR_ACCESS_DENIED && !k2, "_ExA, another machine");
        CHECK(CM_Open_Device_Interface_Key_ExW(xbox->path, KEY_READ, RegDisposition_OpenExisting, &k2, 0, (HMACHINE)0x1234) == CR_ACCESS_DENIED, "_ExW, another machine");
        DEVINST dn = 0;
        CHECK(CM_Locate_DevNode_ExW(&dn, xbox->id, 0, (HMACHINE)0x1234) == CR_ACCESS_DENIED, "CM_Locate_DevNode_Ex, another machine");
        CHECK(CM_Locate_DevNode_ExW(&dn, xbox->id, 0, NULL) == CR_SUCCESS && dn == xbox->inst, "CM_Locate_DevNode_Ex, local");
        CHECK(CM_Disconnect_Machine(NULL) == CR_SUCCESS, "CM_Disconnect_Machine");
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
    /* rumble is coalesced (src/xinput.cpp; the fake pad's log counts the motor writes): a value the motors already
     * have is not written again, a change after a quiet spell is written at once, and a burst is written at most
     * every 8 ms with its latest value last. Bug: every request was written (a host write storm at the frame rate) */
    {
        char last[64];
        int c0 = rumble_lines(ff, last);
        for (int i = 0; i < 20; i++) ioctl(hs, IOCTL_XUSB_SET_STATE, set, 5, NULL, 0, &r);
        Sleep(60);
        CHECK(rumble_lines(ff, last) == c0, "the same value 20 times: no write (%d -> %d)", c0, rumble_lines(ff, last));
        BYTE s2[5] = { 0, 0, 10, 20, 2 };
        CHECK(ioctl(hs, IOCTL_XUSB_SET_STATE, s2, 5, NULL, 0, &r), "SET_STATE after a quiet spell");
        int c1 = rumble_lines(ff, last);
        CHECK(c1 == c0 + 1 && !strcmp(last, "rumble 2570 5140"), "written at once (%d, %s)", c1 - c0, last);
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 30; i++) { s2[2] = (BYTE)(30 + i); s2[3] = (BYTE)(30 + i); ioctl(hs, IOCTL_XUSB_SET_STATE, s2, 5, NULL, 0, &r); }
        s2[2] = 200; s2[3] = 100;
        ioctl(hs, IOCTL_XUSB_SET_STATE, s2, 5, NULL, 0, &r);
        DWORD burst = GetTickCount() - t0;
        Sleep(100);
        int c2 = rumble_lines(ff, last);
        CHECK(c2 - c1 >= 1 && c2 - c1 <= (int)(burst / 8) + 2, "a burst of 31 values: %d writes in %lu ms", c2 - c1, burst);
        CHECK(!strcmp(last, "rumble 51400 25700"), "the latest value wins (%s)", last);
    }
    BYTE led[5] = { 0, 2, 0, 0, 1 };
    CHECK(ioctl(hs, IOCTL_XUSB_SET_STATE, led, 5, NULL, 0, &r), "SET_STATE LED");
    CHECK(ioctl(hs, IOCTL_XUSB_GET_LED_STATE, in, 3, out, 3, &r) && out[2] == 2, "the LED pattern set (%u)", out[2]);
    BYTE set9[9] = { 0, 0, 0, 0, 2, 0x01, 0x01, 0, 0 };   /* GameInput's request: trigger motors appended */
    CHECK(ioctl(hs, IOCTL_XUSB_SET_STATE, set9, 9, NULL, 0, &r), "SET_STATE, 9 bytes");
    CHECK(!ioctl(hs, IOCTL_XUSB_SET_STATE, set, 4, NULL, 0, &r) && GetLastError() == ERROR_INVALID_PARAMETER, "SET_STATE: 4 bytes");
    set[0] = 1;
    CHECK(!ioctl(hs, IOCTL_XUSB_SET_STATE, set, 5, NULL, 0, &r) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "SET_STATE: index 1");

    /* review 146 L3: the system-event wait takes a 4-byte request (bug: 3 bytes were accepted, the request pended) */
    {
        OVERLAPPED o3 = { 0 }; o3.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BYTE e3[4] = { 0x03, 0x01, 0, 1 }, eo[24];
        SetLastError(0xdeadbeef);
        int k3 = ioctl_ov(h, IOCTL_XUSB_WAIT_SYSTEM_EVENT, e3, 3, eo, 24, &o3);
        CHECK(k3 == -1 && GetLastError() == ERROR_INVALID_PARAMETER, "system-event wait: 3-byte request (%d, %lu)", k3, GetLastError());
        if (k3 == 0) { CancelIoEx(h, &o3); GetOverlappedResult(h, &o3, &r, TRUE); }
        SetLastError(0xdeadbeef);
        CHECK(ioctl_ov(h, IOCTL_XUSB_WAIT_SYSTEM_EVENT, e3, 4, eo, 23, &o3) == -1 && GetLastError() == ERROR_INVALID_PARAMETER, "system-event wait: 23-byte answer");
        CloseHandle(o3.hEvent);
    }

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
    CHECK(list_xusb(pads, 4) == 2, "two XUSB devices left");
    /* a wait pending when its handle is closed ends with STATUS_CANCELLED */
    CHECK(ioctl(hg, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r), "GET_STATE of the HID pad");
    HANDLE hg2 = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ioctl(hg2, IOCTL_XUSB_GET_STATE, in, 3, out, 29, &r), "GET_STATE (overlapped handle)");
    OVERLAPPED ov3 = { 0 }; ov3.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ioctl_ov(hg2, IOCTL_XUSB_WAIT_FOR_INPUT, win, 4, wout, 29, &ov3) == 0, "a wait on the HID pad");
    CloseHandle(hg2);
    CHECK(WaitForSingleObject(ov3.hEvent, 3000) == WAIT_OBJECT_0 && ov3.Internal == 0xC0000120, "closing the handle cancels it (%#lx)", (unsigned long)ov3.Internal);

    /* review 146 L2: waits can be cancelled as on Windows. A synchronous one (a handle without FILE_FLAG_OVERLAPPED):
     * CancelSynchronousIo on its thread, CancelIoEx(handle, NULL) (bug: nothing ended it but input or an unplug) */
    {
        DWORD code = 0;
        SetLastError(0xdeadbeef);
        CHECK(!CancelSynchronousIo(GetCurrentThread()) && GetLastError() == ERROR_NOT_FOUND, "CancelSynchronousIo: no synchronous I/O (%lu)", GetLastError());
        HANDLE t = CreateThread(NULL, 0, sync_event, hg, 0, NULL);
        CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT, "a synchronous system-event wait blocks");
        CHECK(CancelSynchronousIo(t), "CancelSynchronousIo (%lu)", GetLastError());
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ERROR_OPERATION_ABORTED, "it ends with ERROR_OPERATION_ABORTED (%lu)", code);
        SetLastError(0xdeadbeef);
        CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND, "CancelSynchronousIo: the thread ended (%lu)", GetLastError());
        CloseHandle(t);
        t = CreateThread(NULL, 0, sync_event, hg, 0, NULL);
        CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT, "another synchronous wait");
        SetLastError(0xdeadbeef);
        CHECK(!CancelSynchronousIo(hg) && GetLastError() == ERROR_INVALID_HANDLE, "CancelSynchronousIo: not a thread (%lu)", GetLastError());
        CHECK(CancelIoEx(hg, NULL), "CancelIoEx(NULL) on the synchronous handle (%lu)", GetLastError());
        code = 0;
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ERROR_OPERATION_ABORTED, "CancelIoEx ends it too (%lu)", code);
        CloseHandle(t);
    }
    /* NtDeviceIoControlFile on an overlapped handle pends (bug: it blocked as on a synchronous handle): the
     * IO_STATUS_BLOCK is the request's key for CancelIoEx, and its event, APC or completion port get the end */
    {
        HANDLE ho = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        struct ntreq q = { 0 };
        q.h = ho; q.ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        CHECK(nt_call(&q) == STATUS_PENDING && q.io.Status == STATUS_PENDING, "NtDeviceIoControlFile pends (%#lx)", (unsigned long)q.st);
        CHECK(WaitForSingleObject(q.ev, 0) == WAIT_TIMEOUT, "its event is reset");
        CHECK(CancelIoEx(ho, (OVERLAPPED *)&q.io), "CancelIoEx with the IO_STATUS_BLOCK");
        CHECK(WaitForSingleObject(q.ev, 3000) == WAIT_OBJECT_0 && q.io.Status == (NTSTATUS)0xC0000120 && q.io.Information == 0, "STATUS_CANCELLED (%#lx)", (unsigned long)q.io.Status);
        nt_end(&q);
        CloseHandle(q.ev);
        /* the APC: queued to the issuing thread, which waits alertably */
        struct ntreq qa = { 0 };
        qa.h = ho; qa.apc = (PIO_APC_ROUTINE)nt_apc; qa.ctx = (void *)0x5678; apc_calls = 0;
        CHECK(nt_call(&qa) == STATUS_PENDING, "a request with an APC");
        CHECK(CancelIoEx(ho, NULL), "CancelIoEx(NULL)");
        for (DWORD t0 = GetTickCount(); !apc_calls && GetTickCount() - t0 < 3000; ) Sleep(10);
        CHECK(apc_calls == 1 && apc_ctx_seen == (void *)0x5678 && apc_io_seen == &qa.io && qa.io.Status == (NTSTATUS)0xC0000120, "the APC ran (%ld)", apc_calls);
        nt_end(&qa);
        /* a completion port: the packet carries the APC context */
        HANDLE hp = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        HANDLE port = CreateIoCompletionPort(hp, NULL, 77, 0);
        struct ntreq qp = { 0 };
        qp.h = hp; qp.ctx = (void *)0x1234;
        CHECK(nt_call(&qp) == STATUS_PENDING, "a request on a port's handle");
        nt_end(&qp);       /* (the thread's exit leaves a port's handle's requests alone) */
        CloseHandle(hp);   /* the last handle: cancelled */
        DWORD bytes = 1; ULONG_PTR key = 0; OVERLAPPED *po = NULL;
        CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &po, 3000) && GetLastError() == ERROR_OPERATION_ABORTED && key == 77 && po == (OVERLAPPED *)0x1234 && qp.io.Status == (NTSTATUS)0xC0000120,
              "the port's packet (%lu, key %lu, %p)", GetLastError(), (unsigned long)key, po);
        CloseHandle(port);
        /* review 176 M1: the IO_STATUS_BLOCK is an OVERLAPPED's first fields (kernel32's DeviceIoControl on Windows), and
         * GetOverlappedResult(TRUE) waits for it (bug: no wake, it hung) */
        {
            ntdioc_t f = (ntdioc_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
            BYTE in4[4] = { 0x03, 0x01, 0, 1 }, o24[24];
            OVERLAPPED ov = { 0 };
            DWORD n = 1;
            CHECK(f(ho, NULL, NULL, NULL, (IO_STATUS_BLOCK *)&ov, IOCTL_XUSB_WAIT_SYSTEM_EVENT, in4, 4, o24, 24) == STATUS_PENDING, "an NT request with an OVERLAPPED as its IO_STATUS_BLOCK");
            struct cancel_later c = { ho, &ov };
            HANDLE t = CreateThread(NULL, 0, cancel_later, &c, 0, NULL);
            SetLastError(0xdeadbeef);
            CHECK(!GetOverlappedResult(ho, &ov, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED && n == 0, "GetOverlappedResult(TRUE) returns when it is cancelled (%lu)", GetLastError());
            WaitForSingleObject(t, 3000); CloseHandle(t);
            /* review 176 M3: a success at once queues the APC, or posts to the handle's port (not with
             * FILE_SKIP_COMPLETION_PORT_ON_SUCCESS), as Windows (bug: only io and the event got it) */
            BYTE in3[3] = { 0x01, 0x01, 0 }, o29[29];
            IO_STATUS_BLOCK io = { 0 };
            HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
            apc_calls = 0;
            CHECK(f(ho, e, (PIO_APC_ROUTINE)nt_apc, (void *)0x99, &io, IOCTL_XUSB_GET_STATE, in3, 3, o29, 29) == 0 && io.Status == 0 && io.Information == 29, "GET_STATE through NtDeviceIoControlFile (%#lx)", (unsigned long)io.Status);
            CHECK(WaitForSingleObject(e, 0) == WAIT_OBJECT_0, "its event is set");
            CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION && apc_calls == 1 && apc_ctx_seen == (void *)0x99 && apc_io_seen == &io, "its APC runs (%ld)", apc_calls);
            CloseHandle(e);
            HANDLE hq = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
            HANDLE pq = CreateIoCompletionPort(hq, NULL, 9, 0);
            CHECK(f(hq, NULL, NULL, (void *)0x4321, &io, IOCTL_XUSB_GET_STATE, in3, 3, o29, 29) == 0, "GET_STATE on a port's handle");
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *po = NULL;
            CHECK(GetQueuedCompletionStatus(pq, &bytes, &key, &po, 3000) && bytes == 29 && key == 9 && po == (OVERLAPPED *)0x4321, "its packet (%lu, key %lu, %p)", bytes, (unsigned long)key, po);
            CHECK(f(hq, NULL, (PIO_APC_ROUTINE)nt_apc, (void *)0x4321, &io, IOCTL_XUSB_GET_STATE, in3, 3, o29, 29) == STATUS_INVALID_PARAMETER, "an APC on a port's handle: STATUS_INVALID_PARAMETER");
            CHECK(SetFileCompletionNotificationModes(hq, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS), "skip on success");
            CHECK(f(hq, NULL, NULL, (void *)0x4321, &io, IOCTL_XUSB_GET_STATE, in3, 3, o29, 29) == 0 && io.Information == 29, "GET_STATE again");
            CHECK(!GetQueuedCompletionStatus(pq, &bytes, &key, &po, 200) && GetLastError() == WAIT_TIMEOUT, "no packet then (%lu)", GetLastError());
            CloseHandle(hq); CloseHandle(pq);
        }
        CloseHandle(ho);
    }
    /* review 176 M2: a thread suspended or terminated while it holds XUSB's lock (a no-suspend region: it stops when it
     * leaves it) leaves the lock and the suspend lock free (TITANIA_TEST_HOOKS=1) */
    {
        char hooks[4] = "";
        GetEnvironmentVariableA("TITANIA_TEST_HOOKS", hooks, sizeof hooks);
        if (hooks[0] == '1') {
            HANDLE t = CreateThread(NULL, 0, hold_lock, hg, 0, NULL);
            Sleep(100);   /* (inside the 300 ms hold) */
            CHECK(SuspendThread(t) == 0, "SuspendThread of the holder");
            CHECK(within(get_state_once, hg) == 1, "GET_STATE while it is suspended");
            CHECK(ResumeThread(t) == 1, "ResumeThread");
            Sleep(100);
            CHECK(within(terminate_it, t) == 1, "TerminateThread of the holder returns");
            CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "it ends");
            CloseHandle(t);
            CHECK(within(get_state_once, hg) == 1, "GET_STATE after it");
            t = CreateThread(NULL, 0, hold_lock, hg, 0, NULL);
            CHECK(within(terminate_it, t) == 1, "another TerminateThread (the suspend lock is free)");
            CloseHandle(t);
        } else printf("xusb: no lock-holder test (TITANIA_TEST_HOOKS=1)\n");
    }
    /* the exit of the issuing thread cancels its requests, except on a handle bound to a completion port */
    {
        struct { OVERLAPPED o; HANDLE h; } a = { { 0 } }, b = { { 0 } };
        a.h = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        b.h = CreateFileW(gen->path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        HANDLE port = CreateIoCompletionPort(b.h, NULL, 5, 0);
        a.o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); b.o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); b.o.Offset = 1;
        DWORD code = 0;
        HANDLE t = CreateThread(NULL, 0, issue_and_exit, &a, 0, NULL);
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ERROR_IO_PENDING, "a thread's request pends (%lu)", code);
        CloseHandle(t);
        CHECK(WaitForSingleObject(a.o.hEvent, 3000) == WAIT_OBJECT_0 && a.o.Internal == 0xC0000120, "its exit cancels it (%#lx)", (unsigned long)a.o.Internal);
        t = CreateThread(NULL, 0, issue_and_exit, &b, 0, NULL);
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "another thread's request");
        CloseHandle(t);
        CHECK(WaitForSingleObject(b.o.hEvent, 300) == WAIT_TIMEOUT && b.o.Internal == STATUS_PENDING, "on a port's handle it stays");
        CHECK(CancelIoEx(b.h, &b.o) && WaitForSingleObject(b.o.hEvent, 3000) == WAIT_OBJECT_0, "CancelIoEx ends it");
        CloseHandle(a.h); CloseHandle(b.h); CloseHandle(port);
    }

    CloseHandle(h); CloseHandle(hs); CloseHandle(ro); CloseHandle(hg);
    CM_Unregister_Notification(nh);

    /* review 200 M1: a pad's HID path is the same in DirectInput (DIPROP_GUIDANDPATH), raw input (RIDI_DEVICENAME, upper
     * case up to the instance part) and SetupDi, so CreateFile opens it; it and guidInstance are named after the
     * physical device. Bug: the path hashed the connection counter and carried the XInput user index (&ig_0N), and
     * guidInstance hashed /dev/input/eventN, so all changed on a replug and none matched SetupDi's. */
    CHECK(SUCCEEDED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&dinput, NULL)), "DirectInput8Create");
    struct names before[2], after[2];
    CHECK(dinput && pad_names(before), "the HID pads in DirectInput and raw input");
    for (int k = 0; k < 2 && dinput; k++) {
        CHECK(!_wcsicmp(before[k].di, before[k].raw), "GUIDANDPATH %ls == RIDI_DEVICENAME %ls", before[k].di, before[k].raw);
        CHECK(in_hid_list(before[k].di), "a SetupDi HID interface: %ls", before[k].di);
        CHECK(wcsstr(before[k].di, L"&IG_00#") != NULL && wcsstr(before[k].raw, L"&IG_00#") != NULL, "XInput pads carry IG_00: %ls", before[k].raw);
        HANDLE hh = CreateFileW(before[k].raw, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        struct { ULONG size; USHORT vid, pid, ver; } a = { sizeof a };   /* HIDD_ATTRIBUTES */
        BOOLEAN (WINAPI *attrs)(HANDLE, void *) = (void *)GetProcAddress(LoadLibraryA("hid.dll"), "HidD_GetAttributes");
        CHECK(hh != INVALID_HANDLE_VALUE, "CreateFile on the raw input name %ls (%lu)", before[k].raw, GetLastError());
        if (hh != INVALID_HANDLE_VALUE) {
            CHECK(attrs && attrs(hh, &a) && a.vid == (k ? 0x045E : 0x0079) && a.pid == (k ? 0x02E0 : 0x0006), "HidD_GetAttributes %04x:%04x", a.vid, a.pid);
            CloseHandle(hh);
        }
    }
    step("replug");
    /* up to 20 s, polled every 50 ms (the 5 s it had failed once under the load of a batch run); the time it took is
     * logged, so a slow replug shows instead of hiding behind the longer limit */
    int back = 0;
    DWORD t0 = GetTickCount(), took = 0;
    Sleep(200);
    while (dinput) {
        if ((back = pad_names(after))) break;
        if (GetTickCount() - t0 >= 20000) break;
        Sleep(50);
    }
    took = GetTickCount() - t0;
    printf("replug: the pads were %s after %lu ms%s\n", back ? "back" : "still missing", took, took > 5000 ? " (slow)" : "");
    CHECK(back, "the pads are back (%lu ms)", took);
    for (int k = 0; k < 2 && back; k++) {
        CHECK(!wcscmp(before[k].di, after[k].di), "the same GUIDANDPATH after a replug: %ls / %ls", before[k].di, after[k].di);
        CHECK(!wcscmp(before[k].raw, after[k].raw), "the same RIDI_DEVICENAME after a replug: %ls / %ls", before[k].raw, after[k].raw);
        CHECK(IsEqualGUID(&before[k].inst, &after[k].inst), "the same guidInstance after a replug");
        CHECK(in_hid_list(after[k].di), "still the SetupDi HID interface: %ls", after[k].di);
    }
    CHECK(!IsEqualGUID(&before[0].inst, &before[1].inst), "two pads, two instance GUIDs");
    if (dinput) IDirectInput8_Release(dinput);
    step("done");
    printf("%s\n", ok ? "XUSB OK" : "XUSB FAIL");
    return !ok;
}
