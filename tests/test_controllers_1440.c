/* Controllers, HID devices and serial ports: no work per call that belongs to a device change, threads that sleep, and
 * requests that come while the handle is closed.
 *  - HOT-6: joyGetPosEx and GetRawInputDeviceList looked up seven environment variables per call for Steam's hidden pads
 *  - HOT-15: GetRawInputDeviceInfo(RIDI_DEVICENAME) of the mouse and the keyboard built the list of all devices per call
 *  - T-L: XInput's thread woke 4 times a second with a pad that does nothing; a serial port whose device is gone kept its
 *    thread busy until it was closed
 *  - PC-4: a read or wait queued after the last CloseHandle had ended the others waited for ever
 *  - CONST-104: HIDP_BUTTON_CAPS::ReportCount stayed 0
 * Whether a call reads the environment is seen by a guard page over the environment block: the first access takes it away.
 *
 * usage: test_controllers_1440.exe devices ROOT   (TITANIA_INPUT_DIR an empty directory, TITANIA_HID_ROOT=ROOT, empty)
 *                                  pads DIR [late]   (tests/fake_xusb.py DIR)
 *                                  ports [late]      (tests/serial_loop.py with COM7, tests/fake_hid.py)
 *        late (PC-4) needs TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,150: requests wait 150 ms before they are queued (and
 *        each last CloseHandle 150 ms before it is done, so the other parts run without it) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <initguid.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "thread_wakes.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)

/* ---- the environment block on pages of its own */
static WCHAR *env_pages;
static void own_env(void)
{
    static LONG (WINAPI *set)(WCHAR *, WCHAR **);
    if (!set) set = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlSetCurrentEnvironment");
    WCHAR *e = GetEnvironmentStringsW(), *q = e, *old = NULL;
    while (*q) q += wcslen(q) + 1;
    size_t n = (size_t)(q - e) + 1;
    env_pages = VirtualAlloc(NULL, n * sizeof *e, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(env_pages, e, n * sizeof *e);
    FreeEnvironmentStringsW(e);
    LONG st = set(env_pages, &old);
    CHECK(!st, "RtlSetCurrentEnvironment %lx", st);
}
static BOOL reads_env(void (*call)(void))
{
    MEMORY_BASIC_INFORMATION m;
    DWORD was;
    BOOL r = VirtualProtect(env_pages, 1, PAGE_READWRITE | PAGE_GUARD, &was);
    call();
    r = r && VirtualQuery(env_pages, &m, sizeof m) && (m.Protect & PAGE_GUARD);
    VirtualProtect(env_pages, 1, PAGE_READWRITE, &was);
    return !r;
}

static MMRESULT joy_result;
static void joy_pos(void) { JOYINFOEX ji = { sizeof ji, JOY_RETURNALL }; joy_result = joyGetPosEx(0, &ji); }
static RAWINPUTDEVICELIST list[32];
static UINT raw_devices(void) { UINT n = 32; return GetRawInputDeviceList(list, &n, sizeof *list); }
static void raw_list(void) { raw_devices(); }
static int pads_seen(void) { return (int)raw_devices() - 2; }
static void env_itself(void) { char v[8]; GetEnvironmentVariableA("PATH", v, sizeof v); }

static char name[256];
static const char *raw_name(int dev) { UINT n = sizeof name; name[0] = 0; GetRawInputDeviceInfoA((HANDLE)(INT_PTR)dev, RIDI_DEVICENAME, name, &n); return name; }
static void mouse_name(void) { raw_name(1); }
static void keyboard_name(void) { raw_name(2); }

/* ---- devices: hidraw devices are made of files here (sysfs and the node), none is opened for reading */
static const char *root;
static void put(const char *dir, const char *file, const void *data, DWORD n)
{
    char p[MAX_PATH]; DWORD w = 0;
    snprintf(p, sizeof p, "Z:%s%s", dir, file);
    for (char *c = p; *c; c++) if (*c == '/') *c = '\\';
    for (char *c = p + 3; *c; c++) if (*c == '\\') { *c = 0; CreateDirectoryA(p, NULL); *c = '\\'; }
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &w, NULL) && w == n, "%s", p);
    CloseHandle(h);
}
static void plug(int n, unsigned vid, unsigned pid, const BYTE *desc, DWORD len)
{
    char d[MAX_PATH], u[256];
    snprintf(d, sizeof d, "%s/sys/class/hidraw/hidraw%d/device", root, n);
    int k = snprintf(u, sizeof u, "HID_ID=0006:%08X:%08X\nHID_NAME=Test %d\nHID_PHYS=\nHID_UNIQ=\n", vid, pid, n);
    put(d, "/report_descriptor", desc, len);
    put(d, "/uevent", u, (DWORD)k);
    snprintf(d, sizeof d, "%s/dev/hidraw%d", root, n);   /* the node comes last, as in Linux */
    put(d, "", "", 0);
}
static void unplug(int n)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s/dev/hidraw%d", root, n);
    CHECK(DeleteFileA(p), "%s", p);
}
static BOOL named(int dev, const char *part)   /* within a second: the list of devices is allowed to be a little old */
{
    for (int i = 0; i < 50; i++) { if (strstr(raw_name(dev), part)) return TRUE; Sleep(20); }
    return FALSE;
}

static void test_button_caps(void)
{
    GUID g;
    HidD_GetHidGuid(&g);
    HDEVINFO set = SetupDiGetClassDevsA(&g, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    BOOL found = FALSE;
    for (DWORD i = 0; !found && SetupDiEnumDeviceInterfaces(set, NULL, &g, i, &ifd); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_A d; char b[1024]; } u;
        HIDD_ATTRIBUTES a = { sizeof a };
        PHIDP_PREPARSED_DATA pp = NULL;
        u.d.cbSize = sizeof u.d;
        if (!SetupDiGetDeviceInterfaceDetailA(set, &ifd, &u.d, sizeof u, NULL, NULL)) continue;
        HANDLE h = CreateFileA(u.d.DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) continue;
        if (HidD_GetAttributes(h, &a) && a.VendorID == 0x1209 && HidD_GetPreparsedData(h, &pp)) {
            HIDP_BUTTON_CAPS c[4]; USHORT n = 4;
            memset(c, 0xAA, sizeof c);
            found = TRUE;
            NTSTATUS st = HidP_GetButtonCaps(HidP_Input, c, &n, pp);
            CHECK(st == HIDP_STATUS_SUCCESS && n == 2, "HidP_GetButtonCaps %lx, %u", st, n);
            C_ASSERT(sizeof *c == 72 && offsetof(HIDP_BUTTON_CAPS, Reserved) == 16 && offsetof(HIDP_BUTTON_CAPS, Range) == 56);
            for (int k = 0; k < n; k++) {   /* hidpi.h of the Windows SDK: USHORT ReportCount, Reserved2; ULONG Reserved[9] (MinGW: ULONG Reserved[10]) */
                const USHORT *r = (const USHORT *)c[k].Reserved;
                if (c[k].NotRange.Usage == 5) CHECK(!c[k].IsRange && r[0] == 8, "usage 5 for 8 buttons: ReportCount %u", r[0]);
                else CHECK(!c[k].IsRange && c[k].NotRange.Usage == 7 && r[0] == 1, "usage %u: ReportCount %u", c[k].NotRange.Usage, r[0]);
                for (int z = 1; z < 20; z++) CHECK(!r[z], "reserved %d: %x", z, r[z]);
            }
        }
        if (pp) HidD_FreePreparsedData(pp);
        CloseHandle(h);
    }
    SetupDiDestroyDeviceInfoList(set);
    CHECK(found, "the device with the button array");
}

static void test_devices(void)
{
    static const BYTE mouse[] = { 0x05, 1, 0x09, 2, 0xA1, 1, 0x05, 9, 0x19, 1, 0x29, 8, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 8, 0x81, 2,
                                  0x05, 1, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 8, 0x95, 2, 0x81, 6, 0xC0 };
    static const BYTE buttons[] = { 0x06, 0, 0xFF, 0x09, 1, 0xA1, 1, 0x05, 9, 0x15, 0, 0x25, 1, 0x75, 1,
                                    0x09, 5, 0x95, 8, 0x81, 2, 0x09, 7, 0x95, 1, 0x81, 2, 0x75, 7, 0x81, 1, 0xC0 };
    own_env();
    CHECK(reads_env(env_itself), "the guard page does not see a read");

    joy_pos();
    CHECK(joy_result == JOYERR_PARMS || joy_result == JOYERR_UNPLUGGED, "there is a controller: %u", joy_result);
    CHECK(pads_seen() == 0, "%d controllers", pads_seen());
    CHECK(!reads_env(joy_pos), "joyGetPosEx without a controller reads the environment");
    CHECK(!reads_env(raw_list), "GetRawInputDeviceList without a controller reads the environment");

    CHECK(strstr(raw_name(1), "#{378de44c-56ef-11d1-bc8c-00a0c91405dd}") && !strstr(name, "VID_1111"), "%s", name);
    plug(0, 0x1111, 0x0001, mouse, sizeof mouse);
    plug(2, 0x1209, 0x0002, buttons, sizeof buttons);
    CHECK(named(1, "VID_1111&PID_0001"), "a mouse came: %s", name);
    CHECK(strstr(raw_name(2), "#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}") && !strstr(name, "VID_1111"), "the keyboard: %s", name);
    char first[256];
    Sleep(50);   /* (a change that is just over may be looked at twice) */
    raw_name(2);
    strcpy(first, raw_name(1));
    SetLastError(1234);
    CHECK(!reads_env(mouse_name) && !strcmp(first, name), "the name of the same mouse again: %s", name);
    CHECK(!reads_env(keyboard_name), "the name of the same keyboard again: %s", name);
    CHECK(GetLastError() == 1234, "the last error changed");
    UINT n = 0;
    CHECK(GetRawInputDeviceInfoW((HANDLE)1, RIDI_DEVICENAME, NULL, &n) == 0 && n == strlen(first) + 1, "%u characters", n);
    n = 5;
    CHECK(GetRawInputDeviceInfoA((HANDLE)1, RIDI_DEVICENAME, name, &n) == (UINT)-1 && n == strlen(first) + 1, "%u characters", n);

    unplug(0);
    plug(1, 0x2222, 0x0003, mouse, sizeof mouse);
    CHECK(named(1, "VID_2222&PID_0003"), "another mouse came: %s", name);
    SetEnvironmentVariableA("PROTON_DISABLE_HIDRAW", "2222:0003");   /* the program's own change counts at once */
    CHECK(!strstr(raw_name(1), "VID_2222"), "a hidden mouse: %s", name);
    SetEnvironmentVariableA("PROTON_DISABLE_HIDRAW", NULL);
    CHECK(strstr(raw_name(1), "VID_2222&PID_0003"), "shown again: %s", name);

    test_button_caps();
}

/* ---- requests queued after the last CloseHandle: another thread is in the call, held before it queues */
static struct late { HANDLE h; DWORD code; void *in; DWORD in_len; BOOL wait_event; OVERLAPPED *ov; volatile DWORD tid; BOOL r; DWORD err; } late;
static DWORD WINAPI late_thread(void *p)
{
    static DWORD buf[64], got;
    (void)p;
    late.tid = GetCurrentThreadId();
    if (late.in) late.r = DeviceIoControl(late.h, late.code, late.in, late.in_len, buf, 64, &got, late.ov);
    else if (late.wait_event) late.r = WaitCommEvent(late.h, buf, late.ov);
    else late.r = ReadFile(late.h, buf, 5, &got, late.ov);
    late.err = GetLastError();
    return 0;
}
static void test_late(const char *what, HANDLE h, DWORD code, void *in, DWORD in_len, BOOL wait_event, BOOL overlapped)
{
    OVERLAPPED ov = { 0 };
    CHECK(h != INVALID_HANDLE_VALUE, "%s: no device", what);
    if (h == INVALID_HANDLE_VALUE) return;
    ov.hEvent = CreateEventA(NULL, TRUE, TRUE, NULL);
    late = (struct late){ h, code, in, in_len, wait_event, overlapped ? &ov : NULL, 0, 2, 0 };
    HANDLE t = CreateThread(NULL, 0, late_thread, NULL, 0, NULL);
    while (!late.tid) SwitchToThread();
    char p[MAX_PATH], st[512], *s; DWORD n;
    snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%lu\\status", late.tid);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    BOOL held = FALSE;
    for (int i = 0; i < 1000 && !held; i++) {   /* until it sleeps in the call */
        SwitchToThread();
        SetFilePointer(f, 0, NULL, FILE_BEGIN);
        if (ReadFile(f, st, sizeof st - 1, &n, NULL)) { st[n] = 0; held = (s = strstr(st, "State:\t")) && s[7] == 'S'; }
    }
    CHECK(held && late.r == 2, "%s: the call is not held: is TITANIA_TEST_IO_PAUSE set?", what);
    CloseHandle(h);
    DWORD r = WaitForSingleObject(t, 1000);
    CHECK(r == WAIT_OBJECT_0, "%s: a call that was queued after CloseHandle waits for ever", what);
    if (r == WAIT_OBJECT_0) { SetLastError(late.err); CHECK(!late.r && late.err == ERROR_OPERATION_ABORTED, "%s: %d", what, late.r); }
    CloseHandle(t);
    CloseHandle(f);
    if (r == WAIT_OBJECT_0) CloseHandle(ov.hEvent);
}
static HANDLE open_interface(const GUID *g, USHORT vid, DWORD flags)
{
    HDEVINFO set = SetupDiGetClassDevsA(g, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    HANDLE h = INVALID_HANDLE_VALUE;
    for (DWORD i = 0; h == INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(set, NULL, g, i, &ifd); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_A d; char b[1024]; } u;
        HIDD_ATTRIBUTES a = { sizeof a };
        u.d.cbSize = sizeof u.d;
        if (!SetupDiGetDeviceInterfaceDetailA(set, &ifd, &u.d, sizeof u, NULL, NULL)) continue;
        h = CreateFileA(u.d.DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, flags, NULL);
        if (h != INVALID_HANDLE_VALUE && vid && !(HidD_GetAttributes(h, &a) && a.VendorID == vid)) { CloseHandle(h); h = INVALID_HANDLE_VALUE; }
    }
    SetupDiDestroyDeviceInfoList(set);
    return h;
}

/* ---- pads */
static void step(const char *dir, const char *file) { put(dir, file, "", 0); }
static BOOL pads_become(int n)   /* polled, as a game does */
{
    for (int i = 0; i < 250; i++) { joy_pos(); if (pads_seen() == n) return TRUE; Sleep(20); }
    return FALSE;
}
static const char vdf_xbox[] = "\"controllers\"\n{\n  \"0\" { \"VID\" \"0x045e\" \"PID\" \"0x028e\" }\n}\n";
static const char vdf_none[] = "\"controllers\"\n{\n}\n";
static void test_pads_late(const char *dir)
{
    static const GUID xusb = { 0xEC87F1E3, 0xC13B, 0x4100, { 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB } };
    static BYTE in[4] = { 0x03, 0x01, 0, 1 };
    step(dir, "/ready");
    CHECK(pads_become(3), "3 controllers came, listed %d", pads_seen());
    test_late("a controller, overlapped", open_interface(&xusb, 0, FILE_FLAG_OVERLAPPED), 0x8000E388 /* WAIT_SYSTEM_EVENT */, in, 4, FALSE, TRUE);
    test_late("a controller, a guide button", open_interface(&xusb, 0, FILE_FLAG_OVERLAPPED), 0x8000A014 /* WAIT_GUIDE_BUTTON */, in, 4, FALSE, TRUE);
    test_late("a controller, synchronous", open_interface(&xusb, 0, 0), 0x8000E388, in, 4, FALSE, FALSE);
}
static void test_pads(const char *dir)
{
    XINPUT_STATE xs;
    char file[MAX_PATH];
    DWORD (WINAPI *get)(DWORD, XINPUT_STATE *) = (void *)GetProcAddress(LoadLibraryA("xinput1_4.dll"), "XInputGetState");
    CHECK(get(0, &xs) == ERROR_DEVICE_NOT_CONNECTED && pads_seen() == 0, "%d controllers before they are plugged in", pads_seen());
    step(dir, "/ready");
    CHECK(pads_become(3), "3 controllers came, listed %d", pads_seen());
    CHECK(joy_result == JOYERR_NOERROR, "joyGetPosEx %u", joy_result);
    CHECK(get(0, &xs) == 0, "XInputGetState");

    /* what Steam hides: at once when the program changes its environment or Steam its file, and no work in between */
    own_env();
    joy_pos();
    CHECK(!reads_env(joy_pos) && joy_result == JOYERR_NOERROR, "joyGetPosEx with a controller reads the environment (%u)", joy_result);
    CHECK(!reads_env(raw_list), "GetRawInputDeviceList with controllers reads the environment");
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x045e/0x028e,0x0079/0x0006");
    CHECK(pads_seen() == 1, "2 of 3 hidden, listed %d", pads_seen());
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", "0x0079/0x0006");
    CHECK(pads_seen() == 1, "all but one hidden, listed %d", pads_seen());
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", NULL);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL);
    CHECK(pads_seen() == 3, "none hidden, listed %d", pads_seen());
    snprintf(file, sizeof file, "%s/vg.vdf", dir);
    put(dir, "/vg.vdf", vdf_none, sizeof vdf_none - 1);
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", file);
    CHECK(pads_seen() == 3, "Steam's file without a controller, listed %d", pads_seen());
    put(dir, "/vg.vdf", vdf_xbox, sizeof vdf_xbox - 1);
    CHECK(pads_seen() == 2, "Steam's file names one, listed %d", pads_seen());
    own_env();
    CHECK(pads_seen() == 2, "the same variables in a new block, listed %d", pads_seen());
    Sleep(50);   /* (a change that is just over may be looked at twice) */
    raw_devices();
    CHECK(!reads_env(raw_list), "GetRawInputDeviceList with Steam's file reads the environment");
    put(dir, "/vg.vdf", vdf_none, sizeof vdf_none - 1);
    CHECK(pads_seen() == 3, "Steam's file is empty again, listed %d", pads_seen());
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", NULL);
    CHECK(get(0, &xs) == 0 && get(3, &xs) == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState");

    int n = thread_wakes_most(1000);
    CHECK(n >= 0 && n <= 2, "a thread woke up %d times in a second, with controllers that do nothing", n);

    step(dir, "/go1"); step(dir, "/go2"); step(dir, "/go3");   /* event7 is unplugged */
    CHECK(pads_become(2), "a controller went, listed %d", pads_seen());
    CHECK(get(0, &xs) == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState of the controller that went");
}

/* ---- a serial port and a HID device */
static HANDLE open_com(DWORD flags)
{
    HANDLE h = CreateFileA("\\\\.\\COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, flags, NULL);
    COMMTIMEOUTS t = { 0 };   /* a read ends with its last byte */
    CHECK(h != INVALID_HANDLE_VALUE && SetCommTimeouts(h, &t) && SetCommMask(h, EV_BREAK), "COM7");
    return h;
}
static ULONGLONG cpu_ms(void)
{
    ULARGE_INTEGER c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), (FILETIME *)&c, (FILETIME *)&e, (FILETIME *)&k, (FILETIME *)&u);
    return (k.QuadPart + u.QuadPart) / 10000;
}
static void test_ports_late(void)
{
    GUID g;
    HidD_GetHidGuid(&g);
    test_late("a HID device, overlapped", open_interface(&g, 0x054c, FILE_FLAG_OVERLAPPED), 0, NULL, 0, FALSE, TRUE);
    test_late("a HID device, synchronous", open_interface(&g, 0x054c, 0), 0, NULL, 0, FALSE, FALSE);
    test_late("a serial port, overlapped", open_com(FILE_FLAG_OVERLAPPED), 0, NULL, 0, FALSE, TRUE);
    test_late("a serial port, synchronous", open_com(0), 0, NULL, 0, FALSE, FALSE);
    test_late("WaitCommEvent, overlapped", open_com(FILE_FLAG_OVERLAPPED), 0, NULL, 0, TRUE, TRUE);
    test_late("WaitCommEvent, synchronous", open_com(0), 0, NULL, 0, TRUE, FALSE);
}
static void test_ports(void)   /* the device goes while the port is open */
{
    HANDLE h = open_com(FILE_FLAG_OVERLAPPED);
    OVERLAPPED ov = { 0 }; char b[8]; DWORD n = 0;
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    int idle = thread_wakes_most(300);
    CHECK(idle >= 0 && idle <= 2, "a thread woke up %d times in 0.3 seconds, with an open port", idle);
    BOOL r = WriteFile(h, "\0HANG UP\0", 9, &n, &ov);   /* serial_loop.py closes its side */
    CHECK((r || GetLastError() == ERROR_IO_PENDING) && GetOverlappedResult(h, &ov, &n, TRUE) && n == 9, "WriteFile %lu", n);
    DCB d = { sizeof d };
    for (int i = 0; i < 200 && GetCommState(h, &d); i++) Sleep(10);
    CHECK(!GetCommState(h, &d), "the device is still there");
    ULONGLONG cpu = cpu_ms();
    idle = thread_wakes_most(500);
    cpu = cpu_ms() - cpu;
    CHECK(idle >= 0 && idle <= 2, "a thread woke up %d times in half a second, with a device that is gone", idle);
    CHECK(cpu < 200, "%llu ms of processor time in half a second, with a device that is gone", cpu);
    COMMTIMEOUTS t = { 0, 0, 50, 0, 0 };   /* the port still works as before: a read ends with its time */
    CHECK(SetCommTimeouts(h, &t), "SetCommTimeouts");
    r = ReadFile(h, b, 4, &n, &ov);
    CHECK(!r && GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "ReadFile %d", r);
    CHECK(GetOverlappedResult(h, &ov, &n, FALSE) && n == 0, "%lu bytes", n);
    CHECK(CloseHandle(h), "CloseHandle");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *what = argc > 1 ? argv[1] : "";
    BOOL is_late = !strcmp(argv[argc - 1], "late");
    if (!strcmp(what, "devices") && argc > 2) { root = argv[2]; test_devices(); }
    else if (!strcmp(what, "pads") && argc > 2) (is_late ? test_pads_late : test_pads)(argv[2]);
    else if (!strcmp(what, "ports")) (is_late ? test_ports_late : test_ports)();
    else { printf("usage: see the source\n"); return 2; }
    if (fails) { printf("%d failures\n", fails); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }   /* (a thread may still wait) */
    printf("TEST_CONTROLLERS_1440 OK\n");
    return 0;
}
