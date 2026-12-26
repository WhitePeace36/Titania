/* Regression test for Hades Bug #2 (SIB-HADES-HID-1..4) + H16J-13:
 *  - Unreadable hidraw (chmod 000) + readable evdev gamepad (including 0000:0000 evdev VID/PID):
 *      SetupDi & RIDI_DEVICENAME expose unified evdev-backed HID path with preserved sysfs VID/PID/ver/strings,
 *      CreateFile(GENERIC_READ|GENERIC_WRITE) succeeds, HidD_GetPreparsedData == IOCTL_HID_GET_COLLECTION_DESCRIPTOR
 *      == RIDI_PREPARSEDDATA, HidD_GetAttributes == RIDI_DEVICEINFO, WM_INPUT + ReadFile parse cleanly.
 *  - Unreadable multi-collection Sony DualSense (054c:0ce6): evdev K_HID emitted, no K_XUSB, Col02 kept.
 *  - Readable Sony hidraw stays native (10-byte native report descriptor, native hidraw connection).
 *  - Readable vendor-only hidraw (game_coll < 0) + readable evdev pad routes gamepad cleanly to evdev while keeping vendor HID.
 *  - H16J-13: inaccessible SP_DEVINFO_DATA / SP_DEVICE_INTERFACE_DATA returns ERROR_INVALID_USER_BUFFER without faulting.
 *
 * usage: test_hades_hid_1440.exe DIR  (tests/fake_dinput.py DIR, TITANIA_INPUT_DIR=DIR/input, TITANIA_HID_ROOT=DIR/hid) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <setupapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

#ifndef IOCTL_HID_GET_COLLECTION_DESCRIPTOR
#define IOCTL_HID_GET_COLLECTION_DESCRIPTOR 0x000b0193u
#endif

static const GUID hid_guid  = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static const GUID xusb_guid = { 0xEC87F1E3, 0xC13B, 0x4100, { 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB } };

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (err=%lu)\n", GetLastError()); } } while (0)

static const char *dir;
static const char *host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void cmd(const char *fmt, ...)
{
    char line[384];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    HANDLE f = CreateFileA(host("/cmd"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "%s", line);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
    CHECK(GetFileAttributesA(host("/cmd")) == INVALID_FILE_ATTRIBUTES, "cmd timeout: %s", line);
}
static int conns(int n)
{
    char b[16] = "";
    DWORD got = 0;
    cmd("conns %d", n);
    HANDLE f = CreateFileA(host("/got"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, b, sizeof b - 1, &got, NULL); CloseHandle(f); }
    return atoi(b);
}

static struct got { UINT n; union { RAWINPUT ri; BYTE b[256]; }; } got[32];
static int n_got;
static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        struct got *g = &got[n_got % 32];
        g->n = sizeof g->b;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, g->b, &g->n, sizeof(RAWINPUTHEADER)) != (UINT)-1)
            n_got++;
    }
    return DefWindowProcA(h, m, wp, lp);
}
static void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
static void reset_raw(void) { pump(); n_got = 0; memset(got, 0, sizeof got); }
static BOOL wait_inputs(int want)
{
    for (int t = 0; t < 400; t++) {
        pump();
        if (n_got >= want) return TRUE;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
    }
    return FALSE;
}

static HANDLE known[16];
static int n_known;
static HANDLE wait_new_pad(void)
{
    for (int t = 0; t < 400; t++) {
        RAWINPUTDEVICELIST l[32]; UINT n = 32;
        n = GetRawInputDeviceList(l, &n, sizeof *l);
        for (UINT i = 0; i < n && n != (UINT)-1; i++) {
            int k = 0;
            while (k < n_known && known[k] != l[i].hDevice) k++;
            if (l[i].dwType == RIM_TYPEHID && k == n_known) return known[n_known++] = l[i].hDevice;
        }
        Sleep(5);
    }
    return NULL;
}
static void wait_no_pads(void)
{
    for (int t = 0; t < 400; t++) {
        RAWINPUTDEVICELIST l[32]; UINT n = 32;
        n = GetRawInputDeviceList(l, &n, sizeof *l);
        int hid = 0;
        for (UINT i = 0; i < n && n != (UINT)-1; i++) if (l[i].dwType == RIM_TYPEHID) hid++;
        if (!hid) return;
        Sleep(5);
    }
}

static int count_iface_matches(const GUID *g, const char *substr, const char *exact_ci)
{
    int cnt = 0;
    HDEVINFO s = SetupDiGetClassDevsA(g, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (s == INVALID_HANDLE_VALUE) return -1;
    SP_DEVICE_INTERFACE_DATA d = { sizeof d };
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(s, NULL, g, i, &d); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_A d; char b[600]; } u;
        u.d.cbSize = sizeof u.d;
        if (!SetupDiGetDeviceInterfaceDetailA(s, &d, &u.d, sizeof u, NULL, NULL)) continue;
        if (exact_ci) {
            if (!_stricmp(u.d.DevicePath, exact_ci)) cnt++;
        } else if (substr) {
            char up[600];
            snprintf(up, sizeof up, "%s", u.d.DevicePath);
            _strupr(up);
            if (strstr(up, substr)) cnt++;
        }
    }
    SetupDiDestroyDeviceInfoList(s);
    return cnt;
}

static _Alignas(16) BYTE raw_pp_buf[16384];
static _Alignas(16) BYTE ioctl_pp_buf[16384];

static BOOL get_raw_pp(HANDLE dev, UINT *out_len)
{
    UINT n = 0;
    if (GetRawInputDeviceInfoW(dev, RIDI_PREPARSEDDATA, NULL, &n) != 0 || !n || n > sizeof raw_pp_buf) return FALSE;
    UINT sz = sizeof raw_pp_buf;
    if (GetRawInputDeviceInfoW(dev, RIDI_PREPARSEDDATA, raw_pp_buf, &sz) != n) return FALSE;
    *out_len = n;
    return TRUE;
}

static ULONG parse_buttons(PHIDP_PREPARSED_DATA pp, const BYTE *rep, ULONG len)
{
    USAGE u[32]; ULONG n = 32, mask = 0;
    if (HidP_GetUsages(HidP_Input, 9, 0, u, &n, pp, (PCHAR)rep, len) != HIDP_STATUS_SUCCESS) return 0xbad00000u;
    for (ULONG i = 0; i < n; i++) mask |= 1u << (u[i] - 1);
    return mask;
}
static LONG parse_axis(PHIDP_PREPARSED_DATA pp, const BYTE *rep, ULONG len, USAGE u)
{
    ULONG v = 0;
    return HidP_GetUsageValue(HidP_Input, 1, 0, u, &v, pp, (PCHAR)rep, len) == HIDP_STATUS_SUCCESS ? (LONG)v : -1;
}
static BOOL read_ov(HANDLE h, OVERLAPPED *ov, BYTE *buf, DWORD want)
{
    ResetEvent(ov->hEvent);
    DWORD nr = 0;
    BOOL ok = ReadFile(h, buf, want, &nr, ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov->hEvent, 2000) != WAIT_OBJECT_0) return FALSE;
        ok = GetOverlappedResult(h, ov, &nr, FALSE);
    }
    return ok && nr == want;
}

static void check_h16j13(void)
{
    HDEVINFO s = SetupDiGetClassDevsA(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(s != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsA for H16J-13");
    if (s == INVALID_HANDLE_VALUE) return;
    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (bad) {
        char id[256] = "";
        SetLastError(0);
        CHECK(!SetupDiGetDeviceInstanceIdA(s, (PSP_DEVINFO_DATA)bad, id, sizeof id, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "bad SP_DEVINFO_DATA err=%lu", GetLastError());
        DWORD req = 0;
        SetLastError(0);
        CHECK(!SetupDiGetDeviceInterfaceDetailA(s, (PSP_DEVICE_INTERFACE_DATA)bad, NULL, 0, &req, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "bad SP_DEVICE_INTERFACE_DATA err=%lu", GetLastError());
        VirtualFree(bad, 0, MEM_RELEASE);
    }
    /* DevSet::lock must remain usable after failed probes */
    SP_DEVINFO_DATA di = { sizeof di };
    CHECK(SetupDiEnumDeviceInfo(s, 0, &di), "SetupDiEnumDeviceInfo after bad probe");
    SetupDiDestroyDeviceInfoList(s);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: %s DIR\n", argv[0]); return 2; }
    dir = argv[1];

    WNDCLASSA wc = { 0, wproc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "hades_hid" };
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowExA(0, "hades_hid", "h", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    ShowWindow(hwnd, SW_SHOW);
    SetActiveWindow(hwnd);
    RAWINPUTDEVICE rid = { 1, 5, RIDEV_INPUTSINK, hwnd };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "RegisterRawInputDevices");

    /* Plug unreadable Xbox + unreadable DualSense upfront so both 500ms udev grace timers run concurrently! */
    cmd("hidpad 1 xbox 0");
    cmd("plug event1 xbox0 @1");
    HANDLE xbox = wait_new_pad();
    CHECK(xbox != NULL, "xbox pad arrived");

    cmd("hidpad 2 sony 0");
    cmd("plug event2 sony @2");
    HANDLE sony = wait_new_pad();
    CHECK(sony != NULL, "sony pad arrived");

    /* ---- Case 1: Hades Bug #2 (unreadable Xbox hidraw 045e:0b13 + 0000:0000 evdev) ---- */
    if (xbox) {
        char dname[512] = "";
        UINT dsz = sizeof dname;
        CHECK(GetRawInputDeviceInfoA(xbox, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "xbox RIDI_DEVICENAME");
        CHECK(strstr(dname, "VID_045E&PID_0B13&IG_00") != NULL, "xbox devname=%s (want VID_045E&PID_0B13&IG_00)", dname);
        CHECK(count_iface_matches(&hid_guid, NULL, dname) == 1, "SetupDi missing exact xbox path: %s", dname);
        CHECK(count_iface_matches(&hid_guid, "VID_045E&PID_0B13", NULL) == 1, "duplicate unreadable xbox hidraw in SetupDi");

        HANDLE h = CreateFileA(dname, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(R|W) failed on unreadable-hidraw xbox %s", dname);
        if (h != INVALID_HANDLE_VALUE) {
            PHIDP_PREPARSED_DATA hpp = NULL;
            HIDP_CAPS hcaps = { 0 };
            UINT raw_pp_len = 0;
            CHECK(HidD_GetPreparsedData(h, &hpp) && HidP_GetCaps(hpp, &hcaps) == HIDP_STATUS_SUCCESS, "xbox HidD_GetPreparsedData");
            CHECK(get_raw_pp(xbox, &raw_pp_len), "xbox RIDI_PREPARSEDDATA");
            DWORD io_ret = 0;
            CHECK(DeviceIoControl(h, IOCTL_HID_GET_COLLECTION_DESCRIPTOR, NULL, 0, ioctl_pp_buf, sizeof ioctl_pp_buf, &io_ret, NULL),
                  "xbox IOCTL_HID_GET_COLLECTION_DESCRIPTOR");
            CHECK(hpp && io_ret == raw_pp_len && !memcmp(hpp, raw_pp_buf, raw_pp_len) && !memcmp(ioctl_pp_buf, raw_pp_buf, raw_pp_len),
                  "xbox preparsed mismatch: io=%lu raw=%u", io_ret, raw_pp_len);
            CHECK(hcaps.InputReportByteLength == 14 && hcaps.UsagePage == 1 && hcaps.Usage == 5,
                  "xbox caps len=%u up=%u u=%u", hcaps.InputReportByteLength, hcaps.UsagePage, hcaps.Usage);

            HIDD_ATTRIBUTES at = { sizeof at };
            RID_DEVICE_INFO ri = { sizeof ri };
            UINT rsz = sizeof ri;
            CHECK(HidD_GetAttributes(h, &at) && GetRawInputDeviceInfoW(xbox, RIDI_DEVICEINFO, &ri, &rsz) == sizeof ri, "xbox attrs/info");
            CHECK(at.VendorID == 0x045e && at.ProductID == 0x0b13 && at.VersionNumber == 0x0102 &&
                  ri.hid.dwVendorId == at.VendorID && ri.hid.dwProductId == at.ProductID && ri.hid.dwVersionNumber == at.VersionNumber,
                  "xbox attr %04x:%04x v%x vs ri %04lx:%04lx v%lx",
                  at.VendorID, at.ProductID, at.VersionNumber, ri.hid.dwVendorId, ri.hid.dwProductId, ri.hid.dwVersionNumber);

            WCHAR mfg[64] = { 0 }, prod[64] = { 0 };
            CHECK(HidD_GetManufacturerString(h, mfg, sizeof mfg) && !wcscmp(mfg, L"Test"), "xbox mfg");
            CHECK(HidD_GetProductString(h, prod, sizeof prod) && !wcscmp(prod, L"Pad"), "xbox prod");

            /* Both WM_INPUT and ReadFile produce reports parsed identically by HidD_GetPreparsedData */
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BYTE rbuf[64] = { 0 };
            DWORD nr = 0;
            reset_raw();
            BOOL ok = ReadFile(h, rbuf, hcaps.InputReportByteLength, &nr, &ov);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "xbox ReadFile pending");
            cmd("event event1 1 304 1");
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &nr, FALSE) && nr == hcaps.InputReportByteLength,
                  "xbox ReadFile btn1");
            CHECK(parse_buttons(hpp, rbuf, nr) == 1, "xbox ReadFile btn=%#lx", parse_buttons(hpp, rbuf, nr));
            CHECK(wait_inputs(1) && got[0].ri.header.hDevice == xbox &&
                  parse_buttons(hpp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) == 1,
                  "xbox WM_INPUT btn=%#lx", n_got ? parse_buttons(hpp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) : 0);

            /* Verify HidP_GetData (used by Hades's SDL2!) on both ReadFile & WM_INPUT */
            cmd("event event1 3 0 50000");
            CHECK(read_ov(h, &ov, rbuf, hcaps.InputReportByteLength), "xbox ReadFile X=50000");
            CHECK(parse_axis(hpp, rbuf, hcaps.InputReportByteLength, 0x30) == 50000, "xbox ReadFile X=%ld", parse_axis(hpp, rbuf, hcaps.InputReportByteLength, 0x30));
            HIDP_DATA hdata[32]; ULONG ndata = 32;
            CHECK(HidP_GetData(HidP_Input, hdata, &ndata, hpp, (PCHAR)rbuf, hcaps.InputReportByteLength) == HIDP_STATUS_SUCCESS && ndata > 0,
                  "xbox HidP_GetData ndata=%lu", ndata);
            CHECK(wait_inputs(2) && parse_axis(hpp, got[1].ri.data.hid.bRawData, got[1].ri.data.hid.dwSizeHid, 0x30) == 50000,
                  "xbox WM_INPUT X=%ld", n_got >= 2 ? parse_axis(hpp, got[1].ri.data.hid.bRawData, got[1].ri.data.hid.dwSizeHid, 0x30) : -1);

            /* R1 finding #2: RIDEV_REMOVE -> evdev event while unregistered -> re-register -> state resyncs cleanly */
            RAWINPUTDEVICE rm = { 1, 5, RIDEV_REMOVE, NULL };
            CHECK(RegisterRawInputDevices(&rm, 1, sizeof rm), "RIDEV_REMOVE");
            Sleep(30);
            reset_raw();
            cmd("event event1 1 305 1");   /* BTN_EAST = button 2 while unregistered */
            UINT tmp_pp = 0;
            CHECK(get_raw_pp(xbox, &tmp_pp) && tmp_pp == raw_pp_len, "RIDI_PREPARSEDDATA while unregistered");
            CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "re-register RIDEV_INPUTSINK");
            Sleep(30);
            reset_raw();
            cmd("event event1 1 304 0");   /* release BTN_SOUTH -> report must carry button 2 from while unregistered */
            CHECK(wait_inputs(1) && got[0].ri.header.hDevice == xbox &&
                  parse_buttons(hpp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) == 2,
                  "xbox post-reregister WM_INPUT btn=%#lx (want 2)",
                  n_got ? parse_buttons(hpp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) : 0);

            CloseHandle(ov.hEvent);
            if (hpp) HidD_FreePreparsedData(hpp);
            CloseHandle(h);
        }
    }

    /* ---- Case 2: Unreadable multi-collection Sony DualSense (054c:0ce6) ---- */
    if (sony) {
        char dname[512] = "";
        UINT dsz = sizeof dname;
        CHECK(GetRawInputDeviceInfoA(sony, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "sony RIDI_DEVICENAME");
        CHECK(strstr(dname, "VID_054C&PID_0CE6&IG_00") != NULL, "sony devname=%s", dname);
        CHECK(count_iface_matches(&hid_guid, NULL, dname) == 1, "SetupDi missing evdev sony K_HID: %s", dname);
        CHECK(count_iface_matches(&hid_guid, "VID_054C&PID_0CE6&COL02", NULL) == 1, "sony non-game Col02 missing");
        CHECK(count_iface_matches(&xusb_guid, "VID_054C&PID_0CE6", NULL) == 0, "sony must not get K_XUSB");

        HANDLE h = CreateFileA(dname, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(R) failed on unreadable-hidraw sony %s", dname);
        if (h != INVALID_HANDLE_VALUE) {
            PHIDP_PREPARSED_DATA hpp = NULL;
            HIDP_CAPS hcaps = { 0 };
            UINT raw_pp_len = 0;
            CHECK(HidD_GetPreparsedData(h, &hpp) && HidP_GetCaps(hpp, &hcaps) == HIDP_STATUS_SUCCESS, "sony HidD_GetPreparsedData");
            CHECK(get_raw_pp(sony, &raw_pp_len), "sony RIDI_PREPARSEDDATA");
            CHECK(hpp && !memcmp(hpp, raw_pp_buf, raw_pp_len) && hcaps.InputReportByteLength == 16,
                  "sony preparsed mismatch len=%u", hcaps.InputReportByteLength);
            HIDD_ATTRIBUTES at = { sizeof at };
            CHECK(HidD_GetAttributes(h, &at) && at.VendorID == 0x054c && at.ProductID == 0x0ce6 && at.VersionNumber == 0x0102,
                  "sony attr %04x:%04x v%x", at.VendorID, at.ProductID, at.VersionNumber);
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BYTE rbuf[64] = { 0 };
            DWORD nr = 0;
            reset_raw();
            ReadFile(h, rbuf, hcaps.InputReportByteLength, &nr, &ov);
            cmd("event event2 1 304 1");
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &nr, FALSE) &&
                  parse_buttons(hpp, rbuf, nr) == 1, "sony ReadFile btn1");
            CHECK(wait_inputs(1) && got[0].ri.header.hDevice == sony &&
                  parse_buttons(hpp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) == 1, "sony WM_INPUT btn1");
            CloseHandle(ov.hEvent);
            if (hpp) HidD_FreePreparsedData(hpp);
            CloseHandle(h);
        }
    }

    check_h16j13();

    cmd("unplug event1"); cmd("unhid 1");
    cmd("unplug event2"); cmd("unhid 2");
    wait_no_pads();

    /* ---- Case 3: Readable Sony hidraw stays 100% native ---- */
    cmd("hidpad 3 sony 600");
    cmd("plug event3 sony @3");
    HANDLE nat = wait_new_pad();
    CHECK(nat != NULL, "native sony pad arrived");
    if (nat) {
        char dname[512] = "";
        UINT dsz = sizeof dname;
        CHECK(GetRawInputDeviceInfoA(nat, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "native RIDI_DEVICENAME");
        CHECK(strstr(dname, "VID_054C&PID_0CE6&IG_00&COL01") != NULL, "native devname=%s", dname);
        HANDLE h = CreateFileA(dname, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "native CreateFile(R) failed");
        if (h != INVALID_HANDLE_VALUE) {
            PHIDP_PREPARSED_DATA hpp = NULL;
            HIDP_CAPS hcaps = { 0 };
            UINT raw_pp_len = 0;
            CHECK(HidD_GetPreparsedData(h, &hpp) && HidP_GetCaps(hpp, &hcaps) == HIDP_STATUS_SUCCESS, "native pp");
            CHECK(get_raw_pp(nat, &raw_pp_len) && hpp && !memcmp(hpp, raw_pp_buf, raw_pp_len) && hcaps.InputReportByteLength == 10,
                  "native len=%u (want 10)", hcaps.InputReportByteLength);
            CHECK(conns(3) >= 1, "native hidraw not opened: conns=%d", conns(3));
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BYTE rbuf[32] = { 0 };
            DWORD nr = 0;
            ReadFile(h, rbuf, 10, &nr, &ov);
            cmd("report 3 01808080800000280000");
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &nr, FALSE) && nr == 10 &&
                  parse_buttons(hpp, rbuf, nr) == 2, "native hidraw report");
            CloseHandle(ov.hEvent);
            if (hpp) HidD_FreePreparsedData(hpp);
            CloseHandle(h);
        }
    }
    cmd("unplug event3"); cmd("unhid 3");
    wait_no_pads();

    /* ---- Case 4: SIB-HADES-HID-4 (readable vendor-only hidraw game_coll < 0 + evdev pad) ---- */
    cmd("hidpad 4 vendor 600");
    cmd("plug event4 xbox0 @4");
    HANDLE vpad = wait_new_pad();
    CHECK(vpad != NULL, "vendor-paired pad arrived");
    if (vpad) {
        char dname[512] = "";
        UINT dsz = sizeof dname;
        CHECK(GetRawInputDeviceInfoA(vpad, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "vendor pad RIDI_DEVICENAME");
        CHECK(strstr(dname, "VID_1209&PID_0004&IG_00") != NULL, "vendor pad devname=%s", dname);
        CHECK(count_iface_matches(&hid_guid, NULL, dname) == 1, "SetupDi missing evdev vendor-paired K_HID: %s", dname);
        CHECK(count_iface_matches(&hid_guid, "VID_1209&PID_0004", NULL) == 2, "expected vendor + evdev game K_HID (got %d)",
              count_iface_matches(&hid_guid, "VID_1209&PID_0004", NULL));
        HANDLE h = CreateFileA(dname, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(R) failed on vendor-paired pad %s", dname);
        if (h != INVALID_HANDLE_VALUE) {
            PHIDP_PREPARSED_DATA hpp = NULL;
            HIDP_CAPS hcaps = { 0 };
            UINT raw_pp_len = 0;
            CHECK(HidD_GetPreparsedData(h, &hpp) && HidP_GetCaps(hpp, &hcaps) == HIDP_STATUS_SUCCESS, "vendor pad pp");
            CHECK(get_raw_pp(vpad, &raw_pp_len) && hpp && !memcmp(hpp, raw_pp_buf, raw_pp_len) && hcaps.InputReportByteLength == 14,
                  "vendor pad len=%u (want 14)", hcaps.InputReportByteLength);
            HIDD_ATTRIBUTES vat = { sizeof vat };
            RID_DEVICE_INFO vri = { sizeof vri };
            UINT vrsz = sizeof vri;
            CHECK(HidD_GetAttributes(h, &vat) && GetRawInputDeviceInfoW(vpad, RIDI_DEVICEINFO, &vri, &vrsz) == sizeof vri, "vendor attrs/info");
            CHECK(vat.VendorID == 0x1209 && vat.ProductID == 0x0004 && vat.VersionNumber == 0x0102 &&
                  vri.hid.dwVendorId == vat.VendorID && vri.hid.dwProductId == vat.ProductID && vri.hid.dwVersionNumber == vat.VersionNumber,
                  "vendor attr %04x:%04x v%x vs ri %04lx:%04lx v%lx",
                  vat.VendorID, vat.ProductID, vat.VersionNumber, vri.hid.dwVendorId, vri.hid.dwProductId, vri.hid.dwVersionNumber);
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            BYTE rbuf[64] = { 0 };
            DWORD nr = 0;
            ReadFile(h, rbuf, hcaps.InputReportByteLength, &nr, &ov);
            cmd("event event4 1 304 1");
            CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &nr, FALSE) &&
                  parse_buttons(hpp, rbuf, nr) == 1, "vendor pad ReadFile btn1");
            CloseHandle(ov.hEvent);
            if (hpp) HidD_FreePreparsedData(hpp);
            CloseHandle(h);
        }
    }
    cmd("unplug event4"); cmd("unhid 4");

    cmd("quit");
    DestroyWindow(hwnd);
    printf(fails ? "%d FAILED\n" : "TEST_HADES_HID_1440 OK\n", fails);
    return fails != 0;
}
