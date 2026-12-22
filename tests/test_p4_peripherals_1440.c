/*
 * Phase 4 regression test: User-Space Peripheral & Device Passthrough with Strict Steam Input Coexistence.
 *
 * Covers (dual-arch x86_64 + i386):
 *  - Steam Input coexistence filter: SDL_GAMECONTROLLER_IGNORE_DEVICES (0xVVVV/0xPPPP, VVVV:PPPP,
 *    0xVVVV, 0xVVVV/0x0000), SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT (overrides ignore list),
 *    SteamVirtualGamepadInfo (VDF file + inline), TITANIA_HIDRAW_ALLOW/BLOCK,
 *    PROTON_ENABLE_HIDRAW/PROTON_DISABLE_HIDRAW, and malformed env resilience.
 *  - SetupAPI GUID_DEVINTERFACE_HID / GUID_DEVINTERFACE_USB_DEVICE / GUID_DEVINTERFACE_COMPORT
 *    enumeration, x64 vs i386 SP_DEVICE_INTERFACE_DETAIL_DATA_W/A cbSize ABI, and bad-pointer probing.
 *  - WinUSB strict opt-in (non-USB handles fail ERROR_INVALID_FUNCTION), synthetic USB descriptor &
 *    pipe parsing, policy queries, Steam filter rejection, and bad-pointer/handle probing.
 *  - HidD_* / HidP_* bad-pointer & bounds probing.
 *  - COM serial port non-existent error codes and DCB/COMMTIMEOUTS/BuildCommDCB/DefaultCommConfig probing.
 *  - Optional --evdev-check <baseline|ignore|except|vdf> verifying XInput + DirectInput + winmm_joy
 *    coexistence against synthetic evdev pads (physical DualSense, Steam Virtual Gamepad, HOTAS).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <mmsystem.h>
#include <dinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static const GUID kGuidHid     = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static const GUID kGuidUsbDev  = { 0xA5DCBF10, 0x6530, 0x11D2, { 0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED } };
static const GUID kGuidComPort = { 0x86E0D1E0, 0x8089, 0x11D0, { 0x9C, 0xE4, 0x08, 0x00, 0x3E, 0x30, 0x1F, 0x73 } };

/* Minimal HID report descriptors: gamepad (Usage Page 1, Usage 5) and keyboard (Usage Page 1, Usage 6) */
static const BYTE kDescGamepad[] = {
    0x05, 0x01, 0x09, 0x05, 0xA1, 0x01,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02,
    0xC0
};
static const BYTE kDescKeyboard[] = {
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01,
    0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02,
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00,
    0xC0
};
/* Vendor-defined HID collection (Usage Page 0xFF00, Usage 0x01: non-gamepad interface on DualSense) */
static const BYTE kDescVendor[] = {
    0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01,
    0x09, 0x02, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02,
    0xC0
};

/* Valid USB device (18B) + configuration (wTotalLength=48B):
 *   iface 0, alt 0: 2 endpoints (0x81 Bulk IN MPS=512, 0x02 Bulk OUT MPS=512)
 *   iface 0, alt 2 (non-contiguous bAlternateSetting=2): 1 endpoint (0x83 Bulk IN MPS=256) */
static const BYTE kUsbDescriptors[] = {
    /* Device Descriptor (18 bytes) */
    18, 1, 0x00, 0x02, 0xFF, 0x00, 0x00, 64, 0x34, 0x12, 0x78, 0x56, 0x00, 0x01, 1, 2, 3, 1,
    /* Configuration Descriptor (9 bytes, wTotalLength = 48) */
    9, 2, 48, 0, 1, 1, 0, 0x80, 50,
    /* Interface Descriptor (9 bytes, iface 0, alt 0, 2 endpoints, vendor class) */
    9, 4, 0, 0, 2, 0xFF, 0x00, 0x00, 0,
    /* Endpoint 0x81 Bulk IN, MPS=512 */
    7, 5, 0x81, 0x02, 0x00, 0x02, 0,
    /* Endpoint 0x02 Bulk OUT, MPS=512 */
    7, 5, 0x02, 0x02, 0x00, 0x02, 0,
    /* Interface Descriptor (9 bytes, iface 0, alt 2, 1 endpoint, vendor class) */
    9, 4, 0, 2, 1, 0xFF, 0x00, 0x00, 0,
    /* Endpoint 0x83 Bulk IN, MPS=256 */
    7, 5, 0x83, 0x02, 0x00, 0x01, 0
};

static BOOL write_file_bytes(const char *path, const void *data, DWORD len)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = (!len || WriteFile(f, data, len, &wr, NULL)) && wr == len;
    CloseHandle(f);
    return ok;
}

static BOOL write_file_str(const char *path, const char *s)
{
    return write_file_bytes(path, s, (DWORD)strlen(s));
}

static void mkdir_p(const char *path)
{
    char buf[MAX_PATH];
    size_t n = strlen(path);
    if (n >= sizeof(buf)) return;
    memcpy(buf, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (buf[i] == '\\' || buf[i] == '/') {
            char c = buf[i];
            if (i == 2 && buf[1] == ':') continue;
            buf[i] = 0;
            CreateDirectoryA(buf, NULL);
            buf[i] = c;
        }
    }
    CreateDirectoryA(buf, NULL);
}

static void clear_steam_env(void)
{
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", NULL);
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", NULL);
    SetEnvironmentVariableA("TITANIA_HIDRAW_ALLOW", NULL);
    SetEnvironmentVariableA("TITANIA_HIDRAW_BLOCK", NULL);
    SetEnvironmentVariableA("PROTON_ENABLE_HIDRAW", NULL);
    SetEnvironmentVariableA("PROTON_DISABLE_HIDRAW", NULL);
}

/* Count HID interfaces matching an optional case-insensitive substring; optionally capture first path */
static int count_ifaces(const GUID *guid, const char *substr, char *first_out, size_t first_sz)
{
    if (first_out && first_sz) first_out[0] = 0;
    HDEVINFO set = SetupDiGetClassDevsA(guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return -1;
    int count = 0;
    for (DWORD i = 0; ; i++) {
        SP_DEVICE_INTERFACE_DATA ifd;
        memset(&ifd, 0, sizeof(ifd));
        ifd.cbSize = sizeof(ifd);
        if (!SetupDiEnumDeviceInterfaces(set, NULL, guid, i, &ifd)) break;
        DWORD need = 0;
        SetupDiGetDeviceInterfaceDetailA(set, &ifd, NULL, 0, &need, NULL);
        if (!need || need > 4096) continue;
        BYTE buf[4096];
        SP_DEVICE_INTERFACE_DETAIL_DATA_A *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)buf;
        det->cbSize = sizeof(*det);
        if (!SetupDiGetDeviceInterfaceDetailA(set, &ifd, det, need, &need, NULL)) continue;
        char low[1024];
        size_t j = 0;
        for (; det->DevicePath[j] && j + 1 < sizeof(low); j++) {
            char c = det->DevicePath[j];
            low[j] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        low[j] = 0;
        if (!substr || strstr(low, substr)) {
            if (count == 0 && first_out && first_sz)
                snprintf(first_out, first_sz, "%s", det->DevicePath);
            count++;
        }
    }
    SetupDiDestroyDeviceInfoList(set);
    return count;
}

static void create_fake_hid_dev(const char *root_win, int idx, WORD bus, WORD vid, WORD pid,
                                const char *name, const BYTE *desc, DWORD desc_len)
{
    char dir[MAX_PATH], path[MAX_PATH], uev[512];
    snprintf(dir, sizeof(dir), "%s\\sys\\class\\hidraw\\hidraw%d\\device", root_win, idx);
    mkdir_p(dir);
    snprintf(path, sizeof(path), "%s\\uevent", dir);
    snprintf(uev, sizeof(uev), "DRIVER=hid-generic\nHID_ID=%04X:%08X:%08X\nHID_NAME=%s\nHID_PHYS=test-%d\nHID_UNIQ=\n",
             bus, vid, pid, name, idx);
    CHECK(write_file_str(path, uev));
    snprintf(path, sizeof(path), "%s\\report_descriptor", dir);
    CHECK(write_file_bytes(path, desc, desc_len));
    snprintf(dir, sizeof(dir), "%s\\dev", root_win);
    mkdir_p(dir);
    snprintf(path, sizeof(path), "%s\\dev\\hidraw%d", root_win, idx);
    CHECK(write_file_bytes(path, "", 0));
}

static void create_fake_usb_dev(const char *root_win, const char *devname, WORD vid, WORD pid,
                                int bus, int devnum, const char *product, const char *serial,
                                const BYTE *descs, DWORD descs_len)
{
    char dir[MAX_PATH], path[MAX_PATH], txt[64];
    snprintf(dir, sizeof(dir), "%s\\sys\\bus\\usb\\devices\\%s", root_win, devname);
    mkdir_p(dir);
    snprintf(path, sizeof(path), "%s\\idVendor", dir);
    snprintf(txt, sizeof(txt), "%04x\n", vid); CHECK(write_file_str(path, txt));
    snprintf(path, sizeof(path), "%s\\idProduct", dir);
    snprintf(txt, sizeof(txt), "%04x\n", pid); CHECK(write_file_str(path, txt));
    snprintf(path, sizeof(path), "%s\\busnum", dir);
    snprintf(txt, sizeof(txt), "%d\n", bus); CHECK(write_file_str(path, txt));
    snprintf(path, sizeof(path), "%s\\devnum", dir);
    snprintf(txt, sizeof(txt), "%d\n", devnum); CHECK(write_file_str(path, txt));
    snprintf(path, sizeof(path), "%s\\bcdDevice", dir);
    CHECK(write_file_str(path, "0100\n"));
    snprintf(path, sizeof(path), "%s\\bDeviceClass", dir);
    CHECK(write_file_str(path, "ff\n"));
    snprintf(path, sizeof(path), "%s\\product", dir);
    CHECK(write_file_str(path, product));
    snprintf(path, sizeof(path), "%s\\manufacturer", dir);
    CHECK(write_file_str(path, "Titania Test\n"));
    snprintf(path, sizeof(path), "%s\\serial", dir);
    CHECK(write_file_str(path, serial));
    if (descs && descs_len) {
        snprintf(path, sizeof(path), "%s\\descriptors", dir);
        CHECK(write_file_bytes(path, descs, descs_len));
    }
}

static void win_to_unix_zpath(const char *win, char *out, size_t out_sz)
{
    if ((win[0] == 'Z' || win[0] == 'z') && win[1] == ':') {
        size_t j = 0;
        for (size_t i = 2; win[i] && j + 1 < out_sz; i++)
            out[j++] = (win[i] == '\\') ? '/' : win[i];
        out[j] = 0;
    } else {
        snprintf(out, out_sz, "%s", win);
    }
}

/* 1. SetupAPI dual-arch ABI & probing */
static void test_setupapi_abi_and_probing(const char *hid_path)
{
#ifdef _WIN64
    CHECK(sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) == 8);
    CHECK(sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_A) == 8);
    CHECK(sizeof(SP_DEVINFO_DATA) == 32);
    CHECK(sizeof(SP_DEVICE_INTERFACE_DATA) == 32);
#else
    CHECK(sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) == 6);
    CHECK(sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_A) == 5);
    CHECK(sizeof(SP_DEVINFO_DATA) == 28);
    CHECK(sizeof(SP_DEVICE_INTERFACE_DATA) == 28);
#endif
    HDEVINFO set = SetupDiGetClassDevsW(&kGuidHid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(set != INVALID_HANDLE_VALUE);
    if (set == INVALID_HANDLE_VALUE) return;

    SP_DEVICE_INTERFACE_DATA ifd;
    memset(&ifd, 0, sizeof(ifd));
    ifd.cbSize = sizeof(ifd);
    /* Bad pointer probing */
    SetLastError(0);
    CHECK(!SetupDiEnumDeviceInterfaces(set, NULL, (const GUID *)(uintptr_t)0x1000, 0, &ifd) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!SetupDiEnumDeviceInterfaces(set, NULL, &kGuidHid, 0, (SP_DEVICE_INTERFACE_DATA *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0);
    CHECK(!SetupDiEnumDeviceInfo(set, 0, (SP_DEVINFO_DATA *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_USER_BUFFER);

    if (SetupDiEnumDeviceInterfaces(set, NULL, &kGuidHid, 0, &ifd)) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *detw = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        SP_DEVICE_INTERFACE_DETAIL_DATA_A *deta = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)buf;
        DWORD req = 0;

        /* Wrong cbSize must fail with ERROR_INVALID_USER_BUFFER */
#ifdef _WIN64
        detw->cbSize = 6;
        CHECK(!SetupDiGetDeviceInterfaceDetailW(set, &ifd, detw, sizeof(buf), &req, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        deta->cbSize = 5;
        CHECK(!SetupDiGetDeviceInterfaceDetailA(set, &ifd, deta, sizeof(buf), &req, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
#else
        detw->cbSize = 8;
        CHECK(!SetupDiGetDeviceInterfaceDetailW(set, &ifd, detw, sizeof(buf), &req, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        deta->cbSize = 8;
        CHECK(!SetupDiGetDeviceInterfaceDetailA(set, &ifd, deta, sizeof(buf), &req, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
#endif
        /* Bad req / dev pointers must fail cleanly without AV */
        CHECK(!SetupDiGetDeviceInterfaceDetailW(set, &ifd, NULL, 0, (DWORD *)(uintptr_t)0x1000, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
        CHECK(!SetupDiGetDeviceInterfaceDetailA(set, &ifd, NULL, 0, &req, (SP_DEVINFO_DATA *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_USER_BUFFER);

        /* Valid cbSize on both W and A */
        detw->cbSize = sizeof(*detw);
        CHECK(SetupDiGetDeviceInterfaceDetailW(set, &ifd, detw, sizeof(buf), &req, NULL));
        CHECK(req == offsetof(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath) + (wcslen(detw->DevicePath) + 1) * sizeof(WCHAR));
        deta->cbSize = sizeof(*deta);
        CHECK(SetupDiGetDeviceInterfaceDetailA(set, &ifd, deta, sizeof(buf), &req, NULL));
        CHECK(req == offsetof(SP_DEVICE_INTERFACE_DETAIL_DATA_A, DevicePath) + strlen(deta->DevicePath) + 1);
    } else {
        CHECK(hid_path == NULL); /* should have found at least one HID interface */
    }
    SetupDiDestroyDeviceInfoList(set);

    /* COMPORT interface class query must succeed cleanly */
    HDEVINFO cset = SetupDiGetClassDevsW(&kGuidComPort, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(cset != INVALID_HANDLE_VALUE);
    if (cset != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(cset);
}

/* 2. HidD_* / HidP_* bad-pointer & bounds probing */
static void test_hid_probing(const char *hid_path)
{
    HANDLE h = CreateFileA(hid_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;

    HIDD_ATTRIBUTES attr;
    memset(&attr, 0, sizeof(attr));
    attr.Size = sizeof(attr);
    CHECK(HidD_GetAttributes(h, &attr));
    CHECK(attr.VendorID == 0x054C && attr.ProductID == 0x0CE6);
    CHECK(!HidD_GetAttributes(h, (PHIDD_ATTRIBUTES)(uintptr_t)0x1000));
    CHECK(!HidD_GetPreparsedData(h, (PHIDP_PREPARSED_DATA *)(uintptr_t)0x1000));

    PHIDP_PREPARSED_DATA pd = NULL;
    CHECK(HidD_GetPreparsedData(h, &pd) && pd != NULL);
    if (pd) {
        HIDP_CAPS caps;
        CHECK(HidP_GetCaps(pd, &caps) == HIDP_STATUS_SUCCESS);
        CHECK(caps.UsagePage == 1 && caps.Usage == 5);
        CHECK(HidP_GetCaps(pd, NULL) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetCaps(pd, (PHIDP_CAPS)(uintptr_t)0x1000) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetCaps((PHIDP_PREPARSED_DATA)(uintptr_t)0x1000, &caps) == HIDP_STATUS_INVALID_PREPARSED_DATA);

        USHORT cnt = 4;
        CHECK(HidP_GetButtonCaps(HidP_Input, (PHIDP_BUTTON_CAPS)(uintptr_t)0x1000, &cnt, pd) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetButtonCaps(HidP_Input, NULL, (PUSHORT)(uintptr_t)0x1000, pd) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetValueCaps(HidP_Input, (PHIDP_VALUE_CAPS)(uintptr_t)0x1000, &cnt, pd) == (NTSTATUS)0xC000000D);

        ULONG uval = 0, ucnt = 4;
        LONG sval = 0;
        char rep[16];
        memset(rep, 0, sizeof(rep));
        CHECK(HidP_GetUsageValue(HidP_Input, 1, 0, 0x30, &uval, pd, (PCHAR)(uintptr_t)0x1000, caps.InputReportByteLength) == HIDP_STATUS_INVALID_REPORT_LENGTH);
        CHECK(HidP_GetUsageValue(HidP_Input, 1, 0, 0x30, (PULONG)(uintptr_t)0x1000, pd, rep, caps.InputReportByteLength) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetScaledUsageValue(HidP_Input, 1, 0, 0x30, (PLONG)(uintptr_t)0x1000, pd, rep, caps.InputReportByteLength) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetScaledUsageValue(HidP_Input, 1, 0, 0x30, &sval, pd, (PCHAR)(uintptr_t)0x1000, caps.InputReportByteLength) == HIDP_STATUS_INVALID_REPORT_LENGTH);
        CHECK(HidP_GetUsages(HidP_Input, 9, 0, (PUSAGE)(uintptr_t)0x1000, &ucnt, pd, rep, caps.InputReportByteLength) == (NTSTATUS)0xC000000D);
        CHECK(HidP_SetUsages(HidP_Input, 9, 0, (PUSAGE)(uintptr_t)0x1000, &ucnt, pd, rep, caps.InputReportByteLength) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetData(HidP_Input, (PHIDP_DATA)(uintptr_t)0x1000, &ucnt, pd, rep, caps.InputReportByteLength) == (NTSTATUS)0xC000000D);
        CHECK(HidP_SetData(HidP_Input, (PHIDP_DATA)(uintptr_t)0x1000, &ucnt, pd, rep, caps.InputReportByteLength) == (NTSTATUS)0xC000000D);
        CHECK(HidP_UsageListDifference((PUSAGE)(uintptr_t)0x1000, NULL, NULL, NULL, 2) == (NTSTATUS)0xC000000D);
        CHECK(HidP_TranslateUsagesToI8042ScanCodes((PUSAGE)(uintptr_t)0x1000, 1, HidP_Keyboard_Make, NULL, NULL, NULL) == (NTSTATUS)0xC000000D);
        CHECK(HidP_InitializeReportForID(HidP_Input, 0, pd, (PCHAR)(uintptr_t)0x1000, caps.InputReportByteLength) == HIDP_STATUS_INVALID_REPORT_LENGTH);

        CHECK(HidD_FreePreparsedData(pd));
        CHECK(!HidD_FreePreparsedData(pd)); /* double-free rejected */
    }
    CloseHandle(h);
}

/* 3. Steam Input coexistence filter on HID + SetupAPI */
static void test_steam_input_hid_filter(const char *tmp_win, const char *hid_unix, const char *ds_path)
{
    /* Baseline: DualSense has 2 HID collections (gamepad + vendor 0xFF00), plus Steam VG & unmanaged keyboard */
    clear_steam_env();
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 2);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 1);

    /* SDL_GAMECONTROLLER_IGNORE_DEVICES: 0xVVVV/0xPPPP hides BOTH gamepad & vendor collections */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x054C/0x0CE6");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 1);
    /* Direct CreateFile on the hidden path must also fail with ERROR_FILE_NOT_FOUND */
    SetLastError(0);
    HANDLE h_hid = CreateFileA(ds_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_hid == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* Child inheriting host-environ SDL_GAMECONTROLLER_IGNORE_DEVICES=0x054C/0x0CE6:
     * clearing via SetEnvironmentVariableA(..., NULL) must NOT resurrect from host getenv(). */
    {
        char exe[MAX_PATH], cmd[MAX_PATH * 2];
        GetModuleFileNameA(NULL, exe, sizeof(exe));
        snprintf(cmd, sizeof(cmd), "\"%s\" --cleared-env-check \"%s\"", exe, hid_unix);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
            DWORD rc = 99;
            CHECK(GetExitCodeProcess(pi.hProcess, &rc) && rc == 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* VID:PID lowercase without 0x */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "054c:0ce6");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);

    /* Vendor-only wildcard 0x054C and PID=0 wildcard 0x054C/0x0000 */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x054C");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x054C/0x0000");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);

    /* SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT overrides IGNORE_DEVICES for matched VID/PID,
     * hides non-matching gamepads, AND still honors IGNORE_DEVICES for vendor-defined HID collections
     * while leaving unmanaged non-gamepad peripherals (keyboard 045E:0B13) untouched */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x28DE/0x11FF,0x054C/0x0CE6");
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", "0x28DE/0x11FF");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 1);

    /* SteamVirtualGamepadInfo VDF file: hides translated physical 054C:0CE6 (both gamepad & vendor
     * collections, with or without EXCEPT set), keeps Steam VG 28DE:11FF & unmanaged 045E:0B13 */
    clear_steam_env();
    char vdf_win[MAX_PATH], vdf_unix[MAX_PATH];
    snprintf(vdf_win, sizeof(vdf_win), "%s\\steam_vg_info.vdf", tmp_win);
    CHECK(write_file_str(vdf_win,
        "\"controller_map\"\n"
        "{\n"
        "    \"0\"\n"
        "    {\n"
        "        \"VID\"    \"0x054c\"\n"
        "        \"PID\"    \"0x0ce6\"\n"
        "        \"name\"   \"DualSense Wireless Controller\"\n"
        "    }\n"
        "}\n"));
    win_to_unix_zpath(vdf_win, vdf_unix, sizeof(vdf_unix));
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf_unix);
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 1);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", "0x28DE/0x11FF");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 1);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", NULL);

    /* Explicit hidraw allowlist overrides Steam Input & PROTON_DISABLE_HIDRAW (e.g. DualSense adaptive triggers opt-in) */
    SetEnvironmentVariableA("PROTON_DISABLE_HIDRAW", "1");
    SetEnvironmentVariableA("TITANIA_HIDRAW_ALLOW", "0x054C/0x0CE6");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 2);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 0);

    /* Explicit hidraw blocklist takes precedence */
    SetEnvironmentVariableA("TITANIA_HIDRAW_BLOCK", "0x054C/0x0CE6");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);

    /* PROTON_DISABLE_HIDRAW=1 with PROTON_ENABLE_HIDRAW=0x054C/0x0CE6 */
    clear_steam_env();
    SetEnvironmentVariableA("PROTON_DISABLE_HIDRAW", "1");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 0);
    SetEnvironmentVariableA("PROTON_ENABLE_HIDRAW", "0x054C/0x0CE6");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 2);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 0);

    /* Malformed env vars must not crash or block valid devices */
    clear_steam_env();
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "garbage,0xZZZZ/0x1111,0x12345/0x0001,0/0,,,:,/");
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", "/nonexistent/does_not_exist_1440.vdf");
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 2);
    CHECK(count_ifaces(&kGuidHid, "vid_28de&pid_11ff", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidHid, "vid_045e&pid_0b13", NULL, 0) == 1);

    clear_steam_env();
}

/* 4. WinUSB strict opt-in + USB interface enumeration + descriptor/pipe/policy probing */
typedef struct {
    DWORD PipeType;
    UCHAR PipeId;
    USHORT MaximumPacketSize;
    UCHAR Interval;
} MY_WINUSB_PIPE_INFO;

#pragma pack(push, 1)
typedef struct {
    UCHAR bLength, bDescriptorType, bInterfaceNumber, bAlternateSetting, bNumEndpoints;
    UCHAR bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol, iInterface;
} MY_USB_IFACE_DESC;
#pragma pack(pop)

typedef struct {
    UCHAR RequestType, Request;
    USHORT Value, Index, Length;
} MY_WINUSB_SETUP_PACKET;

static void test_winusb(const char *tmp_win)
{
    HMODULE mod = LoadLibraryA("winusb.dll");
    CHECK(mod != NULL);
    if (!mod) return;

    BOOL (WINAPI *pInit)(HANDLE, void **) = (void *)GetProcAddress(mod, "WinUsb_Initialize");
    BOOL (WINAPI *pFree)(void *) = (void *)GetProcAddress(mod, "WinUsb_Free");
    BOOL (WINAPI *pGetDesc)(void *, UCHAR, UCHAR, USHORT, UCHAR *, ULONG, ULONG *) = (void *)GetProcAddress(mod, "WinUsb_GetDescriptor");
    BOOL (WINAPI *pQueryIface)(void *, UCHAR, MY_USB_IFACE_DESC *) = (void *)GetProcAddress(mod, "WinUsb_QueryInterfaceSettings");
    BOOL (WINAPI *pSetAlt)(void *, UCHAR) = (void *)GetProcAddress(mod, "WinUsb_SetCurrentAlternateSetting");
    BOOL (WINAPI *pGetAlt)(void *, UCHAR *) = (void *)GetProcAddress(mod, "WinUsb_GetCurrentAlternateSetting");
    BOOL (WINAPI *pQueryPipe)(void *, UCHAR, UCHAR, MY_WINUSB_PIPE_INFO *) = (void *)GetProcAddress(mod, "WinUsb_QueryPipe");
    BOOL (WINAPI *pResetPipe)(void *, UCHAR) = (void *)GetProcAddress(mod, "WinUsb_ResetPipe");
    BOOL (WINAPI *pCtrlXfer)(void *, MY_WINUSB_SETUP_PACKET, UCHAR *, ULONG, ULONG *, OVERLAPPED *) = (void *)GetProcAddress(mod, "WinUsb_ControlTransfer");
    BOOL (WINAPI *pQueryDev)(void *, ULONG, ULONG *, void *) = (void *)GetProcAddress(mod, "WinUsb_QueryDeviceInformation");
    BOOL (WINAPI *pSetPipePol)(void *, UCHAR, ULONG, ULONG, void *) = (void *)GetProcAddress(mod, "WinUsb_SetPipePolicy");
    BOOL (WINAPI *pGetPipePol)(void *, UCHAR, ULONG, ULONG *, void *) = (void *)GetProcAddress(mod, "WinUsb_GetPipePolicy");
    BOOL (WINAPI *pGetPowPol)(void *, ULONG, ULONG *, void *) = (void *)GetProcAddress(mod, "WinUsb_GetPowerPolicy");
    void *(WINAPI *pParseDesc)(void *, ULONG, void *, LONG) = (void *)GetProcAddress(mod, "WinUsb_ParseDescriptors");
    void *(WINAPI *pParseCfg)(void *, void *, LONG, LONG, LONG, LONG, LONG) = (void *)GetProcAddress(mod, "WinUsb_ParseConfigurationDescriptor");

    CHECK(pInit && pFree && pGetDesc && pQueryIface && pSetAlt && pGetAlt && pQueryPipe && pResetPipe && pCtrlXfer &&
          pQueryDev && pSetPipePol && pGetPipePol && pGetPowPol && pParseDesc && pParseCfg);
    if (!pInit || !pFree) return;

    /* Invalid / non-USB handles */
    void *iface = (void *)0x1234;
    CHECK(pFree(NULL) == TRUE);
    SetLastError(0);
    CHECK(!pFree((void *)(uintptr_t)0xdeadbeef) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pInit(INVALID_HANDLE_VALUE, &iface) && GetLastError() == ERROR_INVALID_HANDLE && iface == NULL);

    char fpath[MAX_PATH];
    snprintf(fpath, sizeof(fpath), "%s\\plain_file.tmp", tmp_win);
    HANDLE pf = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(pf != INVALID_HANDLE_VALUE);
    if (pf != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(!pInit(pf, &iface) && GetLastError() == ERROR_INVALID_FUNCTION && iface == NULL);
        CloseHandle(pf);
    }

    /* Synthetic USB sysfs root with unmanaged USB utility (1234:5678) + DualSense (054C:0CE6) */
    char usb_win[MAX_PATH], usb_unix[MAX_PATH], usb_devdir[MAX_PATH], usb_devnode[MAX_PATH];
    snprintf(usb_win, sizeof(usb_win), "%s\\usbroot", tmp_win);
    create_fake_usb_dev(usb_win, "1-1", 0x1234, 0x5678, 1, 2, "Titania USB DAC\n", "DAC0001\n", kUsbDescriptors, sizeof(kUsbDescriptors));
    create_fake_usb_dev(usb_win, "1-2", 0x054C, 0x0CE6, 1, 3, "DualSense\n", "DS0001\n", kUsbDescriptors, sizeof(kUsbDescriptors));
    snprintf(usb_devdir, sizeof(usb_devdir), "%s\\dev\\bus\\usb\\001", usb_win);
    mkdir_p(usb_devdir);
    snprintf(usb_devnode, sizeof(usb_devnode), "%s\\002", usb_devdir);
    CHECK(write_file_bytes(usb_devnode, "", 0));
    win_to_unix_zpath(usb_win, usb_unix, sizeof(usb_unix));

    clear_steam_env();
    SetEnvironmentVariableA("TITANIA_USB_ROOT", usb_unix);

    char dac_path[512] = "", ds_usb_path[512] = "";
    CHECK(count_ifaces(&kGuidUsbDev, "vid_1234&pid_5678", dac_path, sizeof(dac_path)) == 1);
    CHECK(count_ifaces(&kGuidUsbDev, "vid_054c&pid_0ce6", ds_usb_path, sizeof(ds_usb_path)) == 1);
    CHECK(dac_path[0] != 0 && ds_usb_path[0] != 0);

    /* Steam Input filter hides 054C:0CE6 on WinUSB / SetupAPI USB too (including when EXCEPT is ALSO set!),
     * while unmanaged 1234:5678 stays visible. */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x054C/0x0CE6");
    CHECK(count_ifaces(&kGuidUsbDev, "vid_1234&pid_5678", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidUsbDev, "vid_054c&pid_0ce6", NULL, 0) == 0);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", "0x28DE/0x11FF");
    CHECK(count_ifaces(&kGuidUsbDev, "vid_1234&pid_5678", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidUsbDev, "vid_054c&pid_0ce6", NULL, 0) == 0);
    SetLastError(0);
    HANDLE h_blocked = CreateFileA(ds_usb_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_blocked == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* EXCEPT + SteamVirtualGamepadInfo VDF also hides 054C:0CE6 on WinUSB while keeping 1234:5678 */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL);
    char vdf_win[MAX_PATH], vdf_unix[MAX_PATH];
    snprintf(vdf_win, sizeof(vdf_win), "%s\\steam_vg_info.vdf", tmp_win);
    win_to_unix_zpath(vdf_win, vdf_unix, sizeof(vdf_unix));
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf_unix);
    CHECK(count_ifaces(&kGuidUsbDev, "vid_1234&pid_5678", NULL, 0) == 1);
    CHECK(count_ifaces(&kGuidUsbDev, "vid_054c&pid_0ce6", NULL, 0) == 0);
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", NULL);
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", NULL);

    /* Opt-in open of unmanaged 1234:5678 (access=0 inspects descriptors without touching /dev/bus/usb) */
    HANDLE h_dac = CreateFileA(dac_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_dac != INVALID_HANDLE_VALUE);
    if (h_dac != INVALID_HANDLE_VALUE) {
        iface = NULL;
        CHECK(pInit(h_dac, &iface) && iface != NULL);
        if (iface) {
            BYTE dbuf[64];
            ULONG dlen = 0;
            CHECK(pGetDesc(iface, 1, 0, 0, dbuf, sizeof(dbuf), &dlen) && dlen == 18 && dbuf[1] == 1);
            CHECK(pGetDesc(iface, 2, 0, 0, dbuf, sizeof(dbuf), &dlen) && dlen == 48 && dbuf[1] == 2);

            MY_USB_IFACE_DESC idesc;
            memset(&idesc, 0, sizeof(idesc));
            CHECK(pQueryIface(iface, 0, &idesc) && idesc.bInterfaceNumber == 0 && idesc.bAlternateSetting == 0 && idesc.bNumEndpoints == 2);
            CHECK(pQueryIface(iface, 1, &idesc) && idesc.bInterfaceNumber == 0 && idesc.bAlternateSetting == 2 && idesc.bNumEndpoints == 1);
            CHECK(!pQueryIface(iface, 2, &idesc) && GetLastError() == ERROR_NO_MORE_ITEMS);

            MY_WINUSB_PIPE_INFO pi;
            memset(&pi, 0, sizeof(pi));
            CHECK(pQueryPipe(iface, 0, 0, &pi) && pi.PipeId == 0x81 && pi.MaximumPacketSize == 512);
            CHECK(pQueryPipe(iface, 0, 1, &pi) && pi.PipeId == 0x02 && pi.MaximumPacketSize == 512);
            CHECK(!pQueryPipe(iface, 0, 2, &pi) && GetLastError() == ERROR_NO_MORE_ITEMS);
            /* Querying non-active non-contiguous alt setting 2 directly before switching */
            CHECK(pQueryPipe(iface, 2, 0, &pi) && pi.PipeId == 0x83 && pi.MaximumPacketSize == 256);
            CHECK(!pQueryPipe(iface, 1, 0, &pi) && GetLastError() == ERROR_NO_MORE_ITEMS);

            /* Non-existent alt setting 1 must fail ERROR_INVALID_PARAMETER without changing alt_setting */
            UCHAR cur_alt = 0xFF;
            CHECK(!pSetAlt(iface, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(pGetAlt(iface, &cur_alt) && cur_alt == 0);
            /* Valid non-contiguous alt setting 2 succeeds and refreshes active pipes */
            CHECK(pSetAlt(iface, 2));
            CHECK(pGetAlt(iface, &cur_alt) && cur_alt == 2);
            CHECK(pQueryPipe(iface, 2, 0, &pi) && pi.PipeId == 0x83 && pi.MaximumPacketSize == 256);
            CHECK(pResetPipe(iface, 0x83));
            CHECK(!pResetPipe(iface, 0x81) && GetLastError() == ERROR_INVALID_PARAMETER);

            /* Device speed & policy probing */
            UCHAR speed = 0;
            ULONG slen = 0;
            CHECK(!pQueryDev(iface, 1, &slen, &speed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && slen == 1);
            CHECK(pQueryDev(iface, 1, &slen, &speed) && slen == 1 && speed == 3);
            CHECK(!pQueryDev(iface, 1, (ULONG *)(uintptr_t)0x1000, &speed) && GetLastError() == ERROR_INVALID_PARAMETER);

            ULONG timeout_ms = 1234, out_ms = 0, plen = sizeof(out_ms);
            CHECK(pSetPipePol(iface, 0x81, 3 /* PIPE_TRANSFER_TIMEOUT */, sizeof(timeout_ms), &timeout_ms));
            CHECK(pGetPipePol(iface, 0x81, 3, &plen, &out_ms) && plen == sizeof(out_ms) && out_ms == 1234);
            CHECK(!pGetPipePol(iface, 0x81, 3, (ULONG *)(uintptr_t)0x1000, &out_ms) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(!pGetPowPol(iface, 0x81, (ULONG *)(uintptr_t)0x1000, &speed) && GetLastError() == ERROR_INVALID_PARAMETER);

            /* Descriptor parser bounds checks */
            CHECK(pParseDesc((void *)(kUsbDescriptors + 18), 48, (void *)(kUsbDescriptors + 18), 4) != NULL);
            CHECK(pParseDesc(NULL, 48, (void *)kUsbDescriptors, 4) == NULL);
            CHECK(pParseCfg((void *)(kUsbDescriptors + 18), (void *)(kUsbDescriptors + 18), 0, 2, 0xFF, -1, -1) != NULL);
            CHECK(pParseCfg((void *)(uintptr_t)0x1000, (void *)(uintptr_t)0x1000, -1, -1, -1, -1, -1) == NULL);

            CHECK(pFree(iface));
            CHECK(!pFree(iface)); /* double free fails ERROR_INVALID_HANDLE */
        }
        CloseHandle(h_dac);
    }

    /* Overlapped ControlTransfer path resets ov.hEvent via tt_overlapped_start before ioctl */
    HANDLE h_ov = CreateFileA(dac_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h_ov != INVALID_HANDLE_VALUE);
    if (h_ov != INVALID_HANDLE_VALUE) {
        iface = NULL;
        CHECK(pInit(h_ov, &iface) && iface != NULL);
        if (iface) {
            HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
            CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = ev;
            MY_WINUSB_SETUP_PACKET pkt = { 0x80, 0x06, 0x0100, 0, 4 };
            UCHAR cbuf[4] = { 0 };
            CHECK(!pCtrlXfer(iface, pkt, cbuf, sizeof(cbuf), NULL, &ov));
            CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
            CloseHandle(ev);
            CHECK(pFree(iface));
        }
        CloseHandle(h_ov);
    }

    SetEnvironmentVariableA("TITANIA_USB_ROOT", NULL);
    clear_steam_env();
}

/* 5. COM port error codes & probing */
static void test_comm_probing(const char *tmp_win)
{
    SetLastError(0);
    HANDLE h = CreateFileA("COM254", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0);
    h = CreateFileA("\\\\.\\COM254", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    DCB dcb;
    COMMTIMEOUTS to;
    DWORD v = 0;
    COMSTAT st;
    CHECK(!GetCommState(INVALID_HANDLE_VALUE, &dcb) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!SetCommState(INVALID_HANDLE_VALUE, &dcb) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!GetCommTimeouts(INVALID_HANDLE_VALUE, &to) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!SetCommTimeouts(INVALID_HANDLE_VALUE, &to) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!ClearCommError(INVALID_HANDLE_VALUE, &v, &st) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!PurgeComm(INVALID_HANDLE_VALUE, PURGE_RXCLEAR) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!WaitCommEvent(INVALID_HANDLE_VALUE, &v, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!SetupComm(INVALID_HANDLE_VALUE, 1024, 1024) && GetLastError() == ERROR_INVALID_HANDLE);

    /* Non-comm regular file handle must return ERROR_INVALID_FUNCTION */
    char fpath[MAX_PATH];
    snprintf(fpath, sizeof(fpath), "%s\\not_a_comm.tmp", tmp_win);
    HANDLE f = CreateFileA(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        CHECK(!GetCommState(f, &dcb) && GetLastError() == ERROR_INVALID_FUNCTION);
        CHECK(!GetCommTimeouts(f, &to) && GetLastError() == ERROR_INVALID_FUNCTION);
        CHECK(!SetupComm(f, 1024, 1024) && GetLastError() == ERROR_INVALID_FUNCTION);
        CloseHandle(f);
    }

    /* BuildCommDCBAndTimeouts & DefaultCommConfig bad-pointer probing */
    memset(&dcb, 0, sizeof(dcb));
    dcb.DCBlength = sizeof(dcb);
    CHECK(BuildCommDCBAndTimeoutsA("baud=115200 parity=N data=8 stop=1 to=on", &dcb, &to));
    CHECK(dcb.BaudRate == 115200 && dcb.ByteSize == 8 && to.WriteTotalTimeoutConstant == 60000);
    CHECK(!BuildCommDCBAndTimeoutsA((const char *)(uintptr_t)0x1000, &dcb, &to) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!BuildCommDCBAndTimeoutsA("baud=9600", (LPDCB)(uintptr_t)0x1000, &to) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!BuildCommDCBAndTimeoutsA("baud=9600", &dcb, (LPCOMMTIMEOUTS)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!BuildCommDCBAndTimeoutsW((const WCHAR *)(uintptr_t)0x1000, &dcb, &to) && GetLastError() == ERROR_INVALID_PARAMETER);

    COMMCONFIG cc;
    DWORD ccsz = sizeof(cc);
    CHECK(!GetDefaultCommConfigA("COM254", &cc, &ccsz) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!GetDefaultCommConfigA((const char *)(uintptr_t)0x1000, &cc, &ccsz) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GetDefaultCommConfigW(L"COM254", &cc, (DWORD *)(uintptr_t)0x1000) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!SetDefaultCommConfigA((const char *)(uintptr_t)0x1000, &cc, sizeof(cc)) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!SetDefaultCommConfigW(L"COM254", (LPCOMMCONFIG)(uintptr_t)0x1000, sizeof(cc)) && GetLastError() == ERROR_NOACCESS);

    /* Guard-page unterminated strings must fail cleanly without faulting */
    SYSTEM_INFO sysi;
    GetSystemInfo(&sysi);
    DWORD ps = sysi.dwPageSize ? sysi.dwPageSize : 4096;
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard != NULL);
    if (guard) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard + ps, ps, PAGE_NOACCESS, &oldp));
        char *ua = (char *)(guard + ps - 9);
        memcpy(ua, "baud=9600", 9); /* no NUL before PAGE_NOACCESS */
        CHECK(!BuildCommDCBAndTimeoutsA(ua, &dcb, &to) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!GetDefaultCommConfigA(ua, &cc, &ccsz) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!SetDefaultCommConfigA(ua, &cc, sizeof(cc)) && GetLastError() == ERROR_FILE_NOT_FOUND);

        WCHAR *uw = (WCHAR *)(guard + ps - 18);
        const WCHAR srcw[9] = { 'b','a','u','d','=','9','6','0','0' };
        memcpy(uw, srcw, sizeof(srcw)); /* no NUL before PAGE_NOACCESS */
        CHECK(!BuildCommDCBAndTimeoutsW(uw, &dcb, &to) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!GetDefaultCommConfigW(uw, &cc, &ccsz) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!SetDefaultCommConfigW(uw, &cc, sizeof(cc)) && GetLastError() == ERROR_FILE_NOT_FOUND);
        VirtualFree(guard, 0, MEM_RELEASE);
    }
}

/* 6. Evdev / XInput / DirectInput / winmm_joy coexistence mode (--evdev-check <baseline|ignore|except|vdf>) */
struct DiCounts {
    int has_ds;
    int has_vg;
    int has_hotas;
};

static BOOL CALLBACK enum_di_cb(const DIDEVICEINSTANCEA *inst, void *ctx)
{
    struct DiCounts *c = (struct DiCounts *)ctx;
    WORD vid = (WORD)(inst->guidProduct.Data1 & 0xFFFFu);
    WORD pid = (WORD)((inst->guidProduct.Data1 >> 16) & 0xFFFFu);
    if (vid == 0x054C && pid == 0x0CE6) c->has_ds++;
    if (vid == 0x28DE && pid == 0x11FF) c->has_vg++;
    if (vid == 0x044F && pid == 0xB10A) c->has_hotas++;
    return DIENUM_CONTINUE;
}

typedef struct {
    BYTE Type, SubType;
    WORD Flags;
    WORD wButtons;
    BYTE bLeftTrigger, bRightTrigger;
    SHORT sThumbLX, sThumbLY, sThumbRX, sThumbRY;
    WORD wLeftMotorSpeed, wRightMotorSpeed;
    WORD VendorId, ProductId, VersionNumber, unk1;
    DWORD unk2;
} MY_XINPUT_CAPS_EX;

static int run_evdev_check(const char *mode)
{
    /* Wait briefly for synthetic evdev discovery if needed */
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL);
    DWORD (WINAPI *pGetCapsEx)(DWORD, DWORD, DWORD, MY_XINPUT_CAPS_EX *) = xi ? (void *)GetProcAddress(xi, (LPCSTR)108) : NULL;
    CHECK(pGetCapsEx != NULL);

    int xi_ds = 0, xi_vg = 0, xi_hotas = 0;
    WORD slot0_vid = 0, slot0_pid = 0;
    if (pGetCapsEx) {
        for (DWORD s = 0; s < 4; s++) {
            MY_XINPUT_CAPS_EX cap;
            memset(&cap, 0, sizeof(cap));
            if (pGetCapsEx(1, s, 0, &cap) == ERROR_SUCCESS) {
                if (s == 0) { slot0_vid = cap.VendorId; slot0_pid = cap.ProductId; }
                if (cap.VendorId == 0x054C && cap.ProductId == 0x0CE6) xi_ds++;
                if (cap.VendorId == 0x28DE && cap.ProductId == 0x11FF) xi_vg++;
                if (cap.VendorId == 0x044F && cap.ProductId == 0xB10A) xi_hotas++;
            }
        }
    }

    /* DirectInput8 enumeration */
    struct DiCounts di = { 0, 0, 0 };
    HMODULE di8m = LoadLibraryA("dinput8.dll");
    CHECK(di8m != NULL);
    HRESULT (WINAPI *pDiCreate)(HINSTANCE, DWORD, REFIID, void **, void *) = di8m ? (void *)GetProcAddress(di8m, "DirectInput8Create") : NULL;
    CHECK(pDiCreate != NULL);
    if (pDiCreate) {
        IDirectInput8A *di8 = NULL;
        HRESULT hr = pDiCreate(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di8, NULL);
        CHECK(hr == S_OK && di8 != NULL);
        if (di8) {
            CHECK(IDirectInput8_EnumDevices(di8, DI8DEVCLASS_GAMECTRL, enum_di_cb, &di, DIEDFL_ATTACHEDONLY) == DI_OK);
            IDirectInput8_Release(di8);
        }
    }

    /* winmm joyGetDevCapsW enumeration */
    int mm_ds = 0, mm_vg = 0, mm_hotas = 0;
    UINT nj = joyGetNumDevs();
    for (UINT i = 0; i < nj; i++) {
        JOYCAPSW jc;
        if (joyGetDevCapsW(i, &jc, sizeof(jc)) == JOYERR_NOERROR) {
            if (jc.wMid == 0x054C && jc.wPid == 0x0CE6) mm_ds++;
            if (jc.wMid == 0x28DE && jc.wPid == 0x11FF) mm_vg++;
            if (jc.wMid == 0x044F && jc.wPid == 0xB10A) mm_hotas++;
        }
    }

    if (!strcmp(mode, "baseline")) {
        CHECK(xi_ds == 1 && xi_vg == 1);
        /* Steam Virtual Gamepad (event2) still wins XInput slot 0 over lower-numbered HOTAS (event0) & DualSense (event1) */
        CHECK(slot0_vid == 0x28DE && slot0_pid == 0x11FF);
        CHECK(di.has_ds == 1 && di.has_vg == 1 && di.has_hotas == 1);
        CHECK(mm_ds == 1 && mm_vg == 1 && mm_hotas == 1);
    } else if (!strcmp(mode, "ignore") || !strcmp(mode, "vdf")) {
        /* Physical DualSense hidden across XInput, DirectInput, and winmm_joy; Steam VG & unmanaged HOTAS visible! */
        CHECK(xi_ds == 0 && xi_vg == 1);
        CHECK(slot0_vid == 0x28DE && slot0_pid == 0x11FF);
        CHECK(di.has_ds == 0 && di.has_vg == 1 && di.has_hotas == 1);
        CHECK(mm_ds == 0 && mm_vg == 1 && mm_hotas == 1);
    } else if (!strcmp(mode, "except")) {
        /* Only Steam VG (28DE:11FF) exposed across XInput, DirectInput, and winmm_joy */
        CHECK(xi_ds == 0 && xi_vg == 1 && xi_hotas == 0);
        CHECK(slot0_vid == 0x28DE && slot0_pid == 0x11FF);
        CHECK(di.has_ds == 0 && di.has_vg == 1 && di.has_hotas == 0);
        CHECK(mm_ds == 0 && mm_vg == 1 && mm_hotas == 0);
    } else {
        CHECK(0 && "unknown --evdev-check mode");
    }

    if (g_fails == 0) printf("TEST_P4_PERIPHERALS_1440 EVDEV %s OK\n", mode);
    else printf("TEST_P4_PERIPHERALS_1440 EVDEV %s FAILED (%d)\n", mode, g_fails);
    return g_fails ? 1 : 0;
}

static int run_cleared_env_check(const char *hid_unix)
{
    SetEnvironmentVariableA("TITANIA_HID_ROOT", hid_unix);
    /* Inherited SDL_GAMECONTROLLER_IGNORE_DEVICES=0x054C/0x0CE6 hides DualSense initially */
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 0);
    /* Clearing it in Windows env must NOT resurrect from host getenv() */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL);
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 2);
    return g_fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--evdev-check"))
        return run_evdev_check(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "--cleared-env-check"))
        return run_cleared_env_check(argv[2]);

    char tmp_dir[MAX_PATH], hid_win[MAX_PATH], hid_unix[MAX_PATH];
    snprintf(tmp_dir, sizeof(tmp_dir), "Z:\\tmp\\tt_p4_periph_%lu", (unsigned long)GetCurrentProcessId());
    mkdir_p(tmp_dir);

    /* Build synthetic TITANIA_HID_ROOT with DualSense (gamepad + vendor 0xFF00), Steam VG, and Keyboard */
    snprintf(hid_win, sizeof(hid_win), "%s\\hidroot", tmp_dir);
    create_fake_hid_dev(hid_win, 0, 3, 0x054C, 0x0CE6, "DualSense Wireless Controller", kDescGamepad, sizeof(kDescGamepad));
    create_fake_hid_dev(hid_win, 1, 6, 0x28DE, 0x11FF, "Steam Virtual Gamepad", kDescGamepad, sizeof(kDescGamepad));
    create_fake_hid_dev(hid_win, 2, 3, 0x045E, 0x0B13, "Unmanaged USB Keyboard", kDescKeyboard, sizeof(kDescKeyboard));
    create_fake_hid_dev(hid_win, 3, 3, 0x054C, 0x0CE6, "DualSense Wireless Controller", kDescVendor, sizeof(kDescVendor));
    win_to_unix_zpath(hid_win, hid_unix, sizeof(hid_unix));

    clear_steam_env();
    SetEnvironmentVariableA("TITANIA_HID_ROOT", hid_unix);

    char ds_path[512] = "";
    CHECK(count_ifaces(&kGuidHid, "vid_054c&pid_0ce6", NULL, 0) == 2);
    /* Pick the gamepad HID collection (UsagePage=1, Usage=5) regardless of readdir() order */
    {
        HDEVINFO set = SetupDiGetClassDevsA(&kGuidHid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set != INVALID_HANDLE_VALUE) {
            for (DWORD i = 0; !ds_path[0]; i++) {
                SP_DEVICE_INTERFACE_DATA ifd;
                memset(&ifd, 0, sizeof(ifd));
                ifd.cbSize = sizeof(ifd);
                if (!SetupDiEnumDeviceInterfaces(set, NULL, &kGuidHid, i, &ifd)) break;
                DWORD need = 0;
                SetupDiGetDeviceInterfaceDetailA(set, &ifd, NULL, 0, &need, NULL);
                if (!need || need > 4096) continue;
                BYTE buf[4096];
                SP_DEVICE_INTERFACE_DETAIL_DATA_A *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)buf;
                det->cbSize = sizeof(*det);
                if (!SetupDiGetDeviceInterfaceDetailA(set, &ifd, det, need, &need, NULL)) continue;
                HANDLE h = CreateFileA(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (h != INVALID_HANDLE_VALUE) {
                    HIDD_ATTRIBUTES a;
                    a.Size = sizeof(a);
                    PHIDP_PREPARSED_DATA pd = NULL;
                    HIDP_CAPS c;
                    if (HidD_GetAttributes(h, &a) && a.VendorID == 0x054C && a.ProductID == 0x0CE6 &&
                        HidD_GetPreparsedData(h, &pd) && pd) {
                        if (HidP_GetCaps(pd, &c) == HIDP_STATUS_SUCCESS && c.UsagePage == 1 && c.Usage == 5)
                            snprintf(ds_path, sizeof(ds_path), "%s", det->DevicePath);
                        HidD_FreePreparsedData(pd);
                    }
                    CloseHandle(h);
                }
            }
            SetupDiDestroyDeviceInfoList(set);
        }
    }
    CHECK(ds_path[0] != 0);

    test_setupapi_abi_and_probing(ds_path);
    test_hid_probing(ds_path);
    test_steam_input_hid_filter(tmp_dir, hid_unix, ds_path);
    test_winusb(tmp_dir);
    test_comm_probing(tmp_dir);

    if (g_fails == 0) {
        printf("TEST_P4_PERIPHERALS_1440 OK\n");
        return 0;
    }
    printf("TEST_P4_PERIPHERALS_1440 FAILED (%d)\n", g_fails);
    return 1;
}
