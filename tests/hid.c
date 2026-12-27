/* HID devices (src/hid.cpp, src/devenum.cpp) on the fake hidraw tree of tests/fake_hid.py:
 * setupapi and cfgmgr32 enumeration, the device tree hidapi walks, hid.dll (HidD_* on device files,
 * HidP_* on preparsed data), ReadFile/WriteFile/DeviceIoControl on HID handles, and hotplug through
 * CM_Register_Notification and WM_DEVICECHANGE. At least one successful and one failing case per
 * function. Expected values follow the SDK headers and Windows' behaviour (Wine's tests of hid.dll
 * run against Windows; caps order and data indices follow them).
 *
 *   hid.exe        the fake devices (TITANIA_HID_ROOT, tests/fake_hid.py)
 *   hid.exe uhid   a real kernel device from tests/uhid_dev.py (feature/input/output reports via HIDIOC*)
 */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <hidclass.h>
#include <dbt.h>
#include <devguid.h>
#include <winternl.h>
#include <winusb.h>

/* not in mingw-w64's headers (Windows SDK: setupapi.h, hidclass.h) */
WINSETUPAPI BOOL WINAPI SetupDiGetDeviceInterfacePropertyW(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, const DEVPROPKEY *, DEVPROPTYPE *, PBYTE, DWORD, PDWORD, DWORD);
DEFINE_DEVPROPKEY(DEVPKEY_DeviceInterface_HID_UsagePage, 0xcbf38310, 0x4a17, 0x4310, 0xa1, 0xeb, 0x24, 0x7f, 0x0b, 0x67, 0x59, 0x3b, 2);
DEFINE_DEVPROPKEY(DEVPKEY_DeviceInterface_HID_UsageId, 0xcbf38310, 0x4a17, 0x4310, 0xa1, 0xeb, 0x24, 0x7f, 0x0b, 0x67, 0x59, 0x3b, 3);
DEFINE_DEVPROPKEY(DEVPKEY_DeviceInterface_HID_VendorId, 0xcbf38310, 0x4a17, 0x4310, 0xa1, 0xeb, 0x24, 0x7f, 0x0b, 0x67, 0x59, 0x3b, 5);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static WCHAR pad_path[512], kbd_path[512], cc_path[512];   /* the fake gamepad, BT keyboard collection 1 and 2 */

static int wstarts(const WCHAR *s, const WCHAR *p) { return !_wcsnicmp(s, p, wcslen(p)); }
static int wends(const WCHAR *s, const WCHAR *p) { size_t a = wcslen(s), b = wcslen(p); return a >= b && !_wcsicmp(s + a - b, p); }
/* a string in a REG_MULTI_SZ */
static int multi_has(const WCHAR *l, const WCHAR *s) { for (; *l; l += wcslen(l) + 1) if (!_wcsicmp(l, s)) return 1; return 0; }
static int multi_contains(const WCHAR *l, const WCHAR *s) { for (; *l; l += wcslen(l) + 1) if (wcsstr(l, s)) return 1; return 0; }

/* ------------------------------------------------------------------ setupapi */

static void test_setupapi(void)
{
    HDEVINFO set;
    SP_DEVICE_INTERFACE_DATA ifd;
    SP_DEVINFO_DATA dev;
    BYTE buf[2048];
    DWORD need, type, i;

    /* the fake devices may still be coming up */
    for (i = 0; i < 100; i++) {
        set = SetupDiGetClassDevsW(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        ifd.cbSize = sizeof ifd;
        BOOL two = SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, 2, &ifd);
        SetupDiDestroyDeviceInfoList(set);
        if (two) break;
        Sleep(50);
    }

    /* SetupDiGetClassDevsW */
    set = SetupDiGetClassDevsW(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(set != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_PRESENT) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER);

    /* SetupDiEnumDeviceInterfaces: the gamepad, then both collections of the keyboard */
    for (i = 0; i < 3; i++) {
        memset(&ifd, 0, sizeof ifd); ifd.cbSize = sizeof ifd;
        CHECK(SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, i, &ifd));
        CHECK(IsEqualGUID(&ifd.InterfaceClassGuid, &hid_guid) && ifd.Flags == SPINT_ACTIVE);
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        /* SetupDiGetDeviceInterfaceDetailW: size query, then the path */
        SetLastError(0xdeadbeef);
        need = 0;
        CHECK(!SetupDiGetDeviceInterfaceDetailW(set, &ifd, NULL, 0, &need, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        CHECK(need > sizeof *det && need < sizeof buf);
        det->cbSize = sizeof *det;
        memset(&dev, 0, sizeof dev); dev.cbSize = sizeof dev;
        CHECK(SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, need, NULL, &dev));
        CHECK(dev.DevInst != 0);
        CHECK(wstarts(det->DevicePath, L"\\\\?\\hid#") && wends(det->DevicePath, L"#{4d1e55b2-f16f-11cf-88cb-001111000030}"));
        CHECK(need == offsetof(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath) + (wcslen(det->DevicePath) + 1) * sizeof(WCHAR));
        wcscpy(i == 0 ? pad_path : i == 1 ? kbd_path : cc_path, det->DevicePath);
    }
    CHECK(wstarts(pad_path, L"\\\\?\\hid#vid_054c&pid_0ce6&mi_03#8&"));
    CHECK(wstarts(kbd_path, L"\\\\?\\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002045e_pid&0b13&col01#"));
    CHECK(wstarts(cc_path, L"\\\\?\\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002045e_pid&0b13&col02#"));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, 3, &ifd) && GetLastError() == ERROR_NO_MORE_ITEMS);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInterfaces(set, NULL, NULL, 0, &ifd) && GetLastError() == ERROR_INVALID_PARAMETER);
    ifd.cbSize = 1;
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, 0, &ifd) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    ifd.cbSize = sizeof ifd;
    CHECK(SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, 0, &ifd));

    /* SetupDiGetDeviceInterfaceDetailW/A failures; the A variant */
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
    det->cbSize = 1;
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInterfaceDetailW(set, &ifd, NULL, 100, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SP_DEVICE_INTERFACE_DETAIL_DATA_A *deta = (SP_DEVICE_INTERFACE_DETAIL_DATA_A *)buf;
    deta->cbSize = sizeof *deta;
    CHECK(SetupDiGetDeviceInterfaceDetailA(set, &ifd, deta, sizeof buf, &need, NULL));
    CHECK(!_strnicmp(deta->DevicePath, "\\\\?\\hid#vid_054c&pid_0ce6&mi_03#", 32) && need == offsetof(SP_DEVICE_INTERFACE_DETAIL_DATA_A, DevicePath) + strlen(deta->DevicePath) + 1);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInterfaceDetailA(set, &ifd, deta, 10, &need, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    /* SetupDiEnumDeviceInfo */
    memset(&dev, 0, sizeof dev); dev.cbSize = sizeof dev;
    CHECK(SetupDiEnumDeviceInfo(set, 0, &dev));
    CHECK(IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_HIDCLASS));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInfo(set, 3, &dev) && GetLastError() == ERROR_NO_MORE_ITEMS);
    dev.cbSize = 4;
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInfo(set, 0, &dev) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    dev.cbSize = sizeof dev;
    CHECK(SetupDiEnumDeviceInfo(set, 0, &dev));

    /* SetupDiGetDeviceInstanceIdW/A */
    WCHAR id[256]; char ida[256];
    CHECK(SetupDiGetDeviceInstanceIdW(set, &dev, id, 256, &need));
    CHECK(wstarts(id, L"HID\\VID_054C&PID_0CE6&MI_03\\8&") && need == wcslen(id) + 1);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInstanceIdW(set, &dev, id, 5, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 5);
    CHECK(SetupDiGetDeviceInstanceIdA(set, &dev, ida, sizeof ida, NULL) && !strncmp(ida, "HID\\VID_054C&PID_0CE6&MI_03\\8&", 30));
    WCHAR pad_id[256]; wcscpy(pad_id, id);

    /* SetupDiGetDeviceRegistryPropertyW/A */
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_HARDWAREID, &type, buf, sizeof buf, &need));
    CHECK(type == REG_MULTI_SZ && multi_has((WCHAR *)buf, L"HID\\VID_054C&PID_0CE6&REV_0100&MI_03") && multi_has((WCHAR *)buf, L"HID\\VID_054C&PID_0CE6&MI_03"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_COMPATIBLEIDS, &type, buf, sizeof buf, NULL));
    CHECK(multi_has((WCHAR *)buf, L"HID_DEVICE_SYSTEM_GAME") && multi_has((WCHAR *)buf, L"HID_DEVICE_UP:0001_U:0005") && multi_has((WCHAR *)buf, L"HID_DEVICE"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_CLASS, &type, buf, sizeof buf, &need) && type == REG_SZ && !wcscmp((WCHAR *)buf, L"HIDClass") && need == 18);
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_CLASSGUID, &type, buf, sizeof buf, NULL) && !_wcsicmp((WCHAR *)buf, L"{745a17a0-74d3-11d0-b6fe-00a0c90f57da}"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_DEVICEDESC, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"HID-compliant game controller"));
    CHECK(SetupDiGetDeviceRegistryPropertyA(set, &dev, SPDRP_CLASS, &type, buf, sizeof buf, &need) && !strcmp((char *)buf, "HIDClass") && need == 9);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_FRIENDLYNAME, &type, buf, sizeof buf, NULL) && GetLastError() == ERROR_INVALID_DATA);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_CLASS, &type, buf, 4, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 18);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceRegistryPropertyW(set, &dev, 0x40, &type, buf, sizeof buf, NULL) && GetLastError() == ERROR_INVALID_REG_PROPERTY);

    /* SetupDiGetDevicePropertyW */
    DEVPROPTYPE pt;
    CHECK(SetupDiGetDevicePropertyW(set, &dev, &DEVPKEY_Device_InstanceId, &pt, buf, sizeof buf, &need, 0));
    CHECK(pt == DEVPROP_TYPE_STRING && !wcscmp((WCHAR *)buf, pad_id) && need == (wcslen(pad_id) + 1) * 2);
    CHECK(SetupDiGetDevicePropertyW(set, &dev, &DEVPKEY_Device_Parent, &pt, buf, sizeof buf, NULL, 0));
    CHECK(pt == DEVPROP_TYPE_STRING && wstarts((WCHAR *)buf, L"USB\\VID_054C&PID_0CE6&MI_03\\"));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDevicePropertyW(set, &dev, &DEVPKEY_Device_FriendlyName, &pt, buf, sizeof buf, NULL, 0) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDevicePropertyW(set, &dev, &DEVPKEY_Device_InstanceId, &pt, buf, sizeof buf, NULL, 1) && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDevicePropertyW(set, &dev, &DEVPKEY_Device_InstanceId, &pt, buf, 2, &need, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 2);

    /* SetupDiGetDeviceInterfacePropertyW: the HID usage of the interface */
    CHECK(SetupDiGetDeviceInterfacePropertyW(set, &ifd, &DEVPKEY_DeviceInterface_HID_UsagePage, &pt, buf, sizeof buf, &need, 0));
    CHECK(pt == DEVPROP_TYPE_UINT16 && *(USHORT *)buf == 1 && need == 2);
    CHECK(SetupDiGetDeviceInterfacePropertyW(set, &ifd, &DEVPKEY_DeviceInterface_HID_VendorId, &pt, buf, sizeof buf, NULL, 0) && *(USHORT *)buf == 0x054c);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInterfacePropertyW(set, &ifd, &DEVPKEY_Device_FriendlyName, &pt, buf, sizeof buf, NULL, 0) && GetLastError() == ERROR_NOT_FOUND);

    /* SetupDiGetDeviceInterfaceAlias: the same class names the same interface */
    SP_DEVICE_INTERFACE_DATA alias = { sizeof alias };
    CHECK(SetupDiGetDeviceInterfaceAlias(set, &ifd, &hid_guid, &alias) && alias.Reserved == ifd.Reserved);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInterfaceAlias(set, &ifd, &GUID_DEVCLASS_MOUSE, &alias) && GetLastError() == ERROR_NO_SUCH_DEVICE_INTERFACE);

    /* SetupDiOpenDevRegKey: the device's hardware key */
    HKEY key = SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ | KEY_WRITE);
    CHECK(key != INVALID_HANDLE_VALUE);
    if (key != INVALID_HANDLE_VALUE) RegCloseKey(key);
    SetLastError(0xdeadbeef);
    CHECK(SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, 7, KEY_READ) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_FLAGS);

    /* SetupDiDestroyDeviceInfoList */
    CHECK(SetupDiDestroyDeviceInfoList(set));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiDestroyDeviceInfoList(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);

    /* classes: HIDClass holds the USB interface, the gamepad, the BT device and the consumer control
     * collection; the keyboard collection is in class Keyboard; all classes: the 6 devices */
    set = SetupDiGetClassDevsW(&GUID_DEVCLASS_HIDCLASS, NULL, NULL, DIGCF_PRESENT);
    for (i = 0; dev.cbSize = sizeof dev, SetupDiEnumDeviceInfo(set, i, &dev); i++) CHECK(IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_HIDCLASS));
    CHECK(i == 4);
    SetupDiDestroyDeviceInfoList(set);
    set = SetupDiGetClassDevsW(&GUID_DEVCLASS_KEYBOARD, NULL, NULL, DIGCF_PRESENT);
    CHECK(SetupDiEnumDeviceInfo(set, 0, &dev) && !SetupDiEnumDeviceInfo(set, 1, &dev));
    SetupDiDestroyDeviceInfoList(set);
    set = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    DWORD hid_devices = 0;   /* display, monitor, disk and network nodes (devenum.cpp) are in there too */
    for (i = 0; dev.cbSize = sizeof dev, SetupDiEnumDeviceInfo(set, i, &dev); i++)
        if (!IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_DISPLAY) && !IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_MONITOR)
            && !IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_DISKDRIVE) && !IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_NET)) hid_devices++;
    CHECK(hid_devices == 6 && i >= 8);
    SetupDiDestroyDeviceInfoList(set);
    /* an enumerator narrows the set */
    set = SetupDiGetClassDevsW(NULL, L"USB", NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    for (i = 0; dev.cbSize = sizeof dev, SetupDiEnumDeviceInfo(set, i, &dev); i++) {}
    CHECK(i == 2);
    SetupDiDestroyDeviceInfoList(set);
    /* SetupDiGetClassDevsExW: a remote machine is not available */
    SetLastError(0xdeadbeef);
    CHECK(SetupDiGetClassDevsExW(&hid_guid, NULL, NULL, DIGCF_DEVICEINTERFACE, NULL, L"\\\\other", NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_MACHINENAME);
    set = SetupDiGetClassDevsExW(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE, NULL, NULL, NULL);
    CHECK(set != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, 2, &ifd));
    SetupDiDestroyDeviceInfoList(set);
    /* an interface class without devices: an empty set */
    set = SetupDiGetClassDevsW(&GUID_DEVCLASS_MOUSE, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SetLastError(0xdeadbeef);
    CHECK(set != INVALID_HANDLE_VALUE && !SetupDiEnumDeviceInterfaces(set, NULL, &GUID_DEVCLASS_MOUSE, 0, &ifd) && GetLastError() == ERROR_NO_MORE_ITEMS);
    SetupDiDestroyDeviceInfoList(set);

    /* SetupDiCreateDeviceInfoList + SetupDiOpenDeviceInfoW/A + SetupDiOpenDeviceInterfaceW */
    set = SetupDiCreateDeviceInfoList(NULL, NULL);
    CHECK(set != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInfo(set, 0, &dev) && GetLastError() == ERROR_NO_MORE_ITEMS);
    CHECK(SetupDiOpenDeviceInfoW(set, pad_id, NULL, 0, &dev) && SetupDiEnumDeviceInfo(set, 0, &dev));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiOpenDeviceInfoW(set, L"HID\\VID_FFFF&PID_FFFF\\1", NULL, 0, &dev) && GetLastError() == ERROR_NO_SUCH_DEVINST);
    CHECK(SetupDiOpenDeviceInfoA(set, "HTREE\\ROOT\\0", NULL, 0, NULL) == FALSE);   /* the root is not a device */
    memset(&ifd, 0, sizeof ifd); ifd.cbSize = sizeof ifd;
    CHECK(SetupDiOpenDeviceInterfaceW(set, kbd_path, 0, &ifd) && IsEqualGUID(&ifd.InterfaceClassGuid, &hid_guid));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiOpenDeviceInterfaceW(set, L"\\\\?\\hid#nothing#1#{4d1e55b2-f16f-11cf-88cb-001111000030}", 0, &ifd) && GetLastError() == ERROR_NO_SUCH_DEVICE_INTERFACE);
    CHECK(SetupDiDestroyDeviceInfoList(set));
    SetLastError(0xdeadbeef);
    CHECK(SetupDiCreateDeviceInfoListExW(NULL, NULL, L"\\\\other", NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_MACHINENAME);

    /* SetupDiClassGuidsFromNameW/A, SetupDiClassNameFromGuidW/A */
    GUID g[2];
    CHECK(SetupDiClassGuidsFromNameW(L"hidclass", g, 2, &need) && need == 1 && IsEqualGUID(&g[0], &GUID_DEVCLASS_HIDCLASS));
    CHECK(SetupDiClassGuidsFromNameA("Keyboard", g, 2, &need) && need == 1 && IsEqualGUID(&g[0], &GUID_DEVCLASS_KEYBOARD));
    CHECK(SetupDiClassGuidsFromNameW(L"NoSuchClass", g, 2, &need) && need == 0);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiClassGuidsFromNameW(L"Mouse", g, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 1);
    CHECK(SetupDiClassNameFromGuidW(&GUID_DEVCLASS_MOUSE, id, 256, &need) && !wcscmp(id, L"Mouse") && need == 6);
    CHECK(SetupDiClassNameFromGuidA(&GUID_DEVCLASS_USB, ida, 256, NULL) && !strcmp(ida, "USB"));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiClassNameFromGuidW(&GUID_DEVCLASS_USB, id, 2, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 4);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiClassNameFromGuidW(&hid_guid, id, 256, &need) && GetLastError() == ERROR_INVALID_CLASS);
}

/* ------------------------------------------------------------------ cfgmgr32 */

static void test_cfgmgr32(void)
{
    WCHAR buf[4096], id[256];
    ULONG len, st, pr;
    DEVPROPTYPE pt;
    DEVINST dn, parent, usb, root;

    /* CM_Get_Device_Interface_List_SizeW / CM_Get_Device_Interface_ListW */
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&hid_guid, NULL, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) == CR_SUCCESS);
    CHECK(len == wcslen(pad_path) + wcslen(kbd_path) + wcslen(cc_path) + 4);
    CHECK(CM_Get_Device_Interface_ListW((GUID *)&hid_guid, NULL, buf, len, 0) == CR_SUCCESS);
    CHECK(!_wcsicmp(buf, pad_path) && multi_has(buf, kbd_path) && multi_has(buf, cc_path));
    CHECK(CM_Get_Device_Interface_ListW((GUID *)&hid_guid, NULL, buf, len - 1, 0) == CR_BUFFER_SMALL);
    CHECK(CM_Get_Device_Interface_List_SizeW(NULL, (GUID *)&hid_guid, NULL, 0) == CR_INVALID_POINTER);
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&hid_guid, NULL, 2) == CR_INVALID_FLAG);
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&GUID_DEVCLASS_MOUSE, NULL, 0) == CR_SUCCESS && len == 1);
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&hid_guid, L"HID\\VID_FFFF&PID_FFFF\\1", 0) == CR_NO_SUCH_DEVNODE);
    char abuf[4096];
    CHECK(CM_Get_Device_Interface_List_SizeA(&len, (GUID *)&hid_guid, NULL, 0) == CR_SUCCESS);
    CHECK(CM_Get_Device_Interface_ListA((GUID *)&hid_guid, NULL, abuf, len, 0) == CR_SUCCESS && !_strnicmp(abuf, "\\\\?\\hid#vid_054c", 16));

    /* CM_Get_Device_Interface_PropertyW */
    BYTE pb[512];
    len = 0;
    CHECK(CM_Get_Device_Interface_PropertyW(kbd_path, &DEVPKEY_Device_InstanceId, &pt, NULL, &len, 0) == CR_BUFFER_SMALL && len > 2);
    CHECK(CM_Get_Device_Interface_PropertyW(kbd_path, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0) == CR_SUCCESS);
    CHECK(pt == DEVPROP_TYPE_STRING && wstarts((WCHAR *)pb, L"HID\\{00001124-0000-1000-8000-00805f9b34fb}_VID&0002045E_PID&0B13&Col01\\"));
    wcscpy(id, (WCHAR *)pb);
    len = sizeof pb;
    CHECK(CM_Get_Device_Interface_PropertyW(kbd_path, &DEVPKEY_DeviceInterface_HID_UsageId, &pt, pb, &len, 0) == CR_SUCCESS && pt == DEVPROP_TYPE_UINT16 && *(USHORT *)pb == 6);
    len = sizeof pb;
    CHECK(CM_Get_Device_Interface_PropertyW(L"\\\\?\\hid#none#1#{4d1e55b2-f16f-11cf-88cb-001111000030}", &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0) == CR_NO_SUCH_DEVICE_INTERFACE);
    len = sizeof pb;
    CHECK(CM_Get_Device_Interface_PropertyW(kbd_path, &DEVPKEY_Device_FriendlyName, &pt, pb, &len, 0) == CR_NO_SUCH_VALUE);

    /* CM_Locate_DevNodeW: a device, the root (NULL), a missing device */
    CHECK(CM_Locate_DevNodeW(&dn, id, CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS && dn);
    CHECK(CM_Locate_DevNodeW(&root, NULL, 0) == CR_SUCCESS);
    CHECK(CM_Locate_DevNodeW(&parent, L"HID\\VID_FFFF&PID_FFFF\\1", 0) == CR_NO_SUCH_DEVNODE);
    /* not "enumerator\device\instance": CR_INVALID_DEVICE_ID (Windows 10.0.26100) */
    CHECK(CM_Locate_DevNodeW(&parent, L"p10", 0) == CR_INVALID_DEVICE_ID);
    CHECK(CM_Locate_DevNodeA(&parent, "HID\\x", 0) == CR_INVALID_DEVICE_ID);
    CHECK(CM_Locate_DevNodeW(&parent, L"HID\\\\1", 0) == CR_INVALID_DEVICE_ID);
    CHECK(CM_Locate_DevNodeW(NULL, id, 0) == CR_INVALID_POINTER);
    CHECK(CM_Locate_DevNodeA(&parent, "htree\\root\\0", 0) == CR_SUCCESS && parent == root);

    /* CM_Get_Device_ID_Size / CM_Get_Device_IDW */
    CHECK(CM_Get_Device_ID_Size(&len, root, 0) == CR_SUCCESS && len == 12);
    CHECK(CM_Get_Device_IDW(root, buf, 256, 0) == CR_SUCCESS && !wcscmp(buf, L"HTREE\\ROOT\\0"));
    CHECK(CM_Get_Device_IDW(root, buf, 5, 0) == CR_BUFFER_SMALL && !wcsncmp(buf, L"HTREE", 5));
    CHECK(CM_Get_Device_IDW(0xdead, buf, 256, 0) == CR_INVALID_DEVNODE);
    CHECK(CM_Get_Device_ID_Size(&len, 0xdead, 0) == CR_INVALID_DEVNODE);
    char ida[256];
    CHECK(CM_Get_Device_IDA(dn, ida, sizeof ida, 0) == CR_SUCCESS && !_strnicmp(ida, "HID\\{00001124", 13));

    /* CM_Get_Parent: what hidapi walks to find the bus. The keyboard sits on Bluetooth ... */
    CHECK(CM_Get_Parent(&parent, dn, 0) == CR_SUCCESS);
    CHECK(CM_Get_Device_IDW(parent, buf, 256, 0) == CR_SUCCESS && wstarts(buf, L"BTHENUM\\{00001124-0000-1000-8000-00805f9b34fb}_VID&0002045E_PID&0B13\\"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(parent, &DEVPKEY_Device_CompatibleIds, &pt, pb, &len, 0) == CR_SUCCESS && pt == DEVPROP_TYPE_STRING_LIST && multi_contains((WCHAR *)pb, L"BTHENUM"));
    CHECK(CM_Get_Parent(&usb, parent, 0) == CR_SUCCESS && usb == root);
    CHECK(CM_Get_Parent(&usb, root, 0) == CR_NO_SUCH_DEVNODE);
    CHECK(CM_Get_Parent(&usb, 0xdead, 0) == CR_INVALID_DEVNODE);
    CHECK(CM_Get_Parent(&usb, dn, 1) == CR_INVALID_FLAG);
    /* ... the gamepad on interface 3 of a composite USB device with serial number TT0001 */
    CHECK(CM_Locate_DevNodeW(&dn, NULL, 0) == CR_SUCCESS);
    len = sizeof pb;
    CHECK(CM_Get_Device_Interface_PropertyW(pad_path, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0) == CR_SUCCESS);
    CHECK(CM_Locate_DevNodeW(&dn, (WCHAR *)pb, 0) == CR_SUCCESS);
    CHECK(CM_Get_Parent(&parent, dn, 0) == CR_SUCCESS && CM_Get_Device_IDW(parent, buf, 256, 0) == CR_SUCCESS && wstarts(buf, L"USB\\VID_054C&PID_0CE6&MI_03\\"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(parent, &DEVPKEY_Device_HardwareIds, &pt, pb, &len, 0) == CR_SUCCESS && multi_has((WCHAR *)pb, L"USB\\VID_054C&PID_0CE6&REV_0100&MI_03"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(parent, &DEVPKEY_Device_CompatibleIds, &pt, pb, &len, 0) == CR_SUCCESS && multi_has((WCHAR *)pb, L"USB\\Class_03&SubClass_00&Prot_00"));
    CHECK(CM_Get_Parent(&usb, parent, 0) == CR_SUCCESS && CM_Get_Device_IDW(usb, buf, 256, 0) == CR_SUCCESS && !wcscmp(buf, L"USB\\VID_054C&PID_0CE6\\TT0001"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(usb, &DEVPKEY_Device_CompatibleIds, &pt, pb, &len, 0) == CR_SUCCESS && multi_has((WCHAR *)pb, L"USB\\COMPOSITE"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(usb, &DEVPKEY_Device_BusReportedDeviceDesc, &pt, pb, &len, 0) == CR_SUCCESS && !wcscmp((WCHAR *)pb, L"Test Pad"));
    /* CM_Get_DevNode_PropertyW failures */
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(dn, &DEVPKEY_Device_FriendlyName, &pt, pb, &len, 0) == CR_NO_SUCH_VALUE);
    len = 2;
    CHECK(CM_Get_DevNode_PropertyW(dn, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0) == CR_BUFFER_SMALL && len > 2);
    len = sizeof pb;
    CHECK(CM_Get_DevNode_PropertyW(0xdead, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0) == CR_INVALID_DEVNODE);
    /* both collections of one device share a container */
    GUID c1, c2;
    DEVINST k1, k2;
    len = sizeof pb; CM_Get_Device_Interface_PropertyW(kbd_path, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0); CM_Locate_DevNodeW(&k1, (WCHAR *)pb, 0);
    len = sizeof pb; CM_Get_Device_Interface_PropertyW(cc_path, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0); CM_Locate_DevNodeW(&k2, (WCHAR *)pb, 0);
    len = sizeof c1; CHECK(CM_Get_DevNode_PropertyW(k1, &DEVPKEY_Device_ContainerId, &pt, (BYTE *)&c1, &len, 0) == CR_SUCCESS && pt == DEVPROP_TYPE_GUID);
    len = sizeof c2; CHECK(CM_Get_DevNode_PropertyW(k2, &DEVPKEY_Device_ContainerId, &pt, (BYTE *)&c2, &len, 0) == CR_SUCCESS && IsEqualGUID(&c1, &c2));

    /* CM_Get_Child / CM_Get_Sibling: the BT device has the two collections */
    DEVINST child, sib;
    CHECK(CM_Get_Parent(&parent, k1, 0) == CR_SUCCESS);
    CHECK(CM_Get_Child(&child, parent, 0) == CR_SUCCESS && child == k1);
    CHECK(CM_Get_Sibling(&sib, child, 0) == CR_SUCCESS && sib == k2);
    CHECK(CM_Get_Sibling(&sib, k2, 0) == CR_NO_SUCH_DEVNODE);
    CHECK(CM_Get_Child(&child, k1, 0) == CR_NO_SUCH_DEVNODE);

    /* CM_Get_DevNode_Status */
    CHECK(CM_Get_DevNode_Status(&st, &pr, k1, 0) == CR_SUCCESS && (st & DN_STARTED) && pr == 0);
    CHECK(CM_Get_DevNode_Status(&st, &pr, 0xdead, 0) == CR_INVALID_DEVNODE);
    CHECK(CM_Get_DevNode_Status(NULL, &pr, k1, 0) == CR_INVALID_POINTER);

    /* CM_Get_DevNode_Registry_PropertyW/A */
    ULONG rt;
    len = sizeof pb;
    CHECK(CM_Get_DevNode_Registry_PropertyW(k1, CM_DRP_CLASS, &rt, pb, &len, 0) == CR_SUCCESS && rt == REG_SZ && !wcscmp((WCHAR *)pb, L"Keyboard"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_Registry_PropertyA(k2, CM_DRP_DEVICEDESC, &rt, pb, &len, 0) == CR_SUCCESS && !strcmp((char *)pb, "HID-compliant consumer control device"));
    len = sizeof pb;
    CHECK(CM_Get_DevNode_Registry_PropertyW(k1, CM_DRP_FRIENDLYNAME, &rt, pb, &len, 0) == CR_NO_SUCH_VALUE);
    len = 2;
    CHECK(CM_Get_DevNode_Registry_PropertyW(k1, CM_DRP_CLASS, &rt, pb, &len, 0) == CR_BUFFER_SMALL && len == 18);

    /* CM_Get_Device_ID_List_SizeW / CM_Get_Device_ID_ListW */
    CHECK(CM_Get_Device_ID_List_SizeW(&len, L"BTHENUM", CM_GETIDLIST_FILTER_ENUMERATOR) == CR_SUCCESS);
    CHECK(CM_Get_Device_ID_ListW(L"BTHENUM", buf, len, CM_GETIDLIST_FILTER_ENUMERATOR) == CR_SUCCESS && wstarts(buf, L"BTHENUM\\") && !buf[wcslen(buf) + 1]);
    CHECK(CM_Get_Device_ID_ListW(NULL, buf, 2, 0) == CR_BUFFER_SMALL);
    CHECK(CM_Get_Device_ID_List_SizeW(&len, NULL, 0x80000000) == CR_INVALID_FLAG);

    /* CM_MapCrToWin32Err */
    CHECK(CM_MapCrToWin32Err(CR_BUFFER_SMALL, 99) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(CM_MapCrToWin32Err(CR_NO_SUCH_DEVNODE, 99) == ERROR_NOT_FOUND);
    CHECK(CM_MapCrToWin32Err(CR_SUCCESS, 99) == ERROR_SUCCESS);
    CHECK(CM_MapCrToWin32Err(CR_DLVXD_NOT_FOUND, 99) == 99);

    /* CM_Enumerate_Classes / CM_Get_Class_PropertyW / CM_Open_Class_Key_ExW */
    GUID g;
    CHECK(CM_Enumerate_Classes(0, &g, 0) == CR_SUCCESS && IsEqualGUID(&g, &GUID_DEVCLASS_HIDCLASS));
    CHECK(CM_Enumerate_Classes(1000, &g, 0) == CR_NO_SUCH_VALUE);
    len = sizeof pb;
    CHECK(CM_Get_Class_PropertyW(&GUID_DEVCLASS_HIDCLASS, &DEVPKEY_DeviceClass_Name, &pt, pb, &len, 0) == CR_SUCCESS && !wcscmp((WCHAR *)pb, L"Human Interface Devices"));
    len = sizeof pb;
    CHECK(CM_Get_Class_PropertyW(&hid_guid, &DEVPKEY_DeviceClass_Name, &pt, pb, &len, 0) == CR_NO_SUCH_REGISTRY_KEY);
    HKEY key;
    CHECK(CM_Open_Class_Key_ExW((GUID *)&GUID_DEVCLASS_HIDCLASS, NULL, KEY_READ, RegDisposition_OpenAlways, &key, 0, NULL) == CR_SUCCESS);
    RegCloseKey(key);
    /* pszClassName is not a registry subkey on Windows; test OpenExisting on an absent class GUID */
    static const GUID no_class = { 0xdeadbeef, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    CHECK(CM_Open_Class_Key_ExW((GUID *)&no_class, NULL, KEY_READ, RegDisposition_OpenExisting, &key, 0, NULL) == CR_NO_SUCH_REGISTRY_KEY);
}

/* ------------------------------------------------------------------ hid.dll on devices */

static void test_hidd(void)
{
    GUID g;
    HidD_GetHidGuid(&g);
    CHECK(IsEqualGUID(&g, &hid_guid));

    /* CreateFile without access works without permission to the device */
    HANDLE h = CreateFileW(pad_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    CHECK(CreateFileW(L"\\\\?\\hid#vid_ffff&pid_ffff#1#{4d1e55b2-f16f-11cf-88cb-001111000030}", 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* HidD_GetAttributes */
    HIDD_ATTRIBUTES a = { sizeof a };
    CHECK(HidD_GetAttributes(h, &a) && a.VendorID == 0x054c && a.ProductID == 0x0ce6 && a.VersionNumber == 0x0100 && a.Size == sizeof a);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetAttributes(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetAttributes(INVALID_HANDLE_VALUE, &a) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE file = CreateFileW(L"hid_test.tmp", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetAttributes(file, &a) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* strings */
    WCHAR s[128];
    CHECK(HidD_GetProductString(h, s, sizeof s) && !wcscmp(s, L"Test Pad"));
    CHECK(HidD_GetManufacturerString(h, s, sizeof s) && !wcscmp(s, L"Titania Test"));
    CHECK(HidD_GetSerialNumberString(h, s, sizeof s) && !wcscmp(s, L"TT0001"));
    memset(s, 0xff, sizeof s);
    CHECK(HidD_GetProductString(h, s, 8) && !wcscmp(s, L"Tes") && s[4] == 0xffff);   /* truncated & NUL-terminated to the buffer */
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetProductString(file, s, sizeof s) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetIndexedString(h, 1, s, sizeof s) && GetLastError() == ERROR_NOT_SUPPORTED);   /* hidraw has no string descriptors */
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetPhysicalDescriptor(h, s, sizeof s) && GetLastError() == ERROR_NOT_SUPPORTED);
    HANDLE kh = CreateFileW(kbd_path, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(HidD_GetSerialNumberString(kh, s, sizeof s) && !wcscmp(s, L"a0b1c2d3e4f5"));
    CHECK(HidD_GetProductString(kh, s, sizeof s) && !wcscmp(s, L"Test BT Keyboard"));
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetManufacturerString(kh, s, sizeof s) && GetLastError() == ERROR_INVALID_PARAMETER);   /* none on Bluetooth */

    /* HidD_GetPreparsedData / HidD_FreePreparsedData */
    PHIDP_PREPARSED_DATA pp = NULL;
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetPreparsedData(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(HidD_GetPreparsedData(h, &pp) && pp && !memcmp(pp, "HidP KDR", 8));
    SetLastError(0xdeadbeef);
    CHECK(!HidD_FreePreparsedData((PHIDP_PREPARSED_DATA)(intptr_t)-1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_FreePreparsedData(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetPreparsedData(file, &pp) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(HidD_FreePreparsedData(pp));
    char junk[64] = "not preparsed data";
    CHECK(!HidD_FreePreparsedData((PHIDP_PREPARSED_DATA)junk));

    /* DeviceIoControl: collection information and descriptor */
    HID_COLLECTION_INFORMATION info;
    DWORD n;
    CHECK(DeviceIoControl(h, IOCTL_HID_GET_COLLECTION_INFORMATION, NULL, 0, &info, sizeof info, &n, NULL) && n == sizeof info);
    CHECK(info.VendorID == 0x054c && info.ProductID == 0x0ce6 && info.VersionNumber == 0x100 && info.DescriptorSize > 0x2C);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, IOCTL_HID_GET_COLLECTION_INFORMATION, NULL, 0, &info, 4, &n, NULL) && GetLastError() == ERROR_MORE_DATA);
    BYTE desc[4096];
    CHECK(DeviceIoControl(h, IOCTL_HID_GET_COLLECTION_DESCRIPTOR, NULL, 0, desc, sizeof desc, &n, NULL) && n == info.DescriptorSize && !memcmp(desc, "HidP KDR", 8));
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, 0x12345678, NULL, 0, NULL, 0, &n, NULL) && GetLastError() == ERROR_INVALID_FUNCTION);
    /* NtDeviceIoControlFile reaches the same requests */
    typedef LONG (WINAPI *ntioctl_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
    ntioctl_t ntioctl = (ntioctl_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
    IO_STATUS_BLOCK iosb;
    CHECK(ntioctl(h, NULL, NULL, NULL, &iosb, IOCTL_HID_GET_COLLECTION_INFORMATION, NULL, 0, &info, sizeof info) == 0 && iosb.Status == 0 && iosb.Information == sizeof info);
    CHECK(ntioctl(h, NULL, NULL, NULL, &iosb, IOCTL_HID_GET_COLLECTION_DESCRIPTOR, NULL, 0, desc, 8) == (LONG)0xC0000206);   /* STATUS_INVALID_BUFFER_SIZE */
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(INVALID_HANDLE_VALUE, IOCTL_HID_GET_COLLECTION_INFORMATION, NULL, 0, &info, sizeof info, &n, NULL) && GetLastError() == ERROR_INVALID_HANDLE);

    /* a handle without access cannot read or transfer reports */
    BYTE r[16] = { 0 };
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(kh, r, 5, &n, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    r[0] = 0;
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetFeature(h, r, 5) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(kh);

    /* HidD_GetNumInputBuffers / HidD_SetNumInputBuffers (per handle; 2..512) */
    ULONG nb = 0;
    CHECK(HidD_GetNumInputBuffers(h, &nb) && nb == 32);
    CHECK(HidD_SetNumInputBuffers(h, 64) && HidD_GetNumInputBuffers(h, &nb) && nb == 64);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_SetNumInputBuffers(h, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_SetNumInputBuffers(h, 513) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetNumInputBuffers(file, &nb) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* HidD_GetConfiguration / HidD_SetConfiguration: { cookie, HID_DRIVER_CONFIG }, the input queue length */
    HMODULE hid = GetModuleHandleA("hid.dll");
    BOOLEAN (WINAPI *pGetConfiguration)(HANDLE, HIDD_CONFIGURATION *, ULONG) = (void *)GetProcAddress(hid, "HidD_GetConfiguration");
    BOOLEAN (WINAPI *pSetConfiguration)(HANDLE, HIDD_CONFIGURATION *, ULONG) = (void *)GetProcAddress(hid, "HidD_SetConfiguration");
    BOOLEAN (WINAPI *pGetMsGenreDescriptor)(HANDLE, void *, ULONG) = (void *)GetProcAddress(hid, "HidD_GetMsGenreDescriptor");
    ULONG (WINAPI *pHello)(char *, ULONG) = (void *)GetProcAddress(hid, "HidD_Hello");
    CHECK(pGetConfiguration && pSetConfiguration && pGetMsGenreDescriptor && pHello);
    HIDD_CONFIGURATION cfg;
    memset(&cfg, 0xcc, sizeof cfg);
    CHECK(pGetConfiguration(h, &cfg, sizeof cfg) && cfg.size == 8 && cfg.RingBufferSize == 64);
    cfg.RingBufferSize = 16;
    CHECK(pSetConfiguration(h, &cfg, sizeof cfg) && HidD_GetNumInputBuffers(h, &nb) && nb == 16);
    cfg.RingBufferSize = 1;
    SetLastError(0xdeadbeef);
    CHECK(!pSetConfiguration(h, &cfg, sizeof cfg) && GetLastError() == ERROR_INVALID_PARAMETER && HidD_GetNumInputBuffers(h, &nb) && nb == 16);
    SetLastError(0xdeadbeef);
    CHECK(!pGetConfiguration(h, &cfg, sizeof cfg - 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!pSetConfiguration(h, &cfg, sizeof cfg + 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* only what HidD_GetConfiguration filled: a structure without its cookie, or with a wrong driver config size, is refused */
    HIDD_CONFIGURATION raw = { NULL, 8, 32 };
    SetLastError(0xdeadbeef);
    CHECK(!pSetConfiguration(h, &raw, sizeof raw) && GetLastError() == ERROR_INVALID_PARAMETER && HidD_GetNumInputBuffers(h, &nb) && nb == 16);
    CHECK(pGetConfiguration(h, &cfg, sizeof cfg) && cfg.cookie != NULL);
    cfg.size = 4; cfg.RingBufferSize = 32;
    SetLastError(0xdeadbeef);
    CHECK(!pSetConfiguration(h, &cfg, sizeof cfg) && GetLastError() == ERROR_INVALID_PARAMETER && HidD_GetNumInputBuffers(h, &nb) && nb == 16);
    cfg.size = 8;
    CHECK(pSetConfiguration(h, &cfg, sizeof cfg) && HidD_GetNumInputBuffers(h, &nb) && nb == 32);
    CHECK(HidD_SetNumInputBuffers(h, 16));
    SetLastError(0xdeadbeef);
    CHECK(!pGetConfiguration(file, &cfg, sizeof cfg) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!pGetConfiguration(INVALID_HANDLE_VALUE, &cfg, sizeof cfg) && GetLastError() == ERROR_INVALID_HANDLE);
    HID_DRIVER_CONFIG dc;
    CHECK(DeviceIoControl(h, IOCTL_HID_GET_DRIVER_CONFIG, NULL, 0, &dc, sizeof dc, &n, NULL) && n == sizeof dc && dc.RingBufferSize == 16);
    SetLastError(0xdeadbeef);
    CHECK(!DeviceIoControl(h, IOCTL_HID_GET_DRIVER_CONFIG, NULL, 0, &dc, 4, &n, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

    /* HidD_GetMsGenreDescriptor: hidraw cannot reach Microsoft OS descriptors */
    SetLastError(0xdeadbeef);
    CHECK(!pGetMsGenreDescriptor(h, s, sizeof s) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0xdeadbeef);
    CHECK(!pGetMsGenreDescriptor(file, s, sizeof s) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* HidD_Hello: "Hello\n" with its NUL, truncated and terminated in a short buffer */
    char hb[16];
    memset(hb, 'x', sizeof hb);
    CHECK(pHello(hb, sizeof hb) == 7 && !strcmp(hb, "Hello\n") && hb[7] == 'x');
    memset(hb, 'x', sizeof hb);
    CHECK(pHello(hb, 3) == 7 && !strcmp(hb, "He") && hb[3] == 'x');
    CHECK(pHello(NULL, 0) == 7);
    CloseHandle(h);
    CloseHandle(file);
}

/* report I/O on the gamepad (overlapped) and the keyboard collections (synchronous) */
static void test_reports(void)
{
    HANDLE h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    OVERLAPPED ov = { 0 }, wov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE r[16], out[2] = { 0, 0x5A };
    DWORD n = 0;

    /* ReadFile pends until a report comes; WriteFile sends an output report (the device answers it) */
    memset(r, 0xcc, sizeof r);
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, r, sizeof r, NULL, &ov) && GetLastError() == ERROR_IO_PENDING);
    CHECK(WriteFile(h, out, 2, &n, &wov) && n == 2);
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(h, &ov, &n, FALSE) && n == 5);
    CHECK(r[0] == 0 && r[1] == 0x5A && r[2] == 0x81 && r[3] == 0x7F && r[4] == 0x03 && r[5] == 0xcc);
    /* failures: a buffer below InputReportByteLength, a short or unknown output report */
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, r, 4, NULL, &ov) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(h, out, 1, &n, &wov) && GetLastError() == ERROR_INVALID_PARAMETER);
    BYTE bad[2] = { 7, 0 };
    SetLastError(0xdeadbeef);
    CHECK(!WriteFile(h, bad, 2, &n, &wov) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* HidD_SetOutputReport: the same report through IOCTL_HID_SET_OUTPUT_REPORT (write() on old kernels;
     * the fake socket has no ioctls) */
    out[1] = 0x11;
    SetLastError(0xdeadbeef);
    BOOL ok = HidD_SetOutputReport(h, out, 2);
    CHECK(ok || GetLastError() == ERROR_INVALID_FUNCTION);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_SetOutputReport(h, out, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetInputReport(h, r, 4) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* the input ring: 2 buffers keep the newest two of three reports */
    CHECK(HidD_SetNumInputBuffers(h, 2));
    Sleep(200);
    CHECK(HidD_FlushQueue(h));
    for (int i = 0; i < 3; i++) { out[1] = (BYTE)(0x31 + i); CHECK(WriteFile(h, out, 2, &n, &wov)); }
    Sleep(300);
    CHECK(ReadFile(h, r, 5, &n, &ov) && n == 5 && r[1] == 0x32);
    CHECK(ReadFile(h, r, 5, &n, &ov) && n == 5 && r[1] == 0x33);

    /* HidD_FlushQueue drops what is queued; the next read pends and CancelIoEx ends it */
    out[1] = 0x41; CHECK(WriteFile(h, out, 2, &n, &wov));
    Sleep(200);
    CHECK(HidD_FlushQueue(h));
    ResetEvent(ov.hEvent);
    SetLastError(0xdeadbeef);
    CHECK(!ReadFile(h, r, 5, NULL, &ov) && GetLastError() == ERROR_IO_PENDING);
    CHECK(CancelIoEx(h, &ov));
    SetLastError(0xdeadbeef);
    CHECK(!GetOverlappedResult(h, &ov, &n, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    SetLastError(0xdeadbeef);
    CHECK(!CancelIoEx(h, &ov) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_FlushQueue(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);

    /* HidD_GetFeature/SetFeature: the report ID and length are checked before the device is asked */
    BYTE f[8] = { 9 };
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetFeature(h, f, 5) && GetLastError() == ERROR_INVALID_PARAMETER);
    f[0] = 0;
    SetLastError(0xdeadbeef);
    CHECK(!HidD_SetFeature(h, f, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetFeature(h, f, 0) && GetLastError() == ERROR_INVALID_USER_BUFFER);
    CloseHandle(h);

    /* the keyboard collections share one hidraw node: each handle sees only its collection's reports */
    HANDLE k = CreateFileW(kbd_path, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(k != INVALID_HANDLE_VALUE);
    memset(r, 0, sizeof r);
    CHECK(ReadFile(k, r, sizeof r, &n, NULL) && n == 5 && r[0] == 1 && r[1] == 2 && r[2] == 4 && r[3] == 5 && r[4] == 0);
    PHIDP_PREPARSED_DATA pp;
    CHECK(HidD_GetPreparsedData(k, &pp));
    HIDP_CAPS caps;
    CHECK(HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS && caps.UsagePage == 1 && caps.Usage == 6 && caps.InputReportByteLength == 5 && caps.FeatureReportByteLength == 0);
    CHECK(caps.NumberInputButtonCaps == 2 && caps.NumberInputDataIndices == 8 + 0x66);
    /* HidP_GetUsages: a modifier bit and two array keys */
    USAGE u[8]; ULONG nu = 8;
    CHECK(HidP_GetUsages(HidP_Input, HID_USAGE_PAGE_KEYBOARD, 0, u, &nu, pp, (char *)r, 5) == HIDP_STATUS_SUCCESS && nu == 3);
    CHECK(u[0] == 0xE1 && u[1] == 4 && u[2] == 5);
    nu = 1;
    CHECK(HidP_GetUsages(HidP_Input, HID_USAGE_PAGE_KEYBOARD, 0, u, &nu, pp, (char *)r, 5) == HIDP_STATUS_BUFFER_TOO_SMALL && nu == 3);
    nu = 8;
    CHECK(HidP_GetUsages(HidP_Input, HID_USAGE_PAGE_LED, 0, u, &nu, pp, (char *)r, 5) == HIDP_STATUS_USAGE_NOT_FOUND);
    /* HidP_SetUsages/UnsetUsages on an array: free slots fill in order */
    USAGE one = 4; ULONG cnt = 1;
    CHECK(HidP_UnsetUsages(HidP_Input, HID_USAGE_PAGE_KEYBOARD, 0, &one, &cnt, pp, (char *)r, 5) == HIDP_STATUS_SUCCESS && r[2] == 0 && r[3] == 5);
    CHECK(HidP_UnsetUsages(HidP_Input, HID_USAGE_PAGE_KEYBOARD, 0, &one, &cnt, pp, (char *)r, 5) == HIDP_STATUS_BUTTON_NOT_PRESSED);
    USAGE two[2] = { 6, 7 }; cnt = 2;
    CHECK(HidP_SetUsages(HidP_Input, HID_USAGE_PAGE_KEYBOARD, 0, two, &cnt, pp, (char *)r, 5) == HIDP_STATUS_SUCCESS && r[2] == 6 && r[3] == 5 && r[4] == 7);
    one = 8; cnt = 1;
    CHECK(HidP_SetUsages(HidP_Input, HID_USAGE_PAGE_KEYBOARD, 0, &one, &cnt, pp, (char *)r, 5) == HIDP_STATUS_BUFFER_TOO_SMALL);
    HidD_FreePreparsedData(pp);
    CloseHandle(k);

    HANDLE c = CreateFileW(cc_path, GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE);
    memset(r, 0, sizeof r);
    CHECK(ReadFile(c, r, sizeof r, &n, NULL) && n == 2 && r[0] == 2 && r[1] == 5);
    CHECK(HidD_GetPreparsedData(c, &pp));
    CHECK(HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS && caps.UsagePage == 0x0C && caps.Usage == 1 && caps.InputReportByteLength == 2 && caps.FeatureReportByteLength == 3);
    /* HidP_GetUsagesEx: usage and page */
    USAGE_AND_PAGE up[4]; nu = 4;
    CHECK(HidP_GetUsagesEx(HidP_Input, 0, up, &nu, pp, (char *)r, 2) == HIDP_STATUS_SUCCESS && nu == 2);
    CHECK(up[0].UsagePage == 0x0C && up[1].UsagePage == 0x0C && ((up[0].Usage == 0xE9 && up[1].Usage == 0xE2) || (up[0].Usage == 0xE2 && up[1].Usage == 0xE9)));
    nu = 4;
    CHECK(HidP_GetUsagesEx(HidP_Input, 0, up, &nu, pp, (char *)r, 3) == HIDP_STATUS_INVALID_REPORT_LENGTH);
    /* the keyboard's report ID is not this collection's */
    BYTE kr[2] = { 1, 0 };
    nu = 4;
    CHECK(HidP_GetUsagesEx(HidP_Input, 0, up, &nu, pp, (char *)kr, 2) == HIDP_STATUS_INCOMPATIBLE_REPORT_ID);
    HidD_FreePreparsedData(pp);
    /* a feature report of this collection reaches the device (HIDIOCGFEATURE; the fake socket has no ioctls) */
    BYTE f3[3] = { 3 };
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetFeature(c, f3, 3) && (GetLastError() == ERROR_ACCESS_DENIED || GetLastError() == ERROR_INVALID_FUNCTION));
    CloseHandle(c);
}

/* a synchronous ReadFile with no report coming ends by CancelSynchronousIo / CancelIoEx from another thread with
 * ERROR_OPERATION_ABORTED (bug: nothing but input or an unplug ended it; a thread stuck there held up the exit) */
struct sync_read { HANDLE h; BOOL ok; DWORD err; };
static DWORD WINAPI sync_read_thread(void *p)
{
    struct sync_read *s = p;
    BYTE r[16]; DWORD n = 0;
    SetLastError(0xdeadbeef);
    s->ok = ReadFile(s->h, r, sizeof r, &n, NULL);
    s->err = GetLastError();
    return 0;
}
static void test_sync_read_cancel(void)
{
    HANDLE h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    Sleep(100);
    CHECK(HidD_FlushQueue(h));
    for (int how = 0; how < 2; how++) {
        struct sync_read s = { h, TRUE, 0 };
        HANDLE t = CreateThread(NULL, 0, sync_read_thread, &s, 0, NULL);
        CHECK(WaitForSingleObject(t, 300) == WAIT_TIMEOUT);   /* blocked in the read */
        if (how == 0) CHECK(CancelSynchronousIo(t));
        else CHECK(CancelIoEx(h, NULL));
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0);
        CHECK(!s.ok && s.err == ERROR_OPERATION_ABORTED);
        SetLastError(0xdeadbeef);
        CHECK(!CancelSynchronousIo(t) && GetLastError() == ERROR_NOT_FOUND);   /* nothing left to cancel */
        CloseHandle(t);
    }
    /* the handle still reads: a report after the cancels */
    BYTE out[2] = { 0, 0x66 }, r[16]; DWORD n = 0;
    CHECK(WriteFile(h, out, 2, &n, NULL) && n == 2);
    CHECK(ReadFile(h, r, sizeof r, &n, NULL) && n == 5 && r[1] == 0x66);
    CloseHandle(h);
}

/* ------------------------------------------------------------------ HidP_* on the gamepad's preparsed data */

/* rev-821: the exit of the issuing thread cancels its overlapped read, except on a handle bound to a completion port */
static DWORD CALLBACK issue_and_exit(void *ov)
{
    static BYTE r[2][16];
    OVERLAPPED *o = ov;
    return ReadFile(*(HANDLE *)(o + 1), r[o->Offset & 1], sizeof r[0], NULL, o) ? 0 : GetLastError();
}
static void test_thread_exit_cancel(void)
{
    struct { OVERLAPPED o; HANDLE h; } a = { { 0 } }, b = { { 0 } };
    a.h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    b.h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(a.h != INVALID_HANDLE_VALUE && b.h != INVALID_HANDLE_VALUE);
    HANDLE port = CreateIoCompletionPort(b.h, NULL, 5, 0);
    CHECK(port != NULL);
    CHECK(HidD_FlushQueue(a.h) && HidD_FlushQueue(b.h));
    a.o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); b.o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); b.o.Offset = 1;
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, issue_and_exit, &a, 0, NULL);
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ERROR_IO_PENDING);
    CloseHandle(t);
    CHECK(WaitForSingleObject(a.o.hEvent, 3000) == WAIT_OBJECT_0 && a.o.Internal == 0xC0000120 /* STATUS_CANCELLED */);
    t = CreateThread(NULL, 0, issue_and_exit, &b, 0, NULL);
    CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == ERROR_IO_PENDING);
    CloseHandle(t);
    CHECK(WaitForSingleObject(b.o.hEvent, 300) == WAIT_TIMEOUT && b.o.Internal == STATUS_PENDING);
    CHECK(CancelIoEx(b.h, &b.o) && WaitForSingleObject(b.o.hEvent, 3000) == WAIT_OBJECT_0 && b.o.Internal == 0xC0000120);
    CloseHandle(a.o.hEvent); CloseHandle(b.o.hEvent);
    CloseHandle(a.h); CloseHandle(b.h); CloseHandle(port);
}

static void test_hidp(void)
{
    HANDLE h = CreateFileW(pad_path, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    PHIDP_PREPARSED_DATA pp;
    CHECK(HidD_GetPreparsedData(h, &pp));
    CloseHandle(h);
    char junk[256] = { 0 };

    /* HidP_GetCaps */
    HIDP_CAPS caps;
    CHECK(HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS);
    CHECK(caps.Usage == HID_USAGE_GENERIC_GAMEPAD && caps.UsagePage == HID_USAGE_PAGE_GENERIC);
    CHECK(caps.InputReportByteLength == 5 && caps.OutputReportByteLength == 2 && caps.FeatureReportByteLength == 5);
    CHECK(caps.NumberLinkCollectionNodes == 1);
    CHECK(caps.NumberInputButtonCaps == 1 && caps.NumberInputValueCaps == 3 && caps.NumberInputDataIndices == 11);
    CHECK(caps.NumberOutputButtonCaps == 1 && caps.NumberOutputValueCaps == 0 && caps.NumberOutputDataIndices == 4);
    CHECK(caps.NumberFeatureButtonCaps == 0 && caps.NumberFeatureValueCaps == 1 && caps.NumberFeatureDataIndices == 1);
    CHECK(HidP_GetCaps((PHIDP_PREPARSED_DATA)junk, &caps) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    CHECK(HidP_GetCaps(NULL, &caps) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    CHECK(HidP_GetCaps((PHIDP_PREPARSED_DATA)(intptr_t)-1, &caps) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    CHECK(HidP_GetCaps(pp, NULL) == (NTSTATUS)0xC000000D);
    {
        ULONG uv = 0; LONG sv = 0;
        CHECK(HidP_GetUsageValue(HidP_Input, 1, 0, 0x30, &uv, pp, NULL, 5) == HIDP_STATUS_INVALID_REPORT_LENGTH);
        CHECK(HidP_GetUsageValue(HidP_Input, 1, 0, 0x30, NULL, pp, junk, 5) == (NTSTATUS)0xC000000D);
        CHECK(HidP_GetScaledUsageValue(HidP_Input, 1, 0, 0x30, &sv, pp, NULL, 5) == HIDP_STATUS_INVALID_REPORT_LENGTH);
        CHECK(HidP_GetScaledUsageValue(HidP_Input, 1, 0, 0x30, NULL, pp, junk, 5) == (NTSTATUS)0xC000000D);
    }

    /* HidP_GetButtonCaps */
    HIDP_BUTTON_CAPS bc[4]; USHORT n = 4;
    CHECK(HidP_GetButtonCaps(HidP_Input, bc, &n, pp) == HIDP_STATUS_SUCCESS && n == 1);
    CHECK(bc[0].UsagePage == HID_USAGE_PAGE_BUTTON && bc[0].IsRange && bc[0].Range.UsageMin == 1 && bc[0].Range.UsageMax == 8);
    CHECK(bc[0].Range.DataIndexMin == 0 && bc[0].Range.DataIndexMax == 7 && bc[0].IsAbsolute && bc[0].ReportID == 0 && bc[0].BitField == 2);
    CHECK(bc[0].LinkCollection == 0 && bc[0].LinkUsagePage == 1 && bc[0].LinkUsage == 5);
    n = 0;
    CHECK(HidP_GetButtonCaps(HidP_Input, bc, &n, pp) == HIDP_STATUS_BUFFER_TOO_SMALL);
    n = 4;
    CHECK(HidP_GetButtonCaps(HidP_Feature, bc, &n, pp) == HIDP_STATUS_USAGE_NOT_FOUND && n == 0);
    n = 4;
    CHECK(HidP_GetButtonCaps(HidP_Feature + 1, bc, &n, pp) == HIDP_STATUS_INVALID_REPORT_TYPE);
    /* HidP_GetSpecificButtonCaps */
    n = 4;
    CHECK(HidP_GetSpecificButtonCaps(HidP_Output, HID_USAGE_PAGE_LED, 0, 3, bc, &n, pp) == HIDP_STATUS_SUCCESS && n == 1 && bc[0].Range.UsageMin == 1 && bc[0].Range.UsageMax == 4);
    n = 4;
    CHECK(HidP_GetSpecificButtonCaps(HidP_Output, HID_USAGE_PAGE_LED, 0, 9, bc, &n, pp) == HIDP_STATUS_USAGE_NOT_FOUND);

    /* HidP_GetValueCaps: the variable usages of one main item come last-declared first (Y before X) */
    HIDP_VALUE_CAPS vc[4]; n = 4;
    CHECK(HidP_GetValueCaps(HidP_Input, vc, &n, pp) == HIDP_STATUS_SUCCESS && n == 3);
    CHECK(vc[0].NotRange.Usage == HID_USAGE_GENERIC_Y && vc[0].NotRange.DataIndex == 8 && vc[0].BitSize == 8 && vc[0].ReportCount == 1);
    CHECK(vc[0].LogicalMin == -127 && vc[0].LogicalMax == 127 && !vc[0].IsRange && !vc[0].HasNull);
    CHECK(vc[1].NotRange.Usage == HID_USAGE_GENERIC_X && vc[1].NotRange.DataIndex == 9);
    CHECK(vc[2].NotRange.Usage == HID_USAGE_GENERIC_HATSWITCH && vc[2].NotRange.DataIndex == 10 && vc[2].HasNull && vc[2].BitSize == 4);
    CHECK(vc[2].PhysicalMin == 0 && vc[2].PhysicalMax == 315 && vc[2].Units == 0x14 && vc[2].LogicalMax == 7);
    n = 1;
    CHECK(HidP_GetValueCaps(HidP_Input, vc, &n, pp) == HIDP_STATUS_BUFFER_TOO_SMALL);
    n = 4;
    CHECK(HidP_GetValueCaps(HidP_Input, vc, &n, (PHIDP_PREPARSED_DATA)junk) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    /* HidP_GetSpecificValueCaps */
    n = 4;
    CHECK(HidP_GetSpecificValueCaps(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, vc, &n, pp) == HIDP_STATUS_SUCCESS && n == 1 && vc[0].NotRange.Usage == HID_USAGE_GENERIC_X);
    n = 4;
    CHECK(HidP_GetSpecificValueCaps(HidP_Feature, 0xFF00, 0, 1, vc, &n, pp) == HIDP_STATUS_SUCCESS && n == 1 && vc[0].ReportCount == 4 && vc[0].BitSize == 8);
    n = 4;
    CHECK(HidP_GetSpecificValueCaps(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Z, vc, &n, pp) == HIDP_STATUS_USAGE_NOT_FOUND);

    /* HidP_GetLinkCollectionNodes */
    HIDP_LINK_COLLECTION_NODE nodes[2]; ULONG nn = 2;
    CHECK(HidP_GetLinkCollectionNodes(nodes, &nn, pp) == HIDP_STATUS_SUCCESS && nn == 1);
    CHECK(nodes[0].LinkUsage == 5 && nodes[0].LinkUsagePage == 1 && nodes[0].CollectionType == 1 && nodes[0].Parent == 0 && nodes[0].NumberOfChildren == 0);
    nn = 0;
    CHECK(HidP_GetLinkCollectionNodes(nodes, &nn, pp) == HIDP_STATUS_BUFFER_TOO_SMALL && nn == 1);

    /* a report: buttons 2,4,5,7, X -127, Y 127, hat 3 */
    char r[5] = { 0, 0x5A, (char)0x81, 0x7F, 0x03 };
    ULONG v; LONG sv;
    /* HidP_GetUsageValue / HidP_GetScaledUsageValue */
    CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, &v, pp, r, 5) == HIDP_STATUS_SUCCESS && v == 0x81);
    CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Y, &v, pp, r, 5) == HIDP_STATUS_SUCCESS && v == 0x7F);
    CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, &v, pp, r, 4) == HIDP_STATUS_INVALID_REPORT_LENGTH);
    CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_RZ, &v, pp, r, 5) == HIDP_STATUS_USAGE_NOT_FOUND);
    CHECK(HidP_GetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, &sv, pp, r, 5) == HIDP_STATUS_SUCCESS && sv == -127);
    CHECK(HidP_GetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_HATSWITCH, &sv, pp, r, 5) == HIDP_STATUS_SUCCESS && sv == 135);
    r[4] = 0x0F;   /* the hat's null state (HasNull=1 -> Win11 26100 returns HIDP_STATUS_NULL) */
    CHECK(HidP_GetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_HATSWITCH, &sv, pp, r, 5) == HIDP_STATUS_NULL && sv == 0);
    r[4] = 0x03;
    /* HidP_GetUsages (buttons) */
    USAGE u[8]; ULONG nu = 8;
    CHECK(HidP_GetUsages(HidP_Input, HID_USAGE_PAGE_BUTTON, 0, u, &nu, pp, r, 5) == HIDP_STATUS_SUCCESS && nu == 4);
    CHECK(u[0] == 2 && u[1] == 4 && u[2] == 5 && u[3] == 7);
    nu = 8;
    CHECK(HidP_GetUsages(HidP_Input, HID_USAGE_PAGE_BUTTON, 0, u, &nu, (PHIDP_PREPARSED_DATA)junk, r, 5) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    /* HidP_MaxUsageListLength / HidP_MaxDataListLength */
    CHECK(HidP_MaxUsageListLength(HidP_Input, 0, pp) == 8);
    CHECK(HidP_MaxUsageListLength(HidP_Input, HID_USAGE_PAGE_CONSUMER, pp) == 0);
    CHECK(HidP_MaxUsageListLength(HidP_Output, HID_USAGE_PAGE_LED, pp) == 4);
    CHECK(HidP_MaxDataListLength(HidP_Input, pp) == 11);
    CHECK(HidP_MaxDataListLength(HidP_Input, (PHIDP_PREPARSED_DATA)junk) == 0);

    /* HidP_GetData: buttons by data index, then Y, X, hat */
    char d[5] = { 0, 0x03, 0x10, 0x20, 0x02 };
    HIDP_DATA data[16]; ULONG nd = 16;
    CHECK(HidP_GetData(HidP_Input, data, &nd, pp, d, 5) == HIDP_STATUS_SUCCESS && nd == 5);
    CHECK(data[0].DataIndex == 0 && data[0].On && data[1].DataIndex == 1 && data[1].On);
    CHECK(data[2].DataIndex == 8 && data[2].RawValue == 0x20 && data[3].DataIndex == 9 && data[3].RawValue == 0x10 && data[4].DataIndex == 10 && data[4].RawValue == 2);
    nd = 2;
    CHECK(HidP_GetData(HidP_Input, data, &nd, pp, d, 5) == HIDP_STATUS_BUFFER_TOO_SMALL && nd == 5);
    /* HidP_SetData */
    HIDP_DATA set[2] = { { 9, 0, { 0x33 } }, { 2, 0, { 1 } } }; nd = 2;
    CHECK(HidP_SetData(HidP_Input, set, &nd, pp, d, 5) == HIDP_STATUS_SUCCESS && nd == 2 && d[2] == 0x33 && d[1] == 0x07);
    HIDP_DATA unknown = { 50, 0, { 1 } }; nd = 1;
    CHECK(HidP_SetData(HidP_Input, &unknown, &nd, pp, d, 5) == HIDP_STATUS_REPORT_DOES_NOT_EXIST && nd == 0);
    HIDP_DATA off = { 5, 0, { 0 } }; nd = 1;
    CHECK(HidP_SetData(HidP_Input, &off, &nd, pp, d, 5) == HIDP_STATUS_BUTTON_NOT_PRESSED && nd == 0);

    /* HidP_InitializeReportForID */
    char o[2] = { 0x55, 0x55 };
    CHECK(HidP_InitializeReportForID(HidP_Output, 0, pp, o, 2) == HIDP_STATUS_SUCCESS && o[0] == 0 && o[1] == 0);
    CHECK(HidP_InitializeReportForID(HidP_Output, 5, pp, o, 2) == HIDP_STATUS_REPORT_DOES_NOT_EXIST);
    CHECK(HidP_InitializeReportForID(HidP_Output, 0, pp, o, 3) == HIDP_STATUS_INVALID_REPORT_LENGTH);
    CHECK(HidP_InitializeReportForID(HidP_Output, 0, (PHIDP_PREPARSED_DATA)junk, o, 2) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    /* HidP_SetUsages / HidP_UnsetUsages on the LED bitfield */
    USAGE leds[2] = { 1, 3 }; ULONG cnt = 2;
    CHECK(HidP_SetUsages(HidP_Output, HID_USAGE_PAGE_LED, 0, leds, &cnt, pp, o, 2) == HIDP_STATUS_SUCCESS && o[1] == 0x05);
    cnt = 1;
    CHECK(HidP_UnsetUsages(HidP_Output, HID_USAGE_PAGE_LED, 0, &leds[1], &cnt, pp, o, 2) == HIDP_STATUS_SUCCESS && o[1] == 0x01);
    CHECK(HidP_UnsetUsages(HidP_Output, HID_USAGE_PAGE_LED, 0, &leds[1], &cnt, pp, o, 2) == HIDP_STATUS_BUTTON_NOT_PRESSED);
    USAGE nine = 9;
    CHECK(HidP_SetUsages(HidP_Output, HID_USAGE_PAGE_LED, 0, &nine, &cnt, pp, o, 2) == HIDP_STATUS_USAGE_NOT_FOUND);

    /* HidP_SetUsageValue / HidP_SetScaledUsageValue */
    char w[5] = { 0 };
    CHECK(HidP_SetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Y, 0x42, pp, w, 5) == HIDP_STATUS_SUCCESS && w[3] == 0x42);
    CHECK(HidP_SetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Z, 1, pp, w, 5) == HIDP_STATUS_USAGE_NOT_FOUND);
    CHECK(HidP_SetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, -5, pp, w, 5) == HIDP_STATUS_SUCCESS && (BYTE)w[2] == 0xFB);
    CHECK(HidP_SetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_HATSWITCH, 90, pp, w, 5) == HIDP_STATUS_SUCCESS && (w[4] & 0x0F) == 2);
    CHECK(HidP_GetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, &sv, pp, w, 5) == HIDP_STATUS_SUCCESS && sv == -5);
    CHECK(HidP_SetScaledUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, 1, pp, w, 0) == HIDP_STATUS_INVALID_REPORT_LENGTH);
    /* HidP_SetUsageValueArray / HidP_GetUsageValueArray on the 4-byte vendor feature */
    char fr[5] = { 0 }, vals[4] = { 0x10, 0x20, 0x30, 0x40 }, back[4] = { 0 };
    CHECK(HidP_SetUsageValueArray(HidP_Feature, 0xFF00, 0, 1, vals, 4, pp, fr, 5) == HIDP_STATUS_SUCCESS && !memcmp(fr + 1, vals, 4));
    CHECK(HidP_GetUsageValueArray(HidP_Feature, 0xFF00, 0, 1, back, 4, pp, fr, 5) == HIDP_STATUS_SUCCESS && !memcmp(back, vals, 4));
    CHECK(HidP_GetUsageValueArray(HidP_Feature, 0xFF00, 0, 1, back, 3, pp, fr, 5) == HIDP_STATUS_BUFFER_TOO_SMALL);
    CHECK(HidP_SetUsageValueArray(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, vals, 4, pp, w, 5) == HIDP_STATUS_NOT_VALUE_ARRAY);
    CHECK(HidP_GetUsageValueArray(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, back, 4, pp, w, 5) == HIDP_STATUS_NOT_VALUE_ARRAY);
    /* HidP_SetData on a value array */
    HIDP_DATA arr = { 0, 0, { 1 } }; nd = 1;
    CHECK(HidP_SetData(HidP_Feature, &arr, &nd, pp, fr, 5) == HIDP_STATUS_IS_VALUE_ARRAY && nd == 0);

    /* HidP_UsageListDifference */
    USAGE prev[4] = { 1, 2, 3, 0 }, cur[4] = { 2, 4, 0, 0 }, brk[4], mk[4];
    CHECK(HidP_UsageListDifference(prev, cur, brk, mk, 4) == HIDP_STATUS_SUCCESS);
    CHECK(brk[0] == 1 && brk[1] == 3 && brk[2] == 0 && mk[0] == 4 && mk[1] == 0);
    CHECK(HidP_UsageListDifference(prev, prev, brk, mk, 4) == HIDP_STATUS_SUCCESS && brk[0] == 0 && mk[0] == 0);

    /* HidP_GetExtendedAttributes: the vendor feature value (data index 0) follows the reserved global item
     * 0xC (C5 2A); the input items before it have none */
    struct { HIDP_EXTENDED_ATTRIBUTES a; HIDP_UNKNOWN_TOKEN more[4]; } ext;
    ULONG el = sizeof ext;
    memset(&ext, 0xcc, sizeof ext);
    CHECK(HidP_GetExtendedAttributes(HidP_Feature, 0, pp, &ext.a, &el) == HIDP_STATUS_SUCCESS);
    CHECK(ext.a.NumGlobalUnknowns == 1 && ext.a.GlobalUnknowns == (HIDP_UNKNOWN_TOKEN *)ext.a.Data);   /* pack(4): Data at 4 + pointer */
    CHECK(ext.a.GlobalUnknowns[0].Token == 0xC4 && ext.a.GlobalUnknowns[0].BitField == 0x2A);
    el = sizeof ext;
    CHECK(HidP_GetExtendedAttributes(HidP_Input, 8, pp, &ext.a, &el) == HIDP_STATUS_SUCCESS && ext.a.NumGlobalUnknowns == 0);
    el = sizeof ext;
    CHECK(HidP_GetExtendedAttributes(HidP_Input, 11, pp, &ext.a, &el) == HIDP_STATUS_DATA_INDEX_NOT_FOUND);
    CHECK(HidP_GetExtendedAttributes(HidP_Feature, 1, pp, &ext.a, &el) == HIDP_STATUS_DATA_INDEX_NOT_FOUND);
    CHECK(HidP_GetExtendedAttributes(3, 0, pp, &ext.a, &el) == HIDP_STATUS_INVALID_REPORT_TYPE);
    CHECK(HidP_GetExtendedAttributes(HidP_Feature, 0, (PHIDP_PREPARSED_DATA)junk, &ext.a, &el) == HIDP_STATUS_INVALID_PREPARSED_DATA);
    el = offsetof(HIDP_EXTENDED_ATTRIBUTES, Data);   /* the header only: the token does not fit */
    CHECK(HidP_GetExtendedAttributes(HidP_Feature, 0, pp, &ext.a, &el) == HIDP_STATUS_BUFFER_TOO_SMALL && ext.a.NumGlobalUnknowns == 1);
    el = 2;
    CHECK(HidP_GetExtendedAttributes(HidP_Feature, 0, pp, &ext.a, &el) == HIDP_STATUS_BUFFER_TOO_SMALL);
    HidD_FreePreparsedData(pp);
}

/* ------------------------------------------------------------------ HidP_Translate*ToI8042ScanCodes */

static BYTE scan[64];
static ULONG nscan, ncalls;
static void *scan_ctx;
static BOOLEAN insert_cdecl(PVOID ctx, PCHAR codes, ULONG len)
{
    scan_ctx = ctx;
    for (ULONG i = 0; i < len && nscan < sizeof scan; i++) scan[nscan++] = (BYTE)codes[i];
    ncalls++;
    return TRUE;
}
static BOOLEAN WINAPI insert_stdcall(PVOID ctx, PCHAR codes, ULONG len) { return insert_cdecl(ctx, codes, len); }
static BOOLEAN insert_refuse(PVOID ctx, PCHAR codes, ULONG len) { insert_cdecl(ctx, codes, len); return FALSE; }

/* translates one usage; 1 when the scan codes are the expected ones */
static int xlate(USAGE u, HIDP_KEYBOARD_DIRECTION dir, HIDP_KEYBOARD_MODIFIER_STATE *m, const char *want_hex)
{
    BYTE want[32]; ULONG nw = 0;
    for (const char *p = want_hex; *p; ) {
        if (*p == ' ') { p++; continue; }
        unsigned v; sscanf(p, "%2x", &v); want[nw++] = (BYTE)v; p += 2;
    }
    nscan = 0;
    USAGE list[2] = { u, 0 };
    if (HidP_TranslateUsagesToI8042ScanCodes(list, 2, dir, m, insert_cdecl, &nscan) != HIDP_STATUS_SUCCESS) return 0;
    return nscan == nw && !memcmp(scan, want, nw);
}

static void test_i8042(void)
{
    HIDP_KEYBOARD_MODIFIER_STATE m = { .ul = 0 };
    const HIDP_KEYBOARD_DIRECTION MAKE = HidP_Keyboard_Make, BRK = HidP_Keyboard_Break;
    /* plain and extended keys: break = make | 0x80 */
    CHECK(xlate(0x04, MAKE, &m, "1e") && xlate(0x04, BRK, &m, "9e"));                 /* A */
    CHECK(xlate(0x28, MAKE, &m, "1c") && xlate(0x58, MAKE, &m, "e01c") && xlate(0x58, BRK, &m, "e09c"));   /* Enter, keypad Enter */
    CHECK(xlate(0x45, MAKE, &m, "58") && xlate(0x65, MAKE, &m, "e05d") && xlate(0x64, MAKE, &m, "56"));
    CHECK(xlate(0x7f, MAKE, &m, "e020") && xlate(0x87, MAKE, &m, "73"));              /* Mute, International1 */
    CHECK(xlate(0x90, MAKE, &m, "f2") && xlate(0x90, BRK, &m, ""));                    /* LANG1: make only */
    CHECK(scan_ctx == &nscan);
    /* modifiers set and clear their bits */
    CHECK(xlate(0xE1, MAKE, &m, "2a") && m.LeftShift && m.ul == 0x02);
    CHECK(xlate(0xE7, MAKE, &m, "e05c") && m.RigthGUI);
    CHECK(xlate(0xE7, BRK, &m, "e0dc") && !m.RigthGUI);
    CHECK(xlate(0xE6, MAKE, &m, "e038") && m.RightAlt && xlate(0xE6, BRK, &m, "e0b8") && !m.RightAlt);
    /* navigation keys with Shift down: the fake shift is released around them */
    CHECK(xlate(0x52, MAKE, &m, "e0aa e048") && xlate(0x52, BRK, &m, "e0c8 e02a"));    /* Up */
    CHECK(xlate(0x54, MAKE, &m, "e0aa e035") && xlate(0x54, BRK, &m, "e0b5 e02a"));    /* keypad / */
    CHECK(xlate(0x46, MAKE, &m, "e037") && xlate(0x46, BRK, &m, "e0b7"));              /* Print Screen with Shift */
    CHECK(xlate(0xE1, BRK, &m, "aa") && m.ul == 0);
    CHECK(xlate(0x52, MAKE, &m, "e048") && xlate(0x52, BRK, &m, "e0c8"));
    CHECK(xlate(0x54, MAKE, &m, "e035"));
    /* Num Lock toggles on make; navigation keys then come with a fake shift press */
    CHECK(xlate(0x53, MAKE, &m, "45") && m.NumLock && xlate(0x53, BRK, &m, "c5") && m.NumLock);
    CHECK(xlate(0x4A, MAKE, &m, "e02a e047") && xlate(0x4A, BRK, &m, "e0c7 e0aa"));    /* Home */
    CHECK(xlate(0x54, MAKE, &m, "e035"));                                               /* keypad / takes none */
    CHECK(xlate(0x5F, MAKE, &m, "47"));                                                 /* keypad 7 */
    CHECK(xlate(0x53, MAKE, &m, "45") && !m.NumLock);
    CHECK(xlate(0x39, MAKE, &m, "3a") && m.CapsLock && xlate(0x39, MAKE, &m, "3a") && !m.CapsLock);
    CHECK(xlate(0x47, MAKE, &m, "46") && m.ScollLock && xlate(0x47, BRK, &m, "c6") && m.ScollLock);
    m.ul = 0;
    /* Print Screen and Pause */
    CHECK(xlate(0x46, MAKE, &m, "e02a e037") && xlate(0x46, BRK, &m, "e0b7 e0aa"));
    CHECK(xlate(0xE2, MAKE, &m, "38") && xlate(0x46, MAKE, &m, "54") && xlate(0x46, BRK, &m, "d4") && xlate(0xE2, BRK, &m, "b8"));   /* Alt: SysRq */
    CHECK(xlate(0x48, MAKE, &m, "e11d45") && xlate(0x48, BRK, &m, "e19dc5"));
    CHECK(xlate(0xE0, MAKE, &m, "1d") && xlate(0x48, MAKE, &m, "e046e0c6") && xlate(0xE0, BRK, &m, "9d"));   /* Ctrl: Break */
    /* a list: one call per key, up to the first zero */
    USAGE keys[4] = { 0x04, 0x05, 0, 0x06 };
    nscan = ncalls = 0;
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(keys, 4, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_SUCCESS && ncalls == 2 && nscan == 2 && scan[0] == 0x1e && scan[1] == 0x30);
    nscan = ncalls = 0;
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(keys, 1, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_SUCCESS && ncalls == 1);
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(keys, 0, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_SUCCESS);
    /* a callback that returns FALSE (it could not take the codes) ends the list */
    nscan = ncalls = 0;
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(keys, 2, MAKE, &m, insert_refuse, NULL) == HIDP_STATUS_SUCCESS && ncalls == 1 && nscan == 1 && scan[0] == 0x1e);
    /* a stdcall callback works as well (hidpi.h names no convention) */
    nscan = 0;
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(keys, 2, BRK, &m, (PHIDP_INSERT_SCANCODES)insert_stdcall, NULL) == HIDP_STATUS_SUCCESS && nscan == 2 && scan[0] == 0x9e && scan[1] == 0xb0);
    /* usages without a scan code */
    USAGE bad[3] = { 0x04, 0x01, 0x05 };
    nscan = ncalls = 0;
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(bad, 3, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_I8042_TRANS_UNKNOWN && ncalls == 1);
    USAGE bad2[1] = { 0xE8 };
    CHECK(HidP_TranslateUsagesToI8042ScanCodes(bad2, 1, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_I8042_TRANS_UNKNOWN);

    /* HidP_TranslateUsageAndPagesToI8042ScanCodes: keyboard and consumer pages */
    NTSTATUS (WINAPI *pPages)(USAGE_AND_PAGE *, ULONG, HIDP_KEYBOARD_DIRECTION, HIDP_KEYBOARD_MODIFIER_STATE *, PHIDP_INSERT_SCANCODES, PVOID) =
        (void *)GetProcAddress(GetModuleHandleA("hid.dll"), "HidP_TranslateUsageAndPagesToI8042ScanCodes");
    CHECK(pPages != NULL);
    if (pPages) {
        USAGE_AND_PAGE up[3] = { { 0x04, 0x07 }, { 0xE9, 0x0C }, { 0, 0 } };
        nscan = 0;
        CHECK(pPages(up, 3, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_SUCCESS && nscan == 3 && scan[0] == 0x1e && scan[1] == 0xe0 && scan[2] == 0x30);
        USAGE_AND_PAGE other[1] = { { 0x01, 0x09 } };   /* button page */
        CHECK(pPages(other, 1, MAKE, &m, insert_cdecl, NULL) == HIDP_STATUS_I8042_TRANS_UNKNOWN);
    }
}

/* ------------------------------------------------------------------ winusb.dll */

static void test_winusb(void)
{
    HMODULE w = LoadLibraryA("winusb.dll");
    CHECK(w != NULL);
    if (!w) return;
#define WU(name) __typeof__(&name) p##name = (__typeof__(&name))GetProcAddress(w, #name); CHECK(p##name != NULL)
    WU(WinUsb_Initialize); WU(WinUsb_Free); WU(WinUsb_ReadPipe); WU(WinUsb_ControlTransfer); WU(WinUsb_QueryPipe);
    WU(WinUsb_GetDescriptor); WU(WinUsb_ParseDescriptors); WU(WinUsb_ParseConfigurationDescriptor);
    WU(WinUsb_AbortPipe); WU(WinUsb_FlushPipe); WU(WinUsb_ResetPipe); WU(WinUsb_GetAssociatedInterface);
    WU(WinUsb_GetCurrentAlternateSetting); WU(WinUsb_SetCurrentAlternateSetting); WU(WinUsb_GetOverlappedResult);
    WU(WinUsb_GetPipePolicy); WU(WinUsb_SetPipePolicy); WU(WinUsb_GetPowerPolicy); WU(WinUsb_SetPowerPolicy);
    WU(WinUsb_QueryDeviceInformation); WU(WinUsb_QueryInterfaceSettings); WU(WinUsb_WritePipe);
#undef WU
    if (!pWinUsb_Initialize || !pWinUsb_ParseConfigurationDescriptor || !pWinUsb_ParseDescriptors || !pWinUsb_ControlTransfer) return;

    /* WinUsb_Initialize: no device Titania lists is bound to WinUSB. The documentation does not say what a failed call
     * leaves in its output parameters; Titania gives them a defined value (no handle, 0 bytes), so a program that
     * ignores the result does not go on with an uninitialised handle or length. In/out lengths stay as they were. */
    WINUSB_INTERFACE_HANDLE ih = (WINUSB_INTERFACE_HANDLE)0x1234;
    HANDLE h = CreateFileW(pad_path, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_Initialize(h, &ih) && GetLastError() == ERROR_INVALID_FUNCTION && ih == NULL);
    CloseHandle(h);
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_Initialize(INVALID_HANDLE_VALUE, &ih) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_Initialize(NULL, &ih) && GetLastError() == ERROR_INVALID_HANDLE);
    /* so no interface handle exists */
    ih = (WINUSB_INTERFACE_HANDLE)0x1234;
    UCHAR buf[64]; ULONG got = 0xdead;
    SetLastError(0xdeadbeef);
    CHECK(pWinUsb_Free(NULL) == TRUE); /* Win11 26100: WinUsb_Free(NULL) returns TRUE */
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_ReadPipe(ih, 0x81, buf, sizeof buf, &got, NULL) && GetLastError() == ERROR_INVALID_HANDLE && got == 0);
    got = 0xdead;
    WINUSB_SETUP_PACKET sp = { 0x80, 6, 0x100, 0, 18 };
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_ControlTransfer(ih, sp, buf, 18, &got, NULL) && GetLastError() == ERROR_INVALID_HANDLE && got == 0);
    got = 0xdead;
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_GetDescriptor(ih, 1, 0, 0, buf, sizeof buf, &got) && GetLastError() == ERROR_INVALID_HANDLE && got == 0);
    got = 0xdead;
    SetLastError(0xdeadbeef);
    CHECK(!pWinUsb_AbortPipe(ih, 0x81) && GetLastError() == ERROR_INVALID_HANDLE);
    {   /* every other call on an interface handle fails the same way */
        WINUSB_INTERFACE_HANDLE assoc = (WINUSB_INTERFACE_HANDLE)0x5678;
        USB_INTERFACE_DESCRIPTOR ifd; WINUSB_PIPE_INFORMATION pi; UCHAR alt = 0x77; ULONG len = sizeof buf; OVERLAPPED ov = { 0 }; DWORD n = 0xdead;
        memset(&ifd, 0x55, sizeof ifd);
        BOOL r[16]; DWORD e[16]; int k = 0;
#define WU_FAILS(call) (SetLastError(0xdeadbeef), r[k] = call, e[k++] = GetLastError())
        WU_FAILS(pWinUsb_Free(ih));
        WU_FAILS(pWinUsb_FlushPipe(ih, 0x81));
        WU_FAILS(pWinUsb_ResetPipe(ih, 0x81));
        WU_FAILS(pWinUsb_GetAssociatedInterface(ih, 0, &assoc));
        WU_FAILS(pWinUsb_GetCurrentAlternateSetting(ih, &alt));
        WU_FAILS(pWinUsb_SetCurrentAlternateSetting(ih, 1));
        WU_FAILS(pWinUsb_GetOverlappedResult(ih, &ov, &n, FALSE));
        WU_FAILS(pWinUsb_GetPipePolicy(ih, 0x81, 1 /* SHORT_PACKET_TERMINATE */, &len, buf));
        WU_FAILS(pWinUsb_SetPipePolicy(ih, 0x81, 1, 1, buf));
        WU_FAILS(pWinUsb_GetPowerPolicy(ih, 0x81 /* AUTO_SUSPEND */, &len, buf));
        WU_FAILS(pWinUsb_SetPowerPolicy(ih, 0x81, 1, buf));
        WU_FAILS(pWinUsb_QueryDeviceInformation(ih, 1 /* DEVICE_SPEED */, &len, buf));
        WU_FAILS(pWinUsb_QueryInterfaceSettings(ih, 0, &ifd));
        WU_FAILS(pWinUsb_QueryPipe(ih, 0, 0, &pi));
        WU_FAILS(pWinUsb_WritePipe(ih, 0x01, buf, 8, &got, NULL));
#undef WU_FAILS
        for (int i = 0; i < k; i++) CHECK(!r[i] && e[i] == ERROR_INVALID_HANDLE);
        CHECK(assoc == NULL && alt == 0x77 && n == 0xdead && len == sizeof buf && ifd.bLength == 0x55 && got == 0);
    }

    /* the descriptor parsers: configuration 1 with interface 0 (HID, alt 0 and 1) and interface 1 (vendor) */
    static const BYTE cd[] = {
        9, 2, 50, 0, 2, 1, 0, 0x80, 50,
        9, 4, 0, 0, 1, 3, 0, 0, 0,          7, 5, 0x81, 3, 8, 0, 4,
        9, 4, 0, 1, 1, 3, 1, 1, 0,          7, 5, 0x81, 3, 16, 0, 1,
        9, 4, 1, 0, 0, 0xff, 0x5d, 1, 0,
    };
    BYTE cfgbuf[sizeof cd + 16];
    memcpy(cfgbuf, cd, sizeof cd);
    memset(cfgbuf + sizeof cd, 4, 16);   /* past wTotalLength: never looked at */
    PUSB_CONFIGURATION_DESCRIPTOR c = (PUSB_CONFIGURATION_DESCRIPTOR)cfgbuf;
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, c, -1, -1, -1, -1, -1) == (PUSB_INTERFACE_DESCRIPTOR)(cfgbuf + 9));
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, c, 0, 1, -1, -1, -1) == (PUSB_INTERFACE_DESCRIPTOR)(cfgbuf + 25));
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, c, -1, -1, 0xff, 0x5d, 1) == (PUSB_INTERFACE_DESCRIPTOR)(cfgbuf + 41));
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, cfgbuf + 25, 0, -1, -1, -1, -1) == (PUSB_INTERFACE_DESCRIPTOR)(cfgbuf + 25));
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, cfgbuf + 34, 0, -1, -1, -1, -1) == NULL);
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, c, 2, -1, -1, -1, -1) == NULL);
    CHECK(pWinUsb_ParseConfigurationDescriptor(c, c, -1, -1, 8, -1, -1) == NULL);
    CHECK(pWinUsb_ParseDescriptors(cfgbuf, sizeof cd, cfgbuf, USB_ENDPOINT_DESCRIPTOR_TYPE) == (PUSB_COMMON_DESCRIPTOR)(cfgbuf + 18));
    CHECK(pWinUsb_ParseDescriptors(cfgbuf, sizeof cd, cfgbuf + 25, USB_ENDPOINT_DESCRIPTOR_TYPE) == (PUSB_COMMON_DESCRIPTOR)(cfgbuf + 34));
    CHECK(pWinUsb_ParseDescriptors(cfgbuf, sizeof cd, cfgbuf, USB_CONFIGURATION_DESCRIPTOR_TYPE) == (PUSB_COMMON_DESCRIPTOR)cfgbuf);
    CHECK(pWinUsb_ParseDescriptors(cfgbuf, sizeof cd, cfgbuf, USB_STRING_DESCRIPTOR_TYPE) == NULL);
    CHECK(pWinUsb_ParseDescriptors(cfgbuf, 18, cfgbuf, USB_ENDPOINT_DESCRIPTOR_TYPE) == NULL);   /* the endpoint is past the length */
    BYTE zero[8] = { 0, 2, 8, 0, 0, 0, 0, 0 };   /* a descriptor of length 0 ends the walk */
    CHECK(pWinUsb_ParseDescriptors(zero, sizeof zero, zero, USB_INTERFACE_DESCRIPTOR_TYPE) == NULL);
    CHECK(pWinUsb_ParseConfigurationDescriptor((PUSB_CONFIGURATION_DESCRIPTOR)zero, zero, -1, -1, -1, -1, -1) == NULL);
}

/* ------------------------------------------------------------------ hotplug */

static HANDLE arrived, removed;
static WCHAR cb_path[512];
static int cb_count;
static DWORD WINAPI notify_cb(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD size)
{
    (void)h; (void)size;
    CHECK(ctx == (void *)0x1234 && data->FilterType == CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE);
    CHECK(IsEqualGUID(&data->u.DeviceInterface.ClassGuid, &hid_guid));
    wcscpy(cb_path, data->u.DeviceInterface.SymbolicLink);
    cb_count++;
    SetEvent(action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL ? arrived : removed);
    return ERROR_SUCCESS;
}
static int wm_arrival, wm_removal, wm_unreg_self;
static HDEVNOTIFY wm_self_dn;
static WCHAR wm_path[512];
static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DEVICECHANGE && (wp == DBT_DEVICEARRIVAL || wp == DBT_DEVICEREMOVECOMPLETE)) {
        DEV_BROADCAST_DEVICEINTERFACE_W *b = (DEV_BROADCAST_DEVICEINTERFACE_W *)lp;
        if (b->dbcc_devicetype == DBT_DEVTYP_DEVICEINTERFACE && IsEqualGUID(&b->dbcc_classguid, &hid_guid)) {
            wcscpy(wm_path, b->dbcc_name);
            if (wp == DBT_DEVICEARRIVAL) wm_arrival++; else wm_removal++;
            if (wm_unreg_self && wm_self_dn) {
                HDEVNOTIFY h = wm_self_dn;
                wm_self_dn = NULL;
                CHECK(UnregisterDeviceNotification(h));
                CHECK(!UnregisterDeviceNotification(h));
            }
        }
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static HCMNOTIFICATION unreg_h1, unreg_h2;
static HANDLE unreg_done;
static LONG unreg_cb1_hits, unreg_cb2_hits;
static DWORD WINAPI unreg_cb1(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD size)
{
    (void)ctx; (void)action; (void)data; (void)size;
    InterlockedIncrement(&unreg_cb1_hits);
    /* Self-unregister h1 and unregister later callback h2 from inside h1's callback */
    CHECK(CM_Unregister_Notification(h) == CR_SUCCESS);
    CHECK(CM_Unregister_Notification(h) == CR_INVALID_DATA);
    if (unreg_h2) {
        HCMNOTIFICATION h2 = unreg_h2;
        unreg_h2 = NULL;
        CHECK(CM_Unregister_Notification(h2) == CR_SUCCESS);
    }
    SetEvent(unreg_done);
    return ERROR_SUCCESS;
}
static DWORD WINAPI unreg_cb2(HCMNOTIFICATION h, void *ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD size)
{
    (void)h; (void)ctx; (void)action; (void)data; (void)size;
    InterlockedIncrement(&unreg_cb2_hits);
    return ERROR_SUCCESS;
}
/* handle sent messages until *counter is set */
static BOOL pump_wait(int *counter, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while (!*counter && (int)(end - GetTickCount()) > 0) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 50, QS_ALLINPUT);
        MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    return *counter != 0;
}
static void send_cmd(HANDLE pad, BYTE x)
{
    BYTE out[2] = { 0, x }; DWORD n;
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(WriteFile(pad, out, 2, &n, &ov));
    CloseHandle(ov.hEvent);
}
static void test_hotplug(void)
{
    HANDLE pad = CreateFileW(pad_path, GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    arrived = CreateEventW(NULL, FALSE, FALSE, NULL);
    removed = CreateEventW(NULL, FALSE, FALSE, NULL);

    /* CM_Register_Notification */
    CM_NOTIFY_FILTER f = { 0 };
    HCMNOTIFICATION nh = NULL;
    f.cbSize = sizeof f; f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE; f.u.DeviceInterface.ClassGuid = hid_guid;
    CHECK(CM_Register_Notification(&f, (void *)0x1234, notify_cb, &nh) == CR_SUCCESS && nh);
    f.cbSize = 8;
    HCMNOTIFICATION bad = (HCMNOTIFICATION)1;
    CHECK(CM_Register_Notification(&f, NULL, notify_cb, &bad) == CR_INVALID_DATA && !bad);
    /* Win11 / Wine cfgmgr32 conformance: NULL filter returns CR_INVALID_DATA */
    CHECK(CM_Register_Notification(NULL, NULL, notify_cb, &bad) == CR_INVALID_DATA);

    /* RegisterDeviceNotificationW on a window */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = wndproc; wc.lpszClassName = L"hidtest"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"hidtest", L"hid", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    DEV_BROADCAST_DEVICEINTERFACE_W filt = { sizeof filt, DBT_DEVTYP_DEVICEINTERFACE, 0, hid_guid, { 0 } };
    HDEVNOTIFY dn = RegisterDeviceNotificationW(hwnd, &filt, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(dn != NULL);
    DEV_BROADCAST_HDR oem = { sizeof oem, DBT_DEVTYP_OEM, 0 };
    SetLastError(0xdeadbeef);
    CHECK(!RegisterDeviceNotificationW(hwnd, &oem, DEVICE_NOTIFY_WINDOW_HANDLE) && GetLastError() == ERROR_INVALID_DATA);

    /* plug: a vendor device appears */
    send_cmd(pad, 0xAA);
    CHECK(WaitForSingleObject(arrived, 5000) == WAIT_OBJECT_0);
    CHECK(wcsstr(cb_path, L"VID_1209&PID_0001") != NULL);
    if (!wcsstr(cb_path, L"VID_1209&PID_0001")) printf("arrival callback for %ls\n", cb_path);
    CHECK(pump_wait(&wm_arrival, 3000));
    CHECK(wm_arrival == 1 && !_wcsicmp(wm_path, cb_path));
    ULONG len;
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&hid_guid, NULL, 0) == CR_SUCCESS && len == wcslen(pad_path) + wcslen(kbd_path) + wcslen(cc_path) + wcslen(cb_path) + 5);
    HANDLE hp = CreateFileW(cb_path, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    HIDD_ATTRIBUTES a = { sizeof a };
    CHECK(hp != INVALID_HANDLE_VALUE && HidD_GetAttributes(hp, &a) && a.VendorID == 0x1209 && a.ProductID == 1);
    /* Descriptor has 4 individual usages with REPORT_COUNT=2: excess usages must be ignored without USHORT underflow or OOB */
    if (hp != INVALID_HANDLE_VALUE) {
        PHIDP_PREPARSED_DATA vpp = NULL;
        HIDP_CAPS vcaps = { 0 };
        CHECK(HidD_GetPreparsedData(hp, &vpp) && vpp && HidP_GetCaps(vpp, &vcaps) == HIDP_STATUS_SUCCESS);
        CHECK(vcaps.InputReportByteLength == 3 && vcaps.NumberInputValueCaps == 2);
        if (vpp) {
            char vrep[5] = { 0, 0x12, 0x34, (char)0xAA, (char)0xBB };
            ULONG vval = 0;
            CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, &vval, vpp, vrep, 3) == HIDP_STATUS_SUCCESS && vval == 0x12);
            CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Y, &vval, vpp, vrep, 3) == HIDP_STATUS_SUCCESS && vval == 0x34);
            CHECK(HidP_GetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Z, &vval, vpp, vrep, 3) == HIDP_STATUS_USAGE_NOT_FOUND);
            CHECK(HidP_SetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_X, 0x56, vpp, vrep, 3) == HIDP_STATUS_SUCCESS);
            CHECK(HidP_SetUsageValue(HidP_Input, HID_USAGE_PAGE_GENERIC, 0, HID_USAGE_GENERIC_Y, 0x78, vpp, vrep, 3) == HIDP_STATUS_SUCCESS);
            CHECK((BYTE)vrep[1] == 0x56 && (BYTE)vrep[2] == 0x78 && (BYTE)vrep[3] == 0xAA && (BYTE)vrep[4] == 0xBB);
            HidD_FreePreparsedData(vpp);
        }
    }
    CloseHandle(hp);
    /* the hotplugged virtual (uhid) device is root-enumerated, as software HID devices are on Windows */
    BYTE pb[512]; DEVPROPTYPE pt; DEVINST dev, parent; WCHAR id[256];
    len = sizeof pb;
    CHECK(CM_Get_Device_Interface_PropertyW(cb_path, &DEVPKEY_Device_InstanceId, &pt, pb, &len, 0) == CR_SUCCESS);
    CHECK(CM_Locate_DevNodeW(&dev, (WCHAR *)pb, 0) == CR_SUCCESS && CM_Get_Parent(&parent, dev, 0) == CR_SUCCESS);
    CHECK(CM_Get_Device_IDW(parent, id, 256, 0) == CR_SUCCESS && wstarts(id, L"ROOT\\VID_1209&PID_0001\\"));

    /* unplug */
    WCHAR gone[512]; wcscpy(gone, cb_path);
    send_cmd(pad, 0xBB);
    CHECK(WaitForSingleObject(removed, 5000) == WAIT_OBJECT_0);
    CHECK(!_wcsicmp(cb_path, gone));
    CHECK(pump_wait(&wm_removal, 3000));
    CHECK(wm_removal == 1);
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&hid_guid, NULL, 0) == CR_SUCCESS && len == wcslen(pad_path) + wcslen(kbd_path) + wcslen(cc_path) + 4);
    /* a phantom: found with CM_LOCATE_DEVNODE_PHANTOM only, and in the list of all devices */
    CHECK(CM_Locate_DevNodeW(&dev, (WCHAR *)pb, 0) == CR_NO_SUCH_DEVNODE);
    CHECK(CM_Locate_DevNodeW(&dev, (WCHAR *)pb, CM_LOCATE_DEVNODE_PHANTOM) == CR_SUCCESS);
    CHECK(CM_Get_Device_Interface_List_SizeW(&len, (GUID *)&hid_guid, NULL, CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES) == CR_SUCCESS && len == wcslen(pad_path) + wcslen(kbd_path) + wcslen(cc_path) + wcslen(gone) + 5);
    SetLastError(0xdeadbeef);
    CHECK(CreateFileW(gone, 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* CM_Unregister_Notification / UnregisterDeviceNotification */
    CHECK(CM_Unregister_Notification(nh) == CR_SUCCESS);
    CHECK(CM_Unregister_Notification(NULL) == CR_INVALID_DATA);
    CHECK(UnregisterDeviceNotification(dn));
    SetLastError(0xdeadbeef);
    CHECK(!UnregisterDeviceNotification(dn) && GetLastError() == ERROR_INVALID_HANDLE);
    /* after unregistering, nothing more arrives */
    int before = cb_count;
    send_cmd(pad, 0xAA);
    Sleep(800);
    CHECK(cb_count == before && wm_arrival == 1);
    send_cmd(pad, 0xBB);
    Sleep(300);

    /* Unregister-during-callback & WM_DEVICECHANGE self-unregister (no 5s deadlock, no UAF on later callback) */
    unreg_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    unreg_cb1_hits = unreg_cb2_hits = 0;
    f.cbSize = sizeof f; f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE; f.u.DeviceInterface.ClassGuid = hid_guid;
    CHECK(CM_Register_Notification(&f, NULL, unreg_cb1, &unreg_h1) == CR_SUCCESS && unreg_h1);
    CHECK(CM_Register_Notification(&f, NULL, unreg_cb2, &unreg_h2) == CR_SUCCESS && unreg_h2);
    wm_arrival = 0; wm_unreg_self = 1;
    wm_self_dn = RegisterDeviceNotificationW(hwnd, &filt, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(wm_self_dn != NULL);
    DWORD t0 = GetTickCount();
    send_cmd(pad, 0xAA);
    CHECK(pump_wait(&wm_arrival, 3000));
    CHECK(WaitForSingleObject(unreg_done, 3000) == WAIT_OBJECT_0);
    DWORD elapsed = GetTickCount() - t0;
    CHECK(elapsed < 3000);   /* no 5-second SendMessageTimeout deadlock */
    CHECK(unreg_cb1_hits == 1 && unreg_cb2_hits == 0 && wm_self_dn == NULL);
    wm_unreg_self = 0;
    if (unreg_h2) { CM_Unregister_Notification(unreg_h2); unreg_h2 = NULL; }
    CloseHandle(unreg_done);
    send_cmd(pad, 0xBB);
    Sleep(300);

    DestroyWindow(hwnd);
    send_cmd(pad, 0xEE);   /* ends tests/fake_hid.py */
    CloseHandle(pad);
}

/* ------------------------------------------------------------------ a real uhid device (tests/uhid_dev.py) */

static void test_uhid(void)
{
    HDEVINFO set = INVALID_HANDLE_VALUE;
    WCHAR path[512] = { 0 };
    BYTE buf[2048];
    for (int tries = 0; tries < 100 && !path[0]; tries++) {
        set = SetupDiGetClassDevsW(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
        for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, &hid_guid, i, &ifd); i++) {
            SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
            det->cbSize = sizeof *det;
            if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL) && wcsstr(det->DevicePath, L"vid_1209&pid_0002")) wcscpy(path, det->DevicePath);
        }
        SetupDiDestroyDeviceInfoList(set);
        if (!path[0]) Sleep(50);
    }
    CHECK(path[0]);
    if (!path[0]) return;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 40 && h == INVALID_HANDLE_VALUE; tries++) {   /* udev may still be setting permissions */
        h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) Sleep(50);
    }
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) { printf("cannot open %ls: %lu (hidraw permissions? see tests/uhid_dev.py)\n", path, GetLastError()); return; }
    WCHAR s[64];
    CHECK(HidD_GetProductString(h, s, sizeof s) && !wcscmp(s, L"Titania uhid test"));
    PHIDP_PREPARSED_DATA pp;
    HIDP_CAPS caps;
    CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS);
    CHECK(caps.InputReportByteLength == 3 && caps.OutputReportByteLength == 3 && caps.FeatureReportByteLength == 5);
    /* HidD_GetFeature: the device answers report 2 with 2,a,b,c,d */
    BYTE f[5] = { 2 };
    CHECK(HidD_GetFeature(h, f, 5) && f[0] == 2 && f[1] == 0xa && f[2] == 0xb && f[3] == 0xc && f[4] == 0xd);
    /* HidD_SetFeature: the device stores it and returns it on the next get */
    BYTE sf[5] = { 2, 1, 2, 3, 4 };
    CHECK(HidD_SetFeature(h, sf, 5));
    memset(f, 0, sizeof f); f[0] = 2;
    CHECK(HidD_GetFeature(h, f, 5) && !memcmp(f, sf, 5));
    SetLastError(0xdeadbeef);
    CHECK(!HidD_GetFeature(h, f, 4) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* HidD_GetInputReport (GET_REPORT input): 1,0x55,0x66 */
    BYTE in[3] = { 1 };
    CHECK(HidD_GetInputReport(h, in, 3) && in[0] == 1 && in[1] == 0x55 && in[2] == 0x66);
    /* output report through WriteFile; the device echoes it as input report 1 */
    OVERLAPPED ov = { 0 }, wov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BYTE out[3] = { 3, 0x12, 0x34 }, r[3] = { 0 };
    DWORD n;
    ReadFile(h, r, 3, NULL, &ov);
    CHECK(WriteFile(h, out, 3, &n, &wov) && n == 3);
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &n, FALSE) && n == 3);
    CHECK(r[0] == 1 && r[1] == 0x12 && r[2] == 0x34);
    /* HidD_SetOutputReport (SET_REPORT output) */
    out[1] = 0x56;
    ResetEvent(ov.hEvent);
    ReadFile(h, r, 3, NULL, &ov);
    CHECK(HidD_SetOutputReport(h, out, 3));
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0 && GetOverlappedResult(h, &ov, &n, FALSE) && r[1] == 0x56);
    HidD_FreePreparsedData(pp);
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "uhid")) {
        test_uhid();
        if (!fails) printf("HID UHID OK\n");
        return fails;
    }
    test_setupapi();
    if (!pad_path[0] || !kbd_path[0] || !cc_path[0]) { printf("FAIL: fake devices not found\n"); return 1; }
    test_cfgmgr32();
    test_hidd();
    test_reports();
    test_sync_read_cancel();
    test_thread_exit_cancel();
    test_hidp();
    test_i8042();
    test_winusb();
    test_hotplug();
    if (!fails) printf("HID OK\n");
    return fails;
}
