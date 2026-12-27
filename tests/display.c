/* Display devices (src/display.cpp, src/devenum.cpp, user32): EnumDisplayDevices, setupapi monitor and
 * display adapter nodes (EDID in the hardware key), cfgmgr32, QueryDisplayConfig and
 * DisplayConfigGetDeviceInfo, all naming the same monitor. Runs headless on the fake DRM tree of
 * tests/fake_drm.py (TITANIA_DRM_ROOT): one monitor "HEADLESS-1" with a known EDID on PCI 1234:1111.
 * Error values follow Wine's user32 tests (run against Windows). At least one successful and one
 * failing case per function. */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <devguid.h>
#include <ntddvdeo.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* not in mingw-w64's headers (Windows SDK: ntddvdeo.h, Wine's user32 tests) */
DEFINE_GUID(GUID_DEVINTERFACE_MONITOR, 0xe6f07b5f, 0xee97, 0x4a90, 0xb0, 0x76, 0x33, 0xf5, 0x7b, 0xf4, 0xea, 0xa7);
DEFINE_DEVPROPKEY(DEVPROPKEY_MONITOR_GPU_LUID, 0xca085853, 0x16ce, 0x48aa, 0xb1, 0x14, 0xde, 0x9c, 0x72, 0x33, 0x42, 0x23, 1);
DEFINE_DEVPROPKEY(DEVPROPKEY_MONITOR_OUTPUT_ID, 0xca085853, 0x16ce, 0x48aa, 0xb1, 0x14, 0xde, 0x9c, 0x72, 0x33, 0x42, 0x23, 2);

static const LUID tt_luid = { 0x54540001, 0 };
static WCHAR mon_path[256], adapter_path[256], mon_id[256];
static int wstarts(const WCHAR *s, const WCHAR *p) { return !wcsncmp(s, p, wcslen(p)); }
static int wends(const WCHAR *s, const WCHAR *p) { size_t a = wcslen(s), b = wcslen(p); return a >= b && !_wcsicmp(s + a - b, p); }

static void test_enum_display_devices(void)
{
    DISPLAY_DEVICEW dd = { sizeof dd };
    /* the display (adapter output) */
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0));
    CHECK(!wcscmp(dd.DeviceName, L"\\\\.\\DISPLAY1") && dd.DeviceString[0]);
    CHECK((dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) && (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE));
    CHECK(!wcscmp(dd.DeviceID, L"PCI\\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02"));
    CHECK(wstarts(dd.DeviceKey, L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{") && wends(dd.DeviceKey, L"}\\0000"));
    dd.cb = sizeof dd;
    CHECK(!EnumDisplayDevicesW(NULL, 1, &dd, 0));
    /* Win11 26100 (S146-OPEN-11): small cb (0/4) succeeds without writing past cb */
    dd.cb = 4; dd.DeviceName[0] = 0x55;
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0) && dd.DeviceName[0] == 0x55);
    /* the older, shorter structure: no DeviceID/DeviceKey */
    dd.cb = offsetof(DISPLAY_DEVICEW, DeviceID); dd.DeviceID[0] = 0x55;
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0) && dd.DeviceID[0] == 0x55);

    /* the monitor */
    dd.cb = sizeof dd;
    CHECK(EnumDisplayDevicesW(L"\\\\.\\DISPLAY1", 0, &dd, 0));
    CHECK(!wcscmp(dd.DeviceName, L"\\\\.\\DISPLAY1\\Monitor0") && !wcscmp(dd.DeviceString, L"Generic PnP Monitor"));
    CHECK(dd.StateFlags == (DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_ATTACHED));
    CHECK(!wcscmp(dd.DeviceID, L"MONITOR\\TTA1234\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000"));
    CHECK(!wcscmp(dd.DeviceKey, L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000"));
    CHECK(EnumDisplayDevicesW(L"\\\\.\\DISPLAY1", 0, &dd, EDD_GET_DEVICE_INTERFACE_NAME));
    CHECK(wstarts(dd.DeviceID, L"\\\\?\\DISPLAY#TTA1234#5&") && wends(dd.DeviceID, L"#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}"));
    wcscpy(mon_path, dd.DeviceID);
    CHECK(!EnumDisplayDevicesW(L"\\\\.\\DISPLAY1", 1, &dd, 0));
    CHECK(!EnumDisplayDevicesW(L"\\\\.\\DISPLAY9", 0, &dd, 0));

    /* EnumDisplayDevicesA */
    DISPLAY_DEVICEA da = { sizeof da };
    CHECK(EnumDisplayDevicesA(NULL, 0, &da, 0) && !strcmp(da.DeviceName, "\\\\.\\DISPLAY1") && !strcmp(da.DeviceID, "PCI\\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02"));
    CHECK(EnumDisplayDevicesA("\\\\.\\DISPLAY1", 0, &da, 0) && !strcmp(da.DeviceID, "MONITOR\\TTA1234\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000"));
    da.cb = 8; da.DeviceName[4] = 0x55;
    CHECK(EnumDisplayDevicesA(NULL, 0, &da, 0) && da.DeviceName[4] == 0x55);
}

static void test_setupapi(void)
{
    BYTE buf[1024];
    DWORD type, need;
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    SP_DEVINFO_DATA dev = { sizeof dev };
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;

    /* the monitor interface: the path EnumDisplayDevices reported */
    HDEVINFO set = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_MONITOR, NULL, NULL, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    CHECK(set != INVALID_HANDLE_VALUE);
    CHECK(SetupDiEnumDeviceInterfaces(set, NULL, &GUID_DEVINTERFACE_MONITOR, 0, &ifd));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInterfaces(set, NULL, &GUID_DEVINTERFACE_MONITOR, 1, &ifd) && GetLastError() == ERROR_NO_MORE_ITEMS);
    CHECK(SetupDiEnumDeviceInterfaces(set, NULL, &GUID_DEVINTERFACE_MONITOR, 0, &ifd));
    det->cbSize = sizeof *det;
    /* Windows' SetupDiGetDeviceInterfaceDetail lowercases DevicePath (Wine setupapi:devinst check_all_lower_case),
     * while EnumDisplayDevices/CM/DisplayConfig keep the upper-case prefix: compare interface paths without case */
    CHECK(SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, &dev) && !_wcsicmp(det->DevicePath, mon_path));
    CHECK(IsEqualGUID(&dev.ClassGuid, &GUID_DEVCLASS_MONITOR));
    CHECK(SetupDiGetDeviceInstanceIdW(set, &dev, mon_id, 256, NULL) && wstarts(mon_id, L"DISPLAY\\TTA1234\\5&"));
    /* registry properties */
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_HARDWAREID, &type, buf, sizeof buf, NULL) && type == REG_MULTI_SZ && !wcscmp((WCHAR *)buf, L"MONITOR\\TTA1234"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_COMPATIBLEIDS, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"*PNP09FF"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_DEVICEDESC, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"Generic PnP Monitor"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_CLASS, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"Monitor"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_FRIENDLYNAME, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"Titania Mon"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_DRIVER, &type, buf, sizeof buf, NULL) && !_wcsicmp((WCHAR *)buf, L"{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000"));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_LOCATION_INFORMATION, &type, buf, sizeof buf, NULL) && GetLastError() == ERROR_INVALID_DATA);
    /* the monitor's GPU and output, linking it to QueryDisplayConfig's target */
    DEVPROPTYPE pt;
    LUID luid; ULONG out_id;
    CHECK(SetupDiGetDevicePropertyW(set, &dev, &DEVPROPKEY_MONITOR_GPU_LUID, &pt, (BYTE *)&luid, sizeof luid, &need, 0));
    CHECK(pt == DEVPROP_TYPE_UINT64 && need == 8 && luid.LowPart == tt_luid.LowPart && luid.HighPart == tt_luid.HighPart);
    CHECK(SetupDiGetDevicePropertyW(set, &dev, &DEVPROPKEY_MONITOR_OUTPUT_ID, &pt, (BYTE *)&out_id, sizeof out_id, NULL, 0) && pt == DEVPROP_TYPE_UINT32 && out_id == 0);
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDevicePropertyW(set, &dev, &DEVPROPKEY_MONITOR_GPU_LUID, &pt, (BYTE *)&luid, 4, &need, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 8);
    /* SetupDiOpenDevRegKey: the EDID in the hardware key */
    HKEY key = SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
    CHECK(key != INVALID_HANDLE_VALUE);
    BYTE edid[256]; DWORD len = sizeof edid;
    CHECK(!RegQueryValueExW(key, L"EDID", NULL, &type, edid, &len) && type == REG_BINARY && len == 128);
    CHECK(edid[0] == 0 && edid[1] == 0xff && edid[8] == 0x52 && edid[9] == 0x81 && edid[10] == 0x34 && edid[11] == 0x12);
    BYTE sum = 0; for (int i = 0; i < 128; i++) sum += edid[i];
    CHECK(sum == 0);
    RegCloseKey(key);
    SetLastError(0xdeadbeef);
    CHECK(SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0, 4, KEY_READ) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_FLAGS);
    SetupDiDestroyDeviceInfoList(set);

    /* the display adapter: class Display, PCI IDs, its interface */
    set = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, NULL, NULL, DIGCF_PRESENT);
    CHECK(SetupDiEnumDeviceInfo(set, 0, &dev));
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiEnumDeviceInfo(set, 1, &dev) && GetLastError() == ERROR_NO_MORE_ITEMS);
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_HARDWAREID, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"PCI\\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_COMPATIBLEIDS, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"PCI\\VEN_1234&DEV_1111&REV_02"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_CLASS, &type, buf, sizeof buf, NULL) && !wcscmp((WCHAR *)buf, L"Display"));
    CHECK(SetupDiGetDeviceRegistryPropertyW(set, &dev, SPDRP_DEVICEDESC, &type, buf, sizeof buf, NULL) && ((WCHAR *)buf)[0]);
    SetupDiDestroyDeviceInfoList(set);
    set = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_DISPLAY_ADAPTER, NULL, NULL, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    CHECK(SetupDiEnumDeviceInterfaces(set, NULL, &GUID_DEVINTERFACE_DISPLAY_ADAPTER, 0, &ifd));
    det->cbSize = sizeof *det;
    CHECK(SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL));
    CHECK(wstarts(det->DevicePath, L"\\\\?\\pci#ven_1234&dev_1111&subsys_11001af4&rev_02#3&") && wends(det->DevicePath, L"#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}"));
    wcscpy(adapter_path, det->DevicePath);
    SP_DEVICE_INTERFACE_DATA alias = { sizeof alias };
    SetLastError(0xdeadbeef);
    CHECK(!SetupDiGetDeviceInterfaceAlias(set, &ifd, &GUID_DEVINTERFACE_MONITOR, &alias) && GetLastError() == ERROR_NO_SUCH_DEVICE_INTERFACE);
    SetupDiDestroyDeviceInfoList(set);

    /* cfgmgr32: monitor -> adapter -> root; the interface list */
    DEVINST dn, parent, root;
    WCHAR id[256];
    CHECK(CM_Locate_DevNodeW(&dn, mon_id, 0) == CR_SUCCESS);
    CHECK(CM_Get_Parent(&parent, dn, 0) == CR_SUCCESS && CM_Get_Device_IDW(parent, id, 256, 0) == CR_SUCCESS && wstarts(id, L"PCI\\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02\\"));
    CHECK(CM_Get_Parent(&root, parent, 0) == CR_SUCCESS && CM_Get_Device_IDW(root, id, 256, 0) == CR_SUCCESS && !wcscmp(id, L"HTREE\\ROOT\\0"));
    ULONG size;
    WCHAR list[1024];
    CHECK(CM_Get_Device_Interface_List_SizeW(&size, (GUID *)&GUID_DEVINTERFACE_MONITOR, NULL, 0) == CR_SUCCESS && size == wcslen(mon_path) + 2);
    CHECK(CM_Get_Device_Interface_ListW((GUID *)&GUID_DEVINTERFACE_MONITOR, NULL, list, size, 0) == CR_SUCCESS && !wcscmp(list, mon_path));
    CHECK(CM_Get_Device_Interface_ListW((GUID *)&GUID_DEVINTERFACE_MONITOR, NULL, list, size - 1, 0) == CR_BUFFER_SMALL);
    ULONG plen = sizeof buf;
    CHECK(CM_Get_Device_Interface_PropertyW(mon_path, &DEVPKEY_Device_InstanceId, &pt, buf, &plen, 0) == CR_SUCCESS && !wcscmp((WCHAR *)buf, mon_id));
    plen = sizeof buf;
    CHECK(CM_Get_Device_Interface_PropertyW(mon_path, &DEVPKEY_DeviceInterface_ClassGuid, &pt, buf, &plen, 0) == CR_SUCCESS && IsEqualGUID((GUID *)buf, &GUID_DEVINTERFACE_MONITOR));
}

static void test_display_config(void)
{
    UINT32 np = 100, nm = 100;
    /* GetDisplayConfigBufferSizes */
    CHECK(GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) == ERROR_SUCCESS && np == 1 && nm == 2);
    CHECK(GetDisplayConfigBufferSizes(QDC_ALL_PATHS | QDC_VIRTUAL_MODE_AWARE, &np, &nm) == ERROR_SUCCESS && np == 1);
    np = 100;
    CHECK(GetDisplayConfigBufferSizes(QDC_ALL_PATHS, &np, NULL) == ERROR_INVALID_PARAMETER && np == 100);
    CHECK(GetDisplayConfigBufferSizes(0, &np, &nm) == ERROR_INVALID_PARAMETER && np == 0);

    /* QueryDisplayConfig */
    DISPLAYCONFIG_PATH_INFO pi[4];
    DISPLAYCONFIG_MODE_INFO mi[8];
    DISPLAYCONFIG_TOPOLOGY_ID topo = 0xff;
    np = 4; nm = 8;
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS && np == 1 && nm == 2);
    CHECK(pi[0].flags & DISPLAYCONFIG_PATH_ACTIVE);
    CHECK(pi[0].sourceInfo.adapterId.LowPart == tt_luid.LowPart && pi[0].sourceInfo.id == 0 && pi[0].sourceInfo.modeInfoIdx == 0);
    CHECK(pi[0].targetInfo.id == 0 && pi[0].targetInfo.modeInfoIdx == 1 && pi[0].targetInfo.targetAvailable);
    CHECK(pi[0].targetInfo.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_OTHER);   /* "HEADLESS" is no known connector type */
    CHECK(pi[0].targetInfo.refreshRate.Numerator == 60000 && pi[0].targetInfo.refreshRate.Denominator == 1000);
    CHECK(pi[0].targetInfo.rotation == DISPLAYCONFIG_ROTATION_IDENTITY && pi[0].targetInfo.scanLineOrdering == DISPLAYCONFIG_SCANLINE_ORDERING_PROGRESSIVE);
    CHECK(mi[0].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE && mi[0].sourceMode.width == 1920 && mi[0].sourceMode.height == 1080);
    CHECK(mi[0].sourceMode.position.x == 0 && mi[0].sourceMode.position.y == 0 && mi[0].sourceMode.pixelFormat == DISPLAYCONFIG_PIXELFORMAT_32BPP);
    DISPLAYCONFIG_VIDEO_SIGNAL_INFO *sig = &mi[1].targetMode.targetVideoSignalInfo;
    CHECK(mi[1].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_TARGET && sig->activeSize.cx == 1920 && sig->activeSize.cy == 1080);
    CHECK(sig->totalSize.cx == 2200 && sig->totalSize.cy == 1125 && sig->pixelRate == 148500000);   /* the EDID's timing */
    CHECK(sig->vSyncFreq.Numerator == 60000 && sig->vSyncFreq.Denominator == 1000);
    /* virtual-mode aware: source mode index in the upper half, no clone group */
    np = 4; nm = 8;
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_MODE_AWARE, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS);
    CHECK(pi[0].sourceInfo.cloneGroupId == DISPLAYCONFIG_PATH_CLONE_GROUP_INVALID && pi[0].sourceInfo.sourceModeInfoIdx == 0);
    CHECK(pi[0].targetInfo.targetModeInfoIdx == 1 && (pi[0].flags & DISPLAYCONFIG_PATH_SUPPORT_VIRTUAL_MODE));
    /* the current topology */
    np = 4; nm = 8;
    CHECK(QueryDisplayConfig(QDC_DATABASE_CURRENT, &np, pi, &nm, mi, &topo) == ERROR_SUCCESS && topo == DISPLAYCONFIG_TOPOLOGY_EXTERNAL);
    /* failures (Windows' answers) */
    CHECK(QueryDisplayConfig(QDC_ALL_PATHS, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    np = 0; nm = 1;
    CHECK(QueryDisplayConfig(QDC_ALL_PATHS, &np, pi, &nm, mi, NULL) == ERROR_INVALID_PARAMETER && np == 0 && nm == 1);
    np = 1; nm = 1;
    CHECK(QueryDisplayConfig(QDC_ALL_PATHS, &np, pi, &nm, mi, NULL) == ERROR_INSUFFICIENT_BUFFER && np == 1 && nm == 1);
    np = 4; nm = 8;
    CHECK(QueryDisplayConfig(QDC_ALL_PATHS, &np, pi, &nm, mi, &topo) == ERROR_INVALID_PARAMETER);
    CHECK(QueryDisplayConfig(QDC_DATABASE_CURRENT, &np, pi, &nm, mi, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(QueryDisplayConfig(0xff, &np, pi, &nm, mi, NULL) == ERROR_INVALID_PARAMETER);

    /* DisplayConfigGetDeviceInfo */
    DISPLAYCONFIG_SOURCE_DEVICE_NAME sn = { { DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof sn, tt_luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&sn.header) == ERROR_SUCCESS && !wcscmp(sn.viewGdiDeviceName, L"\\\\.\\DISPLAY1"));
    DISPLAYCONFIG_TARGET_DEVICE_NAME tn = { { DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof tn, tt_luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&tn.header) == ERROR_SUCCESS);
    CHECK(tn.flags.friendlyNameFromEdid && tn.flags.edidIdsValid && !tn.flags.friendlyNameForced);
    CHECK(tn.edidManufactureId == 0x8152 && tn.edidProductCodeId == 0x1234 && tn.connectorInstance == 1);   /* EDID bytes 8-9 read little-endian */
    CHECK(!wcscmp(tn.monitorFriendlyDeviceName, L"Titania Mon") && !wcscmp(tn.monitorDevicePath, mon_path));
    CHECK(tn.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_OTHER);
    DISPLAYCONFIG_TARGET_PREFERRED_MODE pm = { { DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_PREFERRED_MODE, sizeof pm, tt_luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&pm.header) == ERROR_SUCCESS && pm.width == 1920 && pm.height == 1080);
    CHECK(pm.targetMode.targetVideoSignalInfo.pixelRate == 148500000 && pm.targetMode.targetVideoSignalInfo.totalSize.cx == 2200);
    DISPLAYCONFIG_ADAPTER_NAME an = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME, sizeof an, tt_luid, ~0u } };
    WCHAR arrival_path[256];
    wcscpy(arrival_path, adapter_path);
    WCHAR *ap_guid = wcsrchr(arrival_path, L'#');
    if (ap_guid) wcscpy(ap_guid, L"#{1ca05180-a699-450a-9a0c-de4fbe3ddd89}");
    CHECK(DisplayConfigGetDeviceInfo(&an.header) == ERROR_SUCCESS && !_wcsicmp(an.adapterDevicePath, arrival_path));
    DISPLAYCONFIG_TARGET_BASE_TYPE bt = { { DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_BASE_TYPE, sizeof bt, tt_luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&bt.header) == ERROR_SUCCESS && bt.baseOutputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_OTHER);
    DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO ci = { { DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO, sizeof ci, tt_luid, 0 } };
    CHECK(DisplayConfigGetDeviceInfo(&ci.header) == ERROR_SUCCESS && !ci.advancedColorSupported && ci.bitsPerColorChannel == 8);
    struct { DISPLAYCONFIG_DEVICE_INFO_HEADER header; ULONG level; } sdr = { { 11 /* GET_SDR_WHITE_LEVEL */, sizeof sdr, tt_luid, 0 }, 0 };
    CHECK(DisplayConfigGetDeviceInfo(&sdr.header) == ERROR_SUCCESS && sdr.level == 1000);
    /* failures */
    CHECK(DisplayConfigGetDeviceInfo(NULL) == ERROR_GEN_FAILURE);
    sn.header.size = 0;
    CHECK(DisplayConfigGetDeviceInfo(&sn.header) == ERROR_GEN_FAILURE);
    sn.header.size = sizeof sn.header;
    CHECK(DisplayConfigGetDeviceInfo(&sn.header) == ERROR_INVALID_PARAMETER);
    sn.header.size = sizeof sn - 1;
    CHECK(DisplayConfigGetDeviceInfo(&sn.header) == ERROR_INVALID_PARAMETER);
    sn.header.size = sizeof sn; sn.header.type = 0xffff;
    CHECK(DisplayConfigGetDeviceInfo(&sn.header) == ERROR_INVALID_PARAMETER);
    sn.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME; sn.header.adapterId.LowPart = 0xffff; sn.header.adapterId.HighPart = 0xffff;
    CHECK(DisplayConfigGetDeviceInfo(&sn.header) == ERROR_GEN_FAILURE);
    tn.header.id = 5;
    CHECK(DisplayConfigGetDeviceInfo(&tn.header) == ERROR_INVALID_PARAMETER);

    /* D3DKMT names the same adapter and source */
    struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } kmt = { L"\\\\.\\DISPLAY1" };
    LONG (WINAPI *open_gdi)(void *) = (LONG (WINAPI *)(void *))GetProcAddress(LoadLibraryA("gdi32.dll"), "D3DKMTOpenAdapterFromGdiDisplayName");
    CHECK(open_gdi && open_gdi(&kmt) == 0 && kmt.AdapterLuid.LowPart == tt_luid.LowPart && kmt.VidPnSourceId == pi[0].sourceInfo.id);

    /* DisplayConfigSetDeviceInfo */
    {
        CHECK(DisplayConfigSetDeviceInfo(NULL) == ERROR_GEN_FAILURE);   /* Windows 10.0.26100 */
        DISPLAYCONFIG_SET_TARGET_PERSISTENCE tp = { { DISPLAYCONFIG_DEVICE_INFO_SET_TARGET_PERSISTENCE, sizeof tp, tt_luid, 0 } };
        tp.bootPersistenceOn = 1;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_SUCCESS);
        tp.bootPersistenceOn = 0;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_SUCCESS);
        /* reserved bit rejected */
        tp.value = 2;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);
        /* size / adapter / id / unknown-type / bad-pointer checks */
        tp.value = 0; tp.header.size = sizeof tp.header - 1;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);
        tp.header.size = sizeof tp.header;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);
        tp.header.size = sizeof tp + 4;   /* oversized rejected (exact size required) */
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);
        tp.header.size = 0xFFFFFFFFu;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);
        CHECK(DisplayConfigSetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)(ULONG_PTR)0x1000) == ERROR_NOACCESS);
        /* page-boundary truncated packet: 20-byte readable header before an inaccessible guard page */
        {
            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(pg != NULL);
            if (pg) {
                DWORD oldp = 0;
                CHECK(VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp));
                DISPLAYCONFIG_DEVICE_INFO_HEADER *edge = (DISPLAYCONFIG_DEVICE_INFO_HEADER *)(pg + 4096 - sizeof(DISPLAYCONFIG_DEVICE_INFO_HEADER));
                edge->type = DISPLAYCONFIG_DEVICE_INFO_SET_TARGET_PERSISTENCE;
                edge->size = sizeof(DISPLAYCONFIG_SET_TARGET_PERSISTENCE);
                edge->adapterId = tt_luid;
                edge->id = 0;
                CHECK(DisplayConfigSetDeviceInfo(edge) == ERROR_NOACCESS);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
        tp.header.size = sizeof tp; tp.header.adapterId.LowPart = 0xffff;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_GEN_FAILURE);
        tp.header.adapterId = tt_luid; tp.header.id = 9;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);
        tp.header.id = 0; tp.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;
        CHECK(DisplayConfigSetDeviceInfo(&tp.header) == ERROR_INVALID_PARAMETER);

        /* SET_SUPPORT_VIRTUAL_RESOLUTION round-trips through GET_SUPPORT_VIRTUAL_RESOLUTION */
        DISPLAYCONFIG_SUPPORT_VIRTUAL_RESOLUTION vr_set = { { DISPLAYCONFIG_DEVICE_INFO_SET_SUPPORT_VIRTUAL_RESOLUTION, sizeof vr_set, tt_luid, 0 } };
        DISPLAYCONFIG_SUPPORT_VIRTUAL_RESOLUTION vr_get = { { DISPLAYCONFIG_DEVICE_INFO_GET_SUPPORT_VIRTUAL_RESOLUTION, sizeof vr_get, tt_luid, 0 } };
        vr_set.disableMonitorVirtualResolution = 1;
        CHECK(DisplayConfigSetDeviceInfo(&vr_set.header) == ERROR_SUCCESS);
        CHECK(DisplayConfigGetDeviceInfo(&vr_get.header) == ERROR_SUCCESS && vr_get.disableMonitorVirtualResolution == 1);
        vr_set.disableMonitorVirtualResolution = 0;
        CHECK(DisplayConfigSetDeviceInfo(&vr_set.header) == ERROR_SUCCESS);
        CHECK(DisplayConfigGetDeviceInfo(&vr_get.header) == ERROR_SUCCESS && vr_get.disableMonitorVirtualResolution == 0);

        /* SET_ADVANCED_COLOR_STATE: SDR-only target refuses enabling HDR, accepts disabling */
        DISPLAYCONFIG_SET_ADVANCED_COLOR_STATE acs = { { DISPLAYCONFIG_DEVICE_INFO_SET_ADVANCED_COLOR_STATE, sizeof acs, tt_luid, 0 } };
        acs.enableAdvancedColor = 1;
        CHECK(DisplayConfigSetDeviceInfo(&acs.header) == ERROR_NOT_SUPPORTED);
        acs.enableAdvancedColor = 0;
        CHECK(DisplayConfigSetDeviceInfo(&acs.header) == ERROR_SUCCESS);
        acs.value = 4;
        CHECK(DisplayConfigSetDeviceInfo(&acs.header) == ERROR_INVALID_PARAMETER);

        /* SET_MONITOR_SPECIALIZATION */
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER h; UINT32 val; GUID a, b; WCHAR app[128]; } spec = {
            { (DISPLAYCONFIG_DEVICE_INFO_TYPE)13, sizeof spec, tt_luid, 0 }, 0
        };
        CHECK(DisplayConfigSetDeviceInfo(&spec.h) == ERROR_NOT_SUPPORTED);
        spec.h.size = sizeof spec - 4;
        CHECK(DisplayConfigSetDeviceInfo(&spec.h) == ERROR_INVALID_PARAMETER);
    }

    /* SetDisplayConfig */
    {
        HMODULE g = GetModuleHandleA("gdi32.dll");
        ULONG (WINAPI *uniq)(void) = (ULONG (WINAPI *)(void))GetProcAddress(g, "GdiEntry13");
        /* flag & parameter validation */
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, 0) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_APPLY | SDC_USE_DATABASE_CURRENT) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_USE_DATABASE_CURRENT) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_USE_DATABASE_CURRENT | 0x40000u) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, NULL, 0, NULL, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, pi, 0, NULL, SDC_VALIDATE | SDC_USE_DATABASE_CURRENT) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 1, NULL, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 0, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 2, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_TOPOLOGY_EXTERNAL) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 2, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_SAVE_TO_DATABASE) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 2, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_FORCE_MODE_ENUMERATION) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 2, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_NO_OPTIMIZATION) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 2, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_PATH_ORDER_CHANGES) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(1, pi, 0, NULL, SDC_APPLY | SDC_TOPOLOGY_SUPPLIED | SDC_PATH_PERSIST_IF_REQUIRED) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_APPLY | SDC_USE_DATABASE_CURRENT | SDC_FORCE_MODE_ENUMERATION) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_USE_DATABASE_CURRENT | SDC_ALLOW_CHANGES) == ERROR_INVALID_PARAMETER);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_USE_DATABASE_CURRENT | SDC_PATH_PERSIST_IF_REQUIRED) == ERROR_SUCCESS);
        /* unprobed bad pointers & count overflow */
        CHECK(SetDisplayConfig(1, (DISPLAYCONFIG_PATH_INFO *)(ULONG_PTR)0x1000, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_SUPPLIED) == ERROR_NOACCESS);
        CHECK(SetDisplayConfig(1, pi, 1, (DISPLAYCONFIG_MODE_INFO *)(ULONG_PTR)0x1000, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_NOACCESS);
        {
            LONG ov = SetDisplayConfig(0x04000000u, pi, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_SUPPLIED);
            CHECK(sizeof(void *) == 4 ? ov == ERROR_INVALID_PARAMETER : ov == ERROR_NOACCESS);
        }
        /* unaligned caller buffers must succeed cleanly via byte-offset memcpy */
        {
            BYTE raw_p[sizeof(DISPLAYCONFIG_PATH_INFO) + 4], raw_m[sizeof(DISPLAYCONFIG_MODE_INFO) * 2 + 4];
            memcpy(raw_p + 1, &pi[0], sizeof(DISPLAYCONFIG_PATH_INFO));
            memcpy(raw_m + 3, &mi[0], sizeof(DISPLAYCONFIG_MODE_INFO) * 2);
            CHECK(SetDisplayConfig(1, (DISPLAYCONFIG_PATH_INFO *)(raw_p + 1), 2, (DISPLAYCONFIG_MODE_INFO *)(raw_m + 3),
                                   SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_SUCCESS);
        }
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_CLONE) == ERROR_NOT_SUPPORTED);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_INTERNAL) == ERROR_NOT_SUPPORTED);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_EXTERNAL) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_VALIDATE | SDC_USE_DATABASE_CURRENT) == ERROR_SUCCESS);

        /* round-trip QueryDisplayConfig -> SetDisplayConfig (standard & virtual-mode-aware) */
        np = 4; nm = 8;
        CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(np, pi, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(np, pi, 0, NULL, SDC_VALIDATE | SDC_TOPOLOGY_SUPPLIED) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(np, pi, nm, mi, SDC_VALIDATE | SDC_TOPOLOGY_SUPPLIED) == ERROR_INVALID_PARAMETER);

        /* virtual-mode-aware round-trip & mismatch rejection */
        DISPLAYCONFIG_PATH_INFO vpi[4]; DISPLAYCONFIG_MODE_INFO vmi[8];
        UINT32 vnp = 4, vnm = 8;
        CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_MODE_AWARE, &vnp, vpi, &vnm, vmi, NULL) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(vnp, vpi, vnm, vmi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_VIRTUAL_MODE_AWARE) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(vnp, vpi, vnm, vmi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);

        /* paths-only with SDC_ALLOW_CHANGES vs without */
        DISPLAYCONFIG_PATH_INFO p_nomode = pi[0];
        p_nomode.sourceInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
        p_nomode.targetInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
        CHECK(SetDisplayConfig(1, &p_nomode, 0, NULL, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES) == ERROR_SUCCESS);
        CHECK(SetDisplayConfig(1, &p_nomode, 0, NULL, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);

        /* invalid path/mode contents */
        DISPLAYCONFIG_PATH_INFO bad_p = pi[0];
        bad_p.sourceInfo.adapterId.LowPart = 0xdead;
        CHECK(SetDisplayConfig(1, &bad_p, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_GEN_FAILURE);
        bad_p = pi[0]; bad_p.targetInfo.id = 9;
        CHECK(SetDisplayConfig(1, &bad_p, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        bad_p = pi[0]; bad_p.sourceInfo.modeInfoIdx = 99;
        CHECK(SetDisplayConfig(1, &bad_p, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        bad_p = pi[0]; bad_p.sourceInfo.modeInfoIdx = 1;   /* points to TARGET mode */
        CHECK(SetDisplayConfig(1, &bad_p, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        bad_p = pi[0]; bad_p.flags = 0;                    /* no active paths */
        CHECK(SetDisplayConfig(1, &bad_p, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        DISPLAYCONFIG_PATH_INFO dup_p[2] = { pi[0], pi[0] };
        CHECK(SetDisplayConfig(2, dup_p, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        DISPLAYCONFIG_MODE_INFO bad_m[2] = { mi[0], mi[1] };
        bad_m[0].sourceMode.width = 0;
        CHECK(SetDisplayConfig(1, pi, 2, bad_m, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);
        bad_m[0] = mi[0]; bad_m[0].sourceMode.pixelFormat = (DISPLAYCONFIG_PIXELFORMAT)99;
        CHECK(SetDisplayConfig(1, pi, 2, bad_m, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_INVALID_PARAMETER);

        /* SDC_VALIDATE does not mutate mode; SDC_APPLY updates emulated mode consistently across all APIs */
        ULONG u0 = uniq ? uniq() : 0;
        mi[0].sourceMode.width = 1280; mi[0].sourceMode.height = 720;
        mi[0].sourceMode.pixelFormat = DISPLAYCONFIG_PIXELFORMAT_16BPP;
        CHECK(SetDisplayConfig(np, pi, nm, mi, SDC_VALIDATE | SDC_USE_SUPPLIED_DISPLAY_CONFIG) == ERROR_SUCCESS);
        DEVMODEW dm = { 0 }; dm.dmSize = sizeof dm;
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth == 1920 && dm.dmPelsHeight == 1080);
        if (uniq) CHECK(uniq() == u0);

        CHECK(SetDisplayConfig(np, pi, nm, mi, SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_SAVE_TO_DATABASE) == ERROR_SUCCESS);
        if (uniq) CHECK(uniq() != u0);
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth == 1280 && dm.dmPelsHeight == 720 && dm.dmBitsPerPel == 16);
        np = 4; nm = 8;
        CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS);
        CHECK(mi[0].sourceMode.width == 1280 && mi[0].sourceMode.height == 720 && mi[0].sourceMode.pixelFormat == DISPLAYCONFIG_PIXELFORMAT_16BPP);

        /* restore via SDC_APPLY | SDC_USE_DATABASE_CURRENT */
        CHECK(SetDisplayConfig(0, NULL, 0, NULL, SDC_APPLY | SDC_USE_DATABASE_CURRENT) == ERROR_SUCCESS);
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth == 1920 && dm.dmPelsHeight == 1080 && dm.dmBitsPerPel == 32);
    }

    /* Auto-rotation state and process preferences */
    {
        HMODULE u = GetModuleHandleA("user32.dll");
        BOOL (WINAPI *pGetAR)(AR_STATE *) = (BOOL (WINAPI *)(AR_STATE *))GetProcAddress(u, "GetAutoRotationState");
        BOOL (WINAPI *pGetPref)(ORIENTATION_PREFERENCE *) = (BOOL (WINAPI *)(ORIENTATION_PREFERENCE *))GetProcAddress(u, "GetDisplayAutoRotationPreferences");
        BOOL (WINAPI *pSetPref)(ORIENTATION_PREFERENCE) = (BOOL (WINAPI *)(ORIENTATION_PREFERENCE))GetProcAddress(u, "SetDisplayAutoRotationPreferences");
        CHECK(pGetAR && pGetPref && pSetPref);
        if (pGetAR && pGetPref && pSetPref) {
            SetLastError(0xdeadbeef);
            CHECK(!pGetAR(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!pGetAR((AR_STATE *)(ULONG_PTR)0x1000) && GetLastError() == ERROR_NOACCESS);
            AR_STATE st = 0;
            CHECK(pGetAR(&st) && (st & AR_NOSENSOR) && (st & AR_NOT_SUPPORTED));

            SetLastError(0xdeadbeef);
            CHECK(!pGetPref(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!pGetPref((ORIENTATION_PREFERENCE *)(ULONG_PTR)0x1000) && GetLastError() == ERROR_NOACCESS);
            {
                void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
                CHECK(ro != NULL);
                if (ro) {
                    SetLastError(0xdeadbeef);
                    CHECK(!pGetAR((AR_STATE *)ro) && GetLastError() == ERROR_NOACCESS);
                    SetLastError(0xdeadbeef);
                    CHECK(!pGetPref((ORIENTATION_PREFERENCE *)ro) && GetLastError() == ERROR_NOACCESS);
                    VirtualFree(ro, 0, MEM_RELEASE);
                }
            }
            ORIENTATION_PREFERENCE pref = (ORIENTATION_PREFERENCE)0x99;
            CHECK(pGetPref(&pref) && pref == ORIENTATION_PREFERENCE_NONE);

            CHECK(pSetPref(ORIENTATION_PREFERENCE_LANDSCAPE | ORIENTATION_PREFERENCE_LANDSCAPE_FLIPPED));
            CHECK(pGetPref(&pref) && pref == (ORIENTATION_PREFERENCE_LANDSCAPE | ORIENTATION_PREFERENCE_LANDSCAPE_FLIPPED));

            SetLastError(0xdeadbeef);
            CHECK(!pSetPref((ORIENTATION_PREFERENCE)0x10) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(!pSetPref((ORIENTATION_PREFERENCE)0xFFFFFFFFu) && GetLastError() == ERROR_INVALID_PARAMETER);
            /* failed set leaves stored preference unchanged */
            CHECK(pGetPref(&pref) && pref == (ORIENTATION_PREFERENCE_LANDSCAPE | ORIENTATION_PREFERENCE_LANDSCAPE_FLIPPED));

            CHECK(pSetPref((ORIENTATION_PREFERENCE)0xF));
            CHECK(pGetPref(&pref) && pref == (ORIENTATION_PREFERENCE)0xF);
            CHECK(pSetPref(ORIENTATION_PREFERENCE_NONE));
            CHECK(pGetPref(&pref) && pref == ORIENTATION_PREFERENCE_NONE);
        }
    }
}

/* Every API reports the same refresh rate for a display: the compositor's output mode (wl_output
 * refresh in mHz; 60 Hz headless), rounded to whole Hz where the API has no rational. */
static BOOL CALLBACK refresh_mon(HMONITOR m, HDC dc, LPRECT r, LPARAM l)
{
    MONITORINFOEXW mi = { sizeof mi };
    CHECK(GetMonitorInfoW(m, (MONITORINFO *)&mi));
    DEVMODEW dm = { 0 }; dm.dmSize = sizeof dm;
    CHECK(EnumDisplaySettingsExW(mi.szDevice, ENUM_CURRENT_SETTINGS, &dm, 0) && (dm.dmFields & DM_DISPLAYFREQUENCY));
    /* bug: a DC for a named display reported the primary display's caps (75 Hz on a 144 Hz DISPLAY2) */
    HDC d = CreateDCW(L"DISPLAY", mi.szDevice, NULL, NULL);
    CHECK(d != NULL);
    if (d) {
        CHECK((DWORD)GetDeviceCaps(d, VREFRESH) == dm.dmDisplayFrequency);
        CHECK(GetDeviceCaps(d, HORZRES) == mi.rcMonitor.right - mi.rcMonitor.left && GetDeviceCaps(d, VERTRES) == mi.rcMonitor.bottom - mi.rcMonitor.top);
        DeleteDC(d);
    }
    d = CreateDCW(mi.szDevice, NULL, NULL, NULL);   /* the device name as the driver */
    CHECK(d && (DWORD)GetDeviceCaps(d, VREFRESH) == dm.dmDisplayFrequency);
    if (d) DeleteDC(d);
    (*(int *)l)++;
    return TRUE;
}
static void test_refresh_rates(void)
{
    int n = 0;
    CHECK(EnumDisplayMonitors(NULL, NULL, refresh_mon, (LPARAM)&n) && n >= 1);
    /* the primary display: GetDC(NULL), "DISPLAY", QueryDisplayConfig's exact rational */
    DEVMODEW dm = { 0 }; dm.dmSize = sizeof dm;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm));
    HDC s = GetDC(NULL);
    CHECK((DWORD)GetDeviceCaps(s, VREFRESH) == dm.dmDisplayFrequency);
    ReleaseDC(NULL, s);
    HDC d = CreateDCA("DISPLAY", NULL, NULL, NULL);
    CHECK(d && (DWORD)GetDeviceCaps(d, VREFRESH) == dm.dmDisplayFrequency);
    if (d) DeleteDC(d);
    UINT32 np = 4, nm = 8; DISPLAYCONFIG_PATH_INFO pi[4]; DISPLAYCONFIG_MODE_INFO mi[8];
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS && np >= 1);
    DISPLAYCONFIG_RATIONAL rr = pi[0].targetInfo.refreshRate;
    CHECK(rr.Denominator && (rr.Numerator + rr.Denominator / 2) / rr.Denominator == dm.dmDisplayFrequency);
    /* every mode of a display is listed at its refresh rate (the compositor gives one rate per output) */
    for (DWORD i = 0; EnumDisplaySettingsW(NULL, i, &dm); i++) CHECK(dm.dmDisplayFrequency == (rr.Numerator + rr.Denominator / 2) / rr.Denominator);
    /* misuse: a display that does not exist, a DC that is not a display */
    SetLastError(0xdeadbeef);
    CHECK(CreateDCW(L"DISPLAY", L"\\\\.\\DISPLAY9", NULL, NULL) == NULL);   /* bug: any DISPLAYn gave a primary DC */
    CHECK(CreateDCA("\\\\.\\DISPLAY9", NULL, NULL, NULL) == NULL);
    CHECK(GetDeviceCaps((HDC)(ULONG_PTR)0xdead0, VREFRESH) == 0);
}

/* gdi32 GdiEntry13 (DdQueryDisplaySettingsUniqueness): WPF's renderer calls it unchecked through GetProcAddress (bug: no
 * export, a call of NULL, review N3). The value changes with each display mode change, not with a CDS_TEST one.
 * Windows exports it as GdiEntry13 only: the other name is not found. */
static void test_display_uniqueness(void)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    ULONG (WINAPI *uniq)(void) = (ULONG (WINAPI *)(void))GetProcAddress(g, "GdiEntry13");
    CHECK(uniq != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(g, "DdQueryDisplaySettingsUniqueness") && GetLastError() == ERROR_PROC_NOT_FOUND);
    if (!uniq) return;
    ULONG u = uniq();
    CHECK(u != 0 && u == uniq());
    DEVMODEA dm = { 0 };
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    dm.dmPelsWidth = 640; dm.dmPelsHeight = 480;
    CHECK(ChangeDisplaySettingsExA(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_SUCCESSFUL);
    CHECK(uniq() == u);
    if (ChangeDisplaySettingsExA(NULL, &dm, NULL, 0, NULL) == DISP_CHANGE_SUCCESSFUL) {
        ULONG v = uniq();
        CHECK(v != u);
        CHECK(ChangeDisplaySettingsExA(NULL, NULL, NULL, 0, NULL) == DISP_CHANGE_SUCCESSFUL);   /* back to the registry mode */
        CHECK(uniq() != v);
    }
}

int main(void)
{
    test_display_uniqueness();
    test_enum_display_devices();
    test_setupapi();
    test_display_config();
    test_refresh_rates();
    if (!fails) printf("DISPLAY OK\n");
    return fails;
}
