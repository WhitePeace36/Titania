/*
 * Wave 1103 (AION 2's bb64.dll compares hardware facts across APIs; Windows 11 parity):
 *   1. SetupDi lists every display adapter Win32_VideoController has (bug: the first only), with the same driver
 *      (DriverVersion, DriverDate, InfFilename, AdapterCompatibility = Mfg); an AMD, NVIDIA or Intel GPU has its
 *      vendor's driver, not the inbox Microsoft Basic Display Adapter's (display.inf of 2006, a VM's mark).
 *   2. SetupDi's DiskDrive and Net classes have the disks of Win32_DiskDrive and the physical adapters of
 *      Win32_NetworkAdapter by PNPDeviceID, with their service (bug: no disk and no network adapter devices; every
 *      adapter's ServiceName Intel's e1dexpress).
 *   3. GetSystemFirmwareTable('RSMB') has a type 16 memory array and a type 17 record per Win32_PhysicalMemory module
 *      with its strings and size (bug: neither), every structure's strings terminated, type 127 last.
 *   4. services.exe's FileDescription is Windows' "Services and Controller app" (bug: "SERVICES.EXE").
 */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <setupapi.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>

#define RSMB 0x52534D42u   /* 'RSMB' */
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static IWbemServices *wmi;
static BSTR wql;

static IEnumWbemClassObject *query(const WCHAR *q)
{
    IEnumWbemClassObject *en = NULL;
    BSTR qs = SysAllocString(q);
    HRESULT hr = IWbemServices_ExecQuery(wmi, wql, qs, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    SysFreeString(qs);
    return SUCCEEDED(hr) ? en : NULL;
}
static IWbemClassObject *next(IEnumWbemClassObject *en)
{
    IWbemClassObject *o = NULL; ULONG n = 0;
    return en && IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &o, &n) == S_OK && n == 1 ? o : NULL;
}
static WCHAR *get_str(IWbemClassObject *o, const WCHAR *name, WCHAR *buf, size_t n)
{
    VARIANT v; VariantInit(&v);
    buf[0] = 0;
    if (IWbemClassObject_Get(o, name, 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v)) lstrcpynW(buf, V_BSTR(&v), (int)n);
    VariantClear(&v);
    return buf;
}
static BOOL get_bool(IWbemClassObject *o, const WCHAR *name)
{
    VARIANT v; VariantInit(&v);
    BOOL r = IWbemClassObject_Get(o, name, 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BOOL && V_BOOL(&v);
    VariantClear(&v);
    return r;
}

/* ---- SetupDi helpers: a class's present devices ---- */
#define MAXDEV 32
typedef struct { int n; WCHAR id[MAXDEV][512]; HDEVINFO set; SP_DEVINFO_DATA dd[MAXDEV]; } devs;
static void list_class(const GUID *cls, devs *d)
{
    d->n = 0;
    d->set = SetupDiGetClassDevsW(cls, NULL, NULL, DIGCF_PRESENT);
    CHECK(d->set != INVALID_HANDLE_VALUE);
    if (d->set == INVALID_HANDLE_VALUE) return;
    for (DWORD i = 0; d->n < MAXDEV; i++) {
        d->dd[d->n].cbSize = sizeof d->dd[0];
        if (!SetupDiEnumDeviceInfo(d->set, i, &d->dd[d->n])) { CHECK(GetLastError() == ERROR_NO_MORE_ITEMS); break; }
        CHECK(SetupDiGetDeviceInstanceIdW(d->set, &d->dd[d->n], d->id[d->n], 512, NULL));
        d->n++;
    }
}
static int find_dev(const devs *d, const WCHAR *id)
{
    for (int i = 0; i < d->n; i++) if (!_wcsicmp(d->id[i], id)) return i;
    return -1;
}
static WCHAR *reg_prop(const devs *d, int i, DWORD prop, WCHAR *buf, DWORD cb)
{
    buf[0] = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(d->set, (SP_DEVINFO_DATA *)&d->dd[i], prop, NULL, (BYTE *)buf, cb, NULL)) buf[0] = 0;
    return buf;
}
static const GUID DRV_FMTID = { 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } };
static WCHAR *drv_prop(const devs *d, int i, ULONG pid, WCHAR *buf, DWORD cb)
{
    DEVPROPKEY k = { DRV_FMTID, pid }; DEVPROPTYPE t = 0;
    buf[0] = 0;
    if (!SetupDiGetDevicePropertyW(d->set, (SP_DEVINFO_DATA *)&d->dd[i], &k, &t, (BYTE *)buf, cb, NULL, 0) || t != DEVPROP_TYPE_STRING) buf[0] = 0;
    return buf;
}

/* ---- 1. display adapters ---- */
static const GUID DISPLAY_CLASS = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static void test_display(void)
{
    devs d; list_class(&DISPLAY_CLASS, &d);
    int n = 0;
    IEnumWbemClassObject *en = query(L"SELECT PNPDeviceID, DriverVersion, DriverDate, InfFilename, AdapterCompatibility FROM Win32_VideoController");
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o), n++) {
        WCHAR pnp[512], ver[64], date[64], inf[64], comp[128], s[256];
        get_str(o, L"PNPDeviceID", pnp, 512); get_str(o, L"DriverVersion", ver, 64); get_str(o, L"DriverDate", date, 64);
        get_str(o, L"InfFilename", inf, 64); get_str(o, L"AdapterCompatibility", comp, 128);
        int i = find_dev(&d, pnp);
        if (i < 0) { printf("FAIL Win32_VideoController %ls not in SetupDi\n", pnp); fails++; continue; }
        CHECK(ver[0] && !wcscmp(ver, drv_prop(&d, i, 3, s, sizeof s)));
        CHECK(inf[0] && !wcscmp(inf, drv_prop(&d, i, 5, s, sizeof s)));
        CHECK(comp[0] && !wcscmp(comp, reg_prop(&d, i, SPDRP_MFG, s, sizeof s)));
        /* DriverDate: DEVPKEY_Device_DriverDate's day */
        DEVPROPKEY k = { DRV_FMTID, 2 }; DEVPROPTYPE t = 0; FILETIME ft = { 0 }; SYSTEMTIME st; DWORD need = 0;
        CHECK(SetupDiGetDevicePropertyW(d.set, &d.dd[i], &k, &t, (BYTE *)&ft, sizeof ft, NULL, 0) && t == DEVPROP_TYPE_FILETIME);
        CHECK(FileTimeToSystemTime(&ft, &st));
        WCHAR day[16]; swprintf(day, 16, L"%04u%02u%02u", st.wYear, st.wMonth, st.wDay);
        CHECK(!wcsncmp(date, day, 8) && !wcscmp(date + 8, L"000000.000000-000"));
        /* misuse: a buffer too small for the FILETIME */
        SetLastError(0);
        CHECK(!SetupDiGetDevicePropertyW(d.set, &d.dd[i], &k, &t, (BYTE *)&ft, 4, &need, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 8);
        BOOL vendor = wcsstr(pnp, L"VEN_1002&") || wcsstr(pnp, L"VEN_10DE&") || wcsstr(pnp, L"VEN_8086&");
        drv_prop(&d, i, 9, s, sizeof s);
        if (vendor) {   /* the GPU vendor's driver */
            if (!wcsncmp(date, L"2006", 4) || !_wcsicmp(inf, L"display.inf") || !wcscmp(s, L"Microsoft") || !wcsncmp(ver, L"10.0.", 5)) {
                printf("FAIL %ls has the inbox driver: %ls %ls %ls %ls\n", pnp, date, inf, s, ver); fails++;
            }
            CHECK(!_wcsnicmp(inf, L"oem", 3) && !wcscmp(s, comp));
        } else {        /* the Microsoft Basic Display Adapter driver */
            CHECK(!wcsncmp(date, L"20060621", 8) && !_wcsicmp(inf, L"display.inf") && !wcscmp(s, L"Microsoft"));
        }
    }
    if (en) IEnumWbemClassObject_Release(en);
    CHECK(n >= 1);
    if (n != d.n) { printf("FAIL %d Win32_VideoController, %d SetupDi display adapters\n", n, d.n); fails++; }
    if (d.set != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(d.set);
}

/* ---- 2. disks and network adapters ---- */
static const GUID DISK_CLASS = { 0x4d36e967, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID NET_CLASS = { 0x4d36e972, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID DISK_IFACE = { 0x53f56307, 0xb6bf, 0x11d0, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } };
static void test_disk_net(void)
{
    devs d; list_class(&DISK_CLASS, &d);
    int n = 0;
    IEnumWbemClassObject *en = query(L"SELECT PNPDeviceID, Model FROM Win32_DiskDrive");
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o), n++) {
        WCHAR pnp[512], model[256], s[256];
        get_str(o, L"PNPDeviceID", pnp, 512); get_str(o, L"Model", model, 256);
        CHECK(!wcschr(pnp, L' '));   /* no blanks in a device instance ID */
        int i = find_dev(&d, pnp);
        if (i < 0) { printf("FAIL Win32_DiskDrive %ls not in SetupDi\n", pnp); fails++; continue; }
        CHECK(!wcscmp(reg_prop(&d, i, SPDRP_SERVICE, s, sizeof s), L"disk"));
        CHECK(!wcscmp(reg_prop(&d, i, SPDRP_FRIENDLYNAME, s, sizeof s), model));
        CHECK(!wcscmp(reg_prop(&d, i, SPDRP_CLASS, s, sizeof s), L"DiskDrive"));
    }
    if (en) IEnumWbemClassObject_Release(en);
    if (n != d.n) { printf("FAIL %d Win32_DiskDrive, %d SetupDi disks\n", n, d.n); fails++; }
    if (d.set != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(d.set);
    /* each disk has its interface */
    HDEVINFO is = SetupDiGetClassDevsW(&DISK_IFACE, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(is != INVALID_HANDLE_VALUE);
    int ni = 0;
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd, { 0 }, 0, 0 };
    while (is != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(is, NULL, &DISK_IFACE, (DWORD)ni, &ifd)) ni++;
    if (is != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(is);
    CHECK(ni == n);

    list_class(&NET_CLASS, &d);
    n = 0;
    en = query(L"SELECT PNPDeviceID, Description, ServiceName, PhysicalAdapter FROM Win32_NetworkAdapter");
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o)) {
        if (!get_bool(o, L"PhysicalAdapter")) continue;
        n++;
        WCHAR pnp[512], desc[256], svc[64], s[256];
        get_str(o, L"PNPDeviceID", pnp, 512); get_str(o, L"Description", desc, 256); get_str(o, L"ServiceName", svc, 64);
        int i = find_dev(&d, pnp);
        if (i < 0) { printf("FAIL Win32_NetworkAdapter %ls not in SetupDi\n", pnp); fails++; continue; }
        CHECK(!wcscmp(reg_prop(&d, i, SPDRP_DEVICEDESC, s, sizeof s), desc));
        CHECK(!wcscmp(reg_prop(&d, i, SPDRP_SERVICE, s, sizeof s), svc));
    }
    if (en) IEnumWbemClassObject_Release(en);
    if (n != d.n) { printf("FAIL %d physical Win32_NetworkAdapter, %d SetupDi network adapters\n", n, d.n); fails++; }
    if (d.set != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(d.set);
    /* Win32_NetworkAdapterConfiguration names the same service as Win32_NetworkAdapter of its Index */
    en = query(L"SELECT Index, ServiceName FROM Win32_NetworkAdapterConfiguration");
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o)) {
        VARIANT v; VariantInit(&v);
        WCHAR svc[64], q[128], svc2[64] = L"";
        get_str(o, L"ServiceName", svc, 64);
        CHECK(IWbemClassObject_Get(o, L"Index", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4);
        swprintf(q, 128, L"SELECT ServiceName FROM Win32_NetworkAdapter WHERE Index = %ld", (long)V_I4(&v));
        IEnumWbemClassObject *e2 = query(q);
        IWbemClassObject *a = next(e2);
        CHECK(a != NULL);
        if (a) { get_str(a, L"ServiceName", svc2, 64); IWbemClassObject_Release(a); }
        if (e2) IEnumWbemClassObject_Release(e2);
        CHECK(svc[0] && !wcscmp(svc, svc2));
    }
    if (en) IEnumWbemClassObject_Release(en);
}

/* ---- 3. SMBIOS memory array and modules ---- */
static const char *smbios_str(const BYTE *s, const BYTE *end, BYTE n)
{
    if (!n) return "";
    for (BYTE k = 1; s < end && *s; k++) {
        if (k == n) return (const char *)s;
        s += strlen((const char *)s) + 1;
    }
    return NULL;
}
static void test_smbios(void)
{
    SetLastError(0);
    UINT need = GetSystemFirmwareTable(RSMB, 0, NULL, 0);
    CHECK(need > 8 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    BYTE *t = need > 8 ? (BYTE *)malloc(need) : NULL;
    if (!t) return;
    SetLastError(0);
    CHECK(GetSystemFirmwareTable(RSMB, 0, t, 8) == need && GetLastError() == ERROR_INSUFFICIENT_BUFFER);   /* misuse */
    CHECK(GetSystemFirmwareTable(RSMB, 0, t, need) == need);
    DWORD len; memcpy(&len, t + 4, 4);
    CHECK(t[1] == 3 && len == need - 8);
    const BYTE *p = t + 8, *end = t + 8 + len;
    int arrays = 0, mods = 0, last = -1, ok = 1;
    WORD array_handle = 0xFFFF, array_devs = 0;
    struct { char mfg[64], part[64], loc[64], serial[64]; unsigned long long size; } m[16];
    while (p + 4 <= end && ok) {
        BYTE type = p[0], flen = p[1];
        const BYTE *s = p + flen, *q = s;
        if (flen < 4 || s > end) { ok = 0; break; }
        while (q + 1 < end && (q[0] || q[1])) q++;   /* the string set ends with two NULs */
        if (q + 1 >= end) { ok = 0; break; }
        if (type == 16) {
            arrays++;
            CHECK(flen >= 0x0F);
            memcpy(&array_handle, p + 2, 2); memcpy(&array_devs, p + 0x0D, 2);
        } else if (type == 17 && mods < 16) {
            CHECK(flen >= 0x22);
            WORD parent, sz; DWORD ext; memcpy(&parent, p + 4, 2); memcpy(&sz, p + 0x0C, 2); memcpy(&ext, p + 0x1C, 4);
            CHECK(parent == array_handle);   /* the array comes first */
            const char *f[4] = { smbios_str(s, end, p[0x17]), smbios_str(s, end, p[0x1A]), smbios_str(s, end, p[0x10]), smbios_str(s, end, p[0x18]) };
            CHECK(f[0] && f[1] && f[2] && f[3]);
            snprintf(m[mods].mfg, 64, "%s", f[0] ? f[0] : ""); snprintf(m[mods].part, 64, "%s", f[1] ? f[1] : "");
            snprintf(m[mods].loc, 64, "%s", f[2] ? f[2] : ""); snprintf(m[mods].serial, 64, "%s", f[3] ? f[3] : "");
            m[mods].size = (sz == 0x7FFF ? (unsigned long long)(ext & 0x7FFFFFFF) : (unsigned long long)(sz & 0x7FFF)) << 20;
            mods++;
        }
        last = type;
        p = q + 2;
    }
    CHECK(ok && p == end && last == 127);
    CHECK(arrays == 1 && mods >= 1 && array_devs == mods);
    /* the modules Win32_PhysicalMemory reports, in order */
    int n = 0;
    IEnumWbemClassObject *en = query(L"SELECT Manufacturer, PartNumber, DeviceLocator, SerialNumber, Capacity FROM Win32_PhysicalMemory");
    for (IWbemClassObject *o; (o = next(en)); IWbemClassObject_Release(o), n++) {
        WCHAR w[4][128], cap[32]; char a[128];
        get_str(o, L"Manufacturer", w[0], 128); get_str(o, L"PartNumber", w[1], 128);
        get_str(o, L"DeviceLocator", w[2], 128); get_str(o, L"SerialNumber", w[3], 128); get_str(o, L"Capacity", cap, 32);
        if (n >= mods) continue;
        const char *want[4] = { m[n].mfg, m[n].part, m[n].loc, m[n].serial };
        for (int k = 0; k < 4; k++) {
            WideCharToMultiByte(CP_UTF8, 0, w[k], -1, a, sizeof a, NULL, NULL);
            if (strcmp(a, want[k])) { printf("FAIL module %d field %d: WMI '%s', SMBIOS '%s'\n", n, k, a, want[k]); fails++; }
        }
        CHECK((_wcstoui64(cap, NULL, 10) >> 20) == (m[n].size >> 20));
    }
    if (en) IEnumWbemClassObject_Release(en);
    CHECK(n == mods);
    free(t);
}

/* ---- 4. services.exe's FileDescription ---- */
static void test_services_version(void)
{
    WCHAR path[MAX_PATH];
    GetSystemDirectoryW(path, MAX_PATH);
    lstrcatW(path, L"\\services.exe");
    DWORD h = 0, n = GetFileVersionInfoSizeW(path, &h);
    CHECK(n > 0);
    BYTE *b = n ? (BYTE *)malloc(n) : NULL;
    if (!b) return;
    CHECK(GetFileVersionInfoW(path, 0, n, b));
    WCHAR *desc = NULL; UINT dl = 0;
    CHECK(VerQueryValueW(b, L"\\StringFileInfo\\040904B0\\FileDescription", (void **)&desc, &dl) && desc);
    if (desc && wcscmp(desc, L"Services and Controller app")) { printf("FAIL services.exe FileDescription '%ls'\n", desc); fails++; }
    free(b);
    /* misuse: a file that does not exist */
    SetLastError(0);
    CHECK(!GetFileVersionInfoSizeW(L"C:\\windows\\system32\\no_such_file_1103.exe", &h) && GetLastError() == ERROR_FILE_NOT_FOUND);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    IWbemLocator *loc = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc);
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    wql = SysAllocString(L"WQL");
    CHECK(loc && SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &wmi)) && wmi);
    SysFreeString(ns);
    if (wmi) {
        test_display();
        test_disk_net();
        test_smbios();
        IWbemServices_Release(wmi);
    }
    test_services_version();
    if (loc) IWbemLocator_Release(loc);
    SysFreeString(wql);
    CoUninitialize();
    if (!fails) printf("WAVE_1103 OK\n");
    return fails ? 1 : 0;
}
