/*
 * Wave 1278: Win11 registry parity for HKLM\SYSTEM\CurrentControlSet\Control,
 * HKLM\SYSTEM\Select, HKLM\HARDWARE\DESCRIPTION\System(+BIOS), and HKLM\HARDWARE\DEVICEMAP.
 *   1. CurrentControlSet\Control (and ControlSet001\Control) enumerates non-zero values via
 *      RegEnumValueW and NtEnumerateValueKey (bug: 0 values -> STATUS_NO_MORE_ENTRIES), with
 *      SystemStartOptions (non-debug, non-testsigning), SystemBootDevice, FirmwareBootDevice,
 *      WaitToKillServiceTimeout, and OsBootstatPath.
 *   2. HKLM\SYSTEM\Select has Current=1, Default=1, Failed=0, LastKnownGood=1.
 *   3. HKLM\HARDWARE\DESCRIPTION\System enumerates non-zero values (Identifier, SystemBiosVersion,
 *      SystemBiosDate, VideoBiosVersion) and BIOS subkey holds standard SMBIOS values.
 *   4. HKLM\HARDWARE\DEVICEMAP enumerates non-zero subkeys (bug: empty -> STATUS_NO_MORE_ENTRIES),
 *      with Scsi\Scsi Port 0\...\Logical Unit Id 0 (Identifier, Type=DiskPeripheral, SerialNumber)
 *      and VIDEO (\Device\Video0, MaxObjectNumber=0).
 */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <windows.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    ULONG TitleIndex; ULONG Type; ULONG NameLength; WCHAR Name[1];
} KEY_VALUE_BASIC_INFORMATION_;
typedef struct {
    LARGE_INTEGER LastWriteTime; ULONG TitleIndex; ULONG NameLength; WCHAR Name[1];
} KEY_BASIC_INFORMATION_;

typedef NTSTATUS (NTAPI *pNtOpenKey_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *pNtEnumerateValueKey_t)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtEnumerateKey_t)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtClose_t)(HANDLE);

#define ST_SUCCESS 0L
#define ST_NO_MORE_ENTRIES ((NTSTATUS)0x8000001AL)

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static pNtOpenKey_t pNtOpenKey;
static pNtEnumerateValueKey_t pNtEnumerateValueKey;
static pNtEnumerateKey_t pNtEnumerateKey;
static pNtClose_t pNtClose;

static int wcsistr_has(const WCHAR *hay, const WCHAR *needle)
{
    size_t nlen = wcslen(needle);
    if (!nlen) return 1;
    for (const WCHAR *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] && towlower(p[i]) == towlower(needle[i])) i++;
        if (i == nlen) return 1;
    }
    return 0;
}

static HANDLE nt_open_key(const WCHAR *path)
{
    UNICODE_STRING_ us;
    us.Buffer = (PWSTR)path;
    us.Length = (USHORT)(wcslen(path) * sizeof(WCHAR));
    us.MaximumLength = (USHORT)(us.Length + sizeof(WCHAR));
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE h = NULL;
    NTSTATUS st = pNtOpenKey(&h, KEY_READ, &oa);
    CHECK(st == ST_SUCCESS && h != NULL);
    return h;
}

static int query_sz(HKEY k, const WCHAR *name, WCHAR *out, DWORD cap_chars)
{
    DWORD type = 0, cb = cap_chars * sizeof(WCHAR);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    if (r != ERROR_SUCCESS || type != REG_SZ) return 0;
    out[cap_chars - 1] = 0;
    return 1;
}

static int query_dword(HKEY k, const WCHAR *name, DWORD *out)
{
    DWORD type = 0, cb = sizeof(*out);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    return r == ERROR_SUCCESS && type == REG_DWORD && cb == sizeof(*out);
}

static void check_control_key(const WCHAR *win_sub, const WCHAR *nt_path)
{
    HKEY k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, win_sub, 0, KEY_READ, &k) == ERROR_SUCCESS && k);
    if (!k) return;

    DWORD n_enum = 0;
    for (;;) {
        WCHAR vname[128];
        DWORD cch = 128, type = 0;
        LONG r = RegEnumValueW(k, n_enum, vname, &cch, NULL, &type, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == ERROR_SUCCESS);
        if (r != ERROR_SUCCESS) break;
        n_enum++;
    }
    CHECK(n_enum >= 4);

    WCHAR sso[256] = { 0 }, sbd[256] = { 0 }, fbd[256] = { 0 }, wtk[64] = { 0 }, obs[256] = { 0 };
    CHECK(query_sz(k, L"SystemStartOptions", sso, 256));
    CHECK(sso[0] != 0);
    CHECK(wcsistr_has(sso, L"NOEXECUTE=OPTIN"));
    CHECK(!wcsistr_has(sso, L"TESTSIGNING"));
    CHECK(!wcsistr_has(sso, L"DEBUG"));
    CHECK(query_sz(k, L"SystemBootDevice", sbd, 256) && wcscmp(sbd, L"multi(0)disk(0)rdisk(0)partition(1)") == 0);
    CHECK(query_sz(k, L"FirmwareBootDevice", fbd, 256) && fbd[0] != 0);
    CHECK(query_sz(k, L"WaitToKillServiceTimeout", wtk, 64) && wcscmp(wtk, L"5000") == 0);
    CHECK(query_sz(k, L"OsBootstatPath", obs, 256) && obs[0] != 0);
    RegCloseKey(k);

    /* NtEnumerateValueKey must not return STATUS_NO_MORE_ENTRIES at index 0 */
    HANDLE nk = nt_open_key(nt_path);
    if (nk) {
        BYTE buf[512];
        ULONG ret = 0, nt_cnt = 0;
        for (;;) {
            NTSTATUS st = pNtEnumerateValueKey(nk, nt_cnt, 0 /* KeyValueBasicInformation */, buf, sizeof(buf), &ret);
            if (st == ST_NO_MORE_ENTRIES) break;
            CHECK(st == ST_SUCCESS);
            if (st != ST_SUCCESS) break;
            nt_cnt++;
        }
        CHECK(nt_cnt == n_enum && nt_cnt >= 4);
        pNtClose(nk);
    }
}

static void check_select_key(void)
{
    HKEY k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Select", 0, KEY_READ, &k) == ERROR_SUCCESS && k);
    if (!k) return;
    DWORD cur = 99, def = 99, fl = 99, lkg = 99;
    CHECK(query_dword(k, L"Current", &cur) && cur == 1);
    CHECK(query_dword(k, L"Default", &def) && def == 1);
    CHECK(query_dword(k, L"Failed", &fl) && fl == 0);
    CHECK(query_dword(k, L"LastKnownGood", &lkg) && lkg == 1);
    RegCloseKey(k);
}

static void check_hardware_system(void)
{
    HKEY k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System", 0, KEY_READ, &k) == ERROR_SUCCESS && k);
    if (!k) return;

    DWORD n_enum = 0;
    for (;;) {
        WCHAR vname[128];
        DWORD cch = 128, type = 0;
        LONG r = RegEnumValueW(k, n_enum, vname, &cch, NULL, &type, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == ERROR_SUCCESS);
        if (r != ERROR_SUCCESS) break;
        n_enum++;
    }
    CHECK(n_enum >= 4);

    WCHAR id[128] = { 0 }, dt[64] = { 0 };
    CHECK(query_sz(k, L"Identifier", id, 128) && wcscmp(id, L"AT/AT COMPATIBLE") == 0);
    DWORD type = 0, cb = sizeof(dt);
    CHECK(RegQueryValueExW(k, L"SystemBiosDate", NULL, &type, (BYTE *)dt, &cb) == ERROR_SUCCESS && type == REG_SZ);

    BYTE ms[512];
    cb = sizeof(ms); type = 0;
    CHECK(RegQueryValueExW(k, L"SystemBiosVersion", NULL, &type, ms, &cb) == ERROR_SUCCESS && type == REG_MULTI_SZ && cb >= 4);
    cb = sizeof(ms); type = 0;
    CHECK(RegQueryValueExW(k, L"VideoBiosVersion", NULL, &type, ms, &cb) == ERROR_SUCCESS && type == REG_MULTI_SZ && cb > 4);
    RegCloseKey(k);

    /* NtEnumerateValueKey agrees */
    HANDLE nk = nt_open_key(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System");
    if (nk) {
        BYTE buf[512];
        ULONG ret = 0;
        CHECK(pNtEnumerateValueKey(nk, 0, 0, buf, sizeof(buf), &ret) == ST_SUCCESS);
        pNtClose(nk);
    }

    /* HARDWARE\DESCRIPTION\System\BIOS */
    HKEY bios = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &bios) == ERROR_SUCCESS && bios);
    if (bios) {
        WCHAR tmp[256];
        CHECK(query_sz(bios, L"BIOSVendor", tmp, 256));
        CHECK(query_sz(bios, L"SystemManufacturer", tmp, 256));
        CHECK(query_sz(bios, L"SystemProductName", tmp, 256));
        RegCloseKey(bios);
    }
}

static void check_devicemap(void)
{
    HKEY dm = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP", 0, KEY_READ, &dm) == ERROR_SUCCESS && dm);
    if (!dm) return;

    int saw_scsi = 0, saw_video = 0;
    DWORD n_sub = 0;
    for (;;) {
        WCHAR sname[128];
        DWORD cch = 128;
        LONG r = RegEnumKeyExW(dm, n_sub, sname, &cch, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == ERROR_SUCCESS);
        if (r != ERROR_SUCCESS) break;
        if (_wcsicmp(sname, L"Scsi") == 0) saw_scsi = 1;
        if (_wcsicmp(sname, L"VIDEO") == 0) saw_video = 1;
        n_sub++;
    }
    CHECK(n_sub >= 2 && saw_scsi && saw_video);
    RegCloseKey(dm);

    /* NtEnumerateKey on HARDWARE\DEVICEMAP must not hit STATUS_NO_MORE_ENTRIES at index 0 */
    HANDLE ndm = nt_open_key(L"\\Registry\\Machine\\HARDWARE\\DEVICEMAP");
    if (ndm) {
        BYTE buf[512];
        ULONG ret = 0, nt_sub = 0;
        for (;;) {
            NTSTATUS st = pNtEnumerateKey(ndm, nt_sub, 0 /* KeyBasicInformation */, buf, sizeof(buf), &ret);
            if (st == ST_NO_MORE_ENTRIES) break;
            CHECK(st == ST_SUCCESS);
            if (st != ST_SUCCESS) break;
            nt_sub++;
        }
        CHECK(nt_sub == n_sub && nt_sub >= 2);
        pNtClose(ndm);
    }

    /* Scsi LUN 0 */
    HKEY lun = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0",
        0, KEY_READ, &lun) == ERROR_SUCCESS && lun);
    if (lun) {
        WCHAR id[256] = { 0 }, tp[128] = { 0 }, sn[256] = { 0 };
        CHECK(query_sz(lun, L"Identifier", id, 256) && id[0] != 0);
        CHECK(query_sz(lun, L"Type", tp, 128) && wcscmp(tp, L"DiskPeripheral") == 0);
        CHECK(query_sz(lun, L"SerialNumber", sn, 256) && sn[0] != 0);
        RegCloseKey(lun);
    }

    /* VIDEO */
    HKEY vid = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\VIDEO", 0, KEY_READ, &vid) == ERROR_SUCCESS && vid);
    if (vid) {
        WCHAR v0[256] = { 0 };
        DWORD maxobj = 99;
        CHECK(query_sz(vid, L"\\Device\\Video0", v0, 256));
        static const WCHAR v0_pfx[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\";
        CHECK(_wcsnicmp(v0, v0_pfx, wcslen(v0_pfx)) == 0);
        CHECK(query_dword(vid, L"MaxObjectNumber", &maxobj) && maxobj == 0);
        RegCloseKey(vid);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtOpenKey = (pNtOpenKey_t)(void *)GetProcAddress(nt, "NtOpenKey");
    pNtEnumerateValueKey = (pNtEnumerateValueKey_t)(void *)GetProcAddress(nt, "NtEnumerateValueKey");
    pNtEnumerateKey = (pNtEnumerateKey_t)(void *)GetProcAddress(nt, "NtEnumerateKey");
    pNtClose = (pNtClose_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(pNtOpenKey && pNtEnumerateValueKey && pNtEnumerateKey && pNtClose);
    if (fails) return 1;

    check_control_key(L"SYSTEM\\CurrentControlSet\\Control", L"\\Registry\\Machine\\System\\CurrentControlSet\\Control");
    check_control_key(L"SYSTEM\\ControlSet001\\Control", L"\\Registry\\Machine\\System\\ControlSet001\\Control");
    check_select_key();
    check_hardware_system();
    check_devicemap();

    if (fails) {
        printf("WAVE_1278 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1278_REG_CONTROL_PARITY OK\n");
    return 0;
}
