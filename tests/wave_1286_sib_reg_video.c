/*
 * Wave 1286 (Batch 3): Win11 registry sibling fixes regression test:
 *   1. HKLM\HARDWARE\DEVICEMAP\VIDEO\\Device\\Video0 target
 *      (HKLM\SYSTEM\CurrentControlSet\Control\Video\{<guid>}\0000 and ...\Video)
 *      opens via RegOpenKeyExW and NtOpenKey and carries standard Win11 values
 *      (Device Description, DriverDesc, HardwareInformation.*, qwMemorySize).
 *   2. HKLM\HARDWARE\RESOURCEMAP and HKLM\HARDWARE\ACPI enumerate non-zero volatile subkeys
 *      via RegEnumKeyExW and NtEnumerateKey.
 *   3. HKLM\SYSTEM\CurrentControlSet\Control\{Class\{4d36e968-...}, GraphicsDrivers,
 *      SecurityProviders(+SCHANNEL), Session Manager\Memory Management} contain standard
 *      Win11 default values (non-destructive).
 */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS (NTAPI *pNtOpenKey_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *pNtEnumerateKey_t)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtClose_t)(HANDLE);

#define ST_SUCCESS 0L
#define ST_NO_MORE_ENTRIES ((NTSTATUS)0x8000001AL)

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static pNtOpenKey_t pNtOpenKey;
static pNtEnumerateKey_t pNtEnumerateKey;
static pNtClose_t pNtClose;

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

static int query_qword(HKEY k, const WCHAR *name, ULONGLONG *out)
{
    DWORD type = 0, cb = sizeof(*out);
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    return r == ERROR_SUCCESS && type == REG_QWORD && cb == sizeof(*out);
}

static void test_devicemap_video_target(void)
{
    HKEY vid = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DEVICEMAP\\VIDEO", 0, KEY_READ, &vid) == ERROR_SUCCESS && vid);
    if (!vid) return;

    WCHAR nt_target[256] = { 0 };
    CHECK(query_sz(vid, L"\\Device\\Video0", nt_target, 256));
    RegCloseKey(vid);

    static const WCHAR mach_pfx[] = L"\\Registry\\Machine\\";
    size_t pfx_len = wcslen(mach_pfx);
    CHECK(_wcsnicmp(nt_target, mach_pfx, pfx_len) == 0);
    if (_wcsnicmp(nt_target, mach_pfx, pfx_len) != 0) return;

    const WCHAR *win_sub = nt_target + pfx_len;
    HKEY target = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, win_sub, 0, KEY_READ, &target) == ERROR_SUCCESS && target);
    if (target) {
        WCHAR desc[256] = { 0 }, drv[256] = { 0 }, adap[256] = { 0 }, chip[256] = { 0 }, bios[256] = { 0 };
        ULONGLONG vram = 0;
        CHECK(query_sz(target, L"Device Description", desc, 256) && desc[0] != 0);
        CHECK(query_sz(target, L"DriverDesc", drv, 256) && drv[0] != 0);
        CHECK(query_sz(target, L"HardwareInformation.AdapterString", adap, 256) && adap[0] != 0);
        CHECK(query_sz(target, L"HardwareInformation.ChipType", chip, 256) && chip[0] != 0);
        CHECK(query_sz(target, L"HardwareInformation.BiosString", bios, 256) && bios[0] != 0);
        CHECK(query_qword(target, L"HardwareInformation.qwMemorySize", &vram) && vram > 0);
        RegCloseKey(target);
    }

    /* Full NT path via NtOpenKey must also succeed */
    HANDLE nk = nt_open_key(nt_target);
    if (nk) pNtClose(nk);

    /* Sibling ...\Video subkey next to ...\0000 */
    WCHAR video_sub[256];
    wcsncpy(video_sub, win_sub, 255);
    video_sub[255] = 0;
    WCHAR *last_slash = wcsrchr(video_sub, L'\\');
    CHECK(last_slash != NULL && wcscmp(last_slash, L"\\0000") == 0);
    if (last_slash) {
        wcscpy(last_slash, L"\\Video");
        HKEY vs = NULL;
        CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, video_sub, 0, KEY_READ, &vs) == ERROR_SUCCESS && vs);
        if (vs) {
            WCHAR svc[128] = { 0 };
            CHECK(query_sz(vs, L"Service", svc, 128) && svc[0] != 0);
            RegCloseKey(vs);
        }
    }
}

static void check_subkeys_enum(const WCHAR *win_sub, const WCHAR *nt_path, const WCHAR *const *want, size_t n_want)
{
    HKEY k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, win_sub, 0, KEY_READ, &k) == ERROR_SUCCESS && k);
    if (!k) return;

    int found[8] = { 0 };
    DWORD n_sub = 0;
    for (;;) {
        WCHAR name[128];
        DWORD cch = 128;
        LONG r = RegEnumKeyExW(k, n_sub, name, &cch, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == ERROR_SUCCESS);
        if (r != ERROR_SUCCESS) break;
        for (size_t i = 0; i < n_want && i < 8; i++)
            if (_wcsicmp(name, want[i]) == 0) found[i] = 1;
        n_sub++;
    }
    CHECK(n_sub >= n_want);
    for (size_t i = 0; i < n_want && i < 8; i++) CHECK(found[i]);
    RegCloseKey(k);

    HANDLE nk = nt_open_key(nt_path);
    if (nk) {
        BYTE buf[512];
        ULONG ret = 0, nt_sub = 0;
        for (;;) {
            NTSTATUS st = pNtEnumerateKey(nk, nt_sub, 0 /* KeyBasicInformation */, buf, sizeof(buf), &ret);
            if (st == ST_NO_MORE_ENTRIES) break;
            CHECK(st == ST_SUCCESS);
            if (st != ST_SUCCESS) break;
            nt_sub++;
        }
        CHECK(nt_sub == n_sub && nt_sub >= n_want);
        pNtClose(nk);
    }
}

static void test_resourcemap_and_acpi(void)
{
    static const WCHAR *const rm_want[] = { L"Hardware Abstraction Layer", L"PnP Manager", L"System Resources" };
    check_subkeys_enum(L"HARDWARE\\RESOURCEMAP", L"\\Registry\\Machine\\HARDWARE\\RESOURCEMAP", rm_want, 3);

    HKEY pm = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory", 0, KEY_READ, &pm) == ERROR_SUCCESS && pm);
    if (pm) RegCloseKey(pm);

    static const WCHAR *const acpi_want[] = { L"DSDT", L"FADT", L"RSDT" };
    check_subkeys_enum(L"HARDWARE\\ACPI", L"\\Registry\\Machine\\HARDWARE\\ACPI", acpi_want, 3);
}

static void test_control_skeleton_keys(void)
{
    /* 1. Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318} */
    HKEY cls = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}",
        0, KEY_READ, &cls) == ERROR_SUCCESS && cls);
    if (cls) {
        WCHAR defv[128] = { 0 }, c[64] = { 0 }, cd[128] = { 0 };
        CHECK(query_sz(cls, L"", defv, 128) && wcscmp(defv, L"Display adapters") == 0);
        CHECK(query_sz(cls, L"Class", c, 64) && wcscmp(c, L"Display") == 0);
        CHECK(query_sz(cls, L"ClassDesc", cd, 128) && wcscmp(cd, L"Display adapters") == 0);

        HKEY c0 = NULL;
        CHECK(RegOpenKeyExW(cls, L"0000", 0, KEY_READ, &c0) == ERROR_SUCCESS && c0);
        if (c0) {
            WCHAR dd[256] = { 0 };
            CHECK(query_sz(c0, L"DriverDesc", dd, 256) && dd[0] != 0);
            RegCloseKey(c0);
        }
        RegCloseKey(cls);
    }

    /* 2. Control\GraphicsDrivers */
    HKEY gd = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
                        0, KEY_READ | KEY_SET_VALUE, &gd) == ERROR_SUCCESS && gd);
    if (gd) {
        DWORD tdr_l = 99, tdr_d = 99, hwsch = 99;
        CHECK(query_dword(gd, L"TdrLevel", &tdr_l) && tdr_l == 3);
        CHECK(query_dword(gd, L"TdrDelay", &tdr_d) && tdr_d == 2);
        CHECK(query_dword(gd, L"HwSchMode", &hwsch) && hwsch == 2);
        /* Writable & restored */
        DWORD mod = 5;
        CHECK(RegSetValueExW(gd, L"TdrDelay", 0, REG_DWORD, (const BYTE *)&mod, sizeof(mod)) == ERROR_SUCCESS);
        CHECK(query_dword(gd, L"TdrDelay", &tdr_d) && tdr_d == 5);
        mod = 2;
        CHECK(RegSetValueExW(gd, L"TdrDelay", 0, REG_DWORD, (const BYTE *)&mod, sizeof(mod)) == ERROR_SUCCESS);
        RegCloseKey(gd);
    }

    /* 3. Control\SecurityProviders (+ SCHANNEL) */
    HKEY sp = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders",
                        0, KEY_READ, &sp) == ERROR_SUCCESS && sp);
    if (sp) {
        WCHAR prov[128] = { 0 };
        CHECK(query_sz(sp, L"SecurityProviders", prov, 128) && wcscmp(prov, L"credssp.dll") == 0);
        HKEY sch = NULL;
        CHECK(RegOpenKeyExW(sp, L"SCHANNEL", 0, KEY_READ, &sch) == ERROR_SUCCESS && sch);
        if (sch) {
            DWORD ev = 99;
            CHECK(query_dword(sch, L"EventLogging", &ev) && ev == 1);
            RegCloseKey(sch);
        }
        RegCloseKey(sp);
    }

    /* 4. Control\Session Manager\Memory Management */
    HKEY mm = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                        0, KEY_READ, &mm) == ERROR_SUCCESS && mm);
    if (mm) {
        DWORD cp = 99, dp = 99, lc = 99;
        CHECK(query_dword(mm, L"ClearPageFileAtShutdown", &cp) && cp == 0);
        CHECK(query_dword(mm, L"DisablePagingExecutive", &dp) && dp == 0);
        CHECK(query_dword(mm, L"LargeSystemCache", &lc) && lc == 0);

        WCHAR pf[128] = { 0 };
        DWORD type = 0, cb = sizeof(pf);
        CHECK(RegQueryValueExW(mm, L"PagingFiles", NULL, &type, (BYTE *)pf, &cb) == ERROR_SUCCESS);
        CHECK(type == REG_MULTI_SZ);
        static const WCHAR want_pf[] = L"C:\\pagefile.sys 0 0";
        size_t wlen = wcslen(want_pf);
        CHECK(cb == (wlen + 2) * sizeof(WCHAR));
        CHECK(wcscmp(pf, want_pf) == 0 && pf[wlen + 1] == 0);
        RegCloseKey(mm);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtOpenKey = (pNtOpenKey_t)(void *)GetProcAddress(nt, "NtOpenKey");
    pNtEnumerateKey = (pNtEnumerateKey_t)(void *)GetProcAddress(nt, "NtEnumerateKey");
    pNtClose = (pNtClose_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(pNtOpenKey && pNtEnumerateKey && pNtClose);
    if (g_fail) return 1;

    test_devicemap_video_target();
    test_resourcemap_and_acpi();
    test_control_skeleton_keys();

    if (g_fail) {
        printf("WAVE_1286_SIB_REG_VIDEO FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1286_SIB_REG_VIDEO OK\n");
    return 0;
}
