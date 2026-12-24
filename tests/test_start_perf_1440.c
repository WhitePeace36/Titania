/* Regression tests for B04-START-PERF:
 *   eng2   - ENG-2: display class key & DeviceKey driver metadata seeded before SetupAPI
 *   tdr7   - TDR-7: [-HKLM\SOFTWARE], \SYSTEM, \HARDWARE, [-HKCU\Software\Classes] in .reg files
 *   rg4    - RG-4: REG_PROCESS_APPKEY exclusive (32), cross-process unload held handle (5), second RegReplaceKey (5)
 *   leak6  - LEAK-6: deleted registry keys freed (no unbounded memory growth)
 *   lazy   - ST2-1/STF-6: lazy value loading parity (query/enum/info/set/del/copy/save/HKCR/mt-read)
 *   regsp1 - helper modes for start_perf_1440.sh (hold/write/check)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <psapi.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static DWORD run_cmd(const char *cmd)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    char buf[1024];
    snprintf(buf, sizeof buf, "%s", cmd);
    if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFFu;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0xFFFFFFFEu;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code;
}

static void write_file_str(const char *path, const char *s)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile %s: %lu", path, GetLastError());
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    WriteFile(f, s, (DWORD)strlen(s), &w, NULL);
    CloseHandle(f);
}

static LONG get_sz_w(HKEY k, const WCHAR *name, WCHAR *out, DWORD chars)
{
    DWORD type = 0, cb = chars * sizeof(WCHAR);
    out[0] = 0;
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    if (r == ERROR_SUCCESS && type != REG_SZ && type != REG_EXPAND_SZ) return ERROR_INVALID_DATATYPE;
    return r;
}

static LONG get_qword_w(HKEY k, const WCHAR *name, ULONGLONG *out)
{
    DWORD type = 0, cb = sizeof *out;
    *out = 0;
    LONG r = RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &cb);
    if (r == ERROR_SUCCESS && (type != REG_QWORD || cb != 8)) return ERROR_INVALID_DATATYPE;
    return r;
}

/* ---- ENG-2: display class key & DeviceKey metadata before SetupAPI ---- */
static void test_eng2(void)
{
    static const WCHAR cls_path[] = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000";
    HKEY k = NULL;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls_path, 0, KEY_READ, &k);
    CHECK(r == ERROR_SUCCESS, "open display class 0000 before SetupAPI: %ld", r);
    if (r != ERROR_SUCCESS) return;

    WCHAR desc0[256], ver0[128], date0[128], prov0[128], inf0[128], match0[256];
    ULONGLONG vram0 = 0;
    BYTE ddata[16];
    DWORD dtype = 0, dcb = sizeof ddata;

    CHECK(get_sz_w(k, L"DriverDesc", desc0, 256) == 0 && desc0[0], "DriverDesc missing before SetupAPI");
    CHECK(get_sz_w(k, L"DriverVersion", ver0, 128) == 0 && ver0[0], "DriverVersion missing before SetupAPI");
    CHECK(get_sz_w(k, L"DriverDate", date0, 128) == 0 && date0[0], "DriverDate missing before SetupAPI");
    CHECK(get_sz_w(k, L"ProviderName", prov0, 128) == 0 && prov0[0], "ProviderName missing before SetupAPI");
    CHECK(get_sz_w(k, L"InfPath", inf0, 128) == 0 && inf0[0], "InfPath missing before SetupAPI");
    CHECK(get_sz_w(k, L"MatchingDeviceId", match0, 256) == 0 && match0[0], "MatchingDeviceId missing before SetupAPI");
    CHECK(RegQueryValueExW(k, L"DriverDateData", NULL, &dtype, ddata, &dcb) == 0 && dtype == REG_BINARY && dcb == 8,
          "DriverDateData missing/wrong before SetupAPI: type=%lu cb=%lu", dtype, dcb);
    CHECK(get_qword_w(k, L"HardwareInformation.qwMemorySize", &vram0) == 0 && vram0 > 0,
          "HardwareInformation.qwMemorySize missing before SetupAPI: %llu", (unsigned long long)vram0);
    RegCloseKey(k);

    /* DeviceKey returned by EnumDisplayDevicesW must also have driver values before SetupAPI */
    DISPLAY_DEVICEW dd = { sizeof dd };
    CHECK(EnumDisplayDevicesW(NULL, 0, &dd, 0), "EnumDisplayDevicesW(0) failed");
    static const WCHAR pfx[] = L"\\Registry\\Machine\\";
    CHECK(!_wcsnicmp(dd.DeviceKey, pfx, 18), "DeviceKey prefix: %ls", dd.DeviceKey);
    if (!_wcsnicmp(dd.DeviceKey, pfx, 18)) {
        HKEY dk = NULL;
        r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, dd.DeviceKey + 18, 0, KEY_READ, &dk);
        CHECK(r == ERROR_SUCCESS, "open DeviceKey %ls: %ld", dd.DeviceKey, r);
        if (r == ERROR_SUCCESS) {
            WCHAR b[256];
            ULONGLONG v = 0;
            CHECK(get_sz_w(dk, L"DriverDesc", b, 256) == 0 && b[0], "DeviceKey DriverDesc missing");
            CHECK(get_sz_w(dk, L"DriverVersion", b, 256) == 0 && !wcscmp(b, ver0), "DeviceKey DriverVersion mismatch: '%ls' vs '%ls'", b, ver0);
            CHECK(get_sz_w(dk, L"DriverDate", b, 256) == 0 && !wcscmp(b, date0), "DeviceKey DriverDate mismatch: '%ls' vs '%ls'", b, date0);
            CHECK(get_sz_w(dk, L"ProviderName", b, 256) == 0 && !wcscmp(b, prov0), "DeviceKey ProviderName mismatch: '%ls' vs '%ls'", b, prov0);
            CHECK(get_qword_w(dk, L"HardwareInformation.qwMemorySize", &v) == 0 && v == vram0, "DeviceKey qwMemorySize mismatch");
            RegCloseKey(dk);
        }
    }

    /* Calling SetupAPI must leave the exact same values */
    static const GUID disp_guid = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    HDEVINFO di = SetupDiGetClassDevsW(&disp_guid, NULL, NULL, DIGCF_PRESENT);
    CHECK(di != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW failed");
    if (di != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(di);

    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls_path, 0, KEY_READ, &k);
    CHECK(r == ERROR_SUCCESS, "reopen display class 0000 after SetupAPI: %ld", r);
    if (r == ERROR_SUCCESS) {
        WCHAR desc1[256], ver1[128], date1[128], prov1[128];
        CHECK(get_sz_w(k, L"DriverDesc", desc1, 256) == 0 && !wcscmp(desc0, desc1), "DriverDesc changed after SetupAPI: '%ls' vs '%ls'", desc0, desc1);
        CHECK(get_sz_w(k, L"DriverVersion", ver1, 128) == 0 && !wcscmp(ver0, ver1), "DriverVersion changed after SetupAPI: '%ls' vs '%ls'", ver0, ver1);
        CHECK(get_sz_w(k, L"DriverDate", date1, 128) == 0 && !wcscmp(date0, date1), "DriverDate changed after SetupAPI: '%ls' vs '%ls'", date0, date1);
        CHECK(get_sz_w(k, L"ProviderName", prov1, 128) == 0 && !wcscmp(prov0, prov1), "ProviderName changed after SetupAPI: '%ls' vs '%ls'", prov0, prov1);
        RegCloseKey(k);
    }
}

/* ---- TDR-7: [-HKLM\SOFTWARE], \SYSTEM, \HARDWARE, [-HKCU\Software\Classes] in .reg files ---- */
static void test_tdr7(void)
{
    char dir[MAX_PATH], rf[MAX_PATH], cmd[512];
    GetTempPathA(MAX_PATH - 40, dir);
    snprintf(rf, sizeof rf, "%s\\tdr7_%lu.reg", dir, GetCurrentProcessId());

    /* Canary under HKLM\SOFTWARE must survive [-HKEY_LOCAL_MACHINE\SOFTWARE] */
    HKEY k = NULL;
    CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\TitaniaTdr7Keep", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "create SOFTWARE canary");
    if (k) { RegSetValueExA(k, "Keep", 0, REG_DWORD, (const BYTE *)&(DWORD){ 42 }, 4); RegCloseKey(k); }

    /* Test both regedit /s and reg import on SOFTWARE and SYSTEM */
    write_file_str(rf, "Windows Registry Editor Version 5.00\r\n\r\n[-HKEY_LOCAL_MACHINE\\SOFTWARE]\r\n[-HKEY_LOCAL_MACHINE\\SYSTEM]\r\n");
    snprintf(cmd, sizeof cmd, "C:\\windows\\regedit.exe /s \"%s\"", rf);
    CHECK(run_cmd(cmd) == 0, "regedit /s [-SOFTWARE]/[-SYSTEM]");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\TitaniaTdr7Keep", 0, KEY_READ, &k) == 0, "SOFTWARE canary deleted by regedit!");
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet", 0, KEY_READ, &k) == 0, "SYSTEM\\CurrentControlSet deleted by regedit!");
    if (k) { RegCloseKey(k); k = NULL; }

    snprintf(cmd, sizeof cmd, "C:\\windows\\system32\\reg.exe import \"%s\"", rf);
    CHECK(run_cmd(cmd) == 0, "reg import [-SOFTWARE]/[-SYSTEM]");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\TitaniaTdr7Keep", 0, KEY_READ, &k) == 0, "SOFTWARE canary deleted by reg import!");
    if (k) { RegCloseKey(k); k = NULL; }
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SOFTWARE\\TitaniaTdr7Keep");

    /* HKLM\HARDWARE: root stays, subkeys and values go, exit 0 (RUN29 KK) */
    CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\TitaniaTdr7Sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "create HARDWARE canary");
    if (k) { RegCloseKey(k); k = NULL; }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE", 0, KEY_SET_VALUE, &k) == 0) {
        RegSetValueExA(k, "Tdr7Val", 0, REG_DWORD, (const BYTE *)&(DWORD){ 7 }, 4);
        RegCloseKey(k); k = NULL;
    }
    write_file_str(rf, "REGEDIT4\r\n\r\n[-HKEY_LOCAL_MACHINE\\HARDWARE]\r\n");
    snprintf(cmd, sizeof cmd, "C:\\windows\\regedit.exe /s \"%s\"", rf);
    CHECK(run_cmd(cmd) == 0, "regedit /s [-HARDWARE]");
    LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE", 0, KEY_READ, &k);
    CHECK(r == 0, "HKLM\\HARDWARE root disappeared after [-HKLM\\HARDWARE]: %ld", r);
    if (r == 0) {
        DWORD sk = 99, nv = 99;
        RegQueryInfoKeyA(k, NULL, NULL, NULL, &sk, NULL, NULL, &nv, NULL, NULL, NULL, NULL);
        CHECK(sk == 0 && nv == 0, "HKLM\\HARDWARE not emptied: keys=%lu vals=%lu", sk, nv);
        RegCloseKey(k); k = NULL;
    }

    /* HKCU\Software\Classes: root stays, subkeys and values go, exit 0 (RUN29 KK) */
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaTdr7Cls", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "create HKCU Classes canary");
    if (k) { RegCloseKey(k); k = NULL; }
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes", 0, KEY_SET_VALUE, &k) == 0) {
        RegSetValueExA(k, "Tdr7Val", 0, REG_DWORD, (const BYTE *)&(DWORD){ 9 }, 4);
        RegCloseKey(k); k = NULL;
    }
    write_file_str(rf, "REGEDIT4\r\n\r\n[-HKEY_CURRENT_USER\\Software\\Classes]\r\n");
    snprintf(cmd, sizeof cmd, "C:\\windows\\regedit.exe /s \"%s\"", rf);
    CHECK(run_cmd(cmd) == 0, "regedit /s [-HKCU\\Software\\Classes]");
    r = RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes", 0, KEY_READ, &k);
    CHECK(r == 0, "HKCU\\Software\\Classes root disappeared after [-HKCU\\Software\\Classes]: %ld", r);
    if (r == 0) {
        DWORD sk = 99, nv = 99;
        RegQueryInfoKeyA(k, NULL, NULL, NULL, &sk, NULL, NULL, &nv, NULL, NULL, NULL, NULL);
        CHECK(sk == 0 && nv == 0, "HKCU\\Software\\Classes not emptied: keys=%lu vals=%lu", sk, nv);
        RegCloseKey(k); k = NULL;
    }

    DeleteFileA(rf);
}

/* ---- RG-4: REG_PROCESS_APPKEY exclusive (32), cross-process unload (5), second RegReplaceKey (5) ---- */
static void test_rg4(const char *self)
{
    BOOLEAN was;
    BOOLEAN (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlAdjustPrivilege");
    CHECK(priv != NULL, "RtlAdjustPrivilege");
    if (!priv) return;
    priv(17, TRUE, FALSE, &was); /* SeBackupPrivilege */
    priv(18, TRUE, FALSE, &was); /* SeRestorePrivilege */

    char dir[MAX_PATH], f_app[MAX_PATH], f_load[MAX_PATH], f_new1[MAX_PATH], f_old1[MAX_PATH], f_new2[MAX_PATH], f_old2[MAX_PATH], cmd[1024];
    GetTempPathA(MAX_PATH - 60, dir);
    DWORD pid = GetCurrentProcessId();
    snprintf(f_app, sizeof f_app, "%s\\rg4_app_%lu.dat", dir, pid);
    snprintf(f_load, sizeof f_load, "%s\\rg4_load_%lu.dat", dir, pid);
    snprintf(f_new1, sizeof f_new1, "%s\\rg4_new1_%lu.dat", dir, pid);
    snprintf(f_old1, sizeof f_old1, "%s\\rg4_old1_%lu.dat", dir, pid);
    snprintf(f_new2, sizeof f_new2, "%s\\rg4_new2_%lu.dat", dir, pid);
    snprintf(f_old2, sizeof f_old2, "%s\\rg4_old2_%lu.dat", dir, pid);

    /* (a) REG_PROCESS_APPKEY (1) exclusive locking: same-process and cross-process */
    HKEY a1 = NULL, a2 = NULL;
    LONG r = RegLoadAppKeyA(f_app, &a1, KEY_ALL_ACCESS, 1 /* REG_PROCESS_APPKEY */, 0);
    CHECK(r == 0 && a1 != NULL, "RegLoadAppKey exclusive first: %ld", r);
    r = RegLoadAppKeyA(f_app, &a2, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == ERROR_SHARING_VIOLATION, "RegLoadAppKey shared while exclusive open (same proc): %ld (want 32)", r);
    if (a2) { RegCloseKey(a2); a2 = NULL; }
    snprintf(cmd, sizeof cmd, "\"%s\" rg4-app \"%s\" 0", self, f_app);
    CHECK(run_cmd(cmd) == ERROR_SHARING_VIOLATION, "RegLoadAppKey shared while exclusive open (child proc): want 32");
    snprintf(cmd, sizeof cmd, "\"%s\" rg4-load \"%s\"", self, f_app);
    CHECK(run_cmd(cmd) == ERROR_SHARING_VIOLATION, "RegLoadKey of app hive open in parent (child proc): want 32");
    RegCloseKey(a1); a1 = NULL;

    /* Shared open, then exclusive must fail with 32, shared must succeed (0) */
    r = RegLoadAppKeyA(f_app, &a1, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == 0 && a1 != NULL, "RegLoadAppKey shared first: %ld", r);
    r = RegLoadAppKeyA(f_app, &a2, KEY_ALL_ACCESS, 1, 0);
    CHECK(r == ERROR_SHARING_VIOLATION, "RegLoadAppKey exclusive while shared open (same proc): %ld (want 32)", r);
    if (a2) { RegCloseKey(a2); a2 = NULL; }
    snprintf(cmd, sizeof cmd, "\"%s\" rg4-app \"%s\" 1", self, f_app);
    CHECK(run_cmd(cmd) == ERROR_SHARING_VIOLATION, "RegLoadAppKey exclusive while shared open (child proc): want 32");
    snprintf(cmd, sizeof cmd, "\"%s\" rg4-app \"%s\" 0", self, f_app);
    CHECK(run_cmd(cmd) == 0, "RegLoadAppKey shared while shared open (child proc): want 0");
    RegCloseKey(a1); a1 = NULL;

    /* Prepare hive files for (b) and (c) */
    HKEY tmp = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "TitaniaRg4Src\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &tmp, NULL) == 0, "create src");
    if (tmp) { RegSetValueExA(tmp, "V", 0, REG_DWORD, (const BYTE *)&(DWORD){ 1 }, 4); RegCloseKey(tmp); }
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "TitaniaRg4Src", 0, KEY_READ, &tmp) == 0, "open src");
    if (tmp) {
        CHECK(RegSaveKeyA(tmp, f_load, NULL) == 0, "save f_load");
        CHECK(RegSaveKeyA(tmp, f_new1, NULL) == 0, "save f_new1");
        CHECK(RegSaveKeyA(tmp, f_new2, NULL) == 0, "save f_new2");
        RegCloseKey(tmp);
    }
    RegDeleteTreeA(HKEY_CURRENT_USER, "TitaniaRg4Src");

    /* (b) RegUnLoadKey while another process holds an open handle -> ERROR_ACCESS_DENIED (5) */
    CHECK(RegLoadKeyA(HKEY_USERS, "TitaniaRg4Hold", f_load) == 0, "RegLoadKey TitaniaRg4Hold");
    char ev_ready_name[64], ev_stop_name[64];
    snprintf(ev_ready_name, sizeof ev_ready_name, "Local\\TTRg4Ready_%lu", pid);
    snprintf(ev_stop_name, sizeof ev_stop_name, "Local\\TTRg4Stop_%lu", pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_stop = CreateEventA(NULL, TRUE, FALSE, ev_stop_name);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" rg4-hold \"%s\" \"%s\"", self, ev_ready_name, ev_stop_name);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn rg4-hold");
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "rg4-hold ready");
        r = RegUnLoadKeyA(HKEY_USERS, "TitaniaRg4Hold");
        CHECK(r == ERROR_ACCESS_DENIED, "RegUnLoadKey while child holds handle: %ld (want 5)", r);
        /* Hive must still be loaded and readable */
        HKEY ck = NULL;
        CHECK(RegOpenKeyExA(HKEY_USERS, "TitaniaRg4Hold\\Sub", 0, KEY_READ, &ck) == 0, "hive still accessible after refused unload");
        if (ck) RegCloseKey(ck);
        SetEvent(ev_stop);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_stop);

    /* (c) Second RegReplaceKey -> ERROR_ACCESS_DENIED (5) */
    r = RegReplaceKeyA(HKEY_USERS, "TitaniaRg4Hold", f_new1, f_old1);
    CHECK(r == 0, "first RegReplaceKey: %ld", r);
    CHECK(GetFileAttributesA(f_new1) == INVALID_FILE_ATTRIBUTES, "new1 should be moved away after first RegReplaceKey");
    CHECK(GetFileAttributesA(f_old1) != INVALID_FILE_ATTRIBUTES, "old1 should exist after first RegReplaceKey");
    r = RegReplaceKeyA(HKEY_USERS, "TitaniaRg4Hold", f_new2, f_old2);
    CHECK(r == ERROR_ACCESS_DENIED, "second RegReplaceKey: %ld (want 5)", r);
    CHECK(RegUnLoadKeyA(HKEY_USERS, "TitaniaRg4Hold") == 0, "final RegUnLoadKey TitaniaRg4Hold");

    /* (d) RegLoadAppKey on regf hive with subkeys + cross-process refresh + subkey delete + close (pins Builder::add_child parent refcount) */
    a1 = NULL;
    r = RegLoadAppKeyA(f_load, &a1, KEY_ALL_ACCESS, 0, 0);
    CHECK(r == 0 && a1 != NULL, "RegLoadAppKey regf with subkeys: %ld", r);
    if (a1) {
        snprintf(cmd, sizeof cmd, "\"%s\" rg4-app-mod \"%s\"", self, f_load);
        CHECK(run_cmd(cmd) == 0, "rg4-app-mod child failed");
        /* Query triggers refresh_private_hives (loads regf into stack Key fresh + sync set_parent) */
        HKEY s2 = NULL;
        CHECK(RegOpenKeyExA(a1, "Sub2", 0, KEY_READ, &s2) == 0, "parent sees Sub2 after regf refresh");
        if (s2) RegCloseKey(s2);
        CHECK(RegOpenKeyExA(a1, "Sub", 0, KEY_READ, &s2) == ERROR_FILE_NOT_FOUND, "parent sees Sub deleted after regf refresh");
        for (int i = 0; i < 6; i++) {
            char cn[16]; snprintf(cn, sizeof cn, "C%d", i);
            HKEY ck = NULL;
            if (!RegCreateKeyExA(a1, cn, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ck, NULL)) RegCloseKey(ck);
            RegDeleteKeyA(a1, cn);
        }
        RegCloseKey(a1);
        a1 = NULL;
        /* Touch registry to drain deferred_free and verify zero heap/stack corruption */
        HKEY chk = NULL;
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &chk) == 0, "post-regf-unload drain ok");
        if (chk) RegCloseKey(chk);
    }

    DeleteFileA(f_app); DeleteFileA(f_load); DeleteFileA(f_new1); DeleteFileA(f_old1); DeleteFileA(f_new2); DeleteFileA(f_old2);
}

/* ---- LEAK-6: deleted registry keys do not leak memory ---- */
static SIZE_T private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX pmc = { sizeof pmc };
    if (GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc))
        return pmc.PrivateUsage;
    return 0;
}

struct RaceCtx { volatile LONG stop; int hkcr; };
static DWORD WINAPI leak6_race_opener(void *p)
{
    struct RaceCtx *c = (struct RaceCtx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HKEY k = NULL;
        if (!c->hkcr) {
            if (!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaLeak6\\Race", 0, KEY_READ, &k))
                RegCloseKey(k);
        } else {
            if (!RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaLeak6CrRace", 0, KEY_READ, &k))
                RegCloseKey(k);
        }
    }
    return 0;
}

static void test_leak6(void)
{
    HKEY root = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaLeak6", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &root, NULL) == 0, "create leak6 root");
    if (!root) return;

    /* Concurrent open/close vs delete on normal key & HKCR key (pins refcount double-free & HKCR UAF) */
    struct RaceCtx rc_cu = { 0, 0 }, rc_cr = { 0, 1 };
    HANDLE t1 = CreateThread(NULL, 0, leak6_race_opener, &rc_cu, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, leak6_race_opener, &rc_cr, 0, NULL);
    for (int i = 0; i < 400; i++) {
        HKEY k = NULL;
        if (!RegCreateKeyExA(root, "Race", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k);
        RegDeleteKeyA(root, "Race");
        if (!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaLeak6CrRace", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k);
        if (!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaLeak6CrRace", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k);
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaLeak6CrRace");
        RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaLeak6CrRace");
    }
    InterlockedExchange(&rc_cu.stop, 1);
    InterlockedExchange(&rc_cr.stop, 1);
    WaitForSingleObject(t1, 10000); CloseHandle(t1);
    WaitForSingleObject(t2, 10000); CloseHandle(t2);

    /* Verify open handle to deleted key still returns ERROR_KEY_DELETED safely */
    HKEY held = NULL;
    CHECK(RegCreateKeyExA(root, "HeldSub\\Deep", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &held, NULL) == 0, "create HeldSub\\Deep");
    CHECK(RegDeleteTreeA(root, "HeldSub") == 0, "delete HeldSub while handle held");
    DWORD t = 0, cb = 4;
    LONG r = RegQueryValueExA(held, "x", NULL, &t, (BYTE *)&t, &cb);
    CHECK(r == ERROR_KEY_DELETED, "query deleted key handle: %ld (want 1018)", r);
    RegCloseKey(held);

    char name[96];
    /* Warm up allocator and trigger initial 1 MB log compaction (~8.5k keys) before baseline snapshot */
    for (int i = 0; i < 9500; i++) {
        HKEY k = NULL;
        snprintf(name, sizeof name, "WarmupKeyWithLongNameToAvoidSSO_%06d", i);
        if (!RegCreateKeyExA(root, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k);
        RegDeleteKeyA(root, name);
    }
    SIZE_T before = private_bytes();
    CHECK(before > 0, "GetProcessMemoryInfo returned 0");
    for (int i = 0; i < 15000; i++) {
        HKEY k = NULL;
        snprintf(name, sizeof name, "LeakCheckKeyWithLongNameToAvoidSSO_%06d", i);
        if (!RegCreateKeyExA(root, name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k);
        RegDeleteKeyA(root, name);
    }
    SIZE_T after = private_bytes();
    SIZE_T delta = after > before ? after - before : 0;
    CHECK(delta < 512 * 1024, "LEAK-6: 15000 create/delete keys grew private memory by %lu KB (before=%lu KB after=%lu KB)",
          (unsigned long)(delta / 1024), (unsigned long)(before / 1024), (unsigned long)(after / 1024));
    RegCloseKey(root);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaLeak6");
}

/* ---- ST2-1/STF-6: lazy value loading parity + concurrent reader safety ---- */
struct MtCtx { HKEY hk; const char *val; int ok; };
static DWORD WINAPI mt_reader(void *p)
{
    struct MtCtx *c = (struct MtCtx *)p;
    c->ok = 1;
    for (int i = 0; i < 50; i++) {
        char buf[64]; DWORD type = 0, cb = sizeof buf;
        if (RegQueryValueExA(c->hk, c->val, NULL, &type, (BYTE *)buf, &cb) != 0 || type != REG_SZ || strcmp(buf, "LazyValueData") != 0)
            c->ok = 0;
    }
    return 0;
}

static void test_lazy(const char *self, int child_phase)
{
    if (!child_phase) {
        /* Populate keys with multiple value types (SZ, EXPAND_SZ, DWORD, BINARY, MULTI_SZ, default value) */
        HKEY k = NULL;
        CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaLazyTest\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "create lazy key");
        if (!k) return;
        DWORD dw = 0x12345678u;
        BYTE bin[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        const char msz[] = "one\0two\0";
        CHECK(RegSetValueExA(k, "", 0, REG_SZ, (const BYTE *)"DefVal", 7) == 0, "set def");
        CHECK(RegSetValueExA(k, "StrVal", 0, REG_SZ, (const BYTE *)"LazyValueData", 14) == 0, "set sz");
        CHECK(RegSetValueExA(k, "DwordVal", 0, REG_DWORD, (const BYTE *)&dw, 4) == 0, "set dw");
        CHECK(RegSetValueExA(k, "BinVal", 0, REG_BINARY, bin, 4) == 0, "set bin");
        CHECK(RegSetValueExA(k, "MultiVal", 0, REG_MULTI_SZ, (const BYTE *)msz, sizeof msz) == 0, "set msz");
        RegCloseKey(k);
        /* Run child in same prefix so it reads from snapshot/log freshly */
        char cmd[512];
        snprintf(cmd, sizeof cmd, "\"%s\" lazy-check", self);
        CHECK(run_cmd(cmd) == 0, "lazy-check child failed");
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaLazyTest");
        return;
    }
    /* Child phase: fresh process reading freshly loaded keys (unmaterialized until touched) */
    HKEY k = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaLazyTest\\Sub", 0, KEY_ALL_ACCESS, &k) == 0, "open lazy key");
    if (!k) return;

    /* Concurrent reads on unmaterialized key (exercises RegRdLock -> upgrade -> materialize) */
    HANDLE ts[4];
    struct MtCtx ctx[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].hk = k; ctx[i].val = "StrVal"; ctx[i].ok = 0;
        ts[i] = CreateThread(NULL, 0, mt_reader, &ctx[i], 0, NULL);
    }
    WaitForMultipleObjects(4, ts, TRUE, 10000);
    for (int i = 0; i < 4; i++) { CloseHandle(ts[i]); CHECK(ctx[i].ok, "mt_reader %d failed", i); }

    /* QueryInfo, EnumValue order, RegGetValue, SetValue (must keep other values!), DeleteValue */
    DWORD nv = 0, mvn = 0, mvd = 0;
    CHECK(RegQueryInfoKeyA(k, NULL, NULL, NULL, NULL, NULL, NULL, &nv, &mvn, &mvd, NULL, NULL) == 0 && nv == 5,
          "QueryInfo nv=%lu (want 5)", nv);
    char vn[64], vb[64]; DWORD vnl = sizeof vn, vbl = sizeof vb, vt = 0;
    CHECK(RegEnumValueA(k, 0, vn, &vnl, NULL, &vt, (BYTE *)vb, &vbl) == 0 && !strcmp(vn, "") && !strcmp(vb, "DefVal"),
          "EnumValue[0]: name='%s' val='%s'", vn, vb);
    DWORD dw = 0, dcb = 4;
    CHECK(RegGetValueA(HKEY_CURRENT_USER, "Software\\TitaniaLazyTest\\Sub", "DwordVal", RRF_RT_REG_DWORD, NULL, &dw, &dcb) == 0 && dw == 0x12345678u,
          "RegGetValue DwordVal=%#lx", dw);
    /* Mutate one value on the key and verify all other values survive */
    DWORD dw2 = 99;
    CHECK(RegSetValueExA(k, "Added", 0, REG_DWORD, (const BYTE *)&dw2, 4) == 0, "SetValue Added");
    BYTE bin[4] = { 0 }; DWORD bcb = 4;
    CHECK(RegQueryValueExA(k, "BinVal", NULL, &vt, bin, &bcb) == 0 && vt == REG_BINARY && bcb == 4 && bin[0] == 0xDE && bin[3] == 0xEF,
          "BinVal after SetValue");
    CHECK(RegDeleteValueA(k, "Added") == 0, "DeleteValue Added");
    RegCloseKey(k);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "rg4-app") && argc >= 4) {
        HKEY a = NULL;
        LONG r = RegLoadAppKeyA(argv[2], &a, KEY_ALL_ACCESS, (DWORD)strtoul(argv[3], NULL, 0), 0);
        if (a) RegCloseKey(a);
        return (int)r;
    }
    if (!strcmp(argv[1], "rg4-app-mod") && argc >= 3) {
        HKEY a = NULL, sub = NULL;
        LONG r = RegLoadAppKeyA(argv[2], &a, KEY_ALL_ACCESS, 0, 0);
        if (r) return (int)r;
        if (!RegCreateKeyExA(a, "Sub2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL)) {
            DWORD v = 7;
            RegSetValueExA(sub, "W", 0, REG_DWORD, (const BYTE *)&v, 4);
            RegCloseKey(sub);
        }
        RegDeleteKeyA(a, "Sub");
        RegCloseKey(a);
        return 0;
    }
    if (!strcmp(argv[1], "rg4-load") && argc >= 3) {
        BOOLEAN was;
        BOOLEAN (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlAdjustPrivilege");
        if (priv) { priv(17, TRUE, FALSE, &was); priv(18, TRUE, FALSE, &was); }
        LONG r = RegLoadKeyA(HKEY_USERS, "TitaniaRg4FromChild", argv[2]);
        if (r == 0) RegUnLoadKeyA(HKEY_USERS, "TitaniaRg4FromChild");
        return (int)r;
    }
    if (!strcmp(argv[1], "rg4-hold") && argc >= 4) {
        HKEY k = NULL;
        LONG r = RegOpenKeyExA(HKEY_USERS, "TitaniaRg4Hold\\Sub", 0, KEY_READ, &k);
        HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE ev_stop = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }
        if (ev_stop) { WaitForSingleObject(ev_stop, 10000); CloseHandle(ev_stop); }
        if (k) RegCloseKey(k);
        return (int)r;
    }
    if (!strcmp(argv[1], "lazy-check")) {
        test_lazy(argv[0], 1);
        return fails != 0;
    }
    if (!strcmp(argv[1], "regsp1-hold")) {
        /* Load registry and wait until stdin closes */
        HKEY k = NULL;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE", 0, KEY_READ, &k)) RegCloseKey(k);
        printf("HOLD READY\n");
        char ch;
        DWORD n = 0;
        ReadFile(GetStdHandle(STD_INPUT_HANDLE), &ch, 1, &n, NULL);
        return 0;
    }
    if (!strcmp(argv[1], "regsp1-write")) {
        HKEY k = NULL;
        DWORD v = 1;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\TitaniaRegSp1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1;
        RegSetValueExA(k, "Marker", 0, REG_DWORD, (const BYTE *)&v, 4);
        RegCloseKey(k);
        return 0;
    }
    if (!strcmp(argv[1], "regsp1-check")) {
        HKEY k = NULL;
        DWORD v = 0, cb = 4, t = 0;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\TitaniaRegSp1", 0, KEY_READ, &k)) return 1;
        LONG r = RegQueryValueExA(k, "Marker", NULL, &t, (BYTE *)&v, &cb);
        RegCloseKey(k);
        return (r == 0 && t == REG_DWORD && v == 1) ? 0 : 2;
    }
    if (!strcmp(argv[1], "regsp1-redist-write")) {
        /* Write the dotnet48 HKLM detection key (matching redist.cpp CHK_REG) without compacting */
        HKEY k = NULL;
        DWORD one = 1;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL)) return 1;
        RegSetValueExA(k, "Install", 0, REG_DWORD, (const BYTE *)&one, 4);
        RegSetValueExA(k, "Version", 0, REG_SZ, (const BYTE *)"4.8.03761", 10);
        RegCloseKey(k);
        return 0;
    }
    if (!strcmp(argv[1], "lazy-dup-check")) {
        /* Pins review #133 #3: duplicate/case-variant [Key] sections + NUL + HKCR RegDeleteTree(h, NULL) */
        HKEY k = NULL;
        char b[64] = ""; DWORD t = 0, cb = sizeof b;
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaDup", 0, KEY_READ, &k) == 0, "open TitaniaDup");
        if (k) {
            cb = sizeof b;
            CHECK(RegQueryValueExA(k, "a", NULL, &t, (BYTE *)b, &cb) == 0 && t == REG_SZ && !strcmp(b, "from_first"),
                  "TitaniaDup.a='%s'", b);
            cb = sizeof b;
            CHECK(RegQueryValueExA(k, "b", NULL, &t, (BYTE *)b, &cb) == 0 && t == REG_SZ && !strcmp(b, "from_second"),
                  "TitaniaDup.b='%s'", b);
            cb = sizeof b;
            CHECK(RegQueryValueExA(k, "m", NULL, &t, (BYTE *)b, &cb) == ERROR_FILE_NOT_FOUND,
                  "TitaniaDup.m leaked from intervening section!");
            RegCloseKey(k);
        }
        k = NULL;
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaMiddle", 0, KEY_READ, &k) == 0, "open TitaniaMiddle");
        if (k) {
            cb = sizeof b;
            CHECK(RegQueryValueExA(k, "m", NULL, &t, (BYTE *)b, &cb) == 0 && t == REG_SZ && !strcmp(b, "must_not_leak"),
                  "TitaniaMiddle.m='%s'", b);
            RegCloseKey(k);
        }
        /* RegDeleteTree(h, NULL) on HKCR key whose HKLM machine half has unmaterialized values */
        k = NULL;
        CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaLazyCrDel", 0, KEY_ALL_ACCESS, &k) == 0, "open HKCR TitaniaLazyCrDel");
        if (k) {
            CHECK(RegDeleteTreeA(k, NULL) == 0, "RegDeleteTree(HKCR\\TitaniaLazyCrDel, NULL)");
            RegCloseKey(k);
        }
        k = NULL;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaLazyCrDel", 0, KEY_READ, &k)) {
            cb = sizeof b;
            CHECK(RegQueryValueExA(k, "mv", NULL, &t, (BYTE *)b, &cb) == ERROR_FILE_NOT_FOUND,
                  "HKLM TitaniaLazyCrDel.mv survived unmaterialized RegDeleteTree(h, NULL)!");
            RegCloseKey(k);
        }
        return fails != 0;
    }
    if (!strcmp(argv[1], "lazy-wine-check")) {
        /* Pins review #145 #2: WINE REGISTRY duplicate/case-variant [Key] sections decode wine escapes mid-loop */
        HKEY k = NULL;
        WCHAR b[64] = L""; DWORD t = 0, cb = sizeof b;
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaWineDup", 0, KEY_READ, &k) == 0, "open TitaniaWineDup");
        if (k) {
            cb = sizeof b;
            CHECK(RegQueryValueExW(k, L"a\u00e9\t1", NULL, &t, (BYTE *)b, &cb) == 0 && t == REG_SZ && !wcscmp(b, L"w1"),
                  "TitaniaWineDup wine-escaped name missing/corrupt");
            cb = sizeof b;
            CHECK(RegQueryValueExW(k, L"b", NULL, &t, (BYTE *)b, &cb) == 0 && t == REG_SZ && !wcscmp(b, L"w2"),
                  "TitaniaWineDup.b missing/corrupt");
            cb = sizeof b;
            CHECK(RegQueryValueExW(k, L"mid", NULL, &t, (BYTE *)b, &cb) == ERROR_FILE_NOT_FOUND,
                  "TitaniaWineDup.mid leaked from intervening section!");
            RegCloseKey(k);
        }
        return fails != 0;
    }
    if (!strcmp(argv[1], "eng2-write-stale")) {
        HKEY k = NULL;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) return 1;
        RegSetValueExA(k, "DriverDesc", 0, REG_SZ, (const BYTE *)"OldStaleCard 9000", 18);
        RegCloseKey(k);
        return 0;
    }
    if (!strcmp(argv[1], "eng2-check-fresh")) {
        HKEY k = NULL;
        char b[256] = "";
        DWORD t = 0, cb = sizeof b;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000", 0, KEY_READ, &k)) return 1;
        LONG r = RegQueryValueExA(k, "DriverDesc", NULL, &t, (BYTE *)b, &cb);
        RegCloseKey(k);
        return (r == 0 && strcmp(b, "OldStaleCard 9000") != 0 && b[0] != 0) ? 0 : 2;
    }

    for (int a = 1; a < argc; a++) {
        if (!strcmp(argv[a], "eng2")) test_eng2();
        else if (!strcmp(argv[a], "tdr7")) test_tdr7();
        else if (!strcmp(argv[a], "rg4")) test_rg4(argv[0]);
        else if (!strcmp(argv[a], "leak6")) test_leak6();
        else if (!strcmp(argv[a], "lazy")) test_lazy(argv[0], 0);
        else { CHECK(0, "unknown case %s", argv[a]); }
    }
    if (!fails) printf("START PERF 1440 OK\n");
    return fails != 0;
}
