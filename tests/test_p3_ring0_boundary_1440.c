/*
 * Phase 3.1 (w1440-p3-ring0-boundary): Ring-0 boundary & clean .sys diagnostics regression test.
 *
 * Verifies:
 *  1. SCM CreateService / QueryServiceConfig / StartService / QueryServiceStatus / ControlService /
 *     DeleteService on third-party SERVICE_KERNEL_DRIVER (missing, bad PE, valid x64 PE32+):
 *     authentic errors, never SERVICE_RUNNING, deduplicated diagnostic log
 *     "unsupported kernel driver requested: fake_ring0_test.sys".
 *  2. NtLoadDriver / ZwLoadDriver & NtUnloadDriver / ZwUnloadDriver:
 *     NULL / bad pointer / odd length / empty UNICODE_STRING -> STATUS_ACCESS_VIOLATION /
 *     STATUS_OBJECT_NAME_INVALID; without SeLoadDriverPrivilege -> STATUS_PRIVILEGE_NOT_HELD;
 *     with SeLoadDriverPrivilege enabled -> authentic NTSTATUS failures for malformed paths,
 *     missing keys, missing images, bad PEs, built-in AFD (STATUS_IMAGE_ALREADY_LOADED /
 *     STATUS_INVALID_DEVICE_REQUEST), and valid third-party x64 PE32+ (STATUS_DRIVER_BLOCKED,
 *     never STATUS_SUCCESS, deduplicated diagnostic log "unsupported kernel driver requested:
 *     fake_ntload_test.sys").
 *  3. Virtual device boundary & DeviceIoControl / NtDeviceIoControlFile:
 *     legitimate virtual devices (\\.\NUL, \\?\NUL, \\.\MountPointManager, \\.\Nsi, \\?\Nsi,
 *     \\.\KsecDD, \\?\KsecDD, \Device\Null, \Device\Nsi, \Device\KsecDD, \Device\Afd) open;
 *     unknown third-party device paths (\\.\NonExistentThirdPartyRing0Dev, \\?\..., \\?\GLOBALROOT\...)
 *     fail cleanly without creating CWD files; unsupported IOCTLs, non-file handles, and bad
 *     guest buffer / OVERLAPPED / IOSB pointers fail cleanly without crashing.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fails++; \
        printf("FAIL line %d (%s): ", __LINE__, #cond); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#ifndef ERROR_DRIVER_BLOCKED
#define ERROR_DRIVER_BLOCKED 1275
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_DEVICE_REQUEST
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID    ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_PATH_NOT_FOUND
#define STATUS_OBJECT_PATH_NOT_FOUND  ((NTSTATUS)0xC000003AL)
#endif
#ifndef STATUS_OBJECT_PATH_SYNTAX_BAD
#define STATUS_OBJECT_PATH_SYNTAX_BAD ((NTSTATUS)0xC000003BL)
#endif
#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD     ((NTSTATUS)0xC0000061L)
#endif
#ifndef STATUS_INVALID_IMAGE_FORMAT
#define STATUS_INVALID_IMAGE_FORMAT   ((NTSTATUS)0xC000007BL)
#endif
#ifndef STATUS_IMAGE_ALREADY_LOADED
#define STATUS_IMAGE_ALREADY_LOADED   ((NTSTATUS)0xC000010EL)
#endif
#ifndef STATUS_DRIVER_BLOCKED
#define STATUS_DRIVER_BLOCKED         ((NTSTATUS)0xC000036CL)
#endif

typedef NTSTATUS (WINAPI *NtLoadDriver_t)(const UNICODE_STRING *);
typedef NTSTATUS (WINAPI *NtUnloadDriver_t)(const UNICODE_STRING *);
typedef NTSTATUS (WINAPI *NtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                          PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *NtDeviceIoControlFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
                                                   ULONG, PVOID, ULONG, PVOID, ULONG);

static NtLoadDriver_t pNtLoadDriver;
static NtLoadDriver_t pZwLoadDriver;
static NtUnloadDriver_t pNtUnloadDriver;
static NtUnloadDriver_t pZwUnloadDriver;
static NtCreateFile_t pNtCreateFile;
static NtDeviceIoControlFile_t pNtDeviceIoControlFile;

static BOOL write_raw_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = (!len || (WriteFile(f, data, len, &wr, NULL) && wr == len));
    CloseHandle(f);
    return ok;
}

static BOOL write_minimal_pe64(const WCHAR *path)
{
    BYTE buf[0x40 + 24 + 0xF0];
    memset(buf, 0, sizeof buf);
    buf[0] = 'M';
    buf[1] = 'Z';
    DWORD pe_off = 0x40;
    WORD machine = 0x8664;
    WORD opt_size = 0xF0;
    WORD opt_magic = 0x020B;
    memcpy(buf + 0x3C, &pe_off, 4);
    memcpy(buf + pe_off, "PE\0\0", 4);
    memcpy(buf + pe_off + 4, &machine, 2);
    memcpy(buf + pe_off + 20, &opt_size, 2);
    memcpy(buf + pe_off + 24, &opt_magic, 2);
    return write_raw_file(path, buf, sizeof buf);
}

static void init_us(UNICODE_STRING *us, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}

static BOOL set_load_driver_priv(BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return FALSE;
    TOKEN_PRIVILEGES tp;
    memset(&tp, 0, sizeof tp);
    tp.PrivilegeCount = 1;
    BOOL ok = LookupPrivilegeValueW(NULL, L"SeLoadDriverPrivilege", &tp.Privileges[0].Luid);
    if (ok) {
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        SetLastError(0);
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

static void cleanup_service(SC_HANDLE scm, const WCHAR *name)
{
    SC_HANDLE h = OpenServiceW(scm, name, DELETE);
    if (h) {
        DeleteService(h);
        CloseServiceHandle(h);
    }
}

static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    size_t nl = strlen(needle);
    if (!nl) return 0;
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        n++;
        p += nl;
    }
    return n;
}

static void run_driver_child_tests(void)
{
    WCHAR tmp[MAX_PATH], drv_scm[MAX_PATH], drv_nt[MAX_PATH], drv_slash[MAX_PATH], drv_miss[MAX_PATH], drv_bad[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(drv_scm, MAX_PATH, L"%lsfake_ring0_test.sys", tmp);
    swprintf(drv_nt, MAX_PATH, L"%lsfake_ntload_test.sys", tmp);
    swprintf(drv_slash, MAX_PATH, L"%lsfake_trailing_slash.sys", tmp);
    swprintf(drv_miss, MAX_PATH, L"%lsfake_missing_test.sys", tmp);
    swprintf(drv_bad, MAX_PATH, L"%lsfake_badpe_test.sys", tmp);
    DeleteFileW(drv_miss);
    CHECK(write_minimal_pe64(drv_scm), "write fake_ring0_test.sys");
    CHECK(write_minimal_pe64(drv_nt), "write fake_ntload_test.sys");
    CHECK(write_minimal_pe64(drv_slash), "write fake_trailing_slash.sys");
    CHECK(write_raw_file(drv_bad, "not-a-pe", 8), "write fake_badpe_test.sys");

    /* 1. SCM third-party kernel driver lifecycle */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (scm) {
        const WCHAR *SVC = L"TitaniaFakeRing0_1440";
        cleanup_service(scm, SVC);

        SC_HANDLE h = CreateServiceW(scm, SVC, L"Fake Ring0 Driver", SERVICE_ALL_ACCESS,
                                     SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                     drv_miss, NULL, NULL, NULL, NULL, NULL);
        CHECK(h != NULL, "CreateServiceW(KERNEL_DRIVER) err=%lu", GetLastError());
        if (h) {
            /* Missing .sys -> ERROR_FILE_NOT_FOUND */
            SetLastError(0xdeadbeef);
            CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "StartService missing got err=%lu", GetLastError());

            /* Bad PE -> ERROR_BAD_EXE_FORMAT */
            CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                       drv_bad, NULL, NULL, NULL, NULL, NULL, NULL),
                  "ChangeServiceConfigW(bad) err=%lu", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_BAD_EXE_FORMAT,
                  "StartService bad PE got err=%lu", GetLastError());

            /* Valid x64 PE32+ -> ERROR_DRIVER_BLOCKED, never SERVICE_RUNNING, deduped diag on repeat */
            CHECK(ChangeServiceConfigW(h, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                       drv_scm, NULL, NULL, NULL, NULL, NULL, NULL),
                  "ChangeServiceConfigW(valid) err=%lu", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED,
                  "StartService valid .sys #1 got err=%lu", GetLastError());
            SetLastError(0xdeadbeef);
            CHECK(!StartServiceW(h, 0, NULL) && GetLastError() == ERROR_DRIVER_BLOCKED,
                  "StartService valid .sys #2 got err=%lu", GetLastError());

            SERVICE_STATUS st;
            memset(&st, 0, sizeof st);
            CHECK(QueryServiceStatus(h, &st) && st.dwServiceType == SERVICE_KERNEL_DRIVER &&
                  st.dwCurrentState == SERVICE_STOPPED && st.dwWin32ExitCode == ERROR_DRIVER_BLOCKED,
                  "QueryServiceStatus state=%lu exit=%lu", st.dwCurrentState, st.dwWin32ExitCode);
            CHECK(!ControlService(h, SERVICE_CONTROL_STOP, &st) && GetLastError() == ERROR_SERVICE_NOT_ACTIVE,
                  "ControlService(STOP) err=%lu", GetLastError());

            CHECK(DeleteService(h), "DeleteService err=%lu", GetLastError());
            CloseServiceHandle(h);
        }
        CloseServiceHandle(scm);
    }

    /* 2. NtLoadDriver / ZwLoadDriver & NtUnloadDriver / ZwUnloadDriver */
    CHECK(pNtLoadDriver && pZwLoadDriver && pNtUnloadDriver && pZwUnloadDriver, "Nt/ZwLoadUnloadDriver exports");
    if (pNtLoadDriver && pZwLoadDriver && pNtUnloadDriver && pZwUnloadDriver) {
        /* Bad / NULL / malformed UNICODE_STRING probes */
        CHECK(pNtLoadDriver(NULL) == STATUS_ACCESS_VIOLATION, "NtLoadDriver(NULL)");
        CHECK(pZwLoadDriver((const UNICODE_STRING *)(ULONG_PTR)0x10) == STATUS_ACCESS_VIOLATION, "ZwLoadDriver(0x10)");
        CHECK(pNtUnloadDriver(NULL) == STATUS_ACCESS_VIOLATION, "NtUnloadDriver(NULL)");
        CHECK(pZwUnloadDriver((const UNICODE_STRING *)(ULONG_PTR)0x10) == STATUS_ACCESS_VIOLATION, "ZwUnloadDriver(0x10)");

        UNICODE_STRING bad_buf = { 8, 8, (PWSTR)(ULONG_PTR)0x10 };
        CHECK(pNtLoadDriver(&bad_buf) == STATUS_ACCESS_VIOLATION, "NtLoadDriver(bad buf)");
        CHECK(pNtUnloadDriver(&bad_buf) == STATUS_ACCESS_VIOLATION, "NtUnloadDriver(bad buf)");

        UNICODE_STRING odd_len = { 3, 4, (PWSTR)L"ab" };
        CHECK(pNtLoadDriver(&odd_len) == STATUS_OBJECT_NAME_INVALID, "NtLoadDriver(odd len)");
        CHECK(pNtUnloadDriver(&odd_len) == STATUS_OBJECT_NAME_INVALID, "NtUnloadDriver(odd len)");

        UNICODE_STRING empty_us = { 0, 2, (PWSTR)L"" };
        CHECK(pNtLoadDriver(&empty_us) == STATUS_OBJECT_NAME_INVALID, "NtLoadDriver(empty)");
        CHECK(pNtUnloadDriver(&empty_us) == STATUS_OBJECT_NAME_INVALID, "NtUnloadDriver(empty)");

        /* Register a service key under HKLM\SYSTEM\CurrentControlSet\Services\TitaniaNtDrv_1440 */
        const WCHAR *SUBKEY = L"SYSTEM\\CurrentControlSet\\Services\\TitaniaNtDrv_1440";
        const WCHAR *NT_SVC = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TitaniaNtDrv_1440";
        HKEY hk = NULL;
        CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SUBKEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0,
              "RegCreateKeyExW driver key");

        UNICODE_STRING svc_us;
        init_us(&svc_us, NT_SVC);

        /* Without SeLoadDriverPrivilege enabled -> STATUS_PRIVILEGE_NOT_HELD */
        set_load_driver_priv(FALSE);
        CHECK(pNtLoadDriver(&svc_us) == STATUS_PRIVILEGE_NOT_HELD, "NtLoadDriver without priv");
        CHECK(pNtUnloadDriver(&svc_us) == STATUS_PRIVILEGE_NOT_HELD, "NtUnloadDriver without priv");

        /* Enable SeLoadDriverPrivilege */
        CHECK(set_load_driver_priv(TRUE), "enable SeLoadDriverPrivilege");

        UNICODE_STRING rel_us;
        init_us(&rel_us, L"System\\CurrentControlSet\\Services\\TitaniaNtDrv_1440");
        CHECK(pNtLoadDriver(&rel_us) == STATUS_OBJECT_PATH_SYNTAX_BAD, "NtLoadDriver relative path");
        CHECK(pNtUnloadDriver(&rel_us) == STATUS_OBJECT_PATH_SYNTAX_BAD, "NtUnloadDriver relative path");

        UNICODE_STRING dev_us;
        init_us(&dev_us, L"\\Device\\Null");
        CHECK(pNtLoadDriver(&dev_us) == STATUS_OBJECT_TYPE_MISMATCH, "NtLoadDriver \\Device\\Null");

        UNICODE_STRING nosvc_us;
        init_us(&nosvc_us, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\NoSuchRing0Svc_1440");
        CHECK(pNtLoadDriver(&nosvc_us) == STATUS_OBJECT_NAME_NOT_FOUND, "NtLoadDriver missing key");
        CHECK(pNtUnloadDriver(&nosvc_us) == STATUS_OBJECT_NAME_NOT_FOUND, "NtUnloadDriver missing key");

        if (hk) {
            /* Missing image -> STATUS_OBJECT_NAME_NOT_FOUND */
            WCHAR img_nt[MAX_PATH + 16];
            swprintf(img_nt, MAX_PATH + 16, L"\\??\\%ls", drv_miss);
            CHECK(RegSetValueExW(hk, L"ImagePath", 0, REG_EXPAND_SZ, (const BYTE *)img_nt,
                                 (DWORD)((wcslen(img_nt) + 1) * sizeof(WCHAR))) == 0, "set missing ImagePath");
            CHECK(pNtLoadDriver(&svc_us) == STATUS_OBJECT_NAME_NOT_FOUND, "NtLoadDriver missing .sys");

            /* Bad PE -> STATUS_INVALID_IMAGE_FORMAT */
            swprintf(img_nt, MAX_PATH + 16, L"\\??\\%ls", drv_bad);
            CHECK(RegSetValueExW(hk, L"ImagePath", 0, REG_EXPAND_SZ, (const BYTE *)img_nt,
                                 (DWORD)((wcslen(img_nt) + 1) * sizeof(WCHAR))) == 0, "set bad ImagePath");
            CHECK(pNtLoadDriver(&svc_us) == STATUS_INVALID_IMAGE_FORMAT, "NtLoadDriver bad PE");

            /* Valid x64 PE32+ -> STATUS_DRIVER_BLOCKED (never STATUS_SUCCESS), deduped diag on repeat */
            swprintf(img_nt, MAX_PATH + 16, L"\\??\\%ls", drv_nt);
            CHECK(RegSetValueExW(hk, L"ImagePath", 0, REG_EXPAND_SZ, (const BYTE *)img_nt,
                                 (DWORD)((wcslen(img_nt) + 1) * sizeof(WCHAR))) == 0, "set valid ImagePath");
            NTSTATUS st1 = pNtLoadDriver(&svc_us);
            NTSTATUS st2 = pZwLoadDriver(&svc_us);
            CHECK(st1 == STATUS_DRIVER_BLOCKED, "NtLoadDriver valid .sys #1 got 0x%08lx", (unsigned long)st1);
            CHECK(st2 == STATUS_DRIVER_BLOCKED, "ZwLoadDriver valid .sys #2 got 0x%08lx", (unsigned long)st2);

            /* Trailing backslash in ImagePath -> still logs .sys basename, not <service_name>.sys */
            swprintf(img_nt, MAX_PATH + 16, L"\\??\\%ls\\", drv_slash);
            CHECK(RegSetValueExW(hk, L"ImagePath", 0, REG_EXPAND_SZ, (const BYTE *)img_nt,
                                 (DWORD)((wcslen(img_nt) + 1) * sizeof(WCHAR))) == 0, "set trailing-slash ImagePath");
            NTSTATUS st_sl = pNtLoadDriver(&svc_us);
            CHECK(st_sl == STATUS_DRIVER_BLOCKED, "NtLoadDriver trailing-slash .sys got 0x%08lx", (unsigned long)st_sl);

            /* NtUnloadDriver on never-loaded third-party driver -> STATUS_OBJECT_NAME_NOT_FOUND */
            NTSTATUS ust = pNtUnloadDriver(&svc_us);
            CHECK(ust == STATUS_OBJECT_NAME_NOT_FOUND, "NtUnloadDriver unloaded drv got 0x%08lx", (unsigned long)ust);

            RegCloseKey(hk);
        }
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, SUBKEY);

        /* Built-in running virtual driver AFD: create/ensure key and verify STATUS_IMAGE_ALREADY_LOADED / STATUS_INVALID_DEVICE_REQUEST */
        HKEY afdk = NULL;
        BOOL created_afd = FALSE;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\AFD", 0, KEY_READ, &afdk) == 0) {
            RegCloseKey(afdk);
        } else if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\AFD", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &afdk, NULL) == 0) {
            created_afd = TRUE;
            RegCloseKey(afdk);
        }
        UNICODE_STRING afd_us;
        init_us(&afd_us, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\AFD");
        NTSTATUS afd_ld = pNtLoadDriver(&afd_us);
        NTSTATUS afd_un = pNtUnloadDriver(&afd_us);
        CHECK(afd_ld == STATUS_IMAGE_ALREADY_LOADED, "NtLoadDriver(AFD) got 0x%08lx", (unsigned long)afd_ld);
        CHECK(afd_un == STATUS_INVALID_DEVICE_REQUEST, "NtUnloadDriver(AFD) got 0x%08lx", (unsigned long)afd_un);
        if (created_afd) RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\AFD");

        set_load_driver_priv(FALSE);
    }

    DeleteFileW(drv_scm);
    DeleteFileW(drv_nt);
    DeleteFileW(drv_slash);
    DeleteFileW(drv_bad);
}

static void test_virtual_devices_and_ioctls(void)
{
    /* 1. Legitimate virtual devices open cleanly */
    const WCHAR *good_devs[] = {
        L"\\\\.\\NUL",
        L"\\\\?\\NUL",
        L"\\\\.\\MountPointManager",
        L"\\\\.\\Nsi",
        L"\\\\?\\Nsi",
        L"\\\\.\\KsecDD",
        L"\\\\?\\KsecDD",
    };
    for (unsigned i = 0; i < sizeof good_devs / sizeof *good_devs; i++) {
        HANDLE h = CreateFileW(good_devs[i], GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "open %ls failed err=%lu", good_devs[i], GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    /* NT namespace legitimate virtual devices */
    if (pNtCreateFile) {
        const WCHAR *nt_good[] = { L"\\Device\\Null", L"\\Device\\Nsi", L"\\Device\\KsecDD", L"\\Device\\Afd" };
        for (unsigned i = 0; i < sizeof nt_good / sizeof *nt_good; i++) {
            UNICODE_STRING u;
            init_us(&u, nt_good[i]);
            OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.ObjectName = &u;
            oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
            IO_STATUS_BLOCK iosb;
            memset(&iosb, 0, sizeof iosb);
            HANDLE h = NULL;
            NTSTATUS st = pNtCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
            CHECK(st == 0 && h != NULL, "NtCreateFile(%ls) st=0x%08lx", nt_good[i], (unsigned long)st);
            if (h) CloseHandle(h);
        }

        /* Unknown third-party NT device fails cleanly */
        UNICODE_STRING u;
        init_us(&u, L"\\Device\\NonExistentThirdPartyRing0Dev");
        OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &u;
        oa.Attributes = 0x40;
        IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof iosb);
        HANDLE h = (HANDLE)(ULONG_PTR)0xdead;
        NTSTATUS st = pNtCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0, NULL, 0);
#ifdef _WIN64
        /* Win11 26100 native x64 leaves *FileHandle untouched on failure. */
        CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND && h == (HANDLE)(ULONG_PTR)0xdead,
              "NtCreateFile(unknown dev) st=0x%08lx h=%p", (unsigned long)st, h);
#else
        /* Win11 26100 WoW64 thunk zeroes *FileHandle on failure. */
        CHECK(st == STATUS_OBJECT_NAME_NOT_FOUND && h == NULL,
              "NtCreateFile(unknown dev) st=0x%08lx h=%p", (unsigned long)st, h);
#endif
    }

    /* 2. Unknown third-party Win32 device paths fail cleanly and NEVER create CWD files */
    SetLastError(0xdeadbeef);
    HANDLE bad1 = CreateFileW(L"\\\\.\\NonExistentThirdPartyRing0Dev", GENERIC_READ | GENERIC_WRITE,
                              0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(bad1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CreateFile \\\\.\\NonExistent err=%lu", GetLastError());

    SetLastError(0xdeadbeef);
    HANDLE bad2 = CreateFileW(L"\\\\?\\NonExistentThirdPartyRing0Dev", GENERIC_READ | GENERIC_WRITE,
                              0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(bad2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CreateFile \\\\?\\NonExistent err=%lu", GetLastError());
    CHECK(GetFileAttributesW(L"NonExistentThirdPartyRing0Dev") == INVALID_FILE_ATTRIBUTES,
          "stray CWD file created for \\\\?\\NonExistentThirdPartyRing0Dev");

    SetLastError(0xdeadbeef);
    HANDLE bad3 = CreateFileW(L"\\\\.\\NonExistentThirdPartyRing0Dev\\sub", GENERIC_READ | GENERIC_WRITE,
                              0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(bad3 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CreateFile \\\\.\\NonExistent\\sub err=%lu", GetLastError());

    SetLastError(0xdeadbeef);
    HANDLE bad4 = CreateFileW(L"\\\\?\\GLOBALROOT\\Device\\NonExistentThirdPartyRing0Dev", GENERIC_READ | GENERIC_WRITE,
                              0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(bad4 == INVALID_HANDLE_VALUE &&
          (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND),
          "CreateFile GLOBALROOT unknown dev err=%lu", GetLastError());

    /* 3. DeviceIoControl / NtDeviceIoControlFile on unsupported IOCTLs, non-file handles, and bad pointers */
    DWORD br = 0;
    BYTE inbuf[16] = { 1, 2, 3, 4 };
    BYTE outbuf[16] = { 0 };
    const DWORD CUSTOM_IOCTL = 0x80002000u; /* custom third-party METHOD_BUFFERED IOCTL */

    /* Non-file handle (Event) -> ERROR_INVALID_HANDLE / STATUS_OBJECT_TYPE_MISMATCH */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(ev, CUSTOM_IOCTL, inbuf, sizeof inbuf, outbuf, sizeof outbuf, &br, NULL) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "DeviceIoControl(event) err=%lu", GetLastError());
        if (pNtDeviceIoControlFile) {
            IO_STATUS_BLOCK iosb;
            memset(&iosb, 0, sizeof iosb);
            NTSTATUS st = pNtDeviceIoControlFile(ev, NULL, NULL, NULL, &iosb, CUSTOM_IOCTL,
                                                 inbuf, sizeof inbuf, outbuf, sizeof outbuf);
            CHECK(st == STATUS_OBJECT_TYPE_MISMATCH, "NtDeviceIoControlFile(event) st=0x%08lx", (unsigned long)st);
        }
        CloseHandle(ev);
    }

    /* KsecDD: unsupported IOCTL -> ERROR_INVALID_FUNCTION; bad buffers -> ERROR_NOACCESS */
    HANDLE hksec = CreateFileW(L"\\\\.\\KsecDD", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hksec != INVALID_HANDLE_VALUE, "open KsecDD");
    if (hksec != INVALID_HANDLE_VALUE) {
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hksec, CUSTOM_IOCTL, inbuf, sizeof inbuf, outbuf, sizeof outbuf, &br, NULL) &&
              GetLastError() == ERROR_INVALID_FUNCTION,
              "KsecDD custom ioctl err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hksec, CUSTOM_IOCTL, (void *)(ULONG_PTR)0x10, 16, outbuf, sizeof outbuf, &br, NULL) &&
              GetLastError() == ERROR_NOACCESS,
              "KsecDD bad inbuf err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hksec, CUSTOM_IOCTL, inbuf, sizeof inbuf, (void *)(ULONG_PTR)0x10, 16, &br, NULL) &&
              GetLastError() == ERROR_NOACCESS,
              "KsecDD bad outbuf err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hksec, CUSTOM_IOCTL, inbuf, sizeof inbuf, outbuf, sizeof outbuf, (DWORD *)(ULONG_PTR)0x10, NULL) &&
              GetLastError() == ERROR_NOACCESS,
              "KsecDD bad lpBytesReturned err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hksec, CUSTOM_IOCTL, inbuf, sizeof inbuf, outbuf, sizeof outbuf, &br, (LPOVERLAPPED)(ULONG_PTR)0x10) &&
              GetLastError() == ERROR_NOACCESS,
              "KsecDD bad OVERLAPPED err=%lu", GetLastError());

        if (pNtDeviceIoControlFile) {
            IO_STATUS_BLOCK iosb;
            memset(&iosb, 0, sizeof iosb);
            CHECK(pNtDeviceIoControlFile(hksec, NULL, NULL, NULL, &iosb, CUSTOM_IOCTL,
                                         inbuf, sizeof inbuf, outbuf, sizeof outbuf) == STATUS_INVALID_DEVICE_REQUEST,
                  "NtDeviceIoControlFile(KsecDD, custom)");
            CHECK(pNtDeviceIoControlFile(hksec, NULL, NULL, NULL, (PIO_STATUS_BLOCK)(ULONG_PTR)0x10, CUSTOM_IOCTL,
                                         inbuf, sizeof inbuf, outbuf, sizeof outbuf) == STATUS_ACCESS_VIOLATION,
                  "NtDeviceIoControlFile(KsecDD, bad iosb)");
            CHECK(pNtDeviceIoControlFile(hksec, NULL, NULL, NULL, &iosb, CUSTOM_IOCTL,
                                         (void *)(ULONG_PTR)0x10, 16, outbuf, sizeof outbuf) == STATUS_ACCESS_VIOLATION,
                  "NtDeviceIoControlFile(KsecDD, bad in)");
            CHECK(pNtDeviceIoControlFile(hksec, NULL, NULL, NULL, &iosb, CUSTOM_IOCTL,
                                         inbuf, sizeof inbuf, (void *)(ULONG_PTR)0x10, 16) == STATUS_ACCESS_VIOLATION,
                  "NtDeviceIoControlFile(KsecDD, bad out)");
        }
        CloseHandle(hksec);
    }

    /* MountPointManager: unsupported IOCTL -> ERROR_INVALID_FUNCTION; bad buffer -> ERROR_NOACCESS */
    HANDLE hmpm = CreateFileW(L"\\\\.\\MountPointManager", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hmpm != INVALID_HANDLE_VALUE, "open MountPointManager");
    if (hmpm != INVALID_HANDLE_VALUE) {
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hmpm, CUSTOM_IOCTL, inbuf, sizeof inbuf, outbuf, sizeof outbuf, &br, NULL) &&
              GetLastError() == ERROR_INVALID_FUNCTION,
              "MountPointManager custom ioctl err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hmpm, CUSTOM_IOCTL, (void *)(ULONG_PTR)0x10, 16, outbuf, sizeof outbuf, &br, NULL) &&
              GetLastError() == ERROR_NOACCESS,
              "MountPointManager bad inbuf err=%lu", GetLastError());
        CloseHandle(hmpm);
    }

    /* NUL: unsupported IOCTL fails cleanly without crashing, bad buffer -> ERROR_NOACCESS */
    HANDLE hnul = CreateFileW(L"\\\\.\\NUL", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hnul != INVALID_HANDLE_VALUE, "open NUL");
    if (hnul != INVALID_HANDLE_VALUE) {
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hnul, CUSTOM_IOCTL, inbuf, sizeof inbuf, outbuf, sizeof outbuf, &br, NULL) &&
              (GetLastError() == ERROR_INVALID_FUNCTION || GetLastError() == ERROR_INVALID_PARAMETER),
              "NUL custom ioctl err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(hnul, CUSTOM_IOCTL, (void *)(ULONG_PTR)0x10, 16, outbuf, sizeof outbuf, &br, NULL) &&
              GetLastError() == ERROR_NOACCESS,
              "NUL bad inbuf err=%lu", GetLastError());
        CloseHandle(hnul);
    }
}

static void run_parent_with_captured_stderr(void)
{
    WCHAR exe[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameW");
    if (!elen) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe");
    if (!rd || !wr) return;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    /* Ensure child writes tt_log diagnostics to stderr pipe rather than an inherited TITANIA_LOG file */
    WCHAR saved_log[MAX_PATH];
    DWORD had_log = GetEnvironmentVariableW(L"TITANIA_LOG", saved_log, MAX_PATH);
    SetEnvironmentVariableW(L"TITANIA_LOG", NULL);

    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = wr;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", exe);

    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (had_log) SetEnvironmentVariableW(L"TITANIA_LOG", saved_log);
    CloseHandle(wr);
    CHECK(ok, "CreateProcessW(--child) err=%lu", GetLastError());
    if (!ok) {
        CloseHandle(rd);
        return;
    }

    char logbuf[16384];
    size_t used = 0;
    DWORD got = 0;
    while (used + 1 < sizeof logbuf && ReadFile(rd, logbuf + used, (DWORD)(sizeof logbuf - 1 - used), &got, NULL) && got > 0)
        used += got;
    logbuf[used] = 0;
    CloseHandle(rd);

    CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "child timed out");
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(code == 0, "child exited with %lu", code);

    /* Verify exact deduplicated diagnostic lines */
    int c_scm = count_substr(logbuf, "unsupported kernel driver requested: fake_ring0_test.sys");
    int c_nt  = count_substr(logbuf, "unsupported kernel driver requested: fake_ntload_test.sys");
    int c_sl  = count_substr(logbuf, "unsupported kernel driver requested: fake_trailing_slash.sys");
    int c_fb  = count_substr(logbuf, "unsupported kernel driver requested: TitaniaNtDrv_1440.sys");
    int c_miss = count_substr(logbuf, "unsupported kernel driver requested: fake_missing_test.sys");
    int c_afd  = count_substr(logbuf, "unsupported kernel driver requested: afd.sys");
    CHECK(c_scm == 1, "expected 1 SCM diagnostic for fake_ring0_test.sys, got %d (log: %s)", c_scm, logbuf);
    CHECK(c_nt == 1, "expected 1 NtLoadDriver diagnostic for fake_ntload_test.sys, got %d (log: %s)", c_nt, logbuf);
    CHECK(c_sl == 1, "expected 1 trailing-slash diagnostic for fake_trailing_slash.sys, got %d (log: %s)", c_sl, logbuf);
    CHECK(c_fb == 0, "trailing-slash ImagePath fell back to service name (count=%d)", c_fb);
    CHECK(c_miss == 0, "unexpected diagnostic for missing driver (count=%d)", c_miss);
    CHECK(c_afd == 0, "unexpected diagnostic for built-in AFD driver (count=%d)", c_afd);
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtLoadDriver = (NtLoadDriver_t)(void *)GetProcAddress(nt, "NtLoadDriver");
    pZwLoadDriver = (NtLoadDriver_t)(void *)GetProcAddress(nt, "ZwLoadDriver");
    pNtUnloadDriver = (NtUnloadDriver_t)(void *)GetProcAddress(nt, "NtUnloadDriver");
    pZwUnloadDriver = (NtUnloadDriver_t)(void *)GetProcAddress(nt, "ZwUnloadDriver");
    pNtCreateFile = (NtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtDeviceIoControlFile = (NtDeviceIoControlFile_t)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");

    if (argc > 1 && !strcmp(argv[1], "--child")) {
        run_driver_child_tests();
        return fails ? 1 : 0;
    }

    run_parent_with_captured_stderr();
    test_virtual_devices_and_ioctls();

    if (fails) {
        printf("TEST_P3_RING0_BOUNDARY_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_P3_RING0_BOUNDARY_1440 OK\n");
    return 0;
}
