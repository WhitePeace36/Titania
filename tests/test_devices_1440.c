/* Device lists (src/fingerprint.cpp physical_disks, src/devenum.cpp):
 *   test_devices_1440.exe disks R      R: a fake host (TITANIA_FP_ROOT, made empty by the run line, TITANIA_TEST_HOOKS=1).
 *                                      The disks are listed again only when /sys/kernel/uevent_seqnum changes, and what can
 *                                      change without an event is still seen at once.
 *   test_devices_1440.exe setup        setupapi: a device's number in its class. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <winioctl.h>
#include <initguid.h>
#include <devpkey.h>
#include <setupapi.h>
#include <cfgmgr32.h>

/* (not in mingw's header) */
WINBASEAPI BOOL WINAPI SetupDiSetDevicePropertyW(HDEVINFO, SP_DEVINFO_DATA *, const DEVPROPKEY *, DEVPROPTYPE, const BYTE *, DWORD, DWORD);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- the disks of a fake host */
static const char *root;
static void put(const char *rel, const char *text)
{
    char p[MAX_PATH]; DWORD w;
    snprintf(p, sizeof p, "%s\\%s", root, rel);
    HANDLE f = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &w, NULL), "%s", rel);
    CloseHandle(f);
}
static void dir(const char *rel) { char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", root, rel); CHECK(CreateDirectoryA(p, NULL), "%s", rel); }
static void disk_file(const char *disk, const char *file, const char *text) { char p[MAX_PATH]; snprintf(p, sizeof p, "sys\\block\\%s\\%s", disk, file); put(p, text); }
static void plug(const char *disk, const char *serial, const char *size, const char *removable)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "sys\\block\\%s", disk); dir(p);
    snprintf(p, sizeof p, "sys\\block\\%s\\device", disk); dir(p);
    if (serial) disk_file(disk, "device\\serial", serial);
    disk_file(disk, "size", size);
    disk_file(disk, "removable", removable);
    disk_file(disk, "device\\model", "Fake Disk\n");
}
static void event(const char *n) { put("sys\\kernel\\uevent_seqnum", n); }
static HANDLE disk_open(int n)
{
    char p[40]; snprintf(p, sizeof p, "\\\\.\\PhysicalDrive%d", n);
    return CreateFileA(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
}
/* "serial size", or "error N" */
static const char *ask(HANDLE h)
{
    static char s[4][200]; static int k;
    char *o = s[k++ & 3];
    BYTE b[1024]; DWORD got;
    DISK_GEOMETRY_EX g;
    STORAGE_PROPERTY_QUERY q = { StorageDeviceProperty, PropertyStandardQuery };
    STORAGE_DEVICE_DESCRIPTOR *d = (void *)b;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, b, sizeof b, &got, NULL) ||
        !DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, &g, sizeof g, &got, NULL)) snprintf(o, 200, "error %lu", GetLastError());
    else snprintf(o, 200, "%s %I64d", d->SerialNumberOffset ? (char *)b + d->SerialNumberOffset : "-", g.DiskSize.QuadPart);
    return o;
}
static const char *drive(int n)
{
    HANDLE h = disk_open(n);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND ? "none" : "open fails";
    const char *r = ask(h);
    CloseHandle(h);
    return r;
}
static DWORD (WINAPI *lists)(void);
#define DRIVE(n, want) do { const char *r_ = drive(n); CHECK(!strcmp(r_, want), "PhysicalDrive%d is '%s'", n, r_); } while (0)
static void disks(void)
{
    DWORD n;
    lists = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaTestDriveLists");
    CHECK(lists != NULL, "TITANIA_TEST_HOOKS=1 is needed");
    if (!lists) return;
    dir("sys"); dir("sys\\block"); dir("sys\\kernel");
    plug("sda", "DEV-A\n", "2048\n", "0\n");
    event("1\n");
    DRIVE(0, "DEV-A 1048576"); DRIVE(1, "none");
    n = lists();
    for (int i = 0; i < 5; i++) { DRIVE(0, "DEV-A 1048576"); DRIVE(1, "none"); }
    n = lists() - n;
    CHECK(n == 0, "no event, but the disks are listed %lu times", n);

    /* one arrives, one goes: each with its event */
    HANDLE a = disk_open(0);
    plug("sdb", "DEV-B\n", "4096\n", "0\n"); event("2\n");
    DRIVE(0, "DEV-A 1048576"); DRIVE(1, "DEV-B 2097152");
    CHECK(!strcmp(ask(a), "DEV-A 1048576"), "the open handle");
    char p1[MAX_PATH], p2[MAX_PATH];
    snprintf(p1, sizeof p1, "%s\\sys\\block\\sda", root); snprintf(p2, sizeof p2, "%s\\sys\\block\\.sda", root);
    CHECK(MoveFileA(p1, p2), "MoveFile"); event("3\n");
    DRIVE(0, "none"); DRIVE(1, "DEV-B 2097152");
    CHECK(!strcmp(ask(a), "error 55"), "a removed disk's handle: %s", ask(a));
    CloseHandle(a);

    /* a card reader: the kernel sends no event for a size that was 0 */
    plug("sdc", "DEV-C\n", "0\n", "1\n"); event("4\n");
    DRIVE(0, "DEV-C 0");
    n = lists();
    disk_file("sdc", "size", "8192\n");
    DRIVE(0, "DEV-C 4194304"); DRIVE(1, "DEV-B 2097152");
    n = lists() - n;
    CHECK(n == 1, "a medium, but no event: listed %lu times", n);

    /* udev writes a disk's serial some time after the event (the run line links b8:48, no name for Windows, to b8_48) */
    plug("sdd", NULL, "16384\n", "0\n"); disk_file("sdd", "dev", "8:48\n"); disk_file("sdd", "diskseq", "7\n"); event("5\n");
    const char *r = drive(2);
    CHECK(strstr(r, " 8388608") && strncmp(r, "UDEV-D", 6), "'%s'", r);
    put("run\\udev\\data\\b8_48", "E:ID_SERIAL_SHORT=UDEV-D\n");
    n = lists();
    DRIVE(2, "UDEV-D 8388608"); DRIVE(2, "UDEV-D 8388608");
    n = lists() - n;
    CHECK(n == 1, "udev's file came: listed %lu times", n);

    /* no such file (a sandbox): every question reads the disks, as ever */
    snprintf(p1, sizeof p1, "%s\\sys\\kernel\\uevent_seqnum", root);
    CHECK(DeleteFileA(p1), "DeleteFile");
    disk_file("sdb", "size", "32\n");
    DRIVE(1, "DEV-B 16384");
}

/* ---- setupapi */
DEFINE_GUID(CLS_T, 0x7ee1a440, 0x1440, 0x4d5c, 0x9a, 0x11, 0x54, 0x54, 0x44, 0x45, 0x56, 0x01);
DEFINE_GUID(CLS_SYSTEM, 0x4d36e97d, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18);

/* the number in a device's driver key (CM_REGISTRY_SOFTWARE), made and deleted again */
static int driver_number(DEVINST dn)
{
    BYTE b[600]; ULONG got; HKEY k;
    LONG (WINAPI *query)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryKey");
    LONG (WINAPI *del)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeleteKey");
    if (CM_Open_DevNode_Key(dn, KEY_READ | DELETE, 0, RegDisposition_OpenAlways, &k, CM_REGISTRY_SOFTWARE)) return -1;
    int n = -1;
    if (!query(k, 3 /* KeyNameInformation */, b, sizeof b - 2, &got)) {
        ULONG l; memcpy(&l, b, 4);
        *(WCHAR *)(b + 4 + l) = 0;
        n = _wtoi(wcsrchr((WCHAR *)(b + 4), L'\\') + 1);
    }
    del(k);
    RegCloseKey(k);
    return n;
}
/* the least processor time of one question for that number */
static ULONG64 question(DEVINST dn)
{
    ULONG64 best = ~0ull, a, b; HKEY k;
    for (int i = 0; i < 30; i++) {
        QueryThreadCycleTime(GetCurrentThread(), &a);
        CM_Open_DevNode_Key(dn, KEY_READ, 0, RegDisposition_OpenExisting, &k, CM_REGISTRY_SOFTWARE);
        QueryThreadCycleTime(GetCurrentThread(), &b);
        if (b - a < best) best = b - a;
    }
    return best;
}
static void numbers(void)
{
    enum { N = 1000 };
    static DEVINST dn[N];
    DEVINST r;
    WCHAR id[40];
    CHECK(CM_Locate_DevNodeW(&r, NULL, 0) == CR_SUCCESS, "the root");
    HDEVINFO s = SetupDiCreateDeviceInfoList(NULL, NULL);
    SP_DEVINFO_DATA d = { sizeof d };
    BOOL ok = SetupDiCreateDeviceInfoW(s, L"ROOT\\TTDEV\\FIRST", &CLS_SYSTEM, NULL, NULL, 0, &d);
    CHECK(ok, "SetupDiCreateDeviceInfo %lx", GetLastError());
    for (int i = 0; i < N; i++) {
        swprintf(id, 40, L"ROOT\\TTDEV\\%04d", i);
        CONFIGRET c = CM_Create_DevNodeW(&dn[i], id, r, CM_CREATE_DEVNODE_NORMAL);
        CHECK(c == CR_SUCCESS, "device %d: %lu", i, c);
        if (c) return;
    }
    int first = driver_number(dn[0]), last = driver_number(dn[N - 1]);
    CHECK(first >= 0 && last == first + N - 1, "numbers %d to %d", first, last);
    ULONG64 one = question(dn[0]), many = question(dn[N - 1]);
    printf("one question: device 0 %I64u, device %d %I64u cycles\n", one, N - 1, many);
    CHECK(many < one * 4, "the number is counted again for each question");
    /* the device before them leaves the class: they move up */
    ok = SetupDiSetDevicePropertyW(s, &d, &DEVPKEY_Device_ClassGuid, DEVPROP_TYPE_GUID, (BYTE *)&CLS_T, sizeof CLS_T, 0);
    CHECK(ok, "SetupDiSetDeviceProperty %lx", GetLastError());
    int now = driver_number(dn[N - 1]);
    CHECK(now == last - 1 && driver_number(dn[0]) == first - 1, "the last is %d, it was %d", now, last);
    SetupDiDestroyDeviceInfoList(s);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "disks")) { root = argv[2]; disks(); }
    else if (argc > 1 && !strcmp(argv[1], "setup")) { numbers(); }
    else { printf("usage: disks ROOT | setup\n"); return 2; }
    printf(fails ? "%d checks failed\n" : "TEST_DEVICES_1440 OK\n", fails);
    return fails != 0;
}
