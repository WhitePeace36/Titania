/*
 * Wave 1272: Volume device GENERIC_READ|GENERIC_WRITE open, volume/storage IOCTLs/FSCTLs
 * (IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, IOCTL_STORAGE_QUERY_PROPERTY, IOCTL_DISK_GET_DRIVE_GEOMETRY(_EX),
 * IOCTL_DISK_GET_LENGTH_INFO, FSCTL_GET_NTFS_VOLUME_DATA, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME,
 * FSCTL_QUERY_USN_JOURNAL), raw ReadFile/WriteFile denial, PhysicalDrive0 data-open denial,
 * and HKCU\Software\Valve\Steam\Language population/preservation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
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
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;

typedef NTSTATUS (WINAPI *NtCreateFile_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
                                          LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *NtFsControlFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *,
                                             ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *NtDeviceIoControlFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *,
                                                   ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *NtClose_t)(HANDLE);

#ifndef IOCTL_MOUNTDEV_QUERY_DEVICE_NAME
#define IOCTL_MOUNTDEV_QUERY_DEVICE_NAME 0x004D0008u
#endif
#ifndef FSCTL_QUERY_USN_JOURNAL
#define FSCTL_QUERY_USN_JOURNAL 0x000900F4u
#endif
#ifndef FSCTL_GET_NTFS_VOLUME_DATA
#define FSCTL_GET_NTFS_VOLUME_DATA 0x00090064u
#endif

typedef struct {
    USHORT NameLength;
    WCHAR  Name[1];
} MOUNTDEV_NAME_;

static int read_steam_lang(WCHAR *out, DWORD bytes)
{
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    DWORD t = 0, cb = bytes;
    LONG r = RegQueryValueExW(k, L"Language", NULL, &t, (BYTE *)out, &cb);
    RegCloseKey(k);
    return r == ERROR_SUCCESS && t == REG_SZ && cb >= 2;
}

static void check_volume_ioctls(HANDLE h, const char *tag)
{
    DWORD got = 0;

    /* 1. IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS (succeeds on physical disk; ERROR_INVALID_FUNCTION on tmpfs, never ACCESS_DENIED) */
    VOLUME_DISK_EXTENTS ve;
    memset(&ve, 0, sizeof ve);
    SetLastError(0xdead);
    BOOL ok_ext = DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0, &ve, sizeof ve, &got, NULL);
    if (ok_ext) {
        CHECK(got == sizeof ve && ve.NumberOfDiskExtents >= 1 && ve.Extents[0].ExtentLength.QuadPart > 0,
              "%s: extents got=%lu cnt=%lu len=%llu", tag, got, ve.NumberOfDiskExtents,
              (unsigned long long)ve.Extents[0].ExtentLength.QuadPart);
    } else {
        DWORD e = GetLastError();
        CHECK(e == ERROR_INVALID_FUNCTION, "%s: extents err=%lu (want 1 on tmpfs)", tag, e);
    }

    /* 2. IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty) */
    STORAGE_PROPERTY_QUERY q;
    memset(&q, 0, sizeof q);
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    BYTE buf[1024];
    memset(buf, 0, sizeof buf);
    SetLastError(0xdead);
    BOOL ok_sp = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, buf, sizeof buf, &got, NULL);
    if (ok_ext) {
        CHECK(ok_sp && got >= sizeof(STORAGE_DESCRIPTOR_HEADER), "%s: storage prop ok=%d err=%lu got=%lu",
              tag, ok_sp, GetLastError(), got);
    } else {
        CHECK(!ok_sp && GetLastError() == ERROR_INVALID_FUNCTION, "%s: storage prop no-disk err=%lu", tag, GetLastError());
    }

    /* 3. IOCTL_DISK_GET_DRIVE_GEOMETRY & IOCTL_DISK_GET_DRIVE_GEOMETRY_EX */
    DISK_GEOMETRY dg;
    memset(&dg, 0, sizeof dg);
    SetLastError(0xdead);
    BOOL ok_dg = DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &dg, sizeof dg, &got, NULL);
    if (ok_ext) {
        CHECK(ok_dg && got == sizeof dg && dg.BytesPerSector >= 512, "%s: geom ok=%d err=%lu", tag, ok_dg, GetLastError());
    } else {
        CHECK(!ok_dg && GetLastError() == ERROR_INVALID_FUNCTION, "%s: geom no-disk err=%lu", tag, GetLastError());
    }
    BYTE gx[128];
    SetLastError(0xdead);
    BOOL ok_gx = DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, gx, sizeof gx, &got, NULL);
    if (ok_ext) {
        CHECK(ok_gx && got == 112, "%s: geom_ex ok=%d err=%lu got=%lu", tag, ok_gx, GetLastError(), got);
    } else {
        CHECK(!ok_gx && GetLastError() == ERROR_INVALID_FUNCTION, "%s: geom_ex no-disk err=%lu", tag, GetLastError());
    }

    /* 4. IOCTL_DISK_GET_LENGTH_INFO (requires FILE_READ_ACCESS; must succeed on RW volume handle) */
    GET_LENGTH_INFORMATION gli;
    memset(&gli, 0, sizeof gli);
    SetLastError(0xdead);
    CHECK(DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof gli, &got, NULL) &&
          got == sizeof gli && gli.Length.QuadPart > 0,
          "%s: GET_LENGTH_INFO err=%lu got=%lu len=%lld", tag, GetLastError(), got, (long long)gli.Length.QuadPart);
    SetLastError(0xdead);
    CHECK(!DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, 4, &got, NULL) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "%s: GET_LENGTH_INFO short err=%lu", tag, GetLastError());

    /* 5. FSCTL_GET_NTFS_VOLUME_DATA */
    NTFS_VOLUME_DATA_BUFFER nvd;
    memset(&nvd, 0, sizeof nvd);
    SetLastError(0xdead);
    CHECK(DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA, NULL, 0, &nvd, sizeof nvd, &got, NULL) &&
          got == sizeof nvd && nvd.BytesPerSector >= 512 && nvd.BytesPerCluster >= nvd.BytesPerSector &&
          nvd.TotalClusters.QuadPart > 0,
          "%s: NTFS_VOLUME_DATA err=%lu got=%lu bps=%lu bpc=%lu tc=%lld",
          tag, GetLastError(), got, nvd.BytesPerSector, nvd.BytesPerCluster, (long long)nvd.TotalClusters.QuadPart);

    /* 6. IOCTL_MOUNTDEV_QUERY_DEVICE_NAME (two-call ERROR_MORE_DATA + full query) */
    MOUNTDEV_NAME_ mn_small;
    memset(&mn_small, 0, sizeof mn_small);
    got = 0;
    SetLastError(0xdead);
    CHECK(!DeviceIoControl(h, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, &mn_small, sizeof mn_small, &got, NULL) &&
          GetLastError() == ERROR_MORE_DATA && mn_small.NameLength > 0 && (mn_small.NameLength & 1) == 0,
          "%s: MOUNTDEV small err=%lu nlen=%u got=%lu", tag, GetLastError(), (unsigned)mn_small.NameLength, got);
    BYTE mnbuf[256];
    memset(mnbuf, 0, sizeof mnbuf);
    SetLastError(0xdead);
    CHECK(DeviceIoControl(h, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, mnbuf, sizeof mnbuf, &got, NULL),
          "%s: MOUNTDEV full err=%lu", tag, GetLastError());
    MOUNTDEV_NAME_ *mn = (MOUNTDEV_NAME_ *)mnbuf;
    const WCHAR *want_dev = L"\\Device\\HarddiskVolume1";
    DWORD want_bytes = (DWORD)(wcslen(want_dev) * sizeof(WCHAR));
    CHECK(mn->NameLength == want_bytes && got == 2 + want_bytes &&
          !memcmp(mn->Name, want_dev, want_bytes),
          "%s: MOUNTDEV mismatch len=%u got=%lu", tag, (unsigned)mn->NameLength, got);

    /* 7. FSCTL_QUERY_USN_JOURNAL (0x900f4): fails cleanly with INVALID_FUNCTION/NOT_SUPPORTED, never ACCESS_DENIED */
    BYTE usn[128];
    SetLastError(0xdead);
    CHECK(!DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, NULL, 0, usn, sizeof usn, &got, NULL),
          "%s: FSCTL_QUERY_USN_JOURNAL unexpectedly succeeded", tag);
    DWORD uerr = GetLastError();
    CHECK(uerr == ERROR_INVALID_FUNCTION || uerr == ERROR_NOT_SUPPORTED,
          "%s: FSCTL_QUERY_USN_JOURNAL err=%lu (want 1 or 50, never 5)", tag, uerr);

    /* 8. Raw WriteFile, ReadFile, CreateFileMappingW remain safely denied (ERROR_ACCESS_DENIED) */
    BYTE sec[512];
    memset(sec, 0xAA, sizeof sec);
    DWORD io_n = 99;
    SetLastError(0xdead);
    CHECK(!WriteFile(h, sec, sizeof sec, &io_n, NULL) && GetLastError() == ERROR_ACCESS_DENIED && io_n == 0,
          "%s: WriteFile err=%lu n=%lu", tag, GetLastError(), io_n);
    io_n = 99;
    SetLastError(0xdead);
    CHECK(!ReadFile(h, sec, sizeof sec, &io_n, NULL) && GetLastError() == ERROR_ACCESS_DENIED && io_n == 0,
          "%s: ReadFile err=%lu n=%lu", tag, GetLastError(), io_n);
    SetLastError(0xdead);
    HANDLE fm = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(fm == NULL && GetLastError() == ERROR_ACCESS_DENIED, "%s: CreateFileMappingW err=%lu", tag, GetLastError());
    if (fm) CloseHandle(fm);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--check-lang")) {
        WCHAR got[64] = { 0 }, want[64] = { 0 };
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, want, 64);
        CHECK(read_steam_lang(got, sizeof got) && !wcscmp(got, want),
              "Steam Language='%ls' want='%ls'", got, want);
        if (argc == 4 && !strcmp(argv[3], "--set-french")) {
            HKEY sk = NULL;
            CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_SET_VALUE, &sk) == ERROR_SUCCESS,
                  "open HKCU\\Software\\Valve\\Steam");
            if (sk) {
                const WCHAR *fr = L"french";
                CHECK(RegSetValueExW(sk, L"Language", 0, REG_SZ, (const BYTE *)fr,
                                     (DWORD)((wcslen(fr) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
                      "set Language=french");
                RegCloseKey(sk);
            }
        }
        return fails ? 1 : 0;
    }

    /* Part 1a: CreateFileW("\\.\C:", GENERIC_READ | GENERIC_WRITE) */
    HANDLE h = CreateFileW(L"\\\\.\\C:", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(\\\\.\\C:, RW) failed err=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        check_volume_ioctls(h, "CreateFileW");
        CloseHandle(h);
    }

    /* Part 1b: NtCreateFile("\??\C:", 0xc0100080 (GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE|FILE_READ_ATTRIBUTES), disp=1, opts=0x60) */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtCreateFile_t pNtCreateFile = (NtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    NtFsControlFile_t pNtFsControlFile = (NtFsControlFile_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    NtDeviceIoControlFile_t pNtDevIoCtl = (NtDeviceIoControlFile_t)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    NtClose_t pNtClose = (NtClose_t)(void *)GetProcAddress(nt, "NtClose");
    CHECK(pNtCreateFile && pNtFsControlFile && pNtDevIoCtl && pNtClose, "missing ntdll exports");
    if (pNtCreateFile && pNtFsControlFile && pNtDevIoCtl && pNtClose) {
        WCHAR nm[] = L"\\??\\C:";
        UNICODE_STRING_ us = { (USHORT)(wcslen(nm) * 2), (USHORT)(wcslen(nm) * 2 + 2), nm };
        OBJECT_ATTRIBUTES_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        HANDLE nh = NULL;
        NTSTATUS st = pNtCreateFile(&nh, 0xC0100080u, &oa, &iosb, NULL, 0,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */,
                                    0x60 /* FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE */, NULL, 0);
        CHECK(st == 0 && nh != NULL, "NtCreateFile(\\??\\C:, 0xc0100080) st=0x%08lx h=%p", (unsigned long)st, nh);
        if (st == 0 && nh) {
            check_volume_ioctls(nh, "NtCreateFile");
            /* Verify NtFsControlFile(FSCTL_QUERY_USN_JOURNAL) returns STATUS_INVALID_DEVICE_REQUEST/STATUS_NOT_SUPPORTED (not ACCESS_DENIED) */
            BYTE usn[128];
            NTSTATUS fst = pNtFsControlFile(nh, NULL, NULL, NULL, &iosb, FSCTL_QUERY_USN_JOURNAL, NULL, 0, usn, sizeof usn);
            CHECK(fst == (NTSTATUS)0xC0000010 || fst == (NTSTATUS)0xC00000BB,
                  "NtFsControlFile(USN) st=0x%08lx", (unsigned long)fst);
            /* Verify NtDeviceIoControlFile(IOCTL_MOUNTDEV_QUERY_DEVICE_NAME) short buffer -> STATUS_BUFFER_OVERFLOW */
            MOUNTDEV_NAME_ mn_s = { 0 };
            NTSTATUS mst = pNtDevIoCtl(nh, NULL, NULL, NULL, &iosb, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, NULL, 0, &mn_s, sizeof mn_s);
            CHECK(mst == (NTSTATUS)0x80000005 && mn_s.NameLength > 0,
                  "NtDevIoCtl(MOUNTDEV short) st=0x%08lx nlen=%u", (unsigned long)mst, (unsigned)mn_s.NameLength);
            pNtClose(nh);
        }
    }

    /* Part 1c: Attribute-only open of \\.\C: still enforces FILE_READ_ACCESS on IOCTL_DISK_GET_LENGTH_INFO */
    HANDLE ha = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "CreateFileW(\\\\.\\C:, 0) failed err=%lu", GetLastError());
    if (ha != INVALID_HANDLE_VALUE) {
        GET_LENGTH_INFORMATION gli;
        DWORD got = 0;
        SetLastError(0xdead);
        CHECK(!DeviceIoControl(ha, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof gli, &got, NULL) &&
              GetLastError() == ERROR_ACCESS_DENIED,
              "attr-only GET_LENGTH_INFO err=%lu (want 5)", GetLastError());
        CloseHandle(ha);
    }

    /* Part 1d: Raw PhysicalDrive0 (when present) still denies GENERIC_READ|GENERIC_WRITE */
    HANDLE pd_attr = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (pd_attr != INVALID_HANDLE_VALUE) {
        CloseHandle(pd_attr);
        SetLastError(0xdead);
        HANDLE pd_rw = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(pd_rw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "PhysicalDrive0 RW h=%p err=%lu (want 5)", (void *)pd_rw, GetLastError());
        if (pd_rw != INVALID_HANDLE_VALUE) CloseHandle(pd_rw);
    }

    /* Part 2: HKCU\Software\Valve\Steam\Language populated by Steam bridge init; delete it so next invocation tests de-DE mapping */
    WCHAR lang[64] = { 0 };
    CHECK(read_steam_lang(lang, sizeof lang) && !wcscmp(lang, L"english"),
          "default Steam Language='%ls' (want 'english')", lang);
    HKEY sk = NULL;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_SET_VALUE, &sk) == ERROR_SUCCESS,
          "open HKCU\\Software\\Valve\\Steam");
    if (sk) {
        CHECK(RegDeleteValueW(sk, L"Language") == ERROR_SUCCESS, "delete Language for de-DE check");
        RegCloseKey(sk);
    }

    if (fails) {
        printf("WAVE_1272_DISKDEV_VOL_OPEN FAILED (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1272_DISKDEV_VOL_OPEN OK\n");
    return 0;
}
