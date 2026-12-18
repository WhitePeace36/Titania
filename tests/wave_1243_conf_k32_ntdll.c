/* Wave 1243: kernel32 & ntdll Win11 26100 conformance burndown regression test.
 * Pins every fix landed in conf-burn-k32-ntdll:
 *  1. kernel32:locale — LCMapStringEx sortHandle check (NULL locale allows non-zero,
 *     explicit locale rejects), GetNLSVersionEx("zz-XX") + real Windows sort GUIDs.
 *  2. kernel32:volume — SetVolumeMountPointW / DeleteVolumeMountPointW real
 *     IO_REPARSE_TAG_MOUNT_POINT reparse points, GetVolumePathNameW,
 *     GetVolumePathNamesForVolumeNameW, GetVolumeInformationW on mount point,
 *     symlink-to-mount-point, and subdirectories under them.
 *  3. kernel32:file — CreateSymbolicLinkW directory trailing separator + LastError==0
 *     + SubstituteName/PrintName preservation; file symlink rejects trailing separator.
 *  4. ntdll:file reparse — exact FSCTL_SET/GET/DELETE_REPARSE_POINT raw round-trip,
 *     STATUS_BUFFER_TOO_SMALL preserves io.Information, non-NT / underflow targets,
 *     custom non-Microsoft tags (file 0xbeef vs IO_REPARSE_TAG_DIRECTORY 0x1000beef,
 *     delete buffer size validation), dangling dir symlink FILE_OPEN_IF target creation
 *     and FileDispositionInformation deleting target dir (not symlink),
 *     FileAttributeTagInformation lstat/custom tag reporting.
 *  5. ntdll:file core — NtCreateFile SYNCHRONIZE requirement before generic mapping,
 *     empty \??\ / \DosDevices\ / \\?\ -> STATUS_OBJECT_NAME_INVALID, NtQueryEaFile
 *     zeroes buf & preserves iosb on STATUS_NO_EAS_ON_FILE, FileDispositionInformation
 *     STATUS_CANNOT_DELETE on mapped file, FileRenameInformation NT path validation,
 *     FileFsVolumeInformation & FileFsFullSizeInformationEx consistency.
 *  6. ntdll:om — probe_oa_open order, resolve_create_parent invalid/missing paths,
 *     zero-access rejection across Directory/SymbolicLink/Section/NamedPipe/Mailslot/
 *     NtGetNextThread, NtCreateSymbolicLinkObject NULL/root/OBJ_OPENIF & dynamic NT
 *     symlink traversal, NtQueryDirectoryObject small-buf x64 MORE_ENTRIES,
 *     NtQueryObject(ObjectNameInformation) for \\.\pipe, \\.\pipe\, \\.\mailslot, NUL,
 *     and file STATUS_BUFFER_OVERFLOW, NtDuplicateObject reserved access rejection,
 *     NtCreateNamedPipeFile / NtCreateMailslotFile OA & name-length validation,
 *     NtCreateSection protection validation precedence.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif

#define ST_SUCCESS                    ((NTSTATUS)0x00000000)
#define ST_MORE_ENTRIES               ((NTSTATUS)0x00000105)
#define ST_BUFFER_OVERFLOW            ((NTSTATUS)0x80000005)
#define ST_NO_MORE_ENTRIES            ((NTSTATUS)0x8000001A)
#define ST_ACCESS_VIOLATION           ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE             ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER          ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED              ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL           ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH       ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_INVALID        ((NTSTATUS)0xC0000033)
#define ST_OBJECT_NAME_NOT_FOUND      ((NTSTATUS)0xC0000034)
#define ST_OBJECT_NAME_COLLISION      ((NTSTATUS)0xC0000035)
#define ST_OBJECT_PATH_INVALID        ((NTSTATUS)0xC0000039)
#define ST_OBJECT_PATH_NOT_FOUND      ((NTSTATUS)0xC000003A)
#define ST_OBJECT_PATH_SYNTAX_BAD     ((NTSTATUS)0xC000003B)
#define ST_INVALID_PAGE_PROTECTION    ((NTSTATUS)0xC0000045)
#define ST_NO_EAS_ON_FILE             ((NTSTATUS)0xC0000052)
#define ST_FILE_IS_A_DIRECTORY        ((NTSTATUS)0xC00000BA)
#define ST_NOT_SAME_DEVICE            ((NTSTATUS)0xC00000D4)
#define ST_CANNOT_DELETE              ((NTSTATUS)0xC0000121)
#define ST_NOT_A_REPARSE_POINT        ((NTSTATUS)0xC0000275)
#define ST_IO_REPARSE_TAG_MISMATCH    ((NTSTATUS)0xC0000277)
#define ST_IO_REPARSE_DATA_INVALID    ((NTSTATUS)0xC0000278)
#define ST_IO_REPARSE_TAG_NOT_HANDLED ((NTSTATUS)0xC0000279)

#define W_OBJ_CASE_INSENSITIVE        0x00000040u
#define W_OBJ_OPENIF                  0x00000080u

#define W_FILE_DIRECTORY_FILE         0x00000001u
#define W_FILE_SYNCHRONOUS_IO_NONALERT 0x00000020u
#define W_FILE_NON_DIRECTORY_FILE     0x00000040u
#define W_FILE_OPEN_REPARSE_POINT     0x00200000u
#define W_FILE_OPEN                   1u
#define W_FILE_CREATE                 2u
#define W_FILE_OPEN_IF                3u
#define W_FILE_OVERWRITE_IF           5u

#define W_FSCTL_SET_REPARSE_POINT     0x000900A4u
#define W_FSCTL_GET_REPARSE_POINT     0x000900A8u
#define W_FSCTL_DELETE_REPARSE_POINT  0x000900ACu

#define W_IO_REPARSE_TAG_MOUNT_POINT  0xA0000003u
#define W_IO_REPARSE_TAG_SYMLINK      0xA000000Cu

#define W_SYMBOLIC_LINK_FLAG_DIRECTORY 0x1u

#ifndef DIRECTORY_QUERY
#define DIRECTORY_QUERY               0x0001u
#endif
#ifndef DIRECTORY_ALL_ACCESS
#define DIRECTORY_ALL_ACCESS          (STANDARD_RIGHTS_REQUIRED | 0xFu)
#endif
#ifndef SYMBOLIC_LINK_QUERY
#define SYMBOLIC_LINK_QUERY           0x0001u
#endif
#ifndef SYMBOLIC_LINK_ALL_ACCESS
#define SYMBOLIC_LINK_ALL_ACCESS      (STANDARD_RIGHTS_REQUIRED | 0x1u)
#endif
#ifndef MUTANT_ALL_ACCESS
#define MUTANT_ALL_ACCESS             (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1u)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} W_USTR;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    W_USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} W_OA;

typedef struct {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} W_IOSB;

typedef struct {
    W_USTR Name;
    W_USTR TypeName;
} W_OBJ_DIR_INFO;

typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} W_FILE_RENAME_INFO;

typedef struct {
    BOOLEAN DeleteFile;
} W_FILE_DISP_INFO;

typedef struct {
    ULONG FileAttributes;
    ULONG ReparseTag;
} W_FILE_ATTR_TAG_INFO;

typedef struct {
    LARGE_INTEGER VolumeCreationTime;
    ULONG VolumeSerialNumber;
    ULONG VolumeLabelLength;
    BOOLEAN SupportsObjects;
    WCHAR VolumeLabel[64];
} W_FS_VOL_INFO;

typedef struct {
    ULONGLONG ActualTotalAllocationUnits;
    ULONGLONG ActualAvailableAllocationUnits;
    ULONGLONG ActualPoolUnavailableAllocationUnits;
    ULONGLONG CallerTotalAllocationUnits;
    ULONGLONG CallerAvailableAllocationUnits;
    ULONGLONG CallerPoolUnavailableAllocationUnits;
    ULONGLONG UsedAllocationUnits;
    ULONGLONG TotalReservedAllocationUnits;
    ULONGLONG VolumeStorageReserveAllocationUnits;
    ULONGLONG AvailableCommittedAllocationUnits;
    ULONGLONG PoolAvailableAllocationUnits;
    ULONG SectorsPerAllocationUnit;
    ULONG BytesPerSector;
} W_FS_FULL_SIZE_EX;

typedef struct {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    union {
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            ULONG Flags;
            WCHAR PathBuffer[1];
        } Sym;
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            WCHAR PathBuffer[1];
        } Mnt;
    };
} W_REPARSE_DATA;

typedef struct {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    GUID ReparseGuid;
    BYTE DataBuffer[1];
} W_REPARSE_GUID_DATA;

typedef struct {
    DWORD dwNLSVersionInfoSize;
    DWORD dwNLSVersion;
    DWORD dwDefinedVersion;
    DWORD dwEffectiveId;
    GUID  guidCustomVersion;
} W_NLSVERSIONINFOEX;

typedef int (WINAPI *PFN_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
typedef BOOL (WINAPI *PFN_GetNLSVersionEx)(int, LPCWSTR, W_NLSVERSIONINFOEX *);
typedef BOOLEAN (WINAPI *PFN_CreateSymbolicLinkW)(LPCWSTR, LPCWSTR, DWORD);
typedef NTSTATUS (WINAPI *PFN_NtCreateFile)(PHANDLE, ACCESS_MASK, W_OA *, W_IOSB *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtOpenFile)(PHANDLE, ACCESS_MASK, W_OA *, W_IOSB *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtFsControlFile)(HANDLE, HANDLE, PVOID, PVOID, W_IOSB *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryInformationFile)(HANDLE, W_IOSB *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtSetInformationFile)(HANDLE, W_IOSB *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryVolumeInformationFile)(HANDLE, W_IOSB *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryEaFile)(HANDLE, W_IOSB *, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *PFN_NtCreateDirectoryObject)(PHANDLE, ACCESS_MASK, W_OA *);
typedef NTSTATUS (WINAPI *PFN_NtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, W_OA *);
typedef NTSTATUS (WINAPI *PFN_NtCreateSymbolicLinkObject)(PHANDLE, ACCESS_MASK, W_OA *, W_USTR *);
typedef NTSTATUS (WINAPI *PFN_NtOpenSymbolicLinkObject)(PHANDLE, ACCESS_MASK, W_OA *);
typedef NTSTATUS (WINAPI *PFN_NtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (WINAPI *PFN_NtCreateSection)(PHANDLE, ACCESS_MASK, W_OA *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *PFN_NtOpenSection)(PHANDLE, ACCESS_MASK, W_OA *);
typedef NTSTATUS (WINAPI *PFN_NtCreateNamedPipeFile)(PHANDLE, ACCESS_MASK, W_OA *, W_IOSB *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *PFN_NtCreateMailslotFile)(PHANDLE, ACCESS_MASK, W_OA *, W_IOSB *, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (WINAPI *PFN_NtCreateMutant)(PHANDLE, ACCESS_MASK, W_OA *, BOOLEAN);
typedef NTSTATUS (WINAPI *PFN_NtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS (WINAPI *PFN_NtClose)(HANDLE);

static PFN_NtCreateFile pNtCreateFile;
static PFN_NtOpenFile pNtOpenFile;
static PFN_NtFsControlFile pNtFsControlFile;
static PFN_NtQueryInformationFile pNtQueryInformationFile;
static PFN_NtSetInformationFile pNtSetInformationFile;
static PFN_NtQueryVolumeInformationFile pNtQueryVolumeInformationFile;
static PFN_NtQueryEaFile pNtQueryEaFile;
static PFN_NtCreateDirectoryObject pNtCreateDirectoryObject;
static PFN_NtOpenDirectoryObject pNtOpenDirectoryObject;
static PFN_NtCreateSymbolicLinkObject pNtCreateSymbolicLinkObject;
static PFN_NtOpenSymbolicLinkObject pNtOpenSymbolicLinkObject;
static PFN_NtQueryDirectoryObject pNtQueryDirectoryObject;
static PFN_NtQueryObject pNtQueryObject;
static PFN_NtDuplicateObject pNtDuplicateObject;
static PFN_NtCreateSection pNtCreateSection;
static PFN_NtOpenSection pNtOpenSection;
static PFN_NtCreateNamedPipeFile pNtCreateNamedPipeFile;
static PFN_NtCreateMailslotFile pNtCreateMailslotFile;
static PFN_NtCreateMutant pNtCreateMutant;
static PFN_NtGetNextThread pNtGetNextThread;
static PFN_NtClose pNtClose;

static void init_ustr(W_USTR *u, const WCHAR *s)
{
    USHORT len = s ? (USHORT)(wcslen(s) * sizeof(WCHAR)) : 0;
    u->Length = len;
    u->MaximumLength = s ? (USHORT)(len + sizeof(WCHAR)) : 0;
    u->Buffer = (WCHAR *)s;
}

static void init_oa(W_OA *oa, W_USTR *name, ULONG attrs, HANDLE root)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

static void test_locale(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_LCMapStringEx pLCMapStringEx = (PFN_LCMapStringEx)GetProcAddress(k32, "LCMapStringEx");
    PFN_GetNLSVersionEx pGetNLSVersionEx = (PFN_GetNLSVersionEx)GetProcAddress(k32, "GetNLSVersionEx");
    CHECK(pLCMapStringEx != NULL && pGetNLSVersionEx != NULL, "locale exports missing");
    if (!pLCMapStringEx || !pGetNLSVersionEx) return;

    WCHAR out[16];
    SetLastError(0xdeadbeef);
    int r = pLCMapStringEx(NULL, LCMAP_LOWERCASE, L"ABC", -1, out, 16, NULL, NULL, 1);
    CHECK(r == 4 && wcscmp(out, L"abc") == 0, "LCMapStringEx(NULL, sortHandle=1) r=%d", r);

    SetLastError(0);
    r = pLCMapStringEx(L"en-US", LCMAP_LOWERCASE, L"ABC", -1, out, 16, NULL, NULL, 1);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "LCMapStringEx(en-US, sortHandle=1) r=%d", r);

    /* GetNLSVersionEx("zz-XX") succeeds with LOCALE_CUSTOM_UNSPECIFIED + real Windows sort GUID */
    static const GUID guid_def = { 0x00000001, 0x57ee, 0x1e5c, {0x00,0xb4,0xd0,0x00,0x0b,0xb1,0xe1,0x1e} };
    static const GUID guid_fr  = { 0x00000003, 0x57ee, 0x1e5c, {0x00,0xb4,0xd0,0x00,0x0b,0xb1,0xe1,0x1e} };
    static const GUID guid_ja  = { 0x00000046, 0x57ee, 0x1e5c, {0x00,0xb4,0xd0,0x00,0x0b,0xb1,0xe1,0x1e} };

    W_NLSVERSIONINFOEX vi;
    memset(&vi, 0, sizeof(vi));
    vi.dwNLSVersionInfoSize = sizeof(vi);
    CHECK(pGetNLSVersionEx(1 /* COMPARE_STRING */, L"zz-XX", &vi), "GetNLSVersionEx(zz-XX) failed");
    CHECK(vi.dwEffectiveId == 0x1000 /* LOCALE_CUSTOM_UNSPECIFIED */, "zz-XX eff=0x%lx", vi.dwEffectiveId);
    CHECK(memcmp(&vi.guidCustomVersion, &guid_def, sizeof(GUID)) == 0, "zz-XX sort GUID mismatch");

    memset(&vi, 0, sizeof(vi));
    vi.dwNLSVersionInfoSize = sizeof(vi);
    CHECK(pGetNLSVersionEx(1, L"fr-FR", &vi), "GetNLSVersionEx(fr-FR) failed");
    CHECK(memcmp(&vi.guidCustomVersion, &guid_fr, sizeof(GUID)) == 0, "fr-FR sort GUID mismatch");

    memset(&vi, 0, sizeof(vi));
    vi.dwNLSVersionInfoSize = sizeof(vi);
    CHECK(pGetNLSVersionEx(1, L"ja-JP", &vi), "GetNLSVersionEx(ja-JP) failed");
    CHECK(memcmp(&vi.guidCustomVersion, &guid_ja, sizeof(GUID)) == 0, "ja-JP sort GUID mismatch");
}

static void test_volume_and_symlink(const WCHAR *base)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_CreateSymbolicLinkW pCreateSymlinkW =
        (PFN_CreateSymbolicLinkW)GetProcAddress(k32, "CreateSymbolicLinkW");
    CHECK(pCreateSymlinkW != NULL, "CreateSymbolicLinkW missing");

    WCHAR vol[128] = {0};
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 128), "GetVolumeNameForVolumeMountPointW(C:\\) failed");

    WCHAR mnt[MAX_PATH], mnt_slash[MAX_PATH], sym[MAX_PATH], sym_slash[MAX_PATH], sub[MAX_PATH];
    swprintf(mnt, MAX_PATH, L"%s\\mnt", base);
    swprintf(mnt_slash, MAX_PATH, L"%s\\mnt\\", base);
    swprintf(sym, MAX_PATH, L"%s\\sym_mnt", base);
    swprintf(sym_slash, MAX_PATH, L"%s\\sym_mnt\\", base);

    CHECK(CreateDirectoryW(mnt, NULL), "CreateDirectoryW(mnt) failed");
    CHECK(SetVolumeMountPointW(mnt_slash, vol), "SetVolumeMountPointW failed");

    /* Verify mount point created a real IO_REPARSE_TAG_MOUNT_POINT reparse point */
    HANDLE h = CreateFileW(mnt, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open mount point failed");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE rbuf[512];
        DWORD ret = 0;
        CHECK(DeviceIoControl(h, W_FSCTL_GET_REPARSE_POINT, NULL, 0, rbuf, sizeof(rbuf), &ret, NULL),
              "FSCTL_GET_REPARSE_POINT on mount point failed");
        W_REPARSE_DATA *rd = (W_REPARSE_DATA *)rbuf;
        CHECK(rd->ReparseTag == W_IO_REPARSE_TAG_MOUNT_POINT, "mount tag=0x%lx", rd->ReparseTag);
        WCHAR sub_str[128] = {0};
        USHORT slen = rd->Mnt.SubstituteNameLength / sizeof(WCHAR);
        if (slen < 127) {
            memcpy(sub_str, (BYTE *)rd->Mnt.PathBuffer + rd->Mnt.SubstituteNameOffset, rd->Mnt.SubstituteNameLength);
            sub_str[slen] = 0;
        }
        CHECK(wcsncmp(sub_str, L"\\??\\Volume{", 11) == 0, "mount sub='%ls'", sub_str);
        CloseHandle(h);
    }

    /* GetVolumePathNameW on mount point and path inside it */
    WCHAR vp[MAX_PATH] = {0};
    CHECK(GetVolumePathNameW(mnt_slash, vp, MAX_PATH), "GetVolumePathNameW(mnt\\) failed");
    CHECK(_wcsicmp(vp, mnt_slash) == 0, "vp='%ls' expected '%ls'", vp, mnt_slash);

    swprintf(sub, MAX_PATH, L"%s\\mnt\\windows\\system32", base);
    memset(vp, 0, sizeof(vp));
    CHECK(GetVolumePathNameW(sub, vp, MAX_PATH), "GetVolumePathNameW(mnt\\windows\\system32) failed");
    CHECK(_wcsicmp(vp, mnt_slash) == 0, "sub vp='%ls' expected '%ls'", vp, mnt_slash);

    /* GetVolumePathNamesForVolumeNameW enumerates custom mount point */
    WCHAR names[2048];
    DWORD nlen = 0;
    CHECK(GetVolumePathNamesForVolumeNameW(vol, names, 2048, &nlen),
          "GetVolumePathNamesForVolumeNameW failed");
    int found_mnt = 0;
    for (WCHAR *p = names; *p; p += wcslen(p) + 1) {
        if (_wcsicmp(p, mnt_slash) == 0) found_mnt = 1;
    }
    CHECK(found_mnt, "mount point missing from GetVolumePathNamesForVolumeNameW");

    /* GetVolumeInformationW on mount point succeeds, subdir fails ERROR_DIR_NOT_ROOT */
    WCHAR fsname[64] = {0};
    DWORD serial = 0;
    CHECK(GetVolumeInformationW(mnt_slash, NULL, 0, &serial, NULL, NULL, fsname, 64),
          "GetVolumeInformationW(mnt\\) failed");
    swprintf(sub, MAX_PATH, L"%s\\mnt\\windows\\", base);
    SetLastError(0);
    CHECK(!GetVolumeInformationW(sub, NULL, 0, &serial, NULL, NULL, fsname, 64) &&
          GetLastError() == ERROR_DIR_NOT_ROOT,
          "GetVolumeInformationW(mnt\\windows\\) expected ERROR_DIR_NOT_ROOT");

    /* Symlink to mount point: CreateSymbolicLinkW with trailing backslash succeeds & clears LastError */
    if (pCreateSymlinkW) {
        SetLastError(ERROR_INVALID_DATA);
        BOOLEAN ok = pCreateSymlinkW(sym_slash, mnt, W_SYMBOLIC_LINK_FLAG_DIRECTORY);
        CHECK(ok && GetLastError() == 0, "CreateSymbolicLinkW(dir trailing \\) ok=%d", (int)ok);

        CHECK(GetVolumeInformationW(sym_slash, NULL, 0, &serial, NULL, NULL, fsname, 64),
              "GetVolumeInformationW(sym_mnt\\) failed");
        swprintf(sub, MAX_PATH, L"%s\\sym_mnt\\windows\\", base);
        SetLastError(0);
        CHECK(!GetVolumeInformationW(sub, NULL, 0, &serial, NULL, NULL, fsname, 64) &&
              GetLastError() == ERROR_DIR_NOT_ROOT,
              "GetVolumeInformationW(sym_mnt\\windows\\) expected ERROR_DIR_NOT_ROOT");

        /* File symlink with trailing backslash must fail */
        WCHAR fsym[MAX_PATH];
        swprintf(fsym, MAX_PATH, L"%s\\bad_fsym\\", base);
        SetLastError(0);
        CHECK(!pCreateSymlinkW(fsym, L"target.txt", 0), "CreateSymbolicLinkW(file trailing \\) should fail");

        CHECK(RemoveDirectoryW(sym), "RemoveDirectoryW(sym_mnt) failed");
    }

    CHECK(DeleteVolumeMountPointW(mnt_slash), "DeleteVolumeMountPointW failed");
    CHECK(RemoveDirectoryW(mnt), "RemoveDirectoryW(mnt) failed");
}

static void test_reparse_and_file(const WCHAR *base)
{
    WCHAR p1[MAX_PATH], p2[MAX_PATH], ntpath[MAX_PATH + 16];
    W_USTR us;
    W_OA oa;
    W_IOSB iosb;
    NTSTATUS st;
    HANDLE h = NULL;

    /* 1. NtCreateFile SYNCHRONIZE check before generic mapping + empty \??\ */
    swprintf(p1, MAX_PATH, L"%s\\sync_test.bin", base);
    swprintf(ntpath, MAX_PATH + 16, L"\\??\\%s", p1);
    init_ustr(&us, ntpath);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    st = pNtCreateFile(&h, GENERIC_READ, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, W_FILE_OVERWRITE_IF,
                       W_FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER, "NtCreateFile(GENERIC_READ + SYNC_NONALERT) st=0x%lx", st);

    st = pNtCreateFile(&h, MAXIMUM_ALLOWED, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, W_FILE_OVERWRITE_IF,
                       W_FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER, "NtCreateFile(MAXIMUM_ALLOWED + SYNC_NONALERT) st=0x%lx", st);

    const WCHAR *empty_roots[] = { L"\\??\\", L"\\DosDevices\\", L"\\\\?\\" };
    for (int i = 0; i < 3; i++) {
        init_ustr(&us, empty_roots[i]);
        init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
        st = pNtOpenFile(&h, FILE_READ_ATTRIBUTES, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
        CHECK(st == ST_OBJECT_NAME_INVALID, "empty root %ls st=0x%lx", empty_roots[i], st);
    }

    /* 2. NtQueryEaFile zeroes buf and leaves iosb untouched on STATUS_NO_EAS_ON_FILE */
    h = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(sync_test.bin) failed");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE eabuf[64];
        memset(eabuf, 0xCC, sizeof(eabuf));
        iosb.Status = (NTSTATUS)0xdeadbeef;
        iosb.Information = 0x12345678;
        st = pNtQueryEaFile(h, &iosb, eabuf, sizeof(eabuf), TRUE, NULL, 0, NULL, TRUE);
        CHECK(st == ST_NO_EAS_ON_FILE, "NtQueryEaFile st=0x%lx", st);
        CHECK(eabuf[0] == 0 && eabuf[63] == 0, "NtQueryEaFile did not zero buf");
        CHECK(iosb.Status == (NTSTATUS)0xdeadbeef && iosb.Information == 0x12345678,
              "NtQueryEaFile overwrote iosb (st=0x%lx info=%Iu)", iosb.Status, (size_t)iosb.Information);

        /* 3. FileFsVolumeInformation & FileFsFullSizeInformationEx */
        W_FS_VOL_INFO fsv;
        memset(&fsv, 0, sizeof(fsv));
        st = pNtQueryVolumeInformationFile(h, &iosb, &fsv, sizeof(fsv), 1 /* FileFsVolumeInformation */);
        CHECK(st == ST_SUCCESS && fsv.VolumeCreationTime.QuadPart != 0 && fsv.SupportsObjects == 1,
              "FileFsVolumeInformation st=0x%lx ct=%lld so=%d",
              st, (long long)fsv.VolumeCreationTime.QuadPart, (int)fsv.SupportsObjects);

        W_FS_FULL_SIZE_EX fse;
        memset(&fse, 0, sizeof(fse));
        st = pNtQueryVolumeInformationFile(h, &iosb, &fse, sizeof(fse), 14 /* FileFsFullSizeInformationEx */);
        CHECK(st == ST_SUCCESS && fse.TotalReservedAllocationUnits == 0 &&
              fse.ActualTotalAllocationUnits == fse.ActualAvailableAllocationUnits + fse.UsedAllocationUnits,
              "FileFsFullSizeInformationEx st=0x%lx tot=%llu avail=%llu used=%llu",
              st, (unsigned long long)fse.ActualTotalAllocationUnits,
              (unsigned long long)fse.ActualAvailableAllocationUnits,
              (unsigned long long)fse.UsedAllocationUnits);

        /* 4. FileDispositionInformation STATUS_CANNOT_DELETE when file is mapped */
        DWORD bw = 0;
        CHECK(WriteFile(h, "hello mapping", 13, &bw, NULL), "WriteFile failed");
        HANDLE hm = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
        CHECK(hm != NULL, "CreateFileMappingW failed");
        void *view = hm ? MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0) : NULL;
        CHECK(view != NULL, "MapViewOfFile failed");
        if (hm) CloseHandle(hm); /* view alone must still block deletion */

        W_FILE_DISP_INFO di = { TRUE };
        st = pNtSetInformationFile(h, &iosb, &di, sizeof(di), 13 /* FileDispositionInformation */);
        CHECK(st == ST_CANNOT_DELETE, "FileDispositionInformation(mapped) st=0x%lx", st);
        if (view) UnmapViewOfFile(view);

        /* 5. FileRenameInformation invalid NT paths (Win11 26100 file.c:2229..2247) */
        const struct { const WCHAR *path; NTSTATUS expect; } bad_ren[] = {
            { L"\\??\\C:",           ST_INVALID_PARAMETER },
            { L"\\\\a",              ST_OBJECT_NAME_INVALID },
            { L"\\Device",           ST_OBJECT_TYPE_MISMATCH },
            { L"\\Device\\",         ST_OBJECT_NAME_INVALID },
            { L"\\Device\\NamedPipe",ST_NOT_SAME_DEVICE },
            { L"\\bogus",            ST_OBJECT_NAME_NOT_FOUND },
            { L"\\bogus\\path",      ST_OBJECT_PATH_NOT_FOUND },
        };
        for (int i = 0; i < (int)(sizeof(bad_ren) / sizeof(bad_ren[0])); i++) {
            BYTE rbuf[256];
            memset(rbuf, 0, sizeof(rbuf));
            W_FILE_RENAME_INFO *ri = (W_FILE_RENAME_INFO *)rbuf;
            ri->ReplaceIfExists = FALSE;
            ri->RootDirectory = NULL;
            ri->FileNameLength = (ULONG)(wcslen(bad_ren[i].path) * sizeof(WCHAR));
            memcpy(ri->FileName, bad_ren[i].path, ri->FileNameLength);
            ULONG sz = (ULONG)(offsetof(W_FILE_RENAME_INFO, FileName) + ri->FileNameLength);
            st = pNtSetInformationFile(h, &iosb, ri, sz, 10 /* FileRenameInformation */);
            CHECK(st == bad_ren[i].expect, "FileRename(%ls) st=0x%lx expected 0x%lx",
                  bad_ren[i].path, st, bad_ren[i].expect);
        }

        /* Now unmapped: deletion succeeds */
        st = pNtSetInformationFile(h, &iosb, &di, sizeof(di), 13);
        CHECK(st == ST_SUCCESS, "FileDispositionInformation(unmapped) st=0x%lx", st);
        CloseHandle(h);
    }

    /* 6. Custom non-Microsoft reparse tag on file (0xbeef): keeps data, blocks normal open,
     *    FSCTL_GET_REPARSE_POINT exact round-trip, BUFFER_TOO_SMALL keeps io.Information,
     *    delete rejects 28-byte input and accepts 24-byte input. */
    swprintf(p1, MAX_PATH, L"%s\\custom_file.bin", base);
    h = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(custom_file.bin) failed");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD bw = 0;
        CHECK(WriteFile(h, "ABCD", 4, &bw, NULL), "WriteFile custom_file failed");

        BYTE sbuf[64];
        memset(sbuf, 0, sizeof(sbuf));
        W_REPARSE_GUID_DATA *gd = (W_REPARSE_GUID_DATA *)sbuf;
        gd->ReparseTag = 0x0000beefu;
        gd->ReparseDataLength = 6;
        gd->ReparseGuid.Data1 = 0x11223344u;
        gd->ReparseGuid.Data2 = 0x5566u;
        memcpy(gd->DataBuffer, "w1243!", 6);

        iosb.Information = 0;
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_SET_REPARSE_POINT,
                              sbuf, 24 + 6, NULL, 0);
        CHECK(st == ST_SUCCESS, "SET_REPARSE_POINT(0xbeef) st=0x%lx", st);

        /* FileAttributeTagInformation reports FILE_ATTRIBUTE_REPARSE_POINT + 0xbeef */
        W_FILE_ATTR_TAG_INFO ati = {0};
        st = pNtQueryInformationFile(h, &iosb, &ati, sizeof(ati), 35 /* FileAttributeTagInformation */);
        CHECK(st == ST_SUCCESS && (ati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
              ati.ReparseTag == 0x0000beefu,
              "AttrTagInfo st=0x%lx attr=0x%lx tag=0x%lx", st, ati.FileAttributes, ati.ReparseTag);

        /* BUFFER_TOO_SMALL must not overwrite iosb.Information */
        BYTE tiny[8];
        iosb.Information = 0x55AA55AA;
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_GET_REPARSE_POINT,
                              NULL, 0, tiny, sizeof(tiny));
        CHECK(st == ST_BUFFER_TOO_SMALL && iosb.Information == 0x55AA55AA,
              "GET_REPARSE_POINT(tiny) st=0x%lx info=%Iu", st, (size_t)iosb.Information);

        /* Full GET_REPARSE_POINT matches exact bytes */
        BYTE gbuf[64];
        memset(gbuf, 0, sizeof(gbuf));
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_GET_REPARSE_POINT,
                              NULL, 0, gbuf, sizeof(gbuf));
        CHECK(st == ST_SUCCESS && iosb.Information == 30 && memcmp(gbuf, sbuf, 30) == 0,
              "GET_REPARSE_POINT(0xbeef) st=0x%lx len=%Iu", st, (size_t)iosb.Information);

        /* Opening without FILE_OPEN_REPARSE_POINT fails with STATUS_IO_REPARSE_TAG_NOT_HANDLED */
        swprintf(ntpath, MAX_PATH + 16, L"\\??\\%s", p1);
        init_ustr(&us, ntpath);
        init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
        HANDLE h2 = NULL;
        st = pNtOpenFile(&h2, FILE_READ_DATA, &oa, &iosb,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
        CHECK(st == ST_IO_REPARSE_TAG_NOT_HANDLED, "open custom 0xbeef st=0x%lx", st);

        /* Opening WITH FILE_OPEN_REPARSE_POINT succeeds and preserves original file data */
        st = pNtOpenFile(&h2, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         W_FILE_OPEN_REPARSE_POINT | W_FILE_SYNCHRONOUS_IO_NONALERT);
        CHECK(st == ST_SUCCESS, "open custom 0xbeef OPEN_REPARSE_POINT st=0x%lx", st);
        if (st == ST_SUCCESS) {
            char data[8] = {0};
            DWORD br = 0;
            CHECK(ReadFile(h2, data, 4, &br, NULL) && br == 4 && memcmp(data, "ABCD", 4) == 0,
                  "custom reparse file data corrupted");
            pNtClose(h2);
        }

        /* Setting a Microsoft reparse tag over an existing custom reparse point must fail TAG_MISMATCH */
        BYTE msbuf[128];
        memset(msbuf, 0, sizeof(msbuf));
        W_REPARSE_DATA *msrd = (W_REPARSE_DATA *)msbuf;
        const WCHAR *ms_t = L"\\??\\C:\\";
        USHORT ms_l = (USHORT)(wcslen(ms_t) * sizeof(WCHAR));
        msrd->ReparseTag = W_IO_REPARSE_TAG_SYMLINK;
        msrd->ReparseDataLength = (USHORT)(12 + ms_l);
        msrd->Sym.SubstituteNameOffset = 0;
        msrd->Sym.SubstituteNameLength = ms_l;
        msrd->Sym.PrintNameOffset = ms_l;
        msrd->Sym.PrintNameLength = 0;
        memcpy(msrd->Sym.PathBuffer, ms_t, ms_l);
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_SET_REPARSE_POINT,
                              msbuf, 8 + msrd->ReparseDataLength, NULL, 0);
        CHECK(st == ST_IO_REPARSE_TAG_MISMATCH, "SET MS tag over custom tag st=0x%lx", st);

        /* Delete rejects 28-byte buffer (non-zero ReparseDataLength / wrong size) and accepts 24-byte */
        BYTE dbuf[32];
        memset(dbuf, 0, sizeof(dbuf));
        memcpy(dbuf, sbuf, 24);
        ((W_REPARSE_GUID_DATA *)dbuf)->ReparseDataLength = 0;
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_DELETE_REPARSE_POINT,
                              dbuf, 28, NULL, 0);
        CHECK(st == ST_IO_REPARSE_DATA_INVALID, "DELETE_REPARSE_POINT(28B) st=0x%lx", st);

        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_DELETE_REPARSE_POINT,
                              dbuf, 24, NULL, 0);
        CHECK(st == ST_SUCCESS, "DELETE_REPARSE_POINT(24B) st=0x%lx", st);

        /* Re-set custom tag, delete file directly without FSCTL_DELETE_REPARSE_POINT, recreate and verify clean open (inode reuse cleanup) */
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_SET_REPARSE_POINT,
                              sbuf, 24 + 6, NULL, 0);
        CHECK(st == ST_SUCCESS, "re-SET_REPARSE_POINT(0xbeef) st=0x%lx", st);
        CloseHandle(h);
        CHECK(DeleteFileW(p1), "DeleteFileW(custom_file with 0xbeef) failed");
        HANDLE hre = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hre != INVALID_HANDLE_VALUE, "recreate custom_file after delete failed");
        if (hre != INVALID_HANDLE_VALUE) {
            st = pNtFsControlFile(hre, NULL, NULL, NULL, &iosb, W_FSCTL_GET_REPARSE_POINT,
                                  NULL, 0, gbuf, sizeof(gbuf));
            CHECK(st == ST_NOT_A_REPARSE_POINT, "recreated file GET_REPARSE_POINT st=0x%lx", st);
            CloseHandle(hre);
        }
        DeleteFileW(p1);
    }

    /* 7. Custom directory reparse tag with IO_REPARSE_TAG_DIRECTORY (0x1000beef):
     *    allowed on non-empty dir and allows normal open + traversal */
    swprintf(p1, MAX_PATH, L"%s\\cdir", base);
    swprintf(p2, MAX_PATH, L"%s\\cdir\\child.txt", base);
    CHECK(CreateDirectoryW(p1, NULL), "CreateDirectoryW(cdir) failed");
    HANDLE hc = CreateFileW(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "create child.txt failed");
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);

    h = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open cdir failed");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE sbuf[32];
        memset(sbuf, 0, sizeof(sbuf));
        W_REPARSE_GUID_DATA *gd = (W_REPARSE_GUID_DATA *)sbuf;
        gd->ReparseTag = 0x1000beefu;
        gd->ReparseDataLength = 4;
        gd->ReparseGuid.Data1 = 0x99887766u;
        memcpy(gd->DataBuffer, "dir!", 4);
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_SET_REPARSE_POINT,
                              sbuf, 24 + 4, NULL, 0);
        CHECK(st == ST_SUCCESS, "SET_REPARSE_POINT(0x1000beef on non-empty dir) st=0x%lx", st);

        /* Normal open of child inside 0x1000beef dir succeeds */
        HANDLE hch = CreateFileW(p2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hch != INVALID_HANDLE_VALUE, "open child through 0x1000beef dir failed");
        if (hch != INVALID_HANDLE_VALUE) CloseHandle(hch);

        gd->ReparseDataLength = 0;
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_DELETE_REPARSE_POINT,
                              sbuf, 24, NULL, 0);
        CHECK(st == ST_SUCCESS, "DELETE_REPARSE_POINT(0x1000beef) st=0x%lx", st);
        CloseHandle(h);
    }
    DeleteFileW(p2);
    RemoveDirectoryW(p1);

    /* 8. Dangling directory symlink + FILE_OPEN_IF | FILE_DIRECTORY_FILE creates target dir,
     *    and FileDispositionInformation deletes the target dir (NOT the symlink). */
    swprintf(p1, MAX_PATH, L"%s\\dlink", base);
    swprintf(p2, MAX_PATH, L"%s\\dtarget", base);
    CHECK(CreateDirectoryW(p1, NULL), "CreateDirectoryW(dlink) failed");
    h = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open dlink failed");
    if (h != INVALID_HANDLE_VALUE) {
        BYTE sbuf[512];
        memset(sbuf, 0, sizeof(sbuf));
        W_REPARSE_DATA *rd = (W_REPARSE_DATA *)sbuf;
        WCHAR sub_tgt[MAX_PATH + 16];
        swprintf(sub_tgt, MAX_PATH + 16, L"\\??\\%s", p2);
        USHORT slen = (USHORT)(wcslen(sub_tgt) * sizeof(WCHAR));
        rd->ReparseTag = W_IO_REPARSE_TAG_SYMLINK;
        rd->ReparseDataLength = (USHORT)(12 + slen);
        rd->Sym.SubstituteNameOffset = 0;
        rd->Sym.SubstituteNameLength = slen;
        rd->Sym.PrintNameOffset = slen;
        rd->Sym.PrintNameLength = 0;
        rd->Sym.Flags = 0;
        memcpy(rd->Sym.PathBuffer, sub_tgt, slen);
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_SET_REPARSE_POINT,
                              sbuf, 8 + rd->ReparseDataLength, NULL, 0);
        CHECK(st == ST_SUCCESS, "SET_REPARSE_POINT(dlink) st=0x%lx", st);
        CloseHandle(h);

        swprintf(ntpath, MAX_PATH + 16, L"\\??\\%s", p1);
        init_ustr(&us, ntpath);
        init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
        HANDLE hd = NULL;
        st = pNtCreateFile(&hd, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL,
                           FILE_ATTRIBUTE_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           W_FILE_OPEN_IF, W_FILE_DIRECTORY_FILE, NULL, 0);
        CHECK(st == ST_SUCCESS, "NtCreateFile(dangling dirlink OPEN_IF) st=0x%lx", st);
        CHECK(GetFileAttributesW(p2) != INVALID_FILE_ATTRIBUTES, "target dir not created");
        if (st == ST_SUCCESS) {
            W_FILE_DISP_INFO di = { TRUE };
            st = pNtSetInformationFile(hd, &iosb, &di, sizeof(di), 13);
            CHECK(st == ST_SUCCESS, "dispose target dir st=0x%lx", st);
            pNtClose(hd);
        }
        CHECK(GetFileAttributesW(p2) == INVALID_FILE_ATTRIBUTES, "target dir should be deleted");
        CHECK(GetFileAttributesW(p1) != INVALID_FILE_ATTRIBUTES, "dlink symlink should still exist");
        /* 8b. Dangling directory symlink with CREATE_NEW & OPEN_ALWAYS sets LastError==0 on creation, ERROR_ALREADY_EXISTS on reopen */
        SetLastError(ERROR_INVALID_DATA);
        HANDLE hcnew = CreateFileW(p1, DELETE | FILE_READ_ATTRIBUTES,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hcnew != INVALID_HANDLE_VALUE && GetLastError() == 0,
              "CreateFileW(dangling dirlink CREATE_NEW) h=%p", hcnew);
        if (hcnew != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            HANDLE hopen2 = CreateFileW(p1, FILE_READ_ATTRIBUTES,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_ALWAYS, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            CHECK(hopen2 != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS,
                  "CreateFileW(existing dirlink OPEN_ALWAYS) h=%p", hopen2);
            if (hopen2 != INVALID_HANDLE_VALUE) CloseHandle(hopen2);
            CloseHandle(hcnew);
            CHECK(RemoveDirectoryW(p2), "RemoveDirectoryW(dtarget after CREATE_NEW) failed");
        }

        SetLastError(ERROR_INVALID_DATA);
        HANDLE hoa = CreateFileW(p1, FILE_READ_ATTRIBUTES,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_ALWAYS, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hoa != INVALID_HANDLE_VALUE && GetLastError() == 0,
              "CreateFileW(dangling dirlink OPEN_ALWAYS) h=%p", hoa);
        if (hoa != INVALID_HANDLE_VALUE) CloseHandle(hoa);
        CHECK(RemoveDirectoryW(p2), "RemoveDirectoryW(dtarget after OPEN_ALWAYS) failed");

        RemoveDirectoryW(p1);
    }

    /* 8c. FileRenameInformation through a dynamic NT symlink succeeds */
    {
        DWORD pid = GetCurrentProcessId();
        WCHAR rlnk[128], rtgt[MAX_PATH + 16], srcf[MAX_PATH], dstf[MAX_PATH], rdst[160];
        swprintf(rlnk, 128, L"\\DosDevices\\w1243_renlnk_%lu", pid);
        swprintf(rtgt, MAX_PATH + 16, L"\\??\\%s", base);
        init_ustr(&us, rlnk);
        W_USTR tus;
        init_ustr(&tus, rtgt);
        init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
        HANDLE hrlnk = NULL;
        st = pNtCreateSymbolicLinkObject(&hrlnk, SYMBOLIC_LINK_ALL_ACCESS, &oa, &tus);
        CHECK(st == ST_SUCCESS, "CreateSymlink(w1243_renlnk) st=0x%lx", st);

        swprintf(srcf, MAX_PATH, L"%s\\ren_src.txt", base);
        swprintf(dstf, MAX_PATH, L"%s\\ren_dst.txt", base);
        HANDLE hf = CreateFileW(srcf, GENERIC_READ | GENERIC_WRITE | DELETE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(ren_src.txt) failed");
        if (hf != INVALID_HANDLE_VALUE) {
            swprintf(rdst, 160, L"%s\\ren_dst.txt", rlnk);
            BYTE rbuf[512];
            memset(rbuf, 0, sizeof(rbuf));
            W_FILE_RENAME_INFO *ri = (W_FILE_RENAME_INFO *)rbuf;
            ri->ReplaceIfExists = TRUE;
            ri->RootDirectory = NULL;
            ri->FileNameLength = (ULONG)(wcslen(rdst) * sizeof(WCHAR));
            memcpy(ri->FileName, rdst, ri->FileNameLength);
            ULONG sz = (ULONG)(offsetof(W_FILE_RENAME_INFO, FileName) + ri->FileNameLength);
            st = pNtSetInformationFile(hf, &iosb, ri, sz, 10 /* FileRenameInformation */);
            CHECK(st == ST_SUCCESS, "FileRenameInformation through NT symlink st=0x%lx", st);
            CloseHandle(hf);
            CHECK(GetFileAttributesW(dstf) != INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(srcf) == INVALID_FILE_ATTRIBUTES,
                  "FileRenameInformation through NT symlink did not move file");
            DeleteFileW(dstf);
            DeleteFileW(srcf);
        }
        if (hrlnk) pNtClose(hrlnk);
    }

    /* 9. Arbitrary non-NT mount target ("foobar") sets cleanly and fails open with STATUS_OBJECT_NAME_INVALID */
    swprintf(p1, MAX_PATH, L"%s\\badmnt", base);
    CHECK(CreateDirectoryW(p1, NULL), "CreateDirectoryW(badmnt) failed");
    h = CreateFileW(p1, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        BYTE sbuf[128];
        memset(sbuf, 0, sizeof(sbuf));
        W_REPARSE_DATA *rd = (W_REPARSE_DATA *)sbuf;
        const WCHAR *bad = L"foobar";
        USHORT slen = (USHORT)(wcslen(bad) * sizeof(WCHAR));
        rd->ReparseTag = W_IO_REPARSE_TAG_MOUNT_POINT;
        rd->ReparseDataLength = (USHORT)(8 + slen + 2);
        rd->Mnt.SubstituteNameOffset = 0;
        rd->Mnt.SubstituteNameLength = slen;
        rd->Mnt.PrintNameOffset = (USHORT)(slen + 2);
        rd->Mnt.PrintNameLength = 0;
        memcpy(rd->Mnt.PathBuffer, bad, slen);
        st = pNtFsControlFile(h, NULL, NULL, NULL, &iosb, W_FSCTL_SET_REPARSE_POINT,
                              sbuf, 8 + rd->ReparseDataLength, NULL, 0);
        CHECK(st == ST_SUCCESS, "SET_REPARSE_POINT(badmnt foobar) st=0x%lx", st);
        CloseHandle(h);

        swprintf(ntpath, MAX_PATH + 16, L"\\??\\%s", p1);
        init_ustr(&us, ntpath);
        init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
        HANDLE h2 = NULL;
        st = pNtOpenFile(&h2, FILE_READ_ATTRIBUTES, &oa, &iosb, FILE_SHARE_READ, 0);
        CHECK(st == ST_OBJECT_NAME_INVALID, "open badmnt foobar st=0x%lx", st);
        RemoveDirectoryW(p1);
    }
}

static void test_om(void)
{
    W_USTR us, tgt;
    W_OA oa;
    W_IOSB iosb;
    NTSTATUS st;
    HANDLE h = NULL, h2 = NULL, dir = NULL;
    DWORD pid = GetCurrentProcessId();
    WCHAR name[128], linkname[128], subname[128];

    /* 1. probe_oa_open: bad us.Buffer with Length > MaximumLength -> STATUS_ACCESS_VIOLATION */
    us.Length = 10;
    us.MaximumLength = 2;
    us.Buffer = (WCHAR *)(ULONG_PTR)0x10;
    init_oa(&oa, &us, 0, NULL);
    st = pNtOpenDirectoryObject(&h, DIRECTORY_QUERY, &oa);
    CHECK(st == ST_ACCESS_VIOLATION, "NtOpenDirectoryObject(bad buf, len>max) st=0x%lx", st);

    /* 2. resolve_create_parent path validation */
    init_ustr(&us, L"\\\\BaseNamedObjects");
    init_oa(&oa, &us, 0, NULL);
    st = pNtCreateDirectoryObject(&h, DIRECTORY_ALL_ACCESS, &oa);
    CHECK(st == ST_OBJECT_NAME_INVALID, "CreateDir(\\\\BaseNamedObjects) st=0x%lx", st);

    swprintf(name, 128, L"\\BaseNamedObjects\\w1243_missing_%lu\\", pid);
    init_ustr(&us, name);
    init_oa(&oa, &us, 0, NULL);
    st = pNtCreateDirectoryObject(&h, DIRECTORY_ALL_ACCESS, &oa);
    CHECK(st == ST_OBJECT_PATH_NOT_FOUND, "CreateDir(missing\\) st=0x%lx", st);

    swprintf(name, 128, L"\\BaseNamedObjects\\.\\w1243_dot_%lu", pid);
    init_ustr(&us, name);
    init_oa(&oa, &us, 0, NULL);
    st = pNtCreateDirectoryObject(&h, DIRECTORY_ALL_ACCESS, &oa);
    CHECK(st == ST_OBJECT_PATH_NOT_FOUND, "CreateDir(.\\sub) st=0x%lx", st);

    /* 3. Create dir + zero-access rejection on Open and Create(OBJ_OPENIF) */
    swprintf(name, 128, L"\\BaseNamedObjects\\w1243_dir_%lu", pid);
    init_ustr(&us, name);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    st = pNtCreateDirectoryObject(&dir, DIRECTORY_ALL_ACCESS, &oa);
    CHECK(st == ST_SUCCESS, "CreateDir(w1243_dir) st=0x%lx", st);

    st = pNtOpenDirectoryObject(&h, 0, &oa);
    CHECK(st == ST_ACCESS_DENIED, "OpenDir(access=0) st=0x%lx", st);

    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE | W_OBJ_OPENIF, NULL);
    st = pNtCreateDirectoryObject(&h, 0, &oa);
    CHECK(st == ST_ACCESS_DENIED, "CreateDir(OPENIF, access=0) st=0x%lx", st);

    /* 4. NtCreateSymbolicLinkObject: NULL oa / NULL target -> AV, L"\\" -> TYPE_MISMATCH,
     *    existing + OBJ_OPENIF -> ST_SUCCESS, zero-access -> ACCESS_DENIED, dynamic traversal */
    init_ustr(&tgt, name);
    st = pNtCreateSymbolicLinkObject(&h, SYMBOLIC_LINK_ALL_ACCESS, NULL, &tgt);
    CHECK(st == ST_ACCESS_VIOLATION, "CreateSymlink(NULL oa) st=0x%lx", st);

    swprintf(linkname, 128, L"\\BaseNamedObjects\\w1243_lnk_%lu", pid);
    init_ustr(&us, linkname);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    st = pNtCreateSymbolicLinkObject(&h, SYMBOLIC_LINK_ALL_ACCESS, &oa, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "CreateSymlink(NULL target) st=0x%lx", st);

    init_ustr(&us, L"\\");
    init_oa(&oa, &us, 0, NULL);
    st = pNtCreateSymbolicLinkObject(&h, SYMBOLIC_LINK_ALL_ACCESS, &oa, &tgt);
    CHECK(st == ST_OBJECT_TYPE_MISMATCH, "CreateSymlink(\\\\) st=0x%lx", st);

    init_ustr(&us, linkname);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    HANDLE hlnk = NULL;
    st = pNtCreateSymbolicLinkObject(&hlnk, SYMBOLIC_LINK_ALL_ACCESS, &oa, &tgt);
    CHECK(st == ST_SUCCESS, "CreateSymlink(w1243_lnk) st=0x%lx", st);

    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE | W_OBJ_OPENIF, NULL);
    st = pNtCreateSymbolicLinkObject(&h, SYMBOLIC_LINK_QUERY, &oa, &tgt);
    CHECK(st == ST_SUCCESS, "CreateSymlink(OPENIF existing) st=0x%lx", st);
    if (st == ST_SUCCESS) pNtClose(h);

    st = pNtCreateSymbolicLinkObject(&h, 0, &oa, &tgt);
    CHECK(st == ST_ACCESS_DENIED, "CreateSymlink(OPENIF, access=0) st=0x%lx", st);

    st = pNtOpenSymbolicLinkObject(&h, 0, &oa);
    CHECK(st == ST_ACCESS_DENIED, "OpenSymlink(access=0) st=0x%lx", st);

    /* Dynamic NT symlink traversal: NtOpenFile through symlink to \Device\Null + child dir in dir */
    WCHAR nul_lnk[128];
    swprintf(nul_lnk, 128, L"\\DosDevices\\w1243_nul_%lu", pid);
    init_ustr(&us, nul_lnk);
    init_ustr(&tgt, L"\\Device\\Null");
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    HANDLE hnul_lnk = NULL, hnul = NULL;
    st = pNtCreateSymbolicLinkObject(&hnul_lnk, SYMBOLIC_LINK_ALL_ACCESS, &oa, &tgt);
    CHECK(st == ST_SUCCESS, "CreateSymlink(w1243_nul) st=0x%lx", st);
    st = pNtOpenFile(&hnul, GENERIC_READ, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(st == ST_SUCCESS, "NtOpenFile through NT symlink to \\Device\\Null st=0x%lx", st);
    if (hnul) pNtClose(hnul);
    if (hnul_lnk) pNtClose(hnul_lnk);

    /* Symlink pointing to directory returns STATUS_OBJECT_TYPE_MISMATCH on NtCreateFile */
    init_ustr(&us, linkname);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    st = pNtCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, W_FILE_OPEN, 0, NULL, 0);
    CHECK(st == ST_OBJECT_TYPE_MISMATCH, "NtCreateFile on symlink-to-dir st=0x%lx", st);

    /* Create a child directory inside dir so NtQueryDirectoryObject has an entry */
    swprintf(subname, 128, L"%s\\sub1", name);
    init_ustr(&us, subname);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    HANDLE hsub = NULL;
    st = pNtCreateDirectoryObject(&hsub, DIRECTORY_ALL_ACCESS, &oa);
    CHECK(st == ST_SUCCESS, "CreateDir(sub1) st=0x%lx", st);

    /* NtQueryDirectoryObject: small buffer with !single_entry */
    if (dir) {
        BYTE dbuf[sizeof(W_OBJ_DIR_INFO)];
        ULONG ctx = 0, rlen = 0;
        st = pNtQueryDirectoryObject(dir, dbuf, sizeof(dbuf), FALSE, TRUE, &ctx, &rlen);
#ifdef _WIN64
        CHECK(st == ST_MORE_ENTRIES, "NtQueryDirectoryObject(small !single x64) st=0x%lx", st);
#else
        CHECK(st == ST_BUFFER_TOO_SMALL, "NtQueryDirectoryObject(small !single x86) st=0x%lx", st);
#endif
    }
    if (hsub) pNtClose(hsub);
    if (hlnk) pNtClose(hlnk);
    if (dir) pNtClose(dir);

    /* 5. NtCreateSection prot check before invalid name + zero-access on Open/OPENIF */
    init_ustr(&us, L"invalid_no_slash");
    init_oa(&oa, &us, 0, NULL);
    LARGE_INTEGER sz;
    sz.QuadPart = 4096;
    st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &sz, 0x12345678u, SEC_COMMIT, NULL);
    CHECK(st == ST_INVALID_PAGE_PROTECTION, "NtCreateSection(bad prot + bad name) st=0x%lx", st);

    swprintf(name, 128, L"\\BaseNamedObjects\\w1243_sec_%lu", pid);
    init_ustr(&us, name);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    HANDLE hsec = NULL;
    st = pNtCreateSection(&hsec, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_SUCCESS, "CreateSection(w1243_sec) st=0x%lx", st);

    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE | W_OBJ_OPENIF, NULL);
    st = pNtCreateSection(&h, 0, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == ST_ACCESS_DENIED, "CreateSection(OPENIF, access=0) st=0x%lx", st);

    st = pNtOpenSection(&h, 0, &oa);
    CHECK(st == ST_ACCESS_DENIED, "OpenSection(access=0) st=0x%lx", st);
    if (hsec) pNtClose(hsec);

    /* 6. NtGetNextThread(access=0) -> STATUS_NO_MORE_ENTRIES */
    h = (HANDLE)(ULONG_PTR)0xdead;
    st = pNtGetNextThread(GetCurrentProcess(), NULL, 0, 0, 0, &h);
    CHECK(st == ST_NO_MORE_ENTRIES, "NtGetNextThread(access=0) st=0x%lx", st);

    /* 7. NtDuplicateObject reserved access bits -> STATUS_ACCESS_DENIED & *dst == NULL */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW failed");
    if (ev) {
        h2 = (HANDLE)(ULONG_PTR)0x1234;
        st = pNtDuplicateObject(GetCurrentProcess(), ev, GetCurrentProcess(), &h2, ~0u, 0, 0);
        CHECK(st == ST_ACCESS_DENIED && h2 == NULL,
              "NtDuplicateObject(~0u) st=0x%lx h2=%p", st, h2);
        CloseHandle(ev);
    }

    /* 8. NtQueryObject(ObjectNameInformation) for \\.\pipe, \\.\pipe\, \\.\mailslot, NUL & file overflow */
    struct { const WCHAR *open_path; const WCHAR *expect_name; } obj_cases[] = {
        { L"\\\\.\\pipe",     L"\\Device\\NamedPipe" },
        { L"\\\\.\\pipe\\",   L"\\Device\\NamedPipe\\" },
        { L"\\\\.\\mailslot", L"\\Device\\Mailslot" },
        { L"NUL",             L"\\Device\\Null" },
    };
    for (int i = 0; i < 4; i++) {
        HANDLE ho = CreateFileW(obj_cases[i].open_path, 0,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ho != INVALID_HANDLE_VALUE, "open %ls failed", obj_cases[i].open_path);
        if (ho != INVALID_HANDLE_VALUE) {
            BYTE nbuf[512];
            ULONG rlen = 0;
            st = pNtQueryObject(ho, 1 /* ObjectNameInformation */, nbuf, sizeof(nbuf), &rlen);
            W_USTR *nu = (W_USTR *)nbuf;
            CHECK(st == ST_SUCCESS && nu->Buffer &&
                  wcslen(obj_cases[i].expect_name) * sizeof(WCHAR) == nu->Length &&
                  wcsncmp(nu->Buffer, obj_cases[i].expect_name, nu->Length / sizeof(WCHAR)) == 0,
                  "QueryObjectName(%ls) st=0x%lx got='%.*ls' expect='%ls'",
                  obj_cases[i].open_path, st, (int)(nu->Length / sizeof(WCHAR)),
                  nu->Buffer ? nu->Buffer : L"(null)", obj_cases[i].expect_name);

            /* Small buffer == sizeof(W_USTR) -> STATUS_BUFFER_OVERFLOW on both x64 and i386 */
            W_USTR small_u;
            st = pNtQueryObject(ho, 1, &small_u, sizeof(small_u), &rlen);
            CHECK(st == ST_BUFFER_OVERFLOW, "QueryObjectName(small %ls) st=0x%lx",
                  obj_cases[i].open_path, st);
            CloseHandle(ho);
        }
    }

    /* 9. NtCreateNamedPipeFile & NtCreateMailslotFile OA / length / zero-access validation */
    LARGE_INTEGER to;
    to.QuadPart = -10000000LL;
    swprintf(name, 128, L"\\??\\pipe\\w1243_pipe_%lu", pid);
    init_ustr(&us, name);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    st = pNtCreateNamedPipeFile(&h, 0, &oa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                W_FILE_OPEN_IF, 0, 0, 0, 0, 1, 512, 512, &to);
    CHECK(st == ST_ACCESS_DENIED, "NtCreateNamedPipeFile(access=0) st=0x%lx", st);

    /* Odd length with bogus RootDirectory -> STATUS_OBJECT_NAME_INVALID (not INVALID_HANDLE) */
    WCHAR oddbuf[64] = L"\\??\\pipe\\w1243_odd";
    us.Length = 67;
    us.MaximumLength = 128;
    us.Buffer = oddbuf;
    init_oa(&oa, &us, 0, (HANDLE)(ULONG_PTR)0xdeadbeef);
    st = pNtCreateNamedPipeFile(&h, GENERIC_READ | GENERIC_WRITE, &oa, &iosb,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, W_FILE_OPEN_IF,
                                0, 0, 0, 0, 1, 512, 512, &to);
    CHECK(st == ST_OBJECT_NAME_INVALID, "NtCreateNamedPipeFile(odd len + bad root) st=0x%lx", st);

    /* Empty name with NULL root -> STATUS_OBJECT_PATH_SYNTAX_BAD */
    init_ustr(&us, L"");
    init_oa(&oa, &us, 0, NULL);
    st = pNtCreateNamedPipeFile(&h, GENERIC_READ | GENERIC_WRITE, &oa, &iosb,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, W_FILE_OPEN_IF,
                                0, 0, 0, 0, 1, 512, 512, &to);
    CHECK(st == ST_OBJECT_PATH_SYNTAX_BAD, "NtCreateNamedPipeFile(empty) st=0x%lx", st);

    swprintf(name, 128, L"\\??\\mailslot\\w1243_ms_%lu", pid);
    init_ustr(&us, name);
    init_oa(&oa, &us, W_OBJ_CASE_INSENSITIVE, NULL);
    st = pNtCreateMailslotFile(&h, 0, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == ST_ACCESS_DENIED, "NtCreateMailslotFile(access=0) st=0x%lx", st);

    init_ustr(&us, L"");
    init_oa(&oa, &us, 0, NULL);
    st = pNtCreateMailslotFile(&h, GENERIC_READ, &oa, &iosb, 0, 0, 0, &to);
    CHECK(st == ST_OBJECT_PATH_SYNTAX_BAD, "NtCreateMailslotFile(empty) st=0x%lx", st);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
#define LOAD_NT(fn) p##fn = (PFN_##fn)GetProcAddress(nt, #fn); CHECK(p##fn != NULL, "missing " #fn)
    LOAD_NT(NtCreateFile);
    LOAD_NT(NtOpenFile);
    LOAD_NT(NtFsControlFile);
    LOAD_NT(NtQueryInformationFile);
    LOAD_NT(NtSetInformationFile);
    LOAD_NT(NtQueryVolumeInformationFile);
    LOAD_NT(NtQueryEaFile);
    LOAD_NT(NtCreateDirectoryObject);
    LOAD_NT(NtOpenDirectoryObject);
    LOAD_NT(NtCreateSymbolicLinkObject);
    LOAD_NT(NtOpenSymbolicLinkObject);
    LOAD_NT(NtQueryDirectoryObject);
    LOAD_NT(NtQueryObject);
    LOAD_NT(NtDuplicateObject);
    LOAD_NT(NtCreateSection);
    LOAD_NT(NtOpenSection);
    LOAD_NT(NtCreateNamedPipeFile);
    LOAD_NT(NtCreateMailslotFile);
    LOAD_NT(NtCreateMutant);
    LOAD_NT(NtGetNextThread);
    LOAD_NT(NtClose);
#undef LOAD_NT
    if (g_fail) return 1;

    WCHAR tmp[MAX_PATH], base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
    if (n > 0 && tmp[n - 1] == L'\\') tmp[n - 1] = 0;
    swprintf(base, MAX_PATH, L"%s\\w1243_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL), "CreateDirectoryW(base) failed");

    test_locale();
    test_volume_and_symlink(base);
    test_reparse_and_file(base);
    test_om();

    RemoveDirectoryW(base);

    if (g_fail) {
        fprintf(stderr, "WAVE_1243 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1243 OK\n");
    return 0;
}
