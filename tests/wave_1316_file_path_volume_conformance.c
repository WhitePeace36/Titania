/*
 * Wave 1316: Unified File / Path / Volume Win11 10.0.26100 Conformance + P2-U6 Regression Test
 *
 * Dual-arch (x86_64 & i386) regression test pinning verified fixes across
 * kernel32:volume, kernel32:file, ntdll:file, and P2-U6 (win_path.h).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } else { \
        g_fail++; \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} MY_IOSB;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} MY_USTR;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    MY_USTR *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} MY_OA;

typedef struct {
    ULONG Length;
    ULONG Flags;
    ULONG FileNameLength;
} MY_DUMMY;

typedef struct {
    ULONG FileNameLength;
    WCHAR FileName[1];
} MY_FNI;

typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} MY_FRI;

typedef struct {
    ULONG Flags;
} MY_COMP_NOTIF;

typedef struct {
    HANDLE Port;
    PVOID Key;
} MY_COMP_INFO;

typedef struct {
    ULONG Mode;
} MY_MODE_INFO;

typedef struct {
    LARGE_INTEGER FileId;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG ReparseTag;
    ULONG NumberOfLinks;
    ULONG EffectiveAccess;
} MY_FSTAT;

typedef struct {
    PVOID KeyContext;
    PVOID ApcContext;
    MY_IOSB IoStatusBlock;
} MY_FILE_IO_COMPLETION_INFO;

typedef struct {
    DWORD dwSize;
    DWORD Type;
    union { LARGE_INTEGER FileId; GUID ObjectId; BYTE ExtendedFileId[16]; };
} MY_FILE_ID_DESC;

typedef struct {
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE hTemplateFile;
} MY_CREATEFILE2_EX;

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
    DWORD SectorsPerAllocationUnit;
    DWORD BytesPerSector;
} MY_DISK_SPACE_INFO;

static void init_ustr(MY_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(MY_OA *oa, HANDLE root, MY_USTR *name, ULONG attrs)
{
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQualityOfService = NULL;
}

static DWORD CALLBACK cancel_copy_cb(
    LARGE_INTEGER a, LARGE_INTEGER b, LARGE_INTEGER c, LARGE_INTEGER d,
    DWORD s, DWORD r, HANDLE hs, HANDLE hd, LPVOID data)
{
    (void)a; (void)b; (void)c; (void)d; (void)s; (void)r; (void)hs; (void)hd;
    if (data) CloseHandle((HANDLE)data);
    return PROGRESS_CANCEL;
}

static volatile int g_apc_hits = 0;
static void CALLBACK user_apc_cb(ULONG_PTR p)
{
    (void)p;
    g_apc_hits++;
}

static void WINAPI io_apc_cb(PVOID ctx, MY_IOSB *iosb, ULONG res)
{
    (void)iosb; (void)res;
    if (ctx) (*(volatile int *)ctx)++;
}

int main(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");

    typedef NTSTATUS (WINAPI *pNtCreateFile_t)(HANDLE *, ACCESS_MASK, MY_OA *, MY_IOSB *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    typedef NTSTATUS (WINAPI *pNtOpenFile_t)(HANDLE *, ACCESS_MASK, MY_OA *, MY_IOSB *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pNtDeleteFile_t)(MY_OA *);
    typedef NTSTATUS (WINAPI *pNtQueryInformationFile_t)(HANDLE, MY_IOSB *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pNtSetInformationFile_t)(HANDLE, MY_IOSB *, PVOID, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pNtFsControlFile_t)(HANDLE, HANDLE, PVOID, PVOID, MY_IOSB *, ULONG, PVOID, ULONG, PVOID, ULONG);
    typedef NTSTATUS (WINAPI *pNtFlushBuffersFile_t)(HANDLE, MY_IOSB *);
    typedef NTSTATUS (WINAPI *pNtUnlockFile_t)(HANDLE, MY_IOSB *, PLARGE_INTEGER, PLARGE_INTEGER, ULONG);
    typedef NTSTATUS (WINAPI *pNtWriteFile_t)(HANDLE, HANDLE, PVOID, PVOID, MY_IOSB *, LPCVOID, ULONG, PLARGE_INTEGER, PULONG);
    typedef NTSTATUS (WINAPI *pNtCreateIoCompletion_t)(HANDLE *, ACCESS_MASK, PVOID, ULONG);
    typedef NTSTATUS (WINAPI *pNtSetIoCompletion_t)(HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR);
    typedef NTSTATUS (WINAPI *pNtRemoveIoCompletionEx_t)(HANDLE, MY_FILE_IO_COMPLETION_INFO *, ULONG, ULONG *, PLARGE_INTEGER, BOOLEAN);
    typedef NTSTATUS (WINAPI *pNtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, MY_OA *);
    typedef HANDLE (WINAPI *pCreateFile2_t)(LPCWSTR, DWORD, DWORD, DWORD, MY_CREATEFILE2_EX *);
    typedef HANDLE (WINAPI *pOpenFileById_t)(HANDLE, MY_FILE_ID_DESC *, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD);
    typedef HRESULT (WINAPI *pGetDiskSpaceInfoW_t)(LPCWSTR, MY_DISK_SPACE_INFO *);
    typedef BOOL (WINAPI *pSetVolumeMountPointW_t)(LPCWSTR, LPCWSTR);

    pNtCreateFile_t pNtCreateFile = (pNtCreateFile_t)GetProcAddress(hnt, "NtCreateFile");
    pNtOpenFile_t pNtOpenFile = (pNtOpenFile_t)GetProcAddress(hnt, "NtOpenFile");
    pNtDeleteFile_t pNtDeleteFile = (pNtDeleteFile_t)GetProcAddress(hnt, "NtDeleteFile");
    pNtQueryInformationFile_t pNtQIF = (pNtQueryInformationFile_t)GetProcAddress(hnt, "NtQueryInformationFile");
    pNtSetInformationFile_t pNtSIF = (pNtSetInformationFile_t)GetProcAddress(hnt, "NtSetInformationFile");
    pNtFsControlFile_t pNtFsCtl = (pNtFsControlFile_t)GetProcAddress(hnt, "NtFsControlFile");
    pNtFlushBuffersFile_t pNtFlush = (pNtFlushBuffersFile_t)GetProcAddress(hnt, "NtFlushBuffersFile");
    pNtUnlockFile_t pNtUnlock = (pNtUnlockFile_t)GetProcAddress(hnt, "NtUnlockFile");
    pNtWriteFile_t pNtWrite = (pNtWriteFile_t)GetProcAddress(hnt, "NtWriteFile");
    pNtCreateIoCompletion_t pNtCreateIOCP = (pNtCreateIoCompletion_t)GetProcAddress(hnt, "NtCreateIoCompletion");
    pNtSetIoCompletion_t pNtSetIOCP = (pNtSetIoCompletion_t)GetProcAddress(hnt, "NtSetIoCompletion");
    pNtRemoveIoCompletionEx_t pNtRemoveIOCPEx = (pNtRemoveIoCompletionEx_t)GetProcAddress(hnt, "NtRemoveIoCompletionEx");
    pNtOpenDirectoryObject_t pNtOpenDirObj = (pNtOpenDirectoryObject_t)GetProcAddress(hnt, "NtOpenDirectoryObject");
    pCreateFile2_t pCreateFile2 = (pCreateFile2_t)GetProcAddress(hk32, "CreateFile2");
    pOpenFileById_t pOpenFileById = (pOpenFileById_t)GetProcAddress(hk32, "OpenFileById");
    pGetDiskSpaceInfoW_t pGetDiskSpaceInfoW = (pGetDiskSpaceInfoW_t)GetProcAddress(hk32, "GetDiskSpaceInformationW");
    pSetVolumeMountPointW_t pSetVolMPW = (pSetVolumeMountPointW_t)GetProcAddress(hk32, "SetVolumeMountPointW");

    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(dir, MAX_PATH, L"%sw1316_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    /* 1. P2-U6: SetVolumeMountPointW strict volume GUID validation */
    if (pSetVolMPW) {
        WCHAR mp[MAX_PATH];
        _snwprintf(mp, MAX_PATH, L"%s\\", dir);
        SetLastError(0);
        CHECK(!pSetVolMPW(mp, L"\\\\?\\Volume{not-a-valid-guid}\\") && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetVolumeMountPointW bad guid gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!pSetVolMPW(dir, L"\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\") && GetLastError() == ERROR_INVALID_NAME,
              "SetVolumeMountPointW no trailing slash gle=%lu", GetLastError());
    }

    /* 2. kernel32:volume — DefineDosDevice drive open & MountPointManager & GetDiskSpaceInformationW */
    {
        char drv[3] = "Q:";
        if (DefineDosDeviceA(0, drv, "C:/windows/")) {
            HANDLE hd = CreateFileA("Q:/system32", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            CHECK(hd != INVALID_HANDLE_VALUE, "DefineDosDevice open Q:/system32 gle=%lu", GetLastError());
            if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

            char vname[128] = { 0 };
            SetLastError(0);
            BOOL gv = GetVolumeNameForVolumeMountPointA("Q:\\", vname, sizeof(vname));
            CHECK(!gv && GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetVolumeNameForVolumeMountPointA(Q:\\) gv=%d gle=%lu", gv, GetLastError());

            CHECK(DefineDosDeviceA(DDD_REMOVE_DEFINITION, drv, NULL), "DDD_REMOVE_DEFINITION");
            SetLastError(0);
            hd = CreateFileA("Q:/system32", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                             OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            CHECK(hd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
                  "post-remove open gle=%lu", GetLastError());
        }

        HANDLE mm = CreateFileW(L"\\\\.\\MountPointManager", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, 0, NULL);
        CHECK(mm != INVALID_HANDLE_VALUE, "open MountPointManager gle=%lu", GetLastError());
        if (mm != INVALID_HANDLE_VALUE) {
            BYTE inbuf[24] = { 0 }, small_out[32] = { 0 }, big_out[4096] = { 0 };
            DWORD got = 0;
            SetLastError(0);
            BOOL ok = DeviceIoControl(mm, 0x6D0008 /* IOCTL_MOUNTMGR_QUERY_POINTS */,
                                      inbuf, sizeof(inbuf), small_out, sizeof(small_out), &got, NULL);
            CHECK(!ok && GetLastError() == ERROR_MORE_DATA && *(DWORD *)small_out > 32,
                  "MountMgr small ok=%d gle=%lu sz=%lu", ok, GetLastError(), *(DWORD *)small_out);
            ok = DeviceIoControl(mm, 0x6D0008, inbuf, sizeof(inbuf), big_out, sizeof(big_out), &got, NULL);
            CHECK(ok && got > 32 && *(DWORD *)(big_out + 4) >= 1,
                  "MountMgr full ok=%d got=%lu cnt=%lu", ok, got, *(DWORD *)(big_out + 4));
            CloseHandle(mm);
        }

        if (pGetDiskSpaceInfoW) {
            MY_DISK_SPACE_INFO dsi = { 0 };
            HRESULT hr = pGetDiskSpaceInfoW(L"C:\\nonexistent_w1316_dir_xyz_999", &dsi);
            CHECK((ULONG)hr == 0xD000003Au, "GetDiskSpaceInfoW nonexistent hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* 3. kernel32:file — CreateFile2, MoveFileEx case, ReplaceFile RO, CopyFileEx cancel, FindFirstFile root/dir, NtUnlockFile, OpenFile, SetFileValidData, OpenFileById, ReOpenFile pipe, GetFileType, Read/Write bad buf, CreateFileMapping huge, FileIoPriorityHint, GetFileAttributesEx \\?\ */
    {
        WCHAR f1[MAX_PATH], f2[MAX_PATH];
        _snwprintf(f1, MAX_PATH, L"%s\\cf2_test.tmp", dir);
        if (pCreateFile2) {
            MY_CREATEFILE2_EX ex = { sizeof(ex), FILE_ATTRIBUTE_NORMAL | 0xFFFF0000u, 0x0000FFFFu, 0xFFF00000u, NULL, NULL };
            HANDLE h = pCreateFile2(f1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, CREATE_ALWAYS, &ex);
            CHECK(h != INVALID_HANDLE_VALUE, "CreateFile2 masked flags gle=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        DeleteFileW(f1);

        /* POSIX+BACKUP+DIRECTORY creates a directory */
        WCHAR pdir[MAX_PATH];
        _snwprintf(pdir, MAX_PATH, L"%s\\posix_dir", dir);
        HANDLE hd = CreateFileW(pdir, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_POSIX_SEMANTICS | FILE_ATTRIBUTE_DIRECTORY, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE && (GetFileAttributesW(pdir) & FILE_ATTRIBUTE_DIRECTORY),
              "CreateFileW POSIX+BACKUP+DIR gle=%lu", GetLastError());
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        RemoveDirectoryW(pdir);

        /* MoveFileExW replace target casing */
        _snwprintf(f1, MAX_PATH, L"%s\\mv_src.tmp", dir);
        _snwprintf(f2, MAX_PATH, L"%s\\mv_dst.tmp", dir);
        HANDLE h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        h = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        WCHAR f2_up[MAX_PATH];
        _snwprintf(f2_up, MAX_PATH, L"%s\\MV_DST.TMP", dir);
        CHECK(MoveFileExW(f1, f2_up, MOVEFILE_REPLACE_EXISTING), "MoveFileExW replace case");
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(f2_up, &fd);
        CHECK(hf != INVALID_HANDLE_VALUE && wcscmp(fd.cFileName, L"MV_DST.TMP") == 0,
              "MoveFileExW updated casing got %ls", hf != INVALID_HANDLE_VALUE ? fd.cFileName : L"(none)");
        if (hf != INVALID_HANDLE_VALUE) FindClose(hf);

        /* ReplaceFileW rejects read-only target */
        h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        SetFileAttributesW(f2_up, FILE_ATTRIBUTE_READONLY);
        SetLastError(0);
        CHECK(!ReplaceFileW(f2_up, f1, NULL, 0, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "ReplaceFileW readonly gle=%lu", GetLastError());
        SetFileAttributesW(f2_up, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f1);
        DeleteFileW(f2_up);

        /* CopyFileEx cancel delete depends on FILE_SHARE_DELETE */
        char sA[MAX_PATH], dA[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, dir, -1, sA, MAX_PATH, NULL, NULL);
        _snprintf(dA, MAX_PATH, "%s\\cp_dst.tmp", sA);
        strcat(sA, "\\cp_src.tmp");
        h = CreateFileA(sA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        h = CreateFileA(dA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        HANDLE hold = CreateFileA(dA, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(!CopyFileExA(sA, dA, cancel_copy_cb, hold, NULL, 0) && GetLastError() == ERROR_REQUEST_ABORTED, "CopyFileEx cancel 1");
        CHECK(GetFileAttributesA(dA) != INVALID_FILE_ATTRIBUTES, "CopyFileEx cancel kept file without SHARE_DELETE");
        hold = CreateFileA(dA, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(!CopyFileExA(sA, dA, cancel_copy_cb, hold, NULL, 0) && GetLastError() == ERROR_REQUEST_ABORTED, "CopyFileEx cancel 2");
        CHECK(GetFileAttributesA(dA) == INVALID_FILE_ATTRIBUTES, "CopyFileEx cancel deleted file with SHARE_DELETE");
        DeleteFileA(sA);

        /* FindFirstFile drive root skips . / .. and file\\* returns ERROR_DIRECTORY */
        WIN32_FIND_DATAA fda;
        HANDLE fr = FindFirstFileA("C:\\*", &fda);
        BOOL saw_dot = FALSE;
        if (fr != INVALID_HANDLE_VALUE) {
            do {
                if (!strcmp(fda.cFileName, ".") || !strcmp(fda.cFileName, "..")) saw_dot = TRUE;
            } while (FindNextFileA(fr, &fda));
            FindClose(fr);
        }
        CHECK(fr != INVALID_HANDLE_VALUE && !saw_dot, "FindFirstFileA C:\\* skipped dots");
        h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        _snwprintf(f2, MAX_PATH, L"%s\\*", f1);
        SetLastError(0);
        CHECK(FindFirstFileW(f2, &fd) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY,
              "FindFirstFileW file\\* gle=%lu", GetLastError());

        /* NtUnlockFile writes {STATUS_RANGE_NOT_LOCKED, 0} to iosb */
        h = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        MY_IOSB iosb;
        LARGE_INTEGER off = { 0 }, len = { 0 };
        memset(&iosb, 0xCC, sizeof(iosb));
        NTSTATUS st = pNtUnlock(h, &iosb, &off, &len, 0);
        CHECK(st == (NTSTATUS)0xC000007E && iosb.Status == st && iosb.Information == 0,
              "NtUnlockFile st=0x%lx io.st=0x%lx io.info=%Iu", (unsigned long)st, (unsigned long)iosb.Status, (size_t)iosb.Information);

        /* CreateFileMapping huge size > 256 TiB -> ERROR_NOT_ENOUGH_MEMORY */
        SetLastError(0);
        HANDLE hm = CreateFileMappingA(h, NULL, PAGE_READWRITE, 0x8000000, 0x10000, NULL);
        CHECK(!hm && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "CreateFileMapping huge gle=%lu", GetLastError());

        /* FileIoPriorityHintInformation rejects >= 3 */
        ULONG hint = 3;
        st = pNtSIF(h, &iosb, &hint, sizeof(hint), 43 /* FileIoPriorityHintInformation */);
        CHECK(st == (NTSTATUS)0xC000000D, "FileIoPriorityHint(3) st=0x%lx", (unsigned long)st);

        /* ReadFile / WriteFile partial PAGE_NOACCESS buffer */
        BYTE *vm = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0, bw = 0;
        VirtualProtect(vm + 0x2000, 0x2000, PAGE_NOACCESS, &oldp);
        SetLastError(0);
        CHECK(!WriteFile(h, vm, 0x4000, &bw, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER && bw == 0,
              "WriteFile partial NOACCESS gle=%lu", GetLastError());
        SetLastError(0);
        CHECK(!ReadFile(h, vm, 0x4000, &bw, NULL) && GetLastError() == ERROR_NOACCESS && bw == 0,
              "ReadFile partial NOACCESS gle=%lu", GetLastError());
        VirtualFree(vm, 0, MEM_RELEASE);
        CloseHandle(h);

        /* SetFileValidData checks write access before SeManageVolumePrivilege */
        h = CreateFileW(f1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        SetLastError(0);
        CHECK(!SetFileValidData(h, 0) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetFileValidData read-only handle gle=%lu", GetLastError());
        CloseHandle(h);
        DeleteFileW(f1);

        /* OpenFile long path -> ERROR_FILENAME_EXCED_RANGE */
        OFSTRUCT ofs;
        memset(&ofs, 0xCC, sizeof(ofs));
        char longp[200];
        memset(longp, 'a', 150);
        longp[150] = 0;
        SetLastError(0);
        CHECK(OpenFile(longp, &ofs, OF_EXIST) == HFILE_ERROR && GetLastError() == ERROR_FILENAME_EXCED_RANGE,
              "OpenFile long path gle=%lu", GetLastError());

        /* GetFileType((HANDLE)STD_OUTPUT_HANDLE) & mailslot */
        CHECK(GetFileType((HANDLE)(ULONG_PTR)STD_OUTPUT_HANDLE) == GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)),
              "GetFileType(STD_OUTPUT_HANDLE)");
        HANDLE ms = CreateMailslotA("\\\\.\\mailslot\\w1316_slot", 64, 0, NULL);
        CHECK(ms != INVALID_HANDLE_VALUE, "CreateMailslotA");
        if (ms != INVALID_HANDLE_VALUE) {
            SetLastError(0x1234);
            CHECK(GetFileType(ms) == FILE_TYPE_UNKNOWN && GetLastError() == 0,
                  "GetFileType(mailslot) gle=%lu", GetLastError());
            /* ntdll:file mailslot FileNameInformation */
            BYTE nbuf[128];
            st = pNtQIF(ms, &iosb, nbuf, 12, 9 /* FileNameInformation */);
            CHECK(st == (NTSTATUS)0x80000005 && ((MY_FNI *)nbuf)->FileNameLength == 22,
                  "Mailslot FNI overflow st=0x%lx len=%lu", (unsigned long)st, ((MY_FNI *)nbuf)->FileNameLength);
            st = pNtQIF(ms, &iosb, nbuf, sizeof(nbuf), 9);
            CHECK(st == 0 && !memcmp(((MY_FNI *)nbuf)->FileName, L"\\w1316_slot", 22),
                  "Mailslot FNI full st=0x%lx", (unsigned long)st);
            CloseHandle(ms);
        }
        HANDLE msdev = CreateFileA("\\\\.\\mailslot", 0, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (msdev != INVALID_HANDLE_VALUE) {
            BYTE nbuf[128];
            st = pNtQIF(msdev, &iosb, nbuf, sizeof(nbuf), 9);
            CHECK(st == (NTSTATUS)0xC000000D, "Mailslot root FNI st=0x%lx", (unsigned long)st);
            CloseHandle(msdev);
        }

        /* ReOpenFile on named pipe */
        HANDLE psrv = CreateNamedPipeA("\\\\.\\pipe\\w1316_reopen", PIPE_ACCESS_DUPLEX,
                                       PIPE_TYPE_BYTE | PIPE_WAIT, 2, 1024, 1024, 0, NULL);
        if (psrv != INVALID_HANDLE_VALUE) {
            HANDLE pcli = CreateFileA("\\\\.\\pipe\\w1316_reopen", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (pcli != INVALID_HANDLE_VALUE) {
                HANDLE psrv2 = CreateNamedPipeA("\\\\.\\pipe\\w1316_reopen", PIPE_ACCESS_DUPLEX,
                                                PIPE_TYPE_BYTE | PIPE_WAIT, 2, 1024, 1024, 0, NULL);
                HANDLE re = ReOpenFile(pcli, GENERIC_READ | GENERIC_WRITE, 0, 0);
                CHECK(re != INVALID_HANDLE_VALUE, "ReOpenFile named pipe gle=%lu", GetLastError());
                if (re != INVALID_HANDLE_VALUE) CloseHandle(re);
                if (psrv2 != INVALID_HANDLE_VALUE) CloseHandle(psrv2);
                CloseHandle(pcli);
            }
            CloseHandle(psrv);
        }

        /* GetFileAttributesExW(L"\\\\?\\") -> ERROR_INVALID_NAME */
        WIN32_FILE_ATTRIBUTE_DATA fad;
        SetLastError(0);
        CHECK(!GetFileAttributesExW(L"\\\\?\\", GetFileExInfoStandard, &fad) && GetLastError() == ERROR_INVALID_NAME,
              "GetFileAttributesExW \\\\?\\ gle=%lu", GetLastError());

        /* OpenFileById on directory without FILE_FLAG_BACKUP_SEMANTICS */
        if (pOpenFileById) {
            HANDLE hd2 = CreateFileW(dir, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            BY_HANDLE_FILE_INFORMATION bhfi;
            if (hd2 != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hd2, &bhfi)) {
                MY_FILE_ID_DESC desc = { sizeof(desc), 0, {{ 0 }} };
                desc.FileId.LowPart = bhfi.nFileIndexLow;
                desc.FileId.HighPart = bhfi.nFileIndexHigh;
                HANDLE byid = pOpenFileById(hd2, &desc, GENERIC_READ, 7, NULL, 0);
                CHECK(byid != INVALID_HANDLE_VALUE, "OpenFileById dir no BACKUP_SEMANTICS gle=%lu", GetLastError());
                if (byid != INVALID_HANDLE_VALUE) CloseHandle(byid);

                /* ntdll NtOpenFile with FILE_OPEN_BY_FILE_ID on directory itself */
                MY_USTR iu = { 8, 8, (PWSTR)&desc.FileId };
                MY_OA ioa;
                init_oa(&ioa, hd2, &iu, 0);
                HANDLE nth = NULL;
                st = pNtOpenFile(&nth, GENERIC_READ, &ioa, &iosb, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 0x2000 /* FILE_OPEN_BY_FILE_ID */ | 0x1 /* FILE_DIRECTORY_FILE */);
                CHECK(st == 0 && nth != NULL, "NtOpenFile FILE_OPEN_BY_FILE_ID st=0x%lx", (unsigned long)st);
                if (!st && nth) CloseHandle(nth);

                /* Review #2: failed NtCreateFile(FILE_OPEN_BY_FILE_ID | FILE_DELETE_ON_CLOSE) preserves file & LastError, access==0 fails */
                WCHAR fid_f[MAX_PATH];
                _snwprintf(fid_f, MAX_PATH, L"%s\\fid_keep.tmp", dir);
                HANDLE hf_id = CreateFileW(fid_f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
                BY_HANDLE_FILE_INFORMATION fbhfi;
                if (hf_id != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hf_id, &fbhfi)) {
                    LARGE_INTEGER ffid;
                    ffid.LowPart = fbhfi.nFileIndexLow;
                    ffid.HighPart = fbhfi.nFileIndexHigh;
                    CloseHandle(hf_id);
                    MY_USTR fiu = { 8, 8, (PWSTR)&ffid };
                    MY_OA fioa;
                    init_oa(&fioa, hd2, &fiu, 0);
                    SetLastError(0x4321);
                    nth = NULL;
                    st = pNtCreateFile(&nth, 0, &fioa, &iosb, NULL, 0, 7, 1 /* FILE_OPEN */, 0x2000, NULL, 0);
                    CHECK(st == (NTSTATUS)0xC0000022 && GetLastError() == 0x4321,
                          "FILE_OPEN_BY_FILE_ID access=0 st=0x%lx gle=0x%lx", (unsigned long)st, GetLastError());
                    SetLastError(0x4321);
                    nth = NULL;
                    st = pNtCreateFile(&nth, DELETE | SYNCHRONIZE, &fioa, &iosb, NULL, 0, 7, 1 /* FILE_OPEN */,
                                       0x2000 /* FILE_OPEN_BY_FILE_ID */ | 0x1000 /* FILE_DELETE_ON_CLOSE */ | 0x1 /* FILE_DIRECTORY_FILE */,
                                       NULL, 0);
                    CHECK(st == (NTSTATUS)0xC0000103 /* STATUS_NOT_A_DIRECTORY */ && GetLastError() == 0x4321,
                          "FILE_OPEN_BY_FILE_ID fail st=0x%lx gle=0x%lx", (unsigned long)st, GetLastError());
                    CHECK(GetFileAttributesW(fid_f) != INVALID_FILE_ATTRIBUTES,
                          "FILE_OPEN_BY_FILE_ID|DELETE_ON_CLOSE preserved file on failed open");
                } else if (hf_id != INVALID_HANDLE_VALUE) {
                    CloseHandle(hf_id);
                }
                DeleteFileW(fid_f);
            }
            if (hd2 != INVALID_HANDLE_VALUE) CloseHandle(hd2);
        }
    }

    /* 4. ntdll:file — FileAllInfo min size, FileStatInfo EffectiveAccess, dotfiles not HIDDEN,
     *    IOCP alertable APC association, FileCompletionInfo signaling & flags, FileModeInfo,
     *    NtOpenDirObj \??\C:\ & \SystemRoot, Rename second handle + dir open child + Link casing,
     *    Overlapped FILE_WRITE_TO_END_OF_FILE pos=0, sync NtWriteFile APC, FsControl/FlushBuffers,
     *    Reparse 28B buffer + hardlink mark preservation + NtDeleteFile target/nonempty dir */
    {
        WCHAR df[MAX_PATH];
        _snwprintf(df, MAX_PATH, L"%s\\.w1316_dot.tmp", dir);
        HANDLE h = CreateFileW(df, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create dotfile");
        CHECK(!(GetFileAttributesW(df) & FILE_ATTRIBUTE_HIDDEN), "dotfile not HIDDEN");

        MY_IOSB iosb;
        BYTE allbuf[104];
        NTSTATUS st = pNtQIF(h, &iosb, allbuf, 103, 18 /* FileAllInformation */);
        CHECK(st == (NTSTATUS)0xC0000004, "FileAllInfo 103B st=0x%lx", (unsigned long)st);

        MY_FSTAT fstat_info = { 0 };
        st = pNtQIF(h, &iosb, &fstat_info, sizeof(fstat_info), 68 /* FileStatInformation */);
        CHECK(st == 0 && fstat_info.EffectiveAccess == FILE_ALL_ACCESS,
              "FileStatInfo EffectiveAccess=0x%lx", fstat_info.EffectiveAccess);

        /* Sync NtWriteFile APC delivery */
        volatile int io_apc_cnt = 0;
        LARGE_INTEGER zoff = { 0 };
        st = pNtWrite(h, NULL, (PVOID)io_apc_cb, (PVOID)&io_apc_cnt, &iosb, "abc", 3, &zoff, NULL);
        CHECK(st == 0 && io_apc_cnt == 0, "sync NtWriteFile st=0x%lx", (unsigned long)st);
        SleepEx(1, TRUE);
        CHECK(io_apc_cnt == 1, "sync NtWriteFile APC fired cnt=%d", io_apc_cnt);

        /* NtFsControlFile FSCTL_PIPE_PEEK on regular file leaves iosb untouched */
        iosb.Status = 0x55555555;
        BYTE pbuf[32];
        st = pNtFsCtl(h, NULL, NULL, NULL, &iosb, 0x11400C /* FSCTL_PIPE_PEEK */, NULL, 0, pbuf, sizeof(pbuf));
        CHECK(st == (NTSTATUS)0xC0000010 && iosb.Status == 0x55555555,
              "NtFsControlFile PIPE_PEEK st=0x%lx io.st=0x%lx", (unsigned long)st, (unsigned long)iosb.Status);

        /* NtFlushBuffersFile misaligned unmapped pointer -> STATUS_ACCESS_VIOLATION */
        st = pNtFlush(h, (MY_IOSB *)(ULONG_PTR)0xdeadbeaf);
        CHECK(st == (NTSTATUS)0xC0000005, "NtFlushBuffersFile bad iosb st=0x%lx", (unsigned long)st);

        /* Rename updates second handle's FileNameInformation & rejects bad len/nl==0 */
        HANDLE h2 = CreateFileW(df, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        MY_FRI bad_fri = { 0 };
        bad_fri.FileNameLength = 0;
        st = pNtSIF(h, &iosb, &bad_fri, sizeof(MY_FRI) - 1, 10);
        CHECK(st == (NTSTATUS)0xC0000004, "Rename len=sizeof-1 st=0x%lx", (unsigned long)st);
        st = pNtSIF(h, &iosb, &bad_fri, sizeof(MY_FRI), 10);
        CHECK(st == (NTSTATUS)0xC000000D, "Rename nl=0 st=0x%lx", (unsigned long)st);

        WCHAR df2[MAX_PATH], nt_df2[MAX_PATH + 8];
        _snwprintf(df2, MAX_PATH, L"%s\\w1316_ren.tmp", dir);
        _snwprintf(nt_df2, MAX_PATH + 8, L"\\??\\%s", df2);
        BYTE rbuf[600] = { 0 };
        MY_FRI *fri = (MY_FRI *)rbuf;
        fri->ReplaceIfExists = TRUE;
        fri->FileNameLength = (ULONG)(wcslen(nt_df2) * sizeof(WCHAR));
        memcpy(fri->FileName, nt_df2, fri->FileNameLength);
        st = pNtSIF(h, &iosb, fri, (ULONG)(offsetof(MY_FRI, FileName) + fri->FileNameLength), 10);
        CHECK(st == 0, "Rename st=0x%lx", (unsigned long)st);
        BYTE fni_buf[600] = { 0 };
        st = pNtQIF(h2, &iosb, fni_buf, sizeof(fni_buf), 9);
        MY_FNI *fni = (MY_FNI *)fni_buf;
        fni->FileName[fni->FileNameLength / 2] = 0;
        CHECK(st == 0 && _wcsicmp(fni->FileName, df2 + 2) == 0,
              "Second handle FNI after rename got %ls", fni->FileName);

        /* FileLinkInformation updates casing on same file */
        WCHAR df2_up[MAX_PATH], nt_df2_up[MAX_PATH + 8];
        _snwprintf(df2_up, MAX_PATH, L"%s\\W1316_REN.TMP", dir);
        _snwprintf(nt_df2_up, MAX_PATH + 8, L"\\??\\%s", df2_up);
        memset(rbuf, 0, sizeof(rbuf));
        fri->ReplaceIfExists = TRUE;
        fri->FileNameLength = (ULONG)(wcslen(nt_df2_up) * sizeof(WCHAR));
        memcpy(fri->FileName, nt_df2_up, fri->FileNameLength);
        st = pNtSIF(h, &iosb, fri, (ULONG)(offsetof(MY_FRI, FileName) + fri->FileNameLength), 11 /* FileLinkInformation */);
        CHECK(st == 0, "FileLink same file st=0x%lx", (unsigned long)st);
        WIN32_FIND_DATAW fd2;
        HANDLE hf2 = FindFirstFileW(df2_up, &fd2);
        CHECK(hf2 != INVALID_HANDLE_VALUE && wcscmp(fd2.cFileName, L"W1316_REN.TMP") == 0,
              "FileLink casing got %ls", hf2 != INVALID_HANDLE_VALUE ? fd2.cFileName : L"(none)");
        if (hf2 != INVALID_HANDLE_VALUE) FindClose(hf2);

        CloseHandle(h2);
        CloseHandle(h);
        DeleteFileW(df2_up);

        /* Directory rename fails with STATUS_ACCESS_DENIED when child file is open */
        WCHAR rd1[MAX_PATH], rd2[MAX_PATH], rchild[MAX_PATH];
        _snwprintf(rd1, MAX_PATH, L"%s\\rdir1", dir);
        _snwprintf(rd2, MAX_PATH, L"%s\\rdir2", dir);
        _snwprintf(rchild, MAX_PATH, L"%s\\child.tmp", rd1);
        CreateDirectoryW(rd1, NULL);
        HANDLE hrd = CreateFileW(rd1, GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        HANDLE hch = CreateFileW(rchild, GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        _snwprintf(nt_df2, MAX_PATH + 8, L"\\??\\%s", rd2);
        memset(rbuf, 0, sizeof(rbuf));
        fri->FileNameLength = (ULONG)(wcslen(nt_df2) * sizeof(WCHAR));
        memcpy(fri->FileName, nt_df2, fri->FileNameLength);
        st = pNtSIF(hrd, &iosb, fri, (ULONG)(offsetof(MY_FRI, FileName) + fri->FileNameLength), 10);
        CHECK(st == (NTSTATUS)0xC0000022, "Dir rename with open child st=0x%lx", (unsigned long)st);
        CloseHandle(hch);
        CloseHandle(hrd);
        RemoveDirectoryW(rd1);

        /* Overlapped NtWriteFile(FILE_WRITE_TO_END_OF_FILE) preserves CurrentByteOffset == 0 */
        _snwprintf(df, MAX_PATH, L"%s\\ov_end.tmp", dir);
        HANDLE hov = CreateFileW(df, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        LARGE_INTEGER eof_off;
        eof_off.QuadPart = -1;
        st = pNtWrite(hov, NULL, NULL, NULL, &iosb, "ABCD", 4, &eof_off, NULL);
        if (st == 0x103) WaitForSingleObject(hov, 1000);
        CHECK(SetFilePointer(hov, 0, NULL, FILE_CURRENT) == 0,
              "overlapped write_to_end kept pos=0 (got %lu)", SetFilePointer(hov, 0, NULL, FILE_CURRENT));
        /* FileIoCompletionNotificationInformation accepts 0x4 & unknown bits */
        MY_COMP_NOTIF cni = { 4 /* FILE_SKIP_SET_USER_EVENT_ON_FAST_IO */ };
        st = pNtSIF(hov, &iosb, &cni, sizeof(cni), 41);
        CHECK(st == 0, "FileIoCompletionNotif(4) st=0x%lx", (unsigned long)st);
        cni.Flags = 0;
        st = pNtQIF(hov, &iosb, &cni, sizeof(cni), 41);
        CHECK(st == 0 && (cni.Flags & 4), "FileIoCompletionNotif query flags=0x%lx", cni.Flags);
        CloseHandle(hov);
        DeleteFileW(df);

        /* NtRemoveIoCompletionEx alertable APC vs thread-IOCP association */
        HANDLE iocp = NULL;
        pNtCreateIOCP(&iocp, 0x1F0003, NULL, 0);
        if (iocp) {
            MY_FILE_IO_COMPLETION_INFO ci[2];
            ULONG cnt = 0;
            LARGE_INTEGER to;
            to.QuadPart = -1000000LL;
            g_apc_hits = 0;
            QueueUserAPC(user_apc_cb, GetCurrentThread(), 0);
            pNtSetIOCP(iocp, (PVOID)1, (PVOID)2, 0, 3);
            st = pNtRemoveIOCPEx(iocp, ci, 2, &cnt, &to, TRUE);
            CHECK(st == 0xC0 /* STATUS_USER_APC */ && g_apc_hits == 1,
                  "IOCP unassociated APC first st=0x%lx hits=%d", (unsigned long)st, g_apc_hits);
            /* Now associate by removing the queued packet */
            st = pNtRemoveIOCPEx(iocp, ci, 2, &cnt, &to, TRUE);
            CHECK(st == 0 && cnt == 1, "IOCP associate st=0x%lx cnt=%lu", (unsigned long)st, cnt);
            /* Associated: queued completion takes priority over pending APC */
            g_apc_hits = 0;
            QueueUserAPC(user_apc_cb, GetCurrentThread(), 0);
            pNtSetIOCP(iocp, (PVOID)1, (PVOID)2, 0, 3);
            st = pNtRemoveIOCPEx(iocp, ci, 2, &cnt, &to, TRUE);
            CHECK(st == 0 && cnt == 1 && g_apc_hits == 0,
                  "IOCP associated packet first st=0x%lx hits=%d", (unsigned long)st, g_apc_hits);
            SleepEx(0, TRUE);
            CHECK(g_apc_hits == 1, "IOCP deferred APC ran");
            CloseHandle(iocp);
        }

        /* NtOpenDirectoryObject on \??\C:\ and \SystemRoot -> STATUS_OBJECT_TYPE_MISMATCH */
        MY_USTR us1, us2;
        MY_OA oa1, oa2;
        HANDLE dh = NULL;
        init_ustr(&us1, L"\\??\\C:\\");
        init_oa(&oa1, NULL, &us1, 0);
        st = pNtOpenDirObj(&dh, 0x2, &oa1);
        CHECK(st == (NTSTATUS)0xC0000024, "NtOpenDirObj(\\??\\C:\\) st=0x%lx", (unsigned long)st);
        init_ustr(&us2, L"\\SystemRoot");
        init_oa(&oa2, NULL, &us2, 0);
        st = pNtOpenDirObj(&dh, 0x2, &oa2);
        CHECK(st == (NTSTATUS)0xC0000024, "NtOpenDirObj(\\SystemRoot) st=0x%lx", (unsigned long)st);

        /* FileModeInformation: FILE_SYNCHRONOUS_IO_ALERT (0x10), no 0x1000, \??\MountPointManager */
        init_ustr(&us1, L"\\??\\MountPointManager");
        init_oa(&oa1, NULL, &us1, 0x40);
        HANDLE mmh = NULL;
        st = pNtOpenFile(&mmh, SYNCHRONIZE, &oa1, &iosb, 0, 0x10 /* FILE_SYNCHRONOUS_IO_ALERT */);
        CHECK(st == 0 && mmh != NULL, "NtOpenFile MountPointManager st=0x%lx", (unsigned long)st);
        if (!st && mmh) {
            MY_MODE_INFO mi = { 0 };
            st = pNtQIF(mmh, &iosb, &mi, sizeof(mi), 16 /* FileModeInformation */);
            CHECK(st == 0 && mi.Mode == 0x10, "MountPointManager Mode=0x%lx", mi.Mode);
            CloseHandle(mmh);
        }

        /* NtCreateFile FILE_OVERWRITE + READONLY, FILE_SUPERSEDE on READONLY */
        WCHAR cf[MAX_PATH], nt_cf[MAX_PATH + 8];
        _snwprintf(cf, MAX_PATH, L"%s\\ntcf_ro.tmp", dir);
        _snwprintf(nt_cf, MAX_PATH + 8, L"\\??\\%s", cf);
        init_ustr(&us1, nt_cf);
        init_oa(&oa1, NULL, &us1, 0x40);
        HANDLE ch = NULL;
        st = pNtCreateFile(&ch, GENERIC_READ | GENERIC_WRITE, &oa1, &iosb, NULL, 0, 7, 2 /* FILE_CREATE */, 0, NULL, 0);
        if (!st) CloseHandle(ch);
        st = pNtCreateFile(&ch, GENERIC_READ | GENERIC_WRITE, &oa1, &iosb, NULL, FILE_ATTRIBUTE_READONLY, 7, 4 /* FILE_OVERWRITE */, 0, NULL, 0);
        CHECK(st == 0 && (GetFileAttributesW(cf) & FILE_ATTRIBUTE_READONLY), "FILE_OVERWRITE sets READONLY st=0x%lx", (unsigned long)st);
        if (!st) CloseHandle(ch);
        /* Review #9: failed FILE_SUPERSEDE (sharing violation) preserves FILE_ATTRIBUTE_READONLY */
        HANDLE hlock = CreateFileW(cf, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hlock != INVALID_HANDLE_VALUE, "open lock handle on READONLY file");
        if (hlock != INVALID_HANDLE_VALUE) {
            st = pNtCreateFile(&ch, GENERIC_READ | GENERIC_WRITE, &oa1, &iosb, NULL, 0, 0, 0 /* FILE_SUPERSEDE */, 0, NULL, 0);
            CHECK(st == (NTSTATUS)0xC0000043 /* STATUS_SHARING_VIOLATION */, "FILE_SUPERSEDE conflict st=0x%lx", (unsigned long)st);
            CHECK((GetFileAttributesW(cf) & FILE_ATTRIBUTE_READONLY) != 0,
                  "failed FILE_SUPERSEDE preserved READONLY attr=0x%lx", GetFileAttributesW(cf));
            CloseHandle(hlock);
        }
        st = pNtCreateFile(&ch, GENERIC_READ | GENERIC_WRITE, &oa1, &iosb, NULL, 0, 7, 0 /* FILE_SUPERSEDE */, 0, NULL, 0);
        CHECK(st == 0 && !(GetFileAttributesW(cf) & FILE_ATTRIBUTE_READONLY), "FILE_SUPERSEDE replaces READONLY st=0x%lx", (unsigned long)st);
        if (!st) CloseHandle(ch);
        DeleteFileW(cf);

        /* Symlink: FSCTL_GET_REPARSE_POINT 27B vs 28B, hardlink delete keeps mark, ReOpenFile, NtDeleteFile target */
        WCHAR stgt[MAX_PATH], slnk[MAX_PATH], shlnk[MAX_PATH];
        _snwprintf(stgt, MAX_PATH, L"%s\\sym_tgt.tmp", dir);
        _snwprintf(slnk, MAX_PATH, L"%s\\sym_lnk.tmp", dir);
        _snwprintf(shlnk, MAX_PATH, L"%s\\sym_hlnk.tmp", dir);
        h = CreateFileW(stgt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        if (CreateSymbolicLinkW(slnk, stgt, 0)) {
            HANDLE lh = CreateFileW(slnk, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            CHECK(lh != INVALID_HANDLE_VALUE, "open symlink");
            if (lh != INVALID_HANDLE_VALUE) {
                BYTE gbuf[128];
                iosb.Information = 1;
                st = pNtFsCtl(lh, NULL, NULL, NULL, &iosb, 0x900A8 /* FSCTL_GET_REPARSE_POINT */, NULL, 0, gbuf, 27);
                CHECK(st == (NTSTATUS)0xC0000023 && iosb.Information == 1,
                      "GET_REPARSE_POINT 27B st=0x%lx info=%Iu", (unsigned long)st, (size_t)iosb.Information);
                st = pNtFsCtl(lh, NULL, NULL, NULL, &iosb, 0x900A8, NULL, 0, gbuf, 28);
                CHECK(st == (NTSTATUS)0x80000005 && iosb.Information == 28,
                      "GET_REPARSE_POINT 28B st=0x%lx info=%Iu", (unsigned long)st, (size_t)iosb.Information);

                SetLastError(0);
                HANDLE rbad = ReOpenFile(lh, GENERIC_READ, 7, 0);
                CHECK(rbad == INVALID_HANDLE_VALUE && GetLastError() == 4392 /* ERROR_INVALID_REPARSE_DATA */,
                      "ReOpenFile symlink no flag gle=%lu", GetLastError());
                HANDLE rok = ReOpenFile(lh, GENERIC_READ, 7, FILE_FLAG_OPEN_REPARSE_POINT);
                CHECK(rok != INVALID_HANDLE_VALUE, "ReOpenFile symlink with flag gle=%lu", GetLastError());
                if (rok != INVALID_HANDLE_VALUE) CloseHandle(rok);
                CloseHandle(lh);
            }
            if (CreateHardLinkW(shlnk, slnk, NULL)) {
                DeleteFileW(shlnk);
                CHECK(GetFileAttributesW(slnk) & FILE_ATTRIBUTE_REPARSE_POINT,
                      "hardlink delete kept REPARSE_POINT attr=0x%lx", GetFileAttributesW(slnk));
            }
            /* Review #1: symlink opened without FILE_FLAG_OPEN_REPARSE_POINT renames/deletes symlink, not target */
            WCHAR slnk_ren[MAX_PATH], nt_slnk_ren[MAX_PATH + 8];
            _snwprintf(slnk_ren, MAX_PATH, L"%s\\sym_lnk_ren.tmp", dir);
            _snwprintf(nt_slnk_ren, MAX_PATH + 8, L"\\??\\%s", slnk_ren);
            HANDLE lvia = CreateFileW(slnk, GENERIC_READ | DELETE, 7, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(lvia != INVALID_HANDLE_VALUE, "open symlink without OPEN_REPARSE_POINT gle=%lu", GetLastError());
            if (lvia != INVALID_HANDLE_VALUE) {
                memset(rbuf, 0, sizeof(rbuf));
                fri->ReplaceIfExists = TRUE;
                fri->FileNameLength = (ULONG)(wcslen(nt_slnk_ren) * sizeof(WCHAR));
                memcpy(fri->FileName, nt_slnk_ren, fri->FileNameLength);
                st = pNtSIF(lvia, &iosb, fri, (ULONG)(offsetof(MY_FRI, FileName) + fri->FileNameLength), 10);
                CHECK(st == 0, "rename TT_FILE_VIA_LINK st=0x%lx", (unsigned long)st);
                CHECK(GetFileAttributesW(stgt) != INVALID_FILE_ATTRIBUTES &&
                      GetFileAttributesW(slnk) == INVALID_FILE_ATTRIBUTES &&
                      GetFileAttributesW(slnk_ren) != INVALID_FILE_ATTRIBUTES,
                      "rename TT_FILE_VIA_LINK moved symlink, kept target");
                BYTE disp_del = 1;
                st = pNtSIF(lvia, &iosb, &disp_del, sizeof(disp_del), 13 /* FileDispositionInformation */);
                CHECK(st == 0, "delete disposition TT_FILE_VIA_LINK st=0x%lx", (unsigned long)st);
                CloseHandle(lvia);
                CHECK(GetFileAttributesW(stgt) != INVALID_FILE_ATTRIBUTES &&
                      GetFileAttributesW(slnk_ren) == INVALID_FILE_ATTRIBUTES,
                      "delete TT_FILE_VIA_LINK removed symlink, kept target");
            }
            /* Re-create symlink for Review #3 and NtDeleteFile checks */
            CHECK(CreateSymbolicLinkW(slnk, stgt, 0), "re-create symlink");
            /* Review #3: NtDeleteFile through symlink to read-only target returns STATUS_CANNOT_DELETE */
            SetFileAttributesW(stgt, FILE_ATTRIBUTE_READONLY);
            _snwprintf(nt_cf, MAX_PATH + 8, L"\\??\\%s", slnk);
            init_ustr(&us1, nt_cf);
            init_oa(&oa1, NULL, &us1, 0x40);
            st = pNtDeleteFile(&oa1);
            CHECK(st == (NTSTATUS)0xC0000121 /* STATUS_CANNOT_DELETE */ &&
                  GetFileAttributesW(stgt) != INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(slnk) != INVALID_FILE_ATTRIBUTES,
                  "NtDeleteFile symlink->RO st=0x%lx", (unsigned long)st);
            SetFileAttributesW(stgt, FILE_ATTRIBUTE_NORMAL);
            /* NtDeleteFile follows symlink and deletes target */
            CHECK(pNtDeleteFile(&oa1) == 0, "NtDeleteFile symlink");
            CHECK(GetFileAttributesW(stgt) == INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(slnk) != INVALID_FILE_ATTRIBUTES,
                  "NtDeleteFile deleted target, kept symlink");
            DeleteFileW(slnk);
        }
        DeleteFileW(stgt);
    }

    RemoveDirectoryW(dir);

    if (g_fail) {
        fprintf(stderr, "WAVE_1316 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1316_FILE_PATH_VOLUME_CONFORMANCE OK (%d checks)\n", g_pass);
    return 0;
}
