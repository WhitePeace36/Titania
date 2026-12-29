/*
 * Bug Hunt 32 P1 Core Hot-Path Perf & Async I/O regression test (w1440-h32-core-perf-io):
 *   1. H32-PERF-02 (file.cpp, security_objects.cpp): SD/xattr DACL enforcement on normal/deferred
 *      fgetxattr(fd) file & dir opens, MAXIMUM_ALLOWED, OpenFileById, and >512 B ERANGE SDs.
 *   2. H32-PERF-13 (file.cpp): Lazy directory canonicalization (path_raw=1) via GetFinalPathNameByHandleW
 *      and NtQueryInformationFile(FileNameInformation).
 *   3. H32-PERF-03 & H32-PERF-14 (file_path.cpp, ntdll.cpp): GetFileAttributesExW/A,
 *      NtQueryAttributesFile, NtQueryFullAttributesFile, NtQueryInformationByName (cls 4/34/71)
 *      btime cache parity & invalidation + FindFirstFileW literal-name fast path.
 *   4. H32-PERF-12 (file.cpp): Hot ReadFile/WriteFile/NtReadFile/NtWriteFile/SetFilePointer(Ex)/
 *      GetFileSize(Ex) 0-byte, sync, EOF, access-denied, bad-ptr, and GLE preservation parity.
 *   5. H32-PERF-05 & H32-PERF-16 (iocp.cpp): NtRemoveIoCompletion, NtRemoveIoCompletionEx,
 *      GetQueuedCompletionStatusEx, and alertable INFINITE GetOverlappedResultEx.
 *   6. H32-CIO-03 (ws2_32_ws1.cpp, iocp.cpp): WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) cancellation of
 *      NSP_NOTIFY_EVENT on WSALookupServiceEnd and NSP_NOTIFY_PORT / NSP_NOTIFY_APC on thread exit.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt " (gle=%lu wsa=%d)\n", \
                __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError(), WSAGetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef struct { LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime; ULONG FileAttributes; ULONG Pad; } FILE_BASIC_INFO_;
typedef struct { LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime, AllocationSize, EndOfFile; ULONG FileAttributes; ULONG Pad; } FILE_NETWORK_OPEN_INFO_;
typedef struct { ULONG_PTR CompletionKey, CompletionValue; IO_STATUS_BLOCK_ IoStatusBlock; } FILE_IO_COMPLETION_INFO_;

typedef LONG (WINAPI *pfn_NtReadFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *pfn_NtWriteFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *pfn_NtQueryAttributesFile)(OBJECT_ATTRIBUTES_ *, FILE_BASIC_INFO_ *);
typedef LONG (WINAPI *pfn_NtQueryFullAttributesFile)(OBJECT_ATTRIBUTES_ *, FILE_NETWORK_OPEN_INFO_ *);
typedef LONG (WINAPI *pfn_NtQueryInformationByName)(OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_NtQueryInformationFile)(HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_NtSetIoCompletion)(HANDLE, ULONG_PTR, void *, LONG, ULONG_PTR);
typedef LONG (WINAPI *pfn_NtRemoveIoCompletion)(HANDLE, ULONG_PTR *, void **, IO_STATUS_BLOCK_ *, LARGE_INTEGER *);
typedef LONG (WINAPI *pfn_NtRemoveIoCompletionEx)(HANDLE, FILE_IO_COMPLETION_INFO_ *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);
typedef BOOL (WINAPI *pfn_GetOverlappedResultEx)(HANDLE, LPOVERLAPPED, LPDWORD, DWORD, BOOL);

static void make_nt_oa(OBJECT_ATTRIBUTES_ *oa, UNICODE_STRING_ *us, const WCHAR *ntpath)
{
    size_t len = wcslen(ntpath);
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    us->Buffer = (WCHAR *)ntpath;
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = us;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

/* ============================================================================
 * 1 & 2. H32-PERF-02 & H32-PERF-13: SD/xattr enforcement & lazy dir path_raw
 * ============================================================================ */
static void test_sd_xattr_and_dir_canon(const WCHAR *dir)
{
    WCHAR fpath[MAX_PATH], dpath[MAX_PATH], fbig[MAX_PATH];
    wsprintfW(fpath, L"%s\\sd_file.txt", dir);
    wsprintfW(dpath, L"%s\\sd_sub", dir);
    wsprintfW(fbig, L"%s\\sd_big.txt", dir);

    CHECK(CreateDirectoryW(dpath, NULL), "CreateDirectoryW sd_sub");

    /* H32-PERF-13: directory open with deferred path_raw=1 still returns canonical final path */
    HANDLE hd = CreateFileW(dpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open sd_sub dir");
    if (hd != INVALID_HANDLE_VALUE) {
        WCHAR final_p[MAX_PATH * 2] = { 0 };
        DWORD flen = GetFinalPathNameByHandleW(hd, final_p, MAX_PATH * 2, FILE_NAME_NORMALIZED);
        CHECK(flen > 0 && wcsstr(final_p, L"sd_sub") != NULL, "GetFinalPathNameByHandleW on deferred dir");

        HMODULE nt = GetModuleHandleA("ntdll.dll");
        pfn_NtQueryInformationFile pQif = (pfn_NtQueryInformationFile)GetProcAddress(nt, "NtQueryInformationFile");
        if (pQif) {
            BYTE fni_buf[1024] = { 0 };
            IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
            LONG st = pQif(hd, &iosb, fni_buf, sizeof(fni_buf), 9 /* FileNameInformation */);
            ULONG fn_len = *(ULONG *)fni_buf;
            CHECK(st == 0 && fn_len >= 6 * sizeof(WCHAR), "NtQueryInformationFile(FileNameInfo) st=%#lx len=%lu", (long)st, (unsigned long)fn_len);
        }
        CloseHandle(hd);
    }

    /* Create regular file */
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create sd_file.txt");
    DWORD nw = 0;
    CHECK(WriteFile(hf, "hello", 5, &nw, NULL) && nw == 5, "write sd_file.txt");
    BY_HANDLE_FILE_INFORMATION bhfi;
    memset(&bhfi, 0, sizeof(bhfi));
    CHECK(GetFileInformationByHandle(hf, &bhfi), "GetFileInformationByHandle");
    CloseHandle(hf);

    /* Apply explicit DACL denying write to Everyone, allowing read/read_control/write_dac */
    PSECURITY_DESCRIPTOR sd_ro = NULL, sd_full = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"D:P(D;;0x116;;;WD)(A;;0x1F00E9;;;WD)", SDDL_REVISION_1, &sd_ro, NULL),
          "build deny-write SD");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
              L"D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd_full, NULL),
          "build full-access SD");

    if (sd_ro && sd_full) {
        CHECK(SetFileSecurityW(fpath, DACL_SECURITY_INFORMATION, sd_ro), "SetFileSecurityW sd_file.txt");
        CHECK(SetFileSecurityW(dpath, DACL_SECURITY_INFORMATION, sd_ro), "SetFileSecurityW sd_sub");

        /* Deferred fgetxattr(fd) regular file open: write MUST fail with ERROR_ACCESS_DENIED */
        SetLastError(0);
        HANDLE h1 = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "CreateFileW(GENERIC_WRITE) on deny-write file must fail ACCESS_DENIED");
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);

        /* Read MUST succeed */
        HANDLE h2 = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h2 != INVALID_HANDLE_VALUE, "CreateFileW(GENERIC_READ) on deny-write file");
        if (h2 != INVALID_HANDLE_VALUE) {
            char buf[8] = { 0 }; DWORD nr = 0;
            CHECK(ReadFile(h2, buf, 5, &nr, NULL) && nr == 5 && memcmp(buf, "hello", 5) == 0, "ReadFile on deny-write file");
            CloseHandle(h2);
        }

        /* MAXIMUM_ALLOWED must succeed with read-only rights (WriteFile denied) */
        HANDLE h3 = CreateFileW(fpath, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h3 != INVALID_HANDLE_VALUE, "CreateFileW(MAXIMUM_ALLOWED) on deny-write file");
        if (h3 != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            DWORD w2 = 0;
            CHECK(!WriteFile(h3, "x", 1, &w2, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
                  "WriteFile on MAXIMUM_ALLOWED deny-write handle must fail ACCESS_DENIED");
            CloseHandle(h3);
        }

        /* Deferred fgetxattr(fd) directory open: write denied, read allowed */
        SetLastError(0);
        HANDLE hd1 = CreateFileW(dpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hd1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
              "CreateFileW(GENERIC_WRITE) on deny-write dir must fail ACCESS_DENIED");
        if (hd1 != INVALID_HANDLE_VALUE) CloseHandle(hd1);

        HANDLE hd2 = CreateFileW(dpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hd2 != INVALID_HANDLE_VALUE, "CreateFileW(GENERIC_READ) on deny-write dir");
        if (hd2 != INVALID_HANDLE_VALUE) {
            /* OpenFileById on deny-write file: write denied, read allowed */
            FILE_ID_DESCRIPTOR fid;
            memset(&fid, 0, sizeof(fid));
            fid.dwSize = sizeof(fid);
            fid.Type = FileIdType;
            fid.FileId.LowPart = bhfi.nFileIndexLow;
            fid.FileId.HighPart = (LONG)bhfi.nFileIndexHigh;
            SetLastError(0);
            HANDLE hid_w = OpenFileById(hd2, &fid, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, 0);
            CHECK(hid_w == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "OpenFileById(GENERIC_WRITE) on deny-write file must fail ACCESS_DENIED");
            if (hid_w != INVALID_HANDLE_VALUE) CloseHandle(hid_w);

            HANDLE hid_r = OpenFileById(hd2, &fid, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, 0);
            CHECK(hid_r != INVALID_HANDLE_VALUE, "OpenFileById(GENERIC_READ) on deny-write file");
            if (hid_r != INVALID_HANDLE_VALUE) CloseHandle(hid_r);
            CloseHandle(hd2);
        }

        /* >512-byte SD (exercises ERANGE fallback in tt_file_dev_xattr_access_check) */
        HANDLE hbig = CreateFileW(fbig, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hbig != INVALID_HANDLE_VALUE, "create sd_big.txt");
        if (hbig != INVALID_HANDLE_VALUE) CloseHandle(hbig);

        WCHAR big_sddl[4096];
        wcscpy(big_sddl, L"D:P(D;;0x116;;;WD)");
        for (int i = 0; i < 30; i++) {
            WCHAR ace[64];
            wsprintfW(ace, L"(A;;FR;;;S-1-5-21-1000-2000-3000-%d)", 5000 + i);
            wcscat(big_sddl, ace);
        }
        wcscat(big_sddl, L"(A;;0x1F00E9;;;WD)");
        PSECURITY_DESCRIPTOR sd_big = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(big_sddl, SDDL_REVISION_1, &sd_big, NULL), "build >512B SD");
        if (sd_big) {
            CHECK(SetFileSecurityW(fbig, DACL_SECURITY_INFORMATION, sd_big), "SetFileSecurityW >512B SD");
            SetLastError(0);
            HANDLE hbw = CreateFileW(fbig, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hbw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "CreateFileW(GENERIC_WRITE) on >512B deny-write SD must fail ACCESS_DENIED");
            if (hbw != INVALID_HANDLE_VALUE) CloseHandle(hbw);
            HANDLE hbr = CreateFileW(fbig, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hbr != INVALID_HANDLE_VALUE, "CreateFileW(GENERIC_READ) on >512B deny-write SD");
            if (hbr != INVALID_HANDLE_VALUE) CloseHandle(hbr);
            SetFileSecurityW(fbig, DACL_SECURITY_INFORMATION, sd_full);
            LocalFree(sd_big);
        }

        SetFileSecurityW(fpath, DACL_SECURITY_INFORMATION, sd_full);
        SetFileSecurityW(dpath, DACL_SECURITY_INFORMATION, sd_full);
    }
    if (sd_ro) LocalFree(sd_ro);
    if (sd_full) LocalFree(sd_full);
    DeleteFileW(fbig);
    DeleteFileW(fpath);
    RemoveDirectoryW(dpath);
}

/* ============================================================================
 * 3. H32-PERF-03 & H32-PERF-14: btime cache parity & FindFirstFileW literal
 * ============================================================================ */
static void test_attr_btime_and_find_literal(const WCHAR *dir)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtQueryAttributesFile pQaf = (pfn_NtQueryAttributesFile)GetProcAddress(nt, "NtQueryAttributesFile");
    pfn_NtQueryFullAttributesFile pQfaf = (pfn_NtQueryFullAttributesFile)GetProcAddress(nt, "NtQueryFullAttributesFile");
    pfn_NtQueryInformationByName pQibn = (pfn_NtQueryInformationByName)GetProcAddress(nt, "NtQueryInformationByName");

    WCHAR fpath[MAX_PATH], ntpath[MAX_PATH + 16], subdir[MAX_PATH];
    wsprintfW(fpath, L"%s\\MixedCase.Dat", dir);
    wsprintfW(ntpath, L"\\??\\%s", fpath);
    wsprintfW(subdir, L"%s\\SubDir", dir);
    CHECK(CreateDirectoryW(subdir, NULL), "CreateDirectoryW SubDir");

    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create MixedCase.Dat");
    DWORD nw = 0;
    CHECK(WriteFile(h, "0123456789", 10, &nw, NULL) && nw == 10, "write 10 bytes");
    FILETIME ft_c0, ft_a0, ft_w0;
    CHECK(GetFileTime(h, &ft_c0, &ft_a0, &ft_w0), "GetFileTime initial");
    CloseHandle(h);

    /* Cold + warm GetFileAttributesExW */
    WIN32_FILE_ATTRIBUTE_DATA d1, d2;
    memset(&d1, 0, sizeof(d1));
    memset(&d2, 0, sizeof(d2));
    CHECK(GetFileAttributesExW(fpath, GetFileExInfoStandard, &d1), "GetFileAttributesExW cold");
    CHECK(GetFileAttributesExW(fpath, GetFileExInfoStandard, &d2), "GetFileAttributesExW warm");
    CHECK(d1.nFileSizeLow == 10 && d2.nFileSizeLow == 10, "size=10 cold & warm");
    CHECK(memcmp(&d1.ftCreationTime, &ft_c0, sizeof(FILETIME)) == 0 &&
          memcmp(&d2.ftCreationTime, &ft_c0, sizeof(FILETIME)) == 0,
          "ftCreationTime matches GetFileTime cold & warm");

    /* NtQueryAttributesFile / NtQueryFullAttributesFile / NtQueryInformationByName (cold + warm) */
    OBJECT_ATTRIBUTES_ oa; UNICODE_STRING_ us;
    make_nt_oa(&oa, &us, ntpath);
    if (pQaf) {
        FILE_BASIC_INFO_ bi;
        memset(&bi, 0, sizeof(bi));
        CHECK(pQaf(&oa, &bi) == 0, "NtQueryAttributesFile");
        CHECK((DWORD)bi.CreationTime.LowPart == ft_c0.dwLowDateTime &&
              (DWORD)bi.CreationTime.HighPart == ft_c0.dwHighDateTime,
              "NtQueryAttributesFile CreationTime matches");
    }
    if (pQfaf) {
        FILE_NETWORK_OPEN_INFO_ ni;
        memset(&ni, 0, sizeof(ni));
        CHECK(pQfaf(&oa, &ni) == 0, "NtQueryFullAttributesFile");
        CHECK(ni.EndOfFile.QuadPart == 10 &&
              (DWORD)ni.CreationTime.LowPart == ft_c0.dwLowDateTime &&
              (DWORD)ni.CreationTime.HighPart == ft_c0.dwHighDateTime,
              "NtQueryFullAttributesFile EndOfFile & CreationTime match");
    }
    if (pQibn) {
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        ULONG cs = 0xdeadbeef;
        CHECK(pQibn(&oa, &iosb, &cs, sizeof(cs), 71 /* FileCaseSensitiveInformation */) == 0 && cs == 0,
              "NtQueryInformationByName(FileCaseSensitiveInformation)");
        FILE_NETWORK_OPEN_INFO_ ni;
        memset(&ni, 0, sizeof(ni));
        CHECK(pQibn(&oa, &iosb, &ni, sizeof(ni), 34 /* FileNetworkOpenInformation */) == 0 &&
              ni.EndOfFile.QuadPart == 10,
              "NtQueryInformationByName(FileNetworkOpenInformation)");
    }

    /* Modify size + custom creation time -> verify cache invalidation & DOSATTRIB overlay */
    h = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "reopen MixedCase.Dat");
    if (h != INVALID_HANDLE_VALUE) {
        SetFilePointer(h, 0, NULL, FILE_END);
        CHECK(WriteFile(h, "ABCDE", 5, &nw, NULL) && nw == 5, "append 5 bytes");
        FILETIME custom_c;
        custom_c.dwHighDateTime = 0x01D50000u;
        custom_c.dwLowDateTime = 0x12345600u;
        CHECK(SetFileTime(h, &custom_c, NULL, NULL), "SetFileTime custom creation");
        CloseHandle(h);

        WIN32_FILE_ATTRIBUTE_DATA d3;
        memset(&d3, 0, sizeof(d3));
        CHECK(GetFileAttributesExW(fpath, GetFileExInfoStandard, &d3), "GetFileAttributesExW after modify");
        CHECK(d3.nFileSizeLow == 15, "updated size=15 (got %lu)", (unsigned long)d3.nFileSizeLow);
        CHECK(d3.ftCreationTime.dwHighDateTime == custom_c.dwHighDateTime &&
              d3.ftCreationTime.dwLowDateTime == custom_c.dwLowDateTime,
              "custom ftCreationTime preserved after btime cache hit");
    }

    /* H32-PERF-14: FindFirstFileW literal-name fast path */
    WIN32_FIND_DATAW fd;
    WCHAR pat[MAX_PATH];
    /* Exact case */
    HANDLE hf1 = FindFirstFileW(fpath, &fd);
    CHECK(hf1 != INVALID_HANDLE_VALUE && wcscmp(fd.cFileName, L"MixedCase.Dat") == 0,
          "FindFirstFileW exact literal");
    if (hf1 != INVALID_HANDLE_VALUE) {
        CHECK(!FindNextFileW(hf1, &fd) && GetLastError() == ERROR_NO_MORE_FILES, "only 1 entry");
        FindClose(hf1);
    }
    /* Case-insensitive literal */
    wsprintfW(pat, L"%s\\mixedcase.dat", dir);
    HANDLE hf2 = FindFirstFileW(pat, &fd);
    CHECK(hf2 != INVALID_HANDLE_VALUE && wcscmp(fd.cFileName, L"MixedCase.Dat") == 0,
          "FindFirstFileW ci literal returns disk casing");
    if (hf2 != INVALID_HANDLE_VALUE) FindClose(hf2);
    /* Missing literal */
    wsprintfW(pat, L"%s\\does_not_exist_1440.dat", dir);
    SetLastError(0);
    HANDLE hf3 = FindFirstFileW(pat, &fd);
    CHECK(hf3 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "FindFirstFileW missing literal -> ERROR_FILE_NOT_FOUND");
    if (hf3 != INVALID_HANDLE_VALUE) FindClose(hf3);
    /* Subdirectory literal */
    wsprintfW(pat, L"%s\\subdir", dir);
    HANDLE hf4 = FindFirstFileW(pat, &fd);
    CHECK(hf4 != INVALID_HANDLE_VALUE && wcscmp(fd.cFileName, L"SubDir") == 0 &&
          (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
          "FindFirstFileW ci dir literal");
    if (hf4 != INVALID_HANDLE_VALUE) FindClose(hf4);
    /* Trailing dot fallback */
    wsprintfW(pat, L"%s\\MixedCase.Dat.", dir);
    HANDLE hf5 = FindFirstFileW(pat, &fd);
    CHECK(hf5 != INVALID_HANDLE_VALUE && wcscmp(fd.cFileName, L"MixedCase.Dat") == 0,
          "FindFirstFileW trailing dot literal fallback");
    if (hf5 != INVALID_HANDLE_VALUE) FindClose(hf5);

    DeleteFileW(fpath);
    RemoveDirectoryW(subdir);
}

/* ============================================================================
 * 4. H32-PERF-12: Hot file.cpp exports (0-XMM fast paths & edge cases)
 * ============================================================================ */
static void test_hot_file_io(const WCHAR *dir)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtReadFile pNtRead = (pfn_NtReadFile)GetProcAddress(nt, "NtReadFile");
    pfn_NtWriteFile pNtWrite = (pfn_NtWriteFile)GetProcAddress(nt, "NtWriteFile");

    WCHAR fpath[MAX_PATH];
    wsprintfW(fpath, L"%s\\hot_io.bin", dir);
    HANDLE h = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create hot_io.bin");
    if (h == INVALID_HANDLE_VALUE) return;

    DWORD n = 999;
    /* 0-byte fast paths */
    CHECK(WriteFile(h, NULL, 0, &n, NULL) && n == 0, "WriteFile 0 bytes");
    n = 999;
    CHECK(ReadFile(h, NULL, 0, &n, NULL) && n == 0, "ReadFile 0 bytes");

    /* Sync write + size + seek + read */
    const char payload[] = "TitaniaH32CorePerfIO!";
    DWORD plen = (DWORD)strlen(payload);
    CHECK(WriteFile(h, payload, plen, &n, NULL) && n == plen, "WriteFile sync");

    LARGE_INTEGER sz_ex = { 0 };
    CHECK(GetFileSizeEx(h, &sz_ex) && sz_ex.QuadPart == plen, "GetFileSizeEx");
    DWORD hi = 0xdeadbeef;
    DWORD lo = GetFileSize(h, &hi);
    CHECK(lo == plen && hi == 0, "GetFileSize lo/hi");

    LONG hi_pos = 0;
    DWORD pos = SetFilePointer(h, 0, &hi_pos, FILE_BEGIN);
    CHECK(pos == 0 && hi_pos == 0, "SetFilePointer to 0");
    LARGE_INTEGER dist = { 0 }, np = { 0 };
    dist.QuadPart = 7;
    CHECK(SetFilePointerEx(h, dist, &np, FILE_BEGIN) && np.QuadPart == 7, "SetFilePointerEx to 7");
    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "SetFilePointer(hi=NULL) to 0");

    char rbuf[64] = { 0 };
    CHECK(ReadFile(h, rbuf, plen, &n, NULL) && n == plen && memcmp(rbuf, payload, plen) == 0, "ReadFile sync");
    /* EOF on ReadFile */
    CHECK(ReadFile(h, rbuf, 16, &n, NULL) && n == 0, "ReadFile EOF");

    /* Bad pointer checks on ReadFile/WriteFile/SetFilePointer/GetFileSize */
    SetLastError(0);
    CHECK(!ReadFile(h, (void *)(uintptr_t)0x1000, 16, &n, NULL) && GetLastError() == ERROR_NOACCESS,
          "ReadFile bad buf -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!WriteFile(h, (void *)(uintptr_t)0x1000, 16, &n, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "WriteFile bad buf -> ERROR_INVALID_USER_BUFFER");
    SetLastError(0);
    CHECK(SetFilePointer(h, 0, (LONG *)(uintptr_t)0x1000, FILE_CURRENT) == INVALID_SET_FILE_POINTER &&
          GetLastError() == ERROR_NOACCESS, "SetFilePointer bad hi -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(GetFileSize(h, (DWORD *)(uintptr_t)0x1000) == INVALID_FILE_SIZE &&
          GetLastError() == ERROR_NOACCESS, "GetFileSize bad hi -> ERROR_NOACCESS");

    /* NtWriteFile / NtReadFile fast paths + GLE preservation + EOF */
    if (pNtRead && pNtWrite) {
        IO_STATUS_BLOCK_ iosb;
        SetLastError(0x13579u);
        memset(&iosb, 0, sizeof(iosb));
        LONG st = pNtWrite(h, NULL, NULL, NULL, &iosb, NULL, 0, NULL, NULL);
        CHECK(st == 0 && iosb.Status == 0 && iosb.Information == 0 && GetLastError() == 0x13579u,
              "NtWriteFile 0 bytes preserves GLE");

        SetFilePointer(h, 0, NULL, FILE_END);
        SetLastError(0x24680u);
        st = pNtWrite(h, NULL, NULL, NULL, &iosb, "XYZ", 3, NULL, NULL);
        CHECK(st == 0 && iosb.Status == 0 && iosb.Information == 3 && GetLastError() == 0x24680u,
              "NtWriteFile 3 bytes preserves GLE");

        /* EOF */
        SetLastError(0x35791u);
        st = pNtRead(h, NULL, NULL, NULL, &iosb, rbuf, 8, NULL, NULL);
        CHECK(st == (LONG)0xC0000011 && iosb.Status == (LONG)0xC0000011 && iosb.Information == 0 &&
              GetLastError() == 0x35791u, "NtReadFile EOF -> STATUS_END_OF_FILE & preserves GLE");

        /* Rewind and read back */
        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        memset(rbuf, 0, sizeof(rbuf));
        st = pNtRead(h, NULL, NULL, NULL, &iosb, rbuf, plen + 3, NULL, NULL);
        CHECK(st == 0 && iosb.Information == plen + 3 && memcmp(rbuf + plen, "XYZ", 3) == 0,
              "NtReadFile full readback");

        /* 0-byte read */
        st = pNtRead(h, NULL, NULL, NULL, &iosb, NULL, 0, NULL, NULL);
        CHECK(st == 0 && iosb.Status == 0 && iosb.Information == 0, "NtReadFile 0 bytes");

        /* Bad user buffer -> STATUS_INVALID_USER_BUFFER on write, STATUS_ACCESS_VIOLATION on read */
        st = pNtWrite(h, NULL, NULL, NULL, &iosb, (void *)(uintptr_t)0x1000, 16, NULL, NULL);
        CHECK(st == (LONG)0xC00000E8, "NtWriteFile bad buf -> STATUS_INVALID_USER_BUFFER (got %#lx)", (long)st);
        st = pNtRead(h, NULL, NULL, NULL, &iosb, (void *)(uintptr_t)0x1000, 16, NULL, NULL);
        CHECK(st == (LONG)0xC0000005, "NtReadFile bad buf -> STATUS_ACCESS_VIOLATION (got %#lx)", (long)st);
    }

    /* Cross-handle byte-range lock conflict must still fire on fast path */
    HANDLE h2 = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "open second handle for lock check");
    if (h2 != INVALID_HANDLE_VALUE) {
        CHECK(LockFile(h, 0, 0, 8, 0), "LockFile on h");
        SetLastError(0);
        CHECK(!ReadFile(h2, rbuf, 4, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0,
              "ReadFile on second handle hits ERROR_LOCK_VIOLATION");
        SetLastError(0);
        CHECK(!WriteFile(h2, "abcd", 4, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION && n == 0,
              "WriteFile on second handle hits ERROR_LOCK_VIOLATION");
        if (pNtRead) {
            IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
            LONG st = pNtRead(h2, NULL, NULL, NULL, &iosb, rbuf, 4, NULL, NULL);
            CHECK(st == (LONG)0xC0000054 /* STATUS_FILE_LOCK_CONFLICT */, "NtReadFile lock conflict st=%#lx", (long)st);
        }
        CHECK(UnlockFile(h, 0, 0, 8, 0), "UnlockFile on h");
        CloseHandle(h2);
    }

    CloseHandle(h);
    DeleteFileW(fpath);
}

/* ============================================================================
 * 5. H32-PERF-05 & H32-PERF-16: IOCP dequeue & INFINITE alertable ov wait
 * ============================================================================ */
static volatile int g_iocp_apc_ran = 0;
static void CALLBACK iocp_test_apc(ULONG_PTR arg) { g_iocp_apc_ran = (int)arg; }

typedef struct { HANDLE hWrite; } pipe_writer_ctx;
static DWORD WINAPI delayed_pipe_writer(void *arg)
{
    pipe_writer_ctx *c = (pipe_writer_ctx *)arg;
    Sleep(40);
    DWORD w = 0;
    WriteFile(c->hWrite, "PING", 4, &w, NULL);
    return 0;
}

static void test_iocp_and_ov_wait(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pfn_NtSetIoCompletion pSet = (pfn_NtSetIoCompletion)GetProcAddress(nt, "NtSetIoCompletion");
    pfn_NtRemoveIoCompletion pRem = (pfn_NtRemoveIoCompletion)GetProcAddress(nt, "NtRemoveIoCompletion");
    pfn_NtRemoveIoCompletionEx pRemEx = (pfn_NtRemoveIoCompletionEx)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    pfn_GetOverlappedResultEx pGorEx = (pfn_GetOverlappedResultEx)GetProcAddress(k32, "GetOverlappedResultEx");

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (!iocp) return;

    if (pSet && pRem && pRemEx) {
        CHECK(pSet(iocp, 0x11223344u, (void *)(uintptr_t)0x5566, 0x00000000, 123) == 0, "NtSetIoCompletion 1");
        ULONG_PTR key = 0; void *ctx = NULL; IO_STATUS_BLOCK_ iosb = { { -1 }, 0 };
        LARGE_INTEGER to; to.QuadPart = -1000000LL; /* 100 ms */
        CHECK(pRem(iocp, &key, &ctx, &iosb, &to) == 0 &&
              key == 0x11223344u && ctx == (void *)(uintptr_t)0x5566 &&
              iosb.Status == 0 && iosb.Information == 123,
              "NtRemoveIoCompletion values");

        /* Timeout */
        to.QuadPart = -50000LL; /* 5 ms */
        CHECK(pRem(iocp, &key, &ctx, &iosb, &to) == 0x102 /* STATUS_TIMEOUT */, "NtRemoveIoCompletion timeout");

        /* Batch NtRemoveIoCompletionEx */
        for (int i = 0; i < 6; i++)
            CHECK(pSet(iocp, (ULONG_PTR)(100 + i), (void *)(uintptr_t)(200 + i), 0, (ULONG_PTR)(300 + i)) == 0,
                  "NtSetIoCompletion batch %d", i);
        FILE_IO_COMPLETION_INFO_ arr[8];
        memset(arr, 0, sizeof(arr));
        ULONG got = 0;
        CHECK(pRemEx(iocp, arr, 8, &got, &to, FALSE) == 0 && got == 6, "NtRemoveIoCompletionEx batch got=%lu", (unsigned long)got);
        for (int i = 0; i < 6; i++) {
            CHECK(arr[i].CompletionKey == (ULONG_PTR)(100 + i) &&
                  arr[i].CompletionValue == (ULONG_PTR)(200 + i) &&
                  arr[i].IoStatusBlock.Status == 0 &&
                  arr[i].IoStatusBlock.Information == (ULONG_PTR)(300 + i),
                  "NtRemoveIoCompletionEx[%d] match", i);
        }

        /* Alertable APC wakeup */
        g_iocp_apc_ran = 0;
        QueueUserAPC(iocp_test_apc, GetCurrentThread(), 42);
        got = 99;
        LONG ast = pRemEx(iocp, arr, 4, &got, &to, TRUE);
        CHECK(ast == 0xC0 /* STATUS_USER_APC */ && got == 0 && g_iocp_apc_ran == 42,
              "NtRemoveIoCompletionEx alertable APC st=%#lx got=%lu apc=%d", (long)ast, (unsigned long)got, g_iocp_apc_ran);
    }

    /* GetQueuedCompletionStatusEx batch */
    for (int i = 0; i < 4; i++)
        CHECK(PostQueuedCompletionStatus(iocp, (DWORD)(10 + i), (ULONG_PTR)(20 + i), (LPOVERLAPPED)(uintptr_t)(0x1000 + i * 16)),
              "PQCS %d", i);
    OVERLAPPED_ENTRY oe[8];
    ULONG nrem = 0;
    CHECK(GetQueuedCompletionStatusEx(iocp, oe, 8, &nrem, 100, FALSE) && nrem == 4, "GQCSEx got=%lu", (unsigned long)nrem);
    for (int i = 0; i < 4; i++) {
        CHECK(oe[i].dwNumberOfBytesTransferred == (DWORD)(10 + i) &&
              oe[i].lpCompletionKey == (ULONG_PTR)(20 + i) &&
              oe[i].lpOverlapped == (LPOVERLAPPED)(uintptr_t)(0x1000 + i * 16),
              "GQCSEx[%d] match", i);
    }
    CloseHandle(iocp);

    /* H32-PERF-16: alertable INFINITE GetOverlappedResultEx without hEvent (hits ov_wait_alerted) */
    if (pGorEx) {
        WCHAR pname[128];
        wsprintfW(pname, L"\\\\.\\pipe\\tt_h32_ovwait_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
        if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov)); /* hEvent == NULL -> exercises ov_wait_alerted */
            char buf[8] = { 0 };
            DWORD got = 0;
            BOOL ok = ReadFile(srv, buf, 4, &got, &ov);
            CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "overlapped pipe ReadFile pending");
            pipe_writer_ctx pctx = { cli };
            HANDLE wt = CreateThread(NULL, 0, delayed_pipe_writer, &pctx, 0, NULL);
            CHECK(wt != NULL, "spawn delayed_pipe_writer");
            CHECK(pGorEx(srv, &ov, &got, INFINITE, TRUE) && got == 4 && memcmp(buf, "PING", 4) == 0,
                  "GetOverlappedResultEx(INFINITE, alertable=TRUE) completed");
            if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
        }
        if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
        if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    }
}

/* ============================================================================
 * 6. H32-CIO-03: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) cancellation & thread exit
 * ============================================================================ */
static volatile int g_nsp_apc_called = 0;
static void CALLBACK nsp_apc_cb(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)err; (void)bytes; (void)ov; (void)flags;
    g_nsp_apc_called++;
}

typedef struct {
    HANDLE hLookup;
    HANDLE hPort;
    int type; /* 3=PORT, 4=APC */
    WSAOVERLAPPED *ov;
    int ioctl_ret;
    int ioctl_err;
} nsp_thread_ctx;

static DWORD WINAPI nsp_issue_and_exit(void *arg)
{
    nsp_thread_ctx *c = (nsp_thread_ctx *)arg;
    WSACOMPLETION comp;
    memset(&comp, 0, sizeof(comp));
    comp.Type = (WSACOMPLETIONTYPE)c->type;
    if (c->type == NSP_NOTIFY_PORT) {
        comp.Parameters.Port.lpOverlapped = c->ov;
        comp.Parameters.Port.hPort = c->hPort;
        comp.Parameters.Port.Key = 0xCAFE;
    } else {
        comp.Parameters.Apc.lpOverlapped = c->ov;
        comp.Parameters.Apc.lpfnCompletionProc = nsp_apc_cb;
    }
    DWORD ret_bytes = 0;
    c->ioctl_ret = WSANSPIoctl(c->hLookup, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &ret_bytes, &comp);
    c->ioctl_err = WSAGetLastError();
    return 0; /* Exit thread WITHOUT calling WSALookupServiceEnd */
}

static HANDLE open_nla_lookup(void)
{
    WSAQUERYSETW qs;
    memset(&qs, 0, sizeof(qs));
    qs.dwSize = sizeof(qs);
    qs.dwNameSpace = NS_NLA;
    HANDLE h = NULL;
    int r = WSALookupServiceBeginW(&qs, LUP_RETURN_ALL, &h);
    CHECK(r == 0 && h != NULL, "WSALookupServiceBeginW(NS_NLA) r=%d", r);
    return r == 0 ? h : NULL;
}

static void test_big_and_long_sd_metadata(const WCHAR *dir)
{
    /* Review #1: metadata-only open (DELETE vs FILE_READ_ATTRIBUTES) + ReOpenFile on a read-only
     * file with both >512 B (ERANGE) and >4 KiB (LONG_SD_REF) deny-DELETE DACLs. */
    WCHAR fbig[MAX_PATH], flong[MAX_PATH];
    wsprintfW(fbig, L"%s\\meta_big.txt", dir);
    wsprintfW(flong, L"%s\\meta_long.txt", dir);

    PSECURITY_DESCRIPTOR sd_full = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;WD)", SDDL_REVISION_1, &sd_full, NULL), "build meta full SD");

    /* Part A: >512 B SD (ERANGE path) on FILE_ATTRIBUTE_READONLY file */
    {
        HANDLE hc = CreateFileW(fbig, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "create meta_big.txt");
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);

        WCHAR big_sddl[4096];
        wcscpy(big_sddl, L"D:P(D;;0x00010000;;;WD)"); /* deny DELETE */
        for (int i = 0; i < 30; i++) {
            WCHAR ace[64];
            wsprintfW(ace, L"(A;;FR;;;S-1-5-21-1000-2000-3000-%d)", 6000 + i);
            wcscat(big_sddl, ace);
        }
        wcscat(big_sddl, L"(A;;0x000E0080;;;WD)"); /* allow FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER */
        PSECURITY_DESCRIPTOR sd_big = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(big_sddl, SDDL_REVISION_1, &sd_big, NULL), "build >512B meta SD");
        if (sd_big && sd_full) {
            CHECK(SetFileAttributesW(fbig, FILE_ATTRIBUTE_READONLY), "set FILE_ATTRIBUTE_READONLY on meta_big.txt");
            CHECK(SetFileSecurityW(fbig, DACL_SECURITY_INFORMATION, sd_big), "SetFileSecurityW >512B on readonly file");

            SetLastError(0);
            HANDLE hd = CreateFileW(fbig, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "metadata open(DELETE) on readonly >512B deny-DACL file must fail ACCESS_DENIED");
            if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

            HANDLE ha = CreateFileW(fbig, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(ha != INVALID_HANDLE_VALUE, "metadata open(FILE_READ_ATTRIBUTES) on readonly >512B file succeeds");
            if (ha != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                HANDLE hro = ReOpenFile(ha, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
                CHECK(hro == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                      "ReOpenFile(DELETE) on >512B deny-DACL file must fail ACCESS_DENIED");
                if (hro != INVALID_HANDLE_VALUE) CloseHandle(hro);
                CloseHandle(ha);
            }
            SetFileSecurityW(fbig, DACL_SECURITY_INFORMATION, sd_full);
            SetFileAttributesW(fbig, FILE_ATTRIBUTE_NORMAL);
        }
        if (sd_big) LocalFree(sd_big);
        DeleteFileW(fbig);
    }

    /* Part B: >5 KiB SD (exercises LONG_SD_REF sidecar or large ERANGE xattr) */
    {
        HANDLE hc = CreateFileW(flong, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "create meta_long.txt");
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);

        WCHAR *long_sddl = (WCHAR *)malloc(32768 * sizeof(WCHAR));
        CHECK(long_sddl != NULL, "alloc long_sddl");
        if (long_sddl) {
            wcscpy(long_sddl, L"D:P(D;;0x00010000;;;WD)");
            for (int i = 0; i < 220; i++) {
                WCHAR ace[64];
                wsprintfW(ace, L"(A;;FR;;;S-1-5-21-1000-2000-3000-%d)", 7000 + i);
                wcscat(long_sddl, ace);
            }
            wcscat(long_sddl, L"(A;;0x000E0080;;;WD)");
            PSECURITY_DESCRIPTOR sd_long = NULL;
            CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(long_sddl, SDDL_REVISION_1, &sd_long, NULL), "build >5KB SD");
            if (sd_long && sd_full) {
                CHECK(SetFileSecurityW(flong, DACL_SECURITY_INFORMATION, sd_long), "SetFileSecurityW >5KB SD");
                SetLastError(0);
                HANDLE hd = CreateFileW(flong, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                      "metadata open(DELETE) on >5KB deny-DACL file must fail ACCESS_DENIED");
                if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

                HANDLE ha = CreateFileW(flong, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(ha != INVALID_HANDLE_VALUE, "metadata open(FILE_READ_ATTRIBUTES) on >5KB file succeeds");
                if (ha != INVALID_HANDLE_VALUE) CloseHandle(ha);
                SetFileSecurityW(flong, DACL_SECURITY_INFORMATION, sd_full);
            }
            if (sd_long) LocalFree(sd_long);
            free(long_sddl);
        }
        DeleteFileW(flong);
    }

    if (sd_full) LocalFree(sd_full);
}

static DWORD WINAPI nsp_event_issue_and_exit(void *arg)
{
    nsp_thread_ctx *c = (nsp_thread_ctx *)arg;
    WSACOMPLETION comp;
    memset(&comp, 0, sizeof(comp));
    comp.Type = NSP_NOTIFY_EVENT;
    comp.Parameters.Event.lpOverlapped = c->ov;
    DWORD ret_bytes = 0;
    c->ioctl_ret = WSANSPIoctl(c->hLookup, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &ret_bytes, &comp);
    c->ioctl_err = WSAGetLastError();
    return 0; /* Exit thread WITHOUT calling WSALookupServiceEnd */
}

static void test_wsanspioctl_cancel(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* 6a. NSP_NOTIFY_EVENT cancelled & drained on WSALookupServiceEnd */
    HANDLE h1 = open_nla_lookup();
    if (h1) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        WSACOMPLETION comp;
        memset(&comp, 0, sizeof(comp));
        comp.Type = NSP_NOTIFY_EVENT;
        comp.Parameters.Event.lpOverlapped = &ov;
        DWORD rb = 0;
        int r = WSANSPIoctl(h1, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &rb, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
              "WSANSPIoctl(NSP_NOTIFY_EVENT) pending r=%d", r);
        CHECK(ov.Internal == 0x103 /* STATUS_PENDING */, "NSP_NOTIFY_EVENT Internal pending (%#lx)", (unsigned long)ov.Internal);
        CHECK(WSALookupServiceEnd(h1) == 0, "WSALookupServiceEnd cancels NSP_NOTIFY_EVENT");
        CHECK(ov.Internal == (ULONG_PTR)0xC0000120u /* STATUS_CANCELLED */,
              "NSP_NOTIFY_EVENT ov.Internal == STATUS_CANCELLED (got %#lx)", (unsigned long)ov.Internal);
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0,
              "NSP_NOTIFY_EVENT hEvent signaled on WSALookupServiceEnd");
        CloseHandle(ev);
    }

    /* 6b. NSP_NOTIFY_PORT cancelled & drained on issuing thread exit (tt_nsp_thread_gone) */
    HANDLE h2 = open_nla_lookup();
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (h2 && port) {
        WSAOVERLAPPED *ov = (WSAOVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ov != NULL, "VirtualAlloc ov for PORT");
        if (ov) {
            nsp_thread_ctx ctx = { h2, port, NSP_NOTIFY_PORT, ov, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, nsp_issue_and_exit, &ctx, 0, NULL);
            CHECK(th != NULL, "spawn NSP_NOTIFY_PORT thread");
            if (th) {
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "PORT thread exited");
                CloseHandle(th);
            }
            CHECK(ctx.ioctl_ret == SOCKET_ERROR && ctx.ioctl_err == WSA_IO_PENDING,
                  "NSP_NOTIFY_PORT pending ret=%d err=%d", ctx.ioctl_ret, ctx.ioctl_err);
            CHECK(ov->Internal == (ULONG_PTR)0xC0000120u /* STATUS_CANCELLED */,
                  "NSP_NOTIFY_PORT ov.Internal == STATUS_CANCELLED after thread exit (got %#lx)", (unsigned long)ov->Internal);
            /* Free guest memory immediately before WSALookupServiceEnd to prove zero UAF */
            VirtualFree(ov, 0, MEM_RELEASE);
            DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED out_ov = NULL;
            CHECK(!GetQueuedCompletionStatus(port, &bytes, &key, &out_ov, 10) && GetLastError() == WAIT_TIMEOUT,
                  "cancelled NSP_NOTIFY_PORT must not post spurious IOCP packet");
        }
    }
    if (h2) CHECK(WSALookupServiceEnd(h2) == 0, "WSALookupServiceEnd after PORT thread exit");
    if (port) CloseHandle(port);

    /* 6c. NSP_NOTIFY_APC cancelled & drained on issuing thread exit (tt_nsp_thread_gone) */
    HANDLE h3 = open_nla_lookup();
    if (h3) {
        WSAOVERLAPPED *ov = (WSAOVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ov != NULL, "VirtualAlloc ov for APC");
        if (ov) {
            g_nsp_apc_called = 0;
            nsp_thread_ctx ctx = { h3, NULL, NSP_NOTIFY_APC, ov, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, nsp_issue_and_exit, &ctx, 0, NULL);
            CHECK(th != NULL, "spawn NSP_NOTIFY_APC thread");
            if (th) {
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "APC thread exited");
                CloseHandle(th);
            }
            CHECK(ctx.ioctl_ret == SOCKET_ERROR && ctx.ioctl_err == WSA_IO_PENDING,
                  "NSP_NOTIFY_APC pending ret=%d err=%d", ctx.ioctl_ret, ctx.ioctl_err);
            CHECK(ov->Internal == (ULONG_PTR)0xC0000120u /* STATUS_CANCELLED */,
                  "NSP_NOTIFY_APC ov.Internal == STATUS_CANCELLED after thread exit (got %#lx)", (unsigned long)ov->Internal);
            CHECK(g_nsp_apc_called == 0, "cancelled NSP_NOTIFY_APC must not invoke completion proc");
            VirtualFree(ov, 0, MEM_RELEASE);
        }
        CHECK(WSALookupServiceEnd(h3) == 0, "WSALookupServiceEnd after APC thread exit");
    }

    /* 6d (Review #3): reused OVERLAPPED after NSP_NOTIFY_EVENT completion must NOT be spuriously
     * cancelled when the old lookup handle closes via WSALookupServiceEnd. */
    HANDLE h_old = open_nla_lookup();
    if (h_old) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        nsp_thread_ctx ctx = { h_old, NULL, NSP_NOTIFY_EVENT, &ov, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, nsp_event_issue_and_exit, &ctx, 0, NULL);
        CHECK(th != NULL, "spawn NSP_NOTIFY_EVENT reuse thread");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "EVENT reuse thread exited");
            CloseHandle(th);
        }
        CHECK(ctx.ioctl_ret == SOCKET_ERROR && ctx.ioctl_err == WSA_IO_PENDING,
              "NSP_NOTIFY_EVENT pending on h_old");
        CHECK(ov.Internal == (ULONG_PTR)0xC0000120u /* STATUS_CANCELLED */,
              "NSP_NOTIFY_EVENT cancelled on issuer thread exit (got %#lx)", (unsigned long)ov.Internal);

        /* Reuse the EXACT same OVERLAPPED for an unrelated NotifyRouteChange request */
        ResetEvent(ev);
        ov.Internal = 0;
        ov.InternalHigh = 0;
        HANDLE nh = NULL;
        DWORD nr = NotifyRouteChange(&nh, &ov);
        CHECK(nr == ERROR_IO_PENDING && ov.Internal == 0x103 /* STATUS_PENDING */,
              "NotifyRouteChange pending on reused OVERLAPPED (nr=%lu int=%#lx)", (unsigned long)nr, (unsigned long)ov.Internal);

        /* Closing h_old MUST NOT cancel the unrelated NotifyRouteChange sharing &ov */
        CHECK(WSALookupServiceEnd(h_old) == 0, "WSALookupServiceEnd(h_old) after reuse");
        CHECK(ov.Internal == 0x103 /* STATUS_PENDING */,
              "reused OVERLAPPED must stay STATUS_PENDING after WSALookupServiceEnd(h_old) (got %#lx)", (unsigned long)ov.Internal);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "reused OVERLAPPED hEvent must not be signaled by h_old close");

        /* Clean up active NotifyRouteChange */
        CHECK(CancelIPChangeNotify(&ov), "CancelIPChangeNotify cleans up reused OVERLAPPED");
        CHECK(ov.Internal == (ULONG_PTR)0xC0000120u, "CancelIPChangeNotify set STATUS_CANCELLED");
        CloseHandle(ev);
    }

    WSACleanup();
}

int main(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_h32_core_perf_io_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW root");

    test_sd_xattr_and_dir_canon(dir);
    test_big_and_long_sd_metadata(dir);
    test_attr_btime_and_find_literal(dir);
    test_hot_file_io(dir);
    test_iocp_and_ov_wait();
    test_wsanspioctl_cancel();

    RemoveDirectoryW(dir);
    if (g_fail == 0) {
        printf("TEST_H32_CORE_PERF_IO_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H32_CORE_PERF_IO_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
