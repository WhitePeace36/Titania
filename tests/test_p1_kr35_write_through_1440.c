/*
 * Regression test for KR3-5 (P1 data-loss):
 *   FILE_FLAG_WRITE_THROUGH (0x80000000) / FILE_WRITE_THROUGH (0x02) must pass
 *   O_DSYNC to Linux open() on regular files (CreateFileW/A/2, NtCreateFile,
 *   NtOpenFile, OpenFileById, NtCreateFile FILE_OPEN_BY_FILE_ID), must NOT set
 *   O_DSYNC on normal opens or directories, must still succeed on directories /
 *   NUL / symlinks / read-only opens per Win11, and NtSetInformationFile
 *   (FileModeInformation) must persist mode bits (preserving NO_BUFFERING) and
 *   keep writes working on both sync and overlapped handles.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef struct {
    DWORD dwSize;
    DWORD dwFileAttributes;
    DWORD dwFileFlags;
    DWORD dwSecurityQosFlags;
    LPSECURITY_ATTRIBUTES lpSecurityAttributes;
    HANDLE hTemplateFile;
} CREATEFILE2_EXT_PARAMS_;

typedef NTSTATUS_ (WINAPI *pNtCreateFile_t)(
    HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
    LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtOpenFile_t)(
    HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationFile_t)(
    HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, int);
typedef NTSTATUS_ (WINAPI *pNtSetInformationFile_t)(
    HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, int);
typedef NTSTATUS_ (WINAPI *pNtFlushBuffersFile_t)(HANDLE, IO_STATUS_BLOCK_ *);
typedef NTSTATUS_ (WINAPI *pNtFlushBuffersFileEx_t)(HANDLE, ULONG, void *, ULONG, IO_STATUS_BLOCK_ *);
typedef BOOLEAN (WINAPI *pRtlDosPathNameToNtPathName_U_t)(const WCHAR *, UNICODE_STRING_ *, WCHAR **, void *);
typedef void (WINAPI *pRtlFreeUnicodeString_t)(UNICODE_STRING_ *);
typedef HANDLE (WINAPI *pCreateFile2_t)(LPCWSTR, DWORD, DWORD, DWORD, CREATEFILE2_EXT_PARAMS_ *);
typedef HANDLE (WINAPI *pOpenFileById_t)(HANDLE, const FILE_ID_DESCRIPTOR *, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD);

static pNtCreateFile_t pNtCreateFile;
static pNtOpenFile_t pNtOpenFile;
static pNtQueryInformationFile_t pNtQueryInformationFile;
static pNtSetInformationFile_t pNtSetInformationFile;
static pNtFlushBuffersFile_t pNtFlushBuffersFile;
static pNtFlushBuffersFileEx_t pNtFlushBuffersFileEx;
static pRtlDosPathNameToNtPathName_U_t pRtlDosPathNameToNtPathName_U;
static pRtlFreeUnicodeString_t pRtlFreeUnicodeString;
static pCreateFile2_t pCreateFile2;
static pOpenFileById_t pOpenFileById;

#define LINUX_O_DSYNC 010000UL /* 0x1000 on Linux x86_64 and i386 */

static ULONG query_mode(HANDLE h, NTSTATUS_ *st_out)
{
    IO_STATUS_BLOCK_ io;
    ULONG mode = 0xDEADBEEFu;
    memset(&io, 0, sizeof io);
    NTSTATUS_ st = pNtQueryInformationFile(h, &io, &mode, sizeof mode, 16 /* FileModeInformation */);
    if (st_out) *st_out = st;
    return mode;
}

static NTSTATUS_ set_mode(HANDLE h, ULONG mode)
{
    IO_STATUS_BLOCK_ io;
    memset(&io, 0, sizeof io);
    return pNtSetInformationFile(h, &io, &mode, sizeof mode, 16 /* FileModeInformation */);
}

/* Locate the Linux FD backing `h` via Z:\proc\self\fdinfo\* by matching its inode. */
static int fdinfo_flags_for_handle(HANDLE h, unsigned long *flags_out)
{
    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(h, &fi)) return 0;
    unsigned long long want_ino = ((unsigned long long)fi.nFileIndexHigh << 32) | fi.nFileIndexLow;

    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(L"Z:\\proc\\self\\fdinfo\\*", &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;

    int found = 0;
    do {
        if (fd.cFileName[0] < L'0' || fd.cFileName[0] > L'9') continue;
        WCHAR p[64];
        swprintf(p, 64, L"Z:\\proc\\self\\fdinfo\\%ls", fd.cFileName);
        HANDLE ih = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        if (ih == INVALID_HANDLE_VALUE) continue;
        char buf[1024];
        DWORD n = 0;
        BOOL ok = ReadFile(ih, buf, sizeof(buf) - 1, &n, NULL);
        CloseHandle(ih);
        if (!ok || !n) continue;
        buf[n] = '\0';

        unsigned long fl = 0;
        unsigned long long ino = 0;
        int got_fl = 0, got_ino = 0;
        char *line = buf;
        while (*line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "flags:", 6) == 0) {
                fl = strtoul(line + 6, NULL, 8);
                got_fl = 1;
            } else if (strncmp(line, "ino:", 4) == 0) {
                ino = strtoull(line + 4, NULL, 10);
                got_ino = 1;
            }
            if (!nl) break;
            line = nl + 1;
        }
        if (got_fl && got_ino && ino == want_ino) {
            *flags_out = fl;
            found = 1;
            break;
        }
    } while (FindNextFileW(f, &fd));

    FindClose(f);
    return found;
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNtCreateFile = (pNtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtOpenFile = (pNtOpenFile_t)(void *)GetProcAddress(nt, "NtOpenFile");
    pNtQueryInformationFile = (pNtQueryInformationFile_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    pNtSetInformationFile = (pNtSetInformationFile_t)(void *)GetProcAddress(nt, "NtSetInformationFile");
    pNtFlushBuffersFile = (pNtFlushBuffersFile_t)(void *)GetProcAddress(nt, "NtFlushBuffersFile");
    pNtFlushBuffersFileEx = (pNtFlushBuffersFileEx_t)(void *)GetProcAddress(nt, "NtFlushBuffersFileEx");
    pRtlDosPathNameToNtPathName_U = (pRtlDosPathNameToNtPathName_U_t)(void *)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U");
    pRtlFreeUnicodeString = (pRtlFreeUnicodeString_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    pCreateFile2 = (pCreateFile2_t)(void *)GetProcAddress(k32, "CreateFile2");
    pOpenFileById = (pOpenFileById_t)(void *)GetProcAddress(k32, "OpenFileById");

    CHECK(pNtCreateFile && pNtOpenFile && pNtQueryInformationFile && pNtSetInformationFile &&
          pNtFlushBuffersFile && pNtFlushBuffersFileEx && pRtlDosPathNameToNtPathName_U &&
          pRtlFreeUnicodeString && pCreateFile2 && pOpenFileById, "imports");
    if (fails) return 1;

    DWORD pid = GetCurrentProcessId();
    WCHAR dirw[MAX_PATH], fw1[MAX_PATH], fw2[MAX_PATH], linkw[MAX_PATH];
    char fa1[MAX_PATH];
    swprintf(dirw, MAX_PATH, L"C:\\kr35_wt_%lu", (unsigned long)pid);
    swprintf(fw1, MAX_PATH, L"%ls\\reg1.dat", dirw);
    swprintf(fw2, MAX_PATH, L"%ls\\reg2.dat", dirw);
    swprintf(linkw, MAX_PATH, L"%ls\\link.dat", dirw);
    snprintf(fa1, MAX_PATH, "C:\\kr35_wt_%lu\\reg1.dat", (unsigned long)pid);
    CHECK(CreateDirectoryW(dirw, NULL), "CreateDirectoryW err=%lu", GetLastError());

    /* 1. CreateFileW WITH FILE_FLAG_WRITE_THROUGH (new file) -> O_DSYNC set */
    {
        HANDLE h = CreateFileW(fw1, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW WT new err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(h, &qst);
            CHECK(qst == 0 && m == 0x22u, "CreateFileW WT mode st=%#lx m=%#lx", (long)qst, m);
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl), "fdinfo CreateFileW WT new");
            CHECK((fl & LINUX_O_DSYNC) != 0, "CreateFileW WT new missing O_DSYNC (flags=0%lo)", fl);
            DWORD wr = 0;
            CHECK(WriteFile(h, "hello-wt", 8, &wr, NULL) && wr == 8, "WriteFile WT err=%lu", GetLastError());
            CHECK(FlushFileBuffers(h), "FlushFileBuffers WT err=%lu", GetLastError());
            CloseHandle(h);
        }
    }

    /* 2. CreateFileW WITHOUT FILE_FLAG_WRITE_THROUGH -> O_DSYNC MUST be clear */
    {
        HANDLE h = CreateFileW(fw1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW plain err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(h, &qst);
            CHECK(qst == 0 && m == 0x20u, "CreateFileW plain mode st=%#lx m=%#lx", (long)qst, m);
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl), "fdinfo CreateFileW plain");
            CHECK((fl & LINUX_O_DSYNC) == 0, "CreateFileW plain unexpectedly set O_DSYNC (flags=0%lo)", fl);
            CloseHandle(h);
        }
    }

    /* 3. CreateFileW WITH FILE_FLAG_WRITE_THROUGH on existing file (overlapped & read-only) */
    {
        HANDLE h = CreateFileW(fw1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW WT overlapped err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(h, &qst);
            CHECK(qst == 0 && m == 0x02u, "CreateFileW WT ovl mode st=%#lx m=%#lx", (long)qst, m);
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl), "fdinfo CreateFileW WT ovl");
            CHECK((fl & LINUX_O_DSYNC) != 0, "CreateFileW WT ovl missing O_DSYNC (flags=0%lo)", fl);
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD wr = 0;
            BOOL ok = WriteFile(h, "ovl-wt!!", 8, &wr, &ov);
            if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(h, &ov, &wr, TRUE);
            CHECK(ok && wr == 8, "WriteFile WT ovl err=%lu wr=%lu", GetLastError(), wr);
            CloseHandle(ov.hEvent);
            CloseHandle(h);
        }

        /* Read-only open with FILE_FLAG_WRITE_THROUGH succeeds per Win11 */
        h = CreateFileW(fw1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        FILE_FLAG_WRITE_THROUGH, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW WT ro err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(h, &qst);
            CHECK(qst == 0 && m == 0x22u, "CreateFileW WT ro mode st=%#lx m=%#lx", (long)qst, m);
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl), "fdinfo CreateFileW WT ro");
            CHECK((fl & LINUX_O_DSYNC) != 0, "CreateFileW WT ro missing O_DSYNC (flags=0%lo)", fl);
            SetLastError(0);
            CHECK(!FlushFileBuffers(h) && GetLastError() == ERROR_ACCESS_DENIED,
                  "FlushFileBuffers ro err=%lu", GetLastError());
            IO_STATUS_BLOCK_ fio;
            memset(&fio, 0, sizeof fio);
            CHECK(pNtFlushBuffersFile(h, &fio) == (NTSTATUS_)0xC0000022, "NtFlushBuffersFile ro");
            CloseHandle(h);
        }
    }

    /* 4. CreateFileA & CreateFile2 WITH FILE_FLAG_WRITE_THROUGH -> O_DSYNC set */
    {
        HANDLE h = CreateFileA(fa1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_WRITE_THROUGH, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA WT err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) != 0,
                  "CreateFileA WT O_DSYNC (flags=0%lo)", fl);
            CloseHandle(h);
        }

        CREATEFILE2_EXT_PARAMS_ ep;
        memset(&ep, 0, sizeof ep);
        ep.dwSize = sizeof ep;
        ep.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
        ep.dwFileFlags = FILE_FLAG_WRITE_THROUGH;
        h = pCreateFile2(fw1, GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, &ep);
        CHECK(h != INVALID_HANDLE_VALUE, "CreateFile2 WT err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) != 0,
                  "CreateFile2 WT O_DSYNC (flags=0%lo)", fl);
            CloseHandle(h);
        }
    }

    /* 5. NtCreateFile & NtOpenFile WITH and WITHOUT FILE_WRITE_THROUGH (0x02) */
    {
        UNICODE_STRING_ us;
        CHECK(pRtlDosPathNameToNtPathName_U(fw2, &us, NULL, NULL), "RtlDosPathNameToNtPathName_U");
        OBJECT_ATTRIBUTES_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &us;
        oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
        IO_STATUS_BLOCK_ io;
        HANDLE h = NULL;

        /* NtCreateFile WITH FILE_WRITE_THROUGH */
        NTSTATUS_ st = pNtCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io,
                                     NULL, FILE_ATTRIBUTE_NORMAL, 0, 5 /* FILE_OVERWRITE_IF */,
                                     0x22 /* FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH */, NULL, 0);
        CHECK(st == 0 && h != NULL, "NtCreateFile WT st=%#lx", (long)st);
        if (st == 0 && h) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(h, &qst);
            CHECK(qst == 0 && m == 0x22u, "NtCreateFile WT mode st=%#lx m=%#lx", (long)qst, m);
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) != 0,
                  "NtCreateFile WT O_DSYNC (flags=0%lo)", fl);
            IO_STATUS_BLOCK_ fio;
            memset(&fio, 0, sizeof fio);
            CHECK(pNtFlushBuffersFileEx(h, 4 /* FLUSH_FLAGS_FILE_DATA_SYNC_ONLY */, NULL, 0, &fio) == 0,
                  "NtFlushBuffersFileEx WT");
            CloseHandle(h);
        }

        /* NtOpenFile WITH FILE_WRITE_THROUGH */
        h = NULL;
        st = pNtOpenFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io,
                         0, 0x22 /* FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH */);
        CHECK(st == 0 && h != NULL, "NtOpenFile WT st=%#lx", (long)st);
        if (st == 0 && h) {
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) != 0,
                  "NtOpenFile WT O_DSYNC (flags=0%lo)", fl);
            CloseHandle(h);
        }

        /* NtOpenFile WITHOUT FILE_WRITE_THROUGH -> O_DSYNC clear */
        h = NULL;
        st = pNtOpenFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io,
                         0, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */);
        CHECK(st == 0 && h != NULL, "NtOpenFile plain st=%#lx", (long)st);
        if (st == 0 && h) {
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) == 0,
                  "NtOpenFile plain O_DSYNC (flags=0%lo)", fl);
            CloseHandle(h);
        }

        pRtlFreeUnicodeString(&us);
    }

    /* 6. OpenFileById & NtCreateFile(FILE_OPEN_BY_FILE_ID) with/without WRITE_THROUGH */
    {
        HANDLE vol = CreateFileW(dirw, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS, NULL);
        HANDLE probe = CreateFileW(fw2, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
        BY_HANDLE_FILE_INFORMATION fi;
        CHECK(vol != INVALID_HANDLE_VALUE && probe != INVALID_HANDLE_VALUE &&
              GetFileInformationByHandle(probe, &fi), "prepare file id");
        if (probe != INVALID_HANDLE_VALUE) CloseHandle(probe);
        if (vol != INVALID_HANDLE_VALUE) {
            FILE_ID_DESCRIPTOR desc;
            memset(&desc, 0, sizeof desc);
            desc.dwSize = sizeof desc;
            desc.Type = FileIdType;
            desc.FileId.LowPart = fi.nFileIndexLow;
            desc.FileId.HighPart = (LONG)fi.nFileIndexHigh;

            HANDLE h = pOpenFileById(vol, &desc, GENERIC_READ | GENERIC_WRITE, 0, NULL, FILE_FLAG_WRITE_THROUGH);
            CHECK(h != INVALID_HANDLE_VALUE, "OpenFileById WT err=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                unsigned long fl = 0;
                CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) != 0,
                      "OpenFileById WT O_DSYNC (flags=0%lo)", fl);
                CloseHandle(h);
            }

            h = pOpenFileById(vol, &desc, GENERIC_READ | GENERIC_WRITE, 0, NULL, 0);
            CHECK(h != INVALID_HANDLE_VALUE, "OpenFileById plain err=%lu", GetLastError());
            if (h != INVALID_HANDLE_VALUE) {
                unsigned long fl = 0;
                CHECK(fdinfo_flags_for_handle(h, &fl) && (fl & LINUX_O_DSYNC) == 0,
                      "OpenFileById plain O_DSYNC (flags=0%lo)", fl);
                CloseHandle(h);
            }

            UNICODE_STRING_ idus = { 8, 8, (WCHAR *)&desc.FileId };
            OBJECT_ATTRIBUTES_ idoa;
            memset(&idoa, 0, sizeof idoa);
            idoa.Length = sizeof idoa;
            idoa.RootDirectory = vol;
            idoa.ObjectName = &idus;
            IO_STATUS_BLOCK_ io;
            HANDLE nh = NULL;
            NTSTATUS_ st = pNtCreateFile(&nh, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &idoa, &io,
                                         NULL, 0, 0, 1 /* FILE_OPEN */,
                                         0x2022 /* FILE_OPEN_BY_FILE_ID | SYNC_NONALERT | FILE_WRITE_THROUGH */,
                                         NULL, 0);
            CHECK(st == 0 && nh != NULL, "NtCreateFile by-id WT st=%#lx", (long)st);
            if (st == 0 && nh) {
                unsigned long fl = 0;
                CHECK(fdinfo_flags_for_handle(nh, &fl) && (fl & LINUX_O_DSYNC) != 0,
                      "NtCreateFile by-id WT O_DSYNC (flags=0%lo)", fl);
                CloseHandle(nh);
            }
            CloseHandle(vol);
        }
    }

    /* 7. Non-regular files with FILE_FLAG_WRITE_THROUGH: directory, NUL, symlink */
    {
        /* Directory: succeeds, FileModeInformation has 0x22, Linux FD does NOT have O_DSYNC */
        HANDLE dh = CreateFileW(dirw, GENERIC_READ, 7, NULL, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_WRITE_THROUGH, NULL);
        CHECK(dh != INVALID_HANDLE_VALUE, "dir WT err=%lu", GetLastError());
        if (dh != INVALID_HANDLE_VALUE) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(dh, &qst);
            CHECK(qst == 0 && m == 0x22u, "dir WT mode st=%#lx m=%#lx", (long)qst, m);
            unsigned long fl = 0;
            CHECK(fdinfo_flags_for_handle(dh, &fl), "fdinfo dir WT");
            CHECK((fl & LINUX_O_DSYNC) == 0, "dir WT should not set O_DSYNC (flags=0%lo)", fl);
            CloseHandle(dh);
        }

        /* NUL device: succeeds and writes succeed */
        HANDLE nh = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING,
                                FILE_FLAG_WRITE_THROUGH, NULL);
        CHECK(nh != INVALID_HANDLE_VALUE, "NUL WT err=%lu", GetLastError());
        if (nh != INVALID_HANDLE_VALUE) {
            NTSTATUS_ qst = -1;
            ULONG m = query_mode(nh, &qst);
            CHECK(qst == 0 && m == 0x22u, "NUL WT mode st=%#lx m=%#lx", (long)qst, m);
            DWORD wr = 0;
            CHECK(WriteFile(nh, "nul-wt", 6, &wr, NULL) && wr == 6, "NUL WriteFile WT err=%lu", GetLastError());
            CloseHandle(nh);
        }

        /* Symlink to regular file: following symlink sets O_DSYNC; OPEN_REPARSE_POINT succeeds */
        if (CreateSymbolicLinkW(linkw, fw1, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
            HANDLE lh = CreateFileW(linkw, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                    FILE_FLAG_WRITE_THROUGH, NULL);
            CHECK(lh != INVALID_HANDLE_VALUE, "symlink target WT err=%lu", GetLastError());
            if (lh != INVALID_HANDLE_VALUE) {
                unsigned long fl = 0;
                CHECK(fdinfo_flags_for_handle(lh, &fl) && (fl & LINUX_O_DSYNC) != 0,
                      "symlink target WT O_DSYNC (flags=0%lo)", fl);
                CloseHandle(lh);
            }
            HANDLE rh = CreateFileW(linkw, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING,
                                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, NULL);
            CHECK(rh != INVALID_HANDLE_VALUE, "symlink reparse WT err=%lu", GetLastError());
            if (rh != INVALID_HANDLE_VALUE) {
                NTSTATUS_ qst = -1;
                ULONG m = query_mode(rh, &qst);
                CHECK(qst == 0 && m == 0x22u, "symlink reparse WT mode st=%#lx m=%#lx", (long)qst, m);
                CloseHandle(rh);
            }
            DeleteFileW(linkw);
        }
    }

    /* 8. NtSetInformationFile(FileModeInformation): toggle WRITE_THROUGH / SEQUENTIAL_ONLY / ALERT,
     *    preserve NO_BUFFERING, and keep writes working on sync & overlapped handles */
    {
        HANDLE h = CreateFileW(fw1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "set_mode sync open err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            CHECK(query_mode(h, NULL) == 0x20u, "initial sync mode %#lx", query_mode(h, NULL));
            CHECK(set_mode(h, 0x22u) == 0, "set WRITE_THROUGH|NONALERT");
            CHECK(query_mode(h, NULL) == 0x22u, "after set 0x22 got %#lx", query_mode(h, NULL));
            DWORD wr = 0;
            CHECK(WriteFile(h, "dyn-sync", 8, &wr, NULL) && wr == 8, "WriteFile dyn-wt err=%lu", GetLastError());

            CHECK(set_mode(h, 0x16u) == 0, "set WRITE_THROUGH|SEQUENTIAL|ALERT");
            CHECK(query_mode(h, NULL) == 0x16u, "after set 0x16 got %#lx", query_mode(h, NULL));

            CHECK(set_mode(h, 0x20u) == 0, "clear WRITE_THROUGH|SEQUENTIAL back to NONALERT");
            CHECK(query_mode(h, NULL) == 0x20u, "after clear 0x20 got %#lx", query_mode(h, NULL));
            CloseHandle(h);
        }

        /* Overlapped + NO_BUFFERING: toggling WRITE_THROUGH preserves NO_BUFFERING (0x08) */
        h = CreateFileW(fw1, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "set_mode ovl nobuf open err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            CHECK(query_mode(h, NULL) == 0x08u, "initial ovl nobuf mode %#lx", query_mode(h, NULL));
            CHECK(set_mode(h, 0x02u) == 0, "ovl set WRITE_THROUGH");
            CHECK(query_mode(h, NULL) == 0x0Au, "after ovl set 0x02 got %#lx", query_mode(h, NULL));
            BYTE *sec = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(sec != NULL, "VirtualAlloc");
            if (sec) {
                memset(sec, 0x5A, 4096);
                OVERLAPPED ov;
                memset(&ov, 0, sizeof ov);
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                DWORD wr = 0;
                BOOL ok = WriteFile(h, sec, 4096, &wr, &ov);
                if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(h, &ov, &wr, TRUE);
                CHECK(ok && wr == 4096, "ovl nobuf dyn-wt write ok=%d err=%lu wr=%lu", ok, GetLastError(), wr);
                CloseHandle(ov.hEvent);
                VirtualFree(sec, 0, MEM_RELEASE);
            }
            CHECK(set_mode(h, 0x00u) == 0, "ovl clear WRITE_THROUGH");
            CHECK(query_mode(h, NULL) == 0x08u, "after ovl clear 0x00 got %#lx", query_mode(h, NULL));
            CloseHandle(h);
        }
    }

    DeleteFileW(fw1);
    DeleteFileW(fw2);
    RemoveDirectoryW(dirw);

    if (fails) {
        printf("TEST_P1_KR35_WRITE_THROUGH_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P1_KR35_WRITE_THROUGH_1440 OK\n");
    return 0;
}
