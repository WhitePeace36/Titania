/* Wave 1248: Core Win32/NT file path parsing & resolution Win11 26100 parity regression test.
 * Pins every P0 & P1 fix in path-core-win11:
 *  1. resolve_ci() growing buffer on Unicode case-fold UTF-8 byte expansion (k 1B <-> U+212A 3B),
 *     tt_name_eq() symmetry in both directions, and >255B component never split.
 *  2. \\?\ (verbatim) vs //?/ and \\.\ (non-verbatim, normalized) detection on raw input before '\'->'/'.
 *  3. NtOpenFile/NtCreateFile/NtQueryAttributesFile/NtQueryFullAttributesFile verbatim \??\ and
 *     RootDirectory semantics (\??\\C:\..., \\??\C:\..., C:\\ vs C:\\\, /, ., .., trailing dots/spaces,
 *     RootDirectory + \foo -> STATUS_INVALID_PARAMETER, \Device\Mup\ & \Device\LanmanRedirector\).
 *  4. CreateFileW local-device routing (\\.\C:\..., //./C:/..., \\.\Volume{G}\..., \\.\GLOBALROOT\...,
 *     \\.\UNC\...) and \\?\NUL vs literal \\?\C:\...\NUL.
 *  5. Rooted \foo & \ on current drive (no host-Linux /tmp leakage), UNC -> ERROR_BAD_NETPATH,
 *     whitespace-only "   " rejected (never "."), and C:\dir\... / C:\dir\..  / C:\dir\    -> C:\dir\.
 *  6. P1 parity: RtlNtPathNameToDosPathName, MoveFile/SetFileAttributes/RemoveDirectory/CopyFile/ReplaceFile
 *     ADS & invalid-char routing, SetCurrentDirectoryW(L"\\?\C:\dir"), FindFirstFileW(L"//./pipe/<star>"),
 *     SearchPathW with >8192-char PATH, and deterministic 8.3 GetShortPathName <-> GetLongPathName + ~1 open.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef struct { LARGE_INTEGER Creation, Access, Write, Change; ULONG Attributes; ULONG pad; } FILE_BASIC_INFO_;
typedef struct { LARGE_INTEGER Creation, Access, Write, Change, AllocSize, EndOfFile; ULONG Attributes; ULONG pad; } FILE_NET_OPEN_INFO_;
typedef struct {
    PVOID Buffer; PVOID StaticBuffer; SIZE_T Size; SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize; PVOID ReservedForIMalloc;
} RTL_BUFFER_;
typedef struct {
    UNICODE_STRING_ String; RTL_BUFFER_ ByteBuffer; UCHAR MinimumStaticBufferForTerminalNul[2];
} RTL_UNICODE_STRING_BUFFER_;

typedef NTSTATUS (WINAPI *pNtOpenFile_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryAttributesFile_t)(OBJECT_ATTRIBUTES_ *, FILE_BASIC_INFO_ *);
typedef NTSTATUS (WINAPI *pNtQueryFullAttributesFile_t)(OBJECT_ATTRIBUTES_ *, FILE_NET_OPEN_INFO_ *);
typedef NTSTATUS (WINAPI *pNtClose_t)(HANDLE);
typedef NTSTATUS (WINAPI *pRtlNtPathNameToDosPathName_t)(ULONG, RTL_UNICODE_STRING_BUFFER_ *, ULONG *, PWSTR *);

static pNtOpenFile_t pNtOpenFile;
static pNtQueryAttributesFile_t pNtQueryAttributesFile;
static pNtQueryFullAttributesFile_t pNtQueryFullAttributesFile;
static pNtClose_t pNtClose;
static pRtlNtPathNameToDosPathName_t pRtlNtPathNameToDosPathName;

static void init_oa(OBJECT_ATTRIBUTES_ *oa, UNICODE_STRING_ *us, HANDLE root, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Buffer = (PWSTR)s;
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = us;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

static BOOL write_text_file(const WCHAR *path, const char *text)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, text, (DWORD)strlen(text), &wr, NULL) && wr == strlen(text);
    CloseHandle(h);
    return ok;
}

static BOOL read_text_file(const WCHAR *path, char *buf, DWORD cap)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, cap - 1, &rd, NULL);
    CloseHandle(h);
    if (ok) buf[rd] = '\0';
    return ok;
}

static WCHAR g_base[MAX_PATH];

/* 1. resolve_ci Unicode byte-length expansion (k 1B <-> U+212A 3B), tt_name_eq symmetry, >255B component */
static void test_resolve_ci_and_name_eq(void)
{
    WCHAR dir[MAX_PATH], p_long[512];
    swprintf(dir, MAX_PATH, L"%ls\\ci_test", g_base);
    CHECK(CreateDirectoryW(dir, NULL), "mkdir ci_test");

    /* Create directory & file with U+2C7E (3 UTF-8 bytes each, uppercase of U+023F 2B), then open via
     * lowercase U+023F (2 UTF-8 bytes each): 16+16 chars expands by +32B in resolve_ci() (would overflow
     * old malloc(plen + 2)!) and exercises tt_name_eq() symmetry in both directions. */
    WCHAR sub_upper[MAX_PATH], f_upper[MAX_PATH], f_lower[MAX_PATH];
    swprintf(sub_upper, MAX_PATH, L"%ls\\\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E", dir);
    CHECK(CreateDirectoryW(sub_upper, NULL), "mkdir 3B-UTF8 subdir");

    swprintf(f_upper, MAX_PATH, L"%ls\\\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E\x2C7E.txt", sub_upper);
    CHECK(write_text_file(f_upper, "expand-ok"), "create 3B-UTF8 file");

    swprintf(f_lower, MAX_PATH, L"%ls\\\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\\\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F\x023F.txt", dir);
    char buf[32] = "";
    CHECK(read_text_file(f_lower, buf, sizeof(buf)) && strcmp(buf, "expand-ok") == 0,
          "open 3B-UTF8 U+2C7E path via 2B-UTF8 U+023F path (buf='%s')", buf);

    /* Reverse direction: create 2B-UTF8 U+023F file and open via 3B-UTF8 U+2C7E (tt_name_eq symmetry). */
    WCHAR f_rev_low[MAX_PATH], f_rev_up[MAX_PATH];
    swprintf(f_rev_low, MAX_PATH, L"%ls\\\x023F\x023F\x023F\x023F.txt", dir);
    CHECK(write_text_file(f_rev_low, "shrink-ok"), "create 2B-UTF8 file");
    swprintf(f_rev_up, MAX_PATH, L"%ls\\\x2C7E\x2C7E\x2C7E\x2C7E.txt", dir);
    buf[0] = 0;
    CHECK(read_text_file(f_rev_up, buf, sizeof(buf)) && strcmp(buf, "shrink-ok") == 0,
          "open 2B-UTF8 file via 3B-UTF8 path (buf='%s')", buf);

    /* >255B component must NEVER be clamped at 255B and split into two lookups. */
    WCHAR short255[512];
    swprintf(short255, 512, L"\\\\?\\%ls\\", dir);
    size_t off = wcslen(short255);
    for (int i = 0; i < 250; i++) short255[off + i] = L'a';
    short255[off + 250] = 0;
    CHECK(CreateDirectoryW(short255, NULL), "mkdir 250-char dir");

    /* 260-char single component (no slash): must fail, never split into 255 + 5. */
    swprintf(p_long, 512, L"%ls\\", dir);
    off = wcslen(p_long);
    for (int i = 0; i < 260; i++) p_long[off + i] = L'b';
    p_long[off + 260] = 0;
    DWORD attr = GetFileAttributesW(p_long);
    CHECK(attr == INVALID_FILE_ATTRIBUTES, ">255B component must fail GetFileAttributesW");

    RemoveDirectoryW(short255);
    DeleteFileW(f_upper);
    DeleteFileW(f_rev_low);
    RemoveDirectoryW(sub_upper);
    RemoveDirectoryW(dir);
}

/* 2. \\?\ (verbatim) vs //?/ and \\.\ (normalized) */
static void test_verbatim_vs_nonverbatim(void)
{
    WCHAR dir[MAX_PATH], sub[MAX_PATH], f[MAX_PATH], p[MAX_PATH + 64];
    swprintf(dir, MAX_PATH, L"%ls\\verb", g_base);
    swprintf(sub, MAX_PATH, L"%ls\\sub", dir);
    swprintf(f, MAX_PATH, L"%ls\\item.txt", dir);
    CHECK(CreateDirectoryW(dir, NULL) && CreateDirectoryW(sub, NULL) && write_text_file(f, "vdata"), "setup verb");

    /* Exact \\?\ is verbatim: rejects /, ., .., empty \\, and does NOT strip trailing dots/spaces. */
    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls/item.txt", dir);
    SetLastError(0);
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME, "\\\\?\\ with '/' rejected");

    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls\\.\\item.txt", dir);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME, "\\\\?\\ with '.' rejected");

    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls\\sub\\..\\item.txt", dir);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME, "\\\\?\\ with '..' rejected");

    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls\\\\item.txt", dir);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME, "\\\\?\\ with '\\\\' rejected");

    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls\\item.txt. ", dir);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "\\\\?\\ preserves trailing '. '");

    /* //?/ is NOT verbatim: normalizes '/' -> '\', collapses '..', strips trailing dots/spaces. */
    WCHAR dir_fwd[MAX_PATH];
    wcscpy(dir_fwd, dir);
    for (WCHAR *c = dir_fwd; *c; c++) if (*c == L'\\') *c = L'/';
    swprintf(p, MAX_PATH + 64, L"//?/%ls/sub/../item.txt. ", dir_fwd);
    char buf[32] = "";
    CHECK(read_text_file(p, buf, sizeof(buf)) && strcmp(buf, "vdata") == 0,
          "//?/ normalizes '/', '..', trailing '. ' (buf='%s')", buf);

    /* \\.\ and //./ are NOT verbatim either: route cleanly and normalize. */
    swprintf(p, MAX_PATH + 64, L"\\\\.\\%ls\\sub\\..\\item.txt.. ", dir);
    buf[0] = 0;
    CHECK(read_text_file(p, buf, sizeof(buf)) && strcmp(buf, "vdata") == 0,
          "\\\\.\\ normalizes '..', trailing '.. ' (buf='%s')", buf);

    swprintf(p, MAX_PATH + 64, L"//./%ls/sub/../item.txt   ", dir_fwd);
    buf[0] = 0;
    CHECK(read_text_file(p, buf, sizeof(buf)) && strcmp(buf, "vdata") == 0,
          "//./ normalizes '/', '..', trailing spaces (buf='%s')", buf);

    DeleteFileW(f);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(dir);
}

/* 3. NtOpenFile / NtQueryAttributesFile / NtQueryFullAttributesFile verbatim \??\ & RootDirectory semantics */
static void test_nt_verbatim(void)
{
    WCHAR dir[MAX_PATH], f[MAX_PATH], nt[MAX_PATH + 64];
    swprintf(dir, MAX_PATH, L"%ls\\ntv", g_base);
    swprintf(f, MAX_PATH, L"%ls\\a.txt", dir);
    CHECK(CreateDirectoryW(dir, NULL) && write_text_file(f, "ntv"), "setup ntv");

    OBJECT_ATTRIBUTES_ oa; UNICODE_STRING_ us; IO_STATUS_BLOCK_ io; HANDLE h = NULL;
    FILE_BASIC_INFO_ bi; FILE_NET_OPEN_INFO_ ni;
    NTSTATUS st;

    /* \??\\C:\... (one extra backslash after \??\) succeeds */
    swprintf(nt, MAX_PATH + 64, L"\\??\\\\%ls", f);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60 /* SYNC | NON_DIR */);
    CHECK(st == 0 && h != NULL, "\\??\\\\C:\\... got 0x%08lx", (unsigned long)st);
    if (h) { pNtClose(h); h = NULL; }

    /* \\??\C:\... -> STATUS_OBJECT_NAME_INVALID */
    swprintf(nt, MAX_PATH + 64, L"\\\\??\\%ls", f);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC0000033, "\\\\??\\C:\\... got 0x%08lx", (unsigned long)st);

    /* \??\\\C:\... -> STATUS_OBJECT_NAME_INVALID */
    swprintf(nt, MAX_PATH + 64, L"\\??\\\\\\%ls", f);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC0000033, "\\??\\\\\\C:\\... got 0x%08lx", (unsigned long)st);

    /* \??\C:\...\ntv\\a.txt -> STATUS_OBJECT_NAME_INVALID */
    swprintf(nt, MAX_PATH + 64, L"\\??\\%ls\\\\a.txt", dir);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC0000033, "\\??\\...\\\\a.txt got 0x%08lx", (unsigned long)st);

    /* \??\C:\...\ntv/a.txt -> STATUS_OBJECT_NAME_INVALID */
    swprintf(nt, MAX_PATH + 64, L"\\??\\%ls/a.txt", dir);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC0000033, "\\??\\.../a.txt got 0x%08lx", (unsigned long)st);

    /* \??\C:\...\ntv\.\a.txt & ..\ntv\a.txt -> STATUS_OBJECT_NAME_INVALID */
    swprintf(nt, MAX_PATH + 64, L"\\??\\%ls\\.\\a.txt", dir);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC0000033, "\\??\\...\\.\\a.txt got 0x%08lx", (unsigned long)st);

    /* \??\C:\...\ntv\a.txt   & a.txt.. -> STATUS_OBJECT_NAME_NOT_FOUND (no stripping!) */
    swprintf(nt, MAX_PATH + 64, L"\\??\\%ls\\a.txt   ", dir);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC0000034, "\\??\\...a.txt   got 0x%08lx", (unsigned long)st);
    st = pNtQueryAttributesFile(&oa, &bi);
    CHECK(st == (NTSTATUS)0xC0000034, "NtQueryAttributesFile trailing spaces got 0x%08lx", (unsigned long)st);
    st = pNtQueryFullAttributesFile(&oa, &ni);
    CHECK(st == (NTSTATUS)0xC0000034, "NtQueryFullAttributesFile trailing spaces got 0x%08lx", (unsigned long)st);

    swprintf(nt, MAX_PATH + 64, L"\\??\\%ls/a.txt", dir);
    init_oa(&oa, &us, NULL, nt);
    st = pNtQueryAttributesFile(&oa, &bi);
    CHECK(st == (NTSTATUS)0xC0000033, "NtQueryAttributesFile '/' got 0x%08lx", (unsigned long)st);

    /* RootDirectory + \a.txt -> STATUS_INVALID_PARAMETER; RootDirectory + /a.txt, ., .. -> STATUS_OBJECT_NAME_INVALID */
    HANDLE hdir = NULL;
    swprintf(nt, MAX_PATH + 64, L"\\??\\%ls\\", dir);
    init_oa(&oa, &us, NULL, nt);
    st = pNtOpenFile(&hdir, SYNCHRONIZE | FILE_LIST_DIRECTORY, &oa, &io, FILE_SHARE_READ, 0x21 /* SYNC | DIR */);
    CHECK(st == 0 && hdir != NULL, "open RootDirectory got 0x%08lx", (unsigned long)st);
    if (hdir) {
        init_oa(&oa, &us, hdir, L"\\a.txt");
        st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
        CHECK(st == (NTSTATUS)0xC000000D, "RootDir + \\a.txt got 0x%08lx", (unsigned long)st);

        init_oa(&oa, &us, hdir, L"/a.txt");
        st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
        CHECK(st == (NTSTATUS)0xC0000033, "RootDir + /a.txt got 0x%08lx", (unsigned long)st);

        init_oa(&oa, &us, hdir, L".");
        st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
        CHECK(st == (NTSTATUS)0xC0000033, "RootDir + '.' got 0x%08lx", (unsigned long)st);

        init_oa(&oa, &us, hdir, L"a.txt");
        st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
        CHECK(st == 0 && h != NULL, "RootDir + a.txt got 0x%08lx", (unsigned long)st);
        if (h) { pNtClose(h); h = NULL; }
        pNtClose(hdir);
    }

    /* \Device\Mup\ & \Device\LanmanRedirector\ -> STATUS_BAD_NETWORK_PATH (never drive_c) */
    init_oa(&oa, &us, NULL, L"\\Device\\Mup\\no-such-host-1248\\share\\x");
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC00000BE, "\\Device\\Mup\\ got 0x%08lx", (unsigned long)st);

    init_oa(&oa, &us, NULL, L"\\Device\\LanmanRedirector\\no-such-host-1248\\share\\x");
    st = pNtOpenFile(&h, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
    CHECK(st == (NTSTATUS)0xC00000BE, "\\Device\\LanmanRedirector\\ got 0x%08lx", (unsigned long)st);

    DeleteFileW(f);
    RemoveDirectoryW(dir);
}

/* 4. CreateFileW local-device routing (\\.\Volume{G}\..., \\.\GLOBALROOT\..., \\.\UNC\...) + \\?\NUL vs \\?\C:\...\NUL */
static void test_local_device_and_nul(void)
{
    WCHAR dir[MAX_PATH], f[MAX_PATH], vol[128], p[MAX_PATH + 128];
    swprintf(dir, MAX_PATH, L"%ls\\dev", g_base);
    swprintf(f, MAX_PATH, L"%ls\\x.txt", dir);
    CHECK(CreateDirectoryW(dir, NULL) && write_text_file(f, "devok"), "setup dev");

    /* \\.\GLOBALROOT\??\C:\... */
    swprintf(p, MAX_PATH + 128, L"\\\\.\\GLOBALROOT\\??\\%ls", f);
    char buf[32] = "";
    CHECK(read_text_file(p, buf, sizeof(buf)) && strcmp(buf, "devok") == 0,
          "\\\\.\\GLOBALROOT\\??\\C:\\... open (buf='%s')", buf);

    /* \\.\Volume{G}\... */
    WCHAR root[4] = { g_base[0], L':', L'\\', 0 };
    if (GetVolumeNameForVolumeMountPointW(root, vol, 128) && wcsncmp(vol, L"\\\\?\\", 4) == 0) {
        swprintf(p, MAX_PATH + 128, L"\\\\.\\%ls%ls", vol + 4, f + 3);
        buf[0] = 0;
        CHECK(read_text_file(p, buf, sizeof(buf)) && strcmp(buf, "devok") == 0,
              "\\\\.\\Volume{G}\\... open (buf='%s')", buf);
    }

    /* \\.\UNC\noserver\share\file -> ERROR_BAD_NETPATH */
    SetLastError(0);
    HANDLE h = CreateFileW(L"\\\\.\\UNC\\no-such-host-1248\\share\\file", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_BAD_NETPATH,
          "\\\\.\\UNC\\... -> ERROR_BAD_NETPATH (gle=%lu)", GetLastError());

    /* \\?\NUL opens the NUL device, whereas \\?\C:\...\NUL creates a literal file named NUL! */
    h = CreateFileW(L"\\\\?\\NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(\\\\?\\NUL)");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(h, "discard", 7, &wr, NULL) && wr == 7, "WriteFile(\\\\?\\NUL)");
        CloseHandle(h);
    }
    CHECK(GetFileAttributesW(L"\\\\?\\NUL") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetFileAttributesW(\\\\?\\NUL) -> ERROR_INVALID_PARAMETER");

    swprintf(p, MAX_PATH + 128, L"\\\\?\\%ls\\NUL", dir);
    CHECK(write_text_file(p, "literal-nul"), "CreateFileW(\\\\?\\C:\\...\\NUL) creates literal file");
    buf[0] = 0;
    CHECK(read_text_file(p, buf, sizeof(buf)) && strcmp(buf, "literal-nul") == 0,
          "Read literal \\\\?\\C:\\...\\NUL (buf='%s')", buf);
    CHECK(DeleteFileW(p), "DeleteFileW literal NUL");

    DeleteFileW(f);
    RemoveDirectoryW(dir);
}

/* 5. Rooted \foo & \ on current drive, UNC rejection, whitespace-only "   ", C:\dir\... / ..  / spaces */
static void test_rooted_unc_whitespace_dots(void)
{
    /* Whitespace-only "   " MUST be rejected with ERROR_INVALID_NAME, NEVER open "." */
    SetLastError(0);
    CHECK(GetFileAttributesW(L"   ") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_INVALID_NAME,
          "GetFileAttributesW(\"   \") -> ERROR_INVALID_NAME");
    SetLastError(0);
    HANDLE h = CreateFileW(L"   ", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "CreateFileW(\"   \") -> ERROR_INVALID_NAME");

    /* C:\dir\..., C:\dir\.. , C:\dir\    all normalize to C:\dir\ (existing directory) */
    WCHAR dir[MAX_PATH], p[MAX_PATH + 32];
    swprintf(dir, MAX_PATH, L"%ls\\dots", g_base);
    CHECK(CreateDirectoryW(dir, NULL), "mkdir dots");

    swprintf(p, MAX_PATH + 32, L"%ls\\...", dir);
    DWORD a = GetFileAttributesW(p);
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY), "C:\\dir\\... -> dir (attr=0x%lx)", (unsigned long)a);

    swprintf(p, MAX_PATH + 32, L"%ls\\.. ", dir);
    a = GetFileAttributesW(p);
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY), "C:\\dir\\..  -> dir (attr=0x%lx)", (unsigned long)a);

    swprintf(p, MAX_PATH + 32, L"%ls\\   ", dir);
    a = GetFileAttributesW(p);
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY), "C:\\dir\\    -> dir (attr=0x%lx)", (unsigned long)a);

    /* UNC rejection: never maps into drive_c//server/share or ./UNC/server/share */
    SetLastError(0);
    CHECK(GetFileAttributesW(L"\\\\no-such-host-1248\\share\\file") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_BAD_NETPATH,
          "GetFileAttributesW UNC -> ERROR_BAD_NETPATH");
    SetLastError(0);
    CHECK(GetFileAttributesW(L"\\\\?\\UNC\\no-such-host-1248\\share\\file") == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_BAD_NETPATH,
          "GetFileAttributesW \\\\?\\UNC\\ -> ERROR_BAD_NETPATH");
    WIN32_FIND_DATAW fd;
    SetLastError(0);
    HANDLE hf = FindFirstFileW(L"\\\\no-such-host-1248\\share\\*", &fd);
    CHECK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_BAD_NETPATH,
          "FindFirstFileW UNC -> ERROR_BAD_NETPATH");

    /* Backslash-rooted \tmp on C: MUST NOT leak host Linux /tmp, and \ must resolve to C:\ (current drive) */
    WCHAR orig_cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    CHECK(SetCurrentDirectoryW(dir), "chdir to C: dir");
    /* Verify \windows exists via backslash-rooted path on C: */
    a = GetFileAttributesW(L"\\windows");
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY), "\\windows on C: exists");
    /* Verify \etc (which exists on host Linux /etc) does NOT leak when on C:! */
    a = GetFileAttributesW(L"\\etc");
    CHECK(a == INVALID_FILE_ATTRIBUTES, "\\etc on C: must not leak host Linux /etc");
    /* Switch to Z:\tmp -> now \etc resolves against current drive Z: (host /) */
    if (SetCurrentDirectoryW(L"Z:\\tmp")) {
        a = GetFileAttributesW(L"\\etc");
        CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY), "\\etc on Z: resolves to Z:\\etc");
    }
    SetCurrentDirectoryW(orig_cwd);
    RemoveDirectoryW(dir);
}

// 6. P1 parity: SetCurrentDirectoryW(\\?\), ADS/invalid-char APIs, //./pipe/*, SearchPathW >8192 PATH, 8.3 short/long
static void test_p1_parity(void)
{
    WCHAR dir[MAX_PATH], f[MAX_PATH], p[MAX_PATH + 64], orig_cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    swprintf(dir, MAX_PATH, L"%ls\\p1", g_base);
    CHECK(CreateDirectoryW(dir, NULL), "mkdir p1");

    /* 6a. SetCurrentDirectoryW(L"\\?\C:\...") strips \\?\ from GetCurrentDirectoryW */
    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls", dir);
    CHECK(SetCurrentDirectoryW(p), "SetCurrentDirectoryW(\\\\?\\...)");
    WCHAR cur[MAX_PATH] = L"";
    DWORD cn = GetCurrentDirectoryW(MAX_PATH, cur);
    CHECK(cn > 0 && wcsncmp(cur, L"\\\\?\\", 4) != 0 && _wcsicmp(cur, dir) == 0,
          "GetCurrentDirectoryW stripped \\\\?\\ (got '%ls', want '%ls')", cur, dir);
    SetCurrentDirectoryW(orig_cwd);

    /* 6b. MoveFile / SetFileAttributes / RemoveDirectory / CopyFile / ReplaceFile invalid chars & ADS */
    swprintf(f, MAX_PATH, L"%ls\\src.txt", dir);
    CHECK(write_text_file(f, "p1data"), "create src.txt");
    swprintf(p, MAX_PATH + 64, L"%ls\\bad<name", dir);
    SetLastError(0);
    CHECK(!MoveFileW(f, p) && GetLastError() == ERROR_INVALID_NAME, "MoveFileW bad<name -> ERROR_INVALID_NAME");
    SetLastError(0);
    CHECK(!CopyFileW(f, p, FALSE) && GetLastError() == ERROR_INVALID_NAME, "CopyFileW bad<name -> ERROR_INVALID_NAME");

    swprintf(p, MAX_PATH + 64, L"%ls\\src.txt::$DATA", dir);
    CHECK(SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW(src.txt::$DATA, RO)");
    CHECK((GetFileAttributesW(f) & FILE_ATTRIBUTE_READONLY) != 0, "RO applied via ::$DATA");
    CHECK(SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL), "SetFileAttributesW(src.txt::$DATA, NORMAL)");

    swprintf(p, MAX_PATH + 64, L"%ls:ads", dir);
    SetLastError(0);
    CHECK(!RemoveDirectoryW(p) && GetLastError() == ERROR_DIRECTORY, "RemoveDirectoryW(dir:ads) -> ERROR_DIRECTORY");

    swprintf(p, MAX_PATH + 64, L"%ls\\bad<name", dir);
    SetLastError(0);
    CHECK(!ReplaceFileW(f, p, NULL, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_NAME,
          "ReplaceFileW bad<name -> ERROR_INVALID_NAME");

    // 6c. FindFirstFileW(L"//./pipe/*")
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\w1248_pipe_%lu", GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hp != INVALID_HANDLE_VALUE) {
        WIN32_FIND_DATAW fd;
        WCHAR want_name[128];
        swprintf(want_name, 128, L"w1248_pipe_%lu", GetCurrentProcessId());
        HANDLE hf = FindFirstFileW(L"//./pipe/*", &fd);
        CHECK(hf != INVALID_HANDLE_VALUE, "FindFirstFileW(//./pipe/*)");
        BOOL found_pipe = FALSE;
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (_wcsicmp(fd.cFileName, want_name) == 0) { found_pipe = TRUE; break; }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
        CHECK(found_pipe, "FindFirstFileW(//./pipe/*) found created pipe");
        CloseHandle(hp);
    }

    /* 6d. SearchPathW with >8192-char PATH env var */
    WCHAR sp_file[MAX_PATH];
    swprintf(sp_file, MAX_PATH, L"%ls\\w1248_sp_target.dat", dir);
    CHECK(write_text_file(sp_file, "sp"), "create SearchPath target");
    size_t big_cap = 10000;
    WCHAR *big_path = (WCHAR *)malloc(big_cap * sizeof(WCHAR));
    WCHAR *old_path = (WCHAR *)malloc(32768 * sizeof(WCHAR));
    DWORD old_n = GetEnvironmentVariableW(L"PATH", old_path, 32768);
    if (big_path) {
        size_t pos = 0;
        while (pos + 40 < 9000) {
            int k = swprintf(big_path + pos, big_cap - pos, L"C:\\no_such_1248_%zu;", pos);
            pos += (size_t)k;
        }
        wcscpy(big_path + pos, dir);
        CHECK(SetEnvironmentVariableW(L"PATH", big_path), "set >9000-char PATH");
        WCHAR found[MAX_PATH] = L"";
        DWORD spn = SearchPathW(NULL, L"w1248_sp_target.dat", NULL, MAX_PATH, found, NULL);
        CHECK(spn > 0 && _wcsicmp(found, sp_file) == 0, "SearchPathW >8192 PATH found '%ls'", found);
        if (old_n > 0 && old_n < 32768) SetEnvironmentVariableW(L"PATH", old_path);
        free(big_path);
    }
    free(old_path);
    DeleteFileW(sp_file);

    /* 6e. RtlNtPathNameToDosPathName with \Device\HarddiskVolume1\ */
    if (pRtlNtPathNameToDosPathName) {
        WCHAR sb[260] = L"\\Device\\HarddiskVolume1\\Windows";
        RTL_UNICODE_STRING_BUFFER_ ub;
        memset(&ub, 0, sizeof(ub));
        ub.String.Buffer = sb;
        ub.String.Length = (USHORT)(wcslen(sb) * sizeof(WCHAR));
        ub.String.MaximumLength = sizeof(sb);
        ub.ByteBuffer.Buffer = sb;
        ub.ByteBuffer.StaticBuffer = sb;
        ub.ByteBuffer.Size = sizeof(sb);
        ub.ByteBuffer.StaticSize = sizeof(sb);
        ULONG disp = 0;
        NTSTATUS st = pRtlNtPathNameToDosPathName(0, &ub, &disp, NULL);
        CHECK(st == 0 && disp == 3 && wcsncmp(ub.String.Buffer, L"C:\\Windows", 10) == 0,
              "RtlNtPathNameToDosPathName HarddiskVolume1 -> '%ls' (st=0x%lx disp=%lu)",
              ub.String.Buffer, (unsigned long)st, disp);
    }

    /* 6f. Deterministic 8.3 GetShortPathName <-> GetLongPathName + PROGRA~1 / ~1 open + intermediate case */
    WCHAR ldir[MAX_PATH], ldir2[MAX_PATH], lfile[MAX_PATH];
    swprintf(ldir, MAX_PATH, L"%ls\\My Long Folder", dir);
    swprintf(ldir2, MAX_PATH, L"%ls\\My Long Folder Two", dir);
    swprintf(lfile, MAX_PATH, L"%ls\\A Very Long Document.html", ldir);
    CHECK(CreateDirectoryW(ldir, NULL) && CreateDirectoryW(ldir2, NULL) && write_text_file(lfile, "short83"),
          "create long dir & file");

    WCHAR spath[MAX_PATH] = L"", lpath[MAX_PATH] = L"";
    DWORD sn = GetShortPathNameW(lfile, spath, MAX_PATH);
    CHECK(sn > 0 && wcsstr(spath, L"MYLONG~1") != NULL && wcsstr(spath, L"AVERYL~1.HTM") != NULL,
          "GetShortPathNameW got '%ls'", spath);

    /* Open via the generated 8.3 short path directly! */
    char buf[32] = "";
    CHECK(read_text_file(spath, buf, sizeof(buf)) && strcmp(buf, "short83") == 0,
          "CreateFileW via 8.3 short path '%ls' (buf='%s')", spath, buf);

    /* Second colliding folder gets ~2 */
    WCHAR spath2[MAX_PATH] = L"";
    DWORD sn2 = GetShortPathNameW(ldir2, spath2, MAX_PATH);
    CHECK(sn2 > 0 && wcsstr(spath2, L"MYLONG~2") != NULL, "colliding folder short name '%ls'", spath2);

    /* GetLongPathNameW expands ALL intermediate + final ~N components back to exact on-disk long names */
    DWORD ln = GetLongPathNameW(spath, lpath, MAX_PATH);
    CHECK(ln > 0 && wcscmp(lpath, lfile) == 0, "GetLongPathNameW(short) got '%ls', want '%ls'", lpath, lfile);

    /* GetLongPathNameW resolves on-disk case on intermediate AND final 8.3 components */
    WCHAR sdir[MAX_PATH], sfile[MAX_PATH], wrong_case[MAX_PATH];
    swprintf(sdir, MAX_PATH, L"%ls\\SubDir83", dir);
    swprintf(sfile, MAX_PATH, L"%ls\\Leaf83.Txt", sdir);
    CHECK(CreateDirectoryW(sdir, NULL) && write_text_file(sfile, "c83"), "create 8.3 dir/file");
    swprintf(wrong_case, MAX_PATH, L"%ls\\subdir83\\leaf83.txt", dir);
    lpath[0] = 0;
    ln = GetLongPathNameW(wrong_case, lpath, MAX_PATH);
    CHECK(ln > 0 && wcsstr(lpath, L"SubDir83\\Leaf83.Txt") != NULL,
          "GetLongPathNameW intermediate+final 8.3 case got '%ls'", lpath);
    DeleteFileW(sfile);
    RemoveDirectoryW(sdir);

    /* Open C:\PROGRA~1 if C:\Program Files exists */
    if (GetFileAttributesW(L"C:\\Program Files") != INVALID_FILE_ATTRIBUTES) {
        DWORD pa = GetFileAttributesW(L"C:\\PROGRA~1");
        CHECK(pa != INVALID_FILE_ATTRIBUTES && (pa & FILE_ATTRIBUTE_DIRECTORY), "C:\\PROGRA~1 resolves to Program Files");
    }

    DeleteFileW(lfile);
    RemoveDirectoryW(ldir2);
    RemoveDirectoryW(ldir);
    DeleteFileW(f);
    RemoveDirectoryW(dir);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtOpenFile = (pNtOpenFile_t)GetProcAddress(nt, "NtOpenFile");
    pNtQueryAttributesFile = (pNtQueryAttributesFile_t)GetProcAddress(nt, "NtQueryAttributesFile");
    pNtQueryFullAttributesFile = (pNtQueryFullAttributesFile_t)GetProcAddress(nt, "NtQueryFullAttributesFile");
    pNtClose = (pNtClose_t)GetProcAddress(nt, "NtClose");
    pRtlNtPathNameToDosPathName = (pRtlNtPathNameToDosPathName_t)GetProcAddress(nt, "RtlNtPathNameToDosPathName");

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(g_base, MAX_PATH, L"%lsw1248_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(g_base, NULL), "mkdir base");

    test_resolve_ci_and_name_eq();
    test_verbatim_vs_nonverbatim();
    test_nt_verbatim();
    test_local_device_and_nul();
    test_rooted_unc_whitespace_dots();
    test_p1_parity();

    RemoveDirectoryW(g_base);
    if (g_fail) {
        fprintf(stderr, "WAVE_1248 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1248 OK\n");
    return 0;
}
