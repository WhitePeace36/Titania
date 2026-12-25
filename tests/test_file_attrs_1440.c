/*
 * Creation times that a program sets, CopyFile onto hidden and system files, and folders on other file systems than ext4 and btrfs (batch FILE-ATTRS).
 * Started by file_attrs.sh: PART FOLDER [FOLDER ON ANOTHER VOLUME]. fs_faces.so is the other file system.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <shellapi.h>
#include <setupapi.h>
#include <errno.h>
#include <io.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s ", __LINE__, #c); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
#define NT(type, name) ((type)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), #name))
#define U64(ft) ((ULONGLONG)(ft).dwHighDateTime << 32 | (ft).dwLowDateTime)
typedef NTSTATUS (NTAPI *info_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
typedef NTSTATUS (NTAPI *by_name_t)(OBJECT_ATTRIBUTES *, void *);
typedef NTSTATUS (NTAPI *list_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN);
static const char *D, *OTHER;

static const char *in(const char *dir, const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    snprintf(r, MAX_PATH, "%s\\%s", dir, leaf);
    return r;
}
static const char *at(const char *leaf) { return in(D, leaf); }
static const WCHAR *wide(const char *s) { static WCHAR w[4][MAX_PATH]; static int i; WCHAR *r = w[i++ & 3]; MultiByteToWideChar(CP_ACP, 0, s, -1, r, MAX_PATH); return r; }
static void ustr(UNICODE_STRING *u, const WCHAR *w) { u->Buffer = (WCHAR *)w; u->Length = (USHORT)(2 * lstrlenW(w)); u->MaximumLength = u->Length + 2; }
static void put(const char *p, const char *text, DWORD attributes)
{
    DWORD n; HANDLE f;
    SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
    f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL), "%s: %lu", p, GLE);
    CloseHandle(f);
    CHECK(SetFileAttributesA(p, attributes), "%s: %lu", p, GLE);
}
static const char *text(const char *p)
{
    static char r[64]; DWORD n = 0;
    HANDLE f = CreateFileA(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return "(none)";
    ReadFile(f, r, 63, &n, NULL); r[n] = 0;
    CloseHandle(f);
    return r;
}
static HANDLE opened(const char *p, DWORD access) { HANDLE f = CreateFileA(p, access, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", p, GLE); return f; }

/* ---- SNU-9 */
#define FT(s) (((ULONGLONG)(s) + 11644473600ULL) * 10000000)
static ULONGLONG created(const char *p)
{
    WIN32_FILE_ATTRIBUTE_DATA e = { 0 };
    CHECK(GetFileAttributesExA(p, GetFileExInfoStandard, &e), "%s: %lu", p, GLE);
    return U64(e.ftCreationTime);
}
static void set_created(const char *p, ULONGLONG t)
{
    FILETIME c; HANDLE f = opened(p, FILE_WRITE_ATTRIBUTES);
    memcpy(&c, &t, 8);
    CHECK(SetFileTime(f, &c, NULL, NULL), "%s: %lu", p, GLE);
    CloseHandle(f);
}
#define IS(what, got) CHECK((ULONGLONG)(got) == want, "%s, %s: %I64u, not %I64u", p, what, (ULONGLONG)(got), want)
/* the same date (and attributes) through every function */
static void is_created(const char *dir, const char *leaf, ULONGLONG want, DWORD attributes)
{
    const char *p = in(dir, leaf);
    HANDLE f = opened(p, GENERIC_READ), d;
    FILETIME c = { 0 }, x, y; BY_HANDLE_FILE_INFORMATION h = { 0 }; FILE_BASIC_INFO b = { 0 }; WIN32_FIND_DATAA n = { 0 }; IO_STATUS_BLOCK io;
    ULONGLONG q[64]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa; struct __stat64 s;
    CHECK(GetFileTime(f, &c, &x, &y), "%lu", GLE); IS("GetFileTime", U64(c));
    CHECK(GetFileTime(f, &c, NULL, NULL), "%lu", GLE); IS("GetFileTime alone", U64(c));
    CHECK(GetFileInformationByHandle(f, &h), "%lu", GLE); IS("GetFileInformationByHandle", U64(h.ftCreationTime));
    CHECK(h.dwFileAttributes == attributes, "%s: %lx, not %lx", p, (unsigned long)h.dwFileAttributes, (unsigned long)attributes);
    CHECK(GetFileInformationByHandleEx(f, FileBasicInfo, &b, sizeof b), "%lu", GLE); IS("FileBasicInfo", b.CreationTime.QuadPart);
    CHECK(b.FileAttributes == attributes, "%s: %lx", p, (unsigned long)b.FileAttributes);
    IS("GetFileAttributesEx", created(p));
    CHECK(GetFileAttributesA(p) == attributes, "%s: %lx", p, (unsigned long)GetFileAttributesA(p));
    CHECK((d = FindFirstFileA(p, &n)) != INVALID_HANDLE_VALUE, "%lu", GLE); FindClose(d); IS("FindFirstFile", U64(n.ftCreationTime));
    CHECK((d = FindFirstFileA(in(dir, "*"), &n)) != INVALID_HANDLE_VALUE, "%lu", GLE);
    while (strcmp(n.cFileName, leaf) && FindNextFileA(d, &n)) {}
    FindClose(d); CHECK(!strcmp(n.cFileName, leaf), "%s", p); IS("FindNextFile", U64(n.ftCreationTime));
    CHECK(n.dwFileAttributes == attributes, "%s: %lx", p, (unsigned long)n.dwFileAttributes);
    static const int by_handle[] = { 4, 18, 34 };
    for (int i = 0; i < 3; i++) { NTSTATUS st = NT(info_t, NtQueryInformationFile)(f, &io, q, i == 2 ? 56 : i ? sizeof q : 40, by_handle[i]); CHECK(st >= 0 || st == (NTSTATUS)0x80000005, "class %d: %lx", by_handle[i], (unsigned long)st); IS("NtQueryInformationFile", q[0]); }
    char nt[MAX_PATH]; snprintf(nt, sizeof nt, "\\??\\%s", p);
    ustr(&us, wide(nt)); InitializeObjectAttributes(&oa, &us, 0x40, NULL, NULL);
    CHECK(!NT(by_name_t, NtQueryAttributesFile)(&oa, q), "NtQueryAttributesFile"); IS("NtQueryAttributesFile", q[0]);
    CHECK(!NT(by_name_t, NtQueryFullAttributesFile)(&oa, q), "NtQueryFullAttributesFile"); IS("NtQueryFullAttributesFile", q[0]);
    ustr(&us, wide(leaf)); d = opened(dir, FILE_LIST_DIRECTORY);
    static const int lists[] = { 1, 2, 3, 37, 38, 60 };
    for (int i = 0; i < 6; i++) { CHECK(!NT(list_t, NtQueryDirectoryFile)(d, NULL, NULL, NULL, &io, q, sizeof q, lists[i], TRUE, &us, TRUE), "class %d", lists[i]); IS("NtQueryDirectoryFile", q[1]); }
    CloseHandle(d);
    /* Win11 26100 (run21/p38_sweep327 q1440.stat.{msvcrt,ucrtbase}.{1890.create,1969.all}): pre-1970 times give -1 + EINVAL */
    const int pre1970 = want < FT(0);
    want = pre1970 ? (ULONGLONG)-1LL : want / 10000000 - 11644473600ULL;
    errno = 0;
    CHECK(!_stat64(p, &s), "%s", p); IS("_stat64", s.st_ctime);
    if (pre1970) CHECK(errno == EINVAL, "%s, _stat64 errno=%d", p, errno);
    int fd = _open_osfhandle((intptr_t)f, 0);
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        errno = 0;
        CHECK(!_fstat64(fd, &s), "%s", p); IS("_fstat64", s.st_ctime);
        if (pre1970) CHECK(errno == EINVAL, "%s, _fstat64 errno=%d", p, errno);
    }
    _close(fd);
}
static void dates(void)
{
    const ULONGLONG t = FT(1000000000) + 1234567, u = FT(2300000000LL) + 7, old = FT(-300000000) + 1;   /* 2001, 2042, 1960 */
    FILETIME c; HANDLE f; DWORD n; IO_STATUS_BLOCK io; FILE_BASIC_INFO b;
    /* the three ways to set it; 0 and -1 leave it */
    put(at("a"), "a", 0x20); set_created(at("a"), t); is_created(D, "a", t, 0x20);
    set_created(at("a"), 0); set_created(at("a"), ~0ULL); is_created(D, "a", t, 0x20);
    put(at("b"), "b", 0x20); f = opened(at("b"), FILE_WRITE_ATTRIBUTES);
    memset(&b, 0, sizeof b); b.CreationTime.QuadPart = (LONGLONG)u;
    CHECK(SetFileInformationByHandle(f, FileBasicInfo, &b, sizeof b), "%lu", GLE); is_created(D, "b", u, 0x20);
    b.CreationTime.QuadPart = (LONGLONG)old; b.FileAttributes = 0x2022;
    CHECK(!NT(info_t, NtSetInformationFile)(f, &io, &b, sizeof b, 4), "NtSetInformationFile"); is_created(D, "b", old, 0x2022);
    CloseHandle(f);
    CreateDirectoryA(at("d"), NULL); set_created(at("d"), t); is_created(D, "d", t, 0x10);
    put(at("ro"), "r", 0x21); set_created(at("ro"), t); is_created(D, "ro", t, 0x21);
    /* what changes the attributes keeps it */
    put(at("h"), "h", 2); set_created(at("h"), t); is_created(D, "h", t, 2);
    CHECK(SetFileAttributesA(at("h"), 0x127), "%lu", GLE); is_created(D, "h", t, 0x127);
    CHECK(SetFileAttributesA(at("h"), 0x80), "%lu", GLE); is_created(D, "h", t, 0x80);
    f = opened(at("h"), GENERIC_WRITE); CHECK(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL), "%lu", GLE); CloseHandle(f); is_created(D, "h", t, 0x200);
    f = CreateFileA(at("h"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 2, NULL); CHECK(f != INVALID_HANDLE_VALUE, "%lu", GLE); CloseHandle(f); CHECK(created(at("h")) == t);
    /* a copy is a new file, a file that is copied onto keeps its own */
    GetSystemTimeAsFileTime(&c); const ULONGLONG before = U64(c), bs = created(at("ro"));
    CHECK(CopyFileA(at("a"), at("copy"), TRUE), "%lu", GLE);
    GetSystemTimePreciseAsFileTime(&c);
    CHECK(created(at("copy")) + 1000000 >= before && created(at("copy")) <= U64(c), "%I64u", created(at("copy"))); is_created(D, "copy", created(at("copy")), 0x20);
    put(at("over"), "o", 0x20); set_created(at("over"), u); CHECK(CopyFileA(at("a"), at("over"), FALSE), "%lu", GLE); is_created(D, "over", u, 0x20);
    put(at("own"), "o", 0x20); const ULONGLONG own = created(at("own")); CHECK(CopyFileA(at("a"), at("own"), FALSE), "%lu", GLE); is_created(D, "own", own, 0x20);
    /* a move takes it along, to another volume too */
    CHECK(MoveFileA(at("ro"), at("ro2")), "%lu", GLE); is_created(D, "ro2", bs, 0x21);
    CHECK(MoveFileExA(at("a"), in(OTHER, "a"), MOVEFILE_COPY_ALLOWED), "%lu", GLE); is_created(OTHER, "a", t, 0x20);
    CHECK(MoveFileExA(at("ro2"), in(OTHER, "ro"), MOVEFILE_COPY_ALLOWED), "%lu", GLE); is_created(OTHER, "ro", t, 0x21);
    CHECK(MoveFileExA(at("own"), in(OTHER, "own"), MOVEFILE_COPY_ALLOWED), "%lu", GLE); is_created(OTHER, "own", own, 0x20);
    /* ReplaceFile: the date of the file that was there */
    put(at("new"), "new", 0x20); set_created(at("new"), t);
    CHECK(ReplaceFileA(at("over"), at("new"), at("backup"), 0, NULL, NULL), "%lu", GLE); is_created(D, "over", u, 0x20); is_created(D, "backup", u, 0x20); CHECK(!strcmp(text(at("over")), "new"));
    put(at("was"), "was", 0x20); const ULONGLONG was = created(at("was")); Sleep(20); put(at("new"), "new", 0x20);
    CHECK(created(at("new")) != was);
    CHECK(ReplaceFileA(at("was"), at("new"), NULL, 0, NULL, NULL), "%lu", GLE); is_created(D, "was", was, 0x20);
    /* made by the script: values of Titania, Wine and Samba, and broken ones */
    is_created(D, "host_dated", 0x1D0000000000000ULL, 6);
    CHECK(GetFileAttributesA(at("host_plain")) == 0x22 && GetFileAttributesA(at("host_blank")) == 2 && GetFileAttributesA(at("host_text")) == 2);
    CHECK(created(at("host_plain")) > FT(1700000000) && created(at("host_blank")) > FT(1700000000) && created(at("host_text")) > FT(1700000000));
}

/* ---- FD-1: win26100 run26 p57_sweep410 q1440.over.*, x64 and x86 alike */
static void copies(void)
{
    static const WORD old[12] = { 0x80, 1, 2, 4, 6, 0x20, 0x22, 0x24, 0x26, 3, 0x100, 0x2000 };
    static const struct { WORD source, after[12]; } t[3] = {   /* 0: error 5, nothing changed */
        { 0x20, { 0x20, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0x120, 0x2020 } },
        { 2,    { 0x22, 0, 0x22, 0, 0, 0x22, 0x22, 0, 0, 0, 0x122, 0x2022 } },
        { 1,    { 0x21, 0, 0, 0, 0, 0x21, 0, 0, 0, 0, 0x121, 0x2021 } },
    };
    char s[MAX_PATH], d[MAX_PATH], from[MAX_PATH], to[MAX_PATH];
    strcpy(from, at("from")); strcpy(to, at("to"));
    for (int i = 0; i < 3; i++) for (int k = 0; k < 12; k++) for (int how = 0; how < 4; how++) {   /* CopyFile, CopyFileEx, CopyFile2, fail if it exists */
        put(from, "new", t[i].source); put(to, "old text", old[k]);
        const WORD after = how < 3 ? t[i].after[k] : 0;
        SetLastError(0xdead);
        const HRESULT hr = how == 2 ? CopyFile2(wide(from), wide(to), NULL) : 0;
        const BOOL ok = how == 2 ? hr == S_OK : how == 1 ? CopyFileExA(from, to, NULL, NULL, NULL, 0) : CopyFileA(from, to, how == 3);
        const DWORD e = GetLastError(), a = GetFileAttributesA(to);
        CHECK(ok == !!after && e == (after ? 0u : how == 3 ? 80u : 5u), "source %x, target %x, way %d: %d, error %lu", t[i].source, old[k], how, ok, (unsigned long)e);
        CHECK(how != 2 || after || hr == (HRESULT)0x80070005, "%lx", (unsigned long)hr);
        CHECK(a == (after ? after : old[k]) && !strcmp(text(to), after ? "new" : "old text"), "source %x, target %x, way %d: %lx \"%s\" afterwards", t[i].source, old[k], how, (unsigned long)a, text(to));
    }
    /* ReplaceFile: the attributes of the file that was there, with ARCHIVE; its backup too */
    static const WORD there[5] = { 0x80, 2, 0x20, 0x100, 0x2000 };
    for (int k = 0; k < 5; k++) {
        put(from, "new", 0x20); put(to, "old text", there[k]); put(at("backup"), "x", 0x80);
        CHECK(ReplaceFileA(to, from, at("backup"), 0, NULL, NULL) && GetFileAttributesA(to) == (there[k] | 0x20u) % 0x80 + (there[k] & 0x2100u), "target %x: %lu, %lx", there[k], GLE, (unsigned long)GetFileAttributesA(to));
        CHECK(GetFileAttributesA(at("backup")) == GetFileAttributesA(to), "backup of %x: %lx", there[k], (unsigned long)GetFileAttributesA(at("backup")));
    }
    /* what installs goes over such files as before (SetupDecompressOrCopyFile: run21 p38_sweep327 q1440.over.*) */
    static const WORD hidden[4] = { 2, 4, 6, 0x22 };
    for (int k = 0; k < 4; k++) {
        put(from, "new", 0x20); put(to, "old text", hidden[k]);
        CHECK(!SetupDecompressOrCopyFileA(from, to, NULL) && !strcmp(text(to), "new") && GetFileAttributesA(to) == 0x20, "target %x: %lu \"%s\" %lx", hidden[k], GLE, text(to), (unsigned long)GetFileAttributesA(to));
        put(to, "old text", hidden[k]);
        memset(d, 0, sizeof d); memset(s, 0, sizeof s); strcpy(s, from); s[strlen(s) + 1] = 0; strcpy(d, to);
        SHFILEOPSTRUCTA op = { .wFunc = FO_COPY, .pFrom = s, .pTo = d, .fFlags = FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI };
        CHECK(!SHFileOperationA(&op) && !strcmp(text(to), "new"), "target %x: \"%s\"", hidden[k], text(to));
        put(to, "old text", hidden[k]);   /* xcopy, until Windows is asked (FAR-2, FAR-6) */
        char line[3 * MAX_PATH]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
        snprintf(line, sizeof line, "xcopy.exe %s\"%s\" \"%s\"", k & 1 ? "" : "/H /R /Y ", from, to);
        CHECK(CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%lu", GLE);
        WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CHECK(!code && !strcmp(text(to), "new"), "%s: %lu, target %x: \"%s\"", line, (unsigned long)code, hidden[k], text(to));
    }
}

/* ---- FSR-1, FSR-2: how often a folder is read */
static LONGLONG reads(void)
{
    char p[MAX_PATH]; LARGE_INTEGER n = { .QuadPart = -1 };
    snprintf(p, sizeof p, "%s.reads", D);
    HANDLE f = opened(p, GENERIC_READ); GetFileSizeEx(f, &n); CloseHandle(f);
    return n.QuadPart;
}
/* another program (fs_faces.so) does what cmd says in the folder */
static void other(const char *cmd)
{
    char p[MAX_PATH]; ULARGE_INTEGER a;
    snprintf(p, sizeof p, "%s.cmd", D);
    put(p, cmd, 0x20);
    CHECK(GetDiskFreeSpaceExA(D, &a, NULL, NULL), "%lu", GLE);
    CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES);
}
static const char *found(const char *leaf)
{
    static WIN32_FIND_DATAA n;
    HANDLE d = FindFirstFileA(at(leaf), &n);
    if (d == INVALID_HANDLE_VALUE) { CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "%s: %lu", leaf, GLE); return ""; }
    CHECK(!FindNextFileA(d, &n) && GetLastError() == ERROR_NO_MORE_FILES, "%s", leaf); FindClose(d);
    return n.cFileName;
}
static const char *listed(const char *leaf)
{
    static char r[MAX_PATH]; union { FILE_NAMES_INFORMATION n; char room[1024]; } u; IO_STATUS_BLOCK io; UNICODE_STRING us;
    HANDLE d = opened(D, FILE_LIST_DIRECTORY);
    ustr(&us, wide(leaf));
    NTSTATUS st = NT(list_t, NtQueryDirectoryFile)(d, NULL, NULL, NULL, &io, &u, sizeof u, 12, TRUE, &us, TRUE);
    CloseHandle(d);
    CHECK(!st || st == (NTSTATUS)0xC000000F, "%s: %lx", leaf, (unsigned long)st);
    if (st) return "";
    r[WideCharToMultiByte(CP_ACP, 0, u.n.FileName, (int)u.n.FileNameLength / 2, r, MAX_PATH - 1, NULL, NULL)] = 0;
    return r;
}
static void folders(void)
{
    const BOOL quick = !strstr(D, "tt_fs_smb") && !strstr(D, "tt_fs_fat32"), folds = strstr(D, "exfat") || strstr(D, "fat32");   /* (the script made File_000.txt to File_599.txt) */
    char leaf[32], up[32];
    Sleep(60);
    CHECK(!*found("no such file"));
    LONGLONG r = reads();
    for (int i = 0; i < 100; i++) {
        snprintf(leaf, sizeof leaf, "New_%d", i);
        HANDLE f = CreateFileA(at(leaf), GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", leaf, GLE); CloseHandle(f);
    }
    if (quick) CHECK(reads() - r <= 4, "100 new files: %d readings", (int)(reads() - r));
    Sleep(60);
    r = reads();
    for (int i = 0; i < 100; i++) {
        snprintf(leaf, sizeof leaf, i & 1 ? "File_%03d.txt" : "Fila_%03d.txt", i); snprintf(up, sizeof up, i & 1 ? "FILE_%03d.TXT" : "FILA_%03d.TXT", i);
        CHECK(!strcmp(found(leaf), i & 1 ? leaf : ""), "%s", leaf); CHECK(!strcmp(found(up), i & 1 ? leaf : ""), "%s: %s", up, found(up));
    }
    if (quick) CHECK(reads() - r <= 4, "200 searches: %d readings", (int)(reads() - r));
    r = reads();
    for (int i = 0; i < 100; i++) {
        snprintf(leaf, sizeof leaf, i & 1 ? "File_%03d.txt" : "Fila_%03d.txt", i); snprintf(up, sizeof up, i & 1 ? "FILE_%03d.TXT" : "FILA_%03d.TXT", i);
        CHECK(!strcmp(listed(leaf), i & 1 ? leaf : ""), "%s", leaf); CHECK(!strcmp(listed(up), i & 1 ? leaf : ""), "%s: %s", up, listed(up));
    }
    if (quick) CHECK(reads() - r <= 4, "200 searches with NtQueryDirectoryFile: %d readings", (int)(reads() - r));
    /* nothing another program does is missed, neither at once nor when the folder has been quiet */
    for (int i = 0; i < 2; i++) {
        const char *late = i ? "Later.txt" : "Late.txt", *any = i ? "LATER.TXT" : "LATE.TXT", *was = i ? "File_301.txt" : "File_201.txt", *is = i ? "FILE_301.txt" : "FILE_201.txt", *gone = i ? "File_302.txt" : "File_202.txt";
        char cmd[128];
        CHECK(!*found(late) && !*listed(any) && !strcmp(found(is), was) && !strcmp(listed(is), was) && !strcmp(found(gone), gone));
        if (i) Sleep(60);
        snprintf(cmd, sizeof cmd, "+%s\n%s>%s\n-%s\n", late, was, is, gone);
        other(cmd);
        CHECK(!strcmp(found(any), late), "%s", found(any)); CHECK(!strcmp(listed(any), late), "%s", listed(any));
        CHECK(!strcmp(found(was), is), "%s", found(was)); CHECK(!strcmp(listed(was), is), "%s", listed(was));
        CHECK(!*found(gone) && !*listed(gone)); CHECK(GetFileAttributesA(at(any)) != INVALID_FILE_ATTRIBUTES);
        HANDLE f = CreateFileA(at(any), GENERIC_WRITE, 7, NULL, folds ? OPEN_EXISTING : CREATE_NEW, 0, NULL);   /* (fs_faces.so opens no name in another case) */
        CHECK(folds || (f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_EXISTS), "%p, %lu", f, GLE);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
}

/* ---- FSR-6, 7, 8, 11, 12 */
static void sizes(BOOL big)
{
    ULARGE_INTEGER a = { 0 }, t = { 0 }, f = { 0 }; DWORD spc = 0, bps = 0, nf = 0, nt = 0; LONGLONG q[12]; IO_STATUS_BLOCK io; ULONG s[7];
    HANDLE d = opened(D, FILE_READ_ATTRIBUTES);
    CHECK(GetDiskFreeSpaceExA(D, &a, &t, &f), "%lu", GLE); CHECK(a.QuadPart >> 30 && t.QuadPart >> 30 && f.QuadPart >> 30, "%I64u %I64u %I64u", a.QuadPart, t.QuadPart, f.QuadPart);
    CHECK(GetDiskFreeSpaceA(in(D, ""), &spc, &bps, &nf, &nt), "%lu", GLE); CHECK((ULONGLONG)nf * spc * bps >> 30 && (ULONGLONG)nt * spc * bps >> 30, "%lu of %lu", (unsigned long)nf, (unsigned long)nt);
    typedef HRESULT (WINAPI *space_t)(LPCSTR, void *); ULONGLONG w[12] = { 0 };
    space_t space = (space_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetDiskSpaceInformationA");
    CHECK(!space(D, w) && w[0] >> 18 && w[1] >> 18 && w[3] >> 18 && w[4] >> 18, "%I64u %I64u", w[0], w[1]);
    static const struct { int class, size; } c[3] = { { 3, 24 }, { 7, 32 }, { 14, 96 } };
    for (int i = 0; i < 3; i++) { CHECK(!NT(info_t, NtQueryVolumeInformationFile)(d, &io, q, (ULONG)c[i].size, c[i].class), "class %d", c[i].class); CHECK(q[0] >> 12 && q[1] >> 12, "class %d: %I64u %I64u", c[i].class, q[0], q[1]); }
    CHECK(!NT(info_t, NtQueryVolumeInformationFile)(d, &io, s, sizeof s, 11) && s[0] == 512 && s[1] == 4096 && s[2] == 4096 && s[3] == 4096, "%s: %lu %lu %lu %lu", big ? "blocks of 128 KiB" : "", (unsigned long)s[0], (unsigned long)s[1], (unsigned long)s[2], (unsigned long)s[3]);
    CloseHandle(d);
}
static void read_only(void)
{
    WIN32_FIND_DATAA n; HANDLE f;
    put(at("a"), "a", 0x23); CHECK(GetFileAttributesA(at("a")) == 0x23, "%lx", (unsigned long)GetFileAttributesA(at("a")));
    f = FindFirstFileA(at("a"), &n); CHECK(f != INVALID_HANDLE_VALUE && n.dwFileAttributes == 0x23, "%lx", (unsigned long)n.dwFileAttributes); FindClose(f);
    CHECK(SetFileAttributesA(at("a"), 0x22) && GetFileAttributesA(at("a")) == 0x22, "%lx", (unsigned long)GetFileAttributesA(at("a")));
    f = CreateFileA(at("b"), GENERIC_WRITE, 7, NULL, CREATE_NEW, FILE_ATTRIBUTE_READONLY, NULL); CloseHandle(f);
    CHECK(GetFileAttributesA(at("b")) == 0x21, "%lx", (unsigned long)GetFileAttributesA(at("b")));
    f = CreateFileA(at("a"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 3, NULL); CloseHandle(f);
    CHECK(GetFileAttributesA(at("a")) == 0x23, "%lx", (unsigned long)GetFileAttributesA(at("a")));
    put(in(OTHER, "ro"), "r", 0x21);
    CHECK(CopyFileA(in(OTHER, "ro"), at("c"), TRUE) && GetFileAttributesA(at("c")) == 0x21, "%lx", (unsigned long)GetFileAttributesA(at("c")));
    CHECK(CopyFileA(at("c"), in(OTHER, "back"), TRUE) && GetFileAttributesA(in(OTHER, "back")) == 0x21, "%lx", (unsigned long)GetFileAttributesA(in(OTHER, "back")));
    CHECK(!_chmod(at("c"), _S_IREAD | _S_IWRITE) && GetFileAttributesA(at("c")) == 0x20, "%lx", (unsigned long)GetFileAttributesA(at("c")));
    CHECK(!_chmod(at("c"), _S_IREAD) && GetFileAttributesA(at("c")) == 0x21, "%lx", (unsigned long)GetFileAttributesA(at("c")));
}
/* win26100 run24 p51_sweep375 q1440.info.*, q1440.ops.*: exfat_4K, fat32_4K */
static void fat(void)
{
    const char *want = strstr(D, "exfat") ? "exFAT" : "FAT32"; char name[16]; DWORD longest, flags, n; HANDLE f = opened(D, FILE_READ_ATTRIBUTES);
    WCHAR w[16]; struct { ULONG flags; LONG longest; ULONG length; WCHAR name[16]; } a; IO_STATUS_BLOCK io;
    CHECK(GetVolumeInformationA("X:\\", NULL, 0, NULL, &longest, &flags, name, sizeof name) && !strcmp(name, want) && flags == 0x20206 && longest == 255, "%s %lx", name, (unsigned long)flags);
    CHECK(GetVolumeInformationA("C:\\", NULL, 0, NULL, &longest, &flags, name, sizeof name) && !strcmp(name, "NTFS") && flags != 0x20206, "%s %lx", name, (unsigned long)flags);
    CHECK(!GetVolumeInformationA("X:\\", NULL, 0, NULL, NULL, NULL, name, 5) && GetLastError() == ERROR_BAD_LENGTH, "%lu", GLE);
    CHECK(GetVolumeInformationByHandleW(f, NULL, 0, NULL, &longest, &flags, w, 16) && !lstrcmpW(w, wide(want)) && flags == 0x20206 && longest == 255, "%ls %lx", w, (unsigned long)flags);
    CHECK(!NT(info_t, NtQueryVolumeInformationFile)(f, &io, &a, sizeof a, 5) && a.flags == 0x20206 && a.longest == 255 && a.length == 10 && !memcmp(a.name, wide(want), 10), "%lx %lu", (unsigned long)a.flags, (unsigned long)a.length);
    CloseHandle(f);
    put(at("f"), "123456", 0x20);
#define NO(call, error) do { SetLastError(0xdead); CHECK(!(call) && GetLastError() == (error), "%lu", GLE); } while (0)
    NO(CreateHardLinkA(at("l"), at("f"), NULL), 1);
    NO(CreateSymbolicLinkA(at("l"), at("f"), 0), 1); NO(CreateSymbolicLinkA(at("l"), at("f"), 2), 1); NO(CreateSymbolicLinkA(at("l"), D, 1), 1);
    CHECK(SetCurrentDirectoryA(D), "%lu", GLE);   /* names without a folder (bug: the process ended. FAR-1) */
    NO(CreateHardLinkA("l", "f", NULL), 1); NO(CreateSymbolicLinkA("l", "f", 0), 1); NO(CreateSymbolicLinkA("l", "f", 2), 1); NO(CreateSymbolicLinkA("l", ".", 1), 1);
    static const DWORD how[4] = { CREATE_ALWAYS, CREATE_NEW, OPEN_ALWAYS, OPEN_EXISTING }; static const char *const streams[3] = { "f:s", "f::$DATA", "f:Zone.Identifier" };
    for (int i = 0; i < 4; i++) for (int k = 0; k < 3; k++) NO((f = CreateFileA(at(streams[k]), GENERIC_READ | GENERIC_WRITE, 7, NULL, how[i], 0, NULL)) != INVALID_HANDLE_VALUE, 123);
    NO(GetFileAttributesA(at("f:s")) != INVALID_FILE_ATTRIBUTES, 123); NO(DeleteFileA(at("f:s")), 123);
    WIN32_FIND_STREAM_DATA sd; NO((f = FindFirstStreamW(wide(at("f")), FindStreamInfoStandard, &sd, 0)) != INVALID_HANDLE_VALUE, 87);
    f = opened(at("f"), GENERIC_READ | GENERIC_WRITE);
    FILE_ALLOCATED_RANGE_BUFFER r = { .Length.QuadPart = 6 }, out[4]; FILE_ZERO_DATA_INFORMATION z = { { .QuadPart = 0 }, { .QuadPart = 3 } }; USHORT c = 1; char room[1024];
    NO(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL), 1);
    NO(DeviceIoControl(f, FSCTL_QUERY_ALLOCATED_RANGES, &r, sizeof r, out, sizeof out, &n, NULL), 1);
    NO(DeviceIoControl(f, FSCTL_SET_ZERO_DATA, &z, sizeof z, NULL, 0, &n, NULL), 1);
    NO(DeviceIoControl(f, FSCTL_SET_COMPRESSION, &c, sizeof c, NULL, 0, &n, NULL), 1); NO(DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &c, sizeof c, &n, NULL), 1);
    NO(DeviceIoControl(f, FSCTL_GET_REPARSE_POINT, NULL, 0, room, sizeof room, &n, NULL), 1);
    CloseHandle(f);
    CHECK(!strcmp(text(at("f")), "123456") && GetFileAttributesA(at("f")) == 0x20, "\"%s\"", text(at("f")));
    set_created(at("f"), FT(1000000000));   /* (yes, and nowhere to keep it) */
    /* a copy goes without the stream */
    put(in(OTHER, "s"), "main", 0x20); f = CreateFileA(in(OTHER, "s:x"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE, "%lu", GLE); CloseHandle(f);
    CHECK(CopyFileA(in(OTHER, "s"), at("s"), TRUE) && !strcmp(text(at("s")), "main"), "%lu", GLE);
}
/* names of the kernel and of libfuse for files that were deleted while they are open (the script made them) */
static void deleted_names(void)
{
    char got[512] = ""; const char *want = strstr(D, "tt_fs_nfs") ? ".fuse_hidden0000000a00000001 .fuse_hidden_x .nfs_notes a " : strstr(D, "tt_fs_fuse") ? ".fuse_hidden_x .nfs0000000000abcdef00000001 .nfs_notes a "
        : ".fuse_hidden0000000a00000001 .fuse_hidden_x .nfs0000000000abcdef00000001 .nfs_notes a ";
    WIN32_FIND_DATAA n; HANDLE d = FindFirstFileA(at("*"), &n);
    CHECK(d != INVALID_HANDLE_VALUE, "%lu", GLE);
    do if (strcmp(n.cFileName, ".") && strcmp(n.cFileName, "..")) { strcat(got, n.cFileName); strcat(got, " "); } while (FindNextFileA(d, &n));
    FindClose(d);
    CHECK(!strcmp(got, want), "%s, not %s", got, want);
    d = opened(D, FILE_LIST_DIRECTORY); got[0] = 0;
    for (;;) {
        union { FILE_NAMES_INFORMATION n; char room[1024]; } u; IO_STATUS_BLOCK io; char one[MAX_PATH];
        if (NT(list_t, NtQueryDirectoryFile)(d, NULL, NULL, NULL, &io, &u, sizeof u, 12, TRUE, NULL, FALSE)) break;
        one[WideCharToMultiByte(CP_ACP, 0, u.n.FileName, (int)u.n.FileNameLength / 2, one, MAX_PATH - 1, NULL, NULL)] = 0;
        if (strcmp(one, ".") && strcmp(one, "..")) { strcat(got, one); strcat(got, " "); }
    }
    CloseHandle(d);
    CHECK(!strcmp(got, want), "%s, not %s", got, want);
}
static void nosize(void) { sizes(FALSE); }
static void big(void) { sizes(TRUE); }

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "dates", dates }, { "copies", copies }, { "folders", folders }, { "nosize", nosize }, { "big", big },
        { "read_only", read_only }, { "fat", fat }, { "deleted_names", deleted_names } };
    if (argc < 3) return 2;
    D = argv[2]; OTHER = argc > 3 ? argv[3] : D;
    for (size_t i = 0; i < ARRAYSIZE(parts); i++) if (!strcmp(argv[1], parts[i].name)) { parts[i].f(); return g_fail != 0; }
    printf("no part %s\n", argv[1]);
    return 2;
}
