/*
 * CreateFile on a name that another program makes or deletes at that moment and on files with attributes, FlushFileBuffers of the standard input, and
 * file times after January 2038 (batch FILE-DATES). Started by file_dates.sh: PART FOLDER.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <sddl.h>
#include <errno.h>
#include <io.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utime.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
static const char *D;

static const char *at(const char *leaf)
{
    static char p[8][MAX_PATH]; static int i;
    char *r = p[i++ & 7];
    snprintf(r, MAX_PATH, "%s\\%s", D, leaf);
    return r;
}
static void put(const char *p, const char *text)
{
    DWORD n; HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_NEW, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL), "%s: %lu", p, GLE);
    CloseHandle(f);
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

/* ---- T-C, ST6-2: the host decides who makes the file (name_race.so is the other program) */
static BOOL is_protected(const char *p)
{
    static union { SECURITY_DESCRIPTOR sd; char room[4096]; } b; DWORD n; SECURITY_DESCRIPTOR_CONTROL c = 0;
    CHECK(GetFileSecurityA(p, DACL_SECURITY_INFORMATION, &b, sizeof b, &n) && GetSecurityDescriptorControl(&b, &c, &n), "%s: %lu", p, GLE);
    return (c & SE_DACL_PROTECTED) != 0;
}
static void race(void)
{
    static const struct { const char *name; DWORD how, error; BOOL opened, made; const char *text; } t[] = {
        { "comes_open_always",   OPEN_ALWAYS,   183, TRUE,  FALSE, "other" },
        { "comes_create_always", CREATE_ALWAYS, 183, TRUE,  FALSE, "" },
        { "comes_create_new",    CREATE_NEW,    80,  FALSE, FALSE, "other" },
        { "goes_open_always",    OPEN_ALWAYS,   0,   TRUE,  TRUE,  "" },
        { "goes_create_always",  CREATE_ALWAYS, 0,   TRUE,  TRUE,  "" },
        { "goes_create_new",     CREATE_NEW,    80,  FALSE },   /* it was there when CreateFile looked, and nothing is opened: it goes with the next open */
    };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)", 1, &sa.lpSecurityDescriptor, NULL), "%lu", GLE);
    for (size_t i = 0; i < ARRAYSIZE(t); i++) {
        const char *p = at(t[i].name);
        if (t[i].name[0] == 'g') { put(at("old"), "old"); CHECK(MoveFileA(at("old"), p), "%lu", GLE); }
        SetLastError(0xdead);
        HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, &sa, t[i].how, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, NULL);
        DWORD e = GetLastError();
        CHECK((f != INVALID_HANDLE_VALUE) == t[i].opened && e == t[i].error, "%s: %p, error %lu", t[i].name, f, (unsigned long)e);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        if (!t[i].text) continue;
        CHECK(!strcmp(text(p), t[i].text), "%s has \"%s\"", t[i].name, text(p));
        CHECK(!!(GetFileAttributesA(p) & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) == t[i].made, "%s: %lx", t[i].name, (unsigned long)GetFileAttributesA(p));
        CHECK(is_protected(p) == t[i].made, "%s: whose descriptor?", t[i].name);
    }
    LocalFree(sa.lpSecurityDescriptor);
}

/* ---- DUP-8, DL-8: win26100 run17 p16_sweep208 q1440.attr.CreateFileW.*, x64 and x86 alike; 0: refused with 5, nothing changed */
static void attrs(void)
{
    static const WORD given[8] = { 0x80, 2, 4, 6, 1, 0x20, 0x100, 0x2000 };
    static const struct { DWORD how, error; WORD old, after[8]; } t[] = {
        { CREATE_ALWAYS, 183, 0x80, { 0x20, 0x22, 0x24, 0x26, 0x21, 0x20, 0x120, 0x20 } },
        { CREATE_ALWAYS, 183, 2,    { 0, 0x22, 0, 0x26, 0, 0, 0, 0 } },
        { CREATE_ALWAYS, 183, 4,    { 0, 0, 0x24, 0x26, 0, 0, 0, 0 } },
        { CREATE_ALWAYS, 183, 6,    { 0, 0, 0, 0x26, 0, 0, 0, 0 } },
        { CREATE_ALWAYS, 183, 1,    { 0 } },
        { TRUNCATE_EXISTING, 0, 0x80, { 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20 } },
        { TRUNCATE_EXISTING, 0, 2,    { 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22 } },
        { TRUNCATE_EXISTING, 0, 4,    { 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24, 0x24 } },
        { TRUNCATE_EXISTING, 0, 6,    { 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26 } },
        { TRUNCATE_EXISTING, 0, 1,    { 0 } },
        { OPEN_ALWAYS, 183, 0x80, { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 } },
        { OPEN_ALWAYS, 183, 2,    { 2, 2, 2, 2, 2, 2, 2, 2 } },
        { OPEN_ALWAYS, 183, 4,    { 4, 4, 4, 4, 4, 4, 4, 4 } },
        { OPEN_ALWAYS, 183, 6,    { 6, 6, 6, 6, 6, 6, 6, 6 } },
        { OPEN_ALWAYS, 183, 1,    { 0 } },
    };
    const char *p = at("file");
    for (size_t i = 0; i < ARRAYSIZE(t); i++) for (int g = 0; g < 8; g++) {
        put(p, "12345");
        CHECK(SetFileAttributesA(p, t[i].old), "%lu", GLE);
        SetLastError(0xdead);
        HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, t[i].how, given[g], NULL);
        DWORD e = GetLastError(), after = t[i].after[g];
        CHECK((f != INVALID_HANDLE_VALUE) == (after != 0) && e == (after ? t[i].error : 5), "how %lu old %x given %x: %p, error %lu", (unsigned long)t[i].how, t[i].old, given[g], f, (unsigned long)e);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        e = GetFileAttributesA(p);
        CHECK(e == (after ? after : t[i].old), "how %lu old %x given %x: %lx afterwards", (unsigned long)t[i].how, t[i].old, given[g], (unsigned long)e);
        CHECK(!strcmp(text(p), after && t[i].how != OPEN_ALWAYS ? "" : "12345"), "how %lu old %x given %x: \"%s\"", (unsigned long)t[i].how, t[i].old, given[g], text(p));
        SetFileAttributesA(p, FILE_ATTRIBUTE_NORMAL);
        CHECK(DeleteFileA(p), "%lu", GLE);
    }
    /* fopen is that CreateFile */
    put(p, "12345"); SetFileAttributesA(p, FILE_ATTRIBUTE_HIDDEN);
    errno = 0;
    FILE *c = fopen(p, "w");
    CHECK(!c && errno == EACCES, "%p, errno %d", (void *)c, errno);
    if (c) fclose(c);
    CHECK(!strcmp(text(p), "12345"), "\"%s\"", text(p));
}

/* ---- RK2-3 */
static void flush(void)
{
    SetLastError(0xdead);
    BOOL r = FlushFileBuffers(GetStdHandle(STD_INPUT_HANDLE));
    CHECK(!r && GetLastError() == ERROR_ACCESS_DENIED, "standard input: %d, error %lu", r, GLE);
    CHECK(FlushFileBuffers(GetStdHandle(STD_OUTPUT_HANDLE)), "standard output: %lu", GLE);
}

/* ---- TIME-2: Unix seconds a (last access) and w (last write), as every function gives them */
#define FT(s) (((ULONGLONG)(s) + 11644473600ULL) * 10000000)
#define U64(ft) ((ULONGLONG)(ft).dwHighDateTime << 32 | (ft).dwLowDateTime)
typedef struct { LARGE_INTEGER create, access, write, change; ULONG attributes; } BASIC;
typedef struct { LARGE_INTEGER create, access, write, change, allocated, size; ULONG attributes; } NETWORK;
typedef struct { ULONG next, index; LARGE_INTEGER create, access, write, change, size, allocated; ULONG attributes, length; WCHAR name[260]; } DIRENTRY;
typedef NTSTATUS (NTAPI *info_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
typedef NTSTATUS (NTAPI *by_name_t)(OBJECT_ATTRIBUTES *, void *);
typedef NTSTATUS (NTAPI *list_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN);
#define NT(type, name) ((type)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), #name))
#define SAME(what, x, y) CHECK((x) == (y), "%s, " what ": %I64u, not %I64u", leaf, (ULONGLONG)(x), (ULONGLONG)(y))
static void dated(const char *leaf, LONGLONG a, LONGLONG w)
{
    HANDLE f = CreateFileA(at(leaf), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), d;
    CHECK(f != INVALID_HANDLE_VALUE, "%s: %lu", leaf, GLE);
    FILETIME c, x, y; BY_HANDLE_FILE_INFORMATION h; FILE_BASIC_INFO b; WIN32_FILE_ATTRIBUTE_DATA e; WIN32_FIND_DATAA n; IO_STATUS_BLOCK io;
    CHECK(GetFileTime(f, &c, &x, &y), "%lu", GLE); SAME("GetFileTime access", U64(x), FT(a)); SAME("GetFileTime write", U64(y), FT(w));
    CHECK(GetFileTime(f, NULL, &x, &y), "%lu", GLE); SAME("GetFileTime access, no creation", U64(x), FT(a)); SAME("GetFileTime write, no creation", U64(y), FT(w));
    CHECK(GetFileInformationByHandle(f, &h), "%lu", GLE); SAME("ByHandle access", U64(h.ftLastAccessTime), FT(a)); SAME("ByHandle write", U64(h.ftLastWriteTime), FT(w));
    CHECK(GetFileInformationByHandleEx(f, FileBasicInfo, &b, sizeof b), "%lu", GLE); SAME("ByHandleEx access", b.LastAccessTime.QuadPart, FT(a)); SAME("ByHandleEx write", b.LastWriteTime.QuadPart, FT(w));
    CHECK(GetFileAttributesExA(at(leaf), GetFileExInfoStandard, &e), "%lu", GLE); SAME("GetFileAttributesEx access", U64(e.ftLastAccessTime), FT(a)); SAME("GetFileAttributesEx write", U64(e.ftLastWriteTime), FT(w));
    CHECK((d = FindFirstFileA(at(leaf), &n)) != INVALID_HANDLE_VALUE, "%lu", GLE); FindClose(d); SAME("FindFirstFile access", U64(n.ftLastAccessTime), FT(a)); SAME("FindFirstFile write", U64(n.ftLastWriteTime), FT(w));
    SAME("creation, by handle and by name", U64(c), U64(n.ftCreationTime));
    BASIC q; CHECK(!NT(info_t, NtQueryInformationFile)(f, &io, &q, sizeof q, 4), "NtQueryInformationFile"); SAME("NtQueryInformationFile access", q.access.QuadPart, FT(a)); SAME("NtQueryInformationFile write", q.write.QuadPart, FT(w));
    char nt[MAX_PATH]; WCHAR wide[MAX_PATH]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa; NETWORK g;
    snprintf(nt, sizeof nt, "\\??\\%s", at(leaf)); MultiByteToWideChar(CP_ACP, 0, nt, -1, wide, MAX_PATH);
    us.Buffer = wide; us.Length = (USHORT)(2 * lstrlenW(wide)); us.MaximumLength = us.Length + 2; InitializeObjectAttributes(&oa, &us, 0x40, NULL, NULL);
    CHECK(!NT(by_name_t, NtQueryFullAttributesFile)(&oa, &g), "NtQueryFullAttributesFile"); SAME("NtQueryFullAttributesFile access", g.access.QuadPart, FT(a)); SAME("NtQueryFullAttributesFile write", g.write.QuadPart, FT(w));
    DIRENTRY r; MultiByteToWideChar(CP_ACP, 0, leaf, -1, wide, MAX_PATH); us.Length = (USHORT)(2 * lstrlenW(wide)); us.MaximumLength = us.Length + 2;
    d = CreateFileA(D, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(!NT(list_t, NtQueryDirectoryFile)(d, NULL, NULL, NULL, &io, &r, sizeof r, 1, TRUE, &us, TRUE), "NtQueryDirectoryFile"); CloseHandle(d);
    SAME("NtQueryDirectoryFile access", r.access.QuadPart, FT(a)); SAME("NtQueryDirectoryFile write", r.write.QuadPart, FT(w));
    struct __stat64 s; int fd = _open_osfhandle((intptr_t)f, 0);
    CHECK(!_stat64(at(leaf), &s), "errno %d", errno); SAME("_stat64 access", s.st_atime, a); SAME("_stat64 write", s.st_mtime, w);
    CHECK(!_fstat64(fd, &s), "errno %d", errno); SAME("_fstat64 access", s.st_atime, a); SAME("_fstat64 write", s.st_mtime, w);
#ifndef _WIN64   /* what 32-bit programs call _stat and _findfirst: times after January 2038 end there (bug: -1 with EOVERFLOW, and a wrapped date. FDR-2) */
#define END32(t) ((t) > 0x7FFFFFFF ? 0x7FFFFFFF : (t))
    struct _stat32 o;
    CHECK(!_fstat32(fd, &o), "errno %d", errno); SAME("_fstat32 access", o.st_atime, END32(a)); SAME("_fstat32 write", o.st_mtime, END32(w));
    for (int i = 0; i < 2; i++) {
        HMODULE crt = LoadLibraryA(i ? "ucrtbase.dll" : "msvcrt.dll"); struct _finddata32_t e32;
        int (__cdecl *stat32)(const char *, struct _stat32 *) = (void *)GetProcAddress(crt, "_stat32");
        intptr_t (__cdecl *first32)(const char *, struct _finddata32_t *) = (void *)GetProcAddress(crt, "_findfirst32");
        int (__cdecl *end)(intptr_t) = (void *)GetProcAddress(crt, "_findclose");
        CHECK(!stat32(at(leaf), &o), "%d", i); SAME("_stat32 access", o.st_atime, END32(a)); SAME("_stat32 write", o.st_mtime, END32(w));
        intptr_t k = first32(at(leaf), &e32);
        CHECK(k != -1 && !end(k), "%d", i); SAME("_findfirst32 access", e32.time_access, END32(a)); SAME("_findfirst32 write", e32.time_write, END32(w));
    }
#endif
    _close(fd);
}
static void dates(void)
{
    ULONGLONG a = FT(5000000001LL), w = FT(2214000000LL); FILETIME x, y; HANDLE f; IO_STATUS_BLOCK io;
    const char *leaf = "SetFileTime";   /* 2128-06-11, 2040-02-28 */
    put(at(leaf), "x"); f = CreateFileA(at(leaf), FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    memcpy(&x, &a, 8); memcpy(&y, &w, 8);
    CHECK(SetFileTime(f, NULL, &x, &y), "%lu", GLE); CloseHandle(f);
    dated(leaf, 5000000001LL, 2214000000LL);
    leaf = "NtSetInformationFile";   /* 2106-02-07 (2 ^ 32), 2107-01-02 */
    put(at(leaf), "x"); f = CreateFileA(at(leaf), FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
    BASIC b = { .access.QuadPart = (LONGLONG)FT(4294967296LL), .write.QuadPart = (LONGLONG)FT(4323456789LL) };
    CHECK(!NT(info_t, NtSetInformationFile)(f, &io, &b, sizeof b, 4), "NtSetInformationFile");
    b.access.QuadPart = 0; b.write.QuadPart = 0;   /* these leave both as they are */
    CHECK(!NT(info_t, NtSetInformationFile)(f, &io, &b, sizeof b, 4), "NtSetInformationFile");
    CHECK(SetFileTime(f, NULL, NULL, NULL), "%lu", GLE); CloseHandle(f);
    dated(leaf, 4294967296LL, 4323456789LL);
    leaf = "utime64"; put(at(leaf), "x");   /* 2128-06-11 */
    struct __utimbuf64 u = { 2147483648LL, 5000000000LL };
    CHECK(!_utime64(at(leaf), &u), "errno %d", errno);
    dated(leaf, 2147483648LL, 5000000000LL);
    dated("host", 7258118400LL, 7258118400LL);   /* made by another program, 2200-01-01 */
    CHECK(CopyFileA(at("host"), at("copy"), TRUE), "%lu", GLE);   /* (bug: 32-bit, the copy had the date 2038-01-19. FDR-3) */
    dated("copy", 7258118400LL, 7258118400LL);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = { { "race", race }, { "attrs", attrs }, { "flush", flush }, { "dates", dates } };
    if (argc != 3) return 2;
    D = argv[2];
    for (size_t i = 0; i < ARRAYSIZE(parts); i++) if (!strcmp(argv[1], parts[i].name)) { parts[i].f(); return g_fail != 0; }
    printf("no part %s\n", argv[1]);
    return 2;
}
