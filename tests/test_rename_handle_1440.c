/*
 * SetFileInformationByHandle(FileRenameInfo, FileRenameInfoEx): the new name ends at its NUL, FileNameLength and the size of the
 * buffer do not count (bug: the number of characters as FileNameLength moved the file to half of its path and reported success), a
 * bare name goes to the current directory (bug: to the file's own), a RootDirectory is refused. NtSetInformationFile counts: a NUL
 * in the counted name is an error (bug: "there<NUL>ev" replaced the file "there").
 * Recorded on Windows 11 26100, x64 = x86: sweep205 rename.* (names: part BN of RUN16-ANSWERS.md), sweep194 rename.* (nul_places and
 * counted: part BG; its bare names ran with the current directory on another drive, 0/17, that they succeed on one drive follows from sweep205),
 * sweep116 devnames.*.FileRenameInfo (devices). Not recorded: edge, our own promise for a name without an end, and streams, letter_case.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "abi32.h"

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define SEED 0x13572468u
#define INVALID_NAME ((LONG)0xC0000033)

typedef struct { DWORD Flags; HANDLE Root; ULONG Length; WCHAR Name[1]; } Ren;
#define NAME_AT ((DWORD)FIELD_OFFSET(Ren, Name))
_Static_assert(FIELD_OFFSET(Ren, Name) == 2 * sizeof(void *) + 4, "FILE_RENAME_INFO");
typedef struct { union { LONG Status; void *P; } u; ULONG_PTR Information; } IOSB;
static LONG (WINAPI *pNtSet)(HANDLE, IOSB *, void *, ULONG, int);
static BOOLEAN (WINAPI *pLong)(void);

static WCHAR D[MAX_PATH], E[MAX_PATH];   /* the file's directory and the current one */
static BYTE B[4000];
#define R ((Ren *)B)

static const WCHAR *in(const WCHAR *dir, const WCHAR *leaf)
{
    static WCHAR p[8][MAX_PATH + 8]; static int i;
    WCHAR *r = p[i++ & 7];
    _snwprintf(r, MAX_PATH + 8, L"\\\\?\\%ls\\%ls", dir, leaf);
    return r;
}
static void put(const WCHAR *p, const char *text)
{
    DWORD n; HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL), "%ls: %lu", p, GetLastError());
    CloseHandle(f);
}
static BOOL holds(const WCHAR *p, const char *text)
{
    char b[32] = ""; DWORD n = 0; HANDLE f = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    BOOL ok = f != INVALID_HANDLE_VALUE && ReadFile(f, b, sizeof b - 1, &n, NULL) && !strcmp(b, text);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return ok;
}
/* the names in dir in alphabetical order, each with a space before it; and away with them */
static const char *list(const WCHAR *dir, BOOL empty_it)
{
    static char o[2][200]; static int k;
    char name[5][32], *s = o[k++ & 1]; int n = 0; WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(in(dir, L"*"), &fd);
    *s = 0;
    if (h == INVALID_HANDLE_VALUE) return s;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        snprintf(name[n++], sizeof name[0], "%.30ls", fd.cFileName);
        if (empty_it) { SetFileAttributesW(in(dir, fd.cFileName), FILE_ATTRIBUTE_NORMAL); CHECK(DeleteFileW(in(dir, fd.cFileName)), "%ls: %lu", fd.cFileName, GetLastError()); }
    } while (n < 5 && FindNextFileW(h, &fd));
    FindClose(h);
    qsort(name, (size_t)n, sizeof name[0], (int (*)(const void *, const void *))strcmp);
    for (int i = 0; i < n; i++) { strcat(s, " "); strcat(s, name[i]); }
    return s;
}
/* D holds the file "old" and nothing else, E is empty, B is zero */
static HANDLE fresh(DWORD access)
{
    list(D, TRUE); list(E, TRUE);
    put(in(D, L"old"), "old text");
    memset(B, 0, sizeof B);
    HANDLE h = CreateFileW(in(D, L"old"), access | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%lu", GetLastError());
    return h;
}
/* the call through h, which it closes: error err (0: success, the last error stays), then these names in D and E */
static void row(int line, const char *what, HANDLE h, int cls, void *b, DWORD size, DWORD err, const char *in_d, const char *in_e)
{
    SetLastError(SEED);
    BOOL r = SetFileInformationByHandle(h, cls, b, size); DWORD e = GetLastError();
    CloseHandle(h);
    const char *d = list(D, FALSE), *c = list(E, FALSE);
    if (r == !err && e == (err ? err : SEED) && !strcmp(d, in_d) && !strcmp(c, in_e)) return;
    printf("FAIL line %d: class %d, %s: %d/%lu, \"%s\", \"%s\"; Windows: %d/%lu, \"%s\", \"%s\"\n", line, cls, what, r, e, d, c, !err, err ? err : (DWORD)SEED, in_d, in_e);
    g_fail++;
}
#define ROW(...) row(__LINE__, __VA_ARGS__)

static void names(int cls)
{
    static const struct { const char *n; int len, size; } c[] = {   /* bytes against the name "newname"; size: more than up to the NUL, -1000: the bare struct */
        { "exact", 14, 0 }, { "with the NUL", 16, 0 }, { "shorter", 6, 0 }, { "count of characters", 7, 0 }, { "0", 0, 0 }, { "FFFFFFFE", -2, 0 },
        { "longer than the buffer", 400, 0 }, { "exact, size ends before the NUL", 14, -2 }, { "exact, size of the struct alone", 14, -1000 },
        { "exact, size with the text behind", 14, 14 }, { "0, size of the struct alone", 0, -1000 } };
    static const char *const form[] = { "full path", "bare name", "bare name and RootDirectory", "dot slash", "NT path" };
    for (int f = 0; f < 5; f++) for (int i = 0; i < (f ? 5 : 11); i++) {
        WCHAR t[MAX_PATH + 8]; char what[100]; HANDLE h = fresh(DELETE | GENERIC_READ), dir = NULL;
        if (f == 2) R->Root = dir = CreateFileW(D, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_ADD_FILE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(dir != INVALID_HANDLE_VALUE);
        _snwprintf(t, MAX_PATH + 8, f == 0 ? L"%ls\\newname" : f == 4 ? L"\\??\\%ls\\newname" : f == 3 ? L".\\newname" : L"newname", D);
        int n = (int)wcslen(t);
        memcpy(R->Name, t, (size_t)n * 2); memcpy(R->Name + n + 1, L"behind", 14);
        R->Length = c[i].len == -2 ? 0xFFFFFFFE : c[i].len == 7 ? (ULONG)n : c[i].len ? (ULONG)(c[i].len + 2 * (n - 7)) : 0;
        DWORD size = c[i].size == -1000 ? (DWORD)sizeof(Ren) : NAME_AT + (DWORD)(n + 1) * 2 + (DWORD)c[i].size;
        snprintf(what, sizeof what, "%s, FileNameLength %s", form[f], c[i].n);
        if (f == 2) ROW(what, h, cls, B, size, ERROR_INVALID_PARAMETER, " old", "");
        else ROW(what, h, cls, B, size, 0, f == 0 || f == 4 ? " newname" : "", f == 0 || f == 4 ? "" : " newname");
        if (dir) CloseHandle(dir);
    }
}
static void nul_places(int cls)
{
    /* 206 was recorded in a program that is not long path aware; one that is gets as far as the 1000 characters in one part: 123 */
    DWORD endless = pLong && pLong() ? ERROR_INVALID_NAME : ERROR_FILENAME_EXCED_RANGE;
    for (int full = 0; full < 2; full++) {
        WCHAR pre[MAX_PATH] = L""; HANDLE h; int n = 0;
        if (full) n = _snwprintf(pre, MAX_PATH, L"%ls\\", D);
#define NAME(text, count) (h = fresh(DELETE | GENERIC_READ), memset(R->Name, 0xCC, 2000), memcpy(R->Name, pre, (size_t)n * 2), memcpy(R->Name + n, text, (count) * 2), R->Length = (ULONG)(n + (count)) * 2)
        DWORD size = NAME_AT + (DWORD)(n + 8) * 2;
        NAME(L"new\0name", 8); ROW("NUL in the middle", h, cls, B, size, 0, full ? " new" : "", full ? "" : " new");
        NAME(L"newname", 8); ROW("NUL last", h, cls, B, size, 0, full ? " newname" : "", full ? "" : " newname");
        NAME(L"\0name", 5); ROW("NUL first", h, cls, B, size, full ? ERROR_ALREADY_EXISTS : ERROR_INVALID_NAME, " old", "");   /* the directory itself, no name */
        NAME(L"newname", 7); ROW("no NUL", h, cls, B, size, endless, " old", "");
        NAME(L"newname", 7); R->Length = 0; ROW("no NUL, FileNameLength 0", h, cls, B, size, endless, " old", "");
    }
    static union { Ren r; WCHAR w[40000]; } big;   /* more than a UNICODE_STRING holds, for every program */
    HANDLE h = fresh(DELETE);
    for (int i = NAME_AT / 2; i < 39999; i++) big.w[i] = i % 100 ? 'a' : '\\';
    big.r.Length = 14;
    ROW("a name of nearly 40,000 characters", h, cls, &big, sizeof(Ren), ERROR_FILENAME_EXCED_RANGE, " old", "");
}
/* the last page of a region that may be read ends with the name */
static void edge(int cls)
{
    BYTE *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); DWORD old, size; WCHAR t[MAX_PATH];
    CHECK(p && VirtualProtect(p + 0x2000, 0x1000, PAGE_NOACCESS, &old));
    int n = _snwprintf(t, MAX_PATH, L"%ls\\newname", D);
    while ((n + 1) % 4 != 2) t[n++] = 'x';   /* the structure stays aligned */
    t[n] = 0;
    char leaf[40]; snprintf(leaf, sizeof leaf, " %ls", wcsrchr(t, '\\') + 1);
    size = NAME_AT + (DWORD)(n + 1) * 2;
    Ren *r = (Ren *)(p + 0x2000 - size);
    const ULONG len[] = { (ULONG)n * 2, (ULONG)n, 0, 0xFFFFFFFE };
    for (int i = 0; i < 4; i++) {
        HANDLE h = fresh(DELETE);
        memset(r, 0, NAME_AT); r->Length = len[i]; memcpy(r->Name, t, (size_t)(n + 1) * 2);
        ROW("the page ends with the NUL", h, cls, r, i & 1 ? size : (DWORD)sizeof(Ren), 0, leaf, "");
        h = fresh(DELETE);
        r->Name[n] = 'x';
        ROW("the page ends without a NUL", h, cls, r, i & 1 ? size : (DWORD)sizeof(Ren), ERROR_NOACCESS, " old", "");
    }
    VirtualFree(p, 0, MEM_RELEASE);
}
/* a rename that fails leaves both files as they were, one that replaces puts the content there: the number of characters as FileNameLength */
static void both_files(int cls)
{
    static const struct { const char *n; DWORD access, flags, attr, err; const WCHAR *to; } c[] = {
        { "the name is taken", DELETE, 0, FILE_ATTRIBUTE_NORMAL, ERROR_ALREADY_EXISTS, L"there" }, { "the target is read-only", DELETE, 1, FILE_ATTRIBUTE_READONLY, ERROR_ACCESS_DENIED, L"there" },
        { "the handle has no DELETE", GENERIC_READ, 1, FILE_ATTRIBUTE_NORMAL, ERROR_ACCESS_DENIED, L"there" }, { "no such folder", DELETE, 1, FILE_ATTRIBUTE_NORMAL, ERROR_PATH_NOT_FOUND, L"none\\there" },
        { "replaced", DELETE, 1, FILE_ATTRIBUTE_NORMAL, 0, L"there" } };
    for (int i = 0; i < 5; i++) {
        HANDLE h = fresh(c[i].access);
        put(in(D, L"there"), "there text");
        SetFileAttributesW(in(D, L"there"), c[i].attr);
        R->Flags = c[i].flags; R->Length = (ULONG)_snwprintf(R->Name, MAX_PATH, L"%ls\\%ls", D, c[i].to);
        ROW(c[i].n, h, cls, B, NAME_AT + (R->Length + 1) * 2, c[i].err, c[i].err ? " old there" : " there", "");
        CHECK(holds(in(D, L"there"), c[i].err ? "there text" : "old text"), "class %d, %s", cls, c[i].n);
        CHECK(!c[i].err || holds(in(D, L"old"), "old text"), "class %d, %s", cls, c[i].n);
    }
}
/* NtSetInformationFile: classes 10 and 65 rename, 11 makes a link */
static void counted(int cls)
{
    static const struct { const char *n; const WCHAR *t; int text, len; LONG st; const char *in_d; } c[] = {
        { "NUL in the middle", L"there\0ev", 8, 16, INVALID_NAME, " old there" }, { "NUL last", L"there", 6, 12, INVALID_NAME, " old there" },
        { "NUL first", L"\0there", 6, 12, INVALID_NAME, " old there" }, { "NUL and text behind, all counted", L"new\0abcd", 8, 14, INVALID_NAME, " old there" },
        { "shorter than the text", L"newname", 7, 6, 0, NULL }, { "odd", L"newname", 7, 7, (LONG)0xC000000D, " old there" }, { "0", L"newname", 7, 0, (LONG)0xC000000D, " old there" } };
    for (int full = 0; full < 2; full++) for (int i = 0; i < 7; i++) {
        HANDLE h = fresh(DELETE | GENERIC_READ | FILE_WRITE_ATTRIBUTES); IOSB io; int n = 0;
        put(in(D, L"there"), "there text");
        if (full) n = _snwprintf(R->Name, MAX_PATH, L"\\??\\%ls\\", D);
        memcpy(R->Name + n, c[i].t, (size_t)c[i].text * 2);
        R->Flags = 1; R->Length = c[i].len ? (ULONG)(c[i].len + 2 * n) : 0;
        LONG st = pNtSet(h, &io, B, NAME_AT + (ULONG)(n + 12) * 2, cls);
        CloseHandle(h);
        const char *d = list(D, FALSE), *want = c[i].in_d ? c[i].in_d : cls == 11 ? " new old there" : " new there";
        CHECK(st == c[i].st && !strcmp(d, want) && !*list(E, FALSE), "class %d, %s, %s: %08lX, \"%s\"", cls, full ? "full path" : "name alone", c[i].n, st, d);
        CHECK(holds(in(D, L"there"), "there text"), "class %d, %s, %s", cls, full ? "full path" : "name alone", c[i].n);
    }
}
static void devices(void)
{
    static const struct { const WCHAR *pre, *n; DWORD err; } c[] = { { L"", L"nul", 17 }, { L"", L"conin$", 17 }, { L"", L"con", 87 }, { L"", L"aux", 2 }, { L"", L"com1", 2 }, { L"", L"lpt1", 2 }, { L"", L"nul.txt", 0 },
        { L"", L"com0", 0 }, { L"%ls\\", L"nul", 17 }, { L"%ls\\", L"con", 0 }, { L"%ls\\", L"com1", 0 }, { L"\\\\?\\%ls\\", L"nul", 0 },
        { L"", L"\\??\\PhysicalDrive0", 3 } };   /* (this one is not recorded: a device without a recording stays what it was) */
    for (int i = 0; i < 13; i++) {
        HANDLE h = fresh(DELETE); char what[40], leaf[20]; WCHAR *t = R->Name;
        int n = _snwprintf(t, MAX_PATH, c[i].pre, D);
        wcscpy(t + n, c[i].n); R->Length = (ULONG)wcslen(t) * 2;
        snprintf(what, sizeof what, "device %ls%ls", c[i].pre, c[i].n); snprintf(leaf, sizeof leaf, " %ls", c[i].n);
        ROW(what, h, FileRenameInfo, B, NAME_AT + R->Length + 2, c[i].err, c[i].err ? " old" : n ? leaf : "", c[i].err || n ? "" : leaf);
    }
}
/* one rename or link of D\\old to t: SetFileInformationByHandle for the classes 3 and 22, else NtSetInformationFile; how 1, 2, 3: MoveFileEx, CreateHardLink, ReplaceFile
 * with t as the backup. TRUE: the call reports success */
static BOOL change(HANDLE h, int cls, const WCHAR *t, const char **api, DWORD *err)
{
    static const char *const an[] = { "MoveFileEx", "CreateHardLink", "ReplaceFile with a backup" };
    IOSB io; LONG st;
    memset(B, 0, sizeof B);
    R->Flags = 1; R->Length = (ULONG)wcslen(t) * 2; wcscpy(R->Name, t);
    SetLastError(0);
    if (cls < 0) {
        const WCHAR *old = in(D, L"old");
        BOOL r = cls == -1 ? MoveFileExW(old, t, MOVEFILE_REPLACE_EXISTING) : cls == -2 ? CreateHardLinkW(t, old, NULL) : ReplaceFileW(old, in(D, L"there"), t, 0, NULL, NULL);
        *api = an[-cls - 1]; *err = GetLastError();
        return r;
    }
    *api = cls == 3 || cls == 22 ? "SetFileInformationByHandle" : "NtSetInformationFile";
    if (cls == 3 || cls == 22) { BOOL r = SetFileInformationByHandle(h, cls, B, NAME_AT + R->Length + 2); *err = GetLastError(); return r; }
    st = pNtSet(h, &io, B, NAME_AT + R->Length, cls); *err = (DWORD)st;
    return st >= 0;
}
/* A stream is no new name for a file (bug, DATA LOSS: "there:x" reported success and the whole file became a stream of "there", ":x" a host
 * file that no name reaches). What Windows answers is question 235, for ":x" on the stream of the handle too: until then the call
 * fails and nothing changes. */
static void streams(int cls)
{
    static const WCHAR *const n[] = { L"there:x", L"old:x", L"new:x", L"there:x:$DATA", L"there::$DATA", L"new::$DATA", L":x", L"n?w" };   /* n?w: sweep113 rename.*.bad_character */
    for (int full = 0; full < 2; full++) for (int i = 0; i < 8; i++) {
        const char *api; DWORD err; WCHAR t[MAX_PATH + 8] = L""; HANDLE h = cls < 0 ? (CloseHandle(fresh(GENERIC_READ)), NULL) : fresh(DELETE | GENERIC_READ | FILE_WRITE_ATTRIBUTES);
        put(in(D, L"there"), "there text");
        if (full) _snwprintf(t, MAX_PATH, cls == 10 || cls == 65 || cls == 11 || cls == 72 ? L"\\??\\%ls\\" : L"%ls\\", D);
        wcscat(t, n[i]);
        BOOL r = change(h, cls, t, &api, &err);
        if (h) CloseHandle(h);
        const char *d = list(D, FALSE), *e = list(E, FALSE);
        CHECK(!r && err && !strcmp(d, " old there") && !*e, "%s, class %d, %s\"%ls\": success %d (%lX), \"%s\", \"%s\"", api, cls, full ? "full path, " : "", n[i], r, err, d, e);
        CHECK(holds(in(D, L"old"), "old text") && holds(in(D, L"there"), "there text"), "%s, class %d, \"%ls\"", api, cls, n[i]);
        for (int k = 0; k < 6; k++) {
            const WCHAR *s = in(k & 1 ? E : D, k < 2 ? L"there:x" : k < 4 ? L"old:x" : L"new:x");
            if (GetFileAttributesW(s) == INVALID_FILE_ATTRIBUTES) continue;
            CHECK(0, "%s, class %d, %s\"%ls\": %ls is there", api, cls, full ? "full path, " : "", n[i], wcsrchr(s, '\\') + 1);
            DeleteFileW(s);
        }
    }
}
/* A new name that differs in its case only is a new name (bug: success, and the file kept its old one), and one that replaces a file is
 * there as it was written; both as MoveFileEx, which is the same call on Windows. */
static void letter_case(int cls)
{
    static const struct { const WCHAR *to; DWORD access; const char *in_d, *text; } c[] = { { L"OLD", DELETE, " OLD there", "there text" }, { L"oLd", DELETE, " oLd there", "there text" },
        { L"old", DELETE, " old there", "there text" }, { L"OLD", GENERIC_READ, " old there", "there text" }, { L"THERE", DELETE, " THERE", "old text" } };
    for (int full = 0; full < 2; full++) for (int i = 0; i < 5; i++) {
        struct { DWORD n; WCHAR s[MAX_PATH]; } now = { 0 };
        const char *api; DWORD err; WCHAR t[MAX_PATH + 8] = L""; HANDLE h = fresh(c[i].access | FILE_READ_ATTRIBUTES);
        put(in(D, L"there"), "there text");
        if (full) _snwprintf(t, MAX_PATH, cls == 10 || cls == 65 ? L"\\??\\%ls\\" : L"%ls\\", D);
        wcscat(t, c[i].to);
        BOOL r = change(h, cls, t, &api, &err);
        CHECK(GetFileInformationByHandleEx(h, FileNameInfo, &now, sizeof now - 2), "%lu", GetLastError());
        CloseHandle(h);
        const char *d = list(D, FALSE);
        CHECK(r == (c[i].access == DELETE) && !strcmp(d, c[i].in_d) && !*list(E, FALSE), "%s, class %d, %s\"%ls\": success %d (%lX), \"%s\"", api, cls, full ? "full path, " : "", c[i].to, r, err, d);
        CHECK(now.n && !wcscmp(wcsrchr(now.s, '\\') + 1, r ? c[i].to : L"old"), "%s, class %d, \"%ls\": the handle's name is %ls", api, cls, c[i].to, now.s);
        CHECK(holds(in(D, L"there"), c[i].text) && (i == 4 || holds(in(D, L"old"), "old text")), "%s, class %d, \"%ls\"", api, cls, c[i].to);
    }
}
/* the same for a letter that is not ASCII; the classes 11 and 72 replace a file by a link (bug: it kept the case of the old name) */
static void other_letters(int cls)
{
    BOOL link = cls == 11 || cls == 72; const char *api; DWORD err; WIN32_FIND_DATAW fd = { 0 }; WCHAR t[MAX_PATH + 8];
    CloseHandle(fresh(GENERIC_READ));
    put(in(D, L"\u00e4a"), "there text");
    HANDLE h = CreateFileW(in(D, link ? L"old" : L"\u00e4a"), DELETE | GENERIC_READ | FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL);
    _snwprintf(t, MAX_PATH, cls == 3 || cls == 22 ? L"%ls\\\u00c4a" : L"\\??\\%ls\\\u00c4a", D);
    BOOL r = change(h, cls, t, &api, &err);
    CloseHandle(h);
    FindClose(FindFirstFileW(in(D, L"\u00c4a"), &fd));
    CHECK(r && fd.cFileName[0] == 0xC4 && holds(in(D, L"\u00c4a"), link ? "old text" : "there text"), "%s, class %d: success %d (%lX), the name is %04X", api, cls, r, err, fd.cFileName[0]);
}

int main(int argc, char **argv)   /* argument: the folder to work in instead of the temporary one (rename_casefold.sh) */
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], cwd[MAX_PATH];
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtSet = (void *)GetProcAddress(nt, "NtSetInformationFile"); pLong = (void *)GetProcAddress(nt, "RtlAreLongPathsEnabled");
    if (argc < 2 || !MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, tmp, MAX_PATH)) GetTempPathW(MAX_PATH, tmp);
    _snwprintf(base, MAX_PATH, L"%lsrh1440_%lu", tmp, GetCurrentProcessId());
    _snwprintf(D, MAX_PATH, L"%ls\\d", base); _snwprintf(E, MAX_PATH, L"%ls\\e", base);
    if (!CreateDirectoryW(base, NULL) || !CreateDirectoryW(D, NULL) || !CreateDirectoryW(E, NULL)) { printf("FAIL: no folder %ls (%lu)\n", base, GetLastError()); return 1; }
    GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(SetCurrentDirectoryW(E));
    for (int cls = FileRenameInfo; cls <= 22; cls += 22 - FileRenameInfo) { names(cls); nul_places(cls); edge(cls); both_files(cls); }   /* 22: FileRenameInfoEx */
    counted(10); counted(65); counted(11);
    devices();
    static const int all[] = { 3, 22, 10, 65, 11, 72, -1, -2, -3 };
    for (int i = 0; i < 9; i++) streams(all[i]);
    CHECK(SetCurrentDirectoryW(D));   /* a bare name means the same folder for both calls */
    for (int i = 0; i < 4; i++) letter_case(all[i]);
    for (int i = 0; i < 6; i++) other_letters(all[i]);
    SetCurrentDirectoryW(cwd);
    list(D, TRUE); list(E, TRUE);
    CHECK(RemoveDirectoryW(D) && RemoveDirectoryW(E) && RemoveDirectoryW(base), "%lu", GetLastError());
    if (g_fail) { printf("test_rename_handle_1440: %d failures\n", g_fail); return 1; }
    printf("TEST_RENAME_HANDLE_1440 OK\n");
    return 0;
}
