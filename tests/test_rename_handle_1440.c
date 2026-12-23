/*
 * SetFileInformationByHandle(FileRenameInfo, FileRenameInfoEx): the new name ends at its NUL, FileNameLength and the size of the
 * buffer do not count (bug: the number of characters as FileNameLength moved the file to half of its path and reported success), a
 * bare name goes to the current directory (bug: to the file's own), a RootDirectory is refused. NtSetInformationFile counts: a NUL
 * in the counted name is an error (bug: "there<NUL>ev" replaced the file "there").
 * Recorded on Windows 11 26100, x64 = x86: sweep205 rename.* (names: part BN of RUN16-ANSWERS.md), sweep194 rename.* (nul_places and
 * counted: part BG; its bare names ran with the current directory on another drive, 0/17, that they succeed on one drive follows from sweep205),
 * sweep116 devnames.*.FileRenameInfo (devices). Not recorded: edge, our own promise for a name without an end, and everything from streams on:
 * streams, letter_case (question 235), other_letters, streams_stay, transacted, replace_far. They say what must hold in any case: no file is lost.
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
static HANDLE (WINAPI *pCreateTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, WCHAR *);
static BOOL (WINAPI *pCommitTx)(HANDLE);
static BOOL (WINAPI *pMoveTx)(const WCHAR *, const WCHAR *, void *, void *, DWORD, HANDLE);
static UINT (WINAPI *pMmioRename)(const WCHAR *, const WCHAR *, const void *, DWORD);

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
/* one rename or link of D\\old (from) to t: SetFileInformationByHandle for the classes 3 and 22, else NtSetInformationFile; below 0: MoveFileEx, CreateHardLink,
 * ReplaceFile with t as the backup, MoveFileTransacted and the commit, mmioRename, CreateSymbolicLink. TRUE: the call reports success */
static const WCHAR *from = L"old";
static BOOL change(HANDLE h, int cls, const WCHAR *t, const char **api, DWORD *err)
{
    static const char *const an[] = { "MoveFileEx", "CreateHardLink", "ReplaceFile with a backup", "MoveFileTransacted", "mmioRename", "CreateSymbolicLink" };
    IOSB io; LONG st;
    memset(B, 0, sizeof B);
    R->Flags = 1; R->Length = (ULONG)wcslen(t) * 2; wcscpy(R->Name, t);
    SetLastError(0);
    if (cls < 0) {
        const WCHAR *old = in(D, from);
        *api = an[-cls - 1];
        if (cls == -4) {
            HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
            BOOL r = pMoveTx(old, t, NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx); *err = GetLastError();
            CHECK(pCommitTx(tx), "%lu", GetLastError());
            CloseHandle(tx);
            return r;
        }
        if (cls == -5) return !(*err = pMmioRename(old, t, NULL, 0));
        if (cls == -6) { BOOL r = CreateSymbolicLinkW(t, old, 2 /* ALLOW_UNPRIVILEGED_CREATE */); *err = GetLastError(); return r; }
        BOOL r = cls == -1 ? MoveFileExW(old, t, MOVEFILE_REPLACE_EXISTING) : cls == -2 ? CreateHardLinkW(t, old, NULL) : ReplaceFileW(old, in(D, L"there"), t, 0, NULL, NULL);
        *err = GetLastError();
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
    static const WCHAR *const n[] = { L"there:x", L"old:x", L"new:x", L"there:x:$DATA", L"there::$DATA", L"new::$DATA", L":x", L"n?w", L"1:x" };   /* n?w: sweep113 rename.*.bad_character; 1:x is no drive */
    for (int full = 0; full < 2; full++) for (int i = 0; i < 9; i++) {
        const char *api; DWORD err; WCHAR t[MAX_PATH + 8] = L""; HANDLE h = cls < 0 ? (CloseHandle(fresh(GENERIC_READ)), NULL) : fresh(DELETE | GENERIC_READ | FILE_WRITE_ATTRIBUTES);
        put(in(D, L"there"), "there text");
        if (full) _snwprintf(t, MAX_PATH, cls == 10 || cls == 65 || cls == 11 || cls == 72 ? L"\\??\\%ls\\" : L"%ls\\", D);
        wcscat(t, n[i]);
        BOOL r = change(h, cls, t, &api, &err);
        if (h) CloseHandle(h);
        const char *d = list(D, FALSE), *e = list(E, FALSE);
        CHECK(!r && err && !strcmp(d, " old there") && !*e, "%s, class %d, %s\"%ls\": success %d (%lX), \"%s\", \"%s\"", api, cls, full ? "full path, " : "", n[i], r, err, d, e);
        CHECK(holds(in(D, L"old"), "old text") && holds(in(D, L"there"), "there text"), "%s, class %d, \"%ls\"", api, cls, n[i]);
        for (int k = 0; k < 8; k++) {
            const WCHAR *s = in(k & 1 ? E : D, k < 2 ? L"there:x" : k < 4 ? L"old:x" : k < 6 ? L"new:x" : L"1:x");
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
        BOOL r = change(h, cls, t, &api, &err), ok = cls == -5 ? i < 4 : cls < 0 || c[i].access == DELETE;   /* (below 0: not through h; mmioRename does not replace) */
        const char *in_d = cls < 0 && i == 3 ? " OLD there" : ok ? c[i].in_d : " old there", *text = ok ? c[i].text : "there text";
        CHECK(GetFileInformationByHandleEx(h, FileNameInfo, &now, sizeof now - 2), "%lu", GetLastError());
        CloseHandle(h);
        const char *d = list(D, FALSE);
        CHECK(r == ok && !strcmp(d, in_d) && !*list(E, FALSE), "%s, class %d, %s\"%ls\": success %d (%lX), \"%s\"", api, cls, full ? "full path, " : "", c[i].to, r, err, d);
        CHECK(cls == -4 || (now.n && !wcscmp(wcsrchr(now.s, '\\') + 1, r ? c[i].to : L"old")), "%s, class %d, \"%ls\": the handle's name is %ls", api, cls, c[i].to, now.s);
        CHECK(holds(in(D, L"there"), text) && ((ok && i == 4) || holds(in(D, L"old"), "old text")), "%s, class %d, \"%ls\"", api, cls, c[i].to);
    }
}
/* the same for letters that are not ASCII, for a file and a folder: the case of a letter, one whose other case has another length in UTF-8, and two
 * spellings that only a host folder which ignores case takes for one name (bug: there the only entry was unlinked, success reported). The classes 11
 * and 72 replace a file by a link (bug: it kept the case of the old name, there also when the handle did not share DELETE). */
static void other_letters(int cls)
{
    static const WCHAR *const p[][2] = { { L"\u00e4a", L"\u00c4a" }, { L"\u2c65x", L"\u023ax" }, { L"stra\u00dfe", L"strasse" }, { L"\u00e9x", L"e\u0301x" } };
    BOOL link = cls == 11 || cls == 72;
    for (int v = 0; v < 2; v++) for (int i = 0; i < 4; i++) {
        const BOOL dir = v && !link; const DWORD share = v && link ? 3 : 7;
        const char *api; DWORD err; WIN32_FIND_DATAW fd = { 0 }; WCHAR t[MAX_PATH + 8]; int n = 0;
        CloseHandle(fresh(GENERIC_READ));
        if (dir) CHECK(CreateDirectoryW(in(D, p[i][0]), NULL), "%lu", GetLastError()); else put(in(D, p[i][0]), "there text");
        HANDLE h = CreateFileW(in(D, link ? L"old" : p[i][0]), DELETE | GENERIC_READ | FILE_WRITE_ATTRIBUTES, share, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        _snwprintf(t, MAX_PATH, cls < 0 || cls == 3 || cls == 22 ? L"%ls\\%ls" : L"\\??\\%ls\\%ls", D, p[i][1]);
        from = p[i][0];
        BOOL r = change(h, cls, t, &api, &err);
        from = L"old";
        CloseHandle(h);
        FindClose(FindFirstFileW(in(D, p[i][1]), &fd));
        CHECK(r && !wcscmp(fd.cFileName, p[i][1]) && (dir || holds(in(D, p[i][1]), link ? "old text" : "there text")), "%s, class %d, %s %d (share %lu): success %d (%lX), the name is %04X %04X",
              api, cls, dir ? "folder" : "file", i, share, r, err, fd.cFileName[0], fd.cFileName[1]);
        if (dir) RemoveDirectoryW(in(D, fd.cFileName));
        h = FindFirstFileW(in(D, L"*"), &fd);
        do n++; while (FindNextFileW(h, &fd));
        FindClose(h);
        CHECK(link || n == 4 - dir, "%s, class %d, %s %d: %d names", api, cls, dir ? "folder" : "file", i, n);   /* with . and .. */
    }
}
/* the streams of a file are found after its name got another case, and go with the file (bug: neither); a stream's name knows no case, in any letter */
static void streams_stay(int cls)
{
    const char *api; DWORD err; WCHAR t[MAX_PATH + 8]; WIN32_FIND_STREAM_DATA sd; int n = 0;
    HANDLE h = fresh(DELETE | FILE_READ_ATTRIBUTES);
    put(in(D, L"old:s"), "stream text"); put(in(D, L"old:\u00e4"), "other text");
    _snwprintf(t, MAX_PATH, cls == 10 ? L"\\??\\%ls\\OLD" : L"%ls\\OLD", D);
    BOOL r = change(h, cls, t, &api, &err);
    CloseHandle(h);
    CHECK(r && holds(in(D, L"OLD:s"), "stream text") && holds(in(D, L"old:S"), "stream text") && holds(in(D, L"OLD:\u00c4"), "other text"), "%s, class %d: success %d (%lX)", api, cls, r, err);
    h = FindFirstStreamW(in(D, L"OLD"), FindStreamInfoStandard, &sd, 0);
    if (h != INVALID_HANDLE_VALUE) { do n++; while (FindNextStreamW(h, &sd)); FindClose(h); }
    CHECK(n == 3, "%s, class %d: %d streams", api, cls, n);
    CHECK(DeleteFileW(in(D, L"OLD")), "%lu", GetLastError());
    put(in(D, L"old"), "old text");
    CHECK(GetFileAttributesW(in(D, L"old:s")) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(in(D, L"old:\u00c4")) == INVALID_FILE_ATTRIBUTES, "%s, class %d: a new file has the streams of a deleted one", api, cls);
}
static BOOL other_puts(const WCHAR *p)   /* another program: Windows does not let it have the name (question 215) */
{
    WCHAR own[MAX_PATH], cmd[MAX_PATH * 3]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 }; DWORD e = 1;
    GetModuleFileNameW(NULL, own, MAX_PATH);
    _snwprintf(cmd, MAX_PATH * 3, L"\"%ls\" put \"%ls\"", own, p);
    CHECK(CreateProcessW(own, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && !WaitForSingleObject(pi.hProcess, 10000) && GetExitCodeProcess(pi.hProcess, &e), "%lu", GetLastError());
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return !e;
}
/* A commit that cannot place a file fails and leaves every file as it was (bug, DATA LOSS: the source was deleted, the copy too), and the next one does
 * all of it. Moves can form a circle. */
static void transacted(void)
{
    for (int late = 0; late < 2; late++) {
        HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL); const char *d;
        CloseHandle(fresh(GENERIC_READ));
        put(in(D, L"there"), "there text"); put(in(D, L"free"), "free text");
        CHECK(pMoveTx(in(D, L"old"), in(D, L"new"), NULL, NULL, 0, tx) && pMoveTx(in(D, L"there"), in(D, L"old"), NULL, NULL, 0, tx) && pMoveTx(in(D, L"free"), in(D, L"gone"), NULL, NULL, 0, tx), "%lu", GetLastError());
        if (!late) CHECK(pMoveTx(in(D, L"new"), in(D, L"there"), NULL, NULL, 0, tx), "%lu", GetLastError());   /* old and there change places */
        else if (other_puts(in(D, L"new"))) {
            CHECK(!pCommitTx(tx) && GetLastError(), "%lu", GetLastError());
            CHECK(holds(in(D, L"old"), "old text") && holds(in(D, L"there"), "there text") && holds(in(D, L"free"), "free text") && holds(in(D, L"new"), "late text"), "after the failed commit");
            CHECK(GetFileAttributesW(in(D, L"gone")) == INVALID_FILE_ATTRIBUTES && DeleteFileW(in(D, L"new")), "%lu", GetLastError());
        }
        CHECK(pCommitTx(tx), "%lu", GetLastError());
        CloseHandle(tx);
        d = list(D, FALSE);
        CHECK(!strcmp(d, late ? " gone new old" : " gone old there") && holds(in(D, L"gone"), "free text") && holds(in(D, L"old"), "there text") && holds(in(D, late ? L"new" : L"there"), "old text"), "late %d: \"%s\"", late, d);
    }
}
/* the replacement cannot be moved, it is on another file system: the replaced file keeps its name (bug: it was there only under the name of the backup) */
static void replace_far(void)
{
    static const WCHAR far_[] = L"Z:\\dev\\shm\\rh1440";
    if (GetFileAttributesW(L"Z:\\dev\\shm") == INVALID_FILE_ATTRIBUTES) return;   /* Windows */
    CloseHandle(fresh(GENERIC_READ));
    put(far_, "far text");
    BOOL r = ReplaceFileW(in(D, L"old"), far_, in(D, L"bak"), 0, NULL, NULL);
    DWORD e = GetLastError(); const char *d = list(D, FALSE);
    if (r) CHECK(holds(in(D, L"old"), "far text") && holds(in(D, L"bak"), "old text"), "\"%s\"", d);   /* (one file system) */
    else CHECK(e && !strcmp(d, " old") && holds(in(D, L"old"), "old text") && holds(far_, "far text"), "%lu, \"%s\"", e, d);
    DeleteFileW(far_);
}

int main(int argc, char **argv)   /* argument: the folder to work in instead of the temporary one (rename_casefold.sh) */
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], cwd[MAX_PATH];
    if (argc == 3 && !strcmp(argv[1], "put")) {   /* other_puts */
        HANDLE f = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); DWORD n;
        return f == INVALID_HANDLE_VALUE || !WriteFile(f, "late text", 9, &n, NULL) || !CloseHandle(f);
    }
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    pCreateTx = (void *)GetProcAddress(ktm, "CreateTransaction"); pCommitTx = (void *)GetProcAddress(ktm, "CommitTransaction");
    pMoveTx = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "MoveFileTransactedW"); pMmioRename = (void *)GetProcAddress(LoadLibraryW(L"winmm.dll"), "mmioRenameW");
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
    static const int all[] = { 3, 22, 10, 65, 11, 72, -1, -2, -3, -4, -5, -6 };
    for (int i = 0; i < 12; i++) streams(all[i]);
    CHECK(SetCurrentDirectoryW(D));   /* a bare name means the same folder for both calls */
    for (int i = 0; i < 4; i++) letter_case(all[i]);
    letter_case(-1); letter_case(-4); letter_case(-5);
    for (int i = 0; i < 7; i++) other_letters(all[i]);
    other_letters(-4);
    streams_stay(3); streams_stay(10); streams_stay(-1); streams_stay(-4);
    transacted();
    replace_far();
    SetCurrentDirectoryW(cwd);
    list(D, TRUE); list(E, TRUE);
    CHECK(RemoveDirectoryW(D) && RemoveDirectoryW(E) && RemoveDirectoryW(base), "%lu", GetLastError());
    if (g_fail) { printf("test_rename_handle_1440: %d failures\n", g_fail); return 1; }
    printf("TEST_RENAME_HANDLE_1440 OK\n");
    return 0;
}
