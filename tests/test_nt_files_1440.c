/*
 * NtCreateFile and NtSetInformationFile on the file a program means, and a handle's rights. One part per run:
 *   names       a name below a folder handle or beside the renamed file stays in that folder: System32 seen by a 32-bit program (bug,
 *               DATA LOSS: SysWOW64\x was emptied), "R.E.M." beside "R.E.M" (bug, DATA LOSS: the neighbour's file was replaced)
 *   lengths     a name length of a rename or link that is no name's (Windows 11 26100: RUN18-ANSWERS.md part CU 1)
 *   global      a file through the link "Global" in \??
 *   mapped      a file with a view or a section cannot be cut (sweep116 mapped.*)
 *   rights      a handle that is closed while a call looks at it: never more rights than it had
 *   iosb        a finished NtFlushBuffersFile or NtNotifyChangeKey leaves the 4 bytes beside Status alone (x64)
 *   full DIR    space that a full disk cannot give is refused; DIR is a file system of 1 MB
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define IS(got, want) do { long g_ = (long)(got); if (g_ != (long)(want)) { printf("FAIL line %d: %s = %lx, want %lx\n", __LINE__, #got, g_, (long)(want)); fails++; } } while (0)
#define OK(c) do { if (!(c)) { printf("FAIL line %d: %s (%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define REFUSED ((LONG)0xC000000D)
#define MAPPED ((LONG)0xC0000243)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attributes; void *Sd, *Qos; } OA;
typedef struct { union { LONG Status; void *P; } u; ULONG_PTR Information; } IOSB;
typedef struct { ULONG Flags; HANDLE Root; ULONG Length; WCHAR Name[60]; } REN;
#define NAME_AT ((ULONG)FIELD_OFFSET(REN, Name))
static LONG (WINAPI *pCreate)(HANDLE *, DWORD, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
static LONG (WINAPI *pSet)(HANDLE, IOSB *, void *, ULONG, int);
static LONG (WINAPI *pDelete)(OA *);
static LONG (WINAPI *pAttrs)(OA *, void *);

static WCHAR D[MAX_PATH];   /* the test's own folder, "\\?\" form */
static const WCHAR *at(const WCHAR *dir, const WCHAR *leaf)
{
    static WCHAR p[8][MAX_PATH * 2]; static int i;
    WCHAR *r = p[i++ & 7];
    _snwprintf(r, MAX_PATH * 2, L"%ls\\%ls", dir, leaf);
    return r;
}
static void put(const WCHAR *p, const char *text)
{
    DWORD n; HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    OK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &n, NULL));
    CloseHandle(f);
}
/* the text of the file, "-" if it is not there */
static const char *text(const WCHAR *p)
{
    static char b[8][32]; static int i;
    char *r = b[i++ & 7]; DWORD n = 0; HANDLE f = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return "-";
    OK(ReadFile(f, r, 31, &n, NULL)); r[n] = 0;
    CloseHandle(f);
    return r;
}
#define HAS(p, want) do { const char *t_ = text(p); if (strcmp(t_, want)) { printf("FAIL line %d: %s holds \"%s\", want \"%s\"\n", __LINE__, #p, t_, want); fails++; } } while (0)
static HANDLE folder(const WCHAR *p)
{
    HANDLE h = CreateFileW(p, FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    OK(h != INVALID_HANDLE_VALUE);
    return h;
}
static OA *name(HANDLE root, const WCHAR *n)
{
    static US u; static OA oa;
    u.Buffer = (WCHAR *)n; u.Length = u.MaximumLength = (USHORT)(wcslen(n) * 2);
    oa.Length = sizeof oa; oa.Root = root; oa.Name = &u; oa.Attributes = 0x40;
    return &oa;
}
/* disposition 1 open, 2 make, 5 overwrite or make; the text is written if there is one */
static LONG nt_file(HANDLE root, const WCHAR *n, ULONG disposition, const char *write)
{
    HANDLE f = NULL; IOSB io; DWORD done;
    LONG st = pCreate(&f, (write ? GENERIC_WRITE : FILE_READ_ATTRIBUTES) | SYNCHRONIZE, name(root, n), &io, NULL, 0, 7, disposition, 0x20 /* SYNCHRONOUS_IO_NONALERT */, NULL, 0);
    if (st) return st;
    if (write) OK(WriteFile(f, write, (DWORD)strlen(write), &done, NULL));
    CloseHandle(f);
    return 0;
}
/* class 10 FileRenameInformation, 11 FileLinkInformation; replaces */
static LONG nt_name(const WCHAR *file, int cls, HANDLE root, const WCHAR *n)
{
    REN r; IOSB io; LONG st; HANDLE f = CreateFileW(file, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL);
    OK(f != INVALID_HANDLE_VALUE);
    memset(&r, 0, sizeof r); r.Flags = 1; r.Root = root; r.Length = (ULONG)wcslen(n) * 2; memcpy(r.Name, n, r.Length);
    st = pSet(f, &io, &r, sizeof r, cls);
    CloseHandle(f);
    return st;
}

/* what a program does below a handle of `root` happens in `dir`; `other` is the folder that must stay as it is */
static void below(const WCHAR *root, const WCHAR *dir_, const WCHAR *other_)
{
    WCHAR dir[MAX_PATH], other[MAX_PATH]; BYTE basic[40]; HANDLE h = folder(root);
    wcscpy(dir, dir_); wcscpy(other, other_);
    put(at(dir, L"x"), "here"); put(at(dir, L"gone"), "gone"); put(at(dir, L"old"), "old");
    put(at(other, L"x"), "there"); put(at(other, L"gone"), "there"); put(at(other, L"renamed"), "there"); put(at(other, L"beside"), "there"); put(at(other, L"linked"), "there");
    IS(nt_file(h, L"x", 5, "new"), 0); HAS(at(dir, L"x"), "new"); HAS(at(other, L"x"), "there");
    IS(nt_file(h, L"made", 2, "made"), 0); HAS(at(dir, L"made"), "made"); HAS(at(other, L"made"), "-");
    IS(pAttrs(name(h, L"made"), basic), 0);
    IS(nt_name(at(dir, L"old"), 10, h, L"renamed"), 0); HAS(at(dir, L"renamed"), "old"); HAS(at(other, L"renamed"), "there");
    if (!strcmp(text(at(dir, L"renamed")), "-")) put(at(dir, L"renamed"), "old");   /* (went astray: the next rows need it) */
    IS(nt_name(at(dir, L"renamed"), 10, NULL, L"beside"), 0); HAS(at(dir, L"beside"), "old"); HAS(at(other, L"beside"), "there");
    if (!strcmp(text(at(dir, L"beside")), "-")) put(at(dir, L"beside"), "old");
    IS(nt_name(at(dir, L"beside"), 11, NULL, L"linked"), 0); HAS(at(dir, L"linked"), "old"); HAS(at(dir, L"beside"), "old"); HAS(at(other, L"linked"), "there");
    IS(pDelete(name(h, L"gone")), 0); HAS(at(dir, L"gone"), "-"); HAS(at(other, L"gone"), "there");
    CloseHandle(h);
}
/* the folder with all that is in it */
static void clear(const WCHAR *dir_)
{
    WCHAR dir[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h;
    wcscpy(dir, dir_); h = FindFirstFileW(at(dir, L"*"), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(at(dir, fd.cFileName));
            else if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) clear(at(dir, fd.cFileName));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir);
}
static void names(void)
{
    static const WCHAR *const odd[] = { L"R.E.M.", L"R.E.M", L"blank ", L"blank" };
    WCHAR sys[MAX_PATH], wow[MAX_PATH], path[MAX_PATH + 40]; void *old;

    /* System32 as a 32-bit program can reach it, beside the folder it gets for "C:\windows\system32" */
    GetWindowsDirectoryW(sys, 200); wcscpy(wow, sys);
    wcscat(sys, sizeof(void *) == 4 ? L"\\sysnative\\tnf1440" : L"\\system32\\tnf1440"); wcscat(wow, L"\\SysWOW64\\tnf1440");
    OK(CreateDirectoryW(sys, NULL)); OK(CreateDirectoryW(wow, NULL));
    /* a name below a handle of sysnative stays there while the thread has redirection off, else it goes to SysWOW64: recorded,
     * q1440.root.redirection_disabled.deeper.root_is_the_subfolder_of_sysnative.* and redirection_on (test_conf_b_1440 roots) */
    if (sizeof(void *) == 4) OK(Wow64DisableWow64FsRedirection(&old));
    below(sys, sys, wow); clear(sys); clear(wow);
    if (sizeof(void *) == 4) {
        OK(Wow64RevertWow64FsRedirection(old));
        OK(CreateDirectoryW(sys, NULL)); OK(CreateDirectoryW(wow, NULL));
        below(sys, wow, sys); clear(sys); clear(wow);
    }
    OK(CreateDirectoryW(sys, NULL)); OK(CreateDirectoryW(wow, NULL));
    below(wow, wow, sys); clear(sys); clear(wow);

    for (int i = 0; i < 4; i += 2) {
        OK(CreateDirectoryW(at(D, odd[i]), NULL)); OK(CreateDirectoryW(at(D, odd[i + 1]), NULL));
        below(at(D, odd[i]), at(D, odd[i]), at(D, odd[i + 1]));
        clear(at(D, odd[i + 1]));   /* without the neighbour */
        wcscpy(path, at(D, odd[i]));
        IS(nt_name(at(path, L"x"), 10, NULL, L"alone"), 0); HAS(at(path, L"alone"), "new");
        clear(path);
    }

    /* a relative new name may name a folder, and leave its own, as before */
    OK(CreateDirectoryW(at(D, L"a"), NULL)); OK(CreateDirectoryW(at(D, L"b"), NULL)); OK(CreateDirectoryW(at(D, L"a\\sub"), NULL));
    put(at(D, L"a\\x"), "x");
    IS(nt_name(at(D, L"a\\x"), 10, NULL, L"sub\\y"), 0); HAS(at(D, L"a\\sub\\y"), "x");
    IS(nt_name(at(D, L"a\\sub\\y"), 10, NULL, L"..\\..\\b\\.\\z"), 0); HAS(at(D, L"b\\z"), "x");
    IS(nt_name(at(D, L"b\\z"), 10, NULL, L"missing\\z"), (LONG)0xC000003A); HAS(at(D, L"b\\z"), "x");
}
/* C000000D, and the IO_STATUS_BLOCK stays */
static void lengths(void)
{
    static const ULONG len[] = { 0xFFFFFFF0u, 0x80000000u, 0x7FFFFFFEu, 0x100u, 5, 0 };
    static const int classes[] = { 10, 65, 11, 72 };
    HANDLE f; REN r; IOSB io;
    put(at(D, L"z"), "x");
    f = CreateFileW(at(D, L"z"), DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL); OK(f != INVALID_HANDLE_VALUE);
    for (int c = 0; c < 4; c++) for (int i = 0; i < 6; i++) {
        memset(&r, 0, sizeof r); r.Length = len[i]; wcscpy(r.Name, L"newname");
        io.Information = 0x5A5A5A5A; io.u.P = (void *)(ULONG_PTR)0x5B5B5B5B;
        IS(pSet(f, &io, &r, NAME_AT + 14, classes[c]), REFUSED);
        OK(io.Information == 0x5A5A5A5A && io.u.P == (void *)(ULONG_PTR)0x5B5B5B5B);
    }
    CloseHandle(f);
    HAS(at(D, L"z"), "x"); HAS(at(D, L"newname"), "-");
}
static void global(void)
{
    WCHAR path[MAX_PATH + 40];
    put(at(D, L"z"), "x");
    _snwprintf(path, MAX_PATH + 40, L"\\??\\Global\\%ls\\z", D + 4);
    IS(nt_file(NULL, path, 1, NULL), 0);
    _snwprintf(path, MAX_PATH + 40, L"\\??\\Global\\%ls\\none", D + 4);
    IS(nt_file(NULL, path, 1, NULL), (LONG)0xC0000034);
    IS(nt_file(NULL, L"\\??\\Globals\\C:\\windows", 1, NULL), (LONG)0xC000003A);
}

static LONG size_to(HANDLE f, int cls, LONGLONG n) { IOSB io; return pSet(f, &io, &n, sizeof n, cls); }
static LONGLONG size_of(HANDLE f) { LARGE_INTEGER n = { { 0 } }; OK(GetFileSizeEx(f, &n)); return n.QuadPart; }
static void mapped(void)
{
    static const LONGLONG less[] = { 4096, 0, 8000 };   /* smaller, zero, in the same page */
    for (int how = 1; how < 4; how++) {   /* 1 a section, 2 a view, 3 both */
        HANDLE f = CreateFileW(at(D, L"m"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL), s; void *v = NULL; LONGLONG n;
        OK(f != INVALID_HANDLE_VALUE);
        for (int i = 0; i < 3; i++) {
            IS(size_to(f, 20, 8192), 0);
            s = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL); OK(s);
            if (how & 2) { v = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0); OK(v); }
            if (!(how & 1)) CloseHandle(s);
            IS(size_to(f, 20, less[i]), MAPPED); IS(size_of(f), 8192);
            IS(size_to(f, 19, less[i]), MAPPED); IS(size_of(f), 8192);
            n = less[i]; SetLastError(0);
            OK(!SetFileInformationByHandle(f, FileEndOfFileInfo, &n, sizeof n)); IS(GetLastError(), ERROR_USER_MAPPED_FILE);
            SetLastError(0);
            OK(!SetFileInformationByHandle(f, FileAllocationInfo, &n, sizeof n)); IS(GetLastError(), ERROR_USER_MAPPED_FILE);
            IS(size_to(f, 20, 8192), 0); IS(size_to(f, 19, 8192), 0); IS(size_to(f, 20, 12288), 0); IS(size_of(f), 12288);
            if (v) UnmapViewOfFile(v);
            if (how & 1) CloseHandle(s);
            v = NULL;
            IS(size_to(f, 20, 4096), 0); IS(size_to(f, 19, 0), 0); IS(size_of(f), 0);
        }
        CloseHandle(f);
    }
}

/* A handle that may only append is made and closed again and again while another thread asks to cut the file with it: that needs
 * FILE_WRITE_DATA, so it is never allowed. (bug: closed between the look at the object and the look at its rights it had them all) */
static HANDLE volatile cur;
static volatile LONG stop, cut, asked;
static DWORD WINAPI cutter(void *a)
{
    (void)a;
    while (!stop) {
        LONG st = size_to(cur, 20, 0);
        asked++;
        if (!st) cut++; else if (st != (LONG)0xC0000022 && st != (LONG)0xC0000008) { IS(st, 0xC0000022); break; }
    }
    return 0;
}
static void rights(void)
{
    HANDLE f, t, me = GetCurrentProcess(); DWORD start;
    put(at(D, L"r"), "stays");
    f = CreateFileW(at(D, L"r"), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL); OK(f != INVALID_HANDLE_VALUE);
    IS(size_to(f, 20, 0), 0xC0000022);
    cur = f; t = CreateThread(NULL, 0, cutter, NULL, 0, NULL);
    for (start = GetTickCount(); GetTickCount() - start < 700 && !cut;) for (int i = 0; i < 200; i++) {
        HANDLE d = NULL;
        OK(DuplicateHandle(me, f, me, &d, 0, FALSE, DUPLICATE_SAME_ACCESS));
        cur = d; CloseHandle(d);
    }
    stop = 1; WaitForSingleObject(t, INFINITE); CloseHandle(t); CloseHandle(f);
    printf("rights: asked %ld times\n", (long)asked);
    IS(cut, 0); HAS(at(D, L"r"), "stays");
}

static DWORD WINAPI change(void *key)
{
    for (DWORD i = 0; !stop; i++) { RegSetValueExW((HKEY)key, L"v", 0, REG_DWORD, (BYTE *)&i, sizeof i); Sleep(5); }
    return 0;
}
static void iosb(void)
{
    LONG (WINAPI *flush)(HANDLE, IOSB *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtFlushBuffersFile");
    LONG (WINAPI *notify)(HANDLE, HANDLE, void *, void *, IOSB *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtNotifyChangeKey");
    IOSB io; ULONG *w = (ULONG *)&io; HANDLE f = CreateFileW(at(D, L"i"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL), t; HKEY k = NULL;
    OK(f != INVALID_HANDLE_VALUE);
    memset(&io, 0x5B, sizeof io);
    IS(flush(f, &io), 0); IS(io.u.Status, 0); IS(io.Information, 0);
    if (sizeof(void *) == 8) IS(w[1], 0x5B5B5B5B);
    CloseHandle(f);
    IS(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\tnf1440", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL), 0);
    t = CreateThread(NULL, 0, change, k, 0, NULL);
    memset(&io, 0x5B, sizeof io);
    IS(notify(k, NULL, NULL, NULL, &io, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, FALSE), 0); IS(io.u.Status, 0x10C /* STATUS_NOTIFY_ENUM_DIR */); IS(io.Information, 0);
    if (sizeof(void *) == 8) IS(w[1], 0x5B5B5B5B);
    stop = 1; WaitForSingleObject(t, INFINITE); CloseHandle(t);
    RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\tnf1440");
}

static void full(void)
{
    HANDLE f = CreateFileW(at(D, L"f"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL), rd = NULL, wr = NULL; LONGLONG n = 64 << 20;
    OK(f != INVALID_HANDLE_VALUE);
    IS(size_to(f, 19, n), 0xC000007F);
    SetLastError(0);
    OK(!SetFileInformationByHandle(f, FileAllocationInfo, &n, sizeof n)); IS(GetLastError(), ERROR_DISK_FULL);
    IS(size_of(f), 0);
    IS(size_to(f, 19, 65536), 0); IS(size_of(f), 0);   /* there is room for this */
    CloseHandle(f);
    /* what has no space to reserve does not report a full disk (Titania's answers, Windows is not recorded: row NTF-5) */
    f = CreateFileW(L"NUL", GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL); OK(f != INVALID_HANDLE_VALUE);
    IS(size_to(f, 19, 65536), 0); n = 65536; OK(SetFileInformationByHandle(f, FileAllocationInfo, &n, sizeof n));
    CloseHandle(f);
    OK(CreatePipe(&rd, &wr, NULL, 0)); IS(size_to(wr, 19, 65536), 0);
    CloseHandle(rd); CloseHandle(wr);
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleW(L"ntdll"); const char *part = argc > 1 ? argv[1] : "";
    pCreate = (void *)GetProcAddress(nt, "NtCreateFile"); pSet = (void *)GetProcAddress(nt, "NtSetInformationFile");
    pDelete = (void *)GetProcAddress(nt, "NtDeleteFile"); pAttrs = (void *)GetProcAddress(nt, "NtQueryAttributesFile");
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2) { _snwprintf(D, MAX_PATH, L"\\\\?\\%hs", argv[2]); for (WCHAR *p = D; *p; p++) if (*p == '/') *p = '\\'; }
    else {
        WCHAR t[MAX_PATH];
        GetTempPathW(200, t); _snwprintf(D, MAX_PATH, L"\\\\?\\%lstnf1440-%lu", t, GetCurrentProcessId());
        OK(CreateDirectoryW(D, NULL));
    }
    if (!strcmp(part, "names")) names();
    else if (!strcmp(part, "lengths")) lengths();
    else if (!strcmp(part, "global")) global();
    else if (!strcmp(part, "mapped")) mapped();
    else if (!strcmp(part, "rights")) rights();
    else if (!strcmp(part, "iosb")) iosb();
    else if (!strcmp(part, "full")) full();
    else { printf("names, lengths, global, mapped, rights, iosb or full DIR\n"); return 2; }
    if (argc < 3) { clear(D); IS(GetFileAttributesW(D), INVALID_FILE_ATTRIBUTES); }
    if (fails) printf("NT FILES 1440: %d failed\n", fails); else printf("NT FILES 1440 OK\n");
    return fails != 0;
}
