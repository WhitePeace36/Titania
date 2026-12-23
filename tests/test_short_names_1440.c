/*
 * Names of folders and files (run by tests/short_names.sh):
 *   cwd        a program started in a folder whose name ends in a dot or a space gets full names that lead there (KL-26)
 *   reads      new, moved and removed names in a large folder, and changes by other programs, are seen at once
 *   overflow   the same after more changes than the kernel keeps for a watcher
 *   late       a file that is made while the folder is opened to be read (SNR-11)
 *   short      short names: numbers, uniqueness, and no reading of the folder for each (PERF-12)
 *   errors     too many open files, another volume, a running program, no device (E-A)
 *   env        RtlSetEnvironmentVariable & co. as recorded on Windows 11 26100 (EN-2, EN-3)
 *   stage*, verify*   renames at the next start (PFR-1, RH-46)
 */
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: %s ", __LINE__, #c); printf("" __VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)
static WCHAR dir[MAX_PATH], self[MAX_PATH];   /* the folder from the command line */

static const WCHAR *in(const WCHAR *d, const WCHAR *n) { static WCHAR b[8][1024]; static int i; WCHAR *r = b[i++ & 7]; _snwprintf(r, 1024, L"%ls\\%ls", d, n); return r; }
static BOOL put(const WCHAR *p, const char *text)
{
    DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    return h != INVALID_HANDLE_VALUE && WriteFile(h, text, (DWORD)strlen(text), &n, NULL) && CloseHandle(h);
}
static const char *text_of(const WCHAR *p)
{
    static char b[64]; DWORD n = 0; HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return "(missing)";
    ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); b[n] = 0;
    return b;
}
static BOOL there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static DWORD reads(void) { WIN32_FILE_ATTRIBUTE_DATA a = { 0 }; CHECK(GetFileAttributesExW(in(dir, L"count"), GetFileExInfoStandard, &a)); return a.nFileSizeLow; }

static void cwd(void)
{
    WCHAR c[MAX_PATH], f[MAX_PATH], again[MAX_PATH];
    CHECK(GetCurrentDirectoryW(MAX_PATH, c) && c[1] == ':' && c[2] == '\\');
    CHECK(!strcmp(text_of(in(c, L"in.txt")), "right"), "\"%ls\": %s", c, text_of(in(c, L"in.txt")));
    CHECK(GetFullPathNameW(L"in.txt", MAX_PATH, f, NULL) && !strcmp(text_of(f), "right"), "\"%ls\": %s", f, text_of(f));
    CHECK(put(in(c, L"out1.txt"), "saved") && GetFullPathNameW(L"out2.txt", MAX_PATH, f, NULL) && put(f, "saved"), "\"%ls\"", f);
    CHECK(SetCurrentDirectoryW(c) && GetCurrentDirectoryW(MAX_PATH, again) && !wcscmp(c, again) && !strcmp(text_of(L"in.txt"), "right"), "\"%ls\"", again);
}

static void other_program(const WCHAR *what, const WCHAR *d)   /* does it and ends */
{
    WCHAR cl[1024]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    _snwprintf(cl, 1024, L"\"%ls\" %ls \"%ls\"", self, what, d);
    CHECK(CreateProcessW(self, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CHECK(code == 0, "%lu", code);
}
static void folder_reads(void)
{
    const WCHAR *const d = wcsdup(in(dir, L"tt_reads_big"));
    WCHAR n[64];
    CHECK(CreateDirectoryW(d, NULL));
    for (int i = 0; i < 1500; i++) {
        _snwprintf(n, 64, L"File_%05d.txt", i);
        if (!put(in(d, n), "x")) { CHECK(!"created"); break; }
    }
    /* every kind of change, and names in other letters */
    CHECK(there(in(d, L"FILE_00007.TXT")) && there(in(d, L"file_01499.txt")) && !there(in(d, L"file_01500.txt")));
    CHECK(MoveFileW(in(d, L"file_00007.txt"), in(d, L"Moved_7.txt")) && !there(in(d, L"FILE_00007.txt")) && there(in(d, L"MOVED_7.TXT")));
    CHECK(DeleteFileW(in(d, L"file_00008.TXT")) && !there(in(d, L"File_00008.txt")) && !there(in(d, L"fILE_00008.txt")));
    CHECK(CreateDirectoryW(in(d, L"Sub"), NULL) && there(in(d, L"SUB")) && RemoveDirectoryW(in(d, L"sUB")) && !there(in(d, L"sub")));
    CHECK(MoveFileW(in(d, L"moved_7.txt"), in(d, L"MOVED_7.txt")) && there(in(d, L"moved_7.TXT")));   /* the letters only */
    CHECK(!there(in(d, L"FOREIGN.txt")) && there(in(d, L"FILE_00020.txt")) && there(in(d, L"FILE_00021.txt")));
    other_program(L"foreign", d);
    CHECK(there(in(d, L"FOREIGN.txt")) && !there(in(d, L"FILE_00020.txt")) && !there(in(d, L"FILE_00021.txt")) && there(in(d, L"file_21_NEW.txt")));
    /* a folder over a file: both names change places before the file goes (bug: the new folder was not found) */
    CHECK(CreateDirectoryW(in(d, L"Folder"), NULL) && put(in(d, L"Target.dat"), "x") && there(in(d, L"TARGET.DAT")) && there(in(d, L"FOLDER")));
    CHECK(MoveFileExW(in(d, L"Folder"), in(d, L"Target.dat"), MOVEFILE_REPLACE_EXISTING));
    CHECK(GetFileAttributesW(in(d, L"TARGET.DAT")) == FILE_ATTRIBUTE_DIRECTORY && !there(in(d, L"FOLDER")), "%lX", GetFileAttributesW(in(d, L"TARGET.DAT")));
    CHECK(!CreateDirectoryW(in(d, L"TARGET.dat"), NULL) && GetLastError() == ERROR_ALREADY_EXISTS);
    /* host folders that differ in letters only (short_names.sh): the first one that is read, every time (bug: another one from the second time on) */
    const char *const first = strdup(text_of(in(dir, L"first")));
    CHECK(strlen(first) == 4);
    for (int i = 0; i < 3; i++) CHECK(!strcmp(text_of(in(dir, L"tt_reads_twins\\save\\who")), first), "time %d: %s, not %s", i, text_of(in(dir, L"tt_reads_twins\\save\\who")), first);
    /* the folder goes, another one of that name comes */
    WCHAR gone[MAX_PATH]; _snwprintf(gone, MAX_PATH, L"%ls.old", d);
    CHECK(MoveFileW(d, gone) && !there(in(d, L"file_00030.txt")) && there(in(gone, L"FILE_00030.txt")));
    CHECK(CreateDirectoryW(d, NULL) && !there(in(d, L"FILE_00030.txt")) && put(in(d, L"One.txt"), "x") && there(in(d, L"ONE.txt")));
}
static void foreign(const WCHAR *d)
{
    CHECK(put(in(d, L"Foreign.txt"), "x") && DeleteFileW(in(d, L"File_00020.txt")) && MoveFileW(in(d, L"File_00021.txt"), in(d, L"File_21_new.txt")));
}
static void overflow(void)
{
    const WCHAR *const d = wcsdup(in(dir, L"tt_reads_over"));
    WCHAR n[64];
    CHECK(CreateDirectoryW(d, NULL));
    for (int i = 0; i < 300; i++) { _snwprintf(n, 64, L"File_%05d.txt", i); CHECK(put(in(d, n), "x")); }
    CHECK(!there(in(d, L"after_ALL.txt")) && there(in(d, L"FILE_00020.txt")));
    other_program(L"many", d);
    CHECK(there(in(d, L"after_ALL.txt")) && !there(in(d, L"FILE_00020.txt")) && there(in(d, L"FILE_00000.txt")));
}
static void many(const WCHAR *d)
{
    /* dir_reads.so renames File_00000.txt there and back when the folder is read, min(max_queued_events, 65536) / 4 + 100 times */
    CHECK(put(in(d, L"arm_renames"), "x") && !there(in(d, L"nothing")) && !there(in(d, L"arm_renames")));
    CHECK(put(in(d, L"After_all.txt"), "x") && DeleteFileW(in(d, L"File_00020.txt")));
}

static void late(void)
{
    const WCHAR *const d = wcsdup(in(dir, L"tt_late"));
    CHECK(CreateDirectoryW(d, NULL) && put(in(d, L"One.txt"), "x") && put(in(d, L"arm"), "x"));
    CHECK(!there(in(d, L"nothing")) && !there(in(d, L"arm")));   /* reads the folder; dir_reads.so makes Late.txt */
    CHECK(there(in(d, L"LATE.TXT")) && there(in(d, L"ONE.TXT")) && there(in(d, L"Late.txt")));
}

static void short_names(void)
{
    enum { N = 300 };
    const WCHAR *const d = wcsdup(in(dir, L"tt_reads_short"));
    static WCHAR s[N][16]; WCHAR n[64], p[MAX_PATH], l[MAX_PATH];
    CHECK(CreateDirectoryW(d, NULL) && put(in(d, L"Simila~3.tex"), "x"));   /* a file that has the short name of another */
    for (int i = 0; i < N; i++) { _snwprintf(n, 64, L"similar name %03d.text", i); CHECK(put(in(d, n), "x")); }
    Sleep(30);   /* the time stamp of the folder is old enough to be trusted */
    there(in(d, L"nothing"));
    const DWORD at = reads();
    for (int i = 0; i < N; i++) {
        _snwprintf(n, 64, L"similar name %03d.text", i);
        CHECK(GetShortPathNameW(in(d, n), p, MAX_PATH) && wcsrchr(p, '\\'));
        _snwprintf(s[i], 16, L"%ls", wcsrchr(p, '\\') + 1);
        for (int k = 0; k < i; k++) CHECK(wcsicmp(s[i], s[k]), "%ls for %d and %d", s[i], k, i);
        CHECK(wcsicmp(s[i], L"SIMILA~3.TEX"));
        if (i % 50 == 0) CHECK(GetLongPathNameW(in(d, s[i]), l, MAX_PATH) && !wcscmp(wcsrchr(l, '\\') + 1, n), "%ls is %ls", s[i], l);
    }
    CHECK(!wcscmp(s[0], L"SIMILA~1.TEX") && !wcscmp(s[1], L"SIMILA~2.TEX") && !wcscmp(s[2], L"SIMILA~4.TEX") && !wcscmp(s[8], L"SIMIL~10.TEX"), "%ls %ls %ls %ls", s[0], s[1], s[2], s[8]);
    CHECK(reads() - at <= 6, "%d short names read the folder %lu times", N, reads() - at);
    CHECK(DeleteFileW(in(d, L"Simila~3.tex")) && GetShortPathNameW(in(d, L"similar name 002.text"), p, MAX_PATH) && !wcscmp(wcsrchr(p, '\\') + 1, L"SIMILA~3.TEX"), "%ls", p);   /* the folder changed */
}

static void errors(void)
{
    WCHAR other[MAX_PATH]; DWORD e = 0;
    static HANDLE h[2000]; int n = 0;
    CHECK(put(in(dir, L"file"), "x"));
    GetEnvironmentVariableW(L"TT_OTHER_VOLUME", other, MAX_PATH);
    SetLastError(0);
    CHECK(!CreateHardLinkW(in(other, L"link"), in(dir, L"file"), NULL) && GetLastError() == ERROR_NOT_SAME_DEVICE);
    SetLastError(0);
    HANDLE f = CreateFileW(in(dir, L"busy"), GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION);
    for (; n < 2000; n++) {
        h[n] = CreateFileW(in(dir, L"file"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (h[n] == INVALID_HANDLE_VALUE) { e = GetLastError(); break; }
    }
    for (int i = 0; i < n; i++) CloseHandle(h[i]);
    CHECK(n > 20 && n < 2000 && e == ERROR_TOO_MANY_OPEN_FILES, "%d files, error %lu", n, e);
}

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
static jmp_buf back; static volatile LONG armed; static volatile DWORD raised;
static LONG CALLBACK veh(EXCEPTION_POINTERS *x)
{
    if (!armed) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0; raised = x->ExceptionRecord->ExceptionCode; longjmp(back, 1);
}
#define RAISED(call) __extension__({ raised = 0; if (!setjmp(back)) { armed = 1; (void)(call); } armed = 0; raised; })
static USTR us(const WCHAR *s) { return (USTR){ (USHORT)(wcslen(s) * 2), (USHORT)(wcslen(s) * 2 + 2), (WCHAR *)s }; }
static const char *shown(const WCHAR *b)
{
    static char o[256]; int n = 0;
    for (; *b && n < 200; b += wcslen(b) + 1) n += sprintf(o + n, "%ls;", b);
    o[n] = 0;
    return o;
}
static void env(void)
{
    HMODULE nt = GetModuleHandleA("ntdll");
    NTSTATUS (WINAPI *create)(BOOLEAN, WCHAR **) = (void *)GetProcAddress(nt, "RtlCreateEnvironment"), (WINAPI *destroy)(WCHAR *) = (void *)GetProcAddress(nt, "RtlDestroyEnvironment");
    NTSTATUS (WINAPI *set)(WCHAR **, const USTR *, const USTR *) = (void *)GetProcAddress(nt, "RtlSetEnvironmentVariable");
    NTSTATUS (WINAPI *cur)(WCHAR *, WCHAR **) = (void *)GetProcAddress(nt, "RtlSetCurrentEnvironment");
    NTSTATUS (WINAPI *expand)(WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "RtlExpandEnvironmentStrings");
    NTSTATUS (WINAPI *expand_u)(WCHAR *, const USTR *, USTR *, ULONG *) = (void *)GetProcAddress(nt, "RtlExpandEnvironmentStrings_U");
    NTSTATUS (WINAPI *query)(WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *) = (void *)GetProcAddress(nt, "RtlQueryEnvironmentVariable");
    static const WCHAR twice[] = L"A=1\0Dup=first\0B=2\0DUP=second\0";
    USTR dup = us(L"dup"), aa = us(L"AA"), zz = us(L"zz"), v = us(L"new");
    for (int i = 0; i < 4; i++) {
        WCHAR *b = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 512);
        memcpy(b, twice, sizeof twice);
        static const char *const want[] = { "A=1;Dup=new;B=2;DUP=second;", "A=1;B=2;DUP=second;", "A=1;AA=new;Dup=first;B=2;DUP=second;", "A=1;Dup=first;B=2;DUP=second;zz=new;" };
        CHECK(set(&b, i < 2 ? &dup : i == 2 ? &aa : &zz, i == 1 ? NULL : &v) == 0 && !strcmp(shown(b), want[i]), "%s", shown(b));
        CHECK(destroy(b) == 0);
    }
    /* a block that goes on into a page that cannot be read */
    void *h = AddVectoredExceptionHandler(1, veh); DWORD old; WCHAR out[32]; SIZE_T l; ULONG ul;
    BYTE *pages = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old));
    WCHAR *bad = (WCHAR *)(pages + 4096) - 4, *p = bad; memcpy(bad, L"A=1", 8);
    USTR src = us(L"%AA%"), dst = { 0, sizeof out, out };
    CHECK(RAISED(set(&p, &aa, &v)) == 0xC0000005 && p == bad, "%lX", raised);
    /* expanding finds no variable there and keeps the text (own-tests run6: status 0 on x64 and x86) */
    NTSTATUS st = -1;
    CHECK(RAISED(st = expand(bad, L"%AA%", 4, out, 32, &l)) == 0 && st == 0 && l == 5 && !wcscmp(out, L"%AA%"), "%lX %lX", raised, st);
    out[0] = 0; st = -1;
    CHECK(RAISED(st = expand_u(bad, &src, &dst, &ul)) == 0 && st == 0 && ul == 10 && dst.Length == 8 && !wcscmp(out, L"%AA%"), "%lX %lX", raised, st);
    CHECK(query(bad, L"AA", 2, out, 32, &l) == (NTSTATUS)0xC0000005);
    /* the address for the old block cannot be written: raised, but the new block is the current one */
    WCHAR *mine = NULL, *prev = NULL; *(WCHAR **)pages = NULL;
    CHECK(create(TRUE, &mine) == 0 && set(&mine, &aa, &v) == 0 && VirtualProtect(pages, 4096, PAGE_READONLY, &old));
    CHECK(RAISED(cur(mine, (WCHAR **)pages)) == 0xC0000005, "%lX", raised);
    CHECK(GetEnvironmentVariableW(L"AA", out, 32) == 3 && !wcscmp(out, L"new"));
    CHECK(create(TRUE, &mine) == 0 && cur(mine, &prev) == 0 && prev);
    RemoveVectoredExceptionHandler(h);
}

/* renames at the next start: the start is killed after the second one (the script), the next one does the others */
static void later(const WCHAR *from, const WCHAR *to, DWORD how) { CHECK(MoveFileExW(from, to, MOVEFILE_DELAY_UNTIL_REBOOT | how), "%ls", from); }
static const WCHAR K[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", V[] = L"PendingFileRenameOperations";
static void stage(void)
{
    CHECK(CreateDirectoryW(L"C:\\pfr", NULL) && put(L"C:\\pfr\\app.exe", "old") && put(L"C:\\pfr\\app.new", "new") && put(L"C:\\pfr\\third.new", "third") && put(L"C:\\pfr\\trash", "x"));
    CHECK(put(L"C:\\pfr\\t.txt", "old") && put(L"C:\\pfr\\t.txt:old", "o") && put(L"C:\\pfr\\t.new", "new") && put(L"C:\\pfr\\t.new:new", "n"));
    later(L"C:\\pfr\\app.exe", L"C:\\pfr\\app.old", MOVEFILE_REPLACE_EXISTING);
    later(L"C:\\pfr\\app.new", L"C:\\pfr\\app.exe", MOVEFILE_REPLACE_EXISTING);
    later(L"C:\\pfr\\third.new", L"C:\\pfr\\third.exe", 0);
    later(L"C:\\pfr\\t.new", L"C:\\pfr\\t.txt", MOVEFILE_REPLACE_EXISTING);
    later(L"C:\\pfr\\trash", NULL, 0);
}
static LSTATUS values(void)
{
    DWORD n = 0, i; WCHAR name[128]; HKEY k; LSTATUS r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, K, 0, KEY_READ | KEY_WOW64_64KEY, &k);
    if (r) return r;
    for (i = 0; n = 128, !RegEnumValueW(k, i, name, &n, NULL, NULL, NULL, NULL); i++) if (wcsstr(name, L"Pending")) { printf("value %ls\n", name); r = 1; }
    RegCloseKey(k);
    return r;
}
static void verify(void)
{
    static const WCHAR *const f[] = { L"app.exe", L"app.old", L"app.new", L"third.exe", L"trash", L"t.txt", L"t.txt:new", L"t.txt:old", L"t.new" };
    static const char *const want[] = { "new", "old", "(missing)", "third", "(missing)", "new", "n", "(missing)", "(missing)" };
    for (int i = 0; i < 9; i++) CHECK(!strcmp(text_of(in(L"C:\\pfr", f[i])), want[i]), "%ls: %s", f[i], text_of(in(L"C:\\pfr", f[i])));
    CHECK(values() == 0);
}
/* a start that is killed when the list is deleted, then the same list again (bug: it counted as done) */
static void again(void)
{
    CreateDirectoryW(L"C:\\pfr", NULL);
    CHECK(put(L"C:\\pfr\\one.new", there(L"C:\\pfr\\one.exe") ? "second" : "first"));
    later(L"C:\\pfr\\one.new", L"C:\\pfr\\one.exe", MOVEFILE_REPLACE_EXISTING);
}
static void verify_again(void) { CHECK(!strcmp(text_of(L"C:\\pfr\\one.exe"), "second") && !there(L"C:\\pfr\\one.new") && values() == 0, "%s", text_of(L"C:\\pfr\\one.exe")); }
/* a list of more than 16 MB: files that do not exist, then one that does; it is there already (the next start does it), or MoveFileEx adds it */
static void big_list(BOOL add)
{
    enum { PAIRS = 300, LEN = 30000 };
    static const WCHAR pair[] = L"\\??\\C:\\big.new\0\\??\\C:\\big.txt\0";   /* and the NUL of the list */
    const size_t room = (PAIRS * (LEN + 2) + 1) * sizeof(WCHAR) + sizeof pair; DWORD type = 0, got = (DWORD)room;
    WCHAR *b = malloc(room), *r = malloc(room); size_t n = 0; HKEY k;
    for (int i = 0; i < PAIRS; i++) {
        for (int c = 0; c < LEN; c++) b[n + c] = 'x';
        memcpy(b + n, L"\\??\\C:\\none\\", 24); n += LEN; b[n++] = 0; b[n++] = 0;
    }
    memcpy(b + n, pair, sizeof pair);
    const DWORD without = (DWORD)(n * 2 + 2), with = (DWORD)(n * 2 + sizeof pair);
    CHECK(put(L"C:\\big.new", "big"));
    if (add) b[n] = 0;
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, K, 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &k) && !RegSetValueExW(k, V, 0, REG_MULTI_SZ, (BYTE *)b, add ? without : with));
    if (add) {
        later(L"C:\\big.new", L"C:\\big.txt", 0);
        memcpy(b + n, pair, sizeof pair);
        CHECK(!RegQueryValueExW(k, V, NULL, &type, (BYTE *)r, &got) && type == REG_MULTI_SZ && got == with && !memcmp(r, b, with), "%lu bytes, not %lu", got, with);
    }
    RegCloseKey(k); free(b); free(r);
}
static void stage_big(void) { big_list(FALSE); }
static void add_big(void) { big_list(TRUE); }
static void verify_big(void) { CHECK(!strcmp(text_of(L"C:\\big.txt"), "big") && !there(L"C:\\big.new") && values() == 0, "%s", text_of(L"C:\\big.txt")); }

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, dir, MAX_PATH); GetModuleFileNameW(NULL, self, MAX_PATH);
    static const struct { const char *n; void (*f)(void); } t[] = { { "cwd", cwd }, { "reads", folder_reads }, { "overflow", overflow }, { "late", late }, { "short", short_names }, { "errors", errors },
        { "env", env }, { "stage", stage }, { "verify", verify }, { "again", again }, { "verify_again", verify_again }, { "add_big", add_big }, { "stage_big", stage_big }, { "verify_big", verify_big } };
    int ran = 0;
    if (!strcmp(argv[1], "foreign")) { foreign(dir); return fails; }
    if (!strcmp(argv[1], "many")) { many(dir); return fails; }
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) if (!strcmp(argv[1], t[i].n)) { t[i].f(); ran = 1; }
    if (fails || !ran) { printf("short names %s: %d failures\n", argv[1], fails); return 1; }
    printf("short names %s ok\n", argv[1]);
    return 0;
}
