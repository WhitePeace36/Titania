/* Which files start and load, and who may ask a process for what; the answers of Windows 11 10.0.26100 (run 27):
 *   rights  PCR-1: an access list on a program or a DLL (sweep428 q1440.rights); any other file starts
 *   busy    PRC-1: a program or a DLL that somebody has open (sweep419 q1440.busy); one that was just written starts
 *   kinds   PRC-2, PCR-4: files that are no Windows program, GetBinaryType (sweep419 q1440.kinds, sweep428 q1440.dos)
 *   config  W19-120: no load configuration (sweep428 q1440.loadcfg, sweep329 q1440.subsys.no_load_configuration)
 *   lists   PRC-3: the handle list of NtCreateUserProcess (sweep424 q1440.nt); PCR-6: CreateProcessAsUserA (sweep427 q1440.user)
 *   ask     SPD-3: WriteProcessMemory and IsWow64Process with few rights (sweep427 q1440.write)
 *   poll    PCR-8: a process that gets no handle table is waited for once (TITANIA_TEST_HANDLES_DELAY)
 *   search  PCR-5: starts a name that is nowhere (run_tests.sh counts how often it is looked for) */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <winternl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); printf("FAIL line %d: %s (error %lu) ", __LINE__, #c, e_); printf(__VA_ARGS__); puts(""); fails++; } } while (0)
#define NT(name) ((void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), name))
#define X64 (sizeof(void *) == 8)
static IMAGE_LOAD_CONFIG_DIRECTORY load_config = { .Size = sizeof load_config };   /* (no program of MinGW names it: config() does) */
static char self[MAX_PATH], dll[MAX_PATH], dir[MAX_PATH];
static BYTE *prog, *lib; static DWORD prog_n, lib_n;

static const char *in_dir(const char *name) { static char p[4][MAX_PATH * 2]; static int k; k = (k + 1) & 3; snprintf(p[k], sizeof p[k], "%s\\%s", dir, name); return p[k]; }
static BYTE *get(const char *path, DWORD *n)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    *n = GetFileSize(h, NULL);
    BYTE *b = malloc(*n);
    CHECK(h != INVALID_HANDLE_VALUE && b && ReadFile(h, b, *n, n, NULL), "%s", path);
    CloseHandle(h);
    return b;
}
static const char *put(const char *name, const void *d, DWORD n)
{
    const char *p = in_dir(name); DWORD w = 0;
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && (!n || WriteFile(h, d, n, &w, NULL)), "%s", p);
    CloseHandle(h);
    return p;
}
static IMAGE_NT_HEADERS *headers(BYTE *b) { return (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); }
static BOOL create(const char *path, const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    STARTUPINFOA si = { sizeof si }; char cmd[MAX_PATH * 3];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", path, args);
    return CreateProcessA(path, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
}
static DWORD end_of(PROCESS_INFORMATION *pi)
{
    DWORD code = 0xDEAD;
    if (WaitForSingleObject(pi->hProcess, 4000)) TerminateProcess(pi->hProcess, 0xDEAD); else GetExitCodeProcess(pi->hProcess, &code);
    CloseHandle(pi->hThread); CloseHandle(pi->hProcess);
    return code;
}
#define RUNS 0x10000   /* and its exit code; else the error */
static DWORD starts(const char *path)
{
    PROCESS_INFORMATION pi;
    SetLastError(0xBEEF);
    if (!create(path, "nothing", 0, &pi)) return GetLastError();
    const DWORD code = end_of(&pi);
    return code > 0xFFFF ? code : RUNS + code;
}
static DWORD loads(const char *path, DWORD flags)
{
    SetLastError(0xBEEF);
    HMODULE m = LoadLibraryExA(path, NULL, flags);
    if (!m) return GetLastError();
    FreeLibrary(m);
    return 0;
}
/* ShellExecuteEx and ShellExecute of a program that CreateProcess refuses with `error`: SE_ERR_ACCESSDENIED, SE_ERR_SHARE and
 * ERROR_BAD_FORMAT are Microsoft's documentation of the two; that the last error is CreateProcess's own is recorded for none of them */
static void shell(const char *path, DWORD error, INT_PTR inst)
{
    typedef HINSTANCE (WINAPI *se_t)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, int);
    HMODULE s = LoadLibraryA("shell32.dll");
    BOOL (WINAPI *ex)(SHELLEXECUTEINFOA *) = (void *)GetProcAddress(s, "ShellExecuteExA");
    SHELLEXECUTEINFOA e = { .cbSize = sizeof e, .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI, .lpFile = path, .nShow = SW_SHOWNORMAL };
    SetLastError(0xBEEF);
    const BOOL ok = ex(&e); const DWORD last = GetLastError();
    CHECK(!ok && last == error && (INT_PTR)e.hInstApp == inst && !e.hProcess, "ShellExecuteEx of %s: %d, error %lu, %d", path, ok, last, (int)(INT_PTR)e.hInstApp);
    SetLastError(0xBEEF);
    const INT_PTR r = (INT_PTR)((se_t)(void *)GetProcAddress(s, "ShellExecuteA"))(NULL, NULL, path, NULL, NULL, SW_SHOWNORMAL);
    CHECK(r == inst && GetLastError() == error, "ShellExecute of %s: %d", path, (int)r);
}
static void allow(const char *path, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL) && SetFileSecurityA(path, DACL_SECURITY_INFORMATION, sd), "%s", sddl);
}

static void rights(void)
{
    static const struct { const char *name, *sddl; DWORD start, load, data; } r[] = {
        { "all", "D:P(A;;FA;;;WD)", RUNS + 42, 0, 0 }, { "read and execute", "D:P(A;;0x1200A9;;;WD)", RUNS + 42, 0, 0 },
        { "read", "D:P(A;;0x120089;;;WD)", 5, 5, 0 }, { "read, write and delete", "D:P(A;;0x13019F;;;WD)", 5, 5, 0 },
        { "execute", "D:P(A;;0x1200A0;;;WD)", RUNS + 42, 5, 5 }, { "EXECUTE | SYNCHRONIZE", "D:P(A;;0x100020;;;WD)", RUNS + 42, 5, 5 },
        { "READ_DATA | SYNCHRONIZE", "D:P(A;;0x100001;;;WD)", 5, 5, 5 }, { "EXECUTE only", "D:P(A;;0x20;;;WD)", 5, 5, 5 },
        { "execute denied", "D:P(D;;0x20;;;WD)(A;;FA;;;WD)", 5, 5, 0 }, { "read data denied", "D:P(D;;0x1;;;WD)(A;;FA;;;WD)", RUNS + 42, 5, 5 },
        { "attributes only", "D:P(A;;0x120088;;;WD)", 5, 5, 5 }, { "nobody", "D:P", 5, 5, 5 } };
    for (unsigned i = 0; i < sizeof r / sizeof *r; i++) {
        char n[32]; DWORD a, b, c;
        snprintf(n, sizeof n, "r%u.exe", i);
        const char *p = put(n, prog, prog_n); allow(p, r[i].sddl); a = starts(p);
        snprintf(n, sizeof n, "r%u.dll", i);
        p = put(n, lib, lib_n); allow(p, r[i].sddl); b = loads(p, 0); c = loads(p, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(a == r[i].start && b == r[i].load && c == r[i].data, "%s: CreateProcess %lX, LoadLibrary %lu, as data %lu", r[i].name, a, b, c);
        if (i == 8) shell(in_dir("r8.exe"), 5, SE_ERR_ACCESSDENIED);
    }
    /* nobody set anything on these two: no descriptor (and no x bit on Linux), or one that comes from the folder. They start here
     * whatever the folder says (Windows would look at that too), so that no game is refused for the place it was copied to */
    CHECK(starts(put("plain.exe", prog, prog_n)) == RUNS + 42 && !loads(put("plain.dll", lib, lib_n), 0), "no descriptor");
    CreateDirectoryA(in_dir("folder"), NULL);
    allow(in_dir("folder"), "D:P(A;OICI;0x1301FF;;;WD)");
    const char *e = put("folder\\inherits.exe", prog, prog_n), *d = put("folder\\inherits.dll", lib, lib_n);
    allow(in_dir("folder"), "D:P(A;OICI;0x13019F;;;WD)");
    CHECK(starts(e) == RUNS + 42 && !loads(d, 0) && !loads(d, LOAD_LIBRARY_AS_DATAFILE), "what the folder gives");
}

static void busy(void)
{
    static const struct { const char *name; DWORD access, share, flags; int busy; } o[] = {
        { "write, share all", GENERIC_WRITE, 7, 0, 1 }, { "read and write, share all", GENERIC_READ | GENERIC_WRITE, 7, 0, 1 }, { "append, share all", FILE_APPEND_DATA, 7, 0, 1 },
        { "read, share all", GENERIC_READ, 7, 0, 0 }, { "read, share read", GENERIC_READ, 1, 0, 0 }, { "read, share nothing", GENERIC_READ, 0, 0, 1 },
        { "read, share write", GENERIC_READ, 2, 0, 1 }, { "delete, share all", DELETE, 7, 0, 0 }, { "write attributes, share nothing", FILE_WRITE_ATTRIBUTES, 0, 0, 0 },
        { "execute, share read", GENERIC_EXECUTE, 1, 0, 0 }, { "delete on close", GENERIC_READ | DELETE, 7, FILE_FLAG_DELETE_ON_CLOSE, 0 } };
    for (unsigned i = 0; i < sizeof o / sizeof *o; i++) {
        char n[32]; DWORD got[2];
        for (int k = 0; k < 2; k++) {
            snprintf(n, sizeof n, k ? "b%u.dll" : "b%u.exe", i);
            const char *p = k ? put(n, lib, lib_n) : put(n, prog, prog_n);
            HANDLE h = CreateFileA(p, o[i].access, o[i].share, NULL, OPEN_EXISTING, o[i].flags, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "%s", o[i].name);
            got[k] = k ? loads(p, 0) : starts(p);
            if (!i && !k) shell(p, 32, SE_ERR_SHARE);
            CloseHandle(h);
        }
        CHECK(got[0] == (o[i].busy ? 32 : RUNS + 42) && got[1] == (o[i].busy ? 32 : 0), "%s: CreateProcess %lX, LoadLibrary %lu", o[i].name, got[0], got[1]);
    }
    for (int i = 0; i < 20; i++) { const DWORD s = starts(put("written.exe", prog, prog_n)); CHECK(s == RUNS + 42, "written, closed and started, round %d: %lX", i, s); }
    /* a process that ends has nothing open any more, whether it closed the file or not */
    char args[MAX_PATH * 2 + 8]; PROCESS_INFORMATION pi;
    const char *p = put("held.exe", prog, prog_n);
    HANDLE here = CreateEventA(NULL, FALSE, FALSE, "tproc2_here"), go = CreateEventA(NULL, FALSE, FALSE, "tproc2_go");
    snprintf(args, sizeof args, "hold \"%s\"", p);
    CHECK(create(self, args, 0, &pi), "hold");
    CHECK(!WaitForSingleObject(here, 4000) && starts(p) == 32, "open in another process");
    SetEvent(go);
    CHECK(end_of(&pi) == 42 && starts(p) == RUNS + 42, "the process that had it open has ended");
}
static int hold(const char *path)
{
    if (CreateFileA(path, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE) return 1;
    SetEvent(OpenEventA(EVENT_ALL_ACCESS, FALSE, "tproc2_here"));
    WaitForSingleObject(OpenEventA(EVENT_ALL_ACCESS, FALSE, "tproc2_go"), 4000);
    return 42;
}

static DWORD type_of(const char *path) { DWORD t = 0; SetLastError(0xBEEF); return GetBinaryTypeA(path, &t) ? RUNS + t : GetLastError(); }
static void kinds(void)
{
    enum { EMPTY, MZ_ONLY, SHORT, FULL, SIG, TEXT, ZEROS, PE };
    /* exe, bin: CreateProcess of that extension; type: GetBinaryType of .exe */
    const DWORD arm64 = X64 ? 216 : 193, arm = X64 ? 193 : 216, own = RUNS + (X64 ? SCS_64BIT_BINARY : SCS_32BIT_BINARY);
    const struct { const char *name; int what; DWORD at; const char *sig; DWORD exe, bin, type; } k[] = {
        { "empty", EMPTY, 0, NULL, 193, 193, 193 }, { "MZ", MZ_ONLY, 2, NULL, 216, 216, RUNS + SCS_DOS_BINARY }, { "32 bytes", MZ_ONLY, 32, NULL, 216, 216, 0 }, { "63 bytes", MZ_ONLY, 63, NULL, 216, 216, 0 },
        { "64 bytes, offset 0", SHORT, 0, NULL, 216, 216, RUNS + SCS_DOS_BINARY }, { "offset 0", FULL, 0, NULL, 216, 216, 0 }, { "offset behind the end", FULL, 0x10000, NULL, 216, 216, RUNS + SCS_DOS_BINARY },
        { "offset 7FFFFFF0", FULL, 0x7FFFFFF0, NULL, 216, 216, 0 }, { "offset negative", FULL, 0xFFFFFF00, NULL, 216, 216, 0 }, { "offset at the last 4 bytes", FULL, 0x3FC, NULL, 216, 216, 0 },
        { "offset the size", FULL, 0x400, NULL, 216, 216, 0 }, { "odd offset", FULL, 0x81, NULL, 216, 216, 0 }, { "text at the offset", SIG, 0, "text", 216, 216, RUNS + SCS_DOS_BINARY },
        { "NE", SIG, 0, "NE", 216, 216, RUNS + SCS_DOS_BINARY }, { "NE for Windows", SIG, 2, "NE\5", 216, 216, RUNS + SCS_WOW_BINARY }, { "NE for OS/2", SIG, 1, "NE\5", 216, 216, RUNS + SCS_DOS_BINARY },
        { "LE", SIG, 0, "LE", 216, 216, RUNS + SCS_DOS_BINARY }, { "LX", SIG, 0, "LX", 216, 216, RUNS + SCS_DOS_BINARY }, { "PE signature only", SIG, 0, "PE", 216, 216, RUNS + SCS_DOS_BINARY },
        { "text", TEXT, 0, "hello, text", 216, 193, RUNS + SCS_DOS_BINARY }, { "ZM", TEXT, 0, "ZM", 216, 193, RUNS + SCS_DOS_BINARY }, { "zeros", ZEROS, 0, NULL, 1392, 193, RUNS + SCS_DOS_BINARY },
        { "ARM64", PE, 0xAA64, "machine", arm64, arm64, 193 }, { "ARM", PE, 0x1C4, "machine", arm, arm, 193 }, { "IA64", PE, 0x200, "machine", 193, 193, 193 }, { "DLL", PE, IMAGE_FILE_DLL, "flag", 193, 193, 193 },
        { "not executable", PE, IMAGE_FILE_EXECUTABLE_IMAGE, "flag", 193, 193, 193 }, { "native", PE, 1, "subsystem", 129, 129, own }, { "subsystem 0", PE, 0, "subsystem", 129, 129, own } };
    for (unsigned i = 0; i < sizeof k / sizeof *k; i++) {
        static BYTE b[0x400]; const BYTE *d = b; DWORD n = sizeof b; char name[32]; IMAGE_NT_HEADERS was = *headers(prog), *h = headers(prog);
        memset(b, 0, sizeof b);
        if (k[i].what != ZEROS && k[i].what != TEXT) { b[0] = 'M'; b[1] = 'Z'; }
        if (k[i].what == EMPTY) n = 0;
        if (k[i].what == MZ_ONLY) n = k[i].at;
        if (k[i].what == SHORT) n = 64;
        if (k[i].what == FULL) memcpy(b + 0x3C, &k[i].at, 4);
        if (k[i].what == SIG) { b[0x3C] = 0x80; memcpy(b + 0x80, k[i].sig, strlen(k[i].sig)); if (k[i].at) { b[0x80 + 0x36] = (BYTE)k[i].at; b[0x80 + 0x3F] = 3; } }
        if (k[i].what == TEXT) memcpy(b, k[i].sig, strlen(k[i].sig));
        if (k[i].what == PE) {
            d = prog; n = prog_n;
            if (*k[i].sig == 'm') h->FileHeader.Machine = (WORD)k[i].at;
            if (*k[i].sig == 'f') h->FileHeader.Characteristics ^= (WORD)k[i].at;
            if (*k[i].sig == 's') h->OptionalHeader.Subsystem = (WORD)k[i].at;
        }
        DWORD got[4]; static const char *const ext[] = { "exe", "com", "bin" };
        for (int e = 0; e < 3; e++) { snprintf(name, sizeof name, "k%u.%s", i, ext[e]); got[e] = starts(put(name, d, n)); if (!e) got[3] = type_of(in_dir(name)); }
        *h = was;
        CHECK(got[0] == k[i].exe && got[1] == k[i].exe && got[2] == k[i].bin && (!k[i].type || got[3] == k[i].type), "%s: .exe %lX, .com %lX, .bin %lX, GetBinaryType %lX", k[i].name, got[0], got[1], got[2], got[3]);
        if (k[i].exe == 216) {   /* cmd says that it is not for this version of Windows */
            char cmd[MAX_PATH], args[MAX_PATH * 2 + 8]; PROCESS_INFORMATION pi;
            GetSystemDirectoryA(cmd, sizeof cmd); strcat(cmd, "\\cmd.exe");
            snprintf(name, sizeof name, "k%u.exe", i); snprintf(args, sizeof args, "/c %s", in_dir(name));
            const DWORD c = create(cmd, args, 0, &pi) ? end_of(&pi) : 0xDEAD;
            CHECK(c == 216, "cmd /c of %s: %lu", k[i].name, c);
            shell(in_dir(name), 216, 11 /* ERROR_BAD_FORMAT */);
        }
        if (k[i].what == EMPTY) shell(in_dir("k0.exe"), 193, 11);
    }
    /* what Titania starts itself */
    CHECK(starts(put("program.com", prog, prog_n)) == RUNS + 42 && starts(put("program.bin", prog, prog_n)) == RUNS + 42, "a program with another extension");
    CHECK(starts(put("script.bat", "@exit 7\r\n", 9)) == RUNS + 7, "a script");
    char cmd[MAX_PATH]; PROCESS_INFORMATION pi;
    GetSystemDirectoryA(cmd, sizeof cmd); strcat(cmd, "\\cmd.exe");
    CHECK(create(cmd, "/c exit 9", 0, &pi) && end_of(&pi) == 9 && type_of(cmd) == own, "cmd.exe");
}

static void config(void)
{
    static const struct { WORD major, minor; } v[] = { { 4, 0 }, { 6, 2 }, { 6, 3 }, { 6, 10 }, { 10, 0 } };
    IMAGE_NT_HEADERS *h[2] = { headers(prog), headers(lib) }; char n[32];
    for (int with = 0; with < 2; with++) for (int i = 0; i < 5; i++) {
        for (int k = 0; k < 2; k++) {
            h[k]->OptionalHeader.MajorSubsystemVersion = v[i].major; h[k]->OptionalHeader.MinorSubsystemVersion = v[i].minor;
            h[k]->OptionalHeader.DataDirectory[10] = (IMAGE_DATA_DIRECTORY){ 0, 0 };
        }
        if (with) h[0]->OptionalHeader.DataDirectory[10] = (IMAGE_DATA_DIRECTORY){ (DWORD)((BYTE *)&load_config - (BYTE *)GetModuleHandleA(NULL)), sizeof load_config };
        const int refused = !with && i > 1;
        snprintf(n, sizeof n, "c%d%d.exe", with, i);
        const DWORD s = starts(put(n, prog, prog_n));
        CHECK(s == (refused ? 0xC000007B : RUNS + 42), "%u.%u, %s load configuration: %lX", v[i].major, v[i].minor, with ? "a" : "no", s);
        if (with) continue;
        snprintf(n, sizeof n, "c%d.dll", i);
        const DWORD l = loads(put(n, lib, lib_n), 0), d = loads(in_dir(n), LOAD_LIBRARY_AS_DATAFILE);
        CHECK(l == (refused ? 193 : 0) && !d, "a DLL for %u.%u: LoadLibrary %lu, as data %lu", v[i].major, v[i].minor, l, d);
    }
    /* not recorded, loads as before: a DLL without code of its own (the api-ms-win DLLs that games bring) */
    h[1]->OptionalHeader.AddressOfEntryPoint = 0;
    CHECK(!loads(put("names.dll", lib, lib_n), 0), "10.0 without an entry point");
    /* not recorded, starts as before: an entry without an address that has a size */
    h[0]->OptionalHeader.DataDirectory[10] = (IMAGE_DATA_DIRECTORY){ 0, sizeof load_config };
    const DWORD size_only = starts(put("size.exe", prog, prog_n));
    CHECK(size_only == RUNS + 42, "10.0 with a load configuration entry that has only a size: %lX", size_only);
    /* Titania's own programs have none */
    char cmd[MAX_PATH]; DWORD z; PROCESS_INFORMATION pi;
    GetSystemDirectoryA(cmd, sizeof cmd); strcat(cmd, "\\cmd.exe");
    BYTE *c = get(cmd, &z);
    const char *copy = put("cmd.exe", c, z);
    CHECK(create(copy, "/c exit 9", 0, &pi) && end_of(&pi) == 9, "a copy of cmd.exe");
}

typedef struct { ULONG_PTR attribute; SIZE_T size; const void *value; SIZE_T *ret; } attr_t;
static LONG nt_start(HANDLE parent, HANDLE listed, ULONG flags)   /* listed 0: no list */
{
    LONG (WINAPI *params)(void **, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, void *, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *, ULONG) = NT("RtlCreateProcessParametersEx");
    LONG (WINAPI *start)(HANDLE *, HANDLE *, ULONG, ULONG, void *, void *, ULONG, ULONG, void *, void *, void *) = NT("NtCreateUserProcess");
    WCHAR nt[MAX_PATH + 4], cmd[MAX_PATH + 16]; UNICODE_STRING i, d, c; void *p = NULL;
    swprintf(nt, MAX_PATH + 4, L"\\??\\%hs", self); swprintf(cmd, MAX_PATH + 16, L"\"%hs\" nothing", self);
    i.Buffer = nt; i.Length = (USHORT)(2 * wcslen(nt)); i.MaximumLength = i.Length + 2;
    d.Buffer = nt + 4; d.Length = i.Length - 8; d.MaximumLength = i.Length - 6;
    c.Buffer = cmd; c.Length = (USHORT)(2 * wcslen(cmd)); c.MaximumLength = c.Length + 2;
    CHECK(!params(&p, &d, NULL, NULL, &c, NULL, NULL, NULL, NULL, NULL, 1), "RtlCreateProcessParametersEx");
    struct { SIZE_T total; attr_t a[3]; } l = { sizeof(SIZE_T), { { 0x20005, i.Length, i.Buffer } } }; int n = 1;
    if (parent) l.a[n++] = (attr_t){ 0x60000, sizeof parent, parent };
    if (listed) l.a[n++] = (attr_t){ 0x2000B, sizeof listed, &listed };
    l.total += n * sizeof(attr_t);
    ULONG_PTR info[16] = { X64 ? 0x58 : 0x48 }; PROCESS_INFORMATION pi = { 0 };
    const LONG st = start(&pi.hProcess, &pi.hThread, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, NULL, NULL, flags, 0, p, info, &l);
    if (st >= 0) CHECK(end_of(&pi) == 42, "it runs");
    return st;
}
static void lists(void)
{
    enum { INHERIT = 4 };
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; PROCESS_INFORMATION pi;
    const HANDLE none = (HANDLE)(ULONG_PTR)0x7FF0, mine = CreateEventA(&sa, TRUE, FALSE, NULL), private = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(create(self, "nothing", CREATE_SUSPENDED, &pi), "a parent");
    HANDLE theirs[64], kept = NULL, high = NULL;
    for (int i = 0; i < 64; i++) DuplicateHandle(GetCurrentProcess(), mine, pi.hProcess, &theirs[i], 0, TRUE, DUPLICATE_SAME_ACCESS);
    DuplicateHandle(GetCurrentProcess(), mine, pi.hProcess, &kept, 0, FALSE, DUPLICATE_SAME_ACCESS);
    for (int i = 0; i < 512; i++) high = CreateEventA(&sa, TRUE, FALSE, NULL);   /* a value the other process does not have */
    const struct { const char *name; HANDLE parent, h; ULONG flags; LONG want; } t[] = {
        { "ours", NULL, mine, INHERIT, 0 }, { "no such handle", NULL, none, INHERIT, 0xC000000D }, { "ours, not inheritable", NULL, private, INHERIT, 0xC000000D }, { "ours, INHERIT_HANDLES missing", NULL, mine, 0, 0xC000000D },
        { "no list", NULL, NULL, INHERIT, 0 }, { "no list, flags 0", NULL, NULL, 0, 0 },
        { "the parent's", pi.hProcess, theirs[63], INHERIT, 0 }, { "only the caller's", pi.hProcess, high, INHERIT, 0xC000000D }, { "nobody's", pi.hProcess, none, INHERIT, 0xC000000D },
        { "the parent's, not inheritable", pi.hProcess, kept, INHERIT, 0xC000000D }, { "the parent's, INHERIT_HANDLES missing", pi.hProcess, theirs[63], 0, 0xC000000D }, { "another parent, no list", pi.hProcess, NULL, 0, 0 } };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) { const LONG st = nt_start(t[i].parent, t[i].h, t[i].flags); CHECK(st == t[i].want, "%s: %lX", t[i].name, st); }
    TerminateProcess(pi.hProcess, 0); end_of(&pi);

    static const struct { int n; DWORD want; } len[] = { { 32766, 0 }, { 32767, 87 }, { 65534, 87 }, { 65535, 206 }, { 70000, 206 } };
    HANDLE token; STARTUPINFOA si = { sizeof si };
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token), "token");
    for (int app = 0; app < 2; app++) for (int i = 0; i < 5; i++) {
        char *c = malloc(len[i].n + 1); const int k = snprintf(c, MAX_PATH + 16, "\"%s\" nothing ", self);
        memset(c + k, 'x', len[i].n - k); c[len[i].n] = 0; SetLastError(0xBEEF);
        const BOOL ok = CreateProcessAsUserA(token, app ? self : NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok ? !len[i].want && end_of(&pi) == 42 : GetLastError() == len[i].want, "CreateProcessAsUserA, %d characters: %d", len[i].n, ok);
        free(c);
    }
}

static void ask(void)
{
    static const DWORD page[] = { PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READ, PAGE_NOACCESS };
    static const struct { const char *name; DWORD rights, err[4]; int n0, wow; } r[] = {
        { "VM_WRITE", PROCESS_VM_WRITE, { 5, 5, 5, 5 }, 99, 5 }, { "VM_OPERATION", PROCESS_VM_OPERATION, { 5, 5, 5, 5 }, 99, 5 }, { "VM_READ", PROCESS_VM_READ, { 5, 5, 5, 5 }, 99, 5 },
        { "VM_READ | VM_WRITE", PROCESS_VM_READ | PROCESS_VM_WRITE, { 5, 5, 5, 5 }, 99, 5 }, { "SYNCHRONIZE", SYNCHRONIZE, { 5, 5, 5, 5 }, 99, 5 },
        { "QUERY_LIMITED", PROCESS_QUERY_LIMITED_INFORMATION, { 5, 998, 5, 998 }, 0, 0 }, { "QUERY", PROCESS_QUERY_INFORMATION, { 5, 998, 5, 998 }, 0, 0 },
        { "VM_WRITE | VM_OPERATION", PROCESS_VM_WRITE | PROCESS_VM_OPERATION, { 0, 998, 0, 998 }, 4, 0 }, { "all", PROCESS_ALL_ACCESS, { 0, 998, 0, 998 }, 4, 0 } };
    PROCESS_INFORMATION pi; void *at[4]; DWORD old;
    CHECK(create(self, "nothing", CREATE_SUSPENDED, &pi), "a child");
    for (int k = 0; k < 4; k++) {
        at[k] = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(at[k] && VirtualProtectEx(pi.hProcess, at[k], 4096, page[k], &old), "page %d", k);
    }
    for (unsigned i = 0; i < sizeof r / sizeof *r; i++) {
        HANDLE h; BOOL w; USHORT m, native;
        CHECK(DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &h, r[i].rights, FALSE, 0), "%s", r[i].name);
        if (i > 6) { CloseHandle(h); h = OpenProcess(r[i].rights, FALSE, pi.dwProcessId); }
        for (int k = 0; k < 4; k++) {
            SIZE_T n = 99; SetLastError(0);
            const BOOL ok = WriteProcessMemory(h, at[k], "wxyz", 4, &n); const DWORD e = GetLastError();
            const SIZE_T want = ok ? 4 : k ? 99 : (SIZE_T)r[i].n0;
            CHECK(ok == !r[i].err[k] && (ok || e == r[i].err[k]) && n == want, "%s, protection %lX: %d, error %lu, count %u", r[i].name, page[k], ok, e, (unsigned)n);
        }
        SetLastError(0); BOOL ok = IsWow64Process(h, &w); CHECK(ok == !r[i].wow && GetLastError() == (DWORD)r[i].wow, "%s: IsWow64Process %d", r[i].name, ok);
        SetLastError(0); ok = IsWow64Process2(h, &m, &native); CHECK(ok == !r[i].wow && GetLastError() == (DWORD)r[i].wow, "%s: IsWow64Process2 %d", r[i].name, ok);
        CloseHandle(h);
    }
    TerminateProcess(pi.hProcess, 0); end_of(&pi);
}

static void poll(void)
{
    static ULONG_PTR b[1 << 19]; static const ULONG cls[] = { 64, 16, 5, 57 }; ULONG r; PROCESS_INFORMATION pi;
    LONG (WINAPI *qsi)(ULONG, void *, ULONG, ULONG *) = NT("NtQuerySystemInformation");
    CHECK(create(self, "nothing", CREATE_SUSPENDED, &pi), "a child that is slow to start");
    ULONGLONG t = GetTickCount64();
    CHECK(!qsi(cls[0], b, sizeof b, &r) && GetTickCount64() - t < 3000, "the first list after %lu ms", (ULONG)(GetTickCount64() - t));
    for (int i = 0; i < 4; i++) {
        t = GetTickCount64();
        const LONG st = qsi(cls[i], b, sizeof b, &r);
        CHECK(!st && GetTickCount64() - t < 1000, "class %lu again: %lX after %lu ms", cls[i], st, (ULONG)(GetTickCount64() - t));
    }
    TerminateProcess(pi.hProcess, 0); end_of(&pi);
}

static void search(void)
{
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char c[] = "\"nosuchprog1440\" x", d[] = "\"C:\\nosuchprog1441\" x";
    SetLastError(0); CHECK(!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND, "a name");
    SetLastError(0); CHECK(!CreateProcessA(NULL, d, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND, "a path");
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } modes[] = { { "rights", rights }, { "busy", busy }, { "kinds", kinds }, { "config", config }, { "lists", lists }, { "ask", ask }, { "poll", poll }, { "search", search } };
    const char *mode = argc > 1 ? argv[1] : ""; char tmp[MAX_PATH];
    if (!strcmp(mode, "nothing")) return 42;
    if (!strcmp(mode, "hold")) return hold(argv[2]);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(dll, sizeof dll, "%.*stest_loader_3_dll.dll", (int)(strrchr(self, '\\') + 1 - self), self);
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof dir, "%stproc2_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    prog = get(self, &prog_n); lib = get(dll, &lib_n);
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) if (!strcmp(mode, modes[i].name)) {
        modes[i].f();
        if (fails) printf("PROCESSES 2 %s: %d FAILURES\n", mode, fails); else printf("PROCESSES 2 %s OK\n", mode);
        return fails != 0;
    }
    printf("no such mode\n");
    return 2;
}
