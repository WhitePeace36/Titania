/* Who sees the Wine-named exports (src/loader_api.cpp wine_caller_module, DECISIONS 46) and ntdll's __wine_dbg_*
 * for PE code (src/unixlib.cpp).
 *   allowed  run from inside STEAM_COMPAT_CLIENT_INSTALL_PATH, as Steam's legacycompat/iscriptevaluator.exe is: it
 *            looks up kernel32!wine_get_dos_file_name itself (bug: NULL, it exited 1 and games' install scripts
 *            never ran). The verdict goes out through __wine_dbg_output (stderr), with its header.
 *   hidden   any other program, also a game under the Steam dir's steamapps/: NULL and ERROR_PROC_NOT_FOUND. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

struct channel { unsigned char flags; char name[15]; };   /* Wine's struct __wine_debug_channel */
typedef WCHAR *(__cdecl *dos_fn)(const char *);
typedef char *(__cdecl *unix_fn)(const WCHAR *);
typedef unsigned char (__cdecl *flags_fn)(struct channel *);
typedef const char *(__cdecl *strdup_fn)(const char *);
typedef int (__cdecl *output_fn)(const char *);
typedef int (__cdecl *header_fn)(int, struct channel *, const char *);

static const struct { const char *dll, *name; } names[] = {
    { "kernel32.dll", "wine_get_dos_file_name" }, { "kernel32.dll", "wine_get_unix_file_name" },
    { "ntdll.dll", "__wine_dbg_get_channel_flags" }, { "ntdll.dll", "__wine_dbg_strdup" },
    { "ntdll.dll", "__wine_dbg_output" }, { "ntdll.dll", "__wine_dbg_header" } };

static int hidden(void)
{
    /* Public Wine APIs resolve for all callers */
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "wine_get_dos_file_name") != NULL);
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "wine_get_unix_file_name") != NULL);
    const char *(__cdecl *ver)(void) = (const char *(__cdecl *)(void))GetProcAddress(GetModuleHandleA("ntdll.dll"), "wine_get_version");
    CHECK(ver && !strcmp(ver(), "10.0"));
    /* Internal __wine_* exports stay hidden from non-Steam / non-Wine callers */
    for (unsigned i = 2; i < sizeof names / sizeof names[0]; i++) {
        SetLastError(0xdeadbeef);
        CHECK(!GetProcAddress(GetModuleHandleA(names[i].dll), names[i].name) && GetLastError() == ERROR_PROC_NOT_FOUND);
    }
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(GetModuleHandleA("ntdll.dll"), "__wine_get_unix_env") && GetLastError() == ERROR_PROC_NOT_FOUND);
    if (!fails) printf("WINE NAMES HIDDEN OK\n");
    return fails;
}

static int allowed(void)
{
    void *p[sizeof names / sizeof names[0]];
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
        if (!(p[i] = (void *)GetProcAddress(GetModuleHandleA(names[i].dll), names[i].name))) { printf("FAIL missing %s\n", names[i].name); return 1; }
    dos_fn get_dos = (dos_fn)p[0]; unix_fn get_unix = (unix_fn)p[1]; flags_fn flags = (flags_fn)p[2];
    strdup_fn dup = (strdup_fn)p[3]; output_fn out = (output_fn)p[4]; header_fn header = (header_fn)p[5];
    const char *(__cdecl *ver)(void) = (const char *(__cdecl *)(void))GetProcAddress(GetModuleHandleA("ntdll.dll"), "wine_get_version");
    CHECK(ver && !strcmp(ver(), "10.0"));

    /* the path helpers the evaluator uses: Linux -> DOS and back, relative to the working directory, bad input */
    WCHAR *d = get_dos("/tmp");
    CHECK(d && d[1] == ':' && !_wcsicmp(d + 2, L"\\tmp"));
    char *u = d ? get_unix(d) : NULL;
    CHECK(u && !strcmp(u, "/tmp"));
    HeapFree(GetProcessHeap(), 0, d); HeapFree(GetProcessHeap(), 0, u);
    WCHAR cwd[MAX_PATH];
    DWORD n = GetCurrentDirectoryW(MAX_PATH, cwd);
    while (n > 3 && cwd[n - 1] == '\\') cwd[--n] = 0;
    d = get_dos("wine_names.exe");
    CHECK(d && n && !_wcsnicmp(d, cwd, n) && !_wcsicmp(d + n, L"\\wine_names.exe"));
    HeapFree(GetProcessHeap(), 0, d);
    SetLastError(0xdeadbeef);
    CHECK(!get_dos(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!get_dos("") && GetLastError() == ERROR_INVALID_PARAMETER);

    /* debug channels (the run sets WINEDEBUG=trace+wnames): fixme and err by default, trace from WINEDEBUG */
    struct channel ch = { 0xff, "wnames" }, other = { 0xff, "wnother" };
    CHECK(flags(&ch) == 0x0b && ch.flags == 0x0b);
    CHECK(flags(&other) == 0x03);
    CHECK(flags(NULL) == 0);
    const char *s = dup("abc");
    CHECK(s && !strcmp(s, "abc"));
    CHECK(header(2 /* warn */, &ch, "main") == -1);
    /* inside a line no header: one per line, as in Wine */
    CHECK(out("partial") == 7);
    CHECK(header(3, &ch, "main") == 0);
    CHECK(out(" line\n") == 6);
    CHECK(out("") == 0);
    if (fails) return fails;
    CHECK(header(3, &ch, "main") > 0);
    CHECK(out("WINE NAMES ") == 11 && out("OK\n") == 3);   /* one line: "...:trace:wnames:main WINE NAMES OK" */
    return fails;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "hidden")) return hidden();
    if (argc > 1 && !strcmp(argv[1], "allowed")) return allowed();
    printf("usage: wine_names.exe allowed|hidden\n");
    return 2;
}
