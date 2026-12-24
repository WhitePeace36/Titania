/* What a system DLL brings along: the module lists after one LoadLibrary, in a program without a C runtime that imports only
 * kernel32, as recorded on Windows 11 26100 (win-26100-q1440, RUN18 CQ 11, rows mods.*; x64 = x86).
 * No argument: a process of its own for each row; with a number: that row; "trace": calls whose TITANIA_DEBUG=1 lines run_tests.sh looks for. */
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <stddef.h>

static const struct { const char *dll, *with; } rows[] = {
    { "advapi32.dll", "advapi32.dll msvcrt.dll sechost.dll RPCRT4.dll " },
    { "ws2_32.dll", "ws2_32.dll ucrtbase.dll RPCRT4.dll " },
    { "user32.dll", "user32.dll win32u.dll GDI32.dll gdi32full.dll msvcp_win.dll ucrtbase.dll IMM32.DLL " },
    { "shell32.dll", "shell32.dll msvcp_win.dll ucrtbase.dll USER32.dll win32u.dll GDI32.dll gdi32full.dll wintypes.dll combase.dll RPCRT4.dll IMM32.DLL " },
    { "ole32.dll", "ole32.dll msvcp_win.dll ucrtbase.dll GDI32.dll win32u.dll gdi32full.dll USER32.dll combase.dll RPCRT4.dll IMM32.DLL " },
    { "wintrust.dll", "wintrust.dll msvcrt.dll RPCRT4.dll CRYPT32.dll ucrtbase.dll MSASN1.dll " },
    { "crypt32.dll", "crypt32.dll ucrtbase.dll " },
    { "winhttp.dll", "winhttp.dll ucrtbase.dll sechost.dll " },
};
enum { ROWS = sizeof rows / sizeof *rows, MAX = 64 };
/* Titania's shell32 names these two in forwarders and has them at once (BDO asks for windows.storage: realgame_aion2_bdo_fp_497);
 * Windows loads them with the first call */
static const char shell32_more[] = "shcore.dll windows.storage.dll ";

typedef struct { LIST_ENTRY load, mem, init; void *base, *entry; ULONG size; UNICODE_STRING full, name; ULONG flags; USHORT load_count, tls; } entry_t;
typedef struct { ULONG len; BOOLEAN ready; void *ss; LIST_ENTRY load, mem, init; } ldr_t;
typedef struct { void *base[MAX]; char name[MAX][32]; int n; } list_t;

/* no C runtime: the compiler's own calls, too */
void *memset(void *d, int c, size_t n) { volatile char *p = d; while (n--) *p++ = (char)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { volatile char *p = d; const char *q = s; while (n--) *p++ = *q++; return d; }
static int same(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static char out[8192];
static DWORD out_n;
static void put(const char *s) { while (*s && out_n < sizeof out) out[out_n++] = *s++; }
static void put_n(unsigned v) { char b[12]; int i = 11; b[i] = 0; do b[--i] = (char)('0' + v % 10); while (v /= 10); put(b + i); }
static void flush(void) { DWORD w; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), out, out_n, &w, NULL); out_n = 0; }
static int fails;
static void fail_(int line, const char *what) { fails++; put("FAIL line "); put_n((unsigned)line); put(": "); put(what); put("\n"); }
#define CHECK(c) do { if (!(c)) fail_(__LINE__, #c); } while (0)

static ldr_t *ldr(void)
{
#ifdef _WIN64
    return *(ldr_t **)(__readgsqword(0x60) + 0x18);
#else
    return *(ldr_t **)(__readfsdword(0x30) + 0x0C);
#endif
}
static void add(list_t *l, const entry_t *e)
{
    if (l->n == MAX) return;
    int k = 0;
    for (; k < e->name.Length / 2 && k < 31; k++) l->name[l->n][k] = (char)e->name.Buffer[k];
    l->name[l->n][k] = 0;
    l->base[l->n++] = e->base;
}
static void walk(list_t *l, LIST_ENTRY *head, size_t link)
{
    l->n = 0;
    for (LIST_ENTRY *p = head->Flink; p != head; p = p->Flink) add(l, (entry_t *)((char *)p - link));
}
static void CALLBACK enumerated(const void *e, void *ctx, BOOLEAN *stop) { (void)stop; add(ctx, e); }
static int find(const list_t *l, const char *name) { for (int i = 0; i < l->n; i++) if (same(l->name[i], name)) return i; return -1; }

static list_t load, other;
static void lists_agree(void)
{
    ldr_t *d = ldr();
    walk(&load, &d->load, offsetof(entry_t, load));
    walk(&other, &d->mem, offsetof(entry_t, mem));
    CHECK(other.n == load.n);
    for (int i = 0; i < load.n; i++) CHECK(other.base[i] == load.base[i]);
    other.n = 0;
    LONG (NTAPI *en)(ULONG, void *, void *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrEnumerateLoadedModules");
    CHECK(en && en(0, enumerated, &other) == 0);
    CHECK(other.n == load.n);
    for (int i = 0; i < load.n; i++) CHECK(other.base[i] == load.base[i]);
    HMODULE mods[MAX];
    DWORD need = 0;
    BOOL (WINAPI *ep)(HANDLE, HMODULE *, DWORD, DWORD *) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32EnumProcessModules");
    CHECK(ep && ep(GetCurrentProcess(), mods, sizeof mods, &need) && (int)(need / sizeof *mods) == load.n);
    for (int i = 0; i < load.n; i++) CHECK((void *)mods[i] == load.base[i]);
    walk(&other, &d->init, offsetof(entry_t, init));
    CHECK(other.n == load.n - 1);   /* all but the program */
}
/* the names from the list's entry `from` on, each with a blank */
static void names_from(char *b, int from)
{
    for (int i = from; i < load.n; i++) { for (const char *p = load.name[i]; *p;) *b++ = *p++; *b++ = ' '; }
    *b = 0;
}
/* want: recorded names; those Titania has no DLL for (it says so itself: LoadLibrary fails) are left out, nothing else is */
static void expect(const char *want, const char *more, int from)
{
    static char have[1024], w[1024];
    names_from(have, from);
    char *o = w;
    for (const char *p = want; *p;) {
        char one[32];
        int k = 0;
        while (*p != ' ') one[k++] = *p++;
        one[k] = 0; p++;
        if (same(one, "msvcp_win.dll") && !LoadLibraryA(one)) { CHECK(GetLastError() == ERROR_MOD_NOT_FOUND); continue; }
        for (int i = 0; i < k; i++) *o++ = one[i];
        *o++ = ' ';
    }
    while (*more) *o++ = *more++;
    *o = 0;
    if (!same(have, w)) { fail_(__LINE__, "module list"); put("  have "); put(have); put("\n  want "); put(w); put("\n"); }
}
static list_t first;
/* own_dirs: the program's search rules leave system32 out before the first socket */
static void row(int r, BOOL own_dirs)
{
    lists_agree();
    expect("ntdll.dll KERNEL32.DLL KERNELBASE.dll ", "", 1);
    const int from = load.n;
    HMODULE m = LoadLibraryA(rows[r].dll);
    CHECK(m != NULL);
    lists_agree();
    expect(rows[r].with, same(rows[r].dll, "shell32.dll") ? shell32_more : "", from);
    for (int i = from; i < load.n; i++) CHECK(GetModuleHandleA(load.name[i]) == (HMODULE)load.base[i]);
    CHECK(m == (HMODULE)load.base[from]);
    CHECK(from < other.n && find(&other, load.name[from + 1]) < find(&other, load.name[from]));   /* what it needs is initialised first */
    if (same(rows[r].dll, "ws2_32.dll")) {
        if (own_dirs) CHECK(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR));
        const int n = load.n;
        WSADATA wd;
        int (WSAAPI *start)(WORD, WSADATA *) = (void *)GetProcAddress(m, "WSAStartup");
        SOCKET (WSAAPI *sock)(int, int, int) = (void *)GetProcAddress(m, "socket");
        CHECK(start(0x0202, &wd) == 0);
        lists_agree();
        CHECK(load.n == n);
        CHECK(sock(AF_INET, SOCK_STREAM, 0) != INVALID_SOCKET);
        lists_agree();
        expect("mswsock.dll ", "", n);
        CHECK(sock(AF_INET, SOCK_DGRAM, 0) != INVALID_SOCKET);
        lists_agree();
        CHECK(load.n == n + 1);
    }
    if (same(rows[r].dll, "advapi32.dll")) {   /* LoadLibrary: "the system unloads" what nothing references any more; a second load brings it again */
        first = other;
        HMODULE held = LoadLibraryA("sechost.dll");
        CHECK(held == GetModuleHandleA("sechost.dll"));
        CHECK(FreeLibrary(m));
        lists_agree();   /* (not by GetModuleHandle, which loads advapi32 and msvcrt itself in Titania) */
        expect("sechost.dll ", "", from);
        CHECK(FreeLibrary(held));
        lists_agree();
        CHECK(load.n == from);
        CHECK(LoadLibraryA("advapi32.dll") != NULL);
        lists_agree();
        expect(rows[r].with, "", from);
        for (int i = 0; i < first.n; i++) CHECK(same(other.name[i], first.name[i]));   /* initialised in the same order as the first time */
    }
}
/* the check of wave_1395_h3_deadlock_vk_leaks (#535) for a program that has no win32u yet: the index of module addresses, built
 * before win32u loads, knows it afterwards */
static void address_index(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll"), m = NULL;
    const DWORD how = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    CHECK(GetModuleHandleA("win32u.dll") == NULL);
    CHECK(GetModuleHandleExA(how, (LPCSTR)GetProcAddress(k32, "CreateFileW"), &m) && m == k32);
    HMODULE w = LoadLibraryA("win32u.dll");
    FARPROC dc = GetProcAddress(w, "NtUserGetDC");
    CHECK(w != NULL && dc != NULL);
    m = NULL;
    CHECK(GetModuleHandleExA(how, (LPCSTR)dc, &m) && m == w);
}
static void trace(void)
{
    LONG (NTAPI *open)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void **) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenProcess");
    OBJECT_ATTRIBUTES oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    void *cid[2] = { (void *)(ULONG_PTR)0x7FFFFFF0, NULL };
    HANDLE h = NULL;
    CHECK(open(&h, PROCESS_QUERY_LIMITED_INFORMATION, &oa, cid) == (LONG)0xC000000B);
    HMODULE v = LoadLibraryA("version.dll");
    DWORD (WINAPI *sz)(LPCWSTR, DWORD *) = (void *)GetProcAddress(v, "GetFileVersionInfoSizeW");
    BOOL (WINAPI *exa)(DWORD, LPCSTR, DWORD, DWORD, void *) = (void *)GetProcAddress(v, "GetFileVersionInfoExA");
    static char data[8192];
    DWORD zero = 1;
    CHECK(sz(L"C:\\windows\\system32\\kernel32.dll", &zero) > 0 && zero == 0);
    CHECK(exa(0, "C:\\windows\\system32\\user32.dll", 0, sizeof data, data));
    SetLastError(0);
    CHECK(sz(L"C:\\no\\such\\file.dll", NULL) == 0 && GetLastError() != 0);
}
static int all(void)
{
    char self[MAX_PATH], cmd[MAX_PATH + 16];
    CHECK(GetModuleFileNameA(NULL, self, MAX_PATH) != 0);
    for (int r = 0; r <= ROWS + 1; r++) {   /* (the last two: address_index, the first socket without system32 in the search rules) */
        char *c = cmd;
        *c++ = '"';
        for (const char *p = self; *p;) *c++ = *p++;
        *c++ = '"'; *c++ = ' '; *c++ = (char)('0' + r); *c = 0;
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        DWORD code = 99;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
        CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    }
    return fails;
}
#ifdef _WIN64
void entry(void)
#else
__attribute__((force_align_arg_pointer)) void entry(void)
#endif
{
    const char *c = GetCommandLineA();
    if (*c == '"') { c++; while (*c && *c != '"') c++; if (*c) c++; }
    else while (*c && *c != ' ') c++;
    while (*c == ' ') c++;
    const char *done;
    if (*c >= '0' && *c < '0' + ROWS) { row(*c - '0', FALSE); done = rows[*c - '0'].dll; }
    else if (*c == '0' + ROWS) { address_index(); done = "address index"; }
    else if (*c == '1' + ROWS) { row(1, TRUE); done = "ws2_32.dll without system32 in the search rules"; }
    else if (*c == 't') { trace(); done = "trace"; }
    else { all(); done = "all"; }
    put(fails ? "LOADED MODULES FAILED " : "LOADED MODULES OK "); put(done); put("\n");
    flush();
    ExitProcess(fails ? 1 : 0);
}
