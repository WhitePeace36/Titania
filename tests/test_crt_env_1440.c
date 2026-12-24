/*
 * The environment of the C runtimes, ucrtbase.dll and msvcrt.dll, as recorded on Windows 11 26100 (win-26100-q1440, run 24, sweep380
 * env.*, and run 25, sweep384 spawn.*; x64 and x86; what no row says is marked):
 *   tables  W19-181, CRTR-8: _environ and _wenviron belong to the program: getenv reads the table they name, also an emptied one or
 *           none (a child per DLL: Windows was asked without a wide table; with both tables: what 185df4258 answered); bad memory in it is the program's own access violation (it ended the process under the runtime's lock)
 *   spawn   W19-182: the child of _spawnve and _execve gets its list and SystemRoot, errno stays; a block for CreateProcess arrives as
 *           it is but for the names that differ between 64 and 32 bits
 *   cost    instructions of a getenv (under step_count.py)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <process.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c) && ++fails <= 60) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static HMODULE dll[2];
static const char *const dll_name[2] = { "ucrtbase", "msvcrt" };
#define SYM(d, n) ((void *)GetProcAddress(dll[d], n))
static const char *txt(const char *s) { return s ? s : "NULL"; }

/* one front for both kinds of character: w 1 is _wgetenv and its kin */
static void *str(int w, const char *s)   /* never freed: a table may name it */
{
    if (!w) return _strdup(s);
    WCHAR *r = malloc((strlen(s) + 1) * sizeof(WCHAR));
    for (size_t i = 0; i <= strlen(s); i++) r[i] = (unsigned char)s[i];
    return r;
}
static const char *narrow(int w, const void *s)
{
    static __thread char buf[4][300]; static __thread int at;
    if (!s) return NULL;
    char *b = buf[at++ & 3];
    size_t i = 0;
    for (; i < 299; i++) if (!(b[i] = w ? (char)((const WCHAR *)s)[i] : ((const char *)s)[i])) break;
    b[i] = 0;
    return b;
}
static const char *get(int d, int w, const char *n)
{
    void *(__cdecl *f)(const void *) = SYM(d, w ? "_wgetenv" : "getenv"), *a = str(w, n);
    const char *r = narrow(w, f(a));
    free(a);
    return r;
}
static int put(int d, int w, const char *n, const char *v) { return ((int (__cdecl *)(const void *, const void *))SYM(d, w ? "_wputenv_s" : "_putenv_s"))(str(w, n), str(w, v)); }
static void ***table(int d, int w)
{
    if (w) get(d, 1, "PATH");   /* the wide table comes with its first use */
    if (d) return SYM(d, w ? "_wenviron" : "_environ");
    return ((void ***(__cdecl *)(void))SYM(d, w ? "__p__wenviron" : "__p__environ"))();
}
static int is(const char *a, const char *b) { return a && b ? !strcmp(a, b) : a == b; }

static void *g_page; static int g_hits; static DWORD g_code; static ULONG_PTR g_at;
static LONG CALLBACK opens_page(EXCEPTION_POINTERS *e)   /* the program's handler makes the memory readable: the call goes on */
{
    DWORD old;
    if (!g_page || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_hits++; g_code = e->ExceptionRecord->ExceptionCode; g_at = e->ExceptionRecord->ExceptionInformation[1];
    return VirtualProtect(g_page, 4096, PAGE_READWRITE, &old) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static void lock_page(void) { DWORD old; g_hits = 0; g_at = 0; VirtualProtect(g_page, 4096, PAGE_NOACCESS, &old); }
#define FAULTED (g_hits == 1 && g_at - (ULONG_PTR)g_page < 4096)

/* one of the two tables is set to NULL while the other one is there. Not recorded: Titania makes it again from the process environment */
static void test_one_of_two(int d, int w)
{
    void ***pe = table(d, w); const char *g;
    get(d, !w, "PATH");
    *pe = NULL;
    CHECK((g = get(d, w, "PATH")) && strlen(g) > 9, "%s %d: NULL with the other table there: PATH=%s", dll_name[d], w, txt(g));
    *pe = NULL;
    CHECK(!put(d, w, "Q", "6") && is(get(d, w, "Q"), "6") && get(d, w, "PATH"), "%s %d: _putenv_s then: Q=%s PATH=%s", dll_name[d], w, txt(get(d, w, "Q")), txt(get(d, w, "PATH")));
    *pe = NULL;
    CHECK(!put(d, !w, "Q", "7") && is(get(d, w, "Q"), "7") && get(d, w, "PATH"), "%s %d: _putenv_s of the other kind: Q=%s PATH=%s", dll_name[d], w, txt(get(d, w, "Q")), txt(get(d, w, "PATH")));
    put(d, w, "Q", "");
}
/* environ_is_NULL, as recorded: the process has a narrow table only */
static void test_none(int d)
{
    char ***pe = d ? SYM(d, "_environ") : ((char ***(__cdecl *)(void))SYM(d, "__p__environ"))();
    const char *const dn = dll_name[d], *g = get(d, 0, "PATH");
    CHECK(g && strlen(g) > 9, "%s: PATH=%s", dn, txt(g));
    *pe = NULL;
    CHECK(!get(d, 0, "PATH") && !get(d, 0, "Q"), "%s: environ = NULL: PATH=%s", dn, txt(get(d, 0, "PATH")));
    int n = put(d, 0, "Q", "6");
    if (d) CHECK(!n && is(get(d, 0, "Q"), "6") && !get(d, 0, "PATH") && *pe && is((*pe)[0], "Q=6"), "%s: _putenv_s without a table: %d, Q=%s", dn, n, txt(get(d, 0, "Q")));
    else CHECK(!n && !get(d, 0, "Q") && !get(d, 0, "PATH") && !*pe, "%s: _putenv_s without a table: %d, Q=%s", dn, n, txt(get(d, 0, "Q")));
    CHECK(GetEnvironmentVariableA("PATH", NULL, 0) > 5, "%s: the process environment changed", dn);
}
static void test_table(int d, int w)
{
    const char *const dn = dll_name[d];
    void ***pe = table(d, w), **const start = *pe, *first;
    const char *g;
    DWORD n;
    char b[64] = ""; void *out = NULL; size_t len = 0;
    CHECK(start && start[0] && (g = get(d, w, "PATH")) && strlen(g) > 9, "%s %d: no table", dn, w);
    if (!start || !start[0]) return;

    /* environ_is_another_table */
    void *mine[] = { str(w, "PATH=mine"), str(w, "Q=5"), NULL };
    *pe = mine;
    g = get(d, w, "PATH"); CHECK(is(g, "mine"), "%s %d: another table: PATH=%s", dn, w, txt(g));
    g = get(d, w, "q"); CHECK(is(g, "5"), "%s %d: another table: Q=%s", dn, w, txt(g));
    CHECK(*pe == mine, "%s %d: the table was replaced", dn, w);
    CHECK(GetEnvironmentVariableA("PATH", NULL, 0) > 5 && !GetEnvironmentVariableA("Q", NULL, 0), "%s %d: the process environment changed", dn, w);
    CHECK(!((int (__cdecl *)(size_t *, void *, size_t, const void *))SYM(d, w ? "_wgetenv_s" : "getenv_s"))(&len, b, 32, str(w, "Q")) && len == 2 && is(narrow(w, b), "5"), "%s %d: getenv_s %s", dn, w, narrow(w, b));
    int (__cdecl *dup)(void *, size_t *, const void *) = SYM(d, w ? "_wdupenv_s" : "_dupenv_s");
    if (dup) CHECK(!dup(&out, &len, str(w, "PATH")) && len == 5 && is(narrow(w, out), "mine"), "%s %d: _dupenv_s %s", dn, w, txt(narrow(w, out)));
    mine[1] = mine[0]; mine[0] = str(w, "Q=7");   /* in another order */
    CHECK(is(get(d, w, "Q"), "7") && is(get(d, w, "PATH"), "mine"), "%s %d: the entries changed places", dn, w);
    SetEnvironmentVariableA("Q", "8");
    CHECK(is(get(d, w, "Q"), "7"), "%s %d: a table is no view of the process environment", dn, w);
    SetEnvironmentVariableA("Q", NULL);
    /* Windows ends the program here (C0000374: it frees an entry that is no heap block). Not ours to repeat: the runtime takes a copy */
    first = mine[0];
    n = put(d, w, "Q", "6");
    CHECK(!n && is(get(d, w, "Q"), "6") && is(get(d, w, "PATH"), "mine") && mine[0] == first, "%s %d: _putenv_s on it: %lu, Q=%s PATH=%s", dn, w, n, txt(get(d, w, "Q")), txt(get(d, w, "PATH")));
    CHECK(!put(d, w, "R", "1") && !put(d, w, "Q", "") && !get(d, w, "Q") && is(get(d, w, "R"), "1") && is(get(d, w, "PATH"), "mine"), "%s %d: a new and a deleted variable", dn, w);
    put(d, w, "R", "");

    /* bad memory: the program's exception, with no lock held: its handler can call the runtime and the call goes on */
    char *page = g_page = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    n = w ? 6 : 3;                                       /* "Q=9" ends the first page, its end is on the next */
    memcpy(page + 4096 - n, str(w, "Q=9"), n);
    void *bad[] = { str(w, "PATH=bad"), page + 4096 - n, NULL };
    *pe = bad;
    lock_page(); g = get(d, w, "Q"); CHECK(is(g, "9") && FAULTED, "%s %d: getenv of unreadable text: %s, %d faults", dn, w, txt(g), g_hits);
    lock_page(); n = put(d, w, "Q", "4"); CHECK(!n && is(get(d, w, "Q"), "4") && FAULTED, "%s %d: _putenv_s over unreadable text: %lu, %d faults", dn, w, n, g_hits);
    memcpy(page, mine, sizeof mine);
    *pe = (void **)page;
    lock_page(); g = get(d, w, "PATH"); CHECK(is(g, "mine") && FAULTED, "%s %d: getenv in an unreadable table: %s, %d faults", dn, w, txt(g), g_hits);
    g_page = NULL;
    *pe = start; VirtualFree(page, 0, MEM_RELEASE);

    /* environ[0] = NULL, in a table of the runtime's (the first change copies the initial one) */
    CHECK(!put(d, w, "Q", ""), "%s %d: _putenv_s", dn, w);
    void **own = *pe; first = own[0];
    own[0] = NULL;
    CHECK(!get(d, w, "PATH") && !get(d, w, "Q"), "%s %d: environ[0] = NULL: PATH=%s", dn, w, txt(get(d, w, "PATH")));
    n = put(d, w, "Q", "6");
    CHECK(!n && is(get(d, w, "Q"), "6") && !get(d, w, "PATH") && *pe && is(narrow(w, (*pe)[0]), "Q=6"), "%s %d: _putenv_s then: %lu, Q=%s", dn, w, n, txt(get(d, w, "Q")));
    CHECK(GetEnvironmentVariableA("PATH", NULL, 0) > 5, "%s %d: the process environment changed", dn, w);
    put(d, w, "Q", "");

    *pe = start;
    CHECK((g = get(d, w, "PATH")) && strlen(g) > 9, "%s %d: the first table again: PATH=%s", dn, w, txt(g));
}

static volatile LONG g_stop, g_wrong;
static DWORD WINAPI reads(void *arg)
{
    int d = (int)(intptr_t)arg;
    while (!g_stop) { const char *g = get(d, 0, "WHO"); if (!is(g, "a") && !is(g, "bb")) InterlockedIncrement(&g_wrong); }
    return 0;
}
static void *g_short[101];
static DWORD WINAPI shortens(void *arg)
{
    (void)arg;
    while (!g_stop) { *(void *volatile *)&g_short[1] = NULL; *(void *volatile *)&g_short[1] = "X=1"; }
    return 0;
}
static void test_shortened(int d)   /* _putenv_s copies the program's table while another thread ends it earlier and later */
{
    void ***pe = table(d, 0), **start = *pe; int wrong = 0;
    for (int i = 0; i < 100; i++) g_short[i] = "X=1";
    g_stop = 0;
    HANDLE t = CreateThread(NULL, 0, shortens, NULL, 0, NULL);
    for (int i = 0; i < 1000; i++) { *pe = g_short; wrong += put(d, 0, "NEW", "1") || !is(get(d, 0, "X"), "1"); }
    g_stop = 1;
    WaitForSingleObject(t, INFINITE);
    CHECK(!wrong, "%s: %d wrong answers while the table was shortened", dll_name[d], wrong);
    *pe = start; put(d, 0, "NEW", "");
}
static void test_threads(int d)   /* one thread changes the pointer and the variables while others read */
{
    void ***pe = table(d, 0), **start = *pe, *a[] = { "X=1", "WHO=a", NULL }, *b[] = { "WHO=bb", NULL };
    *pe = a; g_stop = g_wrong = 0;
    HANDLE t[2];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, reads, (void *)(intptr_t)d, 0, NULL);
    for (int i = 0; i < 20000; i++) { *pe = i & 1 ? a : b; if (i % 100 == 0) put(d, 0, "OTHER", i & 128 ? "1" : ""); }
    g_stop = 1;
    WaitForMultipleObjects(2, t, TRUE, INFINITE);
    CHECK(!g_wrong, "%s: %ld wrong answers while the table changed", dll_name[d], g_wrong);
    *pe = start; put(d, 0, "OTHER", "");
}

/* ---- children */
static void out(const char *s) { DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &n, NULL); }
static char g_me[MAX_PATH];
static void CALLBACK fls_(void *p) { (void)p; out("FLS-callback "); }
static int child(int argc, char **argv)
{
    if (!strcmp(argv[2], "env")) {   /* the names, and A's and B's values; full: only that there are many */
        char *e = GetEnvironmentStringsA(); int n = 0;
        for (char *p = e; *p; p += strlen(p) + 1) {
            char b[60], *q; snprintf(b, sizeof b, "%.40s ", p); n++;
            if (argc > 3) continue;
            if ((q = strchr(b + 1, '=')) && b[1] != '=') strcpy(q, " ");
            out(b);
        }
        if (argc > 3) out(n > 15 ? "full" : "little");
        return 44;
    }
    if (!strcmp(argv[2], "values")) {
        static const char *const names[] = { "ProgramFiles", "CommonProgramFiles", "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432" };
        for (int i = 0; i < 4; i++) { char v[80] = "-"; GetEnvironmentVariableA(names[i], v, 80); out(v); out("|"); }
        return 44;
    }
    if (!strcmp(argv[2], "block")) {
        WCHAR *e = NULL; char b[300];
        BOOL (WINAPI *make)(void **, HANDLE, BOOL) = (void *)GetProcAddress(LoadLibraryA("userenv"), "CreateEnvironmentBlock");
        if (make((void **)&e, NULL, argc > 3)) for (; *e; e += wcslen(e) + 1) { snprintf(b, sizeof b, "%ls|", e); out(b); }
        return 44;
    }
    int d = atoi(argv[3]);
    if (!strcmp(argv[2], "null")) { test_none(d); return fails; }
    const char *av[] = { "x", "child", "env", NULL }, *ev[] = { "A=1", NULL };
    FlsSetValue(FlsAlloc(fls_), (void *)1);
    ((intptr_t (__cdecl *)(const char *, const char *const *, const char *const *))SYM(d, "_execve"))(g_me, av, ev);
    out("came back ");
    return 1;
}
static HANDLE g_r, g_w, g_old;
static void listen_(void) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; CreatePipe(&g_r, &g_w, &sa, 0); g_old = GetStdHandle(STD_OUTPUT_HANDLE); SetStdHandle(STD_OUTPUT_HANDLE, g_w); }
static const char *heard(void)   /* until the last child has closed its end */
{
    static char b[4096]; DWORD n, at = 0;
    SetStdHandle(STD_OUTPUT_HANDLE, g_old); CloseHandle(g_w);
    while (at < sizeof b - 1 && ReadFile(g_r, b + at, sizeof b - 1 - at, &n, NULL) && n) at += n;
    b[at] = 0; CloseHandle(g_r);
    return b;
}
static const char *created(const WCHAR *mode, const void *block)
{
    WCHAR cl[MAX_PATH + 40]; STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    swprintf(cl, MAX_PATH + 40, L"\"%hs\" child %ls", g_me, mode);
    listen_();
    BOOL ok = CreateProcessW(NULL, cl, NULL, NULL, TRUE, CREATE_UNICODE_ENVIRONMENT, (void *)block, NULL, &si, &pi);
    const char *h = heard();
    if (!ok) return "no child";
    WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return h;
}
static void test_spawn(void)
{
    const char *h;
    for (int d = 0; d < 2; d++) {   /* (both DLLs on x64 and x86 the same: run 25, sweep384 spawn.*) */
        const char *const dn = dll_name[d];
        int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))();
        intptr_t r;
        for (int w = 0; w < 2; w++) {
            intptr_t (__cdecl *spawnve)(int, const void *, void *const *, void *const *) = SYM(d, w ? "_wspawnve" : "_spawnve");
            void *av[] = { str(w, "x"), str(w, "child"), str(w, "env"), NULL, NULL }, *ev[] = { str(w, "A=1"), NULL }, *ev2[] = { str(w, "systemroot=C:\\windows"), str(w, "B=2"), NULL };
            listen_(); *e = 77; r = spawnve(_P_WAIT, str(w, g_me), av, ev); int err = *e; h = heard();
            CHECK(r == 44 && err == 77 && !strcmp(h, "A=1 SystemRoot "), "%s %d: _spawnve: %d, errno %d, the child has=[%s]", dn, w, (int)r, err, h);
            listen_(); *e = 77; r = spawnve(_P_WAIT, str(w, g_me), av, ev2); err = *e; h = heard();
            CHECK(r == 44 && err == 77 && !strcmp(h, "systemroot B=2 "), "%s %d: _spawnve with a SystemRoot: %d, errno %d, the child has=[%s]", dn, w, (int)r, err, h);
            listen_(); *e = 77; r = spawnve(_P_WAIT, str(w, g_me), av, ev + 1); err = *e; h = heard();
            CHECK(r == 44 && err == 77 && !strcmp(h, "SystemRoot "), "%s %d: _spawnve with an empty list: %d, errno %d, the child has=[%s]", dn, w, (int)r, err, h);
            av[3] = str(w, "count");
            listen_(); *e = 77; r = spawnve(_P_WAIT, str(w, g_me), av, NULL); err = *e; h = heard();
            CHECK(r == 44 && err == 77 && !strcmp(h, "full"), "%s %d: _spawnve without a list: %d, errno %d, the child's environment is %s", dn, w, (int)r, err, h);
        }
        const char *av[] = { "x", "child", "env", "count", NULL };
        listen_(); *e = 77; r = ((intptr_t (__cdecl *)(int, const char *, const char *const *))SYM(d, "_spawnv"))(_P_WAIT, g_me, av); int err = *e; h = heard();
        CHECK(r == 44 && err == 77 && !strcmp(h, "full"), "%s: _spawnv: %d, errno %d, the child's environment is %s", dn, (int)r, err, h);
        *e = 77; r = ((intptr_t (__cdecl *)(int, const char *, const char *const *))SYM(d, "_spawnv"))(_P_WAIT, "C:\\no such program.exe", av);
        CHECK(r == -1 && *e == ENOENT, "%s: _spawnv of nothing: %d, errno %d", dn, (int)r, *e);
        WCHAR mode[] = { L'e', L'x', L'e', L'c', L' ', (WCHAR)(L'0' + d), 0 };
        h = created(mode, NULL);
        CHECK(!strcmp(h, "FLS-callback A=1 SystemRoot "), "%s: _execve: [%s]", dn, h);
    }
    /* CreateEnvironmentBlock names the system's variables, whatever its caller was started with (documented) */
    static const char *const names[] = { "A", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432",
        "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot" };
    SetEnvironmentVariableA("A", "1");
    for (int inherit = 0; inherit < 2; inherit++) {
        char want[4096] = "", v[300];
        for (int i = 0; i < 15; i++) {
            if (!inherit && (i == 0 || i == 6)) continue;
            if (GetEnvironmentVariableA(names[i], v, 300)) sprintf(want + strlen(want), "%s=%s|", names[i], v);
        }
        h = created(inherit ? L"block inherit" : L"block", L"A=1\0SystemRoot=C:\\windows\0");
        CHECK(!strcmp(h, want), "CreateEnvironmentBlock(%d) in a child with a small block:\n %s\n wanted\n %s", inherit, h, want);
    }
    SetEnvironmentVariableA("A", NULL);
    h = created(L"env", L"B=2\0");
    CHECK(!strcmp(h, "B=2 "), "CreateProcess with a block: the child has=[%s]", h);
    /* the block of a parent of the other kind, and what it means here (documented for WOW64; tests/shelldefaults.c has the recorded one) */
    if (sizeof(void *) == 8) {
        h = created(L"values", L"CommonProgramFiles=c86\0CommonProgramW6432=c64\0PROCESSOR_ARCHITECTURE=x86\0PROCESSOR_ARCHITEW6432=AMD64\0ProgramFiles=p86\0ProgramW6432=p64\0");
        CHECK(!strcmp(h, "p64|c64|AMD64|-|"), "64-bit child of a 32-bit parent: %s", h);
    } else {
        h = created(L"values", L"CommonProgramFiles=c64\0CommonProgramFiles(x86)=c86\0PROCESSOR_ARCHITECTURE=AMD64\0ProgramFiles=p64\0ProgramFiles(x86)=p86\0");
        CHECK(!strcmp(h, "p86|c86|x86|AMD64|"), "32-bit child of a 64-bit parent: %s", h);
    }
}

/* x64, x86: what it cost when only the runtime's own table was read (185df4258; 5 more for the first variable) */
static const int at_most[2][2][4] = { { { 292, 888, 334, 958 }, { 315, 1320, 411, 1480 } }, { { 309, 1200, 357, 1280 }, { 333, 1749, 441, 1929 } } };
static void test_cost(void)   /* 30 variables: the first and the last one are asked for */
{
    for (int w = 0; w < 2; w++) {
        void ***pe = table(0, w); int n, locked;
        for (const char *e; (e = narrow(w, (*pe)[0])); ) { char name[300]; strcpy(name, e); *strchr(name + 1, '=') = 0; if (put(0, w, name, "")) break; }
        for (int i = 0; i < 30; i++) { char name[32]; sprintf(name, "%c%cNAME_%d", 'A' + i % 7, 'A' + i % 26, i); put(0, w, name, "some value"); }
        void *(__cdecl *f)(const void *) = SYM(0, w ? "_wgetenv" : "getenv"), *r;
        for (int k = 0; k < 4; k++) {
            static const char *const names[4] = { "AANAME_0", "BDNAME_29", "aaname_0", "bdname_29" };
            void *name = str(w, names[k]);
            CHECK(f(name) != NULL, "the variable");
            __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
            r = f(name);
            __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
            printf("%s %s: %d instructions, %d with a lock\n", w ? "_wgetenv" : "getenv", names[k], n, locked);
            CHECK(r && n > 50 && n <= at_most[sizeof(void *) == 4][w][k], "%s %s: %d instructions", w ? "_wgetenv" : "getenv", names[k], n);
        }
    }
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameA(NULL, g_me, MAX_PATH);
    for (int d = 0; d < 2; d++) dll[d] = LoadLibraryA(dll_name[d]);
    int (__cdecl *init)(void) = SYM(0, "_initialize_narrow_environment");
    if (init) init();
    if (argc > 2 && !strcmp(part, "child")) return child(argc, argv);
    if (!strcmp(part, "tables")) {
        for (int d = 0; d < 2; d++) {
            WCHAR mode[] = { L'n', L'u', L'l', L'l', L' ', (WCHAR)(L'0' + d), 0 };
            const char *h = created(mode, NULL);
            CHECK(!*h, "a program of its own:\n%s", h);
        }
        for (int d = 0; d < 2; d++) for (int w = 0; w < 2; w++) test_one_of_two(d, w);
        AddVectoredExceptionHandler(1, opens_page);
        for (int d = 0; d < 2; d++) for (int w = 0; w < 2; w++) test_table(d, w);
        for (int d = 0; d < 2; d++) { test_threads(d); test_shortened(d); }
    } else if (!strcmp(part, "spawn")) test_spawn();
    else if (!strcmp(part, "cost")) test_cost();
    else { printf("tables, spawn or cost\n"); return 2; }
    if (fails) { printf("CRT ENV %s FAILED: %d\n", part, fails); return 1; }
    printf("CRT ENV %s OK\n", part);
    return 0;
}
