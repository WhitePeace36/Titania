/*
 * test_crt_recorded_1440: what both C runtimes answer, as recorded on Windows 11 26100 (win-26100-q1440 run 29 sweep458 crt.*, run 22 sweep344
 * exit.*, run 21 sweep327 stat.*).
 *   calls   _cwait of no process (CRS-3), _spawn* with a mode that is none (CRS-17), the sign of a NaN (CRS-15), _stat64 before 1970 and
 *           after 3000 (W19-113)
 *   cwait, modes, nans, times: one of them alone (without the repair _cwait waits for ever)
 *   exits   exit on two threads (CRTR-3), each case in a child: exit <dll> <how>. The cases "lock_8", "ExitThread", "longjmp" and "full_pipe"
 *           (CRW2-1 to 3) are not recorded: the program has to come to its end there, as it did before exit waited for another thread
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int checks, failures, ms, hits;
static HMODULE dll;
static const char *dll_name;
static char me[MAX_PATH];
#define FN(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))(void *)GetProcAddress(dll, name))
#define E (*FN(int *, "_errno", void)())
#define CHECK(ok, ...) do { checks++; if (!(ok)) { failures++; printf("FAIL %s ", dll_name); printf(__VA_ARGS__); printf("\n"); } } while (0)
static void __cdecl handler(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; hits++; }

/* a wait that comes to no end is one failure, not a hang of the test */
static intptr_t waited; static int status_, error_;
static DWORD WINAPI waiter(void *h) { status_ = 77; E = 88; waited = FN(intptr_t, "_cwait", int *, intptr_t, int)(&status_, (intptr_t)h, 0); error_ = E; return 0; }
static void no_process(void)
{
    static const intptr_t bad[] = { -1, -2, 0, 0x1234 };
    for (int i = 0; i < 4; i++) {
        HANDLE t = CreateThread(NULL, 0, waiter, (void *)bad[i], 0, NULL);
        if (WaitForSingleObject(t, 1000)) { CHECK(0, "_cwait(%d) waits for ever", (int)bad[i]); continue; }
        CloseHandle(t);
        CHECK(waited == -1 && error_ == 10 && status_ == (ms && i < 2 ? 77 : -1) && !hits, "_cwait(%d): %d errno %d status %d handler %d", (int)bad[i], (int)waited, error_, status_, hits);
    }
    E = 88; CHECK(FN(intptr_t, "_cwait", int *, intptr_t, int)(NULL, -1, 0) == -1 && E == 10, "_cwait without a status: errno %d", E);
    const char *const argv[] = { me, "code", NULL };
    const intptr_t p = FN(intptr_t, "_spawnv", int, const char *, const char *const *)(1, me, argv);
    CHECK(p != -1 && FN(intptr_t, "_cwait", int *, intptr_t, int)(&status_, p, 0) == p && status_ == 5, "_cwait of a program: status %d", status_);
}
static void modes(void)
{
    static const int bad[] = { 77, -1, 5, -2147483647 - 1 };
    const char *const argv[] = { me, "code", NULL }, *const env[] = { "A=1", NULL };
    WCHAR w[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, me, -1, w, MAX_PATH);
    const WCHAR *const wargv[] = { w, L"code", NULL }, *const wenv[] = { L"A=1", NULL };
    typedef const char *A; typedef const char *const *AV; typedef const WCHAR *W; typedef const WCHAR *const *WV;
    for (int i = 0; i < 4; i++) for (int k = 0; k < 16; k++) {
        static const char *const name[] = { "_spawnv", "_spawnve", "_spawnvp", "_spawnvpe", "_spawnl", "_spawnle", "_spawnlp", "_spawnlpe" };
        char n[20]; intptr_t r; const int m = bad[i], wide = k > 7;
        snprintf(n, sizeof n, wide ? "_w%s" : "%s", name[k & 7] + wide);
        E = 88; hits = 0;
        if (k < 4) r = k & 1 ? FN(intptr_t, n, int, A, AV, AV)(m, me, argv, env) : FN(intptr_t, n, int, A, AV)(m, me, argv);
        else if (k < 8) r = FN(intptr_t, n, int, A, A, ...)(m, me, me, "code", NULL, env);
        else if (k < 12) r = k & 1 ? FN(intptr_t, n, int, W, WV, WV)(m, w, wargv, wenv) : FN(intptr_t, n, int, W, WV)(m, w, wargv);
        else r = FN(intptr_t, n, int, W, W, ...)(m, w, w, L"code", NULL, wenv);
        CHECK(r == -1 && E == 22 && hits == !ms, "%s(%d): %d errno %d handler %d", n, m, (int)r, E, hits);
    }
    E = 88; hits = 0;
    CHECK(FN(intptr_t, "_spawnvp", int, A, AV)(0, me, argv) == 5 && E == 88 && !hits, "_spawnvp(0): errno %d handler %d", E, hits);
    const intptr_t p = FN(intptr_t, "_spawnvp", int, A, AV)(3, me, argv);
    CHECK(p != -1 && E == 88 && !hits, "_spawnvp(3): errno %d handler %d", E, hits);
    if (p != -1) CloseHandle((HANDLE)p);
}
static void nan_is(const char *what, double d, int set)
{
    union { double d; uint64_t u; } v = { d };
    CHECK(v.u == (set ? 0xFFF8000000000000ull : 0x7FF8000000000000ull), "%s: %016llX", what, (unsigned long long)v.u);
}
static void nanf_is(const char *what, float f, int set)
{
    union { float f; uint32_t u; } v = { f };
    CHECK(v.u == (set ? 0xFFC00000u : 0x7FC00000u), "%s: %08X", what, v.u);
}
static void nans(void)
{
    const int x64 = sizeof(void *) == 8;
    const struct { const char *name; double x; int set, set86, both, f86; } t[] = {   /* both: in msvcrt.dll too; f86: a float form on x86 too */
        { "acos", 2, 1, 1, 1, 0 }, { "asin", 2, 1, 1, 1, 0 }, { "log10", -1, 1, 1, 1, 0 }, { "log", -1, 1, 1, 1, 0 }, { "sqrt", -1, 1, 1, 1, 0 },
        { "sin", INFINITY, 1, 1, 1, 0 }, { "cos", INFINITY, 1, 1, 1, 0 }, { "tan", INFINITY, 1, 1, 1, 0 }, { "tgamma", -1, 0, 0, 0, 1 },
        { "acosh", 0.5, 0, 0, 0, 1 }, { "atanh", 2, 0, 0, 0, 1 }, { "log1p", -2, 0, 0, 0, 1 }, { "log2", -1, 1, 0, 0, 1 } };
    for (int i = 0; i < 13; i++) {
        char n[12]; const int set = x64 ? t[i].set : t[i].set86;
        if (ms && !t[i].both) continue;
        nan_is(t[i].name, FN(double, t[i].name, double)(t[i].x), set);
        snprintf(n, sizeof n, "%sf", t[i].name);
        if (x64 || t[i].f86) nanf_is(n, FN(float, n, float)((float)t[i].x), set);
    }
    nan_is("_y0", FN(double, "_y0", double)(-1), 1);
    nan_is("pow", FN(double, "pow", double, double)(-1, 0.5), 1);
    nan_is("fmod", FN(double, "fmod", double, double)(1, 0), ms || !x64);
}
static void times(void)
{
    static const struct { const char *year; ULONGLONG ft; LONGLONG t; } d[] = { { "1890", 0x0144D9D6D3B24000, -1 }, { "1969", 0x019DA4F6EE2F4000, -1 },
        { "2040", (2219900890ull + 11644473600ull) * 10000000, 2219900890 }, { "2110", (4417977600ull + 11644473600ull) * 10000000, 4417977600 },
        { "3005", 0x06291D3FE3174000, -1 } };
    char f[MAX_PATH]; GetTempPathA(MAX_PATH - 30, f); sprintf(f + strlen(f), "crt_recorded_%lu", GetCurrentProcessId());
    WCHAR w[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, f, -1, w, MAX_PATH);
    HANDLE h = CreateFileA(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    for (int i = 0; i < 5; i++) for (int only = 0; only < 2; only++) {
        const ULONGLONG in_range = (1577836800ull + 11644473600ull) * 10000000;
        FILETIME a, m; memcpy(&a, only ? &in_range : &d[i].ft, 8); memcpy(&m, &d[i].ft, 8);
        CHECK(SetFileTime(h, &a, &a, &m), "SetFileTime %s: %lu", d[i].year, GetLastError());
        for (int k = 0; k < 2; k++) {
            struct __stat64 s; E = 0;
            const int r = k ? FN(int, "_wstat64", const WCHAR *, struct __stat64 *)(w, &s) : FN(int, "_stat64", const char *, struct __stat64 *)(f, &s);
            const LONGLONG other = only ? 1577836800 : d[i].t;
            CHECK(!r && E == (d[i].t < 0 ? 22 : 0) && s.st_mtime == d[i].t && s.st_atime == other && s.st_ctime == other,
                  "%s of %s: %d errno %d %lld,%lld,%lld", k ? "_wstat64" : "_stat64", d[i].year, r, E, (long long)s.st_atime, (long long)s.st_mtime, (long long)s.st_ctime);
        }
        HANDLE copy; const HANDLE self = GetCurrentProcess();
        if (ms || d[i].t > 0) continue;   /* the forms by descriptor: recorded in ucrtbase.dll, and the years 2040 and 2110 are another row's (FDR-10) */
        DuplicateHandle(self, h, self, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS);
        const int fd = FN(int, "_open_osfhandle", intptr_t, int)((intptr_t)copy, 0);
        struct _stat32 s; E = 0;
        const int r = FN(int, "_fstat32", int, struct _stat32 *)(fd, &s), other = only ? 1577836800 : -1;
        CHECK(!r && E == 22 && s.st_mtime == -1 && s.st_atime == other && s.st_ctime == other, "_fstat32 of %s: %d errno %d %d,%d,%d", d[i].year, r, E, (int)s.st_atime, (int)s.st_mtime, (int)s.st_ctime);
        struct _stat32i64 l; E = 0;
        const int q = FN(int, "_fstat32i64", int, struct _stat32i64 *)(fd, &l);
        CHECK(!q && E == 22 && l.st_mtime == -1 && l.st_atime == other && l.st_ctime == other, "_fstat32i64 of %s: %d errno %d %d,%d,%d", d[i].year, q, E, (int)l.st_atime, (int)l.st_mtime, (int)l.st_ctime);
        FN(int, "_close", int)(fd);
    }
    CloseHandle(h);
}

/* ---- exit on two threads. The program's words go straight to standard output */
static HANDLE in_a; static const char *how;
static void say(const char *t) { DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), t, (DWORD)strlen(t), &n, NULL); }
static jmp_buf out_of_exit;
/* msvcrt.dll's own lock, which its programs take too; exit of ucrtbase.dll has nothing to do with it */
static DWORD WINAPI locks_8(void *p)
{
    (void)p; HMODULE m = LoadLibraryA("msvcrt");
    ((void (__cdecl *)(int))(void *)GetProcAddress(m, "_lock"))(8); say("locked "); ((void (__cdecl *)(int))(void *)GetProcAddress(m, "_unlock"))(8);
    return 0;
}
static void __cdecl fn_a(void)
{
    say("A("); SetEvent(in_a);
    if (!strcmp(how, "inner_exit")) FN(void, "exit", int)(9);
    if (!strcmp(how, "inner__exit")) FN(void, "_exit", int)(9);
    if (!strcmp(how, "ExitThread")) ExitThread(0);
    if (!strcmp(how, "longjmp")) longjmp(out_of_exit, 1);
    if (!strcmp(how, "lock_8")) WaitForSingleObject(CreateThread(NULL, 0, locks_8, NULL, 0, NULL), INFINITE);
    Sleep(150); say(")A ");
}
static void __cdecl fn_b(void) { say("B()B "); }
static DWORD WINAPI second(void *p)
{
    (void)p; WaitForSingleObject(in_a, INFINITE); say("second ");
    if (!strcmp(how, "ExitProcess")) ExitProcess(7);
    if (!strcmp(how, "_cexit")) { FN(void, "_cexit", void)(); say("came back "); return 0; }
    FN(void, how, int)(7);
    return 0;
}
/* exit on this thread, and a function of the program leaves it: the thread ends, or goes on elsewhere and lives */
static DWORD WINAPI leaves_exit(void *p)
{
    if (!setjmp(out_of_exit)) FN(void, "exit", int)(3);
    say("jumped "); SetEvent(p); Sleep(INFINITE);
    return 0;
}
static DWORD WINAPI watchdog(void *p) { (void)p; WaitForSingleObject(in_a, INFINITE); Sleep(400); say("watchdog "); FN(void, "_exit", int)(7); return 0; }
static int exits_child(const char *d, const char *h)
{
    dll = LoadLibraryA(d); how = h; in_a = CreateEventA(NULL, FALSE, FALSE, NULL);
    typedef void (__cdecl *fn)(void);
    /* MinGW's start code has fflush(NULL) as an exit function of every program. It is the program's, so _exit waits for it as for each function;
     * here it is the runtime's flush, after the functions, that stands still */
    if (!strcmp(h, "full_pipe")) FN(void, "_cexit", void)();
    if (!strcmp(d, "ucrtbase")) { FN(int, "_crt_atexit", fn)(fn_b); FN(int, "_crt_atexit", fn)(fn_a); }
    else { FN(fn, "_onexit", fn)(fn_b); FN(fn, "_onexit", fn)(fn_a); }
    if (!strcmp(h, "ExitThread") || !strcmp(h, "longjmp")) {
        HANDLE w[2] = { CreateEventA(NULL, TRUE, FALSE, NULL) };
        w[1] = CreateThread(NULL, 0, leaves_exit, w[0], 0, NULL);
        WaitForMultipleObjects(2, w, FALSE, INFINITE);
        FN(void, "exit", int)(7);
    }
    if (!strcmp(h, "full_pipe")) {   /* a stream with more in it than a pipe takes, and nobody reads */
        HANDLE r, wr; CreatePipe(&r, &wr, NULL, 0);
        void *f = FN(void *, "_fdopen", int, const char *)(FN(int, "_open_osfhandle", intptr_t, int)((intptr_t)wr, 0), "wb");
        const size_t size = 8 << 20;
        FN(int, "setvbuf", void *, char *, int, size_t)(f, NULL, 0 /* _IOFBF */, size);
        if (FN(size_t, "fwrite", const void *, size_t, size_t, void *)(calloc(1, size), 1, size / 2, f) != size / 2) say("not written ");
        CloseHandle(CreateThread(NULL, 0, watchdog, NULL, 0, NULL));
    } else if (strncmp(h, "inner", 5) && strcmp(h, "lock_8")) CloseHandle(CreateThread(NULL, 0, second, NULL, 0, NULL));
    FN(void, "exit", int)(3);
    return 1;
}
static void exits(void)
{
    /* the exit code: that of the one or the other, both were seen for two calls that end the program */
    static const struct { const char *how, *says; int code, or_code, msvcrt; } t[] = {
        { "exit", "A(second )A B()B ", 7, 3, 1 }, { "_exit", "A(second )A B()B ", 7, 3, 1 }, { "quick_exit", "A(second )A B()B ", 7, 3, 0 },
        { "ExitProcess", "A(second ", 7, 7, 1 }, { "_cexit", "A(second )A B()B came back ", 3, 3, 1 }, { "inner_exit", "A(B()B ", 9, 9, 1 }, { "inner__exit", "A(", 9, 9, 1 },
        { "lock_8", "A(locked )A B()B ", 3, 3, 0 }, { "ExitThread", "A(B()B ", 7, 7, 1 }, { "longjmp", "A(jumped B()B ", 7, 7, 1 }, { "full_pipe", "A()A B()B watchdog ", 7, 7, 1 } };
    for (int i = 0; i < 11; i++) {
        if (ms && !t[i].msvcrt) continue;
        HANDLE r, w; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        CreatePipe(&r, &w, &sa, 0); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES, .hStdOutput = w, .hStdError = w }; PROCESS_INFORMATION pi;
        char cmd[MAX_PATH + 60], got[200]; DWORD n, all = 0, code = 0;
        snprintf(cmd, sizeof cmd, "\"%s\" exit %s %s", me, dll_name, t[i].how);
        if (!CreateProcessA(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "no process: %lu", GetLastError()); return; }
        CloseHandle(w);
        if (WaitForSingleObject(pi.hProcess, 3000)) { CHECK(0, "exit and %s comes to no end", t[i].how); TerminateProcess(pi.hProcess, 99); }
        while (all < sizeof got - 1 && ReadFile(r, got + all, (DWORD)sizeof got - 1 - all, &n, NULL) && n) all += n;
        got[all] = 0;
        WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(r); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        /* Windows' _cexit thread came back before the first one ended the process; that is a race of the program's own */
        const int same = !strcmp(got, t[i].says) || (!strcmp(t[i].how, "_cexit") && !strcmp(got, "A(second )A B()B "));
        CHECK(same && (code == (DWORD)t[i].code || code == (DWORD)t[i].or_code), "exit and %s: %s, code %lu", t[i].how, got, code);
    }
}
int main(int argc, char **argv)
{
    GetModuleFileNameA(NULL, me, MAX_PATH);
    if (argc > 1 && !strcmp(argv[1], "code")) return 5;
    if (argc > 3 && !strcmp(argv[1], "exit")) return exits_child(argv[2], argv[3]);
    if (argc < 2) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    for (ms = 0; ms < 2; ms++) {
        dll_name = ms ? "msvcrt" : "ucrtbase"; dll = LoadLibraryA(dll_name);
        /* the handler stays ucrtbase.dll's: msvcrt.dll must not call it */
        if (!ms) FN(void *, "_set_invalid_parameter_handler", void *)((void *)handler);
        if (!strcmp(argv[1], "exits")) exits();
        else {
            const int all = !strcmp(argv[1], "calls");
            if (all || !strcmp(argv[1], "cwait")) no_process();
            if (all || !strcmp(argv[1], "modes")) modes();
            if (all || !strcmp(argv[1], "nans")) nans();
            if (all || !strcmp(argv[1], "times")) times();
        }
    }
    printf("%d checks, %d failures\n", checks, failures);
    if (failures || checks < 13) return 1;
    printf("TEST_CRT_RECORDED_1440 OK\n");
    return 0;
}
