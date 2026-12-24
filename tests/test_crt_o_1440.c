/*
 * test_crt_o_1440: the "_o_" names of ucrtbase.dll have an errno and invalid parameter handlers of their own (scans CRT3-12), their bytes
 * are the plain names' (CRW-3 to CRW-5), and what sweep396 recorded of both C runtimes besides (CRT3-13, CRW-7). Every expected text is a row
 * of win-26100-q1440 (run 25 sweep396, run 26 sweep406, run 27 sweep420), else the line says so.
 *   o            the "_o_" names                 end <k>   call k with the "_o_" handler set to NULL (or a plain one without a handler)
 *   ends <k>     the calls that end a program, every second one from k
 *   dll <name>   the rest, in ucrtbase or msvcrt
 *   plain        the names that are the plain function itself, without a stub (CRP-2)
 *   cost         instructions of the ones called all the time (under step_count.py)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static HMODULE dll;
static int checks, failures, ms;
static char out[900], dll_name[20];
#define FN(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))(void *)GetProcAddress(dll, name))
#define SAY(...) snprintf(out + strlen(out), sizeof out - strlen(out), __VA_ARGS__)
static void check(const char *what, const char *want)
{
    checks++;
    if (strcmp(out, want)) { failures++; printf("FAIL %s %s: \"%s\", wanted \"%s\"\n", dll_name, what, out, want); }
    out[0] = 0;
}
static int plain_calls, o_calls, thread_calls;
typedef void (__cdecl *handler_t)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
#define HANDLER(name, ...) static void __cdecl name(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; __VA_ARGS__ }
HANDLER(h_plain, plain_calls++;)
HANDLER(h_o, o_calls++;)
HANDLER(h_thread, thread_calls++;)
static handler_t quiet;                                     /* the "_o_" one of a program that has set none */
static int *e_plain, *e_o;
static handler_t set(const char *name, handler_t h) { return FN(handler_t, name, handler_t)(h); }
static handler_t get(const char *name) { return FN(handler_t, name, void)(); }
#define SET "_set_invalid_parameter_handler"
#define OSET "_o__set_invalid_parameter_handler"
#define TSET "_set_thread_local_invalid_parameter_handler"
#define OTSET "_o__set_thread_local_invalid_parameter_handler"
static void setup(handler_t plain, handler_t o, handler_t thread, handler_t o_thread)
{
    set(SET, plain); set(OSET, o); set(TSET, thread); set(OTSET, o_thread);
    *e_plain = 77; *e_o = 88; plain_calls = o_calls = thread_calls = 0;
}
static void say_calls(void) { SAY(" calls %d %d %d", plain_calls, o_calls, thread_calls); }
static int __cdecl compare(const void *a, const void *b) { return *(const char *)a - *(const char *)b; }

/* the pairs sweep406 asked about: the plain name (o = 0) or the "_o_" one */
static char room[512];
#define F(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))(void *)GetProcAddress(dll, o ? "_o_" name : name))
#define PAIRS(X) \
    X(0, "strcat_s", 22, 22, F(int, "strcat_s", char *, size_t, const char *)(NULL, 10, "a")) \
    X(1, "_stat64", -1, 22, F(int, "_stat64", const char *, void *)("x", NULL)) \
    X(2, "qsort", 0, 22, (F(void, "qsort", void *, size_t, size_t, void *)(room, 3, 0, (void *)compare), 0)) \
    X(3, "asctime", 0, 22, F(char *, "asctime", const void *)(NULL) != NULL) \
    X(4, "wcscpy_s", 22, 22, F(int, "wcscpy_s", WCHAR *, size_t, const WCHAR *)(NULL, 10, L"a")) \
    X(5, "_close", -1, 9, F(int, "_close", int)(-1)) \
    X(6, "fclose", -1, 22, F(int, "fclose", void *)(NULL)) \
    X(7, "_itoa_s", 22, 22, F(int, "_itoa_s", int, char *, size_t, int)(1, NULL, 10, 10)) \
    X(8, "strtol", 0, 22, F(LONG, "strtol", const char *, char **, int)("1", NULL, 99)) \
    X(9, "_access", -1, 22, F(int, "_access", const char *, int)(NULL, 0)) \
    X(10, "fopen", 0, 22, F(void *, "fopen", const char *, const char *)(NULL, "r") != NULL) \
    X(11, "_localtime64", 0, 22, F(void *, "_localtime64", const void *)(NULL) != NULL) \
    X(12, "setlocale", 0, 22, F(char *, "setlocale", int, const char *)(99, "C") != NULL) \
    X(13, "getenv", 0, 22, F(char *, "getenv", const char *)(NULL) != NULL) \
    X(14, "_chsize_s", 9, 9, F(int, "_chsize_s", int, LONGLONG)(-1, 0)) \
    X(15, "wcstol", 0, 22, F(LONG, "wcstol", const WCHAR *, WCHAR **, int)(L"1", NULL, 99)) \
    X(16, "_putenv_s", 22, 22, F(int, "_putenv_s", const char *, const char *)(NULL, "a")) \
    X(17, "ungetc", -1, 22, F(int, "ungetc", int, void *)('a', NULL)) \
    X(18, "_get_errno", 22, 0, F(int, "_get_errno", int *)(NULL)) \
    X(19, "mbstowcs_s", 22, 22, F(int, "mbstowcs_s", size_t *, WCHAR *, size_t, const char *, size_t)(NULL, NULL, 5, "a", 1))
enum { N_PAIRS = 20 };
static const struct { const char *name; int result, error; } pair[] = {
#define X(i, name, result, error, call) { name, result, error },
    PAIRS(X)
#undef X
};
static int call(int i, int o)
{
    switch (i) {
#define X(i, name, result, error, call) case i: return (int)(call);
    PAIRS(X)
#undef X
    }
    return -99;
}
static void pairs(void)
{
    static const struct { const char *name; handler_t plain, o, thread, o_thread; int plain_ends, for_plain[3], for_o[3]; } s[] = {
        { "nothing_set", NULL, NULL, NULL, NULL, 1, { 0 }, { 0 } }, { "plain_set", h_plain, NULL, NULL, NULL, 0, { 1, 0, 0 }, { 0 } },
        { "o_set", NULL, h_o, NULL, NULL, 1, { 0 }, { 0, 1, 0 } }, { "plain_then_o_set", h_plain, h_o, NULL, NULL, 0, { 1, 0, 0 }, { 0, 1, 0 } },
        { "plain_thread_local_set", NULL, NULL, h_thread, NULL, 0, { 0, 0, 1 }, { 0 } }, { "o_thread_local_set", NULL, NULL, NULL, h_thread, 1, { 0 }, { 0, 0, 1 } } };
    for (int k = 0; k < (int)(sizeof s / sizeof *s); k++) for (int i = 0; i < N_PAIRS; i++) for (int o = s[k].plain_ends; o < 2; o++) {
        char what[100], want[100]; const int *n = o ? s[k].for_o : s[k].for_plain;
        setup(s[k].plain, s[k].o ? s[k].o : quiet, s[k].thread, s[k].o_thread);
        const int r = call(i, o);
        SAY("returns %d errno %d %d", r, *e_plain, *e_o); say_calls();
        snprintf(what, sizeof what, "%s %s%s", s[k].name, o ? "_o_" : "", pair[i].name);
        snprintf(want, sizeof want, "returns %d errno %d %d calls %d %d %d", pair[i].result, !o && pair[i].error ? pair[i].error : 77, o && pair[i].error ? pair[i].error : 88, n[0], n[1], n[2]);
        check(what, want);
    }
    setup(NULL, quiet, NULL, NULL);
}
/* the calls that end the program with C0000409: the "_o_" names once their handler is NULL, then the rest */
enum { N_ENDS = N_PAIRS + 6 };
static void end(int k)
{
    setup(NULL, k < N_PAIRS || k == 20 ? NULL : k == 21 ? h_o : quiet, NULL, NULL);
    if (k < N_PAIRS) call(k, 1);
    else if (k == 20) FN(void, "_o__invalid_parameter_noinfo", void)();
    else if (k < 23) FN(void, "_invalid_parameter_noinfo", void)();      /* o_set, nothing_set */
    else if (k == 23) FN(void, "_o__invalid_parameter_noinfo_noreturn", void)();
    else if (k == 24) FN(void, "_invalid_parameter_noinfo_noreturn", void)();
    else call(0, 0);
}

static const char *which(handler_t h) { return !h ? "NULL" : h == h_plain ? "h_plain" : h == h_o ? "h_o" : h == h_thread ? "h_thread" : "another"; }
static void state(void)
{
    static const struct { const char *name; handler_t plain, o, thread, o_thread; const char *want; int o_null; } s[] = {
        { "nothing_set", NULL, NULL, NULL, NULL, "NULL another NULL NULL; NULL another" }, { "plain_set", h_plain, NULL, NULL, NULL, "h_plain another NULL NULL; h_plain another" },
        { "o_set", NULL, h_o, NULL, NULL, "NULL h_o NULL NULL; NULL h_o" }, { "plain_then_o_set", h_plain, h_o, NULL, NULL, "h_plain h_o NULL NULL; h_plain h_o" },
        { "o_set_to_NULL", NULL, NULL, NULL, NULL, "NULL NULL NULL NULL; NULL NULL", 1 }, { "plain_thread_local_set", NULL, NULL, h_thread, NULL, "NULL another h_thread NULL; NULL another" },
        { "o_thread_local_set", NULL, NULL, NULL, h_thread, "NULL another NULL h_thread; NULL another" } };
    SAY("%d", e_plain == e_o); check("the_two_errnos: one address", "0");
    *e_plain = 77; *e_o = 88; SAY("%d %d", *e_plain, *e_o); check("the_two_errnos", "77 88");
    for (int i = 0; i < (int)(sizeof s / sizeof *s); i++) {
        setup(s[i].plain, s[i].o || s[i].o_null ? s[i].o : quiet, s[i].thread, s[i].o_thread);
        SAY("%s %s %s %s;", which(get("_get_invalid_parameter_handler")), which(get("_o__get_invalid_parameter_handler")),
            which(get("_get_thread_local_invalid_parameter_handler")), which(get("_o__get_thread_local_invalid_parameter_handler")));
        SAY(" %s", which(set(SET, NULL))); SAY(" %s", which(set(OSET, NULL)));
        check(s[i].name, s[i].want);
    }
    setup(h_plain, quiet, NULL, NULL); FN(void, "_invalid_parameter_noinfo", void)(); say_calls(); check("raise.plain_set._invalid_parameter_noinfo", " calls 1 0 0");
    setup(h_plain, quiet, NULL, NULL); FN(void, "_o__invalid_parameter_noinfo", void)(); say_calls(); check("raise.plain_set._o__invalid_parameter_noinfo", " calls 0 0 0");
    setup(h_plain, h_o, NULL, NULL); FN(void, "_o__invalid_parameter_noinfo", void)(); say_calls(); check("raise.plain_then_o_set._o__invalid_parameter_noinfo", " calls 0 1 0");
    setup(NULL, quiet, h_thread, NULL); FN(void, "_invalid_parameter_noinfo", void)(); say_calls(); check("raise.plain_thread_local_set._invalid_parameter_noinfo", " calls 0 0 1");
    setup(NULL, quiet, NULL, h_thread); FN(void, "_o__invalid_parameter_noinfo", void)(); say_calls(); check("raise.o_thread_local_set._o__invalid_parameter_noinfo", " calls 0 0 1");
    setup(NULL, quiet, NULL, NULL);
}

/* sweep420: the bytes behind b[0] = 0; the pattern is 0x39 */
static char b[64];
static int dec, sgn;
static void fresh(void) { memset(b, '9', sizeof b); dec = sgn = 5555; *e_plain = 77; *e_o = 0; o_calls = plain_calls = 0; }
static void bytes(int n) { SAY(" ["); for (int i = 0; i < n; i++) if (b[i] > ' ') SAY("%c", b[i]); else SAY("\\%02X", (BYTE)b[i]); SAY("] errno %d %d calls %d %d", *e_plain, *e_o, plain_calls, o_calls); }
static void rows(int with)
{
    setup(with ? h_plain : NULL, with ? h_o : quiet, NULL, NULL);
#define ROW(what, n, want, want_with, ...) { fresh(); __VA_ARGS__ bytes(n); check(what, with ? want_with : want); }
#define FCVT FN(int, "_o__fcvt_s", char *, size_t, double, int, int *, int *)
#define FCVT_OUT(call) { const int r = call; SAY("%d %d %d", r, dec, sgn); }
    ROW("_o__fcvt_s.dec_NULL", 2, "22 5555 5555 [\\009] errno 77 22 calls 0 0", "22 5555 5555 [\\009] errno 77 22 calls 0 1", FCVT_OUT(FCVT(b, 40, 1.5, 3, NULL, &sgn)))
    ROW("_o__fcvt_s.sign_NULL", 2, "22 5555 5555 [\\009] errno 77 22 calls 0 0", "22 5555 5555 [\\009] errno 77 22 calls 0 1", FCVT_OUT(FCVT(b, 40, 1.5, 3, &dec, NULL)))
    ROW("_o__fcvt_s.4_bytes_for_-123.456_at_3", 3, "34 5555 5555 [\\0099] errno 77 34 calls 0 0", "34 5555 5555 [\\0099] errno 77 34 calls 0 1", FCVT_OUT(FCVT(b, 4, -123.456, 3, &dec, &sgn)))
    ROW("_o__fcvt_s.-0.0001_at_3", 3, "0 -3 1 [\\00\\009] errno 77 0 calls 0 0", "0 -3 1 [\\00\\009] errno 77 0 calls 0 0", FCVT_OUT(FCVT(b, 40, -0.0001, 3, &dec, &sgn)))
#define ERR FN(int, "_o__strerror_s", char *, size_t, const char *)
    ROW("_o__strerror_s(b,100,NULL)", 18, "0 [Result\\20too\\20large\\009] errno 77 34 calls 0 0", "0 [Result\\20too\\20large\\009] errno 77 34 calls 0 0", *e_o = 34; SAY("%d", ERR(b, 60, NULL));)
    ROW("_o__strerror_s(b,100,m)", 21, "0 [m:\\20Result\\20too\\20large\\009] errno 77 34 calls 0 0", "0 [m:\\20Result\\20too\\20large\\009] errno 77 34 calls 0 0", *e_o = 34; SAY("%d", ERR(b, 60, "m"));)
    ROW("_o__strerror_s(b,5,m)", 6, "0 [m:\\20N\\009] errno 77 0 calls 0 0", "0 [m:\\20N\\009] errno 77 0 calls 0 0", SAY("%d", ERR(b, 5, "m"));)
    size_t n = 5;
    ROW("_o_wcstombs_s(b,3,abcdef,10)", 4, "34 0 [\\00bc9] errno 77 34 calls 0 0", "34 0 [\\00bc9] errno 77 34 calls 0 1", n = 5; int r = FN(int, "_o_wcstombs_s", size_t *, char *, size_t, const WCHAR *, size_t)(&n, b, 3, L"abcdef", 10); SAY("%d %d", r, (int)n);)
    ROW("_o_mbstowcs_s(b,3,abcdef,10)", 7, "34 0 [\\00\\00b\\00c\\009] errno 77 34 calls 0 0", "34 0 [\\00\\00b\\00c\\009] errno 77 34 calls 0 1", n = 5; int r = FN(int, "_o_mbstowcs_s", size_t *, WCHAR *, size_t, const char *, size_t)(&n, (WCHAR *)b, 3, "abcdef", 10); SAY("%d %d", r, (int)n);)
    char dir[20], file[12], ext[10];
    ROW("_o__splitpath_s.name_too_long", 4, "34 0 dir\\ 0 0 [\\00:\\009] errno 77 34 calls 0 0", "34 0 dir\\ 0 0 [\\00:\\009] errno 77 34 calls 0 0",
        int r = FN(int, "_o__splitpath_s", const char *, char *, size_t, char *, size_t, char *, size_t, char *, size_t)("c:\\dir\\a_name_too_long.txt", b, 4, dir, 20, file, 12, ext, 10);
        SAY("%d %d %s %d %d", r, dir[0], dir + 1, file[0], ext[0]);)
#define MKTEMP(name, C, text, ...) ROW(name, 0, "right [] errno 77 0 calls 0 0", "right [] errno 77 0 calls 0 0", memcpy(b, text, sizeof text); SAY("%s", (__VA_ARGS__) && memcmp(b, text, sizeof text) ? "right" : "wrong");)
    MKTEMP("_o__mktemp", char, "q27bXXXXXX", FN(char *, "_o__mktemp", char *)(b) == b)
    MKTEMP("_o__mktemp_s", char, "q27bXXXXXX", !FN(int, "_o__mktemp_s", char *, size_t)(b, 11))
    MKTEMP("_o__wmktemp", WCHAR, L"q27aXXXXXX", FN(WCHAR *, "_o__wmktemp", WCHAR *)((WCHAR *)b) == (WCHAR *)b)
    MKTEMP("_o__wmktemp_s", WCHAR, L"q27aXXXXXX", !FN(int, "_o__wmktemp_s", WCHAR *, size_t)((WCHAR *)b, 11))
    char *stop = b;
    ROW("_o_strtold(NULL)", 0, "NULL [] errno 77 22 calls 0 0", "NULL [] errno 77 22 calls 0 1", FN(double, "_o_strtold", const char *, char **)(NULL, &stop); SAY("%s", stop ? "set" : "NULL");)
#define WRITE(fd, p, n) SAY("%d", FN(int, "_o__write", int, const void *, unsigned)(fd, p, n));
    ROW("_o__write(-2,NULL,1)", 0, "-1 [] errno 77 9 calls 0 0", "-1 [] errno 77 9 calls 0 0", WRITE(-2, NULL, 1))
    ROW("_o__write(77,NULL,1)", 0, "-1 [] errno 77 9 calls 0 0", "-1 [] errno 77 9 calls 0 1", WRITE(77, NULL, 1))
    ROW("_o__write(1,NULL,1)", 0, "-1 [] errno 77 22 calls 0 0", "-1 [] errno 77 22 calls 0 1", WRITE(1, NULL, 1))
    ROW("_o__write(1,NULL,0)", 0, "0 [] errno 77 0 calls 0 0", "0 [] errno 77 0 calls 0 0", WRITE(1, NULL, 0))
    fresh(); int r = FN(int, "_o__fstat64", int, void *)(-1, b), zero = 0;
    while (zero < 60 && !b[zero]) zero++;
    SAY("%d, %d bytes", r, zero); bytes(0); check("_o__fstat64(-1)", with ? "-1, 56 bytes [] errno 77 9 calls 0 1" : "-1, 56 bytes [] errno 77 9 calls 0 0");
    setup(NULL, quiet, NULL, NULL);
}

/* the way there: arguments and results of every kind, calls in a call, calls that never come back (Titania's own ground, no rows) */
static int error_seen, handler_seen, depth;
static int __cdecl compare_errno(const void *a, const void *c)
{
    error_seen += *e_plain == 77 && *FN(int *, "_errno", void)() == 77;
    if (!depth++) { call(8, 1); handler_seen = o_calls; }            /* an "_o_" call inside one */
    return *(const char *)a - *(const char *)c;
}
static int __cdecl compare_raise(const void *a, const void *c) { (void)a; (void)c; RaiseException(0xE0001440, 0, 0, NULL); return 0; }
static void *back[5];
HANDLER(h_jump, *FN(int *, "_errno", void)() = 55; __builtin_longjmp(back, 1);)
HANDLER(h_errno, o_calls++; SAY("%d %d,", *FN(int *, "_errno", void)(), *FN(int *, "_o__errno", void)()); if (o_calls == 1) call(0, 1);)
static volatile int armed;
static LONG CALLBACK veh(EXCEPTION_POINTERS *p)
{
    if (!armed || p->ExceptionRecord->ExceptionCode != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0;
#ifdef _WIN64
    p->ContextRecord->Rip = (DWORD64)back[1]; p->ContextRecord->Rsp = (DWORD64)back[2]; p->ContextRecord->Rbp = (DWORD64)back[0];
#else
    p->ContextRecord->Eip = (DWORD)back[1]; p->ContextRecord->Esp = (DWORD)back[2]; p->ContextRecord->Ebp = (DWORD)back[0];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI first_use(void *p)                      /* a thread's first use of its errno is an "_o_" call with arguments in every register */
{
    int d = 0, s = 0; char *to = p;
    const int r = FN(int, "_o__fcvt_s", char *, size_t, double, int, int *, int *)(to, 10, 1.5, 3, &d, &s);
    const int e = call(5, 1);
    snprintf(to + 10, 100, "%d %s %d %d, %d errno %d %d", r, to, d, s, e, *FN(int *, "_errno", void)(), *FN(int *, "_o__errno", void)());
    return 0;
}
static void way(void)
{
    char text[128], *stop;
    setup(h_plain, h_o, NULL, NULL);
    const double two = FN(double, "_o_strtod", const char *, char **)("-2.125x", &stop);
    SAY("%.3f %.1f %lld %u", two, FN(double, "_o_atof", const char *)("4.5"),
        FN(LONGLONG, "_o__strtoi64", const char *, char **, int)("-5000000000", NULL, 10), (unsigned)*stop);
    check("doubles and 64 bits", "-2.125 4.5 -5000000000 120");
    CloseHandle(CreateThread(NULL, 0, NULL, NULL, CREATE_SUSPENDED, NULL));
    HANDLE t = CreateThread(NULL, 0, first_use, text, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    SAY("%s", text + 10); check("a new thread", "0 1500 1 0, -1 errno 0 9");
    setup(h_plain, h_o, NULL, NULL);
    memcpy(text, "cab", 4); FN(void, "_o_qsort", void *, size_t, size_t, void *)(text, 3, 1, (void *)compare_errno);
    SAY("%s %d", text, error_seen == depth && depth > 1 && handler_seen == 1); say_calls(); SAY(" errno %d %d", *e_plain, *e_o); check("a call in a call", "abc 1 calls 0 1 0 errno 77 22");
    setup(h_plain, h_errno, NULL, NULL); int r = call(5, 1); SAY(" %d errno %d", r, *e_plain); check("errno in a handler", "77 9,77 22, -1 errno 77");
    for (int i = 0; i < 2; i++) {                          /* out of a handler, then out of a comparison */
        setup(h_plain, i ? h_o : h_jump, NULL, NULL);
        if (!__builtin_setjmp(back)) { if (i) { armed = 1; FN(void, "_o_qsort", void *, size_t, size_t, void *)(text, 3, 1, (void *)compare_raise); } else call(5, 1); SAY("came back "); }
        SAY("errno %d %d", *e_plain, *e_o);
        setup(h_plain, h_o, NULL, NULL); call(5, 1); call(8, 0); SAY(", then %d %d", *e_plain, *e_o); say_calls();
        check(i ? "an exception out of a comparison" : "a jump out of a handler", i ? "errno 77 88, then 22 9 calls 1 1 0" : "errno 55 9, then 22 9 calls 1 1 0");
    }
    HMODULE set_ = LoadLibraryA("api-ms-win-crt-private-l1-1-0.dll");
    SAY("%d %d", GetProcAddress(dll, "_o_strtol") != NULL && GetProcAddress(dll, "_o_strtol") == GetProcAddress(set_, "_o_strtol"), GetProcAddress(dll, "_o_strtol") == GetProcAddress(dll, "strtol"));
    check("one address in both", "1 0");
    setup(NULL, quiet, NULL, NULL);
}

/* ---- sweep396: ucrtbase with a handler ("22 1"), msvcrt has none ("22 0") */
static WCHAR file_w[MAX_PATH]; static char file_a[MAX_PATH];
static void make_file(void)
{
    DWORD n; WCHAR t[MAX_PATH];
    GetTempPathW(MAX_PATH, t); swprintf(file_w, MAX_PATH, L"%lscrt_o_%lu.txt", t, GetCurrentProcessId()); snprintf(file_a, sizeof file_a, "%ls", file_w);
    HANDLE h = CreateFileW(file_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "abcd\r\nefgh\r\n", 12, &n, NULL); CloseHandle(h);
}
static const char *refused_text(int e) { static char t[20]; snprintf(t, sizeof t, "%d %d", e, !ms); return t; }
static void begin(void) { *e_plain = 77; plain_calls = 0; }
static void end_(void) { SAY(" %d %d", *e_plain, plain_calls); }
static void modes(void)
{
    static const char *const mode[] = { "W", "A", "R", "rnn", "rnc", "rSS", "rRR", "rU", "ww", "rbt", "rtb", "rcn", "r" };
    static const char *const fn[] = { "fopen", "_wfopen", "fopen_s", "_wfopen_s", "_fsopen", "_wfsopen" };
    for (int i = 0; i < (int)(sizeof mode / sizeof *mode); i++) for (int k = 0; k < 6; k++) {
        char what[80], want[80], got[20]; WCHAR w[8]; void *f = NULL;
        const char *m = mode[i];
        swprintf(w, 8, L"%hs", m); make_file(); begin();
        if (k == 0) f = FN(void *, "fopen", const char *, const char *)(file_a, m);
        if (k == 1) f = FN(void *, "_wfopen", const WCHAR *, const WCHAR *)(file_w, w);
        if (k == 2) FN(int, "fopen_s", void **, const char *, const char *)(&f, file_a, m);
        if (k == 3) FN(int, "_wfopen_s", void **, const WCHAR *, const WCHAR *)(&f, file_w, w);
        if (k == 4) f = FN(void *, "_fsopen", const char *, const char *, int)(file_a, m, 0x40);
        if (k == 5) f = FN(void *, "_wfsopen", const WCHAR *, const WCHAR *, int)(file_w, w, 0x40);
        SAY("%s", f ? "opened" : "NULL"); end_();
        if (f) { SAY(" fread %d", (int)FN(size_t, "fread", void *, size_t, size_t, void *)(got, 1, 20, f)); FN(int, "fclose", void *)(f); }
        WIN32_FILE_ATTRIBUTE_DATA d; GetFileAttributesExW(file_w, GetFileExInfoStandard, &d); SAY(" size %lu", d.nFileSizeLow);
        const int plain = !strcmp(m, "r"), capital = strchr("WAR", *m) != NULL, u = !strcmp(m, "rU"), two = !strcmp(m, "ww");
        const int open = plain || (ms && !capital && !u && !(two && (k == 1 || k == 3 || k == 5)));
        snprintf(what, sizeof what, "%s %s", fn[k], m);
        if (!open) snprintf(want, sizeof want, "NULL %s size 12", refused_text(22));
        else snprintf(want, sizeof want, "opened 77 0 fread %d size %d", two ? 0 : !strcmp(m, "rbt") ? 12 : 10, two ? 0 : 12);
        check(what, want);
    }
}
static void wide(void)
{
    static const int to[] = { 0x40000, 0x20000, 0x10000, 0x4000 };
    static const char *const fn[] = { "fgetc", "fgets", "ungetc", "fputs", "fputc", "fgetws", "fputws" };
    for (int i = 0; i < 4; i++) for (int k = 0; k < 7; k++) {
        char what[80], want[80], s[12]; WCHAR w[20]; int r;
        make_file(); void *f = FN(void *, "fopen", const char *, const char *)(file_a, k == 3 || k == 4 || k == 6 ? "w" : "r");
        const int fd = FN(int, "_fileno", void *)(f);
        FN(int, "_setmode", int, int)(fd, to[i]); begin(); memset(s, 'U', sizeof s);
        r = k == 0 ? FN(int, "fgetc", void *)(f) : k == 1 ? (FN(char *, "fgets", char *, int, void *)(s, 10, f) ? 1 : -1) : k == 2 ? FN(int, "ungetc", int, void *)('x', f)
          : k == 3 ? FN(int, "fputs", const char *, void *)("xy", f) : k == 4 ? FN(int, "fputc", int, void *)('x', f)
          : k == 5 ? (FN(WCHAR *, "fgetws", WCHAR *, int, void *)(w, 20, f) ? 1 : -1) : FN(int, "fputws", const WCHAR *, void *)(L"xy", f);
        SAY("%d", r); end_(); SAY(" ferror %d", FN(int, "ferror", void *)(f) != 0); if (k == 1) SAY(" %c", s[0]);
        SAY(" _setmode(TEXT) %X", FN(int, "_setmode", int, int)(fd, 0x4000)); FN(int, "fclose", void *)(f);
        snprintf(what, sizeof what, "%s after _setmode(%X)", fn[k], to[i]);
        const int mode = i == 0 && !ms ? 0x40000 : i < 3 ? 0x10000 : 0x4000;
        if (i < 3 && k < 5) snprintf(want, sizeof want, "-1 %s ferror 0%s _setmode(TEXT) %X", refused_text(22), k == 1 ? " U" : "", mode);
        else snprintf(want, sizeof want, "%d 77 0 ferror 0%s _setmode(TEXT) %X", (const int[]) { 'a', 1, ms ? 'x' : -1, 0, 'x', 1, 0 }[k], k == 1 ? " a" : "", mode);
        if (i == 3 && k == 2) { out[0] = 0; continue; }       /* ungetc on a fresh stream: test_crt_buffer_1440 has it */
        check(what, want);
    }
    for (int i = 0; i < 5; i++) {
        static const int with[] = { 0x4000, 0x8000, 0x10000, 0x20000, 0x40000 }, ucrt[] = { 0x4000, 0x8000, 0x4000, 0x10000, 0x40000 };
        char what[40], want[40];
        make_file(); begin(); const int fd = FN(int, "_open", const char *, int, int)(file_a, 2 | with[i], 0);
        SAY("%d %X", fd >= 0, FN(int, "_setmode", int, int)(fd, 0x8000)); end_(); FN(int, "_close", int)(fd);
        snprintf(what, sizeof what, "_open_with_%X", with[i]); snprintf(want, sizeof want, "1 %X 77 0", ms && i == 4 ? 0x10000 : ucrt[i]); check(what, want);
    }
}
static void rest(void)
{
    const char *const cwd = ms ? "1 77 0" : "0 22 1";
    char here[MAX_PATH]; GetCurrentDirectoryA(MAX_PATH, here);
#define CWD(what, T, same, ...) begin(); { T *p = __VA_ARGS__; SAY("%d", p && same); } end_(); check(what, cwd);
    CWD("_getdcwd(0,NULL,-1)", char, !strcmp(p, here), FN(char *, "_getdcwd", int, char *, int)(0, NULL, -1))
    CWD("_getdcwd(3,NULL,-1)", char, p[0] == 'C' && p[1] == ':', FN(char *, "_getdcwd", int, char *, int)(3, NULL, -1))
    CWD("_wgetdcwd(0,NULL,-1)", WCHAR, p[0] == here[0] && wcslen(p) == strlen(here), FN(WCHAR *, "_wgetdcwd", int, WCHAR *, int)(0, NULL, -1))
    CWD("_wgetcwd(NULL,-1)", WCHAR, p[0] == here[0] && wcslen(p) == strlen(here), FN(WCHAR *, "_wgetcwd", WCHAR *, int)(NULL, -1))
    begin(); SAY("%d", FN(int, "_chdrive", int)(26)); end_(); if (!(GetLogicalDrives() >> 25 & 1)) check("_chdrive(26)", "-1 2 0"); out[0] = 0;
    /* CRW-7: the program's errno stays; GetLogicalDrives knows nothing of it */
    begin(); SAY("%d", FN(unsigned, "_getdrives", void)() == GetLogicalDrives()); end_(); check("_getdrives", "1 77 0");
    static const struct { int year; const char *ms, *ucrt; } y[] = { { -1900, "2 00 77 0", "2 00 77 0" }, { -1901, "2 0/ 77 0", "0  22 2" }, { 8099, "2 99 77 0", "2 99 77 0" },
        { 8100, "2 00 77 0", "0  22 2" }, { INT_MIN, "2 ,( 77 0", "0  22 2" }, { INT_MAX, "2 47 77 0", "0  22 2" } };
    for (int i = 0; i < 6; i++) {
        int t[13] = { 5, 4, 3, 2, 0, y[i].year, 5, 1, 0 }; char s[10] = "", what[40];
        begin(); const int n = (int)FN(size_t, "strftime", char *, size_t, const char *, const void *)(s, 10, "%y", t);
        SAY("%d %s", n, s); end_(); snprintf(what, sizeof what, "strftime.%%y.year=%d", y[i].year); check(what, ms ? y[i].ms : y[i].ucrt);
    }
    /* sweep420: the plain names keep errno too */
    begin(); memcpy(b, "q27bXXXXXX", 11); SAY("%d", FN(char *, "_mktemp", char *)(b) == b); end_(); check("_mktemp", "1 77 0");
    begin(); memcpy(b, L"q27aXXXXXX", 22); SAY("%d", FN(WCHAR *, "_wmktemp", WCHAR *)((WCHAR *)b) == (WCHAR *)b); end_(); check("_wmktemp", "1 77 0");
}

/* the calls that end a program, each in a process of its own */
static void ends(int from)
{
    for (int k = from; k < N_ENDS; k += 2) {
        char exe[MAX_PATH], cmd[2 * MAX_PATH]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
        GetModuleFileNameA(NULL, exe, sizeof exe); snprintf(cmd, sizeof cmd, "\"%s\" end %d", exe, k);
        if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL no process\n"); failures++; return; }
        WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        SAY("%08lX", code); snprintf(cmd, sizeof cmd, "end %d %s", k, k < N_PAIRS ? pair[k].name : ""); check(cmd, "C0000409");
    }
}
/* ---- the names without a stub. recorded[]: every name of which a row of win-26100-q1440 (runs 1 to 29) shows errno set, the handler called or
 * the program ended in ucrtbase.dll; none of them may lack its stub, as nothing would keep the plain errno. The others that lack it are called
 * with bad arguments here: both errnos and all handlers stay as they are */
static const char recorded[] =
    " _access _access_s _aligned_malloc _aligned_msize _aligned_offset_malloc _aligned_realloc _atof_l _atoi64 _beginthreadex _cgets _chdir _chdrive "
    " _chmod _chsize_s _close _commit _controlfp_s _cputs _cputws _ctime64_s _cwait _difftime32 _difftime64 _dupenv_s _ecvt_s _expand _fcvt_s _fdopen "
    " _fileno _findclose _findfirst64 _findnext64 _flushall _fsopen _fstat64 _fullpath _gcvt_s _get_daylight _get_dstbias _get_errno _get_osfhandle "
    " _get_timezone _get_tzname _getcwd _getdcwd _gmtime64 _gmtime64_s _invalid_parameter_noinfo _invalid_parameter_noinfo_noreturn _itoa_s _lfind "
    " _localtime64 _localtime64_s _makepath_s _mbscmp _mbscoll _mbsicmp _mbsnbcat_s _mbsnbset_s _mbsnset_s _mkdir _mktemp _mktemp_s _mktime64 _msize "
    " _open _putenv _putenv_s _read _recalloc _rmdir _scalb _searchenv_s _sopen_s _spawnvp _splitpath _splitpath_s _stat64 _strerror_s _stricmp "
    " _stricoll _strncoll _strnicmp _strnicoll _strnset_s _strtod_l _strtof_l _strtoi64 _strtoui64 _umask_s _unlink _waccess _waccess_s _wasctime "
    " _wchmod _wcsicmp _wcsicoll _wcsnset_s _wcstod_l _wcstoi64 _wctime64 _wfopen _wfopen_s _wfsopen _wfullpath _wgetcwd _wgetdcwd _wgetenv_s _wmkdir "
    " _wmktemp _wmktemp_s _wopen _wremove _wrename _write _wrmdir _wsopen_s _wstat64 _wtof _wtof_l _wtoi _wtoi64 _wtol _wunlink acos asctime asctime_s "
    " asin atanh atof atoi atol bsearch calloc cosh exp exp2 fclose feof fgetc fgets fgetws fmod fopen fopen_s fputc fputs fread_s freopen fseek getenv "
    " getenv_s ldexp llround log log10 log1p lrint lround malloc mbsrtowcs mbstowcs mbstowcs_s memcpy_s pow puts qsort qsort_s raise rand_s remove rename "
    " setlocale setvbuf sin sinh sqrt strcat_s strcoll strcpy_s strerror_s strftime strncat_s strtod strtof strtok_s strtol strtold strtoul tan tgamma "
    " tmpfile_s tmpnam_s ungetc wcscat_s wcscoll wcscpy_s wcsftime wcsncat_s wcsrtombs wcstod wcstof wcstol wcstombs wcstombs_s wcstoul wctomb_s ";
/* these run the program's code, end the thread or the process, or raise; and memset's third argument is a size */
static const char not_called[] = " _callnewh _cexit _endthread _endthreadex _execute_onexit_table _exit _purecall _seh_filter_dll _seh_filter_exe abort exit memset terminate set_terminate _lock_file _unlock_file ";
static int in_list(const char *list, const char *n) { char key[80]; snprintf(key, sizeof key, " %s ", n); return strstr(list, key) != NULL; }
static void *hurt[5]; static volatile int hurting;
static LONG CALLBACK veh_hurt(EXCEPTION_POINTERS *p)
{
    if (!hurting || p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    hurting = 0;
#ifdef _WIN64
    p->ContextRecord->Rip = (DWORD64)hurt[1]; p->ContextRecord->Rsp = (DWORD64)hurt[2]; p->ContextRecord->Rbp = (DWORD64)hurt[0];
#else
    p->ContextRecord->Eip = (DWORD)hurt[1]; p->ContextRecord->Esp = (DWORD)hurt[2]; p->ContextRecord->Ebp = (DWORD)hurt[0];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void plain(void)
{
    static const intptr_t bad[][3] = { { 0, 0, 0 }, { -2, -2, -2 }, { 300, 300, 300 }, { -100, 0, -1 }, { 0xE4, -1, 0 }, { 'a', 0x107, 0 }, { 0x7FFFFFFF, 1, 1 } };
    const BYTE *base = (const BYTE *)dll;
    const IMAGE_NT_HEADERS *nt = (const void *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    const IMAGE_EXPORT_DIRECTORY *e = (const void *)(base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    const DWORD *names = (const DWORD *)(base + e->AddressOfNames);
    int stubs = 0, none = 0;
    AddVectoredExceptionHandler(1, veh_hurt);
    FN(char *, "setlocale", int, const char *)(0, "German_Germany.1252");
    setup(h_plain, h_o, h_thread, h_thread);
    for (DWORD i = 0; i < e->NumberOfNames; i++) {
        const char *o = (const char *)base + names[i], *n = o + 3;
        if (strncmp(o, "_o_", 3)) continue;
        void *f = (void *)GetProcAddress(dll, o);
        if (f != (void *)GetProcAddress(dll, n)) { stubs++; continue; }
        none++;
        SAY("%s", in_list(recorded, n) ? "without a stub" : "ok"); check(n, "ok");
        if (in_list(not_called, n) || strstr(n, "libm_sse2") || !strncmp(n, "_CI", 3)) continue;
        for (int k = 0; k < (int)(sizeof bad / sizeof *bad); k++) {
            char what[80];
            *e_plain = 77; *e_o = 88; plain_calls = o_calls = thread_calls = 0; hurting = 1;
            /* a double comes back in st(0) on x86, and nobody takes it */
            if (!__builtin_setjmp(hurt)) ((intptr_t (__cdecl *)(intptr_t, intptr_t, intptr_t))f)(bad[k][0], bad[k][1], bad[k][2]);
            hurting = 0; __asm__ volatile("fninit");
            SAY("errno %d %d", *e_plain, *e_o); say_calls(); snprintf(what, sizeof what, "%s, arguments %d", n, k); check(what, "errno 77 88 calls 0 0 0");
        }
    }
    FN(char *, "setlocale", int, const char *)(0, "C");
    SAY("%d %d", stubs > 700, none > 150); check("names with a stub and without", "1 1");
    /* a few names of each kind by hand, so that the sums cannot hide one */
    static const char *const want[] = { "isspace", "isalpha", "iswctype", "towlower", "__acrt_iob_func", "__p___argc", "free", "_ismbblead", "floor", "rand" };
    for (int i = 0; i < 10; i++) { char n[40]; snprintf(n, sizeof n, "_o_%s", want[i]); SAY("%d", GetProcAddress(dll, n) == GetProcAddress(dll, want[i])); check(n, "1"); }
    /* malloc, calloc, tolower, toupper go through the stub only when something is wrong */
    setup(h_plain, h_o, NULL, NULL);
    void *p = FN(void *, "_o_malloc", size_t)(100), *q = FN(void *, "_o_calloc", size_t, size_t)(10, 10), *z = FN(void *, "_o_malloc", size_t)(0);
    SAY("%d%d%d %d", p != NULL, q && !((char *)q)[99], z != NULL, FN(int, "_o_tolower", int)('A') == 'a' && FN(int, "_o_toupper", int)('z') == 'Z');
    SAY(" errno %d %d", *e_plain, *e_o); say_calls(); check("a block", "111 1 errno 77 88 calls 0 0 0");
    FN(void, "_o_free", void *)(p); FN(void, "_o_free", void *)(q); FN(void, "_o_free", void *)(z);
#define NONE(what, call) setup(h_plain, h_o, NULL, NULL); SAY("%d", (call) == NULL); SAY(" errno %d %d", *e_plain, *e_o); say_calls(); check(what, "1 errno 77 12 calls 0 0 0");
    NONE("_o_malloc(-1)", FN(void *, "_o_malloc", size_t)((size_t)-1))
    NONE("_o_malloc of nearly everything", FN(void *, "_o_malloc", size_t)((size_t)-1 / 2 - 0x100000))
    NONE("_o_calloc(-1,2)", FN(void *, "_o_calloc", size_t, size_t)((size_t)-1, 2))
    NONE("_o__malloc_base(-1)", FN(void *, "_o__malloc_base", size_t)((size_t)-1))
    NONE("_o__calloc_base(-1,1)", FN(void *, "_o__calloc_base", size_t, size_t)((size_t)-1, 1))
#ifndef _WIN64   /* the memory is full: the plain errno stays while the heap looks for room */
    static void *block[4000]; int n = 0;
    setup(h_plain, h_o, NULL, NULL);
    while (n < 4000 && (block[n] = FN(void *, "_o_malloc", size_t)(1000000))) n++;
    SAY("%d errno %d %d", n > 500 && n < 4000, *e_plain, *e_o); check("until nothing is left", "1 errno 77 12");
    while (n) FN(void, "_o_free", void *)(block[--n]);
    /* HeapAlloc keeps errno also then (sweep450 keeps.*; bug: 12) */
    void *last = NULL, *b; HANDLE heap = HeapCreate(0, 0, 0);
    *e_plain = 77;
    while ((b = HeapAlloc(heap, 0, 60000))) { *(void **)b = last; last = b; n++; }
    SAY("%d errno %d", n > 10000, *e_plain); HeapDestroy(heap); check("HeapAlloc until nothing is left", "1 errno 77");
#endif
    /* and VirtualAlloc of more than there is */
    *e_plain = 77; SAY("%d", VirtualAlloc(NULL, (SIZE_T)-1 / 4 * 3, MEM_RESERVE, PAGE_READWRITE) == NULL); SAY(" errno %d", *e_plain); check("VirtualAlloc of too much", "1 errno 77");
    /* run22 sweep344 calls.ucrtbase.raise(99): -1 errno=22 handler=1; .raise(15).ignored: 0 errno=77 handler=0 */
    setup(h_plain, h_o, NULL, NULL); SAY("%d", FN(int, "_o_raise", int)(99)); SAY(" errno %d %d", *e_plain, *e_o); say_calls(); check("_o_raise(99)", "-1 errno 77 22 calls 0 1 0");
    FN(void *, "signal", int, void *)(15, (void *)1 /* SIG_IGN */);
    setup(h_plain, h_o, NULL, NULL); SAY("%d", FN(int, "_o_raise", int)(15)); SAY(" errno %d %d", *e_plain, *e_o); say_calls(); check("_o_raise(15), ignored", "0 errno 77 88 calls 0 0 0");
    /* a byte with its sign, once a locale was set: EILSEQ, and that is the "_o_" one */
    setup(h_plain, h_o, NULL, NULL); const int low = FN(int, "_o_tolower", int)(-28); SAY("errno %d %d", *e_plain, *e_o);
    SAY(" %d", low == FN(int, "tolower", int)(-28)); check("_o_tolower(-28)", "errno 77 42 1");
    setup(NULL, quiet, NULL, NULL);
}
#define STEP(n, call) do { __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory"); call; __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n) :: "edx", "memory"); } while (0)
/* only returns: what the test itself does around a call is counted with it and taken off */
#ifdef _WIN64
#define EMPTY "empty"
#else
#define EMPTY "_empty"
#endif
void empty(void); __asm__(".text\n .globl " EMPTY "\n" EMPTY ": ret");
static int cost(void)
{
    enum { X64 = sizeof(void *) == 8 };
    int n[3];
    int (__cdecl *f[3])(int); void *(__cdecl *m[3])(size_t), *(__cdecl *c[3])(size_t, size_t); void (__cdecl *fr[3])(void *); volatile int r; void *volatile p;
#define ALL(v, name) v[0] = (void *)GetProcAddress(dll, name); v[1] = (void *)GetProcAddress(dll, "_o_" name); v[2] = (void *)empty;
    ALL(m, "malloc") ALL(c, "calloc") ALL(fr, "free")
    fr[1](m[1](40)); fr[0](c[0](5, 8));
    for (int k = 0; k < 4; k++) {
        static const char *const name[] = { "isspace", "isalpha", "tolower", "toupper" }; char o[20];
        snprintf(o, sizeof o, "_o_%s", name[k]); f[0] = (void *)GetProcAddress(dll, name[k]); f[1] = (void *)GetProcAddress(dll, o); f[2] = (void *)empty; f[0](65); f[1](65);
        for (int i = 0; i < 3; i++) STEP(n[i], r = f[i](65));
        for (int i = 0; i < 2; i++) n[i] -= n[2] - 1 /* the ret */ - 2 /* the argument and the call */;
        printf("%s %d, _o_ %d\n", name[k], n[0], n[1]);
        /* row CRP-2, before the stubs came: _o_isspace 41, x86 35 */
        SAY("%d", n[1] > 10 && n[1] <= n[0] + (k > 1 ? 5 : 0) && (k > 1 || n[1] <= (X64 ? 41 : 35))); check(o, "1");
    }
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 3; i++) STEP(n[i], p = k ? c[i](5, 8) : m[i](40); fr[i](p));
        for (int i = 0; i < 2; i++) n[i] -= n[2] - 2 - 4;
        printf("%s and free %d, _o_ %d\n", k ? "calloc" : "malloc", n[0], n[1]);
        /* before the stubs came: _o_malloc and _o_free 158, x86 191 */
        SAY("%d", n[1] > 10 && n[1] <= n[0] && (k || n[1] <= (X64 ? 158 : 191))); check(k ? "_o_calloc and _o_free" : "_o_malloc and _o_free", "1");
    }
    (void)r;
    printf("%d checks, %d failures\n", checks, failures);
    if (failures || checks != 6) return 1;
    printf("TEST_CRT_O_1440 OK\n");
    return 0;
}
int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    snprintf(dll_name, sizeof dll_name, "%s", argc > 2 && !strcmp(argv[1], "dll") ? argv[2] : "ucrtbase"); ms = !strcmp(dll_name, "msvcrt");
    dll = LoadLibraryA(dll_name); e_plain = FN(int *, "_errno", void)();
    if (!ms) { e_o = FN(int *, "_o__errno", void)(); quiet = get("_o__get_invalid_parameter_handler"); }
    if (!strcmp(argv[1], "end")) { end(atoi(argv[2])); return 1; }
    if (!strcmp(argv[1], "ends")) ends(atoi(argv[2]));
    else if (!strcmp(argv[1], "o")) { AddVectoredExceptionHandler(1, veh); state(); pairs(); rows(0); rows(1); way(); }
    else if (!strcmp(argv[1], "plain")) plain();
    else if (!strcmp(argv[1], "cost")) return cost();
    else { if (!ms) set(SET, h_plain); modes(); wide(); rest(); DeleteFileW(file_w); }
    printf("%d checks, %d failures\n", checks, failures);
    if (failures || checks < 13) return 1;
    printf("TEST_CRT_O_1440 OK\n");
    return 0;
}
