/*
 * What Windows 11 26100 answered about the C runtime (ucrtbase.dll and msvcrt.dll; win-26100-q1440, run 18: sweep280 where nothing
 * else is said), and two things its documentation says:
 *   disk     fflush(NULL), _flushall, fclose and _fcloseall on a full disk; tmpfile without a free stream
 *   signal   SIGINT and SIGBREAK reach the handler, in a thread of the console's, once; SIG_IGN and SIG_DFL
 *   collate  narrow text is compared in the code page of the locale
 *   numbers  _fcvt, _gcvt, _gcvt_s, printf with fesetround, _atodbl and its kin, how many digits are read
 *   scan     sscanf %ls of bytes beyond ASCII and swscanf %hs of characters without bytes, with errno
 *   modes    the readers and printf with every pair of x87 word and MXCSR (run 20, sweep315)
 *   errors   ferror and fclose after an earlier error, strcoll and strxfrm of bytes that are no text (sweep315)
 *   checks   what the documentation says of forbidden arguments: strtok_s, _aligned_malloc, _cputs, _wcserror_s, _findfirst;
 *            ucrtbase.dll ends a program without a handler (C0000409: run 18, sweep241 errno.*, gcvt.*)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <float.h>
#include <io.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c) && ++fails <= 4000) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static HMODULE dll[2];
static const char *const dll_name[2] = { "ucrtbase", "msvcrt" };
#define SYM(d, n) ((void *)GetProcAddress(dll[d], n))
static uint64_t bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint32_t bitsf(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static int invalid_calls;
static void __cdecl on_invalid(const WCHAR *e, const WCHAR *f, const WCHAR *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; invalid_calls++; }

/* ================================================================== a full disk: /dev/full */
static void test_disk(void)
{
    for (int d = 0; d < 2; d++) {
        FILE *(__cdecl *open_)(const char *, const char *) = SYM(d, "fopen"), *(__cdecl *temp)(void) = SYM(d, "tmpfile");
        int (__cdecl *puts_)(const char *, FILE *) = SYM(d, "fputs"), (__cdecl *flush)(FILE *) = SYM(d, "fflush"), (__cdecl *flush_n)(FILE *) = SYM(d, "_fflush_nolock"), (__cdecl *all)(void) = SYM(d, "_flushall"),
            (__cdecl *close_)(FILE *) = SYM(d, "fclose"), (__cdecl *close_all)(void) = SYM(d, "_fcloseall");
        FILE *full = open_("Z:\\dev\\full", "wb"), *good = temp();
        CHECK(full && good, "%s: no file", dll_name[d]);
        if (!full || !good) continue;
        CHECK(puts_("y", good) >= 0 && flush(NULL) == 0, "%s: fflush(NULL) with a good disk", dll_name[d]);
        puts_("y", good);
        int open = all();                                /* both: the full one has nothing to write */
        CHECK(puts_("x", full) >= 0 && puts_("y", good) >= 0 && flush(NULL) == EOF, "%s: fflush(NULL) on a full disk reports success", dll_name[d]);
        CHECK(flush(NULL) == 0, "%s: fflush(NULL) again, with nothing left to write", dll_name[d]);
        if (flush_n) { puts_("x", full); CHECK(flush_n(NULL) == EOF, "%s: _fflush_nolock(NULL) on a full disk reports success", dll_name[d]); }
        puts_("x", full); puts_("y", good);
        int flushed = all();
        CHECK(open >= 2 && flushed == open - 1, "%s: _flushall counts %d of %d streams, one on a full disk", dll_name[d], flushed, open);
        CHECK(puts_("x", full) >= 0 && close_(full) == EOF, "%s: fclose on a full disk reports success", dll_name[d]);
        /* a stream that never failed before */
        full = open_("Z:\\dev\\full", "wb");
        CHECK(full && puts_("x", full) >= 0 && close_(full) == EOF, "%s: fclose of a new stream on a full disk reports success", dll_name[d]);
        full = open_("Z:\\dev\\full", "wb");
        int closed = full && puts_("x", full) >= 0 ? close_all() : -1;
        CHECK(closed == 1, "%s: _fcloseall counts %d streams, one good and one on a full disk", dll_name[d], closed);
        /* tmpfile takes its stream before it makes the file (it held the lock of the stream table over that): without a free stream it
         * does not come as far as the directory, which does not exist */
        int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))(), (__cdecl *set_max)(int) = SYM(d, "_setmaxstdio"), was = ((int (__cdecl *)(void))SYM(d, "_getmaxstdio"))(), n = 0;
        FILE *many[64]; char tmp[2][MAX_PATH] = { "", "" };
        CHECK(set_max(40) == 40, "%s: _setmaxstdio(40)", dll_name[d]);
        while (n < 64 && (many[n] = temp())) n++;
        GetEnvironmentVariableA("TMP", tmp[0], MAX_PATH); GetEnvironmentVariableA("TEMP", tmp[1], MAX_PATH);
        SetEnvironmentVariableA("TMP", "C:\\no such directory"); SetEnvironmentVariableA("TEMP", "C:\\no such directory");
        *e = 0; FILE *none = temp(); int error = *e;
        SetEnvironmentVariableA("TMP", tmp[0]); SetEnvironmentVariableA("TEMP", tmp[1]);
        CHECK(n > 20 && n < 40 && !none && error == EMFILE, "%s: tmpfile without a free stream, after %d: errno %d", dll_name[d], n, error);
        while (n) close_(many[--n]);
        FILE *again = temp();
        CHECK(set_max(was) == was && again && close_(again) == 0, "%s: tmpfile afterwards", dll_name[d]);
    }
}

/* fclose of a stream opened with "c" writes, but does not commit: a reader that leaves with the text unread is no error of it */
static DWORD WINAPI leaving_reader(void *pipe)
{
    DWORD there = 0;
    while (PeekNamedPipe(pipe, NULL, 0, NULL, &there, NULL) && !there) Sleep(1);
    return CloseHandle(pipe) && there;
}
static void test_commit(void)
{
    for (int d = 0; d < 2; d++) {
        int (__cdecl *fd_of)(intptr_t, int) = SYM(d, "_open_osfhandle"), (__cdecl *puts_)(const char *, FILE *) = SYM(d, "fputs"), (__cdecl *close_)(FILE *) = SYM(d, "fclose");
        FILE *(__cdecl *fdopen_)(int, const char *) = SYM(d, "_fdopen"); HANDLE r, w, t; DWORD left = 0;
        char name[64];
        sprintf(name, "\\\\.\\pipe\\crt_answers_%lu_%d", GetCurrentProcessId(), d);
        w = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, NULL);
        r = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(w != INVALID_HANDLE_VALUE && r != INVALID_HANDLE_VALUE, "a named pipe");
        FILE *f = fdopen_(fd_of((intptr_t)w, 0), "wbc");
        CHECK(f && puts_("x", f) >= 0 && (t = CreateThread(NULL, 0, leaving_reader, r, 0, NULL)), "%s: a stream on a pipe", dll_name[d]);
        int closed = close_(f);
        WaitForSingleObject(t, 3000); GetExitCodeThread(t, &left); CloseHandle(t);
        CHECK(!closed && left == 1, "%s: fclose of a \"c\" stream whose reader left: %d, %lu", dll_name[d], closed, left);
    }
}

/* ================================================================== Ctrl+C and Ctrl+Break */
static HANDLE event_came;
static volatile LONG base_calls, crt_calls, crt_sig;
static volatile DWORD crt_thread;
static void *volatile set_inside;
static void *(__cdecl *signal_)(int, void *);
static BOOL WINAPI base_handler(DWORD e) { (void)e; InterlockedIncrement(&base_calls); SetEvent(event_came); return TRUE; }   /* the program's own, registered first */
static void __cdecl crt_handler(int sig)
{
    crt_sig = sig; crt_thread = GetCurrentThreadId(); InterlockedIncrement(&crt_calls);
    set_inside = signal_(sig, NULL);
    SetEvent(event_came);
}
static void test_signal(void)
{
    static const struct { int sig; DWORD event; } kind[] = { { 2, CTRL_C_EVENT }, { 21, CTRL_BREAK_EVENT } };
    event_came = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(SetConsoleCtrlHandler(NULL, FALSE) && SetConsoleCtrlHandler(base_handler, TRUE), "SetConsoleCtrlHandler");
    for (int d = 0; d < 2; d++) for (int k = 0; k < 2; k++) {
        signal_ = SYM(d, "signal");
        base_calls = crt_calls = 0; set_inside = (void *)5;
        CHECK(signal_(kind[k].sig, (void *)crt_handler) == NULL, "%s: signal %d had a handler", dll_name[d], kind[k].sig);
        CHECK(GenerateConsoleCtrlEvent(kind[k].event, 0) && WaitForSingleObject(event_came, 3000) == WAIT_OBJECT_0, "%s: event %lu", dll_name[d], kind[k].event);
        CHECK(crt_calls == 1 && !base_calls && crt_sig == kind[k].sig && crt_thread != GetCurrentThreadId(), "%s: the handler of signal %d was called %ld times with %ld, the other one %ld times", dll_name[d], kind[k].sig, crt_calls, crt_sig, base_calls);
        CHECK(!set_inside, "%s: signal %d is not back at SIG_DFL while its handler runs", dll_name[d], kind[k].sig);
        /* SIG_DFL: the handlers registered before the runtime's get the event */
        crt_calls = 0; signal_(kind[k].sig, NULL);
        CHECK(GenerateConsoleCtrlEvent(kind[k].event, 0) && WaitForSingleObject(event_came, 3000) == WAIT_OBJECT_0 && base_calls == 1 && !crt_calls, "%s: SIG_DFL of signal %d", dll_name[d], kind[k].sig);
        /* SIG_IGN ends it: the event behind it, of the other kind, is the first that arrives */
        int other = kind[!k].sig;
        base_calls = 0;
        signal_(kind[k].sig, (void *)1);
        CHECK(GenerateConsoleCtrlEvent(kind[k].event, 0), "event %lu", kind[k].event);
        CHECK(WaitForSingleObject(event_came, 150) == WAIT_TIMEOUT && !base_calls, "%s: an ignored signal %d reaches the next handler", dll_name[d], kind[k].sig);
        signal_(other, (void *)crt_handler);
        CHECK(GenerateConsoleCtrlEvent(kind[!k].event, 0) && WaitForSingleObject(event_came, 3000) == WAIT_OBJECT_0 && crt_calls == 1 && crt_sig == other && !base_calls, "%s: signal %d while %d is ignored", dll_name[d], other, kind[k].sig);
        CHECK(signal_(kind[k].sig, NULL) == (void *)1 && signal_(other, NULL) == NULL, "%s: the settings afterwards", dll_name[d]);
    }
    SetConsoleCtrlHandler(base_handler, FALSE);
}

/* ================================================================== collation */
static void test_collate(void)
{
    static const char *const name[2] = { "Swedish_Sweden.1252", "German_Germany.1252" };
    static const struct { const char *a, *b; int want[2]; } pair[] = { { "\xc3\xb6", "z", { -1, -1 } }, { "\xf6", "z", { 1, -1 } }, { "\xe4", "\xf6", { -1, -1 } }, { "\xe5", "\xe4", { -1, 9 } },   /* 9: German, 1 on Windows; CompareStringEx orders the two the other way round (bugs.tsv CRTA-1), not the C runtime */
        { "a", "B", { -1, -1 } }, { "\xf6", "o", { 1, 1 } }, { "\xf6", "p", { 1, -1 } } };
    for (int d = 0; d < 2; d++) for (int l = 0; l < 2; l++) {
        char *(__cdecl *set)(int, const char *) = SYM(d, "setlocale");
        int (__cdecl *coll[2])(const char *, const char *) = { SYM(d, "strcoll"), SYM(d, "_stricoll") }, (__cdecl *ncoll)(const char *, const char *, size_t) = SYM(d, "_strncoll");
        size_t (__cdecl *xfrm)(char *, const char *, size_t) = SYM(d, "strxfrm");
        CHECK(set(0, name[l]), "%s!setlocale(%s)", dll_name[d], name[l]);
        for (int i = 0; i < 7; i++) {
            if (pair[i].want[l] == 9) continue;
            const char *a = pair[i].a, *b = pair[i].b; int want = pair[i].want[l], got[3] = { coll[0](a, b), coll[1](a, b), ncoll(a, b, 9) };
            CHECK(got[0] == want && got[1] == want && got[2] == want, "%s, %s: strcoll of pair %d is %d, _stricoll %d, _strncoll %d, on Windows %d", dll_name[d], name[l], i, got[0], got[1], got[2], want);
            /* documented: strcmp of the two keys has the sign of strcoll */
            char x[2][64] = { "", "" };
            CHECK(xfrm(x[0], a, 64) < 64 && xfrm(x[1], b, 64) < 64 && (strcmp(x[0], x[1]) > 0) == (want > 0), "%s, %s: strxfrm of pair %d", dll_name[d], name[l], i);
        }
        /* a text longer than the room on the stack */
        char a[600], b[600];
        memset(a, 'x', 599); memset(b, 'x', 599); a[598] = '\xe4'; b[598] = '\xf6'; a[599] = b[599] = 0;
        CHECK(coll[0](a, b) == -1 && coll[0](b, a) == 1 && coll[0](a, a) == 0, "%s, %s: strcoll of 599 characters", dll_name[d], name[l]);
        set(0, "C");
    }
}

/* ================================================================== numbers */
static void set_words(int x87, int sse)                  /* 0 to 3: nearest, down, up, cut */
{
    unsigned short w; unsigned c;
    __asm__ volatile("fnstcw %0" : "=m"(w)); w = (unsigned short)((w & ~0xC00) | x87 << 10); __asm__ volatile("fldcw %0" : : "m"(w));
    __asm__ volatile("stmxcsr %0" : "=m"(c)); c = (c & ~0x6000u) | (unsigned)sse << 13; __asm__ volatile("ldmxcsr %0" : : "m"(c));
}
static void set_modes(int m) { set_words(m, m); }
static void set_recorded(int m) { set_words(sizeof(void *) == 8 ? 0 : m, m); }   /* what _controlfp sets: MXCSR alone in a 64-bit program, both in a 32-bit one */
static int (__cdecl *vsprintf_u)(uint64_t, char *, size_t, const char *, void *, va_list);
static int print_u(uint64_t o, char *b, const char *f, ...) { va_list a; va_start(a, f); int r = vsprintf_u(o, b, 64, f, NULL, a); va_end(a); return r; }
static void test_text_of_numbers(void)
{
    static const struct { double v; int digits; const char *text; int point; } f[] = { { 25, -1, "3", 2 }, { 35, -1, "4", 2 }, { 250, -2, "3", 3 }, { 1250, -2, "13", 4 }, { 26, -1, "3", 2 }, { 24, -1, "2", 2 },
        { 5, -1, "1", 2 }, { 0.5, -1, "", 0 }, { 95, -1, "10", 3 }, { 2.5, 0, "3", 1 }, { 0.125, 2, "13", 0 } };
    static const struct { double v; int digits; const char *text; } g[] = { { -1.25e-7, 6, "-1.25e-007" }, { 1e100, 1, "1e+100" }, { -0.001, 3, "-1.e-003" }, { 0, 4, "0." }, { 1e10, 5, "1.e+010" }, { 1.5, 5, "1.5" },
        { 0.0001, 5, "1.e-004" }, { 1e-5, 5, "1.e-005" }, { 0.01, 5, "1.e-002" }, { 0.1, 5, "0.1" }, { 123456, 5, "1.2346e+005" }, { 123456, 6, "123456" }, { 100000, 5, "1.e+005" }, { 99999.5, 5, "100000" },
        { 100000, 6, "100000" }, { 1e-300, 2, "1.e-300" }, { 1e-5, 0, "e-005" }, { 12, 1, "1e+001" }, { 12, 0, "e+001" }, { 0.5, 1, "0.5" }, { 1e15, 17, "1000000000000000." }, { 1e17, 17, "1.e+017" },
        /* not recorded, the same rule: a digit more by the rounding, no digit left */ { 0.99999, 4, "1." }, { 0.5, 0, "1" }, { 0.25, 0, "0" } };
    /* sweep241 gcvt.<dll>._gcvt_s.size_*, 5 digits: refused, or the text; at 24 the bytes behind it too */
    static const struct { double v; const char *text; int fits7, fits8; BYTE bytes[16]; } s[] = {
        { 1.5, "1.5", 1, 1, "1.5\0" "00\0" "\x55\x55\x55\x55\x55\x55\x55\x55" }, { -1.5, "-1.5", 0, 1, "-1.5\0" "00\0" "\x55\x55\x55\x55\x55\x55\x55" }, { 0, "0.", 1, 1, "0.\0" "0000\0" "\x55\x55\x55\x55\x55\x55\x55" },
        { 0.1, "0.1", 1, 1, "0.1\0" "000\0" "\x55\x55\x55\x55\x55\x55\x55" }, { 0.01, "1.e-002", 0, 0, "1.e-002\0" "002\0" "\x55\x55\x55" }, { 123457, "1.2346e+005", 0, 0, "1.2346e+005\0" "\x55\x55\x55" },
        { 99999.5, "100000", 1, 1, "100000\0" "\x55\x55\x55\x55\x55\x55\x55\x55" }, { 1e-100, "1.e-100", 0, 0, "1.e-100\0" "100\0" "\x55\x55\x55" } };
    static const double p[] = { 1.2, 1.5, 2.5, -1.2, -1.5, 0.5 };
    static const char *const std[4][6] = { { "1", "2", "2", "-1", "-2", "0" }, { "1", "1", "2", "-2", "-2", "0" }, { "2", "2", "3", "-1", "-1", "1" }, { "1", "1", "2", "-1", "-1", "0" } };
    static const char *const old[6] = { "1", "2", "3", "-1", "-2", "1" };
    int (__cdecl *sprintf_m)(char *, const char *, ...) = SYM(1, "sprintf"), (__cdecl *set_round)(int) = SYM(0, "fesetround");
    vsprintf_u = SYM(0, "__stdio_common_vsprintf");
    for (int m = 0; m < 4; m++) for (int i = 0; i < 6; i++) {
        char b[4][64];
        set_modes(m); print_u(0x20, b[0], "%.0f", p[i]); print_u(0, b[1], "%.0f", p[i]); sprintf_m(b[2], "%.0f", p[i]); set_modes(0);
        set_round(m << 8); print_u(0x20, b[3], "%.0f", p[i]); set_round(0);
        CHECK(!strcmp(b[0], std[m][i]) && !strcmp(b[3], b[0]), "rounding mode %d: printf(%%.0f, %g) with standard rounding is %s, after fesetround %s, on Windows %s", m, p[i], b[0], b[3], std[m][i]);
        CHECK(!strcmp(b[1], old[i]) && !strcmp(b[2], old[i]), "rounding mode %d: printf(%%.0f, %g) is %s, msvcrt.dll's %s, on Windows %s", m, p[i], b[1], b[2], old[i]);
    }
    for (int d = 0; d < 2; d++) {
        char *(__cdecl *fcvt_)(double, int, int *, int *) = SYM(d, "_fcvt"), *(__cdecl *gcvt_)(double, int, char *) = SYM(d, "_gcvt");
        int (__cdecl *fcvt_s_)(char *, size_t, double, int, int *, int *) = SYM(d, "_fcvt_s"), (__cdecl *gcvt_s_)(char *, size_t, double, int) = SYM(d, "_gcvt_s");
        void *(__cdecl *set_invalid)(void *) = SYM(d, "_set_invalid_parameter_handler"), *was = set_invalid ? set_invalid((void *)on_invalid) : NULL;
        for (int m = 0; m < 4; m++) for (int i = 0; i < 11; i++) {
            char t[64], t_s[64] = "?"; int point = -99, sign, point_s = -99;
            set_modes(m); strcpy(t, fcvt_(f[i].v, f[i].digits, &point, &sign)); int r = fcvt_s_ ? fcvt_s_(t_s, 64, f[i].v, f[i].digits, &point_s, &sign) : -1; set_modes(0);
            CHECK(!strcmp(t, f[i].text) && point == f[i].point && (!fcvt_s_ || (!r && !strcmp(t_s, t) && point_s == point)), "%s, rounding mode %d: _fcvt(%g, %d) is \"%s\", %d, _fcvt_s \"%s\", %d, on Windows \"%s\", %d", dll_name[d], m, f[i].v, f[i].digits, t, point, t_s, point_s, f[i].text, f[i].point);
        }
        for (int i = 0; i < 25; i++) {
            char t[64], t_s[64] = "";
            gcvt_(g[i].v, g[i].digits, t); gcvt_s_(t_s, 64, g[i].v, g[i].digits);
            CHECK(!strcmp(t, g[i].text) && !strcmp(t_s, t), "%s: _gcvt(%g, %d) is %s, _gcvt_s %s, on Windows %s", dll_name[d], g[i].v, g[i].digits, t, t_s, g[i].text);
        }
        for (int i = 0; i < 8; i++) for (int size = 7; size <= 24; size += size == 7 ? 1 : 16) {
            BYTE b[32]; int fits = size == 7 ? s[i].fits7 : size == 8 ? s[i].fits8 : 1;
            memset(b, 0x55, sizeof b);
            int r = gcvt_s_((char *)b, (size_t)size, s[i].v, 5);
            CHECK(fits ? !r && !strcmp((char *)b, s[i].text) : r == ERANGE && !b[0], "%s: _gcvt_s(%g) with room for %d: %d, \"%s\"", dll_name[d], s[i].v, size, r, (char *)b);
            CHECK(b[size] == 0x55 && (size < 24 || !memcmp(b, s[i].bytes, 15)), "%s: _gcvt_s(%g) with room for %d: the bytes behind the text", dll_name[d], s[i].v, size);
        }
        /* the digits of a small number begin far behind the point (bug: the program ended here) */
        char *(__cdecl *ecvt_)(double, int, int *, int *) = SYM(d, "_ecvt"), small[3][64]; int at[3], minus;
        strcpy(small[0], ecvt_(1e-10, 5, &at[0], &minus)); strcpy(small[1], ecvt_(1.5e-300, 3, &at[1], &minus)); strcpy(small[2], ecvt_(5e-324, 2, &at[2], &minus));
        CHECK(!strcmp(small[0], "10000") && at[0] == -9 && !strcmp(small[1], "150") && at[1] == -299 && !strcmp(small[2], "49") && at[2] == -323, "%s: _ecvt of small numbers: %s,%d %s,%d %s,%d", dll_name[d], small[0], at[0], small[1], at[1], small[2], at[2]);
        /* at size 7 the text must have its end: not one recorded, but what has no zeros to drop never fits */
        char tight[8] = "UUUUUUU";
        CHECK(gcvt_s_(tight, 7, 0.12345, 5) == ERANGE && !tight[0] && tight[7] == 0, "%s: _gcvt_s(0.12345) with room for 7: %.7s", dll_name[d], tight);
        if (set_invalid) set_invalid(was);
    }
}
/* round.<dll>._atodbl_and_others.*, the mode set with _controlfp */
static void test_atodbl(void)
{
    static const struct { const char *text; uint64_t v[4]; uint32_t f[4]; uint64_t ld; WORD exp; int over; } num[] = {
        { "0.1", { 0x3FB999999999999Aull, 0x3FB9999999999999ull, 0x3FB999999999999Aull, 0x3FB9999999999999ull }, { 0x3DCCCCCD, 0x3DCCCCCC, 0x3DCCCCCD, 0x3DCCCCCC }, 0xCCCCCCCCCCCCCCCDull, 0x3FFB, 0 },
        { "0.3", { 0x3FD3333333333333ull, 0x3FD3333333333333ull, 0x3FD3333333333334ull, 0x3FD3333333333333ull }, { 0x3E99999A, 0x3E999999, 0x3E99999A, 0x3E999999 }, 0x999999999999999Aull, 0x3FFD, 0 },
        { "-0.1", { 0xBFB999999999999Aull, 0xBFB999999999999Aull, 0xBFB9999999999999ull, 0xBFB9999999999999ull }, { 0xBDCCCCCD, 0xBDCCCCCD, 0xBDCCCCCC, 0xBDCCCCCC }, 0xCCCCCCCCCCCCCCCDull, 0xBFFB, 0 },
        { "1.00000005960464478", { 0x3FF0000010000000ull, 0x3FF0000010000000ull, 0x3FF0000010000001ull, 0x3FF0000010000000ull }, { 0x3F800001, 0x3F800000, 0x3F800001, 0x3F800000 }, 0x800000800000002Bull, 0x3FFF, 0 },
        { "1e999", { 0x7FF0000000000000ull, 0x7FF0000000000000ull, 0x7FF0000000000000ull, 0x7FF0000000000000ull }, { 0x7F800000, 0x7F800000, 0x7F800000, 0x7F800000 }, 0xC2D7C194B0FE2338ull, 0x4CF5, 1 } };
    for (int d = 0; d < 2; d++) for (int m = 0; m < 4; m++) for (int i = 0; i < 5; i++) {
        int (__cdecl *to)(double *, const char *) = SYM(d, "_atodbl"), (__cdecl *tof)(float *, const char *) = SYM(d, "_atoflt"), (__cdecl *told)(void *, const char *) = SYM(d, "_atoldbl"),
            (__cdecl *str)(void *, const char **, const char *, int) = SYM(d, "__STRINGTOLD");
        double v = -1; float f = -1; struct { uint64_t m; WORD e; } ld = { 0, 0 }, ls = { 0, 0 }; const char *end;
        set_recorded(m);
        int r = to(&v, num[i].text), rf = !d ? tof(&f, num[i].text) : 0, rl = told(&ld, num[i].text);
        if (d) str(&ls, &end, num[i].text, 0);
        set_modes(0);
        CHECK(bits(v) == num[i].v[d ? 0 : m] && r == (num[i].over ? 3 : 0), "%s, rounding mode %d: _atodbl(%s) is %016llx, %d", dll_name[d], m, num[i].text, (unsigned long long)bits(v), r);
        CHECK(d || (bitsf(f) == num[i].f[m] && rf == (num[i].over ? 3 : 0)), "ucrtbase, rounding mode %d: _atoflt(%s) is %08x, %d", m, num[i].text, bitsf(f), rf);
        if (num[i].over) continue;
        CHECK(ld.m == num[i].ld && ld.e == num[i].exp && !rl, "%s, rounding mode %d: _atoldbl(%s) is %04x%016llx, %d", dll_name[d], m, num[i].text, ld.e, (unsigned long long)ld.m, rl);
        CHECK(!d || (ls.m == num[i].ld && ls.e == num[i].exp), "msvcrt, rounding mode %d: __STRINGTOLD(%s) is %04x%016llx", m, num[i].text, ls.e, (unsigned long long)ls.m);
    }
}

static int scan_a(int d, const char *s, const char *f, ...)
{
    int (__cdecl *u)(uint64_t, const char *, size_t, const char *, void *, va_list) = SYM(0, "__stdio_common_vsscanf"), (__cdecl *m)(const char *, const char *, void *, void *, void *, void *) = SYM(1, "sscanf");
    va_list a; va_start(a, f);
    void *p = va_arg(a, void *), *q = va_arg(a, void *);
    va_end(a); va_start(a, f);
    int r = d ? m(s, f, p, q, NULL, NULL) : u(0, s, (size_t)-1, f, NULL, a);
    va_end(a);
    return r;
}
static int scan_w(int d, const WCHAR *s, const WCHAR *f, ...)
{
    int (__cdecl *u)(uint64_t, const WCHAR *, size_t, const WCHAR *, void *, va_list) = SYM(0, "__stdio_common_vswscanf"), (__cdecl *m)(const WCHAR *, const WCHAR *, void *, void *, void *, void *) = SYM(1, "swscanf");
    va_list a; va_start(a, f);
    void *p = va_arg(a, void *), *q = va_arg(a, void *);
    va_end(a); va_start(a, f);
    int r = d ? m(s, f, p, q, NULL, NULL) : u(0, s, (size_t)-1, f, NULL, a);
    va_end(a);
    return r;
}
/* text.<dll>.last_digit_that_counts.*: halfway between two values, zeros, and a 1 that is the last digit that counts or the one
 * behind it; and rows of sweep241 digits.* */
static void test_digits(void)
{
    static const struct { const char *text; uint32_t f; uint64_t v; } row[] = {
        { "1.00000017881393432617187500", 0x3F800001, 0x3FF0000030000000ull }, { "1.000000178813934326171875001", 0x3F800001, 0x3FF0000030000000ull }, { "1.0000001788139343261718749999", 0x3F800001, 0x3FF0000030000000ull },
        { "1.00000005960464477539062501", 0x3F800000, 0x3FF0000010000000ull }, { "1.000000000000000111022302462515654042363166809082031251", 0x3F800000, 0x3FF0000000000000ull },
        { "9007199254740993.00000000000000000001", 0x5A000000, 0x4340000000000000ull }, { "123456789012345678901234567890e-10", 0x5F2B54AA, 0x43E56A95319D63E1ull } };
    static char t[900]; static WCHAR w[900];
    for (int d = 0; d < 2; d++) {
        double (__cdecl *to)(const char *, char **) = SYM(d, "strtod"), (__cdecl *wto)(const WCHAR *, WCHAR **) = SYM(d, "wcstod"), (__cdecl *ato)(const char *) = SYM(d, "atof"), (__cdecl *wato)(const WCHAR *) = SYM(d, "_wtof");
        int (__cdecl *atodbl)(double *, const char *) = SYM(d, "_atodbl");
        for (int kind = 0; kind < 2; kind++) for (int more = 0; more < 2; more++) {      /* %f, then double */
            int count = (d ? kind ? 19 : 20 : 768) + more;
            memset(t, '0', sizeof t);
            memcpy(t, kind ? "9007199254740993." : "16777217.", kind ? 17 : 9);
            t[count] = '1'; t[count + 1] = 0;
            for (int i = 0; !i || t[i - 1]; i++) w[i] = (BYTE)t[i];
            if (!kind) {
                float f[2] = { 0, 0 };
                scan_a(d, t, "%f", &f[0], NULL); scan_w(d, w, L"%f", &f[1], NULL);
                CHECK(f[0] == (more ? 16777216.f : 16777218.f) && f[1] == f[0], "%s: digit %d of sscanf(%%f): %.1f, swscanf %.1f", dll_name[d], count, f[0], f[1]);
                continue;
            }
            double v[7] = { 0 }; char *end; WCHAR *wend;
            v[0] = to(t, &end); v[1] = wto(w, &wend); v[2] = ato(t); v[3] = wato(w); atodbl(&v[4], t); scan_a(d, t, "%lf", &v[5], NULL); scan_w(d, w, L"%lf", &v[6], NULL);
            for (int i = 0; i < 7; i++) CHECK(v[i] == (more ? 9007199254740992. : 9007199254740994.), "%s: digit %d of reader %d: %.1f", dll_name[d], count, i, v[i]);
            CHECK(end == t + count + 1 && wend == w + count + 1, "%s: strtod read %d characters, wcstod %d of %d", dll_name[d], (int)(end - t), (int)(wend - w), count + 1);
        }
    }
    for (int i = 0; i < 7; i++) {
        double (__cdecl *to)(const char *, char **) = SYM(1, "strtod");
        float f = -1; double v = -1, s = to(row[i].text, NULL);
        scan_a(1, row[i].text, "%f", &f, NULL); scan_a(1, row[i].text, "%lf", &v, NULL);
        CHECK(bitsf(f) == row[i].f && bits(v) == row[i].v && bits(s) == row[i].v, "msvcrt: %s: sscanf(%%f) %08x, %%lf %016llx, strtod %016llx", row[i].text, bitsf(f), (unsigned long long)bits(v), (unsigned long long)bits(s));
    }
}

/* ================================================================== scanf's text (sweep280 text.ucrtbase.sscanf_%ls.*, sweep241 conv.*) */
static void test_scan(void)
{
    static const struct { const char *locale, *in, *format; int read, error; WCHAR out[6]; } a[] = {
        { ".UTF-8", "\xc3\xa9", "%ls%n", 2, 0, { 0xFFC3, 0 } }, { ".UTF-8", "\xe9 7", "%ls%n", 3, 42, { 0xFFE9, '7', 0 } }, { ".UTF-8", "\xe2\x82\xac" "A", "%ls%n", 4, 42, { 0xFFE2, 0xFFAC, 'A', 0 } },
        { ".UTF-8", "\xf0\x9f\x98\x80" "A", "%ls%n", 5, 42, { 0xFFF0, 0xFF98, 0xFF80, 'A', 0 } }, { ".UTF-8", "\xc3", "%ls%n", 1, 42, { 0xFFC3, 0 } }, { ".UTF-8", "\xff" "x", "%ls%n", 2, 42, { 0xFFFF, 'x', 0 } },
        { ".UTF-8", "\xc3\xa9x", "%lc%n", 2, 0, { 0xFFC3, 0x5555 } }, { ".UTF-8", "\xc3\xa9x", "%2ls%n", 3, 0, { 0xFFC3, 'x', 0 } }, { ".UTF-8", "\xe2\x82\xacx", "%2ls%n", 3, 42, { 0xFFE2, 0xFFAC, 0 } },
        { ".UTF-8", "\xc3 x", "%l[^\n]%n", 3, 42, { 0xFFC3, 'x', 0 } }, { "ja-JP", "\x82\xa0" "A", "%ls%n", 3, 0, { 0xFF82, 'A', 0 } }, { "Japanese_Japan.932", "\xb1x", "%ls%n", 2, 0, { 0xFFB1, 'x', 0 } },
        { "Japanese_Japan.932", "\x83 x", "%ls%n", 3, 0, { 0xFF83, 'x', 0 } }, { "Japanese_Japan.932", "\x83", "%lc%n", 1, 0, { 0xFF83, 0x5555 } }, { "C", "\xc3\xa9x", "%ls%n", 3, 0, { 0xFFC3, 0xFFA9, 'x', 0 } } };
    static const struct { const WCHAR *in; const char *out; int error; } b[] = { { L"a\x20ac" L"b", "ab", 42 }, { L"\x20ac" L"ab", "ab", 42 }, { L"a\xe9" L"b", "a\xe9" "b", 0 }, { L"a\x100" L"b", "ab", 42 } };
    char *(__cdecl *set)(int, const char *) = SYM(0, "setlocale");
    for (int i = 0; i < 15; i++) {
        int *e = ((int *(__cdecl *)(void))SYM(0, "_errno"))(), n = -1, len = 0;
        WCHAR w[12]; memset(w, 0x55, sizeof w);
        CHECK(set(0, a[i].locale), "setlocale(%s)", a[i].locale);
        *e = 0; int r = scan_a(0, a[i].in, a[i].format, w, &n), error = *e;
        set(0, "C");
        while (a[i].out[len] && a[i].out[len] != 0x5555) len++;
        CHECK(r == 1 && n == a[i].read && error == a[i].error && !memcmp(w, a[i].out, (size_t)(len + 1) * 2), "sscanf row %d: %d, %d read, errno %d, %04x %04x %04x %04x", i, r, n, error, w[0], w[1], w[2], w[3]);
    }
    for (int d = 0; d < 2; d++) for (int i = 0; i < 4; i++) {
        int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))(), n = -1; char t[12] = "";
        *e = 0; scan_w(d, b[i].in, L"%hs%n", t, &n);
        CHECK(n == 3 && *e == b[i].error && !strcmp(t, b[i].out), "%s: swscanf(%%hs) row %d: %d read, errno %d, %s", dll_name[d], i, n, *e, t);
    }
}

/* ================================================================== every pair of x87 word and MXCSR (sweep315 read.*, print.*) */
static int mode_of(int d, int x87, int sse) { return d ? 0 : sizeof(void *) == 8 || x87 == sse ? sse : 3; }      /* msvcrt.dll: nearest; two words that differ in a 32-bit program: cut */
static void test_read_pairs(void)
{
#define ALL(v) { v, v, v, v }
    static const struct { const char *text; uint64_t v[4]; uint32_t f[4]; int over, tiny; uint64_t ld; WORD exp; } num[] = {
        { "0.1", { 0x3FB999999999999Aull, 0x3FB9999999999999ull, 0x3FB999999999999Aull, 0x3FB9999999999999ull }, { 0x3DCCCCCD, 0x3DCCCCCC, 0x3DCCCCCD, 0x3DCCCCCC }, 0, 0, 0xCCCCCCCCCCCCCCCDull, 0x3FFB },
        { "-0.1", { 0xBFB999999999999Aull, 0xBFB999999999999Aull, 0xBFB9999999999999ull, 0xBFB9999999999999ull }, { 0xBDCCCCCD, 0xBDCCCCCD, 0xBDCCCCCC, 0xBDCCCCCC }, 0, 0, 0xCCCCCCCCCCCCCCCDull, 0xBFFB },
        { "1e999", ALL(0x7FF0000000000000ull), ALL(0x7F800000), 1, 0, 0xC2D7C194B0FE2338ull, 0x4CF5 }, { "-1e999", ALL(0xFFF0000000000000ull), ALL(0xFF800000), 1, 0, 0xC2D7C194B0FE2338ull, 0xCCF5 },
        { "3.5e38", { 0x47F074F8C4D3CD7Bull, 0x47F074F8C4D3CD7Aull, 0x47F074F8C4D3CD7Bull, 0x47F074F8C4D3CD7Aull }, ALL(0x7F800000), 0, 0, 0x83A7C6269E6BD7D6ull, 0x407F },
        { "1e-330", ALL(0), ALL(0), 0, 1, 0xD953E8624B85DD79ull, 0x3BB6 }, { "4.9406564584124654e-324", { 1, 0, 1, 0 }, ALL(0), 0, 1, 0xFFFFFFFFFFFFFF64ull, 0x3BCC } };
    for (int d = 0; d < 2; d++) for (int x87 = 0; x87 < 4; x87++) for (int sse = 0; sse < 4; sse++) for (int i = 0; i < 7; i++) {
        double (__cdecl *to)(const char *, char **) = SYM(d, "strtod"), (__cdecl *wto)(const WCHAR *, WCHAR **) = SYM(d, "wcstod"), (__cdecl *ato)(const char *) = SYM(d, "atof"), (__cdecl *wato)(const WCHAR *) = SYM(d, "_wtof"), (__cdecl *tol)(const char *, char **, void *) = SYM(d, "_strtod_l");
        int (__cdecl *todbl)(double *, const char *) = SYM(d, "_atodbl"), (__cdecl *toflt)(float *, const char *) = SYM(0, "_atoflt"), (__cdecl *told)(void *, const char *) = SYM(d, "_atoldbl"), (__cdecl *str)(void *, const char **, const char *, int) = SYM(1, "__STRINGTOLD");
        float (__cdecl *tof)(const char *, char **) = SYM(0, "strtof");
        const char *t = num[i].text, *end; WCHAR w[40]; int m = mode_of(d, x87, sse), r, rf = 0;
        volatile double v[7]; volatile float f[3] = { 0 }; struct { uint64_t m; WORD e; } ld = { 0, 0 }, ls = { 0, 0 };
        for (int k = 0; !k || t[k - 1]; k++) w[k] = (BYTE)t[k];
        set_words(x87, sse);
        v[0] = to(t, NULL); v[1] = wto(w, NULL); v[2] = ato(t); v[3] = wato(w); v[4] = tol(t, NULL, NULL); r = todbl((double *)&v[5], t); scan_a(d, t, "%lf", (void *)&v[6], NULL);
        scan_a(d, t, "%f", (void *)&f[0], NULL); told(&ld, t);
        if (!d) { f[1] = tof(t, NULL); rf = toflt((float *)&f[2], t); } else str(&ls, &end, t, 0);
        set_words(0, 0);
        for (int k = 0; k < 7; k++) CHECK(bits(v[k]) == num[i].v[m], "%s, x87 %d, MXCSR %d: reader %d of %s: %016llx, on Windows %016llx", dll_name[d], x87, sse, k, t, (unsigned long long)bits(v[k]), (unsigned long long)num[i].v[m]);
        for (int k = 0; k < (d ? 1 : 3); k++) CHECK(bitsf(f[k]) == num[i].f[m], "%s, x87 %d, MXCSR %d: float reader %d of %s: %08x, on Windows %08x", dll_name[d], x87, sse, k, t, bitsf(f[k]), num[i].f[m]);
        /* a denormal is _UNDERFLOW for msvcrt.dll, for ucrtbase.dll only what is lost */
        int want = num[i].over ? 3 : num[i].tiny && (d || !num[i].v[m]) ? 4 : 0;
        CHECK(r == want, "%s, x87 %d, MXCSR %d: _atodbl(%s) returns %d, on Windows %d", dll_name[d], x87, sse, t, r, want);
        CHECK(d || rf == (bitsf(f[2]) << 1 == 0xFF000000 ? 3 : num[i].tiny ? 4 : 0), "x87 %d, MXCSR %d: _atoflt(%s) returns %d", x87, sse, t, rf);
        CHECK(ld.m == num[i].ld && ld.e == num[i].exp && (!d || (ls.m == ld.m && ls.e == ld.e)), "%s, x87 %d, MXCSR %d: _atoldbl(%s) is %04x%016llx, __STRINGTOLD %04x%016llx", dll_name[d], x87, sse, t, ld.e, (unsigned long long)ld.m, ls.e, (unsigned long long)ls.m);
    }
}
/* around half the smallest denormal, to nearest: more is the denormal, the half itself (even) is 0 */
static void test_read_half(void)
{
    static const struct { const char *text; int is_float, value, hex; } num[] = { { "2.4703282292062327209e-324", 0, 1, 0 }, { "0x1.0000000000000000001p-1075", 0, 1, 1 }, { "2.4703282292062327208e-324", 0, 0, 0 }, { "0x1p-1075", 0, 0, 1 },
        { "7.0064923216240853547e-46", 1, 1, 0 }, { "7.0064923216240853546e-46", 1, 0, 0 }, { "0x1p-150", 1, 0, 1 } };
    double (__cdecl *to)(const char *, char **) = SYM(0, "strtod"); float (__cdecl *tof)(const char *, char **) = SYM(0, "strtof"); int (__cdecl *todbl)(double *, const char *) = SYM(0, "_atodbl");
    for (int i = 0; i < 7; i++) for (int d = 0; d < 2; d++) {
        const char *t = num[i].text; volatile double v[3]; volatile float f[2]; int r;
        if (num[i].is_float) {
            if (d && num[i].hex) continue;
            f[0] = d ? 0 : tof(t, NULL); scan_a(d, t, "%f", (void *)&f[1], NULL);
            CHECK((d || bitsf(f[0]) == (unsigned)num[i].value) && bitsf(f[1]) == (unsigned)num[i].value, "%s: %s: strtof %08x, %%f %08x", dll_name[d], t, bitsf(f[0]), bitsf(f[1]));
        } else if (!d) {                                     /* (msvcrt.dll reads 19 digits only, _atodbl no hexadecimal numbers) */
            v[0] = to(t, NULL); r = todbl((double *)&v[1], t); scan_a(0, t, "%lf", (void *)&v[2], NULL);
            for (int k = 0; k < 3; k++) if (k != 1 || !num[i].hex) CHECK(bits(v[k]) == (unsigned)num[i].value, "%s: reader %d: %016llx", t, k, (unsigned long long)bits(v[k]));
            CHECK(num[i].hex || r == (num[i].value ? 0 : 4), "_atodbl(%s) returns %d", t, r);
        }
    }
}
static void test_print_pairs(void)
{
    static const struct { const char *format; double v; const char *std[4], *old, *msvcrt; } row[] = {      /* std: _CRT_INTERNAL_PRINTF_STANDARD_ROUNDING */
        { "%.0a", 1.5, { "0x2p+0", "0x1p+0", "0x2p+0", "0x1p+0" }, "0x2p+0", "0x1p+0" }, { "%.1a", 1.03125, { "0x1.0p+0", "0x1.0p+0", "0x1.1p+0", "0x1.0p+0" }, "0x1.1p+0", "0x1.0p+0" },
        { "%.0f", 1.5, { "2", "1", "2", "1" }, "2", "2" }, { "%.0f", 0.99, { "1", "0", "1", "0" }, "1", "1" }, { "%.0f", 0.01, { "0", "0", "0", "0" }, "0", "0" }, { "%.1f", 0.05, { "0.1", "0.0", "0.1", "0.0" }, "0.1", "0.1" },
        { "%.17g", 0.1, { "0.10000000000000001", "0.1", "0.10000000000000001", "0.1" }, "0.10000000000000001", "0.10000000000000001" } };
    int (__cdecl *sprintf_m)(char *, const char *, ...) = SYM(1, "sprintf");
    for (int x87 = 0; x87 < 4; x87++) for (int sse = 0; sse < 4; sse++) for (int i = 0; i < 7; i++) {
        char b[3][64]; const char *want = row[i].std[mode_of(0, x87, sse)];
        set_words(x87, sse); print_u(0x20, b[0], row[i].format, row[i].v); print_u(0, b[1], row[i].format, row[i].v); sprintf_m(b[2], row[i].format, row[i].v); set_words(0, 0);
        CHECK(!strcmp(b[0], want) && !strcmp(b[1], row[i].old) && !strcmp(b[2], row[i].msvcrt), "x87 %d, MXCSR %d: %s of %g is %s with standard rounding, %s, msvcrt.dll's %s, on Windows %s, %s, %s",
              x87, sse, row[i].format, row[i].v, b[0], b[1], b[2], want, row[i].old, row[i].msvcrt);
    }
}

/* ================================================================== sweep315 close.*, coll.* */
static void test_close(void)
{
    char path[MAX_PATH]; GetTempPathA(MAX_PATH - 20, path); strcat(path, "crt_close.txt");
    enum { FLUSH_THEN_FREE, FLUSH_LOCKED, LOCKED, UNBUFFERED, READ_ERROR, NO_WRITE_ACCESS, READ_ONLY, KINDS };
    static const struct { const char *name; int first, error, flush, flush_error, set, close, close_error; } row[KINDS] = {
        { "fflush failed", 0, 0, -1, 13, 1, 0, 0 }, { "fflush failed, still locked", 0, 0, -1, 13, 1, 0, 0 }, { "nothing flushed, still locked", 0, 0, 9, 0, 0, -1, 13 }, { "unbuffered fputs failed", -1, 13, 9, 0, 1, 0, 0 },
        { "fgetc of a stream for writing", -1, 0, 9, 0, 1, 0, 0 }, { "a handle without write access", 0, 0, -1, 9, 1, 0, 0 }, { "fputs to a stream for reading", -1, 9, 9, 0, 1, 0, 0 } };
    for (int d = 0; d < 2; d++) for (int i = 0; i < KINDS; i++) {
        FILE *(__cdecl *open_)(const char *, const char *) = SYM(d, "fopen"), *(__cdecl *fdopen_)(int, const char *) = SYM(d, "_fdopen"), *f; int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))();
        int (__cdecl *puts_)(const char *, FILE *) = SYM(d, "fputs"), (__cdecl *flush)(FILE *) = SYM(d, "fflush"), (__cdecl *close_)(FILE *) = SYM(d, "fclose"), (__cdecl *error)(FILE *) = SYM(d, "ferror"), (__cdecl *get)(FILE *) = SYM(d, "fgetc"),
            (__cdecl *buf)(FILE *, char *, int, size_t) = SYM(d, "setvbuf"), (__cdecl *fd_of)(intptr_t, int) = SYM(d, "_open_osfhandle");
        OVERLAPPED o = { 0 }; int got[7] = { 0, 0, 9, 0, 0, 0, 0 }, locks = i <= UNBUFFERED;
        HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        if (i == NO_WRITE_ACCESS) f = fdopen_(fd_of((intptr_t)CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), 1), "w"); else f = open_(path, i == READ_ONLY ? "r" : "w");
        CHECK(h != INVALID_HANDLE_VALUE && f, "%s", path);
        if (!f) return;
        if (i == UNBUFFERED) buf(f, NULL, 4 /* _IONBF */, 0);
        if (locks) CHECK(LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1000, 0, &o), "LockFileEx");
        *e = 0; got[0] = i == READ_ERROR ? get(f) : puts_("hello", f) < 0 ? -1 : 0; got[1] = *e;
        *e = 0; if (row[i].flush != 9) { got[2] = flush(f); got[3] = *e; }
        got[4] = error(f);
        if (locks && i != FLUSH_LOCKED && i != LOCKED) UnlockFileEx(h, 0, 1000, 0, &o);
        *e = 0; got[5] = close_(f); got[6] = *e;
        CloseHandle(h);
        CHECK(got[0] == row[i].first && got[1] == row[i].error && got[2] == row[i].flush && got[3] == row[i].flush_error && got[4] == (row[i].set ? d ? 32 : 1 : 0) && got[5] == row[i].close && got[6] == row[i].close_error,
              "%s, %s: %d errno %d, fflush %d errno %d, ferror %d, fclose %d errno %d", dll_name[d], row[i].name, got[0], got[1], got[2], got[3], got[4], got[5], got[6]);
    }
    DeleteFileA(path);
}
static void test_no_text(void)
{
    enum { JA, UTF8, WEST };
    static const struct { const char *name; int cp; } loc[] = { { ".932", JA }, { "Japanese_Japan.932", JA }, { ".1252", WEST }, { "C", WEST }, { ".UTF-8", UTF8 } };
    static const struct { const char *a, *b; int bad[2]; } pair[] = { { "\x81 ", "a", { 1, 1 } }, { "a", "\x81 ", { 2, 2 } }, { "\x81 ", "\x81 ", { 1, 1 } }, { "\xff", "a", { 1, 1 } }, { "a", "\xff", { 2, 2 } }, { "\x81", "a", { 1, 1 } }, { "ab\xff", "ab", { 1, 1 } },
        { "\xc3", "a", { 0, 1 } }, { "\x82\xa0", "a", { 0, 1 } }, { "\xc3\xa9", "e", { 0, 0 } }, { "\xed\xa0\x80", "a", { 0, 1 } }, { "a", "b", { 0, 0 } } };       /* 1: a is no text there, 2: b */
    for (int d = 0; d < 2; d++) for (int l = 0; l < (d ? 4 : 5); l++) for (int i = 0; i < 12; i++) {
        char *(__cdecl *set)(int, const char *) = SYM(d, "setlocale"); int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))();
        int (__cdecl *coll[2])(const char *, const char *) = { SYM(d, "strcoll"), SYM(d, "_stricoll") }, (__cdecl *ncoll[2])(const char *, const char *, size_t) = { SYM(d, "_strncoll"), SYM(d, "_strnicoll") };
        size_t (__cdecl *xfrm)(char *, const char *, size_t) = SYM(d, "strxfrm"), len;
        const char *a = pair[i].a, *b = pair[i].b; int bad = loc[l].cp == WEST ? 0 : pair[i].bad[loc[l].cp], error; char o[100] = "U";
        CHECK(set(0, loc[l].name), "%s!setlocale(%s)", dll_name[d], loc[l].name);
        if (loc[l].name[0] == 'C') {                         /* bytes */
            int r = coll[0](a, b), n = ncoll[0](a, b, 10), want = strcmp(a, b); want = (want > 0) - (want < 0);
            CHECK(r == want, "%s, C: strcoll of pair %d is %d, on Windows %d", dll_name[d], i, r, want);
            /* 32-bit msvcrt.dll gives the difference of the bytes: bugs.tsv CRT2-1 */
            if (sizeof(void *) == 8 || !d) CHECK(n == want, "%s, C: _strncoll of pair %d is %d", dll_name[d], i, n);
            continue;
        }
        for (int k = 0; k < 4; k++) {
            *e = 0; int r = k < 2 ? coll[k](a, b) : ncoll[k - 2](a, b, 10); error = *e;
            CHECK(bad ? r == 0x7FFFFFFF && error == 22 : r != 0x7FFFFFFF && !r == (i == 2) && error == 0, "%s, %s: strcoll form %d of pair %d is %x, errno %d", dll_name[d], loc[l].name, k, i, r, error);
        }
        *e = 0; len = xfrm(NULL, a, 0); error = *e;
        CHECK(bad == 1 ? len == 0x7FFFFFFF && error == 42 : len < 90 && !error, "%s, %s: the length of strxfrm of pair %d is %lx, errno %d", dll_name[d], loc[l].name, i, (unsigned long)len, error);
        *e = 0; len = xfrm(o, a, 90); error = *e;
        CHECK(bad == 1 ? len == 0x7FFFFFFF && error == 42 && !o[0] : len < 90 && !error && o[0] != 'U', "%s, %s: strxfrm of pair %d is %lx, errno %d, first byte %02x", dll_name[d], loc[l].name, i, (unsigned long)len, error, (BYTE)o[0]);
        set(0, "C");
    }
}

/* ================================================================== forbidden arguments, as documented; msvcrt.dll never calls ucrtbase.dll's handler (run 21, sweep324 p3.*) */
#define REFUSED(call, value, error, name) do { invalid_calls = 0; *e = 0; int same = (call) == (value); \
    CHECK(same && *e == (error) && invalid_calls == !d, "%s: " name ": %s, errno %d, the handler called %d times", dll_name[d], same ? "refused" : "another result", *e, invalid_calls); } while (0)
static void test_checks(void)
{
    void *(__cdecl *set_invalid)(void *) = SYM(0, "_set_invalid_parameter_handler"), *was = set_invalid((void *)on_invalid);
    for (int d = 0; d < 2; d++) {
        int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))();
        void *(__cdecl *al)(size_t, size_t) = SYM(d, "_aligned_malloc"), *(__cdecl *off)(size_t, size_t, size_t) = SYM(d, "_aligned_offset_malloc"), *(__cdecl *re)(void *, size_t, size_t) = SYM(d, "_aligned_realloc");
        size_t (__cdecl *size)(void *, size_t, size_t) = SYM(d, "_aligned_msize");
        REFUSED(al(16, 3), NULL, 22, "_aligned_malloc, alignment 3"); REFUSED(off(16, 16, 16), NULL, 22, "_aligned_offset_malloc, offset 16 of 16"); REFUSED(re(NULL, 16, 3), NULL, 22, "_aligned_realloc, alignment 3");
        if (size) REFUSED(size(NULL, 16, 0), (size_t)-1, 22, "_aligned_msize(NULL)");
        invalid_calls = 0; *e = 0;
        void *big = al((size_t)-8, 16);
        CHECK(!big && *e == ENOMEM && !invalid_calls, "%s: _aligned_malloc of all memory: errno %d, the handler called %d times", dll_name[d], *e, invalid_calls);
        int (__cdecl *put)(const char *) = SYM(d, "_cputs"), (__cdecl *wput)(const WCHAR *) = SYM(0, "_cputws"), (__cdecl *text_of)(WCHAR *, size_t, int) = SYM(d, "_wcserror_s"), (__cdecl *text_with)(WCHAR *, size_t, const WCHAR *) = SYM(d, "__wcserror_s");
        char *(__cdecl *get)(char *) = SYM(d, "_cgets"); WCHAR room[8];
        REFUSED(put(NULL), -1, 22, "_cputs(NULL)"); if (!d) REFUSED(wput(NULL), -1, 22, "_cputws(NULL)"); REFUSED(get(NULL), NULL, 22, "_cgets(NULL)");
        REFUSED(text_of(NULL, 8, 2), 22, 22, "_wcserror_s(NULL)"); REFUSED(text_of(room, 0, 2), 22, 22, "_wcserror_s, size 0"); REFUSED(text_with(NULL, 8, L"x"), 22, 22, "__wcserror_s(NULL)"); REFUSED(text_with(room, 0, L"x"), 22, 22, "__wcserror_s, size 0");

        intptr_t (__cdecl *first)(const char *, struct __finddata64_t *) = SYM(d, "_findfirst64"), (__cdecl *wfirst)(const WCHAR *, struct _wfinddata64_t *) = SYM(d, "_wfindfirst64");
        int (__cdecl *next)(intptr_t, struct __finddata64_t *) = SYM(d, "_findnext64"), (__cdecl *end)(intptr_t) = SYM(d, "_findclose"); struct __finddata64_t found; struct _wfinddata64_t wfound;
        REFUSED(first(NULL, &found), -1, 22, "_findfirst64(NULL)"); REFUSED(wfirst(NULL, &wfound), -1, 22, "_wfindfirst64(NULL)");
        invalid_calls = 0; *e = 0;
        int r[4]; intptr_t h;
        h = first("C:\\no such file", &found); r[0] = *e; CHECK(h == -1 && r[0] == ENOENT, "%s: _findfirst64 of a missing file: errno %d", dll_name[d], r[0]);
        *e = 0; h = first("C:\\no such\\file", &found); r[1] = *e; CHECK(h == -1 && r[1] == ENOENT, "%s: _findfirst64 in a missing directory: errno %d", dll_name[d], r[1]);
        *e = 0; h = first("C:\\a|b", &found); r[2] = *e; CHECK(h == -1 && r[2] == EINVAL, "%s: _findfirst64 of a bad name: errno %d", dll_name[d], r[2]);
        *e = 77; h = first("C:\\windows", &found); r[3] = *e; CHECK(h != -1 && r[3] == 77, "%s: _findfirst64 that finds: errno %d, was 77 (FDR-9)", dll_name[d], r[3]);
        *e = 0; r[0] = next(h, &found); CHECK(r[0] == -1 && *e == ENOENT, "%s: _findnext64 at the end: %d, errno %d", dll_name[d], r[0], *e);
        CHECK(end(h) == 0 && !invalid_calls, "%s: _findclose", dll_name[d]);
    }
    set_invalid(was);
}
static void test_crashes(void)                           /* what ended with C0000005 */
{
    void *(__cdecl *set_invalid)(void *) = SYM(0, "_set_invalid_parameter_handler"), *was = set_invalid((void *)on_invalid);
    for (int d = 0; d < 2; d++) {
        int *e = ((int *(__cdecl *)(void))SYM(d, "_errno"))();
        intptr_t (__cdecl *first)(const char *, struct __finddata64_t *) = SYM(d, "_findfirst64");
        char *(__cdecl *tok)(char *, const char *, char **) = SYM(d, "strtok_s"), text[] = " a b", *ctx = NULL; WCHAR *(__cdecl *wtok)(WCHAR *, const WCHAR *, WCHAR **) = SYM(d, "wcstok_s"), wide[] = L" a b", *wctx = NULL;
        REFUSED(tok(text, " ", NULL), NULL, 22, "strtok_s without a context"); REFUSED(tok(text, NULL, &ctx), NULL, 22, "strtok_s without delimiters"); REFUSED(tok(NULL, " ", &ctx), NULL, 22, "strtok_s without a text");
        REFUSED(wtok(wide, L" ", NULL), NULL, 22, "wcstok_s without a context"); REFUSED(wtok(wide, NULL, &wctx), NULL, 22, "wcstok_s without delimiters"); REFUSED(wtok(NULL, L" ", &wctx), NULL, 22, "wcstok_s without a text");
        REFUSED(first("C:\\windows", NULL), -1, 22, "_findfirst64 without room");
        invalid_calls = 0; *e = 0;
        char *t[4] = { tok(text, " ", &ctx), tok(NULL, " ", &ctx), tok(NULL, " ", &ctx), tok(NULL, " ", &ctx) }; WCHAR *w[4] = { wtok(wide, L" ", &wctx), wtok(NULL, L" ", &wctx), wtok(NULL, L" ", &wctx), wtok(NULL, L" ", &wctx) };
        CHECK(t[0] == text + 1 && !strcmp(t[0], "a") && t[1] == text + 3 && !t[2] && !t[3] && w[0] == wide + 1 && w[1] == wide + 3 && !w[2] && !w[3] && !invalid_calls && !*e, "%s: strtok_s and wcstok_s over a text, errno %d", dll_name[d], *e);
    }
    set_invalid(was);
}
/* a call ucrtbase.dll does not come back from without a handler; msvcrt.dll does */
static int forbidden(int d, int n)
{
    char tight[8];
    double (__cdecl *one)(const void *) = SYM(d, n == 1 || n == 3 ? "_wtof" : "atof"), (__cdecl *two)(const void *, void *) = SYM(d, n == 4 ? "strtod" : n == 5 ? "wcstod" : n == 2 ? "_atof_l" : "_wtof_l"); int (__cdecl *g)(char *, size_t, double, int) = SYM(d, "_gcvt_s");
    switch (n) {
    case 0: case 1: return one(NULL) == 0;
    case 2: case 3: case 4: case 5: return two(NULL, NULL) == 0;
    case 6: return g(tight, 7, 0.01, 5) == ERANGE;          /* the text has no room, */
    case 7: return g(tight, 3, 1.5, 5) == ERANGE;           /* the digits have none */
    case 8: case 9: case 10: {                               /* (run 22, sweep341 none.ucrtbase.*, sweep324 bare.ucrtbase.*) */
        static const char *const name[] = { "strtold", "_strtod_l", "_wcstod_l" };
        double (__cdecl *three)(const void *, void *, void *) = SYM(0, name[n - 8]);
        return three(NULL, NULL, NULL) == 0; }
    default: {                                               /* not recorded: these go on */
        static const char *const name[] = { "wcstold", "_strtold_l", "_wcstold_l" };
        for (int i = 0; i < 3; i++) { double (__cdecl *three)(const void *, void *, void *) = SYM(0, name[i]); if (three(NULL, NULL, NULL) != 0) return 0; }
        return 1; }
    }
}
static void test_end(const char *self)
{
    void *(__cdecl *set_invalid)(void *) = SYM(0, "_set_invalid_parameter_handler");
    for (int n = 0; n < 12; n++) {
        char line[MAX_PATH + 20]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
        void *was = set_invalid((void *)on_invalid); invalid_calls = 0;
        CHECK(forbidden(n < 8, n), "msvcrt: forbidden call %d", n); invalid_calls = 0;
        CHECK(forbidden(0, n) && invalid_calls == (n < 11 ? 1 : 3), "ucrtbase: forbidden call %d with a handler: called %d times", n, invalid_calls);
        set_invalid(was);
        sprintf(line, "\"%s\" end %d", self, n);
        CHECK(CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code), "the child for call %d", n);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CHECK(code == (n < 11 ? 0xC0000409 : 1), "ucrtbase: forbidden call %d without a handler: the program ends with %08lx, on Windows %s", n, code, n < 11 ? "C0000409" : "not recorded");
    }
}

int main(int argc, char **argv)
{
    dll[0] = LoadLibraryA("ucrtbase.dll"); dll[1] = LoadLibraryA("msvcrt.dll");
    if (!dll[0] || !dll[1]) { printf("FAIL: no C runtime\n"); return 1; }
    if (argc == 3) { ((void *(__cdecl *)(void *))SYM(0, "_set_invalid_parameter_handler"))(NULL); return forbidden(0, atoi(argv[2])); }     /* mingw's start code has set one */
    setvbuf(stdout, NULL, _IONBF, 0);
    test_disk();
    test_commit();
    test_signal();
    test_collate();
    test_atodbl();
    test_digits();
    test_scan();
    test_text_of_numbers();
    test_read_pairs();
    test_read_half();
    test_print_pairs();
    test_close();
    test_no_text();
    test_end(argv[0]);
    test_checks();
    test_crashes();
    if (fails) printf("%d checks failed\n", fails); else printf("TEST_CRT_ANSWERS_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
