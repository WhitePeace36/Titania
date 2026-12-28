/*
 * Regression test for Hunt-13 Wave 6B-3:
 *   H13E-6  : _read in _O_U8TEXT mode on truncated UTF-8 at EOF and split pipe writes
 *   H13E-7  : wcstombs UTF-8 no split-char truncation, lone surrogate EILSEQ, surrogate pairs
 *   H13E-9  : _dnorm / _fdnorm exponent shift parity (xchar = 1 base, zero/subnormal/normal)
 *   H13E-11 : std_buffers[2] race across msvcrt/ucrt/_fdopen + unwind cleanup on fault
 *   H13E-13 : wcrtomb_s UTF-8 surrogate state machine (double high, non-surrogate, NULL reset)
 *   H13E-14 : _mbstrlen / _mbstrnlen reject invalid UTF-8 (overlong, surrogate, >U+10FFFF, non-cont)
 *   H13E-15 : msvcrt _Wcsftime preserves non-codepage Unicode literals with _Gettnames
 *   H13E-17 : fenv/controlfp functional smoke (0-spill verified via objdump)
 *   H13E-19 : _stricmp/_strnicmp/strtol/strtoul/strtoll/strtoull functional smoke (0-spill via objdump)
 *   H13E-20 : C11 mbrtoc16 NULL-reset on pending surrogate & mbrtoc32 immediate invalid lead EILSEQ
 *   H13E-21 : _strdate/_strtime/_wstrdate/_wstrtime honor CRT TZ and guard NULL
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <locale.h>
#include <time.h>
#include <setjmp.h>

#ifndef _O_U8TEXT
#define _O_U8TEXT 0x40000
#endif
#ifndef EILSEQ
#define EILSEQ 42
#endif
#ifndef STRUNCATE
#define STRUNCATE 80
#endif

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

static FARPROC gpa(HMODULE m, const char *n)
{
    FARPROC p = GetProcAddress(m, n);
    if (!p) { fprintf(stderr, "FAIL: missing export %s\n", n); g_fail++; }
    return p;
}

/* ---- H13E-6: _O_U8TEXT _read truncated UTF-8 at EOF & split pipe writes ---- */
struct pipe_writer_arg {
    int fd;
    int mode; /* 0 = split valid multi-byte, 1 = truncated at EOF */
};

static DWORD WINAPI pipe_writer_thread(LPVOID p)
{
    struct pipe_writer_arg *a = (struct pipe_writer_arg *)p;
    if (a->mode == 0) {
        const unsigned char p1[2] = { 0xE2, 0x82 };
        const unsigned char p2[1] = { 0xAC };
        const unsigned char p3[2] = { 0xF0, 0x9F };
        const unsigned char p4[2] = { 0x98, 0x80 };
        _write(a->fd, p1, 2);
        Sleep(25);
        _write(a->fd, p2, 1);
        Sleep(25);
        _write(a->fd, p3, 2);
        Sleep(25);
        _write(a->fd, p4, 2);
    } else {
        const unsigned char trunc[2] = { 0xE2, 0x82 };
        _write(a->fd, trunc, 2);
    }
    _close(a->fd);
    return 0;
}

static void test_h13e_6_u8text_read(HMODULE hMsvcrt)
{
    typedef int (__cdecl *fn_open)(const char *, int, ...);
    typedef int (__cdecl *fn_read)(int, void *, unsigned);
    typedef int (__cdecl *fn_close)(int);
    typedef int (__cdecl *fn_eof)(int);
    typedef int (__cdecl *fn_setmode)(int, int);
    typedef int (__cdecl *fn_pipe)(int *, unsigned, int);
    fn_open p_open = (fn_open)gpa(hMsvcrt, "_open");
    fn_read p_read = (fn_read)gpa(hMsvcrt, "_read");
    fn_close p_close = (fn_close)gpa(hMsvcrt, "_close");
    fn_eof p_eof = (fn_eof)gpa(hMsvcrt, "_eof");
    fn_setmode p_setmode = (fn_setmode)gpa(hMsvcrt, "_setmode");
    fn_pipe p_pipe = (fn_pipe)gpa(hMsvcrt, "_pipe");
    if (!p_open || !p_read || !p_close || !p_eof || !p_setmode || !p_pipe) return;

    /* 1. Disk file ending in truncated UTF-8: "A\xE2\x82" */
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "u8t", 0, path);
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H13E-6 create temp file");
    const unsigned char raw[3] = { 'A', 0xE2, 0x82 };
    DWORD nw = 0;
    WriteFile(hf, raw, 3, &nw, NULL);
    CloseHandle(hf);

    int fd = p_open(path, _O_RDONLY | _O_U8TEXT);
    CHECK(fd >= 0, "H13E-6 open _O_U8TEXT");
    if (fd >= 0) {
        WCHAR out[16];
        int total = 0, iters = 0;
        while (!p_eof(fd) && iters < 10) {
            WCHAR chunk[4];
            int r = p_read(fd, chunk, sizeof(chunk));
            iters++;
            if (r < 0) { CHECK(0, "H13E-6 disk _read returned < 0"); break; }
            if (r == 0) continue;
            int n = r / 2;
            for (int k = 0; k < n && total < 16; k++) out[total++] = chunk[k];
        }
        CHECK(p_eof(fd) == 1, "H13E-6 disk _eof reached (no infinite loop)");
        CHECK(iters <= 4, "H13E-6 disk read terminated promptly");
        CHECK(total == 3 && out[0] == L'A' && out[1] == 0xFFFD && out[2] == 0xFFFD,
              "H13E-6 disk decoded 'A' + U+FFFD + U+FFFD");
        p_close(fd);
    }
    DeleteFileA(path);

    /* 2. Pipe splitting 3-byte euro + 4-byte emoji across writes */
    int fds[2] = { -1, -1 };
    CHECK(p_pipe(fds, 64, _O_BINARY) == 0, "H13E-6 pipe 1");
    if (fds[0] >= 0) {
        p_setmode(fds[0], _O_U8TEXT);
        struct pipe_writer_arg arg = { fds[1], 0 };
        HANDLE th = CreateThread(NULL, 0, pipe_writer_thread, &arg, 0, NULL);
        CHECK(th != NULL, "H13E-6 writer thread 1");
        WCHAR out[16];
        int total = 0;
        for (int tries = 0; tries < 10; tries++) {
            WCHAR chunk[8];
            int r = p_read(fds[0], chunk, sizeof(chunk));
            if (r <= 0) break;
            for (int k = 0; k < r / 2 && total < 16; k++) out[total++] = chunk[k];
        }
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        p_close(fds[0]);
        CHECK(total == 3 && out[0] == 0x20AC && out[1] == 0xD83D && out[2] == 0xDE00,
              "H13E-6 split pipe read did not premature-EOF and decoded euro+emoji");
    }

    /* 3. Pipe ending in truncated UTF-8 sequence */
    fds[0] = fds[1] = -1;
    CHECK(p_pipe(fds, 64, _O_BINARY) == 0, "H13E-6 pipe 2");
    if (fds[0] >= 0) {
        p_setmode(fds[0], _O_U8TEXT);
        struct pipe_writer_arg arg = { fds[1], 1 };
        HANDLE th = CreateThread(NULL, 0, pipe_writer_thread, &arg, 0, NULL);
        WCHAR out[8];
        int r1 = p_read(fds[0], out, sizeof(out));
        int r2 = p_read(fds[0], out, sizeof(out));
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        p_close(fds[0]);
        CHECK(r1 == 4 && out[0] == 0xFFFD && out[1] == 0xFFFD && r2 == 0,
              "H13E-6 truncated pipe flushed U+FFFD then EOF");
    }
}

/* ---- H13E-11: std_buffers[2] unwind cleanup on AV & concurrent fd 2 writes ---- */
struct msvcrt_file_layout {
    char *_ptr;
    int _cnt;
    char *_base;
    int _flag;
    int _file;
    int _charbuf;
    int _bufsiz;
    char *_tmpfname;
};

static jmp_buf g_io_jb;
static volatile int g_io_armed = 0;
static volatile int g_io_guard_hit = 0;
static volatile int g_io_av_hit = 0;
static char *g_io_page0 = NULL;
static char *g_io_page1 = NULL;

static LONG CALLBACK io_unwind_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_io_armed) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    ULONG_PTR addr = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    if (code == STATUS_GUARD_PAGE_VIOLATION &&
        addr >= (ULONG_PTR)g_io_page1 && addr < (ULONG_PTR)(g_io_page1 + 4096)) {
        DWORD old = 0;
        g_io_guard_hit++;
        VirtualProtect(g_io_page0, 4096, PAGE_NOACCESS, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_ACCESS_VIOLATION &&
        addr >= (ULONG_PTR)g_io_page0 && addr < (ULONG_PTR)(g_io_page0 + 4096)) {
        DWORD old = 0;
        g_io_armed = 0;
        g_io_av_hit++;
        VirtualProtect(g_io_page0, 4096, PAGE_READWRITE, &old);
        longjmp(g_io_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

struct conc_io_arg {
    int (__cdecl *p_fputs)(const char *, void *);
    void *fp;
    const char *msg;
    int ok;
};

static DWORD WINAPI conc_io_thread(LPVOID p)
{
    struct conc_io_arg *a = (struct conc_io_arg *)p;
    a->ok = 1;
    for (int i = 0; i < 400; i++) {
        if (a->p_fputs(a->msg, a->fp) < 0) { a->ok = 0; break; }
    }
    return 0;
}

static void test_h13e_11_std_buffers(HMODULE hMsvcrt, HMODULE hUcrt)
{
    typedef void *(__cdecl *fn_fdopen)(int, const char *);
    typedef int (__cdecl *fn_fclose)(void *);
    typedef int (__cdecl *fn_fputs)(const char *, void *);
    typedef int (__cdecl *fn_fputc)(int, void *);
    typedef int (__cdecl *fn_dup)(int);
    typedef int (__cdecl *fn_dup2)(int, int);
    typedef int (__cdecl *fn_open)(const char *, int, ...);
    typedef int (__cdecl *fn_close)(int);
    typedef int (__cdecl *fn_isatty)(int);
    fn_fdopen p_mfdopen = (fn_fdopen)gpa(hMsvcrt, "_fdopen");
    fn_fdopen p_ufdopen = (fn_fdopen)gpa(hUcrt, "_fdopen");
    fn_fclose p_mfclose = (fn_fclose)gpa(hMsvcrt, "fclose");
    fn_fclose p_ufclose = (fn_fclose)gpa(hUcrt, "fclose");
    fn_fputs p_mfputs = (fn_fputs)gpa(hMsvcrt, "fputs");
    fn_fputc p_mfputc = (fn_fputc)gpa(hMsvcrt, "fputc");
    fn_fputs p_ufputs = (fn_fputs)gpa(hUcrt, "fputs");
    fn_dup p_dup = (fn_dup)gpa(hMsvcrt, "_dup");
    fn_dup2 p_dup2 = (fn_dup2)gpa(hMsvcrt, "_dup2");
    fn_open p_open = (fn_open)gpa(hMsvcrt, "_open");
    fn_close p_close = (fn_close)gpa(hMsvcrt, "_close");
    fn_isatty p_isatty = (fn_isatty)gpa(hMsvcrt, "_isatty");
    if (!p_mfdopen || !p_ufdopen || !p_mfclose || !p_ufclose || !p_mfputs || !p_mfputc || !p_ufputs ||
        !p_dup || !p_dup2 || !p_open || !p_close || !p_isatty) return;

    /* Redirect fd 2 to NUL (FILE_TYPE_CHAR -> _isatty(2) == 1) */
    int saved_fd2 = p_dup(2);
    int nul_fd = p_open("NUL", _O_WRONLY);
    CHECK(saved_fd2 >= 0 && nul_fd >= 0, "H13E-11 open NUL for tty fd 2");
    if (saved_fd2 < 0 || nul_fd < 0) return;
    p_dup2(nul_fd, 2);
    p_close(nul_fd);
    int is_tty2 = p_isatty(2);
    struct msvcrt_file_layout *merr = (struct msvcrt_file_layout *)p_mfdopen(2, "w");
    void *uerr = p_ufdopen(2, "w");
    if (!merr || !uerr) {
        p_dup2(saved_fd2, 2);
        p_close(saved_fd2);
        CHECK(0, "H13E-11 _fdopen(2, \"w\")");
        return;
    }

    /* 1. Trigger caught AV inside fputs AFTER add_std_buffer */
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *base_after = NULL, *ptr_after = NULL, *base_fputc = NULL;
    int cnt_after = -1, flag_after = -1, fputc_ret = -1, cnt_fputc = -1;
    if (mem) {
        memset(mem, 'A', 4096);
        mem[4096] = '\0';
        g_io_page0 = mem;
        g_io_page1 = mem + 4096;
        g_io_guard_hit = 0;
        g_io_av_hit = 0;

        DWORD old = 0;
        VirtualProtect(g_io_page1, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        PVOID vh = AddVectoredExceptionHandler(1, io_unwind_veh);
        g_io_armed = 1;
        if (setjmp(g_io_jb) == 0) {
            p_mfputs(mem, merr);
        }
        g_io_armed = 0;
        RemoveVectoredExceptionHandler(vh);
        VirtualFree(mem, 0, MEM_RELEASE);

        base_after = merr->_base;
        ptr_after = merr->_ptr;
        cnt_after = merr->_cnt;
        flag_after = merr->_flag;
        fputc_ret = p_mfputc('Z', merr);
        base_fputc = merr->_base;
        cnt_fputc = merr->_cnt;
    }

    /* 2. Concurrent writes to tty fd 2 via separate msvcrt and ucrt streams */
    struct conc_io_arg a1 = { p_mfputs, merr, "msvcrt-tty-line\n", 0 };
    struct conc_io_arg a2 = { p_ufputs, uerr, "ucrt-tty-line\n", 0 };
    HANDLE t1 = CreateThread(NULL, 0, conc_io_thread, &a1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, conc_io_thread, &a2, 0, NULL);
    WaitForSingleObject(t1, 5000);
    WaitForSingleObject(t2, 5000);
    CloseHandle(t1);
    CloseHandle(t2);

    /* Flush while fd 2 is still NUL, then restore real stderr BEFORE CHECK prints */
    typedef int (__cdecl *fn_fflush)(void *);
    fn_fflush p_mfflush = (fn_fflush)gpa(hMsvcrt, "fflush");
    fn_fflush p_ufflush = (fn_fflush)gpa(hUcrt, "fflush");
    if (p_mfflush) p_mfflush(merr);
    if (p_ufflush) p_ufflush(uerr);
    p_dup2(saved_fd2, 2);
    p_close(saved_fd2);
    (void)p_mfclose; (void)p_ufclose;

    CHECK(is_tty2 != 0, "H13E-11 _isatty(2) == 1 on NUL");
    CHECK(mem != NULL, "H13E-11 VirtualAlloc 2 pages");
    CHECK(g_io_guard_hit == 1 && g_io_av_hit == 1, "H13E-11 AV fired inside fputs after strlen");
    CHECK(base_after == NULL && ptr_after == NULL && cnt_after == 0,
          "H13E-11 tty stream buffer detached on SEH unwind");
    CHECK((flag_after & 0x0100 /* IOUSERBUF */) == 0,
          "H13E-11 tty stream IOUSERBUF cleared on SEH unwind");
    CHECK(fputc_ret == 'Z' && base_fputc == NULL && cnt_fputc == 0,
          "H13E-11 subsequent fputc remains unbuffered");
    CHECK(a1.ok && a2.ok, "H13E-11 concurrent msvcrt+ucrt tty fputs succeeded");
}

/* ---- H13E-7: wcstombs UTF-8 no split char, lone surrogate EILSEQ, surrogate pair ---- */
static void test_h13e_7_wcstombs_utf8(HMODULE hUcrt)
{
    typedef char *(__cdecl *fn_setlocale)(int, const char *);
    typedef size_t (__cdecl *fn_wcstombs)(char *, const WCHAR *, size_t);
    typedef int *(__cdecl *fn_errno)(void);
    fn_setlocale u_setlocale = (fn_setlocale)gpa(hUcrt, "setlocale");
    fn_wcstombs u_wcstombs = (fn_wcstombs)gpa(hUcrt, "wcstombs");
    fn_errno u_errno = (fn_errno)gpa(hUcrt, "_errno");
    if (!u_setlocale || !u_wcstombs || !u_errno) return;

    CHECK(u_setlocale(LC_ALL, ".utf8") != NULL, "H13E-7 setlocale .utf8");

    char buf[16];
    memset(buf, 0x55, sizeof(buf));
    const WCHAR euro[] = { 0x20AC, 0 };
    size_t r = u_wcstombs(buf, euro, 2);
    CHECK(r == 0 && (unsigned char)buf[0] == 0x55, "H13E-7 wcstombs(euro, 2) does not split char");

    memset(buf, 0x55, sizeof(buf));
    const WCHAR a_euro[] = { 'A', 0x20AC, 0 };
    r = u_wcstombs(buf, a_euro, 3);
    CHECK(r == 1 && buf[0] == 'A' && (unsigned char)buf[1] == 0x55, "H13E-7 wcstombs(A+euro, 3) stops at 1");

    const WCHAR lone_hi[] = { 0xD800, 0 };
    *u_errno() = 0;
    r = u_wcstombs(buf, lone_hi, sizeof(buf));
    CHECK(r == (size_t)-1 && *u_errno() == EILSEQ, "H13E-7 lone high surrogate -> EILSEQ");

    *u_errno() = 0;
    r = u_wcstombs(NULL, lone_hi, 0);
    CHECK(r == (size_t)-1 && *u_errno() == EILSEQ, "H13E-7 NULL dst lone high surrogate -> EILSEQ");

    const WCHAR lone_lo[] = { 0xDC00, 0 };
    *u_errno() = 0;
    r = u_wcstombs(buf, lone_lo, sizeof(buf));
    CHECK(r == (size_t)-1 && *u_errno() == EILSEQ, "H13E-7 lone low surrogate -> EILSEQ");

    const WCHAR emoji[] = { 0xD83D, 0xDE00, 0 };
    memset(buf, 0x55, sizeof(buf));
    CHECK(u_wcstombs(buf, emoji, 3) == 0 && (unsigned char)buf[0] == 0x55, "H13E-7 emoji n=3 -> 0");
    CHECK(u_wcstombs(NULL, emoji, 0) == 4, "H13E-7 emoji size query == 4");
    CHECK(u_wcstombs(buf, emoji, 5) == 4 &&
          (unsigned char)buf[0] == 0xF0 && (unsigned char)buf[1] == 0x9F &&
          (unsigned char)buf[2] == 0x98 && (unsigned char)buf[3] == 0x80 && buf[4] == 0,
          "H13E-7 emoji encodes F0 9F 98 80");

    u_setlocale(LC_ALL, "C");
}

/* ---- H13E-9: _dnorm and _fdnorm ---- */
static void test_h13e_9_dnorm(HMODULE hUcrt)
{
    typedef short (__cdecl *fn_dnorm)(uint16_t *);
    fn_dnorm p_dnorm = (fn_dnorm)gpa(hUcrt, "_dnorm");
    fn_dnorm p_fdnorm = (fn_dnorm)gpa(hUcrt, "_fdnorm");
    if (!p_dnorm || !p_fdnorm) return;

    uint64_t d;
    short s;

    d = 0;
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == 1 && d == 0, "H13E-9 _dnorm(0.0) == 1");

    d = 1ULL << 63; /* -0.0 */
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == 1 && d == (1ULL << 63), "H13E-9 _dnorm(-0.0) == 1");

    d = 0x3FF0000000000000ULL; /* 1.0: exp non-zero, frac 0 -> clears exp, returns 1 */
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == 1 && d == 0, "H13E-9 _dnorm(1.0) clears exp, returns 1");

    d = 1ULL << 51; /* 2^-1023 */
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == 0 && d == 0, "H13E-9 _dnorm(2^-1023) == 0, frac 0");

    d = 1ULL; /* 2^-1074 */
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == -51 && d == 0, "H13E-9 _dnorm(2^-1074) == -51, frac 0");

    d = 3ULL; /* 3 * 2^-1074 */
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == -50 && d == (1ULL << 51), "H13E-9 _dnorm(3*2^-1074) == -50, frac 1<<51");

    d = (1ULL << 63) | 3ULL; /* -3 * 2^-1074 */
    s = p_dnorm((uint16_t *)&d);
    CHECK(s == -50 && d == ((1ULL << 63) | (1ULL << 51)), "H13E-9 _dnorm(-3*2^-1074) keeps sign");

    uint32_t f;
    f = 0;
    s = p_fdnorm((uint16_t *)&f);
    CHECK(s == 1 && f == 0, "H13E-9 _fdnorm(0.0f) == 1");

    f = 0x3F800000u; /* 1.0f */
    s = p_fdnorm((uint16_t *)&f);
    CHECK(s == 1 && f == 0, "H13E-9 _fdnorm(1.0f) clears exp, returns 1");

    f = 1u << 22; /* 2^-127 */
    s = p_fdnorm((uint16_t *)&f);
    CHECK(s == 0 && f == 0, "H13E-9 _fdnorm(2^-127) == 0, frac 0");

    f = 1u; /* 2^-149 */
    s = p_fdnorm((uint16_t *)&f);
    CHECK(s == -22 && f == 0, "H13E-9 _fdnorm(2^-149) == -22, frac 0");

    f = 3u; /* 3 * 2^-149 */
    s = p_fdnorm((uint16_t *)&f);
    CHECK(s == -21 && f == (1u << 22), "H13E-9 _fdnorm(3*2^-149) == -21, frac 1<<22");
}

/* ---- H13E-13: wcrtomb_s UTF-8 surrogate state machine ---- */
static void test_h13e_13_wcrtomb_s(HMODULE hUcrt)
{
    typedef char *(__cdecl *fn_setlocale)(int, const char *);
    typedef int (__cdecl *fn_wcrtomb_s)(size_t *, char *, size_t, WCHAR, uint32_t *);
    fn_setlocale u_setlocale = (fn_setlocale)gpa(hUcrt, "setlocale");
    fn_wcrtomb_s u_wcrtomb_s = (fn_wcrtomb_s)gpa(hUcrt, "wcrtomb_s");
    if (!u_setlocale || !u_wcrtomb_s) return;

    u_setlocale(LC_ALL, ".utf8");
    char buf[8];
    size_t ret = 99;
    uint32_t st = 0;

    /* 1. High surrogate followed by second high surrogate -> EILSEQ and *st == 0 */
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), 0xD83D, &st) == 0 && ret == 0 && st != 0,
          "H13E-13 first high surrogate buffered");
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), 0xD83D, &st) == EILSEQ && ret == (size_t)-1 && st == 0,
          "H13E-13 second high surrogate -> EILSEQ and clears state");

    /* 2. High surrogate followed by normal char 'A' -> EILSEQ and *st == 0 */
    st = 0;
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), 0xD83D, &st) == 0 && st != 0,
          "H13E-13 high surrogate buffered 2");
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), L'A', &st) == EILSEQ && ret == (size_t)-1 && st == 0,
          "H13E-13 high surrogate + 'A' -> EILSEQ and clears state");

    /* 3. NULL dst resets pending surrogate state cleanly */
    st = 0;
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), 0xD83D, &st) == 0 && st != 0,
          "H13E-13 high surrogate buffered 3");
    CHECK(u_wcrtomb_s(&ret, NULL, 0, 0, &st) == 0 && ret == 1 && st == 0,
          "H13E-13 NULL dst resets state");

    /* 4. Valid surrogate pair still works */
    st = 0;
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), 0xD83D, &st) == 0 && ret == 0, "H13E-13 valid hi");
    CHECK(u_wcrtomb_s(&ret, buf, sizeof(buf), 0xDE00, &st) == 0 && ret == 4 && st == 0 &&
          (unsigned char)buf[0] == 0xF0 && (unsigned char)buf[1] == 0x9F &&
          (unsigned char)buf[2] == 0x98 && (unsigned char)buf[3] == 0x80,
          "H13E-13 valid surrogate pair encodes F0 9F 98 80");

    u_setlocale(LC_ALL, "C");
}

/* ---- H13E-14: _mbstrlen / _mbstrnlen reject invalid UTF-8 ---- */
static void test_h13e_14_mbstrlen(HMODULE hUcrt)
{
    typedef char *(__cdecl *fn_setlocale)(int, const char *);
    typedef size_t (__cdecl *fn_mbstrlen)(const char *);
    typedef size_t (__cdecl *fn_mbstrnlen)(const char *, size_t);
    typedef int *(__cdecl *fn_errno)(void);
    fn_setlocale u_setlocale = (fn_setlocale)gpa(hUcrt, "setlocale");
    fn_mbstrlen u_mbstrlen = (fn_mbstrlen)gpa(hUcrt, "_mbstrlen");
    fn_mbstrnlen u_mbstrnlen = (fn_mbstrnlen)gpa(hUcrt, "_mbstrnlen");
    fn_errno u_errno = (fn_errno)gpa(hUcrt, "_errno");
    if (!u_setlocale || !u_mbstrlen || !u_mbstrnlen || !u_errno) return;

    u_setlocale(LC_ALL, ".utf8");

    const char *bad[] = {
        "\xE0\x80\x80",       /* overlong 3-byte */
        "\xF0\x80\x80\x80",   /* overlong 4-byte */
        "\xED\xA0\x80",       /* UTF-16 surrogate U+D800 */
        "\xF4\x90\x80\x80",   /* > U+10FFFF */
        "\xC2" "A",           /* non-continuation byte */
        "\xC0\xAF",           /* overlong 2-byte */
        "\xF5\x80\x80\x80",   /* invalid 4-byte lead */
        "\xE2\x82",           /* truncated 3-byte */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        *u_errno() = 0;
        size_t r1 = u_mbstrlen(bad[i]);
        CHECK(r1 == (size_t)-1 && *u_errno() == EILSEQ, "H13E-14 _mbstrlen rejects invalid UTF-8");
        *u_errno() = 0;
        size_t r2 = u_mbstrnlen(bad[i], 16);
        CHECK(r2 == (size_t)-1 && *u_errno() == EILSEQ, "H13E-14 _mbstrnlen rejects invalid UTF-8");
    }

    /* Truncated by max_bytes */
    *u_errno() = 0;
    CHECK(u_mbstrnlen("\xE2\x82\xAC", 2) == (size_t)-1 && *u_errno() == EILSEQ,
          "H13E-14 _mbstrnlen cut mid-UTF8 -> EILSEQ");

    /* Valid UTF-8 */
    const char *good = "a\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80";
    CHECK(u_mbstrlen(good) == 4, "H13E-14 _mbstrlen valid UTF-8 == 4");
    CHECK(u_mbstrnlen(good, 32) == 4, "H13E-14 _mbstrnlen valid UTF-8 == 4");

    u_setlocale(LC_ALL, "C");
}

/* ---- H13E-15: msvcrt!_Wcsftime preserves Unicode literals with _Gettnames ---- */
static void test_h13e_15_wcsftime(HMODULE hMsvcrt)
{
    typedef void *(__cdecl *fn_Gettnames)(void);
    typedef size_t (__cdecl *fn_Wcsftime)(WCHAR *, size_t, const WCHAR *, const struct tm *, void *);
    typedef void (__cdecl *fn_free)(void *);
    fn_Gettnames p_Gettnames = (fn_Gettnames)gpa(hMsvcrt, "_Gettnames");
    fn_Wcsftime p_Wcsftime = (fn_Wcsftime)gpa(hMsvcrt, "_Wcsftime");
    fn_free p_free = (fn_free)gpa(hMsvcrt, "free");
    if (!p_Gettnames || !p_Wcsftime || !p_free) return;

    void *tn = p_Gettnames();
    CHECK(tn != NULL, "H13E-15 _Gettnames != NULL");
    if (tn) {
        struct tm t;
        memset(&t, 0, sizeof(t));
        t.tm_year = 126; /* 2026 */
        t.tm_mon = 2;    /* March */
        t.tm_mday = 15;
        t.tm_wday = 0;   /* Sun */
        WCHAR buf[64] = { 0 };
        const WCHAR fmt[] = { '%', 'Y', 0x5E74, '%', 'm', 0x6708, '%', 'd', 0x65E5, ' ', '%', 'a', 0 };
        const WCHAR exp[] = { '2', '0', '2', '6', 0x5E74, '0', '3', 0x6708, '1', '5', 0x65E5, ' ', 'S', 'u', 'n', 0 };
        size_t n = p_Wcsftime(buf, 64, fmt, &t, tn);
        CHECK(n == 15 && wcscmp(buf, exp) == 0, "H13E-15 msvcrt _Wcsftime preserves CJK literals");
        p_free(tn);
    }
}

/* ---- H13E-20: C11 mbrtoc16 NULL-reset & mbrtoc32 invalid lead bytes ---- */
static void test_h13e_20_mbrtoc(HMODULE hUcrt)
{
    typedef size_t (__cdecl *fn_mbrtoc16)(uint16_t *, const char *, size_t, void *);
    typedef size_t (__cdecl *fn_mbrtoc32)(uint32_t *, const char *, size_t, void *);
    typedef int *(__cdecl *fn_errno)(void);
    fn_mbrtoc16 p_mbrtoc16 = (fn_mbrtoc16)gpa(hUcrt, "mbrtoc16");
    fn_mbrtoc32 p_mbrtoc32 = (fn_mbrtoc32)gpa(hUcrt, "mbrtoc32");
    fn_errno u_errno = (fn_errno)gpa(hUcrt, "_errno");
    if (!p_mbrtoc16 || !p_mbrtoc32 || !u_errno) return;

    uint64_t st = 0;
    uint16_t c16 = 0;
    size_t r = p_mbrtoc16(&c16, "\xF0\x9F\x98\x80", 4, &st);
    CHECK(r == 4 && c16 == 0xD83D, "H13E-20 mbrtoc16 emits high surrogate");

    /* NULL s resets pending low surrogate state and returns 0 (not (size_t)-3) */
    uint16_t sentinel = 0x1234;
    r = p_mbrtoc16(&sentinel, NULL, 0, &st);
    CHECK(r == 0 && sentinel == 0x1234, "H13E-20 mbrtoc16(NULL) returns 0 and leaves pc16 untouched");

    /* Subsequent call reads fresh char instead of stale low surrogate */
    r = p_mbrtoc16(&c16, "A", 1, &st);
    CHECK(r == 1 && c16 == 'A', "H13E-20 mbrtoc16 after NULL reset decodes 'A'");

    /* Win11 26100 UCRT (p8r3 mut_mbr_utf): 1-byte overlong/out-of-range UTF-8 leads
     * (0xC0, 0xC1, 0xF5, 0xF7) return (size_t)-2 on n=1, then (size_t)-1 + EILSEQ
     * once continuation bytes complete the invalid sequence. */
    const unsigned char bad_leads[] = { 0xC0, 0xC1, 0xF5, 0xF7 };
    for (size_t i = 0; i < sizeof(bad_leads); i++) {
        uint64_t st32 = 0;
        uint32_t c32 = 0;
        *u_errno() = 0;
        r = p_mbrtoc32(&c32, (const char *)&bad_leads[i], 1, &st32);
        CHECK(r == (size_t)-2 && *u_errno() == 0, "H13E-20 mbrtoc32 returns -2 for 1-byte bad lead");
        const char cont[3] = { '\x80', '\x80', '\x80' };
        size_t need = (bad_leads[i] < 0xE0) ? 1 : 3;
        r = p_mbrtoc32(&c32, cont, need, &st32);
        CHECK(r == (size_t)-1 && *u_errno() == EILSEQ, "H13E-20 mbrtoc32 rejects completed bad lead with EILSEQ");
    }
}

/* ---- H13E-21: _strdate/_strtime/_wstrdate/_wstrtime TZ + NULL guard ---- */
static volatile int g_ip_hits = 0;
static void __cdecl test_ip_handler(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    g_ip_hits++;
}

static jmp_buf g_null_jb;
static volatile int g_null_armed = 0;
static LONG CALLBACK null_av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_null_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_null_armed = 0;
        longjmp(g_null_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h13e_21_strdate_strtime(HMODULE hMsvcrt, HMODULE hUcrt)
{
    typedef char *(__cdecl *fn_strd)(char *);
    typedef WCHAR *(__cdecl *fn_wstrd)(WCHAR *);
    typedef int (__cdecl *fn_putenv)(const char *);
    typedef void (__cdecl *fn_tzset)(void);
    typedef int64_t (__cdecl *fn_time64)(int64_t *);
    typedef struct tm *(__cdecl *fn_localtime64)(const int64_t *);
    typedef void *(__cdecl *fn_set_ip)(void *);
    typedef int *(__cdecl *fn_errno)(void);

    fn_strd p_strdate = (fn_strd)gpa(hMsvcrt, "_strdate");
    fn_strd p_strtime = (fn_strd)gpa(hMsvcrt, "_strtime");
    fn_wstrd p_wstrdate = (fn_wstrd)gpa(hMsvcrt, "_wstrdate");
    fn_wstrd p_wstrtime = (fn_wstrd)gpa(hMsvcrt, "_wstrtime");
    fn_putenv p_putenv = (fn_putenv)gpa(hMsvcrt, "_putenv");
    fn_tzset p_tzset = (fn_tzset)gpa(hMsvcrt, "_tzset");
    fn_time64 p_time64 = (fn_time64)gpa(hMsvcrt, "_time64");
    fn_localtime64 p_localtime64 = (fn_localtime64)gpa(hMsvcrt, "_localtime64");
    fn_set_ip p_set_ip = (fn_set_ip)gpa(hUcrt, "_set_invalid_parameter_handler");
    fn_errno p_errno = (fn_errno)gpa(hMsvcrt, "_errno");
    if (!p_strdate || !p_strtime || !p_wstrdate || !p_wstrtime ||
        !p_putenv || !p_tzset || !p_time64 || !p_localtime64 || !p_set_ip || !p_errno) return;

    /* 1. NULL guards (must not AV, must invoke IP handler and set EINVAL) */
    PVOID vh = AddVectoredExceptionHandler(1, null_av_veh);
    void *old_ip = p_set_ip((void *)test_ip_handler);
    g_ip_hits = 0;

    *p_errno() = 0; g_null_armed = 1;
    if (setjmp(g_null_jb) == 0) {
        CHECK(p_strdate(NULL) == NULL && *p_errno() == EINVAL && g_ip_hits == 1, "H13E-21 _strdate(NULL)");
    } else { CHECK(0, "H13E-21 _strdate(NULL) faulted with AV"); }
    g_null_armed = 0;

    *p_errno() = 0; g_null_armed = 1;
    if (setjmp(g_null_jb) == 0) {
        CHECK(p_strtime(NULL) == NULL && *p_errno() == EINVAL && g_ip_hits == 2, "H13E-21 _strtime(NULL)");
    } else { CHECK(0, "H13E-21 _strtime(NULL) faulted with AV"); }
    g_null_armed = 0;

    *p_errno() = 0; g_null_armed = 1;
    if (setjmp(g_null_jb) == 0) {
        CHECK(p_wstrdate(NULL) == NULL && *p_errno() == EINVAL && g_ip_hits == 3, "H13E-21 _wstrdate(NULL)");
    } else { CHECK(0, "H13E-21 _wstrdate(NULL) faulted with AV"); }
    g_null_armed = 0;

    *p_errno() = 0; g_null_armed = 1;
    if (setjmp(g_null_jb) == 0) {
        CHECK(p_wstrtime(NULL) == NULL && *p_errno() == EINVAL && g_ip_hits == 4, "H13E-21 _wstrtime(NULL)");
    } else { CHECK(0, "H13E-21 _wstrtime(NULL) faulted with AV"); }
    g_null_armed = 0;

    p_set_ip(old_ip);
    RemoveVectoredExceptionHandler(vh);

    /* 2. Honor CRT TZ=UTC-9 and TZ=UTC+5 */
    p_putenv("TZ=UTC-9");
    p_tzset();
    int64_t t1 = p_time64(NULL);
    char s1[16] = { 0 }, d1[16] = { 0 };
    WCHAR ws1[16] = { 0 }, wd1[16] = { 0 };
    CHECK(p_strtime(s1) == s1 && p_strdate(d1) == d1, "H13E-21 _strtime/_strdate UTC-9");
    CHECK(p_wstrtime(ws1) == ws1 && p_wstrdate(wd1) == wd1, "H13E-21 _wstrtime/_wstrdate UTC-9");
    int64_t t2 = p_time64(NULL);
    struct tm lt1 = *p_localtime64(&t1), lt2 = *p_localtime64(&t2);
    int h1 = (s1[0] - '0') * 10 + (s1[1] - '0');
    int wh1 = (ws1[0] - L'0') * 10 + (ws1[1] - L'0');
    CHECK((h1 == lt1.tm_hour || h1 == lt2.tm_hour) && (wh1 == lt1.tm_hour || wh1 == lt2.tm_hour),
          "H13E-21 _strtime/_wstrtime match localtime under TZ=UTC-9");

    p_putenv("TZ=UTC+5");
    p_tzset();
    int64_t t3 = p_time64(NULL);
    char s2[16] = { 0 };
    CHECK(p_strtime(s2) == s2, "H13E-21 _strtime UTC+5");
    int64_t t4 = p_time64(NULL);
    struct tm lt3 = *p_localtime64(&t3), lt4 = *p_localtime64(&t4);
    int h2 = (s2[0] - '0') * 10 + (s2[1] - '0');
    CHECK(h2 == lt3.tm_hour || h2 == lt4.tm_hour, "H13E-21 _strtime matches localtime under TZ=UTC+5");
    CHECK(h1 != h2, "H13E-21 _strtime hour actually shifted between TZ=UTC-9 and TZ=UTC+5");

    p_putenv("TZ=");
    p_tzset();
}

/* ---- Functional smoke for H13E-17 (fenv) and H13E-19 (stricmp/strtol) ---- */
static void test_h13e_17_19_smoke(HMODULE hMsvcrt, HMODULE hUcrt)
{
    typedef int (__cdecl *fn_stricmp)(const char *, const char *);
    typedef int (__cdecl *fn_strnicmp)(const char *, const char *, size_t);
    typedef long (__cdecl *fn_strtol)(const char *, char **, int);
    typedef unsigned long (__cdecl *fn_strtoul)(const char *, char **, int);
    typedef long long (__cdecl *fn_strtoll)(const char *, char **, int);
    typedef unsigned long long (__cdecl *fn_strtoull)(const char *, char **, int);
    typedef unsigned (__cdecl *fn_ctrlfp)(unsigned, unsigned);
    typedef int (__cdecl *fn_ctrlfp_s)(unsigned *, unsigned, unsigned);
    typedef int (__cdecl *fn_fegetround)(void);
    typedef int (__cdecl *fn_fesetround)(int);
    typedef int (__cdecl *fn_feenv)(void *);

    fn_stricmp p_stricmp = (fn_stricmp)gpa(hMsvcrt, "_stricmp");
    fn_strnicmp p_strnicmp = (fn_strnicmp)gpa(hMsvcrt, "_strnicmp");
    fn_strtol p_mstrtol = (fn_strtol)gpa(hMsvcrt, "strtol");
    fn_strtoul p_mstrtoul = (fn_strtoul)gpa(hMsvcrt, "strtoul");
    fn_strtoul p_ustrtoul = (fn_strtoul)gpa(hUcrt, "strtoul");
    fn_strtoll p_strtoll = (fn_strtoll)gpa(hUcrt, "strtoll");
    fn_strtoull p_strtoull = (fn_strtoull)gpa(hUcrt, "strtoull");
    fn_ctrlfp p_ctrlfp = (fn_ctrlfp)gpa(hMsvcrt, "_controlfp");
    fn_ctrlfp_s p_ctrlfp_s = (fn_ctrlfp_s)gpa(hMsvcrt, "_controlfp_s");
    fn_fegetround p_fegetround = (fn_fegetround)gpa(hUcrt, "fegetround");
    fn_fesetround p_fesetround = (fn_fesetround)gpa(hUcrt, "fesetround");
    fn_feenv p_fegetenv = (fn_feenv)gpa(hUcrt, "fegetenv");
    fn_feenv p_fesetenv = (fn_feenv)gpa(hUcrt, "fesetenv");
    if (!p_stricmp || !p_strnicmp || !p_mstrtol || !p_mstrtoul || !p_ustrtoul || !p_strtoll || !p_strtoull ||
        !p_ctrlfp || !p_ctrlfp_s || !p_fegetround || !p_fesetround || !p_fegetenv || !p_fesetenv) return;

    CHECK(p_stricmp("AbCd", "aBcD") == 0, "H13E-19 _stricmp eq");
    CHECK(p_stricmp("abc", "abd") < 0 && p_stricmp("abz", "abA") > 0, "H13E-19 _stricmp cmp");
    CHECK(p_strnicmp("AbCdX", "aBcDy", 4) == 0 && p_strnicmp("AbCdX", "aBcDy", 5) < 0, "H13E-19 _strnicmp");
    CHECK(p_stricmp(NULL, "a") == 2147483647, "H13E-19 _stricmp NULL");

    char *end = NULL;
    CHECK(p_mstrtol("  -0x2a!", &end, 0) == -42 && *end == '!', "H13E-19 strtol");
    CHECK(p_mstrtoul("-4294967296", &end, 10) == 1u, "H13E-19 msvcrt strtoul neg ovf");
    CHECK(p_ustrtoul("-4294967296", &end, 10) == 0xFFFFFFFFu, "H13E-19 ucrt strtoul neg ovf");
    CHECK(p_strtoll("9223372036854775807", &end, 10) == 9223372036854775807LL, "H13E-19 strtoll max");
    CHECK(p_strtoull("18446744073709551615", &end, 10) == 18446744073709551615ULL, "H13E-19 strtoull max");

    uint64_t env = 0;
    CHECK(p_fegetenv(&env) == 0, "H13E-17 fegetenv");
    CHECK(p_fesetround(0x100 /* _RC_DOWN */) == 0 && p_fegetround() == 0x100, "H13E-17 fesetround/fegetround");
    unsigned cur = 0;
    CHECK(p_ctrlfp_s(&cur, 0, 0) == 0 && (cur & 0x300) == 0x100, "H13E-17 _controlfp_s query");
    CHECK(p_fesetenv(&env) == 0 && p_fegetround() == 0, "H13E-17 fesetenv restore");
}

int main(void)
{
    HMODULE hMsvcrt = LoadLibraryA("msvcrt.dll");
    HMODULE hUcrt = LoadLibraryA("ucrtbase.dll");
    CHECK(hMsvcrt != NULL && hUcrt != NULL, "load msvcrt & ucrtbase");
    if (hMsvcrt && hUcrt) {
        test_h13e_6_u8text_read(hMsvcrt);
        test_h13e_11_std_buffers(hMsvcrt, hUcrt);
        test_h13e_7_wcstombs_utf8(hUcrt);
        test_h13e_9_dnorm(hUcrt);
        test_h13e_13_wcrtomb_s(hUcrt);
        test_h13e_14_mbstrlen(hUcrt);
        test_h13e_15_wcsftime(hMsvcrt);
        test_h13e_20_mbrtoc(hUcrt);
        test_h13e_21_strdate_strtime(hMsvcrt, hUcrt);
        test_h13e_17_19_smoke(hMsvcrt, hUcrt);
    }
    if (g_fail) {
        fprintf(stderr, "TEST_H13_W6B3_STR_IO_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H13_W6B3_STR_IO_1440 OK\n");
    return 0;
}
