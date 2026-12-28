/*
 * Wave R2 Win11 10.0.26100 CRT/EH Parity Regression Test
 *
 * Covers both narrow Wave R2 bug triggers and general end-to-end contracts across:
 *   1. ucrtbase <fenv.h> (feraiseexcept absent on Win11 26100 + full fenv round-trip)
 *   2. ucrtbase/msvcrt MBCS (_mbsnbcpy_s EILSEQ on cut/dangling lead byte, _mbslwr_s/_mbsupr_s
 *      DBCS validation EILSEQ, plus CP932/CP936 end-to-end copy/case round-trips)
 *   3. msvcrt/ucrtbase stdio & lowio (_ftelli64/_ftelli64_nolock ucrtbase-only, _locking
 *      non-zero mode parity + conflict lifecycle, ucrtbase _wfopen L"r++" EINVAL)
 *   4. ucrtbase mbrtoc16/mbrtoc32 (overlong 1-byte lead -> -2, complete overlong -> -1/EILSEQ,
 *      plus streaming UTF-8 including surrogate pairs) & accuracy invariants (erfc, sscanf)
 *   5. msvcrt __unDName ("" -> " ?? ", "??0" -> "", DN_truncated partial outputs, 0xFF/ctrl/?\xfe
 *      invalid fallbacks, plus valid template/ctor/vftable demangling)
 *   6. ucrtbase _ecvt_s/_fcvt_s/_gcvt_s (exact 0xFFF8000000000000 "1#IND" vs payload qNaN "1#QNAN"
 *      vs sNaN "1#SNAN" vs Inf, plus finite round-trip & error paths)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef void (__cdecl *pfn_iph)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
static volatile int g_iph_hits = 0;
static void __cdecl test_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
    g_iph_hits++;
}

static void *__cdecl test_cdecl_alloc(size_t n) { return malloc(n); }
static void __cdecl test_cdecl_free(void *p) { free(p); }

static uint64_t dbl_bits(double d)
{
    uint64_t b = 0;
    memcpy(&b, &d, sizeof(b));
    return b;
}

static double bits_dbl(uint64_t b)
{
    double d = 0.0;
    memcpy(&d, &b, sizeof(d));
    return d;
}

/* ------------------------------------------------------------------ 1. fenv */
static void test_fenv_parity(HMODULE u)
{
    typedef int (__cdecl *fn_i_v)(void);
    typedef int (__cdecl *fn_i_i)(int);
    typedef int (__cdecl *fn_i_p)(void *);
    typedef int (__cdecl *fn_i_cp)(const void *);
    typedef int (__cdecl *fn_i_pi)(void *, int);
    typedef int (__cdecl *fn_i_cpi)(const void *, int);

    CHECK(GetProcAddress(u, "feraiseexcept") == NULL,
          "ucrtbase must not export feraiseexcept (inline on Win11 26100)");

    fn_i_v p_fegetround = (fn_i_v)(void *)GetProcAddress(u, "fegetround");
    fn_i_i p_fesetround = (fn_i_i)(void *)GetProcAddress(u, "fesetround");
    fn_i_i p_fetestexcept = (fn_i_i)(void *)GetProcAddress(u, "fetestexcept");
    fn_i_i p_feclearexcept = (fn_i_i)(void *)GetProcAddress(u, "feclearexcept");
    fn_i_p p_fegetenv = (fn_i_p)(void *)GetProcAddress(u, "fegetenv");
    fn_i_cp p_fesetenv = (fn_i_cp)(void *)GetProcAddress(u, "fesetenv");
    fn_i_p p_feholdexcept = (fn_i_p)(void *)GetProcAddress(u, "feholdexcept");
    fn_i_pi p_fegetexceptflag = (fn_i_pi)(void *)GetProcAddress(u, "fegetexceptflag");
    fn_i_cpi p_fesetexceptflag = (fn_i_cpi)(void *)GetProcAddress(u, "fesetexceptflag");

    CHECK(p_fegetround && p_fesetround && p_fetestexcept && p_feclearexcept &&
          p_fegetenv && p_fesetenv && p_feholdexcept && p_fegetexceptflag && p_fesetexceptflag,
          "ucrtbase exported fenv routines present");
    if (!p_fegetround || !p_fesetround || !p_fetestexcept || !p_feclearexcept || !p_fegetenv || !p_fesetenv)
        return;

    uint32_t saved[2] = {0, 0};
    CHECK(p_fegetenv(saved) == 0, "fegetenv save");
    CHECK(p_fesetround(0x200 /* FE_UPWARD */) == 0 && p_fegetround() == 0x200, "FE_UPWARD");
    CHECK(p_fesetround(0x100 /* FE_DOWNWARD */) == 0 && p_fegetround() == 0x100, "FE_DOWNWARD");
    CHECK(p_fesetround(0x300 /* FE_TOWARDZERO */) == 0 && p_fegetround() == 0x300, "FE_TOWARDZERO");
    CHECK(p_fesetround(0x777) != 0, "invalid round rejected");
    CHECK(p_fesetround(0) == 0 && p_fegetround() == 0, "FE_TONEAREST restore");

    volatile double one = 1.0, zero = 0.0, big = 1e308, sink = 0.0;
    CHECK(p_feclearexcept(0x1F) == 0 && p_fetestexcept(0x1F) == 0, "feclearexcept all");
    sink = one / zero;
    CHECK((p_fetestexcept(0x1F) & 0x08) == 0x08, "FE_DIVBYZERO raised");
    uint32_t flag = 0;
    CHECK(p_fegetexceptflag(&flag, 0x1F) == 0, "fegetexceptflag");
    CHECK(p_feclearexcept(0x08) == 0 && (p_fetestexcept(0x1F) & 0x08) == 0, "clear FE_DIVBYZERO");
    CHECK(p_fesetexceptflag(&flag, 0x08) == 0 && (p_fetestexcept(0x1F) & 0x08) == 0x08, "restore FE_DIVBYZERO");
    uint32_t held[2] = {0, 0};
    CHECK(p_feholdexcept(held) == 0 && p_fetestexcept(0x1F) == 0, "feholdexcept clears");
    sink = big * big; (void)sink;
    CHECK((p_fetestexcept(0x1F) & 0x04) == 0x04, "FE_OVERFLOW raised under hold");
    CHECK(p_fesetenv(saved) == 0, "fesetenv restore");
    p_feclearexcept(0x1F);
}

/* ------------------------------------------------------------------ 2. MBCS */
static void test_mbcs_parity(HMODULE u, HMODULE m)
{
    typedef int (__cdecl *fn_setmbcp)(int);
    typedef int (__cdecl *fn_getmbcp)(void);
    typedef int (__cdecl *fn_mbsnbcpy_s)(unsigned char *, size_t, const unsigned char *, size_t);
    typedef int (__cdecl *fn_mbslwr_s)(unsigned char *, size_t);
    typedef int (__cdecl *fn_mbsupr_s)(unsigned char *, size_t);
    typedef int *(__cdecl *fn_errno)(void);

    fn_setmbcp u_setmbcp = (fn_setmbcp)(void *)GetProcAddress(u, "_setmbcp");
    fn_getmbcp u_getmbcp = (fn_getmbcp)(void *)GetProcAddress(u, "_getmbcp");
    fn_mbsnbcpy_s u_mbsnbcpy_s = (fn_mbsnbcpy_s)(void *)GetProcAddress(u, "_mbsnbcpy_s");
    fn_mbsnbcpy_s m_mbsnbcpy_s = (fn_mbsnbcpy_s)(void *)GetProcAddress(m, "_mbsnbcpy_s");
    fn_mbslwr_s u_mbslwr_s = (fn_mbslwr_s)(void *)GetProcAddress(u, "_mbslwr_s");
    fn_mbsupr_s u_mbsupr_s = (fn_mbsupr_s)(void *)GetProcAddress(u, "_mbsupr_s");
    fn_errno u_errno = (fn_errno)(void *)GetProcAddress(u, "_errno");
    CHECK(u_setmbcp && u_getmbcp && u_mbsnbcpy_s && m_mbsnbcpy_s && u_mbslwr_s && u_mbsupr_s && u_errno,
          "mbcs exports present");
    if (!u_setmbcp || !u_getmbcp || !u_mbsnbcpy_s || !u_mbslwr_s || !u_mbsupr_s || !u_errno)
        return;

    int orig_cp = u_getmbcp();

    /* CP932: unassigned DBCS pair 0x82 0x5C must fail _mbslwr_s/_mbsupr_s with EILSEQ (42) */
    CHECK(u_setmbcp(932) == 0 && u_getmbcp() == 932, "setmbcp 932");
    static const unsigned char kBadSjis[] = { 0x82, 0x5C, 0x82, 0xA0, '\\', 'A', 'b', 'c', 0 };
    unsigned char buf[32];
    memset(buf, 0xCC, sizeof(buf));
    *u_errno() = 0;
    CHECK(u_mbsnbcpy_s(buf, sizeof(buf), kBadSjis, 8) == 0 && *u_errno() == 0,
          "mbsnbcpy_s copies 2-byte pair without validating codepoint");
    CHECK(u_mbslwr_s(buf, sizeof(buf)) == 42 && *u_errno() == 42 && buf[0] == 0,
          "mbslwr_s rejects unassigned CP932 0x82 0x5C with EILSEQ and clears buf[0]");
    CHECK(u_mbsupr_s(buf, sizeof(buf)) == 0, "mbsupr_s on cleared empty string succeeds");

    /* _mbsupr_s also rejects invalid DBCS and dangling lead byte */
    memcpy(buf, kBadSjis, sizeof(kBadSjis));
    *u_errno() = 0;
    CHECK(u_mbsupr_s(buf, sizeof(buf)) == 42 && *u_errno() == 42 && buf[0] == 0,
          "mbsupr_s rejects unassigned CP932 0x82 0x5C");
    static const unsigned char kDangle[] = { 'a', 0x82, 0 };
    memcpy(buf, kDangle, sizeof(kDangle));
    *u_errno() = 0;
    CHECK(u_mbslwr_s(buf, sizeof(buf)) == 42 && *u_errno() == 42 && buf[0] == 0,
          "mbslwr_s rejects dangling lead byte");

    /* Valid CP932 full-width case round-trip: fullwidth 'A' (0x82 0x60) <-> 'a' (0x82 0x81) */
    static const unsigned char kGoodSjis[] = { 'A', 'b', 0x82, 0x60, 0x82, 0x81, 0x82, 0xA0, 0 };
    memcpy(buf, kGoodSjis, sizeof(kGoodSjis));
    *u_errno() = 0;
    CHECK(u_mbslwr_s(buf, sizeof(buf)) == 0 && *u_errno() == 0 &&
          buf[0] == 'a' && buf[1] == 'b' && buf[2] == 0x82 && buf[3] == 0x81 &&
          buf[4] == 0x82 && buf[5] == 0x81 && buf[6] == 0x82 && buf[7] == 0xA0 && buf[8] == 0,
          "mbslwr_s valid CP932 round-trip");
    CHECK(u_mbsupr_s(buf, sizeof(buf)) == 0 &&
          buf[0] == 'A' && buf[1] == 'B' && buf[2] == 0x82 && buf[3] == 0x60 &&
          buf[4] == 0x82 && buf[5] == 0x60 && buf[6] == 0x82 && buf[7] == 0xA0 && buf[8] == 0,
          "mbsupr_s valid CP932 round-trip");

    /* ucrtbase _mbsnbcpy_s: dangling lead byte cut by NUL or by byte count -> EILSEQ (42) */
    memset(buf, 0xAA, sizeof(buf));
    *u_errno() = 0;
    CHECK(u_mbsnbcpy_s(buf, sizeof(buf), (const unsigned char *)"\x82\x5C\x83", 12) == 42 &&
          *u_errno() == 42 && buf[0] == 0x82 && buf[1] == 0x5C && buf[2] == 0,
          "ucrtbase _mbsnbcpy_s NUL-cut lead returns EILSEQ and drops lead");
    memset(buf, 0xAA, sizeof(buf));
    *u_errno() = 0;
    CHECK(u_mbsnbcpy_s(buf, sizeof(buf), (const unsigned char *)"ab\x82\xA0", 3) == 42 &&
          *u_errno() == 42 && strcmp((const char *)buf, "ab") == 0,
          "ucrtbase _mbsnbcpy_s count-cut lead returns EILSEQ and drops lead");
    /* _TRUNCATE still returns STRUNCATE (80), not EILSEQ */
    memset(buf, 0xAA, sizeof(buf));
    CHECK(u_mbsnbcpy_s(buf, 4, (const unsigned char *)"ab\x82\xA0", (size_t)-1) == 80 &&
          strcmp((const char *)buf, "ab") == 0,
          "ucrtbase _mbsnbcpy_s _TRUNCATE returns STRUNCATE");

    /* CP936 count-cut lead byte */
    CHECK(u_setmbcp(936) == 0 && u_getmbcp() == 936, "setmbcp 936");
    static const unsigned char kGbk[] = { 0x82, 0x5C, 0x83, 0x41, 'X', 0x81, 0x40, 'y', 0x82, 0xA0, 't', 0xC5, 0x50, 0 };
    memset(buf, 0xAA, sizeof(buf));
    *u_errno() = 0;
    CHECK(u_mbsnbcpy_s(buf, sizeof(buf), kGbk, 12) == 42 && *u_errno() == 42 && buf[11] == 0 && buf[10] == 't',
          "ucrtbase _mbsnbcpy_s CP936 n=12 cut lead returns EILSEQ");

    /* Legacy msvcrt _mbsnbcpy_s keeps 0 on count-cut */
    CHECK(u_setmbcp(932) == 0, "setmbcp 932 for msvcrt");
    memset(buf, 0xAA, sizeof(buf));
    CHECK(m_mbsnbcpy_s(buf, 8, (const unsigned char *)"ab\x82\xA0", 3) == 0 &&
          strcmp((const char *)buf, "ab") == 0,
          "legacy msvcrt _mbsnbcpy_s count-cut keeps 0");

    u_setmbcp(orig_cp);
}

/* ------------------------------------------------------------------ 3. stdio & lowio */
static void test_io_parity(HMODULE u, HMODULE m)
{
    typedef void *(__cdecl *fn_wfopen)(const wchar_t *, const wchar_t *);
    typedef int (__cdecl *fn_fclose)(void *);
    typedef size_t (__cdecl *fn_fwrite)(const void *, size_t, size_t, void *);
    typedef size_t (__cdecl *fn_fread)(void *, size_t, size_t, void *);
    typedef int (__cdecl *fn_fflush)(void *);
    typedef int (__cdecl *fn_fseeki64)(void *, int64_t, int);
    typedef int64_t (__cdecl *fn_ftelli64)(void *);
    typedef int (__cdecl *fn_ungetc)(int, void *);
    typedef int (__cdecl *fn_wopen)(const wchar_t *, int, int);
    typedef int (__cdecl *fn_write)(int, const void *, unsigned int);
    typedef int (__cdecl *fn_close)(int);
    typedef int64_t (__cdecl *fn_lseeki64)(int, int64_t, int);
    typedef int (__cdecl *fn_locking)(int, int, long);
    typedef int *(__cdecl *fn_errno)(void);

    /* Export parity: msvcrt exports _fseeki64 but NOT _ftelli64/_ftelli64_nolock; ucrtbase exports both */
    CHECK(GetProcAddress(m, "_ftelli64") == NULL, "msvcrt must not export _ftelli64 (Win11 26100)");
    CHECK(GetProcAddress(m, "_ftelli64_nolock") == NULL, "msvcrt must not export _ftelli64_nolock");
    CHECK(GetProcAddress(m, "_fseeki64") != NULL, "msvcrt exports _fseeki64");
    CHECK(GetProcAddress(u, "_ftelli64") != NULL, "ucrtbase exports _ftelli64");
    CHECK(GetProcAddress(u, "_ftelli64_nolock") != NULL, "ucrtbase exports _ftelli64_nolock");

    fn_wfopen u_wfopen = (fn_wfopen)(void *)GetProcAddress(u, "_wfopen");
    fn_wfopen m_wfopen = (fn_wfopen)(void *)GetProcAddress(m, "_wfopen");
    fn_fclose u_fclose = (fn_fclose)(void *)GetProcAddress(u, "fclose");
    fn_fclose m_fclose = (fn_fclose)(void *)GetProcAddress(m, "fclose");
    fn_fwrite u_fwrite = (fn_fwrite)(void *)GetProcAddress(u, "fwrite");
    fn_fread u_fread = (fn_fread)(void *)GetProcAddress(u, "fread");
    fn_fflush u_fflush = (fn_fflush)(void *)GetProcAddress(u, "fflush");
    fn_fseeki64 u_fseeki64 = (fn_fseeki64)(void *)GetProcAddress(u, "_fseeki64");
    fn_ftelli64 u_ftelli64 = (fn_ftelli64)(void *)GetProcAddress(u, "_ftelli64");
    fn_ungetc u_ungetc = (fn_ungetc)(void *)GetProcAddress(u, "ungetc");
    fn_wopen u_wopen = (fn_wopen)(void *)GetProcAddress(u, "_wopen");
    fn_write u_write = (fn_write)(void *)GetProcAddress(u, "_write");
    fn_close u_close = (fn_close)(void *)GetProcAddress(u, "_close");
    fn_lseeki64 u_lseeki64 = (fn_lseeki64)(void *)GetProcAddress(u, "_lseeki64");
    fn_locking u_locking = (fn_locking)(void *)GetProcAddress(u, "_locking");
    fn_errno u_errno = (fn_errno)(void *)GetProcAddress(u, "_errno");

    CHECK(u_wfopen && m_wfopen && u_fclose && m_fclose && u_fwrite && u_fread &&
          u_fflush && u_fseeki64 && u_ftelli64 && u_ungetc && u_wopen && u_write &&
          u_close && u_lseeki64 && u_locking && u_errno, "io exports present");
    if (!u_wfopen || !u_fclose || !u_wopen || !u_locking || !u_errno)
        return;

    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    _snwprintf(path, MAX_PATH, L"%lsfuzz_r2_1440_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    /* End-to-end ucrtbase FILE* round-trip: write -> seek -> read -> ungetc -> _ftelli64 -> read */
    void *fp = u_wfopen(path, L"wb+");
    CHECK(fp != NULL, "ucrtbase _wfopen wb+");
    if (fp) {
        CHECK(u_fwrite("0123456789ABCDEF", 1, 16, fp) == 16, "fwrite 16");
        CHECK(u_fflush(fp) == 0 && u_ftelli64(fp) == 16, "ftelli64 == 16");
        CHECK(u_fseeki64(fp, 0, SEEK_SET) == 0, "fseeki64 0");
        char rb[16] = {0};
        CHECK(u_fread(rb, 1, 6, fp) == 6 && memcmp(rb, "012345", 6) == 0, "fread 6");
        CHECK(u_ungetc('Q', fp) == 'Q', "ungetc Q");
        CHECK(u_ftelli64(fp) == 5, "ucrtbase _ftelli64 after ungetc == 5");
        CHECK(u_fread(rb, 1, 2, fp) == 2 && rb[0] == 'Q' && rb[1] == '6', "fread after ungetc");
        CHECK(u_fclose(fp) == 0, "fclose");
    }

    /* ucrtbase _wfopen(L"r++") must fail with NULL, EINVAL (22); msvcrt _wfopen(L"r++") opens */
    *u_errno() = 0;
    int hits_before = g_iph_hits;
    void *fbad = u_wfopen(path, L"r++");
    CHECK(fbad == NULL && *u_errno() == 22 && g_iph_hits > hits_before,
          "ucrtbase _wfopen L\"r++\" fails EINVAL (f=%p e=%d)", fbad, *u_errno());
    if (fbad) u_fclose(fbad);

    void *fms = m_wfopen(path, L"r++");
    CHECK(fms != NULL, "msvcrt _wfopen L\"r++\" opens");
    if (fms) m_fclose(fms);

    /* _locking: standard lock/conflict/unlock + Win11 non-zero mode (99) + negative length EINVAL */
    int fd1 = u_wopen(path, 0x0002 | 0x8000 /* O_RDWR | O_BINARY */, 0);
    int fd2 = u_wopen(path, 0x0002 | 0x8000, 0);
    CHECK(fd1 >= 0 && fd2 >= 0, "open two fds for _locking");
    if (fd1 >= 0 && fd2 >= 0) {
        u_lseeki64(fd1, 0, SEEK_SET);
        u_lseeki64(fd2, 0, SEEK_SET);
        *u_errno() = 0;
        CHECK(u_locking(fd1, 2 /* _LK_NBLCK */, 8) == 0 && *u_errno() == 0, "_locking lock");
        *u_errno() = 0;
        CHECK(u_locking(fd2, 2 /* _LK_NBLCK */, 8) == -1 && *u_errno() == 13 /* EACCES */, "_locking conflict");
        CHECK(u_locking(fd1, 0 /* _LK_UNLCK */, 8) == 0, "_locking unlock");

        /* Win11 26100: mode 99 acts as non-blocking LockFile and returns 0, errno=0 */
        *u_errno() = 0;
        CHECK(u_locking(fd1, 99, 8) == 0 && *u_errno() == 0, "_locking(fd, 99, 8) returns 0");
        *u_errno() = 0;
        CHECK(u_locking(fd2, 2, 8) == -1 && *u_errno() == 13, "mode 99 actually acquired byte-range lock");
        CHECK(u_locking(fd1, 0, 8) == 0, "unlock after mode 99");

        /* Negative byte count still fails EINVAL */
        *u_errno() = 0;
        CHECK(u_locking(fd1, 2, -1) == -1 && *u_errno() == 22, "_locking negative length -> EINVAL");
    }
    if (fd2 >= 0) u_close(fd2);
    if (fd1 >= 0) u_close(fd1);
    DeleteFileW(path);
}

/* ------------------------------------------------------------------ 4. mbrtoc16/32 & accuracy invariants */
static void test_c99_mbr_and_accuracy(HMODULE u)
{
    typedef struct { uint32_t w; uint16_t b, s; } mbstate_test_t;
    typedef size_t (__cdecl *fn_mbrtoc16)(uint16_t *, const char *, size_t, void *);
    typedef size_t (__cdecl *fn_mbrtoc32)(uint32_t *, const char *, size_t, void *);
    typedef double (__cdecl *fn_d_d)(double);
    typedef int (__cdecl *fn_i_i)(int);
    typedef int (__cdecl *fn_vsscanf)(uint64_t, const char *, size_t, const char *, void *, va_list);
    typedef int *(__cdecl *fn_errno)(void);

    fn_mbrtoc16 p_mbrtoc16 = (fn_mbrtoc16)(void *)GetProcAddress(u, "mbrtoc16");
    fn_mbrtoc32 p_mbrtoc32 = (fn_mbrtoc32)(void *)GetProcAddress(u, "mbrtoc32");
    fn_d_d p_erfc = (fn_d_d)(void *)GetProcAddress(u, "erfc");
    fn_i_i p_fesetround = (fn_i_i)(void *)GetProcAddress(u, "fesetround");
    fn_errno u_errno = (fn_errno)(void *)GetProcAddress(u, "_errno");
    CHECK(p_mbrtoc16 && p_mbrtoc32 && p_erfc && p_fesetround && u_errno, "c99 exports present");
    if (!p_mbrtoc16 || !p_mbrtoc32 || !u_errno) return;

    /* Narrow trigger: 1-byte overlong UTF-8 leads 0xC0/0xC1 and out-of-range 0xF5 -> (size_t)-2, errno untouched */
    const unsigned char leads[3] = { 0xC0, 0xC1, 0xF5 };
    for (int i = 0; i < 3; i++) {
        mbstate_test_t s16 = {0, 0, 0}, s32 = {0, 0, 0};
        uint16_t c16 = 0; uint32_t c32 = 0;
        *u_errno() = 0;
        size_t r16 = p_mbrtoc16(&c16, (const char *)&leads[i], 1, &s16);
        size_t r32 = p_mbrtoc32(&c32, (const char *)&leads[i], 1, &s32);
        CHECK(r16 == (size_t)-2 && r32 == (size_t)-2 && *u_errno() == 0,
              "lead 0x%02x (n=1): r16=%d r32=%d e=%d", leads[i], (int)r16, (int)r32, *u_errno());
        /* Completing the overlong/out-of-range sequence rejects with (size_t)-1, EILSEQ */
        const char cont[3] = { (char)0x80, (char)0x80, (char)0x80 };
        size_t rem = (leads[i] >= 0xF0) ? 3u : 1u;
        *u_errno() = 0;
        CHECK(p_mbrtoc32(&c32, cont, rem, &s32) == (size_t)-1 && *u_errno() == 42,
              "lead 0x%02x completion rejected EILSEQ", leads[i]);
    }

    /* Full streaming UTF-8 round-trip: ASCII + 2-byte + 3-byte + 4-byte surrogate pair + NUL */
    static const unsigned char kUtf[] = { 'A', 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80, 0x00 };
    mbstate_test_t s16 = {0, 0, 0}, s32 = {0, 0, 0};
    uint16_t out16[8] = {0}; int n16 = 0;
    for (size_t i = 0; i < sizeof(kUtf); i++) {
        uint16_t ch = 0;
        size_t r = p_mbrtoc16(&ch, (const char *)&kUtf[i], 1, &s16);
        if (r == (size_t)-2) continue;
        CHECK(r == 1 || r == 0, "mbrtoc16 stream step %u r=%d", (unsigned)i, (int)r);
        out16[n16++] = ch;
        if (ch >= 0xD800 && ch <= 0xDBFF) {
            uint16_t lo = 0;
            CHECK(p_mbrtoc16(&lo, "", 0, &s16) == (size_t)-3, "mbrtoc16 low surrogate -3");
            out16[n16++] = lo;
        }
    }
    CHECK(n16 == 6 && out16[0] == 'A' && out16[1] == 0x00E9 && out16[2] == 0x20AC &&
          out16[3] == 0xD83D && out16[4] == 0xDE00 && out16[5] == 0,
          "mbrtoc16 streaming decode exact");

    uint32_t out32[8] = {0}; int n32 = 0;
    for (size_t i = 0; i < sizeof(kUtf); i++) {
        uint32_t ch = 0;
        size_t r = p_mbrtoc32(&ch, (const char *)&kUtf[i], 1, &s32);
        if (r == (size_t)-2) continue;
        CHECK(r == 1 || r == 0, "mbrtoc32 stream step %u r=%d", (unsigned)i, (int)r);
        out32[n32++] = ch;
    }
    CHECK(n32 == 5 && out32[0] == 'A' && out32[1] == 0x00E9 && out32[2] == 0x20AC &&
          out32[3] == 0x1F600 && out32[4] == 0,
          "mbrtoc32 streaming decode exact");

    /* Intentional better-than-Win11 accuracy invariants (must never copy Win11 bugs) */
    if (p_erfc) {
        CHECK(dbl_bits(p_erfc(0.5)) == 0x3FDEB02147CE245CULL,
              "erfc(0.5) stays correctly rounded (0.34 ULP)");
    }
    fn_vsscanf p_vsscanf = (fn_vsscanf)(void *)GetProcAddress(u, "__stdio_common_vsscanf");
    if (p_vsscanf && p_fesetround) {
        /* Use a helper via sscanf on ucrtbase isn't needed; call via local wrapper below */
        double dv = 0.0;
        p_fesetround(0x200 /* FE_UPWARD */);
        /* Verify sscanf("%lf") on exact binary float "119.500" under FE_UPWARD stays exact 119.5 */
        int cnt = sscanf("119.500", "%lf", &dv);
        p_fesetround(0);
        CHECK(cnt == 1 && dbl_bits(dv) == 0x405DE00000000000ULL,
              "sscanf exact 119.500 stays exact under FE_UPWARD");
    }
}

/* ------------------------------------------------------------------ 5. __unDName */
static void test_undname_parity(HMODULE m)
{
    typedef char *(__cdecl *fn_unDName)(char *, const char *, int,
                                        void *(__cdecl *)(size_t),
                                        void (__cdecl *)(void *), unsigned short);
    fn_unDName p_unDName = (fn_unDName)(void *)GetProcAddress(m, "__unDName");
    CHECK(p_unDName != NULL, "msvcrt!__unDName export");
    if (!p_unDName) return;

    static const struct { const char *in; const char *want; } kExact[] = {
        { "", " ?? " },
        { "??", " ?? ?? " },
        { "??0", "" },
        { "plain_symbol", "plain_symbol" },
        { "?foo@@YAHH@Z", "int __cdecl foo(int)" },
        { "??_7type_info@@6B@", "const type_info::`vftable'" },
        { "??0?$Map@HV?$Vec@PEBD@std@@@ns@@QEAA@AEBV01@H@Z",
          "public: __cdecl ns::Map<int,class std::Vec<char const * __ptr64> >::Map<int,class std::Vec<char const * __ptr64> >(class ns::Map<int,class std::Vec<char const * __ptr64> > const & __ptr64,int) __ptr64" },
        /* Truncated storage class */
        { "??0?$Map@HV?$Vec@PEBD@std@@@ns@@",
          " ?? ns::Map<int,class std::Vec<char const * __ptr64> >::Map<int,class std::Vec<char const * __ptr64> >" },
        /* Truncated scope */
        { "??0?$Map@HV?$Vec@PEBD@std@@@ns@",
          " ?? ?? ::ns::Map<int,class std::Vec<char const * __ptr64> >::Map<int,class std::Vec<char const * __ptr64> >" },
        /* Truncated arglist + V scope + throw spec */
        { "??0?$Map@HV?$Vec@PEBD@std@@@ns@@QEAA@AEBV0",
          "public: __cdecl ns::Map<int,class std::Vec<char const * __ptr64> >::Map<int,class std::Vec<char const * __ptr64> >(class ?? ::Map<int,class std::Vec<char const * __ptr64> > const & __ptr64, ?? ) __ptr64 throw( ?? )" },
        /* Truncated templates -> " ?? ?? :: ?? :: ?? " */
        { "??0?$Map@", " ?? ?? :: ?? :: ?? " },
        { "??0?$Map@H", " ?? ?? :: ?? :: ?? " },
        { "??0?$Map@HV?$V", " ?? ?? :: ?? :: ?? " },
        { "??0?$Map@HV?$Ve", " ?? ?? :: ?? :: ?? " },
        { "??0?$Map@HV?$Vec@P", " ?? ?? :: ?? :: ?? " },
        { "??0?$Map@HV?$Vec@PE\xfe\xff@std@@@ns@@QEAA@AEBV01@H@Z", " ?? ?? :: ?? :: ?? " },
        /* Invalid bytes -> raw mangled input fallback */
        { "??0?$Map@HV?$Vec@PEBD@std@@@\xff\xff@@QEAA@AEBV01@H@Z",
          "??0?$Map@HV?$Vec@PEBD@std@@@\xff\xff@@QEAA@AEBV01@H@Z" },
        { "??0?$Map@HV?$Vec@PEBD@s\xff\xff@@@ns@@QEAA@AEBV01@H@Z",
          "??0?$Map@HV?$Vec@PEBD@s\xff\xff@@@ns@@QEAA@AEBV01@H@Z" },
        { "??0?$Map@HV?\xfeVec@PEBD@std@@@ns@@QEAA@AEBV01@H@Z",
          "??0?$Map@HV?\xfeVec@PEBD@std@@@ns@@QEAA@AEBV01@H@Z" },
        { "??0?$Map@HV?$Vec@PE", "??0?$Map@HV?$Vec@PE" },
        { "??0?$", "??0?$" },
        { "??0?$Map@HV?$Vec@PEBD@st\x01", "??0?$Map@HV?$Vec@PEBD@st\x01" },
        { "??0?$Map@HV?$Vec@PEBD@std@@@ns@@QEAA@A\xff\xff\xff",
          "??0?$Map@HV?$Vec@PEBD@std@@@ns@@QEAA@A\xff\xff\xff" },
        /* Invalid calling convention + truncated arglist at EOF (wave_954 / Win11 26100 parity) */
        { "?foo@@INVALID", "protected: unsigned int const volatile & " },
        { "?foo@@INVALI", "protected: unsigned int const volatile & " },
        { "?foo@@INVALIP", "protected: unsigned int const volatile & " },
        /* Invalid calling convention without truncation falls back to raw mangled input */
        { "?foo@@INVALID@Z", "?foo@@INVALID@Z" },
        { "?foo@@INVALIXZ", "?foo@@INVALIXZ" },
        { "?foo@@INVALID!X", "?foo@@INVALID!X" },
    };

    char out[512];
    for (size_t i = 0; i < sizeof(kExact) / sizeof(kExact[0]); i++) {
        memset(out, 0, sizeof(out));
        char *r = p_unDName(out, kExact[i].in, (int)sizeof(out), test_cdecl_alloc, test_cdecl_free, 0);
        CHECK(r == out && strcmp(out, kExact[i].want) == 0,
              "__unDName[%u] got \"%s\" want \"%s\"", (unsigned)i, r ? out : "(null)", kExact[i].want);
    }

    /* dbghelp!UnDecorateSymbolName parity on invalid calling convention + truncated arglist */
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    typedef DWORD (WINAPI *fn_undec_a)(LPCSTR, LPSTR, DWORD, DWORD);
    fn_undec_a p_undec = dh ? (fn_undec_a)(void *)GetProcAddress(dh, "UnDecorateSymbolName") : NULL;
    CHECK(p_undec != NULL, "dbghelp!UnDecorateSymbolName export");
    if (p_undec) {
        memset(out, 0, sizeof(out));
        DWORD r = p_undec("?foo@@INVALID", out, (DWORD)sizeof(out), 0);
        CHECK(r == 41 && strcmp(out, "protected: unsigned int const volatile & ") == 0,
              "UnDecorateSymbolName(\"?foo@@INVALID\") got r=%lu \"%s\"", (unsigned long)r, out);
        memset(out, 0, sizeof(out));
        r = p_undec("?foo@@INVALID@Z", out, (DWORD)sizeof(out), 0);
        CHECK(r == 15 && strcmp(out, "?foo@@INVALID@Z") == 0,
              "UnDecorateSymbolName(\"?foo@@INVALID@Z\") got r=%lu \"%s\"", (unsigned long)r, out);
    }

    /* Heap-allocated output + NULL input safety */
    char *heap_r = p_unDName(NULL, "", 0, test_cdecl_alloc, test_cdecl_free, 0);
    CHECK(heap_r != NULL && strcmp(heap_r, " ?? ") == 0, "__unDName heap alloc \"\"");
    free(heap_r);
    CHECK(p_unDName(out, NULL, (int)sizeof(out), test_cdecl_alloc, test_cdecl_free, 0) == NULL,
          "__unDName(NULL) -> NULL");
}

/* ------------------------------------------------------------------ 6. _ecvt_s/_fcvt_s/_gcvt_s */
static void test_cvt_dbl_parity(HMODULE u)
{
    typedef int (__cdecl *fn_efcvt_s)(char *, size_t, double, int, int *, int *);
    typedef int (__cdecl *fn_gcvt_s)(char *, size_t, double, int);
    fn_efcvt_s p_ecvt_s = (fn_efcvt_s)(void *)GetProcAddress(u, "_ecvt_s");
    fn_efcvt_s p_fcvt_s = (fn_efcvt_s)(void *)GetProcAddress(u, "_fcvt_s");
    fn_gcvt_s p_gcvt_s = (fn_gcvt_s)(void *)GetProcAddress(u, "_gcvt_s");
    CHECK(p_ecvt_s && p_fcvt_s && p_gcvt_s, "cvt_s exports present");
    if (!p_ecvt_s || !p_fcvt_s || !p_gcvt_s) return;

    char eb[64], fb[64], gb[64];
    int dec = 0, sgn = 0;

    /* Exact negative indefinite NaN -> "1#IND" */
    double ind = bits_dbl(0xFFF8000000000000ULL);
    CHECK(p_ecvt_s(eb, sizeof(eb), ind, 12, &dec, &sgn) == 0 &&
          strcmp(eb, "1#IND0000000") == 0 && dec == 1 && sgn == 1,
          "_ecvt_s(-ind) got \"%s\" d=%d s=%d", eb, dec, sgn);

    /* Negative qNaNs with non-zero payload -> "1#QNAN" (NOT "1#IND"!) */
    const uint64_t neg_qnans[2] = { 0xFFFF800000002D18ULL, 0xFFFE21FB54442D18ULL };
    for (int i = 0; i < 2; i++) {
        double v = bits_dbl(neg_qnans[i]);
        CHECK(p_ecvt_s(eb, sizeof(eb), v, 12, &dec, &sgn) == 0 &&
              strcmp(eb, "1#QNAN000000") == 0 && dec == 1 && sgn == 1,
              "_ecvt_s(neg_qnan[%d]) got \"%s\" d=%d s=%d", i, eb, dec, sgn);
        CHECK(p_fcvt_s(fb, sizeof(fb), v, 6, &dec, &sgn) == 0 &&
              strcmp(fb, "1#QNAN0") == 0 && dec == 1 && sgn == 1,
              "_fcvt_s(neg_qnan[%d]) got \"%s\" d=%d s=%d", i, fb, dec, sgn);
        CHECK(p_gcvt_s(gb, sizeof(gb), v, 12) == 0 && strcmp(gb, "-nan") == 0,
              "_gcvt_s(neg_qnan[%d]) got \"%s\"", i, gb);
    }

    /* Positive qNaN, sNaN, and +/-Inf */
    CHECK(p_ecvt_s(eb, sizeof(eb), bits_dbl(0x7FF8000000000001ULL), 8, &dec, &sgn) == 0 &&
          strcmp(eb, "1#QNAN00") == 0 && dec == 1 && sgn == 0, "_ecvt_s(+qnan)");
    CHECK(p_ecvt_s(eb, sizeof(eb), bits_dbl(0x7FF0000000000001ULL), 8, &dec, &sgn) == 0 &&
          strcmp(eb, "1#SNAN00") == 0 && dec == 1 && sgn == 0, "_ecvt_s(+snan)");
    CHECK(p_ecvt_s(eb, sizeof(eb), bits_dbl(0xFFF0000000000000ULL), 8, &dec, &sgn) == 0 &&
          strcmp(eb, "1#INF000") == 0 && dec == 1 && sgn == 1, "_ecvt_s(-inf)");

    /* General finite round-trips & error bounds */
    CHECK(p_ecvt_s(eb, sizeof(eb), 3.14159, 5, &dec, &sgn) == 0 &&
          strcmp(eb, "31416") == 0 && dec == 1 && sgn == 0, "_ecvt_s finite");
    CHECK(p_fcvt_s(fb, sizeof(fb), -12.5, 2, &dec, &sgn) == 0 &&
          strcmp(fb, "1250") == 0 && dec == 2 && sgn == 1, "_fcvt_s finite");
    CHECK(p_gcvt_s(gb, sizeof(gb), 1.5, 5) == 0 && strcmp(gb, "1.5") == 0, "_gcvt_s finite");
    CHECK(p_ecvt_s(eb, 4, 1.5, 4, &dec, &sgn) == 34 /* ERANGE */, "_ecvt_s ERANGE");
}

int main(void)
{
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    HMODULE m = LoadLibraryA("msvcrt.dll");
    CHECK(u != NULL && m != NULL, "LoadLibrary ucrtbase & msvcrt");
    if (!u || !m) return 1;

    typedef pfn_iph (__cdecl *fn_set_tiph)(pfn_iph);
    fn_set_tiph set_tiph = (fn_set_tiph)(void *)GetProcAddress(u, "_set_thread_local_invalid_parameter_handler");
    if (set_tiph) set_tiph(test_iph);

    test_fenv_parity(u);
    test_mbcs_parity(u, m);
    test_io_parity(u, m);
    test_c99_mbr_and_accuracy(u);
    test_undname_parity(m);
    test_cvt_dbl_parity(u);

    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R2_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_R2_1440 OK\n");
    return 0;
}
