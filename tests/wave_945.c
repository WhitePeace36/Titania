/*
 * wave_945.c — Win11 10.0.26100 Sweep Pack 8 (Core CRT ucrtbase + msvcrt) parity tests.
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

typedef struct {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
} ms_tm_t;

typedef struct {
    uint32_t st_dev;
    uint16_t st_ino, st_mode;
    int16_t st_nlink, st_uid, st_gid;
    uint16_t _pad0;
    uint32_t st_rdev, _pad1;
    int64_t st_size, st_atime, st_mtime, st_ctime;
} ms_stat64_t;

typedef struct { uint32_t w; uint16_t c, s; } ms_mbstate_t;

typedef void (__cdecl *iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
static void __cdecl noop_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e)
{ (void)a; (void)b; (void)c; (void)d; (void)e; }

typedef int (__cdecl *vsscanf_t)(uint64_t, const char *, size_t, const char *, void *, va_list);
static vsscanf_t g_ucrt_vsscanf;
static int call_ucrt_sscanf(const char *src, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = g_ucrt_vsscanf(0, src, (size_t)-1, fmt, NULL, ap);
    va_end(ap);
    return r;
}

static int __cdecl cmp_int_s(void *ctx, const void *a, const void *b)
{
    (void)ctx;
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

int main(void)
{
    iph_t (__cdecl *p_set_iph)(iph_t) = (iph_t (__cdecl *)(iph_t))gpa("ucrtbase.dll", "_set_invalid_parameter_handler");
    int *(__cdecl *p_errno)(void) = (int *(__cdecl *)(void))gpa("ucrtbase.dll", "_errno");
    CHECK(p_set_iph && p_errno, "ucrtbase core exports");
    if (!p_set_iph || !p_errno) return 1;
    p_set_iph(noop_iph);

    /* 1. sscanf: %n after %s at EOF + msvcrt.dll rejects C99 hexfloat */
    g_ucrt_vsscanf = (vsscanf_t)gpa("ucrtbase.dll", "__stdio_common_vsscanf");
    int (__cdecl *p_ms_sscanf)(const char *, const char *, ...) =
        (int (__cdecl *)(const char *, const char *, ...))gpa("msvcrt.dll", "sscanf");
    CHECK(g_ucrt_vsscanf && p_ms_sscanf, "scanf exports");
    if (g_ucrt_vsscanf && p_ms_sscanf) {
        int a = -1, n = -1;
        char s[32] = { 0 };
        int r = call_ucrt_sscanf("123 abc", "%d %31s%n", &a, s, &n);
        CHECK(r == 2 && a == 123 && strcmp(s, "abc") == 0 && n == 7,
              "ucrt sscanf %%n at EOF: r=%d a=%d s=%s n=%d", r, a, s, n);

        double dv = -99.0;
        r = call_ucrt_sscanf("0x1.8p1", "%lf", &dv);
        CHECK(r == 1 && dv == 3.0, "ucrt sscanf hexfloat: r=%d dv=%g", r, dv);

        dv = -99.0;
        r = p_ms_sscanf("0x1.8p1", "%lf", &dv);
        CHECK(r == 1 && dv == 0.0, "msvcrt sscanf stops at 0x: r=%d dv=%g", r, dv);
    }

    /* 2. math: pow underflow ERANGE on x64 only + frexp/frexpf/frexpl non-finite exp=-1 */
    double (__cdecl *p_pow)(double, double) = (double (__cdecl *)(double, double))gpa("ucrtbase.dll", "pow");
    double (__cdecl *p_frexp)(double, int *) = (double (__cdecl *)(double, int *))gpa("ucrtbase.dll", "frexp");
    float (__cdecl *p_frexpf)(float, int *) = (float (__cdecl *)(float, int *))gpa("ucrtbase.dll", "frexpf");
    double (__cdecl *p_frexpl)(double, int *) = (double (__cdecl *)(double, int *))gpa("ucrtbase.dll", "frexpl");
    CHECK(p_pow && p_frexp && p_frexpf && p_frexpl, "math exports");
    if (p_pow && p_frexp && p_frexpf && p_frexpl) {
        *p_errno() = 0;
        double pv = p_pow(2.0, -1075.0);
        int expected_err = (sizeof(void *) == 8) ? 34 : 0;
        CHECK(pv == 0.0 && *p_errno() == expected_err,
              "pow(2,-1075): pv=%g errno=%d expected=%d", pv, *p_errno(), expected_err);

        uint64_t inf_bits = 0x7FF0000000000000ULL, nan_bits = 0x7FF8000000000000ULL;
        double dinf, dnan;
        memcpy(&dinf, &inf_bits, 8);
        memcpy(&dnan, &nan_bits, 8);
        int e = 123;
        double r1 = p_frexp(dinf, &e);
        CHECK(r1 == dinf && e == -1, "frexp(+inf): e=%d", e);
        e = 123;
        double r2 = p_frexp(dnan, &e);
        CHECK(r2 != r2 && e == -1, "frexp(nan): e=%d", e);
        e = 123;
        float r3 = p_frexpf((float)dinf, &e);
        CHECK(r3 == (float)dinf && e == -1, "frexpf(+inf): e=%d", e);
        e = 123;
        double r4 = p_frexpl(dinf, &e);
        CHECK(r4 == dinf && e == -1, "frexpl(+inf): e=%d", e);
    }

    /* 3. time: _gmtime64_s(-1) wday=4, _mkgmtime64 pre1970 mutates tm, _mkgmtime64 y3001 succeeds */
    int (__cdecl *p_gmtime64_s)(ms_tm_t *, const int64_t *) =
        (int (__cdecl *)(ms_tm_t *, const int64_t *))gpa("ucrtbase.dll", "_gmtime64_s");
    int64_t (__cdecl *p_mkgmtime64)(ms_tm_t *) =
        (int64_t (__cdecl *)(ms_tm_t *))gpa("ucrtbase.dll", "_mkgmtime64");
    CHECK(p_gmtime64_s && p_mkgmtime64, "time exports");
    if (p_gmtime64_s && p_mkgmtime64) {
        ms_tm_t tm;
        int64_t neg1 = -1;
        *p_errno() = 0;
        int rc = p_gmtime64_s(&tm, &neg1);
        CHECK(rc == 0 && tm.tm_year == 69 && tm.tm_mon == 11 && tm.tm_mday == 31 &&
              tm.tm_hour == 23 && tm.tm_min == 59 && tm.tm_sec == 59 &&
              tm.tm_wday == 4 && tm.tm_yday == 364 && *p_errno() == 0,
              "_gmtime64_s(-1): rc=%d wday=%d yday=%d", rc, tm.tm_wday, tm.tm_yday);

        memset(&tm, 0, sizeof(tm));
        tm.tm_year = 69; tm.tm_mon = 11; tm.tm_mday = 31; tm.tm_hour = 23; tm.tm_min = 59; tm.tm_sec = 59;
        ms_tm_t orig = tm;
        *p_errno() = 0;
        int64_t r = p_mkgmtime64(&tm);
        CHECK(r == -1 && *p_errno() == 0 && memcmp(&tm, &orig, sizeof(tm)) != 0,
              "_mkgmtime64(pre1970): r=%lld errno=%d wday=%d", (long long)r, *p_errno(), tm.tm_wday);

        memset(&tm, 0, sizeof(tm));
        tm.tm_year = 1101; tm.tm_mon = 0; tm.tm_mday = 1;
        *p_errno() = 0;
        r = p_mkgmtime64(&tm);
        CHECK(r == 32535216000LL && tm.tm_year == 1101 && tm.tm_wday == 4 && tm.tm_yday == 0 && *p_errno() == 0,
              "_mkgmtime64(y3001): r=%lld wday=%d", (long long)r, tm.tm_wday);
    }

    /* 4. setlocale("POSIX") returns NULL */
    char *(__cdecl *p_setlocale)(int, const char *) =
        (char *(__cdecl *)(int, const char *))gpa("ucrtbase.dll", "setlocale");
    CHECK(p_setlocale != NULL, "setlocale export");
    if (p_setlocale) {
        CHECK(p_setlocale(0, "POSIX") == NULL, "setlocale(LC_ALL, \"POSIX\") must return NULL");
        CHECK(p_setlocale(0, "C") != NULL, "setlocale(LC_ALL, \"C\")");
    }

    /* 5. mb conversions: mbrtowc len0/incomp/invalid, mbstowcs_s invalid UTF-8, wcstombs_s 4-byte & lone sur, wcrtomb lone sur */
    int (__cdecl *p_m2w)(size_t *, WCHAR *, size_t, const char *, size_t) =
        (int (__cdecl *)(size_t *, WCHAR *, size_t, const char *, size_t))gpa("ucrtbase.dll", "mbstowcs_s");
    int (__cdecl *p_w2m)(size_t *, char *, size_t, const WCHAR *, size_t) =
        (int (__cdecl *)(size_t *, char *, size_t, const WCHAR *, size_t))gpa("ucrtbase.dll", "wcstombs_s");
    size_t (__cdecl *p_mbr)(WCHAR *, const char *, size_t, ms_mbstate_t *) =
        (size_t (__cdecl *)(WCHAR *, const char *, size_t, ms_mbstate_t *))gpa("ucrtbase.dll", "mbrtowc");
    size_t (__cdecl *p_wcr)(char *, WCHAR, ms_mbstate_t *) =
        (size_t (__cdecl *)(char *, WCHAR, ms_mbstate_t *))gpa("ucrtbase.dll", "wcrtomb");
    CHECK(p_m2w && p_w2m && p_mbr && p_wcr, "mb exports");
    if (p_setlocale && p_m2w && p_w2m && p_mbr && p_wcr) {
        ms_mbstate_t st;
        WCHAR wc;
        p_setlocale(0, "C");
        memset(&st, 0, sizeof(st));
        wc = 0x5A5A; *p_errno() = 0;
        size_t r = p_mbr(&wc, "Hello", 0, &st);
        CHECK(r == 0 && wc == 0 && *p_errno() == 0, "C mbrtowc len0: r=%lu wc=0x%x", (unsigned long)r, wc);

        CHECK(p_setlocale(0, ".UTF-8") != NULL, "setlocale .UTF-8");
        memset(&st, 0, sizeof(st));
        wc = 0x5A5A; *p_errno() = 0;
        r = p_mbr(&wc, "Hello", 0, &st);
        CHECK(r == 0 && wc == 0 && *p_errno() == 0, "UTF8 mbrtowc len0: r=%lu wc=0x%x", (unsigned long)r, wc);

        memset(&st, 0, sizeof(st));
        wc = 0x5A5A; *p_errno() = 0;
        r = p_mbr(&wc, "\xC3", 1, &st);
        CHECK(r == (size_t)-2 && wc == 0 && *p_errno() == 0, "UTF8 mbrtowc incomp: r=%ld wc=0x%x", (long)r, wc);

        memset(&st, 0, sizeof(st));
        wc = 0x5A5A; *p_errno() = 0;
        r = p_mbr(&wc, "\xFF\xFE", 2, &st);
        CHECK(r == (size_t)-1 && wc == 0 && *p_errno() == 42, "UTF8 mbrtowc invalid: r=%ld wc=0x%x err=%d", (long)r, wc, *p_errno());

        WCHAR wdst[16];
        memset(wdst, 0xA5, sizeof(wdst));
        size_t conv = 999; *p_errno() = 0;
        int rc = p_m2w(&conv, wdst, 16, "\xFF\xFE", (size_t)-1);
        CHECK(rc == 42 && conv == 0 && wdst[0] == 0 && *p_errno() == 42,
              "UTF8 mbstowcs_s invalid: rc=%d conv=%lu w0=0x%x err=%d", rc, (unsigned long)conv, wdst[0], *p_errno());

        memset(wdst, 0xA5, sizeof(wdst));
        conv = 999; *p_errno() = 0;
        rc = p_m2w(&conv, wdst, 3, "A\xF0\x9F\x98\x80", (size_t)-1);
        CHECK(rc == 80 && conv == 2 && wdst[0] == L'A' && wdst[1] == 0,
              "UTF8 mbstowcs_s _TRUNCATE mid-surrogate: rc=%d conv=%lu w0=0x%x w1=0x%x",
              rc, (unsigned long)conv, wdst[0], wdst[1]);

        static const WCHAR w4b[] = { 0xD83D, 0xDE00, 0 };
        static const WCHAR wlone[] = { 0xD800, 0 };
        char cdst[16];
        memset(cdst, 0xA5, sizeof(cdst));
        conv = 999; *p_errno() = 0;
        rc = p_w2m(&conv, cdst, 16, w4b, (size_t)-1);
        CHECK(rc == 0 && conv == 5 && memcmp(cdst, "\xF0\x9F\x98\x80", 5) == 0 && *p_errno() == 0,
              "UTF8 wcstombs_s surrogate pair: rc=%d conv=%lu", rc, (unsigned long)conv);

        memset(cdst, 0xA5, sizeof(cdst));
        conv = 999; *p_errno() = 0;
        rc = p_w2m(&conv, cdst, 16, wlone, (size_t)-1);
        CHECK(rc == 42 && conv == 0 && cdst[0] == 0 && *p_errno() == 42,
              "UTF8 wcstombs_s lone sur: rc=%d conv=%lu b0=0x%x err=%d", rc, (unsigned long)conv, (unsigned char)cdst[0], *p_errno());

        char out[8];
        memset(out, 0xA5, sizeof(out));
        memset(&st, 0, sizeof(st));
        *p_errno() = 0;
        r = p_wcr(out, 0xD800, &st);
        CHECK(r == (size_t)-1 && *p_errno() == 42 && (unsigned char)out[0] == 0xA5,
              "UTF8 wcrtomb lone sur: r=%ld err=%d out0=0x%x", (long)r, *p_errno(), (unsigned char)out[0]);

        p_setlocale(0, "C");
    }

    /* 6. _wfopen_s (w+/a+ empty file errno=22), _waccess_s (no ENODATA leak), _wstat64 (zeroes buf on error) */
    int (__cdecl *p_wfopen_s)(void **, const WCHAR *, const WCHAR *) =
        (int (__cdecl *)(void **, const WCHAR *, const WCHAR *))gpa("ucrtbase.dll", "_wfopen_s");
    int (__cdecl *p_fclose)(void *) = (int (__cdecl *)(void *))gpa("ucrtbase.dll", "fclose");
    int (__cdecl *p_waccess_s)(const WCHAR *, int) =
        (int (__cdecl *)(const WCHAR *, int))gpa("ucrtbase.dll", "_waccess_s");
    int (__cdecl *p_wstat64)(const WCHAR *, ms_stat64_t *) =
        (int (__cdecl *)(const WCHAR *, ms_stat64_t *))gpa("ucrtbase.dll", "_wstat64");
    CHECK(p_wfopen_s && p_fclose && p_waccess_s && p_wstat64, "file exports");
    if (p_wfopen_s && p_fclose && p_waccess_s && p_wstat64) {
        WCHAR tmp[MAX_PATH], f1[MAX_PATH], miss[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(f1, MAX_PATH, L"%lswave945_test.tmp", tmp);
        swprintf(miss, MAX_PATH, L"%lswave945_no_such_file.tmp", tmp);
        DeleteFileW(f1);
        DeleteFileW(miss);

        void *fp = NULL;
        *p_errno() = 0;
        int rc = p_wfopen_s(&fp, f1, L"w+");
        CHECK(rc == 0 && fp != NULL && *p_errno() == 22, "wfopen_s miss w+: rc=%d err=%d", rc, *p_errno());
        if (fp) p_fclose(fp);
        DeleteFileW(f1);

        fp = NULL;
        *p_errno() = 0;
        rc = p_wfopen_s(&fp, f1, L"a+");
        CHECK(rc == 0 && fp != NULL && *p_errno() == 22, "wfopen_s miss a+: rc=%d err=%d", rc, *p_errno());
        if (fp) p_fclose(fp);

        /* Seed non-empty file for exist w+ (truncated -> 0 bytes -> errno=22) vs exist a+ (non-empty -> errno=0) */
        HANDLE h = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "0123456789", 10, &w, NULL); CloseHandle(h); }

        fp = NULL; *p_errno() = 0;
        rc = p_wfopen_s(&fp, f1, L"a+");
        CHECK(rc == 0 && fp != NULL && *p_errno() == 0, "wfopen_s exist a+: rc=%d err=%d", rc, *p_errno());
        if (fp) p_fclose(fp);

        fp = NULL; *p_errno() = 0;
        rc = p_wfopen_s(&fp, f1, L"w+");
        CHECK(rc == 0 && fp != NULL && *p_errno() == 22, "wfopen_s exist w+: rc=%d err=%d", rc, *p_errno());
        if (fp) p_fclose(fp);

        /* _waccess_s mode 2 & 6 must not leak Linux ENODATA (61) into errno */
        *p_errno() = 0;
        rc = p_waccess_s(f1, 2);
        CHECK(rc == 0 && *p_errno() == 0, "waccess_s m2: rc=%d err=%d", rc, *p_errno());
        *p_errno() = 0;
        rc = p_waccess_s(f1, 6);
        CHECK(rc == 0 && *p_errno() == 0, "waccess_s m6: rc=%d err=%d", rc, *p_errno());

        /* _wstat64 zeroes output struct even on ENOENT and NULL path */
        ms_stat64_t st;
        memset(&st, 0xA5, sizeof(st));
        *p_errno() = 0;
        rc = p_wstat64(miss, &st);
        CHECK(rc == -1 && *p_errno() == 2 && st.st_size == 0 && st.st_mode == 0,
              "wstat64 miss zeroes buf: rc=%d err=%d size=%lld", rc, *p_errno(), (long long)st.st_size);

        memset(&st, 0xA5, sizeof(st));
        *p_errno() = 0;
        rc = p_wstat64(NULL, &st);
        CHECK(rc == -1 && *p_errno() == 22 && st.st_size == 0 && st.st_mode == 0,
              "wstat64 null_path zeroes buf: rc=%d err=%d size=%lld", rc, *p_errno(), (long long)st.st_size);

        int (__cdecl *p_fstat64)(int, ms_stat64_t *) = (int (__cdecl *)(int, ms_stat64_t *))gpa("ucrtbase.dll", "_fstat64");
        if (p_fstat64) {
            memset(&st, 0xA5, sizeof(st));
            *p_errno() = 0;
            rc = p_fstat64(-1, &st);
            CHECK(rc == -1 && *p_errno() == 9 && st.st_size == 0 && st.st_mode == 0,
                  "fstat64 bad fd zeroes buf: rc=%d err=%d size=%lld", rc, *p_errno(), (long long)st.st_size);
        }

        DeleteFileW(f1);
    }

    /* 7. Preserve safer bsearch_s(NULL, ...) returning NULL + EINVAL without crashing */
    void *(__cdecl *p_bsearch_s)(const void *, const void *, size_t, size_t,
                                 int (__cdecl *)(void *, const void *, const void *), void *) =
        (void *(__cdecl *)(const void *, const void *, size_t, size_t,
                           int (__cdecl *)(void *, const void *, const void *), void *))gpa("ucrtbase.dll", "bsearch_s");
    if (p_bsearch_s) {
        int arr[3] = { 1, 2, 3 };
        *p_errno() = 0;
        void *res = p_bsearch_s(NULL, arr, 3, sizeof(int), cmp_int_s, NULL);
        CHECK(res == NULL && *p_errno() == 22, "bsearch_s safer null_key: res=%p err=%d", res, *p_errno());
    }

    printf("wave_945: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_945 OK\n");
    return g_fail ? 1 : 0;
}
