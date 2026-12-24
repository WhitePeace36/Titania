/* C runtime additions (src/msvcrt_scanf.cpp, src/msvcrt_extra.cpp): the scanf family with MSVC's rules
 * (UCRT entry points through the mingw headers, and msvcrt.dll's legacy exports), and the file, path,
 * time, string and conversion functions. At least one successful and one failing case each. */
#include <errno.h>
#include "abi32.h"
#include <fcntl.h>
#include <io.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/timeb.h>
#include <sys/locking.h>
#include <share.h>
#include <sys/utime.h>
#include <time.h>
#include <wchar.h>
#include <windows.h>
#include <math.h>
#include <float.h>
#include <stdint.h>
#include <limits.h>
#include <inttypes.h>
#include <conio.h>
#include <ctype.h>
#include <process.h>

#ifdef _WIN64
typedef struct _stat64 STATI64;      /* msvcrt.dll's _stati64 on x64 */
#else
typedef struct _stat32i64 STATI64;   /* on x86: 32-bit times */
#endif
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static void *crt(const char *n)
{
    void *p = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll") ? GetModuleHandleA("msvcrt.dll") : LoadLibraryA("msvcrt.dll"), n);
    if (!p) { printf("FAIL missing msvcrt!%s\n", n); fails++; }
    return p;
}
static void *ucrt(const char *n);
static int cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static volatile int segv_seen;
static void on_segv(int s) { segv_seen = s; }

/* ---- locales: setlocale, _create_locale, localeconv, collation, strftime, decimal points (src/crt_locale.cpp) ---- */
_CRTIMP wchar_t **__cdecl ___lc_locale_name_func(void);
static volatile int thread_saw_c;
static DWORD WINAPI locale_thread(void *p) { (void)p; const char *n = setlocale(LC_ALL, NULL); thread_saw_c = n && !strcmp(n, "C"); return 0; }
static void test_locale(void)
{
    char b[256]; wchar_t w[128]; char *e;
    struct tm t = { 9, 5, 13, 2, 2, 103, 0, 60, 0 };   /* Sunday, 2 March 2003 13:05:09 */
    CHECK(!strcmp(setlocale(LC_ALL, NULL), "C"));
    /* "C": ordinal collation, '.' decimal point, the C time names */
    CHECK(strcoll("a", "B") > 0 && wcscoll(L"\x00e4", L"b") > 0 && _stricoll("abc", "ABD") < 0);
    CHECK(strftime(b, sizeof b, "%a %B %x %X %p", &t) && !strcmp(b, "Sun March 03/02/03 13:05:09 PM"));
    CHECK(towupper(0x00e9) == 0x00e9 && towupper('a') == 'A');      /* "C": ASCII only */
    CHECK(MB_CUR_MAX == 1 && !strcmp(localeconv()->decimal_point, "."));
    {
        /* regression: the 64-bit __crt_lc_time_data had an 8-byte refcount (host long), so the wide names sat 8 bytes off */
        struct lc_time { char *wday_abbr[7], *wday[7], *month_abbr[12], *month[12], *ampm[2], *sdate, *ldate, *time; int caltype; long refcount;
                         wchar_t *W_wday_abbr[7], *W_wday[7], *W_month_abbr[12], *W_month[12], *W_ampm[2], *W_sdate, *W_ldate, *W_time, *W_locale; };
        struct lc_time *(CDECL *gettnames)(void) = (struct lc_time *(CDECL *)(void))crt("_Gettnames");
        struct lc_time *td = gettnames ? gettnames() : NULL;
        CHECK(td && !strcmp(td->wday[1], "Monday") && !wcscmp(td->W_wday_abbr[0], L"Sun") && !wcscmp(td->W_time, L"HH:mm:ss") && td->refcount == 1);
        free(td);
    }

    /* a Windows-style name with a code page */
    CHECK(setlocale(LC_ALL, "German_Germany.1252") && !strcmp(setlocale(LC_ALL, NULL), "German_Germany.1252"));
    struct lconv *lc = localeconv();
    CHECK(!strcmp(lc->decimal_point, ",") && !strcmp(lc->thousands_sep, ".") && !strcmp(lc->grouping, "\3") && !strcmp(lc->int_curr_symbol, "EUR"));
    CHECK(!wcscmp(lc->_W_decimal_point, L",") && !wcscmp(lc->_W_currency_symbol, L"\x20ac") && lc->frac_digits == 2 && lc->p_cs_precedes == 0);
    CHECK(___lc_codepage_func() == 1252 && MB_CUR_MAX == 1 && !wcscmp(___lc_locale_name_func()[LC_COLLATE], L"de-DE"));
    snprintf(b, sizeof b, "%.2f|%g|%d", 1.5, 0.25, 7);
    CHECK(!strcmp(b, "1,50|0,25|7"));                                 /* printf uses LC_NUMERIC's decimal point */
    CHECK(atof("1,5") == 1.5 && strtod("2,25x", &e) == 2.25 && *e == 'x');
    CHECK(strtod("1.5", &e) == 1.0 && *e == '.');                     /* '.' is not the decimal point here */
    CHECK(wcstod(L"3,5", NULL) == 3.5);
    CHECK(strcoll("a", "B") < 0 && strcoll("\xc3\xa4", "b") < 0 && _stricoll("abc", "ABC") == 0 && _strncoll("abcX", "abcY", 3) == 0);
    CHECK(wcscoll(L"\x00e4", L"b") < 0 && _wcsicoll(L"\x00e4", L"\x00c4") == 0 && _wcsnicoll(L"ABx", L"aby", 2) == 0);
    CHECK(strcoll(NULL, "a") == _NLSCMPERROR && errno == EINVAL);
    {
        char k1[128], k2[128]; size_t n1 = strxfrm(NULL, "apple", 0), n2;
        CHECK(n1 > 5 && n1 < 100 && strxfrm(k1, "apple", sizeof k1) == n1 && strlen(k1) == n1);
        n2 = strxfrm(k2, "Banana", sizeof k2);
        CHECK(n2 < sizeof k2 && strcmp(k1, k2) < 0 && strxfrm(k2, "Banana", 3) == n2);   /* too small: the size, nothing written */
        wchar_t wk1[128], wk2[128];
        CHECK(wcsxfrm(wk1, L"\x00e4pfel", 128) < 128 && wcsxfrm(wk2, L"birne", 128) < 128 && wcscmp(wk1, wk2) < 0);
    }
    CHECK(strftime(b, sizeof b, "%A %B %x %X", &t) && !strcmp(b, "Sonntag M\xe4rz 02.03.2003 13:05:09"));   /* in the locale's 1252 (bug: UTF-8) */
    CHECK(strftime(b, sizeof b, "%#x", &t) && !strcmp(b, "Sonntag, 2. M\xe4rz 2003"));
    CHECK(strftime(b, sizeof b, "%c|%#d", &t) && !strcmp(b, "02.03.2003 13:05:09|2"));
    CHECK(wcsftime(w, 128, L"%a %b", &t) && !wcscmp(w, L"So. M\x00e4r"));
    CHECK(strftime(b, 5, "%A", &t) == 0);                              /* too small */
    CHECK(towupper(0x00e9) == 0x00c9 && towlower(0x00c4) == 0x00e4);
    wcscpy(w, L"stra\x00dfe \x00e9t\x00e9"); CHECK(_wcsupr(w) == w && !wcscmp(w, L"STRA\x00dfE \x00c9T\x00c9"));
    CHECK(_wcslwr_s(w, 3) == EINVAL && w[0] == 0);
    {
        char *(CDECL *u_getdays)(void) = (char *(CDECL *)(void))ucrt("_Getdays");
        char *(CDECL *m_getdays)(void) = (char *(CDECL *)(void))crt("_Getdays");
        char *d = u_getdays ? u_getdays() : NULL;
        CHECK(d && strstr(d, ":Sonntag:") && strstr(d, ":Montag")); free(d);
        char *md = m_getdays ? m_getdays() : NULL;
        CHECK(md && strstr(md, ":Sunday:") && !strstr(md, ":Sonntag:")); free(md);   /* Win11 26100 RUN22 FF 2: msvcrt stays "C" */
    }

    /* single categories and the composite name */
    CHECK(!strcmp(setlocale(LC_TIME, "C"), "C") && !strcmp(setlocale(LC_TIME, NULL), "C"));
    strcpy(b, setlocale(LC_ALL, NULL));
    CHECK(!strcmp(b, "LC_COLLATE=German_Germany.1252;LC_CTYPE=German_Germany.1252;LC_MONETARY=German_Germany.1252;LC_NUMERIC=German_Germany.1252;LC_TIME=C"));
    CHECK(setlocale(LC_ALL, "C") && setlocale(LC_ALL, b) && !strcmp(setlocale(LC_NUMERIC, NULL), "German_Germany.1252") && !strcmp(setlocale(LC_TIME, NULL), "C"));
    /* other spellings */
    CHECK(setlocale(LC_ALL, "de-DE") && !strcmp(setlocale(LC_ALL, NULL), "de-DE") && ___lc_codepage_func() == 1252 && MB_CUR_MAX == 1);   /* its ANSI code page (bug: UTF-8) */
    CHECK(setlocale(LC_ALL, "de-DE.utf8") && ___lc_codepage_func() == CP_UTF8 && MB_CUR_MAX == 4);
    /* a tag with a code page other than UTF-8 is refused, and the locale stays (Win11 26100: this very line on x86, own-tests
     * crtext.c:115; sweep221 point.localeconv.ucrtbase.fa-IR.1256 on both) */
    CHECK(!setlocale(LC_ALL, "fr-FR.1252") && !strcmp(setlocale(LC_ALL, NULL), "de-DE.utf8"));
    CHECK(setlocale(LC_ALL, "French_France.1252") && !strcmp(setlocale(LC_ALL, NULL), "French_France.1252"));
    CHECK(setlocale(LC_ALL, "english_united states.1252") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.1252"));
    CHECK(setlocale(LC_ALL, "american") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.1252"));
    CHECK(setlocale(LC_ALL, "deu_deu") && !strcmp(setlocale(LC_ALL, NULL), "German_Germany.1252"));
    CHECK(setlocale(LC_ALL, "") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.1252"));   /* TITANIA_LOCALE=en-US: the ANSI code page */   /* TITANIA_LOCALE=en-US */
    CHECK(setlocale(LC_ALL, ".1252") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.1252"));
    CHECK(_wsetlocale(LC_ALL, L"Swedish_Sweden.1252") && !wcscmp(_wsetlocale(LC_ALL, NULL), L"Swedish_Sweden.1252"));
    /* Swedish: o-umlaut after z, in the code page of the locale (Win11 26100, sweep280 text.*.strcoll.Swedish_Sweden.1252; this line
     * expected the two bytes C3 B6 to be it) */
    CHECK(strcoll("\xf6", "z") == 1 && strcoll("\xc3\xb6", "z") == -1);
    errno = 0;
    CHECK(setlocale(LC_ALL, "Klingon_Qo'noS") == NULL && !strcmp(setlocale(LC_ALL, NULL), "Swedish_Sweden.1252"));
    CHECK(setlocale(LC_ALL, "German_Germany.abc") == NULL && setlocale(99, "C") == NULL);

    /* _locale_t objects with the UCRT layout */
    _locale_t fr = _create_locale(LC_ALL, "French_France.1252");
    CHECK(fr && fr->locinfo->_locale_lc_codepage == 1252 && fr->locinfo->_locale_mb_cur_max == 1 && fr->locinfo->_locale_pctype['A'] & _UPPER);
    if (fr) {
        CHECK(_strtod_l("1,5", NULL, fr) == 1.5 && _atof_l("2,5", fr) == 2.5);
        CHECK(_strcoll_l("\xc3\xa9", "f", fr) < 0 && _wcsicoll_l(L"\x00e9", L"\x00c9", fr) == 0);
        CHECK(_strftime_l(b, sizeof b, "%A %B", &t, fr) && !strcmp(b, "dimanche mars"));
        CHECK(_towupper_l(0x00e9, fr) == 0x00c9);
        _free_locale(fr);
    }
    _locale_t num = _create_locale(LC_NUMERIC, "de-DE");
    CHECK(num && _atof_l("1,5", num) == 1.5);
    if (num) { CHECK(_strcoll_l("a", "B", num) > 0); _free_locale(num); }   /* LC_COLLATE stays "C" */
    CHECK(_create_locale(LC_ALL, "bogus") == NULL && _create_locale(LC_ALL, NULL) == NULL);
    _locale_t cur = _get_current_locale();
    CHECK(cur && !strcmp(cur->locinfo->_locale_lc_codepage == 1252 ? "ok" : "no", "ok"));
    if (cur) _free_locale(cur);

    /* per-thread locales */
    CHECK(setlocale(LC_ALL, "C") != NULL);
    CHECK(_configthreadlocale(_ENABLE_PER_THREAD_LOCALE) == _DISABLE_PER_THREAD_LOCALE);
    CHECK(setlocale(LC_ALL, "German_Germany.1252") && _configthreadlocale(0) == _ENABLE_PER_THREAD_LOCALE);
    int (__cdecl *chv)(int, int) = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "_chvalidator");   /* this thread's locale (bug: the global one) */
    if (chv) {
        int (__cdecl *mcfg)(int) = crt("_configthreadlocale");
        char *(__cdecl *mset)(int, const char *) = crt("setlocale");
        CHECK(!chv(0xE4, _ALPHA));   /* Win11 26100 RUN22 FF 2: ucrtbase!setlocale does not change msvcrt */
        CHECK(mcfg && mset && mcfg(_ENABLE_PER_THREAD_LOCALE) == _DISABLE_PER_THREAD_LOCALE && mset(LC_ALL, "German_Germany.1252"));
        CHECK((chv(0xE4, _ALPHA) & _LOWER) && !chv(0xE4, _DIGIT));
        CHECK(mcfg(_DISABLE_PER_THREAD_LOCALE) == _ENABLE_PER_THREAD_LOCALE && !strcmp(mset(LC_ALL, NULL), "C"));
    }
    HANDLE th = CreateThread(NULL, 0, locale_thread, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    CHECK(thread_saw_c);                                                /* the other thread kept the global "C" */
    CHECK(_configthreadlocale(_DISABLE_PER_THREAD_LOCALE) == _ENABLE_PER_THREAD_LOCALE && !strcmp(setlocale(LC_ALL, NULL), "C"));
    CHECK(_configthreadlocale(7) == -1);
    snprintf(b, sizeof b, "%.1f", 2.5); CHECK(!strcmp(b, "2.5"));
}


/* ---- C99 math variants, inttypes, _s functions, aligned offsets, conio pushback (src/crt_c99.cpp) ---- */
/* an export msvcrt.dll has on i386 only: NULL on x64, where it must be absent */
static void *crt386(const char *n)
{
#ifdef _WIN64
    if (GetProcAddress(LoadLibraryA("msvcrt.dll"), n)) { printf("FAIL: x64 msvcrt.dll exports %s\n", n); fails++; }
    return NULL;
#else
    return crt(n);
#endif
}
static void *ucrt(const char *n)
{
    HMODULE m = GetModuleHandleA("ucrtbase.dll"); if (!m) m = LoadLibraryA("ucrtbase.dll");
    void *p = (void *)GetProcAddress(m, n);
    if (!p) { printf("FAIL missing ucrtbase!%s\n", n); fails++; }
    return p;
}
typedef float (__cdecl *ff_t)(float);
typedef double (__cdecl *dd_t)(double);
static int near_f(double a, double b) { return fabs(a - b) <= 1e-6 * (fabs(b) > 1 ? fabs(b) : 1); }
static void test_c99(void)
{
    int *(__cdecl *err)(void) = (int *(__cdecl *)(void))ucrt("_errno");
    /* float and long double variants */
    ff_t atanhf_ = (ff_t)ucrt("atanhf"), acoshf_ = (ff_t)ucrt("acoshf"), asinhf_ = (ff_t)ucrt("asinhf"), log1pf_ = (ff_t)ucrt("log1pf");
    dd_t expm1l_ = (dd_t)ucrt("expm1l"), lgammal_ = (dd_t)ucrt("lgammal"), log1pl_ = (dd_t)ucrt("log1pl");
    if (atanhf_ && acoshf_ && asinhf_ && log1pf_ && expm1l_ && lgammal_ && log1pl_) {
        CHECK(near_f(atanhf_(0.5f), 0.5493061443) && near_f(acoshf_(2.0f), 1.3169578969) && near_f(asinhf_(1.0f), 0.8813735870));
        CHECK(near_f(log1pf_(1e-7f), 1e-7) && near_f(expm1l_(1e-10), 1e-10) && near_f(lgammal_(10.0), 12.8018274801) && near_f(log1pl_(1.0), 0.6931471806));
        *err() = 0;
        CHECK(isnan(atanhf_(2.0f)) && *err() == EDOM);                    /* outside [-1, 1] */
        *err() = 0;
        CHECK(isnan(acoshf_(0.5f)) && *err() == EDOM);
        *err() = 0;
        CHECK(isinf(log1pl_(-1.0)) && *err() == ERANGE);                  /* pole */
    }
    int (__cdecl *ilogbf_)(float) = (int (__cdecl *)(float))ucrt("ilogbf");
    int (__cdecl *ilogb_)(double) = (int (__cdecl *)(double))ucrt("ilogb");
    if (ilogbf_ && ilogb_) { CHECK(ilogbf_(8.0f) == 3 && ilogb_(0.25) == -2); CHECK(ilogb_(0.0) == FP_ILOGB0); }
    float (__cdecl *nextafterf_)(float, float) = (float (__cdecl *)(float, float))ucrt("nextafterf");
    if (nextafterf_) { CHECK(nextafterf_(1.0f, 2.0f) == 1.0f + FLT_EPSILON && nextafterf_(0.0f, 0.0f) == 0.0f); }
    double (__cdecl *remquol_)(double, double, int *) = (double (__cdecl *)(double, double, int *))ucrt("remquol");
    if (remquol_) { int q = 0; CHECK(remquol_(10.0, 3.0, &q) == 1.0 && (q & 7) == 3); }
    double (__cdecl *nan_)(const char *) = (double (__cdecl *)(const char *))ucrt("nan");
    if (nan_) { CHECK(isnan(nan_("")) && isnan(nan_("123"))); }
    double (__cdecl *scalbln_)(double, long) = (double (__cdecl *)(double, long))ucrt("scalbln");
    if (scalbln_) { CHECK(scalbln_(1.5, 4) == 24.0 && isinf(scalbln_(1.0, 5000))); }
    long long (__cdecl *llroundf_)(float) = (long long (__cdecl *)(float))ucrt("llroundf");
    if (llroundf_) CHECK(llroundf_(2.5f) == 3 && llroundf_(-2.5f) == -3);
#ifdef _WIN64
    int (__cdecl *isnanf_)(float) = (int (__cdecl *)(float))ucrt("_isnanf");
    float (__cdecl *copysignf_)(float, float) = (float (__cdecl *)(float, float))ucrt("_copysignf");
    if (isnanf_ && copysignf_) { CHECK(isnanf_(NAN) && !isnanf_(1.0f) && copysignf_(2.0f, -1.0f) == -2.0f); }
#endif

    /* inttypes and divisions */
    intmax_t (__cdecl *strtoimax_)(const char *, char **, int) = (intmax_t (__cdecl *)(const char *, char **, int))ucrt("strtoimax");
    if (strtoimax_) {
        char *e;
        CHECK(strtoimax_("-9000000000x", &e, 10) == -9000000000LL && *e == 'x');
        *err() = 0;
        CHECK(strtoimax_("99999999999999999999", &e, 10) == INTMAX_MAX && *err() == ERANGE);
    }
    lldiv_t (__cdecl *lldiv_)(long long, long long) = (lldiv_t (__cdecl *)(long long, long long))ucrt("lldiv");
    if (lldiv_) { lldiv_t d = lldiv_(-7, 2); CHECK(d.quot == -3 && d.rem == -1); }
#ifdef __i386__
    /* lldiv/imaxdiv return 16 bytes through a hidden pointer the caller pops (MSVC cdecl); bug: the callee popped it
     * too (GCC's Linux default), so each call moved the caller's esp by 4 */
    for (int i = 0; i < 2; i++) {
        const void *f = ucrt(i ? "imaxdiv" : "lldiv");
        CHECK(f != NULL);
        static const long long cases[][4] = { { -7, 2, -3, -1 }, { LLONG_MAX, 1, LLONG_MAX, 0 }, { LLONG_MIN, 2, LLONG_MIN / 2, 0 },
                                              { 9000000000LL, -7, -1285714285LL, 5 }, { 0, -1, 0, 0 } };
        for (int c = 0; f && c < 5; c++) {
            lldiv_t r = { 99, 99 };
            unsigned a[5] = { (unsigned)(uintptr_t)&r, (unsigned)cases[c][0], (unsigned)((unsigned long long)cases[c][0] >> 32),
                              (unsigned)cases[c][1], (unsigned)((unsigned long long)cases[c][1] >> 32) }, eax = 0;
            CHECK(abi32_esp_drift(f, a, 5, 20, &eax) == 0);
            CHECK(eax == (unsigned)(uintptr_t)&r && r.quot == cases[c][2] && r.rem == cases[c][3]);
        }
    }
#endif
    errno_t (__cdecl *ui64toa_s_)(unsigned long long, char *, size_t, int) = (errno_t (__cdecl *)(unsigned long long, char *, size_t, int))ucrt("_ui64toa_s");
    if (ui64toa_s_) {
        char b[70];
        CHECK(ui64toa_s_(255, b, sizeof b, 2) == 0 && !strcmp(b, "11111111"));
        CHECK(ui64toa_s_(35, b, sizeof b, 36) == 0 && !strcmp(b, "z"));
        CHECK(ui64toa_s_(12345, b, 3, 10) == ERANGE && b[0] == 0);
        CHECK(ui64toa_s_(1, b, sizeof b, 37) == EINVAL);
    }
    errno_t (__cdecl *wmemcpy_s_)(wchar_t *, size_t, const wchar_t *, size_t) = (errno_t (__cdecl *)(wchar_t *, size_t, const wchar_t *, size_t))ucrt("wmemcpy_s");
    if (wmemcpy_s_) {
        wchar_t d[4] = { 1, 1, 1, 1 };
        CHECK(wmemcpy_s_(d, 4, L"abc", 3) == 0 && d[0] == 'a' && d[2] == 'c' && d[3] == 1);
        CHECK(wmemcpy_s_(d, 2, L"abc", 3) == ERANGE && d[0] == 0 && d[1] == 0);
        CHECK(wmemcpy_s_(NULL, 2, L"abc", 1) == EINVAL);
    }

    /* error and time text */
    errno_t (__cdecl *wcserror_s_)(wchar_t *, size_t, int) = (errno_t (__cdecl *)(wchar_t *, size_t, int))ucrt("_wcserror_s");
    if (wcserror_s_) {
        wchar_t b[128], ref[128];
        const wchar_t *m = _wcserror(ENOENT); wcscpy(ref, m);
        CHECK(wcserror_s_(b, 128, ENOENT) == 0 && !wcscmp(b, ref));
        CHECK(wcserror_s_(b, 4, ENOENT) == 0 && wcslen(b) == 3);         /* truncated */
        CHECK(wcserror_s_(NULL, 0, ENOENT) == EINVAL);
    }
    errno_t (__cdecl *ctime64_s_)(char *, size_t, const __time64_t *) = (errno_t (__cdecl *)(char *, size_t, const __time64_t *))ucrt("_ctime64_s");
    if (ctime64_s_) {
        char b[32]; __time64_t t = 86400 * 365LL;
        char *ref = ((char *(__cdecl *)(const __time64_t *))ucrt("_ctime64"))(&t);
        CHECK(ctime64_s_(b, sizeof b, &t) == 0 && ref && !strcmp(b, ref) && b[8] == ' ' && strlen(b) == 25 && b[24] == '\n');   /* "Jan  1" in ucrtbase.dll (sweep369 text.ucrtbase.day._ctime64 and _ctime64_s) */
        CHECK(ctime64_s_(b, 10, &t) == EINVAL && b[0] == 0);   /* (sweep324 p3._ctime64_s short) */
        t = -1;
        CHECK(ctime64_s_(b, sizeof b, &t) == EINVAL);
    }
    struct ts32 { int sec; long nsec; } ts;
    int (__cdecl *ts32_)(struct ts32 *, int) = (int (__cdecl *)(struct ts32 *, int))ucrt("_timespec32_get");
    if (ts32_) { CHECK(ts32_(&ts, TIME_UTC) == TIME_UTC && ts.sec > 1700000000 && ts.nsec >= 0 && ts.nsec < 1000000000); CHECK(ts32_(&ts, 2) == 0); }
    struct ts64 { __time64_t tv_sec; long tv_nsec; };
    _Static_assert(sizeof(struct ts64) == 16 && __builtin_offsetof(struct ts64, tv_nsec) == 8, "_timespec64 ABI");
    int (__cdecl *ts64_)(struct ts64 *, int) = (int (__cdecl *)(struct ts64 *, int))ucrt("_timespec64_get");
    if (ts64_) {
        struct ts64 a[2]; memset(a, 0xCC, sizeof a);
        CHECK(ts64_(&a[0], TIME_UTC) == TIME_UTC && a[0].tv_sec > 1700000000 && a[0].tv_nsec >= 0 && a[0].tv_nsec < 1000000000);
        CHECK(a[1].tv_sec == (long long)0xCCCCCCCCCCCCCCCCLL && a[1].tv_nsec == (long)0xCCCCCCCCL);
        CHECK(ts64_(&a[1], TIME_UTC) == TIME_UTC && a[1].tv_sec >= a[0].tv_sec && a[1].tv_nsec >= 0 && a[1].tv_nsec < 1000000000);
        CHECK(ts64_(&a[0], 2) == 0 && ts64_(NULL, TIME_UTC) == 0);
    }

    /* aligned offsets: (p + offset) is aligned; _aligned_free releases it (odd offset leaves p unaligned) */
    void *(__cdecl *aom)(size_t, size_t, size_t) = (void *(__cdecl *)(size_t, size_t, size_t))ucrt("_aligned_offset_malloc");
    void *(__cdecl *aor)(void *, size_t, size_t, size_t) = (void *(__cdecl *)(void *, size_t, size_t, size_t))ucrt("_aligned_offset_realloc");
    void *(__cdecl *aorc)(void *, size_t, size_t, size_t, size_t) = (void *(__cdecl *)(void *, size_t, size_t, size_t, size_t))ucrt("_aligned_offset_recalloc");
    size_t (__cdecl *ams)(void *, size_t, size_t) = (size_t (__cdecl *)(void *, size_t, size_t))ucrt("_aligned_msize");
    if (aom && aor) {
        char *p = aom(100, 64, 8);
        CHECK(p && ((uintptr_t)(p + 8) & 63) == 0);
        if (p) { memset(p, 0x5A, 100); char *q = aor(p, 300, 64, 8); CHECK(q && ((uintptr_t)(q + 8) & 63) == 0 && q[99] == 0x5A); _aligned_free(q ? q : p); }
        p = aom(100, 64, 3);
        CHECK(p && ((uintptr_t)(p + 3) & 63) == 0 && (!ams || ams(p, 64, 3) == 100));
        if (p) { memset(p, 0x3C, 100); char *q = aor(p, 200, 64, 3); CHECK(q && ((uintptr_t)(q + 3) & 63) == 0 && q[99] == 0x3C); _aligned_free(q ? q : p); }
        if (aorc) {
            p = aorc(NULL, 10, 4, 64, 3);
            CHECK(p && ((uintptr_t)(p + 3) & 63) == 0 && p[0] == 0 && p[39] == 0);
            if (p) { memset(p, 0x2B, 40); char *q = aorc(p, 20, 4, 64, 3); CHECK(q && ((uintptr_t)(q + 3) & 63) == 0 && q[39] == 0x2B && q[40] == 0 && q[79] == 0); _aligned_free(q ? q : p); }
        }
        *err() = 0;
        CHECK(aom(100, 48, 0) == NULL && *err() == EINVAL);                /* not a power of two */
        CHECK(aom(16, 64, 16) == NULL);                                    /* offset beyond the block */
        *err() = 0;
        CHECK(aom((size_t)-1 - 8, 16, 0) == NULL && *err() == ENOMEM);      /* the size math would wrap */
    }
    /* unaligned wide strings (packed structs / PIDLs): resolve from msvcrt to bypass inline headers */
    {
        HMODULE m = GetModuleHandleA("msvcrt.dll");
        size_t (__cdecl *p_wcslen)(const WCHAR *) = (size_t (__cdecl *)(const WCHAR *))GetProcAddress(m, "wcslen");
        size_t (__cdecl *p_wcsnlen)(const WCHAR *, size_t) = (size_t (__cdecl *)(const WCHAR *, size_t))GetProcAddress(m, "wcsnlen");
        WCHAR *(__cdecl *p_wcscat)(WCHAR *, const WCHAR *) = (WCHAR *(__cdecl *)(WCHAR *, const WCHAR *))GetProcAddress(m, "wcscat");
        WCHAR *(__cdecl *p_wcsncat)(WCHAR *, const WCHAR *, size_t) = (WCHAR *(__cdecl *)(WCHAR *, const WCHAR *, size_t))GetProcAddress(m, "wcsncat");
        int (__cdecl *p_wcscpy_s)(WCHAR *, size_t, const WCHAR *) = (int (__cdecl *)(WCHAR *, size_t, const WCHAR *))GetProcAddress(m, "wcscpy_s");
        int (__cdecl *p_wcscat_s)(WCHAR *, size_t, const WCHAR *) = (int (__cdecl *)(WCHAR *, size_t, const WCHAR *))GetProcAddress(m, "wcscat_s");
        int (__cdecl *p_wcsncpy_s)(WCHAR *, size_t, const WCHAR *, size_t) = (int (__cdecl *)(WCHAR *, size_t, const WCHAR *, size_t))GetProcAddress(m, "wcsncpy_s");
        int (__cdecl *p_wcsncat_s)(WCHAR *, size_t, const WCHAR *, size_t) = (int (__cdecl *)(WCHAR *, size_t, const WCHAR *, size_t))GetProcAddress(m, "wcsncat_s");
        WCHAR *(__cdecl *p_wcsdup)(const WCHAR *) = (WCHAR *(__cdecl *)(const WCHAR *))GetProcAddress(m, "_wcsdup");
        WCHAR *(__cdecl *p_wcstok_s)(WCHAR *, const WCHAR *, WCHAR **) = (WCHAR *(__cdecl *)(WCHAR *, const WCHAR *, WCHAR **))GetProcAddress(m, "wcstok_s");
        WCHAR *(__cdecl *p_wmemset)(WCHAR *, WCHAR, size_t) = (WCHAR *(__cdecl *)(WCHAR *, WCHAR, size_t))GetProcAddress(m, "wmemset");
        int (__cdecl *p_wmemcmp)(const WCHAR *, const WCHAR *, size_t) = (int (__cdecl *)(const WCHAR *, const WCHAR *, size_t))GetProcAddress(m, "wmemcmp");
        WCHAR *(__cdecl *p_wmemchr)(const WCHAR *, WCHAR, size_t) = (WCHAR *(__cdecl *)(const WCHAR *, WCHAR, size_t))GetProcAddress(m, "wmemchr");
        long (__cdecl *p_wcstol)(const WCHAR *, WCHAR **, int) = (long (__cdecl *)(const WCHAR *, WCHAR **, int))GetProcAddress(m, "wcstol");
        _Alignas(4) unsigned char raw[64], raw2[64];
        WCHAR *u1 = (WCHAR *)(raw + 1), *u2 = (WCHAR *)(raw2 + 1);
        CHECK(((uintptr_t)u1 & 1) == 1 && ((uintptr_t)u2 & 1) == 1);
        static const WCHAR sample[] = L"Hello", suffix[] = L", World", num[] = L" -42";
        memcpy(u1, sample, sizeof sample);
        memcpy(u2, suffix, sizeof suffix);
        CHECK(wcscmp(u1, L"Hello") == 0 && _wcsicmp(u1, L"hello") == 0);
        if (p_wcslen) CHECK(p_wcslen(u1) == 5);
        if (p_wcsnlen) CHECK(p_wcsnlen(u1, 3) == 3 && p_wcsnlen(u1, 10) == 5);
        if (p_wcscat) CHECK(p_wcscat(u1, u2) == u1 && wcscmp(u1, L"Hello, World") == 0);
        if (p_wcsncat) CHECK(p_wcsncat(u1, u2, 2) == u1 && wcscmp(u1, L"Hello, World, ") == 0);
        if (p_wcsdup) { WCHAR *dup = p_wcsdup(u1); CHECK(dup && wcscmp(dup, L"Hello, World, ") == 0); free(dup); }
        if (p_wcscpy_s && p_wcscat_s && p_wcsncpy_s && p_wcsncat_s) {
            CHECK(p_wcscpy_s(u1, 20, u2) == 0 && wcscmp(u1, L", World") == 0);
            CHECK(p_wcscat_s(u1, 20, L"!") == 0 && wcscmp(u1, L", World!") == 0);
            CHECK(p_wcsncpy_s(u1, 20, u2, 4) == 0 && wcscmp(u1, L", Wo") == 0);
            CHECK(p_wcsncat_s(u1, 20, u2 + 4, 3) == 0 && wcscmp(u1, L", World") == 0);
        }
        if (p_wcstok_s) {
            static const WCHAR tok[] = L"a;b", sep[] = L";";
            memcpy(u1, tok, sizeof tok); memcpy(u2, sep, sizeof sep);
            WCHAR *ctx = NULL;
            WCHAR *t1 = p_wcstok_s(u1, u2, &ctx), *t2 = p_wcstok_s(NULL, u2, &ctx), *t3 = p_wcstok_s(NULL, u2, &ctx);
            CHECK(t1 == u1 && wcscmp(t1, L"a") == 0 && t2 && wcscmp(t2, L"b") == 0 && t3 == NULL);
        }
        if (p_wmemset && p_wmemcmp && p_wmemchr) {
            CHECK(p_wmemset(u1, L'Z', 4) == u1);
            CHECK(p_wmemset(u2, L'Z', 4) == u2);
            CHECK(p_wmemcmp(u1, u2, 4) == 0);
            WCHAR x = L'X'; memcpy(raw + 1 + 4, &x, 2);
            CHECK(p_wmemcmp(u1, u2, 4) < 0);
            CHECK(p_wmemchr(u1, L'X', 4) == u1 + 2 && p_wmemchr(u1, L'Y', 4) == NULL);
        }
        if (p_wcstol) {
            memcpy(u1, num, sizeof num);
            WCHAR *ep = NULL;
            CHECK(p_wcstol(u1, &ep, 10) == -42 && ep == u1 + 4);
        }
    }
    int (__cdecl *heapmin_)(void) = (int (__cdecl *)(void))ucrt("_heapmin");
    if (heapmin_) CHECK(heapmin_() == 0);

    /* conio pushback: one character, read back by _getch/_getwch without touching the terminal */
    int (__cdecl *ungetch_)(int) = (int (__cdecl *)(int))ucrt("_ungetch");
    int (__cdecl *getch_)(void) = (int (__cdecl *)(void))ucrt("_getch");
    int (__cdecl *kbhit_)(void) = (int (__cdecl *)(void))ucrt("_kbhit");
    wint_t (__cdecl *ungetwch_)(wint_t) = (wint_t (__cdecl *)(wint_t))ucrt("_ungetwch");
    wint_t (__cdecl *getwch_)(void) = (wint_t (__cdecl *)(void))ucrt("_getwch");
    if (ungetch_ && getch_ && kbhit_ && ungetwch_ && getwch_) {
        CHECK(ungetch_('q') == 'q' && kbhit_() == 1);
        CHECK(ungetch_('r') == EOF);                                        /* only one */
        CHECK(getch_() == 'q');
        CHECK(ungetwch_(0x20AC) == 0x20AC && getwch_() == 0x20AC);
        CHECK(ungetwch_(WEOF) == WEOF);
    }
    /* the UCRT's _o_ names are the plain functions */
    void *(__cdecl *o_malloc)(size_t) = (void *(__cdecl *)(size_t))ucrt("_o_malloc");
    void (__cdecl *o_free)(void *) = (void (__cdecl *)(void *))ucrt("_o_free");
    if (o_malloc && o_free) { void *p = o_malloc(10); CHECK(p != NULL); free(p); p = malloc(5); o_free(p); }
    CHECK(GetProcAddress(GetModuleHandleA("ucrtbase.dll"), "_o_no_such_function") == NULL);
}
/* ---- text mode and the stream layer (src/msvcrt_io.cpp) ---- */
typedef struct { char *_ptr; int _cnt; char *_base; int _flag; int _file; int _charbuf; int _bufsiz; char *_tmpfname; } MSFILE;   /* msvcrt.dll's FILE */
typedef struct { HANDLE handle; unsigned char wxflag; char lookahead[3]; int exflag; CRITICAL_SECTION crit; } MSIOINFO;      /* msvcrt.dll's ioinfo */
static size_t file_bytes(const char *name, unsigned char *buf, size_t n)
{
    HANDLE h = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    if (h == INVALID_HANDLE_VALUE) return (size_t)-1;
    ReadFile(h, buf, (DWORD)n, &got, NULL);
    CloseHandle(h);
    return got;
}
static void put_bytes(const char *name, const void *p, DWORD n)
{
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    WriteFile(h, p, n, &done, NULL);
    CloseHandle(h);
}
static volatile LONG stream_ready;
static FILE *shared_stream;
static DWORD WINAPI stream_writer(void *p)
{
    int c = (int)(INT_PTR)p;
    InterlockedIncrement(&stream_ready);
    while (stream_ready < 2) Sleep(0);
    for (int i = 0; i < 20000; i++) fputc(c, shared_stream);
    return 0;
}
/* ---- review fixes of the descriptor/stream layer (src/msvcrt_io.cpp) ---- */
static int late_fd;
static const char *late_bytes;
static int late_len;
static HANDLE late_thread;
static DWORD WINAPI late_writer(void *p) { (void)p; Sleep(300); _write(late_fd, late_bytes, late_len); _close(late_fd); return 0; }
/* write the second half of a pipe's input after the reader has blocked on the first, then close the pipe */
static void pipe_split(int fds[2], const char *first, int n1, const char *second, int n2)
{
    _write(fds[1], first, n1);
    late_fd = fds[1]; late_bytes = second; late_len = n2;
    late_thread = CreateThread(NULL, 0, late_writer, NULL, 0, NULL);
}
static void pipe_done(int fd) { WaitForSingleObject(late_thread, INFINITE); CloseHandle(late_thread); _close(fd); }
static int read_all(int fd, void *buf, int cap)
{
    int tot = 0;
    for (int i = 0; i < 8 && tot < cap; i++) { int r = _read(fd, (char *)buf + tot, (unsigned)(cap - tot)); if (r <= 0) break; tot += r; }
    return tot;
}
static DWORD WINAPI flushall_thread(void *p) { (void)p; _flushall(); return 0; }
/* the child of the lock-order test: holding stdout's lock, its descriptor's lock is created while
 * another thread holds the files lock and waits for stdout */
static int lockorder_child(void)
{
    _lock_file(stdout);
    HANDLE t = CreateThread(NULL, 0, flushall_thread, NULL, 0, NULL);
    Sleep(300);                                  /* _flushall now holds the files lock, waiting for stdout */
    fputs("x", stdout);
    fflush(stdout);                              /* the first use of descriptor 1 in this process */
    _unlock_file(stdout);
    return WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 ? 0 : 3;
}
static void test_io_review(const char *self)
{
    char line[64];
    wchar_t wl[64];
    unsigned char b[64];

    /* bug: clearerr left the descriptor's end-of-file flag set, so a reader that followed a growing
     * file read nothing new until it seeked */
    FILE *w = fopen("grow.txt", "wb");
    CHECK(w && fputs("one\n", w) >= 0 && fflush(w) == 0);
    FILE *r = fopen("grow.txt", "r");
    CHECK(r && fgets(line, sizeof line, r) && !strcmp(line, "one\n"));
    CHECK(!fgets(line, sizeof line, r) && feof(r));
    CHECK(fputs("two\n", w) >= 0 && fflush(w) == 0);
    clearerr(r);
    CHECK(!feof(r) && fgets(line, sizeof line, r) && !strcmp(line, "two\n"));
    CHECK(!fgets(line, sizeof line, r) && feof(r));                                      /* nothing new: EOF again */
    CHECK(fputs("three\n", w) >= 0 && fflush(w) == 0);
    CHECK(clearerr_s(r) == 0 && !feof(r) && fgets(line, sizeof line, r) && !strcmp(line, "three\n"));
    fclose(r); fclose(w);
    remove("grow.txt");
    /* the same after Ctrl-Z on a text pipe (stdin after Ctrl-Z) */
    int fds[2];
    CHECK(_pipe(fds, 256, _O_TEXT) == 0);
    FILE *in = _fdopen(fds[0], "r");
    CHECK(in && _write(fds[1], "a\x1a", 2) == 2);
    CHECK(fgetc(in) == 'a' && fgetc(in) == EOF && feof(in));
    CHECK(_write(fds[1], "b", 1) == 1);
    clearerr(in);
    CHECK(fgetc(in) == 'b');
    fclose(in); _close(fds[1]);
    errno = 0;
    CHECK(clearerr_s(NULL) == EINVAL && errno == EINVAL);
    errno = 0;
    clearerr(NULL);
    CHECK(errno == EINVAL);

    /* bug: ftell in ccs=UTF-8 counted the UTF-16 buffer as bytes (5 instead of 11) */
    put_bytes("u8.txt", "\xef\xbb\xbfh\xc3\xa9llo\r\n\xf0\x9f\x98\x80x\r\n\xff\r\r\nend", 3 + 8 + 7 + 1 + 3 + 3);
    FILE *f = _wfopen(L"u8.txt", L"r,ccs=UTF-8");
    CHECK(f && fgetws(wl, 64, f) && !wcscmp(wl, L"h\x00e9llo\n") && ftell(f) == 11);
    CHECK(fgetws(wl, 64, f) && !wcscmp(wl, L"\xd83d\xde00x\n") && ftell(f) == 18);       /* outside the BMP: 4 bytes */
    CHECK(fgetwc(f) == 0xfffd && ftell(f) == 19);                                        /* an invalid byte is one character */
    CHECK(fgetwc(f) == '\r' && ftell(f) == 20 && fgetwc(f) == '\n' && ftell(f) == 22);   /* "\r\r\n": a lone CR, then CRLF */
    CHECK(fseek(f, 11, SEEK_SET) == 0 && fgetws(wl, 64, f) && !wcscmp(wl, L"\xd83d\xde00x\n"));
    CHECK(fgetws(wl, 64, f) && ftell(f) == 22 && fgetws(wl, 64, f) && !wcscmp(wl, L"end") && ftell(f) == 25);
    fclose(f);
    /* over several buffers, with two-byte characters across the read boundaries */
    {
        static char big[3 + 2 * (1500 * 2 + 2)];
        size_t n = 3;
        memcpy(big, "\xef\xbb\xbf", 3);
        for (int line_no = 0; line_no < 2; line_no++) {
            for (int k = 0; k < 1500; k++) { big[n++] = (char)0xc3; big[n++] = (char)0xa9; }
            big[n++] = '\r'; big[n++] = '\n';
        }
        put_bytes("u8.txt", big, (DWORD)n);
        f = _wfopen(L"u8.txt", L"r,ccs=UTF-8");
        int ok = f != NULL;
        for (int k = 1; ok && k <= 3002; k++) {
            wint_t c = fgetwc(f);
            ok = c == (k % 1501 == 0 ? L'\n' : 0xe9);
            long want = 3 + 2L * k;   /* "\xc3\xa9" and "\r\n" are two bytes each */
            if (ok && (k % 97 == 0 || k == 1024 || k == 1025 || k == 1501 || k == 2048 || k == 3002)) ok = ftell(f) == want;
            if (!ok) printf("ccs=UTF-8 big file: character %d\n", k);
        }
        CHECK(ok);
        CHECK(f && fseek(f, 3 + 2 * 1000, SEEK_SET) == 0 && fgetwc(f) == 0xe9 && ftell(f) == 3 + 2 * 1001);
        if (f) fclose(f);
    }
    /* writing: the UTF-16 buffer counted as the UTF-8 bytes it becomes */
    f = _wfopen(L"u8.txt", L"w,ccs=UTF-8");
    CHECK(f && fputws(L"\x00e9\n\xd83d\xde00", f) >= 0 && ftell(f) == 3 + 2 + 2 + 4);
    fclose(f);
    CHECK(file_bytes("u8.txt", b, sizeof b) == 11);
    remove("u8.txt");
    /* bug: ccs=UTF-16LE counted '\n' bytes, not characters (odd offsets; U+010A counted as a newline) */
    f = _wfopen(L"u16.txt", L"w,ccs=UTF-16LE");
    CHECK(f && fputws(L"a\nb\n", f) >= 0 && ftell(f) == 14);
    CHECK(fputwc(0x010a, f) == 0x010a && ftell(f) == 16);
    fclose(f);
    CHECK(file_bytes("u16.txt", b, sizeof b) == 16);
    f = _wfopen(L"u16.txt", L"w,ccs=UTF-16LE");
    CHECK(f && fputws(L"h\x00e9llo\nworld\n", f) >= 0);
    fclose(f);
    f = _wfopen(L"u16.txt", L"r,ccs=UTF-16LE");
    long pos = -1;
    CHECK(f && fgetws(wl, 64, f) && (pos = ftell(f)) == 16);
    CHECK(fseek(f, pos, SEEK_SET) == 0 && fgetws(wl, 64, f) && !wcscmp(wl, L"world\n"));
    fclose(f);
    remove("u16.txt");
    errno = 0;
    CHECK(ftell(NULL) == -1 && errno == EINVAL);

    /* bug: __pioinfo[0] was a static array, so _msize(__pioinfo[0]) (how Python 2.7/3.3/3.4 size an
     * ioinfo) was 0 and every descriptor looked bad */
    {
        const char *dlls[] = { "msvcrt.dll", "ucrtbase.dll" };
        int dups[40], nd = 0;
        while (nd < 40 && (dups[nd] = _dup(0)) >= 0 && dups[nd] < 33) nd++;           /* reach the second block */
        if (nd < 40 && dups[nd] >= 0) nd++;
        for (int k = 0; k < 2; k++) {
            HMODULE m = LoadLibraryA(dlls[k]);
            MSIOINFO **pi = m ? (MSIOINFO **)GetProcAddress(m, "__pioinfo") : NULL;
            size_t (__cdecl *msize)(void *) = m ? (size_t (__cdecl *)(void *))GetProcAddress(m, "_msize") : NULL;
            CHECK(pi && msize);
            if (!pi || !msize) continue;
            CHECK(msize(pi[0]) == 32 * sizeof(MSIOINFO));
            CHECK(pi[1] && msize(pi[1]) == 32 * sizeof(MSIOINFO));
            CHECK((intptr_t)pi[0][0].handle == _get_osfhandle(0));
        }
        while (nd > 0) _close(dups[--nd]);
    }

    /* bug: _O_U8TEXT on a pipe lost a "\r\n" split over two reads ('\n' in lookahead[0] means empty) */
    CHECK(_pipe(fds, 4096, _O_BINARY) == 0);
    pipe_split(fds, "a\r", 2, "\nb", 2);
    CHECK(_setmode(fds[0], _O_U8TEXT) == _O_BINARY);
    memset(wl, 0, sizeof wl);
    CHECK(read_all(fds[0], wl, 64) == 6 && !memcmp(wl, L"a\nb", 6));
    pipe_done(fds[0]);
    CHECK(_pipe(fds, 4096, _O_BINARY) == 0);
    pipe_split(fds, "a\r", 2, "xb", 2);                                                   /* a lone CR stays */
    CHECK(_setmode(fds[0], _O_U8TEXT) == _O_BINARY);
    CHECK(read_all(fds[0], wl, 64) == 8 && !memcmp(wl, L"a\rxb", 8));
    pipe_done(fds[0]);
    /* bug: a read of under 4 bytes ending in a cut character went out as U+FFFD (the look-back wrapped) */
    CHECK(_pipe(fds, 4096, _O_BINARY) == 0);
    pipe_split(fds, "a\xe2\x82", 3, "\xac", 1);
    CHECK(_setmode(fds[0], _O_U8TEXT) == _O_BINARY);
    CHECK(read_all(fds[0], wl, 64) == 4 && wl[0] == 'a' && wl[1] == 0x20ac);
    pipe_done(fds[0]);
    /* the same lookahead in _O_U16TEXT: U+010A starts with the byte 0x0a */
    CHECK(_pipe(fds, 4096, _O_BINARY) == 0);
    pipe_split(fds, "a\0\r\0", 4, "\x0a\x01" "b\0", 4);
    CHECK(_setmode(fds[0], _O_U16TEXT) == _O_BINARY);
    CHECK(read_all(fds[0], wl, 64) == 8 && wl[0] == 'a' && wl[1] == '\r' && wl[2] == 0x010a && wl[3] == 'b');
    pipe_done(fds[0]);

    /* _O_U8TEXT _read reads count/2 bytes but at least 4, as msvcrt.dll and the UCRT: text that then does not
     * fit is -1/EINVAL (Wine's msvcrt file.c; bug: Titania read one character alone) */
    put_bytes("u8s.txt", "\xf0\x9f\x98\x80X\xf0\x9f\x98\x80", 9);
    int fd = _open("u8s.txt", _O_RDONLY | _O_U8TEXT);
    wchar_t wc[4] = { 0 };
    errno = 0;
    CHECK(fd >= 0 && _read(fd, wc, 2) == -1 && errno == EINVAL);
    CHECK(_lseek(fd, 4, SEEK_SET) == 4 && _read(fd, wc, 2) == 2 && wc[0] == 'X' && _tell(fd) == 5);   /* a cut character waits */
    CHECK(_read(fd, wc, 4) == 4 && wc[0] == 0xd83d && wc[1] == 0xde00);                  /* room for both: one read */
    CHECK(_read(fd, wc, 2) == 0 && _eof(fd) == 1);
    errno = 0;
    CHECK(_lseek(fd, 0, SEEK_SET) == 0 && _read(fd, wc, 1) == -1 && errno == EINVAL);    /* half a UTF-16 unit */
    CHECK(_read(fd, wc, 0) == 0);
    CHECK(_read(fd, wc, 4) == 4 && wc[0] == 0xd83d && _setmode(fd, _O_BINARY) == _O_U8TEXT);   /* sweep396 wide.*.ucrtbase._open_with_40000 */
    CHECK(_read(fd, b, 4) == 4 && !memcmp(b, "X\xf0\x9f\x98", 4));
    _close(fd);
    remove("u8s.txt");

    /* append: ftell counts from the end before and after the buffer is written (the seek before a
     * flush is _write's alone now) */
    put_bytes("app.txt", "123", 3);
    f = fopen("app.txt", "ab");
    CHECK(f && fputc('x', f) == 'x' && ftell(f) == 4);
    for (int k = 0; k < 5000; k++) fputc('y', f);
    CHECK(ftell(f) == 5004);
    fclose(f);
    {
        static unsigned char app[6000];
        CHECK(file_bytes("app.txt", app, sizeof app) == 5004 && !memcmp(app, "123x", 4) && app[5003] == 'y');
    }
    remove("app.txt");

    /* bug (lock order): a descriptor's lock was created under the files lock while its stream's lock
     * was held; _flushall takes them the other way round. The child deadlocked. */
    {
        int saved = _dup(1), out = _open("lock.txt", _O_CREAT | _O_TRUNC | _O_WRONLY | _O_BINARY, _S_IREAD | _S_IWRITE);
        fflush(stdout);
        CHECK(saved >= 0 && out >= 0 && _dup2(out, 1) == 0);
        intptr_t h = _spawnl(_P_NOWAIT, self, self, "lockorder", NULL);
        _dup2(saved, 1); _close(saved); _close(out);
        CHECK(h != -1);
        if (h != -1) {
            DWORD code = 99;
            if (WaitForSingleObject((HANDLE)h, 20000) != WAIT_OBJECT_0) { printf("lock-order child hangs\n"); TerminateProcess((HANDLE)h, 1); }
            CHECK(GetExitCodeProcess((HANDLE)h, &code) && code == 0);
            CloseHandle((HANDLE)h);
        }
        CHECK(file_bytes("lock.txt", b, sizeof b) == 1 && b[0] == 'x');
        remove("lock.txt");
    }
}
/* descriptors a child inherits (STARTUPINFO.lpReserved2): at the same numbers, sharing the file pointer;
 * _O_NOINHERIT ones stay behind (bug: the child crashed setting them up before its first thread was
 * a Windows thread) */
/* ---- share modes of the CRT's opens (review K2.7): fopen/_open/_sopen/_fsopen and their wide forms go
 * through CreateFile's share checks (src/share.cpp), in msvcrt and the UCRT alike; fopen shares read and
 * write (_SH_DENYNO), fopen_s denies writing (_SH_SECURE), _O_TEMPORARY opens with DELETE access. A
 * sharing violation is EACCES. ---- */
typedef void *(__cdecl *fopen_t)(const char *, const char *);
typedef void *(__cdecl *wfopen_t)(const wchar_t *, const wchar_t *);
typedef void *(__cdecl *fsopen_t)(const char *, const char *, int);
typedef void *(__cdecl *wfsopen_t)(const wchar_t *, const wchar_t *, int);
typedef int (__cdecl *fopen_s_t)(void **, const char *, const char *);
typedef int (__cdecl *fclose_t)(void *);
typedef int (__cdecl *open_t)(const char *, int, ...);
typedef int (__cdecl *wopen_t)(const wchar_t *, int, ...);
typedef int (__cdecl *sopen_t)(const char *, int, int, ...);
typedef int (__cdecl *wsopen_t)(const wchar_t *, int, int, ...);
typedef int (__cdecl *sopen_s_t)(int *, const char *, int, int, int);
typedef int (__cdecl *wsopen_s_t)(int *, const wchar_t *, int, int, int);
typedef int (__cdecl *close_t)(int);
typedef int *(__cdecl *errno_t_)(void);
/* what a plain CreateFile of the file gets: 0 or the error */
static DWORD cf(const char *path, DWORD access, DWORD share)
{
    HANDLE h = CreateFileA(path, access, share, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    CloseHandle(h);
    return 0;
}
static int share_child(const char *path)   /* another process: a write open that shares everything */
{
    return (int)cf(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
}
static void test_crt_share_one(void *(*get)(const char *), const char *name, const char *self)
{
    fopen_t fopen_ = get("fopen"); wfopen_t wfopen_ = get("_wfopen"); fsopen_t fsopen_ = get("_fsopen"); wfsopen_t wfsopen_ = get("_wfsopen");
    fopen_s_t fopen_s_ = get("fopen_s"); fclose_t fclose_ = get("fclose"); open_t open_ = get("_open"); wopen_t wopen_ = get("_wopen");
    sopen_t sopen_ = get("_sopen"); wsopen_t wsopen_ = get("_wsopen"); sopen_s_t sopen_s_ = get("_sopen_s"); wsopen_s_t wsopen_s_ = get("_wsopen_s");
    close_t close_ = get("_close"); errno_t_ err = get("_errno");
    if (!fopen_ || !wfopen_ || !fsopen_ || !wfsopen_ || !fopen_s_ || !fclose_ || !open_ || !wopen_ || !sopen_ || !wsopen_ || !sopen_s_ || !wsopen_s_ || !close_ || !err) return;
    const char *p = "crtshare.txt"; const wchar_t *wp = L"crtshare.txt";
    const DWORD RW = FILE_SHARE_READ | FILE_SHARE_WRITE, ALL = RW | FILE_SHARE_DELETE, SV = ERROR_SHARING_VIOLATION;
    void *f, *g; int fd, fd2;
    DeleteFileA(p);
    printf("crt share: %s\n", name);

    /* fopen shares read and write (not delete); its open blocks one that shares nothing */
    f = fopen_(p, "w");
    CHECK(f != NULL);
    CHECK(cf(p, GENERIC_READ, 0) == SV);                 /* the other open must share fopen's write access */
    CHECK(cf(p, GENERIC_READ, RW) == 0);
    CHECK(cf(p, DELETE, ALL) == SV);                      /* fopen does not share delete */
    g = fopen_(p, "r");                                   /* two fopens share */
    CHECK(g != NULL);
    if (g) fclose_(g);
    if (f) fclose_(f);
    CHECK(cf(p, GENERIC_READ, 0) == 0);                   /* closed: nothing left */

    /* the reverse: a CreateFile that shares nothing makes every CRT open fail with EACCES */
    {
        HANDLE h = CreateFileA(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE);
        *err() = 0; CHECK(fopen_(p, "r") == NULL && *err() == EACCES);
        *err() = 0; CHECK(wfopen_(wp, L"r") == NULL && *err() == EACCES);
        *err() = 0; CHECK(open_(p, _O_RDONLY) == -1 && *err() == EACCES);
        *err() = 0; CHECK(wopen_(wp, _O_RDONLY) == -1 && *err() == EACCES);
        fd = 99; CHECK(sopen_s_(&fd, p, _O_RDONLY, _SH_DENYNO, 0) == EACCES && fd == -1);
        fd = 99; CHECK(wsopen_s_(&fd, wp, _O_RDONLY, _SH_DENYNO, 0) == EACCES && fd == -1);
        CloseHandle(h);
    }

    /* _sopen's share flags */
    fd = sopen_(p, _O_RDONLY, _SH_DENYWR);
    CHECK(fd >= 0);
    CHECK(cf(p, GENERIC_READ, ALL) == 0);                 /* reading is shared */
    CHECK(cf(p, GENERIC_WRITE, ALL) == SV);               /* writing is denied */
    *err() = 0; CHECK(fopen_(p, "r+") == NULL && *err() == EACCES);
    g = fopen_(p, "r"); CHECK(g != NULL); if (g) fclose_(g);
    *err() = 0; CHECK(sopen_(p, _O_RDONLY, _SH_DENYRD) == -1 && *err() == EACCES);   /* it reads: a DENYRD open conflicts */
    close_(fd);
    fd = wsopen_(wp, _O_RDWR, _SH_DENYRD);
    CHECK(fd >= 0);
    CHECK(cf(p, GENERIC_READ, ALL) == SV && cf(p, GENERIC_WRITE, ALL) == 0);
    close_(fd);
    fd = sopen_(p, _O_RDWR, _SH_DENYRW);
    CHECK(fd >= 0);
    CHECK(cf(p, GENERIC_READ, ALL) == SV && cf(p, GENERIC_WRITE, ALL) == SV && cf(p, FILE_READ_ATTRIBUTES, 0) == 0);   /* no data access: unchecked */
    *err() = 0; CHECK(open_(p, _O_RDONLY) == -1 && *err() == EACCES);
    close_(fd);
    fd = 99; CHECK(sopen_s_(&fd, p, _O_RDONLY, 0x77, 0) == EINVAL && fd == -1);   /* not a share flag */

    /* _fsopen / _wfsopen; fopen_s denies writing for a read open and everything for a write open (_SH_SECURE) */
    f = fsopen_(p, "r", _SH_DENYRW);
    CHECK(f != NULL && cf(p, GENERIC_READ, ALL) == SV);
    if (f) fclose_(f);
    f = wfsopen_(wp, L"r", _SH_DENYNO);
    CHECK(f != NULL && cf(p, GENERIC_WRITE, ALL) == 0);
    if (f) fclose_(f);
    f = NULL; CHECK(fopen_s_(&f, p, "r") == 0 && f);
    CHECK(cf(p, GENERIC_READ, ALL) == 0 && cf(p, GENERIC_WRITE, ALL) == SV);
    if (f) fclose_(f);
    f = NULL; CHECK(fopen_s_(&f, p, "a") == 0 && f);
    CHECK(cf(p, GENERIC_READ, ALL) == SV);
    if (f) fclose_(f);

    /* another process sees the CRT's share mode */
    f = fsopen_(p, "r", _SH_DENYWR);
    CHECK(f != NULL);
    CHECK(_spawnl(_P_WAIT, self, self, "sharechild", p, NULL) == (intptr_t)SV);
    if (f) fclose_(f);
    CHECK(_spawnl(_P_WAIT, self, self, "sharechild", p, NULL) == 0);

    /* _O_TEMPORARY: DELETE access and FILE_SHARE_DELETE; the file goes with the last handle */
    DeleteFileA(p);
    fd = open_(p, _O_CREAT | _O_RDWR | _O_TEMPORARY, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 0);
    CHECK(cf(p, GENERIC_READ, RW) == SV);                 /* must share the temporary open's delete access */
    HANDLE h = CreateFileA(p, GENERIC_READ, ALL, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    fd2 = sopen_(p, _O_RDONLY, _SH_DENYNO);              /* a CRT open without FILE_SHARE_DELETE: violation */
    CHECK(fd2 == -1 && *err() == EACCES);
    close_(fd);
    CloseHandle(h);
    CHECK(GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
    DeleteFileA(p);
}
static void *msvcrt_get(const char *n) { return crt(n); }
static void test_crt_share(const char *self)
{
    test_crt_share_one(msvcrt_get, "msvcrt", self);
    test_crt_share_one(ucrt, "ucrtbase", self);
}
static void test_inherit(const char *self)
{
    char num[16];
    int fd = _open("inh.txt", _O_CREAT | _O_TRUNC | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
    int no = _open("inh2.txt", _O_CREAT | _O_TRUNC | _O_RDWR | _O_BINARY | _O_NOINHERIT, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 3 && no > fd);
    sprintf(num, "%d", fd);
    CHECK(_spawnl(_P_WAIT, self, self, "inherit", num, NULL) == 0);
    CHECK(_tell(fd) == 7);
    sprintf(num, "%d", no);
    CHECK(_spawnl(_P_WAIT, self, self, "inherit", num, NULL) == 9);                     /* EBADF in the child */
    CHECK(_tell(no) == 0);
    _close(fd); _close(no);
    remove("inh.txt"); remove("inh2.txt");
}
static void test_textmode(void)
{
    unsigned char b[64];
    char line[64];
    wchar_t wl[32];

    /* fopen's default is text: "\n" goes out as "\r\n", ftell counts the file's bytes */
    FILE *f = fopen("tm.txt", "w");
    CHECK(f != NULL);
    CHECK(fputs("a\nbc\n", f) >= 0 && ftell(f) == 7);
    CHECK(fprintf(f, "%d\n", 7) == 2);
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 10 && !memcmp(b, "a\r\nbc\r\n7\r\n", 10));
    /* reading in text mode: CRLF -> LF, positions in file bytes, seek back and read again */
    f = fopen("tm.txt", "r");
    CHECK(f && fgets(line, sizeof line, f) && !strcmp(line, "a\n") && ftell(f) == 3);
    long pos = ftell(f);
    CHECK(fgetc(f) == 'b' && ungetc('B', f) == 'B' && fgetc(f) == 'B' && fgetc(f) == 'c' && fgetc(f) == '\n');
    CHECK(fseek(f, pos, SEEK_SET) == 0 && fgets(line, sizeof line, f) && !strcmp(line, "bc\n") && ftell(f) == 7);
    fpos_t fp;
    CHECK(fgetpos(f, &fp) == 0 && fp == 7 && fgets(line, sizeof line, f) && !strcmp(line, "7\n"));
    CHECK(fgetc(f) == EOF && feof(f) && !ferror(f));
    CHECK(fsetpos(f, &fp) == 0 && !feof(f) && fgetc(f) == '7');
    fclose(f);
    /* binary mode keeps the bytes */
    f = fopen("tm.txt", "rb");
    CHECK(f && fread(line, 1, sizeof line, f) == 10 && !memcmp(line, "a\r\nbc\r\n7\r\n", 10));
    fclose(f);
    /* Ctrl-Z ends text input; a lone CR stays; CR CR LF is CR LF */
    put_bytes("tm.txt", "x\ry\r\r\nz\x1a" "after", 13);
    f = fopen("tm.txt", "rt");
    CHECK(f && fread(line, 1, sizeof line, f) == 6 && !memcmp(line, "x\ry\r\nz", 6) && feof(f));
    fclose(f);
    f = fopen("tm.txt", "rb");
    CHECK(f && fread(line, 1, sizeof line, f) == 13);
    fclose(f);
    /* the descriptor functions: _O_TEXT translates in _write and _read, _setmode switches */
    int fd = _open("tm.txt", _O_CREAT | _O_TRUNC | _O_RDWR | _O_TEXT, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 0 && _write(fd, "1\n2\n", 4) == 4 && _tell(fd) == 6);
    CHECK(_lseek(fd, 0, SEEK_SET) == 0 && _read(fd, line, sizeof line) == 4 && !memcmp(line, "1\n2\n", 4));
    CHECK(_setmode(fd, _O_BINARY) == _O_TEXT && _lseek(fd, 0, SEEK_SET) == 0 && _read(fd, line, sizeof line) == 6 && !memcmp(line, "1\r\n2\r\n", 6));
    CHECK(_setmode(fd, _O_TEXT) == _O_BINARY && _setmode(fd, _O_U16TEXT) == _O_TEXT && _setmode(fd, _O_TEXT) == _O_WTEXT);
    errno = 0;
    CHECK(_setmode(fd, 0x1234) == -1 && errno == EINVAL);                                  /* not a mode */
    errno = 0;
    CHECK(_setmode(fd, _O_TEXT | _O_BINARY) == -1 && errno == EINVAL);
    CHECK(_setmode(fd, _O_U16TEXT) == _O_TEXT);
    errno = 0;
    CHECK(_write(fd, "abc", 3) == -1 && errno == EINVAL);                                  /* UTF-16 text needs whole characters */
    errno = 0;
    CHECK(_read(fd, line, 3) == -1 && errno == EINVAL);
    _close(fd);
    errno = 0;
    CHECK(_setmode(fd, _O_TEXT) == -1 && errno == EBADF);                                  /* closed */
    errno = 0;
    CHECK(_setmode(-1, _O_TEXT) == -1 && errno == EBADF);
    /* a "\r\n" split by the read size is still one "\n" */
    put_bytes("tm.txt", "ab\r\ncd", 6);
    fd = _open("tm.txt", _O_RDONLY | _O_TEXT);
    CHECK(fd >= 0 && _read(fd, line, 3) == 2 && !memcmp(line, "ab", 2) && _read(fd, line, 3) == 3 && !memcmp(line, "\ncd", 3));
    CHECK(_read(fd, line, 3) == 0 && _eof(fd) == 1);
    _close(fd);

    /* _fmode: the default mode of new descriptors and streams */
    int mode = -1;
    CHECK(_get_fmode(&mode) == 0 && mode == 0);
    CHECK(_set_fmode(_O_BINARY) == 0 && _get_fmode(&mode) == 0 && mode == _O_BINARY);
    f = fopen("tm.txt", "w");
    CHECK(f && fputs("q\n", f) >= 0);
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 2 && !memcmp(b, "q\n", 2));
    CHECK(_set_fmode(_O_TEXT) == 0);
    errno = 0;
    CHECK(_set_fmode(0x1234) == EINVAL && errno == EINVAL && _get_fmode(&mode) == 0 && mode == _O_TEXT);
    CHECK(_get_fmode(NULL) == EINVAL);

    /* ccs=UTF-8: a BOM, UTF-16 in the program, UTF-8 + CRLF in the file */
    f = fopen("tm.txt", "w, ccs=UTF-8");
    CHECK(f && fputws(L"\x00e9t\x00e9\n", f) >= 0 && fputwc(0x20ac, f) == 0x20ac);
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 13 && !memcmp(b, "\xef\xbb\xbf\xc3\xa9t\xc3\xa9\r\n\xe2\x82\xac", 13));
    f = fopen("tm.txt", "r, ccs=UTF-8");
    CHECK(f && fgetws(wl, 32, f) && !wcscmp(wl, L"\x00e9t\x00e9\n") && fgetwc(f) == 0x20ac && fgetwc(f) == WEOF);
    fclose(f);
    /* ccs=UNICODE reads the BOM: this file is UTF-8 */
    f = fopen("tm.txt", "r, ccs=UNICODE");
    CHECK(f && fgetwc(f) == 0xe9);
    fclose(f);
    /* ccs=UTF-16LE: BOM FF FE, CRLF as UTF-16 */
    f = fopen("tm.txt", "w, ccs=UTF-16LE");
    CHECK(f && fwprintf(f, L"%ls\n", L"h\x20ac") == 3);
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 10 && !memcmp(b, "\xff\xfeh\0\xac\x20\r\0\n\0", 10));
    f = fopen("tm.txt", "r, ccs=UNICODE");
    CHECK(f && fgetws(wl, 32, f) && !wcscmp(wl, L"h\x20ac\n"));
    fclose(f);
    /* appending to an existing UTF-16 file writes no second BOM */
    f = fopen("tm.txt", "a, ccs=UTF-16LE");
    CHECK(f && fputwc('!', f) == '!');
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 12 && !memcmp(b + 10, "!\0", 2));
    errno = 0;
    CHECK(fopen("tm.txt", "r, ccs=latin1") == NULL && errno == EINVAL);                    /* unknown encoding */
    errno = 0;
    CHECK(fopen("tm.txt", "r, xyz=UTF-8") == NULL && errno == EINVAL);
    errno = 0;
    CHECK(fopen("tm.txt", "q") == NULL && errno == EINVAL);                                 /* no r/w/a */
    errno = 0;
    CHECK(fopen("tm.txt", NULL) == NULL && errno == EINVAL);
    errno = 0;
    CHECK(fopen(NULL, "r") == NULL && errno == EINVAL);

    /* wide output to a binary stream is raw UTF-16, to an ANSI text stream multibyte (the "C" locale: the byte) */
    f = fopen("tm.txt", "wb");
    CHECK(f && fputws(L"A\n", f) >= 0);
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 4 && !memcmp(b, "A\0\n\0", 4));
    f = fopen("tm.txt", "wt");
    CHECK(f && fwprintf(f, L"\x00fc\n") == 2);
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 3 && !memcmp(b, "\xfc\r\n", 3));

    /* _O_APPEND: every write goes to the end */
    put_bytes("tm.txt", "12", 2);
    fd = _open("tm.txt", _O_WRONLY | _O_APPEND | _O_BINARY);
    CHECK(fd >= 0 && _lseek(fd, 0, SEEK_SET) == 0 && _write(fd, "3", 1) == 1 && _tell(fd) == 3);
    _close(fd);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 3 && !memcmp(b, "123", 3));
    f = fopen("tm.txt", "a+");
    CHECK(f && fgetc(f) == '1' && fseek(f, 0, SEEK_CUR) == 0 && fputs("\n", f) >= 0 && fflush(f) == 0);   /* reading to writing needs a seek */
    fclose(f);
    CHECK(file_bytes("tm.txt", b, sizeof b) == 5 && !memcmp(b, "123\r\n", 5));

    /* printf on a text descriptor (the standard streams are text) */
    int fds[2], saved = _dup(1);
    CHECK(_pipe(fds, 256, _O_BINARY) == 0 && saved >= 0);
    fflush(stdout);
    CHECK(_dup2(fds[1], 1) == 0 && _setmode(1, _O_TEXT) == _O_BINARY);
    printf("hi\n");
    fflush(stdout);
    CHECK(_dup2(saved, 1) == 0);
    _close(saved); _close(fds[1]);
    CHECK(_read(fds[0], line, sizeof line) == 4 && !memcmp(line, "hi\r\n", 4));
    CHECK(_read(fds[0], line, sizeof line) == 0);                                           /* writer closed: EOF */
    _close(fds[0]);
    /* a text-mode pipe: "\r" at the end of one read looks at the next byte, which a pipe keeps for later */
    CHECK(_pipe(fds, 256, _O_TEXT) == 0);
    CHECK(_write(fds[1], "x\n", 2) == 2);
    CHECK(_read(fds[0], line, 8) == 2 && !memcmp(line, "x\n", 2));
    {
        HANDLE w = (HANDLE)_get_osfhandle(fds[1]);
        DWORD done;
        CHECK(WriteFile(w, "a\rbc\r\nd", 7, &done, NULL) && done == 7);
    }
    CHECK(_read(fds[0], line, 2) == 2 && !memcmp(line, "a\r", 2));                       /* "b" waits in the lookahead */
    CHECK(_read(fds[0], line, 3) == 3 && !memcmp(line, "bc\n", 3));                      /* "\r" + "\n" across the boundary */
    CHECK(_read(fds[0], line, 8) == 1 && line[0] == 'd');
    _close(fds[0]); _close(fds[1]);
    errno = 0;
    CHECK(_pipe(NULL, 256, _O_BINARY) == -1 && errno == EINVAL);

    /* misuse of the descriptor functions */
    char c;
    errno = 0;
    CHECK(_read(-1, &c, 1) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_write(12345, "x", 1) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_close(-5) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_lseek(-1, 0, SEEK_SET) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_get_osfhandle(-3) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_dup2(0, -1) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_dup(-1) == -1 && errno == EBADF);
    fd = _open("tm.txt", _O_RDONLY | _O_BINARY);
    errno = 0;
    CHECK(fd >= 0 && _lseek(fd, 0, 7) == -1 && errno == EINVAL);                            /* not a whence */
    errno = 0;
    CHECK(_write(fd, "x", 1) == -1 && errno == EBADF);                                     /* opened for reading */
    errno = 0;
    CHECK(_read(fd, NULL, 4) == -1 && errno == EINVAL);
    CHECK(_read(fd, line, 0) == 0);
    errno = 0;
    CHECK(_read(fd, line, 0x80000000u) == -1 && errno == EINVAL);                         /* more than INT_MAX */
    CHECK(_dup2(fd, fd) == 0 && _tell(fd) == 0);                                           /* onto itself: nothing happens */
    errno = 0;
    CHECK(_chsize_s(fd, -1) == EINVAL);
    CHECK(_close(fd) == 0);
    errno = 0;
    CHECK(_close(fd) == -1 && errno == EBADF);                                              /* twice */
    int fd2 = 77;
    errno = 0;
    CHECK(_sopen_s(&fd2, "tm.txt", _O_RDONLY, 0x1234, 0) == EINVAL && fd2 == -1);           /* not a share mode */
    CHECK(_sopen_s(NULL, "tm.txt", _O_RDONLY, _SH_DENYNO, 0) == EINVAL);
    errno = 0;
    CHECK(_sopen_s(&fd2, "tm.txt", _O_CREAT | _O_RDWR, _SH_DENYNO, 0x7777) == EINVAL);       /* the secure form checks the permissions */
    errno = 0;
    CHECK(_open("no_such_dir\\x", _O_RDONLY) == -1 && errno == ENOENT);
    errno = 0;
    CHECK(_open("tm.txt", _O_CREAT | _O_EXCL | _O_RDWR, _S_IREAD | _S_IWRITE) == -1 && errno == EEXIST);
    /* _open_osfhandle takes the handle; _close closes it */
    HANDLE h = CreateFileA("tm.txt", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    fd = _open_osfhandle((intptr_t)h, _O_RDONLY);
    CHECK(fd >= 0 && (HANDLE)_get_osfhandle(fd) == h && _close(fd) == 0);
    DWORD hflags;
    CHECK(!GetHandleInformation(h, &hflags));
    errno = 0;
    CHECK(_open_osfhandle((intptr_t)h, _O_RDONLY) == -1 && errno == EBADF);                 /* closed handle */
    /* the lowest free number is reused */
    int a1 = _open("tm.txt", _O_RDONLY), a2 = _open("tm.txt", _O_RDONLY);
    CHECK(a1 >= 3 && a2 == a1 + 1 && _close(a1) == 0 && _open("tm.txt", _O_RDONLY) == a1);
    _close(a1); _close(a2);
    /* __pioinfo is msvcrt.dll's table: handle and text flag of each descriptor */
    MSIOINFO **pio = (MSIOINFO **)crt("__pioinfo");
    fd = _open("tm.txt", _O_RDONLY | _O_TEXT);
    if (pio && fd >= 0) {
        MSIOINFO *io = &pio[fd / 32][fd % 32];
        CHECK(io->handle == (HANDLE)_get_osfhandle(fd) && io->wxflag == 0x81);
        _setmode(fd, _O_BINARY);
        CHECK(io->wxflag == 0x01);
        _close(fd);
        CHECK(io->handle == INVALID_HANDLE_VALUE && io->wxflag == 0);
    }

    /* the old msvcrt getc/putc macros: _cnt/_ptr with _filbuf/_flsbuf */
    MSFILE *iob = (MSFILE *)crt("_iob");
    MSFILE *(*ms_fopen)(const char *, const char *) = crt("fopen");
    int (*ms_fclose)(MSFILE *) = crt("fclose");
    int (*ms_filbuf)(MSFILE *) = crt("_filbuf");
    int (*ms_flsbuf)(int, MSFILE *) = crt("_flsbuf");
    MSFILE *(*iob_func)(void) = crt("__iob_func");
    if (iob && ms_fopen && ms_fclose && ms_filbuf && ms_flsbuf && iob_func) {
        CHECK(iob_func() == iob && iob[1]._file == 1 && (iob[1]._flag & 2 /* _IOWRT */) && (iob[0]._flag & 1 /* _IOREAD */));
        MSFILE *m = ms_fopen("tm.txt", "w");
        CHECK(m && m->_file >= 3 && (m->_flag & 2));
        const char *s = "ab\n";
        for (; *s; s++) { if (--m->_cnt >= 0) *m->_ptr++ = *s; else ms_flsbuf(*s, m); }   /* putc as the old header expands it */
        CHECK(m->_base && m->_ptr - m->_base == 3 && m->_bufsiz == 4096);
        CHECK(ms_fclose(m) == 0 && m->_flag == 0);
        CHECK(ms_fclose(m) == EOF);                                                         /* closed: the slot is still memory */
        m = ms_fopen("tm.txt", "r");
        int got[4], k = 0, ch;
        while (k < 4 && (ch = (--m->_cnt >= 0 ? 0xff & *m->_ptr++ : ms_filbuf(m))) != EOF) got[k++] = ch;
        CHECK(k == 3 && got[0] == 'a' && got[1] == 'b' && got[2] == '\n' && (m->_flag & 0x10 /* _IOEOF */));
        ms_fclose(m);
        /* msvcrt.dll refuses "x" itself (sweep369 modes.msvcrt."wx": NULL errno=22 handler=0); the UCRT's fopen refuses an existing file */
        int *ms_err = ((int *(__cdecl *)(void))crt("_errno"))();
        *ms_err = 0;
        MSFILE *mx = ms_fopen("tm.txt", "wx");
        CHECK(mx == NULL && *ms_err == EINVAL);
        if (mx) ms_fclose(mx);
        errno = 0;
        CHECK(fopen("tm.txt", "wx") == NULL && errno == EEXIST);
        errno = 0;
        CHECK(fopen("tm.txt", "ax") == NULL && errno == EINVAL);                            /* "x" needs "w" */
    }

    /* misuse of the stream functions */
    errno = 0;
    CHECK(fgetc(NULL) == EOF && errno == EINVAL);
    errno = 0;
    CHECK(fputc('a', NULL) == EOF && errno == EINVAL);
    errno = 0;
    CHECK(fwrite("a", 1, 1, NULL) == 0 && errno == EINVAL);
    errno = 0;
    CHECK(fread(line, 1, 1, NULL) == 0 && errno == EINVAL);
    errno = 0;
    CHECK(fclose(NULL) == EOF && errno == EINVAL);
    errno = 0;
    CHECK(ftell(NULL) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(fseek(NULL, 0, SEEK_SET) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(_fileno(NULL) == -1 && errno == EINVAL);
    f = fopen("tm.txt", "r+");
    errno = 0;
    CHECK(f && fseek(f, 0, 9) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(setvbuf(f, NULL, 0x1234, 512) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(setvbuf(f, NULL, _IOFBF, 1) == -1 && errno == EINVAL);                            /* too small */
    errno = 0;
    CHECK(fgets(line, 0, f) == NULL && errno == EINVAL);
    CHECK(fwrite("x", 0, 5, f) == 0 && fread(line, 5, 0, f) == 0);                          /* nothing to do */
    CHECK(ungetc(EOF, f) == EOF);
    char small[4];
    fclose(f);
    put_bytes("tm.txt", "0123456789", 10);
    f = fopen("tm.txt", "rb");
    errno = 0;
    CHECK(fread_s(small, sizeof small, 1, 10, f) == 0 && errno == ERANGE);                  /* the destination is too small */
    fclose(f);
    errno = 0;
    CHECK(_fdopen(-1, "r") == NULL && errno == EBADF);
    /* tmpfile: binary update, gone after fclose */
    f = tmpfile();
    CHECK(f && fputs("t\n", f) >= 0 && fseek(f, 0, SEEK_SET) == 0 && fread(line, 1, 8, f) == 2 && !memcmp(line, "t\n", 2));
    if (f) fclose(f);
    CHECK(_rmtmp() == 0);
    /* _getw/_putw: an int's bytes */
    f = fopen("tm.txt", "w+b");
    CHECK(f && _putw(0x12345678, f) == 0x12345678 && fseek(f, 0, SEEK_SET) == 0 && _getw(f) == 0x12345678 && _getw(f) == EOF && feof(f));
    fclose(f);
    /* two threads on one stream: the stream lock keeps every character */
    shared_stream = fopen("tm.txt", "wb");
    HANDLE t1 = CreateThread(NULL, 0, stream_writer, (void *)(INT_PTR)'x', 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, stream_writer, (void *)(INT_PTR)'y', 0, NULL);
    WaitForSingleObject(t1, INFINITE); WaitForSingleObject(t2, INFINITE);
    CloseHandle(t1); CloseHandle(t2);
    CHECK(ftell(shared_stream) == 40000);
    fclose(shared_stream);
    struct _stat64 st;
    CHECK(_stat64("tm.txt", &st) == 0 && st.st_size == 40000);
    /* _fstat on a pipe and a file */
    CHECK(_pipe(fds, 256, _O_BINARY) == 0 && _write(fds[1], "abc", 3) == 3);
    CHECK(_fstat64(fds[0], &st) == 0 && (st.st_mode & _S_IFMT) == _S_IFIFO && st.st_size == 3);
    _close(fds[0]); _close(fds[1]);
    fd = _open("tm.txt", _O_RDONLY);
    CHECK(_fstat64(fd, &st) == 0 && (st.st_mode & _S_IFMT) == _S_IFREG && st.st_size == 40000);
    CHECK(_filelengthi64(fd) == 40000 && _filelength(fd) == 40000 && _tell(fd) == 0);
    _close(fd);
    errno = 0;
    CHECK(_fstat64(fd, &st) == -1 && errno == EBADF);
    remove("tm.txt");
}

/* msvcrt.dll's data and the i386 __p__ accessors: program path, Windows version, classification tables */
static void test_crt_data(void)
{
    char **(*p_pgmptr)(void) = crt386("__p__pgmptr");
    wchar_t **(*p_wpgmptr)(void) = crt386("__p__wpgmptr");
    int (*get_pgmptr)(char **) = crt("_get_pgmptr");
    int (*get_wpgmptr)(wchar_t **) = crt("_get_wpgmptr");
    unsigned *winver = crt("_winver"), *winmajor = crt("_winmajor"), *osver = crt("_osver");
    unsigned *(*p_winver)(void) = crt386("__p__winver");
    int (*get_winver)(unsigned *) = crt("_get_winver");
    int (*get_osplatform)(unsigned *) = crt("_get_osplatform");
    char ***(*p_initenv)(void) = crt386("__p___initenv");
    wchar_t ***(*p_winitenv)(void) = crt386("__p___winitenv");
    int *(*p_mb_cur_max)(void) = crt386("__p___mb_cur_max");
    unsigned short **(*p_pctype)(void) = crt386("__p__pctype");
    unsigned short **pwctype = crt("_pwctype");
    unsigned short **pctype = crt("_pctype");
    char ***initenv = crt("__initenv"); wchar_t ***winitenv = crt("__winitenv");
    if (!get_pgmptr || !get_wpgmptr || !winver || !winmajor || !osver || !get_winver || !get_osplatform || !pwctype || !pctype || !initenv || !winitenv) return;
    char *pg = NULL; wchar_t *wpg = NULL; unsigned v = 0;
    CHECK(get_pgmptr(&pg) == 0 && pg && (!p_pgmptr || pg == *p_pgmptr()) && strlen(pg) > 10 && !_stricmp(pg + strlen(pg) - 10, "crtext.exe") && pg[1] == ':');
    CHECK(get_wpgmptr(&wpg) == 0 && wpg && (!p_wpgmptr || wpg == *p_wpgmptr()) && !_wcsicmp(wpg + wcslen(wpg) - 10, L"crtext.exe"));
    errno = 0;
    CHECK(get_pgmptr(NULL) == EINVAL && errno == EINVAL);
    errno = 0;
    CHECK(get_wpgmptr(NULL) == EINVAL && errno == EINVAL);
    OSVERSIONINFOW ov = { sizeof ov };
    GetVersionExW(&ov);
    CHECK(*winmajor == ov.dwMajorVersion && *winver == (ov.dwMajorVersion << 8 | ov.dwMinorVersion) && *osver == ov.dwBuildNumber);
    CHECK((!p_winver || p_winver() == winver) && get_winver(&v) == 0 && v == *winver && get_osplatform(&v) == 0 && v == 2);
    errno = 0;
    CHECK(get_winver(NULL) == EINVAL && errno == EINVAL);
    CHECK(*initenv && (*initenv)[0] && *winitenv && (*winitenv)[0]);
    CHECK((!p_initenv || p_initenv() == initenv) && (!p_winitenv || p_winitenv() == winitenv));
    CHECK(!p_mb_cur_max || *p_mb_cur_max() == 1);
    CHECK(!p_pctype || *p_pctype() == *pctype);
    CHECK(((*pctype)['A'] & _UPPER) && ((*pctype)['z'] & _LOWER) && ((*pctype)['5'] & _DIGIT) && !(*pctype)[0xE9]);
    CHECK((*pwctype)[0xE9] == 0x102 && (*pwctype)[0xC9] == 0x101 && (*pwctype)[0xD7] == _PUNCT &&
          (*pwctype)[0x85] == _CONTROL && (*pwctype)[0xA0] == _SPACE && (*pwctype)['a'] == (*pctype)['a']);
}

/* ---- the multibyte code page and the _mbs/_mbc/_ismb functions (src/msvcrt_mbcs.cpp) ---- */
static int ip_calls;
static void __cdecl count_ip(const wchar_t *e, const wchar_t *f, const wchar_t *fl, unsigned l, uintptr_t r) { (void)e; (void)f; (void)fl; (void)l; (void)r; ip_calls++; }
#define MBF(ret, name, args) ret (__cdecl *name) args = (ret (__cdecl *) args)crt(#name)
typedef unsigned char uc;
static void test_mbcs(void)
{
    MBF(int, _setmbcp, (int)); MBF(int, _getmbcp, (void)); uc *(__cdecl *__p__mbctype)(void) = (uc *(__cdecl *)(void))crt386("__p__mbctype");
    MBF(int, _ismbblead, (unsigned)); MBF(int, _ismbbtrail, (unsigned)); MBF(int, _ismbbkana, (unsigned));
    MBF(int, _ismbslead, (const uc *, const uc *)); MBF(int, _ismbstrail, (const uc *, const uc *));
    MBF(int, _mbbtype, (uc, int)); MBF(int, _mbsbtype, (const uc *, size_t));
    MBF(uc *, _mbsinc, (const uc *)); MBF(uc *, _mbsninc, (const uc *, size_t)); MBF(uc *, _mbsdec, (const uc *, const uc *));
    MBF(unsigned, _mbsnextc, (const uc *)); MBF(size_t, _mbclen, (const uc *)); MBF(int, _mbccpy_s, (uc *, size_t, int *, const uc *));
    MBF(size_t, _mbslen, (const uc *)); MBF(size_t, _mbsnlen, (const uc *, size_t)); MBF(size_t, _mbsnbcnt, (const uc *, size_t));
    MBF(size_t, _mbsnccnt, (const uc *, size_t)); MBF(int, _mbscmp, (const uc *, const uc *)); MBF(int, _mbsicmp, (const uc *, const uc *));
    MBF(int, _mbsncmp, (const uc *, const uc *, size_t)); MBF(int, _mbsnbcmp, (const uc *, const uc *, size_t)); MBF(int, _mbsnbicmp, (const uc *, const uc *, size_t));
    MBF(uc *, _mbschr, (const uc *, unsigned)); MBF(uc *, _mbsrchr, (const uc *, unsigned)); MBF(uc *, _mbsstr, (const uc *, const uc *));
    MBF(size_t, _mbsspn, (const uc *, const uc *)); MBF(size_t, _mbscspn, (const uc *, const uc *)); MBF(uc *, _mbspbrk, (const uc *, const uc *));
    MBF(uc *, _mbstok, (uc *, const uc *)); MBF(uc *, _mbstok_s, (uc *, const uc *, uc **));
    MBF(int, _mbscpy_s, (uc *, size_t, const uc *)); MBF(int, _mbscat_s, (uc *, size_t, const uc *)); MBF(int, _mbsnbcpy_s, (uc *, size_t, const uc *, size_t));
    MBF(uc *, _mbsnbcpy, (uc *, const uc *, size_t)); MBF(uc *, _mbsncpy, (uc *, const uc *, size_t)); MBF(uc *, _mbsnbcat, (uc *, const uc *, size_t));
    MBF(uc *, _mbsdup, (const uc *)); MBF(uc *, _mbsupr, (uc *)); MBF(uc *, _mbslwr, (uc *)); MBF(int, _mbsupr_s, (uc *, size_t));
    MBF(uc *, _mbsrev, (uc *)); MBF(uc *, _mbsnbset, (uc *, unsigned, size_t)); MBF(uc *, _mbsset, (uc *, unsigned));
    MBF(unsigned, _mbctoupper, (unsigned)); MBF(unsigned, _mbctolower, (unsigned));
    MBF(unsigned, _mbcjistojms, (unsigned)); MBF(unsigned, _mbcjmstojis, (unsigned)); MBF(unsigned, _mbctohira, (unsigned)); MBF(unsigned, _mbctokata, (unsigned));
    MBF(unsigned, _mbbtombc, (unsigned)); MBF(unsigned, _mbctombb, (unsigned));
    MBF(int, _ismbchira, (unsigned)); MBF(int, _ismbckata, (unsigned)); MBF(int, _ismbcalpha, (unsigned)); MBF(int, _ismbcdigit, (unsigned)); MBF(int, _ismbclegal, (unsigned));
    MBF(int, _ismbcl1, (unsigned)); MBF(int, isleadbyte, (int));
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler"); MBF(void, free, (void *));
    uc *mbctype = (uc *)crt("_mbctype");
    if (!_setmbcp || !_getmbcp || !_ismbblead || !_ismbbtrail || !_ismbbkana || !_ismbslead || !_ismbstrail || !_mbbtype || !_mbsbtype ||
        !_mbsinc || !_mbsninc || !_mbsdec || !_mbsnextc || !_mbclen || !_mbccpy_s || !_mbslen || !_mbsnlen || !_mbsnbcnt || !_mbsnccnt || !_mbscmp ||
        !_mbsicmp || !_mbsncmp || !_mbsnbcmp || !_mbsnbicmp || !_mbschr || !_mbsrchr || !_mbsstr || !_mbsspn || !_mbscspn || !_mbspbrk || !_mbstok ||
        !_mbstok_s || !_mbscpy_s || !_mbscat_s || !_mbsnbcpy_s || !_mbsnbcpy || !_mbsncpy || !_mbsnbcat || !_mbsdup || !_mbsupr || !_mbslwr || !_mbsupr_s ||
        !_mbsrev || !_mbsnbset || !_mbsset || !_mbctoupper || !_mbctolower || !_mbcjistojms || !_mbcjmstojis || !_mbctohira || !_mbctokata ||
        !_mbbtombc || !_mbctombb || !_ismbchira || !_ismbckata || !_ismbcalpha || !_ismbcdigit || !_ismbclegal || !_ismbcl1 || !isleadbyte ||
        !_set_invalid_parameter_handler || !free || !mbctype) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    int prev = _getmbcp();
    uc b[16];

    /* the page: the ANSI page at startup (UTF-8, no lead bytes); a DBCS page fills _mbctype */
    CHECK(prev == (int)GetACP() && (!__p__mbctype || __p__mbctype() == mbctype) && !_ismbblead(0x82) && !(mbctype[0x83] & 0x04));
    CHECK(_setmbcp(932) == 0 && _getmbcp() == 932 && (mbctype[0x83] & 0x04) && (mbctype[0x41] & 0x08) && !(mbctype[0x81] & 0x04));
    CHECK(_ismbblead(0x82) && _ismbblead(0xfc) && !_ismbblead(0xa0) && _ismbbtrail(0x40) && !_ismbbtrail(0x7f) && _ismbbkana(0xb1) && !_ismbbkana(0x41));
    errno = 0; ip_calls = 0;
    CHECK(_setmbcp(12345) == -1 && errno == EINVAL && _getmbcp() == 932 && ip_calls == 0);   /* unknown page: unchanged */
    CHECK(_setmbcp(-1) == -1 && _getmbcp() == 932);
    /* isleadbyte follows LC_CTYPE, not _setmbcp */
    CHECK(!isleadbyte(0x82));

    /* stepping: "a" + U+3042 (0x82a0) + "b", and a lead byte cut by the terminator */
    const uc s[] = "a\x82\xa0" "b", cut[] = "a\x82";
    CHECK(_mbsinc(s) == s + 1 && _mbsinc(s + 1) == s + 3 && _mbsinc(cut + 1) == cut + 2);
    CHECK(_mbsninc(s, 2) == s + 3 && _mbsninc(s, 9) == s + 4 && _mbsninc(cut, 2) == cut + 1);
    CHECK(_mbsdec(s, s + 3) == s + 1 && _mbsdec(s, s + 1) == s && _mbsdec(s, s) == NULL);
    CHECK(_mbsnextc(s + 1) == 0x82a0 && _mbclen(s + 1) == 2 && _mbclen(cut + 1) == 1 && _mbclen(s) == 1);
    CHECK(_mbslen(s) == 3 && _mbslen(cut) == 1 && /* a lead byte without its trail does not count */ _mbsnlen(s, 2) == 2 && _mbsnlen(s, 10) == 3);
    CHECK(_mbsnbcnt(s, 2) == 3 && _mbsnbcnt(s, 0) == 0 && _mbsnccnt(s, 2) == 1 && _mbsnccnt(s, 3) == 2 && _mbsnccnt(cut, 5) == 1);
    CHECK(_ismbslead(s, s + 1) == -1 && _ismbslead(s, s + 2) == 0 && _ismbstrail(s, s + 2) == -1 && _ismbstrail(s, s + 1) == 0);
    CHECK(_mbbtype(0x82, 0) == 1 && _mbbtype(0xa0, 1) == 2 && _mbbtype('a', 0) == 0 && _mbbtype(0x7f, 1) == -1);
    CHECK(_mbsbtype(s, 1) == 1 && _mbsbtype(s, 2) == 2 && _mbsbtype(s, 0) == 0 && _mbsbtype(s, 9) == -1);   /* past the end: illegal */
    int copied = 9;
    CHECK(_mbccpy_s(b, 2, &copied, s + 1) == 0 && copied == 2 && b[0] == 0x82 && b[1] == 0xa0);
    errno = 0;
    CHECK(_mbccpy_s(b, 1, &copied, s + 1) == ERANGE && copied == 0 && b[0] == 0 && errno == ERANGE);   /* no room for both bytes */
    CHECK(_mbccpy_s(NULL, 2, &copied, s) == EINVAL);

    /* NULL pointers: the handler, EINVAL, and the documented result */
    ip_calls = 0; errno = 0;
    CHECK(_mbsinc(NULL) == NULL && errno == EINVAL && ip_calls == 1);
    CHECK(_mbslen(NULL) == (size_t)-1 && ip_calls == 2);
    CHECK(_mbscmp(NULL, s) == 0x7fffffff && _mbsicmp(s, NULL) == 0x7fffffff && ip_calls == 2);   /* (sweep368 none.msvcrt._mbscmp(NULL,a), _mbsicmp(a,NULL): 2147483647 errno=22 handler=0) */
    CHECK(_mbschr(NULL, 'a') == NULL && ip_calls == 3);
    CHECK(_mbsdec(NULL, s) == NULL && _mbsstr(s, NULL) == NULL && _mbsupr(NULL) == NULL && ip_calls == 6);

    /* comparing and searching by whole characters */
    CHECK(_mbscmp(s, s) == 0 && _mbscmp((const uc *)"\x82\xa0", (const uc *)"\x82\xa1") < 0 && _mbscmp((const uc *)"b", (const uc *)"\x82\xa0") < 0);
    CHECK(_mbsicmp((const uc *)"ABC\x82\x60", (const uc *)"abc\x82\x81") == 0);   /* full-width A and a */
    CHECK(_mbsncmp(s, (const uc *)"a\x82\xa0z", 2) == 0 && _mbsncmp(s, (const uc *)"a\x82\xa0z", 3) < 0);
    CHECK(_mbsnbcmp(s, (const uc *)"a\x82\xa1", 2) == 0 && _mbsnbcmp(s, (const uc *)"a\x82\xa1", 3) < 0 && _mbsnbicmp((const uc *)"AB", (const uc *)"ab", 2) == 0);
    const uc hay[] = "x\x82\x61y\x61\x82\x61";
    CHECK(_mbschr(hay, 0x61) == hay + 4 && _mbschr(hay, 0x8261) == hay + 1 && _mbschr(hay, 0) == hay + 7 && _mbschr(hay, 'q') == NULL);
    CHECK(_mbsrchr(hay, 0x8261) == hay + 5 && _mbsrchr(hay, 0x61) == hay + 4);   /* the trail byte 0x61 is no 'a' */
    CHECK(_mbsstr(hay, (const uc *)"\x61\x82") == hay + 4 && _mbsstr(hay, (const uc *)"") == hay && _mbsstr(hay, (const uc *)"zz") == NULL);
    CHECK(_mbsspn((const uc *)"aab", (const uc *)"a") == 2 && _mbscspn((const uc *)"ab\x82\xa0", (const uc *)"\x82\xa0") == 2 && _mbspbrk(hay, (const uc *)"y") == hay + 3);
    uc tok[] = "a\x81\x40" "b\x81\x40\x81\x40" "c", *ctx = NULL;
    CHECK(!strcmp((char *)_mbstok_s(tok, (const uc *)"\x81\x40", &ctx), "a") && !strcmp((char *)_mbstok_s(NULL, (const uc *)"\x81\x40", &ctx), "b") &&
          !strcmp((char *)_mbstok_s(NULL, (const uc *)"\x81\x40", &ctx), "c") && _mbstok_s(NULL, (const uc *)"\x81\x40", &ctx) == NULL);
    errno = 0; ctx = NULL;
    CHECK(_mbstok_s(NULL, (const uc *)",", &ctx) == NULL && errno == EINVAL);   /* nothing to continue */

    /* copies: the bug was an ERANGE one byte early, and _mbscpy_s not copying before emptying d */
    memset(b, 'X', sizeof b);
    CHECK(_mbsnbcpy_s(b, 6, (const uc *)"atoolongstring", 6) == ERANGE && b[0] == 0 && !memcmp(b + 1, "toolo", 5) && b[6] == 'X');
    memset(b, 'X', sizeof b);
    CHECK(_mbsnbcpy_s(b, 8, (const uc *)"small", 6) == 0 && !strcmp((char *)b, "small") && b[6] == 'X');
    CHECK(_mbsnbcpy_s(b, 8, (const uc *)"ab\x82\xa0", 3) == 0 && !strcmp((char *)b, "ab"));   /* the count cuts the character: it goes */
    CHECK(_mbsnbcpy_s(b, 4, (const uc *)"abcdef", _TRUNCATE) == STRUNCATE && !strcmp((char *)b, "abc"));
    CHECK(_mbsnbcpy_s(b, 4, (const uc *)"abcd", 4) == ERANGE && b[0] == 0);   /* no room for the terminator */
    CHECK(_mbsnbcpy_s(NULL, 0, NULL, 0) == 0 && _mbsnbcpy_s(b, 4, NULL, 1) == EINVAL && b[0] == 0);
    memset(b, 'X', sizeof b);
    CHECK(_mbscpy_s(b, 4, (const uc *)"hello") == ERANGE && b[0] == 0 && b[1] == 'e' && b[3] == 'l');
    CHECK(_mbscpy_s(b, sizeof b, (const uc *)"hi") == 0 && !strcmp((char *)b, "hi") && _mbscpy_s(b, sizeof b, NULL) == EINVAL && b[0] == 0);
    strcpy((char *)b, "a\x81");
    errno = 0;
    CHECK(_mbscat_s(b, sizeof b, (const uc *)"R") == EILSEQ && !strcmp((char *)b, "aR") && errno == EILSEQ);   /* d ends in a lone lead byte */
    CHECK(_mbscat_s(b, sizeof b, (const uc *)"b\x81") == EILSEQ && !strcmp((char *)b, "aRb"));             /* s does */
    CHECK(_mbscat_s(b, 4, (const uc *)"c") == ERANGE && b[0] == 0);
    memset(b, 'X', sizeof b);
    CHECK(_mbscat_s(b, 4, (const uc *)"c") == EINVAL && b[0] == 0);   /* d not terminated */
    memset(b, 'X', sizeof b);
    CHECK(_mbsnbcpy(b, (const uc *)"ab\x82\xa0", 3) == b && !memcmp(b, "ab\0X", 4));   /* the cut lead byte becomes NUL */
    memset(b, 'X', sizeof b);
    CHECK(_mbsncpy(b, (const uc *)"\x82\xa0z", 4) == b && !memcmp(b, "\x82\xa0z\0\0X", 6));
    strcpy((char *)b, "a\x82");
    CHECK(_mbsnbcat(b, (const uc *)"xyz", 2) == b && !strcmp((char *)b, "axy"));   /* the dangling lead byte of d is overwritten */
    uc *dup = _mbsdup(s);
    CHECK(dup && dup != s && !strcmp((char *)dup, (char *)s) && _mbsdup(NULL) == NULL);
    free(dup);

    /* case, reversal, filling */
    strcpy((char *)b, "ab\x82\x81z");
    CHECK(_mbsupr(b) == b && !strcmp((char *)b, "AB\x82\x60Z") && !strcmp((char *)_mbslwr(b), "ab\x82\x81z"));
    CHECK(_mbctoupper(0x8281) == 0x8260 && _mbctolower(0x8260) == 0x8281 && _mbctoupper('q') == 'Q' && _mbctoupper(0x82a0) == 0x82a0);
    memset(b, 'X', 4);
    CHECK(_mbsupr_s(b, 4) == EINVAL && b[0] == 0 && _mbsupr_s(NULL, 0) == 0);   /* not terminated */
    strcpy((char *)b, "ab\x82\xa0" "c");
    CHECK(!strcmp((char *)_mbsrev(b), "c\x82\xa0" "ba"));   /* the double-byte character keeps its byte order */
    strcpy((char *)b, "abcde");
    CHECK(!strcmp((char *)_mbsnbset(b, 0x82a0, 3), "\x82\xa0 de"));   /* the second character does not fit: a space */
    strcpy((char *)b, "abc");
    CHECK(!strcmp((char *)_mbsset(b, 0x82a0), "\x82\xa0 "));

    /* the 932 conversions and classes */
    CHECK(_mbcjistojms(0x2121) == 0x8140 && _mbcjistojms(0x2422) == 0x82a0 && _mbcjmstojis(0x82a0) == 0x2422 && _mbcjmstojis(0x8140) == 0x2121);
    CHECK(_mbcjistojms(0x2120) == 0 && _mbcjmstojis(0x8120) == 0);
    CHECK(_mbcjmstojis(0xf040) == 0);   /* bug: user-defined rows converted to a code outside JIS */
    CHECK(_mbctohira(0x8340) == 0x829f && _mbctohira(0x8341) == 0x82a0 && _mbctokata(0x829f) == 0x8340 && _mbctohira('a') == 'a');
    CHECK(_mbbtombc('A') == 0x8260 && _mbbtombc(' ') == 0x8140 && _mbbtombc('^') == 0x814f && _mbbtombc(0x7f) == 0x7f);
    CHECK(_mbbtombc('~') == 0x8150);    /* bug: was 0x8160 (the wave dash), msvcrt.dll gives the overline */
    CHECK(_mbbtombc(0xa7) == 0x8340 && _mbbtombc(0xb0) == 0x815b && _mbbtombc(0xd1) == 0x8380);   /* bug: half-width kana stayed single-byte */
    CHECK(_mbctombb(0x829f) == 0xa7 && _mbctombb(0x8396) == 0xb9 && _mbctombb(0x837f) == 0x837f && _mbctombb(0x8140) == ' ' && _mbctombb(0x814c) == 0x814c);
    CHECK(_mbctombb(0x8260) == 'A' && _mbctombb(0x8281) == 'a' && _mbctombb(0x8258) == '9');
    CHECK(_ismbchira(0x82a0) && !_ismbchira(0x8340) && _ismbckata(0x8340) && !_ismbckata(0x837f) && _ismbcalpha(0x8260) && _ismbcdigit(0x824f));
    CHECK(_ismbclegal(0x82a0) && !_ismbclegal(0x82ff) && !_ismbclegal('a') && _ismbcl1(0x889f) && !_ismbcl1(0x8140));

    /* other pages: Latin-1 case in 1252, no conversions outside 932 */
    CHECK(_setmbcp(1252) == 0 && !_ismbblead(0x82) && _mbctoupper(0xe9) == 0xc9 && _mbctolower(0x8a) == 0x9a && _mbbtombc('A') == 'A' && _mbcjmstojis(0x82a0) == 0x82a0);
    strcpy((char *)b, "\xe9t\xe9");
    const uc two[] = "\x82\xa0";
    CHECK(!strcmp((char *)_mbsupr(b), "\xc9T\xc9") && _mbslen(b) == 3 && _mbsinc(two) == two + 1 && _mbslen(two) == 2);
    CHECK(_setmbcp(936) == 0 && _ismbblead(0xfe) && !_ismbblead(0x80) && _ismbbtrail(0x40) && !_ismbbkana(0xb1));
    CHECK(_setmbcp(0) == 0 && _getmbcp() == 0 && !_ismbblead(0x82) && _mbctoupper(0xe9) == 0xe9);   /* _MB_CP_SBCS: ASCII only */
    CHECK(_setmbcp(prev) == 0 && _getmbcp() == prev);
    _set_invalid_parameter_handler(old_ip);
}

/* the bounds-checked copies (src/msvcrt.cpp): bugs were NULL pointers dereferenced, a size of 0 or no
 * source reported as ERANGE, memcpy_s ignoring a NULL source; and strcmp's -1/0/1, _wcsdup(NULL) */
static void test_secure_copy(void)
{
    MBF(int, strcpy_s, (char *, size_t, const char *)); MBF(int, strcat_s, (char *, size_t, const char *));
    MBF(int, strncpy_s, (char *, size_t, const char *, size_t)); MBF(int, strncat_s, (char *, size_t, const char *, size_t));
    MBF(int, wcscpy_s, (wchar_t *, size_t, const wchar_t *)); MBF(int, wcscat_s, (wchar_t *, size_t, const wchar_t *));
    MBF(int, wcsncpy_s, (wchar_t *, size_t, const wchar_t *, size_t)); MBF(int, wcsncat_s, (wchar_t *, size_t, const wchar_t *, size_t));
    MBF(int, memcpy_s, (void *, size_t, const void *, size_t)); MBF(int, memmove_s, (void *, size_t, const void *, size_t));
    MBF(int, strcmp, (const char *, const char *)); MBF(int, strncmp, (const char *, const char *, size_t)); MBF(wchar_t *, _wcsdup, (const wchar_t *));
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    if (!strcpy_s || !strcat_s || !strncpy_s || !strncat_s || !wcscpy_s || !wcscat_s || !wcsncpy_s || !wcsncat_s || !memcpy_s || !memmove_s ||
        !strcmp || !strncmp || !_wcsdup || !_set_invalid_parameter_handler) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    char d[8]; wchar_t w[8];
    ip_calls = 0; errno = 0;
    CHECK(strcpy_s(NULL, 8, "a") == EINVAL && errno == EINVAL && ip_calls == 0);   /* msvcrt.dll never calls ucrtbase.dll's handler (sweep324 p3.strcpy_s dNULL, size0, sNULL, short) */
    strcpy(d, "zz"); errno = 0;
    CHECK(strcpy_s(d, 0, "a") == EINVAL && d[0] == 'z' && errno == EINVAL);     /* size 0: nothing written */
    CHECK(strcpy_s(d, 8, NULL) == EINVAL && d[0] == 0);                       /* no source: emptied */
    errno = 0;
    CHECK(strcpy_s(d, 3, "abc") == ERANGE && d[0] == 0 && errno == ERANGE && ip_calls == 0);
    CHECK(strcpy_s(d, 4, "abc") == 0 && !strcmp(d, "abc"));
    CHECK(strcat_s(d, 6, "de") == 0 && !strcmp(d, "abcde") && strcat_s(d, 6, "f") == ERANGE && d[0] == 0);
    memset(d, 'x', sizeof d);
    CHECK(strcat_s(d, 8, "a") == EINVAL && d[0] == 0);                        /* not terminated */
    CHECK(strcat_s(d, 8, NULL) == EINVAL && strcat_s(NULL, 8, "a") == EINVAL);
    CHECK(strncpy_s(d, 8, "abcdef", 3) == 0 && !strcmp(d, "abc"));
    CHECK(strncpy_s(d, 4, "abcdef", _TRUNCATE) == STRUNCATE && !strcmp(d, "abc"));
    CHECK(strncpy_s(d, 4, "abcdef", 5) == ERANGE && d[0] == 0);
    strcpy(d, "q");
    CHECK(strncpy_s(d, 8, "abc", 0) == 0 && d[0] == 0 && strncpy_s(NULL, 0, NULL, 0) == 0);   /* count 0: emptied, no error */
    CHECK(strncpy_s(d, 8, NULL, 1) == EINVAL && d[0] == 0 && strncpy_s(NULL, 8, "a", 1) == EINVAL);
    strcpy(d, "ab");
    CHECK(strncat_s(d, 8, "cdef", 2) == 0 && !strcmp(d, "abcd") && strncat_s(d, 6, "xyz", _TRUNCATE) == STRUNCATE && !strcmp(d, "abcdx"));
    CHECK(strncat_s(d, 6, "xyz", 2) == ERANGE && d[0] == 0 && strncat_s(d, 6, NULL, 0) == 0 && strncat_s(d, 0, "a", 1) == EINVAL);
    CHECK(wcscpy_s(w, 8, L"abc") == 0 && !wcscmp(w, L"abc") && wcscpy_s(w, 3, L"abc") == ERANGE && w[0] == 0 && wcscpy_s(NULL, 3, L"a") == EINVAL);
    CHECK(wcscpy_s(w, 8, NULL) == EINVAL && w[0] == 0 && wcscpy_s(w, 0, L"a") == EINVAL);
    CHECK(wcscpy_s(w, 8, L"ab") == 0 && wcscat_s(w, 4, L"c") == 0 && !wcscmp(w, L"abc") && wcscat_s(w, 4, L"d") == ERANGE && w[0] == 0);
    CHECK(wcsncpy_s(w, 4, L"abcdef", _TRUNCATE) == STRUNCATE && !wcscmp(w, L"abc") && wcsncpy_s(w, 8, L"abcdef", 2) == 0 && !wcscmp(w, L"ab"));
    CHECK(wcsncat_s(w, 8, L"cdef", 1) == 0 && !wcscmp(w, L"abc") && wcsncat_s(w, 4, L"z", 1) == ERANGE && w[0] == 0 && wcsncat_s(NULL, 4, L"z", 1) == EINVAL);
    memset(d, 'x', sizeof d);
    CHECK(memcpy_s(d, 8, "abc", 3) == 0 && !memcmp(d, "abcxx", 5));
    CHECK(memcpy_s(d, 2, "abc", 3) == ERANGE && d[0] == 0 && d[1] == 0 && d[2] == 'c');   /* the destination is cleared */
    memset(d, 'x', sizeof d);
    CHECK(memcpy_s(d, 8, NULL, 3) == EINVAL && d[0] == 0 && d[7] == 0);                   /* bug: a NULL source was copied from */
    CHECK(memcpy_s(NULL, 8, "a", 1) == EINVAL && memcpy_s(NULL, 0, NULL, 0) == 0);
    memset(d, 'x', sizeof d);
    CHECK(memmove_s(d, 2, "abc", 3) == ERANGE && d[0] == 'x' && memmove_s(d, 8, NULL, 1) == EINVAL && d[0] == 'x');   /* memmove_s leaves it */
    strcpy(d, "abcdef");
    CHECK(memmove_s(d + 1, 7, d, 4) == 0 && !strcmp(d, "aabcdf") && memmove_s(d, 8, NULL, 0) == 0);
    CHECK(strcmp("abc", "abd") == -1 && strcmp("b", "a") == 1 && strcmp("x", "x") == 0 && strcmp("\xe9", "a") == 1);   /* unsigned bytes, -1/0/1 */
#ifdef _WIN64
    CHECK(strncmp("abc", "abz", 3) == -1 && strncmp("abc", "abz", 2) == 0 && strncmp("z", "a", 0) == 0);
#else
    CHECK(strncmp("abc", "abz", 3) == 'c' - 'z' && strncmp("abc", "abz", 2) == 0 && strncmp("z", "a", 0) == 0);   /* 32-bit: the difference */
#endif
    errno = 0;
    CHECK(_wcsdup(NULL) == NULL && errno == 0);                                             /* bug: read through the null pointer */
    wchar_t *wd = _wcsdup(L"hi");
    CHECK(wd && !wcscmp(wd, L"hi"));
    free(wd);
    _set_invalid_parameter_handler(old_ip);
}

/* strtod and friends (src/crt_locale.cpp): msvcrt.dll reads decimal numbers with e/E/d/D exponents and no
 * INF/NAN/hex; the UCRT reads C99. Bugs: msvcrt.dll's forms took glibc's C99 syntax, a NULL string was
 * read through, denormals said ERANGE, _atodbl said _OVERFLOW for underflows; _atoflt/_atoldbl missing */
static void test_strtod_split(void)
{
    MBF(double, strtod, (const char *, char **)); MBF(double, _strtod_l, (const char *, char **, _locale_t)); MBF(double, atof, (const char *));
    MBF(float, strtof, (const char *, char **)); MBF(double, wcstod, (const wchar_t *, wchar_t **)); MBF(double, _wtof, (const wchar_t *));
    MBF(double, _wtof_l, (const wchar_t *, _locale_t)); MBF(float, _wcstof_l, (const wchar_t *, wchar_t **, _locale_t)); MBF(double, _wcstold_l, (const wchar_t *, wchar_t **, _locale_t));
    MBF(int, _atodbl, (double *, char *)); MBF(int, _atoflt, (float *, char *)); MBF(int, _atoldbl, (void *, char *)); MBF(int, _atoflt_l, (float *, char *, _locale_t));
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    double (__cdecl *u_strtod)(const char *, char **) = (double (__cdecl *)(const char *, char **))ucrt("strtod");
    double (__cdecl *u_wcstod)(const wchar_t *, wchar_t **) = (double (__cdecl *)(const wchar_t *, wchar_t **))ucrt("wcstod");
    double (__cdecl *u_strtold)(const char *, char **) = (double (__cdecl *)(const char *, char **))ucrt("strtold");   /* long double is double there */
    if (!strtod || !_strtod_l || !atof || !strtof || !wcstod || !_wtof || !_wtof_l || !_wcstof_l || !_wcstold_l || !_atodbl || !_atoflt || !_atoldbl ||
        !_atoflt_l || !_set_invalid_parameter_handler || !u_strtod || !u_wcstod || !u_strtold) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    static const struct { const char *s; int len; double v; int err; } ms[] = {
        { "12.1", 4, 12.1 }, { "  -13.5x", 7, -13.5 }, { "INF", 0, 0 }, { "NAN", 0, 0 }, { "12.1d2", 6, 1210 }, { "1D+2", 4, 100 },
        { "  d10", 0, 0 }, { "0x1p3", 1, 0 }, { ".5", 2, 0.5 }, { "5.", 2, 5 }, { ".", 0, 0 }, { "-", 0, 0 }, { "1e", 1, 1 }, { "1e+", 1, 1 },
        { "0.1D-4736", 9, 0, ERANGE }, { "1.7976931348623159e+308", 23, HUGE_VAL, ERANGE }, { "-1d309", 6, -HUGE_VAL, ERANGE },
        { "1d9999999999999999999", 21, HUGE_VAL, ERANGE }, { "4.9406564584124654e-324", 23, 4.9406564584124654e-324 },   /* denormal: no error */
        { "2.47e-324", 9, 0, ERANGE },
    };
    for (unsigned i = 0; i < sizeof ms / sizeof *ms; i++) {
        char *e = NULL; errno = 0xdead;
        double d = strtod(ms[i].s, &e);
        if (!(d == ms[i].v && e == ms[i].s + ms[i].len && errno == (ms[i].err ? ms[i].err : 0xdead))) {
            printf("FAIL strtod case %u (%s): %g len %d errno %d\n", i, ms[i].s, d, (int)(e - ms[i].s), errno); fails++;
        }
    }
    /* the UCRT: C99 */
    char *e;
    CHECK(u_strtod("INF", &e) == HUGE_VAL && *e == 0 && isnan(u_strtod("nan", &e)) && *e == 0);
    CHECK(u_strtod("0x1p3", &e) == 8 && *e == 0 && u_strtod("12.1d2", &e) == 12.1 && *e == 'd');
    errno = 0xdead;
    CHECK(u_strtod("4.9406564584124654e-324", &e) == 4.9406564584124654e-324 && errno == 0xdead && u_strtod("1e-400", &e) == 0 && errno == ERANGE);
    CHECK(u_strtold("2.5", &e) == 2.5 && *e == 0);
    wchar_t *we;
    CHECK(u_wcstod(L"infinity", &we) == HUGE_VAL && *we == 0 && wcstod(L"infinity", &we) == 0 && we && *we == 'i');
    CHECK(wcstod(L" 2.5d1z", &we) == 25 && *we == 'z' && _wtof(L"7e1") == 70 && _wtof_l(L"-3", NULL) == -3);
    CHECK(_wcstof_l(L"1.5", &we, NULL) == 1.5f && *we == 0 && _wcstold_l(L"1d1", &we, NULL) == 10);
    CHECK(strtof("1.5d1x", &e) == 15.0f && *e == 'x' && atof("3.25") == 3.25 && atof("inf") == 0);
    /* NULL: the handler, EINVAL, 0 and a NULL end */
    ip_calls = 0; errno = 0; e = (char *)1;
    CHECK(strtod(NULL, &e) == 0 && errno == EINVAL && e == NULL && ip_calls == 0);   /* (sweep368 none.msvcrt.strtod(NULL): 0 end NULL errno=22 handler=0) */
    errno = 0;
    CHECK(_strtod_l(NULL, NULL, NULL) == 0 && errno == EINVAL && u_strtod(NULL, NULL) == 0 && wcstod(NULL, NULL) == 0 && ip_calls == 3);
    /* the decimal point of the locale */
    _locale_t de = _create_locale(LC_NUMERIC, "German");
    if (de) {
        CHECK(_strtod_l("2,5", &e, de) == 2.5 && *e == 0 && _strtod_l("2.5", &e, de) == 2 && *e == '.');
        CHECK(_wtof_l(L"1,25", de) == 1.25);
        _free_locale(de);
    }
    /* _atodbl and co.: _OVERFLOW 3, _UNDERFLOW 4 for denormals and values lost to zero */
    double d; float f; unsigned char ld[10];
    errno = 0xdead;
    CHECK(_atodbl(&d, (char *)"1.5d1") == 0 && d == 15 && errno == 0xdead);
    CHECK(_atodbl(&d, (char *)"1e309") == 3 && _atodbl(&d, (char *)"1e-309") == 4 && d > 0 && _atodbl(&d, (char *)"1e-400") == 4 && d == 0);
    CHECK(_atodbl(&d, (char *)"junk") == 0 && d == 0 && errno == 0xdead);
    CHECK(_atoflt(&f, (char *)"2.5") == 0 && f == 2.5f && _atoflt(&f, (char *)"1e39") == 3 && _atoflt(&f, (char *)"1e-39") == 4 && _atoflt_l(&f, (char *)"1", NULL) == 0);
    long double x = 0;
    CHECK(_atoldbl(ld, (char *)"0.1") == 0 && (memcpy(&x, ld, 10), x == 0.1L));   /* the 80-bit value, not 0.1 rounded to double */
    CHECK(_atoldbl(ld, (char *)"1e5000") == 3);
    ip_calls = 0;
    CHECK(_atodbl(NULL, (char *)"1") == EINVAL && _atoflt(&f, NULL) == EINVAL && f == 0 && ip_calls == 2);
    _set_invalid_parameter_handler(old_ip);
}

/* the _itoa/_itow families (src/msvcrt_extra.cpp): bugs were _ultoa/_i64toa printing decimal for radix 2,
 * 8 and 36, _itoa_s ignoring its size and radix, and the ERANGE buffer contents */
static void test_itoa(void)
{
    MBF(char *, _itoa, (int, char *, int)); MBF(int, _itoa_s, (int, char *, size_t, int)); MBF(char *, _ultoa, (unsigned long, char *, int));
    MBF(int, _ultoa_s, (unsigned long, char *, size_t, int)); MBF(char *, _i64toa, (long long, char *, int)); MBF(int, _i64toa_s, (long long, char *, size_t, int));
    MBF(char *, _ui64toa, (unsigned long long, char *, int)); MBF(int, _ltoa_s, (long, char *, size_t, int)); MBF(char *, _ltoa, (long, char *, int));
    MBF(wchar_t *, _ultow, (unsigned long, wchar_t *, int)); MBF(int, _i64tow_s, (long long, wchar_t *, size_t, int)); MBF(wchar_t *, _i64tow, (long long, wchar_t *, int));
    MBF(int, _ultow_s, (unsigned long, wchar_t *, size_t, int)); MBF(int, _itow_s, (int, wchar_t *, size_t, int));
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    if (!_itoa || !_itoa_s || !_ultoa || !_ultoa_s || !_i64toa || !_i64toa_s || !_ui64toa || !_ltoa_s || !_ltoa || !_ultow || !_i64tow_s || !_i64tow ||
        !_ultow_s || !_itow_s || !_set_invalid_parameter_handler) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    char b[70]; wchar_t w[70];
    CHECK(!strcmp(_itoa(-255, b, 10), "-255") && !strcmp(_itoa(-1, b, 16), "ffffffff") && !strcmp(_itoa(1092009, b, 36), "nell"));
    CHECK(!strcmp(_itoa(100, b, 100), "10"));                       /* no radix check in the non-_s forms */
    CHECK(!strcmp(_ultoa(5, b, 2), "101") && !strcmp(_ultoa(4294967295u, b, 8), "37777777777"));   /* bug: decimal */
    CHECK(!strcmp(_i64toa(-9000000000LL, b, 10), "-9000000000") && !strcmp(_i64toa(-1, b, 2), "1111111111111111111111111111111111111111111111111111111111111111"));
    CHECK(!strcmp(_ui64toa(35, b, 36), "z") && !strcmp(_ltoa(-8, b, 8), "37777777770"));
    CHECK(_itoa(1, NULL, 10) == NULL);
    errno = 0; ip_calls = 0;
    CHECK(_itoa_s(0, NULL, 0, 10) == EINVAL && errno == EINVAL && ip_calls == 1);
    memset(b, 'X', sizeof b);
    CHECK(_itoa_s(0, b, 0, 10) == EINVAL && b[0] == 'X');
    CHECK(_itoa_s(0, b, sizeof b, 1) == EINVAL && b[0] == 0 && _itoa_s(0, b, sizeof b, 37) == EINVAL);
    memset(b, 'X', sizeof b); errno = 0;
    CHECK(_itoa_s(12345678, b, 4, 10) == ERANGE && errno == ERANGE && !memcmp(b, "\0" "765", 4) && b[4] == 'X');   /* what fitted stays */
    memset(b, 'X', sizeof b);
    CHECK(_itoa_s(-12345678, b, 9, 10) == ERANGE && !memcmp(b, "\0" "87654321", 9));
    CHECK(_itoa_s(-12345678, b, 10, 10) == 0 && !strcmp(b, "-12345678") && _itoa_s(43690, b, sizeof b, 2) == 0 && !strcmp(b, "1010101010101010"));
    CHECK(_ltoa_s(-5, b, sizeof b, 10) == 0 && !strcmp(b, "-5") && _ultoa_s(255, b, 3, 16) == 0 && !strcmp(b, "ff") && _ultoa_s(256, b, 3, 16) == ERANGE);
    CHECK(_i64toa_s(-1, b, sizeof b, 16) == 0 && !strcmp(b, "ffffffffffffffff") && _i64toa_s(1, b, sizeof b, 0) == EINVAL && b[0] == 0);
    CHECK(!wcscmp(_ultow(255, w, 16), L"ff") && !wcscmp(_i64tow(-42, w, 10), L"-42") && _i64tow_s(-42, w, 3, 10) == ERANGE && w[0] == 0);
    CHECK(_ultow_s(7, w, sizeof w / 2, 2) == 0 && !wcscmp(w, L"111") && _ultow_s(7, NULL, 4, 2) == EINVAL && _itow_s(-1, w, 70, 2) == 0 && wcslen(w) == 32);
    _set_invalid_parameter_handler(old_ip);
}

/* conversions and case (src/msvcrt.cpp, src/msvcrt_mbcs.cpp): bugs were NULL sources read through in
 * mbstowcs/wcstombs/mbsrtowcs/wcsrtombs, *src always NULL after mbsrtowcs/wcsrtombs, wcstombs_s cutting a
 * UTF-8 character, _strlwr writing to unchanged bytes (string literals), _strlwr_s ignoring its size,
 * _mbbtype calling unprintable bytes single characters */
static void test_conv_case(void)
{
    MBF(size_t, mbstowcs, (wchar_t *, const char *, size_t)); MBF(size_t, wcstombs, (char *, const wchar_t *, size_t));
    MBF(size_t, mbsrtowcs, (wchar_t *, const char **, size_t, mbstate_t *)); MBF(size_t, wcsrtombs, (char *, const wchar_t **, size_t, mbstate_t *));
    MBF(int, wcstombs_s, (size_t *, char *, size_t, const wchar_t *, size_t)); MBF(int, _wcstombs_s_l, (size_t *, char *, size_t, const wchar_t *, size_t, _locale_t));
    MBF(int, _mbstowcs_s_l, (size_t *, wchar_t *, size_t, const char *, size_t, _locale_t));
    MBF(char *, _strlwr, (char *)); MBF(char *, _strupr, (char *)); MBF(int, _strlwr_s, (char *, size_t)); MBF(int, _strupr_s, (char *, size_t));
    MBF(int, _strupr_s_l, (char *, size_t, _locale_t)); MBF(char *, _strlwr_l, (char *, _locale_t)); MBF(int, _mbbtype, (unsigned char, int));
    char *(__cdecl *msetlocale)(int, const char *) = crt("setlocale");
    size_t (__cdecl *u_mbsrtowcs)(wchar_t *, const char **, size_t, mbstate_t *) = ucrt("mbsrtowcs");
    size_t (__cdecl *u_wcsrtombs)(char *, const wchar_t **, size_t, mbstate_t *) = ucrt("wcsrtombs");
    int (__cdecl *u_wcstombs_s)(size_t *, char *, size_t, const wchar_t *, size_t) = ucrt("wcstombs_s");
    int (__cdecl *u__wcstombs_s_l)(size_t *, char *, size_t, const wchar_t *, size_t, _locale_t) = ucrt("_wcstombs_s_l");
    int (__cdecl *u__mbstowcs_s_l)(size_t *, wchar_t *, size_t, const char *, size_t, _locale_t) = ucrt("_mbstowcs_s_l");
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    if (!mbstowcs || !wcstombs || !mbsrtowcs || !wcsrtombs || !wcstombs_s || !_wcstombs_s_l || !_mbstowcs_s_l || !_strlwr || !_strupr || !_strlwr_s ||
        !_strupr_s || !_strupr_s_l || !_strlwr_l || !_mbbtype || !msetlocale || !u_mbsrtowcs || !u_wcsrtombs || !u_wcstombs_s || !u__wcstombs_s_l || !u__mbstowcs_s_l || !_set_invalid_parameter_handler) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    wchar_t w[8]; char a[16]; size_t r = 0;
    ip_calls = 0; errno = 0;
    CHECK(mbstowcs(w, NULL, 4) == (size_t)-1 && errno == EINVAL && ip_calls == 0);   /* (sweep324 p3.mbstowcs NULLs, p3.wcstombs NULLs) */
    errno = 0;
    CHECK(wcstombs(a, NULL, 4) == (size_t)-1 && errno == EINVAL && ip_calls == 0);
    CHECK(mbsrtowcs(w, NULL, 4, NULL) == (size_t)-1 && ip_calls == 0 && wcsrtombs(a, NULL, 4, NULL) == (size_t)-1 && ip_calls == 0);   /* (sweep368 none.msvcrt.mbsrtowcs(u,NULL,1,NULL), wcsrtombs(b,NULL,1,NULL): -1 errno=22 handler=0) */
    CHECK(setlocale(LC_ALL, ".utf8") != NULL && msetlocale(LC_ALL, ".utf8") == NULL);   /* UCRT UTF-8 (Win11 26100 RUN22 FF 2: msvcrt.dll is separate and rejects .utf8) */
    const char *src = "h\xC3\xA9llo", *p = src;
    CHECK(u_mbsrtowcs(NULL, &p, 0, NULL) == 5 && p == src);
    CHECK(u_mbsrtowcs(w, &p, 2, NULL) == 2 && w[0] == 'h' && w[1] == 0xE9 && p == src + 3);   /* stopped: *src past what was converted */
    CHECK(u_mbsrtowcs(w, &p, 8, NULL) == 3 && p == NULL && !wcscmp(w, L"llo"));               /* finished: NULL */
    const wchar_t *ws = L"\x20AC" L"ab", *wp = ws;
    CHECK(u_wcsrtombs(a, &wp, 2, NULL) == 0 && wp == ws);                                    /* the euro's 3 bytes do not fit */
    CHECK(u_wcsrtombs(a, &wp, 4, NULL) == 4 && wp == ws + 2 && !memcmp(a, "\xE2\x82\xAC" "a", 4));
    CHECK(u_wcsrtombs(a, &wp, 16, NULL) == 1 && wp == NULL && !strcmp(a, "b"));
    wp = ws;
    CHECK(u_wcsrtombs(NULL, &wp, 0, NULL) == 5 && wp == ws);
    CHECK(u_wcstombs_s(&r, a, 3, L"\x20AC", _TRUNCATE) == STRUNCATE && r == 1 && a[0] == 0);  /* bug: half a character */
    CHECK(u_wcstombs_s(&r, a, sizeof a, L"a\x20AC", 2) == 0 && r == 2 && !strcmp(a, "a"));    /* count cuts the euro: it goes */
    CHECK(u__wcstombs_s_l(&r, a, sizeof a, L"xy", _TRUNCATE, NULL) == 0 && r == 3 && !strcmp(a, "xy"));
    CHECK(_wcstombs_s_l(&r, a, sizeof a, L"xy", _TRUNCATE, NULL) == 0 && r == 3 && !strcmp(a, "xy"));
    CHECK(_mbstowcs_s_l(&r, w, 8, "xy", _TRUNCATE, NULL) == 0 && r == 3 && !wcscmp(w, L"xy") && _mbstowcs_s_l(&r, w, 8, NULL, 1, NULL) == EINVAL);
    /* unterminated sources ending right before a no-access page: only count (or what fits the buffer) is read
     * (bug: wcstombs_s read on to the source's NUL, mbstowcs_s one character past count) */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp) &&
          VirtualProtect(pg + 0x3000, 0x1000, PAGE_NOACCESS, &oldp));
    if (pg) {
        wchar_t *we = (wchar_t *)(pg + 0x1000) - 4;
        char *ae = (char *)pg + 0x3000 - 4;
        memcpy(we, L"abcd", 4 * sizeof(wchar_t));
        memcpy(ae, "abcd", 4);
        for (int c = 0; c < 2; c++) {   /* UTF-8, then "C" */
            CHECK(u_wcstombs_s(&r, a, sizeof a, we, 4) == 0 && r == 5 && !strcmp(a, "abcd"));
            CHECK(u__wcstombs_s_l(&r, a, 3, we, _TRUNCATE, NULL) == STRUNCATE && r == 3 && !strcmp(a, "ab"));
            CHECK(u_wcstombs_s(&r, a, 3, we, 8) == ERANGE && a[0] == 0);
            CHECK(wcstombs_s(&r, a, sizeof a, we, 4) == 0 && r == 5 && !strcmp(a, "abcd"));
            CHECK(_wcstombs_s_l(&r, a, 3, we, _TRUNCATE, NULL) == STRUNCATE && r == 3 && !strcmp(a, "ab"));
            CHECK(wcstombs_s(&r, a, 3, we, 8) == ERANGE && a[0] == 0);
            CHECK(u__mbstowcs_s_l(&r, w, 8, ae, 4, NULL) == 0 && r == 5 && !wcscmp(w, L"abcd"));
            CHECK(u__mbstowcs_s_l(&r, w, 3, ae, _TRUNCATE, NULL) == STRUNCATE && r == 3 && !wcscmp(w, L"ab"));
            CHECK(_mbstowcs_s_l(&r, w, 8, ae, 4, NULL) == 0 && r == 5 && !wcscmp(w, L"abcd"));
            CHECK(_mbstowcs_s_l(&r, w, 3, ae, _TRUNCATE, NULL) == STRUNCATE && r == 3 && !wcscmp(w, L"ab"));
            setlocale(LC_ALL, "C");
        }
        CHECK(mbstowcs(w, ae, 4) == 4 && wcstombs(a, we, 4) == 4 && !memcmp(a, "abcd", 4));
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    /* count is wide characters, not bytes (bug: a DBCS string was cut to count bytes) */
    if (msetlocale(LC_ALL, ".932"))
        CHECK(_mbstowcs_s_l(&r, w, 8, "\x82\xa0\x82\xa2", 2, NULL) == 0 && r == 3 && w[0] == 0x3042 && w[1] == 0x3044);
    msetlocale(LC_ALL, "C");
    /* case: only the bytes that change are written (a literal passes), ASCII only */
    CHECK(!strcmp(_strlwr((char *)"already lower"), "already lower") && !strcmp(_strupr((char *)"ALREADY UPPER 1"), "ALREADY UPPER 1"));
    strcpy(a, "MiXed\xC3\x89");
    CHECK(!strcmp(_strlwr(a), "mixed\xC3\x89") && !strcmp(_strupr(a), "MIXED\xC3\x89") && _strlwr(NULL) == NULL);
    errno = 0;
    CHECK(_strlwr_s(NULL, 4) == EINVAL && errno == EINVAL && _strlwr_s(a, 0) == EINVAL && !a[0] && a[1] == 'I');   /* size 0: emptied (Win11 26100, sweep324 p3._strlwr_s size0) */
    strcpy(a, "GoRrIsTeR");
    CHECK(_strlwr_s(a, 5) == EINVAL && !memcmp(a, "\0oRrIsTeR", 10));                     /* unterminated within the size: emptied */
    strcpy(a, "GoRrIsTeR");
    CHECK(_strlwr_s(a, 10) == 0 && !strcmp(a, "gorrister") && _strupr_s(a, 10) == 0 && !strcmp(a, "GORRISTER") && _strupr_s_l(a, 10, NULL) == 0);
    CHECK(!strcmp(_strlwr_l(a, NULL), "gorrister"));
    /* _mbbtype on the UTF-8 page: bytes the locale does not print are illegal */
    CHECK(_mbbtype('a', 0) == 0 && _mbbtype(0xE9, 0) == -1 && _mbbtype(0x1F, 0) == -1 && _mbbtype('a', 1) == -1);
    _set_invalid_parameter_handler(old_ip);
}


/* ---- i386 _ftol family (src/msvcrt_math32.cpp): x87 value in, ST(0) popped, EDX:EAX out ---- */
#ifndef _WIN64
static unsigned long long call_ftol(void *fn, long double v, unsigned short *cw_after, int *top_delta)
{
    unsigned long long r; unsigned short sw0, sw1, cw;
    __asm__ volatile("fnstsw %w0" : "=m"(sw0));
    __asm__ volatile("movl $0xdeadbeef, %%edx\n\tfldt %1\n\tcall *%2" : "=A"(r) : "m"(v), "r"(fn) : "ecx", "memory");
    __asm__ volatile("fnstsw %w0\n\tfnstcw %w1" : "=m"(sw1), "=m"(cw));
    if (cw_after) *cw_after = cw;
    if (top_delta) *top_delta = ((sw1 >> 11) & 7) - ((sw0 >> 11) & 7);
    return r;
}
static void set_cw(unsigned short cw) { __asm__ volatile("fnclex\n\tfldcw %0" : : "m"(cw)); }
static unsigned short get_sw(void) { unsigned short sw; __asm__ volatile("fnstsw %w0" : "=m"(sw)); return sw; }
static volatile DWORD veh_code; static volatile uintptr_t veh_addr; static volatile LONG veh_count;
static LONG CALLBACK fp_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if ((c < 0xC000008D || c > 0xC0000093) && c != 0xC00002B4 && c != 0xC00002B5) return EXCEPTION_CONTINUE_SEARCH;
    veh_code = c; veh_count++;
    veh_addr = (uintptr_t)ep->ContextRecord->Eip;
    CONTEXT *x = ep->ContextRecord;
    /* clear the pending exception and mask everything, in both the FSAVE and the FXSAVE image */
    x->FloatSave.StatusWord &= ~0x80ffu; x->FloatSave.ControlWord |= 0x3f;
    WORD *fx = (WORD *)x->ExtendedRegisters;
    fx[1] &= ~0x80ff; fx[0] |= 0x3f;
    DWORD mxcsr; memcpy(&mxcsr, x->ExtendedRegisters + 24, 4); mxcsr = (mxcsr | 0x1f80) & ~0x3fu; memcpy(x->ExtendedRegisters + 24, &mxcsr, 4);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_ftol(void)
{
    void *ftol = crt("_ftol"), *ftol2 = crt("_ftol2"), *sse = crt("_ftol2_sse"), *excpt = crt("_ftol2_sse_excpt");
    if (!ftol || !ftol2 || !sse || !excpt) return;
    unsigned short cw0; __asm__ volatile("fnstcw %w0" : "=m"(cw0));
    void *fns[2] = { ftol, ftol2 };
    for (int i = 0; i < 2; i++) {
        unsigned short cw; int top = 99;
        set_cw(0x27f);                                         /* round to nearest, all masked, 53-bit */
        CHECK((long long)call_ftol(fns[i], 2.7L, &cw, &top) == 2);
        CHECK(cw == 0x27f && top == 0);                        /* control word restored, operand popped */
        CHECK((long long)call_ftol(fns[i], -2.7L, NULL, NULL) == -2);   /* truncation toward zero, not floor */
        CHECK((long long)call_ftol(fns[i], 0.0L, NULL, NULL) == 0 && (long long)call_ftol(fns[i], -0.9L, NULL, NULL) == 0);
        CHECK(call_ftol(fns[i], 3e9L, NULL, NULL) == 3000000000ULL);   /* 64-bit result: EDX is written */
        CHECK((long long)call_ftol(fns[i], -1e15L, NULL, NULL) == -1000000000000000LL);
        set_cw(0x37f);                                         /* 64-bit precision: the extended value is converted as is */
        CHECK(call_ftol(fns[i], 9223372036854775807.0L, NULL, NULL) == 0x7fffffffffffffffULL);   /* 2^63 - 1: not a double */
        CHECK(call_ftol(fns[i], 9223372036854775806.5L, NULL, NULL) == 0x7ffffffffffffffeULL);
        CHECK(call_ftol(fns[i], 9007199254740993.0L, NULL, NULL) == 9007199254740993ULL);   /* 2^53 + 1 keeps its last bit */
        set_cw(0xb7f);                                         /* the program rounds up: still truncated, its mode kept */
        CHECK((long long)call_ftol(fns[i], 2.2L, &cw, &top) == 2 && cw == 0xb7f && top == 0);
        CHECK((long long)call_ftol(fns[i], -2.2L, NULL, NULL) == -2);
        /* misuse: out of range, infinity and NaN give the integer indefinite and raise IE */
        set_cw(0x27f);
        CHECK(call_ftol(fns[i], 1e19L, NULL, NULL) == 0x8000000000000000ULL && (get_sw() & 1));
        set_cw(0x27f);
        CHECK(call_ftol(fns[i], -1e300L, NULL, NULL) == 0x8000000000000000ULL);
        CHECK(call_ftol(fns[i], __builtin_infl(), NULL, NULL) == 0x8000000000000000ULL);
        CHECK(call_ftol(fns[i], __builtin_nanl(""), &cw, &top) == 0x8000000000000000ULL && cw == 0x27f && top == 0);
        set_cw(0x27f);
        CHECK(call_ftol(fns[i], -9223372036854775808.0L, NULL, NULL) == 0x8000000000000000ULL && !(get_sw() & 1));   /* -2^63 fits */
    }
    /* _ftol2_sse: the 32-bit cast; EDX is not part of the result */
    {
        unsigned short cw; int top = 99;
        set_cw(0x27f);
        CHECK((int)call_ftol(sse, 3.99L, &cw, &top) == 3 && cw == 0x27f && top == 0);
        CHECK((int)call_ftol(sse, -3.99L, NULL, NULL) == -3);
        CHECK((int)call_ftol(sse, 2147483647.0L, NULL, NULL) == 2147483647);
        CHECK((unsigned)call_ftol(sse, 3e9L, NULL, NULL) == 0x80000000u);         /* out of int range: indefinite, not the low bits */
        CHECK((unsigned)call_ftol(sse, -2147483649.0L, NULL, NULL) == 0x80000000u);
        CHECK((unsigned)call_ftol(sse, __builtin_nanl(""), &cw, &top) == 0x80000000u && top == 0);
        CHECK((call_ftol(sse, 1.0L, NULL, NULL) >> 32) == 0xdeadbeefu);           /* EDX untouched, as in msvcrt.dll */
        set_cw(0xf7f);                                                             /* chop mode: still a truncation */
        CHECK((int)call_ftol(sse, -7.5L, &cw, NULL) == -7 && cw == 0xf7f);
    }
    /* _ftol2_sse_excpt: SSE while all x87 exceptions are masked, the x87 path otherwise */
    set_cw(0x27f);
    CHECK((unsigned)call_ftol(excpt, 3e9L, NULL, NULL) == 0x80000000u);
    CHECK((int)call_ftol(excpt, -5.5L, NULL, NULL) == -5);
    set_cw(0x27e);                                                                 /* invalid-operation unmasked */
    unsigned short cw; int top = 99;
    CHECK(call_ftol(excpt, 3e9L, &cw, &top) == 3000000000ULL && cw == 0x27e && top == 0);   /* fits 64 bits: no fault */
    set_cw(cw0);
    /* unmasked exceptions reach the program's handlers with the CRT's code as the faulting place (bug:
     * SIGFPE inside the helpers counted as a crash in Titania and killed the process) */
    {
        PVOID h = AddVectoredExceptionHandler(1, fp_veh);
        struct { void *fn; unsigned short cw; unsigned mx; long double v; DWORD code; long long expect; int check_result; } fc[] = {
            { ftol, 0x27e, 0x1f80, 1e30L, 0xC0000090, 0, 0 },                 /* invalid operation unmasked: out of range */
            { ftol, 0x25f, 0x1f80, 1.5L, 0xC000008F, 1, 1 },                  /* inexact unmasked: the value is stored, then the fault */
            { ftol2, 0x27e, 0x1f80, __builtin_nanl(""), 0xC0000090, 0, 0 },
            { excpt, 0x27e, 0x1f80, 1e30L, 0xC0000090, 0, 0 },                /* an unmasked x87 exception: the x87 path */
            { sse, 0x27f, 0x1f00, 1e30L, 0xC00002B5, (int)0x80000000, 1 },    /* SSE invalid unmasked in MXCSR: #XM */
        };
        for (int i = 0; i < 5; i++) {
            unsigned mx0; __asm__ volatile("stmxcsr %0" : "=m"(mx0));
            unsigned mx = fc[i].mx;
            veh_code = 0; veh_addr = 0; veh_count = 0;
            set_cw(fc[i].cw);
            __asm__ volatile("ldmxcsr %0" : : "m"(mx));
            unsigned long long r = call_ftol(fc[i].fn, fc[i].v, NULL, NULL);
            __asm__ volatile("ldmxcsr %0" : : "m"(mx0));
            set_cw(cw0);
            if (veh_code != fc[i].code || veh_count != 1 || veh_addr < (uintptr_t)ftol || veh_addr > (uintptr_t)excpt + 64 ||   /* all four sit together */
                
                (fc[i].check_result && (int)r != (int)fc[i].expect)) {
                printf("FAIL ftol fault %d: code %#lx count %ld addr %#lx (fn %p) r %#llx\n", i, veh_code, veh_count, (unsigned long)veh_addr, fc[i].fn, r);
                fails++;
            }
        }
        RemoveVectoredExceptionHandler(h);
        /* an x87 instruction that faults with the exception unmasked leaves its operand on the stack, as the
         * hardware does: empty it (bug in this test: three leaked registers made later x87 code overflow) */
        __asm__ volatile("fninit");
        set_cw(cw0);
    }
    /* ntdll exports the same functions */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(GetProcAddress(nt, "_ftol") != NULL);
    if (GetProcAddress(nt, "_ftol")) CHECK((long long)call_ftol((void *)GetProcAddress(nt, "_ftol"), -9.99L, NULL, NULL) == -9);
}
#else
static void test_ftol(void) {}
#endif

/* ---- _tzset and the zone globals (src/msvcrt.cpp): runs as "crtext.exe tz" with the host's TZ=Europe/Berlin ---- */
typedef struct { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; } TM9;
static TM9 *lt64(long long t) { TM9 *(__cdecl *f)(const long long *) = (TM9 *(__cdecl *)(const long long *))crt("_localtime64"); return f(&t); }
static int lt_is(long long t, int y, int mon, int d, int h, int mi, int s, int dst)
{
    TM9 *m = lt64(t);
    int ok = m && m->tm_year == y - 1900 && m->tm_mon == mon - 1 && m->tm_mday == d && m->tm_hour == h && m->tm_min == mi && m->tm_sec == s && m->tm_isdst == dst;
    if (!ok && m) printf("  localtime(%lld) = %d-%d-%d %d:%d:%d dst %d\n", t, m->tm_year + 1900, m->tm_mon + 1, m->tm_mday, m->tm_hour, m->tm_min, m->tm_sec, m->tm_isdst);
    return ok;
}
static volatile LONG tz_thread_bad;
static DWORD WINAPI tzset_thread(void *p)
{
    void (__cdecl *tzs)(void) = (void (__cdecl *)(void))p;
    for (int i = 0; i < 300; i++) { tzs(); TM9 *m = lt64(1705320000); if (!m || m->tm_hour != 4 || m->tm_isdst) InterlockedIncrement(&tz_thread_bad); }
    return 0;
}
static int test_tz_child(void)
{
    int *tzp = (int *)crt("_timezone"), *dl = (int *)crt("_daylight"), *bias = (int *)crt("_dstbias");
    char **names = (char **)crt("_tzname");
    void (__cdecl *tzs)(void) = (void (__cdecl *)(void))crt("_tzset");
    int (__cdecl *penv)(const char *) = (int (__cdecl *)(const char *))crt("_putenv");
    int (__cdecl *get_tz)(long *) = (int (__cdecl *)(long *))crt("_get_timezone");
    int (__cdecl *get_dst)(long *) = (int (__cdecl *)(long *))crt("_get_dstbias");
    int (__cdecl *get_dl)(int *) = (int (__cdecl *)(int *))crt("_get_daylight");
    int (__cdecl *get_name)(size_t *, char *, size_t, int) = (int (__cdecl *)(size_t *, char *, size_t, int))crt("_get_tzname");
    long long (__cdecl *mk64)(TM9 *) = (long long (__cdecl *)(TM9 *))crt("_mktime64");
    size_t (__cdecl *sft)(char *, size_t, const char *, const TM9 *) = (size_t (__cdecl *)(char *, size_t, const char *, const TM9 *))crt("strftime");
    size_t (__cdecl *usft)(char *, size_t, const char *, const TM9 *) =
        (size_t (__cdecl *)(char *, size_t, const char *, const TM9 *))GetProcAddress(LoadLibraryA("ucrtbase.dll"), "strftime");
    void (__cdecl *ft64)(struct __timeb64 *) = (void (__cdecl *)(struct __timeb64 *))crt("_ftime64");
    if (!tzp || !dl || !bias || !names || !tzs || !penv || !get_tz || !get_dst || !get_dl || !get_name || !mk64 || !sft || !usft || !ft64) return 1;
    {   /* the first wide classification sets up its tables: errno stays as it was (bug: newlocale's ENOENT leaked) */
        long (__cdecl *wtol_)(const wchar_t *, wchar_t **, int) = (long (__cdecl *)(const wchar_t *, wchar_t **, int))crt("wcstol");
        errno = 0;
        CHECK(wtol_ && wtol_(L"\x00a0 42", NULL, 10) == 42 && errno == 0);
    }
    int32_t *(__cdecl *p_dstbias)(void) = (int32_t *(__cdecl *)(void))crt386("__p__dstbias");
    CHECK(!p_dstbias || p_dstbias() == (int32_t *)bias);
    CHECK(!GetProcAddress(LoadLibraryA("ucrtbase.dll"), "__p__dstbias"));   /* the UCRT has none */
    /* before the first _tzset: the CRT's built-in Pacific defaults (msvcrt.dll and the UCRT) */
    CHECK(*tzp == 28800 && *dl == 1 && *bias == -3600 && !strcmp(names[0], "PST") && !strcmp(names[1], "PDT"));
    /* the host's TZ is not part of the Windows environment (bug: "Europe/Berlin" read as zone "Eur" at UTC+0) */
    char ev[64];
    SetLastError(0xdead);
    CHECK(!GetEnvironmentVariableA("TZ", ev, sizeof ev) && GetLastError() == ERROR_ENVVAR_NOT_FOUND);
    /* an explicit _tzset does not count as the CRT's first-time setup: the first localtime reads TZ again
     * (bug: _tzset set the flag, so the TZ changed after it was ignored) */
    CHECK(penv("TZ=EST5EDT") == 0);
    tzs();
    CHECK(*tzp == 18000 && !strcmp(names[0], "EST"));
    CHECK(penv("TZ=PST8PDT") == 0);
    CHECK(lt_is(1705320000, 2024, 1, 15, 4, 0, 0, 0) && *tzp == 28800 && !strcmp(names[0], "PST"));
    CHECK(lt_is(1705320000, 2024, 1, 15, 4, 0, 0, 0));          /* only the first conversion reads it */
    {   /* localtime_s converts like localtime (bug: it asked the host's zone, ignoring TZ) */
        int (__cdecl *lts64)(TM9 *, const long long *) = (int (__cdecl *)(TM9 *, const long long *))crt("_localtime64_s");
        int (__cdecl *lts32)(TM9 *, const int *) = (int (__cdecl *)(TM9 *, const int *))crt("_localtime32_s");
        int (__cdecl *ults64)(TM9 *, const long long *) =
            (int (__cdecl *)(TM9 *, const long long *))GetProcAddress(LoadLibraryA("ucrtbase.dll"), "_localtime64_s");
        TM9 a, b, c; long long t = 1719835200; int t32 = 1719835200;
        CHECK(lts64 && lts32 && ults64);
        if (lts64 && lts32 && ults64) {
            CHECK(lts64(&a, &t) == 0 && a.tm_hour == 5 && a.tm_isdst == 1 && a.tm_mday == 1);
            CHECK(lts32(&b, &t32) == 0 && !memcmp(&a, &b, sizeof a));
            CHECK(ults64(&c, &t) == 0 && !memcmp(&a, &c, sizeof a));
            CHECK(!memcmp(&a, lt64(t), sizeof a));
            c.tm_isdst = -1;
            CHECK(mk64(&c) == t);                                    /* mktime(localtime_s(t)) == t */
            errno = 0; memset(&a, 0, sizeof a);
            CHECK(lts64(&a, NULL) == EINVAL && errno == EINVAL && a.tm_hour == -1);
            t = -1; CHECK(lts64(&a, &t) == EINVAL);
        }
    }
    CHECK(penv("TZ=") == 0);
    /* no TZ: GetTimeZoneInformation's values and full names */
    tzs();
    CHECK(*tzp == -3600 && *dl == 1 && *bias == -3600);
    CHECK(!strcmp(names[0], "W. Europe Standard Time") && !strcmp(names[1], "W. Europe Daylight Time"));
    CHECK(lt_is(1719835200, 2024, 7, 1, 14, 0, 0, 1) && lt_is(1705320000, 2024, 1, 15, 13, 0, 0, 0));
    TM9 *m = lt64(1719835200); TM9 jul = *m; char b[64];
    CHECK(sft(b, sizeof b, "%Z|%z", &jul) && !strcmp(b, "W. Europe Daylight Time|W. Europe Daylight Time"));   /* msvcrt.dll: %z is the name */
    CHECK(usft(b, sizeof b, "%Z|%z", &jul) && !strcmp(b, "W. Europe Daylight Time|+0200"));                    /* UCRT: %z the offset */
    TM9 jan = *lt64(1705320000);
    CHECK(usft(b, sizeof b, "%Z %z", &jan) && !strcmp(b, "W. Europe Standard Time +0100"));
    /* TZ in the program's environment: three-letter names, the offset, the US summer-time rules */
    CHECK(penv("TZ=PST8PDT") == 0);
    CHECK(*tzp == -3600);                                       /* nothing changes before _tzset */
    tzs();
    CHECK(*tzp == 28800 && *dl == 'P' && *bias == -3600 && !strcmp(names[0], "PST") && !strcmp(names[1], "PDT"));   /* _daylight is the character */
    CHECK(lt_is(1719835200, 2024, 7, 1, 5, 0, 0, 1) && lt_is(1705320000, 2024, 1, 15, 4, 0, 0, 0));
    CHECK(lt_is(1710064800, 2024, 3, 10, 3, 0, 0, 1) && lt_is(1710064799, 2024, 3, 10, 1, 59, 59, 0));     /* 2nd Sunday of March, 02:00 */
    CHECK(lt_is(1730624400, 2024, 11, 3, 1, 0, 0, 0) && lt_is(1730624399, 2024, 11, 3, 1, 59, 59, 1));     /* 1st Sunday of November, 02:00 summer time */
    CHECK(lt_is(1143972000, 2006, 4, 2, 3, 0, 0, 1) && lt_is(1162112400, 2006, 10, 29, 1, 0, 0, 0));       /* before 2007: 1st Sunday of April .. last of October */
    CHECK(lt_is(514980000, 1986, 4, 27, 3, 0, 0, 1) && lt_is(514375200, 1986, 4, 20, 2, 0, 0, 0));         /* before 1987: the last Sunday of April */
    jul = *lt64(1719835200);
    CHECK(sft(b, sizeof b, "%Z", &jul) && !strcmp(b, "PDT") && usft(b, sizeof b, "%z", &jul) && !strcmp(b, "-0700"));
    {   /* mktime: the fields plus _timezone, plus _dstbias in summer time; tm_isdst decides when set */
        TM9 t = { 0, 0, 5, 1, 6, 124, 0, 0, -1 };
        CHECK(mk64(&t) == 1719835200 && t.tm_isdst == 1 && t.tm_hour == 5);
        TM9 u = { 0, 0, 5, 1, 6, 124, 0, 0, 0 };              /* "standard time" in July: an hour later */
        CHECK(mk64(&u) == 1719838800 && u.tm_isdst == 1 && u.tm_hour == 6);
        TM9 w = { 0, 0, 4, 15, 0, 124, 0, 0, 1 };             /* "summer time" in January: an hour earlier */
        CHECK(mk64(&w) == 1705316400 && w.tm_isdst == 0 && w.tm_hour == 3);
        TM9 x = { 0, 0, 4, 15, 0, 124, 0, 0, -1 };
        CHECK(mk64(&x) == 1705320000 && x.tm_isdst == 0 && x.tm_wday == 1 && x.tm_yday == 14);
    }
    {   /* _ftime: minutes west in standard time, the CRT's summer-time flag */
        struct __timeb64 tb; memset(&tb, 0x55, sizeof tb);
        ft64(&tb);
        TIME_ZONE_INFORMATION z;                                     /* the flag is the system zone's (test_ftime_dst_child) */
        DWORD id = GetTimeZoneInformation(&z);
        CHECK(tb.timezone == 480 && tb.dstflag == (id == TIME_ZONE_ID_DAYLIGHT && z.DaylightDate.wMonth && z.DaylightBias));
    }
    /* the globals are read on each conversion: a program's own store counts (bug on x64: _timezone was a
     * 64-bit long, so this 4-byte store over a negative value left 0xffffffff in the upper half) */
    *tzp = -3600; *tzp = 3600;
    *dl = 0;
    CHECK(lt_is(1705320000, 2024, 1, 15, 11, 0, 0, 0) && lt_is(1719835200, 2024, 7, 1, 11, 0, 0, 0));
    /* misuse of the TZ syntax: Windows' parser, character for character */
    struct { const char *tz; int zone, daylight; const char *n0, *n1; } cases[] = {
        { "TZ=GMT-1:30", -5400, 0, "GMT", "" }, { "TZ=EST+5:00:30EDT", 18030, 'E', "EST", "EDT" }, { "TZ=AB", 0, 0, "AB", "" },
        { "TZ=PST 8PDT", 28800, ' ', "PST", " 8P" }, { "TZ=XYZ-01", -3600, 0, "XYZ", "" }, { "TZ=ABCDEFG", 0, 'D', "ABC", "DEF" },
        { "TZ=UTC0", 0, 0, "UTC", "" }, { "TZ=JST-9JDT", -32400, 'J', "JST", "JDT" }, { "TZ=NZT-12:45:59NZD", -45959, 'N', "NZT", "NZD" },
        { "TZ=X", 0, 0, "X", "" }, { "TZ=ABC99999999", (int)(99999999u * 3600u), 0, "ABC", "" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        penv(cases[i].tz); tzs();
        if (!(*tzp == cases[i].zone && *dl == cases[i].daylight && !strcmp(names[0], cases[i].n0) && !strcmp(names[1], cases[i].n1))) {
            printf("FAIL %s: %d %d '%s' '%s'\n", cases[i].tz, *tzp, *dl, names[0], names[1]); fails++;
        }
        CHECK(*bias == -3600);                                  /* TZ leaves _dstbias alone */
    }
    penv("TZ=GMT0"); tzs();
    CHECK(lt_is(1719835200, 2024, 7, 1, 12, 0, 0, 0));          /* no summer-time name: no summer time */
    /* _get_timezone & co. write a 32-bit long (bug on x64: 8 bytes were written into the caller's 4) */
    {
        int v[2] = { 0x55, 0x55 }; long l; int d;
        CHECK(get_tz((long *)v) == 0 && v[0] == 0 && v[1] == 0x55);
        v[0] = v[1] = 0x55;
        CHECK(get_dst((long *)v) == 0 && v[0] == -3600 && v[1] == 0x55);
        errno = 0; CHECK(get_tz(NULL) == EINVAL && errno == EINVAL);
        errno = 0; CHECK(get_dst(NULL) == EINVAL && errno == EINVAL);
        errno = 0; CHECK(get_dl(NULL) == EINVAL && errno == EINVAL);
        CHECK(get_dl(&d) == 0 && d == 0 && get_tz(&l) == 0);
    }
    {   /* _get_tzname: sizes, the index, and the buffer emptied before the index is checked */
        size_t r = 99; char nb[8] = "xxxxxxx";
        CHECK(get_name(&r, NULL, 0, 0) == 0 && r == 4);
        CHECK(get_name(&r, nb, sizeof nb, 0) == 0 && r == 4 && !strcmp(nb, "GMT"));
        CHECK(get_name(&r, nb, sizeof nb, 1) == 0 && r == 1 && nb[0] == 0);
        strcpy(nb, "abc"); r = 99;
        CHECK(get_name(&r, nb, 3, 0) == ERANGE && r == 4);
        strcpy(nb, "abc"); errno = 0;
        CHECK(get_name(&r, nb, sizeof nb, 2) == EINVAL && errno == EINVAL && nb[0] == 0);
        strcpy(nb, "abc");
        CHECK(get_name(NULL, nb, sizeof nb, 0) == EINVAL && nb[0] == 0);
        CHECK(get_name(&r, nb, 0, 0) == EINVAL && get_name(&r, NULL, 4, 0) == EINVAL);
        CHECK(get_name(&r, NULL, 0, -1) == EINVAL);
    }
    /* _tzset from several threads while others convert */
    penv("TZ=PST8PDT"); tzs();
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, tzset_thread, (void *)tzs, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(tz_thread_bad == 0);
    /* TZ removed: back to the system's zone */
    penv("TZ="); tzs();
    CHECK(*tzp == -3600 && *dl == 1 && !strcmp(names[0], "W. Europe Standard Time"));
    CHECK(lt_is(1719835200, 2024, 7, 1, 14, 0, 0, 1));
    printf(fails ? "CRTEXT TZ FAILED\n" : "CRTEXT TZ OK\n");
    return fails;
}

/* ---- temporary names (src/msvcrt_extra.cpp): msvcrt.dll's and the UCRT's tmpnam, _tempnam, _mktemp ---- */
static void b32s(unsigned v, char *o) { char t[16]; int n = 0; for (; v; v >>= 5) t[n++] = "0123456789abcdefghijklmnopqrstuv"[v & 31]; for (int i = 0; i < n; i++) o[i] = t[n - 1 - i]; o[n] = 0; }
static void b36s(unsigned v, char *o) { char t[16]; int n = 0; for (; v; v /= 36) t[n++] = "0123456789abcdefghijklmnopqrstuvwxyz"[v % 36]; for (int i = 0; i < n; i++) o[i] = t[n - 1 - i]; o[n] = 0; }
static void touch(const char *p) { HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h); }
static char mt_thread_name[16];
static DWORD WINAPI mktemp_thread(void *p) { char *(__cdecl *mk)(char *) = (char *(__cdecl *)(char *))p; strcpy(mt_thread_name, "qXXXXXX"); return mk(mt_thread_name) ? GetCurrentThreadId() : 0; }
static void test_tempnames(void)
{
    char *(__cdecl *tn)(char *) = (char *(__cdecl *)(char *))crt("tmpnam");
    wchar_t *(__cdecl *wtn)(wchar_t *) = (wchar_t *(__cdecl *)(wchar_t *))crt("_wtmpnam");
    int (__cdecl *tns)(char *, size_t) = (int (__cdecl *)(char *, size_t))crt("tmpnam_s");
    int (__cdecl *wtns)(wchar_t *, size_t) = (int (__cdecl *)(wchar_t *, size_t))crt("_wtmpnam_s");
    char *(__cdecl *tpn)(const char *, const char *) = (char *(__cdecl *)(const char *, const char *))crt("_tempnam");
    wchar_t *(__cdecl *wtpn)(const wchar_t *, const wchar_t *) = (wchar_t *(__cdecl *)(const wchar_t *, const wchar_t *))crt("_wtempnam");
    char *(__cdecl *mk)(char *) = (char *(__cdecl *)(char *))crt("_mktemp");
    wchar_t *(__cdecl *wmk)(wchar_t *) = (wchar_t *(__cdecl *)(wchar_t *))crt("_wmktemp");
    int (__cdecl *mks)(char *, size_t) = (int (__cdecl *)(char *, size_t))crt("_mktemp_s");
    int (__cdecl *wmks)(wchar_t *, size_t) = (int (__cdecl *)(wchar_t *, size_t))crt("_wmktemp_s");
    int (__cdecl *penv)(const char *) = (int (__cdecl *)(const char *))crt("_putenv");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    char *(__cdecl *utn)(char *) = (char *(__cdecl *)(char *))GetProcAddress(ucrt, "tmpnam");
    wchar_t *(__cdecl *uwtn)(wchar_t *) = (wchar_t *(__cdecl *)(wchar_t *))GetProcAddress(ucrt, "_wtmpnam");
    int (__cdecl *utns)(char *, size_t) = (int (__cdecl *)(char *, size_t))GetProcAddress(ucrt, "tmpnam_s");
    int (__cdecl *uwtns)(wchar_t *, size_t) = (int (__cdecl *)(wchar_t *, size_t))GetProcAddress(ucrt, "_wtmpnam_s");
    char *(__cdecl *umk)(char *) = (char *(__cdecl *)(char *))GetProcAddress(ucrt, "_mktemp");
    if (!tn || !wtn || !tns || !wtns || !tpn || !wtpn || !mk || !wmk || !mks || !wmks || !penv || !utn || !uwtn || !utns || !uwtns || !umk) { CHECK(0); return; }
    char pid[16], exp[64], buf[64], cwd[MAX_PATH]; wchar_t wbuf[64], wexp[64];
    b32s(GetCurrentProcessId(), pid);
    GetCurrentDirectoryA(sizeof cwd, cwd);
    CHECK(SetCurrentDirectoryA("C:\\windows\\temp"));            /* "\s..." names: the root of C: */

    /* msvcrt.dll tmpnam: "\s<pid>." first, then base-32 extensions; the static buffer is reused */
    sprintf(exp, "\\s%s.", pid);
    char *r = tn(NULL);
    CHECK(r && !strcmp(r, exp));
    sprintf(exp, "\\s%s.1", pid);
    CHECK(tn(buf) == buf && !strcmp(buf, exp));
    char *r2 = tn(NULL);
    sprintf(exp, "\\s%s.2", pid);
    CHECK(r2 == r && !strcmp(r2, exp));
    sprintf(exp, "C:\\s%s.3", pid); touch(exp);                 /* an existing name is skipped */
    sprintf(exp, "\\s%s.4", pid);
    CHECK(tn(buf) == buf && !strcmp(buf, exp));
    sprintf(exp, "C:\\s%s.3", pid); DeleteFileA(exp);
    swprintf(wexp, 64, L"\\s%hs.", pid);                        /* _wtmpnam: its own counter */
    CHECK(wtn(wbuf) == wbuf && !wcscmp(wbuf, wexp));
    for (int i = 5; i < 0x40; i++) tn(buf);
    sprintf(exp, "\\s%s.20", pid);                               /* 0x40 in base 32 */
    CHECK(!strcmp(tn(NULL), exp));
    /* tmpnam_s: "\u", its own counter, sizes checked (bug: "\s" like tmpnam) */
    sprintf(exp, "\\u%s.", pid);
    CHECK(tns(buf, sizeof buf) == 0 && !strcmp(buf, exp));
    sprintf(exp, "\\u%s.1", pid);
    CHECK(tns(buf, sizeof buf) == 0 && !strcmp(buf, exp));
    swprintf(wexp, 64, L"\\u%hs.", pid);
    CHECK(wtns(wbuf, 64) == 0 && !wcscmp(wbuf, wexp));
    errno = 0; CHECK(tns(NULL, 10) == EINVAL && errno == EINVAL);
    strcpy(buf, "x"); errno = 0; CHECK(tns(buf, 0) == EINVAL && errno == EINVAL && buf[0] == 'x');
    strcpy(buf, "xyz"); errno = 0; CHECK(tns(buf, 3) == ERANGE && errno == ERANGE && buf[0] == 0);
    sprintf(exp, "\\u%s.3", pid);                                /* the refused call used up its number */
    CHECK(tns(buf, sizeof buf) == 0 && !strcmp(buf, exp));
    errno = 0; CHECK(wtns(NULL, 10) == EINVAL && errno == EINVAL);
    /* the UCRT: in GetTempPath, pid and number in base 36, one letter and counter per function: tmpnam "s",
     * tmpnam_s "u", _wtmpnam "v", _wtmpnam_s "x", the first extension ".0" (Wine's ucrtbase file test;
     * bug: base 32, and the wide functions used the narrow letters and counters) */
    char tp[MAX_PATH], pid36[16]; GetTempPathA(sizeof tp, tp);
    b36s(GetCurrentProcessId(), pid36);
    sprintf(exp, "%ss%s.0", tp, pid36);
    r = utn(NULL);
    CHECK(r && !strcmp(r, exp));
    sprintf(exp, "%ss%s.1", tp, pid36);
    CHECK(utn(buf) == buf && !strcmp(buf, exp));
    swprintf(wexp, 64, L"%hsv%hs.0", tp, pid36);
    CHECK(uwtn(wbuf) == wbuf && !wcscmp(wbuf, wexp));
    swprintf(wexp, 64, L"%hsx%hs.0", tp, pid36);
    CHECK(uwtns(wbuf, 64) == 0 && !wcscmp(wbuf, wexp));
    sprintf(exp, "%su%s.0", tp, pid36);
    CHECK(utns(buf, sizeof buf) == 0 && !strcmp(buf, exp));
    errno = 0; CHECK(utns(buf, 5) == ERANGE && errno == ERANGE && buf[0] == 0);
    for (int i = 2; i < 36; i++) utns(buf, sizeof buf);
    sprintf(exp, "%su%s.10", tp, pid36);                          /* 36 in base 36 */
    CHECK(utns(buf, sizeof buf) == 0 && !strcmp(buf, exp));

    /* _tempnam: TMP first (when it exists), then dir, then the root; prefix + a decimal number */
    char tmpv[MAX_PATH]; DWORD tl = GetEnvironmentVariableA("TMP", tmpv, sizeof tmpv);
    CHECK(tl > 0);
    char *a = tpn("C:\\windows", "stq"), *b = tpn("C:\\nonexistent", "stq");
    size_t pl = strlen(tmpv);
    CHECK(a && b && !strncmp(a, tmpv, pl) && a[pl] == '\\' && !strncmp(a + pl + 1, "stq", 3));
    CHECK(a && b && atoi(b + pl + 4) == atoi(a + pl + 4) + 1 && strspn(a + pl + 4, "0123456789") == strlen(a + pl + 4));
    free(a); free(b);
    a = tpn(NULL, NULL);                                         /* no prefix: just the number */
    CHECK(a && a[pl] == '\\' && strspn(a + pl + 1, "0123456789") == strlen(a + pl + 1) && strlen(a + pl + 1) > 0);
    if (a) { int n = atoi(a + pl + 1); sprintf(exp, "%s\\%d", tmpv, n + 1); touch(exp);   /* an existing name is skipped */
             char *c = tpn(NULL, NULL); CHECK(c && atoi(c + pl + 1) == n + 2); free(c); DeleteFileA(exp); }
    free(a);
    penv("TMP=C:\\does\\not\\exist");
    a = tpn("C:\\windows\\", "ab");                              /* dir already ends in a backslash */
    CHECK(a && !strncmp(a, "C:\\windows\\ab", 13) && a[13] >= '0' && a[13] <= '9');
    free(a);
    penv("TMP=");
    a = tpn("C:\\nope", "ab");                                   /* neither TMP nor dir: the root */
    CHECK(a && !strncmp(a, "\\ab", 3) && a[3] >= '0' && a[3] <= '9');
    free(a);
    wchar_t *w = wtpn(L"C:\\windows", L"w\x20ac");
    CHECK(w && !wcsncmp(w, L"C:\\windows\\w\x20ac", 13) && w[13] >= '0' && w[13] <= '9');
    free(w);
    sprintf(exp, "TMP=%s", tmpv); penv(exp);
    w = wtpn(NULL, L"p");
    CHECK(w && w[pl] == '\\' && w[pl + 1] == 'p');
    free(w);

    /* _mktemp: the X's become a letter and the thread id's last five digits */
    SetCurrentDirectoryA(cwd);
    unsigned id = GetCurrentThreadId() % 100000;
    char t1[32] = "fnXXXXXX", e1[32];
    sprintf(e1, "fna%05u", id);
    CHECK(mk(t1) == t1 && !strcmp(t1, e1));
    touch(e1);
    strcpy(t1, "fnXXXXXX"); sprintf(exp, "fnb%05u", id);
    CHECK(mk(t1) == t1 && !strcmp(t1, exp));                     /* "fna..." exists: the next letter */
    strcpy(t1, "XXXXXX"); sprintf(exp, "a%05u", id);
    CHECK(mk(t1) == t1 && !strcmp(t1, exp));
    strcpy(t1, "fnXXXXXXX");                                     /* only the last six X's take part */
    sprintf(e1, "fnXa%05u", id);
    CHECK(mk(t1) == t1 && !strcmp(t1, e1));
    /* misuse */
    errno = 0; CHECK(mk(NULL) == NULL && errno == EINVAL);
    strcpy(t1, "fnXXXXX"); errno = 0;                            /* five X's: msvcrt.dll keeps the digits it wrote */
    sprintf(exp, "fn%05u", id);
    CHECK(mk(t1) == NULL && errno == EINVAL && !strcmp(t1, exp));
    strcpy(t1, "fnXXXXXXy"); errno = 0;
    CHECK(mk(t1) == NULL && errno == EINVAL && !strcmp(t1, "fnXXXXXXy"));
    strcpy(t1, ""); errno = 0;
    CHECK(mk(t1) == NULL && errno == EINVAL);
    {   /* another thread: its own id */
        HANDLE th = CreateThread(NULL, 0, mktemp_thread, (void *)mk, 0, NULL);
        WaitForSingleObject(th, 5000); DWORD tid = 0; GetExitCodeThread(th, &tid); CloseHandle(th);
        sprintf(exp, "qa%05u", (unsigned)(tid % 100000));
        CHECK(tid && !strcmp(mt_thread_name, exp));
    }
    /* all 26 names taken */
    char names[26][32];
    for (int i = 0; i < 26; i++) { sprintf(names[i], "z%c%05u", 'a' + i, id); if (i) touch(names[i]); }
    strcpy(t1, "zXXXXXX");
    CHECK(mk(t1) == t1 && !strcmp(t1, names[0]));
    touch(names[0]);
    strcpy(t1, "zXXXXXX"); errno = 0;
    CHECK(mk(t1) == NULL && errno == EEXIST && !strcmp(t1, names[25]));    /* msvcrt.dll: the last name tried stays */
    strcpy(t1, "zXXXXXX"); errno = 0;
    CHECK(mks(t1, sizeof t1) == EEXIST && errno == EEXIST && t1[0] == 0);  /* _mktemp_s empties it */
    strcpy(t1, "zXXXXXX"); errno = 0;
    CHECK(umk(t1) == NULL && errno == EEXIST && t1[0] == 0);               /* so does the UCRT's _mktemp */
    for (int i = 0; i < 26; i++) DeleteFileA(names[i]);
    sprintf(e1, "fna%05u", id); DeleteFileA(e1);
    /* _mktemp_s */
    strcpy(t1, "fnXXXXXX"); sprintf(exp, "fna%05u", id);
    CHECK(mks(t1, 9) == 0 && !strcmp(t1, exp));
    errno = 0; CHECK(mks(NULL, 9) == EINVAL && errno == EINVAL);
    strcpy(t1, "fnXXXXXX"); errno = 0;
    CHECK(mks(t1, 0) == EINVAL && errno == EINVAL && t1[0] == 'f');
    strcpy(t1, "fnXXXXXX"); errno = 0;
    CHECK(mks(t1, 8) == EINVAL && errno == EINVAL && t1[0] == 0);         /* not terminated within the size */
    strcpy(t1, "fnXXXXX"); errno = 0;
    CHECK(mks(t1, sizeof t1) == EINVAL && errno == EINVAL && t1[0] == 0);  /* five X's: emptied */
    strcpy(t1, "XXXXX"); errno = 0;
    CHECK(mks(t1, sizeof t1) == EINVAL && t1[0] == 0);
    strcpy(t1, "XXXXXX");
    CHECK(mks(t1, 6) == EINVAL && t1[0] == 0);
    strcpy(t1, "XXXXXX"); sprintf(exp, "a%05u", id);
    CHECK(mks(t1, 7) == 0 && !strcmp(t1, exp));
    strcpy(t1, "fnXXXXXX"); CHECK(umk(t1) == t1 && !strncmp(t1, "fna", 3));
    strcpy(t1, "fnXXXXX"); CHECK(umk(t1) == NULL && t1[0] == 0);
    /* the wide forms */
    wchar_t wt[32] = L"w\x20acXXXXXX";
    swprintf(wexp, 64, L"w\x20ac" L"a%05u", id);
    CHECK(wmk(wt) == wt && !wcscmp(wt, wexp));
    wcscpy(wt, L"wXXXX"); errno = 0;
    CHECK(wmk(wt) == NULL && errno == EINVAL);
    wcscpy(wt, L"w\x20acXXXXXX");
    CHECK(wmks(wt, 32) == 0 && !wcscmp(wt, wexp));
    wcscpy(wt, L"wXXXXX"); errno = 0;
    CHECK(wmks(wt, 32) == EINVAL && errno == EINVAL && wt[0] == 0);
    errno = 0; CHECK(wmks(NULL, 4) == EINVAL && errno == EINVAL);
    /* tmpnam's counter runs out after TMP_MAX names (base 32 "vvu" is the last) */
    SetCurrentDirectoryA("C:\\windows\\temp");
    char *last = NULL; int n = 0;
    while ((r = tn(buf)) && n < 40000) { last = r; n++; }
    sprintf(exp, "\\s%s.vvu", pid);
    CHECK(!r && last && !strcmp(buf, exp));
    CHECK(wtn(wbuf) == wbuf);                                    /* _wtmpnam counts on its own */
    SetCurrentDirectoryA(cwd);
}

/* ---- wide integer parsing (src/msvcrt.cpp): Unicode blanks and digits, ranges (Wine's string.c tables, Windows-verified) ---- */
static void test_wide_ints(void)
{
    long (__cdecl *wtol_)(const wchar_t *, wchar_t **, int) = (long (__cdecl *)(const wchar_t *, wchar_t **, int))crt("wcstol");
    unsigned long (__cdecl *wtoul_)(const wchar_t *, wchar_t **, int) = (unsigned long (__cdecl *)(const wchar_t *, wchar_t **, int))crt("wcstoul");
    long long (__cdecl *wtoi64_)(const wchar_t *, wchar_t **, int) = (long long (__cdecl *)(const wchar_t *, wchar_t **, int))crt("_wcstoi64");
    unsigned long long (__cdecl *wtoui64_)(const wchar_t *, wchar_t **, int) = (unsigned long long (__cdecl *)(const wchar_t *, wchar_t **, int))crt("_wcstoui64");
    long long (__cdecl *wtoll_l)(const wchar_t *, wchar_t **, int, void *) = (long long (__cdecl *)(const wchar_t *, wchar_t **, int, void *))crt("_wcstoll_l");
    int (__cdecl *wtoi)(const wchar_t *) = (int (__cdecl *)(const wchar_t *))crt("_wtoi");
    long (__cdecl *wtol)(const wchar_t *) = (long (__cdecl *)(const wchar_t *))crt("_wtol");
    long long (__cdecl *wtoi64)(const wchar_t *) = (long long (__cdecl *)(const wchar_t *))crt("_wtoi64");
    int (__cdecl *wtoi_l)(const wchar_t *, void *) = (int (__cdecl *)(const wchar_t *, void *))crt("_wtoi_l");
    long long (__cdecl *wtoll)(const wchar_t *) = (long long (__cdecl *)(const wchar_t *))crt("_wtoll");
    int (__cdecl *atoi_)(const char *) = (int (__cdecl *)(const char *))crt("atoi");
    long (__cdecl *atol_)(const char *) = (long (__cdecl *)(const char *))crt("atol");
    int (__cdecl *atoi_l)(const char *, void *) = (int (__cdecl *)(const char *, void *))crt("_atoi_l");
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    int (__cdecl *uwtoi)(const wchar_t *) = (int (__cdecl *)(const wchar_t *))GetProcAddress(u, "_wtoi");
    long long (__cdecl *uwtoi64)(const wchar_t *) = (long long (__cdecl *)(const wchar_t *))GetProcAddress(u, "_wtoi64");
    int (__cdecl *uatoi)(const char *) = (int (__cdecl *)(const char *))GetProcAddress(u, "atoi");
    long (__cdecl *uwcstol)(const wchar_t *, wchar_t **, int) = (long (__cdecl *)(const wchar_t *, wchar_t **, int))GetProcAddress(u, "wcstol");
    if (!wtol_ || !wtoul_ || !wtoi64_ || !wtoui64_ || !wtoll_l || !wtoi || !wtol || !wtoi64 || !wtoi_l || !wtoll || !atoi_ || !atol_ || !atoi_l ||
        !uwtoi || !uwtoi64 || !uatoi || !uwcstol) { CHECK(0); return; }
    static const struct { WCHAR str[24]; long res; unsigned long ures; int base; } t32[] = {
        { L"9", 9, 9, 10 }, { L" ", 0, 0 }, { L"-1234", -1234, (unsigned long)-1234 }, { L"\x09\x0a\x0b\x0c\x0d -123", -123, (unsigned long)-123 },
        { L"\xa0\x2002\x2003\x2028\x3000 +44", 44, 44 }, { { 0x3231 }, 0, 0 }, { { 0x4e00 }, 0, 0 }, { { 0x0bef }, 0, 0 },
        { { 0x0e59 }, 9, 9 }, { { 0xff19 }, 9, 9 }, { { 0x00b9 }, 0, 0 }, { { '-',0x0e50,'x',0xff19,'1' }, -0x91, (unsigned long)-0x91 },
        { { '+',0x0e50,0xff17,'1' }, 071, 071 }, { { 0xff19,'f',0x0e59,0xff46 }, 0x9f9, 0x9f9, 16 },
        { L"2147483647", 2147483647, 2147483647 }, { L"2147483648", LONG_MAX, 2147483648ul }, { L"4294967295", LONG_MAX, 4294967295ul },
        { L"4294967296", LONG_MAX, ULONG_MAX }, { L"9223372036854775807", LONG_MAX, ULONG_MAX }, { L"-2147483647", -2147483647, (unsigned long)-2147483647 },
        { L"-2147483648", LONG_MIN, (unsigned long)LONG_MIN }, { L"-4294967295", LONG_MIN, 1 }, { L"-4294967296", LONG_MIN, 1 },
        { L"-9223372036854775807", LONG_MIN, 1 },
    };
    for (size_t i = 0; i < sizeof t32 / sizeof *t32; i++) {
        wchar_t *end;
        long r = wtol_(t32[i].str, &end, t32[i].base);
        if (r != t32[i].res || (!r && end != t32[i].str)) { printf("FAIL wcstol %u: %ld\n", (unsigned)i, r); fails++; }
        unsigned long ur = wtoul_(t32[i].str, &end, t32[i].base);
        if (ur != t32[i].ures) { printf("FAIL wcstoul %u: %lu\n", (unsigned)i, ur); fails++; }
        if (uwcstol(t32[i].str, NULL, t32[i].base) != t32[i].res) { printf("FAIL ucrt wcstol %u\n", (unsigned)i); fails++; }
    }
    static const struct { WCHAR str[24]; long long res; unsigned long long ures; int base; } t64[] = {
        { L"9", 9, 9, 10 }, { L"\xa0\x2002\x2003\x2028\x3000 +44", 44, 44 }, { { '-',0x0e50,'x',0xff19,'1' }, -0x91, (unsigned long long)-0x91 },
        { L"4294967296", 4294967296LL, 4294967296ULL }, { L"9223372036854775807", 9223372036854775807LL, 9223372036854775807ULL },
        { L"9223372036854775808", LLONG_MAX, 9223372036854775808ULL }, { L"18446744073709551615", LLONG_MAX, ULLONG_MAX },
        { L"18446744073709551616", LLONG_MAX, ULLONG_MAX }, { L"-4294967296", -4294967296LL, (unsigned long long)-4294967296LL },
        { L"-9223372036854775808", LLONG_MIN, 9223372036854775808ULL }, { L"-18446744073709551615", LLONG_MIN, 1 },
        { L"-18446744073709551616", LLONG_MIN, 1 }, { L"-99999999999999999999999", LLONG_MIN, 1 },
    };
    for (size_t i = 0; i < sizeof t64 / sizeof *t64; i++) {
        long long r = wtoi64_(t64[i].str, NULL, t64[i].base);
        unsigned long long ur = wtoui64_(t64[i].str, NULL, t64[i].base);
        if (r != t64[i].res || ur != t64[i].ures || wtoll_l(t64[i].str, NULL, t64[i].base, NULL) != r) { printf("FAIL wcstoi64 %u: %lld %llu\n", (unsigned)i, r, ur); fails++; }
    }
    static const WCHAR zeros[] = { 0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xc66, 0xce6, 0xd66, 0xe50, 0xed0, 0xf20, 0x1040, 0x17e0, 0x1810, 0xff10 };
    for (size_t i = 0; i < sizeof zeros / sizeof *zeros; i++) {
        WCHAR tmp[] = { zeros[i] + 4, zeros[i], zeros[i] + 5, 0 };
        if (wtol_(tmp, NULL, 0) != 405 || wtoi64_(tmp, NULL, 0) != 405 || wtoi(tmp) != 405) { printf("FAIL digits U+%04X\n", zeros[i]); fails++; }
        tmp[1] = zeros[i] + 10;                               /* one past nine: not a digit */
        if (wtol_(tmp, NULL, 16) != 4) { printf("FAIL digits+10 U+%04X\n", zeros[i]); fails++; }
    }
    /* errno and the end pointer */
    wchar_t *end; const wchar_t *str;
    errno = 0; CHECK(wtol_(L"2147483648", &end, 10) == LONG_MAX && errno == ERANGE && *end == 0);
    errno = 0; CHECK(wtol_(L"-2147483648", NULL, 10) == LONG_MIN && errno == 0);
    errno = 0; CHECK(wtoul_(L"-4294967296", NULL, 10) == 1 && errno == ERANGE);
    errno = 0; CHECK(wtoul_(L"-1", NULL, 10) == ULONG_MAX && errno == 0);
    errno = 0; CHECK(wtoui64_(L"-18446744073709551615", NULL, 10) == 1 && errno == 0);
    str = L"  \x0661\x0662z"; CHECK(wtol_(str, &end, 10) == 12 && end == str + 4);
    str = L"0x"; CHECK(wtol_(str, &end, 16) == 0 && end == str);       /* no hex digit after the prefix: nothing parsed */
    str = L"0xg"; CHECK(wtol_(str, &end, 0) == 0 && end == str);
    str = L"\xff10x1F"; CHECK(wtol_(str, &end, 0) == 0x1f && end == str + 4);
    str = L"\xff10\xff58" L"1"; CHECK(wtol_(str, &end, 0) == 0 && end == str + 1);   /* a fullwidth x is no prefix: octal 0 */
    str = L"010"; CHECK(wtol_(str, NULL, 0) == 8);
    str = L"z"; CHECK(wtol_(str, &end, 36) == 35 && end == str + 1);
    str = L"\x2003-"; CHECK(wtol_(str, &end, 10) == 0 && end == str);
    /* misuse: bad bases and NULL */
    str = L"12";
    errno = 0; end = (wchar_t *)1; CHECK(wtol_(str, &end, 1) == 0 && errno == EINVAL && end == str);
    errno = 0; CHECK(wtol_(str, NULL, 37) == 0 && errno == EINVAL);
    errno = 0; CHECK(wtoi64_(str, NULL, -2) == 0 && errno == EINVAL);
    errno = 0; CHECK(wtoul_(NULL, NULL, 10) == 0 && errno == EINVAL);
    errno = 0; CHECK(wtoui64_(NULL, &end, 10) == 0 && errno == EINVAL && end == NULL);
    /* _wtoi and _wtol: msvcrt.dll wraps, errno 0 (_wtoi64 clamps), the UCRT and the _l forms clamp with ERANGE */
    errno = 0; CHECK(wtoi(L"4294967296") == 0 && wtol(L"4294967297") == 1 && wtoi(L"2147483648") == INT_MIN && errno == 0);
    CHECK(wtoi(L"\x3000-\x0e51\x0e52x") == -12 && wtoi(L"\xff11\xff10") == 10 && wtoi(L"+") == 0 && wtoi(L"0x10") == 0);
    CHECK(wtoi64(L"-9223372036854775808") == LLONG_MIN && errno == 0 && wtoi64(L"18446744073709551617") == LLONG_MAX && errno == ERANGE);   /* (sweep369 text.msvcrt._wtoi64(99999999999999999999999): 9223372036854775807 errno=34) */
    errno = 0; CHECK(wtoi_l(L"4294967296", NULL) == INT_MAX && errno == ERANGE);
    errno = 0; CHECK(wtoll(L"-99999999999999999999") == LLONG_MIN && errno == ERANGE);
    errno = 0; CHECK(uwtoi(L"4294967296") == INT_MAX && errno == ERANGE);
    errno = 0; CHECK(uwtoi(L"\x0664\x0662") == 42 && errno == 0);
    errno = 0; CHECK(uwtoi64(L"9223372036854775808") == LLONG_MAX && errno == ERANGE);
    errno = 0; CHECK(wtoi(NULL) == 0 && errno == 0);   /* (sweep324 p3._wtoi NULL) */
    /* wide ctype where glibc differs: other scripts' digits are digits, not letters; no-break spaces are spaces */
    {
        int (__cdecl *isd)(wint_t) = (int (__cdecl *)(wint_t))crt("iswdigit"), (__cdecl *iss)(wint_t) = (int (__cdecl *)(wint_t))crt("iswspace");
        int (__cdecl *isa)(wint_t) = (int (__cdecl *)(wint_t))crt("iswalpha"), (__cdecl *isan)(wint_t) = (int (__cdecl *)(wint_t))crt("iswalnum");
        int (__cdecl *isb)(wint_t) = (int (__cdecl *)(wint_t))crt("iswblank");
        CHECK(isd('0') == 4 && isd(0xff16) == 4 && isd(0x0660) == 4 && isd(0x0ce6) == 4 && isd(0x0e59) == 4 && !isd('a') && isd(0x00b9) == 4 && isd(0x00b2) == 4 && !isd(0x4e00));   /* superscripts are digits (GetStringTypeW) */
        CHECK(!isa(0x0660) && !isa(0xff16) && isan(0x0660) && isa(0x0627));   /* ARABIC-INDIC DIGIT ZERO vs ARABIC LETTER ALEF */
        CHECK(iss(0x00a0) && iss(0x2007) && iss(0x202f) && iss(0x3000) && iss(0x2028) && !iss(0x200b) && !iss('x'));
        CHECK(!isb(0x00a0) && isb(0x3000) && !isb(0x2028));   /* fewer blanks than GetStringTypeW (Wine's ucrtbase test) */
        /* the CRT's mask is GetStringTypeW's C1 bits but for the blanks (bugs: no-break spaces were punctuation too, U+0085 no space,
         * U+FF10 no hex digit) */
        int (__cdecl *isct)(wint_t, int) = (int (__cdecl *)(wint_t, int))crt("iswctype");
        CHECK(isct(0x00a0, 0x1ff) == 0x08 && isct(0x2007, 0x1ff) == 0x08 && isct(0x202f, 0x1ff) == 0x08 && isct(0x3000, 0x1ff) == 0x48);
        CHECK(isct(0x0085, 0x1ff) == 0x28 && isct(0xff10, 0x80) == 0x80 && isct(0xff19, 0x84) == 0x84);
        static const WCHAR probe[] = { 0x00a0, 0x2007, 0x202f, 0x0085, 0xff10, 0xff21, 0x00b2, 0x00b9, 0x0660, 0x0e59, 0x20ac, 0x2014,
                                       0x3000, 0x2028, 0x00d7, 0x01c5, 0x0300, 0x4e00, 0xfeff, 0x00ad };
        for (size_t i = 0; i < sizeof probe / sizeof *probe; i++) {
            WORD t = 0; GetStringTypeW(CT_CTYPE1, &probe[i], 1, &t);
            if (isct(probe[i], 0x1bf) != (t & 0x1bf)) { printf("FAIL iswctype(%04x) %#x, GetStringTypeW %#x\n", probe[i], isct(probe[i], 0x1ff), t); fails++; }
        }
    }
    /* narrow atoi/atol: the same split */
    errno = 0; CHECK(atoi_("4294967296") == 0 && atol_("4294967297") == 1 && atoi_(" -12x") == -12 && errno == 0);
    CHECK(atoi_("99999999999999999999") == (int)1661992959);
    errno = 0; CHECK(atoi_l("4294967296", NULL) == INT_MAX && errno == ERANGE);
    errno = 0; CHECK(uatoi("4294967296") == INT_MAX && errno == ERANGE);
    errno = 0; CHECK(uatoi("-12") == -12 && errno == 0);
}

/* ---- narrow strtol & co.: the wide functions' rules with the "C" blanks and ASCII digits (src/msvcrt.cpp) ---- */
static void test_narrow_ints(void)
{
    MBF(long, strtol, (const char *, char **, int)); MBF(unsigned long, strtoul, (const char *, char **, int));
    MBF(long long, _strtoi64, (const char *, char **, int)); MBF(unsigned long long, _strtoui64, (const char *, char **, int));
    MBF(long, _strtol_l, (const char *, char **, int, void *)); MBF(unsigned long, _strtoul_l, (const char *, char **, int, void *));
    MBF(long long, _strtoi64_l, (const char *, char **, int, void *)); MBF(long long, _atoi64, (const char *));
    MBF(long long, _atoi64_l, (const char *, void *)); MBF(int *, _errno, (void)); void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    long long (__cdecl *u_atoi64)(const char *) = (long long (__cdecl *)(const char *))GetProcAddress(u, "_atoi64");
    long long (__cdecl *u_atoll)(const char *) = (long long (__cdecl *)(const char *))GetProcAddress(u, "atoll");
    long long (__cdecl *u_strtoll)(const char *, char **, int) = (long long (__cdecl *)(const char *, char **, int))GetProcAddress(u, "strtoll");
    unsigned long long (__cdecl *u_strtoull)(const char *, char **, int) = (unsigned long long (__cdecl *)(const char *, char **, int))GetProcAddress(u, "strtoull");
    if (!strtol || !strtoul || !_strtoi64 || !_strtoui64 || !_strtol_l || !_strtoul_l || !_strtoi64_l || !_atoi64 || !_atoi64_l || !_errno ||
        !_set_invalid_parameter_handler || !u_atoi64 || !u_atoll || !u_strtoll || !u_strtoull) { CHECK(0); return; }
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    int *perr = _errno();
    static const struct { char str[28]; long res; unsigned long ures; int base; } t32[] = {
        { "9", 9, 9, 10 }, { " ", 0, 0 }, { "-1234", -1234, (unsigned long)-1234 }, { "\x09\x0a\x0b\x0c\x0d -123", -123, (unsigned long)-123 },
        { "\xa0" "5", 0, 0 }, { "\x1c" "5", 0, 0 }, { "-0x1F", -0x1f, (unsigned long)-0x1f }, { "+017", 017, 017 }, { "fF", 0xff, 0xff, 16 },
        { "2147483647L", 2147483647, 2147483647 }, { "2147483648", LONG_MAX, 2147483648ul }, { "4294967295UL", LONG_MAX, 4294967295ul },
        { "4294967296", LONG_MAX, ULONG_MAX }, { "9223372036854775807L", LONG_MAX, ULONG_MAX }, { "-2147483648L", LONG_MIN, (unsigned long)LONG_MIN },
        { "-4294967294", LONG_MIN, 2 }, { "-4294967295", LONG_MIN, 1 }, { "-4294967296", LONG_MIN, 1 }, { "-99999999999999999999", LONG_MIN, 1 },
    };
    for (size_t i = 0; i < sizeof t32 / sizeof *t32; i++) {
        char *end;
        long r = strtol(t32[i].str, &end, t32[i].base);
        if (r != t32[i].res || (!r && end != t32[i].str) || _strtol_l(t32[i].str, NULL, t32[i].base, NULL) != r) { printf("FAIL strtol %u: %ld\n", (unsigned)i, r); fails++; }
        unsigned long ur = strtoul(t32[i].str, &end, t32[i].base);
        if (ur != t32[i].ures || _strtoul_l(t32[i].str, NULL, t32[i].base, NULL) != ur) { printf("FAIL strtoul %u: %lu\n", (unsigned)i, ur); fails++; }
    }
    static const struct { char str[28]; long long res; unsigned long long ures; int base; } t64[] = {
        { "31923", 31923, 31923, 10 }, { "-213312", -213312, (unsigned long long)-213312 }, { "12aa", 12, 12, 10 }, { "abc12", 703506, 703506, 16 },
        { "0x123", 1541019, 1541019, 36 }, { "000123", 0123, 0123 }, { "        12 212.31", 12, 12 },
        { "9223372036854775808", LLONG_MAX, 9223372036854775808ULL }, { "18446744073709551616", LLONG_MAX, ULLONG_MAX },
        { "99999999999999999999", LLONG_MAX, ULLONG_MAX }, { "-9223372036854775808", LLONG_MIN, 9223372036854775808ULL },
        { "-18446744073709551615", LLONG_MIN, 1 }, { "-99999999999999999999", LLONG_MIN, 1 },
    };
    for (size_t i = 0; i < sizeof t64 / sizeof *t64; i++) {
        long long r = _strtoi64(t64[i].str, NULL, t64[i].base);
        unsigned long long ur = _strtoui64(t64[i].str, NULL, t64[i].base);
        if (r != t64[i].res || ur != t64[i].ures || _strtoi64_l(t64[i].str, NULL, t64[i].base, NULL) != r || u_strtoll(t64[i].str, NULL, t64[i].base) != r ||
            (ur != 1 && u_strtoull(t64[i].str, NULL, t64[i].base) != ur)) { printf("FAIL strtoi64 %u: %lld %llu\n", (unsigned)i, r, ur); fails++; }
    }
    {   /* the UCRT on negative overflow: the maximum with ERANGE, not msvcrt.dll's 1 (UCRT source) */
        unsigned long (__cdecl *u_strtoul)(const char *, char **, int) = (unsigned long (__cdecl *)(const char *, char **, int))GetProcAddress(u, "strtoul");
        unsigned long (__cdecl *u_wcstoul)(const wchar_t *, wchar_t **, int) = (unsigned long (__cdecl *)(const wchar_t *, wchar_t **, int))GetProcAddress(u, "wcstoul");
        int *pe = _errno();
        CHECK(u_strtoul && u_wcstoul);
        if (u_strtoul && u_wcstoul) {
            *pe = 0; CHECK(u_strtoul("-4294967296", NULL, 10) == ULONG_MAX && *pe == ERANGE);
            *pe = 0; CHECK(u_strtoul("-4294967295", NULL, 10) == 1 && *pe == 0);      /* fits: negated */
            *pe = 0; CHECK(u_strtoull("-99999999999999999999", NULL, 10) == ULLONG_MAX && *pe == ERANGE);
            *pe = 0; CHECK(u_strtoull("-18446744073709551615", NULL, 10) == 1 && *pe == 0);
            *pe = 0; CHECK(u_wcstoul(L"-4294967296", NULL, 10) == ULONG_MAX && *pe == ERANGE);
            *pe = 0; CHECK(strtoul("-4294967296", NULL, 10) == 1 && *pe == ERANGE);   /* msvcrt.dll keeps its 1 */
        }
    }
    /* errno and the end pointer (Wine's msvcrt string tests) */
    char *end; const char *str;
    *perr = EBADF; CHECK(strtol("-1234", &end, 0) == -1234 && *perr == 0);                     /* Win11 26100 msvcrt.dll clears errno */
    *perr = 0; CHECK(strtol("2147483648", &end, 10) == LONG_MAX && *perr == ERANGE && *end == 0);
    *perr = 0; CHECK(strtoul("-2", NULL, 0) == (unsigned long)-2 && *perr == 0);
    *perr = 0; CHECK(strtoul("-4294967295", NULL, 0) == 1 && *perr == 0);
    *perr = 0; CHECK(strtoul("-4294967296", NULL, 0) == 1 && *perr == ERANGE);                 /* bug: 0 without ERANGE */
    *perr = 0; CHECK(_strtoui64("-99999999999999999999", &end, 10) == 1 && *perr == ERANGE && *end == 0);   /* bug: ULLONG_MAX */
    *perr = 0; CHECK(_strtoui64("-18446744073709551615", NULL, 10) == 1 && *perr == 0);
    *perr = 0; CHECK(_strtoi64("-99999999999999999999", &end, 10) == LLONG_MIN && *perr == ERANGE && *end == 0);
    str = "-0x"; *perr = 0; CHECK(strtol(str, &end, 0) == 0 && *perr == 0 && end == str);       /* bug: ended after the 0 */
    str = "0x"; CHECK(strtol(str, &end, 16) == 0 && end == str);
    str = "0xg"; CHECK(strtoul(str, &end, 0) == 0 && end == str);
    str = "0x123"; CHECK(_strtoi64(str, &end, 10) == 0 && end == str + 1);
    str = "  010"; CHECK(strtol(str, &end, 0) == 8 && end == str + 5);
    str = "z"; CHECK(strtol(str, &end, 36) == 35 && end == str + 1);
    str = " -"; CHECK(strtol(str, &end, 10) == 0 && end == str);
    str = "\xa0" "12"; CHECK(strtol(str, &end, 10) == 0 && end == str);                        /* not a "C" blank */
    /* misuse: bad bases and NULL: the invalid-parameter handler, EINVAL, 0 (bug: NULL crashed) */
    str = "12";
    ip_calls = 0;
    *perr = 0; end = (char *)1; CHECK(strtol(str, &end, 1) == 0 && *perr == EINVAL && end == str && ip_calls == 0);   /* (sweep324 p3.strtol base1, p3.strtol NULL) */
    *perr = 0; CHECK(strtoul(str, NULL, 37) == 0 && *perr == EINVAL && ip_calls == 0);   /* (sweep368 none.msvcrt.strtoul(12,&e,37): 0 errno=22 handler=0) */
    *perr = 0; CHECK(_strtoi64(str, NULL, -2) == 0 && *perr == EINVAL && ip_calls == 0);   /* (sweep368 none.msvcrt._strtoi64(12,&e,-1): 0 errno=22 handler=0) */
    *perr = 0; CHECK(strtol(NULL, NULL, 10) == 0 && *perr == EINVAL && ip_calls == 0);
    *perr = 0; CHECK(_strtoui64(NULL, &end, 10) == 0 && *perr == EINVAL && end == NULL && ip_calls == 0);   /* (sweep368 none.msvcrt._strtoui64(NULL,&e,10): 0 end NULL errno=22 handler=0) */
    *perr = 0; CHECK(_strtoi64_l(NULL, NULL, 10, NULL) == 0 && *perr == EINVAL && ip_calls == 1);
    /* _atoi64 clamps with ERANGE in both DLLs, as _wtoi64 (sweep369 text.msvcrt._atoi64(99999999999999999999999): 9223372036854775807 errno=34) */
    *perr = 0; CHECK(_atoi64("-9223372036854775808") == LLONG_MIN && *perr == 0 && _atoi64("18446744073709551617") == LLONG_MAX && *perr == ERANGE);
    CHECK(_atoi64(" \t+42x") == 42 && _atoi64("0x10") == 0 && _atoi64("-") == 0);
    *perr = 0; CHECK(_atoi64_l("99999999999999999999", NULL) == LLONG_MAX && *perr == ERANGE);
    *perr = 0; CHECK(u_atoi64("9223372036854775808") == LLONG_MAX && *perr == ERANGE);
    *perr = 0; CHECK(u_atoll("-9223372036854775809") == LLONG_MIN && *perr == ERANGE && u_atoll(" 7") == 7);
    ip_calls = 0; *perr = 0; CHECK(u_atoll(NULL) == 0 && *perr == EINVAL && ip_calls == 1);
    _set_invalid_parameter_handler(old_ip);
}

/* ---- mbrtowc/mbrlen with their state, mbrlen in a double-byte locale; _stricmp in "C" and a set locale (src/msvcrt.cpp) ---- */
static void test_mbr_stricmp(void)
{
    MBF(size_t, mbrlen, (const char *, size_t, int *)); MBF(size_t, mbrtowc, (wchar_t *, const char *, size_t, int *));
    MBF(int, _stricmp, (const char *, const char *)); MBF(int, _strnicmp, (const char *, const char *, size_t));
    MBF(int, _stricmp_l, (const char *, const char *, void *)); MBF(int, _strnicmp_l, (const char *, const char *, size_t, void *));
    MBF(int, tolower, (int)); MBF(int *, _errno, (void));
    char *(__cdecl *msetlocale)(int, const char *) = crt("setlocale");
    size_t (__cdecl *u_mbrlen)(const char *, size_t, int *) = ucrt("mbrlen");
    size_t (__cdecl *u_mbrtowc)(wchar_t *, const char *, size_t, int *) = ucrt("mbrtowc");
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    if (!mbrlen || !mbrtowc || !u_mbrlen || !u_mbrtowc || !msetlocale || !_stricmp || !_strnicmp || !_stricmp_l || !_strnicmp_l || !tolower || !_errno || !_set_invalid_parameter_handler) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    int st = 0; wchar_t w = 0; int *perr = _errno();
    /* UTF-8 (UCRT; Win11 26100 RUN22 FF 2: msvcrt.dll has its own locale and rejects .utf8): a character split over calls */
    CHECK(setlocale(LC_ALL, ".utf8") != NULL && msetlocale(LC_ALL, ".utf8") == NULL);
    CHECK(u_mbrlen("\xe3\x81\x82", 3, &st) == 3 && st == 0);
    CHECK(u_mbrlen("\xe3", 1, &st) == (size_t)-2 && st != 0);
    CHECK(u_mbrlen("\x81", 1, &st) == (size_t)-2 && st != 0);
    CHECK(u_mbrlen("\x82z", 2, &st) == 1 && st == 0);                     /* the byte that completes it */
    CHECK(u_mbrtowc(&w, "\xc3", 1, &st) == (size_t)-2 && u_mbrtowc(&w, "\xa4", 1, &st) == 1 && w == 0xe4 && st == 0);
    CHECK(u_mbrtowc(&w, "\xf0\x9f", 2, &st) == (size_t)-2 && u_mbrtowc(&w, "\x98\x80", 2, &st) == 2 && w == 0xfffd);   /* beyond the BMP: U+FFFD, as the UCRT */
    /* a state that is not one of ours: EILSEQ, cleared (bug: trusted, an uninitialised byte decoded) */
    st = 0x03000041; *perr = 0; CHECK(u_mbrtowc(&w, "\x80", 1, &st) == (size_t)-1 && *perr == 42 && st == 0);
    st = 0x01000041; *perr = 0; CHECK(u_mbrlen("\x80", 1, &st) == (size_t)-1 && *perr == 42 && st == 0);   /* 'A' leads nothing */
    st = 0x050000e3; *perr = 0; CHECK(u_mbrlen("\x80", 1, &st) == (size_t)-1 && st == 0);
    st = 0x80000082; *perr = 0; CHECK(u_mbrtowc(&w, "\xa0", 1, &st) == (size_t)-1 && *perr == 42 && st == 0);   /* a DBCS state in UTF-8 */
    CHECK(u_mbrtowc(&w, "a", 1, &st) == 1 && w == 'a' && u_mbrtowc(&w, "", 1, &st) == 0 && w == 0);
    /* misuse: invalid bytes, interrupted sequences, zero length, NULL string/state */
    *perr = 0; CHECK(u_mbrlen("\xff", 1, &st) == (size_t)-1 && *perr == 42 && st == 0);   /* bug: "incomplete" */
    *perr = 0; CHECK(u_mbrlen("\xc0\x80", 2, &st) == (size_t)-1 && *perr == 42);          /* overlong lead */
    *perr = 0; CHECK(u_mbrlen("\xed\xa0\x80", 3, &st) == (size_t)-1 && *perr == 42);      /* a surrogate */
    CHECK(u_mbrlen("\xe3", 1, &st) == (size_t)-2);
    *perr = 0; CHECK(u_mbrlen("a", 1, &st) == (size_t)-1 && *perr == 42 && st == 0);      /* the sequence broken off */
    CHECK(u_mbrlen("a", 0, &st) == 0 && mbrlen("a", 0, &st) == (size_t)-2 && st == 0);
    CHECK(u_mbrlen("\xe3", 1, &st) == (size_t)-2 && u_mbrlen(NULL, 5, &st) == 0 && st == 0);   /* NULL resets the state */
    CHECK(u_mbrlen("\xe3\x81", 2, NULL) == (size_t)-2 && u_mbrlen("\x82", 1, NULL) == 1);      /* the internal state */
    setlocale(LC_ALL, "C");
    /* a double-byte locale in msvcrt.dll: its lead bytes (bug: counted as UTF-8) */
    if (msetlocale(LC_ALL, "Japanese_Japan.932")) {
        st = 0;
        CHECK(mbrlen("\x82\xa0", 2, &st) == 2 && st == 0);
        CHECK(mbrlen("\x82", 1, &st) == (size_t)-2 && st == 0x82);
        CHECK(mbrlen("\xa0", 1, &st) == 2 && st == 0);
        /* Win11 msvcrt.dll: raw lead byte in state, returns total char width (2) when completing split DBCS */
        CHECK(mbrlen("\x82", 1, &st) == (size_t)-2 && mbrtowc(&w, "\xa0", 1, &st) == 2 && w == 0x3042 && st == 0);
        CHECK(mbrtowc(&w, "\x82", 1, &st) == (size_t)-2 && w == 0 && mbrlen("\xa0", 1, &st) == 2 && st == 0);
        CHECK(mbrtowc(&w, "\x82\xa0", 2, &st) == 2 && w == 0x3042 && mbrtowc(&w, "\xb1", 1, &st) == 1 && w == 0xff71);
        CHECK(mbrtowc(&w, "A", 1, &st) == 1 && w == 'A');
        st = 0x80000041; *perr = 0; CHECK(mbrlen("\xa0", 1, &st) == (size_t)-1 && *perr == 42 && st == 0);   /* 'A' is no lead byte */
        CHECK(mbrlen("a\x82", 2, &st) == 1 && mbrlen("\xa5", 1, &st) == 1);        /* half-width katakana: single byte */
        *perr = 0; CHECK(mbrlen("\x82", 2, &st) == (size_t)-1 && *perr == 42);       /* lead byte, then the end */
        CHECK(mbrlen("", 1, &st) == 0);
    } else { printf("FAIL setlocale Japanese_Japan.932\n"); fails++; }
    msetlocale(LC_ALL, "C");

    /* _stricmp: in "C", ASCII folding on unsigned bytes (Wine's msvcrt string test) */
    CHECK(_stricmp("test", "TEST") == 0 && _stricmp("a", "Z") < 0 && _stricmp("z", "A") > 0 && _stricmp("_", "A") < 0);   /* folds to lower case */
    CHECK(_stricmp("\xa5", "\xb9") < 0 && _stricmp("abc\xa5\xa1", "abc") > 0 && _stricmp("\xc4", "\xe4") < 0);
    CHECK(_strnicmp("abcX", "ABCy", 3) == 0 && _strnicmp("abcX", "ABCy", 4) < 0 && _strnicmp(NULL + 0, "x", 0) != 0);
    CHECK(_stricmp_l("Wine", "wINE", NULL) == 0 && _strnicmp_l("wine", "win", 4, NULL) > 0);
    /* a set locale: the same per-byte folding as the CRT's own tolower in that locale */
    if (msetlocale(LC_ALL, "German_Germany.1252")) {
        int bad = 0;
        for (int a = 1; a < 256 && !bad; a++)
            for (int b = 1; b < 256; b++) {
                char sa[2] = { (char)a, 0 }, sb[2] = { (char)b, 0 };
                int r = _stricmp(sa, sb), want = tolower(a) - tolower(b);
                if ((r < 0) != (want < 0) || (r > 0) != (want > 0)) { printf("FAIL _stricmp %02x %02x: %d\n", a, b, r); bad = 1; break; }
            }
        CHECK(!bad && _stricmp("Stra\xc3\x9f" "E", "STRA\xc3\x9f" "e") == 0);
    } else { printf("FAIL setlocale German_Germany.1252\n"); fails++; }
    msetlocale(LC_ALL, "C");
    /* misuse: NULL strings: the invalid-parameter handler, EINVAL, _NLSCMPERROR (bug: crashed) */
    ip_calls = 0;
    *perr = 0; CHECK(_stricmp(NULL, "a") == 2147483647 && *perr == EINVAL && ip_calls == 0);   /* (sweep324 p3._stricmp NULL, p3._strnicmp NULL) */
    *perr = 0; CHECK(_stricmp("a", NULL) == 2147483647 && *perr == EINVAL && ip_calls == 0);   /* (sweep368 none.msvcrt._stricmp(a,NULL): 2147483647 errno=22 handler=0) */
    *perr = 0; CHECK(_strnicmp(NULL, "a", 3) == 2147483647 && *perr == EINVAL && ip_calls == 0);
    *perr = 0; CHECK(_strnicmp_l("a", NULL, 3, NULL) == 2147483647 && ip_calls == 1);
    _set_invalid_parameter_handler(old_ip);
}

/* a stand-in command interpreter for system/_popen (ComSpec points at this program): "/c echo X",
 * "/c exit N", "/c count" (stdin's byte count as exit code), "/c exec N" (_execv of "/c exit N") */
static int comspec_child(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[2], "echo")) { for (int i = 3; i < argc; i++) printf(i > 3 ? " %s" : "%s", argv[i]); printf("\n"); return 0; }
    if (argc >= 4 && !strcmp(argv[2], "exit")) return atoi(argv[3]);
    if (argc == 4 && !strcmp(argv[2], "wcheck")) {                     /* the argument as UTF-16: U+00E9? */
        int n = 0; wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n);
        return n == 4 && !wcscmp(w[3], L"\xe9") ? 0 : 1;
    }
    if (argc == 3 && !strcmp(argv[2], "argv0")) return !strcmp(argv[0], "My Tool") ? 42 : 41;   /* test_heap_fs's _spawnvp child */
    if (argc == 3 && !strcmp(argv[2], "count")) { int n = 0; char b[64]; int r; _setmode(0, _O_BINARY); while ((r = _read(0, b, sizeof b)) > 0) n += r; return n; }
    if (argc == 4 && !strcmp(argv[2], "exec")) {                       /* _execv of "/c later <file>" */
        intptr_t (__cdecl *ex)(const char *, const char *const *) = (intptr_t (__cdecl *)(const char *, const char *const *))crt("_execv");
        const char *args[] = { argv[0], "/c", "later", argv[3], NULL };
        ex(argv[0], args);
        return 99;                                                    /* not reached */
    }
    if (argc == 4 && !strcmp(argv[2], "later")) {                      /* the file appears after 1.5 s */
        Sleep(1500);
        HANDLE h = CreateFileA(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(h);
        return 0;
    }
    return 98;
}

/* ---- system, _wsystem, _popen, _pclose, _exec* through %ComSpec% (src/msvcrt.cpp) ---- */
/* ---- argv from the command line: msvcrt.dll's rules and the UCRT's (src/msvcrt.cpp, misc.cpp) ---- */
/* the child (CRTEXT_ARGV set): msvcrt's __getmainargs and ucrtbase's argv, one line each, then GetCommandLineA */
static int argv_child(int glob)
{
    typedef int (__cdecl *gma_t)(int *, char ***, char ***, int, int *);
    typedef int (__cdecl *wgma_t)(int *, wchar_t ***, wchar_t ***, int, int *);
    gma_t gma = (gma_t)crt("__getmainargs"); wgma_t wgma = (wgma_t)crt("__wgetmainargs");
    int (__cdecl *cfg)(int) = (int (__cdecl *)(int))ucrt("_configure_narrow_argv");
    int *(__cdecl *pac)(void) = (int *(__cdecl *)(void))ucrt("__p___argc");
    char ***(__cdecl *pav)(void) = (char ***(__cdecl *)(void))ucrt("__p___argv");
    wchar_t ***(__cdecl *pwav)(void) = (wchar_t ***(__cdecl *)(void))ucrt("__p___wargv");
    if (!gma || !wgma || !cfg || !pac || !pav || !pwav) return 90;
    int ac = -1, wac = -1, mode = 0; char **av = NULL, **env = NULL; wchar_t **wav = NULL, **wenv = NULL;
    if (gma(&ac, &av, &env, glob, &mode) || wgma(&wac, &wav, &wenv, glob, &mode)) return 91;
    if (ac != wac || av[ac] || wav[wac]) return 92;   /* the narrow and wide arrays agree, NULL-terminated */
    printf("M%d", ac); for (int i = 0; i < ac; i++) printf("|%s", av[i]); printf("\n");
    if (cfg(glob ? 2 : 1)) return 93;
    int uac = *pac(); char **uav = *pav();
    if (!uav || uav[uac] || !*pwav() || (*pwav())[uac]) return 94;
    printf("U%d", uac); for (int i = 0; i < uac; i++) printf("|%s", uav[i]); printf("\n");
    printf("C%s\n", GetCommandLineA());
    fflush(stdout);
    return 0;
}
static void check_argv(const char *self, int line, const char *cl, const char *want_m, const char *want_u, int glob)
{
    char out[4096] = "", want[4096];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE f = CreateFileA("argv.out", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = f; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    char buf[1024]; snprintf(buf, sizeof buf, "%s", cl);
    SetEnvironmentVariableA("CRTEXT_ARGV", glob ? "glob" : "plain");
    BOOL ok = CreateProcessA(self, buf, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableA("CRTEXT_ARGV", NULL);
    DWORD code = 99, n = 0;
    if (ok) { WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    ReadFile(f, out, sizeof out - 1, &n, NULL); out[n] = 0;
    CloseHandle(f); DeleteFileA("argv.out");
    for (char *c = out; (c = strchr(c, '\r')); ) memmove(c, c + 1, strlen(c));
    snprintf(want, sizeof want, "%s\n%s\nC%s\n", want_m, want_u, cl);
    if (!ok || code || strcmp(out, want)) { printf("FAIL line %d: argv of [%s] (exit %lu): got\n%swant\n%s", line, cl, code, out, want); fails++; }
}
/* ---- _Exit, _exit, quick_exit (ucrtbase, api-ms-win-crt-runtime-l1-1-0) ----
 * the child: an atexit function writing "A", at_quick_exit functions writing "Q" then "R" (registered in that order),
 * then the exit function given, with code 42. Also tests >32 at_quick_exit registrations ("quick_exit_many").
 * Bug: _Exit was missing (the unimplemented-import stub returned 0 and ARC Raiders ran into the int3 after its call),
 * quick_exit ignored the at_quick_exit functions, and at_quick_exit was capped at 32. */
static void exit_out(const char *s) { DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &n, NULL); }
static void __cdecl exit_a(void) { exit_out("A"); }
static void __cdecl exit_q(void) { exit_out("Q"); }
static void __cdecl exit_r(void) { exit_out("R"); }
static int (__cdecl *exit_aqe)(void (__cdecl *)(void));
static void __cdecl exit_nested(void) { exit_out("N"); }
static void __cdecl exit_dot(void) { exit_out("."); }
static void __cdecl exit_first(void) { exit_out("F"); if (exit_aqe) exit_aqe(exit_nested); }
static int exit_child(const char *how)
{
    HMODULE rt = LoadLibraryA("api-ms-win-crt-runtime-l1-1-0.dll");
    int many = !strcmp(how, "quick_exit_many");
    const char *sym = many ? "quick_exit" : how;
    void (__cdecl *fn)(int) = (void (__cdecl *)(int))GetProcAddress(rt, sym);
    int (__cdecl *aqe)(void (__cdecl *)(void)) = (int (__cdecl *)(void (__cdecl *)(void)))GetProcAddress(rt, "_crt_at_quick_exit");
    int (__cdecl *ate)(void (__cdecl *)(void)) = (int (__cdecl *)(void (__cdecl *)(void)))GetProcAddress(rt, "_crt_atexit");
    if (!fn || !aqe || !ate || (void *)fn != ucrt(sym)) return 90;
    if (many) {
        exit_aqe = aqe;
        if (ate(exit_a) || aqe(NULL) != -1) return 91;
        if (aqe(exit_q)) return 91;
        for (int i = 0; i < 40; i++) if (aqe(exit_dot)) return 91;   /* >32: table grows */
        if (aqe(exit_first)) return 91;
        fn(42);
        return 92;
    }
    if (ate(exit_a) || aqe(exit_q) || aqe(exit_r) || aqe(NULL) != -1) return 91;
    fn(42);
    return 92;   /* never: these do not return */
}
static void test_exit_kinds(const char *self)
{
    static const struct { const char *how, *out; } t[] = {
        { "_Exit", "" }, { "_exit", "" }, { "quick_exit", "RQ" },
        { "quick_exit_many", "FN........................................Q" },
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        char out[128] = "", cl[MAX_PATH + 32];
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE f = CreateFileA("exit.out", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, NULL);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = f; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        snprintf(cl, sizeof cl, "\"%s\" exitkind %s", self, t[i].how);
        BOOL ok = CreateProcessA(self, cl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        DWORD code = 99, n = 0;
        if (ok) { WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        SetFilePointer(f, 0, NULL, FILE_BEGIN);
        ReadFile(f, out, sizeof out - 1, &n, NULL); out[n] = 0;
        CloseHandle(f); DeleteFileA("exit.out");
        if (!ok || code != 42 || strcmp(out, t[i].out)) { printf("FAIL %s: exit %lu, output [%s], want 42 [%s]\n", t[i].how, code, out, t[i].out); fails++; }
    }
}

static void test_argv(const char *self)
{
    /* "" inside quotes: msvcrt.dll leaves the quotes (a"b, then c d), the UCRT stays inside (a"b c); bug: both the
     * UCRT's way */
    check_argv(self, __LINE__, "x \"a\"\"b c\" d", "M3|x|a\"b|c d", "U3|x|a\"b c|d", 0);
    check_argv(self, __LINE__, "x three\"\"\"q next", "M3|x|three\"q|next", "U2|x|three\"q next", 0);
    /* the program name: msvcrt.dll to the closing quote, the next argument at once; the UCRT toggles up to a blank
     * (bug: the general rules for both) */
    check_argv(self, __LINE__, "\"C:\\a b\"x y", "M3|C:\\a b|x|y", "U2|C:\\a bx|y", 0);
    check_argv(self, __LINE__, "C:\\dir\\\"p q", "M2|C:\\dir\\\"p|q", "U1|C:\\dir\\p q", 0);
    check_argv(self, __LINE__, "\"unclosed name", "M1|unclosed name", "U1|unclosed name", 0);
    /* backslashes: halved before a quote, an odd one escapes it, otherwise as they are */
    check_argv(self, __LINE__, "x a\\\\\\\"b \"c\\\\\" d\\e f\\\\", "M5|x|a\\\"b|c\\|d\\e|f\\\\", "U5|x|a\\\"b|c\\|d\\e|f\\\\", 0);
    /* a blank first: an empty program name; empty arguments; tabs separate, other control characters do not */
    check_argv(self, __LINE__, " a\tb", "M3||a|b", "U3||a|b", 0);
    check_argv(self, __LINE__, "x \"\" \"\"\t", "M3|x||", "U3|x||", 0);
    check_argv(self, __LINE__, "x a\vb\x01 \"", "M3|x|a\vb\x01|", "U3|x|a\vb\x01|", 0);
    check_argv(self, __LINE__, "x", "M1|x", "U1|x", 0);
    /* wildcards (glob, setargv.obj): the matching names with the directory part, a pattern without a match as it is;
     * msvcrt.dll leaves a quoted pattern alone, the UCRT expands it (bug: never expanded) */
    CreateDirectoryA("argvglob.d", NULL);
    HANDLE h1 = CreateFileA("argvglob.d\\a.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h1);
    h1 = CreateFileA("argvglob.d\\b.dat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h1);
    check_argv(self, __LINE__, "x argvglob.d\\*.txt \"argvglob.d\\?.dat\" argvglob.d/none*.q argvglob.d\\*.txt\\",
               "M5|x|argvglob.d\\a.txt|argvglob.d\\?.dat|argvglob.d/none*.q|argvglob.d\\*.txt\\",
               "U5|x|argvglob.d\\a.txt|argvglob.d\\b.dat|argvglob.d/none*.q|argvglob.d\\*.txt\\", 1);
    check_argv(self, __LINE__, "x argvglob.d\\*.txt", "M2|x|argvglob.d\\*.txt", "U2|x|argvglob.d\\*.txt", 0);   /* glob off */
    DeleteFileA("argvglob.d\\a.txt"); DeleteFileA("argvglob.d\\b.dat"); RemoveDirectoryA("argvglob.d");
    /* _configure_narrow_argv: an unknown mode goes to the invalid-parameter handler with EINVAL */
    int (__cdecl *cfg)(int) = (int (__cdecl *)(int))ucrt("_configure_narrow_argv");
    _invalid_parameter_handler old_ip = _set_invalid_parameter_handler(count_ip);
    ip_calls = 0;
    CHECK(cfg && cfg(3) == EINVAL && ip_calls == 1 && cfg(-1) == EINVAL && ip_calls == 2 && cfg(0) == 0 && ip_calls == 2);
    _set_invalid_parameter_handler(old_ip);
}
/* started from Linux with arguments (run_tests.sh): the command line Titania makes gives them back (bug: a
 * backslash before a closing quote escaped it, "C:\my dir\" swallowed the next argument) */
static int argvhost_child(int argc, char **argv)
{
    static const char *const want[] = { "C:\\my dir\\", "a\\\"b", "", "x\\\\", "\\\\\"", "tail" };
    int bad = argc != 8;
    for (int i = 0; !bad && i < 6; i++) bad = strcmp(argv[i + 2], want[i]) != 0;
    int n = 0; wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n);
    bad |= !w || n != argc;
    for (int i = 1; !bad && i < n; i++) { wchar_t t[64]; MultiByteToWideChar(CP_ACP, 0, argv[i], -1, t, 64); bad = wcscmp(w[i], t) != 0; }
    LocalFree(w);
    if (bad) { printf("FAIL argvhost: argc %d, command line [%s]\n", argc, GetCommandLineA()); return 1; }
    printf("CRTEXT ARGVHOST OK\n");
    return 0;
}

static void test_system_popen(const char *self)
{
    MBF(int, system, (const char *)); MBF(int, _wsystem, (const wchar_t *)); MBF(FILE *, _popen, (const char *, const char *));
    MBF(FILE *, _wpopen, (const wchar_t *, const wchar_t *)); MBF(int, _pclose, (FILE *)); MBF(int, _putenv, (const char *));
    MBF(char *, fgets, (char *, int, FILE *)); MBF(int, fputs, (const char *, FILE *)); MBF(int *, _errno, (void));
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler"); MBF(intptr_t, _spawnv, (int, const char *, const char *const *));
    MBF(intptr_t, _execv, (const char *, const char *const *)); MBF(intptr_t, _wexecvp, (const wchar_t *, const wchar_t *const *));
    if (!system || !_wsystem || !_popen || !_wpopen || !_pclose || !_putenv || !fgets || !fputs || !_errno || !_set_invalid_parameter_handler ||
        !_spawnv || !_execv || !_wexecvp) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    int *perr = _errno();
    char full[MAX_PATH], env[MAX_PATH + 16], line[64];
    GetFullPathNameA(self, sizeof full, full, NULL);
    snprintf(env, sizeof env, "ComSpec=%s", full);
    _putenv(env);
    /* bug: system was a stub returning -1 */
    CHECK(system(NULL) != 0);
    CHECK(system("exit 7") == 7 && system("echo hi") == 0 && _wsystem(L"exit 5") == 5);
    FILE *f = _popen("echo hello world", "r");
    CHECK(f && fgets(line, sizeof line, f) && !strcmp(line, "hello world\n"));
    CHECK(f && !fgets(line, sizeof line, f) && _pclose(f) == 0);
    f = _popen("exit 3", "rb");
    CHECK(f && _pclose(f) == 3);
    f = _popen("count", "w");                                          /* the child reads what we write */
    CHECK(f && fputs("abcd", f) >= 0 && _pclose(f) == 4);
    /* the command is in the ANSI code page (bug: system and _popen read it as UTF-8, so "\xe9" in 1252
     * reached the program as U+FFFD) */
    if (GetACP() == 1252) {
        CHECK(system("wcheck \xe9") == 0);
        f = _popen("wcheck \xe9", "r");
        CHECK(f && _pclose(f) == 0);
    }
    f = _wpopen(L"echo w", L"rt");
    CHECK(f && fgets(line, sizeof line, f) && !strcmp(line, "w\n") && _pclose(f) == 0);
    /* _execv: the caller ends at once with 0 while the new program runs on (bug: it waited for the
     * program and exited with its code) */
    char marker[MAX_PATH + 16];
    GetTempPathA(MAX_PATH, marker); strcat(marker, "crtext_exec_marker");
    DeleteFileA(marker);
    const char *args[] = { full, "/c", "exec", marker, NULL };
    CHECK(_spawnv(_P_WAIT, full, args) == 0);
    CHECK(GetFileAttributesA(marker) == INVALID_FILE_ATTRIBUTES);    /* the exec'd program is still sleeping */
    for (int i = 0; i < 100 && GetFileAttributesA(marker) == INVALID_FILE_ATTRIBUTES; i++) Sleep(50);
    CHECK(GetFileAttributesA(marker) != INVALID_FILE_ATTRIBUTES);
    DeleteFileA(marker);
    *perr = 0; CHECK(_execv("C:\\no\\such\\program.exe", args) == -1 && *perr == ENOENT);   /* fails: returns */
    const wchar_t *wargs[] = { L"no-such-program-xyz", NULL };
    *perr = 0; CHECK(_wexecvp(L"no-such-program-xyz", wargs) == -1 && *perr == ENOENT);
    /* misuse: bad modes, NULL, a stream that is not from _popen */
    ip_calls = 0;
    *perr = 0; CHECK(!_popen(NULL, "r") && *perr == EINVAL && ip_calls == 1);
    *perr = 0; CHECK(!_popen("exit 0", "rw") && *perr == EINVAL && ip_calls == 2);
    *perr = 0; CHECK(!_popen("exit 0", "") && *perr == EINVAL && ip_calls == 3);
    *perr = 0; CHECK(!_popen("exit 0", "x") && *perr == EINVAL && ip_calls == 4);
    *perr = 0; CHECK(_pclose(NULL) == -1 && *perr == EINVAL && ip_calls == 5);
    *perr = 0; CHECK(_pclose(stdout) == -1 && *perr == EBADF);              /* not from _popen (bug: EINVAL) */
    *perr = 0; CHECK(!_popen("exit 0", "br") && *perr == EINVAL);             /* 'r'/'w' first (bug: taken) */
    f = _popen("exit 4", " r b");                                             /* blanks around the letters */
    CHECK(f && _pclose(f) == 4);
    {   /* a file that is no program: ENOEXEC (bug: every failure was ENOENT) */
        char bogus[MAX_PATH + 16]; GetTempPathA(MAX_PATH, bogus); strcat(bogus, "crtext_notexe.exe");
        HANDLE h = CreateFileA(bogus, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD wr;
        WriteFile(h, "not a program\r\n", 15, &wr, NULL); CloseHandle(h);
        const char *bargs[] = { bogus, NULL };
        *perr = 0; CHECK(_spawnv(_P_WAIT, bogus, bargs) == -1 && *perr == ENOEXEC);
        DeleteFileA(bogus);
    }
    /* a %ComSpec% that is not there: system(NULL) says 0 (ENOENT); system and _popen fall back to "cmd.exe" on
     * %PATH% as both CRTs do (bugs: system's fallback searched argv[0] through CreateProcess, _popen had none) */
    _putenv("ComSpec=C:\\nonexistent\\cmd.exe");
    *perr = 0; CHECK(system(NULL) == 0 && *perr == ENOENT);
    *perr = 0; CHECK(system("exit 1") == 1);
    f = _popen("exit 3", "r"); CHECK(f != NULL); if (f) CHECK(_pclose(f) == 3);
    /* no interpreter at all (no cmd.exe on %PATH% either): -1/NULL with ENOENT */
    char *oldp = getenv("PATH"); char savep[4096]; snprintf(savep, sizeof savep, "PATH=%s", oldp ? oldp : "");
    _putenv("PATH=C:\\nonexistent");
    *perr = 0; CHECK(system("exit 1") == -1 && *perr == ENOENT);
    *perr = 0; CHECK(!_popen("exit 1", "r") && *perr == ENOENT);
    _putenv(savep);
    _putenv("ComSpec=");
    _set_invalid_parameter_handler(old_ip);
}

/* ---- the CRT's kernel32 wrappers, _realloc_crt, __FrameUnwindFilter/__GetPlatformExceptionInfo (the msvcrt group's
 * shared code; msvcr80-120 and vcruntime140 themselves are Microsoft's, src/redist.cpp installs them) ---- */
static void test_crt_wrappers(void)
{
    HMODULE m = GetModuleHandleA("msvcrt.dll"), v = m;
    /* no builtin of a redistributable's CRT: those DLLs load from the prefix or not at all (TITANIA_VCREDIST=0) */
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("msvcr120.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(!LoadLibraryA("msvcr90.dll") && !LoadLibraryA("vcruntime140.dll") && !LoadLibraryA("vcruntime140_1.dll"));
    CHECK(LoadLibraryA("msvcr71.dll") != NULL);   /* never redistributed by Microsoft: the builtin alias stays */
    WORD (__cdecl *show)(void) = (WORD (__cdecl *)(void))GetProcAddress(m, "__crtGetShowWindowMode");
    void (__cdecl *slp)(DWORD) = (void (__cdecl *)(DWORD))GetProcAddress(m, "__crtSleep");
    DWORD (__cdecl *falloc)(void *) = (DWORD (__cdecl *)(void *))GetProcAddress(m, "__crtFlsAlloc");
    BOOL (__cdecl *fset)(DWORD, void *) = (BOOL (__cdecl *)(DWORD, void *))GetProcAddress(m, "__crtFlsSetValue");
    void *(__cdecl *fget)(DWORD) = (void *(__cdecl *)(DWORD))GetProcAddress(m, "__crtFlsGetValue");
    BOOL (__cdecl *ffree)(DWORD) = (BOOL (__cdecl *)(DWORD))GetProcAddress(m, "__crtFlsFree");
    BOOL (__cdecl *pkg)(void) = (BOOL (__cdecl *)(void))GetProcAddress(m, "__crtIsPackagedApp");
    void *(__cdecl *seuf)(void *) = (void *(__cdecl *)(void *))GetProcAddress(m, "__crtSetUnhandledExceptionFilter");
    BOOL (__cdecl *ics)(CRITICAL_SECTION *, DWORD, DWORD) = (BOOL (__cdecl *)(CRITICAL_SECTION *, DWORD, DWORD))GetProcAddress(m, "__crtInitializeCriticalSectionEx");
    int (__cdecl *gli)(const wchar_t *, DWORD, wchar_t *, int) = (int (__cdecl *)(const wchar_t *, DWORD, wchar_t *, int))GetProcAddress(m, "__crtGetLocaleInfoEx");
    void *(__cdecl *rc)(void *, size_t) = (void *(__cdecl *)(void *, size_t))GetProcAddress(m, "_realloc_crt");
    int (__cdecl *fuf)(EXCEPTION_POINTERS *) = (int (__cdecl *)(EXCEPTION_POINTERS *))GetProcAddress(v, "__FrameUnwindFilter");
    void *(__cdecl *gpei)(int *) = (void *(__cdecl *)(int *))GetProcAddress(v, "__GetPlatformExceptionInfo");
    if (!show || !slp || !falloc || !fset || !fget || !ffree || !pkg || !seuf || !ics || !gli || !rc || !fuf || !gpei) { printf("FAIL missing crt wrappers\n"); fails++; return; }
    STARTUPINFOW si; GetStartupInfoW(&si);
    CHECK(show() == ((si.dwFlags & STARTF_USESHOWWINDOW) ? si.wShowWindow : SW_SHOWDEFAULT));
    DWORD t0 = GetTickCount(); slp(20); CHECK(GetTickCount() - t0 >= 15);
    DWORD i = falloc(NULL);
    CHECK(i != FLS_OUT_OF_INDEXES && fset(i, (void *)0x1234) && fget(i) == (void *)0x1234 && ffree(i));
    SetLastError(0); CHECK(!ffree(0xFFFFFF) && GetLastError() == ERROR_INVALID_PARAMETER);   /* errors as kernel32's */
    CHECK(!pkg());                                                     /* a desktop program */
    void *old = seuf(NULL); CHECK(seuf(old) == NULL);
    CRITICAL_SECTION cs; CHECK(ics(&cs, 100, 0)); DeleteCriticalSection(&cs);
    wchar_t b[16]; CHECK(gli(L"en-US", LOCALE_SISO639LANGNAME, b, 16) == 3 && !wcscmp(b, L"en"));
    char *p = (char *)rc(NULL, 8); CHECK(p != NULL); p = (char *)rc(p, 4096); CHECK(p != NULL); free(p);
    {   /* msvcrt.dll's LCID-based wrappers */
        HMODULE c = GetModuleHandleA("msvcrt.dll");
        int (__cdecl *cmpa)(LCID, DWORD, const char *, int, const char *, int) = (int (__cdecl *)(LCID, DWORD, const char *, int, const char *, int))GetProcAddress(c, "__crtCompareStringA");
        int (__cdecl *cmpw)(LCID, DWORD, const wchar_t *, int, const wchar_t *, int) = (int (__cdecl *)(LCID, DWORD, const wchar_t *, int, const wchar_t *, int))GetProcAddress(c, "__crtCompareStringW");
        int (__cdecl *mapa)(LCID, DWORD, const char *, int, char *, int, unsigned, int) = (int (__cdecl *)(LCID, DWORD, const char *, int, char *, int, unsigned, int))GetProcAddress(c, "__crtLCMapStringA");
        int (__cdecl *mapw)(LCID, DWORD, const wchar_t *, int, wchar_t *, int, unsigned, int) = (int (__cdecl *)(LCID, DWORD, const wchar_t *, int, wchar_t *, int, unsigned, int))GetProcAddress(c, "__crtLCMapStringW");
        int (__cdecl *gliw)(LCID, DWORD, wchar_t *, int) = (int (__cdecl *)(LCID, DWORD, wchar_t *, int))GetProcAddress(c, "__crtGetLocaleInfoW");
        BOOL (__cdecl *gst)(DWORD, DWORD, const wchar_t *, int, WORD *) = (BOOL (__cdecl *)(DWORD, DWORD, const wchar_t *, int, WORD *))GetProcAddress(c, "__crtGetStringTypeW");
        CHECK(cmpa && cmpw && mapa && mapw && gliw && gst);
        CHECK(!GetProcAddress(LoadLibraryA("ucrtbase.dll"), "__crtLCMapStringW"));   /* the UCRT has none of them */
        if (cmpa && cmpw && mapa && mapw && gliw && gst) {
            char ob[8]; wchar_t ow[8]; WORD ct_w[2] = { 0, 0 };
            CHECK(gst(0, CT_CTYPE1, L"A5", 2, ct_w) && (ct_w[0] & C1_UPPER) && (ct_w[1] & C1_DIGIT));
            CHECK(cmpa(0x409, NORM_IGNORECASE, "abc", -1, "ABC", -1) == CSTR_EQUAL && cmpw(0x409, 0, L"a", -1, L"b", -1) == CSTR_LESS_THAN);
            CHECK(mapa(0x409, LCMAP_UPPERCASE, "abc", -1, ob, 8, CP_ACP, 0) == 4 && !strcmp(ob, "ABC"));
            CHECK(mapw(0x409, LCMAP_LOWERCASE, L"ABC", -1, ow, 8, 0, 0) == 4 && !wcscmp(ow, L"abc"));
#ifdef __i386__
            {
                unsigned a[8] = { 0x409, LCMAP_LOWERCASE, (unsigned)(uintptr_t)L"XYZ", (unsigned)-1,
                                  (unsigned)(uintptr_t)ow, 8, CP_ACP, 0 }, eax = 0;
                ow[0] = 0;
                CHECK(abi32_esp_drift((const void *)mapw, a, 8, 32, &eax) == 0 && eax == 4 && !wcscmp(ow, L"xyz"));
            }
#endif
            SetLastError(0); CHECK(mapw(0x409, LCMAP_LOWERCASE, L"ABC", -1, ow, 2, 0, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
            CHECK(gliw(0x409, LOCALE_SISO639LANGNAME, ow, 8) == 3 && !wcscmp(ow, L"en"));
        }
        /* msvcrt!wcstok takes 2 args (TLS state) vs ucrtbase!wcstok and wcstok_s which take 3 */
        {
            HMODULE u = LoadLibraryA("ucrtbase.dll");
            wchar_t *(__cdecl *m_wcstok)(wchar_t *, const wchar_t *) = (wchar_t *(__cdecl *)(wchar_t *, const wchar_t *))GetProcAddress(c, "wcstok");
            wchar_t *(__cdecl *u_wcstok)(wchar_t *, const wchar_t *, wchar_t **) = (wchar_t *(__cdecl *)(wchar_t *, const wchar_t *, wchar_t **))GetProcAddress(u, "wcstok");
            wchar_t *(__cdecl *m_wcstok_s)(wchar_t *, const wchar_t *, wchar_t **) = (wchar_t *(__cdecl *)(wchar_t *, const wchar_t *, wchar_t **))GetProcAddress(c, "wcstok_s");
            wchar_t *(__cdecl *u_wcstok_s)(wchar_t *, const wchar_t *, wchar_t **) = (wchar_t *(__cdecl *)(wchar_t *, const wchar_t *, wchar_t **))GetProcAddress(u, "wcstok_s");
            CHECK(m_wcstok && u_wcstok && m_wcstok_s && u_wcstok_s && (void *)m_wcstok != (void *)u_wcstok);
            if (m_wcstok) {
                wchar_t s1[] = L"one,two;three";
                wchar_t *t = m_wcstok(s1, L",;");
                CHECK(t && !wcscmp(t, L"one"));
                t = m_wcstok(NULL, L",;"); CHECK(t && !wcscmp(t, L"two"));
                t = m_wcstok(NULL, L",;"); CHECK(t && !wcscmp(t, L"three"));
                CHECK(m_wcstok(NULL, L",;") == NULL);
#ifdef __i386__
                /* poison 3rd stack slot: msvcrt!wcstok must never read or dereference it (bug: 3-arg ctx crashed) */
                wchar_t s2[] = L"aa:bb";
                unsigned a[3] = { (unsigned)(uintptr_t)s2, (unsigned)(uintptr_t)L":", 0xDEAD0001u }, eax = 0;
                CHECK(abi32_esp_drift((const void *)m_wcstok, a, 3, 12, &eax) == 0 && eax == (unsigned)(uintptr_t)s2 && !wcscmp(s2, L"aa"));
                a[0] = 0;
                CHECK(abi32_esp_drift((const void *)m_wcstok, a, 3, 12, &eax) == 0 && eax && !wcscmp((const wchar_t *)(uintptr_t)eax, L"bb"));
#endif
            }
            if (u_wcstok) {
                wchar_t s[] = L"alpha:beta", *ctx = NULL;
                wchar_t *t = u_wcstok(s, L":", &ctx);
                CHECK(t && !wcscmp(t, L"alpha") && ctx && !wcscmp(ctx, L"beta"));
                t = u_wcstok(NULL, L":", &ctx); CHECK(t && !wcscmp(t, L"beta") && ctx && *ctx == 0);
                CHECK(u_wcstok(NULL, L":", &ctx) == NULL);
                /* ucrtbase!wcstok with NULL ctx falls back to thread-local state */
                wchar_t s2[] = L"p/q";
                t = u_wcstok(s2, L"/", NULL); CHECK(t && !wcscmp(t, L"p"));
                t = u_wcstok(NULL, L"/", NULL); CHECK(t && !wcscmp(t, L"q"));
                CHECK(u_wcstok(NULL, L"/", NULL) == NULL);
            }
            if (m_wcstok_s && u_wcstok_s) {
                wchar_t s[] = L"x/y", *ctx = NULL;
                wchar_t *t = m_wcstok_s(s, L"/", &ctx); CHECK(t && !wcscmp(t, L"x"));
                t = u_wcstok_s(NULL, L"/", &ctx); CHECK(t && !wcscmp(t, L"y") && ctx && *ctx == 0);
                void *(__cdecl *set_ip)(void *) = (void *(__cdecl *)(void *))ucrt("_set_invalid_parameter_handler");
                int *(__cdecl *c_errno)(void) = (int *(__cdecl *)(void))GetProcAddress(c, "_errno");
                if (set_ip && c_errno) {
                    void *old_ip = set_ip((void *)count_ip);
                    wchar_t s2[] = L"a";
                    *c_errno() = 0; CHECK(m_wcstok_s(s2, L"/", NULL) == NULL && *c_errno() == EINVAL);
                    *c_errno() = 0; CHECK(m_wcstok_s(s2, NULL, &ctx) == NULL && *c_errno() == EINVAL);
                    set_ip(old_ip);
                }
            }
        }
        (void)gst;
    }
    /* outside a catch: no current exception */
    int bad = -1; CHECK(gpei(&bad) == NULL && bad == 0);
    EXCEPTION_RECORD r = { 0xC0000005 }; EXCEPTION_POINTERS ep = { &r, NULL };
    CHECK(fuf(&ep) == 0 /* EXCEPTION_CONTINUE_SEARCH */);
}

/* ---- smaller exports: ctype _l, __iscsym, _memccpy, _strset family, rotates, _cabs, Bessel, bsearch_s, _lfind_s ---- */
static int __cdecl cmp_ctx(void *ctx, const void *a, const void *b) { (*(int *)ctx)++; return *(const int *)a - *(const int *)b; }
static void test_small_exports(void)
{
    MBF(int, _isalpha_l, (int, void *)); MBF(int, _isspace_l, (int, void *)); MBF(int, _isxdigit_l, (int, void *)); MBF(int, _iswalnum_l, (wint_t, void *));
    MBF(int, _iswctype_l, (wint_t, wctype_t, void *)); MBF(int, __iscsym, (int)); MBF(int, __iscsymf, (int)); MBF(int, __toascii, (int));
    MBF(void *, _memccpy, (void *, const void *, int, size_t)); MBF(char *, _strset, (char *, int)); MBF(char *, _strnset, (char *, int, size_t));
    MBF(wchar_t *, _wcsset, (wchar_t *, wchar_t)); MBF(wchar_t *, _wcsnset, (wchar_t *, wchar_t, size_t)); MBF(int, _strnset_s, (char *, size_t, int, size_t));
    MBF(int, _wcsset_s, (wchar_t *, size_t, wchar_t)); MBF(unsigned long, _lrotl, (unsigned long, int)); MBF(unsigned long, _lrotr, (unsigned long, int));
    MBF(unsigned long long, _rotr64, (unsigned long long, int)); MBF(double, _cabs, (struct _complex)); MBF(double, _j0, (double)); MBF(double, _y0, (double));
    MBF(double, _jn, (int, double)); MBF(int, _wcsicmp_l, (const wchar_t *, const wchar_t *, void *)); MBF(int, _memicmp_l, (const void *, const void *, size_t, void *));
    MBF(void *, bsearch_s, (const void *, const void *, size_t, size_t, void *, void *)); MBF(void *, _lfind_s, (const void *, const void *, unsigned *, size_t, void *, void *));
    MBF(int *, _errno, (void)); void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
    if (!_isalpha_l || !_isspace_l || !_isxdigit_l || !_iswalnum_l || !_iswctype_l || !__iscsym || !__iscsymf || !__toascii || !_memccpy || !_strset ||
        !_strnset || !_wcsset || !_wcsnset || !_strnset_s || !_wcsset_s || !_lrotl || !_lrotr || !_rotr64 || !_cabs || !_j0 || !_y0 || !_jn ||
        !_wcsicmp_l || !_memicmp_l || !bsearch_s || !_lfind_s || !_errno || !_set_invalid_parameter_handler) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    int *perr = _errno();
    CHECK(_isalpha_l('a', NULL) && !_isalpha_l('1', NULL) && _isspace_l('\t', NULL) && !_isspace_l(0xa0, NULL) && _isxdigit_l('F', NULL));
    CHECK(_iswalnum_l(0x0660, NULL) && !_iswalnum_l(' ', NULL) && _iswctype_l(L'5', _DIGIT, NULL) && !_iswctype_l(L'x', _DIGIT, NULL));
    CHECK(__iscsym('_') && __iscsym('9') && !__iscsym('-') && __iscsymf('_') && !__iscsymf('9') && __toascii(0x1c1) == 0x41);
    char d[16] = "zzzzzzzzzz";
    CHECK(_memccpy(d, "abc;def", ';', 7) == d + 4 && !memcmp(d, "abc;zz", 6));
    CHECK(_memccpy(d, "abcdef", '#', 3) == NULL && !memcmp(d, "abc;", 4));        /* c not within n */
    char s1[] = "hello"; CHECK(_strset(s1, 'x') == s1 && !strcmp(s1, "xxxxx"));
    char s2[] = "hello"; CHECK(_strnset(s2, 'y', 2) == s2 && !strcmp(s2, "yyllo") && _strnset(s2, 'q', 99) == s2 && !strcmp(s2, "qqqqq"));
    wchar_t w1[] = L"abc"; CHECK(_wcsset(w1, L'z') == w1 && !wcscmp(w1, L"zzz") && _wcsnset(w1, L'a', 1) == w1 && !wcscmp(w1, L"azz"));
    char s3[8] = "abc"; CHECK(_strnset_s(s3, 8, 'k', 2) == 0 && !strcmp(s3, "kkc"));
    wchar_t w2[8] = L"abc"; CHECK(_wcsset_s(w2, 8, L'm') == 0 && !wcscmp(w2, L"mmm"));
    ip_calls = 0;
    CHECK(_strnset_s(NULL, 0, 'a', 0) == 0 && ip_calls == 0);                       /* nothing to do */
    *perr = 0; CHECK(_strnset_s(NULL, 4, 'a', 1) == EINVAL && *perr == EINVAL && ip_calls == 0);   /* (sweep324 p3._strnset_s NULL, untermn1) */
    char s4[3] = { 'a', 'b', 'c' }; *perr = 0; CHECK(_strnset_s(s4, 3, 'x', 1) == EINVAL && s4[0] == 0 && ip_calls == 0);   /* not terminated */
    CHECK(_lrotl(0x80000001ul, 1) == 3 && _lrotr(3, 1) == 0x80000001ul && _rotr64(1, 1) == 0x8000000000000000ull && _rotr64(5, 64) == 5);
    struct _complex z = { 3, 4 }; CHECK(_cabs(z) == 5.0);
    { double j = _j0(0); CHECK(j == 1.0); }
    { double j = _jn(1, 1.0); CHECK(fabs(j - 0.4400505857) < 1e-9); }
    *perr = 0; CHECK(isnan(_y0(-1.0)) && *perr == EDOM);
    CHECK(_wcsicmp_l(L"ABC", L"abc", NULL) == 0 && _memicmp_l("AbC", "aBc", 3, NULL) == 0);
    int arr[] = { 1, 3, 5, 7, 9 }, key = 7, calls = 0;
    CHECK(bsearch_s(&key, arr, 5, sizeof *arr, (void *)cmp_ctx, &calls) == &arr[3] && calls > 0);
    key = 4; CHECK(bsearch_s(&key, arr, 5, sizeof *arr, (void *)cmp_ctx, &calls) == NULL);
    unsigned num = 5; key = 9; calls = 0;
    CHECK(_lfind_s(&key, arr, &num, sizeof *arr, (void *)cmp_ctx, &calls) == &arr[4] && calls == 5);
    ip_calls = 0;
    *perr = 0; CHECK(bsearch_s(NULL, arr, 5, 4, (void *)cmp_ctx, &calls) == NULL && *perr == EINVAL && ip_calls == 1);
    *perr = 0; CHECK(_lfind_s(&key, arr, NULL, 4, (void *)cmp_ctx, &calls) == NULL && *perr == EINVAL && ip_calls == 2);
    *perr = 0; CHECK(_lfind_s(&key, arr, &num, 4, NULL, &calls) == NULL && *perr == EINVAL && ip_calls == 3);
    _set_invalid_parameter_handler(old_ip);
}

/* ---- the new handler and new mode: _callnewh, _set_new_mode, malloc under new mode 1 (src/msvcrt.cpp) ---- */
static int newh_calls, newh_give;
static size_t newh_size;
static int __cdecl count_newh(size_t n) { newh_calls++; newh_size = n; return newh_give-- > 0; }
static void test_new_handler(void)
{
    typedef int (__cdecl *nh_t)(size_t);
    MBF(nh_t, _set_new_handler, (nh_t)); MBF(nh_t, _query_new_handler, (void)); MBF(int, _callnewh, (size_t));
    MBF(int, _set_new_mode, (int)); MBF(int, _query_new_mode, (void)); MBF(void *, malloc, (size_t)); MBF(void *, calloc, (size_t, size_t));
    MBF(void *, realloc, (void *, size_t)); MBF(void, free, (void *)); MBF(int *, _errno, (void));
    void *(__cdecl *_set_invalid_parameter_handler)(void *) = ucrt("_set_invalid_parameter_handler");
#ifdef _WIN64
    nh_t (__cdecl *dec_set)(nh_t) = (nh_t (__cdecl *)(nh_t))crt("?_set_new_handler@@YAP6AH_K@ZP6AH0@Z@Z");
    nh_t (__cdecl *dec_query)(void) = (nh_t (__cdecl *)(void))crt("?_query_new_handler@@YAP6AH_K@ZXZ");
    void *(__cdecl *op_new)(size_t) = (void *(__cdecl *)(size_t))crt("??2@YAPEAX_K@Z");
    void *(__cdecl *op_new_dbg)(size_t, int, const char *, int) = (void *(__cdecl *)(size_t, int, const char *, int))crt("??2@YAPEAX_KHPEBDH@Z");
#else
    nh_t (__cdecl *dec_set)(nh_t) = (nh_t (__cdecl *)(nh_t))crt("?_set_new_handler@@YAP6AHI@ZP6AHI@Z@Z");
    nh_t (__cdecl *dec_query)(void) = (nh_t (__cdecl *)(void))crt("?_query_new_handler@@YAP6AHI@ZXZ");
    void *(__cdecl *op_new)(size_t) = (void *(__cdecl *)(size_t))crt("??2@YAPAXI@Z");
    void *(__cdecl *op_new_dbg)(size_t, int, const char *, int) = (void *(__cdecl *)(size_t, int, const char *, int))crt("??2@YAPAXIHPBDH@Z");
#endif
    int (__cdecl *dec_set_mode)(int) = (int (__cdecl *)(int))crt("?_set_new_mode@@YAHH@Z");
    int (__cdecl *dec_query_mode)(void) = (int (__cdecl *)(void))crt("?_query_new_mode@@YAHXZ");
    void *(__cdecl *std_set)(void *) = (void *(__cdecl *)(void *))crt("?set_new_handler@@YAP6AXXZP6AXXZ@Z");
    if (!_set_new_handler || !_query_new_handler || !_callnewh || !_set_new_mode || !_query_new_mode || !malloc || !calloc || !realloc ||
        !free || !_errno || !_set_invalid_parameter_handler || !dec_set || !dec_query || !op_new || !op_new_dbg || !dec_set_mode ||
        !dec_query_mode || !std_set) return;
    void *old_ip = _set_invalid_parameter_handler((void *)count_ip);
    const size_t huge = (size_t)-1 / 2;

    /* bug: _callnewh always returned 0 and _set_new_mode/_query_new_mode ignored the mode */
    nh_t old = _set_new_handler(count_newh);
    CHECK(_query_new_handler() == count_newh && dec_query() == count_newh);
    newh_calls = 0; newh_give = 1;
    CHECK(_callnewh(123) == 1 && newh_calls == 1 && newh_size == 123);
    CHECK(_callnewh(5) == 0 && newh_calls == 2);                                /* the handler gave up */
    CHECK(dec_set(NULL) == count_newh && _callnewh(5) == 0 && newh_calls == 2);  /* no handler */

    CHECK(_query_new_mode() == 0 && dec_query_mode() == 0);
    ip_calls = 0; *_errno() = 0;
    CHECK(_set_new_mode(2) == -1 && *_errno() == EINVAL && ip_calls == 1 && _query_new_mode() == 0);   /* only 0 and 1 */
    CHECK(_set_new_mode(-1) == -1 && ip_calls == 2);
    CHECK(_set_new_mode(1) == 0 && _query_new_mode() == 1 && dec_set_mode(1) == 1);

    /* new mode 1: a failed malloc/calloc/realloc calls the handler and retries while it returns nonzero */
    _set_new_handler(count_newh);
    newh_calls = 0; newh_give = 2; *_errno() = 0;
    CHECK(malloc(huge) == NULL && newh_calls == 3 && newh_size == huge && *_errno() == ENOMEM);
    newh_calls = 0; newh_give = 1000; *_errno() = 0;                            /* above _HEAP_MAXREQ: no handler */
    CHECK(malloc((size_t)-1) == NULL && newh_calls == 0 && *_errno() == ENOMEM);
    CHECK(malloc((size_t)-1 - 0x1F + 1) == NULL && newh_calls == 0);
    newh_calls = 0; newh_give = 0;
    CHECK(calloc(huge / 2, 2) == NULL && newh_calls == 1);
    void *p = malloc(16);
    newh_calls = 0; newh_give = 0;
    CHECK(p && realloc(p, huge) == NULL && newh_calls == 1);                     /* the block stays valid */
    newh_calls = 0;
    CHECK(calloc(huge, 4) == NULL && newh_calls == 0);                           /* size overflow: no handler */
    free(p);
    /* new mode 0: no handler for malloc; operator new always calls it */
    CHECK(_set_new_mode(0) == 1);
    newh_calls = 0; newh_give = 0;
    CHECK(malloc(huge) == NULL && newh_calls == 0);
    CHECK(op_new(huge) == NULL && newh_calls == 1);
    newh_calls = 0; newh_give = 0;
    CHECK(op_new_dbg(huge, 1, "file.cpp", 12) == NULL && newh_calls == 1);       /* the debug operator new */
    p = op_new_dbg(8, 1, "file.cpp", 12);
    CHECK(p != NULL); free(p);

    /* std::set_new_handler (msvcrt.dll): clears the handler, returns NULL */
    CHECK(std_set((void *)count_newh) == NULL && _query_new_handler() == NULL);
    _set_new_handler(old);
    _set_invalid_parameter_handler(old_ip);
}

/* _ftime's dstflag follows GetTimeZoneInformation (the system zone), not TZ's rules: run with host zones whose
 * summer times together cover the year (Sydney, New York), and a Windows TZ without summer time */
static int test_ftime_dst_child(void)
{
    int (__cdecl *penv)(const char *) = (int (__cdecl *)(const char *))crt("_putenv");
    void (__cdecl *tzs)(void) = (void (__cdecl *)(void))crt("_tzset");
    void (__cdecl *ft64)(struct __timeb64 *) = (void (__cdecl *)(struct __timeb64 *))crt("_ftime64");
    void (__cdecl *ft32)(struct __timeb32 *) = (void (__cdecl *)(struct __timeb32 *))crt("_ftime32");
    if (!penv || !tzs || !ft64 || !ft32) return 1;
    TIME_ZONE_INFORMATION z;
    DWORD id = GetTimeZoneInformation(&z);
    short want = id == TIME_ZONE_ID_DAYLIGHT && z.DaylightDate.wMonth && z.DaylightBias;
    struct __timeb64 tb; struct __timeb32 tb32;
    memset(&tb, 0x55, sizeof tb); ft64(&tb);
    CHECK(tb.dstflag == want && tb.timezone == (short)((z.Bias + (z.StandardDate.wMonth ? z.StandardBias : 0))));
    penv("TZ=UTC0"); tzs();                                           /* no summer time in TZ (bug: dstflag was TZ's) */
    memset(&tb, 0x55, sizeof tb); ft64(&tb);
    CHECK(tb.timezone == 0 && tb.dstflag == want);
    penv("TZ=JST-9"); tzs();
    memset(&tb32, 0x55, sizeof tb32); ft32(&tb32);
    CHECK(tb32.timezone == -540 && tb32.dstflag == want);
    if (!fails) printf("CRTEXT FTIME OK\n");
    return fails;
}

/* ---- audit 2026-12-04 9.1/9.2/6.1/6.2/6.3/6.5: _aligned_* edge cases, _free_base, rename/_rmdir/_mkdir/_access
 * through Win32 with Windows errno values, strerror's table, _spawnvp's program lookup (src/crt_c99.cpp,
 * src/msvcrt.cpp, src/msvcrt_file.cpp) ---- */
static int file_is(const char *n, const char *text)
{
    char b[32] = ""; FILE *f = fopen(n, "rb"); if (!f) return 0;
    size_t r = fread(b, 1, sizeof b - 1, f); fclose(f); b[r] = 0;
    return !strcmp(b, text);
}
static void put_file(const char *n, const char *text) { FILE *f = fopen(n, "wb"); if (f) { fputs(text, f); fclose(f); } }
typedef void *(__cdecl *am_t)(size_t, size_t);
typedef void *(__cdecl *ar_t)(void *, size_t, size_t);
typedef void *(__cdecl *arc_t)(void *, size_t, size_t, size_t);
typedef int (__cdecl *ren_t)(const char *, const char *);
typedef int (__cdecl *wren_t)(const wchar_t *, const wchar_t *);
typedef int (__cdecl *p1_t)(const char *);
typedef int (__cdecl *w1_t)(const wchar_t *);
static void test_aligned_edges(const char *dll, void *(*get)(const char *))
{
    int *(__cdecl *err)(void) = (int *(__cdecl *)(void))get("_errno");
    am_t am = (am_t)get("_aligned_malloc"); ar_t ar = (ar_t)get("_aligned_realloc");
    void (__cdecl *af)(void *) = (void (__cdecl *)(void *))get("_aligned_free");
    size_t (__cdecl *ams)(void *, size_t, size_t) = (size_t (__cdecl *)(void *, size_t, size_t))get("_aligned_msize");
    if (!err || !am || !ar || !af || !ams) return;
    const size_t top = (size_t)1 << (sizeof(size_t) * 8 - 1);
    /* bug 9.1: the size math wrapped: a 24-byte block handed out as a huge one */
    *err() = 0; CHECK(am((size_t)-8, 16) == NULL && *err() == ENOMEM);
    *err() = 0; CHECK(am((size_t)-1, 16) == NULL && *err() == ENOMEM);
    *err() = 0; CHECK(am((size_t)-1 - 64, 32) == NULL && *err() == ENOMEM);
    *err() = 0; CHECK(am(top, top) == NULL && *err() == ENOMEM);                      /* size + alignment wrap */
#ifdef _WIN64
    *err() = 0; CHECK(am(16, top) == NULL && *err() == ENOMEM);                       /* the alignment itself wraps */
#else
    *err() = 0; CHECK(am(0xFFFFFFF0u, 16) == NULL && *err() == ENOMEM);
#endif
    /* bug 9.1: alignments that are not a power of two gave misaligned blocks instead of EINVAL */
    size_t bad[] = { 3, 24, 48, 0x80000001u, (size_t)-1 };
    for (int i = 0; i < 5; i++) { *err() = 0; CHECK(am(64, bad[i]) == NULL && *err() == EINVAL); }
    /* 0 (msvcrt.dll) and 1 count as powers of two (the CRT's IS_2_POW_N): pointer alignment */
    size_t good[] = { 0, 1, 2, 4, 8, 16, 64, 4096 };
    for (int i = 0; i < 8; i++) {
        *err() = 0;
        char *p = am(100, good[i]);
        if (!good[i] && get == ucrt) { CHECK(!p && *err() == EINVAL); continue; }     /* (sweep368 handler.ucrtbase._aligned_malloc(10,0): NULL errno=22 handler=1) */
        size_t al = good[i] < sizeof(void *) ? sizeof(void *) : good[i];
        CHECK(p && ((uintptr_t)p & (al - 1)) == 0);
        if (p) { memset(p, 0x33, 100); CHECK(ams(p, good[i], 0) == 100); af(p); }
    }
    char *z = am(0, 16); CHECK(z && ((uintptr_t)z & 15) == 0); af(z);                 /* size 0: a block */
    char *big = am(16, (size_t)1 << 31);                                               /* 2 GiB alignment: a block or ENOMEM */
    CHECK(big ? ((uintptr_t)big & 0x7FFFFFFF) == 0 : *err() == ENOMEM);
    af(big); af(NULL);
    /* _aligned_realloc: the same checks; a failure keeps the old block and its data */
    char *p = am(32, 32); CHECK(p != NULL);
    if (p) {
        memset(p, 0x5A, 32);
        *err() = 0; CHECK(ar(p, 64, 24) == NULL && *err() == EINVAL);
        *err() = 0; CHECK(ar(p, (size_t)-4, 32) == NULL && *err() == ENOMEM);
        CHECK(p[0] == 0x5A && p[31] == 0x5A && ams(p, 32, 0) == 32);
        char *q = ar(p, 4096, 64); CHECK(q && ((uintptr_t)q & 63) == 0 && q[0] == 0x5A && q[31] == 0x5A);
        if (q) p = q;
        CHECK(ar(p, 0, 64) == NULL);                                                   /* size 0 frees */
    }
    *err() = 0; CHECK(ar(NULL, 8, 3) == NULL && *err() == EINVAL);
    /* the offset forms: offset size-1 is the last byte, offset >= size EINVAL (0 always fits) */
    void *(__cdecl *aom)(size_t, size_t, size_t) = (void *(__cdecl *)(size_t, size_t, size_t))get("_aligned_offset_malloc");
    void *(__cdecl *aor)(void *, size_t, size_t, size_t) = (void *(__cdecl *)(void *, size_t, size_t, size_t))get("_aligned_offset_realloc");
    if (aom && aor) {
        char *o = aom(64, 32, 63); CHECK(o && ((uintptr_t)(o + 63) & 31) == 0);
        if (o) { memset(o, 0x4B, 64); CHECK(ams(o, 32, 63) == 64); }
        *err() = 0; CHECK(aom(64, 32, 64) == NULL && *err() == EINVAL);
        *err() = 0; CHECK(aom(64, 32, (size_t)-1) == NULL && *err() == EINVAL);
        *err() = 0; CHECK(aom(1, 16, 1) == NULL && *err() == EINVAL);
        char *z0 = aom(0, 16, 0); CHECK(z0 != NULL); af(z0);
        if (o) {
            *err() = 0; CHECK(aor(o, 16, 32, 16) == NULL && *err() == EINVAL && o[0] == 0x4B && o[63] == 0x4B);   /* kept */
            char *q = aor(o, 128, 32, 127); CHECK(q && ((uintptr_t)(q + 127) & 31) == 0 && q[0] == 0x4B && q[63] == 0x4B);
            if (q) o = q;
            af(o);
        }
    }
    p = ar(NULL, 8, 16); CHECK(p && ((uintptr_t)p & 15) == 0); af(p);
    *err() = 0; CHECK(ams(NULL, 16, 0) == (size_t)-1 && *err() == EINVAL);
    /* _aligned_recalloc (the UCRT's): zeroed growth, overflow is ENOMEM and keeps the block */
    if (!strcmp(dll, "ucrtbase")) {
        arc_t arc = (arc_t)get("_aligned_recalloc");
        if (arc) {
            unsigned char *m = arc(NULL, 4, 8, 16);
            CHECK(m && ((uintptr_t)m & 15) == 0);
            if (m) {
                int zero = 1; for (int i = 0; i < 32; i++) zero &= m[i] == 0; CHECK(zero);
                memset(m, 0xCC, 32);
                unsigned char *n = arc(m, 8, 8, 16);
                CHECK(n && n[31] == 0xCC && n[32] == 0 && n[63] == 0);
                if (n) m = n;
                *err() = 0; CHECK(arc(m, (size_t)-1, 2, 16) == NULL && *err() == ENOMEM && m[0] == 0xCC);
                *err() = 0; CHECK(arc(m, top, 2, 16) == NULL && *err() == ENOMEM);
                *err() = 0; CHECK(arc(m, 1, 8, 7) == NULL && *err() == EINVAL && m[0] == 0xCC);
                af(m);
            }
        }
    }
}
static void test_heap_fs(const char *self)
{
    test_aligned_edges("msvcrt", crt);
    test_aligned_edges("ucrtbase", ucrt);
    /* bug 9.2: _free_base gave the CRT heap's block to the host's free() (glibc: "free(): invalid pointer") */
    void *(__cdecl *mb)(size_t) = (void *(__cdecl *)(size_t))ucrt("_malloc_base");
    void (__cdecl *fb)(void *) = (void (__cdecl *)(void *))ucrt("_free_base");
    void *(__cdecl *umalloc)(size_t) = (void *(__cdecl *)(size_t))ucrt("malloc");
    void (__cdecl *ufree)(void *) = (void (__cdecl *)(void *))ucrt("free");
    if (mb && fb && umalloc && ufree) {
        for (int i = 0; i < 64; i++) { void *a = mb(16 + i * 24); CHECK(a != NULL); memset(a, 1, 16); fb(a); }
        void *a = mb(100); ufree(a);                        /* _malloc_base / free */
        a = umalloc(100); fb(a);                            /* malloc / _free_base */
        fb(NULL);
        a = mb(0); CHECK(a != NULL); fb(a);
        CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
    }

    char cwd[MAX_PATH]; GetCurrentDirectoryA(sizeof cwd, cwd);
    CHECK(SetCurrentDirectoryA("C:\\windows\\temp"));
    CreateDirectoryA("hfs dir", NULL);
    CHECK(SetCurrentDirectoryA("C:\\windows\\temp\\hfs dir"));
    unsigned long *(__cdecl *doserr)(void) = (unsigned long *(__cdecl *)(void))crt("__doserrno");
    int *(__cdecl *merr)(void) = (int *(__cdecl *)(void))crt("_errno");
    for (int pass = 0; pass < 2; pass++) {          /* msvcrt.dll, then ucrtbase.dll */
        void *(*get)(const char *) = pass ? ucrt : crt;
        ren_t ren = (ren_t)get("rename"); wren_t wren = (wren_t)get("_wrename");
        p1_t rmd = (p1_t)get("_rmdir"), mkd = (p1_t)get("_mkdir"); w1_t wrmd = (w1_t)get("_wrmdir"), wmkd = (w1_t)get("_wmkdir");
        int (__cdecl *acc)(const char *, int) = (int (__cdecl *)(const char *, int))get("_access");
        int (__cdecl *wacc)(const wchar_t *, int) = (int (__cdecl *)(const wchar_t *, int))get("_waccess");
        p1_t rmf = (p1_t)get("remove"), unl = (p1_t)get("_unlink"); w1_t wrmf = (w1_t)get("_wremove"), wunl = (w1_t)get("_wunlink");
        int *(__cdecl *err)(void) = (int *(__cdecl *)(void))get("_errno");
        if (!ren || !wren || !rmd || !mkd || !wrmd || !wmkd || !acc || !wacc || !rmf || !unl || !wrmf || !wunl || !err || !doserr || !merr) return;
        /* bug 6.1: rename replaced an existing destination; Windows: MoveFileEx without REPLACE_EXISTING,
         * ERROR_ALREADY_EXISTS, which the CRT reports as EEXIST; both files keep their contents */
        put_file("a.tmp", "A"); put_file("b.tmp", "B");
        *err() = 0; *doserr() = 0;
        CHECK(ren("a.tmp", "b.tmp") == -1 && *err() == EEXIST && *doserr() == ERROR_ALREADY_EXISTS);
        CHECK(file_is("a.tmp", "A") && file_is("b.tmp", "B"));
        *err() = 0; CHECK(wren(L"a.tmp", L"b.tmp") == -1 && *err() == EEXIST && file_is("b.tmp", "B"));
        *err() = 0; CHECK(ren("a.tmp", "B.TMP") == -1 && *err() == EEXIST && file_is("b.tmp", "B"));   /* the name differs in case only */
        CreateDirectoryA("d", NULL);
        *err() = 0; CHECK(ren("a.tmp", "d") == -1 && *err() == EEXIST && file_is("a.tmp", "A"));        /* onto a directory */
        *err() = 0; CHECK(ren("d", "b.tmp") == -1 && *err() == EEXIST && file_is("b.tmp", "B"));        /* a directory onto a file */
        CHECK(ren("a.tmp", "a.tmp") == 0 && file_is("a.tmp", "A"));                                     /* onto itself */
        CHECK(ren("a.tmp", "A.TMP") == 0 && file_is("A.TMP", "A"));                                     /* case only: renamed */
        WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA("a.tmp", &fd);
        CHECK(fh != INVALID_HANDLE_VALUE && !strcmp(fd.cFileName, "A.TMP")); if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
        CHECK(ren("A.TMP", "c with space.tmp") == 0 && file_is("c with space.tmp", "A") && GetFileAttributesA("A.TMP") == INVALID_FILE_ATTRIBUTES);
        CHECK(wren(L"c with space.tmp", L"a.tmp") == 0 && file_is("a.tmp", "A"));
        CHECK(ren("d", "e") == 0 && GetFileAttributesA("e") == FILE_ATTRIBUTE_DIRECTORY);              /* a directory */
        *err() = 0; *doserr() = 0; CHECK(ren("missing.tmp", "x.tmp") == -1 && *err() == ENOENT && *doserr() == ERROR_FILE_NOT_FOUND);
        *err() = 0; CHECK(ren("a.tmp", "nodir\\x.tmp") == -1 && *err() == ENOENT && file_is("a.tmp", "A"));
        *err() = 0; CHECK(ren(NULL, "x.tmp") == -1 && *err() == ENOENT);   /* (sweep324 p3.rename NULL, p3._wrename NULL) */
        *err() = 0; CHECK(ren("a.tmp", NULL) == -1 && *err() == (pass ? ENOENT : EINVAL) && file_is("a.tmp", "A"));   /* (sweep368 none.ucrtbase.rename(ab,NULL): -1 errno=2; msvcrt.dll faults there) */
        *err() = 0; CHECK(wren(NULL, L"x.tmp") == -1 && *err() == ENOENT);
        /* bug 6.2: errno kept Linux's numbers: _rmdir on a non-empty directory said 39, Windows' ENOTEMPTY is 41 */
        put_file("e\\f.tmp", "F");
        *err() = 0; *doserr() = 0;
        CHECK(rmd("e") == -1 && *err() == 41 && *doserr() == ERROR_DIR_NOT_EMPTY && file_is("e\\f.tmp", "F"));
        *err() = 0; CHECK(wrmd(L"e") == -1 && *err() == 41);
        *err() = 0; CHECK(rmd("missing") == -1 && *err() == ENOENT);
        *err() = 0; CHECK(rmd("a.tmp") == -1 && *err() == EINVAL && file_is("a.tmp", "A"));      /* a file: ERROR_DIRECTORY -> EINVAL */
        *err() = 0; CHECK(rmd("C:\\") == -1 && *err() == EACCES);                              /* a drive root */
        *err() = 0; CHECK(rmd(NULL) == -1 && *err() == ENOENT);   /* (sweep324 p3._rmdir NULL, p3._wrmdir NULL) */
        *err() = 0; CHECK(wrmd(NULL) == -1 && *err() == ENOENT);
        *err() = 0; CHECK(mkd("e") == -1 && *err() == EEXIST && *doserr() == ERROR_ALREADY_EXISTS);
        char longname[300]; memset(longname, 'n', 299); longname[299] = 0;
        *err() = 0; CHECK(mkd(longname) == -1 && *err() == ENOENT);                           /* not Linux's ENAMETOOLONG 36 */
        *err() = 0; CHECK(acc(longname, 0) == -1 && *err() == ENOENT);
        *err() = 0; CHECK(mkd(NULL) == -1 && *err() == ENOENT);   /* (sweep324 p3._mkdir NULL) */
        CHECK(acc("e", 2) == 0 && acc("a.tmp", 6) == 0);
        SetFileAttributesA("a.tmp", FILE_ATTRIBUTE_READONLY);
        *err() = 0; *doserr() = 0; CHECK(acc("a.tmp", 2) == -1 && *err() == EACCES && *doserr() == ERROR_ACCESS_DENIED && acc("a.tmp", 4) == 0);
        *err() = 0; CHECK(acc("a.tmp", 6) == -1 && *err() == EACCES);
        /* remove/_unlink are DeleteFile: a read-only file stays (EACCES, _doserrno 5) */
        *err() = 0; *doserr() = 0; CHECK(rmf("a.tmp") == -1 && *err() == EACCES && *doserr() == ERROR_ACCESS_DENIED && file_is("a.tmp", "A"));
        SetFileAttributesA("a.tmp", FILE_ATTRIBUTE_NORMAL);
        *err() = 0; *doserr() = 0; CHECK(acc("missing", 0) == -1 && *err() == ENOENT && *doserr() == ERROR_FILE_NOT_FOUND);
        *err() = 0; CHECK(acc("nodir\\x", 0) == -1 && *err() == ENOENT);                            /* a missing directory */
        *err() = 0; *doserr() = 0; CHECK(acc("a.tmp\\x", 0) == -1 && *err() == ENOENT && *doserr() == ERROR_PATH_NOT_FOUND);   /* a file as directory */
        *err() = 0; CHECK(acc("", 0) == -1 && *err() == ENOENT);
        *err() = 0; CHECK(acc(NULL, 0) == -1 && *err() == EINVAL);
        *err() = 0; CHECK(wacc(NULL, 0) == -1 && *err() == EINVAL);
        CHECK(acc("C:\\", 0) == 0 && acc("C:\\", 6) == 0 && acc("C:\\windows\\", 2) == 0 && acc("e\\", 2) == 0);   /* drive root, trailing '\\' */
        if (!pass) CHECK(acc("NUL", 0) == 0 && acc("nul", 6) == 0 && wacc(L"C:\\windows\\temp\\NUL", 2) == 0);           /* a device */
        else for (int i = 0; i < 3; i++) {   /* the UCRT refuses it (Windows 11 26100, run18 sweep222 crt.ucrtbase._access(0).NUL, ._access(6).nul, ._waccess(2).D-nul) */
            *err() = 0; *doserr() = 0;
            CHECK((i == 0 ? acc("NUL", 0) : i == 1 ? acc("nul", 6) : wacc(L"C:\\windows\\temp\\NUL", 2)) == -1 && *err() == EINVAL && *doserr() == ERROR_INVALID_PARAMETER);
        }
        /* the other devices, alone (the same recording, crt.{msvcrt,ucrtbase}._access(0,2,4,6).{con,conin,conout,com7}) */
        for (int i = 0; i < 4 * 4; i++) {
            static const struct { const char *name; int err; unsigned long win; } dev[] = {
                { "con", EINVAL, ERROR_INVALID_PARAMETER }, { "conin$", EINVAL, ERROR_INVALID_FUNCTION }, { "conout$", EINVAL, ERROR_INVALID_FUNCTION }, { "com7", ENOENT, ERROR_FILE_NOT_FOUND } };
            *err() = 0; *doserr() = 0;
            int r = acc(dev[i / 4].name, i % 4 * 2);
            CHECK(pass ? r == -1 && *err() == dev[i / 4].err && *doserr() == dev[i / 4].win : r == 0 && *err() == 0 && *doserr() == 0);
        }
        *err() = 0; CHECK(acc("nodir\\nul", 0) == -1 && *err() == ENOENT);                         /* a device in a missing directory */
        CHECK(wacc(L"a.tmp", 6) == 0 && wacc(L"e", 0) == 0);
        /* the directory's READONLY attribute: mode 2 still passes (the UCRT's rule, for both) */
        CHECK(SetFileAttributesA("e", FILE_ATTRIBUTE_READONLY) && acc("e", 2) == 0 && acc("e", 6) == 0);
        SetFileAttributesA("e", FILE_ATTRIBUTE_NORMAL);
        /* a symlink is followed: a dangling one is missing */
        if (CreateSymbolicLinkA("dangling.lnk", "no such target", 0x2 /* ALLOW_UNPRIVILEGED_CREATE */)) {
            *err() = 0; CHECK(acc("dangling.lnk", 0) == -1 && *err() == ENOENT);
            CHECK(DeleteFileA("dangling.lnk"));
        }
        /* remove: a directory is EACCES, a missing file ENOENT (_doserrno 2), an open without FILE_SHARE_DELETE
         * EACCES (ERROR_SHARING_VIOLATION), and the name stays */
        *err() = 0; *doserr() = 0; CHECK(rmf("e") == -1 && *err() == EACCES && *doserr() == ERROR_ACCESS_DENIED);
        *err() = 0; *doserr() = 0; CHECK(rmf("missing.tmp") == -1 && *err() == ENOENT && *doserr() == ERROR_FILE_NOT_FOUND);
        *err() = 0; CHECK(rmf("nodir\\x.tmp") == -1 && *err() == ENOENT);
        *err() = 0; *doserr() = 0; CHECK(rmf("NUL") == -1 && *err() == EINVAL && *doserr() == ERROR_INVALID_PARAMETER);   /* run18 sweep222 crt.{msvcrt,ucrtbase}.remove.NUL */
        *err() = 0; CHECK(rmf(NULL) == -1 && *err() == ENOENT && wrmf(NULL) == -1 && unl(NULL) == -1 && wunl(NULL) == -1);   /* (sweep368 none.msvcrt.remove(NULL), none.ucrtbase.remove(NULL): -1 errno=2) */
        put_file("held.tmp", "H");
        HANDLE hh = CreateFileA("held.tmp", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hh != INVALID_HANDLE_VALUE);
        *err() = 0; *doserr() = 0; CHECK(rmf("held.tmp") == -1 && *err() == EACCES && *doserr() == ERROR_SHARING_VIOLATION && file_is("held.tmp", "H"));
        *err() = 0; CHECK(unl("held.tmp") == -1 && *err() == EACCES && wunl(L"held.tmp") == -1 && wrmf(L"held.tmp") == -1);
        CloseHandle(hh);
        CHECK(unl("held.tmp") == 0 && GetFileAttributesA("held.tmp") == INVALID_FILE_ATTRIBUTES);
        put_file("r m.tmp", "R"); CHECK(rmf("r m.tmp") == 0 && GetFileAttributesA("r m.tmp") == INVALID_FILE_ATTRIBUTES);
        /* _wunlink: the wide name (bug: handed to _unlink as UTF-8, which read it as ANSI) */
        HANDLE hw = CreateFileW(L"\x00e9\x4e2d.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(hw != INVALID_HANDLE_VALUE); CloseHandle(hw);
        CHECK(wunl(L"\x00e9\x4e2d.tmp") == 0 && GetFileAttributesW(L"\x00e9\x4e2d.tmp") == INVALID_FILE_ATTRIBUTES);
        CHECK(DeleteFileA("e\\f.tmp") && rmd("e") == 0 && GetFileAttributesA("e") == INVALID_FILE_ATTRIBUTES);
        CHECK(wmkd(L"g h") == 0 && wrmd(L"g h") == 0);
        /* bug 6.3: _rmdir on a directory symlink failed (ENOTDIR); Windows removes the link, the target stays */
        CreateDirectoryA("tgt", NULL); put_file("tgt\\keep.tmp", "K");
        if (CreateSymbolicLinkA("lnk", "tgt", 0x3 /* DIRECTORY | ALLOW_UNPRIVILEGED_CREATE */)) {
            CHECK(rmd("lnk") == 0 && GetFileAttributesA("lnk") == INVALID_FILE_ATTRIBUTES && file_is("tgt\\keep.tmp", "K"));
            CHECK(CreateSymbolicLinkW(L"lnk w", L"tgt", 0x3 /* DIRECTORY | ALLOW_UNPRIVILEGED_CREATE */));
            CHECK(wrmd(L"lnk w") == 0 && GetFileAttributesA("lnk w") == INVALID_FILE_ATTRIBUTES && file_is("tgt\\keep.tmp", "K"));
        } else { printf("FAIL CreateSymbolicLink: %lu\n", GetLastError()); fails++; }
        DeleteFileA("tgt\\keep.tmp"); RemoveDirectoryA("tgt"); DeleteFileA("a.tmp"); DeleteFileA("b.tmp");
    }
    /* rename across file systems (/dev/shm, tmpfs): a file is copied and deleted, a directory is EXDEV and stays
     * (MoveFileEx: ERROR_NOT_SAME_DEVICE; review 221 L2: CopyFile's error) */
    if (GetFileAttributesA("Z:\\dev\\shm") != INVALID_FILE_ATTRIBUTES) {
        put_file("xfs.tmp", "X"); CreateDirectoryA("xfs dir", NULL); put_file("xfs dir\\in.tmp", "I");
        char shm[64], shmd[64]; snprintf(shm, sizeof shm, "Z:\\dev\\shm\\hfs-%lu.tmp", GetCurrentProcessId());
        snprintf(shmd, sizeof shmd, "Z:\\dev\\shm\\hfs-%lu dir", GetCurrentProcessId());
        if (!MoveFileExA("xfs.tmp", shm, 0) && GetLastError() == ERROR_NOT_SAME_DEVICE) {
            for (int pass = 0; pass < 2; pass++) {
                void *(*get)(const char *) = pass ? ucrt : crt;
                ren_t ren = (ren_t)get("rename"); int *(__cdecl *err)(void) = (int *(__cdecl *)(void))get("_errno");
                if (!ren || !err) continue;
                CHECK(ren("xfs.tmp", shm) == 0 && file_is(shm, "X") && GetFileAttributesA("xfs.tmp") == INVALID_FILE_ATTRIBUTES);
                CHECK(ren(shm, "xfs.tmp") == 0 && file_is("xfs.tmp", "X"));
                *err() = 0; *doserr() = 0;
                CHECK(ren("xfs dir", shmd) == -1 && *err() == EXDEV && *doserr() == ERROR_NOT_SAME_DEVICE && file_is("xfs dir\\in.tmp", "I"));
                CHECK(GetFileAttributesA(shmd) == INVALID_FILE_ATTRIBUTES);
            }
            SetLastError(0);
            CHECK(!MoveFileExA("xfs dir", shmd, MOVEFILE_COPY_ALLOWED) && GetLastError() == ERROR_NOT_SAME_DEVICE);
        } else printf("one file system: cross-file-system rename skipped\n");
        DeleteFileA("xfs.tmp"); DeleteFileA(shm); DeleteFileA("xfs dir\\in.tmp"); RemoveDirectoryA("xfs dir");
    } else printf("no /dev/shm: cross-file-system rename skipped\n");
    /* strerror: the CRT's table for Windows' numbers */
    for (int pass = 0; pass < 2; pass++) {
        void *(*get)(const char *) = pass ? ucrt : crt;
        char *(__cdecl *se)(int) = (char *(__cdecl *)(int))get("strerror");
        wchar_t *(__cdecl *wse)(int) = (wchar_t *(__cdecl *)(int))get("_wcserror");
        int (__cdecl *ses)(char *, size_t, int) = (int (__cdecl *)(char *, size_t, int))get("strerror_s");
        if (!se || !wse || !ses) continue;
        CHECK(!strcmp(se(0), "No error") && !strcmp(se(12), "Not enough space") && !strcmp(se(41), "Directory not empty"));
        CHECK(!strcmp(se(42), "Illegal byte sequence") && !strcmp(se(38), "Filename too long") && !strcmp(se(36), "Resource deadlock avoided"));
        CHECK(!strcmp(se(43), "Unknown error") && !strcmp(se(-1), "Unknown error") && !strcmp(se(INT_MAX), "Unknown error"));
        CHECK(!wcscmp(wse(41), L"Directory not empty") && !wcscmp(wse(-5), L"Unknown error"));
        char b[8];
        CHECK(ses(b, sizeof b, 41) == 0 && !strcmp(b, "Directo"));                          /* truncated */
        CHECK(ses(NULL, 8, 41) == EINVAL && ses(b, 0, 41) == EINVAL);
        /* the POSIX supplement 100-140: texts in ucrtbase only (review 221 L5) */
        char tb[64];
        if (pass) {
            CHECK(!strcmp(se(100), "address in use") && !strcmp(se(107), "connection refused") && !strcmp(se(129), "not supported"));
            CHECK(!strcmp(se(138), "timed out") && !strcmp(se(139), "text file busy") && !strcmp(se(140), "operation would block"));
            CHECK(!wcscmp(wse(107), L"connection refused") && ses(tb, sizeof tb, 139) == 0 && !strcmp(tb, "text file busy"));
        } else CHECK(!strcmp(se(100), "Unknown error") && !strcmp(se(139), "Unknown error") && !wcscmp(wse(107), L"Unknown error"));
        CHECK(!strcmp(se(99), "Unknown error") && !strcmp(se(141), "Unknown error"));
        int *nerr = (int *)get("_sys_nerr"); CHECK(!nerr || *nerr == 43);                  /* the "Unknown error" slot not counted */
    }
    /* bug 6.5: the p variants ran what argv[0] named; Windows searches %PATH% for the path argument and runs it with
     * the given command line (argv[0] "My Tool" unchanged); a name without extension gets .com/.exe/.bat/.cmd */
    {
        intptr_t (__cdecl *svp)(int, const char *, const char *const *) = (intptr_t (__cdecl *)(int, const char *, const char *const *))crt("_spawnvp");
        intptr_t (__cdecl *sv)(int, const char *, const char *const *) = (intptr_t (__cdecl *)(int, const char *, const char *const *))crt("_spawnv");
        intptr_t (__cdecl *wsvp)(int, const wchar_t *, const wchar_t *const *) = (intptr_t (__cdecl *)(int, const wchar_t *, const wchar_t *const *))ucrt("_wspawnvp");
        int (__cdecl *pe)(const char *) = (int (__cdecl *)(const char *))crt("_putenv");
        char *(__cdecl *ge)(const char *) = (char *(__cdecl *)(const char *))crt("getenv");
        char full[MAX_PATH]; GetModuleFileNameA(NULL, full, sizeof full);
        char *slash = strrchr(full, '\\');
        if (svp && sv && wsvp && pe && ge && slash) {
            char dir[MAX_PATH]; snprintf(dir, sizeof dir, "%.*s", (int)(slash - full), full);
            const char *base = slash + 1;
            char *old = ge("PATH"); char oldpath[4096]; snprintf(oldpath, sizeof oldpath, "PATH=%s", old ? old : "");
            char np[4096]; snprintf(np, sizeof np, "PATH=C:\\no such dir;;\"%s\\\";%s", dir, old ? old : "");
            CHECK(pe(np) == 0);
            const char *args[] = { "\"My Tool\"", "/c", "argv0", NULL };
            CHECK(svp(_P_WAIT, base, args) == 42);                                          /* found on %PATH%, argv[0] as given */
            char noext[MAX_PATH]; snprintf(noext, sizeof noext, "%.*s", (int)(strrchr(base, '.') - base), base);
            CHECK(svp(_P_WAIT, noext, args) == 42);                                         /* ".exe" added */
            wchar_t wbase[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, base, -1, wbase, MAX_PATH);
            const wchar_t *wargs[] = { L"\"My Tool\"", L"/c", L"argv0", NULL };
            CHECK(wsvp(_P_WAIT, wbase, wargs) == 42);
            CHECK(sv(_P_WAIT, full, args) == 42);                                           /* a full path, no search */
            *merr() = 0; CHECK(sv(_P_WAIT, base, args) == -1 && *merr() == ENOENT);           /* _spawnv: no %PATH% search */
            *merr() = 0; CHECK(svp(_P_WAIT, "hfs_no_such_program", args) == -1 && *merr() == ENOENT);
            *merr() = 0; CHECK(svp(_P_WAIT, ".\\hfs_no_such_program.exe", args) == -1 && *merr() == ENOENT);   /* a directory part: no search */
            *merr() = 0; CHECK(svp(_P_WAIT, "", args) == -1 && *merr() == EINVAL);
            const char *noargs[] = { NULL }, *emptyarg0[] = { "", NULL };
            *merr() = 0; CHECK(svp(_P_WAIT, base, noargs) == -1 && *merr() == EINVAL);
            *merr() = 0; CHECK(svp(_P_WAIT, base, emptyarg0) == -1 && *merr() == EINVAL);
            *merr() = 0; CHECK(svp(_P_WAIT, NULL, args) == -1 && *merr() == EINVAL);
            /* the extension order: name.com before name.exe (a PE named .com runs); a file that is no program is
             * ENOEXEC (ERROR_BAD_EXE_FORMAT); a .bat found on %PATH% runs in cmd.exe /c */
            CHECK(CopyFileA(full, "hfsprog.com", FALSE)); put_file("hfsprog.exe", "not a program"); put_file("hfsbad.exe", "");
            snprintf(np, sizeof np, "PATH=C:\\windows\\temp\\hfs dir;%s", old ? old : "");
            CHECK(pe(np) == 0);
            CHECK(svp(_P_WAIT, "hfsprog", args) == 42);
            *merr() = 0; CHECK(svp(_P_WAIT, "hfsprog.exe", args) == -1 && *merr() == ENOEXEC);
            *merr() = 0; CHECK(svp(_P_WAIT, "hfsbad.exe", args) == -1 && *merr() == ENOEXEC);              /* empty */
            put_file("hfsbat.bat", "@exit /b 7\r\n");
            const char *batargs[] = { "hfsbat", NULL };
            CHECK(SetCurrentDirectoryA("C:\\windows\\temp"));                               /* only %PATH% has it */
            CHECK(svp(_P_WAIT, "hfsbat", batargs) == 7);
            CHECK(SetCurrentDirectoryA("C:\\windows\\temp\\hfs dir"));
            DeleteFileA("hfsprog.com"); DeleteFileA("hfsprog.exe"); DeleteFileA("hfsbad.exe"); DeleteFileA("hfsbat.bat");
            CHECK(pe(oldpath) == 0);
        }
        (void)self;
    }
    SetCurrentDirectoryA("C:\\windows\\temp");
    RemoveDirectoryA("C:\\windows\\temp\\hfs dir\\d"); RemoveDirectoryA("C:\\windows\\temp\\hfs dir\\e");
    RemoveDirectoryA("C:\\windows\\temp\\hfs dir");
    SetCurrentDirectoryA(cwd);
}
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "inherit")) {   /* test_inherit's child: write to the inherited descriptor */
        errno = 0;
        int r = _write(atoi(argv[2]), "Success", 7);
        return r == 7 ? 0 : errno;
    }
    if (argc == 3 && !strcmp(argv[1], "sharechild")) return share_child(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "lockorder")) return lockorder_child();
    if (argc == 2 && !strcmp(argv[1], "tz")) return test_tz_child();
    if (argc == 2 && !strcmp(argv[1], "ftimedst")) return test_ftime_dst_child();
    if (argc >= 3 && !strcmp(argv[1], "/c")) return comspec_child(argc, argv);
    if (getenv("CRTEXT_ARGV")) return argv_child(!strcmp(getenv("CRTEXT_ARGV"), "glob"));
    if (argc >= 2 && !strcmp(argv[1], "argvhost")) return argvhost_child(argc, argv);
    if (argc == 3 && !strcmp(argv[1], "exitkind")) return exit_child(argv[2]);
    /* ---- sscanf / swscanf / fscanf (UCRT __stdio_common_*) ---- */
    {
        int a = 0, b = 0, c = 0, n = -1; double d = 0; char s[16] = "", set[16] = "", ch[4] = "";
        long long big = 0; short sh = 0; unsigned char uc = 0; void *p = NULL;
        CHECK(sscanf("42 0x1f -0x7 3.5 hello", "%d %x %i %lf %15s", &a, &b, &c, &d, s) == 5);
        CHECK(a == 42 && b == 31 && c == -7 && d == 3.5 && !strcmp(s, "hello"));
        CHECK(sscanf("9000000000 -3 300", "%I64d %hd %hhu", &big, &sh, &uc) == 3 && big == 9000000000LL && sh == -3 && uc == 44);
        CHECK(sscanf("12345", "%3d%d", &a, &b) == 2 && a == 123 && b == 45);              /* widths */
        CHECK(sscanf("1 2", "%*d %d%n", &a, &n) == 1 && a == 2 && n == 3);                 /* suppression, %n */
        CHECK(sscanf("abc,def", "%[a-z],%[^,]", s, set) == 2 && !strcmp(s, "abc") && !strcmp(set, "def"));
        CHECK(sscanf("xyz", "%3c", ch) == 1 && !memcmp(ch, "xyz", 3));
        CHECK(sscanf("100%", "%d%%", &a) == 1 && a == 100);
        CHECK(sscanf("0x1234", "%p", &p) == 1 && p == (void *)0x1234);
        CHECK(sscanf("", "%d", &a) == EOF);                                             /* input ends before a conversion */
        CHECK(sscanf("abc", "%d", &a) == 0);                                            /* matching failure */
        CHECK(sscanf("12 x", "%d %d", &a, &b) == 1);
        wchar_t ws[16] = L""; char ns[16] = "";
        CHECK(swscanf(L"7 wide", L"%d %ls", &a, ws) == 2 && a == 7 && !wcscmp(ws, L"wide"));
        CHECK(swscanf(L"\x20ac", L"%ls", ws) == 1 && ws[0] == 0x20AC);
        CHECK(swscanf(L"", L"%d", &a) == EOF);
        CHECK(swscanf(L"narrow", L"%hs", ns) == 1 && !strcmp(ns, "narrow"));             /* %hs stores narrow */
        /* a wide format char above 0xFF is no float conversion (bug: strchr truncated U+0165 to 'e', so it took
         * a vararg and stored a float through it) */
        float fv = -1.0f;
        CHECK(swscanf(L"1.5", L"%\x0165", &fv) != 1 && fv == -1.0f);
        /* %n stores through its size prefix (bug: always a 4-byte int: %hhn/%hn overflowed the object,
         * %lln/%I64n left the upper half) */
        unsigned char n8[4] = { 0xAA, 0xAA, 0xAA, 0xAA };
        short n16[3] = { 0x5555, 0x5555, 0x5555 };
        long long n64 = -1, i64 = -1; size_t nz = (size_t)-1; n = -1;
        sscanf("ab", "%*c%hhn", &n8[1]);
        CHECK(n8[0] == 0xAA && n8[1] == 1 && n8[2] == 0xAA && n8[3] == 0xAA);
        sscanf("abc", "%*2c%hn", &n16[1]);
        CHECK(n16[0] == 0x5555 && n16[1] == 2 && n16[2] == 0x5555);
        CHECK(sscanf("abc", "%*s%n", &n) == 0 && n == 3);
        sscanf("abcd", "%*s%lln", &n64);
        CHECK(n64 == 4);                                                                 /* upper 32 bits zeroed */
        sscanf("abcde", "%*s%I64n", &i64);
        CHECK(i64 == 5);
        sscanf("abcdef", "%*s%zn", &nz);
        CHECK(nz == 6);
        FILE *f = fopen("scan.txt", "w"); fputs("5 6.25 word", f); fclose(f);
        f = fopen("scan.txt", "r"); float fl = 0;
        CHECK(fscanf(f, "%d %f %15s", &a, &fl, s) == 3 && a == 5 && fl == 6.25f && !strcmp(s, "word"));
        CHECK(fscanf(f, "%d", &a) == EOF);
        fclose(f); remove("scan.txt");
    }
    /* ---- getenv/_wgetenv pointers stay valid across later calls (bug: each call freed the previous
       result, so `a = getenv("A"), b = getenv("B")` left `a` dangling) ---- */
    {
        CHECK(_putenv("CRTEXT_ENV_A=alpha") == 0 && _putenv("CRTEXT_ENV_B=beta") == 0);
        const char *a = getenv("CRTEXT_ENV_A"), *b = getenv("CRTEXT_ENV_B"), *a2 = getenv("crtext_env_a");
        CHECK(a && b && !strcmp(a, "alpha") && !strcmp(b, "beta"));
        CHECK(a2 == a);                                  /* same entry, names are case-insensitive */
        for (int i = 0; i < 64; i++) getenv(i & 1 ? "CRTEXT_ENV_B" : "PATH");
        CHECK(!strcmp(a, "alpha") && !strcmp(b, "beta"));
        const wchar_t *wa = _wgetenv(L"CRTEXT_ENV_A"), *wb = _wgetenv(L"CRTEXT_ENV_B");
        CHECK(wa && wb && !wcscmp(wa, L"alpha") && !wcscmp(wb, L"beta"));
        CHECK(_putenv("CRTEXT_ENV_A=gamma") == 0);
        const char *a3 = getenv("CRTEXT_ENV_A");
        CHECK(a3 && !strcmp(a3, "gamma") && !strcmp(b, "beta") && !wcscmp(wb, L"beta"));
        /* bug: a variable changed in a loop grew without bound: only the newest replaced entries stay */
        CHECK(_putenv("CRTEXT_ENV_A=alpha") == 0 && !strcmp(getenv("CRTEXT_ENV_A"), "alpha"));
        char setv[64];
        const char *prev = NULL, *cur = NULL;
        for (int i = 0; i < 200; i++) {
            sprintf(setv, "CRTEXT_ENV_A=v%d", i); CHECK(_putenv(setv) == 0);
            prev = cur; cur = getenv("CRTEXT_ENV_A");
            CHECK(cur && !strcmp(cur, setv + 13));
        }
        CHECK(prev && !strcmp(prev, "v198") && !strcmp(cur, "v199"));   /* the latest results are still valid */
        CHECK(_putenv("CRTEXT_ENV_A=v198") == 0 && !strcmp(getenv("CRTEXT_ENV_A"), "v198"));
        CHECK(_putenv("CRTEXT_ENV_A=") == 0 && getenv("CRTEXT_ENV_A") == NULL && _wgetenv(L"CRTEXT_ENV_A") == NULL);
        CHECK(getenv("CRTEXT_ENV_NONE") == NULL);
        _putenv("CRTEXT_ENV_B=");
    }
    /* ---- msvcrt.dll's legacy exports: sscanf_s sizes, %S in narrow, swscanf's %s is wide ---- */
    {
        int (*ms_sscanf)(const char *, const char *, ...) = crt("sscanf");
        int (*ms_sscanf_s)(const char *, const char *, ...) = crt("sscanf_s");
        int (*ms_swscanf)(const wchar_t *, const wchar_t *, ...) = crt("swscanf");
        char buf[8] = "?"; wchar_t w[8] = L"?"; int i = 0;
        if (ms_sscanf && ms_sscanf_s && ms_swscanf) {
            CHECK(ms_sscanf_s("abcdef", "%s", buf, 3) == 0 && buf[0] == 0);              /* too small: empty, scan ends */
            CHECK(ms_sscanf_s("abc 5", "%s %d", buf, (unsigned)sizeof buf, &i) == 2 && !strcmp(buf, "abc") && i == 5);
            CHECK(ms_sscanf("wide", "%S", w) == 1 && !wcscmp(w, L"wide"));
            CHECK(ms_swscanf(L"str", L"%s", w) == 1 && !wcscmp(w, L"str"));
            CHECK(ms_sscanf("q", "%d", &i) == 0);
        }
    }

    /* ---- files: _sopen_s, _tell, _eof, _stat/_stati64, _locking, _wutime64 ---- */
    {
        int (*sopen_s)(int *, const char *, int, int, int) = crt("_sopen_s");
        int (*stati64)(const char *, STATI64 *) = crt("_stati64");
        int (*locking)(int, int, long) = crt("_locking");
        long (*tell)(int) = crt("_tell");
        int (*eof_)(int) = crt("_eof");
        int (*wutime64)(const wchar_t *, struct __utimbuf64 *) = crt("_wutime64");
        int fh = 99;
        if (sopen_s && stati64 && locking && tell && eof_ && wutime64) {
            CHECK(sopen_s(&fh, "no_such_dir\\x.bin", _O_RDONLY, _SH_DENYNO, 0) == ENOENT && fh == -1);
            CHECK(sopen_s(&fh, "crtext.bin", _O_CREAT | _O_TRUNC | _O_RDWR | _O_BINARY, _SH_DENYNO, _S_IREAD | _S_IWRITE) == 0 && fh >= 0);
            CHECK(_write(fh, "0123456789", 10) == 10 && tell(fh) == 10 && eof_(fh) == 1);
            CHECK(_lseek(fh, 2, SEEK_SET) == 2 && eof_(fh) == 0);
            errno = 0;
            CHECK(locking(9999, _LK_NBLCK, 4) == -1 && errno == EBADF);
            CHECK(locking(fh, _LK_NBLCK, 4) == 0);                                        /* bytes 2..5 */
            int fh2 = _open("crtext.bin", _O_RDWR | _O_BINARY);
            _lseek(fh2, 3, SEEK_SET);
            errno = 0;
            CHECK(fh2 >= 0 && locking(fh2, _LK_NBLCK, 1) == -1 && errno == EACCES);         /* held by the other descriptor */
            CHECK(locking(fh, _LK_UNLCK, 4) == 0 && locking(fh2, _LK_NBLCK, 1) == 0 && locking(fh2, _LK_UNLCK, 1) == 0);
            _close(fh2); _close(fh);
            STATI64 st;
            errno = 0;
            CHECK(stati64("no_such_file.bin", &st) == -1 && errno == ENOENT);
            CHECK(stati64("crtext.bin", &st) == 0 && st.st_size == 10 && (st.st_mode & _S_IFREG));
            struct __utimbuf64 ut = { 1000000000, 1000000000 };
            errno = 0;
            CHECK(wutime64(L"no_such_file.bin", &ut) == -1 && errno == ENOENT);
            CHECK(wutime64(L"crtext.bin", &ut) == 0 && stati64("crtext.bin", &st) == 0 && st.st_mtime == 1000000000);
            /* _stat64i32/_wstat64i32 (what mingw's _stat calls): 32-bit size, 64-bit times (bug: they were
             * served by _stat64, so st_size read 0 for every file) */
            int (*stat64i32)(const char *, struct _stat64i32 *) = crt("_stat64i32");
            int (*wstat64i32)(const wchar_t *, struct _stat64i32 *) = crt("_wstat64i32");
            struct _stat64i32 s32;
            CHECK(stat64i32 && stat64i32("crtext.bin", &s32) == 0 && s32.st_size == 10 && s32.st_mtime == 1000000000 && (s32.st_mode & _S_IFREG));
            CHECK(wstat64i32 && wstat64i32(L"crtext.bin", &s32) == 0 && s32.st_size == 10);
            errno = 0;
            CHECK(stat64i32 && stat64i32("no_such_file.bin", &s32) == -1 && errno == ENOENT);
            remove("crtext.bin");
        }
    }

    /* ---- paths and temporary names ---- */
    {
        int (*wsplit_s)(const wchar_t *, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t) = crt("_wsplitpath_s");
        int (*wmake_s)(wchar_t *, size_t, const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *) = crt("_wmakepath_s");
        char *(*tempnam_)(const char *, const char *) = crt("_tempnam");
        wchar_t d[3], dir[64], fn[64], ext[16], out[128];
        if (wsplit_s && wmake_s && tempnam_) {
            CHECK(wsplit_s(L"C:\\dir\\sub\\file.tar.gz", d, 3, dir, 64, fn, 64, ext, 16) == 0);
            CHECK(!wcscmp(d, L"C:") && !wcscmp(dir, L"\\dir\\sub\\") && !wcscmp(fn, L"file.tar") && !wcscmp(ext, L".gz"));
            CHECK(wsplit_s(L"C:\\dir\\averyveryverylongname.txt", d, 3, dir, 64, fn, 4, ext, 16) == ERANGE && fn[0] == 0);
            CHECK(wmake_s(out, 128, L"D", L"\\x", L"name", L"txt") == 0 && !wcscmp(out, L"D:\\x\\name.txt"));
            CHECK(wsplit_s(L"C:\\x.y", NULL, 3, dir, 64, fn, 64, ext, 16) == EINVAL && dir[0] == 0);   /* buffer NULL, size not */
            CHECK(wmake_s(out, 4, L"D", L"\\x", L"name", L"txt") == ERANGE && out[0] == 0);
            char *t1 = tempnam_(NULL, "tt"), *t2 = tempnam_(NULL, "tt");
            CHECK(t1 && t2 && strcmp(t1, t2) && strstr(t1, "tt"));
            free(t1); free(t2);
        }
    }

    /* ---- _splitpath_s / _splitpath: every size checked (bug: all four ignored, so a long name overflowed the
       caller's buffer), NULL path EINVAL, outputs emptied on failure, DBCS trail bytes are no separator ---- */
    {
        int (*split_s)(const char *, char *, size_t, char *, size_t, char *, size_t, char *, size_t) = crt("_splitpath_s");
        void (*split)(const char *, char *, char *, char *, char *) = crt("_splitpath");
        void *(__cdecl *set_ip)(void *) = ucrt("_set_invalid_parameter_handler");   /* msvcrt.dll has none and does not call this one (sweep324, sweep341) */
        int (__cdecl *setmbcp)(int) = crt("_setmbcp");
        int (__cdecl *getmbcp)(void) = crt("_getmbcp");
        if (split_s && split && set_ip && setmbcp && getmbcp) {
            void *old_ip = set_ip((void *)count_ip);
            struct { char d[3], dir[16], f[8], canary[16], e[8]; } b;
            CHECK(split_s("C:\\d\\file.txt", b.d, 3, b.dir, 16, b.f, 8, b.e, 8) == 0);
            CHECK(!strcmp(b.d, "C:") && !strcmp(b.dir, "\\d\\") && !strcmp(b.f, "file") && !strcmp(b.e, ".txt"));
            memset(&b, 'Z', sizeof b);
            ip_calls = 0; errno = 0;
            CHECK(split_s("C:\\d\\averyverylongname.txt", b.d, 3, b.dir, 16, b.f, 8, b.e, 8) == ERANGE && errno == ERANGE && ip_calls == 0);   /* (sweep341 handler.msvcrt._splitpath_s(short): the name) */
            CHECK(!b.d[0] && !b.dir[0] && !b.f[0] && !b.e[0]);
            int intact = 1;
            for (size_t i = 0; i < sizeof b.canary; i++) intact &= b.canary[i] == 'Z';
            CHECK(intact);                                                               /* no overflow past f[8] */
            CHECK(split_s("C:\\d\\x.longext", b.d, 3, b.dir, 16, b.f, 8, b.e, 4) == ERANGE && !b.e[0]);
            CHECK(split_s("C:\\a_long_directory\\x", b.d, 3, b.dir, 16, b.f, 8, b.e, 8) == ERANGE && !b.dir[0]);
            CHECK(split_s("C:x", b.d, 2, b.dir, 16, b.f, 8, b.e, 8) == ERANGE && !b.f[0]);
            ip_calls = 0; errno = 0;
            CHECK(split_s(NULL, b.d, 3, b.dir, 16, b.f, 8, b.e, 8) == EINVAL && errno == EINVAL && ip_calls == 0 && !b.d[0]);   /* (sweep324 p3._splitpath_s NULL) */
            CHECK(split_s("x.y", NULL, 3, b.dir, 16, b.f, 8, b.e, 8) == EINVAL);           /* NULL buffer, non-zero size */
            CHECK(split_s("x.y", b.d, 3, b.dir, 16, b.f, 0, b.e, 8) == EINVAL);            /* buffer with size 0 */
            CHECK(split_s("C:\\d\\n.e", NULL, 0, NULL, 0, b.f, 8, NULL, 0) == 0 && !strcmp(b.f, "n"));
            char dir[256], fname[256], ext[256];
            split("C:\\p\\q.r", NULL, dir, fname, ext);
            CHECK(!strcmp(dir, "\\p\\") && !strcmp(fname, "q") && !strcmp(ext, ".r"));
            int old_cp = getmbcp();
            if (setmbcp(932) == 0) {                                                     /* 0x95 0x5C: one DBCS char */
                CHECK(split_s("C:\\d\\\x95\x5c.txt", b.d, 3, b.dir, 16, b.f, 8, b.e, 8) == 0);
                CHECK(!strcmp(b.dir, "\\d\\") && !strcmp(b.f, "\x95\x5c") && !strcmp(b.e, ".txt"));
                setmbcp(old_cp);
            }
            set_ip(old_ip);
        }
    }

    /* ---- time ---- */
    {
        int (*ftime64_s)(struct __timeb64 *) = crt("_ftime64_s");
        int (*localtime64_s)(struct tm *, const __time64_t *) = crt("_localtime64_s");
        int (*strdate_s)(char *, size_t) = crt("_strdate_s");
        double (*difftime64)(__time64_t, __time64_t) = crt("_difftime64");
        struct __timeb64 tb; struct tm tmv; char ds[16];
        if (ftime64_s && localtime64_s && strdate_s && difftime64) {
            CHECK(ftime64_s(NULL) == EINVAL);
            CHECK(ftime64_s(&tb) == 0 && tb.time > 1600000000 && tb.millitm < 1000);
            __time64_t t = 86400 * 365, neg = -1;
            CHECK(localtime64_s(&tmv, &neg) == EINVAL);
            CHECK(localtime64_s(&tmv, &t) == 0 && (tmv.tm_year == 70 || tmv.tm_year == 71));
            CHECK(strdate_s(ds, 8) == ERANGE && ds[0] == 0);
            CHECK(strdate_s(ds, sizeof ds) == 0 && strlen(ds) == 8 && ds[2] == '/');
            CHECK(difftime64(100, 40) == 60.0);
        }
    }

    /* ---- numbers, strings, conversions ---- */
    {
        int (*itow_s)(int, wchar_t *, size_t, int) = crt("_itow_s");
        wchar_t *(*ui64tow)(unsigned long long, wchar_t *, int) = crt("_ui64tow");
        wchar_t *(*wcsrev)(wchar_t *) = crt("_wcsrev");
        int (*mbstowcs_s_)(size_t *, wchar_t *, size_t, const char *, size_t) = crt("mbstowcs_s");
        int (*wcrtomb_s_)(size_t *, char *, size_t, wchar_t, mbstate_t *) = crt("wcrtomb_s");
        size_t (*mbstrlen)(const char *) = crt("_mbstrlen");
        int (*u_mbstowcs_s_)(size_t *, wchar_t *, size_t, const char *, size_t) = ucrt("mbstowcs_s");
        int (*u_wcrtomb_s_)(size_t *, char *, size_t, wchar_t, mbstate_t *) = ucrt("wcrtomb_s");
        size_t (*u_mbstrlen)(const char *) = ucrt("_mbstrlen");
        void (*swab_)(char *, char *, int) = crt("_swab");
        void *(*lfind)(const void *, const void *, unsigned *, unsigned, int (*)(const void *, const void *)) = crt("_lfind");
        void *(*lsearch)(const void *, void *, unsigned *, unsigned, int (*)(const void *, const void *)) = crt("_lsearch");
        wchar_t w[40]; char a[8]; size_t r = 0;
        if (itow_s && ui64tow && wcsrev && mbstowcs_s_ && wcrtomb_s_ && mbstrlen && u_mbstowcs_s_ && u_wcrtomb_s_ && u_mbstrlen && swab_ && lfind && lsearch) {
            CHECK(itow_s(10, w, 40, 1) == EINVAL);
            CHECK(itow_s(-255, w, 40, 10) == 0 && !wcscmp(w, L"-255"));
            CHECK(itow_s(255, w, 3, 16) == 0 && !wcscmp(w, L"ff") && itow_s(12345, w, 3, 10) == ERANGE);
            CHECK(!wcscmp(ui64tow(18446744073709551615ULL, w, 16), L"ffffffffffffffff"));
            wcscpy(w, L"abc"); CHECK(!wcscmp(wcsrev(w), L"cba"));
            CHECK(mbstowcs_s_(&r, w, 3, "hello", 5) == ERANGE && w[0] == 0);
            setlocale(LC_ALL, ".utf8");   /* UCRT UTF-8 (Win11 26100 RUN22 FF 2: msvcrt is separate); the "C" locale's bytes below */
            CHECK(u_mbstowcs_s_(&r, w, 40, "h\xC3\xA9", 3) == 0 && r == 3 && w[1] == 0xE9);
            CHECK(u_mbstowcs_s_(&r, w, 3, "hello", _TRUNCATE) == STRUNCATE && !wcscmp(w, L"he"));
            CHECK(u_wcrtomb_s_(&r, a, 2, 0x20AC, NULL) == ERANGE);
            CHECK(u_wcrtomb_s_(&r, a, sizeof a, 0x20AC, NULL) == 0 && r == 3 && !memcmp(a, "\xE2\x82\xAC", 3));
            errno = 0;
            CHECK(u_mbstrlen("a\xFFz") == (size_t)-1 && errno == EILSEQ);
            CHECK(u_mbstrlen("h\xC3\xA9llo") == 5);
            CHECK(mbstrlen("h\xC3\xA9llo") == 6);   /* msvcrt stayed "C" */
            setlocale(LC_ALL, "C");
            CHECK(mbstowcs_s_(&r, w, 40, "h\xC3\xA9", 3) == 0 && r == 4 && w[1] == 0xC3);   /* "C": one byte, one character */
            CHECK(u_mbstowcs_s_(&r, w, 40, "h\xC3\xA9", 3) == 0 && r == 4 && w[1] == 0xC3);
            errno = 0;
            CHECK(wcrtomb_s_(&r, a, sizeof a, 0x20AC, NULL) == EILSEQ && wcrtomb_s_(&r, a, sizeof a, 0xE9, NULL) == 0 && r == 1 && (unsigned char)a[0] == 0xE9);
            errno = 0;
            CHECK(u_wcrtomb_s_(&r, a, sizeof a, 0x20AC, NULL) == EILSEQ && u_wcrtomb_s_(&r, a, sizeof a, 0xE9, NULL) == 0 && r == 1 && (unsigned char)a[0] == 0xE9);
            char s1[4] = "abcd", s2[4];
            swab_(s1, s2, 4); CHECK(!memcmp(s2, "badc", 4));
            int arr[8] = { 5, 3, 9 }; unsigned n = 3; int k = 9, k2 = 4;
            CHECK(lfind(&k, arr, &n, sizeof(int), cmp_int) == &arr[2]);
            CHECK(lfind(&k2, arr, &n, sizeof(int), cmp_int) == NULL);
            CHECK(lsearch(&k2, arr, &n, sizeof(int), cmp_int) == &arr[3] && n == 4 && arr[3] == 4);
        }
    }

    /* ---- locale variants, _XcptFilter ---- */
    {
        int (*isctype_l)(int, int, _locale_t) = crt("_isctype_l");
        wint_t (*towupper_l)(wint_t, _locale_t) = crt("_towupper_l");
        int (*xcpt)(unsigned long, EXCEPTION_POINTERS *) = crt("_XcptFilter");
        void (*(*ms_signal)(int, void (*)(int)))(int) = crt("signal");
        if (isctype_l && towupper_l && xcpt && ms_signal) {
            CHECK(isctype_l('a', _ALPHA, NULL) && !isctype_l('1', _ALPHA, NULL));
            CHECK(towupper_l(L'a', NULL) == L'A' && towupper_l(L'\x00e9', NULL) == 0x00E9);   /* the "C" locale maps ASCII only */
            EXCEPTION_RECORD rec = { 0xC0000005 }; CONTEXT ctx; EXCEPTION_POINTERS ep = { &rec, &ctx };
            ms_signal(SIGSEGV, SIG_DFL);
            CHECK(xcpt(0xC0000005, &ep) == EXCEPTION_CONTINUE_SEARCH);                   /* no handler */
            ms_signal(SIGSEGV, on_segv);
            CHECK(xcpt(0xC0000005, &ep) == EXCEPTION_CONTINUE_EXECUTION && segv_seen == SIGSEGV);
            ms_signal(SIGSEGV, SIG_DFL);
        }
    }

    /* ---- vcruntime's functions in the msvcrt group (src/vcruntime.cpp): type_info, __unDName, std::exception data,
     * RTTI null cases. vcruntime140.dll is Microsoft's (the VC++ runtime); these serve msvcrt.dll and the UCRT ---- */
    {
        HMODULE vc = GetModuleHandleA("msvcrt.dll");
        CHECK(vc != NULL);
        struct ti { const void *vt; char *und; char name[64]; };
        struct exc { const char *what; char do_free; };
        const char *(__cdecl *ti_name)(void *, void *) = (void *)GetProcAddress(vc, "__std_type_info_name");
        void (__cdecl *ti_destroy)(void *) = (void *)GetProcAddress(vc, "__std_type_info_destroy_list");
        int (__cdecl *ti_cmp)(const void *, const void *) = (void *)GetProcAddress(vc, "__std_type_info_compare");
        size_t (__cdecl *ti_hash)(const void *) = (void *)GetProcAddress(vc, "__std_type_info_hash");
        char *(__cdecl *undname)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), unsigned short) = (void *)GetProcAddress(vc, "__unDName");
        void (__cdecl *exc_copy)(const struct exc *, struct exc *) = (void *)GetProcAddress(vc, "__std_exception_copy");
        void (__cdecl *exc_destroy)(struct exc *) = (void *)GetProcAddress(vc, "__std_exception_destroy");
        void *(__cdecl *cast_void)(void *) = (void *)GetProcAddress(vc, "__RTCastToVoid");
        void *(__cdecl *dyn_cast)(void *, long, void *, void *, int) = (void *)GetProcAddress(vc, "__RTDynamicCast");
        void (__cdecl *(__cdecl *set_unexp)(void (__cdecl *)(void)))(void) = (void *)GetProcAddress(vc, "set_unexpected");
        HMODULE (__cdecl *vcrt_gmh)(const WCHAR *) = (void *)GetProcAddress(vc, "__vcrt_GetModuleHandleW");
        CHECK(GetProcAddress(vc, "__CxxFrameHandler3") != NULL);
        /* Windows 11 10.0.26100's msvcrt.dll has no such export (no row in tests/win_oracle/q1440 q1440_exports_*.tsv) */
        SetLastError(0);
        CHECK(GetProcAddress(vc, "??_7type_info@@6B@") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
        CHECK(GetProcAddress(vc, "__no_such_vcruntime_export") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
        if (ti_name && ti_destroy && ti_cmp && ti_hash && undname && exc_copy && exc_destroy && cast_void && dyn_cast && set_unexp && vcrt_gmh) {
            struct ti a = { 0, 0, ".?AVFoo@ns@@" }, b = { 0, 0, ".?AUBar@@" }, t = { 0, 0, ".?AV?$vector@HV?$allocator@H@std@@@std@@" };
            struct ti bad = { 0, 0, ".?AVbroken" }, a2 = { 0, 0, ".?AVFoo@ns@@" }, p = { 0, 0, ".?APEBD" }, i = { 0, 0, ".H" };
            SLIST_HEADER list;
            memset(&list, 0, sizeof list);
            const char *n = ti_name(&a.und, &list);
            CHECK(n && !strcmp(n, "class ns::Foo") && a.und == n && ti_name(&a.und, &list) == n);      /* cached */
            CHECK(!strcmp(ti_name(&b.und, &list), "struct Bar"));
            CHECK(!strcmp(ti_name(&t.und, &list), "class std::vector<int,class std::allocator<int> >"));
            CHECK(!strcmp(ti_name(&p.und, &list), "char const *"));
            CHECK(!strcmp(ti_name(&bad.und, &list), ".?AVbroken"));                          /* malformed: the decorated name */
            CHECK(!strcmp(ti_name(&i.und, &list), ".H"));                                    /* not a type descriptor name */
            CHECK(ti_name(NULL, &list) == NULL);
            ti_destroy(&list);
            CHECK(a.und != NULL && b.und != NULL && t.und != NULL);                           /* UCRT leaves und untouched on destroy_list */
            CHECK(ti_cmp(&a.und, &a2.und) == 0 && ti_cmp(&a.und, &a.und) == 0 && ti_cmp(&a.und, &b.und) != 0);
#ifdef _WIN64
            unsigned long long h = 0xcbf29ce484222325ull; for (const char *c = a.name + 1; *c; c++) { h ^= (unsigned char)*c; h *= 0x100000001b3ull; } h ^= h >> 32;
#else
            unsigned h = 0x811c9dc5u; for (const char *c = a.name + 1; *c; c++) { h ^= (unsigned char)*c; h *= 0x01000193u; }
#endif
            struct ti hashed = { NULL, NULL, { 1, 1 } };   /* FNV-1a without the first character, folded on x64 (Wine's ucrtbase test) */
            CHECK(ti_hash(&hashed.und) == (size_t)(sizeof(void *) == 8 ? 0xaf63bc4c29620a60ull : 0x40c5b8cull));
            CHECK(ti_hash(&a.und) == (size_t)h && ti_hash(&a.und) == ti_hash(&a2.und) && ti_hash(&a.und) != ti_hash(&b.und));
            char ub[64], tiny[6];
            CHECK(undname(ub, ".?AVFoo@ns@@", sizeof ub, NULL, NULL, 0) == ub && !strcmp(ub, "class ns::Foo"));
            CHECK(undname(tiny, ".?AVFoo@ns@@", sizeof tiny, NULL, NULL, 0) == tiny && !strcmp(tiny, "class"));  /* truncated */
            char *m = undname(NULL, ".?AUBar@@", 0, (void *(__cdecl *)(size_t))crt("malloc"), (void (__cdecl *)(void *))crt("free"), 0);
            CHECK(m && !strcmp(m, "struct Bar")); ((void (__cdecl *)(void *))crt("free"))(m);
            CHECK(undname(ub, NULL, sizeof ub, NULL, NULL, 0) == NULL);
            CHECK(undname(NULL, ".?AUBar@@", 0, NULL, NULL, 0) == NULL);                      /* no buffer, no allocator */
            struct exc src = { "message", 1 }, dst = { 0, 0 }, lit = { "literal", 0 }, dst2 = { 0, 0 };
            exc_copy(&src, &dst);
            CHECK(dst.what && dst.what != src.what && !strcmp(dst.what, "message") && dst.do_free);   /* owned copy */
            exc_copy(&lit, &dst2);
            CHECK(dst2.what == lit.what && !dst2.do_free);                                    /* literal: shared */
            exc_destroy(&dst); exc_destroy(&dst2);
            CHECK(dst.what == NULL && !dst.do_free && dst2.what == NULL);
            exc_destroy(NULL); exc_copy(NULL, &dst);                                          /* null: no crash, nothing done */
            CHECK(dst.what == NULL);
            CHECK(cast_void(NULL) == NULL && dyn_cast(NULL, 0, &a, &b, 1) == NULL);             /* null pointers cast to null */
            CHECK(set_unexp(NULL) == NULL && set_unexp((void (__cdecl *)(void))0x1234) == NULL && set_unexp(NULL) == (void (__cdecl *)(void))0x1234);
            CHECK(vcrt_gmh(L"kernel32.dll") == GetModuleHandleA("kernel32.dll"));
            SetLastError(0);
            CHECK(vcrt_gmh(L"no-such-module.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND);
        } else { printf("FAIL missing vcruntime exports\n"); fails++; }
    }

    test_locale();

    test_c99();
    test_textmode();
    test_inherit(argv[0]);
    test_crt_share(argv[0]);
    test_io_review(argv[0]);
    test_crt_data();
    test_mbcs();
    test_secure_copy();
    test_strtod_split();
    test_itoa();
    test_conv_case();
    test_ftol();
    test_tempnames();
    test_wide_ints();
    test_new_handler();
    test_narrow_ints();
    test_mbr_stricmp();
    test_system_popen(argv[0]);
    test_argv(argv[0]);
    test_exit_kinds(argv[0]);
    test_crt_wrappers();
    test_small_exports();
    test_heap_fs(argv[0]);
    if (!fails) printf("CRTEXT OK\n");
    return fails;
}
