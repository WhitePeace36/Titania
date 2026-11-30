/* C runtime additions (src/msvcrt_scanf.cpp, src/msvcrt_extra.cpp): the scanf family with MSVC's rules
 * (UCRT entry points through the mingw headers, and msvcrt.dll's legacy exports), and the file, path,
 * time, string and conversion functions. At least one successful and one failing case each. */
#include <errno.h>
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
#include <inttypes.h>
#include <conio.h>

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
    CHECK(strftime(b, sizeof b, "%A %B %x %X", &t) && !strcmp(b, "Sonntag M\xc3\xa4rz 02.03.2003 13:05:09"));
    CHECK(strftime(b, sizeof b, "%#x", &t) && !strcmp(b, "Sonntag, 2. M\xc3\xa4rz 2003"));
    CHECK(strftime(b, sizeof b, "%c|%#d", &t) && !strcmp(b, "02.03.2003 13:05:09|2"));
    CHECK(wcsftime(w, 128, L"%a %b", &t) && !wcscmp(w, L"So. M\x00e4r"));
    CHECK(strftime(b, 5, "%A", &t) == 0);                              /* too small */
    CHECK(towupper(0x00e9) == 0x00c9 && towlower(0x00c4) == 0x00e4);
    wcscpy(w, L"stra\x00dfe \x00e9t\x00e9"); CHECK(_wcsupr(w) == w && !wcscmp(w, L"STRA\x00dfE \x00c9T\x00c9"));
    CHECK(_wcslwr_s(w, 3) == EINVAL && w[0] == 0);
    {
        char *(CDECL *getdays)(void) = (char *(CDECL *)(void))crt("_Getdays");
        char *d = getdays ? getdays() : NULL;
        CHECK(d && strstr(d, ":Sonntag:") && strstr(d, ":Montag")); free(d);
    }

    /* single categories and the composite name */
    CHECK(!strcmp(setlocale(LC_TIME, "C"), "C") && !strcmp(setlocale(LC_TIME, NULL), "C"));
    strcpy(b, setlocale(LC_ALL, NULL));
    CHECK(!strcmp(b, "LC_COLLATE=German_Germany.1252;LC_CTYPE=German_Germany.1252;LC_MONETARY=German_Germany.1252;LC_NUMERIC=German_Germany.1252;LC_TIME=C"));
    CHECK(setlocale(LC_ALL, "C") && setlocale(LC_ALL, b) && !strcmp(setlocale(LC_NUMERIC, NULL), "German_Germany.1252") && !strcmp(setlocale(LC_TIME, NULL), "C"));
    /* other spellings */
    CHECK(setlocale(LC_ALL, "de-DE") && !strcmp(setlocale(LC_ALL, NULL), "de-DE") && ___lc_codepage_func() == CP_UTF8 && MB_CUR_MAX == 4);
    CHECK(setlocale(LC_ALL, "fr-FR.1252") && !strcmp(setlocale(LC_ALL, NULL), "fr-FR.1252"));
    CHECK(setlocale(LC_ALL, "english_united states.1252") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.1252"));
    CHECK(setlocale(LC_ALL, "american") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.utf8"));
    CHECK(setlocale(LC_ALL, "deu_deu") && !strcmp(setlocale(LC_ALL, NULL), "German_Germany.utf8"));
    CHECK(setlocale(LC_ALL, "") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.utf8"));   /* TITANIA_LOCALE=en-US */
    CHECK(setlocale(LC_ALL, ".1252") && !strcmp(setlocale(LC_ALL, NULL), "English_United States.1252"));
    CHECK(_wsetlocale(LC_ALL, L"Swedish_Sweden.1252") && !wcscmp(_wsetlocale(LC_ALL, NULL), L"Swedish_Sweden.1252"));
    CHECK(strcoll("\xc3\xb6", "z") > 0);                                /* Swedish: o-umlaut after z */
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
    HANDLE th = CreateThread(NULL, 0, locale_thread, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    CHECK(thread_saw_c);                                                /* the other thread kept the global "C" */
    CHECK(_configthreadlocale(_DISABLE_PER_THREAD_LOCALE) == _ENABLE_PER_THREAD_LOCALE && !strcmp(setlocale(LC_ALL, NULL), "C"));
    CHECK(_configthreadlocale(7) == -1);
    snprintf(b, sizeof b, "%.1f", 2.5); CHECK(!strcmp(b, "2.5"));
}


/* ---- C99 math variants, inttypes, _s functions, aligned offsets, conio pushback (src/crt_c99.cpp) ---- */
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
        char *ref = _ctime64(&t);
        CHECK(ctime64_s_(b, sizeof b, &t) == 0 && ref && !strcmp(b, ref) && strlen(b) == 25 && b[24] == '\n');
        CHECK(ctime64_s_(b, 10, &t) == ERANGE && b[0] == 0);
        t = -1;
        CHECK(ctime64_s_(b, sizeof b, &t) == EINVAL);
    }
    struct ts32 { int sec; long nsec; } ts;
    int (__cdecl *ts32_)(struct ts32 *, int) = (int (__cdecl *)(struct ts32 *, int))ucrt("_timespec32_get");
    if (ts32_) { CHECK(ts32_(&ts, TIME_UTC) == TIME_UTC && ts.sec > 1700000000 && ts.nsec >= 0 && ts.nsec < 1000000000); CHECK(ts32_(&ts, 2) == 0); }

    /* aligned offsets: (p + offset) is aligned; _aligned_free releases it */
    void *(__cdecl *aom)(size_t, size_t, size_t) = (void *(__cdecl *)(size_t, size_t, size_t))ucrt("_aligned_offset_malloc");
    void *(__cdecl *aor)(void *, size_t, size_t, size_t) = (void *(__cdecl *)(void *, size_t, size_t, size_t))ucrt("_aligned_offset_realloc");
    if (aom && aor) {
        char *p = aom(100, 64, 8);
        CHECK(p && ((uintptr_t)(p + 8) & 63) == 0);
        if (p) { memset(p, 0x5A, 100); p = aor(p, 300, 64, 8); CHECK(p && ((uintptr_t)(p + 8) & 63) == 0 && p[99] == 0x5A); _aligned_free(p); }
        *err() = 0;
        CHECK(aom(100, 48, 0) == NULL && *err() == EINVAL);                /* not a power of two */
        CHECK(aom(16, 64, 16) == NULL);                                    /* offset beyond the block */
        *err() = 0;
        CHECK(aom((size_t)-1 - 8, 16, 0) == NULL && *err() == ENOMEM);      /* the size math would wrap */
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
int main(void)
{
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
        FILE *f = fopen("scan.txt", "w"); fputs("5 6.25 word", f); fclose(f);
        f = fopen("scan.txt", "r"); float fl = 0;
        CHECK(fscanf(f, "%d %f %15s", &a, &fl, s) == 3 && a == 5 && fl == 6.25f && !strcmp(s, "word"));
        CHECK(fscanf(f, "%d", &a) == EOF);
        fclose(f); remove("scan.txt");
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
            CHECK(wmake_s(out, 4, L"D", L"\\x", L"name", L"txt") == ERANGE && out[0] == 0);
            char *t1 = tempnam_(NULL, "tt"), *t2 = tempnam_(NULL, "tt");
            CHECK(t1 && t2 && strcmp(t1, t2) && strstr(t1, "tt"));
            free(t1); free(t2);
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
        void (*swab_)(char *, char *, int) = crt("_swab");
        void *(*lfind)(const void *, const void *, unsigned *, unsigned, int (*)(const void *, const void *)) = crt("_lfind");
        void *(*lsearch)(const void *, void *, unsigned *, unsigned, int (*)(const void *, const void *)) = crt("_lsearch");
        wchar_t w[40]; char a[8]; size_t r = 0;
        if (itow_s && ui64tow && wcsrev && mbstowcs_s_ && wcrtomb_s_ && mbstrlen && swab_ && lfind && lsearch) {
            CHECK(itow_s(10, w, 40, 1) == EINVAL);
            CHECK(itow_s(-255, w, 40, 10) == 0 && !wcscmp(w, L"-255"));
            CHECK(itow_s(255, w, 3, 16) == 0 && !wcscmp(w, L"ff") && itow_s(12345, w, 3, 10) == ERANGE);
            CHECK(!wcscmp(ui64tow(18446744073709551615ULL, w, 16), L"ffffffffffffffff"));
            wcscpy(w, L"abc"); CHECK(!wcscmp(wcsrev(w), L"cba"));
            CHECK(mbstowcs_s_(&r, w, 3, "hello", 5) == ERANGE && w[0] == 0);
            CHECK(mbstowcs_s_(&r, w, 40, "h\xC3\xA9", 3) == 0 && r == 3 && w[1] == 0xE9);
            CHECK(mbstowcs_s_(&r, w, 3, "hello", _TRUNCATE) == STRUNCATE && !wcscmp(w, L"he"));
            CHECK(wcrtomb_s_(&r, a, 2, 0x20AC, NULL) == ERANGE);
            CHECK(wcrtomb_s_(&r, a, sizeof a, 0x20AC, NULL) == 0 && r == 3 && !memcmp(a, "\xE2\x82\xAC", 3));
            errno = 0;
            CHECK(mbstrlen("a\xFFz") == (size_t)-1 && errno == EILSEQ);
            CHECK(mbstrlen("h\xC3\xA9llo") == 5);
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

    /* ---- vcruntime140 (src/vcruntime.cpp): type_info, __unDName, std::exception data, RTTI null cases ---- */
    {
        HMODULE vc = LoadLibraryA("vcruntime140.dll");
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
        CHECK(GetProcAddress(vc, "??_7type_info@@6B@") != NULL && GetProcAddress(vc, "__CxxFrameHandler3") != NULL);
        CHECK(GetProcAddress(vc, "__no_such_vcruntime_export") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
        if (ti_name && ti_destroy && ti_cmp && ti_hash && undname && exc_copy && exc_destroy && cast_void && dyn_cast && set_unexp && vcrt_gmh) {
            struct ti a = { 0, 0, ".?AVFoo@ns@@" }, b = { 0, 0, ".?AUBar@@" }, t = { 0, 0, ".?AV?$vector@HV?$allocator@H@std@@@std@@" };
            struct ti bad = { 0, 0, ".?AVbroken" }, a2 = { 0, 0, ".?AVFoo@ns@@" }, p = { 0, 0, ".?APEBD" }, i = { 0, 0, ".H" };
            int list;
            const char *n = ti_name(&a.und, &list);
            CHECK(n && !strcmp(n, "class ns::Foo") && a.und == n && ti_name(&a.und, &list) == n);      /* cached */
            CHECK(!strcmp(ti_name(&b.und, &list), "struct Bar"));
            CHECK(!strcmp(ti_name(&t.und, &list), "class std::vector<int,class std::allocator<int> >"));
            CHECK(!strcmp(ti_name(&p.und, &list), "char const *"));
            CHECK(!strcmp(ti_name(&bad.und, &list), ".?AVbroken"));                          /* malformed: the decorated name */
            CHECK(!strcmp(ti_name(&i.und, &list), ".H"));                                    /* not a type descriptor name */
            CHECK(ti_name(NULL, &list) == NULL);
            ti_destroy(&list);
            CHECK(a.und == NULL && b.und == NULL && t.und == NULL);                           /* the names are gone */
            CHECK(ti_cmp(&a.und, &a2.und) == 0 && ti_cmp(&a.und, &a.und) == 0 && ti_cmp(&a.und, &b.und) != 0);
#ifdef _WIN64
            unsigned long long h = 0xcbf29ce484222325ull; for (const char *c = a.name + 1; *c; c++) { h ^= (unsigned char)*c; h *= 0x100000001b3ull; }
#else
            unsigned h = 0x811c9dc5u; for (const char *c = a.name + 1; *c; c++) { h ^= (unsigned char)*c; h *= 0x01000193u; }
#endif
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
        } else { printf("FAIL missing vcruntime140 exports\n"); fails++; }
    }

    test_locale();

    test_c99();
    if (!fails) printf("CRTEXT OK\n");
    return fails;
}
