/*
 * The C runtime's locales (src/crt_locale.cpp), shared with the rest of msvcrt and with msvcp.
 *
 * A _locale_t points at { locinfo, mbcinfo }; locinfo has the UCRT's __crt_locale_data layout
 * (the inline ctype macros of the SDK headers read pctype, mb_cur_max and lc_codepage from it).
 */
#pragma once
#include "titania.h"

struct tt_nls_locale;
struct crt_locinfo;

/* the UCRT's __crt_lc_time_data: what _Gettnames returns and _Strftime takes */
struct crt_lc_time_data {
    char *wday_abbr[7], *wday[7], *month_abbr[12], *month[12], *ampm[2], *ww_sdatefmt, *ww_ldatefmt, *ww_timefmt;
    int ww_caltype; int32_t refcount;   /* Windows long: 32 bits */
    WCHAR *W_wday_abbr[7], *W_wday[7], *W_month_abbr[12], *W_month[12], *W_ampm[2], *W_ww_sdatefmt, *W_ww_ldatefmt, *W_ww_timefmt, *W_ww_locale_name;
};

enum { CRT_LC_ALL, CRT_LC_COLLATE, CRT_LC_CTYPE, CRT_LC_MONETARY, CRT_LC_NUMERIC, CRT_LC_TIME };

crt_locinfo *crt_locinfo_of(void *locale);                     /* a _locale_t, NULL = the current locale */
const tt_nls_locale *crt_category(crt_locinfo *li, int cat);    /* NULL: the "C" locale */
const char *crt_decimal_point(void *locale);
unsigned crt_ctype_cp(void *locale);                            /* LC_CTYPE's code page (65001: UTF-8, the default) */                    /* LC_NUMERIC's decimal point (UTF-8) */
const crt_lc_time_data *crt_time_data(void *locale);            /* LC_TIME's names and pictures */

/* strtod in the locale (its decimal point instead of '.') */
double crt_strtod(const char *s, char **end, void *locale);
float crt_strtof(const char *s, char **end, void *locale);
/* a strftime conversion with the names and pictures of td (NULL: the current LC_TIME); *h is a
 * host struct tm; returns the UTF-8 length, 0 (errno EINVAL/ERANGE) when it does not fit */
size_t crt_format_time(char *out, size_t cap, const char *fmt, const struct tm *h, const crt_lc_time_data *td, bool c99);
