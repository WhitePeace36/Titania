/*
 * National language support shared by kernel32, the C runtime and the C++ library (src/nls.cpp).
 *
 * A locale is an immortal object resolved from an LCID, a Windows locale name or a CRT locale
 * string. Its data comes from the host's ICU and is cached per locale, so the pointers returned
 * here stay valid for the life of the process.
 */
#pragma once
#include "titania.h"
#include <string>

struct tt_nls_locale;

/* resolution: NULL when the identifier is not a valid locale */
const tt_nls_locale *tt_nls_user(void);                               /* the user default locale */
WINAPI const tt_nls_locale *tt_nls_ui(void);                                 /* the user's display (UI) language */
const tt_nls_locale *tt_nls_invariant(void);                          /* LOCALE_INVARIANT / "" */
WINAPI const tt_nls_locale *tt_nls_from_lcid(DWORD lcid);                    /* default ids (0, 0x400, 0x800...) resolve */
const tt_nls_locale *tt_nls_from_name(const WCHAR *name);             /* NULL = user default, "" = invariant */
/* also a well-formed tag Windows accepts as a transient custom locale ("xx-XX", LCID 0x1000) */
const tt_nls_locale *tt_nls_from_name_any(const WCHAR *name);
/* a CRT locale string: "German_Germany.1252", "de-DE", "deu", "C" (*cp = 0, returns NULL), ".utf8",
 * "" (user default). *cp receives the code page named or implied (65001 for the UTF-8 ANSI page). */
const tt_nls_locale *tt_nls_from_crt(const char *s, UINT *cp, bool *ok);

WINAPI DWORD tt_nls_lcid(const tt_nls_locale *l);                            /* 0x1000 when the name has no LCID */
const WCHAR *tt_nls_name(const tt_nls_locale *l);                     /* "de-DE", "" for the invariant locale */
/* the GetLocaleInfoEx value of a string LCTYPE (no flags), cached; "" when the type is unknown */
const WCHAR *tt_nls_str(const tt_nls_locale *l, DWORD type);
/* the CRT name, "German_Germany" (no code page) */
void tt_nls_crt_name(const tt_nls_locale *l, char *buf, size_t n);

/* GetLocaleInfoEx semantics (flags in type, Win32 errors) */
int tt_nls_info(const tt_nls_locale *l, DWORD type, WCHAR *buf, int len);

/* CompareStringEx semantics (lengths may be -1): CSTR_LESS_THAN/EQUAL/GREATER_THAN, 0 on error */
int tt_nls_compare(const tt_nls_locale *l, DWORD flags, const WCHAR *a, int la, const WCHAR *b, int lb);
/* LCMAP_SORTKEY: the key's size in bytes including its terminating 0, 0 on error (ERROR_INSUFFICIENT_BUFFER
 * when out is too small; out may be NULL with outlen 0 to query). memcmp/strcmp of two keys orders
 * like tt_nls_compare with the same flags. */
int tt_nls_sortkey(const tt_nls_locale *l, DWORD flags, const WCHAR *s, int len, BYTE *out, int outlen);
/* case mapping: a locale's (LCMAP_LINGUISTIC_CASING semantics), l NULL: Windows' non-linguistic table; returns the length, -1 if it does not fit */
int tt_nls_case(const tt_nls_locale *l, bool upper, const WCHAR *s, int len, WCHAR *out, int outlen);
/* RtlUpcaseUnicodeChar's mapping of one UTF-16 unit: locale independent, surrogates map to themselves. The one
 * helper for native name compares (object names, directory order, environment names). */
WCHAR tt_upcase16(WCHAR c);
/* the same for WINAPI code that runs per character: ASCII inline, the rest behind an ms_abi call so the caller's
 * prologue saves no xmm6-15 */
WINAPI WCHAR tt_upcase16_ms(WCHAR c);
static inline WCHAR tt_upcase16_hot(WCHAR c) { return c < 0x80 ? (c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c) : tt_upcase16_ms(c); }
/* RtlDowncaseUnicodeChar's mapping, the same way */
WINAPI WCHAR tt_downcase16_ms(WCHAR c);
static inline WCHAR tt_downcase16_hot(WCHAR c) { return c < 0x80 ? (c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c) : tt_downcase16_ms(c); }

/* two UTF-8 names (files, modules, environment variables) are equal as Windows compares names: without case, by the
 * mapping above. The host's strcasecmp folds ASCII only (no setlocale). */
bool tt_name_eq(const char *a, size_t na, const char *b, size_t nb);
std::string tt_name_fold(const char *s, size_t n);   /* equal for equal names */
/* the CT_CTYPE1 class of one UTF-16 unit (C1_*), as GetStringTypeW gives it */
WORD tt_ctype1(WCHAR c);

/* the day and month names the C runtime and msvcp use: day 0 = Sunday */
const WCHAR *tt_nls_day(const tt_nls_locale *l, int day, bool abbrev);
const WCHAR *tt_nls_month(const tt_nls_locale *l, int month, bool abbrev);   /* month 0 = January */

/* src/nls_geo.cpp: the GeoID and dialing code of an ISO 3166 alpha-2 region, 0 when it is no known nation */
LONG tt_geo_of_region(const char *iso2, int *dial);
