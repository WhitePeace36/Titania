/*
 * The C runtime's locales (src/crt_locale.cpp), shared with the rest of msvcrt and with msvcp.
 *
 * A _locale_t points at { locinfo, mbcinfo }; locinfo has the UCRT's __crt_locale_data layout
 * (the inline ctype macros of the SDK headers read pctype, mb_cur_max and lc_codepage from it).
 */
#pragma once
#include "crt_refuse.h"
#include "titania.h"
#include <string>

struct tt_nls_locale;
struct crt_locinfo;

/* the UCRT's __crt_lc_time_data: what _Gettnames returns and _Strftime takes. msvcrt.dll's own block has an
 * LCID before ww_caltype; its _Gettnames hands out this layout too (its _Strftime reads only the narrow half). */
struct crt_lc_time_data {
    char *wday_abbr[7], *wday[7], *month_abbr[12], *month[12], *ampm[2], *ww_sdatefmt, *ww_ldatefmt, *ww_timefmt;
    int ww_caltype; int32_t refcount;   /* Windows long: 32 bits */
    WCHAR *W_wday_abbr[7], *W_wday[7], *W_month_abbr[12], *W_month[12], *W_ampm[2], *W_ww_sdatefmt, *W_ww_ldatefmt, *W_ww_timefmt, *W_ww_locale_name;
};

static_assert(offsetof(crt_lc_time_data, W_wday_abbr) == 43 * sizeof(void *) + 8 && sizeof(crt_lc_time_data) == 87 * sizeof(void *) + 8, "__crt_lc_time_data");

enum { CRT_LC_ALL, CRT_LC_COLLATE, CRT_LC_CTYPE, CRT_LC_MONETARY, CRT_LC_NUMERIC, CRT_LC_TIME };

WINAPI crt_locinfo *crt_locinfo_of(void *locale, bool ucrt = false);   /* a _locale_t, NULL = the current locale of msvcrt (false) or ucrtbase (true) */
const tt_nls_locale *crt_category(crt_locinfo *li, int cat);    /* NULL: the "C" locale */
const char *crt_decimal_point(void *locale, bool ucrt = false); /* LC_NUMERIC's decimal point, in that category's code page */
const WCHAR *crt_decimal_point_w(void *locale, bool ucrt = false);
/* LC_CTYPE's multibyte encoding, which every narrow<->wide conversion of the C runtime uses: a Windows
 * code page table, 65001 (UTF-8), or 0 for the "C" locale, whose bytes are U+0000..U+00FF (as Windows'
 * CRT; when the ANSI code page is UTF-8 the "C" locale is UTF-8 too) */
WINAPI unsigned crt_ctype_cp(void *locale, bool ucrt = false);
const unsigned short *crt_pctype_of(void *locale, bool ucrt = false); /* LC_CTYPE's class table, -128..255 (inline macros index it with a char) */
/* the calling thread's table for is*(): one pointer load while no thread has a locale of its own
 * (crt_pctype_fast[u] is NULL before the first locale exists and once _configthreadlocale made one per-thread); 0 = msvcrt, 1 = ucrtbase */
extern const unsigned short *crt_pctype_fast[2];
CDECL __attribute__((noinline, cold)) const unsigned short *crt_pctype_slow(void);   /* ms_abi: a SysV call would spill xmm6-15 in every is*() */
CDECL __attribute__((noinline, cold)) const unsigned short *ucrt_pctype_slow(void);
template <bool U = false> static inline const unsigned short *crt_pctype_cur(void)
{
    const unsigned short *p = __atomic_load_n(&crt_pctype_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    return __builtin_expect(p != nullptr, 1) ? p : (U ? ucrt_pctype_slow() : crt_pctype_slow());
}
/* tolower/toupper's tables, the same way */
extern const unsigned char *crt_lower_fast[2], *crt_upper_fast[2];
CDECL __attribute__((noinline, cold)) const unsigned char *crt_lower_slow(void);
CDECL __attribute__((noinline, cold)) const unsigned char *crt_upper_slow(void);
CDECL __attribute__((noinline, cold)) const unsigned char *ucrt_lower_slow(void);
CDECL __attribute__((noinline, cold)) const unsigned char *ucrt_upper_slow(void);
const unsigned char *crt_case_of(void *locale, bool upper, bool ucrt = false);
template <bool U = false> static inline const unsigned char *crt_lower_cur(void)
{
    const unsigned char *m = __atomic_load_n(&crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    return __builtin_expect(m != nullptr, 1) ? m : (U ? ucrt_lower_slow() : crt_lower_slow());
}
template <bool U = false> static inline const unsigned char *crt_upper_cur(void)
{
    const unsigned char *m = __atomic_load_n(&crt_upper_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    return __builtin_expect(m != nullptr, 1) ? m : (U ? ucrt_upper_slow() : crt_upper_slow());
}
extern const unsigned char *crt_lower_ascii, *crt_upper_ascii;   /* the tables of the "C" and UTF-8 locales: A-Z only */
/* Inline _locale_t table extractors (offsets static_asserted in src/crt_locale.cpp) for 0-spill _l fast paths */
static constexpr uint64_t CRT_MS_LOCINFO_MAGIC = 0x6f666e69636f6c54ull;
static constexpr size_t CRT_MS_PCTYPE_OFF = TT_64 ? 0x140 : 0xC8;
static constexpr size_t CRT_MS_PCLMAP_OFF = TT_64 ? 0x148 : 0xCC;
static constexpr size_t CRT_MS_PCUMAP_OFF = TT_64 ? 0x150 : 0xD0;
static constexpr size_t CRT_UCRT_PCLMAP_OFF = TT_64 ? 0x110 : 0x94;
static constexpr size_t CRT_UCRT_PCUMAP_OFF = TT_64 ? 0x118 : 0x98;
static inline __attribute__((always_inline)) const unsigned short *crt_pctype_loc_fast(void *loc)
{
    const char *p = *(const char *const *)loc;
    if (__builtin_expect(!p, 0)) return nullptr;
    if (((uintptr_t)p & 63u) == 32u && *(const uint64_t *)(p - 32) == CRT_MS_LOCINFO_MAGIC)
        return *(const unsigned short *const *)(p + CRT_MS_PCTYPE_OFF);
    return *(const unsigned short *const *)p;
}
static inline __attribute__((always_inline)) const unsigned char *crt_lower_loc_fast(void *loc)
{
    const char *p = *(const char *const *)loc;
    if (__builtin_expect(!p, 0)) return nullptr;
    if (((uintptr_t)p & 63u) == 32u && *(const uint64_t *)(p - 32) == CRT_MS_LOCINFO_MAGIC)
        return *(const unsigned char *const *)(p + CRT_MS_PCLMAP_OFF);
    return *(const unsigned char *const *)(p + CRT_UCRT_PCLMAP_OFF);
}
static inline __attribute__((always_inline)) const unsigned char *crt_upper_loc_fast(void *loc)
{
    const char *p = *(const char *const *)loc;
    if (__builtin_expect(!p, 0)) return nullptr;
    if (((uintptr_t)p & 63u) == 32u && *(const uint64_t *)(p - 32) == CRT_MS_LOCINFO_MAGIC)
        return *(const unsigned char *const *)(p + CRT_MS_PCUMAP_OFF);
    return *(const unsigned char *const *)(p + CRT_UCRT_PCUMAP_OFF);
}
static inline int crt_case(const unsigned char *map, int c) { return (unsigned)c < 256u ? map[c] : c; }
/* c comes from the program: outside EOF..255 it is in no class (the UCRT's window; Wine's _isctype test) */
static inline int crt_ctype(const unsigned short *tab, int c, int mask) { return (unsigned)c + 1u <= 256u ? tab[c] & mask : 0; }
unsigned crt_time_cp(void *locale, bool ucrt = false);          /* LC_TIME's code page (narrow strftime) */
/* one character in that encoding: the bytes it took (0 for the NUL), -1 invalid, -2 cut off (n too small) */
int crt_mb_char(unsigned cp, const char *s, size_t n, WCHAR *w);
/* one UTF-16 unit as 1-4 bytes of that encoding (out: 4 bytes), -1 when it has no such character */
int crt_wc_char(unsigned cp, WCHAR c, char *out);
/* whole strings, lenient (printf, scanf, text streams): an invalid byte becomes the byte's value, an
 * unrepresentable character the code page's default */
std::u16string crt_to_wide(unsigned cp, const char *s, size_t n);
std::string crt_to_narrow(unsigned cp, const WCHAR *w, size_t n);
const crt_lc_time_data *crt_time_data(void *locale, bool ucrt = false); /* LC_TIME's names and pictures */

/* strtod in the locale (its decimal point instead of '.') */
double crt_strtod(const char *s, char **end, void *locale);
/* strftime with the names and pictures of td (NULL: the current LC_TIME) into out (UTF-8); *h is a host
 * struct tm; false: a field out of range or an unknown conversion (handler called, errno EINVAL) */
bool crt_format_time(std::string &out, const char *fmt, const struct tm *h, const crt_lc_time_data *td, bool c99, bool own_block, crt_dll dll, bool narrow, bool ucrt = false);
