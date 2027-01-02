/* msvcrt_str.cpp: narrow and wide (UTF-16) strings (split from msvcrt.cpp) */
#include "crt_locale.h"
#include "crt_refuse.h"
#include "util/endian.h"
#include "util/guest_array.h"
#include "util/guest_raise.h"
#include "util/leaf.h"
#include "util/measured_copy.h"
#include "util/mem_block.h"
#include "util/page_scan.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "msvcrt_internal.h"
#define MSVCRT_STR_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include <limits.h>
#include <sys/syscall.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

/* ------------------------------------------------------------------ narrow strings */

/* callers pass WCHAR strings from packed structs (PIDLs, dialog templates) at odd addresses */
template <class C> static inline C rd_ch(const C *p) { C v; memcpy(&v, p, sizeof v); return v; }
/* what tt_scan stops at: the end, or c or the end; what tt_mismatch goes on for: the same character, not the end,
 * and the same without the case of A-Z */
template <class C> TT_SCAN_INLINE size_t scan_len(const C *s, size_t n)
{
    return tt_scan(s, n, [](__m128i v) TT_SCAN_FN { return tt_scan_eq<C>(v, _mm_setzero_si128()); });
}
template <class C> TT_SCAN_INLINE const C *scan_chr(const C *s, C c)
{
    __m128i k = tt_scan_all(c);
    s += tt_scan(s, SIZE_MAX, [k](__m128i v) TT_SCAN_FN { return _mm_or_si128(tt_scan_eq<C>(v, k), tt_scan_eq<C>(v, _mm_setzero_si128())); });
    return rd_ch(s) == c ? s : nullptr;
}
static CDECL TT_SCAN_FN size_t tt_strlen(const char *s) { TT_LEAF(); return scan_len((const uint8_t *)s, SIZE_MAX); }
static CDECL TT_SCAN_FN size_t tt_strnlen(const char *s, size_t n) { TT_LEAF(); return scan_len((const uint8_t *)s, n); }
/* _stricmp/_strnicmp: every byte through the locale's tolower, as the CRT's _stricmp_l. In the "C" and UTF-8 locales
 * that is A-Z only, which is glibc's strcasecmp in the host's "C" locale.
 * NULL: the invalid-parameter handler, EINVAL, _NLSCMPERROR (bug: it crashed). */
constexpr int NLSCMPERROR = 2147483647;
template <crt_dll D> static __attribute__((noinline, cold)) CDECL int stricmp_null(void) { crt_refuse<D>(EINVAL); return NLSCMPERROR; }
static __attribute__((noinline, cold)) CDECL int strnicmp_map_ms(const char *a, const char *b, size_t n, const unsigned char *m)
{
    for (size_t i = 0; i < n; i++) {
        int x = m[(unsigned char)a[i]], y = m[(unsigned char)b[i]];
        if (x != y || !x) return x - y;
    }
    return 0;
}
static inline int ascii_stricmp(const char *a, const char *b)
{
    const unsigned char *m = crt_lower_ascii;
    for (;; a++, b++) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x != y) {
            x = m[x]; y = m[y];
            if (x != y) return TT_64 ? (int)x - (int)y : (x < y ? -1 : 1);
        }
        if (!x) return 0;
    }
}
static inline int ascii_strnicmp(const char *a, const char *b, size_t n)
{
    const unsigned char *m = crt_lower_ascii;
    for (size_t i = 0; i < n; i++) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x != y) {
            x = m[x]; y = m[y];
            if (x != y) return TT_64 ? (int)x - (int)y : (x < y ? -1 : 1);
        }
        if (!x) return 0;
    }
    return 0;
}
template <crt_dll D, bool U> static __attribute__((noinline, cold)) CDECL int stricmp_slow_ms(const char *a, const char *b, void *l)
{
    if (!a || !b) { crt_refuse<D>(EINVAL); return NLSCMPERROR; }
    const unsigned char *m = l ? crt_case_of(l, false, U) : crt_lower_cur<U>();
    if (m == crt_lower_ascii) return ascii_stricmp(a, b);
    return strnicmp_map_ms(a, b, (size_t)-1, m);
}
template <crt_dll D, bool U> static __attribute__((noinline, cold)) CDECL int strnicmp_slow_ms(const char *a, const char *b, size_t n, void *l)
{
    if (!a || !b || n > (size_t)INT_MAX) { crt_refuse<D>(EINVAL); return NLSCMPERROR; }
    const unsigned char *m = l ? crt_case_of(l, false, U) : crt_lower_cur<U>();
    if (m == crt_lower_ascii) return ascii_strnicmp(a, b, n);
    return strnicmp_map_ms(a, b, n, m);
}
template <crt_dll D, bool U> static __attribute__((always_inline)) inline int stricmp_body(const char *a, const char *b, void *l)
{
    const unsigned char *m = __builtin_expect(!a || !b, 0)
        ? nullptr
        : (l ? crt_lower_loc_fast(l) : __atomic_load_n(&crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED));
    if (__builtin_expect(!m, 0))
        return stricmp_slow_ms<D, U>(a, b, l);
    for (;; a++, b++) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x != y) {
            x = m[x]; y = m[y];
            if (x != y) return (TT_64 || m != crt_lower_ascii) ? (int)x - (int)y : (x < y ? -1 : 1);
        }
        if (!x) return 0;
    }
}
template <crt_dll D, bool U> static __attribute__((always_inline)) inline int strnicmp_body(const char *a, const char *b, size_t n, void *l)
{
    const unsigned char *m = __builtin_expect(!a || !b || n > (size_t)INT_MAX, 0)
        ? nullptr
        : (l ? crt_lower_loc_fast(l) : __atomic_load_n(&crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED));
    if (__builtin_expect(!m, 0))
        return strnicmp_slow_ms<D, U>(a, b, n, l);
    uintptr_t pa = (uintptr_t)a, diff = (uintptr_t)b - pa, end = pa + n;
    for (; pa != end; pa++) {
        unsigned char x = *(const unsigned char *)pa, y = *(const unsigned char *)(pa + diff);
        if (x != y) {
            x = m[x]; y = m[y];
            if (x != y) return (TT_64 || m != crt_lower_ascii) ? (int)x - (int)y : (x < y ? -1 : 1);
        }
        if (!x) return 0;
    }
    return 0;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP int tt__stricmp_l(const char *a, const char *b, void *l) { return stricmp_body<D, U>(a, b, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP int tt__strnicmp_l(const char *a, const char *b, size_t n, void *l) { return strnicmp_body<D, U>(a, b, n, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP int tt__stricmp(const char *a, const char *b) { return stricmp_body<D, U>(a, b, nullptr); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP int tt__strnicmp(const char *a, const char *b, size_t n) { return strnicmp_body<D, U>(a, b, n, nullptr); }
/* long blocks go to glibc through functions of their own: only those save xmm6-15 */
TT_BLOCK_LONG void crt_memmove_large_ms(void *d, const void *s, size_t n) { memmove(d, s, n); }
TT_BLOCK_LONG void crt_memset_large_ms(void *d, int c, size_t n) { memset(d, c, n); }
TT_BLOCK_INLINE void crt_move(void *d, const void *s, size_t n) { if (__builtin_expect(n > TT_BLOCK_MAX, 0)) crt_memmove_large_ms(d, s, n); else tt_block_move(d, s, n); }
TT_BLOCK_INLINE void crt_zero(void *d, size_t n) { if (__builtin_expect(n > TT_BLOCK_MAX, 0)) crt_memset_large_ms(d, 0, n); else tt_block_fill(d, 0, n); }

/* strcpy and its kin: the length first, then a block copy. Where d lies inside s the copy overwrites what it has yet to
 * read, the end of the string too: there the character loop of old decides what comes out */
template <class C> static inline void wr_ch(C *p, C c) { memcpy(p, &c, sizeof c); }
template <class C> TT_SCAN_INLINE bool copy_eats_source(const C *d, const C *s, size_t len) { return __builtin_expect((uintptr_t)d - (uintptr_t)s - 1 < (len + 1) * sizeof(C) - 1, 0); }
template <class C> static CDECL __attribute__((noinline, cold)) size_t copy_by_char(C *d, const C *s, size_t n)
{
    size_t i = 0;
    for (; i < n; i++) { C c = rd_ch(s + i); if (!c) break; wr_ch(d + i, c); }
    return i;
}
/* the characters of s before its end, n at the most, without a terminator: how many. Both copy the first four one by one: that
 * is quicker for the shortest strings than to look for the end */
template <class C> TT_SCAN_INLINE size_t copy_chars(C *d, const C *s, size_t n)
{
    for (size_t i = 0; i < 4; i++) { C c; if (i == n || !(c = rd_ch(s + i))) return i; wr_ch(d + i, c); }
    d += 4; s += 4; n -= 4;
    size_t len = scan_len(s, n);
    if (copy_eats_source(d, s, len)) return 4 + copy_by_char(d, s, n);
    crt_move(d, s, len * sizeof(C));
    return 4 + len;
}
template <class C> TT_SCAN_INLINE void str_copy(C *d, const C *s)
{
    for (int i = 0; i < 4; i++) { C c = rd_ch(s++); wr_ch(d++, c); if (!c) return; }
    size_t len = scan_len(s, SIZE_MAX);
    if (copy_eats_source(d, s, len)) wr_ch(d + copy_by_char(d, s, SIZE_MAX), (C)0);
    else { crt_move(d, s, len * sizeof(C)); wr_ch(d + len, (C)0); }   /* not the source's own end: another thread may have moved it since */
}
/* where strcat goes on. An empty d was often written just now, by one byte: a 16-byte load would have to wait for that */
template <class C> TT_SCAN_INLINE C *end_of(C *d) { return rd_ch(d) ? d + scan_len(d, SIZE_MAX) : d; }
static CDECL TT_SCAN_FN char *tt_strcpy(char *d, const char *s) { TT_LEAF(); str_copy((uint8_t *)d, (const uint8_t *)s); return d; }
static CDECL TT_SCAN_FN char *tt_strncpy(char *d, const char *s, size_t n)
{
    TT_LEAF();
    size_t i = copy_chars((uint8_t *)d, (const uint8_t *)s, n);
    crt_zero(d + i, n - i);
    return d;
}
static CDECL TT_SCAN_FN char *tt_strcat(char *d, const char *s) { TT_LEAF(); str_copy(end_of((uint8_t *)d), (const uint8_t *)s); return d; }
static CDECL TT_SCAN_FN char *tt_strncat(char *d, const char *s, size_t n)
{
    TT_LEAF();
    uint8_t *e = end_of((uint8_t *)d);
    e[copy_chars(e, (const uint8_t *)s, n)] = 0;
    return d;
}
static CDECL TT_SCAN_FN char *tt_strchr(const char *s, int c) { TT_LEAF(); return (char *)scan_chr((const uint8_t *)s, (uint8_t)c); }
static CDECL TT_SCAN_FN char *tt_strrchr(const char *s, int c) { TT_LEAF(); return (char *)tt_scan_last((const uint8_t *)s, (uint8_t)c); }
static CDECL __attribute__((noinline)) char *strstr_slow_ms(const char *s, const char *n)
{
    return (char *)strstr(s, n);
}
static CDECL TT_SCAN_FN char *tt_strstr(const char *s, const char *n)
{
    unsigned char n0 = (unsigned char)n[0];
    if (!n0) return (char *)s;
    unsigned char n1 = (unsigned char)n[1];
    if (!n1) return (char *)scan_chr((const uint8_t *)s, n0);
    unsigned partials = 0;
    for (;; s++) {
        if ((unsigned char)*s != n0 && !(s = (const char *)scan_chr((const uint8_t *)s, n0))) return nullptr;
        if ((unsigned char)s[1] != n1) continue;
        size_t j = 2;
        for (;;) {
            unsigned char nj = (unsigned char)n[j];
            if (!nj) return (char *)s;
            if ((unsigned char)s[j] != nj) break;
            if (++j >= 32) return strstr_slow_ms(s, n);
        }
        if (++partials >= 32) return strstr_slow_ms(s + 1, n);
    }
}
/* the byte set of a (inline: no SysV libc call from these ms_abi exports, so no XMM6-15 spills); nul: '\0' in it too */
struct byteset {
    uint32_t m[8] = {};
    byteset(const char *a, bool nul) { for (; *a; a++) set((unsigned char)*a); if (nul) set(0); }
    void set(unsigned char c) { m[c >> 5] |= 1u << (c & 31); }
    bool has(unsigned char c) const { return (m[c >> 5] >> (c & 31)) & 1; }
};
static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) size_t tt_strspn(const char *s, const char *a) { byteset b(a, false); size_t i = 0; while (b.has((unsigned char)s[i])) i++; return i; }
static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) size_t tt_strcspn(const char *s, const char *a) { byteset b(a, true); size_t i = 0; while (!b.has((unsigned char)s[i])) i++; return i; }
static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) char *tt_strpbrk(const char *s, const char *a) { size_t i = tt_strcspn(s, a); return s[i] ? (char *)s + i : nullptr; }
static __attribute__((always_inline)) inline char *strtok_scan(char *s, const char *d, char **ctx)
{
    if (!s) s = *ctx;
    if (!s) return nullptr;
    byteset b(d, false);
    while (b.has((unsigned char)*s)) s++;
    if (!*s) { *ctx = s; return nullptr; }
    char *tok = s;
    b.set(0);
    while (!b.has((unsigned char)*s)) s++;
    if (*s) *s++ = '\0';
    *ctx = s;
    return tok;
}
static CDECL __attribute__((noinline, cold)) char *strtok_invalid_ms(void)
{
    tt_crt_invalid_parameter();
    errno = EINVAL;
    return NULL;
}
template <crt_dll D> static CDECL __attribute__((noinline, cold)) char *strtok_refuse_ms(void)
{
    crt_refuse<D>();
    return NULL;
}
static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) char *tt_strtok(char *s, const char *d)
{
    static __thread char *save;
    if (__builtin_expect(!d, 0)) return strtok_invalid_ms();
    if (!s && !save) return NULL;
    return strtok_scan(s, d, &save);
}
/* strtok_s and wcstok_s: what Microsoft documents as invalid (bug: read through NULL); ucrtbase.dll calls the program's handler,
 * msvcrt.dll has none (Win11 26100, sweep324 p3.strtok_s) */
#define TOK_INVALID(s, d, ctx) __builtin_expect(!(ctx) || !(d) || (!(s) && !*(ctx)), 0)
template <crt_dll D> static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) char *tt_strtok_s(char *s, const char *d, char **ctx)
{
    if (TOK_INVALID(s, d, ctx)) return strtok_refuse_ms<D>();
    return strtok_scan(s, d, ctx);
}
static CDECL TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) char *tt__strdup(const char *s)
{
    if (!s) return NULL;
    size_t l = tt_strlen(s);
    char *d = (char *)tt_heap_alloc(l + 1, false);
    if (d) { crt_move(d, s, l); d[l] = 0; }
    return d;
}
/* _strlwr/_strupr: the letters of the locale (a multibyte character whose other case has as many bytes too: full-width
 * Latin letters, UTF-8's accented ones), and only the bytes that change are written: a string literal that is already in
 * the case passes. The _s forms refuse a missing or unterminated buffer (EINVAL; unterminated empties
 * it). (bugs: every byte was written, and _strlwr_s read through NULL and ignored the size) */
/* the multibyte character at s, n bytes left at most: its length. A double-byte pair the code page does not map is
 * still two bytes: its second one (often an ASCII letter's) is no letter; any other byte that is no character: 1 */
static size_t mb_case(unsigned cp, char *s, size_t n, bool upper)
{
    WCHAR w; char out[4];
    int k = crt_mb_char(cp, s, strnlen(s, n < 4 ? n : 4), &w);
    if (k < 2) return cp != 65001 && n > 1 && s[1] ? 2 : 1;
    if (tt_nls_case(nullptr, upper, &w, 1, &w, 1) == 1 && crt_wc_char(cp, w, out) == k && memcmp(s, out, (size_t)k)) memcpy(s, out, (size_t)k);
    return (size_t)k;
}
static void str_case(char *s, size_t n, bool upper, void *loc, bool ucrt)
{
    const unsigned char *m = crt_case_of(loc, upper, ucrt);
    const unsigned short *type = crt_pctype_of(loc, ucrt);
    unsigned cp = crt_ctype_cp(loc, ucrt);
    for (size_t i = 0; i < n && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x80 && (cp == 65001 || (type[c] & 0x8000 /* _LEADBYTE */))) i += mb_case(cp, s + i, n - i, upper) - 1;
        else if (m[c] != c) s[i] = (char)m[c];
    }
}
static CDECL __attribute__((noinline, cold)) char *str_case_null_ms(void)
{
    tt_crt_invalid_parameter();
    errno = EINVAL;
    return NULL;
}
template <bool U> static CDECL __attribute__((noinline, cold)) void str_case_slow_ms(char *s, size_t n, bool upper, void *l)
{
    str_case(s, n, upper, l, U);
}
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int str_case_s_refuse_ms(char *s, size_t n)
{
    if (!s || (D == CRT_SHARED && !n)) return crt_refuse<D>();
    s[0] = 0;   /* size 0 too (sweep324 p3._strlwr_s size0) */
    return crt_refuse<D>();
}
template <bool U, bool Upper> static __attribute__((always_inline)) inline char *str_case_body(char *s, void *l)
{
    if (__builtin_expect(!s, 0)) return str_case_null_ms();
    const unsigned char *m = l ? (Upper ? crt_upper_loc_fast(l) : crt_lower_loc_fast(l))
                               : __atomic_load_n(Upper ? &crt_upper_fast[U ? 1 : 0] : &crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(!m, 0)) { str_case_slow_ms<U>(s, (size_t)-1, Upper, l); return s; }
    for (char *p = s; ; p++) {
        unsigned char c = (unsigned char)*p;
        if (!c) return s;
        if (__builtin_expect(c >= 0x80, 0)) { str_case_slow_ms<U>(p, (size_t)-1, Upper, l); return s; }
        unsigned char mc = m[c];
        if (mc != c) *p = (char)mc;
    }
}
template <crt_dll D, bool U, bool Upper> static __attribute__((always_inline)) inline int str_case_s_body(char *s, size_t n, void *l)
{
    if (__builtin_expect(!s || !n, 0)) return str_case_s_refuse_ms<D>(s, n);
    size_t len = scan_len((const uint8_t *)s, n);
    if (__builtin_expect(len == n, 0)) return str_case_s_refuse_ms<D>(s, n);
    const unsigned char *m = l ? (Upper ? crt_upper_loc_fast(l) : crt_lower_loc_fast(l))
                               : __atomic_load_n(Upper ? &crt_upper_fast[U ? 1 : 0] : &crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(!m, 0)) { str_case_slow_ms<U>(s, len, Upper, l); return 0; }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (__builtin_expect(c >= 0x80, 0)) { str_case_slow_ms<U>(s + i, len - i, Upper, l); return 0; }
        unsigned char mc = m[c];
        if (mc != c) s[i] = (char)mc;
    }
    return 0;
}
template <bool U> static CDECL TT_NOSP char *strlwr_l_(char *s, void *l) { return str_case_body<U, false>(s, l); }
template <bool U> static CDECL TT_NOSP char *strupr_l_(char *s, void *l) { return str_case_body<U, true>(s, l); }
template <bool U> static CDECL TT_NOSP char *strlwr_(char *s) { return str_case_body<U, false>(s, NULL); }
template <bool U> static CDECL TT_NOSP char *strupr_(char *s) { return str_case_body<U, true>(s, NULL); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_SCAN_FN int tt__strlwr_s(char *s, size_t n) { return str_case_s_body<D, U, false>(s, n, NULL); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_SCAN_FN int tt__strupr_s(char *s, size_t n) { return str_case_s_body<D, U, true>(s, n, NULL); }
template <bool U> static CDECL TT_SCAN_FN int strlwr_s_l_(char *s, size_t n, void *l) { return str_case_s_body<CRT_SHARED, U, false>(s, n, l); }
template <bool U> static CDECL TT_SCAN_FN int strupr_s_l_(char *s, size_t n, void *l) { return str_case_s_body<CRT_SHARED, U, true>(s, n, l); }
static CDECL TT_SCAN_FN char *tt__strrev(char *s) { TT_LEAF(); size_t n = scan_len((const uint8_t *)s, SIZE_MAX); for (size_t i = 0; i < n / 2; i++) { char t = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = t; } return s; }
/* the CRT's messages for Windows' errno numbers (msvcrt.cpp's _sys_errlist), not the host's text */
static CDECL char *tt_strerror(int e) { return (char *)crt_strerror(e); }
template <crt_dll D> static int strerror_s_(char *b, size_t n, int e, bool ucrt)
{
    if (!b || !n) { crt_invalid<D>(); errno = 22 /* EINVAL */; return 22; }
    const char *m = crt_strerror(e, ucrt);
    snprintf(b, n, "%s", m ? m : "Unknown error");            /* truncates */
    return 0;
}
template <crt_dll D> static CDECL int tt_strerror_s(char *b, size_t n, int e) { return strerror_s_<D>(b, n, e, false); }
/* ucrtbase's: also the POSIX supplement's texts (100-140) */
static CDECL char *ucrt_strerror(int e) { return (char *)crt_strerror(e, true); }
template <crt_dll D> static CDECL int ucrt_strerror_s(char *b, size_t n, int e) { return strerror_s_<D>(b, n, e, true); }
static pthread_key_t strerror_key;
static pthread_once_t strerror_key_once = PTHREAD_ONCE_INIT;
static void strerror_key_dtor(void *p) { if (p) tt_heap_free(p); }
static void strerror_key_init(void) { pthread_key_create(&strerror_key, strerror_key_dtor); }
static char *crt__strerror_impl(const char *prefix, bool ucrt)
{
    pthread_once(&strerror_key_once, strerror_key_init);
    char *buf = (char *)pthread_getspecific(strerror_key);
    if (!buf) {
        buf = (char *)tt_heap_alloc(256, true);
        if (!buf) return nullptr;
        if (pthread_setspecific(strerror_key, buf) != 0) { tt_heap_free(buf); return nullptr; }
    }
    const char *m = crt_strerror(errno, ucrt);
    if (!m) return nullptr;
    if (prefix && *prefix) snprintf(buf, 256, "%s: %s\n", prefix, m);
    else snprintf(buf, 256, "%s\n", m);
    return buf;
}
static CDECL char *tt__strerror(const char *s) { return crt__strerror_impl(s, false); }
static CDECL char *ucrt__strerror(const char *s) { return crt__strerror_impl(s, true); }

int tt_crt::crt_case_compat(void *loc, const unsigned char *map, int c, bool upper, bool ucrt)
{
    if (__builtin_expect((unsigned)c < 256u, 1)) return map[c];
    if (c >= -128 && c < -1) {
        unsigned cp = crt_ctype_cp(loc, ucrt);
        if (cp != 0 && cp != 65001) {
            errno = 42 /* EILSEQ */;
            if (crt_pctype_of(loc, ucrt)[(unsigned char)c] & 0x8000 /* _LEADBYTE */) return c;
            return map[(unsigned char)c];
        }
        /* Win11 msvcrt: once any non-C locale has been set, negative signed char in C locale sets EILSEQ and maps via CP_ACP */
        if (cp == 0 && !loc && crt_locale_was_changed(ucrt)) {
            errno = 42 /* EILSEQ */;
            if (const cp_table *t = tt_acp != 65001 ? tt_cp_find(tt_acp) : nullptr) {
                char in = (char)c, out = 0;
                WCHAR w = 0, w2 = 0;
                if (tt_cp_mbstowcs(t, 8 /* MB_ERR_INVALID_CHARS */, &in, 1, &w, 1) == 1) {
                    tt_nls_case(nullptr, upper, &w, 1, &w2, 1);
                    if (tt_utf16_to_mb(tt_acp, &w2, 1, &out, 1) == 1) return (unsigned char)out;
                }
            }
        }
    }
    return c;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
template <bool U, bool Upper> static CDECL __attribute__((noinline, cold)) int crt_case_cur_slow_ms(int c)
{
    const unsigned char *map = Upper ? crt_upper_cur<U>() : crt_lower_cur<U>();
    return crt_case_compat(nullptr, map, c, Upper, U);
}
template <bool U> static CDECL TT_NOSP int tolower_(int c)
{
    const unsigned char *map = __atomic_load_n(&crt_lower_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(map != nullptr && (unsigned)c < 256u, 1)) return map[c];
    return crt_case_cur_slow_ms<U, false>(c);
}
template <bool U> static CDECL TT_NOSP int toupper_(int c)
{
    const unsigned char *map = __atomic_load_n(&crt_upper_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(map != nullptr && (unsigned)c < 256u, 1)) return map[c];
    return crt_case_cur_slow_ms<U, true>(c);
}
static CDECL TT_NOSP int tt__tolower(int c) { TT_LEAF(); return c - 'A' + 'a'; }
static CDECL TT_NOSP int tt__toupper(int c) { TT_LEAF(); return c - 'a' + 'A'; }
/* The classes come from LC_CTYPE's table (isalpha(0xE4) is true under German_Germany.1252), behind the window
   check of crt_ctype: c is the program's. Masks: _UPPER 1 _LOWER 2 _DIGIT 4 _SPACE 8 _PUNCT 0x10 _CONTROL 0x20
   _BLANK 0x40 _HEX 0x80 _ALPHA 0x100. */
template <bool U> static CDECL __attribute__((noinline, cold)) int ctype_slow_ms(int c, int m)
{
    return crt_ctype(crt_pctype_cur<U>(), c, m);
}
template <bool U> static CDECL __attribute__((noinline, cold)) int ctype_l_slow_ms(int c, void *loc, int m)
{
    const unsigned short *tab = loc ? crt_pctype_of(loc, U) : crt_pctype_cur<U>();
    return crt_ctype(tab, c, m);
}
template <bool U = false> static inline __attribute__((always_inline)) int ct(int c, int m)
{
    const unsigned short *tab = __atomic_load_n(&crt_pctype_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(tab != nullptr, 1))
        return __builtin_expect((unsigned)c < 256u, 1) ? (tab[c] & m) : 0;
    return ctype_slow_ms<U>(c, m);
}
template <bool U> static CDECL TT_NOSP int isalpha_(int c) { return ct<U>(c, 0x103); }
template <bool U> static CDECL TT_NOSP int isdigit_(int c) { return ct<U>(c, 4); }
template <bool U> static CDECL TT_NOSP int isalnum_(int c) { return ct<U>(c, 0x107); }
template <bool U> static CDECL TT_NOSP int isspace_(int c) { return ct<U>(c, 8); }
template <bool U> static CDECL TT_NOSP int isupper_(int c) { return ct<U>(c, 1); }
template <bool U> static CDECL TT_NOSP int islower_(int c) { return ct<U>(c, 2); }
template <bool U> static CDECL TT_NOSP int isxdigit_(int c) { return ct<U>(c, 0x80); }
CDECL TT_NOSP int tt_crt::tt_isalpha(int c) { return ct<false>(c, 0x103); }
CDECL TT_NOSP int tt_crt::tt_isdigit(int c) { return ct<false>(c, 4); }
CDECL TT_NOSP int tt_crt::tt_isalnum(int c) { return ct<false>(c, 0x107); }
CDECL TT_NOSP int tt_crt::tt_isspace(int c) { return ct<false>(c, 8); }
CDECL TT_NOSP int tt_crt::tt_isupper(int c) { return ct<false>(c, 1); }
CDECL TT_NOSP int tt_crt::tt_islower(int c) { return ct<false>(c, 2); }
CDECL TT_NOSP int tt_crt::tt_isxdigit(int c) { return ct<false>(c, 0x80); }
template <bool U> static inline __attribute__((always_inline)) int ct_l(int c, void *loc, int m)
{
    const unsigned short *tab = loc ? crt_pctype_loc_fast(loc)
                                    : __atomic_load_n(&crt_pctype_fast[U ? 1 : 0], __ATOMIC_RELAXED);
    if (__builtin_expect(tab != nullptr, 1)) return crt_ctype(tab, c, m);
    return ctype_l_slow_ms<U>(c, loc, m);
}
template <bool U> static CDECL TT_NOSP int ispunct_(int c) { return ct<U>(c, 0x10); }
template <bool U> static CDECL TT_NOSP int ispunct_l_(int c, void *loc) { return ct_l<U>(c, loc, 0x10); }
template <bool U> static CDECL TT_NOSP int isprint_(int c) { return ct<U>(c, 0x157); }
template <bool U> static CDECL TT_NOSP int isgraph_(int c) { return ct<U>(c, 0x117); }
template <bool U> static CDECL TT_NOSP int iscntrl_(int c) { return ct<U>(c, 0x20); }
CDECL TT_NOSP int tt_crt::tt_isprint(int c) { return ct<false>(c, 0x157); }
CDECL TT_NOSP int tt_crt::tt_isgraph(int c) { return ct<false>(c, 0x117); }
CDECL TT_NOSP int tt_crt::tt_iscntrl(int c) { return ct<false>(c, 0x20); }
template <bool U> static CDECL TT_NOSP int isblank_(int c) { return c == '\t' ? 0x40 : ct<U>(c, 0x40); }   /* the tab is no _BLANK in the "C" table */
template <bool U> static CDECL TT_NOSP int isblank_l_(int c, void *loc) { return ct_l<U>(c, loc, 0x40); }   /* not the tab (Wine's ucrtbase misc test) */
static CDECL int tt_iswalpha(WCHAR c);
static CDECL TT_NOSP int tt___iswcsym(WCHAR c);
static CDECL TT_NOSP int tt___iswcsymf(WCHAR c);
static CDECL unsigned short tt_wctrans(const char *prop)
{
    if (!prop) return 0;
    if (!strcmp(prop, "toupper")) return 1;
    if (!strcmp(prop, "tolower")) return 2;
    return 0;
}
template <bool U> static CDECL WCHAR towctrans_(WCHAR c, unsigned short cat)
{
    typedef WCHAR (CDECL *wmap_t)(WCHAR);
    if (cat == 1) {
        wmap_t f;
        if constexpr (U) f = MSVCRT_STR_API("ucrtbase", "towupper", wmap_t);
        else f = MSVCRT_STR_API("msvcrt", "towupper", wmap_t);
        return f ? f(c) : (WCHAR)towupper(c);
    }
    if (cat == 2) {
        wmap_t f;
        if constexpr (U) f = MSVCRT_STR_API("ucrtbase", "towlower", wmap_t);
        else f = MSVCRT_STR_API("msvcrt", "towlower", wmap_t);
        return f ? f(c) : (WCHAR)towlower(c);
    }
    return c;
}
static int ctype_c(int c, int m) { int r = 0; if (isupper(c)) r |= 1; if (islower(c)) r |= 2; if (isdigit(c)) r |= 4; if (isspace(c)) r |= 8; if (ispunct(c)) r |= 0x10; if (iscntrl(c)) r |= 0x20; if (c == ' ') r |= 0x40; if (isxdigit(c)) r |= 0x80; if (isalpha(c)) r |= 0x100; return r & m; }
static WORD ctype_all[128 + 256];                       /* index -128..255, as the UCRT: _pctype[(char)c] */
static constexpr WORD *ctype_tab = ctype_all + 127;     /* msvcrt.dll's _ctype: EOF first */
__attribute__((constructor)) static void ctype_init(void) { for (int c = 0; c < 256; c++) ctype_tab[c + 1] = (WORD)ctype_c(c, 0x1FF); }
/* _isctype: the locale's table (lead bytes included). c comes from the program: outside EOF..255 it is in no class.
   shortcut: a double-byte character passed as (lead << 8 | trail) is in no class either; Windows asks GetStringTypeA. */
template <bool U> static CDECL TT_NOSP int isctype_(int c, int m) { return ct<U>(c, m); }
template <bool U> static CDECL TT_NOSP int isctype_l_(int c, int m, void *loc) { return ct_l<U>(c, loc, m); }
WORD *tt_crt::ctype_ptr = ctype_tab + 1;
/* _pwctype: the wide classes of U+0000..U+00FF (Unicode, as msvcrt.dll's table) */
static WORD wctype_tab[257];
__attribute__((constructor)) static void wctype_init(void)
{
    for (int c = 0; c < 256; c++) {
        WORD v;
        if (c < 0x80) v = ctype_tab[c + 1];
        else if (c < 0xA0) v = 0x20;                                       /* C1 controls */
        else if (c == 0xA0) v = 0x08;                                      /* no-break space */
        else if (c < 0xC0 || c == 0xD7 || c == 0xF7) v = 0x10;             /* symbols and punctuation */
        else if (c < 0xDF) v = 0x101;                                      /* upper-case letters */
        else v = 0x102;                                                    /* lower-case letters, ß..ÿ */
        wctype_tab[c + 1] = v;
    }
}
WORD *tt_crt::pwctype_ptr = wctype_tab + 1;
#ifdef __x86_64__
static CDECL TT_NOSP WORD **tt___p__pctype(void) { TT_LEAF(); return &ctype_ptr; }
static CDECL TT_NOSP WORD **tt___p__pwctype(void) { TT_LEAF(); return &pwctype_ptr; }
static CDECL TT_NOSP const WORD *tt___pwctype_func(void) { TT_LEAF(); return pwctype_ptr; }
const WORD *tt_crt_pctype(void) { return ctype_tab + 1; }
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct CrtStrLowData {
    WORD ctype_all[128 + 256];
    WORD wctype_tab[257];
    WORD *ctype_ptr;
    WORD *pwctype_ptr;
    char **crt_environ;
    char **crt_initenv;
    WCHAR **crt_wenviron;
    WCHAR **crt_winitenv;
};
static CrtStrLowData *g_crt_str_low;
static CrtStrLowData *crt_str_low_init(void)
{
    auto *d = static_cast<CrtStrLowData *>(tt_low_data_alloc(sizeof(CrtStrLowData), alignof(CrtStrLowData)));
    if (!d) return nullptr;
    WORD *ct = d->ctype_all + 127;
    for (int c = 0; c < 256; c++) ct[c + 1] = (WORD)ctype_c(c, 0x1FF);
    for (int c = 0; c < 256; c++) {
        WORD v;
        if (c < 0x80) v = ct[c + 1];
        else if (c < 0xA0) v = 0x20;
        else if (c == 0xA0) v = 0x08;
        else if (c < 0xC0 || c == 0xD7 || c == 0xF7) v = 0x10;
        else if (c < 0xDF) v = 0x101;
        else v = 0x102;
        d->wctype_tab[c + 1] = v;
    }
    d->ctype_ptr = ct + 1;
    d->pwctype_ptr = d->wctype_tab + 1;
    CrtStrLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_crt_str_low, &expected, d, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    __atomic_store_n(&tt_crt::ctype_ptr, d->ctype_ptr, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_crt::pwctype_ptr, d->pwctype_ptr, __ATOMIC_RELEASE);
    return d;
}
static inline CrtStrLowData *crt_str_low(void)
{
    CrtStrLowData *d = __atomic_load_n(&g_crt_str_low, __ATOMIC_ACQUIRE);
    return __builtin_expect(d != nullptr, 1) ? d : crt_str_low_init();
}
static CDECL TT_NOSP WORD **tt___p__pctype(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->ctype_ptr : nullptr; }
static CDECL TT_NOSP WORD **tt___p__pwctype(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->pwctype_ptr : nullptr; }
static CDECL TT_NOSP const WORD *tt___pwctype_func(void) { CrtStrLowData *d = crt_str_low(); return d ? d->pwctype_ptr : nullptr; }
const WORD *tt_crt_pctype(void) { CrtStrLowData *d = crt_str_low(); return d ? d->ctype_all + 128 : nullptr; }
extern "C" WORD **tt_crt_low_pctype_slot(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->ctype_ptr : nullptr; }
extern "C" WORD **tt_crt_low_pwctype_slot(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->pwctype_ptr : nullptr; }
extern "C" char ***tt_crt_low_environ_slot(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_environ : nullptr; }
extern "C" char ***tt_crt_low_initenv_slot(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_initenv : nullptr; }
extern "C" WCHAR ***tt_crt_low_wenviron_slot(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_wenviron : nullptr; }
extern "C" WCHAR ***tt_crt_low_winitenv_slot(void) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_winitenv : nullptr; }
#endif

/* numbers: LLP64 semantics (long = 32-bit); the parsers are below (wparse_int) */
template <class T> static inline __attribute__((always_inline)) T ato_wrap(const char *s);
static CDECL TT_NOSP int tt_abs(int x) { TT_LEAF(); return abs(x); }
static CDECL TT_NOSP LONG tt_labs(LONG x) { TT_LEAF(); return x < 0 ? -x : x; }
static CDECL TT_NOSP long long tt_llabs(long long x) { TT_LEAF(); return llabs(x); }
static CDECL TT_NOSP int64_t tt__abs64(int64_t x) { TT_LEAF(); return x < 0 ? -x : x; }
typedef struct { int q, r; } div_t32;
static CDECL TT_NOSP uint64_t tt_div(int a, int b) { TT_LEAF(); div_t32 d = { a / b, a % b }; uint64_t r; memcpy(&r, &d, 8); return r; }
static CDECL TT_NOSP uint64_t tt_ldiv(LONG a, LONG b) { TT_LEAF(); return tt_div(a, b); }

static __thread uint32_t rand_state = 1;   /* per thread, as the CRT's _holdrand: each thread's sequence starts at seed 1 */
static CDECL TT_NOSP void tt_srand(unsigned s) { TT_LEAF(); rand_state = s; }
static CDECL TT_NOSP int tt_rand(void) { TT_LEAF(); rand_state = rand_state * 214013 + 2531011; return (rand_state >> 16) & 0x7FFF; }
template <crt_dll D> static CDECL int tt_rand_s(unsigned *v)
{
    if (!v) { return crt_refuse<D>(EINVAL); }
    int saved = errno;
    unsigned r = 0;
    long got;
    do got = syscall(SYS_getrandom, &r, sizeof r, 0);
    while (got < 0 && errno == EINTR);
    if (got != (long)sizeof r) { unsigned z = 0; memcpy(v, &z, sizeof z); errno = EINVAL; return EINVAL; }
    memcpy(v, &r, sizeof r);
    errno = saved;
    return 0;
}

void tt_trace_env(const char *api, const char *name, const void *caller, bool found);   /* process_env.cpp (TITANIA_DEBUG=1) */
static inline WCHAR rd16(const WCHAR *p) { return tt_rd16_le(p); }
static inline void wr16(WCHAR *p, WCHAR v) { tt_wr16_le(p, v); }
static size_t wcslen16(const WCHAR *s) { size_t n = 0; while (rd16(s + n)) n++; return n; }
/* ---- The CRT's environment (getenv/_putenv/_environ and the wide forms) ----
   Windows' CRT keeps its own tables, apart from the process environment: _environ (ANSI) and _wenviron, each an
   array of "name=value" strings. A table is a snapshot: getenv reads only it (a later SetEnvironmentVariable is
   not seen), _putenv changes it and the process environment. getenv returns a pointer into the entry, which stays
   valid until that variable changes; entries keep their order (replace in place, append, close the gap).
   The table the program did not start with does not exist (NULL) until one of its functions is used; it is then
   made from the process environment. __initenv/__winitenv keep the first array: the first change copies the table.
   _environ and _wenviron are the program's: it may empty the table, change its entries or name another one or none, and the next
   call reads what is there (Win11 26100, win-26100-q1440 sweep380). So all of it is read as the program's memory: what cannot be
   read is the program's access violation, raised after the lock is given back. */
template <class C> struct CrtEnv { bool made; C **own; C *old[16]; unsigned old_at; };   /* own: the array the runtime changes in place */
static CrtEnv<char> env_a;
static CrtEnv<WCHAR> env_w;
static tt::FastRwLock crt_env_lock;   /* order: crt_env_lock, then tt_env_lock */
char **tt_crt::crt_environ, **tt_crt::crt_initenv;
WCHAR **tt_crt::crt_wenviron, **tt_crt::crt_winitenv;
#ifdef __x86_64__
static char ***env_table_ptr(CrtEnv<char> &) { return &tt_crt::crt_environ; }
static WCHAR ***env_table_ptr(CrtEnv<WCHAR> &) { return &tt_crt::crt_wenviron; }
static bool env_other(CrtEnv<char> &) { return tt_crt::crt_wenviron != nullptr; }   /* the table of the other kind is there */
static bool env_other(CrtEnv<WCHAR> &) { return tt_crt::crt_environ != nullptr; }
static char ***env_first_ptr(CrtEnv<char> &) { return &tt_crt::crt_initenv; }
static WCHAR ***env_first_ptr(CrtEnv<WCHAR> &) { return &tt_crt::crt_winitenv; }
#else
static char ***env_table_ptr(CrtEnv<char> &) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_environ : nullptr; }
static WCHAR ***env_table_ptr(CrtEnv<WCHAR> &) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_wenviron : nullptr; }
static bool env_other(CrtEnv<char> &) { CrtStrLowData *d = crt_str_low(); return d && d->crt_wenviron != nullptr; }
static bool env_other(CrtEnv<WCHAR> &) { CrtStrLowData *d = crt_str_low(); return d && d->crt_environ != nullptr; }
static char ***env_first_ptr(CrtEnv<char> &) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_initenv : nullptr; }
static WCHAR ***env_first_ptr(CrtEnv<WCHAR> &) { CrtStrLowData *d = crt_str_low(); return d ? &d->crt_winitenv : nullptr; }
#endif

static inline __attribute__((always_inline)) size_t env_len(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
static inline __attribute__((always_inline)) size_t env_len(const WCHAR *s)
{
    size_t n = 0;
    while (rd16(s + n)) n++;
    return n;
}
/* the Unicode case rule of the process environment (the host's towlower knows ASCII only) */
static CDECL __attribute__((noinline, cold)) WCHAR env_up_nonascii_ms(WCHAR c)
{
    tt_nls_case(nullptr, true, &c, 1, &c, 1);
    return c;
}
static inline __attribute__((always_inline)) WCHAR env_up(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c;
    return env_up_nonascii_ms(c);
}
/* names compare without case: ASCII inline, anything else as characters of the ANSI code page (Windows:
   _mbsnbicoll), in fixed buffers because the caller holds crt_env_lock. 1: "name=", 0: another entry, -1: e cannot be read */
static CDECL __attribute__((noinline, cold)) int env_name_eq_acp_ms(const char *e, const char *n, size_t l)
{
    char c[256]; WCHAR a[256], b[256];
    if (l > 255) return 0;
    for (size_t i = 0; i <= l; i++) {
        if (!tt_peek_char(e + i, &c[i])) return -1;
        if (!c[i]) return 0;
    }
    int na = tt_mb_to_utf16(tt_acp, c, (int)l, a, 256), nb = tt_mb_to_utf16(tt_acp, n, (int)l, b, 256);
    if (na <= 0 || na != nb) return 0;
    for (int i = 0; i < na; i++) if (env_up(a[i]) != env_up(b[i])) return 0;
    return c[l] == '=';
}
static inline __attribute__((always_inline)) int env_name_eq(const char *e, const char *n, size_t l)
{
    char c;
    for (const char *const end = n + l; n != end; e++, n++) {   /* (n has no NUL, so this ends at e's) */
        if (!tt_peek_char(e, &c)) return -1;
        const unsigned d = (unsigned char)c ^ (unsigned char)*n;
        if (d && (d != 0x20 || (unsigned char)((c | 0x20) - 'a') > 'z' - 'a')) return (c | *n) & 0x80 ? env_name_eq_acp_ms(e - (n - (end - l)), end - l, l) : 0;
    }
    return tt_peek_char(e, &c) ? c == '=' : -1;
}
static inline __attribute__((always_inline)) int env_name_eq(const WCHAR *e, const WCHAR *n, size_t l)
{
    WCHAR c;
    for (const WCHAR *const end = n + l; n != end; e++, n++) {
        if (!tt_peek_char(e, &c)) return -1;
        if (c != *n && env_up(c) != env_up(*n)) return 0;   /* (n has no NUL, so this ends at e's) */
    }
    return tt_peek_char(e, &c) ? c == '=' : -1;
}
static char *env_from_u8(const char *s, char *) { return tt_u2a(s, -1, tt_acp); }
static WCHAR *env_from_u8(const char *s, WCHAR *) { return tt_u2w(s, -1); }
template <class C> static C *const ENV_BAD = (C *)~(uintptr_t)0;   /* env_dup, env_find: the program's memory cannot be read */
/* a malloc'd copy of an entry's text */
template <class C> static C *env_dup(const C *s)
{
    size_t n;
    if (!tt_peek_len(s, &n)) return ENV_BAD<C>;
    C *d = (C *)malloc((n + 1) * sizeof(C));
    if (!d) return nullptr;
    if (!tt_copy_short(d, s, n * sizeof(C))) { free(d); return ENV_BAD<C>; }
    d[n] = 0;
    return d;
}
/* the malloc'd s, consumed, as a block of the process heap: what a table is made of, as in Windows' CRT. The program sees these
   addresses (bug: host memory above 2 GiB in a 64-bit program that is not large-address-aware) */
template <class C> static C *env_keep(C *s)
{
    if (!s) return nullptr;
    size_t b = (env_len(s) + 1) * sizeof(C); C *d = (C *)tt_heap_alloc(b, false);
    if (d) memcpy(d, s, b);
    free(s);
    return d;
}
/* name's entry in the table v, or NULL */
template <class C> static CDECL TT_NOSP C *env_find(C *const *v, const C *name, size_t l)
{
    for (void *e;; v++) {
        C c;
        if (!tt_peek_ptr(v, &e)) return ENV_BAD<C>;
        if (!e) return nullptr;
        if (!tt_peek_char((C *)e, &c)) return ENV_BAD<C>;
        if (((c ^ name[0]) & ~0x20) && (c | name[0]) < 0x80 && (c | name[0]) >= 0) continue;   /* most entries: another first letter */
        if (int r = env_name_eq((C *)e, name, l)) return r < 0 ? ENV_BAD<C> : (C *)e;
    }
}
/* the table from n UTF-8 "name=value" strings (entries that cannot be converted are left out, and the
   "=C:=C:\dir" drive entries as in Windows' CRT) */
template <class C> static void env_fill(CrtEnv<C> &t, char **u8, size_t n)
{
    C **v = (C **)tt_heap_alloc((n + 1) * sizeof(C *), true);
    if (!v) return;
    size_t len = 0, m = 0;
    for (size_t i = 0; i < n; i++) {
        if (u8[i][0] == '=') continue;
        if (C *e = env_from_u8(u8[i], (C *)nullptr)) { v[m++] = e; len += env_len(e) + 1; }
    }
    /* one block for all strings: they are never freed (bug: one for each opened a slab of 64 KB for every size, 832 KB in all) */
    C *all = (C *)tt_heap_alloc(len * sizeof(C), false);
    for (size_t i = 0; i < m; i++) {
        C *e = v[i]; v[i] = nullptr;
        if (all) { len = env_len(e) + 1; v[i] = (C *)memcpy(all, e, len * sizeof(C)); all += len; }
        free(e);
    }
    C ***tp = env_table_ptr(t);
    C ***fp = env_first_ptr(t);
    if (!tp || !fp) { tt_heap_free(v); return; }
    if (!t.made) *fp = v;
    t.made = true;
    __atomic_store_n(tp, v, __ATOMIC_RELEASE);
}
/* caller holds crt_env_lock: make the table if it does not exist (also again, after the program set it to NULL, unless
   the other one is NULL too: then it stays so, Win11 26100, sweep380), from the process environment as it is now
   (as UCRT's common_initialize_environment: a wide table made late still has what the ANSI code page cannot hold) */
template <class C> static bool env_ensure(CrtEnv<C> &t)
{
    C ***tp = env_table_ptr(t);
    if (!tp) return false;
    if (*tp || (t.made && !env_other(t))) return true;
    /* the live PEB block (GetEnvironmentStringsW: what a program wrote into it too), tt_env if it cannot be read */
    typedef WCHAR *(WINAPI *ges_t)(void); typedef BOOL (WINAPI *fes_t)(WCHAR *);
    static void *ges_slot, *fes_slot;
    auto ges = (ges_t)tt_cached_builtin(&ges_slot, "kernel32", "GetEnvironmentStringsW");
    auto fes = (fes_t)tt_cached_builtin(&fes_slot, "kernel32", "FreeEnvironmentStringsW");
    if (WCHAR *blk = ges && fes ? ges() : nullptr) {
        std::vector<char *> u8;
        for (const WCHAR *p = blk; *p; p += wcslen16(p) + 1) if (char *e = tt_w2u(p, -1)) u8.push_back(e);
        fes(blk);
        env_fill(t, u8.data(), u8.size());
        for (char *e : u8) free(e);
        return t.made;
    }
    extern char **tt_env; extern int tt_env_n;
    extern pthread_mutex_t tt_env_lock;
    tt::ScopedLock l(tt_env_lock);
    env_fill(t, tt_env, (size_t)tt_env_n);
    return t.made;
}
WINAPI void tt_crt::env_init(bool wide)
{
    tt::ScopedFastWrLock l(crt_env_lock);
    if (wide) env_ensure(env_w); else env_ensure(env_a);
}
/* Windows frees a replaced or deleted entry at once, and programs that still hold the getenv pointer mostly get
   away with it there (the heap block stays readable). Here the last few stay allocated (bounded: a variable set
   in a loop does not grow). */
template <class C> static void env_retire(CrtEnv<C> &t, C *s)
{
    tt_heap_free(t.old[t.old_at]); t.old[t.old_at] = s;
    t.old_at = (t.old_at + 1) % (sizeof t.old / sizeof t.old[0]);
}
/* caller holds crt_env_lock; e ("name=value", name l characters, malloc'd) is consumed; an empty value deletes. bad: nothing is
   changed, the program's table cannot be read. A program that set the table to NULL gets a new one from msvcrt.dll, none from
   ucrtbase.dll, which reports success all the same (Win11 26100, sweep380) */
template <class C> static bool env_store(CrtEnv<C> &t, C *e, size_t l, bool ucrt, bool &bad)
{
    C ***tp = env_table_ptr(t);
    if (!tp) { free(e); return false; }
    C **v = *tp;
    if (!v && (ucrt || !t.made)) { free(e); return true; }
    if (!(e = env_keep(e))) return false;
    size_t n = 0;
    for (void *p; v; n++) {
        if (!tt_peek_ptr(v + n, &p)) { bad = true; tt_heap_free(e); return false; }
        if (!p) break;
    }
    if (!v || v != t.own) {   /* the initial table stays as it was; one of the program's may be static (Windows ends the program then, C0000374): a copy */
        C **c = (C **)tt_heap_alloc((n + 1) * sizeof(C *), true);
        if (!c) { tt_heap_free(e); return false; }
        for (size_t i = 0; i < n; i++) {
            void *p;
            const bool ok = tt_peek_ptr(v + i, &p);
            if (ok && !p) { n = i; break; }   /* another thread shortened it */
            C *d = ok ? env_dup((C *)p) : ENV_BAD<C>;
            if (d == ENV_BAD<C>) { bad = true; d = nullptr; }
            if (!(c[i] = env_keep(d))) { while (i) tt_heap_free(c[--i]); tt_heap_free(c); tt_heap_free(e); return false; }
        }
        t.own = v = c;
        __atomic_store_n(tp, c, __ATOMIC_RELEASE);
    }
    C *old = env_find<C>(v, e, l);
    if (old == ENV_BAD<C>) { bad = true; tt_heap_free(e); return false; }
    size_t i = 0;
    while (i < n && (!old || v[i] != old)) i++;
    if (!e[l + 1]) {
        tt_heap_free(e);
        if (i < n) { env_retire(t, old); memmove(v + i, v + i + 1, (n - i) * sizeof(C *)); }
        return true;
    }
    if (i < n) { env_retire(t, old); v[i] = e; return true; }
    C **g = (C **)tt_heap_realloc(v, (n + 2) * sizeof(C *), false);
    if (!g) { tt_heap_free(e); return false; }
    g[n++] = e; g[n] = nullptr;
    t.own = g;
    __atomic_store_n(tp, g, __ATOMIC_RELEASE);
    return true;
}
/* _putenv/_wputenv on a UTF-8 "name=value": both tables that exist, then the process environment.
   No '=' or an empty name: -1, EINVAL (UCRT). */
static int env_put_u8(const char *s, bool wide, bool ucrt, bool raw_narrow = false)
{
    const char *eq = strchr(s, '=');
    if (!eq || eq == s) { errno = EINVAL; return -1; }
    int saved = errno;                                       /* a call that works leaves it alone (sweep324 p3._putenv) */
    char *name = strndup(s, (size_t)(eq - s));
    if (!name) { errno = ENOMEM; return -1; }
    tt::UnwindUndo name_undo(name, free);
    bool ok, bad;
    do {
        bad = false;
        {
            tt::ScopedFastWrLock l(crt_env_lock);
            ok = wide ? env_ensure(env_w) : env_ensure(env_a);
            if (env_a.made) env_ensure(env_a);
            if (env_w.made) env_ensure(env_w);
            char ***pa = env_table_ptr(env_a);
            WCHAR ***pw = env_table_ptr(env_w);
            const bool has_a = env_a.made || (pa && *pa), has_w = env_w.made || (pw && *pw);
            char *a = has_a ? (raw_narrow ? strdup(s) : tt_u2a(s, -1, tt_acp)) : nullptr;
            WCHAR *w = has_w ? (raw_narrow ? tt_a2w(s, -1, tt_acp) : tt_u2w(s, -1)) : nullptr;
            if ((has_a && !a) || (has_w && !w)) ok = false;   /* a table that exists must get the entry */
            if (a) { size_t l = 0; while (a[l] && a[l] != '=') l++; ok = env_store(env_a, a, l, ucrt, bad) && ok; }
            if (w) { size_t l = 0; while (w[l] && w[l] != '=') l++; ok = env_store(env_w, w, l, ucrt, bad) && ok; }
            if (ok) tt_env_set(name, eq[1] ? eq + 1 : NULL);   /* the tables first, then the process environment */
        }
        if (bad) tt_raise_guest_fault(false);   /* a handler that goes on has made the memory readable */
    } while (bad);
    name_undo.end();
    free(name);
    errno = ok ? saved : ENOMEM;
    return ok ? 0 : -1;
}
template <class C> static CDECL __attribute__((noinline, cold)) bool env_ensure_ms(CrtEnv<C> *t)
{
    tt::ScopedFastWrLock wl(crt_env_lock);
    return env_ensure(*t);
}
static CDECL __attribute__((noinline, cold)) void env_raise_fault_ms(void)
{
    tt_raise_guest_fault(false);
}
/* the value of name: the pointer into the table (dup false, getenv) or a malloc'd copy made under the lock
   (the _s forms: another thread's _putenv frees the entry). The name is measured before the lock is taken, so a
   bad pointer faults in the caller's code while the runtime holds no lock. raise false: a table that cannot be read has nothing */
template <bool dup, bool raise = true, class C> [[gnu::always_inline]] static inline C *env_value(CrtEnv<C> &t, const C *name)   /* (each DLL has a getenv: a call costs it 8 instructions) */
{
    size_t l = env_len(name);
    C ***tp = env_table_ptr(t);
    if (!tp) return nullptr;
    for (;;) {
        if (__builtin_expect(!__atomic_load_n(tp, __ATOMIC_ACQUIRE), 0)) {
            if (!env_ensure_ms(&t)) return nullptr;
        }
        C *r = nullptr;
        {
            tt::ScopedFastRdLock lk(crt_env_lock);
            C **v = __atomic_load_n(tp, __ATOMIC_ACQUIRE);   /* once: the program writes it without our lock */
            if (__builtin_expect(v != nullptr, 1)) r = env_find<C>(v, name, l);
            if ((uintptr_t)r + 1 > 1) {   /* neither NULL nor ENV_BAD */
                if constexpr (!dup) return r + l + 1;
                else r = env_dup(r + l + 1);
            }
        }
        if (__builtin_expect(r != ENV_BAD<C>, 1)) return r;
        if constexpr (!raise) return nullptr;
        env_raise_fault_ms();
    }
}
static CDECL __attribute__((noinline, cold)) void trace_env_a_ms(const char *fn, const char *n, void *ra, const void *v)
{
    tt_trace_env(fn, n, ra, v);
}
static CDECL __attribute__((noinline, cold)) void trace_env_w_ms(const char *fn, const WCHAR *n, void *ra, const void *v)
{
    char *a = tt_w2u(n, -1);
    tt_trace_env(fn, a ? a : "", ra, v);
    free(a);
}
template <crt_dll D> static CDECL __attribute__((noinline, cold)) char *getenv_null_ms(void)
{
    crt_refuse<D>(EINVAL);
    return nullptr;
}
static CDECL __attribute__((noinline, cold)) WCHAR *wgetenv_null_ms(void)
{
    tt_crt_invalid_parameter();
    errno = EINVAL;
    return nullptr;
}
char *tt_crt::env_dup_a(const char *n)
{
    char *v = n ? env_value<true>(env_a, n) : nullptr;
    if (__builtin_expect(tt_debug && n, 0)) tt_trace_env("getenv_s", n, __builtin_return_address(0), v);
    return v;
}
WCHAR *tt_crt::env_dup_w(const WCHAR *n)
{
    WCHAR *v = n ? env_value<true>(env_w, n) : nullptr;
    if (__builtin_expect(tt_debug && n, 0)) trace_env_w_ms("_wgetenv_s", n, __builtin_return_address(0), v);
    return v;
}
/* the runtime's own readers (PATH, ComSpec, TMP, TZ): a copy, so another thread's _putenv cannot free it, and from
   the caller's kind of table, so a narrow function does not create _wenviron. No exception: they may hold a lock */
WCHAR *tt_crt::env_dup_for(const WCHAR *name, bool wide)
{
    if (wide) return env_value<true, false>(env_w, name);
    char *n = tt_w2a(name, -1, tt_acp), *v = n ? env_value<true, false>(env_a, (const char *)n) : nullptr;
    WCHAR *w = v ? tt_a2w(v, -1, tt_acp) : nullptr;
    free(n); free(v);
    return w;
}
template <crt_dll D> static CDECL __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) char *tt_getenv(const char *n)
{
    if (__builtin_expect(!n, 0)) return getenv_null_ms<D>();
    char *v = env_value<false>(env_a, n);
    if (__builtin_expect(tt_debug, 0)) trace_env_a_ms("getenv", n, __builtin_return_address(0), v);
    return v;
}
CDECL TT_NOSP WCHAR *tt_crt::tt__wgetenv(const WCHAR *n)
{
    if (__builtin_expect(!n, 0)) return wgetenv_null_ms();
    WCHAR *v = env_value<false>(env_w, n);
    if (__builtin_expect(tt_debug, 0)) trace_env_w_ms("_wgetenv", n, __builtin_return_address(0), v);
    return v;
}
/* getenv_s (UCRT common_getenv_s): a NULL length, or a buffer/size pair that disagrees, is an invalid parameter;
   a NULL or unknown name is "not set" (0, *len = 0, errno untouched); a buffer that is too small gets "" and ERANGE
   with the needed size in *len. */
template <crt_dll D, class C> static int getenv_s_impl(size_t *len, C *buf, size_t n, const C *name, C *(*get)(const C *))
{
    if (!len) { return crt_refuse<D>(EINVAL); }
    *len = 0;
    if (buf && !n && sizeof(C) == 2) return crt_refuse<D>();   /* (sweep396 misc.*._wgetenv_s(&r,b,0,name)) */
    if ((buf != nullptr) != (n != 0)) { return crt_refuse<D>(); }
    if (buf) buf[0] = 0;
    C *v = get(name);
    if (!v) return 0;
    *len = env_len(v) + 1;
    int r = 0;
    if (n >= *len) memcpy(buf, v, *len * sizeof(C)); else if (n) r = ERANGE;
    free(v); return r;
}
template <crt_dll D> static CDECL int tt_getenv_s(size_t *len, char *buf, size_t n, const char *name) { return getenv_s_impl<D>(len, buf, n, name, tt_crt::env_dup_a); }
template <crt_dll D> static CDECL int tt__wgetenv_s(size_t *len, WCHAR *buf, size_t n, const WCHAR *name) { return getenv_s_impl<D>(len, buf, n, name, tt_crt::env_dup_w); }
/* _dupenv_s: a copy from the CRT heap the program frees; an unset variable is NULL, 0 and success */
template <crt_dll D, class C> static int dupenv_s_impl(C **out, size_t *len, const C *name, C *(*get)(const C *))
{
    if (out) *out = nullptr;
    if (len) *len = 0;
    if (!out || !name) return crt_refuse<D>();
    C *v = get(name);
    if (!v) return 0;
    size_t l = env_len(v) + 1;
    C *d = (C *)tt_heap_alloc(l * sizeof(C), false);
    if (!d) { free(v); errno = ENOMEM; return ENOMEM; }
    memcpy(d, v, l * sizeof(C)); free(v);
    *out = d;
    if (len) *len = l;
    return 0;
}
template <crt_dll D> static CDECL int tt__dupenv_s(char **out, size_t *len, const char *name) { return dupenv_s_impl<D, char>(out, len, name, tt_crt::env_dup_a); }
static CDECL int tt__wdupenv_s(WCHAR **out, size_t *len, const WCHAR *name) { return dupenv_s_impl<CRT_SHARED, WCHAR>(out, len, name, tt_crt::env_dup_w); }
/* _putenv_s: "name=value" as _putenv takes it; an empty value deletes */
template <crt_dll D> static int putenv_s_u8(const char *n, const char *v, bool wide, bool raw_narrow = false)
{
    if (!n || !v) { return crt_refuse<D>(EINVAL); }
    size_t nl = strlen(n), vl = strlen(v);
    char *s = (char *)malloc(nl + vl + 2);
    if (!s) { errno = ENOMEM; return ENOMEM; }
    tt::UnwindUndo s_undo(s, free);
    memcpy(s, n, nl); s[nl] = '='; tt_copy_measured(s + nl + 1, v, vl);
    int r = env_put_u8(s, wide, D != CRT_MSVCRT, raw_narrow);
    int e = r ? errno : 0;
    s_undo.end();
    free(s);
    if (e) errno = e;
    return e;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__putenv(const char *s)
{
    if (!s) { crt_refuse<D>(EINVAL); return -1; }
    if (crt_ctype_cp(nullptr, U) == 65001) return env_put_u8(s, false, D != CRT_MSVCRT, true);
    bool same = tt_au_same(s, tt_acp);
    char *own = same ? nullptr : tt_a2u(s, -1, tt_acp);
    if (!same && !own) { errno = ENOMEM; return -1; }
    tt::UnwindUndo u(own, free);
    int r = env_put_u8(own ? own : s, false, D != CRT_MSVCRT);
    u.end();
    free(own);
    return r;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__putenv_s(const char *n, const char *v)
{
    if (crt_ctype_cp(nullptr, U) == 65001) return putenv_s_u8<D>(n, v, false, true);
    if (!n || !v) return crt_refuse<D>(EINVAL);
    bool sn = tt_au_same(n, tt_acp), sv = tt_au_same(v, tt_acp);
    char *an = sn ? nullptr : tt_a2u(n, -1, tt_acp);
    char *bv = sv ? nullptr : tt_a2u(v, -1, tt_acp);
    if ((!sn && !an) || (!sv && !bv)) { free(an); free(bv); errno = ENOMEM; return ENOMEM; }
    tt::UnwindUndo ua(an, free), ub(bv, free);
    int r = putenv_s_u8<D>(an ? an : n, bv ? bv : v, false);
    ub.end(); ua.end();
    free(an); free(bv);
    return r;
}
template <crt_dll D> static CDECL int tt__wputenv(const WCHAR *s)
{
    if (!s) { crt_refuse<D>(EINVAL); return -1; }
    char *a = tt_w2u(s, -1);
    if (!a) { errno = ENOMEM; return -1; }
    tt::UnwindUndo ua(a, free);
    int r = env_put_u8(a, true, D != CRT_MSVCRT);
    ua.end();
    free(a);
    return r;
}
template <crt_dll D> static CDECL int tt__wputenv_s(const WCHAR *n, const WCHAR *v)
{
    if (!n || !v) { return crt_refuse<D>(EINVAL); }
    char *a = tt_w2u(n, -1), *b = tt_w2u(v, -1);
    if (!a || !b) { free(a); free(b); errno = ENOMEM; return ENOMEM; }
    tt::UnwindUndo ua(a, free), ub(b, free);
    int r = putenv_s_u8<D>(a, b, true);
    ub.end(); ua.end();
    free(a); free(b);
    return r;
}

/* qsort/bsearch with ms_abi comparators */
typedef int (CDECL *cmp_fn)(const void *, const void *);
typedef int (CDECL *cmp_s_fn)(void *, const void *, const void *);
static CDECL TT_NOSP void qs_swap(char *a, char *b, size_t sz)
{
    if (a == b) return;
    for (; sz >= 8; sz -= 8, a += 8, b += 8) { uint64_t x, y; memcpy(&x, a, 8); memcpy(&y, b, 8); memcpy(a, &y, 8); memcpy(b, &x, 8); }
    for (; sz; sz--, a++, b++) { char x = *a; *a = *b; *b = x; }
}
/* Windows' qsort: which elements meet, and so the order of equal ones, is what programs see (a sort that is not
 * stable; Wine's test_qsort_s lists the comparisons). Selection sort up to 8 elements, otherwise median of three
 * and a partition that leaves the pivot's equals out; the larger part waits on the stack. No allocation and no
 * state of its own: the comparator may leave by longjmp. cmp(a, b) calls the program. */
template <bool HasCtx, class Fn>
static CDECL TT_NOSP void qs_sort(char *base, size_t n, size_t sz, Fn f, void *ctx)
{
    if (n < 2) return;
    auto cmp = [&](const void *x, const void *y) -> int {
        if constexpr (HasCtx) return f(ctx, x, y);
        else return f(x, y);
    };
    struct { char *lo, *hi; } stack[8 * sizeof(size_t)];
    int depth = 0;
    char *lo = base, *hi = base + (n - 1) * sz;
    for (;;) {
        size_t count = (size_t)(hi - lo) / sz + 1;
        if (count <= 8) {
            for (char *end = hi; end > lo; end -= sz) {
                char *max = lo;
                for (char *p = lo + sz; p <= end; p += sz) if (cmp(p, max) > 0) max = p;
                qs_swap(max, end, sz);
            }
        } else {
            char *mid = lo + count / 2 * sz, *l = lo, *h = hi;
            if (cmp(lo, mid) > 0) qs_swap(lo, mid, sz);
            if (cmp(lo, hi) > 0) qs_swap(lo, hi, sz);
            if (cmp(mid, hi) > 0) qs_swap(mid, hi, sz);
            for (;;) {
                do l += sz; while (l <= hi && l != mid && cmp(l, mid) <= 0);
                if (l == mid) do l += sz; while (l <= hi && cmp(l, mid) <= 0);
                do h -= sz; while (h > mid && cmp(h, mid) > 0);
                if (h < l) break;
                qs_swap(l, h, sz);
                if (mid == h) mid = l;
            }
            /* the elements equal to the pivot around h are in place */
            h += sz;
            if (h > mid) do h -= sz; while (h > mid && cmp(h, mid) == 0);
            if (h <= mid) do h -= sz; while (h > lo && cmp(h, mid) == 0);
            bool left = lo < h, right = l < hi;
            if (left && right) {   /* the smaller part first: the stack stays logarithmic */
                if (h - lo >= hi - l) { stack[depth++] = { lo, h }; lo = l; }
                else { stack[depth++] = { l, hi }; hi = h; }
                continue;
            }
            if (left) { hi = h; continue; }
            if (right) { lo = l; continue; }
        }
        if (!depth--) return;
        lo = stack[depth].lo; hi = stack[depth].hi;
    }
}
template <crt_dll D> static __attribute__((always_inline)) inline bool qs_args_ok(const void *b, size_t n, size_t sz, bool f)
{
    if ((b || !n) && sz && f) return true;
    crt_refuse<D>();
    return false;
}
TT_SEH_PASS_API(void, tt_qsort, (void *b, size_t n, size_t sz, cmp_fn f))
{
    if (qs_args_ok<CRT_MSVCRT>(b, n, sz, f)) qs_sort<false>((char *)b, n, sz, f, nullptr);
}
template <crt_dll D> static CDECL void ucrt_qsort(void *b, size_t n, size_t sz, cmp_fn f) { if (qs_args_ok<D>(b, n, sz, f)) tt_qsort(b, n, sz, f); }
TT_SEH_PASS_API(void, tt_qsort_s, (void *b, size_t n, size_t sz, cmp_s_fn f, void *ctx))
{
    if (b || !n ? qs_args_ok<CRT_MSVCRT>(b, n, sz, f) : qs_args_ok<CRT_SHARED>(b, n, sz, f)) qs_sort<true>((char *)b, n, sz, f, ctx);
}
template <crt_dll D> static CDECL void ucrt_qsort_s(void *b, size_t n, size_t sz, cmp_s_fn f, void *ctx) { if (b || !n ? qs_args_ok<D>(b, n, sz, f) : qs_args_ok<CRT_SHARED>(b, n, sz, f)) tt_qsort_s(b, n, sz, f, ctx); }   /* no array: no recording */
TT_SEH_PASS_API(void *, tt_bsearch, (const void *k, const void *b, size_t n, size_t sz, cmp_fn f))
{
    /* the UCRT's halves: which of several equal elements is found, and the comparisons made, are what programs see */
    for (const char *lo = (const char *)b; n; ) {
        size_t half = n / 2;
        if (!half) return f(k, lo) ? NULL : (void *)lo;
        size_t before = n & 1 ? half : half - 1;
        const char *mid = lo + before * sz;
        int c = f(k, mid);
        if (!c) return (void *)mid;
        if (c < 0) n = before; else { lo = mid + sz; n = half; }
    }
    return NULL;
}
template <crt_dll D> static CDECL void *bsearch_(const void *k, const void *b, size_t n, size_t sz, cmp_fn f)
{
    if (__builtin_expect(!f || !sz || (n && !b), 0)) { crt_refuse<D>(); return NULL; }
    return tt_bsearch(k, b, n, sz, f);
}

/* ------------------------------------------------------------------ wide strings (UTF-16) */

TT_SCAN_FN size_t tt_crt::tt_wcslen_impl(const WCHAR *s) { return scan_len(s, SIZE_MAX); }
static CDECL TT_SCAN_FN size_t tt_crt_wcslen(const WCHAR *s) { TT_LEAF(); return scan_len(s, SIZE_MAX); }
static CDECL TT_SCAN_FN size_t tt_wcsnlen(const WCHAR *s, size_t m) { TT_LEAF(); return scan_len(s, m); }
/* the bounds-checked copies, as msvcrt.dll checks them: no destination or no room is an invalid
 * parameter (EINVAL, nothing written), no source empties the destination (EINVAL), too long empties it
 * (ERANGE), _TRUNCATE cuts and says STRUNCATE (bug: NULL pointers were dereferenced and a size of 0
 * was ERANGE) */
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int sec_einval_ms(int e) { return crt_refuse<D>(e); }
template <crt_dll D, class C> static CDECL __attribute__((noinline, cold)) int sec_fail_ms(C *d, int e) { if (d) wr_ch(d, (C)0); return crt_refuse<D>(e); }
template <crt_dll D, class C> static inline __attribute__((always_inline)) int sec_cpy(C *d, size_t n, const C *s)
{
    if (__builtin_expect(!d || !n, 0)) return sec_einval_ms<D>(EINVAL);
    if (__builtin_expect(!s, 0)) return sec_fail_ms<D>(d, EINVAL);
    for (size_t i = 0; i < n; i++) { C c = rd_ch(s + i); wr_ch(d + i, c); if (!c) return 0; }
    return sec_fail_ms<D>(d, ERANGE);
}
template <crt_dll D, class C> static inline __attribute__((always_inline)) int sec_cat(C *d, size_t n, const C *s)
{
    if (__builtin_expect(!d || !n, 0)) return sec_einval_ms<D>(EINVAL);
    if (__builtin_expect(!s, 0)) return sec_fail_ms<D>(d, EINVAL);
    size_t i = 0;
    while (i < n && rd_ch(d + i)) i++;
    if (__builtin_expect(i == n, 0)) return sec_fail_ms<D>(d, EINVAL);   /* not terminated */
    for (size_t j = 0; i + j < n; j++) { C c = rd_ch(s + j); wr_ch(d + i + j, c); if (!c) return 0; }
    return sec_fail_ms<D>(d, ERANGE);
}
template <crt_dll D, class C> static inline __attribute__((always_inline)) int sec_ncpy(C *d, size_t n, const C *s, size_t count)
{
    if (!count) { if (d && n) wr_ch(d, (C)0); return 0; }
    if (__builtin_expect(!d || !n, 0)) return sec_einval_ms<D>(EINVAL);
    if (__builtin_expect(!s, 0)) return sec_fail_ms<D>(d, EINVAL);
    bool trunc = count == (size_t)-1;
    C *p = d;
    while (n && count) { C c = rd_ch(s); if (!c) break; wr_ch(p++, c); s++; n--; count--; }
    if (!n && trunc) { wr_ch(p - 1, (C)0); return 80; /* STRUNCATE */ }
    if (__builtin_expect(!n, 0)) return sec_fail_ms<D>(d, ERANGE);
    wr_ch(p, (C)0);
    return 0;
}
template <crt_dll D, class C> static inline __attribute__((always_inline)) int sec_ncat(C *d, size_t n, const C *s, size_t count)
{
    if (__builtin_expect(!d || !n, 0)) return D == CRT_SHARED || d || n || count ? sec_einval_ms<D>(EINVAL) : 0;
    if (D == CRT_SHARED && !count) return 0;
    if (__builtin_expect(!s && count, 0)) return sec_fail_ms<D>(d, EINVAL);
    size_t i = 0;
    while (i < n && rd_ch(d + i)) i++;
    if (__builtin_expect(i == n, 0)) return sec_fail_ms<D>(d, EINVAL);
    for (size_t j = 0; i + j < n; j++) {
        if (count == (size_t)-1 && i + j == n - 1) { wr_ch(d + i + j, (C)0); return 80; }
        if (j == count) { wr_ch(d + i + j, (C)0); return 0; }
        C c = rd_ch(s + j);
        wr_ch(d + i + j, c);
        if (!c) return 0;
    }
    return sec_fail_ms<D>(d, ERANGE);
}
template <crt_dll D> static CDECL TT_NOSP int tt_strcpy_s(char *d, size_t n, const char *s) { return sec_cpy<D>(d, n, s); }
template <crt_dll D> static CDECL TT_NOSP int tt_strcat_s(char *d, size_t n, const char *s) { return sec_cat<D>(d, n, s); }
template <crt_dll D> static CDECL TT_NOSP int tt_strncpy_s(char *d, size_t n, const char *s, size_t c) { return sec_ncpy<D>(d, n, s, c); }
template <crt_dll D> static CDECL TT_NOSP int tt_strncat_s(char *d, size_t n, const char *s, size_t c) { return sec_ncat<D>(d, n, s, c); }
template <crt_dll D> static CDECL TT_NOSP int tt_wcscpy_s(WCHAR *d, size_t n, const WCHAR *s) { return sec_cpy<D>(d, n, s); }
template <crt_dll D> static CDECL TT_NOSP int tt_wcscat_s(WCHAR *d, size_t n, const WCHAR *s) { return sec_cat<D>(d, n, s); }
template <crt_dll D> static CDECL TT_NOSP int tt_wcsncpy_s(WCHAR *d, size_t n, const WCHAR *s, size_t c) { return sec_ncpy<D>(d, n, s, c); }
template <crt_dll D> static CDECL TT_NOSP int tt_wcsncat_s(WCHAR *d, size_t n, const WCHAR *s, size_t c) { return sec_ncat<D>(d, n, s, c); }
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int memcpy_s_clear_fail_ms(void *d, size_t dn, int e)
{
    if (d && dn) memset(d, 0, dn);
    return crt_refuse<D>(e);
}
/* memcpy_s clears the destination when it refuses; memmove_s leaves it */
template <crt_dll D> CDECL TT_NOSP int tt_memcpy_s(void *d, size_t dn, const void *s, size_t n)
{
    if (!n) return 0;
    if (__builtin_expect(!d, 0)) return sec_einval_ms<D>(EINVAL);
    if (__builtin_expect(!s || n > dn, 0)) return memcpy_s_clear_fail_ms<D>(d, dn, s ? ERANGE : EINVAL);
    crt_move(d, s, n);
    return 0;
}
template <crt_dll D> CDECL TT_NOSP int tt_memmove_s(void *d, size_t dn, const void *s, size_t n)
{
    if (!n) return 0;
    if (__builtin_expect(!d || !s, 0)) return sec_einval_ms<D>(EINVAL);
    if (__builtin_expect(n > dn, 0)) return sec_einval_ms<D>(ERANGE);
    crt_move(d, s, n);
    return 0;
}
template CDECL int tt_memcpy_s<CRT_MSVCRT>(void *, size_t, const void *, size_t);   /* (wmemcpy_s and wmemmove_s) */
template CDECL int tt_memcpy_s<CRT_UCRT>(void *, size_t, const void *, size_t);
template CDECL int tt_memmove_s<CRT_SHARED>(void *, size_t, const void *, size_t);
template CDECL int tt_memmove_s<CRT_MSVCRT>(void *, size_t, const void *, size_t);
template CDECL int tt_memmove_s<CRT_UCRT>(void *, size_t, const void *, size_t);
/* strcmp says -1/0/1; strncmp too on x64 and in ucrtbase.dll, the byte difference in 32-bit msvcrt.dll */
static CDECL TT_SCAN_FN int tt_strcmp(const char *a, const char *b)
{
    TT_LEAF();
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    size_t i = tt_scan_cmp(x, y, SIZE_MAX);
    return (x[i] > y[i]) - (x[i] < y[i]);
}
static CDECL TT_SCAN_FN int tt_strncmp(const char *a, const char *b, size_t n)
{
    TT_LEAF();
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    size_t i = tt_scan_cmp(x, y, n);
    if (i == n) return 0;
    return TT_64 ? (x[i] > y[i]) - (x[i] < y[i]) : x[i] - y[i];
}
CDECL TT_SCAN_FN int tt_crt::ucrt_strncmp(const char *a, const char *b, size_t n)
{
    TT_LEAF();
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    size_t i = tt_scan_cmp(x, y, n);
    return i == n ? 0 : (x[i] > y[i]) - (x[i] < y[i]);
}
static CDECL TT_SCAN_FN int tt_wcscmp(const WCHAR *a, const WCHAR *b)
{
    TT_LEAF();
    size_t i = tt_scan_cmp(a, b, SIZE_MAX);
    WCHAR x = rd16(a + i), y = rd16(b + i);
    return (x > y) - (x < y);
}
static CDECL TT_SCAN_FN int tt_wcsncmp(const WCHAR *a, const WCHAR *b, size_t n)
{
    TT_LEAF();
    size_t i = tt_scan_cmp(a, b, n);
    if (i == n) return 0;
    WCHAR x = rd16(a + i), y = rd16(b + i);
    return (x > y) - (x < y);
}
/* _wcsicmp/_wcsnicmp: the "C" locale's case rule, A-Z */
CDECL __attribute__((noinline)) TT_SCAN_FN int tt_crt::tt__wcsicmp(const WCHAR *a, const WCHAR *b) { return tt_scan_wcsnicmp(a, b, SIZE_MAX); }
template <crt_dll D> static CDECL __attribute__((noinline, cold)) int wcsicmp_slow_ms(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return stricmp_null<D>();
    return tt_crt::tt__wcsicmp(a, b);
}
template <crt_dll D> static CDECL TT_NOSP int wcsicmp_(const WCHAR *a, const WCHAR *b)
{
    if (__builtin_expect(a && b, 1)) {
        unsigned x = rd16(a), y = rd16(b);
        if (x != y) {
            if (x - 'A' < 26u) x += 32;
            if (y - 'A' < 26u) y += 32;
            if (x != y) return (int)x - (int)y;
        } else if (!x) return 0;
    }
    return wcsicmp_slow_ms<D>(a, b);
}
CDECL TT_SCAN_FN int tt_crt::tt__wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n)
{
    if (!n) return 0;
    if (__builtin_expect(!a || !b, 0)) return stricmp_null<CRT_SHARED>();
    return tt_scan_wcsnicmp(a, b, n);
}
static CDECL TT_SCAN_FN WCHAR *tt_wcscpy(WCHAR *d, const WCHAR *s) { TT_LEAF(); str_copy(d, s); return d; }
static CDECL TT_SCAN_FN WCHAR *tt_wcsncpy(WCHAR *d, const WCHAR *s, size_t n)
{
    TT_LEAF();
    size_t i = copy_chars(d, s, n);
    crt_zero(d + i, (n - i) * sizeof(WCHAR));
    return d;
}
static CDECL TT_SCAN_FN WCHAR *tt_wcscat(WCHAR *d, const WCHAR *s) { TT_LEAF(); str_copy(end_of(d), s); return d; }
static CDECL TT_SCAN_FN WCHAR *tt_wcsncat(WCHAR *d, const WCHAR *s, size_t n)
{
    TT_LEAF();
    WCHAR *e = end_of(d);
    wr16(e + copy_chars(e, s, n), 0);
    return d;
}
static CDECL TT_SCAN_FN WCHAR *tt_wcschr(const WCHAR *s, WCHAR c) { TT_LEAF(); return (WCHAR *)scan_chr(s, c); }
static CDECL TT_SCAN_FN WCHAR *tt_wcsrchr(const WCHAR *s, WCHAR c) { TT_LEAF(); return (WCHAR *)tt_scan_last(s, c); }
/* compares character by character: memcmp of the needle's length read past the end of a shorter rest of s
 * (bug: a heap read past a BSTR, make asan) */
static CDECL TT_SCAN_FN WCHAR *tt_wcsstr(const WCHAR *s, const WCHAR *n)
{
    TT_LEAF();
    WCHAR n0 = rd16(n);
    if (!n0) return (WCHAR *)s;
    for (;; s++) {
        /* i386: to start a scan costs as much as a dozen characters, too much where n0 is frequent */
        if (sizeof(void *) == 4) for (int i = 0; i < 16 && rd16(s) != n0; i++) if (!rd16(s++)) return NULL;
        if (rd16(s) != n0 && !(s = scan_chr(s, n0))) return NULL;
        size_t i = 1;
        while (rd16(n + i) && rd16(s + i) == rd16(n + i)) i++;   /* stops at the end of s: n[i] != 0 there */
        if (!rd16(n + i)) return (WCHAR *)s;
    }
}
static CDECL TT_NOSP WCHAR *tt_wcspbrk(const WCHAR *s, const WCHAR *a) { TT_LEAF(); for (; rd16(s); s++) for (const WCHAR *p = a; rd16(p); p++) if (rd16(s) == rd16(p)) return (WCHAR *)s; return NULL; }
static CDECL TT_NOSP size_t tt_wcsspn(const WCHAR *s, const WCHAR *a) { TT_LEAF(); size_t n = 0; for (; rd16(s + n); n++) { const WCHAR *p = a; while (rd16(p) && rd16(p) != rd16(s + n)) p++; if (!rd16(p)) break; } return n; }
static CDECL TT_NOSP size_t tt_wcscspn(const WCHAR *s, const WCHAR *a) { TT_LEAF(); size_t n = 0; for (; rd16(s + n); n++) for (const WCHAR *p = a; rd16(p); p++) if (rd16(p) == rd16(s + n)) return n; return n; }
/* _wcsdup(NULL) is NULL, errno untouched (bug: it read through the null pointer) */
static CDECL TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns"))) WCHAR *tt__wcsdup(const WCHAR *s)
{
    if (!s) return NULL;
    size_t l = tt_crt_wcslen(s);
    WCHAR *d = (WCHAR *)tt_heap_alloc((l + 1) * 2, false);
    if (d) { crt_move(d, s, l * 2); wr16(d + l, 0); }
    return d;
}
static __thread WCHAR *wcstok_tls;
static CDECL __attribute__((noinline, cold)) WCHAR *wcstok_invalid_ms(void) { tt_crt_invalid_parameter(); errno = EINVAL; return NULL; }
template <crt_dll D> static CDECL __attribute__((noinline, cold)) WCHAR *wcstok_refuse_ms(void) { crt_refuse<D>(); return NULL; }
static CDECL WCHAR *wcstok_impl(WCHAR *s, const WCHAR *d, WCHAR **ctx)
{
    if (__builtin_expect(!d || !ctx, 0)) return wcstok_invalid_ms();
    if (!s) s = *ctx;
    if (!s) return NULL;
    s += tt_wcsspn(s, d);
    if (!rd16(s)) { *ctx = s; return NULL; }
    WCHAR *e = s + tt_wcscspn(s, d);
    if (rd16(e)) { wr16(e, 0); *ctx = e + 1; } else *ctx = e;
    return s;
}
/* msvcrt.dll's wcstok takes 2 arguments (thread-local state); ucrtbase's takes 3 (ctx may be NULL) */
static CDECL WCHAR *tt_wcstok(WCHAR *s, const WCHAR *d) { return wcstok_impl(s, d, &wcstok_tls); }
static CDECL WCHAR *ucrt_wcstok(WCHAR *s, const WCHAR *d, WCHAR **ctx) { return wcstok_impl(s, d, ctx ? ctx : &wcstok_tls); }
template <crt_dll D> static CDECL WCHAR *tt_wcstok_s(WCHAR *s, const WCHAR *d, WCHAR **ctx) { if (TOK_INVALID(s, d, ctx)) return wcstok_refuse_ms<D>(); return wcstok_impl(s, d, ctx); }
static CDECL __attribute__((no_stack_protector, no_icf)) WCHAR *tt_wmemcpy(WCHAR *d, const WCHAR *s, size_t n) { crt_move(d, s, n * 2); return d; }
static CDECL __attribute__((no_stack_protector, no_icf)) WCHAR *tt_wmemmove(WCHAR *d, const WCHAR *s, size_t n) { crt_move(d, s, n * 2); return d; }
static CDECL TT_NOSP WCHAR *tt_wmemset(WCHAR *d, WCHAR c, size_t n) { TT_LEAF(); for (size_t i = 0; i < n; i++) wr16(d + i, c); return d; }
static CDECL TT_SCAN_FN int tt_wmemcmp(const WCHAR *a, const WCHAR *b, size_t n)
{
    TT_LEAF();
    size_t i = tt_mismatch(a, b, n, [](__m128i u, __m128i v) TT_SCAN_FN { return _mm_cmpeq_epi16(u, v); });
    return i == n ? 0 : rd16(a + i) < rd16(b + i) ? -1 : 1;
}
static CDECL TT_SCAN_FN WCHAR *tt_wmemchr(const WCHAR *s, WCHAR c, size_t n)
{
    TT_LEAF();
    __m128i k = tt_scan_all(c);
    size_t i = tt_scan(s, n, [k](__m128i v) TT_SCAN_FN { return _mm_cmpeq_epi16(v, k); });
    return i < n ? (WCHAR *)s + i : NULL;
}
/* Wide classification is Unicode on Windows regardless of the CRT locale. The result is a Windows ctype
 * mask: _UPPER 1 _LOWER 2 _DIGIT 4 _SPACE 8 _PUNCT 0x10 _CONTROL 0x20 _BLANK 0x40 _HEX 0x80 _ALPHA 0x100. */
/* the C1_* bits of GetStringTypeW (src/nls.cpp, Windows-verified), as the Windows CRT takes them; a
 * per-character cache keeps ICU out of loops over strings. (bugs: glibc's classification said
 * iswdigit(0x0660) and iswspace(0x00a0) were 0, the no-break spaces punctuation, U+0085 no space, the
 * fullwidth digits no hex digits, U+00B2 no digit) */
static WORD wide_cache[65536];
[[gnu::noinline, gnu::cold]] static CDECL WORD wide_mask_slow(WCHAR c) {   /* ms_abi: no xmm6-15 spill in the callers */
    typedef BOOL (WINAPI *gst_t)(DWORD, const WCHAR *, int, WORD *);
    auto gst = MSVCRT_STR_API("kernel32", "GetStringTypeW", gst_t);
    WORD t = 0;
    int saved = errno;   /* the first lookup loads ICU: errno stays the caller's (bug: wcstol(L"\xa0 42") left errno 2) */
    gst(1 /* CT_CTYPE1 */, &c, 1, &t);
    errno = saved;
    t = (WORD)((t & ~0x40) | (c == 0x3000 || c == 0xfeff ? 0x40 : 0));   /* the CRT's blanks are fewer than C1_BLANK */
    __atomic_store_n(&wide_cache[c], (WORD)(t | 0x8000), __ATOMIC_RELAXED);
    return t & 0x1ff;
}
[[gnu::noinline, gnu::cold]] static CDECL int wide_ct_slow(WCHAR c, WORD m) { return wide_mask_slow(c) & m; }
[[gnu::noinline, gnu::cold]] static CDECL int wide_ct_bool_slow(WCHAR c, WORD m) { return (wide_mask_slow(c) & m) != 0; }
static inline __attribute__((always_inline)) int wide_ct(WCHAR c, WORD m) {
    if (__builtin_expect(c < 0x80, 1)) return ctype_tab[c + 1] & m;
    WORD v = __atomic_load_n(&wide_cache[c], __ATOMIC_RELAXED);
    if (__builtin_expect(v != 0, 1)) return (v & 0x1ff) & m;
    return wide_ct_slow(c, m);
}
static inline __attribute__((always_inline)) int wide_ct_bool(WCHAR c, WORD m) {
    if (__builtin_expect(c < 0x80, 1)) return (ctype_tab[c + 1] & m) != 0;
    WORD v = __atomic_load_n(&wide_cache[c], __ATOMIC_RELAXED);
    if (__builtin_expect(v != 0, 1)) return ((v & 0x1ff) & m) != 0;
    return wide_ct_bool_slow(c, m);
}
static CDECL TT_NOSP int tt_iswspace(WCHAR c) { return wide_ct(c, 0x8); }
static CDECL TT_NOSP int tt_iswdigit(WCHAR c) { return wide_ct(c, 0x4); }
static CDECL TT_NOSP int tt_iswalpha(WCHAR c) { return wide_ct(c, 0x103); }
CDECL TT_NOSP int tt_crt::tt_iswalnum(WCHAR c) { return wide_ct(c, 0x107); }
static CDECL TT_NOSP int tt_iswupper(WCHAR c) { return wide_ct(c, 0x1); }
static CDECL TT_NOSP int tt_iswlower(WCHAR c) { return wide_ct(c, 0x2); }
static CDECL TT_NOSP int tt_iswxdigit(WCHAR c) { return wide_ct(c, 0x80); }
static CDECL TT_NOSP int tt_iswpunct(WCHAR c) { return wide_ct(c, 0x10); }
static CDECL TT_NOSP int tt_iswprint(WCHAR c) { return c == ' ' ? 1 : wide_ct_bool(c, 0x117); }
CDECL TT_NOSP int tt_crt::tt_iswgraph(WCHAR c) { return wide_ct(c, 0x117); }
static CDECL TT_NOSP int tt_iswcntrl(WCHAR c) { return wide_ct(c, 0x20); }
static CDECL TT_NOSP int tt_iswblank(WCHAR c) { return c == '\t' ? 1 : wide_ct_bool(c, 0x40); }
static CDECL TT_NOSP int tt__iswblank_l(WCHAR c, void *) { return c == '\t' ? 1 : wide_ct_bool(c, 0x40); }
static CDECL TT_NOSP int tt___iswcsym(WCHAR c) { return c == '_' ? 1 : wide_ct_bool(c, 0x107); }
static CDECL TT_NOSP int tt___iswcsymf(WCHAR c) { return c == '_' ? 1 : wide_ct_bool(c, 0x103); }
static CDECL TT_NOSP int tt_iswascii(WCHAR c) { TT_LEAF(); return c < 0x80; }
static CDECL TT_NOSP int tt___isascii(int c) { TT_LEAF(); return (unsigned)c < 0x80; }
CDECL TT_NOSP int tt_crt::tt_iswctype(WCHAR c, WORD m) { return wide_ct(c, m); }
static CDECL TT_NOSP int tt_is_wctype(WCHAR c, WORD m) { return wide_ct(c, m); }
/* wctype() names -> masks, as in the UCRT (_ALPHA includes _UPPER|_LOWER) */
static CDECL WORD tt_wctype(const char *name) {
    static const struct { const char *n; WORD m; } tab[] = {
        { "alnum", 0x107 }, { "alpha", 0x103 }, { "blank", 0x40 }, { "cntrl", 0x20 }, { "digit", 0x4 },
        { "graph", 0x117 }, { "lower", 0x2 }, { "print", 0x157 }, { "punct", 0x10 }, { "space", 0x8 },
        { "upper", 0x1 }, { "xdigit", 0x80 } };
    if (name) for (auto &e : tab) if (!strcmp(name, e.n)) return e.m;
    return 0;
}
/* ---- wide integer parsing as the Windows CRT does it ----
 * Blanks are Unicode spaces (iswspace: U+00A0, U+2002, U+3000 ...), digits are the ASCII ones and those
 * of the scripts the CRT's _wchartodigit knows (Arabic-Indic, Devanagari ... Thai, Lao, Tibetan,
 * Myanmar, Khmer, Mongolian, fullwidth; not Tamil); the "0" of a "0x" prefix may be any of these zeros,
 * the letters are ASCII only. (bug: only the ASCII prefix of the string was parsed, so U+0660.. digits
 * and Unicode blanks ended the number) */
static __attribute__((noinline, cold)) CDECL TT_NOSP int wdigit_unicode_ms(WCHAR c)
{
    static const WCHAR zeros[] = { 0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xc66, 0xce6,
                                   0xd66, 0xe50, 0xed0, 0xf20, 0x1040, 0x17e0, 0x1810, 0xff10 };
    for (WCHAR z : zeros) { if (c < z) break; if (c <= z + 9) return c - z; }
    return 99;
}
static inline int wdigit(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    return __builtin_expect(c >= 0x660, 0) ? wdigit_unicode_ms(c) : 99;
}
/* narrow: the blanks of the "C" ctype table (Titania's narrow ctype is the "C" one in every locale:
 * multibyte text is UTF-8), ASCII digits and letters */
static inline bool ndigit_space(char c) { return ctype_tab[(unsigned char)c + 1] & 0x8; }
static inline int ndigit(char c)
{
    unsigned u = (unsigned char)c;
    if (u - '0' < 10) return (int)(u - '0');
    u |= 0x20;
    return u - 'a' < 26 ? (int)(u - 'a' + 10) : 99;
}
static inline bool is_space(WCHAR c) { return tt_iswspace(c); }
static inline bool is_space(char c) { return ndigit_space(c); }
static inline bool ntdll_wspace(WCHAR c) { return c == ' ' || (c >= 0x09 && c <= 0x0d) || c == 0xa0; }
static inline int digit_of(WCHAR c) { return wdigit(c); }
static inline int digit_of(char c) { return ndigit(c); }
struct wparse { uint64_t mag; bool neg, over; };
template <crt_dll D> static __attribute__((noinline, cold)) CDECL void wparse_refuse_ms(void) { crt_refuse<D>(); }
static __attribute__((noinline, cold)) CDECL void set_errno_ms(int e) { *tt__errno() = e; }
static inline void crt_clear_errno_fast(void)
{
    int *e = tls_errno;
    if (__builtin_expect(e != nullptr, 1)) *e = 0;
    else set_errno_ms(0);
}
/* the magnitude, saturated at 2^64-1 with over set; end as strtol sets it (the start when no digit:
 * "-0x" ends at '-'). NULL string or a base other than 0 and 2..36: the invalid-parameter handler and
 * EINVAL (bug: the narrow ones used glibc's strtoll: "-0x" ended after the 0, NULL crashed, and the
 * unsigned forms did not wrap negative overflow to 1) */
template <bool Ntdll = false, crt_dll D = CRT_SHARED, class C> static CDECL TT_NOSP void wparse_int_ms(const C *s, C **end, int base, wparse *out)
{
    wparse r = { 0, false, false };
    if (end) *end = (C *)s;
    if (__builtin_expect(!s || base < 0 || base == 1 || base > 36, 0)) { wparse_refuse_ms<D>(); *out = r; return; }
    const C *p = s;
    if constexpr (Ntdll && sizeof(C) == 2) { while (ntdll_wspace(rd_ch(p))) p++; }
    else { while (is_space(rd_ch(p))) p++; }
    C sign = rd_ch(p);
    if (sign == '-') { r.neg = true; p++; } else if (sign == '+') p++;
    if ((base == 0 || base == 16) && digit_of(rd_ch(p)) == 0 && (rd_ch(p + 1) == 'x' || rd_ch(p + 1) == 'X')) { base = 16; p += 2; }
    if (base == 0) base = digit_of(rd_ch(p)) == 0 ? 8 : 10;
    const C *first = p;
    for (int v; (v = digit_of(rd_ch(p))) < base; p++) {
        if (__builtin_expect(__builtin_mul_overflow(r.mag, (uint64_t)base, &r.mag) || __builtin_add_overflow(r.mag, (uint64_t)v, &r.mag), 0)) { r.over = true; r.mag = UINT64_MAX; }
    }
    if (p != first && end) *end = (C *)p;
    *out = r;
}
/* signed results clamp to the type's range; unsigned ones to its maximum, then the sign applies (msvcrt.dll:
 * wcstoul("-4294967296") is 1); ERANGE on overflow */
template <class T, bool Ntdll = false, crt_dll D = CRT_SHARED, class C> static inline T wto_signed(const C *s, std::type_identity_t<C> **e, int b)
{
    wparse r;
    wparse_int_ms<Ntdll, D>(s, e, b, &r);
    uint64_t lim = r.neg ? (uint64_t)std::numeric_limits<T>::max() + 1 : (uint64_t)std::numeric_limits<T>::max();
    if (__builtin_expect(r.over || r.mag > lim, 0)) { set_errno_ms(ERANGE); return r.neg ? std::numeric_limits<T>::min() : std::numeric_limits<T>::max(); }
    return r.neg ? (T)(0 - r.mag) : (T)r.mag;
}
template <class T, bool Ntdll = false, crt_dll D = CRT_SHARED, class C> static inline T wto_unsigned(const C *s, std::type_identity_t<C> **e, int b)
{
    wparse r;
    wparse_int_ms<Ntdll, D>(s, e, b, &r);
    T v = (T)r.mag;
    if (__builtin_expect(r.over || r.mag > std::numeric_limits<T>::max(), 0)) { set_errno_ms(ERANGE); v = std::numeric_limits<T>::max(); }
    return r.neg ? (T)(0 - v) : v;
}
CDECL TT_NOSP LONG tt_crt::tt_wcstol(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int32_t>(s, e, b); }
CDECL TT_NOSP ULONG tt_crt::tt_wcstoul(const WCHAR *s, WCHAR **e, int b) { return wto_unsigned<uint32_t>(s, e, b); }
CDECL TT_NOSP int64_t tt_crt::tt__wcstoi64(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int64_t>(s, e, b); }
CDECL TT_NOSP uint64_t tt_crt::tt__wcstoui64(const WCHAR *s, WCHAR **e, int b) { return wto_unsigned<uint64_t>(s, e, b); }
CDECL TT_NOSP LONG tt_crt::tt_strtol(const char *s, char **e, int b) { return wto_signed<int32_t>(s, e, b); }
CDECL TT_NOSP ULONG tt_crt::tt_strtoul(const char *s, char **e, int b) { return wto_unsigned<uint32_t>(s, e, b); }
/* msvcrt.dll's exports clear errno first (W2K8 and later; Wine's msvcrt string.c 1833-1850 expect it kept). The
 * UCRT's strtol keeps it (the ucrtbase table below) and its strtoul is ucrt_strtoul. */
static CDECL TT_NOSP LONG msvcrt_strtol(const char *s, char **e, int b) { crt_clear_errno_fast(); return wto_signed<int32_t, false, CRT_MSVCRT>(s, e, b); }
static CDECL TT_NOSP ULONG msvcrt_strtoul(const char *s, char **e, int b) { crt_clear_errno_fast(); return wto_unsigned<uint32_t, false, CRT_MSVCRT>(s, e, b); }
CDECL TT_NOSP int64_t tt_crt::tt__strtoi64(const char *s, char **e, int b) { return wto_signed<int64_t>(s, e, b); }
CDECL TT_NOSP uint64_t tt_crt::tt__strtoui64(const char *s, char **e, int b) { return wto_unsigned<uint64_t>(s, e, b); }
static CDECL TT_NOSP long long tt_strtoll(const char *s, char **e, int b) { return wto_signed<int64_t>(s, e, b); }
static CDECL TT_NOSP unsigned long long tt_strtoull(const char *s, char **e, int b) { return wto_unsigned<uint64_t>(s, e, b); }
/* The UCRT's unsigned forms differ on negative overflow: its parse_integer stores the maximum with ERANGE
 * and negates only a value that fits, so strtoul("-4294967296") is ULONG_MAX there and 1 in msvcrt.dll
 * (whose strtoxl clamps, then negates; Wine's msvcrt tests). From the UCRT source (corecrt_internal_strtox.h). */
template <class T, crt_dll D = CRT_SHARED, class C> static inline T ucrt_unsigned(const C *s, std::type_identity_t<C> **e, int b)
{
    wparse r;
    wparse_int_ms<false, D>(s, e, b, &r);
    if (__builtin_expect(r.over || r.mag > std::numeric_limits<T>::max(), 0)) { set_errno_ms(ERANGE); return std::numeric_limits<T>::max(); }
    return r.neg ? (T)(0 - (T)r.mag) : (T)r.mag;
}
/* the ones Windows was asked about without a handler (sweep324 bare.*, sweep341 and sweep368 none.*) */
template <crt_dll D> static CDECL TT_NOSP int64_t strtoi64_(const char *s, char **e, int b) { return wto_signed<int64_t, false, D>(s, e, b); }
template <crt_dll D> static CDECL TT_NOSP int64_t wcstoi64_(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int64_t, false, D>(s, e, b); }
template <crt_dll D> static CDECL TT_NOSP uint64_t strtoui64_(const char *s, char **e, int b)
{
    if constexpr (D == CRT_UCRT) return ucrt_unsigned<uint64_t, D>(s, e, b);
    else return wto_unsigned<uint64_t, false, D>(s, e, b);
}
template <crt_dll D> static CDECL TT_NOSP ULONG wcstoul_(const WCHAR *s, WCHAR **e, int b)
{
    if constexpr (D == CRT_UCRT) return ucrt_unsigned<uint32_t, D>(s, e, b);
    else return wto_unsigned<uint32_t, false, D>(s, e, b);
}
template <crt_dll D> static CDECL TT_NOSP LONG wcstol_(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int32_t, false, D>(s, e, b); }
static CDECL TT_NOSP LONG end_strtol(const char *s, char **e, int b) { return wto_signed<int32_t, false, CRT_UCRT>(s, e, b); }
static CDECL TT_NOSP ULONG end_strtoul(const char *s, char **e, int b) { return ucrt_unsigned<uint32_t, CRT_UCRT>(s, e, b); }
/* the bodies of the "_o_" names */
template <class R, class T, class C> static CDECL TT_NOSP R strtou_o(const C *s, C **e, int b) { return ucrt_unsigned<T>(s, e, b); }
template <class R, class T, class C> static CDECL TT_NOSP R ato_o(const C *s) { return wto_signed<T>(s, nullptr, 10); }
/* out of line: atoi(text) stays as short as it was */
static __attribute__((noinline, cold)) CDECL int ato_refused(void) { crt_refuse<CRT_UCRT>(); return 0; }
static CDECL TT_NOSP int end_atoi(const char *s) { if (__builtin_expect(!s, 0)) return ato_refused(); return tt_crt::tt_strtol(s, nullptr, 10); }
static CDECL TT_NOSP int64_t end_atoi64(const char *s) { return wto_signed<int64_t, false, CRT_UCRT>(s, nullptr, 10); }
static CDECL TT_NOSP int end_wtoi(const WCHAR *s) { return wto_signed<int32_t, false, CRT_UCRT>(s, nullptr, 10); }
static CDECL TT_NOSP int64_t end_wtoi64(const WCHAR *s) { return wto_signed<int64_t, false, CRT_UCRT>(s, nullptr, 10); }
CDECL TT_NOSP ULONG tt_crt::ucrt_strtoul(const char *s, char **e, int b) { return ucrt_unsigned<uint32_t>(s, e, b); }
CDECL TT_NOSP uint64_t tt_crt::ucrt_strtoull(const char *s, char **e, int b) { return ucrt_unsigned<uint64_t>(s, e, b); }
CDECL TT_NOSP ULONG tt_crt::ucrt_wcstoul(const WCHAR *s, WCHAR **e, int b) { return ucrt_unsigned<uint32_t>(s, e, b); }
CDECL TT_NOSP uint64_t tt_crt::ucrt_wcstoull(const WCHAR *s, WCHAR **e, int b) { return ucrt_unsigned<uint64_t>(s, e, b); }
CDECL TT_NOSP ULONG tt_crt::ucrt_strtoul_l(const char *s, char **e, int b, void *) { return ucrt_unsigned<uint32_t>(s, e, b); }
CDECL TT_NOSP uint64_t tt_crt::ucrt_strtoull_l(const char *s, char **e, int b, void *) { return ucrt_unsigned<uint64_t>(s, e, b); }
CDECL TT_NOSP ULONG tt_crt::ucrt_wcstoul_l(const WCHAR *s, WCHAR **e, int b, void *) { return ucrt_unsigned<uint32_t>(s, e, b); }
CDECL TT_NOSP uint64_t tt_crt::ucrt_wcstoull_l(const WCHAR *s, WCHAR **e, int b, void *) { return ucrt_unsigned<uint64_t>(s, e, b); }
/* msvcrt.dll's _wtoi/_wtol (and atoi/atol): no range check, the value wraps and errno becomes 0, NULL is 0 and leaves errno
 * alone (Win11 26100, sweep369 text.msvcrt.*); the UCRT's (and the _l forms) clamp with ERANGE */
template <class T, bool Ntdll = false> static T wto_wrap(const WCHAR *s)
{
    if (!s) { crt_einval(); return 0; }
    if constexpr (Ntdll) { while (ntdll_wspace(rd16(s))) s++; }
    else { while (tt_iswspace(rd16(s))) s++; }
    WCHAR ch = rd16(s);
    bool neg = ch == '-';
    if (ch == '-' || ch == '+') s++;
    uint64_t v = 0;
    for (int d; (d = wdigit(rd16(s))) < 10; s++) v = v * 10 + (uint64_t)d;
    return (T)(neg ? 0 - v : v);
}
static CDECL int tt__wtoi(const WCHAR *s) { if (!s) return 0; *tt__errno() = 0; return wto_wrap<int32_t>(s); }
static CDECL LONG tt__wtol(const WCHAR *s) { return tt__wtoi(s); }
static CDECL TT_NOSP int64_t tt__wtoi64(const WCHAR *s) { return s ? wto_signed<int64_t>(s, nullptr, 10) : 0; }
/* ntdll wide-integer parsers: same Unicode digits as msvcrt, but Latin-1 whitespace only (matching ntdll!iswspace) */
static CDECL TT_NOSP LONG ntdll_wcstol(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int32_t, true>(s, e, b); }
static CDECL TT_NOSP ULONG ntdll_wcstoul(const WCHAR *s, WCHAR **e, int b) { return wto_unsigned<uint32_t, true>(s, e, b); }
static CDECL TT_NOSP int64_t ntdll__wcstoi64(const WCHAR *s, WCHAR **e, int b) { return wto_signed<int64_t, true>(s, e, b); }
static CDECL TT_NOSP uint64_t ntdll__wcstoui64(const WCHAR *s, WCHAR **e, int b) { return wto_unsigned<uint64_t, true>(s, e, b); }
static CDECL int ntdll__wtoi(const WCHAR *s) { return wto_wrap<int32_t, true>(s); }
static CDECL LONG ntdll__wtol(const WCHAR *s) { return wto_wrap<int32_t, true>(s); }
static CDECL int64_t ntdll__wtoi64(const WCHAR *s) { return wto_wrap<int64_t, true>(s); }
static CDECL int64_t tt__wtoi64_l(const WCHAR *s, void *l) { (void)l; return wto_wrap<int64_t>(s); }
static CDECL TT_NOSP int tt__wtoi_l(const WCHAR *s, void *l) { (void)l; return wto_signed<int32_t>(s, nullptr, 10); }
static CDECL TT_NOSP LONG tt__wtol_l(const WCHAR *s, void *l) { (void)l; return wto_signed<int32_t>(s, nullptr, 10); }
static CDECL TT_NOSP int64_t tt__wtoll(const WCHAR *s) { return wto_signed<int64_t>(s, nullptr, 10); }
static CDECL TT_NOSP int64_t tt__wtoll_l(const WCHAR *s, void *l) { (void)l; return wto_signed<int64_t>(s, nullptr, 10); }
CDECL TT_NOSP int tt_crt::ucrt__wtoi(const WCHAR *s) { return wto_signed<int32_t>(s, nullptr, 10); }
CDECL TT_NOSP int64_t tt_crt::ucrt__wtoi64(const WCHAR *s) { return wto_signed<int64_t>(s, nullptr, 10); }
/* narrow atoi/atol: msvcrt.dll wraps ("4294967296" is 0), the UCRT and _atoi_l/_atol_l clamp */
static __attribute__((noinline, cold)) CDECL int ato_null(void) { crt_einval(); return 0; }   /* off the ms_abi fast path */
template <class T> static inline __attribute__((always_inline)) T ato_wrap(const char *s)   /* inline: a SysV call would spill XMM6-15 in the ms_abi exports */
{
    if (__builtin_expect(!s, 0)) return (T)ato_null();
    while (*s == ' ' || (*s >= '\t' && *s <= '\r')) s++;
    bool neg = *s == '-';
    if (*s == '-' || *s == '+') s++;
    typedef std::make_unsigned_t<T> U;
    U v = 0;
    for (; *s >= '0' && *s <= '9'; s++) v = (U)(v * 10 + (U)(*s - '0'));
    return (T)(neg ? (U)(0 - v) : v);
}
static CDECL int tt_atoi(const char *s);
static __attribute__((noipa, cold)) CDECL int ato_cold(const char *s) { if (!s) return 0; tt__errno(); return tt_atoi(s); }   /* NULL, or this thread's first use of errno; noipa: folded away, GCC gives tt_atoi a stack frame */
static CDECL int tt_atoi(const char *s)
{
    int *e = tls_errno;
    if (__builtin_expect(!s || !e, 0)) return ato_cold(s);
    *e = 0;
    return ato_wrap<int32_t>(s);
}
/* msvcrt.dll's _atoi64 clamps (ERANGE), but NULL is 0 there (sweep369 text.msvcrt._atoi64) */
static CDECL TT_NOSP int64_t tt__atoi64(const char *s) { return s ? wto_signed<int64_t>(s, nullptr, 10) : 0; }
CDECL TT_NOSP long long tt_crt::tt_atoll(const char *s) { if (__builtin_expect(!s, 0)) return ato_null(); return wto_signed<int64_t>(s, nullptr, 10); }
CDECL TT_NOSP int tt_crt::ucrt_atoi(const char *s) { if (__builtin_expect(!s, 0)) return ato_null(); return tt_strtol(s, nullptr, 10); }
static CDECL TT_NOSP int tt__atoi_l(const char *s, void *l) { (void)l; return ucrt_atoi(s); }
/* no source: the invalid-parameter handler, EINVAL, -1 (bug: it was read through) */
/* wcstombs/mbstowcs and the rest convert with LC_CTYPE's encoding (crt_ctype_cp: a code page, UTF-8, or
 * the "C" locale's bytes; bug: always UTF-8 while argv, fopen and the A functions use the ANSI code page).
 * A character the encoding has not: EILSEQ, -1. With a destination at most n units, whole characters.
 * In the "C" locale with d == NULL, msvcrt.dll returns wcslen(s) without EILSEQ, whereas UCRT validates. */
static CDECL __attribute__((noinline, cold)) unsigned ctype_cp_loc_ms(void *loc, bool ucrt) { return crt_ctype_cp(loc, ucrt); }
static inline unsigned ctype_cp_ms(void *loc, bool ucrt)
{
    if (__builtin_expect(loc != nullptr, 0)) return ctype_cp_loc_ms(loc, ucrt);
    static void *slots[2];
    return tt::builtin_fn<unsigned (CDECL *)(void)>(slots[ucrt ? 1 : 0], ucrt ? "ucrtbase" : "msvcrt", "___lc_codepage_func")();
}
static inline int get_errno_ms(void)
{
    int *e = tls_errno;
    return __builtin_expect(e != nullptr, 1) ? *e : *tt__errno();
}
template <crt_dll D> static CDECL __attribute__((noinline, cold)) size_t mb_refuse_ms(int e = EINVAL) { crt_refuse<D>(e); return (size_t)-1; }
template <crt_dll D> static CDECL __attribute__((noinline, cold)) size_t mbs_null_ms(WCHAR *d, size_t n)
{
    if (D != CRT_SHARED && d && n) wr16(d, 0);
    crt_refuse<D>();
    return (size_t)-1;
}
static CDECL __attribute__((noinline, cold)) size_t mb_invalid_ms(crt_dll d) { crt_invalid(d); *tt__errno() = EINVAL; return (size_t)-1; }
static CDECL __attribute__((noinline, cold)) int mb_einval_ret_ms(int e) { tt_crt_invalid_parameter(); *tt__errno() = e; return e; }
static CDECL __attribute__((noinline, cold)) int wctomb_s_eilseq_ms(char *dst, size_t size, bool zero_dst)
{
    if (zero_dst && dst) memset(dst, 0, size);
    *tt__errno() = 42 /* EILSEQ */;
    return 42;
}

/* 8 nonzero ASCII/Latin-1/byte steps (caller checks page boundary and destination room); xmm0-3 only */
TT_SCAN_INLINE __m128i local_zero128(void)
{
    __m128i z;
    __asm__ volatile("pxor %0, %0" : "=x"(z));
    return z;
}
TT_SCAN_INLINE bool ascii8_widen_nz(const char *s, WCHAR *d)
{
    __m128i z = local_zero128();
    __m128i v = _mm_loadl_epi64((const __m128i *)s);
    if (_mm_movemask_epi8(_mm_or_si128(v, _mm_cmpeq_epi8(v, z))) & 0xFF) return false;
    if (d) _mm_storeu_si128((__m128i *)d, _mm_unpacklo_epi8(v, z));
    return true;
}
TT_SCAN_INLINE bool bytes8_widen_nz(const char *s, WCHAR *d)
{
    __m128i z = local_zero128();
    __m128i v = _mm_loadl_epi64((const __m128i *)s);
    if (_mm_movemask_epi8(_mm_cmpeq_epi8(v, z)) & 0xFF) return false;
    if (d) _mm_storeu_si128((__m128i *)d, _mm_unpacklo_epi8(v, z));
    return true;
}
TT_SCAN_INLINE bool narrow8_nz(const WCHAR *s, char *d, uint16_t hi_mask)
{
    __m128i z = _mm_setzero_si128();
    __m128i v = _mm_loadu_si128((const __m128i *)s);
    __m128i hi = _mm_and_si128(v, _mm_set1_epi16((short)hi_mask));
    __m128i ok = _mm_andnot_si128(_mm_cmpeq_epi16(v, z), _mm_cmpeq_epi16(hi, z));
    if (_mm_movemask_epi8(ok) != 0xFFFF) return false;
    if (d) _mm_storel_epi64((__m128i *)d, _mm_packus_epi16(v, v));
    return true;
}

/* decode one valid UTF-8 sequence at s (at most n bytes; a NUL ends it), -1: invalid (stray or missing
 * continuation byte, overlong, surrogate, beyond U+10FFFF), which the UCRT's UTF-8 conversions reject (EILSEQ) */
static inline int utf8_decode_n(const char *s, size_t n, uint32_t &u)
{
    const unsigned char *p = (const unsigned char *)s;
    unsigned char c0 = p[0];
    if (c0 < 0x80) { u = c0; return 1; }
    int more = c0 < 0xC2 ? -1 : c0 < 0xE0 ? 1 : c0 < 0xF0 ? 2 : c0 < 0xF5 ? 3 : -1;
    if (more < 0 || (size_t)more >= n) return -1;
    uint32_t v = c0 & (0x3Fu >> more);
    for (int i = 1; i <= more; i++) {
        if ((p[i] & 0xC0) != 0x80) return -1;
        v = (v << 6) | (p[i] & 0x3F);
    }
    if ((more == 2 && v < 0x800) || (more == 3 && v < 0x10000) || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return -1;
    u = v;
    return more + 1;
}

/* copy 1..4 bytes without emitting a SysV memcpy call */
static inline void copy_small_4(char *d, const char *s, size_t l)
{
    d[0] = s[0];
    if (l > 1) { d[1] = s[1]; if (l > 2) { d[2] = s[2]; if (l > 3) d[3] = s[3]; } }
}
static CDECL TT_SCAN_FN __attribute__((noinline)) size_t narrow8_ascii_run(const WCHAR *p, char *d, size_t max_n)
{
    size_t k = 0;
    while ((!d || max_n - k >= 8) && ((uintptr_t)(p + k) & 4095) <= 4080 && narrow8_nz(p + k, d ? d + k : nullptr, 0xFF80))
        k += 8;
    return k;
}
static CDECL TT_NOSP __attribute__((noinline, cold)) int cp_wc_one_ms(const cp_table *t, WCHAR c, char *b)
{
    BOOL used = FALSE;
    int l = tt_cp_wcstombs(t, 0, &c, 1, b, 4, nullptr, &used);
    return (l <= 0 || used) ? -1 : l;
}
static CDECL TT_SCAN_FN __attribute__((noinline)) size_t wcs_to_mbs_table(char *d, const WCHAR *s, size_t n, const cp_table *t, const WCHAR **end_out)
{
    size_t k = 0;
    const WCHAR *p = s;
    bool ascii = t->ascii != 0;
    for (;;) {
        if (d && k >= n) { if (end_out) *end_out = p; return k; }
        if (ascii && (!d || n - k >= 8) && ((uintptr_t)p & 4095) <= 4080) {
            size_t adv = narrow8_ascii_run(p, d ? d + k : nullptr, d ? n - k : 0);
            p += adv; k += adv;
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
        }
        WCHAR c = rd16(p);
        if (!c) { if (d) d[k] = 0; if (end_out) *end_out = nullptr; return k; }
        if (ascii && c < 0x80) { if (d) d[k] = (char)c; k++; p++; continue; }
        char b[4];
        int l = cp_wc_one_ms(t, c, b);
        if (l < 0) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
        if (d) {
            if (k + (size_t)l > n) { if (end_out) *end_out = p; return k; }
            copy_small_4(d + k, b, (size_t)l);
        }
        k += (size_t)l; p++;
    }
}

/* shared wide -> narrow core for wcstombs(_l) and wcsrtombs (end_out != nullptr updates *end_out) */
static CDECL TT_SCAN_FN size_t wcs_to_mbs_core(char *d, const WCHAR *s, size_t n, unsigned cp, bool strict_c_null, const WCHAR **end_out)
{
    if (!d && !cp && !strict_c_null) return scan_len(s, SIZE_MAX);
    size_t k = 0;
    const WCHAR *p = s;
    if (cp == 65001) {
        for (;;) {
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
            while ((!d || n - k >= 8) && ((uintptr_t)p & 4095) <= 4080 && narrow8_nz(p, d ? d + k : nullptr, 0xFF80)) {
                p += 8; k += 8;
            }
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
            WCHAR c0 = rd16(p);
            if (!c0) { if (d) d[k] = 0; if (end_out) *end_out = nullptr; return k; }
            if (c0 < 0x80) { if (d) d[k] = (char)c0; k++; p++; continue; }
            uint32_t u = c0;
            size_t step = 1;
            if (c0 >= 0xD800 && c0 <= 0xDBFF) {
                WCHAR c1 = rd16(p + 1);
                if (c1 < 0xDC00 || c1 > 0xDFFF) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
                u = 0x10000u + (((uint32_t)(c0 - 0xD800u)) << 10) + (uint32_t)(c1 - 0xDC00u);
                step = 2;
            } else if (c0 >= 0xDC00 && c0 <= 0xDFFF) {
                if (end_out) *end_out = p;
                set_errno_ms(42);
                return (size_t)-1;
            }
            char b[4];
            size_t l;
            if (u < 0x800u) { b[0] = (char)(0xC0u | (u >> 6)); b[1] = (char)(0x80u | (u & 0x3Fu)); l = 2; }
            else if (u < 0x10000u) { b[0] = (char)(0xE0u | (u >> 12)); b[1] = (char)(0x80u | ((u >> 6) & 0x3Fu)); b[2] = (char)(0x80u | (u & 0x3Fu)); l = 3; }
            else { b[0] = (char)(0xF0u | (u >> 18)); b[1] = (char)(0x80u | ((u >> 12) & 0x3Fu)); b[2] = (char)(0x80u | ((u >> 6) & 0x3Fu)); b[3] = (char)(0x80u | (u & 0x3Fu)); l = 4; }
            if (d) {
                if (k + l > n) { if (end_out) *end_out = p; return k; }
                copy_small_4(d + k, b, l);
            }
            k += l;
            p += step;
        }
    }
    const cp_table *t = cp ? tt_cp_find(cp) : nullptr;
    if (t) return wcs_to_mbs_table(d, s, n, t, end_out);
    for (;;) {
        if (d && k >= n) { if (end_out) *end_out = p; return k; }
        while ((!d || n - k >= 8) && ((uintptr_t)p & 4095) <= 4080 && narrow8_nz(p, d ? d + k : nullptr, 0xFF00)) {
            p += 8; k += 8;
        }
        if (d && k >= n) { if (end_out) *end_out = p; return k; }
        WCHAR c = rd16(p);
        if (!c) { if (d) d[k] = 0; if (end_out) *end_out = nullptr; return k; }
        if (c > 0xFF) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
        if (d) d[k] = (char)c;
        k++; p++;
    }
}
template <crt_dll D> static CDECL TT_NOSP size_t wcs_to_mbs(char *d, const WCHAR *s, size_t n, void *loc, bool ucrt, bool strict_c_null)
{
    if (__builtin_expect(!s, 0)) return mb_refuse_ms<D>(EINVAL);
    unsigned cp = ctype_cp_ms(loc, ucrt);
    return wcs_to_mbs_core(d, s, n, cp, strict_c_null, nullptr);
}

static CDECL TT_NOSP size_t table_mbr(const cp_table *t, WCHAR *d, const char *s, size_t n, uint32_t *st, bool ucrt);

/* shared narrow -> wide core for mbstowcs(_l) and mbsrtowcs (end_out != nullptr updates *end_out) */
static CDECL TT_SCAN_FN size_t mbs_to_wcs_core(WCHAR *d, const char *s, size_t n, unsigned cp, const char **end_out, bool ucrt, uint32_t *stp)
{
    size_t k = 0;
    const char *p = s;
    if (cp == 65001) {   /* the first invalid sequence before the end (or a full destination) fails it all (bug: U+FFFD) */
        for (;;) {
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
            while ((!d || n - k >= 8) && ((uintptr_t)p & 4095) <= 4088 && ascii8_widen_nz(p, d ? d + k : nullptr)) {
                p += 8; k += 8;
            }
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
            unsigned char c0 = (unsigned char)*p;
            if (!c0) { if (d) wr16(d + k, 0); if (end_out) *end_out = nullptr; return k; }
            if (c0 < 0x80) { if (d) wr16(d + k, c0); k++; p++; continue; }
            uint32_t u = 0;
            int l = utf8_decode_n(p, 4, u);
            if (l < 0) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
            size_t uw = u > 0xFFFFu ? 2u : 1u;
            if (d) {
                if (k + uw > n) { if (end_out) *end_out = p; return k; }
                if (uw == 1u) wr16(d + k, (WCHAR)u);
                else {
                    uint32_t v = u - 0x10000u;
                    wr16(d + k, (WCHAR)(0xD800u + (v >> 10)));
                    wr16(d + k + 1, (WCHAR)(0xDC00u + (v & 0x3FFu)));
                }
            }
            k += uw; p += l;
        }
    }
    const cp_table *t = cp ? tt_cp_find(cp) : nullptr;
    if (__builtin_expect(d && k < n && stp && *stp, 0)) {
        /* Win11 reads *p before rejecting a nonzero state (AV on invalid *s before EILSEQ) */
        unsigned char c0 = *(volatile const unsigned char *)p;
        if (!t) {
            *stp = 0;
            if (end_out) *end_out = p;
            set_errno_ms(42);
            return (size_t)-1;
        }
        WCHAR w = 0;
        size_t r = table_mbr(t, &w, p, c0 ? 2 : 1, stp, ucrt);
        if (r >= (size_t)-2) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
        if (!r) { wr16(d + k, 0); if (end_out) *end_out = nullptr; return k; }
        wr16(d + k++, w);
        /* msvcrt returns 2 when completing a split DBCS char; clamp to 1 if p[1] is NUL to avoid OOB */
        p += (!ucrt && r == 2 && !p[1]) ? 1 : r;
    }
    if (!t) {
        for (;;) {
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
            while ((!d || n - k >= 8) && ((uintptr_t)p & 4095) <= 4088 && bytes8_widen_nz(p, d ? d + k : nullptr)) {
                p += 8; k += 8;
            }
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
            unsigned char c0 = (unsigned char)*p;
            if (!c0) { if (d) wr16(d + k, 0); if (end_out) *end_out = nullptr; return k; }
            if (d) wr16(d + k, c0);
            k++; p++;
        }
    }
    bool ascii = t->ascii != 0;
    DWORD dbcs_flags = (end_out && !ucrt) ? 0u : 8u /* MB_ERR_INVALID_CHARS */;
    for (;;) {
        if (d && k >= n) { if (end_out) *end_out = p; return k; }
        if (ascii) {
            while ((!d || n - k >= 8) && ((uintptr_t)p & 4095) <= 4088 && ascii8_widen_nz(p, d ? d + k : nullptr)) {
                p += 8; k += 8;
            }
            if (d && k >= n) { if (end_out) *end_out = p; return k; }
        }
        unsigned char c0 = (unsigned char)*p;
        if (!c0) { if (d) wr16(d + k, 0); if (end_out) *end_out = nullptr; return k; }
        if (ascii && c0 < 0x80) { if (d) wr16(d + k, c0); k++; p++; continue; }
        int len = (t->maxchar == 2 && tt_cp_lead(t, c0)) ? 2 : 1;
        if (len == 2 && !p[1]) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
        WCHAR w = 0;
        DWORD flags = len == 2 ? dbcs_flags : 8u;
        if (tt_cp_mbstowcs(t, flags, p, len, &w, 1) != 1) { if (end_out) *end_out = p; set_errno_ms(42); return (size_t)-1; }
        if (d) wr16(d + k, w);
        k++; p += len;
    }
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP size_t mbs_to_wcs(WCHAR *d, const char *s, size_t n, void *loc)
{
    if (__builtin_expect(!s, 0)) return mbs_null_ms<D>(d, n);
    unsigned cp = ctype_cp_ms(loc, U);
    return mbs_to_wcs_core(d, s, n, cp, nullptr, U, nullptr);
}
CDECL TT_NOSP size_t tt_crt::tt_wcstombs(char *d, const WCHAR *s, size_t n) { return wcs_to_mbs<CRT_SHARED>(d, s, n, nullptr, false, false); }
template <crt_dll D> static CDECL TT_NOSP size_t ucrt_wcstombs(char *d, const WCHAR *s, size_t n) { return wcs_to_mbs<D>(d, s, n, nullptr, true, true); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP size_t mbstowcs_(WCHAR *d, const char *s, size_t n) { return mbs_to_wcs<D, U>(d, s, n, nullptr); }
static CDECL TT_NOSP size_t msvcrt_wcstombs(char *d, const WCHAR *s, size_t n) { return wcs_to_mbs<CRT_MSVCRT>(d, s, n, nullptr, false, false); }
CDECL TT_NOSP size_t tt_crt::tt_mbstowcs(WCHAR *d, const char *s, size_t n) { return mbs_to_wcs<CRT_SHARED, false>(d, s, n, nullptr); }
template <bool U> static CDECL TT_NOSP int mbtowc_l_(WCHAR *d, const char *s, size_t n, void *loc);
CDECL TT_NOSP int tt_crt::tt_mbtowc(WCHAR *d, const char *s, size_t n) { return mbtowc_l_<false>(d, s, n, nullptr); }
static CDECL TT_NOSP int ucrt_mbtowc(WCHAR *d, const char *s, size_t n) { return mbtowc_l_<true>(d, s, n, nullptr); }
static CDECL TT_NOSP int utf8_mbtowc(WCHAR *d, const char *s, size_t n)
{
    if (!s) return 0;
    if (!*s) { if (d) wr16(d, 0); return 0; }
    uint32_t u = 0;
    int k = utf8_decode_n(s, n, u);
    if (k < 0) { set_errno_ms(42); return -1; }
    if (d) wr16(d, u <= 0xFFFFu ? (WCHAR)u : (WCHAR)0xFFFD);
    return k;
}
static CDECL TT_NOSP int wc_encode_ms(unsigned cp, WCHAR c, char *out)
{
    if (cp == 65001) {
        if (c < 0x80) { out[0] = (char)c; return 1; }
        if (c >= 0xD800 && c <= 0xDFFF) return -1;
        if (c < 0x800) { out[0] = (char)(0xC0u | (c >> 6)); out[1] = (char)(0x80u | (c & 0x3Fu)); return 2; }
        out[0] = (char)(0xE0u | (c >> 12)); out[1] = (char)(0x80u | ((c >> 6) & 0x3Fu)); out[2] = (char)(0x80u | (c & 0x3Fu)); return 3;
    }
    const cp_table *t = cp ? tt_cp_find(cp) : nullptr;
    if (!t) { if (c > 0xFF) return -1; out[0] = (char)c; return 1; }
    if (t->ascii && c < 0x80) { out[0] = (char)c; return 1; }
    BOOL used = FALSE;
    int k = tt_cp_wcstombs(t, 0, &c, 1, out, 4, nullptr, &used);
    return k <= 0 || used ? -1 : k;
}
static CDECL TT_NOSP int wctomb_l(char *d, WCHAR c, void *loc, bool ucrt)
{
    if (!d) return 0;
    char b[4];
    int l = wc_encode_ms(ctype_cp_ms(loc, ucrt), c, b);
    if (l < 0) { set_errno_ms(42); return -1; }
    copy_small_4(d, b, (size_t)l);
    return l;
}
CDECL TT_NOSP int tt_crt::tt_wctomb(char *d, WCHAR c) { return wctomb_l(d, c, nullptr, false); }
static CDECL TT_NOSP int ucrt_wctomb(char *d, WCHAR c) { return wctomb_l(d, c, nullptr, true); }
/* mbrtowc/mbrlen with their state: a character split over calls continues where the last call stopped (the
 * first 4 bytes of mbstate_t, msvcrt.dll's int, hold it: UTF-8 bytes pending as count << 24 | bytes, a
 * double-byte lead byte as 0x80000000 | lead). UTF-8 is Titania's multibyte encoding; in a locale with a
 * Windows code page (setlocale(LC_ALL, ".932"), ".1252") they convert with its table (codepage.cpp), a
 * double-byte lead byte alone waiting in the state as Windows does. Invalid or undefined sequences and a
 * state that is not one of ours:
 * EILSEQ, -1, the state cleared (bugs: the state was ignored, so a split character was lost, invalid bytes
 * said "incomplete"; then a garbage state was trusted, and mbrlen and mbrtowc disagreed in DBCS locales).
 * A character beyond the BMP does not fit one wchar_t: U+FFFD, as the UCRT's mbrtowc (pairs are
 * mbrtoc16's job); msvcrt.dll has no UTF-8 at all, so it gets the same. */
static __thread uint32_t mbr_internal_state[2];
constexpr int CRT_EILSEQ = 42;                         /* Windows' value (the host's is 84) */
static inline int utf8_seq_len(unsigned char c) { return c < 0x80 ? 1 : c < 0xC2 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF5 ? 4 : 0; }
static CDECL __attribute__((noinline, cold)) size_t mbr_fail(uint32_t *st, WCHAR *d = nullptr, bool ucrt = false) { if (ucrt && d) wr16(d, 0); *st = 0; set_errno_ms(CRT_EILSEQ); return (size_t)-1; }
static CDECL TT_NOSP size_t utf8_mbr(WCHAR *d, const char *s, size_t n, uint32_t *st, bool ucrt)
{
    if (!s) { *st = 0; return 0; }                       /* mbrtowc(d, NULL, n, st): mbrtowc(NULL, "", 1, st) */
    if (!n) { if (ucrt && d) wr16(d, 0); return ucrt ? 0 : (size_t)-2; }
    unsigned char b[4];
    int have = (int)(*st >> 24);
    if (*st && (have < 1 || have > 3)) return mbr_fail(st, d, ucrt);
    for (int i = 0; i < have; i++) b[i] = (unsigned char)(*st >> (8 * i));
    if (have && (utf8_seq_len(b[0]) <= have)) return mbr_fail(st, d, ucrt);   /* not a lead byte, or nothing missing */
    for (int i = 1; i < have; i++) if ((b[i] & 0xC0) != 0x80) return mbr_fail(st, d, ucrt);
    size_t used = 0;
    if (!have) {
        unsigned char c = (unsigned char)s[0];
        if (c < 0x80) { if (d) wr16(d, c); return c ? 1 : 0; }
        if (!utf8_seq_len(c)) return mbr_fail(st, d, ucrt);
        b[have++] = c; used = 1;
    }
    int need = utf8_seq_len(b[0]);
    while (have < need && used < n) {
        unsigned char c = (unsigned char)s[used];
        if ((c & 0xC0) != 0x80) return mbr_fail(st, d, ucrt);
        b[have++] = c; used++;
    }
    if (have < need) {                                   /* all n bytes taken: the rest comes with the next call */
        *st = (uint32_t)have << 24 | (uint32_t)b[0] | (uint32_t)(have > 1 ? b[1] : 0) << 8 | (uint32_t)(have > 2 ? b[2] : 0) << 16;
        if (ucrt && d) wr16(d, 0);
        return (size_t)-2;
    }
    uint32_t cp = need == 2 ? (b[0] & 0x1Fu) << 6 | (b[1] & 0x3F) : need == 3 ? (b[0] & 0x0Fu) << 12 | (b[1] & 0x3Fu) << 6 | (b[2] & 0x3F)
                : (b[0] & 0x07u) << 18 | (b[1] & 0x3Fu) << 12 | (b[2] & 0x3Fu) << 6 | (b[3] & 0x3F);
    *st = 0;
    if ((need == 3 && (cp < 0x800 || (cp >= 0xD800 && cp < 0xE000))) || (need == 4 && (cp < 0x10000 || cp > 0x10FFFF))) return mbr_fail(st, d, ucrt);
    if (d) wr16(d, (WCHAR)(cp > 0xFFFF ? 0xFFFD : cp));
    return used;
}
static CDECL TT_NOSP size_t table_mbr(const cp_table *t, WCHAR *d, const char *s, size_t n, uint32_t *st, bool ucrt)
{
    if (!s) { *st = 0; return 0; }
    if (!n) { if (ucrt && d) wr16(d, 0); return ucrt ? 0 : (size_t)-2; }
    char b[2]; int len = 1; size_t used = 1;
    if (*st) {                                           /* the trail byte of a waiting lead byte (accepts zero- or sign-extended char) */
        bool valid_byte = *st <= 0xFFu || (*st & 0xFFFFFF80u) == 0xFFFFFF80u;
        if (!valid_byte || t->maxchar != 2 || !tt_cp_lead(t, (unsigned char)*st)) return mbr_fail(st, d, ucrt);
        b[0] = (char)*st; b[1] = s[0]; len = 2;
        used = ucrt ? 1 : 2;                             /* msvcrt.dll returns total char width (2) */
        *st = 0;
        if (!b[1]) return mbr_fail(st, d, ucrt);
    } else {
        unsigned char c0 = (unsigned char)s[0];
        if (t->ascii && c0 < 0x80) { if (d) wr16(d, c0); return c0 ? 1 : 0; }
        b[0] = (char)c0;
        if (t->maxchar == 2 && tt_cp_lead(t, c0)) {
            if (n == 1) { *st = c0; if (d) wr16(d, 0); return (size_t)-2; }
            if (!s[1]) return mbr_fail(st, d, ucrt);
            b[1] = s[1]; len = 2; used = 2;
        } else if (!b[0]) { if (d) wr16(d, 0); return 0; }
    }
    WCHAR w;
    DWORD flags = (!ucrt && len == 2) ? 0 : 8 /* MB_ERR_INVALID_CHARS */;
    if (tt_cp_mbstowcs(t, flags, b, len, &w, 1) != 1) return mbr_fail(st, d, ucrt);
    if (d) wr16(d, w);
    return used;
}
static CDECL TT_NOSP size_t mbr(WCHAR *d, const char *s, size_t n, void *stp, bool ucrt)
{
    unsigned cp = ctype_cp_ms(nullptr, ucrt);
    const cp_table *t = (cp == 65001 || !cp) ? nullptr : tt_cp_find(cp);
    /* msvcrt.dll uses a zero-initialized local state when st == NULL in DBCS/SBCS; UCRT/UTF-8 uses internal state */
    uint32_t local_st = 0;
    uint32_t *st = stp ? (uint32_t *)stp : ((!ucrt && t) ? &local_st : &mbr_internal_state[ucrt ? 1 : 0]);
    if (t) return table_mbr(t, d, s, n, st, ucrt);
    if (*st & 0x80000000u) return mbr_fail(st, d, ucrt); /* a double-byte state outside such a locale */
    if (!cp) {                                           /* the "C" locale: one byte, one character */
        if (*st) return mbr_fail(st, d, ucrt);
        if (!s) return 0;
        if (!n) { if (ucrt && d) wr16(d, 0); return ucrt ? 0 : (size_t)-2; }
        if (d) wr16(d, (unsigned char)*s);
        return *s ? 1 : 0;
    }
    return utf8_mbr(d, s, n, st, ucrt);
}
static CDECL TT_NOSP size_t tt_mbrtowc(WCHAR *d, const char *s, size_t n, void *st) { return mbr(d, s, n, st, false); }
static CDECL TT_NOSP size_t tt_mbrlen(const char *s, size_t n, void *st) { return mbr(nullptr, s, n, st, false); }
static CDECL TT_NOSP size_t ucrt_mbrtowc(WCHAR *d, const char *s, size_t n, void *st) { return mbr(d, s, n, st, true); }
static CDECL TT_NOSP size_t ucrt_mbrlen(const char *s, size_t n, void *st) { return mbr(nullptr, s, n, st, true); }
static CDECL TT_NOSP size_t tt_wcrtomb(char *d, WCHAR c, void *st)
{
    if (st) *(uint32_t *)st = 0;
    char tmp[4];
    int r = wctomb_l(d ? d : tmp, c, nullptr, false);
    if (r < 0) { if (d) d[0] = '?'; return (size_t)-1; }
    return (size_t)r;
}
static CDECL TT_NOSP size_t ucrt_wcrtomb(char *d, WCHAR c, void *st) { if (st) *(uint32_t *)st = 0; if (!d) return 1; return (size_t)wctomb_l(d, c, nullptr, true); }
template <bool U> static CDECL TT_NOSP int mblen_(const char *s, size_t n) { return mbtowc_l_<U>(NULL, s, n, nullptr); }
/* the _l variants take the locale's encoding. mbtowc: count 0 is 0, as the UCRT (bug: -1) */
template <bool U> static CDECL TT_NOSP int mbtowc_l_(WCHAR *d, const char *s, size_t n, void *loc)
{
    if (!s || !n) return 0;
    unsigned cp = ctype_cp_ms(loc, U);
    if (cp == 65001) return utf8_mbtowc(d, s, n);
    if (!cp) { if (d) wr16(d, (unsigned char)*s); return *s ? 1 : 0; }   /* the "C" locale */
    if (const cp_table *t = tt_cp_find(cp)) {
        uint32_t p = 0;
        size_t r = table_mbr(t, d, s, n, &p, true);
        if (r >= (size_t)-2) { set_errno_ms(42); return -1; }
        return (int)r;
    }
    if (d) wr16(d, (unsigned char)*s);
    return *s ? 1 : 0;
}
template <bool U> static CDECL TT_NOSP int mblen_l_(const char *s, size_t n, void *loc) { return mbtowc_l_<U>(NULL, s, n, loc); }
template <bool U> static CDECL TT_NOSP size_t mbstowcs_l_(WCHAR *d, const char *s, size_t n, void *loc) { return mbs_to_wcs<CRT_SHARED, U>(d, s, n, loc); }
static CDECL TT_NOSP size_t tt__wcstombs_l(char *d, const WCHAR *s, size_t n, void *loc) { return wcs_to_mbs<CRT_SHARED>(d, s, n, loc, false, false); }
static CDECL TT_NOSP size_t ucrt__wcstombs_l(char *d, const WCHAR *s, size_t n, void *loc) { return wcs_to_mbs<CRT_SHARED>(d, s, n, loc, true, true); }
template <bool U> static CDECL TT_NOSP int wctomb_l_(char *d, WCHAR c, void *loc) { return wctomb_l(d, c, loc, U); }
/* mbsrtowcs/wcsrtombs (UTF-8): with a destination, as many whole characters as fit; *s then points
 * at the first one not converted, or is NULL once the terminator was stored. No source is an invalid
 * parameter (EINVAL, -1). (bug: *s was always set to NULL, and a NULL s was dereferenced) */
static CDECL TT_NOSP size_t mbsrtowcs_impl(WCHAR *d, const char **s, size_t n, void *st, bool ucrt, crt_dll dll = CRT_SHARED)
{
    if (__builtin_expect(!s || !*s, 0)) return mb_invalid_ms(s ? CRT_SHARED : dll);   /* (no recording of a NULL *s) */
    unsigned cp = ctype_cp_ms(nullptr, ucrt);
    if (!d) return mbs_to_wcs_core(nullptr, *s, 0, cp, nullptr, ucrt, nullptr);
    uint32_t local_st = 0;
    uint32_t *stp = st ? (uint32_t *)st : &local_st;
    return mbs_to_wcs_core(d, *s, n, cp, s, ucrt, stp);
}
static CDECL TT_NOSP size_t tt_mbsrtowcs(WCHAR *d, const char **s, size_t n, void *st) { return mbsrtowcs_impl(d, s, n, st, false, CRT_MSVCRT); }
template <crt_dll D> static CDECL TT_NOSP size_t ucrt_mbsrtowcs(WCHAR *d, const char **s, size_t n, void *st) { return mbsrtowcs_impl(d, s, n, st, true, D); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP size_t tt_wcsrtombs(char *d, const WCHAR **s, size_t n, void *st)
{
    if (__builtin_expect(!s, 0)) return mb_refuse_ms<D>();
    if (__builtin_expect(!*s, 0)) return mb_refuse_ms<CRT_SHARED>();   /* no recording */
    if (st) *(uint32_t *)st = 0;
    unsigned cp = ctype_cp_ms(nullptr, U);
    return wcs_to_mbs_core(d, *s, d ? n : 0, cp, true, d ? s : nullptr);
}
/* btowc/wctob: a single-byte character of the locale's encoding (MSVC btowc masks to low byte except EOF; msvcrt wctob sign-extends) */
template <bool U> static CDECL TT_NOSP WCHAR btowc_(int c)
{
    if (c == -1) return 0xFFFF;
    unsigned char b = (unsigned char)c;
    if (!b) return 0;
    unsigned cp = ctype_cp_ms(nullptr, U);
    if (cp == 65001) return b < 0x80 ? (WCHAR)b : 0xFFFF;
    const cp_table *t = cp ? tt_cp_find(cp) : nullptr;
    if (!t) return (WCHAR)b;
    if (t->ascii && b < 0x80) return (WCHAR)b;
    if (t->maxchar == 2 && tt_cp_lead(t, b)) return 0xFFFF;
    char ch = (char)b;
    WCHAR w = 0;
    return tt_cp_mbstowcs(t, 8 /* MB_ERR_INVALID_CHARS */, &ch, 1, &w, 1) == 1 ? w : 0xFFFF;
}
static CDECL TT_NOSP int tt_wctob(WCHAR c) { char b[4]; return wc_encode_ms(ctype_cp_ms(nullptr, false), c, b) == 1 ? (int)(signed char)b[0] : -1; }
static CDECL TT_NOSP int ucrt_wctob(WCHAR c) { char b[4]; return wc_encode_ms(ctype_cp_ms(nullptr, true), c, b) == 1 ? (unsigned char)b[0] : -1; }

template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP int tt__wctomb_s_l(int *ret, char *dst, size_t size, WCHAR wc, void *loc)
{
    if (ret) *ret = -1;
    if (!dst && D != CRT_SHARED) { if (ret) *ret = !size; return 0; }   /* (sweep324 p3.wctomb_s NULL5, NULL0; _wctomb_s_l was not asked about) */
    if (!dst && size) return mb_einval_ret_ms(EINVAL);
    if (!dst) { if (ret) *ret = 0; return 0; }
    if (size > INT_MAX) return mb_einval_ret_ms(EINVAL);
    char b[4];
    int k = wc_encode_ms(ctype_cp_ms(loc, U), wc, b);
    if (k < 0) return wctomb_s_eilseq_ms(dst, size, D != CRT_SHARED);
    if ((size_t)k > size) return (int)sec_einval_ms<D>(ERANGE);
    copy_small_4(dst, b, (size_t)k);
    if (ret) *ret = k;
    return 0;
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL TT_NOSP int tt_wctomb_s(int *ret, char *dst, size_t size, WCHAR wc) { return tt__wctomb_s_l<D, U>(ret, dst, size, wc, nullptr); }
static CDECL TT_NOSP int mbsrtowcs_s_impl(size_t *ret, WCHAR *dst, size_t size, const char **src, size_t count, void *st, bool ucrt)
{
    if (ret) *ret = (size_t)-1;
    if ((!dst && size) || (dst && !size) || !src || !*src) {
        if (dst && size) wr16(dst, 0);
        return mb_einval_ret_ms(EINVAL);
    }
    if (!dst) {
        size_t need = mbsrtowcs_impl(nullptr, src, 0, st, ucrt);
        if (need == (size_t)-1) return get_errno_ms();
        if (ret) *ret = need + 1;
        return 0;
    }
    bool trunc = (count == (size_t)-1);
    size_t max_chars = trunc ? (size_t)(size - 1) : (count < size ? count : size);
    const char *orig = *src;
    size_t n = mbsrtowcs_impl(dst, src, max_chars, st, ucrt);
    if (n == (size_t)-1) { wr16(dst, 0); return get_errno_ms(); }
    if (*src == nullptr) {
        /* NUL already written at dst[n] */
        if (ret) *ret = n + 1;
        return 0;
    }
    if (**src == 0 && n < size) {
        wr16(dst + n, 0);
        *src = nullptr;
        if (ret) *ret = n + 1;
        return 0;
    }
    if (trunc) {
        wr16(dst + n, 0);
        if (ret) *ret = n + 1;
        return 80 /* STRUNCATE */;
    }
    if (count < size) {
        wr16(dst + n, 0);
        if (ret) *ret = n + 1;
        return 0;
    }
    /* msvcrt.dll clears dst[0], keeps *src advanced, sets *ret = n+1 and returns 0 when filled without NUL */
    if (!ucrt) {
        wr16(dst, 0);
        if (ret) *ret = n + 1;
        return 0;
    }
    /* UCRT: destination buffer too small -> rewind *src, clear dst[0], *ret = 0, ERANGE */
    *src = orig;
    wr16(dst, 0);
    if (ret) *ret = 0;
    return mb_einval_ret_ms(ERANGE);
}
static CDECL TT_NOSP int tt_mbsrtowcs_s(size_t *ret, WCHAR *dst, size_t size, const char **src, size_t count, void *st) { return mbsrtowcs_s_impl(ret, dst, size, src, count, st, false); }
static CDECL TT_NOSP int ucrt_mbsrtowcs_s(size_t *ret, WCHAR *dst, size_t size, const char **src, size_t count, void *st) { return mbsrtowcs_s_impl(ret, dst, size, src, count, st, true); }
template <bool U> static CDECL TT_NOSP int wcsrtombs_s_(size_t *ret, char *dst, size_t size, const WCHAR **src, size_t count, void *st)
{
    if (ret) *ret = (size_t)-1;
    if ((!dst && size) || (dst && !size) || !src || !*src) {
        if (dst && size) dst[0] = 0;
        return mb_einval_ret_ms(EINVAL);
    }
    if (!dst) {
        size_t need = tt_wcsrtombs<CRT_SHARED, U>(nullptr, src, 0, st);
        if (need == (size_t)-1) return get_errno_ms();
        if (ret) *ret = need + 1;
        return 0;
    }
    bool trunc = (count == (size_t)-1);
    size_t max_bytes = trunc ? (size - 1) : (count < size ? count : size);
    const WCHAR *orig = *src;
    size_t n = tt_wcsrtombs<CRT_SHARED, U>(dst, src, max_bytes, st);
    if (n == (size_t)-1) { dst[0] = 0; return get_errno_ms(); }
    if (*src == nullptr) {
        if (ret) *ret = n + 1;
        return 0;
    }
    if (rd16(*src) == 0 && n < size) {
        dst[n] = 0;
        *src = nullptr;
        if (ret) *ret = n + 1;
        return 0;
    }
    if (trunc) {
        dst[n] = 0;
        if (ret) *ret = n + 1;
        return 80 /* STRUNCATE */;
    }
    if (count < size) {
        dst[n] = 0;
        if (ret) *ret = n + 1;
        return 0;
    }
    *src = orig;
    dst[0] = 0;
    if (ret) *ret = 0;
    return mb_einval_ret_ms(ERANGE);
}

TT_EXPORTS("msvcrt", crt_str, TT_MSVCRT(wcsncat_s), TT_X(__p__pctype), TT_X(__p__pwctype), TT_X(__pwctype_func),
#ifdef __x86_64__
    { "_ctype", (void *)ctype_tab }, { "_wctype", (void *)wctype_tab },
#endif
    TT_MSVCRT(memcpy_s), TT_MSVCRT(memmove_s), TT_X(strlen), TT_X(strnlen),
    TT_X(strcmp), TT_X(strncmp), TT_MSVCRT(_stricmp), TT_MSVCRT(_strnicmp), { "_stricmp_l", (void *)tt__stricmp_l<CRT_SHARED> }, { "_strnicmp_l", (void *)tt__strnicmp_l<CRT_SHARED> }, { "_strcmpi", (void *)tt__stricmp<CRT_SHARED> },
    { "stricmp", (void *)tt__stricmp<CRT_SHARED> }, { "strcasecmp", (void *)tt__stricmp<CRT_SHARED> }, { "strncasecmp", (void *)tt__strnicmp<CRT_SHARED> }, TT_X(strcpy), TT_X(strncpy),
    TT_X(strcat), TT_X(strncat), TT_MSVCRT(strcpy_s), TT_MSVCRT(strcat_s), TT_MSVCRT(strncpy_s), TT_MSVCRT(strncat_s), TT_X(strchr), TT_X(strrchr), TT_X(strstr),
    TT_X(strpbrk), TT_X(strspn), TT_X(strcspn), TT_X(strtok), { "strtok_s", (void *)tt_strtok_s<CRT_MSVCRT> }, TT_X(_strdup), { "strdup", (void *)tt__strdup }, { "_strlwr", (void *)strlwr_<false> },
    { "_strupr", (void *)strupr_<false> }, TT_MSVCRT(_strlwr_s), TT_MSVCRT(_strupr_s), { "_strlwr_s_l", (void *)strlwr_s_l_<false> }, { "_strupr_s_l", (void *)strupr_s_l_<false> }, { "_strlwr_l", (void *)strlwr_l_<false> }, { "_strupr_l", (void *)strupr_l_<false> }, TT_X(_strrev),
    TT_X(strerror), TT_MSVCRT(strerror_s), TT_X(_strerror), { "tolower", (void *)tolower_<false> }, { "toupper", (void *)toupper_<false> }, TT_X(_tolower), TT_X(_toupper),
    { "isalpha", (void *)isalpha_<false> }, { "isdigit", (void *)isdigit_<false> }, { "isalnum", (void *)isalnum_<false> },
    { "isspace", (void *)isspace_<false> }, { "isupper", (void *)isupper_<false> }, { "islower", (void *)islower_<false> }, { "isxdigit", (void *)isxdigit_<false> },
    { "ispunct", (void *)ispunct_<false> }, { "_ispunct_l", (void *)ispunct_l_<false> }, { "isprint", (void *)isprint_<false> }, { "isgraph", (void *)isgraph_<false> },
    { "iscntrl", (void *)iscntrl_<false> }, { "isblank", (void *)isblank_<false> }, { "_isblank_l", (void *)isblank_l_<false> },
    { "_isctype", (void *)isctype_<false> }, { "strtol", (void *)msvcrt_strtol }, { "strtoul", (void *)msvcrt_strtoul }, { "_strtoi64", (void *)strtoi64_<CRT_MSVCRT> }, { "_strtoui64", (void *)strtoui64_<CRT_MSVCRT> }, TT_X(strtoll), TT_X(strtoull), TT_X(atoi), { "atol", (void *)tt_atoi },
    TT_X(atoll), TT_X(_atoi64), TT_X(abs), TT_X(labs), TT_X(llabs), TT_X(_abs64), TT_X(div), TT_X(ldiv), TT_X(srand), TT_X(rand), TT_MSVCRT(rand_s),
    { "_isctype_l", (void *)isctype_l_<false> }, TT_MSVCRT(getenv), TT_MSVCRT(getenv_s), { "_dupenv_s", (void *)tt__dupenv_s<CRT_SHARED> }, TT_MSVCRT(_wgetenv_s), TT_X(_wdupenv_s), TT_MSVCRT(_wputenv), TT_MSVCRT(_wputenv_s), TT_X(_wgetenv), TT_MSVCRT(_putenv), TT_MSVCRT(_putenv_s), TT_X(qsort), TT_X(qsort_s), { "bsearch", (void *)bsearch_<CRT_MSVCRT> },
    { "wcslen", (void *)tt_crt_wcslen }, TT_X(wcsnlen), TT_X(wcscmp), TT_X(wcsncmp), { "_wcsicmp", (void *)wcsicmp_<CRT_MSVCRT> }, TT_X(_wcsnicmp), TT_X(wcscpy), TT_X(wcsncpy),
    TT_X(wcscat), TT_X(wcsncat), TT_MSVCRT(wcscpy_s), TT_MSVCRT(wcscat_s), TT_MSVCRT(wcsncpy_s), TT_X(wcschr), TT_X(wcsrchr), TT_X(wcsstr), TT_X(wcspbrk),
    TT_X(wcsspn), TT_X(wcscspn), TT_X(_wcsdup), TT_X(wcstok), { "wcstok_s", (void *)tt_wcstok_s<CRT_MSVCRT> }, TT_X(wmemcpy), TT_X(wmemmove), TT_X(wmemset), TT_X(wmemcmp),
    TT_X(wmemchr), TT_X(iswspace), TT_X(iswdigit), TT_X(iswalpha), TT_X(iswalnum), TT_X(iswupper), TT_X(iswlower), TT_X(iswxdigit), TT_X(iswpunct),
    TT_X(iswprint), TT_X(iswgraph), TT_X(iswcntrl), TT_X(iswblank), TT_X(_iswblank_l), TT_X(__iswcsym), TT_X(__iswcsymf), TT_X(wctrans), { "towctrans", (void *)towctrans_<false> }, TT_X(iswascii), TT_X(__isascii), { "isascii", (void *)tt___isascii },
    TT_X(iswctype), TT_X(is_wctype), TT_X(wctype), { "wcstol", (void *)wcstol_<CRT_MSVCRT> }, { "wcstoul", (void *)wcstoul_<CRT_MSVCRT> }, { "_wcstoi64", (void *)wcstoi64_<CRT_MSVCRT> }, TT_X(_wtoi), TT_X(_wtol), { "wcstombs", (void *)msvcrt_wcstombs },
    { "mbstowcs", (void *)mbstowcs_<CRT_MSVCRT> }, TT_X(mbtowc), { "_mbtowc_l", (void *)mbtowc_l_<false> }, { "_mblen_l", (void *)mblen_l_<false> }, { "_mbstowcs_l", (void *)mbstowcs_l_<false> }, TT_X(_wcstombs_l), { "_wctomb_l", (void *)wctomb_l_<false> }, TT_X(wctomb), TT_MSVCRT(wctomb_s), { "_wctomb_s_l", (void *)tt__wctomb_s_l<CRT_SHARED, false> }, TT_X(mbrtowc),
    TT_X(wcrtomb), TT_X(mbrlen), { "mblen", (void *)mblen_<false> }, TT_X(mbsrtowcs), TT_X(mbsrtowcs_s), TT_MSVCRT(wcsrtombs), { "wcsrtombs_s", (void *)wcsrtombs_s_<false> }, { "btowc", (void *)btowc_<false> }, TT_X(wctob))

TT_EXPORTS("msvcrt", crt_conv_more_str, TT_X(_wcstoui64), { "wcstoull", (void *)tt__wcstoui64 }, { "wcstoll", (void *)tt__wcstoi64 }, TT_X(_wtoi64),
    TT_X(_wtoi64_l), TT_X(_wtoi_l), TT_X(_wtol_l), TT_X(_wtoll), TT_X(_wtoll_l), TT_X(_atoi_l), { "_atol_l", (void *)tt__atoi_l })
TT_EXPORTS("ucrtbase", ucrt_str, { "strtok_s", (void *)tt_strtok_s<CRT_UCRT> }, { "wcstok_s", (void *)tt_wcstok_s<CRT_UCRT> }, { "strtol", (void *)end_strtol }, { "strerror", (void *)ucrt_strerror }, { "strerror_s", (void *)ucrt_strerror_s<CRT_UCRT> },
    { "_strerror", (void *)ucrt__strerror }, { "wcstok", (void *)ucrt_wcstok },
    { "_stricmp_l", (void *)tt__stricmp_l<CRT_SHARED, true> }, { "_strnicmp_l", (void *)tt__strnicmp_l<CRT_SHARED, true> },
    { "_strcmpi", (void *)tt__stricmp<CRT_SHARED, true> }, { "stricmp", (void *)tt__stricmp<CRT_SHARED, true> },
    { "tolower", (void *)tolower_<true> }, { "toupper", (void *)toupper_<true> },
    { "isalpha", (void *)isalpha_<true> }, { "isdigit", (void *)isdigit_<true> }, { "isalnum", (void *)isalnum_<true> },
    { "isspace", (void *)isspace_<true> }, { "isupper", (void *)isupper_<true> }, { "islower", (void *)islower_<true> },
    { "isxdigit", (void *)isxdigit_<true> }, { "ispunct", (void *)ispunct_<true> }, { "isprint", (void *)isprint_<true> },
    { "isgraph", (void *)isgraph_<true> }, { "iscntrl", (void *)iscntrl_<true> }, { "isblank", (void *)isblank_<true> },
    { "_isctype", (void *)isctype_<true> }, { "_isctype_l", (void *)isctype_l_<true> },
    { "_ispunct_l", (void *)ispunct_l_<true> }, { "_isblank_l", (void *)isblank_l_<true> }, { "towctrans", (void *)towctrans_<true> },
    { "_strlwr", (void *)strlwr_<true> }, { "_strupr", (void *)strupr_<true> },
    { "_strlwr_l", (void *)strlwr_l_<true> }, { "_strupr_l", (void *)strupr_l_<true> },
    { "_strlwr_s_l", (void *)strlwr_s_l_<true> }, { "_strupr_s_l", (void *)strupr_s_l_<true> },
    { "mbtowc", (void *)ucrt_mbtowc }, { "_mbtowc_l", (void *)mbtowc_l_<true> },
    { "mblen", (void *)mblen_<true> }, { "_mblen_l", (void *)mblen_l_<true> },
    { "_mbstowcs_l", (void *)mbstowcs_l_<true> }, { "wctomb", (void *)ucrt_wctomb }, { "_wctomb_l", (void *)wctomb_l_<true> },
    { "_wctomb_s_l", (void *)tt__wctomb_s_l<CRT_SHARED, true> },
    { "mbrtowc", (void *)ucrt_mbrtowc }, { "mbrlen", (void *)ucrt_mbrlen }, { "wcrtomb", (void *)ucrt_wcrtomb },
    { "mbsrtowcs", (void *)ucrt_mbsrtowcs<CRT_UCRT> }, { "mbsrtowcs_s", (void *)ucrt_mbsrtowcs_s },
    { "wcsrtombs_s", (void *)wcsrtombs_s_<true> }, { "btowc", (void *)btowc_<true> }, { "wctob", (void *)ucrt_wctob },
    { "wcstombs", (void *)ucrt_wcstombs<CRT_UCRT> }, { "_wcstombs_l", (void *)ucrt__wcstombs_l })
/* ends a program without a handler where Windows was recorded doing so */
TT_EXPORTS("ucrtbase", ucrt_str_end,
    TT_UCRT(wcsncat_s), TT_UCRT(memcpy_s), TT_UCRT(memmove_s), TT_UCRT(_stricmp), TT_UCRT(_strnicmp), TT_UCRT(strcpy_s), TT_UCRT(strcat_s),
    TT_UCRT(strncpy_s), TT_UCRT(strncat_s), TT_UCRT(_strlwr_s), TT_UCRT(_strupr_s), TT_UCRT(rand_s), TT_UCRT(getenv), TT_UCRT(getenv_s),
    TT_UCRT(_wgetenv_s), TT_UCRT(_wputenv), TT_UCRT(_wputenv_s), TT_UCRT(_putenv), TT_UCRT(_putenv_s), TT_UCRT(wcscpy_s), TT_UCRT(wcscat_s),
    TT_UCRT(wcsncpy_s), TT_UCRT(wctomb_s),
    { "_wcsicmp", (void *)wcsicmp_<CRT_UCRT> }, { "_strtoi64", (void *)strtoi64_<CRT_UCRT> }, { "wcstol", (void *)wcstol_<CRT_UCRT> }, { "strtoul", (void *)end_strtoul },
    { "atoi", (void *)end_atoi }, { "_atoi64", (void *)end_atoi64 }, { "_wtoi", (void *)end_wtoi }, { "mbstowcs", (void *)mbstowcs_<CRT_UCRT> },
    { "qsort", (void *)ucrt_qsort<CRT_UCRT> }, { "bsearch", (void *)bsearch_<CRT_UCRT> }, { "qsort_s", (void *)ucrt_qsort_s<CRT_UCRT> }, TT_UCRT(_dupenv_s), TT_UCRT(wcsrtombs),
    { "atol", (void *)end_atoi }, { "_wtol", (void *)end_wtoi }, { "_wtoi64", (void *)end_wtoi64 }, { "_strtoui64", (void *)strtoui64_<CRT_UCRT> },
    { "wcstoul", (void *)wcstoul_<CRT_UCRT> }, { "_wcstoi64", (void *)wcstoi64_<CRT_UCRT> },
    /* the "_o_" names: no recording, so the handler and never the end; but for the calls of sweep368 */
    { "_o_strtok_s", (void *)tt_strtok_s<CRT_SHARED> }, { "_o_wcstok_s", (void *)tt_wcstok_s<CRT_SHARED> }, { "_o_strerror_s", (void *)ucrt_strerror_s<CRT_SHARED> },
    { "_o_wcstombs", (void *)ucrt_wcstombs<CRT_SHARED> }, { "_o_mbstowcs", (void *)mbstowcs_<CRT_SHARED, true> }, { "_o_mbsrtowcs", (void *)ucrt_mbsrtowcs<CRT_SHARED> },
    { "_o__wcsicmp", (void *)wcsicmp_<CRT_SHARED> }, { "_o_qsort_s", (void *)ucrt_qsort_s<CRT_SHARED> }, { "_o_bsearch", (void *)bsearch_<CRT_SHARED> },
    { "_o_strtoul", (void *)strtou_o<ULONG, uint32_t, char> }, { "_o__strtoi64", (void *)strtoi64_<CRT_SHARED> },
    { "_o__strtoui64", (void *)strtou_o<uint64_t, uint64_t, char> }, { "_o_wcstol", (void *)wcstol_<CRT_SHARED> }, { "_o_wcstoul", (void *)strtou_o<ULONG, uint32_t, WCHAR> },
    { "_o__wcstoi64", (void *)wcstoi64_<CRT_SHARED> }, { "_o_atoi", (void *)ato_o<int, int32_t, char> }, { "_o_atol", (void *)ato_o<int, int32_t, char> },
    { "_o__atoi64", (void *)ato_o<int64_t, int64_t, char> }, { "_o__wtoi", (void *)ato_o<int, int32_t, WCHAR> }, { "_o__wtol", (void *)ato_o<int, int32_t, WCHAR> },
    { "_o__wtoi64", (void *)ato_o<int64_t, int64_t, WCHAR> },
    TT_O(wcsncat_s), TT_O(memcpy_s), { "_o__stricmp", (void *)tt__stricmp<CRT_SHARED, true> }, { "_o__strnicmp", (void *)tt__strnicmp<CRT_SHARED, true> }, TT_O(strcpy_s), TT_O(strncpy_s),
    TT_O(strncat_s), { "_o__strlwr_s", (void *)tt__strlwr_s<CRT_SHARED, true> }, { "_o__strupr_s", (void *)tt__strupr_s<CRT_SHARED, true> }, TT_O(rand_s), TT_O(getenv_s), TT_O(_wgetenv_s), TT_O(_wputenv), TT_O(_wputenv_s),
    { "_o__putenv", (void *)tt__putenv<CRT_SHARED, true> }, { "_o__putenv_s", (void *)tt__putenv_s<CRT_SHARED, true> }, TT_O(wcscpy_s), TT_O(wcscat_s), TT_O(wcsncpy_s), { "_o_wctomb_s", (void *)tt_wctomb_s<CRT_SHARED, true> }, TT_O(_dupenv_s), { "_o_wcsrtombs", (void *)tt_wcsrtombs<CRT_SHARED, true> })
TT_EXPORTS("ntdll", ntdll_str_conv,
    { "wcstol", (void *)ntdll_wcstol }, { "wcstoul", (void *)ntdll_wcstoul },
    { "_wcstoi64", (void *)ntdll__wcstoi64 }, { "_wcstoui64", (void *)ntdll__wcstoui64 },
    { "_wtoi", (void *)ntdll__wtoi }, { "_wtol", (void *)ntdll__wtol }, { "_wtoi64", (void *)ntdll__wtoi64 })

#ifndef __x86_64__
static tt_export crt_str_data_exp[2];
static tt_export_table crt_str_data_tab = { "msvcrt", crt_str_data_exp, 2, NULL };
__attribute__((constructor)) static void crt_str_data_init(void)
{
    CrtStrLowData *d = crt_str_low();
    if (!d) return;
    crt_str_data_exp[0] = { "_ctype",  (void *)(d->ctype_all + 127) };
    crt_str_data_exp[1] = { "_wctype", (void *)d->wctype_tab };
    tt_register_exports(&crt_str_data_tab);
}
#endif
