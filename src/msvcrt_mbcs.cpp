/*
 * The C runtime's multibyte code page (_setmbcp/_getmbcp, _mbctype) and the _mbs, _mbc and _ismb
 * functions that follow it, as msvcrt.dll does: the code page starts as the ANSI page (UTF-8 under
 * Titania, which the _mbs functions treat as single-byte, as Windows does); a program that sets a
 * double-byte page (932 Shift-JIS, 936 GBK, 949 UHC, 950 Big5, 1361 Johab) gets its lead/trail byte
 * ranges, so strings step, compare, search and convert by whole characters. Code page 932 also has
 * the JIS/kana/full-width conversions and classes. The _l forms use the same global page (Titania's
 * locales do not carry one).
 */
#include "titania.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "crt_refuse.h"
#include "crt_locale.h"
#include "nls.h"
#include "codepage.h"
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include "util/measured_copy.h"
#define MBCS_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

namespace {
constexpr int ENOMEM_ = 12, EINVAL_ = 22, ERANGE_ = 34, EILSEQ_ = 42;
constexpr unsigned char M_MS = 0x01, M_MP = 0x02, M_M1 = 0x04, M_M2 = 0x08, M_SBUP = 0x10, M_SBLOW = 0x20;
constexpr int MBC_SINGLE = 0, MBC_LEAD = 1, MBC_TRAIL = 2, MBC_ILLEGAL = -1;

struct dbcs_t { int cp; unsigned char lead[8], trail[8]; };
const dbcs_t dbcs_pages[] = {
    { 932, { 0x81, 0x9f, 0xe0, 0xfc }, { 0x40, 0x7e, 0x80, 0xfc } },
    { 936, { 0x81, 0xfe }, { 0x40, 0xfe } },
    { 949, { 0x81, 0xfe }, { 0x41, 0xfe } },
    { 950, { 0x81, 0xfe }, { 0x40, 0x7e, 0xa1, 0xfe } },
    { 1361, { 0x81, 0xd3, 0xd8, 0xde, 0xe0, 0xf9 }, { 0x31, 0x7e, 0x81, 0xfe } },
};
}

extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
/* the table and the page; index 0 of _mbctype is for EOF */
extern "C" { unsigned char tt_crt_mbctype[257]; unsigned char tt_crt_mbcasemap[256]; }
#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct CrtMbcsLowData {
    unsigned char mbctype[257];
    unsigned char mbcasemap[256];
};
static CrtMbcsLowData *g_mbcs_low;
static CrtMbcsLowData *mbcs_low_data(void)
{
    CrtMbcsLowData *cur = __atomic_load_n(&g_mbcs_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<CrtMbcsLowData *>(tt_low_data_alloc(sizeof(CrtMbcsLowData), alignof(CrtMbcsLowData)));
    if (!p) return nullptr;
    memcpy(p->mbctype, tt_crt_mbctype, sizeof p->mbctype);
    memcpy(p->mbcasemap, tt_crt_mbcasemap, sizeof p->mbcasemap);
    CrtMbcsLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_mbcs_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif
namespace {
/* Immutable per-codepage snapshot published via atomic release/acquire so lockless readers
 * never observe torn tables or mismatched cp/dbcs flags against concurrent _setmbcp(). */
struct mb_snapshot {
    unsigned char mbctype[257];
    unsigned char mbcasemap[256];
    int cp;
    bool dbcs;
    mb_snapshot *next_cached;

    unsigned char ctype(unsigned c) const { return mbctype[(c & 0xff) + 1]; }
    bool lead(unsigned c) const { return (ctype(c) & M_M1) != 0; }
    bool trail(unsigned c) const { return (ctype(c) & M_M2) != 0; }
    bool is932() const { return cp == 932; }
};
const mb_snapshot mb_initial = {};
const mb_snapshot *mb_state = &mb_initial;
mb_snapshot *mb_cache = nullptr;
pthread_mutex_t mb_lock = PTHREAD_MUTEX_INITIALIZER;
template <crt_dll D = CRT_SHARED> WINAPI __attribute__((noinline, cold)) void *fail_null(int e) { crt_refuse<D>(e); return nullptr; }

const mb_snapshot *mb_cur(void) { return __atomic_load_n(&mb_state, __ATOMIC_ACQUIRE); }
mb_snapshot *find_cached_locked(int cp)
{
    for (mb_snapshot *p = mb_cache; p; p = p->next_cached)
        if (p->cp == cp) return p;
    return nullptr;
}

/* the code page's table: lead/trail ranges, and single-byte case for Latin-1 pages */
bool build_table(int cp)
{
    pthread_mutex_lock(&mb_lock);
    if (mb_snapshot *s = find_cached_locked(cp)) {
        if (mb_state != s) {
            memcpy(tt_crt_mbctype, s->mbctype, sizeof tt_crt_mbctype);
            memcpy(tt_crt_mbcasemap, s->mbcasemap, sizeof tt_crt_mbcasemap);
#ifndef __x86_64__
            if (CrtMbcsLowData *d = mbcs_low_data()) {
                memcpy(d->mbctype, s->mbctype, sizeof d->mbctype);
                memcpy(d->mbcasemap, s->mbcasemap, sizeof d->mbcasemap);
            }
#endif
            __atomic_store_n(&mb_state, s, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&mb_lock);
        return true;
    }
    pthread_mutex_unlock(&mb_lock);

    mb_snapshot *fresh = (mb_snapshot *)calloc(1, sizeof *fresh);
    if (!fresh) return false;
    unsigned char *t = fresh->mbctype, *cm = fresh->mbcasemap;
    const dbcs_t *d = nullptr;
    for (auto &p : dbcs_pages) if (p.cp == cp) d = &p;
    if (d) {
        for (int k = 0; k < 8 && d->lead[k]; k += 2) for (int c = d->lead[k]; c <= d->lead[k + 1]; c++) t[c + 1] |= M_M1;
        for (int k = 0; k < 8 && d->trail[k]; k += 2) for (int c = d->trail[k]; c <= d->trail[k + 1]; c++) t[c + 1] |= M_M2;
    }
    bool latin1 = cp == 1252 || cp == 28591;
    for (int c = 0; c < 256; c++) {
        if (t[c + 1] & M_M1) continue;
        bool up = (c >= 'A' && c <= 'Z') || (latin1 && c >= 0xC0 && c <= 0xDE && c != 0xD7);
        bool low = (c >= 'a' && c <= 'z') || (latin1 && c >= 0xE0 && c <= 0xFE && c != 0xF7);
        if (up) { t[c + 1] |= M_SBUP; cm[c] = (unsigned char)(c + 0x20); }
        else if (low) { t[c + 1] |= M_SBLOW; cm[c] = (unsigned char)(c - 0x20); }
    }
    if (cp == 1252) { t[0x8A + 1] |= M_SBUP; cm[0x8A] = 0x9A; t[0x9A + 1] |= M_SBLOW; cm[0x9A] = 0x8A;   /* Š š */
                      t[0x8C + 1] |= M_SBUP; cm[0x8C] = 0x9C; t[0x9C + 1] |= M_SBLOW; cm[0x9C] = 0x8C;   /* Œ œ */
                      t[0x8E + 1] |= M_SBUP; cm[0x8E] = 0x9E; t[0x9E + 1] |= M_SBLOW; cm[0x9E] = 0x8E;   /* Ž ž */
                      t[0x9F + 1] |= M_SBUP; cm[0x9F] = 0xFF; t[0xFF + 1] |= M_SBLOW; cm[0xFF] = 0x9F; } /* Ÿ ÿ */
    if (cp == 932) {
        for (int c = 0xA1; c <= 0xA5; c++) t[c + 1] |= M_MP;   /* half-width kana punctuation */
        for (int c = 0xA6; c <= 0xDF; c++) t[c + 1] |= M_MS;   /* half-width katakana */
    }
    fresh->cp = cp;
    fresh->dbcs = d != nullptr;

    mb_snapshot *discard = nullptr;
    pthread_mutex_lock(&mb_lock);
    mb_snapshot *s = find_cached_locked(cp);
    if (s) {
        discard = fresh;
    } else {
        fresh->next_cached = mb_cache;
        mb_cache = fresh;
        s = fresh;
    }
    if (mb_state != s) {
        memcpy(tt_crt_mbctype, s->mbctype, sizeof tt_crt_mbctype);
        memcpy(tt_crt_mbcasemap, s->mbcasemap, sizeof tt_crt_mbcasemap);
#ifndef __x86_64__
        if (CrtMbcsLowData *d = mbcs_low_data()) {
            memcpy(d->mbctype, s->mbctype, sizeof d->mbctype);
            memcpy(d->mbcasemap, s->mbcasemap, sizeof d->mbcasemap);
        }
#endif
        __atomic_store_n(&mb_state, s, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&mb_lock);
    if (discard) free(discard);
    return true;
}
UINT acp(void) { static void *slot; return ((UINT (WINAPI *)(void))tt_cached_builtin(&slot, "kernel32", "GetACP"))(); }
UINT oemcp(void) { static void *slot; return ((UINT (WINAPI *)(void))tt_cached_builtin(&slot, "kernel32", "GetOEMCP"))(); }
BOOL valid_cp(UINT cp) { static void *slot; return ((BOOL (WINAPI *)(UINT))tt_cached_builtin(&slot, "kernel32", "IsValidCodePage"))(cp); }
/* the startup page is the ANSI page: UTF-8 until kernel32 knows the process's code pages, then
 * tt_crt_mbcs_startup, before any program code reads _mbctype */
__attribute__((constructor)) void mb_startup(void) { build_table(65001); }
}
void tt_crt_mbcs_startup(void)
{
    build_table(acp());
    extern void tt_crt_locale_startup(void);
    tt_crt_locale_startup();
}

/* a lead byte of a double-byte code page (mbrlen in such a locale, src/msvcrt_str.cpp) */
extern "C" bool tt_crt_cp_lead(unsigned cp, unsigned char c)
{
    for (auto &p : dbcs_pages)
        if (p.cp == (int)cp) {
            for (int k = 0; k < 8 && p.lead[k]; k += 2) if (c >= p.lead[k] && c <= p.lead[k + 1]) return true;
            return false;
        }
    return false;
}

/* ---- the code page */
static CDECL int tt__setmbcp(int cp)
{
    switch (cp) {
    case -3: cp = (int)acp(); break;          /* _MB_CP_ANSI */
    case -2: cp = (int)oemcp(); break;        /* _MB_CP_OEM */
    case -4: cp = (int)acp(); break;          /* _MB_CP_LOCALE: the locale's page (Titania's locales use the ANSI page) */
    case 0: break;                            /* _MB_CP_SBCS: ASCII only, _getmbcp says 0 */
    default:
        if (cp < 0 || !valid_cp((UINT)cp)) { bool known = false; for (auto &p : dbcs_pages) if (p.cp == cp) known = true; if (!known) { errno = EINVAL_; return -1; } }
    }
    if (!build_table(cp)) { errno = ENOMEM_; return -1; }
    return 0;
}
static CDECL int tt__getmbcp(void) { return mb_cur()->cp; }
#ifdef __x86_64__
static CDECL unsigned char *tt___p__mbctype(void) { return tt_crt_mbctype; }
static CDECL unsigned char *tt___p__mbcasemap(void) { return tt_crt_mbcasemap; }
#else
static CDECL unsigned char *tt___p__mbctype(void) { CrtMbcsLowData *d = mbcs_low_data(); return d ? d->mbctype : nullptr; }
static CDECL unsigned char *tt___p__mbcasemap(void) { CrtMbcsLowData *d = mbcs_low_data(); return d ? d->mbcasemap : nullptr; }
#endif

/* ---- byte classes */
static CDECL int tt__ismbblead(unsigned c) { return mb_cur()->lead(c) ? 1 : 0; }
extern "C" bool tt_crt_mb_lead(unsigned char c) { return mb_cur()->lead(c); }
static CDECL int tt__ismbbtrail(unsigned c) { return mb_cur()->trail(c) ? 1 : 0; }
static CDECL int tt__ismbblead_l(unsigned c, void *) { return tt__ismbblead(c); }
static CDECL int tt__ismbbtrail_l(unsigned c, void *) { return tt__ismbbtrail(c); }
static CDECL int tt__ismbbkana(unsigned c) { const mb_snapshot *mb = mb_cur(); return mb->is932() && (mb->ctype(c) & (M_MS | M_MP)) ? 1 : 0; }
static CDECL int tt__ismbbkana_l(unsigned c, void *) { return tt__ismbbkana(c); }
/* isleadbyte follows the locale's LC_CTYPE code page (DBCS lead byte -> _LEADBYTE = 0x8000);
 * accept signed char values (-128..255) except EOF (-1), matching Windows UCRT/Wine */
template <bool U = false> static CDECL int tt__isleadbyte_l(int c, void *loc)
{
    if (c == -1 || c < -128 || c > 255) return 0;
    unsigned cp = crt_ctype_cp(loc, U);
    return tt_crt_cp_lead(cp, (unsigned char)c) ? 0x8000 : 0;
}
template <bool U = false> static CDECL int tt_isleadbyte(int c) { return tt__isleadbyte_l<U>(c, nullptr); }
namespace {
int ismbslead_with(const mb_snapshot *mb, const unsigned char *str, const unsigned char *cur)
{
    if (!mb->dbcs) return 0;
    for (const unsigned char *p = str; p <= cur && *p; p++) { if (mb->lead(*p)) { if (p == cur) return -1; if (!*++p) break; } }
    return 0;
}
}
/* _ismbslead/_ismbstrail: is *cur a lead (trail) byte, scanning from str */
static CDECL int tt__ismbslead(const unsigned char *str, const unsigned char *cur)
{
    if (!str || !cur) { fail_null(EINVAL_); return 0; }
    return ismbslead_with(mb_cur(), str, cur);
}
static CDECL int tt__ismbstrail(const unsigned char *str, const unsigned char *cur)
{
    if (!str || !cur) { fail_null(EINVAL_); return 0; }
    const mb_snapshot *mb = mb_cur();
    if (!mb->dbcs) return 0;
    for (const unsigned char *p = str; p < cur && *p; p++) { if (mb->lead(*p)) { if (!*++p) break; if (p == cur) return -1; } }
    return 0;
}
static CDECL int tt__ismbslead_l(const unsigned char *s, const unsigned char *c, void *) { return tt__ismbslead(s, c); }
static CDECL int tt__ismbstrail_l(const unsigned char *s, const unsigned char *c, void *) { return tt__ismbstrail(s, c); }
/* _mbbtype: after a lead byte (type 1) a trail byte or illegal; else a lead byte, a single character
 * when the locale's isprint says printable, or illegal (bug: every byte from 0x20 but 0x7f was a
 * single character, also the ones the locale does not print) */
static CDECL int tt__mbbtype(unsigned char c, int type)
{
    const mb_snapshot *mb = mb_cur();
    if (type == 1) return mb->trail(c) ? MBC_TRAIL : MBC_ILLEGAL;
    if (mb->lead(c)) return MBC_LEAD;
    auto crt_isprint = (int (CDECL *)(int))MBCS_CACHED_BUILTIN("msvcrt", "isprint");
    return crt_isprint(c) ? MBC_SINGLE : MBC_ILLEGAL;
}
static CDECL int tt__mbbtype_l(unsigned char c, int type, void *) { return tt__mbbtype(c, type); }
/* _mbsbtype: the type of the byte at str[n], scanning from the start */
static CDECL int tt__mbsbtype(const unsigned char *str, size_t n)
{
    if (!str) { fail_null(EINVAL_); return MBC_ILLEGAL; }
    const mb_snapshot *mb = mb_cur();
    int t = MBC_SINGLE;
    for (size_t k = 0; k <= n; k++) {
        if (!str[k]) return MBC_ILLEGAL;
        t = (t == MBC_LEAD) ? (mb->trail(str[k]) ? MBC_TRAIL : MBC_ILLEGAL) : (mb->lead(str[k]) ? MBC_LEAD : MBC_SINGLE);
        if (t == MBC_ILLEGAL && k < n) t = MBC_SINGLE;
    }
    return t;
}
static CDECL int tt__mbsbtype_l(const unsigned char *s, size_t n, void *) { return tt__mbsbtype(s, n); }

/* ---- characters */
namespace {
unsigned next(const mb_snapshot *mb, const unsigned char *s, size_t *len)
{
    if (mb->lead(s[0]) && s[1]) { *len = 2; return (unsigned)s[0] << 8 | s[1]; }
    *len = 1;
    return s[0];
}
/* the 932 conversions between full-width and ASCII, hiragana and katakana, upper and lower case */
WINAPI TT_NOSP unsigned dbcs_case(const mb_snapshot *mb, unsigned c, bool upper)
{
    if (!mb->dbcs || c <= 0xff || c > 0xffff) return c;
    if (mb->is932()) {
        if (!upper) {
            if (c >= 0x8260 && c <= 0x8279) return c + 0x21;   /* Ａ..Ｚ -> ａ..ｚ */
            if (c >= 0x839F && c <= 0x83B6) return c + 0x20;   /* Greek */
            if (c >= 0x8440 && c <= 0x8460) return c + (c >= 0x844F ? 0x31 : 0x30);   /* Cyrillic */
        } else {
            if (c >= 0x8281 && c <= 0x829A) return c - 0x21;
            if (c >= 0x83BF && c <= 0x83D6) return c - 0x20;
            if (c >= 0x8470 && c <= 0x8491 && c != 0x847F) return c - (c >= 0x8480 ? 0x31 : 0x30);
        }
        return c;
    }
    char in[2] = { (char)(c >> 8), (char)c }, out[4];
    WCHAR w = 0, w2 = 0;
    if (tt_mb_to_utf16((UINT)mb->cp, in, 2, &w, 1) != 1) return c;
    tt_nls_case(nullptr, upper, &w, 1, &w2, 1);
    if (w2 == w) return c;
    if (tt_utf16_to_mb((UINT)mb->cp, &w2, 1, out, sizeof out) == 2)
        return ((unsigned)(unsigned char)out[0] << 8) | (unsigned char)out[1];
    return c;
}
unsigned to_lower(const mb_snapshot *mb, unsigned c) { if (c < 0x100) return (mb->ctype(c) & M_SBUP) ? mb->mbcasemap[c] : c; return dbcs_case(mb, c, false); }
unsigned to_upper(const mb_snapshot *mb, unsigned c) { if (c < 0x100) return (mb->ctype(c) & M_SBLOW) ? mb->mbcasemap[c] : c; return dbcs_case(mb, c, true); }
size_t put_char(unsigned char *d, unsigned c) { if (c > 0xff) { d[0] = (unsigned char)(c >> 8); d[1] = (unsigned char)c; return 2; } d[0] = (unsigned char)c; return 1; }
}
static CDECL unsigned tt__mbctolower(unsigned c) { return to_lower(mb_cur(), c); }
static CDECL unsigned tt__mbctoupper(unsigned c) { return to_upper(mb_cur(), c); }
static CDECL unsigned tt__mbctolower_l(unsigned c, void *) { return tt__mbctolower(c); }
static CDECL unsigned tt__mbctoupper_l(unsigned c, void *) { return tt__mbctoupper(c); }
static CDECL unsigned char *tt__mbsinc(const unsigned char *p)
{
    if (!p) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    if (mb->lead(*p++) && *p) p++;   /* a lead byte before the terminator does not take it along */
    return (unsigned char *)p;
}
static CDECL unsigned char *tt__mbsinc_l(const unsigned char *p, void *) { return tt__mbsinc(p); }
static CDECL size_t tt__mbsnbcnt(const unsigned char *s, size_t n);
/* _mbsninc: past n characters; a lead byte before the terminator stops it */
static CDECL unsigned char *tt__mbsninc(const unsigned char *p, size_t n)
{
    if (!p) return (unsigned char *)fail_null(EINVAL_);
    return (unsigned char *)p + tt__mbsnbcnt(p, n);
}
static CDECL unsigned char *tt__mbsninc_l(const unsigned char *p, size_t n, void *) { return tt__mbsninc(p, n); }
/* _mbsdec: the character before cur: the parity of the run of lead bytes before cur-1 (Win11 ucrtbase: "\xe3\x81\x82z"
 * in 949, cur at 'z' -> the 0x82, no "a lead byte at cur-1 is a trail byte" shortcut) */
static CDECL unsigned char *tt__mbsdec(const unsigned char *start, const unsigned char *cur)
{
    if (!start || !cur) return (unsigned char *)fail_null(EINVAL_);
    if (start >= cur) return nullptr;
    const mb_snapshot *mb = mb_cur();
    if (!mb->dbcs) return (unsigned char *)cur - 1;
    const unsigned char *p = cur - 1;
    while (--p >= start && mb->lead(*p)) {}
    return (unsigned char *)(cur - 1 - ((cur - p) & 1));
}
static CDECL unsigned char *tt__mbsdec_l(const unsigned char *s, const unsigned char *c, void *) { return tt__mbsdec(s, c); }
static CDECL unsigned tt__mbsnextc(const unsigned char *p)
{
    if (!p) { fail_null(EINVAL_); return 0; }
    size_t l;
    return next(mb_cur(), p, &l);
}
static CDECL unsigned tt__mbsnextc_l(const unsigned char *p, void *) { return tt__mbsnextc(p); }
static CDECL size_t tt__mbclen(const unsigned char *p) { if (!p) { fail_null(EINVAL_); return 0; } return mb_cur()->lead(p[0]) && p[1] ? 2 : 1; }
static CDECL size_t tt__mbclen_l(const unsigned char *p, void *) { return tt__mbclen(p); }
static CDECL void tt__mbccpy(unsigned char *d, const unsigned char *s)
{
    if (!d || !s) { fail_null(EINVAL_); return; }
    d[0] = s[0];
    if (mb_cur()->lead(s[0]) && s[1]) d[1] = s[1];
}
static CDECL void tt__mbccpy_l(unsigned char *d, const unsigned char *s, void *) { tt__mbccpy(d, s); }
static CDECL int tt__mbccpy_s(unsigned char *d, size_t n, int *copied, const unsigned char *s)
{
    if (copied) *copied = 0;
    if (!d || !n) { fail_null(EINVAL_); return EINVAL_; }
    if (!s) { *d = 0; fail_null(EINVAL_); return EINVAL_; }
    if (mb_cur()->lead(s[0])) {
        if (n < 2) { *d = 0; fail_null(ERANGE_); return ERANGE_; }
        if (!s[1]) { *d = 0; if (copied) *copied = 1; errno = EILSEQ_; return EILSEQ_; }   /* a lead byte without its trail */
        d[0] = s[0]; d[1] = s[1];
        if (copied) *copied = 2;
    } else { d[0] = s[0]; if (copied) *copied = 1; }
    return 0;
}
static CDECL int tt__mbccpy_s_l(unsigned char *d, size_t n, int *c, const unsigned char *s, void *) { return tt__mbccpy_s(d, n, c, s); }

/* ---- lengths and counts */
static CDECL size_t tt__mbslen(const unsigned char *s)
{
    if (!s) { fail_null(EINVAL_); return (size_t)-1; }
    const mb_snapshot *mb = mb_cur();
    size_t n = 0;
    for (; *s; n++, s++) if (mb->lead(*s) && !*++s) break;
    return n;
}
static CDECL size_t tt__mbslen_l(const unsigned char *s, void *) { return tt__mbslen(s); }
/* _mbsnlen: the characters before the terminator, or max when there is none in the first max bytes */
static CDECL size_t tt__mbsnlen(const unsigned char *s, size_t max)
{
    if (!s) { fail_null(EINVAL_); return (size_t)-1; }
    if (strnlen((const char *)s, max) == max) return max;
    return tt__mbslen(s);
}
static CDECL size_t tt__mbsnlen_l(const unsigned char *s, size_t m, void *) { return tt__mbsnlen(s, m); }
/* _mbsnbcnt: the bytes of the first n characters; _mbsnccnt: the characters in the first n bytes */
static CDECL size_t tt__mbsnbcnt(const unsigned char *s, size_t n)
{
    if (!s) { fail_null(EINVAL_); return 0; }
    const mb_snapshot *mb = mb_cur();
    const unsigned char *p = s;
    while (n-- && *p) { if (mb->lead(*p)) { if (!p[1]) break; p += 2; } else p++; }
    return (size_t)(p - s);
}
static CDECL size_t tt__mbsnbcnt_l(const unsigned char *s, size_t n, void *) { return tt__mbsnbcnt(s, n); }
static CDECL size_t tt__mbsnccnt(const unsigned char *s, size_t n)
{
    if (!s) { fail_null(EINVAL_); return 0; }
    const mb_snapshot *mb = mb_cur();
    size_t c = 0, k = 0;
    while (k < n && s[k]) {
        if (mb->lead(s[k])) { if (k + 1 >= n || !s[k + 1]) break; k += 2; } else k++;
        c++;
    }
    return c;
}
static CDECL size_t tt__mbsnccnt_l(const unsigned char *s, size_t n, void *) { return tt__mbsnccnt(s, n); }

/* ---- comparison */
namespace {
constexpr int NLSCMPERROR = 0x7fffffff;
/* a double-byte character the code page maps (ucrt's case-blind compares fail on one it does not, via LCMapStringA) */
WINAPI __attribute__((noinline, cold)) bool dbcs_valid(const mb_snapshot *mb, const unsigned char *p)
{
    const cp_table *t = tt_cp_find((unsigned)mb->cp);
    WCHAR w;
    return !t || tt_cp_mbstowcs(t, 8 /* MB_ERR_INVALID_CHARS */, (const char *)p, 2, &w, 1) == 1;
}
WINAPI __attribute__((noinline, cold)) int cmp_einval() { errno = EINVAL_; return NLSCMPERROR; }
/* a lead byte before the terminator ends the string, as the terminator does */
WINAPI __attribute__((no_stack_protector)) int cmp_n(const unsigned char *a, const unsigned char *b, size_t n, bool icase, bool bytes)
{
    const mb_snapshot *mb = mb_cur();
    while (n) {
        size_t la, lb;
        unsigned ca = next(mb, a, &la), cb = next(mb, b, &lb);
        if (bytes && (la > n || lb > n)) { ca = *a; cb = *b; la = lb = 1; }   /* a character the count cuts: its first byte */
        if (mb->lead(*a) && !a[1]) ca = 0;
        if (mb->lead(*b) && !b[1]) cb = 0;
        if (icase && ((la == 2 && !dbcs_valid(mb, a)) || (lb == 2 && !dbcs_valid(mb, b)))) return cmp_einval();
        if (icase) { ca = to_lower(mb, ca); cb = to_lower(mb, cb); }
        if (ca != cb) return ca < cb ? -1 : 1;
        if (!ca) return 0;
        a += la; b += lb;
        n -= bytes ? la : 1;
    }
    return 0;
}
}
#define MBS_CMP(name, icase, bytes, counted)                                                                       \
    static CDECL int tt_##name(const unsigned char *a, const unsigned char *b, size_t n)                         \
    {                                                                                                               \
        if (!a || !b) { fail_null(EINVAL_); return NLSCMPERROR; }                                                   \
                                                                                                          \
        return cmp_n(a, b, counted ? n : (size_t)-1, icase, bytes);                                                \
    }                                                                                                               \
    static CDECL int tt_##name##_l(const unsigned char *a, const unsigned char *b, size_t n, void *) { return tt_##name(a, b, n); }
MBS_CMP(_mbsncmp, false, false, true)
MBS_CMP(_mbsnicmp, true, false, true)
MBS_CMP(_mbsnbcmp, false, true, true)
MBS_CMP(_mbsnbicmp, true, true, true)
MBS_CMP(_mbsncoll, false, false, true)
MBS_CMP(_mbsnicoll, true, false, true)
MBS_CMP(_mbsnbcoll, false, true, true)
MBS_CMP(_mbsnbicoll, true, true, true)
#undef MBS_CMP
template <crt_dll D = CRT_SHARED> static CDECL int tt__mbscmp(const unsigned char *a, const unsigned char *b) { if (!a || !b) { fail_null<D>(EINVAL_); return NLSCMPERROR; } return cmp_n(a, b, (size_t)-1, false, false); }
template <crt_dll D = CRT_SHARED> static CDECL int tt__mbsicmp(const unsigned char *a, const unsigned char *b) { if (!a || !b) { fail_null<D>(EINVAL_); return NLSCMPERROR; } return cmp_n(a, b, (size_t)-1, true, false); }
static CDECL int tt__mbscmp_l(const unsigned char *a, const unsigned char *b, void *) { return tt__mbscmp(a, b); }
static CDECL int tt__mbsicmp_l(const unsigned char *a, const unsigned char *b, void *) { return tt__mbsicmp(a, b); }
template <crt_dll D> static CDECL int tt__mbscoll(const unsigned char *a, const unsigned char *b) { return tt__mbscmp<D>(a, b); }
static CDECL int tt__mbsicoll(const unsigned char *a, const unsigned char *b) { return tt__mbsicmp(a, b); }
static CDECL int tt__mbscoll_l(const unsigned char *a, const unsigned char *b, void *) { return tt__mbscmp(a, b); }
static CDECL int tt__mbsicoll_l(const unsigned char *a, const unsigned char *b, void *) { return tt__mbsicmp(a, b); }

/* ---- searching */
static CDECL unsigned char *tt__mbschr(const unsigned char *s, unsigned c)
{
    if (!s) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    for (;;) {
        size_t l;
        unsigned ch = next(mb, s, &l);
        if (l == 1 && mb->lead(ch)) return nullptr;   /* a lead byte before the terminator: not found */
        if (ch == c) return (unsigned char *)s;
        if (!ch) return nullptr;
        s += l;
    }
}
static CDECL unsigned char *tt__mbschr_l(const unsigned char *s, unsigned c, void *) { return tt__mbschr(s, c); }
static CDECL unsigned char *tt__mbsrchr(const unsigned char *s, unsigned c)
{
    if (!s) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    const unsigned char *found = nullptr;
    for (;;) {
        size_t l;
        unsigned ch = next(mb, s, &l);
        if (l == 1 && mb->lead(ch)) return (unsigned char *)(found ? found : s + 1);   /* a lead byte before the terminator: the terminator */
        if (ch == c) found = s;
        if (!ch) return (unsigned char *)found;
        s += l;
    }
}
static CDECL unsigned char *tt__mbsrchr_l(const unsigned char *s, unsigned c, void *) { return tt__mbsrchr(s, c); }
static CDECL unsigned char *tt__mbsstr(const unsigned char *s, const unsigned char *sub)
{
    if (!s || !sub) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    size_t n = strlen((const char *)sub);
    if (!n) return (unsigned char *)s;
    for (; *s; s += (mb->lead(*s) && s[1]) ? 2 : 1)
        if (!strncmp((const char *)s, (const char *)sub, n)) return (unsigned char *)s;
    return nullptr;
}
static CDECL unsigned char *tt__mbsstr_l(const unsigned char *s, const unsigned char *sub, void *) { return tt__mbsstr(s, sub); }
/* msvcrt.dll's set scans: the string is walked byte by byte (a double-byte set member matches a lead
 * byte and its trail), and a set that ends in a lone lead byte matches everything in _mbsspn and
 * nothing in _mbscspn (the native behaviour programs and Windows' own tests see) */
static CDECL size_t tt__mbsspn(const unsigned char *s, const unsigned char *set)
{
    if (!s || !set) { fail_null(EINVAL_); return 0; }
    const mb_snapshot *mb = mb_cur();
    const unsigned char *p, *q;
    for (p = s; *p; p++) {
        for (q = set; *q; q++) {
            if (mb->lead(*q)) {
                if (!q[1]) break;
                if (p[0] == q[0] && p[1] == q[1]) { p++; break; }
                q++;
            } else if (p[0] == q[0]) break;
        }
        if (!*q) break;
    }
    return (size_t)(p - s);
}
static CDECL size_t tt__mbscspn(const unsigned char *s, const unsigned char *set)
{
    if (!s || !set) { fail_null(EINVAL_); return 0; }
    const mb_snapshot *mb = mb_cur();
    const unsigned char *p, *q;
    for (p = s; *p; p++) {
        for (q = set; *q; q++) {
            if (mb->lead(*q)) {
                if (!q[1]) return 0;
                if (p[0] == q[0] && p[1] == q[1]) return (size_t)(p - s);
                q++;
            } else if (p[0] == q[0]) return (size_t)(p - s);
        }
        if (mb->lead(*p) && !*++p) break;
    }
    return (size_t)(p - s);
}
static CDECL unsigned char *tt__mbsspnp(const unsigned char *s, const unsigned char *set)
{
    if (!s || !set) return (unsigned char *)fail_null(EINVAL_);
    s += tt__mbsspn(s, set);
    return *s ? (unsigned char *)s : nullptr;
}
static CDECL unsigned char *tt__mbspbrk(const unsigned char *s, const unsigned char *set)
{
    if (!s || !set) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    /* as msvcrt.dll's (_mbscspn returning a pointer): a set ending in a lone lead byte matches any character, a lone
     * lead byte ends the string (bug: both stepped over the terminator and read past the caller's buffer) */
    for (; *s; s++) {
        for (const unsigned char *p = set; *p; p++) {
            if (mb->lead(*p)) {
                if (!p[1] || (p[0] == s[0] && p[1] == s[1])) return (unsigned char *)s;
                p++;
            } else if (*p == *s) return (unsigned char *)s;
        }
        if (mb->lead(*s) && !*++s) break;
    }
    return nullptr;
}
namespace {
bool in_set(const mb_snapshot *mb, unsigned c, const unsigned char *set)
{
    for (const unsigned char *p = set; *p;) { size_t l; if (next(mb, p, &l) == c) return true; p += l; }
    return false;
}
const unsigned char *scan_set(const mb_snapshot *mb, const unsigned char *s, const unsigned char *set, bool in)
{
    while (*s) { size_t l; unsigned c = next(mb, s, &l); if (in_set(mb, c, set) == in) break; s += l; }
    return s;
}
}
static CDECL size_t tt__mbscspn_l(const unsigned char *s, const unsigned char *t, void *) { return tt__mbscspn(s, t); }
static CDECL size_t tt__mbsspn_l(const unsigned char *s, const unsigned char *t, void *) { return tt__mbsspn(s, t); }
static CDECL unsigned char *tt__mbsspnp_l(const unsigned char *s, const unsigned char *t, void *) { return tt__mbsspnp(s, t); }
static CDECL unsigned char *tt__mbspbrk_l(const unsigned char *s, const unsigned char *t, void *) { return tt__mbspbrk(s, t); }
static CDECL unsigned char *tt__mbstok_s(unsigned char *s, const unsigned char *delim, unsigned char **ctx)
{
    if (!delim || !ctx || (!s && !*ctx)) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    if (!s) s = *ctx;
    s = (unsigned char *)scan_set(mb, s, delim, false);
    if (!*s) { *ctx = s; return nullptr; }
    unsigned char *tok = s, *e = (unsigned char *)scan_set(mb, s, delim, true);
    if (*e) { size_t l = (mb->lead(*e) && e[1]) ? 2 : 1; for (size_t k = 0; k < l; k++) e[k] = 0; e += l; }
    *ctx = e;
    return tok;
}
static thread_local unsigned char *mbstok_ctx;
static CDECL unsigned char *tt__mbstok(unsigned char *s, const unsigned char *delim) { if (!s && !mbstok_ctx) return nullptr; return tt__mbstok_s(s, delim, &mbstok_ctx); }
static CDECL unsigned char *tt__mbstok_l(unsigned char *s, const unsigned char *d, void *) { return tt__mbstok(s, d); }
static CDECL unsigned char *tt__mbstok_s_l(unsigned char *s, const unsigned char *d, unsigned char **c, void *) { return tt__mbstok_s(s, d, c); }

/* ---- copying */
static CDECL unsigned char *tt__mbscpy(unsigned char *d, const unsigned char *s) { if (!d || !s) return (unsigned char *)fail_null(EINVAL_); return (unsigned char *)strcpy((char *)d, (const char *)s); }
static CDECL unsigned char *tt__mbscat(unsigned char *d, const unsigned char *s) { if (!d || !s) return (unsigned char *)fail_null(EINVAL_); return (unsigned char *)strcat((char *)d, (const char *)s); }
template <crt_dll D> static CDECL int tt__mbsnbcpy_s(unsigned char *d, size_t size, const unsigned char *s, size_t n);
template <crt_dll D> static CDECL int tt__mbscpy_s(unsigned char *d, size_t n, const unsigned char *s) { return tt__mbsnbcpy_s<D>(d, n, s, (size_t)-2); }
/* _mbscat_s: a lead byte alone at the end of d or of s is dropped and the result says EILSEQ; too long
 * a result empties d after copying what fits (msvcrt.dll leaves the bytes behind the first NUL) */
template <crt_dll D> static CDECL int tt__mbscat_s(unsigned char *d, size_t n, const unsigned char *s)
{
    if (!d || !n) { fail_null<D>(EINVAL_); return EINVAL_; }
    if (!s) { *d = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    size_t i = strnlen((const char *)d, n), j;
    if (i == n) { *d = 0; fail_null<D>(EINVAL_); return EINVAL_; }   /* not terminated */
    const mb_snapshot *mb = mb_cur();
    int r = 0;
    if (mb->dbcs && i && ismbslead_with(mb, d, d + i - 1)) { r = EILSEQ_; i--; }
    bool was_lead = false;
    for (j = 0; i + j < n; j++) {
        unsigned char c = s[j];
        if (!c) break;
        was_lead = mb->dbcs && !was_lead && mb->lead(c);
        d[i + j] = c;
    }
    if (i + j == n) { *d = 0; fail_null<D>(ERANGE_); return ERANGE_; }
    if (was_lead) { r = EILSEQ_; j--; }
    d[i + j] = 0;
    if (r) errno = r;
    return r;
}
static CDECL int tt__mbscpy_s_l(unsigned char *d, size_t n, const unsigned char *s, void *) { return tt__mbscpy_s<CRT_SHARED>(d, n, s); }
static CDECL int tt__mbscat_s_l(unsigned char *d, size_t n, const unsigned char *s, void *) { return tt__mbscat_s<CRT_SHARED>(d, n, s); }
static CDECL unsigned char *tt__mbsdup(const unsigned char *s)
{
    if (!s) return nullptr;
    auto crt_malloc = (void *(CDECL *)(size_t))MBCS_CACHED_BUILTIN("msvcrt", "malloc");
    size_t l = strlen((const char *)s);
    unsigned char *d = (unsigned char *)crt_malloc(l + 1);   /* the program frees it */
    if (d) tt_copy_measured(d, s, l);
    return d;
}
/* _mbsncpy: n characters, then NULs (as many as the characters left); _mbsnbcpy: n bytes, a lead byte
 * the count cuts becomes NUL, then NULs up to n bytes */
static CDECL unsigned char *tt__mbsncpy(unsigned char *d, const unsigned char *s, size_t n)
{
    if (!n) return d;
    if (!d || !s) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    unsigned char *p = d;
    while (n) {
        n--;
        if (mb->lead(*s)) {
            *p++ = *s++;
            if (!(*p++ = *s++)) { p[-2] = 0; break; }   /* a lead byte without its trail: two NULs */
        } else if (!(*p++ = *s++)) break;
    }
    while (n--) *p++ = 0;
    return d;
}
static CDECL unsigned char *tt__mbsnbcpy(unsigned char *d, const unsigned char *s, size_t n)
{
    if (!n) return d;
    if (!d || !s) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    unsigned char *p = d;
    while (n) {
        n--;
        if (mb->lead(*s)) {
            *p++ = *s++;
            if (!n) { p[-1] = 0; break; }                /* the count cuts the character */
            n--;
            if (!(*p++ = *s++)) { p[-2] = 0; break; }
        } else if (!(*p++ = *s++)) break;
    }
    while (n--) *p++ = 0;
    return d;
}
static CDECL unsigned char *tt__mbsncpy_l(unsigned char *d, const unsigned char *s, size_t n, void *) { return tt__mbsncpy(d, s, n); }
static CDECL unsigned char *tt__mbsnbcpy_l(unsigned char *d, const unsigned char *s, size_t n, void *) { return tt__mbsnbcpy(d, s, n); }
/* _mbsncpy_s / _mbsncpy_s_l: copies at most n multibyte characters into d[maxsize], with _TRUNCATE support */
template <crt_dll D> static int mbsncpy_s_impl(unsigned char *d, size_t maxsize, const unsigned char *s, size_t n, void *loc)
{
    if (!d && !maxsize && !n) return 0;
    if (!d || !maxsize) { fail_null<D>(EINVAL_); return EINVAL_; }
    if (!n && D != CRT_SHARED) { *d = 0; return 0; }                            /* s may be NULL (sweep324 p3._mbsncpy_s sNULLn0) */
    if (!s) { *d = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    if (!n) { *d = 0; return 0; }
    bool trunc = (n == (size_t)-1);
    const mb_snapshot *mb = loc ? nullptr : mb_cur();
    unsigned cp = loc ? crt_ctype_cp(loc) : (unsigned)mb->cp;
    auto is_lead_b = [&](unsigned char ch) { return loc ? tt_crt_cp_lead(cp, ch) : mb->lead(ch); };
    size_t pos = 0, chars = 0;
    while (s[pos] && (trunc || chars < n)) {
        bool lb = is_lead_b(s[pos]);
        if (lb && !s[pos + 1]) {
            if (!trunc) {
                /* dangling lead byte at end of string: invalid MBCS -> zero and EILSEQ */
                *d = 0; errno = EILSEQ_; return EILSEQ_;
            }
            if (pos + 1 >= maxsize) {
                d[pos] = 0;
                return 80 /* STRUNCATE */;
            }
            d[pos] = s[pos];
            pos++;
            chars++;
            break;
        }
        size_t need = lb ? 2 : 1;
        if (pos + need >= maxsize) {
            if (trunc) {
                if (lb && pos + 2 == maxsize) {
                    /* Windows _mbsncpy_s writes the trail byte before backing up over the split pair */
                    d[pos + 1] = s[pos + 1];
                }
                d[pos] = 0;
                return 80 /* STRUNCATE */;
            }
            if (!lb && D != CRT_SHARED) d[pos] = s[pos];                        /* what fits is written before d is emptied */
            *d = 0; fail_null<D>(ERANGE_); return ERANGE_;
        }
        d[pos] = s[pos];
        if (lb) d[pos + 1] = s[pos + 1];
        pos += need;
        chars++;
    }
    d[pos] = 0;
    return 0;
}
template <crt_dll D> static CDECL int tt__mbsncpy_s(unsigned char *d, size_t maxsize, const unsigned char *s, size_t n)
{
    return mbsncpy_s_impl<D>(d, maxsize, s, n, nullptr);
}
static CDECL int tt__mbsncpy_s_l(unsigned char *d, size_t maxsize, const unsigned char *s, size_t n, void *loc)
{
    return mbsncpy_s_impl<CRT_SHARED>(d, maxsize, s, n, loc);
}
/* _mbsnbcpy_s: up to n bytes; no room for the terminator empties d after copying what fits (the
 * bytes after d[0] stay, as in msvcrt.dll); a lead byte the count or the string end cuts is dropped.
 * _TRUNCATE copies what fits and says STRUNCATE when it cut. (bug: ERANGE stopped one byte early and
 * _mbscpy_s cleared nothing but d[0] without copying) */
template <crt_dll D> static CDECL int tt__mbsnbcpy_s(unsigned char *d, size_t size, const unsigned char *s, size_t n)
{
    if (!n && !d && !size) return 0;
    if (!d || !size) { fail_null<D>(EINVAL_); return EINVAL_; }
    if (!n) { *d = 0; return 0; }
    if (!s) { *d = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    const mb_snapshot *mb = mb_cur();
    bool trunc = n == (size_t)-1;   /* _TRUNCATE; _mbscpy_s passes -2: everything */
    size_t pos = 0;
    bool was_lead = false;
    while (s[pos] && (trunc || n == (size_t)-2 || pos < n)) {
        if (pos == (trunc ? size - 1 : size)) {
            if (trunc) break;
            *d = 0; fail_null<D>(ERANGE_); return ERANGE_;
        }
        was_lead = !was_lead && mb->lead(s[pos]);
        d[pos] = s[pos];
        pos++;
    }
    bool cut = trunc && s[pos];
    if (was_lead) {
        pos--;   /* a lead byte without its trail */
        if (D != CRT_MSVCRT && !cut) { d[pos] = 0; errno = EILSEQ_; return EILSEQ_; }
    }
    else if (pos == size) { *d = 0; fail_null<D>(ERANGE_); return ERANGE_; }   /* no room for the terminator */
    d[pos] = 0;
    return cut ? 80 /* STRUNCATE */ : 0;
}
static CDECL int tt__mbsnbcpy_s_l(unsigned char *d, size_t sz, const unsigned char *s, size_t n, void *) { return tt__mbsnbcpy_s<CRT_SHARED>(d, sz, s, n); }
static CDECL unsigned char *tt__mbsncat(unsigned char *d, const unsigned char *s, size_t n)
{
    if (!n) return d;
    if (!d || !s) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    unsigned char *p = d + strlen((char *)d);
    while (n-- && *s) { if (mb->lead(*s)) { if (!s[1]) break; *p++ = *s++; } *p++ = *s++; }
    *p = 0;
    return d;
}
/* n bytes of s to the end p of d, but never more than most: what _mbsnbcat_s has measured, whatever another thread makes of s */
static void mbsnbcat_at(unsigned char *d, unsigned char *p, const unsigned char *s, size_t n, size_t most)
{
    const mb_snapshot *mb = mb_cur();
    /* a lead byte left alone at the end of d is overwritten */
    if (mb->dbcs && p > d && ismbslead_with(mb, d, p - 1)) p--;
    size_t k = 0;
    bool was_lead = false;
    while (k < most && s[k]) { was_lead = !was_lead && mb->lead(s[k]); p[k] = s[k]; k++; }
    if (was_lead && k == n) k--;
    p[k] = 0;
}
static CDECL unsigned char *tt__mbsnbcat(unsigned char *d, const unsigned char *s, size_t n)
{
    if (!n) return d;
    if (!d || !s) return (unsigned char *)fail_null(EINVAL_);
    mbsnbcat_at(d, d + strlen((char *)d), s, n, n);
    return d;
}
static CDECL unsigned char *tt__mbsncat_l(unsigned char *d, const unsigned char *s, size_t n, void *) { return tt__mbsncat(d, s, n); }
static CDECL unsigned char *tt__mbsnbcat_l(unsigned char *d, const unsigned char *s, size_t n, void *) { return tt__mbsnbcat(d, s, n); }
template <crt_dll D, bool AllowTrunc = (D != CRT_SHARED)> static CDECL int tt__mbsnbcat_s(unsigned char *d, size_t size, const unsigned char *s, size_t n)
{
    if (!d && !size && !s && !n) return 0;
    if (!d || !size) { fail_null<D>(EINVAL_); return EINVAL_; }
    if (!s && (n || D == CRT_SHARED)) { *d = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    size_t a = strnlen((const char *)d, size);
    if (a == size) { *d = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    if (!n) return 0;
    size_t l = strnlen((const char *)s, n), room = size - a - 1;
    if (l > room && n == (size_t)-1 && AllowTrunc) { mbsnbcat_at(d, d + a, s, room, room); return 80 /* STRUNCATE */; }
    if (l > room) {
        /* MSVC copies bytes up to buffer full before clearing d[0] on ERANGE */
        memcpy(d + a, s, size - a);
        *d = 0;
        fail_null<D>(ERANGE_);
        return ERANGE_;
    }
    mbsnbcat_at(d, d + a, s, n, l);
    return 0;
}
static CDECL int tt__mbsnbcat_s_l(unsigned char *d, size_t sz, const unsigned char *s, size_t n, void *) { return tt__mbsnbcat_s<CRT_SHARED, true>(d, sz, s, n); }

/* ---- in place */
namespace {
int map_case(unsigned char *s, bool upper)
{
    const mb_snapshot *mb = mb_cur();
    unsigned char *orig = s;
    while (*s) {
        if (mb->dbcs && mb->lead(s[0])) {
            if (!s[1] || !dbcs_valid(mb, s)) { *orig = 0; errno = EILSEQ_; return EILSEQ_; }
            unsigned c = (unsigned)s[0] << 8 | s[1];
            unsigned m = upper ? to_upper(mb, c) : to_lower(mb, c);
            if (m > 0xff) { s[0] = (unsigned char)(m >> 8); s[1] = (unsigned char)m; }
            s += 2;
        } else {
            s[0] = (unsigned char)(upper ? to_upper(mb, s[0]) : to_lower(mb, s[0]));
            s++;
        }
    }
    return 0;
}
}
static CDECL unsigned char *tt__mbslwr(unsigned char *s) { if (!s) return (unsigned char *)fail_null(EINVAL_); return map_case(s, false) ? nullptr : s; }
static CDECL unsigned char *tt__mbsupr(unsigned char *s) { if (!s) return (unsigned char *)fail_null(EINVAL_); return map_case(s, true) ? nullptr : s; }
static CDECL unsigned char *tt__mbslwr_l(unsigned char *s, void *) { return tt__mbslwr(s); }
static CDECL unsigned char *tt__mbsupr_l(unsigned char *s, void *) { return tt__mbsupr(s); }
template <crt_dll D> static CDECL int tt__mbslwr_s(unsigned char *s, size_t n)
{
    if (!s && !n) return 0;
    if (!s || !n) { fail_null<D>(EINVAL_); return EINVAL_; }
    if (strnlen((const char *)s, n) == n) { *s = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    return map_case(s, false);
}
template <crt_dll D> static CDECL int tt__mbsupr_s(unsigned char *s, size_t n)
{
    if (!s && !n) return 0;
    if (!s || !n) { fail_null<D>(EINVAL_); return EINVAL_; }
    if (strnlen((const char *)s, n) == n) { *s = 0; fail_null<D>(EINVAL_); return EINVAL_; }
    return map_case(s, true);
}
static CDECL int tt__mbslwr_s_l(unsigned char *s, size_t n, void *) { return tt__mbslwr_s<CRT_SHARED>(s, n); }
static CDECL int tt__mbsupr_s_l(unsigned char *s, size_t n, void *) { return tt__mbsupr_s<CRT_SHARED>(s, n); }
/* _mbsrev: the characters reversed, each double-byte character kept in order */
static CDECL unsigned char *tt__mbsrev(unsigned char *s)
{
    if (!s) return (unsigned char *)fail_null(EINVAL_);
    const mb_snapshot *mb = mb_cur();
    size_t n = strlen((char *)s);
    for (size_t k = 0; k < n; k++) {
        if (mb->lead(s[k])) {
            if (k + 1 < n) { unsigned char t = s[k]; s[k] = s[k + 1]; s[k + 1] = t; k++; }
            else { s[--n] = 0; break; }
        }
    }
    for (size_t a = 0, b = n ? n - 1 : 0; a < b; a++, b--) { unsigned char t = s[a]; s[a] = s[b]; s[b] = t; }
    return s;
}
static CDECL unsigned char *tt__mbsrev_l(unsigned char *s, void *) { return tt__mbsrev(s); }
/* _mbsset/_mbsnset/_mbsnbset: fill with c; a double-byte c that does not fit leaves a space */
namespace {
WINAPI TT_NOSP unsigned char *fill(unsigned char *s, unsigned c, size_t limit, bool chars)
{
    unsigned char *p = s;
    size_t done = 0;
    unsigned char cb[2]; size_t cl = put_char(cb, c > 0xffff ? c & 0xffff : c);
    while (*p && done < limit) {
        if (cl == 2) {
            if (!p[1] || (!chars && done + 2 > limit)) { *p = ' '; break; }
            p[0] = cb[0]; p[1] = cb[1]; p += 2; done += chars ? 1 : 2;
        } else { *p++ = cb[0]; done++; }
    }
    return s;
}
}
static CDECL unsigned char *tt__mbsset(unsigned char *s, unsigned c) { if (!s) return (unsigned char *)fail_null(EINVAL_); return fill(s, c, (size_t)-1, true); }
static CDECL unsigned char *tt__mbsnset(unsigned char *s, unsigned c, size_t n) { if (!n) return s; if (!s) return (unsigned char *)fail_null(EINVAL_); return fill(s, c, n, true); }
static CDECL unsigned char *tt__mbsnbset(unsigned char *s, unsigned c, size_t n) { if (!n) return s; if (!s) return (unsigned char *)fail_null(EINVAL_); return fill(s, c, n, false); }
static CDECL unsigned char *tt__mbsset_l(unsigned char *s, unsigned c, void *) { return tt__mbsset(s, c); }
static CDECL unsigned char *tt__mbsnset_l(unsigned char *s, unsigned c, size_t n, void *) { return tt__mbsnset(s, c, n); }
static CDECL unsigned char *tt__mbsnbset_l(unsigned char *s, unsigned c, size_t n, void *) { return tt__mbsnbset(s, c, n); }

/* ---- character classes (single bytes by the C classes, double-byte by the 932 JIS rows) */
namespace {
bool sb(unsigned c) { return c < 0x100; }
}
#define MBC_CLASS(name, single, dbl)                                                                       \
    static CDECL int tt_##name(unsigned c) { const mb_snapshot *mb = mb_cur(); return (sb(c) ? (single) : (c <= 0xffff && (dbl))) ? 1 : 0; } \
    static CDECL int tt_##name##_l(unsigned c, void *) { return tt_##name(c); }
MBC_CLASS(_ismbcalpha, (c < 0x80 && ((c | 0x20) >= 'a' && (c | 0x20) <= 'z')) || (mb->ctype(c) & (M_SBUP | M_SBLOW)),
          mb->is932() && ((c >= 0x8260 && c <= 0x8279) || (c >= 0x8281 && c <= 0x829a)))
MBC_CLASS(_ismbcdigit, c >= '0' && c <= '9', mb->is932() && c >= 0x824f && c <= 0x8258)
MBC_CLASS(_ismbcupper, (c >= 'A' && c <= 'Z') || (mb->ctype(c) & M_SBUP), mb->is932() && c >= 0x8260 && c <= 0x8279)
MBC_CLASS(_ismbclower, (c >= 'a' && c <= 'z') || (mb->ctype(c) & M_SBLOW), mb->is932() && c >= 0x8281 && c <= 0x829a)
MBC_CLASS(_ismbcalnum, (c < 0x80 && ((c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z'))) || (mb->ctype(c) & (M_SBUP | M_SBLOW)),
          mb->is932() && ((c >= 0x824f && c <= 0x8258) || (c >= 0x8260 && c <= 0x8279) || (c >= 0x8281 && c <= 0x829a)))
MBC_CLASS(_ismbcspace, c == ' ' || (c >= 9 && c <= 13), mb->is932() && c == 0x8140)
MBC_CLASS(_ismbcpunct, c < 0x80 ? (c > 0x20 && c < 0x7f && !((c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'z'))) : (mb->is932() && (mb->ctype(c) & M_MP)),
          mb->is932() && c >= 0x8141 && c <= 0x81ac)
MBC_CLASS(_ismbcprint, (c >= 0x20 && c < 0x7f) || (mb->is932() && (mb->ctype(c) & (M_MS | M_MP))) || (!mb->is932() && c >= 0xa0), mb->lead(c >> 8) && mb->trail(c & 0xff))
MBC_CLASS(_ismbcgraph, (c > 0x20 && c < 0x7f) || (mb->is932() && (mb->ctype(c) & (M_MS | M_MP))) || (!mb->is932() && c > 0xa0), mb->lead(c >> 8) && mb->trail(c & 0xff) && c != 0x8140)
MBC_CLASS(_ismbchira, false, mb->is932() && c >= 0x829f && c <= 0x82f1)
MBC_CLASS(_ismbckata, false, mb->is932() && c >= 0x8340 && c <= 0x8396 && c != 0x837f)
MBC_CLASS(_ismbcsymbol, false, mb->is932() && c >= 0x8141 && c <= 0x81ac && c != 0x817f)
MBC_CLASS(_ismbcl0, false, mb->is932() && c >= 0x8140 && c <= 0x889e && mb->trail(c & 0xff))
MBC_CLASS(_ismbcl1, false, mb->is932() && c >= 0x889f && c <= 0x9872 && mb->trail(c & 0xff))
MBC_CLASS(_ismbcl2, false, mb->is932() && c >= 0x989f && c <= 0xeaa4 && mb->trail(c & 0xff))
MBC_CLASS(_ismbclegal, false, mb->lead(c >> 8) && mb->trail(c & 0xff))
#undef MBC_CLASS

/* ---- 932 conversions */
static CDECL unsigned tt__mbcjistojms(unsigned c)
{
    if (!mb_cur()->is932()) return c;
    unsigned hi = c >> 8, lo = c & 0xff;
    if (hi < 0x21 || hi > 0x7e || lo < 0x21 || lo > 0x7e) { errno = EILSEQ_; return 0; }
    if (hi & 1) { lo += lo <= 0x5f ? 0x1f : 0x20; } else lo += 0x7e;
    hi = ((hi + 1) >> 1) + (hi <= 0x5e ? 0x70 : 0xb0);
    return hi << 8 | lo;
}
static CDECL unsigned tt__mbcjmstojis(unsigned c)
{
    const mb_snapshot *mb = mb_cur();
    if (!mb->is932()) return c;
    unsigned hi = c >> 8, lo = c & 0xff;
    if (!mb->lead(hi) || !mb->trail(lo) || hi >= 0xf0) { errno = EILSEQ_; return 0; }   /* 0xf0.. is user-defined: no JIS code */
    hi -= hi <= 0x9f ? 0x71 : 0xb1;
    hi = hi * 2 + 1;
    if (lo > 0x7f) lo--;
    if (lo >= 0x9e) { lo -= 0x7d; hi++; } else lo -= 0x1f;
    return hi << 8 | lo;
}
static CDECL unsigned tt__mbcjistojms_l(unsigned c, void *) { return tt__mbcjistojms(c); }
static CDECL unsigned tt__mbcjmstojis_l(unsigned c, void *) { return tt__mbcjmstojis(c); }
static CDECL unsigned tt__mbctohira(unsigned c) { return mb_cur()->is932() && c >= 0x8340 && c <= 0x8393 && c != 0x837f ? c - (c >= 0x8380 ? 0xa2 : 0xa1) : c; }
static CDECL unsigned tt__mbctokata(unsigned c) { return mb_cur()->is932() && c >= 0x829f && c <= 0x82f1 ? c + (c >= 0x82de ? 0xa2 : 0xa1) : c; }
static CDECL unsigned tt__mbctohira_l(unsigned c, void *) { return tt__mbctohira(c); }
static CDECL unsigned tt__mbctokata_l(unsigned c, void *) { return tt__mbctokata(c); }
namespace {
const unsigned short half_kana[] = {   /* 0xa1..0xdf */
    0x8142,0x8175,0x8176,0x8141,0x8145,0x8392,0x8340,0x8342,0x8344,0x8346,0x8348,0x8383,0x8385,0x8387,0x8362,0x815b,
    0x8341,0x8343,0x8345,0x8347,0x8349,0x834a,0x834c,0x834e,0x8350,0x8352,0x8354,0x8356,0x8358,0x835a,0x835c,0x835e,
    0x8360,0x8363,0x8365,0x8367,0x8369,0x836a,0x836b,0x836c,0x836d,0x836e,0x8371,0x8374,0x8377,0x837a,0x837d,0x837e,
    0x8380,0x8381,0x8382,0x8384,0x8386,0x8388,0x8389,0x838a,0x838b,0x838c,0x838d,0x838f,0x8393,0x814a,0x814b };
}
/* _mbbtombc: an ASCII character to its full-width form (932); _mbctombb back */
static CDECL unsigned tt__mbbtombc(unsigned c)
{
    if (!mb_cur()->is932()) return c;
    if (c >= '0' && c <= '9') return c - '0' + 0x824f;
    if (c >= 'A' && c <= 'Z') return c - 'A' + 0x8260;
    if (c >= 'a' && c <= 'z') return c - 'a' + 0x8281;
    if (c == ' ') return 0x8140;
    static const char punct[] = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    static const unsigned short full[] = { 0x8149, 0x8168, 0x8194, 0x8190, 0x8193, 0x8195, 0x8166, 0x8169, 0x816a, 0x8196, 0x817b, 0x8143, 0x817c, 0x8144, 0x815e,
                                           0x8146, 0x8147, 0x8183, 0x8181, 0x8184, 0x8148, 0x8197, 0x816d, 0x818f, 0x816e, 0x814f, 0x8151, 0x8165, 0x816f, 0x8162, 0x8170, 0x8150 };
    const char *p = c < 0x80 ? strchr(punct, (int)c) : nullptr;
    if (p && c) return full[p - punct];
    if (c >= 0xa1 && c <= 0xdf) return half_kana[c - 0xa1];   /* half-width katakana and punctuation */
    return c;
}
/* _mbctombb: full-width ASCII, punctuation, hiragana and katakana to their single-byte forms (hiragana
 * become half-width katakana, the voiced forms lose their mark) */
static CDECL unsigned tt__mbctombb(unsigned c)
{
    if (!mb_cur()->is932()) return c;
    static const unsigned char punct[] = {   /* 0x8140..0x8197; 0 = none */
        0x20,0xa4,0xa1,0x2c,0x2e,0xa5,0x3a,0x3b,0x3f,0x21,0xde,0xdf,0x00,0x00,0x00,0x5e,
        0x7e,0x5f,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xb0,0x00,0x00,0x2f,0x00,
        0x00,0x00,0x7c,0x00,0x00,0x60,0x27,0x00,0x22,0x28,0x29,0x00,0x00,0x5b,0x5d,0x7b,
        0x7d,0x00,0x00,0x00,0x00,0xa2,0xa3,0x00,0x00,0x00,0x00,0x2b,0x2d,0x00,0x00,0x00,
        0x00,0x3d,0x00,0x3c,0x3e,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x5c,
        0x24,0x00,0x00,0x25,0x23,0x26,0x2a,0x40 };
    static const unsigned char kana[] = {    /* 0x829f..0x82f1 and 0x8340..0x8396 without 0x837f */
        0xa7,0xb1,0xa8,0xb2,0xa9,0xb3,0xaa,0xb4,0xab,0xb5,0xb6,0xb6,0xb7,0xb7,0xb8,0xb8,
        0xb9,0xb9,0xba,0xba,0xbb,0xbb,0xbc,0xbc,0xbd,0xbd,0xbe,0xbe,0xbf,0xbf,0xc0,0xc0,
        0xc1,0xc1,0xaf,0xc2,0xc2,0xc3,0xc3,0xc4,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xca,
        0xca,0xcb,0xcb,0xcb,0xcc,0xcc,0xcc,0xcd,0xcd,0xcd,0xce,0xce,0xce,0xcf,0xd0,0xd1,
        0xd2,0xd3,0xac,0xd4,0xad,0xd5,0xae,0xd6,0xd7,0xd8,0xd9,0xda,0xdb,0xdc,0xdc,0xb2,
        0xb4,0xa6,0xdd,0xb3,0xb6,0xb9 };
    if (c >= 0x829f && c <= 0x82f1) return kana[c - 0x829f];
    if (c >= 0x8340 && c <= 0x8396 && c != 0x837f) return kana[c - 0x8340 - (c > 0x837f ? 1 : 0)];
    if (c >= 0x8140 && c <= 0x8197) return punct[c - 0x8140] ? punct[c - 0x8140] : c;
    if (c >= 0x824f && c <= 0x8258) return c - 0x824f + '0';
    if (c >= 0x8260 && c <= 0x8279) return c - 0x8260 + 'A';
    if (c >= 0x8281 && c <= 0x829a) return c - 0x8281 + 'a';
    return c;
}
static CDECL unsigned tt__mbbtombc_l(unsigned c, void *) { return tt__mbbtombc(c); }
static CDECL unsigned tt__mbctombb_l(unsigned c, void *) { return tt__mbctombb(c); }

TT_EXPORTS("msvcrt", crt_mbcs,
#ifdef __x86_64__
    { "_mbctype", (void *)tt_crt_mbctype }, { "_mbcasemap", (void *)tt_crt_mbcasemap },
#endif
    TT_X(__p__mbctype), TT_X(__p__mbcasemap),
    TT_X(_setmbcp), TT_X(_getmbcp), TT_X(_ismbblead), TT_X(_ismbbtrail), TT_X(_ismbblead_l), TT_X(_ismbbtrail_l), TT_X(_ismbbkana),
    TT_X(_ismbbkana_l), { "isleadbyte", (void *)tt_isleadbyte<false> }, { "_isleadbyte_l", (void *)tt__isleadbyte_l<false> }, TT_X(_ismbslead), TT_X(_ismbstrail), TT_X(_ismbslead_l), TT_X(_ismbstrail_l),
    TT_X(_mbbtype), TT_X(_mbbtype_l), TT_X(_mbsbtype), TT_X(_mbsbtype_l), TT_X(_mbctolower), TT_X(_mbctoupper), TT_X(_mbctolower_l),
    TT_X(_mbctoupper_l), TT_X(_mbsinc), TT_X(_mbsinc_l), TT_X(_mbsninc), TT_X(_mbsninc_l), TT_X(_mbsdec), TT_X(_mbsdec_l), TT_X(_mbsnextc),
    TT_X(_mbsnextc_l), TT_X(_mbclen), TT_X(_mbclen_l), TT_X(_mbccpy), TT_X(_mbccpy_l), TT_X(_mbccpy_s), TT_X(_mbccpy_s_l), TT_X(_mbslen),
    TT_X(_mbslen_l), TT_X(_mbsnlen), TT_X(_mbsnlen_l), TT_X(_mbsnbcnt), TT_X(_mbsnbcnt_l), TT_X(_mbsnccnt), TT_X(_mbsnccnt_l),
    TT_X(_mbsncmp), TT_X(_mbsncmp_l), TT_X(_mbsnicmp), TT_X(_mbsnicmp_l), TT_X(_mbsnbcmp), TT_X(_mbsnbcmp_l), TT_X(_mbsnbicmp),
    TT_X(_mbsnbicmp_l), TT_X(_mbsncoll), TT_X(_mbsncoll_l), TT_X(_mbsnicoll), TT_X(_mbsnicoll_l), TT_X(_mbsnbcoll), TT_X(_mbsnbcoll_l),
    TT_X(_mbsnbicoll), TT_X(_mbsnbicoll_l), TT_MSVCRT(_mbscmp), TT_MSVCRT(_mbsicmp), TT_X(_mbscmp_l), TT_X(_mbsicmp_l), TT_MSVCRT(_mbscoll),
    TT_X(_mbsicoll), TT_X(_mbscoll_l), TT_X(_mbsicoll_l), TT_X(_mbschr), TT_X(_mbschr_l), TT_X(_mbsrchr), TT_X(_mbsrchr_l), TT_X(_mbsstr),
    TT_X(_mbsstr_l), TT_X(_mbscspn), TT_X(_mbsspn), TT_X(_mbsspnp), TT_X(_mbspbrk), TT_X(_mbscspn_l), TT_X(_mbsspn_l), TT_X(_mbsspnp_l),
    TT_X(_mbspbrk_l), TT_X(_mbstok), TT_X(_mbstok_s), TT_X(_mbstok_l), TT_X(_mbstok_s_l), TT_X(_mbscpy), TT_X(_mbscat), TT_MSVCRT(_mbscpy_s),
    TT_MSVCRT(_mbscat_s), TT_X(_mbscpy_s_l), TT_X(_mbscat_s_l), TT_X(_mbsdup), TT_X(_mbsncpy), TT_X(_mbsnbcpy), TT_X(_mbsncpy_l),
    TT_X(_mbsnbcpy_l), TT_MSVCRT(_mbsncpy_s), TT_X(_mbsncpy_s_l), TT_MSVCRT(_mbsnbcpy_s), TT_X(_mbsnbcpy_s_l), TT_X(_mbsncat), TT_X(_mbsnbcat), TT_X(_mbsncat_l), TT_X(_mbsnbcat_l),
    TT_MSVCRT(_mbsnbcat_s), TT_X(_mbsnbcat_s_l), TT_X(_mbslwr), TT_X(_mbsupr), TT_X(_mbslwr_l), TT_X(_mbsupr_l), TT_MSVCRT(_mbslwr_s), TT_MSVCRT(_mbsupr_s),
    TT_X(_mbslwr_s_l), TT_X(_mbsupr_s_l), TT_X(_mbsrev), TT_X(_mbsrev_l), TT_X(_mbsset), TT_X(_mbsnset), TT_X(_mbsnbset), TT_X(_mbsset_l),
    TT_X(_mbsnset_l), TT_X(_mbsnbset_l), TT_X(_ismbcalpha), TT_X(_ismbcalpha_l), TT_X(_ismbcdigit), TT_X(_ismbcdigit_l), TT_X(_ismbcupper),
    TT_X(_ismbcupper_l), TT_X(_ismbclower), TT_X(_ismbclower_l), TT_X(_ismbcalnum), TT_X(_ismbcalnum_l), TT_X(_ismbcspace),
    TT_X(_ismbcspace_l), TT_X(_ismbcpunct), TT_X(_ismbcpunct_l), TT_X(_ismbcprint), TT_X(_ismbcprint_l), TT_X(_ismbcgraph),
    TT_X(_ismbcgraph_l), TT_X(_ismbchira), TT_X(_ismbchira_l), TT_X(_ismbckata), TT_X(_ismbckata_l), TT_X(_ismbcsymbol),
    TT_X(_ismbcsymbol_l), TT_X(_ismbcl0), TT_X(_ismbcl0_l), TT_X(_ismbcl1), TT_X(_ismbcl1_l), TT_X(_ismbcl2), TT_X(_ismbcl2_l),
    TT_X(_ismbclegal), TT_X(_ismbclegal_l), TT_X(_mbcjistojms), TT_X(_mbcjmstojis), TT_X(_mbcjistojms_l), TT_X(_mbcjmstojis_l),
    TT_X(_mbctohira), TT_X(_mbctokata), TT_X(_mbctohira_l), TT_X(_mbctokata_l), TT_X(_mbbtombc), TT_X(_mbctombb), TT_X(_mbbtombc_l),
    TT_X(_mbctombb_l))

/* ends a program without a handler where Windows was recorded doing so */
TT_EXPORTS("ucrtbase", ucrt_mbcs_end, { "isleadbyte", (void *)tt_isleadbyte<true> }, { "_isleadbyte_l", (void *)tt__isleadbyte_l<true> }, TT_UCRT(_mbscmp), TT_UCRT(_mbsicmp), TT_UCRT(_mbscoll),
    TT_UCRT(_mbscpy_s), TT_UCRT(_mbscat_s), TT_UCRT(_mbsncpy_s), TT_UCRT(_mbsnbcpy_s), TT_UCRT(_mbsnbcat_s), TT_UCRT(_mbslwr_s), TT_UCRT(_mbsupr_s),
    TT_O(_mbscmp), TT_O(_mbsicmp), TT_O(_mbscoll), TT_O(_mbscpy_s), TT_O(_mbscat_s), TT_O(_mbsncpy_s), TT_O(_mbsnbcpy_s), TT_O(_mbsnbcat_s),
    TT_O(_mbslwr_s), TT_O(_mbsupr_s))
TT_EXPORTS("ucrtbase", ucrt_mbcs_o,
    { "_o_mbsnbcmp_l", (void *)tt__mbsnbcmp_l })

#ifndef __x86_64__
static tt_export crt_mbcs_data_exp[2];
static tt_export_table crt_mbcs_data_tab = { "msvcrt", crt_mbcs_data_exp, 2, NULL };
__attribute__((constructor)) static void crt_mbcs_data_init(void)
{
    CrtMbcsLowData *d = mbcs_low_data();
    if (!d) return;
    crt_mbcs_data_exp[0] = { "_mbctype",   (void *)d->mbctype };
    crt_mbcs_data_exp[1] = { "_mbcasemap", (void *)d->mbcasemap };
    tt_register_exports(&crt_mbcs_data_tab);
}
#endif
