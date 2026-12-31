/*
 * The C runtime's locales: setlocale/_wsetlocale, _create_locale and real _locale_t objects with
 * the UCRT's layout, _configthreadlocale (per-thread locales), localeconv, the locale query
 * functions msvcp and the SDK headers use, collation (strcoll/wcscoll and their i/n/_l forms,
 * strxfrm/wcsxfrm), locale-aware wide case mapping, the LC_TIME data (_Gettnames, _Getdays...)
 * and the strftime engine, and strtod with the locale's decimal point.
 *
 * The data comes from the NLS locales (src/nls.cpp). A locinfo is immutable and interned by its
 * category names, so setlocale calls that go back and forth reuse the same objects and nothing
 * needs to be freed. Multibyte text is in the code page of the locale's LC_CTYPE.
 */
#include "crt_locale.h"
#include "crt_refuse.h"
#include "crt_x87.h"
#include "util/decimal_digits.h"
#include "util/keep_errno.h"
#include "util/leaf.h"
#include "nls.h"
#include "codepage.h"
#include <string>
#include <vector>
#include <type_traits>
#include <atomic>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <strings.h>
#include "util/measured_copy.h"
#include "util/try_alloc.h"

const WORD *tt_crt_pctype(void);   /* msvcrt_str.cpp: the "C" ctype table */
extern "C" bool tt_crt_cp_lead(unsigned cp, unsigned char c);   /* msvcrt_mbcs.cpp */

#ifdef __x86_64__
static unsigned int crt_lc_codepage;
static int crt_lc_collate_cp;
static DWORD crt_lc_handle[6];
static unsigned int crt_setlc_active[2];
static unsigned int crt_unguarded_readlc_active[2];
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
extern "C" WORD **tt_crt_low_pctype_slot(void);
extern "C" int *tt_crt_low_mb_cur_max_slot(void);
struct CrtLocaleLowData {
    unsigned int lc_codepage;
    int lc_collate_cp;
    DWORD lc_handle[6];
    unsigned int setlc_active[2];
    unsigned int unguarded_readlc_active[2];
};
static CrtLocaleLowData *crt_locale_low_ptr = nullptr;
static CrtLocaleLowData *crt_locale_low(void)
{
    CrtLocaleLowData *cur = __atomic_load_n(&crt_locale_low_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<CrtLocaleLowData *>(tt_low_data_alloc(sizeof(CrtLocaleLowData), alignof(CrtLocaleLowData)));
    if (!p) return nullptr;
    CrtLocaleLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&crt_locale_low_ptr, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

namespace tt_crt { WINAPI int crt_einval(int e = EINVAL); extern int mb_cur_max_var; extern WORD *ctype_ptr; }   /* msvcrt.cpp, msvcrt_str.cpp */
using tt_crt::crt_einval;
namespace {
struct crt_refcount { char *locale; WCHAR *wlocale; int32_t *refcount, *wrefcount; };   /* Windows long: 32 bits */
struct crt_lconv {
    char *decimal_point, *thousands_sep, *grouping, *int_curr_symbol, *currency_symbol, *mon_decimal_point, *mon_thousands_sep,
        *mon_grouping, *positive_sign, *negative_sign;
    char int_frac_digits, frac_digits, p_cs_precedes, p_sep_by_space, n_cs_precedes, n_sep_by_space, p_sign_posn, n_sign_posn;
    WCHAR *W_decimal_point, *W_thousands_sep, *W_int_curr_symbol, *W_currency_symbol, *W_mon_decimal_point, *W_mon_thousands_sep,
        *W_positive_sign, *W_negative_sign;
};
/* the UCRT's __crt_multibyte_data */
struct crt_mbcinfo { int32_t refcount; int mbcodepage, ismbcodepage; unsigned short mbulinfo[6]; unsigned char mbctype[257], mbcasemap[256]; const WCHAR *mblocalename; };
crt_mbcinfo utf8_mbc = { 1, 65001, 1, { 0 }, { 0 }, { 0 }, nullptr };
}

/* msvcrt.dll's threadlocinfo (its headers let programs read it; the UCRT's fields lie elsewhere) */
struct ms_locinfo {
    int32_t refcount;
    unsigned lc_codepage, lc_collate_cp;
    uint32_t lc_handle[6];
    struct { unsigned short language, country, codepage; } lc_id[6];
    crt_refcount lc_category[6];
    int lc_clike, mb_cur_max;
    int32_t *lconv_intl_refcount, *lconv_num_refcount, *lconv_mon_refcount;
    crt_lconv *lconv;
    int32_t *ctype1_refcount;
    unsigned short *ctype1;
    const unsigned short *pctype;
    const unsigned char *pclmap, *pcumap;
    crt_lc_time_data *lc_time_curr;
};
static_assert(TT_64 || (offsetof(ms_locinfo, pctype) == 0xC8 && offsetof(ms_locinfo, pcumap) == 0xD0), "msvcrt threadlocinfo layout");
TT_ASSERT64(offsetof(ms_locinfo, lc_category) == 0x48 && offsetof(ms_locinfo, pctype) == 0x140, "msvcrt threadlocinfo layout");
/* A _locale_t of msvcrt.dll points at v. It starts 32 bytes into a cache line, behind the magic: what a program
 * passes is told from a UCRT locinfo (a crt_locinfo, or the program's copy of one) without reading another page. */
struct alignas(64) ms_locinfo_tagged { uint64_t magic[4]; ms_locinfo v; };
constexpr uint64_t MS_LOCINFO_MAGIC = 0x6f666e69636f6c54ull;
static_assert(offsetof(ms_locinfo_tagged, v) == 32);

struct crt_locinfo {
    /* __crt_locale_data_public */
    const unsigned short *pctype;
    int mb_cur_max;
    unsigned lc_codepage;
    /* __crt_locale_data */
    int32_t refcount;
    unsigned lc_collate_cp, lc_time_cp;
    int lc_clike;
    crt_refcount lc_category[6];
    int32_t *lconv_intl_refcount, *lconv_num_refcount, *lconv_mon_refcount;
    crt_lconv *lconv;
    int32_t *ctype1_refcount;
    unsigned short *ctype1;
    const unsigned char *pclmap, *pcumap;
    crt_lc_time_data *lc_time_curr;
    WCHAR *locale_name[6];
    /* Titania's part */
    const tt_nls_locale *cat[6];
    UINT cp[6];
    unsigned lcid[6];
    crt_lconv lc;
    char *key;
    int32_t ctype1_ref;
    ms_locinfo_tagged ms;
};
struct crt_locale_struct { crt_locinfo *locinfo; crt_mbcinfo *mbcinfo; };
TT_ASSERT64(offsetof(crt_locinfo, lc_category) == 0x20, "UCRT __crt_locale_data layout");
TT_ASSERT64(offsetof(crt_locinfo, locale_name) == 0x128, "UCRT __crt_locale_data layout");
static_assert(MS_LOCINFO_MAGIC == CRT_MS_LOCINFO_MAGIC, "ms_locinfo magic");
static_assert(offsetof(crt_locale_struct, locinfo) == 0 && offsetof(crt_locinfo, pctype) == 0, "crt_locinfo fast offsets");
static_assert(offsetof(ms_locinfo, pctype) == CRT_MS_PCTYPE_OFF && offsetof(ms_locinfo, pclmap) == CRT_MS_PCLMAP_OFF && offsetof(ms_locinfo, pcumap) == CRT_MS_PCUMAP_OFF, "ms_locinfo fast offsets");
static_assert(offsetof(crt_locinfo, pclmap) == CRT_UCRT_PCLMAP_OFF && offsetof(crt_locinfo, pcumap) == CRT_UCRT_PCUMAP_OFF, "crt_locinfo case offsets");

namespace {
int32_t immortal = 1;
/* interned locales are immortal (never freed) and c_locale() cannot fail: on OOM their strings share an empty
 * one instead of NULL, which setlocale/localeconv callers would dereference */
char nomem_s[1];
WCHAR nomem_w[1];
char *keep(const std::string &s)
{
    char *p = (char *)malloc(s.size() + 1);
    if (!p) return nomem_s;
    memcpy(p, s.c_str(), s.size() + 1);
    return p;
}
WCHAR *wkeep(const std::string &s)
{
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size() + 1, nullptr, 0);
    WCHAR *w = (WCHAR *)malloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR));
    if (!w) return nomem_w;
    if (n > 0) tt_utf8_to_utf16(s.c_str(), (int)s.size() + 1, w, n); else w[0] = 0;
    return w;
}
WCHAR *wkeepw(const WCHAR *s)
{
    size_t n = tt_wcslen(s);
    WCHAR *w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!w) return nomem_w;
    memcpy(w, s, (n + 1) * sizeof(WCHAR));
    return w;
}
std::string u8(const WCHAR *w) { std::string s; int n = tt_utf16_to_utf8(w, -1, nullptr, 0); if (n > 1) { s.resize((size_t)n); tt_utf16_to_utf8(w, -1, s.data(), n); s.resize((size_t)n - 1); } return s; }
bool try_u8(const WCHAR *w, std::string &out)
{
    out.clear();
    int n = tt_utf16_to_utf8(w, -1, nullptr, 0);
    if (n <= 1) return true;
    if (!tt::try_str_reset_resize(out, (size_t)n)) return false;
    tt_utf16_to_utf8(w, -1, out.data(), n);
    out.resize((size_t)n - 1);
    return true;
}
/* a UTF-8 string in a category's code page, as the narrow forms give it to programs (bug: UTF-8) */
std::string narrow_in(const std::string &u, unsigned cp)
{
    if (cp == 65001) return u;
    bool ascii = true; for (unsigned char c : u) if (c >= 0x80) { ascii = false; break; }
    if (ascii) return u;
    std::u16string w((size_t)tt_utf8_to_utf16(u.c_str(), (int)u.size(), nullptr, 0), u'\0');
    if (!w.empty()) tt_utf8_to_utf16(u.c_str(), (int)u.size(), (WCHAR *)w.data(), (int)w.size());
    return crt_to_narrow(cp, (const WCHAR *)w.data(), w.size());
}
int info_int(const tt_nls_locale *l, DWORD t) { return (int)strtol(u8(tt_nls_str(l, t)).c_str(), nullptr, 10); }
/* "3;0" -> "\3", "3;2;0" -> "\3\2", "3" -> "\3\177" (no repeat) */
std::string grouping(const WCHAR *g)
{
    std::string r; bool repeat = false;
    for (const WCHAR *p = g; *p; p++) if (*p >= '0' && *p <= '9') { if (*p == '0' && !p[1]) { repeat = true; break; } r += (char)(*p - '0'); }
    if (!repeat && !r.empty()) r += (char)CHAR_MAX;
    return r;
}

/* the LC_TIME block: one allocation, strings after the struct */
const char *const c_wday_abbr[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
const char *const c_wday[7] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
const char *const c_mon_abbr[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
const char *const c_mon[12] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
std::vector<std::string> time_strings(const tt_nls_locale *l)
{
    std::vector<std::string> s;
    for (int i = 0; i < 7; i++) s.push_back(l ? u8(tt_nls_day(l, i, true)) : c_wday_abbr[i]);
    for (int i = 0; i < 7; i++) s.push_back(l ? u8(tt_nls_day(l, i, false)) : c_wday[i]);
    for (int i = 0; i < 12; i++) s.push_back(l ? u8(tt_nls_month(l, i, true)) : c_mon_abbr[i]);
    for (int i = 0; i < 12; i++) s.push_back(l ? u8(tt_nls_month(l, i, false)) : c_mon[i]);
    s.push_back(l ? u8(tt_nls_str(l, 0x28)) : "AM"); s.push_back(l ? u8(tt_nls_str(l, 0x29)) : "PM");
    s.push_back(l ? u8(tt_nls_str(l, 0x1F)) : "MM/dd/yy");
    s.push_back(l ? u8(tt_nls_str(l, 0x20)) : "dddd, MMMM dd, yyyy");
    s.push_back(l ? u8(tt_nls_str(l, 0x1003)) : "HH:mm:ss");
    s.push_back(l ? u8(tt_nls_name(l)) : "en-US");
    return s;
}
/* cp: the code page of the narrow strings (65001: the UTF-8 the strftime engine works in) */
crt_lc_time_data *time_block(const std::vector<std::string> &u8strs, void *(*alloc)(size_t), unsigned cp = 65001)
{
    std::vector<std::string> strs;
    for (const std::string &x : u8strs) strs.push_back(narrow_in(x, cp));
    size_t narrow = 0, wide = 0;
    std::vector<std::u16string> w;
    for (const std::string &x8 : u8strs) {
        const std::string &x = strs[w.size()];
        std::u16string u((size_t)tt_utf8_to_utf16(x8.c_str(), (int)x8.size(), nullptr, 0), u'\0');
        if (!u.empty()) tt_utf8_to_utf16(x8.c_str(), (int)x8.size(), (WCHAR *)u.data(), (int)u.size());
        narrow += x.size() + 1; wide += (u.size() + 1) * 2; w.push_back(u);
    }
    size_t total = sizeof(crt_lc_time_data) + narrow + wide + 8;
    crt_lc_time_data *d = (crt_lc_time_data *)alloc(total);
    if (!d) return nullptr;
    memset(d, 0, total);
    char *np = (char *)(d + 1);
    WCHAR *wp = (WCHAR *)(((uintptr_t)(np + narrow) + 1) & ~(uintptr_t)1);
    char **nslots[] = { d->wday_abbr, d->wday, d->month_abbr, d->month };
    WCHAR **wslots[] = { d->W_wday_abbr, d->W_wday, d->W_month_abbr, d->W_month };
    const int counts[] = { 7, 7, 12, 12 };
    size_t k = 0;
    auto put = [&](char **n, WCHAR **ws) {
        const std::string &x = strs[k]; const std::u16string &u = w[k]; k++;
        if (n) { *n = np; memcpy(np, x.c_str(), x.size() + 1); }
        np += x.size() + 1;
        *ws = wp; memcpy(wp, u.data(), u.size() * 2); wp[u.size()] = 0; wp += u.size() + 1;
    };
    for (int g = 0; g < 4; g++) for (int i = 0; i < counts[g]; i++) put(&nslots[g][i], &wslots[g][i]);
    put(&d->ampm[0], &d->W_ampm[0]); put(&d->ampm[1], &d->W_ampm[1]);
    put(&d->ww_sdatefmt, &d->W_ww_sdatefmt); put(&d->ww_ldatefmt, &d->W_ww_ldatefmt); put(&d->ww_timefmt, &d->W_ww_timefmt);
    put(nullptr, &d->W_ww_locale_name);
    d->ww_caltype = 1; d->refcount = 1;
    return d;
}
struct AsciiCaseMap {
    unsigned char data[128 + 256];
    constexpr AsciiCaseMap(bool upper) : data{} {
        for (int c = 0; c < 256; c++) {
            unsigned char v = (unsigned char)(upper ? (c >= 'a' && c <= 'z' ? c - 32 : c)
                                                    : (c >= 'A' && c <= 'Z' ? c + 32 : c));
            data[128 + c] = v;
            if (c >= 0x80) data[128 + c - 256] = v;
        }
    }
};
static constexpr AsciiCaseMap g_ascii_lower_map(false);
static constexpr AsciiCaseMap g_ascii_upper_map(true);

struct CLocalePctype {
    unsigned short data[128 + 256];
    constexpr CLocalePctype() : data{} {
        for (int c = 0; c < 256; c++) {
            unsigned short r = 0;
            if (c >= 'A' && c <= 'Z') r |= 1 | 0x100;
            if (c >= 'a' && c <= 'z') r |= 2 | 0x100;
            if (c >= '0' && c <= '9') r |= 4;
            if ((c >= 0x09 && c <= 0x0d) || c == ' ') r |= 8;
            if ((c >= 0x21 && c <= 0x2f) || (c >= 0x3a && c <= 0x40) ||
                (c >= 0x5b && c <= 0x60) || (c >= 0x7b && c <= 0x7e)) r |= 0x10;
            if ((c >= 0x00 && c <= 0x1f) || c == 0x7f) r |= 0x20;
            if (c == ' ') r |= 0x40;
            if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) r |= 0x80;
            data[128 + c] = r;
        }
    }
};
static constexpr CLocalePctype g_c_pctype_map{};

/* pclmap, pcumap: a code page's bytes in lower or upper case (cp 0: the "C" locale's), from index -128 as in the UCRT */
const unsigned char *case_map(unsigned cp, bool upper)
{
    unsigned char *m = (unsigned char *)malloc(128 + 256);
    if (!m) return nullptr;
    m += 128;
    for (int c = 0; c < 256; c++) {
        char ch = (char)c, out[4]; WCHAR w;
        m[c] = (unsigned char)(c >= 0x80 ? c : upper ? (c >= 'a' && c <= 'z' ? c - 32 : c) : (c >= 'A' && c <= 'Z' ? c + 32 : c));
        if (c >= 0x80 && cp && !tt_crt_cp_lead(cp, (unsigned char)c) && crt_mb_char(cp, &ch, 1, &w) == 1 && tt_nls_case(nullptr, upper, &w, 1, &w, 1) == 1
            && crt_wc_char(cp, w, out) == 1) m[c] = (unsigned char)out[0];
        if (c >= 0x80) m[c - 256] = m[c];
    }
    return m;
}

/* the "C" locale's code page: 0 (bytes = U+0000..U+00FF, ___lc_codepage_func() 0, as Windows' CRT) unless
 * the ANSI code page is UTF-8 (bug: always UTF-8, while argv, fopen and the A functions use the ANSI code page) */
unsigned c_locale_cp() { return tt_cp_is_utf8(tt_acp) ? 65001 : 0; }
/* one category: the locale (NULL = "C"), its code page and the name setlocale reports */
struct cat_spec { const tt_nls_locale *loc = nullptr; UINT cp = 65001; std::string name = "C"; };

pthread_mutex_t intern_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<crt_locinfo *> interned;
std::atomic<bool> crt_lconv_unsigned{false};
void free_uninterned_locinfo(crt_locinfo *li)
{
    auto drop_s = [](char *p) { if (p && p != nomem_s) free(p); };
    auto drop_w = [](WCHAR *p) { if (p && p != nomem_w) free(p); };
    drop_s(li->key);
    for (int i = 0; i < 6; i++) {
        drop_s(li->lc_category[i].locale);
        drop_w(li->lc_category[i].wlocale);
        drop_w(li->locale_name[i]);
    }
    if (li->pclmap && li->pclmap != crt_lower_ascii) free((void *)(li->pclmap - 128));
    if (li->pcumap && li->pcumap != crt_upper_ascii) free((void *)(li->pcumap - 128));
#ifdef __x86_64__
    free(li->ctype1);
#else
    tt_heap_free(li->ctype1);
#endif
    crt_lconv &c = li->lc;
    drop_s(c.decimal_point); drop_w(c.W_decimal_point);
    drop_s(c.thousands_sep); drop_w(c.W_thousands_sep);
    drop_s(c.grouping);
    drop_s(c.int_curr_symbol); drop_w(c.W_int_curr_symbol);
    drop_s(c.currency_symbol); drop_w(c.W_currency_symbol);
    drop_s(c.mon_decimal_point); drop_w(c.W_mon_decimal_point);
    drop_s(c.mon_thousands_sep); drop_w(c.W_mon_thousands_sep);
    drop_s(c.mon_grouping);
    drop_s(c.positive_sign); drop_w(c.W_positive_sign);
    drop_s(c.negative_sign); drop_w(c.W_negative_sign);
    free(li->lc_time_curr);
    delete li;
}
crt_locinfo *intern(const cat_spec *spec)   /* spec[1..5] */
{
    std::string key;
    for (int i = 1; i < 6; i++) { key += spec[i].name; key += '\n'; }
    tt::ScopedLock l(intern_lock);
    for (crt_locinfo *li : interned) if (key == li->key) return li;
    crt_locinfo *li = new (std::nothrow) crt_locinfo();
    if (!li) return nullptr;
    li->key = keep(key);
    if (li->key == nomem_s) { free_uninterned_locinfo(li); return nullptr; }
    li->refcount = 1;
    bool same = true;
    for (int i = 2; i < 6; i++) if (spec[i].name != spec[1].name) same = false;
    std::string composite, wcomposite;
    if (same) {
        std::string n1 = narrow_in(spec[1].name, spec[1].cp);
        if (!tt::try_str_reserve(wcomposite, spec[1].name.size())) { free_uninterned_locinfo(li); return nullptr; }
        composite = std::move(n1);
        wcomposite.assign(spec[1].name);
    } else {
        static const char *const names[6] = { "", "LC_COLLATE", "LC_CTYPE", "LC_MONETARY", "LC_NUMERIC", "LC_TIME" };
        std::string narrowed[6];
        size_t clen = 0, wlen = 0;
        for (int i = 1; i < 6; i++) {
            narrowed[i] = narrow_in(spec[i].name, spec[i].cp);
            size_t nlen = strlen(names[i]);
            if (!tt::checked_add(clen, (size_t)(i > 1) + nlen + 1 + narrowed[i].size(), &clen) ||
                !tt::checked_add(wlen, (size_t)(i > 1) + nlen + 1 + spec[i].name.size(), &wlen)) {
                free_uninterned_locinfo(li); return nullptr;
            }
        }
        if (!tt::try_str_reserve(composite, clen) || !tt::try_str_reserve(wcomposite, wlen)) {
            free_uninterned_locinfo(li); return nullptr;
        }
        for (int i = 1; i < 6; i++) {
            if (i > 1) { composite += ';'; wcomposite += ';'; }
            composite += names[i]; composite += '='; composite += narrowed[i];
            wcomposite += names[i]; wcomposite += '='; wcomposite += spec[i].name;
        }
    }
    li->lc_category[0].locale = keep(composite); li->lc_category[0].wlocale = wkeep(wcomposite);
    li->lc_category[0].refcount = li->lc_category[0].wrefcount = &immortal;
    for (int i = 1; i < 6; i++) {
        li->cat[i] = spec[i].loc; li->cp[i] = spec[i].loc ? spec[i].cp : c_locale_cp();
        li->lcid[i] = spec[i].loc ? tt_nls_lcid(spec[i].loc) : 0;
        li->lc_category[i].locale = keep(narrow_in(spec[i].name, spec[i].cp)); li->lc_category[i].wlocale = wkeep(spec[i].name);
        li->lc_category[i].refcount = li->lc_category[i].wrefcount = &immortal;
        li->locale_name[i] = spec[i].loc ? wkeepw(tt_nls_name(spec[i].loc)) : nullptr;
    }
    const tt_nls_locale *ct = li->cat[CRT_LC_CTYPE];
    UINT ccp = li->cp[CRT_LC_CTYPE];
    bool dbcs = (ccp == 932 || ccp == 936 || ccp == 949 || ccp == 950 || ccp == 1361);
    bool utf8 = ct && ccp == 65001;   /* a UTF-8 locale: 0xC2..0xF4 start a sequence and are nothing else, the other high bytes nothing at all */
    const WORD *base_pctype = tt_crt_pctype();
    if (!base_pctype) { free_uninterned_locinfo(li); return nullptr; }
    li->pctype = base_pctype;
    if (ct && !utf8) {
        li->pclmap = case_map(ccp, false);
        li->pcumap = case_map(ccp, true);
        if (!li->pclmap || !li->pcumap) { free_uninterned_locinfo(li); return nullptr; }
    } else {
        li->pclmap = crt_lower_ascii; li->pcumap = crt_upper_ascii;
    }
    if (ct) {
        typedef BOOL (WINAPI *gst_t)(DWORD, const WCHAR *, int, WORD *);
        static void *gst_slot_ = nullptr;
        const gst_t gst = (gst_t)tt_cached_builtin(&gst_slot_, "kernel32", "GetStringTypeW");
#ifdef __x86_64__
        unsigned short *tab = (unsigned short *)malloc((128 + 256) * sizeof(unsigned short));
#else
        unsigned short *tab = (unsigned short *)tt_heap_alloc((128 + 256) * sizeof(unsigned short), false);
        if (!tab) { free_uninterned_locinfo(li); return nullptr; }
#endif
        if (tab) {
            li->ctype1 = tab;
            li->pctype = tab += 128;
            memcpy(tab - 128, base_pctype - 128, (128 + 256) * sizeof(unsigned short));
            for (int c = 0x80; c < 256; c++) {
                char ch = (char)c; WCHAR w; WORD c1 = 0;
                if (utf8) tab[c] = c >= 0xC2 && c <= 0xF4 ? 0x8000 : 0;
                else if (tt_crt_cp_lead(ccp, (unsigned char)c)) tab[c] = 0x8000;   /* _LEADBYTE */
                else tab[c] = crt_mb_char(ccp, &ch, 1, &w) == 1 && gst(1 /* CT_CTYPE1 */, &w, 1, &c1) ? c1 & 0x1ff : 0;
                if (c < 255) tab[c - 256] = tab[c];   /* -1 stays EOF */
            }
        }
    }
    li->lc_codepage = ccp;
    li->mb_cur_max = !ct ? 1 : ccp == 65001 ? 4 : dbcs ? 2 : 1;
    li->lc_clike = !ct;
    li->lc_collate_cp = li->cp[CRT_LC_COLLATE];
    li->lc_time_cp = li->cp[CRT_LC_TIME];
    li->lconv_intl_refcount = li->lconv_num_refcount = li->lconv_mon_refcount = &immortal;
    li->ctype1_refcount = li->ctype1 ? &li->ctype1_ref : nullptr;
    li->ctype1_ref = 1;
    /* localeconv: numbers from LC_NUMERIC, money from LC_MONETARY */
    crt_lconv &c = li->lc;
    const tt_nls_locale *nl = li->cat[CRT_LC_NUMERIC], *ml = li->cat[CRT_LC_MONETARY];
    unsigned ncp = li->cp[CRT_LC_NUMERIC], mcp = li->cp[CRT_LC_MONETARY];   /* the narrow strings in their category's code page */
    auto both = [](const std::string &s, char **n, WCHAR **w, unsigned cp) { *n = keep(narrow_in(s, cp)); if (w) *w = wkeep(s); };
    both(nl ? u8(tt_nls_str(nl, 0x0E)) : ".", &c.decimal_point, &c.W_decimal_point, ncp);
    both(nl ? u8(tt_nls_str(nl, 0x0F)) : "", &c.thousands_sep, &c.W_thousands_sep, ncp);
    both(nl ? grouping(tt_nls_str(nl, 0x10)) : "", &c.grouping, nullptr, ncp);
    both(ml ? u8(tt_nls_str(ml, 0x15)) : "", &c.int_curr_symbol, &c.W_int_curr_symbol, mcp);
    both(ml ? u8(tt_nls_str(ml, 0x14)) : "", &c.currency_symbol, &c.W_currency_symbol, mcp);
    both(ml ? u8(tt_nls_str(ml, 0x16)) : "", &c.mon_decimal_point, &c.W_mon_decimal_point, mcp);
    both(ml ? u8(tt_nls_str(ml, 0x17)) : "", &c.mon_thousands_sep, &c.W_mon_thousands_sep, mcp);
    both(ml ? grouping(tt_nls_str(ml, 0x18)) : "", &c.mon_grouping, nullptr, mcp);
    both(ml ? u8(tt_nls_str(ml, 0x50)) : "", &c.positive_sign, &c.W_positive_sign, mcp);
    both(ml ? u8(tt_nls_str(ml, 0x51)) : "", &c.negative_sign, &c.W_negative_sign, mcp);
    char def_val = crt_lconv_unsigned.load(std::memory_order_acquire) ? (char)UCHAR_MAX : CHAR_MAX;
    c.int_frac_digits = ml ? (char)info_int(ml, 0x1A) : def_val;
    c.frac_digits = ml ? (char)info_int(ml, 0x19) : def_val;
    c.p_cs_precedes = ml ? (char)info_int(ml, 0x54) : def_val;
    c.p_sep_by_space = ml ? (char)info_int(ml, 0x55) : def_val;
    c.n_cs_precedes = ml ? (char)info_int(ml, 0x56) : def_val;
    c.n_sep_by_space = ml ? (char)info_int(ml, 0x57) : def_val;
    c.p_sign_posn = ml ? (char)info_int(ml, 0x52) : def_val;
    c.n_sign_posn = ml ? (char)info_int(ml, 0x53) : def_val;
    li->lconv = &li->lc;
    li->lc_time_curr = time_block(time_strings(li->cat[CRT_LC_TIME]), malloc);
    if (!li->lc_time_curr) { free_uninterned_locinfo(li); return nullptr; }
    ms_locinfo &m = li->ms.v;
    li->ms.magic[0] = MS_LOCINFO_MAGIC;
    m.refcount = 1; m.lc_codepage = li->lc_codepage; m.lc_collate_cp = li->lc_collate_cp; m.lc_clike = li->lc_clike; m.mb_cur_max = li->mb_cur_max;
    for (int i = 0; i < 6; i++) {
        m.lc_handle[i] = li->lcid[i];
        m.lc_id[i] = { (unsigned short)li->lcid[i], (unsigned short)li->lcid[i], (unsigned short)li->cp[i] };
        m.lc_category[i] = li->lc_category[i];
    }
    m.lconv_intl_refcount = li->lconv_intl_refcount; m.lconv_num_refcount = li->lconv_num_refcount; m.lconv_mon_refcount = li->lconv_mon_refcount;
    m.lconv = li->lconv; m.ctype1_refcount = li->ctype1_refcount; m.ctype1 = li->ctype1; m.pctype = li->pctype;
    m.pclmap = li->pclmap; m.pcumap = li->pcumap; m.lc_time_curr = li->lc_time_curr;
    if (!tt::try_vec_grow(interned, interned.size() + 1)) { free_uninterned_locinfo(li); return nullptr; }
    interned.push_back(li);
    return li;
}

std::atomic<crt_locinfo *> c_locinfo;
/* Independent locale state per CRT (Win11 26100 RUN22 FF 2: msvcrt.dll and ucrtbase.dll share nothing).
 * Index 0 = msvcrt.dll, 1 = ucrtbase.dll. crt_pctype_fast[u] follows that CRT's global locale until a
 * thread enables per-thread locale in that CRT (then NULL for good: every is*() asks current(u)). */
struct crt_locale_state {
    std::atomic<crt_locinfo *> global_locinfo{nullptr};
    std::atomic<bool> per_thread_used{false};
    crt_locinfo *locinfo_fast{nullptr};
    std::atomic<int> default_per_thread{0};
    std::atomic<bool> locale_ever_changed{false};
    pthread_mutex_t pctype_fast_lock = PTHREAD_MUTEX_INITIALIZER;
};
crt_locale_state loc_state[2];
static WINAPI void pctype_fast_refresh(bool ucrt)
{
    int u = ucrt ? 1 : 0;
    crt_locale_state &st = loc_state[u];
    pthread_mutex_lock(&st.pctype_fast_lock);   /* the global locale is read under the lock: the last refresh wins */
    crt_locinfo *g = st.global_locinfo.load(std::memory_order_acquire);
    if (!g) g = c_locinfo.load(std::memory_order_acquire);
    if (g && st.per_thread_used.load(std::memory_order_acquire)) g = nullptr;
    __atomic_store_n(&st.locinfo_fast, g, __ATOMIC_RELEASE);
    __atomic_store_n(&crt_pctype_fast[u], g ? g->pctype : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&crt_lower_fast[u], g ? g->pclmap : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&crt_upper_fast[u], g ? g->pcumap : nullptr, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&st.pctype_fast_lock);
}
void sync_legacy_globals(const crt_locinfo *li);
WINAPI crt_locinfo *c_locale()
{
    crt_locinfo *li = c_locinfo.load(std::memory_order_acquire);
    if (!li) {
        cat_spec spec[6];
        li = intern(spec);
        if (!li) return nullptr;
        c_locinfo.store(li, std::memory_order_release);
        if (!loc_state[0].global_locinfo.load(std::memory_order_acquire)) sync_legacy_globals(li);
        pctype_fast_refresh(false);
        pctype_fast_refresh(true);
    }
    return li;
}
/* _configthreadlocale: per-thread locales per CRT; the global default applies to threads that never chose */
__thread int thread_mode[2];            /* 0 = the default, 1 = per thread, 2 = global */
__thread crt_locinfo *thread_locinfo[2];
bool per_thread(bool ucrt)
{
    int u = ucrt ? 1 : 0;
    return thread_mode[u] ? thread_mode[u] == 1 : loc_state[u].default_per_thread.load(std::memory_order_relaxed) != 0;
}
WINAPI crt_locinfo *global(bool ucrt)
{
    crt_locinfo *g = loc_state[ucrt ? 1 : 0].global_locinfo.load(std::memory_order_acquire);
    return g ? g : c_locale();
}
WINAPI crt_locinfo *current(bool ucrt)
{
    int u = ucrt ? 1 : 0;
    if (per_thread(ucrt)) { if (!thread_locinfo[u]) thread_locinfo[u] = global(ucrt); return thread_locinfo[u]; }
    return global(ucrt);
}
void sync_legacy_globals(const crt_locinfo *li)
{
#ifdef __x86_64__
    __atomic_store_n(&crt_lc_codepage, li->lc_codepage, __ATOMIC_RELEASE);
    __atomic_store_n(&crt_lc_collate_cp, (int)li->lc_collate_cp, __ATOMIC_RELEASE);
    for (int i = 0; i < 6; i++)
        __atomic_store_n(&crt_lc_handle[i], (DWORD)li->lcid[i], __ATOMIC_RELEASE);
#else
    if (CrtLocaleLowData *d = crt_locale_low()) {
        __atomic_store_n(&d->lc_codepage, li->lc_codepage, __ATOMIC_RELEASE);
        __atomic_store_n(&d->lc_collate_cp, (int)li->lc_collate_cp, __ATOMIC_RELEASE);
        for (int i = 0; i < 6; i++)
            __atomic_store_n(&d->lc_handle[i], (DWORD)li->lcid[i], __ATOMIC_RELEASE);
    }
#endif
    __atomic_store_n(&tt_crt::ctype_ptr, (WORD *)li->pctype, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_crt::mb_cur_max_var, li->mb_cur_max, __ATOMIC_RELEASE);
#ifndef __x86_64__
    if (WORD **pct = tt_crt_low_pctype_slot())
        __atomic_store_n(pct, (WORD *)li->pctype, __ATOMIC_RELEASE);
    if (int *mb = tt_crt_low_mb_cur_max_slot())
        __atomic_store_n(mb, li->mb_cur_max, __ATOMIC_RELEASE);
#endif
}
WINAPI void set_current(bool ucrt, crt_locinfo *li)
{
    int u = ucrt ? 1 : 0;
    if (per_thread(ucrt)) thread_locinfo[u] = li;
    else {
        loc_state[u].global_locinfo.store(li, std::memory_order_release);
        if (!ucrt) sync_legacy_globals(li);
        pctype_fast_refresh(ucrt);
    }
}

/* legacy CRT language/country/3-letter aliases -> BCP-47 tag (formatted as Language_Country.CP) */
const char *crt_alias_bcp47(const std::string &base)
{
    static const struct { const char *alias, *bcp; } tbl[] = {
        { "american", "en-US" }, { "american english", "en-US" }, { "american-english", "en-US" },
        { "english-american", "en-US" }, { "english-us", "en-US" }, { "english-usa", "en-US" },
        { "enu", "en-US" }, { "us", "en-US" }, { "usa", "en-US" }, { "english", "en-US" },
        { "australian", "en-AU" }, { "english-aus", "en-AU" }, { "ena", "en-AU" },
        { "belgian", "nl-BE" }, { "dutch-belgian", "nl-BE" }, { "nlb", "nl-BE" },
        { "canadian", "en-CA" }, { "english-can", "en-CA" }, { "enc", "en-CA" },
        { "english-nz", "en-NZ" }, { "enz", "en-NZ" },
        { "british", "en-GB" }, { "english-uk", "en-GB" }, { "eng", "en-GB" }, { "uk", "en-GB" },
        { "chinese", "zh-CN" }, { "chinese-simplified", "zh-CN" }, { "chs", "zh-CN" },
        { "chinese-traditional", "zh-TW" }, { "cht", "zh-TW" },
        { "csy", "cs-CZ" }, { "czech", "cs-CZ" },
        { "dan", "da-DK" }, { "danish", "da-DK" },
        { "dea", "de-AT" }, { "german-austrian", "de-AT" },
        { "des", "de-CH" }, { "german-swiss", "de-CH" }, { "swiss", "de-CH" },
        { "deu", "de-DE" }, { "german", "de-DE" },
        { "nld", "nl-NL" }, { "dutch", "nl-NL" },
        { "ell", "el-GR" }, { "greek", "el-GR" },
        { "esm", "es-MX" }, { "spanish-mexican", "es-MX" },
        { "esn", "es-ES" }, { "esp", "es-ES" }, { "spanish-modern", "es-ES" }, { "spanish", "es-ES" },
        { "fin", "fi-FI" }, { "finnish", "fi-FI" },
        { "fra", "fr-FR" }, { "french", "fr-FR" },
        { "frb", "fr-BE" }, { "french-belgian", "fr-BE" },
        { "frc", "fr-CA" }, { "french-canadian", "fr-CA" },
        { "frs", "fr-CH" }, { "french-swiss", "fr-CH" },
        { "hun", "hu-HU" }, { "hungarian", "hu-HU" },
        { "isl", "is-IS" }, { "icelandic", "is-IS" },
        { "ita", "it-IT" }, { "italian", "it-IT" },
        { "its", "it-CH" }, { "italian-swiss", "it-CH" },
        { "jpn", "ja-JP" }, { "japanese", "ja-JP" },
        { "kor", "ko-KR" }, { "korean", "ko-KR" },
        { "nor", "nb-NO" }, { "norwegian", "nb-NO" }, { "norwegian-bokmal", "nb-NO" },
        { "non", "nn-NO" }, { "norwegian-nynorsk", "nn-NO" },
        { "plk", "pl-PL" }, { "polish", "pl-PL" },
        { "ptb", "pt-BR" }, { "portuguese", "pt-BR" }, { "portuguese-brazilian", "pt-BR" },
        { "ptg", "pt-PT" },
        { "rus", "ru-RU" }, { "russian", "ru-RU" },
        { "sky", "sk-SK" }, { "slovak", "sk-SK" },
        { "sve", "sv-SE" }, { "swedish", "sv-SE" },
        { "trk", "tr-TR" }, { "turkish", "tr-TR" },
        /* Win10/11 canonical names that differ from ICU English names, so setlocale() round-trips */
        { "chinese (simplified)_china", "zh-CN" }, { "chinese (simplified)_people's republic of china", "zh-CN" },
        { "chinese (traditional)_taiwan", "zh-TW" },
        { "korean_korea", "ko-KR" },
        { "norwegian bokm\xc3\xa5l_norway", "nb-NO" }, { "norwegian bokm\xe5l_norway", "nb-NO" },
        { "norwegian (bokm\xc3\xa5l)_norway", "nb-NO" }, { "norwegian (bokm\xe5l)_norway", "nb-NO" },
        { "norwegian (bokmal)_norway", "nb-NO" },
        { "norwegian-nynorsk_norway", "nn-NO" }, { "norwegian (nynorsk)_norway", "nn-NO" },
        { "turkish_t\xc3\xbcrkiye", "tr-TR" }, { "turkish_t\xfcrkiye", "tr-TR" }, { "turkish_turkey", "tr-TR" },
    };
    for (const auto &e : tbl) if (!strcasecmp(base.c_str(), e.alias)) return e.bcp;
    return nullptr;
}
/* Win10/11 CRT canonical "Language_Country" (UTF-8; narrowed to category CP in intern()) */
std::string crt_canonical_name(const tt_nls_locale *l)
{
    std::string tag = u8(tt_nls_name(l));
    if (tag == "zh-CN") return "Chinese (Simplified)_China";
    if (tag == "zh-TW") return "Chinese (Traditional)_Taiwan";
    if (tag == "ko-KR") return "Korean_Korea";
    if (tag == "nb-NO") return "Norwegian Bokm\xc3\xa5l_Norway";
    if (tag == "nn-NO") return "Norwegian-Nynorsk_Norway";
    char n[300]; tt_nls_crt_name(l, n, sizeof n);
    return n;
}
bool is_bcp47_like(const std::string &base)
{
    size_t dash = base.find('-');
    if (dash != 2 && dash != 3) return false;
    for (size_t i = 0; i < dash; i++) {
        unsigned char c = (unsigned char)base[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return false;
    }
    size_t rest = base.size() - dash - 1;
    if (rest < 2) return false;
    for (size_t i = dash + 1; i < base.size(); i++) {
        unsigned char c = (unsigned char)base[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) && c != '-') return false;
    }
    return true;
}
bool valid_codepage(UINT cp)
{
    static void *slot;
    using fn_t = BOOL (WINAPI *)(UINT);
    auto fn = (fn_t)tt_cached_builtin(&slot, "kernel32", "IsValidCodePage");
    return fn ? fn(cp) != 0 : true;
}
/* the setlocale name of one category */
bool resolve(const char *s, cat_spec *out, bool ucrt)
{
    std::string orig = s, base = s, suffix;
    size_t dot = base.rfind('.');
    bool cp_given = dot != std::string::npos;
    if (cp_given) { suffix = base.substr(dot); base.resize(dot); }
    /* msvcrt.dll rejects UTF-8 codepage and BCP-47 tags; UCRT accepts both */
    const char *alias = crt_alias_bcp47(base);
    bool bcp = !alias && is_bcp47_like(base);
    if (!ucrt && bcp) return false;
    /* a tag takes no other code page than UTF-8 (Win11 26100: "fa-IR.1256" and "fr-FR.1252" are refused) */
    if (bcp && cp_given && isdigit((unsigned char)suffix[1]) && strtoul(suffix.c_str() + 1, nullptr, 10) != 65001) return false;
    std::string query = alias ? (std::string(alias) + suffix) : orig;
    UINT cp; bool ok;
    const tt_nls_locale *l = tt_nls_from_crt(query.c_str(), &cp, &ok);
    if (!ok) return false;
    if (!l) { *out = cat_spec(); return true; }
    if (!ucrt && cp == 65001) return false;
    if (cp_given && cp != 65001 && !valid_codepage(cp)) return false;
    out->loc = l; out->cp = cp;
    std::string cps = cp == 65001 ? "utf8" : std::to_string(cp);
    size_t us = base.find('_');
    if ((us == 2 || us == 3) && base[0] >= 'a' && base[0] <= 'z' && base.size() == us + 3 && base[us + 1] >= 'A' && base[us + 1] <= 'Z' &&
        base[us + 2] >= 'A' && base[us + 2] <= 'Z')
        out->name = s;   /* "en_US.UTF-8": the name as given (not the legacy "deu_deu") */
    else if (bcp) out->name = u8(tt_nls_name(l)) + (cp_given ? "." + cps : "");
    else out->name = crt_canonical_name(l) + "." + cps;
    return true;
}
/* LC_ALL with "LC_COLLATE=...;LC_CTYPE=...", or one name for every category */
bool apply(int cat, const char *s, cat_spec *spec, bool ucrt)
{
    if (cat == CRT_LC_ALL && !strncmp(s, "LC_", 3)) {
        static const char *const names[6] = { "", "LC_COLLATE=", "LC_CTYPE=", "LC_MONETARY=", "LC_NUMERIC=", "LC_TIME=" };
        std::string str = s;
        size_t pos = 0;
        while (pos < str.size()) {
            size_t end = str.find(';', pos);
            std::string part = str.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
            int c = 0;
            for (int i = 1; i < 6; i++) if (!part.compare(0, strlen(names[i]), names[i])) c = i;
            if (!c || !resolve(part.c_str() + strlen(names[c]), &spec[c], ucrt)) return false;
            if (end == std::string::npos) break;
            pos = end + 1;
        }
        return true;
    }
    cat_spec one;
    if (!resolve(s, &one, ucrt)) return false;
    if (cat == CRT_LC_ALL) for (int i = 1; i < 6; i++) spec[i] = one;
    else spec[cat] = one;
    return true;
}
void spec_from(const crt_locinfo *li, cat_spec *spec)
{
    for (int i = 1; i < 6; i++) { spec[i].loc = li->cat[i]; spec[i].cp = li->cp[i]; spec[i].name = u8(li->lc_category[i].wlocale); }
}
} // namespace

static CDECL __attribute__((noinline, cold)) crt_locinfo *current_slow_ms(void) { return current(false); }
static CDECL __attribute__((noinline, cold)) crt_locinfo *ucrt_current_slow_ms(void) { return current(true); }
template <bool U = false> static inline crt_locinfo *current_fast_ms(void)
{
    crt_locinfo *li = __atomic_load_n(&loc_state[U ? 1 : 0].locinfo_fast, __ATOMIC_ACQUIRE);
    return __builtin_expect(li != nullptr, 1) ? li : (U ? ucrt_current_slow_ms() : current_slow_ms());
}
WINAPI __attribute__((no_stack_protector)) crt_locinfo *crt_locinfo_of(void *locale, bool ucrt)
{
    if (!locale) return ucrt ? current_fast_ms<true>() : current_fast_ms<false>();
    char *p = (char *)((crt_locale_struct *)locale)->locinfo;
    if (((uintptr_t)p & 63) == 32 && *(uint64_t *)(p - 32) == MS_LOCINFO_MAGIC) p -= offsetof(crt_locinfo, ms) + 32;
    return (crt_locinfo *)p;
}
const tt_nls_locale *crt_category(crt_locinfo *li, int cat) { return li->cat[cat]; }
const char *crt_decimal_point(void *locale, bool ucrt) { return crt_locinfo_of(locale, ucrt)->lconv->decimal_point; }
const WCHAR *crt_decimal_point_w(void *locale, bool ucrt) { return crt_locinfo_of(locale, ucrt)->lconv->W_decimal_point; }
const crt_lc_time_data *crt_time_data(void *locale, bool ucrt) { return crt_locinfo_of(locale, ucrt)->lc_time_curr; }

/* ================================================================== setlocale and friends */

namespace tt_crt { bool crt_locale_was_changed(bool ucrt) { return loc_state[ucrt ? 1 : 0].locale_ever_changed.load(std::memory_order_acquire); } }

template <crt_dll D> static crt_locinfo *setlocale_locinfo_(int cat, const char *s, bool ucrt)
{
    if (cat < 0 || cat > 5) { crt_refuse<D>(); return nullptr; }
    tt::KeepErrno ke;
    crt_locinfo *cur = current(ucrt);
    if (!cur) return nullptr;
    if (!s) return cur;
    if (s[0] == 'C' && !s[1]) {
        crt_locinfo *cl = c_locale();
        if (!cl) return nullptr;
        if (cur == cl || (cat != CRT_LC_ALL && !cur->cat[cat])) return cur;
        if (cat == CRT_LC_ALL) {
            int u = ucrt ? 1 : 0;
#ifdef __x86_64__
            __atomic_add_fetch(&crt_setlc_active[u], 1, __ATOMIC_ACQ_REL);
            set_current(ucrt, cl);
            __atomic_sub_fetch(&crt_setlc_active[u], 1, __ATOMIC_ACQ_REL);
#else
            CrtLocaleLowData *d = crt_locale_low();
            if (d) __atomic_add_fetch(&d->setlc_active[u], 1, __ATOMIC_ACQ_REL);
            set_current(ucrt, cl);
            if (d) __atomic_sub_fetch(&d->setlc_active[u], 1, __ATOMIC_ACQ_REL);
#endif
            return cl;
        }
    } else if (s[0] && cur->lc_category[cat].locale && !strcmp(cur->lc_category[cat].locale, s)) {
        return cur;
    }
    int u = ucrt ? 1 : 0;
#ifdef __x86_64__
    unsigned int *setlc_cell = &crt_setlc_active[u];
#else
    CrtLocaleLowData *d = crt_locale_low();
    unsigned int *setlc_cell = d ? &d->setlc_active[u] : nullptr;
#endif
    if (setlc_cell) __atomic_add_fetch(setlc_cell, 1, __ATOMIC_ACQ_REL);
    cat_spec spec[6];
    spec_from(cur, spec);
    if (!apply(cat, s, spec, ucrt)) {
        if (setlc_cell) __atomic_sub_fetch(setlc_cell, 1, __ATOMIC_ACQ_REL);
        return nullptr;
    }
    crt_locinfo *li = intern(spec);
    if (!li) {
        if (setlc_cell) __atomic_sub_fetch(setlc_cell, 1, __ATOMIC_ACQ_REL);
        return nullptr;
    }
    if (li != c_locale()) loc_state[u].locale_ever_changed.store(true, std::memory_order_release);
    set_current(ucrt, li);
    if (setlc_cell) __atomic_sub_fetch(setlc_cell, 1, __ATOMIC_ACQ_REL);
    return li;
}
template <crt_dll D> static char *setlocale_(int cat, const char *s, bool ucrt)
{
    crt_locinfo *li = setlocale_locinfo_<D>(cat, s, ucrt);
    return li ? li->lc_category[cat].locale : nullptr;
}
static CDECL char *tt_setlocale(int cat, const char *s) { return setlocale_<CRT_MSVCRT>(cat, s, false); }
static CDECL char *ucrt_setlocale(int cat, const char *s) { return setlocale_<CRT_UCRT>(cat, s, true); }
WINAPI void crt_lconv_init_unsigned(void)
{
    c_locale();
    tt::ScopedLock l(intern_lock);
    crt_lconv_unsigned.store(true, std::memory_order_release);
    for (crt_locinfo *li : interned) {
        if (li->cat[CRT_LC_MONETARY]) continue;
        crt_lconv &c = li->lc;
        __atomic_store_n(&c.int_frac_digits, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.frac_digits, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.p_cs_precedes, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.p_sep_by_space, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.n_cs_precedes, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.n_sep_by_space, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.p_sign_posn, (char)UCHAR_MAX, __ATOMIC_RELEASE);
        __atomic_store_n(&c.n_sign_posn, (char)UCHAR_MAX, __ATOMIC_RELEASE);
    }
}
void tt_crt_locale_startup(void)
{
    if (!loc_state[0].global_locinfo.load(std::memory_order_acquire)) {
        unsigned cp = c_locale_cp();
#ifdef __x86_64__
        __atomic_store_n(&crt_lc_codepage, cp, __ATOMIC_RELEASE);
        __atomic_store_n(&crt_lc_collate_cp, (int)cp, __ATOMIC_RELEASE);
#else
        if (CrtLocaleLowData *d = crt_locale_low()) {
            __atomic_store_n(&d->lc_codepage, cp, __ATOMIC_RELEASE);
            __atomic_store_n(&d->lc_collate_cp, (int)cp, __ATOMIC_RELEASE);
        }
#endif
    }
}
__attribute__((constructor)) static void crt_locale_init_globals(void) { tt_crt_locale_startup(); }
#ifdef __x86_64__
template <bool U> static CDECL unsigned int setlc_active_func_(void) { TT_LEAF(); return __atomic_load_n(&crt_setlc_active[U ? 1 : 0], __ATOMIC_ACQUIRE); }
template <bool U> static CDECL unsigned int *unguarded_readlc_active_add_func_(void) { TT_LEAF(); return &crt_unguarded_readlc_active[U ? 1 : 0]; }
#else
template <bool U> static CDECL unsigned int setlc_active_func_(void) { TT_LEAF(); CrtLocaleLowData *d = crt_locale_low(); return d ? __atomic_load_n(&d->setlc_active[U ? 1 : 0], __ATOMIC_ACQUIRE) : 0u; }
template <bool U> static CDECL unsigned int *unguarded_readlc_active_add_func_(void) { TT_LEAF(); CrtLocaleLowData *d = crt_locale_low(); return d ? &d->unguarded_readlc_active[U ? 1 : 0] : nullptr; }
#endif
template <crt_dll D> static WCHAR *wsetlocale_(int cat, const WCHAR *s, bool ucrt)
{
    if (cat < 0 || cat > 5) { crt_refuse<D>(); return nullptr; }
    const char *cs = nullptr;
    std::string a;
    if (s) {
        if (s[0] == 'C' && !s[1]) cs = "C";
        else {
            if (!try_u8(s, a)) { errno = ENOMEM; return nullptr; }
            cs = a.c_str();
        }
    }
    crt_locinfo *li = setlocale_locinfo_<D>(cat, cs, ucrt);
    return li ? li->lc_category[cat].wlocale : nullptr;
}
static CDECL WCHAR *tt__wsetlocale(int cat, const WCHAR *s) { return wsetlocale_<CRT_MSVCRT>(cat, s, false); }
static CDECL WCHAR *ucrt__wsetlocale(int cat, const WCHAR *s) { return wsetlocale_<CRT_UCRT>(cat, s, true); }
static crt_locale_struct *make_locale(int cat, const char *s, bool ucrt)
{
    if (cat < 0 || cat > 5 || !s) { errno = EINVAL; return nullptr; }
    if (s[0] == 'C' && !s[1]) {
        crt_locinfo *li = c_locale();
        if (!li) { errno = ENOMEM; return nullptr; }
        crt_locale_struct *l = (crt_locale_struct *)tt_heap_alloc(sizeof *l, false);
        if (!l) return nullptr;
        l->locinfo = li; l->mbcinfo = &utf8_mbc;
        return l;
    }
    cat_spec spec[6];
    if (!apply(cat, s, spec, ucrt)) return nullptr;
    crt_locale_struct *l = (crt_locale_struct *)tt_heap_alloc(sizeof *l, false);
    if (!l) return nullptr;
    crt_locinfo *li = intern(spec);
    if (!li) { tt_heap_free(l); errno = ENOMEM; return nullptr; }
    l->locinfo = li; l->mbcinfo = &utf8_mbc;
    return l;
}
/* msvcrt.dll's: the same object with its own view of the locale data */
static void *ms_locale(crt_locale_struct *l) { if (l) l->locinfo = (crt_locinfo *)&l->locinfo->ms.v; return l; }
static CDECL void *ucrt__create_locale(int cat, const char *s) { return make_locale(cat, s, true); }
static CDECL void *tt__create_locale(int cat, const char *s) { return ms_locale(make_locale(cat, s, false)); }
static crt_locale_struct *wmake_locale(int cat, const WCHAR *s, bool ucrt)
{
    if (!s) { errno = EINVAL; return nullptr; }
    if (s[0] == 'C' && !s[1]) return make_locale(cat, "C", ucrt);
    std::string a;
    if (!try_u8(s, a)) { errno = ENOMEM; return nullptr; }
    return make_locale(cat, a.c_str(), ucrt);
}
static CDECL void *ucrt__wcreate_locale(int cat, const WCHAR *s) { return wmake_locale(cat, s, true); }
static CDECL void *tt__wcreate_locale(int cat, const WCHAR *s) { return ms_locale(wmake_locale(cat, s, false)); }
static CDECL void tt__free_locale(void *l) { if (l) tt_heap_free(l); }
static crt_locale_struct *current_locale(bool ucrt)
{
    crt_locale_struct *l = (crt_locale_struct *)tt_heap_alloc(sizeof *l, false);
    if (l) { l->locinfo = current(ucrt); l->mbcinfo = &utf8_mbc; }
    return l;
}
static CDECL void *ucrt__get_current_locale(void) { return current_locale(true); }
static CDECL void *tt__get_current_locale(void) { return ms_locale(current_locale(false)); }
/* _ENABLE_PER_THREAD_LOCALE 1, _DISABLE_PER_THREAD_LOCALE 2, *_GLOBAL 0x100 / 0x200, -1 resets to the default */
template <bool U> static CDECL int configthreadlocale_(int mode)
{
    int u = U ? 1 : 0;
    int old = per_thread(U) ? 1 : 2;
    if (mode == 1 || mode == 0x100) { loc_state[u].per_thread_used.store(true, std::memory_order_release); pctype_fast_refresh(U); }
    switch (mode) {
    case 0: break;
    case 1: if (!per_thread(U)) thread_locinfo[u] = global(U); thread_mode[u] = 1; break;
    case 2: thread_mode[u] = 2; break;
    case 0x100: loc_state[u].default_per_thread = 1; break;
    case 0x200: loc_state[u].default_per_thread = 0; break;
    case -1: thread_mode[u] = 0; loc_state[u].default_per_thread = 0; break;
    default: crt_einval(); return -1;
    }
    return old;
}
template <bool U> static CDECL void *localeconv_(void) { return current(U)->lconv; }
WINAPI unsigned crt_ctype_cp(void *locale, bool ucrt)
{
    crt_locinfo *li = crt_locinfo_of(locale, ucrt);
    if (locale) {   /* match Windows UCRT locinfo pointer indirection */
        (void)*(const volatile unsigned short *)li->pctype;
        (void)*(const volatile unsigned char *)li->pclmap;
        (void)*(const volatile unsigned char *)li->pcumap;
        (void)*(const volatile char *)li->lconv->decimal_point;
    }
    return li->lc_codepage;
}
unsigned crt_time_cp(void *locale, bool ucrt) { return crt_locinfo_of(locale, ucrt)->lc_time_cp; }
int crt_mb_char(unsigned cp, const char *s, size_t n, WCHAR *w)
{
    if (!n) return -2;
    unsigned char c = (unsigned char)s[0];
    if (!c) { *w = 0; return 0; }
    if (cp == 65001) {
        size_t len = c < 0x80 ? 1 : c < 0xC2 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF5 ? 4 : 0;
        if (!len) return -1;
        for (size_t i = 1; i < len; i++) { if (i >= n) return -2; if (((unsigned char)s[i] & 0xC0) != 0x80) return -1; }
        WCHAR u[2];
        if (tt_utf8_to_utf16(s, (int)len, u, 2) < 1) return -1;
        *w = len == 4 ? 0xFFFD : u[0];   /* beyond the BMP: one wchar_t cannot hold it */
        return (int)len;
    }
    const cp_table *t = cp ? tt_cp_find(cp) : nullptr;
    if (!t) { *w = c; return 1; }
    int len = t->maxchar == 2 && tt_cp_lead(t, c) ? 2 : 1;
    if ((size_t)len > n) return -2;
    if (len == 2 && !s[1]) return -1;
    WCHAR x;
    if (tt_cp_mbstowcs(t, 8 /* MB_ERR_INVALID_CHARS */, s, len, &x, 1) != 1) return -1;
    *w = x;
    return len;
}
int crt_wc_char(unsigned cp, WCHAR c, char *out)
{
    if (cp == 65001) return (c >= 0xD800 && c <= 0xDFFF) ? -1 : tt_utf16_to_utf8(&c, 1, out, 4);
    const cp_table *t = cp ? tt_cp_find(cp) : nullptr;
    if (!t) { if (c > 0xFF) return -1; out[0] = (char)c; return 1; }
    BOOL used = FALSE;
    int k = tt_cp_wcstombs(t, 0, &c, 1, out, 4, nullptr, &used);   /* best fit as Windows' CRT; the default char fails */
    return k <= 0 || used ? -1 : k;
}
std::u16string crt_to_wide(unsigned cp, const char *s, size_t n)
{
    std::u16string r;
    if (!n) return r;
    if (cp == 65001 || (cp && tt_cp_find(cp))) {
        int k = cp == 65001 ? tt_utf8_to_utf16(s, (int)n, nullptr, 0) : tt_mb_to_utf16(cp, s, (int)n, nullptr, 0);
        if (k > 0) {
            r.resize((size_t)k);
            if (cp == 65001) tt_utf8_to_utf16(s, (int)n, (WCHAR *)&r[0], k); else tt_mb_to_utf16(cp, s, (int)n, (WCHAR *)&r[0], k);
            return r;
        }
    }
    for (size_t i = 0; i < n; i++) r.push_back((unsigned char)s[i]);
    return r;
}
std::string crt_to_narrow(unsigned cp, const WCHAR *w, size_t n)
{
    std::string r;
    if (!n) return r;
    if (cp == 65001 || (cp && tt_cp_find(cp))) {
        int k = cp == 65001 ? tt_utf16_to_utf8(w, (int)n, nullptr, 0) : tt_utf16_to_mb(cp, w, (int)n, nullptr, 0);
        if (k > 0) {
            r.resize((size_t)k);
            if (cp == 65001) tt_utf16_to_utf8(w, (int)n, &r[0], k); else tt_utf16_to_mb(cp, w, (int)n, &r[0], k);
        }
        return r;
    }
    for (size_t i = 0; i < n; i++) r.push_back(w[i] > 0xFF ? '?' : (char)w[i]);
    return r;
}
template <bool U> static CDECL unsigned lc_codepage_func_(void) { return current_fast_ms<U>()->lc_codepage; }
template <bool U> static CDECL int mb_cur_max_func_(void) { return current_fast_ms<U>()->mb_cur_max; }
template <bool U> static CDECL int mb_cur_max_l_func_(void *l) { return l ? crt_locinfo_of(l, U)->mb_cur_max : current_fast_ms<U>()->mb_cur_max; }
template <bool U> static CDECL unsigned lc_collate_cp_func_(void) { return current_fast_ms<U>()->lc_collate_cp; }
template <bool U> static CDECL WCHAR **lc_locale_name_func_(void) { return current_fast_ms<U>()->locale_name; }
template <bool U> static CDECL unsigned *lc_handle_func_(void) { return current_fast_ms<U>()->lcid; }
template <bool U> static CDECL const WORD *pctype_func_(void) { return current_fast_ms<U>()->pctype; }
const unsigned short *crt_pctype_of(void *locale, bool ucrt) { return crt_locinfo_of(locale, ucrt)->pctype; }
const unsigned short *crt_pctype_fast[2] = { g_c_pctype_map.data + 128, g_c_pctype_map.data + 128 };
CDECL const unsigned short *crt_pctype_slow(void) { return current(false)->pctype; }
CDECL const unsigned short *ucrt_pctype_slow(void) { return current(true)->pctype; }
const unsigned char *crt_lower_fast[2] = { g_ascii_lower_map.data + 128, g_ascii_lower_map.data + 128 };
const unsigned char *crt_upper_fast[2] = { g_ascii_upper_map.data + 128, g_ascii_upper_map.data + 128 };
const unsigned char *crt_lower_ascii = g_ascii_lower_map.data + 128;
const unsigned char *crt_upper_ascii = g_ascii_upper_map.data + 128;
CDECL const unsigned char *crt_lower_slow(void) { return current(false)->pclmap; }
CDECL const unsigned char *crt_upper_slow(void) { return current(false)->pcumap; }
CDECL const unsigned char *ucrt_lower_slow(void) { return current(true)->pclmap; }
CDECL const unsigned char *ucrt_upper_slow(void) { return current(true)->pcumap; }
const unsigned char *crt_case_of(void *locale, bool upper, bool ucrt) { crt_locinfo *li = crt_locinfo_of(locale, ucrt); return upper ? li->pcumap : li->pclmap; }

/* ================================================================== collation */
namespace {
constexpr int NLSCMPERROR = INT_MAX;
constexpr DWORD STRINGSORT = 0x1000, IGNORECASE = 1;
/* narrow text in the code page of LC_COLLATE (Win11 26100, both DLLs: sweep280 text.*.strcoll.*); no more units than bytes.
 * bad: some of it is no text in that code page, which Windows does not compare (sweep315 coll.*) */
struct widened {
    WCHAR sbuf[256]; std::vector<WCHAR> heap; WCHAR *p = sbuf; int n = 0; bool bad = false; bool oom = false;
    widened(unsigned cp, const char *s, size_t len) {
        if (!len) return;
        if (len > 256) {
            if (!tt::try_vec_grow(heap, len)) { oom = true; return; }
            heap.resize(len);
            p = heap.data();
        }
        if (cp == 65001u || (cp >= 4u && tt_cp_ascii(cp))) {
            size_t i = 0;
            for (; i < len; i++) {
                unsigned char c = (unsigned char)s[i];
                if (__builtin_expect(c >= 0x80u, 0)) break;
                p[i] = c;
            }
            if (__builtin_expect(i == len, 1)) { n = (int)len; return; }
        }
        n = tt_mb_to_utf16(cp, s, (int)len, p, (int)len);
        if (n < 0) n = 0;
        char all = 0;
        for (size_t i = 0; i < len; i++) all |= s[i];
        if (all & 0x80) bad = !TT_BUILTIN_FN("kernel32", MultiByteToWideChar, int, UINT, DWORD, const char *, int, WCHAR *, int)(cp, 8 /* MB_ERR_INVALID_CHARS */, s, (int)len, nullptr, 0);
    }
};
int ascii_icmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y || !x) return x - y;
    }
    return 0;
}
int wascii_icmp(const WCHAR *a, const WCHAR *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y || !x) return x - y;
    }
    return 0;
}
size_t wcsnlen_(const WCHAR *s, size_t n) { size_t i = 0; while (i < n && s[i]) i++; return i; }
template <crt_dll D = CRT_SHARED, bool U = (D == CRT_UCRT)> WINAPI int coll_a(const char *a, const char *b, size_t n, bool ci, void *loc)
{
    if (!a || !b) { crt_refuse<D>(); return NLSCMPERROR; }
    if (n > (size_t)PTRDIFF_MAX) n = (size_t)PTRDIFF_MAX;
    crt_locinfo *li = crt_locinfo_of(loc, U);
    const tt_nls_locale *l = li->cat[CRT_LC_COLLATE];
    if (!l) {
        if (ci) return ascii_icmp(a, b, n);
        int r = strncmp(a, b, n);
        return (r > 0) - (r < 0);                            /* (sweep315 coll.*.C.*; _strncoll of 32-bit msvcrt.dll: the difference, bugs.tsv CRT2-1) */
    }
    int saved = errno;                                       /* the first use of a code page or a locale reads files */
    widened wa(li->lc_collate_cp, a, strnlen(a, n)), wb(li->lc_collate_cp, b, strnlen(b, n));
    if (__builtin_expect(wa.oom || wb.oom, 0)) { errno = ENOMEM; return NLSCMPERROR; }
    if (__builtin_expect((wa.bad && wb.n) || (wb.bad && wa.n), 0)) { errno = EINVAL; return NLSCMPERROR; }   /* (beside an empty text: not recorded, compared as before) */
    int r = tt_nls_compare(l, STRINGSORT | (ci ? IGNORECASE : 0), wa.p, wa.n, wb.p, wb.n);
    if (!r) { errno = EINVAL; return NLSCMPERROR; }
    errno = saved;
    return r - 2;
}
template <crt_dll D = CRT_SHARED, bool U = (D == CRT_UCRT)> WINAPI int coll_w(const WCHAR *a, const WCHAR *b, size_t n, bool ci, void *loc)
{
    if (!a || !b) { crt_refuse<D>(); return NLSCMPERROR; }
    const tt_nls_locale *l = crt_locinfo_of(loc, U)->cat[CRT_LC_COLLATE];
    if (!l) {
        if (ci) return wascii_icmp(a, b, n);
        for (size_t i = 0; i < n; i++) { if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1; if (!a[i]) break; }
        return 0;
    }
    int saved = errno, r = tt_nls_compare(l, STRINGSORT | (ci ? IGNORECASE : 0), a, (int)wcsnlen_(a, n), b, (int)wcsnlen_(b, n));
    if (!r) { errno = EINVAL; return NLSCMPERROR; }
    errno = saved;
    return r - 2;
}
}
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt_strcoll(const char *a, const char *b) { return coll_a<D, U>(a, b, PTRDIFF_MAX, false, nullptr); }
template <bool U> static CDECL int strcoll_l_(const char *a, const char *b, void *l) { return coll_a<CRT_SHARED, U>(a, b, PTRDIFF_MAX, false, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__stricoll(const char *a, const char *b) { return coll_a<D, U>(a, b, PTRDIFF_MAX, true, nullptr); }
template <bool U> static CDECL int stricoll_l_(const char *a, const char *b, void *l) { return coll_a<CRT_SHARED, U>(a, b, PTRDIFF_MAX, true, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__strncoll(const char *a, const char *b, size_t n) { if (D != CRT_SHARED && n > INT_MAX) { crt_refuse<D>(); return NLSCMPERROR; } return coll_a<D, U>(a, b, n, false, nullptr); }
template <bool U> static CDECL int strncoll_l_(const char *a, const char *b, size_t n, void *l) { return coll_a<CRT_SHARED, U>(a, b, n, false, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__strnicoll(const char *a, const char *b, size_t n) { if (D != CRT_SHARED && n > INT_MAX) { crt_refuse<D>(); return NLSCMPERROR; } return coll_a<D, U>(a, b, n, true, nullptr); }
template <bool U> static CDECL int strnicoll_l_(const char *a, const char *b, size_t n, void *l) { return coll_a<CRT_SHARED, U>(a, b, n, true, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt_wcscoll(const WCHAR *a, const WCHAR *b) { return coll_w<D, U>(a, b, SIZE_MAX, false, nullptr); }
template <bool U> static CDECL int wcscoll_l_(const WCHAR *a, const WCHAR *b, void *l) { return coll_w<CRT_SHARED, U>(a, b, SIZE_MAX, false, l); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__wcsicoll(const WCHAR *a, const WCHAR *b) { return coll_w<D, U>(a, b, SIZE_MAX, true, nullptr); }
template <bool U> static CDECL int wcsicoll_l_(const WCHAR *a, const WCHAR *b, void *l) { return coll_w<CRT_SHARED, U>(a, b, SIZE_MAX, true, l); }
template <bool U> static CDECL int wcsncoll_(const WCHAR *a, const WCHAR *b, size_t n) { return coll_w<CRT_SHARED, U>(a, b, n, false, nullptr); }
template <bool U> static CDECL int wcsncoll_l_(const WCHAR *a, const WCHAR *b, size_t n, void *l) { return coll_w<CRT_SHARED, U>(a, b, n, false, l); }
template <bool U> static CDECL int wcsnicoll_(const WCHAR *a, const WCHAR *b, size_t n) { return coll_w<CRT_SHARED, U>(a, b, n, true, nullptr); }
template <bool U> static CDECL int wcsnicoll_l_(const WCHAR *a, const WCHAR *b, size_t n, void *l) { return coll_w<CRT_SHARED, U>(a, b, n, true, l); }

/* strxfrm: the LCMAP_SORTKEY bytes (wcsxfrm stores one byte per wide character); the result is the
 * length without the terminator, the buffer only written when it fits */
static size_t xfrm(void *d, size_t n, const WCHAR *w, int wn, const tt_nls_locale *l, bool wide, int saved)
{
    BYTE kbuf[512]; std::vector<BYTE> big; BYTE *k = kbuf;
    DWORD old_err = tt_get_last_error();
    tt_set_last_error(0);
    int need = tt_nls_sortkey(l, 0, w, wn, kbuf, (int)sizeof kbuf);
    if (!need && tt_get_last_error() == 122 /* ERROR_INSUFFICIENT_BUFFER */) {
        need = tt_nls_sortkey(l, 0, w, wn, nullptr, 0);
        if (need > 0) {
            if (!tt::try_vec_grow(big, (size_t)need)) { tt_set_last_error(old_err); errno = ENOMEM; return INT_MAX; }
            big.resize((size_t)need);
            k = big.data();
            need = tt_nls_sortkey(l, 0, w, wn, k, need);
        }
    }
    tt_set_last_error(old_err);
    if (!need) { errno = EINVAL; return INT_MAX; }
    errno = saved;
    if ((size_t)need <= n && d) {
        if (wide) for (int i = 0; i < need; i++) ((WCHAR *)d)[i] = k[i];
        else memcpy(d, k, (size_t)need);
    } else if (n) {
        if (d) { if (wide) ((WCHAR *)d)[0] = 0; else ((char *)d)[0] = 0; }
        errno = ERANGE;
    }
    return (size_t)need - 1;
}
/* no room is no error (sweep324 p3.strxfrm short, p3.wcsxfrm short); the _l ones: no recording, so ERANGE as before */
template <bool asked, bool U> static CDECL size_t strxfrm_(char *d, const char *s, size_t n, void *loc)
{
    if (!s || (n && !d) || n > INT_MAX) { crt_einval(); return INT_MAX; }
    crt_locinfo *li = crt_locinfo_of(loc, U);
    const tt_nls_locale *l = li->cat[CRT_LC_COLLATE];
    size_t len = strlen(s);
    if (!l) {
        if (len < n) tt_copy_measured(d, s, len); else if (n && asked) memcpy(d, s, n); else if (n) errno = ERANGE;
        return len;
    }
    int saved = errno;
    widened w(li->lc_collate_cp, s, len);
    if (__builtin_expect(w.oom, 0)) { if (n) d[0] = 0; errno = ENOMEM; return INT_MAX; }
    if (__builtin_expect(w.bad, 0)) { if (n) d[0] = 0; errno = 42 /* EILSEQ */; return INT_MAX; }
    return xfrm(d, n, w.p, w.n, l, false, saved);
}
template <bool U> static CDECL size_t strxfrm_l_(char *d, const char *s, size_t n, void *l) { return strxfrm_<false, U>(d, s, n, l); }
template <bool U> static CDECL size_t strxfrm_cur_(char *d, const char *s, size_t n) { return strxfrm_<true, U>(d, s, n, nullptr); }
template <bool asked, bool U> static CDECL size_t wcsxfrm_(WCHAR *d, const WCHAR *s, size_t n, void *loc)
{
    if (!s || (n && !d) || n > INT_MAX) { crt_einval(); return INT_MAX; }
    const tt_nls_locale *l = crt_locinfo_of(loc, U)->cat[CRT_LC_COLLATE];
    size_t len = tt_wcslen(s);
    if (!l) { if (len < n) tt_copy_measured(d, s, len); else if (asked) memcpy(d, s, n * sizeof *d); else if (n) errno = ERANGE; return len; }
    return xfrm(d, n, s, (int)len, l, true, errno);
}
template <bool U> static CDECL size_t wcsxfrm_l_(WCHAR *d, const WCHAR *s, size_t n, void *l) { return wcsxfrm_<false, U>(d, s, n, l); }
template <bool U> static CDECL size_t wcsxfrm_cur_(WCHAR *d, const WCHAR *s, size_t n) { return wcsxfrm_<true, U>(d, s, n, nullptr); }

/* ================================================================== wide case mapping: ASCII in "C", Unicode otherwise */
template <bool U, bool Upper> static CDECL __attribute__((noinline, cold)) WCHAR wcase_slow_ms(WCHAR c, void *loc)
{
    if (!crt_locinfo_of(loc, U)->cat[CRT_LC_CTYPE]) return c;
    return Upper ? tt_upcase16_ms(c) : tt_downcase16_ms(c);
}
static WCHAR wcase(WCHAR c, bool upper, void *loc, bool ucrt)
{
    if (c < 0x80 || !crt_locinfo_of(loc, ucrt)->cat[CRT_LC_CTYPE]) {
        if (upper) return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c;
        return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c;
    }
    return upper ? tt_upcase16_ms(c) : tt_downcase16_ms(c);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) WCHAR towupper_(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c;
    return wcase_slow_ms<U, true>(c, nullptr);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) WCHAR towlower_(WCHAR c)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c;
    return wcase_slow_ms<U, false>(c, nullptr);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) WCHAR towupper_l_(WCHAR c, void *l)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c;
    return wcase_slow_ms<U, true>(c, l);
}
template <bool U> static CDECL __attribute__((no_stack_protector)) WCHAR towlower_l_(WCHAR c, void *l)
{
    if (__builtin_expect(c < 0x80, 1)) return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c;
    return wcase_slow_ms<U, false>(c, l);
}
template <crt_dll D> static WINAPI __attribute__((no_stack_protector)) int wcs_case(WCHAR *s, size_t n, bool upper, void *loc, bool secure, bool ucrt)
{
    if (!s) return crt_refuse<D>();
    size_t len = secure ? wcsnlen_(s, n) : tt_wcslen(s);
    if (secure && len >= n) { s[0] = 0; return crt_refuse<D>(); }
    for (size_t i = 0; i < len; i++) s[i] = wcase(s[i], upper, loc, ucrt);
    return 0;
}
template <bool U> static CDECL WCHAR *wcsupr_(WCHAR *s) { wcs_case<CRT_SHARED>(s, 0, true, nullptr, false, U); return s; }
template <bool U> static CDECL WCHAR *wcslwr_(WCHAR *s) { wcs_case<CRT_SHARED>(s, 0, false, nullptr, false, U); return s; }
template <bool U> static CDECL WCHAR *wcsupr_l_(WCHAR *s, void *l) { wcs_case<CRT_SHARED>(s, 0, true, l, false, U); return s; }
template <bool U> static CDECL WCHAR *wcslwr_l_(WCHAR *s, void *l) { wcs_case<CRT_SHARED>(s, 0, false, l, false, U); return s; }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__wcsupr_s(WCHAR *s, size_t n) { return wcs_case<D>(s, n, true, nullptr, true, U); }
template <crt_dll D, bool U = (D == CRT_UCRT)> static CDECL int tt__wcslwr_s(WCHAR *s, size_t n) { return wcs_case<D>(s, n, false, nullptr, true, U); }
template <bool U> static CDECL int wcsupr_s_l_(WCHAR *s, size_t n, void *l) { return wcs_case<CRT_SHARED>(s, n, true, l, true, U); }
template <bool U> static CDECL int wcslwr_s_l_(WCHAR *s, size_t n, void *l) { return wcs_case<CRT_SHARED>(s, n, false, l, true, U); }

/* ================================================================== numbers */

namespace {
/* a result's errno as the CRT reports it: ERANGE for an overflow (+-HUGE_VAL) and for a value that
 * underflows to zero; a denormal result is no error (the host parser says ERANGE for it) */
template <class T> [[gnu::noinline, gnu::cold]] T range_found(T r, const char *num, unsigned rounding, int *e, int saved)
{
    tt_fp_mask mask;
    r = crt_out_of_range(r, num, rounding);
    *e = mask.pin(r == 0 || __builtin_isinf(r) ? ERANGE : saved);
    return r;
}
template <class T> [[gnu::always_inline]] inline void range_errno(T &r, const char *num, unsigned rounding, int saved)
{
    int *e = &errno;
    if (__builtin_expect(!*e, 1)) *e = saved; else r = range_found(r, num, rounding, e, saved);
}
/* msvcrt.dll's number syntax (strtod, atof, wcstod, _atodbl and their _l forms in msvcrt.dll and the
 * msvcr* DLLs): blanks, a sign, decimal digits around the locale's decimal point, an exponent after
 * e, E, d or D. No INF/NAN and no hex: those read as no number ("0x1p3" reads "0"). Writes the
 * number for the host parser to out, returns the characters read (0: no number). */
template <class C> size_t ms_number(const C *s, void *loc, std::string &out, bool ucrt = false)
{
    const C *dp;
    if constexpr (sizeof(C) == 1) dp = crt_decimal_point(loc, ucrt); else dp = crt_decimal_point_w(loc, ucrt);
    auto point = [&](const C *p) { size_t i = 0; while (dp[i] && p[i] == dp[i]) i++; return dp[i] ? 0 : i; };
    auto digit = [](C c) { return c >= '0' && c <= '9'; };
    const C *p = s;
    while (*p == ' ' || (*p >= 9 && *p <= 13)) p++;
    if (*p == '-' || *p == '+') out += (char)*p++;
    bool any = false;
    while (digit(*p)) { out += (char)*p++; any = true; }
    if (size_t l = point(p)) { out += '.'; p += l; while (digit(*p)) { out += (char)*p++; any = true; } }
    if (!any) return 0;
    if (*p == 'e' || *p == 'E' || *p == 'd' || *p == 'D') {
        const C *q = p + 1;
        char sign = (*q == '-' || *q == '+') ? (char)*q++ : 0;
        if (digit(*q)) {   /* an exponent without digits is not part of the number */
            out += 'e';
            if (sign) out += sign;
            while (digit(*q)) out += (char)*q++;
            p = q;
        }
    }
    return (size_t)(p - s);
}
template <class T, bool keep_errno = false, class C> CDECL __attribute__((noinline)) T ms_strto(const C *s, std::type_identity_t<C> **end, void *loc, unsigned rounding = 0, int digits = 19, bool ucrt = false)
{
    if (!s) { tt_crt_invalid_parameter(); errno = EINVAL; if (end) *end = nullptr; return 0; }
    std::string t;
    size_t n = ms_number(s, loc, t, ucrt);
    if (end) *end = (C *)s + n;
    if (!n) return 0;
    if (sizeof(T) == 8 && t.size() > 19) crt_cut_digits(t.data(), digits);
    int saved = errno;
    errno = 0;
    T r;
    {
        X87ReadRounding mode(rounding);
        if constexpr (sizeof(T) == 4) r = strtof(t.c_str(), nullptr);
        else if constexpr (sizeof(T) == 8) r = strtod(t.c_str(), nullptr);
        else r = strtold(t.c_str(), nullptr);
    }
    range_errno(r, t.c_str(), rounding, saved);
    if (keep_errno) errno = saved;
    return r;
}
/* The UCRT's NaNs (not the host's 0x7FF8...): "nan" and "nan(chars)" are the quiet NaN with every mantissa bit set,
 * "nan(snan)" the signalling one with the lowest, "nan(ind)" the indeterminate one; a '-' sets the sign
 * (Windows 26100: strtod("nan") is 0x7FFFFFFFFFFFFFFF, oracle p13.crt.strtod.nan*) */
template <class T, class C> T ucrt_nan(const C *s)
{
    while (*s == ' ' || (*s >= '\t' && *s <= '\r')) s++;
    bool neg = *s == '-';
    if (*s == '-' || *s == '+') s++;
    auto is = [&](const char *w) { size_t i = 0; for (; w[i]; i++) if ((s[3 + i] | 0x20) != w[i]) return false; return true; };
    bool snan = is("(snan)"), ind = is("(ind)");
    using U = std::conditional_t<sizeof(T) == 4, uint32_t, uint64_t>;
    constexpr int MB = sizeof(T) == 4 ? 23 : 52;
    U exp = ((U)1 << (sizeof(T) * 8 - 1)) - ((U)1 << MB);   /* all exponent bits */
    U bits = exp | (snan ? 1 : ind ? (U)1 << (MB - 1) : ((U)1 << MB) - 1);
    if (neg || ind) bits |= (U)1 << (sizeof(T) * 8 - 1);
    T r; memcpy(&r, &bits, sizeof r);
    return r;
}
/* how much of s a C99 number can take, by its grammar; at: where its decimal point is, if it has one */
template <class C> size_t c99_span(const C *s, const C *dp, size_t dl, size_t &at)
{
    size_t n = 0;
    auto sign = [&] { if (s[n] == '+' || s[n] == '-') n++; };
    auto digits = [&](bool hex) { while ((s[n] >= '0' && s[n] <= '9') || (hex && (s[n] | 0x20) >= 'a' && (s[n] | 0x20) <= 'f')) n++; };
    while (s[n] == ' ' || (s[n] >= 9 && s[n] <= 13)) n++;
    sign();
    if ((s[n] | 0x20) == 'i' || (s[n] | 0x20) == 'n') {   /* inf, infinity, nan, nan(chars) */
        while (((s[n] | 0x20) >= 'a' && (s[n] | 0x20) <= 'z') || (s[n] >= '0' && s[n] <= '9') || s[n] == '_' || s[n] == '(' || s[n] == ')') n++;
        return n;
    }
    bool hex = s[n] == '0' && (s[n + 1] | 0x20) == 'x';
    if (hex) n += 2;
    digits(hex);
    size_t i = 0;
    while (i < dl && s[n + i] == dp[i]) i++;
    if (dl && i == dl) { at = n; n += dl; digits(hex); }
    if ((s[n] | 0x20) == (hex ? 'p' : 'e')) { n++; sign(); digits(false); }
    return n;
}
template <class T> [[gnu::noinline, gnu::cold]] T c99_long(const char *text, size_t used, unsigned rounding)
{
    std::string cut(text, used);
    crt_cut_digits(cut.data(), 768);
    X87ReadRounding mode(rounding);
    return sizeof(T) == 4 ? strtof(cut.c_str(), nullptr) : strtod(cut.c_str(), nullptr);
}
/* the UCRT's: C99 (INF, NAN, hex floats; no 'd' exponent), the host parser, which gets the number alone with '.' for the
 * locale's decimal point (bug: a copy of up to 4096 characters of whatever followed, and no digit beyond them) */
/* ends: NULL ends a program without a handler (Win11 26100, sweep241 errno.*: strtod, wcstod, atof, _wtof, _atof_l, _wtof_l) */
template <class T, bool keep_errno = false, bool ends = keep_errno, class C> CDECL __attribute__((noinline)) T c99_strto(const C *s, std::type_identity_t<C> **end, void *loc)
{
    if (!s) {
        if (ends) tt_crt_invalid_or_end(); else tt_crt_invalid_parameter();
        errno = EINVAL;
        if (end) *end = nullptr;
        return 0;
    }
    const C *dp;
    if constexpr (sizeof(C) == 1) dp = crt_decimal_point(loc, true); else dp = crt_decimal_point_w(loc, true);
    char small[128], *t = small, *te;
    const char *text = small;
    std::string big;
    size_t at = SIZE_MAX, dl = 0;
    while (dp[dl]) dl++;
    const x87_words words;
    unsigned rounding = words.ucrt();
    if (sizeof(C) == 1 && dl == 1 && dp[0] == '.' && !words.other(rounding)) text = (const char *)s;
    else {
        size_t n = c99_span(s, dp, dl, at);
        if (n >= sizeof small) { big.resize(n); text = t = big.data(); }
        for (size_t i = 0; i < n; i++) { if (i == at) { *t++ = '.'; i += dl - 1; } else *t++ = (char)s[i]; }
        *t = 0;
    }
    int saved = errno;
    errno = 0;
    T r;
    { X87ReadRounding mode(rounding, words); r = sizeof(T) == 4 ? strtof(text, &te) : strtod(text, &te); }
    size_t used = (size_t)(te - text);
    if (__builtin_expect(used > 768, 0)) r = c99_long<T>(text, used, rounding);
    range_errno(r, text, rounding, saved);
    if (keep_errno) errno = saved;
    if (end) *end = (C *)s + (used > at ? used + dl - 1 : used);
    return tt_fp_nan(r) ? ucrt_nan<T>(s) : r;
}
/* _atodbl/_atoflt/_atoldbl: msvcrt.dll's syntax, _OVERFLOW (3) or _UNDERFLOW (4, a denormal or a value
 * lost to zero) instead of errno */
template <class T> int ato_status(T v, T min, int err) { tt_fp_mask mask; v = mask.pin(v); return mask.pin(__builtin_isinf(v) ? 3 : ((v != 0 || err == ERANGE) && v > -min && v < min) ? 4 : 0); }
}
double crt_strtod(const char *s, char **end, void *loc) { return ms_strto<double>(s, end, loc); }

/* msvcrt.dll's */
static CDECL __attribute__((noinline, cold)) double strtod_null_cold(char **e)
{
    crt_refuse<CRT_MSVCRT>();
    if (e) *e = nullptr;
    return 0;
}
static CDECL __attribute__((no_stack_protector)) double tt_strtod(const char *s, char **e)
{
    if (__builtin_expect(!s, 0)) return strtod_null_cold(e);
    double r = ms_strto<double>(s, e, nullptr);
    if (__builtin_expect(!(tt_double_bits(r) >> 53) && !tt_fp_zero(r), 0)) _mm_setcsr(_mm_getcsr() | _MM_EXCEPT_DENORM);   /* a denormal; none of the others does (Win11 26100, sweep392 num.*) */
    return r;
}
static CDECL __attribute__((no_stack_protector)) double tt__strtod_l(const char *s, char **e, void *l) { return ms_strto<double>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) float tt_strtof(const char *s, char **e) { return ms_strto<float>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) float tt__strtof_l(const char *s, char **e, void *l) { return ms_strto<float>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double tt__strtold_l(const char *s, char **e, void *l) { return ms_strto<double>(s, e, l); }    /* long double is double */
/* atof, _wtof and their _l forms leave errno alone (Win11 26100, both DLLs: "1e400", "1e-400"; sweep241 errno.*) */
static CDECL __attribute__((no_stack_protector)) double tt_atof(const char *s) { return ms_strto<double, true>(s, nullptr, nullptr); }
static CDECL __attribute__((no_stack_protector)) double tt__atof_l(const char *s, void *l) { return ms_strto<double, true>(s, nullptr, l); }
static CDECL __attribute__((no_stack_protector)) double tt_wcstod(const WCHAR *s, WCHAR **e) { return ms_strto<double>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) double tt__wcstod_l(const WCHAR *s, WCHAR **e, void *l) { return ms_strto<double>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) float tt_wcstof(const WCHAR *s, WCHAR **e) { return ms_strto<float>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) float tt__wcstof_l(const WCHAR *s, WCHAR **e, void *l) { return ms_strto<float>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double tt__wcstold_l(const WCHAR *s, WCHAR **e, void *l) { return ms_strto<double>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double tt__wtof(const WCHAR *s) { return ms_strto<double, true>(s, nullptr, nullptr); }
static CDECL __attribute__((no_stack_protector)) double tt__wtof_l(const WCHAR *s, void *l) { return ms_strto<double, true>(s, nullptr, l); }
/* the bug: _atodbl_l said _OVERFLOW for every ERANGE and nothing for denormals. Below least: _UNDERFLOW; a denormal for msvcrt.dll,
 * for ucrtbase.dll only what is lost (Win11 26100, sweep315 read.*._atodbl.*). Rounding: X87ReadRounding */
static int atodbl(double *v, char *s, void *l, unsigned rounding, int digits, double least, bool ucrt)
{
    if (!v || !s) { tt_crt_invalid_parameter(); errno = EINVAL; if (v) *v = 0; return EINVAL; }
    int saved = errno; errno = 0;
    *v = ms_strto<double>(s, nullptr, l, rounding, digits, ucrt);
    int err = errno; errno = saved;
    return ato_status(*v, least, err);
}
static CDECL int tt__atodbl_l(double *v, char *s, void *l) { return atodbl(v, s, l, 0, 19, 2.2250738585072014e-308, false); }
static CDECL int tt__atodbl(double *v, char *s) { return tt__atodbl_l(v, s, nullptr); }
static CDECL int ucrt__atodbl_l(double *v, char *s, void *l) { return atodbl(v, s, l, X87ReadRounding::ucrt(), 768, 4.9406564584124654e-324, true); }
static CDECL int ucrt__atodbl(double *v, char *s) { return ucrt__atodbl_l(v, s, nullptr); }
template <crt_dll D = CRT_SHARED, bool U = (D == CRT_UCRT)> static CDECL int tt__atoflt_l(float *v, char *s, void *l)
{
    if (!v || !s) { tt_crt_invalid_parameter(); errno = EINVAL; if (v) *v = 0; return EINVAL; }
    int saved = errno; errno = 0;
    *v = ms_strto<float>(s, nullptr, l, X87ReadRounding::ucrt(), 19, U);      /* rounded once (bug: through double) */
    int err = errno; errno = saved;
    return ato_status(*v, D == CRT_UCRT ? 1.4e-45f : 1.17549435e-38f, err);   /* (sweep341 none.*._atoflt(1e-40)) */
}
static CDECL int tt__atoflt(float *v, char *s) { return tt__atoflt_l<CRT_SHARED, false>(v, s, nullptr); }
static CDECL int ucrt__atoflt(float *v, char *s) { return tt__atoflt_l<CRT_UCRT, true>(v, s, nullptr); }
static CDECL int ucrt_o__atoflt(float *v, char *s) { return tt__atoflt_l<CRT_SHARED, true>(v, s, nullptr); }
/* _atoldbl: the 80-bit x87 value msvcrt.dll's _LDOUBLE holds */
template <bool U> static CDECL int atoldbl_l_(void *v, char *s, void *l)
{
    if (!v || !s) { tt_crt_invalid_parameter(); errno = EINVAL; if (v) memset(v, 0, 10); return EINVAL; }
    int saved = errno; errno = 0;
    long double x = ms_strto<long double>(s, nullptr, l, 0, 19, U);
    int err = errno; errno = saved;
    memcpy(v, &x, 10);
    return ato_status(x, 3.36210314311209350626e-4932L, err);
}
template <bool U> static CDECL int atoldbl_(void *v, char *s) { return atoldbl_l_<U>(v, s, nullptr); }
static CDECL int tt___STRINGTOLD(void *v, char **endptr, const char *s, int flags)
{
    (void)flags;
    if (!v || !s) {
        tt_crt_invalid_parameter();
        errno = EINVAL;
        if (v) memset(v, 0, 10);
        if (endptr) *endptr = (char *)s;
        return 4;
    }
    int saved = errno;
    errno = 0;
    char *ep = nullptr;
    long double x = ms_strto<long double>(s, &ep, nullptr);
    int err = errno;
    errno = saved;
    if (endptr) *endptr = ep ? ep : (char *)s;
    memcpy(v, &x, 10);
    if (!ep || ep == s) return 4;
    tt_fp_mask mask;
    x = mask.pin(x);
    if (__builtin_isinf(x)) return 2;
    /* Subnormals (x != 0) are not underflow; _LDBL12 has 16 extra mantissa bits (~5 decimal digits) before underflow. */
    if (x == 0.0L && err == ERANGE) {
        std::string t;
        ms_number(s, nullptr, t);
        size_t epos = t.find('e');
        if (epos != std::string::npos) {
            long long ev = strtoll(t.c_str() + epos + 1, nullptr, 10);
            if (ev >= -4955 && ev <= 4955) {
                t.resize(epos + 1);
                t += std::to_string(ev + 5);
                long double scaled = strtold(t.c_str(), nullptr);
                errno = saved;
                if (scaled != 0.0L) return 0;
            }
        }
        errno = saved;
        return 1;
    }
    return 0;
}

/* the UCRT's */
static CDECL __attribute__((no_stack_protector)) double ucrt_strtod(const char *s, char **e) { return c99_strto<double, false, true>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) double ucrt__strtod_l(const char *s, char **e, void *l) { return c99_strto<double, false, true>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double ucrt__strtold_l(const char *s, char **e, void *l) { return c99_strto<double>(s, e, l); }   /* (NULL not recorded: goes on) */
static CDECL __attribute__((no_stack_protector)) float ucrt_strtof(const char *s, char **e) { return c99_strto<float, false, true>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) float ucrt__strtof_l(const char *s, char **e, void *l) { return c99_strto<float, false, true>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double ucrt_atof(const char *s) { return c99_strto<double, true>(s, nullptr, nullptr); }
static CDECL __attribute__((no_stack_protector)) double ucrt__atof_l(const char *s, void *l) { return c99_strto<double, true>(s, nullptr, l); }
static CDECL __attribute__((no_stack_protector)) double ucrt_wcstod(const WCHAR *s, WCHAR **e) { return c99_strto<double, false, true>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) double ucrt__wcstod_l(const WCHAR *s, WCHAR **e, void *l) { return c99_strto<double, false, true>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double ucrt__wcstold_l(const WCHAR *s, WCHAR **e, void *l) { return c99_strto<double>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) float ucrt_wcstof(const WCHAR *s, WCHAR **e) { return c99_strto<float, false, true>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) float ucrt__wcstof_l(const WCHAR *s, WCHAR **e, void *l) { return c99_strto<float>(s, e, l); }
static CDECL __attribute__((no_stack_protector)) double ucrt_strtold(const char *s, char **e) { return c99_strto<double, false, true>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) double ucrt_wcstold(const WCHAR *s, WCHAR **e) { return c99_strto<double>(s, e, nullptr); }
static CDECL __attribute__((no_stack_protector)) double ucrt__wtof(const WCHAR *s) { return c99_strto<double, true>(s, nullptr, nullptr); }
static CDECL __attribute__((no_stack_protector)) double ucrt__wtof_l(const WCHAR *s, void *l) { return c99_strto<double, true>(s, nullptr, l); }
TT_EXPORTS("ucrtbase", ucrt_locale,
    { "setlocale", (void *)ucrt_setlocale }, { "_wsetlocale", (void *)ucrt__wsetlocale },
    { "_create_locale", (void *)ucrt__create_locale }, { "_wcreate_locale", (void *)ucrt__wcreate_locale }, { "_get_current_locale", (void *)ucrt__get_current_locale },
    { "_configthreadlocale", (void *)configthreadlocale_<true> }, { "localeconv", (void *)localeconv_<true> },
    { "___lc_codepage_func", (void *)lc_codepage_func_<true> }, { "__lc_codepage_func", (void *)lc_codepage_func_<true> },
    { "___mb_cur_max_func", (void *)mb_cur_max_func_<true> }, { "___mb_cur_max_l_func", (void *)mb_cur_max_l_func_<true> },
    { "___lc_collate_cp_func", (void *)lc_collate_cp_func_<true> }, { "___lc_locale_name_func", (void *)lc_locale_name_func_<true> },
    { "___lc_handle_func", (void *)lc_handle_func_<true> }, { "__pctype_func", (void *)pctype_func_<true> },
    { "___setlc_active_func", (void *)setlc_active_func_<true> }, { "___unguarded_readlc_active_add_func", (void *)unguarded_readlc_active_add_func_<true> },
    { "_strcoll_l", (void *)strcoll_l_<true> }, { "_stricoll_l", (void *)stricoll_l_<true> },
    { "_strncoll_l", (void *)strncoll_l_<true> }, { "_strnicoll_l", (void *)strnicoll_l_<true> },
    { "_wcscoll_l", (void *)wcscoll_l_<true> }, { "_wcsicoll_l", (void *)wcsicoll_l_<true> },
    { "_wcsncoll", (void *)wcsncoll_<true> }, { "_wcsncoll_l", (void *)wcsncoll_l_<true> },
    { "_wcsnicoll", (void *)wcsnicoll_<true> }, { "_wcsnicoll_l", (void *)wcsnicoll_l_<true> },
    { "strxfrm", (void *)strxfrm_cur_<true> }, { "_strxfrm_l", (void *)strxfrm_l_<true> },
    { "wcsxfrm", (void *)wcsxfrm_cur_<true> }, { "_wcsxfrm_l", (void *)wcsxfrm_l_<true> },
    { "towupper", (void *)towupper_<true> }, { "towlower", (void *)towlower_<true> },
    { "_towupper_l", (void *)towupper_l_<true> }, { "_towlower_l", (void *)towlower_l_<true> },
    { "_wcsupr", (void *)wcsupr_<true> }, { "_wcslwr", (void *)wcslwr_<true> },
    { "_wcsupr_l", (void *)wcsupr_l_<true> }, { "_wcslwr_l", (void *)wcslwr_l_<true> },
    { "_wcsupr_s_l", (void *)wcsupr_s_l_<true> }, { "_wcslwr_s_l", (void *)wcslwr_s_l_<true> })
/* the "_o_" names: no recording, so none of them ends a program that did not before */
template <class T, class C> static CDECL __attribute__((no_stack_protector)) T strto_o(const C *s, C **e) { return c99_strto<T>(s, e, nullptr); }
template <class T, class C> static CDECL __attribute__((no_stack_protector)) T strto_o_l(const C *s, C **e, void *l) { return c99_strto<T>(s, e, l); }
TT_EXPORTS("ucrtbase", ucrt_strtod,
    { "strtod", (void *)ucrt_strtod }, { "_strtod_l", (void *)ucrt__strtod_l }, { "strtof", (void *)ucrt_strtof }, { "_strtof_l", (void *)ucrt__strtof_l },
    { "strtold", (void *)ucrt_strtold }, { "_strtold_l", (void *)ucrt__strtold_l }, { "atof", (void *)ucrt_atof }, { "_atof_l", (void *)ucrt__atof_l },
    { "wcstod", (void *)ucrt_wcstod }, { "_wcstod_l", (void *)ucrt__wcstod_l }, { "wcstof", (void *)ucrt_wcstof }, { "_wcstof_l", (void *)ucrt__wcstof_l },
    { "wcstold", (void *)ucrt_wcstold }, { "_wcstold_l", (void *)ucrt__wcstold_l }, { "_wtof", (void *)ucrt__wtof }, { "_wtof_l", (void *)ucrt__wtof_l },
    { "_atodbl", (void *)ucrt__atodbl }, { "_atodbl_l", (void *)ucrt__atodbl_l }, { "_atoflt", (void *)ucrt__atoflt },
    { "_atoflt_l", (void *)tt__atoflt_l<CRT_SHARED, true> }, { "_o__atoflt", (void *)ucrt_o__atoflt },
    { "_atoldbl", (void *)atoldbl_<true> }, { "_atoldbl_l", (void *)atoldbl_l_<true> },
    { "_o_strtold", (void *)strto_o<double, char> }, { "_o_strtof", (void *)strto_o<float, char> }, { "_o_wcstof", (void *)strto_o<float, WCHAR> }, { "_o__strtod_l", (void *)strto_o_l<double, char> },
    { "_o__strtof_l", (void *)strto_o_l<float, char> }, { "_o__wcstod_l", (void *)strto_o_l<double, WCHAR> })

/* ================================================================== LC_TIME */

template <class C> static C *names_string(const crt_lc_time_data *td, bool days, bool ucrt)
{
    std::string s;
    int n = days ? 7 : 12;
    for (int i = 0; i < n; i++) { s += ':'; s += days ? td->wday_abbr[i] : td->month_abbr[i]; s += ':'; s += days ? td->wday[i] : td->month[i]; }
    if (sizeof(C) == 1) { s = narrow_in(s, current(ucrt)->lc_time_cp); C *r = (C *)tt_heap_alloc(s.size() + 1, false); if (r) memcpy(r, s.c_str(), s.size() + 1); return r; }
    int wn = tt_utf8_to_utf16(s.c_str(), (int)s.size() + 1, nullptr, 0);
    C *r = (C *)tt_heap_alloc((size_t)wn * sizeof(C), false);
    if (r) tt_utf8_to_utf16(s.c_str(), (int)s.size() + 1, (WCHAR *)r, wn);
    return r;
}
template <bool U> static CDECL char *getdays_(void) { return names_string<char>(crt_time_data(nullptr, U), true, U); }
template <bool U> static CDECL char *getmonths_(void) { return names_string<char>(crt_time_data(nullptr, U), false, U); }
template <bool U> static CDECL WCHAR *w_getdays_(void) { return names_string<WCHAR>(crt_time_data(nullptr, U), true, U); }
template <bool U> static CDECL WCHAR *w_getmonths_(void) { return names_string<WCHAR>(crt_time_data(nullptr, U), false, U); }
/* _Gettnames: a copy in CRT-heap memory the caller frees */
static void *heap_alloc(size_t n) { return tt_heap_alloc(n, false); }
template <bool U> static CDECL void *gettnames_(void) { return time_block(time_strings(current(U)->cat[CRT_LC_TIME]), heap_alloc, current(U)->lc_time_cp); }

/* ---- strftime engine ----
   Every field of the struct tm comes from the program: one outside its range is an invalid parameter (handler,
   EINVAL, empty result) as in Microsoft's CRT, never an index into the name tables. */
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));   /* msvcrt.cpp */
namespace {
struct TimeOut {
    std::string &o; bool c_form; crt_dll dll; bool bad = false, asked = false;   /* c_form: the "C" locale's own block (%c, %r) */
    /* a field out of range; for the letters Windows was asked about the UCRT calls the handler twice (sweep368 *.strftime(%m,tm_mon=12)) */
    bool fail() { if (asked && !bad && dll == CRT_UCRT) crt_invalid(dll); return refuse(asked ? dll : CRT_SHARED); }
    bool refuse(crt_dll d) { if (!bad) { bad = true; crt_invalid(d); errno = EINVAL; } return false; }
    bool check(bool ok) { return ok || fail(); }
    /* v in [lo, hi], zero-padded to width (0: as short as it is) */
    bool num(long long v, int width, int lo, int hi)
    {
        if (v < lo || v > hi) return fail();
        char b[24]; int i = sizeof b;   /* v >= 0: every lo is; by hand, snprintf was most of strftime's time */
        do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
        while ((int)sizeof b - i < width) b[--i] = '0';
        o.append(b + i, sizeof b - (size_t)i); return true;
    }
    bool str(const char *s) { if (s) o += s; return true; }
};
}
static bool leap_year(long long y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
/* a Windows date/time picture (M/d/yyyy, HH:mm:ss): a run longer than the longest form prints the extra letters */
static bool picture(TimeOut &t, const char *p, const struct tm *h, const crt_lc_time_data *td, bool c99)
{
    if (!p) return true;
    while (*p) {
        char c = *p;
        size_t run = 1; while (p[run] == c) run++;
        bool ok = true;
        switch (c) {
        case '\'':
            if (run % 2 == 0) break;   /* pairs of quotes: nothing */
            p += run; run = 0;
            while (p[run] && p[run] != '\'') run++;
            t.o.append(p, run);
            if (p[run] == '\'') run++;
            break;
        case 'd':
            if (run <= 2) { ok = t.num(h->tm_mday, run == 1 ? 0 : 2, 1, 31); break; }
            if (!(ok = t.check(h->tm_wday >= 0 && h->tm_wday <= 6))) break;
            if (run > 4) t.o.append(run - 4, c);
            t.str(run == 3 ? td->wday_abbr[h->tm_wday] : td->wday[h->tm_wday]);
            break;
        case 'M':
            if (run <= 2) { ok = t.num(h->tm_mon + 1LL, run == 1 ? 0 : 2, 1, 12); break; }
            if (!(ok = t.check(h->tm_mon >= 0 && h->tm_mon <= 11))) break;
            if (run > 4) t.o.append(run - 4, c);
            t.str(run == 3 ? td->month_abbr[h->tm_mon] : td->month[h->tm_mon]);
            break;
        case 'y':
            if (run == 1) { t.o += c; break; }
            if (!(ok = t.check(c99 ? h->tm_year >= -1900 && h->tm_year <= 8099 : h->tm_year >= 0))) break;
            if (run <= 3) { t.o.append(run - 2, c); ok = t.num((h->tm_year + 1900LL) % 100, 2, 0, 99); }
            else { t.o.append(run - 4, c); ok = t.num(h->tm_year + 1900LL, 4, 0, 9999); }
            break;
        case 'h':
            if (!(ok = t.check(h->tm_hour >= 0 && h->tm_hour <= 23))) break;
            if (run > 2) t.o.append(run - 2, c);
            ok = t.num((h->tm_hour + 11) % 12 + 1, run == 1 ? 0 : 2, 1, 12);
            break;
        case 'H': if (run > 2) t.o.append(run - 2, c); ok = t.num(h->tm_hour, run == 1 ? 0 : 2, 0, 23); break;
        case 'm': if (run > 2) t.o.append(run - 2, c); ok = t.num(h->tm_min, run == 1 ? 0 : 2, 0, 59); break;
        case 's': if (run > 2) t.o.append(run - 2, c); ok = t.num(h->tm_sec, run == 1 ? 0 : 2, 0, c99 ? 60 : 59); break;
        case 'a': case 'A': case 't': {
            if (!(ok = t.check(h->tm_hour >= 0 && h->tm_hour <= 23))) break;
            const char *a = td->ampm[h->tm_hour >= 12];
            if (c == 't' && run == 1) { if (a && *a) { size_t n = 1; while (((unsigned char)a[n] & 0xC0) == 0x80) n++; t.o.append(a, n); } } else t.str(a);   /* one (UTF-8) character */
            break;
        }
        default: t.o.append(run, c); break;
        }
        if (!ok) return false;
        p += run;
    }
    return true;
}
/* the "C" locale's block has these pictures and names (the UCRT prints %c and %r differently for it) */
static bool is_c_time(const crt_lc_time_data *td)
{
    return td->ww_timefmt && td->ww_sdatefmt && td->wday_abbr[0] && !strcmp(td->ww_timefmt, "HH:mm:ss") && !strcmp(td->ww_sdatefmt, "MM/dd/yy") && !strcmp(td->wday_abbr[0], "Sun");
}
static bool format_one(TimeOut &t, char c, bool alt, const struct tm *h, const crt_lc_time_data *td, bool c99)
{
    long long year = h->tm_year + 1900LL;   /* a hostile tm_year must not overflow */
    int w2 = alt ? 0 : 2;
    switch (c) {
    case 'a': return t.check(h->tm_wday >= 0 && h->tm_wday <= 6) && t.str(td->wday_abbr[h->tm_wday]);
    case 'A': return t.check(h->tm_wday >= 0 && h->tm_wday <= 6) && t.str(td->wday[h->tm_wday]);
    case 'b': case 'h': return t.check(h->tm_mon >= 0 && h->tm_mon <= 11) && t.str(td->month_abbr[h->tm_mon]);
    case 'B': return t.check(h->tm_mon >= 0 && h->tm_mon <= 11) && t.str(td->month[h->tm_mon]);
    case 'p': return t.check(h->tm_hour >= 0 && h->tm_hour <= 23) && t.str(td->ampm[h->tm_hour >= 12]);
    case 'c':
        if (c99 && !alt && t.c_form) {   /* "%a %b %e %T %Y" */
            if (!format_one(t, 'a', false, h, td, c99)) return false;
            t.o += ' '; if (!format_one(t, 'b', false, h, td, c99)) return false;
            t.o += ' '; if (!format_one(t, 'e', false, h, td, c99)) return false;
            t.o += ' '; if (!format_one(t, 'T', false, h, td, c99)) return false;
            t.o += ' '; return format_one(t, 'Y', false, h, td, c99);
        }
        if (!picture(t, alt ? td->ww_ldatefmt : td->ww_sdatefmt, h, td, c99)) return false;
        t.o += ' ';
        return picture(t, td->ww_timefmt, h, td, c99);
    case 'x': return picture(t, alt ? td->ww_ldatefmt : td->ww_sdatefmt, h, td, c99);
    case 'X': return picture(t, td->ww_timefmt, h, td, c99);
    case 'r':
        if (!t.c_form) return picture(t, td->ww_timefmt, h, td, c99);
        if (!t.check(h->tm_hour >= 0 && h->tm_hour <= 23) || !t.num((h->tm_hour + 11) % 12 + 1, w2, 1, 12)) return false;
        t.o += ':'; if (!t.num(h->tm_min, w2, 0, 59)) return false;
        t.o += ':'; if (!t.num(h->tm_sec, w2, 0, 60)) return false;
        t.o += ' '; return t.str(td->ampm[h->tm_hour >= 12]);
    case 'C': return t.check(year >= 0 && year <= 9999) && t.num(year / 100, w2, 0, 99);
    case 'd': return t.num(h->tm_mday, w2, 1, 31);
    case 'D':
        if (!t.check(year >= 0 && year <= 9999) || !t.num(h->tm_mon + 1LL, w2, 1, 12)) return false;
        t.o += '/'; if (!t.num(h->tm_mday, w2, 1, 31)) return false;
        t.o += '/'; return t.num(year % 100, w2, 0, 99);
    case 'e': {
        size_t at = t.o.size();
        if (!t.num(h->tm_mday, w2, 1, 31)) return false;
        if (!alt && t.o[at] == '0') t.o[at] = ' ';
        return true;
    }
    case 'F':
        if (!t.num(year, alt ? 0 : 4, 0, 9999)) return false;
        t.o += '-'; if (!t.num(h->tm_mon + 1LL, w2, 1, 12)) return false;
        t.o += '-'; return t.num(h->tm_mday, w2, 1, 31);
    case 'g': case 'G':
        if (!t.check(year >= 0 && year <= 9999)) return false;
        [[fallthrough]];
    case 'V': {   /* ISO 8601 week and its year */
        if (!t.check(h->tm_wday >= 0 && h->tm_wday <= 6) || !t.check(h->tm_yday >= 0 && h->tm_yday <= 365)) return false;
        long long iy = year; int days = h->tm_yday - (h->tm_wday ? h->tm_wday : 7) + 4;
        if (days < 0) { iy--; days += 365 + leap_year(iy); }
        else if (days >= 365 + leap_year(iy)) { days -= 365 + leap_year(iy); iy++; }
        if (c == 'G') return t.num(iy, 4, 0, 9999);
        if (c == 'g') return t.num(iy % 100, 2, 0, 99);
        return t.num(days / 7 + 1, w2, 0, 53);
    }
    case 'H': return t.num(h->tm_hour, w2, 0, 23);
    case 'I': return t.check(h->tm_hour >= 0 && h->tm_hour <= 23) && t.num((h->tm_hour + 11) % 12 + 1, w2, 1, 12);
    case 'j': return t.num(h->tm_yday + 1LL, alt ? 0 : 3, 1, 366);
    case 'm': return t.num(h->tm_mon + 1LL, w2, 1, 12);
    case 'M': return t.num(h->tm_min, w2, 0, 59);
    case 'n': t.o += '\n'; return true;
    case 'R': if (!t.num(h->tm_hour, w2, 0, 23)) return false; t.o += ':'; return t.num(h->tm_min, w2, 0, 59);
    case 'S': return t.num(h->tm_sec, w2, 0, c99 ? 60 : 59);
    case 't': t.o += '\t'; return true;
    case 'T':
        if (!t.num(h->tm_hour, w2, 0, 23)) return false;
        t.o += ':'; if (!t.num(h->tm_min, w2, 0, 59)) return false;
        t.o += ':'; return t.num(h->tm_sec, w2, 0, 60);
    case 'u': return t.check(h->tm_wday >= 0 && h->tm_wday <= 6) && t.num(h->tm_wday ? h->tm_wday : 7, 0, 1, 7);
    case 'w': return t.num(h->tm_wday, 0, 0, 6);
    case 'U': case 'W': {
        if (!t.check(h->tm_wday >= 0 && h->tm_wday <= 6) || !t.check(h->tm_yday >= 0 && h->tm_yday <= 365)) return false;
        int d = c == 'U' ? h->tm_wday : (h->tm_wday + 6) % 7;
        return t.num(h->tm_yday / 7 + (d <= h->tm_yday % 7), w2, 0, 53);
    }
    case 'y':
        if (!c99 && !alt && (h->tm_year == -1900 || h->tm_year == -1901 || h->tm_year == INT_MIN)) { const int y = h->tm_year % 100; t.o += (char)('0' + y / 10); t.o += (char)('0' + y % 10); return true; }   /* (sweep396 time.none.msvcrt.strftime.%y.*; the other years before 1900: windows-questions-26 39) */
        return t.check(c99 ? year >= 0 && year <= 9999 : year >= 1900) && t.num(year % 100, w2, 0, 99);
    case 'Y': return t.num(year, alt ? 0 : 4, 0, 9999);
    case 'z':
        if (c99) {   /* +hhmm east of UTC */
            long off = h->tm_gmtoff; t.o += off < 0 ? '-' : '+'; if (off < 0) off = -off;
            return t.num((int)(off / 3600), 2, 0, 99) && t.num((int)(off / 60 % 60), 2, 0, 59);
        }
        [[fallthrough]];   /* msvcrt.dll: %z is the zone's name, like %Z */
    case 'Z': return t.str(h->tm_zone);
    case '%': t.o += '%'; return true;
    default: return t.refuse(t.dll);
    }
}
/* c99: the UCRT's conversions (%C %D %e %F %g %G %h %n %r %R %t %T %u %V); msvcrt.dll refuses them with
 * EINVAL (Wine's msvcrt time test, Windows-verified). Every conversion needs the struct, %% too; only a format
 * without one works with h == NULL. own_block: td is a locale's own block, not one a program built (the "C"
 * locale's has its own %c and %r; Windows value for a _Gettnames copy of it unverified: taken as "picture"). */
/* the letters and values out of range Windows was asked about (sweep396 time.*, sweep368 *.strftime(%m,tm_mon=12)): one below, one above, the
 * two ends of int. msvcrt.dll takes every tm_year for %y */
static bool outside(int v, int lo, int hi) { return v == lo - 1 || v == hi + 1 || v == INT_MIN || v == INT_MAX; }
static bool field_asked(char c, const struct tm *h, crt_dll dll)
{
    switch (c) {
    case 'a': case 'A': case 'w': return outside(h->tm_wday, 0, 6);
    case 'b': case 'B': case 'm': return outside(h->tm_mon, 0, 11) || (c == 'B' && h->tm_mon == 55);     /* (55: sweep324 p3.strftime badmon) */
    case 'c': return h->tm_mon == 12;
    case 'd': return h->tm_mday == -1 || outside(h->tm_mday, 1, 31);
    case 'H': case 'I': case 'p': return outside(h->tm_hour, 0, 23);
    case 'M': return outside(h->tm_min, 0, 59);
    case 'S': return h->tm_sec == 60 || outside(h->tm_sec, 0, 60);
    case 'U': return outside(h->tm_yday, 0, 365) || outside(h->tm_wday, 0, 6);
    case 'j': case 'W': return outside(h->tm_yday, 0, 365);
    case 'y': if (dll != CRT_UCRT) return false; [[fallthrough]];
    case 'Y': return outside(h->tm_year, -1900, 8099);
    }
    return false;
}
bool crt_format_time(std::string &out, const char *fmt, const struct tm *h, const crt_lc_time_data *td, bool c99, bool own_block, crt_dll dll, bool narrow, bool ucrt)
{
    if (!td) { td = crt_time_data(nullptr, ucrt); own_block = true; }
    TimeOut t{ out, own_block && is_c_time(td), dll };
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') { t.o += *p; continue; }
        bool alt = p[1] == '#';
        if (alt) p++;
        char c = *++p;
        if (c99 && (c == 'E' || c == 'O') && p[1]) c = *++p;   /* C99 modifiers: no alternative forms on Windows */
        if (!c || !h) return t.refuse(t.dll);
        t.asked = narrow && !alt && field_asked(c, h, dll);
        if (!c99 && strchr("CDeFgGhnrRtTuV", c)) return t.refuse(t.dll);
        if (!format_one(t, c, alt, h, td, c99)) return false;
    }
    return true;
}

/* ---- MBCS / _ismbb*_l / _mbs*_s / _iswcsym*_l (msvcrt + ucrtbase completion) ---- */
static CDECL int tt__ismbbalnum_l(unsigned int c, void *)  { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbalnum, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbalpha_l(unsigned int c, void *)  { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbalpha, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbgraph_l(unsigned int c, void *)  { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbgraph, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbkalnum_l(unsigned int c, void *) { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbkalnum, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbkprint_l(unsigned int c, void *) { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbkprint, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbkpunct_l(unsigned int c, void *) { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbkpunct, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbprint_l(unsigned int c, void *)  { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbprint, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbpunct_l(unsigned int c, void *)  { auto f = TT_BUILTIN_CDECL("msvcrt", _ismbbpunct, int, unsigned int); return f ? f(c) : 0; }
static CDECL int tt__ismbbblank(unsigned int c) { return (c == ' ' || c == '\t') ? 1 : 0; }
static CDECL int tt__ismbbblank_l(unsigned int c, void *) { return tt__ismbbblank(c); }
static CDECL int tt__ismbcblank(unsigned int c) { return (c == ' ' || c == '\t') ? 1 : 0; }
static CDECL int tt__ismbcblank_l(unsigned int c, void *) { return tt__ismbcblank(c); }
static CDECL int tt__iswcsym_l(WCHAR c, void *)  { return (c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) ? 1 : 0; }
static CDECL int tt__iswcsymf_l(WCHAR c, void *) { return (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) ? 1 : 0; }

static unsigned mbcs_cp_for(void *loc)
{
    if (loc) return crt_ctype_cp(loc);
    auto fn = TT_BUILTIN_CDECL("msvcrt", _getmbcp, int, void);
    return fn ? (unsigned)fn() : 0u;
}

template <bool U> static CDECL size_t mbstrnlen_l_(const char *s, size_t max_bytes, void *loc)
{
    if (!s || max_bytes > 0x7FFFFFFFu) { tt_crt_invalid_parameter(); errno = EINVAL; return (size_t)-1; }
    if (loc) (void)*(void *const volatile *)loc;   /* fault on unreadable _locale_t even when max_bytes == 0, matching UCRT _LocaleUpdate */
    if (!max_bytes || !s[0]) return 0;
    unsigned cp = crt_ctype_cp(loc, U);
    size_t i = 0, chars = 0;
    while (i < max_bytes && s[i]) {
        unsigned char c = (unsigned char)s[i];
        size_t adv = 1u;
        if (cp == 65001u) {
            if (c < 0x80u) { i++; chars++; continue; }
            size_t len = (c >= 0xC2u && c <= 0xDFu) ? 2u : (c >= 0xE0u && c <= 0xEFu) ? 3u : (c >= 0xF0u && c <= 0xF4u) ? 4u : 0u;
            if (!len || i + len > max_bytes) { errno = 42 /* EILSEQ */; return (size_t)-1; }
            uint32_t u = c & (0x7Fu >> len);
            for (size_t k = 1; k < len; k++) {
                unsigned char t = (unsigned char)s[i + k];
                if ((t & 0xC0u) != 0x80u) { errno = 42 /* EILSEQ */; return (size_t)-1; }
                u = (u << 6) | (t & 0x3Fu);
            }
            if ((len == 3u && (u < 0x800u || (u >= 0xD800u && u <= 0xDFFFu))) || (len == 4u && (u < 0x10000u || u > 0x10FFFFu))) {
                errno = 42 /* EILSEQ */;
                return (size_t)-1;
            }
            i += len;
            chars++;
            continue;
        } else if (tt_crt_cp_lead(cp, c)) {
            if (i + 1u < max_bytes && s[i + 1u]) adv = 2u;
            else break;
        }
        if (i + adv > max_bytes) break;
        i += adv;
        chars++;
    }
    return chars;
}
template <bool U> static CDECL size_t mbstrnlen_(const char *s, size_t max_bytes) { return mbstrnlen_l_<U>(s, max_bytes, nullptr); }

template <crt_dll D> static CDECL int tt__mbsncat_s_l(unsigned char *dst, size_t sz, const unsigned char *src, size_t count, void *loc)
{
    if (!dst || !sz) return D == CRT_SHARED || dst || sz || src || count ? crt_refuse<D>() : 0;
    if (!src && count) { dst[0] = 0; return crt_refuse<D>(EINVAL); }
    size_t dlen = 0;
    while (dlen < sz && dst[dlen]) dlen++;
    if (dlen >= sz) { dst[0] = 0; return crt_refuse<D>(EINVAL); }
    if (!src || !count) return 0;
    bool trunc = (count == (size_t)-1);
    size_t max_c = trunc ? (size_t)-1 : count;
    unsigned cp = mbcs_cp_for(loc);
    size_t si = 0, copied_chars = 0;
    while (copied_chars < max_c && src[si]) {
        unsigned char c = src[si];
        size_t adv = 1u;
        if (tt_crt_cp_lead(cp, c)) {
            if (!src[si + 1]) {
                if (!trunc) { dst[0] = 0; errno = 42 /* EILSEQ */; return 42; }
                break;
            }
            adv = 2u;
        }
        if (dlen + adv >= sz) {
            if (trunc) { dst[dlen] = 0; return 80 /* STRUNCATE */; }
            if (adv == 1 && D != CRT_SHARED) dst[dlen] = c;                     /* what fits is written before dst is emptied */
            dst[0] = 0;
            return crt_refuse<D>(ERANGE);
        }
        memcpy(dst + dlen, src + si, adv);
        dlen += adv; si += adv; copied_chars++;
    }
    dst[dlen] = 0;
    return 0;
}
template <crt_dll D> static CDECL int tt__mbsncat_s(unsigned char *dst, size_t sz, const unsigned char *src, size_t count)
{ return tt__mbsncat_s_l<D>(dst, sz, src, count, nullptr); }

template <crt_dll D> static CDECL int tt__mbsset_s_l(unsigned char *dst, size_t sz, unsigned int val, void *)
{
    if (!dst || !sz) { return crt_refuse<D>(EINVAL); }
    size_t len = 0;
    while (len < sz && dst[len]) len++;
    if (len >= sz) { dst[0] = 0; return crt_refuse<D>(EINVAL); }
    if (val > 0xFFu) {
        size_t i = 0;
        for (; i + 1 < len; i += 2) { dst[i] = (unsigned char)(val >> 8); dst[i + 1] = (unsigned char)(val & 0xFFu); }
        if (i < len) dst[i] = ' ';
    } else {
        memset(dst, (int)(val & 0xFFu), len);
    }
    dst[len] = 0;
    return 0;
}
template <crt_dll D> static CDECL int tt__mbsset_s(unsigned char *dst, size_t sz, unsigned int val) { return tt__mbsset_s_l<D>(dst, sz, val, nullptr); }

template <crt_dll D> static CDECL int tt__mbsnset_s_l(unsigned char *dst, size_t sz, unsigned int val, size_t count, void *)
{
    if (!count && !dst && !sz) return 0;
    if (!dst || !sz) { return crt_refuse<D>(EINVAL); }
    size_t len = 0;
    while (len < sz && dst[len]) len++;
    if (len >= sz) { dst[0] = 0; return crt_refuse<D>(EINVAL); }
    size_t i = 0, done = 0;
    if (val > 0xFFu) {
        while (done < count && i + 1 < len) { dst[i] = (unsigned char)(val >> 8); dst[i + 1] = (unsigned char)(val & 0xFFu); i += 2; done++; }
        if (done < count && i < len) dst[i++] = ' ';
    } else {
        while (done < count && i < len) { dst[i++] = (unsigned char)(val & 0xFFu); done++; }
    }
    return 0;
}
template <crt_dll D> static CDECL int tt__mbsnset_s(unsigned char *dst, size_t sz, unsigned int val, size_t count)
{ return tt__mbsnset_s_l<D>(dst, sz, val, count, nullptr); }

template <crt_dll D> static CDECL int tt__mbsnbset_s_l(unsigned char *dst, size_t sz, unsigned int val, size_t count, void *)
{
    if (!count && !dst && !sz) return 0;
    if (!dst || !sz) { return crt_refuse<D>(EINVAL); }
    size_t len = 0;
    while (len < sz && dst[len]) len++;
    if (len >= sz) { dst[0] = 0; return crt_refuse<D>(EINVAL); }
    size_t lim = count < len ? count : len;
    if (val > 0xFFu) {
        size_t i = 0;
        for (; i + 1 < lim; i += 2) { dst[i] = (unsigned char)(val >> 8); dst[i + 1] = (unsigned char)(val & 0xFFu); }
        if (i < lim) dst[i] = ' ';
    } else {
        memset(dst, (int)(val & 0xFFu), lim);
    }
    return 0;
}
template <crt_dll D> static CDECL int tt__mbsnbset_s(unsigned char *dst, size_t sz, unsigned int val, size_t count)
{ return tt__mbsnbset_s_l<D>(dst, sz, val, count, nullptr); }

TT_EXPORTS("ucrtbase", ucrt_locale_ext,
    TT_X(_ismbbblank), TT_X(_ismbbblank_l), TT_X(_ismbcblank), TT_X(_ismbcblank_l),
    TT_X(_iswcsym_l), TT_X(_iswcsymf_l),
    { "_o__ismbbalnum_l", (void *)tt__ismbbalnum_l }, { "_o__ismbbalpha_l", (void *)tt__ismbbalpha_l },
    { "_o__ismbbblank", (void *)tt__ismbbblank }, { "_o__ismbbblank_l", (void *)tt__ismbbblank_l },
    { "_o__ismbbgraph_l", (void *)tt__ismbbgraph_l }, { "_o__ismbbkalnum_l", (void *)tt__ismbbkalnum_l },
    { "_o__ismbbkprint_l", (void *)tt__ismbbkprint_l }, { "_o__ismbbkpunct_l", (void *)tt__ismbbkpunct_l },
    { "_o__ismbbprint_l", (void *)tt__ismbbprint_l }, { "_o__ismbbpunct_l", (void *)tt__ismbbpunct_l },
    { "_o__ismbcblank", (void *)tt__ismbcblank }, { "_o__ismbcblank_l", (void *)tt__ismbcblank_l },
    { "_o__mbsnbset_s", (void *)tt__mbsnbset_s<CRT_SHARED> }, { "_o__mbsnbset_s_l", (void *)tt__mbsnbset_s_l<CRT_SHARED> },
    { "_o__mbsncat_s", (void *)tt__mbsncat_s<CRT_SHARED> }, { "_o__mbsncat_s_l", (void *)tt__mbsncat_s_l<CRT_SHARED> },
    { "_o__mbsnset_s", (void *)tt__mbsnset_s<CRT_SHARED> }, { "_o__mbsnset_s_l", (void *)tt__mbsnset_s_l<CRT_SHARED> },
    { "_o__mbsset_s", (void *)tt__mbsset_s<CRT_SHARED> }, { "_o__mbsset_s_l", (void *)tt__mbsset_s_l<CRT_SHARED> },
    { "_o__mbstrnlen", (void *)mbstrnlen_<true> }, { "_o__mbstrnlen_l", (void *)mbstrnlen_l_<true> },
    { "_mbstrnlen", (void *)mbstrnlen_<true> }, { "_mbstrnlen_l", (void *)mbstrnlen_l_<true> },
    { "_Getdays", (void *)getdays_<true> }, { "_Getmonths", (void *)getmonths_<true> },
    { "_W_Getdays", (void *)w_getdays_<true> }, { "_W_Getmonths", (void *)w_getmonths_<true> },
    { "_Gettnames", (void *)gettnames_<true> }, { "_W_Gettnames", (void *)gettnames_<true> })

/* ends a program without a handler where Windows was recorded doing so */
TT_EXPORTS("ucrtbase", ucrt_locale_end,
    TT_UCRT(strcoll), TT_UCRT(_stricoll), TT_UCRT(_strncoll), TT_UCRT(_strnicoll), TT_UCRT(wcscoll), TT_UCRT(_wcsicoll), TT_UCRT(_wcsupr_s), TT_UCRT(_wcslwr_s), TT_UCRT(_mbsnbset_s), TT_UCRT(_mbsncat_s), TT_UCRT(_mbsnset_s),
    TT_UCRT(_mbsset_s),
    { "_o_strcoll", (void *)tt_strcoll<CRT_SHARED, true> }, { "_o__stricoll", (void *)tt__stricoll<CRT_SHARED, true> },
    { "_o__strncoll", (void *)tt__strncoll<CRT_SHARED, true> }, { "_o__strnicoll", (void *)tt__strnicoll<CRT_SHARED, true> },
    { "_o_wcscoll", (void *)tt_wcscoll<CRT_SHARED, true> }, { "_o__wcsicoll", (void *)tt__wcsicoll<CRT_SHARED, true> },
    { "_o__wcsupr_s", (void *)tt__wcsupr_s<CRT_SHARED, true> }, { "_o__wcslwr_s", (void *)tt__wcslwr_s<CRT_SHARED, true> })
TT_EXPORTS("msvcrt", crt_locale,
    TT_X(setlocale), TT_X(_wsetlocale), TT_X(_create_locale), TT_X(_wcreate_locale), TT_X(_free_locale), TT_X(_get_current_locale),
    { "_configthreadlocale", (void *)configthreadlocale_<false> }, { "localeconv", (void *)localeconv_<false> },
    { "___lc_codepage_func", (void *)lc_codepage_func_<false> }, { "__lc_codepage_func", (void *)lc_codepage_func_<false> },
    { "___mb_cur_max_func", (void *)mb_cur_max_func_<false> }, { "___mb_cur_max_l_func", (void *)mb_cur_max_l_func_<false> },
    { "___lc_collate_cp_func", (void *)lc_collate_cp_func_<false> }, { "___lc_locale_name_func", (void *)lc_locale_name_func_<false> },
    { "___lc_handle_func", (void *)lc_handle_func_<false> }, { "__pctype_func", (void *)pctype_func_<false> },
    { "___setlc_active_func", (void *)setlc_active_func_<false> }, { "___unguarded_readlc_active_add_func", (void *)unguarded_readlc_active_add_func_<false> },
#ifdef __x86_64__
    { "__lc_codepage", (void *)&crt_lc_codepage }, { "__lc_collate_cp", (void *)&crt_lc_collate_cp },
    { "__lc_handle", (void *)crt_lc_handle }, { "__setlc_active", (void *)&crt_setlc_active[0] },
    { "__unguarded_readlc_active", (void *)&crt_unguarded_readlc_active[0] },
#endif
    TT_MSVCRT(strcoll), { "_strcoll_l", (void *)strcoll_l_<false> }, TT_MSVCRT(_stricoll), { "_stricoll_l", (void *)stricoll_l_<false> },
    TT_MSVCRT(_strncoll), { "_strncoll_l", (void *)strncoll_l_<false> }, TT_MSVCRT(_strnicoll), { "_strnicoll_l", (void *)strnicoll_l_<false> },
    TT_MSVCRT(wcscoll), { "_wcscoll_l", (void *)wcscoll_l_<false> }, TT_MSVCRT(_wcsicoll), { "_wcsicoll_l", (void *)wcsicoll_l_<false> },
    { "_wcsncoll", (void *)wcsncoll_<false> }, { "_wcsncoll_l", (void *)wcsncoll_l_<false> }, { "_wcsnicoll", (void *)wcsnicoll_<false> }, { "_wcsnicoll_l", (void *)wcsnicoll_l_<false> },
    { "strxfrm", (void *)strxfrm_cur_<false> }, { "_strxfrm_l", (void *)strxfrm_l_<false> }, { "wcsxfrm", (void *)wcsxfrm_cur_<false> }, { "_wcsxfrm_l", (void *)wcsxfrm_l_<false> },
    { "towupper", (void *)towupper_<false> }, { "towlower", (void *)towlower_<false> }, { "_towupper_l", (void *)towupper_l_<false> }, { "_towlower_l", (void *)towlower_l_<false> },
    { "_wcsupr", (void *)wcsupr_<false> }, { "_wcslwr", (void *)wcslwr_<false> }, { "_wcsupr_l", (void *)wcsupr_l_<false> }, { "_wcslwr_l", (void *)wcslwr_l_<false> },
    TT_MSVCRT(_wcsupr_s), TT_MSVCRT(_wcslwr_s), { "_wcsupr_s_l", (void *)wcsupr_s_l_<false> }, { "_wcslwr_s_l", (void *)wcslwr_s_l_<false> },
    TT_X(strtod), TT_X(_strtod_l), TT_X(strtof), TT_X(_strtof_l), TT_X(_strtold_l), TT_X(atof), TT_X(_atof_l), TT_X(wcstod), TT_X(_wcstod_l),
    TT_X(wcstof), TT_X(_wcstof_l), TT_X(_wcstold_l), TT_X(_wtof), TT_X(_wtof_l), TT_X(_atodbl), TT_X(_atodbl_l), TT_X(_atoflt), { "_atoflt_l", (void *)tt__atoflt_l<CRT_SHARED, false> },
    { "_atoldbl", (void *)atoldbl_<false> }, { "_atoldbl_l", (void *)atoldbl_l_<false> }, TT_X(__STRINGTOLD),
    { "_Getdays", (void *)getdays_<false> }, { "_Getmonths", (void *)getmonths_<false> }, { "_W_Getdays", (void *)w_getdays_<false> }, { "_W_Getmonths", (void *)w_getmonths_<false> },
    { "_Gettnames", (void *)gettnames_<false> }, { "_W_Gettnames", (void *)gettnames_<false> },
    TT_X(_ismbbalnum_l), TT_X(_ismbbalpha_l), TT_X(_ismbbgraph_l), TT_X(_ismbbkalnum_l),
    TT_X(_ismbbkprint_l), TT_X(_ismbbkpunct_l), TT_X(_ismbbprint_l), TT_X(_ismbbpunct_l),
    TT_MSVCRT(_mbsnbset_s), { "_mbsnbset_s_l", (void *)tt__mbsnbset_s_l<CRT_SHARED> }, TT_MSVCRT(_mbsncat_s), { "_mbsncat_s_l", (void *)tt__mbsncat_s_l<CRT_SHARED> },
    TT_MSVCRT(_mbsnset_s), { "_mbsnset_s_l", (void *)tt__mbsnset_s_l<CRT_SHARED> }, TT_MSVCRT(_mbsset_s), { "_mbsset_s_l", (void *)tt__mbsset_s_l<CRT_SHARED> },
    { "_mbstrnlen", (void *)mbstrnlen_<false> }, { "_mbstrnlen_l", (void *)mbstrnlen_l_<false> })

#ifndef __x86_64__
static tt_export crt_locale_data_exp[5];
static tt_export_table crt_locale_data_tab = { "msvcrt", crt_locale_data_exp, 5, NULL };
__attribute__((constructor)) static void crt_locale_data_init(void)
{
    CrtLocaleLowData *d = crt_locale_low();
    if (!d) return;
    crt_locale_data_exp[0] = { "__lc_codepage",             (void *)&d->lc_codepage };
    crt_locale_data_exp[1] = { "__lc_collate_cp",           (void *)&d->lc_collate_cp };
    crt_locale_data_exp[2] = { "__lc_handle",               (void *)d->lc_handle };
    crt_locale_data_exp[3] = { "__setlc_active",            (void *)&d->setlc_active[0] };
    crt_locale_data_exp[4] = { "__unguarded_readlc_active", (void *)&d->unguarded_readlc_active[0] };
    tt_register_exports(&crt_locale_data_tab);
}
#endif
